// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO THE REQUESTER IS, once it has been checked (`ws-trust/wstrust.ts`,
//! `requesterCredential()`).
//!
//! [`credential`](crate::credential) finds what a request claims and answers
//! it as an `Unverified`. This module is the one place a claim becomes a
//! [`Verified`], which nothing else can build: whoever holds one holds an
//! identity a check here accepted. There are six:
//!
//! * a WS-Security signature: the certificate's holder, the signature, that
//!   the request is inside the signed Body, a fresh Timestamp, revocation,
//!   and that it was not used before;
//! * a UsernameToken: the person's password, or an application's client
//!   secret;
//! * a SAML assertion: this realm's own signature, its Conditions, a NameID,
//!   and an audience of its holder's;
//! * a JWT: this realm's own key, its issuer, its kind, a subject the
//!   directory holds, and an audience of its holder's;
//! * a Kerberos token: this service's Kerberos acceptor, in every mode;
//! * the TLS client certificate: what the handshake and the certificate gate
//!   answered.
//!
//! ONE KIND IS ASKED, and one that fails is never passed over for the next.
//! A signature is asked first, because it alone covers the request; a
//! credential beside it must name the same party.
//!
//! In development ([`Service::verifies`] off) a password, an assertion, a
//! JWT and a signature are read and believed, and the note says so.
//!
//! The stores are behind traits. A password's hash is CPU work (D22), and
//! revocation and the one-time values are the store's, so those are awaited;
//! a failed read of any of them refuses. Checking a signature is CPU work
//! too: a caller runs this off the request threads.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::xmldsig::{
    read_ws_security_signature, serialize_detached, verify_ws_security_hmac,
    verify_ws_security_signature, KeyReference, WsSecurityReading,
};
use sts_saml::binding::node_base64;
use sts_xml::dom::Document;

use crate::credential::{
    kerberos_token_named, kerberos_tokens, parts_outside_signed_body,
    requester_claim, AssertionClaim, JwtClaim, KerberosClaim,
    KerberosReference, RequesterClaim,
};
use crate::decryption_key::DecryptionKeys;
use crate::encryption::{serialize_document, Arrival};
use crate::protection::CryptoPolicy;
use crate::request::{date_ms, first_by_local, incomplete_credential};
use crate::soap::{Refusal, TrustFault};
use crate::xml_format::js_trim;

/// An answer that is waited for.
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

type Checked<T> = Result<T, Refusal>;

/// What a check in this crate accepted. There is no way to make one outside
/// it.
///
/// ```compile_fail
/// use sts_ws_trust::verification::{Requester, Verified};
/// fn forged(requester: Requester) -> Verified<Requester> {
///     Verified(requester)
/// }
/// ```
#[derive(Clone, Debug)]
pub struct Verified<T>(T);

impl<T> Verified<T> {
    // A hot path of every reader, and one field: no span.
    pub(crate) fn by_a_check(value: T) -> Verified<T> {
        Verified(value)
    }
}

impl<T> std::ops::Deref for Verified<T> {
    type Target = T;
    // A hot path of every reader, and one field: no span.
    fn deref(&self) -> &T {
        &self.0
    }
}

/// How the requester authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Password,
    /// A token this service issued: an assertion or a JWT.
    Assertion,
    Signature,
    Certificate,
    Kerberos,
}

/// The party that presented the request's credential.
#[derive(Clone, Debug)]
pub struct Requester {
    /// A person's name, or an application's identifier.
    pub subject: String,
    pub is_client: bool,
    pub kind: Kind,
    /// The credential, for the audit log and the register of delegations.
    pub method: String,
    /// What was checked of it.
    pub note: String,
    /// The identifier of the token presented, where it has one.
    pub token_id: String,
    /// The issuer of the JWT presented; empty for any other credential.
    pub issuer: String,
    /// Its certificate's serial, for a signature or a TLS certificate.
    pub certificate_serial: String,
    /// The Kerberos ticket, for a Kerberos credential.
    pub ticket: Option<Arc<Ticket>>,
}

impl Requester {
    fn new(subject: String, kind: Kind, method: &str) -> Requester {
        Requester {
            subject,
            is_client: false,
            kind,
            method: method.to_string(),
            note: String::new(),
            token_id: String::new(),
            issuer: String::new(),
            certificate_serial: String::new(),
            ticket: None,
        }
    }

    /// `amrOf()`: the RFC 8176 methods of THIS authentication. None for a
    /// token issued earlier, which is evidence of an earlier one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn amr(&self) -> Vec<String> {
        match self.kind {
            Kind::Password => vec!["pwd".to_string()],
            Kind::Signature | Kind::Certificate => vec!["swk".to_string()],
            Kind::Assertion => Vec::new(),
            Kind::Kerberos => self
                .ticket
                .as_ref()
                .map(|t| t.amr.clone())
                .unwrap_or_default(),
        }
    }
}

/// How a ticket came to be held by whoever presents it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketShape {
    /// Obtained by S4U2Proxy: its PAC names the services that acted.
    S4u2Proxy,
    /// Bought with a TGT the client forwarded.
    Forwarded,
    /// The client's own.
    Own,
}

/// A Kerberos token this service's acceptor accepted, and spent.
#[derive(Clone)]
pub struct Ticket {
    /// The client: a person of this realm by name alone, anybody else with
    /// the realm.
    pub name: String,
    pub components: Vec<String>,
    pub realm: String,
    pub is_service: bool,
    pub own_realm: bool,
    /// The token's `#Kerberosv5APREQSHA1` key identifier.
    pub key_identifier: String,
    pub amr: Vec<String>,
    /// What the KDC checked, in words.
    pub method: String,
    pub shape: TicketShape,
    /// The services that acted, in the order they did.
    pub transited: Vec<String>,
    /// The PAC, for a token issued about a client of another realm.
    pub pac: Option<Vec<u8>>,
    /// The key a signature over the message is made with: the
    /// Authenticator's subkey, else the session key.
    pub signing_key: Vec<u8>,
}

impl fmt::Debug for Ticket {
    /// Its key is not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("name", &self.name)
            .field("shape", &self.shape)
            .finish_non_exhaustive()
    }
}

/// This service's Kerberos acceptor. Accepting a token spends it, in one
/// operation of the store every node shares.
pub trait KerberosAcceptor: Send + Sync {
    /// `via` says which seat the token is in. The refusal is a sentence.
    fn accept<'a>(
        &'a self,
        token: &'a str,
        value_type: &'a str,
        via: &'static str,
    ) -> Pending<'a, Result<Ticket, String>>;
}

/// The verdict on every Kerberos token of a request, taken before anything
/// of the request is decided.
#[derive(Debug, Default)]
pub struct Tickets {
    /// `None` while `wstrust.acceptKerberos` is off.
    verdicts: Option<HashMap<String, Result<Arc<Ticket>, String>>>,
}

impl Tickets {
    /// `prepareKerberosTokens()`: each token of the request AS IT ARRIVED is
    /// accepted once, whichever seats it is in. With `acceptor` `None`,
    /// Kerberos tokens are not accepted here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn accept(
        request: &Document,
        acceptor: Option<&dyn KerberosAcceptor>,
    ) -> Tickets {
        let Some(acceptor) = acceptor else {
            return Tickets::default();
        };
        let mut verdicts = HashMap::new();
        for one in kerberos_tokens(request) {
            let token = one.token.claimed();
            if token.is_empty() || verdicts.contains_key(token) {
                continue;
            }
            let via = if one.another_partys {
                "a Kerberos token inside a WS-Trust request"
            } else {
                "a WS-Trust requester's Kerberos token"
            };
            let got = acceptor.accept(token, &one.value_type, via).await;
            verdicts.insert(token.clone(), got.map(Arc::new));
        }
        Tickets {
            verdicts: Some(verdicts),
        }
    }

    /// Whether Kerberos tokens are accepted here at all.
    // One field, on the path of every Kerberos seat (hot path): no span.
    pub(crate) fn accepted_here(&self) -> bool {
        self.verdicts.is_some()
    }

    /// The verdict on one token; `None` when it was not among those that
    /// arrived.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn verdict(
        &self,
        claim: &KerberosClaim,
    ) -> Option<&Result<Arc<Ticket>, String>> {
        self.verdicts.as_ref()?.get(claim.token.claimed())
    }
}

/// An application of the register, as this family reads one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Application {
    pub identifier: String,
    /// Its registered client_id, else its identifier.
    pub client_id: String,
    /// `servicePrincipalOf()`: the Kerberos service it is, as its SPN and
    /// that SPN's realm.
    pub service_principal: Option<(String, String)>,
    /// `krb5TrustedForDelegation`: trusted for unconstrained delegation.
    pub trusted_for_delegation: bool,
}

/// This realm's people and applications.
pub trait Directory: Send + Sync {
    /// Whether there is a directory to ask. Without one a name is only a
    /// name.
    fn answers(&self) -> bool;
    /// A person's subject, by name.
    fn subject_of(&self, name: &str) -> Option<String>;
    /// A person's name, by the subject this service gave them.
    fn name_of(&self, subject: &str) -> Option<String>;
    /// The application of this identifier, else the one registering it as
    /// its client_id. The name is trimmed and never empty.
    fn application(&self, name: &str) -> Option<Application>;
    /// `appliesToApplication()`: the identifier of the application an
    /// address belongs to, or else of the one it names outright. The
    /// address is trimmed and never empty.
    fn application_at(&self, address: &str) -> Option<String>;
    /// `forAppliesTo()`: the application that declares this address, and
    /// not one merely named by it. The address is trimmed and never empty.
    fn registered_for(&self, address: &str) -> Option<RegisteredFor>;
    /// `applicationOfTransited()`: the application a service in a ticket's
    /// S4U_DELEGATION_INFO is.
    fn application_of_transited(&self, service: &str) -> Option<String>;
    fn account_disabled(&self, name: &str) -> bool;
    /// A [`Record::Authenticated`], as soon as it is made and before the
    /// subject of whom it names is asked for: where people are made as they
    /// arrive, this is when. The record is in the answer's too.
    ///
    /// [`Record::Authenticated`]: crate::operation::Record::Authenticated
    fn met(&self, _record: &crate::operation::Record) {}
}

/// The application that declares an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredFor {
    pub identifier: String,
    /// The attribute it declares the address on.
    pub attribute: String,
}

/// What a password came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordVerdict {
    Accepted,
    /// An app password scoped to WS-Trust, by its name (#101).
    AppPassword(String),
    /// Too many failures for this name (`STS-WSTRUST-0070`).
    Blocked,
    /// The right password of a person who has a second factor, which a
    /// password-only door does not accept.
    SecondFactorRequired,
    Refused,
}

/// The passwords. Each is CPU work (D22).
pub trait Passwords: Send + Sync {
    /// A person's password at the WS-Trust door. The limit on failures and
    /// the count of this one are ONE operation, so attempts made at once
    /// are each counted before the next is let in.
    fn person<'a>(
        &'a self,
        name: &'a str,
        password: &'a str,
    ) -> Pending<'a, PasswordVerdict>;
    /// Whether it is one of the application's unexpired client secrets,
    /// each compared in constant time.
    fn client_secret<'a>(
        &'a self,
        application: &'a Application,
        secret: &'a str,
    ) -> Pending<'a, bool>;
}

/// Why this realm's keys do not vouch for a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotOurs {
    pub expired: bool,
    pub why: String,
}

/// The keys this realm signs tokens with, of every generation still
/// published.
pub trait OwnKeys: Send + Sync {
    /// Whether the document element, an Assertion, carries this realm's own
    /// signature over the whole of it.
    fn vouch_for_assertion(&self, xml: &str) -> Result<(), String>;
    /// The claims of a JWT one of them signed, inside its `nbf` and `exp`
    /// at `now`, `oauth2.clockSkewS` allowed.
    fn claims_of(&self, jwt: &str, now: DateTime<Utc>)
        -> Result<Json, NotOurs>;
    /// Why whoever sent the message may not use a JWT of this realm's as
    /// their own credential: it is bound to a key or a certificate (RFC 7800)
    /// that this request does not show.
    fn unshown_binding(&self, jwt: &str, claims: &Json) -> Option<String>;
}

/// The entry a certificate belongs to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holder {
    pub name: String,
    pub is_application: bool,
    /// Whether the certificate is an outside authority's, stored on the
    /// entry, and not one this realm issued.
    pub stored: bool,
    /// The entry's DN.
    pub dn: String,
    /// The Issuing CA, for one this realm issued.
    pub authority: String,
    pub serial_hex: String,
}

impl Holder {
    fn kind(&self) -> &'static str {
        if self.is_application {
            "application"
        } else {
            "person"
        }
    }
}

/// Why a signing certificate belongs to nobody here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoHolder {
    NotStored,
    StoredTwice,
    Other,
}

/// Who a certificate a request is signed with is. A certificate is base64
/// DER, or PEM.
pub trait Signers: Send + Sync {
    /// The message-signing certificate this realm issued that a thumbprint,
    /// an issuer and serial or a key identifier names.
    fn issued(&self, reference: &KeyReference) -> Option<String>;
    /// The one entry it belongs to: a message-signing leaf of this realm
    /// naming an entry, or one stored on exactly one entry with
    /// digitalSignature in its keyUsage.
    fn holder(&self, certificate: &str) -> Result<Holder, (NoHolder, String)>;
    /// A Kerberos token's `#Kerberosv5APREQSHA1` key identifier (Kerberos
    /// Token Profile 1.1 section 3.2).
    fn ticket_identifier(&self, token: &[u8]) -> String;
    /// The certificate's SHA-256 thumbprint, in hex.
    fn thumbprint(&self, certificate: &str) -> String;
    /// The name written in it, and whether it is an application's: its
    /// `urn:sts:` name, else its common name. Development believes it.
    fn stated_name(&self, certificate: &str) -> Option<(String, bool)>;
    /// Paranoid PKI mode's answer about a certificate no authority of this
    /// realm issued: a refusal's code and sentence. `named` when an entry
    /// stores it.
    fn untrusted(
        &self,
        certificate: &str,
        named: bool,
    ) -> Option<(ErrorCode, String)>;
    /// Why it is refused on revocation, `None` when it is not: the register
    /// for one issued here, its issuer's OCSP or CRL for a stored one.
    fn revoked<'a>(
        &'a self,
        certificate: &'a str,
        holder: &'a Holder,
    ) -> Pending<'a, Option<String>>;
}

/// What is accepted once ever.
#[derive(Clone, PartialEq, Eq)]
pub struct OneTimeValue {
    pub format: &'static str,
    pub used_for: &'static str,
    pub issuer: String,
    /// The value itself. The store keeps its hash.
    pub identifier: String,
    /// When it would be refused anyway, in milliseconds.
    pub expires_at_ms: i64,
    pub subject: String,
}

impl fmt::Debug for OneTimeValue {
    /// Its value is not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeValue")
            .field("format", &self.format)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotSpent {
    /// It was spent before, or is being spent now.
    Replay,
    /// It could not be recorded, and why.
    Store(String),
}

/// The used-assertion history, which every node shares.
pub trait OneTimeValues: Send + Sync {
    /// Records the value, or answers that it is there: ONE atomic operation,
    /// so of any number of requests made at once one is accepted.
    fn spend<'a>(
        &'a self,
        value: &'a OneTimeValue,
    ) -> Pending<'a, Result<(), NotSpent>>;
    /// Gives back a value whose request was answered with a fault. One that
    /// is never given back stays spent.
    fn release<'a>(&'a self, value: &'a OneTimeValue) -> Pending<'a, ()>;
}

/// What the certificate gate answers about the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateAnswer {
    Holder(Holder),
    /// From an outside authority, and stored on no entry.
    NotStored(String),
    StoredTwice(String),
    /// Issued here, and not an identity in this realm.
    NotAnIdentity(String),
    /// From an anchor somebody installed, and nobody's credential.
    NotACredential,
}

/// A client certificate the TLS handshake verified.
pub trait ConnectionCertificate: Send + Sync {
    /// Why it is refused on revocation, as the connection found.
    fn revoked(&self) -> Option<String>;
    fn gate(&self) -> GateAnswer;
    /// Whether the holder's record still lists it.
    fn still_held(&self, holder: &Holder) -> bool;
}

/// What a request is verified against: the realm's settings and stores.
/// Every member is read-only and shared, so one serves any number of
/// requests at once.
#[derive(Clone, Copy)]
pub struct Service<'a> {
    /// `mode.verifiesCredentials()`.
    pub verifies: bool,
    /// `oauth2.clockSkewS`.
    pub clock_skew_s: i64,
    pub now: DateTime<Utc>,
    /// The realm's one issuer, at the request's base.
    pub issuer: &'a str,
    /// The WS-Trust endpoint, `<base>/sts`.
    pub endpoint: &'a str,
    pub crypto: &'a CryptoPolicy,
    pub directory: &'a dyn Directory,
    pub passwords: &'a dyn Passwords,
    pub own_keys: &'a dyn OwnKeys,
    pub signers: &'a dyn Signers,
    pub one_time: &'a dyn OneTimeValues,
}

/// `String(value)`, for a claim: nothing for one that is absent.
// A hot path of every claim read: no span.
pub(crate) fn text(value: &Json) -> String {
    match value {
        Json::Null => String::new(),
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A claim that is one string or a list of them.
// A hot path of every claim read: no span.
pub(crate) fn texts(value: &Json) -> Vec<String> {
    match value {
        Json::Null => Vec::new(),
        Json::Array(all) => all.iter().map(text).collect(),
        one => vec![text(one)],
    }
}

/// What a JWT of this realm's says.
#[derive(Clone, Debug)]
pub(crate) struct ReadJwt {
    pub claims: Json,
    /// The name of the person or application; empty in development for a
    /// token that names nobody.
    pub subject: String,
    pub is_client: bool,
}

/// `FailedAuthentication`, the fault of a requester's credential.
fn failed(code: ErrorCode, reason: impl Into<String>) -> Refusal {
    Refusal::refused(code, TrustFault::FailedAuthentication, reason)
}

impl Service<'_> {
    fn skew_ms(&self) -> i64 {
        self.clock_skew_s.max(0) * 1000
    }

    fn now_ms(&self) -> i64 {
        self.now.timestamp_millis()
    }

    /// `applicationOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn application(&self, name: &str) -> Option<Application> {
        let wanted = js_trim(name);
        if wanted.is_empty() {
            return None;
        }
        self.directory.application(wanted)
    }

    /// `appliesToApplication()`: the identifier, empty for none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn application_at(&self, address: &str) -> String {
        let wanted = js_trim(address);
        if wanted.is_empty() {
            return String::new();
        }
        self.directory.application_at(wanted).unwrap_or_default()
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn registered_for(
        &self,
        address: &str,
    ) -> Option<RegisteredFor> {
        let wanted = js_trim(address);
        if wanted.is_empty() {
            return None;
        }
        self.directory.registered_for(wanted)
    }

    /// The person a token's `sub` is.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn name_of(&self, sub: &str) -> Option<String> {
        self.directory.name_of(sub).filter(|name| !name.is_empty())
    }

    /// The application a service in a ticket's chain is, or the service as
    /// it is written there.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn transited(&self, service: &str) -> String {
        Some(service)
            .filter(|one| !one.is_empty())
            .and_then(|one| self.directory.application_of_transited(one))
            .unwrap_or_else(|| service.to_string())
    }

    /// `applicationNamedBy()`: the application a token's subject names,
    /// when it names no person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn application_named_by(&self, sub: &str) -> String {
        let id = sub
            .strip_prefix("urn:sts:client:")
            .filter(|id| !id.is_empty())
            .unwrap_or(sub);
        if id.is_empty()
            || (self.directory.answers()
                && self.directory.subject_of(id).is_some())
        {
            return String::new();
        }
        self.application(id)
            .map(|app| app.identifier)
            .unwrap_or_default()
    }

    /// `idpAudiences()`: the names this service answers to as an audience.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn own_audiences(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for one in [self.issuer, self.endpoint].map(js_trim) {
            if !one.is_empty() && !out.contains(&one) {
                out.push(one);
            }
        }
        out
    }

    /// `credentialAudienceProblem()`: a token presented as a credential says
    /// "I am its subject", and may say it only when it was addressed to that
    /// subject's own application or to this service (#519).
    fn audience_problem(
        &self,
        audiences: &[String],
        subject: &str,
    ) -> Option<Refusal> {
        let list: Vec<&str> = audiences
            .iter()
            .map(|one| js_trim(one))
            .filter(|one| !one.is_empty())
            .collect();
        let own = self.own_audiences();
        if list.iter().any(|one| own.contains(one)) {
            return None;
        }
        if let Some(app) = self.application(subject) {
            if list
                .iter()
                .any(|one| self.application_at(one) == app.identifier)
            {
                return None;
            }
        }
        let to = if list.is_empty() {
            "nobody".to_string()
        } else {
            serde_json::json!(list).to_string()
        };
        let own = serde_json::json!(own);
        let reason = format!(
            "The token presented as the requester's credential is about \
             \"{subject}\" and addressed to {to}. In product mode a token is \
             accepted as a credential only when it is addressed to its \
             holder — an audience the holder's application registers — or to \
             this identity provider ({own})."
        );
        tracing::info!(
            "wstrust: a token was refused as a credential: {reason}"
        );
        Some(failed(codes::STS_WSTRUST_0032, reason))
    }

    /// `checkedAssertion()`: an assertion THIS realm issued, inside its
    /// Conditions, and the name it is about. `what` names the seat, and
    /// `fault` is that seat's own; an expired one is ExpiredData in any.
    #[tracing::instrument(level = "debug", skip(self, doc))]
    pub(crate) fn checked_assertion(
        &self,
        doc: &Document,
        claim: &AssertionClaim,
        what: &str,
        fault: TrustFault,
    ) -> Checked<String> {
        let refuse = |code, reason: String| {
            tracing::info!("wstrust: a SAML assertion was refused: {reason}");
            Err(Refusal::refused(code, fault, reason))
        };
        let xml = serialize_detached(doc, claim.element);
        if let Err(why) = self.own_keys.vouch_for_assertion(&xml) {
            let why = if why.is_empty() { "unsigned" } else { &why };
            return refuse(
                codes::STS_WSTRUST_0004,
                format!(
                    "The {what} is a SAML assertion whose signature does not \
                     verify against this security token service's own \
                     certificate ({why}). In product mode an assertion is \
                     accepted only if this STS issued it."
                ),
            );
        }
        let bound = |name: &str| {
            let conditions = first_by_local(doc, claim.element, "Conditions")?;
            let written = doc.element(conditions)?.attr(name)?;
            Some((written, date_ms(written)?))
        };
        let (now, skew) = (self.now_ms(), self.skew_ms());
        if let Some((at, ms)) = bound("NotBefore") {
            if ms - skew > now {
                return refuse(
                    codes::STS_WSTRUST_0005,
                    format!("The {what} is not valid until {at}."),
                );
            }
        }
        if let Some((at, ms)) = bound("NotOnOrAfter") {
            if ms + skew <= now {
                let mut expired: Checked<String> = refuse(
                    codes::STS_WSTRUST_0006,
                    format!("The {what} expired at {at}."),
                );
                if let Err(r) = &mut expired {
                    r.fault = TrustFault::ExpiredData;
                }
                return expired;
            }
        }
        let named = claim.named.claimed();
        if named.is_empty() {
            return refuse(
                codes::STS_WSTRUST_0007,
                format!(
                    "The {what} carries no NameID, so it names nobody. \
                     Product mode does not invent a subject for it."
                ),
            );
        }
        Ok(named.clone())
    }

    /// `readOwnJwt()`: a JWT THIS realm issued, and whom it is about.
    #[tracing::instrument(level = "debug", skip(self, claim))]
    pub(crate) fn own_jwt(
        &self,
        claim: &JwtClaim,
        what: &str,
        fault: TrustFault,
    ) -> Checked<ReadJwt> {
        let token = claim.token.claimed();
        let refuse = |code, fault, reason: String| {
            tracing::info!("wstrust: a JWT was refused: {reason}");
            Refusal::refused(code, fault, reason)
        };
        let claims = if self.verifies {
            self.verified_claims(token, what).map_err(|(code, why)| {
                let fault = if code == codes::STS_WSTRUST_0027 {
                    TrustFault::ExpiredData
                } else {
                    fault
                };
                refuse(code, fault, why)
            })?
        } else {
            let payload = token.split('.').nth(1).unwrap_or_default();
            let bytes = node_base64(payload);
            serde_json::from_str(&String::from_utf8_lossy(&bytes))
                .unwrap_or(Json::Object(Map::new()))
        };
        let sub = text(&claims["sub"]);
        let person = self.directory.name_of(&sub).unwrap_or_default();
        let application = if person.is_empty() {
            self.application_named_by(&sub)
        } else {
            String::new()
        };
        let is_client = !application.is_empty();
        let mut subject = if is_client { application } else { person };
        if subject.is_empty() && self.verifies {
            return Err(refuse(
                codes::STS_WSTRUST_0028,
                fault,
                format!(
                    "The {what}'s sub \"{sub}\" names nobody this directory \
                     holds."
                ),
            ));
        }
        if subject.is_empty() {
            subject = text(&claims["name"]);
        }
        Ok(ReadJwt {
            claims,
            subject,
            is_client,
        })
    }

    /// The half of `readOwnJwt()` development does not ask: the key, the
    /// issuer and the kind of token.
    fn verified_claims(
        &self,
        token: &str,
        what: &str,
    ) -> Result<Json, (ErrorCode, String)> {
        let claims =
            self.own_keys.claims_of(token, self.now).map_err(|not| {
                if not.expired {
                    (
                        codes::STS_WSTRUST_0027,
                        format!("The {what} has expired ({}).", not.why),
                    )
                } else {
                    (
                        codes::STS_WSTRUST_0026,
                        format!(
                            "The {what} does not verify with this security \
                             token service's own key ({}). In product mode a \
                             JWT is accepted only if this STS issued it.",
                            not.why
                        ),
                    )
                }
            })?;
        let issuer = text(&claims["iss"]);
        if issuer.is_empty() || issuer != self.issuer {
            let by = match claims.get("iss") {
                None => "undefined",
                Some(Json::Null) => "null",
                Some(_) => &issuer,
            };
            return Err((
                codes::STS_WSTRUST_0026,
                format!(
                    "The {what} was issued by \"{by}\", not by this security \
                     token service (\"{}\").",
                    self.issuer
                ),
            ));
        }
        // A token of another kind, signed by this service, is no credential
        // here (#1559, ASVS 5.0.0 9.2.2).
        let header = token.split('.').next().unwrap_or_default();
        let header: Json = serde_json::from_str(&String::from_utf8_lossy(
            &node_base64(header),
        ))
        .map_err(|e| {
            (
                codes::STS_WSTRUST_0026,
                format!("The {what}'s header could not be read: {e}."),
            )
        })?;
        let typ = text(&header["typ"]).to_ascii_lowercase();
        if claims.get("events").is_some()
            || typ.contains("logout+jwt")
            || claims["typ"] == "Refresh"
        {
            return Err((
                codes::STS_WSTRUST_0026,
                format!(
                    "The {what} is a kind of token this service does not \
                     accept as a credential."
                ),
            ));
        }
        Ok(claims)
    }

    /// The password half of `messageCredential()`.
    async fn password(&self, name: &str, password: &str) -> Checked<Requester> {
        // One sentence whatever failed: a fault that told an unknown name
        // from a wrong password would list the accounts.
        let refuse = |code| {
            failed(code, format!("Authentication failed for user {name}."))
        };
        let person = !self.directory.answers()
            || self.directory.subject_of(name).is_some();
        // An application by its own client secret, where the name is no
        // person's (#519).
        let app = if person { None } else { self.application(name) };
        if let Some(app) = app {
            if password == "invalid"
                || (self.verifies
                    && !self.passwords.client_secret(&app, password).await)
            {
                tracing::info!(
                    "wstrust: the UsernameToken for the application \"{}\" \
                     was refused.",
                    app.identifier
                );
                return Err(refuse(codes::STS_WSTRUST_0003));
            }
            let mut out = Requester::new(
                app.identifier,
                Kind::Password,
                "WS-Security UsernameToken (client secret)",
            );
            out.is_client = true;
            out.note = if self.verifies {
                "The password was verified against the application's client \
                 secrets."
            } else {
                PASSWORD_BELIEVED
            }
            .to_string();
            return Ok(out);
        }
        let mut method = "WS-Security UsernameToken";
        let note = match self.passwords.person(name, password).await {
            PasswordVerdict::Accepted if self.verifies => {
                "The password was verified against the stored userPassword."
                    .to_string()
            }
            PasswordVerdict::Accepted => PASSWORD_BELIEVED.to_string(),
            PasswordVerdict::AppPassword(which) => {
                method = "WS-Security UsernameToken (app password)";
                format!(
                    "An app password scoped to WS-Trust (\"{which}\") was \
                     verified."
                )
            }
            PasswordVerdict::Blocked => {
                return Err(refuse(codes::STS_WSTRUST_0070));
            }
            PasswordVerdict::SecondFactorRequired => {
                return Err(refuse(codes::STS_AUTHN_0213));
            }
            PasswordVerdict::Refused => {
                return Err(refuse(codes::STS_WSTRUST_0003));
            }
        };
        let mut out = Requester::new(name.to_string(), Kind::Password, method);
        out.note = note;
        Ok(out)
    }

    /// The assertion half of `messageCredential()`.
    fn assertion(
        &self,
        doc: &Document,
        claim: &AssertionClaim,
    ) -> Checked<Requester> {
        let (subject, note) = if self.verifies {
            let subject = self.checked_assertion(
                doc,
                claim,
                "requester's credential",
                TrustFault::FailedAuthentication,
            )?;
            let audiences = claim.audiences.claimed();
            if let Some(refusal) = self.audience_problem(audiences, &subject) {
                return Err(refusal);
            }
            let note = "The assertion's signature was verified against this \
                 STS's own certificate and its Conditions were checked.";
            (subject, note)
        } else {
            let named = match claim.named.claimed().as_str() {
                "" => "saml-subject",
                named => named,
            };
            let note = "The assertion's signature and Conditions are not \
                 checked in development mode; the NameID is read and \
                 believed.";
            (named.to_string(), note)
        };
        let is_client = !self.application_named_by(&subject).is_empty();
        let method = "a SAML assertion as the credential";
        let mut out = Requester::new(subject, Kind::Assertion, method);
        out.is_client = is_client;
        out.token_id = claim.id.claimed().clone();
        out.note = note.to_string();
        Ok(out)
    }

    /// The JWT half of `messageCredential()`.
    fn jwt(&self, claim: &JwtClaim) -> Checked<Requester> {
        let read = self.own_jwt(
            claim,
            "JWT presented as the requester's credential",
            TrustFault::FailedAuthentication,
        )?;
        if self.verifies {
            let token = claim.token.claimed();
            let unshown = self.own_keys.unshown_binding(token, &read.claims);
            if let Some(why) = unshown {
                return Err(failed(
                    codes::STS_WSTRUST_0026,
                    format!(
                        "The JWT presented as the requester's credential \
                         cannot be used as one here: {why}."
                    ),
                ));
            }
            let audiences = texts(&read.claims["aud"]);
            let problem = self.audience_problem(&audiences, &read.subject);
            if let Some(refusal) = problem {
                return Err(refusal);
            }
        }
        let subject = if read.subject.is_empty() {
            "jwt-subject".to_string()
        } else {
            read.subject
        };
        let method = "a JWT as the credential";
        let mut out = Requester::new(subject, Kind::Assertion, method);
        out.is_client = read.is_client;
        out.issuer = text(&read.claims["iss"]);
        out.token_id = text(&read.claims["jti"]);
        out.note = if self.verifies {
            "The JWT was verified with this security token service's own key, \
             and its issuer, exp and subject were checked."
        } else {
            "The JWT is not verified in development mode; its sub is read and \
             believed."
        }
        .to_string();
        Ok(out)
    }

    /// `kerberosCredential()`: the ticket's client is the requester.
    fn kerberos(
        &self,
        claim: &KerberosClaim,
        tickets: &Tickets,
    ) -> Checked<Requester> {
        if !tickets.accepted_here() {
            return Err(failed(codes::STS_WSTRUST_0054, KERBEROS_OFF));
        }
        let ticket = match tickets.verdict(claim) {
            None => {
                return Err(failed(
                    codes::STS_WSTRUST_0055,
                    "The Kerberos token was not checked before the request \
                     was read, so it is not believed.",
                ));
            }
            Some(Err(why)) => {
                tracing::info!(
                    "wstrust: the requester's Kerberos token was refused: \
                     {why}"
                );
                return Err(failed(codes::STS_WSTRUST_0056, why.clone()));
            }
            Some(Ok(ticket)) => ticket,
        };
        let subject = self.ticket_client(ticket);
        if !ticket.is_service
            && ticket.own_realm
            && self.directory.account_disabled(&subject)
        {
            return Err(failed(
                codes::STS_WSTRUST_0057,
                format!("Authentication failed for {subject}."),
            ));
        }
        let method =
            "a Kerberos token (WS-Security Kerberos Token Profile 1.1)";
        let mut out = Requester::new(subject, Kind::Kerberos, method);
        out.is_client = ticket.is_service;
        out.token_id = ticket.key_identifier.clone();
        out.note = format!(
            "The ticket was accepted by this service's Kerberos acceptor \
             under its own key, in every mode: {}.",
            ticket.method
        );
        out.ticket = Some(ticket.clone());
        Ok(out)
    }

    /// A ticket's client: a service is the application whose principal it
    /// is, where one is registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn ticket_client(&self, ticket: &Ticket) -> String {
        let app = ticket.is_service.then(|| self.application(&ticket.name));
        app.flatten()
            .map_or_else(|| ticket.name.clone(), |app| app.identifier)
    }

    /// `messageCredential()`: the credential IN THE MESSAGE, beside a
    /// signature or alone.
    async fn message(
        &self,
        doc: &Document,
        claim: Option<&RequesterClaim>,
        tickets: &Tickets,
    ) -> Checked<Option<Requester>> {
        let Some(claim) = claim else {
            return Ok(None);
        };
        if let Some(refusal) = incomplete_credential(claim) {
            return Err(refusal);
        }
        match claim {
            RequesterClaim::UsernameToken {
                username, password, ..
            } => self.password(username.claimed(), password.claimed()).await,
            RequesterClaim::Assertion(one) => self.assertion(doc, one),
            RequesterClaim::Jwt(one) => self.jwt(one),
            RequesterClaim::Kerberos(one) => self.kerberos(one, tickets),
            RequesterClaim::IncompleteUsernameToken { .. } => {
                return Ok(None);
            }
        }
        .map(Some)
    }

    /// `connectionCertificate()`: the last credential asked, because the
    /// port asks every connection for a certificate without requiring one.
    /// One that verified and is refused is a fault in every mode, and never
    /// "nothing was presented".
    fn certificate(
        &self,
        connection: &dyn ConnectionCertificate,
    ) -> Checked<Option<Requester>> {
        let refuse = |code, why: String| {
            tracing::info!(
                "wstrust: the TLS client certificate on this connection was \
                 refused as the requester's credential: {why}"
            );
            Err(failed(
                code,
                format!(
                    "The TLS client certificate presented on this connection \
                     was refused: {why}"
                ),
            ))
        };
        if let Some(why) = connection.revoked() {
            let why = if why.is_empty() { "revoked" } else { &why };
            return refuse(
                codes::STS_WSTRUST_0034,
                format!("it was refused on revocation ({why})."),
            );
        }
        let holder = match connection.gate() {
            GateAnswer::Holder(holder) => holder,
            GateAnswer::NotACredential => return Ok(None),
            GateAnswer::StoredTwice(why) => {
                return refuse(codes::STS_WSTRUST_0039, format!("{why}."));
            }
            GateAnswer::NotStored(why) => {
                return refuse(codes::STS_WSTRUST_0038, format!("{why}."));
            }
            GateAnswer::NotAnIdentity(why) => {
                return refuse(codes::STS_WSTRUST_0035, format!("{why}."));
            }
        };
        let (kind, name) = (holder.kind(), &holder.name);
        if !connection.still_held(&holder) {
            return refuse(
                codes::STS_WSTRUST_0036,
                format!(
                    "it was issued to the {kind} \"{name}\", whose record no \
                     longer lists it."
                ),
            );
        }
        if !holder.is_application && self.directory.account_disabled(name) {
            return refuse(
                codes::STS_WSTRUST_0037,
                format!("it names \"{name}\", whose account is disabled."),
            );
        }
        let method = "a TLS client certificate";
        let mut out = Requester::new(name.clone(), Kind::Certificate, method);
        out.is_client = holder.is_application;
        out.certificate_serial = holder.serial_hex.clone();
        out.note = if holder.stored {
            format!(
                "The TLS client certificate on the connection verified, was \
                 not refused on revocation, and is from an outside \
                 certificate authority, stored in userCertificate on the \
                 {kind} \"{name}\" ({}).",
                holder.dn
            )
        } else {
            format!(
                "The TLS client certificate on the connection verified, was \
                 not refused on revocation, and was issued to the {kind} \
                 \"{name}\" by the \"{}\" Issuing CA of this realm.",
                holder.authority
            )
        };
        Ok(Some(out))
    }
}

const PASSWORD_BELIEVED: &str = "The password is not checked in development \
     mode, except for the reserved string \"invalid\".";
pub(crate) const KERBEROS_OFF: &str =
    "A Kerberos token is not accepted here: wstrust.acceptKerberos is off.";

/// A request's signature, accepted.
#[derive(Clone, Debug)]
pub struct SignedRequest {
    pub requester: Verified<Requester>,
    /// Whether it verified over the message with its ciphertext opened.
    over_opened: bool,
    /// What accepting it spent, to be given back with a fault.
    pub spent: Option<OneTimeValue>,
}

/// One reading's refusal, and what it spent before it.
struct Unaccepted {
    refusal: Refusal,
    spent: Option<OneTimeValue>,
    /// Whether the one-time values were asked. It is then the last reading:
    /// a value is spent once in a request.
    asked: bool,
}

/// A signature that was refused.
#[derive(Clone, Debug)]
pub struct NotSigned {
    pub refusal: Refusal,
    /// What the refused reading had spent, to be given back.
    pub spent: Option<OneTimeValue>,
}

/// A refusal of the signature itself.
fn unsigned(code: ErrorCode, why: impl fmt::Display) -> Refusal {
    failed(
        code,
        format!(
            "The WS-Security signature on this request was refused: {why}."
        ),
    )
}

/// The refusals reached only once a signature has verified.
const PAST_THE_DIGESTS: [ErrorCode; 7] = [
    codes::STS_WSTRUST_0046,
    codes::STS_WSTRUST_0047,
    codes::STS_WSTRUST_0048,
    codes::STS_WSTRUST_0049,
    codes::STS_WSTRUST_0050,
    codes::STS_WSTRUST_0051,
    codes::STS_WSTRUST_0052,
];

/// One document read for its signature (`messageSignature()`).
struct Reader<'a> {
    service: &'a Service<'a>,
    tickets: &'a Tickets,
}

type Reading<T> = Result<T, Unaccepted>;

impl From<Refusal> for Unaccepted {
    fn from(refusal: Refusal) -> Unaccepted {
        Unaccepted {
            refusal,
            spent: None,
            asked: false,
        }
    }
}

impl Reader<'_> {
    async fn read(
        &self,
        doc: &Document,
    ) -> Reading<Option<(Requester, Option<OneTimeValue>)>> {
        let xml = serialize_document(doc);
        let policy = &self.service.crypto.signatures;
        let reading = read_ws_security_signature(&xml, policy);
        if !reading.present {
            return Ok(None);
        }
        if !reading.ok {
            let mut refusal = unsigned(codes::STS_WSTRUST_0040, &reading.why);
            if reading.code == Some(codes::STS_KEYS_0163) {
                refusal.fault = TrustFault::AuthenticationBadElements;
            }
            return Err(refusal.into());
        }
        let reference = match reading.key_reference.as_ref() {
            Some(KeyReference::Kerberos { token_b64, .. }) => {
                let named = KerberosReference::Token(token_b64);
                return Ok(self.with_a_ticket(doc, &xml, &reading, named)?);
            }
            Some(KeyReference::KerberosId { key_identifier }) => {
                let named = KerberosReference::KeyIdentifier(key_identifier);
                return Ok(self.with_a_ticket(doc, &xml, &reading, named)?);
            }
            other => other,
        };
        let signers = self.service.signers;
        let certificate = match reference {
            Some(KeyReference::Token { cert_b64, .. }) => {
                Some(cert_b64.clone())
            }
            Some(other) => signers.issued(other),
            None => None,
        };
        let Some(certificate) = certificate.filter(|c| !c.is_empty()) else {
            let kind = reference.map_or("none", KeyReference::kind);
            return Err(unsigned(
                codes::STS_WSTRUST_0041,
                format!(
                    "its SecurityTokenReference ({kind}) names no certificate \
                     this realm's message-signing Issuing CA issued; a \
                     certificate stored on an entry is carried in a \
                     wsse:BinarySecurityToken"
                ),
            )
            .into());
        };
        let holder = signers.holder(&certificate);
        // One this realm issued answers for itself; in product one that is
        // nobody's is refused below by its own code.
        let named = holder.is_ok();
        let issued_here = holder.as_ref().is_ok_and(|h| !h.stored);
        if !issued_here && (named || !self.service.verifies) {
            if let Some((code, why)) = signers.untrusted(&certificate, named) {
                return Err(unsigned(code, why).into());
            }
        }
        if !self.service.verifies {
            return Ok(Some((self.believed(&certificate, holder.ok())?, None)));
        }
        let holder = holder.map_err(|(error, why)| {
            let code = match error {
                NoHolder::NotStored => codes::STS_WSTRUST_0043,
                NoHolder::StoredTwice => codes::STS_WSTRUST_0044,
                NoHolder::Other => codes::STS_WSTRUST_0042,
            };
            unsigned(code, why)
        })?;
        let verdict =
            verify_ws_security_signature(&xml, Some(&certificate), policy);
        if !verdict.ok {
            return Err(unsigned(codes::STS_WSTRUST_0045, verdict.why).into());
        }
        let expires = self.signed_parts(doc, &reading)?;
        self.accepted(&certificate, holder, &reading, expires)
            .await
            .map(Some)
    }

    /// Development's half: the certificate's holder, else the name in it.
    fn believed(
        &self,
        certificate: &str,
        holder: Option<Holder>,
    ) -> Checked<Requester> {
        let mapped = holder.is_some();
        let (name, is_client) = holder
            .map(|h| (h.name, h.is_application))
            .or_else(|| self.service.signers.stated_name(certificate))
            .filter(|(name, _)| !name.is_empty())
            .ok_or_else(|| {
                unsigned(
                    codes::STS_WSTRUST_0042,
                    "the certificate names nobody",
                )
            })?;
        let mut out = Requester::new(name, Kind::Signature, SIGNATURE);
        out.is_client = is_client;
        out.note = format!(
            "The WS-Security signature is not verified in development mode, \
             nor its Timestamp, replay or revocation; the certificate it \
             names is read and its holder ({}) believed.",
            if mapped { "mapped" } else { "its name" }
        );
        Ok(out)
    }

    /// `signedPartsProblem()`: the request is inside the signed Body, and
    /// the Timestamp is fresh. Answers when it expires, in milliseconds.
    fn signed_parts(
        &self,
        doc: &Document,
        reading: &WsSecurityReading,
    ) -> Checked<i64> {
        let outside = parts_outside_signed_body(doc);
        if !outside.is_empty() {
            return Err(unsigned(
                codes::STS_WSTRUST_0046,
                format!(
                    "the request carries {} outside the signed SOAP Body, \
                     and this service reads the request from the whole \
                     document",
                    outside.join(", ")
                ),
            ));
        }
        let stamp = reading.timestamp.clone().unwrap_or_default();
        let (now, skew) = (self.service.now_ms(), self.service.skew_ms());
        let (Some(created), Some(expires)) =
            (date_ms(&stamp.created), date_ms(&stamp.expires))
        else {
            return Err(unsigned(
                codes::STS_WSTRUST_0047,
                "its wsu:Timestamp does not carry a readable Created and \
                 Expires",
            ));
        };
        if created - skew > now {
            return Err(unsigned(
                codes::STS_WSTRUST_0047,
                format!(
                    "its wsu:Timestamp was Created at {}, ahead of this \
                     service's clock by more than oauth2.clockSkewS",
                    stamp.created
                ),
            ));
        }
        if expires + skew <= now {
            let why = format!("its wsu:Timestamp expired at {}", stamp.expires);
            let mut refusal = unsigned(codes::STS_WSTRUST_0048, why);
            refusal.fault = TrustFault::ExpiredData;
            return Err(refusal);
        }
        Ok(expires + skew)
    }

    /// Everything asked of a signature that verified: revocation, that it
    /// was not used before, and that its holder may sign in.
    async fn accepted(
        &self,
        certificate: &str,
        holder: Holder,
        reading: &WsSecurityReading,
        expires_at_ms: i64,
    ) -> Reading<(Requester, Option<OneTimeValue>)> {
        let service = self.service;
        let revoked = service.signers.revoked(certificate, &holder).await;
        if let Some(why) = revoked {
            let why = if why.is_empty() { "revoked" } else { &why };
            return Err(unsigned(
                codes::STS_WSTRUST_0049,
                format!("its certificate was refused on revocation ({why})"),
            )
            .into());
        }
        let thumbprint = service.signers.thumbprint(certificate);
        let value = OneTimeValue {
            format: "wss-message",
            used_for: "wstrust-requester",
            issuer: format!("sha256:{thumbprint}"),
            identifier: reading.signature_value.clone().unwrap_or_default(),
            expires_at_ms,
            subject: holder.name.clone(),
        };
        if let Err(not) = service.one_time.spend(&value).await {
            let refusal = match not {
                NotSpent::Replay => unsigned(
                    codes::STS_WSTRUST_0050,
                    "a request with this signature was already accepted; a \
                     signed request is accepted once",
                ),
                NotSpent::Store(why) => {
                    let mut refusal = unsigned(
                        codes::STS_WSTRUST_0051,
                        format!(
                            "the used-assertion history could not record it \
                             ({why}), so it cannot be shown to be new"
                        ),
                    );
                    refusal.fault = TrustFault::RequestFailed;
                    refusal
                }
            };
            return Err(Unaccepted {
                refusal,
                spent: None,
                asked: true,
            });
        }
        let (kind, name) = (holder.kind(), &holder.name);
        if !holder.is_application && service.directory.account_disabled(name) {
            let why = format!("it names \"{name}\", whose account is disabled");
            return Err(Unaccepted {
                refusal: unsigned(codes::STS_WSTRUST_0052, why),
                spent: Some(value),
                asked: true,
            });
        }
        let by = if holder.stored {
            format!(
                "an outside certificate stored in userCertificate on the \
                 {kind} \"{name}\" ({})",
                holder.dn
            )
        } else {
            format!(
                "a certificate this realm's message-signing Issuing CA \
                 issued to the {kind} \"{name}\""
            )
        };
        let mut out = Requester::new(name.clone(), Kind::Signature, SIGNATURE);
        out.is_client = holder.is_application;
        out.certificate_serial = holder.serial_hex.clone();
        out.note = format!(
            "The WS-Security signature over the SOAP Body and Timestamp \
             verified with {by}; its Timestamp was fresh, it was not refused \
             on revocation, and it had not been used before."
        );
        Ok((out, Some(value)))
    }

    /// `kerberosSignature()`: an HMAC with the key of a Kerberos token in
    /// this header (Kerberos Token Profile 1.1 section 3.2). The token was
    /// accepted once, and spent, which is the replay check. Every step is
    /// asked in both modes: the key is the acceptor's to establish.
    fn with_a_ticket(
        &self,
        doc: &Document,
        xml: &str,
        reading: &WsSecurityReading,
        named: KerberosReference<'_>,
    ) -> Checked<Option<(Requester, Option<OneTimeValue>)>> {
        let identifier = |token: &str| {
            self.service.signers.ticket_identifier(&node_base64(token))
        };
        let Some(token) = kerberos_token_named(doc, named, identifier) else {
            return Err(unsigned(
                codes::STS_WSTRUST_0069,
                "its KeyInfo names a Kerberos token this security header does \
                 not carry",
            ));
        };
        let mut out = self.service.kerberos(&token, self.tickets)?;
        let key: &[u8] = out
            .ticket
            .as_ref()
            .map_or(&[], |t| t.signing_key.as_slice());
        let policy = &self.service.crypto.signatures;
        let verdict = verify_ws_security_hmac(xml, key, policy);
        if !verdict.ok {
            return Err(unsigned(codes::STS_WSTRUST_0045, verdict.why));
        }
        self.signed_parts(doc, reading)?;
        out.method = "a WS-Security signature with a Kerberos token's \
             session key"
            .to_string();
        out.note.push_str(
            " The signature over the SOAP Body and Timestamp verified with \
             the token's session key.",
        );
        Ok(Some((out, None)))
    }
}

const SIGNATURE: &str = "a WS-Security message signature";

/// `signedReading()`: the request's signature, over the message as it
/// arrived or over its opened copy, whichever its header says was signed
/// (WS-Security 1.1 section 5.2), and the other only when the first does
/// not verify. `None` when the request is not signed. An accepted one is
/// marked on the request, which is then held to what it covers.
///
/// WHICH REFUSAL IS ANSWERED when neither verifies (#2594): the first,
/// unless it failed at its digests and the other got past them, when the
/// ciphertext is what was not signed; and where the ciphertext would not
/// open, the opening's own (#2046).
#[tracing::instrument(level = "debug", skip_all)]
pub async fn signed_request(
    request: &mut Arrival,
    service: &Service<'_>,
    tickets: &Tickets,
    keys: &dyn DecryptionKeys,
) -> Result<Option<SignedRequest>, NotSigned> {
    let reader = Reader { service, tickets };
    let opened = request
        .has_ciphertext()
        .then(|| request.opened_copy(keys, service.crypto))
        .transpose();
    let opened_first = request.decrypts_before_verifying();
    let (copy, sealed) = match &opened {
        Ok(copy) => (copy.as_ref(), None),
        Err(refusal) => (None, Some(refusal)),
    };
    let order: Vec<(&Arrival, bool)> = match copy {
        Some(copy) if opened_first => vec![(copy, true), (&*request, false)],
        Some(copy) => vec![(&*request, false), (copy, true)],
        None => vec![(&*request, false)],
    };
    let mut first: Option<Unaccepted> = None;
    let mut accepted = None;
    for (reading, over_opened) in order {
        match reader.read(reading.document()).await {
            Ok(None) => {}
            Ok(Some((requester, spent))) => {
                accepted = Some(SignedRequest {
                    requester: Verified::by_a_check(requester),
                    over_opened,
                    spent,
                });
                break;
            }
            Err(refused) => {
                let last = refused.asked;
                let code = refused.refusal.code;
                let supersedes = match &first {
                    None => true,
                    Some(f) => {
                        f.refusal.code == codes::STS_WSTRUST_0045
                            && PAST_THE_DIGESTS.contains(&code)
                    }
                };
                if supersedes {
                    first = Some(refused);
                }
                if last {
                    break;
                }
            }
        }
    }
    if let Some(accepted) = accepted {
        request.mark_signed(accepted.over_opened, service.crypto);
        return Ok(Some(accepted));
    }
    let Some(first) = first else {
        return Ok(None);
    };
    let refusal = sealed.cloned().unwrap_or(first.refusal);
    tracing::info!(
        "wstrust: the WS-Security signature on this request was refused as \
         the requester's credential ({}): {}",
        refusal.code,
        refusal.reason
    );
    Err(NotSigned {
        refusal,
        spent: first.spent,
    })
}

/// A requester whose credential was refused.
#[derive(Clone, Debug)]
pub struct NotIdentified {
    pub refusal: Refusal,
    /// The name its UsernameToken gave, for the record of the attempt.
    /// Nobody was authenticated by it.
    pub claimed_name: Option<String>,
}

/// `requesterCredential()`: the party that presented this request's
/// credential, or `None` when it presented none. `request` is the request
/// once opened, `signed` its accepted signature.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn requester(
    request: &Document,
    service: &Service<'_>,
    tickets: &Tickets,
    signed: Option<&SignedRequest>,
    connection: Option<&dyn ConnectionCertificate>,
) -> Result<Option<Verified<Requester>>, NotIdentified> {
    let claim = requester_claim(request);
    let refused = |refusal| NotIdentified {
        refusal,
        claimed_name: match &claim {
            Some(
                RequesterClaim::UsernameToken { username, .. }
                | RequesterClaim::IncompleteUsernameToken { username, .. },
            ) => Some(username.claimed().clone()).filter(|n| !n.is_empty()),
            _ => None,
        },
    };
    let message = service
        .message(request, claim.as_ref(), tickets)
        .await
        .map_err(refused)?;
    let out = match (signed, message) {
        (Some(signed), message) => {
            Some(both(&signed.requester, message).map_err(refused)?)
        }
        (None, Some(message)) => Some(message),
        (None, None) => match connection {
            Some(one) => service.certificate(one).map_err(refused)?,
            None => None,
        },
    };
    Ok(out.map(Verified::by_a_check))
}

/// `requesterSigned()`: the signature authenticates, and a credential
/// beside it, checked as it is alone, names the same party.
fn both(signed: &Requester, message: Option<Requester>) -> Checked<Requester> {
    let Some(message) = message else {
        return Ok(signed.clone());
    };
    let same = message.subject.to_lowercase() == signed.subject.to_lowercase()
        && message.is_client == signed.is_client;
    if !same {
        tracing::info!(
            "wstrust: a signed request also carried {} naming \"{}\", not the \
             signer \"{}\" ({}).",
            message.method,
            message.subject,
            signed.subject,
            codes::STS_WSTRUST_0053
        );
        return Err(failed(
            codes::STS_WSTRUST_0053,
            format!(
                "The request is signed by \"{}\" and also carries {} naming \
                 \"{}\"; both must name the same requester.",
                signed.subject, message.method, message.subject
            ),
        ));
    }
    let mut out = signed.clone();
    out.note = format!(
        "{} The request also carried {}, naming the same {}: {}",
        signed.note,
        message.method,
        if signed.is_client {
            "application"
        } else {
            "person"
        },
        message.note
    );
    out.method =
        format!("a WS-Security message signature, with {}", message.method);
    out.token_id = message.token_id;
    out.issuer = message.issuer;
    Ok(out)
}

/// Where a signature was accepted, the parts of the opened request outside
/// the signed Body (`outsideBody()`), which are refused before any setting
/// is read: anybody can encrypt to this realm's certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn opened_outside_body(
    opened: &Document,
    service: &Service<'_>,
    signed: Option<&SignedRequest>,
) -> Option<Refusal> {
    if signed.is_none() || !service.verifies {
        return None;
    }
    let outside = parts_outside_signed_body(opened);
    if outside.is_empty() {
        return None;
    }
    Some(unsigned(
        codes::STS_WSTRUST_0046,
        format!(
            "the request carries {} outside the signed SOAP Body once it is \
             decrypted",
            outside.join(", ")
        ),
    ))
}
