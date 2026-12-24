// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A KERBEROS TOKEN ISSUED (`ws-trust/wstrust.ts`, `issueKerberos()`, #658):
//! an AP-REQ whose ticket this realm's KDC mints for the subject, to the
//! Kerberos service the AppliesTo's application is.
//!
//! * Its key is the proof token, a `wst:BinarySecret`, sent only over TLS.
//! * The parties that acted are the ticket's transited services, least to
//!   most recent, each by its SPN and realm where it has one.
//! * `wst:Delegatable` asks for a forwarded TGT inside, which goes only to a
//!   target trusted for unconstrained delegation and only for a subject who
//!   may be delegated.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use sts_core::errors::{codes, ErrorCode};

use crate::credential::{Delegate, KerberosClaim};
use crate::model::{attributes, children, relative, term};
use crate::request::Rst;
use crate::soap::{Refusal, TrustFault};
use crate::verification::{Pending, Service, Ticket};

/// A Kerberos service: its SPN, and that SPN's realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub spn: String,
    pub realm: String,
}

/// What the KDC is asked for.
#[derive(Clone, PartialEq, Eq)]
pub struct TicketOrder<'a> {
    /// The ValueType asked for.
    pub token_type: &'a str,
    pub subject: String,
    /// The subject's Kerberos realm; `None` for this one's.
    pub subject_realm: Option<String>,
    pub target: Principal,
    pub transited: Vec<String>,
    pub forwardable: bool,
    /// Whether a TGT goes inside (`wst:Delegatable`).
    pub forward_tgt: bool,
    /// The PAC another realm's KDC wrote about the subject.
    pub carried_pac: Option<&'a [u8]>,
    /// `None` for the KDC's own.
    pub lifetime_seconds: Option<i64>,
}

/// A token the KDC made.
#[derive(Clone)]
pub struct MintedTicket {
    /// The AP-REQ, in base64.
    pub token: String,
    pub key_identifier: String,
    /// The Authenticator's subkey, which the holder uses the token with.
    pub proof_key: Vec<u8>,
    /// That key's enctype.
    pub etype: i64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub service_principal: String,
}

impl std::fmt::Debug for MintedTicket {
    /// The token and its key are not shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedTicket")
            .field("service_principal", &self.service_principal)
            .finish_non_exhaustive()
    }
}

/// This realm's KDC.
pub trait Kdc: Send + Sync {
    /// Whether a subject may never be delegated. `realm` is where the
    /// subject is, else the target's.
    fn protected(&self, components: &[&str], realm: &str) -> bool;
    /// Mints the ticket and the AP-REQ around it: CPU work (D22). The
    /// refusal is a sentence.
    fn issue<'a>(
        &'a self,
        order: TicketOrder<'a>,
    ) -> Pending<'a, Result<MintedTicket, String>>;
}

/// `servicePrincipalOf()` for a name: `SPN@REALM`.
fn principal_named(name: &str) -> Option<Principal> {
    let (spn, realm) = name.split_once('@')?;
    let (class, host) = spn.split_once('/')?;
    let written = |s: &str| {
        !s.is_empty() && !s.contains('@') && !s.contains(char::is_whitespace)
    };
    (written(class) && written(host) && written(realm)).then(|| Principal {
        spn: spn.to_string(),
        realm: realm.to_string(),
    })
}

/// The answer's parts for a Kerberos token.
#[derive(Clone)]
pub(crate) struct KerberosToken {
    pub xml: String,
    /// The `wst:RequestedProofToken`.
    pub proof: String,
    pub key_identifier: String,
    pub created: String,
    pub expires: String,
    pub service_principal: String,
}

/// Who and what a ticket is for.
pub(crate) struct Wanted<'a> {
    pub rst: &'a Rst,
    pub subject: &'a str,
    /// The ticket the subject was named by, if one was.
    pub presented: Option<&'a Ticket>,
    pub delegates: &'a [Delegate],
    pub application: &'a str,
    pub minutes: i64,
    pub over_tls: bool,
}

fn refused(
    code: ErrorCode,
    fault: TrustFault,
    why: impl Into<String>,
) -> Refusal {
    let why = why.into();
    tracing::info!("wstrust: refused a Kerberos token — {why}");
    Refusal::refused(code, fault, why)
}

/// `issueKerberos()`. `kdc` is `None` while `wstrust.issueKerberos` is off.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn issue(
    wanted: &Wanted<'_>,
    service: &Service<'_>,
    kdc: Option<&dyn Kdc>,
) -> Result<KerberosToken, Refusal> {
    let Some(kdc) = kdc else {
        return Err(refused(
            codes::STS_WSTRUST_0062,
            TrustFault::BadRequest,
            "Kerberos tokens are not issued here: wstrust.issueKerberos is \
             off.",
        ));
    };
    if !wanted.over_tls {
        return Err(refused(
            codes::STS_WSTRUST_0063,
            TrustFault::InvalidRequest,
            "A Kerberos token is answered with its session key as the proof \
             token, which is sent only over TLS; this request arrived \
             without it.",
        ));
    }
    let audience = wanted.rst.audience();
    let application = service.application(wanted.application);
    let principal = |of: &crate::verification::Application| {
        let (spn, realm) = of.service_principal.clone()?;
        Some(Principal { spn, realm })
    };
    let target = application
        .as_ref()
        .and_then(principal)
        .or_else(|| principal_named(audience))
        .ok_or_else(|| {
            refused(
                codes::STS_WSTRUST_0064,
                TrustFault::BadRequest,
                format!(
                    "The AppliesTo \"{audience}\" is not a Kerberos service: \
                     no application registered for it has an SPN@REALM \
                     identifier or a krb5ServicePrincipalName."
                ),
            )
        })?;
    // Whom it is for: a client of another realm keeps that realm and the PAC
    // its own KDC wrote; an application is its own SPN; anybody else is a
    // person of this realm.
    let foreign = wanted.presented.filter(|t| !t.own_realm);
    let (subject, realm, pac) = if let Some(ticket) = foreign {
        let realm = Some(ticket.realm.clone());
        (ticket.components.join("/"), realm, ticket.pac.as_deref())
    } else if let Some(own) = service
        .application(wanted.subject)
        .as_ref()
        .and_then(principal)
    {
        (own.spn, Some(own.realm), None)
    } else {
        (wanted.subject.to_string(), None, None)
    };
    let realm = realm.filter(|r| !r.is_empty());
    let delegatable = wanted.rst.delegatable;
    if delegatable {
        let trusted = application
            .as_ref()
            .is_some_and(|a| a.trusted_for_delegation);
        let components: Vec<&str> = subject.split('/').collect();
        let its_realm = realm.as_deref().unwrap_or(&target.realm);
        if !trusted || kdc.protected(&components, its_realm) {
            let why = if trusted {
                format!("{} may not be delegated", wanted.subject)
            } else {
                "the AppliesTo's application is not trusted for unconstrained \
                 delegation (krb5TrustedForDelegation)"
                    .to_string()
            };
            return Err(refused(
                codes::STS_WSTRUST_0065,
                TrustFault::RequestFailed,
                format!(
                    "wst:Delegatable asked for a forwarded TGT inside the \
                     token, and {why}."
                ),
            ));
        }
    }
    let transited = wanted.delegates.iter().map(|one| {
        match service.application(&one.name_id) {
            None => one.name_id.clone(),
            Some(app) => principal(&app)
                .map(|p| format!("{}@{}", p.spn, p.realm))
                .unwrap_or(app.identifier),
        }
    });
    let token_type = crate::xml_format::js_trim(&wanted.rst.token_type_asked);
    let order = TicketOrder {
        token_type,
        subject,
        subject_realm: realm,
        target,
        transited: transited.collect(),
        forwardable: wanted.rst.forwardable,
        forward_tgt: delegatable,
        carried_pac: pac,
        lifetime_seconds: Some(wanted.minutes * 60),
    };
    let minted = kdc.issue(order).await.map_err(|why| {
        refused(
            codes::STS_WSTRUST_0066,
            TrustFault::RequestFailed,
            format!("The Kerberos ticket could not be issued: {why}."),
        )
    })?;
    // The element's own id, which nothing outside the answer names.
    let id = sts_crypto::random::random_uuid().map_err(|e| {
        refused(
            codes::STS_WSTRUST_0066,
            TrustFault::RequestFailed,
            format!("The Kerberos ticket could not be issued: {e}."),
        )
    })?;
    Ok(answered(&minted, token_type, &id, &wanted.rst.trust_ns))
}

fn answered(
    minted: &MintedTicket,
    token_type: &str,
    id: &str,
    trust_ns: &str,
) -> KerberosToken {
    let iso =
        |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let id = format!("krb5-{id}");
    let named = attributes(
        "wsse.BinarySecurityToken",
        &[
            ("id", &id),
            ("valueType", token_type),
            ("encodingType", crate::answer::BASE64),
        ],
    );
    let secret = format!(
        "<wst:BinarySecret{}>{}</wst:BinarySecret>",
        attributes(
            "wst.BinarySecret",
            &[("type", &relative("wst.keyType", "symmetricKey", trust_ns))]
        ),
        STANDARD.encode(&minted.proof_key)
    );
    KerberosToken {
        xml: format!(
            "<wsse:BinarySecurityToken xmlns:wsse=\"{}\" xmlns:wsu=\"{}\"\
             {named}>{}</wsse:BinarySecurityToken>",
            term("wsse.namespace", "secext"),
            term("wsse.namespace", "utility"),
            minted.token
        ),
        proof: format!(
            "<wst:RequestedProofToken>{}</wst:RequestedProofToken>",
            children("wst.RequestedProofToken", &[("binarySecret", &secret)])
        ),
        key_identifier: minted.key_identifier.clone(),
        created: iso(minted.created),
        expires: iso(minted.expires),
        service_principal: minted.service_principal.clone(),
    }
}

/// The verdict a Validate gives on a Kerberos token.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn validity(
    claim: &KerberosClaim,
    tickets: &crate::verification::Tickets,
) -> Option<Result<(), String>> {
    let verdict = tickets.verdict(claim)?;
    Some(verdict.as_ref().map(|_| ()).map_err(Clone::clone))
}
