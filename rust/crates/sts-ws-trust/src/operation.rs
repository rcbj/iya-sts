// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /sts` (`ws-trust/wstrust.ts`, `handleRst()`): one request decided
//! and answered, for the four operations.
//!
//! THE ORDER IS THE RULE. The Kerberos tokens are accepted and the signature
//! is read over the message as it arrived; the ciphertext is opened and held
//! to the signature; the application must be a registered one; the requester
//! is authenticated, for every operation; and only then is the operation
//! looked at. A token is minted once every policy has allowed it, the answer
//! is protected as its application asks, and what happened is recorded once
//! there is an answer to send.
//!
//! NOTHING IS WRITTEN HERE. [`answer`] holds no state and answers what is to
//! be recorded beside the message, so that the caller writes it as one unit
//! of work (D17). What must be atomic across requests is one operation of a
//! trait each: a ticket accepted, a signed message spent, a password tried.
//! So any number of requests are answered at once.
//!
//! CPU work (D22): the caller runs it off the request threads.

use sts_core::errors::{codes, ErrorCode};

use crate::answer::{
    cancelled, issued, validated, IssuedToken, TokenReference,
};
use crate::credential::{is_kerberos_type, renew_target_name};
use crate::decryption_key::DecryptionKeys;
use crate::delegation::{
    self, delegated, held_by, Act, Allowed, Artifact, Delegated,
    DelegationPolicy,
};
use crate::encryption::{beyond_policy, Arrival, RecipientTrust};
use crate::integrity::{hold_request, protect};
use crate::model::term;
use crate::protection::{Applications, Protection};
use crate::request::{
    parse, token_type_issued, validate_target, Operation, Rst, ValidateTarget,
};
use crate::soap::{
    receiver_fault, trust_ns_of, Refusal, SoapVersion, TrustFault,
};
use crate::ticket::{self, Kdc, KerberosToken, Wanted};
use crate::token::{
    Built, Claims, JwtSigner, Mint, RealmSigner, ServiceFailure, TokenOrder,
};
use crate::verification::{
    opened_outside_body, requester, signed_request, ConnectionCertificate,
    KerberosAcceptor, OneTimeValue, Requester, Service, SignedRequest, Tickets,
    Verified,
};
use crate::xml_format::js_trim;

/// The settings of the answers, read once for a request.
#[derive(Clone, Copy, Debug)]
pub struct IssueSettings {
    /// `mode.issuesToUnregisteredApplications()`.
    pub issues_to_unregistered: bool,
    /// `wstrust.tokenLifetimeMin`.
    pub token_lifetime_min: i64,
    /// `wstrust.maxTokenLifetimeMin`.
    pub max_token_lifetime_min: i64,
    /// `saml.clockSkewS`.
    pub assertion_skew_s: f64,
    /// Whether a client's subject is `urn:sts:client:<id>` (RFC 9700 mode).
    pub client_subjects_namespaced: bool,
    /// `mode.hidesFailureDetail()`.
    pub hides_failure_detail: bool,
}

/// What the issuance policy is asked: may this subject have a token for
/// this application?
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueQuestion<'a> {
    pub application: &'a str,
    pub subject: &'a str,
    /// Whether the subject is somebody, and not a request that presented
    /// nothing.
    pub authenticated: bool,
    /// Whether the subject is known to be an application.
    pub is_client: bool,
    /// The requester acting for them, in a delegation.
    pub actor: Option<&'a str>,
    /// The person this request signs in, whose sign-in has a risk of its
    /// own; `None` for a delegation, an application and nobody.
    pub signs_in: Option<&'a SignIn>,
}

/// The issuance policy's no.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotAllowed {
    pub why: String,
    /// Whether it is because the realm is being retired
    /// (`STS-CORE-0121`).
    pub retiring: bool,
}

/// The policies asked of every token.
pub trait IssuancePolicy: Send + Sync {
    /// Whether an application was registered ahead of time, and not only
    /// seen (#494).
    fn registered(&self, identifier: &str) -> bool;
    fn may_issue(&self, question: &IssueQuestion<'_>)
        -> Result<(), NotAllowed>;
    /// Why the subject cannot be issued a token without a browser: the
    /// application needs a dynamic role they choose at the sign-in screen.
    fn needs_a_role(&self, subject: &str, application: &str) -> Option<String>;
}

/// What a request is answered with: the realm's settings, keys, policies and
/// stores. All of it is shared and read-only.
#[derive(Clone, Copy)]
pub struct Exchange<'a> {
    pub service: Service<'a>,
    pub settings: IssueSettings,
    pub applications: &'a dyn Applications,
    pub decryption_keys: &'a dyn DecryptionKeys,
    pub recipient_trust: &'a dyn RecipientTrust,
    pub policy: &'a dyn IssuancePolicy,
    pub delegation: &'a dyn DelegationPolicy,
    pub claims: &'a dyn Claims,
    pub signer: RealmSigner<'a>,
    pub jwt: JwtSigner<'a>,
    /// `None` while `wstrust.acceptKerberos` is off.
    pub acceptor: Option<&'a dyn KerberosAcceptor>,
    /// `None` while `wstrust.issueKerberos` is off.
    pub kdc: Option<&'a dyn Kdc>,
    /// The client certificate the handshake verified; `None` for none, or
    /// while `wstrust.acceptClientCertificate` is off.
    pub connection: Option<&'a dyn ConnectionCertificate>,
    /// Whether the request arrived over TLS.
    pub over_tls: bool,
}

/// What happened, for the caller to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// Somebody authenticated.
    Authenticated {
        name: String,
        is_client: bool,
        method: String,
        note: String,
        /// The AppliesTo as it was asked.
        application: String,
    },
    /// A UsernameToken was refused. Nobody was authenticated: the name is
    /// what was typed.
    Refused {
        name: String,
        code: ErrorCode,
        fault: TrustFault,
        application: String,
    },
    /// A token was issued for this AppliesTo.
    Sighting {
        applies_to: String,
        /// Whether the token was a SAML 2.0 assertion, whose audience is a
        /// service provider.
        saml2: bool,
        subject: String,
    },
    /// Somebody acted for somebody, or was refused it.
    Act(Box<Act>),
    /// A SAML assertion was made (`stats.recordAssertion()`, which Node's
    /// two builders call for WS-Trust as for every other family).
    Assertion {
        /// `2.0` or `1.1`.
        version: &'static str,
        id: String,
        subject: String,
        audience: String,
        expires_at_ms: i64,
    },
}

/// The person a token was issued to, who is signed in by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIn {
    pub username: String,
    /// `WS-Trust issue` or `WS-Trust renew`.
    pub via: String,
    pub amr: Vec<String>,
}

/// The answer to one request.
#[derive(Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: u16,
    pub version: SoapVersion,
    pub body: String,
    /// For the audit row and the log; never in the answer. A Validate's
    /// status of invalid has one in a 200.
    pub code: Option<ErrorCode>,
    /// In the order they happened.
    pub records: Vec<Record>,
    pub sign_in: Option<SignIn>,
}

impl std::fmt::Debug for Outcome {
    /// The body holds a token and is not shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outcome")
            .field("status", &self.status)
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

/// Why a request was not answered as it asked.
enum Stopped {
    /// A fault, in this version and trust namespace.
    Refused(Refusal, SoapVersion, String),
    Failed(ServiceFailure),
}

/// A request read, opened and held to its protection.
struct Read {
    arrival: Arrival,
    protection: Protection,
    rst: Rst,
    version: SoapVersion,
}

impl Read {
    fn refuse(&self, refusal: Refusal) -> Stopped {
        Stopped::Refused(refusal, self.version, self.rst.trust_ns.clone())
    }
}

/// Who a token is about, and who asked.
struct Parties<'a> {
    requester: Option<&'a Verified<Requester>>,
    /// Whom the requester acts for, where that is the subject.
    acts: Option<&'a Allowed<'a>>,
    subject: String,
    is_client: bool,
}

impl Parties<'_> {
    /// An application is signed in nowhere, whatever it presented, and
    /// neither is a subject who presented nothing.
    fn signs_in(&self, operation: &Operation) -> Option<SignIn> {
        self.requester
            .filter(|r| !r.is_client && self.acts.is_none())
            .map(|r| SignIn {
                username: r.subject.clone(),
                via: format!("WS-Trust {}", operation.name()),
                amr: r.amr(),
            })
    }
}

/// Success, before the caller's view of it.
struct Answered {
    body: String,
    code: Option<ErrorCode>,
    sign_in: Option<SignIn>,
}

/// In product a request that presented nothing is refused, for every
/// operation.
fn nobody() -> Refusal {
    Refusal::refused(
        codes::STS_WSTRUST_0010,
        TrustFault::FailedAuthentication,
        "No credential was presented. In product mode every WS-Trust \
                 operation requires one in the wsse:Security header — a \
                 WS-Security UsernameToken verified against the directory, a \
                 SAML assertion or JWT this security token service issued, \
                 or a WS-Security signature over the request — or a TLS \
                 client certificate this realm issued on the connection.",
    )
}

const ANONYMOUS: &str = "anonymous";

/// Answers one request. A signed message is spent only by a request that is
/// answered: one refused gives its value back, and one abandoned does not.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn answer(
    body: &str,
    content_type: &str,
    exchange: &Exchange<'_>,
) -> Outcome {
    let mut records = Vec::new();
    let mut spent = None;
    let decided = exchange
        .decide(body, content_type, &mut records, &mut spent)
        .await;
    match decided {
        Ok((version, done)) => Outcome {
            status: 200,
            version,
            body: done.body,
            code: done.code,
            records,
            sign_in: done.sign_in,
        },
        Err(stopped) => {
            if let Some(value) = &spent {
                exchange.service.one_time.release(value).await;
            }
            let (status, version, code, body) = match stopped {
                Stopped::Refused(refusal, version, trust_ns) => (
                    refusal.status,
                    version,
                    refusal.code,
                    refusal.body(version, &trust_ns),
                ),
                Stopped::Failed(failure) => {
                    let version = SoapVersion::detect(None, content_type);
                    let hides = exchange.settings.hides_failure_detail;
                    let body = receiver_fault(version, &failure.why, hides);
                    (500, version, failure.code, body)
                }
            };
            Outcome {
                status,
                version,
                body,
                code: Some(code),
                records,
                sign_in: None,
            }
        }
    }
}

impl Exchange<'_> {
    async fn decide(
        &self,
        body: &str,
        content_type: &str,
        records: &mut Vec<Record>,
        spent: &mut Option<OneTimeValue>,
    ) -> Result<(SoapVersion, Answered), Stopped> {
        let doc = parse(body).map_err(|why| {
            let version = SoapVersion::detect(None, content_type);
            let refusal = Refusal::malformed(&why);
            Stopped::Refused(refusal, version, trust_ns_of(None))
        })?;
        let tickets = Tickets::accept(&doc, self.acceptor).await;
        let (read, signed) =
            self.read(doc, content_type, &tickets, spent).await?;
        let done = self.operate(&read, &tickets, signed, records).await?;
        Ok((read.version, done))
    }

    /// The signature read, the ciphertext opened, and both held to what the
    /// application requires.
    async fn read(
        &self,
        doc: sts_xml::dom::Document,
        content_type: &str,
        tickets: &Tickets,
        spent: &mut Option<OneTimeValue>,
    ) -> Result<(Read, Option<SignedRequest>), Stopped> {
        let service = &self.service;
        let early = SoapVersion::detect(Some(&doc), content_type);
        let early_ns = trust_ns_of(Some(&doc));
        let mut arrival = Arrival::new(doc);
        let signed = signed_request(
            &mut arrival,
            service,
            tickets,
            self.decryption_keys,
        )
        .await;
        let signed = match signed {
            Ok(signed) => signed,
            Err(not) => {
                *spent = not.spent;
                return Err(Stopped::Refused(not.refusal, early, early_ns));
            }
        };
        *spent = signed.as_ref().and_then(|one| one.spent.clone());
        let protection = arrival
            .open(
                self.applications,
                self.decryption_keys,
                service.crypto,
                |opened| opened_outside_body(opened, service, signed.as_ref()),
            )
            .map_err(|refusal| {
                let outside = refusal.code == codes::STS_WSTRUST_0046;
                let ns = if outside {
                    early_ns.clone()
                } else {
                    trust_ns_of(Some(arrival.document()))
                };
                Stopped::Refused(refusal, early, ns)
            })?;
        hold_request(&arrival, &protection, service.crypto)
            .map_err(|refusal| Stopped::Refused(refusal, early, early_ns))?;
        let doc = arrival.document();
        let version = SoapVersion::detect(Some(doc), content_type);
        let rst = Rst::read(doc);
        let read = Read {
            arrival,
            protection,
            rst,
            version,
        };
        Ok((read, signed))
    }

    async fn operate(
        &self,
        read: &Read,
        tickets: &Tickets,
        signed: Option<SignedRequest>,
        records: &mut Vec<Record>,
    ) -> Result<Answered, Stopped> {
        let refuse = |refusal| read.refuse(refusal);
        let doc = read.arrival.document();
        let rst = &read.rst;
        beyond_policy(doc, &read.protection, self.service.crypto)
            .map_err(refuse)?;
        if let Some(refusal) = self.unregistered(rst) {
            return Err(refuse(refusal));
        }
        let who = self
            .authenticate(read, tickets, signed.as_ref(), records)
            .await
            .map_err(refuse)?;
        let whom = delegated(doc, &self.service, tickets).map_err(refuse)?;
        let source = match &whom {
            Some(whom) => held_by(whom, who.as_ref(), &self.service),
            None if who.is_none() && self.service.verifies => Err(nobody()),
            None => Ok(Vec::new()),
        }
        .map_err(refuse)?;
        if let Some(refusal) = rst.refusal(doc) {
            return Err(refuse(refusal));
        }
        match rst.operation {
            Operation::Validate => {
                return self.validate(read, tickets).await;
            }
            Operation::Cancel => {
                let clear = cancelled(read.version, &rst.trust_ns);
                return Ok(Answered {
                    body: self.protected(read, clear).await?,
                    code: None,
                    sign_in: None,
                });
            }
            _ => {}
        }
        let acts = match &whom {
            Some(whom) => {
                Some(self.act(read, whom, &source, who.as_ref(), records)?)
            }
            None => None,
        };
        let parties = self.parties(read, who.as_ref(), acts.as_ref());
        self.allowed(read, &parties)?;
        self.issue(read, &parties, records).await
    }

    /// The delegation decided. A refused act is recorded, and so is a subject
    /// somebody was allowed to act for.
    fn act<'a>(
        &self,
        read: &Read,
        whom: &'a Verified<Delegated>,
        source: &[String],
        who: Option<&Verified<Requester>>,
        records: &mut Vec<Record>,
    ) -> Result<Allowed<'a>, Stopped> {
        if whom.both {
            return Err(read.refuse(Refusal::refused(
                codes::STS_WSTRUST_0025,
                TrustFault::InvalidRequest,
                "The request carries both <wst:OnBehalfOf> (impersonation) \
                 and <wst14:ActAs> (delegation); send one.",
            )));
        }
        let requester = who.map(|r| &**r);
        let audience = read.rst.audience();
        let allowed = delegation::decide(
            whom,
            source,
            requester,
            &self.mint().actor_names(requester),
            audience,
            self.delegation,
            self.service.now,
        )
        .map_err(|(refusal, act)| {
            records.push(Record::Act(act));
            read.refuse(refusal)
        })?;
        self.met(
            Record::Authenticated {
                name: whom.subject.clone(),
                is_client: false,
                method: "OnBehalfOf / ActAs (delegated)".to_string(),
                note:
                    "The requester named this subject; the subject presented \
                   nothing. The delegation policy allowed the requester to \
                   act for them, or — in development — said it would have \
                   refused and was not enforced (#108, #186)."
                        .to_string(),
                application: audience.to_string(),
            },
            records,
        );
        Ok(allowed)
    }

    /// Somebody was met, which the directory is told before it is asked for
    /// their subject.
    fn met(&self, record: Record, records: &mut Vec<Record>) {
        self.service.directory.met(&record);
        records.push(record);
    }

    fn mint(&self) -> Mint<'_> {
        Mint {
            service: &self.service,
            claims: self.claims,
            signer: self.signer,
            jwt: self.jwt,
            namespaced: self.settings.client_subjects_namespaced,
            assertion_skew_s: self.settings.assertion_skew_s,
        }
    }

    /// `unregisteredApplication()` (#496): in product a token is issued only
    /// for an application registered ahead of time, or for this service
    /// itself, and never without an audience.
    fn unregistered(&self, rst: &Rst) -> Option<Refusal> {
        if !rst.operation.issues() || self.settings.issues_to_unregistered {
            return None;
        }
        let wanted = js_trim(rst.audience());
        if wanted.is_empty() {
            let stated = if rst.applies_to.is_some() {
                "an empty"
            } else {
                "no"
            };
            return Some(Refusal::refused(
                codes::STS_WSTRUST_0031,
                TrustFault::InvalidRequest,
                format!(
                    "The request carries {stated} <wsp:AppliesTo>, so it \
                     names no application a token could be issued for. In \
                     product mode a token is issued only for a registered \
                     application, and never without an audience."
                ),
            ));
        }
        let identifier = self.service.application_at(wanted);
        let registered =
            !identifier.is_empty() && self.policy.registered(&identifier);
        if registered || self.service.own_audiences().contains(&wanted) {
            return None;
        }
        tracing::info!(
            "wstrust: refused an RST in product mode — the AppliesTo \
             \"{wanted}\" is not a registered application."
        );
        Some(Refusal::refused(
            codes::STS_WSTRUST_0030,
            TrustFault::InvalidScope,
            format!(
                "The AppliesTo \"{wanted}\" is not a registered application \
                 in this realm. In product mode a token is issued only for \
                 an application registered ahead of time (the console, \
                 /admin-api, RFC 7591 or an LDAP add under \
                 ou=applications); one that was only seen is not registered."
            ),
        ))
    }

    /// `authenticate()`: the requester, for every operation; `None` for one
    /// that presented nothing.
    async fn authenticate(
        &self,
        read: &Read,
        tickets: &Tickets,
        signed: Option<&SignedRequest>,
        records: &mut Vec<Record>,
    ) -> Result<Option<Verified<Requester>>, Refusal> {
        let application = read.rst.audience().to_string();
        let who = requester(
            read.arrival.document(),
            &self.service,
            tickets,
            signed,
            self.connection,
        )
        .await
        .map_err(|not| {
            if let Some(name) = not.claimed_name {
                records.push(Record::Refused {
                    name,
                    code: not.refusal.code,
                    fault: not.refusal.fault,
                    application: application.clone(),
                });
            }
            not.refusal
        })?;
        if let Some(who) = &who {
            self.met(
                Record::Authenticated {
                    name: who.subject.clone(),
                    is_client: who.is_client,
                    method: who.method.clone(),
                    note: who.note.clone(),
                    application,
                },
                records,
            );
        }
        Ok(who)
    }

    /// Whom the token is about: whoever the requester acts for, else the
    /// requester, or, for a request that
    /// presented nothing, whoever a RenewTarget names, else nobody.
    fn parties<'a>(
        &self,
        read: &Read,
        who: Option<&'a Verified<Requester>>,
        acts: Option<&'a Allowed<'a>>,
    ) -> Parties<'a> {
        if let Some(allowed) = acts {
            return Parties {
                requester: who,
                acts,
                subject: allowed.delegated.subject.clone(),
                is_client: allowed.delegated.is_client,
            };
        }
        if let Some(who) = who {
            return Parties {
                requester: Some(who),
                acts: None,
                subject: who.subject.clone(),
                is_client: who.is_client,
            };
        }
        let mut subject = String::new();
        if read.rst.operation == Operation::Renew {
            let named = renew_target_name(read.arrival.document());
            subject.clone_from(named.claimed());
        }
        if subject.is_empty() {
            subject = ANONYMOUS.to_string();
        }
        Parties {
            requester: None,
            acts: None,
            subject,
            is_client: false,
        }
    }

    /// The policies asked of every token, once its subject is known.
    fn allowed(
        &self,
        read: &Read,
        parties: &Parties<'_>,
    ) -> Result<(), Stopped> {
        let audience = read.rst.audience();
        let subject = parties.subject.as_str();
        let somebody = parties.requester.is_some()
            || parties.acts.is_some()
            || subject != ANONYMOUS;
        let refused = |status, code, why: String| {
            tracing::info!(
                "wstrust: a token for \"{subject}\" to \"{audience}\" was \
                 refused. {why}"
            );
            let fault = TrustFault::RequestFailed;
            let mut refusal = Refusal::refused(code, fault, why);
            refusal.status = status;
            Err(read.refuse(refusal))
        };
        let signs_in = parties.signs_in(&read.rst.operation);
        let question = IssueQuestion {
            application: audience,
            subject,
            authenticated: somebody,
            is_client: parties.is_client,
            actor: parties
                .acts
                .and(parties.requester)
                .map(|r| r.subject.as_str()),
            signs_in: signs_in.as_ref(),
        };
        if let Err(no) = self.policy.may_issue(&question) {
            let code = if no.retiring {
                codes::STS_CORE_0121
            } else {
                codes::STS_WSTRUST_0011
            };
            return refused(403, code, no.why);
        }
        if somebody {
            if let Some(why) = self.policy.needs_a_role(subject, audience) {
                return refused(403, codes::STS_XACML_0332, why);
            }
        }
        let jwt = !is_kerberos_type(&read.rst.token_type_asked)
            && token_type_issued(&read.rst.token_type_asked)
                == term("wst.tokenType", "jwt");
        let service = &self.service;
        if jwt
            && somebody
            && !parties.is_client
            && service.directory.answers()
            && service.directory.subject_of(subject).is_none()
            && service.application_named_by(subject).is_empty()
        {
            return refused(
                400,
                codes::STS_WSTRUST_0017,
                format!(
                    "There is no directory entry for \"{subject}\", so no \
                     JWT can be issued about them."
                ),
            );
        }
        Ok(())
    }

    /// An answer as its application asks for it: signed, encrypted, both or
    /// neither.
    async fn protected(
        &self,
        read: &Read,
        clear: String,
    ) -> Result<String, Stopped> {
        protect(
            clear,
            &read.arrival,
            &read.protection,
            &self.signer.of_answers(),
            self.recipient_trust,
            self.service.crypto,
            self.service.now,
        )
        .await
        .map_err(|refusal| read.refuse(refusal))
    }

    async fn validate(
        &self,
        read: &Read,
        tickets: &Tickets,
    ) -> Result<Answered, Stopped> {
        let target = validate_target(read.arrival.document());
        let verdict = match &target {
            ValidateTarget::Kerberos(claim) => ticket::validity(claim, tickets),
            _ => None,
        };
        let verdict = verdict
            .as_ref()
            .map(|v| v.as_ref().copied().map_err(|e| e.as_str()));
        let found = target.validity(verdict);
        let clear = validated(
            read.version,
            &read.rst.trust_ns,
            found.valid,
            &found.reason,
        );
        Ok(Answered {
            body: self.protected(read, clear).await?,
            code: found.code,
            sign_in: None,
        })
    }

    /// The token minted, answered and recorded (`finishIssue()`).
    async fn issue(
        &self,
        read: &Read,
        parties: &Parties<'_>,
        records: &mut Vec<Record>,
    ) -> Result<Answered, Stopped> {
        let rst = &read.rst;
        let audience = rst.audience();
        let settings = &self.settings;
        let minutes = rst
            .lifetime(
                settings.token_lifetime_min,
                settings.max_token_lifetime_min,
            )
            .minutes;
        let application = self.service.application_at(audience);
        let requester = parties.requester.map(|r| &**r);
        // Whoever the token is about presented a ticket: the requester's own,
        // or the one they delegate with.
        let ticket = match parties.acts {
            Some(allowed) => allowed.delegated.ticket.as_deref(),
            None => requester.and_then(|r| r.ticket.as_deref()),
        };
        let delegates = parties.acts.map_or(&[][..], |a| &a.delegates);
        let minted = if is_kerberos_type(&rst.token_type_asked) {
            let wanted = Wanted {
                rst,
                subject: &parties.subject,
                presented: ticket,
                delegates,
                application: &application,
                minutes,
                over_tls: self.over_tls,
            };
            let got = ticket::issue(&wanted, &self.service, self.kdc).await;
            Minted::Kerberos(got.map_err(|refusal| read.refuse(refusal))?)
        } else {
            let token_type = token_type_issued(&rst.token_type_asked);
            let order = TokenOrder {
                token_type,
                subject: &parties.subject,
                subject_is_client: parties.is_client,
                audience,
                application: &application,
                minutes,
                authenticated: requester.filter(|_| parties.acts.is_none()),
                delegates,
                requester: requester.map_or("", |r| r.subject.as_str()),
            };
            let built =
                self.mint().build(&order).await.map_err(Stopped::Failed)?;
            Minted::Token(token_type, built)
        };
        if let Some((version, id)) = minted.assertion() {
            records.push(Record::Assertion {
                version,
                id: id.to_string(),
                subject: parties.subject.clone(),
                audience: audience.to_string(),
                expires_at_ms: self.service.now.timestamp_millis()
                    + minutes * 60_000,
            });
        }
        let clear = self.issued(read, &minted, minutes);
        let body = self.protected(read, clear).await?;
        if !audience.is_empty() {
            records.push(Record::Sighting {
                applies_to: audience.to_string(),
                saml2: minted.is(term("wst.tokenType", "saml2")),
                subject: parties.subject.clone(),
            });
        }
        if let Some(allowed) = parties.acts {
            records.push(Record::Act(Box::new(delegation::issued(
                allowed,
                requester,
                audience,
                minted.token_type(rst),
                minted.artifact(),
                &self.service,
            ))));
        }
        Ok(Answered {
            body,
            code: None,
            sign_in: parties.signs_in(&rst.operation),
        })
    }

    fn issued(&self, read: &Read, minted: &Minted, minutes: i64) -> String {
        let iso = |minutes: i64| {
            let at = self.service.now.timestamp_millis();
            sts_saml::assertion::iso_at(at, minutes as f64)
        };
        let (created, expires) = (iso(0), iso(minutes));
        let asked = js_trim(&read.rst.token_type_asked);
        let token = match minted {
            Minted::Kerberos(one) => IssuedToken {
                token_type: asked,
                xml: &one.xml,
                reference: Some(TokenReference::Kerberos(&one.key_identifier)),
                proof: &one.proof,
                created: &one.created,
                expires: &one.expires,
            },
            Minted::Token(token_type, one) => IssuedToken {
                token_type,
                xml: &one.xml,
                reference: if minted.is(term("wst.tokenType", "saml2")) {
                    Some(TokenReference::Saml2(&one.id))
                } else if minted.is(term("wst.tokenType", "saml11")) {
                    Some(TokenReference::Saml11(&one.id))
                } else {
                    None
                },
                proof: "",
                created: &created,
                expires: &expires,
            },
        };
        issued(
            read.version,
            &read.rst.trust_ns,
            read.rst.operation == Operation::Renew,
            read.rst.audience(),
            &token,
        )
    }
}

/// What was minted.
enum Minted {
    /// Its token type, and the token.
    Token(&'static str, Built),
    Kerberos(KerberosToken),
}

impl Minted {
    fn is(&self, wanted: &str) -> bool {
        matches!(self, Minted::Token(token_type, _) if *token_type == wanted)
    }

    fn token_type<'a>(&self, rst: &'a Rst) -> &'a str {
        match self {
            Minted::Token(token_type, _) => token_type,
            Minted::Kerberos(_) => &rst.token_type_asked,
        }
    }

    /// The version and the identifier of a SAML assertion.
    fn assertion(&self) -> Option<(&'static str, &str)> {
        let Minted::Token(_, one) = self else {
            return None;
        };
        if self.is(term("wst.tokenType", "saml2")) {
            Some(("2.0", &one.id))
        } else if self.is(term("wst.tokenType", "saml11")) {
            Some(("1.1", &one.id))
        } else {
            None
        }
    }

    /// The token, as an act records it.
    fn artifact(&self) -> Artifact {
        let (kind, identifier, note) = match self {
            Minted::Kerberos(one) => (
                "Kerberos AP-REQ",
                &one.key_identifier,
                format!(
                    "its Kerberosv5APREQSHA1 key identifier; the ticket \
                     inside is for {}",
                    one.service_principal
                ),
            ),
            Minted::Token(_, one) => {
                let (kind, note) = if self.is(term("wst.tokenType", "saml11")) {
                    ("SAML 1.1 assertion", "AssertionID")
                } else if self.is(term("wst.tokenType", "saml2")) {
                    ("SAML 2.0 assertion", "AssertionID")
                } else {
                    ("JWT", "jti")
                };
                (kind, &one.id, note.to_string())
            }
        };
        Artifact {
            kind,
            identifier: identifier.clone(),
            note,
        }
    }
}
