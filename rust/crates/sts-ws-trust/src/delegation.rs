// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `wst:OnBehalfOf` AND `wst:ActAs` (`ws-trust/wstrust.ts`): a token asked
//! for about somebody else.
//!
//! THE EVIDENCE IS THE TOKEN, AND ONLY THE TOKEN. Whom it is about, whom it
//! is addressed to and who acted before are read from the assertion that was
//! checked, from the claims that were verified, or from the ticket that was
//! accepted, and never from the element around it.
//!
//! WHO MAY ACT FOR WHOM IS THE POLICY'S (#108, #186), asked with that
//! evidence, the requester and the AppliesTo. OnBehalfOf asks for
//! impersonation, and the token issued adds nobody. ActAs asks for
//! delegation, and the token names the requester after those who acted
//! before. An act is recorded, allowed or refused.
//!
//! A Kerberos ticket is evidence beside the party it was delegated to and
//! nobody else (#658), so its chain is held to the requester first.

use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_xml::dom::Document;

use crate::credential::{
    delegation_claim, is_kerberos_type, AssertionClaim, Delegate,
    DelegatedToken, DelegationElement, JwtClaim, KerberosClaim,
};
use crate::model::term;
use crate::soap::{Refusal, TrustFault};
use crate::verification::{
    text, texts, Requester, Service, Ticket, TicketShape, Tickets, Verified,
    KERBEROS_OFF,
};

/// What a delegated token is, once it has been read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Assertion,
    Jwt,
    Kerberos,
}

/// The subject a request delegates for, and what their token says.
#[derive(Clone)]
pub(crate) struct Delegated {
    pub element: DelegationElement,
    /// Whether the request carries both elements.
    pub both: bool,
    pub subject: String,
    /// Whether the subject is an application.
    pub is_client: bool,
    pub kind: TokenKind,
    pub token_id: String,
    /// Whom the token is addressed to, which is who may act with it.
    pub audiences: Vec<String>,
    /// Who acted before, least to most recent.
    pub delegates: Vec<Delegate>,
    /// RFC 8693 section 4.4, from a JWT this realm signed.
    pub may_act: Option<Json>,
    pub ticket: Option<Arc<Ticket>>,
}

/// The names an actor may have in a `may_act` claim.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActorNames {
    pub sub: String,
    /// The issuer of the requester's own token; empty for none.
    pub iss: String,
    pub aliases: Vec<String>,
}

/// What the delegation policy is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationQuestion<'a> {
    pub requested: DelegationElement,
    /// The requester; empty for nobody.
    pub actor: &'a str,
    pub subject: &'a str,
    /// Whom the delegated token is addressed to.
    pub source: &'a [String],
    /// The AppliesTo; empty for none.
    pub target: &'a str,
    pub may_act_present: bool,
    pub may_act_names_actor: bool,
}

/// Which rule of the policy an act failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailedRule {
    MayAct,
    Intermediary,
    Policy,
    Semantics,
    Authority,
    /// No target, an unregistered one, or more than one.
    Target,
    Other,
}

impl FailedRule {
    fn code(self) -> ErrorCode {
        match self {
            FailedRule::MayAct => codes::STS_WSTRUST_0033,
            FailedRule::Intermediary => codes::STS_WSTRUST_0019,
            FailedRule::Policy => codes::STS_WSTRUST_0020,
            FailedRule::Semantics => codes::STS_WSTRUST_0022,
            FailedRule::Authority => codes::STS_WSTRUST_0023,
            FailedRule::Target => codes::STS_WSTRUST_0024,
            FailedRule::Other => codes::STS_WSTRUST_0018,
        }
    }
}

/// The delegation policy's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationDecision {
    /// The rule that failed, and why; `None` when the act is allowed.
    pub refused: Option<(FailedRule, String)>,
    /// Whether a refusal is one: development says it and goes on.
    pub enforced: bool,
    /// Whether the token is to say who acts.
    pub names_the_actor: bool,
    /// The application the requester is; empty for none.
    pub intermediary: String,
    /// The target's application, else the target as asked; empty for none.
    pub target: String,
    /// The sentence the act is recorded with (`rowText()`).
    pub authorized_by: String,
}

/// Who may act for whom (`common/delegation_policy.ts`).
pub trait DelegationPolicy: Send + Sync {
    /// `mayActNames()`: whether a `may_act` claim names this actor.
    fn may_act_names(&self, may_act: &Json, actor: &ActorNames) -> bool;
    fn decide(&self, question: &DelegationQuestion<'_>) -> DelegationDecision;
}

/// A token that went into an act or came out of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub kind: &'static str,
    /// Empty for none.
    pub identifier: String,
    pub note: String,
}

/// A party to an act: as it was presented, the application it is (empty for
/// none), and what it was.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Party {
    pub presented: String,
    pub application: String,
    pub what: String,
}

/// One delegation, issued or refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Act {
    pub element: DelegationElement,
    pub issued: bool,
    pub initial: Party,
    pub intermediary: Party,
    pub target: Party,
    pub authorized_by: String,
    /// Why it was refused; empty when it was not.
    pub reason: String,
    pub consumed: Vec<Artifact>,
    pub produced: Vec<Artifact>,
    pub note: String,
}

const UNNAMED: &str = "delegated-subject";

/// An instant as Node's `toISOString()` writes it.
// One format call on every delegation, a hot path: no span.
pub(crate) fn instant(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn invalid(code: ErrorCode, reason: impl Into<String>) -> Refusal {
    Refusal::refused(code, TrustFault::InvalidRequest, reason)
}

/// `delegatedSubject()`: the delegated token, checked; `None` for a request
/// that delegates nothing. CPU work (D22).
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn delegated(
    doc: &Document,
    service: &Service<'_>,
    tickets: &Tickets,
) -> Result<Option<Verified<Delegated>>, Refusal> {
    let Some(claim) = delegation_claim(doc) else {
        return Ok(None);
    };
    let reader = Reader {
        service,
        element: claim.element,
        both: claim.both,
    };
    let read = match &claim.token {
        DelegatedToken::Assertion(one) => reader.assertion(doc, one),
        DelegatedToken::Kerberos(one) => reader.kerberos(one, tickets),
        DelegatedToken::Jwt(one) => reader.jwt(one),
        DelegatedToken::None if service.verifies => Err(invalid(
            codes::STS_WSTRUST_0008,
            format!(
                "The <wst:{}> carries no SAML assertion. In product mode a \
                 delegated subject must be carried in an assertion this \
                 security token service issued, because a name alone is not \
                 evidence of anybody.",
                claim.element.name()
            ),
        )),
        DelegatedToken::None => {
            let mut out = reader.read(UNNAMED, TokenKind::Assertion);
            out.token_id.clone_from(claim.reference.claimed());
            Ok(out)
        }
    }?;
    Ok(Some(Verified::by_a_check(read)))
}

struct Reader<'a> {
    service: &'a Service<'a>,
    element: DelegationElement,
    both: bool,
}

impl Reader<'_> {
    fn read(&self, subject: &str, kind: TokenKind) -> Delegated {
        Delegated {
            element: self.element,
            both: self.both,
            subject: subject.to_string(),
            is_client: false,
            kind,
            token_id: String::new(),
            audiences: Vec::new(),
            delegates: Vec::new(),
            may_act: None,
            ticket: None,
        }
    }

    /// Everything from the assertion that was checked. Development checks
    /// none and reads the same one.
    fn assertion(
        &self,
        doc: &Document,
        claim: &AssertionClaim,
    ) -> Result<Delegated, Refusal> {
        let subject = if self.service.verifies {
            let what = format!("token inside <wst:{}>", self.element.name());
            let fault = TrustFault::InvalidRequest;
            self.service.checked_assertion(doc, claim, &what, fault)?
        } else {
            claim.named.claimed().clone()
        };
        let subject = if subject.is_empty() {
            UNNAMED
        } else {
            &subject
        };
        let mut out = self.read(subject, TokenKind::Assertion);
        out.is_client = !self.service.application_named_by(subject).is_empty();
        out.token_id =
            crate::xml_format::js_trim(claim.id.claimed()).to_string();
        out.audiences.clone_from(claim.audiences.claimed());
        out.delegates.clone_from(claim.delegates.claimed());
        Ok(out)
    }

    /// `delegatedJwt()`.
    fn jwt(&self, claim: &JwtClaim) -> Result<Delegated, Refusal> {
        let what = format!("JWT inside <wst:{}>", self.element.name());
        let fault = TrustFault::InvalidRequest;
        let read = self.service.own_jwt(claim, &what, fault)?;
        let subject = match read.subject.as_str() {
            "" => UNNAMED,
            subject => subject,
        };
        let mut out = self.read(subject, TokenKind::Jwt);
        out.is_client = read.is_client;
        out.token_id = text(&read.claims["jti"]);
        out.audiences = texts(&read.claims["aud"]);
        out.audiences.retain(|one| !one.is_empty());
        out.delegates = self.acted(&read.claims["act"]);
        // It grants something, so it is believed only of a verified token,
        // in every mode.
        out.may_act = if self.service.verifies {
            Some(read.claims)
        } else {
            let token = claim.token.claimed();
            let own = self.service.own_keys;
            own.claims_of(token, self.service.now).ok()
        }
        .map(|mut claims| claims["may_act"].take())
        .filter(|one| one.is_object() || one.is_array());
        Ok(out)
    }

    /// `delegatesInAct()`: RFC 8693 section 4.1's nested claim, whose
    /// outermost is the most recent. No chain is read past 64.
    fn acted(&self, act: &Json) -> Vec<Delegate> {
        let mut chain = Vec::new();
        let mut level = act;
        while level.is_object() && chain.len() < 64 {
            chain.push(text(&level["sub"]));
            level = &level["act"];
        }
        let named = chain.into_iter().rev().filter(|sub| !sub.is_empty());
        named
            .map(|sub| {
                let id = sub
                    .strip_prefix("urn:sts:client:")
                    .filter(|id| !id.is_empty())
                    .unwrap_or(&sub);
                let (name_id, format) =
                    if let Some(app) = self.service.application(id) {
                        (app.identifier, "")
                    } else if let Some(person) = self.service.name_of(&sub) {
                        (person, term("saml2.nameIdFormat", "unspecified"))
                    } else {
                        (sub, "")
                    };
                Delegate {
                    name_id,
                    format: format.to_string(),
                    instant: String::new(),
                }
            })
            .collect()
    }

    /// `delegatedKerberos()`: verified in every mode. Its audience is the
    /// party it was delegated to, which [`held_by`] settles.
    fn kerberos(
        &self,
        claim: &KerberosClaim,
        tickets: &Tickets,
    ) -> Result<Delegated, Refusal> {
        let element = self.element.name();
        if !tickets.accepted_here() {
            return Err(invalid(codes::STS_WSTRUST_0054, KERBEROS_OFF));
        }
        let ticket = match tickets.verdict(claim) {
            None => {
                return Err(invalid(
                    codes::STS_WSTRUST_0055,
                    format!(
                        "The Kerberos token inside <wst:{element}> was not \
                         checked before the request was read, so it is not \
                         believed."
                    ),
                ));
            }
            Some(Err(why)) => {
                tracing::info!(
                    "wstrust: the Kerberos token inside <wst:{element}> was \
                     refused: {why}"
                );
                return Err(invalid(codes::STS_WSTRUST_0058, why.clone()));
            }
            Some(Ok(ticket)) => ticket,
        };
        let prior = match ticket.shape {
            TicketShape::Own => {
                return Err(invalid(
                    codes::STS_WSTRUST_0059,
                    format!(
                        "The Kerberos ticket inside <wst:{element}> was not \
                         obtained by Kerberos delegation: its PAC carries no \
                         S4U_DELEGATION_INFO and it is not FORWARDED. A \
                         ticket the subject made for this service and handed \
                         over is not evidence that anybody may act for them; \
                         obtain one by S4U2Proxy to this service, or with a \
                         TGT the subject forwarded."
                    ),
                ));
            }
            TicketShape::S4u2Proxy => ticket
                .transited
                .split_last()
                .map_or(&[][..], |(_, all)| all),
            TicketShape::Forwarded => &[],
        };
        let subject = self.service.ticket_client(ticket);
        let mut out = self.read(&subject, TokenKind::Kerberos);
        out.is_client = ticket.is_service;
        out.token_id.clone_from(&ticket.key_identifier);
        let now = instant(self.service.now);
        out.delegates = prior
            .iter()
            .map(|one| Delegate {
                name_id: self.service.transited(one),
                format: String::new(),
                instant: now.clone(),
            })
            .collect();
        out.ticket = Some(ticket.clone());
        Ok(out)
    }
}

/// The delegation held to who asks for it: a ticket's chain has to end at
/// the requester (`kerberosChainProblem()`), and in product somebody has to
/// be asking. Answers whom the delegated token is addressed to.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn held_by(
    delegated: &Verified<Delegated>,
    requester: Option<&Verified<Requester>>,
    service: &Service<'_>,
) -> Result<Vec<String>, Refusal> {
    if let Some(ticket) = &delegated.ticket {
        return chain(ticket, requester, service).map(|id| vec![id]);
    }
    if requester.is_none() && service.verifies {
        return Err(Refusal::refused(
            codes::STS_WSTRUST_0009,
            TrustFault::FailedAuthentication,
            format!(
                "This request delegates (<wst:{}>) and presents no \
                 credential of its own. In product mode the requester must \
                 authenticate — a WS-Security UsernameToken, a SAML \
                 assertion or JWT this security token service issued, a \
                 WS-Security signature over the request, or a TLS client \
                 certificate this realm issued — before a token about \
                 somebody else is issued to it.",
                delegated.element.name()
            ),
        ));
    }
    Ok(delegated.audiences.clone())
}

fn chain(
    ticket: &Ticket,
    requester: Option<&Verified<Requester>>,
    service: &Service<'_>,
) -> Result<String, Refusal> {
    let Some(requester) = requester else {
        return Err(invalid(
            codes::STS_WSTRUST_0060,
            "The request delegates with a Kerberos ticket and presents no \
             credential of its own. A delegated ticket is evidence only \
             beside the party it was delegated to.",
        ));
    };
    let app = service.application(&requester.subject);
    let trusted = app.as_ref().is_some_and(|a| a.trusted_for_delegation);
    let id = app.map_or_else(|| requester.subject.clone(), |a| a.identifier);
    match ticket.shape {
        TicketShape::S4u2Proxy => {
            let last = ticket.transited.last().map_or("", String::as_str);
            let same =
                last == requester.subject || service.transited(last) == id;
            if last.is_empty() || !same {
                let last = if last.is_empty() { "nobody" } else { last };
                return Err(invalid(
                    codes::STS_WSTRUST_0060,
                    format!(
                        "The Kerberos ticket's S4U_DELEGATION_INFO names \
                         {last} as the service that obtained it, and the \
                         requester is {id}. Only the party a ticket was \
                         delegated to may present it."
                    ),
                ));
            }
        }
        TicketShape::Forwarded if !trusted => {
            return Err(Refusal::refused(
                codes::STS_WSTRUST_0061,
                TrustFault::RequestFailed,
                format!(
                    "The Kerberos ticket was bought with a forwarded TGT, \
                     and the requester {id} is not trusted for unconstrained \
                     delegation (krb5TrustedForDelegation)."
                ),
            ));
        }
        TicketShape::Forwarded | TicketShape::Own => {}
    }
    Ok(id)
}

/// An act the policy allowed, or was not asked to enforce.
pub(crate) struct Allowed<'a> {
    pub delegated: &'a Verified<Delegated>,
    pub decision: DelegationDecision,
    /// Who the token issued names, least to most recent.
    pub delegates: Vec<Delegate>,
}

/// The policy asked. A refusal is recorded as an act by the caller.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn decide<'a>(
    delegated: &'a Verified<Delegated>,
    source: &[String],
    requester: Option<&Requester>,
    actor: &ActorNames,
    audience: &str,
    policy: &dyn DelegationPolicy,
    now: DateTime<Utc>,
) -> Result<Allowed<'a>, (Refusal, Box<Act>)> {
    let name = requester.map_or("", |r| r.subject.as_str());
    let may_act = delegated.may_act.as_ref();
    let decision = policy.decide(&DelegationQuestion {
        requested: delegated.element,
        actor: name,
        subject: &delegated.subject,
        source,
        target: audience,
        may_act_present: may_act.is_some(),
        may_act_names_actor: may_act
            .is_some_and(|claim| policy.may_act_names(claim, actor)),
    });
    if let Some((rule, why)) = &decision.refused {
        if decision.enforced {
            tracing::info!(
                "wstrust: the issuance policy refused <wst:{}> by \"{name}\" \
                 for \"{}\" to \"{audience}\": {why}",
                delegated.element.name(),
                delegated.subject
            );
            let act = refused(delegated, requester, &decision, audience, why);
            let fault = TrustFault::RequestFailed;
            let refusal = Refusal::refused(rule.code(), fault, why.clone());
            return Err((refusal, Box::new(act)));
        }
    }
    let mut delegates = delegated.delegates.clone();
    if decision.names_the_actor {
        delegates.push(Delegate {
            name_id: match decision.intermediary.as_str() {
                "" => name.to_string(),
                application => application.to_string(),
            },
            format: String::new(),
            instant: instant(now),
        });
    }
    Ok(Allowed {
        delegated,
        decision,
        delegates,
    })
}

fn refused(
    delegated: &Delegated,
    requester: Option<&Requester>,
    decision: &DelegationDecision,
    audience: &str,
    why: &str,
) -> Act {
    let via = delegated.element.name();
    let by = requester.map_or("nothing", |r| r.method.as_str());
    let consumed = Artifact {
        kind: "delegated token",
        identifier: delegated.token_id.clone(),
        note: format!("the token inside <wst:{via}>"),
    };
    Act {
        element: delegated.element,
        issued: false,
        initial: Party {
            presented: delegated.subject.clone(),
            application: String::new(),
            what: format!("the subject named in <wst:{via}>"),
        },
        intermediary: Party {
            presented: requester.map(|r| r.subject.clone()).unwrap_or_default(),
            application: decision.intermediary.clone(),
            what: format!("the requester, authenticated by {by}"),
        },
        target: Party {
            presented: String::new(),
            application: decision.target.clone(),
            what: if audience.is_empty() {
                "unstated — the RST carried no AppliesTo".to_string()
            } else {
                format!("the AppliesTo \"{audience}\"")
            },
        },
        authorized_by: format!("refused by the issuance policy: {why}"),
        reason: why.to_string(),
        consumed: Some(consumed)
            .filter(|one| !one.identifier.is_empty())
            .into_iter()
            .collect(),
        produced: Vec::new(),
        note: String::new(),
    }
}

/// The act of a token that was issued.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn issued(
    allowed: &Allowed<'_>,
    requester: Option<&Requester>,
    audience: &str,
    token_type: &str,
    produced: Artifact,
    service: &Service<'_>,
) -> Act {
    let delegated = allowed.delegated;
    let via = delegated.element.name();
    let application = requester
        .and_then(|r| {
            let app = service.application(&r.subject)?;
            (app.identifier == r.subject).then_some(app.identifier)
        })
        .unwrap_or_default();
    let registered = service.registered_for(audience);
    let target = match (&registered, audience) {
        (_, "") => "unstated — the RST carried no AppliesTo, so the token \
                    issued has no audience restriction at all"
            .to_string(),
        (Some(app), _) => format!(
            "the application registered for the AppliesTo \"{audience}\" on \
             {}, which is also the assertion's audience. The request named \
             the service; this registry named the application",
            app.attribute
        ),
        (None, _) => "the AppliesTo, which is also the assertion's audience. \
                      No application here has registered it, so it is \
                      recorded exactly as it was asked for"
            .to_string(),
    };
    let what = match requester {
        Some(r) => {
            let too = if application.is_empty() {
                ""
            } else {
                ", and an application in this registry"
            };
            format!("the requester, authenticated by {}{too}", r.method)
        }
        None => "nobody — the request presented no credential of its own, \
                 and this service issued the token anyway"
            .to_string(),
    };
    let mut consumed = Vec::new();
    if let Some(r) = requester {
        consumed.push(Artifact {
            kind: "WS-Security credential",
            identifier: r.token_id.clone(),
            note: r.method.clone(),
        });
    }
    if !delegated.token_id.is_empty() {
        consumed.push(Artifact {
            kind: "delegated token",
            identifier: delegated.token_id.clone(),
            note: consumed_note(delegated, service.verifies),
        });
    }
    Act {
        element: delegated.element,
        issued: true,
        initial: Party {
            presented: delegated.subject.clone(),
            application: String::new(),
            what: format!(
                "the subject named in <wst:{via}>, who presented nothing here"
            ),
        },
        intermediary: Party {
            presented: requester.map(|r| r.subject.clone()).unwrap_or_default(),
            application,
            what,
        },
        target: Party {
            presented: String::new(),
            application: registered
                .map_or_else(|| audience.to_string(), |app| app.identifier),
            what: target,
        },
        authorized_by: allowed.decision.authorized_by.clone(),
        reason: String::new(),
        consumed,
        produced: vec![produced],
        note: act_note(delegated.element, token_type),
    }
}

/// `consumedNote()`.
fn consumed_note(delegated: &Delegated, verifies: bool) -> String {
    let jwt = delegated.kind == TokenKind::Jwt;
    let how = if delegated.kind == TokenKind::Kerberos {
        ": a Kerberos ticket for this service's own SPN, ACCEPTED by its \
         Kerberos acceptor under its own key in every mode, and obtained by \
         Kerberos delegation (S4U2Proxy, or a forwarded TGT)"
            .to_string()
    } else if !verifies {
        format!(
            ". In development mode it is NOT verified: its signature and {} \
             are not checked",
            if jwt { "expiry" } else { "Conditions" }
        )
    } else if jwt {
        ": a JWT, VERIFIED with this realm's own key, its issuer this \
         security token service's and its exp not passed"
            .to_string()
    } else {
        ": a SAML assertion, VERIFIED against this realm's own signing \
         certificate, inside its Conditions"
            .to_string()
    };
    format!(
        "the token inside <wst:{}>, which is what this request is delegating \
         WITH{how}; its identifier is read so that the lineage of what came \
         out can be followed back through it",
        delegated.element.name()
    )
}

/// `actNote()`: what each element means, and how the token issued says it.
fn act_note(element: DelegationElement, token_type: &str) -> String {
    let kerberos = is_kerberos_type(token_type);
    let jwt = token_type == term("wst.tokenType", "jwt");
    let saml11 = token_type == term("wst.tokenType", "saml11");
    if element == DelegationElement::ActAs {
        let names = if kerberos {
            "The Kerberos ticket names every party that acted in its PAC's \
             S4U_DELEGATION_INFO, least to most recent, this requester last, \
             as an S4U2Proxy ticket does."
        } else if saml11 {
            "SAML 1.1 has no Delegation Restriction, so the assertion names \
             every party that acted, least to most recent, in its \
             \"delegates\" attribute (namespace urn:iya:sts:delegation), \
             this requester last."
        } else if jwt {
            "The JWT names every party that acted in RFC 8693 section 4.1's \
             nested `act` claim, this requester outermost."
        } else {
            "The assertion names every party that acted in its SAML V2.0 \
             Condition for Delegation Restriction, one <del:Delegate> each, \
             least to most recent, this requester last."
        };
        return format!(
            "ActAs is COMPOSITE (WS-Trust 1.4 section 9.3): the far end can \
             see that a middle tier is acting, and the token issued says so. \
             {names}"
        );
    }
    let names = if kerberos {
        "Kerberos ticket names the subject and adds nobody for this \
         requester. A chain the presented token already carried is kept in \
         S4U_DELEGATION_INFO."
    } else if saml11 {
        "SAML 1.1 assertion names the subject and adds nobody for this \
         requester, so the relying party sees an ordinary sign-in."
    } else if jwt {
        "JWT names the subject and adds nobody for this requester, so the \
         relying party sees an ordinary sign-in. A chain the presented token \
         already carried is kept as it was (its `act`)."
    } else {
        "assertion names the subject and adds nobody for this requester, so \
         the relying party sees an ordinary sign-in. A chain the presented \
         token already carried is kept as it was (its Delegation \
         Restriction)."
    };
    format!(
        "OnBehalfOf is IMPERSONATION (WS-Trust 1.3 section 9.2): the {names}"
    )
}
