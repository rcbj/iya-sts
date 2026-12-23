// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SAML RESPONDER (`respond()` in `saml11_sso.ts`), SOAP over HTTP: the
//! assertion an artifact stands for, one by its AssertionID, and what an
//! attribute or an authentication query asks about a person.
//!
//! **AN ARTIFACT RESOLVES ONCE** (saml-bindings-1.1 section 3.2.3): its
//! caller is checked, it is claimed, and only whoever has the claim takes
//! the row. Every one that does not resolve gets the same empty success.
//!
//! **A QUERY IS ANSWERED TO ANYBODY IN DEVELOPMENT ONLY.** Elsewhere it is
//! answered to a registered relying party that authenticated as itself,
//! about a person a live session of this realm signed in to it.

use std::sync::Arc;

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_saml::artifact::row_key;
use sts_saml::assertion::{gen_id, iso_at};
use sts_saml::model::term;
use sts_saml::request::parse_xml;
use sts_saml::response::soap_envelope;
use sts_saml::saml11::Options11;
use sts_saml::saml11_profile::{self as wire, Response11};
use sts_saml::signing_failure::SigningFailure;
use sts_saml::sp_signature::SoapCaller;
use sts_xml::dom::{Document, NodeId};

use super::super::issue::reading_of;
use super::super::logout::{attribute, first_local, text_local};
use super::super::soap::soap;
use super::super::{number_of, text, Scoped, CLAIM_SKEW_MS};
use super::issue::{authenticated_at, Reply};
use super::{Saml11, RESPONDER_PATH};
use crate::browser_sso::Visit;
use crate::family_oid4vc::now_ms;

fn status(name: &str) -> &'static str {
    term("saml11.status", name)
}

/// What a request is answered with. Success with no assertion says nothing
/// of why.
#[derive(Default)]
struct Answer {
    code: Option<ErrorCode>,
    status: &'static str,
    message: String,
    assertion: String,
    recipient: String,
    /// Whose settings the Response is signed under.
    rp: String,
}

impl Answer {
    fn empty(code: ErrorCode) -> Answer {
        Answer {
            code: Some(code),
            status: "Success",
            ..Answer::default()
        }
    }
    fn no(code: ErrorCode, why: impl Into<String>) -> Answer {
        Answer {
            code: Some(code),
            status: "Requester",
            message: why.into(),
            ..Answer::default()
        }
    }
}

/// One `<samlp:Request>` on its way to an answer.
struct Asking<'a> {
    visit: &'a Visit,
    doc: &'a Document,
    request: NodeId,
    scoped: &'a Scoped,
}

impl Saml11 {
    /// `respond()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn respond(
        self: &Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        let scoped = self.saml.scoped(segment);
        let place = format!("{RESPONDER_PATH}/{{rp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        let mut id = String::new();
        let made = match parse_xml(&visit.body, "Request") {
            Err(why) => {
                tracing::error!(
                    "{}saml11: the request body is not XML: {why}",
                    tag(codes::STS_SAML_0035)
                );
                Ok(Answer::no(
                    codes::STS_SAML_0035,
                    format!("the request body is not XML: {why}"),
                ))
            }
            Ok(doc) => {
                let found = doc
                    .document_element()
                    .and_then(|root| first_local(&doc, root, "Request"));
                match found {
                    None => Ok(Answer::no(
                        codes::STS_SAML_0036,
                        "there is no <samlp:Request> in the SOAP body. This \
                         endpoint speaks the SAML 1.1 SOAP binding \
                         (saml-bindings-1.1 section 3.1) and nothing else. A \
                         SAML 2.0 <samlp:ArtifactResolve> goes to /saml2/ars.",
                    )),
                    Some(request) => {
                        id = attribute(&doc, request, "RequestID");
                        self.answered(&Asking {
                            visit,
                            doc: &doc,
                            request,
                            scoped: &scoped,
                        })
                    }
                }
            }
        };
        let sent = made.and_then(|a| {
            let rp = match a.rp.as_str() {
                "" => scoped.entity_id.as_str(),
                rp => rp,
            };
            let xml = self.response(Reply {
                status: status(a.status),
                message: a.message,
                assertion: a.assertion,
                in_response_to: &id,
                recipient: &a.recipient,
                rp,
            })?;
            Ok(soap(soap_envelope(&xml), a.code))
        });
        sent.unwrap_or_else(|failure| self.soap_unsigned(&id, &failure))
    }

    // `soapSigningFailed()`: a refusal that is not signed, because nothing
    // can be, and that holds nothing.
    fn soap_unsigned(&self, id: &str, failure: &SigningFailure) -> Response {
        let xml = wire::response_xml(&Response11 {
            id: gen_id(),
            issue_instant: iso_at(now_ms(), 0.0),
            in_response_to: id.to_string(),
            status: status("Responder").to_string(),
            status_message: "the identity provider could not sign its \
                             answer, so none is given"
                .to_string(),
            ..Response11::default()
        });
        soap(soap_envelope(&xml), Some(failure.code))
    }

    fn answered(&self, a: &Asking<'_>) -> Result<Answer, SigningFailure> {
        let asks = |name: &str| {
            first_local(a.doc, a.request, term("saml11.request", name))
        };
        let said = |id: NodeId| a.doc.text(id).trim().to_string();
        if let Some(one) = asks("assertionArtifact") {
            return Ok(self
                .resolved(a, &said(one))
                .unwrap_or_else(Answer::empty));
        }
        if let Some(one) = asks("assertionIdReference") {
            return Ok(self.by_reference(a.scoped, &said(one)));
        }
        if let Some(query) = asks("attributeQuery") {
            return self.queried(a, query, true);
        }
        if let Some(query) = asks("authenticationQuery") {
            return self.queried(a, query, false);
        }
        Ok(Answer::no(
            codes::STS_SAML_0041,
            "this <samlp:Request> carries none of the four things this \
             responder answers: <samlp:AssertionArtifact>, \
             <samlp:AssertionIDReference>, <samlp:AttributeQuery> or \
             <samlp:AuthenticationQuery>. An AuthorizationDecisionQuery is \
             the fifth SAML 1.1 request type and this service does not make \
             authorization decisions.",
        ))
    }

    fn caller(&self, a: &Asking<'_>, rp: &str) -> SoapCaller {
        let fields = self.saml.fields_of(rp);
        self.saml
            .soap_caller(a.visit, a.doc, a.request, "Request", &fields)
    }

    // The assertion an artifact stands for, taken by the one it is for.
    fn resolved(
        &self,
        a: &Asking<'_>,
        artifact: &str,
    ) -> Result<Answer, ErrorCode> {
        let shown: String = artifact.chars().take(12).collect();
        let provider = self.provider(a.visit);
        if wire::is_foreign(artifact, &provider) {
            tracing::warn!(
                "{}saml11: artifact {shown}… was presented at the responder \
                 of \"{provider}\", but its SourceID names another provider. \
                 Answered empty, and the artifact is left for the responder \
                 it belongs to.",
                tag(codes::STS_SAML_0098)
            );
            return Err(codes::STS_SAML_0098);
        }
        let key = row_key(artifact);
        let store = &self.saml.stack.artifacts11;
        let now = now_ms();
        let expires = |one: &Json| number_of(one.get("expires"));
        let held = store.get(&key).filter(|one| expires(one) >= now as f64);
        let Some(held) = held else {
            tracing::warn!(
                "saml11: artifact {shown}… does not resolve. It was never \
                 minted here, or it has expired (saml11.artifactTtlS), or it \
                 has already been resolved once — which destroys it, because \
                 saml-bindings-1.1 section 3.2.3 says an artifact is \
                 resolvable exactly once."
            );
            return Err(codes::STS_SAML_0037);
        };
        let intended = text(&held["rpId"]);
        self.artifact_caller(a, &intended, &text(&held["scopedId"]))?;
        let left = (expires(&held) as i64 - now).max(0);
        let claim =
            self.saml
                .claim("saml11.artifact", artifact, left + CLAIM_SKEW_MS);
        match claim {
            Ok(claim) => {
                release_unless_committed(&self.saml.deps().claims, &claim);
            }
            Err(ClaimRefused::Held) => {
                tracing::warn!(
                    "{}saml11: artifact {shown}… was still held here but has \
                     ALREADY BEEN RESOLVED. Refused: saml-bindings-1.1 \
                     section 3.2.3 allows one resolution.",
                    tag(codes::STS_SAML_0058)
                );
                return Err(codes::STS_SAML_0058);
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}saml11: whether artifact {shown}… was already \
                     resolved could not be asked of the claim store ({why}). \
                     It is refused.",
                    tag(codes::STS_SAML_0059)
                );
                return Err(codes::STS_SAML_0059);
            }
        }
        store.delete(&key);
        let rp = match a.scoped.entity_id.as_str() {
            "" => intended,
            named => named.to_string(),
        };
        Ok(Answer {
            status: "Success",
            assertion: text(&held["assertion"]),
            recipient: rp.clone(),
            rp,
            ..Answer::default()
        })
    }

    // `authenticateArtifactCaller()`.
    fn artifact_caller(
        &self,
        a: &Asking<'_>,
        intended: &str,
        alias: &str,
    ) -> Result<(), ErrorCode> {
        let at = a.scoped.entity_id.as_str();
        let names_it = at == intended || (!alias.is_empty() && at == alias);
        if !at.is_empty() && !intended.is_empty() && !names_it {
            tracing::warn!(
                "{}saml11: an artifact issued to \"{intended}\" was asked \
                 for at the responder of \"{at}\".",
                tag(codes::STS_SAML_0078)
            );
            return Err(codes::STS_SAML_0078);
        }
        let caller = self.caller(a, intended);
        if caller.refuse {
            let code = caller.error_code.unwrap_or(codes::STS_SAML_0077);
            tracing::warn!(
                "{}saml11: refused an artifact request for \"{intended}\": \
                 {}.",
                tag(code),
                caller.why
            );
            return Err(code);
        }
        Ok(())
    }

    // An assertion by its AssertionID: a reference is not a credential, so
    // it is answered as often as it is asked, until the assertion ends.
    fn by_reference(&self, scoped: &Scoped, wanted: &str) -> Answer {
        let store = &self.saml.stack.assertions11;
        let kept = store.get(wanted).filter(|one| {
            number_of(one.get("expires")) > now_ms() as f64
                && one["xml"].is_string()
        });
        match kept {
            Some(kept) => Answer {
                status: "Success",
                assertion: text(&kept["xml"]),
                recipient: scoped.entity_id.clone(),
                ..Answer::default()
            },
            None => {
                store.delete(wanted);
                Answer::no(
                    codes::STS_SAML_0038,
                    format!(
                        "no assertion with AssertionID \"{wanted}\" is held \
                         here. This service keeps the last {} it issued, \
                         each only until its NotOnOrAfter.",
                        self.saml.number("saml11.assertionCacheMax")
                    ),
                )
            }
        }
    }

    // `queryReleasePolicy()`: the session a query may be answered from.
    fn released(
        &self,
        a: &Asking<'_>,
        rp: &str,
        name_id: &str,
    ) -> Result<Json, (ErrorCode, String)> {
        if rp.is_empty() || !self.is_registered(rp) {
            return Err((
                codes::STS_SAML_0039,
                "the query names no registered relying party (its Resource, \
                 or the responder's path segment), and a query is answered \
                 only for one"
                    .to_string(),
            ));
        }
        let caller = self.caller(a, rp);
        if caller.refuse {
            let code = caller.error_code.unwrap_or(codes::STS_SAML_0077);
            return Err((code, caller.why));
        }
        if caller.via == "none" {
            return Err((
                codes::STS_SAML_0039,
                format!(
                    "the caller did not authenticate as \"{rp}\" — neither a \
                     signed Request nor its registered certificate at the TLS \
                     handshake"
                ),
            ));
        }
        let live = self.live_session(|session| {
            !name_id.is_empty()
                && session["saml11RelyingParties"][rp]["nameId"] == name_id
        });
        live.ok_or_else(|| {
            (
                codes::STS_SAML_0096,
                format!(
                    "no live session here gave \"{rp}\" the NameIdentifier \
                     \"{name_id}\", and a query is answered only about a \
                     subject the asking relying party was signed in for by \
                     this identity provider"
                ),
            )
        })
    }

    fn live_session(&self, is: impl Fn(&Json) -> bool) -> Option<Json> {
        let sessions = &self.saml.deps().sessions;
        sessions
            .store()
            .entries()
            .into_iter()
            .map(|(_, session)| session)
            .find(|one| {
                is(one) && sessions.session_ended(Some(one), 0.0).is_empty()
            })
    }

    // `answerQuery()`.
    fn queried(
        &self,
        a: &Asking<'_>,
        query: NodeId,
        attributes: bool,
    ) -> Result<Answer, SigningFailure> {
        let what = match attributes {
            true => "AttributeQuery",
            false => "AuthenticationQuery",
        };
        let resource = match attributes {
            true => attribute(a.doc, query, "Resource"),
            false => String::new(),
        };
        let rp = match resource.as_str() {
            "" => a.scoped.entity_id.clone(),
            named => named.to_string(),
        };
        let named = text_local(a.doc, query, "NameIdentifier");
        let mut username = named.clone();
        if !self.saml.deps().mode.opens_test_controls() {
            match self.released(a, &rp, &named) {
                Ok(session) => {
                    username = text(&session["user"]["username"]);
                }
                Err((code, why)) => {
                    tracing::info!(
                        "saml11: refused an {what} in product mode — {why}"
                    );
                    return Ok(Answer::no(
                        code,
                        format!(
                            "this realm is in PRODUCT mode, which answers a \
                             query only for a registered, authenticated \
                             relying party about a subject it holds a live \
                             session for: {why}"
                        ),
                    ));
                }
            }
        }
        if username.is_empty() {
            return Ok(Answer::no(
                codes::STS_SAML_0040,
                "the query carries no <saml:Subject> with a \
                 <saml:NameIdentifier> in it, so there is nobody to answer \
                 about.",
            ));
        }
        tracing::info!(
            "saml11: answering an {what} about \"{username}\" for \"{}\".",
            if rp.is_empty() { "(nobody named)" } else { &rp }
        );
        let provider = self.provider(a.visit);
        let mut options = Options11 {
            subject: username.clone(),
            audience: rp.clone(),
            issuer: provider.clone(),
            name_qualifier: provider,
            confirmation_method: term("saml11.confirmation", "bearer")
                .to_string(),
            ..Options11::default()
        };
        if attributes {
            let user = self.saml.people.user_for(&username);
            options.without_authentication_statement = true;
            options.attributes = self.attributes_for(&user, "", "");
        } else {
            let live = self.live_session(|session| {
                session["user"]["username"] == username.as_str()
                    && session["authenticated"] != json!(false)
                    && !super::super::truthy_of(session.get("rpSurface"))
            });
            let Some(live) = live else {
                return Ok(Answer {
                    status: "Success",
                    message: format!(
                        "no authentication is recorded here for \
                         \"{username}\", so there is no \
                         AuthenticationStatement to return"
                    ),
                    recipient: rp.clone(),
                    rp,
                    ..Answer::default()
                });
            };
            options.authn_method = reading_of(&live).saml11;
            options.authn_instant = authenticated_at(&live);
        }
        Ok(Answer {
            status: "Success",
            assertion: self.assertion(options, "")?,
            recipient: rp.clone(),
            rp,
            ..Answer::default()
        })
    }
}
