// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BACK CHANNEL, over SOAP: the artifact resolution service
//! (saml-bindings-2.0-os section 3.6) and the attribute authority (the
//! Assertion Query and Request profile, saml-profiles-2.0-os section 6).
//!
//! **AN ARTIFACT RESOLVES ONCE** (section 3.6.4.1): its caller is checked,
//! it is claimed, and only whoever has the claim takes the row and answers
//! with the message. Every artifact that does not resolve is answered with
//! the same empty success, so an answer tells nobody why.

use axum::response::Response;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_saml::artifact::{self, StoredArtifact};
use sts_saml::assertion::{gen_id, iso_at, AssertionOptions};
use sts_saml::request::parse_xml;
use sts_saml::response;
use sts_saml::signing_failure::SigningFailure;
use sts_saml::sp_metadata::values_of;
use sts_saml::sp_signature::{self, SoapCaller};
use sts_xml::dom::{Document, NodeId};

use super::issue::{Status, To};
use super::logout::{attribute, first_local, text_local};
use super::sso::{Envelope, GivenTo};
use super::{
    name_id_format, status, text, Fields, Saml, AA_PATH, ARS_PATH,
    CLAIM_SKEW_MS, PROTOCOL,
};
use crate::browser_sso::Visit;
use crate::family_oid4vc::{answer, now_ms};

/// An answer over SOAP, always a 200: what it says is in the message.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn soap(envelope: String, code: Option<ErrorCode>) -> Response {
    let out = answer(
        200,
        "text/xml",
        &[("cache-control", "no-store")],
        envelope,
        true,
    );
    match code {
        Some(code) => sts_http::mark(out, code),
        None => out,
    }
}

/// An attribute query's answer, or why there is none.
struct NotAnswered {
    code: ErrorCode,
    status: &'static str,
    sub: &'static str,
    why: String,
}

impl NotAnswered {
    fn new(
        code: ErrorCode,
        said: &str,
        sub: &str,
        why: impl Into<String>,
    ) -> NotAnswered {
        NotAnswered {
            code,
            status: status(said),
            sub: if sub.is_empty() { "" } else { status(sub) },
            why: why.into(),
        }
    }
}

impl Saml {
    // Who sent a SOAP message: a signature over it, or its TLS client
    // certificate, by a certificate the service provider registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn soap_caller(
        &self,
        visit: &Visit,
        doc: &Document,
        message: NodeId,
        local: &str,
        fields: &Fields,
    ) -> SoapCaller {
        let tls = visit
            .client
            .as_ref()
            .filter(|c| c.revocation_refused.is_none())
            .map(|c| base64::engine::general_purpose::STANDARD.encode(&c.der))
            .unwrap_or_default();
        sp_signature::authenticate_soap_caller(
            &doc.serialize_node(message),
            local,
            &values_of(fields.get("samlSigningCertificate")),
            &tls,
            &self.requirement(fields),
            &self.xml_policy(),
            self.deps().trust.as_ref(),
        )
    }

    fn artifact_answer(
        &self,
        visit: &Visit,
        in_response_to: &str,
        code: Option<ErrorCode>,
        said: (&str, &str),
        payload: &str,
    ) -> Response {
        let envelope = response::soap_envelope(&response::artifact_response(
            &gen_id(),
            &iso_at(now_ms(), 0.0),
            &self.entity_id(visit),
            in_response_to,
            status(said.0),
            said.1,
            payload,
        ));
        soap(envelope, code)
    }

    /// `resolveArtifact()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn resolve_artifact(
        self: &std::sync::Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        let scoped = self.scoped(segment);
        let place = format!("{ARS_PATH}/{{sp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        let bad = |id: &str, code, why: &str| {
            self.artifact_answer(visit, id, Some(code), ("Requester", why), "")
        };
        let doc = match parse_xml(&visit.body, "ArtifactResolve") {
            Ok(doc) => doc,
            Err(why) => {
                tracing::warn!(
                    "{}saml2: the ArtifactResolve body is not XML: {why}",
                    tag(codes::STS_SAML_0015)
                );
                let why = format!("the request body is not XML: {why}");
                return bad("", codes::STS_SAML_0015, &why);
            }
        };
        let resolve = doc
            .document_element()
            .and_then(|root| first_local(&doc, root, "ArtifactResolve"));
        let Some(resolve) = resolve else {
            return bad(
                "",
                codes::STS_SAML_0016,
                "there is no <samlp:ArtifactResolve> in the SOAP body. This \
                 endpoint speaks the SOAP binding (saml-bindings-2.0-os \
                 section 3.2.3) and nothing else.",
            );
        };
        let id = attribute(&doc, resolve, "ID");
        let artifact = text_local(&doc, resolve, "Artifact");
        if artifact.is_empty() {
            return bad(
                &id,
                codes::STS_SAML_0017,
                "the ArtifactResolve carries no <samlp:Artifact>.",
            );
        }
        match self.taken(visit, &doc, resolve, &artifact) {
            Ok(xml) => {
                self.artifact_answer(visit, &id, None, ("Success", ""), &xml)
            }
            Err(code) => self.artifact_answer(
                visit,
                &id,
                Some(code),
                ("Success", ""),
                "",
            ),
        }
    }

    // The message an artifact stands for, taken by the one caller it is for.
    fn taken(
        &self,
        visit: &Visit,
        doc: &Document,
        resolve: NodeId,
        artifact: &str,
    ) -> Result<String, ErrorCode> {
        let shown: String = artifact.chars().take(12).collect();
        let idp = self.entity_id(visit);
        if artifact::is_foreign(artifact, &idp) {
            tracing::warn!(
                "{}saml2: artifact {shown}… was presented at the resolver of \
                 \"{idp}\", but its SourceID names another entity. Answered \
                 empty, and the artifact is left for the resolver it belongs \
                 to.",
                tag(codes::STS_SAML_0098)
            );
            return Err(codes::STS_SAML_0098);
        }
        let key = artifact::row_key(artifact);
        let now = now_ms();
        let held = self
            .stack
            .artifacts
            .get(&key)
            .as_ref()
            .and_then(StoredArtifact::from_json);
        let Some(held) = held.filter(|one| one.expires >= now) else {
            tracing::warn!(
                "saml2: artifact {shown}… does not resolve. It was never \
                 minted here, or it has expired (saml2.artifactTtlS), or it \
                 has already been resolved once — which destroys it, because \
                 section 3.6.4.1 says an artifact is resolvable exactly once."
            );
            return Err(codes::STS_SAML_0018);
        };
        self.artifact_caller(visit, doc, resolve, &held.sp_entity_id)?;
        let claim = self.claim(
            "saml2.artifact",
            artifact,
            (held.expires - now).max(0) + CLAIM_SKEW_MS,
        );
        match claim {
            Ok(claim) => {
                release_unless_committed(&self.deps().claims, &claim);
            }
            Err(ClaimRefused::Held) => {
                tracing::warn!(
                    "{}saml2: artifact {shown}… was still held here but has \
                     ALREADY BEEN RESOLVED. Refused: section 3.6.4.1 allows \
                     one resolution.",
                    tag(codes::STS_SAML_0057)
                );
                return Err(codes::STS_SAML_0057);
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}saml2: whether artifact {shown}… was already resolved \
                     could not be asked of the claim store ({why}). It is \
                     refused.",
                    tag(codes::STS_SAML_0059)
                );
                return Err(codes::STS_SAML_0059);
            }
        }
        self.stack.artifacts.delete(&key);
        Ok(held.xml)
    }

    // `authenticateArtifactCaller()`.
    fn artifact_caller(
        &self,
        visit: &Visit,
        doc: &Document,
        resolve: NodeId,
        intended: &str,
    ) -> Result<(), ErrorCode> {
        let sp = text_local(doc, resolve, "Issuer");
        let named = if sp.is_empty() { "(unnamed)" } else { &sp };
        let refuse = |code: ErrorCode, why: &str, via: &str| {
            self.audit(json!({
                "action": "saml2.artifact.resolve",
                "outcome": "refused",
                "errorCode": code.as_str(),
                "protocol": PROTOCOL,
                "channel": "http",
                "target": sp,
                "summary": format!("An ArtifactResolve from \"{named}\" was \
                                    refused: {why}"),
                "detail": { "intended": intended, "via": via },
            }));
            tracing::warn!(
                "saml2: refused an ArtifactResolve from \"{named}\": {why}."
            );
            Err(code)
        };
        if !intended.is_empty() && sp != intended {
            return refuse(
                codes::STS_SAML_0078,
                &format!(
                    "that artifact was issued to another service provider, \
                     and an artifact is resolved only by the one it was \
                     issued to (section 3.6.4.1){}",
                    if sp.is_empty() {
                        " — this ArtifactResolve names no <Issuer>"
                    } else {
                        ""
                    }
                ),
                "",
            );
        }
        let fields = self.fields_of(&sp);
        let fresh = self.freshness(&fields);
        if fresh.state == "expired" {
            return refuse(codes::STS_SAML_0074, &fresh.why, "");
        }
        let caller =
            self.soap_caller(visit, doc, resolve, "ArtifactResolve", &fields);
        if caller.refuse {
            let code = caller.error_code.unwrap_or(codes::STS_SAML_0077);
            return refuse(code, &caller.why, caller.via);
        }
        self.audit(json!({
            "action": "saml2.artifact.resolve",
            "outcome": "success",
            "protocol": PROTOCOL,
            "channel": "http",
            "target": sp,
            "summary": format!(
                "An ArtifactResolve from \"{named}\": caller {}",
                if caller.via == "none" {
                    "NOT authenticated, which the policy allows".to_string()
                } else {
                    format!("authenticated by {}", caller.via)
                }
            ),
            "detail": { "via": caller.via, "why": caller.why },
        }));
        Ok(())
    }

    /// `attributeQuery()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn attribute_query(
        self: &std::sync::Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        let scoped = self.scoped(segment);
        let place = format!("{AA_PATH}/{{sp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        let read = parse_xml(&visit.body, "AttributeQuery").ok();
        let query = read.as_ref().and_then(|doc| {
            let root = doc.document_element()?;
            Some((doc, first_local(doc, root, "AttributeQuery")?))
        });
        let mut to = To {
            idp: self.entity_id(visit),
            ..To::default()
        };
        let answered = match query {
            None => Err(NotAnswered::new(
                codes::STS_SAML_0095,
                "Requester",
                "",
                "there is no <samlp:AttributeQuery> in the SOAP body: this \
                 endpoint answers the Assertion Query and Request profile's \
                 attribute query, over SOAP, and nothing else.",
            )),
            Some((doc, query)) => {
                to.in_response_to = attribute(doc, query, "ID");
                to.sp = text_local(doc, query, "Issuer");
                match self.attributes_asked(visit, doc, query, &to) {
                    Ok(answered) => answered,
                    Err(failure) => return self.soap_unsigned(&to, &failure),
                }
            }
        };
        let code = answered.as_ref().err().map(|no| no.code);
        self.audit(json!({
            "action": "saml2.attribute-query",
            "outcome": if code.is_some() { "refused" } else { "success" },
            "errorCode": code.map_or("", |c| c.as_str()),
            "protocol": PROTOCOL,
            "channel": "http",
            "target": to.sp,
            "summary": format!(
                "An AttributeQuery from \"{}\": {}",
                if to.sp.is_empty() { "(unnamed)" } else { &to.sp },
                match &answered {
                    Ok(_) => "answered".to_string(),
                    Err(no) => format!("refused — {}", no.why),
                }
            ),
        }));
        let made = match answered {
            Ok(assertion) => self.response(
                &to,
                &Status {
                    code: status("Success"),
                    sub: "",
                    message: String::new(),
                },
                assertion,
            ),
            Err(no) => self.response(
                &to,
                &Status {
                    code: no.status,
                    sub: no.sub,
                    message: no.why,
                },
                String::new(),
            ),
        };
        match made {
            Ok(xml) => soap(response::soap_envelope(&xml), code),
            Err(failure) => self.soap_unsigned(&to, &failure),
        }
    }

    // `soapSigningFailed()`: a refusal that is not signed, because nothing
    // can be, and that holds nothing.
    fn soap_unsigned(&self, to: &To, failure: &SigningFailure) -> Response {
        let xml = response::response_xml(&response::ResponseOptions {
            id: gen_id(),
            issue_instant: iso_at(now_ms(), 0.0),
            in_response_to: to.in_response_to.clone(),
            issuer: to.idp.clone(),
            status: status("Responder").to_string(),
            status_message: "the identity provider could not sign its \
                             answer, so none is given"
                .to_string(),
            ..response::ResponseOptions::default()
        });
        soap(response::soap_envelope(&xml), Some(failure.code))
    }

    // The assertion a query is answered with, or why it is not. The outer
    // error is a signature that could not be made.
    #[allow(clippy::type_complexity)]
    fn attributes_asked(
        &self,
        visit: &Visit,
        doc: &Document,
        query: NodeId,
        to: &To,
    ) -> Result<Result<String, NotAnswered>, SigningFailure> {
        let sp = to.sp.as_str();
        let no = |code, said, sub, why: String| {
            Ok(Err(NotAnswered::new(code, said, sub, why)))
        };
        if sp.is_empty() {
            return no(
                codes::STS_SAML_0095,
                "Requester",
                "",
                "the AttributeQuery names no <Issuer>, and the Issuer is who \
                 the answer is for."
                    .to_string(),
            );
        }
        let mode = &self.deps().mode;
        if !mode.publishes_metadata_for_unregistered_providers()
            && !self.is_registered(sp)
        {
            return no(
                codes::STS_SAML_0082,
                "Requester",
                "RequestDenied",
                format!(
                    "no SAML 2.0 service provider is registered here as \
                     \"{sp}\"."
                ),
            );
        }
        if let Some(p) = self.envelope_problem(
            visit,
            &Envelope {
                what: "AttributeQuery",
                version: &attribute(doc, query, "Version"),
                issue_instant: &attribute(doc, query, "IssueInstant"),
                destination: &attribute(doc, query, "Destination"),
                signed: false,
            },
        ) {
            return no(p.code, "Requester", "", p.why);
        }
        let fields = self.fields_of(sp);
        let fresh = self.freshness(&fields);
        if fresh.state == "expired" {
            return no(
                codes::STS_SAML_0074,
                "Requester",
                "RequestDenied",
                fresh.why,
            );
        }
        let caller =
            self.soap_caller(visit, doc, query, "AttributeQuery", &fields);
        if caller.refuse {
            return no(
                caller.error_code.unwrap_or(codes::STS_SAML_0077),
                "Requester",
                "RequestDenied",
                caller.why,
            );
        }
        let name_id = first_local(doc, query, "NameID");
        let of = |name: &str| {
            name_id
                .map(|id| attribute(doc, id, name))
                .unwrap_or_default()
        };
        let name = name_id
            .map(|id| doc.text(id).trim().to_string())
            .unwrap_or_default();
        let format = match of("Format") {
            f if f.is_empty() => name_id_format("unspecified").to_string(),
            f => f,
        };
        let Some(session) = self.session_given(sp, &name, &format) else {
            tracing::info!(
                "saml2: an AttributeQuery from \"{sp}\" named \"{name}\", \
                 which no live session here gave it; UnknownPrincipal."
            );
            return no(
                codes::STS_SAML_0094,
                "Requester",
                "UnknownPrincipal",
                "no session here gave this service provider that NameID (or \
                 it has ended); an attribute query is answered only about a \
                 subject the asking service provider was signed in for by \
                 this identity provider."
                    .to_string(),
            );
        };
        let gate = self.gate(sp, &session, GivenTo::Service);
        if !gate.allowed {
            let code = match gate.detail.get("retiring") {
                Some(Json::Bool(true)) => codes::STS_CORE_0121,
                _ => codes::STS_SAML_0010,
            };
            return no(
                code,
                "Responder",
                "RequestDenied",
                gate.why.to_string(),
            );
        }
        let asked: Vec<(String, String)> = doc
            .descendants(query)
            .into_iter()
            .filter(|id| {
                *id != query
                    && doc.element(*id).is_some_and(|e| e.local == "Attribute")
            })
            .map(|id| {
                (attribute(doc, id, "Name"), attribute(doc, id, "NameFormat"))
            })
            .collect();
        let mut released = self.attributes_for(&session["user"]);
        released.retain(|row| {
            asked.is_empty()
                || asked.iter().any(|(name, format)| {
                    *name == row.name
                        && (format.is_empty() || *format == row.name_format)
                })
        });
        let count = released.len();
        let built = self.assertion(
            &text(&session["user"]["username"]),
            sp,
            AssertionOptions {
                issuer: to.idp.clone(),
                name_id_format: format,
                name_id_value: Some(name.clone()),
                name_qualifier: of("NameQualifier"),
                sp_name_qualifier: of("SPNameQualifier"),
                attributes: released,
                attribute_query: true,
                ..AssertionOptions::default()
            },
        )?;
        Ok(match self.seal_assertion(sp, built) {
            Ok(xml) => {
                tracing::info!(
                    "saml2: answered an AttributeQuery from \"{sp}\" about \
                     {name} with {count} attribute(s)."
                );
                Ok(xml)
            }
            Err(why) => Err(NotAnswered::new(
                codes::STS_SAML_0011,
                "Responder",
                "",
                format!(
                    "the assertion for this service provider is to be \
                     encrypted and could not be ({why})."
                ),
            )),
        })
    }

    // The live session that gave a service provider this NameID.
    fn session_given(
        &self,
        sp: &str,
        name: &str,
        format: &str,
    ) -> Option<Json> {
        if name.is_empty() {
            return None;
        }
        let sessions = &self.deps().sessions;
        sessions
            .store()
            .entries()
            .into_iter()
            .map(|(_, session)| session)
            .find(|session| {
                let there = &session["saml2ServiceProviders"][sp];
                there.get("nameId").is_some()
                    && self.gave_name_id(session, sp, name, format)
                    && sessions.session_ended(Some(session), 0.0).is_empty()
            })
    }
}
