// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SAML 1.1 IN THE RUNTIME (`saml/saml11_sso.ts`): the two browser profiles
//! and the SAML responder, over the parts SAML 2.0 stands on.
//!
//! | Module | What |
//! |---|---|
//! | [`transfer`] | the inter-site transfer service, where a flow starts |
//! | [`issue`] | the assertion, the Response, and their delivery |
//! | [`responder`] | the back channel: artifacts, references and queries |
//! | [`words`] | the pages that say what an endpoint takes |
//!
//! **SAML 1.1 HAS NO REQUEST MESSAGE**, so nothing says who a flow is for
//! but a parameter, a path or a guess, and a refusal is a page here: there
//! is no Response a relying party would recognise as its answer.

use std::sync::Arc;

use axum::http::Method;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_saml::binding::encode_uri_component;
use sts_saml::saml11_profile::{self as wire, AUTOPOST_PATH};
use sts_saml::signing_failure::SigningFailure;
use sts_saml::sp_metadata::values_of;

use super::admin::{acted, no, paged, query, said, shown, with_endpoints};
use super::parties::slug_of;
use super::{at, truthy_of, Saml, Scoped, Served};
use crate::browser_sso::{Refused, Visit};
use crate::family::Family;
use crate::family_oid4vc::{answer, plain};

mod issue;
mod responder;
mod transfer;
mod words;

const BASE_PATH: &str = "/saml11";
const SSO_PATH: &str = "/saml11/sso";
const RESPONDER_PATH: &str = "/saml11/responder";
const METADATA_PATH: &str = "/saml11/metadata";
const PROTOCOL: &str = "SAML 1.1";
/// Shared with WS-Federation: a relying party that takes the same assertion
/// through either is one application.
const RP_KIND: &str = "saml11-relying-party";

// A hot path, a table read: no span.
fn profile_uri(name: &str) -> &'static str {
    sts_saml::model::term("saml11.profile", name)
}

/// The browser profile an assertion goes by.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Post,
    Artifact,
}

impl Profile {
    fn uri(self) -> &'static str {
        profile_uri(self.name())
    }
    fn name(self) -> &'static str {
        match self {
            Profile::Post => "post",
            Profile::Artifact => "artifact",
        }
    }
}

/// `endpointsFor(base, rp)`.
struct Endpoints {
    sso: String,
    responder: String,
    metadata: String,
}

/// A refusal's page.
#[derive(Default)]
struct Said<'a> {
    status: u16,
    code: Option<ErrorCode>,
    title: &'a str,
    detail: String,
    background: &'a str,
    page_key: &'a str,
    case_only: bool,
    rp: &'a str,
    acs: &'a str,
    /// `None`: the request's own.
    target: Option<&'a str>,
}

/// SAML 1.1, over SAML 2.0's parts.
pub(crate) struct Saml11 {
    saml: Arc<Saml>,
}

impl Served for Saml11 {
    fn saml(&self) -> &Saml {
        &self.saml
    }
}

impl Saml11 {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn family(saml: Arc<Saml>) -> Arc<dyn Family> {
        Arc::new(Saml11Family(Arc::new(Saml11 { saml })))
    }

    /// `providerId()`: this realm's issuer.
    fn provider(&self, visit: &Visit) -> String {
        self.saml.entity_id(visit)
    }

    fn endpoints(&self, base: &str, rp: &str) -> Endpoints {
        let suffix = match rp {
            "" => String::new(),
            rp => format!("/{}", encode_uri_component(&slug_of(rp))),
        };
        Endpoints {
            sso: format!("{base}{SSO_PATH}{suffix}"),
            responder: format!("{base}{RESPONDER_PATH}{suffix}"),
            metadata: format!("{base}{METADATA_PATH}{suffix}"),
        }
    }

    // `isRegisteredRelyingParty()`.
    fn is_registered(&self, rp: &str) -> bool {
        self.saml.is_registered_as(rp, RP_KIND, "saml11")
    }

    // `refusedUnregistered()`.
    fn refused_unregistered(
        &self,
        scoped: &Scoped,
        path: &str,
    ) -> Option<Response> {
        let mode = &self.saml.deps().mode;
        if scoped.entity_id.is_empty()
            || mode.publishes_metadata_for_unregistered_providers()
            || self.is_registered(&scoped.entity_id)
        {
            return None;
        }
        Some(plain(
            404,
            Some(codes::STS_SAML_0083),
            &[("cache-control", "no-store")],
            &format!(
                "There is no SAML 1.1 relying party registered here as {}, so \
                 {path} has nothing to answer for it. This identity provider \
                 publishes itself only to a relying party an operator \
                 registered (product mode).\n",
                sts_mgmt_api::request::said_name(&scoped.entity_id)
            ),
        ))
    }

    // `recordRelyingParty()`.
    fn record(&self, detail: Json) {
        if self.saml.on("", "saml11.autocreateApplications") {
            self.saml.seen(&detail);
        }
    }

    // `samlError()`.
    fn error(&self, visit: &Visit, said: &Said<'_>) -> Response {
        let params = visit.params();
        let given = |name: &str| {
            let held = params.iter().find(|(n, _)| n == name);
            held.map(|(_, v)| v.clone()).unwrap_or_default()
        };
        let or = |told: &str, name: &str| match told {
            "" => given(name),
            told => told.to_string(),
        };
        let target = match said.target {
            Some(target) => target.to_string(),
            None => match given("TARGET") {
                target if target.is_empty() => given("target"),
                target => target,
            },
        };
        let username = self
            .saml
            .browser
            .session(visit)
            .map(|s| super::text(&s["user"]["username"]))
            .unwrap_or_default();
        let mut background = Vec::new();
        if !said.case_only || said.background.is_empty() {
            background.push("saml11".to_string());
        }
        if !said.background.is_empty() {
            background.push(said.background.to_string());
        }
        self.saml.browser.refusal(
            visit,
            &Refused {
                status: said.status,
                code: said.code,
                namespace: "samlErrors",
                title: if said.status == 503 { "busy" } else { "signIn" },
                page_key: said.page_key,
                params: &[],
                background,
                diagnostics: vec![
                    ("providerId", or(said.rp, "providerId")),
                    ("acsUrl", or(said.acs, "shire")),
                    ("target", target),
                    ("binding", String::new()),
                    ("signedInAs", username),
                    ("summary", said.title.to_string()),
                    ("detail", said.detail.clone()),
                ],
            },
        )
    }

    // `signingFailedPage()`.
    fn unsigned(&self, visit: &Visit, failure: &SigningFailure) -> Response {
        self.error(
            visit,
            &Said {
                status: 500,
                code: Some(failure.code),
                title: &format!("The {} could not be signed", failure.what),
                detail: format!(
                    "This identity provider could not sign the {}, so it sent \
                     nothing to the relying party. Why is in the log, under \
                     the code the failure was recorded with.",
                    failure.what
                ),
                background: "signingFailed",
                page_key: "signingFailed",
                case_only: true,
                ..Said::default()
            },
        )
    }

    fn refused_repeat(&self, visit: &Visit) -> Option<Response> {
        let name = visit.repeated()?;
        Some(self.error(
            visit,
            &Said {
                status: 400,
                code: Some(codes::STS_CORE_0173),
                title: "A parameter was given more than once",
                detail: format!(
                    "The request gives \"{name}\" more than once, in the \
                     query string, in the body, or in both. A SAML 1.1 \
                     profile defines one value of each parameter."
                ),
                ..Said::default()
            },
        ))
    }

    fn page(&self, title: &str, inner: &str) -> Response {
        answer(
            200,
            "text/html",
            &[("cache-control", "no-store")],
            wire::page(title, inner, " lang=\"en\""),
            true,
        )
    }

    // `serveMetadata()`: the one document both versions publish.
    fn metadata(self: &Arc<Self>, visit: &Visit, segment: &str) -> Response {
        let scoped = self.saml.scoped(segment);
        let place = format!("{METADATA_PATH}/{{rp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        if !scoped.entity_id.is_empty() {
            self.record(json!({
                "identifier": scoped.entity_id,
                "kind": RP_KIND,
                "protocol": PROTOCOL,
                "counts": false,
                "note": if scoped.known {
                    "its SAML 1.1 identity provider metadata was fetched"
                } else {
                    "first seen when its SAML 1.1 identity provider metadata \
                     was asked for"
                },
                "fields": { "samlEntityId": scoped.entity_id },
            }));
        }
        self.saml.document("saml11", visit, &scoped.entity_id)
    }

    fn facts(&self, base: &str, rp: &str) -> Json {
        let at = self.endpoints(base, rp);
        let settings = &self.saml.deps().settings;
        json!({
            "identifier": rp,
            "slug": if rp.is_empty() { String::new() } else { slug_of(rp) },
            "idpProviderId": crate::saml::issuer_of(settings, base),
            "metadataUrl": at.metadata,
            "ssoUrl": at.sso,
            "responderUrl": at.responder,
        })
    }

    // `saml11ListJson()`.
    fn list(&self, asked: &Asked<'_>) -> Json {
        let rows = self.saml.parties_of(asked, RP_KIND);
        let (rows, paging) = paged(asked, "", "relying parties", &rows);
        let rows: Vec<Json> = rows
            .iter()
            .map(|row| {
                let id = super::text(&row["identifier"]);
                let mut out = self.facts(asked.base, &id);
                Saml::counted(&mut out, row);
                Self::spoken(&mut out, &row["fields"]);
                out
            })
            .collect();
        let stack = &self.saml.stack;
        json!({
            "relyingParties": rows,
            "paging": paging,
            "unscopedMetadata": self.endpoints(asked.base, "").metadata,
            "settings": asked
                .setup
                .map(|setup| setup.page_settings("/admin/saml11")),
            "artifactsAwaitingResolution": stack.artifacts11.len(),
            "assertionsHeldByReference": stack.assertions11.len(),
            "flowsHeldForSignIn": stack.flows11.len(),
            "kind": RP_KIND,
        })
    }

    // The addresses, formats and browser profiles an entry has shown.
    fn spoken(out: &mut Json, fields: &Json) {
        let list = |name: &str| values_of(fields.get(name));
        let profiles: Vec<String> = list("samlResponseBinding")
            .into_iter()
            .filter(|one| {
                [Profile::Post, Profile::Artifact]
                    .iter()
                    .any(|p| p.uri() == one)
            })
            .collect();
        out["assertionConsumerServices"] =
            json!(list("samlAssertionConsumerService"));
        out["nameIdFormats"] = json!(list("samlNameIdFormat"));
        out["profiles"] = json!(profiles);
    }

    // `saml11DetailJson()`.
    fn drawn(&self, asked: &Asked<'_>, rp: &str) -> Json {
        let row = self.saml.apps().get(rp);
        let mut out = self.facts(asked.base, rp);
        let of = |name: &str| row.as_ref().map(|r| r[name].clone());
        // An origin and nothing after it is what a TARGET is guessed from.
        let guessed =
            transfer::origin_of(rp).len() == rp.len() && !rp.is_empty();
        out["registered"] = json!(row.is_some());
        out["identifierLooksGuessed"] = json!(guessed);
        out["name"] = of("name").unwrap_or_else(|| json!(""));
        out["authentications"] = of("authentications")
            .filter(|n| truthy_of(Some(n)))
            .unwrap_or_else(|| json!(0));
        Self::spoken(&mut out, &of("fields").unwrap_or_else(|| json!({})));
        out
    }

    // `saml11Action()`.
    fn action(&self, asked: &Asked<'_>) -> sts_registers::applications::Marked {
        let rp = said(asked.body, "rp").trim().to_string();
        if rp.is_empty() {
            return no(
                codes::STS_ADMIN_0538,
                "Name the relying party by its identifier, in `rp`.",
            );
        }
        if asked.action != "register" {
            return no(
                codes::STS_ADMIN_0500,
                format!(
                    "Unknown action \"{}\". There is one: register.",
                    asked.action
                ),
            );
        }
        let shire = said(asked.body, "shire").trim().to_string();
        if shire.is_empty() {
            return no(
                codes::STS_ADMIN_0851,
                "Name the relying party's assertion consumer service URL in \
                 `shire`.",
            );
        }
        self.saml.register(
            &json!({
                "identifier": rp, "kind": RP_KIND, "protocol": PROTOCOL,
                "note": "registered as a SAML 1.1 relying party from the \
                         admin console",
                "fields": {
                    "samlEntityId": rp,
                    "samlAssertionConsumerService": shire,
                },
            }),
            format!(
                "Registered. Its identity provider metadata is at \
                 /saml11/metadata/{}, and it would have been created by the \
                 first flow or metadata fetch anyway — registering it early \
                 is what gives you a document to hand somebody now, and a \
                 name to put in providerId so that nothing has to be guessed.",
                encode_uri_component(&slug_of(&rp))
            ),
        )
    }

    fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        tokio::task::block_in_place(|| {
            self.saml.shared.door.refresh();
            if !asked.action.is_empty() {
                return Some(acted(self.action(asked), codes::STS_API_0048));
            }
            if asked.operation_id != "getSaml11RelyingParties" {
                return None;
            }
            let body = match query(asked, "rp").as_str() {
                "" => self.list(asked),
                rp => self.drawn(asked, rp),
            };
            Some(shown(with_endpoints(body, asked)))
        })
    }
}

struct Saml11Family(Arc<Saml11>);

impl Family for Saml11Family {
    fn name(&self) -> &'static str {
        "saml11"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.0.administer(asked)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let me = &self.0;
        let none = crate::oauth::unrouted;
        let both = |path: &str| [path.to_string(), format!("{path}/{{rp}}")];
        let http = &me.saml.deps().http;
        let mut router = me.describe_routes().route(
            AUTOPOST_PATH,
            get(|| async { crate::saml::script(wire::AUTOPOST_SCRIPT) })
                .fallback(none),
        );
        for path in both(METADATA_PATH) {
            router = router.route(
                &path,
                get(at(me, false, Saml11::metadata)).fallback(none),
            );
        }
        for path in both(SSO_PATH) {
            http.declare_repeat_door(Method::GET, &path);
            http.declare_repeat_door(Method::POST, &path);
            router = router.route(
                &path,
                get(at(me, true, Saml11::transfer))
                    .post(at(me, true, Saml11::transfer))
                    .fallback(none),
            );
        }
        router
            .route(
                RESPONDER_PATH,
                get(at(me, false, Saml11::describe_responder))
                    .post(at(me, false, Saml11::respond))
                    .fallback(none),
            )
            .route(
                &format!("{RESPONDER_PATH}/{{rp}}"),
                post(at(me, false, Saml11::respond)).fallback(none),
            )
    }
}
