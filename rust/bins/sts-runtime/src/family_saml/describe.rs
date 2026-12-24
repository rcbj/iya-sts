// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PAGES THAT SAY WHAT AN ENDPOINT TAKES: `/saml2`, and what the Single
//! Sign-On and artifact resolution services answer a person who opens them.

use std::sync::Arc;

use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use serde_json::{json, Value as Json};
use sts_saml::assertion::iso_at;
use sts_saml::metadata::{BASE_PATH, METADATA_PATH};
use sts_saml::model::{escape, ns, term};
use sts_saml::sp_signature::Requirement;

use super::{Saml, AA_PATH, ARS_PATH, SLO_PATH, SSO_PATH, UNSOLICITED_PATH};
use crate::browser_sso::Visit;
use crate::family_oid4vc::{answer, now_ms};

impl Saml {
    // `descriptionView(req)`.
    fn description(&self, visit: &Visit) -> Json {
        let at = self.endpoints(&visit.base, "");
        json!({
            "kind": "saml2",
            "idpEntityId": self.entity_id(visit),
            "base": visit.base,
            "paths": {
                "sso": SSO_PATH, "ars": ARS_PATH, "slo": SLO_PATH,
                "unsolicited": UNSOLICITED_PATH, "aa": AA_PATH,
                "metadata": METADATA_PATH,
            },
            "generic": { "sso": at.sso, "slo": at.slo, "ars": at.ars },
        })
    }

    /// `GET /saml2`: the description page, or the document it draws.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn describe_routes(self: &Arc<Self>) -> axum::Router {
        let me = self.clone();
        self.description_route(
            BASE_PATH,
            "SAML 2.0 — Web Browser SSO",
            move |visit| me.description(visit),
        )
    }

    /// A version's description page: `view` is what it is drawn from.
    #[tracing::instrument(level = "debug", skip(self, view))]
    pub(super) fn description_route(
        self: &Arc<Self>,
        path: &'static str,
        title: &'static str,
        view: impl Fn(&Visit) -> Json + Clone + Send + Sync + 'static,
    ) -> axum::Router {
        let me = self.clone();
        axum::Router::new().route(
            path,
            get(move |request: axum::extract::Request| {
                let (me, view) = (me.clone(), view.clone());
                async move {
                    let visit = me.browser.visit(&request).await;
                    me.describe(&visit, path, title, &view(&visit))
                }
            })
            .fallback(crate::oauth::unrouted),
        )
    }

    fn describe(
        &self,
        visit: &Visit,
        path: &str,
        title: &str,
        view: &Json,
    ) -> Response {
        let format = visit
            .params()
            .into_iter()
            .find(|(name, _)| name == "format")
            .map(|(_, value)| value.to_lowercase())
            .unwrap_or_default();
        let as_json = if format.is_empty() {
            crate::family::prefers_json(visit.header("accept"))
        } else {
            format == "json"
        };
        if as_json {
            return answer(
                200,
                "application/json",
                &[("cache-control", "no-store")],
                view.to_string(),
                true,
            );
        }
        let headers: &HeaderMap = &visit.headers;
        let shell = self
            .deps()
            .surfaces
            .shells()
            .description(headers, "", path, title, view);
        let options = sts_http::shell::ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..Default::default()
        };
        sts_http::shell::serve(headers, shell, &options)
    }

    /// `describeSsoPage()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn describe_sso(&self, visit: &Visit, sp: &str) -> String {
        let at = self.endpoints(&visit.base, sp);
        let mode = &self.deps().mode;
        let sign_in = if mode.verifies_credentials() {
            "This realm is in PRODUCT mode, so the person signs in with the \
             password on their directory entry, and a second factor where the \
             realm's authentication policy asks for one."
        } else {
            "This realm is in development mode, so it checks no password: the \
             username typed at the sign-in screen becomes the subject of the \
             assertion."
        };
        let need = Requirement {
            declared: String::new(),
            setting: super::text(
                &self
                    .apps()
                    .setting_for("", "saml2.requireSignedAuthnRequests"),
            ),
            accepts_unsigned: mode.accepts_unsigned_saml_requests(),
        };
        let signature = format!(
            "The Redirect binding's detached signature (section 3.4.4.1) — or, \
             on POST, the enveloped ds:Signature. VERIFIED against the service \
             provider's REGISTERED signing certificates (from its consumed \
             metadata or the console), never the one in the request, and \
             refused when it does not verify. An unsigned request is {}",
            if need.required().0 {
                "REFUSED in this realm (saml2.requireSignedAuthnRequests)."
            } else {
                "accepted in this realm unless the service provider's \
                 metadata says AuthnRequestsSigned."
            }
        );
        let addresses = if mode.accepts_unregistered_addresses() {
            "Where the response goes. In development mode — this realm's — it \
             is not validated against any registration, like every other return \
             URL here, UNLESS the service provider's metadata has been \
             consumed, when it must be one of the endpoints that registered; \
             with none the response goes to the registered default, and with no \
             registered default the request is refused."
        } else {
            "Where the response goes. This realm is in PRODUCT mode, so it must \
             be one of the samlAssertionConsumerService values registered on \
             the service provider's entry, compared exactly; with none, the \
             registered one is used; and there is no fallback."
        };
        let fresh = format!(
            "Required, and refused when it is more than a minute in the \
             future or older than saml2.requestTtlMin — {} minute(s) in this \
             realm — plus a minute of clock disagreement.",
            self.number("saml2.requestTtlMin").round()
        );
        let rows = [
            (
                "SAMLRequest",
                "Required. DEFLATE + base64 on the Redirect binding, plain \
                 base64 on POST — and either is accepted on either, because a \
                 service provider that compresses a POST message is out of \
                 profile and common.",
            ),
            (
                "RelayState",
                "Echoed back byte for byte and never interpreted. It is the \
                 service provider's own state, and an identity provider that \
                 decoded and re-encoded it produces the same symptom as a lost \
                 session.",
            ),
            (
                "SigAlg, Signature",
                &signature,
            ),
            (
                "ProtocolBinding",
                "Which binding the RESPONSE comes back on: HTTP-POST (the \
                 default), HTTP-Redirect or HTTP-Artifact. Anything else is \
                 refused by name.",
            ),
            (
                "AssertionConsumerServiceURL",
                addresses,
            ),
            (
                "NameIDPolicy/@Format",
                "Answered with the format it asks for, whatever it is — unless \
                 the service provider's consumed metadata declares its formats \
                 and this is not one, which is InvalidNameIDPolicy. With none, \
                 the saml2.nameIdFormat setting.",
            ),
            (
                "AssertionConsumerServiceIndex",
                "Chooses a registered endpoint from the service provider's \
                 consumed metadata, and its binding; an index nothing \
                 registered is refused.",
            ),
            (
                "ForceAuthn",
                "Shows the sign-in screen even when a session already exists.",
            ),
            (
                "IsPassive",
                "Never shows it: with no usable session the answer is a \
                 Response carrying NoPassive, which is the status code a \
                 service provider is least likely to have handled.",
            ),
            (
                "RequestedAuthnContext",
                "A class asking for more than one factor takes the opt-out away \
                 at the sign-in screen, as WS-Federation's wauth does with the \
                 same demand.",
            ),
            (
                "Subject/NameID",
                "Read as a hint to pre-fill the sign-in screen, exactly as \
                 OIDC's login_hint is, and never as a claim about who is at the \
                 browser.",
            ),
            (
                "Destination",
                "Where present, it must be the URL the request arrived at, and \
                 a SIGNED request must carry one (saml-core-2.0-os section \
                 3.2.1, saml-bindings-2.0-os sections 3.4.5.2 and 3.5.5.2); \
                 otherwise the request is refused.",
            ),
            (
                "IssueInstant",
                &fresh,
            ),
            (
                "Version",
                "Must be 2.0 (saml-core-2.0-os section 3.2.2.1); anything else \
                 is refused.",
            ),
            (
                "ID",
                "Answered ONCE: the same issuer and ID arriving again inside \
                 the freshness window is refused as a replay, and so is every \
                 request while the store that records them cannot be asked.",
            ),
        ];
        let rows: String = rows
            .iter()
            .map(|(name, what)| {
                format!("<tr><td><code>{name}</code></td><td>{what}</td></tr>")
            })
            .collect();
        let started_here =
            match (self.on(sp, "saml2.idpInitiatedSso"), sp.is_empty()) {
                (true, false) => "Answered for this service provider.",
                (true, true) => {
                    "Answered in this realm unless a service provider's \
                     entry turns it off."
                }
                (false, false) => {
                    "Turned OFF for this service provider \
                     (saml2.idpInitiatedSso)."
                }
                (false, true) => {
                    "OFF in this realm (saml2.idpInitiatedSso) except for a \
                     service provider whose entry turns it on \
                     (saml2IdpInitiatedSso)."
                }
            };
        format!(
            "<h1>SAML 2.0 — Single Sign-On service</h1><p class=\"sub\">\
             Identity provider <code>{idp}</code> at <code>{sso}</code></p>\
             <p>This endpoint takes a <code>SAMLRequest</code> carrying a \
             <code>&lt;samlp:AuthnRequest&gt;</code>, on the HTTP Redirect \
             binding (a GET) or the HTTP POST binding (a form POST), and \
             answers with a <code>&lt;samlp:Response&gt;</code> on whichever \
             binding the request's <code>ProtocolBinding</code> asked for. \
             {sign_in}</p><h2>Try it</h2><ul><li><a href=\"{metadata}\">\
             {metadata}</a> — the signed identity provider metadata, which \
             is what a service provider should be configured from.</li></ul>\
             <h2>What it reads</h2><table><thead><tr><th>Where</th><th>What \
             this service does with it</th></tr></thead><tbody>{rows}\
             </tbody></table><h2>Beside it</h2><ul><li><code>{unsolicited}\
             ?providerId=&lt;entityID&gt;</code> — \
             identity-provider-initiated sign-in: an unsolicited Response \
             (saml-profiles-2.0-os section 4.1.5) to the service provider it \
             names. {started_here}</li><li><code>{aa}</code> — the attribute \
             authority: a SOAP <code>&lt;samlp:AttributeQuery&gt;</code> (the \
             Assertion Query and Request profile, section 6), answered for a \
             service provider about a person it is signed in for.</li></ul>\
             <div class=\"meta\"><div>Not implemented, and stated rather \
             than left to be discovered: the ECP profile and its PAOS \
             binding (refused by name), Name Identifier Management, and the \
             Assertion Query and Request profile's AuthnQuery and \
             AuthzDecisionQuery.</div></div>",
            idp = escape(&self.entity_id(visit)),
            sso = escape(&at.sso),
            metadata = escape(&at.metadata),
            unsolicited = escape(&at.unsolicited),
            aa = escape(&at.aa),
        )
    }

    /// `GET /saml2/ars`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn describe_ars(
        self: &Arc<Self>,
        visit: &Visit,
        _: &str,
    ) -> Response {
        let command = format!(
            "curl -s -X POST {base}{ARS_PATH} \\\n  -H 'Content-Type: \
             text/xml; charset=utf-8' -H 'SOAPAction: \"\"' \\\n  -d \
             '<soap:Envelope xmlns:soap=\"{soap}\"><soap:Body>\
             <samlp:ArtifactResolve xmlns:samlp=\"{samlp}\" \
             xmlns:saml=\"{saml}\" ID=\"_1\" Version=\"2.0\" \
             IssueInstant=\"{now}\"><saml:Issuer>\
             https://sp.example.com/saml</saml:Issuer><samlp:Artifact>\
             THE-SAMLart-VALUE</samlp:Artifact></samlp:ArtifactResolve>\
             </soap:Body></soap:Envelope>'",
            base = visit.base,
            soap = term("saml2.namespace", "soap"),
            samlp = ns::samlp(),
            saml = ns::saml(),
            now = iso_at(now_ms(), 0.0),
        );
        let inner = format!(
            "<h1>Artifact Resolution Service</h1><p class=\"sub\">SOAP over \
             HTTP (saml-bindings-2.0-os section 3.2.3), at <code>{ARS_PATH}\
             </code></p><p>This endpoint takes a POST whose body is a SOAP \
             1.1 envelope carrying a <code>&lt;samlp:ArtifactResolve&gt;\
             </code>, and answers with one carrying a <code>\
             &lt;samlp:ArtifactResponse&gt;</code> with the message inside \
             it. It is a BACK CHANNEL: the browser never touches it, which \
             is the whole point of the artifact profile — the assertion \
             never passes through the user agent at all.</p><h2>By hand</h2>\
             <pre>{}</pre><div class=\"meta\"><div>An artifact resolves \
             EXACTLY ONCE — section 3.6.4.1 — so running that command twice \
             with the same artifact is refused the second time, by design. \
             It also expires: <code>saml2.artifactTtlS</code>.</div></div>",
            escape(&command)
        );
        self.page(
            "Artifact Resolution Service — SAML 2.0",
            &inner,
            " lang=\"en\"",
        )
    }
}
