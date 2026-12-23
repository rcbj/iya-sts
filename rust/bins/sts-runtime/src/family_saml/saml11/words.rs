// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PAGES THAT SAY WHAT A SAML 1.1 ENDPOINT TAKES: `/saml11`, and what
//! the inter-site transfer service and the responder answer a person who
//! opens them. The text is Node's, word for word.

use std::sync::Arc;

use axum::response::Response;
use serde_json::json;
use sts_saml::model::escape;

use super::{
    Saml11, Scoped, BASE_PATH, METADATA_PATH, RESPONDER_PATH, SSO_PATH,
};
use crate::browser_sso::Visit;

const NO_REQUEST: &str = "\
    </code></p><p><strong>SAML 1.1 has no request message.</strong> There is \
    no <code>&lt;AuthnRequest&gt;</code> in this version of the protocol: a \
    flow starts when a browser arrives here carrying a <code>TARGET</code>, \
    and this service answers with a <code>&lt;samlp:Response&gt;</code> the \
    relying party never asked for. That single fact is what most of the \
    differences from <a href=\"/saml2\">the SAML 2.0 profile</a> come out \
    of, including why an error here is this page rather than a \
    Response.</p><h2>Try it</h2><ul>";
const READS: &str = "\
    </a> — the signed identity provider metadata, which is what a relying \
    party should be configured from.</li></ul><h2>What it \
    reads</h2><table><thead><tr><th>Parameter</th><th>What this service does \
    with it</th></tr></thead><tbody>";
const TARGET: &str = "\
    The resource at the relying party the person wants to reach. It is \
    echoed back beside the response byte for byte and never interpreted — \
    SAML 1.1's RelayState. With no providerId and no path segment, its \
    ORIGIN is also what the audience of the assertion is guessed from.";
const SHIRE: &str = "\
    Where the assertion is delivered. Shibboleth's name for the assertion \
    consumer service, and the only thing in this protocol that carries one. ";
const SHIRE_OPEN: &str = "\
    In development mode — this realm's — it is not validated against any \
    registration, like every other return URL here; with none the response \
    goes to the one registered on the relying party's entry, and with none \
    registered the flow is refused.";
const SHIRE_CLOSED: &str = "\
    This realm is in PRODUCT mode, so it must be one of the \
    samlAssertionConsumerService values on the relying party's entry, \
    compared exactly, and there is no fallback.";
const PROVIDER_ID: &str = "\
    Who the assertion is FOR — the audience restriction. Shibboleth's \
    parameter, and the only way a SAML 1.1 relying party can name itself.";
const TIME: &str = "\
    Accepted and ignored. Shibboleth sends it; nothing here reads it, \
    because there is no clock skew setting for this profile to reject a \
    request under.";
const PROFILES: &str = "\
    </tbody></table><h2>The two \
    profiles</h2><p><strong>Browser/POST</strong> (section 4.2) puts the \
    whole signed assertion in a self-submitting form. \
    <strong>Browser/Artifact</strong> (section 4.1) sends a 42-byte \
    reference on a redirect and the relying party fetches the assertion from \
    the SAML responder at <code>";
const LEFT_OUT: &str = "\
    </code> over SOAP — so the assertion never passes through the browser. \
    The assertion says which of the two happened, in its \
    <code>&lt;ConfirmationMethod&gt;</code>, and the two values are not \
    interchangeable.</p><div class=\"meta\"><div>Not implemented, and stated \
    rather than left to be discovered: SAML 1.1 has NO SINGLE LOGOUT — that \
    arrived with SAML 2.0 — so there is no SingleLogoutService here and no \
    way to recall an assertion. No assertion is encrypted. The fifth SAML \
    1.1 request type, AuthorizationDecisionQuery, is refused by name: this \
    service makes no authorization decisions.</div></div>";
const RESPONDER_HEAD: &str = "\
    <h1>SAML 1.1 — the SAML responder</h1><p class=\"sub\">SOAP over HTTP \
    POST at <code>";
const RESPONDER_BODY: &str = "\
    </code></p><p>This is the back channel, and a browser never touches it: \
    a relying party calls it directly, server to server. It answers a \
    <code>&lt;samlp:Request&gt;</code> inside a SOAP envelope, and there are \
    four it understands.</p><table><thead><tr><th>Request</th><th>What comes \
    back</th></tr></thead><tbody><tr><td><code>&lt;samlp:AssertionArtifact&gt;</code></td><td>the \
    assertion that artifact stands for. <strong>One-shot</strong> — \
    resolving destroys it (section \
    3.2.3).</td></tr><tr><td><code>&lt;samlp:AssertionIDReference&gt;</code></td><td>an \
    assertion this service issued, by its AssertionID. Not one-shot: a \
    reference is not a \
    credential.</td></tr><tr><td><code>&lt;samlp:AttributeQuery&gt;</code></td><td>an \
    assertion carrying the attribute statement for the subject named. This \
    is SAML 1.1's attribute authority, and it is the half Shibboleth \
    deployments leaned \
    on.</td></tr><tr><td><code>&lt;samlp:AuthenticationQuery&gt;</code></td><td>an \
    assertion carrying the authentication statement \
    alone.</td></tr></tbody></table><div class=\"meta\"><div><strong>Nothing \
    authenticates a caller here for a QUERY.</strong> In development anybody \
    who can reach this port can ask this responder for an assertion about \
    anybody, by name, with no credential and no attribute release policy. \
    Product mode answers a query only for a REGISTERED relying party (its \
    <code>Resource</code>, or this path's segment) that authenticates as \
    itself — a signed <code>&lt;samlp:Request&gt;</code> or its registered \
    certificate at the TLS handshake — about a subject it holds a live \
    session for from this service, as a real attribute authority does. Every \
    query is logged.</div><div><strong>An ARTIFACT is different:</strong> it \
    is resolved only for the relying party it was issued to, and that party \
    must be authenticated — a signature on the \
    <code>&lt;samlp:Request&gt;</code> or its registered certificate as the \
    TLS client certificate — wherever \
    <code>saml2.requireSignedAuthnRequests</code> requires it (product, by \
    default).</div><div>The fifth SAML 1.1 request type, \
    <code>AuthorizationDecisionQuery</code>, is refused by name: this \
    service makes no authorization decisions.</div></div>";

impl Saml11 {
    /// `GET /saml11`: the description page, or the document it draws.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn describe_routes(self: &Arc<Self>) -> axum::Router {
        let me = self.clone();
        self.saml
            .description_route(BASE_PATH, "SAML 1.1", move |visit| {
                json!({
                    "kind": "saml11",
                    "paths": {
                        "sso": SSO_PATH,
                        "responder": RESPONDER_PATH,
                        "metadata": METADATA_PATH,
                    },
                    "metadata": me.endpoints(&visit.base, "").metadata,
                })
            })
    }

    /// `describeSsoPage()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn describe_sso(
        &self,
        visit: &Visit,
        scoped: &Scoped,
    ) -> String {
        let at = self.endpoints(&visit.base, &scoped.entity_id);
        let open = self.saml.deps().mode.accepts_unregistered_addresses();
        let shire =
            format!("{SHIRE}{}", if open { SHIRE_OPEN } else { SHIRE_CLOSED });
        let rows: String = [
            ("TARGET", TARGET),
            ("shire", &shire),
            ("providerId", PROVIDER_ID),
            ("time", TIME),
        ]
        .iter()
        .map(|(name, what)| {
            format!("<tr><td><code>{name}</code></td><td>{what}</td></tr>")
        })
        .collect();
        format!(
            "<h1>SAML 1.1 — inter-site transfer service</h1><p \
             class=\"sub\">Identity provider <code>{idp}</code> at \
             <code>{sso}{NO_REQUEST}<li><a href=\"{metadata}\">{metadata}\
             {READS}{rows}{PROFILES}{responder}{LEFT_OUT}",
            idp = escape(&self.provider(visit)),
            sso = escape(&at.sso),
            metadata = escape(&at.metadata),
            responder = escape(&at.responder),
        )
    }

    /// `GET /saml11/responder`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn describe_responder(
        self: &Arc<Self>,
        visit: &Visit,
        _: &str,
    ) -> Response {
        let at = self.endpoints(&visit.base, "");
        self.page(
            "SAML 1.1 SAML responder",
            &format!(
                "{RESPONDER_HEAD}{}{RESPONDER_BODY}",
                escape(&at.responder)
            ),
        )
    }
}
