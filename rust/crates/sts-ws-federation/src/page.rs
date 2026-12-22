// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PAGES A BROWSER IS SENT: the shell, the form that posts the sign-in
//! response to the relying party with its one script, and what the endpoint
//! says of itself when it is followed bare.
//!
//! The words come through [`Words`], so a page is the same markup in every
//! language and a test can read which message goes where. Every value a
//! caller or an entry supplied is escaped where it is written.

use sts_core::errors::{codes, ErrorCode};
use sts_credentials::phishing::{URI_PHR, URI_PHRH};
use sts_http::error_page;
use sts_http::i18n::Translator;
use sts_ws_trust::model::{self, escape};

/// The passive requestor endpoint, for sign-in and sign-out alike.
pub const PASSIVE_PATH: &str = "/wsfed";
/// The sign-in this identity provider starts (#712).
pub const INITIATE_PATH: &str = "/wsfed/initiate";
/// One registered relying party's metadata (#494).
pub const METADATA_PATH: &str = "/wsfed/metadata";
/// The shared metadata, where AD FS put it and relying parties look.
pub const FEDERATION_METADATA_PATH: &str =
    "/FederationMetadata/2007-06/FederationMetadata.xml";
/// The auto-post script's address.
pub const AUTOPOST_PATH: &str = "/wsfed/autopost.js";

/// `/wsfed/autopost.js`, served as it is and named by its hash.
pub const AUTOPOST_SCRIPT: &str = "(function () {\n  \
    var f = document.getElementById(\"wsfed-form\");\n  \
    if (f) { f.submit(); }\n})();\n";

/// `page()`'s style sheet, inline because `app.js` sets `default-src
/// 'none'` with `style-src 'unsafe-inline'`.
const PAGE_STYLE: &str = concat!(
    "body{font-family:system-ui,-apple-system,\"Segoe UI\",Arial,",
    "sans-serif;background:#f4f4f7;margin:0;padding:2rem;color:#222;",
    "line-height:1.45}.card{background:#fff;border:1px solid #d5d5dd;",
    "border-radius:10px;padding:24px 28px;max-width:52rem;margin:0 auto;",
    "box-shadow:0 6px 24px rgba(0,0,0,.08)}h1{font-size:1.3em;",
    "margin:0 0 4px;color:#12107c}h2{font-size:1em;margin:1.4em 0 .4em}",
    "p.sub{color:#666;font-size:.85em;margin:0 0 18px}label{display:block;",
    "font-size:.85em;font-weight:600;margin:12px 0 4px}input[type=text],",
    "input[type=password]{width:100%;box-sizing:border-box;",
    "padding:8px 10px;border:1px solid #bbb;border-radius:5px;",
    "font-size:1em}.row{display:flex;gap:10px;margin-top:20px}button{",
    "padding:9px 14px;border-radius:5px;border:1px solid #12107c;",
    "background:#12107c;color:#fff;font-size:.95em;cursor:pointer}",
    "button.secondary{background:#fff;color:#12107c}.err{",
    "background:#fdecea;border:1px solid #f5c6c2;color:#b00020;",
    "padding:8px 10px;border-radius:5px;font-size:.9em;margin-bottom:12px}",
    ".ok{background:#e8f5e9;border:1px solid #a5d6a7;padding:8px 10px;",
    "border-radius:5px;font-size:.9em;margin-bottom:12px}table{",
    "border-collapse:collapse;width:100%;margin:.5rem 0 1rem;",
    "font-size:.85em}th,td{border:1px solid #ddd;padding:.35rem .55rem;",
    "text-align:left;vertical-align:top}th{background:#f0f0f5}.pass{",
    "color:#0b6b4f;font-weight:600;white-space:nowrap}.fail{color:#b00020;",
    "font-weight:600;white-space:nowrap}.meta{margin-top:18px;",
    "padding-top:12px;border-top:1px solid #eee;font-size:.78em;color:#666;",
    "word-break:break-all}.meta div{margin:3px 0}pre{background:#f4f4f8;",
    "border:1px solid #e2e2ea;border-radius:5px;padding:.6rem;",
    "font-size:.75rem;overflow-x:auto;white-space:pre-wrap;",
    "word-break:break-all}code{font-family:ui-monospace,SFMono-Regular,",
    "Menlo,monospace;font-size:.85em;background:#f4f4f8;",
    "padding:.1rem .25rem;border-radius:3px;word-break:break-all}a{",
    "color:#12107c}ul{margin:.3em 0;padding-left:1.2em}li{margin:.2em 0}",
);

/// A page's words, in the language it is drawn in.
pub trait Words {
    /// `t.has(key)`.
    fn has(&self, key: &str) -> bool;
    /// `t.html(key, params)`: the message's markup kept, every parameter
    /// escaped.
    fn html(&self, key: &str, params: &[(&str, &str)]) -> String;
    /// `t.text(key, params)`: plain, for the caller to escape.
    fn text(&self, key: &str, params: &[(&str, &str)]) -> String;
    /// `PageLocale.htmlAttributes(t)`.
    fn html_attributes(&self) -> String;
}

impl Words for Translator<'_> {
    fn has(&self, key: &str) -> bool {
        Translator::has(self, key)
    }

    fn html(&self, key: &str, params: &[(&str, &str)]) -> String {
        error_page::html(self, key, params)
    }

    fn text(&self, key: &str, params: &[(&str, &str)]) -> String {
        error_page::text(self, key, params)
    }

    fn html_attributes(&self) -> String {
        error_page::html_attributes(self)
    }
}

/// `page(title, inner, t)`: the one shell. With no words the page is
/// English.
#[tracing::instrument(level = "debug", skip_all)]
pub fn page(title: &str, inner: &str, t: Option<&dyn Words>) -> String {
    let attributes =
        t.map_or_else(|| " lang=\"en\"".to_string(), Words::html_attributes);
    format!(
        "<!DOCTYPE html>\n<html{attributes}><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, \
         initial-scale=1\"><title>{}</title><style>{PAGE_STYLE}</style>\
         </head><body><div class=\"card\">{inner}</div></body></html>\n",
        escape(title)
    )
}

/// What the auto-post form carries.
#[derive(Clone, Copy, Debug)]
pub struct Post<'a> {
    /// Where, and nowhere else.
    pub wreply: &'a str,
    /// The RSTR.
    pub wresult: &'a str,
    /// Echoed byte for byte, or ''.
    pub wctx: &'a str,
    pub realm: &'a str,
    pub token_type: &'a str,
    /// The leaving notice's controls (`RedirectNotice.rememberControl()`
    /// and `cancelMarkup()`), where the person is held before leaving. No
    /// script posts such a page.
    pub hold: Option<&'a str>,
}

/// `signInResponsePage()`: the form, and what it is about to do.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_response(p: &Post<'_>, t: &dyn Words) -> String {
    let wa = model::term("wsfed.request", "signIn");
    let wctx = if p.wctx.is_empty() {
        String::new()
    } else {
        format!(
            "<input type=\"hidden\" name=\"wctx\" value=\"{}\">",
            escape(p.wctx)
        )
    };
    let echoed = if p.wctx.is_empty() {
        t.html("handoff.wsfed.wctxNone", &[])
    } else {
        t.html("handoff.wsfed.wctxEchoed", &[("wctx", p.wctx)])
    };
    let last = if p.hold.is_some() {
        t.html("handoff.common.leaving.held", &[])
    } else {
        t.html("handoff.common.autopost", &[("script", AUTOPOST_PATH)])
    };
    format!(
        "<h1>{}</h1><p class=\"sub\">{}</p><form method=\"post\" \
         action=\"{}\" id=\"wsfed-form\"><input type=\"hidden\" name=\"wa\" \
         value=\"{wa}\"><input type=\"hidden\" name=\"wresult\" value=\"{}\">\
         {wctx}<div class=\"row\"><button type=\"submit\">{}</button></div>\
         </form>{}<div class=\"meta\"><div>wa: <code>{wa}</code></div>\
         <div>{}</div><div>{}</div><div>{}</div><div>{echoed}</div>\
         <div>{last}</div></div>",
        t.html("handoff.wsfed.signingIn.heading", &[]),
        t.html("handoff.wsfed.signingIn.sub", &[]),
        escape(p.wreply),
        escape(p.wresult),
        t.html("handoff.common.continueToRp", &[]),
        p.hold.unwrap_or(""),
        t.html("handoff.wsfed.postingTo", &[("destination", p.wreply)]),
        t.html("handoff.wsfed.realm", &[("realm", p.realm)]),
        t.html("handoff.wsfed.tokenType", &[("tokenType", p.token_type)]),
    )
}

/// `sendSignInResponse()`'s document. `script` is the tag the response's
/// script set drew (`ScriptSet::tag()`), '' where the page is held.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_response_document(
    p: &Post<'_>,
    t: &dyn Words,
    script: &str,
) -> String {
    page(
        &t.text("handoff.wsfed.signingIn.title", &[]),
        &format!("{}{script}", sign_in_response(p, t)),
        Some(t),
    )
}

/// The title of the endpoint's own page.
pub const DESCRIPTION_TITLE: &str = "WS-Federation passive requestor endpoint";

/// What a metadata path naming no registered relying party is answered
/// with: a 404 marked with the code, `text/plain` and `no-store`.
#[tracing::instrument(level = "debug")]
pub fn no_such_metadata(segment: &str) -> (ErrorCode, String) {
    (
        codes::STS_WSFED_0019,
        format!(
            "There is no WS-Federation relying party registered here as \
             \"{segment}\", so it has no metadata of its own: a wtrealm \
             nobody registered is issued under the shared entityID, \
             published at {FEDERATION_METADATA_PATH}.\n"
        ),
    )
}

/// `descriptionPage(base)`: what a bare `GET /wsfed` says, in English like
/// the rest of the service's descriptions of itself.
#[tracing::instrument(level = "debug")]
pub fn description(
    issuer: &str,
    base: &str,
    verifies_credentials: bool,
    accepts_unregistered: bool,
) -> String {
    let who = if verifies_credentials {
        "the person signs in at the sign-in screen, and the identity verified \
         there becomes the subject of the assertion."
    } else {
        "the username typed at the sign-in screen becomes the subject of the \
         assertion, and in development mode no password is checked."
    };
    let wreply = if accepts_unregistered {
        "Where the response is POSTed. Optional — with none it goes to the \
         <code>wsfedReplyUrl</code> registered on the wtrealm's application \
         entry, and with none registered the request is refused. In \
         development mode, which this realm is in, it is not validated \
         against any registration, like every other return URL here."
    } else {
        "Where the response is POSTed. This realm is in PRODUCT mode, so it \
         must be one of the <code>wsfedReplyUrl</code> values on the \
         wtrealm's application entry, compared exactly; with none, the \
         registered one is used."
    };
    let wauth = format!(
        "The authentication method demanded. A password method is honoured; a \
         HARDWARE TOKEN one is met by a security key in either role; a \
         MULTI-FACTOR one only by two real factors, so a passwordless key \
         does not answer it. A session that does not meet either is a \
         STEP-UP: the person is sent to sign in again with a second factor \
         required, and the assertion reports the method that actually \
         happened. Still unmet after that one attempt, the request is \
         refused. <code>{URI_PHR}</code> and <code>{URI_PHRH}</code> are a \
         passkey step-up of the same one trip. The second is met only when \
         the realm records the key as hardware-protected. The assertion \
         carries the class the session earned, and otherwise the method it \
         has always reported. Any other value is refused rather than \
         answered with a claim that did not happen."
    );
    let rows: String = [
        (
            "wa",
            "Required. <code>wsignin1.0</code>, <code>wsignout1.0</code> or \
             <code>wsignoutcleanup1.0</code>.",
        ),
        (
            "wtrealm",
            "Required for sign-in. The relying party's identifier, and the \
             assertion's audience restriction.",
        ),
        ("wreply", wreply),
        (
            "wctx",
            "Echoed back byte for byte and never interpreted. It is the \
             relying party's state.",
        ),
        (
            "wct",
            "The request timestamp. Recorded with its skew from this clock; \
             not enforced.",
        ),
        (
            "wfresh",
            "The maximum age of the authentication, in MINUTES. 0 forces the \
             screen; N re-shows it when the session authenticated longer than \
             N minutes ago.",
        ),
        ("wauth", &wauth),
        (
            "whr",
            "The home realm. Recorded and shown on the screen; this service \
             is the only identity provider here, so nothing is forwarded.",
        ),
        (
            "wreq",
            "An RST by value. Its <code>TokenType</code> selects the token; \
             an <code>AppliesTo</code> that disagrees with wtrealm is logged, \
             and wtrealm wins.",
        ),
        (
            "wreqptr",
            "Refused. It names a URL for the identity provider to fetch, and \
             fetching an arbitrary URL from a query parameter is a \
             server-side request forgery.",
        ),
        (
            "wp, wencoding",
            "Recorded in the log. No policy is enforced.",
        ),
        (
            "tokenType, trust",
            "NON-SPEC: <code>tokenType=saml2</code> asks for a SAML 2.0 \
             assertion instead of the SAML 1.1 default, and \
             <code>trust=1.3</code> wraps it in a ws-sx 200512 RSTR \
             Collection instead of a 2005/02 RequestSecurityTokenResponse.",
        ),
    ]
    .iter()
    .map(|(name, what)| {
        format!("<tr><td><code>{name}</code></td><td>{what}</td></tr>")
    })
    .collect();
    format!(
        "<h1>WS-Federation 1.2 — passive requestor endpoint</h1><p \
         class=\"sub\">Issuer <code>{}</code> at <code>{}{PASSIVE_PATH}</code>\
         </p><p>This endpoint takes a <code>wa</code> parameter, by GET or by \
         form POST, and signs a browser in to a relying party by POSTing it a \
         token (section 13.2.2). It authenticates nobody itself: {who}</p>\
         <h2>Try it</h2><ul><li><a href=\"{FEDERATION_METADATA_PATH}\">\
         {FEDERATION_METADATA_PATH}</a> — the signed federation metadata, \
         which is what a relying party should be configured from.</li><li>\
         <code>{METADATA_PATH}/{{rp}}</code> — one registered relying party's \
         own metadata (#494), naming the entityID its assertions are issued \
         under: <code>&lt;entityID&gt;:&lt;application&gt;</code>, the name \
         SAML 2.0 and WS-Trust give the same application. A wtrealm nobody \
         registered gets the shared one.</li></ul><h2>Sign-in request \
         parameters (section 13.2.1)</h2><table><thead><tr><th>Parameter\
         </th><th>What this service does with it</th></tr></thead><tbody>\
         {rows}</tbody></table><h2>Token encryption</h2><p>A relying party \
         whose application entry carries \
         <code>samlEncryptionCertificate</code> receives its token encrypted \
         to that certificate, signed first: a SAML 2.0 token as \
         <code>saml:EncryptedAssertion</code>, a SAML 1.1 token as an \
         <code>xenc:EncryptedData</code> in the RequestedSecurityToken. The \
         content is AES-256-GCM and the key is wrapped with RSA-OAEP \
         (SHA-256, MGF1-SHA-256), agreed by ECDH-ES for an EC certificate. \
         With no certificate registered the token is sent as it is. A \
         registered certificate that cannot be used refuses the sign-in in \
         product mode rather than sending the token in clear.</p><div \
         class=\"meta\"><div>Not implemented, and stated rather than left to \
         be discovered: <code>wresultptr</code> (the response is always by \
         value), the attribute and pseudonym services \
         (<code>wattr1.0</code>, <code>wpseudo1.0</code>, both answered 501), \
         and the WS-Federation metadata exchange over SOAP.</div></div>",
        escape(issuer),
        escape(base),
    )
}
