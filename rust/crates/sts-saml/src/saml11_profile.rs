// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SAML 1.1'S BROWSER PROFILES ON THE WIRE (`saml/saml11_sso.ts`): the
//! `<samlp:Response>`, the page Browser/POST posts it from, and the
//! artifact Browser/Artifact sends in its place.
//!
//! THE ARTIFACT IS SAML 2.0'S WITH A SHORTER HEADER (saml-bindings-1.1
//! section 3.2.4): type 0x0001, the SHA-1 of this provider's name, which is
//! an index and not a hash for security, and twenty random bytes that are
//! the one secret in it. Its store's key is SAML 2.0's
//! ([`crate::artifact::row_key`]).

use base64::Engine;
use sts_core::errors::codes;
use sts_crypto::xmldsig::Placement;

use crate::artifact::source_id;
use crate::assertion::XmlSigner;
use crate::model::{self, escape};
use crate::signing_failure::SigningFailure;

/// The one script the Browser/POST page names.
pub const AUTOPOST_PATH: &str = "/saml11/autopost.js";
/// Its text.
pub const AUTOPOST_SCRIPT: &str = "(function () {\n  var f = document.\
    getElementById(\"saml11-form\");\n  if (f) { f.submit(); }\n})();\n";
/// The stores' handles, Node's.
pub const FLOWS_HANDLE: &str = "saml11_sso.pendingFlows";
pub const ARTIFACTS_HANDLE: &str = "saml11_sso.artifacts";
pub const ASSERTIONS_HANDLE: &str = "saml11_sso.assertionsById";

/// `page()`'s style sheet.
const PAGE_STYLE: &str =
    "body{font-family:system-ui,-apple-system,\"Segoe UI\",Arial,sans-s\
    erif;background:#f4f4f7;margin:0;padding:2rem;color:#222;line-heig\
    ht:1.45}.card{background:#fff;border:1px solid #d5d5dd;border-radi\
    us:10px;padding:24px 28px;max-width:56rem;margin:0 auto;box-shadow\
    :0 6px 24px rgba(0,0,0,.08)}h1{font-size:1.3em;margin:0 0 4px;colo\
    r:#12107c}h2{font-size:1em;margin:1.4em 0 .4em}p.sub{color:#666;fo\
    nt-size:.85em;margin:0 0 18px}.row{display:flex;gap:10px;margin-to\
    p:20px;flex-wrap:wrap}button{font:inherit;padding:.5rem 1rem;borde\
    r-radius:6px;border:1px solid #12107c;background:#12107c;color:#ff\
    f;cursor:pointer}button.alt{background:#fff;color:#12107c}.err{bac\
    kground:#fdf0f0;border:1px solid #e7c3c3;border-radius:6px;padding\
    :.7rem .9rem;color:#8a1f1f;margin:.6em 0}.ok{color:#1a6b2a;font-we\
    ight:600}.bad{color:#8a1f1f;font-weight:600}table{border-collapse:\
    collapse;width:100%;margin:.5em 0;font-size:.85em}th,td{border:1p\
    x solid #e2e2ea;padding:.35rem .5rem;text-align:left;vertical-alig\
    n:top}th{background:#f7f7fb}.meta{margin-top:18px;padding-top:12px\
    ;border-top:1px solid #eee;font-size:.78em;color:#666;word-break:b\
    reak-all}.meta div{margin:3px 0}pre{background:#f4f4f8;border:1px \
    solid #e2e2ea;border-radius:5px;padding:.6rem;font-size:.75rem;ove\
    rflow-x:auto;white-space:pre-wrap;word-break:break-all}code{font-f\
    amily:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em;\
    background:#f4f4f8;padding:.1rem .25rem;border-radius:3px;word-bre\
    ak:break-all}a{color:#12107c}ul{margin:.3em 0;padding-left:1.2em}l\
    i{margin:.2em 0}";

/// `mintArtifact(providerId)` over a given handle.
#[tracing::instrument(level = "debug", skip_all)]
pub fn artifact_of(provider: &str, handle: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(42);
    bytes.extend(0x0001u16.to_be_bytes());
    bytes.extend(source_id(provider));
    bytes.extend(handle);
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `mintArtifact(providerId)`; `None` where there are no random bytes to
/// make its secret of.
#[tracing::instrument(level = "debug")]
pub fn mint(provider: &str) -> Option<String> {
    let handle = sts_crypto::random::random_bytes(20).ok()?;
    Some(artifact_of(provider, &handle))
}

/// `isForeignArtifact(artifact)`: a type 0x0001 artifact whose SourceID
/// names a provider other than this one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_foreign(artifact: &str, provider: &str) -> bool {
    let bytes = crate::binding::node_base64(artifact);
    bytes.len() == 42
        && bytes[..2] == [0, 1]
        && bytes[2..22] != source_id(provider)
}

/// `buildResponse(opts)`'s options.
#[derive(Clone, Debug, Default)]
pub struct Response11 {
    pub id: String,
    pub issue_instant: String,
    pub recipient: String,
    pub in_response_to: String,
    pub status: String,
    pub status_message: String,
    /// The assertion's XML, or empty.
    pub assertion: String,
}

/// `responseXml(opts)`: the Response, unsigned. It names no issuer: SAML
/// 1.1's has no element for one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn response_xml(o: &Response11) -> String {
    let message = if o.status_message.is_empty() {
        String::new()
    } else {
        format!(
            "<samlp:StatusMessage>{}</samlp:StatusMessage>",
            escape(&o.status_message)
        )
    };
    let code = format!("<samlp:StatusCode Value=\"{}\"/>", escape(&o.status));
    let status = format!(
        "<samlp:Status>{}</samlp:Status>",
        model::children(
            "saml11.Status",
            &[("statusCode", &code), ("statusMessage", &message)]
        )
    );
    format!(
        "<samlp:Response xmlns:samlp=\"{}\" xmlns:saml=\"{}\"{}>{}\
         </samlp:Response>",
        model::term("saml11.namespace", "protocol"),
        model::term("saml11.namespace", "assertion"),
        model::attributes(
            "saml11.Response",
            &[
                ("responseId", &o.id),
                ("issueInstant", &o.issue_instant),
                ("recipient", &o.recipient),
                ("inResponseTo", &o.in_response_to),
            ]
        ),
        model::children(
            "saml11.Response",
            &[("status", &status), ("assertion", &o.assertion)]
        )
    )
}

/// `buildResponse(opts)`: signed, as its first child, where a signer is
/// given. One that cannot be signed is not returned (STS-SAML-0033).
#[tracing::instrument(level = "debug", skip_all)]
pub fn build_response(
    o: &Response11,
    signer: Option<&XmlSigner>,
) -> Result<String, SigningFailure> {
    let xml = response_xml(o);
    let Some(signer) = signer else {
        return Ok(xml);
    };
    signer
        .sign_referenced(&xml, Placement::First, &format!("#{}", o.id))
        .map_err(|e| {
            SigningFailure::refuse(
                codes::STS_SAML_0033,
                "SAML 1.1 Response",
                &e,
            )
        })
}

/// The words of the Browser/POST page, already translated. All but the
/// title are HTML.
#[derive(Clone, Debug, Default)]
pub struct PostWords {
    pub title: String,
    pub sub: String,
    pub continue_label: String,
    pub posting_to: String,
    pub field_line: String,
    pub target_line: String,
    pub autopost_line: String,
}

/// `postProfilePage()`: the form, its button, and `controls` after it where
/// the browser is held before leaving.
#[tracing::instrument(level = "debug", skip_all)]
pub fn post_profile_page(
    destination: &str,
    message: &str,
    target: &str,
    words: &PostWords,
    controls: &str,
) -> String {
    let target_field = if target.is_empty() {
        String::new()
    } else {
        format!(
            "<input type=\"hidden\" name=\"TARGET\" value=\"{}\">",
            escape(target)
        )
    };
    format!(
        "<h1>{}</h1><p class=\"sub\">{}</p><form method=\"post\" \
         action=\"{}\" id=\"saml11-form\"><input type=\"hidden\" \
         name=\"SAMLResponse\" value=\"{}\">{target_field}<div \
         class=\"row\"><button type=\"submit\">{}</button></div></form>\
         {controls}<div class=\"meta\"><div>{}</div><div>{}</div><div>{}\
         </div><div>{}</div></div>",
        escape(&words.title),
        words.sub,
        escape(destination),
        escape(message),
        words.continue_label,
        words.posting_to,
        words.field_line,
        words.target_line,
        words.autopost_line
    )
}

/// `page(title, inner, t)`: `html_attributes` is the translated page's, or
/// ` lang="en"`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn page(title: &str, inner: &str, html_attributes: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html{html_attributes}><head><meta \
         charset=\"utf-8\"><meta name=\"viewport\" \
         content=\"width=device-width, initial-scale=1\"><title>{}</title>\
         <style>{PAGE_STYLE}</style></head><body><div class=\"card\">\
         {inner}</div></body></html>\n",
        escape(title)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_artifact_names_its_provider_and_no_other() {
        let made = mint("https://idp.example").unwrap();
        assert!(!is_foreign(&made, "https://idp.example"));
        assert!(is_foreign(&made, "https://other.example"));
        assert_ne!(made, mint("https://idp.example").unwrap());
        // A SAML 2.0 artifact names no SAML 1.1 provider: it is unknown.
        let other = crate::artifact::mint("https://other.example", 0);
        assert!(!is_foreign(&other, "https://idp.example"));
    }

    #[test]
    fn a_response_escapes_what_it_is_told() {
        let xml = response_xml(&Response11 {
            id: "_1".into(),
            issue_instant: "2026-12-22T00:00:00.000Z".into(),
            recipient: "https://rp.example/?a=1&b=\"2\"".into(),
            status: "samlp:Success".into(),
            status_message: "<b>".into(),
            ..Response11::default()
        });
        assert!(xml.contains("a=1&amp;b=&quot;2&quot;"));
        assert!(xml.contains("&lt;b&gt;"));
        assert!(!xml.contains("InResponseTo"));
    }

    #[test]
    fn the_page_escapes_the_target() {
        let html = post_profile_page(
            "https://rp.example/acs",
            "eA==",
            "\"><script>",
            &PostWords::default(),
            "",
        );
        assert!(!html.contains("<script>"));
    }
}
