// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PARTNER IS ASKED (`authorizationParams()`, `loginEndpoint()`):
//! the address a browser is sent to, for each protocol that is asked in an
//! address.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sts_core::errors::codes;
use sts_registers::people::encode_uri_component;
use sts_xml::dom::escape_attr;
use url::form_urlencoded;

use super::flow::Flow;
use super::{Refused, Said};
use crate::providers;
use crate::record::Record;
use crate::rules::{self, Facts};
use crate::surface;

const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/// Parameters in the order they are sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parameters(Vec<(String, String)>);

// Hot paths, each a scan of a short list: no spans.
impl Parameters {
    // A hot path: no span.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// `URLSearchParams.set()`.
    // A hot path: no span.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some(held) => held.1 = value,
            None => self.0.push((name.to_string(), value)),
        }
    }

    // A hot path: no span.
    pub fn remove(&mut self, name: &str) {
        self.0.retain(|(n, _)| n != name);
    }

    // A hot path: no span.
    pub fn pairs(&self) -> &[(String, String)] {
        &self.0
    }

    // A hot path: no span.
    pub fn encoded(&self) -> String {
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&self.0)
            .finish()
    }

    /// The address with these after it.
    // A hot path: no span.
    pub fn after(&self, address: &str) -> String {
        format!("{}{}", joined(address), self.encoded())
    }
}

/// The address, ready to have a parameter added. A hot path: no span.
pub(super) fn joined(address: &str) -> String {
    let joiner = if address.contains('?') { '&' } else { '?' };
    format!("{address}{joiner}")
}

/// `acsUrl(base, record)`.
// A hot path: no span.
pub fn acs_url(base: &str, record: &Record) -> String {
    let at = surface::path("acs");
    format!("{base}{at}/{}", encode_uri_component(record.id()))
}

/// `sloUrl(base, record)`.
// A hot path: no span.
pub fn slo_url(base: &str, record: &Record) -> String {
    let at = surface::path("slo");
    format!("{base}{at}/{}", encode_uri_component(record.id()))
}

/// `ourEntityId(base, record)`: the name this service goes by with a
/// partner.
// A hot path: no span.
pub fn our_entity_id(base: &str, record: &Record) -> String {
    match record.trimmed("fedLocalEntityId") {
        "" => acs_url(base, record),
        pinned => pinned.to_string(),
    }
}

/// `resourceIndicatorOf(record)`: RFC 8707's `resource`, which is an
/// absolute URI with no fragment, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resource_indicator(record: &Record) -> &str {
    if record.protocol() != "oauth2" {
        return "";
    }
    let value = record.trimmed("fedAccessTokenAudience");
    let absolute = value.split_once(':').is_some_and(|(scheme, rest)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
            && !rest.is_empty()
            && !rest.contains(char::is_whitespace)
    });
    if absolute && !value.contains('#') {
        value
    } else {
        ""
    }
}

/// `authorizationParams()`: an authorization request. `nonce` is '' where
/// the partner is no OpenID Provider.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authorization(
    base: &str,
    record: &Record,
    flow: &Flow,
    handle: &str,
    nonce: &str,
) -> Parameters {
    let parts = record.parts();
    let mode = record.text("fedResponseMode");
    let mut p = Parameters::default();
    if flow.reauth_asked_at > 0.0 {
        p.set("prompt", "login");
    }
    p.set("response_type", record.response_type());
    p.set("client_id", record.text("fedClientId"));
    p.set("redirect_uri", acs_url(base, record));
    p.set("state", handle);
    if !record.text("fedScope").is_empty() {
        p.set("scope", record.text("fedScope"));
    }
    if record.protocol() == "oidc" {
        p.set("nonce", nonce);
        if (parts.id_token || parts.token) && mode != "fragment" {
            p.set("response_mode", "form_post");
        }
    }
    if parts.code {
        p.set("code_challenge", flow.pkce_challenge.clone());
        p.set("code_challenge_method", "S256");
    }
    if record.response_type() == "code" && mode == "form_post" {
        p.set("response_mode", "form_post");
    }
    if mode == "jwt" {
        p.set("response_mode", "jwt");
    }
    let resource = resource_indicator(record);
    if !resource.is_empty() {
        p.set("resource", resource);
    }
    if !flow.login_hint.is_empty() {
        p.set("login_hint", flow.login_hint.clone());
    }
    p
}

/// The rest of it: what the provider names in its own way, and what the
/// relationship adds. After a request object is made, which covers neither.
#[tracing::instrument(level = "debug", skip_all)]
pub fn finish_authorization(record: &Record, p: &mut Parameters) {
    if providers::adapts(record, "tiktok-client-key") {
        p.set("client_key", record.text("fedClientId"));
        p.remove("client_id");
    }
    for one in record.list("fedAuthorizeParams") {
        let Some((name, value)) = one.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let reserved = surface::RESERVED_AUTHORIZE_PARAMS
            .iter()
            .any(|r| *r == name.to_lowercase());
        if !name.is_empty() && p.get(name).is_none() && !reserved {
            p.set(name, value);
        }
    }
}

/// The ID of an AuthnRequest.
#[tracing::instrument(level = "debug")]
pub fn request_id() -> sts_crypto::CryptoResult<String> {
    let random = sts_crypto::random::random_bytes(16)?;
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("_{hex}"))
}

/// `authnRequestXml()`: a SAML 2.0 request, unsigned. `id` is what the
/// answer has to name, `now` when it was made.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authn_request(
    base: &str,
    record: &Record,
    flow: &Flow,
    now: &str,
) -> String {
    let force = if flow.reauth_asked_at > 0.0 {
        " ForceAuthn=\"true\""
    } else {
        ""
    };
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML}\" \
         ID=\"{}\" Version=\"2.0\" IssueInstant=\"{now}\" \
         Destination=\"{}\"{force} ProtocolBinding=\"{POST}\" \
         AssertionConsumerServiceURL=\"{}\"><saml:Issuer>{}</saml:Issuer>\
         <samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
        flow.request_id,
        escape_attr(record.text("fedSsoUrl")),
        escape_attr(&acs_url(base, record)),
        escape_attr(&our_entity_id(base, record)),
    )
}

/// The HTTP Redirect binding's address (saml-bindings-2.0-os section
/// 3.4.4.1): the message deflated, and no signature.
#[tracing::instrument(level = "debug", skip_all)]
pub fn redirect_binding(
    record: &Record,
    message: &str,
    handle: &str,
) -> std::io::Result<String> {
    use std::io::Write as _;
    let mut out = flate2::write::DeflateEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    );
    out.write_all(message.as_bytes())?;
    let deflated = STANDARD.encode(out.finish()?);
    Ok(format!(
        "{}SAMLRequest={}&RelayState={}",
        joined(record.text("fedSsoUrl")),
        encode_uri_component(&deflated),
        encode_uri_component(handle)
    ))
}

/// `saml11HandleOf()`: the handle a `TARGET` of this relationship's own
/// address brings back.
#[tracing::instrument(level = "debug", skip_all)]
pub fn saml11_handle(base: &str, record: &Record, target: &str) -> String {
    let ours = url::Url::parse(&acs_url(base, record));
    match (url::Url::parse(target), ours) {
        (Ok(target), Ok(ours)) if target.path() == ours.path() => target
            .query_pairs()
            .find(|(name, _)| name == "fedctx")
            .map(|(_, handle)| handle.into_owned())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// A Shibboleth-style SAML 1.1 request, which is an address and no
/// document. `TARGET` comes back with the answer, so it carries the handle.
#[tracing::instrument(level = "debug", skip_all)]
pub fn saml11(base: &str, record: &Record, handle: &str) -> String {
    let sso = record.text("fedSsoUrl");
    let acs = acs_url(base, record);
    let target = format!("{acs}?fedctx={}", encode_uri_component(handle));
    let names = sso.contains("?providerId=") || sso.contains("&providerId=");
    let mut out = format!(
        "{}TARGET={}&shire={}",
        joined(sso),
        encode_uri_component(&target),
        encode_uri_component(&acs)
    );
    if !names {
        out.push_str("&providerId=");
        out.push_str(&encode_uri_component(&our_entity_id(base, record)));
    }
    out
}

/// A WS-Federation `wsignin1.0`. `now` is the instant, as `wct` writes it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wsfed(
    base: &str,
    record: &Record,
    flow: &Flow,
    handle: &str,
    now: &str,
) -> String {
    let mut p = Parameters::default();
    p.set("wa", "wsignin1.0");
    if flow.reauth_asked_at > 0.0 {
        p.set("wfresh", "0");
    }
    p.set("wtrealm", our_entity_id(base, record));
    p.set("wreply", acs_url(base, record));
    p.set("wctx", handle);
    p.set("wct", now);
    p.after(record.text("fedSsoUrl"))
}

fn said(key: &'static str) -> Said {
    Said::Message(key, Vec::new())
}

/// Whether a sign-in may be started through a relationship that exists:
/// `loginEndpoint()`'s refusals.
#[tracing::instrument(level = "debug", skip_all)]
pub fn may_start(
    facts: &dyn Facts,
    record: &Record,
) -> Result<(), Box<Refused>> {
    let named = |key| Said::Message(key, vec![("id", record.id().into())]);
    if !record.is_relying() {
        return Err(Refused::new(
            400,
            codes::STS_FED_0004,
            said("refusals.federation.what.otherWay"),
            named("refusals.federation.otherWay"),
        ));
    }
    if !record.signs_in() {
        return Err(Refused::new(
            400,
            codes::STS_FED_0155,
            said("refusals.federation.what.signsNobodyIn"),
            named("refusals.federation.ssfSignsNobodyIn"),
        ));
    }
    if !record.enabled() {
        return Err(Refused::new(
            403,
            codes::STS_FED_0005,
            said("refusals.federation.what.disabled"),
            said("refusals.federation.disabled"),
        ));
    }
    if record.is_consumer() && !rules::consumer_providers_on(facts) {
        return Err(Refused::new(
            403,
            codes::STS_FED_0175,
            said("refusals.federation.what.consumerProvidersOff"),
            said("refusals.federation.consumerProvidersOff"),
        ));
    }
    let mut missing = rules::missing(facts, record);
    let to = record.trimmed("fedSsoUrl");
    if !to.is_empty() && !is_web(to) {
        missing.push("fedSsoUrl".to_string());
    }
    if !missing.is_empty() {
        return Err(Refused::new(
            409,
            codes::STS_FED_0006,
            said("refusals.federation.what.notConfigured"),
            Said::Message(
                "refusals.federation.notConfigured",
                vec![
                    ("missing", missing.join(", ").into()),
                    ("count", missing.len().into()),
                ],
            ),
        ));
    }
    Ok(())
}

/// Whether a browser may be sent to an address: a web one, and no other.
// A hot path: no span.
pub fn is_web(address: &str) -> bool {
    let address = address.trim().to_ascii_lowercase();
    address.starts_with("https://") || address.starts_with("http://")
}

/// Whether an answer for a relationship is looked at: `consume()`'s
/// refusals.
#[tracing::instrument(level = "debug", skip_all)]
pub fn may_answer(
    facts: &dyn Facts,
    record: &Record,
) -> Result<(), Box<Refused>> {
    if record.is_consumer() && !rules::consumer_providers_on(facts) {
        return Err(Refused::new(
            403,
            codes::STS_FED_0175,
            "Consumer providers are off here",
            "This relationship is a consumer or social provider, and this \
             realm has federation.consumerProviders off. A response for it \
             is refused without being looked at.",
        ));
    }
    if rules::usable(facts, record) {
        return Ok(());
    }
    let what = "That relationship is not usable";
    Err(if record.enabled() {
        let missing = rules::missing(facts, record).join(", ");
        Refused::new(
            403,
            codes::STS_FED_0006,
            what,
            format!(
                "It is enabled but not fully configured: {missing} still to \
                 set."
            ),
        )
    } else {
        Refused::new(
            403,
            codes::STS_FED_0005,
            what,
            "It is disabled. A response arriving for a disabled relationship \
             is refused without being looked at — which is what disabling is \
             for.",
        )
    })
}
