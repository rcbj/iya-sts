// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PASSIVE REQUEST (WS-Federation 1.2 section 13.2), read: the
//! parameters as Node merges them, which service `wa` names, the token type
//! asked for, how old an authentication `wfresh` accepts and what `wauth`
//! demands.
//!
//! A parameter given twice is refused before any of this where the realm
//! asks for that (`common/protocol_repeats.ts`, `sts_http::repeats`), so a
//! value here is one string.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js;
use sts_credentials::phishing::{PhishingResistance, URI_PHR, URI_PHRH};
use sts_ws_trust::model;
use sts_xml::dom::{Document, NodeId};
use url::form_urlencoded;

/// `stepUp.HONOURED`: the marker on the one return trip a `wauth` demand
/// may ask for.
pub const STEP_UP_MARKER: &str = "step_up_honoured";
/// The markers of the issuance policy's three return trips.
pub const MECHANISM_MARKER: &str = "sts_mechanism_retry";
pub const RISK_MARKER: &str = "sts_risk_retry";
pub const CA_MARKER: &str = "sts_ca_retry";

/// The request's parameters, in the order `Object.keys()` gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Params(Vec<(String, String)>);

/// A JavaScript array index, which `Object.keys()` lists first.
fn index_of(name: &str) -> Option<u32> {
    let canonical = name == "0"
        || (!name.starts_with('0') && name.bytes().all(|b| b.is_ascii_digit()));
    if !canonical {
        return None;
    }
    name.parse::<u32>().ok().filter(|n| *n < u32::MAX)
}

impl Params {
    /// `ProtocolRepeats.merged(query, body)`: the query with the body over
    /// it, a name keeping the place it first had.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn merged(
        query: &[(String, String)],
        body: &[(String, String)],
    ) -> Params {
        let mut out = Params::default();
        for (name, value) in query.iter().chain(body) {
            out.set(name, value);
        }
        out
    }

    /// Sets one parameter, in its own place where it has one.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn set(&mut self, name: &str, value: &str) {
        if let Some(one) = self.0.iter_mut().find(|(n, _)| n == name) {
            one.1 = value.to_string();
            return;
        }
        let at = match index_of(name) {
            Some(i) => self
                .0
                .iter()
                .position(|(n, _)| index_of(n).is_none_or(|x| x > i)),
            None => None,
        };
        let row = (name.to_string(), value.to_string());
        match at {
            Some(at) => self.0.insert(at, row),
            None => self.0.push(row),
        }
    }

    /// `String(params.x || '')`.
    // A hot path of every check: no span.
    pub fn get(&self, name: &str) -> &str {
        self.given(name).unwrap_or("")
    }

    /// The value where the parameter was given at all, empty or not.
    // A hot path of every check: no span.
    pub fn given(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// `requeryString(params, omit)`: the parameters as a query string,
    /// those named left out.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn requery(&self, omit: &[&str]) -> String {
        let mut out = form_urlencoded::Serializer::new(String::new());
        for (name, value) in &self.0 {
            if !omit.contains(&name.as_str()) {
                out.append_pair(name, value);
            }
        }
        out.finish()
    }
}

/// The service a request names (`wa`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// No `wa`: the endpoint describes itself.
    Describe,
    SignIn,
    SignOut,
    SignOutCleanup,
    /// `wattr1.0`, answered 501.
    Attribute,
    /// `wpseudo1.0`, answered 501.
    Pseudonym,
    Unknown,
}

/// Which service `wa` names, from the model's vocabulary.
#[tracing::instrument(level = "debug")]
pub fn action_of(wa: &str) -> Action {
    if wa.is_empty() {
        return Action::Describe;
    }
    let named = model::terms_of("wsfed.request")
        .iter()
        .find(|t| t["value"].as_str() == Some(wa))
        .and_then(|t| t["name"].as_str());
    match named {
        Some("signIn") => Action::SignIn,
        Some("signOut") => Action::SignOut,
        Some("signOutCleanup") => Action::SignOutCleanup,
        Some("attribute") => Action::Attribute,
        Some("pseudonym") => Action::Pseudonym,
        _ => Action::Unknown,
    }
}

/// The SAML 1.1 assertion's token type, which is its namespace.
#[tracing::instrument(level = "trace")]
pub fn saml11_token_type() -> &'static str {
    model::term("wsfed.tokenType", "saml11")
}

/// The SAML 2.0 assertion's.
#[tracing::instrument(level = "trace")]
pub fn saml2_token_type() -> &'static str {
    model::term("wsfed.tokenType", "saml2")
}

/// A token type, and which part of the request named it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenChoice {
    pub token_type: String,
    pub from: &'static str,
}

/// `firstByLocal(root, name)`: the first element BELOW `root` with a local
/// name, whatever its namespace.
#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn first_by_local(
    doc: &Document,
    root: NodeId,
    name: &str,
) -> Option<NodeId> {
    doc.descendants(root)
        .into_iter()
        .filter(|&id| id != root)
        .find(|&id| doc.element(id).is_some_and(|e| e.local == name))
}

fn text_by_local(doc: &Document, root: NodeId, name: &str) -> String {
    first_by_local(doc, root, name)
        .map(|id| js::trim(&doc.text(id)).to_string())
        .unwrap_or_default()
}

/// The `TokenType` of the RST in `wreq`. One that cannot be read asks for
/// nothing, and an `AppliesTo` that disagrees with `wtrealm` loses to it.
fn asked_in_wreq(params: &Params) -> String {
    let doc = match Document::parse(params.get("wreq")) {
        Ok(doc) => doc,
        Err(e) => {
            tracing::error!(
                "{}wsfed: the wreq parameter is not readable XML: {}",
                tag(codes::STS_WSFED_0014),
                e
            );
            return String::new();
        }
    };
    let address = first_by_local(&doc, Document::ROOT, "AppliesTo")
        .map(|at| text_by_local(&doc, at, "Address"))
        .unwrap_or_default();
    let realm = params.get("wtrealm");
    if !address.is_empty() && !realm.is_empty() && address != realm {
        tracing::debug!(
            "wsfed: the wreq RST names AppliesTo \"{}\" while wtrealm is \
             \"{}\"; wtrealm wins in this profile.",
            address,
            realm
        );
    }
    text_by_local(&doc, Document::ROOT, "TokenType")
}

/// `tokenTypeFor(params)`: the `wreq` RST's, else the non-spec `tokenType`
/// parameter's, else SAML 1.1. `Err` is one this service does not offer.
#[tracing::instrument(level = "debug", skip_all)]
pub fn token_type_for(params: &Params) -> Result<TokenChoice, TokenChoice> {
    let mut from = "the default";
    let mut asked = String::new();
    if !params.get("wreq").is_empty() {
        asked = asked_in_wreq(params);
        if !asked.is_empty() {
            from = "the wreq RST";
        }
    }
    if asked.is_empty() && !params.get("tokenType").is_empty() {
        asked = params.get("tokenType").to_string();
        from = "the non-spec tokenType parameter";
    }
    let short = model::terms_of("wsfed.tokenType").iter().find(|t| {
        t["shortForms"]
            .as_array()
            .is_some_and(|l| l.iter().any(|f| f.as_str() == Some(&asked)))
    });
    if let Some(value) = short.and_then(|t| t["value"].as_str()) {
        asked = value.to_string();
    }
    if asked.is_empty() {
        asked = saml11_token_type().to_string();
    }
    let offered =
        model::terms("wsfed.tokenType", None, None).contains(&asked.as_str());
    let choice = TokenChoice {
        token_type: asked,
        from,
    };
    if offered {
        Ok(choice)
    } else {
        Err(choice)
    }
}

/// What `wfresh` says of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    /// Not a number of minutes.
    Invalid,
    /// Too old, and why, for the screen.
    Stale(String),
}

/// JavaScript's `parseInt(text, 10)`; `None` is `NaN`.
fn parse_int(text: &str) -> Option<f64> {
    let t = js::trim(text);
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let n = digits[..end].parse::<f64>().ok()?;
    Some(if negative { -n } else { n })
}

/// JavaScript's `Math.round()`: a half goes up.
fn round(n: f64) -> f64 {
    (n + 0.5).floor()
}

/// `freshEnough(session, wfresh)`: the maximum age of the authentication in
/// MINUTES, 0 asking for a new one. `auth_time` is the session's, in
/// seconds.
#[tracing::instrument(level = "debug")]
pub fn fresh_enough(
    auth_time: f64,
    now_ms: i64,
    wfresh: Option<&str>,
) -> Freshness {
    let Some(wfresh) = wfresh.filter(|w| !w.is_empty()) else {
        return Freshness::Fresh;
    };
    let Some(minutes) = parse_int(wfresh).filter(|m| *m >= 0.0) else {
        return Freshness::Invalid;
    };
    if minutes == 0.0 {
        return Freshness::Stale(
            "wfresh=0: this relying party asked for a fresh authentication."
                .to_string(),
        );
    }
    let age = (now_ms as f64 / 1000.0 - auth_time) / 60.0;
    if age > minutes {
        return Freshness::Stale(format!(
            "wfresh={}: the existing session authenticated {} minutes ago.",
            js::number_text(minutes),
            js::number_text(round(age))
        ));
    }
    Freshness::Fresh
}

/// What a `wauth` asks of the sign-in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Demand {
    #[default]
    None,
    /// A hardware token: a security key, in either role.
    Hardware,
    /// Two real factors.
    MultiFactor,
    /// An EAP class: a phishing-resistant passkey.
    Eap,
}

/// A `wauth`, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wauth {
    pub value: String,
    pub demand: Demand,
    /// `phrh` where only a hardware-protected passkey will do.
    pub phishing_class: String,
    pub force_key: bool,
}

/// The values this identity provider accepts in `wauth`, in the order the
/// refusal lists them.
#[tracing::instrument(level = "debug")]
pub fn accepted_wauth() -> Vec<&'static str> {
    ["password", "multiFactor", "hardware"]
        .iter()
        .flat_map(|kind| {
            model::terms("wsfed.wauth", Some("wauth"), Some(&json!(kind)))
        })
        .chain([URI_PHR, URI_PHRH])
        .collect()
}

/// `PhishingResistance`'s list of the one class URI, or none.
// A hot path of every sign-in: no span.
pub(crate) fn uris(wauth: &str) -> Json {
    if wauth.is_empty() {
        json!([])
    } else {
        json!([wauth])
    }
}

/// What a `wauth` demands, whatever it is: one this service does not know
/// demands nothing here, and [`accepts_wauth`] is what refuses it.
#[tracing::instrument(level = "debug")]
pub fn read_wauth(wauth: &str) -> Wauth {
    let is = |kind: &str| {
        !wauth.is_empty()
            && model::terms("wsfed.wauth", Some("wauth"), Some(&json!(kind)))
                .contains(&wauth)
    };
    let (force_key, phishing_class, eap_only) =
        PhishingResistance::sign_in_for(&uris(wauth));
    Wauth {
        value: wauth.to_string(),
        demand: if is("hardware") {
            Demand::Hardware
        } else if is("multiFactor") {
            Demand::MultiFactor
        } else if eap_only {
            Demand::Eap
        } else {
            Demand::None
        },
        phishing_class,
        force_key,
    }
}

/// Whether a `wauth` is one this identity provider can answer.
#[tracing::instrument(level = "debug")]
pub fn accepts_wauth(wauth: &str) -> bool {
    wauth.is_empty()
        || model::terms("wsfed.wauth", None, None).contains(&wauth)
        || !PhishingResistance::class_of_uri(wauth).is_empty()
}

/// `wauthScreenNote()`: what the sign-in screen says about the `wauth`.
#[tracing::instrument(level = "debug")]
pub fn wauth_screen_note(step_up: bool, wauth: &Wauth) -> String {
    const ASKED: &str =
        "the authentication method this relying party asked for";
    match wauth.demand {
        Demand::Eap => {
            let key = if wauth.phishing_class == "phrh" {
                "a hardware-protected passkey"
            } else {
                "a phishing-resistant passkey"
            };
            if step_up {
                format!(
                    "{ASKED}, which your session has not earned — so {key} is \
                     required this time."
                )
            } else {
                format!("{ASKED}: {key} is required.")
            }
        }
        Demand::Hardware if step_up => format!(
            "{ASKED}, which your session does not have — so a security key is \
             required this time, on its own or after your password."
        ),
        _ if step_up => format!(
            "{ASKED}, which your session does not have — so a second factor \
             is required this time."
        ),
        _ => format!("{ASKED}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_read_as_parse_int_reads_it() {
        assert_eq!(parse_int(" 12abc"), Some(12.0));
        assert_eq!(parse_int("+3"), Some(3.0));
        assert_eq!(parse_int("-1"), Some(-1.0));
        assert_eq!(parse_int("abc"), None);
        assert_eq!(parse_int("- 1"), None);
    }

    #[test]
    fn a_body_parameter_wins_in_the_querys_place() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let p = Params::merged(
            &[pair("b", "1"), pair("a", "2"), pair("10", "x")],
            &[pair("b", "3 &"), pair("2", "y")],
        );
        assert_eq!(p.requery(&["a"]), "2=y&10=x&b=3+%26");
    }
}
