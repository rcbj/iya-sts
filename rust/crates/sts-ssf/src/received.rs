// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SECURITY EVENT TOKEN THAT ARRIVED, and what may be done with it at
//! each point.
//!
//! **A SET received and a SET verified are two types.** [`ReceivedSet`] is
//! what somebody sent: it can be read, logged and refused. [`VerifiedSet`]
//! is made here only, from a received one whose type, issuer, audience and
//! signature all held, and nothing in the crate acts on anything else.
//!
//! Whom a SET is about is asked of both: a page draws a person the ones
//! that name them.

use serde_json::Value as Json;
use sts_credentials::js::{self, Object};
use sts_crypto::keys::JwsKey;

use crate::ports::World;
use crate::set::{self, OwnKeys, ReadSet};
use crate::subjects;
use crate::text::field;

const SET_TYPES: [&str; 2] = ["secevent+jwt", "application/secevent+jwt"];

/// What arrived, as it was sent. Nothing in it is evidence of anything.
#[derive(Clone, Default, PartialEq)]
pub struct ReceivedSet {
    token: String,
    read: ReadSet,
}

impl std::fmt::Debug for ReceivedSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a credential to whoever takes it next.
        f.debug_struct("ReceivedSet")
            .field("jti", &self.jti())
            .field("problem", &self.read.problem)
            .finish_non_exhaustive()
    }
}

/// The issuer and the audience a stream was agreed with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expected {
    pub issuer: String,
    /// Any one of these.
    pub audiences: Vec<String>,
}

/// What a SET has that the stream does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// Not three parts of readable JSON.
    Unreadable,
    Type,
    Issuer,
    Audience,
    /// No `jti` or no `events`.
    Incomplete,
}

impl ReceivedSet {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(token: &str) -> ReceivedSet {
        let token = js::trim(token);
        ReceivedSet {
            token: token.to_string(),
            read: set::read_set(token),
        }
    }

    /// The token as it was sent.
    // A hot path of every arrival: no span.
    pub fn token(&self) -> &str {
        &self.token
    }

    // A hot path of every arrival: no span.
    pub fn header(&self) -> Option<&Json> {
        self.read.header.as_ref()
    }

    /// The claims as sent, whatever they are.
    // A hot path of every arrival: no span.
    pub fn claims(&self) -> Option<&Json> {
        self.read.claims.as_ref()
    }

    /// Why it could not be read; '' where it was.
    // A hot path of every arrival: no span.
    pub fn problem(&self) -> &str {
        &self.read.problem
    }

    fn claim(&self, name: &str) -> &Json {
        self.read.claims.as_ref().map_or(&Json::Null, |c| &c[name])
    }

    /// '' for none.
    // A hot path of every arrival: no span.
    pub fn jti(&self) -> String {
        js::string_or(Some(self.claim("jti")), "")
    }

    /// The `kid` its header names; '' for none.
    // A hot path of every arrival: no span.
    pub fn kid(&self) -> String {
        let named = self.header().and_then(|h| h.get("kid"));
        js::string_or(named, "")
    }

    /// Whether its header is explicitly typed (SSF 1.0 section 4.1.1).
    // A hot path of every arrival: no span.
    pub fn is_typed(&self) -> bool {
        let typ = self.header().and_then(|h| h.get("typ"));
        let typ = js::string_or(typ, "").to_lowercase();
        SET_TYPES.contains(&typ.as_str())
    }

    /// Whether it is this issuer's.
    // A hot path of every arrival: no span.
    pub fn is_from(&self, issuer: &str) -> bool {
        !issuer.is_empty() && self.claim("iss").as_str() == Some(issuer)
    }

    /// Whether its audience names one of these.
    // A hot path of every arrival: no span.
    pub fn is_for(&self, audiences: &[String]) -> bool {
        let named = |one: &Json| {
            js::truthy(one) && audiences.contains(&js::string(one))
        };
        match self.claim("aud") {
            Json::Array(all) => all.iter().any(named),
            one => named(one),
        }
    }

    /// Whether it has no `jti` or no `events`.
    // A hot path of every arrival: no span.
    pub fn lacks_a_member(&self) -> bool {
        self.jti().is_empty() || !self.claim("events").is_object()
    }

    /// The first thing that is not as agreed, asked in Node's order.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mismatch(&self, expected: &Expected) -> Option<Mismatch> {
        if !self.read.problem.is_empty()
            || !self.claims().is_some_and(Json::is_object)
        {
            return Some(Mismatch::Unreadable);
        }
        if !self.is_typed() {
            return Some(Mismatch::Type);
        }
        if !self.is_from(&expected.issuer) {
            return Some(Mismatch::Issuer);
        }
        if !self.is_for(&expected.audiences) {
            return Some(Mismatch::Audience);
        }
        if self.lacks_a_member() {
            return Some(Mismatch::Incomplete);
        }
        None
    }

    /// The SET, where it is as agreed and one of these keys signed it;
    /// else why not. A `kid` in the header must be the key's own. CPU work
    /// (D22).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified_by(
        &self,
        expected: &Expected,
        keys: &[Json],
    ) -> Result<VerifiedSet, String> {
        if self.mismatch(expected).is_some() {
            return Err("it is not as the stream was agreed".into());
        }
        let kid = self.kid();
        let mut why = if kid.is_empty() {
            "no key at the partner's jwks_uri".to_string()
        } else {
            format!("no key with kid {kid} at the partner's jwks_uri")
        };
        for jwk in keys {
            if !kid.is_empty() && jwk["kid"].as_str() != Some(&kid) {
                continue;
            }
            let checked = JwsKey::from_jwk(jwk)
                .map_err(|no| no.to_string())
                .and_then(|key| set::verify_signature(&self.token, &key));
            match checked {
                Ok(claims) => return VerifiedSet::of(claims),
                Err(no) => why = no,
            }
        }
        Err(why)
    }

    /// The SET, where it is as agreed and THIS realm signed it; and what a
    /// page says of the signature either way. CPU work (D22).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified_here(
        &self,
        expected: &Expected,
        keys: &dyn OwnKeys,
    ) -> (bool, String, Option<VerifiedSet>) {
        let (signed, note) =
            set::verify_own_set(keys, &self.token, self.header());
        let as_agreed = signed && self.mismatch(expected).is_none();
        let held = self
            .claims()
            .filter(|_| as_agreed)
            .and_then(|claims| VerifiedSet::of(claims.clone()).ok());
        (signed, note, held)
    }
}

/// A SET whose signature, type, issuer and audience held. Made here only.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedSet {
    claims: Object,
}

impl VerifiedSet {
    fn of(claims: Json) -> Result<VerifiedSet, String> {
        match claims {
            Json::Object(claims) => Ok(VerifiedSet { claims }),
            _ => Err("its claims are not an object".into()),
        }
    }

    // A hot path of every arrival: no span.
    pub fn claims(&self) -> &Object {
        &self.claims
    }

    // A hot path of every arrival: no span.
    pub fn jti(&self) -> String {
        field(&self.claims, "jti")
    }

    // A hot path of every arrival: no span.
    pub fn txn(&self) -> String {
        field(&self.claims, "txn")
    }

    // A hot path of every arrival: no span.
    pub fn subject(&self) -> &Json {
        self.claims.get("sub_id").unwrap_or(&Json::Null)
    }

    /// Each event's type and its payload, an empty one where it has none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn events(&self) -> Vec<(String, Object)> {
        let all = self.claims.get("events").and_then(Json::as_object);
        all.into_iter()
            .flatten()
            .map(|(uri, body)| {
                let body = body.as_object().cloned().unwrap_or_default();
                (uri.clone(), body)
            })
            .collect()
    }

    /// When the thing happened, in seconds: the event's own instant, else
    /// the token's `toe`, else its `iat`. 0 is not known.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn happened_at(&self, body: &Object) -> f64 {
        let at = |value: Option<&Json>| {
            let n = js::number_opt(value);
            Some(n).filter(|n| n.is_finite() && *n > 0.0)
        };
        at(body.get("event_timestamp"))
            .or_else(|| at(self.claims.get("toe")))
            .or_else(|| at(self.claims.get("iat")))
            .unwrap_or(0.0)
    }
}

/// An event type's family and its name in it: `('caep', 'session-revoked')`.
/// ('', the URI) for one of nobody's.
#[tracing::instrument(level = "debug")]
pub fn family_of(uri: &str) -> (&'static str, &str) {
    const FAMILIES: [(&str, &str); 3] = [
        (
            "caep",
            "https://schemas.openid.net/secevent/caep/event-type/",
        ),
        (
            "risc",
            "https://schemas.openid.net/secevent/risc/event-type/",
        ),
        ("ssf", "https://schemas.openid.net/secevent/ssf/event-type/"),
    ];
    FAMILIES
        .iter()
        .find_map(|(family, prefix)| {
            uri.strip_prefix(prefix).map(|short| (*family, short))
        })
        .unwrap_or(("", uri))
}

/// A person, by the three names a subject may carry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct About {
    pub username: String,
    pub sub: String,
    pub mail: String,
}

/// `isAbout(entry, person)`: whether the claims name this person, as the
/// subject or as the new value of an identifier.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_about(world: World<'_>, claims: &Json, person: &About) -> bool {
    matches_subject(world, &claims["sub_id"], person)
        || moved_to(claims)
            .iter()
            .any(|one| names_person(world, one, person))
}

/// The new value of each `identifier-changed` in the claims.
fn moved_to(claims: &Json) -> Vec<String> {
    claims["events"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, body)| body["new-value"].as_str())
        .map(str::to_string)
        .collect()
}

fn matches_subject(world: World<'_>, subject: &Json, person: &About) -> bool {
    if !subject.is_object() {
        return false;
    }
    if subjects::is_complex(subject) {
        return subjects::complex_members(subject)
            .iter()
            .any(|name| matches_subject(world, &subject[*name], person));
    }
    if subject["format"].as_str() == Some("aliases") {
        return subject["identifiers"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|one| matches_subject(world, one, person));
    }
    named_by(subject).is_some_and(|name| names_person(world, &name, person))
}

/// The name one identifier carries.
fn named_by(subject: &Json) -> Option<String> {
    let text = |name: &str| js::string_or(subject.get(name), "");
    let format = match text("format") {
        one if one.is_empty() => text("subject_type"),
        one => one,
    };
    match format.as_str() {
        "iss_sub" => Some(text("sub")),
        "opaque" => Some(text("id")),
        "email" => Some(text("email")),
        "account" => {
            let uri = text("uri");
            let scheme = uri
                .get(..5)
                .is_some_and(|head| head.eq_ignore_ascii_case("acct:"));
            Some(if scheme { uri[5..].to_string() } else { uri })
        }
        "uri" => {
            let uri = text("uri");
            Some(uri.split("/users/").nth(1).unwrap_or("").to_string())
        }
        "did" => {
            let url = text("url");
            Some(url.rsplit(':').next().unwrap_or("").to_string())
        }
        _ => None,
    }
}

fn folded(text: &str) -> String {
    js::trim(text).to_lowercase()
}

/// `namesPerson(value, person)`.
fn names_person(world: World<'_>, value: &str, person: &About) -> bool {
    let text = folded(value);
    if text.is_empty() {
        return false;
    }
    let names = [&person.username, &person.sub, &person.mail].map(|one| {
        let one = folded(one);
        (!one.is_empty()).then_some(one)
    });
    let mut names = names.iter().flatten();
    if names.clone().any(|one| *one == text) {
        return true;
    }
    world.settings.invents_claim_values()
        && names.any(|one| world.people.invented_mail_of(one) == text)
}

/// Every name the claims carry, as they are written: what a register is
/// asked by before each row is asked whether it is the person's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn names_in(claims: &Json) -> Vec<String> {
    let mut out = Vec::new();
    collect(&claims["sub_id"], 0, &mut out);
    out.extend(moved_to(claims));
    out.iter()
        .map(|one| js::trim(one).to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

fn collect(subject: &Json, depth: usize, out: &mut Vec<String>) {
    if !subject.is_object() || depth > 2 {
        return;
    }
    if subjects::is_complex(subject) {
        for name in subjects::complex_members(subject) {
            collect(&subject[name], depth + 1, out);
        }
        return;
    }
    if subject["format"].as_str() == Some("aliases") {
        let all = subject["identifiers"].as_array();
        for one in all.into_iter().flatten() {
            collect(one, depth + 1, out);
        }
        return;
    }
    out.extend(named_by(subject));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn token(header: &Json, claims: &Json) -> String {
        let part = |v: &Json| sts_crypto::b64::encode(v.to_string().as_bytes());
        format!("{}.{}.c2ln", part(header), part(claims))
    }

    #[test]
    fn nothing_unsigned_becomes_a_verified_set() {
        let expected = Expected {
            issuer: "https://p.example".into(),
            audiences: vec!["me".into()],
        };
        let claims = json!({ "iss": "https://p.example", "aud": ["me"],
                             "jti": "1", "events": { "x": {} } });
        for alg in ["none", "HS256", "RS256"] {
            let header = json!({ "alg": alg, "typ": "secevent+jwt" });
            let set = ReceivedSet::read(&token(&header, &claims));
            assert_eq!(set.mismatch(&expected), None);
            let keys = [json!({ "kty": "oct", "k": "c2VjcmV0" })];
            assert!(set.verified_by(&expected, &keys).is_err());
            assert!(set.verified_by(&expected, &[]).is_err());
        }
    }

    #[test]
    fn an_issuer_and_an_audience_nobody_agreed_match_nothing() {
        let header = json!({ "typ": "secevent+jwt" });
        let claims = json!({ "jti": "1", "events": {} });
        let set = ReceivedSet::read(&token(&header, &claims));
        let nothing = Expected::default();
        assert_eq!(set.mismatch(&nothing), Some(Mismatch::Issuer));
        assert!(!set.is_for(&["".to_string()]));
    }

    #[test]
    fn a_token_is_not_printed() {
        let set = ReceivedSet::read("aaa.bbb.ccc");
        assert!(!format!("{set:?}").contains("ccc"));
    }
}
