// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OIDC CORE SECTION 5.5, THE CLAIMS REQUEST (`oauth2.ts`'s
//! `parseClaimsRequest()`, `parseIndividualClaimRequest()`,
//! `requestedClaimNames()` and `requestedClaimsOf()`), with OpenID Connect
//! for Identity Assurance's `verified_claims` inside it
//! ([`crate::identity_assurance`]).
//!
//! WHERE IT IS READ. The authorization endpoint parses the `claims`
//! parameter (a refusal is `invalid_request`, `STS-OAUTH-0157`, sent back
//! to the client); the code carries the parsed request, and the token
//! endpoint copies it into the access token (`claims`) and the refresh
//! token, because UserInfo sees the token and nothing else. The ID Token
//! answers its `id_token` member LAST, so a claim a client named wins over
//! every layer below; UserInfo answers the `userinfo` member of the
//! token's request merged with the request's own `claims` and `claim`
//! parameters, the token's winning.
//!
//! WHAT IS ANSWERED. Each name through the claim catalogue's rows (the
//! person's entry under `ou=users`), a grouped name (`address`) as the
//! object its rows make; a name the catalogue has no row for from the six
//! claims the person object carries (`PERSONA_CLAIMS`); `verified_claims`
//! from the recorded verifications. A name nothing produces is LOGGED,
//! never refused (section 5.5.1), and `essential` changes nothing.
//! `value` and `values` are checked and reported, not honoured, on an
//! ordinary claim.
//!
//! THE CATALOGUE IS ASKED THROUGH A PORT ([`Catalogue`]): the running
//! service's knows the attributes a realm declares, a name's language tag
//! and the values a development realm invents. [`EntryRows`], the person's
//! entry through the fixed rows alone, is what a crate test uses.
//!
//! NOT HERE: the federation release policy (`stats.applyClaimRelease()`),
//! which the caller applies, and the Claims Providers (#147).

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;

use crate::userinfo::{first_value, to_claim, ClaimDirectory, ROWS};

/// `CLAIMS_REQUEST_MEMBERS`.
pub const MEMBERS: [&str; 2] = ["userinfo", "id_token"];

/// `MAX_REQUESTED_CLAIMS`, the default of `oauth2.maxRequestedClaims`.
pub const MAX_REQUESTED_CLAIMS: usize = 64;

/// `PERSONA_CLAIMS`: what the person object answers that the catalogue
/// does not.
pub const PERSONA_CLAIMS: [&str; 6] = [
    "name",
    "given_name",
    "family_name",
    "preferred_username",
    "email",
    "email_verified",
];

fn type_word(v: &Json) -> String {
    match v {
        Json::Array(_) => "an array".into(),
        Json::String(_) => "a string".into(),
        Json::Number(_) => "a number".into(),
        Json::Bool(_) => "a boolean".into(),
        _ => "an object".into(),
    }
}

/// What the claim catalogue makes of the names a request asks for
/// (`claimAttributes.requestedClaimsFor()`).
#[derive(Debug, Default)]
pub struct Produced {
    pub claims: Map<String, Json>,
    /// `{ requested, claim, ldap, value, source }`, one for each value.
    pub report: Vec<Json>,
    pub unknown: Vec<String>,
    pub entry_found: bool,
}

/// The claim catalogue of the ambient realm.
pub trait Catalogue: Send + Sync {
    fn requested(&self, username: &str, names: &[String]) -> Produced;
}

/// A claims request as it was read: the part acted on, and the members
/// section 5.5 does not define.
#[derive(Debug, Default)]
pub struct Parsed {
    pub request: Option<Json>,
    pub ignored: Vec<String>,
}

/// What a claims request is answered (`requestedClaimsOf()`).
#[derive(Debug, Default)]
pub struct Answered {
    pub claims: Map<String, Json>,
    pub report: Vec<Json>,
    pub unknown: Vec<String>,
    pub missing_essential: Vec<String>,
    pub mismatched: Vec<String>,
    pub entry_found: bool,
}

/// The claims request, parsed and answered.
pub struct RequestedClaims {
    /// Where the recorded verifications are read.
    pub directory: Arc<dyn ClaimDirectory>,
    pub catalogue: Arc<dyn Catalogue>,
    pub settings: Arc<Settings>,
    /// `mode.inventsClaimValues()`, for Identity Assurance's demo
    /// verification.
    pub invents: Arc<dyn Fn() -> bool + Send + Sync>,
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl RequestedClaims {
    /// `maxRequestedClaims()`.
    fn max(&self) -> usize {
        match self.settings.value_of("oauth2.maxRequestedClaims").as_int() {
            n if n > 0 => n as usize,
            _ => MAX_REQUESTED_CLAIMS,
        }
    }

    /// `parseIndividualClaimRequest(member, name, raw)`.
    fn individual(
        member: &str,
        name: &str,
        raw: &Json,
    ) -> Result<Json, String> {
        let Json::Object(m) = raw else {
            if raw.is_null() {
                return Ok(Json::Null);
            }
            return Err(format!(
                "claims.{}[\"{}\"] must be null or a JSON object (OpenID \
                 Connect Core section 5.5.1); this one is {}.",
                member,
                name,
                type_word(raw)
            ));
        };
        let mut entry = Map::new();
        if let Some(e) = m.get("essential") {
            if !e.is_boolean() {
                return Err(format!(
                    "claims.{}[\"{}\"].essential must be a boolean.",
                    member, name
                ));
            }
            entry.insert("essential".into(), e.clone());
        }
        if let Some(v) = m.get("value") {
            entry.insert("value".into(), v.clone());
        }
        if let Some(v) = m.get("values") {
            if !v.as_array().is_some_and(|a| !a.is_empty()) {
                return Err(format!(
                    "claims.{}[\"{}\"].values must be a non-empty array.",
                    member, name
                ));
            }
            entry.insert("values".into(), v.clone());
        }
        Ok(if entry.is_empty() {
            Json::Null
        } else {
            Json::Object(entry)
        })
    }

    /// [`Self::parse_naming`], without the members that were ignored.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(&self, raw: Option<&Json>) -> Result<Option<Json>, String> {
        self.parse_naming(raw).map(|parsed| parsed.request)
    }

    /// `parseClaimsRequest(raw)`: no request (or one naming
    /// no member this service acts on), the request, or the sentence
    /// refusing it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse_naming(&self, raw: Option<&Json>) -> Result<Parsed, String> {
        let parsed = match raw {
            None | Some(Json::Null) => return Ok(Parsed::default()),
            Some(Json::String(t)) if t.is_empty() => {
                return Ok(Parsed::default())
            }
            Some(Json::String(t)) => match serde_json::from_str::<Json>(t) {
                Ok(v) => v,
                Err(e) => {
                    return Err(format!(
                        "the claims parameter must be a JSON object (OpenID \
                         Connect Core section 5.5): {}. It is sent as \
                         ordinary URL-encoded JSON — no base64, no JWT — \
                         unless it is inside a Request Object.",
                        crate::js::json_parse_message(t, &e)
                    ))
                }
            },
            Some(other) => other.clone(),
        };
        let Json::Object(members) = parsed else {
            return Err("the claims parameter must be a JSON OBJECT with a \
                        \"userinfo\" and/or an \"id_token\" member (OpenID \
                        Connect Core section 5.5)."
                .into());
        };
        let mut out = Map::new();
        let mut ignored: Vec<String> = Vec::new();
        let mut total = 0usize;
        let max = self.max();
        for (member, value) in &members {
            if !MEMBERS.contains(&member.as_str()) {
                ignored.push(member.clone());
                continue;
            }
            if value.is_null() {
                continue;
            }
            let Json::Object(names) = value else {
                return Err(format!(
                    "claims.{} must be a JSON object whose members are claim \
                     names (OpenID Connect Core section 5.5); this one is {}.",
                    member,
                    type_word(value)
                ));
            };
            let mut bucket = Map::new();
            for (raw_name, spec) in names {
                let name = raw_name.trim();
                if name.is_empty() {
                    return Err(format!(
                        "claims.{} has a member with an empty name.",
                        member
                    ));
                }
                if name == "verified_claims" {
                    let (elements, count) =
                        crate::identity_assurance::parse_request(spec, member)?;
                    total += count;
                    if total > max {
                        return Err(format!(
                            "a claims request may name at most {} claims \
                             here, and each member of verified_claims \
                             counts as one.",
                            max
                        ));
                    }
                    bucket.insert(name.into(), Json::Array(elements));
                    continue;
                }
                total += 1;
                if total > max {
                    return Err(format!(
                        "a claims request may name at most {} claims here. \
                         The parsed request is copied into the access \
                         token, and one large enough to overflow a header \
                         would fail at a client in a way nothing points \
                         back here.",
                        max
                    ));
                }
                bucket
                    .insert(name.into(), Self::individual(member, name, spec)?);
            }
            out.insert(member.clone(), Json::Object(bucket));
        }
        if !ignored.is_empty() {
            tracing::info!(
                "A claims request carried the member(s) {}, which OpenID \
                 Connect Core section 5.5 does not define and this service \
                 therefore ignores. The two it acts on are userinfo and \
                 id_token.",
                ignored.join(", ")
            );
        }
        let request = (!out.is_empty()).then_some(Json::Object(out));
        Ok(Parsed { request, ignored })
    }

    /// `requestedClaimNames(request, member)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn names(request: Option<&Json>, member: &str) -> Vec<String> {
        request
            .and_then(|r| r.get(member))
            .and_then(Json::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// `mergedUserinfoRequest(fromToken, fromRequest)`: the token's entry
    /// wins where both name a claim.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn merged_userinfo(
        from_token: Option<&Json>,
        from_request: Option<&Json>,
    ) -> Option<Json> {
        let mut merged = Map::new();
        for one in [from_request, from_token].into_iter().flatten() {
            if let Some(Json::Object(m)) = one.get("userinfo") {
                for (k, v) in m {
                    merged.insert(k.clone(), v.clone());
                }
            }
        }
        if merged.is_empty() {
            None
        } else {
            Some(json!({ "userinfo": merged }))
        }
    }

    /// The claims of [`Self::answered`].
    #[tracing::instrument(level = "debug", skip(self, request, user))]
    pub fn answer(
        &self,
        request: Option<&Json>,
        member: &str,
        username: &str,
        user: &Json,
    ) -> Map<String, Json> {
        self.answered(request, member, username, user).claims
    }

    /// `requestedClaimsOf(request, member, username, user)`: the claims
    /// to merge into the answer, `verified_claims` among them, and what of
    /// the request could not be met.
    #[tracing::instrument(level = "debug", skip(self, request, user))]
    pub fn answered(
        &self,
        request: Option<&Json>,
        member: &str,
        username: &str,
        user: &Json,
    ) -> Answered {
        let names: Vec<String> = Self::names(request, member)
            .into_iter()
            .filter(|n| n != "verified_claims")
            .collect();
        let asked = request.and_then(|r| r.get(member));
        let verified = asked
            .and_then(|m| m.get("verified_claims"))
            .and_then(|spec| self.verified(username, spec));
        let mut out = Answered::default();
        if !names.is_empty() {
            let built = self.catalogue.requested(username, &names);
            out.claims = built.claims;
            out.report = built.report;
            out.entry_found = built.entry_found;
            for name in built.unknown {
                let of_the_person = user.get(&name).filter(|v| {
                    PERSONA_CLAIMS.contains(&name.as_str()) && !v.is_null()
                });
                let Some(value) = of_the_person else {
                    out.unknown.push(name);
                    continue;
                };
                out.report.push(json!({ "requested": name, "claim": name,
                    "ldap": "", "value": value,
                    "source": "the sign-in" }));
                out.claims.insert(name, value.clone());
            }
        }
        if let Some(value) = verified {
            out.claims.insert("verified_claims".into(), value);
        }
        for name in &names {
            let spec = asked.and_then(|m| m.get(name)).unwrap_or(&Json::Null);
            note_unmet(&mut out, name, spec);
        }
        report_unmet(&out, member, username);
        out
    }

    fn verified(&self, username: &str, asked: &Json) -> Option<Json> {
        let elements: Vec<Json> = match asked {
            Json::Array(a) => a.clone(),
            other => vec![other.clone()],
        };
        let (value, _) = crate::identity_assurance::respond(
            self,
            username,
            &elements,
            asked.as_array().is_some_and(|a| a.len() > 1),
            (self.invents)(),
            (self.now_ms)(),
        );
        value
    }
}

/// What one name's specification asked that is not so.
fn note_unmet(out: &mut Answered, name: &str, spec: &Json) {
    if out.unknown.iter().any(|one| one == name) {
        if spec["essential"] == json!(true) {
            out.missing_essential.push(name.to_string());
        }
        return;
    }
    let held = out
        .report
        .iter()
        .find(|row| row["requested"] == json!(name))
        .map_or("undefined".to_string(), |row| as_string(&row["value"]));
    if let Some(value) = spec.get("value").map(as_string) {
        if value != held {
            out.mismatched.push(format!(
                "{name} (asked for \"{value}\", holds \"{held}\")"
            ));
        }
    }
    if let Some(values) = spec.get("values").and_then(Json::as_array) {
        let values: Vec<String> = values.iter().map(as_string).collect();
        if !values.contains(&held) {
            out.mismatched.push(format!(
                "{name} (asked for one of \"{}\", holds \"{held}\")",
                values.join("\", \"")
            ));
        }
    }
}

fn report_unmet(out: &Answered, member: &str, username: &str) {
    if !out.unknown.is_empty() {
        tracing::info!(
            "oauth2: the {} claims request named {} that nothing here \
             produces for {}; not refused (OpenID Connect Core section \
             5.5.1).",
            member,
            out.unknown.join(", "),
            username
        );
    }
    if !out.missing_essential.is_empty() {
        tracing::warn!(
            "oauth2: a claims request marked {} ESSENTIAL in the {member} \
             and this service cannot produce it; still not an error \
             (section 5.5.1).",
            out.missing_essential.join(", ")
        );
    }
    if !out.mismatched.is_empty() {
        tracing::warn!(
            "oauth2: a claims request asked for particular values of {} \
             claim(s) in the {member} and others are held. The values held \
             are what is returned.",
            out.mismatched.len()
        );
    }
}

/// `String(value)`.
fn as_string(value: &Json) -> String {
    sts_registers::js::string(value)
}

/// The fixed rows of the catalogue over a person's entry, and nothing else.
pub struct EntryRows(pub Arc<dyn ClaimDirectory>);

impl EntryRows {
    fn value(&self, username: &str, attr: &str) -> Option<Json> {
        first_value(self.0.as_ref(), username, attr)
            .map(|v| json!(to_claim(attr, v)))
    }
}

impl Catalogue for EntryRows {
    fn requested(&self, username: &str, names: &[String]) -> Produced {
        let mut out = Produced::default();
        for name in names {
            let of = |is: &dyn Fn(&[&str]) -> bool| -> Vec<(&[&str], &str)> {
                ROWS.iter()
                    .filter(|(path, attr)| !attr.is_empty() && is(path))
                    .map(|(path, attr)| (*path, *attr))
                    .collect()
            };
            let mut rows = of(&|path| path.join(".") == *name);
            rows.truncate(1);
            if rows.is_empty() {
                rows = of(&|path| path.len() > 1 && path[0] == name);
            }
            let mut found = false;
            for (path, attr) in rows {
                let Some(value) = self.value(username, attr) else {
                    continue;
                };
                found = true;
                out.report.push(json!({ "requested": name,
                    "claim": path.join("."), "ldap": attr, "value": value,
                    "source": "directory" }));
                let [top, rest @ ..] = path else { continue };
                match rest.first() {
                    None => {
                        out.claims.insert(top.to_string(), value);
                    }
                    Some(member) => {
                        let node = out
                            .claims
                            .entry(top.to_string())
                            .or_insert_with(|| json!({}));
                        node[*member] = value;
                    }
                }
            }
            if !found {
                out.unknown.push(name.clone());
            }
        }
        out
    }
}

impl crate::identity_assurance::Verifications for RequestedClaims {
    fn records(&self, username: &str) -> Vec<Json> {
        let raw = self
            .directory
            .values_of(username, crate::identity_assurance::ATTRIBUTE)
            .and_then(|v| v.into_iter().next());
        crate::identity_assurance::list(raw.as_deref(), username)
    }

    fn current(&self, username: &str, names: &[String]) -> Map<String, Json> {
        self.catalogue.requested(username, names).claims
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Entry;
    impl ClaimDirectory for Entry {
        fn values_of(&self, _u: &str, a: &str) -> Option<Vec<String>> {
            match a.to_ascii_lowercase().as_str() {
                "givenname" => Some(vec!["OIDC".into()]),
                "sn" => Some(vec!["alice".into()]),
                "l" => Some(vec!["Testville".into()]),
                "c" => Some(vec!["US".into()]),
                _ => None,
            }
        }
    }

    fn claims() -> RequestedClaims {
        RequestedClaims {
            directory: Arc::new(Entry),
            catalogue: Arc::new(EntryRows(Arc::new(Entry))),
            settings: Arc::new(Settings::new(
                Json::Null,
                std::collections::HashMap::new(),
            )),
            invents: Arc::new(|| false),
            now_ms: Arc::new(|| 0),
        }
    }

    #[test]
    fn a_member_that_is_not_an_object_is_refused_in_nodes_words() {
        let e = claims()
            .parse(Some(&json!("{\"userinfo\": [1]}")))
            .unwrap_err();
        assert_eq!(
            e,
            "claims.userinfo must be a JSON object whose members are claim \
             names (OpenID Connect Core section 5.5); this one is an array."
        );
    }

    #[test]
    fn a_grouped_name_answers_the_object_its_rows_make() {
        let c = claims();
        let request = c
            .parse(Some(&json!(
                "{\"id_token\":{\"address\":null,\
                \"given_name\":{\"essential\":true}}}"
            )))
            .unwrap();
        let out = c.answer(request.as_ref(), "id_token", "alice", &json!({}));
        assert_eq!(
            Json::Object(out),
            json!({ "address": { "locality": "Testville", "country": "US" },
                    "given_name": "OIDC" })
        );
    }

    #[test]
    fn what_a_request_asks_and_is_not_so_is_reported() {
        let c = claims();
        let asked = json!({ "userinfo": {
            "given_name": { "value": "Another" },
            "birthdate": { "essential": true },
            "family_name": { "values": ["alice", "bob"] },
            "name": null } });
        let out =
            c.answered(Some(&asked), "userinfo", "alice", &json!({"name": 1}));
        assert_eq!(out.claims["given_name"], "OIDC");
        assert_eq!(out.claims["name"], 1);
        assert_eq!(out.missing_essential, ["birthdate"]);
        assert_eq!(out.unknown, ["birthdate"]);
        assert_eq!(
            out.mismatched,
            ["given_name (asked for \"Another\", holds \"OIDC\")"]
        );
    }
}
