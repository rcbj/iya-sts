// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The consumer providers (`federation/consumer_providers.ts`): what each
//! one is, and how a sign-in through it is read. The profiles are data, and
//! what one provider does differently is a named ADAPTER of a closed set,
//! never a rule in a profile.
//!
//! Look-ups and pure functions on the path of a sign-in: no span.

use std::sync::LazyLock;

use serde_json::{json, Map, Value as Json};
use sts_crypto::b64;
use sts_registers::js;

use crate::record::Record;
use crate::surface;

/// One provider.
#[derive(Debug, Clone, Default)]
pub struct Profile {
    pub id: String,
    pub label: String,
    pub protocol: String,
    pub generic: bool,
    pub docs: String,
    pub note: String,
    /// What a new relationship starts with, in the profile's order.
    pub defaults: Vec<(String, String)>,
    pub needs: Vec<String>,
    /// `id_token`, `userinfo` or `token`: what names the person.
    pub primary: String,
    /// The `source:path` of the subject; '' where the protocol's own is it.
    pub subject: String,
    pub claims: Vec<(String, String)>,
    pub email_verified: String,
    pub issuer_aliases: Vec<String>,
    pub adapters: Vec<String>,
}

fn pairs(value: &Json) -> Vec<(String, String)> {
    value
        .as_object()
        .map(|all| {
            all.iter()
                .map(|(k, v)| (k.clone(), js::string(v)))
                .collect()
        })
        .unwrap_or_default()
}

static PROFILES: LazyLock<Vec<Profile>> = LazyLock::new(|| {
    surface::provider_rows()
        .iter()
        .map(|row| {
            let text = |name: &str| js::or_empty(row.get(name));
            let list = |name: &str| js::strings(row.get(name));
            Profile {
                id: text("id"),
                label: text("label"),
                protocol: text("protocol"),
                generic: row["generic"] == true,
                docs: text("docs"),
                note: text("note"),
                defaults: pairs(&row["defaults"]),
                needs: list("needs"),
                primary: text("primary"),
                subject: text("subject"),
                claims: pairs(&row["claims"]),
                email_verified: text("emailVerified"),
                issuer_aliases: list("issuerAliases"),
                adapters: list("adapters"),
            }
        })
        .collect()
});

/// `profileFor(id)`.
// A hot path: no span.
pub fn profile(id: &str) -> Option<&'static Profile> {
    let wanted = js::trim(id);
    PROFILES.iter().find(|one| one.id == wanted)
}

/// `ids()`.
// A hot path: no span.
pub fn ids() -> Vec<String> {
    PROFILES.iter().map(|one| one.id.clone()).collect()
}

/// `catalogue()`.
// A hot path: no span.
pub fn catalogue() -> Vec<Json> {
    PROFILES
        .iter()
        .map(|p| {
            let defaults: Map<String, Json> = p
                .defaults
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            let claims: Vec<String> =
                p.claims.iter().map(|(k, v)| format!("{k}={v}")).collect();
            json!({
                "id": p.id, "label": p.label, "protocol": p.protocol,
                "generic": p.generic, "docs": p.docs, "note": p.note,
                "defaults": defaults, "needs": p.needs,
                "adapters": p.adapters, "subject": p.subject,
                "emailVerified": p.email_verified, "claims": claims,
            })
        })
        .collect()
}

/// `adapts(record, adapter)`.
// A hot path: no span.
pub fn adapts(record: &Record, adapter: &str) -> bool {
    profile(record.text("fedProvider"))
        .is_some_and(|p| p.adapters.iter().any(|a| a == adapter))
}

/// The issuers a verified token may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issuers {
    /// The relationship names none.
    Unnamed,
    Of(Vec<String>),
}

/// `issuersFor(record, token)`: `fedPeer` and its aliases. A multi-tenant
/// issuer is the token's own tenant's, and only where that tenant is one the
/// relationship allows.
#[tracing::instrument(level = "debug", skip_all)]
pub fn issuers_for(record: &Record, token: &str) -> Issuers {
    let peer = record.text("fedPeer");
    if peer.is_empty() {
        return Issuers::Unnamed;
    }
    if peer.contains("{tenantid}") {
        let tenant = tenant_of(token);
        let allowed = record
            .list("fedAllowedTenants")
            .iter()
            .any(|one| js::trim(one).to_lowercase() == tenant);
        return Issuers::Of(vec![if !tenant.is_empty() && allowed {
            peer.replacen("{tenantid}", &tenant, 1)
        } else {
            "urn:sts:federation:tenant-not-allowed".to_string()
        }]);
    }
    let mut all = vec![peer.to_string()];
    if let Some(p) = profile(record.text("fedProvider")) {
        let own = p.defaults.iter().find(|(name, _)| name == "fedPeer");
        if own.is_some_and(|(_, value)| value == peer) {
            all.extend(p.issuer_aliases.iter().cloned());
        }
    }
    Issuers::Of(all)
}

/// `tenantOf(token)`: the `tid` an unverified payload names, where it has a
/// tenant id's shape.
#[tracing::instrument(level = "debug", skip_all)]
pub fn tenant_of(token: &str) -> String {
    let payload = token.split('.').nth(1).unwrap_or("");
    let parsed = serde_json::from_slice(&b64::decode_as_node(payload))
        .unwrap_or(Json::Null);
    let tid = js::or_empty(parsed.get("tid")).to_lowercase();
    let shaped = tid.len() == 36
        && tid
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'));
    if shaped {
        tid
    } else {
        String::new()
    }
}

/// `ruleOf(text)`: the source and the path.
fn rule_of(text: &str) -> (&str, &str) {
    text.split_once(':').unwrap_or(("", text))
}

/// `reads(profile, source)`: whether a rule of the profile reads it.
// A hot path: no span.
pub fn reads(profile: Option<&Profile>, source: &str) -> bool {
    profile.is_some_and(|p| {
        p.claims
            .iter()
            .map(|(_, rule)| rule)
            .chain([&p.subject, &p.email_verified])
            .any(|rule| !rule.is_empty() && rule_of(rule).0 == source)
    })
}

/// `readPath(value, path)`: a number indexes a list, and `@primary` is the
/// first element whose `primary` is true.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_path<'a>(value: &'a Json, path: &str) -> Option<&'a Json> {
    let mut at = value;
    for step in path.split('.').filter(|s| !s.is_empty()) {
        at = match at {
            Json::Array(all) if step == "@primary" => {
                all.iter().find(|one| {
                    one["primary"] == true || one["is_primary"] == true
                })?
            }
            Json::Array(all) => all.get(step.parse::<usize>().ok()?)?,
            Json::Object(all) => all.get(step)?,
            _ => return None,
        };
    }
    Some(at)
}

/// `pathProblem(text)`: why a path an administrator wrote cannot be read.
#[tracing::instrument(level = "debug", skip_all)]
pub fn path_problem(text: &str) -> Option<&'static str> {
    let value = js::trim(text);
    let steps: Vec<&str> = value.split('.').collect();
    let named = |step: &&str| {
        !step.is_empty()
            && step.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'-')
            })
    };
    if !steps.iter().all(named) {
        return Some(
            "a path is member names separated by dots, such as id or data.id",
        );
    }
    let reserved = ["__proto__", "constructor", "prototype"];
    steps
        .iter()
        .any(|s| reserved.contains(s))
        .then_some("a path may not name __proto__, constructor or prototype")
}

/// What a sign-in holds of each source, by its name.
pub type Sources = Map<String, Json>;

/// What a profile read from them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Extracted {
    /// '' where the profile's rule found nothing.
    pub subject: String,
    pub bag: Map<String, Json>,
}

/// `extract(profile, sources, bag)`. **The address is verified only where
/// the profile's own rule says so**: whatever the base bag held is replaced.
#[tracing::instrument(level = "debug", skip_all)]
pub fn extract(
    profile: &Profile,
    sources: &Sources,
    bag: &Map<String, Json>,
) -> Extracted {
    let read = |rule: &str| {
        let (source, path) = rule_of(rule);
        sources.get(source).and_then(|held| read_path(held, path))
    };
    let mut out = bag.clone();
    for (name, rule) in &profile.claims {
        match read(rule) {
            None | Some(Json::Null | Json::Array(_) | Json::Object(_)) => {
                out.shift_remove(name);
            }
            Some(Json::String(text)) if text.is_empty() => {
                out.shift_remove(name);
            }
            Some(value) => {
                out.insert(name.clone(), json!(js::string(value)));
            }
        }
    }
    let said = if profile.email_verified.is_empty() {
        None
    } else {
        read(&profile.email_verified)
    };
    let verified = said.is_some_and(|v| *v == true || *v == "true");
    out.insert("email_verified".to_string(), json!(verified));
    let subject = match read(&profile.subject) {
        Some(value @ (Json::String(_) | Json::Number(_)))
            if !profile.subject.is_empty() =>
        {
            js::string(value)
        }
        _ => String::new(),
    };
    Extracted { subject, bag: out }
}
