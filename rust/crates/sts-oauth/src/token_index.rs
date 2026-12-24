// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE ISSUED TOKENS ARE FOUND BY (`admin_stats.tokens`' `indexBy`,
//! `revokeHeldBy()` and `revokeFiledUnder()`): the person, the session, the
//! client, a key, and the roles, scopes and detail types a token carries. A
//! role taken from one person asks for that person's tokens, and never for
//! everybody's.
//!
//! The keys are Node's. They are written to the database beside each row
//! (`minted_index.rs`), and held here over the rows this process holds,
//! whether it issued the token or was told of it ([`Reconcile`]).
//!
//! **AN ANSWER IS WHERE TO LOOK, NOT WHAT IS TRUE.** A token whose
//! operation was undone stays filed until it would have expired, so who asks
//! reads the row and asks it again. None is ever missing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::Value as Json;
use sts_core::realm_store::Reconcile;

use crate::js::{string_of, to_number};

/// `CARRIED_MAX` (`common/properties.ts`): how many roles, groups, scopes
/// and types of one token are kept.
pub const CARRIED_MAX: usize = 64;

/// How long past its expiry a token stays filed: longer than any clock skew.
const AFTER_EXPIRY_MS: i64 = 3_600_000;

/// `carriedKey()`: a client's tokens that carry a role or a scope.
// A hot path (each index key of a token): no span.
pub fn carried_key(kind: Carries, client: &str, value: &str) -> String {
    let value = value.trim();
    match kind {
        Carries::Role => format!("cr:{client} {}", value.to_lowercase()),
        Carries::Scope => format!("cs:{client} {value}"),
    }
}

/// What [`carried_key`] asks about.
#[derive(Clone, Copy, Debug)]
pub enum Carries {
    Role,
    Scope,
}

/// `governedKey()`: every token carrying a role, whatever its client.
// A hot path: no span.
pub fn role_key(role: &str) -> String {
    format!("r:{}", role.trim().to_lowercase())
}

/// `governedKey()`: every token carrying an RFC 9396 detail of a type.
// A hot path: no span.
pub fn type_key(kind: &str) -> String {
    format!("ad:{}", kind.trim())
}

/// The tokens of one realm.
#[derive(Default)]
struct Filed {
    by: HashMap<String, HashSet<String>>,
    // By the instant it is let go, and its name.
    until: BTreeMap<(i64, String), Vec<String>>,
}

impl Filed {
    fn let_go(&mut self, now_ms: i64) {
        while let Some(first) = self.until.first_entry() {
            if first.key().0 > now_ms {
                return;
            }
            let ((_, jti), keys) = first.remove_entry();
            for key in keys {
                let emptied = self.by.get_mut(&key).is_some_and(|held| {
                    held.remove(&jti);
                    held.is_empty()
                });
                if emptied {
                    self.by.remove(&key);
                }
            }
        }
    }
}

/// Where a walk of a realm's tokens goes on from, as its row keeps it.
fn cursor_of(text: &str) -> Bound<(i64, String)> {
    let (until, jti) = text.split_once('|').unwrap_or_default();
    match until.parse() {
        Ok(until) => Bound::Excluded((until, jti.to_string())),
        Err(_) => Bound::Unbounded,
    }
}

/// The index over the rows this process holds, by realm.
#[derive(Default)]
pub struct TokenIndex(Mutex<HashMap<String, Filed>>);

impl TokenIndex {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Filed>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Files a token, and lets the realm's expired ones go.
    // A hot path (every token issued here or elsewhere): no span.
    pub fn file(&self, realm: &str, jti: &str, record: &Json, now_ms: i64) {
        let exp = record.get("exp").map_or(0.0, to_number);
        let until = if exp > 0.0 {
            ((exp * 1000.0) as i64).saturating_add(AFTER_EXPIRY_MS)
        } else {
            i64::MAX
        };
        if until <= now_ms {
            return;
        }
        let keys = keys_of(record, jti);
        let mut all = self.all();
        let filed = all.entry(realm.to_string()).or_default();
        for key in &keys {
            let held = filed.by.entry(key.clone()).or_default();
            held.insert(jti.to_string());
        }
        filed.until.insert((until, jti.to_string()), keys);
        filed.let_go(now_ms);
    }

    /// The tokens filed under any of the keys, each once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn under(&self, realm: &str, keys: &[String]) -> HashSet<String> {
        let all = self.all();
        let Some(filed) = all.get(realm) else {
            return HashSet::new();
        };
        let held = keys.iter().filter_map(|key| filed.by.get(key));
        held.flatten().cloned().collect()
    }

    /// `tokensPage()`: some of a realm's tokens after a cursor ('' for the
    /// first), and the cursor after them, '' where they are the last.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn page(
        &self,
        realm: &str,
        after: &str,
        most: usize,
    ) -> (Vec<String>, String) {
        let all = self.all();
        let Some(filed) = all.get(realm) else {
            return Default::default();
        };
        let mut rest = filed
            .until
            .range((cursor_of(after), Bound::Unbounded))
            .map(|(at, _)| at);
        let page: Vec<&(i64, String)> = rest.by_ref().take(most).collect();
        let next = match (page.last(), rest.next()) {
            (Some((until, jti)), Some(_)) => format!("{until}|{jti}"),
            _ => String::new(),
        };
        (page.into_iter().map(|(_, jti)| jti.clone()).collect(), next)
    }
}

/// A token another process issued is filed as it arrives.
impl Reconcile<Json> for TokenIndex {
    fn restore(
        &self,
        key: &str,
        incoming: Json,
        _held: Option<&Json>,
        realm: &str,
    ) -> Result<Option<Json>, String> {
        let now = chrono::Utc::now().timestamp_millis();
        self.file(realm, key, &incoming, now);
        Ok(Some(incoming))
    }
}

/// A member as text, where it is truthy.
fn text(row: &Json, name: &str) -> Option<String> {
    let held = row.get(name)?;
    let falsy = matches!(held, Json::Bool(false))
        || (held.is_number() && to_number(held) == 0.0);
    Some(string_of(Some(held))).filter(|s| !falsy && !s.is_empty())
}

/// The names of a list a record carries, as many as are kept.
fn carried(row: &Json, name: &str) -> Vec<String> {
    let list = row.get(name).and_then(Json::as_array);
    let list = list.into_iter().flatten().take(CARRIED_MAX);
    list.map(|v| string_of(Some(v)).trim().to_string())
        .collect()
}

/// `detailTypesOf()`: the types of the RFC 9396 details a token carries.
// A hot path (every token that is minted): no span.
pub(crate) fn detail_types(row: &Json) -> Vec<String> {
    if row.get("detailTypes").is_some_and(Json::is_array) {
        return carried(row, "detailTypes");
    }
    let of = |name| row.get(name).and_then(Json::as_array);
    let details =
        of("authorizationDetails").or_else(|| of("authorization_details"));
    let mut out: Vec<String> = Vec::new();
    for detail in details.into_iter().flatten() {
        let Some(kind) = detail.get("type").and_then(Json::as_str) else {
            continue;
        };
        let fits = !kind.is_empty() && kind.encode_utf16().count() <= 512;
        let new = !out.iter().any(|held| held == kind);
        if fits && new && out.len() < CARRIED_MAX {
            out.push(kind.to_string());
        }
    }
    out
}

/// `indexBy`: an issued token's person, session, client, keys and what it
/// carries, value for value as Node files it.
// A hot path (every token written, by either store): no span.
pub fn keys_of(row: &Json, _key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (prefix, name) in [
        ("u", "username"),
        ("s", "sub"),
        ("sid", "sessionId"),
        ("c", "client_id"),
        ("jkt", "jkt"),
        ("x5t", "x5t"),
        ("spki", "x5tSpki"),
        ("k", "kid"),
        ("set", "setId"),
    ] {
        out.extend(text(row, name).map(|v| format!("{prefix}:{v}")));
    }
    let roles: Vec<String> = carried(row, "roles")
        .iter()
        .map(|r| r.to_lowercase())
        .collect();
    if let Some(client) = text(row, "client_id") {
        out.extend(roles.iter().map(|r| format!("cr:{client} {r}")));
        let scope = text(row, "scope").unwrap_or_default();
        let scopes = scope.split_whitespace().take(CARRIED_MAX);
        out.extend(scopes.map(|one| format!("cs:{client} {one}")));
    }
    out.extend(roles.iter().map(|r| format!("r:{r}")));
    for kind in detail_types(row) {
        let key = format!("ad:{}", kind.trim());
        if !out.contains(&key) {
            out.push(key);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    fn found(index: &TokenIndex, key: &str) -> Vec<String> {
        let mut all: Vec<String> = index
            .under("acme", &[key.to_string()])
            .into_iter()
            .collect();
        all.sort();
        all
    }

    #[test]
    fn a_token_is_found_by_what_it_carries_until_it_has_expired() {
        let index = TokenIndex::default();
        let token = |who: &str, exp: i64| {
            json!({ "username": who, "client_id": "till", "exp": exp,
                    "roles": ["Staff"], "scope": "a B",
                    "detailTypes": ["pay"] })
        };
        // First: it lets go of what has expired by the clock on the wall.
        let told = token("dora", i64::MAX / 2000);
        index.restore("told", told, None, "acme").unwrap().unwrap();
        index.file("acme", "one", &token("dora", 10_000), 0);
        index.file("acme", "two", &token("hank", 20_000), 0);
        index.file("other", "three", &token("dora", 20_000), 0);
        assert_eq!(found(&index, "u:dora"), ["one", "told"]);
        for key in [
            role_key("STAFF"),
            type_key("pay"),
            carried_key(Carries::Role, "till", "STAFF"),
            carried_key(Carries::Scope, "till", "B"),
        ] {
            assert_eq!(found(&index, &key), ["one", "told", "two"], "{key}");
        }
        assert!(found(&index, "cs:till b").is_empty());
        // Filed again, as when it is marked revoked: still once.
        index.file("acme", "two", &token("hank", 20_000), 0);
        assert_eq!(found(&index, "u:hank"), ["two"]);
        // Its expiry and an hour.
        let hour = AFTER_EXPIRY_MS;
        index.file("acme", "four", &token("gina", 90_000), 10_000_000 + hour);
        assert_eq!(found(&index, "r:staff"), ["four", "told", "two"]);
        index.file("acme", "five", &token("gina", 1), 20_000_000 + hour);
        assert_eq!(found(&index, "u:hank"), ["two"], "nothing new was filed");
        index.file("acme", "five", &token("gina", 90_000), 20_000_000 + hour);
        assert!(found(&index, "u:hank").is_empty());
        // Every one of a realm's, a page at a time.
        let (first, next) = index.page("acme", "", 2);
        let (last, end) = index.page("acme", &next, 2);
        assert_eq!((first.len(), last.len(), end.as_str()), (2, 1, ""));
        assert!(last.iter().all(|jti| !first.contains(jti)));
        assert_eq!(index.page("nowhere", "", 2), Default::default());
        assert_eq!(found(&index, "u:gina"), ["five", "four"]);
    }
}
