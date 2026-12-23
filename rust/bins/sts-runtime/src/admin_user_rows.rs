// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ROWS OF THE IDENTITY REGISTER (`common/admin_stats.js`'s
//! `buildUserRowsResolved()` and `userDetail()`): who this service has seen,
//! with the tokens issued in their name.
//!
//! and the assertions and tickets that name them. SVIDs and verifiable
//! credentials are not in that register yet, so they are not counted.

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_core::settings::Settings;

use super::views::IdentityRegister;

/// The register, and the setting a token's state is read by.
pub(crate) struct UserRows<'a> {
    pub register: &'a IdentityRegister,
    pub settings: &'a Settings,
    pub artifacts: &'a crate::artifacts::Artifacts,
}

/// `countedRows(counts, nameKey)`: one row per name, by count, highest
/// first (a stable sort, as `Array.prototype.sort` is).
fn counted_rows(counts: &Json, name_key: &str) -> Json {
    let mut rows: Vec<Json> = counts
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, count)| json!({ name_key: name, "count": count }))
        .collect();
    let n = |v: &Json| v["count"].as_i64().unwrap_or(0);
    rows.sort_by_key(|row| std::cmp::Reverse(n(row)));
    Json::Array(rows)
}

fn bump(counts: &mut Json, key: &str) {
    if let Some(counts) = counts.as_object_mut() {
        let n = counts.get(key).and_then(Json::as_i64).unwrap_or(0);
        counts.insert(key.into(), json!(n + 1));
    }
}

fn blank(key: &str, name: &str) -> Json {
    json!({ "key": key, "name": name, "forms": {}, "realms": {},
            "protocols": {}, "authentications": 0, "firstAt": 0,
            "lastAt": 0, "isClient": false, "authenticated": false,
            "events": [], "eventsForgotten": 0,
            "tokens": { "issued": 0, "valid": 0, "expired": 0,
                        "revoked": 0, "other": 0 },
            "artifactKinds": {}, "artifacts": 0,
            "lastActivityAt": 0 })
}

/// A row for who the register has a record of.
fn recorded(key: &str, record: &Json) -> Json {
    let mut row = blank(key, record["name"].as_str().unwrap_or(key));
    for member in [
        "forms",
        "realms",
        "protocols",
        "authentications",
        "firstAt",
        "lastAt",
        "isClient",
        "events",
        "eventsForgotten",
    ] {
        if let Some(value) = record.get(member) {
            row[member] = value.clone();
        }
    }
    if let Some(at) = record.get("lastAt") {
        row["lastActivityAt"] = at.clone();
    }
    let by = record["knownBy"].as_str().filter(|k| !k.is_empty());
    row["authenticated"] = json!(by.is_none());
    row["knownBy"] = json!(by.unwrap_or("authentication"));
    row
}

/// The counts of a row as the lists an answer has.
fn finished(mut row: Json) -> Json {
    for (member, name) in [
        ("forms", "form"),
        ("realms", "realm"),
        ("artifactKinds", "kind"),
    ] {
        row[member] = counted_rows(&row[member], name);
    }
    let mut protocols: Vec<Json> = row["protocols"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, f)| {
            json!({ "protocol": f["protocol"], "count": f["count"],
                    "firstAt": f["firstAt"], "lastAt": f["lastAt"],
                    "methods": counted_rows(&f["methods"], "method") })
        })
        .collect();
    let last = |v: &Json| v["lastAt"].as_f64().unwrap_or(0.0);
    protocols.sort_by(|a, b| last(b).total_cmp(&last(a)));
    row["protocols"] = json!(protocols);
    row
}

impl UserRows<'_> {
    /// `tokenStateOf(record, now)`.
    // A hot path (each token of a page): no span.
    pub fn state(&self, record: &Json, now_ms: f64) -> &'static str {
        let skew = self.settings.value_of("oauth2.clockSkewS").as_int() as f64
            * 1000.0;
        let num = |k: &str| record[k].as_f64().unwrap_or(0.0);
        let marked =
            !matches!(record["revoked"], Json::Null | Json::Bool(false));
        if marked
            || record["jti"]
                .as_str()
                .is_some_and(|j| self.register.tokens.is_revoked(j))
        {
            return "revoked";
        }
        let (exp, nbf) = (num("exp"), num("nbf"));
        if exp != 0.0 && exp * 1000.0 + skew <= now_ms {
            return "expired";
        }
        if nbf != 0.0 && nbf * 1000.0 - skew > now_ms {
            return "not yet valid";
        }
        if exp == 0.0 {
            return "no expiry stated";
        }
        "valid"
    }

    /// Whom a token is counted for, as it is written and as it is filed.
    fn holder(&self, record: &Json) -> (String, String) {
        let text = |k: &str| record[k].as_str().unwrap_or("");
        let holder = self.register.holder_key_of(text("username"), text("sub"));
        let (key, _) = self.register.identity_of(&holder);
        (holder, key)
    }

    /// `buildUserRowsResolved(only)`: every row, or the one asked for, in
    /// one walk of each register.
    fn build(&self, only: Option<&str>) -> IndexMap<String, Json> {
        let wanted = |key: &str| only.is_none_or(|one| one == key);
        let mut rows: IndexMap<String, Json> = IndexMap::new();
        for (filed, record) in self.register.records() {
            let key = record["key"].as_str().filter(|k| !k.is_empty());
            let key = key.unwrap_or(&filed);
            if wanted(key) {
                rows.entry(key.to_string())
                    .or_insert_with(|| recorded(key, &record));
            }
        }
        let now_ms = sts_core::time::now_ms_f64();
        for record in self.register.tokens.records_in(&realm::current_id()) {
            let (holder, key) = self.holder(&record);
            if key.is_empty() || !wanted(&key) {
                continue;
            }
            let row = rows.entry(key).or_insert_with_key(|key| blank(key, key));
            let text = |k: &str| record[k].as_str().unwrap_or("");
            bump(&mut row["forms"], holder.trim());
            if !text("sub").is_empty() && !text("username").is_empty() {
                bump(&mut row["forms"], text("sub"));
            }
            if text("grant") == "client_credentials" {
                row["isClient"] = json!(true);
            }
            bump(&mut row["tokens"], "issued");
            let state = match self.state(&record, now_ms) {
                state @ ("valid" | "expired" | "revoked") => state,
                _ => "other",
            };
            bump(&mut row["tokens"], state);
            let at = |v: &Json| v.as_f64().unwrap_or(0.0);
            if at(&record["issuedAt"]) > at(&row["lastActivityAt"]) {
                row["lastActivityAt"] = record["issuedAt"].clone();
            }
        }
        // Every process's: a count from this one alone would leave out
        // whoever another served.
        for record in self.artifacts.every() {
            let text = |k: &str| record[k].as_str().unwrap_or("");
            let (key, _) = self.register.identity_of(text("subject"));
            if key.is_empty() || !wanted(&key) {
                continue;
            }
            let row = rows.entry(key).or_insert_with_key(|key| blank(key, key));
            bump(&mut row["forms"], text("subject").trim());
            let held = row["artifacts"].as_i64().unwrap_or(0);
            row["artifacts"] = json!(held + 1);
            bump(&mut row["artifactKinds"], text("kind"));
            let at = |v: &Json| v.as_f64().unwrap_or(0.0);
            if at(&record["issuedAt"]) > at(&row["lastActivityAt"]) {
                row["lastActivityAt"] = record["issuedAt"].clone();
            }
        }
        rows.into_iter()
            .map(|(k, row)| (k, finished(row)))
            .collect()
    }

    /// `userRow(key)`: the row of one identity, or `None` for nobody either
    /// register names.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn one(&self, key: &str) -> Option<Json> {
        self.build(Some(key)).shift_remove(key)
    }

    /// `userRows()`: every row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn all(&self) -> Vec<Json> {
        self.build(None).into_values().collect()
    }

    /// `issuedList()`'s row of a token.
    // A hot path (each token of a page): no span.
    pub fn issued_token(&self, mut record: Json, now_ms: f64) -> Json {
        let exp = record["exp"].as_f64().unwrap_or(0.0);
        record["family"] = json!("token");
        record["state"] = json!(self.state(&record, now_ms));
        record["expiresAtMs"] =
            json!(if exp > 0.0 { exp * 1000.0 } else { 0.0 });
        record["identifier"] = json!(record["jti"].as_str().unwrap_or(""));
        record["revocationReach"] = json!("protocol");
        record
    }

    /// `issuedById(identifier)`: what was issued under a protocol's own
    /// identifier (a `jti`, an `AssertionID`), a token first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn issued_by_id(&self, identifier: &str) -> Option<Json> {
        let wanted = identifier.trim();
        if wanted.is_empty() {
            return None;
        }
        let realm = realm::current_id();
        if let Some(held) = self.register.tokens.get(&realm, wanted) {
            let now_ms = sts_core::time::now_ms_f64();
            let mut row = self.issued_token(held, now_ms);
            row["order"] = json!(0);
            return Some(row);
        }
        let families = &sts_mgmt_api::tables::tables().issued["families"];
        let all = self.artifacts.issued(families).into_iter().enumerate();
        let mut found = all.filter(|(_, row)| row["identifier"] == wanted);
        found.next_back().map(|(at, mut row)| {
            row["order"] = json!(at);
            row
        })
    }

    /// `holdingsOf([key])`'s tokens: what an identity holds, the newest
    /// first, each with its state.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn tokens_of(&self, key: &str) -> Vec<Json> {
        let now_ms = sts_core::time::now_ms_f64();
        let mut held: Vec<Json> = self
            .register
            .tokens
            .records_in(&realm::current_id())
            .into_iter()
            .filter(|record| self.holder(record).1 == key)
            .map(|mut record| {
                record["state"] = json!(self.state(&record, now_ms));
                record
            })
            .collect();
        let at = |v: &Json| v["issuedAt"].as_f64().unwrap_or(0.0);
        held.sort_by(|a, b| at(b).total_cmp(&at(a)));
        held
    }

    /// `holdingsOf([key])`'s artifacts: the assertions and tickets that name
    /// an identity, as their subject or as its person, the newest first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn artifacts_of(&self, key: &str) -> Vec<Json> {
        let names = |name: &Json| {
            let name = name.as_str().filter(|name| !name.is_empty());
            name.is_some_and(|name| self.register.identity_of(name).0 == key)
        };
        let mut held: Vec<Json> = self
            .artifacts
            .every()
            .into_iter()
            .filter(|row| names(&row["subject"]) || names(&row["person"]))
            .map(|row| self.artifacts.stated(row))
            .collect();
        let at = |v: &Json| v["issuedAt"].as_f64().unwrap_or(0.0);
        held.sort_by(|a, b| at(b).total_cmp(&at(a)));
        held
    }
}
