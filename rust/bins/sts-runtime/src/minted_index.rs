// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE LARGE STORES ARE LOOKED UP BY IN THE DATABASE: Node's `indexBy`
//! and `sortBy` of each store it reads on demand (#820), as the rows of
//! `sts_minted_index` a write files beside its own.
//!
//! This runtime holds each of these stores whole and asks the database for
//! none of it. A Node process that opens the same database, after this one or
//! beside it, does: `$index-complete$` says of a store that every row in it
//! is filed, and Node then finds a row only by its index. A row written
//! without one is a refresh token that is not found with its family when the
//! family is revoked, or a token missing from its session's when the person
//! signs out.
//!
//! **A row is filed as Node files it, value for value.** The two sources are
//! compared by a test (`every_store_node_looks_up_is_filed`): a store Node
//! gives an index and this runtime writes has a line here.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_credentials::{hardware_tokens, oath_tokens, yubiotp_store};
use sts_oauth::js::{string_of, to_number};
use sts_store::side::IndexHooks;

use crate::account_review;
use crate::family_verifications::retention;

/// `CARRIED_MAX` (`common/properties.ts`).
const CARRIED_MAX: usize = 64;

/// What a store files its rows under.
type By = fn(&Json, &str) -> Vec<String>;
/// The number a newest-first list orders them by.
type Sort = fn(&Json, &str) -> Option<Json>;

/// The stores, by handle.
pub const FILED: &[(&str, By, Option<Sort>)] = &[
    ("admin_stats.tokens", token, Some(token_sort)),
    ("admin_stats.users", user, Some(user_sort)),
    ("oauth2_bcp.refreshTokens", family, None),
    ("oauth2_bcp.grantTokens", family, None),
    ("ssf_streams.queued", stream, None),
    ("ssf_receivers.inbox", surface, None),
    (retention::HANDLE, retention::filed_under, None),
    (account_review::HANDLE, account_review::lookups, None),
    (
        "ssh_user_ca.issued",
        ssh_certificate,
        Some(ssh_certificate_sort),
    ),
    (hardware_tokens::HANDLE, token_of_hardware, Some(registered)),
    (oath_tokens::HANDLE, oath_token, Some(imported)),
    (yubiotp_store::HANDLE, yubikey, Some(imported)),
];

/// Declares them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn declare(minted: &sts_store::minted::Minted) {
    for (handle, by, sort) in FILED {
        let by = *by;
        let hooks = IndexHooks {
            lookups_of: Some(Arc::new(move |row: &Json, key: &str| {
                by(row, key).into_iter().map(Json::String).collect()
            })),
            sort_of: sort.map(|sort| Arc::new(sort) as _),
            ..IndexHooks::default()
        };
        minted.set_index_hooks(handle, hooks);
    }
}

/// A member as text, where it is truthy.
fn text(row: &Json, name: &str) -> Option<String> {
    let held = row.get(name)?;
    let falsy = matches!(held, Json::Bool(false))
        || (held.is_number() && to_number(held) == 0.0);
    Some(string_of(Some(held))).filter(|s| !falsy && !s.is_empty())
}

fn number(row: &Json, name: &str) -> f64 {
    row.get(name).map_or(0.0, to_number)
}

fn member(row: &Json, name: &str) -> Vec<String> {
    text(row, name).into_iter().collect()
}

/// A refresh token's record and what was issued with it.
fn family(row: &Json, _key: &str) -> Vec<String> {
    member(row, "family")
}

fn stream(row: &Json, _key: &str) -> Vec<String> {
    member(row, "stream_id")
}

fn surface(row: &Json, _key: &str) -> Vec<String> {
    member(row, "surface")
}

/// An SSH user certificate: whose it is, its key, whether it is revoked (the
/// list a host reads is made of those) and whether an entry names it.
fn ssh_certificate(row: &Json, _key: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(text(row, "ownerSubject").map(|v| format!("o:{v}")));
    out.extend(text(row, "keyFingerprint").map(|v| format!("k:{v}")));
    out.extend(text(row, "revokedAt").map(|_| "r:1".to_string()));
    let entry = row.get("entry").and_then(Json::as_str);
    if matches!(entry, Some("held" | "pending")) {
        out.push("e:1".into());
    }
    out
}

fn ssh_certificate_sort(row: &Json, _key: &str) -> Option<Json> {
    instant(row, "issuedAt")
}

fn registered(row: &Json, _key: &str) -> Option<Json> {
    instant(row, "registeredAt")
}

fn imported(row: &Json, _key: &str) -> Option<Json> {
    instant(row, "importedAt")
}

/// A row whose holder's entry was not written.
fn owed(row: &Json) -> Option<String> {
    let owed = row.get("entrySync").and_then(Json::as_str) == Some("pending");
    owed.then(|| "e:pending".to_string())
}

/// A hardware token: its holder, its serial, each credential on it, and each
/// other person who has one there.
fn token_of_hardware(row: &Json, _key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let holder = text(row, "holder");
    out.extend(holder.as_ref().map(|v| format!("h:{v}")));
    out.extend(text(row, "serial").map(|v| format!("s:{v}")));
    let on_it = row.get("credentials").and_then(Json::as_array);
    for one in on_it.into_iter().flatten() {
        let named = text(one, "kind").zip(text(one, "ref"));
        out.extend(named.map(|(kind, id)| format!("c:{kind}:{id}")));
        let whose = text(one, "holder").filter(|v| Some(v) != holder.as_ref());
        out.extend(whose.map(|v| format!("h:{v}")));
    }
    out.extend(owed(row));
    out
}

fn oath_token(row: &Json, _key: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(text(row, "serial").map(|v| format!("s:{v}")));
    out.extend(text(row, "holder").map(|v| format!("h:{v}")));
    out.extend(text(row, "status").map(|v| format!("st:{v}")));
    out.extend(owed(row));
    out
}

fn yubikey(row: &Json, _key: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(text(row, "publicId").map(|v| format!("p:{v}")));
    out.extend(text(row, "status").map(|v| format!("st:{v}")));
    out.extend(owed(row));
    out
}

/// A time a row carries as text, as a number to sort by.
fn instant(row: &Json, name: &str) -> Option<Json> {
    let at = text(row, name)?;
    let at = chrono::DateTime::parse_from_rfc3339(&at)
        .inspect_err(|e| tracing::debug!("{name}: no instant: {e}"))
        .ok()?
        .timestamp_millis();
    (at > 0).then(|| Json::from(at as f64))
}

/// A person's record in one process, filed under the person.
fn user(_row: &Json, key: &str) -> Vec<String> {
    if key.is_empty() {
        Vec::new()
    } else {
        vec![key.to_string()]
    }
}

fn user_sort(row: &Json, _key: &str) -> Option<Json> {
    let at = [number(row, "lastAt"), number(row, "firstAt")];
    let at = at.into_iter().find(|n| *n != 0.0 && !n.is_nan())?;
    (at > 0.0).then(|| Json::from(at))
}

/// The names of a list a record carries, as many as are kept.
fn carried(row: &Json, name: &str) -> Vec<String> {
    let list = row.get(name).and_then(Json::as_array);
    let list = list.into_iter().flatten().take(CARRIED_MAX);
    list.map(|v| string_of(Some(v)).trim().to_string())
        .collect()
}

/// `detailTypesOf()`: the types of the RFC 9396 details a token carries.
fn detail_types(row: &Json) -> Vec<String> {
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

/// An issued token: its person, session, client, keys and what it carries.
fn token(row: &Json, _key: &str) -> Vec<String> {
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

fn token_sort(row: &Json, _key: &str) -> Option<Json> {
    let issued = number(row, "issuedAt");
    if issued > 0.0 {
        return Some(Json::from(issued));
    }
    let iat = number(row, "iat");
    (iat > 0.0).then(|| Json::from(iat * 1000.0))
}
