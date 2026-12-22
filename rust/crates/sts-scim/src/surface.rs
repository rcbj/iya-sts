// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What SCIM says of itself (`scim/scim.ts`'s `description()`): the
//! document `GET /scim?format=json` and the console's page are made of. Its
//! sentences, its endpoints and its mapping are Node's own, exported by
//! `tests/tools/export-scim-surface.js` into `generated/surface.json`.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};

use crate::endpoint::BASE;
use crate::schemes::{self, AuthSettings};
use crate::store::Settings;

static TEXT: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/surface.json")).unwrap_or_else(
        |e| {
            tracing::error!("scim: surface.json cannot be read: {e}");
            Json::Null
        },
    )
});

/// The rows of one of the document's tables. A hot path only at the first
/// request; no span.
pub(crate) fn rows(table: &str) -> Vec<Json> {
    TEXT[table].as_array().cloned().unwrap_or_default()
}

/// What the directory holds, counted now.
#[derive(Debug, Clone, Default)]
pub struct Store {
    pub users_dn: String,
    pub groups_dn: String,
    pub base_dn: String,
    pub people: usize,
    pub groups: usize,
    pub entries: usize,
    pub max_entries: u64,
    /// The id of the person named `alice`, or the DN there would be.
    pub example_id: String,
}

fn filled(text: &Json, params: &[(&str, &str)]) -> Json {
    let text = text.as_str().unwrap_or("").to_string();
    json!(params.iter().fold(text, |text, (name, value)| {
        text.replace(&format!("{{{{{name}}}}}"), value)
    }))
}

/// `describeMapping()`: which LDAP attribute each SCIM member is.
#[tracing::instrument(level = "debug")]
pub fn mapping() -> Json {
    TEXT["mapping"].clone()
}

/// `protocolEndpoints`: every endpoint of the family, under `base`.
#[tracing::instrument(level = "debug")]
pub fn protocol_endpoints(base: &str) -> Json {
    rows("protocolEndpoints")
        .into_iter()
        .map(|mut row| {
            let path = row["url"].as_str().unwrap_or("").to_string();
            row["url"] = json!(format!("{base}{path}"));
            row
        })
        .collect()
}

/// `description()`, without the counters and the two addresses the caller
/// adds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(
    base: &str,
    auth: &AuthSettings,
    settings: &Settings,
    store: &Store,
) -> Json {
    let text = &*TEXT;
    let most = settings.bulk_max_operations.to_string();
    let endpoints: Vec<Json> = rows("endpoints")
        .into_iter()
        .map(|mut row| {
            row["what"] = filled(&row["what"], &[("n", &most)]);
            row
        })
        .collect();
    let params = [
        ("read", auth.scope_read()),
        ("write", auth.scope_write()),
        ("password", crate::auth::REFUSED_PASSWORD),
        ("username", crate::service::REFUSED_USER_NAME),
    ];
    let negatives: Vec<Json> = rows("negatives")
        .iter()
        .map(|row| {
            json!({ "what": filled(&row["what"], &params),
                    "answer": filled(&row["answer"], &params) })
        })
        .collect();
    let says = &text["doesNotDo"];
    // A credential is always required here, so the two sentences for a
    // service that asks for none are never the ones.
    let head = if auth.verifies_credentials {
        "product"
    } else {
        "permissive"
    };
    json!({
        "enabled": auth.enabled,
        "baseUrl": format!("{base}{BASE}"),
        "specifications": text["specifications"],
        "authentication": schemes::describe(auth),
        "store": {
            "what": text["description"]["store"],
            "users": store.users_dn,
            "groups": store.groups_dn,
            "baseDn": store.base_dn,
            "userCount": store.people,
            "groupCount": store.groups,
            "entryCount": store.entries,
            "maxEntries": store.max_entries,
        },
        "identifiers": {
            "id": "the entry's entryUUID (RFC 4530)",
            "why": text["description"]["identifiersWhy"],
            "example": format!("{base}{BASE}/Users/{}", store.example_id),
        },
        "endpoints": endpoints,
        "doesNotDo": [says[head], says["scope"], says["active"],
                      says["etag"], says["member"]],
        "reachableNegatives": negatives,
        "mapping": {
            "what": text["description"]["mapping"],
            "user": text["mapping"]["user"],
            "group": text["mapping"]["group"],
        },
    })
}
