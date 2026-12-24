// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/subordinate_events.ts`: what happened to each subordinate, kept
//! for good (OpenID Federation Subordinate Events Endpoint, draft 01) — an
//! append-only history per subordinate in the realm's register.

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};
use sts_crypto::error::CryptoResult;
use sts_crypto::random::random_bytes;
use url::Url;

use crate::store::{digest, hex, Change, Snapshot, What};
use crate::text::{canonical, clip, count, field};

const LONGEST_DESCRIPTION: usize = 1000;
const LONGEST_URI: usize = 2048;

/// The draft's six events and this service's four.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Registration,
    MetadataUpdate,
    MetadataPolicyUpdate,
    JwksUpdate,
    Revocation,
    Suspension,
    Reinstatement,
    ConstraintsUpdate,
    TrustMarkIssuance,
    TrustMarkRevocation,
}

impl Event {
    // A hot path, a constant; no span.
    pub fn name(self) -> &'static str {
        match self {
            Event::Registration => "registration",
            Event::MetadataUpdate => "metadata_update",
            Event::MetadataPolicyUpdate => "metadata_policy_update",
            Event::JwksUpdate => "jwks_update",
            Event::Revocation => "revocation",
            Event::Suspension => "suspension",
            Event::Reinstatement => "reinstatement",
            Event::ConstraintsUpdate => "constraints_update",
            Event::TrustMarkIssuance => "trust_mark_issuance",
            Event::TrustMarkRevocation => "trust_mark_revocation",
        }
    }

    /// Whether an event of this name changed what the subordinate's
    /// statement says.
    // A hot path, a comparison; no span.
    pub fn changes_statement(name: &str) -> bool {
        [
            Event::Registration,
            Event::JwksUpdate,
            Event::MetadataUpdate,
            Event::MetadataPolicyUpdate,
            Event::ConstraintsUpdate,
        ]
        .iter()
        .any(|one| one.name() == name)
    }
}

const REALM_PREFIX: &str = "realm:";

/// The key a realm of this service is recorded under.
// A hot path, a concatenation; no span.
pub fn realm_key(realm: &str) -> String {
    format!("{REALM_PREFIX}{realm}")
}

/// The realm a key names; `None` for a registered subordinate's.
// A hot path, a comparison; no span.
pub fn realm_of_key(key: &str) -> Option<&str> {
    key.strip_prefix(REALM_PREFIX).filter(|id| !id.is_empty())
}

/// A value as the draft's `information_uri`: '' where there is none, and
/// `None` where it is something else than an http or https URL.
#[tracing::instrument(level = "debug", skip_all)]
pub fn information_uri_of(value: Option<&Json>) -> Option<String> {
    let text = js::string_or_empty(value);
    let text = js::trim(&text);
    if text.is_empty() {
        return Some(String::new());
    }
    let url = Url::parse(text).ok()?;
    let plain = matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().unwrap_or("").is_empty()
        && js::length(text) <= LONGEST_URI;
    plain.then(|| text.to_string())
}

/// What an event says beside its name.
#[derive(Clone, Debug, Default)]
pub struct Told {
    pub description: String,
    pub information_uri: String,
    /// When; now where there is none.
    pub at_ms: Option<f64>,
    /// Its id; a random one where there is none.
    pub id: Option<String>,
}

impl Told {
    // A hot path, a constructor; no span.
    pub fn saying(description: impl Into<String>) -> Told {
        Told {
            description: description.into(),
            ..Told::default()
        }
    }
}

/// One event about a subordinate, as the change that records it.
#[tracing::instrument(level = "debug", skip(told))]
pub fn record(
    key: &str,
    entity_id: &str,
    event: Event,
    told: &Told,
    now_ms: f64,
) -> CryptoResult<Change> {
    let id = match &told.id {
        Some(id) => id.clone(),
        None => hex(&random_bytes(12)?),
    };
    let at_ms = told.at_ms.filter(|ms| *ms > 0.0).unwrap_or(now_ms);
    let mut value = Object::new();
    value.insert("id".to_string(), json!(id));
    value.insert("iat".to_string(), js::num((at_ms / 1000.0).floor()));
    value.insert("event".to_string(), json!(event.name()));
    let description = clip(js::trim(&told.description), LONGEST_DESCRIPTION);
    if !description.is_empty() {
        value.insert("event_description".to_string(), json!(description));
    }
    if !told.information_uri.is_empty() {
        value
            .insert("information_uri".to_string(), json!(told.information_uri));
    }
    Ok(Change::here(What::Event {
        key: key.to_string(),
        entity_id: entity_id.to_string(),
        value: Json::Object(value).to_string(),
    }))
}

/// A subordinate's history, oldest first, each event once: the earliest
/// copy of an id two nodes recorded.
#[tracing::instrument(level = "debug", skip(register))]
pub fn history(register: &Snapshot, key: &str) -> Vec<Json> {
    let mut out: Vec<Json> = Vec::new();
    let mut at = std::collections::HashMap::new();
    for value in register.event_values(key) {
        let Ok(event) = serde_json::from_str::<Json>(value) else {
            continue;
        };
        let known = event.is_object()
            && js::truthy_opt(event.get("id"))
            && js::truthy_opt(event.get("event"))
            && js::number_opt(event.get("iat")).is_finite();
        if !known {
            continue;
        }
        match at.entry(field(&event, "id")) {
            std::collections::hash_map::Entry::Vacant(free) => {
                free.insert(out.len());
                out.push(event);
            }
            std::collections::hash_map::Entry::Occupied(held) => {
                let held = &mut out[*held.get()];
                if count(&event, "iat") < count(held, "iat") {
                    *held = event;
                }
            }
        }
    }
    out.sort_by(|a, b| count(a, "iat").total_cmp(&count(b, "iat")));
    out
}

/// What changed between two records of one registered subordinate, in the
/// draft's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn updates_between(before: &Json, after: &Json) -> Vec<Event> {
    let differ = |name: &str, absent: &Json| {
        let of = |record: &Json| {
            canonical(
                record
                    .get(name)
                    .filter(|one| js::truthy(one) || absent.is_null())
                    .unwrap_or(absent),
            )
        };
        of(before) != of(after)
    };
    let mut out = Vec::new();
    if differ("metadataPolicy", &Json::Null)
        || differ("metadataPolicyCrit", &json!([]))
    {
        out.push(Event::MetadataPolicyUpdate);
    }
    for (name, event) in [
        ("metadata", Event::MetadataUpdate),
        ("jwks", Event::JwksUpdate),
        ("constraints", Event::ConstraintsUpdate),
    ] {
        if differ(name, &Json::Null) {
            out.push(event);
        }
    }
    out
}

/// What became of a realm of this service, which the default realm's
/// register records while every realm is a subordinate of it.
#[derive(Clone, Copy, Debug)]
pub enum RealmEvent<'a> {
    Created { created_ms: f64 },
    Removed { created_ms: f64 },
    KeysChanged { what: &'a str },
}

/// The change to the DEFAULT realm's register. A creation and a deletion
/// have the same id on every node, so each is recorded once.
#[tracing::instrument(level = "debug")]
pub fn realm_event(
    realm: &str,
    what: RealmEvent<'_>,
    now_ms: f64,
) -> CryptoResult<Change> {
    let key = realm_key(realm);
    let id = |event: Event, created_ms: f64| {
        Some(digest(&format!(
            "{key} {} {}",
            event.name(),
            js::number_text(created_ms)
        )))
    };
    let (event, told) = match what {
        RealmEvent::Created { created_ms } => (
            Event::Registration,
            Told {
                at_ms: Some(created_ms),
                id: id(Event::Registration, created_ms),
                ..Told::saying(format!(
                    "The realm \"{realm}\" was created, a subordinate of \
                     the default realm."
                ))
            },
        ),
        RealmEvent::Removed { created_ms } => (
            Event::Revocation,
            Told {
                id: id(Event::Revocation, created_ms),
                ..Told::saying(format!("The realm \"{realm}\" was deleted."))
            },
        ),
        RealmEvent::KeysChanged { what } => {
            (Event::JwksUpdate, Told::saying(what))
        }
    };
    let mut change = record(&key, "", event, &told, now_ms)?;
    change.realm = Some(sts_core::realm::DEFAULT_ID.to_string());
    Ok(change)
}
