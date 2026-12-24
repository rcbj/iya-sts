// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/oidfed_store.ts`: the register, `ou=oidfed` in a realm's tree —
//! one class whose kind says what an entry records, its record one JSON
//! value beside the attributes a search needs.
//!
//! Pure: a [`Snapshot`] is what the realm's entries say, read once for an
//! answer, and a [`Row`] is what an entry is to be written as.

use serde_json::{json, Value as Json};
use sts_crypto::jws_alg::Hash;

/// What an entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Keys,
    Subordinate,
    Anchor,
    MarkType,
    IssuedMark,
    HeldMark,
    MarkPolicy,
    Events,
    Suspension,
    Collection,
}

const KINDS: [(Kind, &str, &str); 10] = [
    (Kind::Keys, "keys", ""),
    (Kind::Subordinate, "subordinate", "sub-"),
    (Kind::Anchor, "anchor", "ta-"),
    (Kind::MarkType, "mark-type", "mt-"),
    (Kind::IssuedMark, "issued-mark", "im-"),
    (Kind::HeldMark, "held-mark", "hm-"),
    (Kind::MarkPolicy, "mark-policy", "mp-"),
    (Kind::Events, "events", "ev-"),
    (Kind::Suspension, "suspension", "su-"),
    (Kind::Collection, "collection", ""),
];

impl Kind {
    // A hot path, read per entry; no span.
    pub fn name(self) -> &'static str {
        KINDS
            .iter()
            .find(|(kind, _, _)| *kind == self)
            .map_or("", |(_, name, _)| name)
    }

    fn named(name: &str) -> Option<Kind> {
        KINDS
            .iter()
            .find(|(_, one, _)| *one == name)
            .map(|(kind, _, _)| *kind)
    }

    /// The `cn` of the entry of this kind about a key: a realm has one
    /// `keys` and one `collection`.
    // A hot path, read per entry; no span.
    pub fn cn_of(self, key: &str) -> String {
        match self {
            Kind::Keys | Kind::Collection => self.name().to_string(),
            _ => {
                let prefix = KINDS
                    .iter()
                    .find(|(kind, _, _)| *kind == self)
                    .map_or("", |(_, _, prefix)| prefix);
                format!("{prefix}{}", digest(key))
            }
        }
    }
}

/// What an entry is named by: SHA-256 in hex, its first 32 characters.
// A hot path, asked per entry; no span.
pub fn digest(value: &str) -> String {
    hex(&Hash::Sha256.digest(value.as_bytes())[..16])
}

// A hot path, read many times to an answer; no span.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An entry as the directory holds it, its attribute names in lower case.
pub struct Held<'a> {
    pub cn: &'a str,
    pub values: &'a dyn Fn(&str) -> Vec<String>,
    pub created_ms: f64,
    pub updated_ms: f64,
}

/// An entry, read.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub cn: String,
    pub kind: Kind,
    pub entity_id: String,
    pub data: Json,
    pub created_ms: f64,
    pub updated_ms: f64,
    /// An `events` entry's values, each an event's JSON.
    pub events: Vec<String>,
}

/// A realm's register as it stood when it was read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    entries: Vec<Entry>,
    key_rows: Vec<Json>,
}

impl Snapshot {
    /// Oldest first, then by name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of<'a>(held: impl Iterator<Item = Held<'a>>) -> Snapshot {
        let mut out = Snapshot::default();
        for one in held {
            let first = |name: &str| {
                (one.values)(name).into_iter().next().unwrap_or_default()
            };
            let Some(kind) = Kind::named(&first("stsoidfedkind")) else {
                continue;
            };
            if kind == Kind::Keys {
                out.key_rows = (one.values)("stsoidfedkeys")
                    .iter()
                    .filter_map(|row| serde_json::from_str(row).ok())
                    .collect();
                continue;
            }
            out.entries.push(Entry {
                cn: one.cn.to_string(),
                kind,
                entity_id: first("stsoidfedentityid"),
                data: serde_json::from_str(&first("stsoidfeddata"))
                    .unwrap_or(Json::Null),
                created_ms: one.created_ms,
                updated_ms: one.updated_ms,
                events: (one.values)("stsoidfedevent"),
            });
        }
        out.entries.sort_by(|a, b| {
            a.created_ms
                .total_cmp(&b.created_ms)
                .then_with(|| a.cn.cmp(&b.cn))
        });
        out
    }

    // A hot path, read many times to an answer; no span.
    pub fn entries(&self, kind: Kind) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(move |one| one.kind == kind)
    }

    // A hot path, read many times to an answer; no span.
    pub fn get(&self, kind: Kind, key: &str) -> Option<&Entry> {
        let cn = kind.cn_of(key);
        self.entries(kind)
            .find(|one| one.cn.eq_ignore_ascii_case(&cn))
    }

    /// The realm's Federation Entity Key table, as it is stored.
    // A hot path, read many times to an answer; no span.
    pub fn key_rows(&self) -> &[Json] {
        &self.key_rows
    }

    /// The values of the history kept under a subordinate's key.
    // A hot path, read many times to an answer; no span.
    pub fn event_values(&self, key: &str) -> &[String] {
        self.get(Kind::Events, key)
            .map_or(&[], |one| one.events.as_slice())
    }
}

/// An entry as it is to be written, replaced whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub cn: String,
    pub attributes: Vec<(&'static str, Vec<String>)>,
}

impl Row {
    fn new(kind: Kind, key: &str, entity_id: &str, data: &Json) -> Row {
        let cn = kind.cn_of(key);
        let mut attributes = vec![
            (
                "objectClass",
                vec!["top".to_string(), "stsOidfedEntry".to_string()],
            ),
            ("cn", vec![cn.clone()]),
            ("stsOidfedKind", vec![kind.name().to_string()]),
            ("stsOidfedData", vec![data.to_string()]),
        ];
        if !entity_id.is_empty() {
            attributes.push(("stsOidfedEntityId", vec![entity_id.to_string()]));
        }
        Row { cn, attributes }
    }

    /// A record.
    #[tracing::instrument(level = "debug", skip(data))]
    pub fn record(kind: Kind, key: &str, entity_id: &str, data: &Json) -> Row {
        Row::new(kind, key, entity_id, data)
    }

    /// The realm's key table.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keys(rows: &[Json]) -> Row {
        let mut row =
            Row::new(Kind::Keys, "", "", &json!({"rows": rows.len()}));
        if !rows.is_empty() {
            let rows = rows.iter().map(Json::to_string).collect();
            row.attributes.push(("stsOidfedKeys", rows));
        }
        row
    }

    /// A subordinate's history with one event more: a value is added and
    /// none replaced, so two nodes that add one each are merged.
    #[tracing::instrument(level = "debug", skip(held, value))]
    pub fn events(
        key: &str,
        entity_id: &str,
        held: &[String],
        value: &str,
    ) -> Row {
        let mut values = held.to_vec();
        if !values.iter().any(|one| one == value) {
            values.push(value.to_string());
        }
        let mut row =
            Row::new(Kind::Events, key, entity_id, &json!({ "key": key }));
        row.attributes.push(("stsOidfedEvent", values));
        row
    }
}

/// A change of a realm's register. `realm` is another realm's id, or `None`
/// for the ambient one.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub realm: Option<String>,
    pub what: What,
}

#[derive(Clone, Debug, PartialEq)]
pub enum What {
    Put(Row),
    Remove {
        cn: String,
    },
    Event {
        key: String,
        entity_id: String,
        value: String,
    },
}

impl Change {
    /// In the ambient realm.
    // A hot path, a constructor; no span.
    pub fn here(what: What) -> Change {
        Change { realm: None, what }
    }

    // A hot path, a constructor; no span.
    pub fn put(kind: Kind, key: &str, entity_id: &str, data: &Json) -> Change {
        Change::here(What::Put(Row::record(kind, key, entity_id, data)))
    }

    // A hot path, a constructor; no span.
    pub fn remove(kind: Kind, key: &str) -> Change {
        Change::here(What::Remove {
            cn: kind.cn_of(key),
        })
    }
}
