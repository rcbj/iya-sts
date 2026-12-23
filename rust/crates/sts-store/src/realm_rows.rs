// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NO ROW IS STORED FOR A REALM THAT IS GONE (#444, phase 2c).
//!
//! A realm is removed by one process while others still hold it: a request
//! is running in it, a flush holds rows of it, a node has not read the
//! change yet. Each of those would put rows back under the realm's id after
//! they were deleted, and a realm made again under that id would find them.
//! So the transaction that writes a realm's rows asks the registry's row
//! first, and holds it against a removal until it commits: the removal then
//! waits for the rows and deletes them too, or has committed and the rows
//! are left out. A realm made again is told from the one the rows are of by
//! its creation time.
//!
//! What asks is the database, because it is the one place every process
//! passes. What a process knows by itself ([`RealmRow`]) only says which
//! realms there is something to ask about.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};

use serde_json::Value as Json;

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::secrets::dek_id_of;

use crate::batch::FlushBatch;
use crate::codec::{EntryCodec, LABEL};
use crate::driver::{Fault, StoreError, StoreResult};
use crate::key_sets::PKI_ROW_PREFIX;
use crate::keystore::DEK_ROW_PREFIX;

/// What this process knows of a realm's row in the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealmRow {
    /// Nothing to ask: the default realm, or one whose row this process has
    /// not seen stored (its own transaction may be the one storing it).
    Unasked,
    /// Stored, for the realm made at this time.
    Made(i64),
    /// Removed, as this process knows already.
    Gone,
}

/// Answers for a realm's id.
pub type RealmsOf = Arc<dyn Fn(&str) -> RealmRow + Send + Sync>;

/// Why a row of a removed realm is not written.
#[tracing::instrument(level = "debug")]
pub(crate) fn removed(id: &str) -> String {
    format!("the realm \"{id}\" was removed meanwhile")
}

/// NOTHING IS STORED UNDER A DATA KEY THE STORE DOES NOT HOLD: it would open
/// here until the restart, and nowhere after it. `rows` are the data-key rows
/// as this transaction reads them beside the realms it asks about, so the
/// question costs no query of its own; the default realm is not asked about,
/// and its row is never deleted. A key found missing is owed to the store
/// again, so what is refused here is written by the next flush.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn keyless(
    batch: &FlushBatch,
    codec: &EntryCodec,
    rows: &BTreeMap<String, String>,
) -> StoreResult<()> {
    if !codec.sealing() {
        return Ok(());
    }
    let keys = codec.keys();
    let mut used: BTreeSet<(&str, String)> = BTreeSet::new();
    for one in batch.upserts.iter().filter(|w| rows.contains_key(&w.realm)) {
        let id = dek_id_of(&one.body).map(str::to_string);
        used.extend(id.map(|id| (one.realm.as_str(), id)));
    }
    let entries = batch.directory.iter().flat_map(|c| c.upserts.iter());
    let realms: BTreeSet<&str> = entries.map(|u| u.realm.as_str()).collect();
    for realm in realms.into_iter().filter(|r| rows.contains_key(*r)) {
        used.extend(keys.key_in_use(LABEL, realm).map(|id| (realm, id)));
    }
    let mut refused = Ok(());
    for (realm, id) in used {
        let is_held = rows
            .get(realm)
            .is_some_and(|row| row.contains(&format!("\"{id}\"")));
        if is_held {
            continue;
        }
        keys.owe(realm);
        let why = format!(
            "{}keystore: the data key \"{id}\" of the \"{realm}\" realm is \
             in no row of the store; nothing sealed under it is stored until \
             it is",
            tag(codes::STS_KEYS_0093)
        );
        tracing::error!("{why}.");
        refused = Err(StoreError::new(why));
    }
    refused
}

/// The tables that hold rows of a realm beside its registry row, its
/// directory and its keys: what a removal deletes from.
pub(crate) const REALM_TABLES: [&str; 8] = [
    "sts_minted",
    "sts_minted_index",
    "sts_sessions",
    "sts_used_assertions",
    "sts_cluster_claims",
    "sts_cluster_counters",
    "sts_cluster_windows",
    "sts_cluster_budgets",
];

/// What the drivers ask the process that writes through them.
#[derive(Default)]
pub(crate) struct Asked(RwLock<Option<RealmsOf>>);

impl Asked {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn follow(&self, of: RealmsOf) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(of);
    }

    /// The batch's realms that are gone as far as this process knows, and
    /// the ones the store is to be asked about.
    // Hot path (every transaction): no span.
    pub(crate) fn of(
        &self,
        batch: &FlushBatch,
    ) -> (Vec<String>, BTreeMap<String, i64>) {
        let of = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (mut gone, mut ask) = (Vec::new(), BTreeMap::new());
        let Some(of) = of else {
            return (gone, ask);
        };
        for id in realms_written(batch) {
            match of(&id) {
                RealmRow::Unasked => {}
                RealmRow::Gone => gone.push(id),
                RealmRow::Made(at) => {
                    ask.insert(id, at);
                }
            }
        }
        (gone, ask)
    }
}

/// Of the realms asked about, those `stored` does not have, or has as
/// another realm.
// Hot path (every transaction): no span.
pub(crate) fn missing(
    asked: &BTreeMap<String, i64>,
    stored: &BTreeMap<String, Option<i64>>,
) -> Vec<String> {
    asked
        .iter()
        .filter(|(id, at)| match stored.get(*id) {
            None => true,
            Some(theirs) => theirs.is_some_and(|t| t != **at),
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// The realm a key row is of.
fn realm_of_key(row: &str) -> &str {
    if let Some(scope) = row.strip_prefix(PKI_ROW_PREFIX) {
        return scope;
    }
    if row.starts_with(DEK_ROW_PREFIX) {
        return row.rsplit(':').next().unwrap_or(row);
    }
    row
}

fn id_of(row: &Json) -> &str {
    row.get("id").and_then(Json::as_str).unwrap_or("")
}

/// The realms a batch writes rows of, in the order they are locked in.
fn realms_written(batch: &FlushBatch) -> BTreeSet<String> {
    let mut out: BTreeSet<&str> = BTreeSet::new();
    if let Some(part) = &batch.realms {
        // A realm being stored for the first time is not there to be asked
        // about.
        out.extend(
            part.delta
                .upserts
                .iter()
                .filter(|one| !one.new && !part.whole)
                .map(|one| id_of(&one.row)),
        );
    }
    out.extend(batch.keys.iter().map(|k| realm_of_key(&k.realm)));
    if let Some(change) = &batch.directory {
        out.extend(change.upserts.iter().map(|u| u.realm.as_str()));
        out.extend(change.deletes.iter().map(|d| d.realm.as_str()));
    }
    out.extend(batch.upserts.iter().map(|w| w.realm.as_str()));
    out.extend(batch.deletes.iter().map(|w| w.realm.as_str()));
    out.into_iter()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect()
}

/// The batch without the rows of these realms; or, of an operation that is
/// stored whole or not at all, its refusal. A key row is answered with one,
/// so each caller still finds its own answer at its own place.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn without(
    batch: &FlushBatch,
    gone: &[String],
) -> StoreResult<FlushBatch> {
    let is = |id: &str| gone.iter().any(|g| g == id);
    if batch.refuse_gone {
        return Err(StoreError::of(
            Fault::Permanent,
            removed(gone.first().map_or("", String::as_str)),
        ));
    }
    let mut out = batch.clone();
    if let Some(part) = out.realms.as_mut() {
        part.delta
            .upserts
            .retain(|one| one.new || !is(id_of(&one.row)));
    }
    for row in &mut out.keys {
        let id = realm_of_key(&row.realm).to_string();
        if is(&id) {
            let said = removed(&id);
            row.merge = Arc::new(move |_| Err(said.clone()));
        }
    }
    if let Some(change) = out.directory.as_mut() {
        change.upserts.retain(|u| !is(&u.realm));
        change.deletes.retain(|d| !is(&d.realm));
    }
    out.upserts.retain(|w| !is(&w.realm));
    out.deletes.retain(|w| !is(&w.realm));
    tracing::info!(
        "persistence: rows of {} realm(s) that were removed meanwhile ({}) \
         were left out of a write.",
        gone.len(),
        gone.join(", ")
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests
    use super::*;
    use crate::model::{DirectoryChange, DirectoryDelete};

    fn batch() -> FlushBatch {
        let delete = |realm: &str| DirectoryDelete {
            realm: realm.into(),
            key: "uid=a".into(),
        };
        FlushBatch {
            directory: Some(DirectoryChange {
                deletes: vec![delete("acme"), delete("kept"), delete("")],
                ..DirectoryChange::default()
            }),
            ..FlushBatch::default()
        }
    }

    #[test]
    fn a_realm_is_asked_about_once_it_is_known_to_be_stored() {
        let asked = Asked::default();
        assert_eq!(asked.of(&batch()), (vec![], BTreeMap::new()));
        asked.follow(Arc::new(|id| match id {
            "acme" => RealmRow::Gone,
            "kept" => RealmRow::Made(7),
            _ => RealmRow::Unasked,
        }));
        let (gone, ask) = asked.of(&batch());
        assert_eq!(gone, vec!["acme"]);
        assert_eq!(ask, BTreeMap::from([("kept".to_string(), 7)]));
        let stored = |at| BTreeMap::from([("kept".to_string(), at)]);
        assert!(missing(&ask, &stored(Some(7))).is_empty());
        assert!(missing(&ask, &stored(None)).is_empty());
        assert_eq!(missing(&ask, &stored(Some(8))), vec!["kept"]);
        assert_eq!(missing(&ask, &BTreeMap::new()), vec!["kept"]);
    }

    #[test]
    fn a_flush_leaves_the_rows_out_and_an_operation_is_refused() {
        let gone = vec!["acme".to_string()];
        let left = without(&batch(), &gone).unwrap().directory.unwrap();
        let realms: Vec<_> =
            left.deletes.iter().map(|d| d.realm.as_str()).collect();
        assert_eq!(realms, vec!["kept", ""]);
        let whole = FlushBatch {
            refuse_gone: true,
            ..batch()
        };
        let refused = without(&whole, &gone).err().unwrap();
        assert_eq!(refused.fault, Fault::Permanent);
    }

    #[test]
    fn a_key_row_names_its_realm() {
        for row in ["acme", "pki:acme", "dek:service:acme", "dek:c:1:acme"] {
            assert_eq!(realm_of_key(row), "acme");
        }
    }
}
