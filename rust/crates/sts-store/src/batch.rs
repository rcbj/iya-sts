// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT ONE TRANSACTION STORES: the five parts of a flush, in the order they
//! are written (`saveTogether()`'s `plan`, #1590 P4a and P4b).
//!
//! The order is one for every transaction that holds more than one part, on
//! every node, so two of them cannot lock each other's rows in opposite
//! orders: realms, settings, key rows, directory, minted rows. A realm comes
//! before its directory because a start reads them in that order, and an
//! entry of a realm that does not exist is not loaded.
//!
//! A batch can be taken apart ([`FlushBatch::atoms`], [`FlushBatch::pick`]):
//! a value a column can never hold fails the whole transaction, and the
//! committer finds it by storing the halves (`committer.rs`).

use serde_json::{Map, Value as Json};

use crate::driver::{
    KeyMerge, MintedDecided, MintedWrite, StoreError, StoreResult,
};
use crate::model::{DirectoryChange, DirectoryOutcome};
use crate::shadow::{AppconfigDelta, RealmChange, RealmsDelta};

/// The realm registry's part.
#[derive(Clone, Debug, Default)]
pub struct RealmsPart {
    /// Every realm row: what a snapshot driver writes.
    pub rows: Vec<Json>,
    /// What changed: what a database writes.
    pub delta: RealmsDelta,
    /// The delta's rows replace what is stored, overrides included.
    pub whole: bool,
}

/// The process-wide settings' part.
#[derive(Clone, Debug, Default)]
pub struct OverridesPart {
    /// Every override: what a snapshot driver writes.
    pub live: Map<String, Json>,
    /// What changed: what a database writes.
    pub delta: AppconfigDelta,
}

/// One key row to write, decided under its lock.
#[derive(Clone)]
pub struct KeyRow {
    pub realm: String,
    pub merge: KeyMerge,
    /// Whether the batch is refused with it: a row of an operation, which is
    /// stored whole or not at all.
    pub whole: bool,
}

impl KeyRow {
    /// What its merge came to, or the batch's refusal.
    // Hot path (inside every transaction with a key row): no span.
    pub fn said(&self, answer: KeyAnswer) -> StoreResult<KeyAnswer> {
        match answer {
            Err(why) if self.whole => Err(StoreError::new(why)),
            answer => Ok(answer),
        }
    }
}

/// What one key row's merge came to: what the store holds, or why it was
/// not written. One row's refusal does not fail the others.
pub type KeyAnswer = Result<Option<String>, String>;

/// Everything one transaction stores.
#[derive(Clone, Default)]
pub struct FlushBatch {
    pub realms: Option<RealmsPart>,
    pub overrides: Option<OverridesPart>,
    pub keys: Vec<KeyRow>,
    pub directory: Option<DirectoryChange>,
    pub upserts: Vec<MintedWrite>,
    pub deletes: Vec<MintedWrite>,
    /// One operation's writes, or several operations': refused where a realm
    /// of it is gone, when a flush would leave its rows out
    /// ([`crate::realm_rows`]).
    pub refuse_gone: bool,
}

/// What the store decided while it wrote a batch.
#[derive(Clone, Debug, Default)]
pub struct FlushAnswer {
    /// The directory rows another node had changed.
    pub outcomes: Vec<DirectoryOutcome>,
    /// One answer for each of the batch's key rows, in the batch's order.
    pub keys: Vec<KeyAnswer>,
    pub minted: MintedDecided,
}

/// The smallest thing of a batch that can be stored, or left out, alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Atom {
    /// The rows of realms that are gone.
    RealmsRemoved,
    /// A realm's row without the settings it sets.
    Realm(usize),
    /// One setting a realm sets: the realm, and the setting's place in it.
    RealmSetting(usize, usize),
    SettingsCleared,
    Setting(usize),
    Key(usize),
    Upsert(usize),
    Delete(usize),
    /// Every row of a realm that is gone.
    RealmGone(usize),
    MintedUpsert(usize),
    MintedDelete(usize),
}

/// What was left out of the store because it can never be held there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// A realm's row, or one setting of it.
    Realm {
        id: String,
        setting: Option<String>,
    },
    Setting {
        key: String,
    },
    Entry {
        realm: String,
        key: String,
    },
    Minted {
        handle: String,
        realm: String,
        key: String,
    },
}

fn id_of(change: &RealmChange) -> String {
    change
        .row
        .get("id")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string()
}

impl FlushBatch {
    /// Whether there is nothing to send. A realm or settings part with
    /// nothing changed is something: a file is written whole.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_empty(&self) -> bool {
        self.realms.is_none()
            && self.overrides.is_none()
            && self.directory.is_none()
            && self.keys.is_empty()
            && self.upserts.is_empty()
            && self.deletes.is_empty()
    }

    /// The batch as its atoms, in the order they are written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn atoms(&self) -> Vec<Atom> {
        let mut out = Vec::new();
        if let Some(part) = &self.realms {
            if !part.delta.removed.is_empty() {
                out.push(Atom::RealmsRemoved);
            }
            for (i, one) in part.delta.upserts.iter().enumerate() {
                out.push(Atom::Realm(i));
                if !part.whole {
                    out.extend(
                        (0..one.set.len()).map(|n| Atom::RealmSetting(i, n)),
                    );
                }
            }
        }
        if let Some(part) = &self.overrides {
            if !part.delta.cleared.is_empty() {
                out.push(Atom::SettingsCleared);
            }
            out.extend((0..part.delta.set.len()).map(Atom::Setting));
        }
        out.extend((0..self.keys.len()).map(Atom::Key));
        if let Some(change) = &self.directory {
            out.extend((0..change.upserts.len()).map(Atom::Upsert));
            out.extend((0..change.deletes.len()).map(Atom::Delete));
            out.extend((0..change.removed_realms.len()).map(Atom::RealmGone));
        }
        out.extend((0..self.upserts.len()).map(Atom::MintedUpsert));
        out.extend((0..self.deletes.len()).map(Atom::MintedDelete));
        out
    }

    /// The batch holding these atoms and nothing else. A realm's settings
    /// picked without its row carry the row's `id` alone in what they
    /// change, so the store merges them into the row it holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pick(&self, atoms: &[Atom]) -> FlushBatch {
        let mut out = FlushBatch {
            refuse_gone: self.refuse_gone,
            ..FlushBatch::default()
        };
        if let Some(part) = &self.realms {
            let mut delta = RealmsDelta::default();
            if atoms.contains(&Atom::RealmsRemoved) {
                delta.removed = part.delta.removed.clone();
            }
            for (i, one) in part.delta.upserts.iter().enumerate() {
                let base = atoms.contains(&Atom::Realm(i));
                let mut set = Map::new();
                for (n, (k, v)) in one.set.iter().enumerate() {
                    if part.whole || atoms.contains(&Atom::RealmSetting(i, n)) {
                        set.insert(k.clone(), v.clone());
                    }
                }
                if !base && (part.whole || set.is_empty()) {
                    continue;
                }
                let mut row = one.row.clone();
                if !part.whole {
                    // What an INSERT would write: never a setting that was
                    // not picked.
                    row["overrides"] = Json::Object(set.clone());
                }
                if !base {
                    // Stored already, or refused: never sent again.
                    row["name"] = Json::Null;
                    row["description"] = Json::Null;
                }
                delta.upserts.push(RealmChange {
                    row,
                    name: base && one.name,
                    description: base && one.description,
                    set,
                    cleared: if base {
                        one.cleared.clone()
                    } else {
                        Vec::new()
                    },
                    retiring: base && one.retiring,
                    new: one.new,
                });
            }
            if !delta.upserts.is_empty() || !delta.removed.is_empty() {
                out.realms = Some(RealmsPart {
                    rows: part.rows.clone(),
                    delta,
                    whole: part.whole,
                });
            }
        }
        if let Some(part) = &self.overrides {
            let mut delta = AppconfigDelta::default();
            if atoms.contains(&Atom::SettingsCleared) {
                delta.cleared = part.delta.cleared.clone();
            }
            for (n, (k, v)) in part.delta.set.iter().enumerate() {
                if atoms.contains(&Atom::Setting(n)) {
                    delta.set.insert(k.clone(), v.clone());
                }
            }
            if !delta.is_empty() {
                out.overrides = Some(OverridesPart {
                    live: part.live.clone(),
                    delta,
                });
            }
        }
        let mut change = DirectoryChange::default();
        for atom in atoms {
            match atom {
                Atom::Key(i) => out.keys.push(self.keys[*i].clone()),
                Atom::MintedUpsert(i) => {
                    out.upserts.push(self.upserts[*i].clone())
                }
                Atom::MintedDelete(i) => {
                    out.deletes.push(self.deletes[*i].clone())
                }
                _ => {}
            }
            let Some(whole) = &self.directory else {
                continue;
            };
            match atom {
                Atom::Upsert(i) => {
                    change.upserts.push(whole.upserts[*i].clone())
                }
                Atom::Delete(i) => {
                    change.deletes.push(whole.deletes[*i].clone())
                }
                Atom::RealmGone(i) => {
                    change.removed_realms.push(whole.removed_realms[*i].clone())
                }
                _ => {}
            }
        }
        if !change.upserts.is_empty()
            || !change.deletes.is_empty()
            || !change.removed_realms.is_empty()
        {
            if let Some(whole) = &self.directory {
                change.touched = whole.touched.clone();
                change.all = whole.all.clone();
            }
            out.directory = Some(change);
        }
        out
    }

    /// Whether the store holds no row of this realm yet: settings of one may
    /// not be stored before its row is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn realm_is_new(&self, at: usize) -> bool {
        self.realms
            .as_ref()
            .and_then(|p| p.delta.upserts.get(at))
            .is_some_and(|r| r.new)
    }

    /// The value an atom leaves out when it is dropped; `None` for one that
    /// carries none (a removal, a key row), whose failure is not a value's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn dropped(&self, atom: Atom) -> Option<Dropped> {
        let realm = |i: usize| {
            self.realms.as_ref().and_then(|p| p.delta.upserts.get(i))
        };
        let change = self.directory.as_ref();
        let minted = |w: &MintedWrite| Dropped::Minted {
            handle: w.handle.clone(),
            realm: w.realm.clone(),
            key: w.journal_key.clone(),
        };
        match atom {
            Atom::Realm(i) => realm(i).map(|r| Dropped::Realm {
                id: id_of(r),
                setting: None,
            }),
            Atom::RealmSetting(i, n) => realm(i).map(|r| Dropped::Realm {
                id: id_of(r),
                setting: r.set.keys().nth(n).cloned(),
            }),
            Atom::Setting(n) => self
                .overrides
                .as_ref()
                .and_then(|p| p.delta.set.keys().nth(n))
                .map(|key| Dropped::Setting { key: key.clone() }),
            Atom::Upsert(i) => {
                change
                    .and_then(|c| c.upserts.get(i))
                    .map(|u| Dropped::Entry {
                        realm: u.realm.clone(),
                        key: u.key.clone(),
                    })
            }
            Atom::Delete(i) => {
                change
                    .and_then(|c| c.deletes.get(i))
                    .map(|d| Dropped::Entry {
                        realm: d.realm.clone(),
                        key: d.key.clone(),
                    })
            }
            Atom::MintedUpsert(i) => self.upserts.get(i).map(minted),
            Atom::MintedDelete(i) => self.deletes.get(i).map(minted),
            Atom::RealmsRemoved
            | Atom::SettingsCleared
            | Atom::Key(_)
            | Atom::RealmGone(_) => None,
        }
    }
}

impl RealmsDelta {
    /// The delta as it was stored: without what was dropped, which the
    /// shadow must not say the store holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn without(&self, dropped: &[Dropped]) -> RealmsDelta {
        let mut out = self.clone();
        out.upserts.retain_mut(|one| {
            let id = id_of(one);
            let mut row_dropped = false;
            for what in dropped {
                let Dropped::Realm { id: which, setting } = what else {
                    continue;
                };
                if *which != id {
                    continue;
                }
                match setting {
                    Some(key) => {
                        one.set.shift_remove(key);
                    }
                    None => row_dropped = true,
                }
            }
            if row_dropped {
                one.name = false;
                one.description = false;
                one.retiring = false;
                one.cleared.clear();
            }
            !(row_dropped && one.new)
        });
        out
    }
}
