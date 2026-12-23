// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_store.ts`: a realm's documents, what was decided,
//! the signals received about people, and the caps sessions are held to.
//!
//! **EVERY CHANGE IS A CHANGE OF ONE ROW FROM WHAT IT IS**, never of what
//! somebody read a moment ago: [`Rows::update`] reads and writes with
//! nothing between, on every node. Two signals about one person at once are
//! both kept, and a cap that is lifted while it is being set is one or the
//! other. What a copy that comes late from another cell does is
//! [`merge_signals`] and [`merge_restrictions`], as in Node.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{json, Map, Value};

use super::names;
use crate::js::{self, get, truthy, Object};
use crate::ports::{Asked, Fault};

pub const POLICIES: &str = "conditionalAccess.policies";
pub const HISTORY: &str = "conditionalAccess.history";
pub const SIGNALS: &str = "conditionalAccess.signals";
pub const RESTRICTIONS: &str = "conditionalAccess.restrictions";

/// What a row becomes.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Keep,
    Set(Value),
    Delete,
}

/// A realm's rows, in the store every process shares.
pub trait Rows: Send + Sync {
    fn get(&self, realm: &str, store: &str, key: &str) -> Asked<Option<Value>>;
    /// Every row of one store AS OF ONE MOMENT: a set of documents that is
    /// being replaced is the old one or the new one, never a part of each.
    fn all(&self, realm: &str, store: &str) -> Asked<Vec<(String, Value)>>;
    /// How many rows a store has, which is asked at every decision.
    fn count(&self, realm: &str, store: &str) -> Asked<usize> {
        Ok(self.all(realm, store)?.len())
    }
    /// Changes one row from what it is, with nothing in between. It may be
    /// called again where another node was first.
    fn update(
        &self,
        realm: &str,
        store: &str,
        key: &str,
        change: &mut dyn FnMut(Option<&Value>) -> Change,
    ) -> Asked<()>;
    /// Makes several changes to one store together, or none.
    fn apply(
        &self,
        realm: &str,
        store: &str,
        changes: Vec<(String, Change)>,
    ) -> Asked<()>;
    /// A new key for a row of the history (`cell_locator.stamp()` over a
    /// random one).
    fn new_key(&self, realm: &str) -> Asked<String>;
}

/// The live signals about a person.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Signals {
    pub types: Vec<String>,
}

fn num(value: Option<&Value>) -> f64 {
    js::number(value).filter(|n| n.is_finite()).unwrap_or(0.0)
}

/// `canonical()`: the document with its members in order, as text.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn canonical(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Array(all) => all.iter().map(sorted).collect(),
            Value::Object(members) => {
                let by_name: BTreeMap<&String, &Value> =
                    members.iter().collect();
                let members = by_name.into_iter();
                let sorted = members.map(|(k, v)| (k.clone(), sorted(v)));
                Value::Object(sorted.collect())
            }
            Value::Number(n) => n.as_f64().map_or(Value::Null, js::json_number),
            other => other.clone(),
        }
    }
    sorted(value).to_string()
}

/// `revisionOf()`: a digest of everything in the document but the revision.
/// The error is the digest failing, and no document is kept without one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn revision_of(doc: &Value) -> Asked<String> {
    let mut body = doc.clone();
    if let Some(body) = body.as_object_mut() {
        body.remove("revision");
    }
    let text = canonical(&body);
    let digest = crate::hashing::sha256_hex(text.as_bytes());
    if digest.is_empty() {
        return Err(Fault("the document could not be hashed".to_string()));
    }
    Ok(digest)
}

// ---- Signals --------------------------------------------------------------

/// A person's signals: when each kind was last seen, and in which epoch.
/// Clearing them is a new epoch, so a copy of an old one from another cell
/// brings nothing back.
#[derive(Debug, Clone, PartialEq, Default)]
struct SignalRow {
    /// Kind, when, epoch.
    types: Vec<(String, f64, f64)>,
    epoch: f64,
    generation: f64,
    changed_at: f64,
}

impl SignalRow {
    /// `signalRow()`, which reads the two older shapes too.
    fn read(row: Option<&Value>) -> SignalRow {
        let of = |name: &str| row.and_then(|row| get(row, name));
        let legacy = num(of("clearedAt"));
        let epoch = match of("epoch") {
            Some(epoch) => num(Some(epoch)),
            None if legacy > 0.0 => 1.0,
            None => 0.0,
        };
        let types = of("types").and_then(Value::as_object);
        let types = types.into_iter().flatten().map(|(kind, value)| {
            if value.is_object() {
                let (at, of) = (get(value, "at"), get(value, "epoch"));
                return (kind.clone(), num(at), num(of));
            }
            let at = num(Some(value));
            let of = if at > legacy { epoch } else { epoch - 1.0 };
            (kind.clone(), at, of)
        });
        SignalRow {
            types: types.collect(),
            epoch,
            generation: num(of("gen")),
            changed_at: num(of("changedAt")).max(legacy),
        }
    }

    fn to_json(&self) -> Value {
        let types = self.types.iter().map(|(kind, at, epoch)| {
            let row = json!({ "at": js::json_number(*at),
                              "epoch": js::json_number(*epoch) });
            (kind.clone(), row)
        });
        json!({
            "types": types.collect::<Map<_, _>>(),
            "epoch": js::json_number(self.epoch),
            "gen": js::json_number(self.generation),
            "changedAt": js::json_number(self.changed_at),
        })
    }

    fn merged(&self, other: &SignalRow) -> SignalRow {
        let epoch = self.epoch.max(other.epoch);
        let mut seen: Vec<(String, f64, f64)> = Vec::new();
        for (kind, at, of) in self.types.iter().chain(&other.types) {
            if *of < epoch {
                continue;
            }
            match seen.iter_mut().find(|(held, _, _)| held == kind) {
                Some(held) => held.1 = held.1.max(*at),
                None => seen.push((kind.clone(), *at, epoch)),
            }
        }
        // The latest are kept.
        seen.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        seen.truncate(names::SIGNAL_CAP);
        seen.sort_by(|a, b| a.0.cmp(&b.0));
        SignalRow {
            types: seen,
            epoch,
            generation: self.generation.max(other.generation),
            changed_at: self.changed_at.max(other.changed_at),
        }
    }

    /// `liveTypes()`.
    fn live(&self, now: f64, ttl: f64) -> Vec<String> {
        let live = self
            .types
            .iter()
            .filter(|(_, at, epoch)| *epoch >= self.epoch && now - at < ttl);
        let mut live: Vec<String> =
            live.map(|(kind, _, _)| kind.clone()).collect();
        live.sort();
        live
    }
}

/// `mergeSignals()`: two copies of a person's signals.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge_signals(mine: Option<&Value>, theirs: Option<&Value>) -> Value {
    let (mine, theirs) = (SignalRow::read(mine), SignalRow::read(theirs));
    mine.merged(&theirs).to_json()
}

/// `mergeRestrictions()`: the later of two copies of a cap, and of two of
/// one generation the lifted one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge_restrictions(
    mine: Option<&Value>,
    theirs: Option<&Value>,
) -> Value {
    let nothing = json!({});
    let or = |row: Option<&Value>| {
        row.filter(|row| truthy(Some(row)))
            .unwrap_or(&nothing)
            .clone()
    };
    let (a, b) = (or(mine), or(theirs));
    let generation = |row: &Value| num(get(row, "gen"));
    let cleared = |row: &Value| truthy(get(row, "cleared"));
    let theirs_wins = if generation(&a) != generation(&b) {
        generation(&b) > generation(&a)
    } else if cleared(&a) != cleared(&b) {
        cleared(&b)
    } else {
        canonical(&b) < canonical(&a)
    };
    if theirs_wins {
        b
    } else {
        a
    }
}

/// What a sweep removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Swept {
    pub signals: usize,
    pub restrictions: usize,
    pub history: usize,
}

/// The store over a realm's rows.
pub struct CaStore {
    rows: Arc<dyn Rows>,
}

impl CaStore {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(rows: Arc<dyn Rows>) -> CaStore {
        CaStore { rows }
    }

    /// `policies()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn policies(&self, realm: &str) -> Asked<Vec<Value>> {
        let rows = self.rows.all(realm, POLICIES)?;
        Ok(rows.into_iter().map(|(_, doc)| doc).collect())
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn policy(&self, realm: &str, id: &str) -> Asked<Option<Value>> {
        self.rows.get(realm, POLICIES, id)
    }

    /// A document as it is kept: with its revision.
    fn stamped(doc: &Value) -> Asked<(String, Value)> {
        let mut doc = doc.clone();
        doc["revision"] = json!(revision_of(&doc)?);
        Ok((js::string(get(&doc, "id")), doc))
    }

    /// `save()`.
    #[tracing::instrument(level = "debug", skip(self, doc))]
    pub fn save(&self, realm: &str, doc: &Value) -> Asked<Value> {
        let (id, doc) = CaStore::stamped(doc)?;
        self.rows
            .update(realm, POLICIES, &id, &mut |_| Change::Set(doc.clone()))?;
        Ok(doc)
    }

    /// `remove()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, realm: &str, id: &str) -> Asked<bool> {
        let mut was = false;
        self.rows.update(realm, POLICIES, id, &mut |held| {
            was = held.is_some();
            Change::Delete
        })?;
        Ok(was)
    }

    /// An import: every document written, and where they replace the set
    /// those not in it gone, in one act.
    #[tracing::instrument(level = "debug", skip(self, docs))]
    pub fn import(
        &self,
        realm: &str,
        docs: &[Value],
        replace: bool,
    ) -> Asked<Vec<String>> {
        // By id, so one named twice is the later.
        let mut changes: Vec<(String, Change)> = Vec::new();
        if replace {
            let held = self.rows.all(realm, POLICIES)?;
            let gone = held.into_iter().map(|(id, _)| (id, Change::Delete));
            changes.extend(gone);
        }
        let mut written = Vec::new();
        for doc in docs {
            let (id, doc) = CaStore::stamped(doc)?;
            changes.retain(|(held, _)| *held != id);
            changes.push((id.clone(), Change::Set(doc)));
            written.push(id);
        }
        self.rows.apply(realm, POLICIES, changes)?;
        Ok(written)
    }

    /// `remember()`: a decision kept, the oldest gone where there are too
    /// many.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn remember(&self, realm: &str, row: Object, now: i64) -> Asked<()> {
        let expires = now + names::HISTORY_RETENTION_DAYS * 24 * 60 * 60 * 1000;
        let mut row = row;
        row.insert("atMs".to_string(), json!(now));
        row.insert("expiresAtMs".to_string(), json!(expires));
        let mut changes = Vec::new();
        if self.rows.count(realm, HISTORY)? >= names::HISTORY_CAP {
            let held = self.rows.all(realm, HISTORY)?;
            changes = too_many(held, now as f64, names::HISTORY_CAP - 1);
        }
        let key = self.rows.new_key(realm)?;
        changes.push((key, Change::Set(Value::Object(row))));
        self.rows.apply(realm, HISTORY, changes)
    }

    /// `history()`: the latest first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn history(
        &self,
        realm: &str,
        limit: usize,
        now: i64,
    ) -> Asked<Vec<Value>> {
        let rows = self.rows.all(realm, HISTORY)?.into_iter();
        let rows = rows.map(|(_, row)| row);
        let live = |row: &Value| num(get(row, "expiresAtMs")) > now as f64;
        let mut rows: Vec<Value> = rows.filter(live).collect();
        rows.sort_by(|a, b| {
            num(get(b, "atMs")).total_cmp(&num(get(a, "atMs")))
        });
        rows.truncate(limit);
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            row.remove("atMs");
            row.remove("expiresAtMs");
        }
        Ok(rows)
    }

    /// `signals()`.
    #[tracing::instrument(level = "debug", skip(self, uuid))]
    pub fn signals(
        &self,
        realm: &str,
        uuid: &str,
        now: i64,
        ttl: f64,
    ) -> Asked<Signals> {
        let row = self.rows.get(realm, SIGNALS, uuid)?;
        let types = SignalRow::read(row.as_ref()).live(now as f64, ttl);
        Ok(Signals { types })
    }

    /// `noteSignal()`.
    #[tracing::instrument(level = "debug", skip(self, uuid))]
    pub fn note_signal(
        &self,
        realm: &str,
        uuid: &str,
        kind: &str,
        now: i64,
    ) -> Asked<()> {
        let kind = js::trim(kind).to_string();
        if uuid.is_empty() || kind.is_empty() {
            return Ok(());
        }
        let now = now as f64;
        self.rows.update(realm, SIGNALS, uuid, &mut |held| {
            let held = SignalRow::read(held);
            let mut next = held.merged(&SignalRow {
                types: vec![(kind.clone(), now, held.epoch)],
                epoch: held.epoch,
                generation: held.generation,
                changed_at: now,
            });
            next.generation = held.generation + 1.0;
            Change::Set(next.to_json())
        })
    }

    /// `clearSignals()`.
    #[tracing::instrument(level = "debug", skip(self, uuid))]
    pub fn clear_signals(
        &self,
        realm: &str,
        uuid: &str,
        now: i64,
    ) -> Asked<bool> {
        let mut had = false;
        self.rows.update(realm, SIGNALS, uuid, &mut |held| {
            had = held.is_some();
            if !had {
                return Change::Keep;
            }
            let held = SignalRow::read(held);
            let next = SignalRow {
                types: Vec::new(),
                epoch: held.epoch + 1.0,
                generation: held.generation + 1.0,
                changed_at: held.changed_at.max(now as f64),
            };
            Change::Set(next.to_json())
        })?;
        Ok(had)
    }

    /// `restriction()`: a cap that is in force.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn restriction(&self, realm: &str, key: &str) -> Asked<Option<Value>> {
        let row = self.rows.get(realm, RESTRICTIONS, key)?;
        Ok(row.filter(|row| !truthy(get(row, "cleared"))))
    }

    /// `setRestriction()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_restriction(
        &self,
        realm: &str,
        key: &str,
        row: Object,
        now: i64,
    ) -> Asked<()> {
        self.rows.update(realm, RESTRICTIONS, key, &mut |held| {
            let mut next = row.clone();
            let held = num(held.and_then(|held| get(held, "gen")));
            next.insert("gen".to_string(), js::json_number(held + 1.0));
            next.insert("at".to_string(), json!(now));
            Change::Set(Value::Object(next))
        })
    }

    /// `liftRestriction()`: lifted where it is in force and `which` says so
    /// of the row as it is now.
    fn lift(
        &self,
        realm: &str,
        key: &str,
        now: i64,
        which: &dyn Fn(&Value) -> bool,
    ) -> Asked<bool> {
        let mut lifted = false;
        self.rows.update(realm, RESTRICTIONS, key, &mut |held| {
            let held =
                held.filter(|row| !truthy(get(row, "cleared")) && which(row));
            lifted = held.is_some();
            match held {
                None => Change::Keep,
                Some(held) => Change::Set(json!({
                    "cleared": true, "at": now,
                    "gen": js::json_number(num(get(held, "gen")) + 1.0),
                })),
            }
        })?;
        Ok(lifted)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn lift_restriction(
        &self,
        realm: &str,
        key: &str,
        now: i64,
    ) -> Asked<bool> {
        self.lift(realm, key, now, &|_| true)
    }

    /// `liftWhere()`: how many were lifted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn lift_where(
        &self,
        realm: &str,
        now: i64,
        which: &dyn Fn(&str, &Value) -> bool,
    ) -> Asked<usize> {
        let mut lifted = 0;
        for (key, row) in self.rows.all(realm, RESTRICTIONS)? {
            if !truthy(get(&row, "cleared"))
                && which(&key, &row)
                && self.lift(realm, &key, now, &|row| which(&key, row))?
            {
                lifted += 1;
            }
        }
        Ok(lifted)
    }

    /// `sweep()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sweep(
        &self,
        realm: &str,
        now: i64,
        ttl: f64,
        valid: &dyn Fn(&Value) -> bool,
    ) -> Asked<Swept> {
        let mut out = Swept::default();
        let at = now as f64;
        let spent = |row: Option<&Value>| {
            let row = SignalRow::read(row);
            row.live(at, ttl).is_empty() && at - row.changed_at > ttl
        };
        for (key, row) in self.rows.all(realm, SIGNALS)? {
            if spent(Some(&row)) {
                let drop = &mut |held: Option<&Value>| spent(held);
                out.signals +=
                    usize::from(self.drop(realm, SIGNALS, &key, drop)?);
            }
        }
        let forgotten = |row: Option<&Value>| {
            row.is_some_and(|row| {
                let since = at - num(get(row, "at"));
                truthy(get(row, "cleared"))
                    && since > names::CLEARED_KEPT_MS as f64
            })
        };
        for (key, row) in self.rows.all(realm, RESTRICTIONS)? {
            let gone = if truthy(get(&row, "cleared")) {
                let drop = &mut |held: Option<&Value>| forgotten(held);
                forgotten(Some(&row))
                    && self.drop(realm, RESTRICTIONS, &key, drop)?
            } else {
                !valid(&row)
                    && self.lift(realm, &key, now, &|row| !valid(row))?
            };
            out.restrictions += usize::from(gone);
        }
        let held = self.rows.all(realm, HISTORY)?;
        let gone = too_many(held, at, names::HISTORY_CAP);
        out.history = gone.len();
        if !gone.is_empty() {
            self.rows.apply(realm, HISTORY, gone)?;
        }
        Ok(out)
    }

    /// Drops a row that is still one to drop.
    fn drop(
        &self,
        realm: &str,
        store: &str,
        key: &str,
        which: &mut dyn FnMut(Option<&Value>) -> bool,
    ) -> Asked<bool> {
        let mut dropped = false;
        self.rows.update(realm, store, key, &mut |held| {
            dropped = held.is_some() && which(held);
            if dropped {
                Change::Delete
            } else {
                Change::Keep
            }
        })?;
        Ok(dropped)
    }
}

/// The rows of the history to drop: those past their time, and the oldest
/// past `keep`.
fn too_many(
    rows: Vec<(String, Value)>,
    now: f64,
    keep: usize,
) -> Vec<(String, Change)> {
    let (mut live, mut gone) = (Vec::new(), Vec::new());
    for (key, row) in rows {
        if num(get(&row, "expiresAtMs")) <= now {
            gone.push(key);
        } else {
            live.push((num(get(&row, "atMs")), key));
        }
    }
    live.sort_by(|a, b| b.0.total_cmp(&a.0));
    gone.extend(live.into_iter().skip(keep).map(|(_, key)| key));
    gone.into_iter().map(|key| (key, Change::Delete)).collect()
}
