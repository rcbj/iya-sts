// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SHARED SIGNALS STORES, under Node's handles, and the two ports of
//! `sts-ssf` that are a store: [`StreamStore`] and [`Register`].
//!
//! **ONE CHANGE HOLDS ONE LOCK**, the realm's own for that store, and never
//! over an `await`: every method here is synchronous and runs on the
//! blocking pool. The lock orders this process's changes. Another process's
//! are merged row by row, as Node merges them: a stream's row by
//! `stream_rows::merge`, an account's by `risc::merge_rows`, and a queued
//! SET is a row of its own that is only made and deleted.
//!
//! A change writes back only the rows it moved.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use indexmap::IndexMap;
use serde_json::{Map, Value as Json};
use sts_core::realm;
use sts_core::realm_store::{RealmMap, RealmView, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_ssf::dead_letter_report::Sweeps;
use sts_ssf::partner_rows;
use sts_ssf::queue::QUEUED_KEEP_MS;
use sts_ssf::receivers::INBOX_KEEP_MS;
use sts_ssf::register::{Register, Rows, StoreError};
use sts_ssf::streams::{StreamStore, StreamUnit};

use crate::family::FamilyDeps;

pub(super) type Object = Map<String, Json>;

/// `ENDED_GRACE_MS` of `ssf/application_sessions.ts`.
pub(super) const ENDED_GRACE_MS: f64 = 120.0 * 1000.0;

// A hot path, so it carries no span.
pub(super) fn object(row: Json) -> Object {
    match row {
        Json::Object(map) => map,
        _ => Object::new(),
    }
}

/// A member as text; '' where there is none.
/// A hot path, so it carries no span.
pub(super) fn field(row: &Object, name: &str) -> String {
    sts_credentials::js::string_or(row.get(name), "")
}

// `Date.parse()` of an instant this service wrote.
fn instant(row: &Json, name: &str) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(row.get(name)?.as_str()?)
        .ok()
        .map(|at| at.timestamp_millis() as f64)
}

/// A lock for each realm.
#[derive(Default)]
struct Turns(Mutex<HashMap<String, Arc<Mutex<()>>>>);

impl Turns {
    fn of(&self, realm: &str) -> Arc<Mutex<()>> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.entry(realm.to_string()).or_default().clone()
    }
    fn forget(&self, realm: &str) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.remove(realm);
    }
}

// Nothing a panic elsewhere could leave half done: the lock orders changes
// and holds none.
fn taken(turn: &Mutex<()>) -> MutexGuard<'_, ()> {
    turn.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Numbers that only grow, and what an operation added to each.
type Grown = Vec<(String, String, f64)>;

/// TWO UNITS THAT EACH COUNT ONE would each write the sum they saw, and one
/// of the two be lost. So inside a unit what was added is taken out of the
/// row, and added to the row there is once the unit is kept ([`add`]), as
/// Node's bookkeeping is written for itself (`touchAside()`).
fn set_aside(before: &Object, now: &mut Object, names: &[&str]) -> Grown {
    let mut out = Grown::new();
    if !unit::inside() {
        return out;
    }
    for name in names {
        let had = before.get(*name).and_then(Json::as_object);
        let Some(has) = now.get(*name).and_then(Json::as_object) else {
            continue;
        };
        let already = out.len();
        for (key, n) in has {
            let was = had.and_then(|had| had.get(key));
            let grown = n.as_f64().unwrap_or(0.0)
                - was.and_then(Json::as_f64).unwrap_or(0.0);
            if grown > 0.0 || was.is_none() {
                out.push((name.to_string(), key.clone(), grown));
            }
        }
        if out.len() > already {
            match had {
                Some(had) => {
                    now.insert(name.to_string(), Json::Object(had.clone()));
                }
                None => {
                    now.remove(*name);
                }
            }
        }
    }
    out
}

fn add(row: &mut Json, grown: &Grown) {
    for (name, key, by) in grown {
        let held = row[name.as_str()][key.as_str()].as_f64().unwrap_or(0.0);
        row[name.as_str()][key.as_str()] = sts_credentials::js::num(held + by);
    }
}

fn add_when_kept(
    store: &RealmMap<Json>,
    turn: &Arc<Mutex<()>>,
    key: &str,
    grown: Grown,
) {
    if grown.is_empty() {
        return;
    }
    let (store, turn, key) = (store.clone(), turn.clone(), key.to_string());
    unit::after_commit(move || {
        let _held = taken(&turn);
        let view = store.in_realm(&realm::current_id());
        if view.update(&key, |row| add(row, &grown)).is_none() {
            tracing::debug!("ssf: a row went before it was counted on.");
        }
    });
}

/// Makes a store's room once the unit is kept. Every arrival at a full store
/// lets go of the same oldest rows, so inside their units all but one of
/// those that came together would be refused.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn make_room_when_kept(
    store: &RealmMap<Json>,
    room: impl FnOnce(&RealmView<Json>) + Send + 'static,
) {
    let store = store.clone();
    unit::after_commit(move || room(&store.in_realm(&realm::current_id())));
}

/// Lets go of the rows that came first beyond `keep`, in the order they
/// came, as Node's map has them.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn keep_last(view: &RealmView<Json>, keep: usize) {
    let keys = view.keys();
    let over = keys.len().saturating_sub(keep);
    for key in keys.iter().take(over) {
        view.delete(key);
    }
}

/// The dead letters of one realm that this process made since its last
/// sweep, counted by stream and by code.
#[derive(Default)]
pub(super) struct NewLetters {
    pub by_stream: IndexMap<String, usize>,
    pub by_code: IndexMap<String, usize>,
}

/// Every store of the family.
pub(super) struct Stores {
    pub streams: RealmMap<Json>,
    pub queued: RealmMap<Json>,
    pub letters: RealmMap<Json>,
    pub caep: RealmMap<Json>,
    pub risc: RealmMap<Json>,
    pub inbox: RealmMap<Json>,
    pub ended: RealmMap<Json>,
    pub partner_streams: RealmMap<Json>,
    pub partner_inbox: RealmMap<Json>,
    pub partner_locks: RealmMap<Json>,
    pub blocks: RealmMap<Json>,
    /// The management API's: it declares the handle, and its three surfaces
    /// read what is put here.
    pub announcements: RealmMap<Json>,
    /// What this process's sweeps did, by realm.
    // realm: forgotten with it.
    sweeps: Mutex<HashMap<String, Sweeps>>,
    /// What this process made dead letters of since its last sweep.
    // realm: forgotten with it.
    new_letters: Mutex<HashMap<String, NewLetters>>,
    stream_turns: Turns,
    caep_turns: Turns,
    risc_turns: Turns,
    row_turns: Turns,
}

impl Stores {
    /// Declared before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(d: &FamilyDeps) -> Arc<Stores> {
        let map =
            |spec: StoreSpec| RealmMap::new(&d.lifecycle, &d.handles, spec);
        let plain = |handle: &str| map(StoreSpec::persisted(handle));
        let settings = d.settings.clone();
        let stores = Arc::new(Stores {
            streams: map(StoreSpec {
                merge_row: Some(Arc::new(|mine, theirs| {
                    Json::Object(sts_ssf::stream_rows::merge(
                        &object(mine.clone()),
                        &object(theirs.clone()),
                    ))
                })),
                ..StoreSpec::persisted("ssf_streams.streams")
            }),
            queued: map(StoreSpec {
                expires_at: Some(Arc::new(|row, _| {
                    instant(row, "queuedAt")
                        .map(|at| at + QUEUED_KEEP_MS as f64)
                })),
                ..StoreSpec::persisted("ssf_streams.queued")
            }),
            letters: map(StoreSpec {
                expires_at: Some(Arc::new(move |row, _| {
                    let at = row.get("deadAtMs")?.as_f64()?;
                    (at > 0.0).then(|| at + letter_keep_ms(&settings))
                })),
                ..StoreSpec::persisted("ssf_streams.deadLetters")
            }),
            caep: plain("caep.register"),
            risc: map(StoreSpec {
                merge_row: Some(Arc::new(|mine, theirs| {
                    Json::Object(sts_ssf::risc::merge_rows(
                        &object(mine.clone()),
                        &object(theirs.clone()),
                    ))
                })),
                ..StoreSpec::persisted("risc.register")
            }),
            inbox: map(StoreSpec {
                expires_at: Some(Arc::new(|row, _| {
                    instant(row, "at").map(|at| at + INBOX_KEEP_MS as f64)
                })),
                ..StoreSpec::persisted("ssf_receivers.inbox")
            }),
            ended: map(StoreSpec {
                expires_at: Some(Arc::new(|row, _| {
                    let at = row.get("endedAt")?.as_f64()?;
                    (at > 0.0).then_some(at + ENDED_GRACE_MS)
                })),
                ..StoreSpec::persisted("ssf_application_sessions.ended")
            }),
            partner_streams: map(StoreSpec {
                merge_row: Some(Arc::new(|mine, theirs| {
                    Json::Object(sts_ssf::partner_rows::merge(
                        &object(mine.clone()),
                        &object(theirs.clone()),
                    ))
                })),
                ..StoreSpec::persisted("ssf.relationshipStreams")
            }),
            partner_inbox: plain("ssf.relationshipInbox"),
            partner_locks: plain("ssf.relationshipLocks"),
            blocks: plain("federation.signalBlocks"),
            announcements: d.announcements.clone(),
            sweeps: Mutex::default(),
            new_letters: Mutex::default(),
            stream_turns: Turns::default(),
            caep_turns: Turns::default(),
            risc_turns: Turns::default(),
            row_turns: Turns::default(),
        });
        let gone = stores.clone();
        d.lifecycle.on_remove(Arc::new(move |id: &str| {
            for turns in [
                &gone.stream_turns,
                &gone.caep_turns,
                &gone.risc_turns,
                &gone.row_turns,
            ] {
                turns.forget(id);
            }
            gone.sweeps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
        }));
        stores
    }

    /// This process's sweeps of the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_sweeps<R>(&self, work: impl FnOnce(&mut Sweeps) -> R) -> R {
        let mut all =
            self.sweeps.lock().unwrap_or_else(PoisonError::into_inner);
        work(all.entry(realm::current_id()).or_default())
    }

    /// The new dead letters of the ambient realm, and the count begun again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn take_new_letters(&self) -> NewLetters {
        let mut all = self
            .new_letters
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        all.remove(&realm::current_id()).unwrap_or_default()
    }

    fn count_letters(
        &self,
        stream_id: &str,
        before: &IndexMap<String, Object>,
        now: &IndexMap<String, Object>,
    ) {
        let new = now.iter().filter(|(jti, _)| !before.contains_key(*jti));
        let codes: Vec<String> = new
            .map(|(_, row)| row["errorCode"].as_str().unwrap_or("").into())
            .collect();
        if codes.is_empty() {
            return;
        }
        let mut all = self
            .new_letters
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let here = all.entry(realm::current_id()).or_default();
        *here.by_stream.entry(stream_id.to_string()).or_default() +=
            codes.len();
        for code in codes {
            *here.by_code.entry(code).or_default() += 1;
        }
    }

    /// One session's row of the CAEP register, given to `work` as the only
    /// one there is: a session's event reads and writes no other, and the
    /// register is of every session. The oldest go beyond
    /// `caep.maxSessionsTracked`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn caep_row(
        &self,
        world: sts_ssf::ports::World<'_>,
        id: &str,
        work: &mut dyn FnMut(&mut Rows),
    ) {
        let here = realm::current_id();
        let turn = self.caep_turns.of(&here);
        let _held = taken(&turn);
        let view = self.caep.in_realm(&here);
        let before = view.get(id).map(object);
        let mut rows = Rows::new();
        if let Some(row) = &before {
            rows.insert(id.to_string(), row.clone());
        }
        work(&mut rows);
        let now = rows.shift_remove(id);
        let fresh = before.is_none() && now.is_some();
        write(&view, id, before.as_ref(), now);
        if fresh {
            let cap = sts_ssf::caep::most_sessions(world);
            make_room_when_kept(&self.caep, move |view| keep_last(view, cap));
        }
    }

    /// One row, read and written as one operation. `None` left is a delete.
    /// A hot path, so it carries no span.
    pub fn row(
        &self,
        store: &RealmMap<Json>,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) {
        let here = realm::current_id();
        let turn = self.row_turns.of(&here);
        let _held = taken(&turn);
        let view = store.in_realm(&here);
        let before = view.get(key).map(object);
        let mut now = before.clone();
        work(&mut now);
        write(&view, key, before.as_ref(), now);
    }

    /// `stateOf()` and `save()`: a relationship's stream, read and written as
    /// one operation, each member that changed stamped. One that was
    /// forgotten is not written to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn partner_row(
        &self,
        fed_id: &str,
        now_ms: i64,
        work: &mut dyn FnMut(&mut Object),
    ) {
        let here = realm::current_id();
        let turn = self.row_turns.of(&here);
        let _held = taken(&turn);
        let view = self.partner_streams.in_realm(&here);
        let before = view.get(fed_id).map(object);
        let mut now = before.clone().unwrap_or_default();
        work(&mut now);
        let was = before.clone().unwrap_or_default();
        let forgotten = was.get("deleted") == Some(&Json::Bool(true));
        if now == was || forgotten {
            return;
        }
        if before.is_some() {
            let grown = set_aside(&was, &mut now, &["counts"]);
            add_when_kept(&self.partner_streams, &turn, fed_id, grown);
        }
        if now != was {
            partner_rows::stamp(fed_id, before.as_ref(), &mut now, now_ms);
            view.set(fed_id, Json::Object(now));
        }
    }

    /// A relationship's stream begun anew, over the row whose `epoch` is
    /// given: every member is stamped, so that nothing another node wrote
    /// into the row before is brought into this one. False where the row is
    /// another by now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn partner_anew(
        &self,
        fed_id: &str,
        now_ms: i64,
        epoch: &str,
        mut anew: Object,
    ) -> bool {
        let here = realm::current_id();
        let turn = self.row_turns.of(&here);
        let _held = taken(&turn);
        let view = self.partner_streams.in_realm(&here);
        let mut before = view.get(fed_id).map(object).unwrap_or_default();
        if field(&before, "epoch") != epoch {
            return false;
        }
        before.retain(|name, _| name == "at" || !anew.contains_key(name));
        partner_rows::stamp(fed_id, Some(&before), &mut anew, now_ms);
        view.set(fed_id, Json::Object(anew));
        true
    }

    /// The CAEP register's rows as they are now, the oldest first.
    /// A hot path, so it carries no span.
    pub fn caep_rows(&self) -> Rows {
        rows_of(&self.caep.in_realm(&realm::current_id()))
    }

    /// Every stream with what it holds, as they are now, and the dead
    /// letters of streams that are gone: for a report, which changes none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn units(&self) -> (Vec<StreamUnit>, Vec<(String, Object)>) {
        let here = realm::current_id();
        let mut queued = by_stream(&self.queued.in_realm(&here));
        let mut letters = by_stream(&self.letters.in_realm(&here));
        let units = self
            .streams
            .in_realm(&here)
            .entries()
            .into_iter()
            .map(|(id, row)| StreamUnit {
                record: Some(object(row)),
                queue: queued.shift_remove(&id).unwrap_or_default(),
                letters: letters.shift_remove(&id).unwrap_or_default(),
            })
            .collect();
        let orphans = letters
            .into_iter()
            .flat_map(|(id, rows)| {
                rows.into_values().map(move |row| (id.clone(), row))
            })
            .collect();
        (units, orphans)
    }

    /// The SETs a surface took in, the oldest first, with their keys.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn inbox_of(&self, surface: &str) -> Vec<(String, Object)> {
        let under = format!("{surface}|");
        let view = self.inbox.in_realm(&realm::current_id());
        let mut out: Vec<(String, Object)> = view
            .pick(|key, _| key.starts_with(&under))
            .into_iter()
            .map(|(key, row)| (key, object(row)))
            .collect();
        out.sort_by(|a, b| {
            field(&a.1, "at")
                .cmp(&field(&b.1, "at"))
                .then_with(|| a.0.cmp(&b.0))
        });
        out
    }

    /// The register's rows as they are now, for a question.
    /// A hot path, so it carries no span.
    pub fn risc_rows(&self) -> Rows {
        rows_of(&self.risc.in_realm(&realm::current_id()))
    }

    /// Whether the RISC register has a row of this account.
    /// A hot path, so it carries no span.
    pub fn has_account(&self, id: &str) -> bool {
        self.risc.in_realm(&realm::current_id()).get(id).is_some()
    }

    // A hot path, so it carries no span.
    pub fn caep(&self) -> Registered<'_> {
        Registered {
            rows: &self.caep,
            turns: &self.caep_turns,
        }
    }

    // A hot path, so it carries no span.
    pub fn risc(&self) -> Registered<'_> {
        Registered {
            rows: &self.risc,
            turns: &self.risc_turns,
        }
    }

    /// The rows of one stream, by `jti`.
    fn rows_under(
        view: &RealmView<Json>,
        stream_id: &str,
    ) -> IndexMap<String, Object> {
        let under = format!("{stream_id} ");
        view.pick(|key, _| key.starts_with(&under))
            .into_iter()
            .map(|(key, row)| (key[under.len()..].to_string(), object(row)))
            .collect()
    }

    /// The streams that have a dead letter, whether or not they exist.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn streams_with_letters(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for key in self.letters.in_realm(&realm::current_id()).keys() {
            let id = key.split_once(' ').map_or(key.as_str(), |(id, _)| id);
            if !out.iter().any(|one| one == id) {
                out.push(id.to_string());
            }
        }
        out
    }

    /// How many SETs wait on a stream.
    /// A hot path, so it carries no span.
    pub fn waiting_on(&self, stream_id: &str) -> usize {
        let under = format!("{stream_id} ");
        self.queued
            .in_realm(&realm::current_id())
            .keys()
            .iter()
            .filter(|key| key.starts_with(&under))
            .count()
    }
}

/// What a receiver's poll did to its stream's queue.
#[derive(Default)]
struct Collected {
    /// The SETs it handed out for the first time, marked so, by their keys.
    handed: Vec<(String, Object)>,
    /// The keys of those that left the queue.
    gone: Vec<String>,
}

/// What a poll did to the queue, taken back out of the unit. Two collectors
/// may be handed one SET, and both acknowledge it, while neither has been
/// answered; as writes of their units one of the two would be refused,
/// though each did what it should.
fn collected(
    before: &IndexMap<String, Object>,
    now: &mut StreamUnit,
    named: impl Fn(&str) -> String,
) -> Collected {
    let counted = |row: &Object| row.get("counted") == Some(&Json::Bool(true));
    let mut out = Collected::default();
    for (jti, was) in before {
        match now.queue.get_mut(jti) {
            Some(row) if counted(row) && !counted(was) => {
                let row = std::mem::replace(row, was.clone());
                out.handed.push((named(jti), row));
            }
            Some(_) => {}
            // One that became a dead letter moves in the unit.
            None if now.letters.contains_key(jti) => {}
            None => {
                out.gone.push(named(jti));
                now.queue.insert(jti.clone(), was.clone());
            }
        }
    }
    out
}

impl Stores {
    // What a poll did, once its unit is kept and before it is answered: each
    // SET is counted as delivered once and as acknowledged once, whoever
    // else was at the queue. An acknowledgement that is lost with the
    // process brings its SET again, as RFC 8936 has a receiver expect.
    fn collect_when_kept(
        &self,
        turn: &Arc<Mutex<()>>,
        stream_id: &str,
        mut grown: Grown,
        did: Collected,
    ) {
        let (streams, queued) = (self.streams.clone(), self.queued.clone());
        let (turn, id) = (turn.clone(), stream_id.to_string());
        unit::after_commit(move || {
            let _held = taken(&turn);
            let here = realm::current_id();
            let queued = queued.in_realm(&here);
            let mut again = 0.0;
            for (key, row) in did.handed {
                let first = queued.update(&key, |held| {
                    let first = held["counted"] != Json::Bool(true);
                    if first {
                        *held = Json::Object(row);
                    }
                    first
                });
                // One that is gone was handed to whoever acknowledged it.
                if first != Some(true) {
                    again += 1.0;
                }
            }
            let went = did.gone.iter().filter(|key| !queued.delete(key));
            let gone_already = went.count() as f64;
            for (_, key, by) in &mut grown {
                match key.as_str() {
                    "delivered" => *by = (*by - again).max(0.0),
                    "acknowledged" => *by = (*by - gone_already).max(0.0),
                    _ => {}
                }
            }
            let streams = streams.in_realm(&here);
            if streams.update(&id, |row| add(row, &grown)).is_none() {
                tracing::debug!("ssf: a stream went before it was counted on.");
            }
        });
    }

    /// `StreamStore::change()` for a receiver that polls, which may do so
    /// many times at once.
    #[tracing::instrument(level = "debug", skip(self, work))]
    pub fn collect<R>(
        &self,
        stream_id: &str,
        work: impl FnOnce(&mut StreamUnit) -> R,
    ) -> Option<R> {
        let (mut work, mut out) = (Some(work), None);
        self.change_as(unit::inside(), stream_id, &mut |unit| {
            out = work.take().map(|work| work(unit));
        });
        out
    }

    fn change_as(
        &self,
        collecting: bool,
        stream_id: &str,
        work: &mut dyn FnMut(&mut StreamUnit),
    ) {
        let here = realm::current_id();
        let turn = self.stream_turns.of(&here);
        let _held = taken(&turn);
        let streams = self.streams.in_realm(&here);
        let queued = self.queued.in_realm(&here);
        let letters = self.letters.in_realm(&here);
        let before = StreamUnit {
            record: streams.get(stream_id).map(object),
            queue: Self::rows_under(&queued, stream_id),
            letters: Self::rows_under(&letters, stream_id),
        };
        let mut now = before.clone();
        work(&mut now);
        if now.record.is_none() {
            // A stream that is gone takes what it held with it.
            now.queue.clear();
            now.letters.clear();
        }
        self.count_letters(stream_id, &before.letters, &now.letters);
        let named = |jti: &str| format!("{stream_id} {jti}");
        let grown = match (&before.record, &mut now.record) {
            (Some(was), Some(row)) => {
                Some(set_aside(was, row, &["counters", "eventCounts"]))
            }
            _ => None,
        };
        if let Some(grown) = grown {
            if collecting {
                let did = collected(&before.queue, &mut now, named);
                self.collect_when_kept(&turn, stream_id, grown, did);
            } else {
                add_when_kept(&self.streams, &turn, stream_id, grown);
            }
        }
        write_all(&queued, named, &before.queue, now.queue);
        write_all(&letters, named, &before.letters, now.letters);
        write(&streams, stream_id, before.record.as_ref(), now.record);
    }
}

fn letter_keep_ms(settings: &Settings) -> f64 {
    let keep = settings.value_of("ssf.deadLetterRetentionS").as_int();
    (if keep > 0 { keep } else { 3600 }) as f64 * 1000.0
}

fn rows_of(view: &RealmView<Json>) -> Rows {
    view.entries()
        .into_iter()
        .map(|(key, row)| (key, object(row)))
        .collect()
}

// Rows kept as `<stream_id> <jti>`, by stream and then by `jti`.
fn by_stream(
    view: &RealmView<Json>,
) -> IndexMap<String, IndexMap<String, Object>> {
    let mut out: IndexMap<String, IndexMap<String, Object>> = IndexMap::new();
    for (key, row) in view.entries() {
        let (id, jti) = key.split_once(' ').unwrap_or((&key, ""));
        out.entry(id.to_string())
            .or_default()
            .insert(jti.to_string(), object(row));
    }
    out
}

fn write(
    view: &RealmView<Json>,
    key: &str,
    before: Option<&Object>,
    now: Option<Object>,
) {
    match now {
        Some(now) if before != Some(&now) => view.set(key, Json::Object(now)),
        None if before.is_some() => {
            view.delete(key);
        }
        _ => {}
    }
}

fn write_all(
    view: &RealmView<Json>,
    name: impl Fn(&str) -> String,
    before: &IndexMap<String, Object>,
    now: IndexMap<String, Object>,
) {
    for key in before.keys().filter(|key| !now.contains_key(*key)) {
        view.delete(&name(key));
    }
    for (key, row) in now {
        write(view, &name(&key), before.get(&key), Some(row));
    }
}

/// One of the two registers.
pub(super) struct Registered<'a> {
    rows: &'a RealmMap<Json>,
    turns: &'a Turns,
}

impl Register for Registered<'_> {
    fn change(
        &self,
        work: &mut dyn FnMut(&mut Rows),
    ) -> Result<(), StoreError> {
        let here = realm::current_id();
        let turn = self.turns.of(&here);
        let _held = taken(&turn);
        let view = self.rows.in_realm(&here);
        let before = rows_of(&view);
        let mut now = before.clone();
        work(&mut now);
        write_all(&view, str::to_string, &before, now);
        Ok(())
    }
}

impl StreamStore for Stores {
    fn change(
        &self,
        stream_id: &str,
        work: &mut dyn FnMut(&mut StreamUnit),
    ) -> Result<(), StoreError> {
        self.change_as(false, stream_id, work);
        Ok(())
    }

    fn create(
        &self,
        principal: &str,
        work: &mut dyn FnMut(usize) -> Option<Object>,
    ) -> Result<(), StoreError> {
        let here = realm::current_id();
        let turn = self.stream_turns.of(&here);
        let _held = taken(&turn);
        let streams = self.streams.in_realm(&here);
        let theirs = streams.pick(|_, row| {
            row.as_object().is_some_and(|row| {
                !sts_ssf::owner::is_internal(row)
                    && sts_ssf::owner::owned_by(row, principal)
            })
        });
        if let Some(row) = work(theirs.len()) {
            let id = row.get("stream_id").and_then(Json::as_str);
            let id = id.ok_or_else(|| {
                StoreError("the stream was made with no stream_id".into())
            })?;
            streams.set(id, Json::Object(row.clone()));
        }
        Ok(())
    }

    fn records(&self) -> Result<Vec<Object>, StoreError> {
        Ok(self
            .streams
            .in_realm(&realm::current_id())
            .entries()
            .into_iter()
            .map(|(_, row)| object(row))
            .collect())
    }
}
