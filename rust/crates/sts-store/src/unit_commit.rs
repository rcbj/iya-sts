// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A UNIT'S COMMIT AGAINST THE STORE (`rust/UNITS_OF_WORK.md`, 5.2): check,
//! store, publish, answer.
//!
//! * **One committer per process.** It holds what every flush and every
//!   applier of another node's rows hold (`flush_turn.rs`, and the minted
//!   rows' own turn) from the check to the publication, so the shared copy
//!   moves under it only by a writer that is no unit's, which the
//!   publication settles and reports.
//! * **Units waiting are stored together**, in one transaction, in the order
//!   they arrived. A unit that touches a key an earlier one of the group
//!   wrote waits for the next group: it is to be checked against what that
//!   one published.
//! * **A group refused for good is stored one by one**, so one unit's bad
//!   value refuses that unit alone.
//! * **In doubt, the store is brought back to memory.** A COMMIT whose answer
//!   was lost may have happened. Its units are answered "not done", so their
//!   keys are marked, and the next flush writes what this process holds over
//!   whatever became of them.
//!
//! What a unit did not write is the flush's, as before: a job, a counter, an
//! independent store.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use indexmap::IndexMap;
use serde_json::{Map, Value as Json};
use sts_core::cells::{publish, Kind, Part, Staged};
use sts_core::realm::DEFAULT_ID;
use sts_core::unit::{tell_overtaken, Committer, Later, Refusal, Work};
use tokio::sync::oneshot;

use crate::authority_rows::{hierarchies_of, STORE};
use crate::batch::{FlushAnswer, FlushBatch, KeyAnswer, OverridesPart};
use crate::committer::{Committer as Store, Fate, Poison};
use crate::driver::StoreError;
use crate::key_sets::PKI_ROW_PREFIX;
use crate::keystore::DataKeys;
use crate::minted::{Minted, RowOf};
use crate::model::{
    DirectoryChange, DirectoryDelete, DirectoryUpsert, StoredEntry,
};
use crate::persistence::Persistence;
use crate::shadow::{AppconfigDelta, Diff, EntryLookup, Walk};

/// One unit waiting for its commit.
struct Waiting {
    work: Work,
    tell: oneshot::Sender<Result<(), Refusal>>,
}

/// The committer of every unit of one process.
pub struct UnitCommits {
    persistence: Weak<Persistence>,
    waiting: Mutex<Vec<Waiting>>,
}

impl UnitCommits {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(persistence: &Arc<Persistence>) -> Arc<UnitCommits> {
        Arc::new(UnitCommits {
            persistence: Arc::downgrade(persistence),
            waiting: Mutex::default(),
        })
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The committer as the units are handed it.
pub struct Commits(pub Arc<UnitCommits>);

impl Committer for Commits {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        let me = self.0.clone();
        Box::pin(async move {
            let (tell, told) = oneshot::channel();
            let Some(persistence) = me.persistence.upgrade() else {
                return Err(Refusal::not_stored("the store has stopped"));
            };
            // Whether somebody may still act is asked of what every node has
            // committed, not of what has reached this one by its next pull.
            // Before the turn, which applying a change takes.
            if !work.provided.is_empty() {
                if let Err(behind) = persistence.caught_up(work.time).await {
                    return Err(Refusal::not_stored(behind.to_string()));
                }
            }
            me.waiting().push(Waiting { work, tell });
            // Whoever has the turn first commits for everybody waiting; the
            // others find their answer there.
            {
                let _turn = persistence.hold_flushes().await;
                let group = std::mem::take(&mut *me.waiting());
                persistence.watched(persistence.commit_units(group)).await;
            }
            told.await.unwrap_or_else(|_| {
                Err(Refusal::not_stored("the commit was abandoned"))
            })
        })
    }
}

/// What one unit's parts come to for the store.
#[derive(Default)]
struct Prepared {
    diff: Diff,
    settings: AppconfigDelta,
    batch: FlushBatch,
}

/// The entries as they will be: what the units settled, by realm and key.
struct AsSettled(HashMap<(String, String), Option<Arc<StoredEntry>>>);

impl EntryLookup for AsSettled {
    fn entry_at(&self, realm: &str, key: &str) -> Option<StoredEntry> {
        self.0
            .get(&(realm.to_string(), key.to_string()))?
            .as_ref()
            .map(|e| StoredEntry::clone(e))
    }
}

type Entries = Staged<StoredEntry>;

fn entries_of(part: &Arc<dyn Part>) -> Option<Arc<Entries>> {
    part.clone().as_any().downcast::<Entries>().ok()
}

/// Several units' prepared parts as one batch.
fn together(units: &[(Waiting, Prepared)]) -> FlushBatch {
    let mut out = FlushBatch {
        refuse_gone: true,
        ..FlushBatch::default()
    };
    let mut change = DirectoryChange::default();
    let mut settings: Option<OverridesPart> = None;
    for (_, one) in units {
        out.upserts.extend(one.batch.upserts.iter().cloned());
        out.deletes.extend(one.batch.deletes.iter().cloned());
        out.keys.extend(one.batch.keys.iter().cloned());
        for u in &one.diff.upserts {
            change.upserts.push(DirectoryUpsert {
                realm: u.realm.clone(),
                key: u.key.clone(),
                entry: u.entry.clone(),
                base: u.base.clone(),
            });
        }
        for d in &one.diff.deletes {
            change.deletes.push(DirectoryDelete {
                realm: d.realm.clone(),
                key: d.key.clone(),
            });
        }
        for realm in &one.diff.touched {
            if !change.touched.contains(realm) {
                change.touched.push(realm.clone());
            }
        }
        if !one.settings.is_empty() {
            let part = settings.get_or_insert_with(OverridesPart::default);
            part.delta.set.extend(one.settings.set.clone());
            part.delta
                .cleared
                .extend(one.settings.cleared.iter().cloned());
        }
    }
    if !change.touched.is_empty() {
        out.directory = Some(change);
    }
    out.overrides = settings;
    out
}

impl Persistence {
    /// Commits every unit of a group. Holds the flushes off.
    async fn commit_units(&self, mut waiting: Vec<Waiting>) {
        while !waiting.is_empty() {
            let Some(driver) = self.driver_writing() else {
                for one in waiting {
                    let done = one.work.check();
                    if done.is_ok() {
                        self.publish_unit(&one.work);
                    }
                    tell(one.tell, done);
                }
                return;
            };
            // A realm this process defined and has not stored: its row goes
            // before its entries, and a realm is nobody's unit.
            if self.realms_owed() {
                if let Err(e) = self.flush_held().await {
                    tracing::debug!(
                        "units: the flush of the realms failed: {}",
                        e
                    );
                }
            }
            let minted = self.minted();
            self.flush_waits_for("the turn of the minted rows");
            let _turn = match minted.as_ref() {
                Some(m) => Some(m.turn().await),
                None => None,
            };
            // A hierarchy written behind, or heard of, is not taken in
            // between this commit and its place in what is held.
            let sets = self.key_sets().filter(|sets| sets.durable());
            let _authorities = match &sets {
                Some(sets) => {
                    self.flush_waits_for("the certificate authorities' turn");
                    Some(sets.authority_turn().await)
                }
                None => None,
            };
            let keys = self.data_keys();
            let mut written: HashSet<(usize, String)> = HashSet::new();
            let mut group: Vec<(Waiting, Prepared)> = Vec::new();
            let mut next: Vec<Waiting> = Vec::new();
            for one in waiting {
                let asks = |at: &(usize, String)| written.contains(at);
                if one.work.provided.iter().any(|(at, _)| asks(at))
                    || one.work.parts.iter().any(|p| {
                        let mut all = p.touched().into_iter();
                        all.any(|k| asks(&(p.over(), k)))
                    })
                {
                    next.push(one);
                    continue;
                }
                match self.prepare(&one.work, minted.as_deref(), &keys) {
                    Ok(ready) => {
                        for p in &one.work.parts {
                            written.extend(
                                p.written().into_iter().map(|k| (p.over(), k)),
                            );
                        }
                        group.push((one, ready));
                    }
                    Err(refusal) => tell(one.tell, Err(refusal)),
                }
            }
            let store = Store::new(driver);
            self.commit_group(&store, group, minted.as_deref(), &keys)
                .await;
            waiting = next;
        }
    }

    async fn commit_group(
        &self,
        store: &Store,
        group: Vec<(Waiting, Prepared)>,
        minted: Option<&Minted>,
        keys: &Arc<DataKeys>,
    ) {
        let mut batches = vec![group];
        while let Some(group) = batches.pop() {
            if group.is_empty() {
                continue;
            }
            let mut batch = together(&group);
            self.whole_files(&group, &mut batch);
            let fate = if batch.is_empty() {
                Fate::Stored(FlushAnswer::default())
            } else {
                // Nothing is stored before the keys it was sealed under, and
                // a whole file has what others sealed as well. The one place
                // a unit's secret settings are sealed: what is published and
                // what the shadow compares are not.
                self.flush_waits_for("the data keys to be stored");
                let mut ready = keys.settle().await;
                // A hierarchy is merged inside the transaction with one that
                // another node sealed, and a key is not waited for there.
                if ready.is_ok() && !batch.keys.is_empty() {
                    ready = keys.load(false).await.map(|_| ());
                }
                let sealed = match ready {
                    Ok(()) => self.seal_settings(&mut batch).await,
                    Err(why) => Err(why),
                };
                self.flush_waits_for("the store to take the transaction");
                match sealed {
                    Ok(()) => store.commit(batch, Poison::Refuse).await,
                    Err(why) => Fate::NotStored(StoreError::new(why)),
                }
            };
            match fate {
                // `Poison::Refuse` leaves nothing out, so `Partly` holds
                // nothing dropped.
                Fate::Stored(answer) | Fate::Partly(answer, _) => {
                    self.stored(group, answer, minted, keys);
                }
                Fate::Refused(e) if group.len() == 1 => {
                    for (one, _) in group {
                        tell(
                            one.tell,
                            Err(Refusal::permanent(e.message.clone())),
                        );
                    }
                }
                Fate::Refused(_) => {
                    // One of them holds what the store never can. In the
                    // order they came, each with nobody else's.
                    batches
                        .extend(group.into_iter().rev().map(|one| vec![one]));
                }
                Fate::NotStored(e) => {
                    for (one, _) in group {
                        tell(
                            one.tell,
                            Err(Refusal::not_stored(e.message.clone())),
                        );
                    }
                }
                Fate::InDoubt(e) => {
                    self.write_back_over(&group, minted);
                    for (one, _) in group {
                        tell(
                            one.tell,
                            Err(Refusal::not_stored(e.message.clone())),
                        );
                    }
                }
            }
        }
    }

    /// Step 1, and what the settled rows come to for the store.
    fn prepare(
        &self,
        work: &Work,
        minted: Option<&Minted>,
        keys: &Arc<DataKeys>,
    ) -> Result<Prepared, Refusal> {
        work.check()?;
        let mut out = Prepared::default();
        for part in &work.parts {
            let realm = &part.place().realm;
            if !realm.is_empty()
                && realm != DEFAULT_ID
                && !part.written().is_empty()
                && self.lifecycle().registry().get(realm).is_none()
            {
                return Err(Refusal::not_stored(format!(
                    "the realm \"{}\" was removed while the operation ran",
                    realm
                )));
            }
            match part.place().kind {
                Kind::Setting => self.prepare_settings(part, &mut out),
                Kind::Directory => self.prepare_entries(part, &mut out),
                Kind::Store if part.place().store == STORE => {
                    self.prepare_authorities(part, &mut out)?;
                }
                Kind::Store => {
                    if let Some(m) = minted.filter(|m| m.seals(keys)) {
                        prepare_rows(m, keys, part, &mut out)?;
                    }
                }
            }
        }
        Ok(out)
    }

    /// The hierarchies an operation issued or revoked in, each a key row of
    /// the same transaction. Where key material is not kept they are only
    /// published.
    fn prepare_authorities(
        &self,
        part: &Arc<dyn Part>,
        out: &mut Prepared,
    ) -> Result<(), Refusal> {
        let sets = self.key_sets().filter(|sets| sets.durable());
        let Some((sets, rows)) = sets.zip(hierarchies_of(part)) else {
            return Ok(());
        };
        for scope in part.written() {
            let Ok(Some(held)) = rows.settled_row(&scope) else {
                continue;
            };
            let row = sets
                .authority_write(&scope, &held, true)
                .map_err(Refusal::not_stored)?;
            out.batch.keys.push(row);
        }
        Ok(())
    }

    /// What the store holds of a hierarchy now is what is published.
    fn authorities_stored(
        &self,
        group: &[(Waiting, Prepared)],
        said: Vec<KeyAnswer>,
    ) {
        let Some(sets) = self.key_sets() else {
            return;
        };
        let written = group.iter().flat_map(|(one, ready)| {
            ready.batch.keys.iter().map(move |row| (one, row))
        });
        for ((one, row), said) in written.zip(said) {
            let scope = row.realm.strip_prefix(PKI_ROW_PREFIX);
            let (Some(scope), Ok(Some(cipher))) = (scope, said) else {
                continue;
            };
            match sets.authority_stored(scope, cipher) {
                Ok(held) => {
                    let held = Arc::new(held);
                    for part in &one.work.parts {
                        if let Some(rows) = hierarchies_of(part) {
                            rows.decided_row(scope, Some(held.clone()));
                        }
                    }
                }
                // What the unit settled is published, over an older base:
                // the next write of the row is merged.
                Err(why) => tracing::error!("keystore: {why}"),
            }
        }
    }

    fn prepare_settings(&self, part: &Arc<dyn Part>, out: &mut Prepared) {
        if !self.persists_appconfig() {
            return;
        }
        let stored = self.shadow().appconfig();
        for key in part.written() {
            match part.settled(&key) {
                Ok(Some(v)) if stored.get(&key) != Some(&v) => {
                    out.settings.set.insert(key, v);
                }
                Ok(None) if stored.contains_key(&key) => {
                    out.settings.cleared.push(key);
                }
                _ => {}
            }
        }
    }

    fn prepare_entries(&self, part: &Arc<dyn Part>, out: &mut Prepared) {
        let Some(entries) = entries_of(part) else {
            return;
        };
        let realm = part.place().realm.clone();
        let mut wanted = Vec::new();
        let mut settled = HashMap::new();
        for key in part.written() {
            if let Ok(row) = entries.settled_row(&key) {
                settled.insert((realm.clone(), key.clone()), row);
                wanted.push(key);
            }
        }
        let mut diff = self.shadow().diff(
            &Walk::Keys {
                realms: &[realm],
                wanted: &wanted,
                lookup: &AsSettled(settled),
            },
            &[],
        );
        out.diff.upserts.append(&mut diff.upserts);
        out.diff.deletes.append(&mut diff.deletes);
        for realm in diff.touched {
            if !out.diff.touched.contains(&realm) {
                out.diff.touched.push(realm);
            }
        }
    }

    /// A driver that rewrites a file whole is handed it whole: what is held
    /// with these units' rows over it.
    fn whole_files(
        &self,
        group: &[(Waiting, Prepared)],
        batch: &mut FlushBatch,
    ) {
        if !self.writes_files() {
            return;
        }
        let parts = || group.iter().flat_map(|(one, _)| one.work.parts.iter());
        if let Some(change) = batch.directory.as_mut() {
            for realm in change.touched.clone() {
                let mut all: IndexMap<String, StoredEntry> =
                    self.directory().realm_entries(&realm);
                for part in parts().filter(|p| {
                    p.place().kind == Kind::Directory
                        && p.place().realm == realm
                }) {
                    let Some(entries) = entries_of(part) else {
                        continue;
                    };
                    for key in part.written() {
                        match entries.settled_row(&key) {
                            Ok(Some(e)) => {
                                all.insert(key, StoredEntry::clone(&e));
                            }
                            Ok(None) => {
                                all.shift_remove(&key);
                            }
                            Err(_) => {}
                        }
                    }
                }
                change.all.insert(realm, all.into_values().collect());
            }
        }
        if let Some(part) = batch.overrides.as_mut() {
            let mut live: Map<String, Json> =
                self.settings().runtime_overrides();
            for key in &part.delta.cleared {
                live.shift_remove(key);
            }
            live.extend(part.delta.set.clone());
            part.live = self.shadow().with_refused("", &live);
        }
    }

    /// COMMIT answered: what the store decided instead of a unit's row is
    /// taken, the shadow says what is stored, and each unit is published.
    fn stored(
        &self,
        group: Vec<(Waiting, Prepared)>,
        answer: FlushAnswer,
        minted: Option<&Minted>,
        keys: &DataKeys,
    ) {
        let part_of = |kind: Kind, store: &str, realm: &str, key: &str| {
            group
                .iter()
                .flat_map(|(one, _)| one.work.parts.iter())
                .find(|p| {
                    let at = p.place();
                    at.kind == kind
                        && at.store == store
                        && at.realm == realm
                        && p.written().iter().any(|k| k == key)
                })
        };
        let take = |part: Option<&Arc<dyn Part>>, key: &str, row| {
            let taken = part.map(|p| p.decided(key, row));
            if let Some(Err(e)) = taken {
                tracing::debug!(
                    "units: what the store decided for a row was not taken: {}",
                    e
                );
            }
        };
        self.authorities_stored(&group, answer.keys);
        if let Some(m) = minted {
            for (handle, realm, key) in &answer.minted.refused {
                take(part_of(Kind::Store, handle, realm, key), key, None);
            }
            for (handle, realm, key, body) in &answer.minted.merged {
                if let Some(row) = m.opened(keys, body) {
                    let part = part_of(Kind::Store, handle, realm, key);
                    take(part, key, Some(row));
                }
            }
        }
        {
            let mut shadow = self.shadow();
            for (_, one) in &group {
                shadow.advance(&one.diff);
                shadow.advance_appconfig(&one.settings);
            }
            for one in &answer.outcomes {
                match &one.entry {
                    Some(e) => shadow.set_entry(
                        &one.realm,
                        &one.key,
                        crate::merge::entry_json(e).to_string(),
                    ),
                    None => shadow.forget_entry(&one.realm, &one.key),
                }
            }
        }
        for one in answer.outcomes {
            let part = part_of(
                Kind::Directory,
                crate::live_directory::STORE,
                &one.realm,
                &one.key,
            );
            if let Some(entries) = part.and_then(entries_of) {
                entries.decided_row(&one.key, one.entry.map(Arc::new));
            }
        }
        for (one, ready) in group {
            self.publish_unit(&one.work);
            if let Some(m) = minted {
                m.count_stored(
                    ready.batch.upserts.len(),
                    ready.batch.deletes.len(),
                );
            }
            self.count_write();
            tell(one.tell, Ok(()));
        }
    }

    /// Step 3. A key somebody outside every unit wrote since the check is
    /// marked, and the next flush writes what the two came to.
    fn publish_unit(&self, work: &Work) {
        let late = publish(&work.publication, &work.parts);
        for (i, key) in &late {
            match work.parts.get(*i).map(|p| p.place().kind) {
                Some(Kind::Directory) => self.directory_changed(Some(key)),
                Some(Kind::Setting) => self.config_changed(None),
                Some(Kind::Store) | None => {}
            }
        }
        tell_overtaken(work, &late);
    }

    /// Whether these were stored cannot be told, and their units are told
    /// they were not: the shadow says they were, so that what is held here
    /// is a change, and each key is marked.
    fn write_back_over(
        &self,
        group: &[(Waiting, Prepared)],
        minted: Option<&Minted>,
    ) {
        for (_, one) in group {
            {
                let mut shadow = self.shadow();
                shadow.advance(&one.diff);
                shadow.advance_appconfig(&one.settings);
            }
            let entries = one.diff.upserts.iter().map(|u| &u.key);
            for key in entries.chain(one.diff.deletes.iter().map(|d| &d.key)) {
                self.directory_changed(Some(key));
            }
            if !one.settings.is_empty() {
                self.config_changed(None);
            }
            if let Some(m) = minted {
                let rows = one.batch.upserts.iter();
                for row in rows.chain(one.batch.deletes.iter()) {
                    m.note(&row.handle, &row.realm, Some(&row.journal_key));
                }
            }
        }
    }
}

fn prepare_rows(
    minted: &Minted,
    keys: &Arc<DataKeys>,
    part: &Arc<dyn Part>,
    out: &mut Prepared,
) -> Result<(), Refusal> {
    let at = part.place();
    let Some(handle) = minted.declared(&at.store) else {
        // A store that is not persisted: checked and published, not stored.
        return Ok(());
    };
    for key in part.written() {
        let Ok(value) = part.settled(&key) else {
            continue;
        };
        match minted.row_of(keys, &handle, &at.realm, &key, value) {
            RowOf::Upsert(row) => out.batch.upserts.push(*row),
            RowOf::Delete(row) => out.batch.deletes.push(*row),
            RowOf::Nul => {
                return Err(Refusal::permanent(format!(
                    "a key of \"{}\" holds a NUL character",
                    at.store
                )))
            }
            RowOf::Unsealed => {
                return Err(Refusal::not_stored(format!(
                    "a row of \"{}\" could not be sealed",
                    at.store
                )))
            }
        }
    }
    Ok(())
}

fn tell(to: oneshot::Sender<Result<(), Refusal>>, what: Result<(), Refusal>) {
    // The unit's own task waits for it whatever became of the request; it
    // is gone only when the runtime is stopping.
    if to.send(what).is_err() {
        tracing::debug!("units: nobody waited for the end of a commit.");
    }
}
