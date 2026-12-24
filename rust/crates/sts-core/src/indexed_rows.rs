// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ROWS FOUND BY WHAT THEY HOLD (Node's `indexBy` and `lookup()`): a
//! [`RealmMap`] whose rows are also filed under the values a function names
//! of each, so that a request that asks for the rows of one owner costs the
//! rows of that owner, however many others there are.
//!
//! **WHAT IS FILED IS A HINT AND THE ROW DECIDES.** A lookup reads every row
//! it finds filed and answers the ones that are under the value as they are
//! now, the caller's own unit included. So a filing too many costs a read,
//! and only one too few would be wrong:
//!
//! * a row is filed before it is written, so that it is found as soon as its
//!   unit is committed, and once more after that;
//! * a filing is taken out only where a unit has ended, or outside one, and
//!   the COMMITTED row is not under the value; and only the filing that was
//!   looked at: one made since stays;
//! * a unit's own rows are looked at whether they are filed or not;
//! * a row another process wrote, or a start read back, is filed as it is
//!   applied.
//!
//! The index's lock is never held while a row is read: a row that arrives is
//! filed the other way round.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::realm;
use crate::realm_lifecycle::RealmLifecycle;
use crate::realm_store::{
    partition_id, RealmMap, RealmView, Reconcile, StoreHandles, StoreSpec,
};
use crate::unit;

/// What a row is filed under. It is asked at every write and every lookup.
pub type FiledUnder<V> = Arc<dyn Fn(&V) -> Vec<String> + Send + Sync>;

/// Which filing it is, and where the row was filed first.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Filing {
    first: u64,
    this: u64,
}

/// The keys filed under each value of one realm.
type Filed = HashMap<String, HashMap<String, Filing>>;

struct Index<V> {
    under: FiledUnder<V>,
    // realm: forgotten with it (`on_remove`).
    filed: Mutex<HashMap<String, Filed>>,
    count: AtomicU64,
}

impl<V> Index<V> {
    fn filed(&self) -> MutexGuard<'_, HashMap<String, Filed>> {
        self.filed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn file(&self, realm: &str, key: &str, under: &[String]) {
        if under.is_empty() {
            return;
        }
        let this = self.count.fetch_add(1, Ordering::Relaxed);
        let mut all = self.filed();
        let here = all.entry(realm.to_string()).or_default();
        for value in under {
            here.entry(value.clone())
                .or_default()
                .entry(key.to_string())
                .and_modify(|held| held.this = this)
                .or_insert(Filing { first: this, this });
        }
    }

    fn found(&self, realm: &str, value: &str) -> Vec<String> {
        let all = self.filed();
        let here = all.get(realm).and_then(|here| here.get(value));
        let mut found: Vec<_> = here
            .into_iter()
            .flatten()
            .map(|(key, filing)| (key.clone(), *filing))
            .collect();
        drop(all);
        found.sort_by_key(|(_, filing)| filing.first);
        found.into_iter().map(|(key, _)| key).collect()
    }

    /// Takes a key out from under a value; with `only`, no filing but that.
    fn unfile(
        &self,
        realm: &str,
        value: &str,
        key: &str,
        only: Option<Filing>,
    ) {
        let mut all = self.filed();
        let Some(here) = all.get_mut(realm) else {
            return;
        };
        let Some(keys) = here.get_mut(value) else {
            return;
        };
        if only.is_none_or(|one| keys.get(key) == Some(&one)) {
            keys.remove(key);
        }
        if keys.is_empty() {
            here.remove(value);
        }
    }

    fn filing(&self, realm: &str, value: &str, key: &str) -> Option<Filing> {
        let all = self.filed();
        all.get(realm)?.get(value)?.get(key).copied()
    }
}

/// Files what another process wrote or a start read back, under the row's
/// own lock.
impl<V: Send + Sync> Reconcile<V> for Index<V> {
    fn restore(
        &self,
        key: &str,
        incoming: V,
        held: Option<&V>,
        realm: &str,
    ) -> Result<Option<V>, String> {
        let now = (self.under)(&incoming);
        for value in held.map(|held| (self.under)(held)).unwrap_or_default() {
            if !now.contains(&value) {
                self.unfile(realm, &value, key, None);
            }
        }
        self.file(realm, key, &now);
        Ok(Some(incoming))
    }

    fn remove(
        &self,
        key: &str,
        held: Option<&V>,
        realm: &str,
    ) -> Result<bool, String> {
        for value in held.map(|held| (self.under)(held)).unwrap_or_default() {
            self.unfile(realm, &value, key, None);
        }
        Ok(true)
    }
}

/// A map per trust realm whose rows are found by what they hold.
pub struct IndexedMap<V> {
    rows: RealmMap<V>,
    index: Arc<Index<V>>,
}

impl<V> IndexedMap<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    /// Declares one, purged when a realm is removed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        spec: StoreSpec,
        under: FiledUnder<V>,
    ) -> IndexedMap<V> {
        let index = Arc::new(Index {
            under,
            filed: Mutex::default(),
            count: AtomicU64::new(0),
        });
        let rows = RealmMap::with_reconcile(
            lifecycle,
            handles,
            spec,
            Some(index.clone()),
        );
        let gone = Arc::downgrade(&index);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(index) = gone.upgrade() {
                index.filed().remove(partition_id(id));
            }
        }));
        IndexedMap { rows, index }
    }

    // Hot path (a store's own operations): no span.
    fn here(&self) -> RealmView<V> {
        self.rows.in_realm(&realm::current_id())
    }

    // Hot path (a store's own operations): no span.
    pub fn get(&self, key: &str) -> Option<V> {
        self.rows.get(key)
    }

    /// Writes a row and files it.
    // Hot path (a store's own operations): no span.
    pub fn set(&self, key: &str, value: V) {
        let here = self.here();
        let now = (self.index.under)(&value);
        let mut was = here.get(key).map(|row| (self.index.under)(&row));
        if let Some(was) = &mut was {
            was.retain(|value| !now.contains(value));
        }
        self.index.file(here.realm(), key, &now);
        here.set(key, value);
        let (index, realm) = (self.index.clone(), here.realm().to_string());
        let (named, again) = (key.to_string(), now.clone());
        unit::after_commit(move || index.file(&realm, &named, &again));
        // One that is put back is filed for nothing, and one that moved is
        // still filed where it was.
        self.settle(key, now, true);
        self.settle(key, was.unwrap_or_default(), false);
    }

    /// Whether there was one.
    // Hot path (a store's own operations): no span.
    pub fn delete(&self, key: &str) -> bool {
        let here = self.here();
        let was = here.get(key).map(|row| (self.index.under)(&row));
        let gone = here.delete(key);
        self.settle(key, was.unwrap_or_default(), false);
        gone
    }

    // Looks at a row's filings again once the unit has ended: put back, or
    // committed. Outside a unit nothing is put back.
    fn settle(&self, key: &str, under: Vec<String>, put_back: bool) {
        if under.is_empty() {
            return;
        }
        let (index, here) = (self.index.clone(), self.here());
        let key = key.to_string();
        let look = move || tidy(&index, &here, &key, &under);
        if put_back {
            unit::compensate(move || async move {
                look();
                Ok(())
            });
        } else {
            unit::after_commit(look);
        }
    }

    /// `lookup()`: the rows filed under a value, as the caller sees them
    /// now, the one filed first being the first.
    // Hot path (a store's own operations): no span.
    pub fn under(&self, value: &str) -> Vec<(String, V)> {
        let here = self.here();
        let is_under =
            |row: &V| (self.index.under)(row).iter().any(|one| one == value);
        let filed = self.index.found(here.realm(), value);
        let mut out: Vec<(String, V)> = filed
            .into_iter()
            .filter_map(|key| here.get(&key).map(|row| (key, row)))
            .filter(|(_, row)| is_under(row))
            .collect();
        for (key, row) in here.written() {
            if is_under(&row) && !out.iter().any(|(held, _)| *held == key) {
                out.push((key, row));
            }
        }
        out
    }

    /// [`RealmView::pick`]: every row there is is looked at, so it is for a
    /// page that lists them all and for no other request.
    // Hot path (a store's own operations): no span.
    pub fn pick(
        &self,
        wanted: impl FnMut(&str, &V) -> bool,
    ) -> Vec<(String, V)> {
        self.here().pick(wanted)
    }

    /// [`RealmView::retain`], in the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retain(&self, mut keep: impl FnMut(&str, &V) -> bool) -> usize {
        let here = self.here();
        let mut gone = Vec::new();
        let count = here.retain(|key, row| {
            let keeps = keep(key, row);
            if !keeps {
                gone.push((key.to_string(), (self.index.under)(row)));
            }
            keeps
        });
        for (key, under) in gone {
            tidy(&self.index, &here, &key, &under);
        }
        count
    }
}

/// Takes out the filings of a row that the committed row does not have.
fn tidy<V>(index: &Index<V>, here: &RealmView<V>, key: &str, under: &[String])
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    for value in under {
        // Before the row is read, so that one written since is filed anew.
        let Some(filing) = index.filing(here.realm(), value, key) else {
            continue;
        };
        let row = here.committed(key);
        let held = row.is_some_and(|row| (index.under)(&row).contains(value));
        if !held {
            index.unfile(here.realm(), value, key, Some(filing));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test
mod tests {
    use serde_json::{json, Map, Value as Json};

    use super::*;
    use crate::mode::Mode;
    use crate::realm::{RealmRegistry, SettingsEnvironment};
    use crate::settings::Settings;
    use crate::unit::{Ended, Units};

    struct World {
        life: Arc<RealmLifecycle>,
        handles: Arc<StoreHandles>,
        units: Arc<Units>,
        rows: Arc<IndexedMap<Json>>,
    }

    fn world(units: bool) -> World {
        let config = json!({ "persistence": { "atomicUnits": units } });
        let settings = Arc::new(Settings::new(config, HashMap::new()));
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            SettingsEnvironment::new(settings.clone(), Vec::new()),
        )));
        let mode = Arc::new(Mode::new(settings.clone()));
        let life = RealmLifecycle::new(registry, settings.clone(), mode);
        life.create("acme", "", "", "", &Map::new(), false).unwrap();
        let handles = StoreHandles::new();
        let under = |row: &Json| {
            let all = row["of"].as_array().into_iter().flatten();
            all.filter_map(Json::as_str).map(str::to_string).collect()
        };
        let rows = Arc::new(IndexedMap::new(
            &life,
            &handles,
            StoreSpec::persisted("t.indexed"),
            Arc::new(under),
        ));
        let units = Units::new(settings);
        World {
            life,
            handles,
            units,
            rows,
        }
    }

    impl World {
        fn keys(&self, value: &str) -> Vec<String> {
            keys(&self.rows, value)
        }

        /// How many keys are filed under a value, right or not.
        fn filed(&self, value: &str) -> usize {
            self.rows.index.found("default", value).len()
        }
    }

    fn keys(rows: &IndexedMap<Json>, value: &str) -> Vec<String> {
        rows.under(value).into_iter().map(|(key, _)| key).collect()
    }

    fn of(values: &[&str]) -> Json {
        json!({ "of": values })
    }

    #[test]
    fn a_row_is_found_under_what_it_holds_now() {
        let w = world(true);
        w.rows.set("1", of(&["ann", "bob"]));
        w.rows.set("2", of(&["ann"]));
        assert_eq!(w.keys("ann"), ["1", "2"]);
        w.rows.set("1", of(&["bob", "cid"]));
        assert_eq!(w.keys("ann"), ["2"]);
        assert_eq!(
            (w.keys("bob"), w.keys("cid")),
            (vec!["1".into()], vec!["1".into()])
        );
        assert!(w.rows.delete("1"));
        assert!(w.keys("bob").is_empty());
        assert_eq!(w.rows.retain(|key, _| key != "2"), 1);
        assert!(w.keys("ann").is_empty());
        let left: usize =
            ["ann", "bob", "cid"].iter().map(|v| w.filed(v)).sum();
        assert_eq!(left, 0, "nothing stays filed for a row that is gone");
    }

    #[test]
    fn a_row_another_process_wrote_is_filed_as_it_is_applied() {
        let w = world(true);
        let access = w.handles.handle_for("t.indexed").unwrap().access.clone();
        access.restore("", "1", of(&["ann"]));
        assert_eq!(w.keys("ann"), ["1"]);
        access.restore("", "1", of(&["bob"]));
        assert_eq!((w.filed("ann"), w.keys("bob")), (0, vec!["1".into()]));
        access.remove("", "1");
        assert_eq!((w.filed("bob"), w.keys("bob").len()), (0, 0));
        // A realm's rows are found in it alone, and go with it.
        access.restore("acme", "2", of(&["ann"]));
        assert!(w.keys("ann").is_empty());
        assert_eq!(w.rows.index.found("acme", "ann"), ["2"]);
        w.life.remove("acme").unwrap();
        assert!(w.rows.index.found("acme", "ann").is_empty());
    }

    #[tokio::test]
    async fn a_unit_finds_its_own_rows_and_others_find_them_once_committed() {
        let w = world(true);
        w.rows.set("old", of(&["ann"]));
        let (rows, others) = (w.rows.clone(), w.rows.clone());
        let ended = w
            .units
            .run(
                "write",
                async move {
                    rows.set("new", of(&["ann"]));
                    rows.set("old", of(&["bob"]));
                    assert_eq!(keys(&rows, "ann"), ["new"]);
                    assert_eq!(keys(&rows, "bob"), ["old"]);
                    let seen = tokio::spawn(async move {
                        (keys(&others, "ann"), keys(&others, "bob"))
                    });
                    seen.await.unwrap()
                },
                |_| true,
            )
            .await;
        let Ended::Committed(seen) = ended else {
            panic!("it was not committed");
        };
        assert_eq!(seen, (vec!["old".to_string()], vec![]));
        assert_eq!(w.keys("ann"), ["new"]);
        assert_eq!(w.keys("bob"), ["old"]);
        assert_eq!((w.filed("ann"), w.filed("bob")), (1, 1));
    }

    #[tokio::test]
    async fn a_unit_that_is_undone_leaves_every_row_found_where_it_was() {
        let w = world(true);
        w.rows.set("1", of(&["ann"]));
        w.rows.set("2", of(&["ann"]));
        let rows = w.rows.clone();
        let ended = w
            .units
            .run(
                "fail",
                async move {
                    rows.set("1", of(&["bob"]));
                    rows.delete("2");
                    rows.set("3", of(&["ann"]));
                    assert_eq!(keys(&rows, "ann"), ["3"]);
                },
                |_| false,
            )
            .await;
        assert!(matches!(ended, Ended::RolledBack(_)));
        assert_eq!(w.keys("ann"), ["1", "2"]);
        assert!(w.keys("bob").is_empty());
        assert_eq!((w.filed("ann"), w.filed("bob")), (2, 0));
    }

    /// With units off each write stands at once, and is found at once.
    #[tokio::test]
    async fn without_units_a_write_is_found_at_once() {
        let w = world(false);
        let rows = w.rows.clone();
        w.units
            .run(
                "fail",
                async move {
                    rows.set("1", of(&["ann"]));
                    rows.set("1", of(&["bob"]));
                },
                |_| false,
            )
            .await;
        assert_eq!((w.keys("ann").len(), w.keys("bob").len()), (0, 1));
        assert_eq!((w.filed("ann"), w.filed("bob")), (0, 1));
    }

    /// Many writers of the same rows: none is lost to a lookup, and nothing
    /// is left filed for a row that is not there.
    #[test]
    fn writers_at_once_lose_no_row() {
        let w = world(true);
        std::thread::scope(|all| {
            for worker in 0..8 {
                let rows = w.rows.clone();
                all.spawn(move || {
                    for n in 0..100 {
                        let key = format!("{}", (worker + n) % 16);
                        match n % 3 {
                            0 => rows.set(&key, of(&["ann"])),
                            1 => rows.set(&key, of(&["bob"])),
                            _ => {
                                rows.delete(&key);
                            }
                        }
                        let mine = format!("mine-{worker}-{n}");
                        rows.set(&mine, of(&["all"]));
                        assert!(keys(&rows, "all").contains(&mine));
                    }
                });
            }
        });
        assert_eq!(w.keys("all").len(), 8 * 100);
        for value in ["ann", "bob"] {
            let held = w.rows.pick(|_, row| row["of"][0] == value);
            assert_eq!(w.keys(value).len(), held.len());
        }
    }
}
