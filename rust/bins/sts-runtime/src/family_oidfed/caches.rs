// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a realm resolved, and what it collected beneath itself, for as long
//! as it holds: two caches of this process, each a list per realm that is
//! bounded where it is written.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use sts_cache::{digest_key, Counter, Descriptor, Row, Scope};
use sts_core::settings::Settings;
use sts_oidfed::entity_collection::Collected;
use sts_oidfed::resolving::Resolution;

/// `MAX_COLLECTIONS`.
const COLLECTIONS: usize = 8;

struct Kept<T> {
    key: String,
    value: T,
    until_ms: f64,
    /// The state of the realm's register it was made under.
    generation: String,
}

/// Bounded lists of what is kept, by realm, the oldest first.
struct Lists<T> {
    // realm: forgotten with it, and what is kept later is of a generation
    // that no realm made again has.
    realms: Mutex<HashMap<String, Vec<Kept<T>>>>,
    counter: OnceLock<Counter>,
}

impl<T> Default for Lists<T> {
    fn default() -> Lists<T> {
        Lists {
            realms: Mutex::default(),
            counter: OnceLock::new(),
        }
    }
}

impl<T: Clone> Lists<T> {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Vec<Kept<T>>>> {
        self.realms.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(
        &self,
        realm: &str,
        key: &str,
        generation: &str,
        now_ms: f64,
    ) -> Option<T> {
        let all = self.all();
        let found = all.get(realm).into_iter().flatten().find(|one| {
            one.key == key
                && one.until_ms > now_ms
                && one.generation == generation
        });
        if let Some(counter) = self.counter.get() {
            if found.is_some() {
                counter.hit();
            } else {
                counter.miss();
            }
        }
        found.map(|one| one.value.clone())
    }

    fn put(&self, realm: &str, one: Kept<T>, most: usize) {
        let mut all = self.all();
        let held = all.entry(realm.to_string()).or_default();
        held.retain(|other| other.key != one.key);
        while held.len() >= most.max(1) {
            held.remove(0);
        }
        held.push(one);
    }

    fn retain(&self, realm: &str, keep: impl Fn(&str) -> bool) {
        if let Some(held) = self.all().get_mut(realm) {
            held.retain(|one| keep(&one.key));
        }
    }

    fn drop_realm(&self, realm: &str) {
        self.all().remove(realm);
    }

    fn rows(&self, now: i64) -> Vec<Row> {
        let all = self.all();
        let rows = all.iter().flat_map(|(realm, held)| {
            held.iter().map(move |one| {
                Row::timed(
                    Some(realm.clone()),
                    digest_key(&one.key),
                    Some(one.until_ms as i64),
                    now,
                )
            })
        });
        rows.collect()
    }

    fn eject(&self, now: i64) -> usize {
        let mut gone = 0;
        self.all().retain(|_, held| {
            let before = held.len();
            held.retain(|one| one.until_ms > now as f64);
            gone += before - held.len();
            !held.is_empty()
        });
        gone
    }
}

/// `oidfed.resolutions`.
pub struct Resolutions {
    lists: Lists<Arc<Resolution>>,
    settings: Arc<Settings>,
}

/// `oidfed.collections`.
pub struct Collections {
    lists: Lists<Collected>,
}

/// The two caches.
pub struct Caches {
    pub resolutions: Arc<Resolutions>,
    pub collections: Arc<Collections>,
}

impl Caches {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(
        settings: &Arc<Settings>,
        with: &sts_cache::CacheRegistry,
    ) -> Caches {
        let resolutions = Arc::new(Resolutions {
            lists: Lists::default(),
            settings: settings.clone(),
        });
        let collections = Arc::new(Collections {
            lists: Lists::default(),
        });
        let first = [
            resolutions
                .lists
                .counter
                .set(with.register(resolutions.clone())),
            collections
                .lists
                .counter
                .set(with.register(collections.clone())),
        ];
        if first.iter().any(Result::is_err) {
            tracing::error!("oidfed: its caches were registered twice.");
        }
        Caches {
            resolutions,
            collections,
        }
    }

    /// A realm is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn drop_realm(&self, realm: &str) {
        self.resolutions.lists.drop_realm(realm);
        self.collections.lists.drop_realm(realm);
    }
}

impl Resolutions {
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn get(
        &self,
        realm: &str,
        key: &str,
        generation: &str,
        now_ms: f64,
    ) -> Option<Arc<Resolution>> {
        self.lists.get(realm, key, generation, now_ms)
    }

    #[tracing::instrument(level = "debug", skip(self, value))]
    pub fn keep(
        &self,
        realm: &str,
        key: &str,
        value: Arc<Resolution>,
        until_ms: f64,
        generation: &str,
    ) {
        let one = Kept {
            key: key.to_string(),
            value,
            until_ms,
            generation: generation.to_string(),
        };
        self.lists.put(realm, one, self.max_entries());
    }

    /// Lets go of what is kept about one entity, or of everything.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, realm: &str, entity_id: Option<&str>) {
        let start = entity_id.map(|id| format!("{id} "));
        self.lists.retain(realm, |key| {
            start.as_ref().is_some_and(|start| !key.starts_with(start))
        });
    }

    /// Every one kept, for the realm's page.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn all(&self, realm: &str) -> Vec<Arc<Resolution>> {
        let all = self.lists.all();
        let held = all.get(realm).into_iter().flatten();
        held.map(|one| one.value.clone()).collect()
    }
}

impl Collections {
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn get(
        &self,
        realm: &str,
        key: &str,
        now_ms: f64,
    ) -> Option<Collected> {
        self.lists.get(realm, key, "", now_ms)
    }

    #[tracing::instrument(level = "debug", skip(self, value))]
    pub fn keep(
        &self,
        realm: &str,
        key: String,
        value: Collected,
        until_ms: f64,
    ) {
        let one = Kept {
            key,
            value,
            until_ms,
            generation: String::new(),
        };
        self.lists.put(realm, one, COLLECTIONS);
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn clear(&self, realm: &str) {
        self.lists.drop_realm(realm);
    }
}

impl Descriptor for Resolutions {
    fn name(&self) -> &str {
        "oidfed.resolutions"
    }
    fn title(&self) -> &str {
        "OpenID Federation resolutions"
    }
    fn description(&self) -> &str {
        "Trust Chains this realm resolved \u{2014} by an administrator's \
         act, or in process for its own realms \u{2014} with the resolved \
         metadata and the verified Trust Marks, so the resolve endpoint can \
         answer without walking the federation for an unauthenticated caller \
         (18.1)."
    }
    fn owner(&self) -> &str {
        "oidfed/oidfed.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn max_entries(&self) -> usize {
        let most = self.settings.value_of("oidfed.resolveCacheMax").as_int();
        usize::try_from(most).unwrap_or(1).max(1)
    }
    fn bound(&self) -> String {
        "Enforced: oidfed.resolveCacheMax per realm, the oldest evicted \
         first."
            .to_string()
    }
    fn lifetime(&self) -> String {
        "Until the chain expires (its least exp, 10.4), and at most \
         oidfed.resolveCacheS."
            .to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        Ok(self.lists.rows(now))
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        Ok(self.lists.eject(now))
    }
}

impl Descriptor for Collections {
    fn name(&self) -> &str {
        "oidfed.collections"
    }
    fn title(&self) -> &str {
        "OpenID Federation collections, made in process"
    }
    fn description(&self) -> &str {
        "The Entity Collection as this process makes it without fetching \
         anything \u{2014} this service's own realms, and subordinates \
         already resolved \u{2014} used where no crawl has been kept, so \
         anonymous requests do not sign statements for every realm each \
         (#136)."
    }
    fn owner(&self) -> &str {
        "oidfed/entity_collection.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn max_entries(&self) -> usize {
        COLLECTIONS
    }
    fn bound(&self) -> String {
        format!(
            "Enforced: {COLLECTIONS} per realm (one per host the realm is \
             reached by), the oldest evicted first."
        )
    }
    fn lifetime(&self) -> String {
        "oidfed.collectionCacheS.".to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        Ok(self.lists.rows(now))
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        Ok(self.lists.eject(now))
    }
}
