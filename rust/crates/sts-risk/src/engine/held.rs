// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the engine keeps in memory between sign-ins: each person's standing
//! and each realm's count of people. Both are copies of the store's; a
//! standing another node moved is dropped when the change is heard.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sts_cache::{
    BoundedMap, CacheRegistry, Counter, Descriptor, Policy, Row, Scope,
};
use sts_core::settings::Settings;

use crate::engine::{fingerprint, Risk};
use crate::properties::MINUTE_MS;

/// (realm, person)
type Whose = (String, String);

fn lock<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Held {
    risks: BoundedMap<Whose, Risk>,
    /// The name each subject's standing is kept under: a change is heard of
    /// a subject, and a question asked of a name.
    names: BoundedMap<Whose, String>,
}

/// `risk.standings`: each person's last assessed risk, for an issuance with
/// no session to read it from.
pub(super) struct Standings {
    settings: Arc<Settings>,
    held: Mutex<Held>,
}

impl Standings {
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn new(
        settings: Arc<Settings>,
        caches: Option<&CacheRegistry>,
    ) -> Arc<Standings> {
        let (name, policy) = (Standings::NAME, Policy::EvictOldest);
        let map = |counter| BoundedMap::new(name, policy, counter);
        let out = Arc::new(Standings {
            settings,
            held: Mutex::new(Held {
                risks: map(Counter::detached()),
                names: BoundedMap::new(name, policy, Counter::detached()),
            }),
        });
        if let Some(caches) = caches {
            let counter = caches.register(out.clone());
            lock(&out.held).risks = map(counter);
        }
        out
    }

    const NAME: &'static str = "risk.standings";

    fn valid_ms(&self) -> i64 {
        let minutes = self.settings.value_of("risk.standingValidMinutes");
        minutes.as_int().saturating_mul(MINUTE_MS)
    }

    fn size(&self) -> usize {
        let size = self.settings.value_of("risk.standingCacheSize").as_int();
        usize::try_from(size).unwrap_or(0).max(1)
    }

    /// `standingOf()`.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn of(&self, realm: &str, name: &str, now: i64) -> Option<Risk> {
        let key = (realm.to_string(), name.to_string());
        let valid = self.valid_ms();
        let held = lock(&self.held);
        let row = held.risks.get(&key)?;
        (now - row.at <= valid).then(|| row.clone())
    }

    /// `holdStanding()`.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn hold(
        &self,
        realm: &str,
        subject: &str,
        name: &str,
        risk: Risk,
    ) {
        if name.is_empty() {
            return;
        }
        let size = self.size();
        let key = (realm.to_string(), name.to_string());
        let mut held = lock(&self.held);
        // The newest goes last: the oldest is the first dropped.
        held.risks.remove(&key);
        held.risks.insert(key, risk, size, None);
        if !subject.is_empty() {
            let of = (realm.to_string(), subject.to_string());
            held.names.remove(&of);
            held.names.insert(of, name.to_string(), size, None);
        }
    }

    /// `forgetStanding()`: whether one was held.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn forget(&self, realm: &str, name: &str) -> bool {
        let key = (realm.to_string(), name.to_string());
        lock(&self.held).risks.remove(&key).is_some()
    }

    /// Drops a subject's standing, and answers the name it was held under.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn moved(&self, realm: &str, subject: &str) -> Option<String> {
        let of = (realm.to_string(), subject.to_string());
        let mut held = lock(&self.held);
        let name = held.names.peek(&of)?.clone();
        let key = (realm.to_string(), name.clone());
        held.risks.remove(&key).map(|_| name)
    }

    /// Drops a realm that is gone.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn forget_realm(&self, realm: &str) {
        let mut held = lock(&self.held);
        held.risks.eject(|(of, _), _| of == realm);
        held.names.eject(|(of, _), _| of == realm);
    }
}

impl Descriptor for Standings {
    fn name(&self) -> &str {
        Standings::NAME
    }
    fn title(&self) -> &str {
        "Risk standings"
    }
    fn description(&self) -> &str {
        "Each person's last assessed risk (level, score, signals), for an \
         issuance with no session to read it from — a Kerberos ticket, a \
         WS-Trust token (#62 P3)."
    }
    fn owner(&self) -> &str {
        "risk/risk_engine.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Process
    }
    fn max_entries(&self) -> usize {
        self.size()
    }
    fn bound(&self) -> String {
        "Enforced: risk.standingCacheSize people per process; full, the \
         oldest is dropped, which decides that person's next sessionless \
         issuance on roles alone."
            .into()
    }
    fn lifetime(&self) -> String {
        "risk.standingValidMinutes after the assessment it records.".into()
    }
    fn settings(&self) -> Vec<String> {
        vec![
            "risk.standingValidMinutes".into(),
            "risk.standingCacheSize".into(),
        ]
    }
    fn hit_meaning(&self) -> String {
        "a standing held and still valid, so the issuance was decided with it"
            .into()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let valid = self.valid_ms();
        let held = lock(&self.held);
        let row = |((realm, name), risk): (&Whose, &Risk)| {
            // A page names nobody: the key is a digest.
            let mut key = fingerprint(&format!("{realm}\0{name}"));
            key.truncate(12);
            let until = Some(risk.at.saturating_add(valid));
            let mut row = Row::timed(Some(realm.clone()), key, until, now);
            row.basis = format!("the assessment {}", risk.assessment_id);
            row
        };
        Ok(held.risks.iter().map(row).collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let valid = self.valid_ms();
        let mut held = lock(&self.held);
        Ok(held.risks.eject(|_, risk| now - risk.at > valid))
    }
}

/// A realm's people, as they were last counted.
#[derive(Clone, Copy, Debug, Default)]
struct Counted {
    n: i64,
    at: i64,
    /// Large enough to be answered again.
    kept: bool,
    /// How many counts have ended: who waited for one takes it.
    turn: u64,
}

/// One realm's count, and the turn to count it.
#[derive(Default)]
pub(super) struct Population {
    last: Mutex<Counted>,
    counting: tokio::sync::Mutex<()>,
}

/// What to do for a count.
pub(super) enum Ask {
    /// This one, and it is fresh.
    Held(i64),
    /// This one, and somebody should count again.
    Old(i64),
    /// Count, unless another has by the time the turn comes.
    Count(u64),
}

/// `risk.population-users`: how many people have signed in to each realm.
pub(super) struct Populations {
    settings: Arc<Settings>,
    // realm: forgotten with it.
    held: Mutex<HashMap<(String, bool), Arc<Population>>>,
    counter: Mutex<Counter>,
}

impl Populations {
    const NAME: &'static str = "risk.population-users";

    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn new(
        settings: Arc<Settings>,
        caches: Option<&CacheRegistry>,
    ) -> Arc<Populations> {
        let out = Arc::new(Populations {
            settings,
            held: Mutex::new(HashMap::new()),
            counter: Mutex::new(Counter::detached()),
        });
        if let Some(caches) = caches {
            *lock(&out.counter) = caches.register(out.clone());
        }
        out
    }

    fn valid_ms(&self) -> i64 {
        let seconds = self.settings.value_of("risk.populationUsersCacheS");
        seconds.as_int().max(0).saturating_mul(1000)
    }

    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn of(&self, realm: &str, sealing: bool) -> Arc<Population> {
        let mut held = lock(&self.held);
        held.entry((realm.to_string(), sealing))
            .or_default()
            .clone()
    }

    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn ask(&self, of: &Population, now: i64) -> Ask {
        let last = *lock(&of.last);
        let valid = self.valid_ms();
        let counter = lock(&self.counter).clone();
        if valid > 0 && last.kept {
            counter.hit();
            return if now - last.at < valid {
                Ask::Held(last.n)
            } else {
                Ask::Old(last.n)
            };
        }
        counter.miss();
        Ask::Count(last.turn)
    }

    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn forget_realm(&self, realm: &str) {
        lock(&self.held).retain(|(of, _), _| of != realm);
    }
}

impl Population {
    /// The turn to count, for whoever waits for the number.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.counting.lock().await
    }

    /// The turn, if nobody has it.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn free(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.counting.try_lock().ok()
    }

    /// What was counted since the asker's turn number.
    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn since(&self, turn: u64) -> Option<i64> {
        let last = lock(&self.last);
        (last.turn > turn).then_some(last.n)
    }

    // A hot path (every assessment and every request that asks): no span.
    pub(super) fn counted(&self, n: i64, at: i64, kept: bool) {
        let mut last = lock(&self.last);
        *last = Counted {
            n,
            at,
            kept,
            turn: last.turn + 1,
        };
    }
}

impl Descriptor for Populations {
    fn name(&self) -> &str {
        Populations::NAME
    }
    fn title(&self) -> &str {
        "Risk scoring: each realm's user count"
    }
    fn description(&self) -> &str {
        "How many people have signed in to each realm, the denominator of \
         the risk model's smoothing term, kept so a sign-in does not count \
         every person who ever signed in."
    }
    fn owner(&self) -> &str {
        "risk/risk_engine.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Process
    }
    fn max_entries(&self) -> usize {
        let realms = self.settings.value_of("realms.maxCount").as_int();
        2 * (usize::try_from(realms).unwrap_or(0) + 1)
    }
    fn bound(&self) -> String {
        format!(
            "Structural: one count per realm of at least {} people (sealed \
             or not), and there are at most realms.maxCount realms beside \
             the default.",
            crate::properties::POPULATION_KEPT_FROM
        )
    }
    fn lifetime(&self) -> String {
        format!(
            "risk.populationUsersCacheS seconds ({}), then counted again in \
             the background by the next sign-in, which answers the held \
             count meanwhile.",
            self.valid_ms() / 1000
        )
    }
    fn settings(&self) -> Vec<String> {
        vec![
            "risk.populationUsersCacheS".into(),
            "realms.maxCount".into(),
        ]
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let valid = self.valid_ms();
        let held = lock(&self.held);
        let mut out = Vec::new();
        for ((realm, _), of) in held.iter() {
            let last = *lock(&of.last);
            if !last.kept {
                continue;
            }
            let key = format!("{} user(s)", last.n);
            let until = Some(last.at.saturating_add(valid));
            let mut row = Row::timed(Some(realm.clone()), key, until, now);
            row.basis = "counted".into();
            out.push(row);
        }
        Ok(out)
    }
}
