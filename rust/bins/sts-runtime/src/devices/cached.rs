// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register's two bounded stores as Monitoring shows them: what each
//! holds, its bound and its lifetime. The ejection job of every process
//! (`caches.eject-expired`) deletes the challenges whose time is over
//! through here; no reader honours one of those.

use std::sync::{Arc, Weak};

use sts_cache::{digest_key, Counter, Descriptor, Kind, Row, Scope};
use sts_core::realm_store::RealmMap;

use super::{Json, Register};

/// How many rows each store dropped to make room.
#[derive(Clone)]
pub(super) struct Counters {
    pub challenges: Counter,
    pub events: Counter,
}

struct Challenges(Weak<Register>);
struct Events(Weak<Register>);

impl Register {
    /// Tells the caches' registry of both stores.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cached_in(self: &Arc<Self>, caches: &sts_cache::CacheRegistry) {
        let counters = Counters {
            challenges: caches
                .register(Arc::new(Challenges(Arc::downgrade(self)))),
            events: caches.register(Arc::new(Events(Arc::downgrade(self)))),
        };
        if self.counters.set(counters).is_err() {
            tracing::debug!("devices: the stores were registered already.");
        }
    }
}

// A word of a row, or '?'.
fn word<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().filter(|w| !w.is_empty()).unwrap_or("?")
}

fn setting(register: &Weak<Register>, key: &str) -> i64 {
    register
        .upgrade()
        .map_or(0, |one| one.settings.value_of(key).as_int())
}

fn most(register: &Weak<Register>, key: &str) -> usize {
    usize::try_from(setting(register, key)).unwrap_or(0)
}

/// Every realm's rows of a store.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn rows_of(
    store: &RealmMap<Json>,
    row: impl Fn(String, &str, &Json) -> Row,
) -> Vec<Row> {
    let mut out = Vec::new();
    for id in store.realm_ids() {
        for (key, value) in store.in_realm(&id).entries() {
            out.push(row(id.clone(), &key, &value));
        }
    }
    out
}

// How many rows went, of every realm.
fn expired_out_of(store: &RealmMap<Json>, now: i64) -> usize {
    let is_live =
        |row: &Json| row["expiresAt"].as_i64().is_some_and(|at| at > now);
    store
        .realm_ids()
        .iter()
        .map(|id| store.in_realm(id).retain(|_, row| is_live(row)))
        .sum()
}

impl Challenges {
    fn store(&self) -> Option<RealmMap<Json>> {
        self.0.upgrade()?.challenges.get().cloned()
    }
}

impl Descriptor for Challenges {
    fn name(&self) -> &str {
        "devices.challenges"
    }
    fn title(&self) -> &str {
        "Device enrolment challenges"
    }
    fn description(&self) -> &str {
        "The challenges /portal/devices has issued for a key proof, an App \
         Attest statement or a WebAuthn link, and the freshness nonces EST \
         /nonce has issued for a TPM key attestation, each bound to the \
         session (or EST cookie) it was issued to and answered once."
    }
    fn owner(&self) -> &str {
        "common/device_enrolment.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn kind(&self) -> Kind {
        Kind::Replay
    }
    fn persisted(&self) -> bool {
        true
    }
    fn hit_meaning(&self) -> String {
        "a challenge this realm issued, so the proof was checked".to_string()
    }
    fn settings(&self) -> Vec<String> {
        ["devices.challengeTtlSeconds", "devices.maxChallenges"]
            .map(str::to_string)
            .to_vec()
    }
    fn max_entries(&self) -> usize {
        most(&self.0, "devices.maxChallenges")
    }
    fn bound(&self) -> String {
        "Enforced: devices.maxChallenges per realm, the oldest dropped at \
         the insert; one per session and purpose."
            .to_string()
    }
    fn lifetime(&self) -> String {
        format!(
            "devices.challengeTtlSeconds ({} s), or until it is answered.",
            setting(&self.0, "devices.challengeTtlSeconds")
        )
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let Some(store) = self.store() else {
            return Ok(Vec::new());
        };
        Ok(rows_of(&store, |realm, key, row| {
            let shown =
                format!("{} ({})", digest_key(key), word(row, "purpose"));
            Row::timed(Some(realm), shown, row["expiresAt"].as_i64(), now)
        }))
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let Some(store) = self.store() else {
            return Ok(0);
        };
        Ok(expired_out_of(&store, now))
    }
}

impl Descriptor for Events {
    fn name(&self) -> &str {
        "devices.events"
    }
    fn title(&self) -> &str {
        "Device register events"
    }
    fn description(&self) -> &str {
        "One row per device created, removed or evicted at a person's bound \
         in this realm \u{2014} what Monitoring \u{2192} Devices draws over \
         time. Never a key, a secret or an owner's name."
    }
    fn owner(&self) -> &str {
        "common/devices.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn persisted(&self) -> bool {
        true
    }
    fn settings(&self) -> Vec<String> {
        vec!["devices.eventsKept".to_string()]
    }
    fn max_entries(&self) -> usize {
        most(&self.0, "devices.eventsKept")
    }
    fn bound(&self) -> String {
        "Enforced: devices.eventsKept per realm, the oldest event dropped at \
         the insert."
            .to_string()
    }
    fn lifetime(&self) -> String {
        "Until devices.eventsKept newer events push it out.".to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let Some(register) = self.0.upgrade() else {
            return Ok(Vec::new());
        };
        Ok(rows_of(&register.events, |realm, key, row| Row {
            basis: "none".to_string(),
            ..Row::timed(
                Some(realm),
                format!("{key} ({})", word(row, "kind")),
                None,
                now,
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sts_core::realm_store::{StoreHandles, StoreSpec};

    use super::*;

    #[test]
    fn a_row_of_any_realm_goes_when_its_time_is_over() {
        let lifecycle = crate::devices::tests_lifecycle();
        let store: RealmMap<Json> = RealmMap::new(
            &lifecycle,
            &StoreHandles::new(),
            StoreSpec::memory(),
        );
        for id in ["default", "other"] {
            let rows = store.in_realm(id);
            rows.set("over", json!({ "expiresAt": 10, "purpose": "p" }));
            rows.set("live", json!({ "expiresAt": 11, "purpose": "p" }));
        }
        assert_eq!(expired_out_of(&store, 10), 2);
        for id in ["default", "other"] {
            assert_eq!(store.in_realm(id).keys(), ["live"]);
        }
    }
}
