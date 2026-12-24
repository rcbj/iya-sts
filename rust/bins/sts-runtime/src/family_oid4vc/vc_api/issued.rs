// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_api.issued`: each credential the VC API issued with a status, and
//! the index it took, so that a status change can find it by the
//! credential's `id`. It is found by that key and never by a walk, and a
//! realm holds [`MOST`] at the most.

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_cache::{CacheRegistry, Counter, Descriptor, Row, Scope};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{expiry_field, RealmMap, StoreHandles, StoreSpec};

/// `MAX_ISSUED`.
const MOST: usize = 4096;

#[derive(Clone)]
pub struct Issued {
    rows: RealmMap<Json>,
    counter: Arc<OnceLock<Counter>>,
}

fn expires_at(row: &Json) -> i64 {
    row["expiresAt"].as_i64().unwrap_or(0)
}

/// Whether its time is over; 0 is no end.
fn is_over(row: &Json, now: i64) -> bool {
    let at = expires_at(row);
    at != 0 && at <= now
}

impl Issued {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> Issued {
        let spec = StoreSpec {
            expires_at: Some(expiry_field(Some("expiresAt"), 1.0)),
            ..StoreSpec::persisted("vc_api.issued")
        };
        Issued {
            rows: RealmMap::new(lifecycle, handles, spec),
            counter: Arc::default(),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(&self, caches: &CacheRegistry) {
        let counter = caches.register(Arc::new(self.clone()));
        if self.counter.set(counter).is_err() {
            tracing::error!("vc_api.issued was registered twice.");
        }
    }

    /// `remember()`: the oldest are forgotten first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remember(&self, id: &str, idx: u64, expires_at_ms: i64) {
        let held = self.rows.len();
        if held >= MOST && !self.rows.has(id) {
            // The register keeps the order rows were put in.
            for old in self.rows.keys().iter().take(held + 1 - MOST) {
                self.rows.evict(old);
            }
        }
        let row = json!({ "idx": idx.to_string(), "expiresAt": expires_at_ms });
        self.rows.set(id, row);
    }

    /// The status-list index of a credential whose status may be changed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn index_of(&self, id: &str, now: i64) -> Option<String> {
        let row = self.rows.get(id);
        if let Some(counter) = self.counter.get() {
            if row.is_some() {
                counter.hit();
            } else {
                counter.miss();
            }
        }
        let row = row.filter(|row| !is_over(row, now))?;
        Some(sts_oid4vc::js::text(row.get("idx")))
    }
}

impl Descriptor for Issued {
    fn name(&self) -> &str {
        "vc-api.issued"
    }
    fn title(&self) -> &str {
        "VC-API credentials with a status"
    }
    fn description(&self) -> &str {
        "Each credential the W3C VC API issued with a status entry, and the \
         status-list index it took, so that a status change can find it."
    }
    fn owner(&self) -> &str {
        "oid4vc/vc_api.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn persisted(&self) -> bool {
        true
    }
    fn hit_meaning(&self) -> String {
        "a status change found the credential".to_string()
    }
    fn max_entries(&self) -> usize {
        MOST
    }
    fn bound(&self) -> String {
        format!(
            "Enforced: {MOST} credentials per realm, the oldest forgotten \
             first (its status can then no longer be changed here; the list \
             entry itself is vc_status.ts's and stays)."
        )
    }
    fn lifetime(&self) -> String {
        "the credential's validUntil, or a year.".to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        Ok(crate::devices::cached::rows_of(
            &self.rows,
            |realm, key, row| {
                let until = Some(expires_at(row)).filter(|at| *at != 0);
                Row::timed(Some(realm), key.to_string(), until, now)
            },
        ))
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let realms = self.rows.realm_ids();
        let gone = realms.iter().map(|id| {
            self.rows.in_realm(id).retain(|_, row| !is_over(row, now))
        });
        Ok(gone.sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_is_forgotten_for_one_more() {
        let lifecycle = crate::devices::tests_lifecycle();
        let issued = Issued::new(&lifecycle, &StoreHandles::new());
        for n in 0..=MOST as u64 {
            issued.remember(&format!("urn:{n}"), n, 0);
        }
        assert_eq!(issued.rows.len(), MOST);
        assert_eq!(issued.index_of("urn:0", 1), None);
        assert_eq!(issued.index_of("urn:1", 1), Some("1".to_string()));
        issued.remember("urn:1", 7, 50);
        assert_eq!(issued.index_of("urn:1", 49), Some("7".to_string()));
        assert_eq!(issued.index_of("urn:1", 50), None);
        assert_eq!(issued.rows.len(), MOST);
        assert_eq!(issued.eject(50), Ok(1));
    }
}
