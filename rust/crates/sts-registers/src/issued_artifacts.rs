// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a realm issued that is not a JWT: assertions, Kerberos tickets,
//! SVIDs and credentials (`common/admin_stats.js`, `recordArtifact()` and
//! what reads it).
//!
//! Two stores. The ROWS are one array a process, joined with the arrays of
//! the others when they are read. The MARKS say which are revoked, one row
//! an artifact, shared by every process: the row a console acts on is often
//! another process's copy, and a mark written on a copy is read by nobody.
//! So the mark alone says whether an artifact is revoked, never the row.
//!
//! A mark is this service's own position. Nobody asks this service about a
//! ticket or an assertion that is presented elsewhere; a credential's status
//! list does publish it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::realm_lifecycle::{ForgetsRealm, RealmLifecycle};
use sts_core::realm_store::{
    Merge, RealmMap, RealmVec, Reason, StoreHandles, StoreSpec,
};

const ROWS: &str = "admin_stats.artifacts";
const MARKS: &str = "admin_stats.revokedArtifacts";
/// `MAX_ARTIFACTS`: how many rows a realm keeps in one process.
const MAX_ROWS: usize = 5000;

/// The arrays the other processes hold in the ambient realm.
pub type OtherRows = Arc<dyn Fn(&str) -> Vec<Json> + Send + Sync>;

/// Who revoked an artifact, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub at: i64,
    pub via: String,
}

/// The register.
pub struct IssuedArtifacts {
    rows: RealmVec<Json>,
    marks: RealmMap<Json>,
    others: OtherRows,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// This process's part of a row's key, so that no two make one key.
    tag: String,
    made: AtomicU64,
    /// One mark made at a time, so that one caller here is told it made it.
    marking: Mutex<()>,
    /// Rows this process dropped at the cap, by realm.
    // realm: forgotten with it (`ForgetsRealm`).
    forgotten: Mutex<HashMap<String, u64>>,
}

impl ForgetsRealm for IssuedArtifacts {
    fn forget_realm(&self, id: &str) {
        self.forgotten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}

fn text(row: &Json, key: &str) -> String {
    row[key].as_str().unwrap_or_default().to_string()
}

impl IssuedArtifacts {
    /// Declares both stores, before the store opens. `tag` is this
    /// process's own (`ARTIFACT_TAG`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        tag: String,
        others: OtherRows,
        now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Arc<IssuedArtifacts> {
        let rows = StoreSpec {
            merge: Merge::Own,
            independent: Some(Reason::new(
                "the ROWS: an artifact listed was made, whatever became of \
                 the request; Node keeps the row too",
            )),
            ..StoreSpec::persisted(ROWS)
        };
        let marks = StoreSpec {
            independent: Some(Reason::new(
                "the MARKS: a revoked artifact stays revoked. The act that \
                 fails is often the one that revokes, and undone it would \
                 bring a cancelled token back",
            )),
            ..StoreSpec::persisted(MARKS)
        };
        let made = Arc::new(IssuedArtifacts {
            rows: RealmVec::new(lifecycle, handles, rows, 0),
            marks: RealmMap::new(lifecycle, handles, marks),
            others,
            now_ms,
            tag,
            made: AtomicU64::new(0),
            marking: Mutex::new(()),
            forgotten: Mutex::new(HashMap::new()),
        });
        lifecycle.forgotten_by(&made);
        made
    }

    /// `recordArtifact()`: the row's key, by which it is revoked.
    #[tracing::instrument(level = "debug", skip(self, detail))]
    pub fn record(&self, kind: &str, detail: Json) -> String {
        let number = self.made.fetch_add(1, Ordering::Relaxed) + 1;
        let key = format!("artifact-{}-{number}", self.tag);
        let mut row = json!({
            "kind": kind, "issuedAt": (self.now_ms)(), "expiresAt": 0,
            "subject": "", "key": key,
        });
        if let (Some(row), Json::Object(detail)) = (row.as_object_mut(), detail)
        {
            row.extend(detail);
        }
        self.rows.push(row);
        while self.rows.len() > MAX_ROWS {
            if self.rows.shift().is_none() {
                break;
            }
            *self
                .forgotten
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(sts_core::realm::current_id())
                .or_default() += 1;
        }
        key
    }

    /// `artifactRevokedByKey()`: the mark on an artifact, even one whose row
    /// is forgotten.
    // Hot path: asked of each credential that is presented.
    pub fn revoked(&self, key: &str) -> Option<Mark> {
        if key.is_empty() {
            return None;
        }
        let held = self.marks.get(key)?;
        Some(Mark {
            at: held["at"].as_i64().unwrap_or(0),
            via: text(&held, "via"),
        })
    }

    /// `revokedArtifactKeys()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn revoked_keys(&self) -> Vec<String> {
        self.marks.keys()
    }

    /// `revokeArtifact()`: whether this call revoked it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn revoke(&self, key: &str, via: &str) -> bool {
        if key.is_empty() {
            return false;
        }
        let via = if via.is_empty() { "unstated" } else { via };
        let first = {
            let _one =
                self.marking.lock().unwrap_or_else(PoisonError::into_inner);
            let first = !self.marks.has(key);
            if first {
                let mark = json!({ "at": (self.now_ms)(), "via": via });
                self.marks.set(key, mark);
            }
            first
        };
        if first {
            tracing::info!(
                "issued artifacts: {key} is marked revoked ({via}). The \
                 holder is not told: nothing asks this service when one is \
                 presented elsewhere."
            );
        }
        first
    }

    /// `restoreArtifact()`: whether it was revoked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn restore(&self, key: &str) -> bool {
        self.marks.delete(key)
    }

    /// `allArtifacts()`: every process's rows, unordered.
    fn all(&self) -> Vec<Json> {
        let mut all = self.rows.to_vec();
        for theirs in (self.others)(ROWS) {
            if let Json::Array(theirs) = theirs {
                all.extend(theirs);
            }
        }
        all
    }

    /// `artifacts.length`, of this process and the others.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held(&self) -> usize {
        let theirs = (self.others)(ROWS);
        let theirs = theirs.iter().filter_map(Json::as_array);
        self.rows.len() + theirs.map(Vec::len).sum::<usize>()
    }

    /// `snapshot()`'s part of it: how many there are, how many this process
    /// dropped at the cap, and each kind's, whatever is revoked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn counts(&self) -> Json {
        let (all, at) = (self.all(), (self.now_ms)());
        let mut kinds: Vec<(String, [u64; 4])> = Vec::new();
        for row in &all {
            let kind = text(row, "kind");
            let place = kinds.iter().position(|(name, _)| *name == kind);
            let place = place.unwrap_or_else(|| {
                kinds.push((kind, [0; 4]));
                kinds.len() - 1
            });
            let of = &mut kinds[place].1;
            of[0] += 1;
            of[match row["expiresAt"].as_i64().unwrap_or(0) {
                0 => 3,
                until if until > at => 1,
                _ => 2,
            }] += 1;
        }
        let forgotten = self
            .forgotten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&sts_core::realm::current_id())
            .copied()
            .unwrap_or(0);
        json!({
            "held": all.len(), "forgotten": forgotten, "cap": MAX_ROWS,
            "byKind": kinds
                .into_iter()
                .map(|(kind, [issued, valid, expired, none])| json!({
                    "kind": kind, "issued": issued, "valid": valid,
                    "expired": expired, "noExpiry": none,
                }))
                .collect::<Vec<Json>>(),
        })
    }

    /// `artifactByKey()`, its state and its mark on it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn by_key(&self, key: &str) -> Option<Json> {
        let key = key.trim();
        if key.is_empty() {
            return None;
        }
        let row = self.all().into_iter().find(|row| row["key"] == key)?;
        Some(self.drawn(row))
    }

    /// `artifactList()`: the newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self) -> Vec<Json> {
        let mut all: Vec<Json> =
            self.all().into_iter().map(|row| self.drawn(row)).collect();
        all.sort_by_key(|row| {
            std::cmp::Reverse(row["issuedAt"].as_i64().unwrap_or(0))
        });
        all
    }

    /// `revokeArtifactsWhere()`: how many this call revoked.
    #[tracing::instrument(level = "debug", skip(self, pick))]
    pub fn revoke_where(
        &self,
        pick: impl Fn(&Json) -> bool,
        via: &str,
    ) -> usize {
        self.all()
            .iter()
            .filter(|row| pick(row))
            .filter(|row| self.revoke(&text(row, "key"), via))
            .count()
    }

    /// `withRevocation()` and `artifactStateOf()`. A row's own flag is not
    /// read: another process may have restored it since.
    fn drawn(&self, row: Json) -> Json {
        let mark = self.revoked(&text(&row, "key"));
        let expires = row["expiresAt"].as_i64().unwrap_or(0);
        let state = match &mark {
            Some(_) => "revoked",
            None if expires == 0 => "no expiry stated",
            None if expires <= (self.now_ms)() => "expired",
            None => "valid",
        };
        let mut out = Map::new();
        out.insert("state".into(), json!(state));
        if let Json::Object(members) = row {
            out.extend(members);
        }
        if let Some(mark) = mark {
            out.insert("revoked".into(), json!(true));
            out.insert("revokedAt".into(), json!(mark.at));
            out.insert("revokedVia".into(), json!(mark.via));
        }
        Json::Object(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests
    use super::*;
    use sts_core::mode::Mode;
    use sts_core::realm::{RealmRegistry, SettingsEnvironment};
    use sts_core::settings::Settings;

    struct Bench {
        artifacts: Arc<IssuedArtifacts>,
        others: Arc<Mutex<Vec<Json>>>,
    }

    fn bench() -> Bench {
        let others = Arc::new(Mutex::new(Vec::new()));
        let read = others.clone();
        let settings = Arc::new(Settings::new(Json::Null, Default::default()));
        let environment =
            SettingsEnvironment::new(settings.clone(), Vec::new());
        let lifecycle = RealmLifecycle::new(
            Arc::new(RealmRegistry::new(Arc::new(environment))),
            settings.clone(),
            Arc::new(Mode::new(settings)),
        );
        Bench {
            artifacts: IssuedArtifacts::declare(
                &lifecycle,
                &StoreHandles::new(),
                "a-process".into(),
                Arc::new(move |_| read.lock().unwrap().clone()),
                Arc::new(|| 1_000),
            ),
            others,
        }
    }

    #[test]
    fn a_mark_is_made_once_and_taken_back() {
        let b = bench();
        let key = b
            .artifacts
            .record("SAML 2.0", json!({ "id": "_a", "expiresAt": 2_000 }));
        assert_eq!(b.artifacts.by_key(&key).unwrap()["state"], "valid");
        assert!(b.artifacts.revoke(&key, "a test"));
        assert!(!b.artifacts.revoke(&key, "another"), "revoked already");
        let row = b.artifacts.by_key(&key).unwrap();
        assert_eq!(row["state"], "revoked");
        assert_eq!(row["revokedVia"], "a test");
        assert!(b.artifacts.restore(&key));
        assert!(!b.artifacts.restore(&key));
        assert_eq!(b.artifacts.by_key(&key).unwrap()["state"], "valid");
    }

    #[test]
    fn another_processs_row_is_listed_and_revoked() {
        let b = bench();
        b.others.lock().unwrap().push(json!([
            { "kind": "SAML 1.1", "key": "artifact-b-1", "issuedAt": 5_000,
              "expiresAt": 500, "revoked": true }
        ]));
        let own = b.artifacts.record("Kerberos TGT", json!({}));
        let list = b.artifacts.list();
        assert_eq!(list[0]["key"], "artifact-b-1", "the newest first");
        assert_eq!(list[0]["state"], "expired", "its own flag is not read");
        assert_eq!(list[1]["key"], own.as_str());
        assert_eq!(b.artifacts.revoke_where(|_| true, "a test"), 2);
        assert_eq!(b.artifacts.revoke_where(|_| true, "a test"), 0);
        assert_eq!(b.artifacts.revoked("artifact-b-1").unwrap().via, "a test");
    }

    #[test]
    fn a_forgotten_rows_mark_stands() {
        let b = bench();
        let first = b.artifacts.record("SVID (JWT)", json!({}));
        b.artifacts.revoke(&first, "a test");
        for _ in 0..MAX_ROWS {
            b.artifacts.record("SVID (JWT)", json!({}));
        }
        assert_eq!(b.artifacts.list().len(), MAX_ROWS);
        let counts = b.artifacts.counts();
        assert_eq!(counts["held"], MAX_ROWS);
        assert_eq!(counts["forgotten"], 1);
        assert_eq!(counts["byKind"][0]["noExpiry"], MAX_ROWS);
        assert!(b.artifacts.by_key(&first).is_none());
        assert!(b.artifacts.revoked(&first).is_some());

        // A realm made again under the name begins at none.
        b.artifacts.forget_realm(&sts_core::realm::current_id());
        assert_eq!(b.artifacts.counts()["forgotten"], 0);
    }
}
