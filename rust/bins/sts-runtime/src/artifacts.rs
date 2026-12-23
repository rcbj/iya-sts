// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS SERVICE ISSUED THAT IS NO JWT (`common/admin_stats.js`'
//! artifact register): SAML assertions and Kerberos tickets, whose they are
//! and until when. Never the credential itself.
//!
//! Nothing asks this service when one is presented, so ending one here is a
//! mark in this register: a sign-out says what it disowned, and whom it
//! could not reach.
//!
//! **EVERY PROCESS WRITES ITS OWN ROWS AND NONE ADOPTS ANOTHER'S**, so a
//! reader merges them on the way out. The mark of a revoked one is in a store
//! all of them share, because the row marked is often another process's.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    Merge, RealmMap, RealmVec, Reason, StoreHandles, StoreSpec,
};
use sts_saml::assertion::Instants;
use sts_store::persistence::Persistence;

const HANDLE: &str = "admin_stats.artifacts";
const REVOKED: &str = "admin_stats.revokedArtifacts";
/// `CommonProperties.MAX_ARTIFACTS`: rows a process keeps in a realm.
const MAX_ARTIFACTS: usize = 5000;

/// The register.
pub struct Artifacts {
    rows: RealmVec<Json>,
    revoked: RealmMap<Json>,
    persistence: Arc<Persistence>,
    /// What tells this process's handles from every other's.
    tag: String,
    count: AtomicU64,
    /// Rows dropped at the cap, for each realm, by this process.
    forgotten: Mutex<HashMap<String, u64>>,
}

fn now() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

impl Artifacts {
    /// Declares both stores, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        persistence: Arc<Persistence>,
    ) -> Result<Artifacts, String> {
        let own = StoreSpec {
            merge: Merge::Own,
            independent: Some(Reason::new(
                "an artifact listed was made, whatever became of the request",
            )),
            ..StoreSpec::persisted(HANDLE)
        };
        let marks = StoreSpec {
            independent: Some(Reason::new("a revoked artifact stays revoked")),
            ..StoreSpec::persisted(REVOKED)
        };
        let random = sts_crypto::random::random_bytes(8)
            .map_err(|e| format!("no random identifier could be made: {e}"))?;
        Ok(Artifacts {
            rows: RealmVec::new(lifecycle, handles, own, 0),
            revoked: RealmMap::new(lifecycle, handles, marks),
            persistence,
            tag: random.iter().map(|b| format!("{b:02x}")).collect(),
            count: AtomicU64::new(0),
            forgotten: Mutex::new(HashMap::new()),
        })
    }

    /// `recordArtifact()`. `key` names the row and is nothing the protocol
    /// knows: a Kerberos ticket has no identifier at all.
    #[tracing::instrument(level = "debug", skip(self, detail))]
    pub fn record(&self, kind: &str, detail: Json) {
        let n = self.count.fetch_add(1, Ordering::Relaxed) + 1;
        let mut row = json!({
            "kind": kind, "issuedAt": now(), "expiresAt": 0, "subject": "",
            "key": format!("artifact-{}-{n}", self.tag),
        });
        if let (Some(row), Json::Object(detail)) = (row.as_object_mut(), detail)
        {
            row.extend(detail);
        }
        self.rows.push(row);
        while self.rows.len() > MAX_ARTIFACTS {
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
    }

    /// `recordAssertion()`: one that was made. `version` is `2.0` or `1.1`.
    #[tracing::instrument(level = "debug", skip(self, at))]
    pub fn assertion(
        &self,
        version: &str,
        at: &Instants,
        subject: &str,
        audience: &str,
        signed: bool,
    ) {
        let until = chrono::DateTime::parse_from_rfc3339(&at.not_on_or_after);
        self.record(
            &format!("SAML {version}"),
            json!({
                "id": at.id, "subject": subject, "audience": audience,
                "expiresAt": until.map_or(0, |t| t.timestamp_millis()),
                "signed": signed,
            }),
        );
    }

    /// `snapshot()`'s part of it: how many there are, how many were dropped
    /// at the cap, and each kind's, with no allowance for a skew.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn counts(&self) -> Json {
        let (all, at) = (self.every(), now());
        let mut kinds: indexmap::IndexMap<String, [u64; 4]> =
            indexmap::IndexMap::new();
        for row in &all {
            let kind = row["kind"].as_str().unwrap_or("").to_string();
            let of = kinds.entry(kind).or_default();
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
            "held": all.len(), "forgotten": forgotten, "cap": MAX_ARTIFACTS,
            "byKind": kinds
                .into_iter()
                .map(|(kind, [issued, valid, expired, none])| json!({
                    "kind": kind, "issued": issued, "valid": valid,
                    "expired": expired, "noExpiry": none,
                }))
                .collect::<Vec<Json>>(),
        })
    }

    /// `issuedList()`'s rows of what is no token, in the order recorded. A
    /// kind `families` does not name is left out: nothing could filter by it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issued(&self, families: &Json) -> Vec<Json> {
        let family_of = |kind: &Json| {
            families
                .as_array()
                .into_iter()
                .flatten()
                .filter(|f| f["family"] != "token")
                .find(|f| {
                    f["kinds"].as_array().is_some_and(|all| all.contains(kind))
                })
                .map(|f| f["family"].clone())
        };
        let at = now();
        self.every()
            .into_iter()
            .filter_map(|row| {
                let family = family_of(&row["kind"])?;
                let mut row = self.shaped(row, at);
                row["family"] = family;
                row["expiresAtMs"] = row["expiresAt"].clone();
                row["identifier"] = json!(row["id"].as_str().unwrap_or(""));
                row["setId"] = json!("");
                row["revocable"] = json!(true);
                // This service's own word, which no holder ever hears.
                row["revocationReach"] = json!("record-only");
                Some(row)
            })
            .collect()
    }

    /// `allArtifacts()`.
    // A hot path (each identity asked about): no span.
    pub(crate) fn every(&self) -> Vec<Json> {
        let mut all = self.rows.to_vec();
        if let Some(minted) = self.persistence.minted() {
            for one in minted.fan_in().remote_rows(HANDLE, None, "") {
                if let Json::Array(theirs) = one {
                    all.extend(theirs);
                }
            }
        }
        all
    }

    /// A row with its state, as it is now.
    // A hot path (each row of a page): no span.
    pub(crate) fn stated(&self, row: Json) -> Json {
        self.shaped(row, now())
    }

    // `withRevocation()` and `artifactStateOf()`: the shared mark is the
    // only word on whether a row is revoked.
    fn shaped(&self, mut row: Json, at: i64) -> Json {
        let mark = self.revoked.get(row["key"].as_str().unwrap_or(""));
        let until = row["expiresAt"].as_i64().unwrap_or(0);
        let state = match (&mark, until) {
            (Some(_), _) => "revoked",
            (None, 0) => "no expiry stated",
            (None, until) if until <= at => "expired",
            _ => "valid",
        };
        row["state"] = json!(state);
        if let Some(mark) = mark {
            row["revoked"] = json!(true);
            row["revokedAt"] = mark["at"].clone();
            row["revokedVia"] = mark["via"].clone();
        }
        row
    }
}

impl sts_logout::ports::ArtifactPort for Artifacts {
    fn list(&self) -> Vec<Json> {
        let at = now();
        let mut rows: Vec<Json> = self
            .every()
            .into_iter()
            .map(|row| self.shaped(row, at))
            .collect();
        rows.sort_by_key(|row| {
            std::cmp::Reverse(row["issuedAt"].as_i64().unwrap_or(0))
        });
        rows
    }

    fn by_key(&self, key: &str) -> Option<Json> {
        let key = key.trim();
        let held = self.every().into_iter().find(|row| row["key"] == key)?;
        Some(self.shaped(held, now()))
    }

    fn revoke(&self, row: &Json, why: &str) -> bool {
        let Some(key) = row["key"].as_str().filter(|key| !key.is_empty())
        else {
            return false;
        };
        let why = if why.is_empty() { "unstated" } else { why };
        if self.revoked.has(key) {
            return false;
        }
        self.revoked.set(key, json!({ "at": now(), "via": why }));
        tracing::info!(
            "admin: the {} {} is marked revoked ({why}). The holder cannot \
             be told: nothing consults this service when one is presented.",
            row["kind"].as_str().unwrap_or("artifact"),
            row["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .unwrap_or("(no identifier)")
        );
        true
    }
}
