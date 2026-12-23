// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT GNAP KEEPS (`gnap/gnap_store.ts`'s maps and `gnap_monitor.ts`'s),
//! under the handles Node persists them under, so the two read one store.
//!
//! Every key is a digest or an identifier nobody presents, and no row holds
//! a token: `sts-gnap` hands a value over hashed or not at all.
//!
//! WHAT IS SPENT ONCE IS SETTLED BY A CLAIM and never by one of these maps:
//! a claim is one atomic operation of the store, outside any unit of work,
//! so of any number of requests on any number of nodes one is told it won.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::cells::Reason;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, Merge, RealmMap, Retain, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_gnap::proof::Claimed;
use sts_gnap::store::{
    digest, grant_expires_at, grant_keys_of, question_of, Claim, Claiming,
    Table,
};

const TABLES: usize = 12;
const ALL: [Table; TABLES] = [
    Table::Grants,
    Table::Continuations,
    Table::Interactions,
    Table::UserCodes,
    Table::Tokens,
    Table::TokenValues,
    Table::ManageValues,
    Table::ManageHandles,
    Table::Instances,
    Table::UserRefs,
    Table::Resources,
    Table::BiscuitRevocations,
];
/// How long a request waits to see what another made of a question.
const ANSWER_WAIT: Duration = Duration::from_millis(2_000);
const ANSWER_POLL: Duration = Duration::from_millis(50);
/// The store of what each application did.
pub const COUNTERS: &str = "gnap_monitor.counters";
/// Who approved which application, by the application: names, the latest
/// last.
const APPROVERS: &str = "gnap.approvers";
const APPROVERS_KEPT: usize = 5_000;
/// The scope of a key proof's claim (Node's `spend('proof', …)`).
const PROOF_SCOPE: &str = "gnap.proof";
/// How much longer than its value a claim is held, for clocks that disagree.
const CLAIM_SKEW_S: i64 = 60;

/// A row, shared until somebody edits it: a listing copies no grant.
#[derive(Clone, Debug, PartialEq)]
struct Row(Arc<Json>);

impl Serialize for Row {
    // A hot path (every row stored): no span.
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(to)
    }
}

impl<'de> Deserialize<'de> for Row {
    // A hot path (every row read back): no span.
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Row, D::Error> {
        Json::deserialize(from).map(|row| Row(Arc::new(row)))
    }
}

/// The tables, the replay history and the counters.
pub struct Stores {
    settings: Arc<Settings>,
    claims: Arc<dyn Claims>,
    tables: Vec<RealmMap<Row>>,
    replay: RealmMap<Json>,
    // One request at a time looks a signature up and records it.
    remembering: Mutex<()>,
    approvers: RealmMap<Vec<String>>,
    approving: Arc<Mutex<()>>,
    counters: RealmMap<Json>,
    counting: Mutex<()>,
    started_at: String,
}

fn spec_of(table: Table) -> StoreSpec {
    let base = StoreSpec::persisted(table.name());
    match table {
        // A grant is written whole by several people, and the rule that
        // makes two copies one is the same between two requests and two
        // nodes.
        Table::Grants => StoreSpec {
            merge_row: Some(Arc::new(sts_gnap::merge::merge)),
            expires_at: Some(Arc::new(|row: &Json, _: &str| {
                grant_expires_at(row).map(|at| at * 1000.0)
            })),
            ..base
        },
        Table::Continuations | Table::Interactions | Table::UserCodes => {
            StoreSpec {
                retain: Retain::Age,
                ..base
            }
        }
        Table::BiscuitRevocations => StoreSpec {
            independent: Some(Reason::new("a revoked biscuit stays revoked")),
            expires_at: Some(expiry_field(Some("exp"), 1000.0)),
            ..base
        },
        _ => base,
    }
}

impl Stores {
    /// Declares every store, before the persistence store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        claims: Arc<dyn Claims>,
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> Stores {
        let tables = ALL
            .into_iter()
            .map(|one| RealmMap::new(lifecycle, handles, spec_of(one)))
            .collect();
        let replay = StoreSpec {
            retain: Retain::Age,
            independent: Some(Reason::new(
                "a signed request is seen when it arrives",
            )),
            expires_at: Some(expiry_field(Some("until"), 1000.0)),
            ..StoreSpec::persisted("gnap.replay")
        };
        let counters = StoreSpec {
            merge: Merge::Own,
            independent: Some(Reason::new(
                "a count is of what was asked, whatever became of the \
                 request",
            )),
            ..StoreSpec::persisted(COUNTERS)
        };
        Stores {
            settings,
            claims,
            tables,
            replay: RealmMap::new(lifecycle, handles, replay),
            remembering: Mutex::new(()),
            approvers: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec::persisted(APPROVERS),
            ),
            approving: Arc::default(),
            counters: RealmMap::new(lifecycle, handles, counters),
            counting: Mutex::new(()),
            started_at: sts_core::time::iso_now(),
        }
    }

    // A hot path (every operation of every table): no span.
    fn table(&self, table: Table) -> &RealmMap<Row> {
        let at = ALL.iter().position(|one| *one == table).unwrap_or(0);
        &self.tables[at]
    }

    // A hot path: no span.
    pub fn row(&self, table: Table, key: &str) -> Option<Json> {
        self.table(table).get(key).map(|row| (*row.0).clone())
    }

    /// Every row, oldest first.
    // A hot path: no span.
    pub fn rows(&self, table: Table) -> Vec<(String, Json)> {
        let all = self.table(table).entries().into_iter();
        all.map(|(key, row)| (key, (*row.0).clone())).collect()
    }

    // A hot path: no span.
    pub fn put(&self, table: Table, key: &str, row: Json) {
        self.table(table).set(key, Row(Arc::new(row)));
    }

    // A hot path: no span.
    pub fn remove(&self, table: Table, key: &str) {
        self.table(table).delete(key);
    }

    /// A write that stands whatever becomes of the operation: it is the
    /// operation's own, and is made again where the operation is undone. The
    /// tables written this way merge or are nobody's unit, so nothing
    /// written since is lost to it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_apart(&self, table: Table, key: &str, row: Json) {
        let map = self.table(table).clone();
        let (key, row) = (key.to_string(), Row(Arc::new(row)));
        map.set(&key, row.clone());
        if table == Table::BiscuitRevocations {
            return;
        }
        unit::compensate(move || async move {
            let merged = match map.get(&key) {
                Some(held) if table == Table::Grants => {
                    Row(Arc::new(sts_gnap::merge::merge(&row.0, &held.0)))
                }
                _ => row,
            };
            map.set(&key, merged);
            Ok(())
        });
    }

    /// When a row was last used: the later write stands.
    // A hot path: no span.
    pub fn touch(&self, table: Table, key: &str, row: Json) {
        self.table(table).overwrite(
            key,
            Row(Arc::new(row)),
            Reason::new("when an instance was last used is the later use"),
        );
    }

    /// The grants filed under a key. No row is copied to find them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grants_approved(&self, key: &str) -> Vec<String> {
        self.table(Table::Grants)
            .entries()
            .into_iter()
            .filter(|(_, row)| grant_keys_of(&row.0).iter().any(|k| k == key))
            .map(|(id, _)| id)
            .collect()
    }

    /// `spend()`: of any number of requests, on any node, one is told it
    /// won. A store that cannot say is `Unavailable`, which refuses.
    #[tracing::instrument(level = "debug", skip(self, value))]
    pub async fn claim(
        &self,
        scope: &str,
        value: &str,
        ttl_s: i64,
    ) -> Claiming {
        let realm = realm::current_id();
        let ttl_ms = ttl_s.max(1) as f64 * 1000.0;
        match self.claims.claim(scope, value, &realm, ttl_ms).await {
            Ok(claim) => Claiming::Won(Claim(claim.handle.to_string())),
            Err(ClaimRefused::Held) => Claiming::Used,
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}gnap: whether a {scope} was spent could not be asked: \
                     {why}",
                    tag(codes::STS_GNAP_0716)
                );
                Claiming::Unavailable(why)
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn release(&self, claim: &Claim) {
        match serde_json::from_str(&claim.0) {
            Ok(handle) => self.claims.release(&handle).await,
            Err(e) => tracing::error!("gnap: a claim was not one: {e}"),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn release_on_rollback(&self, claim: &Claim) {
        let (claims, claim) = (self.claims.clone(), claim.0.clone());
        unit::compensate(move || async move {
            let handle =
                serde_json::from_str(&claim).map_err(|e| e.to_string())?;
            claims.release(&handle).await;
            Ok(())
        });
    }

    /// `questionEnded()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answered(&self, grant: &str, asked: &str) -> Option<Json> {
        let until = tokio::time::Instant::now() + ANSWER_WAIT;
        loop {
            let held = self.row(Table::Grants, grant);
            let over = held.as_ref().is_none_or(|g| question_of(g) != asked);
            if over || tokio::time::Instant::now() >= until {
                return held;
            }
            tokio::time::sleep(ANSWER_POLL).await;
        }
    }

    /// A key proof seen for the first time, by this process and by every
    /// other. The history is bounded and REFUSES when it is full of live
    /// proofs: forgetting one would let it be sent again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn prove(&self, proof: &str, lifetime_s: i64) -> Claimed {
        let now = chrono::Utc::now().timestamp();
        let lifetime = lifetime_s.max(1);
        let key = digest(proof);
        {
            let _one = self
                .remembering
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let live = |row: &Json| row["until"].as_i64().unwrap_or(0) > now;
            if self.replay.get(&key).is_some_and(|row| live(&row)) {
                return Claimed::Used;
            }
            let bound = self.settings.value_of("gnap.replayCacheSize").as_int();
            let bound = usize::try_from(bound).unwrap_or(0);
            if bound > 0 && self.replay.len() >= bound {
                self.replay
                    .in_realm(&realm::current_id())
                    .retain(|_, row| live(row));
                if self.replay.len() >= bound {
                    return Claimed::Full;
                }
            }
            self.replay.set(&key, json!({ "until": now + lifetime }));
        }
        let ttl = lifetime + CLAIM_SKEW_S;
        match self.claim(PROOF_SCOPE, proof, ttl).await {
            Claiming::Won(_) => Claimed::New,
            Claiming::Used => Claimed::Used,
            Claiming::Unavailable(_) => Claimed::Unavailable,
        }
    }

    /// `noteApprover()`, once the approval is kept: a record of it that two
    /// approvals write at once, and which must refuse neither.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_approver(&self, application: &str, username: &str) {
        let name = username.to_lowercase();
        if application.is_empty() || name.is_empty() {
            return;
        }
        let (map, key) = (self.approvers.clone(), application.to_string());
        let approving = self.approving.clone();
        unit::after_commit(move || {
            let _one = approving.lock().unwrap_or_else(PoisonError::into_inner);
            let mut all = map.get(&key).unwrap_or_default();
            if all.contains(&name) {
                return;
            }
            all.push(name);
            let over = all.len().saturating_sub(APPROVERS_KEPT);
            all.drain(..over);
            map.set(&key, all);
        });
    }

    // A hot path (every event of a scoped stream): no span.
    pub fn has_approver(&self, application: &str, name: &str) -> bool {
        self.approvers
            .get(application)
            .is_some_and(|all| all.iter().any(|one| one == name))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget_approver(&self, name: &str) {
        let _one = self
            .approving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (application, mut all) in self.approvers.entries() {
            let held = all.len();
            all.retain(|one| one != name);
            if all.len() < held {
                self.approvers.set(&application, all);
            }
        }
    }

    /// `monitor.record()`: one more of an event, about an application.
    #[tracing::instrument(level = "debug", skip(self, detail))]
    pub fn count(&self, application: &str, event: &str, detail: &Json) {
        let Some((_, counter, _)) = EVENTS.iter().find(|e| e.0 == event) else {
            tracing::warn!(
                "{}gnap: the event \"{event}\" is not one that is counted.",
                tag(codes::STS_GNAP_0650)
            );
            return;
        };
        let id = match application {
            "" => "(unidentified)",
            some => some,
        };
        let _one = self.counting.lock().unwrap_or_else(PoisonError::into_inner);
        let mut row = self.counters.get(id).unwrap_or_else(blank_row);
        let more = |at: &mut Json| *at = json!(at.as_i64().unwrap_or(0) + 1);
        more(&mut row[*counter]);
        let format = detail["format"].as_str().unwrap_or("");
        if sts_gnap::tokens::FORMATS.contains(&format) {
            more(&mut row["formats"][format]);
        }
        let error: String = detail["gnapError"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(40)
            .collect();
        if !error.is_empty() {
            more(&mut row["errors"][error.as_str()]);
        }
        row["lastAt"] = json!(sts_core::time::iso_now());
        row["lastEvent"] = json!(event);
        self.counters.set(id, row);
    }

    /// `monitor.snapshot()`: each application's counts, those the other
    /// nodes counted added to this one's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn snapshot(&self, remote: &[(String, Json)]) -> Json {
        let mut rows: Map<String, Json> =
            self.counters.entries().into_iter().collect();
        for (id, theirs) in remote {
            match rows.get_mut(id) {
                Some(mine) => add_counts(mine, theirs),
                None => {
                    let mut row = blank_row();
                    add_counts(&mut row, theirs);
                    rows.insert(id.clone(), row);
                }
            }
        }
        let events: Vec<Json> = EVENTS
            .iter()
            .map(|(event, counter, label)| {
                json!({ "event": event, "counter": counter, "label": label })
            })
            .collect();
        json!({
            "startedAt": self.started_at, "events": events,
            "formats": sts_gnap::tokens::FORMATS, "rows": rows,
            "blank": blank_row(),
        })
    }
}

fn add_counts(mine: &mut Json, theirs: &Json) {
    let Some(theirs) = theirs.as_object() else {
        return;
    };
    for (name, value) in theirs {
        if let Some(n) = value.as_i64() {
            mine[name] = json!(mine[name].as_i64().unwrap_or(0) + n);
        }
    }
    for table in ["formats", "errors"] {
        for (name, value) in theirs[table].as_object().into_iter().flatten() {
            let n = value.as_i64().unwrap_or(0);
            let held = mine[table][name].as_i64().unwrap_or(0);
            mine[table][name] = json!(held + n);
        }
    }
    let at = |row: &Json| row["lastAt"].as_str().unwrap_or("").to_string();
    let last = theirs.get("lastAt").and_then(Json::as_str).unwrap_or("");
    if last > at(mine).as_str() {
        mine["lastAt"] = json!(last);
        mine["lastEvent"] =
            theirs.get("lastEvent").cloned().unwrap_or_default();
    }
}

/// `emptyRow()`.
#[tracing::instrument(level = "debug")]
pub fn blank_row() -> Json {
    let mut row = json!({ "lastAt": null, "lastEvent": null, "formats": {},
                          "errors": {} });
    for (_, counter, _) in EVENTS {
        row[counter] = json!(0);
    }
    for format in sts_gnap::tokens::FORMATS {
        row["formats"][format] = json!(0);
    }
    row
}

/// The events counted: the event, its counter, and what it is called.
const EVENTS: [(&str, &str, &str); 28] = [
    ("grant.requested", "grants", "grant requests"),
    ("grant.approved", "approved", "grants approved"),
    (
        "grant.denied",
        "denied",
        "grants denied by the resource owner",
    ),
    ("grant.refused", "refused", "grant requests refused"),
    ("grant.revoked", "revoked", "grants revoked by the client"),
    ("grant.modified", "modified", "grant modifications"),
    (
        "grant.immediate",
        "immediate",
        "grants approved with no interaction",
    ),
    ("continue.poll", "polls", "continuation polls"),
    (
        "continue.interact_ref",
        "finishedContinuations",
        "continuations after interaction",
    ),
    (
        "continue.too_fast",
        "tooFast",
        "continuations refused as too fast",
    ),
    (
        "interaction.redirect",
        "startRedirect",
        "redirect interactions",
    ),
    ("interaction.app", "startApp", "app interactions"),
    (
        "interaction.user_code",
        "startUserCode",
        "user code interactions",
    ),
    (
        "interaction.user_code_uri",
        "startUserCodeUri",
        "user code URI interactions",
    ),
    ("finish.redirect", "finishRedirect", "redirect finishes"),
    ("finish.push", "finishPush", "push finishes delivered"),
    (
        "finish.push_failed",
        "finishPushFailed",
        "push finishes that failed",
    ),
    ("token.issued", "tokens", "access tokens issued"),
    ("token.rotated", "rotations", "access token rotations"),
    ("token.key_rotated", "keyRotations", "key rotations"),
    (
        "token.revoked",
        "tokenRevocations",
        "access tokens revoked by the client",
    ),
    (
        "subject.released",
        "subjects",
        "subject information releases",
    ),
    ("proof.failed", "proofFailures", "key proofs that failed"),
    ("rs.introspection", "introspections", "introspection calls"),
    (
        "rs.introspection_active",
        "introspectionsActive",
        "introspections answered active",
    ),
    (
        "rs.registration",
        "registrations",
        "resource sets registered",
    ),
    ("rs.derivation", "derivations", "downstream tokens derived"),
    ("rs.presented", "presented", "access tokens issued for it"),
];
