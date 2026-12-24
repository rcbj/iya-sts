// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT EVERY DOOR OF THE POLICY REPOSITORY TELLS: each decision, for
//! `/admin/xacml/monitor`, and each change, which is numbered
//! (`sts_pdp::revisions`).
//!
//! Three copies of the registers read and write the policies here (the
//! console's, the families' and the issuance policy's). They share this one
//! object, so a decision is counted whoever asked and a change is numbered
//! whoever made it.
//!
//! **A CHANGE IS NUMBERED AFTER IT IS COMMITTED**, by a task that is no
//! request's: a number is taken from the cluster's counter, and one taken
//! for a change that never was would have to be explained. A change nobody
//! numbered, because the process stopped or the counter was out, is numbered
//! when the policies are next listed.

use std::cell::Cell;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value as Json;
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::counters::{Advance, Counters};
use sts_core::realm_lifecycle::{ForgetsRealm, RealmLifecycle};
use sts_core::realm_store::StoreHandles;
use sts_core::unit;
use sts_directory::EntryExt;
use sts_ldap::service_dn::normalize_dn;
use sts_pap::monitor::{Monitor, HANDLE as COUNTS};
use sts_pdp::ports::{Asked, Fault};
use sts_pdp::revisions::{
    Claimed, Numbers, Recorded, Revisions, Stamps, CLAIM, COUNTER, SCOPE,
};
use sts_pdp::store::{ChangeObserver, PolicyStore};
use sts_store::counters::StoreCounters;
use sts_store::persistence::Persistence;
use tokio::runtime::Handle;

use crate::admin_api::LiveDir;
use crate::family::Door;
use crate::threads::Threads;

/// How long another's claim is waited for before it is asked about again.
const CLAIM_POLL: Duration = Duration::from_millis(100);
/// How often a number somebody else took meanwhile is asked for again.
const NUMBER_TRIES: usize = 50;
/// The class that says what the container's two attributes are.
const REPOSITORY_CLASS: &str = "xacmlPolicyRepository";

thread_local! {
    /// Set while the first policy of a realm is written.
    static SEEDING: Cell<bool> = const { Cell::new(false) };
}

/// The first policy of a realm being built is no change to number: like one
/// from before there were numbers it gets its own once the policies are
/// asked for, and nothing is written behind the start's back.
#[tracing::instrument(level = "debug", skip_all)]
pub fn seeding<R>(seed: impl FnOnce() -> R) -> R {
    struct Until(bool);
    impl Drop for Until {
        fn drop(&mut self) {
            SEEDING.set(self.0);
        }
    }
    let _until = Until(SEEDING.replace(true));
    seed()
}

/// What the numbering is made of.
pub struct Numbering {
    pub store: Arc<PolicyStore>,
    pub door: Arc<Door>,
    pub persistence: Arc<Persistence>,
    pub claims: Arc<dyn Claims>,
    pub threads: Threads,
}

/// What is told.
pub struct PolicyWatch {
    pub monitor: Monitor,
    runtime: Handle,
    revisions: OnceLock<(Arc<Revisions>, Arc<Shared>)>,
    /// Tells the remote enforcement points of a realm.
    points: OnceLock<Points>,
    /// And the embedded ones.
    embedded: OnceLock<Points>,
}

/// Given the realm that changed, and what did.
pub type Points = Box<dyn Fn(&str, &str) + Send + Sync>;

impl PolicyWatch {
    /// Made on the runtime its tasks are to run on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        persistence: &Arc<Persistence>,
    ) -> Arc<PolicyWatch> {
        let store = Arc::downgrade(persistence);
        let others = move |realm: &str, id: &str| {
            let store = store.upgrade();
            let minted = store.as_ref().and_then(|store| store.minted());
            minted.map_or_else(Vec::new, |minted| {
                minted.fan_in().remote_rows(COUNTS, Some(realm), id)
            })
        };
        let watch = Arc::new(PolicyWatch {
            monitor: Monitor::declare(lifecycle, handles, Arc::new(others)),
            runtime: Handle::current(),
            revisions: OnceLock::new(),
            points: OnceLock::new(),
            embedded: OnceLock::new(),
        });
        lifecycle.forgotten_by(&watch);
        watch
    }

    /// Changes are numbered from here on, through the families' copy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn number(&self, of: Numbering) {
        let shared = Arc::new(Shared {
            counters: StoreCounters::new(&of.persistence),
            door: of.door,
            claims: of.claims,
            threads: of.threads,
        });
        let revisions =
            Arc::new(Revisions::new(of.store, shared.clone(), shared.clone()));
        if self.revisions.set((revisions, shared)).is_err() {
            tracing::warn!("xacml: the policy numbering was already made.");
        }
    }

    /// Every change of a repository is told to the remote points too.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn tell_points(&self, points: Points) {
        if self.points.set(points).is_err() {
            tracing::warn!("xacml: the remote PEPs were connected already.");
        }
    }

    /// And to the points inside an application, another way.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn tell_embedded(&self, points: Points) {
        if self.embedded.set(points).is_err() {
            tracing::warn!("xacml: the embedded PEPs were connected already.");
        }
    }

    /// `notePepPolicies(what)`: the points of a realm, remote and embedded,
    /// are told of a change to its repository, or of one that is not in it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn tell(&self, realm: &str, what: &str) {
        let told = [self.points.get(), self.embedded.get()];
        for points in told.into_iter().flatten() {
            points(realm, what);
        }
    }

    /// What a repository tells its changes to. It does not keep this alive:
    /// the numbering keeps such a repository itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn observer(self: &Arc<Self>) -> ChangeObserver {
        let me: Weak<PolicyWatch> = Arc::downgrade(self);
        Arc::new(move |realm, what| {
            if let Some(me) = me.upgrade() {
                if !SEEDING.get() {
                    me.soon(realm);
                }
                me.tell(realm, what);
            }
            Ok(())
        })
    }

    /// `settleForAnswer()`: the repository's revision once every change made
    /// to it has one, waited for as long as a request may wait.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn settled(
        &self,
        realm: &str,
    ) -> Asked<sts_pdp::revisions::Settled> {
        match self.revisions.get() {
            Some((revisions, _)) => revisions.settle_for_answer(realm).await,
            None => Err(Fault("the policy numbering is not made yet".into())),
        }
    }

    /// `reconcileSoon()`: what is not numbered yet is numbered once the
    /// operation is committed, and nobody waits for it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn soon(&self, realm: &str) {
        let Some((revisions, shared)) = self.revisions.get().cloned() else {
            return;
        };
        let (runtime, realm) = (self.runtime.clone(), realm.to_string());
        unit::after_commit(move || {
            // The writer may be on a thread of the crypto pool.
            let _in = runtime.enter();
            let task = async move {
                if let Err(fault) = shared.see_committed().await {
                    tracing::debug!("xacml: not numbered now: {fault}");
                    return;
                }
                match revisions.settle(&realm, None).await {
                    Ok(settled) => tracing::debug!(?settled, "numbered"),
                    Err(fault) => {
                        tracing::debug!("xacml: not numbered now: {fault}");
                    }
                }
            };
            drop(unit::background("a policy change's number", task));
        });
    }
}

impl ForgetsRealm for PolicyWatch {
    fn forget_realm(&self, realm: &str) {
        if let Some((revisions, _)) = self.revisions.get() {
            revisions.forget(realm);
        }
    }
}

/// The families' copy of the directory, and what the nodes share.
struct Shared {
    door: Arc<Door>,
    counters: StoreCounters,
    claims: Arc<dyn Claims>,
    threads: Threads,
}

impl Shared {
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Door) -> T + Send + 'static,
    ) -> Asked<T> {
        let door = self.door.clone();
        let done = self.threads.blocking.run(move || work(&door));
        done.await.map_err(|e| Fault(e.to_string()))
    }

    /// Waits for whoever is writing the registers, and then reads what is
    /// committed: outside a unit of work a request's writes are put back
    /// only when it ends.
    async fn see_committed(&self) -> Asked<()> {
        self.blocking(|door| {
            drop(door.turn());
            door.refresh();
        })
        .await
    }

    /// Sets attributes of one entry and leaves the others as they are.
    async fn set(
        &self,
        realm: &str,
        ou_of: Option<String>,
        changes: Vec<(&'static str, String)>,
    ) -> Asked<bool> {
        let realm = realm.to_string();
        let contended = || Fault("the directory never held still".to_string());
        self.blocking(move |door| {
            door.act(
                |dir| set_on(dir, &realm, ou_of.as_deref(), &changes),
                contended,
            )
        })
        .await?
    }
}

/// `stampEntry()`: on a policy, or on `ou=policies` itself where `name` is
/// `None`. False where there is no such entry.
fn set_on(
    dir: &Arc<LiveDir>,
    realm: &str,
    name: Option<&str>,
    changes: &[(&'static str, String)],
) -> Asked<bool> {
    let mut tree = dir.tree();
    let Some(r) = LiveDir::realm_index(&tree, realm) else {
        return Ok(false);
    };
    let held = match name {
        Some(name) => crate::family_gate::policy_entry(&tree, r, name),
        None => {
            let dn = format!("ou=policies,{}", tree.realms()[r].base);
            tree.get(r, &dn)
        }
    };
    let Some(held) = held.cloned() else {
        return Ok(false);
    };
    let mut attributes: Vec<(String, Vec<String>)> = held
        .attributes
        .iter()
        .map(|(name, values)| (name.clone(), values.clone()))
        .collect();
    let mut set = |name: &str, values: Vec<String>| {
        attributes.retain(|(held, _)| !held.eq_ignore_ascii_case(name));
        attributes.push((name.to_string(), values));
    };
    for (name, value) in changes {
        set(name, vec![value.clone()]);
    }
    if name.is_none() {
        let mut classes = held.values("objectclass").to_vec();
        let is_there = |c: &String| c.eq_ignore_ascii_case(REPOSITORY_CLASS);
        if !classes.iter().any(is_there) {
            classes.push(REPOSITORY_CLASS.to_string());
        }
        set("objectClass", classes);
    }
    tree.put_entry(r, &held.dn, &attributes, held.origin.as_deref(), None)
        .map_err(|e| Fault(e.message))?;
    if let Some(created) = &held.created_at {
        tree.restamp_created(r, &held.dn, created);
    }
    Ok(true)
}

/// The repository's revision as `ou=policies` records it; `None` where the
/// realm has no container.
#[tracing::instrument(level = "debug", skip(dir))]
pub(crate) fn recorded(dir: &LiveDir, realm: &str) -> Option<Recorded> {
    dir.with(|tree| {
        let r = LiveDir::realm_index(tree, realm)?;
        let dn = format!("ou=policies,{}", tree.realms()[r].base);
        let held = tree.get(r, &normalize_dn(Some(&dn)))?;
        Some(Recorded {
            revision: held
                .first("xacmlrepositoryrevision")
                .and_then(|n| n.trim().parse().ok()),
            digest: held
                .first("xacmlrepositorydigest")
                .unwrap_or("")
                .to_string(),
        })
    })
}

#[async_trait]
impl Stamps for Shared {
    fn recorded(&self, realm: &str) -> Asked<Option<Recorded>> {
        Ok(recorded(self.door.dir(), realm))
    }
    async fn stamp(
        &self,
        realm: &str,
        name: &str,
        revision: u64,
        digest: &str,
    ) -> Asked<bool> {
        let changes = vec![
            ("xacmlRevision", revision.to_string()),
            ("xacmlRevisionDigest", digest.to_string()),
        ];
        self.set(realm, Some(name.to_string()), changes).await
    }
    async fn record(&self, realm: &str, to: &Recorded) -> Asked<bool> {
        let mut changes = vec![("xacmlRepositoryDigest", to.digest.clone())];
        if let Some(revision) = to.revision {
            changes.push(("xacmlRepositoryRevision", revision.to_string()));
        }
        self.set(realm, None, changes).await
    }
}

#[async_trait]
impl Numbers for Shared {
    // Raising a counter to 0 raises nothing and says what it is at.
    async fn highest(&self, realm: &str) -> Asked<u64> {
        match self.counters.advance(SCOPE, COUNTER, 0, realm).await {
            Advance::Ok => Ok(0),
            Advance::Behind(at) => Ok(u64::try_from(at).unwrap_or(0)),
            Advance::Unproved(why) => Err(Fault(why)),
        }
    }
    async fn next(&self, realm: &str, floor: u64) -> Asked<u64> {
        let mut at = floor.max(self.highest(realm).await?);
        for _ in 0..NUMBER_TRIES {
            let next = at + 1;
            let wanted = i64::try_from(next)
                .map_err(|_| Fault("the counter is at its end".into()))?;
            match self.counters.advance(SCOPE, COUNTER, wanted, realm).await {
                Advance::Ok => return Ok(next),
                Advance::Behind(taken) => {
                    at = next.max(u64::try_from(taken).unwrap_or(0));
                }
                Advance::Unproved(why) => return Err(Fault(why)),
            }
        }
        Err(Fault(
            "every number asked for was already taken".to_string(),
        ))
    }
    async fn claim(&self, realm: &str, value: &str) -> Asked<Claimed> {
        let most = CLAIM.as_millis() as f64;
        match self.claims.claim(SCOPE, value, realm, most).await {
            Ok(claim) => Ok(Claimed::Taken(claim.handle.to_string())),
            Err(ClaimRefused::Held) => Ok(Claimed::Held),
            Err(ClaimRefused::Store(why)) => Err(Fault(why)),
        }
    }
    async fn release(&self, handle: &str) {
        match serde_json::from_str::<Json>(handle) {
            Ok(handle) => self.claims.release(&handle).await,
            Err(e) => tracing::warn!("xacml: a claim was not released: {e}"),
        }
    }
    async fn wait(&self, _: &str, _: &str) {
        tokio::time::sleep(CLAIM_POLL).await;
        // What the other numbered is in the live directory by now, or is not
        // yet and is looked for again.
        if let Err(fault) = self.blocking(Door::refresh).await {
            tracing::debug!("xacml: the policies were not read again: {fault}");
        }
    }
}
