// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A service around the issuing authority: its rows, settings and clock in
//! memory, and what it told and waited for written down.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_pki::authority::{
    Authority, BuildOptions, MemoryRows, PkiConfig, RowStore,
};
use sts_spiffe::attest::join_token::{Claim, ClaimHandle, OneTimeValues};
use sts_spiffe::authority::bundle::{
    Federated, FederatedStore, FederationTrust, MakeRow,
};
use sts_spiffe::authority::{
    Authorities, AuthorityObserver, AuthorityStore, Branch, Change,
    JwtAuthority, Realms, Rotation, SpiffeAuthority, X509Authority,
};
use sts_spiffe::ports::{Clock, Random};

type Rows<T> = Mutex<BTreeMap<String, T>>;

/// What `pause()` runs, for what another node does meanwhile.
type Meanwhile = Box<dyn Fn(usize) + Send>;

#[derive(Default)]
pub struct World {
    pub now: AtomicI64,
    /// Set where many wait at once: none of them moves the clock.
    pub still: AtomicBool,
    pub settings: Rows<BTreeMap<String, Json>>,
    pub held: Rows<Authorities>,
    pub federated: Rows<BTreeMap<String, Federated>>,
    pub shared: AtomicBool,
    pub claimed: Mutex<HashSet<String>>,
    pub claims_down: AtomicBool,
    pub claims_made: AtomicUsize,
    pub pauses: AtomicUsize,
    pub meanwhile: Mutex<Option<Meanwhile>>,
    pub rotations: Mutex<Vec<Rotation>>,
    pub changed: Mutex<Vec<String>>,
    pub reissued: AtomicUsize,
    pub pki: Mutex<Option<Arc<Authority>>>,
}

impl World {
    pub fn new(now: i64) -> Arc<World> {
        let w = World::default();
        w.now.store(now, SeqCst);
        Arc::new(w)
    }

    pub fn set(&self, realm: &str, key: &str, value: Json) {
        let mut all = self.settings.lock().unwrap();
        let own = all.entry(realm.into()).or_default();
        own.insert(key.into(), value);
    }

    /// A realm with the settings' own defaults.
    pub fn realm(&self, id: &str, trust_domain: &str) {
        for (key, value) in [
            ("spiffe.trustDomain", json!(trust_domain)),
            ("spiffe.x509KeyType", json!("ec-p256")),
            ("spiffe.jwtKeyType", json!("ec-p256")),
            ("spiffe.caTtl", json!(86400)),
            ("spiffe.svidTtl", json!(3600)),
            ("spiffe.jwtSvidTtl", json!(300)),
            ("spiffe.refreshHint", json!(300)),
            ("spiffe.svidSubject", json!("C=US,O=SPIRE")),
            ("spiffe.caSubject", json!("CN={kind} ({trustDomain})")),
            ("spiffe.retainedAuthorities", json!(4)),
            ("spiffe.maxFederatedBundles", json!(32)),
        ] {
            self.set(id, key, value);
        }
    }

    pub fn authority(self: &Arc<World>, rows: MemoryRows) -> SpiffeAuthority {
        let pki = Authority::new(Arc::new(rows), PkiConfig::development());
        *self.pki.lock().unwrap() = Some(pki.clone());
        SpiffeAuthority {
            process_trust_domain: "example.org".into(),
            pki,
            branch: self.clone(),
            store: self.clone(),
            federated: self.clone(),
            federation: self.clone(),
            realms: self.clone(),
            claims: self.clone(),
            observer: self.clone(),
            clock: self.clone(),
            random: self.clone(),
            shadows_told: Mutex::default(),
        }
    }
}

/// What Node stored for a realm.
pub fn held_from(row: &Json) -> Authorities {
    let list = |name: &str| row[name].as_array().unwrap().iter();
    Authorities {
        trust_domain: row["trustDomain"].as_str().unwrap().into(),
        sequence: row["sequence"].as_i64().unwrap(),
        x509: list("x509").map(X509Authority::from_json).collect(),
        jwt: list("jwt").map(JwtAuthority::from_json).collect(),
    }
}

pub fn pki_rows(v: &Json) -> MemoryRows {
    let rows = MemoryRows::new();
    for (scope, row) in v.as_object().unwrap() {
        rows.attach(scope, Some(row));
    }
    rows
}

impl Clock for World {
    fn now_ms(&self) -> i64 {
        self.now.load(SeqCst)
    }
}

impl Random for World {
    fn bytes(&self, n: usize) -> Result<Vec<u8>, String> {
        Ok(vec![7; n])
    }
    fn string(&self, _: &str, n: usize) -> Result<String, String> {
        Ok("a".repeat(n))
    }
}

impl Realms for World {
    fn others(&self) -> Vec<String> {
        let all = self.settings.lock().unwrap();
        all.keys().filter(|k| !k.is_empty()).cloned().collect()
    }
    fn value(&self, realm: &str, key: &str) -> Json {
        let all = self.settings.lock().unwrap();
        let own = all.get(realm).and_then(|own| own.get(key));
        own.cloned().unwrap_or(Json::Null)
    }
    fn retiring(&self, realm: &str) -> Option<String> {
        (realm == "leaving").then(|| "It is being removed.".into())
    }
}

#[async_trait]
impl AuthorityStore for World {
    fn read(&self, realm: &str) -> Result<Authorities, String> {
        if realm == "unreadable" {
            return Err("the row cannot be read".into());
        }
        Ok(self
            .held
            .lock()
            .unwrap()
            .get(realm)
            .cloned()
            .unwrap_or_default())
    }
    fn change(
        &self,
        realm: &str,
        change: Change<'_>,
    ) -> Result<Authorities, String> {
        let mut all = self.held.lock().unwrap();
        let held = all.entry(realm.into()).or_default();
        // A store may find its row was changed meanwhile and run it again.
        change(&mut held.clone());
        change(held);
        Ok(held.clone())
    }
    async fn establish(
        &self,
        realm: &str,
        change: Change<'_>,
    ) -> Result<Authorities, String> {
        self.change(realm, change)
    }
    fn arbitrates(&self) -> bool {
        self.shared.load(SeqCst)
    }
    async fn latest(&self, realm: &str) -> Result<Authorities, String> {
        AuthorityStore::read(self, realm)
    }
    async fn pause(&self, ms: u64) {
        if !self.still.load(SeqCst) {
            self.now.fetch_add(ms as i64, SeqCst);
        }
        let so_far = self.pauses.fetch_add(1, SeqCst) + 1;
        if let Some(run) = &*self.meanwhile.lock().unwrap() {
            run(so_far);
        }
        tokio::task::yield_now().await;
    }
}

#[async_trait]
impl OneTimeValues for World {
    async fn claim(&self, scope: &str, value: &str, _: i64) -> Claim {
        if self.claims_down.load(SeqCst) {
            return Claim::Unavailable("it is down".into());
        }
        let key = format!("{scope} {value}");
        if !self.claimed.lock().unwrap().insert(key.clone()) {
            return Claim::Used;
        }
        self.claims_made.fetch_add(1, SeqCst);
        Claim::Taken(ClaimHandle(key))
    }
    async fn release(&self, handle: &ClaimHandle) {
        self.claimed.lock().unwrap().remove(&handle.0);
    }
}

#[async_trait]
impl Branch for World {
    async fn refresh(&self, _: &str) {}
    async fn reissue(&self, realm: &str) -> Result<(), String> {
        self.reissued.fetch_add(1, SeqCst);
        let pki = self.pki.lock().unwrap().clone().unwrap();
        pki.build_scope(realm, &BuildOptions::default())
            .map(|_| ())
            .map_err(|r| r.errors.join(" "))
    }
}

impl AuthorityObserver for World {
    fn rotated(&self, rotation: &Rotation) {
        self.rotations.lock().unwrap().push(rotation.clone());
    }
    fn federation_changed(&self, realm: &str) {
        self.changed.lock().unwrap().push(realm.into());
    }
}

impl FederatedStore for World {
    fn read(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Option<Federated>, String> {
        let all = self.federated.lock().unwrap();
        Ok(all.get(realm).and_then(|own| own.get(name)).cloned())
    }
    fn all(&self, realm: &str) -> Result<Vec<Federated>, String> {
        let all = self.federated.lock().unwrap();
        let own = all.get(realm).map(|own| own.values().cloned().collect());
        Ok(own.unwrap_or_default())
    }
    fn put(
        &self,
        realm: &str,
        name: &str,
        make: MakeRow<'_>,
    ) -> Result<Option<bool>, String> {
        let mut all = self.federated.lock().unwrap();
        let own = all.entry(realm.into()).or_default();
        let Some(row) = make(own.get(name), own.len()) else {
            return Ok(None);
        };
        Ok(Some(own.insert(name.into(), row).is_none()))
    }
    fn remove(&self, realm: &str, name: &str) -> Result<bool, String> {
        let mut all = self.federated.lock().unwrap();
        Ok(all.entry(realm.into()).or_default().remove(name).is_some())
    }
}

impl FederationTrust for World {
    fn trusts(&self, _: &str, trust_domain: &str) -> bool {
        trust_domain != "untrusted.example"
    }
    fn authority_problem(&self, _: &str, x5c: &Json) -> Option<String> {
        (x5c == "cmVmdXNlZA==").then(|| "it is refused".into())
    }
}
