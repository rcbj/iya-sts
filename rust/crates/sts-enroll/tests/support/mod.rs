// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the integration tests share: an in-memory directory, development's
//! password door, an empty roster, a keystore that seals nothing, local
//! claims, a certificate authority built for the run, and the three
//! families over them.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)] // tests

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::settings::Settings;
use sts_credentials::limits::{MemoryBuckets, RateLimiter};
use sts_enroll::acme::store::AcmeStore;
use sts_enroll::acme::Acme;
use sts_enroll::core::{Core, CoreDeps, Entry, Outcome, Refusal};
use sts_enroll::est::{Est, EstStore};
use sts_enroll::http::Req;
use sts_enroll::ports::*;
use sts_enroll::scep::{Scep, ScepStore};
use sts_pki::authority::{Authority, MemoryRows, PkiConfig};
use sts_threads::crypto::{CryptoPool, PoolError};

// ---------------------------------------------------------------------
// The fakes.
// ---------------------------------------------------------------------

/// Every application declares every family.
struct Declares;

impl IssuanceGate for Declares {
    fn certificate_allowed(&self, _application: &str, _family: &str) -> bool {
        true
    }
}

/// A register of devices that holds none and takes none.
struct NoDevices;

fn no_register<T>() -> Outcome<T> {
    let code = sts_core::errors::codes::STS_DEVICE_0028;
    Err(Refusal::new(code, 503, "no register of devices"))
}

#[async_trait::async_trait]
impl Devices for NoDevices {
    async fn by_id(&self, _: &str) -> Outcome<Option<Device>> {
        Ok(None)
    }
    async fn holder(&self, _: &str) -> Outcome<Option<String>> {
        Ok(None)
    }
    async fn attested(&self, _: Option<Vec<u8>>, _: &str) -> Outcome<Attested> {
        no_register()
    }
    async fn spend_nonce(&self, _: &[u8], _: &str, _: &str) -> Outcome<()> {
        no_register()
    }
    fn refused(&self, _: &str) {}
    async fn create(
        &self,
        _: &Entry,
        _: &str,
        _: &str,
        _: &str,
    ) -> Outcome<String> {
        no_register()
    }
    async fn withdraw(&self, _: &str, _: &str) {}
    async fn keep(&self, _: DeviceCertificate) -> Outcome<()> {
        no_register()
    }
}

/// The realm's cards: any attestation chains to an anchor, or none does
/// before a test says so; and the tokens recorded, or a register that takes
/// none.
#[derive(Default)]
pub struct Cards {
    pub trusted: std::sync::atomic::AtomicBool,
    pub unread: std::sync::atomic::AtomicBool,
    pub tokens: Mutex<Vec<Json>>,
}

#[async_trait::async_trait]
impl sts_enroll::ports::PivDoor for Cards {
    async fn path(
        &self,
        slot: &[u8],
        above: &[Vec<u8>],
    ) -> Result<sts_enroll::ports::PivPath, String> {
        if !self.trusted.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("no anchor".to_string());
        }
        let mut chain = vec![slot.to_vec()];
        chain.extend(above.iter().cloned());
        Ok(sts_enroll::ports::PivPath {
            chain,
            source: "configured",
        })
    }
    fn principal(&self, _: &str) -> Option<sts_enroll::ports::PrincipalSan> {
        None
    }
    fn record_token(&self, token: &Json) -> Result<(), String> {
        if self.unread.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("the register could not be read".to_string());
        }
        self.tokens.lock().unwrap().push(token.clone());
        Ok(())
    }
}

/// An entry's attributes, by lower-cased name.
pub type Attributes = BTreeMap<String, Vec<String>>;

#[derive(Default)]
pub struct Directory {
    entries: Mutex<BTreeMap<(String, String), Attributes>>,
}

impl Directory {
    /// An entry with exactly these attributes (any case).
    pub fn put(
        &self,
        kind: &str,
        id: &str,
        attrs: &BTreeMap<String, Vec<String>>,
    ) {
        let held = attrs
            .iter()
            .map(|(k, v)| (k.to_lowercase(), v.clone()))
            .collect();
        self.entries
            .lock()
            .unwrap()
            .insert((kind.into(), id.into()), held);
    }

    /// An entry's attributes, by lower-cased name.
    pub fn attributes(
        &self,
        kind: &str,
        id: &str,
    ) -> BTreeMap<String, Vec<String>> {
        self.entries
            .lock()
            .unwrap()
            .get(&(kind.to_string(), id.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    fn add(&self, kind: &str, id: &str, attrs: &[(&str, &[&str])]) {
        let mut map = BTreeMap::new();
        for (k, v) in attrs {
            map.insert(
                k.to_lowercase(),
                v.iter().map(|s| s.to_string()).collect(),
            );
        }
        self.entries
            .lock()
            .unwrap()
            .insert((kind.into(), id.into()), map);
    }
}

impl Entries for Directory {
    fn read(&self, kind: &str, id: &str) -> Option<EntryRead> {
        let held = self.entries.lock().unwrap();
        let attrs = held.get(&(kind.to_string(), id.to_string()))?;
        Some(EntryRead {
            dn: format!("uid={},ou=users,dc=test", id),
            attributes: attrs.clone(),
        })
    }
    fn write(
        &self,
        kind: &str,
        id: &str,
        name: &str,
        values: &[String],
    ) -> bool {
        let mut held = self.entries.lock().unwrap();
        let Some(attrs) = held.get_mut(&(kind.to_string(), id.to_string()))
        else {
            return false;
        };
        if values.is_empty() {
            attrs.remove(&name.to_lowercase());
        } else {
            attrs.insert(name.to_lowercase(), values.to_vec());
        }
        true
    }
    fn holders_with_values(
        &self,
        kind: &str,
        name: &str,
    ) -> Vec<(String, Vec<String>)> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|((k, _), _)| k == kind)
            .filter_map(|((_, id), a)| {
                a.get(&name.to_lowercase()).map(|v| (id.clone(), v.clone()))
            })
            .collect()
    }
    fn subject_for_name(&self, name: &str) -> String {
        format!("urn:uuid:{}", name)
    }
    fn name_for_subject(&self, subject: &str) -> String {
        subject.trim_start_matches("urn:uuid:").to_string()
    }
}

pub struct NoApplications;
impl Applications for NoApplications {
    fn find(&self, _id: &str) -> Option<Application> {
        None
    }
    fn get(&self, _id: &str) -> Option<Application> {
        None
    }
    fn client_secret(&self, _id: &str) -> String {
        String::new()
    }
}

/// Development's password door: anything but `invalid`.
pub struct AnyPassword;
impl Passwords for AnyPassword {
    fn verify<'a>(
        &'a self,
        _n: &'a str,
        password: &'a str,
        _via: &'a str,
        _door: &'a str,
    ) -> BoxFuture<'a, Result<PasswordVerdict, PoolError>> {
        let verdict = PasswordVerdict {
            ok: password != "invalid",
            app_password: None,
            reason: String::new(),
        };
        Box::pin(async move { Ok(verdict) })
    }
}

pub struct NoRoster;
impl Roster for NoRoster {
    fn roles_of(&self, _n: &str, _r: &str) -> Roles {
        Roles::default()
    }
}

pub struct Plain;
impl sts_credentials::ports::Keystore for Plain {
    fn persists(&self) -> bool {
        false
    }
    fn seal(&self, plain: &str, _l: &str, _s: &str) -> Option<String> {
        Some(plain.into())
    }
    fn open(&self, sealed: &str, _l: &str) -> Option<String> {
        Some(sealed.into())
    }
}

#[derive(Default)]
pub struct HeldClaims(Mutex<std::collections::HashSet<String>>);
impl Claims for HeldClaims {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        _ttl: f64,
    ) -> sts_cluster::schedule::BoxFuture<'_, Result<Claim, ClaimRefused>> {
        let key = format!("{}|{}|{}", scope, realm, value);
        let fresh = self.0.lock().unwrap().insert(key.clone());
        Box::pin(async move {
            if fresh {
                Ok(Claim {
                    claimed_at: 0.0,
                    handle: Json::from(key),
                })
            } else {
                Err(ClaimRefused::Held)
            }
        })
    }
    fn release(
        &self,
        handle: &Json,
    ) -> sts_cluster::schedule::BoxFuture<'_, ()> {
        if let Some(k) = handle.as_str() {
            self.0.lock().unwrap().remove(k);
        }
        Box::pin(async {})
    }
}

pub struct Env(Arc<Settings>);
impl sts_credentials::ports::Environment for Env {
    fn setting(&self, key: &str) -> Json {
        Json::from(self.0.value_of(key).as_int())
    }
    fn predicate(&self, _name: &str) -> bool {
        false
    }
    fn now_ms(&self) -> f64 {
        sts_core::time::now_ms_f64()
    }
    fn realm_id(&self) -> String {
        "default".into()
    }
    fn random_bytes(&self, n: usize) -> Vec<u8> {
        sts_crypto::random::random_bytes(n).unwrap()
    }
    fn random_int(&self, min: u64, _max: u64) -> u64 {
        min
    }
    fn hash_secret(&self, p: &str) -> String {
        p.into()
    }
}

/// What was said of a credential.
#[derive(Default)]
pub struct Told(pub std::sync::Mutex<Vec<Json>>);
impl sts_enroll::ports::Signals for Told {
    fn certificate_changed(&self, _: &Json) {}
    fn credential_changed(&self, event: &Json) {
        self.0.lock().unwrap().push(event.clone());
    }
    fn credential_compromised(&self, _: &Json) {}
}

pub struct World {
    pub told: Arc<Told>,
    pub core: Arc<Core>,
    pub directory: Arc<Directory>,
    pub acme: Arc<Acme>,
    pub est: Arc<Est>,
    pub scep: Arc<Scep>,
    pub fields: Arc<Fields>,
    pub cards: Arc<Cards>,
}

pub fn world() -> World {
    world_with(json!({}))
}

pub fn world_with(set: Json) -> World {
    let settings = Arc::new(Settings::new(set, HashMap::new()));
    let mode = Arc::new(Mode::new(settings.clone()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let lifecycle = sts_core::realm_lifecycle::RealmLifecycle::new(
        registry.clone(),
        settings.clone(),
        mode.clone(),
    );
    let handles = sts_core::realm_store::StoreHandles::new();
    let authority = Authority::new(
        Arc::new(MemoryRows::default()),
        PkiConfig::development(),
    );
    let started = authority.start(&[]);
    assert!(started.built, "{:?}", started);
    let directory = Arc::new(Directory::default());
    directory.add(
        "person",
        "alicew",
        &[
            ("mail", &["alicew@example.test"]),
            ("stsCertificateHostName", &["www.alicew.test"]),
        ],
    );
    directory.add("person", "bobw", &[("mail", &["bobw@example.test"])]);
    let quiet = Arc::new(Quiet);
    let cards = Arc::new(Cards::default());
    let told = Arc::new(Told::default());
    let fields = Arc::new(Fields {
        authority: authority.clone(),
        refuse: Default::default(),
        asked: Default::default(),
    });
    let core = Core::new(CoreDeps {
        settings: settings.clone(),
        mode,
        registry,
        lifecycle: Some(lifecycle.clone()),
        authority,
        entries: directory.clone(),
        applications: Arc::new(NoApplications),
        passwords: Arc::new(AnyPassword),
        crypto: CryptoPool::start(2, 64).unwrap(),
        devices: Arc::new(NoDevices),
        piv: cards.clone(),
        roster: Arc::new(NoRoster),
        gate: Arc::new(Declares),
        fields: fields.clone(),
        audit: quiet.clone(),
        signals: told.clone(),
        monitor: quiet,
        keystore: Arc::new(Plain),
        claims: Arc::new(HeldClaims::default()),
        limits: Arc::new(RateLimiter::new(
            Arc::new(Env(settings)),
            Arc::new(MemoryBuckets::default()),
        )),
    });
    World {
        told,
        acme: Acme::new(core.clone(), AcmeStore::declare(&lifecycle, &handles)),
        est: Est::new(core.clone(), EstStore::declare(&lifecycle, &handles)),
        scep: Scep::new(core.clone(), ScepStore::declare(&lifecycle, &handles)),
        core,
        directory,
        fields,
        cards,
    }
}

/// The certificate trust door, as far as a test here needs it: the
/// certificate is signed by one of the realm's Issuing CAs and not on its
/// list. Its fields pass until a test says otherwise.
pub struct Fields {
    pub authority: Arc<Authority>,
    pub refuse: std::sync::atomic::AtomicBool,
    pub asked: std::sync::Mutex<Vec<&'static str>>,
}

impl Fields {
    fn answer(&self, what: &'static str) -> Result<(), CertificateRefused> {
        self.asked.lock().unwrap().push(what);
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
            return Err((
                sts_core::errors::codes::STS_PKI_0238,
                "its fields".to_string(),
            ));
        }
        Ok(())
    }
}

impl CertificateFields for Fields {
    fn credential(
        &self,
        der: &[u8],
        scep: bool,
    ) -> Result<(), CertificateRefused> {
        use sts_pki::x509::read::{verify_signature, Certificate};
        let refused = |code, why: &str| Err((code, why.to_string()));
        let leaf = Certificate::from_der(der).unwrap();
        let realm = sts_core::realm::current_id();
        let row = self.authority.raw_row_for(&realm).unwrap();
        let issuing = row["issuing"].as_object().unwrap();
        let signer = issuing.iter().find(|(_, tier)| {
            let pem = tier["certificatePem"].as_str().unwrap();
            let ca = Certificate::from_pem(pem).unwrap();
            verify_signature(&leaf, &ca).unwrap_or(false)
        });
        let Some((ca, _)) = signer else {
            return refused(
                sts_core::errors::codes::STS_PKI_0020,
                "another authority signed it",
            );
        };
        let serial = sts_pki::der::hex(&leaf.serial);
        if self.authority.is_revoked(&realm, ca, &serial).is_some() {
            return refused(
                sts_core::errors::codes::STS_PKI_0118,
                "it was revoked",
            );
        }
        self.answer(if scep { "scep" } else { "tls" })
    }
    fn signer(&self, _der: &[u8]) -> Result<(), CertificateRefused> {
        self.answer("signer")
    }
}

pub const BASE: &str = "http://localhost";

pub fn req(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Req {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut map = axum::http::HeaderMap::new();
    for (k, v) in headers {
        map.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    map.insert("content-length", body.len().to_string().parse().unwrap());
    Req {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: map,
        text: None,
        body,
        base: BASE.into(),
        address: "127.0.0.1".into(),
        over_tls: false,
        peer_chain: Vec::new(),
    }
}

pub fn json_of(reply: &sts_enroll::http::Reply) -> Json {
    serde_json::from_slice(&reply.body).unwrap_or(Json::Null)
}
