// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The ports filled for a test: two directories in memory, a clock that is
//! told the time, an outbound door that answers what it was given and keeps
//! what it was asked, and this service's own hierarchy as rows.

#![allow(clippy::unwrap_used)] // a test file
#![allow(dead_code)] // each test file uses its own part of it

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use indexmap::IndexMap;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::ErrorCode;
use sts_core::mode::Mode;
use sts_core::realm::{Realm, RealmEnvironment, RealmRegistry};
use sts_core::settings::Settings;
use sts_crypto::algorithms::{Cause, SignaturePolicy, Surface};
use sts_crypto::keys::KeyPolicy;
use sts_crypto::signature_policy::RealmSignaturePolicy;
use sts_trust::checks::Checks;
use sts_trust::door::{Door, Parts};
use sts_trust::files::ConfinedFiles;
use sts_trust::paths::Paths;
use sts_trust::ports::{
    Assignments, AuditSink, BoxFuture, CertificateRow, ChainStore,
    ClientTruststore, Clock, Counts, DoorStore, HeldKeys, HttpOutcome,
    HttpRequest, LastRefusal, LdapAttributes, LdapOutcome, LdapRequest, Nonces,
    Outbound, OwnAuthorities, PresentedRow, SignerDirectory, SignerRow,
    SpiffeBundle, SpiffeBundles, StoreRow, SystemRoots, TruststoreDirectory,
};
use sts_trust::realm_chain::RealmChains;
use sts_trust::revocation::{Revocation, Sources as RevocationSources};
use sts_trust::rules::Rules;
use sts_trust::signers::SignerTruststore;
use sts_trust::truststores::{Sources, Truststores};
use sts_trust::Fault;

/// Members that are not Node's answer to the question: moments read off a
/// clock that moved while Node worked.
pub const NOT_COMPARED: [&str; 1] = ["addedAt"];

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn unb64(v: &Json) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap_or("")).unwrap()
}

fn strings(list: &Json) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect()
}

pub fn digest(bytes: &[u8]) -> String {
    sts_pki::listener::fingerprint_colon_hex(bytes)
        .replace(':', "")
        .to_lowercase()
}

pub fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
        .split_whitespace()
        .collect();
    STANDARD.decode(body).unwrap_or_default()
}

/// Runs `work` on a stack of one megabyte, half of what a request thread
/// has: these questions ask others, one in the other, and a stack that runs
/// out ends the process and not the request. Its clock goes on by itself
/// where it is `paused` and everybody waits.
pub fn on_a_small_stack<F: Future<Output = ()>>(
    paused: bool,
    work: impl FnOnce() -> F + Send + 'static,
) {
    let small = std::thread::Builder::new().stack_size(1 << 20);
    let run = small.spawn(move || {
        let mut one = tokio::runtime::Builder::new_current_thread();
        one.enable_all()
            .start_paused(paused)
            .build()
            .unwrap()
            .block_on(work());
    });
    run.unwrap().join().unwrap();
}

/// A clock that is told the time.
#[derive(Default)]
pub struct Told(pub AtomicI64);

impl Clock for Told {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The outbound door: what it was given to answer, in order for one
/// address, and what it was asked and had not been given.
#[derive(Default)]
pub struct Web {
    pub given: Mutex<Vec<(String, HttpOutcome)>>,
    /// What a directory answers, by the name it is asked for.
    pub searches: Mutex<Vec<(String, LdapOutcome)>>,
    pub asked: Mutex<Vec<HttpRequest>>,
    pub strays: Mutex<Vec<String>>,
    pub nonces: Mutex<Vec<[u8; 32]>>,
    /// The outbound policy's answer: why the list refuses a host (`None`
    /// where it does not), and why the host may not be dialled.
    pub refusal: Mutex<Option<Option<String>>>,
    pub vetted: Mutex<String>,
    /// How long each answer takes.
    pub takes: Mutex<Duration>,
    pub running: AtomicUsize,
}

impl Nonces for Web {
    fn nonce(&self) -> Result<[u8; 32], String> {
        let mut held = self.nonces.lock().unwrap();
        if held.is_empty() {
            return Ok([7; 32]);
        }
        Ok(held.remove(0))
    }
}

impl Outbound for Web {
    fn list_permits(&self, _host: &str) -> Result<(), Option<String>> {
        self.refusal.lock().unwrap().clone().map_or(Ok(()), Err)
    }

    fn vet_host<'a>(
        &'a self,
        _host: &'a str,
        _chain_named: bool,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        let why = self.vetted.lock().unwrap().clone();
        Box::pin(async move {
            if why.is_empty() {
                Ok(None)
            } else {
                Err(why)
            }
        })
    }

    fn vet_exempt_host<'a>(
        &'a self,
        _host: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn http(&self, request: HttpRequest) -> BoxFuture<'_, HttpOutcome> {
        Box::pin(async move {
            self.running.fetch_add(1, Ordering::SeqCst);
            self.asked.lock().unwrap().push(request.clone());
            let takes = *self.takes.lock().unwrap();
            if !takes.is_zero() {
                tokio::time::sleep(takes).await;
            }
            if request.url.starts_with("http://127.0.0.1:1/") {
                return HttpOutcome::Failed(
                    "ECONNREFUSED — connect ECONNREFUSED 127.0.0.1:1"
                        .to_string(),
                );
            }
            let mut given = self.given.lock().unwrap();
            let Some(at) = given.iter().position(|(u, _)| *u == request.url)
            else {
                self.strays.lock().unwrap().push(request.url.clone());
                return HttpOutcome::Failed("not given".to_string());
            };
            match given.remove(at).1 {
                HttpOutcome::Answered { body, .. }
                    if body.len() > request.cap =>
                {
                    HttpOutcome::TooLarge
                }
                other => other,
            }
        })
    }

    fn ldap(&self, request: LdapRequest) -> BoxFuture<'_, LdapOutcome> {
        let asked = format!(
            "{} {} {}",
            request.dn.replace(", ", ","),
            request.filter,
            request.attributes.join(",")
        );
        let mut held = self.searches.lock().unwrap();
        let at = held.iter().position(|(one, _)| *one == asked);
        let outcome = match at {
            Some(at) => held.remove(at).1,
            None => {
                self.strays.lock().unwrap().push(format!("ldap {asked}"));
                LdapOutcome::Failed("not given".to_string())
            }
        };
        Box::pin(async move { outcome })
    }
}

/// The builder's record of one search.
fn search(one: &Json) -> (String, LdapOutcome) {
    let asked = format!(
        "{} {} {}",
        one["dn"].as_str().unwrap().replace(", ", ","),
        one["filter"].as_str().unwrap(),
        strings(&one["attributes"]).join(",")
    );
    let entry = |e: &Json| -> LdapAttributes {
        e.as_array()
            .unwrap()
            .iter()
            .map(|pair| {
                let values = strings(&pair[1])
                    .iter()
                    .map(|b| STANDARD.decode(b).unwrap())
                    .collect();
                (pair[0].as_str().unwrap().to_string(), values)
            })
            .collect()
    };
    let outcome = match one["outcome"].as_str().unwrap() {
        "referral" => {
            LdapOutcome::Referred(vec!["ldaps://elsewhere.example/x".into()])
        }
        "absent" => LdapOutcome::SearchFailed("No Such Object".into()),
        _ => LdapOutcome::Done {
            status: 0,
            entries: one["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(entry)
                .collect(),
        },
    };
    (asked, outcome)
}

/// Both directories, able to fail.
#[derive(Default)]
pub struct Directories {
    pub failing: Mutex<HashSet<String>>,
    signers: Mutex<HashMap<String, IndexMap<String, SignerRow>>>,
    stores: Mutex<HashMap<String, IndexMap<String, Held>>>,
    assignments: Mutex<HashMap<String, Assignments>>,
}

#[derive(Default)]
struct Held {
    row: StoreRow,
    certs: IndexMap<String, CertificateRow>,
}

impl Directories {
    fn ready(&self, which: &str) -> Result<(), Fault> {
        if self.failing.lock().unwrap().contains(which) {
            return Err(Fault::new("the directory did not answer"));
        }
        Ok(())
    }
}

impl SignerDirectory for Directories {
    fn list(&self, realm: &str) -> Result<Vec<SignerRow>, Fault> {
        self.ready("signers")?;
        let held = self.signers.lock().unwrap();
        Ok(held
            .get(realm)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default())
    }

    fn put(&self, realm: &str, row: &SignerRow) -> Result<bool, Fault> {
        self.ready("signers")?;
        self.signers
            .lock()
            .unwrap()
            .entry(realm.to_string())
            .or_default()
            .insert(row.fingerprint.clone(), row.clone());
        Ok(true)
    }

    fn remove(&self, realm: &str, fingerprint: &str) -> Result<bool, Fault> {
        self.ready("signers")?;
        Ok(self
            .signers
            .lock()
            .unwrap()
            .entry(realm.to_string())
            .or_default()
            .shift_remove(fingerprint)
            .is_some())
    }
}

impl TruststoreDirectory for Directories {
    fn list_stores(&self, realm: &str) -> Result<Vec<StoreRow>, Fault> {
        self.ready("truststores")?;
        let held = self.stores.lock().unwrap();
        Ok(held
            .get(realm)
            .map(|m| m.values().map(|h| h.row.clone()).collect())
            .unwrap_or_default())
    }

    fn put_store(&self, realm: &str, row: &StoreRow) -> Result<bool, Fault> {
        self.ready("truststores")?;
        let mut held = self.stores.lock().unwrap();
        held.entry(realm.to_string())
            .or_default()
            .entry(row.name.clone())
            .or_default()
            .row = row.clone();
        Ok(true)
    }

    fn remove_store(&self, realm: &str, name: &str) -> Result<bool, Fault> {
        self.ready("truststores")?;
        let mut held = self.stores.lock().unwrap();
        Ok(held
            .entry(realm.to_string())
            .or_default()
            .shift_remove(name)
            .is_some())
    }

    fn list_certs(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Vec<CertificateRow>, Fault> {
        self.ready("truststores")?;
        let held = self.stores.lock().unwrap();
        Ok(held
            .get(realm)
            .and_then(|m| m.get(name))
            .map(|h| h.certs.values().cloned().collect())
            .unwrap_or_default())
    }

    fn put_cert(
        &self,
        realm: &str,
        name: &str,
        row: &CertificateRow,
    ) -> Result<bool, Fault> {
        self.ready("truststores")?;
        let mut held = self.stores.lock().unwrap();
        let store = held.get_mut(realm).and_then(|m| m.get_mut(name));
        Ok(store.is_some_and(|h| {
            h.certs.insert(row.fingerprint.clone(), row.clone());
            true
        }))
    }

    fn remove_cert(
        &self,
        realm: &str,
        name: &str,
        fingerprint: &str,
    ) -> Result<bool, Fault> {
        self.ready("truststores")?;
        let mut held = self.stores.lock().unwrap();
        Ok(held
            .get_mut(realm)
            .and_then(|m| m.get_mut(name))
            .is_some_and(|h| h.certs.shift_remove(fingerprint).is_some()))
    }

    fn read_assignments(&self, realm: &str) -> Result<Assignments, Fault> {
        self.ready("truststores")?;
        Ok(self
            .assignments
            .lock()
            .unwrap()
            .get(realm)
            .cloned()
            .unwrap_or_default())
    }

    fn write_assignments(
        &self,
        realm: &str,
        held: &Assignments,
    ) -> Result<bool, Fault> {
        self.ready("truststores")?;
        self.assignments
            .lock()
            .unwrap()
            .insert(realm.to_string(), held.clone());
        Ok(true)
    }
}

/// This service's own hierarchy, as its rows.
#[derive(Default)]
pub struct Own {
    pub rows: Vec<(String, Json)>,
    pub anchors: Map<String, Json>,
    pub revoked: Mutex<HashMap<(String, String, String), Json>>,
}

fn serial(text: &str) -> String {
    text.trim_start_matches('0').to_lowercase()
}

impl OwnAuthorities for Own {
    fn rows(&self) -> Vec<(String, Json)> {
        self.rows.clone()
    }

    fn row(&self, scope: &str) -> Option<Json> {
        self.rows
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, row)| row.clone())
    }

    fn trust_anchors(&self, scope: &str) -> Vec<String> {
        self.anchors.get(scope).map(strings).unwrap_or_default()
    }

    fn revoked(&self, scope: &str, ca: &str, number: &str) -> Option<Json> {
        self.revoked
            .lock()
            .unwrap()
            .get(&(scope.to_string(), ca.to_string(), serial(number)))
            .cloned()
    }
}

#[derive(Default)]
pub struct Roots {
    pub system: Vec<String>,
    pub bundled: Vec<String>,
}

impl SystemRoots for Roots {
    fn pems(&self) -> Vec<String> {
        self.system.clone()
    }
    fn bundled(&self) -> Vec<String> {
        self.bundled.clone()
    }
    fn in_cluster_ca(&self) -> String {
        String::new()
    }
}

/// The ports nothing here has an answer for.
#[derive(Default)]
pub struct Nothing {
    /// Each realm's own SPIFFE trust domain and bundle.
    pub spiffe: Json,
}

impl ClientTruststore for Nothing {
    fn anchor_pems(&self) -> Vec<String> {
        Vec::new()
    }
}

impl SpiffeBundles for Nothing {
    fn trust_domain(&self, realm: &str) -> String {
        self.spiffe[realm]["trustDomain"]
            .as_str()
            .unwrap_or("example.org")
            .to_string()
    }
    fn bundle(&self, realm: &str, trust_domain: &str) -> SpiffeBundle {
        if trust_domain != self.trust_domain(realm) {
            return SpiffeBundle::default();
        }
        let own = &self.spiffe[realm];
        SpiffeBundle {
            own: true,
            pems: strings(&own["pems"]),
            jwt_keys: own["jwtKeys"].as_array().cloned().unwrap_or_default(),
        }
    }
    fn federated(&self, _realm: &str) -> Vec<String> {
        Vec::new()
    }
}

impl HeldKeys for Nothing {
    fn holds_signing_key(&self, _pem: &str) -> bool {
        false
    }
}

/// The counters and the audit log.
#[derive(Default)]
pub struct Written {
    pub counts: Mutex<HashMap<(String, String), Counts>>,
    pub audit: Mutex<HashMap<String, Json>>,
    pub rows: Mutex<Vec<(ErrorCode, Json)>>,
    pub chains: Mutex<IndexMap<String, PresentedRow>>,
}

impl DoorStore for Written {
    fn count(&self, realm: &str, purpose: &str, refusal: Option<LastRefusal>) {
        let mut held = self.counts.lock().unwrap();
        let one = held
            .entry((realm.to_string(), purpose.to_string()))
            .or_default();
        one.assessed += 1;
        if let Some(r) = refusal {
            one.refused += 1;
            one.last_refusal = Some(r);
        }
    }

    fn counts(&self, realm: &str, purpose: &str) -> Vec<Counts> {
        self.counts
            .lock()
            .unwrap()
            .get(&(realm.to_string(), purpose.to_string()))
            .cloned()
            .into_iter()
            .collect()
    }

    fn last_audit(&self, realm: &str) -> Option<Json> {
        self.audit.lock().unwrap().get(realm).cloned()
    }

    fn set_last_audit(&self, realm: &str, audit: Json) {
        self.audit.lock().unwrap().insert(realm.to_string(), audit);
    }
}

impl AuditSink for Written {
    fn failure(&self, code: ErrorCode, row: Json) {
        self.rows.lock().unwrap().push((code, row));
    }
}

impl ChainStore for Written {
    fn get(&self, key: &str) -> Option<PresentedRow> {
        self.chains.lock().unwrap().get(key).cloned()
    }

    fn update(
        &self,
        key: &str,
        _max: usize,
        update: &mut dyn FnMut(Option<&PresentedRow>) -> Option<PresentedRow>,
    ) {
        let mut held = self.chains.lock().unwrap();
        if let Some(next) = update(held.get(key)) {
            held.insert(key.to_string(), next);
        }
    }

    fn entries(&self) -> Vec<(String, PresentedRow)> {
        self.chains
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    fn next_pull(&self) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(50)))
    }
}

struct Env;

impl RealmEnvironment for Env {
    fn enabled(&self) -> bool {
        true
    }
    fn path_segment(&self) -> String {
        "realm".to_string()
    }
    fn global_domain(&self) -> String {
        "example.com".to_string()
    }
    fn reserved(&self) -> Vec<String> {
        Vec::new()
    }
    fn est_labels(&self) -> Vec<String> {
        Vec::new()
    }
}

thread_local! {
    /// The signature policy of the world made on this thread. The installed
    /// one is the process's and the tests of a binary run beside each
    /// other: installing each world's own let one that set product put its
    /// RSA floor on another's certificates.
    static POLICY: RefCell<Option<Arc<RealmSignaturePolicy>>> =
        const { RefCell::new(None) };
}

/// The runtime installs the realm's policy once; here it is asked of the
/// thread. A thread no world was made on (a worker of a runtime with
/// several) has the policy of settings nobody has set.
struct PerThread(RealmSignaturePolicy);

impl PerThread {
    fn ask<T>(&self, f: impl FnOnce(&dyn SignaturePolicy) -> T) -> T {
        let own = POLICY.with(|p| p.borrow().clone());
        f(own.as_deref().unwrap_or(&self.0))
    }
}

impl SignaturePolicy for PerThread {
    fn accept_cause(&self, surface: Surface, alg: &str) -> Option<Cause> {
        self.ask(|p| p.accept_cause(surface, alg))
    }
    fn key_policy(&self) -> Option<KeyPolicy> {
        self.ask(|p| p.key_policy())
    }
    fn peer_rsa_floor(&self) -> u32 {
        self.ask(|p| p.peer_rsa_floor())
    }
}

fn policy_of_this_thread(settings: &Arc<Settings>, mode: &Arc<Mode>) {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let unset = Arc::new(Settings::new(Json::Null, HashMap::new()));
        let theirs = Arc::new(Mode::new(unset.clone()));
        sts_crypto::signature_policy::install(Arc::new(PerThread(
            RealmSignaturePolicy::new(unset, theirs),
        )));
    });
    let own = RealmSignaturePolicy::new(settings.clone(), mode.clone());
    POLICY.with(|p| *p.borrow_mut() = Some(Arc::new(own)));
}

pub struct World {
    pub settings: Arc<Settings>,
    pub realms: Arc<RealmRegistry>,
    pub clock: Arc<Told>,
    pub web: Arc<Web>,
    pub directories: Arc<Directories>,
    pub own: Arc<Own>,
    pub written: Arc<Written>,
    pub signers: Arc<SignerTruststore>,
    pub truststores: Arc<Truststores>,
    pub revocation: Arc<Revocation>,
    pub chains: Arc<RealmChains>,
    pub door: Arc<Door>,
    set: Mutex<BTreeMap<String, String>>,
    /// What Node fetched during the step.
    expected: Mutex<Vec<Json>>,
    /// Where the builder kept its CA file, and where it is here.
    ca_file: std::path::PathBuf,
    /// The same of the CRL issuers it named.
    issuers_file: std::path::PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        std::fs::remove_file(&self.ca_file).unwrap();
        std::fs::remove_file(&self.issuers_file).unwrap();
    }
}

impl World {
    /// Over what a vector file holds; `Json::Null` for a world of its own.
    pub fn new(v: &Json) -> World {
        let settings = Arc::new(Settings::new(
            Json::Null,
            HashMap::from([(
                "STS_SECURITY_FILE_ROOTS".to_string(),
                std::env::temp_dir().to_string_lossy().to_string(),
            )]),
        ));
        let mode = Arc::new(Mode::new(settings.clone()));
        // The composition root's: without it no RSA floor is asked.
        policy_of_this_thread(&settings, &mode);
        let realms = Arc::new(RealmRegistry::new(Arc::new(Env)));
        for one in v["realms"].as_array().into_iter().flatten() {
            realms.insert(Realm {
                id: one["id"].as_str().unwrap().to_string(),
                name: one["id"].as_str().unwrap().to_string(),
                description: String::new(),
                builtin: false,
                created_at: Some(0),
                domain: one["domain"].as_str().unwrap().to_string(),
            });
        }
        let rules = Arc::new(Rules::new(
            settings.clone(),
            mode.clone(),
            realms.clone(),
        ));
        let clock = Arc::new(Told::default());
        let web = Arc::new(Web::default());
        let directories = Arc::new(Directories::default());
        let own = Arc::new(Own {
            rows: v["rows"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| (r[0].as_str().unwrap().to_string(), r[1].clone()))
                .collect(),
            anchors: v["anchors"].as_object().cloned().unwrap_or_default(),
            revoked: Mutex::default(),
        });
        let written = Arc::new(Written::default());
        let nothing = Arc::new(Nothing {
            spiffe: v["spiffe"].clone(),
        });
        let system = Arc::new(Roots {
            system: strings(&v["system"]),
            bundled: strings(&v["bundled"]),
        });
        let files = Arc::new(ConfinedFiles::new(settings.clone(), mode));
        let signers = Arc::new(SignerTruststore::new(
            rules.clone(),
            clock.clone(),
            Some(directories.clone()),
        ));
        let truststores = Arc::new(Truststores::new(Sources {
            rules: rules.clone(),
            clock: clock.clone(),
            directory: Some(directories.clone()),
            own: own.clone(),
            signers: signers.clone(),
            client: nothing.clone(),
            spiffe: nothing.clone(),
            system: system.clone(),
            files: files.clone(),
        }));
        let checks = Arc::new(Checks {
            rules: rules.clone(),
            keys: nothing.clone(),
            store: written.clone(),
            audit: written.clone(),
            clock: clock.clone(),
        });
        let paths = Arc::new(Paths {
            rules: rules.clone(),
            truststores: truststores.clone(),
            own: own.clone(),
            clock: clock.clone(),
        });
        let revocation = Arc::new(Revocation::new(RevocationSources {
            rules: rules.clone(),
            truststores: truststores.clone(),
            checks: checks.clone(),
            paths: paths.clone(),
            outbound: web.clone(),
            files,
            chains: written.clone(),
            clock: clock.clone(),
            nonces: web.clone(),
            version: "0.0.0".to_string(),
        }));
        let chains = Arc::new(RealmChains {
            rules: rules.clone(),
            own: own.clone(),
            revocation: revocation.clone(),
            clock: clock.clone(),
        });
        let door = Arc::new(Door::new(Parts {
            rules,
            truststores: truststores.clone(),
            checks,
            paths,
            revocation: revocation.clone(),
            chains: chains.clone(),
            client: nothing,
            system,
            clock: clock.clone(),
        }));
        static WORLDS: AtomicUsize = AtomicUsize::new(0);
        let ca_file = std::env::temp_dir().join(format!(
            "sts-trust-{}-{}.pem",
            std::process::id(),
            WORLDS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&ca_file, v["caFile"].as_str().unwrap_or_default())
            .unwrap();
        let issuers_file = ca_file.with_extension("issuers");
        std::fs::write(
            &issuers_file,
            ["l-issuer", "l-impostor"]
                .map(|n| v["certs"][n].as_str().unwrap_or_default())
                .concat(),
        )
        .unwrap();
        World {
            settings,
            realms,
            clock,
            web,
            directories,
            own,
            written,
            signers,
            truststores,
            revocation,
            chains,
            door,
            set: Mutex::default(),
            expected: Mutex::default(),
            ca_file,
            issuers_file,
        }
    }

    /// The process-wide overrides, exactly these.
    pub fn set(&self, wanted: &[(&str, &str)]) {
        let next: BTreeMap<String, String> = wanted
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut held = self.set.lock().unwrap();
        if *held == next {
            return;
        }
        for key in held.keys() {
            self.settings.clear_override(key);
        }
        for (key, value) in &next {
            self.settings.set_override(key, json!(value)).unwrap();
        }
        *held = next;
    }

    /// A step of the script: its settings, its moment, and what Node was
    /// answered while it ran.
    pub fn begin(&self, s: &Json) {
        let ca_file = self.ca_file.to_string_lossy().to_string();
        let issuers = self.issuers_file.to_string_lossy().to_string();
        let settings = s["settings"].as_object().unwrap();
        let wanted: Vec<(&str, &str)> = settings
            .iter()
            .map(|(k, v)| {
                let v = match k.as_str() {
                    "federation.outboundCaFile" => &ca_file,
                    "pki.revocationCrlIssuersFile" => &issuers,
                    _ => v.as_str().unwrap(),
                };
                (k.as_str(), v)
            })
            .collect();
        self.set(&wanted);
        self.clock
            .0
            .store(s["now"].as_i64().unwrap(), Ordering::SeqCst);
        let permit = &s["permit"];
        *self.web.refusal.lock().unwrap() =
            (permit["ok"] == false).then(|| {
                (permit["kind"] == "internal")
                    .then(|| permit["why"].as_str().unwrap().to_string())
            });
        *self.web.vetted.lock().unwrap() =
            permit["vetted"].as_str().unwrap().to_string();
        let mut given = Vec::new();
        let mut nonces = Vec::new();
        let (searches, fetches): (Vec<&Json>, Vec<&Json>) = s["web"]
            .as_array()
            .unwrap()
            .iter()
            .partition(|one| one["ldap"] == true);
        for one in &fetches {
            let asked = unb64(&one["asked"]);
            // The nonce's OCTET STRING is the last 32 octets of the request.
            if one["contentType"] == "application/ocsp-request" {
                nonces.push(asked[asked.len() - 32..].try_into().unwrap());
            }
            let outcome = if one["silent"] == true {
                HttpOutcome::TimedOut
            } else if one["size"].as_u64().unwrap() > 1_048_576 {
                HttpOutcome::TooLarge
            } else {
                HttpOutcome::Answered {
                    status: one["status"].as_u64().unwrap() as u16,
                    location: one["location"].as_str().unwrap().to_string(),
                    body: unb64(&one["body"]),
                }
            };
            given.push((one["url"].as_str().unwrap().to_string(), outcome));
        }
        *self.web.given.lock().unwrap() = given;
        *self.web.nonces.lock().unwrap() = nonces;
        self.web.asked.lock().unwrap().clear();
        *self.web.searches.lock().unwrap() =
            searches.into_iter().map(search).collect();
        *self.expected() = fetches.into_iter().cloned().collect();
    }

    fn expected(&self) -> std::sync::MutexGuard<'_, Vec<Json>> {
        self.expected.lock().unwrap()
    }

    /// What was fetched that Node did not, or not fetched that Node did, or
    /// asked in other octets.
    pub fn finish(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .web
            .strays
            .lock()
            .unwrap()
            .drain(..)
            .map(|u| format!("  Rust fetched {u}, and Node did not"))
            .collect();
        for (url, _) in self.web.given.lock().unwrap().drain(..) {
            out.push(format!("  Node fetched {url}, and Rust did not"));
        }
        for (asked, _) in self.web.searches.lock().unwrap().drain(..) {
            out.push(format!("  Node searched {asked}, and Rust did not"));
        }
        for one in self.expected().iter() {
            let asked = self.web.asked.lock().unwrap();
            let Some(mine) = asked.iter().find(|r| one["url"] == json!(r.url))
            else {
                continue;
            };
            let body = mine.body.clone().unwrap_or_default();
            if body != unb64(&one["asked"]) && !body.is_empty() {
                out.push(format!(
                    "  {}\n    Node asked {}\n    Rust asked {}",
                    mine.url,
                    one["asked"],
                    b64(&body)
                ));
            }
            if one["contentType"] != json!(mine.content_type)
                || one["accept"] != json!(mine.accept)
            {
                out.push(format!(
                    "  {}: Node {} {}, Rust {} {}",
                    mine.url,
                    one["contentType"],
                    one["accept"],
                    mine.content_type,
                    mine.accept
                ));
            }
        }
        out
    }

    /// Trusts an authority in a realm. That it was ADDED is asserted here:
    /// an addition refused answers `Ok` with its reason, and a test that
    /// goes on without reading it fails later, somewhere else.
    pub fn trust(&self, realm: Option<&str>, pem: &str) {
        let done = self.signers.add(realm, pem, &Default::default()).unwrap();
        assert!(done.refused.is_empty(), "refused: {:?}", done.refused);
        assert_eq!((done.added.len(), done.duplicates), (1, 0));
    }

    pub fn fail(&self, which: &str) {
        let mut held = self.directories.failing.lock().unwrap();
        held.clear();
        if !which.is_empty() {
            held.insert(which.to_string());
        }
    }

    /// The register's entry, as Node's `isRevoked()` answered it.
    pub fn revoke(&self, s: &Json) {
        self.own.revoked.lock().unwrap().insert(
            (
                s["realm"].as_str().unwrap().to_string(),
                s["ca"].as_str().unwrap().to_string(),
                serial(s["serial"].as_str().unwrap()),
            ),
            s["want"]["entry"].clone(),
        );
    }
}
