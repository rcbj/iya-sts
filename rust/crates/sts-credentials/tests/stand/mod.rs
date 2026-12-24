// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm in product mode with no policy, for a credential door a test
//! drives by itself rather than from a recording: people's passwords in a
//! map, a lock whose read the test sets (or fails), the settings a map.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Map, Value as Json};
use sts_cluster::membership::{MemoryClusterStore, StoreClaims};
use sts_cluster::scheduler::Claims;
use sts_core::counters::{Counters, LocalCounters};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::Settings;
use sts_credentials::credentials::{
    Credentials, CredentialsDeps, PendingStores, ResetLink,
};
use sts_credentials::ports::*;
use sts_crypto::secrets::{hash_secret, ScryptCost};

pub struct Stand {
    pub passwords: Mutex<HashMap<String, String>>,
    /// What the read of any account's lock answers.
    pub lock_read: Mutex<Hook<bool>>,
    pub settings: Mutex<Map<String, Json>>,
    /// The one-time code attributes, by `<attribute> <name>`.
    pub codes: Mutex<HashMap<String, String>>,
    /// The attributes whose read fails.
    pub unreadable: Mutex<Vec<String>>,
    pub failures: Mutex<Vec<String>>,
}

impl Default for Stand {
    fn default() -> Stand {
        Stand {
            passwords: Mutex::default(),
            lock_read: Mutex::new(Ok(false)),
            settings: Mutex::default(),
            codes: Mutex::default(),
            unreadable: Mutex::default(),
            failures: Mutex::default(),
        }
    }
}

impl Stand {
    pub fn password(&self, name: &str, plaintext: &str) {
        let hash = hash_secret(plaintext, ScryptCost::default()).unwrap();
        self.passwords.lock().unwrap().insert(name.into(), hash);
    }

    pub fn code(&self, attribute: &str, name: &str) -> Hook<Option<String>> {
        let failing = self.unreadable.lock().unwrap();
        if failing.iter().any(|a| a == attribute) {
            return Err("the directory is unreachable".into());
        }
        let held = self.codes.lock().unwrap();
        Ok(held.get(&format!("{attribute} {name}")).cloned())
    }

    pub fn hold(
        &self,
        attribute: &str,
        name: &str,
        value: Option<&str>,
    ) -> Hook<bool> {
        let mut held = self.codes.lock().unwrap();
        let key = format!("{attribute} {name}");
        match value {
            Some(v) => held.insert(key, v.into()),
            None => held.remove(&key),
        };
        Ok(true)
    }
}

pub fn credentials(stand: &Arc<Stand>) -> Credentials {
    credentials_counting(stand, Arc::new(LocalCounters::default()))
}

/// One node: several over one `counters` are a cluster.
pub fn credentials_counting(
    stand: &Arc<Stand>,
    counters: Arc<dyn Counters>,
) -> Credentials {
    let store = MemoryClusterStore::new(Arc::new(|| 1_766_000_000_000.0));
    credentials_at(stand, counters, StoreClaims::new(store, "a"))
}

/// One node: several over one `claims` spend a recovery code once.
pub fn credentials_at(
    stand: &Arc<Stand>,
    counters: Arc<dyn Counters>,
    claims: Arc<dyn Claims>,
) -> Credentials {
    let settings = Arc::new(Settings::new(Json::Null, HashMap::new()));
    let life = RealmLifecycle::new(
        Arc::new(RealmRegistry::new(Arc::new(SettingsEnvironment::new(
            settings.clone(),
            Vec::new(),
        )))),
        settings.clone(),
        Arc::new(Mode::new(settings)),
    );
    Credentials::new(CredentialsDeps {
        env: stand.clone(),
        policies: stand.clone(),
        keystore: stand.clone(),
        service_accounts: stand.clone(),
        people: stand.clone(),
        observers: stand.clone(),
        directory: Some(stand.clone()),
        pending: PendingStores::declare(&life, &StoreHandles::new()),
        counters,
        claims,
    })
}

impl Environment for Stand {
    fn setting(&self, key: &str) -> Json {
        let held = self.settings.lock().unwrap();
        held.get(key).cloned().unwrap_or(Json::Null)
    }
    fn predicate(&self, name: &str) -> bool {
        name == "verifiesCredentials"
    }
    fn now_ms(&self) -> f64 {
        1_766_000_000_000.0
    }
    fn realm_id(&self) -> String {
        "default".into()
    }
    fn random_bytes(&self, n: usize) -> Vec<u8> {
        vec![7; n]
    }
    fn random_int(&self, min: u64, _max: u64) -> u64 {
        min
    }
    fn hash_secret(&self, plaintext: &str) -> String {
        hash_secret(plaintext, ScryptCost::default()).unwrap()
    }
}

impl CredentialDirectory for Stand {
    fn read_password(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.passwords.lock().unwrap().get(name).cloned())
    }
    fn write_password(
        &self,
        _name: &str,
        _hash: &str,
        _history: Option<&[String]>,
    ) -> Hook<bool> {
        Ok(true)
    }
    fn read_password_reset(&self, _name: &str) -> Hook<bool> {
        Ok(false)
    }
    fn write_password_reset(&self, _name: &str, _on: bool) -> Hook<bool> {
        Ok(true)
    }
    fn read_password_history(&self, _name: &str) -> Hook<Vec<String>> {
        Ok(Vec::new())
    }
    fn is_person(&self, name: &str) -> Hook<bool> {
        Ok(self.passwords.lock().unwrap().contains_key(name))
    }
    fn person_exists(&self, name: &str) -> Hook<bool> {
        self.is_person(name)
    }
    fn read_account_disabled(&self, _name: &str) -> Hook<bool> {
        self.lock_read.lock().unwrap().clone()
    }
    fn read_mfa_required(&self, _name: &str) -> Hook<bool> {
        Ok(false)
    }
    fn write_mfa_required(&self, _: &str, _: bool) -> Hook<bool> {
        Ok(false)
    }
    fn read_totp(&self, name: &str) -> Hook<Option<String>> {
        self.code("totp", name)
    }
    fn write_totp(&self, name: &str, value: Option<&str>) -> Hook<bool> {
        self.hold("totp", name, value)
    }
    fn read_hotp(&self, name: &str) -> Hook<Option<String>> {
        self.code("hotp", name)
    }
    fn write_hotp(&self, name: &str, value: Option<&str>) -> Hook<bool> {
        self.hold("hotp", name, value)
    }
    fn read_yubi(&self, name: &str) -> Hook<Option<String>> {
        self.code("yubi", name)
    }
    fn write_yubi(&self, name: &str, value: Option<&str>) -> Hook<bool> {
        self.hold("yubi", name, value)
    }
    fn read_password_reset_link(&self, _n: &str) -> Hook<Option<ResetLink>> {
        Ok(None)
    }
    fn take_password_reset_link(&self, _n: &str, _seen: &str) -> Hook<bool> {
        Ok(false)
    }
    fn read_backup_codes(&self, name: &str) -> Hook<Option<String>> {
        self.code("codes", name)
    }
    fn write_backup_codes(&self, n: &str, v: Option<&str>) -> Hook<bool> {
        self.hold("codes", n, v)
    }
    fn replace_backup_codes(
        &self,
        name: &str,
        seen: &str,
        value: &str,
    ) -> Hook<Option<bool>> {
        if self.code("codes", name)?.as_deref() != Some(seen) {
            return Ok(None);
        }
        self.hold("codes", name, Some(value)).map(Some)
    }
    fn read_app_passwords(&self, _name: &str) -> Hook<Option<String>> {
        Ok(None)
    }
    fn write_app_passwords(&self, _n: &str, _v: Option<&str>) -> Hook<bool> {
        Ok(true)
    }
    fn read_webauthn(&self, _name: &str) -> Hook<Vec<Json>> {
        Ok(Vec::new())
    }
    fn replace_webauthn(&self, _name: &str, _v: &[String]) -> Hook<Json> {
        Ok(json!({ "ok": true }))
    }
    fn read_recovery_pending(&self, _name: &str) -> Hook<Option<String>> {
        Ok(None)
    }
    fn write_recovery_pending(&self, _name: &str, _value: &str) -> Hook<bool> {
        Ok(true)
    }
}

impl Keystore for Stand {
    fn persists(&self) -> bool {
        false
    }
    fn seal(&self, _plain: &str, _label: &str, _scope: &str) -> Option<String> {
        None
    }
    fn open(&self, _sealed: &str, _label: &str) -> Option<String> {
        None
    }
}

impl Policies for Stand {
    fn allows(&self, _mechanism: &str, _role: &str) -> bool {
        true
    }
    fn require_second_factor(&self) -> String {
        "if-held".into()
    }
    fn configured_second_factor(&self) -> String {
        String::new()
    }
    fn require_second_factor_for_administrators(&self) -> String {
        "if-held".into()
    }
    fn key_use_allowed(&self, _key_use: &str) -> bool {
        true
    }
    fn password_profile_for(&self, _name: &str, _application: &str) -> Json {
        json!({})
    }
    fn password_hash_spec(&self, _profile: &Json) -> Json {
        Json::Null
    }
    fn password_problems(&self, _p: &str, _profile: &Json) -> Vec<String> {
        Vec::new()
    }
    fn generate_password(&self, _profile: &Json) -> Result<String, String> {
        Err("no policy".into())
    }
    fn password_history_value(&self, hash: &str) -> String {
        hash.into()
    }
    fn breach_screening(&self) -> bool {
        false
    }
    fn breach_verdict(&self, _password: &str) -> Breach {
        Breach::Unscreened
    }
}

impl ServiceAccounts for Stand {
    fn is_service_account_name(&self, _name: &str) -> bool {
        false
    }
    fn refuses_door(&self, _name: &str, _door: &str) -> bool {
        false
    }
    fn exempt_from_second_factor(&self, _name: &str) -> bool {
        false
    }
    fn rotates_through_destination(&self, _name: &str) -> bool {
        false
    }
    fn previous_password_hash(&self, _name: &str) -> Hook<Option<String>> {
        Ok(None)
    }
}

impl People for Stand {
    fn console_roles_of(&self, _name: &str) -> (bool, bool) {
        (false, false)
    }
    fn bootstrap_name(&self) -> String {
        String::new()
    }
}

impl Observers for Stand {
    fn password(&self, _name: &str, _password: &str, _facts: &Json) {}
    fn failure(&self, username: &str, _via: &str, code: &str) {
        let mut held = self.failures.lock().unwrap();
        held.push(format!("{username} {code}"));
    }
}
