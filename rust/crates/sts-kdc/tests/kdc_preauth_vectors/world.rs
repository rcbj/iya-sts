// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The service a row was made over, and what it was asked.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_crypto::signer::InPlace;
use sts_kdc::kdc::ports::{
    Database, FastState, KdcFuture, KdcRandom, SecondFactor, Unusable,
};
use sts_kdc::ports::{KdcClock, KdcMode, KdcSettings, Secret};
use sts_kdc::preauth::fast::Fast;
use sts_kdc::preauth::otp::{CodeVerdict, OtpCodes};
use sts_kdc::preauth::PreauthRealm;
use sts_kdc::principals::{
    long_term_key, KerberosRealm, Principal, RetainedKeys,
};
use sts_kerberos::messages::{EncryptionKey, PaData};
use sts_kerberos::primitives::to_hex;
use sts_kerberos::{Krb5Error, Krb5Result};

use super::{bytes, ints, list, strings, text};

pub fn key(v: &Json) -> EncryptionKey {
    EncryptionKey::new(v["etype"].as_i64().unwrap(), bytes(&v["key"]))
}

pub fn shown_key(k: &EncryptionKey) -> Json {
    json!({ "etype": k.etype, "key": to_hex(&k.key) })
}

pub fn padata(v: &Json) -> PaData {
    PaData::new(v["type"].as_i64().unwrap(), bytes(&v["value"]))
}

fn keys(v: &Json) -> BTreeMap<i64, Secret<Vec<u8>>> {
    list(v)
        .iter()
        .map(|one| (one[0].as_i64().unwrap(), Secret(bytes(&one[1]))))
        .collect()
}

pub fn principal(v: &Json) -> Option<Principal> {
    if v.is_null() {
        return None;
    }
    Some(Principal {
        name: strings(&v["name"]),
        r#type: v["type"].as_i64().unwrap(),
        realm: text(&v["realm"]),
        salt: text(&v["salt"]),
        password: v["password"].as_str().map(|p| Secret(p.to_string())),
        etypes: ints(&v["etypes"]),
        kvno: v["kvno"].as_i64().unwrap(),
        directory_keys: v["directoryKeys"] == true,
        iterations: v["iterations"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, n)| (k.parse().unwrap(), n.as_i64().unwrap()))
            .collect(),
        keys: keys(&v["keys"]),
        retained: list(&v["retained"])
            .iter()
            .map(|one| RetainedKeys {
                kvno: one["kvno"].as_i64().unwrap(),
                expires_at: one["expiresAt"].as_i64().unwrap(),
                keys: keys(&one["keys"]),
            })
            .collect(),
        ..Principal::default()
    })
}

pub fn fast_state(v: &Json) -> FastState {
    FastState {
        armor_key: key(&v["armorKey"]),
        nonce: v["nonce"].as_i64().unwrap(),
        realm: text(&v["realm"]),
        fast_options: ints(&v["fastOptions"])
            .into_iter()
            .map(|bit| bit as u32)
            .collect(),
        cookie: (!v["cookie"].is_null()).then(|| padata(&v["cookie"])),
        armor_client: text(&v["armorClient"]),
    }
}

pub struct World {
    w: Json,
    realm: KerberosRealm,
    krbtgt: Option<Principal>,
    unavailable: String,
    asked: Mutex<Vec<Json>>,
    random: Mutex<VecDeque<Vec<u8>>>,
}

impl World {
    pub fn of(row: &Json) -> Self {
        let w = row["world"].clone();
        let served = strings(&w["served"]);
        World {
            realm: KerberosRealm {
                id: "default".to_string(),
                is_default: true,
                active: !served.is_empty(),
                realm: "EXAMPLE.COM".to_string(),
                seeds_demo: served.len() > 1,
                etypes: ints(&w["configured"]),
                ..KerberosRealm::default()
            },
            krbtgt: principal(&w["krbtgt"]),
            unavailable: text(&w["unavailable"]),
            asked: Mutex::default(),
            random: Mutex::new(
                list(&row["random"]).iter().map(bytes).collect(),
            ),
            w,
        }
    }

    pub fn fast(&self) -> Fast<'_> {
        Fast {
            realm: PreauthRealm {
                realm: &self.realm,
                settings: self,
                mode: self,
                clock: self,
                random: self,
                database: self,
                claims: self,
                threads: &InPlace,
                krbtgt_unavailable: &self.unavailable,
            },
            codes: self,
        }
    }

    /// Every question asked, in order; and no draw left over.
    pub fn seen(&self) -> Json {
        assert!(
            self.random.lock().unwrap().is_empty(),
            "Node drew more random bytes"
        );
        Json::Array(self.asked.lock().unwrap().clone())
    }

    fn ask(&self, what: Json) {
        self.asked.lock().unwrap().push(what);
    }
}

impl KdcSettings for World {
    fn number(&self, key: &str) -> f64 {
        self.w["settings"][key].as_f64().unwrap_or(f64::NAN)
    }
    fn flag(&self, key: &str) -> bool {
        self.w["settings"][key] == true
    }
    fn text(&self, key: &str) -> String {
        self.w["settings"][key].as_str().unwrap_or("").to_string()
    }
    fn list(&self, _key: &str) -> Vec<String> {
        Vec::new()
    }
}

impl KdcMode for World {
    fn seeds_demo_data(&self) -> bool {
        self.w["product"] != true
    }
    fn auto_creates(&self) -> bool {
        self.w["product"] != true
    }
    fn invents_claim_values(&self) -> bool {
        self.w["product"] != true
    }
    fn requires_sid_filtering_on_trusts(&self) -> bool {
        self.w["product"] == true
    }
    fn permits_etype(&self, etype: i64) -> bool {
        !(self.w["product"] == true && etype == 23)
    }
    fn allows_legacy_hashes(&self) -> bool {
        self.w["legacy"] == true
    }
    fn clock_offset_seconds(&self) -> f64 {
        self.w["offset"].as_f64().unwrap()
    }
}

impl KdcClock for World {
    fn now_ms(&self) -> i64 {
        self.w["now"].as_i64().unwrap()
    }
}

impl KdcRandom for World {
    fn bytes(&self, n: usize) -> Krb5Result<Vec<u8>> {
        let next = self.random.lock().unwrap().pop_front();
        next.filter(|b| b.len() == n)
            .ok_or_else(|| Krb5Error::new("Node drew nothing like this"))
    }
}

/// String-to-key is slow by design, and the rows use a few passwords.
static DERIVED: LazyLock<Mutex<HashMap<String, Vec<u8>>>> =
    LazyLock::new(Mutex::default);

impl Database for World {
    fn find(&self, name: &[String], realm: &str) -> Option<Principal> {
        self.krbtgt
            .clone()
            .filter(|_| name[0] == "krbtgt" && name[1] == realm)
    }
    fn lookup_user(
        &self,
        _name: &[String],
        _realm: &str,
    ) -> Result<Option<Principal>, Unusable> {
        unreachable!("pre-authentication looks nobody up")
    }
    fn find_or_create_service(
        &self,
        _name: &[String],
        _realm: &str,
    ) -> Option<Principal> {
        unreachable!("pre-authentication creates no service")
    }
    fn certificate_person(
        &self,
        _name: &[String],
        _realm: &str,
    ) -> Option<Principal> {
        unreachable!("pre-authentication looks nobody up")
    }
    fn person_disabled(&self, _name: &[String], _realm: &str) -> bool {
        unreachable!("the exchange asks that")
    }
    fn second_factor(&self, _name: &[String], _realm: &str) -> SecondFactor {
        unreachable!("the exchange asks that")
    }
    fn outdated_key(
        &self,
        _client: &Principal,
        _etype: i64,
    ) -> Option<Unusable> {
        unreachable!("the exchange asks that")
    }
    fn password_reset_required(&self, _username: &str) -> bool {
        unreachable!("the exchange asks that")
    }
    fn long_term_key(
        &self,
        principal: &Principal,
        etype: i64,
        mode: &dyn KdcMode,
    ) -> Krb5Result<Vec<u8>> {
        let Some(password) = &principal.password else {
            return long_term_key(principal, etype, mode);
        };
        if !mode.permits_etype(etype) || principal.keys.contains_key(&etype) {
            return long_term_key(principal, etype, mode);
        }
        let label = format!("{etype}|{}|{}", principal.salt, password.0);
        if let Some(key) = DERIVED.lock().unwrap().get(&label) {
            return Ok(key.clone());
        }
        let key = long_term_key(principal, etype, mode)?;
        DERIVED.lock().unwrap().insert(label, key.clone());
        Ok(key)
    }
}

impl Claims for World {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        assert_eq!(realm, "default");
        self.ask(json!(["claim", scope, value, ttl_ms as i64]));
        Box::pin(async move {
            match self.w["claim"].as_str().unwrap() {
                "fresh" => Ok(Claim {
                    claimed_at: 0.0,
                    handle: Json::Null,
                }),
                "store" => Err(ClaimRefused::Store("away".to_string())),
                _ => Err(ClaimRefused::Held),
            }
        })
    }
    fn release(&self, _handle: &Json) -> BoxFuture<'_, ()> {
        unreachable!("a one-time value is never given back")
    }
}

impl OtpCodes for World {
    fn holds(&self, username: &str) -> bool {
        self.ask(json!(["holds", username]));
        self.w["holds"] == true
    }
    fn spend<'a>(
        &'a self,
        username: &'a str,
        code: &'a str,
    ) -> KdcFuture<'a, CodeVerdict> {
        self.ask(json!(["spend", username, code]));
        Box::pin(async move {
            match self.w["code"].as_str().unwrap() {
                "good" => CodeVerdict::Accepted,
                "replay" => CodeVerdict::Replayed,
                "store" | "broken" => CodeVerdict::Unproved,
                _ => CodeVerdict::Refused,
            }
        })
    }
}
