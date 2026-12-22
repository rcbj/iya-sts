// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What may be used once is used once, however many ask together.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_kdc::kdc::ports::{KdcFuture, Preauth, Refusal};
use sts_kdc::preauth::fast::Fast;
use sts_kdc::preauth::otp::{CodeVerdict, OtpCodes};
use sts_kerberos::fast::{key_usage, otp_flag, pa, OtpRequest};
use sts_kerberos::messages::{EncryptedData, PaData, PaEncTsEnc};
use sts_kerberos::time::KrbTime;

use super::world::World;

const AT_ONCE: usize = 16;
const NOW: i64 = 1_772_600_767;

/// What every process shares: values taken, each by one insertion.
#[derive(Default)]
pub struct Taken(Mutex<HashSet<String>>);

impl Taken {
    fn take(&self, value: String) -> bool {
        self.0.lock().unwrap().insert(value)
    }
}

impl Claims for Taken {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        _ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        let value = format!("{realm}|{scope}|{value}");
        Box::pin(async move {
            tokio::task::yield_now().await;
            if self.take(value) {
                Ok(Claim {
                    claimed_at: 0.0,
                    handle: Json::Null,
                })
            } else {
                Err(ClaimRefused::Held)
            }
        })
    }
    fn release(&self, _handle: &Json) -> BoxFuture<'_, ()> {
        unreachable!("a one-time value is never given back")
    }
}

impl OtpCodes for Taken {
    fn holds(&self, _username: &str) -> bool {
        true
    }
    fn spend<'a>(
        &'a self,
        username: &'a str,
        code: &'a str,
    ) -> KdcFuture<'a, CodeVerdict> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            if self.take(format!("{username}|{code}")) {
                CodeVerdict::Accepted
            } else {
                CodeVerdict::Replayed
            }
        })
    }
}

/// A row of its own: alice, a krbtgt, and an armor key.
fn row() -> Json {
    let who = |name: &str, password: &str| {
        json!({ "name": [name], "type": 1, "realm": "EXAMPLE.COM",
            "salt": "EXAMPLE.COMalice", "password": password,
            "etypes": [17], "kvno": 1, "directoryKeys": false,
            "iterations": {}, "keys": [], "retained": [] })
    };
    json!({ "random": [], "client": who("alice", "correct horse"),
        "fast": { "armorKey": { "etype": 17, "key": "42".repeat(16) },
                  "nonce": 1, "realm": "EXAMPLE.COM", "fastOptions": [],
                  "cookie": null, "armorClient": "" },
        "world": { "served": ["EXAMPLE.COM"], "configured": [17],
            "krbtgt": null, "unavailable": "", "now": NOW * 1000,
            "offset": 0, "product": true,
            "settings": { "krb5.clockSkew": 300 } } })
}

/// Sends one PA-DATA from many tasks at once, each a provider of its own
/// over what they share.
async fn together(sent: PaData, otp: bool) -> Vec<Result<(), Refusal>> {
    let shared = Arc::new(Taken::default());
    let gate = Arc::new(tokio::sync::Barrier::new(AT_ONCE));
    let sent = Arc::new(sent);
    let mut running = Vec::new();
    for _ in 0..AT_ONCE {
        let (shared, gate, sent) = (shared.clone(), gate.clone(), sent.clone());
        running.push(tokio::spawn(async move {
            let row = row();
            let world = World::of(&row);
            let mut fast: Fast<'_> = world.fast();
            fast.realm.claims = &*shared;
            fast.codes = &*shared;
            let client = super::world::principal(&row["client"]).unwrap();
            let state = super::world::fast_state(&row["fast"]);
            gate.wait().await;
            if otp {
                fast.check_otp(&client, 17, &sent, &state).await.map(|_| ())
            } else {
                fast.check_challenge(&client, 17, &sent, &state)
                    .await
                    .map(|_| ())
            }
        }));
    }
    let mut out = Vec::new();
    for one in running {
        out.push(one.await.unwrap());
    }
    out
}

fn one_of(all: Vec<Result<(), Refusal>>, code: i64, why: &str) {
    assert_eq!(all.iter().filter(|r| r.is_ok()).count(), 1);
    for refused in all.into_iter().filter_map(Result::err) {
        assert_eq!((refused.code, refused.error_code.as_str()), (code, why));
    }
}

fn seal(k: &[u8], usage: u32, plain: &[u8]) -> EncryptedData {
    let e = sts_kerberos::crypto::Enctype::by_id(17).unwrap();
    EncryptedData::new(17, None, e.encrypt(k, usage, plain, None).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_encrypted_challenge_is_answered_once() {
    let armor = [0x42; 16];
    let long = sts_kerberos::crypto::Enctype::by_id(17)
        .unwrap()
        .string_to_key("correct horse", b"EXAMPLE.COMalice", None)
        .unwrap();
    let (_, k) = sts_crypto::krb5_prf::krb_fx_cf2(
        (17, &armor),
        (17, &long),
        b"clientchallengearmor",
        b"challengelongterm",
    )
    .unwrap();
    let said = PaEncTsEnc::encode(KrbTime(NOW), Some(5));
    let sent = seal(&k, key_usage::ENC_CHALLENGE_CLIENT, &said);
    let sent = PaData::new(pa::ENCRYPTED_CHALLENGE, sent.encode());
    one_of(
        together(sent, false).await,
        34,
        codes::STS_KRB_0144.as_str(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_one_time_password_is_accepted_once() {
    let said = PaEncTsEnc::encode(KrbTime(NOW), Some(5));
    let request = OtpRequest {
        flags: vec![otp_flag::COLLECT_PIN],
        nonce: None,
        enc_data: seal(&[0x42; 16], key_usage::OTP_REQUEST, &said),
        hashing: false,
        value: Some("123456".to_string()),
        pin: Some("correct horse".to_string()),
        time: None,
        vendor: None,
    };
    let sent = PaData::new(pa::OTP_REQUEST, request.encode().unwrap());
    one_of(together(sent, true).await, 24, codes::STS_KRB_0150.as_str());
}

/// A person of another realm has no authenticator here, whatever the name.
#[tokio::test]
async fn only_a_person_of_this_realm_has_a_code() {
    let said = PaEncTsEnc::encode(KrbTime(NOW), Some(5));
    let request = OtpRequest {
        flags: Vec::new(),
        nonce: None,
        enc_data: seal(&[0x42; 16], key_usage::OTP_REQUEST, &said),
        hashing: false,
        value: Some("123456".to_string()),
        pin: Some("correct horse".to_string()),
        time: None,
        vendor: None,
    };
    let sent = PaData::new(pa::OTP_REQUEST, request.encode().unwrap());
    let row = row();
    let world = World::of(&row);
    let shared = Taken::default();
    let mut fast = world.fast();
    fast.codes = &shared;
    let state = super::world::fast_state(&row["fast"]);
    let mut client = super::world::principal(&row["client"]).unwrap();
    assert!(fast.check_otp(&client, 17, &sent, &state).await.is_ok());
    client.realm = "PARTNER.COM".to_string();
    let refused = fast
        .check_otp(&client, 17, &sent, &state)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.error_code, codes::STS_KRB_0149);
}
