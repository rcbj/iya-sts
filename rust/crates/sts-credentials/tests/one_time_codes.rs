// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE USE OF ONE CODE WINS, whatever kind it is and whichever node it
//! reached (#1955), and a person holding only a token or a YubiKey holds a
//! second factor at every door. What Node answers is `node_vectors.rs`';
//! what it cannot be asked — many at once, a removal under a use, a
//! directory that fails — is here.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

mod stand;

use std::sync::Arc;

use serde_json::{json, Value as Json};
use stand::{credentials, credentials_at, credentials_counting, Stand};
use sts_cluster::membership::{MemoryClusterStore, StoreClaims};
use sts_core::counters::{Advance, CounterFuture, Counters, LocalCounters};
use sts_core::errors::codes;
use sts_credentials::credentials::{Credentials, VerifyOptions};
use sts_credentials::hotp::Hotp;
use sts_credentials::limits::{Limit, MemoryBuckets, RateLimiter};
use sts_credentials::totp::Totp;
use sts_credentials::yubiotp::YubiOtp;
use sts_crypto::secrets::{hash_secret, hotp_code, ScryptCost};

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const NOW: f64 = 1_766_000_000_000.0;

fn code(counter: u64) -> Json {
    let key = Totp::base32_decode(SECRET).unwrap();
    json!(hotp_code(&key, counter, Some(6), None).unwrap())
}

fn yubikey() -> Json {
    json!({ "k": "000102030405060708090a0b0c0d0e0f", "p": "0a0b0c0d0e0f",
            "publicId": "cccccccccccb" })
}

/// Somebody holding one credential of `kind`, and a code of it.
fn holder(kind: &str) -> (Arc<Stand>, Json) {
    let stand = Arc::new(Stand::default());
    stand.password("dora", "correct horse");
    let (record, typed) = match kind {
        "totp" => (
            json!({ "secret": SECRET, "digits": 6, "period": 30,
                    "algorithm": "SHA1", "enrolledAt": 1 }),
            code((NOW / 30_000.0) as u64),
        ),
        "hotp" => (
            json!({ "id": "hotp-1", "secret": SECRET, "digits": 6,
                    "counter": 5 }),
            code(7),
        ),
        _ => (
            json!({ "id": "yubi-1", "publicId": "cccccccccccb",
                    "secret": yubikey().to_string() }),
            json!(YubiOtp::otp_for(&yubikey(), 3, 1).unwrap()),
        ),
    };
    stand.hold(kind, "dora", Some(&record.to_string())).unwrap();
    (stand, typed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_of_many_uses_of_one_code_wins() {
    for kind in ["totp", "hotp", "yubi"] {
        let (stand, typed) = holder(kind);
        // Two nodes over one store's counters.
        let counters = Arc::new(LocalCounters::default());
        let nodes = [
            Arc::new(credentials_counting(&stand, counters.clone())),
            Arc::new(credentials_counting(&stand, counters)),
        ];
        let gate = Arc::new(tokio::sync::Barrier::new(16));
        let uses: Vec<_> = (0..16)
            .map(|i| {
                let (c, typed) = (nodes[i % 2].clone(), typed.clone());
                let gate = gate.clone();
                tokio::spawn(async move {
                    gate.wait().await;
                    c.verify_one_time_code("dora", &typed).await.unwrap()
                })
            })
            .collect();
        let mut won = 0;
        for one in uses {
            let verdict = one.await.unwrap();
            if verdict.ok() {
                won += 1;
            } else {
                // The app and the YubiKey say so; a token whose entry moved
                // on no longer finds the code in its window.
                let reason = verdict.reason().to_string();
                assert!(
                    reason == "replay"
                        || (kind == "hotp" && reason == "mismatch"),
                    "{kind}: {reason}"
                );
            }
        }
        assert_eq!(won, 1, "{kind}: one use of one code");
    }
}

/// The person's administrator (or a new enrolment) wins over a use that was
/// waiting on the store: the credential removed stays removed.
struct Meanwhile {
    stand: Arc<Stand>,
    kind: &'static str,
}

impl Counters for Meanwhile {
    fn advance<'a>(
        &'a self,
        _scope: &'a str,
        _key: &'a str,
        _value: i64,
        _realm: &'a str,
    ) -> CounterFuture<'a> {
        self.stand.hold(self.kind, "dora", None).unwrap();
        Box::pin(async { Advance::Ok })
    }
}

#[tokio::test]
async fn a_credential_removed_under_a_use_stays_removed() {
    for kind in ["totp", "hotp", "yubi"] {
        let (stand, typed) = holder(kind);
        let counters = Arc::new(Meanwhile {
            stand: stand.clone(),
            kind,
        });
        let c = credentials_counting(&stand, counters);
        let verdict = c.verify_one_time_code("dora", &typed).await.unwrap();
        assert_eq!(verdict.reason(), "none", "{kind}");
        assert!(stand.codes.lock().unwrap().is_empty(), "{kind}");
    }
}

fn refused_at_a_password_door(c: &Credentials) -> bool {
    let opts = VerifyOptions::from_json(&json!({ "door": "ldap" }));
    let alone = !c.verify("dora", "correct horse", &opts).ok();
    let doors = c.password_only_doors("dora");
    assert_eq!(doors["holds"], json!(alone), "{doors}");
    alone
}

#[test]
fn any_one_of_the_three_is_a_second_factor_at_every_door() {
    for kind in ["totp", "hotp", "yubi"] {
        let (stand, _) = holder(kind);
        let c = credentials(&stand);
        assert!(c.holds_one_time_code("dora"), "{kind}");
        let demand = c.second_factor_demand("dora");
        assert_eq!(demand["totp"], json!(true), "{kind}");
        assert_eq!(demand["needed"], json!(true), "{kind}");
        let held = c.one_time_code_mechanisms("dora");
        assert_eq!(held["oneTimeCode"], json!(true), "{kind}");
        assert_eq!(held[format!("{kind}Usable")], json!(true), "{kind}");
        assert!(refused_at_a_password_door(&c), "{kind}");
        stand.hold(kind, "dora", None).unwrap();
        assert!(!refused_at_a_password_door(&c), "{kind}: none held");
    }
}

/// "I could not read it" is not "they hold none".
#[test]
fn a_factor_that_cannot_be_read_is_one_held() {
    for kind in ["totp", "hotp", "yubi"] {
        let stand = Arc::new(Stand::default());
        stand.password("dora", "correct horse");
        stand.unreadable.lock().unwrap().push(kind.into());
        let c = credentials(&stand);
        assert_eq!(
            c.second_factor_demand("dora")["needed"],
            json!(true),
            "{kind}"
        );
        assert!(refused_at_a_password_door(&c), "{kind}");
    }
}

/// How many of thirty-two guesses made at the same moment are allowed.
fn allowed_at_once(limit: Limit) -> usize {
    let limits = RateLimiter::new(
        Arc::new(Stand::default()),
        Arc::new(MemoryBuckets::default()),
    );
    let gate = std::sync::Barrier::new(32);
    std::thread::scope(|scope| {
        let guesses: Vec<_> = (0..32)
            .map(|_| {
                scope.spawn(|| {
                    gate.wait();
                    limits.attempt("mfa-code", "192.0.2.1", "dora", &limit).ok()
                })
            })
            .collect();
        guesses
            .into_iter()
            .map(|g| usize::from(g.join().unwrap()))
            .sum()
    })
}

/// Guesses made at the same moment are each counted: the budget is not
/// beaten by sending them together.
#[test]
fn guesses_at_once_are_each_counted() {
    for _ in 0..50 {
        assert_eq!(allowed_at_once(Limit::IDENTITY_ONLY), 5);
        // Over two buckets each of two guesses can be refused by the one the
        // other filled first, so fewer may pass — and never more.
        let both = allowed_at_once(Limit::default());
        assert!((1..=5).contains(&both), "{both} of a budget of five");
    }
}

#[test]
fn the_uri_of_a_token() {
    let uri = Hotp::otpauth_uri("A B", "dora", "ABC=", 8.0, 0.0);
    assert_eq!(
        uri,
        "otpauth://hotp/A%20B:dora?secret=ABC&issuer=A%20B&algorithm=SHA1&\
         digits=8&counter=0"
    );
}

/// A recovery code typed at two nodes at once signs in once, and two
/// different ones never show each other unused again.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_recovery_code_is_spent_once_at_two_nodes() {
    let store = MemoryClusterStore::new(Arc::new(|| NOW));
    let stand = Arc::new(Stand::default());
    stand.password("dora", "correct horse");
    let nodes = ["a", "b"].map(|name| {
        let claims = StoreClaims::new(store.clone(), name);
        let counters = Arc::new(LocalCounters::default());
        Arc::new(credentials_at(&stand, counters, claims))
    });
    // The least a stored hash may name.
    let n = 1 << sts_crypto::secrets::SCRYPT_MIN_LOG_N;
    let cost = ScryptCost { n, r: 8, p: 1 };
    let typed = ["ABCDEFGHJK", "KJHGFEDCBA"];
    let list = typed.map(
        |code| json!({ "hash": hash_secret(code, cost).unwrap(), "usedAt": 0 }),
    );
    let set = json!({ "vault": json!(list).to_string(), "generatedAt": 1 });
    stand.hold("codes", "dora", Some(&set.to_string())).unwrap();
    let gate = Arc::new(tokio::sync::Barrier::new(16));
    let uses: Vec<_> = (0..16)
        .map(|i| {
            let (on, gate) = (nodes[i % 2].clone(), gate.clone());
            tokio::spawn(async move {
                gate.wait().await;
                let mut said = String::new();
                // The one told to try again tries again.
                for _ in 0..100 {
                    said = match on.find_backup_code("dora", typed[i / 8]) {
                        Ok(found) => {
                            let done = on.spend_backup_code(found).await;
                            if done.ok() {
                                return Ok(i / 8);
                            }
                            done.reason().to_string()
                        }
                        Err(refused) => refused.reason().to_string(),
                    };
                    if said != "store" {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                Err(said)
            })
        })
        .collect();
    let mut won = Vec::new();
    for one in uses {
        won.extend(one.await.unwrap());
    }
    won.sort_unstable();
    assert_eq!(won, [0, 1], "each code signed somebody in once");
    for code in typed {
        let again = nodes[0].find_backup_code("dora", code);
        assert_eq!(again.err().unwrap().reason(), "spent", "{code}");
    }
}

/// A code that cannot be proved unspent signs nobody in, and is not spent.
#[tokio::test]
async fn a_recovery_code_is_refused_while_claims_cannot_be_asked() {
    let store = MemoryClusterStore::new(Arc::new(|| NOW));
    let stand = Arc::new(Stand::default());
    stand.password("dora", "correct horse");
    let claims = StoreClaims::new(store.clone(), "a");
    let on = credentials_at(&stand, Arc::new(LocalCounters::default()), claims);
    let hash = hash_secret("ABCDEFGHJK", ScryptCost::default()).unwrap();
    let list = json!([{ "hash": hash, "usedAt": 0 }]);
    let set = json!({ "vault": list.to_string(), "generatedAt": 1 });
    stand.hold("codes", "dora", Some(&set.to_string())).unwrap();
    store.fail_with(Some("the store is away"));
    let found = on.find_backup_code("dora", "ABCDEFGHJK").ok().unwrap();
    let said = on.spend_backup_code(found).await;
    assert_eq!(said.code, Some(codes::STS_AUTHN_0182));
    assert_eq!(
        stand.code("codes", "dora").unwrap().unwrap(),
        set.to_string()
    );
    store.fail_with(None);
    let found = on.find_backup_code("dora", "ABCDEFGHJK").ok().unwrap();
    assert!(on.spend_backup_code(found).await.ok());
}
