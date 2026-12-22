// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One SET delivered many times at once acts once, a refused SET never
//! takes the place of the partner's own, and an operation that fails keeps
//! nothing, so that the SET is taken when it comes again.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use common::TestWorld;
use serde_json::{json, Value as Json};
use sts_credentials::js::Object;
use sts_crypto::jws::{generate_key, sign_jws, SignOptions};
use sts_crypto::keys::JwsKey;
use sts_ssf::received::ReceivedSet;
use sts_ssf::register::StoreError;
use sts_ssf::transmitters::{
    self, reaction, Cause, Checked, PartnerDesk, PartnerKeys, PartnerRealm,
    PartnerSession, Question, Relationship, RevokedGrants, SignalMode, Taken,
};

const ISSUER: &str = "https://signals.example";

#[derive(Clone, Default)]
struct Rows {
    stream: Object,
    inbox: indexmap::IndexMap<String, Object>,
}

/// The realm's rows, and an operation's own view of them (D17).
#[derive(Default)]
struct Store {
    version: AtomicUsize,
    held: Mutex<Rows>,
    ended: AtomicUsize,
}

struct Operation<'a> {
    store: &'a Store,
    began: usize,
    rows: Mutex<Rows>,
    ended: AtomicUsize,
    fails: bool,
}

impl Store {
    fn begin(&self, fails: bool) -> Operation<'_> {
        let held = self.held.lock().unwrap();
        Operation {
            store: self,
            began: self.version.load(Ordering::SeqCst),
            rows: Mutex::new(held.clone()),
            ended: AtomicUsize::new(0),
            fails,
        }
    }
}

impl Operation<'_> {
    /// Stored where nobody stored anything since it began.
    fn commit(self) -> bool {
        let mut held = self.store.held.lock().unwrap();
        if self.store.version.load(Ordering::SeqCst) != self.began {
            return false;
        }
        self.store.version.fetch_add(1, Ordering::SeqCst);
        *held = self.rows.into_inner().unwrap();
        let ended = self.ended.load(Ordering::SeqCst);
        self.store.ended.fetch_add(ended, Ordering::SeqCst);
        true
    }
}

type Answer<T> = Result<T, StoreError>;

impl PartnerRealm for Operation<'_> {
    fn stream(&self, _: &str, work: &mut dyn FnMut(&mut Object)) -> Answer<()> {
        work(&mut self.rows.lock().unwrap().stream);
        Ok(())
    }

    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Answer<()> {
        let mut rows = self.rows.lock().unwrap();
        let mut row = rows.inbox.get(key).cloned();
        work(&mut row);
        if let Some(row) = row {
            rows.inbox.insert(key.into(), row);
        }
        Ok(())
    }

    fn keep_arrivals(&self, _: usize) -> Answer<()> {
        Ok(())
    }

    fn permitted(&self, _: &Question) -> Answer<Vec<String>> {
        Ok(vec![reaction::END_PERSON_SESSIONS.into()])
    }

    fn linked(&self, _: &str, _: Option<&str>, _: &str) -> Answer<Vec<String>> {
        Ok(vec!["alice".into()])
    }

    fn people_by_mail(&self, _: &str) -> Answer<Vec<String>> {
        Ok(Vec::new())
    }

    fn partner_sessions(&self, _: &str) -> Answer<Vec<PartnerSession>> {
        Ok(Vec::new())
    }

    fn end_partner_session(&self, _: &str, _: &Cause) -> Answer<bool> {
        Ok(false)
    }

    fn end_person_sessions(&self, _: &str, _: &Cause) -> Answer<usize> {
        if self.fails {
            return Err(StoreError("the sessions could not be read".into()));
        }
        self.ended.fetch_add(1, Ordering::SeqCst);
        Ok(1)
    }

    fn revoke_grants(
        &self,
        _: &str,
        _: Option<&[String]>,
        _: &Cause,
    ) -> Answer<RevokedGrants> {
        Ok(RevokedGrants::default())
    }

    fn block(&self, _: &str, _: &str, _: &Cause) -> Answer<bool> {
        Ok(false)
    }

    fn unblock(&self, _: &str, _: &str) -> Answer<bool> {
        Ok(false)
    }

    fn is_disabled(&self, _: &str) -> Answer<bool> {
        Ok(false)
    }

    fn set_disabled(
        &self,
        _: &str,
        _: bool,
        _: &Cause,
    ) -> Answer<Result<(), String>> {
        Ok(Ok(()))
    }

    fn lock_of(&self, _: &str) -> Answer<Option<String>> {
        Ok(None)
    }

    fn set_lock(&self, _: &str, _: Option<&str>) -> Answer<()> {
        Ok(())
    }

    fn device(&self, _: &str, _: &str) -> Answer<Option<String>> {
        Ok(None)
    }

    fn set_compliance(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &Cause,
    ) -> Answer<()> {
        Ok(())
    }

    fn note_signal(&self, _: &str, _: &str) -> Answer<()> {
        Ok(())
    }
}

struct Signer {
    key: JwsKey,
    jwk: Json,
}

impl PartnerKeys for Signer {
    async fn keys(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Vec<Json>, String> {
        Ok(vec![self.jwk.clone()])
    }
}

fn signer() -> Signer {
    let key = generate_key("ES256").unwrap();
    let mut jwk = key.public_jwk().unwrap().unwrap();
    jwk["kid"] = "k1".into();
    Signer { key, jwk }
}

fn token(signer: &Signer, typ: &str) -> String {
    let claims = json!({ "iss": ISSUER, "aud": "me", "jti": "j1",
        "iat": 1_796_126_400,
        "sub_id": { "format": "iss_sub", "iss": "https://partner.example",
                    "sub": "p-alice" },
        "events": { "https://schemas.openid.net/secevent/caep/event-type/\
                     session-revoked": {} } });
    let options = SignOptions {
        algorithm: Some("ES256".into()),
        header: json!({ "typ": typ }).as_object().unwrap().clone(),
        keyid: Some("k1".into()),
        ..SignOptions::default()
    };
    sign_jws(claims.as_object().unwrap(), &signer.key, &options).unwrap()
}

fn settings() -> TestWorld {
    let all = json!({ "settings": { "ssf.foreignInboxMax": 500,
                                    "ssf.signalsRevokeGrants": true },
                      "names": {}, "now": 1_796_126_400_000_i64 });
    TestWorld::new(&all, &json!({}), false)
}

fn relationship() -> Relationship {
    Relationship {
        fed_id: "fed-1".into(),
        peer: "https://partner.example".into(),
        signals_issuer: ISSUER.into(),
        signs_in: true,
        email_match: false,
        receives: true,
    }
}

const ACTS: SignalMode = SignalMode {
    refuses_unverified: true,
    observes_only: false,
};

fn store() -> Store {
    let store = Store::default();
    let row = json!({ "fedId": "fed-1", "delivery": "push",
        "streamAud": ["me"],
        "config": { "issuer": ISSUER, "jwks_uri": "https://k.example" } });
    store.held.lock().unwrap().stream = row.as_object().unwrap().clone();
    store
}

async fn checked(store: &Store, signer: &Signer, text: &str) -> Checked {
    let row = store.held.lock().unwrap().stream.clone();
    let received = ReceivedSet::read(text);
    transmitters::check(&row, &received, signer, true)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_set_delivered_many_times_at_once_acts_once() {
    let signer = signer();
    let store = Arc::new(store());
    let held = checked(&store, &signer, &token(&signer, "secevent+jwt")).await;
    let gate = Barrier::new(16);
    let (acted, again) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                let world = settings();
                let relationship = relationship();
                gate.wait();
                loop {
                    let operation = store.begin(false);
                    let desk = PartnerDesk {
                        world: world.world(),
                        realm: &operation,
                        relationship: &relationship,
                        mode: ACTS,
                    };
                    let taken =
                        transmitters::take(&desk, &held, "push").unwrap();
                    if !operation.commit() {
                        continue;
                    }
                    match taken {
                        Taken::Acted(1) => acted.fetch_add(1, Ordering::SeqCst),
                        Taken::Duplicate => {
                            again.fetch_add(1, Ordering::SeqCst)
                        }
                        other => panic!("{other:?}"),
                    };
                    break;
                }
            });
        }
    });
    assert_eq!(acted.load(Ordering::SeqCst), 1);
    assert_eq!(again.load(Ordering::SeqCst), 15);
    assert_eq!(store.ended.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn what_was_refused_or_failed_claims_nothing() {
    let signer = signer();
    let store = store();
    let world = settings();
    let relationship = relationship();
    let bad = token(&signer, "JWT");
    let good = token(&signer, "secevent+jwt");
    for (text, fails) in [(&bad, false), (&good, true), (&good, false)] {
        let operation = store.begin(fails);
        let desk = PartnerDesk {
            world: world.world(),
            realm: &operation,
            relationship: &relationship,
            mode: ACTS,
        };
        let taken = transmitters::receive(&desk, &signer, text, "push").await;
        match (text == &bad, fails) {
            (true, _) => {
                assert!(matches!(taken, Ok(Taken::Refused(_))));
                assert!(operation.commit());
            }
            // The operation ends with the error, and nothing is stored.
            (_, true) => assert!(taken.is_err()),
            _ => {
                assert_eq!(taken, Ok(Taken::Acted(1)));
                assert!(operation.commit());
            }
        }
    }
    let held = store.held.lock().unwrap();
    assert_eq!(held.inbox["fed-1|j1"]["verified"], json!(true));
    assert_eq!(store.ended.load(Ordering::SeqCst), 1);
}
