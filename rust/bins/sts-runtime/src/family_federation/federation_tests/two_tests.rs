// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO NODES OF ONE CLUSTER, asked the same thing at the same time, on the
//! PostgreSQL store that `STS_TEST_FEDERATION_DATABASE_URL` names (unset:
//! this says so and passes). It is a database of this test's own, built from
//! `postgres/schema.sql`: a store opens only for the key-encryption key it
//! was sealed under.

use super::client_tests::Provider;
use super::*;

impl Run {
    /// What this node wrote, there for another to read.
    async fn tells(&self, other: &Run) {
        self.stack.persistence.settle_writes().await.unwrap();
        self.stack.persistence.flush().await.unwrap();
        other.stack.persistence.sync_now().await;
    }

    /// Another node beside this one, with the same partner.
    async fn joined(&self, units: bool, more: Json) -> Run {
        let mut two = Run::start(units, more).await;
        two.partner = self.partner.clone();
        two.peer.clone_from(&self.peer);
        two
    }

    fn live(&self) -> usize {
        let store = self.stack.signin.sessions.store().in_realm("default");
        store.pick(|_, row| !row["user"].is_null()).len()
    }
}

async fn once_at_two_nodes(url: &str, units: bool) {
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-fed-kek-{run}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        json!({
            "persistence": { "mode": "postgres", "databaseUrl": url,
                             "databaseTlsRejectUnauthorized": false },
            "cluster": { "mode": "active-active", "nodeName": name },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
        })
    };
    let (one, op): (Run, Arc<Provider>) = Run::beside(units, more("one")).await;
    one.tells(&one).await;
    let two = one.joined(units, more("two")).await;
    let both = |more: Json| {
        one.relationship("default", more.clone());
        two.relationship("default", more);
    };

    // One client, whichever node is asked for it.
    both(json!({ "fedDiscovery": "TRUE", "fedRegister": "TRUE",
                 "fedClientId": "", "fedClientSecret": "" }));
    one.tells(&two).await;
    two.tells(&one).await;
    let before = op.registered();
    let to = format!("/federation/login/{FED}");
    let (mut a, mut b) = (Browser::default(), Browser::default());
    let (x, y) = tokio::join!(a.ask(&one, "GET", &to), b.ask(&two, "GET", &to));
    let (x, y) = (x.status.min(y.status), x.status.max(y.status));
    // The one that waits may give up: it never registers a second.
    assert!(x == 302 && (y == 302 || y == 502), "{x} {y}");
    assert_eq!(op.registered(), before + 1);

    // One answer signs somebody in once.
    both(json!({}));
    one.tells(&two).await;
    two.tells(&one).await;
    for n in 0..4 {
        let mut browser = Browser::default();
        let sent = one.begun(&mut browser, "").await;
        one.tells(&two).await;
        let sid = format!("{run}-{n}");
        // A person of this run's: the store keeps the last one's, who came
        // from a partner at another address.
        let who = json!({ "sid": sid, "sub": run });
        let token = one.id_token(&sent, &who).await;
        op.answers("c", json!({ "id_token": token }));
        let back = one.back("", &sent, "c");
        let mut other = browser.clone();
        let (x, y) = tokio::join!(
            browser.ask(&one, "GET", &back),
            other.ask(&two, "GET", &back)
        );
        let held = [&x, &y].iter().filter(|d| d.session().is_some()).count();
        assert_eq!(held, 1, "{n}: {} {}", x.status, y.status);
        one.tells(&two).await;
        two.tells(&one).await;

        // One sign-out of the partner's is taken once.
        let live = (one.live(), two.live());
        assert_eq!(live.0, live.1);
        let event = "http://schemas.openid.net/event/backchannel-logout";
        let token = one
            .signed(
                THEIRS,
                &sent,
                &json!({ "events": { event: {} }, "jti": sid, "sid": sid,
                         "sub": run, "nonce": null }),
            )
            .await;
        let form = format!("logout_token={token}");
        let at = format!("/federation/backchannel-logout/{FED}");
        let (mut p, mut q) = (Browser::default(), Browser::default());
        let (x, y) = tokio::join!(
            p.send(&one, "POST", &at, &form),
            q.send(&two, "POST", &at, &form)
        );
        let got = (x.status.min(y.status), x.status.max(y.status));
        assert_eq!(got, (200, 400), "{} {}", x.text, y.text);
        one.tells(&two).await;
        two.tells(&one).await;
        assert_eq!((one.live(), two.live()), (live.0 - 1, live.1 - 1));
    }
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_good_once_is_good_once_at_two_nodes() {
    let Ok(url) = std::env::var("STS_TEST_FEDERATION_DATABASE_URL") else {
        eprintln!("STS_TEST_FEDERATION_DATABASE_URL is not set: not checked");
        return;
    };
    for units in [false, true] {
        once_at_two_nodes(&url, units).await;
    }
}
