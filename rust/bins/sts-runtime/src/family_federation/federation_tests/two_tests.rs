// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TWO NODES OF ONE CLUSTER, asked the same thing at the same time, on the
//! PostgreSQL store that `STS_TEST_FEDERATION_DATABASE_URL` names (unset:
//! this says so and passes). It is a database of this test's own, built from
//! `postgres/schema.sql`: a store opens only for the key-encryption key it
//! was sealed under.

use sts_guards::databases::Database;

use super::client_tests::Provider;
use super::*;
use crate::table_lock_tests::{Keeps, Lock};

/// The tests here share a database, and what one writes or locks in it is in
/// the way of the other.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
}

/// The settings of one of two nodes over this store, and the file of the key
/// they seal under.
fn node(url: &str, run: &str) -> (std::path::PathBuf, impl Fn(&str) -> Json) {
    let kek = std::env::temp_dir().join(format!("sts-fed-kek-{run}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let (url, file) = (url.to_string(), kek.clone());
    let more = move |name: &str| {
        json!({
            "persistence": { "mode": "postgres", "databaseUrl": url,
                             "databaseTlsRejectUnauthorized": false },
            "adminApi": { "authRequired": false },
            "cluster": { "mode": "active-active", "nodeName": name },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": file.to_str().unwrap() },
        })
    };
    (kek, more)
}

async fn once_at_two_nodes(url: &str, units: bool) {
    let run = sts_crypto::random::random_uuid().unwrap();
    let (kek, more) = node(url, &run);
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
    // The one that waits may give up.
    assert!(x == 302 && (y == 302 || y == 502), "{x} {y}");
    // Neither held anything while it asked, so both may have been given
    // one; what is left at the partner is the one that is held.
    let made = op.registered() - before;
    assert_eq!(made - op.deleted().len(), 1, "{made}");
    one.tells(&two).await;
    two.tells(&one).await;
    let held = one.noted("fedClientId");
    assert_eq!(held, two.noted("fedClientId"));
    let gone = op.deleted();
    let ours = format!("{held} ");
    assert!(!gone.iter().any(|one| one.starts_with(&ours)), "{gone:?}");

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
        let said = [&x, &y].map(|d| format!("{}: {}", d.status, d.text));
        assert_eq!(held, 1, "{n}: {said:?}");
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

    // The last place there is goes to one of two who come at once, and one
    // subject is linked to one of two people.
    for n in 0..4 {
        let through = format!("{FED} ");
        let has = |e: &StoredEntry| {
            let mut all = e.attributes["federationlink"].iter();
            all.any(|link| link.starts_with(&through))
        };
        let count =
            |at: &Run| at.linked("default").iter().filter(|e| has(e)).count();
        let before = count(&one);
        assert_eq!(before, count(&two));
        both(json!({ "fedProvisionCap": (before + 1).to_string() }));
        one.tells(&two).await;
        two.tells(&one).await;
        let mut come = Vec::new();
        for (at, name) in [(&one, "x"), (&two, "y")] {
            let mut browser = Browser::default();
            let sent = at.begun(&mut browser, "").await;
            let sub = format!("{run}-{n}{name}");
            let who =
                json!({ "sub": sub, "email": format!("{sub}@p.example") });
            let token = one.id_token(&sent, &who).await;
            op.answers(&sub, json!({ "id_token": token }));
            come.push((browser, at.back("", &sent, &sub)));
        }
        let (mut b, to_b) = come.pop().unwrap();
        let (mut a, to_a) = come.pop().unwrap();
        let (x, y) =
            tokio::join!(a.ask(&one, "GET", &to_a), b.ask(&two, "GET", &to_b));
        let got = (x.status.min(y.status), x.status.max(y.status));
        assert_eq!(got, (303, 403), "{n}: {} {}", x.text, y.text);
        one.tells(&two).await;
        two.tells(&one).await;
        assert_eq!((count(&one), count(&two)), (before + 1, before + 1));

        let link = |who: &str| {
            json!({ "user": who, "relationship": FED,
                    "subject": format!("{run}-{n}z") })
        };
        for name in ["ann", "bob"] {
            let who = [("uid", name), ("objectClass", "inetOrgPerson")];
            let who = who.map(|(n, v)| (n.into(), vec![v.to_string()]));
            let at = format!("uid={name}-{run},ou=users");
            one.put("default", &at, who.clone().into());
            two.put("default", &at, who.into());
        }
        let to = "/admin-api/users/federation-link";
        let (ann, bob) = (format!("ann-{run}"), format!("bob-{run}"));
        let (x, y) = tokio::join!(
            one.asked("POST", to, link(&ann)),
            two.asked("POST", to, link(&bob))
        );
        let got = (x.0.min(y.0), x.0.max(y.0));
        assert_eq!(got, (200, 400), "{n}: {} {}", x.1, y.1);
        one.tells(&two).await;
        two.tells(&one).await;
    }
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_good_once_is_good_once_at_two_nodes() {
    let _turn = TURN.lock().await;
    let Some(url) = Database::Federation.address() else {
        return;
    };
    for units in [false, true] {
        once_at_two_nodes(&url, units).await;
    }
}

/// Somebody whom the store refused is nobody at the node that let them in:
/// the other one makes them, and there is one of them.
async fn nobody_until_they_are_stored(url: &str, units: bool) {
    let run = sts_crypto::random::random_uuid().unwrap();
    let (kek, more) = node(url, &run);
    let mut first = more("one");
    first["persistence"]["statementTimeoutMs"] = json!(1500);
    let (one, op): (Run, Arc<Provider>) = Run::beside(units, first).await;
    one.tells(&one).await;
    let two = one.joined(units, more("two")).await;
    for at in [&one, &two] {
        at.relationship("default", json!({}));
    }
    one.tells(&two).await;
    two.tells(&one).await;

    let link = format!(" {run}");
    let them = |at: &Run| {
        let all = at.linked("default").into_iter();
        let mine = all.filter(|e| {
            e.attributes["federationlink"]
                .iter()
                .any(|held| held.ends_with(&link))
        });
        mine.map(|e| e.dn).collect::<Vec<_>>()
    };
    let who = json!({ "sub": run, "email": format!("{run}@p.example") });
    let mut browser = Browser::default();
    let sent = one.begun(&mut browser, "").await;
    let token = one.id_token(&sent, &who).await;
    op.answers("c", json!({ "id_token": token }));
    one.tells(&two).await;

    let store = ("postgres", url);
    let held = Lock::taken(store, "sts_changes", Keeps::Writers).await;
    let said = browser.ask(&one, "GET", &one.back("", &sent, "c")).await;
    assert_eq!(said.status, 503, "units {units}: {}", said.text);
    assert!(said.session().is_none(), "units {units}: {}", said.head);
    assert_eq!(them(&one), [""; 0], "units {units}: not stored, and here");
    held.let_go().await;

    // What is left to write at the first node does not have them in it.
    one.tells(&two).await;
    assert_eq!(them(&two), [""; 0], "units {units}");
    let mut browser = Browser::default();
    let sent = two.begun(&mut browser, "").await;
    let token = two.id_token(&sent, &who).await;
    op.answers("d", json!({ "id_token": token }));
    let said = browser.ask(&two, "GET", &two.back("", &sent, "d")).await;
    assert_eq!(said.status, 303, "units {units}: {}", said.text);
    two.tells(&one).await;
    one.tells(&two).await;
    let made = them(&two);
    assert_eq!(made.len(), 1, "units {units}: {made:?}");
    assert_eq!(made, them(&one), "units {units}");
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_is_not_stored_is_let_in_by_nobody() {
    let _turn = TURN.lock().await;
    let Some(url) = Database::Federation.address() else {
        return;
    };
    for units in [false, true] {
        nobody_until_they_are_stored(&url, units).await;
    }
}
