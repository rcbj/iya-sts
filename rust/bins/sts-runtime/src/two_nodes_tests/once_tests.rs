// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT MAY HAPPEN ONCE HAPPENS ONCE, though two nodes are asked for it at
//! the same moment and neither has heard of the other: an ACME account's key
//! replaced, a key made an account, an account chosen for one sign-in, the
//! last of what a GNAP grant may spend.

use axum::http::{HeaderMap, Method, Request};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::unit::Ended;
use sts_crypto::keys::JwsKey;
use sts_enroll::core::{Core, Entry};
use sts_gnap::spend::{refund, spend, Counted, SpendRefusal};
use sts_guards::databases::Database;
use tower::ServiceExt as _;

use super::{nodes_over, Nodes};
use crate::family_gnap::Gnap;

const DATABASES: [(&str, Database); 2] = [
    ("postgres", Database::Services),
    ("mariadb", Database::ServicesMariadb),
];
const BASE: &str = "http://sts.example";
const NEW_ACCOUNT: &str = "/enroll/acme/new-account";
const KEY_CHANGE: &str = "/enroll/acme/key-change";
const TRIES: usize = 4;

fn b64(bytes: &[u8]) -> String {
    sts_crypto::b64::encode(bytes)
}

/// An ACME client's key.
struct Key {
    key: JwsKey,
    jwk: Json,
}

/// What an ACME request was answered.
#[derive(Debug)]
struct Said {
    status: u16,
    location: String,
    /// For whoever reads why a test failed.
    _body: Json,
}

impl Key {
    fn new() -> Key {
        let key = sts_crypto::jws::generate_key("ES256").unwrap();
        let jwk = key.public_jwk().unwrap().unwrap();
        Key { key, jwk }
    }

    fn thumbprint(&self) -> String {
        sts_enroll::acme::jws::jwk_thumbprint(&self.jwk).unwrap()
    }

    fn signs(&self, alg: &str, header: Json, payload: &[u8]) -> Json {
        signed(alg, &self.key, header, payload)
    }

    /// `newAccount` with an External Account Binding.
    fn asks_an_account(&self, kid: &str, secret: &str) -> Json {
        let secret = sts_crypto::b64::decode_strict(secret, "a key").unwrap();
        let header = json!({ "alg": "HS256", "kid": kid,
                             "url": format!("{BASE}{NEW_ACCOUNT}") });
        let own = self.jwk.to_string();
        let secret = JwsKey::secret(secret);
        let binding = signed("HS256", &secret, header, own.as_bytes());
        json!({ "externalAccountBinding": binding,
                "termsOfServiceAgreed": true })
    }

    /// The inner half of a key change to this key.
    fn takes_over(&self, account: &str, old: &Key) -> Json {
        let header = json!({ "alg": "ES256", "jwk": self.jwk,
                             "url": format!("{BASE}{KEY_CHANGE}") });
        let said = json!({ "account": account, "oldKey": old.jwk });
        self.signs("ES256", header, said.to_string().as_bytes())
    }
}

fn signed(alg: &str, key: &JwsKey, header: Json, payload: &[u8]) -> Json {
    let protected = b64(header.to_string().as_bytes());
    let payload = b64(payload);
    let input = format!("{protected}.{payload}");
    let made = sts_crypto::jws::sign_input(alg, key, input.as_bytes());
    json!({ "protected": protected, "payload": payload,
            "signature": b64(&made.unwrap()) })
}

fn header(headers: &HeaderMap, name: &str) -> String {
    let held = headers.get(name).and_then(|v| v.to_str().ok());
    held.unwrap_or("").to_string()
}

impl Nodes {
    fn enrollment(&self, node: usize) -> &Core {
        &self.both[node].admin.families.enroll().unwrap().core
    }

    /// Both nodes have heard of everything either has stored.
    async fn settled(&self) {
        for on in &self.both {
            on.persistence.flush().await.unwrap();
        }
        for on in &self.both {
            on.persistence.pull_changes().await.unwrap();
            on.admin.dir.reload();
        }
    }

    async fn acme(
        &self,
        node: usize,
        path: &str,
        key: &Key,
        account: Option<&str>,
        payload: Option<&Json>,
    ) -> Said {
        let router = self.both[node].router();
        let nonce = Request::builder()
            .method(Method::HEAD)
            .uri("/enroll/acme/new-nonce")
            .header("host", "sts.example")
            .body(axum::body::Body::empty())
            .unwrap();
        let nonce = router.clone().oneshot(nonce).await.unwrap();
        let mut said = json!({
            "alg": "ES256", "url": format!("{BASE}{path}"),
            "nonce": header(nonce.headers(), "replay-nonce"),
        });
        match account {
            Some(kid) => said["kid"] = json!(kid),
            None => said["jwk"] = key.jwk.clone(),
        }
        let text = payload.map(Json::to_string).unwrap_or_default();
        let body = key.signs("ES256", said, text.as_bytes()).to_string();
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("host", "sts.example")
            .header("content-type", "application/jose+json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let answer = router.oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let location = header(answer.headers(), "location");
        let text = axum::body::to_bytes(answer.into_body(), usize::MAX);
        let body = serde_json::from_slice(&text.await.unwrap());
        Said {
            status,
            location,
            _body: body.unwrap_or(Json::Null),
        }
    }

    /// An External Account Binding key of somebody: its id and its secret.
    fn binding(&self, who: &str) -> (String, String) {
        let core = self.enrollment(0);
        let made = core.create_eab(&Entry::new("person", who), None, "test");
        let made = made.unwrap();
        (made.kid, made.hmac_key)
    }

    /// Somebody's ACME account, which both nodes have read: its key, its
    /// address and the binding it was made with.
    async fn account_of(&self, who: &str) -> (Key, String, String) {
        self.person(who).await;
        let (kid, secret) = self.binding(who);
        let key = Key::new();
        let ask = key.asks_an_account(&kid, &secret);
        let made = self.acme(0, NEW_ACCOUNT, &key, None, Some(&ask)).await;
        assert_eq!(made.status, 201, "{made:?}");
        self.settled().await;
        (key, made.location, kid)
    }

    /// Whether a node takes a key for an account's.
    async fn is_key_of(&self, node: usize, key: &Key, account: &str) -> bool {
        let path = account.strip_prefix(BASE).unwrap();
        self.acme(node, path, key, Some(account), None).await.status == 200
    }

    /// An account's key replaced by two others at once.
    async fn a_key_is_replaced(&self, who: &str) {
        let (old, account, kid) = self.account_of(who).await;
        let new = [Key::new(), Key::new()];
        let asks = [0, 1].map(|n| new[n].takes_over(&account, &old));
        let kept = Some(account.as_str());
        let (one, two) = tokio::join!(
            self.acme(0, KEY_CHANGE, &old, kept, Some(&asks[0])),
            self.acme(1, KEY_CHANGE, &old, kept, Some(&asks[1])),
        );
        let won = [one.status == 200, two.status == 200];
        assert!(won[0] != won[1], "{who}: {one:?} {two:?}");
        self.settled().await;
        for node in 0..2 {
            for n in 0..2 {
                let has = self.is_key_of(node, &new[n], &account).await;
                assert_eq!(has, won[n], "{who}: key {n} at {node}");
            }
            assert!(!self.is_key_of(node, &old, &account).await, "{who}");
            let bound = self.enrollment(node).find_eab(&kid).unwrap();
            let winner = new[usize::from(won[1])].thumbprint();
            assert_eq!(bound.bound_account, Some(winner), "{who} at {node}");
        }
    }

    /// Two accounts whose keys are replaced by one and the same at once.
    async fn a_key_is_one_accounts(&self, who: &str) {
        let (a, one_account, _) = self.account_of(&format!("a-{who}")).await;
        let (b, two_account, _) = self.account_of(&format!("b-{who}")).await;
        let new = Key::new();
        let first = new.takes_over(&one_account, &a);
        let second = new.takes_over(&two_account, &b);
        let (one, two) = tokio::join!(
            self.acme(0, KEY_CHANGE, &a, Some(&one_account), Some(&first)),
            self.acme(1, KEY_CHANGE, &b, Some(&two_account), Some(&second)),
        );
        let won = [one.status == 200, two.status == 200];
        assert!(won[0] != won[1], "{who}: {one:?} {two:?}");
        self.settled().await;
        // The other account keeps the key it had.
        for node in 0..2 {
            for (n, (old, account)) in
                [(&a, &one_account), (&b, &two_account)].iter().enumerate()
            {
                let has = self.is_key_of(node, &new, account).await;
                assert_eq!(has, won[n], "{who}: account {n} at {node}");
                let kept = self.is_key_of(node, old, account).await;
                assert_eq!(kept, !won[n], "{who}: account {n} at {node}");
            }
        }
    }

    /// One key that asks for an account at both nodes, with a binding each.
    async fn a_key_has_one_account(&self, who: &str) {
        self.person(who).await;
        let bindings = [self.binding(who), self.binding(who)];
        self.settled().await;
        let key = Key::new();
        let asks = bindings.map(|(k, s)| key.asks_an_account(&k, &s));
        let (one, two) = tokio::join!(
            self.acme(0, NEW_ACCOUNT, &key, None, Some(&asks[0])),
            self.acme(1, NEW_ACCOUNT, &key, None, Some(&asks[1])),
        );
        // Both may be told that they opened it: it is one account.
        let opened = |said: &&Said| matches!(said.status, 200 | 201);
        let told: Vec<&str> = [&one, &two]
            .into_iter()
            .filter(opened)
            .map(|said| said.location.as_str())
            .collect();
        assert!(!told.is_empty(), "{who}: {one:?} {two:?}");
        let account = told[0];
        assert!(told.iter().all(|t| *t == account), "{who}: {told:?}");
        self.settled().await;
        // Whoever asks again is told of the one there is.
        for (node, ask) in asks.iter().enumerate() {
            let again =
                self.acme(node, NEW_ACCOUNT, &key, None, Some(ask)).await;
            assert_eq!(again.status, 200, "{who}: {again:?}");
            assert_eq!(again.location, account, "{who} at {node}");
        }
    }

    /// One operation against what a grant may spend, at a node.
    async fn spends_of(
        &self,
        node: usize,
        grant: &str,
        until: i64,
    ) -> Result<Counted, SpendRefusal> {
        let gnap = &self.both[node].families;
        let gnap = gnap.the::<Gnap>();
        let right = json!({ "type": "pay", "limits": {
            "amount": 10, "currency": "EUR", "count": 20 } });
        let operation = json!({ "amount": 3, "currency": "EUR" });
        let now = chrono::Utc::now().timestamp();
        gnap.with_totals(async |totals| {
            spend(totals, grant, &right, &operation, now + until, now).await
        })
        .await
    }

    /// A limit of ten, three at a time, by eight operations at once.
    async fn a_limit_is_kept(&self, grant: &str) {
        let at = |n: usize| self.spends_of(n % 2, grant, 600);
        let all = tokio::join!(
            at(0),
            at(1),
            at(2),
            at(3),
            at(4),
            at(5),
            at(6),
            at(7)
        );
        let all = [all.0, all.1, all.2, all.3, all.4, all.5, all.6, all.7];
        let mut came_to = Vec::new();
        for one in all {
            match one {
                Ok(one) => came_to.push(one),
                Err(why) => assert_eq!(why.code, codes::STS_GNAP_0870),
            }
        }
        // Each was told a total of its own.
        came_to.sort_by_key(|one| one.count);
        let told: Vec<_> = came_to
            .iter()
            .map(|one| (one.amount.as_deref().unwrap_or(""), one.count))
            .collect();
        assert_eq!(told, [("3", 1), ("6", 2), ("9", 3)], "{grant}");

        // What is handed back at one node may be spent at the other.
        let gnap = &self.both[1].families;
        let gnap = gnap.the::<Gnap>();
        let back = &came_to[0].added;
        let back = gnap.with_totals(async |t| refund(t, back).await).await;
        assert!(back, "{grant}");
        assert!(at(0).await.is_ok(), "{grant}");
        assert!(at(1).await.is_err(), "{grant}");
    }

    // A flow resumed at a node, as far as its ticket goes.
    async fn resumes(&self, node: usize, ticket: &str) -> bool {
        let on = &self.both[node];
        let sessions = on.signin.signin.sessions.clone();
        let ticket = ticket.to_string();
        let work = async move {
            sessions
                .account_sets()
                .spend_ticket(&ticket)
                .await
                .is_some()
        };
        let ended = on.units.run("a chosen account", work, |_| true).await;
        on.persistence.flush().await.unwrap();
        matches!(ended, Ended::Committed(true) | Ended::RolledBack(true))
    }

    /// The account somebody chose for one sign-in.
    async fn a_choice_is_made(&self, run: &str) {
        let sets = self.both[0].signin.signin.sessions.account_sets();
        let ticket = sets.mint_ticket("a-set", run, "/oauth2/authorize", "");
        self.settled().await;
        let (one, two) =
            tokio::join!(self.resumes(0, &ticket), self.resumes(1, &ticket));
        assert!(one != two, "{run}: {one} {two}");
        assert!(!self.resumes(0, &ticket).await, "{run}");
        assert!(!self.resumes(1, &ticket).await, "{run}");
    }
}

/// What [`at_two_nodes`] asks of them, by name, to see each fail alone.
#[derive(Clone, Copy)]
enum Act {
    KeyReplaced,
    KeyOfOneAccount,
    AccountOfOneKey,
    AccountChosen,
    LimitSpent,
}

async fn at_two_nodes(act: Act) {
    for (mode, database) in DATABASES {
        let Some(url) = database.address() else {
            continue;
        };
        for units in [false, true] {
            let on = nodes_over((mode, &url), units).await;
            for n in 0..TRIES {
                let who = format!("{mode}-{units}-{n}-{}", on.run);
                match act {
                    Act::KeyReplaced => on.a_key_is_replaced(&who).await,
                    Act::KeyOfOneAccount => {
                        on.a_key_is_one_accounts(&who).await
                    }
                    Act::AccountOfOneKey => {
                        on.a_key_has_one_account(&who).await
                    }
                    Act::AccountChosen => on.a_choice_is_made(&who).await,
                    Act::LimitSpent => on.a_limit_is_kept(&who).await,
                }
            }
            on.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acme_account_changes_its_key_at_one_of_two_nodes() {
    at_two_nodes(Act::KeyReplaced).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acme_key_replaces_one_accounts_key_at_two_nodes() {
    at_two_nodes(Act::KeyOfOneAccount).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acme_key_has_one_account_at_two_nodes() {
    at_two_nodes(Act::AccountOfOneKey).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_is_chosen_once_at_two_nodes() {
    at_two_nodes(Act::AccountChosen).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gnap_limit_is_kept_by_two_nodes_together() {
    at_two_nodes(Act::LimitSpent).await;
}
