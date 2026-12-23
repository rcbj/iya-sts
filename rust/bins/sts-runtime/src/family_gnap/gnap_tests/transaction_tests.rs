// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The transaction identifiers of GNAP's pages (#2447, #2491), over HTTP
//! with the sign-on session of a browser that signed in.

use super::*;

const PROBE: &str = "/gnap-api/transactions/probe";
/// For an outcome to be written.
const PATIENCE: Duration = Duration::from_secs(20);

/// A page of GNAP's in a browser: its realm, and the token it was given.
struct Page<'a> {
    on: &'a Service,
    browser: Browser,
    realm: &'static str,
    csrf: String,
}

impl<'a> Page<'a> {
    async fn open(on: &'a Service, realm: &'static str) -> Page<'a> {
        let mut page = Page {
            on,
            browser: Browser::default(),
            realm,
            csrf: String::new(),
        };
        page.load().await;
        page
    }

    /// The same, once `who` signed in.
    async fn of(on: &'a Service, realm: &'static str, who: &str) -> Page<'a> {
        let mut page = Page::open(on, realm).await;
        let base = format!("{}{realm}", on.base);
        // The portal's address becomes its client's.
        page.browser
            .get(on, &format!("{base}/portal?realm=default"))
            .await;
        let at = own_grants_tests::authorization(&base, &drawn());
        page.browser.sign_in_as(on, realm, &at, who).await;
        page.load().await;
        page
    }

    async fn load(&mut self) {
        let shell = format!("{}/gnap/code", self.realm);
        assert_eq!(self.browser.get(self.on, &shell).await.status, 200);
        let view = format!("{}/gnap-api/code", self.realm);
        let view = self.browser.get(self.on, &view).await.ok();
        self.csrf = view["csrf"].as_str().unwrap().to_string();
    }

    fn act(&self, path: &str, body: &Json, id: &str) -> Ask {
        let path = format!("{}{path}", self.realm);
        carrying(self.browser.act(self.on, &path, &self.csrf, body), id)
    }

    async fn post(&self, path: &str, body: Json, id: &str) -> Answer {
        self.on.send(&self.act(path, &body, id)).await
    }

    async fn given(&self, operation: &str, kind: &str) -> (String, String) {
        let ask = json!({ "operation": operation, "type": kind });
        let made = self.post("/gnap-api/transactions", ask, "").await.ok();
        let of = |member: &str| made[member].as_str().unwrap().to_string();
        (of("transactionId"), of("statusHandle"))
    }

    async fn status(&self, handle: &str) -> Answer {
        let ask = json!({ "statusHandle": handle });
        self.post("/gnap-api/transactions/status", ask, "").await
    }

    /// The outcome, once it is written.
    async fn came_to(&self, handle: &str) -> String {
        let asking = async {
            loop {
                let now = self.status(handle).await.ok();
                if now["outcome"] != "PENDING" {
                    return now["outcome"].as_str().unwrap_or("").to_string();
                }
            }
        };
        tokio::time::timeout(PATIENCE, asking).await.unwrap()
    }

    /// A user code of a request that waits for its owner.
    async fn code(&self, client: &Client) -> String {
        let body = asking(client, &["user_code"], None);
        let ask = client.ask("POST", &self.on.grant(self.realm), &body);
        let waiting = self.on.send(&client.proved(ask, None)).await.ok();
        let code = waiting["interact"]["user_code"].as_str();
        code.unwrap().to_string()
    }
}

fn carrying(mut ask: Ask, id: &str) -> Ask {
    if !id.is_empty() {
        ask.set("Iya-Transaction-ID", id);
    }
    ask
}

fn untaken(got: &Answer, status: u16, error: &str) {
    assert!(!got.text.contains("STS-"), "a code was sent: {}", got.text);
    let said = got.json();
    let error = json!(error);
    assert_eq!((got.status, &said["error"]), (status, &error), "{said}");
    assert_eq!(said["ok"], false);
    assert_eq!(said["error_description"], said["errors"][0]);
}

/// How many of the many ran; every other was told why not, by the registry
/// or by the act the first of them had done.
fn ran(answers: &[Answer]) -> usize {
    let (did, not): (Vec<_>, Vec<_>) =
        answers.iter().partition(|a| a.status == 200);
    assert!(did
        .iter()
        .all(|a| !a.header("iya-redemption-id").is_empty()));
    assert!(not.iter().all(|a| [400, 409].contains(&a.status)));
    did.len()
}

fn enforcing(on: &Service, how: &str) {
    let settings = &on.stack.settings;
    settings
        .set_override("transactions.enforce", json!(how))
        .unwrap();
}

async fn waiting_client(on: &Service, realm: &str) -> Client {
    on.guarded(realm).await;
    let client = Client::new("httpsig");
    on.entry(realm, "tv", "gnap-client", &client, json!({}))
        .await;
    client
}

async fn both_acts_take_one(atomic: bool, realm: &'static str) {
    let on = Arc::new(Service::start(plain(atomic)).await);
    let client = waiting_client(&on, realm).await;
    enforcing(&on, "on");
    let mut page = Page::open(&on, realm).await;
    let code = json!({ "code": page.code(&client).await });
    let typed = "/gnap-api/code";

    let got = page.post(typed, code.clone(), "").await;
    untaken(&got, 400, "transaction_required");
    let got = page.post(typed, code.clone(), "short").await;
    untaken(&got, 400, "transaction_malformed");
    let (id, handle) = page.given("enterUserCode", "api").await;
    // Another site's page, and another browser, spend nothing.
    let mut elsewhere = page.act(typed, &code, &id);
    elsewhere.set("Origin", "https://elsewhere.example");
    assert_eq!(on.send(&elsewhere).await.status, 403);
    let other = Page::open(&on, realm).await;
    let got = other.post(typed, code.clone(), &id).await;
    untaken(&got, 403, "transaction_context");
    let got = page.post(PROBE, json!({}), &id).await;
    untaken(&got, 403, "transaction_context");
    assert_eq!(page.status(&handle).await.ok()["redemption"], "ISSUED");

    let went = many(&on, vec![page.act(typed, &code, &id); 12]).await;
    assert_eq!(ran(&went), 1, "atomicUnits {atomic}, {realm}");
    assert_eq!(page.came_to(&handle).await, "COMPLETED");
    let went = went.iter().find(|a| a.status == 200).unwrap().json();
    let approval = went["location"].as_str().unwrap().to_string();

    // A code that is none, with an identifier: spent, and FAILED.
    let (id, handle) = page.given("enterUserCode", "api").await;
    let wrong = json!({ "code": "WRONGONE" });
    assert_eq!(page.post(typed, wrong.clone(), &id).await.status, 400);
    assert_eq!(page.came_to(&handle).await, "FAILED");
    let got = page.post(typed, wrong, &id).await;
    untaken(&got, 409, "transaction_replay");

    // The owner's answer, of the session they signed in to.
    page.browser.sign_in(&on, realm, &approval).await;
    page.load().await;
    let answer = page.browser.answering(&on, &approval, "allow").await;
    untaken(&on.send(&answer).await, 400, "transaction_required");
    let (id, handle) = page.given("answerApproval", "api").await;
    let answer = carrying(answer, &id);
    let went = many(&on, vec![answer.clone(); 12]).await;
    assert_eq!(ran(&went), 1, "atomicUnits {atomic}, {realm}");
    assert_eq!(page.came_to(&handle).await, "COMPLETED");
    drop((page, other));
    over(on).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_code_and_an_answer_each_redeem_an_identifier_once() {
    for atomic in [false, true] {
        for realm in ["", "/realm/acme"] {
            Box::pin(both_acts_take_one(atomic, realm)).await;
        }
    }
}

async fn the_doors(atomic: bool, realm: &'static str) {
    let on = own_grants_tests::with_portal(atomic).await;
    enforcing(&on, "on");
    let page = Page::of(&on, realm, "olive").await;
    let index = format!("{realm}/gnap-api");
    let index = page.browser.get(&on, &index).await.ok();
    let kind = |id: &str| {
        let rows = index["operations"].as_array().unwrap();
        let row = rows.iter().find(|row| row["operationId"] == id);
        row.unwrap()["transaction"].clone()
    };
    assert_eq!(kind("enterUserCode"), json!({ "type": "api" }));
    assert_eq!(kind("answerApproval"), json!({ "type": "api" }));
    assert_eq!(kind("postGnapTransactions"), Json::Null);

    for (path, operation, kind) in [
        (PROBE, "postGnapTransactionsProbe", "api"),
        (
            "/gnap-api/transactions/probe-navigation",
            "postGnapTransactionsProbeNavigation",
            "navigation",
        ),
    ] {
        let got = page.post(path, json!({}), "").await;
        untaken(&got, 400, "transaction_required");
        let (id, handle) = page.given(operation, kind).await;
        let got = page.post(path, json!({}), &id).await;
        assert!(!got.header("iya-redemption-id").is_empty());
        assert_eq!(got.ok(), json!({ "ok": true }));
        let got = page.post(path, json!({}), &id).await;
        untaken(&got, 409, "transaction_replay");
        assert_eq!(page.came_to(&handle).await, "COMPLETED");
    }

    // Revoked, by whoever it was given to and once.
    let revoke = "/gnap-api/transactions/revoke";
    let (id, handle) = page.given("postGnapTransactionsProbe", "api").await;
    let named = json!({ "statusHandle": handle });
    let other = Page::of(&on, realm, "otto").await;
    assert_eq!(other.status(&handle).await.status, 404);
    let got = other.post(revoke, named.clone(), "").await;
    assert!(got.status >= 400, "{}", got.text);
    let got = page.post(revoke, named.clone(), "").await;
    assert_eq!(got.ok(), json!({ "ok": true }));
    assert!(page.post(revoke, named, "").await.status >= 400);
    let got = page.post(PROBE, json!({}), &id).await;
    untaken(&got, 400, "transaction_revoked");

    // What is no operation of these pages, no kind of its own, and no body.
    let make = "/gnap-api/transactions";
    for (operation, kind) in [
        ("changePassword", "api"),
        ("enterUserCode", "navigation"),
        ("nothing", "api"),
    ] {
        let ask = json!({ "operation": operation, "type": kind });
        assert_eq!(page.post(make, ask, "").await.status, 403);
    }
    let more = json!({ "operation": "enterUserCode", "type": "api",
                       "more": 1 });
    for bad in [json!({}), more] {
        assert_eq!(page.post(make, bad, "").await.status, 400);
    }
    // Without its page's token nothing is given.
    let ask = json!({ "operation": "enterUserCode", "type": "api" });
    let mut bare = page.act(make, &ask, "");
    bare.set("X-CSRF-Token", "");
    assert_eq!(on.send(&bare).await.status, 403);
    drop((page, other));
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identifier_is_given_told_of_and_taken_back() {
    for atomic in [false, true] {
        for realm in ["", "/realm/own"] {
            Box::pin(the_doors(atomic, realm)).await;
        }
    }
}

async fn as_the_realm_says(atomic: bool, realm: &'static str) {
    let on = Service::start(plain(atomic)).await;
    let client = waiting_client(&on, realm).await;
    let missing = || {
        own_grants_tests::told(&on, realm, |row| {
            row.action == "transaction.missing"
        })
    };
    let page = Page::open(&on, realm).await;
    let typed = "/gnap-api/code";

    enforcing(&on, "warn");
    let before = missing();
    let code = json!({ "code": page.code(&client).await });
    assert_eq!(page.post(typed, code, "").await.status, 200);
    assert_eq!(missing(), before + 1);
    // One that is carried counts all the same.
    let (id, _) = page.given("enterUserCode", "api").await;
    let code = json!({ "code": page.code(&client).await });
    let got = page.post(typed, code.clone(), &id).await;
    assert_eq!(got.status, 200, "{}", got.text);
    let got = page.post(typed, code, &id).await;
    untaken(&got, 409, "transaction_replay");

    enforcing(&on, "off");
    let (id, handle) = page.given("enterUserCode", "api").await;
    for id in ["", id.as_str()] {
        let code = json!({ "code": page.code(&client).await });
        let got = page.post(typed, code, id).await;
        assert_eq!(got.status, 200, "{}", got.text);
        assert_eq!(got.header("iya-redemption-id"), "");
    }
    assert_eq!(page.status(&handle).await.ok()["redemption"], "ISSUED");
    assert_eq!(missing(), before + 1);
    drop(page);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realm_says_whether_an_identifier_is_asked_for() {
    for atomic in [false, true] {
        for realm in ["", "/realm/acme"] {
            Box::pin(as_the_realm_says(atomic, realm)).await;
        }
    }
}
