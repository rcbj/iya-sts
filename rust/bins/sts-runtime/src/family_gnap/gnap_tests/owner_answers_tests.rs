// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Many answers of an absent owner's at one moment, at `/account-api/ciba`:
//! a request that waits is answered once.

use super::own_grants_tests::Portal;
use super::*;

/// A request that waits for `who`, and the client's way on with it.
async fn asked_of(on: &Service, who: &str) -> (Client, Json) {
    let client = Client::new("httpsig");
    let mut body = wanting(&client);
    let named = json!({ "format": "email",
                        "email": format!("{who}@gnap.test") });
    body["user"] = json!({ "sub_ids": [named] });
    let ask = client.ask("POST", &on.grant(""), &body);
    let waits = on.send(&client.proved(ask, None)).await.ok();
    assert!(waits["access_token"].is_null(), "{waits}");
    (client, waits)
}

impl Portal {
    async fn waiting(&self, on: &Service) -> Vec<Json> {
        let url = format!("{}/ciba", self.api);
        let seen = self.sent(on, Ask::get(&url)).await.ok();
        seen["gnap"].as_array().unwrap().clone()
    }

    async fn answers(&self, on: &Service, body: &Json) -> Answer {
        let url = format!("{}/ciba", self.api);
        let got = self.sent(on, Ask::json("POST", &url, body)).await;
        assert!(!got.text.contains("STS-"), "a code was sent: {}", got.text);
        got
    }
}

async fn an_owner_answers_once(atomic: bool) {
    let on = with_portal(atomic).await;
    on.guarded("").await;
    for name in ["olive", "otto"] {
        let body = json!({ "username": name, "invent": false,
            "attributes": { "cn": name, "sn": name,
                            "mail": format!("{name}@gnap.test") } });
        on.manage("", "users/create", body).await;
    }
    let set = json!({ "key": "gnap.ownerApproval", "value": "true" });
    on.manage("", "config/set", set).await;
    let olive = Portal::signed_in(&on, "", "olive").await;
    let otto = Portal::signed_in(&on, "", "otto").await;

    for approves in [true, false] {
        let (client, waits) = asked_of(&on, "olive").await;
        assert!(otto.waiting(&on).await.is_empty());
        let waiting = olive.waiting(&on).await;
        assert_eq!(waiting.len(), 1, "{waiting:?}");
        let one = &waiting[0];
        assert_eq!(one["rights"][0]["field"], "t0r0", "{one}");
        assert_eq!(one["rights"][0]["parts"], "actions: read", "{one}");
        let yes = json!({ "action": "gnap-approve", "id": one["id"],
                          "shown": one["shown"], "right": "t0r0" });
        let no = json!({ "action": "gnap-deny", "id": one["id"] });
        // Nobody else's to answer, and not what was not shown.
        for body in [&yes, &no] {
            assert_eq!(otto.answers(&on, body).await.status, 400);
        }
        let mut unseen = yes.clone();
        unseen["shown"] = json!("another");
        assert_eq!(olive.answers(&on, &unseen).await.status, 400);

        let body = if approves { &yes } else { &no };
        let sent = (0..6).map(|_| olive.answers(&on, body));
        let all = futures_util::future::join_all(sent).await;
        let taken = all.iter().filter(|one| one.status == 200).count();
        let said: Vec<_> = all.iter().map(|one| &one.text).collect();
        assert_eq!(taken, 1, "atomic {atomic}: {said:?}");
        assert!(olive.waiting(&on).await.is_empty());

        let (uri, token) = continuing(&waits);
        let mut ask = client.ask("POST", &uri, &json!({}));
        ask.body.clear();
        let got = on.send(&client.proved(ask, Some(&token))).await;
        if approves {
            assert!(!token_of(&got.ok()).is_empty());
        } else {
            got.is_refused(403, "user_denied", "the owner said no");
        }
    }
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_request_is_answered_by_its_owner_and_once() {
    for atomic in [false, true] {
        Box::pin(an_owner_answers_once(atomic)).await;
    }
}
