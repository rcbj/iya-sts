// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an owner decides at the portal and an administrator at the console,
//! and what becomes of the tokens over it.

use super::*;

async fn id_token(at: &Service, who: &str) -> String {
    let form = [
        ("grant_type", "password"),
        ("username", who),
        ("password", PASSWORD),
        ("scope", "openid"),
    ];
    let own = at.token("", "client", &form).await.is(200);
    own["id_token"].as_str().unwrap().to_string()
}

/// What `client` is answered for a ticket over a resource.
async fn asks(
    at: &Service,
    pat: &str,
    (resource, scope): (&str, &str),
    who: &str,
) -> Answer {
    let ask = json!({ "resource_id": resource, "resource_scopes": [scope] });
    let said = at.api(pat, "POST", "/uma/perm", ask).await.is(201);
    let own = id_token(at, who).await;
    let form = [
        ("grant_type", UMA),
        ("ticket", said["ticket"].as_str().unwrap()),
        ("claim_token", own.as_str()),
        ("claim_token_format", ID_TOKEN),
    ];
    at.token("", "client", &form).await
}

async fn is_active(at: &Service, pat: &str, token: &str) -> bool {
    let bearer = format!("Bearer {pat}");
    let headers = [("Authorization", bearer.as_str()), ("Content-Type", FORM)];
    let body = format!("token={token}");
    let said = at.send("POST", "/oauth2/introspect", &headers, &body);
    said.await.is(200)["active"] == true
}

async fn with_people(uma: Json) -> Service {
    started_with_people(settings(uma)).await
}

async fn started_with_people(operator: Json) -> Service {
    let at = Service::start(operator).await;
    at.server("", "rs").await;
    let grants = json!({ "oauthGrantType": [UMA, "password"] });
    at.application("", "client", json!(["oauth2", "oidc"]), grants)
        .await;
    for who in ["olive", "pat", "quinn"] {
        at.person("", who).await;
    }
    at
}

fn ticketed(said: &Json) -> &str {
    said["access_token"].as_str().unwrap()
}

#[test]
fn a_person_shares_and_takes_it_back() {
    many().block_on(async {
        let at = with_people(json!({ "ownerAlfaEditing": true })).await;
        let pat = at.pat_of("", "rs", "olive").await;
        let photo = at.register(&pat, "", "photo").await;
        let olive = Browser::portal(&at.on, "default", "olive").await;
        let (status, view) = olive.ask("GET", "/shared", None).await;
        assert_eq!(status, 200, "{view}");
        assert_eq!(view["resources"][0]["id"], json!(photo));
        assert_eq!(view["resources"][0]["shares"], json!([]));

        let share = |who: &str, ask_me: bool| {
            json!({ "action": "share", "resource": photo, "scope": ["view"],
                    "recipientKind": "person", "recipient": who,
                    "askMe": ask_me })
        };
        let act = |body: Json| olive.ask("POST", "/shared", Some(body));
        let (status, no) = act(share("nobody-here", false)).await;
        assert_eq!((status, &no["ok"]), (400, &json!(false)), "{no}");
        assert_eq!(no["view"]["ok"], true);
        let (status, done) = act(share("pat", false)).await;
        assert_eq!(status, 200, "{done}");
        let held = &done["view"]["resources"][0]["shares"][0];
        assert_eq!(held["recipient"]["label"], "pat", "{done}");

        // Let in to that scope and to no other, and nobody else is.
        let of = (photo.as_str(), "view");
        let issued = asks(&at, &pat, of, "pat").await.is(200);
        let rpt = ticketed(&issued);
        let print = (photo.as_str(), "print");
        let no = asks(&at, &pat, print, "pat").await;
        no.is_refused(403, "request_denied");
        let no = asks(&at, &pat, of, "quinn").await;
        no.is_refused(403, "request_denied");
        let with = Browser::portal(&at.on, "default", "pat").await;
        let (_, seen) = with.ask("GET", "/shared-with-me", None).await;
        assert_eq!(seen["rows"][0]["owner"], "olive", "{seen}");
        // It is olive's share, and not pat's to take back.
        let id = held["id"].as_str().unwrap();
        let gone = json!({ "action": "unshare", "share": id });
        let (status, no) =
            with.ask("POST", "/shared", Some(gone.clone())).await;
        assert_eq!(status, 400, "{no}");
        assert!(is_active(&at, &pat, rpt).await);
        let (status, done) = act(gone.clone()).await;
        assert_eq!(status, 200, "{done}");
        assert!(!is_active(&at, &pat, rpt).await);
        assert_eq!(act(gone).await.0, 400);
        let (_, seen) = with.ask("GET", "/shared-with-me", None).await;
        assert_eq!(seen["rows"], json!([]), "{seen}");

        // The whole document as text, written back as it was read.
        act(share("quinn", false)).await;
        let (_, view) = olive.ask("GET", "/shared", None).await;
        let alfa = json!({ "action": "alfa", "alfa": view["alfa"] });
        let (status, done) = act(alfa).await;
        assert_eq!(status, 200, "{done}");
        // Text names a rule in its own way, so it is no form's share now; it
        // decides as it did.
        assert_eq!(done["view"]["custom"].as_array().unwrap().len(), 2);
        asks(&at, &pat, of, "quinn").await.is(200);
        let no = asks(&at, &pat, of, "pat").await;
        no.is_refused(403, "request_denied");
        let (status, _) = act(json!({ "action": "alfa", "alfa": "x" })).await;
        assert_eq!(status, 400);
        at.stop().await;
    });
}

#[test]
fn a_request_waits_until_its_owner_answers() {
    many().block_on(async {
        let at = with_people(json!({})).await;
        let pat = at.pat_of("", "rs", "olive").await;
        let photo = at.register(&pat, "", "photo").await;
        let olive = Browser::portal(&at.on, "default", "olive").await;
        let act = |body: Json| olive.ask("POST", "/shared", Some(body));
        for who in ["pat", "quinn"] {
            let share = json!({ "action": "share", "resource": photo,
                "scope": ["view"], "recipientKind": "person",
                "recipient": who, "askMe": true });
            let (status, done) = act(share).await;
            assert_eq!(status, 200, "{done}");
            let said = asks(&at, &pat, (&photo, "view"), who).await;
            said.is_refused(403, "request_submitted");
            let next = said.json()["ticket"].as_str().unwrap().to_string();
            let form = [("grant_type", UMA), ("ticket", next.as_str())];
            let still = at.token("", "client", &form).await;
            still.is_refused(403, "request_submitted");
            let next = still.json()["ticket"].as_str().unwrap().to_string();
            let (_, view) = olive.ask("GET", "/shared", None).await;
            let waiting = &view["pending"][0];
            assert_eq!(waiting["requestingParty"], who, "{view}");
            let id = waiting["id"].clone();
            let answer = |how: &str| json!({ "action": how, "pending": id });
            let is_let_in = who == "pat";
            let said = answer(if is_let_in { "approve" } else { "refuse" });
            // Answered once, by however many asks at once.
            let (a, b) = tokio::join!(act(said.clone()), act(said));
            let mut got = [a.0, b.0];
            got.sort_unstable();
            assert_eq!(got, [200, 400], "{} {}", a.1, b.1);
            // What was pushed is not kept, so the client says it again.
            let own = id_token(&at, who).await;
            let form = [
                ("grant_type", UMA),
                ("ticket", next.as_str()),
                ("claim_token", own.as_str()),
                ("claim_token_format", ID_TOKEN),
            ];
            let done = at.token("", "client", &form).await;
            if is_let_in {
                assert_eq!(done.status, 200, "{}", done.text);
            } else {
                done.is_refused(403, "request_denied");
            }
        }
        at.stop().await;
    });
}

#[test]
fn an_administrator_sees_it_all_and_ends_it() {
    many().block_on(async {
        let at = with_people(json!({})).await;
        at.application("", "plain", json!(["oauth2"]), json!({}))
            .await;
        let ask = |to: &str, body: Json| {
            let to = format!("/admin-api/uma/{to}");
            let at = &at;
            async move {
                let json = [("Content-Type", "application/json")];
                at.send("POST", &to, &json, &body.to_string()).await
            }
        };
        let read = |query: &str| {
            let to = format!("/admin-api/uma{query}");
            let at = &at;
            async move { at.get(&to).await.is(200) }
        };
        // Made a resource server, once, and no longer one.
        let plain = json!({ "application": "plain" });
        for changed in [true, false] {
            let done = ask("enable-resource-server", plain.clone()).await;
            assert_eq!(done.is(200)["changed"], json!(changed));
        }
        let owns = json!({ "application": "plain", "value": "TRUE" });
        ask("set-owns-resources", owns).await.is(200);
        let view = read("").await;
        let servers = view["resourceServers"].as_array().unwrap();
        let one = servers.iter().find(|s| s["identifier"] == "plain");
        assert_eq!(one.unwrap()["protectionGranted"], true);
        assert_eq!(one.unwrap()["ownsResources"], true);
        ask("disable-resource-server", plain).await.is(200);
        ask("nonsense", json!({})).await.is(400);

        let pat = at.pat("", "rs").await;
        let photo = at.register(&pat, "", "photo").await;
        let share = |who: &str, ask_me: &str| {
            json!({ "owner": "rs", "resource": photo, "scope": "view",
                    "recipientKind": "person", "recipient": who,
                    "askMe": ask_me })
        };
        let done = ask("owner-share", share("pat", "")).await.is(200);
        let first = done["share"]["id"].clone();
        let what_if = |who: &str| {
            format!("?resource={photo}&scope=view&party={who}&client=client")
        };
        assert_eq!(read(&what_if("pat")).await["whatIf"]["outcome"], "permit");
        let no = read(&what_if("quinn")).await;
        assert_eq!(no["whatIf"]["outcome"], "refuse", "{no}");
        // Asking what would be decided decided nothing.
        assert_eq!(no["monitor"]["decisions"], json!(0), "{no}");

        let issued = asks(&at, &pat, (&photo, "view"), "pat").await.is(200);
        let rpt = ticketed(&issued);
        let view = read("?owner=rs&resourceServer=rs").await;
        assert_eq!(view["owner"]["editable"], true, "{view}");
        assert_eq!(view["resources"]["total"], 1);
        let jti = view["rpts"]["rows"][0]["jti"].clone();
        assert!(!view.to_string().contains(rpt));
        let counted = at.get("/admin-api/uma/monitor").await.is(200);
        assert_eq!(counted["totals"]["rpts"], 1, "{counted}");
        ask("revoke-rpt", json!({ "rpt": jti })).await.is(200);
        ask("revoke-rpt", json!({ "rpt": jti })).await.is(400);
        assert!(!is_active(&at, &pat, rpt).await);
        let person = at.get("/admin-api/users?user=pat").await.is(200);
        assert_eq!(person["uma"]["user"], "pat", "{person}");
        assert_eq!(person["uma"]["held"], json!([]));

        // The application's own requests that wait.
        let gone = json!({ "owner": "rs", "share": first });
        ask("owner-unshare", gone).await.is(200);
        for (who, how) in [("pat", "approve"), ("quinn", "refuse")] {
            ask("owner-share", share(who, "on")).await.is(200);
            asks(&at, &pat, (&photo, "view"), who)
                .await
                .is_refused(403, "request_submitted");
            let view = read("").await;
            let id = view["pending"]["rows"][0]["id"].clone();
            let answer = json!({ "owner": "rs", "pending": id });
            ask(&format!("owner-{how}"), answer).await.is(200);
        }
        let deleted = json!({ "resource": photo });
        ask("delete-resource", deleted.clone()).await.is(200);
        ask("delete-resource", deleted).await.is(400);
        // A person's document is theirs.
        let person = json!({ "owner": "olive", "share": "x" });
        ask("owner-unshare", person).await.is(400);
        at.stop().await;
    });
}

/// The approval messages in the outbox, once `count` of them were handed to
/// the transport.
async fn told(at: &Service, count: usize) -> Vec<Json> {
    let is_out = |row: &&Json| row["state"] == "captured";
    let all = async {
        // Each look is a request of its own.
        loop {
            let all = at.get("/admin-api/mail/outbox?per=100").await.is(200);
            let mut of_uma = all["rows"].as_array().unwrap().clone();
            of_uma.retain(|row| row["template"] == "uma-approval");
            if of_uma.iter().filter(is_out).count() >= count {
                return of_uma;
            }
        }
    };
    let within = std::time::Duration::from_secs(20);
    tokio::time::timeout(within, all).await.unwrap()
}

#[test]
fn an_owner_is_told_by_mail_that_a_request_waits() {
    many().block_on(async {
        let mut operator = settings(json!({ "maxPendingPerOwner": 2 }));
        operator["mail"] = json!({ "transport": "capture" });
        let at = started_with_people(operator).await;
        let pat = at.pat_of("", "rs", "olive").await;
        let photo = at.register(&pat, "", "holiday-photo").await;
        let olive = Browser::portal(&at.on, "default", "olive").await;
        for (who, ask_me) in [("pat", true), ("quinn", false)] {
            let share = json!({ "action": "share", "resource": photo,
                "scope": ["view"], "recipientKind": "person",
                "recipient": who, "askMe": ask_me });
            let (status, done) =
                olive.ask("POST", "/shared", Some(share)).await;
            assert_eq!(status, 200, "{done}");
        }
        let of = (photo.as_str(), "view");
        asks(&at, &pat, of, "pat")
            .await
            .is_refused(403, "request_submitted");
        let one = told(&at, 1).await;
        assert_eq!(one.len(), 1, "{one:?}");
        assert_eq!(one[0]["to"], "olive@people.example");
        let id = one[0]["id"].as_str().unwrap();
        let path = format!("/admin-api/mail/outbox?message={id}");
        let shown = at.get(&path).await.is(200)["message"].to_string();
        for said in ["pat", "holiday-photo", "view", "/portal/shared"] {
            assert!(shown.contains(said), "{said} in {shown}");
        }

        // One decided at once is told to nobody; another that waits is
        // another message; one too many waits for nobody.
        asks(&at, &pat, of, "quinn").await.is(200);
        asks(&at, &pat, of, "pat")
            .await
            .is_refused(403, "request_submitted");
        assert_eq!(told(&at, 2).await.len(), 2);
        asks(&at, &pat, of, "pat")
            .await
            .is_refused(403, "request_denied");
        assert_eq!(told(&at, 2).await.len(), 2);
        let (_, view) = olive.ask("GET", "/shared", None).await;
        assert_eq!(view["pending"].as_array().unwrap().len(), 2, "{view}");
        at.stop().await;
    });
}
