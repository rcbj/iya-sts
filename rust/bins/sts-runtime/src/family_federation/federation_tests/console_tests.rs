// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the console reads and does, through `/admin-api` over loopback
//! HTTP: every answer passes the model on its way out. Its helper
//! is on no hot path, and being a test's it carries no span.

use super::*;

impl Run {
    pub(super) async fn asked(
        &self,
        method: &str,
        to: &str,
        body: Json,
    ) -> (u16, Json) {
        let body = match method {
            "GET" => String::new(),
            _ => body.to_string(),
        };
        let mut nobody = Browser::default();
        let said = nobody.send(self, method, to, &body).await;
        let json = serde_json::from_str(&said.text).unwrap_or_else(|e| {
            panic!("{to}: {e}: {} {}", said.status, said.text)
        });
        (said.status, json)
    }
}

async fn is_read_and_changed(units: bool) {
    let more = json!({ "adminApi": { "authRequired": false } });
    let run = Run::start(units, more).await;
    let at = "/realm/acme/admin-api/federation";
    let act = |name: &str, body: Json| {
        let to = format!("{at}/{name}");
        let run = &run;
        async move { run.asked("POST", &to, body).await }
    };
    for (id, protocol) in [("op", "oidc"), ("idp", "saml2")] {
        let (status, made) = act(
            "create",
            json!({ "id": id, "role": "service-provider",
                    "protocol": protocol, "peer": "https://p.example" }),
        )
        .await;
        assert_eq!(status, 200, "{made}");
    }
    let secret = json!({ "id": "op", "field": "fedClientSecret",
                         "value": "hush-hush" });
    assert_eq!(act("set", secret).await.0, 200);

    // A browser is sent to a web address, whatever the entry names.
    for (field, value) in [
        ("fedClientId", "us"),
        ("fedTokenUrl", "https://p.example/token"),
        ("fedJwksUri", "https://p.example/keys"),
        ("fedSsoUrl", "app:start"),
    ] {
        let set = json!({ "id": "op", "field": field, "value": value });
        assert_eq!(act("set", set).await.0, 200, "{field}");
    }
    assert_eq!(act("enable", json!({ "id": "op" })).await.0, 200);
    let login = "/realm/acme/federation/login/op";
    let said = Browser::default().ask(&run, "GET", login).await;
    assert_eq!(said.status, 409, "{}", said.head);
    assert!(
        said.text.contains("fedSsoUrl is still empty"),
        "{}",
        said.text
    );
    let set = json!({ "id": "op", "field": "fedSsoUrl",
                      "value": "https://p.example/authorize" });
    assert_eq!(act("set", set).await.0, 200);
    let said = Browser::default().ask(&run, "GET", login).await;
    assert_eq!(said.status, 302, "{}", said.head);

    let (status, all) = run.asked("GET", at, json!({})).await;
    assert_eq!(status, 200, "{all}");
    assert_eq!(all["relationshipCount"], 2);
    assert_eq!(all["roleCounts"]["service-provider"], 2);
    let (_, some) = run
        .asked("GET", &format!("{at}?q=IDP&per=1"), json!({}))
        .await;
    assert_eq!(some["matched"], 1);
    assert_eq!(some["relationships"][0]["id"], "idp");

    let one = format!("{at}?relationship=op");
    let (status, one) = run.asked("GET", &one, json!({})).await;
    assert_eq!((status, &one["found"]), (200, &json!(true)), "{one}");
    assert!(!one.to_string().contains("hush"), "{one}");
    assert_eq!(one["fields"]["fedClientSecret"], "(set — not returned)");
    // Its own realm's addresses.
    let acs = one["endpoints"]["assertionConsumerService"]
        .as_str()
        .unwrap();
    assert!(acs.ends_with("/realm/acme/federation/acs/op"), "{acs}");
    let ends = one["signOut"].as_object().unwrap();
    let mut ends: Vec<_> = ends.keys().collect();
    ends.sort();
    let all = [
        "backchannelLogout",
        "frontchannelLogout",
        "postLogoutRedirect",
    ];
    assert_eq!(ends, all);
    // Another realm has neither.
    let here = "/admin-api/federation?relationship=op";
    let (_, none) = run.asked("GET", here, json!({})).await;
    assert_eq!(none["found"], false);

    let (status, no) = act("nonsense", json!({ "id": "op" })).await;
    assert_eq!((status, &no["ok"]), (400, &json!(false)), "{no}");
    assert_eq!(act("delete", json!({ "id": "op" })).await.0, 200);
    assert_eq!(act("delete", json!({ "id": "op" })).await.0, 400);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relationships_are_read_and_changed_by_an_administrator() {
    is_read_and_changed(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relationships_are_read_and_changed_in_units() {
    is_read_and_changed(true).await;
}

/// `GET /admin-api/console/federation/map`: the data with its picture, the
/// picture alone, and each realm's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_realms_relationships_are_drawn() {
    let more = json!({ "adminApi": { "authRequired": false } });
    let run = Run::start(false, more).await;
    run.relationship("default", json!({ "fedName": "A <b> & \"c\"" }));
    let at = "/admin-api/console/federation/map";
    let (status, all) = run.asked("GET", at, json!({})).await;
    assert_eq!(status, 200, "{all}");
    assert_eq!(all["counts"]["relationships"], 1, "{all}");
    assert_eq!(all["edges"][0]["relationship"], FED);
    let svg = all["svg"].as_str().unwrap();
    assert!(svg.contains("/admin/federation?relationship="), "{svg}");
    assert!(!svg.contains("<b>"), "{svg}");

    let to = format!("{at}?format=svg");
    let alone = Browser::default().ask(&run, "GET", &to).await;
    assert_eq!(alone.status, 200, "{}", alone.text);
    let head = alone.head.to_lowercase();
    assert!(head.contains("content-type: image/svg+xml"), "{head}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(alone.text.starts_with("<svg"), "{}", alone.text);
    assert!(!alone.text.contains("href="), "{}", alone.text);

    // Narrowed to nothing is not a realm with nothing in it.
    let none = format!("{at}?q=nobody");
    let (_, none) = run.asked("GET", &none, json!({})).await;
    assert_eq!(none["counts"]["relationships"], 0, "{none}");
    let said = (&none["empty"], &none["filtered"]);
    assert_eq!(said, (&json!(false), &json!(true)));
    let theirs = format!("/realm/acme{at}");
    let (status, theirs) = run.asked("GET", &theirs, json!({})).await;
    assert_eq!((status, &theirs["empty"]), (200, &json!(true)), "{theirs}");
    run.stop().await;
}
