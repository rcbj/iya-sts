// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The ticket grant, and what the token endpoint's neighbours say of what
//! it issues.

use super::*;

const VISITED: &str = "https://client.example/claims?kept=1";

/// A realm with a server, two clients, an owner and what they own.
struct World {
    at: Service,
    /// Its path's prefix, or `""`.
    realm: String,
    pat: String,
    photo: String,
}

impl World {
    async fn new(uma: Json) -> World {
        let at = Service::start(settings(uma)).await;
        World::on(at, String::new()).await
    }

    async fn on(at: Service, realm: String) -> World {
        at.server(&realm, "rs").await;
        for id in ["client", "client-two"] {
            let grants = json!({ "oauthGrantType": [UMA, "password"],
                                 "oauthClaimsRedirectUri": [VISITED] });
            let protocols = json!(["oauth2", "oidc"]);
            at.application(&realm, id, protocols, grants).await;
        }
        for who in ["olive", "pat"] {
            at.person(&realm, who).await;
        }
        let pat = at.pat(&realm, "rs").await;
        let photo = at.register(&pat, &realm, "photo").await;
        // The server owns what it registered, and shares it with one person.
        let share = json!({ "owner": "rs", "resource": photo,
            "scope": ["view", "print"], "recipientKind": "person",
            "recipient": "olive" });
        at.manage(&realm, "uma/owner-share", share).await;
        World {
            at,
            realm,
            pat,
            photo,
        }
    }

    async fn ticket(&self, scope: &str) -> String {
        let ask = json!({ "resource_id": self.photo,
                          "resource_scopes": [scope] });
        let to = format!("{}/uma/perm", self.realm);
        let said = self.at.api(&self.pat, "POST", &to, ask).await;
        said.is(201)["ticket"].as_str().unwrap().to_string()
    }

    async fn ask(&self, client: &str, more: &[(&str, &str)]) -> Answer {
        let mut form = vec![("grant_type", UMA)];
        form.extend_from_slice(more);
        self.at.token(&self.realm, client, &form).await
    }

    /// Asks with an ID Token that says who asks.
    async fn ask_as(&self, ticket: &str, token: &str) -> Answer {
        self.ask(
            "client",
            &[
                ("ticket", ticket),
                ("claim_token", token),
                ("claim_token_format", ID_TOKEN),
            ],
        )
        .await
    }

    async fn id_token(&self, client: &str, who: &str) -> String {
        let form = [
            ("grant_type", "password"),
            ("username", who),
            ("password", PASSWORD),
            ("scope", "openid"),
        ];
        let said = self.at.token(&self.realm, client, &form).await.is(200);
        said["id_token"].as_str().unwrap().to_string()
    }

    async fn introspect(&self, token: &str) -> Json {
        let bearer = format!("Bearer {}", self.pat);
        let headers =
            [("Authorization", bearer.as_str()), ("Content-Type", FORM)];
        let body = format!("token={token}");
        let at = "/oauth2/introspect";
        self.at.send("POST", at, &headers, &body).await.is(200)
    }
}

fn text<'a>(said: &'a Json, name: &str) -> &'a str {
    said[name].as_str().unwrap_or("")
}

#[test]
fn whoever_it_is_shared_with_is_let_in() {
    many().block_on(async {
        let world = World::new(json!({ "rptLifetimeS": 120 })).await;
        let own = world.id_token("client", "olive").await;
        let ticket = world.ticket("view").await;
        let said = world.ask_as(&ticket, &own).await.is(200);
        let (rpt, pct) = (text(&said, "access_token"), text(&said, "pct"));
        assert!(!rpt.is_empty() && !pct.is_empty());
        assert!(said["expires_in"].as_i64().unwrap() <= 120);
        let held = world.at.rows("default");
        assert!(!held.contains(rpt) && !held.contains(pct));

        let told = world.introspect(rpt).await;
        assert_eq!(told["active"], true);
        assert!(told.get("scope").is_none());
        let one = &told["permissions"][0];
        assert_eq!(one["resource_id"], json!(world.photo));
        assert_eq!(one["resource_scopes"], json!(["view"]));

        // What was learned stands for the next request, and the old token
        // goes when it is upgraded.
        let next = world.ticket("view").await;
        let asked = [
            ("ticket", next.as_str()),
            ("pct", pct),
            ("rpt", rpt),
            ("scope", "print"),
        ];
        let more = world.ask("client", &asked).await.is(200);
        assert_eq!(more["upgraded"], true);
        assert_eq!(world.introspect(rpt).await["active"], false);
        let told = world.introspect(text(&more, "access_token")).await;
        let one = &told["permissions"][0];
        assert_eq!(one["resource_scopes"], json!(["view", "print"]));

        // Deleting the resource ends what was issued over it.
        let one = format!("/uma/rreg/{}", world.photo);
        let gone = world.at.api(&world.pat, "DELETE", &one, Json::Null);
        gone.await.is(204);
        let told = world.introspect(text(&more, "access_token")).await;
        assert_eq!(told["active"], false);
        world.at.stop().await;
    });
}

#[test]
fn nobody_known_is_asked_who_they_are_and_a_stranger_is_refused() {
    many().block_on(async {
        let world = World::new(json!({})).await;
        let ticket = world.ticket("view").await;
        let said = world.ask("client", &[("ticket", &ticket)]).await;
        said.is_refused(403, "need_info");
        let said = said.json();
        assert_eq!(said["redirect_user"], true);
        let next = text(&said, "ticket").to_string();
        assert_ne!(next, ticket);
        // The one it replaced is over, and the new one is its client's.
        world
            .ask("client", &[("ticket", &ticket)])
            .await
            .is_refused(400, "invalid_grant");
        world
            .ask("client-two", &[("ticket", &next)])
            .await
            .is_refused(400, "invalid_grant");
        // A token for another client names nobody.
        let anothers = world.id_token("client-two", "olive").await;
        let said = world.ask_as(&next, &anothers).await;
        said.is_refused(403, "need_info");
        let next = text(&said.json(), "ticket").to_string();
        let stranger = world.id_token("client", "pat").await;
        world
            .ask_as(&next, &stranger)
            .await
            .is_refused(403, "request_denied");
        world.at.stop().await;
    });
}

#[test]
fn a_claims_token_that_is_no_token_names_nobody() {
    many().block_on(async {
        let world = World::new(json!({})).await;
        let own = world.id_token("client", "olive").await;
        let parts: Vec<&str> = own.split('.').collect();
        let written = URL_SAFE_NO_PAD.encode("\"text\"");
        let said_by_none = format!("{}.{written}.{}", parts[0], parts[2]);
        let unsigned = format!("{}.{written}.", parts[0]);
        let mut ticket = world.ticket("view").await;
        for token in ["text", "a.b.c", &said_by_none, &unsigned] {
            let said = world.ask_as(&ticket, token).await;
            said.is_refused(403, "need_info");
            ticket = text(&said.json(), "ticket").to_string();
        }
        // The ticket each was answered with is still good.
        world.ask_as(&ticket, &own).await.is(200);
        world.at.stop().await;
    });
}

#[test]
fn a_ticket_is_spent_once() {
    many().block_on(async {
        let world = World::new(json!({})).await;
        let own = world.id_token("client", "olive").await;
        let ticket = world.ticket("view").await;
        let ask = || world.ask_as(&ticket, &own);
        let all = tokio::join!(ask(), ask(), ask(), ask());
        let all = [all.0, all.1, all.2, all.3];
        let issued = all.iter().filter(|one| one.status == 200).count();
        assert_eq!(issued, 1);
        for one in all.iter().filter(|one| one.status != 200) {
            one.is_refused(400, "invalid_grant");
        }
        world
            .ask("client", &[])
            .await
            .is_refused(400, "invalid_request");
        let other = world.ticket("view").await;
        let stray = [("ticket", other.as_str()), ("scope", "delete")];
        world
            .ask("client", &stray)
            .await
            .is_refused(400, "invalid_scope");
        world.at.stop().await;
    });
}

#[test]
fn what_is_past_its_life_is_removed_and_nothing_else() {
    many().block_on(async {
        let world = World::new(json!({ "ticketLifetimeS": 5 })).await;
        world.ticket("view").await;
        let own = world.id_token("client", "olive").await;
        let ticket = world.ticket("view").await;
        world.ask_as(&ticket, &own).await.is(200);
        let held = || world.at.rows("default").lines().count();
        // Past the seconds a ticket lives.
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        let before = held();
        let ran = world.at.on.run_job("uma.sweep").await;
        assert!(
            ran["summary"].as_str().unwrap().contains("removed"),
            "{ran}"
        );
        // The RPT and the claims token that came with it are left.
        assert_eq!(held(), 2, "of {before}");
        world.at.stop().await;
    });
}

#[test]
fn a_claims_token_is_its_clients_and_ends_when_revoked() {
    many().block_on(async {
        let world = World::new(json!({})).await;
        let own = world.id_token("client", "olive").await;
        let ticket = world.ticket("view").await;
        let said = world.ask_as(&ticket, &own).await.is(200);
        let pct = text(&said, "pct");
        let revoke = |client: &'static str| {
            let basic = STANDARD.encode(format!("{client}:{SECRET}"));
            let body = format!("token={pct}");
            let at = &world.at;
            async move {
                let basic = format!("Basic {basic}");
                let headers =
                    [("Authorization", basic.as_str()), ("Content-Type", FORM)];
                at.send("POST", "/oauth2/revoke", &headers, &body).await
            }
        };
        let again = || async {
            let ticket = world.ticket("view").await;
            let asked = [("ticket", ticket.as_str()), ("pct", pct)];
            world.ask("client", &asked).await
        };
        revoke("client-two").await.is_refused(400, "invalid_grant");
        assert_eq!(again().await.status, 200);
        assert_eq!(revoke("client").await.status, 200);
        again().await.is_refused(400, "invalid_grant");
        world.at.stop().await;
    });
}

#[test]
fn a_browser_is_sent_only_where_the_client_registered() {
    many().block_on(async {
        let world = World::new(json!({})).await;
        let visit = |to: &str, ticket: &str| {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", "client")
                .append_pair("claims_redirect_uri", to)
                .append_pair("ticket", ticket)
                .append_pair("state", "s 1")
                .finish();
            format!("/uma/claims?{query}")
        };
        let ticket = world.ticket("view").await;
        let away = visit("https://elsewhere.example/", &ticket);
        let away = world.at.get(&away).await;
        assert_eq!((away.status, away.header("location").as_str()), (400, ""));
        let unknown = world.at.get(&visit(VISITED, "unknown")).await;
        assert_eq!(unknown.status, 302);
        assert_eq!(
            unknown.header("location"),
            "https://client.example/claims?kept=1&authorization_state=\
             not_authorized&state=s+1"
        );
        let sent = world.at.get(&visit(VISITED, &ticket)).await;
        assert_eq!(sent.status, 303);
        let to = sent.header("location");
        assert!(to.contains("/authn/login"), "{to}");
        world.at.stop().await;
    });
}

/// A cluster of two on one database, in a realm of this test's own.
async fn two_nodes(which: Database, atomic: bool) {
    let Some(url) = which.address() else {
        return;
    };
    let drawn = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-uma-kek-{drawn}"));
    // The same at every run: the store keeps what it sealed.
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let node = |name: &str| {
        let mut out = settings(json!({}));
        let mode = match which {
            Database::ServicesMariadb => "mariadb",
            _ => "postgres",
        };
        out["persistence"] = json!({
            "mode": mode, "databaseUrl": url, "atomicUnits": atomic,
            "databaseTlsRejectUnauthorized": false,
        });
        out["cluster"] = json!({ "mode": "active-active", "nodeName": name });
        out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() });
        out
    };
    let first = Service::start(node("one")).await;
    let id = format!("uma-{}", &drawn[..8]);
    first.realm(&id).await;
    let one = World::on(first, format!("/realm/{id}")).await;
    let kept = &one.at.on.stack.persistence;
    kept.flush().await.unwrap();
    let two = Service::start(node("two")).await;
    let own = one.id_token("client", "olive").await;
    let mut pct = String::new();
    for _ in 0..4 {
        let ticket = one.ticket("view").await;
        let form = [
            ("grant_type", UMA),
            ("ticket", ticket.as_str()),
            ("claim_token", own.as_str()),
            ("claim_token_format", ID_TOKEN),
        ];
        let (a, b) = tokio::join!(
            one.at.token(&one.realm, "client", &form),
            two.token(&one.realm, "client", &form)
        );
        let mut got = [a.status, b.status];
        got.sort_unstable();
        assert_eq!(got, [200, 400], "{which:?}: {} {}", a.text, b.text);
        let won = if a.status == 200 { a } else { b };
        pct = text(&won.json(), "pct").to_string();
    }
    // What one node gave, the other takes.
    let ticket = one.ticket("view").await;
    let form = [("grant_type", UMA), ("ticket", &ticket), ("pct", &pct)];
    two.token(&one.realm, "client", &form).await.is(200);
    two.stop().await;
    // The database is one for many runs, and holds so many realms.
    let gone = json!({ "id": id, "confirm": id });
    one.at.manage("", "realms/remove", gone).await;
    one.at.on.stack.persistence.flush().await.unwrap();
    one.at.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[test]
fn two_nodes_spend_a_ticket_once() {
    for which in [Database::Services, Database::ServicesMariadb] {
        for atomic in [false, true] {
            many().block_on(two_nodes(which, atomic));
        }
    }
}
