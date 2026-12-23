// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The people of a partner: a link given and taken away by whichever door,
//! what ends with it, and how many may be let in.

use sts_store::persistence::LiveDirectory as _;

use super::*;

const LINK: &str = "/admin-api/users/federation-link";
const UNLINK: &str = "/admin-api/users/federation-unlink";

impl Run {
    // The sessions there are once what a write is followed by has been done.
    async fn sessions_come_to(&self, wanted: usize) {
        let store = self.stack.signin.sessions.store().in_realm("default");
        let live = || store.pick(|_, row| !row["user"].is_null()).len();
        for _ in 0..200 {
            if live() == wanted {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(live(), wanted);
    }

    async fn sent_with(&self, browser: &mut Browser, sub: &str) -> String {
        let sent = self.begun(browser, "").await;
        let mail = format!("{sub}@partner.example");
        let who = json!({ "sub": sub, "email": mail });
        let token = self.id_token(&sent, &who).await;
        self.code(sub, json!({ "id_token": token }));
        self.back("", &sent, sub)
    }
}

async fn linked_and_unlinked(units: bool) {
    let more = json!({ "adminApi": { "authRequired": false } });
    let run = Run::start(units, more).await;
    for name in ["ann", "bob"] {
        let person = [("uid", name), ("objectClass", "inetOrgPerson")];
        let person = person.map(|(n, v)| (n.into(), vec![v.to_string()]));
        run.put("default", &format!("uid={name},ou=users"), person.into());
    }
    let post = async |to: &str, body: Json| run.asked("POST", to, body).await;
    let of = |user: &str| json!({ "user": user, "relationship": FED, "subject": "s-1" });
    let value = format!("{FED} {} s-1", run.peer);
    let (status, done) = post(LINK, of("ann")).await;
    assert_eq!((status, &done["changed"]), (200, &json!(true)), "{done}");
    assert_eq!(done["links"], json!([value]));
    let (status, done) = post(LINK, of("ann")).await;
    assert_eq!((status, &done["changed"]), (200, &json!(false)), "{done}");

    // One subject is one person's, of a relationship there is, and nobody
    // is unlinked from what they do not carry.
    let mut elsewhere = of("bob");
    elsewhere["issuer"] = json!("https://evil.example");
    let mut nowhere = of("bob");
    nowhere["relationship"] = json!("none");
    for (to, body, why) in [
        (LINK, of("bob"), "already carried by ann"),
        (LINK, of("nobody"), "There is no person"),
        (LINK, json!({ "relationship": FED }), "Name the person"),
        (LINK, elsewhere, "could never match"),
        (LINK, nowhere, "There is no service-provider-side"),
        (UNLINK, of("bob"), "carries no link"),
    ] {
        let (status, no) = post(to, body).await;
        assert_eq!(status, 400, "{no}");
        let said = no["errors"][0].as_str().unwrap();
        assert!(said.contains(why), "{said}");
    }

    let page = "/admin-api/users?user=ann";
    let (_, ann) = run.asked("GET", page, json!({})).await;
    assert_eq!(
        ann["federationLinks"],
        json!([{ "link": value, "relationship": FED, "issuer": run.peer,
                 "subject": "s-1", "relationshipExists": true }])
    );
    assert_eq!(ann["federationLinksPaging"]["total"], 1, "{ann}");

    // The partner signs in who is linked, and no longer who is not.
    let mut browser = Browser::default();
    let back = run.sent_with(&mut browser, "s-1").await;
    let done = browser.ask(&run, "GET", &back).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert_eq!(run.linked("default").len(), 1);
    run.sessions_come_to(1).await;
    let (status, done) =
        post(UNLINK, json!({ "user": "ann", "link": value })).await;
    assert_eq!((status, &done["links"]), (200, &json!([])), "{done}");
    run.sessions_come_to(0).await;

    // Whichever door takes a link away, and of whatever it is written with.
    assert_eq!(post(LINK, of("ann")).await.0, 200);
    let mut browser = Browser::default();
    let back = run.sent_with(&mut browser, "s-1").await;
    assert_eq!(browser.ask(&run, "GET", &back).await.status, 303);
    let key = run.linked("default")[0].dn.to_lowercase();
    run.sessions_come_to(1).await;
    let write = |attribute: &str, value: Option<&str>| {
        run.stack
            .directory
            .update_entry("default", &key, &mut |held| {
                let mut entry = held?.clone();
                match value {
                    Some(v) => entry
                        .attributes
                        .insert(attribute.into(), vec![v.into()]),
                    None => entry.attributes.shift_remove(attribute),
                };
                Some(Some(entry))
            });
    };
    write("title", Some("Dr"));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    run.sessions_come_to(1).await;
    write("federationlink", None);
    run.sessions_come_to(0).await;
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_given_and_taken_away_and_its_sessions_with_it() {
    linked_and_unlinked(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_given_and_taken_away_and_its_sessions_with_it_in_units() {
    linked_and_unlinked(true).await;
}

async fn no_more_at_once(units: bool) {
    let run = Run::start(units, json!({})).await;
    run.relationship("default", json!({ "fedProvisionCap": "2" }));
    let mut all = Vec::new();
    for n in 0..6 {
        let mut browser = Browser::default();
        let back = run.sent_with(&mut browser, &format!("s-{n}")).await;
        all.push((browser, back));
    }
    let mut came = Vec::new();
    std::thread::scope(|threads| {
        let rt = tokio::runtime::Handle::current();
        let asking: Vec<_> = all
            .into_iter()
            .map(|(mut browser, back)| {
                let (run, rt) = (&run, rt.clone());
                threads.spawn(move || {
                    rt.block_on(browser.ask(run, "GET", &back)).status
                })
            })
            .collect();
        came = asking.into_iter().map(|t| t.join().unwrap()).collect();
    });
    came.sort_unstable();
    assert_eq!(came, [303, 303, 403, 403, 403, 403]);
    assert_eq!(run.linked("default").len(), 2);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_at_once_are_no_more_than_may_be_let_in() {
    no_more_at_once(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_at_once_are_no_more_than_may_be_let_in_in_units() {
    no_more_at_once(true).await;
}

/// The members of a group, by its name.
fn members(run: &Run, name: &str) -> Option<Vec<String>> {
    let at = format!("cn={name},ou=groups,");
    let all = run.entries("default");
    let found = all.iter().find(|e| e.dn.to_lowercase().starts_with(&at))?;
    let held = found.attributes.get("member").cloned();
    Some(held.unwrap_or_default())
}

async fn brings_groups(units: bool) {
    let more = json!({ "roles": { "xacmlUserGroup": "askers" } });
    let run = Run::start(units, more).await;
    let group = |name: &str, more: &[(&str, &str)]| {
        let mut all = vec![
            ("objectClass".to_string(), vec!["groupOfNames".to_string()]),
            ("cn".to_string(), vec![name.to_string()]),
        ];
        for (name, value) in more {
            all.push((name.to_string(), vec![value.to_string()]));
        }
        run.put("default", &format!("cn={name},ou=groups"), all);
    };
    group("local", &[]);
    group("others", &[("federationRelationship", "another")]);
    group(
        "held",
        &[("owner", "cn=owners,ou=groups"), ("owner", "bosses")],
    );
    let mut browser = Browser::default();
    let claims = json!({ "groups": [
        "sales", "Sales", "local", "others", "askers", "bosses", "a=b", " ",
        "engineers",
    ] });
    // None of them, where the relationship does not say so.
    let done = run.signs_in(&mut browser, claims.clone()).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(members(&run, "sales").is_none());

    run.relationship("default", json!({ "fedProvisionGroups": "TRUE" }));
    for _ in 0..2 {
        let done = run.signs_in(&mut browser, claims.clone()).await;
        assert_eq!(done.status, 303, "{}", done.text);
        let ann = run.linked("default")[0].dn.clone();
        for name in ["sales", "engineers"] {
            let held = members(&run, name).unwrap();
            assert_eq!(held, std::slice::from_ref(&ann), "{name}");
        }
        for name in ["local", "others"] {
            assert_eq!(members(&run, name), Some(Vec::new()), "{name}");
        }
        // The seed made the group that a setting names, with somebody in it.
        let askers = members(&run, "askers").unwrap_or_default();
        assert!(!askers.contains(&ann), "{askers:?}");
        assert_eq!(members(&run, "bosses"), None);
    }
    // Two people at once, and a group neither of them has yet.
    let comes = async |sub: &str| {
        let who = json!({ "sub": sub, "groups": ["both"],
                          "email": format!("{sub}@partner.example") });
        run.signs_in(&mut Browser::default(), who).await.status
    };
    assert_eq!(comes("s-7").await, 303);
    assert_eq!(comes("s-8").await, 303);
    assert_eq!(members(&run, "both").unwrap().len(), 2);
    // One that has come to grant something is nobody's to be put into.
    group("role", &[("owner", "both")]);
    assert_eq!(comes("s-9").await, 303);
    assert_eq!(members(&run, "both").unwrap().len(), 2);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_brings_the_groups_that_grant_nothing() {
    brings_groups(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_brings_the_groups_that_grant_nothing_in_units() {
    brings_groups(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_of_ours_is_who_asks_a_partner() {
    let run = Run::start(false, json!({})).await;
    run.relationship("default", json!({ "fedTokenAuth": "private_key_jwt" }));
    let done = run.signs_in(&mut Browser::default(), json!({})).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let (by, form) = run.partner.asked.lock().unwrap().clone();
    assert_eq!(by, "");
    let form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(form["client_id"], "us");
    assert!(!form.contains_key("client_secret"));
    let parts: Vec<&str> = form["client_assertion"].split('.').collect();
    let read = |part: &str| -> Json {
        let text = sts_crypto::b64::decode_loose(part).unwrap();
        serde_json::from_slice(&text).unwrap()
    };
    let (head, claims) = (read(parts[0]), read(parts[1]));
    assert_eq!(head["alg"], "ES256");
    assert_eq!(
        (&claims["iss"], &claims["sub"]),
        (&json!("us"), &json!("us"))
    );
    assert_eq!(claims["aud"], format!("{}/token", run.peer));
    assert!(!claims["jti"].as_str().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_is_counted_for_an_application_that_is_the_partners() {
    let run = Run::start(false, json!({})).await;
    let app = |id: &str, more: Option<&str>| {
        let mut all = vec![
            ("cn".to_string(), vec![id.to_string()]),
            ("appId".to_string(), vec![id.to_string()]),
        ];
        if let Some(name) = more {
            let name = vec![name.to_string()];
            all.push(("appFederationRelationship".to_string(), name));
        }
        run.put("default", &format!("cn={id},ou=applications"), all);
    };
    app("theirs", Some(FED));
    app("ours", None);
    for id in ["theirs", "ours", "unknown"] {
        let mut browser = Browser::default();
        let to = format!("/federation/login/{FED}?application={id}");
        let went = browser.ask(&run, "GET", &to).await;
        let to = url::Url::parse(went.location()).unwrap();
        let sent = Sent(to.query_pairs().into_owned().collect());
        let token = run.id_token(&sent, &json!({})).await;
        run.code("c", json!({ "id_token": token }));
        let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
        assert!(done.session().is_some(), "{} {}", done.status, done.text);
    }
    assert_eq!(run.noted("fedAuthentications"), "3");
    let used = run.noted("fedApplicationUse");
    assert!(used.starts_with("theirs|1|1|"), "{used}");
    run.stop().await;
}
