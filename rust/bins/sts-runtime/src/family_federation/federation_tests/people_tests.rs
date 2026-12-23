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
