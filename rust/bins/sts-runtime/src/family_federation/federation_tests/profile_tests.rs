// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A NEWCOMER IS ASKED FOR WHAT THE REALM REQUIRES and the partner did not
//! send, and is created with it and not before.

use super::*;

/// The claims of somebody the partner says too little about.
fn unnamed(subject: &str) -> Json {
    json!({ "sub": subject, "email": null, "given_name": null })
}

/// The view a page was drawn from: the state its shell carries.
fn view(page: &Answer) -> Json {
    let named = "data-sts-state=\"";
    let from = page.text.find(named).map(|at| at + named.len());
    let from = from
        .unwrap_or_else(|| panic!("{}: no view in {}", page.status, page.text));
    let (state, _) = page.text[from..].split_once('"').unwrap();
    let state = state
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    let state: Json = serde_json::from_str(&state).unwrap();
    state["view"].clone()
}

fn form(all: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(all)
        .finish()
}

/// The form's address in this service.
fn at(page: &Json) -> String {
    page["action"].as_str().unwrap().to_string()
}

fn path_of(went: &Answer) -> String {
    let to = went.location();
    let from = to.find("/federation/profile/").unwrap_or_else(|| {
        panic!("{} went to \"{to}\": {}", went.status, went.text)
    });
    to[from..].to_string()
}

/// A realm in product mode, whose partner answers by a form: nothing is
/// dialled, for product dials no plain HTTP. Risk is off: there is no engine
/// here to ask, and product refuses a sign-in it cannot ask about.
async fn product(units: bool) -> Run {
    let product = json!({
        "mode": "product", "risk": { "assessSignIns": false },
    });
    let run = Run::start(units, product).await;
    let keys = run.partner.keys.lock().unwrap().to_string();
    run.relationship(
        "default",
        json!({ "fedResponseType": "id_token", "fedJwks": keys,
                "fedJwksUri": "", "fedAllowUnencrypted": "TRUE" }),
    );
    run
}

/// The form a newcomer is sent to, by the browser that is asked.
async fn asked(run: &Run, browser: &mut Browser, subject: &str) -> String {
    let sent = run.begun(browser, "").await;
    let token = run.id_token(&sent, &unnamed(subject)).await;
    let answer = form(&[("id_token", &token), ("state", &sent["state"])]);
    let to = format!("/federation/acs/{FED}");
    let went = browser.send(run, "POST", &to, &answer).await;
    assert_eq!(went.status, 303, "{}", went.text);
    assert!(went.session().is_none(), "{}", went.head);
    path_of(&went)
}

async fn asks_and_creates(units: bool) {
    let run = product(units).await;
    let mut browser = Browser::default();
    let to = asked(&run, &mut browser, "s-1").await;
    assert!(run.linked("default").is_empty());

    // The form is drawn as often as it is asked for, and for nobody else.
    let page = browser.ask(&run, "GET", &to).await;
    assert_eq!(page.status, 200, "{}", page.text);
    assert_eq!(browser.ask(&run, "GET", &to).await.status, 200);
    let mut other = Browser::default();
    let no = other.ask(&run, "GET", &to).await;
    assert_eq!(no.status, 403, "{}", no.text);
    let page = view(&page);
    assert_eq!(page["kind"], "profile");
    let fields = page["fields"].as_array().unwrap();
    let names: Vec<&str> =
        fields.iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert!(
        names.contains(&"sn") && !names.contains(&"uid"),
        "{names:?}"
    );
    // A common name is made of the others.
    assert!(!names.contains(&"cn"), "{names:?}");
    let surname = fields.iter().find(|f| f["name"] == "sn").unwrap();
    assert_eq!(surname["label"], "Surname");

    // A wrong value: the form again, at another address, and the first is
    // spent.
    let csrf = page["csrf"].as_str().unwrap().to_string();
    let bad = form(&[("csrf", &csrf), ("sn", " "), ("mail", "nowhere")]);
    let again = browser.send(&run, "POST", &at(&page), &bad).await;
    assert_eq!(again.status, 400, "{}", again.text);
    let page = view(&again);
    let problem = page["problem"].as_str().unwrap();
    assert!(problem.contains("Surname is required."), "{problem}");
    assert_ne!(at(&page), to);
    assert_eq!(browser.ask(&run, "GET", &to).await.status, 400);
    assert!(run.linked("default").is_empty());

    let good: Vec<(&str, &str)> = vec![
        ("csrf", &csrf),
        ("sn", "Example"),
        ("givenName", "Ann"),
        ("mail", "ann@example.com"),
    ];
    let good = form(&good);
    let done = browser.send(&run, "POST", &at(&page), &good).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.session().is_some(), "{}", done.head);
    assert!(done.location().contains("/portal?a"), "{}", done.location());
    let people = run.linked("default");
    assert_eq!(people.len(), 1);
    assert_eq!(people[0].attributes["sn"], ["Example"]);
    assert_eq!(people[0].attributes["cn"], ["Ann Example"]);
    // Spent: the same form signs nobody in again.
    let no = browser.send(&run, "POST", &at(&page), &good).await;
    assert_eq!(no.status, 400, "{}", no.text);
    assert!(no.session().is_none());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_asked_for_what_the_realm_requires() {
    asks_and_creates(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_asked_for_what_the_realm_requires_in_units() {
    asks_and_creates(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_form_that_is_not_the_newcomers_own_creates_nobody() {
    let run = product(true).await;
    let good = [("sn", "Example"), ("givenName", "A"), ("mail", "a@b.c")];
    let with = |csrf: &str| {
        let mut all = good.to_vec();
        all.push(("csrf", csrf));
        form(&all)
    };

    // Without the form's token, and in another browser. Each spends it.
    for theirs in [false, true] {
        let mut browser = Browser::default();
        let to = asked(&run, &mut browser, "s-1").await;
        let page = view(&browser.ask(&run, "GET", &to).await);
        let csrf = page["csrf"].as_str().unwrap();
        let sent = if theirs { with(csrf) } else { with("else") };
        let mut by = if theirs {
            Browser::default()
        } else {
            browser.clone()
        };
        let no = by.send(&run, "POST", &to, &sent).await;
        assert_eq!(no.status, 403, "{}", no.text);
        assert!(no.session().is_none());
        let no = browser.send(&run, "POST", &to, &with(csrf)).await;
        assert_eq!(no.status, 400, "{}", no.text);
    }

    // A handle of another step, and one nobody has.
    let mut browser = Browser::default();
    let sent = run.begun(&mut browser, "").await;
    for handle in [sent["state"].as_str(), "fed-x", "x"] {
        let to = format!("/federation/profile/{handle}");
        assert_eq!(browser.ask(&run, "GET", &to).await.status, 400);
        let no = browser.send(&run, "POST", &to, &with("x")).await;
        assert_eq!(no.status, 400, "{handle}");
    }

    // Five wrong answers end it.
    let mut to = asked(&run, &mut browser, "s-1").await;
    for n in 1..=5 {
        let page = browser.ask(&run, "GET", &to).await;
        let csrf = view(&page)["csrf"].as_str().unwrap().to_string();
        let none = form(&[("csrf", &csrf)]);
        let no = browser.send(&run, "POST", &to, &none).await;
        assert_eq!(no.status, 400, "{n}: {}", no.text);
        let next = view(&no);
        assert_eq!(next["kind"] == "refused", n == 5, "{n}: {next}");
        if n < 5 {
            to = at(&next);
        }
    }
    assert!(run.linked("default").is_empty());

    // One form sent many times at once creates one person.
    let run = Arc::new(run);
    let to = asked(&run, &mut browser, "s-1").await;
    let page = view(&browser.ask(&run, "GET", &to).await);
    let sent = with(page["csrf"].as_str().unwrap());
    let all: Vec<_> = (0..8)
        .map(|_| {
            let (run, mut browser) = (run.clone(), browser.clone());
            let (to, sent) = (to.clone(), sent.clone());
            tokio::spawn(async move {
                browser.send(&run, "POST", &to, &sent).await.status
            })
        })
        .collect();
    let mut signed_in = 0;
    for one in all {
        signed_in += usize::from(one.await.unwrap() == 303);
    }
    assert_eq!(signed_in, 1);
    assert_eq!(run.linked("default").len(), 1);
    Arc::into_inner(run).unwrap().stop().await;
}
