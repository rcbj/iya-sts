// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A POLICY ASKS FOR MORE THAN THE PARTNER SAID: a second factor held here
//! finishes the sign-in, once, and nothing less does.

use sts_core::realm;
use sts_core::time::now_ms_f64;

use super::*;

/// Ann, who came through the partner once; and the policy, from then on.
async fn asks_for_more(units: bool, factor: bool) -> (Run, String, String) {
    let on = json!({
        "conditionalAccess": { "enabled": true },
        "adminApi": { "authRequired": false },
    });
    let run = Run::start(units, on).await;
    run.relationship("default", json!({ "fedApplication": "ledger" }));
    let done = run.signs_in(&mut Browser::default(), json!({})).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let ann = run.linked("default")[0].attributes["uid"][0].clone();
    let mut secret = String::new();
    if factor {
        secret = realm::run_sync(run.stack.registry.default_realm(), || {
            let held = &run.stack.signin.signin.credentials;
            let begun = held.begin_totp_enrolment(&ann, "http://sts.example");
            let secret = begun.value["secret"].as_str().unwrap().to_string();
            let code = held.totp().code_at(&secret, None, None, None, None);
            let done = held.confirm_totp_enrolment(&ann, &json!(code.unwrap()));
            assert!(done.unwrap().ok());
            secret
        });
    }
    run.policy(json!([{ "type": "mfa.performed", "op": "eq",
                        "values": [false] }]))
        .await;
    (run, ann, secret)
}

impl Run {
    async fn policy(&self, conditions: Json) {
        let policy = json!({ "policy": {
            "id": "more", "name": "more", "effect": "deny",
            "assignments": { "applications": ["ledger"] },
            "conditions": conditions,
            "actions": [{ "type": "step-up", "factor": "mfa" }],
        } });
        let to = "/admin-api/conditional-access/save";
        let said = Browser::default()
            .send(self, "POST", to, &policy.to_string())
            .await;
        assert_eq!(said.status, 200, "{}", said.text);
    }

    /// The code an app shows, `ahead` steps from now.
    fn code_of(&self, secret: &str, ahead: f64) -> String {
        let at = Some(now_ms_f64() + ahead * 30_000.0);
        let held = &self.stack.signin.signin.credentials;
        held.totp().code_at(secret, at, None, None, None).unwrap()
    }

    /// The newest authentication event there is.
    fn newest(&self) -> Json {
        let store = self.stack.signin.sessions.store().in_realm("default");
        let found = store.pick(|_, row| !row["user"].is_null());
        let events = found.into_iter().flat_map(|(_, row)| {
            row["events"].as_array().cloned().unwrap_or_default()
        });
        let at = |e: &Json| e["at"].as_f64().unwrap_or(0.0);
        events.max_by(|a, b| at(a).total_cmp(&at(b))).unwrap()
    }
}

/// The step the browser is sent to; its page's operation.
async fn step_of(run: &Run, browser: &mut Browser) -> String {
    let went = run.signs_in(browser, json!({})).await;
    assert_eq!(went.status, 303, "{}", went.text);
    assert!(went.session().is_none(), "{}", went.head);
    let to = went.location().to_string();
    assert!(to.contains("/authn/totp?"), "{to}");
    // The step's id is in the address, or in its cookie.
    browser.ask(run, "GET", &path(&to)).await;
    let id = to.split("mfa=").nth(1).unwrap().split('&').next().unwrap();
    format!("/authn-api/mfa/{id}")
}

fn path(to: &str) -> String {
    match url::Url::parse(to) {
        Ok(url) => match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        },
        Err(_) => to.to_string(),
    }
}

async fn acts(
    run: &Run,
    browser: &mut Browser,
    at: &str,
    act: &str,
    body: Json,
) -> (u16, Json) {
    let view = browser.ask(run, "GET", at).await;
    assert_eq!(view.status, 200, "{}", view.text);
    let view: Json = serde_json::from_str(&view.text).unwrap();
    let csrf = view["csrf"].as_str().unwrap();
    let more = [("X-CSRF-Token", csrf), ("Origin", "http://sts.example")];
    let to = format!("{at}/{act}");
    let said = browser
        .send_with(run, "POST", &to, &body.to_string(), &more)
        .await;
    let text = serde_json::from_str(&said.text).unwrap_or(json!(said.text));
    (said.status, text)
}

/// Where a step brings the browser back to.
fn held_flow(run: &Run, step: &str) -> String {
    let id = step.rsplit('/').next().unwrap();
    let steps = run.stack.handles.handle_for("authn.pendingMfa").unwrap();
    let row = steps.access.read("default", id).unwrap();
    path(row["authn"]["returnTo"].as_str().unwrap())
}

async fn a_factor_here_finishes_it(units: bool) {
    let (run, _, secret) = asks_for_more(units, true).await;
    let before = run.live();
    let mut browser = Browser::default();
    let step = step_of(&run, &mut browser).await;
    assert_eq!(run.live(), before);
    let back = held_flow(&run, &step);

    // A password proves nothing the partner did not, and is not taken.
    let (status, said) = acts(
        &run,
        &mut browser,
        &step,
        "password",
        json!({ "password": "any" }),
    )
    .await;
    assert!(status >= 400, "{said}");
    assert_eq!(run.live(), before);

    let code = json!({ "code": run.code_of(&secret, 1.0) });
    let (status, said) = acts(&run, &mut browser, &step, "totp", code).await;
    assert_eq!(status, 200, "{said}");
    let to = path(said["location"].as_str().unwrap());
    assert!(to.starts_with(&back), "{to}");

    let done = browser.ask(&run, "GET", &to).await;
    assert_eq!(done.status, 303, "{}", done.text);
    assert!(done.location().contains("/portal?a"), "{}", done.location());
    let event = run.newest();
    assert_eq!(event["acr"], "mfa", "{event}");
    assert_eq!(event["amr"][0], "federated", "{event}");
    assert!(event["amr"].as_array().unwrap().len() > 1, "{event}");
    assert_eq!(event["authority"]["kind"], "federation", "{event}");

    // It was held for one sign-in.
    let again = browser.ask(&run, "GET", &to).await;
    assert_eq!(again.status, 400, "{}", again.text);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_factor_held_here_finishes_a_sign_in_a_policy_asks_more_of() {
    a_factor_here_finishes_it(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_factor_held_here_finishes_a_sign_in_in_units() {
    a_factor_here_finishes_it(true).await;
}

async fn nothing_less_does(units: bool) {
    // Nobody is asked for what they do not hold, nor to set it up.
    let (run, _, _) = asks_for_more(units, false).await;
    let before = run.live();
    let mut browser = Browser::default();
    let no = run.signs_in(&mut browser, json!({})).await;
    assert_eq!(no.status, 403, "{}", no.text);
    assert!(no.session().is_none());
    assert_eq!(run.live(), before);
    run.stop().await;

    let (run, ann, secret) = asks_for_more(units, true).await;
    let before = run.live();
    // Back without the factor; and the answer that was held is spent.
    let mut browser = Browser::default();
    let step = step_of(&run, &mut browser).await;
    let back = held_flow(&run, &step);
    assert_eq!(browser.ask(&run, "GET", &back).await.status, 403);
    assert_eq!(browser.ask(&run, "GET", &back).await.status, 400);

    // In another browser.
    let step = step_of(&run, &mut browser).await;
    let back = held_flow(&run, &step);
    let no = Browser::default().ask(&run, "GET", &back).await;
    assert_eq!(no.status, 403, "{}", no.text);
    let made_up = "/federation/stepup/fed-nothing";
    assert_eq!(browser.ask(&run, "GET", made_up).await.status, 400);
    assert_eq!(run.live(), before);

    // A policy that is never satisfied: asked for once, refused after it,
    // and the session of the step is ended with it.
    run.policy(json!([])).await;
    let mut browser = Browser::default();
    let step = step_of(&run, &mut browser).await;
    let code = json!({ "code": run.code_of(&secret, 1.0) });
    let (status, said) = acts(&run, &mut browser, &step, "totp", code).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(run.live(), before + 1, "{ann}");
    let to = path(said["location"].as_str().unwrap());
    let no = browser.ask(&run, "GET", &to).await;
    assert_eq!(no.status, 403, "{}", no.text);
    assert!(no.session().is_none(), "{}", no.head);
    run.sessions_come_to(before).await;
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_less_than_a_factor_held_here_finishes_it() {
    nothing_less_does(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_less_than_a_factor_held_here_finishes_it_in_units() {
    nothing_less_does(true).await;
}
