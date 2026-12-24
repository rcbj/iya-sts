// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Operations of `/admin-api` over a started runtime: what an answer alone
//! does not show, which is what the entry holds afterwards (#444).

#![allow(clippy::unwrap_used)] // tests

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_directory::EntryExt;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;

use super::first_start::tests::{product, started, Scratch};
use super::LiveDir;
use crate::family::Door;
use crate::stack::Stack;
use crate::surface_callbacks::SurfaceCallbacks;

/// A policy that permits everybody.
const PERMITS: &str = r#"<Policy
    xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
    PolicyId="reader-eligible" Version="1.0"
    RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable">
  <Target/>
  <Rule RuleId="everybody" Effect="Permit"/>
</Policy>"#;

/// One request's turn: the live entries first, what it wrote put back. A
/// job of the start that has the turn meanwhile would take out what this
/// one wrote, so the turn is waited for.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn request<T>(stack: &Stack, act: impl FnOnce() -> T) -> T {
    let _turn = stack.admin.a_turn();
    stack.admin.dir.reload();
    let answer = act();
    stack.admin.dir.write_back();
    answer
}

/// `POST /admin-api/users/{action}`, as the act answers it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn users(stack: &Stack, body: Json) -> (Json, Option<ErrorCode>) {
    let people = stack.admin.services.setup_ports.people().unwrap();
    let done = request(stack, || people.users(&body, "api", "")).unwrap();
    (done.answer, done.code)
}

/// One operation; `action` is `family/action` where the family answers it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn view(
    stack: &Stack,
    id: &str,
    action: &str,
    body: &Json,
) -> Answered {
    let (family, action) = action.split_once('/').unwrap_or(("", action));
    let services = &stack.admin.services;
    let one = sts_mgmt_api::router::setup(services, realm::DEFAULT_ID);
    let query: Query = body
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let asked = Asked {
        path: "",
        operation_id: id,
        family,
        action,
        query: &query,
        body,
        caller: None,
        base: "https://sts.example.org",
        setup: Some(&one),
    };
    request(stack, || services.setup_ports.view(&asked)).unwrap()
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn values(
    stack: &Stack,
    name: &str,
    attribute: &str,
) -> Vec<String> {
    stack.admin.dir.reload();
    stack.admin.dir.with(|t| {
        let r = LiveDir::realm_index(t, realm::DEFAULT_ID).unwrap();
        let dn = format!("uid={name},ou=users,{}", t.realms()[r].base);
        t.get(r, &dn)
            .unwrap()
            .values(&attribute.to_lowercase())
            .to_vec()
    })
}

#[tokio::test]
async fn a_password_is_held_to_the_policy_and_its_history() {
    let scratch = Scratch::new("set-password");
    let stack = started(product(&scratch.0)).await;
    let (made, code) = users(
        &stack,
        json!({ "action": "create", "username": "dora",
                "credential": "generate",
                "attributes": { "givenName": "Dora", "sn": "Osei",
                                "mail": "dora@example.org" } }),
    );
    assert_eq!(made["ok"], true, "{made} {code:?}");
    // What somebody else chose is changed at the first sign-in.
    assert_eq!(values(&stack, "dora", "pwdReset"), ["TRUE"], "{made}");
    let set = |password: &str| {
        users(
            &stack,
            json!({ "action": "set-password", "user": "dora",
                    "password": password }),
        )
    };
    let (_, code) = set("short");
    assert_eq!(code, Some(codes::STS_AUTHN_0056));
    let (done, code) = set("Correct-Horse-Battery-7!");
    assert_eq!(done["ok"], true, "{done} {code:?}");
    assert_eq!(values(&stack, "dora", "pwdChangedTime").len(), 1);
    let (done, code) = set("Correct-Horse-Battery-8!");
    assert_eq!(done["ok"], true, "{done} {code:?}");
    // Neither the one in force nor the one before it.
    for used in ["Correct-Horse-Battery-8!", "Correct-Horse-Battery-7!"] {
        let (done, code) = set(used);
        assert_eq!(done["ok"], false, "{used}");
        assert_eq!(code, Some(codes::STS_AUTHN_0057), "{used}");
    }
    let hash = &values(&stack, "dora", "userPassword")[0];
    assert!(!hash.contains("Battery"), "not a hash");
    stack.stop().await;
}

#[tokio::test]
async fn an_application_forgotten_is_out_of_every_role() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let registers = &stack.admin.registers;
    let (apps, roles) = (&registers.applications, &registers.roles);
    let known = || roles.read("SSF_READ").unwrap().applications;
    let add = json!({ "role": "SSF_READ", "kind": "application",
                      "member": "sts-api-client" });
    assert_eq!(
        view(&stack, "addRoleMember", "add-member", &add).status,
        200
    );
    assert!(known().contains(&"sts-api-client".to_string()));
    let one = stack.registry.default_realm();
    let gone = realm::run_sync(one, || {
        request(&stack, || apps.delete_application_entry("sts-api-client"))
    });
    assert!(gone);
    assert!(!known().contains(&"sts-api-client".to_string()));
    stack.stop().await;
}

#[tokio::test]
async fn an_application_is_given_a_role_and_a_dynamic_role_its_policy() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let done = view(
        &stack,
        "addRoleMember",
        "add-member",
        &json!({ "role": "SSF_MANAGE", "kind": "application",
                 "member": "sts-api-client" }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    let shown = view(&stack, "getRoles", "", &json!({ "role": "SSF_MANAGE" }));
    let text = shown.body["role"].to_string();
    assert!(text.contains("sts-api-client"), "{text}");
    for (id, action, body) in [
        ("createRole", "create-role", json!({ "role": "reader" })),
        (
            "setRoleMembershipMode",
            "set-membership-mode",
            json!({ "role": "reader", "mode": "dynamic-selectable" }),
        ),
    ] {
        let done = view(&stack, id, action, &body);
        assert_eq!(done.status, 200, "{}", done.body);
    }
    // The policy is stored where the decision point reads it, so the
    // person it permits is eligible and nobody was before it.
    let eligible = |stack: &Stack| {
        let asked = json!({ "role": "reader", "user": "dora" });
        view(stack, "testRoleEligibility", "", &asked).body["eligible"].clone()
    };
    assert_ne!(eligible(&stack), true);
    let done = view(
        &stack,
        "setRoleEligibilityPolicy",
        "set-eligibility-policy",
        &json!({ "role": "reader", "document": PERMITS }),
    );
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(eligible(&stack), true);
    stack.stop().await;
}

/// Where the console's document says a sign-in there would come back to.
fn console_callback(stack: &Stack, host: &str) -> Vec<String> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("host", host.parse().unwrap());
    let ask = sts_http::Ask {
        method: &axum::http::Method::GET,
        path: "/admin",
        query: "",
        headers: &headers,
    };
    let one = stack.registry.default_realm();
    let callbacks = SurfaceCallbacks::new(
        stack.registry.clone(),
        stack.admin.services.settings.clone(),
        stack.admin.services.mode.clone(),
    );
    callbacks.over(
        Door::new(stack.admin.dir.clone(), stack.admin.serial.clone()),
        stack.admin.registers.applications.clone(),
    );
    realm::run_sync(one, || callbacks.refused("admin", &ask))
        .into_iter()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_surface_learns_its_address_in_development_and_never_in_product() {
    let uris = |stack: &Stack| {
        stack.admin.dir.reload();
        stack.admin.dir.with(|t| {
            let base = &t.realms()[0].base;
            let dn = format!("cn=sts-admin-console,ou=applications,{base}");
            let entry = t.get(0, &dn).unwrap();
            entry.values("oauthredirecturi").to_vec()
        })
    };
    let there = "https://console.example.org/admin/callback".to_string();
    let stack = started(json!({ "global": { "https": true },
                                "persistence": { "mode": "memory" } }))
    .await;
    assert!(!uris(&stack).contains(&there));
    for _ in 0..2 {
        assert!(console_callback(&stack, "console.example.org").is_empty());
        let held = uris(&stack);
        let found = held.iter().filter(|u| **u == there).count();
        assert_eq!(found, 1, "{held:?}");
    }
    stack.stop().await;

    let scratch = Scratch::new("callback");
    let mut operator = product(&scratch.0);
    operator["global"]["publicBaseUrl"] = json!("");
    let stack = started(operator).await;
    let why = console_callback(&stack, "console.example.org");
    assert!(why[0].contains("is not taught new addresses"), "{why:?}");
    assert!(!uris(&stack).contains(&there));
    stack.stop().await;
}

#[tokio::test]
async fn a_policy_saved_is_shown_and_kept_while_a_group_names_it() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let act = |action: &str, body: Json| {
        view(&stack, "", &format!("policies/{action}"), &body)
    };
    let shown =
        |body: Json| view(&stack, "getPolicies", "policies/", &body).body;

    let blank = act("save-passkey-policy", json!({ "profile": " " }));
    assert_eq!(blank.code, Some(codes::STS_ADMIN_0549), "{}", blank.body);

    let locker = json!({ "name": "locker", "label": "Locker",
                         "syntax": "string", "multi": false });
    let made = act("define-person-attribute", locker.clone());
    assert_eq!(made.status, 200, "{}", made.body);
    assert_ne!(act("define-person-attribute", locker).status, 200);
    let kept = act(
        "save-attributes-policy",
        json!({ "profile": "staff", "precedence": 7,
                "requiredAttributes": "givenName, locker" }),
    );
    assert_eq!(kept.status, 200, "{}", kept.body);
    let rules = kept.body["rules"].to_string();
    assert!(rules.contains("locker"), "{rules}");

    let page = shown(json!({}));
    let named = &page["attributes"]["named"][0];
    assert_eq!(named["name"], "staff", "{named}");
    assert_eq!(named["precedence"], 7);
    assert_eq!(page["attributes"]["custom"][0]["name"], "locker");
    let catalogue = page["attributes"]["catalogue"].as_array().unwrap();
    assert!(catalogue.iter().any(|row| row["name"] == "locker"));

    // A group names it: shown, and the policy is not removed.
    request(&stack, || {
        let mut tree = stack.admin.dir.tree();
        let r = LiveDir::realm_index(&tree, realm::DEFAULT_ID).unwrap();
        let dn = format!("cn=keepers,{}", tree.groups_dn(r));
        let group = [
            ("cn".to_string(), vec!["keepers".to_string()]),
            ("stsAttributePolicy".to_string(), vec!["Staff".to_string()]),
        ];
        tree.put_entry(r, &dn, &group, None, None).unwrap();
    });
    let page = shown(json!({}));
    let holders = &page["attributes"]["named"][0]["namedBy"];
    assert_eq!(holders["groups"], json!(["keepers"]), "{holders}");
    let gone = act("reset-attributes-policy", json!({ "profile": "staff" }));
    assert_eq!(gone.code, Some(codes::STS_LDAP_0197), "{}", gone.body);
    stack.stop().await;
}

/// Nobody is asked for an activity after signing in yet, and a policy that
/// asks for one says so where it is set and where it is read.
#[tokio::test]
async fn a_post_login_policy_says_that_nobody_is_asked() {
    use sts_policy::describe::NOT_ASKED;
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let save = |more: Json| {
        let mut body = json!({ "enabled": false,
            "activity": "pqc-passkey-migration", "snoozeDays": 7,
            "graceDays": 0, "noPasskey": "leave", "method": "automatic",
            "attestation": "any", "noPasskeyFallback": "none" });
        for (name, value) in more.as_object().unwrap() {
            body[name] = value.clone();
        }
        let done = view(&stack, "", "policies/save-postLogin-policy", &body);
        assert_eq!(done.status, 200, "{}", done.body);
        done.body
    };
    let says = |of: &Json| of.to_string().contains(NOT_ASKED);
    let off = save(json!({ "enabled": false }));
    assert!(!says(&off), "{off}");
    let answered = save(json!({ "pivEnabled": true }));
    assert!(!says(&answered), "{answered}");
    let on = save(json!({ "mailEnabled": true }));
    assert!(says(&on["message"]) && says(&on["rules"]), "{on}");
    let page = view(&stack, "getPolicies", "policies/", &json!({})).body;
    assert!(says(&page["postLogin"]["rules"]), "{}", page["postLogin"]);
    stack.stop().await;
}

#[tokio::test]
async fn a_group_is_given_an_address_a_policy_and_an_owner() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let people = stack.admin.services.setup_ports.people().unwrap();
    let act = |body: Json| {
        let done = request(&stack, || people.groups(&body, ""));
        (done.answer, done.code)
    };
    let person = json!({ "action": "create", "username": "dora",
                         "credential": "none" });
    assert_eq!(users(&stack, person).0["ok"], true);
    let (made, code) = act(json!({ "action": "create", "group": "keepers",
                                   "members": ["dora"] }));
    assert_eq!(made["ok"], true, "{made} {code:?}");
    let dn = made["dn"].as_str().unwrap().to_string();
    let held = |attribute: &str| {
        stack.admin.dir.reload();
        stack.admin.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm::DEFAULT_ID).unwrap();
            t.get(r, &dn).unwrap().values(attribute).to_vec()
        })
    };
    let mail = |mail: &str| {
        act(json!({ "action": "set-mail", "group": "keepers", "mail": mail }))
    };
    assert_eq!(mail("nowhere").1, Some(codes::STS_LDAP_0177));
    assert_eq!(mail("keepers@example.org").0["changed"], true);
    assert_eq!(mail("keepers@example.org").0["changed"], false);
    assert_eq!(held("mail"), ["keepers@example.org"]);
    assert_eq!(mail("").0["changed"], true);
    assert!(held("mail").is_empty());

    let policy = |attribute: &str, policy: &str| {
        act(json!({ "action": "set-policy", "group": "keepers",
                    "attribute": attribute, "policy": policy }))
    };
    assert_eq!(policy("mail", "default").1, Some(codes::STS_LDAP_0194));
    let none = policy("stsPasswordPolicy", "no-such-policy");
    assert_eq!(none.1, Some(codes::STS_LDAP_0195));
    let (done, code) = policy("STSPASSWORDPOLICY", "Default");
    assert_eq!(done["value"], "default", "{done} {code:?}");
    assert_eq!(held("stspasswordpolicy"), ["default"]);

    let owner = |action: &str, owner: &str| {
        act(json!({ "action": action, "group": "keepers", "owner": owner }))
    };
    let nobody = owner("add-owner", "nobody-here");
    assert_eq!(nobody.1, Some(codes::STS_LDAP_0135));
    let itself = owner("add-owner", "keepers");
    assert_eq!(itself.1, Some(codes::STS_LDAP_0136));
    let (done, code) = owner("add-owner", "dora");
    assert_eq!(done["changed"], true, "{done} {code:?}");
    assert_eq!(done["owners"][0]["name"], "dora", "{done}");
    assert_eq!(owner("add-owner", "dora").0["changed"], false);
    let dora = held("owner");
    assert_eq!(dora.len(), 1);
    assert_eq!(owner("remove-owner", &dora[0]).0["changed"], true);
    assert!(held("owner").is_empty());
    // What was not asked about is as it was.
    assert_eq!(held("member").len(), 1);
    stack.stop().await;
}

/// A reset takes the password away before the link that sets another is
/// answered, and the entry keeps neither the link's token nor a password.
#[tokio::test]
async fn a_password_reset_is_a_link_or_a_password_shown_once() {
    let scratch = Scratch::new("reset-password");
    let stack = started(product(&scratch.0)).await;
    let (made, code) = users(
        &stack,
        json!({ "action": "create", "username": "dora",
                "credential": "password",
                "password": "Correct-Horse-Battery-7!",
                "attributes": { "givenName": "Dora", "sn": "Osei",
                                "mail": "dora@example.org" } }),
    );
    assert_eq!(made["ok"], true, "{made} {code:?}");
    let act = |action: &str, more: Json| {
        let mut body = json!({ "action": action, "user": "dora" });
        for (k, v) in more.as_object().unwrap() {
            body[k] = v.clone();
        }
        users(&stack, body)
    };
    let held = |attribute: &str| values(&stack, "dora", attribute);

    let (sent, code) =
        act("issue-password-reset", json!({ "deliver": "mail" }));
    assert_eq!(sent["ok"], true, "{sent} {code:?}");
    assert_eq!(sent["passwordRevoked"], true);
    assert!(sent["mailError"].is_string(), "{sent}");
    let url = sent["resetUrl"].as_str().unwrap();
    let token = url.split_once("#token=").unwrap().1;
    assert!(token.len() >= 43, "{url}");
    assert!(held("userPassword").is_empty());
    assert_eq!(held("pwdHistory").len(), 1);
    assert!(held("pwdReset").is_empty());
    let kept = held("stsPasswordResetToken");
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].contains(token));
    assert_eq!(held("stsPasswordResetSource"), ["operator"]);

    // Nothing to take away the second time, and another link.
    let (again, _) = act("issue-password-reset", json!({}));
    assert_eq!(again["passwordRevoked"], false, "{again}");
    assert_ne!(held("stsPasswordResetToken"), kept);

    // A password shown once spends the link, and is changed at first use.
    let (reset, code) = act("reset-password", json!({}));
    assert_eq!(reset["ok"], true, "{reset} {code:?}");
    assert_eq!(reset["forcedChange"], true);
    assert_eq!(held("pwdReset"), ["TRUE"]);
    assert!(held("stsPasswordResetToken").is_empty());
    assert!(held("stsPasswordResetExpires").is_empty());
    let hash = &held("userPassword")[0];
    assert!(!hash.contains(reset["password"].as_str().unwrap()));

    let (_, code) = users(
        &stack,
        json!({ "action": "issue-password-reset", "user": "nobody-here" }),
    );
    assert_eq!(code, Some(codes::STS_AUTHN_0061));
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_holds_a_factor_is_listed_and_an_administrator_takes_it_away() {
    let scratch = Scratch::new("factors");
    let stack = started(product(&scratch.0)).await;
    for name in ["dora", "emil"] {
        let (made, code) = users(
            &stack,
            json!({ "action": "create", "username": name,
                    "credential": "password",
                    "password": "Correct-Horse-Battery-7!",
                    "attributes": { "givenName": name, "sn": "Osei",
                                    "mail": format!("{name}@example.org") } }),
        );
        assert_eq!(made["ok"], true, "{made} {code:?}");
    }
    let held = &stack.signin.signin.credentials;
    let begun = held.begin_totp_enrolment("dora", "https://sts.example.org");
    assert!(begun.ok(), "{}", begun.value);
    let secret = begun.value["secret"].as_str().unwrap();
    let code = held.totp().code_at(secret, None, None, None, None).unwrap();
    let done = held.confirm_totp_enrolment("dora", &json!(code)).unwrap();
    assert!(done.ok(), "{}", done.value);
    // A set shown is thrown away by the person it was shown to, and by
    // nobody else.
    let shown = held.begin_backup_codes("dora", None, None);
    let handle = shown.value["handle"].as_str().unwrap();
    let discard = |who: &str| held.discard_backup_codes(who, handle);
    assert_eq!(discard("emil")["discarded"], false);
    assert_eq!(discard("dora")["discarded"], true);
    assert_eq!(discard("dora")["discarded"], false);
    assert!(!held.confirm_backup_codes("dora", handle).ok());

    let roster = |query: Json| {
        let answer = view(&stack, "getMultiFactor", "", &query);
        assert_eq!(answer.status, 200);
        answer.body
    };
    let named = |list: &Json| -> Vec<String> {
        let rows = list["people"].as_array().unwrap();
        let name = |r: &Json| r["username"].as_str().unwrap().to_string();
        rows.iter().map(name).collect()
    };
    let list = roster(json!({ "factor": "totp" }));
    assert_eq!(named(&list), ["dora"], "{list}");
    let row = &list["people"][0];
    assert_eq!(row["totpUsable"], true, "{row}");
    assert_eq!(row["secondFactor"], "totp");
    assert_eq!(row["recoveryAdvised"], true);
    assert_eq!(list["counts"]["withTotp"], 1);
    assert_eq!(list["directoryCounts"]["withSecond"], 1);
    assert!(!list.to_string().contains(secret));
    let list = roster(json!({ "factor": "none", "q": "emil" }));
    assert_eq!(named(&list), ["emil"], "{list}");
    let one = view(&stack, "getUsers", "", &json!({ "user": "dora" })).body;
    assert_eq!(one["factors"]["totpDetail"]["digits"], 6, "{one}");
    let doors = &one["factors"]["passwordOnlyDoors"];
    assert_eq!(doors["secondFactor"], true);
    assert!(!doors["refused"].as_array().unwrap().is_empty(), "{doors}");

    // Product asks how the person was identified.
    let clear = |evidence: &str| {
        let body = json!({ "action": "clear-totp", "user": "dora",
                           "evidence": evidence });
        users(&stack, body)
    };
    assert_eq!(clear("short").1, Some(codes::STS_ADMIN_0916));
    assert_eq!(values(&stack, "dora", "stsTotpCredential").len(), 1);
    let (done, code) = clear("a passport, in person");
    assert_eq!(done["ok"], true, "{done} {code:?}");
    assert_eq!(done["sessionsEnded"], 0);
    assert!(values(&stack, "dora", "stsTotpCredential").is_empty());
    let (_, code) = clear("a passport, in person");
    assert_eq!(code, Some(codes::STS_AUTHN_0076));
    assert_eq!(roster(json!({}))["counts"]["withTotp"], 0);
    stack.stop().await;
}

#[tokio::test]
async fn an_application_has_a_policy_of_its_own_and_says_where_it_starts() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let registers = &stack.admin.registers;
    let apps = &registers.applications;
    let at = stack.registry.default_realm();
    let act = |f: &dyn Fn()| {
        realm::run_sync(at.clone(), || request(&stack, f));
    };
    for id in ["a.b", "a-b"] {
        act(&|| {
            let made = apps.create_application(&json!({
                "identifier": id, "kind": "saml2-service-provider",
                "actor": "api" }));
            assert!(made.is_ok(), "{:?}", made.answer);
        });
    }
    let policies = || {
        stack.admin.dir.reload();
        stack.admin.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm::DEFAULT_ID).unwrap();
            let own = |e: &&sts_directory::Entry| {
                e.first("xacmlapplication").is_some()
            };
            let all = t.in_container(r, "policies").into_iter().filter(own);
            all.cloned().collect::<Vec<_>>()
        })
    };
    let detail = |id: &str| {
        let q = json!({ "application": id }).as_object().unwrap().clone();
        realm::run_sync(at.clone(), || {
            apps.application_detail_json(&q, id, "https://sts.example.org")
        })
    };
    // Two identifiers that read alike have a policy each, and each names
    // its own.
    let named = |id: &str| {
        let policy = detail(id)["fields"]["appFgaPolicy"].clone();
        policy.as_str().unwrap().to_string()
    };
    let (first, second) = (named("a.b"), named("a-b"));
    assert!(first.starts_with("fga-a-b-") && first != second, "{first}");
    let held = policies();
    let of = |name: &str| {
        let found = held.iter().find(|e| e.first("cn") == Some(name));
        found.unwrap().clone()
    };
    assert_eq!(of(&first).first("xacmlapplication"), Some("a.b"));
    assert_eq!(of(&first).first("xacmlenabled"), Some("TRUE"));
    let id = of(&first).first("xacmlpolicyid").map(str::to_string);
    assert_eq!(id.as_deref(), Some("urn:sts:xacml:fga:a.b"));

    let page = detail("a.b")["page"].clone();
    let link = &page["launchUrls"]["saml2"];
    let url = "https://sts.example.org/launch/a.b?protocol=saml2";
    assert_eq!(link["url"], url, "{page}");
    assert_eq!(link["enabled"], false);
    assert_eq!(link["missing"], json!(["samlAssertionConsumerService"]));
    assert_eq!(page["launchUrls"]["oidc"], Json::Null);
    assert_eq!(page["owners"], json!([]));
    assert_eq!(page["maxOwners"], 25);

    // Deleted, its policy is kept, off and marked; the other's is not.
    act(&|| {
        let gone = apps.delete_application("a.b", &json!({ "actor": "api" }));
        assert!(gone.is_ok(), "{:?}", gone.answer);
    });
    let held = policies();
    let of = |name: &str| {
        let found = held.iter().find(|e| e.first("cn") == Some(name));
        found.unwrap().clone()
    };
    assert_eq!(of(&first).first("xacmlenabled"), Some("FALSE"));
    assert!(of(&first).first("xacmlorphanedat").is_some());
    assert_eq!(of(&second).first("xacmlenabled"), Some("TRUE"));
    assert_eq!(of(&second).first("xacmlorphanedat"), None);
    stack.stop().await;
}

#[tokio::test]
async fn an_owner_of_a_group_is_given_once_and_taken_once() {
    let stack = started(json!({ "persistence": { "mode": "memory" } })).await;
    let people = stack.admin.services.setup_ports.people().unwrap();
    let act = |action: &str, group: &str, owner: &str| {
        let mut body = json!({ "action": action, "group": group });
        if !owner.is_empty() {
            body["owner"] = json!(owner);
        }
        let done = request(&stack, || people.groups(&body, ""));
        (done.answer, done.code)
    };
    for name in ["crew", "leads"] {
        assert_eq!(act("create", name, "").0["ok"], true, "{name}");
    }
    let (given, code) = act("add-owner", "crew", "leads");
    assert_eq!(given["changed"], true, "{given} {code:?}");
    assert_eq!(given["owners"][0]["kind"], "group", "{given}");
    let dn = given["owner"].as_str().unwrap().to_string();
    let (again, _) = act("add-owner", "crew", &dn);
    assert_eq!(again["changed"], false, "{again}");
    for (group, owner, code) in [
        ("crew", "crew", codes::STS_LDAP_0136),
        ("crew", "no-such-name", codes::STS_LDAP_0135),
        ("crew", "", codes::STS_LDAP_0134),
        ("no-such-group", "leads", codes::STS_LDAP_0050),
    ] {
        let (refused, why) = act("add-owner", group, owner);
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(why, Some(code), "{refused}");
    }
    let (taken, code) = act("remove-owner", "crew", &dn);
    assert_eq!(taken["owners"], json!([]), "{taken} {code:?}");
    let (_, code) = act("remove-owner", "crew", &dn);
    assert_eq!(code, Some(codes::STS_LDAP_0138));
    stack.stop().await;
}

/// EVERY OPERATION THAT HAS A HANDLER ANSWERS OVER HTTP. The tests above ask
/// a family by its name, which over HTTP the router has to give; it gave
/// none, so five families' acts answered 404 with every test passing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_with_a_handler_is_answered_over_http() {
    use tower::ServiceExt;
    let stack = started(json!({
        "persistence": { "mode": "memory" },
        "adminApi": { "authRequired": false },
    }))
    .await;
    // The whole service's router: building it is what gives the certificate
    // families the acts they answer.
    let routes = stack.router();
    let mut unanswered = Vec::new();
    let mut asked = 0;
    // The model's operations less the ones `not_yet_ported.rs` names, so one
    // that is ported is asked here from then on.
    for row in sts_mgmt_api::operations::OPERATIONS {
        if sts_mgmt_api::routing::handler_of(row.operation).is_none() {
            continue;
        }
        asked += 1;
        let one = axum::http::Request::builder()
            .method(row.method)
            .uri(row.path)
            .header("host", "sts.example.org")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let answer = routes.clone().oneshot(one).await.unwrap();
        let status = answer.status().as_u16();
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
        let body = body.await.unwrap();
        let text = String::from_utf8_lossy(&body);
        // An identifier for no operation is refused with 403, as in Node,
        // and an escrowed key by its own role, which nobody here holds.
        let own = [
            "/admin-api/transactions",
            "/admin-api/hardware-tokens/recover-key",
        ]
        .contains(&row.path)
            && status == 403;
        let refused = [401, 403].contains(&status) && !own;
        assert!(!refused, "{}: {text}", row.path);
        // The page of a path nothing answers, and not an operation's own 404.
        let page = format!("<pre>Cannot {} {}</pre>", row.method, row.path);
        if status == 404 && text.contains(&page) {
            unanswered.push(format!("{} {}", row.method, row.path));
        }
    }
    assert!(asked > 200, "{asked}");
    assert!(unanswered.is_empty(), "{unanswered:#?}");
    stack.stop().await;
}

#[tokio::test]
async fn every_factor_is_taken_away_at_once_and_one_is_required() {
    let scratch = Scratch::new("second-factors");
    let stack = started(product(&scratch.0)).await;
    let act = |action: &str, more: Json| {
        let mut body = json!({ "action": action, "user": "dora" });
        for (name, value) in more.as_object().unwrap() {
            body[name.as_str()] = value.clone();
        }
        users(&stack, body)
    };
    let (made, code) = users(
        &stack,
        json!({ "action": "create", "username": "dora",
                "credential": "password",
                "password": "Correct-Horse-Battery-7!",
                "attributes": { "givenName": "Dora", "sn": "Osei",
                                "mail": "dora@example.org" } }),
    );
    assert_eq!(made["ok"], true, "{made} {code:?}");
    let evidence = json!({ "evidence": "a passport, in person" });

    // Required on the entry, and no longer.
    let (done, _) = act("require-mfa", json!({}));
    assert_eq!(done["requirement"]["byUser"], true, "{done}");
    assert!(done["message"].as_str().unwrap().contains("They hold none"));
    assert_eq!(values(&stack, "dora", "stsMfaRequired"), ["TRUE"]);
    let (done, _) = act("stop-requiring-mfa", json!({}));
    assert_eq!(done["required"], false, "{done}");
    assert!(values(&stack, "dora", "stsMfaRequired").is_empty());
    let (_, code) = act("require-mfa", json!({ "user": "nobody-here" }));
    assert_eq!(code, Some(codes::STS_AUTHN_0061));

    // Nothing held is nothing to disable; and product asks for evidence.
    assert_eq!(act("disable-mfa", json!({})).1, Some(codes::STS_ADMIN_0916));
    assert_eq!(
        act("disable-mfa", evidence.clone()).1,
        Some(codes::STS_AUTHN_0162)
    );
    assert_eq!(
        act("disable-primary-keys", evidence.clone()).1,
        Some(codes::STS_AUTHN_0160)
    );
    let held = &stack.signin.signin.credentials;
    let begun = held.begin_totp_enrolment("dora", "https://sts.example.org");
    let secret = begun.value["secret"].as_str().unwrap();
    let code = held.totp().code_at(secret, None, None, None, None).unwrap();
    assert!(held
        .confirm_totp_enrolment("dora", &json!(code))
        .unwrap()
        .ok());
    let shown = held.begin_backup_codes("dora", None, None);
    let handle = shown.value["handle"].as_str().unwrap();
    assert!(held.confirm_backup_codes("dora", handle).ok());
    let (done, code) = act("disable-mfa", evidence);
    assert_eq!(done["removed"]["totp"], true, "{done} {code:?}");
    assert_eq!(done["removed"]["backupCodes"], true);
    assert_eq!(done["sessionsEnded"], 0);
    assert!(values(&stack, "dora", "stsTotpCredential").is_empty());
    assert!(!held.holds_backup_codes("dora"));

    // An app password is shown once, and is in no list and no audit row.
    let (_, code) = act("create-app-password", json!({ "name": "mail" }));
    assert_eq!(code, Some(codes::STS_AUTHN_0216));
    let (made, code) = act(
        "create-app-password",
        json!({ "name": "mail", "door_ldap": "on" }),
    );
    assert_eq!(made["ok"], true, "{made} {code:?}");
    assert_eq!(made["doors"], json!(["ldap"]));
    assert!(made.get("password").is_none());
    let password = made["appPassword"].as_str().unwrap();
    let list = view(
        &stack,
        "getUserAppPasswords",
        "",
        &json!({ "user": "dora" }),
    );
    assert_eq!(list.body["total"], 1, "{}", list.body);
    assert!(!list.body.to_string().contains("hash"));
    let rows = view(&stack, "getAudit", "", &json!({ "per": "100" })).body;
    let rows = rows.to_string();
    assert!(rows.contains("admin.app-password.created"));
    assert!(!rows.contains(password));
    let gone = act("revoke-app-password", json!({ "id": made["id"] }));
    assert_eq!(gone.0["revoked"]["name"], "mail", "{gone:?}");
    let (_, code) = act("revoke-app-password", json!({ "id": made["id"] }));
    assert_eq!(code, Some(codes::STS_AUTHN_0219));
    stack.stop().await;
}
