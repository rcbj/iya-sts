// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A person deleted, and a person carried in a file, over a started runtime
//! in product mode: what the entry holds afterwards (#444).

#![allow(clippy::unwrap_used)] // tests

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_mgmt_api::setup::Answered;

use super::first_start::tests::{product, started, Scratch};
use super::operation_tests::{request, users, values, view};
use super::LiveDir;
use crate::stack::Stack;

/// The act of `/admin-api/users/` that knows who asks.
fn act(stack: &Stack, action: &str, body: &Json) -> Answered {
    let ports = &stack.admin.services.setup_ports;
    request(stack, || ports.person_act(action, body, None)).unwrap()
}

fn made(stack: &Stack, name: &str) {
    let (done, code) = users(
        stack,
        json!({ "action": "create", "username": name,
                "credential": "generate",
                "attributes": { "cn": name, "sn": name, "givenName": name,
                                "mail": format!("{name}@example.org") } }),
    );
    assert_eq!(done["ok"], true, "{done} {code:?}");
}

const TOTP: &str = "stsTotpCredential";

/// An authenticator enrolled, and its secret.
fn enrolled(stack: &Stack, name: &str) -> String {
    let held = &stack.signin.signin.credentials;
    let begun = held.begin_totp_enrolment(name, "https://sts.example.org");
    assert_eq!(begun.value["ok"], true, "{}", begun.value);
    let pending = held.pending_totp_for(name).unwrap();
    let secret = pending["secret"].as_str().unwrap().to_string();
    let code = held
        .totp()
        .code_at(&secret, None, None, None, None)
        .unwrap();
    let done = held.confirm_totp_enrolment(name, &json!(code)).unwrap();
    assert_eq!(done.value["ok"], true, "{}", done.value);
    secret
}

#[tokio::test]
async fn a_person_in_a_file_is_the_person_again() {
    let scratch = Scratch::new("person-ldif");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "dora");
    let secret = enrolled(&stack, "dora");
    let hash = values(&stack, "dora", "userPassword");
    let kept = values(&stack, "dora", TOTP);
    assert!(!kept[0].contains(&secret), "the secret is stored as it is");

    let shown = act(&stack, "export-ldif", &json!({ "user": "dora" }));
    assert_eq!(shown.status, 200, "{}", shown.body);
    let said = shown.body.to_string();
    assert!(
        !said.contains(&secret) && !said.contains(&hash[0]),
        "{said}"
    );
    assert_eq!(shown.body["leftOut"], json!([TOTP, "userPassword"]));

    let whole = json!({ "user": "dora", "credentials": true });
    let whole = act(&stack, "export-ldif", &whole);
    let file = whole.body["ldif"].as_str().unwrap().to_string();
    let mut parsed = sts_store::ldif::from_ldif(&file);
    let entry = parsed.remove(0);
    let carried: Json =
        serde_json::from_str(&entry.attributes["ststotpcredential"][0])
            .unwrap();
    assert_eq!(carried["secret"], secret);
    assert_eq!(carried["sealed"], false);

    // An import never overwrites.
    let import = json!({ "ldif": file });
    let twice = act(&stack, "import-ldif", &import);
    assert_eq!(twice.code, Some(codes::STS_LDAP_0218), "{}", twice.body);

    let before = values(&stack, "dora", "entryUUID");
    let gone = act(&stack, "delete", &json!({ "user": "dora" }));
    assert_eq!(gone.status, 200, "{}", gone.body);
    let again = act(&stack, "import-ldif", &import);
    assert_eq!(again.status, 200, "{}", again.body);
    assert_eq!(values(&stack, "dora", "userPassword"), hash);
    assert_ne!(values(&stack, "dora", "entryUUID"), before);
    let kept = values(&stack, "dora", TOTP);
    assert!(!kept[0].contains(&secret), "imported and not sealed");
    let opened = stack.signin.signin.credentials.totp_of("dora").unwrap();
    assert_eq!(opened["secret"], secret);
    stack.stop().await;
}

#[tokio::test]
async fn an_import_takes_no_password_in_the_clear_and_makes_nobody() {
    let scratch = Scratch::new("person-ldif-refused");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "emil");
    let file = |more: &str| {
        json!({ "ldif": format!(
            "dn: uid=opal,ou=users,dc=x\nuid: opal\ncn: Opal\nsn: Opal\n\
             givenName: Opal\nmail: opal@example.org\n{more}\n") })
    };
    for (more, code) in [
        (
            "userPassword: Correct-Horse-Battery-7",
            codes::STS_LDAP_0220,
        ),
        ("entryUUID: 0190c6a2-1111-7222-8333-444455556666", {
            codes::STS_LDAP_0219
        }),
        ("memberOf: cn=x,ou=groups,dc=x", codes::STS_LDAP_0219),
    ] {
        let done = act(&stack, "import-ldif", &file(more));
        assert_eq!(done.code, Some(code), "{more}: {}", done.body);
        let gone = act(&stack, "export-ldif", &json!({ "user": "opal" }));
        assert_eq!(gone.code, Some(codes::STS_LDAP_0214), "{more}");
    }
    stack.stop().await;
}

/// A passkey finds one person by its user handle: a file that carries one
/// somebody holds makes nobody.
#[tokio::test]
async fn a_user_handle_stands_on_one_person() {
    let scratch = Scratch::new("person-ldif-handle");
    let stack = started(product(&scratch.0)).await;
    let file = |name: &str| {
        json!({ "ldif": format!(
            "dn: uid={name},ou=users,dc=x\nuid: {name}\ncn: {name}\n\
             sn: {name}\ngivenName: {name}\nmail: {name}@example.org\n\
             stsWebauthnUserHandle: aGFuZGxlLW9uZQ\n") })
    };
    let first = act(&stack, "import-ldif", &file("rae"));
    assert_eq!(first.status, 200, "{}", first.body);
    let second = act(&stack, "import-ldif", &file("sol"));
    assert_eq!(second.code, Some(codes::STS_LDAP_0220), "{}", second.body);
    assert!(second.body.to_string().contains("rae"), "{}", second.body);
    let gone = act(&stack, "delete", &json!({ "user": "sol" }));
    assert_eq!(gone.code, Some(codes::STS_LDAP_0013));
    stack.stop().await;
}

/// Somebody made again under a deleted person's name starts with nothing.
#[tokio::test]
async fn a_deleted_person_leaves_nothing_to_their_namesake() {
    let scratch = Scratch::new("person-delete");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "tam");
    let credentials = &stack.signin.signin.credentials;
    let begun =
        credentials.begin_totp_enrolment("tam", "https://sts.example.org");
    assert_eq!(begun.value["ok"], true, "{}", begun.value);
    assert!(credentials.pending_totp_for("tam").is_some());
    let gone = act(&stack, "delete", &json!({ "user": "tam" }));
    assert_eq!(gone.status, 200, "{}", gone.body);
    made(&stack, "tam");
    assert!(credentials.pending_totp_for("tam").is_none());
    let twice = act(&stack, "delete", &json!({ "user": "nobody-here" }));
    assert_eq!(twice.code, Some(codes::STS_LDAP_0013), "{}", twice.body);
    stack.stop().await;
}

/// `POST /admin-api/{family}/{action}`, as the router asks for it.
fn posted(stack: &Stack, family: &str, action: &str, body: &Json) -> Answered {
    let services = &stack.admin.services;
    let one = sts_mgmt_api::router::setup(services, realm::DEFAULT_ID);
    request(stack, || match family {
        "groups" => {
            sts_mgmt_api::setup::groups_action(&one, action, body, None)
        }
        _ => sts_mgmt_api::setup::users_action(&one, action, body, None),
    })
    .unwrap()
}

#[tokio::test]
async fn a_group_is_not_the_person_of_its_name() {
    let scratch = Scratch::new("person-or-group");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "staff");
    let named = json!({ "user": "staff", "username": "staff",
                        "group": "staff", "cn": "staff",
                        "mail": "keepers@example.org" });
    for action in ["delete", "set-mail", "export-ldif", "no-such-act"] {
        let no = posted(&stack, "groups", action, &named);
        assert_eq!(no.status, 400, "{action}: {}", no.body);
    }
    let held = values(&stack, "staff", "mail");
    assert_eq!(held, ["staff@example.org"]);
    let gone = posted(&stack, "users", "delete", &named);
    assert_eq!(gone.status, 200, "{}", gone.body);
    stack.stop().await;
}

// The page of a person asks for their risk, which waits as in the service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_an_administrator_sets_is_verified_and_nobody_elses_name() {
    let scratch = Scratch::new("person-mail");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "dora");
    made(&stack, "emil");
    let set = |who: &str, mail: &str| {
        let body = json!({ "user": who, "mail": mail });
        posted(&stack, "users", "set-mail", &body)
    };
    let done = set("dora", " dora@new.example ");
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(done.body["mail"], "dora@new.example");
    for attribute in ["mail", "stsMailVerified"] {
        let held = values(&stack, "dora", attribute);
        assert_eq!(held, ["dora@new.example"], "{attribute}");
    }
    let shown = |who: &str| {
        let asked = json!({ "user": who });
        let answer = view(&stack, "getUsers", "users", &asked).body;
        answer["page"]["mfa"]["mail"]["status"]["verified"].clone()
    };
    let without = json!({ "action": "create", "username": "vic",
        "credential": "none", "invent": false,
        "attributes": { "cn": "vic", "sn": "vic", "givenName": "vic",
                        "mail": "vic@example.org" } });
    let (made, code) = users(&stack, without);
    assert_eq!(made["ok"], true, "{made} {code:?}");
    assert_eq!((shown("dora"), shown("vic")), (json!(true), json!(true)));
    // An address that nobody trusted wrote is not verified.
    request(&stack, || {
        let mut tree = stack.admin.dir.tree();
        let r = LiveDir::realm_index(&tree, realm::DEFAULT_ID).unwrap();
        let dn = tree.locate(r, "vic").unwrap().dn.clone();
        let own = [("mail".to_string(), vec!["vic@own.example".to_string()])];
        assert!(tree.write_person_attributes(r, &dn, &own).unwrap());
    });
    assert_eq!(shown("vic"), json!(false));
    for (who, mail, code) in [
        ("dora", "", codes::STS_ADMIN_0815),
        ("dora", "a, b@new.example", codes::STS_ADMIN_0815),
        (
            "dora",
            "d@new.example\r\nBcc: e@x.example",
            codes::STS_ADMIN_0815,
        ),
        ("nobody-here", "n@new.example", codes::STS_ADMIN_0816),
        ("", "n@new.example", codes::STS_ADMIN_0518),
    ] {
        let no = set(who, mail);
        assert_eq!(no.code, Some(code), "{who} {mail}: {}", no.body);
    }
    // An address that is another person's name to sign in by.
    let (made, _) = users(
        &stack,
        json!({ "action": "create", "username": "opal@new.example",
                "credential": "generate",
                "attributes": { "cn": "opal", "sn": "opal",
                    "givenName": "opal", "mail": "opal@example.org" } }),
    );
    assert_eq!(made["ok"], true, "{made}");
    let no = set("emil", "Opal@New.example");
    assert_eq!(no.code, Some(codes::STS_ADMIN_0816), "{}", no.body);
    assert_eq!(values(&stack, "emil", "mail"), ["emil@example.org"]);
    stack.stop().await;
}

#[tokio::test]
async fn an_emailed_factor_goes_with_evidence() {
    let scratch = Scratch::new("person-mail-factor");
    let stack = started(product(&scratch.0)).await;
    made(&stack, "dora");
    let changes = [
        ("stsMailFactor".to_string(), vec!["code".to_string()]),
        ("stsMailFactorFailures".to_string(), vec!["3".to_string()]),
    ];
    request(&stack, || {
        let mut tree = stack.admin.dir.tree();
        let r = LiveDir::realm_index(&tree, realm::DEFAULT_ID).unwrap();
        let dn = tree.locate(r, "dora").unwrap().dn.clone();
        assert!(tree.write_person_attributes(r, &dn, &changes).unwrap());
    });
    let clear = |evidence: &str| {
        let body = json!({ "user": "dora", "evidence": evidence });
        posted(&stack, "users", "clear-email-factor", &body)
    };
    assert_eq!(clear("").code, Some(codes::STS_ADMIN_0916));
    assert_eq!(values(&stack, "dora", "stsMailFactor"), ["code"]);
    let done = clear("a passport, in person");
    assert_eq!(done.body["removed"], true, "{}", done.body);
    for (name, _) in &changes {
        assert!(values(&stack, "dora", name).is_empty(), "{name}");
    }
    let again = clear("a passport, in person");
    assert_eq!((again.status, &again.body["removed"]), (200, &json!(false)));
    stack.stop().await;
}

#[tokio::test]
async fn a_new_secret_is_hashed_at_the_cost_the_settings_say() {
    let scratch = Scratch::new("person-hash-cost");
    let mut operator = product(&scratch.0);
    operator["security"]["passwordHashLogN"] = json!(14);
    operator["security"]["passwordHashR"] = json!(9);
    operator["security"]["passwordHashP"] = json!(2);
    let stack = started(operator).await;
    made(&stack, "dora");
    let made = posted(
        &stack,
        "users",
        "issue-activation",
        &json!({ "user": "dora" }),
    );
    assert_eq!(made.status, 200, "{}", made.body);
    let held = values(&stack, "dora", "stsActivationToken");
    assert_eq!(held.len(), 1);
    assert!(held[0].starts_with("$scrypt$16384$9$2$"), "{}", held[0]);
    stack.stop().await;
}
