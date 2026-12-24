// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's rules on a person's entry, its service accounts and the
//! permissions of an application, over the running service.

#![allow(clippy::unwrap_used)] // tests

use axum::body::Body;
use axum::extract::Request;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use tower::ServiceExt;

use crate::admin_api::first_start::tests::started;
use crate::admin_api::operation_tests::view;
use crate::stack::Stack;

struct World {
    stack: Stack,
    router: axum::Router,
}

impl World {
    async fn new() -> World {
        let stack = started(json!({ "persistence": { "mode": "memory" },
            "adminApi": { "authRequired": false } }))
        .await;
        let router = stack.router();
        World { stack, router }
    }

    async fn act(&self, path: &str, body: Json) -> (u16, Json) {
        act(&self.router, path, body).await
    }

    async fn ok(&self, path: &str, body: Json) -> Json {
        let (status, answer) = self.act(path, body.clone()).await;
        assert_eq!(status, 200, "{path} {body}: {answer}");
        answer
    }

    async fn refused(&self, path: &str, body: Json, why: &str) {
        let (status, answer) = self.act(path, body.clone()).await;
        assert_eq!(status, 400, "{path} {body}: {answer}");
        assert!(answer.to_string().contains(why), "{answer}");
    }

    async fn create(&self, name: &str, more: Json) -> (u16, Json) {
        self.act("users/create", person(name, more)).await
    }

    fn attribute(&self, name: &str, of: &str) -> Vec<String> {
        self.stack.admin.dir.reload();
        self.stack.admin.dir.with(|t| {
            let found = t.locate(0, name).unwrap();
            found.attributes.get(of).cloned().unwrap_or_default()
        })
    }
}

fn person(name: &str, more: Json) -> Json {
    let mut attributes = json!({ "cn": name, "sn": name, "givenName": name,
        "mail": format!("{name}@example.org") });
    for (key, value) in more.as_object().unwrap() {
        attributes[key] = value.clone();
    }
    json!({ "username": name, "invent": false, "credential": "none",
            "attributes": attributes })
}

async fn act(router: &axum::Router, path: &str, body: Json) -> (u16, Json) {
    let request = Request::builder()
        .method("POST")
        .uri(format!("/admin-api/{path}"))
        .header("host", "sts.example")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let answer = router.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let body = body.await.unwrap();
    let said = serde_json::from_slice(&body);
    (status, said.unwrap_or(Json::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_account_has_an_owner_and_keeps_one() {
    let w = World::new().await;
    for name in ["dora", "emil", "sol"] {
        let (status, made) = w.create(name, json!({})).await;
        assert_eq!(status, 200, "{made}");
    }
    // A policy nobody made is not named.
    let odd = json!({ "stsServiceAccountPolicy": "no-such-policy" });
    let (status, no) = w.create("svc-one", odd).await;
    assert_eq!(status, 400, "{no}");
    let set = "users/set-service-account";
    w.refused(set, json!({ "user": "sol" }), "owner").await;
    let nobody = json!({ "user": "sol", "owners": ["dora", "nobody"] });
    w.refused(set, nobody, "nobody").await;
    assert!(w.attribute("sol", "stsserviceaccount").is_empty());
    let named = json!({ "user": "sol", "owners": ["dora"] });
    let made = w.ok(set, named).await;
    assert_eq!(made["account"]["owners"][0]["name"], "dora", "{made}");
    assert_eq!(w.attribute("sol", "stsserviceaccount"), ["TRUE"]);
    let off = json!({ "user": "sol", "serviceAccount": false });
    assert_eq!(w.act(set, off).await.0, 400);

    // The last owner stays; one added is there, and one may go.
    let gone = "users/remove-service-account-owner";
    let dora = &made["account"]["owners"][0]["dn"];
    let dora = json!({ "user": "sol", "owner": dora });
    assert_eq!(w.act(gone, dora.clone()).await.0, 400);
    let add = "users/add-service-account-owner";
    w.ok(add, json!({ "user": "sol", "owner": "emil" })).await;
    w.ok(gone, dora).await;
    let owners = w.attribute("sol", "stsserviceaccountowner");
    assert_eq!(owners.len(), 1);
    assert!(owners[0].contains("uid=emil"), "{owners:?}");

    let place = "users/set-service-account-destination";
    let nowhere = json!({ "user": "sol", "secretName": "a",
        "destination": "cn=no-such-place,ou=applications,dc=example,dc=com" });
    assert_eq!(w.act(place, nowhere).await.0, 400);

    // Every one of several that arrive together is kept.
    for i in 0..5 {
        assert_eq!(w.create(&format!("p{i}"), json!({})).await.0, 200);
    }
    let all: Vec<_> = (0..5)
        .map(|i| {
            let router = w.router.clone();
            let owner = json!({ "user": "sol", "owner": format!("p{i}") });
            tokio::spawn(async move { act(&router, add, owner).await })
        })
        .collect();
    for one in all {
        let (status, answer) = one.await.unwrap();
        assert_eq!(status, 200, "{answer}");
    }
    assert_eq!(w.attribute("sol", "stsserviceaccountowner").len(), 6);

    // The browser is closed to it, and the realm's own policy opens it.
    let credentials = &w.stack.signin.signin.credentials;
    assert!(credentials.service_account_refuses_door("sol", "browser"));
    assert!(!credentials.service_account_refuses_door("dora", "browser"));
    let open = json!({ "profile": "default", "allowBrowserSignIn": true,
        "exemptFromSecondFactor": false, "allowLdapBind": true,
        "allowWsTrust": true, "allowScim": true, "allowSsf": true,
        "allowEst": true, "allowKerberos": true, "allowPasswordGrant": true,
        "rotationEnabled": false, "rotationIntervalDays": 30,
        "rotationOverlapMinutes": 60, "generatedLength": 32,
        "requireOwner": true, "rotationAlarmFailures": 3 });
    w.ok("policies/save-serviceAccount-policy", open).await;
    assert!(!credentials.service_account_refuses_door("sol", "browser"));
    w.stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_person_is_held_to_the_realms_own_policies() {
    let w = World::new().await;
    let french = json!({ "profile": "default", "defaultLocale": "fr-CA",
                         "populatePreferredLanguage": true });
    w.ok("policies/save-locale-policy", french).await;
    assert_eq!(w.create("dora", json!({})).await.0, 200);
    assert_eq!(w.attribute("dora", "preferredlanguage"), ["fr-CA"]);
    let own = json!({ "preferredLanguage": "de" });
    assert_eq!(w.create("emil", own).await.0, 200);
    assert_eq!(w.attribute("emil", "preferredlanguage"), ["de"]);
    w.stack.stop().await;
}

/// The language of the application's own policy, for a person its SCIM
/// client provisions and for one who signs in to it for the first time.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_an_application_makes_is_given_its_language() {
    let w = World::new().await;
    for (profile, language) in [("default", "fr-CA"), ("own", "sv")] {
        let mut save = json!({ "profile": profile, "defaultLocale": language,
                               "populatePreferredLanguage": true });
        if profile == "own" {
            save["precedence"] = json!(10);
        }
        w.ok("policies/save-locale-policy", save).await;
    }
    for name in ["c-one", "c-two"] {
        let made = json!({ "identifier": name, "protocols": ["oauth2"],
            "fields": { "oauthClientId": [format!("id-of-{name}")] } });
        w.ok("applications/create", made).await;
    }
    let own = json!({ "application": "c-one",
        "attribute": "appLocalePolicy", "value": "own" });
    w.ok("applications/set", own).await;

    let stack = &w.stack;
    let selected = || {
        crate::family_oid4vc::SelectedClaims::new(
            &stack.lifecycle,
            &sts_core::realm_store::StoreHandles::new(),
        )
    };
    let writer = crate::admin_api::PersonWriter {
        dir: stack.admin.dir.clone(),
        mode: stack.mode.clone(),
        selected: selected(),
    };
    let funnel = crate::identity_funnel::IdentityFunnel {
        live: stack.directory.clone(),
        index: sts_directory::LiveIndex::new(stack.directory.clone()),
        persistence: stack.persistence.clone(),
        registry: stack.registry.clone(),
        settings: stack.settings.clone(),
        mode: stack.mode.clone(),
        selected: selected(),
        review: stack.review.clone(),
        inner: None,
    };
    let applications = [
        // By its client id, by its identifier, by one with no policy of its
        // own, by one nobody registered, and by none.
        ("id-of-c-one", "sv"),
        ("c-one", "sv"),
        ("c-two", "fr-CA"),
        ("c-none", "fr-CA"),
        ("", "fr-CA"),
    ];
    for (n, (application, language)) in applications.into_iter().enumerate() {
        let name = format!("p{n}");
        let turn = stack.admin.a_turn();
        stack.admin.dir.reload();
        let options = json!({ "invent": false, "origin": "scim",
            "requiredExempt": "scim", "application": application });
        let made = writer.create(&name, &options);
        assert!(made.code.is_none(), "{:?}", made.value);
        stack.admin.dir.write_back();
        drop(turn);
        assert_eq!(
            w.attribute(&name, "preferredlanguage"),
            [language],
            "provisioned by {application:?}"
        );
        let name = format!("new{n}");
        let record = json!({ "presented": name, "event": "authentication",
            "protocol": "OpenID Connect", "application": application });
        funnel.observe(&record).unwrap();
        for of in ["preferredlanguage", "stspreferredlanguagepopulated"] {
            assert_eq!(
                w.attribute(&name, of),
                [language],
                "{of} of one who signed in at {application:?}"
            );
        }
    }
    let off = json!({ "profile": "default", "defaultLocale": "fr-CA",
                      "populatePreferredLanguage": false });
    w.ok("policies/save-locale-policy", off).await;
    let record = json!({ "presented": "gone", "event": "authentication",
                         "protocol": "OpenID Connect" });
    funnel.observe(&record).unwrap();
    assert!(w.attribute("gone", "preferredlanguage").is_empty());
    w.stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_permission_is_defined_before_it_is_granted() {
    let w = World::new().await;
    for name in ["c-one", "c-two"] {
        let made = json!({ "identifier": name, "protocols": ["oauth2"] });
        w.ok("applications/create", made).await;
    }
    let define = json!({ "resource": "c-one", "name": "read",
                         "description": "Read it" });
    let path = "permissions/define-permission";
    assert_eq!(w.act(path, define.clone()).await.0, 400);
    let base = json!({ "resource": "c-one", "baseUri": "https://a.example/" });
    w.ok("permissions/set-permission-base", base).await;
    w.ok(path, define).await;
    let grant = "permissions/grant-permission";
    let of = |name: &str| {
        json!({ "client": "c-two",
                "permission": format!("https://a.example/{name}") })
    };
    w.refused(grant, of("write"), "DEFINED").await;
    w.ok(grant, of("read")).await;
    w.ok("permissions/revoke-permission", of("read")).await;
    w.stack.stop().await;
}

/// What an administrator may not write is refused, a save of several is all
/// or nothing, and values added at the same time are all kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_attributes_are_edited_one_or_several_at_a_time() {
    let w = World::new().await;
    for name in ["dora", "emil"] {
        assert_eq!(w.create(name, json!({})).await.0, 200);
    }
    let (set, add, take) = (
        "users/set-attribute",
        "users/add-attribute",
        "users/remove-attribute",
    );
    let of = |attribute: &str, value: &str| json!({ "user": "dora", "attribute": attribute, "value": value });
    let said = w.ok(set, of("title", "Engineer")).await;
    assert_eq!(said["values"], json!(["Engineer"]), "{said}");
    assert_eq!(w.attribute("dora", "title"), ["Engineer"]);
    w.refused(set, of("userPassword", "x"), "credential").await;
    w.refused(set, of("uid", "x"), "username").await;
    w.refused(set, of("stsWebauthn", "x"), "no attribute called")
        .await;
    w.refused(set, of("sn", ""), "cannot be left empty").await;
    w.refused(set, of("c", "Sweden"), "alpha-2").await;
    w.refused(add, of("displayName", "D"), "one value").await;
    w.refused(set, of("stsAttributePolicy", "nowhere"), "neither")
        .await;
    let account = of("stsServiceAccountPolicy", "default");
    w.refused(set, account, "not one").await;
    let code = format!("see {}", codes::STS_LDAP_0110.as_str());
    let (status, _) = w.act(set, of("description", &code)).await;
    assert_eq!(status, 400);
    assert!(!w.attribute("dora", "description").contains(&code));
    let nobody = json!({ "user": "nobody", "attribute": "title",
                         "value": "x" });
    w.refused(set, nobody, "no person called").await;

    // A binding is one person's, however it is written.
    let digest = "ab".repeat(32);
    let bound = of("stsCertificateBinding", &format!(" SHA:{digest}"));
    assert_eq!(w.act(add, bound).await.0, 400);
    let written = format!("Certificate-SHA256:{}", digest.to_uppercase());
    w.ok(add, of("stsCertificateBinding", &written)).await;
    let held = format!("certificate-sha256:{digest}");
    assert_eq!(w.attribute("dora", "stscertificatebinding"), [held]);
    let mut other = of("stsCertificateBinding", &written);
    other["user"] = json!("emil");
    w.refused(add, other, "another entry").await;
    w.ok(take, of("stsCertificateBinding", &written)).await;

    // Several numbers added at once are all there.
    let all: Vec<_> = (0..5)
        .map(|i| {
            let router = w.router.clone();
            let body = of("mobile", &format!("+1 555 010{i}"));
            tokio::spawn(async move { act(&router, add, body).await })
        })
        .collect();
    for one in all {
        let (status, answer) = one.await.unwrap();
        assert_eq!(status, 200, "{answer}");
    }
    assert_eq!(w.attribute("dora", "mobile").len(), 5);

    // One bad value keeps the good ones out.
    let fields = "users/update-fields";
    let bad = json!({ "user": "dora", "fields": {
        "title": "Director", "mobile": ["+1 555 0200"], "c": "Sweden" } });
    w.refused(fields, bad, "Nothing was saved").await;
    assert_eq!(w.attribute("dora", "title"), ["Engineer"]);
    assert_eq!(w.attribute("dora", "mobile").len(), 5);
    let good = json!({ "user": "dora", "fields": {
        "title": "Director", "mobile": ["+1 555 0200"], "c": "se" } });
    let done = w.ok(fields, good).await;
    assert_eq!(done["changed"], json!(["title", "mobile", "c"]), "{done}");
    assert_eq!(w.attribute("dora", "mobile"), ["+1 555 0200"]);
    assert_eq!(w.attribute("dora", "c"), ["SE"]);
    w.stack.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_applications_page_says_which_roles_it_holds_and_requires() {
    let w = World::new().await;
    let made = json!({ "identifier": "c-one", "protocols": ["oauth2"] });
    w.ok("applications/create", made).await;
    for (role, of) in [("reader", ""), ("local", "c-one")] {
        let role = json!({ "role": role, "application": of });
        w.ok("roles/create-role", role).await;
    }
    let held = json!({ "role": "reader", "kind": "application",
                       "member": "c-one" });
    // A membership is a protected field, which nobody asking without a
    // token may change, so this one is given by the act itself.
    let given = {
        let _turn = w.stack.admin.a_turn();
        view(&w.stack, "addRoleMember", "add-member", &held)
    };
    assert_eq!(given.status, 200, "{}", given.body);
    let need = json!({ "application": "c-one",
                       "attribute": "appRequiredRole", "value": "local" });
    w.ok("applications/add", need).await;
    let request = Request::builder()
        .uri("/admin-api/applications?application=c-one")
        .header("host", "sts.example")
        .body(Body::empty())
        .unwrap();
    let answer = w.router.clone().oneshot(request).await.unwrap();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX);
    let page: Json = serde_json::from_slice(&body.await.unwrap()).unwrap();
    let roles = &page["applicationRoles"];
    assert_eq!(roles["held"][0]["name"], "reader", "{roles}");
    assert_eq!(roles["required"][0]["resolves"], "application", "{roles}");
    let could = roles["requirable"].as_array().unwrap();
    assert!(could.contains(&json!("reader")), "{roles}");
    assert_eq!(page["page"]["roles"], *roles);
    let fields = page["page"]["config"]["fields"].as_array().unwrap();
    assert!(!fields.is_empty());
    assert!(!fields.iter().any(|f| f["attribute"] == "appRequiredRole"));
    w.stack.stop().await;
}

/// A value that names nothing there is, is refused where it is written.
#[tokio::test(flavor = "multi_thread")]
async fn an_applications_values_are_held_to_what_there_is() {
    let w = World::new().await;
    let made = json!({ "identifier": "c-one", "protocols": ["oauth2"] });
    w.ok("applications/create", made).await;
    let set = "applications/set";
    let of = |attribute: &str, value: &str| {
        json!({ "application": "c-one", "attribute": attribute,
                "value": value })
    };
    for attribute in [
        "appAuthnPolicy",
        "appPasskeyPolicy",
        "appLocalePolicy",
        "appPasswordPolicy",
        "appPostLoginPolicy",
    ] {
        let none = of(attribute, "nowhere");
        w.refused(set, none, "is not a value").await;
        w.ok(set, of(attribute, "default")).await;
    }
    w.ok(
        "policies/save-named-authn-policy",
        json!({ "name": "keys-only", "mechanisms": ["webauthn"] }),
    )
    .await;
    w.ok(set, of("appAuthnPolicy", "keys-only")).await;
    let rows = r#"[{"name":"iss","kind":"fixed","value":"x"}]"#;
    w.refused(set, of("oauthClaimsIdToken", rows), "iss").await;
    let names = r#"["no-such-attribute"]"#;
    w.refused(set, of("vcCredentialClaimAttributes", names), "no-such")
        .await;
    let map = r#"{"read":["mail"]}"#;
    w.refused(set, of("oauthPermissionClaims", map), "exposes")
        .await;
    w.stack.stop().await;
}

/// RFC 6030's Figure 3: a counter-based token with the key of RFC 4226.
const SEED_FILE: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0"
    xmlns="urn:ietf:params:xml:ns:keyprov:pskc">
  <KeyPackage>
    <DeviceInfo>
      <Manufacturer>Manufacturer</Manufacturer>
      <SerialNo>987654321</SerialNo>
    </DeviceInfo>
    <Key Id="12345678"
        Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
      <AlgorithmParameters>
        <ResponseFormat Length="8" Encoding="DECIMAL"/>
      </AlgorithmParameters>
      <Data>
        <Secret>
          <PlainValue>MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=</PlainValue>
        </Secret>
        <Counter><PlainValue>0</PlainValue></Counter>
      </Data>
    </Key>
  </KeyPackage>
</KeyContainer>"##;

/// A code is evidence of hardware where the register has that token with
/// that person, whatever the person's own entry says of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_does_not_make_a_secret_a_hardware_token() {
    let w = World::new().await;
    for name in ["dora", "emil"] {
        assert_eq!(w.create(name, json!({})).await.0, 200);
    }
    let mut policy = view(&w.stack, "getPolicies", "policies/", &json!({}))
        .body["authn"]["defaults"]
        .clone();
    policy["profile"] = json!("default");
    policy["hotpSecondFactor"] = json!(true);
    w.ok("policies/save-authn-policy", policy).await;
    let read = json!({ "pskc": SEED_FILE });
    let read = w.ok("hardware-tokens/import-pskc", read).await;
    let key = read["imported"][0]["key"].clone();
    assert!(key.is_string(), "{read}");
    let to = json!({ "key": key, "username": "dora" });
    w.ok("hardware-tokens/assign-oath", to).await;

    let held = &w.stack.signin.signin.credentials;
    let codes = ["84755224", "94287082", "37359152", "26969429"];
    let hardware = |name: &'static str, at: usize| async move {
        let said = held.verify_hotp(name, &json!(codes[at])).await.unwrap();
        assert!(said.ok(), "{name} {at}: {:?}", said.value);
        said.value["hardware"].clone()
    };
    assert_eq!(hardware("dora", 0).await, true);

    // The attributes are no door's to write by hand.
    for attribute in ["stsHotpCredential", "stsHardwareToken", "stsOathToken"] {
        let one = json!({ "user": "emil", "attribute": attribute,
                          "value": "{}" });
        let (status, said) = w.act("users/set-attribute", one).await;
        assert_eq!(status, 400, "{attribute}: {said}");
    }

    // What a write of the directory itself could put there: the token's own
    // record, and its value of the register, on somebody else's entry.
    let mut mine: Json =
        serde_json::from_str(&w.attribute("dora", "stshotpcredential")[0])
            .unwrap();
    assert_eq!(mine["source"], "pskc-import");
    mine["id"] = json!("a-code-from-a-page");
    let token = w.attribute("dora", "stshardwaretoken");
    assert!(!token.is_empty());
    let write = |name: &str, attribute: &str, values: Vec<String>| {
        let _turn = w.stack.admin.a_turn();
        w.stack.admin.dir.reload();
        w.stack.admin.act(|tree| {
            let dn = tree.locate(0, name).unwrap().dn.clone();
            let one = [(attribute.to_string(), values)];
            assert!(tree.write_person_attributes(0, &dn, &one).unwrap());
        });
    };
    write("emil", "stsHotpCredential", vec![mine.to_string()]);
    assert_eq!(hardware("emil", 1).await, false);
    write("emil", "stsHardwareToken", token.clone());
    assert_eq!(hardware("emil", 2).await, false);
    // Nor somebody's own value that says more than the register does.
    let mut more: Json = serde_json::from_str(&token[0]).unwrap();
    more["key"] = json!("Manufacturer/another");
    write("emil", "stsHardwareToken", vec![more.to_string()]);
    assert_eq!(hardware("emil", 3).await, false);
    w.stack.stop().await;
}
