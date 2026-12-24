// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An application found by a value, in the running service: whose changes a
//! lookup sees, and that a request costs the same however many applications
//! a realm has.

#![allow(clippy::unwrap_used)] // tests

use base64::Engine;
use serde_json::json;
use sts_registers::applications::env::{CoreEnv, NoEffects};
use sts_registers::applications::ApplicationRegistry;
use sts_store::persistence::LiveDirectory;
use sts_store::StoredEntry;

use crate::admin_api::first_start::tests::{product, started, Scratch};
use crate::breach_tests::{sent, SECRET};
use crate::stack::Stack;

const BASE: &str = "https://sts.example.org";
const REALM: &str = "default";

/// An application as another node's commit leaves it in the live directory.
fn entry(stack: &Stack, name: &str, client: &str) -> (String, StoredEntry) {
    let base = stack.registry.base_dn_of(&stack.registry.default_realm());
    let dn = format!("cn={name},ou=applications,{base}");
    let mut entry = StoredEntry {
        dn: dn.clone(),
        ..Default::default()
    };
    for (k, v) in [
        ("objectclass", "stsApplication"),
        ("cn", name),
        ("entryuuid", name),
        ("appidentifier", name),
        ("oauthclientid", client),
        ("oauthpermissionbaseuri", "https://found.example/"),
        ("oauthpermission", "read|Read|"),
    ] {
        entry.attributes.insert(k.into(), vec![v.into()]);
    }
    (dn.to_lowercase(), entry)
}

#[tokio::test]
async fn a_lookup_sees_its_own_acts_changes_and_what_is_committed() {
    let (stack, _) = crate::unit_tests::stack(true).await;
    let dir = stack.admin.dir.clone();
    let apps = ApplicationRegistry::new(
        Some(dir.tree.clone()),
        std::sync::Arc::new(CoreEnv {
            settings: stack.settings.clone(),
            mode: stack.mode.clone(),
        }),
        std::sync::Arc::new(NoEffects),
    );
    let found = |client: &str| {
        let by_id = apps.for_client_id(client).is_some();
        let read = apps.for_permission("https://found.example/read");
        assert_eq!(by_id, read.is_some(), "both indexes say the same");
        by_id
    };
    dir.reload();
    let (key, one) = entry(&stack, "loc-one", "loc-client");
    for kept in [false, true] {
        let act = async {
            stack.directory.put(REALM, one.clone());
            dir.reload();
            assert!(found("loc-client"), "the act's own change");
            let others = tokio::spawn({
                let tree = dir.tree.clone();
                let apps = ApplicationRegistry::new(
                    Some(tree),
                    std::sync::Arc::new(CoreEnv {
                        settings: stack.settings.clone(),
                        mode: stack.mode.clone(),
                    }),
                    std::sync::Arc::new(NoEffects),
                );
                async move { apps.for_client_id("loc-client").is_some() }
            });
            assert!(!others.await.unwrap(), "nobody else sees it");
        };
        stack.units.run("act", act, |()| kept).await;
        dir.reload();
        assert_eq!(found("loc-client"), kept);
    }

    // Another node gives it another client_id, and then removes it.
    let (_, changed) = entry(&stack, "loc-one", "loc-client-2");
    stack.directory.put(REALM, changed);
    dir.reload();
    assert!(apps.for_client_id("loc-client").is_none());
    assert!(found("loc-client-2"));
    stack
        .directory
        .update_entry(REALM, &key, &mut |_| Some(None));
    dir.reload();
    assert!(!found("loc-client-2"));
    stack.stop().await;
}

async fn token(router: &axum::Router) -> String {
    let basic = base64::engine::general_purpose::STANDARD
        .encode(format!("sts-api-client:{SECRET}"));
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("scope", "admin:read admin:write")
        .append_pair("resource", &format!("{BASE}/admin-api"))
        .finish();
    let headers = [
        ("authorization", format!("Basic {basic}")),
        ("content-type", "application/x-www-form-urlencoded".into()),
    ];
    let headers = headers.each_ref().map(|(k, v)| (*k, v.as_str()));
    let (status, answer, _) =
        sent(router, "POST", "/oauth2/token", &headers, form).await;
    assert_eq!(status, 200, "{answer}");
    answer["access_token"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_builds_as_many_records_among_ten_as_among_five_hundred() {
    let place = Scratch::new("lookups");
    let mut operator = product(&place.0);
    operator["adminApi"] = json!({ "clientSecret": SECRET });
    // Nothing else reads the register meanwhile.
    operator["scheduler"] = json!({ "enabled": false });
    let stack = started(operator).await;
    let router = stack.router();
    let trees = [stack.admin.dir.tree.clone(), stack.oauth.copy.tree.clone()];
    let built = || trees.each_ref().map(|t| t.records_built());
    let mut costs = Vec::new();
    let mut made = 0;
    for many in [10, 500] {
        while made < many {
            let name = format!("loc-{made}");
            let (_, one) = entry(&stack, &name, &format!("client-{made}"));
            stack.directory.put(REALM, one);
            made += 1;
        }
        // Once unmeasured: what is kept from request to request is made.
        for measured in [false, true] {
            let start = built();
            let bearer = format!("Bearer {}", token(&router).await);
            let issued = built();
            let headers = [("authorization", bearer.as_str())];
            let (status, answer, _) = sent(
                &router,
                "GET",
                "/admin-api/status",
                &headers,
                String::new(),
            )
            .await;
            assert_eq!(status, 200, "{answer}");
            let done = built();
            if measured {
                let less =
                    |a: [u64; 2], b: [u64; 2]| [a[0] - b[0], a[1] - b[1]];
                costs.push((less(issued, start), less(done, issued)));
            }
        }
    }
    println!("records built, for a token and for a request: {costs:?}");
    assert!(costs[0].0.iter().sum::<u64>() > 0, "{costs:?}");
    assert!(costs[0].1.iter().sum::<u64>() > 0, "{costs:?}");
    assert_eq!(costs[0], costs[1]);
    stack.stop().await;
}
