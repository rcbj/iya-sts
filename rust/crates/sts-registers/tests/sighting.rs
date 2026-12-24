// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What recording that an application was seen would write, asked before it
//! is written (`ApplicationRegistry::sighting`): a caller waits for a new
//! fact to be kept, and does not wait for a count.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_directory::shared::SharedDirectory;
use sts_directory::Directory;
use sts_registers::applications::env::{CoreEnv, NoEffects};
use sts_registers::applications::{ApplicationRegistry, Sighting};

fn register(mode: &str) -> ApplicationRegistry {
    let directory = Directory::new("dc=example,dc=com").into();
    over(Arc::new(directory), mode)
}

fn over(directory: Arc<SharedDirectory>, mode: &str) -> ApplicationRegistry {
    let settings = Arc::new(Settings::new(
        Value::Null,
        HashMap::from([("STS_MODE".to_string(), mode.to_string())]),
    ));
    ApplicationRegistry::new(
        Some(directory),
        Arc::new(CoreEnv {
            settings: settings.clone(),
            mode: Mode::shared(settings),
        }),
        Arc::new(NoEffects),
    )
}

fn seen_by(user: &str, address: &str, counts: bool) -> Value {
    json!({
        "identifier": "rp", "kind": "oauth2-client", "user": user,
        "protocol": "OAuth 2.0 / OIDC", "counts": counts,
        "fields": { "oauthClientId": "rp", "oauthRedirectUri": address },
    })
}

#[test]
fn a_sighting_says_whether_it_is_a_fact_a_count_or_nothing() {
    let apps = register("development");
    let first = seen_by("alicew", "https://rp.example/cb", false);
    assert_eq!(apps.sighting(&first), Sighting::New);
    // Asking wrote nothing.
    assert_eq!(apps.sighting(&first), Sighting::New);
    assert!(apps.get("rp").is_none());
    assert!(apps.seen(&first).is_some());
    assert_eq!(apps.sighting(&first), Sighting::Nothing);
    let again = seen_by("alicew", "https://rp.example/cb", true);
    assert_eq!(apps.sighting(&again), Sighting::Counted);
    let other = seen_by("alicew", "https://rp.example/other", true);
    assert_eq!(apps.sighting(&other), Sighting::New);
}

#[test]
fn product_mode_makes_no_application_out_of_a_sighting() {
    let apps = register("product");
    let first = seen_by("alicew", "https://rp.example/cb", true);
    assert_eq!(apps.sighting(&first), Sighting::Nothing);
    assert!(apps.seen(&first).is_none());
}

#[test]
fn a_panic_elsewhere_under_the_tree_does_not_empty_the_registry() {
    let directory = Directory::new("dc=example,dc=com").into();
    let directory: Arc<SharedDirectory> = Arc::new(directory);
    let apps = over(directory.clone(), "development");
    let first = seen_by("alicew", "https://rp.example/cb", false);
    assert!(apps.seen(&first).is_some());
    let ended = std::thread::spawn(move || {
        let _tree = directory.lock().unwrap();
        panic!("a holder of the tree fails");
    });
    assert!(ended.join().is_err());
    assert!(apps.get("rp").is_some());
    let other = seen_by("alicew", "https://rp.example/other", false);
    assert!(apps.seen(&other).is_some());
    assert_eq!(apps.sighting(&other), Sighting::Nothing);
}
