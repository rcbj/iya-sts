// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Two threads that write one realm, or the process's settings: neither's
//! write is lost to the other, and a removed realm stays removed.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Map};
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;

const ORG: &str = "saml.organizationName";
const NAME: &str = "saml.organizationDisplayName";
const URL: &str = "saml.organizationUrl";

fn lifecycle() -> Arc<RealmLifecycle> {
    let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let mode = Arc::new(Mode::new(settings.clone()));
    RealmLifecycle::new(registry, settings, mode)
}

#[test]
fn a_rename_and_a_new_description_at_once_both_stand() {
    let life = lifecycle();
    life.create("one", "one", "", "", &Map::new(), false)
        .unwrap();
    let update = |name: Option<&str>, description: Option<&str>| {
        life.update("one", name, description, None, None, false, None)
            .unwrap();
    };
    for round in 0..200 {
        let last = format!("{round}.19");
        std::thread::scope(|s| {
            s.spawn(|| {
                for i in 0..20 {
                    update(Some(&format!("{round}.{i}")), None);
                }
            });
            s.spawn(|| {
                for i in 0..20 {
                    update(None, Some(&format!("{round}.{i}")));
                }
            });
            s.spawn(|| {
                for i in 0..20 {
                    life.set_created_at("one", i);
                }
            });
        });
        let held = life.registry().get("one").unwrap();
        assert_eq!(
            (held.name.as_str(), held.description.as_str()),
            (last.as_str(), last.as_str())
        );
        assert_eq!(held.created_at, Some(19));
    }
}

#[test]
fn a_realm_removed_while_it_is_changed_stays_removed() {
    let life = lifecycle();
    for round in 0..300 {
        let id = format!("r{round}");
        life.create(&id, &id, "", "", &Map::new(), false).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                for _ in 0..200 {
                    let answer = life.update(
                        &id,
                        Some("x"),
                        None,
                        None,
                        None,
                        false,
                        None,
                    );
                    if answer.is_err() {
                        break;
                    }
                    life.set_created_at(&id, 1);
                }
            });
            s.spawn(|| life.remove(&id).unwrap());
        });
        assert!(life.registry().get(&id).is_none(), "{id} is defined again");
    }
}

/// The stored overrides applied while another thread sets and resets some:
/// what was written here stands, what was not is the store's.
#[test]
fn stored_settings_applied_undo_no_write_made_here() {
    let settings = Settings::new(json!({}), HashMap::new());
    let mut base = Map::new();
    base.insert(ORG.to_string(), json!("stored"));
    base.insert(URL.to_string(), json!("https://stored.example"));
    assert!(settings
        .apply_persisted_overrides(&base, &Map::new())
        .is_empty());
    for round in 0..200 {
        let mut saved = base.clone();
        saved.insert(NAME.to_string(), json!(format!("{round}")));
        std::thread::scope(|s| {
            s.spawn(|| {
                for i in 0..40 {
                    let v = json!(format!("{round}.{i}"));
                    settings.set_override(ORG, v).unwrap();
                }
                settings.reset_override(URL).unwrap();
            });
            for _ in 0..10 {
                settings.apply_persisted_overrides(&saved, &base);
            }
        });
        let held = settings.runtime_overrides();
        assert_eq!(held[ORG], json!(format!("{round}.39")));
        assert!(!held.contains_key(URL), "a reset made here stands");
        assert_eq!(held[NAME], json!(format!("{round}")));
        // The store agrees again.
        let url = json!("https://stored.example");
        settings.set_override(URL, url).unwrap();
        base = settings.runtime_overrides();
    }
    // Reset by another node, and one refused left as it is in force.
    let mut saved = base.clone();
    saved.shift_remove(NAME);
    saved.insert(ORG.to_string(), json!("a\u{0}b"));
    let refused = settings.apply_persisted_overrides(&saved, &base);
    let held = settings.runtime_overrides();
    assert!(!held.contains_key(NAME));
    assert_eq!(refused, [ORG]);
    assert_eq!(held[ORG], json!("199.39"));
}
