// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PASSKEY OR PASSWORD POLICY COSTS TO READ DOES NOT GROW WITH THE
//! NUMBER OF PEOPLE (#444): both are asked for at every ceremony, and a
//! walk of the realm for them was the dearest part of a request.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use sts_authn_api::passkey_wiring::PasskeyProfiles;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::settings::Settings;
use sts_policy::ports::{Container, PolicyDirectory};
use sts_store::model::StoredEntry;
use sts_store::persistence::MemoryDirectory;

const SMALL: usize = 1_000;
const LARGE: usize = 20_000;

fn profiles(people: usize) -> PasskeyProfiles {
    let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let directory = Arc::new(MemoryDirectory::default());
    let base = registry.base_dn_of(&registry.default_realm());
    let put = |rdn: &str, ou: &str| {
        let (name, value) = rdn.split_once('=').unwrap();
        let mut entry = StoredEntry {
            dn: format!("{rdn},ou={ou},{base}"),
            ..StoredEntry::default()
        };
        entry.attributes.insert(name.into(), vec![value.into()]);
        directory.put("default", entry);
    };
    for n in 0..people {
        put(&format!("uid=p{n}"), "users");
    }
    for name in ["staff", "default"] {
        put(&format!("cn={name}"), "passkeyPolicies");
        put(&format!("cn={name}"), "passwordPolicies");
    }
    PasskeyProfiles {
        index: sts_directory::LiveIndex::new(directory.clone()),
        directory,
        registry,
        settings,
        mode,
    }
}

fn names(p: &PasskeyProfiles, container: Container) -> Vec<String> {
    let held = p.entries("default", container).unwrap();
    held.into_iter().map(|one| one.name).collect()
}

/// The median of what one read takes, in nanoseconds.
fn cost(people: usize) -> u128 {
    let p = profiles(people);
    for container in [Container::Passkey, Container::Password] {
        assert_eq!(names(&p, container), ["default", "staff"]);
    }
    let mut taken: Vec<u128> = (0..101)
        .map(|_| {
            let at = Instant::now();
            black_box(p.entries("default", Container::Passkey));
            at.elapsed().as_nanos()
        })
        .collect();
    taken.sort_unstable();
    taken[taken.len() / 2]
}

#[test]
fn a_policy_read_costs_the_same_however_many_people_there_are() {
    let (small, large) = (cost(SMALL), cost(LARGE));
    println!("policy read: {small} ns at {SMALL}, {large} ns at {LARGE}");
    // Twenty times the people. A walk is about twenty times the time.
    assert!(large < small * 5 + 20_000, "{small} ns, then {large} ns");
}
