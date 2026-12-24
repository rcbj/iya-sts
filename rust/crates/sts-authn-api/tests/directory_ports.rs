// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The live directory as the sign-in, the session and the `/admin-api` gate
//! ask it: a person is found by their SUBJECT as well as by a name they
//! answer to (`locateEntry()`), so a disabled person's session and token —
//! which name them by `urn:uuid:<entryUUID>` — are refused (#2865).

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use sts_authn::ports::AccountLock;
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_credentials::ports::CredentialDirectory;
use sts_store::model::StoredEntry;
use sts_store::persistence::{MemoryDirectory, Persistence, StoreMode};

const DORA: &str = "0b6f6c1e-8c55-4b8a-9b2e-3d1f0d5c2a11";

fn ports() -> DirectoryPorts {
    ports_in("development")
}

fn ports_in(mode: &str) -> DirectoryPorts {
    let settings = Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory" },
                "mode": mode }),
        HashMap::new(),
    ));
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let life =
        RealmLifecycle::new(registry.clone(), settings.clone(), mode.clone());
    let directory = Arc::new(MemoryDirectory::default());
    let persistence = Persistence::new(
        StoreMode::Memory,
        None,
        settings.clone(),
        life,
        directory.clone(),
    );
    DirectoryPorts {
        index: sts_directory::LiveIndex::new(directory.clone()),
        directory,
        persistence,
        registry,
        settings,
        mode,
    }
}

fn person(p: &DirectoryPorts, uid: &str, more: &[(&str, &str)]) {
    let base = p.registry.base_dn_of(&p.registry.default_realm());
    let mut e = StoredEntry {
        dn: format!("uid={uid},ou=users,{base}"),
        ..StoredEntry::default()
    };
    e.attributes.insert("uid".into(), vec![uid.into()]);
    for (k, v) in more {
        e.attributes.insert(k.to_string(), vec![v.to_string()]);
    }
    p.directory.put("default", e);
}

#[test]
fn a_disabled_person_is_found_by_every_name_a_door_holds() {
    let p = ports();
    person(
        &p,
        "dora",
        &[
            ("entryuuid", DORA),
            ("stspseudonym", "dee"),
            ("pwdaccountlockedtime", "000001010000Z"),
        ],
    );
    person(&p, "emil", &[]);
    let subject = format!("urn:uuid:{DORA}");
    for who in ["dora", "DORA", "dee", "dora@EXAMPLE.COM", subject.as_str()] {
        assert_eq!(
            p.disabled_state(who),
            AccountLock::Disabled,
            "{who} is a disabled person's name"
        );
    }
    assert!(p.read_account_disabled(&subject).unwrap());
    for who in ["emil", "nobody", "", "anonymous"] {
        assert_eq!(p.disabled_state(who), AccountLock::Enabled);
    }
}

/// An address nobody holds is its local part's person where no password is
/// checked, and nobody where one is; a name somebody holds whole, and one a
/// relationship made, are nobody else's in either.
#[test]
fn an_address_nobody_holds_is_folded_only_where_no_password_is_checked() {
    use sts_authn::ports::People;
    const EMIL: &str = "0b6f6c1e-8c55-4b8a-9b2e-3d1f0d5c2a12";
    for mode in ["development", "product"] {
        let p = ports_in(mode);
        let held = [("entryuuid", DORA), ("stspseudonym", "emil@a.example")];
        person(&p, "dora", &held);
        person(&p, "emil", &[("entryuuid", EMIL)]);
        person(&p, "rel~emil", &[]);
        let named = |typed: &str| p.user_for(typed)["username"].clone();
        assert_eq!(named("emil@a.example"), "dora", "{mode}");
        assert_eq!(named("rel~emil@b.example"), "rel~emil@b.example");
        let folded = mode == "development";
        let who = if folded { "emil" } else { "emil@b.example" };
        assert_eq!(named("emil@b.example"), who, "{mode}");
        let sub = p.user_for("emil@b.example")["sub"].clone();
        assert_eq!(sub == format!("urn:uuid:{EMIL}"), folded, "{mode}");
        assert_eq!(p.user_for("nobody@b.example")["sub"], "", "{mode}");
    }
}

/// A hash upgraded at a sign-in is never put over a password set since the
/// old one verified, whichever of the two requests writes first.
#[test]
fn an_upgraded_hash_never_replaces_a_newer_password() {
    let p = ports();
    person(&p, "dora", &[("userpassword", "old")]);
    assert_eq!(p.replace_password("dora", "old", "new"), Ok(Some(true)));
    assert_eq!(p.replace_password("dora", "old", "late"), Ok(None));
    assert_eq!(p.read_password("dora"), Ok(Some("new".to_string())));
    assert_eq!(p.replace_password("nobody", "", "x"), Ok(Some(false)));
    for n in 0..200 {
        let seen = format!("hash-{n}");
        p.write_password("dora", &seen, None).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| p.write_password("dora", "changed", None).unwrap());
            s.spawn(|| p.replace_password("dora", &seen, "upgraded").unwrap());
        });
        assert_eq!(p.read_password("dora"), Ok(Some("changed".to_string())));
    }
}
