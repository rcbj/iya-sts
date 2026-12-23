// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT ONE CREATE COSTS AS THE DIRECTORY GROWS (#444, phase 2b): the
//! steps of `POST /admin-api/users/create` that read the directory — the
//! copy brought up to date, the writer's clash check and put, the write
//! back, the lookups a password set in the same act makes over the live
//! directory, and the new person's groups — timed at two sizes. A create
//! must not cost the directory's size: at ten times the people it may not
//! cost three times as much.
//!
//! The store's own flush is not here; it is `sts-store`'s.
//!
//! And, over the same directory, who holds a console role.

#![allow(clippy::unwrap_used)] // tests

use std::collections::HashMap;
use std::time::Instant;

use rp::PersonWriter as _;
use sts_authn::ports::People as _;
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::realm::SettingsEnvironment;
use sts_credentials::ports::CredentialDirectory as _;
use sts_store::model::StoredEntry;
use sts_store::persistence::{LiveDirectory as _, StoreMode};

use super::*;

const TIMED: usize = 60;

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn entry(dn: String, pairs: &[(&str, Vec<String>)]) -> StoredEntry {
    let mut e = StoredEntry {
        dn,
        ..StoredEntry::default()
    };
    for (k, v) in pairs {
        e.attributes.insert(k.to_string(), v.clone());
    }
    e
}

/// The management API's directory over a live one holding `rows`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn directory(
    settings: Arc<Settings>,
    rows: Vec<StoredEntry>,
) -> (Arc<LiveDir>, Arc<Mode>) {
    let mode = Mode::shared(settings.clone());
    let registry = Arc::new(RealmRegistry::new(Arc::new(
        SettingsEnvironment::new(settings.clone(), Vec::new()),
    )));
    let life =
        RealmLifecycle::new(registry.clone(), settings.clone(), mode.clone());
    let live = Arc::new(MemoryDirectory::default());
    let persistence = Persistence::new(
        StoreMode::Memory,
        None,
        settings.clone(),
        life.clone(),
        live.clone(),
    );
    live.replace_realm("default", rows);
    let base = registry.base_dn_of(&registry.default_realm());
    let tree = Arc::new(sts_directory::shared::SharedDirectory::from(
        Directory::new(&base),
    ));
    let devices = crate::devices::Register::declare(crate::devices::Parts {
        settings: settings.clone(),
        mode: mode.clone(),
        registry: registry.clone(),
        lifecycle: life,
        handles: Arc::default(),
        live: live.clone(),
        index: sts_directory::LiveIndex::new(live.clone()),
        audit: Arc::new(sts_audit::AuditLog::new(
            sts_audit::AuditPorts::local(settings.clone()),
        )),
        signals: crate::account_events::Signals::default(),
    });
    let dir =
        LiveDir::new(settings, registry, live, persistence, tree, devices);
    (dir, mode)
}

// ---- WHO HOLDS A CONSOLE ROLE (#1622, #2970) ------------------------------

/// A realm whose `ADMINS` and Security Administrator's groups list `dora`,
/// and an `eve` whose own `memberOf` claims every role group.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn roster() -> (Arc<LiveDir>, RosterRoles) {
    let settings = Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory" } }),
        HashMap::new(),
    ));
    let (dir, mode) = directory(settings.clone(), Vec::new());
    let base = dir.with(|t| t.realms()[0].base.clone());
    let dn = |uid: &str| format!("uid={uid},ou=users,{base}");
    let groups: Vec<String> = sts_registers::roles::ROSTER_ROLES
        .iter()
        .map(|r| {
            let cn = settings.value_of(r.setting);
            format!("cn={},ou=groups,{base}", cn.as_str())
        })
        .collect();
    let mut rows = vec![
        entry(base.clone(), &[("dc", vec!["example".into()])]),
        entry(format!("ou=users,{base}"), &[("ou", vec!["users".into()])]),
        entry(
            format!("ou=groups,{base}"),
            &[("ou", vec!["groups".into()])],
        ),
        entry(dn("dora"), &[("uid", vec!["dora".into()])]),
        entry(
            dn("eve"),
            &[("uid", vec!["eve".into()]), ("memberof", groups.clone())],
        ),
    ];
    for group in &groups {
        let cn = group[3..].split(',').next().unwrap().to_string();
        rows.push(entry(
            group.clone(),
            &[("cn", vec![cn]), ("member", vec![dn("dora")])],
        ));
    }
    dir.copy.live.replace_realm("default", rows);
    dir.reload();
    let roles = RosterRoles {
        claims: Arc::new(crate::solo::LocalClaims::default()),
        dir: dir.clone(),
        settings: settings.clone(),
        mode: Arc::new(RegMode {
            mode,
            registry: dir.copy.registry.clone(),
        }),
        audit: Arc::new(sts_audit::AuditLog::new(
            sts_audit::AuditPorts::local(settings),
        )),
    };
    (dir, roles)
}

#[test]
fn a_member_of_on_the_persons_own_entry_holds_no_console_role() {
    let (_dir, roles) = roster();
    let dora = rp::RosterRoles::roles_of(&roles, "dora", "default");
    assert_eq!(dora["roles"], json!(["read", "write", "security"]));
    let eve = rp::RosterRoles::roles_of(&roles, "eve", "default");
    assert_eq!(eve["roles"], json!([]), "a memberOf granted a role: {eve}");
    let rows = roles.rbac("default").roster();
    assert!(
        rows.iter().all(|r| r["memberCount"] == json!(1)),
        "{rows:?}"
    );
}

// The roster's claim is waited for on the request's own thread.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_security_administrator_is_not_removed() {
    let (dir, roles) = roster();
    let rbac = roles.rbac("default");
    let last = rbac.revoke("dora", "security", "api", "dora");
    assert_eq!(
        last.code,
        Some(sts_core::errors::codes::STS_ADMIN_1135),
        "{:?}",
        last.answer
    );
    assert_eq!(rbac.grant("eve", "security", "api", "dora").code, None);
    // The grant is on the group, and the person's back link follows it.
    dir.with(|t| {
        let eve = t.existing_user_entry(0, "eve").unwrap();
        assert!(eve.values("memberof").iter().any(|v| v.starts_with("cn=")));
    });
    let now = rbac.revoke("dora", "security", "api", "eve");
    assert_eq!(now.answer["changed"], json!(true), "{:?}", now.answer);
}

/// The microseconds of the quickest create (a busy machine makes others slow,
/// and none quick) with `people` already there, a
/// tenth of them groups of ten.
fn create_micros(people: usize) -> u128 {
    let settings = Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory" },
                "ldap": { "maxEntries": 20_000 } }),
        HashMap::new(),
    ));
    let base =
        realm::base_dn_of_domain(settings.value_of("global.domain").as_str());
    let mut rows = Vec::new();
    for i in 0..people {
        rows.push(entry(
            format!("uid=load{i},ou=users,{base}"),
            &[
                ("uid", vec![format!("load{i}")]),
                ("cn", vec![format!("Load {i}")]),
                ("mail", vec![format!("load{i}@example.com")]),
                (
                    "entryuuid",
                    vec![format!("00000000-0000-4000-8000-{i:012}")],
                ),
            ],
        ));
    }
    for g in 0..people / 10 {
        rows.push(entry(
            format!("cn=group{g},ou=groups,{base}"),
            &[
                ("cn", vec![format!("group{g}")]),
                (
                    "member",
                    (0..10)
                        .map(|m| {
                            format!("uid=load{},ou=users,{base}", g * 10 + m)
                        })
                        .collect(),
                ),
            ],
        ));
    }
    let (dir, mode) = directory(settings.clone(), rows);
    let live = dir.copy.live.clone();
    let writer = PersonWriter {
        dir: dir.clone(),
        mode: mode.clone(),
        selected: super::register_tests::default_selected(),
    };
    let ports = DirectoryPorts {
        index: sts_directory::LiveIndex::new(live.clone()),
        directory: live,
        persistence: dir.persistence.clone(),
        registry: dir.copy.registry.clone(),
        settings,
        mode,
    };
    dir.reload();
    let mut times = Vec::new();
    for i in 0..TIMED + 5 {
        let name = format!("new{i}");
        let started = Instant::now();
        dir.reload();
        let made = writer.create_user(&name, &json!({}));
        assert_eq!(made.value["ok"], json!(true), "{:?}", made.value);
        assert!(ports.write_password(&name, "$x$", None).unwrap());
        let sub = ports.subject_for_name(&name);
        assert_eq!(ports.name_for_subject(&sub), name);
        dir.reload();
        assert_eq!(
            dir.with(|t| groups_of_user(t, 0, &name))["groups"],
            json!([])
        );
        // The first few warm the lazily read tables.
        if i >= 5 {
            times.push(started.elapsed().as_micros());
        }
    }
    times.into_iter().min().unwrap_or_default()
}

#[test]
fn a_create_does_not_cost_the_directorys_size() {
    let small = create_micros(500);
    let large = create_micros(5_000);
    println!("a create at 500 people: {small} us; at 5,000: {large} us");
    assert!(
        large < small.max(200) * 3,
        "a create at 5,000 people took {large} us, and {small} us at 500"
    );
}

// ---- WHO MAY CHANGE A PROTECTED FIELD (#2971) -----------------------------

/// The ownership register over the test's directory, as the runtime builds
/// it.
fn ownership_of(
    dir: &Arc<LiveDir>,
    settings: &Arc<Settings>,
) -> sts_registers::ownership::Ownership {
    let mode = Mode::shared(settings.clone());
    let apps = Arc::new(ApplicationRegistry::new(
        Some(dir.tree.clone()),
        Arc::new(sts_registers::applications::env::CoreEnv {
            settings: settings.clone(),
            mode: mode.clone(),
        }),
        Arc::new(sts_registers::applications::env::NoEffects),
    ));
    let clients: Arc<dyn Clients> =
        Arc::new(sts_oauth::clients::RegisterClients {
            registry: apps.clone(),
            now_s: Arc::new(|| 0),
            accepts_unregistered: Arc::new(|| false),
        });
    sts_registers::ownership::Ownership::new(
        sts_registers::ownership::OwnershipDeps {
            settings: Arc::new(RegSettings(settings.clone())),
            directory: Arc::new(owners::OwnerDir(dir.clone())),
            roles: Arc::new(sts_registers::roles::Roles::new(
                Some(Arc::new(RoleDir(dir.clone(), settings.clone()))),
                Arc::new(RegSettings(settings.clone())),
            )),
            applications: apps,
            service_accounts: crate::person_rules::register(
                dir, settings, &mode,
            ),
            scope_policy: Arc::new(owners::OwnerScopes {
                settings: settings.clone(),
                scopes: Arc::new(sts_oauth::scopes::ScopePolicy {
                    settings: settings.clone(),
                    mode,
                    clients,
                    credential_scopes: Vec::new(),
                }),
            }),
        },
    )
}

#[test]
fn an_owner_changes_the_members_of_what_they_own_and_nothing_else() {
    let (dir, roles) = roster();
    let base = dir.with(|t| t.realms()[0].base.clone());
    let dora = format!("uid=dora,ou=users,{base}");
    let role = |name: &str| {
        (
            format!("cn={name},ou=roles,{base}"),
            vec![
                ("objectclass".into(), vec!["top".into(), "stsRole".into()]),
                ("cn".into(), vec![name.to_string()]),
                ("rolename".into(), vec![name.to_string()]),
                ("owner".into(), vec![dora.clone()]),
            ],
        )
    };
    let security = roles.rbac("default").roster_for("security")["dn"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let mut tree = dir.tree.lock().unwrap();
        let mut put = |dn: &str, pairs: &[(String, Vec<String>)]| {
            tree.put_entry(0, dn, pairs, None, None).unwrap();
        };
        put(
            &format!("ou=roles,{base}"),
            &[("ou".into(), vec!["roles".into()])],
        );
        for name in ["editors", "SECURITY_ADMIN"] {
            let (dn, pairs) = role(name);
            put(&dn, &pairs);
        }
        for (cn, dn) in [
            ("choir", format!("cn=choir,ou=groups,{base}")),
            ("security", security.clone()),
        ] {
            put(
                &dn,
                &[
                    ("cn".into(), vec![cn.to_string()]),
                    ("member".into(), vec![dora.clone()]),
                    ("owner".into(), vec![dora.clone()]),
                ],
            );
        }
    }
    let settings = roles.settings.clone();
    let owns = ownership_of(&dir, &settings);
    let rbac = roles.rbac("default");
    let of = |who: &str, kind: &str, id: &str| {
        owner_grant(&owns, &rbac, who, kind, id)
    };
    let editors = role("editors").0;
    assert_eq!(
        of("dora", "role", "editors"),
        Some(Grant::new(&editors, ROLE_MEMBERS))
    );
    let choir = format!("cn=choir,ou=groups,{base}");
    assert_eq!(
        of("dora", "group", &choir),
        Some(Grant::new(&choir, GROUP_MEMBERS))
    );
    // Not theirs, and the two an owner never reaches.
    assert_eq!(of("eve", "role", "editors"), None);
    assert_eq!(of("eve", "group", &choir), None);
    assert_eq!(of("dora", "role", "SECURITY_ADMIN"), None);
    assert_eq!(of("dora", "group", &security), None);
    // A Security Administrator's reaches exactly those two.
    assert_eq!(
        security_grants(&owns, &rbac),
        [
            Grant::new(&role("SECURITY_ADMIN").0, ROLE_MEMBERS),
            Grant::new(&security, &["member"]),
        ]
    );
}

// ---- A DYNAMIC ROLE IS HELD BY NOBODY (#1072) -----------------------------

#[test]
fn a_dynamic_role_is_held_by_nobody_and_a_write_keeps_it_dynamic() {
    let (dir, seeded) = roster();
    let base = dir.with(|t| t.realms()[0].base.clone());
    let dn = format!("cn=on-call,ou=roles,{base}");
    let put = |mode: &str| {
        let pairs: Vec<(String, Vec<String>)> = [
            ("cn", "on-call"),
            ("rolename", "on-call"),
            ("rolememberuser", "dora"),
            ("rolememberapplication", "batch"),
            ("roleconferredby", "portal"),
            ("rolemembershipmode", mode),
            ("roleeligibilitypolicy", "on-call-policy"),
            ("roleselection", "required"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
        .collect();
        let mut tree = dir.tree.lock().unwrap();
        tree.put_entry(0, &dn, &pairs, None, None).unwrap();
    };
    let settings = seeded.settings.clone();
    let roles = sts_registers::roles::Roles::new(
        Some(Arc::new(RoleDir(dir.clone(), settings.clone()))),
        Arc::new(RegSettings(settings)),
    );
    let held = |name: &str, kind_application: bool| {
        roles.configured_roles_of(&sts_registers::roles::Who {
            kind_application,
            name: name.into(),
            authenticated: true,
            ids: true,
            ..Default::default()
        })
    };
    // The control: the same entry as a static role is held by all three.
    put("static");
    assert_eq!(held("dora", false), ["on-call"]);
    assert_eq!(held("batch", true), ["on-call"]);
    assert_eq!(roles.conferred_by("portal"), ["on-call"]);
    // An ldapmodify can leave members on a dynamic one. They hold nothing.
    put("dynamic-selectable");
    assert!(held("dora", false).is_empty(), "a member holds it");
    assert!(held("batch", true).is_empty(), "an application holds it");
    assert!(
        roles.conferred_by("portal").is_empty(),
        "a client confers it"
    );

    // A write that does not name the mode keeps it, and gives it no member.
    let record = |users: &[&str]| json!({ "description": "d", "users": users, "conferredBy": [] });
    assert_eq!(
        roles.write("on-call", &record(&["dora"])).code,
        Some(sts_core::errors::codes::STS_XACML_0304)
    );
    assert!(roles.write("on-call", &record(&[])).is_ok());
    let row = roles.read("on-call").unwrap();
    assert!(row.is_dynamic());
    assert_eq!(row.eligibility_policy, "on-call-policy");
    assert_eq!(row.selection, "required");
}

// ---- WHO MAY SAY WHO IS A SECURITY ADMINISTRATOR (#645) -------------------

/// The group writer takes a group by `cn` and by DN, so the group that
/// confers the role is recognised by either: a spelling must not turn a
/// Security Administrator's act into Admin Write's.
#[test]
fn the_security_group_is_recognised_however_it_is_named() {
    use sts_mgmt_api::security::{classify, SecurityReads as _};
    let (dir, roster) = roster();
    let apps = ApplicationRegistry::new(
        Some(dir.tree.clone()),
        Arc::new(sts_registers::applications::env::CoreEnv {
            settings: roster.settings.clone(),
            mode: roster.mode.mode.clone(),
        }),
        Arc::new(sts_registers::applications::env::NoEffects),
    );
    let reads = SecurityHooks {
        dir: &dir,
        roster: &roster,
        apps: &apps,
        realm: "default",
    };
    let group = roster.rbac("default").roster_for("security");
    let dn = group["dn"].as_str().unwrap();
    let cn = group["cn"].as_str().unwrap();
    let spaced = dn.replace(',', " , ").to_uppercase();
    for name in [cn, dn, &cn.to_uppercase(), &spaced] {
        assert!(reads.names_security_group(name), "{name}");
        let asked = |page: &str, action: &str, body: Json| {
            classify(
                &ConsoleOperation {
                    path: format!("/admin/{page}"),
                    action: action.into(),
                },
                &body,
                &reads,
            )
        };
        let joins = json!({ "group": name, "member": "eve" });
        assert!(asked("groups", "add-member", joins).is_some(), "{name}");
    }
    assert!(!reads.names_security_group("staff"));
    assert!(reads.holds_security("dora") && !reads.holds_security("eve"));
}
