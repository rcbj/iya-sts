// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The registers over the runtime's own directory (#444): what they say of
//! somebody who is deleted or renamed, how many entries a directory holds,
//! what a group write answers where a member names nothing, and what a
//! person this service invents is given.

#![allow(clippy::unwrap_used)] // tests

use rp::PersonWriter as _;
use sts_core::errors::{codes, ErrorCode};
use sts_directory::ports::{DirectoryAuthority, Roles as Held};
use sts_directory::{Operation, Request};
use sts_registers::cascade::Registers;
use sts_registers::persona::Persona;
use sts_registers::roles::Roles;

use super::create_cost::{directory, entry, roster};
use super::*;

/// Whoever is bound holds every console role.
struct Everyone;

impl DirectoryAuthority for Everyone {
    fn roles_of(&self, _key: &str, _realm: &str) -> Held {
        Held {
            read: true,
            write: true,
            security: true,
            ..Held::default()
        }
    }
}

/// A realm whose claim selection nobody changed.
#[tracing::instrument(level = "debug")]
pub(super) fn default_selected() -> crate::family_oid4vc::SelectedClaims {
    let (dir, _) = roster();
    let lifecycle = sts_core::realm_lifecycle::RealmLifecycle::new(
        dir.copy.registry.clone(),
        dir.settings.clone(),
        Mode::shared(dir.settings.clone()),
    );
    crate::family_oid4vc::SelectedClaims::new(
        &lifecycle,
        &sts_core::realm_store::StoreHandles::new(),
    )
}

struct Rows(Mutex<Vec<Json>>);

impl rp::Audit for Rows {
    fn audit(&self, row: &Json) {
        self.0.lock().unwrap().push(row.clone());
    }
    fn record(&self, row: &Json) {
        self.audit(row);
    }
    fn failure(&self, _code: ErrorCode, row: &Json) {
        self.audit(row);
    }
}

/// The two registers over the directory `roster()` makes, with a role of
/// everybody it knows, one of an application's own, and an application.
fn registers() -> (Arc<LiveDir>, Registers, Arc<Rows>) {
    let (dir, _) = roster();
    let settings = dir.settings.clone();
    let mode = Mode::shared(settings.clone());
    let base = dir.with(|t| t.realms()[0].base.clone());
    for ou in ["roles", "applications"] {
        dir.tree
            .lock()
            .unwrap()
            .put_entry(
                0,
                &format!("ou={ou},{base}"),
                &[("ou".into(), vec![ou.into()])],
                None,
                None,
            )
            .unwrap();
    }
    let apps = Arc::new(ApplicationRegistry::new(
        Some(dir.tree.clone()),
        Arc::new(sts_registers::applications::env::CoreEnv {
            settings: settings.clone(),
            mode,
        }),
        Arc::new(sts_registers::applications::env::NoEffects),
    ));
    let roles = Arc::new(Roles::new(
        Some(Arc::new(RoleDir(dir.clone(), settings.clone()))),
        Arc::new(RegSettings(settings)),
    ));
    let rows = Arc::new(Rows(Mutex::default()));
    assert!(apps.write_application(
        "c-one",
        &[
            ("appIdentifier".into(), vec!["c-one".into()]),
            ("appOwner".into(), vec![person(&base, "eve")]),
        ],
        &[],
    ));
    for (name, record) in [
        (
            "readers",
            json!({ "description": "Reads", "users": ["Eve", "dora"],
                "groups": ["staff"], "applications": ["C-ONE", "c-two"],
                "conferredBy": ["c-one"], "permissions": ["thing:read"],
                "owners": [person(&base, "eve"), person(&base, "dora")],
                "ownerProtected": true }),
        ),
        (
            "local@c-one",
            json!({ "application": "c-one", "users": ["dora"] }),
        ),
    ] {
        let made = roles.write(name, &record);
        assert!(made.is_ok(), "{:?}", made.answer);
    }
    let registers = Registers {
        roles,
        applications: apps,
        audit: rows.clone(),
        forgetters: Default::default(),
    };
    (dir, registers, rows)
}

fn person(base: &str, name: &str) -> String {
    format!("uid={name},ou=users,{base}")
}

/// Whoever is bound to the directory may write it.
fn everyone_may(dir: &LiveDir) {
    let mut tree = dir.tree.lock().unwrap();
    let base = tree.realms()[0].base.clone();
    let held = std::mem::replace(&mut *tree, Directory::new(&base));
    *tree = held.with_authority(Arc::new(Everyone));
}

fn owners_of(registers: &Registers) -> Json {
    let entry = registers.applications.read_application("c-one").unwrap();
    json!(entry.attributes.get("appOwner"))
}

#[test]
fn a_person_gone_or_renamed_is_so_in_both_registers() {
    let (dir, registers, rows) = registers();
    let base = dir.with(|t| t.realms()[0].base.clone());
    everyone_may(&dir);
    let act = |dn: String, operation: Operation| {
        let done = registers.act(&dir.tree, &dir.copy.registry, |tree| {
            tree.perform(&Request {
                dn,
                bound_dn: person(&base, "dora"),
                encrypted: true,
                operation,
            })
        });
        assert_eq!(done.error, None);
    };
    act(
        person(&base, "eve"),
        Operation::ModifyDn {
            new_rdn: "uid=opal".into(),
            new_superior: String::new(),
            delete_old_rdn: true,
        },
    );
    let row = registers.roles.read("readers").unwrap();
    assert_eq!(row.users, ["opal", "dora"]);
    assert_eq!(row.owners, [person(&base, "opal"), person(&base, "dora")]);
    assert_eq!(owners_of(&registers), json!([person(&base, "opal")]));
    assert!(rows.0.lock().unwrap().is_empty(), "a rename is no row");

    act(person(&base, "opal"), Operation::Delete);
    let row = registers.roles.read("readers").unwrap();
    assert_eq!(row.users, ["dora"]);
    assert_eq!(row.owners, [person(&base, "dora")]);
    // Everything the act does not name is as it was.
    assert_eq!(row.groups, ["staff"]);
    assert_eq!(row.applications, ["C-ONE", "c-two"]);
    assert_eq!(row.conferred_by, ["c-one"]);
    assert_eq!(row.permissions, ["thing:read"]);
    assert_eq!(row.description, "Reads");
    assert!(row.owner_protected);
    assert_eq!(owners_of(&registers), Json::Null);
    let written: Vec<(String, String)> = rows
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|r| {
            let at = |k: &str| r[k].as_str().unwrap().to_string();
            (at("action"), at("target"))
        })
        .collect();
    assert_eq!(
        written,
        [
            ("roles.remove-owner".into(), "readers".into()),
            ("application.remove-owner".into(), "c-one".into()),
        ]
    );
}

#[test]
fn an_application_gone_leaves_no_role_behind() {
    let (_dir, registers, rows) = registers();
    registers.application_gone("C-One", "a test");
    assert!(registers.roles.read("local@c-one").is_none());
    let row = registers.roles.read("readers").unwrap();
    assert_eq!(row.applications, ["c-two"]);
    assert!(row.conferred_by.is_empty());
    let actions: Vec<Json> = rows
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|r| r["action"].clone())
        .collect();
    assert_eq!(actions, [json!("roles.delete"), json!("roles.unconfer")]);
}

/// The registers' writes are the service's own: a door's principal who may
/// not change a role's members is not asked (#2971).
#[test]
fn a_consequence_is_not_the_callers_change() {
    let (_dir, registers, _rows) = registers();
    let _joe =
        sts_directory::ProtectedFields::enter(sts_directory::WritePrincipal {
            who: "joe".into(),
            ..Default::default()
        });
    assert_eq!(registers.roles.forget_member("users", "eve"), ["readers"]);
    assert_eq!(registers.roles.forget_member("users", "eve"), [""; 0]);
    assert_eq!(registers.roles.forget_member("nothing", "dora"), [""; 0]);
}

fn capped(max: i64) -> Arc<Settings> {
    Arc::new(Settings::new(
        json!({ "persistence": { "mode": "memory" },
                "ldap": { "maxEntries": max } }),
        crate::test_environment::dials_nobody(),
    ))
}

#[test]
fn a_full_directory_takes_nobody() {
    let settings = capped(3);
    let base =
        realm::base_dn_of_domain(settings.value_of("global.domain").as_str());
    let rows = vec![
        entry(base.clone(), &[]),
        entry(format!("ou=users,{base}"), &[]),
    ];
    let (dir, mode) = directory(settings, rows);
    dir.reload();
    let writer = PersonWriter {
        dir: dir.clone(),
        mode,
        selected: default_selected(),
    };
    let made = writer.create_user("rae", &json!({}));
    assert_eq!(made.value["ok"], json!(true), "{:?}", made.value);
    let refused = writer.create_user("sol", &json!({}));
    assert_eq!(refused.code, Some(codes::STS_LDAP_0007));
    assert_eq!(
        refused.value["errors"],
        json!(["This directory holds its maximum of 3 entries."])
    );
    // Somebody already here is said to be here, not turned away as full.
    let clash = writer.create_user("rae", &json!({}));
    assert_eq!(clash.code, Some(codes::STS_LDAP_0005));
}

#[test]
fn a_new_person_is_given_the_claims_the_realm_selected() {
    let settings = capped(100);
    let base =
        realm::base_dn_of_domain(settings.value_of("global.domain").as_str());
    let rows = vec![
        entry(base.clone(), &[]),
        entry(format!("ou=users,{base}"), &[]),
    ];
    let (dir, mode) = directory(settings, rows);
    dir.reload();
    let writer = PersonWriter {
        dir: dir.clone(),
        mode,
        selected: default_selected(),
    };
    let made = |name: &str| {
        let done = writer.create_user(name, &json!({}));
        assert!(done.code.is_none(), "{:?}", done.value);
        dir.with(|t| {
            let entry = t.get(0, &person(&base, name)).unwrap();
            ["schacdateofbirth", "departmentnumber"]
                .map(|one| !entry.values(one).is_empty())
        })
    };
    assert_eq!(made("rae"), [true, false]);
    writer.selected.choose(&["departmentNumber"]);
    assert_eq!(made("sol"), [false, true]);
}

#[test]
fn a_member_that_names_nothing_is_said() {
    let (dir, _) = roster();
    let base = dir.with(|t| t.realms()[0].base.clone());
    let nobody = person(&base, "nobody");
    let answer = groups::write_group_json(
        &dir,
        &dir.settings,
        "default",
        &format!("cn=staff,ou=groups,{base}"),
        &json!({ "cn": ["staff"], "member": [person(&base, "eve"), nobody] }),
        "scim",
    );
    assert_eq!(answer["reason"], json!("danglingMember"));
    assert_eq!(answer["members"], json!([nobody]));
}

#[test]
fn an_invented_person_has_an_address() {
    let settings = capped(100);
    let base =
        realm::base_dn_of_domain(settings.value_of("global.domain").as_str());
    let users = format!("ou=users,{base}");
    let typed = entry(
        format!("uid=pat,{users}"),
        &[("uid", vec!["pat".into()]), ("l", vec!["Lund".into()])],
    );
    let (dir, mode) = directory(settings.clone(), vec![typed]);
    let live = dir.copy.live.clone();
    let funnel = crate::identity_funnel::IdentityFunnel {
        index: sts_directory::LiveIndex::new(live.clone()),
        live,
        persistence: dir.persistence.clone(),
        registry: dir.copy.registry.clone(),
        review: crate::account_review::tests::review_of(
            &settings,
            &dir.copy.registry,
            &dir.copy.live,
        ),
        settings,
        mode,
        selected: default_selected(),
        inner: None,
    };
    let signs_in = |name: &str| {
        let record = json!({ "presented": name, "event": "authentication",
                             "protocol": "OAuth 2.0" });
        funnel.observe(&record).unwrap()
    };
    let quin = signs_in("quin");
    let drawn = Persona::for_name("quin");
    for (attribute, member) in [
        ("street", "street"),
        ("l", "locality"),
        ("st", "region"),
        ("postalcode", "postalCode"),
        ("c", "country"),
        ("schacdateofbirth", "birth"),
        ("schaccountryofcitizenship", "country"),
        ("mail", "email"),
    ] {
        assert_eq!(
            quin.first(attribute),
            drawn[member].as_str(),
            "{attribute}"
        );
    }
    // Somebody already here is given what they lack and keeps the rest.
    let pat = signs_in("pat");
    assert_eq!(pat.values("l"), ["Lund"]);
    assert_eq!(pat.first("st"), Persona::for_name("pat")["region"].as_str());
}

/// A door that writes the directory itself, and so would settle nothing or
/// settle it under the lock, is told at its first delete.
#[test]
#[should_panic(expected = "is written in Directory::act")]
fn a_door_cannot_go_round_the_registers() {
    let (dir, _registers, _rows) = registers();
    everyone_may(&dir);
    let base = dir.with(|t| t.realms()[0].base.clone());
    let _done = dir.tree.lock().unwrap().perform(&Request {
        dn: person(&base, "eve"),
        bound_dn: person(&base, "dora"),
        encrypted: true,
        operation: Operation::Delete,
    });
}

/// A delete and what the roles owe it are stored together or not at all: a
/// process that stops between the two has stored neither.
#[tokio::test]
async fn a_delete_and_its_roles_are_one_change() {
    let dir = std::env::temp_dir()
        .join(format!("sts-register-unit-{}", std::process::id()));
    let start = || async {
        let settings = Settings::new(
            json!({ "persistence": { "mode": "ldif", "dataDir": dir,
                                     "atomicUnits": true } }),
            crate::test_environment::dials_nobody(),
        );
        let stack = crate::stack::Stack::build(Arc::new(settings)).unwrap();
        stack.start().await.unwrap();
        stack.admin.dir.reload();
        everyone_may(&stack.admin.dir);
        stack
    };
    type Seen = (bool, Vec<String>, Vec<String>);
    let seen = |stack: &crate::stack::Stack| -> Seen {
        let role = stack.admin.registers.roles.read("readers").unwrap();
        let there = stack
            .admin
            .dir
            .with(|t| t.existing_user_entry(0, "alice").is_some());
        (there, role.users, role.owners)
    };
    let delete = |stack: &crate::stack::Stack| {
        let _turn = stack.admin.a_turn();
        let base = stack.admin.dir.with(|t| t.realms()[0].base.clone());
        let done = stack.admin.act(|tree| {
            tree.perform(&Request {
                dn: person(&base, "alice"),
                bound_dn: person(&base, "bob"),
                encrypted: true,
                operation: Operation::Delete,
            })
        });
        assert_eq!(done.error, None);
        assert_eq!(seen(stack), (false, vec!["bob".into()], vec![]));
    };

    let first = start().await;
    assert!(first.units.on());
    let base = first.admin.dir.with(|t| t.realms()[0].base.clone());
    let made = first.units.run(
        "a role",
        async {
            let _turn = first.admin.a_turn();
            let made = first.admin.registers.roles.write(
                "readers",
                &json!({ "users": ["alice", "bob"],
                         "owners": [person(&base, "alice")] }),
            );
            assert!(made.is_ok(), "{:?}", made.answer);
            first.admin.dir.write_back();
        },
        |_| true,
    );
    assert!(matches!(made.await, sts_core::unit::Ended::Committed(())));
    // What a unit committed is in a copy once it is read again.
    first.admin.dir.reload();
    let before = seen(&first);
    assert!(before.0);
    // The process stops with the act done and its unit not ended.
    let stopped = first.units.run(
        "a delete",
        async {
            delete(&first);
            std::future::pending::<()>().await
        },
        |_| true,
    );
    let long = std::time::Duration::from_millis(100);
    assert!(tokio::time::timeout(long, stopped).await.is_err());
    first.admin.dir.reload();
    assert_eq!(seen(&first), before, "neither is shown");
    first.stop().await;

    let second = start().await;
    assert_eq!(seen(&second), before, "neither was stored");
    let ended = second
        .units
        .run("a delete", async { delete(&second) }, |_| true)
        .await;
    assert!(matches!(ended, sts_core::unit::Ended::Committed(())));
    second.stop().await;

    let third = start().await;
    assert_eq!(seen(&third), (false, vec!["bob".into()], vec![]));
    third.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `ldap.back-link-repair`: a realm's first run drops what a person wrote
/// into their own `memberOf` and says so in the audit log, and the next one
/// finds nothing to do.
#[tokio::test]
async fn the_first_repair_drops_and_records_a_self_written_membership() {
    let dir = std::env::temp_dir()
        .join(format!("sts-back-links-{}", std::process::id()));
    let settings = Settings::new(
        // The scheduler's own run would record the same values beside these.
        json!({ "persistence": { "mode": "ldif", "dataDir": dir,
                                 "atomicUnits": true },
                "scheduler": { "enabled": false } }),
        crate::test_environment::dials_nobody(),
    );
    let stack = crate::stack::Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    stack.admin.dir.reload();
    let base = stack.admin.dir.with(|t| t.realms()[0].base.clone());
    let kept = entry(
        person(&base, "kept"),
        &[
            ("objectclass", vec!["inetOrgPerson".into()]),
            ("uid", vec!["kept".into()]),
            ("memberof", vec![format!("cn=ADMIN_WRITE,ou=groups,{base}")]),
        ],
    );
    stack.directory.put("default", kept);
    // A directory older than the scheme: the one seeded here is not.
    let mut root = stack
        .admin
        .dir
        .with(|t| t.get(0, &base.to_lowercase()).cloned())
        .unwrap();
    let version = root.attributes.shift_remove("stsbacklinkversion");
    assert_eq!(version, Some(vec!["1".to_string()]));
    stack.directory.put("default", root);
    let repair = stack.back_links.clone();
    let rows = || {
        let dropped =
            |r: &sts_audit::AuditRow| r.action == "directory.memberof-dropped";
        stack.audit.list().into_iter().filter(dropped).count()
    };
    let lost = repair.run("default", &|| false).await;
    assert!(lost.is_err(), "a run that lost its claim: {lost:?}");
    let held = || {
        stack.admin.dir.reload();
        stack.admin.dir.with(|t| {
            let e = t.existing_user_entry(0, "kept").unwrap();
            e.values("memberof").to_vec()
        })
    };
    let unrecorded = || {
        let store = stack.handles.handle_for(back_links::HANDLE).unwrap();
        store.access.dump("default").len()
    };
    // One that ends once the page that drops it is stored, and before its
    // row: the value is gone, and what it was is kept with the page.
    let stops = repair.run("default", &|| held().len() == 1).await;
    assert!(stops.is_err(), "{stops:?}");
    assert_eq!((held().len(), rows(), unrecorded()), (0, 0, 1));
    // The next run finds no such value in the directory, and names it.
    let first = repair.run("default", &|| true).await.unwrap();
    assert_eq!((&first["dropped"], rows()), (&json!(1), 1), "{first}");
    assert_eq!((held().len(), unrecorded()), (0, 0));
    let second = repair.run("default", &|| true).await.unwrap();
    assert_eq!(second["entriesChanged"], json!(0), "{second}");
    assert_eq!(rows(), 1);
    assert!(repair.run("nowhere", &|| true).await.is_err());
    stack.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
