// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a start makes in a store with nothing in it, and what it leaves
//! alone in one that has (#444).

#![allow(clippy::unwrap_used)] // tests

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::Claim;
use sts_core::settings::Settings;
use sts_directory::Entry;

use super::*;
use crate::stack::Stack;

/// A directory of this test's own, gone with it.
pub(crate) struct Scratch(pub PathBuf);

impl Scratch {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(what: &str) -> Scratch {
        let name = format!("sts-first-start-{what}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            eprintln!("{}: {e}", self.0.display());
        }
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn started(operator: Json) -> Stack {
    started_in(operator, crate::test_environment::dials_nobody()).await
}

/// The same in an environment of the test's own, for one that gives the
/// service a peer to dial.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn started_in(
    operator: Json,
    env: std::collections::HashMap<String, String>,
) -> Stack {
    let settings = Settings::new(operator, env);
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    stack.admin.dir.reload();
    stack
}

/// A product service whose store is files under `dir`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn product(dir: &Path) -> Json {
    let kek = dir.join("kek");
    if !kek.exists() {
        let text = sts_crypto::random::random_token(Some(256)).unwrap();
        std::fs::write(&kek, text).unwrap();
        let own = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&kek, own).unwrap();
    }
    json!({
        "mode": "product",
        "secrets": { "allowLocalSecrets": true },
        "global": { "publicBaseUrl": "https://sts.example.org" },
        "persistence": { "mode": "ldif", "dataDir": dir.join("data") },
        "keys": { "kekFile": kek },
    })
}

fn entry(stack: &Stack, id: &str, dn: &str) -> Option<Entry> {
    stack.admin.dir.with(|t| {
        let r = LiveDir::realm_index(t, id)?;
        let dn = format!("{dn},{}", t.realms()[r].base);
        t.get(r, &dn).cloned()
    })
}

/// The bootstrap administrator's name and the groups that list them.
fn administrator(stack: &Stack, id: &str) -> (Entry, Vec<String>) {
    stack.admin.dir.with(|t| {
        let r = LiveDir::realm_index(t, id).unwrap();
        let found: Vec<&Entry> = t.realms()[r]
            .entries
            .values()
            .filter(|e| e.first("stsbootstrapadministrator") == Some("TRUE"))
            .collect();
        assert_eq!(found.len(), 1);
        let name = found[0].first("uid").unwrap();
        let mut groups: Vec<String> = t
            .groups_of_person(r, name)
            .groups
            .iter()
            .map(|g| g.cn.clone())
            .collect();
        groups.sort();
        (found[0].clone(), groups)
    })
}

fn roster_groups(stack: &Stack, roles: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = roles
        .iter()
        .map(|role| {
            let key = format!("admin.{role}Group");
            stack.settings.value_of(&key).as_str().to_string()
        })
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn an_empty_store_is_given_this_services_own_entries() {
    let stack = started(json!({
        "persistence": { "mode": "memory" },
        "debugger": { "publicBaseUrl": "https://debugger.example.org/" },
        "adminApi": { "clientSecret": "a secret of this test" },
    }))
    .await;
    for dn in [
        "ou=users",
        "ou=applications",
        "ou=trustAnchors",
        "uid=alice,ou=users",
        "cn=report-users,ou=groups",
    ] {
        assert!(entry(&stack, "default", dn).is_some(), "{dn}");
    }
    let app = |id: &str| {
        entry(&stack, "default", &format!("cn={id},ou=applications"))
            .unwrap_or_else(|| panic!("{id}"))
    };
    let base = format!(
        "{}://localhost:{}",
        if stack.settings.value_of("global.https").as_bool() {
            "https"
        } else {
            "http"
        },
        stack.settings.value_of("global.port").as_int()
    );
    assert_eq!(
        app("sts-admin-console").values("oauthredirecturi"),
        [format!("{base}/admin/callback")]
    );
    assert_eq!(
        app("sts-debugger-ui").values("oauthredirecturi"),
        ["https://debugger.example.org/_sts/callback"]
    );
    // The directory is this realm's: the registry reads the ambient one.
    let apps = &stack.admin.first.builder.apps;
    let client = apps.load("sts-api-client").record;
    let secret = apps.primary_client_secret_of(&client.fields, None).unwrap();
    assert_eq!(secret.secret, "a secret of this test");
    let (who, groups) = administrator(&stack, "default");
    assert_eq!(who.first("uid"), Some("admin"));
    assert_eq!(who.first("pwdreset"), Some("TRUE"));
    assert_eq!(who.first("userpassword"), None, "development checks none");
    let all = roster_groups(&stack, &["read", "write", "security"]);
    assert_eq!(groups, all);
    stack.stop().await;
}

#[tokio::test]
async fn a_product_realm_is_opened_once_and_then_left_alone() {
    let scratch = Scratch::new("product");
    let operator = product(&scratch.0);
    let file = scratch.0.join("data/bootstrap-admin-password");

    let first = started(operator.clone()).await;
    assert!(entry(&first, "default", "uid=alice,ou=users").is_none());
    let (who, groups) = administrator(&first, "default");
    let name = who.first("uid").unwrap().to_string();
    assert!(name.starts_with("admin-") && name.len() == 22, "{name}");
    assert_eq!(who.first("pwdreset"), Some("TRUE"));
    let all = roster_groups(&first, &["read", "write", "security"]);
    assert_eq!(groups, all);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = std::fs::read_to_string(&file).unwrap();
    let (of, password) = text.trim_end().split_once(':').unwrap();
    assert_eq!(of, name);
    let held = who.first("userpassword").unwrap();
    assert!(sts_crypto::secrets::verify_secret(password, held));
    let console =
        entry(&first, "default", "cn=sts-admin-console,ou=applications")
            .unwrap();
    assert_eq!(
        console.values("oauthredirecturi"),
        ["https://sts.example.org/admin/callback"]
    );
    // Nobody deletes the account, whatever its name.
    first
        .admin
        .dir
        .with(|t| assert!(t.is_bootstrap_administrator(0, &who)));
    // Somebody deletes one of them.
    let gone = "cn=sts-report,ou=applications";
    {
        let mut tree = first.admin.dir.tree();
        let dn = format!("{gone},{}", tree.realms()[0].base);
        tree.remove_entry(0, &dn, "a test").unwrap();
    }
    {
        let _turn = first.admin.a_turn();
        first.admin.dir.write_back();
    }
    first.persistence.flush().await.unwrap();
    first.stop().await;

    // A start after it changes nothing but that: the same person, password
    // and client, and no second account. The application is this service's
    // own, and is put back.
    let second = started(operator.clone()).await;
    let (again, _) = administrator(&second, "default");
    assert_eq!(again.first("uid"), Some(name.as_str()));
    assert_eq!(again.first("entryuuid"), who.first("entryuuid"));
    assert_eq!(again.first("userpassword"), Some(held));
    assert_eq!(
        entry(&second, "default", "cn=sts-admin-console,ou=applications")
            .unwrap()
            .attributes,
        console.attributes
    );
    assert!(entry(&second, "default", gone).is_some());
    // Nobody may have read it yet.
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    {
        let _turn = second.admin.a_turn();
        second
            .admin
            .first
            .seeder
            .give_password("default", &name, "Another-Password-1!", false)
            .unwrap()
            .unwrap();
    }
    second.persistence.flush().await.unwrap();
    second.stop().await;

    let third = started(operator).await;
    assert!(!file.exists(), "the password in it opens nothing");
    third.stop().await;
}

#[tokio::test]
async fn the_operators_own_password_is_the_one_and_is_not_written_down() {
    let given = "Correct-Horse-Battery-7";
    let hash =
        sts_crypto::secrets::hash_secret(given, Default::default()).unwrap();
    for (what, supplied) in [("plain", given), ("hashed", hash.as_str())] {
        let scratch = Scratch::new(what);
        let mut operator = product(&scratch.0);
        operator["admin"] = json!({ "bootstrapUsername": "opal",
                                    "bootstrapPassword": supplied });
        let stack = started(operator).await;
        let (who, _) = administrator(&stack, "default");
        assert_eq!(who.first("uid"), Some("opal"));
        assert_eq!(who.first("pwdreset"), Some("TRUE"));
        let held = who.first("userpassword").unwrap();
        assert!(sts_crypto::secrets::verify_secret(given, held), "{what}");
        assert!(!scratch.0.join("data/bootstrap-admin-password").exists());
        stack.stop().await;
    }
}

/// Claims another node holds until it was asked `held` times, or that
/// cannot be asked for at all.
struct Elsewhere {
    asked: AtomicUsize,
    held: usize,
    broken: bool,
}

impl Claims for Elsewhere {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        _realm: &str,
        _ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        assert_eq!((scope, value), ("ops.bootstrap", "administrator"));
        let before = self.asked.fetch_add(1, Ordering::SeqCst);
        let answer = if self.broken {
            Err(ClaimRefused::Store("this test's store is away".into()))
        } else if before < self.held {
            Err(ClaimRefused::Held)
        } else {
            Ok(Claim {
                claimed_at: 0.0,
                handle: Json::Null,
            })
        };
        Box::pin(async move { answer })
    }
    fn release(&self, _handle: &Json) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A stack that was not started, its claims held elsewhere.
fn waiting(held: usize, broken: bool) -> (Stack, Arc<Elsewhere>, FirstStart) {
    let operator = json!({ "persistence": { "mode": "memory" } });
    let settings =
        Settings::new(operator, crate::test_environment::dials_nobody());
    let stack = Stack::build(Arc::new(settings)).unwrap();
    let claims = Arc::new(Elsewhere {
        asked: AtomicUsize::new(0),
        held,
        broken,
    });
    let own = &stack.admin.first;
    let first = FirstStart {
        builder: own.builder.clone(),
        seeder: own.seeder.clone(),
        claims: claims.clone(),
        persistence: own.persistence.clone(),
        crypto: own.crypto.clone(),
        policies: own.policies.clone(),
    };
    (stack, claims, first)
}

/// What the store gave back: a realm with these in it.
fn arrived(stack: &Stack, whole: bool) -> usize {
    use sts_store::persistence::LiveDirectory as _;
    let base = stack.admin.dir.with(|t| t.realms()[0].base.clone());
    let one = |dn: &str, of: &[(&str, &str)]| Entry {
        dn: format!("{dn},{base}"),
        attributes: of
            .iter()
            .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
            .collect(),
        ..Entry::default()
    };
    let group = stack.settings.value_of("admin.writeGroup");
    let cn = group.as_str();
    let mut theirs = vec![one("ou=users", &[("ou", "users")])];
    if whole {
        let who = format!("uid=opal,ou=users,{base}");
        theirs.push(one("uid=opal,ou=users", &[("uid", "opal")]));
        theirs.push(one(
            &format!("cn={cn},ou=groups"),
            &[("cn", cn), ("member", &who)],
        ));
    }
    let count = theirs.len();
    stack.directory.replace_realm("default", theirs);
    count
}

#[tokio::test]
async fn a_node_that_has_the_realm_goes_on_when_another_holds_the_claim() {
    let (stack, claims, first) = waiting(usize::MAX, false);
    let theirs = arrived(&stack, true);
    let _turn = stack.admin.a_turn();
    first.run(&stack.units).await.unwrap();
    assert_eq!(claims.asked.load(Ordering::SeqCst), 1);
    // What is there is the winner's, and nothing beside it.
    let held = first.builder.dir.with(|t| t.realms()[0].entries.len());
    assert_eq!(held, theirs);
}

#[tokio::test]
async fn a_node_with_nothing_waits_and_does_what_a_dead_winner_did_not() {
    let (stack, claims, first) = waiting(3, false);
    let _turn = stack.admin.a_turn();
    first.run(&stack.units).await.unwrap();
    assert_eq!(claims.asked.load(Ordering::SeqCst), 4);
    assert!(entry(&stack, "default", "uid=alice,ou=users").is_some());
}

/// Its containers are stored, and nobody is there to run it.
#[tokio::test]
async fn a_node_with_a_part_of_the_realm_waits_for_the_rest() {
    let (stack, claims, first) = waiting(2, false);
    arrived(&stack, false);
    let _turn = stack.admin.a_turn();
    first.run(&stack.units).await.unwrap();
    assert_eq!(claims.asked.load(Ordering::SeqCst), 3);
    let (who, _) = administrator(&stack, "default");
    assert_eq!(who.first("uid"), Some("admin"));
}

#[tokio::test]
async fn a_store_that_cannot_be_asked_is_not_written_to() {
    let (stack, claims, first) = waiting(0, true);
    let _turn = stack.admin.a_turn();
    first.run(&stack.units).await.unwrap();
    assert_eq!(claims.asked.load(Ordering::SeqCst), 1);
    assert_eq!(first.builder.dir.with(|t| t.realms()[0].entries.len()), 0);
}

/// A realm made while the service runs: its clients are at the public base
/// URL it was given, and a secret of theirs expires counted from the day it
/// was made.
#[tokio::test]
async fn a_realm_made_here_is_at_the_public_base_url() {
    let stack = started(json!({
        "persistence": { "mode": "memory" },
        "global": { "publicBaseUrl": "https://sts.example.org/" },
        "oauth2": { "clientSecretLifetimeDays": 30 },
        "adminApi": { "clientSecret": "the default realm's alone" },
    }))
    .await;
    stack
        .lifecycle
        .create("acme", "", "", "", &serde_json::Map::new(), false)
        .unwrap();
    let before = chrono::Utc::now().timestamp();
    let first = &stack.admin.first;
    {
        let _turn = stack.admin.a_turn();
        first.builder.build("acme").unwrap();
    }
    let after = chrono::Utc::now().timestamp();
    let base = "https://sts.example.org/realm/acme";
    let console =
        entry(&stack, "acme", "cn=sts-admin-console,ou=applications").unwrap();
    assert_eq!(
        console.values("oauthredirecturi"),
        [format!("{base}/admin/callback")]
    );
    // No address of the process the table was exported from, on any of them.
    stack.admin.dir.with(|t| {
        let r = LiveDir::realm_index(t, "acme").unwrap();
        let apps = t.in_container(r, "applications");
        assert!(apps.len() > 10, "{}", apps.len());
        for app in apps {
            let text = format!("{:?}", app.attributes);
            assert!(!text.contains("localhost"), "{text}");
            assert!(!text.contains("@@"), "{text}");
        }
        let other = format!("cn=sts-debugger-ui,{}", t.realms()[r].base);
        assert!(t.get(r, &other).is_none(), "the default realm's alone");
    });
    let one = stack.registry.get("acme").unwrap();
    let apps = &first.builder.apps;
    let secret = realm::run_sync(one, || {
        let client = apps.load("sts-api-client").record;
        apps.primary_client_secret_of(&client.fields, None).unwrap()
    });
    assert_ne!(secret.secret, "the default realm's alone");
    let days = 30 * 86_400;
    assert!(
        (before + days..=after + days).contains(&secret.expires_at),
        "{} is not 30 days from {before}",
        secret.expires_at
    );
    stack.stop().await;
}
