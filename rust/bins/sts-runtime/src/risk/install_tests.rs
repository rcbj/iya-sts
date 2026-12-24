// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The operator's loader, over both databases. The lists are invented.

use std::collections::HashMap;

use sts_guards::databases::Database;

use super::*;

fn words(of: &[&str]) -> Vec<String> {
    of.iter().map(ToString::to_string).collect()
}

#[test]
fn the_command_is_read_as_nodes() {
    let made = Options::of(&words(&[
        "--manifest",
        "m.json",
        "--accept-terms",
        "operator, a-provider,,",
        "--check-terms",
        "--dry-run",
    ]))
    .unwrap();
    assert_eq!(made.accepted, ["operator", "a-provider"]);
    assert!(made.check_terms && made.dry_run);
    assert_eq!(made.terms_log, TERMS_LOG);
    let none = Options::of(&words(&["--dry-run"])).unwrap_err();
    assert!(none.starts_with("usage:"), "{none}");
    let other = Options::of(&words(&["--all"])).unwrap_err();
    assert_eq!(other, "risk_install: unknown argument --all");
}

#[test]
fn a_run_with_no_database_named_is_refused() {
    let env = |url: &str| -> HashMap<String, String> {
        HashMap::from([
            ("STS_DATABASE_URL".to_string(), url.to_string()),
            ("STS_PERSISTENCE_MODE".to_string(), "memory".to_string()),
        ])
    };
    let no = settings_for(json!({}), env("")).err().unwrap();
    assert!(no.contains(codes::STS_RISK_0012.as_str()), "{no}");
    let one = settings_for(json!({}), env("postgres://db/sts")).unwrap();
    assert_eq!(one.value_of("persistence.mode").as_str(), "postgres");
}

/// What a store on this engine is opened with.
fn settings(mode: &str, url: &str) -> Result<Settings, String> {
    let mut env = crate::test_environment::dials_nobody();
    env.insert("STS_DATABASE_URL".into(), url.into());
    env.insert("STS_PERSISTENCE_MODE".into(), mode.into());
    env.insert(
        "STS_DATABASE_TLS_REJECT_UNAUTHORIZED".into(),
        "false".into(),
    );
    settings_for(json!({}), env)
}

/// The version of the allow list in use, and every version known of it.
async fn known(stack: &Stack) -> (String, Vec<String>) {
    let all = stack.risk.datasets.registry("default").await.unwrap();
    let all = all["datasets"].as_array().unwrap();
    let of = |d: &&Json| d["dataset"] == "iplist.operator-allow";
    let row = all.iter().find(of).unwrap();
    let names = row["versions"].as_array().unwrap().iter();
    let names = names.map(|v| {
        let name = text(v, "version");
        assert!(!name.ends_with("-other") || v["state"] == "refused");
        name
    });
    let names = names.collect();
    (text(row, "activeVersion"), names)
}

async fn a_list_is_loaded_once(mode: &str, url: &str) {
    let work = Work::new().unwrap();
    let at = |name: &str| work.0.join(name).display().to_string();
    let list = at("list.txt");
    std::fs::write(&list, "198.51.100.7\n198.51.100.8\n").unwrap();
    let version = work.0.file_name().unwrap().to_str().unwrap();
    let write = |entry: Json| {
        let whole = json!({ "datasets": [entry] }).to_string();
        std::fs::write(at("manifest.json"), whole).unwrap();
    };
    let entry = json!({ "dataset": "iplist.operator-allow",
                        "format": "ip-list", "file": list,
                        "version": version });
    let asked = Options {
        manifest: at("manifest.json"),
        accepted: words(&["operator"]),
        operator: "a test".to_string(),
        terms_log: at("terms.log"),
        ..Options::default()
    };
    write(entry.clone());
    // Not named to --accept-terms: nothing is loaded.
    let silent = Options {
        accepted: Vec::new(),
        ..asked.clone()
    };
    assert_eq!(run(|| settings(mode, url), &silent).await, 1);
    let dry = Options {
        dry_run: true,
        ..asked.clone()
    };
    // It asks for no settings, so it opens nothing.
    let never = || -> Result<Settings, String> { panic!("a dry run") };
    assert_eq!(run(never, &dry).await, 0);

    // Twice is once: the second finds it recorded.
    for _ in 0..2 {
        assert_eq!(run(|| settings(mode, url), &asked).await, 0);
    }
    let stack = connected(settings(mode, url).unwrap()).await.unwrap();
    let (active, names) = known(&stack).await;
    assert_eq!(active, version);
    assert_eq!(names.iter().filter(|n| *n == version).count(), 1);

    // A file that is not the one whose digest was named.
    let mut other = entry.clone();
    other["version"] = json!(format!("{version}-other"));
    other["sha256"] = json!("00".repeat(32));
    write(other);
    assert_eq!(run(|| settings(mode, url), &asked).await, 1);
    // Another realm's list is imported where the realm is known.
    let mut elsewhere = entry.clone();
    elsewhere["realm"] = json!("acme");
    write(elsewhere);
    assert_eq!(run(|| settings(mode, url), &asked).await, 1);
    // Only https is fetched.
    let mut plain = entry;
    plain["file"] = json!("");
    plain["url"] = json!("http://127.0.0.1:9/list.txt");
    plain["version"] = json!(format!("{version}-plain"));
    write(plain);
    assert_eq!(run(|| settings(mode, url), &asked).await, 1);

    // Of the three nothing is in use; the one that was read is recorded as
    // refused, and the other two were never begun.
    stack.risk.datasets.forget();
    let (active, names) = known(&stack).await;
    assert_eq!(active, version);
    let more = names.iter().filter_map(|n| n.strip_prefix(version));
    let more: Vec<&str> = more.filter(|rest| !rest.is_empty()).collect();
    assert_eq!(more, ["-other"]);
    let gone = stack.risk.datasets.delete_version(
        "default",
        "iplist.operator-allow",
        version,
        "a test",
    );
    assert!(gone.await.unwrap().unloaded);
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_a_list_is_loaded_once() {
    if let Some(url) = Database::Postgres.address() {
        a_list_is_loaded_once("postgres", &url).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mariadb_a_list_is_loaded_once() {
    if let Some(url) = Database::Mariadb.address() {
        a_list_is_loaded_once("mariadb", &url).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_does_not_answer_is_said() {
    let made = settings("postgres", "postgres://nobody@127.0.0.1:9/none");
    let Err(no) = connected(made.unwrap()).await else {
        panic!("it was connected");
    };
    assert!(no.contains(codes::STS_RISK_0040.as_str()), "{no}");
}
