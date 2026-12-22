// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD 8. UNITS OF WORK ARE NOT WALKED AROUND (`rust/UNITS_OF_WORK.md`,
//! sections 5.3 and 5.6; D17). An operation's writes are checked and
//! published together, and nothing fails when one is not: it is lost, or
//! stands when the operation was undone. So each way round is counted here:
//!
//!   * a store whose later write stands, or whose writes are nobody's unit
//!     (`independent`), and an `overwrite()`: each says why, in a literal,
//!     and is on DEPARTS;
//!   * `cells::publish()` and `put_all()`, which change the shared copy, and
//!     a driver's `save_together()`: only what is on COMMITS calls them;
//!   * `tokio::spawn()`: the task writes as nobody's, silently. A unit's own
//!     work is started by `unit::within()`, and work that is not by
//!     `unit::background()`, which says why. The ones on SPAWNS are the
//!     listeners, the scheduler, the membership and the flushes, none of
//!     them a part of an operation, and `unit.rs` itself. `sts-pdp`'s
//!     numbering of revisions is one task for every request that waits for
//!     it, and `sts-threads`' probe writes nothing.
//!
//! EACH LIST IS COMPARED BOTH WAYS: a new one fails until it is listed, and
//! so is seen in review, and a line whose code has gone fails until it is
//! deleted. A store that says nothing needs no line: it is checked.
//!
//! `bins/xacml-pep` is not read: the remote PEP has none of these stores.
//! Nor is a module of tests in a file of its own (`*_tests.rs`), which is
//! built only for them.

#![allow(clippy::unwrap_used)] // tests

use regex::Regex;
use sts_guards::{is_service_code, listed, ratchet, SourceFile, Workspace};

/// `file|kind`, once for each.
const DEPARTS: &[&str] = &[
    "bins/sts-runtime/src/admin_identity.rs|independent",
    "bins/sts-runtime/src/trust.rs|independent",
    "bins/sts-runtime/src/trust.rs|independent",
    "crates/sts-audit/src/store.rs|independent",
    "crates/sts-core/src/settings.rs|later stands",
    "crates/sts-enroll/src/acme/store.rs|independent",
    "crates/sts-enroll/src/monitor.rs|independent",
    "crates/sts-oauth/src/delegation_acts.rs|independent",
    "crates/sts-oauth/src/dpop_stores.rs|independent",
    "crates/sts-oauth/src/dpop_stores.rs|independent",
    "crates/sts-oauth/src/grants.rs|independent",
    "crates/sts-oauth/src/minted.rs|later stands",
    "crates/sts-oauth/src/revocation.rs|independent",
];

/// `file|function|call`.
const COMMITS: &[&str] = &[
    "crates/sts-core/src/cells.rs|publish|put_all",
    "crates/sts-core/src/unit.rs|commit|publish",
    "crates/sts-store/src/committer.rs|commit|save_together",
    "crates/sts-store/src/committer.rs|commit|save_together",
    "crates/sts-store/src/committer.rs|halve|save_together",
    "crates/sts-store/src/unit_commit.rs|publish_unit|publish",
];

/// `file|function`, once for each spawn.
const SPAWNS: &[&str] = &[
    "bins/sts-runtime/src/ldap_listener.rs|listen_plain",
    "bins/sts-runtime/src/ldap_listener.rs|listen_plain",
    "bins/sts-runtime/src/ldap_listener.rs|listen_tls",
    "bins/sts-runtime/src/ldap_listener.rs|listen_tls",
    "bins/sts-runtime/src/listener.rs|drop",
    "bins/sts-runtime/src/listener.rs|serve",
    "bins/sts-runtime/src/main.rs|serve_plain",
    "bins/sts-runtime/src/pki.rs|new",
    "crates/sts-cluster/src/coordination.rs|kick",
    "crates/sts-cluster/src/membership.rs|contend_once",
    "crates/sts-cluster/src/membership.rs|join",
    "crates/sts-cluster/src/membership.rs|join",
    "crates/sts-cluster/src/membership.rs|join",
    "crates/sts-cluster/src/membership.rs|lead",
    "crates/sts-cluster/src/scheduler.rs|abandon_orphans",
    "crates/sts-cluster/src/scheduler.rs|attempt",
    "crates/sts-cluster/src/scheduler.rs|on_gain",
    "crates/sts-cluster/src/scheduler.rs|run_claimed",
    "crates/sts-cluster/src/scheduler.rs|run_claimed",
    "crates/sts-cluster/src/scheduler.rs|run_claimed",
    "crates/sts-cluster/src/scheduler.rs|spawn_leader_loop",
    "crates/sts-cluster/src/scheduler.rs|spawn_process_loop",
    "crates/sts-core/src/unit.rs|background",
    "crates/sts-core/src/unit.rs|finish",
    "crates/sts-core/src/unit.rs|savepoint",
    "crates/sts-core/src/unit.rs|within",
    "crates/sts-core/src/unit.rs|within",
    "crates/sts-pdp/src/revisions.rs|start",
    "crates/sts-store/src/persistence.rs|directory_through",
    "crates/sts-store/src/persistence.rs|flush",
    "crates/sts-store/src/persistence.rs|retry_after_failure",
    "crates/sts-store/src/persistence.rs|schedule",
    "crates/sts-threads/src/request.rs|probe",
];

fn sources() -> Vec<SourceFile> {
    let all = Workspace::here().sources().unwrap();
    let read: Vec<SourceFile> = all
        .into_iter()
        .filter(|f| is_service_code(&f.rel))
        .filter(|f| !f.rel.starts_with("bins/xacml-pep/"))
        .filter(|f| !f.rel.ends_with("_tests.rs"))
        .collect();
    assert!(read.len() > 50, "the walk found the source files it checks");
    read
}

/// The function an offset is in.
fn within(f: &SourceFile, at: usize) -> String {
    f.function_at(at).map(|g| g.name).unwrap_or_default()
}

fn compare(found: Vec<String>, allowed: &[&str], rule: &str) {
    let (new, stale) = ratchet(found, allowed.iter().copied());
    assert!(
        new.is_empty() && stale.is_empty(),
        "{rule} (rust/UNITS_OF_WORK.md, 5.3 and 5.6).\n  not on the list: \
         {}\n  on the list and gone (delete the line): {}",
        listed(&new),
        listed(&stale)
    );
}

#[test]
fn a_store_that_departs_from_the_check_says_why_and_is_listed() {
    let departs = Regex::new(
        r"\bindependent(?::|\s*=)\s*Some\(|\bLaterStands\((?:\s*Reason)|\.overwrite\(",
    )
    .unwrap();
    let reason = Regex::new(r"\bReason::new\(").unwrap();
    let literal = Regex::new(r#"^\s*"[^"\s]"#).unwrap();
    let mut found = Vec::new();
    for f in sources() {
        // Where the three are defined.
        let defines = f.rel == "crates/sts-core/src/cells.rs"
            || f.rel == "crates/sts-core/src/realm_store.rs";
        for m in reason.find_iter(&f.code) {
            assert!(
                literal.is_match(&f.raw[m.end()..]),
                "{}:{}: a reason is written where it is given",
                f.rel,
                f.line_of(m.start())
            );
        }
        if defines {
            continue;
        }
        for m in departs.find_iter(&f.code) {
            let kind = if m.as_str().starts_with("independent") {
                "independent"
            } else if m.as_str().starts_with("Later") {
                "later stands"
            } else {
                "overwrite"
            };
            found.push(format!("{}|{}", f.rel, kind));
        }
    }
    compare(
        found,
        DEPARTS,
        "a store is checked unless its declaration says why it is not",
    );
}

#[test]
fn only_a_committer_changes_the_shared_copy_or_the_store() {
    let call =
        Regex::new(r"(?:^|[^\w.])(publish)\(\s*&|\.(put_all|save_together)\(")
            .unwrap();
    let mut found = Vec::new();
    for f in sources() {
        for c in call.captures_iter(&f.code) {
            let name = c.get(1).or_else(|| c.get(2)).unwrap();
            found.push(format!(
                "{}|{}|{}",
                f.rel,
                within(&f, name.start()),
                name.as_str()
            ));
        }
    }
    compare(
        found,
        COMMITS,
        "a unit is checked, stored and published by its committer alone",
    );
}

#[test]
fn a_request_starts_no_task_its_unit_does_not_know() {
    let spawn = Regex::new(r"\btokio::spawn\s*\(").unwrap();
    let mut found = Vec::new();
    for f in sources() {
        for m in spawn.find_iter(&f.code) {
            found.push(format!("{}|{}", f.rel, within(&f, m.start())));
        }
    }
    compare(
        found,
        SPAWNS,
        "work a request starts is unit::within() or unit::background()",
    );
}
