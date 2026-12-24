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
//!     listeners, the scheduler, the membership, the pulls and the flushes,
//!     none of them a part of an operation, and `unit.rs` itself. `sts-pdp`'s
//!     numbering of revisions is one task for every request that waits for
//!     it, `sts-store`'s unwrapping of a data key fills the key it holds,
//!     and `sts-threads`' probe writes nothing. A runtime's handle spawns
//!     the same way and is read too.
//!
//!   * a scheduler's job: its body is nobody's unit, so one that changes
//!     several rows for one thing says how they are kept together, on JOBS;
//!   * a connection to another party: OUTBOUND says why it may be made where
//!     it is. A write there is never sent from inside a unit, which could
//!     not take it back (`unit::outside()`, `unit::held_back()`).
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
    "bins/sts-runtime/src/access_token_status.rs|independent",
    "bins/sts-runtime/src/admin_identity.rs|independent",
    "bins/sts-runtime/src/family_gnap/stores.rs|independent",
    "bins/sts-runtime/src/family_gnap/stores.rs|independent",
    "bins/sts-runtime/src/family_gnap/stores.rs|independent",
    "bins/sts-runtime/src/family_gnap/stores.rs|overwrite",
    "bins/sts-runtime/src/family_verifications/retention.rs|later stands",
    "bins/sts-runtime/src/family_kerberos/spnego.rs|independent",
    "bins/sts-runtime/src/family_report/passkeys.rs|independent",
    // A random value for each change, compared only for being different.
    "bins/sts-runtime/src/family_oidfed.rs|overwrite",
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
    "crates/sts-registers/src/issued_artifacts.rs|independent",
    "crates/sts-registers/src/issued_artifacts.rs|independent",
    "crates/sts-pap/src/monitor.rs|independent",
];

/// `file|function|call`.
const COMMITS: &[&str] = &[
    "crates/sts-core/src/cells.rs|publish|put_all",
    "crates/sts-core/src/unit.rs|commit|publish",
    "crates/sts-store/src/committer.rs|commit|save_together",
    "crates/sts-store/src/committer.rs|halve|save_together",
    "crates/sts-store/src/committer.rs|save|save_together",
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
    "crates/sts-core/src/unit.rs|drop",
    "crates/sts-core/src/unit.rs|finish",
    "crates/sts-core/src/unit.rs|within",
    "crates/sts-core/src/unit.rs|within",
    "crates/sts-pdp/src/revisions.rs|start",
    "crates/sts-store/src/keystore.rs|unwrap_later",
    "crates/sts-store/src/persistence.rs|directory_through",
    "crates/sts-store/src/persistence.rs|flush",
    "crates/sts-store/src/persistence.rs|retry_after_failure",
    "crates/sts-store/src/persistence.rs|schedule",
    "crates/sts-store/src/replication.rs|caught_up",
    "crates/sts-threads/src/request.rs|probe",
];

/// `file|function`, once for each job, and how it writes.
const JOBS: &[(&str, &str)] = &[
    (
        "bins/sts-runtime/src/family_attribute_sources.rs|jobs",
        "some people in one act, where the run is still its own and each \
         source is what it was when it was read; then one row for its place",
    ),
    (
        "bins/sts-runtime/src/family_report/jobs.rs|clean_up",
        "one row at a time, asking each time whether the run is still its own",
    ),
    (
        "bins/sts-runtime/src/family_report/jobs.rs|clustered",
        "one job claimed at a time; a run that is no longer its own writes \
         nothing",
    ),
    (
        "bins/sts-runtime/src/family_report/jobs.rs|on_this_node",
        "one claim at a time, held by this node while it runs",
    ),
    (
        "bins/sts-runtime/src/family_report/passkeys.rs|job",
        "the baseline whole at the end, then the day's row; a run that stops \
         leaves the old one",
    ),
    (
        "bins/sts-runtime/src/family_authorizations.rs|jobs",
        "a page of tokens at a time, each a unit of its own, and where it \
         stopped goes last",
    ),
    (
        "bins/sts-runtime/src/family_ca_renewal.rs|jobs",
        "each certificate authority that is renewed is a unit of its own",
    ),
    (
        "bins/sts-runtime/src/main.rs|register_listener_renewal",
        "a row for each listener's key, written over the same key",
    ),
    (
        "bins/sts-runtime/src/stapling.rs|job",
        "it stores nothing: the responses are this process's",
    ),
    (
        "bins/sts-runtime/src/family_hardware_tokens.rs|jobs",
        "one unit for each token: its holder's entry and its row's mark, over the row as it is then",
    ),
    (
        "bins/sts-runtime/src/family_conditional_access.rs|sweep_job",
        "one unit for each realm's signals, caps and decision rows",
    ),
    (
        "bins/sts-runtime/src/account_review.rs|job",
        "a slice of people and where it stopped, in one unit",
    ),
    (
        "bins/sts-runtime/src/family_federation/jobs.rs|job",
        "one relationship's row at a time, read again as it is written",
    ),
    (
        "bins/sts-runtime/src/crl_directory.rs|job",
        "one list at a time, each a unit of its own",
    ),
    (
        "bins/sts-runtime/src/remote_intents.rs|job",
        "one row at a time, marked before it is worked on",
    ),
    (
        "bins/sts-runtime/src/admin_back_links.rs|job",
        "a page of entries at a time, each a unit of its own",
    ),
    (
        "bins/sts-runtime/src/family_authzen/requests/sweep.rs|job",
        "each row by an update of its own; it stops when the run is no \
         longer this node's, and a callback is sent on a background task, \
         which is settled whatever becomes of the run",
    ),
    (
        "bins/sts-runtime/src/family_gnap.rs|expiry_job",
        "each row by a statement of its own: an ended grant is ended again \
         by the next run",
    ),
    (
        "bins/sts-runtime/src/family_gnap.rs|spend_purge_job",
        "one DELETE for each realm, of rows whose grant has ended; it writes \
         no store of ours",
    ),
    (
        "bins/sts-runtime/src/family_kerberos.rs|grace_job",
        "one row for a realm, written once under a claim",
    ),
    (
        "bins/sts-runtime/src/family_kerberos/krbtgt.rs|realm_job",
        "a unit for each key replaced, which takes the entry's version",
    ),
    (
        "bins/sts-runtime/src/family_verifications/retention.rs|job",
        "nobody's: each person's evidence goes with one write of their \
         entry, and the cursor moves last, so a run that stops half way is \
         finished by the next",
    ),
    (
        "bins/sts-runtime/src/family_oidfed/jobs.rs|all",
        "the rotation of a realm's keys, in one unit",
    ),
    (
        "bins/sts-runtime/src/family_oidfed/jobs.rs|all",
        "the same rotation, asked for by hand",
    ),
    (
        "bins/sts-runtime/src/family_oidfed/jobs.rs|all",
        "a crawl asks every entity first, and writes what it found in one \
         unit",
    ),
    (
        "bins/sts-runtime/src/family_oidfed/jobs.rs|all",
        "a unit for each registration that ended",
    ),
    (
        "bins/sts-runtime/src/family_saml/refresh.rs|job",
        "a unit for each service provider refreshed",
    ),
    (
        "bins/sts-runtime/src/family_spiffe.rs|jobs",
        "a realm's authorities and their sequence, in one unit",
    ),
    (
        "bins/sts-runtime/src/main.rs|register_renew_job",
        "certificates of this process, in no store",
    ),
    (
        "crates/sts-deliveries/src/sweep.rs|sweep_job",
        "each attempt is claimed and recorded by itself",
    ),
    (
        "bins/sts-runtime/src/stack.rs|build",
        "the pull applies what others have committed",
    ),
    (
        "bins/sts-runtime/src/stack.rs|build",
        "the two purges are the store's own statements",
    ),
    (
        "bins/sts-runtime/src/family_ssf/jobs.rs|all",
        "each dead letter goes by itself",
    ),
    (
        "bins/sts-runtime/src/family_ssf/jobs.rs|all",
        "a unit for each stream",
    ),
    (
        "bins/sts-runtime/src/family_ssf/jobs.rs|all",
        "a unit for each opt-out",
    ),
    (
        "bins/sts-runtime/src/family_ssf/jobs.rs|all",
        "a unit for each SET collected",
    ),
    (
        "bins/sts-runtime/src/family_ssf/jobs.rs|all",
        "a unit for each SET collected",
    ),
    (
        "bins/sts-runtime/src/store.rs|renew_job",
        "one row of the store's, by its own statement",
    ),
    (
        "bins/sts-runtime/src/threads.rs|lateness_job",
        "writes nothing",
    ),
    (
        "crates/sts-audit/src/export/mod.rs|job_spec",
        "a cursor for each destination, moved after delivery",
    ),
    (
        "crates/sts-authn/src/job.rs|account_set_expiry_job",
        "in steps: Units::in_steps()",
    ),
    (
        "crates/sts-authn/src/job.rs|session_expiry_job",
        "in steps: Units::in_steps()",
    ),
    (
        "crates/sts-cache/src/jobs.rs|cache_report_job",
        "a snapshot for the heartbeat, replaced whole",
    ),
    (
        "crates/sts-cache/src/jobs.rs|eject_job",
        "entries of a cache, in no store",
    ),
    (
        "crates/sts-cluster/src/scheduler/history.rs|register_history_job",
        "each old run row goes by itself",
    ),
    (
        "crates/sts-mail/src/channel.rs|register_jobs",
        "a row for each message, claimed and fenced",
    ),
    (
        "crates/sts-store/src/clean_up.rs|claims_job",
        "the store's own statement",
    ),
    (
        "crates/sts-store/src/clean_up.rs|windows_job",
        "the store's own statement",
    ),
    (
        "crates/sts-transactions/src/jobs.rs|jobs",
        "the store's own statement",
    ),
    (
        "crates/sts-trust/src/pins.rs|job",
        "one row for a realm, replaced whole",
    ),
    (
        "bins/sts-runtime/src/family_uma.rs|sweep_job",
        "each row past its life removed by itself: a read asks its life, and \
         the next run takes what this one left",
    ),
    (
        "bins/sts-runtime/src/risk/jobs.rs|spec",
        "each job's writes are the risk store's own transactions",
    ),
];

/// `file|function`, once for each connection made outwards, and why it may
/// be made there.
const OUTBOUND: &[(&str, &str)] = &[
    (
        "bins/sts-runtime/src/family_kerberos/sockets.rs|listen",
        "the KDC's own listener, which only answers",
    ),
    (
        "bins/sts-runtime/src/outbound/mod.rs|dial",
        "the caller says what it does there, and a change is held back",
    ),
    (
        "crates/sts-audit/src/export/transport.rs|open",
        "the export job, of rows in the log already",
    ),
    (
        "crates/sts-audit/src/export/transport.rs|real_post",
        "the export job, of rows in the log already",
    ),
    (
        "crates/sts-audit/src/export/transport.rs|send_udp",
        "the export job, of rows in the log already",
    ),
    (
        "crates/sts-core/src/secrets.rs|vault_connect",
        "reads, and a key rotation nothing in the runtime asks for",
    ),
    (
        "crates/sts-core/src/secrets/aws.rs|kms",
        "a read: a key unwrapped",
    ),
    (
        "crates/sts-core/src/secrets/aws.rs|secret_value",
        "a read: a secret",
    ),
];

/// `function` of `bins/sts-runtime/src/outbound/`, the one door out, which
/// waits for another party and gives no turn up itself: it is called only
/// inside a `unit::waiting(...)`.
const INSIDE_A_WAIT: &[&str] =
    &["connected", "dial", "exchange_now", "handshake", "search"];

/// `file|function`, and why what it takes out before a claim is nobody's
/// used-once row.
const TAKEN_BEFORE_A_CLAIM: &[(&str, &str)] = &[
    (
        "crates/sts-oauth/src/token_endpoint.rs|authorization_code",
        "a code that has expired, which nobody can redeem",
    ),
    (
        "crates/sts-spiffe/src/attest/join_token.rs|attest",
        "a token that has expired, which attests nobody",
    ),
    (
        "bins/sts-runtime/src/family_federation/stores.rs|take",
        "a sign-in whose time is over, which nobody can take up",
    ),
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
    let spawn =
        Regex::new(r"\btokio::spawn\s*\(|\b(?:runtime|rt|handle)\.spawn\s*\(")
            .unwrap();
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

/// Compares what a pattern finds with a list that gives reasons.
fn compare_reasoned(what: &str, allowed: &[(&str, &str)], rule: &str) {
    let pattern = Regex::new(what).unwrap();
    let mut found = Vec::new();
    for f in sources() {
        for m in pattern.find_iter(&f.code) {
            found.push(format!("{}|{}", f.rel, within(&f, m.start())));
        }
    }
    let places: Vec<&str> = allowed.iter().map(|(place, _)| *place).collect();
    compare(found, &places, rule);
}

#[test]
fn a_job_says_how_what_it_writes_is_kept_together() {
    compare_reasoned(
        r"\bJobSpec::new\s*\(",
        JOBS,
        "a job's body is nobody's unit: say how it writes",
    );
}

#[test]
fn a_connection_to_another_party_says_why_it_may_be_made_there() {
    compare_reasoned(
        r"\breqwest::Client::(?:builder|new)\(|\baws_sdk_\w+::Client::new\(|\bTcpStream::connect\(|\bUdpSocket::bind\(",
        OUTBOUND,
        "a write to another party is never made inside a unit",
    );
}

/// A function's code less what it hands to `waiting(...)`: the arguments,
/// and what a name among them was bound to in the function before.
fn less_what_is_waited_for(body: &str) -> String {
    let mut left = body.to_string();
    let wait = Regex::new(r"\bwaiting\(").unwrap();
    let name = Regex::new(r"\b[a-z_]\w*\b").unwrap();
    let calls: Vec<usize> = wait.find_iter(body).map(|m| m.end()).collect();
    for from in calls {
        let to = from + end_of(&body[from..], b')');
        let mut gone = vec![(from, to)];
        for m in name.find_iter(&body[from..to]) {
            let bound = format!(r"\blet {}\s*=", m.as_str());
            let bound = Regex::new(&bound).unwrap();
            if let Some(b) = bound.find_iter(&body[..from]).last() {
                gone.push((b.end(), b.end() + end_of(&body[b.end()..], b';')));
            }
        }
        for (from, to) in gone {
            left.replace_range(from..to, &" ".repeat(to - from));
        }
    }
    left
}

/// Where `end` is, outside every bracket opened on the way.
fn end_of(code: &str, end: u8) -> usize {
    let mut open = 0;
    for (at, c) in code.bytes().enumerate() {
        match c {
            c if c == end && open == 0 => return at,
            b'(' | b'[' | b'{' => open += 1,
            b')' | b']' | b'}' => open -= 1,
            _ => {}
        }
    }
    code.len()
}

/// WHOEVER WAITS FOR ANOTHER PARTY KEEPS NOBODY ELSE WAITING. Every
/// connection a feature opens is opened by the door in `outbound/`, so a
/// caller of the door need not think of it: each way through the door gives
/// the caller's turns up (`unit::waiting()`) for as long as the peer takes.
#[test]
fn the_door_out_gives_the_turn_up() {
    let calls = [
        r"\b(?:TcpStream::connect|lookup_host)\s*\(",
        r"\.\s*(?:read\(&mut|write_all\(|send_request\(|connect\(\)\.await)",
        &format!(r"\b(?:{})\s*(?:::<.*?>)?\(", INSIDE_A_WAIT.join("|")),
    ];
    let calls = Regex::new(&calls.join("|")).unwrap();
    let mut found = Vec::new();
    let mut waits = 0;
    for f in sources() {
        if !f.rel.starts_with("bins/sts-runtime/src/outbound/") {
            continue;
        }
        for g in f.functions() {
            let Some((from, to)) = g.body else {
                continue;
            };
            let body = &f.code[from..to];
            waits += body.matches("waiting(").count();
            if calls.is_match(&less_what_is_waited_for(body)) {
                found.push(g.name.clone());
            }
        }
    }
    assert!(waits > 3, "the scan found the waits it checks");
    compare(
        found,
        INSIDE_A_WAIT,
        "the door gives the turn up before it waits for a peer",
    );
}

/// A connection taken from the door and talked over by a family: the talk is
/// a wait too.
#[test]
fn a_connection_of_the_door_is_talked_over_in_a_wait() {
    let takes =
        Regex::new(r"\boutbound\s*\.\s*(?:connect|secure)\s*\(").unwrap();
    for f in sources() {
        for g in f.functions() {
            let Some((from, to)) = g.body else {
                continue;
            };
            let body = &f.code[from..to];
            if !takes.is_match(body) {
                continue;
            }
            let body = less_what_is_waited_for(body);
            assert!(
                !takes.is_match(&body),
                "{}: {}() takes a connection and talks over it outside \
                 unit::waiting(): everybody else waits for its peer",
                f.rel,
                g.name
            );
        }
    }
}

/// CLAIM FIRST, AND ONLY THE WINNER WRITES. A request that takes a used-once
/// row out and then asks whether it had it is, where it had not, committed
/// before the one that had, which is refused for it. A store can say so too
/// (`StoreSpec::spent_by`); this finds the order where it is written.
#[test]
fn nothing_is_taken_out_before_the_claim_that_spends_it() {
    let claim = Regex::new(r"\.\s*claim(?:_once)?\(").unwrap();
    let takes = Regex::new(r"\.\s*(?:delete|remove)(?:_\w+)?\(").unwrap();
    let mut found = Vec::new();
    let mut claims = 0;
    for f in sources() {
        for g in f.functions() {
            let Some((from, to)) = g.body else {
                continue;
            };
            let body = &f.code[from..to];
            let Some(claimed) = claim.find(body) else {
                continue;
            };
            claims += 1;
            if takes.is_match(&body[..claimed.start()]) {
                found.push(format!("{}|{}", f.rel, g.name));
            }
        }
    }
    assert!(claims > 10, "the scan found the claims it checks");
    let places: Vec<&str> = TAKEN_BEFORE_A_CLAIM
        .iter()
        .map(|(place, _)| *place)
        .collect();
    compare(found, &places, "a row is taken out by who won its claim");
}
