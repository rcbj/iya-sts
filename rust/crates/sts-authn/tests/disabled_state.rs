// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DIRECTORY THAT CANNOT SAY WHETHER AN ACCOUNT IS DISABLED, at the
//! session's doors (#2865; Node's `tests/account_disabled_read_failure.js`,
//! section D): no session starts, a live one is not honoured and NOT ended,
//! and a sign-out still finds it. A person who IS disabled has the session
//! ended.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

mod plain;

use plain::{sign_in, Jar, Plain, PEOPLE};
use sts_authn::ports::AccountLock;
use sts_core::realm_store::StoreHandles;

const NOW: f64 = 1_766_000_000_000.0;

fn dora() -> String {
    format!("urn:uuid:{}", PEOPLE[0].1)
}

#[test]
fn a_live_session_is_neither_honoured_nor_ended_while_nobody_can_say() {
    let p = Plain::new(NOW, false);
    let (sessions, _life) = plain::service(&p, &StoreHandles::new(), None);
    let mut jar = Jar::default();
    let started = sign_in(&sessions, &mut jar, "dora").expect("signed in");
    assert!(sessions.session_of(&jar.request(), false).is_some());

    // The session is asked about by its SUBJECT.
    p.locks.lock().unwrap().insert(dora(), AccountLock::Unknown);
    assert!(
        sessions.session_of(&jar.request(), false).is_none(),
        "a session is honoured though its account may be disabled"
    );
    let to_end = sessions.session_to_end(&jar.request());
    assert_eq!(
        to_end.expect("a sign-out must find it")["id"],
        started["id"]
    );
    // The directory answers again: the session was never ended.
    p.locks.lock().unwrap().clear();
    assert!(sessions.session_of(&jar.request(), false).is_some());

    // Disabled is not "could not tell": the session is over, for good.
    p.locks
        .lock()
        .unwrap()
        .insert(dora(), AccountLock::Disabled);
    assert!(sessions.session_of(&jar.request(), false).is_none());
    p.locks.lock().unwrap().clear();
    assert!(sessions.session_of(&jar.request(), false).is_none());
}

#[test]
fn no_session_starts_while_nobody_can_say() {
    let p = Plain::new(NOW, false);
    let (sessions, _life) = plain::service(&p, &StoreHandles::new(), None);
    p.locks
        .lock()
        .unwrap()
        .insert("dora".into(), AccountLock::Unknown);
    let mut jar = Jar::default();
    assert!(sign_in(&sessions, &mut jar, "dora").is_none());
    assert!(sign_in(&sessions, &mut jar, "emil").is_some());
}
