// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DIRECTORY WHOSE READ FAILS ANSWERS DISABLED (#2865; Node's
//! `tests/account_disabled_read_failure.js`, sections B and C): the right
//! password is refused while the lock cannot be read, and "could not tell"
//! is a state of its own for a caller that acts on it.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

mod stand;

use std::sync::Arc;

use serde_json::json;
use stand::{credentials, Stand};
use sts_credentials::credentials::VerifyOptions;
use sts_directory::AccountLock;

#[test]
fn a_failed_read_refuses_the_right_password() {
    let stand = Arc::new(Stand::default());
    stand.password("dora", "correct horse");
    let c = credentials(&stand);
    let options = VerifyOptions::default();
    assert!(c.verify("dora", "correct horse", &options).ok());
    assert!(!c.account_disabled("dora"));

    *stand.lock_read.lock().unwrap() = Err("the read failed".into());
    assert!(
        c.account_disabled("dora"),
        "a failed read is not \"enabled\""
    );
    let v = c.verify("dora", "correct horse", &options);
    assert!(!v.ok());
    assert_eq!(json!(v.reason()), json!("account-disabled"));
    assert_eq!(c.account_disabled_state("dora"), AccountLock::Unknown);

    *stand.lock_read.lock().unwrap() = Ok(true);
    assert_eq!(c.account_disabled_state("dora"), AccountLock::Disabled);
    // Nobody to ask about is nobody's lock.
    assert_eq!(c.account_disabled_state("  "), AccountLock::Enabled);
}
