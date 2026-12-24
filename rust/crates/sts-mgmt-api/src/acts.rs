// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a POST the gate let in is asked before it acts, once its body is
//! known to be well formed (`registerRoutes()`'s wrapper):
//!
//! * A RECENT SIGN-IN (#2161, #2247), `account.recentAuthMinutes`, for the
//!   families that decide who can sign in, what they are issued or where
//!   it goes. Answered as RFC 9470 says, so a client knows to sign in
//!   again and resend. A program is never asked.
//! * THE WRITE BUDGET of one caller (#2247, ASVS 5.0.0 2.4.2), counted by
//!   the token's realm and subject and never by address: a person's writes
//!   in a window and, beside it, in a burst; a program's only where an
//!   operator set a number.
//!
//! After these, and last of all, the transaction identifier
//! ([`crate::transactions`]). Node asks one more between them that is not
//! ported: a second administrator's approval (`admin.dualControl`).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use sts_core::settings::Settings;

use crate::gate::Caller;
use crate::operations::OperationRow;
use crate::tables::Row;

/// `RECENT_SIGN_IN_TAGS`: every action of these.
const TAGS: &[&str] = &[
    "Admin roles",
    "Roles",
    "Trust realms",
    "PKI",
    "Configuration",
    "XACML",
    "Applications",
    "Federation",
    "SAML 2.0",
    "SAML 1.1",
    "Authorization servers",
    "OpenID Federation",
    "SPIFFE",
    "Policies",
    "Delegation",
    "Ownership",
    "Groups",
    "Devices",
    "Token lifetimes",
    "SAML assertions",
    "Custom claims",
    "UserInfo claims",
    "Custom SAML attributes",
    "Credential claims",
    "SCIM",
    "Risk",
    "UMA",
    "ACME",
    "EST",
    "SCEP",
];

/// `RECENT_SIGN_IN_ROUTES`: every action of these.
const ROUTES: &[&str] = &[
    "/keys/:action",
    "/encryption/:action",
    "/tls/trust/:action",
    "/secret-destinations/:action",
    "/attribute-sources/:action",
    "/hardware-tokens/:action",
    "/openpgp/:action",
    "/kerberos/trusts/:action",
    "/kerberos/claims/:action",
    "/claim-providers/:action",
    "/ssf/:action",
    "/listeners/:action",
    "/audit-export/:action",
];

/// `RECENT_SIGN_IN_ACTIONS`, and for a person's two routes
/// `REAUTHENTICATED_ACTIONS`, which their handlers ask in Node.
const ACTIONS: &[(&str, &[&str])] = &[
    ("/registration/:action", &["approve", "reject"]),
    (
        "/kerberos/principals/:action",
        &[
            "rotate-krbtgt",
            "rotate-krbtgt-invalidate",
            "reset-person-keytab",
        ],
    ),
    (
        "/users/:action",
        &[
            "issue-activation",
            "stop-requiring-mfa",
            "add-certificate",
            "set-service-account",
            "add-service-account-owner",
            "remove-service-account-owner",
            "set-service-account-destination",
            "rotate-password",
            "set-may-act",
            "set-not-delegated",
            "set-delegation-semantics",
            "answer-ciba-request",
        ],
    ),
    ("/users/:action", REAUTHENTICATED),
    ("/mfa/:action", REAUTHENTICATED),
    (
        "/tokens/:action",
        &["restore", "restore-artifact", "restore-set"],
    ),
    ("/logout/:action", &["restore-token", "restore-kerberos"]),
    ("/mail/:action", &["save-template"]),
];

/// `REAUTHENTICATED_ACTIONS`: what changes how a person signs in.
const REAUTHENTICATED: &[&str] = &[
    "set-password",
    "reset-password",
    "issue-password-reset",
    "clear-totp",
    "clear-key",
    "clear-backup-codes",
    "clear-email-factor",
    "clear-hotp",
    "clear-yubi",
    "disable-mfa",
    "disable-primary-keys",
    "set-mail",
    "create-app-password",
    "revoke-app-password",
    "export-ldif",
    "import-ldif",
    "delete",
];

/// `recentSignInFamilyOf(entry, action, securityChange)`, whether there is
/// one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn needs_recent_sign_in(
    operation: &OperationRow,
    row: Option<&Row>,
    security_change: bool,
) -> bool {
    if operation.method != "POST" || row.is_some_and(|r| r.writes_nothing) {
        return false;
    }
    if security_change {
        return true;
    }
    let Some(row) = row else {
        return false;
    };
    let route = row.route.as_deref().unwrap_or(&row.path);
    let route = route.strip_prefix(crate::gate::BASE).unwrap_or(route);
    let action = row.action.as_deref().unwrap_or("");
    TAGS.contains(&row.tag.as_str())
        || ROUTES.contains(&route)
        || ACTIONS
            .iter()
            .any(|(r, acts)| *r == route && acts.contains(&action))
}

/// The POSTs that write nothing and show something (`readsOnly` on Node's
/// rows): asked for what a read is, and counted in a budget of their own.
const ONLY_READ: &[&str] =
    &["postAdminTransactionsStatus", "revealMaskedValue"];

fn is_only_read(operation: &OperationRow) -> bool {
    ONLY_READ.contains(&operation.id)
}

/// `readsOnlyAction()`: whether a request, its path under the API's base, is
/// for one of those.
#[tracing::instrument(level = "debug")]
pub fn only_reads(method: &str, path: &str) -> bool {
    let path = path.trim_end_matches('/');
    method == "POST"
        && crate::operations::find(
            method,
            &format!("{}{}", crate::gate::BASE, path),
        )
        .is_some_and(is_only_read)
}

/// The sentence a caller over its budget is told.
// Hot path (a sentence is built): no span.
pub fn over_budget_sentence(operation: &OperationRow, seconds: i64) -> String {
    let what = if is_only_read(operation) {
        "Too many values shown"
    } else {
        "Too many changes through the management API"
    };
    format!("{what} in a short while. Wait {seconds} seconds and try again.")
}

/// `signInIsStale(caller)`: the limit in seconds when the PERSON behind the
/// token signed in longer ago than it allows, or named no sign-in.
/// `is_program` is asked only when the answer rests on it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn stale_sign_in(
    settings: &Settings,
    caller: Option<&Caller>,
    is_program: impl FnOnce(&Caller) -> bool,
    now_s: i64,
) -> Option<i64> {
    let limit = settings.value_of("account.recentAuthMinutes").as_int() * 60;
    let caller = caller.filter(|_| limit > 0)?;
    let recent = caller.auth_time > 0 && now_s - caller.auth_time <= limit;
    (!recent && !is_program(caller)).then_some(limit)
}

/// The counts a budget is kept in: how many acts a bucket holds in the
/// window its first act opened, this one included, and when it closes.
pub trait ActCounter: Send + Sync {
    fn count(&self, bucket: &str, window_s: i64, now_s: i64) -> (i64, i64);
}

/// `MAX_BUCKETS`.
const MAX_BUCKETS: usize = 20_000;

/// This process's own counts. With several nodes each counts its own, so a
/// budget can be passed by as many times as there are nodes; the counter
/// over the shared store is the runtime's to put here.
#[derive(Default)]
pub struct ProcessCounter {
    // realm: every row runs out by itself.
    held: Mutex<HashMap<String, (i64, i64)>>,
}

impl ActCounter for ProcessCounter {
    #[tracing::instrument(level = "debug", skip_all)]
    fn count(&self, bucket: &str, window_s: i64, now_s: i64) -> (i64, i64) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.len() >= MAX_BUCKETS && !held.contains_key(bucket) {
            held.retain(|_, (_, until)| *until > now_s);
            // Room is made at the insert: the bucket nearest its end is
            // the one whose loss forgives least.
            if held.len() >= MAX_BUCKETS {
                let soonest = held
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(k, _)| k.clone());
                if let Some(k) = soonest {
                    held.remove(&k);
                }
            }
        }
        let row = held.entry(bucket.to_string()).or_insert((0, 0));
        if row.1 <= now_s {
            *row = (0, now_s + window_s);
        }
        row.0 += 1;
        *row
    }
}

/// `overWriteBudget()`: the seconds to wait when this write is past its
/// caller's budget. A refused write counts too: what is bounded is
/// attempted work.
#[tracing::instrument(level = "debug", skip_all)]
pub fn over_write_budget(
    settings: &Settings,
    counter: &dyn ActCounter,
    operation: &OperationRow,
    row: Option<&Row>,
    caller: Option<&Caller>,
    is_program: impl FnOnce(&Caller) -> bool,
    now_s: i64,
) -> Option<i64> {
    let reads = is_only_read(operation);
    let caller = caller.filter(|_| {
        operation.method == "POST"
            && (reads || !row.is_some_and(|r| r.writes_nothing))
    })?;
    let number = |key: &str| settings.value_of(key).as_int();
    let person_most = number("adminApi.writesPerSubject");
    let program_most = number("adminApi.programWritesPerSubject");
    if person_most <= 0 && program_most <= 0 {
        return None;
    }
    let program = is_program(caller);
    let most = if program { program_most } else { person_most };
    if most <= 0 {
        return None;
    }
    let who = format!(
        "{}|{}",
        caller.realm,
        if caller.kind == "application" {
            format!(
                "client:{}",
                if caller.client_id.is_empty() {
                    &caller.name
                } else {
                    &caller.client_id
                }
            )
        } else if caller.sub.is_empty() {
            caller.name.clone()
        } else {
            caller.sub.clone()
        }
    );
    let what = if reads {
        "admin-read-act"
    } else if program {
        "admin-program-write"
    } else {
        "admin-write"
    };
    let window = number("adminApi.writeWindowS").max(1);
    let over = |bucket: String, window: i64, most: i64| {
        let (count, until) = counter.count(&bucket, window, now_s);
        (count > most).then(|| (until - now_s).max(1))
    };
    let long = over(format!("{what}|{who}"), window, most);
    // The burst is a person's, and no longer than the window it is beside.
    let burst_most = number("adminApi.burstWritesPerSubject");
    let burst = if program || burst_most <= 0 {
        None
    } else {
        over(
            format!("{what}-burst|{who}"),
            number("adminApi.burstWindowS").max(1).min(window),
            burst_most,
        )
    };
    long.max(burst)
}
