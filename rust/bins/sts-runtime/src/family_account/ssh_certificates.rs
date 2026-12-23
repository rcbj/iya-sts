// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /account-api/ssh/certificates` (`account-api/ssh_user_ca.ts`): a
//! page of the person's OpenSSH user certificates that have not expired,
//! out of the register `common/ssh_issued.ts` keeps in the store and what
//! the realm's authority recorded before there was one.
//!
//! NOT HERE: issuing one and revoking one. The SSH user CA is not in this
//! runtime, so both operations are answered as not ported, and the rows
//! read here are those Node wrote to the store.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_credentials::js::{string, string_or};
use sts_mgmt_api::account::{Asked, Out};

use super::Account;

/// Certificates a page.
const PER_PAGE: usize = 20;
/// The most one person's list reads.
const MOST: usize = 500;
/// How long an expired one that its holder's entry still names is kept.
const ENTRY_GRACE_MS: f64 = 86_400_000.0;

/// The register's rows, by serial. They hold no key.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn declare(
    lifecycle: &Arc<RealmLifecycle>,
    handles: &Arc<StoreHandles>,
) -> RealmMap<Json> {
    let mut spec = StoreSpec::persisted("ssh_user_ca.issued");
    spec.expires_at = Some(Arc::new(|row: &Json, _: &str| {
        let at = millis(row, "notAfter")? as f64;
        let named = row["entry"] == "held" || row["entry"] == "pending";
        Some(if named { at + ENTRY_GRACE_MS } else { at })
    }));
    RealmMap::new(lifecycle, handles, spec)
}

fn millis(row: &Json, name: &str) -> Option<i64> {
    let at = DateTime::parse_from_rfc3339(row[name].as_str()?);
    at.map(|at| at.timestamp_millis())
        .inspect_err(|e| tracing::debug!("ssh: {name} is no instant: {e}"))
        .ok()
        .filter(|at| *at > 0)
}

// `SshIssued.keyOf()`: a serial without its leading zeros.
fn serial(row: &Json) -> String {
    let text = string_or(row.get("serialHex"), "").to_lowercase();
    match text.trim_start_matches('0') {
        "" => text,
        short => short.to_string(),
    }
}

// `SshUserCa.view()`.
fn view(row: &Json) -> Json {
    let text = |name: &str| string_or(row.get(name), "");
    let revoked = text("revokedAt");
    let names = row["principals"].as_array().into_iter().flatten();
    let names: Vec<String> = names.map(string).collect();
    let quantum = row["caMember"] == "sshUserCaPqc";
    json!({
        "serialHex": text("serialHex"), "keyType": text("keyType"),
        "keyFingerprint": text("keyFingerprint"),
        "principals": names,
        "issuedAt": text("issuedAt"), "notAfter": text("notAfter"),
        "hardwareBound": row["hardwareBound"] == json!(true),
        "authority": if quantum { "ssh-mldsa-65" } else { "classical" },
        "revoked": !revoked.is_empty(), "revokedAt": revoked,
    })
}

impl Account {
    /// `sshUserCertificatesOfAsync(realm, subject)`, newest first.
    fn ssh_certificates_of(&self, subject: &str) -> Vec<Json> {
        if subject.is_empty() {
            return Vec::new();
        }
        let now = Utc::now().timestamp_millis();
        let newest = |rows: &mut Vec<Json>| {
            rows.sort_by_cached_key(|row| {
                std::cmp::Reverse(string_or(row.get("issuedAt"), ""))
            });
        };
        let theirs = |row: &Json| row["ownerSubject"] == subject;
        let here = self.ssh_issued.in_realm(&realm::current_id());
        let rows = here.pick(|_, row| {
            theirs(row) && millis(row, "notAfter").is_none_or(|at| at > now)
        });
        let mut out: Vec<Json> = rows.into_iter().map(|(_, row)| row).collect();
        newest(&mut out);
        out.truncate(MOST);
        let known: HashSet<String> = out.iter().map(serial).collect();
        let families = self.shared.deps.trust.families();
        let scope = families.and_then(|all| {
            let id = realm::current_id();
            all.core.authority().raw_row_for(&id)
        });
        let before = scope.as_ref().and_then(|row| row["sshIssued"].as_array());
        out.extend(
            before
                .into_iter()
                .flatten()
                .filter(|row| {
                    theirs(row)
                        && !known.contains(&serial(row))
                        && millis(row, "notAfter").is_none_or(|at| at > now)
                })
                .cloned(),
        );
        newest(&mut out);
        out
    }

    /// `AccountSshUserCa.list()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn ssh_certificates(&self, asked: &Asked<'_>) -> Out {
        let subject = asked.caller.map_or("", |c| c.sub.as_str());
        let rows = self.ssh_certificates_of(subject);
        let pages = rows.len().div_ceil(PER_PAGE).max(1);
        let wanted = asked.asked("sshPage").parse::<usize>().unwrap_or(1);
        let at = wanted.clamp(1, pages);
        let shown = rows.iter().skip((at - 1) * PER_PAGE).take(PER_PAGE);
        let shown: Vec<Json> = shown.map(view).collect();
        let settings = &self.shared.deps.settings;
        let seconds = |key: &str| settings.value_of(key).as_int();
        Out::ok(json!({
            "certificates": shown,
            "paging": { "page": at, "pages": pages, "per": PER_PAGE,
                        "total": rows.len() },
            "lifetimes": {
                "softwareSeconds": seconds("pki.sshSoftwareLifetimeSeconds"),
                "hardwareSeconds": seconds("pki.sshHardwareLifetimeSeconds"),
            },
        }))
    }
}
