// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SELF-REGISTRATION'S STATE ON A PERSON (#1395): the one writer of it
//! (`setRegistrationFacts()` of `ldap/ldap_server.js`).
//!
//! **EVERY CHANGE NAMES THE STATE IT WAS DECIDED FROM**, where it was decided
//! from one. It is compared in the act that writes. Node holds a lock for
//! each person instead.

use sts_directory::{Directory as Tree, Entry, EntryExt as _};

const STATUS: &str = "stsRegistrationStatus";
const VERIFIED: &str = "stsMailVerified";
const STATUSES: [&str; 6] = [
    "pending",
    "pending-verification",
    "pending-approval",
    "inactive",
    "active",
    "rejected",
];

/// What is written of a registration; what is not named stays as it is.
#[derive(Debug, Clone, Default)]
pub(crate) struct Facts {
    pub status: Option<&'static str>,
    /// The state the change was decided from; none for whatever it is.
    pub expected: Option<String>,
    pub approved_at: Option<String>,
    pub mail_verified: Option<String>,
    pub consent: Vec<String>,
    pub deletion_requested_at: Option<String>,
    pub is_deletion_withdrawn: bool,
}

/// Why nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotWritten {
    NoPerson,
    /// The registration is in this state now.
    Moved(String),
    Refused,
}

fn first<'a>(entry: &'a Entry, name: &str) -> &'a str {
    entry.first(&name.to_lowercase()).unwrap_or("").trim()
}

/// `setRegistrationFacts(username, facts)`, in the act of the caller:
/// whether a request to delete the account was taken back.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn write_facts(
    tree: &mut Tree,
    r: usize,
    username: &str,
    facts: &Facts,
) -> Result<bool, NotWritten> {
    let entry = tree.locate(r, username);
    let entry = entry.filter(|entry| tree.is_person_dn(r, &entry.dn));
    let entry = entry.ok_or(NotWritten::NoPerson)?;
    if facts.status.is_some_and(|one| !STATUSES.contains(&one)) {
        return Err(NotWritten::Refused);
    }
    let held = first(entry, STATUS);
    if facts.expected.as_ref().is_some_and(|one| one != held) {
        return Err(NotWritten::Moved(held.to_string()));
    }
    let asked = first(entry, "stsDeletionRequestedAt");
    let is_withdrawn = facts.is_deletion_withdrawn && !asked.is_empty();
    let mut change: Vec<(String, Vec<String>)> = Vec::new();
    let mut put = |name: &str, value: &Option<String>| {
        if let Some(value) = value {
            change.push((name.to_string(), vec![value.clone()]));
        }
    };
    put(STATUS, &facts.status.map(str::to_string));
    put("stsRegistrationApprovedAt", &facts.approved_at);
    put(VERIFIED, &facts.mail_verified);
    put("stsDeletionRequestedAt", &facts.deletion_requested_at);
    if is_withdrawn && facts.deletion_requested_at.is_none() {
        change.push(("stsDeletionRequestedAt".into(), Vec::new()));
    }
    if !facts.consent.is_empty() {
        let mut lines = entry.values("stsregistrationconsent").to_vec();
        lines.extend(facts.consent.iter().cloned());
        change.push(("stsRegistrationConsent".into(), lines));
    }
    if change.is_empty() {
        return Ok(false);
    }
    let dn = entry.dn.clone();
    match tree.write_person_attributes(r, &dn, &change) {
        Ok(true) => Ok(is_withdrawn),
        Ok(false) => Err(NotWritten::NoPerson),
        Err(why) => {
            tracing::warn!(
                "registration: the directory refused what was to be \
                 written of \"{username}\": {}",
                why.message
            );
            Err(NotWritten::Refused)
        }
    }
}
