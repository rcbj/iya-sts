// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LAST SECURITY ADMINISTRATOR OF A REALM IS NEVER REMOVED (#3072), by
//! any door: `ldap_server.js`'s `securityRosterRefusal()` and
//! `securityRosterPersonRefusal()`, asked where the realm's Security
//! Administrator group (`admin.securityGroup` under its `ou=groups`) is
//! written or deleted, whoever writes, and where a person is deleted.
//!
//! A holder is a member value naming a person entry that is here, so the
//! consequence of a person's delete, which runs once the entry is gone,
//! takes nobody away and is not refused.
//!
//! **ONE DIRECTORY CANNOT DECIDE IT ALONE.** Two nodes that each take away
//! one of the last two would each see the other there. So a write that takes
//! a holder away and leaves one is refused too, naming the roster's state;
//! the door claims that state across the cluster and makes the write again
//! inside [`RosterClaim::hold`]. `sts_registers::security_roster` is that
//! half.

use std::cell::RefCell;
use std::marker::PhantomData;

use sts_core::errors::{codes, ErrorCode};
use sts_ldap::service_dn::{escape_dn_value, normalize_dn};

use crate::directory::{Directory, MEMBER_ATTRIBUTES};
use crate::entry::Attributes;
use crate::error::LdapError;

thread_local! {
    // Node's `AsyncLocalStorage`: a door writes from one thread, as
    // `protected.rs` argues.
    static HELD: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// The claim on a roster's state, for the writes made until it is dropped.
#[must_use = "the claim is let go of when the guard is dropped"]
pub struct RosterClaim {
    // The guard belongs to the thread whose claim it is.
    _thread: PhantomData<*const ()>,
}

impl RosterClaim {
    /// `withClaim(key)`: this thread's writes hold the claim on `key`.
    #[tracing::instrument(level = "debug")]
    pub fn hold(key: &str) -> RosterClaim {
        HELD.with(|h| h.borrow_mut().push(key.to_string()));
        RosterClaim {
            _thread: PhantomData,
        }
    }

    fn held(key: &str) -> bool {
        HELD.with(|h| h.borrow().iter().any(|k| k == key))
    }
}

impl Drop for RosterClaim {
    fn drop(&mut self) {
        HELD.with(|h| h.borrow_mut().pop());
    }
}

/// Why a write that touches the roster is not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterRefusal {
    pub code: ErrorCode,
    pub sentence: String,
    /// The state to claim, where the claim is all that is missing.
    pub claim_key: Option<String>,
}

impl RosterRefusal {
    /// Node's `reason`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reason(&self) -> &'static str {
        match self.claim_key {
            Some(_) => "security-roster-claim",
            None => "last-security-administrator",
        }
    }

    /// As a handler answers it: 19, constraintViolation (RFC 4511 A.2).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn error(&self) -> LdapError {
        LdapError::new(
            "ConstraintViolationError",
            self.sentence.clone(),
            Some(self.code),
        )
    }
}

impl Directory {
    /// `securityRosterDn()`; empty where the realm names no such group.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn security_roster_dn(&self, r: usize) -> String {
        let cn = self.settings.security_group();
        match cn.trim() {
            "" => String::new(),
            cn => {
                format!(
                    "cn={},{}",
                    escape_dn_value(Some(cn)),
                    self.groups_dn(r)
                )
            }
        }
    }

    /// `securityRosterHoldersIn()`: the present people a group's attributes
    /// name, by normalised DN, sorted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn roster_holders(
        &self,
        r: usize,
        attributes: &Attributes,
    ) -> Vec<String> {
        let users = self.users_dn(r);
        let mut out: Vec<String> = Vec::new();
        for (name, values) in attributes {
            let lower = name.to_lowercase();
            let Some((_, uid)) =
                MEMBER_ATTRIBUTES.iter().find(|(n, _)| *n == lower)
            else {
                continue;
            };
            for value in values {
                let key = normalize_dn(Some(&if *uid {
                    format!("uid={},{users}", escape_dn_value(Some(value)))
                } else {
                    value.clone()
                }));
                let person = self
                    .get(r, &key)
                    .is_some_and(|e| self.is_person_dn(r, &e.dn));
                if person {
                    out.push(key);
                }
            }
        }
        out.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        out.dedup();
        out
    }

    /// `securityRosterRefusal()`: a write of the entry at `dn` from
    /// `before` to `after`, empty for its delete.
    #[tracing::instrument(level = "debug", skip(self, before, after))]
    pub fn roster_refusal(
        &self,
        r: usize,
        dn: &str,
        before: &Attributes,
        after: &Attributes,
    ) -> Option<RosterRefusal> {
        let roster = self.security_roster_dn(r);
        if roster.is_empty()
            || normalize_dn(Some(dn)) != normalize_dn(Some(&roster))
        {
            return None;
        }
        let was = self.roster_holders(r, before);
        let now = self.roster_holders(r, after);
        if was.iter().all(|one| now.contains(one)) {
            return None;
        }
        if now.is_empty() {
            tracing::info!(
                "ldap: refusing a write of {dn} that would leave no Security \
                 Administrator in this realm."
            );
            return Some(RosterRefusal {
                code: codes::STS_ADMIN_1135,
                sentence: "This would remove the last Security Administrator \
                           of the realm, and the last one is never removed: \
                           nobody else could grant the role again. Grant it \
                           to somebody else first."
                    .to_string(),
                claim_key: None,
            });
        }
        // `SecurityRoster.stateKey()`.
        let key = format!("{}\n{}", self.realms()[r].id, was.join("\n"));
        if RosterClaim::held(&key) {
            return None;
        }
        Some(RosterRefusal {
            code: codes::STS_ADMIN_1136,
            sentence: "This removal of a Security Administrator needs the \
                       roster's claim, which keeps two removals of the last \
                       two apart; it was not made."
                .to_string(),
            claim_key: Some(key),
        })
    }

    /// `securityRosterPersonRefusal()`: a person's delete, where they are
    /// the last holder.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn roster_person_refusal(
        &self,
        r: usize,
        dn: &str,
    ) -> Option<RosterRefusal> {
        let roster = self.security_roster_dn(r);
        let stored = (!roster.is_empty())
            .then(|| self.get(r, &roster))
            .flatten()?;
        let holders = self.roster_holders(r, &stored.attributes);
        (holders == [normalize_dn(Some(dn))]).then(|| RosterRefusal {
            code: codes::STS_ADMIN_1135,
            sentence: format!(
                "{dn} is the last Security Administrator of the realm, and \
                 the last one is never removed: grant the role to somebody \
                 else first."
            ),
            claim_key: None,
        })
    }
}
