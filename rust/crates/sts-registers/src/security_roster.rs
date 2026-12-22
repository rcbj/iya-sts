// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
//
// SPDX-License-Identifier: BUSL-1.1

//! `common/security_roster.ts`: the claim that keeps two removals of the
//! last two Security Administrators apart (rcbj, 2026-12-19).
//!
//! Two nodes that each remove one of the last two people from the same
//! roster would each see the other person still there. So a removal the
//! directory cannot decide alone is refused naming the roster's state, that
//! state is claimed across the cluster, and the write is made again inside
//! the claim. One of the two wins it.

use serde_json::{json, Value};
use sts_core::errors::codes;

use crate::js;
use crate::outcome::Outcome;

/// The claim's scope.
pub const SCOPE: &str = "admin.security-revoke";
/// How long a claim is kept.
pub const CLAIM_TTL_MS: i64 = 10 * 1000;
/// The reason a write that needs the claim is refused with.
pub const NEEDS_CLAIM: &str = "security-roster-claim";

/// Why a claim could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotClaimed {
    /// Somebody else holds it.
    Used,
    /// The store that keeps claims could not be asked.
    Store,
}

/// `cluster/cluster_claims`, as the roster asks it: one claim of `key`
/// under [`SCOPE`] for [`CLAIM_TTL_MS`], in the realm `key` begins with.
pub trait RosterClaims: Send + Sync {
    /// The handle of the claim, to give back.
    fn claim(&self, key: &str) -> Result<String, NotClaimed>;
    /// Gives a claim back.
    fn release(&self, handle: &str);
}

/// `claimSentence(reason)`.
#[tracing::instrument(level = "debug")]
pub fn claim_sentence(reason: NotClaimed) -> &'static str {
    match reason {
        NotClaimed::Used => {
            "Another removal of a Security Administrator in this realm was \
             made from the same roster a moment ago. Try again in a few \
             seconds; the last one is never removed."
        }
        NotClaimed::Store => {
            "The removal of a Security Administrator could not be made \
             safely: the store that keeps two removals apart could not be \
             asked. Nothing was changed."
        }
    }
}

fn lost(reason: NotClaimed) -> Outcome {
    Outcome::marked(
        codes::STS_ADMIN_1136,
        json!({"ok": false, "errors": [claim_sentence(reason)]}),
    )
}

fn needs_claim(outcome: &Outcome) -> Option<String> {
    let answer = &outcome.answer;
    if answer.get("ok") != Some(&json!(false))
        || answer.get("reason") != Some(&json!(NEEDS_CLAIM))
    {
        return None;
    }
    let key = js::or_empty(answer.get("claimKey").filter(|k| js::truthy(k)));
    (!key.is_empty()).then_some(key)
}

/// `writeWithClaim(write, refusal)`: the write once and, when the directory
/// asks for the claim, again inside it. `write` is given the state it holds
/// a claim on, `""` for none, and changes nothing when it is refused.
#[tracing::instrument(level = "debug", skip_all)]
pub fn write_with_claim(
    claims: &dyn RosterClaims,
    write: impl Fn(&str) -> Outcome,
) -> Outcome {
    let first = write("");
    let Some(key) = needs_claim(&first) else {
        return first;
    };
    let handle = match claims.claim(&key) {
        Ok(handle) => handle,
        Err(reason) => {
            tracing::info!(
                ?reason,
                "security-roster: a removal was refused the roster's claim."
            );
            return lost(reason);
        }
    };
    let again = write(&key);
    if again.answer.get("ok") == Some(&Value::Bool(false)) {
        claims.release(&handle);
    }
    // The roster changed between the two writes: another removal's, so this
    // one is refused as the claim's loser is.
    if again.answer.get("reason") == Some(&json!(NEEDS_CLAIM)) {
        return lost(NotClaimed::Used);
    }
    again
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// One claim of a state at a time, as the cluster's claims are.
    #[derive(Default)]
    struct Claims {
        held: Mutex<Vec<String>>,
        down: bool,
    }

    impl RosterClaims for Claims {
        fn claim(&self, key: &str) -> Result<String, NotClaimed> {
            if self.down {
                return Err(NotClaimed::Store);
            }
            let mut held = self.held.lock().unwrap();
            if held.iter().any(|k| k == key) {
                return Err(NotClaimed::Used);
            }
            held.push(key.to_string());
            Ok(key.to_string())
        }
        fn release(&self, handle: &str) {
            self.held.lock().unwrap().retain(|k| k != handle);
        }
    }

    fn asks(key: &str) -> Outcome {
        Outcome::marked(
            codes::STS_ADMIN_1136,
            json!({"ok": false, "errors": ["x"], "reason": NEEDS_CLAIM,
                   "claimKey": key}),
        )
    }

    #[test]
    fn a_write_that_needs_no_claim_is_made_once() {
        let claims = Claims::default();
        let made = Mutex::new(0);
        let out = write_with_claim(&claims, |_| {
            *made.lock().unwrap() += 1;
            Outcome::ok(json!({"ok": true}))
        });
        assert!(!out.refused());
        assert_eq!(*made.lock().unwrap(), 1);
        assert!(claims.held.lock().unwrap().is_empty());
    }

    #[test]
    fn of_two_removals_from_one_roster_one_is_made() {
        let claims = Claims::default();
        let gate = std::sync::Barrier::new(2);
        let one = || {
            write_with_claim(&claims, |held| {
                if held.is_empty() {
                    gate.wait();
                    asks("default\nann\nbob")
                } else {
                    Outcome::ok(json!({"ok": true}))
                }
            })
        };
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(one);
            let b = s.spawn(one);
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.refused(), b.refused());
        let refused = if a.refused() { a } else { b };
        assert_eq!(refused.code, Some(codes::STS_ADMIN_1136));
        assert_eq!(
            refused.answer["errors"][0],
            json!(claim_sentence(NotClaimed::Used))
        );
    }

    #[test]
    fn a_store_that_cannot_be_asked_changes_nothing() {
        let claims = Claims {
            down: true,
            ..Claims::default()
        };
        let out = write_with_claim(&claims, |held| {
            assert!(held.is_empty(), "written without a claim");
            asks("default\nann")
        });
        assert_eq!(out.code, Some(codes::STS_ADMIN_1136));
        assert_eq!(
            out.answer["errors"][0],
            json!(claim_sentence(NotClaimed::Store))
        );
    }

    #[test]
    fn a_roster_that_moved_gives_the_claim_back() {
        let claims = Claims::default();
        let out = write_with_claim(&claims, |held| {
            asks(if held.is_empty() { "a" } else { "b" })
        });
        assert_eq!(out.code, Some(codes::STS_ADMIN_1136));
        assert!(out.answer.get("claimKey").is_none());
        assert!(claims.held.lock().unwrap().is_empty());
    }
}
