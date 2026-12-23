// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SIGN-OUT ENDS OF A WALLET'S (`logout.ts` over `vc_offers.ts`,
//! `vc_verifier.ts` and `vc_issued.ts`): the pre-authorized codes a person
//! was given, a sign-in their wallet has answered and no browser has
//! collected, and what the credentials they hold may still do here.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_logout::ports::Oid4vcPort;
use sts_oid4vc::vp_answer::{Outcome, Refused, TransactionStore};
use sts_oid4vc::vp_request::Transaction;

use super::now_ms;
use super::wallet::Wallet;

/// Whether a wallet's answer signs somebody in and nobody has collected it.
fn waits(one: &Transaction) -> bool {
    one.sign_in.as_ref().is_some_and(|signing| {
        !signing.completed
            && signing
                .outcome
                .as_ref()
                .is_some_and(|said| said.person().is_ok())
    })
}

impl Oid4vcPort for Wallet {
    fn pre_authorized_codes(&self) -> Vec<(String, Json)> {
        let held = self.stores.pre_authorized();
        held.into_iter()
            .filter_map(|(digest, row)| match serde_json::to_value(row) {
                Ok(row) => Some((digest, row)),
                Err(e) => {
                    tracing::debug!("oid4vci: a code did not encode: {e}");
                    None
                }
            })
            .collect()
    }

    fn delete_pre_authorized_code(&self, digest: &str) {
        self.stores.withdraw_code(digest);
    }

    fn sign_ins_awaiting_collection(&self) -> Vec<Json> {
        let now = now_ms();
        let waiting = self
            .stores
            .transactions_where(|one| one.expires_ms >= now && waits(one));
        let mut out = Vec::new();
        for one in waiting {
            let said = one.sign_in.as_ref().and_then(|s| s.outcome.as_ref());
            let Some(Ok(person)) = said.map(Outcome::person) else {
                continue;
            };
            let decided = one
                .verdict
                .as_ref()
                .and_then(|v| chrono::DateTime::from_timestamp_millis(v.at_ms))
                .map(|at| {
                    at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                })
                .unwrap_or_default();
            out.push(json!({
                "state": one.state,
                "username": person.username,
                "subject": person.subject,
                "expires": one.expires_ms,
                "decidedAt": decided,
            }));
        }
        out
    }

    fn withdraw_sign_in(&self, state: &str, why: &str) -> bool {
        let Some(mut held) = self.stores.get(state).filter(waits) else {
            return false;
        };
        let refused = if why.is_empty() {
            Refused::new(
                codes::STS_VC_0070,
                "refusals.wallet.signInWithdrawn",
                Vec::new(),
            )
        } else {
            Refused::new(
                codes::STS_VC_0070,
                "refusals.wallet.signInWithdrawnBecause",
                vec![("why", why.to_string())],
            )
        };
        if let Some(signing) = held.sign_in.as_mut() {
            signing.outcome = Some(Outcome::refused(refused));
        }
        self.stores.put(&held);
        true
    }

    fn rows_for_subject(&self, subject: &str) -> Vec<Json> {
        let rows = self.issued(|register| register.rows_for(subject));
        rows.into_iter()
            .filter_map(|row| match serde_json::to_value(row) {
                Ok(row) => Some(row),
                Err(e) => {
                    tracing::debug!("vc: a row did not encode: {e}");
                    None
                }
            })
            .collect()
    }

    fn disown(&self, key: &str, why: &str) -> bool {
        self.issued(|register| register.disown(key, why))
    }
}
