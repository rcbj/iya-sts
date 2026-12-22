// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CHAINS OF FULL HANDSHAKES, for the sessions that resume them
//! (`fromSocket()`, `rememberChain()`, `rememberHold()`,
//! `awaitResumedChain()`).
//!
//! A resumed TLS session carries the leaf alone, and no verdict of the
//! rules its full handshake was held to; both are remembered under the
//! leaf's digest, by every node. A resumption whose verdict never arrives is
//! treated as unverified: nothing here ever turns a doubt into a pass.
//!
//! The one-line accessors are a hot path and carry no span.

use std::sync::LazyLock;
use std::time::Duration;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use regex::Regex;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::listener::fingerprint_colon_hex;

use super::question::Presented;
use super::{Revocation, MAX_DEPTH};
use crate::ports::PresentedRow;

pub(super) const PRESENTED_CHAIN_ENTRIES: usize = 1024;
const PRESENTED_CHAIN_FLOOR_MS: i64 = 3_600_000;

/// A peer certificate, as the TLS stack read it off the connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handshake {
    pub leaf: Vec<u8>,
    /// Above the leaf; empty on a resumed session.
    pub chain: Vec<Vec<u8>>,
    /// Verified to an anchor, and passed the path rules.
    pub authorized: bool,
    pub resumed: bool,
}

/// What a resumed session still waits to learn of its full handshake.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pending {
    /// Whether it passed the path rules (`stsResumedHoldPending`).
    pub hold: bool,
    /// Whether the listener's own guards admitted it
    /// (`stsResumedGuardPending`).
    pub guard: bool,
    /// Only the verdict is wanted, and not the chain.
    pub verdict_only: bool,
}

/// `leafKey()`.
fn leaf_key(leaf: &[u8]) -> String {
    fingerprint_colon_hex(leaf).replace(':', "").to_lowercase()
}

static LISTENER_TIMEOUT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:tls|listener[A-Z][A-Za-z]*)\.sessionTimeoutS$")
        .map_err(|e| tracing::error!("revocation: {}", e))
        .ok()
});

impl Revocation {
    /// `presentedChainLifetimeMs()`: as long as any listener's session, and
    /// a minute; never less than an hour.
    fn presented_life_ms(&self) -> i64 {
        let longest = sts_core::settings::rows()
            .iter()
            .filter(|row| {
                LISTENER_TIMEOUT
                    .as_ref()
                    .is_some_and(|r| r.is_match(row.key))
            })
            .map(|row| self.rules.settings.value_of(row.key).as_int())
            .max()
            .unwrap_or(0);
        if longest > 0 {
            longest
                .saturating_add(60)
                .saturating_mul(1000)
                .max(PRESENTED_CHAIN_FLOOR_MS)
        } else {
            PRESENTED_CHAIN_FLOOR_MS
        }
    }

    /// Writes a leaf's row where what it says changed, or half its life is
    /// gone.
    fn remember_row(
        &self,
        leaf: &[u8],
        same: impl Fn(&PresentedRow) -> bool,
        change: impl Fn(&mut PresentedRow),
    ) {
        let (now, life) = (self.now(), self.presented_life_ms());
        self.chains.update(
            &leaf_key(leaf),
            PRESENTED_CHAIN_ENTRIES,
            &mut |held| {
                if held.is_some_and(|h| same(h) && h.until - now > life / 2) {
                    return None;
                }
                let mut row = held.cloned().unwrap_or_default();
                row.until = now.saturating_add(life);
                change(&mut row);
                Some(row)
            },
        );
    }

    /// `rememberChain()`.
    fn remember_chain(&self, leaf: &[u8], chain: &[Vec<u8>]) {
        let encoded: Vec<String> = chain
            .iter()
            .map(|der| BASE64_STANDARD.encode(der))
            .collect();
        self.remember_row(
            leaf,
            |held| held.chain == encoded,
            |row| row.chain.clone_from(&encoded),
        );
    }

    /// `rememberHold()`: whether a full handshake passed the path rules.
    #[tracing::instrument(level = "debug", skip(self, leaf))]
    pub fn remember_hold(&self, leaf: &[u8], ok: bool) {
        self.remember_row(
            leaf,
            |held| held.held == Some(ok),
            |row| row.held = Some(ok),
        );
    }

    /// `rememberGuardVerdict()`: whether the listener's guards admitted it.
    #[tracing::instrument(level = "debug", skip(self, leaf))]
    pub fn remember_guard_verdict(&self, leaf: &[u8], ok: bool) {
        self.remember_row(
            leaf,
            |held| held.guards == Some(ok),
            |row| row.guards = Some(ok),
        );
    }

    fn live_row(&self, key: &str) -> Option<PresentedRow> {
        let now = self.now();
        self.chains.get(key).filter(|row| row.until > now)
    }

    /// `rememberedHold()`; `None` where nothing is remembered.
    // Hot path: an accessor.
    pub fn remembered_hold(&self, leaf: &[u8]) -> Option<bool> {
        self.live_row(&leaf_key(leaf))?.held
    }

    /// `rememberedGuardVerdict()`.
    // Hot path: an accessor.
    pub fn remembered_guard_verdict(&self, leaf: &[u8]) -> Option<bool> {
        self.live_row(&leaf_key(leaf))?.guards
    }

    /// `rememberedChain()`.
    fn remembered_chain(&self, leaf: &[u8]) -> Vec<Vec<u8>> {
        let chain = self
            .live_row(&leaf_key(leaf))
            .map(|row| row.chain)
            .unwrap_or_default();
        self.presented.note(!chain.is_empty());
        chain
            .iter()
            .filter_map(|b64| BASE64_STANDARD.decode(b64).ok())
            .collect()
    }

    /// `fromSocket()`: what a connection presented, the chain of a resumed
    /// session put back. `None` where it presented no certificate. The
    /// door's `presented()` ends the chain at the anchor it verified to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_handshake(&self, seen: &Handshake) -> Option<Presented> {
        if seen.leaf.is_empty() {
            return None;
        }
        let mut chain: Vec<Vec<u8>> = Vec::new();
        for der in seen.chain.iter().take(MAX_DEPTH) {
            if *der != seen.leaf && !chain.contains(der) {
                chain.push(der.clone());
            }
        }
        if seen.authorized {
            if !chain.is_empty() {
                self.remember_chain(&seen.leaf, &chain);
            } else if seen.resumed {
                chain = self.remembered_chain(&seen.leaf);
            }
        }
        Some(Presented {
            leaf: seen.leaf.clone(),
            chain,
            verified: seen.authorized,
        })
    }

    /// Whether everything a resumed session waits for is here.
    fn arrived(&self, key: &str, chain_shown: bool, wait: Pending) -> bool {
        let row = self.live_row(key);
        let row = row.as_ref();
        let chain = row.is_some_and(|r| !r.chain.is_empty());
        if wait.hold {
            return chain && row.is_some_and(|r| r.held.is_some());
        }
        if wait.guard {
            let needs_chain = !wait.verdict_only && !chain_shown;
            return match row.and_then(|r| r.guards) {
                Some(false) => true,
                Some(true) => !needs_chain || chain,
                None => false,
            };
        }
        chain
    }

    /// `awaitResumedChain()`'s wait: for the row of the full handshake,
    /// which another node may have seen, up to `tls.resumedChainWaitMs`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn await_resumed(&self, seen: &Handshake, wait: Pending) -> bool {
        let chain_shown = seen.chain.iter().any(|der| *der != seen.leaf);
        if !seen.authorized
            || !seen.resumed
            || seen.leaf.is_empty()
            || (!wait.hold && !wait.guard && chain_shown)
        {
            return true;
        }
        let key = leaf_key(&seen.leaf);
        if self.arrived(&key, chain_shown, wait) {
            return true;
        }
        let budget_ms = self
            .rules
            .settings
            .value_of("tls.resumedChainWaitMs")
            .as_int()
            .max(0);
        let started = tokio::time::Instant::now();
        let deadline =
            started + Duration::from_millis(budget_ms.unsigned_abs());
        while tokio::time::timeout_at(deadline, self.chains.next_pull())
            .await
            .is_ok()
        {
            if self.arrived(&key, chain_shown, wait) {
                tracing::info!(
                    "revocation: a resumed TLS session's client-certificate chain arrived from another node after {}ms.",
                    started.elapsed().as_millis()
                );
                return true;
            }
        }
        if budget_ms > 0 {
            tracing::warn!(
                "{}revocation: a TLS session resumed here with a verified client certificate whose chain did not arrive from the node that saw it within {}ms (tls.resumedChainWaitMs); the request goes on with the leaf alone.",
                tag(codes::STS_TLS_0038),
                budget_ms
            );
        }
        false
    }

    /// `settleResumedHold()`: `Err` is why the connection is treated as
    /// unverified from here on. A verdict that did not arrive is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn settle_resumed(
        &self,
        leaf: &[u8],
        wait: Pending,
    ) -> Result<(), String> {
        if !wait.hold && !wait.guard {
            return Ok(());
        }
        let held = if wait.hold {
            self.remembered_hold(leaf)
        } else {
            self.remembered_guard_verdict(leaf)
        };
        let why = match held {
            Some(true) => return Ok(()),
            Some(false) => {
                "its full handshake was refused, and this session resumes it"
            }
            None => {
                "this session resumes a handshake no record of which \
                 reached this process"
            }
        };
        tracing::warn!(
            "{}tls: a resumed client certificate is treated as unverified: {}.",
            tag(codes::STS_TLS_0058),
            why
        );
        Err(format!("ERR_STS_PATH_RULES: {}", why))
    }
}
