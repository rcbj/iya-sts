// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The fixed constants of the family (`oidfed/properties.ts`), and the
//! bounds this port adds on what a remote document may make it do.

/// The most problems a resolution keeps to explain itself with.
pub const MAX_PROBLEMS: usize = 50;
/// The most Trust Marks of one entity that are looked at.
pub const MAX_MARKS: usize = 20;
/// The largest time a JavaScript `Date` holds, in milliseconds.
pub const MAX_DATE_MS: f64 = 8.64e15;
/// How long a node waits for the key another node is minting.
pub const MINT_WAIT_MS: u64 = 15_000;
pub const MINT_POLL_MS: u64 = 100;
/// The most expired registrations one run of the expiry job removes in one
/// piece.
pub const REMOVE_SLICE: usize = 25;

/// This port's own: the most statements of a Trust Chain that was handed
/// over, as `oidfed.maxChainDepth` bounds a chain that is walked.
pub const MAX_PRESENTED_STATEMENTS: usize = 32;
/// This port's own: the most chains one resolution assembles.
pub const MAX_CHAINS: usize = 64;
/// This port's own: the most steps a walk takes, over memory or the wire.
pub const MAX_STEPS: usize = 1024;
/// This port's own: the most keys of a JWK Set a statement may carry.
pub const MAX_JWKS_KEYS: usize = 256;
