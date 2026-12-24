// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE MODE ALLOWS A JWE HERE. Node asks `common/mode.js` at the one
//! door every JWE passes through (`refuseCbcJwe()`, `common/crypto.js`), so
//! no caller can forget it. Here the policy is an option of the operation
//! and its default is product's, which refuses: an encryption that left it
//! out refused `A128CBC-HS256` in development, the very `enc` a client that
//! registers only an `alg` is given there.

use sts_core::mode::Mode;
use sts_crypto::jwe::JwePolicy;

/// The policy of the mode in force.
// A hot path: every sealed token asks it, so no span.
pub fn of(mode: &Mode) -> JwePolicy {
    JwePolicy {
        cbc: mode.allows_cbc_jwe(),
        legacy_hashes: mode.allows_legacy_hashes(),
    }
}
