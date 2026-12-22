// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `crypto.digest('sha256', …)` in hex, which is what a policy document, a
//! revision and an entry's name are known by here.
//!
//! A hot path (each document of a repository read), so it carries no span
//! (the logging rule's exemption).

/// The SHA-256 of some bytes, in lower-case hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
