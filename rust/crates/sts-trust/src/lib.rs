// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH CERTIFICATES THIS SERVICE TRUSTS, AND FOR WHAT (#444, phase 4, the
//! `trust` slice). `sts-pki` reads a certificate, builds a path and holds it
//! to RFC 5280; this crate decides which anchors a path may end at, which
//! rules the use case adds, and what its issuers have since taken back.
//!
//! | Module | Node file it ports |
//! |---|---|
//! | [`purposes`] | `certificate_trust.ts`'s `PURPOSES`: what a certificate is validated for |
//! | [`use_cases`] | `truststore_use_cases.ts`: what a truststore is assigned to |
//! | [`rules`] | paranoid PKI mode: whether a purpose's checks are in force, and why not |
//! | [`truststores`] | `truststores.ts`: the named truststores, built-ins, views and assignments |
//! | [`signers`] | `signer_truststore.ts`: a realm's signer truststore |
//! | [`shipped`] | `pki.js`'s shipped attestation roots, pinned by SHA-256 |
//! | [`revocation`] | `revocation_status.js`: the register, and outside CRLs and OCSP |
//! | [`realm_chain`] | `pki.js`'s `verifyLeaf()` and `verifySignerChain()` |
//! | [`checks`] | the door's verdict, its field checks and its counters |
//! | [`paths`] | `pki.js`'s `namedAnchors()`: the anchors held by name |
//! | [`door`] | `certificate_trust.ts`: the one door every certificate goes through |
//! | [`pins`] | `certificate_trust.ts`'s pinned-certificate audit |
//! | [`android`] | `attestation_revocation.ts`'s consultation of Google's status list |
//! | [`files`] | `outbound_tls.ts`'s reading of a file a setting names |
//! | [`outbound`] | `federation_http.ts`, `outbound_tls.ts` and `outbound_tls_profiles.ts`: what may be dialled, and how |
//!
//! NOTHING HERE TOUCHES THE NETWORK, THE DIRECTORY OR A SOCKET. Each is a
//! trait in [`ports`], filled by the crate that owns the thing, and a fetch
//! leaves only through [`ports::Outbound`] — vetted, bounded in bytes and in
//! time, made with no lock held, and shared by everybody waiting for the
//! same address ([`revocation`]'s single flight).
//!
//! A FAULT IS NOT AN ANSWER. A truststore that cannot be read is a
//! [`Fault`], which a caller has to treat as a refusal; Node throws at the
//! same places. A revocation answer that cannot be had is an `unknown`
//! verdict, which the policy accepts or refuses.
//!
//! Proved against Node by `tests/trust_vectors.rs` over `trust-node.json`
//! (`tests/tools/trust-vectors.js`).

#![forbid(unsafe_code)]
// A future is on the stack of whoever polls it, and once more at every step
// down to it. A stack that runs out ends the process, not the request.
#![cfg_attr(not(test), deny(clippy::large_futures))]

pub mod android;
pub mod checks;
pub mod door;
pub mod files;
pub mod material;
pub mod names;
pub mod outbound;
pub mod paths;
pub mod pins;
pub mod ports;
pub mod purposes;
pub mod realm_chain;
pub mod revocation;
pub mod rules;
pub mod shipped;
pub mod signers;
pub mod truststores;
pub mod use_cases;
pub mod write_rules;

/// Something this crate had to read could not be read: the directory, or a
/// realm that does not exist. Node throws here, and the caller refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub why: String,
}

impl Fault {
    // Hot path: a constructor, called while an answer is being made.
    pub fn new(why: impl Into<String>) -> Fault {
        Fault { why: why.into() }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Fault {}

/// A refusal of an administrator's act: Node's `{ ok: false, code, why }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: sts_core::errors::ErrorCode,
    pub why: String,
}

impl Refused {
    // Hot path: a constructor, called where the refusal is worded.
    pub fn new(
        code: sts_core::errors::ErrorCode,
        why: impl Into<String>,
    ) -> Refused {
        Refused {
            code,
            why: why.into(),
        }
    }
}

/// Why an act did not happen: it was refused, or the store failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActError {
    Refused(Refused),
    Fault(Fault),
}

impl From<Fault> for ActError {
    fn from(f: Fault) -> ActError {
        ActError::Fault(f)
    }
}

impl From<Refused> for ActError {
    fn from(r: Refused) -> ActError {
        ActError::Refused(r)
    }
}

/// A lock whose holder panicked still guards consistent data here: every
/// critical section in this crate is a map operation, never a fetch.
// Hot path: asked of every certificate, and no span.
pub(crate) fn locked<T>(
    m: &std::sync::Mutex<T>,
) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
