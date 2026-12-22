// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HASHES NOBODY HOLDS (#2136, ASVS 5.0.0 6.3.8 and 11.2.4):
//! `common/crypto.js`'s `decoyPasswordHash()` and `authn/authn.ts`'s
//! `decoyRecoveryHash`.
//!
//! A refusal that needs no comparison came back at once where a wrong
//! password for a real person cost a whole derivation, and the difference
//! was the answer to "does this account exist". Those refusals verify what
//! was presented against one of these and drop the result.
//!
//! MADE ONCE PER PROCESS PER SPEC, from a random value nobody knows. The
//! password half is bounded, because a spec comes from the realms' password
//! policies and an administrator can make as many of those as they like:
//! past the bound the memo starts again, which costs one more hash.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use sts_crypto::error::CryptoResult;
use sts_crypto::random::random_token;
use sts_crypto::secrets::{
    hash_password, password_hash_spec, PasswordHashAsk, PasswordHashSpec,
};

use crate::backup_codes::BackupCodes;

/// `CommonProperties.DECOY_HASH_LIMIT`.
const LIMIT: usize = 32;

fn password_hashes() -> &'static Mutex<HashMap<String, String>> {
    static HELD: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    HELD.get_or_init(Mutex::default)
}

fn key_of(ask: &PasswordHashAsk) -> String {
    match password_hash_spec(ask) {
        PasswordHashSpec::Argon2id {
            memory,
            passes,
            parallelism,
        } => format!("argon2id:{memory}:{passes}:{parallelism}"),
        PasswordHashSpec::Scrypt { log_n, r, p } => {
            format!("scrypt:{log_n}:{r}:{p}")
        }
    }
}

/// `decoyPasswordHash(spec)`: a hash at this spec's parameters that no
/// password matches. The derivation runs outside the lock, so the first
/// refusal after a policy change holds nobody else up.
#[tracing::instrument(level = "debug", skip_all)]
pub fn password_hash(ask: &PasswordHashAsk) -> CryptoResult<String> {
    let key = key_of(ask);
    let held = password_hashes()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
        .cloned();
    if let Some(hash) = held {
        return Ok(hash);
    }
    let made = hash_password(&random_token(None)?, ask)?;
    let mut all = password_hashes()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if all.len() >= LIMIT {
        all.clear();
    }
    all.insert(key, made.clone());
    Ok(made)
}

/// `decoyRecoveryHash`: the hash of a recovery code nobody holds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recovery_code_hash(codes: &BackupCodes) -> String {
    static HELD: OnceLock<String> = OnceLock::new();
    HELD.get_or_init(|| codes.hash(&codes.generate_code(None)))
        .clone()
}
