// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Secrets this service keeps: `common/crypto.js`'s one-time passwords,
//! password and client-secret hashing, envelope encryption at rest and the
//! derived credentials.
//!
//! * [`hotp_code`] — RFC 4226 section 5.3, with RFC 6238's three digests.
//! * [`hash_secret`] / [`verify_secret`] — scrypt in the self-describing
//!   `$scrypt$N$r$p$salt$hash` form, the cost from the settings and clamped
//!   to the floor this module promises, verification against the
//!   parameters the stored value names.
//! * Envelope encryption (#391): a value sealed under a DATA encryption key
//!   — `$aesgcm$2$<dek id>$<iv>$<tag>$<ciphertext>`, or AES-256-SIV
//!   (RFC 5297) as `$aessiv$2$…` for a 64-byte key — and each DEK wrapped
//!   under the KEY-ENCRYPTION key as `$dekwrap$1$<iv>$<tag>$<ciphertext>`,
//!   bound to its id, scope, realm and class; or, where nothing persists,
//!   derived from it. [`Envelope`] counts every operation for
//!   `/admin/encryption`, process-wide, as Node's tally does.
//! * [`derive_shared_credential`] — the credential several processes reach
//!   independently.
//! * [`hash_password`] and the stored-hash questions (#847, #872): a
//!   PERSON'S password under the password policy's spec, argon2id in the
//!   PHC form or scrypt at OWASP's pairs (2^15, r=8, p=3 by default), and
//!   what the upgrade on sign-in asks of a stored value
//!   ([`stored_secret_parameters`], [`stored_secret_matches_spec`],
//!   [`stored_secret_is_weaker`]). [`verify_secret`] reads both forms.
//! * [`credential_digest`] (#614) — the name a store keeps in place of a
//!   bearer credential it only looks up, spends or compares.
//!
//! **ONE DIFFERENCE FROM NODE, AND IT IS A FIX.** Node's `constantTimeEquals()`
//! converts both sides to UTF-8 strings, so `verifySecret()` compares the
//! scrypt output with every byte that is not valid UTF-8 collapsed to U+FFFD
//! — two different outputs can compare equal. Here the bytes are compared.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use openssl::hash::MessageDigest;
use openssl::md::Md;
use openssl::pkey_ctx::{HkdfMode, PkeyCtx};
use openssl::sign::Signer;
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher, Crypter, Mode};
use sts_core::errors::codes;

use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes as random;

fn err(message: impl Into<String>) -> CryptoError {
    CryptoError::new(message)
}

fn hmac(
    md: MessageDigest,
    key: &[u8],
    data: &[&[u8]],
) -> CryptoResult<Vec<u8>> {
    let key = crate::mac::key(key)?;
    let mut signer = Signer::new(md, &key)?;
    for d in data {
        signer.update(d)?;
    }
    Ok(signer.sign_to_vec()?)
}

/// Equal bytes, in time that does not depend on where they differ.
pub fn constant_time_equals(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a, b)
}

// ---------------------------------------------------------------------------
// HOTP.
// ---------------------------------------------------------------------------

/// The digests an authenticator app may be asked for: `(name, hash)`.
pub const HOTP_ALGS: [&str; 3] = ["SHA1", "SHA256", "SHA512"];

fn hotp_md(algorithm: Option<&str>) -> CryptoResult<(String, MessageDigest)> {
    let name = algorithm.unwrap_or("SHA1").to_uppercase();
    let md = match name.as_str() {
        "SHA1" => MessageDigest::sha1(),
        "SHA256" => MessageDigest::sha256(),
        "SHA512" => MessageDigest::sha512(),
        _ => {
            return Err(err(format!(
                "hotp: \"{}\" is not one of {}.",
                algorithm.unwrap_or(""),
                HOTP_ALGS.join(", ")
            )))
        }
    };
    Ok((name, md))
}

/// `hotpCode()`: RFC 4226 section 5.3 over the shared secret's BYTES.
/// `digits` is clamped to 6–10, as Node clamps it.
pub fn hotp_code(
    key: &[u8],
    counter: u64,
    digits: Option<u32>,
    algorithm: Option<&str>,
) -> CryptoResult<String> {
    let (_, md) = hotp_md(algorithm)?;
    let digits = digits.unwrap_or(6).clamp(6, 10);
    if key.is_empty() {
        return Err(err(
            "hotp: the shared secret is empty, so no code can be derived from \
             it.",
        ));
    }
    let digest = hmac(md, key, &[&counter.to_be_bytes()])?;
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u64::from(digest[offset] & 0x7f) << 24)
        | (u64::from(digest[offset + 1]) << 16)
        | (u64::from(digest[offset + 2]) << 8)
        | u64::from(digest[offset + 3]);
    let code = binary % 10u64.pow(digits);
    Ok(format!("{:0width$}", code, width = digits as usize))
}

// ---------------------------------------------------------------------------
// scrypt.
// ---------------------------------------------------------------------------

pub const SCRYPT_KEYLEN: usize = 32;
pub const SCRYPT_SALT_BYTES: usize = 16;
pub const SCRYPT_MIN_LOG_N: u32 = 14;
pub const SCRYPT_MAX_LOG_N: u32 = 20;

/// The cost of a NEW hash, from `security.passwordHashLogN`, `…R` and
/// `…P`, clamped to the floor this module promises whatever the settings
/// say (`scryptParameters()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScryptCost {
    pub n: u64,
    pub r: u32,
    pub p: u32,
}

impl Default for ScryptCost {
    fn default() -> ScryptCost {
        ScryptCost {
            n: 32768,
            r: 8,
            p: 1,
        }
    }
}

impl ScryptCost {
    /// The settings' values, clamped: logN 14–20, r 8–16, p 1–8; a value
    /// that is absent keeps the default.
    pub fn from_settings(
        log_n: Option<i64>,
        r: Option<i64>,
        p: Option<i64>,
    ) -> ScryptCost {
        let clamp = |v: Option<i64>, lo: i64, hi: i64, d: i64| {
            v.map_or(d, |v| v.clamp(lo, hi))
        };
        let log_n =
            clamp(log_n, SCRYPT_MIN_LOG_N as i64, SCRYPT_MAX_LOG_N as i64, 15);
        ScryptCost {
            n: 1u64 << log_n,
            r: clamp(r, 8, 16, 8) as u32,
            p: clamp(p, 1, 8, 1) as u32,
        }
    }

    /// The cost the ambient realm's settings ask for, read through whoever
    /// has them.
    // Hot path (every secret hashed), so it carries no span.
    pub fn asked(setting: impl Fn(&str) -> Option<i64>) -> ScryptCost {
        ScryptCost::from_settings(
            setting("security.passwordHashLogN"),
            setting("security.passwordHashR"),
            setting("security.passwordHashP"),
        )
    }

    /// [`ScryptCost::asked`] of the settings themselves.
    // Hot path (every secret hashed), so it carries no span.
    pub fn of(settings: &sts_core::settings::Settings) -> ScryptCost {
        ScryptCost::asked(|key| Some(settings.value_of(key).as_int()))
    }

    fn maxmem(self) -> u64 {
        2 * 128 * u64::from(self.r) * (self.n + u64::from(self.p))
    }
}

fn scrypt(
    plain: &[u8],
    salt: &[u8],
    n: u64,
    r: u64,
    p: u64,
    maxmem: u64,
    len: usize,
) -> CryptoResult<Vec<u8>> {
    let mut out = vec![0u8; len];
    openssl::pkcs5::scrypt(plain, salt, n, r, p, maxmem, &mut out)?;
    Ok(out)
}

/// `hashSecret()`: the secret, hashed at `cost`, in the stored form.
pub fn hash_secret(plaintext: &str, cost: ScryptCost) -> CryptoResult<String> {
    let salt = random(SCRYPT_SALT_BYTES)?;
    let derived = scrypt(
        plaintext.as_bytes(),
        &salt,
        cost.n,
        u64::from(cost.r),
        u64::from(cost.p),
        cost.maxmem(),
        SCRYPT_KEYLEN,
    )?;
    Ok(format!(
        "$scrypt${}${}${}${}${}",
        cost.n,
        cost.r,
        cost.p,
        STANDARD.encode(&salt),
        STANDARD.encode(&derived)
    ))
}

/// `isHashedSecret()`: whether a stored value is one of this service's hash
/// forms — scrypt, or argon2id since #847.
pub fn is_hashed_secret(stored: &str) -> bool {
    stored.starts_with("$scrypt$") || stored.starts_with("$argon2id$")
}

/// JavaScript's `parseInt(s, 10)` as a finite number.
fn parse_int(s: &str) -> Option<u64> {
    let digits: String = s
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Node's lenient `Buffer.from(text, 'base64')`, for a caller elsewhere
/// reading what Node reads that way.
// No span: it reads one header's text, on a hot path.
pub fn node_base64(text: &str) -> Vec<u8> {
    lenient_b64(text)
}

/// Node's lenient `Buffer.from(text, 'base64')`.
fn lenient_b64(text: &str) -> Vec<u8> {
    use base64::alphabet;
    use base64::engine::{
        DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig,
    };
    let cleaned: String = text
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_')
        })
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let keep = cleaned.len() - if cleaned.len() % 4 == 1 { 1 } else { 0 };
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
    .decode(&cleaned[..keep])
    .unwrap_or_default()
}

/// A stored hash, read back (`decodeStoredSecret()`): the parameters it
/// names, its salt and the value it holds.
struct Decoded {
    params: StoredParameters,
    salt: Vec<u8>,
    expected: Vec<u8>,
}

/// `decodeStoredSecret()`: the scrypt or argon2id form, or `None` for a
/// value this service did not write or will not compute.
fn decode_stored_secret(stored: &str) -> Option<Decoded> {
    if stored.is_empty() {
        return None;
    }
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.get(1) == Some(&"argon2id") {
        return decode_argon2_secret(&parts);
    }
    if parts.len() != 7 || parts[1] != "scrypt" {
        return None;
    }
    let (Some(n), Some(r), Some(p)) = (
        parse_int(parts[2]),
        parse_int(parts[3]),
        parse_int(parts[4]),
    ) else {
        return None;
    };
    let salt = lenient_b64(parts[5]);
    let expected = lenient_b64(parts[6]);
    if expected.is_empty() {
        return None;
    }
    // THE STORED COST IS BOUNDED ON READ, as argon2id's is: a value naming
    // its own parameters must be able to name neither trivial ones nor a
    // cost every sign-in would pay. Out of bounds is no match, never an
    // error.
    let digits = [parts[2], parts[3], parts[4]]
        .iter()
        .all(|t| t.bytes().all(|b| b.is_ascii_digit()));
    if !digits || !scrypt_params_in_bounds(n, r, p, salt.len(), expected.len())
    {
        tracing::warn!(
            "{}crypto: a stored scrypt hash names parameters outside what \
             this service writes or will compute (N={}, r={}, p={}, {}-byte \
             hash) and is being treated as no match.",
            sts_core::log::tag(codes::STS_KEYS_0263),
            n,
            r,
            p,
            expected.len()
        );
        return None;
    }
    Some(Decoded {
        params: StoredParameters::Scrypt {
            n,
            r,
            p,
            keylen: expected.len(),
        },
        salt,
        expected,
    })
}

/// `scryptStoredParamsInBounds()`: the password policy's own limits, and a
/// hash of 16 to 64 bytes over a salt of at least 8.
fn scrypt_params_in_bounds(
    n: u64,
    r: u64,
    p: u64,
    salt_bytes: usize,
    hash_bytes: usize,
) -> bool {
    let within =
        |value: u64, limit: &Limit| (limit.min..=limit.max).contains(&value);
    let limits = &SCRYPT_PASSWORD_LIMITS;
    n.is_power_of_two()
        && within(u64::from(n.trailing_zeros()), &limits.log_n)
        && within(r, &limits.r)
        && within(p, &limits.p)
        && salt_bytes >= 8
        && (16..=64).contains(&hash_bytes)
}

/// Whether every character of a PHC field is in the standard base64
/// alphabet, unpadded (`/^[A-Za-z0-9+/]+$/`).
fn phc_field(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// `decodeArgon2Secret()`. The bounds are RFC 9106's below (m at least
/// 8 KiB per lane, t at least 1) and this module's ceilings above: a stored
/// value is verified at the cost it names, which may be lower than a NEW
/// hash's floor, but a hand-written `m=4194304` must not make every sign-in
/// allocate four gibibytes.
fn decode_argon2_secret(parts: &[&str]) -> Option<Decoded> {
    // ['', 'argon2id', 'v=19', 'm=…,t=…,p=…', salt, hash]
    if parts.len() != 6 || parts[2] != format!("v={}", ARGON2_VERSION) {
        return None;
    }
    let field = |text: &str, name: &str, most: usize| -> Option<u64> {
        let digits = text.strip_prefix(name)?;
        if digits.is_empty()
            || digits.len() > most
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        digits.parse().ok()
    };
    let params: Vec<&str> = parts[3].split(',').collect();
    let (Some(memory), Some(passes), Some(parallelism)) = (
        params.first().and_then(|t| field(t, "m=", 8)),
        params.get(1).and_then(|t| field(t, "t=", 3)),
        params.get(2).and_then(|t| field(t, "p=", 3)),
    ) else {
        return None;
    };
    if params.len() != 3 || !phc_field(parts[4]) || !phc_field(parts[5]) {
        return None;
    }
    let salt = lenient_b64(parts[4]);
    let expected = lenient_b64(parts[5]);
    if !(1..=ARGON2_LIMITS.parallelism.max).contains(&parallelism)
        || !(1..=ARGON2_LIMITS.passes.max).contains(&passes)
        || memory < 8 * parallelism
        || memory > ARGON2_LIMITS.memory.max
        || salt.len() < 8
        || expected.len() < 4
    {
        tracing::warn!(
            "{}crypto: a stored argon2id hash names parameters outside what \
             this service will compute (m={} KiB, t={}, p={}) and is being \
             treated as no match.",
            sts_core::log::tag(codes::STS_KEYS_0156),
            memory,
            passes,
            parallelism
        );
        return None;
    }
    Some(Decoded {
        params: StoredParameters::Argon2id {
            memory,
            passes,
            parallelism,
            keylen: expected.len(),
        },
        salt,
        expected,
    })
}

/// `verifySecret()`: whether a presented secret matches a stored scrypt or
/// argon2id form, in constant time. `false` — never an error — for no
/// match, a value this service did not write, or parameters it cannot
/// compute.
pub fn verify_secret(plaintext: &str, stored: &str) -> bool {
    let Some(spec) = decode_stored_secret(stored) else {
        return false;
    };
    let derived = match spec.params {
        StoredParameters::Argon2id {
            memory,
            passes,
            parallelism,
            keylen,
        } => {
            argon2id(plaintext, &spec.salt, memory, passes, parallelism, keylen)
                .map_err(|e| {
                    tracing::warn!(
                    "{}crypto: a stored argon2id hash could not be computed \
                     here and is being treated as no match: {}",
                    sts_core::log::tag(codes::STS_KEYS_0156),
                    e
                );
                })
        }
        StoredParameters::Scrypt { n, r, p, keylen } => scrypt(
            plaintext.as_bytes(),
            &spec.salt,
            n,
            r,
            p,
            128u64.saturating_mul(n).saturating_mul(r).saturating_mul(2),
            keylen,
        )
        .map_err(|e| {
            tracing::warn!(
                "{}crypto: a stored secret names scrypt parameters this \
                 process cannot compute and is being treated as no match: {}",
                sts_core::log::tag(codes::STS_KEYS_0005),
                e
            );
        }),
    };
    derived.is_ok_and(|d| constant_time_equals(&d, &spec.expected))
}

// ---------------------------------------------------------------------------
// A PERSON'S PASSWORD (#847, #872): argon2id or scrypt under the password
// policy's spec. `hash_secret()` above stays scrypt at the settings' cost for
// every other secret — a client secret, a reset token, a recovery code, an
// app password — which was rcbj's decision 3 on #847.
//
// Node falls back to scrypt (STS-KEYS-0155) on a runtime with no argon2;
// OpenSSL 3.2 and later always has one, and this crate builds 3.6, so that
// branch has nothing to port.
// ---------------------------------------------------------------------------

pub const ARGON2_SALT_BYTES: usize = 16;
pub const ARGON2_TAG_BYTES: usize = 32;
pub const ARGON2_VERSION: u32 = 19;

/// One parameter's bounds and default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub min: u64,
    pub max: u64,
    pub dflt: u64,
}

/// `ARGON2_LIMITS`: OWASP's floor (m=19 MiB, t=2, p=1) and the ceilings.
pub struct Argon2Limits {
    pub memory: Limit,
    pub passes: Limit,
    pub parallelism: Limit,
}

pub const ARGON2_LIMITS: Argon2Limits = Argon2Limits {
    memory: Limit {
        min: 19456,
        max: 1_048_576,
        dflt: 19456,
    },
    passes: Limit {
        min: 2,
        max: 16,
        dflt: 2,
    },
    parallelism: Limit {
        min: 1,
        max: 16,
        dflt: 1,
    },
};

/// `SCRYPT_PASSWORD_LIMITS`: the default is 2^15, r=8, p=3 (#872), one of
/// OWASP's pairs; p's field minimum stays 1 so a stored p=1 hash verifies.
pub struct ScryptPasswordLimits {
    pub log_n: Limit,
    pub r: Limit,
    pub p: Limit,
}

pub const SCRYPT_PASSWORD_LIMITS: ScryptPasswordLimits = ScryptPasswordLimits {
    log_n: Limit {
        min: 13,
        max: 20,
        dflt: 15,
    },
    r: Limit {
        min: 8,
        max: 16,
        dflt: 8,
    },
    p: Limit {
        min: 1,
        max: 16,
        dflt: 3,
    },
};

/// `PASSWORD_HASH_ALGORITHMS`, scrypt first: the default (rcbj,
/// 2026-10-22).
pub const PASSWORD_HASH_ALGORITHMS: [&str; 2] = ["scrypt", "argon2id"];

/// `scryptOwaspMinP()`: the least p OWASP's table lists at r=8 for a cost.
pub fn scrypt_owasp_min_p(log_n: u64) -> u64 {
    match log_n {
        17.. => 1,
        16 => 2,
        15 => 3,
        14 => 5,
        13 => 10,
        _ => 10,
    }
}

/// What a password policy asks a new hash to be written under: the
/// algorithm's name and each parameter as the policy holds it (`None` for
/// one it leaves out). Every number is clamped, so a value that reached a
/// policy some way its checks did not see cannot make this module write a
/// hash cheaper than OWASP's minimum.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PasswordHashAsk {
    pub algorithm: Option<String>,
    pub memory: Option<f64>,
    pub passes: Option<f64>,
    pub parallelism: Option<f64>,
    pub log_n: Option<f64>,
    pub r: Option<f64>,
    pub p: Option<f64>,
}

/// The hash a new password is written under (`passwordHashSpec()`'s
/// answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordHashSpec {
    Argon2id {
        memory: u64,
        passes: u64,
        parallelism: u64,
    },
    Scrypt {
        log_n: u64,
        r: u64,
        p: u64,
    },
}

/// `clampInt()`: absent or not finite is the fallback; otherwise floored and
/// held to the bounds.
fn clamp_int(value: Option<f64>, limit: Limit) -> u64 {
    match value {
        Some(v) if v.is_finite() => {
            (v.floor().max(limit.min as f64).min(limit.max as f64)) as u64
        }
        _ => limit.dflt,
    }
}

/// `passwordHashSpec()`: argon2id when asked for, scrypt otherwise, each
/// clamped to its floors and ceilings; scrypt's p raised to OWASP's table
/// for its N.
pub fn password_hash_spec(ask: &PasswordHashAsk) -> PasswordHashSpec {
    if ask.algorithm.as_deref() == Some("argon2id") {
        let l = &ARGON2_LIMITS;
        return PasswordHashSpec::Argon2id {
            memory: clamp_int(ask.memory, l.memory),
            passes: clamp_int(ask.passes, l.passes),
            parallelism: clamp_int(ask.parallelism, l.parallelism),
        };
    }
    let l = &SCRYPT_PASSWORD_LIMITS;
    let log_n = clamp_int(ask.log_n, l.log_n);
    let r = clamp_int(ask.r, l.r);
    let asked_p = clamp_int(ask.p, l.p);
    let p = l.p.max.min(asked_p.max(scrypt_owasp_min_p(log_n)));
    PasswordHashSpec::Scrypt { log_n, r, p }
}

fn argon2id(
    plaintext: &str,
    salt: &[u8],
    memory: u64,
    passes: u64,
    parallelism: u64,
    keylen: usize,
) -> CryptoResult<Vec<u8>> {
    let narrow = |v: u64| {
        u32::try_from(v).map_err(|_| err("an argon2id parameter is too large"))
    };
    let mut out = vec![0u8; keylen];
    openssl::kdf::argon2id(
        None,
        plaintext.as_bytes(),
        salt,
        None,
        None,
        narrow(passes)?,
        narrow(parallelism)?,
        narrow(memory)?,
        &mut out,
    )?;
    Ok(out)
}

/// A PHC base64 field: the standard alphabet, no padding.
fn phc_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes).trim_end_matches('=').to_string()
}

/// `hashPassword()`: a PERSON'S password under the policy's spec, as
/// `$argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<hash>` or
/// `$scrypt$N$r$p$salt$hash`. It blocks for the whole derivation; an async
/// caller runs it under `spawn_blocking` (`hashPasswordAsync()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn hash_password(
    plaintext: &str,
    ask: &PasswordHashAsk,
) -> CryptoResult<String> {
    match password_hash_spec(ask) {
        PasswordHashSpec::Argon2id {
            memory,
            passes,
            parallelism,
        } => {
            let salt = random(ARGON2_SALT_BYTES)?;
            let tag = argon2id(
                plaintext,
                &salt,
                memory,
                passes,
                parallelism,
                ARGON2_TAG_BYTES,
            )?;
            Ok(format!(
                "$argon2id$v={}$m={},t={},p={}${}${}",
                ARGON2_VERSION,
                memory,
                passes,
                parallelism,
                phc_b64(&salt),
                phc_b64(&tag)
            ))
        }
        PasswordHashSpec::Scrypt { log_n, r, p } => {
            let n = 1u64 << log_n;
            let salt = random(SCRYPT_SALT_BYTES)?;
            let derived = scrypt(
                plaintext.as_bytes(),
                &salt,
                n,
                r,
                p,
                2 * 128 * r * (n + p),
                SCRYPT_KEYLEN,
            )?;
            Ok(format!(
                "$scrypt${}${}${}${}${}",
                n,
                r,
                p,
                STANDARD.encode(&salt),
                STANDARD.encode(&derived)
            ))
        }
    }
}

/// What a stored hash names (`storedSecretParameters()`), never its salt or
/// value. scrypt's N is kept as written: Node's `logN` is `Math.log2(N)`,
/// which is not a whole number for an N that is not a power of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredParameters {
    Argon2id {
        memory: u64,
        passes: u64,
        parallelism: u64,
        keylen: usize,
    },
    Scrypt {
        n: u64,
        r: u64,
        p: u64,
        keylen: usize,
    },
}

/// `storedSecretParameters()`, or `None` for a value this module did not
/// write.
pub fn stored_secret_parameters(stored: &str) -> Option<StoredParameters> {
    decode_stored_secret(stored).map(|d| d.params)
}

/// `storedSecretMatchesSpec()`: whether a stored password hash is already
/// what a new one would be under this spec — the same algorithm, every
/// parameter the same, and the output length this module writes.
pub fn stored_secret_matches_spec(stored: &str, ask: &PasswordHashAsk) -> bool {
    match (stored_secret_parameters(stored), password_hash_spec(ask)) {
        (
            Some(StoredParameters::Argon2id {
                memory,
                passes,
                parallelism,
                keylen,
            }),
            PasswordHashSpec::Argon2id {
                memory: m,
                passes: t,
                parallelism: p,
            },
        ) => {
            memory == m
                && passes == t
                && parallelism == p
                && keylen == ARGON2_TAG_BYTES
        }
        (
            Some(StoredParameters::Scrypt { n, r, p, keylen }),
            PasswordHashSpec::Scrypt {
                log_n,
                r: wr,
                p: wp,
            },
        ) => {
            log_n < 64
                && n == 1u64 << log_n
                && r == wr
                && p == wp
                && keylen == SCRYPT_KEYLEN
        }
        _ => false,
    }
}

/// `storedSecretIsWeaker()`: whether a stored password hash costs strictly
/// less than a new one under this spec (N·r·p for scrypt, memory·passes for
/// argon2id), or names the other algorithm. An unreadable value is not
/// weaker, and an equal cost under other parameters is not either (#872):
/// a stronger hash is never rewritten down.
pub fn stored_secret_is_weaker(stored: &str, ask: &PasswordHashAsk) -> bool {
    let Some(held) = stored_secret_parameters(stored) else {
        return false;
    };
    // Node's arithmetic is in doubles; so is this, so a huge stored N
    // compares as Node compares it rather than overflowing.
    match (held, password_hash_spec(ask)) {
        (
            StoredParameters::Argon2id { memory, passes, .. },
            PasswordHashSpec::Argon2id {
                memory: m,
                passes: t,
                ..
            },
        ) => (memory as f64) * (passes as f64) < (m as f64) * (t as f64),
        (
            StoredParameters::Scrypt { n, r, p, .. },
            PasswordHashSpec::Scrypt {
                log_n,
                r: wr,
                p: wp,
            },
        ) => {
            (n as f64) * (r as f64) * (p as f64)
                < 2f64.powi(log_n as i32) * (wr as f64) * (wp as f64)
        }
        _ => true,
    }
}

/// `credentialDigest()` (#614): the base64url SHA-256 a store keeps in
/// place of a bearer credential — an authorization code, a device code, a
/// `request_uri`, an artifact handle, a nonce or a token — so that a heap
/// snapshot, a replicated change or a sealed row yields nothing that can
/// be presented. 43 characters.
pub fn credential_digest(value: &str) -> CryptoResult<String> {
    let digest =
        openssl::hash::hash(MessageDigest::sha256(), value.as_bytes())?;
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

// ---------------------------------------------------------------------------
// The key-encryption key and the accounting.
// ---------------------------------------------------------------------------

pub const KEK_KEY_BYTES: usize = 32;
pub const KEK_IV_BYTES: usize = 12;
pub const SIV_KEY_BYTES: usize = 64;
pub const SIV_NONCE_BYTES: usize = 16;
const BLOCK: usize = 16;
pub const DEK_ENVELOPE_VERSION: &str = "2";
/// A value BOUND to the record it belongs to.
pub const DEK_BOUND_ENVELOPE_VERSION: &str = "3";
const DEK_BINDING_INFO: &str = "sts envelope binding v1|";
const DEK_WRAP_INFO: &str = "sts dek wrapping v1";
const DEK_DERIVE_INFO: &str = "sts derived dek v1|";
const DEK_ID_INFO: &str = "sts derived dek id v1";

/// A key-encryption key as a provider handed it back.
pub enum KekInput<'a> {
    Bytes(&'a [u8]),
    Text(&'a str),
}

fn kek_refused(message: String) -> CryptoError {
    CryptoError::coded(
        format!("{}{}", sts_core::log::tag(codes::STS_KEYS_0002), message),
        codes::STS_KEYS_0002,
    )
}

/// `/^[\x20-\x7e\u00a0-\ufffc]+$/u`: text somebody typed. A replacement
/// character is a byte of a raw key file that is not UTF-8, and it is the
/// end of the range on purpose.
fn is_printable(text: &str) -> bool {
    text.chars()
        .all(|c| matches!(c, ' '..='~' | '\u{a0}'..='\u{fffc}'))
}

/// `kekBytes()`: raw bytes, else hex, else base64 or base64url in its one
/// canonical encoding — at least 32 bytes, refused rather than stretched.
///
/// **A PASSPHRASE IS NOT A KEY** (STS-KEYS-0262): printable text that is
/// neither is refused in both modes. Unprintable text is the raw octets of a
/// key file as the file provider's UTF-8 reading left them, and is used as
/// it is, because stored data is sealed under exactly those bytes. Letters
/// only and unpadded is the one form a phrase and a key can share: read as
/// base64, as it always was, and said (STS-KEYS-0264).
pub fn kek_bytes(value: KekInput) -> CryptoResult<Vec<u8>> {
    match value {
        KekInput::Bytes(b) => {
            if b.len() < KEK_KEY_BYTES {
                return Err(kek_refused(format!(
                    "the key-encryption key is {} bytes and at least {} are required",
                    b.len(),
                    KEK_KEY_BYTES
                )));
            }
            Ok(b.to_vec())
        }
        KekInput::Text(t) => {
            let text = t.trim();
            if text.is_empty() {
                return Err(kek_refused(
                    "the key-encryption key is empty".to_string(),
                ));
            }
            if text.len() >= KEK_KEY_BYTES * 2
                && text.chars().all(|c| c.is_ascii_hexdigit())
            {
                // Node's Buffer.from(hex) stops at an odd trailing digit.
                let even = &text[..text.len() - text.len() % 2];
                return Ok((0..even.len())
                    .step_by(2)
                    .map(|i| {
                        u8::from_str_radix(&even[i..i + 2], 16).unwrap_or(0)
                    })
                    .collect());
            }
            let body = text.trim_end_matches('=');
            let padding = text.len() - body.len();
            if padding <= 2
                && !body.is_empty()
                && body.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '+' | '/' | '_' | '-')
                })
            {
                let decoded = lenient_b64(text);
                let canonical = URL_SAFE_NO_PAD.encode(&decoded)
                    == body.replace('+', "-").replace('/', "_");
                if canonical && decoded.len() >= KEK_KEY_BYTES {
                    if text.bytes().all(|b| b.is_ascii_alphabetic()) {
                        tracing::warn!(
                            "{}crypto: the key-encryption key is unpadded \
                             base64 made only of letters, which cannot be \
                             told from a typed passphrase. It is read as \
                             base64 ({} bytes); supply the same bytes as hex \
                             or as padded base64 so that it is never \
                             ambiguous.",
                            sts_core::log::tag(codes::STS_KEYS_0264),
                            decoded.len()
                        );
                    }
                    return Ok(decoded);
                }
            }
            let raw = text.as_bytes();
            if raw.len() < KEK_KEY_BYTES {
                return Err(kek_refused(format!(
                    "the key-encryption key decodes to {} bytes and at least {} \
                     are required. Generate one with `openssl rand -base64 32`.",
                    raw.len(),
                    KEK_KEY_BYTES
                )));
            }
            if is_printable(text) {
                return Err(CryptoError::coded(
                    format!(
                        "{}the key-encryption key is text that is neither \
                         hex (64 or more hex digits) nor base64 decoding to \
                         at least {} bytes, and a passphrase is not a key. \
                         Generate one with `openssl rand -base64 32`.",
                        sts_core::log::tag(codes::STS_KEYS_0262),
                        KEK_KEY_BYTES
                    ),
                    codes::STS_KEYS_0262,
                ));
            }
            Ok(raw.to_vec())
        }
    }
}

/// One label's figures, and the totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KekCounts {
    pub label: String,
    pub encryptions: u64,
    pub decryptions: u64,
    pub failures: u64,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub first_at: u64,
    pub last_at: u64,
}

/// `kekAccounting()`: what this process has sealed and opened.
#[derive(Clone, Debug, Default)]
pub struct KekAccounting {
    pub totals: KekCounts,
    pub started_at: u64,
    pub labels: Vec<KekCounts>,
}

#[derive(Clone, Copy)]
enum Op {
    Encryption,
    Decryption,
    Failure,
}

struct Tally {
    totals: KekCounts,
    started_at: u64,
    by_label: BTreeMap<String, KekCounts>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Process-wide, as the key-encryption key is the process's.
static TALLY: LazyLock<Mutex<Tally>> = LazyLock::new(|| {
    Mutex::new(Tally {
        totals: KekCounts::default(),
        started_at: now_ms(),
        by_label: BTreeMap::new(),
    })
});

const UNLABELLED: &str = "(unlabelled)";

fn count(label: Option<&str>, op: Op, plain: usize, cipher: usize) {
    let now = now_ms();
    let Ok(mut tally) = TALLY.lock() else {
        return;
    };
    let id = label
        .filter(|l| !l.is_empty())
        .unwrap_or(UNLABELLED)
        .to_string();
    bump(&mut tally.totals, op, plain, cipher, now);
    let row = tally
        .by_label
        .entry(id.clone())
        .or_insert_with(|| KekCounts {
            label: id,
            ..KekCounts::default()
        });
    bump(row, op, plain, cipher, now);
}

fn bump(c: &mut KekCounts, op: Op, plain: usize, cipher: usize, now: u64) {
    match op {
        Op::Encryption => c.encryptions += 1,
        Op::Decryption => c.decryptions += 1,
        Op::Failure => c.failures += 1,
    }
    c.plaintext_bytes += plain as u64;
    c.ciphertext_bytes += cipher as u64;
    if c.first_at == 0 {
        c.first_at = now;
    }
    c.last_at = now;
}

/// A copy of the tally, the labels busiest first.
pub fn kek_accounting() -> KekAccounting {
    let Ok(tally) = TALLY.lock() else {
        return KekAccounting::default();
    };
    let mut labels: Vec<KekCounts> = tally.by_label.values().cloned().collect();
    labels.sort_by(|a, b| {
        (b.encryptions + b.decryptions)
            .cmp(&(a.encryptions + a.decryptions))
            .then_with(|| a.label.cmp(&b.label))
    });
    KekAccounting {
        totals: tally.totals.clone(),
        started_at: tally.started_at,
        labels,
    }
}

// ---------------------------------------------------------------------------
// AES-SIV (RFC 5297) with a 512-bit key.
// ---------------------------------------------------------------------------

fn aes_ecb(key: &[u8], block: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut c = Crypter::new(Cipher::aes_256_ecb(), Mode::Encrypt, key, None)?;
    c.pad(false);
    let mut out = vec![0u8; block.len() + BLOCK];
    let n = c.update(block, &mut out)?;
    let m = c.finalize(&mut out[n..])?;
    out.truncate(n + m);
    Ok(out)
}

fn dbl(block: &[u8]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    let mut carry = 0u8;
    for i in (0..BLOCK).rev() {
        out[i] = (block[i] << 1) | carry;
        carry = block[i] >> 7;
    }
    if block[0] & 0x80 != 0 {
        out[BLOCK - 1] ^= 0x87;
    }
    out
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn pad(bytes: &[u8]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    out[..bytes.len()].copy_from_slice(bytes);
    out[bytes.len()] = 0x80;
    out
}

/// AES-256-CMAC (RFC 4493).
fn cmac(key: &[u8], message: &[u8]) -> CryptoResult<Vec<u8>> {
    let k1 = dbl(&aes_ecb(key, &[0u8; BLOCK])?);
    let k2 = dbl(&k1);
    let n = message.len().div_ceil(BLOCK).max(1);
    let whole = !message.is_empty() && message.len() % BLOCK == 0;
    let last_start = (n - 1) * BLOCK;
    let last = if whole {
        xor(&message[last_start..last_start + BLOCK], &k1)
    } else {
        xor(&pad(&message[last_start..]), &k2)
    };
    let mut c = Crypter::new(
        Cipher::aes_256_cbc(),
        Mode::Encrypt,
        key,
        Some(&[0u8; BLOCK]),
    )?;
    c.pad(false);
    let mut input = message[..last_start].to_vec();
    input.extend(last);
    let mut out = vec![0u8; input.len() + BLOCK];
    let w = c.update(&input, &mut out)?;
    let f = c.finalize(&mut out[w..])?;
    out.truncate(w + f);
    Ok(out[out.len() - BLOCK..].to_vec())
}

fn s2v(
    key: &[u8],
    components: &[&[u8]],
    plaintext: &[u8],
) -> CryptoResult<Vec<u8>> {
    let mut d = cmac(key, &[0u8; BLOCK])?;
    for c in components {
        d = xor(&dbl(&d), &cmac(key, c)?);
    }
    let t = if plaintext.len() >= BLOCK {
        let mut t = plaintext.to_vec();
        let at = t.len() - BLOCK;
        let tail = xor(&t[at..], &d);
        t[at..].copy_from_slice(&tail);
        t
    } else {
        xor(&dbl(&d), &pad(plaintext))
    };
    cmac(key, &t)
}

fn siv_ctr(key: &[u8], siv: &[u8], bytes: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut q = siv.to_vec();
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    Ok(openssl::symm::encrypt(
        Cipher::aes_256_ctr(),
        key,
        Some(&q),
        bytes,
    )?)
}

/// AES-SIV encryption under a 64-byte key: the synthetic IV, then the
/// ciphertext.
pub fn aes_siv_encrypt(
    key: &[u8],
    plaintext: &[u8],
    components: &[&[u8]],
) -> CryptoResult<Vec<u8>> {
    if key.len() != SIV_KEY_BYTES {
        return Err(err(format!(
            "an AES-256-SIV key is {} bytes",
            SIV_KEY_BYTES
        )));
    }
    let siv = s2v(&key[..32], components, plaintext)?;
    let mut out = siv.clone();
    out.extend(siv_ctr(&key[32..], &siv, plaintext)?);
    Ok(out)
}

/// AES-SIV decryption; an error when the synthetic IV does not verify.
pub fn aes_siv_decrypt(
    key: &[u8],
    sealed: &[u8],
    components: &[&[u8]],
) -> CryptoResult<Vec<u8>> {
    if key.len() != SIV_KEY_BYTES {
        return Err(err(format!(
            "an AES-256-SIV key is {} bytes",
            SIV_KEY_BYTES
        )));
    }
    if sealed.len() < BLOCK {
        return Err(err("an AES-SIV ciphertext is at least 16 bytes"));
    }
    let (siv, body) = sealed.split_at(BLOCK);
    let plain = siv_ctr(&key[32..], siv, body)?;
    let check = s2v(&key[..32], components, &plain)?;
    if !constant_time_equals(&check, siv) {
        return Err(err("the AES-SIV synthetic IV does not verify"));
    }
    Ok(plain)
}

// ---------------------------------------------------------------------------
// The envelope.
// ---------------------------------------------------------------------------

fn dek_id_ok(id: &str) -> bool {
    (8..=200).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// What a version-3 value is bound to: its DEK's class and
/// [`binding_digest`] of the record it belongs to.
#[derive(Clone, Copy, Debug)]
pub struct Bound<'a> {
    pub cls: &'a str,
    pub digest: &'a str,
}

impl Bound<'_> {
    /// `boundOrNull()`: neither may carry a `$` or a `|` into the envelope.
    fn check(&self) -> CryptoResult<()> {
        let cls_ok = (1..=48).contains(&self.cls.len())
            && self
                .cls
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'));
        if cls_ok && binding_ok(self.digest) {
            return Ok(());
        }
        Err(err(
            "a bound envelope needs a data class and a binding digest",
        ))
    }
}

/// A binding digest: base64url SHA-256, 43 characters.
fn binding_ok(digest: &str) -> bool {
    digest.len() == 43
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// `bindingDigest()`: what a bound envelope carries in place of the record's
/// name, so a reader of the store can tell that a value is bound and not to
/// what.
#[tracing::instrument(level = "debug", skip_all)]
pub fn binding_digest(binding: &str) -> CryptoResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(openssl::hash::hash(
        MessageDigest::sha256(),
        format!("{}{}", DEK_BINDING_INFO, binding).as_bytes(),
    )?))
}

/// `envelopeAad()`: the version and the DEK id, and for a bound value the
/// class and the binding digest as well.
fn envelope_aad(dek_id: &str, bound: Option<&Bound>) -> Vec<u8> {
    match bound {
        Some(b) => format!(
            "sts envelope v{}|{}|{}|{}",
            DEK_BOUND_ENVELOPE_VERSION, dek_id, b.cls, b.digest
        ),
        None => format!("sts envelope v{}|{}", DEK_ENVELOPE_VERSION, dek_id),
    }
    .into_bytes()
}

/// An envelope of either version, in its parts (`envelopeParts()`).
struct EnvelopeParts<'a> {
    siv: bool,
    dek_id: &'a str,
    /// Empty for a version-2 value.
    binding: &'a str,
    /// The IV or nonce, the tag or synthetic IV, the ciphertext.
    fields: [&'a str; 3],
}

fn envelope_parts(stored: &str) -> Option<EnvelopeParts<'_>> {
    let parts: Vec<&str> = stored.split('$').collect();
    let siv = match parts.get(1) {
        Some(&"aesgcm") => false,
        Some(&"aessiv") => true,
        _ => return None,
    };
    let dek_id = *parts.get(3)?;
    if !dek_id_ok(dek_id) {
        return None;
    }
    let (binding, fields) = match (parts.len(), parts[2]) {
        (7, DEK_ENVELOPE_VERSION) => ("", &parts[4..]),
        (8, DEK_BOUND_ENVELOPE_VERSION) if binding_ok(parts[4]) => {
            (parts[4], &parts[5..])
        }
        _ => return None,
    };
    Some(EnvelopeParts {
        siv,
        dek_id,
        binding,
        fields: [fields[0], fields[1], fields[2]],
    })
}

/// `storedTagRefusal()`: a stored tag that is not GCM's full 128 bits is
/// refused before the cipher (ASVS 5.0.0 11.3.3), since OpenSSL takes one
/// from 4 octets up and a tag that had been cut would be held to fewer bits.
fn stored_tag_refusal(length: usize) -> CryptoError {
    tracing::warn!(
        "{}a stored AES-GCM value carries a {}-octet authentication tag and \
         was refused; this service writes 16.",
        sts_core::log::tag(codes::STS_KEYS_0254),
        length
    );
    CryptoError::coded(
        format!(
            "a stored AES-GCM value carries a 128-bit authentication tag; \
             this one has {} bits",
            length * 8
        ),
        codes::STS_KEYS_0254,
    )
}

/// Whether a stored value is a sealed value this service wrote.
pub fn is_encrypted_with_kek(stored: &str) -> bool {
    stored.starts_with("$aesgcm$") || stored.starts_with("$aessiv$")
}

/// `dekIdOf()`: the DEK an envelope of either version names, or `None`.
pub fn dek_id_of(stored: &str) -> Option<&str> {
    envelope_parts(stored).map(|e| e.dek_id)
}

/// `envelopeBindingOf()`: the binding digest an envelope carries, empty for
/// a version-2 value, `None` for what is not an envelope.
#[tracing::instrument(level = "debug", skip_all)]
pub fn envelope_binding_of(stored: &str) -> Option<&str> {
    envelope_parts(stored).map(|e| e.binding)
}

/// The cipher a DEK is for, from its length.
pub fn dek_alg_of(key: &[u8]) -> &'static str {
    if key.len() == SIV_KEY_BYTES {
        "aes-256-siv"
    } else {
        "aes-256-gcm"
    }
}

/// A random DEK: 32 bytes, or 64 for `aes-256-siv`.
pub fn generate_dek(alg: &str) -> CryptoResult<Vec<u8>> {
    random(if alg == "aes-256-siv" {
        SIV_KEY_BYTES
    } else {
        KEK_KEY_BYTES
    })
}

/// A random DEK id: 16 bytes, base64url.
pub fn generate_dek_id() -> CryptoResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(random(16)?))
}

fn dek_len_ok(key: &[u8]) -> CryptoResult<()> {
    if key.len() != KEK_KEY_BYTES && key.len() != SIV_KEY_BYTES {
        return Err(err(format!(
            "a data encryption key must be {} or {} bytes",
            KEK_KEY_BYTES, SIV_KEY_BYTES
        )));
    }
    Ok(())
}

/// `encryptWithDek()`: a value sealed under a DEK, counted under `label`;
/// version 3, bound to its record, where `bound` is given.
pub fn encrypt_with_dek(
    dek_id: &str,
    key: &[u8],
    plaintext: &str,
    label: Option<&str>,
    bound: Option<Bound>,
) -> CryptoResult<String> {
    if !dek_id_ok(dek_id) {
        return Err(err("a data encryption key id must be base64url"));
    }
    let head = match &bound {
        Some(b) => {
            b.check()?;
            format!("{}${}${}", DEK_BOUND_ENVELOPE_VERSION, dek_id, b.digest)
        }
        None => format!("{}${}", DEK_ENVELOPE_VERSION, dek_id),
    };
    let aad = envelope_aad(dek_id, bound.as_ref());
    dek_len_ok(key)?;
    let plain = plaintext.as_bytes();
    if key.len() == SIV_KEY_BYTES {
        let nonce = random(SIV_NONCE_BYTES)?;
        let sealed = aes_siv_encrypt(key, plain, &[&aad, &nonce])?;
        count(label, Op::Encryption, plain.len(), sealed.len());
        return Ok(format!(
            "$aessiv${}${}${}${}",
            head,
            STANDARD.encode(&nonce),
            STANDARD.encode(&sealed[..BLOCK]),
            STANDARD.encode(&sealed[BLOCK..])
        ));
    }
    let iv = random(KEK_IV_BYTES)?;
    let mut tag = [0u8; 16];
    let body = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&iv),
        &aad,
        plain,
        &mut tag,
    )?;
    count(label, Op::Encryption, plain.len(), body.len());
    Ok(format!(
        "$aesgcm${}${}${}${}",
        head,
        STANDARD.encode(&iv),
        STANDARD.encode(tag),
        STANDARD.encode(&body)
    ))
}

/// `decryptWithDek()`: a value `encrypt_with_dek` wrote, under the DEK it
/// names. Every refusal is counted as a failure. `cls` is the DEK's class,
/// which a bound value needs: the digest is read off the envelope (the
/// caller compares it, [`envelope_binding_of`]) and the class is not in it.
pub fn decrypt_with_dek(
    key: &[u8],
    stored: &str,
    label: Option<&str>,
    cls: Option<&str>,
) -> CryptoResult<String> {
    let refused = |e: CryptoError| {
        count(label, Op::Failure, 0, 0);
        e
    };
    let fail = |message: String| refused(err(message));
    if !is_encrypted_with_kek(stored) {
        return Err(fail(
            "this is not a record encrypted by this service".to_string(),
        ));
    }
    let Some(env) = envelope_parts(stored) else {
        return Err(fail(format!(
            "the record names encryption version \"{}\", which this build \
             does not read (version 1 records were written before data \
             encryption keys, #391)",
            stored.split('$').nth(2).unwrap_or_default()
        )));
    };
    let bound = (!env.binding.is_empty()).then(|| Bound {
        cls: cls.unwrap_or_default(),
        digest: env.binding,
    });
    if let Some(b) = &bound {
        b.check().map_err(refused)?;
    }
    let aad = envelope_aad(env.dek_id, bound.as_ref());
    let [first, second, third] = env.fields;
    if env.siv {
        if key.len() != SIV_KEY_BYTES {
            return Err(fail(
                "an AES-256-SIV value needs a 64-byte key".to_string(),
            ));
        }
        let mut sealed = lenient_b64(second);
        sealed.extend(lenient_b64(third));
        let plain = aes_siv_decrypt(key, &sealed, &[&aad, &lenient_b64(first)])
            .map_err(refused)?;
        count(label, Op::Decryption, plain.len(), plain.len() + BLOCK);
        return String::from_utf8(plain)
            .map_err(|_| err("the value is not UTF-8"));
    }
    if key.len() != KEK_KEY_BYTES {
        return Err(fail(
            "an AES-256-GCM value needs a 32-byte key".to_string(),
        ));
    }
    let body = lenient_b64(third);
    let tag = lenient_b64(second);
    if tag.len() != BLOCK {
        return Err(refused(stored_tag_refusal(tag.len())));
    }
    let plain = decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&lenient_b64(first)),
        &aad,
        &body,
        &tag,
    )
    .map_err(|_| {
        fail("Unsupported state or unable to authenticate data".to_string())
    })?;
    count(label, Op::Decryption, plain.len(), body.len());
    String::from_utf8(plain).map_err(|_| err("the value is not UTF-8"))
}

/// HKDF-SHA256 with no salt (RFC 5869), as node's `hkdfSync`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hkdf_sha256(
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> CryptoResult<Vec<u8>> {
    hkdf(Md::sha256(), ikm, info, len)
}

/// HKDF-SHA384 with no salt, what the VC API's post-quantum keys are
/// derived with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hkdf_sha384(
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> CryptoResult<Vec<u8>> {
    hkdf(Md::sha384(), ikm, info, len)
}

fn hkdf(
    md: &openssl::md::MdRef,
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> CryptoResult<Vec<u8>> {
    let mut ctx = PkeyCtx::new_id(openssl::pkey::Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(md)?;
    ctx.set_hkdf_mode(HkdfMode::EXTRACT_THEN_EXPAND)?;
    ctx.set_hkdf_key(ikm)?;
    ctx.set_hkdf_salt(&[])?;
    ctx.add_hkdf_info(info)?;
    let mut out = vec![0u8; len];
    ctx.derive(Some(&mut out))?;
    Ok(out)
}

fn wrapping_key(kek: KekInput) -> CryptoResult<Vec<u8>> {
    hkdf_sha256(&kek_bytes(kek)?, DEK_WRAP_INFO.as_bytes(), KEK_KEY_BYTES)
}

/// `wrapDek()`: a DEK wrapped under the KEK, bound to `aad`.
pub fn wrap_dek(kek: KekInput, key: &[u8], aad: &str) -> CryptoResult<String> {
    dek_len_ok(key)?;
    let iv = random(KEK_IV_BYTES)?;
    let mut tag = [0u8; 16];
    let body = encrypt_aead(
        Cipher::aes_256_gcm(),
        &wrapping_key(kek)?,
        Some(&iv),
        aad.as_bytes(),
        key,
        &mut tag,
    )?;
    count(Some("data-keys"), Op::Encryption, key.len(), body.len());
    Ok(format!(
        "$dekwrap$1${}${}${}",
        STANDARD.encode(&iv),
        STANDARD.encode(tag),
        STANDARD.encode(&body)
    ))
}

/// `unwrapDek()`: a DEK `wrap_dek` wrote, with the AAD it was bound to.
pub fn unwrap_dek(
    kek: KekInput,
    wrapped: &str,
    aad: &str,
) -> CryptoResult<Vec<u8>> {
    let parts: Vec<&str> = wrapped.split('$').collect();
    let fail = |message: &str| {
        count(Some("data-keys"), Op::Failure, 0, 0);
        err(message)
    };
    if parts.len() != 6 || parts[1] != "dekwrap" || parts[2] != "1" {
        return Err(fail(
            "this is not a data encryption key wrapped by this service",
        ));
    }
    let tag = lenient_b64(parts[4]);
    if tag.len() != BLOCK {
        count(Some("data-keys"), Op::Failure, 0, 0);
        return Err(stored_tag_refusal(tag.len()));
    }
    let key = wrapping_key(kek).map_err(|e| fail(&e.to_string()))?;
    let out = decrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&lenient_b64(parts[3])),
        aad.as_bytes(),
        &lenient_b64(parts[5]),
        &tag,
    )
    .map_err(|_| fail("Unsupported state or unable to authenticate data"))?;
    count(Some("data-keys"), Op::Decryption, out.len(), out.len());
    dek_len_ok(&out)?;
    Ok(out)
}

/// `deriveDek()`: a DEK and its id derived from the KEK, for a process that
/// stores none.
pub fn derive_dek(
    kek: KekInput,
    context: &str,
) -> CryptoResult<(String, Vec<u8>)> {
    let kek = kek_bytes(kek)?;
    let info = format!("{}{}", DEK_DERIVE_INFO, context);
    let key = hkdf_sha256(&kek, info.as_bytes(), KEK_KEY_BYTES)?;
    let id_key = hkdf_sha256(&kek, DEK_ID_INFO.as_bytes(), KEK_KEY_BYTES)?;
    let mac = hmac(MessageDigest::sha256(), &id_key, &[info.as_bytes()])?;
    let id = format!("x{}", &URL_SAFE_NO_PAD.encode(mac)[..22]);
    Ok((id, key))
}

/// `deriveSharedCredential()`: HMAC-SHA256 of the label and the parts, each
/// after a NUL, under the shared secret; base64url.
pub fn derive_shared_credential(
    secret: &str,
    label: &str,
    parts: &[&str],
) -> CryptoResult<String> {
    let mut data: Vec<&[u8]> = vec![label.as_bytes()];
    for p in parts {
        data.push(b"\0");
        data.push(p.as_bytes());
    }
    Ok(URL_SAFE_NO_PAD.encode(hmac(
        MessageDigest::sha256(),
        secret.as_bytes(),
        &data,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_appendix_d() {
        let key = b"12345678901234567890";
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676",
            "287922", "162583", "399871", "520489",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp_code(key, i as u64, None, None).unwrap(), *w);
        }
        assert!(hotp_code(b"", 0, None, None).is_err());
        assert!(hotp_code(key, 0, None, Some("MD5")).is_err());
    }

    #[test]
    fn scrypt_round_trip_and_floor() {
        let cost = ScryptCost::from_settings(Some(10), Some(8), Some(1));
        assert_eq!(cost.n, 1 << 14, "the floor holds whatever is set");
        let stored = hash_secret("s3cret", cost).unwrap();
        assert!(stored.starts_with("$scrypt$16384$8$1$"));
        assert!(verify_secret("s3cret", &stored));
        assert!(!verify_secret("s3cret!", &stored));
        assert!(!verify_secret("s3cret", "plain"));
    }

    #[test]
    fn envelopes_round_trip_and_bind_their_id() {
        for alg in ["aes-256-gcm", "aes-256-siv"] {
            let key = generate_dek(alg).unwrap();
            let id = generate_dek_id().unwrap();
            let sealed =
                encrypt_with_dek(&id, &key, "hello \u{e9}", Some("test"), None)
                    .unwrap();
            assert_eq!(dek_id_of(&sealed), Some(id.as_str()));
            assert_eq!(
                decrypt_with_dek(&key, &sealed, None, None).unwrap(),
                "hello \u{e9}"
            );
            let moved = sealed.replace(&id, "another-id-1234");
            assert!(decrypt_with_dek(&key, &moved, None, None).is_err());

            // Bound: the class is the caller's to know, and the digest is
            // in the AAD, so neither can be another record's.
            let digest = binding_digest("person|default|u|totp").unwrap();
            let bound = Bound {
                cls: "totp-secret",
                digest: &digest,
            };
            let sealed =
                encrypt_with_dek(&id, &key, "x", None, Some(bound)).unwrap();
            assert_eq!(dek_id_of(&sealed), Some(id.as_str()));
            assert_eq!(envelope_binding_of(&sealed), Some(digest.as_str()));
            let open = |text: &str, cls| {
                decrypt_with_dek(&key, text, None, cls).is_ok()
            };
            assert!(open(&sealed, Some("totp-secret")));
            assert!(!open(&sealed, Some("sessions")));
            assert!(!open(&sealed, None));
            let other = binding_digest("person|default|v|totp").unwrap();
            assert!(!open(
                &sealed.replace(&digest, &other),
                Some("totp-secret")
            ));
        }
        const KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let kek = KekInput::Text(KEY);
        let dek = generate_dek("aes-256-gcm").unwrap();
        let w = wrap_dek(kek, &dek, "id|realm|class").unwrap();
        let kek = KekInput::Text(KEY);
        assert_eq!(unwrap_dek(kek, &w, "id|realm|class").unwrap(), dek);
        let kek = KekInput::Text(KEY);
        assert!(unwrap_dek(kek, &w, "id|other|class").is_err());
        assert!(kek_bytes(KekInput::Text("short")).is_err());
    }
}
