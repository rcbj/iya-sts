// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What opens an RFC 6030 seed file (`common/crypto.js`'s `pskc*()`, #1955
//! P4): the XML Encryption ciphers a vendor seals a token's secret with, the
//! HMAC that covers each sealed value, and the PBKDF2 of a file protected by
//! a password. Each is named by the URI the file carries, and only these are
//! computed. `sts_credentials::pskc` reads the file.

use openssl::hash::MessageDigest;
use openssl::sign::Signer;

use crate::error::{CryptoError, CryptoResult};

fn ossl(e: openssl::error::ErrorStack) -> CryptoError {
    CryptoError::new(format!("pskc: {e}"))
}

fn refuse(message: impl Into<String>) -> CryptoError {
    CryptoError::new(message)
}

const XMLENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const DSIG_MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#";

/// The most iterations a file may ask of PBKDF2: the file chooses the
/// count, so it is bounded before anything is derived.
pub const MAX_ITERATIONS: f64 = 2_000_000.0;

/// A cipher a value is sealed with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cipher {
    pub name: &'static str,
    key_bytes: usize,
    /// AES-CBC, which has no integrity of its own; else AES Key Wrap.
    pub cbc: bool,
}

impl Cipher {
    /// `pskcAlgorithm(uri)`, of kind `cipher`.
    #[tracing::instrument(level = "trace")]
    pub fn named(uri: &str) -> Option<Cipher> {
        let (name, key_bytes, cbc) = match uri.strip_prefix(XMLENC)? {
            "aes128-cbc" => ("AES-128-CBC", 16, true),
            "aes192-cbc" => ("AES-192-CBC", 24, true),
            "aes256-cbc" => ("AES-256-CBC", 32, true),
            "kw-aes128" => ("KW-AES128", 16, false),
            "kw-aes192" => ("KW-AES192", 24, false),
            "kw-aes256" => ("KW-AES256", 32, false),
            _ => return None,
        };
        Some(Cipher {
            name,
            key_bytes,
            cbc,
        })
    }

    /// `pskcDecrypt()`. A CBC value is its IV and whole blocks, its padding
    /// XML Encryption's: the last octet counts it.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn open(&self, key: &[u8], value: &[u8]) -> CryptoResult<Vec<u8>> {
        if key.len() != self.key_bytes {
            return Err(refuse(format!(
                "{} needs a {}-octet key; the key given is {} octets",
                self.name,
                self.key_bytes,
                key.len()
            )));
        }
        if !self.cbc {
            return crate::jwe::aes_key_unwrap(key, value);
        }
        let blocks = value
            .split_at_checked(16)
            .filter(|(_, body)| !body.is_empty() && body.len() % 16 == 0);
        let Some((iv, body)) = blocks else {
            return Err(refuse(format!(
                "the {} value is not an IV and whole blocks",
                self.name
            )));
        };
        let mut plain = crate::krb5::cbc_decrypt_raw(key, iv, body)?;
        let count = plain.last().map_or(0, |one| usize::from(*one));
        if !(1..=16).contains(&count) {
            return Err(refuse(format!(
                "the {} value did not decrypt: the key is wrong or the value \
                 was altered",
                self.name
            )));
        }
        plain.truncate(plain.len() - count);
        Ok(plain)
    }
}

/// The digest of an HMAC URI (`PSKC_MACS`).
fn mac_digest(uri: &str) -> Option<MessageDigest> {
    if uri.strip_prefix(DSIG) == Some("hmac-sha1") {
        return Some(MessageDigest::sha1());
    }
    match uri.strip_prefix(DSIG_MORE)? {
        "hmac-sha224" => Some(MessageDigest::sha224()),
        "hmac-sha256" => Some(MessageDigest::sha256()),
        "hmac-sha384" => Some(MessageDigest::sha384()),
        "hmac-sha512" => Some(MessageDigest::sha512()),
        _ => None,
    }
}

/// `pskcAlgorithm(uri)`, of kind `mac`: whether it is computed here.
#[tracing::instrument(level = "trace")]
pub fn is_mac(uri: &str) -> bool {
    mac_digest(uri).is_some()
}

/// `pskcMacVerifies()`: whether `presented` is the MAC of a sealed value.
#[tracing::instrument(level = "trace", skip(key, value, presented))]
pub fn mac_verifies(
    uri: &str,
    key: &[u8],
    value: &[u8],
    presented: &[u8],
) -> CryptoResult<bool> {
    let Some(digest) = mac_digest(uri) else {
        return Err(refuse(format!(
            "the MAC algorithm {uri} is not one this service computes"
        )));
    };
    let key = crate::mac::key(key)?;
    let mut signer = Signer::new(digest, &key).map_err(ossl)?;
    signer.update(value).map_err(ossl)?;
    let mac = signer.sign_to_vec().map_err(ossl)?;
    Ok(crate::secrets::constant_time_equals(&mac, presented))
}

/// PBKDF2's parameters, as the file gives them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pbkdf2 {
    pub salt: Vec<u8>,
    pub iterations: f64,
    pub key_length: f64,
    /// The PRF's URI; empty for PBKDF2's default, HMAC-SHA-1 (RFC 8018
    /// appendix A.2).
    pub prf: String,
}

/// `pskcDeriveKeyAsync()`: the key of a password. The caller runs it off
/// the request's thread, because the file chooses how long it takes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn derive_key(password: &str, ask: &Pbkdf2) -> CryptoResult<Vec<u8>> {
    let digest = match ask.prf.as_str() {
        "" => Some(MessageDigest::sha1()),
        uri if uri.ends_with("hmac-sha224") => None,
        uri => mac_digest(uri),
    };
    let Some(digest) = digest else {
        return Err(refuse(format!(
            "the PBKDF2 PRF {} is not one this service computes",
            ask.prf
        )));
    };
    let count = ask.iterations.floor();
    let length = ask.key_length.floor();
    if !(1.0..=MAX_ITERATIONS).contains(&count)
        || ![16.0, 24.0, 32.0].contains(&length)
    {
        return Err(refuse(format!(
            "PBKDF2 needs an iteration count from 1 to {MAX_ITERATIONS} and \
             a key length of 16, 24 or 32 octets"
        )));
    }
    let mut out = vec![0u8; length as usize];
    openssl::pkcs5::pbkdf2_hmac(
        password.as_bytes(),
        &ask.salt,
        count as usize,
        digest,
        &mut out,
    )
    .map_err(ossl)?;
    Ok(out)
}
