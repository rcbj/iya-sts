// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEY OF EVERY HMAC THIS CRATE COMPUTES.
//!
//! **AN EMPTY KEY IS REFUSED.** OpenSSL takes one, and what it computes
//! anybody can compute: a key that failed to decode and became nothing
//! would accept every forgery. No HMAC here has an empty key by its
//! specification — HKDF's absent salt is a block of zeros (RFC 5869
//! section 2.2), and is written so before it arrives.

use openssl::pkey::{PKey, Private};

use crate::error::{CryptoError, CryptoResult};

/// The key, ready to sign with.
// A hot path (every HMAC): no span.
pub(crate) fn key(bytes: &[u8]) -> CryptoResult<PKey<Private>> {
    if bytes.is_empty() {
        return Err(CryptoError::new(
            "an HMAC key is empty, and anybody can compute a MAC under it",
        ));
    }
    Ok(PKey::hmac(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::key;

    #[test]
    fn an_empty_key_is_refused() {
        assert!(key(b"").is_err());
        assert!(key(b"k").is_ok());
        assert!(crate::raw_sig::hmac_sha256(b"", b"x").is_err());
        assert!(crate::krb5::hmac("MD5", b"", b"x").is_err());
        assert!(crate::krb5::hmac("SHA-256", b"", b"x").is_err());
    }
}
