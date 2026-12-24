// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Digests that are not a signature's: the ones an HTTP layer computes
//! over a body it sends.
//!
//! **SHA-1 HERE IS AN IDENTIFIER, NEVER A SECURITY CONTROL.** Express
//! names every body it sends with a weak `ETag` built from the SHA-1 of
//! the bytes (the `etag` package, `W/"<length>-<base64 of SHA-1>"`), and a
//! browser revalidates a cached copy by sending that name back. Nothing
//! is signed with it and nothing is trusted because of it; a collision
//! costs a cache a stale copy. It is here rather than in `sts-http`
//! because every digest this service computes is this crate's (the root
//! `CLAUDE.md`'s crypto rule, held by `sts-guards`).

/// The SHA-1 of `data` (`crypto.createHash('sha1')` as the `etag`
/// package calls it).
#[tracing::instrument(level = "trace", skip_all)]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    openssl::sha::sha1(data)
}

/// `pwnedPasswordDigest(password)`: a password as the Pwned Passwords range
/// API keys it, its SHA-1 in upper-case hex. No security use of SHA-1:
/// nothing is signed, stored or compared with it, and only its first five
/// characters leave the process.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pwned_password_digest(password: &str) -> String {
    let digest = sha1(password.as_bytes());
    digest.iter().map(|b| format!("{b:02X}")).collect()
}

/// The SHA-256 of `data`, in lower-case hexadecimal.
#[tracing::instrument(level = "trace", skip_all)]
pub fn sha256_hex(data: &[u8]) -> String {
    openssl::sha::sha256(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `sha256OfFile(file, limit)`: a file's SHA-256 in lower-case hex, read a
/// piece at a time; a `limit` above 0 refuses a larger file. It blocks, so
/// it is a crypto thread's work.
#[tracing::instrument(level = "debug")]
pub fn sha256_of_file(
    file: &std::path::Path,
    limit: u64,
) -> Result<String, String> {
    use std::io::Read;
    let mut opened = std::fs::File::open(file).map_err(|e| e.to_string())?;
    let size = opened.metadata().map_err(|e| e.to_string())?.len();
    if limit > 0 && size > limit {
        return Err(format!(
            "workload {} exceeds size limit ({size} > {limit})",
            file.display()
        ));
    }
    let mut hash = openssl::sha::Sha256::new();
    let mut piece = vec![0u8; 64 * 1024];
    loop {
        match opened.read(&mut piece).map_err(|e| e.to_string())? {
            0 => break,
            n => hash.update(&piece[..n]),
        }
    }
    let digest = hash.finish();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// One of HTTP Digest's hashes (RFC 7616; `httpDigestHash()`), lower-case
/// hex, by Node's name for it: `sha256`, `sha512-256` or `md5`. `None` for
/// any other. MD5 is the RFC's older algorithm, which a caller offers only
/// where a setting says so.
#[tracing::instrument(level = "trace", skip_all)]
pub fn http_digest_hash(hash: &str, text: &str) -> Option<String> {
    use openssl::hash::{hash as digest, MessageDigest};
    let of = |kind: MessageDigest| {
        digest(kind, text.as_bytes()).ok().map(|d| d.to_vec())
    };
    let out = match hash {
        "sha256" => of(MessageDigest::sha256())?,
        "sha512-256" => of(MessageDigest::from_name("SHA512-256")?)?,
        "md5" => crate::krb5::md5(text.as_bytes()),
        _ => return None,
    };
    Some(out.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::{http_digest_hash, sha1};

    // The abc vectors of RFC 1321 and FIPS 180-4.
    #[test]
    fn the_http_digest_hashes_are_the_named_ones() {
        let of = |name| http_digest_hash(name, "abc").unwrap_or_default();
        assert_eq!(of("md5"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            of("sha512-256"),
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
        );
        assert!(of("sha256").starts_with("ba7816bf8f01cfea"));
        assert_eq!(http_digest_hash("sha1", "abc"), None);
    }

    #[test]
    fn sha1_of_the_empty_string_is_the_well_known_one() {
        let hex: String =
            sha1(b"").iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }
}
