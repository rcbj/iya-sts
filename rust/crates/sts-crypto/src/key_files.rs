// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PRIVATE KEY AS A FILE UNDER A PASSWORD: `key_material.js`'s
//! `encryptedPkcs8Der()` and `buildPkcs12()`, what an issued key pair is
//! handed over as.
//!
//! Both are written as DER here rather than by OpenSSL's builder, which has
//! to read a key before it wraps it: a composite post-quantum key (RFC
//! 10073) is one OpenSSL has no decoder for, and the file only carries it.
//!
//! **SLOW ON PURPOSE.** Each derivation is [`ITERATIONS`] of
//! HMAC-SHA-256, so a caller runs these on the crypto pool and never on a
//! thread that answers requests.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use openssl::hash::MessageDigest;
use openssl::symm::{encrypt, Cipher};

use crate::der_lite::{
    context, integer_bytes, null, octet_string, oid, sequence, small_integer,
    tlv,
};
use crate::error::{CryptoError, CryptoResult};
use crate::random::random_bytes;

/// `PBKDF2_EXPORT_ITERATIONS`: OWASP's figure for PBKDF2 with SHA-256
/// (ASVS 5.0.0 11.4.4).
pub const ITERATIONS: usize = 600_000;

const DATA: &str = "1.2.840.113549.1.7.1";
const CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const X509_CERTIFICATE: &str = "1.2.840.113549.1.9.22.1";
const LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";
const FRIENDLY_NAME: &str = "1.2.840.113549.1.9.20";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const HMAC_SHA256: &str = "1.2.840.113549.2.9";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";

const SET: u8 = 0x31;
const BMP_STRING: u8 = 0x1e;
/// A salt's bytes: a multiple of the MAC's own block is not needed.
const SALT: usize = 16;

/// `encryptedPkcs8Der()`: an EncryptedPrivateKeyInfo, PBES2 with
/// PBKDF2-HMAC-SHA-256 and AES-256-CBC (RFC 8018).
#[tracing::instrument(level = "debug", skip_all)]
pub fn encrypted_pkcs8(pkcs8: &[u8], password: &str) -> CryptoResult<Vec<u8>> {
    let salt = random_bytes(SALT)?;
    let iv = random_bytes(16)?;
    let mut key = [0u8; 32];
    openssl::pkcs5::pbkdf2_hmac(
        password.as_bytes(),
        &salt,
        ITERATIONS,
        MessageDigest::sha256(),
        &mut key,
    )?;
    let sealed = encrypt(Cipher::aes_256_cbc(), &key, Some(&iv), pkcs8)?;
    let derived = sequence(&[
        oid(PBKDF2)?,
        sequence(&[
            octet_string(&salt),
            small_integer(ITERATIONS as u64),
            sequence(&[oid(HMAC_SHA256)?, null()]),
        ]),
    ]);
    let cipher = sequence(&[oid(AES256_CBC)?, octet_string(&iv)]);
    Ok(sequence(&[
        sequence(&[oid(PBES2)?, sequence(&[derived, cipher])]),
        octet_string(&sealed),
    ]))
}

/// The same as the PEM a tool reads.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encrypted_pkcs8_pem(
    pkcs8: &[u8],
    password: &str,
) -> CryptoResult<String> {
    let der = STANDARD.encode(encrypted_pkcs8(pkcs8, password)?);
    let mut out = String::from("-----BEGIN ENCRYPTED PRIVATE KEY-----\n");
    let mut rest = der.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = after;
    }
    out.push_str("-----END ENCRYPTED PRIVATE KEY-----\n");
    Ok(out)
}

/// Text as a BMPString's octets.
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// The key derivation of RFC 7292 appendix B.2 for a MAC key (its id 3),
/// with SHA-256, whose one block is all a MAC key takes.
fn mac_key(password: &str, salt: &[u8], iterations: usize) -> [u8; 32] {
    const BLOCK: usize = 64;
    let filled = |of: &[u8]| -> Vec<u8> {
        let full = of.len().div_ceil(BLOCK) * BLOCK;
        of.iter().copied().cycle().take(full).collect()
    };
    let mut secret = utf16(password);
    secret.extend([0, 0]);
    let mut first = vec![3u8; BLOCK];
    first.extend(filled(salt));
    first.extend(filled(&secret));
    let mut out = openssl::sha::sha256(&first);
    for _ in 1..iterations {
        out = openssl::sha::sha256(&out);
    }
    out
}

/// `buildPkcs12()`: one private key and the certificates given, DER, the
/// leaf first. Only the leaf is paired with the key: a CA certificate that
/// claimed the pairing would be taken for the client's by several tools.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pkcs12(
    pkcs8: &[u8],
    certificates: &[Vec<u8>],
    friendly_name: &str,
    password: &str,
) -> CryptoResult<Vec<u8>> {
    if certificates.is_empty() {
        return Err(CryptoError::new(
            "PKCS#12 needs at least one certificate to wrap the private key \
             in.",
        ));
    }
    if password.is_empty() {
        return Err(CryptoError::new("PKCS#12 requires a password."));
    }
    let attribute = |name: &str, value: Vec<u8>| -> CryptoResult<Vec<u8>> {
        Ok(sequence(&[oid(name)?, tlv(SET, &value)]))
    };
    let mut paired = [
        attribute(LOCAL_KEY_ID, octet_string(&random_bytes(20)?))?,
        attribute(FRIENDLY_NAME, tlv(BMP_STRING, &utf16(friendly_name)))?,
    ];
    // DER writes the members of a SET OF in order.
    paired.sort();
    let paired = tlv(SET, &paired.concat());
    let bag = |kind: &str, value: Vec<u8>, attributes: &[u8]| {
        let parts = [oid(kind)?, context(0, true, &value), attributes.to_vec()];
        CryptoResult::Ok(sequence(&parts))
    };
    let mut held = Vec::new();
    for (at, certificate) in certificates.iter().enumerate() {
        let value = sequence(&[
            oid(X509_CERTIFICATE)?,
            context(0, true, &octet_string(certificate)),
        ]);
        let attributes: &[u8] = if at == 0 { &paired } else { &[] };
        held.push(bag(CERT_BAG, value, attributes)?);
    }
    let key = bag(KEY_BAG, encrypted_pkcs8(pkcs8, password)?, &paired)?;
    let data = |content: &[u8]| {
        let content = context(0, true, &octet_string(content));
        CryptoResult::Ok(sequence(&[oid(DATA)?, content]))
    };
    let safe = sequence(&[data(&sequence(&held))?, data(&sequence(&[key]))?]);
    let salt = random_bytes(SALT)?;
    let mac = crate::raw_sig::hmac_sha256(
        &mac_key(password, &salt, ITERATIONS),
        &safe,
    )?;
    let digest =
        sequence(&[sequence(&[oid(SHA256)?, null()]), octet_string(&mac)]);
    Ok(sequence(&[
        integer_bytes(&[3]),
        data(&safe)?,
        sequence(&[
            digest,
            octet_string(&salt),
            small_integer(ITERATIONS as u64),
        ]),
    ]))
}

/// The same in base64, as an answer in JSON carries it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pkcs12_base64(
    pkcs8: &[u8],
    certificates: &[Vec<u8>],
    friendly_name: &str,
    password: &str,
) -> CryptoResult<String> {
    let file = pkcs12(pkcs8, certificates, friendly_name, password)?;
    Ok(STANDARD.encode(file))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use openssl::pkey::PKey;

    fn certificate(key: &PKey<openssl::pkey::Private>, name: &str) -> Vec<u8> {
        let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut out = openssl::x509::X509::builder().unwrap();
        out.set_subject_name(&subject).unwrap();
        out.set_issuer_name(&subject).unwrap();
        out.set_pubkey(key).unwrap();
        let from = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let until = openssl::asn1::Asn1Time::days_from_now(1).unwrap();
        out.set_not_before(&from).unwrap();
        out.set_not_after(&until).unwrap();
        out.sign(key, MessageDigest::sha256()).unwrap();
        out.build().to_der().unwrap()
    }

    #[test]
    fn a_tool_reads_both_files_with_the_password_and_not_without() {
        let key =
            PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let pkcs8 = key.private_key_to_pkcs8().unwrap();
        let password = "a file password, é";
        let pem = encrypted_pkcs8_pem(&pkcs8, password).unwrap();
        let read = |with: &str| {
            PKey::private_key_from_pem_passphrase(
                pem.as_bytes(),
                with.as_bytes(),
            )
        };
        assert!(read(password).unwrap().public_eq(&key));
        assert!(read("another password").is_err());

        let certificates =
            [certificate(&key, "a leaf"), certificate(&key, "an issuer")];
        let file = pkcs12(&pkcs8, &certificates, "a label", password).unwrap();
        let file = openssl::pkcs12::Pkcs12::from_der(&file).unwrap();
        let held = file.parse2(password).unwrap();
        assert!(held.pkey.unwrap().public_eq(&key));
        assert_eq!(held.cert.unwrap().to_der().unwrap(), certificates[0]);
        let chain = held.ca.unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].to_der().unwrap(), certificates[1]);
        // The MAC is asked before anything is decrypted.
        assert!(file.parse2("another password").is_err());
        assert!(pkcs12(&pkcs8, &[], "a label", password).is_err());
        assert!(pkcs12(&pkcs8, &certificates, "a label", "").is_err());
    }
}
