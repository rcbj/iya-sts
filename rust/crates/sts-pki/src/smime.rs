// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which certificate mail to a person is encrypted to
//! (`common/crypto.js`'s `smimeRecipientCertificate()`): the first of their
//! entry's `userSMIMECertificate` values that is valid now and whose key can
//! receive.

use base64::Engine;
use chrono::{DateTime, Utc};
use openssl::pkey::PKey;
use sts_crypto::keys::{rsa_key_problem, KeyPolicy};

use crate::der;
use crate::x509::keys::{describe_spki, KeyDesc};
use crate::x509::{extensions, read, Certificate};

/// `SMIME_MIN_RSA_BITS`.
const MIN_RSA_BITS: usize = 2048;
/// `emailProtection` and `anyExtendedKeyUsage`.
const FOR_MAIL: [&str; 2] = ["1.3.6.1.5.5.7.3.4", "2.5.29.37.0"];
/// `SMIME_KEM` (RFC 9935): each parameter set and the octets of its key.
const KEMS: [(&str, usize); 3] = [
    ("2.16.840.1.101.3.4.4.1", 800),
    ("2.16.840.1.101.3.4.4.2", 1184),
    ("2.16.840.1.101.3.4.4.3", 1568),
];
const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";

fn bytes_of(value: &str) -> Vec<u8> {
    let armour = |line: &&str| !line.trim_start().starts_with("-----");
    let text: String = value
        .lines()
        .filter(armour)
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD.decode(text);
    decoded.unwrap_or_else(|e| {
        tracing::debug!("smime: a value is not base64: {e}");
        Vec::new()
    })
}

/// `smimeCertificatesOf()`: the certificates of one value, which is one, or
/// a PKCS#7 SignedData carrying some.
fn certificates_of(value: &str) -> Vec<Certificate> {
    let bytes = bytes_of(value);
    match Certificate::from_der(&bytes) {
        Ok(one) => vec![one],
        Err(_) => carried(&bytes).unwrap_or_default(),
    }
}

fn carried(bytes: &[u8]) -> Option<Vec<Certificate>> {
    let info = der::children(der::read(bytes)?.content)?;
    if der::oid_string(info.first()?.content)? != SIGNED_DATA {
        return None;
    }
    let signed = der::read(info.get(1)?.content)?;
    // `certificates [0] IMPLICIT`: the only member with that tag.
    let parts = der::children(signed.content)?;
    let held = parts.iter().find(|p| p.class == 2 && p.number == 0)?;
    let all = der::children(held.content)?;
    let read = all.iter().map(|one| Certificate::from_der(one.raw));
    Some(read.filter_map(Result::ok).collect())
}

/// The algorithm of a key, whether it has parameters, and its octets.
fn key_of(spki: &[u8]) -> Option<(String, bool, usize)> {
    let parts = der::children(der::read(spki)?.content)?;
    let algorithm = der::children(parts.first()?.content)?;
    let oid = der::oid_string(algorithm.first()?.content)?;
    let octets = parts.get(1)?.content.len().saturating_sub(1);
    Some((oid, algorithm.len() > 1, octets))
}

/// What the key's holder must be allowed to do with it, or why the key
/// cannot receive.
fn usage_wanted(spki: &[u8]) -> Result<&'static str, String> {
    let (oid, parameters, octets) =
        key_of(spki).ok_or("its key cannot be read")?;
    if let Some((_, wanted)) = KEMS.iter().find(|(kem, _)| *kem == oid) {
        return if parameters {
            Err("an ML-KEM identifier has no parameters".into())
        } else if octets != *wanted {
            Err(format!("its public key is {octets} octets, not {wanted}"))
        } else {
            Ok("keyEncipherment")
        };
    }
    match describe_spki(spki) {
        Some(KeyDesc::Ec { .. }) => Ok("keyAgreement"),
        Some(KeyDesc::Rsa { bits }) if bits >= MIN_RSA_BITS => {
            let key = PKey::public_key_from_der(spki)
                .map_err(|e| format!("its key cannot be read: {e}"))?;
            match rsa_key_problem(&key, 0, KeyPolicy::STRICT) {
                Some(weak) => Err(format!("its key is {weak}")),
                None => Ok("keyEncipherment"),
            }
        }
        Some(KeyDesc::Rsa { bits }) => Err(format!(
            "an RSA key of {bits} bits is shorter than {MIN_RSA_BITS}"
        )),
        _ => Err(format!("a {oid} key cannot receive S/MIME here")),
    }
}

/// `smimeRecipientProblem()`.
fn problem(certificate: &Certificate, at: DateTime<Utc>) -> Option<String> {
    if certificate.not_before > at || certificate.not_after < at {
        return Some("the certificate is not valid now".into());
    }
    let wanted = match usage_wanted(&certificate.spki) {
        Ok(wanted) => wanted,
        Err(why) => return Some(why),
    };
    if !read::key_usage_permits(&read::key_usage_of(certificate), wanted) {
        return Some(format!("its key usage does not allow {wanted}"));
    }
    // One that names no purpose is for every purpose.
    let purposes = certificate.extension(extensions::EXT_KEY_USAGE)?;
    let purposes = der::read(&purposes.value)
        .and_then(|list| der::children(list.content))
        .unwrap_or_default();
    let mail = purposes
        .iter()
        .filter_map(|one| der::oid_string(one.content))
        .any(|oid| FOR_MAIL.contains(&oid.as_str()));
    (!mail).then(|| "its extended key usage is not for mail".into())
}

/// The certificate mail is encrypted to, of the values in their order; or
/// what is wrong with each.
#[tracing::instrument(level = "debug", skip_all)]
pub fn recipient_certificate(
    values: &[String],
    at: DateTime<Utc>,
) -> Result<Certificate, Vec<String>> {
    let mut reasons = Vec::new();
    for value in values {
        let held = certificates_of(value);
        if held.is_empty() {
            reasons.push("a value holds no certificate".to_string());
        }
        for certificate in held {
            match problem(&certificate, at) {
                None => return Ok(certificate),
                Some(why) => reasons.push(why),
            }
        }
    }
    Err(reasons)
}

#[cfg(test)]
#[path = "smime_tests.rs"]
mod tests;
