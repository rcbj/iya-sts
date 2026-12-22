// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Token encryption's own rules, with keys made here: what no vector asks.

#![allow(clippy::unwrap_used)] // a test file

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509Name, X509};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::xml_composites::XmlComposites;
use sts_crypto::xmlenc::{decrypt_element, DecryptOptions, DecryptionKey};
use sts_saml::sp_signature::{NoDoor, PinnedDoor};
use sts_ws_federation::encryption::{Encryption, TokenRecipient};
use sts_ws_federation::response::{Prepared, Signed};

const ASSERTION: &str = "<a>signed</a>";

/// A key and a certificate for it, which its own key signs.
fn certified(key: PKey<Private>) -> (PKey<Private>, String) {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "rp").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    let digest = if key.id() == openssl::pkey::Id::ED25519 {
        MessageDigest::null()
    } else {
        MessageDigest::sha256()
    };
    cert.sign(&key, digest).unwrap();
    let pem = String::from_utf8(cert.build().to_pem().unwrap()).unwrap();
    (key, pem)
}

fn rsa() -> (PKey<Private>, String) {
    certified(PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
}

fn resolve(
    values: &[String],
    door: &dyn PinnedDoor,
    development: bool,
) -> Result<TokenRecipient, ErrorCode> {
    TokenRecipient::resolve(
        "urn:rp",
        &Encryption {
            certificates: values,
            door,
            sends_weaker_than_asked: development,
            composites: XmlComposites::default(),
        },
    )
}

fn base64_of(pem: &str) -> String {
    pem.lines().filter(|l| !l.starts_with("-----")).collect()
}

struct Refuses;

impl PinnedDoor for Refuses {
    fn pinned(&self, _: &str, _: &str) -> Result<(), (ErrorCode, String)> {
        Err((codes::STS_PKI_0248, "revoked".into()))
    }
}

/// The recipient is named by one certificate, however the text it was
/// registered as was written.
#[test]
fn one_certificate_names_the_recipient() {
    let (key, pem) = rsa();
    let (_, other) = rsa();
    for value in [
        format!("{pem}{other}"),
        format!("a comment\n{pem}"),
        pem.replace('\n', ""),
        pem.replace('\n', "\r\n"),
        base64_of(&pem),
    ] {
        let to = resolve(&[value], &NoDoor, false).unwrap();
        for saml2 in [false, true] {
            let sealed = to.seal(saml2, ASSERTION.into()).unwrap();
            assert!(sealed.contains(&format!(
                "<ds:X509Certificate>{}</ds:X509Certificate>",
                base64_of(&pem)
            )));
            let got = decrypt_element(
                &sealed,
                &DecryptionKey::from(key.clone()),
                &DecryptOptions::default(),
            );
            assert_eq!(got.xml, ASSERTION, "{}", got.why);
        }
    }
}

/// A blank value registers nothing, and does not hide the one after it.
#[test]
fn a_blank_value_does_not_hide_a_certificate() {
    let (_, pem) = rsa();
    let to = resolve(&[" \n".into(), pem], &NoDoor, false).unwrap();
    let sealed = to.seal(false, ASSERTION.into()).unwrap();
    assert!(sealed.starts_with("<xenc:EncryptedData"));
}

/// A refused certificate is a refusal in both modes; an unusable one is one
/// in product alone.
#[test]
fn what_cannot_be_encrypted_to_is_refused() {
    let (_, pem) = rsa();
    for development in [false, true] {
        assert_eq!(
            resolve(std::slice::from_ref(&pem), &Refuses, development).err(),
            Some(codes::STS_WSFED_0033)
        );
    }
    let (_, ed25519) = certified(PKey::generate_ed25519().unwrap());
    for value in [ed25519, "not one".into()] {
        let values = [value];
        assert_eq!(
            resolve(&values, &NoDoor, false).err(),
            Some(codes::STS_WSFED_0034)
        );
        let to = resolve(&values, &NoDoor, true).unwrap();
        assert_eq!(to.seal(true, ASSERTION.into()).unwrap(), ASSERTION);
    }
}

/// Each step can be handed to a crypto thread.
#[test]
fn a_response_moves_between_threads() {
    fn moves<T: Send + 'static>() {}
    moves::<Prepared>();
    moves::<Signed>();
    moves::<TokenRecipient>();
}
