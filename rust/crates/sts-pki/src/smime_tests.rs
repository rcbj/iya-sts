// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::Private;
use openssl::rsa::Rsa;
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};
use openssl::x509::{X509Builder, X509NameBuilder};

use super::*;

fn ec(curve: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(curve).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

/// A self-signed certificate over a key, for `days` from now.
fn made(
    key: &PKey<Private>,
    days: u32,
    usage: Option<&KeyUsage>,
    purposes: Option<&ExtendedKeyUsage>,
) -> Vec<u8> {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "a mailbox").unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(days).unwrap())
        .unwrap();
    if let Some(usage) = usage {
        b.append_extension(usage.build().unwrap()).unwrap();
    }
    if let Some(purposes) = purposes {
        b.append_extension(purposes.build().unwrap()).unwrap();
    }
    b.sign(key, MessageDigest::sha256()).unwrap();
    b.build().to_der().unwrap()
}

fn text(der: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn chosen(values: &[String]) -> Result<Vec<u8>, Vec<String>> {
    let now = Utc::now() + chrono::Duration::minutes(1);
    recipient_certificate(values, now).map(|c| c.der)
}

#[test]
fn the_first_that_can_receive_is_chosen() {
    let key = ec(Nid::X9_62_PRIME256V1);
    let signs = made(&key, 5, Some(KeyUsage::new().digital_signature()), None);
    let server =
        made(&key, 5, None, Some(ExtendedKeyUsage::new().server_auth()));
    let good = made(
        &key,
        5,
        Some(KeyUsage::new().key_agreement()),
        Some(ExtendedKeyUsage::new().email_protection()),
    );
    let later = made(&key, 5, None, None);
    let values = [text(&signs), text(&server), text(&good), text(&later)];
    assert_eq!(chosen(&values), Ok(good.clone()));
    // As PEM, in lines.
    let pem = crate::x509::keys::der_to_pem(&good, "CERTIFICATE");
    assert_eq!(chosen(&[pem]), Ok(good.clone()));
    // In a PKCS#7 SignedData with nothing signed.
    let oid = |dotted: &str| der::oid(dotted).unwrap();
    let signed = der::sequence(&[
        der::integer(1),
        der::set(&[]),
        der::sequence(&[oid("1.2.840.113549.1.7.1")]),
        der::context(0, true, &[signs, good.clone()].concat()),
        der::set(&[]),
    ]);
    let info =
        der::sequence(&[oid(SIGNED_DATA), der::context(0, true, &signed)]);
    assert_eq!(chosen(&[text(&info)]), Ok(good));
}

#[test]
fn a_key_that_cannot_receive_is_refused_with_its_reason() {
    let short = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let enough = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let other_curve = ec(Nid::SECP256K1);
    let mut agreement = KeyUsage::new();
    agreement.key_agreement();
    let refused = |der: Vec<u8>, why: &str| {
        let said = chosen(&[text(&der)]).unwrap_err().join("; ");
        assert!(said.contains(why), "{said}");
    };
    refused(made(&short, 5, None, None), "shorter than 2048");
    refused(made(&enough, 0, None, None), "not valid now");
    refused(made(&enough, 5, Some(&agreement), None), "keyEncipherment");
    refused(made(&other_curve, 5, None, None), "cannot receive");
    refused(b"no certificate".to_vec(), "holds no certificate");
    assert_eq!(chosen(&[]), Err(Vec::new()));
    let good = made(&enough, 5, None, None);
    assert_eq!(chosen(&[text(&good)]), Ok(good));
}
