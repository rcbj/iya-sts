// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The message protection's own rules, with keys made here: what no vector
//! asks, because each is a bound or a refusal of this service's.

#![allow(clippy::unwrap_used)] // a test file

use std::sync::Arc;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509Name, X509};
use sts_core::errors::codes;
use sts_crypto::xmlenc::{encrypt_element, DecryptionKey, EncryptOptions};
use sts_ws_trust::decryption_key::DecryptionKeys;
use sts_ws_trust::encryption::{protect_response, Arrival, RecipientTrust};
use sts_ws_trust::integrity::hold_request;
use sts_ws_trust::protection::{
    signature_required, Applications, CryptoPolicy, Protection,
};
use sts_xml::dom::Document;

struct Realm {
    key: Arc<DecryptionKey>,
    certificate: String,
    app: Protection,
}

impl Realm {
    fn new() -> Realm {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_text("CN", "realm").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        let (from, to) = (0, 30);
        cert.set_not_before(&Asn1Time::days_from_now(from).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(to).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let pem = cert.build().to_pem().unwrap();
        Realm {
            key: Arc::new(DecryptionKey::from(key)),
            certificate: String::from_utf8(pem).unwrap(),
            app: Protection {
                accept_encrypted_elements: true,
                ..Protection::default()
            },
        }
    }

    fn sealed(&self, xml: &str) -> String {
        let options = EncryptOptions {
            bare: true,
            ..EncryptOptions::default()
        };
        encrypt_element(xml, &self.certificate, &options).unwrap()
    }

    fn open(&self, body: &str) -> (Arrival, Option<String>) {
        let xml = format!("<E><Header/><Body>{body}</Body></E>");
        let mut one = Arrival::new(Document::parse(&xml).unwrap());
        let crypto = CryptoPolicy::default();
        let refusal = one.open(self, self, &crypto, |_| None).err();
        (one, refusal.map(|r| r.reason))
    }
}

impl Applications for Realm {
    fn protection_of(&self, _address: &str) -> Protection {
        self.app.clone()
    }
}

impl DecryptionKeys for Realm {
    fn holder_of(&self, _handle: &str) -> Option<String> {
        None
    }
    fn key_of(&self, _application: &str) -> Option<Arc<DecryptionKey>> {
        None
    }
    fn realm_keys(&self) -> Vec<Arc<DecryptionKey>> {
        vec![self.key.clone()]
    }
}

struct Trusts;

impl RecipientTrust for Trusts {
    fn encryption_recipient(
        &self,
        _pem: &str,
        _ignore_key_usage: bool,
        _named: bool,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// What a ciphertext holds counts from where it is put back, so no request
/// is nested deeper once opened than one may arrive.
#[test]
fn an_opened_request_keeps_the_depth_a_request_may_have() {
    let realm = Realm::new();
    let nested = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
    let (one, refusal) = realm.open(&realm.sealed(&nested(510)));
    assert_eq!(refusal, None);
    assert!(!one.has_ciphertext());
    let (_, refusal) = realm.open(&realm.sealed(&nested(511)));
    assert_eq!(
        refusal.as_deref(),
        Some("a ciphertext opened to elements nested more than 512 deep")
    );
}

/// An EncryptedHeader holds one header and becomes it.
#[test]
fn an_encrypted_header_holds_one_ciphertext() {
    let realm = Realm::new();
    let header = |inside: &str| {
        format!(
            "<w:EncryptedHeader xmlns:w=\"http://docs.oasis-open.org/wss/\
             oasis-wss-wssecurity-secext-1.1.xsd\">{inside}\
             </w:EncryptedHeader>"
        )
    };
    let one = realm.sealed("<x/>");
    let (opened, refusal) = realm.open(&header(&one));
    assert_eq!(refusal, None);
    let xml = opened.document().serialize();
    assert_eq!(xml, "<E><Header/><Body><x/></Body></E>");
    let (_, refusal) = realm.open(&header(&one.repeat(2)));
    assert_eq!(
        refusal.as_deref(),
        Some("a ciphertext opened to something that is not an element")
    );
}

/// The Envelope holds the header that announces a ciphertext.
#[test]
fn an_envelope_is_not_encrypted_whole() {
    let realm = Realm::new();
    let app = Protection {
        encrypt_response: true,
        encryption_certificate: realm.certificate.clone(),
        response_elements: vec!["//Issuer".into(), "/*".into()],
        ..Protection::default()
    };
    let (request, _) = realm.open("");
    let answer = "<E><Header/><Body><Issuer/></Body></E>".to_string();
    let crypto = CryptoPolicy::default();
    let refusal =
        protect_response(answer, &request, &app, &Trusts, &crypto, None)
            .unwrap_err();
    assert_eq!(refusal.code, codes::STS_WSTRUST_0077);
    assert!(
        refusal.reason.contains("SOAP Envelope"),
        "{}",
        refusal.reason
    );
}

#[test]
fn a_signing_map_is_bounded() {
    let mut realm = Realm::new();
    let count = |realm: &Realm, n: usize| {
        let (mut one, _) = realm.open(&"<p/>".repeat(n));
        let crypto = CryptoPolicy::default();
        one.mark_signed(false, &crypto);
        hold_request(&one, &realm.app, &crypto).unwrap_err().code
    };
    realm.app.sign_request = true;
    realm.app.sign_request_elements = vec!["//p".into()];
    // Within the bound the elements are asked for, and none is signed.
    assert_eq!(count(&realm, 256), codes::STS_WSTRUST_0085);
    assert_eq!(count(&realm, 257), codes::STS_WSTRUST_0087);
}

#[test]
fn an_unreadable_signing_switch_requires_a_signature() {
    // Not there, or blank: the service-wide answer.
    for raw in [None, Some(""), Some(" ")] {
        assert!(!signature_required(raw, None, false));
        assert!(signature_required(raw, None, true));
    }
    assert!(signature_required(Some("treu"), None, false));
    assert!(!signature_required(Some("FALSE"), Some(false), true));
    assert!(signature_required(Some("TRUE"), Some(true), false));
}
