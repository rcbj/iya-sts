// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE THREE FAMILIES DRIVEN END TO END, in process, over an in-memory
//! directory and a certificate authority built for the run: an ACME
//! account bound by an External Account Binding, an order, its finalize,
//! the chain, renewal information, revocation and a key change; EST's
//! CA certificates, CSR attributes, simpleenroll, serverkeygen and
//! /nonce; SCEP's capabilities, CA certificates and a PKCSReq answered
//! with a CertRep the requester opens. Every refusal's sentence asserted
//! is the one `tests/enrollment_model_wire.snapshot.json` recorded from
//! Node.

#![allow(clippy::unwrap_used, clippy::expect_used)] // tests

mod support;
use support::*;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::realm::{self, Realm};
use sts_crypto::keys::JwsKey;
use sts_enroll::core::Entry;
use sts_enroll::scep::pki_message;

// ---------------------------------------------------------------------
// An ACME client.
// ---------------------------------------------------------------------

struct Client {
    key: JwsKey,
    jwk: Json,
    kid: Option<String>,
    nonce: String,
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

impl Client {
    fn new() -> Client {
        let key = sts_crypto::jws::generate_key("ES256").unwrap();
        let jwk = key.public_jwk().unwrap().unwrap();
        Client {
            key,
            jwk,
            kid: None,
            nonce: String::new(),
        }
    }

    async fn nonce(&mut self, w: &World) {
        let r = w
            .acme
            .handle(&req("HEAD", "/enroll/acme/new-nonce", &[], Vec::new()))
            .await
            .unwrap();
        self.nonce = r.header("Replay-Nonce").unwrap().to_string();
    }

    fn signed(&self, path: &str, payload: Option<&Json>, jwk: bool) -> Vec<u8> {
        let mut header = json!({ "alg": "ES256", "nonce": self.nonce, "url": format!("{}{}", BASE, path) });
        if jwk || self.kid.is_none() {
            header["jwk"] = self.jwk.clone();
        } else {
            header["kid"] = Json::from(self.kid.clone().unwrap());
        }
        let protected = b64(header.to_string().as_bytes());
        let body = payload
            .map(|p| b64(p.to_string().as_bytes()))
            .unwrap_or_default();
        let sig = sts_crypto::jws::sign_input(
            "ES256",
            &self.key,
            format!("{}.{}", protected, body).as_bytes(),
        )
        .unwrap();
        json!({ "protected": protected, "payload": body, "signature": b64(&sig) }).to_string().into_bytes()
    }

    async fn post(
        &mut self,
        w: &World,
        path: &str,
        payload: Option<&Json>,
    ) -> sts_enroll::http::Reply {
        self.nonce(w).await;
        let body = self.signed(path, payload, false);
        w.acme
            .handle(&req(
                "POST",
                path,
                &[("content-type", "application/jose+json")],
                body,
            ))
            .await
            .unwrap()
    }

    /// `newAccount` with an External Account Binding.
    async fn opens(
        &mut self,
        w: &World,
        kid: &str,
        secret: &str,
    ) -> sts_enroll::http::Reply {
        self.nonce(w).await;
        let path = "/enroll/acme/new-account";
        let url = format!("{BASE}{path}");
        let protected = b64(json!({ "alg": "HS256", "kid": kid, "url": url })
            .to_string()
            .as_bytes());
        let payload = b64(self.jwk.to_string().as_bytes());
        let mac = sts_crypto::jws::sign_input(
            "HS256",
            &JwsKey::secret(URL_SAFE_NO_PAD.decode(secret).unwrap()),
            format!("{protected}.{payload}").as_bytes(),
        )
        .unwrap();
        let binding = json!({ "protected": protected, "payload": payload,
                              "signature": b64(&mac) });
        let asked = json!({ "externalAccountBinding": binding,
                            "termsOfServiceAgreed": true });
        let body = self.signed(path, Some(&asked), true);
        let jose = [("content-type", "application/jose+json")];
        let asked = req("POST", path, &jose, body);
        w.acme.handle(&asked).await.unwrap()
    }

    /// The account's key becomes another's.
    async fn changes_to(
        &mut self,
        w: &World,
        new: &Client,
    ) -> sts_enroll::http::Reply {
        let path = "/enroll/acme/key-change";
        let header = json!({ "alg": "ES256", "jwk": new.jwk,
                             "url": format!("{BASE}{path}") });
        let protected = b64(header.to_string().as_bytes());
        let said = json!({ "account": self.kid, "oldKey": self.jwk });
        let payload = b64(said.to_string().as_bytes());
        let input = format!("{protected}.{payload}");
        let made =
            sts_crypto::jws::sign_input("ES256", &new.key, input.as_bytes());
        let inner = json!({ "protected": protected, "payload": payload,
                            "signature": b64(&made.unwrap()) });
        self.post(w, path, Some(&inner)).await
    }
}

fn csr_for(cn: &str, sans: Json) -> (Vec<u8>, String) {
    let alg = sts_pki::authority::catalog::key_alg("ec-p256").unwrap();
    let (private, public) = alg.generate().unwrap();
    let csr = sts_pki::x509::issue::certification_request(&json!({
        "subject": [{ "name": "CN", "value": cn }],
        "publicKeyPem": public, "privateKeyPem": private,
        "subjectAltName": sans,
    }))
    .unwrap();
    (csr.der, private)
}

#[tokio::test]
async fn acme_end_to_end() {
    let w = world();
    let d = w
        .acme
        .handle(&req("GET", "/enroll/acme/directory", &[], Vec::new()))
        .await
        .unwrap();
    assert_eq!(d.status, 200);
    let dir = json_of(&d);
    assert_eq!(dir["meta"]["externalAccountRequired"], true);
    assert_eq!(dir["newOrder"], "http://localhost/enroll/acme/new-order");
    let wrong = w
        .acme
        .handle(&req("POST", "/enroll/acme/directory", &[], Vec::new()))
        .await
        .unwrap();
    assert_eq!(wrong.status, 405);
    assert_eq!(wrong.header("Allow"), Some("GET, HEAD"));
    assert_eq!(
        json_of(&wrong)["detail"],
        "This ACME resource answers GET, HEAD (RFC 8555 section 6.3)."
    );

    let mut alice = Client::new();
    let r = alice
        .post(&w, "/enroll/acme/new-account", Some(&json!({})))
        .await;
    assert_eq!(r.status, 403);
    assert!(json_of(&r)["detail"]
        .as_str()
        .unwrap()
        .starts_with("This server requires an External Account Binding"));

    // A stored key that does not read is no key, whatever else is held.
    let spoiled = w
        .core
        .create_eab(&Entry::new("person", "alicew"), None, "test")
        .unwrap();
    let sound = w.directory.attributes("person", "alicew");
    for bad in ["", "*", "A"] {
        let held = sound
            .iter()
            .map(|(name, values)| {
                let values = values
                    .iter()
                    .map(|one| one.replace(&spoiled.hmac_key, bad))
                    .collect();
                (name.clone(), values)
            })
            .collect();
        w.directory.put("person", "alicew", &held);
        assert!(w.core.find_eab(&spoiled.kid).is_none(), "{bad:?}");
    }
    w.directory.put("person", "alicew", &sound);
    assert!(w.core.find_eab(&spoiled.kid).is_some());
    w.told.0.lock().unwrap().clear();

    let eab = w
        .core
        .create_eab(&Entry::new("person", "alicew"), None, "test")
        .unwrap();
    // CAEP has no name for this kind of credential: a receiver is told it
    // under this service's own URN.
    let said = w.told.0.lock().unwrap().clone();
    assert_eq!(said.len(), 1);
    assert_eq!(
        said[0]["credentialType"],
        "urn:iya:sts:credential-type:acme-eab-key"
    );
    let r = alice.opens(&w, &eab.kid, &eab.hmac_key).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    alice.kid = Some(r.header("Location").unwrap().to_string());
    assert_eq!(json_of(&r)["status"], "valid");

    // An unregistered host is the core's refusal, in the snapshot's words.
    let r = alice
        .post(&w, "/enroll/acme/new-order", Some(&json!({ "identifiers": [{ "type": "dns", "value": "nope.test" }] })))
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        json_of(&r)["type"],
        "urn:ietf:params:acme:error:rejectedIdentifier"
    );
    assert!(json_of(&r)["detail"].as_str().unwrap().starts_with("The host name \"nope.test\" is not registered on the person \"alicew\"."));

    let r = alice
        .post(&w, "/enroll/acme/new-order", Some(&json!({ "identifiers": [{ "type": "dns", "value": "www.alicew.test" }] })))
        .await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let order = json_of(&r);
    assert_eq!(order["status"], "ready");
    assert_eq!(order["profile"], "tls-server");
    let finalize = order["finalize"]
        .as_str()
        .unwrap()
        .trim_start_matches(BASE)
        .to_string();
    let authz = order["authorizations"][0]
        .as_str()
        .unwrap()
        .trim_start_matches(BASE)
        .to_string();
    let a = alice.post(&w, &authz, None).await;
    assert_eq!(json_of(&a)["challenges"][0]["type"], "sts-entry-binding-01");

    let (csr, _) = csr_for(
        "www.alicew.test",
        json!([{ "kind": "dns", "value": "www.alicew.test" }]),
    );
    let r = alice
        .post(&w, &finalize, Some(&json!({ "csr": b64(&csr) })))
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let done = json_of(&r);
    assert_eq!(done["status"], "valid");
    let again = alice
        .post(&w, &finalize, Some(&json!({ "csr": b64(&csr) })))
        .await;
    assert_eq!(json_of(&again)["detail"], "The order is \"valid\", and only a \"ready\" order is finalized (RFC 8555 section 7.4).");

    let cert_path = done["certificate"]
        .as_str()
        .unwrap()
        .trim_start_matches(BASE)
        .to_string();
    let c = alice.post(&w, &cert_path, None).await;
    assert_eq!(
        c.header("Content-Type"),
        Some("application/pem-certificate-chain")
    );
    let pem = String::from_utf8(c.body.clone()).unwrap();
    assert_eq!(
        pem.matches("BEGIN CERTIFICATE").count(),
        3,
        "leaf, Issuing CA, Intermediate"
    );
    let leaf = sts_pki::x509::read::Certificate::from_pem(&pem).unwrap();
    assert!(leaf.subject().contains("www.alicew.test"));

    // Renewal information, then revocation by the account, twice.
    let facts = sts_enroll::acme::jws::certificate_facts(&leaf.der).unwrap();
    let cert_id = sts_enroll::acme::jws::cert_id_of(
        facts.aki.as_ref().unwrap(),
        &facts.serial_hex,
    );
    let ri = w
        .acme
        .handle(&req(
            "GET",
            &format!("/enroll/acme/renewal-info/{}", cert_id),
            &[],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(ri.status, 200);
    assert_eq!(ri.header("Retry-After"), Some("21600"));
    let r = alice
        .post(
            &w,
            "/enroll/acme/revoke-cert",
            Some(&json!({ "certificate": b64(&leaf.der), "reason": 7 })),
        )
        .await;
    assert_eq!(json_of(&r)["detail"], "Reason code 7 is not one this server accepts from a subscriber. It accepts 0, 1, 3, 4, 5, 9 (RFC 5280 section 5.3.1).");
    let r = alice
        .post(
            &w,
            "/enroll/acme/revoke-cert",
            Some(&json!({ "certificate": b64(&leaf.der) })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = alice
        .post(
            &w,
            "/enroll/acme/revoke-cert",
            Some(&json!({ "certificate": b64(&leaf.der) })),
        )
        .await;
    assert_eq!(
        json_of(&r)["detail"],
        "That certificate is already revoked."
    );
    let held = w.core.enrolled_of(&Entry::new("person", "alicew"));
    assert_eq!(held[0]["status"], "revoked");

    // The envelope's refusals, in the snapshot's words.
    let r = w
        .acme
        .handle(&req(
            "POST",
            "/enroll/acme/new-order",
            &[("content-type", "application/json")],
            b"{}".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!((r.status, json_of(&r)["detail"].clone()), (415, json!("An ACME request body is application/jose+json (RFC 8555 section 6.2).")));
    let r = w
        .acme
        .handle(&req(
            "POST",
            "/enroll/acme/new-order",
            &[("content-type", "application/jose+json")],
            b"{nope".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(json_of(&r)["detail"], "The request body is not a flattened JWS JSON object: the request body is not JSON.");
    let r = alice
        .post(&w, "/enroll/acme/new-order", Some(&json!({ "identifiers": [{ "type": "dns", "value": "a", "extra": 1 }] })))
        .await;
    assert_eq!(
        json_of(&r)["detail"],
        "The newOrder payload is not acceptable: the newOrder member \"identifiers.0\" is not acceptable: Unrecognized key: \"extra\"."
    );

    // A key change, and the old key refused after it.
    let mut new_key = Client::new();
    let account_url = alice.kid.clone().unwrap();
    let r = alice.changes_to(&w, &new_key).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = alice
        .post(&w, account_url.trim_start_matches(BASE), None)
        .await;
    assert_eq!(
        json_of(&r)["detail"],
        "The JWS signature does not verify with the account key."
    );
    new_key.kid = Some(account_url.clone());
    let r = new_key
        .post(&w, account_url.trim_start_matches(BASE), None)
        .await;
    assert_eq!(r.status, 200);
}

/// One key with an account in each of two realms, changed in both.
#[tokio::test]
async fn an_account_key_is_changed_in_each_realm() {
    let w = world();
    let (mut client, new) = (Client::new(), Client::new());
    for id in ["one", "two"] {
        let here = Arc::new(Realm {
            id: id.to_string(),
            name: id.to_string(),
            builtin: false,
            domain: format!("{id}.example"),
            ..Realm::default_realm()
        });
        realm::run(here, async {
            let holder = Entry::new("person", "alicew");
            let eab = w.core.create_eab(&holder, None, "test").unwrap();
            client.kid = None;
            let made = client.opens(&w, &eab.kid, &eab.hmac_key).await;
            assert_eq!(made.status, 201, "{id}: {}", json_of(&made));
            client.kid = made.header("Location").map(str::to_string);
            let changed = client.changes_to(&w, &new).await;
            assert_eq!(changed.status, 200, "{id}: {}", json_of(&changed));
        })
        .await;
    }
}

fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", user, password))
    )
}

#[tokio::test]
async fn est_end_to_end() {
    let w = world();
    let r = w
        .est
        .handle(&req("GET", "/.well-known/est/cacerts", &[], Vec::new()))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("Content-Type"),
        Some("application/pkcs7-mime; smime-type=certs-only")
    );
    let r = w
        .est
        .handle(&req(
            "GET",
            "/.well-known/est/nope/cacerts",
            &[],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 404);
    assert!(String::from_utf8_lossy(&r.body)
        .starts_with("There is no EST label \"nope\" here."));
    let r = w
        .est
        .handle(&req("GET", "/.well-known/est/cacerts?x=1", &[], Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "No EST operation takes a query string: the query parameter \"(request)\" is not acceptable: Unrecognized key: \"x\".\n"
    );
    let r = w
        .est
        .handle(&req(
            "GET",
            "/.well-known/est/simpleenroll",
            &[],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!((r.status, r.header("Allow")), (405, Some("POST")));
    let r = w
        .est
        .handle(&req("POST", "/.well-known/est/fullcmc", &[], Vec::new()))
        .await
        .unwrap();
    assert_eq!(r.status, 501);
    let r = w
        .est
        .handle(&req(
            "POST",
            "/.well-known/est/simpleenroll",
            &[("content-type", "application/pkcs10")],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 401);
    assert_eq!(r.header("WWW-Authenticate"), Some("Basic realm=\"EST\""));
    let (csr, _) = csr_for("alicew", json!([]));
    let body = STANDARD.encode(&csr).into_bytes();
    let auth = basic("alicew", "x");
    let r = w
        .est
        .handle(&req(
            "POST",
            "/.well-known/est/simpleenroll",
            &[
                ("content-type", "application/pkcs10"),
                ("authorization", &auth),
            ],
            body.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = w
        .est
        .handle(&req(
            "POST",
            "/.well-known/est/kdc/simpleenroll",
            &[
                ("content-type", "application/pkcs10"),
                ("authorization", &auth),
            ],
            body,
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 403);
    assert!(String::from_utf8_lossy(&r.body).starts_with(
        "The \"kdc\" profile is never issued over an enrollment protocol."
    ));
    let (template, _) = csr_for("alicew", json!([]));
    let r = w
        .est
        .handle(&req(
            "POST",
            "/.well-known/est/serverkeygen",
            &[
                ("content-type", "application/pkcs10"),
                ("authorization", &auth),
            ],
            STANDARD.encode(&template).into_bytes(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r
        .header("Content-Type")
        .unwrap()
        .starts_with("multipart/mixed; boundary=est-"));
    assert_eq!(w.core.enrolled_of(&Entry::new("person", "alicew")).len(), 2);
    let r = w
        .est
        .handle(&req(
            "GET",
            "/.well-known/est/nonce",
            &[("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(json_of(&r)["expiry"], 300);
    assert!(r
        .header("Set-Cookie")
        .unwrap()
        .starts_with("sts_est_nonce=est."));
    let r = w
        .est
        .handle(&req(
            "POST",
            "/.well-known/est/nonce",
            &[
                ("authorization", &auth),
                ("content-type", "application/est-attestation-freshness+json"),
            ],
            br#"{"len": 7}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "The nonce request does not match draft-ietf-lamps-attestation-freshness section 3.2 at \"len\": Too small: expected number to be >=8.\n"
    );
}

/// A SCEP client's PKCSReq: a CSR with the challenge, enveloped to the RA,
/// in a SignedData signed by a self-signed certificate over the CSR's key.
fn pkcs_req(
    ra_pem: &str,
    challenge: &str,
    transaction: &str,
) -> (Vec<u8>, String, String) {
    use sts_enroll::est::codec::{oid, tlv};
    let (private, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
    let spki = sts_pki::x509::keys::pem_to_der(&public).unwrap();
    let subject = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(0x30, &[oid("2.5.4.3"), tlv(0x0c, b"alicew")].concat()),
        ),
    );
    let attrs = tlv(
        0x30,
        &[
            oid("1.2.840.113549.1.9.7"),
            tlv(0x31, &tlv(0x0c, challenge.as_bytes())),
        ]
        .concat(),
    );
    let info = tlv(
        0x30,
        &[tlv(0x02, &[0]), subject, spki, tlv(0xa0, &attrs)].concat(),
    );
    let sig = sts_crypto::pkcs7::sign_bytes("sha256", &info, &private).unwrap();
    let alg = tlv(0x30, &[oid("1.2.840.113549.1.1.11"), vec![5, 0]].concat());
    let mut bits = vec![0u8];
    bits.extend(sig);
    let csr = tlv(0x30, &[info, alg, tlv(0x03, &bits)].concat());
    let signer_pem = sts_pki::x509::issue::self_signed_cert_pem(&json!({ "publicPem": public, "privatePem": private, "subject": "CN=device" })).unwrap();
    let signer = pki_message::describe_certificate(
        &sts_pki::x509::keys::pem_to_der(&signer_pem).unwrap(),
    )
    .unwrap();
    let content =
        pki_message::envelope(&csr, ra_pem, "2.16.840.1.101.3.4.1.2").unwrap();
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(&content);
    let attr =
        |o: &str, v: Vec<u8>| tlv(0x30, &[oid(o), tlv(0x31, &v)].concat());
    let mut attrs = [
        attr("1.2.840.113549.1.9.3", oid("1.2.840.113549.1.7.1")),
        attr("1.2.840.113549.1.9.4", tlv(0x04, &digest)),
        attr("2.16.840.1.113733.1.9.2", tlv(0x13, b"19")),
        attr("2.16.840.1.113733.1.9.7", tlv(0x13, transaction.as_bytes())),
        attr("2.16.840.1.113733.1.9.5", tlv(0x04, &[9u8; 16])),
    ];
    attrs.sort();
    let set = tlv(0x31, &attrs.concat());
    let signature =
        sts_crypto::pkcs7::sign_bytes("sha256", &set, &private).unwrap();
    let mut implicit = set.clone();
    implicit[0] = 0xa0;
    let sha256 = tlv(0x30, &oid("2.16.840.1.101.3.4.2.1"));
    let signer_info = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            tlv(
                0x30,
                &[signer.issuer_raw.clone(), tlv(0x02, &signer.serial_raw)]
                    .concat(),
            ),
            sha256.clone(),
            implicit,
            tlv(0x30, &[oid("1.2.840.113549.1.1.1"), vec![5, 0]].concat()),
            tlv(0x04, &signature),
        ]
        .concat(),
    );
    let sd = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            tlv(0x31, &sha256),
            tlv(
                0x30,
                &[oid("1.2.840.113549.1.7.1"), tlv(0xa0, &tlv(0x04, &content))]
                    .concat(),
            ),
            tlv(0xa0, &signer.der),
            tlv(0x31, &signer_info),
        ]
        .concat(),
    );
    (
        tlv(
            0x30,
            &[oid("1.2.840.113549.1.7.2"), tlv(0xa0, &sd)].concat(),
        ),
        signer_pem,
        private,
    )
}

#[tokio::test]
async fn scep_end_to_end() {
    let w = world();
    let r = w
        .scep
        .handle(&req(
            "GET",
            "/enroll/scep?operation=GetCACaps",
            &[],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "POSTPKIOperation\nSHA-256\nSHA-512\nAES\nSCEPStandard\nRenewal\n"
    );
    let r = w
        .scep
        .handle(&req("GET", "/enroll/scep", &[], Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "SCEP: the query parameter \"operation\" is not acceptable: Invalid option: expected one of \"GetCACaps\"|\"GetCACert\"|\"GetNextCACert\"|\"PKIOperation\". The operations are GetCACaps, GetCACert, GetNextCACert, PKIOperation.\n"
    );
    let r = w
        .scep
        .handle(&req(
            "GET",
            "/enroll/scep/pkiclient.exe?operation=GetCACert",
            &[],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    let ra = w.scep.ensure_ra().await.unwrap();
    let challenge = w
        .core
        .create_scep_challenge(
            &Entry::new("person", "alicew"),
            None,
            None,
            "test",
        )
        .unwrap();
    let (message, signer_pem, private) =
        pkcs_req(&ra.certificate_pem, &challenge.challenge, "tx-1");
    let r = w
        .scep
        .handle(&req(
            "POST",
            "/enroll/scep?operation=PKIOperation",
            &[("content-type", "application/x-pki-message")],
            message.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.code, None, "{:?}", r.code);
    let rep = pki_message::parse_pki_message(&r.body).unwrap();
    assert_eq!(rep.pki_status, "0");
    assert_eq!(rep.recipient_nonce.as_deref(), Some(&[9u8; 16][..]));
    assert!(pki_message::verify_signer(&rep).is_ok());
    let opened = pki_message::open_envelope(
        rep.content.as_deref().unwrap(),
        &signer_pem,
        &private,
    )
    .unwrap();
    assert!(!opened.content.is_empty());
    // The same request again is the stored result, no second redemption.
    let r = w
        .scep
        .handle(&req(
            "POST",
            "/enroll/scep?operation=PKIOperation",
            &[("content-type", "application/x-pki-message")],
            message,
        ))
        .await
        .unwrap();
    assert_eq!(
        pki_message::parse_pki_message(&r.body).unwrap().pki_status,
        "0"
    );
    assert_eq!(w.core.enrolled_of(&Entry::new("person", "alicew")).len(), 1);
    // The completed transactionID under another key is badCertId
    // (`Scep.replayed()`, STS-SCEP-0039); a spent challenge in a new
    // transaction is badRequest, from the core's refusal.
    for (transaction, fail) in [("tx-1", "4"), ("tx-2", "2")] {
        let (again, _, _) =
            pkcs_req(&ra.certificate_pem, &challenge.challenge, transaction);
        let r = w
            .scep
            .handle(&req(
                "POST",
                "/enroll/scep?operation=PKIOperation",
                &[("content-type", "application/x-pki-message")],
                again,
            ))
            .await
            .unwrap();
        let rep = pki_message::parse_pki_message(&r.body).unwrap();
        assert_eq!(
            (rep.pki_status.as_str(), rep.fail_info.as_str()),
            ("2", fail)
        );
    }
}

/// A certificate request's RSA key is held to 2048 bits in every mode
/// (Node's #35, 2026-11-15): STS-ENROLL-0031, EST 400.
#[tokio::test]
async fn a_short_rsa_key_is_refused() {
    let w = world();
    let (private, public) = sts_crypto::pkcs7::generate_rsa(1024).unwrap();
    let csr = sts_pki::x509::issue::certification_request(&json!({
        "subject": [{ "name": "CN", "value": "alicew" }],
        "publicKeyPem": public, "privateKeyPem": private,
        "subjectAltName": [],
    }))
    .unwrap();
    let auth = basic("alicew", "x");
    let r = w
        .est
        .handle(&req(
            "POST",
            "/.well-known/est/simpleenroll",
            &[
                ("content-type", "application/pkcs10"),
                ("authorization", &auth),
            ],
            STANDARD.encode(&csr.der).into_bytes(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        String::from_utf8_lossy(&r.body),
        "The request carries a 1024-bit RSA key, and this certificate \
         authority certifies an RSA key of at least 2048 bits.\n"
    );
}

/// The REALM's floor (`keys.peerRsaMinBits`) is held at issue, so that no
/// certificate is made that the realm would refuse when it comes back, and a
/// key this service makes is made large enough.
#[tokio::test]
async fn an_rsa_key_under_the_realms_floor_is_refused() {
    let w = world();
    w.core
        .settings()
        .set_override("keys.peerRsaMinBits", json!(3072))
        .unwrap();
    let auth = basic("alicew", "x");
    for (bits, status) in [(2048, 400), (3072, 200)] {
        let (private, public) = sts_crypto::pkcs7::generate_rsa(bits).unwrap();
        let csr = sts_pki::x509::issue::certification_request(&json!({
            "subject": [{ "name": "CN", "value": "alicew" }],
            "publicKeyPem": public, "privateKeyPem": private,
            "subjectAltName": [],
        }))
        .unwrap();
        let r = w
            .est
            .handle(&req(
                "POST",
                "/.well-known/est/tls-client/simpleenroll",
                &[
                    ("content-type", "application/pkcs10"),
                    ("authorization", &auth),
                ],
                STANDARD.encode(&csr.der).into_bytes(),
            ))
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&r.body).to_string();
        assert_eq!(r.status, status, "{bits}: {text}");
        if status == 400 {
            assert!(
                text.starts_with(
                    "The request carries a 2048-bit RSA key, and this realm \
                     refuses an RSA key under 3072 bits \
                     (keys.peerRsaMinBits) wherever a tls-client"
                ),
                "{text}"
            );
        }
    }
    for (asked, given) in [
        ("rsa-2048", "rsa-3072"),
        ("rsa-4096", "rsa-4096"),
        ("ec-p256", "ec-p256"),
    ] {
        assert_eq!(w.core.admitted_key_alg(asked), given);
    }
}

/// Paranoid PKI mode's field checks, asked of a certificate that holds in
/// every other way: with the variant of where it came from, and once more
/// of the signer of any SCEP message.
#[tokio::test]
async fn a_certificate_whose_fields_are_refused_authenticates_nobody() {
    use std::sync::atomic::Ordering;
    use sts_core::errors::codes;
    let w = world();
    let alg = sts_pki::authority::catalog::key_alg("ec-p256").unwrap();
    let (_, public) = alg.generate().unwrap();
    let issued = w
        .core
        .issue(&sts_enroll::core::issue::IssueSpec {
            family: "est".into(),
            profile: "tls-client".into(),
            principal: Some(sts_enroll::core::Principal {
                kind: "person".into(),
                id: "alicew".into(),
                has_entry: true,
                ..Default::default()
            }),
            target: Some(Entry::new("person", "alicew")),
            public_key_pem: public,
            key_source: "client".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let pem = issued.record["certificatePem"]
        .as_str()
        .unwrap()
        .to_string();
    let credential = |client_auth: bool| {
        w.core
            .authenticate_presented_certificate(&pem, "est", client_auth)
            .map(|p| p.id)
            .map_err(|r| (r.code, r.sentence))
    };
    assert_eq!(credential(true).unwrap(), "alicew");
    assert_eq!(credential(false).unwrap(), "alicew");
    assert_eq!(*w.fields.asked.lock().unwrap(), ["tls", "scep"]);
    w.fields.refuse.store(true, Ordering::SeqCst);
    let (code, sentence) = credential(true).unwrap_err();
    assert_eq!(code, codes::STS_ENROLL_0018);
    assert!(sentence.ends_with("certificate authority: its fields"));

    let ra = w.scep.ensure_ra().await.unwrap();
    let challenge = w
        .core
        .create_scep_challenge(
            &Entry::new("person", "alicew"),
            None,
            None,
            "test",
        )
        .unwrap();
    let (message, _, _) =
        pkcs_req(&ra.certificate_pem, &challenge.challenge, "tx-1");
    let r = w
        .scep
        .handle(&req(
            "POST",
            "/enroll/scep?operation=PKIOperation",
            &[("content-type", "application/x-pki-message")],
            message,
        ))
        .await
        .unwrap();
    let rep = pki_message::parse_pki_message(&r.body).unwrap();
    assert_eq!(
        (rep.pki_status.as_str(), rep.fail_info.as_str()),
        ("2", pki_message::fail_info("badMessageCheck").as_str())
    );
    assert_eq!(w.fields.asked.lock().unwrap().last(), Some(&"signer"));
}
