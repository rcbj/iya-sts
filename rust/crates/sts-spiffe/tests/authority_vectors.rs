// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The issuing authority against Node's, over the rows Node stored
//! (`tests/tools/spiffe-authority-vectors.js`).

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::world::{held_from, pki_rows, World};
use common::{rows, s, strings, vectors, Tally};
use serde_json::{json, Value as Json};
use sts_crypto::jws::{decode_jws, verify_compact, VerifyOptions};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_pki::der;
use sts_pki::x509::keys::der_to_pem;
use sts_pki::x509::read::{verify_signature, Certificate};
use sts_spiffe::authority::bundle::{BundleAsk, Federated};
use sts_spiffe::authority::svid::{SvidAsk, X509Svid};
use sts_spiffe::authority::{JwtAuthority, SpiffeAuthority, X509Authority};

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// A service holding what Node's four realms held.
fn node_world(v: &Json) -> (Arc<World>, SpiffeAuthority) {
    let w = World::new(v["now"].as_i64().unwrap() * 1000);
    for (id, realm) in v["realms"].as_object().unwrap() {
        for (key, value) in realm["settings"].as_object().unwrap() {
            w.set(id, key, value.clone());
        }
        let held = held_from(&realm["held"]);
        w.held.lock().unwrap().insert(id.clone(), held);
        let given = rows(&realm["federated"]).iter().map(|row| {
            let one = Federated::from_json(row);
            (one.trust_domain.clone(), one)
        });
        let given = given.collect();
        w.federated.lock().unwrap().insert(id.clone(), given);
    }
    let authority = w.authority(pki_rows(&v["pki"]));
    (w, authority)
}

#[tokio::test]
async fn what_node_stored_reads_as_node_reads_it() {
    let Some(v) = vectors() else { return };
    let v = &v["authority"];
    let (_, ca) = node_world(v);
    let mut t = Tally::new("authority state");
    for (id, node) in v["realms"].as_object().unwrap() {
        for row in rows(&node["held"]["x509"]) {
            t.same(id, &X509Authority::from_json(row).to_json(), row);
        }
        for row in rows(&node["held"]["jwt"]) {
            t.same(id, &JwtAuthority::from_json(row).to_json(), row);
        }
        for row in rows(&node["federated"]) {
            t.same(id, &Federated::from_json(row).to_json(), row);
        }
        let state = ca.state(id).unwrap();
        for (name, value) in node["state"].as_object().unwrap() {
            t.same(&format!("{id} state {name}"), &state[name], value);
        }
        let ours = state.as_object().unwrap().len();
        let theirs = node["state"].as_object().unwrap().len();
        t.same(id, &json!(ours), &json!(theirs));
        t.same(id, &ca.bundle(id).await.unwrap(), &node["bundle"]);
        let der = ca.x509_bundle_der(id).await.unwrap();
        t.same(id, &json!(b64(&der)), &node["x509Der"]);
        for row in rows(&node["foreign"]) {
            let name = s(&row["name"]);
            let held = ca.federated_bundle(id, name).unwrap().is_some();
            t.same(name, &json!(held), &row["held"]);
            let der = ca.federated_x509_bundle_der(id, name).unwrap();
            t.same(name, &json!(der.map(|d| b64(&d))), &row["der"]);
        }
        let pems = ca.federated_x509_authorities_pem(id).unwrap();
        let pems: Vec<Json> = pems
            .iter()
            .map(|(d, p)| json!({ "trustDomain": d, "certificatePem": p }))
            .collect();
        t.same(id, &json!(pems), &node["pems"]);
    }
    t.finish(143);
}

#[tokio::test]
async fn a_jwt_svid_is_validated_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["authority"];
    let (_, ca) = node_world(v);
    let mut t = Tally::new("JWT-SVIDs");
    for row in rows(&v["tokens"]) {
        let (name, realm) = (s(&row["name"]), s(&row["realm"]));
        let token = s(&row["token"]);
        let got = ca.validate_jwt(realm, token, s(&row["audience"])).await;
        let mut got = match got {
            Ok(one) => json!({ "ok": true, "spiffeId": one.spiffe_id,
                               "claims": one.claims,
                               "trustDomain": one.trust_domain }),
            Err(e) => json!({ "ok": false, "reason": e.reason,
                              "errorCode": e.code.map(|c| c.as_str()) }),
        };
        if name == "the partner's weak RSA" {
            // Development's allowance, which the installed policy gives and
            // nothing gives here.
            assert_eq!(got["errorCode"], "STS-SPIFFE-0037", "{got}");
            continue;
        }
        // A library's words for a signature are its own, and so is what it
        // makes of a payload that is text; those for a claim are Node's.
        let node = &row["result"];
        let why = node["reason"].as_str().unwrap_or("");
        let unverified = node["errorCode"] == "STS-SPIFFE-0037"
            && !["jwt expired", "jwt not active", "jwt audience"]
                .iter()
                .any(|own| why.starts_with(own));
        if (unverified || why.contains("function sub()"))
            && got["errorCode"] == node["errorCode"]
        {
            got["reason"] = node["reason"].clone();
        }
        t.same(name, &got, node);
    }
    t.finish(62);
}

#[test]
fn a_bundle_document_is_checked_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["authority"];
    let (_, ca) = node_world(v);
    let mut t = Tally::new("bundle documents");
    for row in rows(&v["documents"]) {
        let name = row["value"].to_string();
        let node = &row["result"];
        let mut got = match ca.check_bundle_document("own", &row["value"]) {
            Ok(document) => json!({ "ok": true, "document": document }),
            Err(reason) => json!({ "ok": false, "reason": reason }),
        };
        // The parser's own words follow the sentence.
        const NOT_JSON: &str = "that is not JSON: ";
        let said = |v: &Json| {
            let text = v["reason"].as_str()?;
            Some(text[..text.find(NOT_JSON)?].to_string())
        };
        if let (Some(a), Some(b)) = (said(&got), said(node)) {
            assert_eq!(a, b);
            got = node.clone();
        }
        t.same(&name[..name.len().min(80)], &got, node);
    }
    t.finish(34);
}

#[test]
fn bundles_are_given_and_taken_away_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["authority"];
    let (w, ca) = node_world(v);
    w.federated.lock().unwrap().clear();
    let mut t = Tally::new("federation");
    for step in rows(&v["federation"]) {
        let name = s(&step["name"]);
        let options = &step["options"];
        let text = |key: &str| options[key].as_str().unwrap_or("").into();
        let got = if step["act"] == "set" {
            let ask = BundleAsk {
                document: step["document"].clone(),
                endpoint_url: text("bundleEndpointUrl"),
                endpoint_profile: text("bundleEndpointProfile"),
                endpoint_spiffe_id: text("endpointSpiffeId"),
            };
            match ca.set_federated_bundle("leaving", name, &ask) {
                Ok((domain, created)) => json!({ "ok": true,
                    "trustDomain": domain, "created": created }),
                Err(e) => json!({ "ok": false, "reason": e.reason,
                    "errorCode": e.code.map(|c| c.as_str()) }),
            }
        } else {
            let had = ca.delete_federated_bundle("leaving", name).unwrap();
            json!({ "ok": had })
        };
        t.same(name, &got, &step["result"]);
        let held = ca.federated_bundles("leaving").unwrap();
        let held: Vec<Json> = held
            .into_iter()
            .map(|mut one| {
                (one.created_at, one.updated_at) = (0, 0);
                one.to_json()
            })
            .collect();
        t.same(name, &json!(held), &step["rows"]);
        let sequence = w.held.lock().unwrap()["leaving"].sequence_now();
        t.same(name, &json!(sequence), &step["sequence"]);
    }
    t.finish(48);
}

/// What a certificate says, without what no two have in common.
fn says(der_bytes: &[u8]) -> Json {
    const KEY_IDENTIFIER: &str = "2.5.29.14";
    let c = Certificate::from_der(der_bytes).unwrap();
    let algorithm = der::children(der::read(&c.spki).unwrap().content);
    let extensions: Vec<Json> = c
        .extensions
        .iter()
        .map(|e| match e.oid.as_str() {
            KEY_IDENTIFIER => json!([e.oid, e.critical]),
            _ => json!([e.oid, e.critical, der::hex(&e.value)]),
        })
        .collect();
    json!({ "subject": c.subject(), "issuer": c.issuer(),
            "signature": c.signature_oid, "version": c.version,
            "key": der::hex(algorithm.unwrap()[0].raw),
            "extensions": extensions })
}

/// Each certificate of a chain signed by the next, and the last by one of
/// the realm's anchors.
fn assert_chains(chain: &[Vec<u8>], anchors: &[Certificate]) {
    let chain: Vec<Certificate> = chain
        .iter()
        .map(|d| Certificate::from_der(d).unwrap())
        .collect();
    for pair in chain.windows(2) {
        assert!(verify_signature(&pair[0], &pair[1]).unwrap());
    }
    let last = chain.last().unwrap();
    assert!(anchors
        .iter()
        .any(|a| verify_signature(last, a).unwrap_or(false)));
}

/// The same certificate from the same ask: every one of the chain says what
/// Node's said, the leaf for as long, and it verifies.
fn same_chain(
    t: &mut Tally,
    name: &str,
    node: &Json,
    chain: &[Vec<u8>],
    anchors: &[Certificate],
) {
    assert_chains(chain, anchors);
    let theirs: Vec<Vec<u8>> = strings(&node["chain"])
        .iter()
        .map(|d| STANDARD.decode(d).unwrap())
        .collect();
    t.same(name, &json!(chain.len()), &json!(theirs.len()));
    for (ours, theirs) in chain.iter().zip(&theirs) {
        t.same(name, &says(ours), &says(theirs));
    }
    let ours = Certificate::from_der(&chain[0]).unwrap();
    let theirs = Certificate::from_der(&theirs[0]).unwrap();
    let life = |c: &Certificate| (c.not_after - c.not_before).num_seconds();
    let same = ours.not_after == theirs.not_after
        || (life(&ours) - life(&theirs)).abs() <= 1;
    t.same(name, &json!(same), &json!(true));
}

#[tokio::test]
async fn an_svid_is_minted_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["authority"];
    let (_, ca) = node_world(v);
    let mut t = Tally::new("SVIDs");
    for row in rows(&v["minted"]) {
        let (act, realm) = (s(&row["act"]), s(&row["realm"]));
        let (id, asked) = (s(&row["id"]), &row["ask"]);
        let name = format!("{act} {id} {asked}");
        let text = |key: &str| asked[key].as_str().unwrap_or("").into();
        let list = |key: &str| -> Vec<String> {
            let list = asked[key].as_array().cloned().unwrap_or_default();
            list.iter().map(|one| s(one).to_string()).collect()
        };
        let ask = SvidAsk {
            ttl: asked["ttl"].as_f64().unwrap_or(0.0) as i64,
            subject: text("subject"),
            dns_names: list("dnsNames"),
            key_type: text("keyType"),
            hint: text("hint"),
        };
        let anchors: Vec<Certificate> = ca
            .trust_anchors(realm)
            .unwrap()
            .iter()
            .map(|a| Certificate::from_pem(&a.certificate_pem).unwrap())
            .collect();
        let node = &row["result"];
        let mut svid = |got: Result<X509Svid, String>| -> Result<(), String> {
            let got = got?;
            same_chain(&mut t, &name, node, &got.chain_der, &anchors);
            let pems: Vec<String> = got
                .chain_der
                .iter()
                .map(|d| der_to_pem(d, "CERTIFICATE"))
                .collect();
            assert_eq!(got.chain_pem, pems);
            t.same(&name, &json!(got.hint), &node["hint"]);
            t.same(&name, &json!(got.spiffe_id), &node["spiffeId"]);
            let leaf = Certificate::from_der(&got.chain_der[0]).unwrap();
            assert_eq!(got.expires_at, leaf.not_after.timestamp());
            assert_eq!(got.serial_hex.len(), s(&node["serialHex"]).len());
            let kind = got.key.as_ref().map_or("", |k| k.key_type);
            t.same(&name, &json!(kind), &node["keyType"]);
            if let Some(key) = got.key {
                let own = JwsKey::from_pem(&key.pem).unwrap();
                let named = der_to_pem(&leaf.spki, "PUBLIC KEY");
                let named = JwsKey::from_pem(&named).unwrap();
                let jwk = |k: JwsKey| k.public_jwk().unwrap().unwrap();
                assert_eq!(jwk(own), jwk(named));
            }
            let note = got.certificate.unwrap();
            let theirs = &node["certificate"];
            t.same(&name, &json!(note.subject), &theirs["subject"]);
            t.same(&name, &json!(note.issuer), &theirs["issuer"]);
            for (ours, theirs) in [
                (&note.valid_from, &theirs["validFrom"]),
                (&note.valid_to, &theirs["validTo"]),
                (&note.fingerprint256, &theirs["fingerprint256"]),
            ] {
                assert_eq!(ours.len(), s(theirs).len());
            }
            let serial = note.serial_number.to_lowercase();
            assert!(got.serial_hex.ends_with(&serial));
            Ok(())
        };
        let done = match act {
            "x509" => svid(ca.mint_x509(realm, id, &ask).await),
            "csr" => {
                let csr = STANDARD.decode(s(&row["csr"])).unwrap();
                svid(ca.sign_csr(realm, &csr, id, &ask).await)
            }
            "jwt" => {
                let audiences = list("audiences");
                ca.mint_jwt(realm, id, &audiences, &ask).await.map(|got| {
                    let key = ca.store.read(realm).unwrap().jwt.remove(0);
                    let public = JwsKey::from_pem(&key.public_key_pem).unwrap();
                    let options = VerifyOptions {
                        algorithms: &[&key.alg],
                        empty_payload: false,
                        policy: KeyPolicy::STRICT,
                    };
                    verify_compact(&got.token, &public, &options).unwrap();
                    let ours = decode_jws(&got.token).unwrap();
                    let theirs = decode_jws(s(&node["token"])).unwrap();
                    t.same(&name, &ours.header, &theirs.header);
                    for claim in ["sub", "aud"] {
                        let theirs = &theirs.payload[claim];
                        t.same(&name, &ours.payload[claim], theirs);
                    }
                    let members = |p: &Json| p.as_object().unwrap().len();
                    let theirs = members(&theirs.payload);
                    assert_eq!(members(&ours.payload), theirs);
                    assert_eq!(ours.payload["exp"], got.expires_at);
                    let life = got.expires_at - got.issued_at;
                    t.same(&name, &json!(life), &node["life"]);
                    let said = json!([
                        got.audiences,
                        got.kid,
                        got.alg,
                        got.hint,
                        got.spiffe_id
                    ]);
                    let theirs = json!([
                        node["audiences"],
                        node["kid"],
                        node["alg"],
                        node["hint"],
                        node["spiffeId"]
                    ]);
                    t.same(&name, &said, &theirs);
                })
            }
            _ => ca.downstream_ca(realm, ask.ttl).await.map(|got| {
                same_chain(&mut t, &name, node, &got.chain_der, &anchors);
            }),
        };
        // The words of a parser are its own; which sentence is Node's.
        let sentence = |text: &str| {
            let text =
                text.replace("Cannot sign a CSR", "Cannot mint an X509-SVID");
            let cut = text.find("could not be read: ").unwrap_or(text.len());
            text[..cut].to_string()
        };
        let node = node["error"].as_str().map(sentence);
        let got = done.err().map(|e| sentence(&e));
        t.same(&name, &json!(got), &json!(node));
    }
    assert_eq!(sts_spiffe::model::gaps(), Vec::<String>::new());
    t.finish(238);
}

#[tokio::test]
async fn an_authority_is_rotated_when_nodes_is() {
    let Some(v) = vectors() else { return };
    let v = &v["authority"];
    let (w, _) = node_world(v);
    // Node had no hierarchy yet.
    let ca = w.authority(sts_pki::authority::MemoryRows::new());
    let mut t = Tally::new("rotations");
    for row in rows(&v["due"]) {
        let before = held_from(&row["before"]);
        w.held.lock().unwrap().insert("leaving".into(), before);
        w.now.store(row["nowMs"].as_i64().unwrap(), SeqCst);
        let done = ca.rotate_due("leaving").await.unwrap();
        let held = w.held.lock().unwrap()["leaving"].clone();
        let got = json!([
            done.x509.is_some(),
            done.jwt.is_some(),
            held.sequence,
            [held.x509.len(), held.jwt.len()]
        ]);
        let node =
            json!([row["x509"], row["jwt"], row["sequence"], row["lengths"]]);
        t.same(&row["nowMs"].to_string(), &got, &node);
    }
    t.finish(6);
}
