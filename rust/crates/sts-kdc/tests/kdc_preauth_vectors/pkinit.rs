// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PKINIT: what every request comes to, and what may happen only once.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::keys::JwsKey;
use sts_crypto::raw_sig::verify_pkcs7_signed_data;
use sts_crypto::signer::{InPlace, SoftwareKey};
use sts_crypto::{pq, CryptoResult};
use sts_kdc::kdc::ports::{KdcFuture, Pkinit, PkinitAsk, PkinitProof, Refusal};
use sts_kdc::preauth::pkinit::credential::{
    KdcCertificates, KDC_RENEW_MARGIN_MS,
};
use sts_kdc::preauth::pkinit::ports::{
    Agreed, Group, KdcCertificateAsk, KdcCertificateAuthority, KdcCredential,
    KeyAgreement,
};
use sts_kdc::preauth::pkinit::signed_data;
use sts_kdc::preauth::pkinit::Certificates;
use sts_kerberos::asn1::{dec_sequence_of, read_tlv};
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{EncryptedData, KdcReq, PaData};
use sts_kerberos::primitives::to_hex;

use super::cards::Cards;
use super::once::Taken;
use super::world::{shown_key, World};
use super::{answer, bytes, list, vectors, Tally};

const AT_ONCE: usize = 16;

fn provider<'a>(
    world: &'a World,
    cards: &'a Cards<'a>,
    held: &'a KdcCertificates,
) -> Certificates<'a> {
    Certificates {
        realm: world.fast().realm,
        trust: cards,
        keys: cards,
        authority: cards,
        held,
        slot: "test",
    }
}

/// PA-DATA, with what is sealed in it opened as Node sealed it.
fn shown(p: &PaData, row: &Json) -> Json {
    let sealed = match p.r#type {
        150 if !p.value.is_empty() => p.value.strip_prefix(b"STSP").unwrap(),
        147 if !p.value.is_empty() => &p.value,
        _ => return json!([p.r#type, to_hex(&p.value)]),
    };
    let sealed = EncryptedData::read(&read_tlv(sealed, 0, 0).unwrap()).unwrap();
    let node = list(&row["sealed"]).last().unwrap();
    let plain = Enctype::by_id(sealed.etype)
        .and_then(|e| {
            e.decrypt(
                &bytes(&node["key"]),
                node["usage"].as_u64().unwrap() as u32,
                &sealed.cipher,
            )
        })
        .unwrap();
    // The members of a token are in no order.
    let plain = serde_json::from_slice::<Json>(&plain)
        .unwrap_or_else(|_| json!(to_hex(&plain)));
    json!([p.r#type, sealed.etype, sealed.kvno, plain])
}

fn padata_of(v: &Json) -> PaData {
    PaData::new(v["type"].as_i64().unwrap(), bytes(&v["value"]))
}

/// An answer to compare: error data that holds a token is opened, and a
/// request that does not decode is told in the decoder's own words.
fn comparable(mut got: Json, row: &Json) -> Json {
    let refused = &mut got["refused"];
    if refused["errorCode"] == "STS-KRB-0190" && !refused["eData"].is_null() {
        let data = bytes(&refused["eData"]);
        let list = dec_sequence_of(&read_tlv(&data, 0, 0).unwrap()).unwrap();
        refused["eData"] = list
            .iter()
            .map(|t| shown(&PaData::read(t).unwrap(), row))
            .collect();
    }
    if refused["errorCode"] == "STS-KRB-0178" {
        refused["eText"] = json!("");
    }
    got
}

fn proof(p: &PkinitProof) -> Json {
    json!({ "method": p.method, "indicators": p.indicators,
        "replyKey": shown_key(&p.reply_key),
        "padata": p.kdc_padata.iter().map(|p| {
            json!({ "type": p.r#type, "value": to_hex(&p.value) })
        }).collect::<Vec<_>>(),
        "hardware": p.hardware, "notAfter": p.not_after,
        "verifiedCas": p.verified_cas.as_ref().map(|a| to_hex(&a.data)) })
}

async fn checked(
    row: &Json,
    provider: &Certificates<'_>,
) -> Result<PkinitProof, Refusal> {
    let request = bytes(&row["request"]);
    let read = KdcReq::read(&request).unwrap();
    provider
        .check(PkinitAsk {
            sent: &PaData::new(16, bytes(&row["sent"])),
            request: &read,
            bytes: &request,
            realm: "EXAMPLE.COM",
            etype: row["etype"].as_i64().unwrap(),
            anonymous: row["anonymous"] == true,
        })
        .await
}

#[tokio::test]
async fn a_certificate_proves_what_it_proves_to_node() {
    let Some(v) = vectors("pkinit") else { return };
    let mut t = Tally::default();
    let mut stricter = 0;
    for row in list(&v["checked"]) {
        let name = row["name"].as_str().unwrap();
        let (world, held) = (World::of(row), KdcCertificates::default());
        let cards = Cards::of(&row["pkinit"], &v["primes"]);
        let provider = provider(&world, &cards, &held);
        let got = checked(row, &provider).await;
        // What is not strict DER is refused as that, and a row without an
        // answer in the file is a refusal.
        let node = &row["got"];
        let refused = got.as_ref().err().map(|r| r.error_code);
        let unread = refused.is_some_and(|code| {
            [codes::STS_KRB_0178, codes::STS_KRB_0181].contains(&code)
                && node["refused"]["errorCode"] != code.as_str()
        });
        let strict = unread || !node["ok"].is_null();
        if refused.is_some()
            && (!node["threw"].is_null()
                || name.starts_with("damaged") && strict)
        {
            stricter += 1;
            continue;
        }
        let session = match &got {
            Ok(proof) if row["anonymous"] == true => {
                let etype = row["sessionEtype"].as_i64().unwrap();
                let (key, sent) =
                    provider.anonymous_session(proof, etype).await.unwrap();
                json!([to_hex(&key), shown(&sent, row)])
            }
            _ => Json::Null,
        };
        let nodes = match &row["session"] {
            Json::Null => Json::Null,
            s => json!([s["key"], shown(&padata_of(&s["padata"]), row)]),
        };
        let got = comparable(answer(got, |p| proof(&p)), row);
        let node = comparable(node.clone(), row);
        let same = got == node;
        t.check(name, got, &node);
        if !same {
            continue;
        }
        t.check(name, session, &nodes);
        t.check(name, world.seen(), &row["asked"]);
        t.check(name, cards.seen(), &row["pkinit"]["asked"]);
    }
    println!("PKINIT requests refused by the strict reader: {stricter}");
    t.finish("PKINIT requests");
}

#[tokio::test]
async fn pkinit_is_offered_as_node_offers_it() {
    let Some(v) = vectors("pkinit") else { return };
    let mut t = Tally::default();
    for row in list(&v["offers"]) {
        let (world, held) = (World::of(row), KdcCertificates::default());
        let cards = Cards::of(&Json::Null, &v["primes"]);
        let provider = provider(&world, &cards, &held);
        let mut request =
            KdcReq::read(&bytes(&v["checked"][0]["request"])).unwrap();
        request.padata = (row["fresh"] == true)
            .then(|| PaData::new(150, Vec::new()))
            .into_iter()
            .collect();
        let got = provider.offers(&request, "EXAMPLE.COM").await.unwrap();
        let got: Json = got.iter().map(|p| shown(p, row)).collect();
        let node: Json = list(&row["got"])
            .iter()
            .map(|p| shown(&padata_of(p), row))
            .collect();
        t.check(row["name"].as_str().unwrap(), got, &node);
    }
    t.finish("PKINIT offers");
}

fn good(v: &Json, name: &str) -> Json {
    let row = list(&v["checked"]).iter().find(|r| r["name"] == name);
    row.unwrap().clone()
}

/// A directory that cannot say whose a certificate is binds it to nobody,
/// whatever name is in it.
#[tokio::test]
async fn a_name_in_a_certificate_does_not_stand_for_the_directory() {
    let Some(v) = vectors("pkinit") else { return };
    let mut row = good(&v, "certificate named");
    for (person, code) in [
        (Json::Null, None),
        (json!("away"), Some(codes::STS_KRB_0188)),
    ] {
        row["pkinit"]["card"]["person"] = person;
        let (world, held) = (World::of(&row), KdcCertificates::default());
        let cards = Cards::of(&row["pkinit"], &v["primes"]);
        let got = checked(&row, &provider(&world, &cards, &held)).await;
        assert_eq!(got.err().map(|r| r.error_code), code);
    }
}

/// Many at once, over one store: the same signed request is good for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_signed_request_is_answered_once() {
    let Some(v) = vectors("pkinit") else { return };
    for name in ["good", "anonymous, 18 and 18", "ML-KEM, 18"] {
        let (row, primes) = (good(&v, name), v["primes"].clone());
        let shared = Arc::new((row, primes, Taken::default()));
        let held = Arc::new(KdcCertificates::default());
        let gate = Arc::new(tokio::sync::Barrier::new(AT_ONCE));
        let mut running = Vec::new();
        for _ in 0..AT_ONCE {
            let (shared, held, gate) =
                (shared.clone(), held.clone(), gate.clone());
            running.push(tokio::spawn(async move {
                let (row, primes, taken) = &*shared;
                let world = World::of(row);
                let cards = Cards::of(&row["pkinit"], primes);
                let mut provider = provider(&world, &cards, &held);
                provider.realm.claims = taken;
                gate.wait().await;
                checked(row, &provider).await.map(|_| ())
            }));
        }
        let mut good = 0;
        for one in running {
            match one.await.unwrap() {
                Ok(()) => good += 1,
                Err(r) => assert_eq!(
                    (r.code, r.error_code),
                    (34, codes::STS_KRB_0193)
                ),
            }
        }
        assert_eq!(good, 1, "{name}");
    }
}

// ---- The KDC's own certificate -------------------------------------------

/// An authority that counts what it is asked for, and takes its time.
#[derive(Default)]
struct Counting {
    issued: AtomicUsize,
    fails: bool,
    not_after_ms: i64,
}

impl KdcCertificateAuthority for Counting {
    fn issue<'a>(
        &'a self,
        _ask: &'a KdcCertificateAsk,
    ) -> KdcFuture<'a, Result<KdcCredential, String>> {
        Box::pin(async move {
            self.issued.fetch_add(1, Ordering::SeqCst);
            for _ in 0..200 {
                tokio::task::yield_now().await;
            }
            if self.fails {
                return Err("no CA".to_string());
            }
            Ok(KdcCredential {
                certificate: Vec::new(),
                chain: Vec::new(),
                not_after_ms: self.not_after_ms,
                key: Arc::new(SoftwareKey::new(
                    JwsKey::secret([0]),
                    Arc::new(InPlace),
                )),
            })
        })
    }
}

fn ask(realm: &str) -> KdcCertificateAsk {
    KdcCertificateAsk {
        realm_id: realm.to_string(),
        slot: String::new(),
        principal_name: Vec::new(),
        common_name: String::new(),
        key_algorithm: String::new(),
    }
}

async fn together(held: &Arc<KdcCertificates>, by: &Arc<Counting>) -> usize {
    let gate = Arc::new(tokio::sync::Barrier::new(AT_ONCE));
    let mut running = Vec::new();
    for _ in 0..AT_ONCE {
        let (held, by, gate) = (held.clone(), by.clone(), gate.clone());
        running.push(tokio::spawn(async move {
            gate.wait().await;
            held.current(&*by, &ask("a"), 0).await.is_ok()
        }));
    }
    let mut good = 0;
    for one in running {
        good += usize::from(one.await.unwrap());
    }
    good
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn requests_that_arrive_together_share_one_certificate() {
    let held = Arc::new(KdcCertificates::default());
    let by = Arc::new(Counting {
        not_after_ms: KDC_RENEW_MARGIN_MS + 10,
        ..Counting::default()
    });
    assert_eq!(together(&held, &by).await, AT_ONCE);
    assert_eq!(by.issued.load(Ordering::SeqCst), 1);
    // Another realm's is its own, and one about to end is replaced.
    held.current(&*by, &ask("b"), 0).await.unwrap();
    held.current(&*by, &ask("a"), 9).await.unwrap();
    assert_eq!(by.issued.load(Ordering::SeqCst), 2);
    held.current(&*by, &ask("a"), 10).await.unwrap();
    assert_eq!(by.issued.load(Ordering::SeqCst), 3);
}

/// One thread, so that all of them wait for the first.
#[tokio::test]
async fn they_share_its_failure_and_the_next_asks_again() {
    let held = Arc::new(KdcCertificates::default());
    let by = Arc::new(Counting {
        fails: true,
        ..Counting::default()
    });
    for round in 1..3 {
        assert_eq!(together(&held, &by).await, 0);
        assert_eq!(by.issued.load(Ordering::SeqCst), round);
    }
}

// ---- What Node's vectors do not hold --------------------------------------

/// A P-384 key signs with its curve's digest.
#[tokio::test]
async fn a_reply_signed_by_a_p384_key_verifies() {
    let Some(v) = vectors("pkinit") else { return };
    let made = &v["p384"];
    let key = JwsKey::from_pem(made["key"].as_str().unwrap()).unwrap();
    let credential = KdcCredential {
        certificate: bytes(&made["certificate"]),
        chain: list(&made["chain"]).iter().map(bytes).collect(),
        not_after_ms: 0,
        key: Arc::new(SoftwareKey::new(key, Arc::new(InPlace))),
    };
    let signed = signed_data::sign(
        signed_data::DH_KEY_DATA,
        b"content",
        &credential,
        true,
    )
    .await
    .unwrap();
    let read = signed_data::SignedData::read(&signed).unwrap();
    assert_eq!(read.content, b"content");
    assert_eq!(read.content_type, signed_data::DH_KEY_DATA);
    let found = verify_pkcs7_signed_data(&signed, &[]).unwrap_or_else(|e| {
        panic!("{e}");
    });
    assert_eq!(found.signer_der, credential.certificate);
}

struct OnlyKem;

impl KeyAgreement for OnlyKem {
    fn prime(&self, _bits: usize) -> Vec<u8> {
        unreachable!("no group is asked for")
    }
    fn agree<'a>(
        &'a self,
        _group: Group,
        _peer: &'a [u8],
    ) -> KdcFuture<'a, CryptoResult<Option<Agreed>>> {
        unreachable!("no group is asked for")
    }
}

#[tokio::test]
async fn an_encapsulated_secret_is_the_one_the_client_opens() {
    for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        let key = pq::generate(name).unwrap();
        let public = key.raw_public_key().unwrap();
        let made = OnlyKem.encapsulate(&InPlace, name, &public).await.unwrap();
        assert_eq!(
            pq::decapsulate(&key, &made.ciphertext).unwrap(),
            made.secret.0
        );
        assert!(OnlyKem
            .encapsulate(&InPlace, name, &public[1..])
            .await
            .is_err());
    }
}
