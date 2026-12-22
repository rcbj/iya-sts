// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whole exchanges with this crate's own pre-authentication in them, over
//! the rows `tests/tools/kdc-preauth-vectors.js` writes to
//! `kdc-preauth-node.json`: a request in, and everything in the reply
//! opened as Node sealed it.

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_kdc::kdc::ports::KdcFuture;
use sts_kdc::preauth::otp::{CodeVerdict, OtpCodes};
use sts_kerberos::asn1::read_tlv;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::fast::{key_usage, pa, read_fast_reply, FastResponse};
use sts_kerberos::messages::{EncryptedData, KdcRep, KrbError, PaData};
use sts_kerberos::pkinit::pa::{AS_FRESHNESS, PKINIT_KX};

use super::kdc::{compare, is_reply, movable, over, World};
use super::{bytes, list, to_hex, vectors_of, Tally};

impl Claims for World<'_> {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        realm: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        assert_eq!(realm, "default");
        let q = json!([scope, value, ttl_ms as i64]);
        let got = self.ask("claim", q);
        Box::pin(async move {
            match got.as_str() {
                Some("fresh") => Ok(Claim {
                    claimed_at: 0.0,
                    handle: Json::Null,
                }),
                Some("store") => Err(ClaimRefused::Store("away".to_string())),
                _ => Err(ClaimRefused::Held),
            }
        })
    }
    fn release(&self, _handle: &Json) -> BoxFuture<'_, ()> {
        unreachable!("a one-time value is never given back")
    }
}

impl OtpCodes for World<'_> {
    fn holds(&self, username: &str) -> bool {
        self.ask("codeHeld", json!(username)) == true
    }
    fn spend<'a>(
        &'a self,
        username: &'a str,
        code: &'a str,
    ) -> KdcFuture<'a, CodeVerdict> {
        let got = self.ask("code", json!([username, code]));
        Box::pin(async move {
            match got.as_str() {
                Some("good") => CodeVerdict::Accepted,
                Some("replay") => CodeVerdict::Replayed,
                _ => CodeVerdict::Refused,
            }
        })
    }
}

/// What a row's KDC sealed: every cipher here must open under one of them.
struct Sealed<'a>(&'a [Json]);

impl Sealed<'_> {
    fn open(&self, sealed: &EncryptedData, usage: u32) -> (Vec<u8>, Vec<u8>) {
        self.0
            .iter()
            .filter(|one| one["usage"] == usage)
            .filter(|one| one["etype"] == sealed.etype)
            .find_map(|one| {
                let key = bytes(&one["key"]);
                let plain = Enctype::by_id(sealed.etype)
                    .and_then(|e| e.decrypt(&key, usage, &sealed.cipher));
                Some((plain.ok()?, key))
            })
            .unwrap_or_else(|| (b"does not open".to_vec(), Vec::new()))
    }

    fn shown(&self, sealed: &EncryptedData, usage: u32) -> Json {
        json!([
            sealed.etype,
            sealed.kvno,
            to_hex(&self.open(sealed, usage).0)
        ])
    }

    fn padata(&self, all: &[PaData], ticket: &[u8]) -> Json {
        let read = |der: &[u8]| {
            EncryptedData::read(&read_tlv(der, 0, 0).unwrap()).unwrap()
        };
        all.iter()
            .map(|p| {
                let value = match p.r#type {
                    pa::FX_FAST if !p.value.is_empty() => {
                        let sealed = read_fast_reply(&p.value).unwrap();
                        let (plain, key) = self.open(&sealed, 52);
                        self.response(&plain, &key, sealed.etype, ticket)
                    }
                    pa::FX_COOKIE => self.shown(
                        &read(p.value.strip_prefix(b"STS1").unwrap()),
                        key_usage::FX_COOKIE,
                    ),
                    // JSON, whose members are in no order.
                    AS_FRESHNESS if !p.value.is_empty() => {
                        let token =
                            read(p.value.strip_prefix(b"STSP").unwrap());
                        let plain = self.open(&token, 514).0;
                        json!([
                            token.etype,
                            token.kvno,
                            serde_json::from_slice::<Json>(&plain)
                                .unwrap_or_else(|_| json!(to_hex(&plain)))
                        ])
                    }
                    PKINIT_KX if !p.value.is_empty() => {
                        self.shown(&read(&p.value), 44)
                    }
                    pa::ENCRYPTED_CHALLENGE if !p.value.is_empty() => self
                        .shown(&read(&p.value), key_usage::ENC_CHALLENGE_KDC),
                    _ => json!(to_hex(&p.value)),
                };
                json!([p.r#type, value])
            })
            .collect()
    }

    /// A KrbFastResponse. Its checksum is over this very ticket, whose
    /// cipher is random, so it is verified here instead of compared.
    fn response(
        &self,
        plain: &[u8],
        armor: &[u8],
        etype: i64,
        ticket: &[u8],
    ) -> Json {
        let Ok(r) = FastResponse::read(plain) else {
            return json!("does not open");
        };
        let finished = r.finished.as_ref().map(|f| {
            let e = Enctype::by_id(etype).unwrap();
            let sum = &f.ticket_checksum;
            json!([
                f.timestamp.iso(),
                f.usec,
                f.crealm,
                f.cname.name,
                sum.r#type,
                e.verify_checksum(
                    armor,
                    key_usage::FAST_FINISHED,
                    ticket,
                    &sum.checksum
                )
                .unwrap()
            ])
        });
        json!([
            r.nonce,
            finished,
            r.strengthen_key.map(|k| json!([k.etype, to_hex(&k.key)])),
            self.padata(&r.padata, ticket)
        ])
    }

    /// A whole answer, whichever kind it is.
    fn answer(&self, reply: &[u8]) -> Json {
        if is_reply(reply) {
            let mut rep = KdcRep::read(reply).unwrap();
            assert_eq!(to_hex(&rep.encode()), to_hex(reply));
            let ticket = rep.ticket.encode();
            // A TGS reply is under the subkey, or the session key without.
            let subkey = self.0.iter().any(|one| one["usage"] == 9);
            let usage = match (reply[0], subkey) {
                (0x6b, _) => 3,
                (_, true) => 9,
                (_, false) => 8,
            };
            let out = json!([
                self.padata(&rep.padata, &ticket),
                self.shown(&rep.ticket.enc_part, 2),
                self.shown(&rep.enc_part, usage)
            ]);
            rep.padata.clear();
            rep.ticket.raw = None;
            rep.ticket.enc_part.cipher = Vec::new();
            rep.enc_part.cipher = Vec::new();
            return json!([to_hex(&rep.encode()), out]);
        }
        let mut error = KrbError::read(reply).unwrap();
        assert_eq!(to_hex(&error.encode()), to_hex(reply));
        let beside = error.e_data_pa_data.take().flatten();
        let Some(list) = beside.filter(|l| {
            [pa::FX_FAST, AS_FRESHNESS]
                .iter()
                .any(|kind| l.iter().any(|p| p.r#type == *kind))
        }) else {
            return json!([error.e_text, to_hex(reply)]);
        };
        error.e_data = None;
        json!([to_hex(&error.encode()), self.padata(&list, b"")])
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_preauthentication_is_answered_as_node_answers_it() {
    let file = "kdc-preauth-node.json";
    let Some(mut v) = vectors_of(file, "exchanges") else {
        return;
    };
    v["primes"] = vectors_of(file, "pkinit").unwrap()["primes"].take();
    let mut t = Tally::default();
    let handle = tokio::runtime::Handle::current();
    for row in list(&v["rows"]) {
        let name = row["name"].as_str().unwrap();
        let request = bytes(&row["request"]);
        let (reply, seen) = over(&v, row, |kdc, _| {
            tokio::task::block_in_place(|| {
                handle.block_on(movable(kdc.handle_message(&request, false)))
            })
        });
        let sealed = Sealed(list(&row["sealed"]));
        let node = super::plain(sealed.answer(&bytes(&row["reply"])));
        assert!(
            !node.to_string().contains(&to_hex(b"does not open")),
            "{name}: {node}"
        );
        t.check(name, super::plain(sealed.answer(&reply.bytes)), &node);
        t.check(
            &format!("{name}: refusal"),
            json!(reply.refusal.as_ref().map(|r| r.code.as_str())),
            &json!(row["refusal"]["code"]),
        );
        compare(&mut t, row, seen);
    }
    t.finish("KDC exchanges with pre-authentication");
}
