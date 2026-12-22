// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! FAST, the encrypted challenge, OTP and the indicators.

use serde_json::{json, Value as Json};
use sts_kdc::kdc::ports::{FastState, FinishReply, Preauth, TgsArmor};
use sts_kdc::kdc::ticket::TicketShape;
use sts_kdc::preauth::fast::{carried_indicators, indicator_auth_data};
use sts_kdc::preauth::otp::code_shaped;
use sts_kerberos::asn1::read_tlv;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::fast::{enc_fast_reply, pa, read_fast_reply, FastResponse};
use sts_kerberos::messages::{
    AuthorizationEntry, EncTicketPart, EncryptedData, KdcReq, KdcReqBody,
    KrbError, PaData, PrincipalName, Ticket,
};
use sts_kerberos::primitives::to_hex;
use sts_kerberos::time::KrbTime;

use super::world::{fast_state, key, padata, principal, shown_key, World};
use super::{answer, bytes, list, strings, text, vectors, Tally};

fn shown_padata(all: &[PaData]) -> Json {
    all.iter()
        .map(|p| json!({ "type": p.r#type, "value": to_hex(&p.value) }))
        .collect()
}

fn shown_fast(f: &FastState) -> Json {
    json!({ "armorKey": shown_key(&f.armor_key), "nonce": f.nonce,
        "realm": f.realm, "fastOptions": f.fast_options,
        "cookie": f.cookie.as_ref().map(|c| {
            json!({ "type": c.r#type, "value": to_hex(&c.value) })
        }),
        "armorClient": f.armor_client })
}

/// An EncryptedData opened as Node sealed it: its enctype, its key version
/// and what it held.
fn opened(sealed: &EncryptedData, node: &Json) -> Json {
    let plain = Enctype::by_id(sealed.etype).and_then(|e| {
        e.decrypt(
            &bytes(&node["key"]),
            node["usage"].as_u64().unwrap() as u32,
            &sealed.cipher,
        )
    });
    json!([
        sealed.etype,
        sealed.kvno,
        sealed.cipher.len(),
        plain.map_or_else(|e| e.to_string(), |p| to_hex(&p))
    ])
}

fn sealed(der: &[u8]) -> EncryptedData {
    EncryptedData::read(&read_tlv(der, 0, 0).unwrap()).unwrap()
}

/// PA-FX-FAST-REPLY, opened; and that it is nothing but what was opened.
fn opened_reply(value: &[u8], node: &Json) -> Json {
    let reply = read_fast_reply(value).unwrap();
    assert_eq!(enc_fast_reply(&reply), value);
    opened(&reply, node)
}

#[tokio::test]
async fn armor_is_opened_or_refused_as_node_does() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    for row in list(&v["opened"]) {
        let world = World::of(row);
        let fast = world.fast();
        let sent = PaData::new(pa::FX_FAST, bytes(&row["sent"]));
        let covered = bytes(&row["covered"]);
        let got = if row["kind"] == "as" {
            let request = KdcReq {
                pvno: 5,
                msg_type: 10,
                padata: Vec::new(),
                req_body: outer(covered),
            };
            fast.open_as(&request, b"", &sent).await
        } else {
            let ticket_key = key(&row["ticketKey"]);
            let subkey =
                (!row["subkey"].is_null()).then(|| key(&row["subkey"]));
            let realm = text(&row["realm"]);
            let client = text(&row["client"]);
            fast.open_tgs(
                &sent,
                TgsArmor {
                    ap_req: &covered,
                    ticket_key: &ticket_key,
                    subkey: subkey.as_ref(),
                    realm: &realm,
                    client: &client,
                },
            )
            .await
        };
        let got = answer(got, |o| {
            json!({ "fast": shown_fast(&o.fast),
                "padata": shown_padata(&o.padata),
                "body": to_hex(o.req_body.raw.as_deref().unwrap()) })
        });
        let name = row["name"].as_str().unwrap();
        t.check(name, got, &row["got"]);
        t.check(name, world.seen(), &row["asked"]);
    }
    t.finish("opened");
}

/// The outer request, of which only the bytes of its body are looked at.
fn outer(raw: Vec<u8>) -> KdcReqBody {
    KdcReqBody {
        kdc_options: Vec::new(),
        cname: None,
        realm: String::new(),
        sname: None,
        from: None,
        till: KrbTime(0),
        rtime: None,
        nonce: 0,
        etypes: Vec::new(),
        addresses: None,
        enc_authorization_data: None,
        additional_tickets: None,
        raw: Some(raw),
    }
}

#[tokio::test]
async fn an_error_in_the_armor_is_nodes() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    // The error with what it sealed taken out, and what it sealed.
    let split = |reply: &[u8], node: &Json| {
        let mut error = KrbError::read(reply).unwrap();
        assert_eq!(to_hex(&error.encode()), to_hex(reply));
        let list = error.e_data_pa_data.take().flatten().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].r#type, pa::FX_FAST);
        error.e_data = None;
        json!([to_hex(&error.encode()), opened_reply(&list[0].value, node)])
    };
    for row in list(&v["errors"]) {
        let world = World::of(row);
        let state = fast_state(&row["fast"]);
        let got = world
            .fast()
            .wrap_error(&bytes(&row["sent"]), &state)
            .await
            .unwrap();
        let node = &row["sealed"][0];
        t.check(
            row["name"].as_str().unwrap(),
            split(&got, node),
            &split(&bytes(&row["got"]), node),
        );
    }
    t.finish("errors");
}

#[tokio::test]
async fn what_is_offered_is_nodes() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    let shown = |all: &[PaData], node: &Json| -> Json {
        all.iter()
            .map(|p| {
                if p.r#type != pa::FX_COOKIE {
                    return json!([p.r#type, to_hex(&p.value)]);
                }
                let token = p.value.strip_prefix(b"STS1").unwrap();
                json!([p.r#type, opened(&sealed(token), &node[0])])
            })
            .collect()
    };
    for row in list(&v["offers"]) {
        let world = World::of(row);
        let got = world
            .fast()
            .offers(
                &principal(&row["client"]).unwrap(),
                &fast_state(&row["fast"]),
                row["otp"] == true,
            )
            .await
            .unwrap();
        let node: Vec<PaData> = list(&row["got"]).iter().map(padata).collect();
        let name = row["name"].as_str().unwrap();
        t.check(
            name,
            shown(&got, &row["sealed"]),
            &shown(&node, &row["sealed"]),
        );
        t.check(name, world.seen(), &row["asked"]);
    }
    t.finish("offers");
}

#[tokio::test]
async fn an_encrypted_challenge_is_checked_as_node_checks_it() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    let shown = |etype: &Json, value: &[u8], node: &Json| {
        json!([etype, opened(&sealed(value), &node[0])])
    };
    for row in list(&v["challenges"]) {
        let world = World::of(row);
        let sent = PaData::new(pa::ENCRYPTED_CHALLENGE, bytes(&row["sent"]));
        let got = world
            .fast()
            .check_challenge(
                &principal(&row["client"]).unwrap(),
                row["etype"].as_i64().unwrap(),
                &sent,
                &fast_state(&row["fast"]),
            )
            .await;
        let got = answer(got, |p| {
            assert_eq!(p.kdc_padata.len(), 1);
            shown(&json!(p.etype), &p.kdc_padata[0].value, &row["sealed"])
        });
        let mut node = row["got"].clone();
        if let Some(ok) = node.get("ok").cloned() {
            let value = bytes(&ok["padata"][0]["value"]);
            node = json!({ "ok": shown(&ok["etype"], &value,
                                       &row["sealed"]) });
        }
        let name = row["name"].as_str().unwrap();
        t.check(name, got, &node);
        t.check(name, world.seen(), &row["asked"]);
    }
    t.finish("challenges");
}

#[tokio::test]
async fn a_one_time_password_is_checked_as_node_checks_it() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    for row in list(&v["otp"]) {
        let world = World::of(row);
        let sent = PaData::new(pa::OTP_REQUEST, bytes(&row["sent"]));
        let got = world
            .fast()
            .check_otp(
                &principal(&row["client"]).unwrap(),
                row["etype"].as_i64().unwrap(),
                &sent,
                &fast_state(&row["fast"]),
            )
            .await;
        let got = answer(got, |p| {
            json!({ "replyKey": shown_key(&p.reply_key),
                    "indicators": p.indicators })
        });
        let name = row["name"].as_str().unwrap();
        t.check(name, got, &row["got"]);
        t.check(name, world.seen(), &row["asked"]);
    }
    for row in list(&v["shaped"]) {
        let value = text(&row["value"]);
        t.check(&value, json!(code_shaped(&value)), &row["got"]);
    }
    t.finish("otp");
}

#[tokio::test]
async fn a_reply_is_finished_as_node_finishes_it() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    for row in list(&v["finished"]) {
        let world = World::of(row);
        let state = fast_state(&row["fast"]);
        let ticket = Ticket::read(&bytes(&row["ticket"])).unwrap();
        let cname = PrincipalName {
            r#type: row["cname"]["type"].as_i64().unwrap(),
            name: strings(&row["cname"]["name"]),
        };
        let (got, reply_key) = world
            .fast()
            .finish(FinishReply {
                fast: &state,
                ticket: &ticket,
                crealm: &text(&row["crealm"]),
                cname: &cname,
                reply_key: key(&row["replyKey"]),
                padata: list(&row["sent"]).iter().map(padata).collect(),
            })
            .await
            .unwrap();
        let node = &row["sealed"][0];
        let theirs = padata(&row["got"]["padata"][0]);
        assert!(FastResponse::read(&bytes(&node["plain"])).is_ok());
        assert_eq!(got.len(), 1);
        t.check(
            row["name"].as_str().unwrap(),
            json!([opened_reply(&got[0].value, node), shown_key(&reply_key)]),
            &json!([opened_reply(&theirs.value, node), row["got"]["replyKey"]]),
        );
        world.seen();
    }
    t.finish("finished");
}

fn entries(v: &Json) -> Vec<AuthorizationEntry> {
    list(v)
        .iter()
        .map(|one| AuthorizationEntry {
            r#type: one["type"].as_i64().unwrap(),
            data: bytes(&one["value"]),
        })
        .collect()
}

#[test]
fn indicators_are_made_and_believed_as_nodes_are() {
    let Some(v) = vectors("fast") else { return };
    let mut t = Tally::default();
    for row in list(&v["indicators"]) {
        let shape = TicketShape {
            part: EncTicketPart::read(&bytes(&row["part"])).unwrap(),
            extra: Vec::new(),
        };
        let got = indicator_auth_data(
            &strings(&row["indicators"]),
            &shape,
            &key(&row["kdcKey"]),
            &key(&row["serviceKey"]),
        )
        .unwrap();
        let got: Json = got
            .iter()
            .map(|e| json!({ "type": e.r#type, "value": to_hex(&e.data) }))
            .collect();
        t.check(row["name"].as_str().unwrap(), got, &row["got"]);
    }
    for row in list(&v["carried"]) {
        let got = carried_indicators(&entries(&row["data"]), &key(&row["key"]));
        let mut node = row["got"].clone();
        if node["problem"].is_null() {
            node["problem"] = json!("");
        }
        t.check(
            row["name"].as_str().unwrap(),
            json!({ "indicators": got.indicators,
                    "problem": got.problem.unwrap_or_default() }),
            &node,
        );
    }
    t.finish("indicators");
}
