// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Token encryption against Node: `wsfed-encryption-node.json`, which
//! `tests/tools/wsfed-encryption-vectors.js` writes.
//!
//! For every certificate a relying party registered, each token type, each
//! mode and paranoid PKI mode on and off: the same refusal at the same step,
//! the certificate checks asked the same, and the same page but for the
//! random values. Node's token is opened here with the recipient's key, and
//! so is Rust's, to the same signed assertion under the same algorithms.
//!
//! THE OTHER DIRECTION: every token sealed here is left in
//! `wsfed-encryption-rust.json` beside Node's vectors where
//! `STS_WRITE_VECTORS` is set, and the same tool run by itself opens each
//! with Node's code.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed: it holds test
//! keys. With it unset this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::cell::RefCell;

use serde_json::{json, Value as Json};
use sts_core::errors::{known, ErrorCode};
use sts_crypto::xml_composites::{XmlComposites, XmlSurface};
use sts_crypto::xmlenc::{decrypt_element, DecryptOptions, DecryptionKey};
use sts_saml::sp_signature::PinnedDoor;
use sts_ws_federation::encryption::Encryption;
use sts_ws_federation::refusal::{Asker, Refusal};
use sts_ws_federation::response::{self, Facts};
use support::{
    b, custom_of, issue_of, list, page_of, person_of, refused, s, session_from,
    signer_of, strings, Keyed, Tally,
};

/// Node's certificate checks, replayed, and what they were asked.
struct Replayed<'a> {
    node: &'a [Json],
    asked: RefCell<Vec<Json>>,
}

fn base64_of(pem: &str) -> String {
    pem.lines().filter(|l| !l.starts_with("-----")).collect()
}

impl PinnedDoor for Replayed<'_> {
    fn pinned(
        &self,
        purpose: &str,
        pem: &str,
    ) -> Result<(), (ErrorCode, String)> {
        let mut asked = self.asked.borrow_mut();
        asked.push(json!([purpose, base64_of(pem)]));
        let one = &self.node[asked.len() - 1];
        if b(&one["ok"]) {
            return Ok(());
        }
        let code = known(s(&one["code"])).unwrap();
        Err((code, s(&one["why"]).to_string()))
    }
}

fn between<'t>(text: &'t str, from: &str, to: &str) -> &'t str {
    text.split_once(from)
        .and_then(|(_, rest)| rest.split_once(to))
        .map_or("", |(found, _)| found)
}

fn token_in(wresult: &str) -> &str {
    between(
        wresult,
        "<t:RequestedSecurityToken>",
        "</t:RequestedSecurityToken>",
    )
}

/// The `wresult` a page posts.
fn wresult_in(page: &str) -> String {
    between(page, "name=\"wresult\" value=\"", "\"")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The page with its random values reduced to their lengths.
fn masked(page: &str) -> String {
    let mut out = page.to_string();
    for name in ["xenc:CipherValue", "dsig11:PublicKey"] {
        let open = format!("&lt;{name}&gt;");
        let parts: Vec<&str> = out.split(open.as_str()).collect();
        let rest = parts[1..].iter().map(|part| {
            let end = part.find("&lt;").unwrap();
            format!("{open}{end} characters{}", &part[end..])
        });
        out = std::iter::once(parts[0].to_string()).chain(rest).collect();
    }
    out
}

/// A token opened as a relying party opens it: the assertion, and what it
/// was sealed with, in the vectors' names.
fn opened(token: &str, key: &str, composites: &XmlComposites) -> Json {
    if !token.contains("<xenc:EncryptedData") {
        return json!({ "sealed": false, "xml": token });
    }
    let got = decrypt_element(
        token,
        &DecryptionKey::from_pem(key),
        &DecryptOptions {
            allowed_ciphers: Some(vec!["aes256-gcm".into()]),
            allowed_oaep_digests: Some(vec!["sha256".into()]),
            composites: composites.clone(),
            ..DecryptOptions::default()
        },
    );
    assert!(got.ok, "a token does not open: {}", got.why);
    json!({ "sealed": true, "xml": got.xml, "algorithm": got.algorithm,
            "keyTransport": got.key_transport, "keyWrap": got.key_wrap,
            "oaepDigest": got.oaep_digest })
}

/// The `wresult`, or the refusal and whether it came before anything was
/// built.
fn respond(
    one: &Json,
    v: &Json,
    encryption: &Encryption<'_>,
) -> Result<String, (Refusal, bool)> {
    let issue = issue_of(one);
    let session = session_from(&v["session"]);
    let prepared = response::prepare(
        &issue,
        &session,
        &Facts {
            person: &person_of(&session.record["user"]),
            issuer: s(&v["issuer"]),
            lifetime_setting: &v["lifetime"],
            skew_s: v["skewS"].as_f64().unwrap(),
            now_ms: v["now"].as_i64().unwrap(),
            assertion_id: assertion_id_of(one),
            custom: &custom_of(&v["custom"]["saml2"], &v["custom"]["saml11"]),
        },
        encryption,
    )
    .map_err(|r| (r, true))?;
    let signed = prepared.sign(&signer_of(v)).unwrap();
    response::finish(&issue, signed).map_err(|r| (r, false))
}

/// The ID Node gave the assertion, so that the two are the same bytes.
fn assertion_id_of(one: &Json) -> String {
    let xml = s(&one["opened"]["xml"]);
    let start = &xml[..xml.find('>').unwrap_or(0)];
    let named = match between(start, " AssertionID=\"", "\"") {
        "" => between(start, " ID=\"", "\""),
        id => id,
    };
    named.to_string()
}

#[test]
fn tokens_are_encrypted_as_nodes() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is unset; nothing compared");
        return;
    };
    let dir = std::path::Path::new(&dir);
    let read = std::fs::read(dir.join("wsfed-encryption-node.json")).unwrap();
    let v: Json = serde_json::from_slice(&read).unwrap();
    let words = Keyed::of(&v["messages"]);
    let mut t = Tally::default();
    let mut ours_sealed = Vec::new();
    for one in list(&v["responses"]) {
        let what = format!(
            "{}, {}, {}, paranoid {}, composites {}",
            s(&one["name"]),
            s(&one["tokenType"]),
            if b(&one["product"]) {
                "product"
            } else {
                "development"
            },
            one["paranoid"],
            !list(&one["composites"]).is_empty()
        );
        let door = Replayed {
            node: list(&one["asked"]),
            asked: RefCell::default(),
        };
        let composites =
            XmlComposites::new(XmlSurface::WsFed, &strings(&one["composites"]));
        let certificates = strings(&one["certificates"]);
        let answer = respond(
            one,
            &v,
            &Encryption {
                certificates: &certificates,
                door: &door,
                sends_weaker_than_asked: !b(&one["product"]),
                composites: composites.clone(),
            },
        );
        t.json(
            &format!("{what}, the checks asked"),
            &json!(door.asked.take()),
            &list(&one["asked"])
                .iter()
                .map(|a| json!([a["purpose"], base64_of(s(&a["pem"]))]))
                .collect(),
        );
        // Node records the relying party once nothing is left to refuse
        // before the assertion is built.
        t.json(
            &format!("{what}, the step"),
            &json!(!matches!(&answer, Err((_, true)))),
            &one["seen"],
        );
        let issue = issue_of(one);
        let wresult = match answer {
            Ok(wresult) => wresult,
            Err((r, _)) => {
                assert_eq!(one["sent"], json!(""), "{what}: Node sent it");
                refused(
                    &mut t,
                    &what,
                    &r,
                    &Asker {
                        params: &issue.params,
                        segment: "",
                        username: "alice",
                        chooser: "CHOOSER",
                        plain_chooser: "PLAIN",
                    },
                    &words,
                    one,
                );
                continue;
            }
        };
        let node_page = s(&one["sent"]);
        assert!(!node_page.is_empty(), "{what}: Node refused");
        let ours = page_of(&issue, &wresult, false, &words, node_page);
        t.same(&what, &masked(&ours), &masked(node_page));
        let key = list(&v["keys"])
            .iter()
            .find(|k| k["name"] == one["key"])
            .map_or("", |k| s(&k["key"]));
        let mine = opened(token_in(&wresult), key, &composites);
        let node = opened(token_in(&wresult_in(node_page)), key, &composites);
        t.json(&format!("{what}, Rust's opened"), &mine, &one["opened"]);
        t.json(&format!("{what}, Node's opened"), &node, &one["opened"]);
        if b(&mine["sealed"]) {
            ours_sealed.push(json!({ "name": what, "wresult": wresult,
                                     "key": key, "assertion": mine["xml"] }));
        }
    }
    if std::env::var_os("STS_WRITE_VECTORS").is_some() {
        std::fs::write(
            dir.join("wsfed-encryption-rust.json"),
            serde_json::to_vec(&ours_sealed).unwrap(),
        )
        .unwrap();
    }
    eprintln!("{} tokens sealed", ours_sealed.len());
    t.end("token encryption");
}
