// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-Trust held to Node: `wstrust-node.json`, written by
//! `tests/tools/wstrust-vectors.js` in the image that compiles the service.
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! each test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::Value as Json;
use sts_ws_trust::capabilities::{self, Capabilities, Flags};
use sts_ws_trust::metadata::{self, Live, Suite};
use sts_ws_trust::{mex, model};

fn vectors() -> Option<Json> {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set; no WS-Trust vectors");
        return None;
    };
    let file = std::path::Path::new(&dir).join("wstrust-node.json");
    if !file.exists() {
        eprintln!("{} is missing; no WS-Trust vectors", file.display());
        return None;
    }
    Some(serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap())
}

fn rows(v: &Json) -> &[Json] {
    v.as_array().unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap()
}

fn strings(v: &Json) -> Vec<&str> {
    rows(v).iter().map(s).collect()
}

fn pairs(v: &Json) -> Vec<(&str, &str)> {
    rows(v).iter().map(|p| (s(&p[0]), s(&p[1]))).collect()
}

#[test]
fn the_model_reads_as_nodes() {
    let Some(v) = vectors() else { return };
    let m = &v["model"];
    let trust = s(&m["namespace"]);
    let mut checked = 0;
    for one in rows(&m["vocabularies"]) {
        let id = s(&one["id"]);
        for t in rows(&one["terms"]) {
            let name = s(&t["name"]);
            assert_eq!(model::term(id, name), s(&t["value"]), "{id}.{name}");
            if let Some(full) = t["relative"].as_str() {
                assert_eq!(model::relative(id, name, trust), full);
            }
            checked += 1;
        }
        assert_eq!(model::terms(id, None, None), strings(&one["all"]));
        for f in rows(&one["flags"]) {
            let flag = s(&f["flag"]);
            let marked = model::terms(id, Some(flag), None);
            assert_eq!(marked, strings(&f["marked"]), "{id} {flag}");
            let having = model::terms(id, Some(flag), Some(&f["value"]));
            assert_eq!(having, strings(&f["having"]), "{id} {flag}");
            checked += 2;
        }
    }
    for one in rows(&m["messages"]) {
        let id = s(&one["id"]);
        for (values, text) in
            [("values", "attributes"), ("some", "someAttributes")]
        {
            assert_eq!(
                model::attributes(id, &pairs(&one[values])),
                s(&one[text]),
                "{id} {values}"
            );
        }
        assert_eq!(model::attributes(id, &[]), s(&one["none"]), "{id}");
        assert_eq!(
            model::children(id, &pairs(&one["parts"])),
            s(&one["children"]),
            "{id}"
        );
        for f in rows(&one["flags"]) {
            let flag = s(&f["flag"]);
            assert_eq!(model::child_names(id, flag), strings(&f["names"]));
        }
        checked += 4;
    }
    for one in rows(&m["params"]) {
        let id = s(&one["id"]);
        assert_eq!(model::params(id, None), strings(&one["all"]));
        for p in rows(&one["each"]) {
            let found = model::param(id, s(&p["name"])).unwrap();
            assert_eq!(found["wire"], p["wire"]);
        }
        for u in rows(&one["uses"]) {
            assert_eq!(
                model::params(id, Some(s(&u["use"]))),
                strings(&u["names"])
            );
        }
        checked += 1;
    }
    eprintln!("{checked} model facts as Node's");
    assert!(checked > 100);
}

#[test]
fn a_built_document_is_held_as_node_holds_it() {
    let Some(v) = vectors() else { return };
    let all = rows(&v["problems"]);
    let mut wrong = Vec::new();
    for one in all {
        let (id, name, xml) = (s(&one["id"]), s(&one["name"]), s(&one["xml"]));
        let declarations = one["declarations"]
            .is_array()
            .then(|| pairs(&one["declarations"]));
        let got = model::problems(id, xml, declarations.as_deref());
        if got != strings(&one["problems"]) {
            wrong.push(format!(
                "{id}, {name}:\n  Rust {got:?}\n  Node {}\n  {xml}",
                one["problems"]
            ));
        }
        let held = model::hold(id, xml.to_string(), name, None);
        assert_eq!(held, xml);
    }
    eprintln!("{} documents, {} disagree", all.len(), wrong.len());
    let first = &wrong[..wrong.len().min(5)];
    assert!(wrong.is_empty(), "{}", first.join("\n"));
}

#[test]
fn the_capabilities_are_nodes_bytes() {
    let Some(v) = vectors() else { return };
    let c = &v["capabilities"];
    for one in rows(&c["documents"]) {
        let on = |name: &str| one["flags"][name].as_bool().unwrap();
        let flags = Flags {
            accept_kerberos: on("acceptKerberos"),
            issue_kerberos: on("issueKerberos"),
            accept_client_certificate: on("acceptClientCertificate"),
            verifies_credentials: on("verifiesCredentials"),
        };
        assert_eq!(
            Capabilities::document(s(&one["base"]), s(&one["issuer"]), flags),
            s(&one["document"]),
            "{flags:?}"
        );
    }
    assert_eq!(rows(&c["documents"]).len(), 48);
    assert_eq!(capabilities::schema(), s(&c["schema"]));
}

fn on(flags: &Json, name: &str) -> bool {
    flags[name].as_bool().unwrap()
}

/// Node's flags, as the Rust ones.
fn flags_of(f: &Json) -> metadata::Flags {
    metadata::Flags {
        tokens: Flags {
            accept_kerberos: on(f, "acceptKerberos"),
            issue_kerberos: on(f, "issueKerberos"),
            accept_client_certificate: on(f, "acceptClientCertificate"),
            verifies_credentials: on(f, "verifiesCredentials"),
        },
        decrypts_requests: on(f, "decryptsRequests"),
        reads_basic256: on(f, "readsBasic256"),
        response_suite: match s(&f["responseSuite"]) {
            "basic256sha256" => Some(Suite::Basic256Sha256),
            "iya" => Some(Suite::Iya),
            other => {
                assert_eq!(other, "");
                None
            }
        },
        encryption_certificate: s(&f["encryptionCertificate"]).to_string(),
        advertise_endpoint_identity: on(f, "advertiseEndpointIdentity"),
        signs_responses: on(f, "signsResponses"),
        encrypts_before_signing: on(f, "encryptsBeforeSigning"),
        encrypts_signature: on(f, "encryptsSignature"),
        response_encryption_on: on(f, "responseEncryptionOn"),
    }
}

/// The first line two documents differ on, rather than both of them.
fn same_text(rust: &str, node: &str, what: &str) {
    for (i, (r, n)) in rust.lines().zip(node.lines()).enumerate() {
        assert_eq!(r, n, "{what}, line {}", i + 1);
    }
    assert!(rust == node, "{what}: {} and {}", rust.len(), node.len());
}

#[test]
fn the_wsdl_is_nodes_bytes() {
    let Some(v) = vectors() else { return };
    let m = &v["metadata"];
    let documents = rows(&m["documents"]);
    for one in documents {
        let flags = flags_of(&one["flags"]);
        let got =
            metadata::document(s(&one["base"]), s(&one["issuer"]), &flags);
        same_text(&got, s(&one["document"]), &format!("{flags:?}"));
    }
    assert_eq!(metadata::suite_schema(), s(&m["suiteSchema"]));
    eprintln!("{} WSDL documents as Node's", documents.len());
    assert_eq!(documents.len(), 75);
}

#[test]
fn the_live_flags_are_nodes() {
    let Some(v) = vectors() else { return };
    let live = rows(&v["metadata"]["live"]);
    for one in live {
        let f = &one["facts"];
        let setting = |name: &str| on(f, &format!("wstrust.{name}"));
        let facts = Live {
            accept_kerberos: setting("acceptKerberos"),
            issue_kerberos: setting("issueKerberos"),
            accept_client_certificate: setting("acceptClientCertificate"),
            accept_encrypted_elements: setting("acceptEncryptedElements"),
            advertise_endpoint_identity: setting("advertiseEndpointIdentity"),
            sign_response: setting("signResponse"),
            encrypt_signature: setting("encryptSignature"),
            encrypt_response: setting("encryptResponse"),
            response_protection_order: s(&f["order"]).to_string(),
            effective_cipher: s(&f["cipher"]).to_string(),
            effective_transport: s(&f["transport"]).to_string(),
            verifies_credentials: on(f, "verifiesCredentials"),
            uses_broken_algorithms: on(f, "usesBrokenAlgorithms"),
            allows_legacy_hashes: on(f, "allowsLegacyHashes"),
            encryption_certificate_pem: s(&f["pem"]).to_string(),
            encryption_certificate_is_rsa: on(f, "rsa"),
        };
        assert_eq!(
            metadata::Flags::live(&facts),
            flags_of(&one["flags"]),
            "{f}"
        );
    }
    eprintln!("{} sets of live flags as Node's", live.len());
    assert!(live.len() > 50);
}

#[test]
fn a_metadata_exchange_is_answered_as_node_answers_it() {
    let Some(v) = vectors() else { return };
    let all = rows(&v["mex"]);
    let mut wrong = Vec::new();
    let mut refused = 0;
    for one in all {
        let request = s(&one["request"]);
        let got = mex::answer(
            request,
            s(&one["place"][0]),
            s(&one["place"][1]),
            &flags_of(&one["flags"]),
        );
        let node = &one["answer"];
        refused += usize::from(got.code.is_some());
        if u64::from(got.status) != node["status"].as_u64().unwrap()
            || got.content_type != s(&node["type"])
            || got.body != s(&node["body"])
            || got.code.map(|c| c.as_str()) != node["errorCode"].as_str()
        {
            let head = |t: &str| t.chars().take(400).collect::<String>();
            wrong.push(format!(
                "{}\n  Rust {} {}\n  Node {} {}",
                head(request),
                got.status,
                head(&got.body),
                node["status"],
                head(s(&node["body"]))
            ));
        }
    }
    eprintln!("{} exchanges, {refused} refused", all.len());
    let first = &wrong[..wrong.len().min(6)];
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), first.join("\n"));
}
