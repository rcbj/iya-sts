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
use sts_ws_trust::{answer, credential, mex, model, request, soap};
use sts_xml::dom::{Document, NodeId};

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

fn messages() -> Option<Json> {
    let v = vectors()?;
    Some(v["messages"].clone())
}

/// Reports every disagreement of a table at once.
fn agree(what: &str, checked: usize, wrong: &[String]) {
    eprintln!("{checked} {what}, {} disagree", wrong.len());
    let first = &wrong[..wrong.len().min(6)];
    assert!(wrong.is_empty(), "{}", first.join("\n"));
    assert!(checked > 0);
}

fn version_of(v: &Json) -> soap::SoapVersion {
    match s(v) {
        "1.1" => soap::SoapVersion::V11,
        _ => soap::SoapVersion::V12,
    }
}

#[test]
fn every_fault_and_action_is_nodes() {
    let Some(m) = messages() else { return };
    let mut wrong = Vec::new();
    for one in rows(&m["faults"]) {
        let fault = soap::TrustFault::ALL
            .into_iter()
            .find(|f| f.name() == s(&one["fault"]));
        assert_eq!(fault.is_none(), s(&one["fault"]).is_empty());
        let got = soap::soap_fault(
            version_of(&one["version"]),
            s(&one["reason"]),
            fault,
            s(&one["ns"]),
        );
        if got != s(&one["body"]) {
            wrong.push(format!("Rust {got}\nNode {}", one["body"]));
        }
    }
    for one in rows(&m["receivers"]) {
        let version = version_of(&one["version"]);
        let hides = one["hides"].as_bool().unwrap();
        let got = soap::receiver_fault(version, s(&one["why"]), hides);
        assert_eq!(version.content_type(), s(&one["type"]));
        assert_eq!(one["status"], 500);
        if got != s(&one["body"]) {
            wrong.push(format!("Rust {got}\nNode {}", one["body"]));
        }
    }
    for one in rows(&m["actions"]) {
        let ns = s(&one["ns"]);
        let op = match s(&one["op"]) {
            "issue" => answer::Answered::Issue,
            "renew" => answer::Answered::Renew,
            "validate" => answer::Answered::Validate,
            _ => answer::Answered::Cancel,
        };
        assert_eq!(soap::pre_oasis(ns), one["pre"].as_bool().unwrap());
        assert_eq!(answer::answer_action(op, ns), s(&one["action"]));
    }
    let count = ["faults", "receivers", "actions"]
        .iter()
        .map(|k| rows(&m[*k]).len())
        .sum();
    agree("faults and actions", count, &wrong);
}

#[test]
fn every_issued_answer_is_nodes() {
    let Some(m) = messages() else { return };
    let mut wrong = Vec::new();
    for one in rows(&m["tokens"]) {
        let id = s(&one["id"]);
        let reference = match s(&one["kind"]) {
            "saml2" => Some(answer::TokenReference::Saml2(id)),
            "saml11" => Some(answer::TokenReference::Saml11(id)),
            "kerberos" => Some(answer::TokenReference::Kerberos(id)),
            _ => {
                assert_eq!(answer::jwt_element("h.p.s"), s(&one["xml"]));
                None
            }
        };
        let got = answer::issued(
            version_of(&one["version"]),
            s(&one["ns"]),
            s(&one["op"]) == "renew",
            s(&one["audience"]),
            &answer::IssuedToken {
                token_type: s(&one["tokenType"]),
                xml: s(&one["xml"]),
                reference,
                proof: s(&one["proof"]),
                created: s(&one["created"]),
                expires: s(&one["expires"]),
            },
        );
        if got != s(&one["body"]) {
            wrong.push(format!("Rust {got}\nNode {}", one["body"]));
        }
    }
    agree("issued answers", rows(&m["tokens"]).len(), &wrong);
}

/// An element by its place in the document, as the vectors name one.
struct Places(Vec<NodeId>);

impl Places {
    fn of(&self, node: Option<NodeId>) -> i64 {
        node.and_then(|n| self.0.iter().position(|&one| one == n))
            .map_or(-1, |i| i as i64)
    }
}

/// What the requester's claim is, in the words the vector tool records.
fn requester_words(doc: &Document, at: &Places) -> Json {
    use credential::RequesterClaim as C;
    let seen = |v: Json| serde_json::json!([v]);
    match credential::requester_claim(doc) {
        None => serde_json::json!([]),
        Some(C::IncompleteUsernameToken { .. }) => serde_json::json!([]),
        Some(C::UsernameToken {
            username, password, ..
        }) => seen(serde_json::json!({
            "kind": "password", "user": username.claimed(),
            "pass": password.claimed() })),
        Some(C::Assertion(a)) => seen(serde_json::json!({
            "kind": "assertion", "element": at.of(Some(a.element)) })),
        Some(C::Jwt(j)) => seen(serde_json::json!({
            "kind": "jwt", "element": -1, "text": j.token.claimed() })),
        Some(C::Kerberos(k)) => seen(serde_json::json!({
            "kind": "kerberos", "element": at.of(Some(k.element)),
            "text": k.token.claimed(), "type": k.value_type })),
    }
}

fn check_requester(doc: &Document, at: &Places, one: &Json) {
    use credential::RequesterClaim as C;
    let words = requester_words(doc, at);
    assert_eq!(words, one["product"]["seen"]);
    let claim = credential::requester_claim(doc);
    let development = &one["development"]["answer"];
    match &claim {
        None => {
            assert!(development.is_null());
            assert!(one["product"]["answer"].is_null());
        }
        Some(C::Assertion(a)) => {
            let named = match a.named.claimed().as_str() {
                "" => "saml-subject",
                name => name,
            };
            assert_eq!(named, s(&development["subject"]));
            assert_eq!(a.id.claimed(), s(&development["tokenId"]));
        }
        Some(c) => {
            if let Some(refusal) = request::incomplete_credential(c) {
                assert_eq!(refusal.code.as_str(), development["errorCode"]);
                assert_eq!(refusal.reason, s(&development["reason"]));
                assert_eq!(refusal.fault.name(), s(&development["trustFault"]));
            } else {
                assert_eq!(words, one["development"]["seen"]);
            }
        }
    }
}

fn check_delegation(doc: &Document, at: &Places, one: &Json) {
    use credential::DelegatedToken as T;
    let development = &one["delegated"]["answer"];
    let seen = &one["delegated"]["seen"];
    let product = &one["delegatedProduct"];
    let Some(d) = credential::delegation_claim(doc) else {
        assert_eq!(s(&development["element"]), "");
        return;
    };
    match &d.token {
        T::Kerberos(k) => {
            let want = serde_json::json!([{ "kind": "kerberos",
                "element": at.of(Some(k.element)),
                "text": k.token.claimed(), "via": d.element.name() }]);
            assert_eq!(seen, &want);
            assert_eq!(product["seen"], want);
            assert!(k.another_partys);
        }
        T::Jwt(j) => {
            let want = serde_json::json!([{ "kind": "jwt", "element": -1,
                "text": j.token.claimed() }]);
            assert_eq!(seen, &want);
            assert_eq!(product["seen"], want);
        }
        T::Assertion(a) => {
            let want = serde_json::json!([{ "kind": "assertion",
                "element": at.of(Some(a.element)) }]);
            assert_eq!(product["seen"], want);
        }
        T::None => {
            assert_eq!(product["answer"]["errorCode"], "STS-WSTRUST-0008");
        }
    }
    assert_eq!(development["both"], d.both);
    let a = match &d.token {
        T::Kerberos(_) | T::Jwt(_) => return,
        T::Assertion(a) => a,
        T::None => {
            assert_eq!("delegated-subject", s(&development["subject"]));
            assert_eq!(d.reference.claimed(), s(&development["tokenId"]));
            assert_eq!(development["audiences"], serde_json::json!([]));
            assert_eq!(development["delegates"], serde_json::json!([]));
            return;
        }
    };
    assert_eq!(s(&development["element"]), d.element.name());
    let named = match a.named.claimed().as_str() {
        "" => "delegated-subject",
        name => name,
    };
    assert_eq!(named, s(&development["subject"]));
    assert_eq!(a.id.claimed().trim(), s(&development["tokenId"]));
    assert_eq!(
        serde_json::json!(a.audiences.claimed()),
        development["audiences"]
    );
    let delegates: Vec<Json> = a
        .delegates
        .claimed()
        .iter()
        .map(|one| {
            serde_json::json!({ "nameId": one.name_id,
                "format": one.format, "instant": one.instant })
        })
        .collect();
    assert_eq!(serde_json::json!(delegates), development["delegates"]);
}

fn check_claim(one: &Json) {
    if one["name"] == "deep" {
        // A deliberate difference: Node reads any depth, and Rust refuses
        // past `MAX_DEPTH` (rust/DESIGN.md, section 11.3).
        let why = request::parse(s(&one["xml"])).unwrap_err();
        assert!(why.contains("elements deep"), "{why}");
        return;
    }
    let doc = request::parse(s(&one["xml"])).unwrap();
    let at = Places(doc.descendants(Document::ROOT));
    let scope = credential::credential_scope(&doc);
    assert_eq!(at.of(Some(scope)), one["scope"]);
    for own in rows(&one["owned"]) {
        let name = s(&own["name"]);
        for (root, key) in [(Document::ROOT, "whole"), (scope, "scope")] {
            let got = credential::first_owned_by_requester(&doc, root, name);
            assert_eq!(at.of(got), own[key], "{name} {key}");
        }
    }
    check_requester(&doc, &at, one);
    check_delegation(&doc, &at, one);
    let tickets: Vec<Json> = credential::kerberos_tokens(&doc)
        .iter()
        .map(|k| {
            assert_eq!(
                k.another_partys,
                credential::inside_another_partys_token(&doc, k.element)
            );
            serde_json::json!({ "element": at.of(Some(k.element)),
                "text": k.token.claimed(), "type": k.value_type,
                "another": k.another_partys })
        })
        .collect();
    assert_eq!(serde_json::json!(tickets), one["kerberos"]);
    let ids = rows(&one["references"]);
    let id_of = |text: &str| {
        ids.iter()
            .find(|r| s(&r["text"]) == text)
            .map(|r| s(&r["id"]).to_string())
            .unwrap()
    };
    for r in ids {
        for (reference, key) in [
            (credential::KerberosReference::Token(s(&r["text"])), "token"),
            (
                credential::KerberosReference::KeyIdentifier(s(&r["id"])),
                "byId",
            ),
        ] {
            let got = credential::kerberos_token_named(&doc, reference, id_of);
            assert_eq!(at.of(got.map(|k| k.element)), r[key], "{key}");
        }
    }
    assert_eq!(at.of(credential::signed_body_of(&doc)), one["signedBody"]);
    assert_eq!(
        credential::parts_outside_signed_body(&doc),
        strings(&one["outside"])
    );
    assert_eq!(soap::trust_ns_of(Some(&doc)), s(&one["trustNs"]));
}

/// Runs a check that asserts, and answers what it said when it failed.
fn failure(check: impl FnOnce() + std::panic::UnwindSafe) -> Option<String> {
    let why = std::panic::catch_unwind(check).err()?;
    Some(
        why.downcast_ref::<String>()
            .cloned()
            .or_else(|| why.downcast_ref::<&str>().map(|w| w.to_string()))
            .unwrap_or_default(),
    )
}

#[test]
fn a_credential_is_found_where_node_finds_it() {
    let Some(m) = messages() else { return };
    let mut wrong = Vec::new();
    for one in rows(&m["claims"]) {
        if let Some(why) = failure(|| check_claim(one)) {
            let xml: String = s(&one["xml"]).chars().take(900).collect();
            wrong.push(format!("{}: {why}\n  {xml}", one["name"]));
        }
    }
    agree("credential layouts", rows(&m["claims"]).len(), &wrong);
}

fn check_request(one: &Json) {
    let version = version_of(&one["version"]);
    let content_type = s(&one["contentType"]);
    let body = s(&one["body"]);
    let doc = match request::parse(s(&one["xml"])) {
        Ok(doc) => doc,
        Err(why) => {
            assert_eq!(soap::SoapVersion::detect(None, content_type), version);
            let refusal = soap::Refusal::malformed(&why);
            assert_eq!(one["errorCode"], refusal.code.as_str());
            assert_eq!(one["status"], refusal.status);
            let got = refusal.body(version, &soap::trust_ns_of(None));
            // The parser's own sentence is each parser's.
            let cut = "is not well-formed XML: ";
            match (got.split_once(cut), body.split_once(cut)) {
                (Some((rust, _)), Some((node, _))) => assert_eq!(rust, node),
                _ => assert_eq!(got, body),
            }
            return;
        }
    };
    let rst = request::Rst::read(&doc);
    let asked = &one["asked"];
    assert_eq!(soap::SoapVersion::detect(Some(&doc), content_type), version);
    assert_eq!(rst.operation.name(), s(&asked["op"]));
    assert_eq!(rst.audience(), s(&asked["audience"]));
    assert_eq!(asked["stated"], rst.applies_to.is_some());
    let code = s(&one["errorCode"]);
    if code == "STS-WSTRUST-0055" || code == "STS-WSTRUST-0056" {
        // The requester's own ticket, which a later slice decides on.
        assert!(matches!(
            credential::requester_claim(&doc),
            Some(credential::RequesterClaim::Kerberos(_))
        ));
        return;
    }
    if let Some(refusal) = rst.refusal(&doc) {
        assert_eq!(refusal.code.as_str(), code);
        assert_eq!(one["status"], refusal.status);
        assert_eq!(refusal.body(version, &rst.trust_ns), body);
        return;
    }
    assert_eq!(one["status"], 200);
    let ns = rst.trust_ns.as_str();
    match rst.operation {
        request::Operation::Validate => {
            let target = request::validate_target(&doc);
            let verdict = match &target {
                request::ValidateTarget::Kerberos(k) => {
                    match &one["kerberos"][k.token.claimed().as_str()] {
                        Json::Null => None,
                        v if v["ok"] == true => Some(Ok(())),
                        v => Some(Err(s(&v["reason"]))),
                    }
                }
                _ => None,
            };
            let answer = target.validity(verdict);
            let got = answer.code.map_or("", |c| c.as_str());
            assert_eq!(got, code);
            assert_eq!(
                answer::validated(version, ns, answer.valid, &answer.reason),
                body
            );
        }
        request::Operation::Cancel => {
            assert_eq!(answer::cancelled(version, ns), body);
        }
        _ => {
            let kind = request::token_type_issued(&rst.token_type_asked);
            assert_eq!(kind, s(&asked["tokenType"]));
            let limit = rows(&one["limit"]);
            let lifetime = rst.lifetime(
                limit[0].as_i64().unwrap(),
                limit[1].as_i64().unwrap(),
            );
            assert_eq!(asked["lifetime"], lifetime.minutes);
            let renewed = rst.operation == request::Operation::Renew;
            if renewed && credential::requester_claim(&doc).is_none() {
                let held = credential::renew_target_name(&doc);
                let name = match held.claimed().as_str() {
                    "" => "anonymous",
                    name => name,
                };
                assert_eq!(name, s(&asked["subject"]));
            }
            let token = answer::IssuedToken {
                token_type: kind,
                xml: "<t/>",
                reference: None,
                proof: "",
                created: "C",
                expires: "E",
            };
            assert_eq!(
                answer::issued(version, ns, renewed, rst.audience(), &token),
                body
            );
        }
    }
}

#[test]
fn a_request_is_read_and_answered_as_node_does() {
    let Some(m) = messages() else { return };
    let mut wrong = Vec::new();
    for one in rows(&m["requests"]) {
        if let Some(why) = failure(|| check_request(one)) {
            let xml: String = s(&one["xml"]).chars().take(900).collect();
            wrong.push(format!("{}: {why}\n  {xml}", one["name"]));
        }
    }
    agree("requests", rows(&m["requests"]).len(), &wrong);
}

/// A request nested as deep as the parser allows is read by every reader,
/// and one nested as deep as its size allows is refused, not a stack that
/// runs out.
#[test]
fn a_deep_request_costs_no_stack() {
    let nested =
        |deep: usize| format!("{}x{}", "<a>".repeat(deep), "</a>".repeat(deep));
    let why = request::parse(&nested(140_000)).unwrap_err();
    assert!(why.contains("elements deep"), "{why}");
    let doc = request::parse(&nested(sts_xml::dom::MAX_DEPTH)).unwrap();
    assert!(credential::requester_claim(&doc).is_none());
    assert!(credential::delegation_claim(&doc).is_none());
    assert!(credential::parts_outside_signed_body(&doc).is_empty());
    assert_eq!(request::text_by_local(&doc, Document::ROOT, "a"), "x");
}

/// Node refuses each of these, and a second root would be searched with the
/// first.
#[test]
fn a_document_has_one_root() {
    for body in ["<a/><b/>", "t<a/>", "<a/><Security/>"] {
        let why = request::parse(body).unwrap_err();
        assert!(why.starts_with("the request is not well-formed XML: "));
    }
    assert!(request::parse(" <!-- c --><a/><?p q?> \n").is_ok());
}
