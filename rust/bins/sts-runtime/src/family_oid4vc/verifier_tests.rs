// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)] // tests

//! The running Verifier, asked over a loopback socket: requests started by
//! an administrator, answered by a wallet written here with credentials the
//! running issuer gave it.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_crypto::jwe::{encrypt_compact, EncryptOptions, JwePolicy};
use sts_crypto::jws_alg::Hash;
use sts_oid4vc::cbor::{decode, encode, Cbor};
use sts_oid4vc::cose_sign1::Unsigned;
use sts_oid4vc::mdoc::{session_transcript, thumbprint_bytes, MdocContext};

use super::wire_tests::{
    claims_of, request, start, verified_by, Reply, Running, Wallet,
};

const SD_JWT: &str = "dc+sd-jwt";
const JWT_VC: &str = "jwt_vc_json";
const MDOC: &str = "mso_mdoc";

/// A service whose `/admin-api` asks for no token.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn open(more: Json) -> Running {
    let mut settings = json!({ "adminApi": { "authRequired": false } });
    for (group, values) in more.as_object().unwrap() {
        settings[group] = values.clone();
    }
    start(settings).await
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn started(run: &Running, base: &str, body: Json) -> Reply {
    let url = format!("{base}/admin-api/verifications/start");
    run.post(&url, "", &body).await
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn outcome(run: &Running, base: &str, state: &Json) -> Json {
    let state = state.as_str().unwrap();
    let url = format!("{base}/admin-api/verifications?state={state}");
    let said = run.get(&url).await;
    assert_eq!(said.status, 200, "{}", said.text());
    said.json()
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn answered(
    run: &Running,
    base: &str,
    form: &[(&str, &str)],
) -> Reply {
    let body: Vec<String> = form
        .iter()
        .map(|(name, value)| {
            format!("{name}={}", sts_oauth::js::encode_uri_component(value))
        })
        .collect();
    let headers = [("content-type", "application/x-www-form-urlencoded")];
    let url = format!("{base}/oid4vp/response");
    run.send("POST", &url, &headers, &body.join("&")).await
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn failed(said: &Json) -> Vec<String> {
    let checks = said["verdict"]["checks"].as_array().unwrap().iter();
    checks
        .filter(|one| one["ok"] != true)
        .map(|one| format!("{}: {}", one["name"], one["detail"]))
        .collect()
}

/// The request a wallet reads: the parameters of the query, or the Request
/// Object it points at.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn read_request(run: &Running, start: &Json) -> Json {
    if let Some(at) = start["request_uri"].as_str() {
        let object = run.get(at).await;
        assert_eq!(object.status, 200, "{}", object.text());
        let typ = "application/oauth-authz-req+jwt";
        assert!(object.head.contains(typ), "{}", object.head);
        let (header, payload) = claims_of(&object.text());
        assert_eq!(header["typ"], "oauth-authz-req+jwt");
        return payload;
    }
    let mut out = json!({});
    let query = start["query"].as_str();
    let query = query.unwrap_or_else(|| panic!("{start}"));
    for (name, value) in sts_oauth::js::form_decode(query) {
        let read = serde_json::from_str(&value).ok();
        let read = read.filter(|one: &Json| one.is_object() || one.is_array());
        out[name] = read.unwrap_or_else(|| json!(value));
    }
    out
}

impl Wallet {
    /// A credential of a realm's, with its format.
    async fn issued(&self, run: &Running, realm: &str, format: &str) -> String {
        let base = run.base(realm);
        let token = run.token(realm, json!({})).await;
        let config = match format {
            SD_JWT => "IdentityCredential",
            JWT_VC => "IdentityCredentialJwtVcJson",
            _ => "IdentityCredentialMdoc",
        };
        let proof = self.proof(&base, &run.nonce(&base).await);
        let url = format!("{base}/oid4vci/credential");
        let said = run.post(&url, &token, &request(config, &proof)).await;
        assert_eq!(said.status, 200, "{}", said.text());
        let credential = &said.json()["credentials"][0]["credential"];
        credential.as_str().unwrap().to_string()
    }

    /// A presentation of a credential, for a request.
    fn presents(&self, format: &str, credential: &str, asked: &Json) -> String {
        match format {
            SD_JWT => self.sd_jwt(credential, asked),
            JWT_VC => self.vp_jwt(credential, asked),
            _ => self.device_response(credential, asked),
        }
    }

    fn sd_jwt(&self, credential: &str, asked: &Json) -> String {
        let mut parts = credential.trim_end_matches('~').split('~');
        let mut out = format!("{}~", parts.next().unwrap());
        let credentials = &asked["dcql_query"]["credentials"][0];
        let wanted = credentials["claims"].as_array();
        let wanted = wanted.unwrap();
        for one in parts {
            let read = sts_crypto::b64::decode_loose(one).unwrap();
            let read: Json = serde_json::from_slice(&read).unwrap();
            if wanted.iter().any(|claim| claim["path"][0] == read[1]) {
                out += &format!("{one}~");
            }
        }
        let digest = Hash::Sha256.digest(out.as_bytes());
        let binding = self.sign(
            &json!({ "alg": "ES256", "typ": "kb+jwt" }),
            &json!({ "aud": asked["client_id"], "nonce": asked["nonce"],
                     "iat": super::now_ms() / 1000,
                     "sd_hash": sts_crypto::b64::encode(&digest) }),
        );
        out + &binding
    }

    fn vp_jwt(&self, credential: &str, asked: &Json) -> String {
        let now = super::now_ms() / 1000;
        self.sign(
            &json!({ "alg": "ES256", "typ": "JWT", "jwk": self.jwk }),
            &json!({ "aud": asked["client_id"], "nonce": asked["nonce"],
                "iat": now, "exp": now + 60,
                "vp": { "@context": ["https://www.w3.org/2018/credentials/v1"],
                    "type": ["VerifiablePresentation"],
                    "verifiableCredential": [credential] } }),
        )
    }

    fn device_response(&self, credential: &str, asked: &Json) -> String {
        let issued = sts_crypto::b64::decode_loose(credential).unwrap();
        let issued = decode(&issued).unwrap();
        let query = &asked["dcql_query"]["credentials"][0];
        let doctype = query["meta"]["doctype_value"].as_str().unwrap();
        let paths = query["claims"].as_array().unwrap();
        let namespace = paths[0]["path"][0].as_str().unwrap();
        // Only the elements asked for.
        let held = issued.get("nameSpaces").unwrap().get(namespace).unwrap();
        let items: Vec<Cbor> = held
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| {
                let bytes = &item.as_tag().unwrap().value;
                let read = decode(bytes.as_bytes().unwrap()).unwrap();
                let name = read.get("elementIdentifier").unwrap();
                let name = name.as_text().unwrap();
                paths.iter().any(|one| one["path"][1] == name)
            })
            .cloned()
            .collect();
        let key = &asked["client_metadata"]["jwks"]["keys"][0];
        let encrypted = asked["response_mode"] == "direct_post.jwt";
        let context = MdocContext {
            client_id: asked["client_id"].as_str().unwrap(),
            nonce: asked["nonce"].as_str().unwrap(),
            response_uri: asked["response_uri"].as_str().unwrap(),
            jwk_thumbprint: encrypted.then(|| thumbprint_bytes(key).unwrap()),
            doctype,
            namespace,
            elements: Vec::new(),
            anchors_pem: "",
            now_ms: 0,
        };
        let map = |rows: Vec<(&str, Cbor)>| {
            let rows = rows.into_iter();
            Cbor::Map(rows.map(|(k, v)| (Cbor::from(k), v)).collect())
        };
        let no_names = Cbor::tagged(
            24,
            Cbor::Bytes(encode(&Cbor::Map(Vec::new())).unwrap()),
        );
        let signed = encode(&Cbor::Array(vec![
            Cbor::from("DeviceAuthentication"),
            session_transcript(&context).unwrap(),
            Cbor::from(doctype),
            no_names.clone(),
        ]));
        let signed = Cbor::tagged(24, Cbor::Bytes(signed.unwrap()));
        let unsigned =
            Unsigned::new("ES256", vec![], vec![], encode(&signed).unwrap());
        let unsigned = unsigned.unwrap();
        let input = unsigned.to_be_signed();
        let made = sts_crypto::jws::sign_input("ES256", &self.key, &input);
        let whole = unsigned.with_signature(made.unwrap());
        let mut parts = whole.as_array().unwrap().to_vec();
        parts[2] = Cbor::Null;
        let auth = issued.get("issuerAuth").unwrap().clone();
        let document = map(vec![
            ("docType", Cbor::from(doctype)),
            (
                "issuerSigned",
                map(vec![
                    ("nameSpaces", map(vec![(namespace, Cbor::Array(items))])),
                    ("issuerAuth", auth),
                ]),
            ),
            (
                "deviceSigned",
                map(vec![
                    ("nameSpaces", no_names),
                    (
                        "deviceAuth",
                        map(vec![("deviceSignature", Cbor::Array(parts))]),
                    ),
                ]),
            ),
        ]);
        let response = map(vec![
            ("version", Cbor::from("1.0")),
            ("documents", Cbor::Array(vec![document])),
            ("status", Cbor::Int(0)),
        ]);
        sts_crypto::b64::encode(&encode(&response).unwrap())
    }
}

fn vp_token(presentation: &str) -> String {
    json!({ "identity_credential": [presentation] }).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_format_is_presented_in_each_realm_by_value_and_by_reference() {
    let run = open(json!({})).await;
    for realm in ["", "acme"] {
        let base = run.base(realm);
        let wallet = Wallet::new();
        for format in [SD_JWT, JWT_VC, MDOC] {
            let held = wallet.issued(&run, realm, format).await;
            for (by, mode) in
                [("value", "direct_post"), ("reference", "direct_post.jwt")]
            {
                let body = json!({ "format": format, "by": by,
                                   "response_mode": mode });
                let begun = started(&run, &base, body).await;
                assert_eq!(begun.status, 200, "{}", begun.text());
                let begun = begun.json();
                let asked = read_request(&run, &begun).await;
                assert_eq!(asked["response_mode"], mode, "{asked}");
                let state = asked["state"].as_str().unwrap();
                let vp = wallet.presents(format, &held, &asked);
                let said = if mode == "direct_post" {
                    let form =
                        [("vp_token", &*vp_token(&vp)), ("state", state)];
                    answered(&run, &base, &form).await
                } else {
                    let key = &asked["client_metadata"]["jwks"]["keys"][0];
                    let inside = json!({ "state": state,
                        "vp_token": { "identity_credential": [vp] } });
                    let sealed = encrypt_compact(
                        inside.to_string().as_bytes(),
                        &EncryptOptions {
                            alg: key["alg"].as_str(),
                            enc: "A128GCM",
                            typ: None,
                            cty: None,
                            zip: None,
                            jwk: Some(key),
                            secret: None,
                            psk: None,
                            psk_id: &[],
                            recipient_extra_info: &[],
                            hpke_info: &[],
                            pbes2: None,
                            policy: JwePolicy::PRODUCT,
                        },
                    );
                    let form = [("response", &*sealed.unwrap())];
                    answered(&run, &base, &form).await
                };
                let kept = outcome(&run, &base, &begun["state"]).await;
                let what = format!("{realm} {format} {by}");
                assert_eq!(
                    said.status,
                    200,
                    "{what}: {} {:?}",
                    said.text(),
                    failed(&kept)
                );
                assert_eq!(said.text(), "{}");
                assert_eq!(kept["verdict"]["ok"], true, "{kept}");
                let claims = &kept["verdict"]["claims"];
                assert!(claims["given_name"].is_string(), "{what} {kept}");
            }
        }
    }
    run.stop().await;
}

/// One presentation, sent many times at once, is taken once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn of_many_answers_to_one_request_one_is_taken() {
    let run = Arc::new(open(json!({})).await);
    let base = run.base("acme");
    let wallet = Wallet::new();
    let held = wallet.issued(&run, "acme", SD_JWT).await;
    let begun = started(&run, &base, json!({})).await.json();
    let asked = read_request(&run, &begun).await;
    let vp = vp_token(&wallet.sd_jwt(&held, &asked));
    let state = asked["state"].as_str().unwrap().to_string();
    let mut all = Vec::new();
    for _ in 0..24 {
        let (run, base) = (run.clone(), base.clone());
        let (vp, state) = (vp.clone(), state.clone());
        all.push(tokio::spawn(async move {
            let form = [("vp_token", &*vp), ("state", &*state)];
            answered(&run, &base, &form).await
        }));
    }
    let mut taken = 0;
    for one in all {
        let said = one.await.unwrap();
        if said.status == 200 {
            taken += 1;
        } else {
            assert_eq!(said.error(), (400, "invalid_request".to_string()));
            assert!(said.text().contains("already been answered"));
        }
    }
    assert_eq!(taken, 1);
    // Another realm has no such request.
    let form = [("vp_token", &*vp), ("state", &*state)];
    let said = answered(&run, &run.base(""), &form).await;
    assert!(
        said.text().contains("Unknown or expired"),
        "{}",
        said.text()
    );
    let run = Arc::try_unwrap(run).ok().unwrap();
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_does_not_hold_is_refused_and_kept_as_refused() {
    let run = open(json!({})).await;
    let base = run.base("");
    let (wallet, thief) = (Wallet::new(), Wallet::new());
    let held = wallet.issued(&run, "", SD_JWT).await;
    let other = wallet.issued(&run, "acme", SD_JWT).await;
    let whole = wallet.issued(&run, "", JWT_VC).await;
    let mdoc = wallet.issued(&run, "", MDOC).await;
    for (format, what, check) in [
        (SD_JWT, "nonce", "once"),
        (SD_JWT, "audience", "udience"),
        (SD_JWT, "holder", "KB-JWT signature"),
        (SD_JWT, "realm", "ssuer signature"),
        (SD_JWT, "junk", "ormat"),
        (JWT_VC, "nonce", "once"),
        (JWT_VC, "holder", "older"),
        (MDOC, "nonce", "evice"),
        (MDOC, "holder", "evice"),
        (MDOC, "junk", "ormat"),
    ] {
        let begun = started(&run, &base, json!({ "format": format })).await;
        let begun = begun.json();
        let mut asked = read_request(&run, &begun).await;
        let state = asked["state"].as_str().unwrap().to_string();
        match what {
            "nonce" => asked["nonce"] = json!("another"),
            "audience" => asked["client_id"] = json!("another"),
            _ => {}
        }
        let credential = match format {
            SD_JWT if what == "realm" => &other,
            SD_JWT => &held,
            JWT_VC => &whole,
            _ => &mdoc,
        };
        let by = if what == "holder" { &thief } else { &wallet };
        let vp = match what {
            "junk" => "junk".to_string(),
            _ => by.presents(format, credential, &asked),
        };
        let form = [("vp_token", &*vp_token(&vp)), ("state", &*state)];
        let said = answered(&run, &base, &form).await;
        let text = said.text();
        assert_eq!(said.error(), (400, "invalid_request".to_string()));
        let kept = outcome(&run, &base, &begun["state"]).await;
        let failed = failed(&kept);
        assert!(
            failed.iter().any(|one| one.contains(check)),
            "{format} {what}: {failed:?} {text}"
        );
        assert_eq!(kept["verdict"]["ok"], false);
        // It is answered: a good one is too late.
        assert_eq!(answered(&run, &base, &form).await.status, 400);
    }
    // No such state, and an answer that is no answer.
    let said = answered(&run, &base, &[("vp_token", "{}")]).await;
    assert_eq!(said.status, 400);
    let begun = started(&run, &base, json!({})).await.json();
    let state = begun["state"].as_str().unwrap();
    let form = [("vp_token", "[]"), ("state", state)];
    let said = answered(&run, &base, &form).await;
    assert!(said.text().contains("section 8.1"), "{}", said.text());
    // A wallet that refuses.
    let begun = started(&run, &base, json!({})).await.json();
    let state = begun["state"].as_str().unwrap();
    let form = [("error", "access_denied"), ("state", state)];
    let said = answered(&run, &base, &form).await;
    assert_eq!((said.status, said.text().as_str()), (200, "{}"));
    let kept = outcome(&run, &base, &begun["state"]).await;
    assert_eq!(kept["verdict"]["refused"], true, "{kept}");
    assert_eq!(kept["verdict"]["error"], "access_denied");
    run.stop().await;
}

/// A credential whose status is withdrawn between two presentations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_credential_is_refused() {
    let run = open(json!({})).await;
    let base = run.base("");
    let wallet = Wallet::new();
    let held = wallet.issued(&run, "", SD_JWT).await;
    let (_, claims) = claims_of(held.split('~').next().unwrap());
    let at = claims["status"]["status_list"]["idx"].to_string();
    let store = run.stack.handles.handle_for("vc_status.entries").unwrap();
    let realm = run.stack.registry.default_realm().id.clone();
    let mut row = store.access.read(&realm, &at).unwrap();
    row["status"] = json!(1);
    store.access.restore(&realm, &at, row);
    let begun = started(&run, &base, json!({})).await.json();
    let asked = read_request(&run, &begun).await;
    let vp = vp_token(&wallet.sd_jwt(&held, &asked));
    let form = [
        ("vp_token", &*vp),
        ("state", asked["state"].as_str().unwrap()),
    ];
    let said = answered(&run, &base, &form).await;
    assert_eq!(said.status, 400);
    assert!(said.text().contains("Credential status"), "{}", said.text());
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_is_signed_as_its_client_id_says() {
    let run = open(json!({})).await;
    let base = run.base("acme");
    let url = format!("{base}/oid4vp/verifier-certificate");
    let held = run.get(&url).await;
    assert_eq!(held.status, 200, "{}", held.text());
    let held = held.json();
    assert!(held["x509_hash"]["x5c"].is_array(), "{held}");
    let did = run.get(&format!("{base}/did.json")).await.json();
    let methods = did["verificationMethod"].as_array().unwrap().clone();
    for prefix in [
        "x509_hash",
        "decentralized_identifier",
        "verifier_attestation",
        "openid_federation",
        "pre-registered",
    ] {
        let body = json!({ "client_id_prefix": prefix, "by": "reference" });
        let begun = started(&run, &base, body).await;
        assert_eq!(begun.status, 200, "{prefix}: {}", begun.text());
        let begun = begun.json();
        let named = begun["clientId"].as_str().unwrap();
        if prefix != "pre-registered" {
            assert!(named.starts_with(&format!("{prefix}:")), "{named}");
        }
        let object = run.get(begun["request_uri"].as_str().unwrap()).await;
        let object = object.text();
        let (header, payload) = claims_of(&object);
        assert_eq!(payload["client_id"], named);
        match prefix {
            "x509_hash" => {
                assert_eq!(held["x509_hash"]["client_id"], named);
                assert_eq!(header["x5c"], held["x509_hash"]["x5c"]);
                let pem = held["x509_hash"]["certificate_pem"].as_str();
                let key = sts_crypto::keys::JwsKey::from_pem(pem.unwrap());
                let jwk = key.unwrap().public_jwk().unwrap().unwrap();
                assert!(verified_by(&object, &jwk));
            }
            "decentralized_identifier" => {
                let method = methods.iter().find(|m| m["id"] == header["kid"]);
                let method = method.unwrap_or_else(|| panic!("{header}"));
                assert!(verified_by(&object, &method["publicKeyJwk"]));
            }
            "verifier_attestation" => {
                let (_, said) = claims_of(header["jwt"].as_str().unwrap());
                assert!(verified_by(&object, &said["cnf"]["jwk"]));
            }
            _ => {}
        }
    }
    // One certificate, however often it is asked for.
    assert_eq!(run.get(&url).await.json(), held);
    let other = run.base("");
    let begun = started(&run, &base, json!({ "by": "reference" }))
        .await
        .json();
    let id = begun["request_uri"].as_str().unwrap();
    let id = id.rsplit('/').next().unwrap();
    let said = run.get(&format!("{other}/oid4vp/request/{id}")).await;
    assert_eq!(said.error(), (404, "invalid_request".to_string()));
    run.stop().await;
}

/// A self-issued ID Token, alone and beside a presentation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_issued_id_token_is_judged() {
    let run = open(json!({})).await;
    let base = run.base("");
    let wallet = Wallet::new();
    let held = wallet.issued(&run, "", SD_JWT).await;
    let subject = sts_oauth::dpop::thumbprint(&wallet.jwk).unwrap();
    let subject =
        format!("urn:ietf:params:oauth:jwk-thumbprint:sha-256:{subject}");
    for (kind, mode, status) in [
        ("id_token", "direct_post", 200),
        ("vp_token id_token", "direct_post", 200),
        ("id_token", "form_post", 200),
    ] {
        let body = json!({ "response_type": kind, "response_mode": mode });
        let begun = started(&run, &base, body).await;
        assert_eq!(begun.status, 200, "{}", begun.text());
        let begun = begun.json();
        let asked = read_request(&run, &begun).await;
        let now = super::now_ms() / 1000;
        let token = wallet.sign(
            &json!({ "alg": "ES256", "typ": "JWT" }),
            &json!({ "iss": subject, "sub": subject, "sub_jwk": wallet.jwk,
                "aud": asked["client_id"], "nonce": asked["nonce"],
                "iat": now, "exp": now + 300 }),
        );
        let state = asked["state"].as_str().unwrap();
        let mut form = vec![("id_token", token.as_str()), ("state", state)];
        let vp;
        if kind.contains("vp_token") {
            vp = vp_token(&wallet.sd_jwt(&held, &asked));
            form.push(("vp_token", &vp));
        }
        let said = answered(&run, &base, &form).await;
        let kept = outcome(&run, &base, &begun["state"]).await;
        assert_eq!(said.status, status, "{kind}: {} {kept}", said.text());
        assert_eq!(kept["verdict"]["selfIssued"]["subject"], json!(subject));
        if mode == "form_post" {
            assert!(said.text().contains("You may close this page"));
        }
    }
    run.stop().await;
}

/// What is asked for, chosen by an administrator, a realm apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_chooses_what_is_asked_for() {
    let run = open(json!({})).await;
    let base = run.base("acme");
    let at = format!("{base}/admin-api/verifier-request");
    let first = run.get(&at).await;
    assert_eq!(first.status, 200, "{}", first.text());
    let first = first.json();
    assert_eq!(first["requested"], first["defaults"]);
    for (action, body, status) in [
        ("add", json!({ "claim": "email" }), 200),
        ("add", json!({ "claim": "email" }), 400),
        ("add", json!({ "claim": "a.b" }), 400),
        ("remove", json!({ "claim": "nothing" }), 400),
        ("format", json!({ "format": "jwt_vc_json" }), 200),
        ("format", json!({ "format": "other" }), 400),
        ("other", json!({}), 400),
    ] {
        let said = run.post(&format!("{at}/{action}"), "", &body).await;
        assert_eq!(said.status, status, "{action} {body}: {}", said.text());
    }
    let now = run.get(&at).await.json();
    assert_eq!(now["format"], "jwt_vc_json");
    assert!(now["requested"]
        .as_array()
        .unwrap()
        .contains(&json!("email")));
    let query = &now["dcqlQuery"]["credentials"][0]["claims"];
    assert_eq!(query[0]["path"][0], "credentialSubject");
    let begun = started(&run, &base, json!({})).await.json();
    assert_eq!(begun["dcql_query"], now["dcqlQuery"]);
    let elsewhere = format!("{}/admin-api/verifier-request", run.base(""));
    let elsewhere = run.get(&elsewhere).await.json();
    assert_eq!(elsewhere["requested"], first["requested"]);
    let said = run.post(&format!("{at}/defaults"), "", &json!({})).await;
    assert_eq!(said.json()["requested"], first["requested"]);
    let list = run.get(&format!("{base}/admin-api/verifications")).await;
    assert_eq!(list.json()["total"], 1, "{}", list.text());
    let none = format!("{base}/admin-api/verifications?state=none");
    assert_eq!(run.get(&none).await.status, 404);
    let none = format!("{base}/admin-api/verifications/other");
    assert_eq!(run.post(&none, "", &json!({})).await.status, 400);
    run.stop().await;
}
