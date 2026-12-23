// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NODE ATTESTATION AND FEDERATED AUTHORITIES OVER THE RUNTIME'S OWN TRUST
//! AND ITS ONE WAY OUT: each attestor by a client written from the other
//! side of the protocol (as `tests/spiffe_attestors.js` does it), with a
//! proof that holds and with ones that do not.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use axum::extract::Request as Asked;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_pki::x509::issue::IssuedCertificate;
use sts_spiffe::proto::broker as brokers;
use sts_spiffe::proto::broker::api_client::ApiClient;
use sts_spiffe::proto::spire::api::server as spire;
use sts_spiffe::proto::spire::api::types;
use sts_tls::policy::{policy_for, ListenerKind};
use sts_trust::truststores::Spec;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tonic::{Code, Status};

use super::grpc_tests::{
    both, client, free_port, from_broker, refused, request_for, tls, Identity,
    Service,
};
use crate::listener::{build_context, TlsListener};

#[path = "../../tests/kit/spiffe_agent.rs"]
mod kit;

use kit::*;

use spire::agent::v1 as agents;
use spire::agent::v1::agent_client::AgentClient;
use spire::bundle::v1 as bundles;
use spire::bundle::v1::bundle_client::BundleClient;
use spire::entry::v1 as entries;
use spire::entry::v1::entry_client::EntryClient;
use spire::svid::v1 as svids;
use spire::svid::v1::svid_client::SvidClient;

/// `AttestAgent`: the payload, and what answers a challenge.
async fn attest(
    service: &Service,
    kind: &str,
    payload: Vec<u8>,
    answer: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> Result<String, Status> {
    use agents::attest_agent_request::{Params, Step};
    use agents::attest_agent_response::Step as Told;
    let (csr, _) = request_for(None);
    let ask = |step| agents::AttestAgentRequest { step: Some(step) };
    let (send, asked) = tokio::sync::mpsc::unbounded_channel();
    send.send(ask(Step::Params(Params {
        data: Some(types::AttestationData {
            r#type: kind.into(),
            payload,
        }),
        params: Some(agents::AgentX509svidParams { csr }),
    })))
    .unwrap();
    let asked = futures_util::stream::unfold(asked, |mut asked| async {
        asked.recv().await.map(|one| (one, asked))
    });
    let mut api = client!(AgentClient, tls(service.server_port, None).await);
    let mut told = api.attest_agent(asked).await?.into_inner();
    let mut step = told.message().await?.unwrap().step.unwrap();
    if let Told::Challenge(bytes) = step {
        send.send(ask(Step::ChallengeResponse(answer(bytes))))
            .unwrap();
        step = told.message().await?.unwrap().step.unwrap();
    }
    match step {
        Told::Result(done) => Ok(done.svid.unwrap().id.unwrap().path),
        Told::Challenge(_) => panic!("a second challenge"),
    }
}

fn unasked(_: Vec<u8>) -> Vec<u8> {
    panic!("a challenge nobody expected")
}

/// What the agent is recorded with, as `type:value`.
async fn selectors(service: &Service, path: &str) -> Vec<String> {
    let id = types::Spiffeid {
        trust_domain: "one.example".into(),
        path: path.into(),
    };
    let agent = client!(AgentClient, service.local().await)
        .get_agent(agents::GetAgentRequest {
            id: Some(id),
            output_mask: None,
        })
        .await
        .unwrap()
        .into_inner();
    let all = agent.selectors.into_iter();
    all.map(|s| format!("{}:{}", s.r#type, s.value)).collect()
}

fn set(service: &Service, key: &str, value: Json) {
    let settings: &Settings = &service.stack.settings;
    settings.set_override(key, value).unwrap();
}

// ---------------------------------------------------------------------------
// x509pop
// ---------------------------------------------------------------------------

fn certificates(chain: &[&[u8]]) -> Vec<u8> {
    let chain: Vec<String> = chain.iter().map(|der| b64(der)).collect();
    json!({ "certificates": chain }).to_string().into_bytes()
}

async fn a_certificate_attests_the_holder_of_its_key(units: bool) {
    let authority = root("x509pop root");
    let own = json!({
        "nodeAttestors": "x509pop",
        "x509popCaBundle": authority.certificate.pem,
    });
    let service = Service::new(units, "x509pop", own).await;
    let leaf = |by: &Made| {
        issued("CN=Node-One", "digital-signature", ec(), Some(by), None)
    };
    let node = leaf(&authority);
    let der = &node.certificate.der;
    let payload = certificates(&[der]);
    let answer = |tamper| x509pop_answer(&node.key, tamper);
    let path = attest(&service, "x509pop", payload.clone(), answer(false))
        .await
        .unwrap();
    assert_eq!(path, format!("/spire/agent/x509pop/{}", sha1_hex(der)));
    let known = selectors(&service, &path).await;
    let by = sha1_hex(&authority.certificate.der);
    assert!(known.contains(&"x509pop:subject:cn:Node-One".into()));
    assert!(known.contains(&format!("x509pop:ca:fingerprint:{by}")));

    // Another nonce than the one signed; and another authority's.
    let status = refused(
        attest(&service, "x509pop", payload.clone(), answer(true)).await,
    );
    assert_eq!(status.code(), Code::PermissionDenied);
    assert!(status.message().contains("signature verify failed"));
    let stranger = leaf(&root("x509pop root"));
    let theirs = certificates(&[&stranger.certificate.der]);
    let status = refused(attest(&service, "x509pop", theirs, unasked).await);
    assert_eq!(status.code(), Code::PermissionDenied);
    assert!(status.message().contains("certificate verification failed"));

    // Held to the whole of the purpose, one that says nothing of its own
    // revocation has nothing to be asked.
    set(&service, "pki.paranoid", json!("on"));
    attest(&service, "x509pop", payload, answer(false))
        .await
        .unwrap();
    let encrypts =
        issued("CN=No", "key-encipherment", ec(), Some(&authority), None);
    let wrong = certificates(&[&encrypts.certificate.der]);
    refused(attest(&service, "x509pop", wrong, unasked).await);
    service.stop().await;
}

async fn an_svid_of_this_service_attests_in_spiffe_mode(units: bool) {
    let own = json!({ "nodeAttestors": "x509pop", "x509popMode": "spiffe" });
    let service = Service::new(units, "popspiffe", own).await;
    let mint = async |service: &Service, path: &str| {
        let (csr, key) = request_for(Some(path));
        let made = client!(SvidClient, service.local().await)
            .mint_x509svid(svids::MintX509svidRequest { csr, ttl: 600 })
            .await
            .unwrap()
            .into_inner();
        (made.svid.unwrap().cert_chain, opened(&key))
    };
    let payload = |chain: &[Vec<u8>]| {
        certificates(&chain.iter().map(Vec::as_slice).collect::<Vec<_>>())
    };
    let (chain, key) = mint(&service, "/spire-exchange/node").await;
    let answer = x509pop_answer(&key, false);
    let path = attest(&service, "x509pop", payload(&chain), answer)
        .await
        .unwrap();
    assert_eq!(path, "/spire/agent/x509pop/node");
    let (chain, key) = mint(&service, "/elsewhere/node").await;
    let answer = x509pop_answer(&key, false);
    let status =
        refused(attest(&service, "x509pop", payload(&chain), answer).await);
    assert_eq!(status.code(), Code::PermissionDenied);
    // Another service's SVID of the same name.
    let other = Service::new(units, "popother", json!({})).await;
    let (chain, _) = mint(&other, "/spire-exchange/node").await;
    let status =
        refused(attest(&service, "x509pop", payload(&chain), unasked).await);
    assert!(status.message().contains("certificate verification failed"));
    other.stop().await;
    service.stop().await;
}

// ---------------------------------------------------------------------------
// sshpop
// ---------------------------------------------------------------------------

async fn a_host_key_its_authority_signed_attests(units: bool) {
    let (authority, host) = (ec(), ed25519());
    let line = format!(
        "ecdsa-sha2-nistp256 {} test-ca",
        b64(&ssh_authority(&authority))
    );
    let own = json!({
        "nodeAttestors": "sshpop", "sshpopCertAuthorities": line,
    });
    let service = Service::new(units, "sshpop", own).await;
    let payload = |certificate: &[u8]| {
        let sent = json!({ "Certificate": b64(certificate) });
        sent.to_string().into_bytes()
    };
    let good = host_certificate(&host, &authority);
    let id = URL_SAFE_NO_PAD.encode(sha256(&good));
    let wanted = format!("/spire/agent/sshpop/{id}");
    let path =
        attest(&service, "sshpop", payload(&good), sshpop_answer(&host)).await;
    assert_eq!(path.unwrap(), wanted);

    // Without the host's key; and signed by nobody the realm names.
    let thief = ed25519();
    let status = refused(
        attest(&service, "sshpop", payload(&good), sshpop_answer(&thief)).await,
    );
    assert!(status.message().contains("failed to verify signature"));
    let forged = host_certificate(&host, &ec());
    let status =
        refused(attest(&service, "sshpop", payload(&forged), unasked).await);
    assert!(status.message().contains("failed to check host key"));

    // The authorities of a truststore, in the setting's place.
    set(&service, "spiffe.sshpopCertAuthorities", json!(""));
    let status =
        refused(attest(&service, "sshpop", payload(&good), unasked).await);
    assert_eq!(status.code(), Code::FailedPrecondition);
    let stores = &service.stack.trust.truststores;
    let spec = Spec {
        name: "ssh-cas".into(),
        kind: "ssh".into(),
        ssh_keys: line,
        ..Spec::default()
    };
    stores.create(None, &spec).unwrap();
    stores
        .assign(None, "spiffe-sshpop", &["ssh-cas".into()])
        .unwrap();
    let path =
        attest(&service, "sshpop", payload(&good), sshpop_answer(&host)).await;
    assert_eq!(path.unwrap(), wanted);
    service.stop().await;
}

// ---------------------------------------------------------------------------
// tpm_devid, by the kit's TPM in software.
// ---------------------------------------------------------------------------

async fn a_tpm_attests_the_device_key_it_holds(units: bool) {
    let (maker, owner) = (root("TPM Manufacturer"), root("DevID CA"));
    let own = json!({
        "nodeAttestors": "tpm_devid",
        "tpmDevidCaBundle": owner.certificate.pem,
        "tpmEndorsementCaBundle": maker.certificate.pem,
    });
    let service = Service::new(units, "tpm", own).await;
    let tpm = Tpm::new();
    let model = json!({ "present": true, "critical": true,
        "names": [{ "kind": "dirName", "value": "CN=tpm-model" }] });
    let ek = |by: &Made| {
        let key = tpm.ek.clone();
        let names = Some(model.clone());
        issued("CN=EK", "key-encipherment", key, Some(by), names).certificate
    };
    let key = tpm.devid.clone();
    let device =
        issued("CN=device-42", "digital-signature", key, Some(&owner), None)
            .certificate;
    let payload = |ek: &IssuedCertificate, certified: &[u8]| {
        let (attest, signature) = tpm.certify(certified);
        json!({
            "DevIDCert": [b64(&device.der)],
            "DevIDPub": b64(&tpm.devid_area),
            "EKCert": b64(&ek.der),
            "EKPub": b64(&tpm.ek_area),
            "AKPub": b64(&tpm.ak_area),
            "CertifiedDevID": b64(&attest),
            "CertificationSignature": b64(&signature),
        })
        .to_string()
        .into_bytes()
    };
    let good = payload(&ek(&maker), &tpm.devid_area);
    let answer = |bytes: Vec<u8>| tpm.answers(&bytes, true);
    let path = attest(&service, "tpm_devid", good.clone(), answer)
        .await
        .unwrap();
    let print = sha1_hex(&device.der);
    assert_eq!(path, format!("/spire/agent/tpm_devid/{print}"));
    let known = selectors(&service, &path).await;
    assert!(known.contains(&"tpm_devid:subject:cn:device-42".into()));

    // A TPM that did not open the credential; an endorsement key no maker
    // the realm trusts certified; and a certification of another key.
    let wrong = |bytes: Vec<u8>| tpm.answers(&bytes, false);
    let status = refused(attest(&service, "tpm_devid", good, wrong).await);
    assert!(status.message().contains("credential activation failed"));
    let unknown = payload(&ek(&root("TPM Manufacturer")), &tpm.devid_area);
    let status = refused(attest(&service, "tpm_devid", unknown, unasked).await);
    assert!(status.message().contains("cannot verify EK signature"));
    let elsewhere = payload(&ek(&maker), &ecc_area(&ec()));
    let status =
        refused(attest(&service, "tpm_devid", elsewhere, unasked).await);
    assert!(status.message().contains("certify failed"));
    service.stop().await;
}

// ---------------------------------------------------------------------------
// What this server fetches.
// ---------------------------------------------------------------------------

/// A plain server on the loopback, until its tasks are dropped.
async fn serving(router: axum::Router) -> (u16, JoinSet<()>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { axum::serve(tcp, router).await.unwrap() });
    (port, tasks)
}

/// The same over TLS, as the holder of a certificate.
async fn serving_as(held: &Made, router: axum::Router) -> (u16, JoinSet<()>) {
    let der = held.certificate.der.clone();
    let Identity(own) = Identity::new(&[der], private_pem(&held.key));
    let settings = Settings::new(json!({}), Default::default());
    let policy = policy_for(&settings, &ListenerKind::Main);
    let own = std::slice::from_ref(&own);
    let applied = build_context("t", &policy, own, &[], Some(true)).unwrap();
    let listener = TlsListener::new("t", "t", 0, applied, true);
    let tcp = listener.bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { listener.serve(tcp, router).await });
    (port, tasks)
}

async fn a_nonce_served_from_the_host_it_names_attests(units: bool) {
    let own = json!({
        "nodeAttestors": "http_challenge",
        "httpChallengeAllowedDnsPatterns": "127\\.0\\.0\\.1",
        "httpChallengeAllowNonRootPorts": true,
        "httpChallengeTofu": true,
    });
    let service = Service::new(units, "http", own).await;
    let served = Arc::new(Mutex::new((String::new(), 0)));
    let asked = served.clone();
    let router = axum::Router::new().fallback(move |ask: Asked| {
        let asked = asked.clone();
        async move {
            let path = "/.well-known/spiffe/nodeattestor/http_challenge/\
                        web/challenge";
            assert_eq!(ask.uri().path(), path);
            let mut held = asked.lock().unwrap();
            held.1 += 1;
            held.0.clone()
        }
    });
    let (port, _tasks) = serving(router).await;
    let payload = |host: &str| {
        json!({ "hostname": host, "agentname": "web", "port": port })
            .to_string()
            .into_bytes()
    };
    let puts = |put: fn(String) -> String| {
        let served = served.clone();
        move |challenge: Vec<u8>| {
            let asked: Json = serde_json::from_slice(&challenge).unwrap();
            let nonce = asked["nonce"].as_str().unwrap().to_string();
            served.lock().unwrap().0 = put(nonce);
            b"{}".to_vec()
        }
    };
    let kind = "http_challenge";
    // Trust on first use, so the refusals come first. The last is a nonce
    // and more, past what is read of an answer.
    let bad: [fn(String) -> String; 2] = [|_| "no".into(), |n| n.repeat(2)];
    for put in bad {
        let host = payload("127.0.0.1");
        let status = refused(attest(&service, kind, host, puts(put)).await);
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(status.message().contains("challenge verification failed"));
    }
    // A name in which a URL reads another host is not one to dial.
    set(
        &service,
        "spiffe.httpChallengeAllowedDnsPatterns",
        json!("127\\.0\\.0\\.1, \\.example$"),
    );
    let before = served.lock().unwrap().1;
    for host in ["127.0.0.1#.example", "127.0.0.1?.example"] {
        let sent = puts(|nonce| nonce);
        let status = refused(attest(&service, kind, payload(host), sent).await);
        assert!(status.message().contains("is not a host name"), "{status}");
    }
    assert_eq!(served.lock().unwrap().1, before, "nothing was dialled");

    let sent = puts(|nonce| nonce);
    let path = attest(&service, kind, payload("127.0.0.1"), sent).await;
    let path = path.unwrap();
    assert_eq!(path, "/spire/agent/http_challenge/127.0.0.1");
    let known = selectors(&service, &path).await;
    assert_eq!(known, ["http_challenge:hostname:127.0.0.1"]);
    // Turned off, nothing is fetched.
    set(&service, "federation.outbound", json!(false));
    let sent = puts(|nonce| nonce);
    refused(attest(&service, kind, payload("127.0.0.1"), sent).await);
    assert_eq!(served.lock().unwrap().1, before + 1);
    service.stop().await;
}

/// A cluster's API server, for one good token.
async fn cluster(ask: Asked) -> (axum::http::StatusCode, String) {
    use axum::http::StatusCode;
    let bearer = ask.headers().get("authorization");
    if bearer.is_none_or(|v| v != "Bearer the-reviewer") {
        return (StatusCode::UNAUTHORIZED, "{}".into());
    }
    let path = ask.uri().path().to_string();
    let answer = match path.as_str() {
        "/apis/authentication.k8s.io/v1/tokenreviews" => {
            let body = axum::body::to_bytes(ask.into_body(), 4096).await;
            let sent: Json = serde_json::from_slice(&body.unwrap()).unwrap();
            assert_eq!(sent["spec"]["audiences"], json!(["spire-server"]));
            let good = sent["spec"]["token"] == "a-pods-token";
            json!({ "status": {
                "authenticated": good, "audiences": ["spire-server"],
                "user": {
                    "username": "system:serviceaccount:spire:agent",
                    "extra": {
                        "authentication.kubernetes.io/pod-name": ["pod-1"],
                        "authentication.kubernetes.io/pod-uid": ["uid-1"],
                    },
                },
            } })
        }
        "/api/v1/namespaces/spire/pods/pod-1" => json!({
            "metadata": { "uid": "uid-1" },
            "spec": { "nodeName": "node-1" },
            "status": { "hostIP": "10.0.0.4" },
        }),
        "/api/v1/nodes/node-1" => {
            json!({ "metadata": { "uid": "node-uid-1" } })
        }
        _ => return (StatusCode::NOT_FOUND, "{}".into()),
    };
    (StatusCode::OK, answer.to_string())
}

async fn a_pod_its_cluster_vouches_for_attests(units: bool) {
    let authority = root("cluster");
    let names = Some(named("ip", "127.0.0.1"));
    let server = issued("CN=api", "tls-server", ec(), Some(&authority), names);
    let router = || axum::Router::new().fallback(cluster);
    let (port, _tasks) = serving_as(&server, router()).await;
    let own = json!({ "nodeAttestors": "k8s_psat" });
    let service = Service::new(units, "k8s", own).await;
    let place = service.place.at("k8s");
    let place = place.parent().unwrap();
    std::fs::create_dir_all(place).unwrap();
    let file = |name: &str, text: &str| {
        let at = place.join(name);
        std::fs::write(&at, text).unwrap();
        at.to_str().unwrap().to_string()
    };
    let token = file("token", "the-reviewer\n");
    let trusts = |ca: &str| {
        json!({ "one": {
            "apiServer": format!("https://127.0.0.1:{port}"),
            "caFile": ca, "tokenFile": token,
            "serviceAccountAllowList": ["spire:agent"],
        } })
        .to_string()
    };
    let key = "spiffe.k8sPsatClusters";
    let right = file("ca.pem", &authority.certificate.pem);
    set(&service, key, json!(trusts(&right)));
    let payload = |token: &str| {
        json!({ "cluster": "one", "token": token })
            .to_string()
            .into_bytes()
    };
    let good = payload("a-pods-token");
    let path = attest(&service, "k8s_psat", good.clone(), unasked)
        .await
        .unwrap();
    assert_eq!(path, "/spire/agent/k8s_psat/one/node-uid-1");
    let known = selectors(&service, &path).await;
    assert!(known.contains(&"k8s_psat:agent_pod_name:pod-1".into()));

    let status = refused(
        attest(&service, "k8s_psat", payload("another"), unasked).await,
    );
    assert_eq!(status.code(), Code::PermissionDenied);
    // The cluster's CA is the ONLY one its API server is verified with:
    // not one a truststore of this service's gives every other request.
    let other = file("other.pem", &root("cluster").certificate.pem);
    set(&service, key, json!(trusts(&other)));
    let everywhere = file("federation.pem", &authority.certificate.pem);
    set(&service, "federation.outboundCaFile", json!(everywhere));
    let status =
        refused(attest(&service, "k8s_psat", good.clone(), unasked).await);
    assert_eq!(status.code(), Code::Internal);
    assert!(status.message().contains("TokenReview"), "{status}");
    // With no file of its own, what `outbound-k8s-api` is assigned.
    set(&service, key, json!(trusts("")));
    let stores = &service.stack.trust.truststores;
    let spec = Spec {
        name: "clusters".into(),
        kind: "x509".into(),
        ..Spec::default()
    };
    stores.create(None, &spec).unwrap();
    let pem = &authority.certificate.pem;
    stores
        .add_certificates(None, "clusters", pem, "a test")
        .unwrap();
    stores
        .assign(None, "outbound-k8s-api", &["clusters".into()])
        .unwrap();
    attest(&service, "k8s_psat", good, unasked).await.unwrap();
    service.stop().await;
}

/// A pod a broker refers to, by this node's kubelet: held to its CA, and to
/// its name only where the realm knows the node by one.
async fn a_pod_a_broker_names_is_what_the_kubelet_says(units: bool) {
    const UID: &str = "0a0b0c0d-1e1f-4a2b-8c3d-4e5f60718293";
    let authority = root("kubelet");
    let names = Some(named("dns", "node-1"));
    let server =
        issued("CN=node-1", "tls-server", ec(), Some(&authority), names);
    let here = Arc::new(Mutex::new(true));
    let held = here.clone();
    let router = axum::Router::new().fallback(move |ask: Asked| {
        assert_eq!(ask.uri().path(), "/pods");
        let pod = json!({
            "metadata": { "uid": UID, "name": "web-0", "namespace": "shop" },
        });
        let items = if *held.lock().unwrap() {
            json!([pod])
        } else {
            json!([])
        };
        async move { json!({ "items": items }).to_string() }
    });
    let (port, _tasks) = serving_as(&server, router).await;
    let broker_port = free_port();
    let own = json!({
        "brokerPort": broker_port,
        "brokers": "spiffe://one.example/broker=k8s",
        "k8sKubeletSecurePort": port,
        "k8sUseAnonymousAuthentication": true,
    });
    let service = Service::new(units, "kubelet", own).await;
    let place = service.place.at("k8s");
    let place = place.parent().unwrap();
    std::fs::create_dir_all(place).unwrap();
    let file = |name: &str, of: &Made| {
        let at = place.join(name);
        std::fs::write(&at, &of.certificate.pem).unwrap();
        json!(at.to_str().unwrap())
    };
    let trusts = |ca: Json| set(&service, "spiffe.k8sKubeletCaFile", ca);
    service.register("/broker", types::Entry::default()).await;
    let who = Identity::of(&service.svid("/broker").await);
    let entry = types::Entry {
        selectors: vec![types::Selector {
            r#type: "k8s".into(),
            value: "pod-name:web-0".into(),
        }],
        ..types::Entry::default()
    };
    service.register("/by-pod", entry).await;
    let ask = async || {
        let of = brokers::KubernetesObjectReference {
            r#type: Some(brokers::KubernetesObjectType {
                plural: "pods".into(),
                group: "core".into(),
            }),
            uid: UID.into(),
            ..Default::default()
        };
        let any = prost_types::Any {
            type_url: "type.googleapis.com/\
                       spiffe.broker.KubernetesObjectReference"
                .into(),
            value: prost::Message::encode_to_vec(&of),
        };
        let asked = brokers::FetchJwtsvidRequest {
            reference: Some(brokers::WorkloadReference {
                reference: Some(any),
            }),
            audience: vec!["shop".into()],
            spiffe_id: String::new(),
        };
        let channel = tls(broker_port, Some(&who)).await;
        client!(ApiClient, channel)
            .fetch_jwtsvid(from_broker(asked))
            .await
    };
    trusts(file("ca.pem", &authority));
    let status = refused(ask().await);
    assert!(status.message().contains("does not name"), "{status}");
    set(&service, "spiffe.workloadAttestors", json!("unix,k8s"));
    let got = ask().await.unwrap().into_inner();
    let ids: Vec<_> = got.svids.iter().map(|s| &*s.spiffe_id).collect();
    assert_eq!(ids, ["spiffe://one.example/by-pod"]);

    // Under a name, the certificate has to be of that name.
    set(&service, "spiffe.k8sNodeName", json!("localhost"));
    let status = refused(ask().await);
    assert_eq!(status.code(), Code::Unavailable, "{status}");
    set(&service, "spiffe.k8sNodeName", json!(""));
    // Another CA's; which development may be told not to mind.
    trusts(file("other.pem", &root("kubelet")));
    let status = refused(ask().await);
    assert_eq!(status.code(), Code::Unavailable, "{status}");
    assert!(status.message().contains("unable to get pod list"));
    set(&service, "spiffe.k8sSkipKubeletVerification", json!(true));
    ask().await.unwrap();
    set(&service, "spiffe.k8sSkipKubeletVerification", json!(false));

    trusts(file("ca.pem", &authority));
    *here.lock().unwrap() = false;
    let status = refused(ask().await);
    assert_eq!(status.code(), Code::NotFound, "{status}");
    service.stop().await;
}

async fn a_token_google_signed_attests_an_instance_once(units: bool) {
    let google = issued("CN=google", "digital-signature", rsa(), None, None);
    let certs = json!({ "k1": google.certificate.pem }).to_string();
    let fetched = Arc::new(Mutex::new(0));
    let counted = fetched.clone();
    let router = axum::Router::new().fallback(move || {
        *counted.lock().unwrap() += 1;
        let until = chrono::Utc::now() + chrono::Duration::hours(1);
        let expires = until.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        async move { ([("expires", expires)], certs) }
    });
    let (port, _tasks) = serving(router).await;
    let own = json!({
        "nodeAttestors": "gcp_iit",
        "gcpIitProjectIdAllowList": "my-project",
        "gcpIitCertsUrl": format!("http://127.0.0.1:{port}/certs"),
    });
    let service = Service::new(units, "gcp", own).await;
    let token = |key: &Key, project: &str| {
        let now = chrono::Utc::now().timestamp();
        let part = |v: Json| URL_SAFE_NO_PAD.encode(v.to_string().into_bytes());
        let said = format!(
            "{}.{}",
            part(json!({ "alg": "RS256", "kid": "k1" })),
            part(json!({
                "aud": "spire-gcp-node-attestor", "iat": now,
                "exp": now + 600, "email": "a@b",
                "google": { "compute_engine": {
                    "project_id": project, "instance_id": "42",
                    "instance_name": "vm", "zone": "z",
                } },
            }))
        );
        let made = URL_SAFE_NO_PAD.encode(signed(key, said.as_bytes()));
        format!("{said}.{made}").into_bytes()
    };
    let good = token(&google.key, "my-project");
    // Plain http is the administrator's to allow.
    refused(attest(&service, "gcp_iit", good.clone(), unasked).await);
    set(&service, "federation.outboundAllowHttp", json!(true));
    let path = attest(&service, "gcp_iit", good.clone(), unasked).await;
    assert_eq!(path.unwrap(), "/spire/agent/gcp_iit/my-project/42");
    for bad in [
        good,
        token(&rsa(), "my-project"),
        token(&google.key, "another-project"),
    ] {
        refused(attest(&service, "gcp_iit", bad, unasked).await);
    }
    assert_eq!(*fetched.lock().unwrap(), 1, "kept until it expires");
    service.stop().await;
}

// ---------------------------------------------------------------------------
// Federated authorities.
// ---------------------------------------------------------------------------

async fn federate(service: &Service, bundle: types::Bundle) -> types::Status {
    let create = bundles::BatchCreateFederatedBundleRequest {
        bundle: vec![bundle],
        output_mask: None,
    };
    let made = client!(BundleClient, service.local().await)
        .batch_create_federated_bundle(create)
        .await
        .unwrap()
        .into_inner();
    made.results.into_iter().next().unwrap().status.unwrap()
}

async fn a_foreign_authority_is_believed_in_its_own_domain(units: bool) {
    let admins = "spiffe://two.example/admin,spiffe://one.example/admin";
    let service =
        Service::new(units, "federated", json!({ "adminIds": admins })).await;
    // Signed by the authority itself: one step is what an SVID is believed
    // over.
    let foreign = root("two.example");
    let admin = |by: &Made| {
        let names = Some(named("uri", "spiffe://two.example/admin"));
        let made =
            issued("CN=admin", "digital-signature", ec(), Some(by), names);
        Identity::new(&[made.certificate.der], private_pem(&made.key))
    };
    let (admin, stranger) = (admin(&foreign), admin(&root("two.example")));
    let ask = async |who: &Identity| {
        let channel = tls(service.server_port, Some(who)).await;
        client!(EntryClient, channel)
            .count_entries(entries::CountEntriesRequest::default())
            .await
    };
    let status = refused(ask(&admin).await);
    assert!(status.message().contains("No X.509 authority"), "{status}");

    let bundle = |name: &str, der: Vec<u8>| types::Bundle {
        trust_domain: name.into(),
        x509_authorities: vec![types::X509Certificate {
            asn1: der,
            ..types::X509Certificate::default()
        }],
        ..types::Bundle::default()
    };
    let der = foreign.certificate.der.clone();
    let status = federate(&service, bundle("two.example", der)).await;
    assert_eq!(status.code, 0, "{}", status.message);
    ask(&admin).await.unwrap();
    let status = refused(ask(&stranger).await);
    assert!(status.message().contains("No X.509 authority"), "{status}");

    // A `spiffe:` truststore is a view of the bundle.
    let stores = &service.stack.trust.truststores;
    let names: Vec<String> = stores
        .stores(None)
        .unwrap()
        .into_iter()
        .map(|store| store.name)
        .filter(|name| name.starts_with("spiffe:"))
        .collect();
    assert_eq!(names, ["spiffe:one.example", "spiffe:two.example"]);
    let held = stores.pems_of(None, "spiffe:two.example");
    assert_eq!(held.unwrap().unwrap().len(), 1);
    // Assigned the realm's own alone, the foreign domain is believed no
    // longer.
    stores
        .assign(None, "spiffe-svid", &["spiffe:one.example".into()])
        .unwrap();
    refused(ask(&admin).await);
    stores.assign(None, "spiffe-svid", &[]).unwrap();
    ask(&admin).await.unwrap();

    // Held to the whole of the purpose, an authority is a CA.
    set(&service, "pki.paranoid", json!("on"));
    let leaf = issued("CN=no authority", "digital-signature", ec(), None, None);
    let status =
        federate(&service, bundle("three.example", leaf.certificate.der)).await;
    assert_eq!(status.code, 3, "{}", status.message);
    let authority = root("three.example").certificate.der;
    let status = federate(&service, bundle("three.example", authority)).await;
    assert_eq!(status.code, 0, "{}", status.message);
    service.stop().await;
}

both! {
    a_certificate_attests_the_holder_of_its_key,
    an_svid_of_this_service_attests_in_spiffe_mode,
    a_host_key_its_authority_signed_attests,
    a_tpm_attests_the_device_key_it_holds,
    a_nonce_served_from_the_host_it_names_attests,
    a_pod_its_cluster_vouches_for_attests,
    a_pod_a_broker_names_is_what_the_kubelet_says,
    a_token_google_signed_attests_an_instance_once,
    a_foreign_authority_is_believed_in_its_own_domain,
}
