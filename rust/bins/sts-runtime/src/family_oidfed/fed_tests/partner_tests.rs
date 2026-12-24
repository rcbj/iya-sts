// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Entities on a server of their own, over TLS, that do not always answer
//! what they should.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use axum::response::IntoResponse;
use sts_pki::listener::{bootstrap, ListenerIdentity};
use sts_tls::policy::{policy_for, ListenerKind};

use super::*;
use crate::listener::{build_context, TlsListener};

/// What the server answers at a path.
#[derive(Clone)]
enum Says {
    Statement(String),
    Moved(String),
    Never,
}

struct Partner {
    root: String,
    says: Arc<Mutex<HashMap<String, Says>>>,
    asked: Log,
    _serving: tokio::task::JoinSet<()>,
}

impl Partner {
    async fn start() -> Partner {
        let says: Arc<Mutex<HashMap<String, Says>>> = Arc::default();
        let asked: Log = Arc::default();
        let (held, log) = (says.clone(), asked.clone());
        let router = axum::Router::new().fallback(
            move |request: axum::extract::Request| {
                let to = request.uri().to_string();
                log.lock().unwrap().push(to.clone());
                let one = held.lock().unwrap().get(&to).cloned();
                async move {
                    let kind =
                        |kind: &str| [("content-type", kind.to_string())];
                    match one {
                        Some(Says::Statement(jwt)) => {
                            let typ = format!("application/{STATEMENT}");
                            (kind(&typ), jwt).into_response()
                        }
                        Some(Says::Moved(to)) => {
                            let code = axum::http::StatusCode::FOUND;
                            (code, [("location", to)]).into_response()
                        }
                        Some(Says::Never) => std::future::pending().await,
                        None => {
                            axum::http::StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            },
        );
        let certificate = bootstrap(
            &ListenerIdentity {
                hostnames: vec!["localhost".into()],
                ips: vec!["127.0.0.1".into()],
                organisation: "a test".into(),
                rsa_bits: 2048,
                self_signed_years: 1,
            },
            "rsa",
        )
        .unwrap();
        let settings = Settings::new(json!({}), HashMap::new());
        let policy = policy_for(&settings, &ListenerKind::Main);
        let own = std::slice::from_ref(&certificate);
        let applied =
            build_context("t", &policy, own, &[], Some(true)).unwrap();
        let listener = TlsListener::new("t", "t", 0, applied);
        let tcp = listener.bind("127.0.0.1:0").await.unwrap();
        let root = format!("https://{}", tcp.local_addr().unwrap());
        let mut serving = tokio::task::JoinSet::new();
        serving.spawn(async move {
            listener.serve(tcp, router).await;
        });
        Partner {
            root,
            says,
            asked,
            _serving: serving,
        }
    }

    fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.root)
    }

    fn says(&self, url: &str, what: Says) {
        let path = url.strip_prefix(&self.root).unwrap().to_string();
        self.says.lock().unwrap().insert(path, what);
    }

    fn configured(&self, of: &Party, says: Says) {
        let at = format!("{}/.well-known/openid-federation", of.id);
        self.says(&at, says);
    }

    fn vouched(&self, by: &Party, about: &str, says: Says) {
        let at = format!("{}/fetch?sub={}", by.id, encoded(about));
        self.says(&at, says);
    }

    fn asked(&self) -> usize {
        std::mem::take(&mut *self.asked.lock().unwrap()).len()
    }
}

/// An authority's configuration: it says where it is asked.
fn authority(of: &Party, superiors: Json, more: Json) -> String {
    let at = json!({ "federation_entity": {
        "federation_fetch_endpoint": format!("{}/fetch", of.id),
        "federation_list_endpoint": format!("{}/list", of.id) } });
    let claims = json!({ "metadata": at, "authority_hints": superiors });
    of.configuration("", with(claims, more))
}

fn dialling(units: bool) -> Json {
    let mut out = plain(units);
    out["federation"] = json!({ "outboundSkipTlsVerification": true });
    // Every question is asked again.
    // Long enough for an answer on a machine that is busy with other tests.
    out["oidfed"] = json!({ "resolveCacheS": 0, "fetchTimeoutMs": 4000,
                            "fetchMaxBytes": 16384 });
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_partner_answers_wrongly_is_not_believed() {
    for units in [false, true] {
        answers_wrongly(units).await;
    }
}

async fn answers_wrongly(units: bool) {
    let on = Service::start(dialling(units)).await;
    let there = Partner::start().await;
    let middle = Party::new(&there.at("middle"));
    let leaf = Party::new(&there.at("leaf"));
    let asked = json!({ "entityId": middle.id, "jwks": middle.jwks(),
                        "entityTypes": "federation_entity" });
    on.done("", "add-subordinate", asked).await;
    let right = || {
        let own = authority(&middle, json!([ROOT]), json!({}));
        there.configured(&middle, Says::Statement(own));
        let own = leaf.configuration(&middle.id, json!({}));
        there.configured(&leaf, Says::Statement(own));
        let said = middle.statement(&leaf.id, leaf.jwks(), json!({}));
        there.vouched(&middle, &leaf.id, Says::Statement(said));
    };
    right();
    let said = on.dialled(&leaf.id).await.json();
    let chain = said["resolution"]["chain"].as_array();
    assert_eq!(chain.map(Vec::len), Some(4), "{said}");
    let name =
        &said["resolution"]["metadata"]["openid_relying_party"]["client_name"];
    assert_eq!(name, "A relying party");

    let past = json!({ "iat": now_s() - 7200, "exp": now_s() - 3600 });
    let ahead = json!({ "iat": now_s() + 7200, "exp": now_s() + 9000 });
    let thief = Party::new(&leaf.id);
    let own = |more: Json| leaf.configuration(&middle.id, more);
    let large = json!({ "organization": "x".repeat(20_000) });
    let nested = format!("{}{}", "[".repeat(50_000), "]".repeat(50_000));
    let nested =
        format!("e30.{}.e30", sts_crypto::b64::encode(nested.as_bytes()));
    let wrong = [
        ("expired", Says::Statement(own(past.clone()))),
        ("not yet", Says::Statement(own(ahead))),
        (
            "signed by another",
            Says::Statement(thief.configuration(&middle.id, json!({}))),
        ),
        (
            "about another",
            Says::Statement(own(json!({ "sub": ROOT }))),
        ),
        (
            "an unknown critical claim",
            Says::Statement(own(json!({ "crit": ["x"], "x": 1 }))),
        ),
        ("oversize", Says::Statement(own(large))),
        ("nested", Says::Statement(nested)),
        ("no document", Says::Statement("<html>".to_string())),
        ("elsewhere", Says::Moved(there.at("other"))),
        ("silent", Says::Never),
    ];
    for (name, says) in wrong {
        right();
        there.configured(&leaf, says);
        there.asked();
        let began = Instant::now();
        let refused = on.dialled(&leaf.id).await;
        assert!(
            (400..500).contains(&refused.status),
            "{name}: {}",
            refused.text
        );
        assert!(!refused.text.contains("STS-"), "{name}");
        assert!(began.elapsed() < Duration::from_secs(10), "{name}");
        assert!(there.asked() <= 4, "{name}");
    }

    // The authority's own word, wrong.
    let own_keys = |more: Json| middle.statement(&leaf.id, leaf.jwks(), more);
    let policy = json!({ "metadata_policy": { "openid_relying_party": {
        "client_name": { "one_of": ["Another"] } } } });
    let leaves = json!({ "constraints": { "max_path_length": -1 } });
    for (name, said) in [
        ("expired", own_keys(past)),
        (
            "other keys",
            middle.statement(&leaf.id, thief.jwks(), json!({})),
        ),
        (
            "signed by the leaf",
            leaf.statement(&leaf.id, leaf.jwks(), json!({ "iss": middle.id })),
        ),
        ("a policy it does not meet", own_keys(policy)),
        ("a constraint that is none", own_keys(leaves)),
    ] {
        right();
        there.vouched(&middle, &leaf.id, Says::Statement(said));
        let refused = on.dialled(&leaf.id).await;
        assert!(
            (400..500).contains(&refused.status),
            "{name}: {}",
            refused.text
        );
    }
    right();
    assert_eq!(on.dialled(&leaf.id).await.status, 200);
    on.stop().await;
}

/// A sign-in asks a partner's OP out of the federation while it is answered,
/// on a thread its operation waits for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_starts_at_an_op_the_federation_vouches_for() {
    for units in [false, true] {
        starts_at_a_partners_op(units).await;
    }
}

async fn starts_at_a_partners_op(units: bool) {
    let on = Service::start(dialling(units)).await;
    let there = Partner::start().await;
    let op = Party::new(&there.at("op"));
    let at = |name: &str| format!("{}/{name}", op.id);
    let metadata = json!({ "openid_provider": {
        "issuer": op.id, "jwks": { "keys": [op.protocol.1] },
        "authorization_endpoint": at("authorize"),
        "token_endpoint": at("token"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "client_registration_types_supported": ["automatic"],
        "request_object_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"] } });
    let own = op.configuration(ROOT, json!({ "metadata": metadata }));
    there.configured(&op, Says::Statement(own));
    let asked = json!({ "entityId": op.id, "jwks": op.jwks(),
                        "entityTypes": "openid_provider" });
    on.done("", "add-subordinate", asked).await;
    for (act, body) in [
        (
            "create",
            json!({ "id": "op", "role": "service-provider",
                    "protocol": "oidc", "peer": op.id }),
        ),
        (
            "set",
            json!({ "id": "op", "field": "fedTrustAnchor", "value": ROOT }),
        ),
        ("enable", json!({ "id": "op" })),
    ] {
        let path = format!("/admin-api/federation/{act}");
        let body = body.to_string();
        let said = on.send("POST", &path, "application/json", &body).await;
        assert_eq!(said.status, 200, "{act}: {}", said.text);
    }
    there.asked();
    let began = on.get("/federation/login/op", &[]);
    let began = tokio::time::timeout(Duration::from_secs(60), began).await;
    let began = began.unwrap_or_else(|_| panic!("no answer, units {units}"));
    assert_eq!(began.status, 302, "{}", began.text);
    let sent = format!("location: {}?", at("authorize"));
    assert!(began.head.contains(&sent), "{}", began.head);
    assert!(there.asked() > 0);
    on.stop().await;
}

/// Authorities that name each other, and ones that name very many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorities_that_lead_nowhere_are_followed_only_so_far() {
    let mut settings = dialling(true);
    settings["oidfed"]["fetchTimeoutMs"] = json!(5000);
    let on = Service::start(settings).await;
    let there = Partner::start().await;
    let one = Party::new(&there.at("one"));
    let two = Party::new(&there.at("two"));
    for (of, by) in [(&one, &two), (&two, &one)] {
        let own = authority(of, json!([by.id]), json!({}));
        there.configured(of, Says::Statement(own));
        let said = by.statement(&of.id, of.jwks(), json!({}));
        there.vouched(by, &of.id, Says::Statement(said));
    }
    let refused = on.dialled(&one.id).await;
    assert!((400..500).contains(&refused.status), "{}", refused.text);
    let asked = there.asked();
    assert!(asked <= 8, "{asked} requests");

    let many: Vec<String> =
        (0..500).map(|n| there.at(&format!("n{n}"))).collect();
    let wide = Party::new(&there.at("wide"));
    let own = wide.configuration("", json!({ "authority_hints": many[..60] }));
    there.configured(&wide, Says::Statement(own));
    let refused = on.dialled(&wide.id).await;
    assert!((400..500).contains(&refused.status), "{}", refused.text);
    let asked = there.asked();
    assert!(asked <= 65, "{asked} requests");

    // A registration may not dial for longer, and holds nobody up.
    let slow = Party::new(&there.at("slow"));
    there.configured(&slow, Says::Never);
    let object = slow.request_object(ROOT, Json::Null, json!({}));
    let pairs = [("client_id", slow.id.as_str()), ("request", &object)];
    let waits = async {
        let refused = on.get("/oauth2/authorize", &pairs).await;
        (refused, Instant::now())
    };
    let other = async {
        pause(100).await;
        let asked = json!({ "type": "https://m.example" });
        on.done("", "add-mark-type", asked).await;
        Instant::now()
    };
    let ((refused, gave_up), acted) = tokio::join!(waits, other);
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert!(acted < gave_up, "the act waited for a registration");
    on.stop().await;
}
