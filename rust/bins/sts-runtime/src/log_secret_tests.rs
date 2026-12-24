// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NOTHING THAT LETS SOMEBODY IN IS IN THE LOG, at `debug` either (ASVS 5.0.0
//! 16.2.5, `mode.redactsRequestLog()`). A product service is started in a
//! process of its own and is sent known values at every path the sources
//! name, right ones and wrong ones; then its whole log is searched for them.
//!
//! The paths are read out of the sources, so a door added later is asked
//! here with nobody having thought of it.

#![allow(clippy::unwrap_used, clippy::panic)] // tests

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use futures_util::StreamExt;
use regex::Regex;
use serde_json::{json, Value as Json};

use crate::breach_tests::{sent, world_with, Browser, SECRET};

const CHILD: &str = "STS_LOG_SECRETS_CHILD";
const RIGHT: &str = "Right-And-Known-77-Battery!";

/// What each request carries: the kind of thing, and the value.
const WRONG: [(&str, &str); 12] = [
    ("password", "Wrong-Pass-Q7x1-Word!"),
    ("code", "wrongCodeQ7x2aaaaaaaaaaaaaaaaa"),
    ("token", "wrongTokenQ7x3aaaaaaaaaaaaaaaaa"),
    ("cookie", "wrongCookieQ7x4aaaaaaaaaaaaaaaaa"),
    ("handle", "wrongHandleQ7x5aaaaaaaaaaaaaaaaa"),
    ("client secret", "wrong-Client-Secret-Q7x6"),
    ("one-time password", "wrongOtpQ7x7aaaaaa"),
    ("verifier", "wrongVerifierQ7x8aaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ("device code", "wrongDeviceQ7x9aaaaaaaaaaaaaaaaa"),
    ("proof", "wrongProofQ7y1aaaaaaaaaaaaaaaaa"),
    ("transaction", "wrongTransactionQ7y2aaaaaaaaaaaaaaaaa"),
    ("assertion", "wrongAssertionQ7y3aaaaaaaaaaaaaaaaa"),
];

fn wrong(kind: &str) -> String {
    let found = WRONG.iter().find(|(k, _)| *k == kind);
    found.unwrap().1.to_string()
}

/// A JWT whose signature is the secret part: its header and claims are read
/// before anything is verified.
fn wrong_jwt() -> String {
    let part = |v: Json| URL_SAFE_NO_PAD.encode(v.to_string());
    let header = json!({ "alg": "RS256", "typ": "at+jwt", "kid": "k" });
    let claims = json!({ "iss": "https://sts.example.org", "sub": "dora",
        "aud": "https://sts.example.org", "exp": 4_102_444_800_u64,
        "jti": "j" });
    format!("{}.{}.{}", part(header), part(claims), wrong("assertion"))
}

fn fields() -> Vec<(&'static str, String)> {
    let jwt = wrong_jwt();
    vec![
        ("username", "dora".into()),
        ("user", "dora".into()),
        ("client_id", "sts-api-client".into()),
        ("password", wrong("password")),
        ("new_password", wrong("password")),
        ("confirm_password", wrong("password")),
        ("confirm", wrong("password")),
        ("current", wrong("password")),
        ("client_secret", wrong("client secret")),
        ("clientSecret", wrong("client secret")),
        ("code", wrong("code")),
        ("pre-authorized_code", wrong("code")),
        ("tx_code", wrong("one-time password")),
        ("otp", wrong("one-time password")),
        ("totp", wrong("one-time password")),
        ("token", wrong("token")),
        ("access_token", wrong("token")),
        ("refresh_token", wrong("token")),
        ("subject_token", jwt.clone()),
        ("actor_token", jwt.clone()),
        ("id_token_hint", jwt.clone()),
        ("logout_token", jwt.clone()),
        ("client_assertion", jwt.clone()),
        ("assertion", jwt.clone()),
        ("credential", jwt.clone()),
        ("vp_token", jwt),
        ("SAMLResponse", wrong("assertion")),
        ("SAMLart", wrong("assertion")),
        ("wresult", wrong("assertion")),
        ("device_code", wrong("device code")),
        ("user_code", wrong("device code")),
        ("code_verifier", wrong("verifier")),
        ("auth_req_id", wrong("device code")),
        ("statusHandle", wrong("transaction")),
        ("transactionId", wrong("transaction")),
        ("authn", wrong("handle")),
        ("mfa", wrong("handle")),
        ("consent", wrong("handle")),
        ("change", wrong("handle")),
        ("t", wrong("token")),
        ("response_code", wrong("code")),
    ]
}

/// Every literal path of the sources that is no test's.
fn paths() -> BTreeSet<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let literal = Regex::new(r#""(/[A-Za-z0-9_.:{}*/-]+)""#).unwrap();
    let named = Regex::new(r":[A-Za-z_]+|\{[^}]*\}|\*[A-Za-z_]*").unwrap();
    let mut out = BTreeSet::new();
    let mut folders = vec![root.join("bins/sts-runtime/src")];
    for krate in std::fs::read_dir(root.join("crates")).unwrap() {
        folders.push(krate.unwrap().path().join("src"));
    }
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                folders.push(path);
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for one in literal.captures_iter(&text) {
                    let path = named.replace_all(&one[1], "{}");
                    // A step's handle is a secret in a path; the name of an
                    // application or a person is not.
                    let step = ["pending", "password-change", "wallet", "mfa"]
                        .iter()
                        .chain(&["consent"])
                        .any(|s| path.starts_with(&format!("/authn-api/{s}/")));
                    let filled = if step {
                        path.replace("{}", &wrong("handle"))
                    } else {
                        path.replace("{}", "an-id")
                    };
                    out.insert(filled);
                }
            }
        }
    }
    out
}

/// One path, asked in each way a caller sends such a thing.
async fn asked_everywhere(router: axum::Router, path: String) {
    let fields = fields();
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in &fields {
        form.append_pair(name, value);
    }
    let form = form.finish();
    let object: serde_json::Map<String, Json> = fields
        .iter()
        .map(|(name, value)| ((*name).to_string(), json!(value)))
        .collect();
    let object = Json::Object(object).to_string();
    let xml = format!(
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">\
         <s:Header><UsernameToken><Username>dora</Username><Password>{}\
         </Password></UsernameToken></s:Header><s:Body>{}</s:Body>\
         </s:Envelope>",
        wrong("password"),
        wrong("assertion")
    );
    let cookie = ["sts_session", "__Host-sts_session", "sts_accounts"]
        .map(|name| format!("{name}={}", wrong("cookie")))
        .join("; ");
    let basic = |who: &str, secret: String| {
        format!("Basic {}", STANDARD.encode(format!("{who}:{secret}")))
    };
    let with_query = format!("{path}?{form}");
    let one = |headers: Vec<(&'static str, String)>,
               method: &'static str,
               uri: String,
               body: String| {
        let router = router.clone();
        let cookie = cookie.clone();
        async move {
            let mut all = vec![("cookie", cookie)];
            all.push(("dpop", wrong("proof")));
            all.push(("iya-transaction-id", wrong("transaction")));
            all.push(("x-csrf-token", wrong("token")));
            all.push(("x-step-id", wrong("handle")));
            all.push(("origin", "https://elsewhere.example".into()));
            all.extend(headers);
            let all: Vec<(&str, &str)> =
                all.iter().map(|(k, v)| (*k, v.as_str())).collect();
            sent(&router, method, &uri, &all, body).await;
        }
    };
    let kind = |of: &str| ("content-type", of.to_string());
    let bearer = |token: String| ("authorization", format!("Bearer {token}"));
    let typed = "application/x-www-form-urlencoded";
    one(vec![bearer(wrong_jwt())], "GET", with_query, String::new()).await;
    let of_client = basic("sts-api-client", wrong("client secret"));
    let of_person = basic("dora", wrong("password"));
    let headers = vec![("authorization", of_client), kind(typed)];
    one(headers, "POST", path.clone(), form).await;
    let headers = vec![bearer(wrong("token")), kind("application/json")];
    one(headers, "POST", path.clone(), object.clone()).await;
    // One that does not parse, whose refusal may quote it.
    let headers = vec![
        ("authorization", format!("GNAP {}", wrong("token"))),
        kind("application/json"),
    ];
    one(headers, "POST", path.clone(), object.replace("\":", "\";")).await;
    let headers = vec![("authorization", of_person), kind("text/xml")];
    one(headers, "POST", path, xml).await;
}

/// The service of the test below, which starts this one by its name. The
/// values it was given for real are written where that one reads them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_that_is_read() {
    let Ok(place) = std::env::var(CHILD) else {
        return;
    };
    sts_core::log::install("sts-runtime", 20);
    let w = world_with("log-secrets", json!({ "logLevel": "debug" })).await;
    let mut real = vec![
        ("client secret", SECRET.to_string()),
        ("password", RIGHT.to_string()),
        ("token", w.token.clone()),
    ];
    let (status, made) = w.create("dora", RIGHT).await;
    assert_eq!(status, 200, "{made}");
    let (status, made) = w
        .act(
            "users/create",
            json!({ "username": "emil", "invent": false,
                    "credential": "activation",
                    "attributes": { "cn": "emil", "sn": "emil",
                        "givenName": "emil", "mail": "emil@example.org" } }),
        )
        .await;
    assert_eq!(status, 200, "{made}");
    let link = made["activationUrl"].as_str().unwrap();
    let token = link.split_once("#token=").unwrap().1.to_string();
    real.push(("activation token", token));

    // A sign-in refused, and the same one let in.
    let mut browser = Browser::new(&w.router, "");
    let (status, no) = browser.signs_in("dora", &wrong("password")).await;
    assert!(status >= 400, "{no}");
    let (status, yes) = browser.signs_in("dora", RIGHT).await;
    assert_eq!(status, 200, "{yes}");
    real.extend(browser.held());

    // The token, at the doors that read one.
    let basic = STANDARD.encode(format!("sts-api-client:{SECRET}"));
    let headers = [
        ("authorization", format!("Basic {basic}")),
        ("content-type", "application/x-www-form-urlencoded".into()),
    ];
    let headers = headers.each_ref().map(|(k, v)| (*k, v.as_str()));
    for path in ["/oauth2/introspect", "/oauth2/revoke"] {
        let body = format!("token={}", w.token);
        sent(&w.router, "POST", path, &headers, body).await;
    }
    real.push(("client credentials", basic));

    let router = &w.router;
    futures_util::stream::iter(paths())
        .for_each_concurrent(8, |path| asked_everywhere(router.clone(), path))
        .await;
    let place = PathBuf::from(place);
    let values: Vec<Json> = real
        .iter()
        .map(|(kind, value)| json!([kind, value]))
        .collect();
    std::fs::write(place, Json::Array(values).to_string()).unwrap();
    w.stack.stop().await;
}

#[tokio::test]
async fn nothing_that_lets_somebody_in_is_in_the_log() {
    let place = std::env::temp_dir()
        .join(format!("sts-log-secrets-{}", std::process::id()));
    std::fs::create_dir_all(&place).unwrap();
    let (log, told) = (place.join("log"), place.join("values"));
    let out = std::fs::File::create(&log).unwrap();
    let done = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "log_secret_tests::the_service_that_is_read"])
        .arg("--nocapture")
        .env(CHILD, &told)
        .stdin(Stdio::null())
        .stdout(out)
        .kill_on_drop(true)
        .status()
        .await
        .unwrap();
    assert!(done.success(), "the service failed; see {}", log.display());
    let given = std::fs::read_to_string(&told).unwrap();
    let given: Vec<(String, String)> = serde_json::from_str(&given).unwrap();
    let mut values: Vec<(String, String)> = WRONG
        .iter()
        .map(|(kind, value)| (format!("wrong {kind}"), value.to_string()))
        .collect();
    values.extend(given);
    // As `Basic` carries them too.
    let encoded = [
        ("dora", RIGHT.to_string()),
        ("dora", wrong("password")),
        ("sts-api-client", wrong("client secret")),
    ];
    for (who, secret) in encoded {
        let text = STANDARD.encode(format!("{who}:{secret}"));
        values.push((format!("{who}'s Basic"), text));
    }

    let text = std::fs::read_to_string(&log).unwrap();
    // The log is the whole one, and the requests were in it.
    let entered = text.matches("\"msg\":\"Entering ").count();
    assert!(entered > 50_000, "{entered} calls in the log");
    let mut found = BTreeSet::new();
    for line in text.lines() {
        for (kind, value) in &values {
            if value.len() > 5 && line.contains(value.as_str()) {
                let line = line.replace(value.as_str(), "<HERE>");
                let line: String = line.chars().take(400).collect();
                found.insert(format!("{kind}: {line}"));
            }
        }
    }
    let count = found.len();
    let first: Vec<String> = found.into_iter().take(60).collect();
    assert_eq!(count, 0, "{}", first.join("\n"));
    std::fs::remove_dir_all(&place).unwrap();
}
