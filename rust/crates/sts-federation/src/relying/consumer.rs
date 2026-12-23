// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONSUMER PROVIDERS THAT ARE ASKED IN THEIR OWN WAY: Apple's client
//! secret and its name in the form, Steam's OpenID 2.0 (section 11), and
//! DiscourseConnect.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_crypto::raw_sig::hmac_sha256;
use sts_crypto::{keys, secrets, CryptoResult};
use sts_registers::people::encode_uri_component;
use url::form_urlencoded;

use super::asks::{acs_url, Parameters};
use super::flow::Flow;
use super::oauth::Sent;
use super::sign_in::Signer;
use super::Refused;
use crate::providers;
use crate::record::Record;

const OPENID2: &str = "http://specs.openid.net/auth/2.0";
const SELECT: &str = "http://specs.openid.net/auth/2.0/identifier_select";

/// Whether a relationship answers with something a nonce comes back in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn takes_nonce(record: &Record) -> bool {
    record.protocol() == "oidc"
        || providers::adapts(record, "discourse-connect")
}

/// `appleClientSecret(record)`: '' where the relationship lacks what it is
/// made of. `key` is `fedClientSigningKey`, opened.
#[tracing::instrument(level = "debug", skip_all)]
pub fn apple_client_secret(
    record: &Record,
    key: &str,
    now: i64,
) -> CryptoResult<String> {
    let team = record.trimmed("fedTeamId");
    let kid = record.trimmed("fedKeyId");
    let client = record.trimmed("fedClientId");
    if [key, team, kid, client].iter().any(|one| one.is_empty()) {
        return Ok(String::new());
    }
    let mut claims = Map::new();
    claims.insert("iss".into(), team.into());
    claims.insert("sub".into(), client.into());
    claims.insert("aud".into(), "https://appleid.apple.com".into());
    claims.insert("iat".into(), now.into());
    claims.insert("exp".into(), (now + 300).into());
    let key = keys::JwsKey::from_pem(key)?;
    let options = SignOptions {
        algorithm: Some("ES256".into()),
        keyid: Some(kid.to_string()),
        ..SignOptions::default()
    };
    sign_jws(&claims, &key, &options)
}

/// What Apple says of a person once, beside its ID Token and signed by
/// nobody: a name, and nothing a person is found by.
#[tracing::instrument(level = "debug", skip_all)]
pub fn form_source(record: &Record, params: &Sent) -> Option<Json> {
    if !providers::adapts(record, "apple-user-form-field") {
        return None;
    }
    let text: String = super::oauth::sent(params, "user")
        .chars()
        .take(4096)
        .collect();
    serde_json::from_str(&text).ok().filter(Json::is_object)
}

/// The address an answer of these comes back to, which carries the handle.
#[tracing::instrument(level = "debug", skip_all)]
pub fn return_address(base: &str, record: &Record, handle: &str) -> String {
    format!(
        "{}?state={}",
        acs_url(base, record),
        encode_uri_component(handle)
    )
}

/// `steamRequestUrl()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn steam_request(base: &str, record: &Record, handle: &str) -> String {
    let origin = url::Url::parse(base)
        .map(|at| format!("{}/", at.origin().ascii_serialization()))
        .unwrap_or_default();
    let mut p = Parameters::default();
    p.set("openid.ns", OPENID2);
    p.set("openid.mode", "checkid_setup");
    p.set("openid.return_to", return_address(base, record, handle));
    p.set("openid.realm", origin);
    p.set("openid.identity", SELECT);
    p.set("openid.claimed_id", SELECT);
    format!("{}?{}", record.text("fedSsoUrl"), p.encoded())
}

/// A Steam assertion that holds as far as it can be read: its provider has
/// still to say that it made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Steam {
    pub steamid: String,
    /// Good once.
    pub nonce: String,
    /// What its provider is asked.
    pub check: String,
}

fn steamid(claimed: &str) -> Option<&str> {
    let rest = claimed
        .strip_prefix("https://")
        .or_else(|| claimed.strip_prefix("http://"))?;
    let id = rest.strip_prefix("steamcommunity.com/openid/id/")?;
    let digits = id.len() == 17 && id.bytes().all(|b| b.is_ascii_digit());
    digits.then_some(id)
}

/// `consumeSteamAssertion()`, to where the provider is asked.
#[tracing::instrument(level = "debug", skip_all)]
pub fn steam_answer(
    base: &str,
    record: &Record,
    handle: &str,
    params: &Sent,
) -> Result<Steam, Box<Refused>> {
    let mut fields = Parameters::default();
    for (name, value) in params {
        if let (true, Some(text)) =
            (name.starts_with("openid."), value.as_str())
        {
            fields.set(name, text);
        }
    }
    let of = |name: &str| fields.get(name).unwrap_or("").to_string();
    if of("openid.mode") != "id_res" {
        return Err(Refused::new(
            400,
            codes::STS_FED_0224,
            "The sign-in was not completed",
            "Steam did not answer with an assertion. Somebody may have \
             cancelled on its page.",
        ));
    }
    let no = |why: String| {
        Refused::new(
            401,
            codes::STS_FED_0225,
            "The assertion was refused",
            format!("The assertion was refused: {why}."),
        )
    };
    let signed = of("openid.signed");
    let signed: Vec<&str> = signed.split(',').collect();
    let uncovered: Vec<&str> = [
        "op_endpoint",
        "return_to",
        "response_nonce",
        "assoc_handle",
        "claimed_id",
        "identity",
    ]
    .into_iter()
    .filter(|one| !signed.contains(one))
    .collect();
    let claimed = of("openid.claimed_id");
    let lacking = ["response_nonce", "assoc_handle", "sig"]
        .iter()
        .any(|one| of(&format!("openid.{one}")).is_empty());
    let why = if of("openid.ns") != OPENID2 {
        "it is not an OpenID 2.0 response".to_string()
    } else if of("openid.return_to") != return_address(base, record, handle) {
        "it is for another return address".to_string()
    } else if of("openid.op_endpoint") != record.text("fedTokenUrl") {
        "it names another endpoint".to_string()
    } else if lacking {
        "it lacks a field the specification requires".to_string()
    } else if !uncovered.is_empty() {
        format!("its signature does not cover {}", uncovered.join(", "))
    } else {
        String::new()
    };
    if !why.is_empty() {
        return Err(no(why));
    }
    let named = steamid(&claimed).filter(|_| claimed == of("openid.identity"));
    let Some(id) = named else {
        return Err(no("its claimed identifier is not a SteamID on Steam's \
                       host"
            .to_string()));
    };
    let (id, nonce) = (id.to_string(), of("openid.response_nonce"));
    fields.set("openid.mode", "check_authentication");
    Ok(Steam {
        steamid: id,
        nonce,
        check: fields.encoded(),
    })
}

/// Whether the provider said that it made an assertion.
// A hot path: no span.
pub fn steam_confirms(answer: &str) -> bool {
    answer.lines().any(|line| line.trim() == "is_valid:true")
}

/// The Web API's address of a person's summary, or '' where the
/// relationship has no key to ask it with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn steam_summary(record: &Record, key: &str, steamid: &str) -> String {
    let base = record.trimmed("fedUserinfoUrl");
    if key.is_empty() || base.is_empty() {
        return String::new();
    }
    format!(
        "{base}?key={}&steamids={}",
        encode_uri_component(key),
        encode_uri_component(steamid)
    )
}

fn keyed(secret: &str, text: &str) -> CryptoResult<String> {
    let made = hmac_sha256(secret.as_bytes(), text.as_bytes())?;
    Ok(made.iter().map(|b| format!("{b:02x}")).collect())
}

/// `sharedSecretFingerprint()`: what tells one secret from another without
/// being one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fingerprint(secret: &str) -> CryptoResult<String> {
    if secret.is_empty() {
        return Ok(String::new());
    }
    keyed(secret, "federation held answer")
}

/// Whether what verified a held answer is the secret there is now.
#[tracing::instrument(level = "debug", skip_all)]
pub fn same_secret(secret: &str, held: &str) -> bool {
    fingerprint(secret).is_ok_and(|now| {
        !now.is_empty()
            && secrets::constant_time_equals(now.as_bytes(), held.as_bytes())
    })
}

/// `discourseRequestUrl()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn discourse_request(
    base: &str,
    record: &Record,
    handle: &str,
    nonce: &str,
    secret: &str,
) -> CryptoResult<String> {
    let mut p = Parameters::default();
    p.set("nonce", nonce);
    p.set("return_sso_url", return_address(base, record, handle));
    let payload = STANDARD.encode(p.encoded());
    let sig = keyed(secret, &payload)?;
    Ok(format!(
        "{}?sso={}&sig={sig}",
        record.text("fedSsoUrl"),
        encode_uri_component(&payload)
    ))
}

/// `consumeDiscourseAnswer()`: what it says of the person, and what it
/// rests on.
#[tracing::instrument(level = "debug", skip_all)]
pub fn discourse_answer(
    flow: &Flow,
    params: &Sent,
    secret: &str,
) -> Result<(Map<String, Json>, Signer), Box<Refused>> {
    let no = || {
        Refused::new(
            401,
            codes::STS_FED_0229,
            "The answer was refused",
            "The answer from Discourse was not signed with the shared \
             secret, was for another sign-in, or names nobody.",
        )
    };
    let payload = super::oauth::sent(params, "sso");
    let sig = super::oauth::sent(params, "sig").to_lowercase();
    if secret.is_empty() || payload.is_empty() {
        return Err(no());
    }
    let expected = keyed(secret, payload).map_err(|_| no())?;
    if !secrets::constant_time_equals(expected.as_bytes(), sig.as_bytes()) {
        return Err(no());
    }
    let plain = sts_crypto::b64::decode_as_node(payload);
    let said: Map<String, Json> = form_urlencoded::parse(&plain)
        .map(|(name, value)| (name.into_owned(), json!(value)))
        .collect();
    let named = |name: &str| said.get(name).cloned().unwrap_or(Json::Null);
    let somebody = named("external_id").as_str().is_some_and(|s| !s.is_empty());
    if !flow.nonce_matches(&named("nonce")) || !somebody {
        return Err(no());
    }
    let fingerprint = fingerprint(secret).map_err(|_| no())?;
    Ok((said, Signer::SharedSecret { fingerprint }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(of: Json) -> Record {
        Record::from_json(&of)
    }

    fn steam() -> Record {
        record(json!({
            "fedId": "s", "fedProtocol": "oauth2", "fedProvider": "steam",
            "fedSsoUrl": "https://steamcommunity.com/openid/login",
            "fedTokenUrl": "https://steamcommunity.com/openid/login",
        }))
    }

    #[test]
    fn a_steam_assertion_is_for_this_sign_in_and_covers_what_it_says() {
        let (record, base) = (steam(), "https://sts.example");
        let id = "https://steamcommunity.com/openid/id/76561197960287930";
        let good = json!({
            "openid.ns": OPENID2, "openid.mode": "id_res",
            "openid.op_endpoint": record.text("fedTokenUrl"),
            "openid.return_to": return_address(base, &record, "fed-a"),
            "openid.response_nonce": "2026-12-01T00:00:00Zx",
            "openid.assoc_handle": "1", "openid.sig": "x",
            "openid.claimed_id": id, "openid.identity": id,
            "openid.signed": "signed,op_endpoint,claimed_id,identity,\
                              return_to,response_nonce,assoc_handle",
        });
        let read = |more: Json| {
            let mut all = good.as_object().cloned().unwrap();
            all.extend(more.as_object().cloned().unwrap());
            steam_answer(base, &record, "fed-a", &all)
        };
        let held = read(json!({ "other": "x" })).unwrap();
        assert_eq!(held.steamid, "76561197960287930");
        assert!(held.check.contains("openid.mode=check_authentication"));
        assert!(!held.check.contains("other"));
        for bad in [
            json!({ "openid.mode": "cancel" }),
            json!({ "openid.ns": "x" }),
            json!({ "openid.return_to": "https://sts.example/x" }),
            json!({ "openid.op_endpoint": "https://evil.example" }),
            json!({ "openid.sig": "" }),
            json!({ "openid.response_nonce": "" }),
            json!({ "openid.signed": "claimed_id" }),
            json!({ "openid.identity": "x" }),
            json!({ "openid.claimed_id": "x", "openid.identity": "x" }),
            json!({ "openid.claimed_id": format!("{id}1"),
                    "openid.identity": format!("{id}1") }),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
        assert!(steam_confirms("ns:x\nis_valid:true\n"));
        assert!(!steam_confirms("is_valid:false\nxis_valid:true"));
    }

    #[test]
    fn a_discourse_answer_is_signed_and_for_this_sign_in() {
        let started = Flow::default().start(true).unwrap();
        let answer = |secret: &str, all: &str| {
            let sso = STANDARD.encode(all);
            let sig = keyed(secret, &sso).unwrap();
            json!({ "sso": sso, "sig": sig })
                .as_object()
                .cloned()
                .unwrap()
        };
        let good = format!("nonce={}&external_id=7&email=a%40x", started.nonce);
        let (said, by) =
            discourse_answer(&started.flow, &answer("k", &good), "k").unwrap();
        assert_eq!(said["email"], "a@x");
        let Signer::SharedSecret { fingerprint } = by else {
            unreachable!("another signer");
        };
        assert!(same_secret("k", &fingerprint));
        assert!(!same_secret("l", &fingerprint));
        assert!(!same_secret("", ""));
        for (secret, all, held) in [
            ("other", good.as_str(), "k"),
            ("k", "nonce=n-x&external_id=7", "k"),
            ("k", &format!("nonce={}", started.nonce), "k"),
            ("k", good.as_str(), ""),
        ] {
            let sent = answer(secret, all);
            assert!(discourse_answer(&started.flow, &sent, held).is_err());
        }
    }

    #[test]
    fn apples_secret_is_made_of_all_four_or_not_at_all() {
        let none = record(json!({ "fedId": "a", "fedClientId": "c" }));
        assert_eq!(apple_client_secret(&none, "k", 0).unwrap(), "");
        let apple = record(json!({ "fedProvider": "apple" }));
        let sent =
            |text: &str| json!({ "user": text }).as_object().cloned().unwrap();
        assert!(form_source(&apple, &sent("{\"name\":{}}")).is_some());
        assert!(form_source(&apple, &sent("[1]")).is_none());
        assert!(form_source(&none, &sent("{}")).is_none());
    }
}
