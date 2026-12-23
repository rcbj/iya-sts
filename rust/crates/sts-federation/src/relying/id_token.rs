// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ID TOKEN (`verifyIdToken()`): what OpenID Connect Core 1.0 section
//! 3.1.3.7 asks of one, in the order Node asks it.

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_crypto::jws_alg::id_token_half_hash;
use sts_crypto::keys::JwsKey;
use sts_crypto::secrets::constant_time_equals;
use sts_registers::applications::record::iso_string;
use sts_registers::js;

use super::flow::Flow;
use super::jwt::{Expected, Rules, Verified};
use super::Refused;
use crate::providers;
use crate::record::Record;

/// What came beside the token, which its hashes answer for. '' for what did
/// not.
#[derive(Debug, Clone, Default)]
pub struct Beside {
    /// It came through the browser.
    pub front: bool,
    pub code: String,
    pub access_token: String,
    pub state: String,
}

/// The partner's keys, and where they are from, for the page.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Keys {
    pub keys: Vec<Json>,
    pub from: String,
}

/// `partnerAuthStale(seconds)`, under `federation.maxPartnerAuthAgeS`.
#[tracing::instrument(level = "debug")]
pub fn stale(limit: i64, now: i64, at: f64) -> bool {
    limit > 0 && !(at > 0.0 && now as f64 - at <= limit as f64)
}

/// `partnerAuthStale()`'s refusal.
#[tracing::instrument(level = "debug")]
pub fn too_long_ago() -> Box<Refused> {
    Refused::new(
        401,
        codes::STS_FED_0240,
        "The sign-in was refused",
        "The partner authenticated this person too long ago.",
    )
}

/// `verifyIdToken()`, once the token is open: its claims, and the key it
/// verified under.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check(
    record: &Record,
    flow: &Flow,
    token: &str,
    keys: &Keys,
    beside: &Beside,
    rules: &Rules,
    ours: &dyn Fn(&JwsKey) -> bool,
) -> Result<Verified, Box<Refused>> {
    let client = record.text("fedClientId");
    let expected = Expected {
        issuers: providers::issuers_for(record, token),
        audience: client.to_string(),
        algorithm: record.text("fedIdTokenSignedResponseAlg").to_string(),
    };
    let unset = |text: &str| match text {
        "" => "(unset)".to_string(),
        set => set.to_string(),
    };
    let verified = rules.verify(token, &keys.keys, &expected, ours).map_err(
        |(code, why)| {
            Refused::new(
                401,
                code,
                "The ID Token did not verify",
                format!(
                    "{why}. It is checked against the keys in {} on this \
                     relationship, with aud={} and iss={}.",
                    keys.from,
                    unset(client),
                    unset(record.text("fedPeer"))
                ),
            )
        },
    )?;
    claims(record, flow, &verified, beside, rules)?;
    let at = verified.claims["auth_time"].as_f64().unwrap_or(0.0);
    if stale(rules.max_auth_age, rules.now, at) {
        return Err(too_long_ago());
    }
    Ok(verified)
}

fn claims(
    record: &Record,
    flow: &Flow,
    verified: &Verified,
    beside: &Beside,
    rules: &Rules,
) -> Result<(), Box<Refused>> {
    let c = &verified.claims;
    if c["sub"].as_str().unwrap_or("").is_empty() {
        return Err(Refused::new(
            401,
            codes::STS_FED_0195,
            "The ID Token names nobody",
            "It carries no sub, which OpenID Connect Core 1.0 section 2 \
             makes REQUIRED: the subject is the one thing an ID Token is \
             for.",
        ));
    }
    let (iat, exp) = (c["iat"].as_f64(), c["exp"].as_f64());
    let (Some(iat), Some(_)) = (iat, exp) else {
        let which = if iat.is_none() { "iat" } else { "exp" };
        return Err(Refused::new(
            401,
            codes::STS_FED_0196,
            "The ID Token has no lifetime",
            format!(
                "It carries no {which} (as a number), and OpenID Connect \
                 Core 1.0 section 2 makes both REQUIRED: a token without \
                 them cannot be told fresh from one issued at any time."
            ),
        ));
    };
    let client = record.text("fedClientId");
    let audiences = c["aud"].as_array().map_or(1, Vec::len);
    let azp = c.get("azp");
    let other = azp.is_some_and(|azp| js::unless_null(Some(azp)) != client);
    if other || (audiences > 1 && !azp.is_some_and(js::truthy)) {
        let why = if other {
            format!(
                "Its azp is \"{}\", and this service's client_id at the \
                 partner is \"{client}\" (OpenID Connect Core 1.0 section \
                 3.1.3.7 step 5).",
                js::unless_null(azp)
            )
        } else {
            format!(
                "It names {audiences} audiences and no azp (OpenID Connect \
                 Core 1.0 section 3.1.3.7 step 4)."
            )
        };
        return Err(Refused::new(
            401,
            codes::STS_FED_0197,
            "The ID Token was issued to another party",
            why,
        ));
    }
    if flow.expects_nonce() {
        let Some(nonce) = c.get("nonce") else {
            return Err(Refused::new(
                401,
                codes::STS_FED_0198,
                "The ID Token carries no nonce",
                "This sign-in sent a nonce, and OpenID Connect Core 1.0 \
                 section 3.1.3.7 step 11 requires the ID Token to carry it \
                 back. Without it nothing ties the token to this request: a \
                 token issued for another one would be indistinguishable.",
            ));
        };
        if !flow.nonce_matches(nonce) {
            return Err(Refused::new(
                401,
                codes::STS_FED_0039,
                "The ID Token answers a different request",
                "Its nonce is not the one this sign-in sent. A replayed ID \
                 Token looks exactly like this.",
            ));
        }
    }
    issued_for_this(flow, iat, rules)?;
    hashes(c, &verified.algorithm, beside)
}

// `iat` against this sign-in: not in the future, and not before it began.
fn issued_for_this(
    flow: &Flow,
    iat: f64,
    rules: &Rules,
) -> Result<(), Box<Refused>> {
    let (skew, now) = (rules.skew as f64, rules.now as f64);
    let started = (flow.started_at / 1000.0).floor();
    let early = started > 0.0 && iat < started - skew;
    let late = iat > now + skew;
    if !early && !late {
        return Ok(());
    }
    let instant = |s: f64| iso_string((s * 1000.0) as i64);
    let when = if late {
        ", in the future".to_string()
    } else {
        format!(", before this sign-in began ({})", instant(started))
    };
    Err(Refused::new(
        401,
        codes::STS_FED_0253,
        "The ID Token was not issued for this sign-in",
        format!(
            "Its iat is {}{when}, beyond the {} seconds oauth2.clockSkewS \
             allows. OpenID Connect Core 1.0 section 3.1.3.7 step 10 lets a \
             client refuse a token issued too far from the current time; one \
             older than the request it answers is a replay or a partner's \
             clock gone wrong.",
            instant(iat),
            rules.skew
        ),
    ))
}

// `c_hash`, `at_hash`, `s_hash`: each required of what came through the
// browser, and held to where the token carries it anywhere else.
fn hashes(c: &Json, alg: &str, beside: &Beside) -> Result<(), Box<Refused>> {
    for (claim, value, what, code) in [
        ("c_hash", &beside.code, "code", codes::STS_FED_0199),
        (
            "at_hash",
            &beside.access_token,
            "access token",
            codes::STS_FED_0200,
        ),
        ("s_hash", &beside.state, "state", codes::STS_FED_0248),
    ] {
        let sent = c.get(claim);
        if value.is_empty() || (sent.is_none() && !beside.front) {
            continue;
        }
        let wanted = id_token_half_hash(value, alg);
        let held = js::or_empty(sent);
        if constant_time_equals(held.as_bytes(), wanted.as_bytes()) {
            continue;
        }
        let why = match sent {
            None if claim == "s_hash" => format!(
                "It carries no {claim}, which FAPI 1.0 Advanced (Part 2, \
                 section 5.1.1) requires of the ID Token it uses as a \
                 detached signature"
            ),
            None => format!(
                "It carries no {claim}, which OpenID Connect Core 1.0 \
                 requires of an ID Token the authorization endpoint sends \
                 beside a {what} (sections 3.2.2.10 and 3.3.2.11)"
            ),
            Some(_) => format!(
                "Its {claim} is not the left half of the {what}'s hash \
                 under {alg}"
            ),
        };
        return Err(Refused::new(
            401,
            code,
            format!("The ID Token does not vouch for the {what}"),
            format!(
                "{why}: without it a {what} substituted on the way here \
                 would be accepted as this person's."
            ),
        ));
    }
    Ok(())
}

/// `finishOidc()`'s comparison: the token endpoint's ID Token names whom
/// the authorization endpoint's did (Core section 3.3.3.6).
#[tracing::instrument(level = "debug", skip_all)]
pub fn same_person(front: &Json, back: &Json) -> Result<(), Box<Refused>> {
    if front["iss"] == back["iss"] && front["sub"] == back["sub"] {
        return Ok(());
    }
    let said = |c: &Json, name: &str| js::unless_null(c.get(name));
    Err(Refused::new(
        401,
        codes::STS_FED_0201,
        "The two ID Tokens name different people",
        format!(
            "The ID Token the authorization endpoint sent names iss \"{}\" \
             and sub \"{}\"; the one the token endpoint returned for its \
             code names iss \"{}\" and sub \"{}\". OpenID Connect Core 1.0 \
             section 3.3.3.6 requires them to be identical.",
            said(front, "iss"),
            said(front, "sub"),
            said(back, "iss"),
            said(back, "sub")
        ),
    ))
}
