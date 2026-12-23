// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A LOGOUT TOKEN OF A PARTNER'S (OpenID Connect Back-Channel Logout 1.0
//! section 2.4; `federation_slo.ts`' `acceptLogoutToken()`): whether it is
//! one, how old it is, and whose sessions it names.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_registers::js;

const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The clock a token is read by, in milliseconds.
#[derive(Debug, Clone, Copy)]
pub struct Fresh {
    pub now_ms: f64,
    pub skew_ms: f64,
    /// How long a message of a partner's lives.
    pub lives_ms: f64,
}

/// What a Logout Token says.
#[derive(Debug, Clone, PartialEq)]
pub struct Told {
    pub sid: String,
    pub sub: String,
    pub jti: String,
    /// Until when it has to be remembered.
    pub expires_ms: f64,
}

/// Why a token is not typed as a Logout Token. `typed` is whether one that
/// is typed a plain JWT, or not at all, is refused.
#[tracing::instrument(level = "debug", skip(header))]
pub fn type_problem(header: Option<&Json>, typed: bool) -> Option<String> {
    let Some(header) = header else {
        return Some("the token's header is not base64url JSON".to_string());
    };
    let said = js::or_empty(header.get("typ"));
    let known = match said.to_lowercase().as_str() {
        "logout+jwt" | "application/logout+jwt" => true,
        "" | "jwt" => !typed,
        _ => false,
    };
    (!known).then(|| {
        format!(
            "the token is typed \"{said}\", which is not a Logout Token \
             (section 2.4 types one logout+jwt)"
        )
    })
}

/// `acceptLogoutToken()`'s checks, of claims whose signature verified.
#[tracing::instrument(level = "debug", skip_all)]
pub fn told(claims: &Json, fresh: &Fresh) -> Result<Told, (ErrorCode, String)> {
    let text = |name: &str| js::or_empty(claims.get(name));
    let (sid, sub, jti) = (text("sid"), text("sub"), text("jti"));
    let problem = if !claims["events"][EVENT].is_object() {
        "it carries no events member naming \
         http://schemas.openid.net/event/backchannel-logout with an object \
         value (step 5)"
    } else if claims.get("nonce").is_some() {
        "it carries a nonce, which a Logout Token MUST NOT (step 6), so it \
         is refused as the ID Token it may be"
    } else if sid.is_empty() && sub.is_empty() {
        "it names neither a sub nor a sid (step 4)"
    } else if !claims["jti"].is_string() || jti.is_empty() {
        "it carries no jti, and section 2.4 requires one"
    } else {
        ""
    };
    if !problem.is_empty() {
        let why = format!("the Logout Token is refused: {problem}");
        return Err((codes::STS_FED_0129, why));
    }
    let iat = claims["iat"].as_f64().map(|s| s * 1000.0);
    let recent = |iat: &f64| {
        iat - fresh.skew_ms <= fresh.now_ms
            && iat + fresh.lives_ms + fresh.skew_ms >= fresh.now_ms
    };
    let Some(iat) = iat.filter(recent) else {
        return Err((
            codes::STS_FED_0119,
            "the Logout Token's iat is missing, in the future, or older \
             than a federation message lives (federation.requestTtlMin)"
                .to_string(),
        ));
    };
    let exp = claims["exp"].as_f64().unwrap_or(0.0) * 1000.0;
    Ok(Told {
        sid,
        sub,
        jti,
        expires_ms: exp.max(iat + fresh.lives_ms) + fresh.skew_ms,
    })
}

impl Told {
    /// `matcherOf()`: whether a session's own account of its partner
    /// (`fedPartnerSession`) is one this names, of this relationship.
    // A hot path: asked of every session, so no span.
    pub fn names(&self, relationship: &str, held: &Json) -> bool {
        let is = |name: &str, said: &str| {
            said.is_empty() || js::or_empty(held.get(name)) == said
        };
        held["relationship"] == relationship
            && held["protocol"] == "oidc"
            && (!self.sid.is_empty() || !self.sub.is_empty())
            && is("sid", &self.sid)
            && is("sub", &self.sub)
    }

    /// The same, in words.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn named(&self) -> String {
        let of = |name: &str, said: &str| match said {
            "" => String::new(),
            said => format!("{name} {said}"),
        };
        let both = [of("sid", &self.sid), of("sub", &self.sub)];
        both.join(" ").trim().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_logout_token_is_that_and_recent() {
        let fresh = Fresh {
            now_ms: 1_000_000.0,
            skew_ms: 60_000.0,
            lives_ms: 600_000.0,
        };
        let of = |more: Json| {
            let mut all = json!({ "events": { EVENT: {} }, "sid": "a",
                                  "jti": "j", "iat": 1000 });
            for (name, value) in more.as_object().unwrap() {
                all[name] = value.clone();
            }
            told(&all, &fresh).map_err(|(code, _)| code)
        };
        assert_eq!(of(json!({})).unwrap().expires_ms, 1_660_000.0);
        assert_eq!(of(json!({ "iat": 340 })).unwrap().jti, "j");
        for bad in [
            json!({ "events": null }),
            json!({ "events": { EVENT: "x" } }),
            json!({ "events": { "x": {} } }),
            json!({ "nonce": null }),
            json!({ "sid": "" }),
            json!({ "jti": 7 }),
        ] {
            assert_eq!(of(bad.clone()), Err(codes::STS_FED_0129), "{bad}");
        }
        for bad in [json!(null), json!(1061), json!(339), json!("1000")] {
            let no = of(json!({ "iat": bad }));
            assert_eq!(no, Err(codes::STS_FED_0119), "{bad}");
        }
    }

    #[test]
    fn what_is_typed_as_something_else_is_that() {
        let of = |typ: &str, typed| {
            type_problem(Some(&json!({ "typ": typ })), typed).is_none()
        };
        assert!(of("logout+jwt", true) && of("JWT", false));
        assert!(of("application/logout+jwt", true));
        assert!(!of("JWT", true) && !of("at+jwt", false));
        assert!(type_problem(Some(&json!({})), true).is_some());
        assert!(type_problem(None, false).is_some());
    }

    #[test]
    fn it_names_the_sessions_of_its_own_relationship() {
        let held = json!({ "relationship": "p", "protocol": "oidc",
                           "sid": "a", "sub": "s" });
        let of = |sid: &str, sub: &str| Told {
            sid: sid.into(),
            sub: sub.into(),
            jti: String::new(),
            expires_ms: 0.0,
        };
        assert!(of("a", "").names("p", &held));
        assert!(of("", "s").names("p", &held));
        assert!(of("a", "s").names("p", &held));
        assert!(!of("a", "x").names("p", &held));
        assert!(!of("b", "").names("p", &held));
        assert!(!of("", "").names("p", &held));
        assert!(!of("a", "s").names("q", &held));
        assert!(!of("a", "").names("p", &Json::Null));
    }
}
