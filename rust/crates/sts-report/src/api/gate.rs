// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TOKEN AT `/report-api` (`reportAuthenticate()`), in Node's order: one
//! presented (0006); this realm's (0007); not run out (0008); an access
//! token (0009), of an issuer published here (0010), for this API (0011);
//! its person not gone (0059), it not revoked and they not disabled (0012),
//! its sign-on session not ended (0013); its certificate (0014) and its key
//! (0015); a client that has to be bound; a subject and a report scope the
//! client still declares (0017); a role that authorizes it NOW (0018); and
//! the access policy for the API itself (0044).
//!
//! **A SERVICE ADMINISTRATOR'S TOKEN IN ANOTHER REALM (#1038).** A token
//! that is not this realm's and is the default realm's is checked WHOLE in
//! the default realm, by the same code. Then its subject must be a person on
//! that realm's console roster now, or it is refused (0045).
//!
//! Opaque access tokens (#501, off by default) are not ported: a handle is
//! answered 0007.

use axum::http::{header, HeaderMap, Method};
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_crypto::jws::ClaimChecks;
use sts_crypto::keys::KeyPolicy;
use sts_mgmt_api::gate::presented_token_of;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::presented::{AccessToken, Shown, Unproved};
use sts_oauth::sender_constraints::{
    access_token_refusal, dpop_bound_public_client,
};

use super::{refuse, refused, Admission, Arrived, Out, ReportApi, BASE};
use crate::js;
use crate::rights::READ_SCOPE;

const SCOPE_CHALLENGE: &str = "report:use report:admin";

/// `reportUnauthenticated()`.
fn unauthenticated(
    code: ErrorCode,
    error: &str,
    why: impl Into<String>,
) -> Out {
    let mut out = refuse(401, code, error, why);
    let challenge = format!(
        "DPoP realm=\"report-api\", error=\"{error}\", \
         scope=\"{SCOPE_CHALLENGE}\", algs=\"ES256 PS256 RS256 EdDSA\""
    );
    out.headers.push(("www-authenticate", challenge));
    out
}

fn forbidden(code: ErrorCode, error: &str, why: impl Into<String>) -> Out {
    refuse(403, code, error, why)
}

fn says(claims: &Json, name: &str) -> String {
    match &claims[name] {
        Json::Null => String::new(),
        other => js::text(other),
    }
}

/// How a request showed its token.
struct Presented<'a> {
    token: String,
    scheme: String,
    method: &'a Method,
    dpop: Option<&'a str>,
    /// Where the request was sent, as a proof names it.
    htu: String,
    /// Where this service was reached, with no realm's prefix.
    root: String,
    certificate: Option<&'a [u8]>,
    reading: bool,
}

impl ReportApi {
    // `pinnedBaseUrl()`, or the address the request reached.
    fn root(&self, headers: &HeaderMap, over_tls: bool) -> String {
        let pinned = self.parts.settings.value_of("global.publicBaseUrl");
        let pinned = pinned.as_str().trim().trim_end_matches('/').to_string();
        if !pinned.is_empty() {
            return pinned;
        }
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        let scheme = if over_tls { "https" } else { "http" };
        format!("{scheme}://{}", host.unwrap_or("localhost"))
    }

    /// `reportAuthenticate()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn authenticate(
        &self,
        arrived: &Arrived,
        id: &str,
    ) -> Result<Admission, Out> {
        let parts = &arrived.parts;
        let header =
            |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
        let (token, scheme) = presented_token_of(header("authorization"));
        if token.is_empty() {
            return Err(unauthenticated(
                codes::STS_REPORT_0006,
                "invalid_token",
                "This API takes an OAuth 2.0 access token issued to \
                 sts-report, DPoP-bound, sent as Authorization: DPoP.",
            ));
        }
        let over_tls = parts
            .extensions
            .get::<sts_http::cookie_wire::OverTls>()
            .is_some();
        let root = self.root(&parts.headers, over_tls);
        let registry = &self.parts.registry;
        let reading = matches!(parts.method, Method::GET | Method::HEAD);
        let shown = Presented {
            htu: format!(
                "{root}{}{}",
                registry.current_prefix(),
                parts.uri.path()
            ),
            root,
            token,
            scheme,
            method: &parts.method,
            dpop: header("dpop"),
            certificate: arrived.certificate.as_deref(),
            // Its status changes nothing (#2447).
            reading: reading || id == "postReportTransactionsStatus",
        };
        let admission = match self.of_the_service(&shown.token) {
            Some(default) => {
                let mut one =
                    realm::run_sync(default, || self.of_this_realm(&shown))?;
                let rights = &self.parts.reports.parts().rights;
                if one.who.application
                    || !rights.service_administrator(&one.who.username)
                {
                    return Err(forbidden(
                        codes::STS_REPORT_0045,
                        "forbidden",
                        "That access token was issued by the default realm. \
                         It reaches another realm's reports only for a \
                         service administrator: a person holding Admin Read \
                         or Admin Write on the default realm's console \
                         roster. Sign in to this realm's reports instead.",
                    ));
                }
                one.who.realm = realm::DEFAULT_ID.to_string();
                one
            }
            None => self.of_this_realm(&shown)?,
        };
        self.may_reach(&admission, parts)?;
        Ok(admission)
    }

    /// Holding a report role, as the access-control document's first rule
    /// reads it. Every definition and job is asked about again.
    fn may_reach(
        &self,
        admission: &Admission,
        parts: &axum::http::request::Parts,
    ) -> Result<(), Out> {
        let who = &admission.who;
        let rights = &self.parts.reports.parts().rights;
        let Err(why) = rights.may_reach(who, parts.method.as_str()) else {
            return Ok(());
        };
        tracing::info!(
            "report-api: the access policy refused {} {} for {}. {why}",
            parts.method,
            parts.uri.path(),
            who.username
        );
        let or_none = |all: Vec<&str>| match all.join(", ") {
            none if none.is_empty() => "(none)".to_string(),
            some => some,
        };
        Err(forbidden(
            codes::STS_REPORT_0044,
            "forbidden",
            format!(
                "The access policy refused this request. {why} This token \
                 carries {}, which is the role(s) {}. The report API needs \
                 REPORT_USE or REPORT_ADMIN; the document is on /admin/xacml \
                 and xacml.enforceAccess turns the layer off.",
                or_none(who.scope.split_whitespace().collect()),
                or_none(who.roles.iter().map(String::as_str).collect()),
            ),
        ))
    }

    fn verified(&self, realm_id: &str, token: &str) -> Option<AccessToken> {
        let keys = self.parts.keys.key_set(realm_id)?;
        let now = chrono::Utc::now().timestamp();
        AccessToken::verified(token, |jws| {
            let checks = ClaimChecks {
                now: Some(now),
                ..Default::default()
            };
            let policy = KeyPolicy::STRICT;
            let at = now as f64 * 1000.0;
            keys.verify_own_jws(jws, None, &checks, policy, "", at).ok()
        })
    }

    /// `reportServiceToken()`: the default realm, where the token is its and
    /// not the ambient realm's.
    fn of_the_service(
        &self,
        token: &str,
    ) -> Option<std::sync::Arc<realm::Realm>> {
        let here = realm::current_id();
        let not_ours = here != realm::DEFAULT_ID
            && self.verified(&here, token).is_none()
            && self.verified(realm::DEFAULT_ID, token).is_some();
        not_ours
            .then(|| self.parts.registry.get(realm::DEFAULT_ID))
            .flatten()
    }

    // The token's own rules, before what it is bound to.
    fn rules_of_the_token(
        &self,
        token: &str,
        base: &str,
        claims: &Json,
    ) -> Result<(), Out> {
        let no =
            |code, why: &str| Err(unauthenticated(code, "invalid_token", why));
        let now = chrono::Utc::now().timestamp() as f64;
        let exp = claims["exp"].as_f64().unwrap_or(0.0);
        if exp != 0.0 && exp <= now {
            let said = "That access token has expired.";
            return no(codes::STS_REPORT_0008, said);
        }
        let typ = JwtAccessTokens::typ_of(token);
        if !JwtAccessTokens::is_access_token_type(&typ) {
            let said = "That token is not an access token.";
            return no(codes::STS_REPORT_0009, said);
        }
        let tokens = &self.parts.tokens;
        if !tokens.is_hosted_issuer(&says(claims, "iss"), base) {
            return no(
                codes::STS_REPORT_0010,
                "That access token was issued by another authorization \
                 server.",
            );
        }
        // The browser sends `resource` with no slash at the end, and a
        // client that asked for one of the API's permissions has one.
        let exact = format!("{base}{BASE}");
        let ours = |one: &Json| {
            let one = one.as_str().unwrap_or("");
            one.strip_suffix('/').unwrap_or(one) == exact
        };
        let for_us = match &claims["aud"] {
            Json::Array(all) => all.iter().any(ours),
            one => ours(one),
        };
        if !for_us {
            return Err(forbidden(
                codes::STS_REPORT_0011,
                "invalid_token",
                "That access token is not for this API.",
            ));
        }
        let ports = &self.parts.ports;
        let predicate = "refusesTokenForGoneSubject";
        if ports.subject_is_gone(&says(claims, "sub"))
            && self.parts.mode.predicate(predicate) == Some(true)
        {
            return no(
                codes::STS_REPORT_0059,
                "The person this access token names no longer exists.",
            );
        }
        let jti = says(claims, "jti");
        let person = self.person_of(claims);
        if (!jti.is_empty() && ports.revoked(&jti))
            || (!person.is_empty() && ports.disabled(&person))
        {
            return no(
                codes::STS_REPORT_0012,
                "That access token has been revoked, or the account it was \
                 issued to is disabled.",
            );
        }
        let sid = if jti.is_empty() {
            jti
        } else {
            ports.session_id_of(&jti)
        };
        if !sid.is_empty() && ports.session_ended(&sid) {
            return no(
                codes::STS_REPORT_0013,
                "That access token was issued on a sign-on session that has \
                 ended.",
            );
        }
        Ok(())
    }

    // `sub` first: it cannot be given to somebody else, and a username can
    // (ASVS 5.0.0 10.3.3).
    fn person_of(&self, claims: &Json) -> String {
        let named = self.parts.ports.name_for_subject(&says(claims, "sub"));
        if named.is_empty() {
            says(claims, "username")
        } else {
            named
        }
    }

    /// `reportAuthenticateToken()`: the token's own checks, in the ambient
    /// realm.
    fn of_this_realm(&self, shown: &Presented<'_>) -> Result<Admission, Out> {
        let base =
            format!("{}{}", shown.root, self.parts.registry.current_prefix());
        let held = self.verified(&realm::current_id(), &shown.token);
        let Some(held) = held else {
            return Err(unauthenticated(
                codes::STS_REPORT_0007,
                "invalid_token",
                "That access token was not issued by this realm, or its \
                 signature does not verify.",
            ));
        };
        let token = &shown.token;
        if let Some(out) = held.refused(|claims| {
            self.rules_of_the_token(token, &base, claims).err()
        }) {
            return Err(out);
        }
        let held = held.certificate(shown.certificate).map_err(|no| {
            let code = codes::STS_REPORT_0014;
            unauthenticated(code, "invalid_token", no.description)
        })?;
        let proof = Shown {
            scheme: &shown.scheme,
            dpop: shown.dpop,
            htm: shown.method.as_str(),
            htu: &shown.htu,
            now: chrono::Utc::now().timestamp(),
            unbound_proof_too: false,
        };
        let bound = held
            .proof(&proof, self.parts.dpop.as_ref())
            .map_err(|why| self.unproved(why))?;
        let claims = &bound.claims;
        let client = says(claims, "client_id");
        let ports = &self.parts.ports;
        let settings = &self.parts.settings;
        let presented = bound.binding.constraints(
            "the report API",
            !bound.jkt.is_empty(),
            settings.value_of("global.https").as_bool(),
            dpop_bound_public_client(&client, &ports.client_method(&client)),
        );
        if let Some(no) = access_token_refusal(settings, &presented) {
            return Err(unauthenticated(no.code, no.error, no.description));
        }
        if says(claims, "sub").is_empty() {
            return Err(forbidden(
                codes::STS_REPORT_0017,
                "forbidden",
                "That access token names no subject.",
            ));
        }
        let carried = self.carried(claims, &client, shown.reading)?;
        // HELD AND CARRIED (#1030): the roles the subject holds NOW, less
        // any whose permission the token does not carry.
        let rights = &self.parts.reports.parts().rights;
        let who = rights
            .caller_of(claims, &carried)
            .map_err(|why| refused(&why))?;
        Ok(Admission {
            who,
            jti: says(claims, "jti"),
        })
    }

    fn unproved(&self, why: Unproved) -> Out {
        let failure =
            match why {
                Unproved::Scheme => return unauthenticated(
                    codes::STS_REPORT_0015,
                    "invalid_token",
                    "That access token is DPoP-bound, so it must be sent as \
                     DPoP.",
                ),
                Unproved::Proof(failure) => failure,
            };
        if !failure.need_nonce {
            let error = "invalid_dpop_proof";
            return unauthenticated(failure.code, error, failure.description);
        }
        let error = "use_dpop_nonce";
        let mut out = refuse(401, failure.code, error, failure.description);
        out.headers
            .push(("dpop-nonce", self.parts.keys.issue_nonce()));
        let challenge = "DPoP error=\"use_dpop_nonce\"".to_string();
        out.headers.push(("www-authenticate", challenge));
        out
    }

    /// The scopes that count here, each still declared by the client.
    ///
    /// `report:read` READS AND NOTHING ELSE (#2168): on any other method it
    /// is not counted at all, and one the client no longer declares is set
    /// aside, so the call goes on with what else the token carries.
    fn carried(
        &self,
        claims: &Json,
        client: &str,
        reading: bool,
    ) -> Result<Vec<String>, Out> {
        let ports = &self.parts.ports;
        let scope = says(claims, "scope");
        let mut carried: Vec<String> = scope
            .split_whitespace()
            .filter(|one| reading || *one != READ_SCOPE)
            .map(String::from)
            .collect();
        let has = |all: &[String], one: &str| all.iter().any(|s| s == one);
        let undeclared =
            has(&carried, READ_SCOPE) && !ports.declares(client, READ_SCOPE);
        if undeclared {
            carried.retain(|one| one != READ_SCOPE);
        }
        let uses = has(&carried, "report:use");
        let administers = has(&carried, "report:admin");
        let code = codes::STS_REPORT_0017;
        if undeclared && !uses && !administers {
            return Err(forbidden(
                code,
                "forbidden",
                "The client this token was issued to no longer holds a \
                 delegated permission grant of report:read \
                 (urn:sts:report-api:report:read on sts-report-api, #2168).",
            ));
        }
        if !uses && !administers && !has(&carried, READ_SCOPE) {
            let or = if reading {
                ", or report:read for a read"
            } else {
                ""
            };
            let why = format!(
                "That access token does not carry report:use or \
                 report:admin{or}."
            );
            let mut out = forbidden(code, "insufficient_scope", why);
            let challenge = format!(
                "DPoP error=\"insufficient_scope\", \
                 scope=\"{SCOPE_CHALLENGE}\""
            );
            out.headers.push(("www-authenticate", challenge));
            return Err(out);
        }
        if (uses && !ports.declares(client, "report:use"))
            || (administers && !ports.declares(client, "report:admin"))
        {
            return Err(forbidden(
                code,
                "forbidden",
                "The client this token was issued to no longer holds a \
                 delegated permission grant of that report scope \
                 (urn:sts:report-api:report:use or \
                 urn:sts:report-api:report:admin on sts-report-api, #1141).",
            ));
        }
        Ok(carried)
    }
}
