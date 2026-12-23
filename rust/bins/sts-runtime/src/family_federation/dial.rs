// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BACK CHANNEL (`federation_http.ts`'s `fetchJson()` and
//! `fetchDiscovery()`, and what `federation_sp.ts` reads through them): a
//! partner's token endpoint, its profile, its keys and its discovery
//! document, through the runtime's one way out.
//!
//! An address dialled is an attribute of a relationship, or was read from
//! the document of one; nothing a request carries is dialled.

use std::time::Duration;

use axum::http::{Method, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_federation::record::Record;
use sts_federation::relying::asks::{self, Parameters};
use sts_federation::relying::fapi::Profile;
use sts_federation::relying::id_token::Keys;
use sts_federation::relying::oauth::{form_encoded, TokenRequest};
use sts_registers::js;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;
use tokio::runtime::Handle;

use crate::family::FamilyDeps;
use crate::outbound::{Answer, Ask, Effect, How, Identity, Unanswered};

/// What came of a request.
#[derive(Debug, Clone, Default)]
pub(super) struct Fetched {
    pub ok: bool,
    /// 0 where nothing answered.
    pub status: u16,
    /// `Null` where the answer was not JSON.
    pub json: Json,
    /// What it answered, JSON or not.
    pub text: String,
    pub url: String,
    pub code: Option<ErrorCode>,
    pub why: String,
    /// Whether it is certain that nothing was done there: it was not sent,
    /// or was sent elsewhere.
    pub undone: bool,
    /// The DPoP nonce it gave, and its challenge.
    pub nonce: String,
    pub challenge: String,
}

use std::io::Read as _;

impl Fetched {
    /// A request that was not sent, or not answered.
    // A hot path: no span.
    pub fn failed(
        url: &str,
        code: ErrorCode,
        why: impl Into<String>,
    ) -> Fetched {
        Fetched {
            url: url.to_string(),
            code: Some(code),
            why: why.into(),
            ..Fetched::default()
        }
    }

    /// The document, where the answer was good and is one.
    // A hot path: no span.
    pub fn document(&self) -> Option<&Json> {
        (self.ok && !self.json.is_null()).then_some(&self.json)
    }

    /// The code of a failure, or the caller's own.
    // A hot path: no span.
    pub fn code_or(&self, own: ErrorCode) -> ErrorCode {
        self.code.unwrap_or(own)
    }

    /// The partner's own error and its description.
    // A hot path: no span.
    pub fn partner_error(&self) -> (String, String) {
        (
            js::or_empty(self.json.get("error")),
            js::or_empty(self.json.get("error_description")),
        )
    }
}

/// What a request carries beside its address.
#[derive(Default)]
struct With {
    form: Option<String>,
    /// A JSON document, which changes something there.
    registers: Option<String>,
    /// Whether what is at the address is to be deleted.
    deletes: bool,
    /// What is accepted, where it is not JSON.
    accept: Option<&'static str>,
    authorization: Option<String>,
    /// A DPoP proof.
    proof: Option<String>,
    /// The certificate this service presents.
    identity: Option<Identity>,
}

/// The way out, for one request's work.
pub(super) struct Dial<'a> {
    pub deps: &'a FamilyDeps,
    pub rt: &'a Handle,
}

impl Dial<'_> {
    fn number(&self, key: &str) -> i64 {
        self.deps.settings.value_of(key).as_int()
    }

    // `dial()`.
    fn dial(&self, name: &str, url: &str, with: With) -> Fetched {
        let timeout = self.number("federation.outboundTimeoutMs");
        let cap = self.number("federation.maxResponseBytes");
        let accept = with.accept.unwrap_or("application/json");
        let mut headers = vec![("accept", accept.to_string())];
        let kind = match (&with.form, &with.registers) {
            (Some(_), _) => "application/x-www-form-urlencoded",
            (None, Some(_)) => "application/json",
            (None, None) => "",
        };
        let method = if with.deletes {
            Method::DELETE
        } else if kind.is_empty() {
            Method::GET
        } else {
            headers.push(("content-type", kind.to_string()));
            Method::POST
        };
        let effect = if with.deletes || with.registers.is_some() {
            Effect::Changes
        } else {
            Effect::Asks
        };
        let body = with.form.or(with.registers);
        if let Some(value) = with.authorization {
            headers.push(("authorization", value));
        }
        if let Some(value) = with.proof {
            headers.push(("dpop", value));
        }
        let ask = Ask {
            family: &FEDERATION,
            url,
            method,
            headers,
            body: body.unwrap_or_default().into_bytes(),
            agent: "federation",
            timeout: Duration::from_millis(
                u64::try_from(timeout).unwrap_or(0).max(1),
            ),
            cap: usize::try_from(cap).unwrap_or(0),
            ca: Vec::new(),
            identity: with.identity,
            exemption: Exemption::default(),
            signed_artifact: false,
            effect,
        };
        match self.rt.block_on(self.deps.trust.outbound.send(ask)) {
            Ok(answer) => read(url, &answer),
            Err(no) => unanswered(name, url, &no, timeout, cap),
        }
    }

    // `fetchJson()`, of an attribute that holds an address.
    fn fetch(&self, record: &Record, name: &str, with: With) -> Fetched {
        self.dial(name, record.text(name), with)
    }

    /// The token endpoint, asked for what a code stands for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token(&self, record: &Record, asked: &TokenRequest) -> Fetched {
        let authorization = asked.basic.as_ref().map(|(user, secret)| {
            let both =
                format!("{}:{}", form_encoded(user), form_encoded(secret));
            format!("Basic {}", STANDARD.encode(both))
        });
        let with = With {
            form: Some(asked.form.encoded()),
            authorization,
            ..With::default()
        };
        self.fetch(record, "fedTokenUrl", with)
    }

    /// A profile, asked for with the access token it is about.
    #[tracing::instrument(level = "debug", skip(self, record, token))]
    pub fn profile(&self, record: &Record, name: &str, token: &str) -> Fetched {
        let with = With {
            authorization: Some(format!("Bearer {token}")),
            ..With::default()
        };
        self.fetch(record, name, with)
    }

    /// A form posted with a DPoP proof.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bound(
        &self,
        name: &str,
        url: &str,
        form: &Parameters,
        proof: String,
    ) -> Fetched {
        let with = With {
            form: Some(form.encoded()),
            proof: Some(proof),
            ..With::default()
        };
        self.dial(name, url, with)
    }

    /// The token endpoint, over a connection this service presents its
    /// certificate on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn presented(
        &self,
        record: &Record,
        form: &Parameters,
        identity: Identity,
    ) -> Fetched {
        let with = With {
            form: Some(form.encoded()),
            identity: Some(identity),
            ..With::default()
        };
        self.fetch(record, "fedTokenUrl", with)
    }

    /// The profile, asked for with a token bound to that certificate.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn presented_profile(
        &self,
        record: &Record,
        token: &str,
        identity: Identity,
    ) -> Fetched {
        let with = With {
            authorization: Some(format!("Bearer {token}")),
            identity: Some(identity),
            ..With::default()
        };
        self.fetch(record, "fedUserinfoUrl", with)
    }

    /// The profile, asked for with a token bound to a DPoP key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bound_profile(
        &self,
        record: &Record,
        token: &str,
        proof: String,
    ) -> Fetched {
        let with = With {
            authorization: Some(format!("DPoP {token}")),
            proof: Some(proof),
            ..With::default()
        };
        self.fetch(record, "fedUserinfoUrl", with)
    }

    /// `queryTokenProfile()`: a profile whose address carries the access
    /// token, which is therefore told to nobody. The answer may be
    /// compressed whether or not that was asked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn profile_by_address(&self, record: &Record, token: &str) -> Fetched {
        let mut asked = Parameters::default();
        asked.set("access_token", token);
        let address = record.trimmed("fedUserinfoUrl");
        self.published("fedUserinfoUrl", &asked.after(address), None)
    }

    /// `fetchPublished()`: an address with something in it that is not to be
    /// shown. A form is posted, and its answer is text.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn published(
        &self,
        name: &str,
        url: &str,
        form: Option<String>,
    ) -> Fetched {
        let with = With {
            form,
            ..With::default()
        };
        let mut out = self.dial(name, url, with);
        out.url = url.split('?').next().unwrap_or("").to_string();
        out
    }

    /// What a host says of an identifier (RFC 7033).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn web_finger(&self, url: &str) -> Fetched {
        let with = With {
            accept: Some("application/jrd+json, application/json"),
            ..With::default()
        };
        let mut out = self.dial("the WebFinger host", url, with);
        out.url = url.split('?').next().unwrap_or("").to_string();
        out
    }

    /// A client registered (RFC 7591 section 3.1). In no unit of work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(&self, url: &str, metadata: &Json) -> Fetched {
        let with = With {
            registers: Some(metadata.to_string()),
            ..With::default()
        };
        self.dial("fedRegistrationUrl", url, with)
    }

    /// A client's registration deleted (RFC 7592 section 2.3). In no unit
    /// of work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unregister(&self, url: &str, token: &str) -> Fetched {
        let with = With {
            deletes: true,
            authorization: Some(format!("Bearer {token}")),
            ..With::default()
        };
        self.dial("registration_client_uri", url, with)
    }

    /// `discovered(record, issuer)`: the endpoints the partner's document names, as
    /// the attributes of the relationship they stand in for. `issuer` is one
    /// that was found within the partner's own, or ''.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn discovered(
        &self,
        record: &Record,
        issuer: &str,
    ) -> Result<Json, (ErrorCode, String)> {
        let peer = match issuer {
            "" => record.trimmed("fedPeer"),
            found => found,
        };
        let url = format!(
            "{}/.well-known/openid-configuration",
            peer.trim_end_matches('/')
        );
        let name = "the discovery document of fedPeer";
        let answer = self.dial(name, &url, With::default());
        let Some(doc) = answer.document().filter(|d| d.is_object()) else {
            let why = match answer.why.as_str() {
                "" => "it is not a JSON object",
                why => why,
            };
            return Err((
                codes::STS_FED_0203,
                format!(
                    "The discovery document at {url} could not be read: {why}"
                ),
            ));
        };
        let named = |name: &str| js::or_empty(doc.get(name));
        if named("issuer") != peer {
            return Err((
                codes::STS_FED_0204,
                format!(
                    "The discovery document names the issuer \"{}\", and \
                     this relationship is with \"{peer}\". OpenID Connect \
                     Discovery 1.0 section 4.3 requires them to be \
                     identical, so nothing in the document is used: a \
                     configuration another issuer published is how one \
                     provider would impersonate another.",
                    named("issuer")
                ),
            ));
        }
        let lacking: Vec<&str> = ["authorization_endpoint", "jwks_uri"]
            .into_iter()
            // One that is no web address is none.
            .filter(|name| !asks::is_web(&named(name)))
            .collect();
        if !lacking.is_empty() {
            return Err((
                codes::STS_FED_0203,
                format!(
                    "The discovery document names no {}, which OpenID \
                     Connect Discovery 1.0 section 3 requires.",
                    lacking.join(" and ")
                ),
            ));
        }
        // Where a client that presents a certificate is to ask (RFC 8705
        // section 5).
        let mutual = Profile::of(record).is_some_and(Profile::uses_mutual_tls);
        let aliases = &doc["mtls_endpoint_aliases"];
        let endpoint = |name: &str| match aliases[name].as_str() {
            Some(alias) if mutual && !alias.is_empty() => alias.to_string(),
            _ => named(name),
        };
        let mut out = json!({
            "fedSsoUrl": named("authorization_endpoint"),
            "fedTokenUrl": endpoint("token_endpoint"),
            "fedUserinfoUrl": endpoint("userinfo_endpoint"),
            "fedJwksUri": named("jwks_uri"),
            "fedRegistrationUrl": named("registration_endpoint"),
            "fedParUrl": endpoint("pushed_authorization_request_endpoint"),
        });
        if !issuer.is_empty() {
            out["fedPeer"] = issuer.into();
        }
        Ok(out)
    }

    /// `keysFor(record)`: the partner's keys. The relationship's own where
    /// the `federation-jwt` use case keeps them, and those of the key sets
    /// bound to it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keys(&self, record: &Record) -> Result<Keys, (ErrorCode, String)> {
        let sources = self
            .deps
            .trust
            .truststores
            .key_sources("federation-jwt", "federation", record.id(), None)
            .map_err(|fault| (codes::STS_FED_0042, fault.to_string()))?;
        let mut keys = Vec::new();
        let mut from: Vec<String> = Vec::new();
        let mut first_no = None;
        let own = if sources.registered {
            self.registered(record)
        } else {
            Err((
                codes::STS_FED_0031,
                "the federation-jwt use case leaves this relationship's own \
                 keys out, and no key set bound to it gave a key"
                    .to_string(),
            ))
        };
        match own {
            Ok((own, name)) => {
                keys.extend(own);
                from.push(name.to_string());
            }
            Err(no) => first_no = Some(no),
        }
        for set in sources.sets {
            let Some(uri) = &set.uri else {
                keys.extend(set.keys.unwrap_or_default());
                from.push(set.name);
                continue;
            };
            let answer = self.dial("fedJwksUri", uri, With::default());
            match answer.document().and_then(|d| d["keys"].as_array()) {
                Some(all) => {
                    keys.extend(all.iter().cloned());
                    from.push(set.name);
                }
                None => {
                    let why = format!(
                        "the key set \"{}\" at {uri} could not be fetched: {}",
                        set.name, answer.why
                    );
                    first_no.get_or_insert((
                        answer.code_or(codes::STS_FED_0056),
                        why,
                    ));
                }
            }
        }
        match first_no {
            Some(no) if keys.is_empty() => Err(no),
            _ => Ok(Keys {
                keys,
                from: from.join(", "),
            }),
        }
    }

    // `registeredKeysFor(record)`.
    fn registered(
        &self,
        record: &Record,
    ) -> Result<(Vec<Json>, &'static str), (ErrorCode, String)> {
        let pasted = record.trimmed("fedJwks");
        if !pasted.is_empty() {
            let parsed: Json = serde_json::from_str(pasted).map_err(|e| {
                (
                    codes::STS_FED_0030,
                    format!("fedJwks on this relationship is not JSON: {e}"),
                )
            })?;
            let keys = match parsed.get("keys").and_then(Json::as_array) {
                Some(all) => all.clone(),
                None if parsed["kty"].is_string() => vec![parsed],
                None => Vec::new(),
            };
            return Ok((keys, "fedJwks"));
        }
        if record.trimmed("fedJwksUri").is_empty() {
            return Err((
                codes::STS_FED_0031,
                "neither fedJwks nor fedJwksUri is configured, so there is \
                 no key to verify the token with"
                    .to_string(),
            ));
        }
        let answer = self.fetch(record, "fedJwksUri", With::default());
        let Some(document) = answer.document() else {
            return Err((
                answer.code_or(codes::STS_FED_0056),
                format!(
                    "the JWKS at {} could not be fetched: {}",
                    answer.url, answer.why
                ),
            ));
        };
        let keys = document["keys"].as_array().cloned().unwrap_or_default();
        Ok((keys, "fedJwksUri"))
    }
}

// A body that arrived compressed, up to `PROFILE_OPENED_MAX` of it.
fn opened(body: &[u8]) -> Option<Vec<u8>> {
    if !body.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let most = sts_federation::surface::number("PROFILE_OPENED_MAX") as u64;
    let mut out = Vec::new();
    let from = flate2::read::GzDecoder::new(body);
    let read = std::io::Read::read_to_end(&mut from.take(most + 1), &mut out);
    (read.is_ok() && out.len() as u64 <= most).then_some(out)
}

// An answer, whatever its status. A partner's error is JSON too, and is
// what the page shows.
fn read(url: &str, answer: &Answer) -> Fetched {
    let status = answer.status;
    let location = answer.header("location");
    if (300..400).contains(&status) && !location.is_empty() {
        let failed = Fetched::failed(
            url,
            codes::STS_FED_0049,
            format!(
                "it answered {status} redirecting to \"{location}\", and \
                 this service does not follow a redirect on a back-channel \
                 request — the credential in the Authorization header would \
                 go wherever that pointed"
            ),
        );
        return Fetched {
            undone: true,
            ..failed
        };
    }
    let opened = opened(&answer.body);
    let body = opened.as_deref().unwrap_or(&answer.body);
    let json = serde_json::from_slice(body).unwrap_or(Json::Null);
    let ok = StatusCode::from_u16(status).is_ok_and(|s| s.is_success());
    let mut out = Fetched {
        ok,
        status,
        text: String::from_utf8_lossy(body).into_owned(),
        url: url.to_string(),
        json,
        nonce: answer.header("dpop-nonce").to_string(),
        challenge: answer.header("www-authenticate").to_string(),
        ..Fetched::default()
    };
    if !ok {
        let error = out.partner_error().0;
        let space = if error.is_empty() { "" } else { " " };
        out.code = Some(codes::STS_FED_0051);
        out.why = format!("it answered {status}{space}{error}");
    }
    out
}

fn unanswered(
    name: &str,
    url: &str,
    no: &Unanswered,
    timeout: i64,
    cap: i64,
) -> Fetched {
    let (own, why) = match no.how {
        How::Off => (
            codes::STS_FED_0047,
            "federation.outbound is off, so this service makes no \
             back-channel request at all. SAML, SAML 1.1 and WS-Federation \
             need none; an OIDC partner can be used with \
             fedResponseType=id_token and its keys in fedJwks"
                .to_string(),
        ),
        How::Url => (
            codes::STS_FED_0048,
            format!("{name} cannot be dialled: {}", no.why),
        ),
        How::Host => (
            codes::STS_FED_0255,
            format!("{name} cannot be dialled: {}", no.why),
        ),
        How::TooLarge => (
            codes::STS_FED_0050,
            format!(
                "it answered with more than {cap} bytes \
                 (federation.maxResponseBytes), which is not a token \
                 response, a UserInfo document or a JWKS"
            ),
        ),
        How::TimedOut => (
            codes::STS_FED_0054,
            format!(
                "it did not answer within {timeout}ms \
                 (federation.outboundTimeoutMs). A browser is waiting on \
                 this request, which is why the wait is short"
            ),
        ),
        How::Build | How::InUnit => (
            codes::STS_FED_0053,
            format!("the request could not be built: {}", no.why),
        ),
        How::Peer | How::Network => (codes::STS_FED_0055, no.why.clone()),
    };
    let undone = matches!(
        no.how,
        How::Off | How::Url | How::Host | How::Build | How::InUnit
    );
    Fetched {
        undone,
        ..Fetched::failed(url, no.code.unwrap_or(own), why)
    }
}
