// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! FAPI 2.0 HTTP SIGNATURES at the resource servers
//! (`oauth-oidc/http_signatures.ts`): signed requests verified, responses
//! signed. This is the policy; `sts_crypto::httpsig` is the mechanism, and
//! `sts_http::call_log` holds the message and signs the answer as it leaves.
//!
//! **A SIGNATURE THAT IS PRESENT IS VERIFIED IN EVERY SETTING.** A client
//! that signed a request believes the signature protects it.
//! `oauth2.httpSignatures` decides only whether an UNSIGNED one is refused
//! and whether answers are signed; `oauthHttpSignedRequests` on an
//! application asks for both of that client alone.
//!
//! It is asked last at `presentedAccessToken()`'s door ([`UserInfo::
//! presented`]), after the token, its binding and the step-up: UserInfo,
//! SCIM, the Shared Signals endpoints and the credential endpoints all pass
//! it. A signed request whose message this process does not hold is refused
//! and never taken for an unsigned one.
//!
//! A realm key in the security module signs as any other: every signature
//! is awaited here.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::httpsig::{self, Expectation, Request, Response};
use sts_crypto::structured_fields::{self as sf, Bare, InnerList, Item};
use sts_http::call_log::{self, field_lines, Received, ReplySigner};

use crate::answer::Answer;
use crate::token_endpoint::TokenEndpoint;
use crate::userinfo::{vci_error, UserInfo};

/// The draft's two tags (sections 5.3.1.1 and 5.3.2.1).
const REQUEST_TAG: &str = "fapi-2-request";
const RESPONSE_TAG: &str = "fapi-2-response";
/// The label a response signature is given; any key is legal (RFC 9421
/// section 4).
const RESPONSE_LABEL: &str = "fapi";
const DIGESTS: [&str; 2] = ["sha-256", "sha-512"];

fn named(name: &str) -> Item {
    Item {
        value: Bare::String(name.to_string()),
        params: Vec::new(),
    }
}

/// The request as RFC 9421 reads it: the target URI is the address it
/// arrived on, the realm's prefix once.
struct Message {
    method: String,
    target_uri: String,
    headers: Vec<(String, String)>,
}

impl Message {
    fn of(received: &Received, base: &str) -> Message {
        let origin = base.strip_suffix(received.prefix.as_str());
        Message {
            method: received.method.clone(),
            target_uri: format!(
                "{}{}",
                origin.unwrap_or(base),
                received.target
            ),
            headers: field_lines(&received.headers),
        }
    }

    fn request(&self) -> Request<'_> {
        Request {
            method: &self.method,
            target_uri: &self.target_uri,
            headers: &self.headers,
        }
    }

    /// Whether a signature carries the draft's tag. One that does not parse
    /// counts, so that it is verified and refused rather than ignored.
    fn signed(&self) -> bool {
        let request = self.request();
        if request.field("signature-input").is_none()
            && request.field("signature").is_none()
        {
            return false;
        }
        httpsig::parse_signatures(&request).map_or(true, |all| {
            all.iter().any(|one| one.tag() == Some(REQUEST_TAG))
        })
    }

    /// The `keyid` of the first signature with the draft's tag.
    fn key_id(&self) -> Option<String> {
        let all = httpsig::parse_signatures(&self.request()).ok()?;
        let one = all.iter().find(|one| one.tag() == Some(REQUEST_TAG))?;
        one.key_id().map(str::to_string)
    }
}

/// The signature of a request that verified: what its answer covers too.
struct Verified {
    label: String,
    components: Vec<Item>,
}

/// Why a request is refused.
type Refused = (ErrorCode, String);

/// `refuseRequest()`: every failure is a 401 under the scheme the token was
/// presented with, as the draft says.
fn refusal(scheme: &str, (code, why): Refused) -> Answer {
    tracing::warn!("{}FAPI 2.0 HTTP Signatures: {why}", tag(code));
    let mut answer = vci_error(code, 401, "invalid_request", &why);
    let scheme = if scheme == "dpop" { "DPoP" } else { "Bearer" };
    answer.set(
        "WWW-Authenticate",
        &format!("{scheme} error=\"invalid_request\""),
    );
    answer
}

impl UserInfo {
    /// `atResource()`: holds a request to the profile once its access token
    /// was accepted, and has its answer signed where one is owed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn hold_to_signatures(
        &self,
        base: &str,
        scheme: &str,
        claims: &Json,
        r#where: &str,
    ) -> Result<(), Answer> {
        let settings = &self.tokens.settings;
        let mode = settings.value_of("oauth2.httpSignatures");
        let mode = mode.as_str();
        let client = ["client_id", "azp"]
            .iter()
            .filter_map(|name| claims[*name].as_str())
            .find(|id| !id.is_empty())
            .unwrap_or("");
        let (known, own) = match client {
            "" => (false, false),
            id => self.tokens.clients.http_signatures_of(id),
        };
        let received = call_log::received();
        let message = received.as_ref().map(|r| Message::of(r, base));
        let signed = message.as_ref().is_some_and(Message::signed);
        if !signed && (own || mode == "require-requests") {
            let who = if own {
                "the client's oauthHttpSignedRequests"
            } else {
                "oauth2.httpSignatures is require-requests"
            };
            let why = format!(
                "this resource requires a signed request ({who}), and this \
                 one carries no HTTP message signature tagged \
                 \"{REQUEST_TAG}\" (FAPI 2.0 HTTP Signatures section \
                 5.3.1.2)."
            );
            return Err(refusal(scheme, (codes::STS_OAUTH_0939, why)));
        }
        let (Some(received), Some(message)) = (received, message) else {
            return Ok(());
        };
        let mut verified = None;
        if signed {
            if !known {
                let who = match client {
                    "" => "no client".to_string(),
                    id => format!(
                        "the client \"{id}\", which no application here \
                         registers"
                    ),
                };
                let why = format!(
                    "the request is signed, and its access token names \
                     {who}, so there is no registered key to verify the \
                     signature with (FAPI 2.0 HTTP Signatures section \
                     5.3.1.2)."
                );
                return Err(refusal(scheme, (codes::STS_OAUTH_0941, why)));
            }
            let held = self.verified(client, &received, &message).await;
            verified = Some(held.map_err(|no| refusal(scheme, no))?);
        }
        if own || verified.is_some() || !["", "off"].contains(&mode) {
            let reply = Reply {
                tokens: self.tokens.clone(),
                message,
                verified,
            };
            if !call_log::sign_reply(Arc::new(reply)) {
                tracing::debug!("{}: no answer to sign.", r#where);
            }
        }
        Ok(())
    }

    /// The request's signature, with a key the client registered.
    async fn verified(
        &self,
        client: &str,
        received: &Received,
        message: &Message,
    ) -> Result<Verified, Refused> {
        let request = message.request();
        let has = |name: &str| received.headers.contains_key(name);
        // Read off the framing as well as the bytes, so that a body this
        // process holds none of still asks for a digest, and fails it.
        let declared = has("transfer-encoding")
            || request
                .field("content-length")
                .is_some_and(|n| n.trim() != "0");
        let with_content = declared || !received.body.is_empty();
        if with_content {
            let digest = request.field("content-digest");
            httpsig::verify_content_digest(
                digest.as_deref(),
                &received.body,
                &DIGESTS,
            )
            .map_err(|no| {
                let what = "the request's Content-Digest does not hold: ";
                (no.code, format!("{what}{}", no.why))
            })?;
        }
        let mut components = vec!["@method", "@target-uri", "authorization"];
        if has("dpop") {
            components.push("dpop");
        }
        if with_content {
            components.push("content-digest");
        }
        let refused = |why: String| {
            format!("the request's HTTP message signature is refused: {why}")
        };
        // The key the signature names; one that names none has none.
        let kid = message.key_id().unwrap_or_default();
        let registered = self.tokens.clients.client_config_of(client);
        let header = serde_json::json!({ "kid": kid });
        let keys = match kid.is_empty() {
            true => Vec::new(),
            false => self
                .tokens
                .auth
                .keys_for(client, &registered, &header)
                .await
                .map_err(|no| (no.code, refused(no.description)))?,
        };
        let key = keys.iter().find(|one| one.kid == kid);
        let algorithm = key.and_then(|one| one.jwk["alg"].as_str());
        if key.is_some() && algorithm.is_none() {
            let why = "No signature algorithm was named, by the caller or \
                       by an alg parameter (RFC 9421 section 3.1 step 1).";
            return Err((codes::STS_KEYS_0133, refused(why.to_string())));
        }
        let policy = sts_crypto::signature_policy::installed();
        let settings = &self.tokens.settings;
        let expectation = Expectation {
            tag: REQUEST_TAG,
            keyid: Some(&kid),
            key: key.map(|one| &one.key),
            algorithm,
            now: self.tokens.clock.now_s(),
            max_age_s: settings
                .value_of("oauth2.httpSignatureMaxAgeS")
                .as_int(),
            components: &components,
            policy: &*policy,
        };
        let held = httpsig::verify(&request, &expectation)
            .map_err(|no| (no.code, refused(no.why)))?;
        let first = held.into_iter().next().ok_or_else(|| {
            let why = "no signature verified.".to_string();
            (codes::STS_OAUTH_0940, refused(why))
        })?;
        Ok(Verified {
            label: first.label,
            components: first.components,
        })
    }
}

/// Signs one answer (section 5.3.2.1) with the realm's key for
/// `oauth2.httpSignatureResponseAlg`.
struct Reply {
    tokens: Arc<TokenEndpoint>,
    message: Message,
    verified: Option<Verified>,
}

/// One component, covered once whatever the order of its parameters.
fn add(covered: &mut Vec<Item>, item: Item) {
    let same = |held: &Item| {
        held.value == item.value
            && held.params.len() == item.params.len()
            && held.params.iter().all(|p| item.params.contains(p))
    };
    if !covered.iter().any(same) {
        covered.push(item);
    }
}

impl Reply {
    /// The components covered: the answer's own, then the request's with
    /// `;req` — the draft's three, everything its signature covered (RFC
    /// 9421 section 2.4's SHOULD), and that signature's own two members
    /// (the draft's "shall").
    fn covered(&self, has_type: bool, has_content: bool) -> Vec<Item> {
        let mut all = vec![named("@status")];
        if has_type {
            all.push(named("content-type"));
        }
        if has_content {
            all.push(named("content-digest"));
        }
        let flag = || ("req".to_string(), Bare::Boolean(true));
        let mut of_request = vec![named("@method"), named("@target-uri")];
        if self.message.request().field("content-digest").is_some() {
            of_request.push(named("content-digest"));
        }
        if let Some(held) = &self.verified {
            of_request.extend(held.components.iter().cloned());
        }
        for mut item in of_request {
            if sf::param(&item.params, "req").is_none() {
                item.params.push(flag());
            }
            add(&mut all, item);
        }
        if let Some(held) = &self.verified {
            // `;req` first, as the draft writes these two.
            for name in ["signature", "signature-input"] {
                let mut item = named(name);
                let key = Bare::String(held.label.clone());
                item.params = vec![flag(), ("key".to_string(), key)];
                add(&mut all, item);
            }
        }
        all
    }

    async fn signature(
        &self,
        status: u16,
        mut headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<Vec<(&'static str, String)>, String> {
        let mut out = Vec::new();
        if !body.is_empty() {
            let digest = httpsig::content_digest(body);
            headers.retain(|(name, _)| name != "content-digest");
            headers.push(("content-digest".to_string(), digest.clone()));
            out.push(("content-digest", digest));
        }
        let alg = self
            .tokens
            .settings
            .value_of("oauth2.httpSignatureResponseAlg");
        let alg = Some(alg.as_str()).filter(|name| !name.is_empty());
        let alg = alg.unwrap_or("ES256");
        let policy = sts_crypto::signature_policy::installed();
        httpsig::signable(alg, &*policy).map_err(|no| no.why)?;
        let has_type = headers.iter().any(|(name, _)| name == "content-type");
        let items = self.covered(has_type, !body.is_empty());
        let created = self.tokens.clock.now_s();
        let covered_by = |kid: &str| InnerList {
            items: items.clone(),
            params: vec![
                ("created".to_string(), Bare::Integer(created)),
                ("keyid".to_string(), Bare::String(kid.to_string())),
                ("tag".to_string(), Bare::String(RESPONSE_TAG.to_string())),
            ],
        };
        let request = self.message.request();
        let response = Response {
            status,
            headers: &headers,
            request: &request,
        };
        let octets = |kid: &str| {
            httpsig::response_base(&response, &covered_by(kid))
                .map(String::into_bytes)
                .map_err(|no| no.why)
        };
        let (kid, signature) =
            self.tokens.signer.sign_octets(alg, &octets).await?;
        let (input, signature) = httpsig::signature_fields(
            RESPONSE_LABEL,
            &covered_by(&kid),
            signature,
        );
        out.push(("signature-input", input));
        out.push(("signature", signature));
        Ok(out)
    }
}

impl ReplySigner for Reply {
    // `signResponse()`. An answer that cannot be signed still goes out; a
    // client that requires a signature refuses an unsigned one.
    #[tracing::instrument(level = "debug", skip_all)]
    fn sign(
        self: Arc<Self>,
        status: u16,
        headers: Vec<(String, String)>,
        body: axum::body::Bytes,
    ) -> Pin<Box<dyn Future<Output = Vec<(&'static str, String)>> + Send>> {
        Box::pin(async move {
            let made = self.signature(status, headers, &body).await;
            made.unwrap_or_else(|why| {
                tracing::warn!(
                    "{}FAPI 2.0 HTTP Signatures: a resource response could \
                     not be signed, and is sent unsigned: {why}",
                    tag(codes::STS_OAUTH_0942)
                );
                Vec::new()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_component_is_covered_once_whatever_its_parameters_order() {
        let pair = |name: &str| (name.to_string(), Bare::Boolean(true));
        let with = |params: Vec<(String, Bare)>| Item {
            params,
            ..named("dpop")
        };
        let mut all = Vec::new();
        add(&mut all, with(vec![pair("sf"), pair("req")]));
        add(&mut all, with(vec![pair("req"), pair("sf")]));
        assert_eq!(all.len(), 1);
        add(&mut all, with(vec![pair("req")]));
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn a_target_uri_has_the_realm_s_prefix_once() {
        let received = Received {
            method: "GET".into(),
            target: "/realm/acme/oauth2/userinfo?a=b".into(),
            prefix: "/realm/acme".into(),
            headers: Default::default(),
            body: Default::default(),
        };
        let message = Message::of(&received, "https://sts.example/realm/acme");
        assert_eq!(
            message.target_uri,
            "https://sts.example/realm/acme/oauth2/userinfo?a=b"
        );
        assert!(!message.signed());
    }
}
