// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Authorization Requests this Verifier makes (`vc_verifier.ts`,
//! OpenID4VP sections 5 and 8, and SIOPv2 section 9), and the transaction
//! each one opens.
//!
//! A TRANSACTION KEEPS NO CREDENTIAL AND NO SECRET OF THE BROWSER'S: a
//! binding and a response code are kept as digests, and what was presented
//! as the digest of its text. The keys a response is encrypted to are the
//! caller's ([`ResponseKeys`]), which seals them.

use std::net::IpAddr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws_alg::Hash;
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{encode_uri_component, node_segment_json};

use crate::checks::Checks;
use crate::configs::{Format, VCT};
use crate::dcql::{self, sign_in_query_id, VerifierConfig};
use crate::js;
use crate::offers::random_id;
use crate::ports::{Randomness, Settings};
use crate::properties::VP_TTL_MS;
use crate::siop;
use crate::vp_answer::Outcome;
use crate::{VcError, VcResult};

/// The Client Identifier Prefixes a signed request may be made under.
pub const SIGNED_CLIENT_ID_PREFIXES: [&str; 6] = [
    "pre-registered",
    "decentralized_identifier",
    "verifier_attestation",
    "openid_federation",
    "x509_san_dns",
    "x509_hash",
];
/// What a wallet may encrypt its answer with.
pub const RESPONSE_ENC_VALUES: [&str; 2] = ["A128GCM", "A256GCM"];
/// `DIRECT_POST_JWT_KID`: what the kid of a response key starts with.
pub const RESPONSE_KID: &str = "dpj-";
pub const DC_API_PROTOCOL: &str = "openid4vp-v1-signed";
const AUDIENCE: &str = "https://self-issued.me/v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseType {
    VpToken,
    IdToken,
    Both,
}

impl ResponseType {
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            ResponseType::VpToken => "vp_token",
            ResponseType::IdToken => "id_token",
            ResponseType::Both => "vp_token id_token",
        }
    }

    #[tracing::instrument(level = "trace")]
    pub fn wants_presentation(self) -> bool {
        self != ResponseType::IdToken
    }

    #[tracing::instrument(level = "trace")]
    pub fn wants_id_token(self) -> bool {
        self != ResponseType::VpToken
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseMode {
    DirectPost,
    DirectPostJwt,
    FormPost,
}

impl ResponseMode {
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            ResponseMode::DirectPost => "direct_post",
            ResponseMode::DirectPostJwt => "direct_post.jwt",
            ResponseMode::FormPost => "form_post",
        }
    }

    /// The mode of a verification's request.
    #[tracing::instrument(level = "debug")]
    pub fn of(named: &str) -> ResponseMode {
        match named {
            "form_post" => ResponseMode::FormPost,
            "direct_post.jwt" => ResponseMode::DirectPostJwt,
            _ => ResponseMode::DirectPost,
        }
    }

    /// `signInResponseMode()`: a sign-in's, which is encrypted unless
    /// `direct_post` was named.
    #[tracing::instrument(level = "debug", skip(settings))]
    pub fn of_sign_in(settings: &dyn Settings, named: &str) -> ResponseMode {
        let named = match named {
            "direct_post" | "direct_post.jwt" => named.to_string(),
            _ => settings.text("oid4vp.signInResponseMode"),
        };
        match named.as_str() {
            "" | "direct_post.jwt" => ResponseMode::DirectPostJwt,
            _ => ResponseMode::DirectPost,
        }
    }
}

/// The keys the answers to this Verifier are encrypted to.
#[async_trait]
pub trait ResponseKeys: Send + Sync {
    /// Makes a key for each algorithm offered, under a `kid` that is
    /// `kid_base`, a dot and a suffix, keeps the private halves sealed, and
    /// answers the public JWKs.
    async fn make(&self, kid_base: &str) -> VcResult<Vec<Json>>;
    /// Opens a response with the one key that has this `kid`, by that key's
    /// own algorithm and [`RESPONSE_ENC_VALUES`] only.
    async fn open(&self, kid: &str, compact: &str) -> VcResult<String>;
}

/// The Verifier's Client Identifier in a signed request, and what its JWS
/// header carries to prove it.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedClient {
    pub client_id: String,
    pub header: Map<String, Json>,
}

/// `clientIdPrefixFor()`.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn client_id_prefix(settings: &dyn Settings, asked: &str) -> String {
    if SIGNED_CLIENT_ID_PREFIXES.contains(&asked) {
        return asked.to_string();
    }
    match settings.text("oid4vp.clientIdPrefix").as_str() {
        "" => "pre-registered".to_string(),
        configured => configured.to_string(),
    }
}

/// `signInClientIdPrefix()`: `x509_hash`, unless another was configured.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_client_id_prefix(settings: &dyn Settings) -> String {
    let configured = settings.text("oid4vp.signInClientIdPrefix");
    if SIGNED_CLIENT_ID_PREFIXES.contains(&configured.as_str()) {
        configured
    } else {
        "x509_hash".to_string()
    }
}

/// The `x509_hash` Client Identifier of a certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn x509_hash_client_id(certificate_der: &[u8]) -> String {
    let digest = Hash::Sha256.digest(certificate_der);
    format!("x509_hash:{}", sts_crypto::b64::encode(&digest))
}

/// `x509DnsNameFor()`: the DNS name of an `x509_san_dns` Client Identifier.
/// The host a request arrived with is one only where
/// `mode.certifiesRequestHost()`, which product answers no.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn x509_dns_name(
    settings: &dyn Settings,
    base: &str,
    pinned_base: &str,
    certifies_request_host: bool,
) -> VcResult<String> {
    let host = |url: &str| {
        let host = url::Url::parse(url).ok()?.host_str()?.to_lowercase();
        Some(host.trim_matches(['[', ']']).to_string())
    };
    let response_host = host(base).unwrap_or_default();
    let configured = settings.text("oid4vp.x509DnsName");
    let configured = configured.trim_matches(js::is_space).to_lowercase();
    let pinned = host(pinned_base).unwrap_or_default();
    let from_request = if certifies_request_host {
        response_host.clone()
    } else {
        String::new()
    };
    let name = [configured, pinned, from_request]
        .into_iter()
        .find(|name| !name.is_empty())
        .ok_or_else(|| {
            VcError::coded(
                "the x509_san_dns Client Identifier needs a DNS name, and in \
                 product mode it is never taken from the Host a request \
                 arrived with: set oid4vp.x509DnsName, or pin \
                 global.publicBaseUrl.",
                codes::STS_VC_0110,
            )
        })?;
    if name.parse::<IpAddr>().is_ok() {
        return Err(VcError::coded(
            format!(
                "\"{}\" is an IP address, and the x509_san_dns Client \
                 Identifier is a DNS name: reach this Verifier by a name, or \
                 set oid4vp.x509DnsName and pin global.publicBaseUrl on it.",
                name
            ),
            codes::STS_VC_0111,
        ));
    }
    if name != response_host {
        return Err(VcError::coded(
            format!(
                "the x509_san_dns name \"{}\" is not the host of the \
                 Response URI (\"{}\"), which OpenID4VP 1.0 section 5.9.3 has \
                 a wallet require; set oid4vp.x509DnsName to that host, or \
                 pin global.publicBaseUrl on this name.",
                name, response_host
            ),
            codes::STS_VC_0111,
        ));
    }
    Ok(name)
}

/// `verifierAttestation()`'s checks of a configured attestation: the `sub`
/// it names, where it may be used with `request_key`, the key this realm
/// signs its requests with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn configured_attestation(
    jwt: &str,
    request_key: &Json,
    now_s: i64,
) -> VcResult<String> {
    let mut parts = jwt.split('.');
    let mut next = || {
        let read = node_segment_json(parts.next().unwrap_or("")).ok();
        read.filter(|one| !one.is_null())
    };
    let problem = match (next(), next()) {
        (Some(header), Some(claims)) => {
            let sub = claims["sub"].as_str().unwrap_or("");
            let ours = thumbprint(request_key);
            let exp = js::to_number(claims.get("exp"));
            let bound = claims["cnf"].get("jwk").and_then(thumbprint);
            if header["typ"] != "verifier-attestation+jwt" {
                format!(
                    "its typ is \"{}\", not verifier-attestation+jwt",
                    js::text(header.get("typ"))
                )
            } else if sub.is_empty() {
                "it names no sub".to_string()
            } else if exp.is_nan() || exp <= now_s as f64 {
                "it has expired".to_string()
            } else if ours.is_none() || bound != ours {
                "its cnf is not this realm's request-signing key".to_string()
            } else {
                return Ok(sub.to_string());
            }
        }
        _ => "it is not a readable JWT".to_string(),
    };
    Err(VcError::coded(
        format!("oid4vp.verifierAttestation cannot be used: {}.", problem),
        codes::STS_VC_0092,
    ))
}

/// The sign-in a request is made for.
#[derive(Debug, Clone, Default)]
pub struct NewSignIn {
    /// The pending sign-in it answers.
    pub authn_id: String,
    /// The second-factor step it answers, or empty.
    pub mfa_id: String,
    /// The digest of the cookie that binds it to one browser.
    pub binding_digest: String,
    pub complete_path: String,
    /// The DIDs this realm issues credentials under.
    pub issuer_dids: Vec<String>,
    pub formats: Vec<String>,
    pub response_mode: String,
    pub ttl_ms: i64,
    /// Whom a self-issued key is being enrolled for, or empty.
    pub enrol: String,
    /// The act on a published DID the enrolment is for, or empty.
    pub did_act: String,
    pub wallet: Wallet,
}

/// The wallet a sign-in's request is handed to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Wallet {
    pub url: String,
    /// The person's own choice of a registered one.
    pub named: bool,
    /// Whether the page draws a code for a wallet on another device.
    pub cross_device: bool,
}

/// `dcApiRequestFor()`: what the page hands `navigator.credentials.get()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn dc_api_request(tx: &Transaction) -> Option<Json> {
    let dc = tx.sign_in.as_ref()?.dc_api.as_ref()?;
    Some(json!({ "protocol": DC_API_PROTOCOL,
                 "data": { "request": dc.request } }))
}

/// Who fetched a sign-in's Request Object first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedBy {
    /// Through the web wallet's address, rather than a link.
    pub web: bool,
    /// What it called itself.
    pub agent: String,
}

/// What a request is made for.
pub struct NewRequest<'a> {
    pub base: &'a str,
    pub response_type: ResponseType,
    /// Where it is a verification's.
    pub response_mode: ResponseMode,
    pub format: &'a str,
    pub sign_in: Option<NewSignIn>,
    /// Set for a request passed by reference, and required for a sign-in's.
    pub signed: Option<SignedClient>,
    pub now_ms: i64,
}

/// What an mdoc is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MdocQuestion {
    pub doctype: String,
    pub namespace: String,
    pub elements: Vec<String>,
}

/// What came of a transaction: what an operator and the starter read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    pub ok: bool,
    pub at_ms: i64,
    pub checks: Checks,
    pub claims: Map<String, Json>,
    pub disclosed: Vec<String>,
    pub extra_disclosed: Vec<String>,
    pub vct: String,
    pub sub: String,
    pub format: String,
    /// The digest of the presentation, which is not kept.
    pub presentation_digest: String,
    /// The error a wallet refused with, or empty, and what it said of it.
    pub refused: String,
    pub refused_description: String,
    /// What a self-issued ID Token said: `{ subject, claims }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_issued: Option<Json>,
}

/// The request a page offered through the Digital Credentials API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DcApi {
    pub origin: String,
    /// `dc_api.jwt` rather than `dc_api`.
    pub encrypted: bool,
    /// The kids of the keys it offered.
    pub kids: Vec<String>,
    /// The signed request, which the caller writes here.
    #[serde(default)]
    pub request: String,
}

/// A transaction's sign-in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignIn {
    pub authn_id: String,
    pub mfa_id: String,
    pub binding_digest: String,
    pub complete_path: String,
    pub enrol: String,
    pub did_act: String,
    /// Every identifier this realm issues credentials under, one of which
    /// an `ldp_vc` must disclose as its issuer.
    #[serde(default)]
    pub issuers: Vec<String>,
    pub dc_api: Option<DcApi>,
    /// The digest of the code the browser returns with, or empty.
    pub response_code_digest: String,
    pub outcome: Option<Outcome>,
    pub completed: bool,
    #[serde(default)]
    pub wallet: Wallet,
    #[serde(default)]
    pub fetched_by: Option<FetchedBy>,
    /// Whether the answer came through the Digital Credentials API.
    #[serde(default)]
    pub via_dc_api: bool,
}

impl SignIn {
    /// `VcSignin.locationOf()`: where the wallet was, by what it did.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn location(&self) -> Json {
        if self.via_dc_api {
            let origin = self.dc_api.as_ref().map(|one| &one.origin);
            return json!({ "kind": "dc_api", "value": origin });
        }
        match &self.fetched_by {
            Some(one) if one.web && !self.wallet.url.is_empty() => {
                json!({ "kind": "web", "value": self.wallet.url })
            }
            one => {
                let agent = one.as_ref().map_or("", |one| &one.agent);
                json!({ "kind": "app", "value": agent })
            }
        }
    }
}

/// A request this Verifier waits on the answer to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transaction {
    pub id: String,
    pub state: String,
    pub nonce: String,
    pub client_id: String,
    pub response_type: ResponseType,
    pub response_mode: ResponseMode,
    pub response_uri: String,
    pub request: Json,
    pub by_reference: bool,
    /// The claims a verification asked for.
    pub requested: Vec<String>,
    /// The format each query id asks for.
    pub queries: Vec<(String, Format)>,
    pub expected_vct: String,
    pub mdoc: Option<MdocQuestion>,
    #[serde(rename = "expires")]
    pub expires_ms: i64,
    pub verdict: Option<Verdict>,
    pub sign_in: Option<SignIn>,
    /// Where the wallet sends the browser once it has answered a request
    /// that signs nobody in (`completionUri`), or empty.
    #[serde(default)]
    pub completion_uri: String,
}

/// A request that was built.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltRequest {
    pub transaction: Transaction,
    /// The Request Object to be signed, for one passed by reference: its
    /// header, which the signer adds its own to, and its payload.
    pub request_object: Option<(Map<String, Json>, Json)>,
}

/// Builds requests for the ambient realm.
pub struct Requests<'a> {
    pub settings: &'a dyn Settings,
    pub config: VerifierConfig<'a>,
    /// `vp_formats_supported` ([`dcql::formats_supported`]).
    pub formats_supported: Json,
    /// `id_token_signing_alg_values_supported`
    /// ([`Algorithms::offered`](crate::algorithms::Algorithms::offered)).
    pub id_token_algs: Vec<String>,
    pub keys: &'a dyn ResponseKeys,
    pub random: &'a dyn Randomness,
    /// `cellLocator.stamp()`.
    pub stamp: &'a (dyn Fn(String) -> String + Send + Sync),
}

impl Requests<'_> {
    /// `vpTtlMs()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ttl_ms(&self) -> i64 {
        match self.settings.number("oid4vp.presentationRequestTtlS") {
            seconds if seconds > 0 => seconds.saturating_mul(1000),
            _ => VP_TTL_MS,
        }
    }

    /// `buildVpRequest()`. The caller signs the Request Object, which is
    /// awaited CPU work, and stores the transaction once it has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn build(&self, new: NewRequest<'_>) -> VcResult<BuiltRequest> {
        let response_uri = format!("{}/oid4vp/response", new.base);
        let id = (self.stamp)(random_id(self.random, 16)?);
        let nonce = random_id(self.random, 32)?;
        let state = (self.stamp)(random_id(self.random, 18)?);
        if new.sign_in.is_some() && new.signed.is_none() {
            return Err(VcError::new("a sign-in's request is signed."));
        }
        let response_mode = match &new.sign_in {
            Some(sign_in) => {
                ResponseMode::of_sign_in(self.settings, &sign_in.response_mode)
            }
            None => new.response_mode,
        };
        let client_id = match &new.signed {
            Some(signed) => signed.client_id.clone(),
            None => format!("redirect_uri:{}", response_uri),
        };
        let ttl_ms = match &new.sign_in {
            Some(sign_in) if sign_in.ttl_ms > 0 => sign_in.ttl_ms,
            _ => self.ttl_ms(),
        };
        let presents = new.response_type.wants_presentation();
        let formats = match &new.sign_in {
            _ if !presents => Vec::new(),
            Some(one) => dcql::sign_in_formats(self.settings, &one.formats),
            None => vec![self.config.format_of(new.format)],
        };
        let mut metadata = Map::new();
        let mut request = json!({
            "client_id": client_id,
            "response_type": new.response_type.as_str(),
            "response_mode": response_mode.as_str(),
            "nonce": nonce,
            "state": state,
            "client_metadata": {},
        });
        let answered_at = match response_mode {
            ResponseMode::FormPost => "redirect_uri",
            _ => "response_uri",
        };
        request[answered_at] = json!(response_uri);
        if presents {
            request["dcql_query"] = match &new.sign_in {
                Some(_) => dcql::sign_in_query(self.settings, &formats),
                None => self.config.query(formats[0]),
            };
            metadata.insert(
                "vp_formats_supported".to_string(),
                self.formats_supported.clone(),
            );
        }
        if new.response_type.wants_id_token() {
            request["scope"] = json!("openid");
            metadata.extend(siop::client_metadata(&self.id_token_algs));
        }
        if response_mode == ResponseMode::DirectPostJwt {
            let kid = format!("{}{}", RESPONSE_KID, state);
            metadata.extend(encryption(self.keys.make(&kid).await?));
        }
        request["client_metadata"] = metadata.into();
        let request_object = new.signed.map(|signed| {
            let now_s = new.now_ms.div_euclid(1000);
            let mut payload = json!({
                "iss": client_id,
                "aud": AUDIENCE,
                "iat": now_s,
                "exp": now_s + ttl_ms.div_euclid(1000),
            });
            for (name, value) in request.as_object().into_iter().flatten() {
                payload[name] = value.clone();
            }
            (object_header(signed.header), payload)
        });
        let for_sign_in = new.sign_in.is_some();
        let mdoc = formats
            .contains(&Format::MsoMdoc)
            .then(|| self.mdoc_question(for_sign_in));
        let queries = formats.iter().map(|format| {
            let id = if for_sign_in {
                sign_in_query_id(*format)
            } else {
                dcql::DCQL_ID
            };
            (id.to_string(), *format)
        });
        let transaction = Transaction {
            queries: queries.collect(),
            id,
            state,
            nonce,
            client_id,
            response_type: new.response_type,
            response_mode,
            response_uri,
            by_reference: request_object.is_some(),
            request,
            requested: if for_sign_in || !presents {
                Vec::new()
            } else {
                self.config.chosen.requested.clone()
            },
            expected_vct: if for_sign_in {
                VCT.to_string()
            } else {
                String::new()
            },
            mdoc,
            expires_ms: new.now_ms + ttl_ms,
            verdict: None,
            sign_in: new.sign_in.map(|one| SignIn {
                issuers: std::iter::once(new.base.to_string())
                    .chain(one.issuer_dids)
                    .collect(),
                authn_id: one.authn_id,
                mfa_id: one.mfa_id,
                binding_digest: one.binding_digest,
                complete_path: one.complete_path,
                enrol: one.enrol,
                did_act: one.did_act,
                dc_api: None,
                response_code_digest: String::new(),
                outcome: None,
                completed: false,
                wallet: one.wallet,
                fetched_by: None,
                via_dc_api: false,
            }),
            completion_uri: String::new(),
        };
        Ok(BuiltRequest {
            transaction,
            request_object,
        })
    }

    fn mdoc_question(&self, for_sign_in: bool) -> MdocQuestion {
        let config = &self.config;
        let own = |key: &str, otherwise: String| {
            let named = self.settings.text(key);
            if for_sign_in && !named.is_empty() {
                named
            } else {
                otherwise
            }
        };
        let requested = config.chosen.requested.iter();
        MdocQuestion {
            doctype: own("oid4vci.mdocDoctype", config.expected_doctype()),
            namespace: own("oid4vci.mdocNamespace", config.mdoc_namespace()),
            elements: if for_sign_in {
                vec!["issuing_authority".to_string()]
            } else {
                requested.map(|claim| config.mdoc_element(claim)).collect()
            },
        }
    }

    /// `dcApiRequest()`: the same request for the Digital Credentials API
    /// of one origin, encrypted unless `dc_api` is named. Its header and its
    /// payload, to be signed, and what its answer is checked against is
    /// written to the transaction, which the caller stores after.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn dc_api(
        &self,
        transaction: &mut Transaction,
        signed: SignedClient,
        origin: &str,
        mode: &str,
        now_ms: i64,
    ) -> VcResult<(Map<String, Json>, Json)> {
        let presents = transaction.response_type == ResponseType::VpToken;
        let sign_in = transaction.sign_in.as_mut().filter(|_| presents);
        let Some(sign_in) = sign_in else {
            return Err(VcError::new(
                "the Digital Credentials API is offered only for a sign-in \
                 with a presentation.",
            ));
        };
        let configured = self.settings.text("oid4vp.signInDcApiResponseMode");
        let named = if mode.is_empty() { &configured } else { mode };
        let mode = match named {
            "dc_api" => "dc_api",
            _ => "dc_api.jwt",
        };
        let mut metadata = Map::new();
        metadata.insert(
            "vp_formats_supported".to_string(),
            self.formats_supported.clone(),
        );
        let mut kids = Vec::new();
        if mode == "dc_api.jwt" {
            let kid = format!("dcapi-{}", random_id(self.random, 8)?);
            let made = self.keys.make(&kid).await?;
            kids.extend(made.iter().map(|one| js::or_empty(one.get("kid"))));
            metadata.extend(encryption(made));
        }
        sign_in.dc_api = Some(DcApi {
            origin: origin.to_string(),
            encrypted: mode == "dc_api.jwt",
            kids,
            request: String::new(),
        });
        let payload = json!({
            "iss": transaction.client_id,
            "aud": AUDIENCE,
            "iat": now_ms.div_euclid(1000),
            "exp": transaction.expires_ms.div_euclid(1000),
            "client_id": transaction.client_id,
            "response_type": "vp_token",
            "response_mode": mode,
            "nonce": transaction.nonce,
            "dcql_query": transaction.request["dcql_query"],
            "client_metadata": metadata,
            "expected_origins": [origin],
        });
        Ok((object_header(signed.header), payload))
    }
}

fn encryption(keys: Vec<Json>) -> Map<String, Json> {
    let mut out = Map::new();
    out.insert("jwks".to_string(), json!({ "keys": keys }));
    out.insert(
        "encrypted_response_enc_values_supported".to_string(),
        json!(RESPONSE_ENC_VALUES),
    );
    out
}

fn object_header(carried: Map<String, Json>) -> Map<String, Json> {
    let mut header = Map::new();
    header.insert("typ".to_string(), json!("oauth-authz-req+jwt"));
    header.extend(carried);
    header
}

/// `vpRequestQuery()`. `via_web` marks the fetch a web wallet makes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request_query(base: &str, tx: &Transaction, via_web: bool) -> String {
    let mut params: Vec<(&str, String)> = Vec::new();
    if tx.by_reference {
        let via = if via_web { "?via=web" } else { "" };
        params.push(("client_id", tx.client_id.clone()));
        params.push((
            "request_uri",
            format!("{}/oid4vp/request/{}{}", base, tx.id, via),
        ));
        params.push(("request_uri_method", "get".to_string()));
    } else {
        for name in [
            "client_id",
            "response_type",
            "response_mode",
            "response_uri",
            "redirect_uri",
            "scope",
            "nonce",
            "state",
            "dcql_query",
            "client_metadata",
        ] {
            match tx.request.get(name) {
                None => {}
                Some(Json::String(text)) => params.push((name, text.clone())),
                other => params.push((name, js::stringify(other))),
            }
        }
    }
    let encoded: Vec<String> = params
        .iter()
        .map(|(name, value)| {
            let name = encode_uri_component(name);
            format!("{}={}", name, encode_uri_component(value))
        })
        .collect();
    encoded.join("&")
}

/// `walletScheme()`.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn wallet_scheme(
    settings: &dyn Settings,
    of: ResponseType,
) -> &'static str {
    if of == ResponseType::IdToken {
        "siopv2://"
    } else if settings.text("oid4vp.walletInvocation") == "haip-vp" {
        "haip-vp://"
    } else {
        "openid4vp://"
    }
}

/// `vpWalletFor()`: the web wallet a request is sent to, or empty for none.
/// The error is the address, which is not one that was listed; product does
/// not accept it (`mode.acceptsUnregisteredAddresses()`).
#[tracing::instrument(level = "debug", skip(settings))]
pub fn wallet_address(
    settings: &dyn Settings,
    asked: &str,
    accepts_unregistered: bool,
) -> Result<String, (ErrorCode, String)> {
    let bare = |url: &str| url.trim_end_matches('/').to_string();
    let configured = bare(&settings.text("oid4vp.walletUrl"));
    let asked = bare(asked);
    if !asked.is_empty() && asked != configured && !accepts_unregistered {
        let listed = settings.list("oid4vp.allowedWalletUrls");
        if !listed.iter().any(|one| bare(one) == asked) {
            return Err((codes::STS_VC_0033, asked));
        }
    }
    let chosen = if asked.is_empty() { configured } else { asked };
    if chosen.is_empty() {
        return Ok(chosen);
    }
    let path = settings.text("oid4vp.walletPresentationPath");
    Ok(format!("{}{}", chosen, path))
}

/// `completionUriFor()`: where a wallet is sent after a verification. In
/// product it is one of the redirect URIs registered for the client.
#[tracing::instrument(level = "debug", skip(registered))]
pub fn completion_uri(
    asked: &str,
    client_id: &str,
    registered: &[String],
    accepts_unregistered: bool,
) -> Result<String, String> {
    if asked.is_empty() {
        return Ok(String::new());
    }
    let parsed = url::Url::parse(asked).ok();
    let web = parsed.is_some_and(|url| {
        matches!(url.scheme(), "http" | "https") && url.fragment().is_none()
    });
    if !web || asked.contains('#') {
        return Err("redirect_uri must be an absolute http or https URL with \
                    no fragment."
            .to_string());
    }
    let known =
        !client_id.is_empty() && registered.iter().any(|one| one == asked);
    if accepts_unregistered || known {
        return Ok(asked.to_string());
    }
    let whom = if client_id.is_empty() {
        "the caller".to_string()
    } else {
        format!("the client \"{}\"", client_id)
    };
    Err(format!(
        "redirect_uri \"{}\" is not one of the redirect URIs registered for \
         {}, and this realm does not send a wallet to an address a request \
         named. Register it on the application, or leave redirect_uri off.",
        asked, whom
    ))
}
