// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/oidfed_registration.ts`: A RELYING PARTY BECOMING A CLIENT
//! THROUGH THE FEDERATION (OpenID Federation for OpenID Connect 1.1, section
//! 12): automatically, on the proof its first request carries, and
//! explicitly, by an Entity Configuration it posts.
//!
//! What is here decides and writes nothing: a [`Registration`] is what the
//! application register is to be asked to hold.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};
use sts_crypto::jws::{verify_compact, VerifyOptions};
use sts_crypto::jws_alg::asymmetric_algs;
use sts_crypto::keys::{JwsKey, KeyPolicy};

use crate::entity::{Entity, Signed};
use crate::entity_statement::{
    self as statement, decode, is_endpoint_url, is_entity_id, iso_of,
    jwks_problem, typ,
};
use crate::properties::MAX_JWKS_KEYS;
use crate::refused::Denied;
use crate::resolving::{trusted, Reach};
use crate::text::{as_object, field, said, strings_of};
use crate::trust_chain::{validate, Broken, Chain, Fetched, Given, Walk};

/// The scheduler job that removes registrations that have ended.
pub const EXPIRE_JOB: &str = "oidfed.registrations-expire";

const ASYMMETRIC_METHODS: [&str; 3] = [
    "private_key_jwt",
    "self_signed_tls_client_auth",
    "tls_client_auth",
];
const SECRET_METHODS: [&str; 3] = [
    "client_secret_basic",
    "client_secret_post",
    "client_secret_jwt",
];
const FEDERATION_ONLY: [&str; 8] = [
    "client_registration_types",
    "signed_jwks_uri",
    "organization_name",
    "display_name",
    "description",
    "keywords",
    "information_uri",
    "organization_uri",
];

/// What proves a request is the relying party's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// A signed request object.
    Request,
    /// A `private_key_jwt`, at the pushed authorization request endpoint.
    Assertion,
}

impl Proof {
    fn name(self) -> &'static str {
        match self {
            Proof::Request => "request",
            Proof::Assertion => "assertion",
        }
    }
}

/// How a relying party registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manner {
    Automatic,
    Explicit,
}

impl Manner {
    // A hot path, a constant; no span.
    pub fn name(self) -> &'static str {
        match self {
            Manner::Automatic => "automatic",
            Manner::Explicit => "explicit",
        }
    }
}

/// A registration to be made.
#[derive(Clone, Debug, PartialEq)]
pub struct Registration {
    pub client_id: String,
    pub manner: Manner,
    /// The client metadata, without what only a federation reads.
    pub document: Object,
    /// When it ends, in seconds.
    pub expires_s: f64,
    pub trust_anchor: String,
    /// Whether the client authenticates by a secret it has to be given.
    pub secret: bool,
}

impl Registration {
    /// The audit row's summary once it is made.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn summary(&self) -> String {
        let how = match self.manner {
            Manner::Automatic => "automatically",
            Manner::Explicit => "explicitly",
        };
        format!(
            "{} registered {how} through {} until {}",
            self.client_id,
            self.trust_anchor,
            iso_of(self.expires_s * 1000.0).unwrap_or_default()
        )
    }
}

/// An Explicit Registration that was accepted, and what its answer says.
#[derive(Clone, Debug, PartialEq)]
pub struct Explicit {
    pub registration: Registration,
    superior: String,
    jwks: Json,
}

/// Why nobody was registered, and whether it is recorded of the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unregistered {
    pub denied: Denied,
    pub recorded_of: Option<String>,
    /// What the audit row says where it is not what the caller is told.
    pub summary: Option<&'static str>,
}

impl From<Denied> for Unregistered {
    // A conversion; no span.
    fn from(denied: Denied) -> Unregistered {
        Unregistered {
            denied,
            recorded_of: None,
            summary: None,
        }
    }
}

fn recorded(client_id: &str) -> impl Fn(Denied) -> Unregistered + '_ {
    move |denied| Unregistered {
        recorded_of: Some(client_id.to_string()),
        ..Unregistered::from(denied)
    }
}

fn bad_metadata(why: String) -> Denied {
    Denied::new(codes::STS_OIDFED_0052, why, "invalid_metadata", 400)
}

fn bad_proof(why: String) -> Denied {
    Denied::new(codes::STS_OIDFED_0054, why, "invalid_request", 400)
}

fn bad_request(why: impl Into<String>) -> Denied {
    Denied::new(codes::STS_OIDFED_0056, why, "invalid_request", 400)
}

/// The claims of a registration proof (12.1.1.1, 12.1.1.2): the problem, or
/// ''. Every request object of a client that registered automatically is
/// held to it, not only the first.
#[tracing::instrument(level = "debug", skip(claims))]
pub fn proof_claims_problem(
    claims: &Json,
    proof: Proof,
    client_id: &str,
    op_id: &str,
    now_s: f64,
    skew_s: f64,
) -> String {
    let is = |value: Option<&Json>, whom: &str| {
        value.and_then(Json::as_str) == Some(whom)
    };
    let aud = match claims.get("aud") {
        Some(Json::Array(list)) if list.len() == 1 => list.first(),
        other => other,
    };
    let request = proof == Proof::Request;
    let exp = claims.get("exp").and_then(Json::as_f64);
    if !is(aud, op_id) {
        format!("aud must be {op_id} and nothing else")
    } else if !is(claims.get("iss"), client_id) {
        format!("iss must be {client_id}")
    } else if request && !is(claims.get("client_id"), client_id) {
        format!("client_id must be {client_id}")
    } else if request && claims.get("sub").is_some() {
        "a request object carries no sub (12.1.1.1)".to_string()
    } else if !request && !is(claims.get("sub"), client_id) {
        format!("sub must be {client_id}")
    } else if claims
        .get("jti")
        .and_then(Json::as_str)
        .is_none_or(str::is_empty)
    {
        "it has no jti".to_string()
    } else if exp.is_none_or(|exp| exp <= now_s - skew_s) {
        "it has no exp, or it has passed".to_string()
    } else {
        String::new()
    }
}

/// The keys a relying party publishes for its protocol role.
#[derive(Clone, Debug, PartialEq)]
enum PartyKeys {
    Held(Json),
    At(String),
}

impl PartyKeys {
    /// The registration's document: the resolved metadata without what only
    /// a federation reads, with these keys, and with a client
    /// authentication method its manner allows.
    fn document(&self, rp: &Object, manner: Manner) -> Result<Object, Denied> {
        let mut out: Object = rp
            .iter()
            .filter(|(name, _)| {
                !FEDERATION_ONLY.contains(&name.as_str())
                    && !name.contains('#')
                    && !matches!(name.as_str(), "jwks" | "jwks_uri")
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        match self {
            PartyKeys::Held(jwks) => {
                out.insert("jwks".to_string(), jwks.clone())
            }
            PartyKeys::At(url) => {
                out.insert("jwks_uri".to_string(), json!(url))
            }
        };
        let method = js::string_or(out.get("token_endpoint_auth_method"), "");
        if method.is_empty() {
            out.insert(
                "token_endpoint_auth_method".to_string(),
                json!(ASYMMETRIC_METHODS[0]),
            );
        } else if manner == Manner::Automatic
            && !ASYMMETRIC_METHODS.contains(&method.as_str())
        {
            return Err(Denied::new(
                codes::STS_OIDFED_0055,
                format!(
                    "automatic registration provisions nothing, so the \
                     relying party authenticates with its key: {} — not \
                     {method} (12.1, 12.1.4).",
                    ASYMMETRIC_METHODS.join(", ")
                ),
                "invalid_client_metadata",
                400,
            ));
        }
        Ok(out)
    }
}

/// Whether a compact JWS is signed by one of the keys, those with its `kid`
/// where it names one. For a crypto thread.
fn signed_by_one(jwt: &str, alg: &str, kid: &Json, keys: &[Json]) -> bool {
    keys.iter()
        .take(MAX_JWKS_KEYS)
        .filter(|key| !js::truthy(kid) || key.get("kid") == Some(kid))
        .filter_map(|key| JwsKey::from_jwk(key).ok())
        .any(|key| {
            let options = VerifyOptions {
                algorithms: &[alg],
                empty_payload: false,
                policy: KeyPolicy::STRICT,
            };
            verify_compact(jwt, &key, &options).is_ok()
        })
}

fn answered(got: &Fetched) -> String {
    format!("it answered {} {}", got.status, got.why)
}

impl Entity {
    /// Whether a client_id nobody registered is one to register
    /// automatically (12.1.1.1.2).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn registers_automatically(&self, client_id: &str) -> bool {
        is_entity_id(client_id)
            && self.registration_types().iter().any(|t| t == "automatic")
    }

    async fn validated(
        &self,
        reach: &Reach,
        jwts: Vec<String>,
        audience: Option<&str>,
    ) -> Result<Chain, Broken> {
        let anchors = trusted(&self.anchors_with_keys().await);
        let audience = audience.map(str::to_string);
        let clock = reach.clock();
        let checked = reach
            .off(move || validate(&jwts, &anchors, clock, audience.as_deref()))
            .await;
        checked.unwrap_or_else(|e| Err(Broken::from(e)))
    }

    /// A relying party's Trust Chain to one of the realm's anchors — the one
    /// it presented, or one that is walked for — and its
    /// `openid_relying_party` metadata.
    async fn resolved_party(
        &self,
        client_id: &str,
        presented: Option<Vec<String>>,
        given: Given<'_>,
    ) -> Result<(Chain, Object), Denied> {
        let reach = Reach::of(self, true);
        let got = match presented {
            Some(jwts) => self.validated(&reach, jwts, given.audience).await,
            None => {
                let anchors = trusted(&self.anchors_with_keys().await);
                let mut walk = Walk::default();
                reach.resolve(client_id, &anchors, given, &mut walk).await
            }
        };
        let chain = got.map_err(|broken| {
            let unanchored = [
                codes::STS_OIDFED_0022,
                codes::STS_OIDFED_0027,
                codes::STS_OIDFED_0028,
            ]
            .contains(&broken.code);
            let error = if unanchored {
                "missing_trust_anchor"
            } else {
                broken.error
            };
            Denied::new(broken.code, broken.why, error, 400)
        })?;
        if chain.subject != client_id {
            return Err(Denied::new(
                codes::STS_OIDFED_0053,
                format!(
                    "the presented Trust Chain is about {}, not {client_id}.",
                    chain.subject
                ),
                "invalid_trust_chain",
                400,
            ));
        }
        let rp = chain
            .metadata
            .get("openid_relying_party")
            .and_then(Json::as_object)
            .cloned();
        match rp {
            Some(rp) => Ok((chain, rp)),
            None => Err(bad_metadata(format!(
                "{client_id} resolves with no openid_relying_party metadata \
                 (Connect 1.1, 5.1.1)."
            ))),
        }
    }

    /// A signed JWK Set at a URL (5.2.1), verified by the publisher's
    /// Federation Entity Keys. The error is why there is none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn signed_jwks(
        &self,
        url: &str,
        keys: Option<Json>,
        publisher: &str,
    ) -> Result<Json, String> {
        let got = self.fetch(url.to_string(), "application/jwk-set+jwt").await;
        if !got.ok || got.status != 200 {
            return Err(answered(&got));
        }
        let read = Reach::of(self, true)
            .off(move || {
                let jwt = js::trim(&got.body);
                statement::verify(jwt, keys.as_ref(), typ::JWK_SET)
            })
            .await
            .and_then(|inner| inner)
            .map_err(|e| e.why)?;
        if read.claims["iss"] != json!(publisher)
            || !read.claims["keys"].is_array()
        {
            return Err("wrong issuer".to_string());
        }
        Ok(json!({ "keys": read.claims["keys"] }))
    }

    async fn party_role_keys(
        &self,
        rp: &Object,
        chain: &Chain,
        client_id: &str,
    ) -> Result<PartyKeys, Denied> {
        let held =
            |jwks: &Json, what: &str| match jwks_problem(Some(jwks)).as_str() {
                "" => Ok(PartyKeys::Held(jwks.clone())),
                problem => Err(bad_metadata(format!("{what} {problem}."))),
            };
        if let Some(jwks) = rp.get("jwks").filter(|one| js::truthy(one)) {
            return held(jwks, "openid_relying_party.jwks");
        }
        let signed = rp.get("signed_jwks_uri");
        if js::truthy_opt(signed) {
            let url = signed
                .filter(|_| is_endpoint_url(signed))
                .and_then(Json::as_str)
                .ok_or_else(|| {
                    bad_metadata(
                        "signed_jwks_uri is not an https URL (5.2.1)."
                            .to_string(),
                    )
                })?;
            let own = chain.claims.first().and_then(|own| own.get("jwks"));
            let keys = chain.vouched_jwks().or(own).cloned();
            let jwks = self.signed_jwks(url, keys, client_id).await.map_err(
                |why| {
                    bad_metadata(format!(
                        "the signed_jwks_uri did not yield a JWK Set signed \
                         by {client_id}: {why}"
                    ))
                },
            )?;
            return held(&jwks, "the signed JWK Set");
        }
        let at = rp.get("jwks_uri");
        if let Some(url) =
            at.filter(|_| is_endpoint_url(at)).and_then(Json::as_str)
        {
            return Ok(PartyKeys::At(url.to_string()));
        }
        Err(bad_metadata(format!(
            "{client_id} publishes no keys for its relying party role — no \
             jwks, signed_jwks_uri or jwks_uri — so it cannot prove a \
             request is its own (12.1)."
        )))
    }

    async fn candidate_keys(&self, keys: &PartyKeys) -> Vec<Json> {
        let set = match keys {
            PartyKeys::Held(jwks) => jwks.clone(),
            PartyKeys::At(url) => {
                let got = self.fetch(url.clone(), "application/json").await;
                if !got.ok {
                    return Vec::new();
                }
                serde_json::from_str(&got.body).unwrap_or_default()
            }
        };
        let keys = set.get("keys").and_then(Json::as_array);
        keys.cloned().unwrap_or_default()
    }

    async fn verify_proof(
        &self,
        jwt: &str,
        proof: Proof,
        keys: &PartyKeys,
        client_id: &str,
    ) -> Result<(), Denied> {
        let kind = proof.name();
        let read = decode(jwt).map_err(|_| {
            bad_proof(format!("the {kind} is not a signed JWT."))
        })?;
        let alg = js::string_or(read.header.get("alg"), "");
        if !asymmetric_algs().contains(&alg.as_str()) {
            return Err(bad_proof(format!(
                "the {kind} must be signed with an asymmetric algorithm: \
                 nothing was provisioned to share a secret (12.1)."
            )));
        }
        let candidates = self.candidate_keys(keys).await;
        let kid = read.header.get("kid").cloned().unwrap_or_default();
        let text = jwt.to_string();
        let reach = Reach::of(self, true);
        let good = reach
            .off(move || signed_by_one(&text, &alg, &kid, &candidates))
            .await
            .unwrap_or(false);
        if !good {
            return Err(bad_proof(format!(
                "the {kind} is not signed by a key {client_id} publishes for \
                 its relying party role (12.1.1.1.2)."
            )));
        }
        let clock = reach.clock();
        let problem = proof_claims_problem(
            &read.claims,
            proof,
            client_id,
            &self.entity_id(),
            clock.now_s,
            clock.skew_s,
        );
        if problem.is_empty() {
            return Ok(());
        }
        Err(bad_proof(format!("the {kind}: {problem} (12.1.1).")))
    }

    fn registration(
        &self,
        client_id: &str,
        chain: &Chain,
        document: Object,
        manner: Manner,
    ) -> Registration {
        let longest = self.number("oidfed.registrationLifetimeS", 60.0);
        let method = field(
            &Json::Object(document.clone()),
            "token_endpoint_auth_method",
        );
        Registration {
            client_id: client_id.to_string(),
            manner,
            secret: manner == Manner::Explicit
                && SECRET_METHODS.contains(&method.as_str()),
            document,
            expires_s: chain.exp.min(self.now_s() + longest),
            trust_anchor: chain.anchor.clone(),
        }
    }

    /// A relying party registering automatically (12.1): resolved, its
    /// proof verified.
    #[tracing::instrument(level = "debug", skip(self, proof))]
    pub async fn automatic(
        &self,
        client_id: &str,
        proof: Option<(Proof, &str)>,
    ) -> Result<Registration, Unregistered> {
        let refused = recorded(client_id);
        let proof = proof.filter(|(_, jwt)| !jwt.is_empty());
        let Some((kind, jwt)) = proof else {
            return Err(Unregistered {
                summary: Some("automatic registration without a proof"),
                ..refused(bad_proof(format!(
                    "{client_id} is not registered here, and an automatic \
                     registration proves the relying party holds its key: a \
                     signed request object, or at the PAR endpoint a \
                     private_key_jwt client assertion (OpenID Federation for \
                     OpenID Connect 1.1, 12.1.1)."
                )))
            });
        };
        let presented = decode(jwt)
            .ok()
            .filter(|_| kind == Proof::Request)
            .and_then(|read| read.header.get("trust_chain").cloned())
            .filter(Json::is_array)
            .map(|chain| strings_of(Some(&chain)));
        let (chain, rp) = self
            .resolved_party(client_id, presented, Given::default())
            .await
            .map_err(&refused)?;
        let keys = self
            .party_role_keys(&rp, &chain, client_id)
            .await
            .map_err(&refused)?;
        self.verify_proof(jwt, kind, &keys, client_id)
            .await
            .map_err(&refused)?;
        let document =
            keys.document(&rp, Manner::Automatic).map_err(&refused)?;
        Ok(self.registration(client_id, &chain, document, Manner::Automatic))
    }

    /// A relying party registering explicitly (12.2), from the body it
    /// posted: an Entity Configuration, or a Trust Chain beginning with one.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub async fn explicit(
        &self,
        content_type: &str,
        body: &str,
    ) -> Result<Explicit, Unregistered> {
        if !self.registration_types().iter().any(|t| t == "explicit") {
            return Err(Denied {
                status: 404,
                ..bad_request(
                    "this realm does not accept Explicit Registration \
                     (oidfed.clientRegistrationTypes).",
                )
            }
            .into());
        }
        let (configuration, posted) = posted(content_type, body)?;
        let read = decode(&configuration).ok().filter(|read| {
            let claims = &read.claims;
            read.header.get("typ") == Some(&json!(typ::ENTITY_STATEMENT))
                && claims["iss"] == claims["sub"]
                && claims["iss"].as_str().is_some_and(is_entity_id)
        });
        let Some(read) = read else {
            return Err(bad_request(
                "the request is not the relying party's Entity Configuration \
                 (12.2.1).",
            )
            .into());
        };
        let claims = &read.claims;
        let client_id = field(claims, "iss");
        let refused = recorded(&client_id);
        let has_role = claims
            .get("metadata")
            .is_some_and(|m| js::truthy_opt(m.get("openid_relying_party")));
        if !claims["authority_hints"].is_array() || !has_role {
            return Err(bad_request(
                "an Explicit Registration request carries authority_hints and \
                 openid_relying_party metadata (12.2.1).",
            )
            .into());
        }
        let presented = posted.or_else(|| {
            let mut chain = strings_of(
                read.header.get("trust_chain").filter(|one| one.is_array()),
            );
            *chain.first_mut()? = configuration.clone();
            Some(chain).filter(|chain| chain.len() > 1)
        });
        let op_id = self.entity_id();
        let given = Given {
            configuration: presented
                .is_none()
                .then_some(configuration.as_str()),
            audience: Some(&op_id),
        };
        let (chain, rp) = self
            .resolved_party(&client_id, presented, given)
            .await
            .map_err(&refused)?;
        if let Some(peer) = read
            .header
            .get("peer_trust_chain")
            .filter(|one| one.is_array())
        {
            self.check_peer_chain(peer, &op_id, &chain.anchor).await?;
        }
        let keys = self.party_role_keys(&rp, &chain, &client_id).await?;
        let document = keys.document(&rp, Manner::Explicit)?;
        Ok(Explicit {
            superior: chain
                .claims
                .get(1)
                .map_or_else(|| client_id.clone(), |one| field(one, "iss")),
            jwks: claims["jwks"].clone(),
            registration: self.registration(
                &client_id,
                &chain,
                document,
                Manner::Explicit,
            ),
        })
    }

    async fn check_peer_chain(
        &self,
        peer: &Json,
        op_id: &str,
        anchor: &str,
    ) -> Result<(), Denied> {
        let reach = Reach::of(self, true);
        let peer = self.validated(&reach, strings_of(Some(peer)), None).await;
        if peer.is_ok_and(|p| p.subject == op_id && p.anchor == anchor) {
            return Ok(());
        }
        Err(Denied::new(
            codes::STS_OIDFED_0053,
            format!(
                "the peer_trust_chain must begin at {op_id} and end at \
                 {anchor} (12.2.2)."
            ),
            "invalid_trust_chain",
            400,
        ))
    }

    /// The Explicit Registration response (12.2.3), saying what was
    /// registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn explicit_response(
        &self,
        made: &Explicit,
        registered: Object,
    ) -> Result<Signed, Denied> {
        let signer = self.signer().await?;
        let mut registered = registered;
        registered.retain(|_, value| !value.is_null());
        let of = &made.registration;
        let claims = as_object(json!({
            "iss": self.entity_id(), "sub": of.client_id, "aud": of.client_id,
            "iat": js::num(self.now_s()), "exp": js::num(of.expires_s),
            "trust_anchor": of.trust_anchor,
            "authority_hints": [made.superior], "jwks": made.jwks,
            "metadata": { "openid_relying_party": registered },
        }));
        let typ = typ::EXPLICIT_REGISTRATION_RESPONSE;
        self.signed(claims, typ, &signer).await
    }
}

/// The Entity Configuration a registration posts, and the chain it began.
fn posted(
    content_type: &str,
    body: &str,
) -> Result<(String, Option<Vec<String>>), Denied> {
    let kind = content_type.split(';').next().unwrap_or("");
    let kind = js::trim(kind).to_lowercase();
    match kind.as_str() {
        "application/entity-statement+jwt" => {
            Ok((js::trim(body).to_string(), None))
        }
        "application/trust-chain+json" => {
            let chain: Json = serde_json::from_str(body).unwrap_or_default();
            let first = chain.get(0).and_then(Json::as_str);
            let first = first.ok_or_else(|| {
                bad_request(
                    "an application/trust-chain+json body is a JSON array of \
                     Entity Statements (12.2.1).",
                )
            })?;
            Ok((first.to_string(), Some(strings_of(Some(&chain)))))
        }
        _ => Err(bad_request(format!(
            "an Explicit Registration request is \
             application/entity-statement+jwt or application/trust-chain+json \
             (12.2.1), not \"{kind}\"."
        ))),
    }
}

/// Whether a value says it is a client registered through a federation:
/// used where a client's request object is read.
// A hot path, a comparison; no span.
pub fn is_automatic(manner: Option<&Json>) -> bool {
    said(manner) == Manner::Automatic.name()
}
