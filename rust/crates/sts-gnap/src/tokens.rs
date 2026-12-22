// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP ACCESS TOKENS IN FIVE FORMATS (`gnap/gnap_tokens.ts`): one token
//! model, minted as a signed JWT, an encrypted one, a macaroon, a biscuit or
//! an authorization capability, and read back from any of them.
//!
//! Every signature is an awaited step of its own — [`TokenDoor::sign_jwt`]
//! and the two engines' — and CPU work (rust/DESIGN.md D22). A token's value
//! is in no log line and no `Debug`.

use std::fmt;
use std::future::Future;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::jwe::{
    decrypt_compact, encrypt_compact, DecryptOptions, EncryptOptions, JwePolicy,
};
use sts_crypto::secrets::hkdf_sha256;
use sts_pki::foreign::node_base64;

use crate::access::{
    check_presentation, validate_model, Narrowed, Presentation,
};
use crate::js;
use crate::refusal::Refusal;
use crate::token_biscuit::{self, BiscuitEngine};
use crate::token_macaroon;
use crate::token_zcap::{self, ZcapEngine, ZcapKey};

/// The formats, in Node's order.
pub const FORMATS: [&str; 5] =
    ["jwt-signed", "jwt-encrypted", "macaroon", "biscuit", "zcap"];
/// The payload `typ` of a JWT access token.
pub const JWT_TYP: &str = "GNAP";
/// Its header `typ`.
pub const JWT_HEADER_TYP: &str = "gnap-at+jwt";

const JWT_HEADER_MEDIA_TYPE: &str = "application/gnap-at+jwt";
const JWE_INFO: &str = "iya-sts gnap jwt-encrypted A256GCM v1";
const MACAROON_INFO: &str = "iya-sts gnap macaroon root v1|";

/// Every claim the protocol sets, which a configured claim never does.
const PROTOCOL_CLAIMS: [&str; 16] = [
    "typ",
    "iss",
    "jti",
    "iat",
    "nbf",
    "exp",
    "client_id",
    "access",
    "flags",
    "label",
    "status",
    "sub",
    "aud",
    "cnf",
    "act",
    "grant_id",
];

/// An access token as it was minted.
#[derive(Clone)]
pub struct Minted {
    /// The token. A secret: it goes to the client instance and nowhere else.
    pub value: String,
    pub format: &'static str,
    pub jti: String,
    /// Its index in the status list, for a JWT.
    pub status_idx: Option<u64>,
    /// Who can read an encrypted one.
    pub encrypted_to: Option<&'static str>,
    /// A biscuit's revocation identifiers.
    pub revocation_ids: Vec<String>,
}

impl Minted {
    // A hot path, called once per mint inside its span: no span.
    pub(crate) fn new(
        value: String,
        format: &'static str,
        jti: String,
    ) -> Minted {
        Minted {
            value,
            format,
            jti,
            status_idx: None,
            encrypted_to: None,
            revocation_ids: Vec::new(),
        }
    }
}

impl fmt::Debug for Minted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Minted")
            .field("format", &self.format)
            .field("jti", &self.jti)
            .finish_non_exhaustive()
    }
}

/// What a token that verified says.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub model: Json,
    /// Whether its holder narrowed it.
    pub attenuated: bool,
}

/// Why a token was not minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintError {
    Refused(Refusal),
    /// A defect or a store that did not answer: a server error.
    Failed(String),
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MintError::Refused(refusal) => write!(f, "{refusal}"),
            MintError::Failed(why) => f.write_str(why),
        }
    }
}

impl From<Refusal> for MintError {
    fn from(refusal: Refusal) -> MintError {
        MintError::Refused(refusal)
    }
}

/// A place in the status list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRef {
    pub idx: u64,
    pub uri: String,
}

/// What the realm is set to.
#[derive(Debug, Clone)]
pub struct TokenSettings {
    /// `gnap.accessTokenSigningAlg` as a usable algorithm, `None` for the
    /// realm's default.
    pub signing_alg: Option<String>,
    /// `gnap.jweEnc`.
    pub jwe_enc: String,
    pub jwe_policy: JwePolicy,
}

/// The resource server a token is for.
#[derive(Debug, Clone, Default)]
pub struct ResourceServer {
    pub identity: String,
    /// The public key it registered for encrypted tokens.
    pub jwe_key: Option<Json>,
}

/// What a token is minted for, beside its model.
#[derive(Debug, Clone, Default)]
pub struct MintContext {
    pub base: String,
    pub set_id: Option<String>,
    pub session_id: Option<String>,
    pub resource_server: Option<ResourceServer>,
    /// The application and the person the configured claims are read for.
    pub application: Option<String>,
    pub username: Option<String>,
}

/// What a token is judged with.
#[derive(Debug, Clone, Default)]
pub struct VerifyContext {
    pub base: String,
    /// The resource server a macaroon's root key is for.
    pub rs_identity: String,
    pub presentation: Presentation,
}

/// A JWS this realm's own key verified. Its times were not judged.
#[derive(Debug, Clone)]
pub struct OwnJws {
    pub header: Map<String, Json>,
    pub claims: Map<String, Json>,
}

/// The realm's keys, its status list and its configured claims.
pub trait TokenDoor: Send + Sync {
    fn settings(&self) -> TokenSettings;

    /// The realm's refresh-token secret, then each retired one still held.
    fn realm_secrets(&self) -> Vec<Vec<u8>>;

    /// `signJwt()`: sign with the realm's key for `alg` (its default when
    /// `None`), recording the token by its `jti` with the set and session.
    fn sign_jwt(
        &self,
        header: &Map<String, Json>,
        claims: &Map<String, Json>,
        alg: Option<&str>,
        context: &MintContext,
    ) -> impl Future<Output = Result<String, String>> + Send;

    /// The signature of a compact JWS under this realm's own keys, with an
    /// asymmetric algorithm and no other.
    fn verify_own_jws(
        &self,
        jws: &str,
    ) -> impl Future<Output = Result<OwnJws, String>> + Send;

    /// Take a place in the status list, in one operation.
    fn allocate_status(
        &self,
        jti: &str,
        base: &str,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<StatusRef, String>> + Send;

    /// `configuredJwtClaims('gnap_access_token', …)`.
    fn configured_claims(
        &self,
        application: &str,
        username: &str,
    ) -> Result<Map<String, Json>, String>;

    /// The realm's Ed25519 public keys, 32 octets each, the signing one
    /// first and then each that still verifies.
    fn ed25519_public_keys(&self) -> Result<Vec<Vec<u8>>, String>;

    /// The keys a capability is delegated with under `controller`, in the
    /// same order.
    fn zcap_keys(
        &self,
        controller: &str,
    ) -> impl Future<Output = Result<Vec<ZcapKey>, String>> + Send;

    /// `ensureMacaroonKeyOf(identifier)`: the sealed copy of its root key on
    /// the resource server's entry brought up to date.
    fn ensure_macaroon_key(
        &self,
        identity: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// `isHeaderType(typ)`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn is_header_type(typ: Option<&Json>) -> bool {
    let text = js::or_empty(typ).trim().to_lowercase();
    text == JWT_HEADER_TYP || text == JWT_HEADER_MEDIA_TYPE
}

fn derived(door: &impl TokenDoor, info: &str) -> Result<Vec<Vec<u8>>, String> {
    let keys = door
        .realm_secrets()
        .iter()
        .map(|secret| hkdf_sha256(secret, info.as_bytes(), 32))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if keys.is_empty() {
        return Err("no realm secret is held.".to_string());
    }
    Ok(keys)
}

/// `macaroonKeysFor(rsIdentity)`: a resource server's root keys, the one
/// that mints first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn macaroon_keys_for(
    door: &impl TokenDoor,
    rs_identity: &str,
) -> Result<Vec<Vec<u8>>, String> {
    derived(door, &format!("{MACAROON_INFO}{rs_identity}"))
}

/// `claimsOf(model, statusRef)` over the configured claims.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claims_of(
    model: &Json,
    status: Option<&StatusRef>,
    mut configured: Map<String, Json>,
) -> Map<String, Json> {
    configured.retain(|name, _| !PROTOCOL_CLAIMS.contains(&name.as_str()));
    let mut out = configured;
    out.insert("typ".to_string(), json!(JWT_TYP));
    for (claim, member) in [
        ("iss", "iss"),
        ("jti", "jti"),
        ("iat", "iat"),
        ("nbf", "nbf"),
        ("exp", "exp"),
        ("client_id", "instanceId"),
        ("access", "access"),
        ("label", "label"),
        ("sub", "sub"),
        ("cnf", "cnf"),
        ("act", "act"),
        ("grant_id", "grant"),
    ] {
        if let Some(value) = model.get(member).filter(|v| !v.is_null()) {
            out.insert(claim.to_string(), value.clone());
        }
    }
    let list =
        |name: &str| model[name].as_array().filter(|list| !list.is_empty());
    if let Some(flags) = list("flags") {
        out.insert("flags".to_string(), json!(flags));
    }
    if let Some(aud) = list("aud") {
        let aud = match aud.as_slice() {
            [one] => one.clone(),
            many => json!(many),
        };
        out.insert("aud".to_string(), aud);
    }
    if let Some(at) = status {
        out.insert(
            "status".to_string(),
            json!({ "status_list": { "idx": at.idx, "uri": at.uri } }),
        );
    }
    out
}

/// `modelOfClaims(claims)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn model_of_claims(claims: &Map<String, Json>) -> Json {
    let of = |name: &str| {
        claims
            .get(name)
            .filter(|v| js::truthy(v))
            .cloned()
            .unwrap_or(Json::Null)
    };
    let list = |name: &str| {
        claims
            .get(name)
            .filter(|v| v.is_array())
            .cloned()
            .unwrap_or(json!([]))
    };
    let raw = |name: &str| claims.get(name).cloned().unwrap_or(Json::Null);
    let aud = match claims.get("aud") {
        None => json!([]),
        Some(Json::Array(list)) => json!(list),
        Some(one) => json!([one]),
    };
    json!({
        "jti": of("jti"), "iss": of("iss"), "sub": of("sub"), "aud": aud,
        "instanceId": of("client_id"), "access": list("access"),
        "flags": list("flags"), "cnf": of("cnf"), "iat": of("iat"),
        "nbf": of("nbf"), "exp": of("exp"), "label": of("label"),
        "act": raw("act"), "grant": raw("grant_id"),
    })
}

/// `formatOf(value)`: the format a value looks like, before anything about
/// it is believed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn format_of(value: &str) -> &'static str {
    match value.matches('.').count() {
        2 => return "jwt-signed",
        4 => return "jwt-encrypted",
        _ => {}
    }
    let bytes = node_base64(value);
    if value.starts_with("eyJ") {
        let read: Option<Json> =
            serde_json::from_str(&String::from_utf8_lossy(&bytes)).ok();
        if read.is_some_and(|doc| js::truthy(&doc["parentCapability"])) {
            return "zcap";
        }
    }
    if bytes.first() == Some(&2) {
        "macaroon"
    } else {
        "biscuit"
    }
}

/// The five formats over the realm's keys.
pub struct Tokens<'a, D, B, Z> {
    pub door: &'a D,
    pub biscuit: &'a B,
    pub zcap: &'a Z,
}

impl<D, B, Z> Tokens<'_, D, B, Z>
where
    D: TokenDoor,
    B: BiscuitEngine,
    Z: ZcapEngine,
{
    /// `mint(format, model, context)`.
    #[tracing::instrument(level = "debug", skip_all, fields(format))]
    pub async fn mint(
        &self,
        format: &str,
        model: &Json,
        with: &MintContext,
    ) -> Result<Minted, MintError> {
        match format {
            "jwt-signed" => self.mint_jwt(model, with, false).await,
            "jwt-encrypted" => self.mint_jwt(model, with, true).await,
            "macaroon" => self.mint_macaroon(model, with).await,
            "biscuit" => Ok(token_biscuit::mint(model, self.biscuit).await?),
            "zcap" => {
                let keys = self
                    .zcap_keys(&with.base)
                    .await
                    .map_err(MintError::Failed)?;
                let key = keys.first().ok_or_else(|| {
                    MintError::Failed("the realm holds no zcap key.".into())
                })?;
                Ok(token_zcap::mint(model, key, self.zcap).await?)
            }
            other => Err(MintError::Failed(format!(
                "there is no access token format called \"{other}\"."
            ))),
        }
    }

    async fn mint_jwt(
        &self,
        model: &Json,
        with: &MintContext,
        encrypted: bool,
    ) -> Result<Minted, MintError> {
        let model = validate_model(model)?;
        let text = |name: &str| js::string_of(model.get(name));
        let jti = text("jti");
        let expires = js::number_or_zero(model.get("exp")) as i64 * 1000;
        let status = self
            .door
            .allocate_status(&jti, &with.base, expires)
            .await
            .map_err(MintError::Failed)?;
        let instance = text("instanceId");
        let application = with
            .application
            .as_deref()
            .filter(|a| !a.is_empty())
            .unwrap_or(&instance);
        let username = with.username.as_deref().unwrap_or("");
        let configured = self
            .door
            .configured_claims(application, username)
            .unwrap_or_else(|e| {
                tracing::error!(
                    "{}gnap: the custom claims configured for an \
                     access-token JWT could not be read, so the token is \
                     minted without them: {e}",
                    tag(codes::STS_GNAP_0908)
                );
                Map::new()
            });
        let claims = claims_of(&model, Some(&status), configured);
        let mut header = Map::new();
        header.insert("typ".to_string(), json!(JWT_HEADER_TYP));
        let settings = self.door.settings();
        let signed = self
            .door
            .sign_jwt(&header, &claims, settings.signing_alg.as_deref(), with)
            .await
            .map_err(MintError::Failed)?;
        if signed.split('.').count() != 3 {
            return Err(MintError::Failed(
                "the access token could not be signed.".to_string(),
            ));
        }
        let mut minted = Minted::new(signed, "jwt-signed", jti);
        minted.status_idx = Some(status.idx);
        if encrypted {
            let key = with
                .resource_server
                .as_ref()
                .and_then(|r| r.jwe_key.as_ref());
            minted.value = self
                .encrypt(&minted.value, key, &settings)
                .map_err(MintError::Failed)?;
            minted.format = "jwt-encrypted";
            minted.encrypted_to = Some(if key.is_some() {
                "resource-server"
            } else {
                "authorization-server"
            });
        }
        Ok(minted)
    }

    fn encrypt(
        &self,
        jws: &str,
        key: Option<&Json>,
        settings: &TokenSettings,
    ) -> Result<String, String> {
        let own;
        let mut options = EncryptOptions {
            cty: Some("JWT"),
            typ: Some("JWT"),
            policy: settings.jwe_policy,
            ..Default::default()
        };
        match key {
            Some(jwk) => {
                let named = jwk["alg"].as_str().filter(|a| !a.is_empty());
                options.alg = Some(named.unwrap_or(if jwk["kty"] == "EC" {
                    "ECDH-ES+A256KW"
                } else {
                    "RSA-OAEP-256"
                }));
                options.enc = if settings.jwe_enc.is_empty() {
                    "A256GCM"
                } else {
                    &settings.jwe_enc
                };
                options.jwk = Some(jwk);
            }
            None => {
                own = derived(self.door, JWE_INFO)?;
                options.alg = Some("dir");
                options.enc = "A256GCM";
                options.secret = own.first().map(Vec::as_slice);
            }
        }
        encrypt_compact(jws.as_bytes(), &options).map_err(|e| e.to_string())
    }

    async fn mint_macaroon(
        &self,
        model: &Json,
        with: &MintContext,
    ) -> Result<Minted, MintError> {
        let identity =
            with.resource_server.as_ref().map_or("", |r| &r.identity);
        let roots = macaroon_keys_for(self.door, identity)
            .map_err(MintError::Failed)?;
        let minted = token_macaroon::mint(model, &roots[0], None)?;
        if !identity.is_empty() {
            if let Err(e) = self.door.ensure_macaroon_key(identity).await {
                tracing::warn!(
                    "{}gnap: the macaroon root key of {} could not be \
                     brought up to date: {e}",
                    tag(codes::STS_GNAP_0655),
                    js::quoted(identity)
                );
            }
        }
        Ok(minted)
    }

    async fn zcap_keys(&self, base: &str) -> Result<Vec<ZcapKey>, String> {
        self.door
            .zcap_keys(&format!("{base}/gnap/zcap/controller"))
            .await
    }

    /// `verify(format, value, context)`: the token's own proof under every
    /// key of this realm that still verifies, then its model held to the
    /// presentation.
    #[tracing::instrument(level = "debug", skip_all, fields(format))]
    pub async fn verify(
        &self,
        format: &str,
        value: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        match format {
            "jwt-signed" => self.verify_jwt(value, with).await,
            "jwt-encrypted" => {
                let jws = self.open(value)?;
                self.verify_jwt(&jws, with).await
            }
            "macaroon" => self.verify_macaroon(value, with),
            "biscuit" => self.verify_biscuit(value, with).await,
            "zcap" => self.verify_zcap(value, with).await,
            other => Err(Refusal::new(
                codes::STS_GNAP_0344,
                format!("there is no access token format called \"{other}\"."),
            )),
        }
    }

    /// `openDir(value)`: an encrypted token under the realm's own secrets.
    fn open(&self, value: &str) -> Result<String, Refusal> {
        let no = |why: &str| {
            Refusal::new(
                codes::STS_GNAP_0341,
                format!("the encrypted access token does not decrypt: {why}"),
            )
        };
        let first = value.split('.').next().unwrap_or("");
        let header: Json =
            serde_json::from_str(&String::from_utf8_lossy(&node_base64(first)))
                .map_err(|e| no(&e.to_string()))?;
        if header.is_null() {
            return Err(no("its header is null"));
        }
        if header["alg"] != "dir" {
            return Err(Refusal::new(
                codes::STS_GNAP_0340,
                "the access token is encrypted to a resource server's key; \
                 only that resource server can read it.",
            ));
        }
        let policy = self.door.settings().jwe_policy;
        let mut why = None;
        for secret in derived(self.door, JWE_INFO).map_err(|e| no(&e))? {
            let opened = decrypt_compact(
                value,
                &DecryptOptions {
                    secret: Some(&secret),
                    allowed_alg: Some(&["dir"]),
                    allowed_enc: Some(&["A256GCM"]),
                    policy,
                    ..Default::default()
                },
            );
            match opened {
                Ok(opened) => {
                    return String::from_utf8(opened.plaintext)
                        .map_err(|e| no(&e.to_string()))
                }
                Err(e) => {
                    why.get_or_insert(e.to_string());
                }
            }
        }
        Err(no(&why.unwrap_or_default()))
    }

    async fn verify_jwt(
        &self,
        jws: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        let unsigned = |why: &str| {
            Refusal::new(
                codes::STS_GNAP_0342,
                format!("the access token signature does not verify: {why}"),
            )
        };
        let own = self
            .door
            .verify_own_jws(jws)
            .await
            .map_err(|why| unsigned(&why))?;
        for name in ["exp", "nbf"] {
            if own.claims.get(name).is_some_and(|v| !v.is_number()) {
                return Err(unsigned(&format!("{name} is not a number")));
            }
        }
        let foreign = |why: String| {
            Err(Refusal::new(
                codes::STS_GNAP_0343,
                format!("the JWT is not a GNAP access token{why}"),
            ))
        };
        let typ = own.header.get("typ");
        if !is_header_type(typ) {
            let named = match typ.filter(|t| js::truthy(t)) {
                Some(typ) => format!("\"{}\"", js::string(typ)),
                None => "absent".to_string(),
            };
            return foreign(format!(
                ": its header typ is {named}, and a GNAP access token's is \
                 \"{JWT_HEADER_TYP}\"."
            ));
        }
        let typ = own.claims.get("typ");
        if typ != Some(&json!(JWT_TYP)) {
            return foreign(format!(" (payload typ {}).", js::string_of(typ)));
        }
        let model = model_of_claims(&own.claims);
        check_presentation(&model, &with.presentation, &Narrowed::default())?;
        Ok(Verified {
            model,
            attenuated: false,
        })
    }

    fn verify_macaroon(
        &self,
        value: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        let unheld = |why: String| Refusal::new(codes::STS_GNAP_0314, why);
        let roots =
            macaroon_keys_for(self.door, &with.rs_identity).map_err(unheld)?;
        let mut first = None;
        for root in &roots {
            match token_macaroon::verify(value, root, &with.presentation) {
                Err(e) if e.code == codes::STS_GNAP_0314 => {
                    first.get_or_insert(e);
                }
                judged => return judged,
            }
        }
        Err(first.unwrap_or_else(|| unheld("no root key is held.".into())))
    }

    async fn verify_biscuit(
        &self,
        value: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        let unheld = |why: String| Refusal::new(codes::STS_GNAP_0320, why);
        let keys = self.door.ed25519_public_keys().map_err(unheld)?;
        let mut first = None;
        for key in &keys {
            match token_biscuit::verify(
                value,
                key,
                &with.presentation,
                self.biscuit,
            )
            .await
            {
                Ok(verified) => return Ok(verified),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_else(|| unheld("no key is held.".into())))
    }

    async fn verify_zcap(
        &self,
        value: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        let unheld = |why: String| Refusal::new(codes::STS_GNAP_0330, why);
        let keys = self.zcap_keys(&with.base).await.map_err(unheld)?;
        let mut first = None;
        for key in &keys {
            match token_zcap::verify(value, key, &with.presentation, self.zcap)
                .await
            {
                Ok(verified) => return Ok(verified),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_else(|| unheld("no key is held.".into())))
    }
}
