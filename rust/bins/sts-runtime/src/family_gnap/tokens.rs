// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ACCESS TOKEN IS MADE WITH: `sts-gnap`'s token door over the
//! realm's key set, its token register and its status list.
//!
//! Two formats have no engine here and are refused, minted or presented: a
//! biscuit and a zcap. Neither is offered in discovery (`service.rs`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::algorithms::Surface;
use sts_gnap::application::KIND_RS;
use sts_gnap::js;
use sts_gnap::service::{Seen, Service as _};
use sts_gnap::token_biscuit::{
    Answers, BiscuitEngine, BiscuitMinted, EngineError, Program, RunLimits,
    Term,
};
use sts_gnap::token_zcap::{ZcapEngine, ZcapKey};
use sts_gnap::tokens::{
    macaroon_keys_for, MintContext, OwnJws, StatusRef, TokenDoor,
    TokenSettings, Tokens, JWT_HEADER_TYP,
};
use sts_oauth::minted::IssuedUnder;

use super::hex;
use super::service::World;
use crate::family::FamilyDeps;

/// The label `gnapMacaroonKey` is sealed under.
const CREDENTIAL_LABEL: &str = "gnap-macaroon-key";
const MACAROON_KEY: &str = "gnapMacaroonKey";

/// The engine of neither format.
pub struct NoEngine;

/// The token door of one request.
pub struct Door<'w>(pub &'w World);

/// The mint a request's grants use.
pub type Mint<'a> = Tokens<'a, Door<'a>, NoEngine, NoEngine>;

/// A JWS one of the realm's own keys made: its signature is checked, and its
/// times are not. With `algorithms`, only one of those.
#[tracing::instrument(level = "debug", skip_all)]
pub fn own_jws(
    deps: &FamilyDeps,
    token: &str,
    algorithms: Option<&[&str]>,
) -> Result<OwnJws, String> {
    let first = token.split('.').next().unwrap_or("");
    let header: Map<String, Json> =
        sts_crypto::b64::decode_strict(first, "header")
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .ok_or("it is not a compact JWS")?;
    let alg = js::or_empty(header.get("alg"));
    if algorithms.is_some_and(|all| !all.contains(&alg.as_str())) {
        return Err(format!("it is signed with {alg}"));
    }
    let now = chrono::Utc::now().timestamp();
    let signer = &deps.oauth.tokens.signer;
    match signer.verify_own_signature(token, now)? {
        Json::Object(claims) => Ok(OwnJws { header, claims }),
        _ => Err("its payload is not a JSON object".to_string()),
    }
}

/// The algorithm the JWT formats are signed with now.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signing_alg(world: &World) -> String {
    let policy = sts_crypto::signature_policy::installed();
    let default = match policy.sign_cause(Surface::Jose, "RS256") {
        None => "RS256",
        Some(_) => "ML-DSA-65",
    };
    let set = world.text("gnap.accessTokenSigningAlg");
    if set.is_empty() || set == "default" {
        return default.to_string();
    }
    match policy.sign_cause(Surface::Jose, &set) {
        None => set,
        Some(cause) => {
            tracing::warn!(
                "{}gnap: the \"{}\" realm signs with {default} where a \
                 setting names {set}: {}",
                tag(codes::STS_KEYS_0178),
                realm::current_id(),
                cause.message
            );
            default.to_string()
        }
    }
}

fn key_set(world: &World) -> Result<sts_store::key_sets::KeySet, String> {
    let sets = world.parts.shared.deps.persistence.key_sets();
    sets.and_then(|sets| sets.open(&realm::current_id()))
        .ok_or_else(|| "no key set is held for this realm".to_string())
}

/// `GET /gnap/keys`. The zcap entry is left out: this runtime delegates no
/// capability, and publishes no controller document to name.
#[tracing::instrument(level = "debug", skip_all)]
pub fn material(world: &World, base: &str) -> Result<Json, String> {
    let set = key_set(world)?;
    let alg = signing_alg(world);
    let (_, kid) = set.signer_for(&alg, "")?;
    let keys = ed25519_jwks(&set);
    let written: Vec<Json> = keys
        .iter()
        .filter_map(raw_x)
        .map(|raw| json!(format!("ed25519/{}", hex(&raw))))
        .collect();
    let current = written.first().ok_or("no Ed25519 key is held")?;
    // In the order Node writes the members in.
    let mut jwk = serde_json::Map::new();
    for name in ["use", "alg", "kty", "crv", "x", "kid"] {
        if let Some(value) = keys[0].get(name) {
            jwk.insert(name.to_string(), value.clone());
        }
    }
    Ok(json!({
        "jwt": {
            "jwks_uri": format!("{base}/oauth2/jwks"),
            "alg": alg, "kid": kid, "typ": JWT_HEADER_TYP,
            "status_list_aggregation_endpoint":
                format!("{base}/status-lists"),
        },
        "biscuit": {
            "algorithm": "ed25519", "root_public_key": current,
            "revocation_endpoint":
                format!("{base}{}", super::BISCUIT_REVOCATIONS),
            "jwk": jwk, "root_public_keys": written,
        },
        "macaroon": {
            "root_key": "per resource server; carried (sealed) on the \
                         resource server's application entry as \
                         gnapMacaroonKey",
        },
        "jwt-encrypted": {
            "authorization_server":
                "dir/A256GCM under a realm-derived key (introspect)",
            "resource_server":
                "the resource server's registered gnapJweKey",
        },
    }))
}

fn raw_x(jwk: &Json) -> Option<Vec<u8>> {
    let x = sts_crypto::b64::decode_loose(jwk["x"].as_str()?).ok()?;
    (x.len() == 32).then_some(x)
}

// The realm's Ed25519 keys, the one that signs first, then the next one and
// each retired one within its grace.
fn ed25519_jwks(set: &sts_store::key_sets::KeySet) -> Vec<Json> {
    let is = |jwk: &Json| jwk["crv"] == "Ed25519" && raw_x(jwk).is_some();
    let mut out: Vec<Json> = set
        .curve_keys()
        .into_iter()
        .filter(|one| one.alg == "EdDSA" && is(&one.public_jwk))
        .map(|one| one.public_jwk)
        .take(1)
        .collect();
    let now = chrono::Utc::now().timestamp_millis() as f64;
    let standby = set.blob.pointer("/generations/standby");
    let all = standby.and_then(Json::as_array).into_iter().flatten();
    for one in all.filter(|one| one["unit"] == "jose:EdDSA:Ed25519") {
        let until = one["retiredUntil"].as_f64().unwrap_or(0.0);
        let over = one["role"] == "retired" && until > 0.0 && until <= now;
        if !over && is(&one["publicJwk"]) {
            out.push(one["publicJwk"].clone());
        }
    }
    out
}

impl TokenDoor for Door<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    fn settings(&self) -> TokenSettings {
        let mode = &self.0.parts.shared.deps.mode;
        let enc = self.0.text("gnap.jweEnc");
        TokenSettings {
            signing_alg: Some(signing_alg(self.0)),
            jwe_enc: if enc.is_empty() {
                "A256GCM".to_string()
            } else {
                enc
            },
            jwe_policy: sts_crypto::jwe::JwePolicy {
                cbc: mode.allows_cbc_jwe(),
                legacy_hashes: mode.allows_legacy_hashes(),
            },
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn realm_secrets(&self) -> Vec<Vec<u8>> {
        let set = match key_set(self.0) {
            Ok(set) => set,
            Err(why) => {
                tracing::debug!("gnap: no realm secret: {why}");
                return Vec::new();
            }
        };
        let secret = |keys: &Json| {
            let raw = STANDARD.decode(keys["secret"].as_str()?).ok()?;
            (!raw.is_empty()).then_some(raw)
        };
        // Without the current one nothing is derived: a retired secret
        // verifies and never mints.
        let Some(current) = secret(&set.blob["refreshTokenEncKeys"]) else {
            return Vec::new();
        };
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let at = |one: &Json, name: &str| one[name].as_f64().unwrap_or(0.0);
        let held = set.blob.pointer("/generations/retiredRefresh");
        let mut retired: Vec<&Json> = held
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter(|one| {
                let until = at(one, "retiredUntil");
                until <= 0.0 || until > now
            })
            .collect();
        retired
            .sort_by(|a, b| at(b, "retiredAt").total_cmp(&at(a, "retiredAt")));
        std::iter::once(current)
            .chain(retired.iter().filter_map(|one| secret(&one["keys"])))
            .collect()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn sign_jwt(
        &self,
        header: &Map<String, Json>,
        claims: &Map<String, Json>,
        alg: Option<&str>,
        context: &MintContext,
    ) -> Result<String, String> {
        let tokens = &self.0.parts.shared.deps.oauth.tokens;
        let typ = js::or_empty(header.get("typ"));
        let alg = alg.unwrap_or("RS256");
        let signed = tokens.signer.sign(claims, &typ, alg).await?;
        tokens.register.record_jwt(
            &realm::current_id(),
            &Json::Object(claims.clone()),
            &signed,
            &IssuedUnder {
                kind: "gnap_access_token".to_string(),
                grant: "gnap".to_string(),
                session_id: context.session_id.clone().unwrap_or_default(),
                session_authenticated: context.session_id.is_some(),
                set_id: context.set_id.clone().unwrap_or_default(),
                ..Default::default()
            },
            chrono::Utc::now().timestamp_millis(),
        );
        Ok(signed)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn verify_own_jws(&self, jws: &str) -> Result<OwnJws, String> {
        own_jws(&self.0.parts.shared.deps, jws, None)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    async fn allocate_status(
        &self,
        jti: &str,
        base: &str,
        expires_at_ms: i64,
    ) -> Result<StatusRef, String> {
        let status = &self.0.parts.shared.deps.oauth.tokens.status;
        let entry = sts_oauth::token_endpoint::StatusEntry {
            jti,
            kind: "gnap",
            base,
            expires_at_ms,
        };
        let taken = status.allocate(entry).await;
        let (idx, uri) = taken.map_err(|no| no.why)?;
        Ok(StatusRef { idx, uri })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn configured_claims(
        &self,
        application: &str,
        username: &str,
    ) -> Result<Map<String, Json>, String> {
        let about = json!({ "application": application,
                            "client_id": application, "username": username });
        let now = chrono::Utc::now().timestamp_millis();
        Ok(self.0.parts.shared.deps.oauth.custom.ask(|sets| {
            sets.configured_jwt_claims("gnap_access_token", &about, now)
        }))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn ed25519_public_keys(&self) -> Result<Vec<Vec<u8>>, String> {
        let set = key_set(self.0)?;
        Ok(ed25519_jwks(&set).iter().filter_map(raw_x).collect())
    }

    async fn zcap_keys(
        &self,
        _controller: &str,
    ) -> Result<Vec<ZcapKey>, String> {
        Err("this runtime delegates no capability yet".to_string())
    }

    #[tracing::instrument(level = "debug", skip(self))]
    async fn ensure_macaroon_key(&self, identity: &str) -> Result<(), String> {
        let Some(app) = self.0.application(identity) else {
            return Ok(());
        };
        let keys = macaroon_keys_for(self, identity)?;
        let value = sts_crypto::b64::encode(keys.first().ok_or("no key")?);
        let deps = &self.0.parts.shared.deps;
        let sealing = self.0.parts.shared.registers.apps.env();
        let held = |app: Option<sts_gnap::application::Application>| {
            let text = app?.value(MACAROON_KEY)?;
            if sealing.is_sealed(&text) {
                return deps
                    .persistence
                    .data_keys()
                    .open(&text, CREDENTIAL_LABEL);
            }
            Some(text)
        };
        if held(Some(app)).as_deref() == Some(value.as_str()) {
            return Ok(());
        }
        self.0.seen(&Seen {
            identifier: identity,
            kind: Some(KIND_RS),
            fields: vec![(MACAROON_KEY, value.clone())],
            counts: false,
            user: None,
            session: None,
            note: None,
        });
        if held(self.0.application(identity)).as_deref() != Some(&value) {
            tracing::warn!(
                "{}gnap: the macaroon root key was not recorded on \
                 \"{identity}\"; a resource server verifying macaroons \
                 itself will not find it.",
                tag(codes::STS_GNAP_0655)
            );
        }
        Ok(())
    }
}

fn no_biscuit<T>() -> Result<T, EngineError> {
    Err(EngineError::Load(
        "this runtime has no engine for a biscuit yet".to_string(),
    ))
}

impl BiscuitEngine for NoEngine {
    async fn mint(&self, _of: &Program) -> Result<BiscuitMinted, EngineError> {
        no_biscuit()
    }
    async fn authorize(
        &self,
        _value: &str,
        _public_key: &[u8],
        _authorizer: &Program,
        _queries: &[&str],
        _limits: RunLimits,
    ) -> Result<Answers, EngineError> {
        no_biscuit()
    }
    async fn attenuate(
        &self,
        _value: &str,
        _public_key: &[u8],
        _source: &str,
        _params: &[(String, Term)],
    ) -> Result<String, EngineError> {
        no_biscuit()
    }
}

fn no_zcap<T>() -> Result<T, String> {
    Err("this runtime has no engine for a zcap yet".to_string())
}

impl ZcapEngine for NoEngine {
    async fn delegate(
        &self,
        _capability: &Json,
        _key: &ZcapKey,
        _created: &str,
    ) -> Result<Json, String> {
        no_zcap()
    }
    async fn verify(
        &self,
        _capability: &Json,
        _key: &ZcapKey,
        _expected_root: &str,
        _now: i64,
    ) -> Result<(), String> {
        no_zcap()
    }
    fn method(&self, _key: &ZcapKey) -> Result<Json, String> {
        no_zcap()
    }
}
