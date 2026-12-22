// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_did.ts`: the did:web identifiers of this realm and of its
//! applications, their documents, and the Domain Linkage Credentials that
//! tie each to its origin (DIF Well-Known DID Configuration).

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::jws::sign_input;
use sts_crypto::jws_alg::JwsAlg;
use sts_crypto::keys::JwsKey;
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{encode_uri_component, iso_instant};

use crate::algorithms::Algorithms;
use crate::configs::{config, Format};
use crate::js;
use crate::jws::{header, sign_compact};
use crate::multikey::{multibase_encode, Multibase};
use crate::ports::{
    DidApplication, DidApplications, DidKeys, HeldKey, RsaPublished,
};
use crate::{VcError, VcResult};

const DID_V1: &str = "https://www.w3.org/ns/did/v1";
const JWS_2020_V1: &str = "https://w3id.org/security/suites/jws-2020/v1";
const MULTIKEY_V1: &str = "https://w3id.org/security/multikey/v1";
/// The DID Configuration context.
pub const DID_CONFIGURATION_CONTEXT: &str =
    "https://identity.foundation/.well-known/did-configuration/v1";

/// The host and path segments a did:web is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidWebParts {
    pub host: String,
    pub segments: Vec<String>,
}

/// `didWebPartsOf()`, of a base URL.
#[tracing::instrument(level = "debug")]
pub fn did_web_parts(base: &str) -> DidWebParts {
    let rest = match base.split_once("://") {
        Some((scheme, rest))
            if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')
                }) =>
        {
            rest
        }
        _ => base,
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    DidWebParts {
        host: host.to_string(),
        segments: path
            .split('/')
            .filter(|one| !one.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

/// `stsDid(req)`: the realm's DID at the base URL a request reached.
#[tracing::instrument(level = "debug")]
pub fn realm_did(base: &str) -> String {
    let parts = did_web_parts(base);
    let named: Vec<String> = std::iter::once(&parts.host)
        .chain(&parts.segments)
        .map(|one| one.replace(':', "%3A"))
        .collect();
    format!("did:web:{}", named.join(":"))
}

/// `stsDid()` with no request.
#[tracing::instrument(level = "debug")]
pub fn local_did(port: u16) -> String {
    format!("did:web:localhost%3A{}", port)
}

/// `applicationDid()`: `applications` and the identifier, percent-encoded
/// past what `encodeURIComponent` leaves, under the realm's own.
#[tracing::instrument(level = "debug")]
pub fn application_did(base: &str, identifier: &str) -> String {
    let segment: String = encode_uri_component(identifier)
        .chars()
        .map(|c| match c {
            '!' | '\'' | '(' | ')' | '*' | '~' => {
                format!("%{:02X}", c as u32)
            }
            other => other.to_string(),
        })
        .collect();
    format!("{}:applications:{}", realm_did(base), segment)
}

/// `didHasPath()`: whether did:web resolves the realm's DID at
/// `<base>/did.json` rather than under `/.well-known/`.
#[tracing::instrument(level = "debug")]
pub fn has_path(base: &str) -> bool {
    !did_web_parts(base).segments.is_empty()
}

fn no_application(why: String) -> VcError {
    VcError::coded(why, codes::STS_VC_0114)
}

fn trimmed(values: &[String]) -> impl Iterator<Item = &str> {
    values
        .iter()
        .map(|one| one.trim_matches(js::is_space))
        .filter(|one| !one.is_empty())
}

fn method(did: &str, kid: &str, jwk: &Json) -> Json {
    json!({
        "id": format!("{}#{}", did, kid),
        "type": "JsonWebKey2020",
        "controller": did,
        "publicKeyJwk": jwk,
    })
}

fn id_of(method: &Json) -> &str {
    method["id"].as_str().unwrap_or("")
}

fn ids(methods: &[Json]) -> Json {
    methods.iter().map(|one| one["id"].clone()).collect()
}

fn lists(methods: &[Json], id: &str) -> bool {
    methods.iter().any(|one| id_of(one) == id)
}

/// An application's DID and its document.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationDid {
    pub did: String,
    pub document: Json,
}

/// `applicationDidDocument()`; a value the register would not accept is
/// left out of it.
#[tracing::instrument(level = "debug", skip(applications))]
pub fn application_document(
    applications: &dyn DidApplications,
    base: &str,
    identifier: &str,
) -> VcResult<ApplicationDid> {
    let held = applications.get(identifier).ok_or_else(|| {
        no_application(format!(
            "There is no application called \"{}\" in this realm.",
            identifier
        ))
    })?;
    document_of(applications, &held, base, identifier)
}

fn document_of(
    applications: &dyn DidApplications,
    held: &DidApplication,
    base: &str,
    identifier: &str,
) -> VcResult<ApplicationDid> {
    if !held.declared {
        return Err(no_application(format!(
            "The application \"{}\" is not declared for the Decentralized \
             Identifier (DID) family, so this service advertises no DID for \
             it.",
            identifier
        )));
    }
    let did = application_did(base, identifier);
    let mut methods: Vec<Json> = Vec::new();
    for text in trimmed(&held.public_keys) {
        let read = serde_json::from_str::<Json>(text).ok();
        let Some(jwk) = read.filter(|jwk| {
            sts_oauth::js::truthy(Some(jwk))
                && applications.value_ok("didPublicKeyJwk", text)
        }) else {
            continue;
        };
        let mut kid = js::or_empty(jwk.get("kid"));
        if kid.is_empty() {
            kid = thumbprint(&jwk)
                .unwrap_or_else(|| format!("key-{}", methods.len() + 1));
        }
        if !lists(&methods, &format!("{}#{}", did, kid)) {
            methods.push(method(&did, &kid, &jwk));
        }
    }
    if methods.is_empty() {
        return Err(no_application(format!(
            "The application \"{}\" has no public key in didPublicKeyJwk, so \
             its DID document would describe nothing a relying party can \
             check. Generate a key pair on its page, or add the public half \
             of one.",
            identifier
        )));
    }
    let mut document = Map::new();
    let mut put = |name: &str, value: Json| {
        document.insert(name.to_string(), value);
    };
    put("@context", json!([DID_V1, JWS_2020_V1]));
    put("id", json!(did));
    let known: Vec<&str> = trimmed(&held.also_known_as)
        .filter(|one| applications.value_ok("didAlsoKnownAs", one))
        .collect();
    if !known.is_empty() {
        put("alsoKnownAs", json!(known));
    }
    let every = ids(&methods);
    put("verificationMethod", Json::Array(methods));
    put("authentication", every.clone());
    put("assertionMethod", every);
    let services: Vec<Json> = trimmed(&held.services)
        .filter(|one| applications.value_ok("didService", one))
        .filter_map(|one| one.split_once('|'))
        .enumerate()
        .map(|(i, (kind, endpoint))| {
            json!({
                "id": format!("{}#service-{}", did, i + 1),
                "type": kind.trim_matches(js::is_space),
                "serviceEndpoint": endpoint.trim_matches(js::is_space),
            })
        })
        .collect();
    if !services.is_empty() {
        put("service", Json::Array(services));
    }
    Ok(ApplicationDid {
        did,
        document: Json::Object(document),
    })
}

/// A DID Configuration for an application to host.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainLinkage {
    pub did: String,
    pub origin: String,
    pub kid: String,
    pub did_configuration: Json,
    pub filename: String,
    pub host_at: String,
}

/// One of an application's kept keys, that its document publishes.
struct Kept {
    key: JwsKey,
    kid: String,
    alg: String,
}

/// The published method a kept key is: by its `kid`, or its thumbprint.
fn published_as(
    published: &[String],
    jwk: &Json,
    thumbprint: Option<String>,
) -> Option<String> {
    let listed = |kid: &String| !kid.is_empty() && published.contains(kid);
    Some(js::or_empty(jwk.get("kid")))
        .filter(listed)
        .or_else(|| thumbprint.filter(listed))
}

fn kept_classical(published: &[String], jwk: &Json) -> Option<Kept> {
    // A private key, or it signs nothing.
    jwk.get("d")?;
    let key = JwsKey::from_jwk(jwk).ok()?;
    let public = key.public_jwk().ok()??;
    let kid = published_as(published, jwk, thumbprint(&public))?;
    let named = js::or_empty(jwk.get("alg"));
    let alg = if !named.is_empty() {
        named
    } else if jwk["kty"] == "OKP" {
        "EdDSA".to_string()
    } else if jwk["crv"] == "P-384" {
        "ES384".to_string()
    } else {
        "ES256".to_string()
    };
    Some(Kept { key, kid, alg })
}

fn kept_quantum(published: &[String], jwk: &Json) -> Option<Kept> {
    let private = jwk.get("priv").and_then(Json::as_str)?;
    if private.is_empty() {
        return None;
    }
    let kid = published_as(published, jwk, thumbprint(jwk))?;
    Some(Kept {
        key: JwsKey::from_jwk(jwk).ok()?,
        kid,
        alg: js::or_empty(jwk.get("alg")),
    })
}

fn no_slashes(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// The claims of a Domain Linkage Credential in its JWT form.
fn linkage_claims(did: &str, origin: &str, now_s: i64, exp_s: i64) -> Json {
    json!({
        "iss": did,
        "sub": did,
        "nbf": now_s,
        "exp": exp_s,
        "vc": {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                DID_CONFIGURATION_CONTEXT
            ],
            "issuer": did,
            "issuanceDate": iso_instant(now_s * 1000),
            "expirationDate": iso_instant(exp_s * 1000),
            "type": ["VerifiableCredential", "DomainLinkageCredential"],
            "credentialSubject": { "id": did, "origin": origin },
        },
    })
}

/// `vc_did.ts`, over the ambient realm.
pub struct RealmDid {
    algorithms: Algorithms,
    keys: Arc<dyn DidKeys>,
}

impl RealmDid {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(algorithms: Algorithms, keys: Arc<dyn DidKeys>) -> RealmDid {
        RealmDid { algorithms, keys }
    }

    /// `oid4vci.domainLinkageLifetimeS`, or a year.
    fn linkage_lifetime(&self) -> i64 {
        const SETTING: &str = "oid4vci.domainLinkageLifetimeS";
        match self.algorithms.settings().number(SETTING) {
            0 => 365 * 24 * 3600,
            seconds => seconds,
        }
    }

    fn quantum_on(&self) -> bool {
        self.algorithms.policy().post_quantum_on()
    }

    /// `applicationDomainLinkage()`: a Domain Linkage Credential for one of
    /// the application's own `LinkedDomains`, signed with a key this
    /// service kept for it. CPU work.
    #[tracing::instrument(level = "debug", skip(self, applications))]
    pub fn application_linkage(
        &self,
        applications: &dyn DidApplications,
        base: &str,
        identifier: &str,
        origin: &str,
        now_s: i64,
    ) -> VcResult<DomainLinkage> {
        let refuse = |why: String| Err(VcError::coded(why, codes::STS_VC_0115));
        let built = match application_document(applications, base, identifier) {
            Ok(built) => built,
            Err(e) => return refuse(e.message),
        };
        let did = built.did;
        let origin = no_slashes(origin.trim_matches(js::is_space));
        let services = js::many(built.document.get("service"));
        let linked: Vec<&str> = services
            .into_iter()
            .filter(|one| one["type"] == "LinkedDomains")
            .filter_map(|one| one["serviceEndpoint"].as_str())
            .map(no_slashes)
            .collect();
        if linked.is_empty() {
            return refuse(format!(
                "The application \"{}\" names no LinkedDomains service in \
                 didService, so there is no origin to link its DID to. Add \
                 one, such as LinkedDomains|https://app.example.com.",
                identifier
            ));
        }
        if !linked.contains(&origin) {
            return refuse(format!(
                "\"{}\" is not one of the LinkedDomains origins of \"{}\": \
                 {}.",
                origin,
                identifier,
                linked.join(", ")
            ));
        }
        let published: Vec<String> =
            js::many(built.document.get("verificationMethod"))
                .into_iter()
                .filter_map(|one| id_of(one).get(did.len() + 1..))
                .map(str::to_string)
                .collect();
        let held = applications.get(identifier).unwrap_or_default();
        let kept: Vec<Json> =
            serde_json::from_str(&held.private_keys).unwrap_or_default();
        let mut passed_over = false;
        let signer = kept.iter().find_map(|jwk| {
            if jwk["kty"] != "AKP" {
                return kept_classical(&published, jwk);
            }
            if !self.quantum_on() {
                passed_over = true;
                return None;
            }
            kept_quantum(&published, jwk)
        });
        let Some(signer) = signer else {
            if passed_over {
                return refuse(format!(
                    "The keys this service kept for the DID of \"{}\" are \
                     post-quantum, and keys.postQuantumSigning is off, so \
                     this realm signs nothing with them. Turn it on, or \
                     generate an ES256, ES384 or EdDSA key pair.",
                    identifier
                ));
            }
            return refuse(format!(
                "None of the keys the DID document of \"{}\" publishes has a \
                 private half this service kept, so it cannot sign the \
                 linkage. Generate a key pair on the application's page; a \
                 key added to didPublicKeyJwk by hand cannot sign.",
                identifier
            ));
        };
        let exp_s = now_s + self.linkage_lifetime();
        let segment = |value: &Json| {
            sts_crypto::b64::encode(js::stringify(Some(value)).as_bytes())
        };
        let kid = format!("{}#{}", did, signer.kid);
        let input = format!(
            "{}.{}",
            segment(&Json::Object(header(&signer.alg, &kid))),
            segment(&linkage_claims(&did, origin, now_s, exp_s))
        );
        let signature = sign_input(&signer.alg, &signer.key, input.as_bytes())?;
        let token =
            format!("{}.{}", input, sts_crypto::b64::encode(&signature));
        let host: String = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .unwrap_or(origin)
            .chars()
            .map(|c| match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '-' => c,
                _ => '_',
            })
            .collect();
        Ok(DomainLinkage {
            origin: origin.to_string(),
            kid: signer.kid,
            did_configuration: json!({
                "@context": DID_CONFIGURATION_CONTEXT,
                "linked_dids": [token],
            }),
            filename: format!("did-configuration-{}.json", host),
            host_at: format!("{}/.well-known/did-configuration.json", origin),
            did,
        })
    }

    /// `domainLinkageCredential()`: the realm's own, for its own origin.
    /// Refused where the realm does not list the algorithm credentials are
    /// signed with. `key` is the realm's key for
    /// [`Algorithms::credential_alg`].
    #[tracing::instrument(level = "debug", skip(self, key))]
    pub async fn domain_linkage(
        &self,
        base: &str,
        key: &dyn HeldKey,
        now_s: i64,
    ) -> VcResult<String> {
        let refused = self.algorithms.credential_refusal(
            key.alg(),
            "oid4vci.credentialSigningAlgorithm",
        );
        if let Some(refused) = refused {
            return Err(refused);
        }
        let did = realm_did(base);
        let exp_s = now_s + self.linkage_lifetime();
        let kid = format!("{}#{}", did, key.kid());
        let claims = linkage_claims(&did, base, now_s, exp_s);
        sign_compact(header(key.alg(), &kid), &claims, key).await
    }

    /// `stsDidDocument()`: every key a relying party may have to check a
    /// credential, a request or a presentation of this realm with. A key it
    /// cannot publish is logged and left out.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn document(&self, base: &str, now_ms: i64) -> VcResult<Json> {
        let did = realm_did(base);
        let rsa = |key: &RsaPublished| {
            let jwk = json!({
                "kty": "RSA", "use": "sig", "alg": "RS256", "kid": key.kid,
                "n": key.n, "e": key.e,
            });
            method(&did, &key.kid, &jwk)
        };
        let current = self.keys.rsa();
        let mut methods = vec![rsa(&current)];
        methods.extend(self.keys.other_rsa().iter().map(rsa));
        self.publish_credential_key(&did, &current.kid, now_ms, &mut methods)
            .await?;
        for jwk in self.keys.verification_keys() {
            let kid = js::text(jwk.get("kid"));
            let off = jwk["kty"] == "AKP" && !self.quantum_on();
            if !off && !lists(&methods, &format!("{}#{}", did, kid)) {
                methods.push(method(&did, &kid, &jwk));
            }
        }
        self.publish_request_key(&did, &mut methods).await;
        let before = methods.len();
        if let Err(e) = self.publish_bbs(&did, &mut methods).await {
            tracing::error!(
                "{}the BBS key could not be published in the DID document: {}",
                tag(codes::STS_VC_0044),
                e
            );
        }
        let mut contexts = vec![DID_V1, JWS_2020_V1];
        if methods.len() > before {
            contexts.push(MULTIKEY_V1);
        }
        let every = ids(&methods);
        Ok(json!({
            "@context": contexts,
            "id": did,
            "verificationMethod": methods,
            "authentication": [every[0]],
            "assertionMethod": every,
        }))
    }

    async fn publish_bbs(
        &self,
        did: &str,
        methods: &mut Vec<Json>,
    ) -> VcResult<()> {
        for (kid, key) in self.keys.bbs().await? {
            methods.push(json!({
                "id": format!("{}#{}", did, kid),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": bbs_multikey(&key)?,
            }));
        }
        Ok(())
    }

    /// The key credentials are signed with, the next one, and those still
    /// verified with.
    async fn publish_credential_key(
        &self,
        did: &str,
        rsa_kid: &str,
        now_ms: i64,
        methods: &mut Vec<Json>,
    ) -> VcResult<()> {
        let alg = self.algorithms.credential_alg();
        let quantum =
            JwsAlg::by_name(&alg).is_some_and(JwsAlg::is_post_quantum);
        if alg == "RS256" || (quantum && !self.quantum_on()) {
            return Ok(());
        }
        let kid = self.keys.credential_kid(&alg).await?;
        if kid == rsa_kid {
            return Ok(());
        }
        let held = self.keys.held();
        let found = held
            .iter()
            .find(|(_, jwk)| jwk["kid"].as_str() == Some(kid.as_str()));
        let Some((held_alg, jwk)) = found else {
            tracing::error!(
                "{}the {} key credentials are signed with is not in this \
                 realm's key set, so the DID document cannot publish it.",
                tag(codes::STS_VC_0043),
                alg
            );
            return Ok(());
        };
        methods.push(method(did, &kid, jwk));
        let crv = js::or_empty(jwk.get("crv"));
        for one in self.keys.standby() {
            let current = one.next
                || one.retired_until_ms <= 0
                || one.retired_until_ms > now_ms;
            if !one.rsa && one.alg == *held_alg && one.crv == crv && current {
                methods.push(method(did, &one.kid, &one.public_jwk));
            }
        }
        Ok(())
    }

    /// The key OpenID4VP requests are signed with.
    async fn publish_request_key(&self, did: &str, methods: &mut Vec<Json>) {
        const SETTING: &str = "oid4vp.requestObjectSigningAlgorithm";
        let alg = self.algorithms.settings().text(SETTING);
        let quantum =
            JwsAlg::by_name(&alg).is_some_and(JwsAlg::is_post_quantum);
        if alg.is_empty()
            || alg == "RS256"
            || self.algorithms.turned_off(&alg)
            || (quantum && !self.quantum_on())
        {
            return;
        }
        match self.keys.request_object_key(&alg).await {
            Ok((kid, jwk)) => {
                if !lists(methods, &format!("{}#{}", did, kid)) {
                    methods.push(method(did, &kid, &jwk));
                }
            }
            Err(e) => tracing::error!(
                "{}the {} key OpenID4VP requests are signed with could not \
                 be published in the DID document: {}",
                tag(codes::STS_VC_0155),
                alg,
                e
            ),
        }
    }

    /// `issuerDidFor()`: the DID a configuration's credentials are issued
    /// by, or `None` for the Credential Issuer Identifier. The two settings
    /// are fixed when the process starts.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn issuer_did(&self, config_id: &str, base: &str) -> Option<String> {
        let named = config(config_id);
        let setting = match named.map(|one| one.format) {
            Some(Format::LdpVc) => "oid4vci.ldpVcIssuerDid",
            _ => "oid4vci.sdJwtIssuerDid",
        };
        let by_did = named.is_some_and(|one| one.issuer_did)
            || self.algorithms.settings().flag(setting);
        by_did.then(|| realm_did(base))
    }
}

/// `bbs2023.publicKeyMultibase()`: a BLS12-381 G2 key as a Multikey.
fn bbs_multikey(key: &[u8]) -> VcResult<String> {
    if key.len() != 96 {
        return Err(VcError::new(format!(
            "a BLS12-381 G2 public key is 96 bytes; got {}.",
            key.len()
        )));
    }
    let bytes = [&[0xeb, 0x01][..], key].concat();
    Ok(multibase_encode(&bytes, Multibase::Base58Btc))
}
