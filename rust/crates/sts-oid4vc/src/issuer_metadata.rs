// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Credential Issuer Metadata (OpenID4VCI section 12.2):
//! `vc_issuer.ts`'s `vciMetadata()`. Nothing is advertised that the same
//! settings refuse: each list is narrowed as the endpoint narrows what it
//! accepts.

use serde_json::{json, Map, Value as Json};
use sts_crypto::algorithms::{Registry, SignaturePolicy, Surface};

use crate::algorithms::Algorithms;
use crate::configs::{
    holder_binding, signing_algs, CredentialConfig, Format, HolderBinding,
    CONFIGS, DID_BINDING_METHODS, JWT_TYPES, VCT,
};
use crate::credential_request::{enc_values, KemRecipients, EC_ALG, RSA_ALG};
use crate::mdoc_issue::{name_of, post_quantum_algs, MdocIssuer};
use crate::proofs::{proof_types, Attesters};

/// What an `ldp_vc`'s holder may prove a key with.
const LDP_HOLDER_ALGS: [&str; 4] = ["ES256", "ES384", "EdDSA", "ML-DSA-44"];
const LDP_CONTEXTS: [&str; 2] = [
    "https://www.w3.org/ns/credentials/v2",
    "https://iyasec.io/contexts/identity/v1",
];
/// What a credential is signed with, which is the sign list's to narrow.
const SIGNS: &str = "credential_signing_alg_values_supported";

/// What the metadata says that this crate does not decide.
pub struct IssuerFacts<'a> {
    /// The realm's base URL, which is the Credential Issuer Identifier.
    pub base: &'a str,
    /// The realm's own DID (`stsDid()`).
    pub did: &'a str,
    /// The DID a configuration's credentials are issued by
    /// (`RealmDid::issuer_did`).
    pub issuer_did: &'a (dyn Fn(&str) -> Option<String> + Sync),
    /// `vcClaims.advertisedClaims(format)`.
    pub claims: &'a (dyn Fn(Format) -> Json + Sync),
    /// The public keys a request may be encrypted to.
    pub request_keys: Vec<Json>,
    /// `personPublishing()`.
    pub publishes_people: bool,
}

/// The realm's rules the metadata states.
pub struct IssuerRules<'a> {
    pub algorithms: &'a Algorithms,
    /// The realm's accept and sign lists, for JOSE and COSE.
    pub policy: &'a dyn SignaturePolicy,
    pub kem: &'a dyn KemRecipients,
    pub attesters: &'a dyn Attesters,
    pub mdoc: &'a MdocIssuer<'a>,
}

fn display(name: &str, background: &str) -> Json {
    json!([{ "name": name, "locale": "en-US",
             "background_color": background, "text_color": "#FFFFFF" }])
}

/// `mdocProofAlgs()`: what an mdoc's holder key may be of.
fn mdoc_proof_algs(signing: &[String]) -> Vec<String> {
    let mut out = vec!["ES256".to_string()];
    let first = signing.first().and_then(|one| one.parse().ok());
    let quantum = post_quantum_algs();
    let chosen = first.and_then(name_of);
    if quantum.iter().any(|(name, _)| Some(*name) == chosen) {
        out.extend(quantum.iter().map(|(name, _)| (*name).to_string()));
    }
    out
}

fn put(entry: &mut Json, name: &str, value: Json) {
    if let Json::Object(entry) = entry {
        entry.insert(name.to_string(), value);
    }
}

/// `vciMetadata()`. The document is served `Cache-Control: no-store`, as it
/// carries keys.
#[tracing::instrument(level = "debug", skip_all)]
pub fn metadata(rules: &IssuerRules, facts: &IssuerFacts) -> Json {
    let settings = rules.algorithms.settings();
    let base = facts.base;
    let named = settings.text("oid4vci.authorizationServer");
    let server = if named.is_empty() { base } else { &named };
    let mut key_algs = vec![RSA_ALG.to_string(), EC_ALG.to_string()];
    key_algs.extend(rules.kem.offered());
    let mut out = json!({
        "credential_issuer": base,
        "credential_endpoint": format!("{}/oid4vci/credential", base),
        "credential_configurations_supported": {},
        "authorization_servers": [server],
        "nonce_endpoint": format!("{}/oid4vci/nonce", base),
        "deferred_credential_endpoint":
            format!("{}/oid4vci/deferred_credential", base),
        "notification_endpoint": format!("{}/oid4vci/notification", base),
        "batch_credential_issuance": {
            "batch_size": settings.number("oid4vci.batchSize")
        },
        "credential_response_encryption": {
            "alg_values_supported": key_algs,
            "enc_values_supported":
                enc_values(settings, "oid4vci.responseEncryptionEncValues"),
            "zip_values_supported": ["DEF"],
            "encryption_required":
                settings.flag("oid4vci.responseEncryptionRequired"),
        },
        "credential_request_encryption": {
            "jwks": { "keys": facts.request_keys },
            "enc_values_supported":
                enc_values(settings, "oid4vci.requestEncryptionEncValues"),
            "encryption_required":
                settings.flag("oid4vci.requestEncryptionRequired"),
        },
        "display": [{
            "name": settings.text("oid4vci.issuerDisplayName"),
            "locale": "en-US",
            "logo": {
                "uri": format!("{}/images/logo.png", base),
                "alt_text": "Iya STS"
            }
        }],
    });
    out["credential_configurations_supported"] = CONFIGS
        .iter()
        .map(|one| (one.id.to_string(), entry(rules, facts, one.id)))
        .collect::<Map<_, _>>()
        .into();
    put(&mut out, "issuer_did", Json::from(facts.did));
    narrow(&mut out, rules);
    out
}

/// The name a configuration is offered under, by a wallet and to a person.
#[tracing::instrument(level = "debug", skip_all)]
pub fn title_of(config: &CredentialConfig) -> String {
    let title = match config.format {
        Format::SdJwtVc | Format::MsoMdoc => "Identity Credential",
        Format::JwtVcJson => {
            "Identity Credential (JWT VC, no selective disclosure)"
        }
        Format::LdpVc => {
            "Identity Credential (ldp_vc, BBS selective disclosure)"
        }
    };
    if config.based_on.is_some() {
        format!("{title} — issuer named by DID")
    } else {
        title.to_string()
    }
}

/// One credential configuration.
fn entry(rules: &IssuerRules, facts: &IssuerFacts, id: &str) -> Json {
    let algorithms = rules.algorithms;
    let settings = algorithms.settings();
    let Some(config) = CONFIGS.iter().find(|one| one.id == id) else {
        return Json::Null;
    };
    let signing = signing_algs(algorithms, id);
    let every = algorithms.offered(&Registry::get().asymmetric_jose_names());
    let (mut out, proofs, color) = match config.format {
        Format::SdJwtVc => (
            json!({
                "vct": VCT,
                "cryptographic_binding_methods_supported": ["jwk"],
            }),
            every,
            "#12107c",
        ),
        Format::JwtVcJson => (
            json!({
                "credential_definition": { "type": JWT_TYPES },
                "cryptographic_binding_methods_supported": ["jwk"],
            }),
            every,
            "#0b6b4f",
        ),
        Format::LdpVc => (
            json!({
                "credential_definition": {
                    "@context": LDP_CONTEXTS, "type": JWT_TYPES
                },
                "cryptographic_binding_methods_supported": ["did:jwk"],
            }),
            LDP_HOLDER_ALGS.map(String::from).to_vec(),
            "#4a148c",
        ),
        Format::MsoMdoc => (
            json!({
                "doctype": settings.text("oid4vci.mdocDoctype"),
                "cryptographic_binding_methods_supported": ["cose_key"],
            }),
            mdoc_proof_algs(&signing),
            "#12107c",
        ),
    };
    let title = title_of(config);
    let (claims, signs) = match config.format {
        Format::MsoMdoc => (
            rules.mdoc.claim_paths(),
            signing
                .iter()
                .filter_map(|one| one.parse::<i64>().ok())
                .map(Json::from)
                .collect(),
        ),
        format => ((facts.claims)(format), json!(signing)),
    };
    put(&mut out, "format", Json::from(config.format.as_str()));
    put(&mut out, "scope", Json::from(config.scope));
    put(&mut out, SIGNS, signs);
    put(
        &mut out,
        "proof_types_supported",
        proof_types(settings, rules.attesters, &proofs),
    );
    let issuer = (facts.issuer_did)(id);
    put(
        &mut out,
        "issuer_identifier",
        Json::from(issuer.unwrap_or_else(|| facts.base.to_string())),
    );
    if holder_binding(algorithms, id) == HolderBinding::Did {
        let mut methods = DID_BINDING_METHODS.to_vec();
        if facts.publishes_people && config.format != Format::LdpVc {
            methods.push("did:web");
        }
        put(
            &mut out,
            "cryptographic_binding_methods_supported",
            json!(methods),
        );
    }
    put(
        &mut out,
        "credential_metadata",
        json!({ "display": display(&title, color), "claims": claims }),
    );
    out
}

/// `(?:^|_)alg_values(?:_supported)?$`: a list of algorithms.
fn lists_algorithms(name: &str) -> bool {
    let name = name.strip_suffix("_supported").unwrap_or(name);
    name == "alg_values" || name.ends_with("_alg_values")
}

/// `withoutPqSigningAlgs()`, `narrowAcceptedLists()` and the sign list: what
/// the realm will not accept, or sign with, is not offered.
fn narrow(node: &mut Json, rules: &IssuerRules) {
    let quantum = rules.algorithms.policy().post_quantum_on();
    match node {
        Json::Array(list) => {
            for one in list {
                narrow(one, rules);
            }
        }
        Json::Object(map) => {
            let mut emptied = Vec::new();
            for (name, value) in map.iter_mut() {
                let held = match value {
                    Json::Array(held) if lists_algorithms(name) => held,
                    other => {
                        narrow(other, rules);
                        continue;
                    }
                };
                let any = !held.is_empty();
                held.retain(|alg| quantum || !is_post_quantum(alg));
                if any && held.is_empty() {
                    emptied.push(name.clone());
                } else if name == SIGNS {
                    held.retain(|alg| signs(alg, rules));
                } else {
                    held.retain(|alg| accepts(alg, rules.policy));
                }
            }
            for name in emptied {
                map.shift_remove(&name);
            }
        }
        _ => {}
    }
}

fn is_post_quantum(alg: &Json) -> bool {
    let row = alg.as_str().and_then(|alg| Registry::get().by_id(alg));
    row.is_some_and(|row| row.is_post_quantum())
}

fn is_jose_signature(alg: &str) -> bool {
    Registry::get()
        .asymmetric_jose_names()
        .iter()
        .any(|one| one == alg)
}

fn signs(alg: &Json, rules: &IssuerRules) -> bool {
    match alg.as_str().filter(|alg| is_jose_signature(alg)) {
        Some(alg) => rules.algorithms.policy().sign_cause(alg).is_none(),
        None => true,
    }
}

fn accepts(alg: &Json, policy: &dyn SignaturePolicy) -> bool {
    match alg {
        Json::Number(id) => policy
            .accept_cause(Surface::Cose, &id.to_string())
            .is_none(),
        Json::String(alg) => policy.accept_cause(Surface::Jose, alg).is_none(),
        _ => true,
    }
}
