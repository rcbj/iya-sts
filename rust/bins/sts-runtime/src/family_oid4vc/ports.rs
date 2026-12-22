// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the library asks of the rest of the service: the people, the
//! trusted certificates, the realm's DID and keys, its applications.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_authn::ports::{Accounts as _, People as _};
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_crypto::jws_alg::JwsAlg;
use sts_crypto::keys::JwsKey;
use sts_directory::AccountLock;
use sts_oid4vc::claims::{self, Known, Row};
use sts_oid4vc::credential_request::{Enrolment, KemRecipients, People};
use sts_oid4vc::did::RealmDid;
use sts_oid4vc::issued::Withdrawn;
use sts_oid4vc::ports::{
    CertificatePaths, DidApplication, DidApplications, DidKeys, HeldKey,
    HostedDid, PathAnswer, RealmDids, RsaPublished, StandbyKey, TrustedPath,
    VersionAsked,
};
use sts_oid4vc::proofs::{
    AttesterKey, AttesterKeys, Attesters, HostedKeys, NamedKey,
};
use sts_oid4vc::status::RevokedArtifacts;
use sts_oid4vc::VcResult;
use sts_pki::path::build::{
    verify_issued_directly, verify_path_to_anchors, PathOptions,
};
use sts_pki::path::entry::Entry;
use sts_pki::path::rules::RuleOptions;
use sts_registers::persona::{plain_identity_key, Persona};
use sts_store::key_sets::KeySet;

use super::keys::Keys;
use crate::family::FamilyDeps;

/// The people of the ambient realm.
///
/// No register of the DIDs people enrolled exists in this runtime, so
/// nobody has proved one: a credential bound to a person's DID is refused.
#[derive(Clone)]
pub struct Directory {
    ports: Arc<DirectoryPorts>,
    mode: Arc<Mode>,
}

impl Directory {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(d: &FamilyDeps) -> Directory {
        Directory {
            ports: Arc::new(DirectoryPorts {
                directory: d.live.clone(),
                index: sts_directory::LiveIndex::new(d.live.clone()),
                persistence: d.persistence.clone(),
                registry: d.registry.clone(),
                settings: d.settings.clone(),
                mode: d.mode.clone(),
            }),
            mode: d.mode.clone(),
        }
    }

    /// `vcClaims.subjectClaimsFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claims(
        &self,
        name: &str,
        token: &Json,
        rows: &[&'static Row],
    ) -> serde_json::Map<String, Json> {
        let named = self.name_for_subject(name);
        let key = if named.is_empty() {
            plain_identity_key(name)
        } else {
            named
        };
        let held: HashMap<String, Vec<String>> = rows
            .iter()
            .map(|row| row.ldap.to_lowercase())
            .filter_map(|one| {
                let values = self.ports.person_attribute(&key, &one)?;
                Some((one, values))
            })
            .collect();
        let persona = self
            .mode
            .invents_claim_values()
            .then(|| Persona::for_name(&key));
        claims::subject_claims(
            rows,
            &Known {
                token,
                entry: Some(&held),
                persona: persona.as_ref(),
            },
        )
    }
}

impl People for Directory {
    fn name_for_subject(&self, subject: &str) -> String {
        self.ports.name_for_subject(subject)
    }
    fn subject_for_name(&self, name: &str) -> String {
        self.ports.subject_for_name(name)
    }
    // One that cannot be read is not let through.
    fn account_disabled(&self, username: &str) -> bool {
        self.ports
            .disabled_state(username)
            .ne(&AccountLock::Enabled)
    }
    fn proven(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn enrolled(&self, _: &str) -> Vec<(String, Enrolment)> {
        Vec::new()
    }
    fn owner_of(&self, _: &str) -> String {
        String::new()
    }
}

/// `keys.offerKemEncryption`'s key algorithms. A key set made here holds no
/// ML-KEM or HPKE key and answers to none are offered.
pub struct NoKem;

impl KemRecipients for NoKem {
    fn offered(&self) -> Vec<String> {
        Vec::new()
    }
    fn fits(&self, _: &str, _: &Json) -> bool {
        false
    }
    fn need(&self, _: &str) -> String {
        String::new()
    }
}

/// The did:web identifiers published for people: none is held here.
pub struct NoneHosted;

impl HostedKeys for NoneHosted {
    fn publishing(&self) -> bool {
        false
    }
    fn proof_key(&self, _: &str) -> Option<Result<NamedKey, String>> {
        None
    }
}

/// The register of revoked artifacts, which this runtime has not got: a
/// credential is withdrawn by its status alone.
pub struct NoArtifacts;

impl RevokedArtifacts for NoArtifacts {
    fn revoked(&self, _: &str) -> bool {
        false
    }
}

/// The certificates the realm's settings name, and paths to them.
///
/// **IN PARANOID PKI MODE A PATH IS REFUSED**: what that mode asks of one
/// beyond its signatures (its revocation above all) is `sts-trust`'s, which
/// this runtime has not wired.
#[derive(Clone)]
pub struct Trusted {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
}

const PARANOID: &str = "paranoid PKI mode is in force, and what it asks of \
    a certificate path cannot be checked by this service yet.";

fn blocks(text: &str) -> Vec<String> {
    const END: &str = "-----END CERTIFICATE-----";
    text.split_inclusive(END)
        .filter_map(|one| {
            let at = one.find("-----BEGIN CERTIFICATE-----")?;
            one.ends_with(END).then(|| one[at..].to_string())
        })
        .collect()
}

fn options(now_ms: i64) -> PathOptions {
    PathOptions {
        rules: RuleOptions::default(),
        now_ms,
        skew_ms: 0,
    }
}

impl Trusted {
    fn paranoid(&self) -> bool {
        match self.settings.value_of("pki.paranoid").as_str() {
            "on" => true,
            "off" => false,
            _ => self.mode.enforces_paranoid_pki(),
        }
    }

    // The attesters' certificates that can be read, by their place.
    fn attesters(&self) -> Vec<(String, Vec<u8>, JwsKey)> {
        const SETTING: &str = "oid4vci.keyAttestationTrustedCertificates";
        let named = self.settings.value_of(SETTING);
        let text = match named.as_list() {
            [] => named.as_str().to_string(),
            all => all.join("\n"),
        };
        let mut out = Vec::new();
        for (i, pem) in blocks(&text).iter().enumerate() {
            let read = sts_pki::x509::keys::pem_to_der(pem)
                .map_err(|e| e.to_string())
                .and_then(|der| {
                    let key = sts_crypto::keys::JwsKey::from_pem(pem);
                    Ok((der, key.map_err(|e| e.0)?))
                });
            match read {
                Ok((der, key)) => out.push((
                    format!("trusted key attester {}", i + 1),
                    der,
                    key,
                )),
                Err(e) => tracing::error!(
                    "{}{SETTING}: certificate {} could not be read and is \
                     ignored: {e}",
                    tag(codes::STS_VC_0085),
                    i + 1
                ),
            }
        }
        out
    }
}

/// `jwsAlgorithmsForKey()`.
fn algorithms_of(key: &JwsKey) -> Vec<String> {
    let jwk = match key.public_jwk() {
        Ok(Some(jwk)) => jwk,
        _ => return Vec::new(),
    };
    let said = |name: &str| jwk[name].as_str().unwrap_or("");
    let names: &[&str] = match (said("kty"), said("crv")) {
        ("RSA", _) => &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
        ("EC", "P-256") => &["ES256"],
        ("EC", "P-384") => &["ES384"],
        ("EC", "P-521") => &["ES512"],
        ("EC", "secp256k1") => &["ES256K"],
        ("OKP", "Ed25519" | "Ed448") => &["EdDSA"],
        ("AKP", _) => &[said("alg")],
        _ => &[],
    };
    names
        .iter()
        .filter(|one| !one.is_empty())
        .map(|one| (*one).to_string())
        .collect()
}

#[async_trait]
impl Attesters for Trusted {
    fn post_quantum_algs(&self) -> Vec<String> {
        self.attesters()
            .iter()
            .flat_map(|(_, _, key)| algorithms_of(key))
            .filter(|alg| {
                JwsAlg::by_name(alg).is_some_and(JwsAlg::is_post_quantum)
            })
            .collect()
    }

    async fn keys(&self, x5c: &[Vec<u8>]) -> AttesterKeys {
        let trusted = self.attesters();
        let mut out = AttesterKeys::default();
        if let Some(leaf) = x5c.first() {
            if self.paranoid() {
                out.refused_x5c = format!("; the x5c is refused: {PARANOID}");
            } else {
                self.issued_directly(leaf, &trusted, &mut out);
            }
        }
        out.keys.extend(trusted.into_iter().map(|(label, _, key)| {
            let algorithms = algorithms_of(&key);
            AttesterKey {
                label,
                key,
                algorithms,
            }
        }));
        out
    }
}

impl Trusted {
    fn issued_directly(
        &self,
        leaf: &[u8],
        trusted: &[(String, Vec<u8>, JwsKey)],
        out: &mut AttesterKeys,
    ) {
        for (label, der, _) in trusted {
            let (verdict, _) = verify_issued_directly(
                leaf,
                std::slice::from_ref(der),
                &options(super::now_ms()),
            );
            if verdict.ok {
                let key = Entry::from_der(leaf)
                    .and_then(|leaf| JwsKey::from_pem(&leaf.pem).ok());
                if let Some(key) = key {
                    let algorithms = algorithms_of(&key);
                    out.keys.insert(
                        0,
                        AttesterKey {
                            label: format!("a certificate {label} issued"),
                            key,
                            algorithms,
                        },
                    );
                }
            } else if verdict.check != "no-path" && out.refused_x5c.is_empty() {
                out.refused_x5c = format!(
                    "; the x5c certificate {label} issued is refused: {}",
                    verdict.reason
                );
            }
        }
    }
}

#[async_trait]
impl CertificatePaths for Trusted {
    async fn path(
        &self,
        chain: &[Vec<u8>],
        anchors_pem: &str,
        now_ms: i64,
        _variant: Option<&str>,
    ) -> PathAnswer {
        let anchors: Vec<Entry> = blocks(anchors_pem)
            .iter()
            .filter_map(|pem| sts_pki::x509::keys::pem_to_der(pem).ok())
            .filter_map(|der| Entry::from_der(&der))
            .collect();
        if anchors.is_empty() {
            return PathAnswer::NoAnchors;
        }
        if self.paranoid() {
            return PathAnswer::Refused(PARANOID.to_string());
        }
        let Some((leaf, between)) = chain.split_first() else {
            return PathAnswer::Refused("there is no certificate.".into());
        };
        let verdict =
            verify_path_to_anchors(leaf, between, &anchors, &options(now_ms));
        if !verdict.ok {
            return PathAnswer::Refused(verdict.reason);
        }
        let anchor = verdict.chain.last().and_then(|d| Entry::from_der(d));
        match Entry::from_der(leaf).zip(anchor) {
            Some((leaf, anchor)) => {
                let read = sts_pki::fields::certificate_facts(&leaf.der);
                let named = match read {
                    Ok(read) => read,
                    Err(e) => return PathAnswer::Refused(e),
                };
                PathAnswer::Trusted(TrustedPath {
                    leaf_pem: leaf.pem.clone(),
                    leaf_subject: named.subject,
                    leaf_valid_from: named.valid_from,
                    leaf_valid_to: named.valid_to,
                    leaf_valid_from_ms: named.not_before,
                    leaf_valid_to_ms: named.not_after,
                    anchor_pem: anchor.pem.clone(),
                })
            }
            None => PathAnswer::Refused("it cannot be read.".to_string()),
        }
    }
}

/// The realm's keys as its DID document and its verifier read them, taken
/// once for a request.
pub struct RealmKeys {
    keys: Arc<Keys>,
    kid: String,
    published: Vec<Json>,
    credential: Vec<Json>,
}

impl RealmKeys {
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn read(keys: &Arc<Keys>) -> VcResult<RealmKeys> {
        let set: KeySet = keys.key_set().await?;
        let published = keys.published(&set)?;
        Ok(RealmKeys {
            kid: keys.realm_key("RS256").await?.kid().to_string(),
            published,
            credential: keys
                .credential_rows()
                .await?
                .into_iter()
                .map(|row| row["publicJwk"].clone())
                .collect(),
            keys: keys.clone(),
        })
    }

    /// Every public key a credential of this realm may be signed with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn all(&self) -> Vec<Json> {
        [&self.published[..], &self.credential[..]].concat()
    }

    fn rsa_keys(&self) -> impl Iterator<Item = RsaPublished> + '_ {
        let said = |jwk: &Json, name: &str| {
            jwk[name].as_str().unwrap_or("").to_string()
        };
        self.published.iter().filter(|jwk| jwk["kty"] == "RSA").map(
            move |jwk| RsaPublished {
                kid: said(jwk, "kid"),
                n: said(jwk, "n"),
                e: said(jwk, "e"),
            },
        )
    }
}

#[async_trait]
impl DidKeys for RealmKeys {
    fn rsa(&self) -> RsaPublished {
        let current = self.rsa_keys().find(|one| one.kid == self.kid);
        current.unwrap_or_else(|| RsaPublished {
            kid: self.kid.clone(),
            n: String::new(),
            e: String::new(),
        })
    }
    fn other_rsa(&self) -> Vec<RsaPublished> {
        self.rsa_keys().filter(|one| one.kid != self.kid).collect()
    }
    async fn credential_kid(&self, alg: &str) -> VcResult<String> {
        Ok(self.keys.realm_key(alg).await?.kid().to_string())
    }
    fn held(&self) -> Vec<(String, Json)> {
        self.published
            .iter()
            .filter(|jwk| jwk["kty"] != "RSA")
            .map(|jwk| {
                let alg = jwk["alg"].as_str().unwrap_or("");
                (alg.to_string(), jwk.clone())
            })
            .collect()
    }
    // The published keys hold the next and the retired generations.
    fn standby(&self) -> Vec<StandbyKey> {
        Vec::new()
    }
    fn verification_keys(&self) -> Vec<Json> {
        self.credential.clone()
    }
    async fn request_object_key(&self, alg: &str) -> VcResult<(String, Json)> {
        let key = self.keys.realm_key(alg).await?;
        let mut jwk = key.public_jwk()?;
        jwk["use"] = json!("sig");
        jwk["alg"] = json!(alg);
        jwk["kid"] = json!(key.kid());
        Ok((key.kid().to_string(), jwk))
    }
    // A key set made here holds no BBS key (`bbsKey`).
    async fn bbs(&self) -> VcResult<Vec<(String, Vec<u8>)>> {
        Ok(Vec::new())
    }
}

/// The DIDs this realm answers for: its own. A person's is not held here.
pub struct OwnDids {
    pub base: String,
    pub did: RealmDid,
}

#[async_trait]
impl RealmDids for OwnDids {
    fn own(&self) -> String {
        sts_oid4vc::did::realm_did(&self.base)
    }
    async fn own_document(&self) -> VcResult<Json> {
        self.did.document(&self.base, super::now_ms()).await
    }
    async fn hosted(&self, _: &str, _: &VersionAsked) -> Option<HostedDid> {
        None
    }
}

/// One application, already read.
pub struct OneApplication<'a> {
    pub fields: Option<&'a Json>,
    pub registry: &'a sts_registers::applications::ApplicationRegistry,
}

fn texts(held: &Json) -> Vec<String> {
    match held {
        Json::String(one) if !one.is_empty() => vec![one.clone()],
        Json::Array(all) => all
            .iter()
            .filter_map(|one| one.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

impl DidApplications for OneApplication<'_> {
    fn get(&self, _: &str) -> Option<DidApplication> {
        let row = self.fields?;
        let fields = &row["fields"];
        Some(DidApplication {
            declared: texts(&row["protocols"]).iter().any(|p| p == "did"),
            public_keys: texts(&fields["didPublicKeyJwk"]),
            also_known_as: texts(&fields["didAlsoKnownAs"]),
            services: texts(&fields["didService"]),
            // What signs for it is asked by its console page alone.
            private_keys: String::new(),
        })
    }
    fn value_ok(&self, attribute: &str, value: &str) -> bool {
        use sts_registers::applications::checks::values::did_value_problem;
        did_value_problem(self.registry, attribute, value).is_empty()
    }
}

/// What else decides whether a credential stands: its status.
pub struct ByStatus<'a>(pub sts_oid4vc::status::Statuses<'a>);

impl Withdrawn for ByStatus<'_> {
    fn artifact(&self, _: &str) -> Option<(String, String)> {
        None
    }
    fn status_of(&self, status_key: &str) -> u64 {
        status_key.parse().map_or(0, |idx| self.0.status_of(idx))
    }
    fn status_change(&self, status_key: &str) -> Option<(u64, i64, String)> {
        let row = self.0.entries.get(status_key)?;
        (row.changed_at > 0).then_some((row.status, row.changed_at, row.via))
    }
    fn invalidate(&self, status_key: &str, via: &str) {
        let Some(mut row) = self.0.entries.get(status_key) else {
            return;
        };
        row.status = 1;
        row.changed_at = self.0.now_ms;
        row.via = via.to_string();
        self.0.entries.put(status_key, row);
    }
}
