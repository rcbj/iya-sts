// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the library asks of the rest of the service: the people, the
//! trusted certificates, the realm's DID and keys, its applications.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_authn::ports::People as _;
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_crypto::jws_alg::JwsAlg;
use sts_crypto::keys::JwsKey;
use sts_directory::AccountLock;
use sts_oid4vc::claims::{self, Known, Row};
use sts_oid4vc::credential_request::{Enrolment, KemRecipients, People};
use sts_oid4vc::did::RealmDid;
use sts_oid4vc::issued::Withdrawn;
use sts_oid4vc::ldp_vc::BbsKeys as _;
use sts_oid4vc::ports::{
    CertificatePaths, DidApplication, DidApplications, DidKeys, HeldKey,
    HostedDid, PathAnswer, RealmDids, RsaPublished, StandbyKey, TrustedPath,
    VersionAsked,
};
use sts_oid4vc::proofs::{
    AttesterKey, AttesterKeys, Attesters, HostedKeys, NamedKey,
};
use sts_oid4vc::siop::Proof;
use sts_oid4vc::status::RevokedArtifacts;
use sts_oid4vc::VcResult;
use sts_pki::path::entry::Entry;
use sts_registers::issued_artifacts::IssuedArtifacts;
use sts_registers::persona::{plain_identity_key, Persona};
use sts_store::key_sets::KeySet;
use sts_trust::checks::Ask;
use sts_trust::material::Cert;
use sts_trust::rules::Rules;

use super::keys::Keys;
use super::person_dids::{owner_in, subjects_in, PersonDids};
use crate::family::FamilyDeps;
use crate::trust::Trust;

/// The people of the ambient realm.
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

    /// `personAttributeValues(username, attribute)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn attribute(&self, name: &str, attribute: &str) -> Vec<String> {
        self.ports
            .person_attribute(name, attribute)
            .unwrap_or_default()
    }

    /// `userFor(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn user_for(&self, name: &str) -> Json {
        sts_authn::ports::People::user_for(self.ports.as_ref(), name)
    }

    /// `vcClaims.subjectClaimsFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claims(
        &self,
        name: &str,
        token: &Json,
        rows: &[&'static Row],
    ) -> serde_json::Map<String, Json> {
        self.report(name, token, rows).0
    }

    /// The same, with where each value came from.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn report(
        &self,
        name: &str,
        token: &Json,
        rows: &[&'static Row],
    ) -> (serde_json::Map<String, Json>, Vec<Json>) {
        let key = self.key_of(name);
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
        claims::subject_report(
            rows,
            &Known {
                token,
                entry: Some(&held),
                persona: persona.as_ref(),
            },
        )
    }

    /// Who a name is of, as the directory and `personaFor()` are asked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn key_of(&self, name: &str) -> String {
        let named = self.name_for_subject(name);
        if named.is_empty() {
            plain_identity_key(name)
        } else {
            named
        }
    }

    /// Whether the directory has an entry for them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn has_entry(&self, name: &str) -> bool {
        let key = self.key_of(name);
        self.ports.person_attribute(&key, "entryuuid").is_some()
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
    fn proven(&self, username: &str) -> Vec<String> {
        let all = subjects_in(&self.ports, username).unwrap_or_default();
        all.into_iter()
            .filter(|one| one.proof == Proof::Wallet)
            .map(|one| one.subject)
            .collect()
    }
    fn enrolled(&self, username: &str) -> Vec<(String, Enrolment)> {
        let all = subjects_in(&self.ports, username).unwrap_or_default();
        all.into_iter()
            .map(|one| {
                let how = match one.proof {
                    Proof::Realm => Enrolment::RealmKept,
                    Proof::Issued => Enrolment::HandedOver,
                    Proof::Wallet | Proof::Admin => Enrolment::Other,
                };
                (one.subject, how)
            })
            .collect()
    }
    fn owner_of(&self, did: &str) -> String {
        owner_in(&self.ports, did)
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

/// The did:web identifiers published for people.
impl HostedKeys for PersonDids {
    fn publishing(&self) -> bool {
        PersonDids::publishing(self)
    }
    fn proof_key(&self, kid: &str) -> Option<Result<NamedKey, String>> {
        self.key(kid, true)
    }
}

/// The register of what this realm issued, which may have revoked a
/// credential as an artifact.
pub struct Issues(pub Arc<IssuedArtifacts>);

impl RevokedArtifacts for Issues {
    fn revoked(&self, artifact_key: &str) -> bool {
        self.0.revoked(artifact_key).is_some()
    }
}

/// The certificates the realm trusts, and paths to them: `certificate_trust`
/// decides both, by the purpose.
#[derive(Clone)]
pub struct Trusted {
    pub trust: Arc<Trust>,
    pub rules: Arc<Rules>,
}

const ATTESTERS: &str = "vc-key-attestation";
const MDOC_ISSUERS: &str = "vc-issuer";

/// Each certificate of some PEM text.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn blocks(text: &str) -> Vec<String> {
    const END: &str = "-----END CERTIFICATE-----";
    text.split_inclusive(END)
        .filter_map(|one| {
            let at = one.find("-----BEGIN CERTIFICATE-----")?;
            one.ends_with(END).then(|| one[at..].to_string())
        })
        .collect()
}

/// An attester's certificate: what it is called, its bytes and its key.
type Attester = (String, Vec<u8>, JwsKey);

impl Trusted {
    /// `truststores.configuredPems()`, one certificate each. None where they
    /// cannot be read.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn configured(&self, use_case: &str) -> Vec<String> {
        match self.trust.truststores.configured_pems(use_case, None) {
            Ok(all) => blocks(&all.join("\n")),
            Err(fault) => {
                tracing::error!(
                    "{}the certificates of {use_case} could not be read: {}",
                    tag(codes::STS_PKI_0238),
                    fault.why
                );
                Vec::new()
            }
        }
    }

    // The attesters' certificates that can be read, by their place.
    fn attesters(&self) -> Vec<Attester> {
        const SETTING: &str = "oid4vci.keyAttestationTrustedCertificates";
        let mut out = Vec::new();
        for (i, pem) in self.configured(ATTESTERS).iter().enumerate() {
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
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn algorithms_of(key: &JwsKey) -> Vec<String> {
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
        if let Some((leaf, between)) = x5c.split_first() {
            if self.rules.applies(ATTESTERS, None) {
                self.path_to_one(leaf, between, &trusted, &mut out).await;
            } else {
                self.issued_directly(leaf, &trusted, &mut out);
            }
        }
        let may_be_ca = Ask {
            may_be_ca: true,
            ..Ask::default()
        };
        let door = &self.trust.door;
        let held = trusted.into_iter().filter(|(_, der, _)| {
            let cert = Cert::from(der.as_slice());
            door.fields(ATTESTERS, &cert, &may_be_ca).ok
        });
        out.keys.extend(held.map(|(label, _, key)| {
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

/// The key of a certificate, under a name.
fn leaf_key(der: &[u8], label: &str) -> Option<AttesterKey> {
    let key = JwsKey::from_pem(&Entry::from_der(der)?.pem).ok()?;
    Some(AttesterKey {
        label: label.to_string(),
        algorithms: algorithms_of(&key),
        key,
    })
}

impl Trusted {
    async fn path_to_one(
        &self,
        leaf: &[u8],
        between: &[Vec<u8>],
        trusted: &[Attester],
        out: &mut AttesterKeys,
    ) {
        let certs = |all: &[Vec<u8>]| -> Vec<Cert> {
            all.iter().map(|der| Cert::from(der.as_slice())).collect()
        };
        let anchors: Vec<Vec<u8>> =
            trusted.iter().map(|(_, der, _)| der.clone()).collect();
        let answer = self
            .trust
            .door
            .path(
                ATTESTERS,
                &leaf.into(),
                &certs(between),
                &certs(&anchors),
                &Ask::default(),
            )
            .await;
        let label = "a certificate a trusted attester issued";
        match answer {
            Ok(path) if path.ok => {
                let key = path.chain.first().and_then(|d| leaf_key(d, label));
                out.keys.extend(key);
            }
            Ok(path) => {
                out.refused_x5c =
                    format!("; the x5c is refused: {}", path.reason);
            }
            Err(fault) => {
                out.refused_x5c =
                    format!("; the x5c is refused: {}", fault.why);
            }
        }
    }

    fn issued_directly(
        &self,
        leaf: &[u8],
        trusted: &[Attester],
        out: &mut AttesterKeys,
    ) {
        for (label, der, _) in trusted {
            let answer = self.trust.door.direct(
                ATTESTERS,
                &leaf.into(),
                &[Cert::from(der.as_slice())],
                &Ask::default(),
            );
            let reason = match answer {
                Ok(path) if path.ok => {
                    let label = format!("a certificate {label} issued");
                    if let Some(key) = leaf_key(leaf, &label) {
                        out.keys.insert(0, key);
                    }
                    continue;
                }
                Ok(path) if path.check == "no-path" => continue,
                Ok(path) => path.reason,
                Err(fault) => fault.why,
            };
            if out.refused_x5c.is_empty() {
                out.refused_x5c = format!(
                    "; the x5c certificate {label} issued is refused: {reason}"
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
        variant: Option<&str>,
    ) -> PathAnswer {
        let refused = PathAnswer::Refused;
        let door = &self.trust.door;
        let asked = Ask {
            now_ms: Some(now_ms),
            variant: variant.unwrap_or("").to_string(),
            ..Ask::default()
        };
        let anchors: Vec<Cert> = blocks(anchors_pem)
            .iter()
            .map(|pem| Cert::from(pem.as_str()))
            .collect();
        match door.anchors_available(MDOC_ISSUERS, &anchors, &asked) {
            Ok(true) => {}
            Ok(false) => return PathAnswer::NoAnchors,
            Err(fault) => return refused(fault.why),
        }
        let Some((leaf, between)) = chain.split_first() else {
            return refused("there is no certificate.".to_string());
        };
        let between: Vec<Cert> = between
            .iter()
            .map(|der| Cert::from(der.as_slice()))
            .collect();
        let presented = Cert::from(leaf.as_slice());
        let path =
            door.path(MDOC_ISSUERS, &presented, &between, &anchors, &asked);
        let path = match path.await {
            Ok(path) if path.ok => path,
            Ok(path) => return refused(path.reason),
            Err(fault) => return refused(fault.why),
        };
        let anchor = path.chain.last().and_then(|der| Entry::from_der(der));
        match Entry::from_der(leaf).zip(anchor) {
            Some((leaf, anchor)) => {
                let read = sts_pki::fields::certificate_facts(&leaf.der);
                let named = match read {
                    Ok(read) => read,
                    Err(e) => return refused(e),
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
            None => refused("it cannot be read.".to_string()),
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
        let credential: Vec<Json> = keys
            .credential_rows()
            .await?
            .into_iter()
            .map(|row| row["publicJwk"].clone())
            .collect();
        // The JWKS lists the credential signers too; here they are told
        // apart, and each is listed once.
        let mut published = keys.published(&set)?;
        published
            .retain(|jwk| !credential.iter().any(|c| c["kid"] == jwk["kid"]));
        Ok(RealmKeys {
            kid: keys.realm_key("RS256").await?.kid().to_string(),
            published,
            credential,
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
    async fn bbs(&self) -> VcResult<Vec<(String, Vec<u8>)>> {
        let all = self.keys.generations().await?;
        Ok(all.into_iter().map(|one| (one.kid, one.public)).collect())
    }
}

/// The DIDs this realm answers for: its own, and those it publishes for
/// people.
pub struct OwnDids {
    pub(super) people: Arc<PersonDids>,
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
    async fn hosted(
        &self,
        did: &str,
        asked: &VersionAsked,
    ) -> Option<HostedDid> {
        self.people.named(did).map(|found| found.resolve(asked))
    }
}

/// One application, already read.
pub struct OneApplication<'a> {
    pub fields: Option<&'a Json>,
    pub registry: &'a sts_registers::applications::ApplicationRegistry,
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn texts(held: &Json) -> Vec<String> {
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

/// What else decides whether a credential stands: its status, and the
/// register of what this realm issued.
pub struct ByStatus<'a>(
    pub sts_oid4vc::status::Statuses<'a>,
    pub &'a IssuedArtifacts,
);

impl Withdrawn for ByStatus<'_> {
    fn artifact(&self, artifact_key: &str) -> Option<(String, String)> {
        let mark = self.1.revoked(artifact_key)?;
        let at = chrono::DateTime::from_timestamp_millis(mark.at);
        let at = at
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        Some((at.unwrap_or_default(), mark.via))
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
