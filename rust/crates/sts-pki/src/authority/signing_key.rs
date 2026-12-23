// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SIGNING KEY PAIR FOR A PARTY'S ASSERTIONS: `common/pki.js`'s
//! `issueSigningKeyPair()` for the two purposes it issues, RFC 7523's JWT
//! and RFC 7522's SAML 2.0 assertion.
//!
//! The authority generates the pair, certifies it under the realm's
//! `assertions` Issuing CA and hands the private half over ONCE: what the
//! row keeps is the serial, the subject, the expiry and who it was for,
//! so that the OCSP responder can answer for it.
//!
//! AN ENCRYPTION KEY PAIR (`issueEncryptionKeyPair()`) is the same leaf with
//! another key usage: what this service decrypts with, for an application's
//! WS-Trust requests (#1668) or a federation relationship. It has a function
//! of its own, so that no request body can ask the signing one for it.
//!
//! NOT PORTED: a holder's own public key from a PKCS #10 request (#1827),
//! which comes with the door that asks for it.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::algorithms::Surface;

use sts_crypto::keys::{JwsKey, Material};
use sts_crypto::pq_x509;

use super::catalog::{self, KeyAlg};
use super::hierarchy::{
    add_alternative_signature, certificate_instant, ms_of, now_ms, str_of,
    Authority, Refusal,
};
use crate::x509::algorithms::{self, Hash, SigKind};
use crate::x509::issue::issue_certificate;
use crate::x509::keys::pem_to_der;
use crate::x509::time;

/// `PURPOSES`: the id, the label and the second name the leaf carries.
const PURPOSES: [(&str, &str, &str); 2] = [
    ("jwt", "RFC 7523 — a JWT assertion", ""),
    (
        "saml",
        "RFC 7522 — a SAML 2.0 assertion",
        "urn:ietf:params:oauth:grant-type:saml2-bearer",
    ),
];

/// `SUBJECT_KINDS`: the id, the label and what its kids begin with. A
/// person who is a service account is named `urn:sts:sa:` (#1827).
const SUBJECT_KINDS: [(&str, &str, &str); 2] = [
    ("application", "an application", "app-"),
    ("person", "a person", "person-"),
];

/// Who a key pair to decrypt with is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionHolder {
    /// An application's WS-Trust decryption key (#1668).
    Application,
    /// A federation relationship's encryption key.
    Federation,
}

/// What `issueSigningKeyPair()` calls the purpose of an encryption leaf.
const ENCRYPTION: (&str, &str, &str) = ("encryption", "an encryption key", "");

impl EncryptionHolder {
    /// The kind, its label and what its kids begin with.
    fn subject(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Application => ("application", "an application", "appenc-"),
            Self::Federation => {
                ("federation", "a federation relationship", "fedenc-")
            }
        }
    }

    /// `ENCRYPTION_KEY_ALGS` and `APPLICATION_ENCRYPTION_KEY_ALGS`. ML-KEM
    /// is for WS-Trust's XML Encryption alone: a relationship's key is
    /// published in metadata that announces RSA or EC.
    #[tracing::instrument(level = "debug")]
    pub fn key_algs(self) -> &'static [&'static str] {
        const ALL: [&str; 9] = [
            "rsa-3072",
            "ec-p256",
            "ec-p384",
            "ml-kem-512",
            "ml-kem-768",
            "ml-kem-1024",
            "ml-kem-768-x25519",
            "ml-kem-768-p256",
            "ml-kem-1024-p384",
        ];
        match self {
            Self::Application => &ALL,
            Self::Federation => &ALL[..3],
        }
    }
}

/// The ids of a table, as a sentence lists them.
fn ids_of(table: &[(&str, &str, &str)]) -> String {
    let ids: Vec<&str> = table.iter().map(|one| one.0).collect();
    ids.join(" and ")
}

/// What a signing key pair is asked for with.
#[derive(Debug, Clone, Default)]
pub struct SigningKeySpec {
    pub identifier: String,
    /// `jwt` where it is empty.
    pub purpose: String,
    /// `application` where it is empty.
    pub subject_kind: String,
    /// Whether the person is a service account NOW, by their entry.
    pub service_account: bool,
    /// The identifier where it is empty.
    pub common_name: String,
    /// The Issuing CA's, raised to the realm's floor, where it is `None`.
    pub key_alg: Option<String>,
    /// `pki.leafLifetimeDays` where it is not above zero.
    pub days: i64,
    /// The subject's own key, of `key_alg`, whose private half was never
    /// here. A key pair is made where there is none.
    pub public_key_pem: Option<String>,
}

/// A key pair issued, its private half in the caller's hands alone.
#[derive(Clone)]
pub struct SigningKey {
    pub purpose: &'static str,
    pub purpose_label: &'static str,
    /// The authority whose revocation list its serial is kept under.
    pub use_case: String,
    pub kid: String,
    pub key_alg: String,
    pub jws_alg: String,
    pub serial_hex: String,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub certificate_pem: String,
    /// The Issuing CA and the Intermediate.
    pub chain_pem: Vec<String>,
    pub private_key_pem: String,
    /// `{ "keys": [...] }`, the certificate chain in `x5c`.
    pub jwks: Json,
    /// `x5t#S256`'s form.
    pub certificate_thumbprint: String,
}

impl std::fmt::Debug for SigningKey {
    // The private key is in no log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("purpose", &self.purpose)
            .field("kid", &self.kid)
            .field("serial_hex", &self.serial_hex)
            .finish_non_exhaustive()
    }
}

/// `stripPem()`.
fn stripped(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect()
}

/// `jwsAlgFor()`: the JWS `alg` a key signs with. The CURVE decides an
/// ECDSA one and the certificate's digest an RSA one; a post-quantum key
/// has the one JOSE names for it, or none.
fn jws_alg_for(key: &KeyAlg, signature: &algorithms::SigAlg) -> Option<String> {
    match (key.kind, signature.kind) {
        ("okp", _) => Some("EdDSA".into()),
        ("ec", _) => Some(
            match key.curve {
                Some("P-384") => "ES384",
                Some("P-521") => "ES512",
                _ => "ES256",
            }
            .into(),
        ),
        ("pqc", _) => {
            let registry = sts_crypto::algorithms::Registry::get();
            let id = key.pqc?;
            registry
                .by_id(id)
                .or_else(|| registry.by_spelling(Surface::X509, id))?
                .spelling(Surface::Jose)?
                .as_str()
                .map(str::to_string)
        }
        // An RSA key, whatever family of authority certified it: a digest of
        // the signature's, where it has one.
        (_, kind) => {
            let (hash, family) = match kind {
                SigKind::Rsa { hash, pss: true } => (Some(hash), "PS"),
                SigKind::Rsa { hash, .. } | SigKind::Ec { hash } => {
                    (Some(hash), "RS")
                }
                _ => (None, "RS"),
            };
            let bits = match hash {
                Some(Hash::Sha512) => "512",
                Some(Hash::Sha384) => "384",
                _ => "256",
            };
            Some(format!("{family}{bits}"))
        }
    }
}

/// A key algorithm somebody is offered.
#[derive(Debug, Clone)]
pub struct KeyChoice {
    pub id: String,
    pub label: String,
    /// A name for the page to draw in its reader's language.
    pub family: &'static str,
}

/// `signingKeyFamily()`; `None` for what cannot sign.
fn signing_family(key: &KeyAlg) -> Option<&'static str> {
    if key.kind != "pqc" {
        return Some("classical");
    }
    if !key.signs() {
        return None;
    }
    let mut parts = key.id.split('-');
    match parts.next()? {
        "ml" => return Some("ml-dsa"),
        "slh" => return Some("slh-dsa"),
        _ => {}
    }
    // `mldsa65-ecdsa-p384-sha512`: the traditional half comes second.
    match parts.next()? {
        "ecdsa" => Some("composite-ecdsa"),
        "ed25519" | "ed448" => Some("composite-eddsa"),
        other if other.starts_with("rsa") => Some("composite-rsa"),
        _ => None,
    }
}

/// `unpublishedJwk()`: a key no JWK can carry.
fn unpublished(identifier: &str, why: &str) -> Refusal {
    tracing::error!(
        "{}pki: the public key for \"{}\" has no JWK this service can \
         publish: {}",
        tag(codes::STS_PKI_0269),
        identifier,
        why
    );
    Refusal::new(
        codes::STS_PKI_0269,
        "That key cannot be published as a JWK. A composite ML-DSA key JOSE \
         has no name for (an RSA or brainpool one) is kept as PEM, and a \
         key-establishment algorithm is not a signing key.",
    )
}

impl Authority {
    /// `signingKeyFloorProblem()`: an RSA key every use of which this realm
    /// would refuse is not issued. The JOSE floor is held only where broken
    /// algorithms are not used, the XML one in every mode, as the two
    /// verifiers hold them.
    fn signing_key_floor(&self, purpose: &str, key: &KeyAlg) -> Option<String> {
        if key.kind != "rsa" {
            return None;
        }
        let config = self.config();
        let mut floors = Vec::new();
        if !config.uses_broken_algorithms {
            floors.push(("keys.peerRsaMinBits", config.peer_rsa_min_bits));
        }
        if purpose == "saml" {
            floors
                .push(("saml.xmlSignatureMinRsaBits", config.xml_rsa_min_bits));
        }
        let (name, bits) =
            floors.into_iter().find(|f| i64::from(key.bits) < f.1)?;
        Some(format!(
            "A {} key is not issued: this realm refuses an RSA signature \
             under {bits} bits ({name}), so every assertion it signed would \
             be refused. Choose rsa-{bits} or larger, or an EC key.",
            key.id
        ))
    }

    /// `signingKeyAlgorithms()` with `signingKeyFamily()`: what a signing
    /// key pair of one purpose may be issued with in this realm, and what
    /// kind of thing each is.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signing_key_choices(&self, purpose: &str) -> Vec<KeyChoice> {
        catalog::key_alg_ids()
            .iter()
            .filter_map(|id| catalog::key_alg(id))
            .filter(|key| self.signing_key_floor(purpose, key).is_none())
            .filter_map(|key| {
                let family = signing_family(&key)?;
                Some(KeyChoice {
                    id: key.id,
                    label: key.label,
                    family,
                })
            })
            .collect()
    }

    /// `leafNameFacts()`: the organisation, and the country where there is
    /// one, as the end of a leaf's subject.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn leaf_name_facts(&self, scope: &str) -> Vec<Json> {
        let row = self.raw_row_for(scope).unwrap_or(Json::Null);
        let organisation = match str_of(&row, "organisation") {
            "" => catalog::DEFAULT_ORGANISATION,
            one => one,
        };
        let mut out = vec![json!({ "name": "O", "value": organisation })];
        if !str_of(&row, "country").is_empty() {
            out.push(json!({ "name": "C", "value": row["country"] }));
        }
        out
    }

    /// `defaultSigningKeyAlg()` of the ambient realm; '' with no authority.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn default_signing_key(&self, purpose: &str) -> String {
        let scope = sts_core::realm::current_id();
        self.raw_row_for(&scope).map_or_else(String::new, |chain| {
            self.default_signing_key_alg(purpose, str_of(&chain, "keyAlg"))
        })
    }

    /// `defaultSigningKeyAlg()`: the Issuing CA's own algorithm, raised to
    /// the smallest RSA size the realm's floors admit.
    fn default_signing_key_alg(&self, purpose: &str, own: &str) -> String {
        let under = |id: &str| {
            catalog::key_alg(id)
                .is_some_and(|k| self.signing_key_floor(purpose, &k).is_some())
        };
        if !under(own) {
            return own.to_string();
        }
        ["rsa-3072", "rsa-4096"]
            .into_iter()
            .find(|one| !under(one))
            .unwrap_or(own)
            .to_string()
    }

    /// `issueSigningKeyPair()`.
    #[tracing::instrument(level = "debug", skip(self, spec))]
    pub fn issue_signing_key(
        &self,
        scope: &str,
        spec: &SigningKeySpec,
    ) -> Result<SigningKey, Refusal> {
        self.issue_leaf(scope, spec, None)
    }

    /// `issueEncryptionKeyPair()`: `spec`'s purpose and subject kind are
    /// not read, the holder says both.
    #[tracing::instrument(level = "debug", skip(self, spec))]
    pub fn issue_encryption_key(
        &self,
        scope: &str,
        holder: EncryptionHolder,
        spec: &SigningKeySpec,
    ) -> Result<SigningKey, Refusal> {
        let asked = spec.key_alg.as_deref().unwrap_or("rsa-3072");
        if !holder.key_algs().contains(&asked) {
            return Err(Refusal::new(
                codes::STS_PKI_0192,
                format!(
                    "\"{asked}\" is not a key type this service issues an \
                     encryption key pair of. It issues {}.",
                    holder.key_algs().join(", ")
                ),
            ));
        }
        let spec = SigningKeySpec {
            key_alg: Some(asked.to_string()),
            ..spec.clone()
        };
        self.issue_leaf(scope, &spec, Some(holder))
    }

    fn issue_leaf(
        &self,
        scope: &str,
        spec: &SigningKeySpec,
        encryption: Option<EncryptionHolder>,
    ) -> Result<SigningKey, Refusal> {
        let id = catalog::scope_id(scope);
        let (Some([_, _, issuing]), Some(chain)) =
            (self.raw_chain_for(&id), self.raw_row_for(&id))
        else {
            return Err(Refusal::new(
                codes::STS_PKI_0008,
                format!(
                    "The \"{id}\" realm has no certificate authority yet. \
                     Build one on /admin/pki — or POST /admin-api/pki/build \
                     — and then issue from it. A key pair signed by nothing \
                     is a key pair an operator has to move by hand, which is \
                     what this exists to avoid."
                ),
            ));
        };
        if spec.identifier.is_empty() {
            return Err(Refusal::new(
                codes::STS_PKI_0010,
                "A certificate is issued TO something. Name the application \
                 it is for.",
            ));
        }
        let found = |table: &'static [(&str, &str, &str)], asked: &str| {
            let asked = if asked.is_empty() { table[0].0 } else { asked };
            table.iter().find(|one| one.0 == asked).copied()
        };
        let Some((purpose, purpose_label, profile_uri)) = encryption
            .map_or_else(
                || found(&PURPOSES, &spec.purpose),
                |_| Some(ENCRYPTION),
            )
        else {
            return Err(Refusal::new(
                codes::STS_PKI_0011,
                format!(
                    "\"{}\" is not a purpose this service issues a signing \
                     key pair for. It issues {}.",
                    spec.purpose,
                    ids_of(&PURPOSES)
                ),
            ));
        };
        let Some((kind, _, kid_prefix)) = encryption.map_or_else(
            || found(&SUBJECT_KINDS, &spec.subject_kind),
            |holder| Some(holder.subject()),
        ) else {
            return Err(Refusal::new(
                codes::STS_PKI_0012,
                format!(
                    "\"{}\" is not a kind of subject this service issues a \
                     signing key pair to. It issues to {}.",
                    spec.subject_kind,
                    ids_of(&SUBJECT_KINDS)
                ),
            ));
        };
        let urn = match (kind, spec.service_account) {
            ("person", true) => "sa",
            (other, _) => other,
        };
        let subject_uri = format!("urn:sts:{}:{}", urn, spec.identifier);
        let key_alg_id = match &spec.key_alg {
            Some(asked) => asked.clone(),
            None => {
                self.default_signing_key_alg(purpose, str_of(&chain, "keyAlg"))
            }
        };
        let Some(key) = catalog::key_alg(&key_alg_id) else {
            return Err(Refusal::new(
                codes::STS_PKI_0002,
                format!(
                    "\"{key_alg_id}\" is not a key algorithm this service \
                     can generate."
                ),
            ));
        };
        // A key to decrypt with signs nothing.
        let floor = match encryption {
            Some(_) => None,
            None => self.signing_key_floor(purpose, &key),
        };
        if let Some(problem) = floor {
            return Err(Refusal::new(codes::STS_PKI_0328, problem));
        }
        // The ISSUING CA's key makes the signature, so it is the issuer's
        // algorithm that constrains it and not the subject's.
        let issuer_alg = str_of(&issuing, "keyAlg");
        let config = self.config();
        let own = str_of(&chain, "signatureAlg");
        let weak = algorithms::sig_alg(own).is_some_and(|a| a.weak);
        let signature_id = if weak && !config.uses_broken_algorithms {
            catalog::key_alg(issuer_alg)
                .map(|k| k.default_signature_algorithm())
                .unwrap_or_default()
        } else {
            own.to_string()
        };
        let signature =
            algorithms::sig_alg(&signature_id).filter(|signature| {
                catalog::key_alg(issuer_alg).is_some_and(|issuer| {
                    issuer.signature_algorithms().contains(&signature.id)
                })
            });
        let Some(signature) = signature else {
            let issuer = catalog::key_alg(issuer_alg);
            return Err(Refusal::new(
                codes::STS_PKI_0004,
                format!(
                    "The Issuing CA holds a {} key, which cannot produce a \
                     \"{}\" signature. It can produce {}.",
                    issuer.as_ref().map_or("", |k| k.label.as_str()),
                    signature_id,
                    issuer
                        .as_ref()
                        .map(|k| k.signature_algorithms().join(", "))
                        .unwrap_or_default()
                ),
            ));
        };
        // Known before a key is made: one no JWK can name is a key lost.
        let jws_alg = match (jws_alg_for(&key, &signature), encryption) {
            (Some(alg), _) => alg,
            (None, Some(_)) => String::new(),
            (None, None) => {
                return Err(unpublished(
                    &spec.identifier,
                    &format!("no JOSE signature algorithm for {}", key.id),
                ));
            }
        };
        // An encryption key says no signature algorithm; an AKP one names
        // its own, which its thumbprint covers.
        let published_alg = match encryption {
            None => jws_alg.as_str(),
            Some(_) => key.pqc.unwrap_or(""),
        };
        let days = if spec.days > 0 {
            spec.days
        } else {
            config.leaf_lifetime_days()
        };
        let not_before = certificate_instant(None);
        let mut not_after = chrono::Duration::try_days(days)
            .and_then(|days| not_before.checked_add_signed(days))
            .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC);
        // A leaf may not outlive the CA that signed it.
        if let Some(ends) = ms_of(str_of(&issuing, "notAfter")) {
            if not_after.timestamp_millis() > ends {
                tracing::warn!(
                    "pki: the certificate asked for \"{}\" would outlive the \
                     Issuing CA that signs it, so it was shortened to the \
                     CA's own expiry ({}).",
                    spec.identifier,
                    str_of(&issuing, "notAfter")
                );
                not_after = certificate_instant(Some(ends));
            }
        }
        let refused = |why: String| {
            tracing::error!(
                "{}pki: a signing certificate for \"{}\" could not be \
                 issued: {}",
                tag(codes::STS_PKI_0013),
                spec.identifier,
                why
            );
            Refusal::new(
                codes::STS_PKI_0013,
                format!("The certificate could not be issued: {why}"),
            )
        };
        let (private_pem, public_pem) = match &spec.public_key_pem {
            Some(own) => (String::new(), own.clone()),
            None => key.generate().map_err(|e| refused(e.to_string()))?,
        };
        let common_name = if spec.common_name.is_empty() {
            &spec.identifier
        } else {
            &spec.common_name
        };
        let mut subject = vec![
            json!({ "name": "CN", "value": common_name }),
            json!({ "name": "O", "value": chain["organisation"] }),
        ];
        if !str_of(&chain, "country").is_empty() {
            subject.push(json!({ "name": "C", "value": chain["country"] }));
        }
        let mut names = vec![json!({ "kind": "uri", "value": subject_uri })];
        if !profile_uri.is_empty() {
            names.push(json!({ "kind": "uri", "value": profile_uri }));
        }
        let use_case = match str_of(&issuing, "useCase") {
            "" => catalog::primary_use_case_for(&id).to_string(),
            own => own.to_string(),
        };
        let usages: &[&str] = match (encryption, key.kind) {
            (None, _) => &["digitalSignature", "nonRepudiation"],
            (Some(_), "ec") => &["keyAgreement"],
            // RFC 9935 section 5 has an ML-KEM key say this one alone.
            (Some(_), _) => &["keyEncipherment"],
        };
        let mut extensions = json!({
            "basicConstraints": { "present": true, "critical": true,
                                  "ca": false },
            "keyUsage": { "present": true, "critical": true,
                          "usages": usages },
            "subjectKeyIdentifier": { "present": true },
            "authorityKeyIdentifier": { "present": true },
            "subjectAltName": { "present": true, "critical": false,
                                "names": names },
        });
        super::hierarchy::merge_into(
            &mut extensions,
            self.revocation_extensions_for(&id, &use_case),
        );
        let mut issue = json!({
            "subject": subject,
            "subjectPublicKey": public_pem,
            "signatureAlg": signature.id,
            "profile": if encryption.is_some() { "key-encipherment" }
                       else { "digital-signature" },
            "notBefore": time::iso(&not_before),
            "notAfter": time::iso(&not_after),
            "issuer": { "certificatePem": issuing["certificatePem"],
                        "privateKeyPem": issuing["privateKeyPem"],
                        "keyAlg": issuing["keyAlg"] },
            "extensions": extensions,
        });
        add_alternative_signature(&mut issue, &issuing);
        let issued =
            issue_certificate(&issue).map_err(|e| refused(e.to_string()))?;
        let chain_pem = self.chain_pem_for(&id);
        let public = Self::public_jwk(&key, &public_pem, published_alg)
            .map_err(|why| unpublished(&spec.identifier, &why))?;
        let thumbprint =
            sts_crypto::keys::jwk_thumbprint(&public).ok_or_else(|| {
                unpublished(&spec.identifier, "no thumbprint for its type")
            })?;
        let kid = format!("{}{}", kid_prefix, &thumbprint[..16]);
        let certificate_thumbprint =
            sts_crypto::b64::encode(&openssl::sha::sha256(&issued.der));
        let mut public = public;
        public["kid"] = json!(kid);
        public["use"] = json!(if encryption.is_some() { "enc" } else { "sig" });
        public["x5c"] = self
            .chain_through_root(&issued.pem, &chain_pem, &[], false)
            .iter()
            .map(|pem| stripped(pem))
            .collect();
        public["x5t#S256"] = json!(certificate_thumbprint);
        let not_after = time::iso(&not_after);
        self.record_signing_key(
            &id,
            json!({
                "serialHex": issued.serial_hex,
                "subject": issued.subject,
                "notAfter": not_after,
                "identifier": spec.identifier,
                "subjectKind": kind,
                "purpose": purpose,
                "useCase": use_case,
                "issuedAt": now_ms(),
            }),
        );
        tracing::info!(
            "pki: a {} key pair was issued for \"{}\" in the \"{}\" \
             realm for {}, signed {} by the Issuing CA. kid={}, \
             thumbprint={}, expires {}.",
            key.label,
            spec.identifier,
            id,
            purpose_label,
            signature.label,
            kid,
            certificate_thumbprint,
            not_after
        );
        Ok(SigningKey {
            purpose,
            purpose_label,
            use_case,
            kid,
            key_alg: key_alg_id,
            jws_alg,
            serial_hex: issued.serial_hex,
            subject: issued.subject,
            not_before: time::iso(&not_before),
            not_after,
            certificate_pem: issued.pem,
            chain_pem,
            private_key_pem: private_pem,
            jwks: json!({ "keys": [public] }),
            certificate_thumbprint,
        })
    }

    /// The record of a key pair whose private half its holder keeps: an
    /// uploaded certificate, in the shape an issued one has, so that both
    /// are written and taken off alike. `kind` is `application` or `person`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn uploaded_key(
        &self,
        purpose: &str,
        kind: &str,
        certificate_pem: &str,
        chain_pem: Vec<String>,
    ) -> Result<SigningKey, Refusal> {
        let unread = |why: &str| {
            Refusal::new(
                codes::STS_PKI_0143,
                format!("The certificate could not be read: {why}."),
            )
        };
        let found = |table: &'static [(&str, &str, &str)], id: &str| {
            table.iter().find(|one| one.0 == id).copied()
        };
        let (purpose, purpose_label, _) =
            found(&PURPOSES, purpose).ok_or_else(|| unread("no profile"))?;
        let (_, _, prefix) =
            found(&SUBJECT_KINDS, kind).ok_or_else(|| unread("no holder"))?;
        let der =
            pem_to_der(certificate_pem).map_err(|e| unread(&e.to_string()))?;
        let facts = crate::fields::certificate_facts(&der)
            .map_err(|e| unread(&e.to_string()))?;
        let cert = crate::x509::read::Certificate::from_der(&der)
            .map_err(|e| unread(&e.to_string()))?;
        let jws_alg = match (facts.key_alg.as_str(), facts.curve.as_str()) {
            ("ec", "prime256v1") => "ES256",
            ("ec", "secp384r1") => "ES384",
            ("ec", "secp521r1") => "ES512",
            ("ec", "secp256k1") => "ES256K",
            ("ed25519", _) => "EdDSA",
            // An RSA key signs any of several, and none is guessed.
            _ => "",
        };
        let thumbprint = sts_crypto::b64::encode(&openssl::sha::sha256(&der));
        let mut kid = String::new();
        let mut keys = Vec::new();
        // An XML signature's key need not have a JOSE form.
        if let Ok(mut jwk) = sts_crypto::keys::jwk_of_spki(&cert.spki) {
            let print = sts_crypto::keys::jwk_thumbprint(&jwk)
                .ok_or_else(|| unread("no thumbprint for its key"))?;
            kid = format!("{prefix}{}", &print[..16]);
            jwk["kid"] = json!(kid);
            jwk["use"] = json!("sig");
            if !jws_alg.is_empty() {
                jwk["alg"] = json!(jws_alg);
            }
            jwk["x5c"] = self
                .chain_through_root(certificate_pem, &chain_pem, &[], false)
                .iter()
                .map(|pem| stripped(pem))
                .collect();
            jwk["x5t#S256"] = json!(thumbprint);
            keys.push(jwk);
        } else if purpose == "jwt" {
            return Err(unread("its key has no JSON Web Key form"));
        }
        let mut key_alg = facts.key_alg.clone();
        if facts.key_bits > 0 && key_alg.starts_with("rsa") {
            key_alg = format!("{key_alg}-{}", facts.key_bits);
        }
        if !facts.curve.is_empty() {
            key_alg = format!("{key_alg}-{}", facts.curve);
        }
        Ok(SigningKey {
            purpose,
            purpose_label,
            // Its list, where it has one, is its own issuer's.
            use_case: String::new(),
            kid,
            key_alg,
            jws_alg: jws_alg.to_string(),
            serial_hex: facts.serial_hex.to_lowercase(),
            subject: crate::path::entry::one_line_name(&cert.subject_der),
            not_before: time::iso(&cert.not_before),
            not_after: time::iso(&cert.not_after),
            certificate_pem: certificate_pem.to_string(),
            chain_pem,
            private_key_pem: String::new(),
            jwks: json!({ "keys": keys }),
            certificate_thumbprint: thumbprint,
        })
    }

    fn public_jwk(
        key: &KeyAlg,
        public_pem: &str,
        jws_alg: &str,
    ) -> Result<Json, String> {
        let said = |e: &dyn std::fmt::Display| e.to_string();
        let held = if key.kind == "pqc" {
            let spki = pem_to_der(public_pem).map_err(|e| said(&e))?;
            let (_, public) = pq_x509::decode_spki(&spki)
                .ok_or("the public key is not one this build reads")?;
            JwsKey::of(Material::Akp {
                alg: Some(jws_alg.to_string()),
                public,
                private: None,
            })
        } else {
            JwsKey::from_pem(public_pem).map_err(|e| said(&e))?
        };
        let mut jwk = held
            .public_jwk()
            .map_err(|e| said(&e))?
            .ok_or("a shared secret has no public key")?;
        // Set before the thumbprint: it is a member of an AKP key's.
        if !jws_alg.is_empty() {
            jwk["alg"] = json!(jws_alg);
        }
        Ok(jwk)
    }

    /// The serial, without its key, on the row as it is NOW: another
    /// request may have changed it since this one read it.
    fn record_signing_key(&self, id: &str, one: Json) {
        let _row = self.lock_row();
        let mut row = self.raw_row_for(id).unwrap_or_else(|| json!({}));
        let now = now_ms();
        let mut register: Vec<Json> = row["issuedKeyPairs"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        // RFC 5280 section 3.3 lets a list forget an expired certificate.
        register.retain(|one| {
            ms_of(str_of(one, "notAfter")).is_some_and(|ends| ends > now)
        });
        register.push(one);
        row["issuedKeyPairs"] = Json::Array(register);
        let count = row["issuedCount"].as_i64().unwrap_or(0);
        row["issuedCount"] = json!(count + 1);
        self.save_row(id, &row);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use crate::authority::{BuildOptions, MemoryRows, PkiConfig};

    fn authority(config: PkiConfig) -> std::sync::Arc<Authority> {
        let made =
            Authority::new(std::sync::Arc::new(MemoryRows::default()), config);
        made.build_root(&BuildOptions::default()).unwrap();
        made.build_scope("default", &BuildOptions::default())
            .unwrap();
        made
    }

    fn asked(purpose: &str, key_alg: Option<&str>) -> SigningKeySpec {
        SigningKeySpec {
            identifier: "till".into(),
            purpose: purpose.into(),
            key_alg: key_alg.map(str::to_string),
            days: 30,
            ..SigningKeySpec::default()
        }
    }

    #[test]
    fn a_pair_is_certified_for_its_purpose_and_its_serial_kept() {
        let a = authority(PkiConfig::development());
        for (purpose, kind, prefix, uris) in [
            ("jwt", "application", "app-", 1),
            ("saml", "person", "person-", 2),
        ] {
            let made = a
                .issue_signing_key(
                    "default",
                    &SigningKeySpec {
                        subject_kind: kind.into(),
                        ..asked(purpose, Some("ec-p256"))
                    },
                )
                .unwrap();
            assert!(made.kid.starts_with(prefix), "{}", made.kid);
            assert_eq!(made.jws_alg, "ES256");
            assert!(made.private_key_pem.contains("PRIVATE KEY"));
            let jwk = &made.jwks["keys"][0];
            // The leaf, the Issuing CA, the Intermediate and the Root.
            assert_eq!(jwk["x5c"].as_array().unwrap().len(), 4);
            assert!(jwk.get("d").is_none(), "the public half");
            let leaf = pem_to_der(&made.certificate_pem).unwrap();
            let names = String::from_utf8_lossy(&leaf);
            assert!(names.contains(&format!("urn:sts:{kind}:till")));
            assert_eq!(
                names.contains("saml2-bearer"),
                uris == 2,
                "the profile's name"
            );
            let kept = a.issued_key_pairs_for("default", &made.use_case);
            let mine = kept
                .iter()
                .find(|one| one["serialHex"] == json!(made.serial_hex))
                .unwrap();
            assert_eq!(mine["subjectKind"], json!(kind));
            let row = a.raw_row_for("default").unwrap().to_string();
            assert!(!row.contains(made.private_key_pem.lines().nth(1).unwrap()));
        }
    }

    #[test]
    fn a_key_the_realm_would_refuse_is_not_issued() {
        let product = PkiConfig {
            uses_broken_algorithms: false,
            ..PkiConfig::development()
        };
        let a = authority(product);
        let code = |spec: &SigningKeySpec| {
            a.issue_signing_key("default", spec)
                .map(|m| m.key_alg)
                .map_err(|r| r.code)
        };
        assert_eq!(
            code(&asked("jwt", Some("rsa-2048"))),
            Err(codes::STS_PKI_0328)
        );
        // One nobody named is raised to the floor, not refused.
        assert_eq!(code(&asked("jwt", None)), Ok("rsa-3072".into()));
        assert_eq!(code(&asked("other", None)), Err(codes::STS_PKI_0011));
        assert_eq!(
            code(&asked("jwt", Some("ml-kem-768"))),
            Err(codes::STS_PKI_0269)
        );
        let nobody = SigningKeySpec::default();
        assert_eq!(code(&nobody), Err(codes::STS_PKI_0010));
    }

    #[test]
    fn a_key_to_decrypt_with_can_only_be_encrypted_to() {
        let a = authority(PkiConfig::development());
        let app = EncryptionHolder::Application;
        for id in app.key_algs() {
            let made = a
                .issue_encryption_key("default", app, &asked("jwt", Some(id)))
                .unwrap();
            let der = pem_to_der(&made.certificate_pem).unwrap();
            let read = crate::path::facts::path_facts_of(&der);
            let usage = if id.starts_with("ec-") {
                "keyAgreement"
            } else {
                "keyEncipherment"
            };
            assert_eq!(read.key_usage.unwrap(), [usage], "{id}");
            assert!(made.kid.starts_with("appenc-"), "{}", made.kid);
            assert_eq!(made.purpose, "encryption");
            let jwk = &made.jwks["keys"][0];
            assert_eq!(jwk["use"], json!("enc"));
            assert!(jwk.get("d").is_none() && jwk.get("priv").is_none());
            let kept = a.issued_key_pairs_for("default", &made.use_case);
            assert!(kept
                .iter()
                .any(|one| one["serialHex"] == json!(made.serial_hex)));
        }
        // A relationship's key is published where only RSA and EC are.
        let refused = a.issue_encryption_key(
            "default",
            EncryptionHolder::Federation,
            &asked("", Some("ml-kem-768")),
        );
        assert_eq!(refused.unwrap_err().code, codes::STS_PKI_0192);
        let made = a
            .issue_encryption_key(
                "default",
                EncryptionHolder::Federation,
                &asked("", None),
            )
            .unwrap();
        assert!(made.kid.starts_with("fedenc-") && made.key_alg == "rsa-3072");
    }

    #[test]
    fn a_realm_with_no_authority_issues_nothing() {
        let a = Authority::new(
            std::sync::Arc::new(MemoryRows::default()),
            PkiConfig::development(),
        );
        let refused = a.issue_signing_key("default", &asked("jwt", None));
        assert_eq!(refused.unwrap_err().code, codes::STS_PKI_0008);
    }
}
