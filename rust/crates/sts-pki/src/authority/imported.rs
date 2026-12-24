// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN OPERATOR'S OWN ISSUING CA IN A REALM'S BRANCH (`pki.js`'s
//! `importCa()`).
//!
//! In two steps, because the trust rules an import is held to are asked
//! between them and may dial for a revocation list: [`ImportedCa::read`]
//! says that the pair is an authority at all, and
//! [`Authority::import_issuing`] stores it, supersedes the one it replaces
//! and makes again what that one had signed.

use openssl::pkey::PKey;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::pq_x509;

use super::catalog::{
    scope_id, use_case, DEFAULT_ORGANISATION, SERVICE_SCOPE, USE_CASES,
};
use super::hierarchy::{now_ms, str_of, thumbprint_of, Authority, Refusal};
use super::merge::normal_serial;
use super::renewal::Recertified;
use crate::fields::{certificate_facts, CertificateFacts};
use crate::path::entry::name_lines;
use crate::x509::algorithms::default_signature_algorithm;
use crate::x509::keys::{
    der_to_pem, describe_spki, pem_to_der, KeyDesc, SigningKey,
};
use crate::x509::{time, Certificate};

/// A certificate authority and its key, read and found to be one pair.
pub struct ImportedCa {
    certificate_pem: String,
    private_key_pem: String,
    cert: Certificate,
    facts: CertificateFacts,
}

/// `tidyPem()`.
fn tidy(pem: &str) -> String {
    match pem.trim() {
        "" => String::new(),
        body => format!("{body}\n"),
    }
}

/// `certificateHoldsPrivateKey()`.
fn holds(cert: &Certificate, key: &SigningKey) -> bool {
    match key {
        SigningKey::Classical(key) => PKey::public_key_from_der(&cert.spki)
            .is_ok_and(|public| public.public_eq(key)),
        SigningKey::Pqc { id, seed } => {
            let Some(seed) = seed else { return false };
            let ours = pq_x509::public_from_private(id, seed);
            match (pq_x509::decode_spki(&cert.spki), ours) {
                (Some((alg, theirs)), Ok(ours)) => {
                    alg.id == *id && theirs == ours
                }
                _ => false,
            }
        }
    }
}

/// The catalog's name for a key, which is what this service signs by.
fn key_alg_id(desc: &KeyDesc) -> String {
    match desc {
        KeyDesc::Rsa { bits } => format!("rsa-{bits}"),
        KeyDesc::Ec { curve } => {
            format!("ec-{}", curve.to_lowercase().replace('-', ""))
        }
        KeyDesc::Ed25519 => "ed25519".into(),
        KeyDesc::Pqc(id) => id.to_lowercase(),
    }
}

impl ImportedCa {
    /// The pair as it was given, or why it is no authority.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(certificate: &str, key: &str) -> Result<ImportedCa, Refusal> {
        let (certificate_pem, private_key_pem) = (tidy(certificate), tidy(key));
        if certificate_pem.is_empty() || private_key_pem.is_empty() {
            return Err(Refusal::new(
                codes::STS_PKI_0037,
                "Both the certificate and its private key are needed. A \
                 certificate without its key is a trust anchor rather than an \
                 authority — this service cannot issue from it.",
            ));
        }
        let unread = |why: String| {
            Refusal::new(
                codes::STS_PKI_0038,
                format!("That certificate could not be read: {why}"),
            )
        };
        let der =
            pem_to_der(&certificate_pem).map_err(|e| unread(e.to_string()))?;
        let cert =
            Certificate::from_der(&der).map_err(|e| unread(e.to_string()))?;
        let facts = certificate_facts(&der).map_err(unread)?;
        let key = SigningKey::from_pem(&private_key_pem).map_err(|e| {
            Refusal::new(
                codes::STS_PKI_0039,
                format!("That private key could not be read: {e}"),
            )
        })?;
        // The check that matters: an authority whose key is another
        // certificate's would be stored, would issue, and what it issued
        // would verify against nothing.
        if !holds(&cert, &key) {
            return Err(Refusal::new(
                codes::STS_PKI_0040,
                "That private key does not belong to that certificate. An \
                 authority whose key and certificate do not go together \
                 issues certificates that verify nowhere, and the failure \
                 arrives at somebody else's relying party.",
            ));
        }
        if !facts.ca {
            return Err(Refusal::new(
                codes::STS_PKI_0041,
                "That certificate is not a CA — its basicConstraints says \
                 cA:FALSE, so nothing it signs will be accepted by a path \
                 validator. A leaf cannot be an issuing authority.",
            ));
        }
        Ok(ImportedCa {
            certificate_pem,
            private_key_pem,
            cert,
            facts,
        })
    }

    /// The certificate, for the rules an import is held to.
    // A hot path: a reader.
    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    fn record(&self, scope: &str, id: &str, label: &str) -> Json {
        let desc = describe_spki(&self.cert.spki);
        let signature = desc
            .as_ref()
            .map(|d| default_signature_algorithm(d.kind(), d.curve(), d.pqc()));
        json!({
            "tier": if id == "root" { "root" } else { "issuing" },
            "useCase": (id != "root").then_some(id),
            "label": format!("{label} CA"),
            "scope": scope,
            "keyAlg": desc.as_ref().map(key_alg_id).unwrap_or_default(),
            "signatureAlg": signature.unwrap_or_default(),
            "subject": name_lines(&self.cert.subject_der).join(", "),
            "serialHex": self.facts.serial_hex,
            "notBefore": time::iso(&self.cert.not_before),
            "notAfter": time::iso(&self.cert.not_after),
            "certificatePem": self.certificate_pem,
            "privateKeyPem": self.private_key_pem,
            "publicKeyPem": der_to_pem(&self.cert.spki, "PUBLIC KEY"),
            "thumbprint": thumbprint_of(&self.certificate_pem),
            "imported": true,
            "createdAt": now_ms(),
        })
    }
}

impl Authority {
    /// `importCa()` for the service Root. The branches are left hanging from
    /// the one it replaces until each is rebuilt.
    #[tracing::instrument(level = "debug", skip(self, imported))]
    pub fn import_root(&self, imported: &ImportedCa) {
        let _one = self.lock_builds();
        let record = imported.record(SERVICE_SCOPE, "root", "Root");
        let mut row = self
            .raw_row_for(SERVICE_SCOPE)
            .filter(Json::is_object)
            .unwrap_or_else(|| json!({}));
        if str_of(&row, "organisation").is_empty() {
            row["organisation"] = json!(DEFAULT_ORGANISATION);
        }
        row["version"] = json!(2);
        row["scope"] = json!(SERVICE_SCOPE);
        row["keyAlg"] = record["keyAlg"].clone();
        row["signatureAlg"] = record["signatureAlg"].clone();
        row["createdAt"] = json!(now_ms());
        row["root"] = record;
        self.save_row(SERVICE_SCOPE, &row);
        tracing::warn!(
            "pki: THE SERVICE ROOT WAS REPLACED BY AN IMPORTED CA. Every \
             branch must be rebuilt under it or the tree does not chain to \
             its own anchor."
        );
    }

    /// `importCa()` for a use case's Issuing CA: stored in the branch, and
    /// what the one before had signed made again under it.
    ///
    /// **The authority it replaces is superseded, at its Intermediate.** Its
    /// list and its responder answer for the imported one from now on, so a
    /// certificate somebody revoked under it would be good to every relying
    /// party that could not ask any more. Only the authority goes on a list:
    /// the leaves' own entries still tell a revoked one from a good one.
    #[tracing::instrument(level = "debug", skip(self, imported))]
    pub fn import_issuing(
        &self,
        scope: &str,
        use_case_id: &str,
        imported: &ImportedCa,
    ) -> Result<Recertified, Refusal> {
        let id = scope_id(scope);
        let Some(uc) = use_case(use_case_id) else {
            let known: Vec<&str> = USE_CASES.iter().map(|u| u.id).collect();
            return Err(Refusal::new(
                codes::STS_PKI_0022,
                format!(
                    "\"{use_case_id}\" is not a use case, and `root` is the \
                     only other thing that can be imported. The use cases are \
                     {}.",
                    known.join(", ")
                ),
            ));
        };
        {
            let _one = self.lock_builds();
            let row = self.raw_row_for(&id).unwrap_or(Json::Null);
            if !row["intermediate"].is_object() {
                return Err(Refusal::new(
                    codes::STS_PKI_0034,
                    "That scope has no branch yet. Build it first — an \
                     Issuing CA is imported INTO a branch.",
                ));
            }
            let record = imported.record(&id, uc.id, uc.label);
            let old = &row["issuing"][uc.id];
            // The authority already held, imported again, replaces nothing.
            if old.is_object()
                && normal_serial(str_of(old, "serialHex"))
                    != normal_serial(str_of(&record, "serialHex"))
            {
                self.supersede(
                    &id,
                    "intermediate",
                    old,
                    &format!("replaced by an imported {} Issuing CA", uc.label),
                );
            }
            let _row = self.lock_row();
            let mut fresh = self.raw_row_for(&id).unwrap_or(row);
            if !fresh["issuing"].is_object() {
                fresh["issuing"] = Json::Object(Map::new());
            }
            fresh["issuing"][uc.id] = record;
            self.save_row(&id, &fresh);
        }
        let again = self.recertify_use_case(&id, uc.id)?;
        tracing::warn!(
            "pki: the {} Issuing CA in \"{}\" was REPLACED BY AN IMPORTED CA. \
             {} certificate(s) were re-minted from it.",
            uc.label,
            id,
            again.done
        );
        Ok(again)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::super::config::PkiConfig;
    use super::super::hierarchy::CertifySpec;
    use super::super::rows::MemoryRows;
    use super::super::{catalog, BuildOptions};
    use super::*;
    use std::sync::Arc;

    fn authority() -> Arc<Authority> {
        let pki = Authority::new(
            Arc::new(MemoryRows::new()),
            PkiConfig::development(),
        );
        pki.ensure_scope("default").unwrap();
        pki
    }

    /// Another service's Issuing CA over an EC key.
    fn theirs() -> (String, String) {
        let other = Authority::new(
            Arc::new(MemoryRows::new()),
            PkiConfig::development(),
        );
        let options = BuildOptions {
            key_alg: Some("ec-p384".into()),
            ..BuildOptions::default()
        };
        other.build_scope("default", &options).unwrap();
        let row = other.raw_row_for("default").unwrap();
        let ca = &row["issuing"]["jose"];
        (
            str_of(ca, "certificatePem").into(),
            str_of(ca, "privateKeyPem").into(),
        )
    }

    #[test]
    fn an_imported_authority_signs_what_the_old_one_had_signed() {
        let pki = authority();
        let key = catalog::key_alg("ec-p256").unwrap().generate().unwrap();
        let spec = CertifySpec {
            slot: "a".into(),
            public_key_pem: key.1,
            alg: "a".into(),
            ..CertifySpec::default()
        };
        pki.certify("default", "jose", &spec).unwrap();
        let before = pki.raw_row_for("default").unwrap();
        let old = before["issuing"]["jose"]["serialHex"].as_str().unwrap();
        let (cert, key) = theirs();
        let read = ImportedCa::read(&cert, &key).unwrap();
        let done = pki.import_issuing("default", "jose", &read).unwrap();
        assert_eq!((done.done, done.failed.len()), (1, 0));
        let row = pki.raw_row_for("default").unwrap();
        let held = &row["issuing"]["jose"];
        assert_eq!(held["keyAlg"], "ec-p384");
        assert_eq!(held["imported"], true);
        assert!(pki.is_revoked("default", "intermediate", old).is_some());
        // A certificate made under it names it, and its key signed it.
        let leaf = pki.certificates_for("default", "jose");
        let leaf =
            Certificate::from_pem(str_of(&leaf[0], "certificatePem")).unwrap();
        let ca = Certificate::from_pem(&cert).unwrap();
        assert_eq!(leaf.issuer_der, ca.subject_der);
        let public = PKey::public_key_from_der(&ca.spki).unwrap();
        let leaf = openssl::x509::X509::from_der(&leaf.der).unwrap();
        assert!(leaf.verify(&public).unwrap());
        // Imported again it replaces nothing.
        pki.import_issuing("default", "jose", &read).unwrap();
        let serial = str_of(held, "serialHex");
        assert!(pki.is_revoked("default", "intermediate", serial).is_none());
    }

    #[test]
    fn a_pair_that_is_no_authority_is_refused_by_its_own_code() {
        let (cert, key) = theirs();
        let code = |cert: &str, key: &str| {
            ImportedCa::read(cert, key).err().map(|r| r.code)
        };
        assert_eq!(code("", &key), Some(codes::STS_PKI_0037));
        assert_eq!(code("not one", &key), Some(codes::STS_PKI_0038));
        assert_eq!(code(&cert, "not one"), Some(codes::STS_PKI_0039));
        let (_, other) = theirs();
        assert_eq!(code(&cert, &other), Some(codes::STS_PKI_0040));
        let pki = authority();
        let pair = catalog::key_alg("ec-p256").unwrap().generate().unwrap();
        let spec = CertifySpec {
            slot: "leaf".into(),
            public_key_pem: pair.1,
            alg: "leaf".into(),
            ..CertifySpec::default()
        };
        let leaf = pki.certify("default", "jose", &spec).unwrap();
        let leaf = str_of(&leaf, "certificatePem");
        assert_eq!(code(leaf, &pair.0), Some(codes::STS_PKI_0041));
    }
}
