// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CERTIFICATE AS THE CREDENTIAL: `pki.verifyLeaf()` and
//! `authenticatePresentedCertificate()` / `authenticateCertificate()`.
//!
//! Three checks, real in both modes: the certificate verifies to THIS
//! REALM's Intermediate and the service Root with this service's own
//! register consulted (a certificate from another realm does not pass
//! through this Intermediate); it certifies `clientAuth` where it is used
//! as a TLS client credential; and its `urn:sts:` subjectAltName names an
//! entry that HOLDS this serial unrevoked.
//!
//! The first is the certificate trust door's
//! ([`crate::ports::CertificateFields`]): one place builds a path and reads
//! revocation, and an enrollment endpoint asks it as every other reader
//! does.

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::realm;
use sts_pki::x509::keys::{der_to_pem, pem_to_der};
use sts_pki::x509::read::Certificate;

use super::{
    entry_from_uri, normal_serial, str_of, Core, Entry, Outcome, Principal,
    Refusal,
};

const CLIENT_AUTH_OID: &str = "1.3.6.1.5.5.7.3.2";

/// The `URI:` names of a certificate's subjectAltName.
#[tracing::instrument(level = "trace", skip_all)]
pub fn san_uris(cert: &Certificate) -> Vec<String> {
    let Some(ext) = cert.extension("2.5.29.17") else {
        return Vec::new();
    };
    let Some(seq) = sts_pki::der::read(&ext.value) else {
        return Vec::new();
    };
    sts_pki::der::children(seq.content)
        .unwrap_or_default()
        .iter()
        .filter(|n| n.tag == 0x86)
        .map(|n| n.content.iter().map(|&b| char::from(b)).collect())
        .collect()
}

/// The extended key usages a certificate certifies.
#[tracing::instrument(level = "trace", skip_all)]
pub fn extended_key_usages(cert: &Certificate) -> Vec<String> {
    let Some(ext) = cert.extension("2.5.29.37") else {
        return Vec::new();
    };
    let Some(seq) = sts_pki::der::read(&ext.value) else {
        return Vec::new();
    };
    sts_pki::der::children(seq.content)
        .unwrap_or_default()
        .iter()
        .filter_map(|o| sts_pki::der::oid_string(o.content))
        .collect()
}

/// `entryNamedByCertificate(certificate)`: the one person or application
/// a certificate's `urn:sts:` subjectAltName names, READ, NOT BELIEVED.
#[tracing::instrument(level = "debug", skip_all)]
pub fn entry_named_by_certificate(der: &[u8]) -> Option<Entry> {
    let cert = Certificate::from_der(der).ok()?;
    let named: Vec<Entry> = san_uris(&cert)
        .iter()
        .filter_map(|u| entry_from_uri(u))
        .collect();
    (named.len() == 1).then(|| named[0].clone())
}

impl Core {
    /// `authenticatePresentedCertificate(pem, via, { clientAuth })`.
    #[tracing::instrument(level = "debug", skip(self, pem))]
    pub fn authenticate_presented_certificate(
        &self,
        pem: &str,
        via: &str,
        client_auth: bool,
    ) -> Outcome<Principal> {
        let checked =
            pem_to_der(pem).map_err(|e| e.to_string()).and_then(|der| {
                self.d
                    .fields
                    .credential(&der, !client_auth)
                    .map_err(|(_, why)| why)
            });
        if let Err(why) = checked {
            return Err(Refusal::new(
                codes::STS_ENROLL_0018,
                401,
                format!(
                    "The client certificate does not verify to this realm's certificate \
                     authority: {why}"
                ),
            ));
        }
        let cert = Certificate::from_pem(pem).ok();
        if client_auth
            && !cert.as_ref().is_some_and(|c| {
                extended_key_usages(c).iter().any(|e| e == CLIENT_AUTH_OID)
            })
        {
            return Err(Refusal::new(
                codes::STS_ENROLL_0019,
                401,
                "The client certificate does not certify TLS client authentication \
                 (clientAuth).",
            ));
        }
        let named: Vec<Entry> = cert
            .as_ref()
            .map(san_uris)
            .unwrap_or_default()
            .iter()
            .filter_map(|u| entry_from_uri(u))
            .collect();
        if named.len() != 1 {
            return Err(Refusal::new(
                codes::STS_ENROLL_0019,
                401,
                "The client certificate names no single person or application of this realm.",
            ));
        }
        let entry = named[0].clone();
        let serial = cert
            .as_ref()
            .map(|c| normal_serial(&sts_pki::der::hex(&c.serial)))
            .unwrap_or_default();
        let held = self
            .enrolled_of(&entry)
            .into_iter()
            .find(|one| normal_serial(str_of(one, "serialHex")) == serial);
        let Some(held) = held.filter(|h| {
            h.get("revoked")
                .is_none_or(|r| r.is_null() || r == &Json::Bool(false))
        }) else {
            return Err(Refusal::new(
                codes::STS_ENROLL_0019,
                401,
                format!(
                    "The client certificate is not one the {} holds.",
                    entry.label()
                ),
            ));
        };
        Ok(Principal {
            kind: entry.kind.clone(),
            id: entry.id.clone(),
            admin: false,
            via: via.to_string(),
            realm: realm::current_id(),
            has_entry: true,
            certificate_serial: Some(serial),
            certificate_family: Some(str_of(&held, "family").to_string()),
            ..Default::default()
        })
    }

    /// `authenticateCertificate(req, via)`: the TLS client certificate on
    /// the connection, its leaf as DER.
    #[tracing::instrument(level = "debug", skip(self, leaf))]
    pub fn authenticate_certificate(
        &self,
        leaf: Option<&[u8]>,
        via: &str,
    ) -> Outcome<Principal> {
        let Some(der) = leaf.filter(|d| !d.is_empty()) else {
            return Err(Refusal::new(
                codes::STS_ENROLL_0017,
                401,
                "No TLS client certificate was presented.",
            ));
        };
        self.authenticate_presented_certificate(
            &der_to_pem(der, "CERTIFICATE"),
            via,
            true,
        )
    }
}
