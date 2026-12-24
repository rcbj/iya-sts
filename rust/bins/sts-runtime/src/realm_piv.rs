// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT CERTIFICATE ENROLMENT ASKS ABOUT A PIV CARD: whether an attestation
//! chains to the realm's anchors, a person's Kerberos principal, and the
//! register its YubiKey is recorded in.

use std::sync::{Arc, OnceLock};

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_enroll::ports::{PivDoor, PivPath, PrincipalSan};
use sts_kerberos::messages::PrincipalName;
use sts_kerberos::pkinit::Krb5PrincipalName;
use sts_logout::ports::Krb5Port;
use sts_trust::checks::Ask;
use sts_trust::material::Cert;
use sts_trust::shipped::{self, Kind};

use crate::trust::Trust;

const PURPOSE: &str = "piv-attestation";

/// Records an attested token, or says why it did not.
pub(crate) type Recorder = dyn Fn(&Json) -> Result<(), String> + Send + Sync;

/// Where the register of hardware tokens is put by whoever keeps it. Empty,
/// a certificate is still issued on an attestation, as in Node when the
/// register cannot take the row; `Stack::unfilled()` says so at the start.
#[derive(Default)]
pub struct TokenSlot(OnceLock<Arc<Recorder>>);

impl TokenSlot {
    #[tracing::instrument(level = "debug", skip_all)]
    #[allow(dead_code)] // until the register of hardware tokens is here
    pub(crate) fn fill(&self, record: Arc<Recorder>) {
        if self.0.set(record).is_err() {
            tracing::error!(
                "{}piv: the register of tokens was given twice.",
                tag(codes::STS_PIV_0014)
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn recorder(&self) -> Option<&Arc<Recorder>> {
        self.0.get()
    }
}

pub(crate) struct RealmPiv {
    pub trust: Arc<Trust>,
    pub kerberos: Arc<dyn Krb5Port>,
    pub tokens: Arc<TokenSlot>,
}

impl RealmPiv {
    async fn validated(
        &self,
        slot: &[u8],
        above: &[Vec<u8>],
    ) -> Result<PivPath, String> {
        let configured = self
            .trust
            .truststores
            .configured_pems(PURPOSE, None)
            .map_err(|fault| {
                format!(
                    "The PIV attestation anchors of this realm could not be \
                     read: {}.",
                    fault.why
                )
            })?;
        let configured: Vec<Cert> = configured
            .into_iter()
            .map(Cert::Text)
            .filter(|one| one.entry().is_some())
            .collect();
        let of = |kind| -> Vec<Cert> {
            shipped::certificates(kind)
                .into_iter()
                .map(Cert::Der)
                .collect()
        };
        let (anchors, source) = if configured.is_empty() {
            (of(Kind::YubicoPivAttestation), "shipped")
        } else {
            (configured, "configured")
        };
        if anchors.is_empty() {
            return Err("No PIV attestation anchor is configured for this \
                        realm (piv.attestationAnchors), and none of the \
                        shipped ones could be used."
                .to_string());
        }
        let mut between: Vec<Cert> =
            above.iter().cloned().map(Cert::Der).collect();
        between.extend(of(Kind::YubicoPivIntermediate));
        let leaf = Cert::Der(slot.to_vec());
        let asked = self
            .trust
            .door
            .path(PURPOSE, &leaf, &between, &anchors, &Ask::default())
            .await;
        let why = match asked {
            Ok(path) if path.ok => {
                return Ok(PivPath {
                    chain: path.chain,
                    source,
                });
            }
            Ok(path) => path.reason,
            Err(fault) => fault.why,
        };
        let why = if why.is_empty() { "no path" } else { &why };
        Err(format!(
            "The PIV attestation does not chain to a PIV attestation anchor \
             of this realm ({source}): {why}."
        ))
    }
}

#[async_trait::async_trait]
impl PivDoor for RealmPiv {
    #[tracing::instrument(level = "debug", skip_all)]
    async fn path(
        &self,
        slot: &[u8],
        above: &[Vec<u8>],
    ) -> Result<PivPath, String> {
        self.validated(slot, above).await
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn principal(&self, person: &str) -> Option<PrincipalSan> {
        let realm = self.kerberos.realm();
        if realm.is_empty() {
            return None;
        }
        let name = Krb5PrincipalName {
            name: PrincipalName::new(1, &[person]),
            realm,
        };
        Some(PrincipalSan {
            label: format!("krb5:{person}@{}", name.realm),
            der: name.encode(),
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn record_token(&self, token: &Json) -> Result<(), String> {
        match self.tokens.0.get() {
            Some(record) => record(token),
            None => Err("this runtime has no register of hardware tokens \
                         yet"
            .to_string()),
        }
    }
}
