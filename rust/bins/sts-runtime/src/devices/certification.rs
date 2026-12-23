// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a certificate request asks of the register of devices, for EST and
//! SCEP (`issueForDevice()` in `common/cert_enrollment.ts`).

use std::sync::Arc;

use serde_json::json;
use sts_core::errors::codes;
use sts_devices::attestation::csr_attestation;
use sts_devices::register::By;
use sts_enroll::core::{Entry, Outcome, Refusal};
use sts_enroll::ports::{Attested, Device, DeviceCertificate};

use super::enrolment::Holder;
use super::Register;

const PURPOSE: &str = "csr-attestation";

/// The register, as certificate enrolment holds it.
pub(crate) struct Certifier(pub Arc<Register>);

fn unavailable(why: impl Into<String>) -> Refusal {
    Refusal::new(codes::STS_DEVICE_0028, 503, why)
}

impl Certifier {
    // Each act waits, for the directory or a claim, which the thread that
    // serves the request may not.
    async fn on_register<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Register) -> Outcome<T> + Send + 'static,
    ) -> Outcome<T> {
        let Some(shared) = self.0.shared() else {
            return Err(unavailable(
                "The register of devices has not started.",
            ));
        };
        let register = self.0.clone();
        let address = sts_audit::AuditLog::current_address();
        let done = shared.waiting(address, move || work(&register)).await;
        done.unwrap_or_else(|why| {
            tracing::warn!("devices: an enrolment was not worked on: {why}");
            Err(unavailable(
                "The register of devices could not be asked just now. Try \
                 again.",
            ))
        })
    }
}

fn withdrawn_by() -> By<'static> {
    By {
        quiet: true,
        ..By::default()
    }
}

#[async_trait::async_trait]
impl sts_enroll::ports::Devices for Certifier {
    #[tracing::instrument(level = "debug", skip(self))]
    async fn by_id(&self, id: &str) -> Outcome<Option<Device>> {
        let id = id.to_string();
        self.on_register(move |register| {
            Ok(register.read(|reader| {
                let device = reader.by_id(&id)?;
                let owner = reader.owner(&device.owner);
                Some(Device {
                    id: device.id,
                    owner: owner
                        .map(|one| Entry::new(one.kind, &one.name))
                        .unwrap_or_default(),
                })
            }))
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip(self))]
    async fn holder(&self, thumbprint: &str) -> Outcome<Option<String>> {
        let key = thumbprint.to_string();
        self.on_register(move |register| {
            Ok(register
                .read(|reader| reader.by_key(&key, "x509"))
                .map(|device| device.id))
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attested(
        &self,
        bundle: Option<Vec<u8>>,
        public_key_pem: &str,
    ) -> Outcome<Attested> {
        let key = public_key_pem.to_string();
        self.on_register(move |register| {
            let found = register.with_trust(|trust| {
                csr_attestation(register, trust, bundle.as_deref(), &key)
            });
            let found =
                found.map_err(|no| Refusal::new(no.code, no.status, no.why))?;
            let found =
                found.map_err(|no| Refusal::new(no.code, 400, no.why))?;
            Ok(Attested {
                attestation: found.attestation,
                extra_data: found.extra_data,
            })
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn spend_nonce(
        &self,
        nonce: &[u8],
        session: &str,
        identity: &str,
    ) -> Outcome<()> {
        let refused =
            |why: &str| Err(Refusal::new(codes::STS_DEVICE_0016, 400, why));
        if nonce.is_empty() {
            return refused(
                "Its extraData is empty: the TPM was given no nonce (fetch \
                 one from EST /nonce and pass it as TPM2_Certify's \
                 qualifyingData).",
            );
        }
        if session.is_empty() || identity.is_empty() {
            return refused(
                "The request carried no EST nonce cookie, so it cannot be \
                 associated with a nonce this realm issued \
                 (draft-ietf-lamps-attestation-freshness section 5.1).",
            );
        }
        let challenge = sts_crypto::b64::encode(nonce);
        let (session, username) = (session.to_string(), identity.to_string());
        self.on_register(move |register| {
            let of = Holder {
                session: &session,
                username: &username,
            };
            register
                .spend_challenge(&challenge, of, PURPOSE)
                .map_err(|no| Refusal::new(no.code, no.status, no.why))
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn refused(&self, format: &str) {
        let here = sts_core::realm::current_id();
        self.0.activity.refused(&here, format);
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn create(
        &self,
        owner: &Entry,
        family: &str,
        label: &str,
        actor: &str,
    ) -> Outcome<String> {
        let spec = json!({
            "owner": owner.id, "ownerKind": owner.kind, "method": family,
            "label": label, "keys": [],
        });
        let actor = actor.to_string();
        self.on_register(move |register| {
            let by = By::default();
            let done = register
                .act(false, |acting| acting.create(&spec, &actor, &by))
                .map_err(|no| Refusal::new(no.code, 409, no.why))?;
            register.follow(&done.steps);
            Ok(done.device.id)
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip(self))]
    async fn withdraw(&self, device: &str, actor: &str) {
        let (id, by) = (device.to_string(), actor.to_string());
        let done = self
            .on_register(move |register| {
                let quietly = withdrawn_by();
                let done = register
                    .act(false, |acting| {
                        acting.remove(&id, None, &by, &quietly)
                    })
                    .map_err(|no| Refusal::new(no.code, 503, no.why))?;
                register.follow(&done.steps);
                Ok(())
            })
            .await;
        if let Err(no) = done {
            tracing::warn!(
                "devices: device {device}, given no certificate, was not \
                 taken back: {}",
                no.sentence
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn keep(&self, certificate: DeviceCertificate) -> Outcome<()> {
        self.on_register(move |register| {
            let one = &certificate;
            let key = json!({
                "kind": "x509", "certificate": one.pem,
                "proof": one.family, "label": one.label,
                "attestation": one.attestation,
            });
            // Both in one act: a device is not left without the key it had.
            let steps = register
                .act(false, |acting| {
                    let held = acting.read().by_id(&one.device);
                    let is_renewal = held.is_some_and(|device| {
                        device.key("x509", &one.thumbprint).is_some()
                    });
                    let by = By {
                        entity: &one.entity,
                        renewal: is_renewal,
                        ..By::default()
                    };
                    let mut steps = Vec::new();
                    if is_renewal {
                        let gone = acting.remove_key(
                            &one.device,
                            &one.thumbprint,
                            &one.actor,
                            &by,
                        )?;
                        steps.extend(gone.steps);
                    }
                    let kept =
                        acting.add_key(&one.device, &key, &one.actor, &by)?;
                    steps.extend(kept.steps);
                    Ok(steps)
                })
                .map_err(|no| Refusal::new(no.code, 503, no.why))?;
            register.follow(&steps);
            let said = |name: &str| {
                let att = &one.attestation;
                att[name].as_str().unwrap_or("").to_string()
            };
            register.activity.enrolled(
                &sts_core::realm::current_id(),
                &one.family,
                &said("level"),
                &said("format"),
            );
            Ok(())
        })
        .await
    }
}
