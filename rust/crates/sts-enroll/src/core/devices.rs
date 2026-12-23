// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DEVICE'S OWN CERTIFICATE: `issueForDevice()`, `authorizeDevice()` and
//! `attestationFreshness()`.
//!
//! The certificate names one thing, the device's `urn:sts:device:<id>`, and
//! is kept on the device's entry. A request that names no device registers
//! one, for the entry it is made for; one that names a device is for a key
//! of that device, its own again or another.
//!
//! **A KEY IS ONE DEVICE'S.** It is looked for before the certificate is
//! made, so that none is made in vain, and the register refuses it again in
//! the act that keeps it, where two requests came together.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_pki::authority::hierarchy::{self, EnrolledSpec};
use sts_pki::x509::read::Certificate;

use super::issue::{
    clipped, dn_rfc4514, family_static, public_record, IssueSpec, Issued,
};
use super::{
    entry_from_uri, family_label, iso, normal_serial, not_checked, now_ms,
    Core, Entry, Outcome, Principal, Refusal, DEVICE_PROFILE,
};
use crate::ports::{Attested, Device, DeviceCertificate};

const DEVICE_URN: &str = "urn:sts:device:";
/// The certificate's own profile (`DEVICE_CERTIFICATE_PROFILE`).
const CERTIFICATE_PROFILE: &str = "tls-client";
const TPM_FORMAT: &str = "tcg-tpm2-key";

fn no<T>(
    code: sts_core::errors::ErrorCode,
    status: u16,
    why: impl Into<String>,
) -> Outcome<T> {
    Err(Refusal::new(code, status, why))
}

// `spkiThumbprintOf()`. A key that cannot be read has no thumbprint: one of
// nothing would be the same for every such key.
fn thumbprint_of(public_key_pem: &str) -> Outcome<String> {
    let Ok(spki) = sts_pki::x509::keys::pem_to_der(public_key_pem) else {
        return no(
            codes::STS_ENROLL_0030,
            400,
            "The request's public key could not be read.",
        );
    };
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(&spki);
    Ok(sts_crypto::b64::encode(&digest))
}

/// Whose device it is to be, and whether an administrator asks for it.
struct Whose {
    device: Option<Device>,
    owner: Entry,
    admin: bool,
}

impl Core {
    /// `issueForDevice(spec)`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub(super) async fn issue_for_device(
        &self,
        asked: &IssueSpec,
    ) -> Outcome<Issued> {
        let done = self.certify_device(asked).await;
        done.inspect_err(|refusal| {
            let label = family_label(&asked.family);
            self.d.audit.record(&json!({
                "category": "protocol",
                "action": "enrollment.issue.refused",
                "protocol": label, "outcome": "failure",
                "errorCode": refusal.code.as_str(),
                "actor": asked.actor(), "target": "",
                "summary": format!(
                    "a device certificate was not issued over {label}: {}",
                    clipped(&refusal.sentence, 300)),
                "detail": { "profile": DEVICE_PROFILE, "via": asked.door() },
            }));
        })
    }

    async fn certify_device(&self, asked: &IssueSpec) -> Outcome<Issued> {
        let family = asked.family.as_str();
        self.check_profile(family, DEVICE_PROFILE, None, false)?;
        if let Some(no) = self.rsa_floor_refusal(DEVICE_PROFILE, &asked.key_alg)
        {
            return Err(no);
        }
        if asked.key_source == "server" {
            return no(
                codes::STS_DEVICE_0025,
                403,
                "A device proves its OWN key: the device profile is not \
                 issued over a key this service generated (/serverkeygen).",
            );
        }
        if !asked.replaces.is_empty() {
            return no(
                codes::STS_DEVICE_0025,
                403,
                "A device certificate is not re-enrolled: send a simple \
                 enrollment for the device profile whose request names the \
                 device's urn:sts:device:<id>, over the same key or a new \
                 one.",
            );
        }
        if asked.attestations.len() > 1 {
            return no(
                codes::STS_DEVICE_0021,
                400,
                format!(
                    "The request carries {} id-aa-attestation values; \
                     draft-ietf-lamps-csr-attestation section 4.3 allows \
                     one.",
                    asked.attestations.len()
                ),
            );
        }
        let Whose {
            device,
            owner,
            admin,
        } = self.device_asked_for(asked).await?;
        let attestation = self.attestation_of(asked).await?;
        let level = text(&attestation["level"]);
        let thumbprint = thumbprint_of(&asked.public_key_pem)?;
        let held = self.d.devices.holder(&thumbprint).await?;
        if let Some(held) = held {
            if device.as_ref().is_none_or(|device| device.id != held) {
                return no(
                    codes::STS_DEVICE_0005,
                    409,
                    format!(
                        "That key is already registered to device {held}: a \
                         key identifies one device."
                    ),
                );
            }
        }
        let is_new = device.is_none();
        let actor = asked.actor();
        let label = family_label(family);
        let id = match device {
            Some(device) => device.id,
            None => {
                let called = format!("enrolled over {label}");
                let register = &self.d.devices;
                register.create(&owner, family, &called, &actor).await?
            }
        };
        let issued = match self.device_certificate(asked, &id).await {
            Ok(issued) => issued,
            Err(refusal) => {
                if is_new {
                    self.d.devices.withdraw(&id, &actor).await;
                }
                return Err(refusal);
            }
        };
        let serial = normal_serial(&issued.serial_hex);
        let by = asked.principal.as_ref();
        let entity = if admin {
            "admin"
        } else if by.is_some_and(|by| by.kind == "application") {
            "system"
        } else {
            "user"
        };
        let kept = DeviceCertificate {
            device: id.clone(),
            family: family.to_string(),
            label: format!("{label} certificate {serial}"),
            pem: issued.certificate_pem.clone(),
            thumbprint,
            attestation: attestation.clone(),
            actor: actor.clone(),
            entity: entity.to_string(),
        };
        self.d.devices.keep(kept).await.inspect_err(|refusal| {
            tracing::error!(
                "{}cert_enrollment: a device certificate (serial {serial}) \
                 was issued for device {id} and could not be recorded on it: \
                 {}",
                sts_core::log::tag(codes::STS_DEVICE_0009.as_str()),
                refusal.sentence
            );
        })?;
        let target = Entry::new("device", &id);
        let registered = if is_new {
            " (registered by this request)"
        } else {
            ""
        };
        let admin_said = if admin { " by an administrator" } else { "" };
        self.d.audit.record(&json!({
            "category": "protocol", "action": "enrollment.issue",
            "protocol": label, "outcome": "success",
            "actor": actor, "target": target.uri(),
            "summary": format!(
                "a device certificate was issued over {label} for device \
                 {id}{registered}{admin_said}, {level}"),
            "detail": {
                "serialHex": issued.serial_hex, "profile": DEVICE_PROFILE,
                "via": asked.door(), "attestation": level,
                "format": attestation["format"], "created": is_new,
            },
        }));
        let subject = Certificate::from_der(&issued.certificate_der)
            .map(|cert| dn_rfc4514(&cert.subject_der))
            .unwrap_or_else(|_| issued.subject.clone());
        let hash = sts_crypto::jws_alg::Hash::Sha256;
        let record = json!({
            "serialHex": serial, "family": family,
            "profile": DEVICE_PROFILE, "subject": subject,
            "names": [format!("uri:{DEVICE_URN}{id}")],
            "thumbprint":
                sts_pki::der::hex(&hash.digest(&issued.certificate_der)),
            "keyAlg": asked.key_alg,
            "notBefore": issued.not_before, "notAfter": issued.not_after,
            "issuedAt": iso(now_ms()),
            "requestedBy": by.map(Principal::requested_by),
            "via": asked.door(), "keySource": "client", "replaces": null,
            "certificatePem": issued.certificate_pem,
            "chainPem": issued.issuer_chain_pem,
            "device": id, "attestation": level,
        });
        Ok(Issued {
            record: public_record(&record),
            target,
            admin,
            private_key_pem: String::new(),
        })
    }

    // The device the request names, or the entry a new one is to be for.
    async fn device_asked_for(&self, asked: &IssueSpec) -> Outcome<Whose> {
        let want = &asked.requested;
        let ids: Vec<&str> = want
            .uris
            .iter()
            .filter_map(|uri| uri.strip_prefix(DEVICE_URN))
            .collect();
        let others = [&want.dns, &want.ips, &want.emails, &want.upns];
        let is_named_otherwise = others.iter().any(|names| !names.is_empty())
            || want.uris.iter().any(|uri| {
                !uri.starts_with(DEVICE_URN)
                    && (asked.target.is_none()
                        || entry_from_uri(uri) != asked.target)
            });
        if ids.len() > 1 || is_named_otherwise {
            let asks = if ids.len() > 1 {
                format!("{} devices", ids.len())
            } else {
                "a name the device does not own".to_string()
            };
            return no(
                codes::STS_ENROLL_0050,
                403,
                format!(
                    "A device certificate names one thing, the device's own \
                     {DEVICE_URN}<id>; this request asks for {asks}."
                ),
            );
        }
        let principal = asked.principal.as_ref();
        if let Some(id) = ids.first() {
            let Some(device) = self.d.devices.by_id(id).await? else {
                return no(
                    codes::STS_DEVICE_0023,
                    404,
                    format!(
                        "There is no device \"{}\" in this realm.",
                        clipped(id, 64)
                    ),
                );
            };
            let admin = authorize_device(principal, &device)?;
            return Ok(Whose {
                owner: device.owner.clone(),
                device: Some(device),
                admin,
            });
        }
        let target = asked.target.clone().unwrap_or_default();
        let owner = self.resolve_entry(&target.kind, &target.id)?.entry;
        let admin = self.authorize_target(principal, &owner)?;
        Ok(Whose {
            device: None,
            owner,
            admin,
        })
    }

    // What the request's attestation is worth, and whether it was made for
    // this request.
    async fn attestation_of(&self, asked: &IssueSpec) -> Outcome<Json> {
        let register = &self.d.devices;
        let bundle = asked.attestations.first().cloned();
        let found = register
            .attested(bundle, &asked.public_key_pem)
            .await
            .inspect_err(|_| register.refused(TPM_FORMAT))?;
        let mode = &self.d.mode;
        if found.attestation["level"] != "attested"
            && !mode.accepts_unattested_device_keys()
        {
            register.refused("unattested");
            return no(
                codes::STS_DEVICE_0024,
                403,
                format!(
                    "This realm certifies a device key only with a TPM key \
                     attestation that verified and chained to \
                     devices.tpmTrustAnchors: {}",
                    text(&found.attestation["summary"])
                ),
            );
        }
        let Some((is_fresh, detail)) = self.freshness(asked, &found).await?
        else {
            return Ok(found.attestation);
        };
        if !is_fresh && mode.requires_fresh_key_attestation() {
            register.refused("stale");
            return no(
                codes::STS_DEVICE_0050,
                403,
                format!(
                    "This realm certifies a device key only with a TPM key \
                     attestation made for this request, and this one is not \
                     shown to be: {detail}."
                ),
            );
        }
        let status = if is_fresh { "fresh" } else { "unproven" };
        let mut out = found.attestation;
        let said = format!(
            "{} Freshness {}: {detail}.",
            text(&out["summary"]),
            status.to_uppercase()
        );
        out["freshness"] = json!({ "status": status, "detail": detail });
        out["summary"] = json!(said);
        Ok(out)
    }

    // `attestationFreshness()`: `None` for a request with no TPM statement.
    async fn freshness(
        &self,
        asked: &IssueSpec,
        found: &Attested,
    ) -> Outcome<Option<(bool, String)>> {
        let nonce = match &found.extra_data {
            Some(nonce) if found.attestation["format"] == TPM_FORMAT => nonce,
            _ => return Ok(None),
        };
        if asked.family != "est" {
            return Ok(Some((
                false,
                format!(
                    "{} has no nonce operation \
                     (draft-ietf-lamps-attestation-freshness defines one for \
                     CMP, EST and CMC only), so a TPM statement sent over it \
                     cannot be shown to have been made now; enroll over EST \
                     after /nonce",
                    family_label(&asked.family)
                ),
            )));
        }
        let identity = match &asked.principal {
            Some(by) if !by.kind.is_empty() && !by.id.is_empty() => {
                format!("{}:{}", by.kind, by.id)
            }
            _ => String::new(),
        };
        let session = asked.attestation_session.as_str();
        let register = &self.d.devices;
        match register.spend_nonce(nonce, session, &identity).await {
            Ok(()) => Ok(Some((
                true,
                "its extraData was the nonce EST /nonce issued to this \
                 client, now spent"
                    .into(),
            ))),
            Err(no) if no.code == codes::STS_DEVICE_0028 => Err(no),
            Err(no) => Ok(Some((
                false,
                format!(
                    "its extraData is not a live nonce issued to this \
                     client: {}",
                    no.sentence
                ),
            ))),
        }
    }

    async fn device_certificate(
        &self,
        asked: &IssueSpec,
        id: &str,
    ) -> Outcome<hierarchy::Issued> {
        let family = asked.family.as_str();
        let (organisation, country) = self.organisation_of();
        let mut subject = vec![
            json!({ "name": "CN", "value": id }),
            json!({ "name": "O", "value": organisation }),
        ];
        if !country.is_empty() {
            subject.push(json!({ "name": "C", "value": country }));
        }
        let name = json!({ "kind": "uri",
                           "value": format!("{DEVICE_URN}{id}") });
        let days = format!("{family}.certificateLifetimeDays");
        let spec = EnrolledSpec {
            subject: Json::Array(subject),
            public_key_pem: asked.public_key_pem.clone(),
            profile: CERTIFICATE_PROFILE.into(),
            days: self.setting_int(&days),
            subject_alt_name: vec![name],
            identifier: id.to_string(),
            subject_kind: "device".into(),
            holder_subject: String::new(),
        };
        let authority = self.d.authority.clone();
        let (scope, use_case) = (realm::current_id(), family_static(family));
        let made = self
            .crypto()
            .run(move || authority.issue_enrolled(&scope, use_case, &spec))
            .await;
        let (code, why) = match made {
            Ok(Ok(issued)) => return Ok(issued),
            Ok(Err(refused)) => (
                refused.code,
                refused.errors.first().cloned().unwrap_or_default(),
            ),
            Err(e) if e.is_refusal() => return Err(not_checked(e)),
            Err(e) => (codes::STS_ENROLL_0042, e.to_string()),
        };
        let why = if why.is_empty() {
            "unknown reason"
        } else {
            why.as_str()
        };
        let label = family_label(family);
        no(
            code,
            503,
            format!("The {label} Issuing CA could not issue: {why}"),
        )
    }
}

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

// `authorizeDevice()`: whether it is as an administrator.
fn authorize_device(by: Option<&Principal>, device: &Device) -> Outcome<bool> {
    if by.is_some_and(|by| by.has_entry && by.entry() == device.owner) {
        return Ok(false);
    }
    if by.is_some_and(|by| by.kind == "person" && by.admin) {
        return Ok(true);
    }
    let whom = by.map_or("requester".to_string(), |by| by.entry().label());
    no(
        codes::STS_DEVICE_0023,
        403,
        format!(
            "A device certificate is issued to the device's owner, or by a \
             holder of Admin Write, and device {} is not the {whom}'s.",
            device.id
        ),
    )
}
