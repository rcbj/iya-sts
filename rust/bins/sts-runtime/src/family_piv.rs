// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PIV ENROLMENT FORM AND THE ESCROWED KEYS ON THE MANAGEMENT API
//! (`common/piv_enrolment.ts`): `enrol-piv`, `recover-key` and the list of
//! what is escrowed.
//!
//! **RECOVERING ANOTHER PERSON'S KEY READS THEIR MAIL**, so Admin Write is
//! not enough: the access policy is asked, and only a Permit that a policy
//! decided opens one. The policy being off, or failing in development,
//! answers "allowed" with no decision, which is refused here.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::string_or;
use sts_enroll::core::issue::IssueSpec;
use sts_enroll::core::{piv, Core, Entry, Refusal};
use sts_enroll::wiring::Families;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_pdp::access::{action, resource};

use crate::admin_families::finish;
use crate::family::{Family, Shared};

const MAX_PEM: usize = 32768;
const ROLE: &str = "PIV_KEY_RECOVERY";

pub struct Piv {
    shared: Arc<Shared>,
}

fn answered(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

fn refused(status: u16, code: ErrorCode, why: &str) -> Answered {
    Answered {
        status,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

// `statusOf()`: a status the operation does not declare is a 400.
fn as_said(no: &Refusal, declared: &[u16]) -> Answered {
    let status = if declared.contains(&no.status) {
        no.status
    } else {
        declared[0]
    };
    refused(status, no.code, &no.sentence)
}

fn clipped(from: &Json, name: &str, most: usize) -> String {
    string_or(from.get(name), "").chars().take(most).collect()
}

// `requestDer()`: a request's DER, from PEM or from base64.
fn request_der(text: &str) -> Option<Vec<u8>> {
    let body: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .flat_map(|line| line.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    let base64 =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
    (body.len() > 16 && body.chars().all(base64))
        .then(|| sts_crypto::b64::decode_as_node(&body))
        .filter(|der| !der.is_empty())
}

/// What a certificate for one slot of a card is asked with.
pub(crate) struct SlotAsk<'a> {
    pub username: &'a str,
    /// Who asks: the person, or an administrator for them.
    pub actor: &'a str,
    pub is_admin: bool,
    pub profile: &'a str,
    pub csr: &'a str,
    pub slot_pem: &'a str,
    pub attestation_pem: &'a str,
    pub via: &'a str,
}

/// `PivEnrolment.enrol()`: the certificate's record.
///
/// # Errors
///
/// A profile that is no slot's, a text that is no request, and whatever the
/// enrolment refuses, a bad attestation included.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn enrol_slot(
    core: &Core,
    asked: SlotAsk<'_>,
) -> Result<Json, Refusal> {
    let bad = |why: String| Refusal::new(codes::STS_PIV_0009, 400, why);
    let short = |text: &str, most: usize| -> String {
        text.chars().take(most).collect()
    };
    if piv::slot_of(asked.profile).is_none() {
        return Err(bad(format!(
            "The form issues one of the four PIV slot profiles (piv-auth, \
             piv-sign, piv-key-management, piv-card-auth); \"{}\" is not one.",
            short(asked.profile, 64)
        )));
    }
    let der =
        request_der(&short(asked.csr, MAX_PEM)).ok_or_else(|| {
            bad("Paste the certificate request (PEM) the YubiKey signed: ykman \
             piv certificates request."
            .to_string())
        })?;
    let csr = core.parse_csr(&der, false)?;
    let door = if asked.is_admin { "console" } else { "portal" };
    let issued = core
        .issue(&IssueSpec {
            family: "est".into(),
            profile: asked.profile.into(),
            principal: Some(core.session_principal(
                asked.actor,
                door,
                Some(asked.is_admin),
            )),
            target: Some(Entry::new("person", asked.username)),
            public_key_pem: csr.public_key_pem,
            key_alg: csr.key_alg,
            requested: csr.requested,
            key_source: "client".into(),
            attestations: csr.attestations,
            piv_form: Some((
                short(asked.slot_pem, MAX_PEM),
                short(asked.attestation_pem, MAX_PEM),
            ))
            .filter(|(slot, above)| {
                !(slot.trim().is_empty() && above.trim().is_empty())
            }),
            via: asked.via.into(),
            ..IssueSpec::default()
        })
        .await?;
    Ok(issued.record)
}

impl Piv {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(Piv { shared })
    }

    // The form, sent by an administrator for the person named.
    fn enrol(&self, enroll: &Families, asked: &Asked<'_>) -> Answered {
        let profile = string_or(asked.body.get("profile"), "");
        let username = clipped(asked.body, "username", 256);
        let issued = finish(enrol_slot(
            &enroll.core,
            SlotAsk {
                username: &username,
                actor: asked.caller.map_or("", |by| by.name.as_str()),
                is_admin: true,
                profile: &profile,
                csr: &clipped(asked.body, "csr", MAX_PEM),
                slot_pem: &clipped(
                    asked.body,
                    "attestationCertificate",
                    MAX_PEM,
                ),
                attestation_pem: &clipped(
                    asked.body,
                    "attestationIssuer",
                    MAX_PEM,
                ),
                via: "api:piv",
            },
        ));
        let record = match issued {
            Ok(record) => record,
            Err(no) => return as_said(&no, &[400, 404, 409, 503]),
        };
        let text = |name: &str| string_or(record.get(name), "");
        let attested = record["keySource"] == "attested-hardware";
        let token = match &record["attestation"]["serial"] {
            Json::String(serial) => format!("yubico/{serial}"),
            _ => String::new(),
        };
        let how = if attested {
            format!(" from a verified PIV attestation, on token {token}")
        } else {
            ", with no attestation".to_string()
        };
        let serial = text("serialHex");
        answered(json!({
            "ok": true,
            "message": format!("Certificate {serial} ({profile}) was issued \
                                to {username}{how}."),
            "serialHex": serial, "profile": profile,
            "certificatePem": text("certificatePem"),
            "chainPem": record["chainPem"], "attested": attested,
            "token": token,
        }))
    }

    // The policy's own sentence where it does not let this administrator.
    fn may_recover(
        &self,
        asked: &Asked<'_>,
        holder: &str,
    ) -> Result<(), String> {
        let Some(by) = asked.caller else {
            return Err("nobody was signed in to be asked about".to_string());
        };
        let registers = &self.shared.registers.roles;
        let answer = self.shared.access.check(&json!({
            "resource": resource::PIV_KEY_ESCROW,
            "action": action::RECOVER_KEY,
            "requiredRoles": [ROLE],
            "subject": {
                "name": by.name, "authenticated": true, "roles": by.roles,
                "groups": registers.groups_of(&by.name), "sessionId": null,
            },
            // No `owner`: the built-in document gives what names one to its
            // owner alone, and that is the person whose key it is.
            "context": { "door": "admin-api", "holder": holder },
        }));
        if answer.allowed && answer.decision == "Permit" {
            return Ok(());
        }
        Err(answer.why.text())
    }

    // `PivEnrolment.recover()`, an administrator's.
    fn recover(&self, enroll: &Families, asked: &Asked<'_>) -> Answered {
        let holder = clipped(asked.body, "username", 256);
        let serial = string_or(asked.body.get("serial"), "");
        let actor = asked.caller.map_or("", |by| by.name.as_str());
        let told = |serial: &str, code: Option<ErrorCode>| {
            let serial: String = serial.chars().take(64).collect();
            let (what, how) = match code {
                None => ("The escrowed key", "was recovered"),
                Some(_) => ("A recovery of the escrowed key", "was refused"),
            };
            let mut row = json!({
                "action": "piv-escrow.recover", "actor": actor,
                "target": holder,
                "outcome": if code.is_none() { "success" }
                           else { "failure" },
                "summary": format!("{what} of certificate {serial} of \
                                    {holder} {how} (admin-api)"),
                "detail": { "serialHex": serial, "door": "admin-api" },
            });
            if let Some(code) = code {
                row["errorCode"] = json!(code.as_str());
            }
            self.shared.deps.audit.audit(&row);
        };
        if let Err(why) = self.may_recover(asked, &holder) {
            told(&serial, Some(codes::STS_PIV_0023));
            let why = format!(
                "Recovering another person's escrowed key needs the \
                 {ROLE} role (the group roles.pivKeyRecoveryGroup names), \
                 which the access-control policy did not find: {why}"
            );
            return refused(403, codes::STS_PIV_0023, &why);
        }
        let opened = match enroll.core.escrowed_key_of(&holder, &serial) {
            Ok(opened) => opened,
            Err(no) => {
                told(&serial, Some(no.code));
                return as_said(&no, &[403, 404, 503]);
            }
        };
        let serial = string_or(opened.record.get("serialHex"), "");
        told(&serial, None);
        enroll.core.told_of_credential(&json!({
            "username": holder, "credentialType": "x509",
            "friendlyName": format!("escrowed key of certificate {serial}"),
            "changeType": "update", "initiatingEntity": "admin",
            "via": "Management API",
            "reasonAdmin": format!("The escrowed key-management key of \
                certificate {serial} was recovered by {actor}."),
            "reasonUser": "An escrowed encryption key of yours was \
                           recovered.",
        }));
        answered(json!({
            "ok": true,
            "message": format!("The escrowed key of certificate {serial} of \
                                {holder} was recovered."),
            "serialHex": serial, "privateKeyPem": opened.private_key_pem,
            "certificatePem": opened.record["certificatePem"],
            "chainPem": opened.record["chainPem"],
        }))
    }
}

impl Family for Piv {
    fn name(&self) -> &'static str {
        "piv-escrow"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        let enroll = self.shared.deps.trust.families()?;
        Some(match asked.action {
            "enrol-piv" => self.enrol(enroll, asked),
            "recover-key" => self.recover(enroll, asked),
            _ => {
                let of = string_or(asked.query.get("username"), "");
                let of: String = of.chars().take(256).collect();
                answered(json!({
                    "username": of, "escrowed": enroll.core.escrowed_of(&of),
                }))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_pem_or_base64() {
        let pem = "-----BEGIN CERTIFICATE REQUEST-----\n\
                   AAAAAAAAAAAAAAAAAAAAAAAA\n\
                   -----END CERTIFICATE REQUEST-----\n";
        assert_eq!(request_der(pem).unwrap_or_default().len(), 18);
        assert!(request_der("AAAAAAAAAAAAAAAAAAAAAAAA").is_some());
        assert!(request_der("no request at all, !").is_none());
        assert!(request_der("").is_none());
    }
}
