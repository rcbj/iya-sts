// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTERED DEVICE BEHIND AN ISSUANCE (`oauth2.ts`'s
//! `recognizedDeviceFor()` and `deviceIdClaimFor()`, #164): which device a
//! token request proved, as a fact the issuance policy decides on, and the
//! private `device_id` claim that names it.
//!
//! * THE EVIDENCE at the token endpoint is the DPoP proof's key, the client
//!   certificate of the connection and a Native SSO `device_secret`. A
//!   request that carries none asks the register nothing.
//! * WHERE THE REQUEST PROVED NONE, the device is the one the session's
//!   sign-in recognised, brought up to date: the tokens are issued on that
//!   authentication.
//! * THE CLAIM names the subject's OWN device and nobody else's, by the
//!   rule of the client's `sub` ([`PairwiseSubjects::device_id_for`]).
//!
//! The register is a port: the runtime's is over the live directory.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::authorize::IssuanceSubject;
use crate::client_auth::PeerCertificate;
use crate::pairwise::PairwiseSubjects;
use crate::token_endpoint::Awaited;

/// What a token request proved. A certificate refused on revocation proves
/// nothing and is not handed over.
#[derive(Default)]
pub struct Evidence<'a> {
    pub certificate: Option<&'a PeerCertificate>,
    pub dpop_jkt: &'a str,
    pub device_secret: &'a str,
    pub client_id: &'a str,
    /// Who the tokens are for, `""` where nobody is named.
    pub subject: &'a str,
}

/// The sign-on session a Native SSO secret is made for.
#[derive(Debug, Clone)]
pub struct SecretAsk {
    pub username: String,
    pub client_id: String,
    pub session_id: String,
    /// The secret the application sent with its code, where it has one.
    pub presented: String,
}

/// A device's secret and the session it is good for.
pub struct SecretHeld {
    pub device: String,
    pub session_id: String,
    /// The session, where it lasts and is still the device owner's.
    pub session: Option<Json>,
}

/// `common/devices.ts` and `common/device_recognition.ts`, as far as the
/// authorization server asks them.
pub trait DeviceRegister: Send + Sync {
    /// `recognize(evidence)`: the fact, `Null` for no registered device.
    fn recognise(&self, evidence: &Evidence<'_>) -> Json;
    /// `current(fact)`: `Null` once the device is gone.
    fn current(&self, fact: &Json) -> Json;
    /// `registeredDeviceOf(sessionById(id))`: `Null` for none.
    fn of_session(&self, session_id: &str) -> Json;
    /// `issueForSession()`: the device's secret, new or the one presented;
    /// an `Err` says why there is none.
    fn issue_secret(
        &self,
        ask: SecretAsk,
    ) -> Awaited<'_, Result<String, String>>;
    /// `bySecret(secret)` and the session it was issued for.
    fn by_secret(&self, secret: &str) -> Option<SecretHeld>;
    /// `revokeSecret(secret)` (RFC 7009): whether it was written.
    fn revoke_secret<'a>(&'a self, secret: &'a str) -> Awaited<'a, bool>;
    /// `noteUse()` and CAEP's `session-presented`: a second application
    /// was given tokens on the device's session.
    fn presented<'a>(
        &'a self,
        held: &'a SecretHeld,
        client_id: &'a str,
    ) -> Awaited<'a, ()>;
}

/// The register, and how a client is told of a device.
pub struct RegisteredDevices {
    pub register: Arc<dyn DeviceRegister>,
    pub pairwise: Arc<PairwiseSubjects>,
}

impl RegisteredDevices {
    /// `recognizedDeviceFor(opts)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn recognised(&self, evidence: &Evidence<'_>) -> Json {
        let certificate = evidence
            .certificate
            .filter(|one| one.revocation_refused.is_none());
        if evidence.dpop_jkt.is_empty()
            && evidence.device_secret.is_empty()
            && certificate.is_none()
        {
            return Json::Null;
        }
        self.register.recognise(&Evidence {
            certificate,
            ..*evidence
        })
    }

    /// `deviceIdClaimFor(opts)`: the claim, or `""` to leave it out.
    /// `proved` is what the request proved, `Null` for nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claim_for(
        &self,
        client_id: &str,
        proved: &Json,
        session_id: &str,
        subject: &IssuanceSubject,
    ) -> String {
        let fact = if proved.is_null() && !session_id.is_empty() {
            self.register.of_session(session_id)
        } else {
            proved.clone()
        };
        if fact.is_null() {
            return String::new();
        }
        let fact = self.register.current(&fact);
        let kind = if subject.application {
            "application"
        } else {
            "person"
        };
        let owned = !subject.name.is_empty()
            && fact["ownerKind"] == kind
            && fact["ownerName"] == *subject.name;
        if !owned {
            return String::new();
        }
        let id = crate::js::string_of(fact.get("id"));
        let told =
            self.pairwise
                .device_id_for(client_id, &id, kind == "person");
        told.unwrap_or_else(|why| {
            tracing::error!(
                "{}oauth2: a device is not named to \"{client_id}\": {why}",
                tag(codes::STS_DEVICE_0029)
            );
            String::new()
        })
    }
}
