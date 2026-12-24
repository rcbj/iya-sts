// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the datasets and the revocation checks say of an authenticator, to
//! the sign-in service and to the register of devices.

use serde_json::{json, Value as Json};
use sts_authn_api::passkey_wiring::Authenticators;
use sts_core::{realm, unit};
use sts_credentials::js;
use sts_credentials::webauthn::trust::{AndroidStatus, Metadata, Revocation};
use sts_risk::authenticators::SerialLookup;
use sts_risk::engine::ClonedKey;
use sts_risk::failures::FailurePorts;
use sts_trust::android::{Android, AttestationList, Hit, Lookup};
use sts_trust::ports::{BoxFuture, SystemClock};
use sts_trust::revocation::{Options, Presented};

use super::Risk;

/// Google's list, as `sts-trust` asks it.
struct List(std::sync::Arc<sts_risk::datasets::Datasets>);

impl AttestationList for List {
    fn lookup<'a>(
        &'a self,
        serials: &'a [String],
    ) -> BoxFuture<'a, Result<Lookup, String>> {
        Box::pin(async move {
            let said = self.0.attestation_serials(serials).await;
            let SerialLookup {
                checked,
                version,
                hits,
                why,
            } = said.map_err(|e| e.why)?;
            let hits = hits
                .into_iter()
                .map(|hit| Hit {
                    serial: hit.serial,
                    status: hit.status,
                    reason: hit.reason,
                })
                .collect();
            Ok(Lookup {
                checked,
                version,
                hits,
                why,
            })
        })
    }
}

impl Risk {
    /// The question of an Android chain's revocation.
    // Hot path: a constructor.
    pub fn android(&self) -> Android {
        Android {
            list: std::sync::Arc::new(List(self.datasets.clone())),
            mode: self.mode.clone(),
            clock: std::sync::Arc::new(SystemClock),
        }
    }
}

impl Metadata for Risk {
    fn lookup_authenticator_by(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Option<Json>, String> {
        let found = self.settle(self.datasets.authenticator(kind, key))?;
        let found = found.map_err(|e| e.why)?;
        Ok(found.map(|of| of.to_json()))
    }
}

impl AndroidStatus for Risk {
    fn lookup_attestation_serials(
        &self,
        serials: &[String],
    ) -> Result<Json, String> {
        let said = self.settle(self.datasets.attestation_serials(serials))?;
        let said = said.map_err(|e| e.why)?;
        let hits: Vec<Json> = said
            .hits
            .iter()
            .map(|hit| {
                json!({ "serial": hit.serial, "status": hit.status,
                    "reason": hit.reason, "compromised": hit.compromised })
            })
            .collect();
        Ok(json!({ "checked": said.checked, "version": said.version,
            "hits": hits, "why": said.why }))
    }
}

fn der_of(pem: &str) -> Result<Vec<u8>, String> {
    let read = sts_pki::foreign::certificate_bundle(pem).0;
    let one = read.into_iter().next();
    Ok(one.ok_or("a certificate of the chain cannot be read")?.der)
}

impl Revocation for Risk {
    fn verdict_for(
        &self,
        leaf_pem: &str,
        chain_pems: &[String],
    ) -> Result<Json, String> {
        let asked = Presented {
            leaf: der_of(leaf_pem)?,
            chain: chain_pems
                .iter()
                .map(|pem| der_of(pem))
                .collect::<Result<_, _>>()?,
            verified: true,
        };
        let revocation = self.around.trust.door.revocation();
        let options = Options::default();
        let work = Box::pin(revocation.verdict_for(&asked, &options));
        let said = self.settle(work)?.map_err(|fault| fault.why)?;
        serde_json::to_value(&said).map_err(|e| e.to_string())
    }
}

impl Authenticators for Risk {
    fn android_registered(&self, what: &str) {
        self.note_registration(what);
    }
    fn compromised(&self, facts: &Json) {
        let text = |name: &str| js::string_or(facts.get(name), "");
        let username = text("username");
        let subject = match text("subject") {
            none if none.is_empty() => self.service.subject_of(&username),
            subject => subject,
        };
        let found = ClonedKey {
            subject,
            username,
            evidence: text("evidence"),
            announced: js::truthy_opt(facts.get("compromiseAnnounced")),
        };
        let engine = self.engine.clone();
        // It is known whether or not the act that found it is kept.
        unit::background(
            "a cloned security key stays known, whatever its sign-in comes to",
            realm::run(realm::current(), async move {
                engine.authenticator_compromised(found).await;
            }),
        );
    }
}

#[cfg(test)]
#[path = "authenticators_tests.rs"]
mod tests;
