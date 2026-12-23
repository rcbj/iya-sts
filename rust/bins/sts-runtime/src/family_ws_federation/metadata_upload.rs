// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /admin-api/wsfed/upload-metadata` (`AdminActions.wsfedAction()`):
//! a relying party's own metadata, consumed onto its application. What a
//! document may change is `sts_ws_federation::rp_metadata`'s to say; this is
//! the register it is written in.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::write::How;
use sts_registers::applications::Marked;
use sts_saml::sp_metadata::values_of;
use sts_ws_federation::rp_metadata::{
    self, Application, Consumed, NotWritten, Refused, Registry, ReplyState,
    Rules,
};

use super::{WsFederation, PROTOCOL, REPLY_ATTRIBUTE};
use crate::family_oid4vc::now_ms;
use crate::family_saml::admin::{acted, no, said};
use crate::family_saml::refresh::unmark;
use crate::family_saml::{first, Saml};

const ENCRYPTION: &str = "samlEncryptionCertificate";

/// The application register, inside the act a document is consumed in.
struct Entries<'a>(&'a Saml);

fn not_written(code: ErrorCode, why: String) -> NotWritten {
    NotWritten {
        code: Some(code),
        errors: vec![why],
    }
}

impl Registry for Entries<'_> {
    fn application(&self, identifier: &str) -> Option<Application> {
        let held = self.0.apps().load(identifier);
        if !held.known {
            return None;
        }
        let fields = &held.record.fields;
        Some(Application {
            identifier: held.record.identifier.clone(),
            protocols: values_of(fields.get("appAllowedProtocol")),
            realms: values_of(fields.get("wsfedRealm")),
            metadata_signing_certificate: first(
                fields,
                "samlSpMetadataSigningCertificate",
            ),
        })
    }

    // `applications.consumeWsFedMetadataFields()`.
    fn write(
        &self,
        name: &str,
        certificate: &str,
        reply_url: &str,
        actor: &str,
        how: &str,
    ) -> Result<ReplyState, NotWritten> {
        let apps = self.0.apps();
        let mut held = apps.load(name);
        if !held.known {
            return Err(not_written(
                codes::STS_REG_0021,
                format!(
                    "There is no application called \"{name}\" in this \
                     registry."
                ),
            ));
        }
        let mut changed: Vec<&str> = Vec::new();
        if !certificate.is_empty() {
            let pem = sts_saml::sp_signature::pem_of(
                &sts_saml::assertion::strip_pem(certificate),
            );
            let problem = self.0.deps().trust.door.registration_problem(
                "encryption-recipient",
                &sts_trust::material::Cert::from(pem.as_str()),
                &sts_trust::checks::Ask::default(),
            );
            if let Some(problem) = problem {
                return Err(not_written(
                    problem.code,
                    format!(
                        "The metadata's encryption certificate is refused: \
                         {}. Nothing on the entry was changed.",
                        problem.why
                    ),
                ));
            }
            let fields = &mut held.record.fields;
            if first(fields, ENCRYPTION) != certificate {
                fields.insert(ENCRYPTION.to_string(), json!(certificate));
                changed.push(ENCRYPTION);
            }
        }
        let fields = &mut held.record.fields;
        let addresses = values_of(fields.get(REPLY_ATTRIBUTE));
        let state = if reply_url.is_empty() {
            ReplyState::None
        } else if addresses.iter().any(|one| one == reply_url) {
            ReplyState::Present
        } else if !addresses.is_empty() {
            ReplyState::Kept
        } else {
            fields.insert(REPLY_ATTRIBUTE.to_string(), json!([reply_url]));
            unmark(fields, REPLY_ATTRIBUTE, reply_url);
            changed.push(REPLY_ATTRIBUTE);
            ReplyState::Added
        };
        if changed.is_empty() {
            return Ok(state);
        }
        if held.record.last_at == 0 {
            held.record.last_at = now_ms();
        }
        if !apps.save(&mut held.record, &How::actor(actor)) {
            return Err(not_written(
                codes::STS_REG_0162,
                "The application entry would not take the consumed metadata."
                    .to_string(),
            ));
        }
        self.0.audit(json!({
            "action": "application.update",
            "actor": actor,
            "protocol": PROTOCOL,
            "channel": "internal",
            "target": name,
            "summary": format!(
                "Application \"{name}\": its WS-Federation relying party \
                 metadata was consumed ({how})"
            ),
            "detail": {
                "identifier": name,
                "attributes": changed,
                "mode": "consume-wsfed-metadata",
            },
        }));
        Ok(state)
    }
}

// What `rp_metadata.ts` answers for a document it consumed.
fn answer_of(done: &Consumed) -> Json {
    json!({
        "ok": true,
        "application": done.application,
        "how": "upload",
        "entityId": done.entity_id,
        "signature": done.signature,
        "certificateUse": done.certificate_use,
        "replyUrl": done.reply_url,
        "replyUrlState": done.reply_state.as_str(),
        "skipped": done.skipped,
        "message": done.message(),
    })
}

impl WsFederation {
    // The document read and written in ONE act, over the entry as it is
    // then, so two consumed at once leave one of them whole.
    fn consume(
        &self,
        identifier: &str,
        document: &str,
        actor: &str,
    ) -> Result<Consumed, Refused> {
        let saml = &self.saml;
        let deps = saml.deps();
        let anchors = saml.metadata.realm_anchors().map_err(|why| Refused {
            code: codes::STS_WSFED_0040,
            why: format!("the trust anchors were not read: {why}"),
            sentence: "The trust anchors this document is held to could not \
                       be read, so it was not believed. Nothing on the entry \
                       was changed."
                .to_string(),
        })?;
        let policy = saml.xml_policy();
        let cap = deps.settings.value_of("saml2.spMetadataMaxBytes").as_int();
        let rules = Rules {
            max_bytes: usize::try_from(cap).unwrap_or(0),
            realm_anchors: &anchors,
            policy: &policy,
            now_ms: now_ms(),
        };
        saml.shared.door.act_in_turn(
            |_| {
                rp_metadata::upload(
                    identifier,
                    document,
                    actor,
                    &rules,
                    &Entries(saml),
                )
            },
            || Refused {
                code: codes::STS_WSFED_0042,
                why: "the directory never held still".to_string(),
                sentence: "The application entry was being changed by \
                           somebody else. Try again."
                    .to_string(),
            },
        )
    }

    fn uploaded(&self, asked: &Asked<'_>) -> Marked {
        let refuse = |why: String| no(codes::STS_ADMIN_1134, why);
        if asked.action != "upload-metadata" {
            return refuse(format!(
                "Unknown action \"{}\". The one is: upload-metadata.",
                asked.action
            ));
        }
        let body = asked.body;
        let identifier = said(body, "rp").trim().to_string();
        if identifier.is_empty() {
            return refuse(
                "Name the relying party by its application identifier (its \
                 wtrealm), in `rp`."
                    .to_string(),
            );
        }
        let document = match body["document"].as_str().unwrap_or("") {
            "" => body["file"]["text"].as_str().unwrap_or(""),
            given => given,
        };
        if document.trim().is_empty() {
            return refuse(
                "Send the metadata document in `document`.".to_string(),
            );
        }
        let actor = asked.caller.map(|c| c.name.clone()).unwrap_or_default();
        match self.consume(&identifier, document, &actor) {
            Ok(done) => Marked {
                answer: answer_of(&done),
                code: None,
            },
            Err(refused) => {
                self.saml.deps().audit.failure(
                    refused.code.as_str(),
                    &json!({
                        "protocol": PROTOCOL,
                        "channel": "internal",
                        "target": identifier,
                        "summary": refused.summary(&identifier),
                        "outcome": "refused",
                    }),
                );
                no(refused.code, refused.sentence)
            }
        }
    }

    /// What `/admin-api/wsfed`'s one act answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.action.is_empty() {
            return None;
        }
        tokio::task::block_in_place(|| {
            self.saml.shared.door.refresh();
            Some(acted(self.uploaded(asked), codes::STS_ADMIN_1134))
        })
    }
}
