// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN APPLICATION'S WS-TRUST DECRYPTION KEY PAIR on `/admin-api`
//! (`ws-trust/ws_decryption_key.ts`): one issued by the realm's authority,
//! one uploaded, and one taken off. `sts_ws_trust::decryption_key` decides;
//! this writes the entry, and says what the entry holds now. No answer
//! carries the private key.

use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_crypto::jws_alg::Hash;
use sts_crypto::wss_keys::wss_thumbprint_sha1;
use sts_directory::EntryExt as _;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_pki::authority::signing_key::{EncryptionHolder, SigningKeySpec};
use sts_pki::listener::split_pem_certificates;
use sts_pki::path::entry::name_lines;
use sts_pki::x509::keys::pem_to_der;
use sts_pki::x509::read::Certificate;
use sts_registers::applications::write::How;
use sts_registers::applications::{ApplicationRegistry, Marked};
use sts_ws_trust::decryption_key::{
    common_name_for, Actor, CertificateFacts, Desk, IssueRequest, IssuedPair,
    KeyAudit, KeyEvent, KeyIssuer, KeyRegistry, KeySource, NewKeyPair,
    NotWritten, Refused, DEFAULT_KEY_ALG,
};

use super::WsTrust;
use crate::admin_api::LiveDir;
use crate::family_saml::admin::{acted, no, said};
use crate::family_saml::{first, Fields};

const CERTIFICATE: &str = "wstrustDecryptionCertificate";
const CHAIN: &str = "wstrustDecryptionCertificateChain";
const PRIVATE_KEY: &str = "wstrustDecryptionPrivateKey";
const SOURCE: &str = "wstrustDecryptionKeySource";

/// `pki.APPLICATION_ENCRYPTION_KEY_ALGS`: what an issue would make.
const KEY_ALGS: [&str; 9] = [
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

/// The registry and the audit log an act is done through.
struct Entries<'a>(&'a WsTrust);

fn refusal(made: Marked) -> NotWritten {
    let errors = made.answer["errors"].as_array().into_iter().flatten();
    NotWritten::Refused {
        code: made.code.unwrap_or(codes::STS_REG_0372),
        errors: errors.filter_map(Json::as_str).map(String::from).collect(),
    }
}

impl Entries<'_> {
    // `setWstrustDecryptionKey()`, once. `None` is what clears.
    fn set(
        &self,
        application: &str,
        pair: Option<&NewKeyPair>,
        actor: &str,
    ) -> Marked {
        let apps = self.0.apps();
        let mut loaded = apps.load(application);
        if !loaded.known {
            return no(
                codes::STS_REG_0370,
                format!(
                    "There is no application called \"{application}\" in \
                     this realm."
                ),
            );
        }
        let fields = &mut loaded.record.fields;
        let held = !first(fields, CERTIFICATE).is_empty()
            || !first(fields, PRIVATE_KEY).is_empty();
        for name in [CERTIFICATE, CHAIN, PRIVATE_KEY, SOURCE] {
            fields.remove(name);
        }
        let changed = json!({ "ok": true, "changed": held || pair.is_some() });
        if let Some(pair) = pair {
            let key = &pair.private_key_pem;
            let Some(sealed) = apps.seal_field_value(PRIVATE_KEY, key) else {
                return no(
                    codes::STS_REG_0371,
                    "The private key could not be sealed under the \
                     key-encryption key, and a private key is never written \
                     in the clear where keys persist.",
                );
            };
            for (name, value) in [
                (CERTIFICATE, pair.certificate_pem.as_str()),
                (CHAIN, pair.chain_pem.as_str()),
                (PRIVATE_KEY, sealed.as_str()),
                (SOURCE, pair.source.as_str()),
            ] {
                if !value.is_empty() {
                    fields.insert(name.to_string(), json!(value));
                }
            }
        } else if !held {
            return Marked {
                answer: changed,
                code: None,
            };
        }
        if !apps.save(&mut loaded.record, &How::actor(actor)) {
            return no(
                codes::STS_REG_0372,
                format!(
                    "The directory would not write the WS-Trust decryption \
                     key pair on \"{application}\"."
                ),
            );
        }
        Marked {
            answer: changed,
            code: None,
        }
    }

    // Another application a handle of the certificate names already.
    fn held_elsewhere(
        &self,
        application: &str,
        handles: &[String],
    ) -> Option<String> {
        let door = &self.0.shared.door;
        door.dir().with(|tree| {
            let here = realm::current_id();
            let r = LiveDir::realm_index(tree, &here)?;
            let mut held = handles
                .iter()
                .flat_map(|h| tree.decryption_key_holders(r, h))
                .filter_map(|entry| entry.first("appidentifier"));
            held.find(|id| *id != application).map(String::from)
        })
    }
}

impl KeyRegistry for Entries<'_> {
    fn application(&self, identifier: &str) -> Option<String> {
        let row = self.0.apps().get(identifier)?;
        row["identifier"].as_str().map(String::from)
    }

    fn replace(
        &self,
        application: &str,
        pair: &NewKeyPair,
        handles: &[String],
        actor: &str,
    ) -> Result<(), NotWritten> {
        let holder = Mutex::new(None);
        let made = self.0.saml.change(|| {
            let found = self.held_elsewhere(application, handles);
            let elsewhere = found.is_some();
            if let Ok(mut kept) = holder.lock() {
                *kept = found;
            }
            match elsewhere {
                true => no(codes::STS_ADMIN_0950, ""),
                false => self.set(application, Some(pair), actor),
            }
        });
        if let Ok(Some(other)) = holder.into_inner() {
            return Err(NotWritten::HeldBy(other));
        }
        match made.answer["ok"] == json!(true) {
            true => Ok(()),
            false => Err(refusal(made)),
        }
    }

    fn clear(
        &self,
        application: &str,
        actor: &str,
    ) -> Result<bool, NotWritten> {
        let made = self.0.saml.change(|| self.set(application, None, actor));
        match made.answer["ok"] == json!(true) {
            true => Ok(made.answer["changed"] == json!(true)),
            false => Err(refusal(made)),
        }
    }
}

impl KeyAudit for Entries<'_> {
    fn record(&self, event: KeyEvent) {
        let mut detail = json!({
            "identifier": event.application, "via": event.via,
        });
        if let Some((facts, key_alg)) = event.detail {
            detail["serialHex"] = json!(facts.serial_hex);
            detail["keyAlg"] = json!(key_alg);
            detail["subject"] = json!(facts.subject);
        }
        self.0.saml.audit(json!({
            "action": event.action, "actor": event.actor,
            "protocol": "console", "channel": "internal",
            "target": event.application, "summary": event.summary,
            "detail": detail,
        }));
    }
}

impl KeyIssuer for Entries<'_> {
    fn issue(&self, asked: &IssueRequest) -> Result<IssuedPair, Vec<String>> {
        let Some(authority) = self.0.keys.authority.get() else {
            return Err(vec!["There is no certificate authority here.".into()]);
        };
        let made = authority.issue_encryption_key(
            &realm::current_id(),
            EncryptionHolder::Application,
            &SigningKeySpec {
                identifier: asked.application.clone(),
                common_name: asked.common_name.clone(),
                key_alg: Some(asked.key_alg.clone()),
                days: asked.days.map_or(0, i64::from),
                ..SigningKeySpec::default()
            },
        );
        let key = made.map_err(|refusal| refusal.errors)?;
        Ok(IssuedPair {
            pair: NewKeyPair {
                certificate_pem: key.certificate_pem,
                chain_pem: key.chain_pem.concat(),
                private_key_pem: key.private_key_pem,
                source: KeySource::Issued,
            },
            key_alg: key.key_alg,
            facts: CertificateFacts {
                subject: key.subject,
                serial_hex: key.serial_hex,
            },
            not_after: key.not_after,
        })
    }
}

/// `Math.floor(Number(body.days))`, where it is a number above zero.
fn days_of(body: &Json) -> Option<u32> {
    let days = match &body["days"] {
        Json::String(text) => text.trim().parse::<f64>().ok(),
        given => given.as_f64(),
    };
    days.filter(|days| days.is_finite() && *days >= 1.0)
        .map(|days| days as u32)
}

/// `summary(pem)`.
fn summary(pem: &str) -> Json {
    let read = pem_to_der(pem).map_err(|e| e.to_string()).and_then(|der| {
        let facts = sts_pki::fields::certificate_facts(&der)?;
        let cert = Certificate::from_der(&der).map_err(|e| e.to_string())?;
        Ok((cert, facts, der))
    });
    let (cert, facts, der) = match read {
        Ok(read) => read,
        Err(why) => return json!({ "unreadable": why }),
    };
    let named = |der: &[u8]| name_lines(der).join(", ");
    let (subject, issuer) = (named(&cert.subject_der), named(&cert.issuer_der));
    let at = |t: &DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Millis, true);
    let curve = match facts.curve.as_str() {
        "prime256v1" => "P-256",
        "secp384r1" => "P-384",
        "secp521r1" => "P-521",
        other => other,
    };
    json!({
        "selfSigned": subject == issuer,
        "subject": subject,
        "issuer": issuer,
        "serialHex": facts.serial_hex,
        "notBefore": at(&cert.not_before),
        "notAfter": at(&cert.not_after),
        "expired": cert.not_after < Utc::now(),
        "keyType": facts.key_alg,
        "keyDetail": match (facts.key_bits, curve) {
            (0, "") => String::new(),
            (0, curve) => format!("EC {curve}"),
            (bits, _) => format!("RSA {bits}"),
        },
        "keyUsage": facts.key_usage,
        "thumbprint": URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(&der)),
        "thumbprintSha1": wss_thumbprint_sha1(pem),
    })
}

/// `state(row)`: what an application's entry holds, for its own page and
/// for the answer to an act. Never the private key.
#[tracing::instrument(level = "debug", skip(apps))]
pub(crate) fn state_of(
    apps: &ApplicationRegistry,
    ca_available: bool,
    identifier: &str,
) -> Json {
    let row = apps.get(identifier).unwrap_or(Json::Null);
    // Asked of the entry: a view withholds the private key.
    let fields: Fields = apps.load(identifier).record.fields;
    let certificate = first(&fields, CERTIFICATE);
    let key = first(&fields, PRIVATE_KEY);
    let chain = first(&fields, CHAIN);
    let chain = split_pem_certificates(&chain);
    let declared = row["allowedProtocols"].as_array();
    json!({
        "held": !certificate.is_empty(),
        "wstrustDeclared":
            declared.is_some_and(|p| p.contains(&json!("wstrust"))),
        "source": first(&fields, SOURCE),
        "certificate": match certificate.as_str() {
            "" => Json::Null,
            pem => summary(pem),
        },
        "certificatePem": certificate,
        "chain": chain.iter().map(|p| summary(p)).collect::<Vec<_>>(),
        "privateKeyHeld": !key.is_empty(),
        "sealedAtRest": sts_crypto::secrets::is_encrypted_with_kek(&key),
        // The realm's own CA is made at its first use.
        "caAvailable": ca_available,
        "keyAlgorithms": KEY_ALGS,
        "defaultKeyAlg": DEFAULT_KEY_ALG,
        "commonName": common_name_for(identifier),
        "attributes": {
            "certificate": CERTIFICATE, "chain": CHAIN,
            "privateKey": PRIVATE_KEY, "source": SOURCE,
        },
    })
}

impl WsTrust {
    fn decryption_state(&self, identifier: &str) -> Json {
        let ca = self.keys.authority.get();
        state_of(self.apps(), ca.is_some_and(|ca| ca.has_root()), identifier)
    }

    /// The three acts; `None` for any other.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let body = asked.body;
        let actor = Actor {
            name: asked.caller.map(|c| c.name.clone()).unwrap_or_default(),
            via: "api".to_string(),
        };
        let entries = Entries(self);
        let desk = Desk {
            registry: &entries,
            audit: &entries,
            actor: &actor,
        };
        let application = said(body, "application").trim().to_string();
        tokio::task::block_in_place(|| {
            self.shared.door.refresh();
            let done = match asked.action {
                "issue-wstrust-decryption-key" => desk
                    .issue_request(
                        &application,
                        &said(body, "keyAlg"),
                        days_of(body),
                    )
                    .and_then(|wanted| {
                        desk.record_issued(&wanted, entries.issue(&wanted))
                    }),
                "upload-wstrust-decryption-key" => desk.upload(
                    &application,
                    &said(body, "certificate"),
                    &said(body, "privateKey"),
                    |pem| {
                        let one = summary(pem);
                        let of = |n: &str| said(&one, n);
                        CertificateFacts {
                            subject: of("subject"),
                            serial_hex: of("serialHex"),
                        }
                    },
                    Utc::now(),
                ),
                "remove-wstrust-decryption-key" => desk.remove(&application),
                _ => return None,
            };
            let made = match done {
                Ok(done) => Marked {
                    answer: json!({
                        "ok": true,
                        "message": done.message,
                        "application": done.application,
                        "wstrustDecryption":
                            self.decryption_state(&done.application),
                    }),
                    code: None,
                },
                Err(Refused { code, errors }) => Marked {
                    answer: json!({ "ok": false, "errors": errors }),
                    code: Some(code),
                },
            };
            Some(acted(made, codes::STS_ADMIN_0950))
        })
    }
}
