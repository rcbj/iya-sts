// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN APPLICATION'S OWN DECRYPTION KEY PAIR (`ws-trust/ws_decryption_key.ts`,
//! #1668): issued from the realm's certificate authority, uploaded, removed,
//! and chosen for a request by the recipient its EncryptedKey names.
//!
//! The registry, the authority and the audit log are [`KeyRegistry`],
//! [`KeyIssuer`] and [`KeyAudit`]. **The private key passes through and is
//! kept nowhere**: no answer, audit row or log line of this module holds it,
//! and [`NewKeyPair`] shows none when it is printed.

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::wss_keys::{
    decryption_key_pair_problem, wss_certificate_handles, PairProblem,
};
use sts_crypto::xmlenc::DecryptionKey;

/// The suffix of an issued certificate's common name.
pub const CN_SUFFIX: &str = "-encrypt";
/// The key type an issue makes when none is asked for.
pub const DEFAULT_KEY_ALG: &str = "rsa-3072";

/// `commonNameFor()`.
#[tracing::instrument(level = "debug")]
pub fn common_name_for(identifier: &str) -> String {
    format!("{identifier}{CN_SUFFIX}")
}

/// An application's private key, opened for one request.
#[derive(Clone)]
pub struct OwnedKey {
    /// The application holding it.
    pub owner: String,
    pub key: Arc<DecryptionKey>,
}

impl fmt::Debug for OwnedKey {
    /// The key is not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedKey")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

/// The keys a request's ciphertext may be opened with.
pub trait DecryptionKeys: Send + Sync {
    /// `forDecryptionKey()`: the application whose decryption certificate a
    /// handle names, through the registry's index. None where two hold it:
    /// the key would then decide whose request it was.
    fn holder_of(&self, handle: &str) -> Option<String>;
    /// `wstrustDecryptionKeyOf()`: its private key, opened; none where it
    /// holds none or the key will not open.
    fn key_of(&self, application: &str) -> Option<Arc<DecryptionKey>>;
    /// The realm's own, the current one first.
    fn realm_keys(&self) -> Vec<Arc<DecryptionKey>>;
}

/// `keyFor()`: the key a request names, among the applications' own. The
/// first handle that names a holder decides, whether or not its key opens.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_for(
    keys: &dyn DecryptionKeys,
    handles: &[String],
) -> Option<OwnedKey> {
    let owner = handles.iter().find_map(|h| keys.holder_of(h))?;
    let key = keys.key_of(&owner)?;
    Some(OwnedKey { owner, key })
}

/// Where a key pair came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    Issued,
    Uploaded,
}

impl KeySource {
    /// `wstrustDecryptionKeySource`'s value.
    // A constant, and a hot path of the registry: no span.
    pub const fn as_str(self) -> &'static str {
        match self {
            KeySource::Issued => "issued",
            KeySource::Uploaded => "uploaded",
        }
    }
}

/// A key pair to write onto an application's entry.
#[derive(Clone, PartialEq, Eq)]
pub struct NewKeyPair {
    pub certificate_pem: String,
    /// The chain above it, PEM after PEM; empty for an uploaded one.
    pub chain_pem: String,
    pub private_key_pem: String,
    pub source: KeySource,
}

impl fmt::Debug for NewKeyPair {
    /// The private key is not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewKeyPair")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Why the registry did not write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotWritten {
    /// Another application holds a certificate one of the handles names.
    HeldBy(String),
    /// Refused with its own code and sentences.
    Refused {
        code: ErrorCode,
        errors: Vec<String>,
    },
}

/// The applications' entries, as these acts need them.
pub trait KeyRegistry: Send + Sync {
    /// An application's identifier as its entry spells it.
    fn application(&self, identifier: &str) -> Option<String>;
    /// `setWstrustDecryptionKey()`: the pair in place of the one held, the
    /// private key sealed where keys persist.
    ///
    /// ONE OPERATION: that no other application holds a certificate
    /// `handles` names is decided with the write, so two uploads of one
    /// certificate at once leave it on one application.
    fn replace(
        &self,
        application: &str,
        pair: &NewKeyPair,
        handles: &[String],
        actor: &str,
    ) -> Result<(), NotWritten>;
    /// Takes the pair off the entry. `Ok(false)` when none was held, decided
    /// with the write.
    fn clear(&self, application: &str, actor: &str)
        -> Result<bool, NotWritten>;
}

/// A certificate, as an answer's sentence names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateFacts {
    pub subject: String,
    pub serial_hex: String,
}

/// What the realm's authority made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedPair {
    pub pair: NewKeyPair,
    pub key_alg: String,
    pub facts: CertificateFacts,
    /// As the certificate says it, for the answer.
    pub not_after: String,
}

/// What an issue asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueRequest {
    pub application: String,
    pub common_name: String,
    /// One of `pki.APPLICATION_ENCRYPTION_KEY_ALGS`; the authority refuses
    /// any other.
    pub key_alg: String,
    /// The authority's own lifetime when `None`.
    pub days: Option<u32>,
}

/// The realm's certificate authority. Its key generation is CPU work (D22):
/// the caller has it done on a crypto thread, before [`record_issued`].
pub trait KeyIssuer: Send + Sync {
    /// `issueEncryptionKeyPair()`, or its sentences.
    fn issue(&self, asked: &IssueRequest) -> Result<IssuedPair, Vec<String>>;
}

/// Who acts, and by which door.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    pub name: String,
    /// `console` when the door names nothing else.
    pub via: String,
}

/// One audit row. It names the certificate and never the private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub action: &'static str,
    pub actor: String,
    pub via: String,
    pub application: String,
    pub summary: String,
    /// The certificate's facts and the key's type; none for a removal.
    pub detail: Option<(CertificateFacts, String)>,
}

/// The audit log.
pub trait KeyAudit: Send + Sync {
    fn record(&self, event: KeyEvent);
}

/// An act that was refused, with its operator's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub errors: Vec<String>,
}

/// An act that was done: the application and the sentence that says so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    pub application: String,
    pub message: String,
}

type Act = Result<Done, Refused>;

fn refused(code: ErrorCode, error: String) -> Refused {
    Refused {
        code,
        errors: vec![error],
    }
}

fn no_application(identifier: &str) -> Refused {
    refused(
        codes::STS_ADMIN_0950,
        format!(
            "There is no application called \"{identifier}\" here, and a \
             decryption key pair creates nothing."
        ),
    )
}

fn not_written(why: NotWritten) -> Refused {
    match why {
        NotWritten::HeldBy(holder) => refused(
            codes::STS_ADMIN_0950,
            format!(
                "The certificate is already the WS-Trust decryption \
                 certificate of \"{holder}\"; one certificate decrypts for \
                 one application."
            ),
        ),
        NotWritten::Refused { code, errors } => Refused { code, errors },
    }
}

/// The parties to an act.
pub struct Desk<'a> {
    pub registry: &'a dyn KeyRegistry,
    pub audit: &'a dyn KeyAudit,
    pub actor: &'a Actor,
}

impl Desk<'_> {
    fn record(
        &self,
        action: &'static str,
        application: &str,
        summary: String,
        detail: Option<(CertificateFacts, String)>,
    ) {
        self.audit.record(KeyEvent {
            action,
            actor: self.actor.name.clone(),
            via: if self.actor.via.is_empty() {
                "console".to_string()
            } else {
                self.actor.via.clone()
            },
            application: application.to_string(),
            summary,
            detail,
        });
    }

    /// The first half of `issue()`: what the authority is asked for.
    /// `key_alg` is [`DEFAULT_KEY_ALG`] when empty.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn issue_request(
        &self,
        identifier: &str,
        key_alg: &str,
        days: Option<u32>,
    ) -> Result<IssueRequest, Refused> {
        let application = self
            .registry
            .application(identifier)
            .ok_or_else(|| no_application(identifier))?;
        let key_alg = crate::xml_format::js_trim(key_alg);
        Ok(IssueRequest {
            common_name: common_name_for(&application),
            application,
            key_alg: if key_alg.is_empty() {
                DEFAULT_KEY_ALG.to_string()
            } else {
                key_alg.to_string()
            },
            days: days.filter(|&d| d > 0),
        })
    }

    /// The second half of `issue()`: what the authority made, written onto
    /// the entry in place of the pair it held.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record_issued(
        &self,
        asked: &IssueRequest,
        made: Result<IssuedPair, Vec<String>>,
    ) -> Act {
        let id = &asked.application;
        let made = made.map_err(|errors| {
            refused(
                codes::STS_ADMIN_0945,
                format!(
                    "No WS-Trust decryption key pair could be issued to \
                     \"{id}\": {}",
                    errors.join(" ")
                ),
            )
        })?;
        let handles = wss_certificate_handles(&made.pair.certificate_pem);
        let (alg, facts) = (&made.key_alg, &made.facts);
        self.registry
            .replace(id, &made.pair, &handles, &self.actor.name)
            .map_err(|why| {
                let refused = not_written(why);
                tracing::error!(
                    "{}ws-trust: a decryption key pair was issued to \
                     \"{id}\" (serial {}) and could not be written; this \
                     service keeps no other copy of its private key.",
                    sts_core::log::tag(refused.code),
                    facts.serial_hex
                );
                refused
            })?;
        self.record(
            "wstrust.decryption-key.issue",
            id,
            format!(
                "A WS-Trust decryption key pair was issued to application \
                 \"{id}\" from the realm's certificate authority"
            ),
            Some((facts.clone(), alg.clone())),
        );
        tracing::info!(
            "ws-trust: application {id} holds a new {alg} decryption key \
             pair, serial {}.",
            facts.serial_hex
        );
        Ok(Done {
            application: id.clone(),
            message: format!(
                "A {alg} WS-Trust decryption key pair was issued to \"{id}\" \
                 from this realm's certificate authority ({}, serial {}, \
                 valid until {}). A request for it is now decrypted with \
                 this key and must be encrypted to its certificate; give the \
                 requester the certificate.",
                facts.subject, facts.serial_hex, made.not_after
            ),
        })
    }

    /// `upload()`: a certificate and private key in place of the pair held,
    /// once they are one pair this service can decrypt with. `describe`
    /// answers the certificate's subject and serial.
    #[tracing::instrument(
        level = "debug",
        skip(self, certificate, private_key, describe)
    )]
    pub fn upload(
        &self,
        identifier: &str,
        certificate: &str,
        private_key: &str,
        describe: impl FnOnce(&str) -> CertificateFacts,
        now: DateTime<Utc>,
    ) -> Act {
        let id = self
            .registry
            .application(identifier)
            .ok_or_else(|| no_application(identifier))?;
        let checked = decryption_key_pair_problem(
            certificate,
            private_key,
            now.timestamp(),
        )
        .map_err(|problem| {
            refused(
                upload_code(problem.problem),
                format!("The key pair was not stored: {}.", problem.why),
            )
        })?;
        let handles = wss_certificate_handles(&checked.certificate_pem);
        let pair = NewKeyPair {
            certificate_pem: checked.certificate_pem,
            chain_pem: String::new(),
            private_key_pem: private_key.to_string(),
            source: KeySource::Uploaded,
        };
        self.registry
            .replace(&id, &pair, &handles, &self.actor.name)
            .map_err(not_written)?;
        let facts = describe(&pair.certificate_pem);
        let message = format!(
            "The {} key pair of \"{}\" is now the WS-Trust decryption key \
             pair of \"{id}\". A request for it is decrypted with this key \
             and must be encrypted to its certificate.",
            checked.key_detail, facts.subject
        );
        self.record(
            "wstrust.decryption-key.upload",
            &id,
            format!(
                "A WS-Trust decryption key pair was uploaded for application \
                 \"{id}\""
            ),
            Some((facts, checked.key_detail)),
        );
        Ok(Done {
            application: id,
            message,
        })
    }

    /// `remove()`: the pair off the entry. Not revocation: an issued
    /// certificate stays valid.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, identifier: &str) -> Act {
        let id = self
            .registry
            .application(identifier)
            .ok_or_else(|| no_application(identifier))?;
        let held = self
            .registry
            .clear(&id, &self.actor.name)
            .map_err(not_written)?;
        if !held {
            return Err(refused(
                codes::STS_ADMIN_0950,
                format!(
                    "\"{id}\" holds no WS-Trust decryption key pair, so there \
                     is nothing to remove."
                ),
            ));
        }
        self.record(
            "wstrust.decryption-key.remove",
            &id,
            format!(
                "The WS-Trust decryption key pair of application \"{id}\" was \
                 removed"
            ),
            None,
        );
        Ok(Done {
            message: format!(
                "The WS-Trust decryption key pair of \"{id}\" was removed. A \
                 request for it is decrypted with the realm's key again. This \
                 is not revocation: an issued certificate stays valid and is \
                 on no revocation list."
            ),
            application: id,
        })
    }
}

fn upload_code(problem: PairProblem) -> ErrorCode {
    match problem {
        PairProblem::Certificate | PairProblem::Key => codes::STS_ADMIN_0946,
        PairProblem::Mismatch => codes::STS_ADMIN_0947,
        PairProblem::Algorithm => codes::STS_ADMIN_0948,
        PairProblem::Usage | PairProblem::Expired => codes::STS_ADMIN_0949,
    }
}
