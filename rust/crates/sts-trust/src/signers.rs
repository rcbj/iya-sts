// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's signer truststore (`signer_truststore.ts`): the authorities it
//! accepts as issuers of what other parties sign, `ou=signerTrustAnchors`,
//! with `pki.signerTrustAnchorsFile` beneath the default realm's.
//!
//! A row is an `anchor` (self-signed), an `intermediate` that chains to one
//! held, or an `accepted` server certificate, which is trusted by itself
//! and for the outbound dials alone.

use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm::DEFAULT_ID;
use sts_pki::fields::{
    certificate_facts, certificate_field_problem, FieldOptions,
};
use sts_pki::path::anchors::{anchor_problem, AnchorOptions, CertificateInput};

use crate::material::{
    blocks_of, der_of_pem, entry_of_pem, facts_of_pem, fingerprint_of,
    self_issued_pem, typed_fingerprint,
};
use crate::ports::{Clock, SignerDirectory, SignerRow};
use crate::rules::Rules;
use crate::{locked, Fault};

/// `CommonProperties.MAX_ANCHORS` and `MAX_INTERMEDIATES`.
pub const MAX_ANCHORS: usize = 32;
pub const MAX_INTERMEDIATES: usize = 64;

/// The DERs a store answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    pub anchors: Vec<Vec<u8>>,
    pub intermediates: Vec<Vec<u8>>,
}

/// A row as the console draws it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerAnchor {
    pub fingerprint256: String,
    pub pem: String,
    pub kind: String,
    pub purposes: Vec<String>,
    pub source: String,
    pub added_by: String,
    pub added_at: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    /// Why it would not be admitted today.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unadmittable: Option<String>,
}

/// A certificate that was not added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rejected {
    pub subject: String,
    #[serde(serialize_with = "code_text")]
    pub code: ErrorCode,
    pub why: String,
}

fn code_text<S: serde::Serializer>(
    code: &ErrorCode,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(code.as_str())
}

/// What an addition did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Added<T> {
    pub added: Vec<T>,
    pub duplicates: usize,
    pub refused: Vec<Rejected>,
}

impl<T> Default for Added<T> {
    fn default() -> Added<T> {
        Added {
            added: Vec::new(),
            duplicates: 0,
            refused: Vec::new(),
        }
    }
}

/// `add()`'s options.
#[derive(Debug, Clone, Default)]
pub struct AddOptions {
    /// `anchor`, `intermediate`, `accepted`, or empty to be told by the
    /// certificate.
    pub kind: String,
    pub purposes: Vec<String>,
    pub added_by: String,
}

/// `limits()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub file: String,
    pub loaded_from_file: usize,
    pub max_anchors: usize,
    pub max_intermediates: usize,
    pub installed: bool,
}

/// `pki.signerTrustAnchorsFile` names a file that cannot be used, and the
/// service does not start (`STS-PKI-0237`): running without the operator's
/// anchors would refuse what they meant to accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatalFile(pub String);

#[derive(Default)]
struct FromFile {
    name: String,
    rows: Vec<SignerRow>,
}

/// The store.
pub struct SignerTruststore {
    rules: Arc<Rules>,
    clock: Arc<dyn Clock>,
    directory: Option<Arc<dyn SignerDirectory>>,
    file: RwLock<FromFile>,
    /// One act at a time: whether an intermediate is admitted, and whether
    /// there is room, are read and then written.
    acts: Mutex<()>,
}

enum Seen {
    Refused(ErrorCode, String),
    Admitted { kind: String, fingerprint: String },
}

impl SignerTruststore {
    // Hot path: a constructor.
    pub fn new(
        rules: Arc<Rules>,
        clock: Arc<dyn Clock>,
        directory: Option<Arc<dyn SignerDirectory>>,
    ) -> SignerTruststore {
        SignerTruststore {
            rules,
            clock,
            directory,
            file: RwLock::new(FromFile::default()),
            acts: Mutex::new(()),
        }
    }

    fn file_rows(&self) -> Vec<SignerRow> {
        self.file
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rows
            .clone()
    }

    fn rows_of(&self, realm: &str) -> Result<Vec<SignerRow>, Fault> {
        let mut stored = match &self.directory {
            Some(d) => d.list(realm)?,
            None => Vec::new(),
        };
        for row in &mut stored {
            if row.source.is_empty() {
                row.source = "runtime".to_string();
            }
        }
        if realm != DEFAULT_ID {
            return Ok(stored);
        }
        let mut rows: Vec<SignerRow> = self
            .file_rows()
            .into_iter()
            .filter(|f| !stored.iter().any(|r| r.fingerprint == f.fingerprint))
            .collect();
        rows.append(&mut stored);
        Ok(rows)
    }

    fn describe(&self, row: &SignerRow) -> SignerAnchor {
        let mut out = SignerAnchor {
            fingerprint256: row.fingerprint.clone(),
            pem: row.pem.clone(),
            kind: row.kind.clone(),
            purposes: row.purposes.clone(),
            source: row.source.clone(),
            added_by: row.added_by.clone(),
            added_at: row.added_at.clone(),
            ..SignerAnchor::default()
        };
        let Some(entry) = entry_of_pem(&row.pem) else {
            out.unadmittable =
                Some("this is not an X.509 certificate".to_string());
            return out;
        };
        let Ok(facts) = certificate_facts(&entry.der) else {
            out.unadmittable =
                Some("this is not an X.509 certificate".to_string());
            return out;
        };
        out.subject = facts.subject;
        out.issuer = facts.issuer;
        out.not_before = facts.not_before;
        out.not_after = facts.not_after;
        let asked = if row.kind == "accepted" {
            self.leaf_fields()
        } else {
            FieldOptions {
                role: Some(row.kind.clone()),
                key_usage: vec!["keyCertSign".to_string()],
                now_ms: Some(self.clock.now_ms()),
                ..FieldOptions::default()
            }
        };
        out.unadmittable = match certificate_field_problem(&entry.der, &asked) {
            Ok(problem) => problem.map(|p| p.why),
            Err(e) => {
                tracing::debug!("a signer truststore entry: {}", e);
                Some("this is not an X.509 certificate".to_string())
            }
        };
        out
    }

    fn leaf_fields(&self) -> FieldOptions {
        FieldOptions {
            role: Some("leaf".to_string()),
            now_ms: Some(self.clock.now_ms()),
            ..FieldOptions::default()
        }
    }

    /// `list()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list(
        &self,
        realm: Option<&str>,
    ) -> Result<Vec<SignerAnchor>, Fault> {
        Ok(self
            .rows_of(&self.rules.realm_id(realm))?
            .iter()
            .map(|row| self.describe(row))
            .collect())
    }

    /// `anchorsFor()`: what a purpose may build a path through. Never the
    /// `accepted` rows, which vouch for themselves alone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn anchors_for(
        &self,
        realm: Option<&str>,
        purpose: &str,
    ) -> Result<Held, Fault> {
        let mut out = Held::default();
        for row in self.rows_of(&self.rules.realm_id(realm))? {
            if row.kind == "accepted" || !serves(&row, purpose) {
                continue;
            }
            let Some(der) = der_of_pem(&row.pem) else {
                continue;
            };
            if row.kind == "anchor" {
                out.anchors.push(der);
            } else {
                out.intermediates.push(der);
            }
        }
        Ok(out)
    }

    /// `accepted()`: whether this very certificate was accepted by name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn accepted(
        &self,
        realm: Option<&str>,
        der: &[u8],
    ) -> Result<bool, Fault> {
        let wanted = fingerprint_of(der);
        Ok(self
            .rows_of(&self.rules.realm_id(realm))?
            .iter()
            .any(|row| row.kind == "accepted" && row.fingerprint == wanted))
    }

    /// `pemsFor()`: every row's PEM for a purpose, for a TLS client.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pems_for(
        &self,
        realm: Option<&str>,
        purpose: &str,
    ) -> Result<Vec<String>, Fault> {
        Ok(self
            .rows_of(&self.rules.realm_id(realm))?
            .into_iter()
            .filter(|row| serves(row, purpose))
            .map(|row| row.pem)
            .collect())
    }

    fn admit(&self, pem: &str, held: &[SignerRow], kind: &str) -> Seen {
        let not_x509 = || {
            Seen::Refused(
                codes::STS_PKI_0238,
                "this is not an X.509 certificate".to_string(),
            )
        };
        let Some(entry) = entry_of_pem(pem) else {
            return not_x509();
        };
        let fingerprint = fingerprint_of(&entry.der);
        if kind == "accepted" {
            let Ok(facts) = certificate_facts(&entry.der) else {
                return not_x509();
            };
            if facts.ca {
                return Seen::Refused(
                    codes::STS_PKI_0267,
                    format!(
                        "\"{}\" is a certificate authority: it is added as an anchor, since accepting it by name would trust everything it signs",
                        facts.subject
                    ),
                );
            }
            return match certificate_field_problem(
                &entry.der,
                &self.leaf_fields(),
            ) {
                Ok(Some(wrong)) => Seen::Refused(wrong.code, wrong.why),
                Ok(None) => Seen::Admitted {
                    kind: "accepted".to_string(),
                    fingerprint,
                },
                Err(e) => {
                    tracing::debug!("a signer truststore entry: {}", e);
                    not_x509()
                }
            };
        }
        let problem = anchor_problem(
            CertificateInput::Der(&entry.der),
            &AnchorOptions {
                role: (!kind.is_empty()).then_some(kind),
                held_anchors: held
                    .iter()
                    .filter(|row| row.kind == "anchor")
                    .map(|row| CertificateInput::Pem(&row.pem))
                    .collect(),
                held_intermediates: held
                    .iter()
                    .filter(|row| row.kind == "intermediate")
                    .filter_map(|row| der_of_pem(&row.pem))
                    .collect(),
                now_ms: Some(self.clock.now_ms()),
            },
        );
        if let Some(problem) = problem {
            return Seen::Refused(problem.code, problem.why);
        }
        let kind = if !kind.is_empty() {
            kind
        } else if self_issued_pem(pem) {
            "anchor"
        } else {
            "intermediate"
        };
        Seen::Admitted {
            kind: kind.to_string(),
            fingerprint,
        }
    }

    /// `add()`: every certificate in a text, the self-signed first so an
    /// intermediate finds the anchor it came with.
    #[tracing::instrument(level = "debug", skip(self, text))]
    pub fn add(
        &self,
        realm: Option<&str>,
        text: &str,
        opts: &AddOptions,
    ) -> Result<Added<SignerAnchor>, Fault> {
        let id = self.rules.realm_id(realm);
        let mut out = Added::default();
        let Some(directory) = &self.directory else {
            out.refused.push(Rejected {
                subject: String::new(),
                code: codes::STS_PKI_0235,
                why: "the directory is not installed in this process"
                    .to_string(),
            });
            return Ok(out);
        };
        let _one_at_a_time = locked(&self.acts);
        let blocks = ordered_blocks(text);
        if blocks.is_empty() {
            out.refused.push(Rejected {
                subject: String::new(),
                code: codes::STS_PKI_0238,
                why: "no PEM certificate was given".to_string(),
            });
        }
        for pem in blocks {
            let held = self.rows_of(&id)?;
            let (kind, fingerprint) = match self.admit(&pem, &held, &opts.kind)
            {
                Seen::Refused(code, why) => {
                    out.refused.push(rejected(&pem, code, why));
                    continue;
                }
                Seen::Admitted { kind, fingerprint } => (kind, fingerprint),
            };
            if held.iter().any(|row| row.fingerprint == fingerprint) {
                out.duplicates += 1;
                continue;
            }
            let same = held.iter().filter(|row| row.kind == kind).count();
            let cap = if kind == "intermediate" {
                MAX_INTERMEDIATES
            } else {
                MAX_ANCHORS
            };
            if same >= cap {
                out.refused.push(rejected(
                    &pem,
                    codes::STS_PKI_0236,
                    format!(
                        "this realm already holds {} signer truststore {}s",
                        cap, kind
                    ),
                ));
                continue;
            }
            let row = SignerRow {
                fingerprint,
                purposes: if kind == "accepted" {
                    vec!["tls-server-outbound".to_string()]
                } else {
                    opts.purposes.clone()
                },
                pem,
                kind,
                added_by: opts.added_by.clone(),
                added_at: String::new(),
                source: "runtime".to_string(),
            };
            if !directory.put(&id, &row)? {
                out.refused.push(rejected(
                    &row.pem,
                    codes::STS_PKI_0236,
                    "the directory is full".to_string(),
                ));
                continue;
            }
            out.added.push(self.describe(&row));
        }
        Ok(out)
    }

    /// `remove()`: `Err` inside is why nothing was removed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(
        &self,
        realm: Option<&str>,
        fingerprint: &str,
    ) -> Result<Result<(), String>, Fault> {
        let id = self.rules.realm_id(realm);
        let wanted = typed_fingerprint(fingerprint);
        let _one_at_a_time = locked(&self.acts);
        let row = self
            .rows_of(&id)?
            .into_iter()
            .find(|one| one.fingerprint == wanted);
        let Some(row) = row else {
            return Ok(Err("this realm holds no signer truststore entry with that fingerprint".to_string()));
        };
        if row.source == "file" {
            return Ok(Err("that entry comes from pki.signerTrustAnchorsFile; take it out of the file and restart".to_string()));
        }
        let removed = match &self.directory {
            Some(d) => d.remove(&id, &wanted)?,
            None => false,
        };
        Ok(if removed {
            Ok(())
        } else {
            Err("the directory did not hold that entry".to_string())
        })
    }

    /// `loadFile()`: `pki.signerTrustAnchorsFile`, once at startup. A
    /// certificate in it that is not admitted is left out and logged; a
    /// file that gives none is fatal, and the caller exits.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn load_file(
        &self,
        read: impl FnOnce(&str) -> Result<String, String>,
    ) -> Result<usize, FatalFile> {
        let setting = "pki.signerTrustAnchorsFile";
        let name = self.rules.setting(DEFAULT_ID, setting).as_str().to_string();
        let mut rows: Vec<SignerRow> = Vec::new();
        if !name.is_empty() {
            let text = read(&name).map_err(|e| {
                FatalFile(format!(
                    "{} names \"{}\", which could not be read: {}",
                    setting, name, e
                ))
            })?;
            let blocks = ordered_blocks(&text);
            if blocks.is_empty() {
                return Err(FatalFile(format!(
                    "{} names \"{}\", which holds no certificate.",
                    setting, name
                )));
            }
            for pem in blocks {
                match self.admit(&pem, &rows, "") {
                    Seen::Refused(code, why) => tracing::error!(
                        "{}{}: left out: {}",
                        tag(code),
                        setting,
                        why
                    ),
                    Seen::Admitted { kind, fingerprint } => {
                        rows.push(SignerRow {
                            fingerprint,
                            pem,
                            kind,
                            source: "file".to_string(),
                            ..SignerRow::default()
                        });
                    }
                }
            }
        }
        let count = rows.len();
        let mut held = self
            .file
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = FromFile { name, rows };
        Ok(count)
    }

    /// `limits()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn limits(&self) -> Limits {
        let file = self
            .file
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Limits {
            file: file.name.clone(),
            loaded_from_file: file.rows.len(),
            max_anchors: MAX_ANCHORS,
            max_intermediates: MAX_INTERMEDIATES,
            installed: self.directory.is_some(),
        }
    }
}

fn serves(row: &SignerRow, purpose: &str) -> bool {
    purpose.is_empty()
        || row.purposes.is_empty()
        || row.purposes.iter().any(|one| one == purpose)
}

/// A refusal with the subject it is about, where it can be read.
// Hot path: asked of every certificate, and no span.
pub(crate) fn rejected(pem: &str, code: ErrorCode, why: String) -> Rejected {
    Rejected {
        subject: facts_of_pem(pem).map(|f| f.subject).unwrap_or_default(),
        code,
        why,
    }
}

/// A text's certificates, the self-signed first, each in its own order.
// Hot path: asked of every certificate, and no span.
pub(crate) fn ordered_blocks(text: &str) -> Vec<String> {
    let mut blocks = blocks_of(text);
    blocks.sort_by_key(|pem| !self_issued_pem(pem));
    blocks
}
