// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /admin-api/pki/export` (`common/pki_authoring.ts`'s
//! `exportKeys()`): the key pair of a stored object, or the one in the
//! form's boxes, as files. The one way a kept private key leaves the store
//! as a file, and an Admin Write act for it.

use std::collections::HashSet;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::authority::catalog;
use sts_pki::key_export::{export, Export, FORMATS};

use super::acts::{as_pem, flag, no, Refused};
use super::{draft_from, text_of, word, Workbench};

/// `TIER_IDS`, from the top.
const TIERS: [&str; 3] = ["root", "intermediate", "issuing"];

/// `fileBaseFor()`: the subject's common name, or the algorithm, with
/// nothing in it that a file system would argue with.
fn file_base(from: &str) -> String {
    let name = match from.split_once("CN=") {
        Some((_, rest)) => rest.split(',').next().unwrap_or(rest),
        None => from,
    };
    let name = match name.trim() {
        "" => "key-pair",
        name => name,
    };
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || "._-".contains(c) {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(60);
    out
}

impl Workbench<'_> {
    /// `chainFor()`: the certificates above an object, nearest first.
    fn chain_above(&self, object: &Json) -> Vec<String> {
        let chain = self.authority.raw_chain_for(&self.realm);
        let mut out = Vec::new();
        let mut seen = HashSet::from([word(object.get("id"))]);
        let mut next = word(object.get("issuerId"));
        while !next.is_empty() && out.len() < 16 {
            if !seen.insert(next.clone()) {
                tracing::warn!(
                    "{}pki_authoring: the chain above \"{}\" loops back on \
                     itself, so the walk stopped there. An issuer id was \
                     edited into a cycle.",
                    tag(codes::STS_PKI_0097),
                    word(object.get("subject"))
                );
                break;
            }
            let (held, above) = match next.strip_prefix("tier:") {
                Some(tier) => {
                    let at = TIERS.iter().position(|one| *one == tier);
                    let above = at.and_then(|at| at.checked_sub(1));
                    let held = chain
                        .iter()
                        .flatten()
                        .find(|one| word(one.get("tier")) == tier)
                        .cloned();
                    let above = above.map(|at| format!("tier:{}", TIERS[at]));
                    (held, above.unwrap_or_default())
                }
                None => {
                    let held = self.authority.object_for(&self.realm, &next);
                    let above =
                        held.as_ref().map(|one| word(one.get("issuerId")));
                    (held, above.unwrap_or_default())
                }
            };
            let Some(held) = held else { break };
            out.push(word(held.get("certificatePem")));
            next = above;
        }
        out
    }

    /// The files and the sentence, as the answer carries them.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn export(
        &self,
        body: &Map<String, Json>,
        id: &str,
    ) -> Result<Json, Refused> {
        let draft = draft_from(body);
        let mut format = text_of(&draft, "pki_ks_format");
        if format.is_empty() {
            format = "pem".into();
        }
        if !FORMATS.contains(&format.as_str()) {
            return Err(no(
                codes::STS_PKI_0098,
                format!(
                    "\"{format}\" is not a keystore format. They are {}.",
                    FORMATS.join(", ")
                ),
            ));
        }
        let object = match id {
            "" => None,
            id => Some(self.authority.object_for(&self.realm, id).ok_or_else(
                || {
                    no(
                        codes::STS_PKI_0029,
                        format!(
                            "There is no object \"{id}\" in this realm's \
                                 store."
                        ),
                    )
                },
            )?),
        };
        let of = |name: &str| {
            word(object.as_ref().and_then(|object| object.get(name)))
        };
        let mut key_alg = match object {
            Some(_) => of("keyAlg"),
            None => text_of(&draft, "pki_key_alg"),
        };
        if key_alg.is_empty() && object.is_none() {
            key_alg = self
                .settings
                .value_of("pki.keyAlgorithm")
                .as_str()
                .to_string();
        }
        let desc = catalog::key_alg(&key_alg).ok_or_else(|| {
            no(
                codes::STS_PKI_0002,
                format!(
                    "\"{key_alg}\" is not a key algorithm this service knows, \
                     so its key pair cannot be written out."
                ),
            )
        })?;
        let (private, public) = match object {
            Some(_) => (of("privateKeyPem"), of("publicKeyPem")),
            None => (
                word(draft.get("pki_private_key")),
                word(draft.get("pki_public_key")),
            ),
        };
        if private.trim().is_empty() || public.trim().is_empty() {
            return Err(no(
                codes::STS_PKI_0099,
                "There is no key pair to export. Generate one, or select an \
                 object in the store below.",
            ));
        }
        let mut certificates = Vec::new();
        if let Some(object) = &object {
            certificates.push(of("certificatePem"));
            if flag(&draft, "pki_ks_include_chain") {
                certificates.extend(self.chain_above(object));
            }
        }
        let subject = of("subject");
        let refused = |why: String| no(codes::STS_PKI_0100, why);
        let private = as_pem(&private, true).map_err(refused)?;
        let public = as_pem(&public, false).map_err(refused)?;
        let written = export(&Export {
            format: &format,
            private_pem: &private,
            public_pem: &public,
            password: &word(draft.get("pki_ks_password")),
            base_name: &file_base(match object {
                Some(_) => &subject,
                None => &desc.label,
            }),
            friendly_name: match object {
                Some(_) => &subject,
                None => "sts key pair",
            },
            certificates: &certificates,
            ..Export::default()
        })
        .map_err(refused)?;
        let files: Vec<Json> =
            written.files.iter().map(|file| file.described()).collect();
        Ok(json!({ "ok": true, "why": written.status, "files": files }))
    }
}

#[cfg(test)]
mod tests {
    use super::file_base;

    #[test]
    fn a_file_is_named_after_the_certificate() {
        assert_eq!(file_base("CN=A Root, O=a test"), "A-Root");
        assert_eq!(file_base("RSA 2048"), "RSA-2048");
        assert_eq!(file_base("CN=, O=a test"), "key-pair");
        assert_eq!(file_base("CN=../../etc"), "..-..-etc");
    }
}
