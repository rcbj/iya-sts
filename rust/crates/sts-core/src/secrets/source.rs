// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ATTRIBUTE SOURCE'S PASSWORD (`secrets.js`'s `readSourceSecret()`): the
//! one secret whose descriptor is a row of a register rather than settings.
//! Whoever may write the row names the provider, the location and the
//! database the value is sent to, which is why a location that is one of the
//! service's own secrets is never read for it as a whole.

use std::path::Path;
use std::time::Instant;

use super::{
    Failure, Secret, Secrets, Spec, Values, CELL_KEK, DATABASE_PASSWORD,
    GLOBAL_DATABASE_PASSWORD, KEK, PREVIOUS_KEK, PROVIDER_IDS, REMOTE,
};
use crate::errors::{codes, ErrorCode};
use crate::settings::js_trim;

/// Where a source says its password is.
#[derive(Clone, Copy, Debug)]
pub struct SourceSecret<'a> {
    pub realm: &'a str,
    pub id: &'a str,
    pub provider: &'a str,
    pub ref_: &'a str,
    pub field: &'a str,
}

/// Why there is no password: the condition's code, and the sentence without
/// it.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceUnread {
    pub code: ErrorCode,
    /// What the provider's own condition is called, where it has a code.
    pub cause: Option<ErrorCode>,
    pub why: String,
}

/// The service's secrets by the settings that locate them, those this
/// runtime does not read yet included.
const OTHERS: &[(&str, &str, &str)] = &[
    (
        "keys.previousCellKekProvider",
        "keys.previousCellKekRef",
        "keys.previousCellKekField",
    ),
    (
        "mail.smtpPasswordProvider",
        "mail.smtpPasswordRef",
        "mail.smtpPasswordField",
    ),
    (
        "mail.dkimKeyProvider",
        "mail.dkimKeyRef",
        "mail.dkimKeyField",
    ),
    (
        "mail.acsConnectionStringProvider",
        "mail.acsConnectionStringRef",
        "mail.acsConnectionStringField",
    ),
    (
        "mail.gmailKeyProvider",
        "mail.gmailKeyRef",
        "mail.gmailKeyField",
    ),
];

/// The field a provider reads where none is named (`vault`'s is `value`).
fn effective(provider: &str, field: String) -> String {
    if field.is_empty() && provider == "vault" {
        return "value".to_string();
    }
    field
}

/// A location in the form two spellings of it share.
fn plain(provider: &str, given: &str) -> String {
    let text = js_trim(given);
    if provider == "file" {
        return match std::fs::canonicalize(Path::new(text)) {
            Ok(real) => real.to_string_lossy().into_owned(),
            Err(e) => {
                tracing::debug!("a secret's file: {}", e);
                text.to_string()
            }
        };
    }
    let lower = text.to_lowercase();
    let named = match provider {
        // An ARN ends `:secret:<name>-<six characters>`.
        "aws" => match lower.split_once(":secret:") {
            Some((_, rest)) => match rest.rsplit_once('-') {
                Some((name, end)) if end.len() == 6 => name.to_string(),
                _ => rest.to_string(),
            },
            None => lower,
        },
        // A version of a secret is the secret.
        "gcp" => match lower.split_once("/versions/") {
            Some((name, _)) => name.to_string(),
            None => lower,
        },
        _ => lower,
    };
    named
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/")
}

impl Secrets {
    /// The fields the service reads its own secrets by at a location, where
    /// it keeps any there: '' for a value read whole.
    // At the building of a source's connections: no span of its own.
    fn fields_of_the_service(
        &self,
        provider: &str,
        location: &str,
    ) -> Vec<String> {
        let wanted = plain(provider, location);
        let own: [&Spec<'static>; 5] = [
            &KEK,
            &PREVIOUS_KEK,
            &DATABASE_PASSWORD,
            &GLOBAL_DATABASE_PASSWORD,
            &CELL_KEK,
        ];
        let mut all: Vec<(String, String, String)> = own
            .iter()
            .flat_map(|spec| {
                let (named, of) = (self.provider_of(spec), self.field_of(spec));
                let (file, _) = self.location_of(spec, |s| s.file);
                let (at, _) = self.location_of(spec, |s| s.ref_);
                [(named.clone(), file, of.clone()), (named, at, of)]
            })
            .collect();
        for (named, at, of) in OTHERS {
            all.push((self.text(named), self.text(at), self.text(of)));
        }
        all.into_iter()
            .filter(|(named, at, _)| {
                // A secret with no provider named is read from a file.
                let named = if named.is_empty() { "file" } else { named };
                named == provider
                    && !at.is_empty()
                    && plain(named, at) == wanted
            })
            .map(|(named, _, of)| effective(&named, of))
            .collect()
    }

    /// `readSourceSecret(source)`: the password as text, trimmed; `None`
    /// where the source needs none.
    ///
    /// A LOCATION THAT IS A SECRET OF THIS SERVICE'S OWN, borrowed from the
    /// key-encryption key by an empty one or named outright, is read for a
    /// FIELD of a JSON object that is not the service's: the value goes to a host
    /// the same row names.
    #[tracing::instrument(level = "debug", skip_all, fields(id = source.id))]
    pub async fn read_source(
        &self,
        source: &SourceSecret<'_>,
    ) -> Result<Option<String>, SourceUnread> {
        let provider = match js_trim(source.provider) {
            "" | "none" => return Ok(None),
            named => named,
        };
        let id = format!("attribute-source:{}:{}", source.realm, source.id);
        let label = format!("the password of attribute source {}", source.id);
        let called =
            |what: &str| format!("attribute source {} {what}", source.id);
        let (by, at, of) = (called("provider"), called("ref"), called("field"));
        let mut spec = Spec {
            id: &id,
            label: &label,
            provider: &by,
            file: &at,
            ref_: &at,
            field: &of,
            default_field: "",
            values: Some(Values {
                provider,
                ref_: source.ref_,
                field: source.field,
                shared: false,
            }),
            fallback: Some(&KEK),
            vault: None,
            region: None,
            token: None,
            kms_capable: false,
        };
        // Borrowed, a file is where the key's FILE setting says.
        let (location, borrowed) = if provider == "file" {
            self.location_of(&spec, |s| s.file)
        } else {
            self.location_of(&spec, |s| s.ref_)
        };
        let taken = self.fields_of_the_service(provider, &location);
        if let Some(values) = &mut spec.values {
            values.shared = borrowed || !taken.is_empty();
        }
        let began = Instant::now();
        let answer = self.read_row(&spec, provider, &taken).await;
        self.record(&spec, provider, began.elapsed(), answer.as_ref().err());
        let value = answer.map_err(|failure| SourceUnread {
            code: codes::STS_ATTR_0006,
            cause: failure.marked.then_some(failure.code),
            why: failure.message,
        })?;
        let text = match &value {
            Secret::Value { bytes, .. } => {
                js_trim(&String::from_utf8_lossy(bytes)).to_string()
            }
            Secret::Remote(_) => String::new(),
        };
        if text.is_empty() {
            return Err(SourceUnread {
                code: codes::STS_ATTR_0007,
                cause: None,
                why: format!("what {provider} read for {label} is empty."),
            });
        }
        Ok(Some(text))
    }

    async fn read_row(
        &self,
        spec: &Spec<'_>,
        provider: &str,
        taken: &[String],
    ) -> Result<Secret, Failure> {
        let shared = spec.values.is_some_and(|v| v.shared);
        if !PROVIDER_IDS.contains(&provider) {
            return Err(Failure::new(
                codes::STS_KEYS_0050,
                format!(
                    "{} is \"{}\", which is not one of: {}.",
                    spec.provider,
                    provider,
                    PROVIDER_IDS.join(", ")
                ),
            ));
        }
        if REMOTE.contains(&provider) {
            return Err(Failure::new(
                codes::STS_KEYS_0101,
                format!(
                    "{} is \"{}\", a key management service that wraps keys \
                     and holds no secret to read; only keys.kekProvider and \
                     keys.previousKekProvider may name it.",
                    spec.provider, provider
                ),
            ));
        }
        let field = effective(provider, self.field_of(spec));
        if shared && (field.is_empty() || taken.contains(&field)) {
            return Err(Failure::new(
                codes::STS_KEYS_0049,
                format!(
                    "{} is read from a place where this service keeps a \
                     secret of its own, and names no field beside it. Store \
                     {{\"password\": \"…\"}} there and name the field, or \
                     point {} at a secret of its own.",
                    spec.label, spec.ref_
                ),
            ));
        }
        match provider {
            "file" => self.read_file(spec),
            "vault" => self.read_vault(spec).await,
            "aws" => self.boxed(self.read_aws(spec)).await,
            "gcp" => self.boxed(self.read_gcp(spec)).await,
            _ => self.boxed(self.read_azure(spec)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_spellings_of_one_place_are_one_place() {
        let same = |provider: &str, a: &str, b: &str| {
            plain(provider, a) == plain(provider, b)
        };
        assert!(same(
            "aws",
            "sts/kek",
            "arn:aws:secretsmanager:eu-west-1:1:secret:sts/kek-AbCdEf"
        ));
        assert!(same(
            "gcp",
            "projects/p/secrets/kek",
            "projects/p/secrets/kek/versions/3"
        ));
        assert!(same("vault", "secret/data/kek", "/secret//data/kek/"));
        assert!(!same("vault", "secret/data/kek", "secret/data/hr"));
    }
}
