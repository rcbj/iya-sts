// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_data_model.ts`: what the W3C Verifiable Credentials Data Model (2.0,
//! and 1.1 where the context says so) requires of a credential and of a
//! presentation. It reports every problem rather than the first, and a
//! related resource it does not hold is a warning: it fetches none.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{Map, Value as Json};
use sts_crypto::jws_alg::Hash;

use crate::js::{date_time, many, stringify, text, Zone};
use crate::ports::HeldResources;

/// The VCDM 2.0 context.
pub const V2: &str = "https://www.w3.org/ns/credentials/v2";
/// The VCDM 1.1 context.
pub const V1: &str = "https://www.w3.org/2018/credentials/v1";

/// One rule a document breaks, and the member that breaks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub member: String,
    pub message: String,
}

/// What a check found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub problems: Vec<Problem>,
    pub warnings: Vec<String>,
}

impl Report {
    /// Whether the document broke no rule.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    fn add(&mut self, member: impl Into<String>, message: impl Into<String>) {
        self.problems.push(Problem {
            member: member.into(),
            message: message.into(),
        });
    }
}

/// The version a document's first context makes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1_1,
    V2_0,
}

/// `versionOf()`; `None` for a first context that is neither.
#[tracing::instrument(level = "debug", skip_all)]
pub fn version_of(document: &Json) -> Option<Version> {
    match many(document.get("@context")).first()?.as_str()? {
        V2 => Some(Version::V2_0),
        V1 => Some(Version::V1_1),
        _ => None,
    }
}

/// `isUrl()`: an absolute URL with no white space in it.
#[tracing::instrument(level = "trace", skip_all)]
pub fn is_url(value: Option<&Json>) -> bool {
    value.and_then(Json::as_str).is_some_and(|url| {
        crate::js::is_uri(url) && url::Url::parse(url).is_ok()
    })
}

/// How a credential is to be checked.
#[derive(Debug, Clone, Default)]
struct Asked {
    at_time_ms: Option<i64>,
    /// An EnvelopedVerifiableCredential may stand in its place.
    enveloped: bool,
    /// What comes before each member's name.
    path: String,
}

/// `VcDataModel`.
#[derive(Clone)]
pub struct DataModel {
    resources: Arc<dyn HeldResources>,
}

/// `/^data:[^,]*,/`.
fn is_data_url(value: Option<&Json>) -> bool {
    value
        .and_then(Json::as_str)
        .is_some_and(|id| id.starts_with("data:") && id.contains(','))
}

/// A term or a URL: a string that is not empty.
fn is_term(value: &Json) -> bool {
    value.as_str().is_some_and(|t| !t.is_empty())
}

fn has_type(types: &[&Json], wanted: &str) -> bool {
    types.iter().any(|one| one.as_str() == Some(wanted))
}

/// `[i]` where there is more than one.
fn numbered(count: usize, i: usize) -> String {
    if count > 1 {
        format!("[{}]", i)
    } else {
        String::new()
    }
}

impl DataModel {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(resources: Arc<dyn HeldResources>) -> DataModel {
        DataModel { resources }
    }

    /// `checkCredential()`: `at_time_ms` also asks whether it is valid
    /// then.
    #[tracing::instrument(level = "debug", skip(self, vc))]
    pub fn check_credential(
        &self,
        vc: &Json,
        at_time_ms: Option<i64>,
    ) -> Report {
        let asked = Asked {
            at_time_ms,
            ..Asked::default()
        };
        self.credential(vc, &asked)
    }

    /// `checkCredential(vc, { enveloped: true })`: an
    /// EnvelopedVerifiableCredential is held to an envelope's shape alone.
    #[tracing::instrument(level = "debug", skip(self, vc))]
    pub fn check_enveloped_credential(&self, vc: &Json) -> Report {
        let asked = Asked {
            enveloped: true,
            ..Asked::default()
        };
        self.credential(vc, &asked)
    }

    fn credential(&self, document: &Json, asked: &Asked) -> Report {
        let mut out = Report::default();
        let path = asked.path.as_str();
        let Some(vc) = document.as_object() else {
            let member = if path.is_empty() { "(document)" } else { path };
            out.add(member, "a verifiable credential is a JSON object.");
            return out;
        };
        check_context(vc, path, &mut out);
        const ENVELOPED: &str = "EnvelopedVerifiableCredential";
        if asked.enveloped && has_type(&many(vc.get("type")), ENVELOPED) {
            check_envelope(vc, ENVELOPED, path, &mut out);
            return out;
        }
        let version = version_of(document).unwrap_or(Version::V2_0);
        check_id(vc, path, &mut out);
        check_type(vc, path, "VerifiableCredential", &mut out);
        check_language_values(vc, path, &mut out);
        check_issuer(vc.get("issuer"), path, &mut out);
        check_subjects(vc.get("credentialSubject"), path, &mut out);
        check_validity(vc, version, asked.at_time_ms, &mut out);
        for (property, needs_id) in [
            ("credentialStatus", false),
            ("credentialSchema", true),
            ("refreshService", false),
            ("termsOfUse", false),
            ("evidence", false),
            ("proof", false),
        ] {
            check_typed(vc, property, path, needs_id, &mut out);
        }
        self.check_related(vc, &mut out);
        out
    }

    /// `checkPresentation()`.
    #[tracing::instrument(level = "debug", skip(self, document))]
    pub fn check_presentation(
        &self,
        document: &Json,
        at_time_ms: Option<i64>,
    ) -> Report {
        let mut out = Report::default();
        let Some(vp) = document.as_object() else {
            out.add(
                "(document)",
                "a verifiable presentation is a JSON object.",
            );
            return out;
        };
        check_context(vp, "", &mut out);
        const ENVELOPED: &str = "EnvelopedVerifiablePresentation";
        if has_type(&many(vp.get("type")), ENVELOPED) {
            check_envelope(vp, ENVELOPED, "", &mut out);
            return out;
        }
        check_id(vp, "", &mut out);
        check_type(vp, "", "VerifiablePresentation", &mut out);
        check_language_values(vp, "", &mut out);
        if let Some(holder) = vp.get("holder") {
            let named = if holder.is_object() {
                holder.get("id")
            } else {
                Some(holder)
            };
            if !is_url(named) {
                out.add(
                    "holder",
                    format!(
                        "holder MUST be a URL or an object with an id that \
                         is one; it is {}.",
                        stringify(Some(holder))
                    ),
                );
            }
        }
        let held = many(vp.get("verifiableCredential"));
        for (i, vc) in held.into_iter().enumerate() {
            if !vc.is_object() {
                out.add(
                    format!("verifiableCredential[{}]", i),
                    "a presentation's credentials MUST be objects, never a \
                     string, number or URL.",
                );
                continue;
            }
            let checked = self.credential(
                vc,
                &Asked {
                    at_time_ms,
                    enveloped: true,
                    path: format!("verifiableCredential[{}].", i),
                },
            );
            out.problems.extend(checked.problems);
            out.warnings.extend(checked.warnings);
        }
        check_typed(vp, "proof", "", false, &mut out);
        out
    }

    /// `checkRelatedResources()`.
    fn check_related(&self, vc: &Map<String, Json>, out: &mut Report) {
        let mut seen: Vec<&str> = Vec::new();
        let list = many(vc.get("relatedResource"));
        for (i, one) in list.into_iter().enumerate() {
            let at = format!("relatedResource[{}]", i);
            if !one.is_object() {
                out.add(
                    at,
                    format!(
                        "each relatedResource MUST be an object; this is {}.",
                        stringify(Some(one))
                    ),
                );
                continue;
            }
            let named = one.get("id").filter(|id| is_url(Some(id)));
            let Some(id) = named.and_then(Json::as_str) else {
                out.add(
                    format!("{}.id", at),
                    "a related resource's id is REQUIRED and is one URL.",
                );
                continue;
            };
            if seen.contains(&id) {
                out.add(
                    format!("{}.id", at),
                    format!(
                        "a related resource's id MUST be unique in the list; \
                         {} repeats.",
                        id
                    ),
                );
            }
            seen.push(id);
            let (sri, multibase) =
                (one.get("digestSRI"), one.get("digestMultibase"));
            if sri.is_none() && multibase.is_none() {
                out.add(
                    at,
                    "a related resource MUST have a digestSRI or a \
                     digestMultibase.",
                );
                continue;
            }
            let Some(bytes) = self.resources.bytes(id) else {
                out.warnings.push(format!(
                    "{}: {} is not a resource this service holds, and it \
                     fetches none, so its digest was not checked.",
                    at, id
                ));
                continue;
            };
            if sri.is_some_and(|sri| !sri_matches(&text(Some(sri)), &bytes)) {
                out.add(
                    format!("{}.digestSRI", at),
                    format!("the digestSRI does not match {}.", id),
                );
            }
            if multibase.is_some_and(|m| {
                let digest = Hash::Sha256.digest(&bytes);
                text(Some(m))
                    != format!("u{}", sts_crypto::b64::encode(&digest))
            }) {
                out.add(
                    format!("{}.digestMultibase", at),
                    format!(
                        "the digestMultibase does not match {} (a base64url \
                         SHA-256, \"u\"-prefixed).",
                        id
                    ),
                );
            }
        }
    }
}

/// Whether a Subresource Integrity value is of these bytes.
fn sri_matches(sri: &str, bytes: &[u8]) -> bool {
    let Some((name, digest)) = sri.split_once('-') else {
        return false;
    };
    let hash = match name {
        "sha256" => Hash::Sha256,
        "sha384" => Hash::Sha384,
        "sha512" => Hash::Sha512,
        _ => return false,
    };
    STANDARD.encode(hash.digest(bytes)) == digest
}

fn check_context(doc: &Map<String, Json>, path: &str, out: &mut Report) {
    let member = format!("{}@context", path);
    if !doc.contains_key("@context") {
        out.add(
            member,
            "@context is missing (VCDM 2.0 section 4.3: it MUST be present).",
        );
        return;
    }
    let items = many(doc.get("@context"));
    let first = items.first().copied();
    if !matches!(first.and_then(Json::as_str), Some(V1 | V2)) {
        out.add(
            &member,
            format!(
                "the first item of @context MUST be {} (or {} for a 1.1 \
                 credential); it is {}.",
                V2,
                V1,
                stringify(first)
            ),
        );
    }
    for (i, item) in items.iter().enumerate().skip(1) {
        if !(item.is_object() || is_url(Some(item))) {
            out.add(
                format!("{}[{}]", member, i),
                format!(
                    "every later @context item MUST be a URL or an object; \
                     this is {}.",
                    stringify(Some(item))
                ),
            );
        }
    }
}

fn check_id(node: &Map<String, Json>, path: &str, out: &mut Report) {
    if let Some(id) = node.get("id").filter(|id| !is_url(Some(id))) {
        out.add(
            format!("{}id", path),
            format!("id MUST be a single URL; it is {}.", stringify(Some(id))),
        );
    }
}

fn check_type(
    node: &Map<String, Json>,
    path: &str,
    required: &str,
    out: &mut Report,
) {
    let member = format!("{}type", path);
    let Some(named) = node.get("type") else {
        out.add(
            member,
            "type is missing (VCDM 2.0 section 4.5: it MUST be present).",
        );
        return;
    };
    let types = many(Some(named));
    if types.is_empty() || !types.iter().all(|one| is_term(one)) {
        out.add(
            &member,
            format!(
                "type MUST be one or more terms or URLs; it is {}.",
                stringify(Some(named))
            ),
        );
    }
    if !has_type(&types, required) {
        out.add(
            member,
            format!(
                "type MUST include {}; it is {}.",
                required,
                stringify(Some(named))
            ),
        );
    }
}

fn check_typed(
    doc: &Map<String, Json>,
    property: &str,
    path: &str,
    needs_id: bool,
    out: &mut Report,
) {
    let Some(named) = doc.get(property) else {
        return;
    };
    let values = many(Some(named));
    if values.is_empty() {
        out.add(
            format!("{}{}", path, property),
            format!(
                "{} is an empty list; it MUST name at least one value when \
                 present.",
                property
            ),
        );
    }
    let count = values.len();
    for (i, value) in values.into_iter().enumerate() {
        let at = format!("{}{}{}", path, property, numbered(count, i));
        let Some(value) = value.as_object() else {
            out.add(at, format!("each {} value MUST be an object.", property));
            continue;
        };
        match value.get("type") {
            None => out.add(
                format!("{}.type", at),
                format!("each {} value MUST specify its type.", property),
            ),
            Some(types) => {
                if !many(Some(types)).iter().all(|one| is_term(one)) {
                    out.add(
                        format!("{}.type", at),
                        format!(
                            "a type is a term or a URL; this is {}.",
                            stringify(Some(types))
                        ),
                    );
                }
            }
        }
        if needs_id && !value.contains_key("id") {
            out.add(
                format!("{}.id", at),
                format!("each {} value MUST have an id.", property),
            );
        }
        check_id(value, &format!("{}.", at), out);
    }
}

fn is_language_value(value: &Json) -> bool {
    let Some(map) = value.as_object() else {
        return value.is_string();
    };
    map.get("@value").is_some_and(Json::is_string)
        && map.get("@language").is_none_or(Json::is_string)
        && map
            .get("@direction")
            .is_none_or(|d| matches!(d.as_str(), Some("ltr" | "rtl")))
        && map.keys().all(|k| {
            matches!(k.as_str(), "@value" | "@language" | "@direction")
        })
}

fn check_language_values(
    doc: &Map<String, Json>,
    path: &str,
    out: &mut Report,
) {
    for property in ["name", "description"] {
        for value in many(doc.get(property)) {
            if !is_language_value(value) {
                out.add(
                    format!("{}{}", path, property),
                    format!(
                        "{} MUST be a string or a language value object; it \
                         is {}.",
                        property,
                        stringify(Some(value))
                    ),
                );
            }
        }
    }
}

fn check_issuer(issuer: Option<&Json>, path: &str, out: &mut Report) {
    let member = format!("{}issuer", path);
    let refused = |rule: &str| {
        format!(
            "issuer MUST be a URL or {}; it is {}.",
            rule,
            stringify(issuer)
        )
    };
    match issuer {
        None => out.add(
            member,
            "issuer is missing (VCDM 2.0 section 4.7: it MUST be present).",
        ),
        Some(Json::String(_)) => {
            if !is_url(issuer) {
                out.add(member, refused("an object with an id"));
            }
        }
        Some(Json::Object(map)) if is_url(map.get("id")) => {
            check_language_values(map, &format!("{}.", member), out);
        }
        Some(_) => out.add(member, refused("an object whose id is a URL")),
    }
}

fn check_subjects(subject: Option<&Json>, path: &str, out: &mut Report) {
    let member = format!("{}credentialSubject", path);
    if subject.is_none() {
        out.add(
            member,
            "the credentialSubject is missing (section 4.8: it MUST be \
             present).",
        );
        return;
    }
    let subjects = many(subject);
    if subjects.is_empty() {
        out.add(
            &member,
            "the credentialSubject MUST name one or more subjects.",
        );
    }
    let count = subjects.len();
    for (i, subject) in subjects.into_iter().enumerate() {
        let at = format!("{}{}", member, numbered(count, i));
        let Some(claims) = subject.as_object() else {
            out.add(at, "a credentialSubject MUST be an object.");
            continue;
        };
        if claims.is_empty() {
            out.add(
                &at,
                "a credentialSubject MUST make at least one claim; this one \
                 is empty.",
            );
        }
        check_id(claims, &format!("{}.", at), out);
    }
}

/// `checkValidity()`: the validity period is well formed and in order, and
/// holds `at_time_ms` where it is given.
fn check_validity(
    vc: &Map<String, Json>,
    version: Version,
    at_time_ms: Option<i64>,
    out: &mut Report,
) {
    let (from, until, zone, schema) = match version {
        Version::V1_1 => {
            ("issuanceDate", "expirationDate", Zone::Optional, "dateTime")
        }
        Version::V2_0 => (
            "validFrom",
            "validUntil",
            Zone::Required,
            "dateTimeStamp (with a time zone)",
        ),
    };
    if version == Version::V1_1 && !vc.contains_key(from) {
        out.add(from, "a 1.1 credential MUST have an issuanceDate.");
    }
    let mut read = |property: &str| {
        let named = vc.get(property)?;
        let at = named.as_str().and_then(|t| date_time(t, zone));
        if at.is_none() {
            out.add(
                property,
                format!(
                    "{} MUST be an XML Schema {}; it is {}.",
                    property,
                    schema,
                    stringify(Some(named))
                ),
            );
        }
        at
    };
    let (starts, ends) = (read(from), read(until));
    if starts.zip(ends).is_some_and(|(a, b)| a > b) {
        out.add(
            until,
            format!(
                "{} ({}) MUST be no later than {} ({}).",
                from,
                text(vc.get(from)),
                until,
                text(vc.get(until))
            ),
        );
    }
    let Some(now) = at_time_ms else {
        return;
    };
    if starts.is_some_and(|at| at > now) {
        out.add(
            from,
            format!(
                "the credential is not valid yet ({} {}).",
                from,
                text(vc.get(from))
            ),
        );
    }
    if ends.is_some_and(|at| at < now) {
        out.add(
            until,
            format!(
                "the credential has expired ({} {}).",
                until,
                text(vc.get(until))
            ),
        );
    }
}

fn check_envelope(
    doc: &Map<String, Json>,
    kind: &str,
    path: &str,
    out: &mut Report,
) {
    let types = many(doc.get("type"));
    if types.len() != 1 || !has_type(&types, kind) {
        out.add(
            format!("{}type", path),
            format!("the type of an enveloped object MUST be {}.", kind),
        );
    }
    if !is_data_url(doc.get("id")) {
        out.add(
            format!("{}id", path),
            "the id of an enveloped object MUST be a data: URL (RFC 2397).",
        );
    }
}
