// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The link between a partner's subject and a person here
//! (`federation/federation_links.ts`, #109): the value `federationLink`
//! holds, `<relationship> <issuer> <subject>`, and the names of the entries
//! a sign-in creates.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_registers::js;

use crate::record::Record;
use crate::surface;

/// A NameID made for one exchange, which is never linked.
pub const SAML2_TRANSIENT: &str =
    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

/// `NAMESPACE_SEPARATOR`.
pub const NAMESPACE_SEPARATOR: &str = "~";

/// The directory attribute a link is stored in.
pub const ATTRIBUTE: &str = "federationLink";

/// `linkProblem(fedId, issuer, subject)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problem(id: &str, issuer: &str, subject: &str) -> Option<String> {
    let max = surface::number("LINK_MAX") as usize;
    let spaced = |text: &str| text.is_empty() || text.contains(js::is_space);
    if spaced(id) {
        return Some(
            "the relationship id is empty or contains white space".to_string(),
        );
    }
    if spaced(issuer) {
        return Some(
            "the issuer is empty or contains white space — it is the \
             partner's entity ID or `iss`, which never does"
                .to_string(),
        );
    }
    if js::trim(subject).is_empty() {
        return Some("the subject is empty".to_string());
    }
    if subject.contains(['\r', '\n']) {
        return Some("the subject contains a line break".to_string());
    }
    let length =
        js::len_utf16(id) + js::len_utf16(issuer) + js::len_utf16(subject) + 2;
    (length > max)
        .then(|| format!("the link would be longer than {max} characters"))
}

/// `linkValue(fedId, issuer, subject)`; '' where [`problem`] objects.
#[tracing::instrument(level = "debug", skip_all)]
pub fn value(id: &str, issuer: &str, subject: &str) -> String {
    match problem(id, issuer, subject) {
        Some(_) => String::new(),
        None => format!("{id} {issuer} {subject}"),
    }
}

/// A link, read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub relationship: String,
    pub issuer: String,
    pub subject: String,
}

/// `parse(value)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse(value: &str) -> Option<Link> {
    let (relationship, rest) = value.split_once(' ')?;
    let (issuer, subject) = rest.split_once(' ')?;
    if relationship.is_empty() || issuer.is_empty() || subject.is_empty() {
        return None;
    }
    Some(Link {
        relationship: relationship.to_string(),
        issuer: issuer.to_string(),
        subject: subject.to_string(),
    })
}

/// Who a partner's verified answer is about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asserted {
    pub subject: String,
    /// The verified issuer.
    pub issuer: String,
    /// A SAML NameID's format and `NameQualifier`.
    pub name_format: String,
    pub name_qualifier: String,
}

/// `stableSubjectOf()`'s answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stable {
    pub issuer: String,
    pub subject: String,
    /// The link; '' where there can be none, and `why` says why.
    pub link: String,
    pub why: String,
}

/// `stableSubjectOf(record, result)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn stable_subject(record: &Record, asserted: &Asserted) -> Stable {
    let subject = js::trim(&asserted.subject).to_string();
    let issuer = [
        asserted.name_qualifier.as_str(),
        asserted.issuer.as_str(),
        record.text("fedPeer"),
    ]
    .into_iter()
    .find(|one| !one.is_empty())
    .map(js::trim)
    .unwrap_or("")
    .to_string();
    let (link, why) = if asserted.name_format == SAML2_TRANSIENT {
        (
            String::new(),
            "the partner identified the person by a TRANSIENT NameID (SAML \
             2.0 Core section 8.3.8), which names them for this one exchange \
             only, so there is nothing to link. Configure the partner to \
             send a persistent NameID for this service provider"
                .to_string(),
        )
    } else {
        match problem(record.id(), &issuer, &subject) {
            Some(why) => (
                String::new(),
                format!(
                    "the partner's identifier for the person cannot be a \
                     link: {why}"
                ),
            ),
            None => (value(record.id(), &issuer, &subject), String::new()),
        }
    };
    Stable {
        issuer,
        subject,
        link,
        why,
    }
}

/// `subjectLocalName(subject)`: a `urn:uuid:` subject as `sub-<uuid>`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_local_name(subject: &str) -> String {
    let raw = js::trim(subject);
    uuid_name(raw).unwrap_or_else(|| raw.to_string())
}

/// `sub-<uuid>` for a `urn:uuid:` name. A hot path; no span.
pub(crate) fn uuid_name(raw: &str) -> Option<String> {
    const PREFIX: &str = "urn:uuid:";
    raw.get(..PREFIX.len())
        .filter(|head| head.eq_ignore_ascii_case(PREFIX))
        .map(|_| format!("sub-{}", raw[PREFIX.len()..].to_lowercase()))
}

/// `provisionedName(fedId, subject)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn provisioned_name(id: &str, subject: &str) -> String {
    format!("{id}{NAMESPACE_SEPARATOR}{}", subject_local_name(subject))
}

/// `nameFitsDirectory(name)`: none of RFC 4514's reserved characters.
#[tracing::instrument(level = "debug", skip_all)]
pub fn name_fits_directory(name: &str) -> bool {
    !name.is_empty()
        && !name.contains([',', '=', '+', '<', '>', '#', ';', '"', '\\'])
}

/// A link an administrator asked for, once it is one that can be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub link: Link,
    pub value: String,
}

/// `resolveRequest(asked)`; `get` reads a relationship by its id.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resolve_request(
    asked: &Json,
    get: &dyn Fn(&str) -> Option<Record>,
) -> Result<Asked, (ErrorCode, String)> {
    let id = js::or_empty(asked.get("relationship"));
    let id = js::trim(&id);
    let found = (!id.is_empty()).then(|| get(id)).flatten();
    let Some(record) = found.filter(Record::is_relying) else {
        return Err((
            codes::STS_FED_0105,
            if id.is_empty() {
                "Name the relationship the link is through.".to_string()
            } else {
                format!(
                    "There is no service-provider-side relationship called \
                     \"{id}\" in this realm; a link is to a partner this \
                     service consumes from."
                )
            },
        ));
    };
    let peer = record.trimmed("fedPeer");
    let issuer = js::unless_null(asked.get("issuer"));
    let issuer = if issuer.is_empty() {
        peer
    } else {
        js::trim(&issuer)
    };
    if !peer.is_empty() && issuer != peer && record.signs_in() {
        return Err((
            codes::STS_FED_0106,
            format!(
                "The relationship \"{id}\" verifies responses from \
                 \"{peer}\", so a link through it names that issuer; \
                 \"{issuer}\" could never match."
            ),
        ));
    }
    let subject = js::unless_null(asked.get("subject"));
    let subject = js::trim(&subject);
    if let Some(why) = problem(id, issuer, subject) {
        return Err((
            codes::STS_FED_0106,
            format!("That link cannot be written: {why}."),
        ));
    }
    Ok(Asked {
        value: value(id, issuer, subject),
        link: Link {
            relationship: id.to_string(),
            issuer: issuer.to_string(),
            subject: subject.to_string(),
        },
    })
}
