// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A RELYING PARTY'S OWN METADATA, CONSUMED ONTO ITS ENTRY (#2993;
//! `ws-federation/rp_metadata.ts`): the encryption key its token is sealed
//! to, and its passive endpoint as the reply address where the entry has
//! none.
//!
//! The document is one an administrator gave; nothing here is fetched. It
//! must describe THIS application (its entityID one of the entry's
//! wtrealms), hold exactly one `fed:ApplicationServiceType` role naming
//! WS-Federation, not have expired, and, where a trust anchor is
//! configured, be signed by one. A signature no anchor vouches for is
//! recorded `signed-not-verified` and never believed. Every refusal leaves
//! the entry as it was.
//!
//! What is written goes through [`Registry::write`] in one save, and what
//! became of the reply address is decided THERE, on the record being saved:
//! nothing here reads the entry again to find out.

use chrono::{DateTime, NaiveDate, NaiveDateTime};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::js;
use sts_crypto::xmldsig::{
    key_type, verification_key_from, verify_xml_element_signature,
    verify_xml_signature, xml_signature_key_problem, VerifyOptions, XmlPolicy,
};
use sts_saml::assertion::strip_pem;
use sts_saml::sp_signature::pem_of;
use sts_ws_trust::model;
use sts_xml::dom::{Document, NodeId};

use crate::request::first_by_local;

/// The one role that is a relying party's (section 3.1.2.5).
const ROLE_TYPE: &str = "ApplicationServiceType";

/// The entry, as this asks about it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Application {
    pub identifier: String,
    /// `appAllowedProtocol`.
    pub protocols: Vec<String>,
    /// `wsfedRealm`.
    pub realms: Vec<String>,
    /// `samlSpMetadataSigningCertificate`'s first value, or ''.
    pub metadata_signing_certificate: String,
}

/// What became of the document's reply address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyState {
    Added,
    Present,
    /// The entry has another, which a document never displaces.
    Kept,
    None,
}

impl ReplyState {
    /// As the answer spells it.
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            ReplyState::Added => "added",
            ReplyState::Present => "present",
            ReplyState::Kept => "kept",
            ReplyState::None => "none",
        }
    }
}

/// Why the entry would not take it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotWritten {
    pub code: Option<ErrorCode>,
    pub errors: Vec<String>,
}

/// The application register.
pub trait Registry {
    /// `applications.get(identifier)`.
    fn application(&self, identifier: &str) -> Option<Application>;
    /// `applications.consumeWsFedMetadataFields()`: the certificate (base64
    /// DER, or '') and the reply address (or ''), in ONE save.
    fn write(
        &self,
        name: &str,
        certificate: &str,
        reply_url: &str,
        actor: &str,
        how: &str,
    ) -> Result<ReplyState, NotWritten>;
}

/// The realm's settings and the clock.
#[derive(Clone, Copy, Debug)]
pub struct Rules<'a> {
    /// `saml2.spMetadataMaxBytes`.
    pub max_bytes: usize,
    /// `spMetadata.realmAnchorValues()`.
    pub realm_anchors: &'a [String],
    pub policy: &'a XmlPolicy,
    pub now_ms: i64,
}

/// A refusal: its code and the audit row's reason, and the sentence the
/// administrator reads, which carries no code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
    pub sentence: String,
}

impl Refused {
    /// The `protocol.failure` row's summary.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn summary(&self, identifier: &str) -> String {
        format!(
            "the WS-Federation relying party metadata for {} was not \
             consumed: {}",
            if identifier.is_empty() {
                "(unnamed)"
            } else {
                identifier
            },
            self.why
        )
    }
}

/// What was consumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consumed {
    pub application: String,
    pub entity_id: String,
    /// `verified`, `signed-not-verified` or `unsigned`.
    pub signature: &'static str,
    /// `encryption`, `unspecified`, or '' for no certificate.
    pub certificate_use: &'static str,
    pub reply_url: String,
    pub reply_state: ReplyState,
    /// What the document offered and was not used, in sentences.
    pub skipped: Vec<String>,
}

impl Consumed {
    /// The sentence an administrator reads.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn message(&self) -> String {
        let certificate = if self.certificate_use.is_empty() {
            "It names no encryption certificate, so \
             samlEncryptionCertificate was left as it was."
                .to_string()
        } else {
            format!(
                "Its {} certificate is samlEncryptionCertificate now, and \
                 this relying party's token is encrypted to it.",
                self.certificate_use
            )
        };
        let reply = if self.reply_state == ReplyState::Added {
            " Its PassiveRequestorEndpoint is the registered reply address."
        } else {
            ""
        };
        let skipped = if self.skipped.is_empty() {
            String::new()
        } else {
            format!(" Not used: {}.", self.skipped.join("; "))
        };
        format!(
            "The metadata was consumed. {certificate}{reply} The document's \
             own signature: {}.{skipped}",
            self.signature
        )
    }
}

/// A document, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub entity_id: String,
    /// Base64 DER, or ''.
    pub certificate: String,
    pub certificate_use: &'static str,
    pub reply_url: String,
    /// The earliest of the validUntils around the role, as written.
    pub valid_until: String,
    pub signed: bool,
    pub root_signed: bool,
    pub aggregate: bool,
    pub skipped: Vec<String>,
}

fn children(doc: &Document, at: NodeId, local: &str) -> Vec<NodeId> {
    doc.child_elements(at)
        .into_iter()
        .filter(|&id| doc.element(id).is_some_and(|e| e.local == local))
        .collect()
}

fn attribute<'a>(doc: &'a Document, at: NodeId, name: &str) -> &'a str {
    doc.element(at).and_then(|e| e.attr(name)).unwrap_or("")
}

fn local_name(doc: &Document, at: NodeId) -> &str {
    doc.element(at).map_or("", |e| e.local.as_str())
}

/// Whether a RoleDescriptor's `xsi:type` is the relying party's: a QName,
/// resolved by what its prefix is BOUND to where it stands.
fn is_relying_party(doc: &Document, role: NodeId) -> bool {
    let xsi = model::term("wsfed.namespace", "schemaInstance");
    let named = doc
        .element(role)
        .and_then(|e| {
            e.attrs
                .iter()
                .find(|a| a.local == "type" && a.ns.as_deref() == Some(xsi))
        })
        .map_or("", |a| js::trim(&a.value));
    let (prefix, local) = match named.find(':') {
        Some(at) if at > 0 => (&named[..at], &named[at + 1..]),
        _ => ("", named),
    };
    let fed = model::term("wsfed.namespace", "federation");
    local == ROLE_TYPE
        && doc
            .in_scope(role)
            .iter()
            .any(|(p, ns)| p == prefix && ns == fed)
}

struct Found {
    entity: NodeId,
    /// The EntitiesDescriptors around it, outermost first.
    chain: Vec<NodeId>,
}

fn entities_in(
    doc: &Document,
    parent: NodeId,
    names: &[String],
    chain: &[NodeId],
) -> Vec<Found> {
    let mut here = chain.to_vec();
    here.push(parent);
    let mut out: Vec<Found> = children(doc, parent, "EntityDescriptor")
        .into_iter()
        .filter(|&one| {
            names.iter().any(|n| n == attribute(doc, one, "entityID"))
        })
        .map(|entity| Found {
            entity,
            chain: here.clone(),
        })
        .collect();
    for nested in children(doc, parent, "EntitiesDescriptor") {
        out.extend(entities_in(doc, nested, names, &here));
    }
    out
}

/// `Date.parse()` of an xs:dateTime (or a date alone), in milliseconds;
/// `None` for anything else, which Node calls `NaN`. One with no zone is
/// read as UTC, which is the zone this service runs in.
fn instant_of(text: &str) -> Option<i64> {
    if let Ok(at) = DateTime::parse_from_rfc3339(text) {
        return Some(at.timestamp_millis());
    }
    for form in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
        if let Ok(at) = NaiveDateTime::parse_from_str(text, form) {
            return Some(at.and_utc().timestamp_millis());
        }
    }
    NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|at| at.and_utc().timestamp_millis())
}

/// `earliest(values)`, a value that is no date never displacing one and
/// never displaced: Node compares with `NaN`.
fn earliest<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut best = "";
    for text in values.map(js::trim).filter(|t| !t.is_empty()) {
        let sooner = match (instant_of(text), instant_of(best)) {
            (Some(a), Some(b)) => a < b,
            _ => false,
        };
        if best.is_empty() || sooner {
            best = text;
        }
    }
    best.to_string()
}

/// `/^https?:\/\/[^\s]+$/i`.
fn is_absolute_url(address: &str) -> bool {
    let rest = address
        .find("://")
        .filter(|&at| {
            let scheme = &address[..at];
            scheme.eq_ignore_ascii_case("http")
                || scheme.eq_ignore_ascii_case("https")
        })
        .map_or("", |at| &address[at + 3..]);
    !rest.is_empty() && !rest.chars().any(js::is_space)
}

/// The entity `names` means, with the aggregates around it.
fn entity_of(doc: &Document, names: &[String]) -> Result<Found, String> {
    let root = doc
        .document_element()
        .ok_or_else(|| "the metadata has no root element".to_string())?;
    match local_name(doc, root) {
        "EntityDescriptor" => Ok(Found {
            entity: root,
            chain: Vec::new(),
        }),
        "EntitiesDescriptor" => {
            let mut found = entities_in(doc, root, names, &[]);
            match found.len() {
                1 => Ok(found.remove(0)),
                0 => Err(format!(
                    "the <md:EntitiesDescriptor> does not describe this \
                     application (\"{}\")",
                    names.join("\", \"")
                )),
                n => Err(format!(
                    "the <md:EntitiesDescriptor> describes \"{}\" {n} times, \
                     and which one is meant cannot be told",
                    attribute(doc, found[0].entity, "entityID")
                )),
            }
        }
        other => Err(format!(
            "the document is <{other}>, not an <md:EntityDescriptor> or \
             <md:EntitiesDescriptor>"
        )),
    }
}

/// The entity's one relying party role.
fn role_of(doc: &Document, entity: NodeId) -> Result<NodeId, String> {
    let roles: Vec<NodeId> = children(doc, entity, "RoleDescriptor")
        .into_iter()
        .filter(|&one| is_relying_party(doc, one))
        .collect();
    let role =
        match roles.as_slice() {
            [one] => *one,
            [] => return Err(
                "the EntityDescriptor has no <md:RoleDescriptor> of xsi:type \
                 fed:ApplicationServiceType (WS-Federation 1.2 section \
                 3.1.2.5), so it does not describe a WS-Federation relying \
                 party"
                    .to_string(),
            ),
            many => {
                return Err(format!(
                    "the EntityDescriptor holds {} relying party roles, and \
                 which one is meant cannot be told",
                    many.len()
                ))
            }
        };
    let fed = model::term("wsfed.namespace", "federation");
    if !attribute(doc, role, "protocolSupportEnumeration")
        .split(js::is_space)
        .any(|one| one == fed)
    {
        return Err(format!(
            "the relying party role's protocolSupportEnumeration does not \
             name {fed}, so it does not describe a WS-Federation relying \
             party"
        ));
    }
    Ok(role)
}

/// THE KEY: the role's own `use="encryption"` one, else one with no `use`
/// (saml-metadata-2.0-os section 2.4.1.1: it serves both), and never a
/// `use="signing"` one.
fn read_keys(doc: &Document, role: NodeId, out: &mut Parsed) {
    let mut unqualified = String::new();
    for one in children(doc, role, "KeyDescriptor") {
        let use_ = js::trim(attribute(doc, one, "use"));
        if use_ == "signing" {
            continue;
        }
        let value: String = first_by_local(doc, one, "X509Certificate")
            .map(|id| doc.text(id))
            .unwrap_or_default()
            .chars()
            .filter(|c| !js::is_space(*c))
            .collect();
        if value.is_empty() {
            let named = if use_.is_empty() {
                String::new()
            } else {
                format!(" use=\"{use_}\"")
            };
            out.skipped.push(format!(
                "a KeyDescriptor{named} carries no X509Certificate, and a \
                 key is registered here as a certificate"
            ));
        } else if use_ == "encryption" {
            if out.certificate.is_empty() {
                out.certificate = value;
                out.certificate_use = "encryption";
            } else if out.certificate != value {
                out.skipped.push(
                    "a second use=\"encryption\" key was not registered: the \
                     entry holds one encryption certificate, and the first \
                     is taken"
                        .to_string(),
                );
            }
        } else if use_.is_empty() && unqualified.is_empty() {
            unqualified = value;
        }
    }
    if out.certificate.is_empty() && !unqualified.is_empty() {
        out.certificate = unqualified;
        out.certificate_use = "unspecified";
    }
}

/// THE PASSIVE ENDPOINT: the first usable address (section 3.1.13).
fn read_reply(doc: &Document, role: NodeId, out: &mut Parsed) {
    for one in children(doc, role, "PassiveRequestorEndpoint") {
        let text = first_by_local(doc, one, "Address")
            .map(|id| doc.text(id))
            .unwrap_or_default();
        let address = js::trim(&text);
        if !is_absolute_url(address) {
            out.skipped.push(format!(
                "a PassiveRequestorEndpoint was not used: its address \
                 \"{address}\" is not an absolute http or https URL"
            ));
        } else if out.reply_url.is_empty() {
            out.reply_url = address.to_string();
        } else if out.reply_url != address {
            out.skipped.push(format!(
                "a second PassiveRequestorEndpoint (\"{address}\") was not \
                 used: the first is the reply address"
            ));
        }
    }
}

fn read(xml: &str, names: &[String]) -> Result<ReadDocument, String> {
    let text = js::trim(xml);
    if text.is_empty() {
        return Err("there is no metadata document to read".to_string());
    }
    let doc = Document::parse(text)
        .map_err(|e| format!("the metadata is not well-formed XML: {e}"))?;
    let Found { entity, chain } = entity_of(&doc, names)?;
    let role = role_of(&doc, entity)?;
    let root = chain.first().copied().unwrap_or(entity);
    let signed = |at: NodeId| !children(&doc, at, "Signature").is_empty();
    let mut parsed = Parsed {
        entity_id: attribute(&doc, entity, "entityID").to_string(),
        valid_until: earliest(
            chain
                .iter()
                .chain([&entity, &role])
                .map(|&at| attribute(&doc, at, "validUntil")),
        ),
        signed: signed(root) || signed(entity),
        root_signed: signed(root),
        aggregate: entity != root,
        ..Parsed::default()
    };
    read_keys(&doc, role, &mut parsed);
    read_reply(&doc, role, &mut parsed);
    Ok(ReadDocument {
        doc,
        root,
        entity,
        parsed,
    })
}

struct ReadDocument {
    doc: Document,
    root: NodeId,
    entity: NodeId,
    parsed: Parsed,
}

/// `parse(xml, names)`: the relying party role of a metadata document.
/// `names` are the application's wtrealms: an aggregate is read for the one
/// entity among them. `Err` is why not, in a sentence.
#[tracing::instrument(level = "debug", skip(xml))]
pub fn parse(xml: &str, names: &[String]) -> Result<Parsed, String> {
    read(xml, names).map(|r| r.parsed)
}

/// `certificateProblem(value)`: what is wrong with a certificate a token
/// would be encrypted to, or `None`.
///
/// RSA is wrapped to and EC agreed with. ML-KEM (#2601) is a recipient in
/// Node and not in `sts-crypto` yet, so here it is refused at the door
/// rather than written and found unusable at a sign-in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_problem(value: &str) -> Option<String> {
    let found = match verification_key_from(Some(value), None) {
        Ok(found) => found,
        Err(e) => {
            return Some(format!(
                "it is not a certificate this service can read ({e})"
            ))
        }
    };
    match key_type(&found.key).as_str() {
        "rsa" | "ec" => None,
        other => Some(format!(
            "its key is {}, and XML Encryption here wraps to RSA, agrees \
             with EC or encapsulates to ML-KEM",
            if other.is_empty() {
                "of an unknown type"
            } else {
                other
            }
        )),
    }
}

/// `spMetadata.trustAnchorsFor(fields)`: the entry's certificate and the
/// realm's, as base64 DER, each once. One that could verify nothing is
/// dropped, with a line that says so.
#[tracing::instrument(level = "debug", skip_all)]
pub fn trust_anchors(
    entry: &str,
    realm: &[String],
    policy: &XmlPolicy,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in std::iter::once(entry).chain(realm.iter().map(String::as_str))
    {
        let der = strip_pem(value);
        if der.is_empty() || out.contains(&der) {
            continue;
        }
        match xml_signature_key_problem(&der, policy) {
            None => out.push(der),
            Some(problem) => tracing::warn!(
                "{}saml: a metadata trust anchor (saml2.metadataTrustAnchors \
                 or the saml-metadata-signer truststore) is not used: \
                 {problem}.",
                tag(codes::STS_SAML_0124)
            ),
        }
    }
    out
}

/// `spMetadata.verifyMetadataSignature()`: the root's signature, else the
/// entity's own, against each anchor. `Err` is why none verified it.
///
/// An entity inside an aggregate is verified as the node that is read, with
/// the namespaces in scope where it stands.
fn verify_against(
    xml: &str,
    r: &ReadDocument,
    anchors: &[String],
    policy: &XmlPolicy,
) -> Result<(), String> {
    if !r.parsed.signed {
        return Err("the document is unsigned".to_string());
    }
    let mut why = String::new();
    for anchor in anchors {
        let pem = pem_of(anchor);
        let options = VerifyOptions {
            element: if r.parsed.root_signed {
                local_name(&r.doc, r.root)
            } else {
                "EntityDescriptor"
            },
            cert_pem: Some(&pem),
            policy: policy.clone(),
            ..VerifyOptions::default()
        };
        let verdict = if r.parsed.root_signed || !r.parsed.aggregate {
            verify_xml_signature(xml, &options)
        } else {
            verify_xml_element_signature(&r.doc, r.entity, &options)
        };
        if verdict.ok {
            return Ok(());
        }
        why = verdict.why;
    }
    Err(format!(
        "its signature verifies against none of the {} trust anchor(s): {why}",
        anchors.len()
    ))
}

fn refuse(code: ErrorCode, why: String, sentence: String) -> Refused {
    Refused {
        code,
        why,
        sentence,
    }
}

fn values_of(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|v| js::trim(v).to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// `upload()`: a document an administrator gave, held to the size cap and
/// consumed. The verification in it is CPU WORK.
#[tracing::instrument(level = "debug", skip(xml, rules, registry))]
pub fn upload(
    identifier: &str,
    xml: &str,
    actor: &str,
    rules: &Rules<'_>,
    registry: &dyn Registry,
) -> Result<Consumed, Refused> {
    let cap = rules.max_bytes;
    if xml.len() > cap {
        return Err(refuse(
            codes::STS_WSFED_0036,
            format!("the uploaded document is larger than {cap} bytes"),
            format!(
                "The document is larger than {cap} bytes \
                 (saml2.spMetadataMaxBytes), which no relying party's \
                 metadata is. Nothing on the entry was changed."
            ),
        ));
    }
    consume(identifier, xml, "upload", actor, rules, registry)
}

/// `consume()`: the entry, the document, its identity, its expiry, its
/// signature and its key are checked in that order, and then it is written.
#[tracing::instrument(level = "debug", skip(xml, rules, registry))]
pub fn consume(
    identifier: &str,
    xml: &str,
    how: &str,
    actor: &str,
    rules: &Rules<'_>,
    registry: &dyn Registry,
) -> Result<Consumed, Refused> {
    let Some(entry) = registry.application(identifier) else {
        return Err(refuse(
            codes::STS_WSFED_0035,
            "there is no such application".to_string(),
            format!(
                "There is no application \"{identifier}\" in this registry. \
                 Create it first, with its wtrealm as its identifier. \
                 Nothing was changed."
            ),
        ));
    };
    let name = if entry.identifier.is_empty() {
        identifier.to_string()
    } else {
        entry.identifier.clone()
    };
    if !values_of(&entry.protocols).iter().any(|p| p == "wsfed") {
        return Err(refuse(
            codes::STS_WSFED_0035,
            "the application is not declared for WS-Federation".to_string(),
            format!(
                "The application \"{name}\" is not declared for \
                 WS-Federation, so it has no wtrealm a relying party's \
                 metadata could describe. Declare it first. Nothing was \
                 changed."
            ),
        ));
    }
    let mut names = vec![name.clone()];
    for one in values_of(&entry.realms) {
        if !names.contains(&one) {
            names.push(one);
        }
    }
    let read = read(xml, &names).map_err(|why| {
        refuse(
            codes::STS_WSFED_0037,
            format!("the metadata document is unusable: {why}"),
            format!(
                "The metadata document is unusable: {why}. Nothing on the \
                 entry was changed."
            ),
        )
    })?;
    let parsed = &read.parsed;
    if !names.contains(&parsed.entity_id) {
        return Err(refuse(
            codes::STS_WSFED_0038,
            format!("the document describes \"{}\"", parsed.entity_id),
            format!(
                "The document describes the entityID \"{}\", which is not a \
                 wtrealm of this application (\"{}\"). Consuming it would \
                 register another relying party's key here. Nothing on the \
                 entry was changed.",
                parsed.entity_id,
                names.join("\", \"")
            ),
        ));
    }
    let until = parsed.valid_until.as_str();
    if instant_of(until).is_some_and(|at| at <= rules.now_ms) {
        return Err(refuse(
            codes::STS_WSFED_0039,
            format!("the document expired at {until}"),
            format!(
                "The document's validUntil ({until}) has passed, so it is \
                 expired (saml-metadata-2.0-os section 2.2.1). Nothing on \
                 the entry was changed."
            ),
        ));
    }
    let anchors = trust_anchors(
        &entry.metadata_signing_certificate,
        rules.realm_anchors,
        rules.policy,
    );
    let signature = if !anchors.is_empty() {
        verify_against(xml, &read, &anchors, rules.policy).map_err(|why| {
            refuse(
                codes::STS_WSFED_0040,
                format!("the document's signature was not verified: {why}"),
                format!(
                    "This relying party's metadata must be signed by a trust \
                     anchor ({} configured: samlSpMetadataSigningCertificate \
                     on the entry and saml2.metadataTrustAnchors), and \
                     {why}. Nothing on the entry was changed.",
                    anchors.len()
                ),
            )
        })?;
        "verified"
    } else if parsed.signed {
        "signed-not-verified"
    } else {
        "unsigned"
    };
    let mut skipped = parsed.skipped.clone();
    let mut certificate = parsed.certificate.as_str();
    if !certificate.is_empty() {
        match certificate_problem(certificate) {
            Some(bad) if parsed.certificate_use != "encryption" => {
                skipped.push(format!(
                    "the KeyDescriptor with no use is not an encryption key: \
                     {bad}"
                ));
                certificate = "";
            }
            Some(bad) => {
                return Err(refuse(
                    codes::STS_WSFED_0041,
                    format!(
                        "the metadata carries an encryption certificate this \
                         service cannot use: {bad}"
                    ),
                    format!(
                        "The metadata carries an encryption certificate this \
                         service cannot encrypt a token to: {bad}. Nothing \
                         on the entry was changed."
                    ),
                ));
            }
            None => {}
        }
    }
    let reply_state = registry
        .write(&name, certificate, &parsed.reply_url, actor, how)
        .map_err(|no| {
            let said = no.errors.join(" ");
            refuse(
                no.code.unwrap_or(codes::STS_WSFED_0042),
                format!(
                    "the application entry would not take the consumed \
                     metadata: {said}"
                ),
                said,
            )
        })?;
    if reply_state == ReplyState::Kept {
        skipped.push(format!(
            "the PassiveRequestorEndpoint \"{}\" was not added: the entry \
             already has a reply address, and a document never displaces one",
            parsed.reply_url
        ));
    }
    for why in &skipped {
        tracing::warn!("wsfed: consuming the metadata for {name}: {why}.");
    }
    let certificate_use = if certificate.is_empty() {
        ""
    } else {
        parsed.certificate_use
    };
    tracing::info!(
        "wsfed: consumed the relying party metadata for {name} ({how}): {}, \
         reply address {}; signature {signature}.",
        if certificate_use.is_empty() {
            "no encryption certificate".to_string()
        } else {
            format!("an {certificate_use} certificate")
        },
        reply_state.as_str()
    );
    Ok(Consumed {
        application: name,
        entity_id: parsed.entity_id.clone(),
        signature,
        certificate_use,
        reply_url: parsed.reply_url.clone(),
        reply_state,
        skipped,
    })
}
