// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SERVICE PROVIDER'S METADATA, READ AND JUDGED (`saml/sp_metadata.ts`).
//!
//! [`plan`] is the whole decision of `consume()`: the document is read, it
//! must describe THIS application and not have expired, its signature is
//! verified where a trust anchor is configured, and what the entry is to
//! hold afterwards is worked out. It writes nothing and fetches nothing: the
//! runtime applies a [`Plan`] to the entry inside one act on the directory,
//! over the fields it planned from. Every refusal leaves the entry as it was.
//!
//! **WHO ASKED MATTERS** ([`Origin`]). Under paranoid PKI mode a document an
//! administrator gave may name the application's trust anchor, and one
//! fetched in the background may not: without an anchor it is refused.

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::xmldsig::{
    verify_xml_element_signature, verify_xml_signature,
    xml_signature_key_problem, VerifyOptions, XmlPolicy,
};
use sts_xml::dom::{Document, NodeId};

use crate::assertion::strip_pem;
use crate::model;
use crate::sp_signature::pem_of;

/// `SamlProperties.MAX_CACHE_DURATION_MS`: a thousand years.
const MAX_CACHE_DURATION_MS: f64 = 1000.0 * 365.0 * 24.0 * 3600.0 * 1000.0;

/// The protocol a document's `SPSSODescriptor` must support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Saml2,
    Saml11,
}

impl Family {
    /// `appAllowedProtocol`'s word for it.
    #[tracing::instrument(level = "trace")]
    pub fn id(self) -> &'static str {
        match self {
            Family::Saml2 => "saml2",
            Family::Saml11 => "saml11",
        }
    }

    #[tracing::instrument(level = "trace")]
    pub fn label(self) -> &'static str {
        match self {
            Family::Saml2 => "SAML 2.0",
            Family::Saml11 => "SAML 1.1",
        }
    }

    fn uri(self) -> &'static str {
        match self {
            Family::Saml2 => model::term("saml2.namespace", "protocol"),
            Family::Saml11 => model::term("saml11.protocol", "saml11"),
        }
    }

    /// `protocolFor(fields)`: SAML 1.1 for an application declared for it
    /// and not for SAML 2.0.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(fields: &Map<String, Json>) -> Family {
        let declared = values_of(fields.get("appAllowedProtocol"));
        let has = |id: &str| declared.iter().any(|one| one == id);
        if has("saml11") && !has("saml2") {
            Family::Saml11
        } else {
            Family::Saml2
        }
    }
}

/// Who a document came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// An administrator gave it, or asked for it to be fetched.
    Administrator,
    /// Nobody asked: the refresh job, or a lookup a request started. Its
    /// refusals are not audited one by one (Node's `quiet`).
    Background,
}

/// An `AssertionConsumerService`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcsEndpoint {
    pub binding: String,
    pub location: String,
    pub index: String,
    /// `true`, `false`, or `-` where the document does not say.
    pub is_default: &'static str,
}

/// A `SingleLogoutService`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SloEndpoint {
    pub binding: String,
    pub location: String,
    pub response_location: String,
}

/// A document, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub entity_id: String,
    /// What an assertion is encrypted to, base64 DER, or ''.
    pub certificate: String,
    /// `encryption`, `unspecified`, or ''.
    pub certificate_use: &'static str,
    pub signing_certificates: Vec<String>,
    pub acs: Vec<String>,
    pub slo: Vec<String>,
    pub acs_endpoints: Vec<AcsEndpoint>,
    pub slo_endpoints: Vec<SloEndpoint>,
    pub name_id_formats: Vec<String>,
    pub authn_requests_signed: bool,
    pub want_assertions_signed: bool,
    /// The earliest `validUntil` around the descriptor, as written.
    pub valid_until: String,
    /// The shortest `cacheDuration` around it, as written.
    pub cache_duration: String,
    pub signed: bool,
    pub root_signed: bool,
    pub aggregate: bool,
    /// What was offered and not registered, in sentences.
    pub skipped: Vec<String>,
}

/// A document and where in it the entity stands, for its signature.
struct Read {
    doc: Document,
    root: NodeId,
    entity: NodeId,
    parsed: Parsed,
}

// JavaScript's white space, as `trim()` and `\s` have it.
fn is_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{85}' || c == '\u{feff}'
}

fn trim(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// `valuesOf(value)`: a list, or the one value there is, trimmed, the empty
/// ones left out. A hot path (every field read), so it carries no span.
#[tracing::instrument(level = "debug", skip_all)]
pub fn values_of(value: Option<&Json>) -> Vec<String> {
    let text = |v: &Json| match v {
        Json::String(s) => trim(s).to_string(),
        Json::Null => String::new(),
        other => other.to_string(),
    };
    let all = match value {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(list)) => list.iter().map(text).collect(),
        Some(one) => vec![text(one)],
    };
    all.into_iter().filter(|v| !v.is_empty()).collect()
}

/// `first(value)`: the FIRST value, empty or not, as Node takes it. A hot
/// path, as [`values_of`].
#[tracing::instrument(level = "debug", skip_all)]
pub fn first_of(value: Option<&Json>) -> String {
    let one = match value {
        Some(Json::Array(list)) => list.first(),
        other => other,
    };
    match one {
        Some(Json::String(s)) => trim(s).to_string(),
        None | Some(Json::Null) => String::new(),
        Some(other) => other.to_string(),
    }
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

/// `Date.parse()` of an xs:dateTime (or a date alone), in milliseconds;
/// `None` for anything else, which Node calls `NaN`. One with no zone is
/// read as UTC, which is the zone this service runs in.
#[tracing::instrument(level = "trace")]
pub fn instant_of(text: &str) -> Option<i64> {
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

/// `new Date(ms).toISOString()`, '' for what is no date.
#[tracing::instrument(level = "trace")]
pub fn iso(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|at| at.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_default()
}

/// `durationMs(value)`: an xs:duration in milliseconds, a year as 365 days
/// and a month as 30; `None` for what is not one, a negative one, or one
/// past a thousand years.
#[tracing::instrument(level = "trace")]
pub fn duration_ms(value: &str) -> Option<f64> {
    let text = trim(value).strip_prefix('P')?;
    let (date, time) = match text.split_once('T') {
        Some((_, "")) => return None,
        Some((date, time)) => (date, time),
        None => (text, ""),
    };
    if date.is_empty() && time.is_empty() {
        return None;
    }
    let mut seconds = 0.0;
    for (part, units) in [
        (
            date,
            [('Y', 31_536_000.0), ('M', 2_592_000.0), ('D', 86_400.0)],
        ),
        (time, [('H', 3600.0), ('M', 60.0), ('S', 1.0)]),
    ] {
        let mut rest = part;
        for (unit, worth) in units {
            let Some((number, after)) = rest.split_once(unit) else {
                continue;
            };
            seconds += number_of(number, unit == 'S')? * worth;
            rest = after;
        }
        if !rest.is_empty() {
            return None;
        }
    }
    let ms = (seconds * 1000.0).round();
    (ms.is_finite() && ms <= MAX_CACHE_DURATION_MS).then_some(ms)
}

// `\d+`, or `\d+(\.\d+)?` where a fraction may be.
fn number_of(text: &str, fraction: bool) -> Option<f64> {
    let digits =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let fits = match text.split_once('.') {
        Some((whole, part)) => fraction && digits(whole) && digits(part),
        None => digits(text),
    };
    fits.then(|| text.parse().ok()).flatten()
}

/// `earliest(values)`: a value that is no date never displaces one and is
/// never displaced, since Node compares with `NaN`.
fn earliest<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut best = "";
    for text in values.map(trim).filter(|t| !t.is_empty()) {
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

fn shortest<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut best: Option<(&str, f64)> = None;
    for text in values.map(trim) {
        if let Some(ms) = duration_ms(text) {
            if best.is_none_or(|(_, held)| ms < held) {
                best = Some((text, ms));
            }
        }
    }
    best.map_or(String::new(), |(text, _)| text.to_string())
}

/// `/^https?:\/\/[^\s]+$/i`.
fn is_absolute_url(address: &str) -> bool {
    address.split_once("://").is_some_and(|(scheme, rest)| {
        (scheme.eq_ignore_ascii_case("http")
            || scheme.eq_ignore_ascii_case("https"))
            && !rest.is_empty()
            && !rest.chars().any(is_space)
    })
}

/// `endpointProblem()`: whether an endpoint may be registered; why not is
/// added to `skipped`.
fn usable(
    location: &str,
    binding: &str,
    what: &str,
    skipped: &mut Vec<String>,
) -> bool {
    let problem = if binding.is_empty() || binding.chars().any(is_space) {
        "it names no Binding".to_string()
    } else if !is_absolute_url(location) {
        format!(
            "its location \"{location}\" is not an absolute http or https URL"
        )
    } else {
        return true;
    };
    skipped.push(format!("an <md:{what}> was not registered: {problem}"));
    false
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

fn entity_of(doc: &Document, names: &[String]) -> Result<Found, String> {
    let root = doc
        .document_element()
        .ok_or_else(|| "the metadata has no root element".to_string())?;
    match local_name(doc, root) {
        "EntityDescriptor" => Ok(Found {
            entity: root,
            chain: Vec::new(),
        }),
        "EntitiesDescriptor" if names.is_empty() => {
            Err("this is an <md:EntitiesDescriptor> holding several \
                 entities, and nothing says which of them this application \
                 is"
            .to_string())
        }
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
                    names[0]
                )),
            }
        }
        other => Err(format!(
            "the document is <{other}>, not an <md:EntityDescriptor> or \
             <md:EntitiesDescriptor>"
        )),
    }
}

/// THE KEYS: what an assertion is encrypted to is the first
/// `use="encryption"` certificate, else the first with no `use`; what a
/// request is verified with is every `use="signing"` one and every one with
/// no `use` (saml-metadata-2.0-os section 2.4.1.1).
fn read_keys(doc: &Document, sp: NodeId, out: &mut Parsed) {
    let mut unqualified = String::new();
    for descriptor in children(doc, sp, "KeyDescriptor") {
        let use_ = trim(attribute(doc, descriptor, "use"));
        for one in doc.descendants(descriptor) {
            if local_name(doc, one) != "X509Certificate" {
                continue;
            }
            let value: String =
                doc.text(one).chars().filter(|c| !is_space(*c)).collect();
            if value.is_empty() {
                continue;
            }
            if use_ == "encryption" && out.certificate.is_empty() {
                out.certificate = value.clone();
                out.certificate_use = "encryption";
            }
            if use_.is_empty() && unqualified.is_empty() {
                unqualified = value.clone();
            }
            if (use_ == "signing" || use_.is_empty())
                && !out.signing_certificates.contains(&value)
            {
                out.signing_certificates.push(value);
            }
        }
    }
    if out.certificate.is_empty() && !unqualified.is_empty() {
        out.certificate = unqualified;
        out.certificate_use = "unspecified";
    }
}

fn read_endpoints(doc: &Document, sp: NodeId, out: &mut Parsed) {
    let text = |at: NodeId, name: &str| {
        model::read("md.Endpoint", doc, Some(at))
            .into_iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| trim(value.text()).to_string())
            .unwrap_or_default()
    };
    for one in children(doc, sp, "AssertionConsumerService") {
        let (binding, location) = (text(one, "binding"), text(one, "location"));
        if !usable(
            &location,
            &binding,
            "AssertionConsumerService",
            &mut out.skipped,
        ) {
            continue;
        }
        if !out.acs.contains(&location) {
            out.acs.push(location.clone());
        }
        out.acs_endpoints.push(AcsEndpoint {
            binding,
            location,
            index: text(one, "index"),
            is_default: match text(one, "isDefault").as_str() {
                "true" | "1" => "true",
                "false" | "0" => "false",
                _ => "-",
            },
        });
    }
    for one in children(doc, sp, "SingleLogoutService") {
        let (binding, location) = (text(one, "binding"), text(one, "location"));
        let response = text(one, "responseLocation");
        let takes = usable(
            &location,
            &binding,
            "SingleLogoutService",
            &mut out.skipped,
        ) && (response.is_empty()
            || usable(
                &response,
                &binding,
                "SingleLogoutService ResponseLocation",
                &mut out.skipped,
            ));
        if !takes {
            continue;
        }
        if !out.slo.contains(&location) {
            out.slo.push(location.clone());
        }
        out.slo_endpoints.push(SloEndpoint {
            binding,
            location,
            response_location: response,
        });
    }
}

fn read(xml: &str, names: &[String], family: Family) -> Result<Read, String> {
    let text = trim(xml);
    if text.is_empty() {
        return Err("there is no metadata document to read".to_string());
    }
    let doc = Document::parse(text)
        .map_err(|e| format!("the metadata is not well-formed XML: {e}"))?;
    let Found { entity, chain } = entity_of(&doc, names)?;
    let sp = children(&doc, entity, "SPSSODescriptor")
        .into_iter()
        .find(|&one| {
            attribute(&doc, one, "protocolSupportEnumeration")
                .split(is_space)
                .any(|uri| uri == family.uri())
        })
        .ok_or_else(|| {
            let label = family.label();
            format!(
                "the EntityDescriptor has no <md:SPSSODescriptor> whose \
                 protocolSupportEnumeration names {label}, so it does not \
                 describe a {label} service provider"
            )
        })?;
    let root = chain.first().copied().unwrap_or(entity);
    let signed = |at: NodeId| !children(&doc, at, "Signature").is_empty();
    let around: Vec<NodeId> = chain.into_iter().chain([entity, sp]).collect();
    let each = |name: &'static str| around.iter().map(move |&at| (at, name));
    let truth = |name: &str| {
        model::read("md.SPSSODescriptor", &doc, Some(sp))
            .into_iter()
            .any(|(held, value)| held == name && value.truth())
    };
    let mut parsed = Parsed {
        entity_id: attribute(&doc, entity, "entityID").to_string(),
        authn_requests_signed: truth("authnRequestsSigned"),
        want_assertions_signed: truth("wantAssertionsSigned"),
        valid_until: earliest(
            each("validUntil").map(|(at, name)| attribute(&doc, at, name)),
        ),
        cache_duration: shortest(
            each("cacheDuration").map(|(at, name)| attribute(&doc, at, name)),
        ),
        signed: signed(root) || signed(entity),
        root_signed: signed(root),
        aggregate: entity != root,
        ..Parsed::default()
    };
    read_keys(&doc, sp, &mut parsed);
    read_endpoints(&doc, sp, &mut parsed);
    for one in children(&doc, sp, "NameIDFormat") {
        let format = trim(&doc.text(one)).to_string();
        if !format.is_empty() && !parsed.name_id_formats.contains(&format) {
            parsed.name_id_formats.push(format);
        }
    }
    Ok(Read {
        doc,
        root,
        entity,
        parsed,
    })
}

/// `parse(xml, wanted, protocol)`: a service provider's descriptor. An
/// aggregate is read for the one entity `names` means. `Err` is why not, in
/// a sentence.
#[tracing::instrument(level = "debug", skip(xml))]
pub fn parse(
    xml: &str,
    names: &[String],
    family: Family,
) -> Result<Parsed, String> {
    read(xml, names, family).map(|r| r.parsed)
}

/// `certificateProblem(value)`: what is wrong with a certificate an
/// assertion would be encrypted to, or `None`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_problem(value: &str) -> Option<String> {
    let der = strip_pem(value);
    if der.is_empty() {
        return Some("it is empty".to_string());
    }
    let key = match sts_crypto::xmlenc::recipient_public_key(&pem_of(&der)) {
        Ok(key) => key.key_type(),
        Err(e) => {
            return Some(format!(
                "it is not a certificate this service can read ({e})"
            ))
        }
    };
    let usable = matches!(
        key.as_str(),
        "rsa"
            | "ml-kem-512"
            | "ml-kem-768"
            | "ml-kem-1024"
            | "ml-kem-768-x25519"
            | "ml-kem-768-p256"
            | "ml-kem-1024-p384"
    );
    (!usable).then(|| {
        "its public key is not an RSA, ML-KEM or composite ML-KEM key, and \
         XML Encryption here wraps to RSA or encapsulates to ML-KEM"
            .to_string()
    })
}

/// `trustAnchorsFor(fields)`: the entry's certificate and the realm's, as
/// base64 DER, each once. One that could verify nothing is dropped, with a
/// line that says so.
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

/// `verifyAgainst()`: the root's signature, else the entity's own, against
/// each anchor: the one that verified it. An entity inside an aggregate is
/// verified as the node that is read.
fn verified_by(
    xml: &str,
    r: &Read,
    anchors: &[String],
    policy: &XmlPolicy,
) -> Result<String, String> {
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
            return Ok(anchor.clone());
        }
        why = verdict.why;
    }
    Err(format!(
        "its signature verifies against none of the {} trust anchor(s): {why}",
        anchors.len()
    ))
}

/// The realm's rules and the clock.
#[derive(Clone, Copy)]
pub struct Rules<'a> {
    /// `realmAnchorValues()`.
    pub realm_anchors: &'a [String],
    /// `certificate_trust.applies('saml-signer')`.
    pub paranoid: bool,
    pub policy: &'a XmlPolicy,
    /// `applications.samlCertificateProblem()`: why a certificate may not be
    /// registered as one that signs.
    pub signer_problem: &'a dyn Fn(&str) -> Option<String>,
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
    /// A refusal that says why, and that nothing was changed.
    #[tracing::instrument(level = "debug", skip(why, sentence))]
    pub fn new(
        code: ErrorCode,
        why: impl Into<String>,
        sentence: impl Into<String>,
    ) -> Refused {
        Refused {
            code,
            why: why.into(),
            sentence: format!(
                "{} Nothing on the entry was changed.",
                sentence.into()
            ),
        }
    }

    /// The `protocol.failure` row's summary (`refreshRefused()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn summary(&self, identifier: &str) -> String {
        format!(
            "the service provider metadata for {} was not refreshed: {}",
            if identifier.is_empty() {
                "(unnamed)"
            } else {
                identifier
            },
            self.why
        )
    }
}

/// What a consumed document makes of the entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    /// Each attribute's new value; '' or an empty list takes it off
    /// (`replaceSamlMetadataFields()`'s `replacements`).
    pub replacements: Map<String, Json>,
    /// The addresses the LAST document wrote, which go unless this one names
    /// them again: `samlAssertionConsumerService`'s, then
    /// `samlSingleLogoutService`'s.
    pub retire_acs: Vec<String>,
    pub retire_slo: Vec<String>,
    /// The answer, `ok` and `message` in it.
    pub answer: Map<String, Json>,
}

fn list(values: &[String]) -> Json {
    json!(values)
}

fn flag(value: bool) -> Json {
    json!(if value { "TRUE" } else { "FALSE" })
}

/// Which anchor a document is held to, and what becomes the entry's.
struct Vouched {
    signature: &'static str,
    /// `samlSpMetadataSigningCertificate`'s new value, or ''.
    pin: String,
    /// Whether an anchor was configured at all.
    anchored: bool,
}

/// THE SIGNATURE (`consume()`'s middle). With an anchor the document must be
/// signed by one. Under paranoid PKI mode a hand-registered signing
/// certificate stands in for an anchor, and an administrator's own unsigned
/// document that still names the anchor is taken; one nobody asked for is
/// refused where there is none.
fn vouched_for(
    xml: &str,
    r: &Read,
    fields: &Map<String, Json>,
    origin: Origin,
    rules: &Rules<'_>,
) -> Result<Vouched, Refused> {
    let quiet = origin == Origin::Background;
    let mut anchors = trust_anchors(
        &first_of(fields.get("samlSpMetadataSigningCertificate")),
        rules.realm_anchors,
        rules.policy,
    );
    let mut hand_set = false;
    if rules.paranoid && anchors.is_empty() {
        anchors = values_of(fields.get("samlSigningCertificate"))
            .iter()
            .map(|v| strip_pem(v))
            .filter(|v| !v.is_empty())
            .collect();
        hand_set = !anchors.is_empty();
    }
    let unverified = if r.parsed.signed {
        "signed-not-verified"
    } else {
        "unsigned"
    };
    let pinned = |anchor: String| if hand_set { anchor } else { String::new() };
    if rules.paranoid && !quiet && !r.parsed.signed {
        if let Some(kept) = kept_anchor(&r.parsed, &anchors, rules) {
            return Ok(Vouched {
                signature: unverified,
                pin: pinned(kept),
                anchored: true,
            });
        }
    }
    if !anchors.is_empty() {
        let anchor =
            verified_by(xml, r, &anchors, rules.policy).map_err(|why| {
                Refused::new(
                    codes::STS_SAML_0065,
                    format!("the document's signature was not verified: {why}"),
                    format!(
                        "This service provider's metadata must be signed by a \
                         trust anchor ({} configured: \
                         samlSpMetadataSigningCertificate on the entry and \
                         saml2.metadataTrustAnchors), and {why}.{}",
                        anchors.len(),
                        if rules.paranoid && !quiet {
                            " To trust a different key, set \
                             samlSpMetadataSigningCertificate on the \
                             application."
                        } else {
                            ""
                        }
                    ),
                )
            })?;
        return Ok(Vouched {
            signature: "verified",
            pin: pinned(anchor),
            anchored: true,
        });
    }
    if rules.paranoid && quiet {
        return Err(Refused::new(
            codes::STS_SAML_0118,
            "no trust anchor is configured, so nothing vouches for a \
             document nobody asked for",
            "Under paranoid PKI mode metadata fetched in the background must \
             be signed by a trust anchor, and none is configured: an \
             administrator gives the document, asks for the fetch, or sets \
             samlSpMetadataSigningCertificate on the entry or \
             saml2.metadataTrustAnchors.",
        ));
    }
    Ok(Vouched {
        signature: unverified,
        pin: String::new(),
        anchored: false,
    })
}

/// `keptAnchor()`: an unsigned document from an administrator may stand
/// where the realm has no anchor of its own and the document names no
/// signing key ('') or still names the entry's anchor (that one).
fn kept_anchor(
    parsed: &Parsed,
    anchors: &[String],
    rules: &Rules<'_>,
) -> Option<String> {
    if anchors.is_empty() || !rules.realm_anchors.is_empty() {
        return None;
    }
    let named: Vec<String> = parsed
        .signing_certificates
        .iter()
        .map(|v| strip_pem(v))
        .collect();
    if named.is_empty() {
        return Some(String::new());
    }
    anchors.iter().find(|one| named.contains(one)).cloned()
}

/// `consume(identifier, xml, how, actor, family)` up to the write: what the
/// document makes of the entry whose `fields` these are. `family` is the
/// console page's own, and must be one the application is declared for.
#[tracing::instrument(level = "debug", skip(fields, xml, rules))]
pub fn plan(
    identifier: &str,
    fields: &Map<String, Json>,
    xml: &str,
    how: &str,
    family: Option<Family>,
    origin: Origin,
    rules: &Rules<'_>,
) -> Result<Plan, Refused> {
    let names: Vec<String> = std::iter::once(identifier.to_string())
        .chain(values_of(fields.get("samlEntityId")))
        .collect();
    let declared = values_of(fields.get("appAllowedProtocol"));
    if let Some(asked) = family {
        if !declared.iter().any(|one| one == asked.id()) {
            return Err(Refused::new(
                codes::STS_SAML_0052,
                "the requested metadata family is not declared on this \
                 application",
                format!(
                    "This application is not declared for {}, so metadata \
                     cannot be imported for that family.",
                    asked.id()
                ),
            ));
        }
    }
    let family = family.unwrap_or_else(|| Family::of(fields));
    let mut r = read(xml, &names, family).map_err(|why| {
        Refused::new(
            codes::STS_SAML_0052,
            format!("the metadata document is unusable: {why}"),
            format!("The metadata document is unusable: {why}."),
        )
    })?;
    if !names.contains(&r.parsed.entity_id) {
        let described = &r.parsed.entity_id;
        return Err(Refused::new(
            codes::STS_SAML_0066,
            format!("the document describes \"{described}\""),
            format!(
                "The document describes the entityID \"{described}\", which \
                 is not this application (\"{identifier}\"). Consuming it \
                 would register another service provider's keys and \
                 endpoints here."
            ),
        ));
    }
    let until = r.parsed.valid_until.clone();
    if instant_of(&until).is_some_and(|at| at <= rules.now_ms) {
        return Err(Refused::new(
            codes::STS_SAML_0068,
            format!("the document expired at {until}"),
            format!(
                "The document's validUntil ({until}) has passed, so it is \
                 expired (saml-metadata-2.0-os section 2.2.1)."
            ),
        ));
    }
    let vouched = vouched_for(xml, &r, fields, origin, rules)?;
    let mut skipped = std::mem::take(&mut r.parsed.skipped);
    let mut parsed = r.parsed;
    if !parsed.certificate.is_empty() {
        match certificate_problem(&parsed.certificate) {
            Some(bad) if parsed.certificate_use != "encryption" => {
                skipped.push(format!(
                    "the unqualified key is not an encryption key: {bad}"
                ));
                parsed.certificate.clear();
            }
            Some(bad) => {
                return Err(Refused::new(
                    codes::STS_SAML_0053,
                    format!(
                        "the metadata carries a certificate this service \
                         cannot use: {bad}"
                    ),
                    format!(
                        "The metadata carries an encryption certificate this \
                         service cannot use: {bad}."
                    ),
                ));
            }
            None => {}
        }
    }
    let mut signing = Vec::new();
    for one in std::mem::take(&mut parsed.signing_certificates) {
        match (rules.signer_problem)(&one) {
            Some(problem) => skipped.push(format!(
                "a signing certificate was not registered: {problem}"
            )),
            None => signing.push(one),
        }
    }
    let named = signing
        .first()
        .filter(|_| {
            rules.paranoid
                && origin == Origin::Administrator
                && !vouched.anchored
        })
        .cloned()
        .unwrap_or_default();
    Ok(Plan {
        replacements: replacements(
            &parsed, &signing, &vouched, &named, xml, how, rules,
        ),
        retire_acs: values_of(fields.get("samlAcsEndpoint"))
            .iter()
            .map(|row| row.rsplit(' ').next().unwrap_or("").to_string())
            .collect(),
        retire_slo: values_of(fields.get("samlSloEndpoint"))
            .iter()
            .map(|row| row.split(' ').nth(1).unwrap_or("").to_string())
            .collect(),
        answer: answer(
            identifier,
            &parsed,
            &signing,
            vouched.signature,
            !named.is_empty(),
            how,
            &skipped,
        ),
    })
}

fn replacements(
    parsed: &Parsed,
    signing: &[String],
    vouched: &Vouched,
    named: &str,
    xml: &str,
    how: &str,
    rules: &Rules<'_>,
) -> Map<String, Json> {
    let or_dash = |s: &str| if s.is_empty() { "-" } else { s }.to_string();
    let acs: Vec<String> = parsed
        .acs_endpoints
        .iter()
        .map(|e| {
            let index = or_dash(&e.index);
            format!("{index} {} {} {}", e.is_default, e.binding, e.location)
        })
        .collect();
    let slo: Vec<String> = parsed
        .slo_endpoints
        .iter()
        .map(|e| {
            let row = format!("{} {}", e.binding, e.location);
            if e.response_location.is_empty() {
                row
            } else {
                format!("{row} {}", e.response_location)
            }
        })
        .collect();
    let encrypts = !parsed.certificate.is_empty()
        && parsed.certificate_use == "encryption";
    let mut out = Map::new();
    let mut put = |name: &str, value: Json| {
        out.insert(name.to_string(), value);
    };
    put("samlSpMetadata", json!(xml));
    put("samlAcsEndpoint", list(&acs));
    put("samlSloEndpoint", list(&slo));
    put("samlAssertionConsumerService", list(&parsed.acs));
    put("samlSingleLogoutService", list(&parsed.slo));
    put("samlSpNameIdFormat", list(&parsed.name_id_formats));
    put(
        "samlSpAuthnRequestsSigned",
        flag(parsed.authn_requests_signed),
    );
    put(
        "samlSpWantAssertionsSigned",
        flag(parsed.want_assertions_signed),
    );
    put("samlSpWantAssertionsEncrypted", flag(encrypts));
    put("samlSpMetadataValidUntil", json!(parsed.valid_until));
    put("samlSpMetadataCacheDuration", json!(parsed.cache_duration));
    put(
        "samlSpMetadataConsumedAt",
        json!(format!("{} {how}", iso(rules.now_ms))),
    );
    put("samlSpMetadataSignature", json!(vouched.signature));
    // A document naming no signing key leaves the ones the entry has.
    if !signing.is_empty() {
        put("samlSigningCertificate", list(signing));
    }
    let pin = if named.is_empty() {
        &vouched.pin
    } else {
        named
    };
    if !pin.is_empty() {
        put("samlSpMetadataSigningCertificate", json!(pin));
    }
    if !parsed.certificate.is_empty() {
        put("samlEncryptionCertificate", json!(parsed.certificate));
    }
    out
}

fn answer(
    identifier: &str,
    parsed: &Parsed,
    signing: &[String],
    signature: &str,
    named: bool,
    how: &str,
    skipped: &[String],
) -> Map<String, Json> {
    let has_certificate = !parsed.certificate.is_empty();
    let message = format!(
        "The metadata was consumed: {} assertion consumer service(s) and {} \
         single logout service(s) are now REGISTERED and used, {} signing \
         certificate(s) verify this service provider's requests{}. The \
         document's own signature: {signature}.{}{}",
        parsed.acs_endpoints.len(),
        parsed.slo_endpoints.len(),
        signing.len(),
        if has_certificate {
            format!(
                ", its {} certificate is what an assertion is encrypted to",
                parsed.certificate_use
            )
        } else {
            String::new()
        },
        if named {
            " Its first signing certificate is now this application's trust \
             anchor."
        } else {
            ""
        },
        if skipped.is_empty() {
            String::new()
        } else {
            format!(" Not registered: {}.", skipped.join("; "))
        }
    );
    let said = json!({
        "ok": true,
        "application": identifier,
        "how": how,
        "entityId": parsed.entity_id,
        "signature": signature,
        "certificateUse":
            if has_certificate { parsed.certificate_use } else { "" },
        "signingCertificates": signing.len(),
        "assertionConsumerServices": parsed.acs,
        "singleLogoutServices": parsed.slo,
        "nameIdFormats": parsed.name_id_formats,
        "authnRequestsSigned": parsed.authn_requests_signed,
        "wantAssertionsSigned": parsed.want_assertions_signed,
        "validUntil": parsed.valid_until,
        "cacheDuration": parsed.cache_duration,
        "skipped": skipped,
        "message": message,
    });
    match said {
        Json::Object(said) => said,
        _ => Map::new(),
    }
}

/// `verifyMetadataSignature()` for an answer a request's lookup fetched:
/// against the REALM's anchors only, before an application exists to hold
/// it to one of its own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn vouched_by_realm(
    xml: &str,
    entity_id: &str,
    rules: &Rules<'_>,
) -> Result<(), String> {
    let r = read(xml, &[entity_id.to_string()], Family::Saml2)?;
    let anchors = trust_anchors("", rules.realm_anchors, rules.policy);
    verified_by(xml, &r, &anchors, rules.policy).map(|_| ())
}

/// `mdqUrlFor(entityId)`: the Metadata Query URL, '' where there is none.
#[tracing::instrument(level = "debug")]
pub fn mdq_url(base: &str, entity_id: &str) -> String {
    let base = trim(base).trim_end_matches('/');
    if base.is_empty() || entity_id.is_empty() {
        return String::new();
    }
    format!(
        "{base}/entities/{}",
        crate::binding::encode_uri_component(entity_id)
    )
}

/// How current what an entry holds is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Freshness {
    /// `none`, `fresh`, `stale` or `expired`.
    pub state: &'static str,
    pub consumed_at: String,
    pub how: String,
    pub valid_until: String,
    pub expires_at: String,
    pub cache_duration: String,
    pub stale_at: String,
    /// Whether it can be fetched again.
    pub refreshable: bool,
    pub source: String,
    pub why: String,
}

impl Freshness {
    /// `freshness(fields, now)`. `mdq_base` is `saml2.mdqBaseUrl`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(
        fields: &Map<String, Json>,
        mdq_base: &str,
        now_ms: i64,
    ) -> Freshness {
        let get = |name: &str| first_of(fields.get(name));
        let consumed = get("samlSpMetadataConsumedAt");
        let mut parts = consumed.split(' ');
        let at = instant_of(parts.next().unwrap_or(""));
        let how = parts.next().unwrap_or("").to_string();
        let valid_until = get("samlSpMetadataValidUntil");
        let expires = instant_of(&valid_until);
        let cache_duration = get("samlSpMetadataCacheDuration");
        let url = get("samlSpMetadataUrl");
        let mut out = Freshness {
            state: "none",
            expires_at: expires.map(iso).unwrap_or_default(),
            valid_until,
            refreshable: !url.is_empty()
                || (how == "mdq" && !mdq_url(mdq_base, "x").is_empty()),
            source: if url.is_empty() {
                how.clone()
            } else {
                "url".to_string()
            },
            how,
            cache_duration,
            ..Freshness::default()
        };
        let Some(consumed_at) = at else {
            out.why = "no metadata has been consumed".to_string();
            return out;
        };
        out.consumed_at = iso(consumed_at);
        // With no cacheDuration, half of what is left of its validity.
        let stale = duration_ms(&out.cache_duration)
            .map(|ms| consumed_at.saturating_add(ms as i64))
            .or(expires.map(|e| consumed_at + (e - consumed_at) / 2));
        out.stale_at = stale.map(iso).unwrap_or_default();
        if expires.is_some_and(|e| e <= now_ms) {
            out.state = "expired";
            out.why = format!(
                "the consumed metadata expired at {} (its effective \
                 validUntil) and must be refreshed",
                out.expires_at
            );
        } else if stale.is_some_and(|s| s <= now_ms) {
            out.state = "stale";
            out.why = format!(
                "the consumed metadata is past its cacheDuration (stale \
                 since {}) and {}; it is still used until {}",
                out.stale_at,
                if out.refreshable {
                    "is due to be fetched again"
                } else {
                    "was uploaded, so nothing here can fetch it again"
                },
                if out.expires_at.is_empty() {
                    "replaced"
                } else {
                    &out.expires_at
                }
            );
        } else {
            out.state = "fresh";
        }
        out
    }

    /// Whether the refresh job fetches it.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn is_due(&self) -> bool {
        self.refreshable && matches!(self.state, "stale" | "expired")
    }

    /// As the console reads it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn to_json(&self) -> Json {
        json!({
            "state": self.state,
            "consumedAt": self.consumed_at,
            "how": self.how,
            "validUntil": self.valid_until,
            "expiresAt": self.expires_at,
            "cacheDuration": self.cache_duration,
            "staleAt": self.stale_at,
            "refreshable": self.refreshable,
            "source": self.source,
            "why": self.why,
        })
    }
}

/// `mergeRefusal(mine, theirs)`: two nodes' rows about one entityID: the
/// later one, with the earlier first time and the larger count.
#[tracing::instrument(level = "debug", skip_all)]
pub fn merge_refusal(mine: &Json, theirs: &Json) -> Json {
    let text = |row: &Json, name: &str| {
        row[name].as_str().unwrap_or_default().to_string()
    };
    let (a, b) = (text(mine, "lastAt"), text(theirs, "lastAt"));
    // Any order the two nodes agree on.
    let (own, other) = (mine.to_string(), theirs.to_string());
    let later = if a > b || (a == b && own >= other) {
        mine
    } else {
        theirs
    };
    let mut out = later.clone();
    let firsts = [text(mine, "firstAt"), text(theirs, "firstAt")];
    if let Some(first) = firsts.iter().filter(|at| !at.is_empty()).min() {
        out["firstAt"] = json!(first);
    }
    let count = |row: &Json| row["count"].as_f64().unwrap_or(0.0);
    out["count"] = json!(count(mine).max(count(theirs)) as i64);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP: &str = "https://sp.example/metadata";
    const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    const NOW: i64 = 1_800_000_000_000;

    fn document(root: &str, inside: &str) -> String {
        format!(
            "<md:EntityDescriptor \
             xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
             entityID=\"{SP}\"{root}><md:SPSSODescriptor \
             AuthnRequestsSigned=\"1\" protocolSupportEnumeration=\"\
             urn:oasis:names:tc:SAML:2.0:protocol\">{inside}\
             </md:SPSSODescriptor></md:EntityDescriptor>"
        )
    }

    fn planned(
        fields: Json,
        xml: &str,
        paranoid: bool,
        origin: Origin,
    ) -> Result<Plan, Refused> {
        let policy = XmlPolicy::default();
        let rules = Rules {
            realm_anchors: &[],
            paranoid,
            policy: &policy,
            signer_problem: &|_| None,
            now_ms: NOW,
        };
        let fields = fields.as_object().cloned().unwrap_or_default();
        plan(SP, &fields, xml, "upload", None, origin, &rules)
    }

    #[test]
    fn a_duration_is_read_as_node_reads_it() {
        for (text, ms) in [
            ("PT1H", Some(3_600_000.0)),
            ("P1Y2M3DT4H5M6.5S", Some(36_993_906_500.0)),
            ("P0D", Some(0.0)),
            ("P", None),
            ("PT", None),
            ("P1DT", None),
            ("-P1D", None),
            ("P1M1Y", None),
            ("PT1.5H", None),
            ("P1001Y", None),
        ] {
            assert_eq!(duration_ms(text), ms, "{text}");
        }
    }

    #[test]
    fn what_a_document_names_replaces_what_the_last_one_did() {
        let xml = document(
            " cacheDuration=\"P1D\"",
            &format!(
                "<md:AssertionConsumerService Binding=\"{POST}\" \
                 Location=\"https://sp.example/new\" index=\"3\" \
                 isDefault=\"true\"/><md:AssertionConsumerService \
                 Binding=\"{POST}\" Location=\"javascript:x\"/>"
            ),
        );
        let fields = json!({
            "samlAcsEndpoint": [format!("0 - {POST} https://sp.example/old")],
        });
        let done = planned(fields, &xml, false, Origin::Administrator).unwrap();
        assert_eq!(done.retire_acs, ["https://sp.example/old"]);
        assert_eq!(
            done.replacements["samlAcsEndpoint"],
            json!([format!("3 true {POST} https://sp.example/new")])
        );
        assert_eq!(done.replacements["samlSpAuthnRequestsSigned"], "TRUE");
        // It names no key, so the entry keeps the ones it has.
        assert!(!done.replacements.contains_key("samlSigningCertificate"));
        assert_eq!(done.answer["signature"], "unsigned");
        assert_eq!(done.answer["skipped"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_document_about_another_or_an_expired_one_is_refused() {
        let xml = document(" validUntil=\"2001-01-01T00:00:00Z\"", "");
        let why = planned(json!({}), &xml, false, Origin::Administrator);
        assert_eq!(why.unwrap_err().code, codes::STS_SAML_0068);
        let xml = document("", "").replace(SP, "https://other.example/");
        let why = planned(json!({}), &xml, false, Origin::Administrator);
        assert_eq!(why.unwrap_err().code, codes::STS_SAML_0066);
    }

    #[test]
    fn nobody_vouches_for_a_document_nobody_asked_for() {
        let xml = document("", "");
        assert!(planned(json!({}), &xml, true, Origin::Administrator).is_ok());
        let why = planned(json!({}), &xml, true, Origin::Background);
        assert_eq!(why.unwrap_err().code, codes::STS_SAML_0118);
        assert!(planned(json!({}), &xml, false, Origin::Background).is_ok());
    }

    #[test]
    fn it_is_stale_before_it_has_expired() {
        let at = |now: i64| {
            let fields = json!({
                "samlSpMetadataConsumedAt": "2026-01-01T00:00:00.000Z url",
                "samlSpMetadataValidUntil": "2026-01-03T00:00:00Z",
                "samlSpMetadataUrl": "https://sp.example/metadata",
            });
            Freshness::of(fields.as_object().unwrap(), "", now)
        };
        let start = instant_of("2026-01-01T00:00:00Z").unwrap();
        let day = 86_400_000;
        assert_eq!(at(start + 1).state, "fresh");
        assert_eq!(at(start + day).state, "stale");
        assert!(at(start + day).is_due());
        assert_eq!(at(start + 2 * day).state, "expired");
    }

    #[test]
    fn two_nodes_rows_about_one_name_come_to_one() {
        let row = |first: &str, last: &str, count: i64| json!({ "firstAt": first, "lastAt": last, "count": count });
        let (a, b) = (row("2", "5", 3), row("1", "4", 7));
        assert_eq!(merge_refusal(&a, &b), row("1", "5", 7));
        assert_eq!(merge_refusal(&b, &a), row("1", "5", 7));
    }
}
