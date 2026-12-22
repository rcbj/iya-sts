// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN APPLICATION ASKS OF ITS MESSAGES (#1668, #1917): the switches and
//! the maps [`encryption`](crate::encryption) and
//! [`integrity`](crate::integrity) read, already resolved, and what the two
//! need of the rest of the service.
//!
//! Node reads each switch where it is used. Here they are read ONCE, into a
//! [`Protection`], so one exchange is held to one set of answers however an
//! administrator changes them while it runs.

use sts_crypto::xml_composites::XmlComposites;
use sts_crypto::xmldsig::XmlPolicy;
use sts_xml::dom::{Document, NodeId};

use crate::request::{first_by_local, text_by_local, trimmed_text};

/// The SOAP Body in either version: what an empty signing map names.
pub(crate) const BODY: &str =
    "/soap11:Envelope/soap11:Body | /soap12:Envelope/soap12:Body";

/// One application's message protection, or the service-wide one for a
/// request that names no application.
///
/// `Default` protects nothing and accepts no ciphertext.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protection {
    /// The application's identifier; empty for none.
    pub application: String,
    /// `wstrust.acceptEncryptedElements`: ciphertext the request map does
    /// not name is accepted too.
    pub accept_encrypted_elements: bool,
    /// `wstrust.encryptRequest`: what the request map names must arrive
    /// encrypted.
    pub encrypt_request: bool,
    /// `wstrustEncryptRequestElements`.
    pub request_elements: Vec<String>,
    /// `wstrust.encryptResponse`.
    pub encrypt_response: bool,
    /// `wstrustEncryptResponseElements`.
    pub response_elements: Vec<String>,
    /// `wstrust.recipientIgnoresKeyUsage`: an answer may be encrypted to a
    /// certificate whose keyUsage does not permit it (#2046).
    pub recipient_ignores_key_usage: bool,
    /// `wstrustEncryptionCertificate`: PEM or base64 DER; empty for none.
    pub encryption_certificate: String,
    /// `wstrustResponseRecipientXPath`; empty for none.
    pub response_recipient_xpath: String,
    /// `wstrust.encryptionAlgorithm`, by name.
    pub encryption_algorithm: String,
    /// `wstrust.keyTransportAlgorithm`, by name.
    pub key_transport_algorithm: String,
    /// `wstrust.signRequest`, by [`signature_required`].
    pub sign_request: bool,
    /// `wstrustSignRequestElements`; empty is the SOAP Body.
    pub sign_request_elements: Vec<String>,
    /// `wstrust.signResponse`.
    pub sign_response: bool,
    /// `wstrustSignResponseElements`; empty is the SOAP Body.
    pub sign_response_elements: Vec<String>,
    /// `wstrust.responseProtectionOrder` is `encrypt-then-sign`.
    pub encrypt_before_signing: bool,
    /// `wstrust.encryptSignature`.
    pub encrypt_signature: bool,
    /// The application holds a decryption key pair of its own, so its
    /// requests are encrypted to that one and not to the realm's.
    pub holds_decryption_key: bool,
}

/// `requiresSignedRequest()`, WHICH FAILS CLOSED: an application whose
/// `wstrustSignRequest` is there and does not parse as a boolean asked for
/// something, and its requests are held to the requirement. `parsed` is the
/// value as the settings read it, `service` the service-wide answer.
#[tracing::instrument(level = "debug")]
pub fn signature_required(
    raw: Option<&str>,
    parsed: Option<bool>,
    service: bool,
) -> bool {
    match raw.filter(|v| !crate::xml_format::js_trim(v).is_empty()) {
        Some(_) => parsed.unwrap_or(true),
        None => service,
    }
}

/// The applications a request may be for.
pub trait Applications: Send + Sync {
    /// The protection of the application an AppliesTo address names
    /// (`forAppliesTo()`, then the entry of that very identifier), and the
    /// service-wide one where the address is empty or names nobody.
    fn protection_of(&self, applies_to: &str) -> Protection;
}

/// What the mode and the settings decide of the cryptography.
#[derive(Clone, Debug, Default)]
pub struct CryptoPolicy {
    /// The XML signatures this realm makes and accepts.
    pub signatures: XmlPolicy,
    /// `mode.usesBrokenAlgorithms()`.
    pub broken_algorithms: bool,
    /// `mode.allowsLegacyHashes()`.
    pub allows_legacy_hashes: bool,
    /// The composite algorithms enabled for WS-Trust.
    pub composites: XmlComposites,
}

/// The address of an AppliesTo: its first Address, or its whole text.
#[tracing::instrument(level = "debug", skip_all)]
pub fn applies_to_address(doc: &Document) -> String {
    let Some(applies) = first_by_local(doc, Document::ROOT, "AppliesTo") else {
        return String::new();
    };
    let address = text_by_local(doc, applies, "Address");
    if address.is_empty() {
        trimmed_text(doc, applies)
    } else {
        address
    }
}

/// The first element child of this name in this namespace.
// A hot path, asked per ciphertext and per header: no span.
pub(crate) fn child_named(
    doc: &Document,
    node: NodeId,
    ns: &str,
    local: &str,
) -> Option<NodeId> {
    doc.children(node).iter().copied().find(|&c| {
        doc.element(c)
            .is_some_and(|e| e.local == local && e.ns.as_deref() == Some(ns))
    })
}

/// Whether a node is this element of this namespace.
// A hot path, asked per ancestor: no span.
pub(crate) fn is_named(
    doc: &Document,
    node: NodeId,
    ns: &str,
    local: &str,
) -> bool {
    doc.element(node)
        .is_some_and(|e| e.local == local && e.ns.as_deref() == Some(ns))
}

/// An attribute by its namespace and local name; empty where it is absent.
// A hot path, asked per ancestor a coverage walk visits: no span.
pub(crate) fn attr_ns<'d>(
    doc: &'d Document,
    node: NodeId,
    ns: &str,
    local: &str,
) -> &'d str {
    doc.element(node)
        .and_then(|e| {
            e.attrs
                .iter()
                .find(|a| a.local == local && a.ns.as_deref() == Some(ns))
        })
        .map_or("", |a| &a.value)
}

/// An attribute by its name as written; empty where it is absent.
// A hot path, for the same reason: no span.
pub(crate) fn attr<'d>(doc: &'d Document, node: NodeId, name: &str) -> &'d str {
    doc.element(node).and_then(|e| e.attr(name)).unwrap_or("")
}

/// A new element, unattached: `prefix` bound to `ns`, and declared by the
/// serializer where nothing around it declares it.
// A hot path, asked per element written: no span.
pub(crate) fn element(
    doc: &mut Document,
    prefix: &str,
    ns: &str,
    local: &str,
) -> Result<NodeId, sts_xml::dom::XmlError> {
    let name = if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    };
    let made = doc.parse_fragment(
        &format!("<{name}/>"),
        &[(prefix.to_string(), ns.to_string())],
    )?;
    made.first()
        .copied()
        .ok_or_else(|| sts_xml::dom::XmlError(format!("no element {name}")))
}

/// Sets a prefixed attribute in a namespace.
// A hot path, asked per element written: no span.
pub(crate) fn set_attr_ns(
    doc: &mut Document,
    node: NodeId,
    (prefix, ns): (&str, &str),
    local: &str,
    value: &str,
) {
    let Some(e) = doc.element_mut(node) else {
        return;
    };
    let held = e
        .attrs
        .iter_mut()
        .find(|a| a.local == local && a.ns.as_deref() == Some(ns));
    match held {
        Some(a) => a.value = value.to_string(),
        None => e.attrs.push(sts_xml::dom::Attribute {
            prefix: Some(prefix.to_string()),
            local: local.to_string(),
            ns: Some(ns.into()),
            value: value.to_string(),
        }),
    }
}
