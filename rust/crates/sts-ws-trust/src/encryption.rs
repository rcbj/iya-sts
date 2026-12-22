// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-SECURITY MESSAGE ENCRYPTION (`ws-trust/ws_encryption.ts`, #1668): a
//! request's encrypted elements opened and put back where they stood, held
//! to what its application's map names, and an answer's elements encrypted
//! to its recipient.
//!
//! An [`Arrival`] is one request as it came: its document, which elements
//! were restored from ciphertext, and what its accepted signature covers. A
//! node of the document keeps its identity while the request is opened, so
//! what was signed and what was encrypted are both answered by NODE.
//!
//! **[`Arrival::open`], [`Arrival::opened_copy`] and [`protect_response`]
//! are CPU work (D22)**: private-key and public-key operations, up to
//! [`MOST_CIPHERTEXTS`] of them. Each takes and answers owned data that is
//! `Send`, so the caller runs it on a crypto thread. Nothing here waits.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use sts_core::errors::codes;
use sts_core::secrets::node_base64;
use sts_crypto::wss_keys::{
    wss_certificate_handles, wss_issuer_serial_handle, wss_key_value_handle,
    wss_thumbprint_sha1,
};
use sts_crypto::xmldsig::{
    read_ws_security_signature, serialize_detached, KeyReference, WSSE_NS,
    WSU_NS,
};
use sts_crypto::xmlenc::{
    self, cipher_by_uri, encrypt_element, recipient_public_key,
    transport_by_uri, DecryptOptions, Decrypted, EncryptOptions,
};
use sts_xml::dom::{Document, NodeId, NodeKind, XmlError, MAX_DEPTH};

use crate::decryption_key::{key_for, DecryptionKeys};
use crate::protection::{
    applies_to_address, attr, attr_ns, child_named, element, is_named,
    set_attr_ns, Applications, CryptoPolicy, Protection,
};
use crate::request::{first_by_local, text_of, trimmed_text};
use crate::soap::{Refusal, TrustFault};
use crate::xml_format::{js_space, js_trim};
use crate::xpath::{select, WSSE11_NS};

const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// XML Encryption 1.0 section 3.5.1's two types.
const ELEMENT: &str = "http://www.w3.org/2001/04/xmlenc#Element";
const CONTENT: &str = "http://www.w3.org/2001/04/xmlenc#Content";
/// The prefix and the namespace of the elements this module wraps a
/// fragment in, which no caller's prefix may be.
const HOLDER: &str = "iyaWsEncryptionHolder";
const FRAGMENT: &str = "urn:iya-sts:ws-encryption:fragment";
const BASE64: &str = "http://docs.oasis-open.org/wss/2004/01/\
     oasis-200401-wss-soap-message-security-1.0#Base64Binary";
const THUMBPRINT: &str = "http://docs.oasis-open.org/wss/\
     oasis-wss-soap-message-security-1.1#ThumbprintSHA1";

/// The most ciphertexts in one request, each a private-key operation taken
/// before the requester is authenticated.
pub const MOST_CIPHERTEXTS: usize = 64;
/// How deep one ciphertext may stand inside another.
const MOST_ROUNDS: usize = 8;

const NOT_ITS_KEY: &str =
    "the request was encrypted to a key it may not be opened with";

type Held<T> = Result<T, Refusal>;

fn failed_check(reason: impl Into<String>) -> Refusal {
    Refusal::protection(
        codes::STS_WSTRUST_0075,
        TrustFault::FailedCheck,
        reason,
    )
}

fn not_named(reason: impl Into<String>) -> Refusal {
    Refusal::protection(
        codes::STS_WSTRUST_0080,
        TrustFault::InvalidRequest,
        reason,
    )
}

fn not_sealed(reason: impl Into<String>) -> Refusal {
    Refusal::protection(
        codes::STS_WSTRUST_0077,
        TrustFault::RequestFailed,
        reason,
    )
}

/// The id a signature's Reference resolves an element by.
// A hot path, asked per ancestor a coverage walk visits: no span.
fn id_of(doc: &Document, node: NodeId) -> &str {
    [
        attr_ns(doc, node, WSU_NS, "Id"),
        attr(doc, node, "Id"),
        attr(doc, node, "ID"),
    ]
    .into_iter()
    .find(|id| !id.is_empty())
    .unwrap_or("")
}

/// What an accepted signature references: the ids, and the id of the token
/// its key reference names.
#[derive(Debug, Default)]
struct SignedIds {
    ids: HashSet<String>,
    own: String,
}

impl SignedIds {
    fn of(doc: &Document, crypto: &CryptoPolicy) -> SignedIds {
        let xml = serialize_document(doc);
        let read = read_ws_security_signature(&xml, &crypto.signatures);
        if !read.ok {
            return SignedIds::default();
        }
        let bare = |id: &str| id.strip_prefix('#').unwrap_or(id).to_string();
        SignedIds {
            ids: read.references.iter().flatten().map(|r| bare(r)).collect(),
            own: match &read.key_reference {
                Some(KeyReference::Token { id, .. }) => bare(id),
                _ => String::new(),
            },
        }
    }
}

/// What the accepted signature covers.
#[derive(Debug)]
enum Covering {
    /// It verified over the message as it arrived: the nodes it references,
    /// and the token its key reference names.
    Nodes {
        nodes: HashSet<NodeId>,
        own: Option<NodeId>,
    },
    /// It verified over the opened copy (signed, then encrypted), so its
    /// ids are the plaintext's and are read once the request is opened.
    Opened(OnceLock<SignedIds>),
}

/// The document as text, each prefix declared where it is used.
// A hot path of every step: no span.
pub(crate) fn serialize_document(doc: &Document) -> String {
    doc.children(Document::ROOT)
        .iter()
        .map(|&node| serialize_detached(doc, node))
        .collect()
}

/// One request, from its arrival to its answer.
#[derive(Debug)]
pub struct Arrival {
    doc: Document,
    /// The elements put back in place of ciphertext, each with the nodes it
    /// replaced: the EncryptedData, and the EncryptedHeader around it.
    restored: HashMap<NodeId, Vec<NodeId>>,
    covering: Option<Covering>,
}

impl Arrival {
    /// A request that has been read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(doc: Document) -> Arrival {
        Arrival {
            doc,
            restored: HashMap::new(),
            covering: None,
        }
    }

    /// The document: as it arrived, and after [`Arrival::open`] with its
    /// ciphertext replaced.
    // A hot path of every reader: no span.
    pub fn document(&self) -> &Document {
        &self.doc
    }

    /// `hasCiphertext()`: whether there is an element to open.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn has_ciphertext(&self) -> bool {
        !ciphertexts(&self.doc).is_empty()
    }

    /// `openedCopyOrWhy()`: another reading of the request, every ciphertext
    /// opened, for a signature made before the encryption or encrypted
    /// itself. The request is not changed and no map is applied.
    ///
    /// CPU work (D22).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opened_copy(
        &self,
        keys: &dyn DecryptionKeys,
        crypto: &CryptoPolicy,
    ) -> Held<Arrival> {
        let mut copy = Arrival::new(self.doc.clone());
        copy.decrypt_all(keys, crypto)?;
        Ok(copy)
    }

    /// `decryptsBeforeVerifying()`: which reading the signature is taken
    /// from first. WS-Security 1.1 section 5.2: each step is prepended to
    /// the header, so a receiver takes its elements in order. An encryption
    /// element ahead of the `ds:Signature`, or no signature to be seen,
    /// means it was made before the encryption.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decrypts_before_verifying(&self) -> bool {
        if !self.has_ciphertext() {
            return false;
        }
        let doc = &self.doc;
        let security = first_by_local(doc, Document::ROOT, "Security");
        for &kid in security.map_or(&[][..], |s| doc.children(s)) {
            if is_named(doc, kid, DS, "Signature") {
                return false;
            }
            if doc.element(kid).is_some_and(|e| {
                e.ns.as_deref() == Some(XENC) || e.local == "EncryptedHeader"
            }) {
                return true;
            }
        }
        true
    }

    /// `markSigned()`: the request's signature was ACCEPTED, over the
    /// message as it arrived or over its opened copy. Taken before
    /// [`Arrival::open`], while the signed nodes stand where they were
    /// signed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mark_signed(&mut self, over_opened: bool, crypto: &CryptoPolicy) {
        if over_opened {
            self.covering = Some(Covering::Opened(OnceLock::new()));
            return;
        }
        let read = SignedIds::of(&self.doc, crypto);
        let mut nodes = HashSet::new();
        let mut own = None;
        for node in self.doc.descendants(Document::ROOT) {
            let id = id_of(&self.doc, node);
            if id.is_empty() {
                continue;
            }
            if read.ids.contains(id) {
                nodes.insert(node);
            }
            if id == read.own {
                own = Some(node);
            }
        }
        self.covering = Some(Covering::Nodes { nodes, own });
    }

    /// Whether a signature was accepted ([`Arrival::mark_signed`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn signature_accepted(&self) -> bool {
        self.covering.is_some()
    }

    /// `coveredBySignature()`: whether the accepted signature vouches for an
    /// element: it is a part the signature references, or inside one, or it
    /// is the very token the signature's key reference names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn covered_by_signature(
        &self,
        node: NodeId,
        crypto: &CryptoPolicy,
    ) -> bool {
        let Some(covering) = &self.covering else {
            return false;
        };
        let covers = |at: NodeId| match covering {
            Covering::Opened(read) => {
                let read =
                    read.get_or_init(|| SignedIds::of(&self.doc, crypto));
                let id = id_of(&self.doc, at);
                !id.is_empty()
                    && (read.ids.contains(id) || (at == node && id == read.own))
            }
            Covering::Nodes { nodes, own } => {
                nodes.contains(&at)
                    || (at == node && *own == Some(at))
                    || self
                        .restored
                        .get(&at)
                        .is_some_and(|f| f.iter().any(|n| nodes.contains(n)))
            }
        };
        let mut at = Some(node);
        while let Some(current) = at {
            if self.doc.element(current).is_none() {
                return false;
            }
            if covers(current) {
                return true;
            }
            at = self.doc.parent(current);
        }
        false
    }

    /// `openRequest()`: every ciphertext replaced by what it holds, and the
    /// request held to its application's encryption. `opened` is asked once
    /// the ciphertext is open and before any setting is applied, with what
    /// the caller holds the plaintext to. The answer is the protection of
    /// the application the OPENED request names, for the rest of the
    /// exchange.
    ///
    /// CPU work (D22).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(
        &mut self,
        applications: &dyn Applications,
        keys: &dyn DecryptionKeys,
        crypto: &CryptoPolicy,
        opened: impl FnOnce(&Document) -> Option<Refusal>,
    ) -> Held<Protection> {
        const NO_MAP: &str = "the request carries ciphertext, and no request \
             map names an element it may stand for";
        let encrypted = self.has_ciphertext();
        let named = first_by_local(&self.doc, Document::ROOT, "AppliesTo");
        if encrypted && named.is_some() {
            let visible =
                applications.protection_of(&applies_to_address(&self.doc));
            if !visible.accept_encrypted_elements
                && visible.request_elements.is_empty()
            {
                return Err(not_named(NO_MAP));
            }
        }
        let mut owners = Vec::new();
        if encrypted {
            owners = self.decrypt_all(keys, crypto)?;
            if let Some(refusal) = opened(&self.doc) {
                return Err(refusal);
            }
        }
        // Read from the opened request: an AppliesTo inside the ciphertext
        // names the application only now.
        let app = applications.protection_of(&applies_to_address(&self.doc));
        if encrypted {
            held_to_its_key(&owners, &app)?;
            if !app.accept_encrypted_elements {
                if app.request_elements.is_empty() {
                    return Err(not_named(NO_MAP));
                }
                self.named_by_map(&app.request_elements)?;
            }
        }
        if app.encrypt_request {
            self.enforce(&app.request_elements)?;
        }
        Ok(app)
    }

    /// `namedByMap()`: every element restored from ciphertext is one the map
    /// selects, or inside one.
    fn named_by_map(&self, paths: &[String]) -> Held<()> {
        let mut selected = HashSet::new();
        for path in paths {
            selected.extend(select(&self.doc, path)?);
        }
        for node in self.doc.descendants(Document::ROOT) {
            if !self.restored.contains_key(&node) {
                continue;
            }
            let mut at = Some(node);
            let mut named = false;
            while let (Some(current), false) = (at, named) {
                named = selected.contains(&current);
                at = self.doc.parent(current);
            }
            // An element restored inside a restored one is named by what
            // names that one, which the walk above has just asked.
            if !named {
                let local =
                    self.doc.element(node).map_or("", |e| e.local.as_str());
                return Err(not_named(format!(
                    "the request carries ciphertext that stands for {local}, \
                     which no request map expression selects"
                )));
            }
        }
        Ok(())
    }

    /// `enforce()`: everything the map selects arrived encrypted.
    fn enforce(&self, paths: &[String]) -> Held<()> {
        if paths.is_empty() {
            return Err(failed_check(
                "request encryption is on and no element is named",
            ));
        }
        for path in paths {
            let found = select(&self.doc, path)?;
            if found.is_empty() {
                return Err(failed_check(
                    "the expression matched nothing that was encrypted",
                ));
            }
            if !found.iter().all(|&node| self.was_restored(node)) {
                return Err(failed_check(
                    "the expression matched an element that arrived in the \
                     clear",
                ));
            }
        }
        Ok(())
    }

    fn was_restored(&self, node: NodeId) -> bool {
        let mut at = Some(node);
        while let Some(current) = at {
            if self.restored.contains_key(&current) {
                return true;
            }
            at = self.doc.parent(current);
        }
        false
    }

    /// `decryptAll()`: whose key opened each ciphertext, `""` for the
    /// realm's.
    fn decrypt_all(
        &mut self,
        keys: &dyn DecryptionKeys,
        crypto: &CryptoPolicy,
    ) -> Held<Vec<String>> {
        let mut owners = Vec::new();
        for _ in 0..MOST_ROUNDS {
            let nodes = ciphertexts(&self.doc);
            if nodes.is_empty() {
                return Ok(owners);
            }
            if owners.len() + nodes.len() > MOST_CIPHERTEXTS {
                return Err(failed_check(format!(
                    "the request carries more than {MOST_CIPHERTEXTS} \
                     ciphertexts"
                )));
            }
            for node in nodes {
                owners.push(self.decrypt_one(node, keys, crypto)?);
            }
        }
        Err(failed_check(
            "the ciphertext is nested more than eight deep",
        ))
    }

    fn decrypt_one(
        &mut self,
        node: NodeId,
        keys: &dyn DecryptionKeys,
        crypto: &CryptoPolicy,
    ) -> Held<String> {
        const NOT_XML: &str = "a ciphertext opened to something that is not \
             XML";
        const NOT_ELEMENT: &str = "a ciphertext opened to something that is \
             not an element";
        let doc = &self.doc;
        let parent = doc.parent(node);
        // WS-Security 1.1 section 9.3: a header encrypted as a whole takes
        // the EncryptedHeader's place.
        let target = parent
            .filter(|&p| is_named(doc, p, WSSE11_NS, "EncryptedHeader"))
            .unwrap_or(node);
        // An EncryptedHeader holds one header: a second EncryptedData in it
        // has no place left to go.
        let Some(context) = doc.parent(target) else {
            return Err(failed_check(NOT_ELEMENT));
        };
        let scope = doc.in_scope(context);
        let (opened, owner) = open_one(doc, node, &scope, keys, crypto);
        if !opened.ok || opened.xml.is_empty() {
            let why = if opened.why.is_empty() {
                String::new()
            } else {
                format!(": {}", opened.why)
            };
            return Err(failed_check(format!(
                "a ciphertext would not open with this realm's keys{why}"
            )));
        }
        let is_element = attr(doc, node, "Type") == ELEMENT || target != node;
        let above = depth(doc, context);
        let bindings: Vec<_> =
            scope.into_iter().filter(|(_, ns)| !ns.is_empty()).collect();
        let kids = self
            .doc
            .parse_fragment(&opened.xml, &bindings)
            .map_err(|_| failed_check(NOT_XML))?;
        let doc = &mut self.doc;
        let elements =
            kids.iter().filter(|&&k| doc.element(k).is_some()).count();
        let loose = kids.iter().any(|&k| match doc.kind(k) {
            NodeKind::Element(_) => false,
            NodeKind::Text(t) => !js_trim(t).is_empty(),
            _ => true,
        });
        // Type Element is one element and nothing else (section 3.5.1); an
        // EncryptedHeader opens to one header.
        if is_element && (elements != 1 || loose) {
            return Err(failed_check(NOT_ELEMENT));
        }
        // The document keeps the depth it was read under: what a ciphertext
        // holds counts from where it is put back.
        if kids.iter().any(|&k| above + height(doc, k) > MAX_DEPTH) {
            return Err(failed_check(format!(
                "a ciphertext opened to elements nested more than {MAX_DEPTH} \
                 deep"
            )));
        }
        let replaced = if target == node {
            vec![node]
        } else {
            vec![target, node]
        };
        for kid in kids {
            doc.insert_before(context, kid, Some(target));
            if doc.element(kid).is_some() {
                self.restored.insert(kid, replaced.clone());
            }
        }
        doc.remove(target);
        Ok(owner)
    }

    /// `signerCertificate()`: the certificate the request's signature names
    /// as an element of the message; empty for none.
    fn signer_certificate(&self, crypto: &CryptoPolicy) -> String {
        let xml = serialize_document(&self.doc);
        let read = read_ws_security_signature(&xml, &crypto.signatures);
        if !read.present || !read.ok {
            return String::new();
        }
        match &read.key_reference {
            // A key identifier or an issuer and serial names a certificate
            // that is not in the message, and a Kerberos token is none.
            Some(
                KeyReference::Thumbprint { .. }
                | KeyReference::Ski { .. }
                | KeyReference::IssuerSerial { .. }
                | KeyReference::Kerberos { .. }
                | KeyReference::KerberosId { .. },
            ) => String::new(),
            Some(KeyReference::Token { cert_b64, .. })
                if !cert_b64.is_empty() =>
            {
                pem_of(cert_b64)
            }
            _ => self.inline_certificate(),
        }
    }

    fn inline_certificate(&self) -> String {
        let doc = &self.doc;
        let security = first_by_local(doc, Document::ROOT, "Security");
        security
            .map_or(&[][..], |s| doc.children(s))
            .iter()
            .filter(|&&kid| is_named(doc, kid, DS, "Signature"))
            .find_map(|&kid| descendant(doc, kid, DS, "X509Certificate"))
            .map(|cert| pem_of(&text_of(doc, cert)))
            .unwrap_or_default()
    }

    /// `isAcceptedSigner()`: the certificate the request's ACCEPTED
    /// signature named (#2046), which the message-signing door has already
    /// established is the requester's.
    fn is_accepted_signer(&self, pem: &str, crypto: &CryptoPolicy) -> bool {
        self.signature_accepted()
            && Some(self.signer_certificate(crypto))
                .filter(|signer| !signer.is_empty())
                .is_some_and(|signer| signer == pem)
    }

    /// `recipientOf()`: the certificate an answer is encrypted to. The
    /// application's own, else the one its expression selects in the
    /// request, else the certificate the request was signed with.
    ///
    /// THE RECIPIENT A SIGNATURE VOUCHES FOR (rcbj on #1908): a certificate
    /// taken from the request must be the requester's, so it is the
    /// accepted signature's own token or inside a part it references.
    fn recipient(
        &self,
        app: &Protection,
        crypto: &CryptoPolicy,
    ) -> Held<Recipient> {
        let missing = |reason: &str| {
            Refusal::protection(
                codes::STS_WSTRUST_0076,
                TrustFault::InvalidRequest,
                reason,
            )
        };
        if !app.encryption_certificate.is_empty() {
            let pem = pem_of(&app.encryption_certificate);
            if pem.is_empty() {
                return Err(not_sealed(
                    "wstrustEncryptionCertificate is not a certificate",
                ));
            }
            return Ok(Recipient { pem, signer: false });
        }
        let pem = if app.response_recipient_xpath.is_empty() {
            let pem = self.signer_certificate(crypto);
            if pem.is_empty() {
                return Err(missing(
                    "the request's signature names no certificate element",
                ));
            }
            pem
        } else {
            let found = select(&self.doc, &app.response_recipient_xpath)?;
            let Some(&node) = found
                .first()
                .filter(|&&n| is_certificate_element(&self.doc, n))
            else {
                return Err(missing(
                    "the recipient expression did not select a certificate \
                     element",
                ));
            };
            if !self.covered_by_signature(node, crypto) {
                return Err(Refusal::protection(
                    codes::STS_WSTRUST_0081,
                    TrustFault::InvalidRequest,
                    "the certificate the recipient expression selects is \
                     neither the signer's token nor inside a part the \
                     request's accepted signature covers",
                ));
            }
            let pem = pem_of(&text_of(&self.doc, node));
            if pem.is_empty() {
                return Err(not_sealed(
                    "the selected element is not a certificate",
                ));
            }
            pem
        };
        let signer = self.is_accepted_signer(&pem, crypto);
        Ok(Recipient { pem, signer })
    }
}

/// Whom an answer is encrypted to, before its certificate is trusted.
struct Recipient {
    pem: String,
    /// It is the accepted signature's own certificate.
    signer: bool,
}

fn descendant(
    doc: &Document,
    node: NodeId,
    ns: &str,
    local: &str,
) -> Option<NodeId> {
    doc.descendants(node)
        .into_iter()
        .find(|&n| n != node && is_named(doc, n, ns, local))
}

/// How many nodes stand above and at a node, the document's own not counted.
fn depth(doc: &Document, node: NodeId) -> usize {
    let mut n = 0;
    let mut at = Some(node);
    while let Some(current) = at {
        n += usize::from(doc.element(current).is_some());
        at = doc.parent(current);
    }
    n
}

/// How deep the elements of a subtree nest, the node itself one.
fn height(doc: &Document, node: NodeId) -> usize {
    let mut most = 0;
    let mut stack = vec![(node, 1)];
    while let Some((at, level)) = stack.pop() {
        if doc.element(at).is_some() {
            most = most.max(level);
            stack.extend(doc.children(at).iter().map(|&c| (c, level + 1)));
        }
    }
    most
}

/// `ciphertexts()`: every EncryptedData of a type this service can put back,
/// but for one inside another.
fn ciphertexts(doc: &Document) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = vec![Document::ROOT];
    while let Some(node) = stack.pop() {
        if is_named(doc, node, XENC, "EncryptedData") {
            if [ELEMENT, CONTENT].contains(&attr(doc, node, "Type")) {
                out.push(node);
            }
            continue;
        }
        stack.extend(doc.children(node).iter().rev());
    }
    out
}

/// `ownersProblem()`: WHOSE KEY OPENED IT, HELD TO WHOSE REQUEST IT IS
/// (#1668). The key is chosen by the recipient the EncryptedKey names, so
/// what it opened is then held to the application the request is for.
fn held_to_its_key(owners: &[String], app: &Protection) -> Held<()> {
    let applications: HashSet<&str> = owners
        .iter()
        .map(String::as_str)
        .filter(|o| !o.is_empty())
        .collect();
    let refuse = |code| {
        Err(Refusal::protection(
            code,
            TrustFault::FailedCheck,
            NOT_ITS_KEY,
        ))
    };
    if applications.iter().any(|&one| one != app.application) {
        tracing::warn!(
            application = %app.application,
            "ws-trust: a request carried ciphertext encrypted to the \
             decryption key of another application ({}).",
            codes::STS_WSTRUST_0082
        );
        return refuse(codes::STS_WSTRUST_0082);
    }
    let realm = owners.iter().any(String::is_empty);
    if realm && !app.application.is_empty() && app.holds_decryption_key {
        tracing::warn!(
            application = %app.application,
            "ws-trust: a request for an application that holds its own \
             decryption key was encrypted to the realm's key ({}).",
            codes::STS_WSTRUST_0083
        );
        return refuse(codes::STS_WSTRUST_0083);
    }
    Ok(())
}

/// One ciphertext opened by the key it names, and whose that key is.
fn open_one(
    doc: &Document,
    node: NodeId,
    scope: &[(String, String)],
    keys: &dyn DecryptionKeys,
    crypto: &CryptoPolicy,
) -> (Decrypted, String) {
    let header_key = header_key_for(doc, node);
    let data = serialize_detached(doc, node);
    // The header's EncryptedKey travels beside the EncryptedData, the shape
    // the opener reads a separate key from.
    let xml = match header_key {
        Some(key) => format!(
            "<{HOLDER}:Ciphertext xmlns:{HOLDER}=\"{FRAGMENT}\">{}{data}\
             </{HOLDER}:Ciphertext>",
            serialize_detached(doc, key)
        ),
        None => data,
    };
    let options = DecryptOptions {
        broken_algorithms: crypto.broken_algorithms,
        allows_legacy_hashes: crypto.allows_legacy_hashes,
        composites: crypto.composites.clone(),
        namespaces: scope
            .iter()
            .map(|(prefix, ns)| {
                let name = if prefix.is_empty() {
                    "xmlns".to_string()
                } else {
                    format!("xmlns:{prefix}")
                };
                (name, ns.clone())
            })
            .collect(),
        ..DecryptOptions::default()
    };
    let named = recipient_handles(
        doc,
        header_key.or_else(|| own_encrypted_key(doc, node)),
        node,
    );
    if let Some(own) = key_for(keys, &named) {
        let opened = xmlenc::decrypt_element(&xml, &own.key, &options);
        return (opened, own.owner);
    }
    let mut first: Option<Decrypted> = None;
    for key in keys.realm_keys() {
        let opened = xmlenc::decrypt_element(&xml, &key, &options);
        if opened.ok {
            return (opened, String::new());
        }
        first.get_or_insert(opened);
    }
    (first.unwrap_or_default(), String::new())
}

/// The EncryptedKey an EncryptedData carries in its own KeyInfo.
fn own_encrypted_key(doc: &Document, node: NodeId) -> Option<NodeId> {
    child_named(doc, node, DS, "KeyInfo")
        .and_then(|info| child_named(doc, info, XENC, "EncryptedKey"))
}

/// `headerKeyFor()`: THE KEY, WHERE WS-SECURITY PUTS IT (WS-Security 1.1
/// section 9). One EncryptedKey in the security header, its ReferenceList
/// naming every EncryptedData it opens, or the EncryptedData's KeyInfo a
/// reference to it. One anywhere else is somebody's content.
fn header_key_for(doc: &Document, node: NodeId) -> Option<NodeId> {
    if own_encrypted_key(doc, node).is_some() {
        return None;
    }
    let either = |n: NodeId| {
        let id = attr(doc, n, "Id");
        if id.is_empty() {
            attr_ns(doc, n, WSU_NS, "Id")
        } else {
            id
        }
    };
    let points_at = |uri: &str, id: &str| {
        !id.is_empty() && uri.strip_prefix('#') == Some(id)
    };
    let id = either(node);
    let named = child_named(doc, node, DS, "KeyInfo")
        .and_then(|info| descendant(doc, info, WSSE_NS, "Reference"))
        .map_or("", |r| attr(doc, r, "URI"));
    doc.descendants(Document::ROOT).into_iter().find(|&key| {
        is_named(doc, key, XENC, "EncryptedKey")
            && doc
                .parent(key)
                .is_some_and(|p| is_named(doc, p, WSSE_NS, "Security"))
            && (points_at(named, either(key))
                || doc.descendants(key).into_iter().any(|r| {
                    is_named(doc, r, XENC, "DataReference")
                        && points_at(attr(doc, r, "URI"), id)
                }))
    })
}

/// `recipientHandles()`: THE RECIPIENT A KEY NAMES, in every form one is
/// named by. Never the OriginatorKeyInfo, which is the sender's key. A
/// handle chooses a key and vouches for nothing: the key still has to open
/// the ciphertext.
fn recipient_handles(
    doc: &Document,
    encrypted_key: Option<NodeId>,
    data: NodeId,
) -> Vec<String> {
    let info = match encrypted_key {
        Some(key) => child_named(doc, key, DS, "KeyInfo"),
        None => child_named(doc, data, DS, "KeyInfo")
            .and_then(|info| child_named(doc, info, XENC, "AgreementMethod"))
            .and_then(|a| first_by_local(doc, a, "RecipientKeyInfo")),
    };
    let Some(info) = info else {
        return Vec::new();
    };
    // Every element under it, but for what is the originator's.
    let mut all = Vec::new();
    let mut stack: Vec<NodeId> =
        doc.children(info).iter().rev().copied().collect();
    while let Some(node) = stack.pop() {
        if let Some(e) = doc.element(node) {
            all.push(node);
            if e.local != "OriginatorKeyInfo" {
                stack.extend(doc.children(node).iter().rev());
            }
        }
    }
    let within = |local: &'static str| {
        all.iter()
            .copied()
            .filter(move |&n| doc.element(n).is_some_and(|e| e.local == local))
    };
    let packed = |n: NodeId| -> String {
        text_of(doc, n).chars().filter(|&c| !js_space(c)).collect()
    };
    let hex_of = |text: &str| hex(&node_base64(text));
    let mut out = Vec::new();
    for node in within("KeyIdentifier") {
        let value_type = attr(doc, node, "ValueType");
        let hex = if attr(doc, node, "EncodingType").ends_with("#HexBinary") {
            packed(node).to_lowercase()
        } else {
            hex_of(&packed(node))
        };
        if hex.is_empty() {
            continue;
        }
        if value_type.ends_with("#ThumbprintSHA1") {
            out.push(format!("sha1:{hex}"));
        } else if value_type.ends_with("#X509SubjectKeyIdentifier") {
            out.push(format!("ski:{hex}"));
        }
    }
    for node in within("Reference") {
        let Some(id) = attr(doc, node, "URI")
            .strip_prefix('#')
            .filter(|i| !i.is_empty())
        else {
            continue;
        };
        for token in doc.descendants(Document::ROOT) {
            if !is_named(doc, token, WSSE_NS, "BinarySecurityToken")
                || !attr(doc, token, "ValueType").ends_with("#X509v3")
            {
                continue;
            }
            let wsu = attr_ns(doc, token, WSU_NS, "Id");
            let own = if wsu.is_empty() {
                attr(doc, token, "Id")
            } else {
                wsu
            };
            if own == id {
                out.extend(wss_certificate_handles(&packed(token)));
            }
        }
    }
    for node in within("X509Certificate") {
        out.extend(wss_certificate_handles(&packed(node)));
    }
    for node in within("X509SKI") {
        let text = packed(node);
        if !text.is_empty() {
            out.push(format!("ski:{}", hex_of(&text)));
        }
    }
    for node in within("X509IssuerSerial") {
        let serial = first_by_local(doc, node, "X509SerialNumber")
            .map(|n| trimmed_text(doc, n))
            .and_then(|s| decimal_in_hex(&s));
        let name = first_by_local(doc, node, "X509IssuerName");
        if let (Some(name), Some(serial)) = (name, serial) {
            out.push(wss_issuer_serial_handle(
                &trimmed_text(doc, name),
                &serial,
            ));
        }
    }
    for node in within("DEREncodedKeyValue") {
        let handle = wss_key_value_handle(&packed(node));
        if !handle.is_empty() {
            out.push(handle);
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A serial number's digits in hexadecimal. RFC 5280 section 4.1.2.2 gives a
/// serial at most twenty octets, which is forty-nine digits; one of more
/// than a hundred names no certificate and is not converted.
fn decimal_in_hex(digits: &str) -> Option<String> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    if digits.len() > 100 {
        return None;
    }
    // Base 16, the least digit first.
    let mut out: Vec<u8> = vec![0];
    for digit in digits.bytes() {
        let mut carry = u16::from(digit - b'0');
        for one in &mut out {
            let value = u16::from(*one) * 10 + carry;
            *one = (value % 16) as u8;
            carry = value / 16;
        }
        while carry > 0 {
            out.push((carry % 16) as u8);
            carry /= 16;
        }
    }
    Some(out.iter().rev().map(|d| format!("{d:x}")).collect())
}

/// `certificateElement()`: an X509Certificate, or a BinarySecurityToken
/// holding one.
fn is_certificate_element(doc: &Document, node: NodeId) -> bool {
    doc.element(node).is_some_and(|e| {
        let ns = e.ns.as_deref().unwrap_or_default();
        (e.local == "X509Certificate" && (ns == DS || ns.is_empty()))
            || (e.local == "BinarySecurityToken"
                && attr(doc, node, "ValueType").ends_with("#X509v3"))
    })
}

/// `pemOf()`: a certificate as PEM, from base64 DER or a PEM whose line
/// breaks may be gone (#2666), the first of a chain; empty where it is not a
/// certificate whose key can be read.
fn pem_of(text: &str) -> String {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let raw = js_trim(text);
    let block = raw
        .split_once(BEGIN)
        .and_then(|(_, rest)| rest.split_once(END).map(|(body, _)| body));
    let base64: Vec<char> = block
        .unwrap_or(raw)
        .chars()
        .filter(|&c| !js_space(c))
        .collect();
    if base64.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = base64
        .chunks(64)
        .map(|line| line.iter().collect())
        .collect();
    let pem = format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"));
    if recipient_public_key(&pem).is_err() {
        return String::new();
    }
    pem
}

/// The check of a certificate an answer is encrypted to, which is the
/// certificate-trust module's (`encryption-recipient`): its fields, its path
/// and its revocation, where the realm checks them.
pub trait RecipientTrust: Send + Sync {
    /// `Err` is why it is refused. `ignore_key_usage` waives the keyUsage
    /// check alone, and `named` says the message-signing door has
    /// established whose certificate this is, so its path is not asked
    /// again.
    fn encryption_recipient(
        &self,
        pem: &str,
        ignore_key_usage: bool,
        named: bool,
    ) -> Result<(), String>;
}

/// `protectResponse()`: the elements an application's map names, encrypted
/// in an answer. `also` is what the caller adds to a map that is not empty,
/// for this answer alone. An `Err` is a fault sent in the clear, and the
/// answer is not sent.
///
/// CPU work (D22).
#[tracing::instrument(level = "debug", skip_all)]
pub fn protect_response(
    xml: String,
    request: &Arrival,
    app: &Protection,
    trust: &dyn RecipientTrust,
    crypto: &CryptoPolicy,
    also: Option<&str>,
) -> Held<String> {
    if !app.encrypt_response {
        return Ok(xml);
    }
    if app.response_elements.is_empty() {
        return Err(not_sealed(
            "response encryption is on and no element is named",
        ));
    }
    let recipient = request.recipient(app, crypto)?;
    trust
        .encryption_recipient(
            &recipient.pem,
            app.recipient_ignores_key_usage,
            recipient.signer,
        )
        .map_err(|why| {
            not_sealed(format!("the recipient certificate is refused: {why}"))
        })?;
    let mut doc = Document::parse(&xml).map_err(|_| {
        not_sealed("the response could not be read for encryption")
    })?;
    let paths = app.response_elements.iter().map(String::as_str).chain(also);
    seal(&mut doc, paths, &recipient.pem, app, crypto)?;
    Ok(serialize_document(&doc))
}

/// `seal()`: the deepest first, so an element is encrypted with whatever
/// inside it already is.
fn seal<'p>(
    doc: &mut Document,
    paths: impl Iterator<Item = &'p str>,
    pem: &str,
    app: &Protection,
    crypto: &CryptoPolicy,
) -> Held<()> {
    let mut chosen = HashSet::new();
    for path in paths {
        let found = select(doc, path)?;
        if found.is_empty() {
            return Err(not_sealed("the response expression matched nothing"));
        }
        chosen.extend(found);
    }
    if doc
        .document_element()
        .is_some_and(|root| chosen.contains(&root))
    {
        return Err(not_sealed(
            "the response expression selects the SOAP Envelope, which holds \
             the security header and cannot be encrypted whole",
        ));
    }
    let mut ordered = doc.descendants(Document::ROOT);
    ordered.retain(|n| chosen.contains(n));
    ordered.sort_by_key(|&n| std::cmp::Reverse(depth(doc, n)));
    let options = EncryptOptions {
        algorithm: Some(&app.encryption_algorithm),
        key_transport: Some(&app.key_transport_algorithm),
        allows_legacy_hashes: crypto.allows_legacy_hashes,
        bare: true,
        composites: crypto.composites.clone(),
        ..EncryptOptions::default()
    };
    for (at, node) in ordered.into_iter().enumerate() {
        let failed = |why: String| {
            not_sealed(format!("the element could not be encrypted: {why}"))
        };
        let plain = with_namespaces(doc, node);
        let encrypted = encrypt_element(&plain, pem, &options)
            .map_err(|e| failed(e.to_string()))?;
        let fresh = doc
            .parse_fragment(&encrypted, &[])
            .map_err(|e| failed(e.to_string()))?
            .first()
            .copied()
            .ok_or_else(|| {
                not_sealed("encryption did not produce an element")
            })?;
        doc.replace(node, fresh);
        announce(doc, fresh, at + 1, pem).map_err(|e| failed(e.to_string()))?;
    }
    Ok(())
}

/// `withNamespaces()`: an element as text carrying every declaration in
/// scope where it stood, for a prefix only its text uses. One the serializer
/// writes for the element's own name or attributes is left to it, so none is
/// declared twice (#2046).
fn with_namespaces(doc: &mut Document, node: NodeId) -> String {
    let Some(e) = doc.element(node) else {
        return String::new();
    };
    let mut own: HashSet<String> =
        e.attrs.iter().filter_map(|a| a.prefix.clone()).collect();
    own.insert(e.prefix.clone().unwrap_or_default());
    let mut declared: HashSet<String> = e
        .attrs
        .iter()
        .filter_map(|a| a.declared_prefix().map(str::to_string))
        .collect();
    let mut inherited = Vec::new();
    let mut at = doc.parent(node);
    while let Some(current) = at {
        for a in doc.element(current).map_or(&[][..], |e| &e.attrs) {
            let Some(prefix) = a.declared_prefix() else {
                continue;
            };
            // The nearest declaration of a prefix is the one in scope.
            if declared.insert(prefix.to_string()) && !own.contains(prefix) {
                inherited.push(a.clone());
            }
        }
        at = doc.parent(current);
    }
    // The element is written with them and put back as it was.
    let held = doc.element(node).map_or(0, |e| e.attrs.len());
    if let Some(e) = doc.element_mut(node) {
        e.attrs.extend(inherited);
    }
    let out = serialize_detached(doc, node);
    if let Some(e) = doc.element_mut(node) {
        e.attrs.truncate(held);
    }
    out
}

/// `announce()`: THE ANSWER ANNOUNCES ITS CIPHERTEXT (rcbj on #1908), as
/// WS-Security 1.1 section 9 has a sender do. The EncryptedKey goes to the
/// security header with a ReferenceList naming the EncryptedData, whose
/// KeyInfo becomes a reference to it. A key that was agreed stays where it
/// is and a ReferenceList alone names the EncryptedData. A SOAP header is
/// wrapped in an EncryptedHeader. Each entry goes first, so a receiver opens
/// an outer ciphertext before the one inside it.
fn announce(
    doc: &mut Document,
    data: NodeId,
    n: usize,
    pem: &str,
) -> Result<(), XmlError> {
    let data_id = format!("iya-ed-{n}");
    doc.set_attr(data, "Id", &data_id);
    let security = answer_security(doc)?;
    let listed = element(doc, "xenc", XENC, "ReferenceList")?;
    let reference = element(doc, "xenc", XENC, "DataReference")?;
    doc.set_attr(reference, "URI", &format!("#{data_id}"));
    doc.append(listed, reference);
    let info = child_named(doc, data, DS, "KeyInfo");
    let key = own_encrypted_key(doc, data);
    let entry = if let (Some(info), Some(key)) = (info, key) {
        let key_id = format!("iya-ek-{n}");
        doc.set_attr(key, "Id", &key_id);
        recipient_reference(doc, key, pem)?;
        empty(doc, info);
        doc.append(key, listed);
        let wrapper = element(doc, "wsse", WSSE_NS, "SecurityTokenReference")?;
        let points = element(doc, "wsse", WSSE_NS, "Reference")?;
        doc.set_attr(points, "URI", &format!("#{key_id}"));
        doc.append(wrapper, points);
        doc.append(info, wrapper);
        key
    } else {
        listed
    };
    prepend(doc, security, entry);
    let root = doc.document_element();
    let header = doc.parent(data).filter(|&p| {
        p != security
            && doc.element(p).is_some_and(|e| e.local == "Header")
            && doc.parent(p) == root
    });
    if header.is_some() {
        let holder = element(doc, "wsse11", WSSE11_NS, "EncryptedHeader")?;
        let id = format!("iya-eh-{n}");
        set_attr_ns(doc, holder, ("wsu", WSU_NS), "Id", &id);
        doc.replace(data, holder);
        doc.append(holder, data);
    }
    Ok(())
}

fn prepend(doc: &mut Document, parent: NodeId, node: NodeId) {
    let first = doc.children(parent).first().copied();
    doc.insert_before(parent, node, first);
}

fn empty(doc: &mut Document, node: NodeId) {
    for child in doc.children(node).to_vec() {
        doc.remove(child);
    }
}

/// `recipientReference()`: the recipient as the Basic Security Profile names
/// it (R5426), a `#ThumbprintSHA1` KeyIdentifier in a
/// SecurityTokenReference. A key agreed keeps its AgreementMethod.
fn recipient_reference(
    doc: &mut Document,
    key: NodeId,
    pem: &str,
) -> Result<(), XmlError> {
    let info = child_named(doc, key, DS, "KeyInfo")
        .filter(|&i| first_by_local(doc, i, "AgreementMethod").is_none());
    let Some(info) = info else {
        return Ok(());
    };
    empty(doc, info);
    let wrapper = element(doc, "wsse", WSSE_NS, "SecurityTokenReference")?;
    let id = element(doc, "wsse", WSSE_NS, "KeyIdentifier")?;
    doc.set_attr(id, "EncodingType", BASE64);
    doc.set_attr(id, "ValueType", THUMBPRINT);
    let text = doc.create_text(&wss_thumbprint_sha1(pem));
    doc.append(id, text);
    doc.append(wrapper, id);
    doc.append(info, wrapper);
    Ok(())
}

/// `answerSecurity()`: the answer's `wsse:Security` header, made the first
/// header the first time it is wanted.
// A hot path, asked per element encrypted: no span.
pub(crate) fn answer_security(doc: &mut Document) -> Result<NodeId, XmlError> {
    let envelope = doc
        .document_element()
        .ok_or_else(|| XmlError("the answer has no root element".into()))?;
    let (prefix, ns) =
        doc.element(envelope).map_or_else(Default::default, |e| {
            (
                e.prefix.clone().unwrap_or_default(),
                e.ns.as_deref().unwrap_or_default().to_string(),
            )
        });
    let header = match child_named(doc, envelope, &ns, "Header") {
        Some(header) => header,
        None => {
            let header = element(doc, &prefix, &ns, "Header")?;
            prepend(doc, envelope, header);
            header
        }
    };
    if let Some(security) = child_named(doc, header, WSSE_NS, "Security") {
        return Ok(security);
    }
    let security = element(doc, "wsse", WSSE_NS, "Security")?;
    prepend(doc, header, security);
    Ok(security)
}

/// `beyondPolicy()`: `wst:EncryptionAlgorithm` and `wst:EncryptWith` name a
/// cipher only while response encryption is on, and only the one configured.
#[tracing::instrument(level = "debug", skip_all)]
pub fn beyond_policy(
    doc: &Document,
    app: &Protection,
    crypto: &CryptoPolicy,
) -> Held<()> {
    let refused = |reason: String| {
        Refusal::protection(
            codes::STS_WSTRUST_0078,
            TrustFault::InvalidRequest,
            reason,
        )
    };
    let texts = |local: &str| -> Vec<String> {
        doc.descendants(Document::ROOT)
            .into_iter()
            .filter(|&n| doc.element(n).is_some_and(|e| e.local == local))
            .map(|n| trimmed_text(doc, n))
            .collect()
    };
    let ciphers = texts("EncryptionAlgorithm");
    let transports = texts("EncryptWith");
    if ciphers.is_empty() && transports.is_empty() {
        return Ok(());
    }
    if !app.encrypt_response {
        return Err(refused(
            "the request names an encryption algorithm and response \
             encryption is off"
                .into(),
        ));
    }
    let cipher = effective_cipher(app);
    for named in ciphers {
        let same = cipher_by_uri(&named).is_some_and(|c| c.name == cipher);
        if named != cipher && !same {
            return Err(refused(format!(
                "wst:EncryptionAlgorithm names \"{named}\", not {cipher}"
            )));
        }
    }
    let transport = effective_transport(app, crypto);
    for named in transports {
        let same =
            transport_by_uri(&named).is_some_and(|t| t.name == transport);
        if named != transport && !same {
            return Err(refused(format!(
                "wst:EncryptWith names \"{named}\", not {transport}"
            )));
        }
    }
    Ok(())
}

/// `effectiveCipher()`: the cipher an answer is encrypted with, by name.
#[tracing::instrument(level = "debug", skip_all)]
pub fn effective_cipher(app: &Protection) -> &str {
    match app.encryption_algorithm.as_str() {
        "" => "aes256-gcm",
        named => named,
    }
}

/// `effectiveTransport()`: the key transport it is sent with. The one over
/// SHA-1 is written as `rsa-oaep` where legacy hashes are not allowed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn effective_transport<'a>(
    app: &'a Protection,
    crypto: &CryptoPolicy,
) -> &'a str {
    match app.key_transport_algorithm.as_str() {
        "" | "rsa-oaep-mgf1p" if crypto.allows_legacy_hashes => {
            "rsa-oaep-mgf1p"
        }
        "" | "rsa-oaep-mgf1p" => "rsa-oaep",
        named => named,
    }
}
