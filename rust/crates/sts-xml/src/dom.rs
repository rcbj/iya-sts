// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A namespace-aware, mutable XML DOM — what `@xmldom/xmldom` is to the Node
//! service (rust/DESIGN.md section 6, XML-DSig row).
//!
//! **Why a DOM of our own rather than a crate's.** Canonical XML has to print
//! each element with the exact prefix it was written with and every
//! namespace declaration where it was made; `roxmltree` resolves names and
//! drops the prefixes, and the mutable trees on crates.io either do the same
//! or bring an XPath engine this service does not use (the service refuses
//! the XPath transforms: `common/crypto_impl/xmldsig.js`). So the parse is
//! `quick-xml`'s, and the tree is this arena: an element keeps its prefix,
//! its local name, its resolved namespace, and its attributes IN DOCUMENT
//! ORDER with the `xmlns` declarations among them, as the xmldom DOM the
//! Node canonicalizer walks does.
//!
//! **The parse is strict, and changes no byte it does not have to.** A
//! document that is not well-formed is refused by name; a DOCTYPE or an
//! ENTITY declaration is refused before anything is parsed, by the same
//! textual test and in the same words as the Node service's
//! `common/xml_parser.js` ([`declaration_in`]); an undeclared prefix is
//! refused. What XML 1.0
//! itself requires is done: line ends become `\n` (2.11), attribute values
//! are normalized (3.3.3), and the five predefined entities and character
//! references are resolved.

use std::collections::HashMap;
use std::sync::Arc;

use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use quick_xml::XmlVersion;

/// The namespace of the `xml:` prefix.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace xmldom gives an `xmlns` / `xmlns:p` attribute.
pub const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

/// How deep elements may nest. NODE HAS NO SUCH BOUND: xmldom reads any
/// depth, and `xmldsig.js`'s recursive canonicalizer then throws a
/// RangeError its callers catch. The walks here and in the crates that read
/// this tree recurse too, and in Rust a stack that runs out ends the process
/// instead, so the depth is refused where a document is read.
pub const MAX_DEPTH: usize = 512;

/// What went wrong reading a document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct XmlError(pub String);

fn err(message: impl Into<String>) -> XmlError {
    XmlError(message.into())
}

fn outside_root() -> XmlError {
    err("the document has text outside its root element")
}

pub type XmlResult<T> = Result<T, XmlError>;

/// JavaScript's `\s`: the whitespace `common/xml_parser.js`'s pattern skips
/// between `<!` and the keyword. Not `char::is_whitespace`, which has NEL
/// and lacks the byte-order mark.
fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// `xml_parser.declarationIn()`: `DOCTYPE` or `ENTITY` where the text holds
/// `/<!\s*(DOCTYPE|ENTITY)\b/i` ANYWHERE — inside a comment or a CDATA
/// section too, as Node's test is on the text and not on the parse — else
/// `None`. The first match names it. The case is folded for ASCII only, as a
/// JavaScript pattern without the `u` flag folds it here.
pub fn declaration_in(source: &str) -> Option<&'static str> {
    let mut rest = source;
    while let Some(at) = rest.find("<!") {
        let after = rest[at + 2..].trim_start_matches(js_space);
        for keyword in ["DOCTYPE", "ENTITY"] {
            let head = after.get(..keyword.len());
            if head.is_some_and(|h| h.eq_ignore_ascii_case(keyword))
                && !after[keyword.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Some(keyword);
            }
        }
        rest = &rest[at + 2..];
    }
    None
}

/// A node's handle in its document's arena.
pub type NodeId = usize;

/// An attribute, namespace declarations included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub prefix: Option<String>,
    pub local: String,
    /// `None` for an unprefixed attribute; [`XMLNS_NS`] for a declaration.
    pub ns: Option<Arc<str>>,
    pub value: String,
}

impl Attribute {
    /// The name as written: `p:local` or `local`.
    pub fn name(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{}:{}", p, self.local),
            None => self.local.clone(),
        }
    }

    /// The prefix this attribute declares, if it is a declaration: `""` for
    /// `xmlns`, `"p"` for `xmlns:p`.
    pub fn declared_prefix(&self) -> Option<&str> {
        match (&self.prefix, self.local.as_str()) {
            (None, "xmlns") => Some(""),
            (Some(p), local) if p == "xmlns" => Some(local),
            _ => None,
        }
    }
}

/// An element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    pub prefix: Option<String>,
    pub local: String,
    pub ns: Option<Arc<str>>,
    pub attrs: Vec<Attribute>,
}

impl Element {
    /// The name as written (xmldom's `nodeName`).
    pub fn name(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{}:{}", p, self.local),
            None => self.local.clone(),
        }
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.name() == name)
            .map(|a| a.value.as_str())
    }
}

/// What a node is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Document,
    Element(Element),
    Text(String),
    CData(String),
    Comment(String),
    Pi { target: String, data: String },
}

#[derive(Debug, Clone)]
struct NodeData {
    kind: NodeKind,
    parent: Option<NodeId>,
    children: Vec<NodeId>,
}

/// A document: an arena of nodes, the document node first.
#[derive(Debug, Clone)]
pub struct Document {
    nodes: Vec<NodeData>,
}

impl Default for Document {
    fn default() -> Document {
        Document::new()
    }
}

/// The bindings in scope while a document is read: ONE map with an undo
/// list, never a copy per level. A copy per level made memory grow with the
/// square of the depth — 948 MB for a document of 91 KB (#444). Each URI is
/// held once and shared with every element that uses it, for the same reason.
struct Scope {
    /// Each prefix's bindings, the innermost last.
    bound: HashMap<String, Vec<Arc<str>>>,
    /// The prefixes declared, in order, and where each open element's start.
    declared: Vec<String>,
    marks: Vec<usize>,
    xmlns: Arc<str>,
}

impl Scope {
    fn new(context: &[(String, String)]) -> Scope {
        let mut scope = Scope {
            bound: HashMap::new(),
            declared: Vec::new(),
            marks: Vec::new(),
            xmlns: Arc::from(XMLNS_NS),
        };
        for (prefix, uri) in context {
            scope.declare(prefix, uri);
        }
        // Bound to its own name and to nothing else, whoever redeclares it.
        scope.declare("xml", XML_NS);
        scope
    }

    fn enter(&mut self) {
        self.marks.push(self.declared.len());
    }

    fn declare(&mut self, prefix: &str, uri: &str) {
        let uri = if prefix == "xml" { XML_NS } else { uri };
        self.bound
            .entry(prefix.to_string())
            .or_default()
            .push(Arc::from(uri));
        self.declared.push(prefix.to_string());
    }

    fn leave(&mut self) {
        let mark = self.marks.pop().unwrap_or(0);
        for prefix in self.declared.drain(mark..) {
            if let Some(uris) = self.bound.get_mut(&prefix) {
                uris.pop();
            }
        }
    }

    fn get(&self, prefix: &str) -> Option<&Arc<str>> {
        self.bound.get(prefix).and_then(|uris| uris.last())
    }
}

impl Document {
    pub const ROOT: NodeId = 0;

    /// An empty document.
    pub fn new() -> Document {
        Document {
            nodes: vec![NodeData {
                kind: NodeKind::Document,
                parent: None,
                children: Vec::new(),
            }],
        }
    }

    /// Parses a whole document, refusing anything not well-formed.
    pub fn parse(xml: &str) -> XmlResult<Document> {
        let mut doc = Document::new();
        let children = doc.parse_into(xml, &[], true)?;
        let children = doc.document_children(children)?;
        for child in children {
            doc.append(Document::ROOT, child);
        }
        if doc.document_element().is_none() {
            return Err(err("the document has no root element"));
        }
        Ok(doc)
    }

    /// The root element.
    pub fn document_element(&self) -> Option<NodeId> {
        self.children(Document::ROOT)
            .iter()
            .copied()
            .find(|&id| self.element(id).is_some())
    }

    pub fn kind(&self, id: NodeId) -> &NodeKind {
        &self.nodes[id].kind
    }

    pub fn element(&self, id: NodeId) -> Option<&Element> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Element(e) => Some(e),
            _ => None,
        }
    }

    pub fn element_mut(&mut self, id: NodeId) -> Option<&mut Element> {
        match &mut self.nodes.get_mut(id)?.kind {
            NodeKind::Element(e) => Some(e),
            _ => None,
        }
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.nodes.get(id)?.parent
    }

    pub fn children(&self, id: NodeId) -> &[NodeId] {
        self.nodes
            .get(id)
            .map(|n| n.children.as_slice())
            .unwrap_or(&[])
    }

    /// The element children of a node.
    pub fn child_elements(&self, id: NodeId) -> Vec<NodeId> {
        self.children(id)
            .iter()
            .copied()
            .filter(|&c| self.element(c).is_some())
            .collect()
    }

    /// The first element child with this local name (any namespace).
    pub fn child_by_local(&self, id: NodeId, local: &str) -> Option<NodeId> {
        self.children(id)
            .iter()
            .copied()
            .find(|&c| self.element(c).is_some_and(|e| e.local == local))
    }

    /// Every element of a subtree, in document order, the node first.
    pub fn descendants(&self, id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            if self.element(n).is_some() {
                out.push(n);
            }
            for &c in self.children(n).iter().rev() {
                stack.push(c);
            }
        }
        out
    }

    /// The concatenated text of a node's subtree.
    pub fn text(&self, id: NodeId) -> String {
        let mut out = String::new();
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            match self.kind(n) {
                NodeKind::Text(t) | NodeKind::CData(t) => out.push_str(t),
                _ => stack.extend(self.children(n).iter().rev()),
            }
        }
        out
    }

    /// Whether `id` is `ancestor` or below it.
    pub fn is_within(&self, id: NodeId, ancestor: NodeId) -> bool {
        let mut n = Some(id);
        while let Some(current) = n {
            if current == ancestor {
                return true;
            }
            n = self.parent(current);
        }
        false
    }

    // --- mutation -------------------------------------------------------

    fn alloc(&mut self, kind: NodeKind) -> NodeId {
        self.nodes.push(NodeData {
            kind,
            parent: None,
            children: Vec::new(),
        });
        self.nodes.len() - 1
    }

    pub fn create_text(&mut self, text: &str) -> NodeId {
        self.alloc(NodeKind::Text(text.to_string()))
    }

    fn detach(&mut self, child: NodeId) {
        if let Some(parent) = self.nodes[child].parent.take() {
            self.nodes[parent].children.retain(|&c| c != child);
        }
    }

    /// Appends `child` (moved from wherever it was) to `parent`.
    pub fn append(&mut self, parent: NodeId, child: NodeId) {
        self.detach(child);
        self.nodes[child].parent = Some(parent);
        self.nodes[parent].children.push(child);
    }

    /// Inserts `child` before `before` (a child of `parent`), or appends it.
    pub fn insert_before(
        &mut self,
        parent: NodeId,
        child: NodeId,
        before: Option<NodeId>,
    ) {
        self.detach(child);
        self.nodes[child].parent = Some(parent);
        let at = before
            .and_then(|b| {
                self.nodes[parent].children.iter().position(|&c| c == b)
            })
            .unwrap_or(self.nodes[parent].children.len());
        self.nodes[parent].children.insert(at, child);
    }

    /// Removes a node from its parent; it stays in the arena, unattached.
    pub fn remove(&mut self, child: NodeId) {
        self.detach(child);
    }

    /// Replaces `old` with `new` in `old`'s parent.
    pub fn replace(&mut self, old: NodeId, new: NodeId) {
        let Some(parent) = self.parent(old) else {
            return;
        };
        let next = self.nodes[parent]
            .children
            .iter()
            .position(|&c| c == old)
            .and_then(|i| self.nodes[parent].children.get(i + 1).copied());
        self.detach(old);
        self.insert_before(parent, new, next);
    }

    /// Sets (or adds) an unprefixed attribute.
    pub fn set_attr(&mut self, id: NodeId, name: &str, value: &str) {
        if let Some(e) = self.element_mut(id) {
            match e
                .attrs
                .iter_mut()
                .find(|a| a.prefix.is_none() && a.local == name)
            {
                Some(a) => a.value = value.to_string(),
                None => e.attrs.push(Attribute {
                    prefix: None,
                    local: name.to_string(),
                    ns: None,
                    value: value.to_string(),
                }),
            }
        }
    }

    /// What may stand beside the root: comments, processing instructions and
    /// white space (XML 1.0 productions 1, 22 and 27). A second root, text
    /// and a second declaration are refused, as `validation.js`'s
    /// `parseXml()` refuses them: xmldom reports text there as an `error`,
    /// which that function makes a refusal. **CDATA after the root is refused
    /// too, where xmldom keeps it**: production 27 has no character data in
    /// it.
    ///
    /// White space at the very end is dropped, as xmldom drops it, and kept
    /// anywhere else.
    fn document_children(&self, top: Vec<NodeId>) -> XmlResult<Vec<NodeId>> {
        let mut root = None;
        let mut out = Vec::with_capacity(top.len());
        let last = top.len().saturating_sub(1);
        for (at, id) in top.into_iter().enumerate() {
            match self.kind(id) {
                NodeKind::Element(e) => {
                    if root.is_some() {
                        return Err(err(format!(
                            "a document has one root element, and a second, \
                             <{}>, follows it",
                            e.name()
                        )));
                    }
                    root = Some(id);
                }
                NodeKind::Text(t) => {
                    // xmldom's `\s` at the end, and XML's `S` elsewhere. It
                    // has made NEL a line feed by then.
                    let ends = at == last && root.is_some();
                    let blank = |c: char| {
                        matches!(c, ' ' | '\t' | '\n' | '\r')
                            || (ends && (js_space(c) || c == '\u{85}'))
                    };
                    if !t.chars().all(blank) {
                        return Err(outside_root());
                    }
                    if ends {
                        continue;
                    }
                }
                NodeKind::CData(_) => return Err(outside_root()),
                NodeKind::Pi { target, .. }
                    if target.eq_ignore_ascii_case("xml")
                        && (at > 0 || target != "xml") =>
                {
                    return Err(err(
                        "an XML declaration stands only at the start of a \
                         document",
                    ));
                }
                _ => {}
            }
            out.push(id);
        }
        Ok(out)
    }

    /// The namespace bindings in scope at an element, from its `xmlns`
    /// attributes and its ancestors' (xmldom's view: declarations are
    /// attributes).
    pub fn in_scope(&self, id: NodeId) -> Vec<(String, String)> {
        let mut chain = Vec::new();
        let mut n = Some(id);
        while let Some(current) = n {
            if self.element(current).is_some() {
                chain.push(current);
            }
            n = self.parent(current);
        }
        let mut map: Vec<(String, String)> = Vec::new();
        for &e in chain.iter().rev() {
            for a in
                &self.element(e).map(|e| e.attrs.clone()).unwrap_or_default()
            {
                if let Some(p) = a.declared_prefix() {
                    map.retain(|(k, _)| k != p);
                    map.push((p.to_string(), a.value.clone()));
                }
            }
        }
        map
    }

    /// The namespace name `prefix` (`""` for the default) is bound to at an
    /// element, by the nearest declaration; `Some("")` where the default was
    /// undeclared. What [`Document::in_scope`] answers for one prefix,
    /// without building the whole map.
    // No span: a hot path, asked per prefix per element canonicalized.
    pub fn namespace_for(&self, id: NodeId, prefix: &str) -> Option<&str> {
        let mut n = Some(id);
        while let Some(current) = n {
            if let Some(e) = self.element(current) {
                let own = e
                    .attrs
                    .iter()
                    .rev()
                    .find(|a| a.declared_prefix() == Some(prefix));
                if let Some(a) = own {
                    return Some(&a.value);
                }
            }
            n = self.parent(current);
        }
        None
    }

    /// Parses `xml` as a fragment whose prefixes may also resolve through
    /// `context` (the bindings in scope where it will be placed), returning
    /// the top-level nodes, unattached. This is how a built `<ds:Signature>`
    /// is brought into a document (xmldom's `importNode`).
    pub fn parse_fragment(
        &mut self,
        xml: &str,
        context: &[(String, String)],
    ) -> XmlResult<Vec<NodeId>> {
        self.parse_into(xml, context, false)
    }

    fn parse_into(
        &mut self,
        xml: &str,
        context: &[(String, String)],
        whole: bool,
    ) -> XmlResult<Vec<NodeId>> {
        // `xml_parser.js`'s DOMParser refuses ahead of any parse
        // (STS-CORE-0174 there, which its callers then report under their
        // own codes, as the callers here do).
        if let Some(found) = declaration_in(xml) {
            return Err(err(format!(
                "the document carries a <!{}> declaration, which this \
                 service never accepts: SOAP 1.2 forbids a Document Type \
                 Declaration, and none of the XML this service reads needs \
                 one.",
                found
            )));
        }
        let mut reader = Reader::from_str(xml);
        let config = reader.config_mut();
        config.expand_empty_elements = true;
        config.check_end_names = true;
        config.trim_text_start = false;
        config.trim_text_end = false;
        let mut scope = Scope::new(context);
        let mut stack: Vec<NodeId> = Vec::new();
        let mut top: Vec<NodeId> = Vec::new();
        let mut pending_text = String::new();
        loop {
            let event = reader.read_event().map_err(|e| {
                err(format!(
                    "not well-formed XML at byte {}: {}",
                    reader.error_position(),
                    e
                ))
            })?;
            if !matches!(event, Event::Text(_) | Event::GeneralRef(_)) {
                self.flush_text(&mut pending_text, &stack, &mut top);
            }
            match event {
                Event::Start(start) => {
                    if stack.len() >= MAX_DEPTH {
                        return Err(err(format!(
                            "the document is nested more than {} elements \
                             deep",
                            MAX_DEPTH
                        )));
                    }
                    let id = self.start_element(&start, &mut scope)?;
                    self.place(id, &stack, &mut top);
                    stack.push(id);
                }
                Event::End(_) => {
                    stack.pop();
                    scope.leave();
                }
                Event::Empty(_) => {
                    return Err(err("an empty element was not expanded"));
                }
                Event::Text(text) => {
                    pending_text.push_str(&text.xml10_content());
                }
                Event::GeneralRef(reference) => {
                    // `&#32;` is a reference and not white space.
                    if whole && stack.is_empty() {
                        return Err(outside_root());
                    }
                    let resolved =
                        match reference.resolve_char_ref().map_err(|e| {
                            err(format!("a bad character reference: {}", e))
                        })? {
                            Some(c) => c.to_string(),
                            None => match &*reference {
                                "amp" => "&".into(),
                                "lt" => "<".into(),
                                "gt" => ">".into(),
                                "quot" => "\"".into(),
                                "apos" => "'".into(),
                                other => {
                                    return Err(err(format!(
                                    "the entity &{}; is not defined (no DTD is \
                                     accepted, so only the five predefined \
                                     entities exist)",
                                    other
                                )))
                                }
                            },
                        };
                    pending_text.push_str(&resolved);
                }
                Event::CData(data) => {
                    let text = data.xml10_content().into_owned();
                    let id = self.alloc(NodeKind::CData(text));
                    self.place(id, &stack, &mut top);
                }
                Event::Comment(comment) => {
                    let text = comment.xml10_content().into_owned();
                    let id = self.alloc(NodeKind::Comment(text));
                    self.place(id, &stack, &mut top);
                }
                Event::PI(pi) => {
                    let id = self.alloc(NodeKind::Pi {
                        target: pi.target().to_string(),
                        data: pi.content().trim_start().to_string(),
                    });
                    self.place(id, &stack, &mut top);
                }
                Event::DocType(_) => return Err(err(
                    "a DOCTYPE is not accepted: no DTD is processed, so no \
                         entity can be defined or expanded",
                )),
                Event::Decl(decl) => {
                    // Kept, as xmldom keeps it: a processing instruction
                    // whose target is `xml`, written back verbatim.
                    let raw: &str = &decl;
                    let data = raw.strip_prefix("xml").unwrap_or(raw);
                    let id = self.alloc(NodeKind::Pi {
                        target: "xml".to_string(),
                        data: data.trim_start().to_string(),
                    });
                    self.place(id, &stack, &mut top);
                }
                Event::Eof => break,
            }
        }
        if !stack.is_empty() {
            return Err(err("not well-formed XML: an element is not closed"));
        }
        Ok(top)
    }

    fn flush_text(
        &mut self,
        text: &mut String,
        stack: &[NodeId],
        top: &mut Vec<NodeId>,
    ) {
        if text.is_empty() {
            return;
        }
        let content = std::mem::take(text);
        // Beside a document's root it is white space, kept as the document's
        // own child as xmldom keeps it (`document_children()`), because the
        // serialized document is compared with xmldom's byte for byte.
        let id = self.alloc(NodeKind::Text(content));
        self.place(id, stack, top);
    }

    fn place(&mut self, id: NodeId, stack: &[NodeId], top: &mut Vec<NodeId>) {
        match stack.last() {
            Some(&parent) => {
                self.nodes[id].parent = Some(parent);
                self.nodes[parent].children.push(id);
            }
            None => top.push(id),
        }
    }

    fn start_element(
        &mut self,
        start: &BytesStart,
        scope: &mut Scope,
    ) -> XmlResult<NodeId> {
        let qname = start.name().into_inner().to_string();
        let mut raw_attrs = Vec::new();
        for attr in start.attributes() {
            let attr =
                attr.map_err(|e| err(format!("a malformed attribute: {}", e)))?;
            let name = attr.key.into_inner().to_string();
            let value = attr
                .normalized_value(XmlVersion::Explicit1_0)
                .map_err(|e| {
                    err(format!("a malformed attribute value: {}", e))
                })?
                .into_owned();
            if raw_attrs.iter().any(|(n, _): &(String, String)| n == &name) {
                return Err(err(format!("the attribute {} is repeated", name)));
            }
            raw_attrs.push((name, value));
        }
        scope.enter();
        for (name, value) in &raw_attrs {
            let declared = if name == "xmlns" {
                Some("")
            } else {
                name.strip_prefix("xmlns:")
            };
            if let Some(p) = declared {
                scope.declare(p, value);
            }
        }
        let resolve = |prefix: &str| -> XmlResult<Option<Arc<str>>> {
            match scope.get(prefix) {
                Some(uri) if uri.is_empty() => Ok(None),
                Some(uri) => Ok(Some(uri.clone())),
                None if prefix.is_empty() => Ok(None),
                None => {
                    Err(err(format!("the prefix {} is not declared", prefix)))
                }
            }
        };
        let (prefix, local) = split(&qname);
        let ns = resolve(prefix.unwrap_or(""))?;
        let mut attrs = Vec::new();
        for (name, value) in raw_attrs {
            let (aprefix, alocal) = split(&name);
            let ans = if name == "xmlns" || aprefix == Some("xmlns") {
                Some(scope.xmlns.clone())
            } else {
                match aprefix {
                    Some(p) => resolve(p)?,
                    None => None,
                }
            };
            attrs.push(Attribute {
                prefix: aprefix.map(str::to_string),
                local: alocal.to_string(),
                ns: ans,
                value,
            });
        }
        Ok(self.alloc(NodeKind::Element(Element {
            prefix: prefix.map(str::to_string),
            local: local.to_string(),
            ns,
            attrs,
        })))
    }

    // --- serialization -------------------------------------------------

    /// The document as text, as `XMLSerializer` writes it.
    pub fn serialize(&self) -> String {
        self.serialize_node(Document::ROOT)
    }

    pub fn serialize_node(&self, id: NodeId) -> String {
        let mut out = String::new();
        self.write_node(id, &mut out);
        out
    }

    fn write_node(&self, id: NodeId, out: &mut String) {
        match self.kind(id) {
            NodeKind::Document => {
                for &c in self.children(id) {
                    self.write_node(c, out);
                }
            }
            NodeKind::Element(e) => {
                out.push_str(&format!("<{}", e.name()));
                for a in &e.attrs {
                    out.push_str(&format!(
                        " {}=\"{}\"",
                        a.name(),
                        escape_attr(&a.value)
                    ));
                }
                if self.children(id).is_empty() {
                    out.push_str("/>");
                    return;
                }
                out.push('>');
                for &c in self.children(id) {
                    self.write_node(c, out);
                }
                out.push_str(&format!("</{}>", e.name()));
            }
            NodeKind::Text(t) => out.push_str(&escape_text(t)),
            NodeKind::CData(t) => {
                out.push_str(&format!("<![CDATA[{}]]>", t));
            }
            NodeKind::Comment(t) => {
                out.push_str(&format!("<!--{}-->", t));
            }
            NodeKind::Pi { target, data } => {
                // The space even with no data, as XMLSerializer writes it.
                out.push_str(&format!("<?{} {}?>", target, data));
            }
        }
    }
}

fn split(qname: &str) -> (Option<&str>, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (Some(p), l),
        None => (None, qname),
    }
}

/// Text as a serializer writes it.
pub fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// An attribute value as a serializer writes it.
pub fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\t', "&#x9;")
        .replace('\n', "&#xA;")
        .replace('\r', "&#xD;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_namespaces_and_order_survive() {
        let doc = Document::parse(
            r#"<a:r xmlns:a="urn:a" xmlns="urn:d" z="1" a:y="2"><c/></a:r>"#,
        )
        .unwrap();
        let root = doc.document_element().unwrap();
        let e = doc.element(root).unwrap();
        assert_eq!(e.name(), "a:r");
        assert_eq!(e.ns.as_deref(), Some("urn:a"));
        let names: Vec<String> = e.attrs.iter().map(Attribute::name).collect();
        assert_eq!(names, ["xmlns:a", "xmlns", "z", "a:y"]);
        let c = doc.child_elements(root)[0];
        assert_eq!(doc.element(c).unwrap().ns.as_deref(), Some("urn:d"));
    }

    #[test]
    fn the_refusals() {
        assert!(Document::parse("<a><b></a>").is_err());
        assert!(Document::parse("<!DOCTYPE a [<!ENTITY x 'y'>]><a>&x;</a>")
            .is_err());
        assert!(Document::parse("<p:a/>").is_err());
        assert!(Document::parse("<a>&nope;</a>").is_err());
        assert!(Document::parse("<a x='1' x='2'/>").is_err());
        assert!(Document::parse("").is_err());
    }

    /// A fragment keeps everything beside its elements.
    #[test]
    fn a_fragment_has_as_many_roots_as_it_likes() {
        let mut doc = Document::new();
        let nodes = doc.parse_fragment("x<a/>y<b/>&amp;z", &[]).unwrap();
        let text: Vec<String> =
            nodes.iter().map(|&n| doc.serialize_node(n)).collect();
        assert_eq!(text, ["x", "<a/>", "y", "<b/>", "&amp;z"]);
    }

    #[test]
    fn a_binding_ends_with_the_element_that_made_it() {
        assert!(Document::parse("<a><b xmlns:p='u'/><p:c/></a>").is_err());
        let doc = Document::parse(
            "<a xmlns='1'><b xmlns='2'><c xmlns=''/><d/></b><e/></a>",
        )
        .unwrap();
        let ns: Vec<Option<&str>> = doc
            .descendants(Document::ROOT)
            .iter()
            .map(|&n| doc.element(n).unwrap().ns.as_deref())
            .collect();
        assert_eq!(ns, [Some("1"), Some("2"), None, Some("2"), Some("1")]);
    }

    #[test]
    fn a_document_nests_so_deep_and_no_deeper() {
        let nested =
            |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert!(Document::parse(&nested(MAX_DEPTH)).is_ok());
        assert!(Document::parse(&nested(MAX_DEPTH + 1)).is_err());
    }

    #[test]
    fn a_declaration_is_found_where_node_finds_one() {
        assert_eq!(declaration_in("<!doctype a><a/>"), Some("DOCTYPE"));
        assert_eq!(
            declaration_in("<a><!-- <! \u{feff}EnTiTy --></a>"),
            Some("ENTITY")
        );
        assert_eq!(
            declaration_in("<a><![CDATA[<!ENTITY]]></a>"),
            Some("ENTITY")
        );
        assert_eq!(declaration_in("<!DOCTYPEx><a/>"), None);
        assert_eq!(declaration_in("<!-- DOCTYPE --><a/>"), None);
        assert_eq!(declaration_in("<!\u{85}DOCTYPE a>"), None);
        let refused = Document::parse("<a><!-- <!DOCTYPE --></a>");
        assert!(refused
            .unwrap_err()
            .0
            .starts_with("the document carries a <!DOCTYPE> declaration"));
    }

    #[test]
    fn line_ends_and_attribute_values_are_normalized() {
        let doc =
            Document::parse("<a b=\"x\ty\r\nz\">1\r\n2\r3&#xD;</a>").unwrap();
        let root = doc.document_element().unwrap();
        assert_eq!(doc.element(root).unwrap().attr("b"), Some("x y z"));
        assert_eq!(doc.text(root), "1\n2\n3\r");
    }
}
