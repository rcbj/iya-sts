// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `rdf-canonize` 5: RDF 1.1 N-Quads, read and written, and the RDF Dataset
//! Canonicalization algorithm, RDFC-1.0 (W3C Recommendation, 21 May 2024)
//! with SHA-256.
//!
//! **ITS WORK IS BOUNDED THREE WAYS**, because a small dataset can be built
//! that takes the algorithm longer than anybody has: the count of
//! N-degree hashes Node allows (as many as there are nodes the first pass
//! could not tell apart, and its sentence), how deep they may nest — each
//! is a stack frame here — and the document's [`Work`].
//!
//! THE FUNCTIONS OF A TERM OR A LINE ARE A HOT PATH and carry no span.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use crate::jsonld::Work;
use crate::sigstore::{sha256_hex, utf16_cmp};
use crate::{CryptoError, CryptoResult};

pub(crate) const RDF_LANGSTRING: &str =
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
pub(crate) const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// How deep N-degree hashing may nest.
const MAX_DEPTH: usize = 256;

/// An RDF term.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Term {
    Iri(Rc<str>),
    /// A blank node's label, without its `_:`.
    Blank(Rc<str>),
    Literal {
        value: Rc<str>,
        datatype: Rc<str>,
        language: Option<Rc<str>>,
    },
}

impl Term {
    /// `_makeTerm()`.
    pub(crate) fn named(id: &str) -> Term {
        match id.strip_prefix("_:") {
            Some(label) => Term::Blank(label.into()),
            None => Term::Iri(id.into()),
        }
    }

    fn blank(&self) -> Option<&Rc<str>> {
        match self {
            Term::Blank(label) => Some(label),
            _ => None,
        }
    }

    fn size(&self) -> usize {
        match self {
            Term::Iri(text) | Term::Blank(text) => text.len(),
            Term::Literal {
                value, datatype, ..
            } => value.len() + datatype.len(),
        }
    }
}

/// One statement; its graph is `None` for the default graph.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Quad {
    pub subject: Term,
    pub predicate: Rc<str>,
    pub object: Term,
    pub graph: Option<Term>,
}

impl Quad {
    /// About what writing it costs.
    fn size(&self) -> usize {
        8 + self.subject.size()
            + self.predicate.len()
            + self.object.size()
            + self.graph.as_ref().map_or(0, Term::size)
    }
}

fn escape_iri(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\0'..=' '
            | '<'
            | '>'
            | '"'
            | '{'
            | '}'
            | '|'
            | '^'
            | '`'
            | '\\' => out.push_str(&format!("\\u{:04X}", c as u32)),
            _ => out.push(c),
        }
    }
}

fn escape_literal(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\0'..='\u{1f}' | '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            _ => out.push(c),
        }
    }
}

/// `serializeQuadComponents()`, each blank node's label as `label` has it.
fn line(quad: &Quad, label: impl Fn(&str) -> String) -> String {
    let mut out = String::new();
    let term = |out: &mut String, term: &Term| match term {
        Term::Iri(iri) => {
            out.push('<');
            escape_iri(out, iri);
            out.push('>');
        }
        Term::Blank(name) => {
            out.push_str("_:");
            out.push_str(&label(name));
        }
        Term::Literal {
            value,
            datatype,
            language,
        } => {
            out.push('"');
            escape_literal(out, value);
            out.push('"');
            if &**datatype == RDF_LANGSTRING {
                if let Some(language) = language {
                    out.push('@');
                    out.push_str(language);
                }
            } else if &**datatype != XSD_STRING {
                out.push_str("^^<");
                escape_iri(out, datatype);
                out.push('>');
            }
        }
    };
    term(&mut out, &quad.subject);
    out.push_str(" <");
    escape_iri(&mut out, &quad.predicate);
    out.push_str("> ");
    term(&mut out, &quad.object);
    if let Some(graph) = &quad.graph {
        out.push(' ');
        term(&mut out, graph);
    }
    out.push_str(" .\n");
    out
}

/// `NQuads.serialize()`: the statements, sorted.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn serialize(quads: &[Quad], work: &Work) -> CryptoResult<String> {
    let mut lines = Vec::with_capacity(quads.len());
    for quad in quads {
        work.spend(quad.size())?;
        lines.push(line(quad, str::to_string));
    }
    lines.sort_by(|a, b| utf16_cmp(a, b));
    Ok(lines.concat())
}

// ---------------------------------------------------------------------------
// Reading N-Quads
// ---------------------------------------------------------------------------

/// `PN_CHARS_U`, and a digit.
fn label_start(c: char) -> bool {
    matches!(c,
        'A'..='Z' | 'a'..='z' | '0'..='9' | '_'
        | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
        | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}'
        | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}'
        | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
        | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}')
}

/// `PN_CHARS`.
fn label_char(c: char) -> bool {
    label_start(c)
        || matches!(c,
            '-' | '\u{b7}' | '\u{300}'..='\u{36f}'
            | '\u{203f}'..='\u{2040}')
}

/// One line being read.
struct Line<'a> {
    rest: &'a str,
}

impl<'a> Line<'a> {
    fn space(&mut self) -> bool {
        let trimmed = self.rest.trim_start_matches([' ', '\t']);
        let moved = trimmed.len() < self.rest.len();
        self.rest = trimmed;
        moved
    }

    fn take(&mut self, text: &str) -> bool {
        match self.rest.strip_prefix(text) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn iri(&mut self) -> Option<Rc<str>> {
        let inner = self.rest.strip_prefix('<')?;
        let end = inner.find('>')?;
        let text = unescape(&inner[..end], false)?;
        if inner[..end].contains(|c: char| {
            c <= ' ' || matches!(c, '<' | '"' | '{' | '}' | '|' | '^' | '`')
        }) {
            return None;
        }
        self.rest = &inner[end + 1..];
        Some(text.into())
    }

    fn blank(&mut self) -> Option<Rc<str>> {
        let inner = self.rest.strip_prefix("_:")?;
        if !inner.starts_with(label_start) {
            return None;
        }
        let end = inner
            .find(|c: char| !label_char(c) && c != '.')
            .unwrap_or(inner.len());
        let label = inner[..end].trim_end_matches('.');
        self.rest = &inner[label.len()..];
        Some(label.into())
    }

    fn node(&mut self) -> Option<Term> {
        if self.rest.starts_with('<') {
            self.iri().map(Term::Iri)
        } else {
            self.blank().map(Term::Blank)
        }
    }

    fn literal(&mut self) -> Option<Term> {
        let inner = self.rest.strip_prefix('"')?;
        let mut escaped = false;
        let end = inner.find(|c: char| {
            let closing = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closing
        })?;
        let value = unescape(&inner[..end], true)?.into();
        self.rest = &inner[end + 1..];
        let (datatype, language) = if self.take("^^") {
            (self.iri()?, None)
        } else if self.take("@") {
            let end = self
                .rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .unwrap_or(self.rest.len());
            let (tag, rest) = self.rest.split_at(end);
            let mut parts = tag.split('-');
            if !parts.next().is_some_and(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphabetic())
            }) || parts.any(str::is_empty)
            {
                return None;
            }
            self.rest = rest;
            (RDF_LANGSTRING.into(), Some(tag.into()))
        } else {
            (XSD_STRING.into(), None)
        };
        Some(Term::Literal {
            value,
            datatype,
            language,
        })
    }

    fn quad(&mut self) -> Option<Quad> {
        self.space();
        let subject = self.node()?;
        if !self.space() {
            return None;
        }
        let predicate = self.iri()?;
        if !self.space() {
            return None;
        }
        let object = if self.rest.starts_with('"') {
            self.literal()?
        } else {
            self.node()?
        };
        self.space();
        let graph = if self.rest.starts_with('.') {
            None
        } else {
            let graph = self.node()?;
            self.space();
            Some(graph)
        };
        if !self.take(".") {
            return None;
        }
        self.space();
        self.rest.is_empty().then_some(Quad {
            subject,
            predicate,
            object,
            graph,
        })
    }
}

/// `\u` and `\U` escapes, and a literal's own.
fn unescape(text: &str, literal: bool) -> Option<String> {
    if !text.contains('\\') {
        return Some(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let kind = rest.chars().next()?;
        rest = &rest[kind.len_utf8()..];
        let digits = match kind {
            'u' => 4,
            'U' => 8,
            _ if !literal => return None,
            'b' => {
                out.push('\u{8}');
                continue;
            }
            't' => {
                out.push('\t');
                continue;
            }
            'n' => {
                out.push('\n');
                continue;
            }
            'f' => {
                out.push('\u{c}');
                continue;
            }
            'r' => {
                out.push('\r');
                continue;
            }
            '"' | '\'' | '\\' => {
                out.push(kind);
                continue;
            }
            _ => return None,
        };
        let code = rest.get(..digits)?;
        if !code.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out.push(char::from_u32(u32::from_str_radix(code, 16).ok()?)?);
        rest = &rest[digits..];
    }
    out.push_str(rest);
    Some(out)
}

/// `NQuads.parse()`: the statements, each once in its graph.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn parse(text: &str) -> CryptoResult<Vec<Quad>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let lines = text
        .split('\n')
        .flat_map(|line| line.strip_suffix('\r').unwrap_or(line).split('\r'));
    for (at, line) in lines.enumerate() {
        if line.trim_matches([' ', '\t']).is_empty() {
            continue;
        }
        let quad = Line { rest: line }.quad().ok_or_else(|| {
            CryptoError::new(format!("N-Quads parse error on line {}.", at + 1))
        })?;
        if seen.insert(quad.clone()) {
            out.push(quad);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// RDFC-1.0
// ---------------------------------------------------------------------------

/// `IdentifierIssuer`: labels in the order they are first asked for.
#[derive(Debug, Clone)]
struct Issuer {
    prefix: &'static str,
    known: HashMap<Rc<str>, usize>,
    order: Vec<Rc<str>>,
}

impl Issuer {
    fn new(prefix: &'static str) -> Issuer {
        Issuer {
            prefix,
            known: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn get(&self, old: &str) -> Option<String> {
        self.known
            .get(old)
            .map(|at| format!("{}{}", self.prefix, at))
    }

    fn issue(&mut self, old: &Rc<str>) -> String {
        let next = self.order.len();
        let at = *self.known.entry(old.clone()).or_insert(next);
        if at == next {
            self.order.push(old.clone());
        }
        format!("{}{}", self.prefix, at)
    }
}

/// What is known of one blank node.
#[derive(Debug, Default)]
struct Node {
    /// The statements that name it.
    quads: Vec<usize>,
    /// Its first-degree hash.
    hash: String,
}

/// `Permuter`: Steinhaus–Johnson–Trotter, the order Node goes through them
/// in.
struct Permuter {
    current: Vec<Rc<str>>,
    left: HashMap<Rc<str>, bool>,
    done: bool,
}

impl Permuter {
    fn new(mut list: Vec<Rc<str>>) -> Permuter {
        list.sort_by(|a, b| utf16_cmp(a, b));
        Permuter {
            left: list.iter().map(|one| (one.clone(), true)).collect(),
            current: list,
            done: false,
        }
    }

    fn next(&mut self) -> Option<Vec<Rc<str>>> {
        if self.done {
            return None;
        }
        let out = self.current.clone();
        let above = |a: &str, b: &str| utf16_cmp(a, b).is_gt();
        let mut found: Option<(usize, bool)> = None;
        for (i, one) in self.current.iter().enumerate() {
            let left = self.left[one];
            let other = if left {
                i.checked_sub(1)
            } else {
                Some(i + 1).filter(|j| *j < self.current.len())
            };
            if found.is_none_or(|(k, _)| above(one, &self.current[k]))
                && other.is_some_and(|j| above(one, &self.current[j]))
            {
                found = Some((i, left));
            }
        }
        match found {
            None => self.done = true,
            Some((at, left)) => {
                let k = self.current[at].clone();
                self.current.swap(at, if left { at - 1 } else { at + 1 });
                for one in &self.current {
                    if above(one, &k) {
                        if let Some(way) = self.left.get_mut(one) {
                            *way = !*way;
                        }
                    }
                }
            }
        }
        Some(out)
    }
}

struct Canonizer<'a> {
    quads: &'a [Quad],
    nodes: HashMap<Rc<str>, Node>,
    canonical: Issuer,
    allowed: usize,
    left: usize,
    work: &'a Work,
}

/// `canonize()`: the canonical N-Quads, and the canonical label of each
/// blank node.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn canonize(
    quads: &[Quad],
    work: &Work,
) -> CryptoResult<(String, BTreeMap<String, String>)> {
    let mut nodes: HashMap<Rc<str>, Node> = HashMap::new();
    let mut order = Vec::new();
    for (at, quad) in quads.iter().enumerate() {
        let graph = quad.graph.as_ref();
        for term in [Some(&quad.subject), Some(&quad.object), graph] {
            let Some(label) = term.and_then(Term::blank) else {
                continue;
            };
            let node = nodes.entry(label.clone()).or_insert_with(|| {
                order.push(label.clone());
                Node::default()
            });
            if node.quads.last() != Some(&at) {
                node.quads.push(at);
            }
        }
    }
    Canonizer {
        quads,
        nodes,
        canonical: Issuer::new("c14n"),
        allowed: 0,
        left: 0,
        work,
    }
    .run(&order)
}

impl Canonizer<'_> {
    fn run(
        mut self,
        order: &[Rc<str>],
    ) -> CryptoResult<(String, BTreeMap<String, String>)> {
        let mut by_hash: BTreeMap<String, Vec<Rc<str>>> = BTreeMap::new();
        for label in order {
            let hash = self.first_degree(label)?;
            if let Some(node) = self.nodes.get_mut(label) {
                node.hash.clone_from(&hash);
            }
            by_hash.entry(hash).or_default().push(label.clone());
        }
        let mut alike = Vec::new();
        for labels in by_hash.into_values() {
            match labels.as_slice() {
                [one] => {
                    self.canonical.issue(one);
                }
                _ => alike.push(labels),
            }
        }
        self.allowed = alike.iter().map(Vec::len).sum();
        self.left = self.allowed;
        for labels in alike {
            let mut paths = Vec::new();
            for label in labels {
                if self.canonical.known.contains_key(&label) {
                    continue;
                }
                let mut issuer = Issuer::new("b");
                issuer.issue(&label);
                paths.push(self.n_degree(&label, issuer, 0)?);
            }
            paths.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, issuer) in paths {
                for label in &issuer.order {
                    self.canonical.issue(label);
                }
            }
        }
        let mut lines = Vec::with_capacity(self.quads.len());
        for quad in self.quads {
            self.work.spend(quad.size())?;
            lines.push(line(quad, |label| {
                // A label that is already in the canonical form is left as
                // it is, as rdf-canonize leaves it.
                if label.starts_with(self.canonical.prefix) {
                    label.to_string()
                } else {
                    self.canonical.get(label).unwrap_or_default()
                }
            }));
        }
        lines.sort_by(|a, b| utf16_cmp(a, b));
        let labels = self
            .canonical
            .order
            .iter()
            .enumerate()
            .map(|(at, label)| (label.to_string(), format!("c14n{}", at)))
            .collect();
        Ok((lines.concat(), labels))
    }

    /// `hashFirstDegreeQuads()`.
    fn first_degree(&self, id: &str) -> CryptoResult<String> {
        let mut lines = Vec::new();
        for at in self.nodes.get(id).iter().flat_map(|node| &node.quads) {
            let quad = &self.quads[*at];
            self.work.spend(quad.size())?;
            lines.push(line(quad, |label| {
                (if label == id { "a" } else { "z" }).to_string()
            }));
        }
        lines.sort_by(|a, b| utf16_cmp(a, b));
        Ok(sha256_hex(lines.concat().as_bytes()))
    }

    /// `createHashToRelated()`.
    fn related(
        &self,
        id: &str,
        issuer: &Issuer,
    ) -> CryptoResult<BTreeMap<String, Vec<Rc<str>>>> {
        let mut out: BTreeMap<String, Vec<Rc<str>>> = BTreeMap::new();
        for at in self.nodes.get(id).iter().flat_map(|node| &node.quads) {
            let quad = &self.quads[*at];
            for (term, position) in [
                (Some(&quad.subject), "s"),
                (Some(&quad.object), "o"),
                (quad.graph.as_ref(), "g"),
            ] {
                let Some(label) =
                    term.and_then(Term::blank).filter(|l| &***l != id)
                else {
                    continue;
                };
                self.work.spend(64 + quad.predicate.len())?;
                let mut text = position.to_string();
                if position != "g" {
                    text.push('<');
                    text.push_str(&quad.predicate);
                    text.push('>');
                }
                match self.canonical.get(label).or_else(|| issuer.get(label)) {
                    Some(known) => {
                        text.push_str("_:");
                        text.push_str(&known);
                    }
                    None => text.push_str(
                        self.nodes.get(label).map_or("", |node| &node.hash),
                    ),
                }
                out.entry(sha256_hex(text.as_bytes()))
                    .or_default()
                    .push(label.clone());
            }
        }
        Ok(out)
    }

    /// `hashNDegreeQuads()`.
    fn n_degree(
        &mut self,
        id: &str,
        mut issuer: Issuer,
        depth: usize,
    ) -> CryptoResult<(String, Issuer)> {
        if self.left == 0 || depth >= MAX_DEPTH {
            return Err(CryptoError::new(format!(
                "Maximum deep iterations exceeded ({}).",
                self.allowed
            )));
        }
        self.left -= 1;
        let mut text = String::new();
        for (hash, related) in self.related(id, &issuer)? {
            text.push_str(&hash);
            let mut chosen: Option<(String, Issuer)> = None;
            let mut permuter = Permuter::new(related);
            while let Some(order) = permuter.next() {
                self.work.spend(32 * order.len() + issuer.order.len())?;
                let best = chosen.as_ref().map(|(path, _)| path.as_str());
                if let Some(better) = self.path(&order, &issuer, best, depth)? {
                    chosen = Some(better);
                }
            }
            if let Some((path, next)) = chosen {
                text.push_str(&path);
                issuer = next;
            }
        }
        self.work.spend(text.len())?;
        Ok((sha256_hex(text.as_bytes()), issuer))
    }

    /// One permutation's path, where it is less than the best so far.
    fn path(
        &mut self,
        order: &[Rc<str>],
        issuer: &Issuer,
        best: Option<&str>,
        depth: usize,
    ) -> CryptoResult<Option<(String, Issuer)>> {
        let worse = |path: &str| best.is_some_and(|best| path > best);
        let mut copy = issuer.clone();
        let mut path = String::new();
        let mut unknown = Vec::new();
        for label in order {
            path.push_str("_:");
            match self.canonical.get(label) {
                Some(known) => path.push_str(&known),
                None => {
                    if !copy.known.contains_key(label) {
                        unknown.push(label);
                    }
                    path.push_str(&copy.issue(label));
                }
            }
            if worse(&path) {
                return Ok(None);
            }
        }
        for label in unknown {
            let (hash, next) = self.n_degree(label, copy.clone(), depth + 1)?;
            path.push_str("_:");
            path.push_str(&copy.issue(label));
            path.push('<');
            path.push_str(&hash);
            path.push('>');
            copy = next;
            if worse(&path) {
                return Ok(None);
            }
        }
        Ok(best
            .is_none_or(|best| path.as_str() < best)
            .then_some((path, copy)))
    }
}
