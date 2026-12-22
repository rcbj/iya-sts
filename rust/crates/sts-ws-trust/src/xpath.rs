// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE XPATH SUBSET an application's protection maps are written in
//! (`ws_encryption.ts`, `select()`): `/`, `//`, `*`, a name, `prefix:local`,
//! `|`, and predicates `local-name()`, `namespace-uri()` and `@attr` joined
//! by `and`, any of them inside one `not(…)`. Anything else is
//! STS-WSTRUST-0079: a fault, never an expression that matched nothing.
//!
//! A prefix is one of [`PREFIXES`] and never the document's own: what a
//! caller declares does not change what an administrator named.

use std::collections::HashSet;

use sts_core::errors::codes;
use sts_crypto::xmldsig::{WSSE_NS, WSU_NS};
use sts_xml::dom::{Document, NodeId};

use crate::soap::{Refusal, TrustFault};
use crate::xml_format::{js_space, js_trim};

/// WS-Security 1.1's own namespace, which holds `EncryptedHeader`.
pub(crate) const WSSE11_NS: &str = "http://docs.oasis-open.org/wss/\
     oasis-wss-wssecurity-secext-1.1.xsd";

/// The prefixes an expression may use (`web_ws_protection.ts`).
const PREFIXES: [(&str, &str); 17] = [
    ("soap", "http://schemas.xmlsoap.org/soap/envelope/"),
    ("soap11", "http://schemas.xmlsoap.org/soap/envelope/"),
    ("soap12", "http://www.w3.org/2003/05/soap-envelope"),
    ("wsse", WSSE_NS),
    ("wsse11", WSSE11_NS),
    ("wsu", WSU_NS),
    ("wst", "http://docs.oasis-open.org/ws-sx/ws-trust/200512"),
    ("wst14", "http://docs.oasis-open.org/ws-sx/ws-trust/200802"),
    ("wst2005", "http://schemas.xmlsoap.org/ws/2005/02/trust"),
    ("wst2004", "http://schemas.xmlsoap.org/ws/2004/04/trust"),
    ("wsa", "http://www.w3.org/2005/08/addressing"),
    (
        "wsa2004",
        "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    ),
    ("saml", "urn:oasis:names:tc:SAML:2.0:assertion"),
    ("saml11", "urn:oasis:names:tc:SAML:1.0:assertion"),
    ("ds", "http://www.w3.org/2000/09/xmldsig#"),
    ("xenc", "http://www.w3.org/2001/04/xmlenc#"),
    ("wsp", "http://schemas.xmlsoap.org/ws/2004/09/policy"),
];

enum Predicate {
    Not(Vec<Predicate>),
    LocalName(String),
    NamespaceUri(String),
    /// An attribute there, or there with this value.
    Attribute {
        prefix: Option<String>,
        local: String,
        value: Option<String>,
    },
}

/// A step's name test: `*` when `None`.
struct Step {
    name: Option<(Option<String>, String)>,
    predicates: Vec<Predicate>,
}

type Parsed<T> = Result<T, String>;

/// `WsEncryption.select()`: what an expression selects, in document order,
/// each node once.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn select(
    doc: &Document,
    expression: &str,
) -> Result<Vec<NodeId>, Refusal> {
    let refused = |reason: String| {
        Refusal::protection(
            codes::STS_WSTRUST_0079,
            TrustFault::RequestFailed,
            reason,
        )
    };
    let outside = |why: String| {
        refused(format!(
            "the XPath expression is not in the subset this service \
             evaluates: {why}"
        ))
    };
    let branches = split_outside(expression, "|").map_err(outside)?;
    if js_trim(expression).is_empty() {
        return Err(refused("the XPath expression is empty".into()));
    }
    let mut found = HashSet::new();
    for branch in branches {
        let branch = js_trim(branch);
        if branch.is_empty() {
            return Err(refused(
                "the XPath expression has an empty branch".into(),
            ));
        }
        found.extend(eval_path(doc, branch).map_err(outside)?);
    }
    Ok(in_order(doc, &found))
}

/// The nodes of a set, as the document has them.
fn in_order(doc: &Document, nodes: &HashSet<NodeId>) -> Vec<NodeId> {
    let mut all = doc.descendants(Document::ROOT);
    all.retain(|n| nodes.contains(n));
    all
}

fn eval_path(doc: &Document, path: &str) -> Parsed<Vec<NodeId>> {
    if !path.starts_with('/') {
        return Err("a relative path is not in the subset".into());
    }
    let mut nodes = vec![Document::ROOT];
    let mut rest = path;
    while !rest.is_empty() {
        let deep = rest.starts_with("//");
        // Whatever stands between two steps is one character, as in Node.
        let skip = if deep {
            2
        } else {
            rest.chars().next().map_or(0, char::len_utf8)
        };
        rest = &rest[skip..];
        if rest.is_empty() {
            return Err("a trailing slash is not in the subset".into());
        }
        let (step, after) = parse_step(rest)?;
        rest = after;
        let base = if deep { expand(doc, &nodes) } else { nodes };
        nodes = child_axis(doc, &base, &step)?;
    }
    Ok(nodes)
}

/// `[A-Za-z_][\w.-]*` at the start of a text: the name and the rest.
fn name_at(text: &str) -> Option<(&str, &str)> {
    if !text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return None;
    }
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || "_.-".contains(c)))
        .unwrap_or(text.len());
    Some(text.split_at(end))
}

fn parse_step(text: &str) -> Parsed<(Step, &str)> {
    let (name, rest) = if let Some(rest) = text.strip_prefix('*') {
        (None, rest)
    } else {
        let (first, rest) = name_at(text).ok_or("a step is not a name or *")?;
        let after = rest.strip_prefix(':');
        if after.is_some_and(|a| a.starts_with('*')) {
            return Err("a prefix:* test is not in the subset".into());
        }
        match after.and_then(name_at) {
            Some((local, rest)) => {
                (Some((Some(first.to_string()), local.to_string())), rest)
            }
            None => (Some((None, first.to_string())), rest),
        }
    };
    if !rest.starts_with('[') {
        let predicates = Vec::new();
        return Ok((Step { name, predicates }, rest));
    }
    let closed = bracket(rest)?;
    let predicates = predicates_of(&rest[1..closed])?;
    Ok((Step { name, predicates }, &rest[closed + 1..]))
}

/// Where the bracket a text opens with is closed.
fn bracket(text: &str) -> Parsed<usize> {
    let mut depth = 0usize;
    let mut quote = false;
    for (i, c) in text.char_indices() {
        match c {
            '\'' => quote = !quote,
            '[' if !quote => depth += 1,
            ']' if !quote => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
        }
    }
    Err("a predicate is not closed".into())
}

fn predicates_of(body: &str) -> Parsed<Vec<Predicate>> {
    split_outside(body, " and ")?
        .into_iter()
        .map(|part| one_predicate(js_trim(part)))
        .collect()
}

/// `\s*=\s*'([^']*)'` and nothing after it: the literal.
fn equals_literal(text: &str) -> Option<&str> {
    let text = text.trim_start_matches(js_space).strip_prefix('=')?;
    let text = text.trim_start_matches(js_space).strip_prefix('\'')?;
    text.strip_suffix('\'').filter(|v| !v.contains('\''))
}

fn one_predicate(term: &str) -> Parsed<Predicate> {
    if let Some(inner) =
        term.strip_prefix("not(").and_then(|t| t.strip_suffix(')'))
    {
        let inner = predicates_of(js_trim(inner))?;
        if inner.iter().any(|one| matches!(one, Predicate::Not(_))) {
            return Err("a not() inside a not() is not in the subset".into());
        }
        return Ok(Predicate::Not(inner));
    }
    let function = |name: &str| {
        term.strip_prefix(name)
            .and_then(equals_literal)
            .map(str::to_string)
    };
    if let Some(value) = function("local-name()") {
        return Ok(Predicate::LocalName(value));
    }
    if let Some(value) = function("namespace-uri()") {
        return Ok(Predicate::NamespaceUri(value));
    }
    attribute_test(term).ok_or_else(|| {
        "a predicate is not local-name(), namespace-uri() or @attr".into()
    })
}

fn attribute_test(term: &str) -> Option<Predicate> {
    let (first, rest) = name_at(term.strip_prefix('@')?)?;
    let (prefix, local, rest) = match rest.strip_prefix(':').and_then(name_at) {
        Some((local, rest)) => (Some(first.to_string()), local, rest),
        None => (None, first, rest),
    };
    let value = if rest.is_empty() {
        None
    } else {
        Some(equals_literal(rest)?.to_string())
    };
    Some(Predicate::Attribute {
        prefix,
        local: local.to_string(),
        value,
    })
}

/// A text split at a separator that stands outside every quotation, bracket
/// and parenthesis.
fn split_outside<'t>(text: &'t str, sep: &str) -> Parsed<Vec<&'t str>> {
    let mut parts = Vec::new();
    let (mut start, mut skip) = (0, 0);
    let (mut brackets, mut parens) = (0usize, 0usize);
    let mut quote = false;
    for (i, c) in text.char_indices() {
        if i < skip {
            continue;
        }
        match c {
            '\'' => quote = !quote,
            _ if quote => {}
            '[' => brackets += 1,
            ']' => {
                brackets =
                    brackets.checked_sub(1).ok_or("a bracket is not opened")?;
            }
            '(' => parens += 1,
            ')' => {
                parens = parens
                    .checked_sub(1)
                    .ok_or("a parenthesis is not opened")?;
            }
            _ if brackets == 0 && parens == 0 && text[i..].starts_with(sep) => {
                parts.push(&text[start..i]);
                start = i + sep.len();
                skip = start;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    Ok(parts)
}

/// The nodes and everything under them, each once: `//`'s axis. A subtree
/// already walked is not walked again, so nested bases cost one walk.
fn expand(doc: &Document, nodes: &[NodeId]) -> Vec<NodeId> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut stack: Vec<NodeId> = nodes.iter().rev().copied().collect();
    while let Some(node) = stack.pop() {
        if seen.insert(node) {
            out.push(node);
            stack.extend(doc.children(node).iter().rev());
        }
    }
    out
}

fn child_axis(
    doc: &Document,
    nodes: &[NodeId],
    step: &Step,
) -> Parsed<Vec<NodeId>> {
    let mut out = Vec::new();
    for &node in nodes {
        for &child in doc.children(node) {
            if doc.element(child).is_some() && matches(doc, child, step)? {
                out.push(child);
            }
        }
    }
    Ok(out)
}

fn bound(prefix: &str) -> Parsed<&'static str> {
    PREFIXES
        .iter()
        .find(|(p, _)| *p == prefix)
        .map(|(_, ns)| *ns)
        .ok_or_else(|| {
            format!("the prefix {prefix} is not one this service binds")
        })
}

fn matches(doc: &Document, node: NodeId, step: &Step) -> Parsed<bool> {
    let Some(e) = doc.element(node) else {
        return Ok(false);
    };
    if let Some((prefix, local)) = &step.name {
        let want = prefix.as_deref().map(bound).transpose()?;
        let ns = e.ns.as_deref().filter(|ns| !ns.is_empty());
        if e.local != *local || ns != want {
            return Ok(false);
        }
    }
    for predicate in &step.predicates {
        if !holds(doc, node, predicate)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn holds(doc: &Document, node: NodeId, one: &Predicate) -> Parsed<bool> {
    let Some(e) = doc.element(node) else {
        return Ok(false);
    };
    Ok(match one {
        Predicate::Not(terms) => {
            for term in terms {
                if !holds(doc, node, term)? {
                    return Ok(true);
                }
            }
            false
        }
        Predicate::LocalName(name) => e.local == *name,
        Predicate::NamespaceUri(uri) => {
            e.ns.as_deref().unwrap_or_default() == uri
        }
        Predicate::Attribute {
            prefix,
            local,
            value,
        } => {
            for a in &e.attrs {
                let same = match prefix {
                    Some(prefix) => {
                        a.ns.as_deref() == Some(bound(prefix)?)
                            && a.local == *local
                    }
                    None => a.local == *local || a.name() == *local,
                };
                if same {
                    return Ok(value.as_ref().is_none_or(|v| a.value == *v));
                }
            }
            false
        }
    })
}
