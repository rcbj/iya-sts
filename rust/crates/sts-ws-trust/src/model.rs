// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SOAP, WS-TRUST AND WS-FEDERATION MODEL (`ws-trust/ws_model.ts` over
//! `common/xml_model.ts`, #1579): `models/generated/ws.json` with
//! `saml.json` beside it, the very files the Node service reads, copied
//! here by `tests/tools/regenerate-model-docs.sh`. The two are read as one
//! model, because an RSTR's assertion is held to SAML's own.
//!
//! * [`term`], [`terms`], [`relative`] — a vocabulary's values;
//! * [`attributes`] and [`children`] — THE WRITERS' ORDER;
//! * [`child_names`] — a message's children a flag marks;
//! * [`problems`] and [`hold`] — a document this service built against its
//!   message, logged and answered unchanged: the model describes the wire,
//!   it does not reshape it.
//!
//! A name the model does not declare is a builder out of step with its
//! model. Node throws; here, as in `sts_saml::model`, it is a
//! `debug_assert!` and the part is dropped.

use std::sync::LazyLock;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_xml::dom::{Document, NodeId};

static WS: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/ws.json"))
        .unwrap_or(Json::Null)
});
static SAML: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/saml.json"))
        .unwrap_or(Json::Null)
});

/// One id of one table, from whichever file declares it: the ids are
/// disjoint by family (`models/lib/saml_lib.mjs`'s FAMILIES).
// A hot path of every builder: no span.
fn declared(table: &str, id: &str) -> &'static Json {
    let own = &WS[table][id];
    let found = if own.is_null() { &SAML[table][id] } else { own };
    debug_assert!(!found.is_null(), "the ws model declares no {id}");
    found
}

fn list(v: &'static Json) -> &'static [Json] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// JavaScript's truth of a flag's value.
fn truthy(v: &Json) -> bool {
    match v {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::String(s) => !s.is_empty(),
        Json::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        _ => true,
    }
}

fn text(v: &'static Json) -> &'static str {
    v.as_str().unwrap_or("")
}

/// `written !== false`: whether this service writes the part.
fn written(part: &Json) -> bool {
    part["written"].as_bool() != Some(false)
}

fn named(parts: &'static [Json], name: &str) -> Option<&'static Json> {
    parts.iter().find(|p| p["name"].as_str() == Some(name))
}

/// `WsModel.termsOf(id)`: a vocabulary's terms, whole, in its order.
#[tracing::instrument(level = "debug")]
pub fn terms_of(id: &str) -> &'static [Json] {
    list(&declared("vocabularies", id)["terms"])
}

/// `WsModel.term(id, name)`: one term's value.
// A hot path of every builder: no span.
pub fn term(id: &str, name: &str) -> &'static str {
    let found = named(list(&declared("vocabularies", id)["terms"]), name);
    debug_assert!(found.is_some(), "the vocabulary {id} has no term {name}");
    found.map_or("", |t| text(&t["value"]))
}

/// `WsModel.terms(id, flag, value)`: the values of the terms a flag marks
/// (every term with none; with a value, those it has that value for).
#[tracing::instrument(level = "debug")]
pub fn terms(
    id: &str,
    flag: Option<&str>,
    value: Option<&Json>,
) -> Vec<&'static str> {
    terms_of(id)
        .iter()
        .filter(|t| match (flag, value) {
            (None, _) => true,
            (Some(f), None) => truthy(&t[f]),
            // `===`: a list is never the caller's list.
            (Some(f), Some(v)) => !v.is_array() && &t[f] == v,
        })
        .map(|t| text(&t["value"]))
        .collect()
}

/// `WsModel.relative(id, name, trustNs)`: a term the model says is APPENDED
/// to the request's trust namespace: a request type, an action, a key type,
/// a status.
#[tracing::instrument(level = "debug")]
pub fn relative(id: &str, name: &str, trust_ns: &str) -> String {
    debug_assert!(
        declared("vocabularies", id)["relative"].as_bool() == Some(true),
        "the ws vocabulary {id} is not appended to a namespace"
    );
    format!("{trust_ns}{}", term(id, name))
}

/// `WsModel.message(id).element`: the local name a message is written by.
// A hot path of every builder: no span.
pub fn message_element(id: &str) -> &'static str {
    text(&declared("messages", id)["element"])
}

/// `WsModel.childNames(id, flag)`: the local names of a message's children
/// a flag marks, in the model's order.
#[tracing::instrument(level = "debug")]
pub fn child_names(id: &str, flag: &str) -> Vec<&'static str> {
    list(&declared("messages", id)["elements"])
        .iter()
        .filter(|e| e[flag].as_bool() == Some(true))
        .map(|e| text(&e["xml"]))
        .collect()
}

/// `WsModel.param(id, name)`: one parameter of a set.
#[tracing::instrument(level = "debug")]
pub fn param(id: &str, name: &str) -> Option<&'static Json> {
    named(list(&declared("params", id)["params"]), name)
}

/// `WsModel.params(id, use)`: the wire names of a set's parameters, those
/// of one use when one is named.
#[tracing::instrument(level = "debug")]
pub fn params(id: &str, used: Option<&str>) -> Vec<&'static str> {
    list(&declared("params", id)["params"])
        .iter()
        .filter(|p| used.is_none() || p["use"].as_str() == used)
        .map(|p| text(&p["wire"]))
        .collect()
}

/// `XmlModel.escape()`: the characters `helpers.xmlEscape()` writes.
// A hot path of every builder: no span.
pub fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// `WsModel.attributes(id, values)`: ` Name="value"` for each attribute
/// this service writes, in the model's order — a fixed value always,
/// nothing for a value that is absent or empty.
// A hot path of every builder: no span.
pub fn attributes(id: &str, values: &[(&str, &str)]) -> String {
    let parts = list(&declared("messages", id)["attributes"]);
    debug_assert!(values
        .iter()
        .all(|(name, _)| named(parts, name).is_some_and(written)));
    let mut out = String::new();
    for a in parts.iter().filter(|a| written(a)) {
        let value = match &a["fixed"] {
            Json::Null => values
                .iter()
                .find(|(n, _)| a["name"].as_str() == Some(*n))
                .map(|(_, v)| (*v).to_string())
                .unwrap_or_default(),
            Json::String(s) => s.clone(),
            other => other.to_string(),
        };
        if !value.is_empty() {
            out.push_str(&format!(
                " {}=\"{}\"",
                text(&a["xml"]),
                escape(&value)
            ));
        }
    }
    out
}

/// `WsModel.children(id, parts)`: each child's text joined in the model's
/// order.
// A hot path of every builder: no span.
pub fn children(id: &str, parts: &[(&str, &str)]) -> String {
    let declared = list(&declared("messages", id)["elements"]);
    debug_assert!(parts
        .iter()
        .all(|(name, _)| named(declared, name).is_some_and(written)));
    declared
        .iter()
        .filter_map(|e| {
            parts
                .iter()
                .find(|(n, _)| e["name"].as_str() == Some(*n))
                .map(|(_, text)| *text)
        })
        .collect()
}

/// `XmlModel.namespacesOf()`: a message's own namespace, or every term of
/// the vocabulary it names.
fn namespaces_of(message: &'static Json) -> Vec<&'static str> {
    match message["namespaces"].as_str() {
        Some(id) => terms(id, None, None),
        None => vec![text(&message["xmlns"])],
    }
}

/// `WsModel.problemsOf(id, element, where)`: what is wrong with a built
/// element against its message, and with every child that is a declared
/// message.
#[tracing::instrument(level = "debug", skip(doc, element))]
pub fn problems_of(
    id: &str,
    doc: &Document,
    element: NodeId,
    at: &str,
) -> Vec<String> {
    let message = declared("messages", id);
    let Some(found) = doc.element(element) else {
        return vec![format!("{id} is not well-formed XML")];
    };
    let mut out = Vec::new();
    let namespaces = namespaces_of(message);
    let ns = found.ns.as_deref();
    let expected = text(&message["element"]);
    if found.local != expected || !ns.is_some_and(|n| namespaces.contains(&n)) {
        return vec![format!(
            "{at} is {{{}}}{}, not {{{}}}{expected}",
            // What JavaScript writes for an element in no namespace.
            ns.unwrap_or("null"),
            found.local,
            namespaces.join("|"),
        )];
    }
    let attributes = list(&message["attributes"]);
    for attr in &found.attrs {
        if attr.declared_prefix().is_some() {
            continue;
        }
        let name = attr.name();
        let one = attributes
            .iter()
            .find(|a| a["xml"].as_str() == Some(name.as_str()));
        match one.filter(|a| written(a)) {
            None => out.push(format!(
                "{at}@{name} is not an attribute this service writes"
            )),
            Some(a) => {
                if let Some(fixed) = a["fixed"].as_str() {
                    if attr.value != fixed {
                        out.push(format!(
                            "{at}@{name} is \"{}\", not its fixed \"{fixed}\"",
                            attr.value
                        ));
                    }
                }
            }
        }
    }
    for a in attributes {
        let xml = text(&a["xml"]);
        if truthy(&a["required"]) && written(a) && found.attr(xml).is_none() {
            out.push(format!("{at} has no {xml}"));
        }
    }
    child_problems(message, doc, element, at, &mut out);
    out
}

/// The half of [`problems_of`] that reads the children: each named, in the
/// model's order, repeated only where it may be, and none missing.
fn child_problems(
    message: &'static Json,
    doc: &Document,
    element: NodeId,
    at: &str,
    out: &mut Vec<String>,
) {
    let elements = list(&message["elements"]);
    let mut seen = vec![0usize; elements.len()];
    let mut furthest = 0;
    for child in doc.child_elements(element) {
        let Some(c) = doc.element(child) else {
            continue;
        };
        let path = format!("{at}/{}", c.local);
        let index = elements.iter().position(|e| {
            let is = |v: &Json| v.as_str() == Some(c.local.as_str());
            let named = is(&e["xml"])
                || e["or"].as_array().is_some_and(|or| or.iter().any(is));
            let ns = e["xmlns"].as_str().unwrap_or("");
            named && (ns.is_empty() || c.ns.as_deref() == Some(ns))
        });
        let Some(index) = index else {
            out.push(format!("{path} is not a child the model names"));
            continue;
        };
        let one = &elements[index];
        if !written(one) && one["signer"].as_bool() != Some(true) {
            out.push(format!("{path} is a child this service does not write"));
        }
        if index < furthest {
            out.push(format!("{path} is out of the schema's order"));
        }
        furthest = furthest.max(index);
        seen[index] += 1;
        if seen[index] > 1 && one["occurs"].as_str() != Some("many") {
            out.push(format!("{path} is repeated"));
        }
        if let Some(id) = one["message"].as_str() {
            if one["xml"].as_str() == Some(c.local.as_str()) {
                out.extend(problems_of(id, doc, child, &path));
            }
        }
    }
    for (one, count) in elements.iter().zip(&seen) {
        if one["occurs"].as_str() == Some("one") && written(one) && *count == 0
        {
            out.push(format!("{at} has no {}", text(&one["xml"])));
        }
    }
}

/// `XmlModel.problems(id, xml, declarations)`: what is wrong with a document
/// this service built. `declarations` is for a FRAGMENT whose prefixes the
/// document it is put in declares: those prefixes and their namespaces.
#[tracing::instrument(level = "debug", skip(xml, declarations))]
pub fn problems(
    id: &str,
    xml: &str,
    declarations: Option<&[(&str, &str)]>,
) -> Vec<String> {
    let wrapped = declarations.map(|d| {
        let prefixes: String = d
            .iter()
            .map(|(p, ns)| format!(" xmlns:{p}=\"{}\"", escape(ns)))
            .collect();
        format!("<fragment{prefixes}>{xml}</fragment>")
    });
    let parsed = Document::parse(wrapped.as_deref().unwrap_or(xml));
    let root = match &parsed {
        Ok(doc) => doc
            .document_element()
            .and_then(|root| match declarations {
                Some(_) => doc.child_elements(root).first().copied(),
                None => Some(root),
            })
            .map(|root| (doc, root)),
        Err(e) => {
            tracing::debug!("Caught in problems(): {}", e.0);
            None
        }
    };
    match root {
        Some((doc, root)) => {
            let at = text(&declared("messages", id)["element"]);
            problems_of(id, doc, root, at)
        }
        None => vec![format!("{id} is not well-formed XML")],
    }
}

/// `WsModel.hold(id, xml, where, declarations)`: HOLDS a document this
/// service built to its message. What does not match is recorded —
/// STS-WSFED-0032 for WS-Federation's, STS-WSTRUST-0071 for every other —
/// and the document is answered as it was built.
#[tracing::instrument(level = "debug", skip(xml, declarations))]
pub fn hold(
    id: &str,
    xml: String,
    what: &str,
    declarations: Option<&[(&str, &str)]>,
) -> String {
    let found = problems(id, &xml, declarations);
    if !found.is_empty() {
        let code = if id.starts_with("wsfed.") {
            codes::STS_WSFED_0032
        } else {
            codes::STS_WSTRUST_0071
        };
        tracing::error!(
            "{}ws: the {what} does not match its model {id} in models/ws/: {}",
            tag(code),
            found[..found.len().min(5)].join("; ")
        );
    }
    xml
}
