// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! jsonld.js's `nodeMap.js` and `toRdf.js`: an expanded document as RDF
//! statements.
//!
//! THESE ARE A HOT PATH, called for every node of a document, so they
//! carry no span; [`JsonLd::to_nquads`] and [`JsonLd::canonize`] have one.

use std::collections::HashMap;
use std::rc::Rc;

use serde_json::Value as Json;

use crate::rdf::{Quad, Term, RDF_LANGSTRING, XSD_STRING};
use crate::sigstore::{jcs_canonical_json, js_number};
use crate::{CryptoError, CryptoResult};

use super::url::is_absolute;
use super::value::{
    add_value, as_array, is_blank_node, is_keyword, is_list, is_subject,
    is_subject_reference, is_value, sorted_keys, weight, Add, Object,
};
use super::{unsafe_input, JsonLd, RdfDirection};

const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

/// `new IdentifierIssuer('_:b')`.
#[derive(Debug, Default)]
struct Labels {
    known: HashMap<String, String>,
    count: u64,
}

impl Labels {
    fn fresh(&mut self) -> String {
        let label = format!("_:b{}", self.count);
        self.count += 1;
        label
    }

    fn of(&mut self, old: Option<&str>) -> String {
        let Some(old) = old.filter(|old| !old.is_empty()) else {
            return self.fresh();
        };
        if let Some(known) = self.known.get(old) {
            return known.clone();
        }
        let label = self.fresh();
        self.known.insert(old.to_string(), label.clone());
        label
    }

    /// A blank node's label, and any other identifier as it is.
    fn text(&mut self, id: &str) -> String {
        if id.starts_with("_:") {
            self.of(Some(id))
        } else {
            id.to_string()
        }
    }
}

/// `createNodeMap()`'s state: graph, node, property.
struct NodeMap<'a> {
    ld: &'a JsonLd,
    graphs: Object,
    labels: Labels,
}

fn reference(id: String) -> Json {
    let mut map = Object::new();
    map.insert("@id".to_string(), Json::String(id));
    Json::Object(map)
}

fn list_of(items: Vec<Json>) -> Json {
    let mut map = Object::new();
    map.insert("@list".to_string(), Json::Array(items));
    Json::Object(map)
}

fn not_a_node() -> CryptoError {
    CryptoError::new("Invalid JSON-LD syntax; a node must be an object.")
}

fn child<'a>(map: &'a mut Object, name: &str) -> CryptoResult<&'a mut Object> {
    if !map.contains_key(name) {
        map.insert(name.to_string(), Json::Object(Object::new()));
    }
    map.get_mut(name)
        .and_then(Json::as_object_mut)
        .ok_or_else(not_a_node)
}

impl NodeMap<'_> {
    fn node(&mut self, graph: &str, name: &str) -> CryptoResult<&mut Object> {
        self.ld.work.spend(1 + (graph.len() + name.len()) / 8)?;
        child(child(&mut self.graphs, graph)?, name)
    }

    fn add(
        &mut self,
        graph: &str,
        name: &str,
        property: &str,
        value: Json,
    ) -> CryptoResult<()> {
        let ld = self.ld;
        let node = self.node(graph, name)?;
        add_value(&ld.work, node, property, value, Add::SET)
    }

    fn read_all(
        &mut self,
        input: Json,
        graph: &str,
        mut list: Option<&mut Vec<Json>>,
    ) -> CryptoResult<()> {
        for one in as_array(input) {
            self.read(one, graph, None, list.as_deref_mut())?;
        }
        Ok(())
    }

    /// The items of a list, each node of them read into the graph.
    fn read_list(&mut self, list: Json, graph: &str) -> CryptoResult<Json> {
        let mut items = Vec::new();
        let inner = match list {
            Json::Object(mut map) => map.remove("@list"),
            _ => None,
        };
        self.read_all(inner.unwrap_or(Json::Null), graph, Some(&mut items))?;
        Ok(list_of(items))
    }

    fn read(
        &mut self,
        mut input: Json,
        graph: &str,
        name: Option<String>,
        list: Option<&mut Vec<Json>>,
    ) -> CryptoResult<()> {
        self.ld.work.spend(1)?;
        if is_value(&input) {
            let label = input.get("@type").and_then(Json::as_str);
            if let Some(label) = label.filter(|one| one.starts_with("_:")) {
                input["@type"] = Json::String(self.labels.of(Some(label)));
            }
        }
        if !input.is_object() || is_value(&input) {
            if let Some(list) = list {
                list.push(input);
            }
            return Ok(());
        }
        if is_list(&input) {
            if let Some(list) = list {
                let inner = self.read_list(input, graph)?;
                list.push(inner);
                return Ok(());
            }
        }
        for type_ in types_of(&input) {
            if type_.starts_with("_:") {
                self.labels.of(Some(type_));
            }
        }
        let name = match name {
            Some(name) => name,
            None => self.name_of(&input)?,
        };
        if let Some(list) = list {
            list.push(reference(name.clone()));
        }
        self.node(graph, &name)?
            .insert("@id".to_string(), Json::String(name.clone()));
        let Json::Object(mut input) = input else {
            return Err(not_a_node());
        };
        let properties: Vec<String> =
            sorted_keys(&input).into_iter().cloned().collect();
        for property in properties {
            let value = input.remove(&property).unwrap_or(Json::Null);
            match property.as_str() {
                "@id" => {}
                "@reverse" => self.read_reverse(value, graph, &name)?,
                "@graph" => {
                    child(&mut self.graphs, &name)?;
                    self.read_all(value, &name, None)?;
                }
                "@included" => self.read_all(value, graph, None)?,
                "@type" => self.read_property(property, value, graph, &name)?,
                keyword if is_keyword(keyword) => {
                    let node = self.node(graph, &name)?;
                    if keyword == "@index"
                        && node.get(keyword).is_some_and(|was| *was != value)
                    {
                        return Err(CryptoError::new(
                            "Invalid JSON-LD syntax; conflicting @index \
                             property detected.",
                        ));
                    }
                    node.insert(property, value);
                }
                _ => self.read_property(property, value, graph, &name)?,
            }
        }
        Ok(())
    }

    /// The identifier a node is known by.
    fn name_of(&mut self, input: &Json) -> CryptoResult<String> {
        let id = input.get("@id").and_then(Json::as_str);
        if is_blank_node(input) {
            return Ok(self.labels.of(id));
        }
        id.map(str::to_string).ok_or_else(not_a_node)
    }

    fn read_reverse(
        &mut self,
        value: Json,
        graph: &str,
        name: &str,
    ) -> CryptoResult<()> {
        let Json::Object(map) = value else {
            return Err(not_a_node());
        };
        for (property, items) in map {
            for item in as_array(items) {
                let other = self.name_of(&item)?;
                self.read(item, graph, Some(other.clone()), None)?;
                self.ld.work.spend(name.len())?;
                let own = reference(name.to_string());
                self.add(graph, &other, &property, own)?;
            }
        }
        Ok(())
    }

    fn read_property(
        &mut self,
        property: String,
        value: Json,
        graph: &str,
        name: &str,
    ) -> CryptoResult<()> {
        let property = self.labels.text(&property);
        let objects = as_array(value);
        if objects.is_empty() {
            let none = Json::Array(Vec::new());
            return self.add(graph, name, &property, none);
        }
        for object in objects {
            if is_subject(&object) || is_subject_reference(&object) {
                if object
                    .get("@id")
                    .is_some_and(|id| id.is_null() || id.as_str() == Some(""))
                {
                    // jsonld.js leaves such a node out without a word.
                    return Err(unsafe_input("node with no identifier"));
                }
                let id = self.name_of(&object)?;
                self.add(graph, name, &property, reference(id.clone()))?;
                self.read(object, graph, Some(id), None)?;
            } else if is_list(&object) {
                let list = self.read_list(object, graph)?;
                self.add(graph, name, &property, list)?;
            } else if let Json::String(type_) = &object {
                let type_ = self.labels.text(type_);
                self.add(graph, name, &property, Json::String(type_))?;
            } else {
                if object.is_object() && !is_value(&object) {
                    // What is no node, value or list (an `@set` beside
                    // other members) is read as more of THIS node.
                    self.ld.work.spend(weight(&object))?;
                    let own = Some(name.to_string());
                    self.read(object.clone(), graph, own, None)?;
                }
                self.add(graph, name, &property, object)?;
            }
        }
        Ok(())
    }
}

fn types_of(input: &Json) -> Vec<&str> {
    input
        .get("@type")
        .and_then(Json::as_array)
        .map(|list| list.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default()
}

/// `toRDF()`'s state.
struct Dataset<'a> {
    ld: &'a JsonLd,
    labels: Labels,
    out: Vec<Quad>,
}

impl JsonLd {
    /// `toRDF()`: an expanded document's statements.
    pub(super) fn to_rdf(
        &self,
        expanded: Vec<Json>,
    ) -> CryptoResult<Vec<Quad>> {
        let mut map = NodeMap {
            ld: self,
            graphs: Object::new(),
            labels: Labels::default(),
        };
        child(&mut map.graphs, "@default")?;
        for one in expanded {
            map.read(one, "@default", None, None)?;
        }
        let mut dataset = Dataset {
            ld: self,
            labels: map.labels,
            out: Vec::new(),
        };
        for name in sorted_keys(&map.graphs) {
            let graph = match name.as_str() {
                "@default" => None,
                name if is_absolute(name) => Some(Term::named(name)),
                _ => return Err(unsafe_input("relative graph reference")),
            };
            if let Json::Object(nodes) = &map.graphs[name.as_str()] {
                dataset.graph(nodes, graph.as_ref())?;
            }
        }
        Ok(dataset.out)
    }
}

impl Dataset<'_> {
    fn push(
        &mut self,
        subject: &Term,
        predicate: &Rc<str>,
        object: Term,
        graph: Option<&Term>,
    ) {
        self.out.push(Quad {
            subject: subject.clone(),
            predicate: predicate.clone(),
            object,
            graph: graph.cloned(),
        });
    }

    fn graph(
        &mut self,
        nodes: &Object,
        graph: Option<&Term>,
    ) -> CryptoResult<()> {
        for id in sorted_keys(nodes) {
            let Json::Object(node) = &nodes[id.as_str()] else {
                continue;
            };
            let subject = Term::named(id);
            for property in sorted_keys(node) {
                let predicate: Rc<str> = if property == "@type" {
                    format!("{}type", RDF).into()
                } else if is_keyword(property) {
                    continue;
                } else {
                    property.as_str().into()
                };
                let Json::Array(items) = &node[property.as_str()] else {
                    continue;
                };
                for item in items {
                    if !is_absolute(id) {
                        return Err(unsafe_input("relative subject reference"));
                    }
                    if !is_absolute(&predicate) {
                        return Err(unsafe_input(
                            "relative predicate reference",
                        ));
                    }
                    if predicate.starts_with("_:") {
                        return Err(unsafe_input("blank node predicate"));
                    }
                    let object = self.object(item, graph)?;
                    self.push(&subject, &predicate, object, graph);
                }
            }
        }
        Ok(())
    }

    fn list(
        &mut self,
        items: &[Json],
        graph: Option<&Term>,
    ) -> CryptoResult<Term> {
        let first: Rc<str> = format!("{}first", RDF).into();
        let rest: Rc<str> = format!("{}rest", RDF).into();
        let nil = Term::Iri(format!("{}nil", RDF).into());
        if items.is_empty() {
            return Ok(nil);
        }
        let head = Term::named(&self.labels.fresh());
        let mut subject = head.clone();
        for (at, item) in items.iter().enumerate() {
            let object = self.object(item, graph)?;
            let next = if at + 1 == items.len() {
                nil.clone()
            } else {
                Term::named(&self.labels.fresh())
            };
            self.push(&subject, &first, object, graph);
            self.push(&subject, &rest, next.clone(), graph);
            subject = next;
        }
        Ok(head)
    }

    /// `_objectToRDF()`.
    fn object(
        &mut self,
        item: &Json,
        graph: Option<&Term>,
    ) -> CryptoResult<Term> {
        if is_value(item) {
            return self.literal(item);
        }
        if is_list(item) {
            let items = item.get("@list").and_then(Json::as_array);
            return self.list(items.map_or(&[][..], Vec::as_slice), graph);
        }
        let id = match item {
            Json::String(id) => id.as_str(),
            other => other
                .get("@id")
                .and_then(Json::as_str)
                .ok_or_else(not_a_node)?,
        };
        if !is_absolute(id) {
            return Err(unsafe_input("relative object reference"));
        }
        Ok(Term::named(id))
    }

    fn literal(&self, item: &Json) -> CryptoResult<Term> {
        let value = &item["@value"];
        // A value under a `@type` map carries a LIST of types, which Node
        // writes as JavaScript writes an array.
        let joined = item.get("@type").and_then(Json::as_array).map(|list| {
            let each: Vec<&str> =
                list.iter().map(|one| one.as_str().unwrap_or("")).collect();
            each.join(",")
        });
        let given = match &joined {
            Some(joined) => Some(joined.as_str()),
            None => item.get("@type").and_then(Json::as_str),
        };
        let plain = given.filter(|_| joined.is_none());
        let language = item.get("@language").and_then(Json::as_str);
        let direction = item.get("@direction").and_then(Json::as_str);
        let double = format!("{}double", XSD);
        let typed = |text: String, default: &str| Term::Literal {
            value: text.into(),
            datatype: given
                .map_or_else(|| format!("{}{}", XSD, default), str::to_string)
                .into(),
            language: None,
        };
        let out = match value {
            _ if plain == Some("@json") => Term::Literal {
                value: jcs_canonical_json(value).into(),
                datatype: format!("{}JSON", RDF).into(),
                language: None,
            },
            Json::Bool(on) => typed(on.to_string(), "boolean"),
            Json::Number(number) => {
                let number = number.as_f64().unwrap_or(0.0);
                if is_double(number) || plain == Some(double.as_str()) {
                    typed(double_text(number), "double")
                } else {
                    typed(integer_text(number), "integer")
                }
            }
            Json::String(text) if plain == Some(double.as_str()) => {
                typed(double_text(parse_float(text)), "double")
            }
            Json::String(text) => {
                let (datatype, language) = match (direction, language) {
                    (Some(direction), _)
                        if self.ld.direction == RdfDirection::I18nDatatype =>
                    {
                        let language =
                            language.unwrap_or_default().to_lowercase();
                        (
                            format!(
                                "https://www.w3.org/ns/i18n#{}_{}",
                                language, direction
                            ),
                            None,
                        )
                    }
                    (Some(_), _) => {
                        return Err(unsafe_input("rdfDirection not set"))
                    }
                    (None, Some(_)) if given.is_some() => {
                        (given.unwrap_or_default().to_string(), None)
                    }
                    (None, Some(language)) => {
                        (RDF_LANGSTRING.to_string(), Some(language.into()))
                    }
                    (None, None) => {
                        (given.unwrap_or(XSD_STRING).to_string(), None)
                    }
                };
                Term::Literal {
                    value: text.as_str().into(),
                    datatype: datatype.into(),
                    language,
                }
            }
            _ => return Err(not_a_node()),
        };
        Ok(out)
    }
}

/// `types.isDouble()`: a number JavaScript writes with a point, or one too
/// large for `toFixed()`.
fn is_double(x: f64) -> bool {
    x.abs() >= 1e21 || js_number(x).contains('.')
}

/// `x.toFixed(0)` of a number `is_double()` refused.
fn integer_text(x: f64) -> String {
    let sign = if x < 0.0 { "-" } else { "" };
    format!("{}{:.0}", sign, x.abs())
}

/// `x.toExponential(15).replace(/(\d)0*e\+?/, '$1E')`.
fn double_text(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_string();
    }
    let sign = if x < 0.0 { "-" } else { "" };
    if x.is_infinite() {
        return format!("{}Infinity", sign);
    }
    // Every digit the number has, so that a tie is seen for one:
    // ECMAScript rounds it up, and Rust to even.
    let exact = format!("{:.780e}", x.abs());
    let (mantissa, exponent) = exact.split_once('e').unwrap_or((&exact, "0"));
    let mut exponent = exponent.parse::<i32>().unwrap_or(0);
    let mut digits: Vec<u8> = mantissa
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect();
    let up = digits.get(16).is_some_and(|d| *d >= 5);
    digits.truncate(16);
    if up {
        let mut at = digits.len();
        while at > 0 && digits[at - 1] == 9 {
            digits[at - 1] = 0;
            at -= 1;
        }
        if at > 0 {
            digits[at - 1] += 1;
        } else {
            digits.insert(0, 1);
            digits.pop();
            exponent += 1;
        }
    }
    let text: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
    let (whole, fraction) = text.split_at(1);
    let fraction = fraction.trim_end_matches('0');
    let fraction = if fraction.is_empty() { "0" } else { fraction };
    format!("{}{}.{}E{}", sign, whole, fraction, exponent)
}

/// `parseFloat()`.
fn parse_float(text: &str) -> f64 {
    let text = text.trim_start_matches(super::url::is_space);
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let sign = text.len() - unsigned.len();
    if unsigned.starts_with("Infinity") {
        return if text.starts_with('-') {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let digits = |from: usize| {
        text[from..].bytes().take_while(u8::is_ascii_digit).count()
    };
    let whole = digits(sign);
    let mut end = sign + whole;
    let mut fraction = 0;
    if text[end..].starts_with('.') {
        fraction = digits(end + 1);
        if whole + fraction > 0 {
            end += 1 + fraction;
        }
    }
    if whole + fraction == 0 {
        return f64::NAN;
    }
    if text[end..].starts_with(['e', 'E']) {
        let signed = usize::from(text[end + 1..].starts_with(['+', '-']));
        let power = digits(end + 1 + signed);
        if power > 0 {
            end += 1 + signed + power;
        }
    }
    text[..end].parse().unwrap_or(f64::NAN)
}
