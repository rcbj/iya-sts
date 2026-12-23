// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! jsonld.js's `compact.js`: an expanded document under a context again.
//!
//! THESE ARE A HOT PATH, called for every element of a document, so they
//! carry no span; [`JsonLd::compact`] has one.

use std::rc::Rc;

use serde_json::Value as Json;

use crate::sigstore::utf16_cmp;
use crate::{CryptoError, CryptoResult};

use super::context::{shortest_least, Active, Preferred, VOCAB};
use super::url::remove_base;
use super::value::{
    add_value, as_array, each, is_graph, is_keyword, is_list, is_simple_graph,
    is_subject_reference, is_value, keyword_like, sorted_keys, Add, Object,
};
use super::JsonLd;

/// The member an item goes under, and what its term says of it.
struct Slot<'a> {
    property: String,
    nest: Option<&'a str>,
}

fn not_a_map() -> CryptoError {
    CryptoError::new(
        "JSON-LD compact error; two values need different forms of one \
         property.",
    )
}

/// Where the item is put: the object, or its `@nest` member.
fn target<'a>(
    out: &'a mut Object,
    nest: Option<&str>,
) -> CryptoResult<&'a mut Object> {
    match nest {
        None => Ok(out),
        Some(name) => map_at(out, name),
    }
}

fn map_at<'a>(out: &'a mut Object, name: &str) -> CryptoResult<&'a mut Object> {
    if !out.contains_key(name) {
        out.insert(name.to_string(), Json::Object(Object::new()));
    }
    out.get_mut(name)
        .and_then(Json::as_object_mut)
        .ok_or_else(not_a_map)
}

fn arrays(on: bool) -> Add {
    if on {
        Add::ARRAY
    } else {
        Add::PLAIN
    }
}

/// A member's first string, taken out of it.
fn take_first(item: &mut Json, name: &str) -> Option<String> {
    let map = item.as_object_mut()?;
    let held = map.get(name)?;
    let first = each(held).first()?.as_str()?.to_string();
    let mut others = each(held)[1..].to_vec();
    match others.len() {
        0 => {
            map.shift_remove(name);
        }
        1 => {
            map.insert(name.to_string(), others.remove(0));
        }
        _ => {
            map.insert(name.to_string(), Json::Array(others));
        }
    }
    Some(first)
}

impl JsonLd {
    /// `jsonld.compact()`.
    pub(super) fn compact_document(
        &self,
        document: &Json,
        context: &Json,
    ) -> CryptoResult<Json> {
        if context.is_null() {
            return Err(CryptoError::new(
                "The compaction context must not be null.",
            ));
        }
        let expanded = Json::Array(self.expand_document(document)?);
        let active =
            self.process(&Rc::new(Active::default()), context, true, false)?;
        let mut compacted = self.compact_element(&active, None, &expanded)?;
        if let Json::Array(list) = &mut compacted {
            match list.len() {
                0 => compacted = Json::Object(Object::new()),
                1 => compacted = list.remove(0),
                _ => {}
            }
        }
        let own = context.get("@context").unwrap_or(context);
        let mut own: Vec<Json> = each(own)
            .iter()
            .filter(|one| !one.as_object().is_some_and(Object::is_empty))
            .cloned()
            .collect();
        let mut out = Object::new();
        match own.len() {
            0 => {}
            1 => {
                out.insert("@context".to_string(), own.remove(0));
            }
            _ => {
                out.insert("@context".to_string(), Json::Array(own));
            }
        }
        match compacted {
            graph @ Json::Array(_) => {
                out.insert(self.keyword(&active, "@graph")?, graph);
            }
            Json::Object(map) => out.extend(map),
            other => return Ok(other),
        }
        Ok(Json::Object(out))
    }

    /// The term a keyword is written as.
    fn keyword(&self, active: &Active, name: &str) -> CryptoResult<String> {
        self.compact_iri(active, name, None, true, false)
    }

    /// `compact()`.
    fn compact_element(
        &self,
        active: &Rc<Active>,
        property: Option<&str>,
        element: &Json,
    ) -> CryptoResult<Json> {
        self.work.spend(1)?;
        if let Json::Array(list) = element {
            let mut out = Vec::new();
            for one in list {
                let one = self.compact_element(active, property, one)?;
                if !one.is_null() {
                    out.push(one);
                }
            }
            if out.len() == 1 && !active.has_container(property) {
                return Ok(out.remove(0));
            }
            return Ok(Json::Array(out));
        }
        let mut input = active.clone();
        if let Some(scoped) = active.scoped(property) {
            input = self.process(active, scoped, true, true)?;
        }
        let Json::Object(map) = element else {
            return Ok(element.clone());
        };
        if is_value(element) || is_subject_reference(element) {
            return self.compact_value(&input, property, map);
        }
        if let Some(list) = map
            .get("@list")
            .filter(|_| input.contains(property, "@list"))
        {
            return self.compact_element(&input, property, list);
        }
        let mut active = Active::reverted(&input);
        if let Some(scoped) = input.scoped(property) {
            active = self.process(&active, scoped, true, true)?;
        }
        let mut types: Vec<&str> = map
            .get("@type")
            .map_or(&[][..], each)
            .iter()
            .filter_map(Json::as_str)
            .collect();
        types.sort_by(|a, b| utf16_cmp(a, b));
        let type_context = active.clone();
        for type_ in types {
            let name =
                self.compact_iri(&type_context, type_, None, true, false)?;
            if let Some(scoped) = input.scoped(Some(&name)) {
                active = self.process(&active, scoped, false, false)?;
            }
        }
        let mut out = Object::new();
        for key in sorted_keys(map) {
            self.compact_member(
                &input,
                &active,
                property,
                key,
                &map[key.as_str()],
                &mut out,
            )?;
        }
        Ok(Json::Object(out))
    }

    // The members of one element, as `compact()` has them.
    #[allow(clippy::too_many_arguments)]
    fn compact_member(
        &self,
        input: &Rc<Active>,
        active: &Rc<Active>,
        property: Option<&str>,
        expanded: &str,
        value: &Json,
        out: &mut Object,
    ) -> CryptoResult<()> {
        let work = &self.work;
        match expanded {
            "@id" => {
                let id = value.as_str().unwrap_or_default();
                let id = self.compact_iri(active, id, None, false, false)?;
                let alias = self.keyword(active, "@id")?;
                out.insert(alias, Json::String(id));
                Ok(())
            }
            "@type" => {
                let mut types = Vec::new();
                for one in each(value).iter().filter_map(Json::as_str) {
                    types.push(Json::String(
                        self.compact_iri(input, one, None, true, false)?,
                    ));
                }
                let alias = self.keyword(active, "@type")?;
                let how = arrays(
                    active.contains(Some(&alias), "@set") || types.is_empty(),
                );
                let types = if types.len() == 1 {
                    types.remove(0)
                } else {
                    Json::Array(types)
                };
                add_value(work, out, &alias, types, how)
            }
            "@reverse" => {
                let inner =
                    self.compact_element(active, Some("@reverse"), value)?;
                let Json::Object(inner) = inner else {
                    return Err(not_a_map());
                };
                let mut rest = Object::new();
                for (name, items) in inner {
                    let reverse = active
                        .mappings
                        .get(name.as_str())
                        .is_some_and(|term| term.reverse);
                    if reverse {
                        let how = arrays(active.contains(Some(&name), "@set"));
                        add_value(work, out, &name, items, how)?;
                    } else {
                        rest.insert(name, items);
                    }
                }
                if rest.is_empty() {
                    return Ok(());
                }
                let alias = self.keyword(active, "@reverse")?;
                add_value(work, out, &alias, Json::Object(rest), Add::PLAIN)
            }
            "@index" if active.contains(property, "@index") => Ok(()),
            keyword
                if is_keyword(keyword)
                    && !matches!(keyword, "@graph" | "@list" | "@included") =>
            {
                let alias = self.keyword(active, keyword)?;
                add_value(work, out, &alias, value.clone(), Add::PLAIN)
            }
            _ => {
                let Json::Array(items) = value else {
                    return Err(CryptoError::new(
                        "JSON-LD expansion error; expanded value must be an \
                         array.",
                    ));
                };
                let reverse = property == Some("@reverse");
                if items.is_empty() {
                    let slot = self.slot(active, expanded, value, reverse)?;
                    let none = Json::Array(Vec::new());
                    let at = target(out, slot.nest)?;
                    add_value(work, at, &slot.property, none, Add::ARRAY)?;
                }
                for item in items {
                    let slot = self.slot(active, expanded, item, reverse)?;
                    self.compact_item(active, expanded, item, &slot, out)?;
                }
                Ok(())
            }
        }
    }

    fn slot<'a>(
        &self,
        active: &'a Active,
        expanded: &str,
        value: &Json,
        reverse: bool,
    ) -> CryptoResult<Slot<'a>> {
        let property =
            self.compact_iri(active, expanded, Some(value), true, reverse)?;
        let nest = active
            .mappings
            .get(property.as_str())
            .and_then(|term| term.nest.as_deref());
        if let Some(name) = nest {
            if self.expand_iri(active, name, VOCAB).as_deref() != Some("@nest")
            {
                return Err(CryptoError::new(
                    "JSON-LD compact error; nested property must have an \
                     @nest value resolving to @nest.",
                ));
            }
        }
        Ok(Slot { property, nest })
    }

    /// One item of a property.
    fn compact_item(
        &self,
        active: &Rc<Active>,
        expanded: &str,
        item: &Json,
        slot: &Slot<'_>,
        out: &mut Object,
    ) -> CryptoResult<()> {
        let work = &self.work;
        let name = slot.property.as_str();
        let has = |kind: &str| active.contains(Some(name), kind);
        let graph = is_graph(item);
        let list = is_list(item);
        let inner = if list {
            &item["@list"]
        } else if graph {
            &item["@graph"]
        } else {
            item
        };
        let mut compacted = self.compact_element(active, Some(name), inner)?;
        let at = target(out, slot.nest)?;
        if list {
            let items = Json::Array(as_array(compacted));
            if has("@list") {
                at.insert(name.to_string(), items);
                return Ok(());
            }
            let mut map = Object::new();
            map.insert(self.keyword(active, "@list")?, items);
            if let Some(index) = item.get("@index") {
                map.insert(self.keyword(active, "@index")?, index.clone());
            }
            compacted = Json::Object(map);
        }
        let set = arrays(has("@set"));
        if graph {
            let simple = is_simple_graph(item);
            if has("@graph") && (has("@id") || (has("@index") && simple)) {
                let key = if has("@id") { "@id" } else { "@index" };
                let key = match item.get(key).and_then(Json::as_str) {
                    Some(key) if !key.is_empty() => key.to_string(),
                    _ => self.keyword(active, "@none")?,
                };
                let map = map_at(at, name)?;
                return add_value(work, map, &key, compacted, set);
            }
            if has("@graph") && simple {
                if compacted.as_array().is_some_and(|l| l.len() > 1) {
                    let mut map = Object::new();
                    map.insert("@included".to_string(), compacted);
                    compacted = Json::Object(map);
                }
                return add_value(work, at, name, compacted, set);
            }
            if let Json::Array(items) = &mut compacted {
                if items.len() == 1 {
                    compacted = items.remove(0);
                }
            }
            let mut map = Object::new();
            map.insert(self.keyword(active, "@graph")?, compacted);
            for key in ["@id", "@index"] {
                if let Some(value) = item.get(key) {
                    map.insert(self.keyword(active, key)?, value.clone());
                }
            }
            return add_value(work, at, name, Json::Object(map), set);
        }
        if ["@language", "@index", "@id", "@type"]
            .iter()
            .any(|kind| has(kind))
        {
            let key = self.map_key(active, name, item, &mut compacted)?;
            let key = match key.filter(|key| !key.is_empty()) {
                Some(key) => key,
                None => self.keyword(active, "@none")?,
            };
            let map = map_at(at, name)?;
            return add_value(work, map, &key, compacted, set);
        }
        let array = has("@set")
            || has("@list")
            || compacted.as_array().is_some_and(Vec::is_empty)
            || expanded == "@list"
            || expanded == "@graph";
        add_value(work, at, name, compacted, arrays(array))
    }

    /// The key an item has in its property's map, taken out of it.
    fn map_key(
        &self,
        active: &Rc<Active>,
        name: &str,
        item: &Json,
        compacted: &mut Json,
    ) -> CryptoResult<Option<String>> {
        let property = Some(name);
        let own = |key: &str| {
            item.get(key).and_then(Json::as_str).map(str::to_string)
        };
        if active.contains(property, "@language") {
            if let Some(value) = compacted.get_mut("@value") {
                *compacted = value.take();
            }
            return Ok(own("@language"));
        }
        if active.contains(property, "@index") {
            return Ok(match active.index_of(property) {
                None => {
                    let alias = self.keyword(active, "@index")?;
                    if let Json::Object(map) = compacted {
                        map.shift_remove(&alias);
                    }
                    own("@index")
                }
                Some(index) => take_first(compacted, index),
            });
        }
        if active.contains(property, "@id") {
            let alias = self.keyword(active, "@id")?;
            return Ok(compacted
                .as_object_mut()
                .and_then(|map| map.shift_remove(&alias))
                .and_then(|id| id.as_str().map(str::to_string)));
        }
        let alias = self.keyword(active, "@type")?;
        let key = take_first(compacted, &alias);
        if let Some(id) = item
            .get("@id")
            .filter(|_| compacted.as_object().is_some_and(|map| map.len() == 1))
        {
            let mut map = Object::new();
            map.insert("@id".to_string(), id.clone());
            *compacted =
                self.compact_element(active, property, &Json::Object(map))?;
        }
        Ok(key)
    }

    /// `compactIri()`; its `base` is `null`, as `vc_jsonld.ts` asks.
    fn compact_iri(
        &self,
        active: &Active,
        iri: &str,
        value: Option<&Json>,
        vocab: bool,
        reverse: bool,
    ) -> CryptoResult<String> {
        let inverse = active.inverse();
        let known = inverse.terms.get(iri);
        if is_keyword(iri) {
            if let Some(term) = known
                .and_then(|containers| containers.get("@none"))
                .and_then(|preferred| preferred.type_.get("@none"))
            {
                return Ok(term.clone());
            }
        }
        if vocab {
            if let Some(containers) = known {
                let term =
                    self.select_term(active, containers, value, reverse)?;
                if let Some(term) = term {
                    return Ok(term);
                }
            }
            if let Some(suffix) = active
                .vocab
                .as_deref()
                .and_then(|vocab| iri.strip_prefix(vocab))
                .filter(|suffix| !suffix.is_empty())
            {
                if !active.mappings.contains_key(suffix) {
                    return Ok(suffix.to_string());
                }
            }
        }
        self.work.spend(1 + inverse.curies.len() / 8)?;
        let mut choice: Option<String> = None;
        for (prefix, terms) in &inverse.curies {
            let Some(suffix) = iri
                .strip_prefix(prefix.as_str())
                .filter(|suffix| !suffix.is_empty())
            else {
                continue;
            };
            for term in terms {
                let own = active.mappings.get(term.as_str());
                if own.is_none_or(|term| term.prefix != Some(true)) {
                    continue;
                }
                let curie = format!("{}:{}", term, suffix);
                let usable = match active.mappings.get(curie.as_str()) {
                    None => true,
                    Some(held) => value.is_none() && held.iri() == Some(iri),
                };
                if usable
                    && choice
                        .as_ref()
                        .is_none_or(|best| shortest_least(&curie, best).is_lt())
                {
                    choice = Some(curie);
                }
            }
        }
        if let Some(choice) = choice {
            return Ok(choice);
        }
        if let Some((prefix, _)) = iri.split_once(':') {
            // A term may itself hold a colon, but such a term is no prefix.
            if active
                .mappings
                .get(prefix)
                .is_some_and(|term| term.prefix == Some(true))
            {
                return Err(CryptoError::new(format!(
                    "Absolute IRI \"{}\" confused with prefix \"{}\".",
                    iri, prefix
                )));
            }
        }
        if vocab {
            return Ok(iri.to_string());
        }
        Ok(match &active.base {
            Some(Some(base)) if !base.is_empty() => {
                let short = remove_base(Some(base), iri);
                if keyword_like(&short) {
                    format!("./{}", short)
                } else {
                    short
                }
            }
            _ => iri.to_string(),
        })
    }

    /// `compactIri()`'s choice of containers, and `_selectTerm()`.
    fn select_term(
        &self,
        active: &Active,
        containers: &std::collections::HashMap<String, Preferred>,
        value: Option<&Json>,
        reverse: bool,
    ) -> CryptoResult<Option<String>> {
        let null = Json::Null;
        let value = value.unwrap_or(&null);
        let has = |name: &str| {
            value.as_object().is_some_and(|map| map.contains_key(name))
        };
        let text = |of: &Json, name: &str| {
            of.get(name)
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let mut wanted: Vec<&str> = Vec::new();
        if has("@index") && !has("@graph") {
            wanted.extend(["@index", "@index@set"]);
        }
        const GRAPH_INDEX: [&str; 4] =
            ["@graph@index", "@graph@index@set", "@index", "@index@set"];
        const GRAPH_ID: [&str; 2] = ["@graph@id", "@graph@id@set"];
        if is_graph(value) {
            if has("@index") {
                wanted.extend(GRAPH_INDEX);
            }
            if has("@id") {
                wanted.extend(GRAPH_ID);
            }
            wanted.extend(["@graph", "@graph@set", "@set"]);
            if !has("@index") {
                wanted.extend(GRAPH_INDEX);
            }
            if !has("@id") {
                wanted.extend(GRAPH_ID);
            }
        } else if value.is_object() && !is_value(value) {
            wanted.extend(["@id", "@id@set", "@type", "@set@type"]);
        }
        let mut kind = "@language";
        let mut want = "@null".to_string();
        if reverse {
            kind = "@type";
            want = "@reverse".to_string();
            wanted.push("@set");
        } else if is_list(value) {
            if !has("@index") {
                wanted.push("@list");
            }
            let items = value.get("@list").map_or(&[][..], each);
            (kind, want) = common_kind(items);
        } else {
            if is_value(value) {
                if has("@language") && !has("@index") {
                    wanted.extend(["@language", "@language@set"]);
                    want = text(value, "@language");
                    if has("@direction") {
                        want =
                            format!("{}_{}", want, text(value, "@direction"));
                    }
                } else if has("@direction") && !has("@index") {
                    want = format!("_{}", text(value, "@direction"));
                } else if has("@type") {
                    kind = "@type";
                    want = text(value, "@type");
                }
            } else {
                kind = "@type";
                want = "@id".to_string();
            }
            wanted.push("@set");
        }
        wanted.push("@none");
        if value.is_object() && !has("@index") {
            wanted.extend(["@index", "@index@set"]);
        }
        if is_value(value) && value.as_object().map(Object::len) == Some(1) {
            wanted.extend(["@language", "@language@set"]);
        }
        let mut prefs: Vec<String> = Vec::new();
        let id = value.get("@id").and_then(Json::as_str);
        match id.filter(|_| want == "@id" || want == "@reverse") {
            Some(id) => {
                if want == "@reverse" {
                    prefs.push(want);
                }
                let term = self.compact_iri(active, id, None, true, false)?;
                let named = active
                    .mappings
                    .get(term.as_str())
                    .is_some_and(|term| term.iri() == Some(id));
                let order = if named {
                    ["@vocab", "@id"]
                } else {
                    ["@id", "@vocab"]
                };
                prefs.extend(order.map(str::to_string));
            }
            None => {
                let direction = want
                    .find('_')
                    .map(|at| if at == 0 { &want[..] } else { &want[at..] })
                    .map(str::to_string);
                prefs.push(want);
                prefs.extend(direction);
            }
        }
        prefs.push("@none".to_string());
        for name in wanted {
            let Some(held) = containers.get(name) else {
                continue;
            };
            let map = match kind {
                "@type" => &held.type_,
                "@language" => &held.language,
                _ => &held.any,
            };
            if let Some(term) = prefs.iter().find_map(|pref| map.get(pref)) {
                return Ok(Some(term.clone()));
            }
        }
        Ok(None)
    }

    /// `compactValue()`.
    fn compact_value(
        &self,
        active: &Rc<Active>,
        property: Option<&str>,
        value: &Object,
    ) -> CryptoResult<Json> {
        let type_ = active.type_of(property);
        let mut out = Object::new();
        let text = |name: &str| value.get(name).and_then(Json::as_str);
        let Some(held) = value.get("@value") else {
            let id = text("@id").unwrap_or_default();
            let vocab = type_ == Some("@vocab");
            let id = self.compact_iri(active, id, None, vocab, false)?;
            let graph = property
                .and_then(|name| self.expand_iri(active, name, VOCAB))
                .as_deref()
                == Some("@graph");
            if vocab || graph || type_ == Some("@id") {
                return Ok(Json::String(id));
            }
            out.insert(self.keyword(active, "@id")?, Json::String(id));
            return Ok(Json::Object(out));
        };
        let has = |name: &str| value.contains_key(name);
        let keep_index = has("@index") && !active.contains(property, "@index");
        if type_ != Some("@none") {
            let language = has("@language")
                && text("@language") == active.language_of(property);
            let direction = has("@direction")
                && text("@direction") == active.direction_of(property);
            let typed = text("@type").is_some() && text("@type") == type_;
            if !keep_index && (typed || language || direction) {
                return Ok(held.clone());
            }
            let alone = value.len() == 1
                || (value.len() == 2 && has("@index") && !keep_index);
            let null_language = property
                .and_then(|name| active.mappings.get(name))
                .is_some_and(|term| term.language == Some(None));
            if alone
                && (active.language.is_none()
                    || !held.is_string()
                    || null_language)
            {
                return Ok(held.clone());
            }
        }
        if keep_index {
            out.insert(
                self.keyword(active, "@index")?,
                value["@index"].clone(),
            );
        }
        if let Some(own) = text("@type") {
            let own = self.compact_iri(active, own, None, true, false)?;
            out.insert(self.keyword(active, "@type")?, Json::String(own));
        } else if let Some(own) = value.get("@language") {
            out.insert(self.keyword(active, "@language")?, own.clone());
        }
        if let Some(own) = value.get("@direction") {
            out.insert(self.keyword(active, "@direction")?, own.clone());
        }
        out.insert(self.keyword(active, "@value")?, held.clone());
        Ok(Json::Object(out))
    }
}

/// What the items of a list have in common: a language or a type.
fn common_kind(items: &[Json]) -> (&'static str, String) {
    if items.is_empty() {
        return ("@any", "@none".to_string());
    }
    let mut language: Option<String> = None;
    let mut type_: Option<String> = None;
    for item in items {
        let text = |name: &str| item.get(name).and_then(Json::as_str);
        let mut own_language = "@none".to_string();
        let mut own_type = "@none".to_string();
        if !is_value(item) {
            own_type = "@id".to_string();
        } else if let Some(direction) = text("@direction") {
            own_language = format!(
                "{}_{}",
                text("@language").unwrap_or_default().to_lowercase(),
                direction
            );
        } else if let Some(own) = text("@language") {
            own_language = own.to_lowercase();
        } else if let Some(own) = text("@type") {
            own_type = own.to_string();
        } else {
            own_language = "@null".to_string();
        }
        match &language {
            None => language = Some(own_language),
            Some(held) if *held != own_language && is_value(item) => {
                language = Some("@none".to_string());
            }
            _ => {}
        }
        match &type_ {
            None => type_ = Some(own_type),
            Some(held) if *held != own_type => {
                type_ = Some("@none".to_string());
            }
            _ => {}
        }
        if language.as_deref() == Some("@none")
            && type_.as_deref() == Some("@none")
        {
            break;
        }
    }
    match type_.filter(|t| t != "@none") {
        Some(type_) => ("@type", type_),
        None => ("@language", language.unwrap_or_else(|| "@none".to_string())),
    }
}
