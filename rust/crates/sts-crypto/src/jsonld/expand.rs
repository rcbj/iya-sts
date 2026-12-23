// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! jsonld.js's `expand.js`: a document with every term written out as the
//! IRI it stands for and every context applied and gone.
//!
//! THESE ARE A HOT PATH, called for every element of a document, so they
//! carry no span; `JsonLd::expand()` has one.

use std::rc::Rc;

use serde_json::Value as Json;

use crate::sigstore::utf16_cmp;
use crate::{CryptoError, CryptoResult};

use super::context::{Active, BASE, BOTH, VOCAB};
use super::url::is_absolute;
use super::value::{
    add_value, as_array, each, is_graph, is_keyword, is_language, is_list,
    is_subject, is_value, keyword_like, sorted_keys, Add, Object,
};
use super::{unsafe_input, JsonLd};

fn syntax(text: &str) -> CryptoError {
    CryptoError::new(format!("Invalid JSON-LD syntax; {}", text))
}

/// Where an element is.
#[derive(Clone, Copy)]
struct Place<'a> {
    /// The member it is the value of.
    property: Option<&'a str>,
    in_list: bool,
    in_index: bool,
    type_scoped: Option<&'a Rc<Active>>,
}

impl<'a> Place<'a> {
    fn of(property: Option<&'a str>) -> Place<'a> {
        Place {
            property,
            in_list: false,
            in_index: false,
            type_scoped: None,
        }
    }
}

/// What the members of one object share.
struct Element<'a> {
    active: &'a Rc<Active>,
    property: Option<&'a str>,
    expanded_property: Option<&'a str>,
    /// The first key that means `@type`.
    type_key: Option<&'a str>,
    type_scoped: &'a Rc<Active>,
}

fn refuse_dropped(map: &Object) -> CryptoResult<()> {
    let code = if map.is_empty() {
        "empty object"
    } else if map.contains_key("@value") {
        "object with only @value"
    } else if map.contains_key("@list") {
        "object with only @list"
    } else if map.len() == 1 && map.contains_key("@id") {
        "object with only @id"
    } else {
        return Ok(());
    };
    Err(unsafe_input(code))
}

/// `Object.values()` of an expanded member that was an object and is not.
fn string_of(value: &Json) -> CryptoResult<&str> {
    value
        .as_str()
        .ok_or_else(|| syntax("an identifier must be a string."))
}

impl JsonLd {
    /// `jsonld.expand()`.
    pub(super) fn expand_document(
        &self,
        document: &Json,
    ) -> CryptoResult<Vec<Json>> {
        let active = Rc::new(Active::default());
        let out = self.expand_element(&active, document, Place::of(None))?;
        Ok(match out {
            None => Vec::new(),
            Some(Json::Object(mut map))
                if map.len() == 1 && map.contains_key("@graph") =>
            {
                as_array(map.remove("@graph").unwrap_or(Json::Null))
            }
            Some(one) => as_array(one),
        })
    }

    /// `expand()`: `None` is `null`, an element that says nothing.
    fn expand_element(
        &self,
        active: &Rc<Active>,
        element: &Json,
        place: Place<'_>,
    ) -> CryptoResult<Option<Json>> {
        self.work.spend(1)?;
        let property = place.property;
        match element {
            Json::Null => Ok(None),
            Json::Array(list) => {
                let in_list =
                    place.in_list || active.contains(property, "@list");
                let mut out = Vec::new();
                for one in list {
                    let inner = Place {
                        in_list: false,
                        ..place
                    };
                    match self.expand_element(active, one, inner)? {
                        None => {}
                        Some(list @ Json::Array(_)) if in_list => {
                            let mut map = Object::new();
                            map.insert("@list".to_string(), list);
                            out.push(Json::Object(map));
                        }
                        Some(Json::Array(list)) => out.extend(list),
                        Some(one) => out.push(one),
                    }
                }
                Ok(Some(Json::Array(out)))
            }
            Json::Object(map) => self.expand_map(active, map, place),
            scalar => {
                let free = !place.in_list
                    && property.is_none_or(|name| {
                        self.expand_iri(active, name, VOCAB).as_deref()
                            == Some("@graph")
                    });
                if free {
                    return Err(unsafe_input("free-floating scalar"));
                }
                self.expand_scalar(active, property, scalar).map(Some)
            }
        }
    }

    fn expand_map(
        &self,
        active: &Rc<Active>,
        element: &Object,
        place: Place<'_>,
    ) -> CryptoResult<Option<Json>> {
        let property = place.property;
        let expanded_property =
            property.and_then(|name| self.expand_iri(active, name, VOCAB));
        let scoped = active.scoped(property).cloned();
        let mut active = active.clone();
        let outer = match place.type_scoped {
            Some(outer) => Some(outer.clone()),
            None => active.previous.is_some().then(|| active.clone()),
        };
        let keys = sorted_keys(element);
        let mut revert = !place.in_index;
        if let Some(outer) = outer.filter(|_| {
            revert && keys.len() <= 2 && !element.contains_key("@context")
        }) {
            for key in &keys {
                let iri = self.expand_iri(&outer, key, VOCAB);
                if iri.as_deref() == Some("@value") {
                    revert = false;
                    active = outer;
                    break;
                }
                if iri.as_deref() == Some("@id") && keys.len() == 1 {
                    revert = false;
                    break;
                }
            }
        }
        if revert {
            active = Active::reverted(&active);
        }
        if let Some(scoped) = scoped {
            active = self.process(&active, &scoped, true, true)?;
        }
        if let Some(own) = element.get("@context") {
            active = self.process(&active, own, true, false)?;
        }
        let type_scoped = active.clone();
        let mut type_key = None;
        for key in &keys {
            if self.expand_iri(&active, key, VOCAB).as_deref() != Some("@type")
            {
                continue;
            }
            type_key = type_key.or(Some(key.as_str()));
            let mut types: Vec<&str> = each(&element[key.as_str()])
                .iter()
                .filter_map(Json::as_str)
                .collect();
            types.sort_by(|a, b| utf16_cmp(a, b));
            for type_ in types {
                if let Some(scoped) = type_scoped.scoped(Some(type_)) {
                    active = self.process(&active, scoped, false, false)?;
                }
            }
        }
        let mut out = Object::new();
        let at = Element {
            active: &active,
            property,
            expanded_property: expanded_property.as_deref(),
            type_key,
            type_scoped: &type_scoped,
        };
        self.expand_members(&at, element, &mut out)?;
        let count = out.len();
        let mut out = if out.contains_key("@value") {
            Json::Object(checked_value(out)?)
        } else if out.get("@type").is_some_and(|t| !t.is_array()) {
            let one = out["@type"].take();
            out["@type"] = Json::Array(vec![one]);
            Json::Object(out)
        } else if out.contains_key("@type") {
            Json::Object(out)
        } else if out.contains_key("@set") || out.contains_key("@list") {
            if count > 1 && !(count == 2 && out.contains_key("@index")) {
                return Err(syntax(
                    "if an element has the property \"@set\" or \"@list\", \
                     then it can have at most one other property that is \
                     \"@index\".",
                ));
            }
            match out.remove("@set") {
                Some(set) => set,
                None => Json::Object(out),
            }
        } else if count == 1 && out.contains_key("@language") {
            return Err(unsafe_input("object with only @language"));
        } else {
            Json::Object(out)
        };
        if let Json::Object(map) = &mut out {
            if !place.in_list
                && (property.is_none()
                    || expanded_property.as_deref() == Some("@graph")
                    || active.contains(property, "@graph"))
            {
                refuse_dropped(map)?;
            }
        }
        Ok(Some(out))
    }

    /// `_expandObject()`.
    fn expand_members(
        &self,
        at: &Element<'_>,
        element: &Object,
        out: &mut Object,
    ) -> CryptoResult<()> {
        let active = at.active;
        let mut nests = Vec::new();
        let mut plain_value = None;
        let json_type = at
            .type_key
            .and_then(|key| element.get(key))
            .and_then(|types| each(types).first())
            .and_then(Json::as_str)
            .is_some_and(|one| {
                self.expand_iri(active, one, VOCAB).as_deref() == Some("@json")
            });
        for key in sorted_keys(element) {
            self.work.spend(1)?;
            let value = &element[key.as_str()];
            if key == "@context" {
                continue;
            }
            let expanded = self
                .expand_iri(active, key, VOCAB)
                .filter(|iri| is_absolute(iri) || is_keyword(iri))
                .ok_or_else(|| unsafe_input("invalid property"))?;
            if is_keyword(&expanded) {
                if at.expanded_property == Some("@reverse") {
                    return Err(syntax(
                        "a keyword cannot be used as a @reverse property.",
                    ));
                }
                if out.contains_key(&expanded)
                    && expanded != "@included"
                    && expanded != "@type"
                {
                    return Err(syntax("colliding keywords detected."));
                }
            }
            let work = &self.work;
            match expanded.as_str() {
                "@id" => {
                    let Json::String(id) = value else {
                        return Err(syntax("\"@id\" value must a string."));
                    };
                    let id = self
                        .expand_iri(active, id, BASE)
                        .filter(|iri| is_absolute(iri))
                        .ok_or_else(|| {
                            unsafe_input("relative or reserved @id")
                        })?;
                    add_value(work, out, "@id", Json::String(id), Add::PLAIN)?;
                }
                "@type" => self.expand_types(at, value, out)?,
                "@included" => {
                    let inner = self.expand_element(
                        active,
                        value,
                        Place::of(at.property),
                    )?;
                    let list = as_array(inner.unwrap_or(Json::Null));
                    if !list.iter().all(is_subject) {
                        return Err(syntax(
                            "values of @included must expand to node \
                             objects.",
                        ));
                    }
                    add_value(
                        work,
                        out,
                        "@included",
                        Json::Array(list),
                        Add::ARRAY,
                    )?;
                }
                "@graph" if !value.is_object() && !value.is_array() => {
                    return Err(syntax(
                        "\"@graph\" value must not be an object or an \
                         array.",
                    ));
                }
                "@value" => {
                    plain_value = Some(value);
                    if json_type {
                        out.insert("@value".to_string(), value.clone());
                    } else {
                        add_value(
                            work,
                            out,
                            "@value",
                            value.clone(),
                            Add::PLAIN,
                        )?;
                    }
                }
                "@language" => match value {
                    Json::Null => {}
                    Json::String(text) => {
                        let text = text.to_lowercase();
                        if !is_language(&text) {
                            return Err(unsafe_input(
                                "invalid @language value",
                            ));
                        }
                        out.insert(expanded, Json::String(text));
                    }
                    _ => {
                        return Err(syntax(
                            "\"@language\" value must be a string.",
                        ))
                    }
                },
                "@direction" => match value.as_str() {
                    Some("ltr" | "rtl") => {
                        out.insert(expanded, value.clone());
                    }
                    Some(_) => {
                        return Err(syntax(
                            "\"@direction\" must be \"ltr\" or \"rtl\".",
                        ))
                    }
                    None => {
                        return Err(syntax(
                            "\"@direction\" value must be a string.",
                        ))
                    }
                },
                "@index" => {
                    if !value.is_string() {
                        return Err(syntax(
                            "\"@index\" value must be a string.",
                        ));
                    }
                    out.insert(expanded, value.clone());
                }
                "@reverse" => self.expand_reverse(active, value, out)?,
                "@nest" => nests.push(key),
                _ => self.expand_member(at, key, &expanded, value, out)?,
            }
        }
        if out.contains_key("@value")
            && out.get("@type").and_then(Json::as_str) != Some("@json")
            && plain_value
                .is_some_and(|value| value.is_object() || value.is_array())
        {
            return Err(syntax(
                "\"@value\" value must not be an object or an array.",
            ));
        }
        for key in nests {
            for nested in each(&element[key.as_str()]) {
                let nested = nested
                    .as_object()
                    .filter(|map| {
                        !map.keys().any(|k| {
                            self.expand_iri(active, k, VOCAB).as_deref()
                                == Some("@value")
                        })
                    })
                    .ok_or_else(|| {
                        syntax("nested value must be a node object.")
                    })?;
                self.expand_members(at, nested, out)?;
            }
        }
        Ok(())
    }

    fn expand_types(
        &self,
        at: &Element<'_>,
        value: &Json,
        out: &mut Object,
    ) -> CryptoResult<()> {
        let mut types = Vec::new();
        for one in each(value) {
            // An object here is framing's, which nothing in this service
            // asks for.
            let Json::String(one) = one else {
                return Err(syntax(
                    "\"@type\" value must a string, an array of strings, an \
                     empty object, or a default object.",
                ));
            };
            let iri = self
                .expand_iri(at.type_scoped, one, BOTH)
                .filter(|iri| iri == "@json" || is_absolute(iri))
                .ok_or_else(|| unsafe_input("relative @type reference"))?;
            types.push(Json::String(iri));
        }
        add_value(&self.work, out, "@type", Json::Array(types), Add::PLAIN)
    }

    fn expand_reverse(
        &self,
        active: &Rc<Active>,
        value: &Json,
        out: &mut Object,
    ) -> CryptoResult<()> {
        if !value.is_object() {
            return Err(syntax("\"@reverse\" value must be an object."));
        }
        let inner =
            self.expand_element(active, value, Place::of(Some("@reverse")))?;
        let Some(Json::Object(mut inner)) = inner else {
            return Err(syntax("\"@reverse\" value must be an object."));
        };
        if let Some(Json::Object(twice)) = inner.remove("@reverse") {
            for (property, items) in twice {
                add_value(&self.work, out, &property, items, Add::ARRAY)?;
            }
        }
        for (property, items) in inner {
            self.add_reverse(out, &property, items)?;
        }
        Ok(())
    }

    /// Items under the element's `@reverse`.
    fn add_reverse(
        &self,
        out: &mut Object,
        property: &str,
        items: Json,
    ) -> CryptoResult<()> {
        let items = as_array(items);
        if items.iter().any(|item| is_value(item) || is_list(item)) {
            return Err(syntax(
                "\"@reverse\" value must not be a @value or an @list.",
            ));
        }
        let held = out
            .entry("@reverse")
            .or_insert_with(|| Json::Object(Object::new()));
        let Json::Object(map) = held else {
            return Err(syntax("\"@reverse\" value must be an object."));
        };
        add_value(&self.work, map, property, Json::Array(items), Add::ARRAY)
    }

    /// One member that is no keyword, or `@graph`, `@list` or `@set`.
    fn expand_member(
        &self,
        at: &Element<'_>,
        key: &str,
        expanded: &str,
        value: &Json,
        out: &mut Object,
    ) -> CryptoResult<()> {
        let active = at.active;
        let name = Some(key);
        let term = match active.scoped(name) {
            Some(scoped) => self.process(active, scoped, true, true)?,
            None => active.clone(),
        };
        let has = |kind: &str| active.contains(name, kind);
        let result = match value {
            Json::Object(map) if has("@language") => {
                Some(self.expand_language_map(&term, name, map)?)
            }
            Json::Object(map) if has("@index") => {
                let index = term.index_of(name).unwrap_or("@index");
                Some(self.expand_index_map(
                    active,
                    &term,
                    key,
                    map,
                    index,
                    has("@graph"),
                )?)
            }
            Json::Object(map) if has("@id") => Some(self.expand_index_map(
                active,
                &term,
                key,
                map,
                "@id",
                has("@graph"),
            )?),
            Json::Object(map) if has("@type") => Some(self.expand_index_map(
                active,
                &Active::reverted(&term),
                key,
                map,
                "@type",
                false,
            )?),
            _ if expanded == "@list" || expanded == "@set" => {
                let in_list = expanded == "@list";
                let property = at.property.filter(|_| {
                    !(in_list && at.expanded_property == Some("@graph"))
                });
                let inner = Place {
                    in_list,
                    ..Place::of(property)
                };
                self.expand_element(&term, value, inner)?
            }
            _ if active.type_of(name) == Some("@json") => {
                let mut map = Object::new();
                map.insert("@type".to_string(), Json::from("@json"));
                map.insert("@value".to_string(), value.clone());
                Some(Json::Object(map))
            }
            _ => self.expand_element(&term, value, Place::of(name))?,
        };
        let Some(mut result) = result else {
            return Ok(());
        };
        if expanded != "@list" && !is_list(&result) && has("@list") {
            let mut map = Object::new();
            map.insert("@list".to_string(), Json::Array(as_array(result)));
            result = Json::Object(map);
        }
        if has("@graph") && !has("@id") && !has("@index") {
            let mut graphs = Vec::new();
            for one in as_array(result) {
                let map = one
                    .as_object()
                    .ok_or_else(|| syntax("a graph must hold node objects."))?;
                refuse_dropped(map)?;
                let mut graph = Object::new();
                graph.insert("@graph".to_string(), Json::Array(vec![one]));
                graphs.push(Json::Object(graph));
            }
            if graphs.is_empty() {
                return Ok(());
            }
            result = Json::Array(graphs);
        }
        if term.mappings.get(key).is_some_and(|term| term.reverse) {
            // Node adds item by item here, so none leaves the map empty.
            if matches!(&result, Json::Array(l) if l.is_empty()) {
                out.entry("@reverse")
                    .or_insert_with(|| Json::Object(Object::new()));
                return Ok(());
            }
            return self.add_reverse(out, expanded, result);
        }
        add_value(&self.work, out, expanded, result, Add::ARRAY)
    }

    /// `_expandValue()`.
    fn expand_scalar(
        &self,
        active: &Active,
        property: Option<&str>,
        value: &Json,
    ) -> CryptoResult<Json> {
        let expanded =
            property.and_then(|name| self.expand_iri(active, name, VOCAB));
        let iri = |text: &str, against| -> CryptoResult<Json> {
            match self.expand_iri(active, text, against) {
                Some(iri) => Ok(Json::String(iri)),
                None if keyword_like(text) => {
                    Err(unsafe_input("reserved @id value"))
                }
                None => Ok(Json::Null),
            }
        };
        match expanded.as_deref() {
            Some("@id") => return iri(string_of(value)?, BASE),
            Some("@type") => return iri(string_of(value)?, BOTH),
            _ => {}
        }
        let type_ = active.type_of(property);
        let mut out = Object::new();
        if let Json::String(text) = value {
            let against = if type_ == Some("@id")
                || expanded.as_deref() == Some("@graph")
            {
                Some(BASE)
            } else if type_ == Some("@vocab") {
                Some(BOTH)
            } else {
                None
            };
            if let Some(against) = against {
                out.insert("@id".to_string(), iri(text, against)?);
                return Ok(Json::Object(out));
            }
        }
        if expanded.as_deref().is_some_and(is_keyword) {
            return Ok(value.clone());
        }
        match type_ {
            Some(own) if !matches!(own, "@id" | "@vocab" | "@none") => {
                out.insert("@type".to_string(), Json::from(own));
            }
            _ if value.is_string() => {
                if let Some(language) = active.language_of(property) {
                    out.insert("@language".to_string(), language.into());
                }
                if let Some(direction) = active.direction_of(property) {
                    out.insert("@direction".to_string(), direction.into());
                }
            }
            _ => {}
        }
        out.insert("@value".to_string(), value.clone());
        Ok(Json::Object(out))
    }

    fn expand_language_map(
        &self,
        active: &Active,
        property: Option<&str>,
        map: &Object,
    ) -> CryptoResult<Json> {
        let direction = active.direction_of(property);
        let mut out = Vec::new();
        for key in sorted_keys(map) {
            let none =
                self.expand_iri(active, key, VOCAB).as_deref() == Some("@none");
            for item in each(&map[key.as_str()]) {
                if item.is_null() {
                    continue;
                }
                if !item.is_string() {
                    return Err(syntax("language map values must be strings."));
                }
                let mut one = Object::new();
                one.insert("@value".to_string(), item.clone());
                if !none {
                    if !is_language(key) {
                        return Err(unsafe_input("invalid @language value"));
                    }
                    one.insert(
                        "@language".to_string(),
                        key.to_lowercase().into(),
                    );
                }
                if let Some(direction) = direction {
                    one.insert("@direction".to_string(), direction.into());
                }
                out.push(Json::Object(one));
            }
        }
        Ok(Json::Array(out))
    }

    /// `_expandIndexMap()`: `index` is `@index`, a property, `@id` or
    /// `@type`; `outer` is the context the property is named in.
    #[allow(clippy::too_many_arguments)]
    fn expand_index_map(
        &self,
        outer: &Active,
        active: &Rc<Active>,
        property: &str,
        map: &Object,
        index: &str,
        as_graph: bool,
    ) -> CryptoResult<Json> {
        let by_property = if index.starts_with('@') {
            None
        } else {
            self.expand_iri(outer, index, VOCAB)
        };
        let mut active = active.clone();
        let mut out = Vec::new();
        for key in sorted_keys(map) {
            if index == "@type" {
                if let Some(scoped) = active.scoped(Some(key)).cloned() {
                    active = self.process(&active, &scoped, false, false)?;
                }
            }
            let one;
            let value = match &map[key.as_str()] {
                list @ Json::Array(_) => list,
                other => {
                    one = Json::Array(vec![other.clone()]);
                    &one
                }
            };
            let inner = Place {
                in_index: true,
                ..Place::of(Some(property))
            };
            let items = self.expand_element(&active, value, inner)?;
            let expanded = match &by_property {
                Some(_) if key == "@none" => Json::from("@none"),
                Some(_) => {
                    let text = Json::String(key.clone());
                    self.expand_scalar(&active, Some(index), &text)?
                }
                None => match self.expand_iri(&active, key, VOCAB) {
                    Some(iri) => Json::String(iri),
                    None => Json::Null,
                },
            };
            let none = expanded.as_str() == Some("@none");
            let named = match index {
                "@id" => match self.expand_iri(&active, key, BASE) {
                    Some(iri) => Json::String(iri),
                    None => Json::Null,
                },
                "@type" => expanded.clone(),
                _ => Json::String(key.clone()),
            };
            for mut item in as_array(items.unwrap_or(Json::Null)) {
                if as_graph && !is_graph(&item) {
                    let mut graph = Object::new();
                    graph.insert("@graph".to_string(), Json::Array(vec![item]));
                    item = Json::Object(graph);
                }
                let value_object = is_value(&item);
                let Json::Object(node) = &mut item else {
                    return Err(syntax("an index map must hold objects."));
                };
                if index == "@type" {
                    if !none {
                        let mut types = vec![named.clone()];
                        types.extend(
                            node.remove("@type")
                                .map_or_else(Vec::new, as_array),
                        );
                        node.insert("@type".to_string(), types.into());
                    }
                } else if value_object
                    && !matches!(index, "@language" | "@index")
                {
                    return Err(syntax(&format!(
                        "Attempt to add illegal key to value object: \
                         \"{}\".",
                        index
                    )));
                } else if let Some(iri) = &by_property {
                    if !none {
                        let how = Add {
                            prepend: true,
                            ..Add::ARRAY
                        };
                        add_value(
                            &self.work,
                            node,
                            iri,
                            expanded.clone(),
                            how,
                        )?;
                    }
                } else if !none && !node.contains_key(index) {
                    node.insert(index.to_string(), named.clone());
                }
                out.push(item);
            }
        }
        Ok(Json::Array(out))
    }
}

/// The rules a value object has.
fn checked_value(out: Object) -> CryptoResult<Object> {
    let has = |name: &str| out.contains_key(name);
    if has("@type") && (has("@language") || has("@direction")) {
        return Err(syntax(
            "an element containing \"@value\" may not contain both \"@type\" \
             and either \"@language\" or \"@direction\".",
        ));
    }
    if out.keys().any(|key| {
        !matches!(
            key.as_str(),
            "@value" | "@type" | "@index" | "@language" | "@direction"
        )
    }) {
        return Err(syntax(
            "an element containing \"@value\" may only have an \"@index\" \
             property and either \"@type\" or either or both \"@language\" \
             or \"@direction\".",
        ));
    }
    let types = out.get("@type").map_or(&[][..], each);
    if matches!(types, [Json::String(one)] if one == "@json") {
        return Ok(out);
    }
    match &out["@value"] {
        Json::Null => return Err(unsafe_input("null @value value")),
        Json::Array(list) if list.is_empty() => {
            return Err(unsafe_input("null @value value"))
        }
        value => {
            if has("@language") && !each(value).iter().all(Json::is_string) {
                return Err(syntax("only strings may be language-tagged."));
            }
        }
    }
    let absolute = |one: &Json| {
        one.as_str()
            .is_some_and(|t| is_absolute(t) && !t.starts_with("_:"))
    };
    if !types.iter().all(absolute) {
        return Err(syntax(
            "an element containing \"@value\" and \"@type\" must have an \
             absolute IRI for the value of \"@type\".",
        ));
    }
    Ok(out)
}
