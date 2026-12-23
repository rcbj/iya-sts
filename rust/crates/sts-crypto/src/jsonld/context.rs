// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! jsonld.js's `context.js` and `ContextResolver.js`: an active context,
//! made from the contexts a document names.
//!
//! The processing mode is JSON-LD 1.1's throughout, so what jsonld.js does
//! for 1.0 is not here.
//!
//! THE READERS ARE A HOT PATH, called for every member of every document,
//! so they carry no span.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use serde_json::Value as Json;

use crate::sigstore::utf16_cmp;
use crate::{CryptoError, CryptoResult};

use super::url::{is_absolute, prepend_base};
use super::value::{
    each, is_keyword, is_language, keyword_like, weight, Object,
};
use super::{unsafe_input, JsonLd};

/// How many contexts one list may lead to (`MAX_CONTEXT_URLS`).
const MAX_CONTEXT_URLS: usize = 10;

/// A term's definition. An outer `Option` is whether the member is there;
/// an inner one is `null`.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Term {
    pub id: Option<Option<String>>,
    pub reverse: bool,
    pub has_colon: bool,
    pub prefix: Option<bool>,
    pub type_: Option<String>,
    pub container: Option<Vec<String>>,
    pub index: Option<String>,
    pub context: Option<Rc<Json>>,
    pub language: Option<Option<String>>,
    pub direction: Option<Option<String>>,
    pub nest: Option<String>,
    pub protected: bool,
}

impl Term {
    /// `_deepCompare()`: containers in any order.
    fn same_as(&self, other: &Term) -> bool {
        let sorted = |term: &Term| {
            let mut copy = term.clone();
            if let Some(container) = copy.container.as_mut() {
                container.sort();
            }
            copy
        };
        sorted(self) == sorted(other)
    }

    pub(super) fn contains(&self, kind: &str) -> bool {
        self.container
            .as_ref()
            .is_some_and(|held| held.iter().any(|one| one == kind))
    }

    pub(super) fn iri(&self) -> Option<&str> {
        self.id.as_ref()?.as_deref()
    }
}

/// `inverse[iri][container]`: the preferred term by language, by type, and
/// for anything.
#[derive(Debug, Default)]
pub(super) struct Preferred {
    pub language: HashMap<String, String>,
    pub type_: HashMap<String, String>,
    pub any: HashMap<String, String>,
}

/// `getInverse()`.
#[derive(Debug, Default)]
pub(super) struct Inverse {
    pub terms: HashMap<String, HashMap<String, Preferred>>,
    /// `fastCurieMap`: the terms, with no colon, an IRI has.
    pub curies: HashMap<String, Vec<String>>,
}

/// An active context.
#[derive(Debug, Default)]
pub(super) struct Active {
    pub mappings: HashMap<Rc<str>, Rc<Term>>,
    has_protected: bool,
    pub base: Option<Option<String>>,
    pub vocab: Option<String>,
    pub language: Option<String>,
    pub direction: Option<String>,
    pub previous: Option<Rc<Active>>,
    inverse: OnceCell<Inverse>,
}

/// `compareShortestLeast()`.
pub(super) fn shortest_least(a: &str, b: &str) -> std::cmp::Ordering {
    let size = |text: &str| text.encode_utf16().count();
    size(a).cmp(&size(b)).then_with(|| utf16_cmp(a, b))
}

impl Active {
    /// `clone()`. It does not carry `@direction`, and neither does what it
    /// keeps of the context before it.
    fn fork(&self) -> Active {
        Active {
            mappings: self.mappings.clone(),
            has_protected: self.has_protected,
            base: self.base.clone(),
            vocab: self.vocab.clone(),
            language: self.language.clone(),
            direction: None,
            previous: self.previous.as_ref().map(Active::settled),
            inverse: OnceCell::new(),
        }
    }

    /// A context as its own clone: itself, unless it has a direction to
    /// lose.
    fn settled(this: &Rc<Active>) -> Rc<Active> {
        let mut at = Some(this);
        while let Some(one) = at {
            if one.direction.is_some() {
                return Rc::new(this.fork());
            }
            at = one.previous.as_ref();
        }
        this.clone()
    }

    /// `revertToPreviousContext()`.
    pub(super) fn reverted(this: &Rc<Active>) -> Rc<Active> {
        match &this.previous {
            Some(previous) => Active::settled(previous),
            None => this.clone(),
        }
    }

    fn mapping(&self, key: Option<&str>) -> Option<&Rc<Term>> {
        self.mappings.get(key?)
    }

    /// `getContextValue(ctx, key, '@context')`.
    pub(super) fn scoped(&self, key: Option<&str>) -> Option<&Rc<Json>> {
        self.mapping(key)?.context.as_ref()
    }

    /// Whether the key's `@container` has `kind`.
    pub(super) fn contains(&self, key: Option<&str>, kind: &str) -> bool {
        self.mapping(key).is_some_and(|term| term.contains(kind))
    }

    pub(super) fn has_container(&self, key: Option<&str>) -> bool {
        self.mapping(key)
            .and_then(|term| term.container.as_ref())
            .is_some_and(|held| !held.is_empty())
    }

    pub(super) fn type_of(&self, key: Option<&str>) -> Option<&str> {
        self.mapping(key)?.type_.as_deref()
    }

    pub(super) fn index_of(&self, key: Option<&str>) -> Option<&str> {
        self.mapping(key)?.index.as_deref()
    }

    pub(super) fn language_of(&self, key: Option<&str>) -> Option<&str> {
        key?;
        match self.mapping(key).and_then(|term| term.language.as_ref()) {
            Some(own) => own.as_deref(),
            None => self.language.as_deref(),
        }
    }

    pub(super) fn direction_of(&self, key: Option<&str>) -> Option<&str> {
        key?;
        match self.mapping(key).and_then(|term| term.direction.as_ref()) {
            Some(own) => own.as_deref(),
            None => self.direction.as_deref(),
        }
    }

    pub(super) fn inverse(&self) -> &Inverse {
        self.inverse.get_or_init(|| self.invert())
    }

    fn invert(&self) -> Inverse {
        let mut out = Inverse::default();
        let default_language = self
            .language
            .clone()
            .unwrap_or_else(|| "@none".to_string())
            .to_lowercase();
        let mut terms: Vec<(&Rc<str>, &Rc<Term>)> =
            self.mappings.iter().collect();
        terms.sort_by(|a, b| shortest_least(a.0, b.0));
        for (name, term) in terms {
            let Some(iri) = term.iri() else {
                continue;
            };
            let mut container = term.container.clone().unwrap_or_default();
            container.sort();
            let container = match term.container {
                Some(_) => container.concat(),
                None => "@none".to_string(),
            };
            if !is_keyword(iri) && !term.has_colon {
                out.curies
                    .entry(iri.to_string())
                    .or_default()
                    .push(name.to_string());
            }
            let entry = out
                .terms
                .entry(iri.to_string())
                .or_default()
                .entry(container)
                .or_default();
            let prefer = |map: &mut HashMap<String, String>, key: &str| {
                map.entry(key.to_string())
                    .or_insert_with(|| name.to_string());
            };
            prefer(&mut entry.any, "@none");
            if term.reverse {
                prefer(&mut entry.type_, "@reverse");
                continue;
            }
            match (&term.type_, &term.language, &term.direction) {
                (Some(none), _, _) if none == "@none" => {
                    prefer(&mut entry.language, "@none");
                    prefer(&mut entry.type_, "@none");
                }
                (Some(own), _, _) => prefer(&mut entry.type_, own),
                (None, Some(language), Some(direction)) => {
                    let key = match (language, direction) {
                        (Some(l), Some(d)) => {
                            format!("{}_{}", l, d).to_lowercase()
                        }
                        (Some(l), None) => l.to_lowercase(),
                        (None, Some(d)) => format!("_{}", d),
                        (None, None) => "@null".to_string(),
                    };
                    prefer(&mut entry.language, &key);
                }
                (None, Some(language), None) => {
                    let key = language.as_deref().unwrap_or("@null");
                    prefer(&mut entry.language, &key.to_lowercase());
                }
                (None, None, Some(direction)) => {
                    let key = match direction {
                        Some(d) => format!("_{}", d),
                        None => "@none".to_string(),
                    };
                    prefer(&mut entry.language, &key);
                }
                (None, None, None) => {
                    let key = match &self.direction {
                        Some(d) => format!("_{}", d),
                        None => default_language.clone(),
                    };
                    prefer(&mut entry.language, &key);
                    prefer(&mut entry.language, "@none");
                    prefer(&mut entry.type_, "@none");
                }
            }
        }
        out
    }
}

/// What an identifier is resolved against.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Against {
    pub vocab: bool,
    pub base: bool,
}

pub(super) const VOCAB: Against = Against {
    vocab: true,
    base: false,
};
pub(super) const BASE: Against = Against {
    vocab: false,
    base: true,
};
pub(super) const BOTH: Against = Against {
    vocab: true,
    base: true,
};

fn syntax(text: &str) -> CryptoError {
    CryptoError::new(format!("Invalid JSON-LD syntax; {}", text))
}

fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Json::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `term.match(/(?::[^:])|\//)`: a term written as an IRI.
fn iri_like(term: &str) -> bool {
    term.contains('/')
        || term
            .chars()
            .zip(term.chars().skip(1))
            .any(|(a, b)| a == ':' && b != ':')
}

type Defined = HashMap<String, bool>;

impl JsonLd {
    /// `expandIri()`: `None` is `null`, what a keyword nobody defined
    /// expands to.
    pub(super) fn expand_iri(
        &self,
        active: &Active,
        value: &str,
        against: Against,
    ) -> Option<String> {
        if is_keyword(value) {
            return Some(value.to_string());
        }
        if keyword_like(value) {
            return None;
        }
        if against.vocab {
            if let Some(id) =
                active.mappings.get(value).and_then(|term| term.id.clone())
            {
                self.work.charge(id.as_ref().map_or(0, String::len));
                return id;
            }
        }
        if let Some((prefix, suffix)) =
            value.split_once(':').filter(|(p, _)| !p.is_empty())
        {
            if prefix == "_" || suffix.starts_with("//") {
                return Some(value.to_string());
            }
            if let Some(term) = active.mappings.get(prefix) {
                if term.prefix == Some(true) {
                    let iri = term.iri().unwrap_or("null");
                    self.work.charge(iri.len());
                    return Some(format!("{}{}", iri, suffix));
                }
            }
            if is_absolute(value) {
                return Some(value.to_string());
            }
        }
        if against.vocab {
            if let Some(vocab) = &active.vocab {
                self.work.charge(vocab.len());
                return Some(format!("{}{}", vocab, value));
            }
        }
        if !against.base {
            return Some(value.to_string());
        }
        let own = self.base.as_deref();
        Some(match &active.base {
            Some(Some(base)) if !base.is_empty() => {
                self.work.charge(base.len());
                prepend_base(Some(&prepend_base(own, base)), value)
            }
            Some(_) => value.to_string(),
            None => prepend_base(own, value),
        })
    }

    /// `_expandIri()` while a context is being read: a term it names is
    /// defined first.
    fn expand_iri_defining(
        &self,
        active: &mut Active,
        value: &str,
        local: &Object,
        defined: &mut Defined,
    ) -> CryptoResult<Option<String>> {
        if is_keyword(value) || keyword_like(value) {
            return Ok(self.expand_iri(active, value, VOCAB));
        }
        if local.contains_key(value) && defined.get(value) != Some(&true) {
            self.define(active, local, value, defined, false)?;
        }
        let known = active.mappings.get(value).is_some_and(|t| t.id.is_some());
        if !known {
            if let Some((prefix, suffix)) = value.split_once(':') {
                if !prefix.is_empty()
                    && prefix != "_"
                    && !suffix.starts_with("//")
                    && local.contains_key(prefix)
                {
                    self.define(active, local, prefix, defined, false)?;
                }
            }
        }
        Ok(self.expand_iri(active, value, VOCAB))
    }

    /// `ContextResolver.resolve()`: the context objects a value names, a
    /// `null` as `None`.
    fn resolve<'a>(
        &self,
        context: &'a Json,
        cycles: &mut HashSet<String>,
        out: &mut Vec<Option<&'a Json>>,
    ) -> CryptoResult<()> {
        let context = match context.get("@context") {
            Some(inner) if truthy(inner) => inner,
            _ => context,
        };
        for one in each(context) {
            match one {
                Json::Null => out.push(None),
                Json::Object(_) => out.push(Some(one)),
                Json::String(url) => {
                    let url = prepend_base(self.base.as_deref(), url);
                    // jsonld.js asks its cache of this operation first, so
                    // naming a context twice is no cycle. Which contexts
                    // the held ones name is fixed, and none names itself.
                    if !cycles.contains(&url) {
                        if cycles.len() > MAX_CONTEXT_URLS {
                            return Err(CryptoError::new(
                                "Maximum number of @context URLs exceeded.",
                            ));
                        }
                        cycles.insert(url.clone());
                    }
                    if let Some(inner) = self.loader.load(&url)?.get("@context")
                    {
                        self.resolve(inner, cycles, out)?;
                    }
                }
                _ => return Err(syntax("@context must be an object.")),
            }
        }
        Ok(())
    }

    /// `process()`: the active context after `local`.
    pub(super) fn process(
        &self,
        active: &Rc<Active>,
        local: &Json,
        propagate: bool,
        override_protected: bool,
    ) -> CryptoResult<Rc<Active>> {
        let mut cycles = HashSet::new();
        self.process_within(
            active,
            local,
            propagate,
            override_protected,
            &mut cycles,
        )
    }

    fn process_within(
        &self,
        active: &Rc<Active>,
        local: &Json,
        propagate: bool,
        override_protected: bool,
        cycles: &mut HashSet<String>,
    ) -> CryptoResult<Rc<Active>> {
        let local = match local.get("@context") {
            Some(inner @ Json::Array(_)) => inner,
            _ => local,
        };
        if local.as_array().is_some_and(Vec::is_empty) {
            return Ok(active.clone());
        }
        let mut resolved = Vec::new();
        self.resolve(local, &mut HashSet::new(), &mut resolved)?;
        let propagate = match resolved.first() {
            Some(first) => first
                .and_then(|document| document.get("@propagate"))
                .and_then(Json::as_bool)
                .unwrap_or(propagate),
            None => return Err(syntax("@context must be an object.")),
        };
        let mut out = active.clone();
        if !propagate && out.previous.is_none() {
            self.work.spend(out.mappings.len())?;
            let mut next = out.fork();
            next.previous = Some(active.clone());
            out = Rc::new(next);
        }
        for document in resolved {
            let Some(document) = document else {
                if !override_protected && out.has_protected {
                    return Err(CryptoError::new(
                        "Tried to nullify a context with protected terms \
                         outside of a term definition.",
                    ));
                }
                out = Rc::new(Active::default());
                continue;
            };
            let context = document.get("@context").unwrap_or(document);
            let Json::Object(context) = context else {
                return Err(syntax("@context must be an object."));
            };
            self.work.spend(out.mappings.len() + context.len())?;
            let mut next = out.fork();
            self.read(&mut next, context, override_protected, cycles)?;
            out = Rc::new(next);
        }
        Ok(out)
    }

    /// One context object onto `next`.
    fn read(
        &self,
        next: &mut Active,
        context: &Object,
        override_protected: bool,
        cycles: &mut HashSet<String>,
    ) -> CryptoResult<()> {
        let mut defined = Defined::new();
        if let Some(version) = context.get("@version") {
            if version.as_f64() != Some(1.1) {
                return Err(CryptoError::new(format!(
                    "Unsupported JSON-LD version: {}",
                    version
                )));
            }
            defined.insert("@version".to_string(), true);
        }
        if let Some(base) = context.get("@base") {
            next.base = Some(match base {
                Json::Null => None,
                Json::String(iri) if is_absolute(iri) => Some(iri.clone()),
                Json::String(iri) => Some(match &next.base {
                    Some(None) => iri.clone(),
                    Some(Some(held)) => prepend_base(Some(held), iri),
                    None => prepend_base(Some(""), iri),
                }),
                _ => {
                    return Err(syntax(
                        "the value of \"@base\" in a @context must be an \
                         absolute IRI, a relative IRI, or null.",
                    ))
                }
            });
            defined.insert("@base".to_string(), true);
        }
        if let Some(value) = context.get("@vocab") {
            next.vocab = match value {
                Json::Null => None,
                Json::String(text) => match self.expand_iri(next, text, BOTH) {
                    Some(iri) if is_absolute(&iri) => Some(iri),
                    _ => return Err(unsafe_input("relative @vocab reference")),
                },
                _ => {
                    return Err(syntax(
                        "the value of \"@vocab\" in a @context must be a \
                         string or null.",
                    ))
                }
            };
            defined.insert("@vocab".to_string(), true);
        }
        if let Some(value) = context.get("@language") {
            next.language =
                match value {
                    Json::Null => None,
                    Json::String(text) if is_language(text) => {
                        Some(text.to_lowercase())
                    }
                    Json::String(_) => {
                        return Err(unsafe_input("invalid @language value"))
                    }
                    _ => return Err(syntax(
                        "the value of \"@language\" in a @context must be a \
                         string or null.",
                    )),
                };
            defined.insert("@language".to_string(), true);
        }
        if let Some(value) = context.get("@direction") {
            next.direction =
                match value.as_str() {
                    Some(way @ ("ltr" | "rtl")) => Some(way.to_string()),
                    None if value.is_null() => None,
                    _ => return Err(syntax(
                        "the value of \"@direction\" in a @context must be \
                         null, \"ltr\", or \"rtl\".",
                    )),
                };
            defined.insert("@direction".to_string(), true);
        }
        if let Some(value) = context.get("@propagate") {
            if !value.is_boolean() {
                return Err(syntax("@propagate value must be a boolean."));
            }
            defined.insert("@propagate".to_string(), true);
        }
        let merged;
        let mut context = context;
        if let Some(value) = context.get("@import") {
            merged = self.import(value, context)?;
            context = &merged;
            defined.insert("@import".to_string(), true);
        }
        defined.insert(
            "@protected".to_string(),
            context.get("@protected").is_some_and(truthy),
        );
        for (key, value) in context {
            self.define(next, context, key, &mut defined, override_protected)?;
            if let Some(scoped) =
                value.as_object().and_then(|term| term.get("@context"))
            {
                self.check_scoped(next, scoped, cycles)?;
            }
        }
        Ok(())
    }

    /// `@import`: a held context's members under this one's.
    fn import(&self, value: &Json, context: &Object) -> CryptoResult<Object> {
        if !value.is_string() {
            return Err(syntax("@import must be a string."));
        }
        let mut found = Vec::new();
        self.resolve(value, &mut HashSet::new(), &mut found)?;
        let [Some(Json::Object(imported))] = found.as_slice() else {
            return Err(syntax("@import must reference a single context."));
        };
        if imported.contains_key("@import") {
            return Err(CryptoError::new(
                "Invalid JSON-LD syntax: imported context must not include \
                 @import.",
            ));
        }
        let mut out = context.clone();
        for (key, value) in imported {
            if !out.contains_key(key) {
                out.insert(key.clone(), value.clone());
            }
        }
        Ok(out)
    }

    /// A term's own context, read once here so that a broken one is refused
    /// whether or not the document uses the term.
    fn check_scoped(
        &self,
        next: &Active,
        scoped: &Json,
        cycles: &mut HashSet<String>,
    ) -> CryptoResult<()> {
        if let Json::String(url) = scoped {
            if !cycles.insert(prepend_base(self.base.as_deref(), url)) {
                return Ok(());
            }
        }
        self.work.spend(next.mappings.len())?;
        let copy = Rc::new(next.fork());
        match self.process_within(&copy, scoped, true, true, cycles) {
            Ok(_) => Ok(()),
            Err(e) => {
                tracing::debug!(error = %e, "a scoped context was refused");
                Err(syntax("invalid scoped context."))
            }
        }
    }

    /// `createTermDefinition()`.
    fn define(
        &self,
        active: &mut Active,
        local: &Object,
        term: &str,
        defined: &mut Defined,
        override_protected: bool,
    ) -> CryptoResult<()> {
        match defined.get(term) {
            Some(true) => return Ok(()),
            Some(false) => {
                return Err(CryptoError::new(
                    "Cyclical context definition detected.",
                ))
            }
            None => {}
        }
        self.work.spend(1)?;
        defined.insert(term.to_string(), false);
        let value = local.get(term).unwrap_or(&Json::Null);
        let type_as_set = term == "@type"
            && value.as_object().is_some_and(|map| {
                map.get("@container").is_none_or(|container| {
                    !truthy(container) || container.as_str() == Some("@set")
                })
            });
        if type_as_set {
            let known = ["@container", "@id", "@protected"];
            let keys = value.as_object().map(Object::keys);
            let mut keys = keys.into_iter().flatten().peekable();
            if keys.peek().is_none()
                || keys.any(|k| !known.contains(&k.as_str()))
            {
                return Err(syntax("keywords cannot be overridden."));
            }
        } else if is_keyword(term) {
            return Err(syntax("keywords cannot be overridden."));
        } else if keyword_like(term) {
            return Err(unsafe_input("reserved term"));
        } else if term.is_empty() {
            return Err(syntax("a term cannot be an empty string."));
        }
        let previous = active.mappings.remove(term);
        let simple = value.is_string() || value.is_null();
        let wrapped;
        let value = match value {
            Json::Object(map) => map,
            Json::String(_) | Json::Null => {
                let mut map = Object::new();
                map.insert("@id".to_string(), value.clone());
                wrapped = map;
                &wrapped
            }
            _ => {
                return Err(syntax(
                    "@context term values must be strings or objects.",
                ))
            }
        };
        for key in value.keys() {
            if !matches!(
                key.as_str(),
                "@container"
                    | "@id"
                    | "@language"
                    | "@reverse"
                    | "@type"
                    | "@context"
                    | "@direction"
                    | "@index"
                    | "@nest"
                    | "@prefix"
                    | "@protected"
            ) {
                return Err(syntax(&format!(
                    "a term definition must not contain {}",
                    key
                )));
            }
        }
        let name: Rc<str> = Rc::from(term);
        let colon = term.find(':').filter(|at| *at > 0);
        let mut made = Term {
            has_colon: colon.is_some(),
            ..Term::default()
        };
        // A definition is in the context while it is made, without its IRI,
        // which is how a term that names itself reads.
        active.mappings.insert(name.clone(), Rc::new(made.clone()));
        if let Some(reverse) = value.get("@reverse") {
            self.define_reverse(
                active, local, value, reverse, defined, &mut made,
            )?;
        } else if let Some(id) = value.get("@id") {
            self.define_id(
                active, local, term, id, simple, defined, &mut made,
            )?;
        }
        if made.id.is_none() {
            made.id = Some(Some(match colon {
                Some(at) => {
                    let prefix = &term[..at];
                    if local.contains_key(prefix) {
                        self.define(active, local, prefix, defined, false)?;
                    }
                    match active.mappings.get(prefix) {
                        Some(held) => format!(
                            "{}{}",
                            held.iri().unwrap_or("null"),
                            &term[at + 1..]
                        ),
                        None => term.to_string(),
                    }
                }
                None if term == "@type" => term.to_string(),
                None => match &active.vocab {
                    Some(vocab) => format!("{}{}", vocab, term),
                    None => {
                        return Err(syntax(
                            "@context terms must define an @id.",
                        ))
                    }
                },
            }));
        }
        let own = value.get("@protected");
        if own == Some(&Json::Bool(true))
            || (local.get("@protected") == Some(&Json::Bool(true))
                && own != Some(&Json::Bool(false)))
        {
            active.has_protected = true;
            made.protected = true;
        }
        defined.insert(term.to_string(), true);
        active.mappings.insert(name.clone(), Rc::new(made.clone()));
        if let Some(type_) = value.get("@type") {
            made.type_ = Some(self.define_type(active, local, type_, defined)?);
        }
        if let Some(container) = value.get("@container") {
            define_container(container, &mut made)?;
        }
        if let Some(index) = value.get("@index") {
            let shown = |v: &Json| match v {
                Json::String(s) => s.clone(),
                other => other.to_string(),
            };
            if !made.contains("@index") {
                return Err(syntax(&format!(
                    "@index without @index in @container: \"{}\" on term \
                     \"{}\".",
                    shown(index),
                    term
                )));
            }
            match index.as_str().filter(|text| !text.starts_with('@')) {
                Some(text) => made.index = Some(text.to_string()),
                None => {
                    return Err(syntax(&format!(
                        "@index must expand to an IRI: \"{}\" on term \
                         \"{}\".",
                        shown(index),
                        term
                    )))
                }
            }
        }
        if let Some(scoped) = value.get("@context") {
            self.work.spend(weight(scoped))?;
            made.context = Some(Rc::new(scoped.clone()));
        }
        if let Some(language) = value
            .get("@language")
            .filter(|_| !value.contains_key("@type"))
        {
            made.language =
                Some(match language {
                    Json::Null => None,
                    Json::String(text) => Some(text.to_lowercase()),
                    _ => return Err(syntax(
                        "@context @language value must be a string or null.",
                    )),
                });
        }
        if let Some(prefix) = value.get("@prefix") {
            if term.contains([':', '/']) {
                return Err(syntax(
                    "@context @prefix used on a compact IRI term",
                ));
            }
            if made.iri().is_some_and(is_keyword) {
                return Err(syntax("keywords may not be used as prefixes"));
            }
            match prefix.as_bool() {
                Some(on) => made.prefix = Some(on),
                None => {
                    return Err(syntax(
                        "@context value for @prefix must be boolean",
                    ))
                }
            }
        }
        if let Some(direction) = value.get("@direction") {
            made.direction = Some(match direction.as_str() {
                Some(way @ ("ltr" | "rtl")) => Some(way.to_string()),
                None if direction.is_null() => None,
                _ => {
                    return Err(syntax(
                        "@direction value must be null, \"ltr\", or \
                         \"rtl\".",
                    ))
                }
            });
        }
        if let Some(nest) = value.get("@nest") {
            made.nest =
                match nest
                    .as_str()
                    .filter(|text| *text == "@nest" || !text.starts_with('@'))
                {
                    Some(text) => Some(text.to_string()),
                    None => return Err(syntax(
                        "@context @nest value must be a string which is not \
                         a keyword other than @nest.",
                    )),
                };
        }
        if matches!(made.iri(), Some("@context" | "@preserve")) {
            return Err(syntax("@context and @preserve cannot be aliased."));
        }
        if let Some(previous) = previous {
            if previous.protected && !override_protected {
                active.has_protected = true;
                made.protected = true;
                if !previous.same_as(&made) {
                    return Err(syntax("tried to redefine a protected term."));
                }
            }
        }
        active.mappings.insert(name, Rc::new(made));
        Ok(())
    }

    fn define_reverse(
        &self,
        active: &mut Active,
        local: &Object,
        value: &Object,
        reverse: &Json,
        defined: &mut Defined,
        made: &mut Term,
    ) -> CryptoResult<()> {
        for other in ["@id", "@nest"] {
            if value.contains_key(other) {
                return Err(syntax(&format!(
                    "a @reverse term definition must not contain {}.",
                    other
                )));
            }
        }
        let Json::String(reverse) = reverse else {
            return Err(syntax("a @context @reverse value must be a string."));
        };
        if keyword_like(reverse) {
            return Err(unsafe_input("reserved @reverse value"));
        }
        let id = self.expand_iri_defining(active, reverse, local, defined)?;
        match id.filter(|iri| is_absolute(iri)) {
            Some(iri) => {
                made.id = Some(Some(iri));
                made.reverse = true;
                Ok(())
            }
            None => Err(syntax(
                "a @context @reverse value must be an absolute IRI or a \
                 blank node identifier.",
            )),
        }
    }

    // The members of one definition, as `createTermDefinition()` has them.
    #[allow(clippy::too_many_arguments)]
    fn define_id(
        &self,
        active: &mut Active,
        local: &Object,
        term: &str,
        id: &Json,
        simple: bool,
        defined: &mut Defined,
        made: &mut Term,
    ) -> CryptoResult<()> {
        let id =
            match id {
                Json::Null => {
                    made.id = Some(None);
                    return Ok(());
                }
                Json::String(id) => id,
                _ => return Err(syntax(
                    "a @context @id value must be an array of strings or a \
                     string.",
                )),
            };
        if !is_keyword(id) && keyword_like(id) {
            return Err(unsafe_input("reserved @id value"));
        }
        if id == term {
            return Ok(());
        }
        let iri = self
            .expand_iri_defining(active, id, local, defined)?
            .filter(|iri| is_absolute(iri) || is_keyword(iri))
            .ok_or_else(|| {
                syntax(
                    "a @context @id value must be an absolute IRI, a blank \
                     node identifier, or a keyword.",
                )
            })?;
        if iri_like(term) {
            let mut copy = defined.clone();
            copy.insert(term.to_string(), true);
            let own =
                self.expand_iri_defining(active, term, local, &mut copy)?;
            if own.as_deref() != Some(iri.as_str()) {
                return Err(syntax(
                    "term in form of IRI must expand to definition.",
                ));
            }
        }
        made.prefix = Some(
            simple
                && !made.has_colon
                && iri.ends_with([':', '/', '?', '#', '[', ']', '@']),
        );
        made.id = Some(Some(iri));
        Ok(())
    }

    fn define_type(
        &self,
        active: &mut Active,
        local: &Object,
        type_: &Json,
        defined: &mut Defined,
    ) -> CryptoResult<String> {
        let Json::String(type_) = type_ else {
            return Err(syntax("an @context @type value must be a string."));
        };
        if matches!(type_.as_str(), "@json" | "@none" | "@id" | "@vocab") {
            return Ok(type_.clone());
        }
        let iri = self
            .expand_iri_defining(active, type_, local, defined)?
            .filter(|iri| is_absolute(iri))
            .ok_or_else(|| {
                syntax("an @context @type value must be an absolute IRI.")
            })?;
        if iri.starts_with("_:") {
            return Err(syntax(
                "an @context @type value must be an IRI, not a blank node \
                 identifier.",
            ));
        }
        Ok(iri)
    }
}

fn define_container(value: &Json, made: &mut Term) -> CryptoResult<()> {
    const KINDS: [&str; 7] = [
        "@list",
        "@set",
        "@index",
        "@language",
        "@graph",
        "@id",
        "@type",
    ];
    let refused = || {
        syntax(&format!(
            "@context @container value must be one of the following: {}",
            KINDS.join(", ")
        ))
    };
    let container: Vec<String> = match value {
        value if !truthy(value) => Vec::new(),
        Json::String(one) => vec![one.clone()],
        Json::Array(list) => list
            .iter()
            .map(|one| one.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or_else(refused)?,
        _ => return Err(refused()),
    };
    let has = |kind: &str| container.iter().any(|one| one == kind);
    if has("@list") {
        if container.len() != 1 {
            return Err(syntax(
                "@context @container with @list must have no other values",
            ));
        }
    } else if has("@graph") {
        if container.iter().any(|kind| {
            !matches!(kind.as_str(), "@graph" | "@id" | "@index" | "@set")
        }) {
            return Err(syntax(
                "@context @container with @graph must have no other values \
                 other than @id, @index, and @set",
            ));
        }
    } else if container.len() > if has("@set") { 2 } else { 1 } {
        return Err(refused());
    }
    if has("@type") {
        let type_ = made.type_.get_or_insert_with(|| "@id".to_string());
        if !matches!(type_.as_str(), "@id" | "@vocab") {
            return Err(syntax(
                "container: @type requires @type to be @id or @vocab.",
            ));
        }
    }
    if !container.iter().all(|kind| KINDS.contains(&kind.as_str())) {
        return Err(refused());
    }
    if made.reverse
        && !container
            .iter()
            .all(|kind| matches!(kind.as_str(), "@index" | "@set"))
    {
        return Err(syntax(
            "@context @container value for a @reverse type definition must \
             be @index or @set.",
        ));
    }
    made.container = Some(container);
    Ok(())
}
