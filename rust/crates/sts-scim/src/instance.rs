// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A resource as its schema holds it: every value in it has been read
//! through the schema, and every change to it is.
//!
//! An [`Instance`] is a value and not a shared one: a PATCH works on its own
//! copy, and nothing it does is visible until the copy is written.

use serde_json::{Map, Value};

use crate::error::{ScimError, ScimType, Thrown};
use crate::filter::Filter;
use crate::schema::{Attribute, Direction, Extension, Schema};

type Object = Map<String, Value>;

/// Why a member could not be set.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Unset {
    /// The object has no such member.
    Unknown(String),
    /// The value is not one the member takes.
    Refused(Thrown),
}

impl From<Thrown> for Unset {
    fn from(e: Thrown) -> Unset {
        Unset::Refused(e)
    }
}

fn type_error(text: impl Into<String>) -> Unset {
    Unset::Refused(Thrown::Type(text.into()))
}

fn invalid(text: impl Into<String>) -> Unset {
    let kind = Some(ScimType::InvalidValue);
    Unset::Refused(Thrown::Scim(ScimError::new(400, kind, text)))
}

// A hot path: once per extension a request holds, so no span.
/// Whether anything under a value is said. A `null` where an object could
/// be is refused, as Node refuses it.
pub(crate) fn has_values(value: &Value) -> Result<bool, Thrown> {
    let inner = |v: &Value| match v {
        Value::Array(_) | Value::Object(_) | Value::Null => has_values(v),
        _ => Ok(true),
    };
    let mut held: Box<dyn Iterator<Item = &Value>> = match value {
        Value::Null => {
            return Err(Thrown::Type(
                "Cannot convert undefined or null to object".to_string(),
            ))
        }
        Value::Array(items) => Box::new(items.iter()),
        Value::Object(map) => Box::new(map.values()),
        Value::String(s) => return Ok(!s.is_empty()),
        _ => return Ok(false),
    };
    held.try_fold(false, |found, v| Ok(found || inner(v)?))
}

// Whether a member of an extension holds nothing.
fn hollow(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().all(hollow_item),
        Value::Object(map) => map.values().all(hollow_item),
        _ => false,
    }
}

fn hollow_item(value: &Value) -> bool {
    value.is_null() || hollow(value)
}

fn named<'a>(attributes: &'a [Attribute], key: &str) -> Option<&'a Attribute> {
    // The name itself, or the name in lower case, and no other spelling.
    attributes
        .iter()
        .find(|a| a.name == key || a.name.to_lowercase() == key)
}

/// What a top-level key of a resource is.
#[derive(Debug, Clone, Copy)]
enum Slot<'s> {
    Attribute(&'s Attribute),
    Extension(&'s Extension),
    /// `urn:…:name`, an attribute of an extension.
    Member(&'s Extension, &'s Attribute),
}

fn slot<'s>(schema: &'s Schema, key: &str) -> Option<Slot<'s>> {
    if let Some(a) = named(&schema.attributes, key) {
        return Some(Slot::Attribute(a));
    }
    schema.extensions.iter().find_map(|e| {
        let id = &e.schema.id;
        let (rest, lower) = match key.strip_prefix(id.as_str()) {
            Some(rest) => (rest, false),
            None => (key.strip_prefix(id.to_lowercase().as_str())?, true),
        };
        if rest.is_empty() {
            return Some(Slot::Extension(e));
        }
        let rest = rest.strip_prefix(':')?;
        let found = named(&e.schema.attributes, rest)?;
        // Both halves are as they are, or both are in lower case.
        let same = if lower {
            found.name.to_lowercase() == rest
        } else {
            found.name == rest || id.to_lowercase() == *id
        };
        same.then_some(Slot::Member(e, found))
    })
}

/// A place in a resource: the resource, or a value inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    Key(String),
    At(usize),
}

/// A resource, read through its schema.
#[derive(Debug, Clone, PartialEq)]
pub struct Instance<'s> {
    schema: &'s Schema,
    held: Object,
}

impl<'s> Instance<'s> {
    /// A resource from what was said, cut to what `filter` asks for.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(schema = schema.id, direction = ?direction)
    )]
    pub fn new(
        schema: &'s Schema,
        data: &Value,
        direction: Direction,
        filter: Option<&Filter>,
    ) -> Result<Instance<'s>, Thrown> {
        if let Some(Value::Array(said)) = data.get("schemas") {
            let says = |id: &str| said.iter().any(|v| v == id);
            if !said.is_empty() && !says(&schema.id) {
                return Err(Thrown::scim(
                    400,
                    Some(ScimType::InvalidSyntax),
                    "The request body supplied a schema type that is \
                     incompatible with this resource",
                ));
            }
            let missing = schema
                .extensions
                .iter()
                .find(|e| e.required && !says(&e.schema.id));
            if let Some(e) = missing.filter(|_| !said.is_empty()) {
                return Err(Thrown::scim(
                    400,
                    Some(ScimType::InvalidValue),
                    format!(
                        "The request body is missing schema extension '{}' \
                         required by this resource type",
                        e.schema.id
                    ),
                ));
            }
        }
        let mut held = schema.coerce(data, direction, filter)?;
        if filter.is_some() {
            // What is left of a value is still read as a whole one: a cut
            // that takes a required part away is refused.
            for attribute in &schema.attributes {
                let Some(value) = held.get(&attribute.name) else {
                    continue;
                };
                let kept = attribute
                    .coerce(Some(value), direction)
                    .map_err(|e| Thrown::Scim(e.as_invalid_value()))?;
                put(&mut held, &attribute.name, kept);
            }
        }
        let mut out = Instance { schema, held };
        for extension in &schema.extensions {
            let id = &extension.schema.id;
            let Some(value) = out.held.get(id) else {
                continue;
            };
            if hollow(value) {
                out.drop_extension(id);
            } else {
                out.claim(id);
                out.settle(id);
            }
        }
        Ok(out)
    }

    // A hot path: a field read, so no span.
    /// The schema it was read through.
    pub fn schema(&self) -> &'s Schema {
        self.schema
    }

    // A hot path: a field read, so no span.
    /// A top-level member, by its own name.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.held.get(name)
    }

    // A hot path, as `get()`.
    /// The resource as a document.
    pub fn into_value(self) -> Value {
        Value::Object(self.held)
    }

    // A hot path, as `get()`.
    /// The resource as a document, the instance kept.
    pub fn to_value(&self) -> Value {
        Value::Object(self.held.clone())
    }

    fn drop_extension(&mut self, id: &str) {
        self.held.shift_remove(id);
        if let Some(Value::Array(claimed)) = self.held.get_mut("schemas") {
            claimed.retain(|v| v != id);
        }
    }

    fn claim(&mut self, id: &str) {
        if let Some(Value::Array(claimed)) = self.held.get_mut("schemas") {
            if !claimed.iter().any(|v| v == id) {
                claimed.push(Value::String(id.to_string()));
            }
        }
    }

    // An extension keeps no member that holds nothing, and is not there
    // without a member.
    fn settle(&mut self, id: &str) {
        if let Some(Value::Object(map)) = self.held.get_mut(id) {
            map.retain(|_, v| !hollow(v));
            if map.is_empty() {
                self.held.shift_remove(id);
            }
        }
    }

    // A hot path: once per step of every PATCH path, so no span.
    /// The value at a place.
    pub(crate) fn at(&self, place: &[Step]) -> Option<&Value> {
        let (first, rest) = place.split_first()?;
        let Step::Key(key) = first else { return None };
        let mut node = self.top(key)?;
        for step in rest {
            node = match (step, node) {
                (Step::Key(k), Value::Object(m)) => {
                    m.get(k).or_else(|| lower_member(m, k))?
                }
                (Step::At(at), Value::Array(a)) => a.get(*at)?,
                _ => return None,
            };
        }
        Some(node)
    }

    fn top(&self, key: &str) -> Option<&Value> {
        match slot(self.schema, key)? {
            Slot::Attribute(a) => self.held.get(&a.name),
            Slot::Extension(e) => self.held.get(&e.schema.id),
            Slot::Member(e, a) => self.held.get(&e.schema.id)?.get(&a.name),
        }
    }

    // The attribute the value at a place is one of, or the extension.
    fn attribute_at(&self, place: &[Step]) -> Option<Holder<'s>> {
        let Some((Step::Key(key), rest)) = place.split_first() else {
            return None;
        };
        let mut held = match slot(self.schema, key)? {
            Slot::Attribute(a) | Slot::Member(_, a) => Holder::Of(a),
            Slot::Extension(e) => Holder::Extension(e),
        };
        for step in rest {
            if let Step::Key(k) = step {
                held = match held {
                    Holder::Of(a) => Holder::Of(named(&a.sub_attributes, k)?),
                    Holder::Extension(e) => {
                        Holder::Of(named(&e.schema.attributes, k)?)
                    }
                };
            }
        }
        Some(held)
    }

    // The value at a place, to change.
    fn slot_mut(&mut self, place: &[Step]) -> Option<&mut Value> {
        let (first, rest) = place.split_first()?;
        let Step::Key(key) = first else { return None };
        let mut node = match slot(self.schema, key)? {
            Slot::Attribute(a) => self.held.get_mut(&a.name)?,
            Slot::Extension(e) => self.held.get_mut(&e.schema.id)?,
            Slot::Member(e, a) => {
                self.held.get_mut(&e.schema.id)?.get_mut(&a.name)?
            }
        };
        for step in rest {
            node = match (step, node) {
                (Step::Key(k), Value::Object(m)) => m.get_mut(k)?,
                (Step::At(at), Value::Array(a)) => a.get_mut(*at)?,
                _ => return None,
            };
        }
        Some(node)
    }

    // A hot path: once per value a PATCH sets, so no span.
    /// Sets a member of the value at `place` (the resource where it is
    /// empty); `None` takes it away.
    pub(crate) fn set(
        &mut self,
        place: &[Step],
        key: &str,
        value: Option<&Value>,
    ) -> Result<(), Unset> {
        if place.is_empty() {
            return self.set_top(key, value);
        }
        let holder = self.attribute_at(place);
        let is_list = self.at(place).is_some_and(Value::is_array);
        let (members, of) = match holder {
            Some(Holder::Of(a)) if is_list => {
                return on_list(a, key, value);
            }
            Some(Holder::Of(a)) => (&a.sub_attributes, Some(&a.name)),
            Some(Holder::Extension(e)) => (&e.schema.attributes, None),
            None => return Err(Unset::Unknown(key.to_string())),
        };
        let member = named(members, key)
            .ok_or_else(|| Unset::Unknown(key.to_string()))?;
        let kept =
            member
                .coerce(value, Direction::Both)
                .map_err(|e| match of {
                    Some(name) => {
                        e.and(&format!(" from complex attribute '{name}'"))
                    }
                    None => Thrown::Scim(e.as_invalid_value()),
                })?;
        let Some(Value::Object(map)) = self.slot_mut(place) else {
            return Err(Unset::Unknown(key.to_string()));
        };
        put(map, &member.name, kept);
        self.settle_all();
        Ok(())
    }

    fn settle_all(&mut self) {
        for extension in &self.schema.extensions {
            self.settle(&extension.schema.id);
        }
    }

    fn set_top(
        &mut self,
        key: &str,
        value: Option<&Value>,
    ) -> Result<(), Unset> {
        match slot(self.schema, key) {
            None => Err(Unset::Unknown(key.to_string())),
            Some(Slot::Attribute(a)) => {
                self.may_change(a, value)?;
                let kept = a
                    .coerce(value, Direction::Both)
                    .map_err(|e| Thrown::Scim(e.as_invalid_value()))?;
                put(&mut self.held, &a.name, kept);
                Ok(())
            }
            Some(Slot::Extension(e)) => self.set_extension(e, value),
            Some(Slot::Member(e, a)) => self.set_member(e, a, value),
        }
    }

    // `mutability`: a value that is there stays, unless it is the same one.
    fn may_change(
        &self,
        attribute: &Attribute,
        value: Option<&Value>,
    ) -> Result<(), Unset> {
        let free = ["readWrite", "writeOnly"];
        if free.contains(&attribute.mutability.as_str()) {
            return Ok(());
        }
        let same = |held: &Value| {
            !held.is_object() && !held.is_array() && value == Some(held)
        };
        match self.held.get(&attribute.name) {
            Some(held) if !same(held) => Err(Thrown::scim(
                400,
                Some(ScimType::Mutability),
                format!(
                    "Attribute '{}' already defined and is not mutable",
                    attribute.name
                ),
            )
            .into()),
            _ => Ok(()),
        }
    }

    fn set_extension(
        &mut self,
        extension: &Extension,
        value: Option<&Value>,
    ) -> Result<(), Unset> {
        let refused = |e: Thrown| Thrown::Scim(e.as_invalid_value());
        let id = &extension.schema.id;
        let null = Value::Null;
        let value = value.unwrap_or(&null);
        if !has_values(value).map_err(refused)? {
            self.drop_extension(id);
            return Ok(());
        }
        let kept = extension
            .schema
            .coerce(value, Direction::Both, None)
            .map_err(refused)?;
        self.held.insert(id.clone(), Value::Object(kept));
        self.claim(id);
        self.settle(id);
        let strange = match value {
            Value::Object(map) => map
                .keys()
                .find(|k| named(&extension.schema.attributes, k).is_none())
                .cloned(),
            _ => Some("0".to_string()),
        };
        let absent = self.held.get(id).is_none();
        let first = || value.as_object().and_then(|m| m.keys().next()).cloned();
        match strange.or_else(|| first().filter(|_| absent)) {
            None => Ok(()),
            Some(key) => Err(invalid(format!(
                "Cannot add property {key}, object is not extensible"
            ))),
        }
    }

    fn set_member(
        &mut self,
        extension: &Extension,
        attribute: &Attribute,
        value: Option<&Value>,
    ) -> Result<(), Unset> {
        let id = &extension.schema.id;
        let refused = |e: Thrown| Thrown::Scim(e.as_invalid_value());
        let absent = self.held.get(id).is_none();
        if absent {
            // Nothing is there yet, so the extension is made of this alone.
            let said = match value {
                None => false,
                Some(Value::Null) => {
                    has_values(&Value::Null).map_err(refused)?
                }
                Some(v @ (Value::Array(_) | Value::Object(_))) => {
                    has_values(v).map_err(refused)?
                }
                Some(_) => true,
            };
            if !said {
                self.drop_extension(id);
                return Ok(());
            }
        }
        let kept = attribute.coerce(value, Direction::Both).map_err(refused)?;
        let held = self
            .held
            .entry(id.clone())
            .or_insert_with(|| Value::Object(Object::new()));
        if let Value::Object(map) = held {
            put(map, &attribute.name, kept);
        }
        if self.held.get(id).is_some_and(hollow) {
            self.drop_extension(id);
            if absent {
                // Something was said, and none of it is anything the
                // attribute has.
                return Err(invalid(format!(
                    "Cannot add property {}, object is not extensible",
                    attribute.name
                )));
            }
        } else {
            self.claim(id);
            self.settle(id);
        }
        Ok(())
    }

    // A hot path, as `set()`.
    /// Adds values at the end of a list that is there.
    pub(crate) fn push(
        &mut self,
        place: &[Step],
        key: &str,
        values: &[Value],
    ) -> Result<(), Unset> {
        let mut to = place.to_vec();
        to.push(Step::Key(key.to_string()));
        let Some(Holder::Of(attribute)) = self.attribute_at(&to) else {
            return Err(Unset::Unknown(key.to_string()));
        };
        let start = match self.at(&to) {
            Some(Value::Array(items)) => items.len(),
            _ => return Err(Unset::Unknown(key.to_string())),
        };
        if start + values.len() == 0 {
            // Nothing onto nothing is refused, as Node refuses it.
            return Err(trap("length"));
        }
        let mut more = Vec::with_capacity(values.len());
        for (at, value) in values.iter().enumerate() {
            let kept = pushed(attribute, value)?;
            let nothing = match &kept {
                Value::Null => true,
                Value::Bool(_) => false,
                other => !crate::js::truthy(other),
            };
            if nothing {
                return Err(trap(&(start + at).to_string()));
            }
            more.push(kept);
        }
        if let Some(Value::Array(items)) = self.slot_mut(&to) {
            items.extend(more);
        }
        Ok(())
    }

    /// Whether a PATCH changed anything a reader sees: `meta` is not asked,
    /// and a list with nothing in it is a list that is not there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn differs(&self, from: &Instance<'_>) -> bool {
        let keys: Vec<&String> = from
            .held
            .keys()
            .chain(self.held.keys().filter(|k| !from.held.contains_key(*k)))
            .filter(|k| *k != "meta")
            .collect();
        keys.into_iter()
            .any(|k| changed(from.held.get(k), self.held.get(k)))
    }
}

#[derive(Debug, Clone, Copy)]
enum Holder<'s> {
    Of(&'s Attribute),
    Extension(&'s Extension),
}

fn changed(before: Option<&Value>, after: Option<&Value>) -> bool {
    match (before, after) {
        (None, None) => false,
        (Some(Value::Array(a)), None) => !a.is_empty(),
        (Some(Value::Array(a)), Some(Value::Array(b))) => {
            a.len() != b.len()
                || a.iter().zip(b).any(|(a, b)| changed(Some(a), Some(b)))
        }
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            let other = b.keys().filter(|k| !a.contains_key(*k));
            a.keys().chain(other).any(|k| changed(a.get(k), b.get(k)))
        }
        (a, b) => a != b,
    }
}

fn lower_member<'m>(map: &'m Object, key: &str) -> Option<&'m Value> {
    map.iter()
        .find(|(k, _)| k.to_lowercase() == key)
        .map(|(_, v)| v)
}

fn put(map: &mut Object, name: &str, value: Option<Value>) {
    match value {
        Some(v) => {
            map.insert(name.to_string(), v);
        }
        None => {
            map.shift_remove(name);
        }
    }
}

fn trap(name: &str) -> Unset {
    type_error(format!(
        "'set' on proxy: trap returned falsish for property '{name}'"
    ))
}

// A member of a list, rather than of a value in it: there is none, and what
// is said is whether the value could have been one of the list's.
fn on_list(
    attribute: &Attribute,
    key: &str,
    value: Option<&Value>,
) -> Result<(), Unset> {
    let kept = match value {
        None | Some(Value::Null) => return Err(trap(key)),
        Some(v) => pushed(attribute, v)?,
    };
    if crate::js::truthy(&kept) || kept.is_boolean() {
        Ok(())
    } else {
        Err(trap(key))
    }
}

// One value as a list takes it.
fn pushed(attribute: &Attribute, value: &Value) -> Result<Value, Thrown> {
    if let Some(canonical) = &attribute.canonical_values {
        let known = value
            .as_str()
            .is_some_and(|s| canonical.iter().any(|c| c == s));
        if !known {
            return Err(Thrown::Type(format!(
                "Attribute '{}' does not include canonical value '{}'",
                attribute.name,
                crate::js::string(value)
            )));
        }
    }
    attribute.element(value, Direction::Both)
}
