// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PATCH (RFC 7644 section 3.5.2): the message, its paths, and what its
//! operations do to a resource.

use serde_json::{json, Value};

use crate::error::{ScimError, ScimType, Thrown};
use crate::filter::{split_filter, split_path, Filter};
use crate::instance::{Instance, Step, Unset};
use crate::js;
use crate::schema::{Kind, Schema, Target};

/// The schema of a PATCH body.
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

const IN_BODY: &str = "in PatchOp request body";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Add,
    Remove,
    Replace,
}

#[derive(Debug, Clone, PartialEq)]
struct Operation {
    verb: Verb,
    path: Option<String>,
    value: Option<Value>,
}

/// A PATCH body that has been read: what it asks for is known, and whether
/// the resource allows it is not.
#[derive(Debug, Clone, PartialEq)]
pub struct Patch {
    operations: Vec<Operation>,
}

fn refused(kind: ScimType, detail: String) -> Thrown {
    Thrown::scim(400, Some(kind), detail)
}

fn verb_of(op: &str) -> Option<Verb> {
    match op.to_lowercase().as_str() {
        "add" => Some(Verb::Add),
        "remove" => Some(Verb::Remove),
        "replace" => Some(Verb::Replace),
        _ => None,
    }
}

fn read_operation(at: usize, operation: &Value) -> Result<Operation, Thrown> {
    let map = match operation {
        Value::Null => {
            return Err(Thrown::Type(
                "An operation of the PatchOp request body is null".to_string(),
            ))
        }
        Value::Object(map) => map,
        other => {
            let found = if other.is_array() {
                "collection"
            } else {
                js::type_of(other)
            };
            return Err(refused(
                ScimType::InvalidValue,
                format!(
                    "PatchOp request body expected value type 'complex' for \
                     operation {at} but found type '{found}'"
                ),
            ));
        }
    };
    let (path, value) = (map.get("path"), map.get("value"));
    let Some(op) = map.get("op") else {
        return Err(refused(
            ScimType::InvalidValue,
            format!(
                "Missing required attribute 'op' from operation {at} {IN_BODY}"
            ),
        ));
    };
    let Some(verb) = op.as_str().and_then(verb_of) else {
        return Err(refused(
            ScimType::InvalidSyntax,
            format!(
                "Invalid operation '{}' for operation {at} {IN_BODY}",
                js::string(op)
            ),
        ));
    };
    if verb == Verb::Add && value.is_none() {
        return Err(refused(
            ScimType::InvalidValue,
            format!(
                "Missing required attribute 'value' for 'add' op of \
                 operation {at} {IN_BODY}"
            ),
        ));
    }
    if verb == Verb::Remove && path.is_none() {
        return Err(refused(
            ScimType::NoTarget,
            format!(
                "Missing required attribute 'path' for 'remove' op of \
                 operation {at} {IN_BODY}"
            ),
        ));
    }
    let path = match path {
        None => None,
        Some(Value::String(p)) => Some(p.clone()),
        Some(other) => {
            return Err(refused(
                ScimType::InvalidPath,
                format!(
                    "Invalid path '{}' for operation {at} {IN_BODY}",
                    js::string(other)
                ),
            ))
        }
    };
    Ok(Operation {
        verb,
        path,
        value: value.cloned(),
    })
}

impl Patch {
    /// Reads a PATCH body.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(body: Option<&Value>) -> Result<Patch, Thrown> {
        let Some(body) = body else {
            return Err(refused(
                ScimType::InvalidSyntax,
                "Missing message body from PatchOp request".to_string(),
            ));
        };
        let Value::Object(map) = body else {
            return Err(refused(
                ScimType::InvalidSyntax,
                "PatchOp request expected message body to be single complex \
                 value"
                    .to_string(),
            ));
        };
        if !only_schema(map.get("schemas"), PATCH_SCHEMA) {
            return Err(refused(
                ScimType::InvalidSyntax,
                format!(
                    "PatchOp request body messages must exclusively specify \
                     schema as '{PATCH_SCHEMA}'"
                ),
            ));
        }
        let empty = json!([]);
        let Value::Array(items) = map.get("Operations").unwrap_or(&empty)
        else {
            return Err(refused(
                ScimType::InvalidValue,
                "PatchOp expects 'Operations' attribute of 'request' \
                 parameter to be an array"
                    .to_string(),
            ));
        };
        if items.is_empty() {
            return Err(refused(
                ScimType::InvalidValue,
                "PatchOp request body must contain 'Operations' attribute \
                 with at least one operation"
                    .to_string(),
            ));
        }
        let operations = items
            .iter()
            .enumerate()
            .map(|(at, one)| read_operation(at + 1, one))
            .collect::<Result<_, _>>()?;
        Ok(Patch { operations })
    }

    /// Applies the operations, in order, to a copy of the resource. An
    /// operation that fails fails the whole PATCH, and nothing of it is
    /// left: the copy is dropped.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(operations = self.operations.len())
    )]
    pub fn apply<'s>(
        &self,
        source: &Instance<'s>,
    ) -> Result<Instance<'s>, Thrown> {
        let mut target = Instance::new(
            source.schema(),
            &source.to_value(),
            crate::schema::Direction::Both,
            None,
        )?;
        for (at, one) in self.operations.iter().enumerate() {
            let mut work = Work {
                target: &mut target,
                at: at + 1,
            };
            let path = one.path.as_deref();
            let value = one.value.as_ref();
            match one.verb {
                Verb::Add => work.add(path, value)?,
                Verb::Remove => {
                    work.remove(path.unwrap_or_default(), value)?;
                }
                Verb::Replace => work.replace(path, value)?,
            }
        }
        Ok(target)
    }
}

// A hot path: once per message, inside its own span.
// Whether `schemas` names this one and no other. Text is read as Node reads
// it, by its length and by what it holds.
pub(crate) fn only_schema(said: Option<&Value>, wanted: &str) -> bool {
    match said {
        Some(Value::Array(items)) => {
            items.len() == 1 && items.first().is_some_and(|v| v == wanted)
        }
        _ => false,
    }
}

/// `normalisePatch()`: a `remove` of a whole extension becomes a `remove`
/// of each of its attributes, and a `schemas` member that says only what
/// the path says is dropped.
#[tracing::instrument(level = "debug", skip_all, fields(schema = schema.id))]
pub fn normalise(schema: &Schema, mut body: Value) -> Value {
    let Some(Value::Array(operations)) = body.get_mut("Operations") else {
        return body;
    };
    let is_urn =
        |p: &str| p.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("urn:"));
    let text = |op: &Value, name: &str| -> String {
        op.get(name)
            .filter(|v| js::truthy(v))
            .map(js::string)
            .unwrap_or_default()
    };
    let mut expanded = Vec::with_capacity(operations.len());
    for mut op in operations.drain(..) {
        let path = text(&op, "path");
        let removes = text(&op, "op").to_lowercase() == "remove";
        let whole = match schema.target(&path) {
            Ok(Target::Schema(s)) if removes && is_urn(&path) => Some(s),
            _ => None,
        }
        .filter(|s| s.id.to_lowercase() == path.to_lowercase());
        if let Some(whole) = whole {
            for one in whole.attributes.iter().filter(|a| !a.shadow) {
                expanded.push(json!({
                    "op": op["op"],
                    "path": format!("{}:{}", whole.id, one.name),
                }));
            }
            continue;
        }
        if let Some(Value::Object(value)) = op.get_mut("value") {
            let says = match value.get("schemas") {
                Some(Value::Array(names)) => {
                    names.len() == 1
                        && js::string(&names[0]).to_lowercase()
                            == path.to_lowercase()
                }
                _ => false,
            };
            if is_urn(&path) && says {
                value.shift_remove("schemas");
            }
        }
        expanded.push(op);
    }
    *operations = expanded;
    body
}

// What a path came to.
struct Found {
    complex: bool,
    multi_valued: bool,
    // The member at the end of the path; `None` where it ends in a filter.
    property: Option<String>,
    places: Vec<Vec<Step>>,
}

struct Work<'t, 's> {
    target: &'t mut Instance<'s>,
    at: usize,
}

impl Work<'_, '_> {
    fn ending(&self, verb: &str) -> String {
        format!(" for '{verb}' op of operation {} {IN_BODY}", self.at)
    }

    // What a failed change is to the client.
    fn say(&self, verb: &str, property: &str, why: Unset) -> Thrown {
        let ending = self.ending(verb);
        match why {
            Unset::Unknown(_) => refused(
                ScimType::InvalidPath,
                format!(
                    "Invalid attribute path '{property}' in supplied value\
                     {ending}"
                ),
            ),
            Unset::Refused(e) => {
                Thrown::Scim(e.and(&ending).as_invalid_value())
            }
        }
    }

    fn resolve(&mut self, path: &str, verb: &str) -> Result<Found, Thrown> {
        let parts: Vec<&str> = split_path(path)
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();
        let plain: Vec<&str> = parts.iter().map(|p| strip(p)).collect();
        let schema = self.target.schema();
        let Ok(found) = schema.target(&plain.join(".")) else {
            return Err(refused(
                ScimType::InvalidPath,
                format!("Invalid path '{path}'{}", self.ending(verb)),
            ));
        };
        let (complex, mut multi_valued) = match found {
            Target::Schema(_) => (true, false),
            Target::Attribute(a) => (a.kind == Kind::Complex, a.multi_valued),
        };
        let mut places: Vec<Vec<Step>> = vec![Vec::new()];
        let mut property = None;
        for (at, part) in parts.iter().enumerate() {
            let last = at + 1 == parts.len();
            // Every other part is read whole, a filter in it included.
            let (key, filter) = match split_filter(part) {
                Some((key, filter)) if at % 2 == 0 => (key, filter),
                _ => (*part, None),
            };
            if last {
                property = filter.is_none().then(|| key.to_string());
                multi_valued = multi_valued && filter.is_none();
            }
            let mut next = Vec::new();
            for place in std::mem::take(&mut places) {
                let mut inner = place.clone();
                inner.push(Step::Key(key.to_string()));
                if let Some(filter) = filter {
                    next.extend(self.matching(&inner, filter));
                } else if last {
                    next.push(place);
                } else {
                    if self.target.at(&inner).is_none() && verb == "add" {
                        let made =
                            self.target.set(&place, key, Some(&json!({})));
                        if let Err(e) = made {
                            tracing::debug!("Caught in resolve(): {e:?}");
                        }
                    }
                    if self.target.at(&inner).is_some() {
                        next.push(inner);
                    }
                }
            }
            places = next;
        }
        if places.is_empty() && verb != "remove" {
            return Err(refused(
                ScimType::NoTarget,
                format!(
                    "Filter '{path}' does not match any values{}",
                    self.ending(verb)
                ),
            ));
        }
        Ok(Found {
            complex,
            multi_valued,
            property,
            places,
        })
    }

    // The values of a list a bracketed filter keeps. One that cannot be
    // read, or a place that holds no list, matches nothing.
    fn matching(&self, list: &[Step], filter: &str) -> Vec<Vec<Step>> {
        let Some(Value::Array(items)) = self.target.at(list) else {
            return Vec::new();
        };
        let inside = &filter[1..filter.len() - 1];
        let kept = Filter::new(inside).and_then(|f| f.matches(items));
        match kept {
            Ok(kept) => kept
                .into_iter()
                .map(|at| {
                    let mut place = list.to_vec();
                    place.push(Step::At(at));
                    place
                })
                .collect(),
            Err(e) => {
                tracing::debug!("Caught in matching(): {e}");
                Vec::new()
            }
        }
    }

    fn add(
        &mut self,
        path: Option<&str>,
        value: Option<&Value>,
    ) -> Result<(), Thrown> {
        let Some(path) = path else {
            return self.add_each(value);
        };
        let found = self.resolve(path, "add")?;
        let shown = found.property.as_deref().unwrap_or("false").to_string();
        for place in &found.places {
            self.add_at(place, &found, value)
                .map_err(|e| self.say("add", &shown, e))?;
        }
        Ok(())
    }

    fn add_each(&mut self, value: Option<&Value>) -> Result<(), Thrown> {
        match value {
            Some(Value::Object(map)) => {
                for (key, value) in map {
                    self.add(Some(key), Some(value))?;
                }
                Ok(())
            }
            Some(Value::Null) => Err(Thrown::Type(
                "Cannot convert undefined or null to object".to_string(),
            )),
            _ => Err(refused(
                ScimType::InvalidValue,
                format!(
                    "Attribute 'value' must be an object when 'path' is \
                     empty{}",
                    self.ending("add")
                ),
            )),
        }
    }

    fn add_at(
        &mut self,
        place: &[Step],
        found: &Found,
        said: Option<&Value>,
    ) -> Result<(), Unset> {
        let value = said.unwrap_or(&Value::Null);
        let Some(property) = &found.property else {
            if found.complex {
                return self.assign(place, value);
            }
            return Err(Unset::Refused(Thrown::Type(
                "Cannot set a member of a value that is not complex"
                    .to_string(),
            )));
        };
        let mut inner = place.to_vec();
        inner.push(Step::Key(property.clone()));
        let held = self.target.at(&inner);
        if found.multi_valued {
            let values = match value {
                Value::Array(items) => items.clone(),
                one => vec![one.clone()],
            };
            return if held.is_some_and(Value::is_array) {
                self.target.push(place, property, &values)
            } else {
                self.target
                    .set(place, property, Some(&Value::Array(values)))
            };
        }
        if found.complex && held.is_some() {
            return self.assign(&inner, value);
        }
        self.target.set(place, property, said)
    }

    // Each member of a value onto the value at a place.
    fn assign(&mut self, place: &[Step], value: &Value) -> Result<(), Unset> {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    self.target.set(place, key, Some(value))?;
                }
                Ok(())
            }
            Value::Array(items) if items.is_empty() => Ok(()),
            Value::String(s) if s.is_empty() => Ok(()),
            Value::Array(_) | Value::String(_) => {
                Err(Unset::Unknown("0".to_string()))
            }
            _ => Ok(()),
        }
    }

    fn remove(
        &mut self,
        path: &str,
        value: Option<&Value>,
    ) -> Result<(), Thrown> {
        let found = self.resolve(path, "remove")?;
        let Some(property) = found.property.clone() else {
            // The path ends in a filter: what it matched leaves its list.
            let gone: Vec<usize> = found
                .places
                .iter()
                .filter_map(|p| match p.last() {
                    Some(Step::At(at)) => Some(*at),
                    _ => None,
                })
                .collect();
            let parent = without_last_filter(path);
            return self.remove_from(&parent, |_, _| Ok(gone.clone()));
        };
        let Some(value) = value.filter(|_| found.multi_valued) else {
            for place in &found.places {
                self.target
                    .set(place, &property, None)
                    .map_err(|e| self.say("remove", &property, e))?;
            }
            return Ok(());
        };
        let values = match value {
            Value::Array(items) => items.clone(),
            one => vec![one.clone()],
        };
        self.remove_from(path, |held, complex| {
            matching_values(held, complex, &values)
        })
    }

    // Takes from each list a path names what `which` picks out of it, and
    // the list with it when nothing is left.
    fn remove_from(
        &mut self,
        path: &str,
        which: impl Fn(Option<&[Value]>, bool) -> Result<Vec<usize>, Thrown>,
    ) -> Result<(), Thrown> {
        let found = self.resolve(path, "remove")?;
        let Some(property) = found.property.clone() else {
            return Ok(());
        };
        for place in &found.places {
            let mut done = || -> Result<(), Unset> {
                let mut inner = place.clone();
                inner.push(Step::Key(property.clone()));
                if !found.multi_valued {
                    return self.target.set(place, &property, None);
                }
                let held = match self.target.at(&inner) {
                    Some(Value::Array(items)) => Some(items.as_slice()),
                    _ => None,
                };
                let gone = which(held, found.complex)?;
                let left: Vec<Value> = held
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                    .filter(|(at, _)| !gone.contains(at))
                    .map(|(_, v)| v.clone())
                    .collect();
                // Two changes and not one: a list that may not change
                // refuses the second.
                let empty = left.is_empty();
                self.target
                    .set(place, &property, Some(&Value::Array(left)))?;
                if empty {
                    self.target.set(place, &property, None)?;
                }
                Ok(())
            };
            done().map_err(|e| self.say("remove", &property, e))?;
        }
        Ok(())
    }

    fn replace(
        &mut self,
        path: Option<&str>,
        value: Option<&Value>,
    ) -> Result<(), Thrown> {
        if let Some(path) = path {
            if let Err(e) = self.remove(path, None) {
                tracing::debug!("Caught in replace(): {e}");
            }
        }
        let added = match self.add(path, value) {
            Err(Thrown::Scim(e)) if e.scim_type == Some(ScimType::NoTarget) => {
                match path {
                    Some(path) => {
                        self.add(Some(&without_last_filter(path)), value)
                    }
                    None => Err(Thrown::Type(e.detail)),
                }
            }
            other => other,
        };
        added.map_err(as_replace)
    }
}

// The sentence of an `add` that was half of a `replace`.
fn as_replace(why: Thrown) -> Thrown {
    let say = |text: &str| {
        let at = ["for 'add' op", "for 'remove' op"]
            .iter()
            .filter_map(|w| text.find(w).map(|at| (at, w.len())))
            .min();
        match at {
            Some((at, long)) => {
                format!("{}for 'replace' op{}", &text[..at], &text[at + long..])
            }
            None => text.to_string(),
        }
    };
    match why {
        Thrown::Type(text) => Thrown::Type(say(&text)),
        Thrown::Scim(e) => Thrown::Scim(ScimError {
            detail: say(&e.detail),
            ..e
        }),
    }
}

fn strip(part: &str) -> &str {
    split_filter(part).map_or(part, |(key, _)| key)
}

fn without_last_filter(path: &str) -> String {
    let parts: Vec<&str> = split_path(path)
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    let last = parts.len().saturating_sub(1);
    let kept: Vec<&str> = parts
        .iter()
        .enumerate()
        .map(|(at, p)| if at == last { strip(p) } else { p })
        .collect();
    kept.join(".")
}

// Which of a list's values a `remove` with a `value` names: the same simple
// value, or a complex one with every member the value gives.
fn matching_values(
    held: Option<&[Value]>,
    complex: bool,
    values: &[Value],
) -> Result<Vec<usize>, Thrown> {
    let simple = |v: &Value| !v.is_object() && !v.is_array();
    if !complex || values.iter().all(simple) {
        let same = |v: &Value| simple(v) && values.contains(v);
        return Ok(held
            .unwrap_or_default()
            .iter()
            .enumerate()
            .filter(|(_, v)| same(v))
            .map(|(at, _)| at)
            .collect());
    }
    let mut terms = Vec::with_capacity(values.len());
    for value in values {
        let members: Vec<(String, &Value)> = match value {
            Value::Object(map) => {
                map.iter().map(|(k, v)| (k.clone(), v)).collect()
            }
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(at, v)| (at.to_string(), v))
                .collect(),
            Value::Null => {
                return Err(Thrown::Type(
                    "Cannot convert undefined or null to object".to_string(),
                ))
            }
            _ => Vec::new(),
        };
        let said: Vec<String> = members
            .into_iter()
            .map(|(key, value)| match value {
                Value::String(s) => format!("{key} eq \"{s}\""),
                other => format!("{key} eq {}", js::string(other)),
            })
            .collect();
        terms.push(said.join(" and "));
    }
    let filter = Filter::new(&terms.join(" or "))?;
    let Some(held) = held else {
        return Err(Thrown::Type(
            "There are no values to remove from".to_string(),
        ));
    };
    filter.matches(held)
}
