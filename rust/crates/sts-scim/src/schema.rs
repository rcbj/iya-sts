// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RFC 7643's schemas: an attribute and its characteristics, a schema and
//! its extensions, and what a value has to be to fit one.
//!
//! The definitions are the model's (`models/scim/scim.tsp`, compiled into
//! `generated/scim.json`), and the rules about a value are the ones Node's
//! SCIM library applies: a member is found in any case, an unknown member
//! is dropped, `null` is "not said", and a value of the wrong type is a
//! sentence naming the attribute.
//!
//! A resource is JSON. JavaScript's `undefined` is a member that is absent.

use std::sync::{Arc, OnceLock};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::error::Thrown;
use crate::filter::{self, Filter};
use crate::js;

/// A JSON object.
pub type Object = Map<String, Value>;

/// Which way a value is travelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// From a client.
    In,
    /// To a client.
    Out,
    /// Neither yet: a resource being changed by a PATCH.
    Both,
}

/// RFC 7643 section 2.3's data types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    String,
    Complex,
    Boolean,
    Binary,
    Decimal,
    Integer,
    DateTime,
    Reference,
}

impl Kind {
    // A hot path: a table lookup, so no span.
    /// The type as a schema document spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::String => "string",
            Kind::Complex => "complex",
            Kind::Boolean => "boolean",
            Kind::Binary => "binary",
            Kind::Decimal => "decimal",
            Kind::Integer => "integer",
            Kind::DateTime => "dateTime",
            Kind::Reference => "reference",
        }
    }
}

/// One attribute, or one sub-attribute (RFC 7643 section 7).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attribute {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(default)]
    pub multi_valued: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub case_exact: bool,
    /// `readWrite`, `readOnly`, `immutable` or `writeOnly`.
    pub mutability: String,
    /// `default`, `always`, `never` or `request`.
    pub returned: String,
    /// `none`, `server`, `global`, or `unpublished`: said to nobody.
    pub uniqueness: String,
    pub direction: Direction,
    #[serde(default)]
    pub canonical_values: Option<Vec<String>>,
    #[serde(default)]
    pub reference_types: Option<Vec<String>>,
    #[serde(default)]
    pub sub_attributes: Vec<Attribute>,
    /// One of the common attributes, which a schema document leaves out.
    #[serde(default)]
    pub shadow: bool,
}

fn named_type(value: &Value) -> &'static str {
    match js::type_of(value) {
        "object" => "complex",
        other => other,
    }
}

impl Attribute {
    // Reads what the value is and says why it does not fit.
    fn wrong(&self, wanted: &str, value: &Value) -> Thrown {
        let name = &self.name;
        Thrown::Type(if value.is_array() {
            format!(
                "Attribute '{name}' expected single value of type '{wanted}'"
            )
        } else {
            format!(
                "Attribute '{name}' expected value type '{wanted}' but found \
                 type '{}'",
                named_type(value)
            )
        })
    }

    fn check_number(&self, value: &Value) -> Result<(), Thrown> {
        let wanted = self.kind.as_str();
        if value.is_array() || value.is_object() {
            return Err(self.wrong(wanted, value));
        }
        let text = js::string(value);
        let body = text.strip_prefix('-').unwrap_or(&text);
        let mut parts = body.splitn(2, '.');
        let digits = |p: Option<&str>| {
            p.is_some_and(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            })
        };
        let whole = digits(parts.next());
        let fraction = parts.next();
        if !whole || (fraction.is_some() && !digits(fraction)) {
            return Err(self.wrong(wanted, value));
        }
        let found = if fraction.is_some() {
            "decimal"
        } else {
            "integer"
        };
        if found != wanted {
            return Err(Thrown::Type(format!(
                "Attribute '{}' expected value type '{wanted}' but found \
                 type '{found}'",
                self.name
            )));
        }
        Ok(())
    }

    fn check_reference(&self, value: &Value) -> Result<(), Thrown> {
        if !value.is_string() && !value.is_null() {
            return Err(self.wrong("reference", value));
        }
        let text = js::string(value);
        let types = self.reference_types.as_deref().unwrap_or_default();
        if types.is_empty() {
            return Err(Thrown::Type(format!(
                "Attribute '{}' with type 'reference' does not specify any \
                 referenceTypes",
                self.name
            )));
        }
        let parsed = url::Url::parse(&text).ok();
        let fits = types.iter().any(|t| match t.as_str() {
            "external" => parsed
                .as_ref()
                .and_then(url::Url::host_str)
                .is_some_and(|h| !h.is_empty()),
            "uri" => parsed.is_some() || text.starts_with('/'),
            other => {
                text.starts_with(other) || text.contains(&format!("/{other}"))
            }
        });
        if fits {
            return Ok(());
        }
        let listed: Vec<String> =
            types.iter().map(|t| format!("'{t}'")).collect();
        Err(Thrown::Type(format!(
            "Attribute '{}' expected value type 'reference' to refer to one \
             of: {}",
            self.name,
            listed.join(", ")
        )))
    }

    // One simple value, checked and turned into what is kept.
    fn simple(&self, value: &Value) -> Result<Value, Thrown> {
        match self.kind {
            Kind::String => {
                if !value.is_string() && !value.is_null() {
                    return Err(self.wrong("string", value));
                }
                Ok(Value::String(js::string(value)))
            }
            Kind::Reference => {
                self.check_reference(value)?;
                Ok(Value::String(js::string(value)))
            }
            Kind::Boolean => {
                if !value.is_boolean() && !value.is_null() {
                    return Err(self.wrong("boolean", value));
                }
                Ok(Value::Bool(js::truthy(value)))
            }
            Kind::Decimal | Kind::Integer => {
                self.check_number(value)?;
                Ok(js::number(js::to_number(&js::string(value))))
            }
            Kind::Binary => {
                if !value.is_string() {
                    return Err(self.wrong("binary", value));
                }
                Ok(value.clone())
            }
            Kind::DateTime => {
                let ms = value.as_str().and_then(js::date_ms);
                let Some(ms) = ms else {
                    return Err(self.wrong("dateTime", value));
                };
                let text = js::iso(ms);
                if !js::is_iso_date(&text) {
                    return Err(Thrown::Type(format!(
                        "Attribute '{}' expected value to be a valid date",
                        self.name
                    )));
                }
                Ok(Value::String(text))
            }
            Kind::Complex => self.object(value, Direction::Both),
        }
    }

    // A hot path: once per resource or value, so no span.
    /// One complex value: every member it knows, in the schema's order.
    pub(crate) fn object(
        &self,
        value: &Value,
        direction: Direction,
    ) -> Result<Value, Thrown> {
        let empty = Object::new();
        let source =
            match value {
                Value::Object(map) => map,
                // An array has no member a schema names.
                Value::Array(_) => &empty,
                other => {
                    return Err(Thrown::Type(format!(
                    "Complex attribute '{}' expected complex value but found \
                     type '{}'",
                    self.name,
                    if other.is_null() { "null" } else { js::type_of(other) }
                )))
                }
            };
        let inside = |e: Thrown| {
            e.and(&format!(" from complex attribute '{}'", self.name))
        };
        let mut held = Object::new();
        for (key, value) in source {
            let Some(sub) = self.sub(&key.to_lowercase()) else {
                continue;
            };
            match sub.coerce(Some(value), direction).map_err(inside)? {
                Some(v) => {
                    held.insert(sub.name.clone(), v);
                }
                None => {
                    held.shift_remove(&sub.name);
                }
            }
        }
        let mut out = Object::new();
        for sub in &self.sub_attributes {
            match held.shift_remove(&sub.name) {
                Some(v) => {
                    out.insert(sub.name.clone(), v);
                }
                None => {
                    sub.coerce(None, direction).map_err(inside)?;
                }
            }
        }
        Ok(Value::Object(out))
    }

    // A hot path: once per member of every value, so no span.
    /// The sub-attribute a lower-cased name is.
    pub fn sub(&self, lower: &str) -> Option<&Attribute> {
        self.sub_attributes
            .iter()
            .find(|a| a.name.to_lowercase() == lower)
    }

    // A hot path: once per attribute of every resource, so no span.
    /// What is kept of a value (`None` is "not said"), or why it does not
    /// fit.
    pub fn coerce(
        &self,
        source: Option<&Value>,
        direction: Direction,
    ) -> Result<Option<Value>, Thrown> {
        let applies = direction == Direction::Both
            || self.direction == Direction::Both
            || self.direction == direction;
        if !applies {
            return Ok(None);
        }
        let name = &self.name;
        let said = source.filter(|v| !v.is_null());
        if said.is_none()
            && self.required
            && (direction != Direction::Both || self.direction == direction)
        {
            return Err(Thrown::Type(format!(
                "Required attribute '{name}' is missing"
            )));
        }
        let Some(source) = source else {
            return Ok(None);
        };
        if self.multi_valued && !source.is_array() {
            return Err(Thrown::Type(format!(
                "Attribute '{name}' expected to be a collection"
            )));
        }
        if !self.multi_valued && source.is_array() {
            return Err(Thrown::Type(format!(
                "Attribute '{name}' is not multi-valued and must not be a \
                 collection"
            )));
        }
        if let Some(canonical) = &self.canonical_values {
            let known = |v: &Value| {
                v.as_str().is_some_and(|s| canonical.iter().any(|c| c == s))
            };
            let fits = match source {
                Value::Array(items) => items.iter().all(known),
                one => known(one),
            };
            if !fits {
                return Err(Thrown::Type(format!(
                    "Attribute '{name}' contains non-canonical value"
                )));
            }
        }
        match source {
            Value::Null => Ok(None),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for one in items {
                    out.push(self.element(one, direction)?);
                }
                Ok(Some(Value::Array(out)))
            }
            one if self.kind == Kind::Complex => {
                self.object(one, direction).map(Some)
            }
            one => self.simple(one).map(Some),
        }
    }

    // A hot path: once per resource or value, so no span.
    /// One value of a multi-valued attribute. A `null` among complex values
    /// is an empty place, and stays one.
    pub(crate) fn element(
        &self,
        value: &Value,
        direction: Direction,
    ) -> Result<Value, Thrown> {
        if self.kind != Kind::Complex {
            return self.simple(value);
        }
        if value.is_null() {
            return Ok(Value::Null);
        }
        self.object(value, direction)
    }

    /// The attribute as a Schema resource describes it, its members in the
    /// order Node writes them.
    #[tracing::instrument(level = "debug", skip(self), fields(n = self.name))]
    pub fn describe(&self) -> Value {
        let mut out = Object::new();
        let mut put = |key: &str, value: Value| {
            out.insert(key.to_string(), value);
        };
        put("name", json!(self.name));
        put("type", json!(self.kind.as_str()));
        if self.kind == Kind::Reference {
            put(
                "referenceTypes",
                match &self.reference_types {
                    Some(types) => json!(types),
                    None => json!(false),
                },
            );
        }
        put("multiValued", json!(self.multi_valued));
        put("description", json!(self.description));
        put("required", json!(self.required));
        if self.kind == Kind::Complex {
            let subs: Vec<Value> = self
                .sub_attributes
                .iter()
                .map(Attribute::describe)
                .collect();
            put("subAttributes", Value::Array(subs));
        }
        let text = [Kind::String, Kind::Reference, Kind::Binary];
        if self.case_exact || text.contains(&self.kind) {
            put(
                "caseExact",
                json!(self.case_exact || self.kind == Kind::Binary),
            );
        }
        if let Some(values) = &self.canonical_values {
            put("canonicalValues", json!(values));
        }
        put("mutability", json!(self.mutability));
        put("returned", json!(self.returned));
        if self.kind != Kind::Boolean && self.uniqueness != "unpublished" {
            put("uniqueness", json!(self.uniqueness));
        }
        Value::Object(out)
    }
}

/// An extension a resource type carries.
#[derive(Debug, Clone, PartialEq)]
pub struct Extension {
    pub schema: Arc<Schema>,
    pub required: bool,
}

/// One schema: its attributes, the common ones first, and its extensions.
#[derive(Debug, Clone, PartialEq)]
pub struct Schema {
    pub id: String,
    pub name: String,
    pub description: String,
    pub attributes: Vec<Attribute>,
    pub extensions: Vec<Extension>,
}

/// What a name in a path or a filter is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Target<'s> {
    Attribute(&'s Attribute),
    Schema(&'s Schema),
}

impl Schema {
    // A hot path: once per name in every filter and path, so no span.
    /// `SchemaDefinition.attribute()`: what a dotted, perhaps
    /// URN-qualified, name is, in any case.
    pub fn target(&self, name: &str) -> Result<Target<'_>, Thrown> {
        let lower = name.to_lowercase();
        if lower.starts_with("urn:") {
            let prefix = |s: &Schema| lower.starts_with(&s.id.to_lowercase());
            let own = self.id.to_lowercase();
            let schema = self
                .extensions
                .iter()
                .map(|e| e.schema.as_ref())
                .find(|s| prefix(s))
                .or_else(|| {
                    (lower == own || lower.starts_with(&format!("{own}:")))
                        .then_some(self)
                });
            let Some(schema) = schema else {
                return Err(Thrown::Type(format!(
                    "Schema definition '{}' does not declare schema \
                     extension for namespaced target '{name}'",
                    self.id
                )));
            };
            // The id is ASCII, so its length is the same in either case.
            let rest = name.get(schema.id.len() + 1..).unwrap_or("");
            return if rest.is_empty() {
                Ok(Target::Schema(schema))
            } else {
                schema.target(rest)
            };
        }
        let mut parts = name.split('.');
        let first = parts.next().unwrap_or("");
        let Some(mut found) = self.attribute(first) else {
            return Err(Thrown::Type(format!(
                "Schema definition '{}' does not declare attribute '{first}'",
                self.id
            )));
        };
        let mut spent = first.to_string();
        for part in parts {
            if found.kind != Kind::Complex {
                return Err(Thrown::Type(format!(
                    "Attribute '{spent}' of schema '{}' is not of type \
                     'complex' and does not define any subAttributes",
                    self.id
                )));
            }
            found = found.sub(&part.to_lowercase()).ok_or_else(|| {
                Thrown::Type(format!(
                    "Attribute '{spent}' of schema '{}' does not declare \
                     subAttribute '{part}'",
                    self.id
                ))
            })?;
            spent.push('.');
            spent.push_str(part);
        }
        Ok(Target::Attribute(found))
    }

    // A hot path, as `target()`.
    /// A top-level attribute, in any case.
    pub fn attribute(&self, name: &str) -> Option<&Attribute> {
        let lower = name.to_lowercase();
        self.attributes
            .iter()
            .find(|a| a.name.to_lowercase() == lower)
    }

    // A hot path, as `target()`.
    /// The extension with exactly this id.
    pub fn extension(&self, id: &str) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.schema.id == id)
    }

    /// The schema as `/Schemas` describes it.
    #[tracing::instrument(level = "debug", skip(self), fields(id = self.id))]
    pub fn describe(&self) -> Value {
        let attributes: Vec<Value> = self
            .attributes
            .iter()
            .filter(|a| !a.shadow)
            .map(Attribute::describe)
            .collect();
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "attributes": attributes,
            "meta": {
                "resourceType": "Schema",
                "location": format!("/{}", self.id),
            },
        })
    }

    // The `schemas` a resource claims: this one, each extension it holds a
    // value of, and what it says itself.
    fn claimed(&self, data: &Object) -> Value {
        let mut out = vec![json!(self.id)];
        let mut add = |value: Value| {
            if !out.contains(&value) {
                out.push(value);
            }
        };
        for extension in &self.extensions {
            let id = &extension.schema.id;
            let prefix = format!("{id}:");
            if data.contains_key(id)
                || data.keys().any(|k| k.starts_with(&prefix))
            {
                add(json!(id));
            }
        }
        if let Some(Value::Array(said)) = data.get("schemas") {
            said.iter().cloned().for_each(add);
        }
        Value::Array(out)
    }

    /// `SchemaDefinition.coerce()`: the resource as this schema keeps it,
    /// cut to what `filter` (an `attributes` or `excludedAttributes`
    /// parameter) asks for.
    #[tracing::instrument(
        level = "debug",
        skip(self, data, filter),
        fields(id = self.id)
    )]
    pub fn coerce(
        &self,
        data: &Value,
        direction: Direction,
        filter: Option<&Filter>,
    ) -> Result<Object, Thrown> {
        let Value::Object(data) = data else {
            return Err(Thrown::Type(
                "Expected 'data' parameter to be an object in \
                 SchemaDefinition instance"
                    .to_string(),
            ));
        };
        let mut source = lowered(data);
        source.insert("schemas".to_string(), self.claimed(data));
        let mut meta = match data.get("meta") {
            Some(Value::Object(m)) => m.clone(),
            _ => Object::new(),
        };
        meta.insert("resourceType".to_string(), json!(self.name));
        source.insert("meta".to_string(), Value::Object(meta));
        let mut target = Object::new();
        for attribute in &self.attributes {
            let said = source.get(&attribute.name.to_lowercase());
            if let Some(v) = attribute.coerce(said, direction)? {
                target.insert(attribute.name.clone(), v);
            }
        }
        for extension in &self.extensions {
            let id = &extension.schema.id;
            let mixed = mixed_source(&source, &id.to_lowercase());
            if mixed.is_empty() {
                if extension.required {
                    return Err(Thrown::Type(format!(
                        "Missing values for required schema extension '{id}'"
                    )));
                }
                continue;
            }
            let own = filter.and_then(|f| f.for_extension(id));
            let held = extension
                .schema
                .coerce(&Value::Object(mixed), direction, own.as_ref())
                .map_err(|e| e.and(&format!(" in schema extension '{id}'")))?;
            target.insert(id.clone(), Value::Object(held));
        }
        match filter {
            None => Ok(target),
            Some(f) => filter::project(self, f, target),
        }
    }
}

fn lowered(data: &Object) -> Object {
    data.iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect()
}

// An extension's values however they were sent: as an object under its URN,
// and as members spelled `urn:…:name` and `urn:…:name.part`.
fn mixed_source(source: &Object, id: &str) -> Object {
    let mut named = Object::new();
    let prefix = format!("{id}:");
    for (key, value) in source {
        let Some(rest) = key.strip_prefix(&prefix) else {
            continue;
        };
        place(&mut named, rest, value);
    }
    let mut out = Object::new();
    if let Some(Value::Object(held)) = source.get(id) {
        merge(&mut out, held);
    }
    merge(&mut out, &named);
    out
}

fn place(into: &mut Object, path: &str, value: &Value) {
    match path.split_once('.') {
        None => {
            into.insert(path.to_string(), value.clone());
        }
        Some((first, rest)) => {
            let held = into.entry(first).or_insert(Value::Null);
            if held.is_null() {
                *held = json!({});
            }
            if let Value::Object(inner) = held {
                place(inner, rest, value);
            }
        }
    }
}

fn merge(into: &mut Object, from: &Object) {
    for (key, value) in from {
        let key = key.to_lowercase();
        match (value, into.get_mut(&key)) {
            (Value::Array(more), Some(Value::Array(held))) => {
                held.extend(more.iter().cloned());
            }
            (Value::Object(more), Some(Value::Object(held))) => {
                merge(held, more);
            }
            (Value::Object(more), _) => {
                let mut held = Object::new();
                merge(&mut held, more);
                into.insert(key, Value::Object(held));
            }
            (other, _) => {
                into.insert(key, other.clone());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The model.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelExtension {
    schema: String,
    required: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelSchema {
    id: String,
    name: String,
    description: String,
    resource: bool,
    realm_defined: bool,
    #[serde(default)]
    extensions: Vec<ModelExtension>,
    attributes: Vec<Attribute>,
}

#[derive(Debug, Deserialize)]
struct Model {
    common: Vec<Attribute>,
    schemas: Vec<ModelSchema>,
}

/// The resource types this service offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    User,
    Group,
}

impl ResourceKind {
    // A hot path: a constant, so no span.
    /// `User` or `Group`.
    pub fn name(self) -> &'static str {
        match self {
            ResourceKind::User => "User",
            ResourceKind::Group => "Group",
        }
    }

    // A hot path: a constant, so no span.
    /// `/Users` or `/Groups`.
    pub fn endpoint(self) -> &'static str {
        match self {
            ResourceKind::User => "/Users",
            ResourceKind::Group => "/Groups",
        }
    }
}

/// The published schemas of one realm: the model's, with the realm's own
/// custom attributes in the extension the model leaves open for them.
#[derive(Debug, Clone, PartialEq)]
pub struct Schemas {
    pub user: Arc<Schema>,
    pub group: Arc<Schema>,
}

/// The schemas with no custom attribute, and the URN of the open extension.
#[derive(Debug)]
struct BuiltIn {
    schemas: Schemas,
    custom: String,
}

fn built_in() -> &'static BuiltIn {
    static BUILT: OnceLock<BuiltIn> = OnceLock::new();
    BUILT.get_or_init(|| {
        let model: Model =
            serde_json::from_str(include_str!("generated/scim.json"))
                .unwrap_or_else(|e| panic!("the generated SCIM model: {e}"));
        let common = model.common.into_iter().map(|mut a| {
            a.shadow = true;
            a
        });
        let common: Vec<Attribute> = common.collect();
        let plain = |one: &ModelSchema| Schema {
            id: one.id.clone(),
            name: one.name.clone(),
            description: one.description.clone(),
            attributes: if one.resource {
                common.iter().chain(&one.attributes).cloned().collect()
            } else {
                one.attributes.clone()
            },
            extensions: Vec::new(),
        };
        let resource = |name: &str| {
            let one = model
                .schemas
                .iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("the model has the resource"));
            let mut schema = plain(one);
            for extension in &one.extensions {
                let held = model
                    .schemas
                    .iter()
                    .find(|s| s.id == extension.schema)
                    .unwrap_or_else(|| panic!("the model has the extension"));
                schema.extensions.push(Extension {
                    schema: Arc::new(plain(held)),
                    required: extension.required,
                });
            }
            Arc::new(schema)
        };
        BuiltIn {
            schemas: Schemas {
                user: resource("User"),
                group: resource("Group"),
            },
            custom: model
                .schemas
                .iter()
                .find(|s| s.realm_defined)
                .unwrap_or_else(|| panic!("the model has the custom extension"))
                .id
                .clone(),
        }
    })
}

/// The URN of the extension a realm's own custom attributes are in.
// A hot path: a constant, so no span.
pub fn custom_schema() -> &'static str {
    &built_in().custom
}

impl Schemas {
    /// The model's schemas, for a realm that defines no custom attribute.
    // A hot path: a constant, so no span.
    pub fn built_in() -> &'static Schemas {
        &built_in().schemas
    }

    /// The schemas of a realm that defines these custom attributes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_custom(attributes: Vec<Attribute>) -> Schemas {
        let base = Schemas::built_in();
        if attributes.is_empty() {
            return base.clone();
        }
        let mut user = base.user.as_ref().clone();
        for extension in &mut user.extensions {
            if extension.schema.id == custom_schema() {
                let mut own = extension.schema.as_ref().clone();
                own.attributes.clone_from(&attributes);
                extension.schema = Arc::new(own);
            }
        }
        Schemas {
            user: Arc::new(user),
            group: base.group.clone(),
        }
    }

    // A hot path: a field access, so no span.
    /// The schema of a resource type.
    pub fn of(&self, kind: ResourceKind) -> &Schema {
        match kind {
            ResourceKind::User => &self.user,
            ResourceKind::Group => &self.group,
        }
    }

    /// Every schema `/Schemas` lists: the resources, then the extensions.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn all(&self) -> Vec<&Schema> {
        let mut out = vec![self.user.as_ref(), self.group.as_ref()];
        for one in [&self.user, &self.group] {
            out.extend(one.extensions.iter().map(|e| e.schema.as_ref()));
        }
        out
    }

    /// One resource type as `/ResourceTypes` describes it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn resource_type(&self, kind: ResourceKind) -> Value {
        let schema = self.of(kind);
        let mut out = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": schema.name,
            "meta": { "resourceType": "ResourceType" },
            "name": schema.name,
            "description": schema.description,
            "endpoint": kind.endpoint(),
            "schema": schema.id,
        });
        if !schema.extensions.is_empty() {
            let list: Vec<Value> = schema
                .extensions
                .iter()
                .map(|e| {
                    json!({ "schema": e.schema.id, "required": e.required })
                })
                .collect();
            out["schemaExtensions"] = Value::Array(list);
        }
        out
    }
}

/// A resource type, or the reason a path names none.
#[tracing::instrument(level = "debug")]
pub fn unknown_resource_type(id: &str) -> Thrown {
    Thrown::scim(404, None, format!("ResourceType {id} not found"))
}

/// The refusal of a filter on a discovery endpoint.
#[tracing::instrument(level = "debug")]
pub fn no_filter_on(what: &str) -> Thrown {
    Thrown::scim(
        403,
        None,
        format!("{what} does not support retrieval by filter"),
    )
}
