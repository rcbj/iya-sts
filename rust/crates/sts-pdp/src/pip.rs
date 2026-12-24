// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Policy Information Point: `xacml/xacml_pip.ts`, what the directory
//! holds about the subject and the object of a request that did not say it
//! itself. The engine asks only for what the request left out.
//!
//! One resolver serves one decision, and reads the subject's entry and the
//! object at most once in it. Resolving runs per designator: a hot path, so
//! its functions carry no span (the logging rule's exemption).
//!
//! A directory that cannot be read ends the decision: [`Resolver::fault`]
//! says so and [`crate::engine`] answers Indeterminate. In Node the throw is
//! caught by the rule being evaluated and is that rule's Indeterminate,
//! which another rule may still outvote; here nothing outvotes it.

use std::cell::{OnceCell, RefCell};

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_xacml::builder::vocabulary as v;
use sts_xacml::datatypes::DataTypes;
use sts_xacml::model::{attribute, category};
use sts_xacml::pdp::AttributeResolver;
use sts_xacml::policy::Designator;
use sts_xacml::request::Request;
use sts_xacml::value::Value as Typed;

use crate::js::{self, Object};
use crate::ports::{Fault, Information, OwnedObject, Registers};
use crate::vocabulary::issuance as names;

/// What an attribute of the subject's own entry may be asked for as.
pub const ATTRIBUTE_PREFIX: &str = "urn:sts:xacml:attribute:";

/// `directoryAttributeFor()`: the directory attribute a designator names,
/// by the prefix or by its bare name.
pub fn directory_attribute_for(attribute_id: &str) -> Option<&str> {
    if let Some(name) = attribute_id.strip_prefix(ATTRIBUTE_PREFIX) {
        return Some(name).filter(|n| !n.is_empty());
    }
    let mut bytes = attribute_id.bytes();
    let first = bytes.next().is_some_and(|b| b.is_ascii_alphabetic());
    let rest =
        bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b';' | b'-'));
    (first && rest).then_some(attribute_id)
}

/// The first value of an attribute, over every category element of that
/// category; nothing where there is none.
fn first_value<'r>(
    request: &'r Request,
    category_id: &str,
    attribute_id: &str,
) -> Option<&'r str> {
    request
        .categories
        .iter()
        .filter(|c| c.category == category_id)
        .flat_map(|c| &c.attributes)
        .filter(|a| a.attribute_id == attribute_id)
        .find_map(|a| a.values.first())
        .map(|value| value.lexical.as_str())
}

/// `subjectOf()`.
pub fn subject_of(request: &Request) -> Option<&str> {
    let id = attribute::SUBJECT_ID;
    first_value(request, category::ACCESS_SUBJECT, id)
        .filter(|name| !name.is_empty())
}

/// `subjectKindOf()`: `application` where any value of it says so first.
pub(crate) fn subject_kind_of(request: &Request) -> &'static str {
    let is_application = request
        .categories
        .iter()
        .filter(|c| c.category == category::ACCESS_SUBJECT)
        .flat_map(|c| &c.attributes)
        .filter(|a| a.attribute_id == v::SUBJECT_KIND)
        .filter_map(|a| a.values.first())
        .any(|value| value.lexical == "application");
    if is_application {
        "application"
    } else {
        "user"
    }
}

/// The values of the type the designator asks for; one that is not is left
/// out, and told to `refused`.
fn typed(
    designator: &Designator,
    values: &[String],
    mut refused: impl FnMut(&str, &str),
) -> Vec<Typed> {
    let types = DataTypes::standard();
    let mut out = Vec::with_capacity(values.len());
    for one in values {
        match types.parse(&designator.data_type, one) {
            Ok(value) => out.push(value),
            Err(e) => refused(one, &e.message),
        }
    }
    out
}

/// A value left out without a word above `debug`, as Node leaves it.
fn unsaid(value: &str, why: &str) {
    tracing::debug!("a fact \"{value}\" is not of the type asked: {why}");
}

/// The directory's answers to one request.
pub struct Resolver<'a> {
    information: &'a dyn Information,
    registers: &'a dyn Registers,
    realm: &'a str,
    request: &'a Request,
    entry: OnceCell<Option<Object>>,
    object: OnceCell<Option<OwnedObject>>,
    fault: RefCell<Option<Fault>>,
}

impl<'a> Resolver<'a> {
    /// `resolverFor(request)`.
    pub fn new(
        information: &'a dyn Information,
        registers: &'a dyn Registers,
        realm: &'a str,
        request: &'a Request,
    ) -> Resolver<'a> {
        Resolver {
            information,
            registers,
            realm,
            request,
            entry: OnceCell::new(),
            object: OnceCell::new(),
            fault: RefCell::new(None),
        }
    }

    /// Why the directory could not be read, where it could not.
    pub fn fault(self) -> Option<Fault> {
        self.fault.into_inner()
    }

    fn entry(&self) -> Option<&Object> {
        let read = || {
            let subject = subject_of(self.request)?;
            match self.information.entry_of(self.realm, subject) {
                Ok(entry) => entry,
                Err(fault) => {
                    *self.fault.borrow_mut() = Some(fault);
                    None
                }
            }
        };
        self.entry.get_or_init(read).as_ref()
    }

    fn object(&self) -> Option<&OwnedObject> {
        let read = || {
            let said = |id: &str| {
                first_value(self.request, category::RESOURCE, id)
                    .filter(|value| !value.is_empty())
            };
            let kind = said(names::OBJECT_KIND)?;
            let id = said(names::OBJECT_ID)?;
            match self.information.object_of(self.realm, kind, id) {
                Ok(object) => object,
                Err(fault) => {
                    // An object nobody can read has no owner to match.
                    tracing::debug!("the object could not be read: {fault}");
                    None
                }
            }
        };
        self.object.get_or_init(read).as_ref()
    }

    /// `ownerFact()`: who owns the object, whether it is closed to them,
    /// and who the person is as an owner. `None` for any other designator.
    fn owner_fact(&self, designator: &Designator) -> Option<Vec<Typed>> {
        let id = designator.attribute_id.as_str();
        if designator.category == category::RESOURCE
            && (id == names::OBJECT_OWNER || id == names::OBJECT_PROTECTED)
        {
            let Some(object) = self.object() else {
                return Some(Vec::new());
            };
            let values = if id == names::OBJECT_OWNER {
                object.owners.iter().map(|dn| plain_dn(dn)).collect()
            } else {
                vec![object.protected.to_string()]
            };
            return Some(typed(designator, &values, unsaid));
        }
        if designator.category == category::ACCESS_SUBJECT
            && id == names::OWNER_IDENTITY
        {
            let subject = category::ACCESS_SUBJECT;
            let person =
                first_value(self.request, subject, names::OWNER_SUBJECT)
                    .filter(|person| !person.is_empty())
                    .or_else(|| subject_of(self.request));
            let Some(person) = person else {
                return Some(Vec::new());
            };
            let read = self.information.owner_identity_of(self.realm, person);
            let keys = read.unwrap_or_else(|fault| {
                tracing::debug!("the owner could not be read: {fault}");
                Vec::new()
            });
            return Some(typed(designator, &keys, unsaid));
        }
        None
    }

    /// `rolesFor()`: the roles CONFIGURED for the subject. Those a request
    /// asserts are in the request, and the engine never asks for them here.
    fn roles_for(&self, designator: &Designator) -> Vec<Typed> {
        let Some(name) = subject_of(self.request) else {
            return Vec::new();
        };
        let mut subject = Object::new();
        let kind = subject_kind_of(self.request);
        subject.insert("kind".to_string(), json!(kind));
        subject.insert("name".to_string(), json!(name));
        subject.insert("authenticated".to_string(), json!(true));
        let read = self.registers.configured_roles_of(self.realm, &subject);
        let held = read.unwrap_or_else(|fault| {
            tracing::debug!("the roles could not be read: {fault}");
            Vec::new()
        });
        typed(designator, &held, unsaid)
    }
}

/// The directory's answers to a policy a PERSON wrote: an attribute of the
/// subject the realm lists, and nothing else. Roles, owners and every other
/// attribute are answered as absent, or a resource owner could read of a
/// stranger what the directory does not show them.
pub struct Bounded<'a> {
    pub(crate) inner: Resolver<'a>,
    pub(crate) allowed: &'a [String],
}

impl AttributeResolver for Bounded<'_> {
    fn resolve(&self, designator: &Designator) -> Vec<Typed> {
        if designator.category != category::ACCESS_SUBJECT
            || designator.attribute_id == v::ROLE
            || designator.attribute_id == names::OWNER_IDENTITY
        {
            return Vec::new();
        }
        let name = directory_attribute_for(&designator.attribute_id);
        let is_listed = name.is_some_and(|name| {
            self.allowed
                .iter()
                .any(|one| one.eq_ignore_ascii_case(name))
        });
        if is_listed {
            self.inner.resolve(designator)
        } else {
            Vec::new()
        }
    }
}

/// An owner's DN as the comparison spells it: lower case, and no space
/// around a comma.
fn plain_dn(dn: &str) -> String {
    let lower = dn.to_lowercase();
    let parts: Vec<&str> = lower.split(',').map(js::trim).collect();
    js::trim(&parts.join(",")).to_string()
}

/// A directory attribute by its name whatever its case.
pub(crate) fn attribute_of<'e>(
    entry: &'e Object,
    name: &str,
) -> Option<&'e Value> {
    let wanted = name.to_lowercase();
    entry
        .iter()
        .find(|(key, _)| key.to_lowercase() == wanted)
        .map(|(_, value)| value)
        .filter(|value| !value.is_null())
}

impl AttributeResolver for Resolver<'_> {
    fn resolve(&self, designator: &Designator) -> Vec<Typed> {
        if let Some(owned) = self.owner_fact(designator) {
            return owned;
        }
        if designator.category != category::ACCESS_SUBJECT {
            return Vec::new();
        }
        if designator.attribute_id == v::ROLE {
            return self.roles_for(designator);
        }
        let Some(name) = directory_attribute_for(&designator.attribute_id)
        else {
            return Vec::new();
        };
        let Some(raw) = self.entry().and_then(|e| attribute_of(e, name)) else {
            return Vec::new();
        };
        let values = match raw {
            Value::Array(_) => js::strings(Some(raw)),
            one => vec![js::string(Some(one))],
        };
        typed(designator, &values, |value, why| {
            tracing::warn!(
                "{}xacml: the directory value \"{}\" on attribute \"{}\" is \
                 not a valid {}, so it is not returned to the PDP: {}",
                tag(codes::STS_XACML_0061),
                value,
                name,
                designator.data_type,
                why
            );
        })
    }
}
