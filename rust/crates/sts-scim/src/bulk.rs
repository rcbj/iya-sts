// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A BulkRequest (RFC 7644 section 3.7), as the SCIM library applies one.
//!
//! The operations run one at a time, in their order, except that one named
//! by a `bulkId` reference runs before the operation that waits for it. An
//! operation waiting for one that is itself waiting is never waited for:
//! it is refused, 412, so a BulkRequest always ends.
//!
//! The order is kept on a list and not on the stack: how deep the
//! references go is the client's to choose.
//!
//! **Each operation stands or falls alone.** [`Progress`] names the next one
//! and is told what came of it, and nothing else changes it: whoever runs it
//! may do an operation again, from the same state, where somebody else
//! changed the same entry first.

use std::sync::{Arc, LazyLock};

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::error::{ScimError, ScimType, Thrown};
use crate::js;
use crate::list::{Params, Query};
use crate::schema::ResourceKind;
use crate::service::Work;

/// The schema of a BulkRequest.
pub const REQUEST_SCHEMA: &str =
    "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
/// The schema of a BulkResponse.
pub const RESPONSE_SCHEMA: &str =
    "urn:ietf:params:scim:api:messages:2.0:BulkResponse";

const METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// A BulkRequest that says what it must.
#[derive(Debug, Clone, PartialEq)]
pub struct Bulk {
    operations: Vec<Value>,
    // After how many errors to stop; 0 is never.
    fail_on_errors: usize,
}

fn refused(kind: ScimType, detail: impl Into<String>) -> ScimError {
    ScimError::new(400, Some(kind), detail)
}

impl Bulk {
    /// Reads one, `most` operations at the most (0 is any number).
    #[tracing::instrument(level = "debug", skip(body))]
    pub fn read(body: Option<&Value>, most: usize) -> Result<Bulk, ScimError> {
        let of = |name: &str| body.and_then(|b| b.get(name));
        let only = of("schemas").and_then(Value::as_array).is_some_and(|s| {
            s.len() == 1 && s.iter().all(|one| one == REQUEST_SCHEMA)
        });
        if !only {
            return Err(refused(
                ScimType::InvalidSyntax,
                format!(
                    "BulkRequest request body messages must exclusively \
                     specify schema as '{REQUEST_SCHEMA}'"
                ),
            ));
        }
        let limit = match of("failOnErrors") {
            None => Some(0),
            Some(said) => said
                .as_f64()
                .filter(|n| n.fract() == 0.0 && *n >= 0.0)
                .map(|n| n as usize),
        };
        let Some(fail_on_errors) = limit else {
            return Err(refused(
                ScimType::InvalidSyntax,
                "BulkRequest expected 'failOnErrors' attribute of 'request' \
                 parameter to be a positive integer",
            ));
        };
        let operations = match of("Operations") {
            None => Vec::new(),
            Some(Value::Array(all)) => all.clone(),
            Some(_) => {
                return Err(refused(
                    ScimType::InvalidValue,
                    "BulkRequest expected 'Operations' attribute of \
                     'request' parameter to be an array",
                ))
            }
        };
        if operations.is_empty() {
            return Err(refused(
                ScimType::InvalidValue,
                "BulkRequest request body must contain 'Operations' \
                 attribute with at least one operation",
            ));
        }
        if most > 0 && operations.len() > most {
            return Err(ScimError::new(
                413,
                None,
                format!(
                    "Number of operations in BulkRequest exceeds \
                     maxOperations limit ({most})"
                ),
            ));
        }
        Ok(Bulk {
            operations,
            fail_on_errors,
        })
    }
}

// What became of the resource a `bulkId` names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Made {
    Waiting,
    Id(String),
    Failed,
}

/// One operation under way.
#[derive(Debug, Clone)]
pub struct Step {
    at: usize,
    // The references still to be put in, and how many have been.
    references: Vec<String>,
    done: usize,
    // The data as it was sent, as text, and as it now is.
    text: String,
    data: Value,
    // The resource written before what it refers to was there.
    early: Option<String>,
    // Whether the reference now looked at has been waited for.
    waited: bool,
}

enum End {
    Done(Result<Option<Value>, Thrown>),
    // The operation this one waits for.
    After(usize),
}

/// What came of taking one operation as far as it goes.
pub struct Came {
    step: Step,
    end: End,
}

impl Came {
    // A hot path: one operation of a Bulk, inside its span.
    /// An operation nothing was kept of, for a reason outside of it.
    pub fn refused(step: Step, why: ScimError) -> Came {
        Came {
            step,
            end: End::Done(Err(why.into())),
        }
    }
}

/// How far a BulkRequest has come.
#[derive(Debug, Clone)]
pub struct Progress {
    bulk: Arc<Bulk>,
    made: IndexMap<String, Made>,
    // The operation that settles each `bulkId`.
    maker: IndexMap<String, usize>,
    started: Vec<bool>,
    // The first that may not have started.
    first: usize,
    // What waits for another, the last to wait on top, and that other.
    waiting: Vec<Step>,
    after: Option<usize>,
    results: Vec<Option<Value>>,
    errors: usize,
}

fn text_member<'v>(op: &'v Value, name: &str) -> Option<&'v str> {
    op.get(name).and_then(Value::as_str)
}

// A POST's `bulkId`, whatever it is.
fn bulk_id(op: &Value) -> Option<&Value> {
    let method = op.get("method").map(js::string).unwrap_or_default();
    op.get("bulkId").filter(|_| method.to_uppercase() == "POST")
}

// The type and the id a path names.
fn target(path: &str) -> (&str, Option<&str>) {
    let mut rest = path.char_indices();
    rest.next();
    let mut parts = rest.as_str().split('/');
    let endpoint = parts.next().unwrap_or_default();
    (endpoint, parts.next().filter(|id| !id.is_empty()))
}

fn kind_of(endpoint: &str) -> Option<ResourceKind> {
    match endpoint {
        "Users" => Some(ResourceKind::User),
        "Groups" => Some(ResourceKind::Group),
        _ => None,
    }
}

fn is_said(value: Option<&Value>) -> bool {
    value.is_some_and(|v| js::truthy(v) || *v == Value::Bool(false))
}

fn references(text: &str) -> Vec<String> {
    static REFERENCE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new("\"bulkId:(.+?)\"").ok());
    let mut out: Vec<String> = Vec::new();
    let Some(pattern) = REFERENCE.as_ref() else {
        return out;
    };
    for found in pattern.captures_iter(text) {
        if !out.iter().any(|one| *one == found[1]) {
            out.push(found[1].to_string());
        }
    }
    out
}

fn unmade(reference: &str) -> Thrown {
    Thrown::scim(
        412,
        None,
        format!(
            "Referenced POST operation with bulkId '{reference}' was not \
             successful"
        ),
    )
}

// The `bulkId` a POST may be referred to by.
fn own_of(op: &Value) -> Option<&str> {
    let own = bulk_id(op).and_then(Value::as_str);
    own.filter(|id| !id.is_empty())
}

impl Progress {
    // A hot path: one per BulkRequest, inside the operation's own span.
    /// Nothing of it done yet.
    pub fn of(bulk: Bulk) -> Progress {
        let mut made = IndexMap::new();
        let mut maker = IndexMap::new();
        for (at, op) in bulk.operations.iter().enumerate() {
            let id = text_member(op, "bulkId").filter(|id| !id.is_empty());
            if let Some(id) =
                id.filter(|_| text_member(op, "method") == Some("POST"))
            {
                made.insert(id.to_string(), Made::Waiting);
                maker.insert(id.to_string(), at);
            }
        }
        let count = bulk.operations.len();
        Progress {
            bulk: Arc::new(bulk),
            made,
            maker,
            started: vec![false; count],
            first: 0,
            waiting: Vec::new(),
            after: None,
            results: vec![None; count],
            errors: 0,
        }
    }

    // A hot path: one operation of a Bulk, inside its span.
    /// The operation to take next, if there is one.
    pub fn begin(&mut self) -> Option<Step> {
        loop {
            let at = match self.after.take() {
                Some(at) => at,
                None => {
                    if let Some(step) = self.waiting.pop() {
                        return Some(step);
                    }
                    let at = self.first;
                    if at >= self.started.len() {
                        return None;
                    }
                    self.first += 1;
                    at
                }
            };
            // Nothing more is begun after the last error allowed.
            let begins = !self.started[at] && !self.is_over();
            self.started[at] = true;
            if begins {
                self.waiting.push(self.step(at));
            }
        }
    }

    // A hot path: one operation of a Bulk, inside its span.
    /// Takes an operation as far as it goes. Nothing here is changed by it.
    pub(crate) fn act(&self, work: &Work<'_>, mut step: Step) -> Came {
        let op = &self.bulk.operations[step.at];
        let end = match self.problem(op, step.at + 1) {
            Some(e) => End::Done(Err(e.into())),
            None => match self.refer(work, &mut step, own_of(op)) {
                Ok(Some(after)) => End::After(after),
                Ok(None) => End::Done(self.apply(work, op, &step)),
                Err(e) => End::Done(Err(e)),
            },
        };
        Came { step, end }
    }

    // A hot path: one operation of a Bulk, inside its span.
    /// Keeps what came of an operation.
    pub fn keep(&mut self, came: Came) {
        let Came { step, end } = came;
        let bulk = self.bulk.clone();
        let op = &bulk.operations[step.at];
        let own = own_of(op);
        if let Some(id) = &step.early {
            self.settle(own, Made::Id(id.clone()));
        }
        match end {
            End::After(at) => {
                self.waiting.push(step);
                self.after = Some(at);
            }
            // It waited for one that failed, after the last error allowed.
            End::Done(Err(_)) if self.is_over() && step.waited => {}
            End::Done(done) => {
                self.results[step.at] = Some(self.result(op, own, done));
            }
        }
    }

    // A hot path: one per BulkRequest, inside the operation's own span.
    /// The BulkResponse.
    pub(crate) fn response(self) -> Value {
        let results: Vec<Value> = self.results.into_iter().flatten().collect();
        json!({ "schemas": [RESPONSE_SCHEMA], "Operations": results })
    }

    // `index` is the operation's place, from 1. What is wrong with an
    // operation before anything is read or written.
    fn problem(&self, op: &Value, index: usize) -> Option<ScimError> {
        let suffix = format!("in BulkRequest operation #{index}");
        let syntax =
            |what: String| Some(refused(ScimType::InvalidSyntax, what));
        let value = |what: String| Some(refused(ScimType::InvalidValue, what));
        let missing = |what: String| Some(ScimError::new(404, None, what));
        if !is_said(op.get("method")) {
            return syntax(format!(
                "Missing or empty 'method' string {suffix}"
            ));
        }
        let Some(method) = text_member(op, "method") else {
            return syntax(format!(
                "Expected 'method' to be a string {suffix}"
            ));
        };
        let verb = method.to_uppercase();
        if !METHODS.contains(&verb.as_str()) {
            return value(format!(
                "Invalid 'method' value '{method}' {suffix}"
            ));
        }
        if !is_said(op.get("path")) {
            return syntax(format!("Missing or empty 'path' string {suffix}"));
        }
        let Some(path) = text_member(op, "path") else {
            return syntax(format!("Expected 'path' to be a string {suffix}"));
        };
        let (endpoint, id) = target(path);
        if kind_of(endpoint).is_none() {
            return value(format!("Invalid 'path' value '{path}' {suffix}"));
        }
        let posts = verb == "POST";
        if posts && !is_said(op.get("bulkId")) {
            return syntax(format!(
                "POST operation missing required 'bulkId' string {suffix}"
            ));
        }
        if posts && text_member(op, "bulkId").is_none() {
            return value(format!(
                "POST operation expected 'bulkId' to be a string {suffix}"
            ));
        }
        if posts && id.is_some() {
            return missing(format!(
                "POST operation must not target a specific resource {suffix}"
            ));
        }
        if !posts && id.is_none() {
            return missing(format!(
                "{verb} operation must target a specific resource {suffix}"
            ));
        }
        let data = op.get("data");
        if verb != "DELETE" && !data.is_some_and(Value::is_object) {
            return syntax(format!(
                "Expected 'data' to be a single complex value {suffix}"
            ));
        }
        None
    }

    fn step(&self, at: usize) -> Step {
        let data = self.bulk.operations[at]
            .get("data")
            .filter(|d| js::truthy(d))
            .cloned()
            .unwrap_or_default();
        let text = if data.is_null() {
            String::new()
        } else {
            data.to_string()
        };
        Step {
            at,
            references: references(&text),
            done: 0,
            text,
            data,
            early: None,
            waited: false,
        }
    }

    fn settle(&mut self, bulk_id: Option<&str>, made: Made) {
        let slot = bulk_id.and_then(|id| self.made.get_mut(id));
        if let Some(slot) = slot.filter(|s| **s == Made::Waiting) {
            *slot = made;
        }
    }

    fn is_over(&self) -> bool {
        let limit = self.bulk.fail_on_errors;
        limit > 0 && self.errors >= limit
    }

    // Whether this POST is written once before what it refers to is there,
    // so that the other may refer to it.
    fn goes_first(&self, own: Option<&str>, reference: &str) -> bool {
        let place = |id: &str| self.made.get_index_of(id);
        own.and_then(place)
            .zip(place(reference))
            .is_some_and(|(mine, other)| mine < other)
    }

    // Puts in the ids of what an operation refers to, or says what has to
    // run first.
    fn refer(
        &self,
        work: &Work<'_>,
        step: &mut Step,
        own: Option<&str>,
    ) -> Result<Option<usize>, Thrown> {
        if let Some(unknown) = step
            .references
            .iter()
            .find(|id| !self.made.contains_key(*id))
        {
            return Err(refused(
                ScimType::InvalidValue,
                format!("No POST operation found matching bulkId '{unknown}'"),
            )
            .into());
        }
        let kind = self.kind(step.at);
        while let Some(reference) = step.references.get(step.done).cloned() {
            if !step.waited && self.goes_first(own, &reference) {
                let mut part = step.data.clone();
                if let Some(members) = part.as_object_mut() {
                    members.retain(|_, v| !v.to_string().contains("bulkId:"));
                }
                let written = work.create_held(kind, Some(&part))?;
                let id = written.get("id").map(js::string).unwrap_or_default();
                step.early = Some(id);
            }
            let itself = step.early.clone().filter(|_| {
                own == Some(reference.as_str())
                    && self.made.get(&reference) == Some(&Made::Waiting)
            });
            let made = match itself {
                Some(id) => Some(Made::Id(id)),
                None => self.made.get(&reference).cloned(),
            };
            let id = match made {
                Some(Made::Id(id)) => Some(id),
                Some(Made::Waiting) if !step.waited => {
                    let maker = self.maker.get(&reference).copied();
                    let after = maker.filter(|at| !self.started[*at]);
                    if after.is_some() {
                        step.waited = true;
                        return Ok(after);
                    }
                    None
                }
                _ => None,
            };
            let text = id.map(|id| {
                step.text.replace(&format!("bulkId:{reference}"), &id)
            });
            let data = text.and_then(|text| {
                serde_json::from_str::<Value>(&text)
                    .inspect_err(|e| {
                        tracing::debug!("Caught in refer(): {e}");
                    })
                    .ok()
            });
            let Some(mut data) = data else {
                if let Some(id) = &step.early {
                    work.delete(kind, id)?;
                }
                return Err(unmade(&reference));
            };
            if let Some(members) = data.as_object_mut() {
                match step.data.get("id") {
                    Some(id) => members.insert("id".to_string(), id.clone()),
                    None => members.shift_remove("id"),
                };
                if let Some(id) = &step.early {
                    members.insert("id".to_string(), json!(id));
                }
            }
            step.data = data;
            step.done += 1;
            step.waited = false;
        }
        Ok(None)
    }

    fn kind(&self, at: usize) -> ResourceKind {
        let path = text_member(&self.bulk.operations[at], "path");
        kind_of(target(path.unwrap_or_default()).0)
            .unwrap_or(ResourceKind::User)
    }

    // Does what an operation says, its references put in.
    fn apply(
        &self,
        work: &Work<'_>,
        op: &Value,
        step: &Step,
    ) -> Result<Option<Value>, Thrown> {
        let kind = self.kind(step.at);
        let method = text_member(op, "method").unwrap_or_default();
        let (_, id) = target(text_member(op, "path").unwrap_or_default());
        let id = id.unwrap_or_default();
        let data = Some(&step.data);
        let one = || Query::one(id, &Params::default());
        match method.to_uppercase().as_str() {
            "POST" => work.create_held(kind, data).map(Some),
            "PUT" => work.replaced(kind, id, data, &one()?).map(Some),
            "PATCH" => work.modified(kind, id, data, &one()?),
            _ => work.delete(kind, id).map(|_| None),
        }
    }

    fn result(
        &mut self,
        op: &Value,
        own: Option<&str>,
        came: Result<Option<Value>, Thrown>,
    ) -> Value {
        let path = text_member(op, "path").unwrap_or_default();
        let (endpoint, id) = target(path);
        let method = op.get("method").map(js::string).unwrap_or_default();
        let posts = method.to_uppercase() == "POST";
        let mut out = Map::new();
        if let Some(method) = op.get("method") {
            out.insert("method".to_string(), method.clone());
        }
        if let Some(id) = bulk_id(op).filter(|id| id.is_string()) {
            out.insert("bulkId".to_string(), id.clone());
        }
        // Under the type's own endpoint, as the request wrote it.
        let location = match (kind_of(endpoint), id) {
            (None, _) => path.to_string(),
            (Some(_), None) => format!("/{endpoint}"),
            (Some(_), Some(id)) => format!("/{endpoint}/{id}"),
        };
        match came {
            Ok(value) => {
                let status = match (&value, own) {
                    (None, _) => "204",
                    (Some(_), None) => "200",
                    (Some(_), Some(_)) => "201",
                };
                if let Some(made) = value.as_ref().and_then(|v| v.get("id")) {
                    self.settle(own, Made::Id(js::string(made)));
                }
                let location = match &value {
                    None => Some(json!(location)),
                    Some(value) => value.pointer("/meta/location").cloned(),
                };
                if let Some(location) = location {
                    out.insert("location".to_string(), location);
                }
                out.insert("status".to_string(), json!(status));
            }
            Err(e) => {
                let e = match e {
                    Thrown::Scim(e) => e,
                    e => e.as_invalid_value(),
                }
                .sendable();
                tracing::debug!("Caught in result(): {e}");
                self.errors += 1;
                self.settle(own, Made::Failed);
                if !posts && !location.is_empty() {
                    out.insert("location".to_string(), json!(location));
                }
                out.insert("status".to_string(), json!(e.status.to_string()));
                out.insert("response".to_string(), e.body());
            }
        }
        Value::Object(out)
    }
}
