// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/scim/v2`: a request in, an answer out, in the one order
//! `scim/scim.ts`'s `handle()` has: is SCIM on, whose cell is it, who is
//! asking, is the request conditional, is what will be parsed bounded, and
//! only then the operation.
//!
//! **THERE IS ONE DOOR.** [`Endpoint::answer`] is the only way to the
//! operations, and it reaches them with a [`Caller`] or not at all.

use std::sync::Arc;

use serde_json::Value;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

use crate::auth::{AuthDeps, Caller, Denied, Need, Presented, Turnstile};
use crate::bounds;
use crate::bulk::{Bulk, Came, Progress, Step};
use crate::discovery::{self, Limits};
use crate::error::{ScimError, Thrown};
use crate::list::{self, Params};
use crate::map;
use crate::realm_schema::RealmSchema;
use crate::schema::ResourceKind;
use crate::schemes::{self, AuthSettings};
use crate::service::{Deps, Method, Outcome, Request, Work};

/// Where SCIM is, under the realm's address.
pub const BASE: &str = "/scim/v2";

/// What a request asks for, by its method and path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    ServiceProviderConfig,
    ResourceTypes,
    ResourceType(String),
    Schemas,
    Schema(String),
    List(ResourceKind),
    Create(ResourceKind),
    /// `POST /Users/.search` and `POST /Groups/.search`.
    Search(ResourceKind),
    Read(ResourceKind, String),
    Replace(ResourceKind, String),
    Modify(ResourceKind, String),
    Delete(ResourceKind, String),
    /// `/Me`, by the request's method.
    Me,
    /// `POST /.search`.
    SearchAll,
    Bulk,
    /// Nothing here: the path as it was asked for.
    Unknown(String),
}

impl Call {
    /// What a method and a path under [`BASE`] ask for. The path's segments
    /// are decoded, as a router hands them over.
    #[tracing::instrument(level = "debug")]
    pub fn of(method: Method, segments: &[&str]) -> Call {
        let id = |id: &str| id.to_string();
        let unknown = || {
            let path = segments.join("/");
            Call::Unknown(format!("{BASE}/{path}"))
        };
        let kind = |name: &str| match name {
            "Users" => Some(ResourceKind::User),
            "Groups" => Some(ResourceKind::Group),
            _ => None,
        };
        match (method, segments) {
            (Method::Get, ["ServiceProviderConfig"]) => {
                Call::ServiceProviderConfig
            }
            (Method::Get, ["ResourceTypes"]) => Call::ResourceTypes,
            (Method::Get, ["ResourceTypes", name]) => {
                Call::ResourceType(id(name))
            }
            (Method::Get, ["Schemas"]) => Call::Schemas,
            (Method::Get, ["Schemas", name]) => Call::Schema(id(name)),
            (_, ["Me"]) => Call::Me,
            (Method::Post, [".search"]) => Call::SearchAll,
            (Method::Post, ["Bulk"]) => Call::Bulk,
            (method, [name]) => match (method, kind(name)) {
                (Method::Get, Some(kind)) => Call::List(kind),
                (Method::Post, Some(kind)) => Call::Create(kind),
                _ => unknown(),
            },
            (method, [name, one]) => match (method, kind(name)) {
                (Method::Post, Some(kind)) if *one == ".search" => {
                    Call::Search(kind)
                }
                (Method::Get, Some(kind)) => Call::Read(kind, id(one)),
                (Method::Put, Some(kind)) => Call::Replace(kind, id(one)),
                (Method::Patch, Some(kind)) => Call::Modify(kind, id(one)),
                (Method::Delete, Some(kind)) => Call::Delete(kind, id(one)),
                _ => unknown(),
            },
            _ => unknown(),
        }
    }

    // What its caller needs; `None` for what is published to anybody.
    fn need(&self, method: Method) -> Option<Need> {
        match self {
            Call::ServiceProviderConfig
            | Call::ResourceTypes
            | Call::ResourceType(_)
            | Call::Schemas
            | Call::Schema(_)
            | Call::Unknown(_) => None,
            Call::List(_)
            | Call::Search(_)
            | Call::Read(..)
            | Call::SearchAll => Some(Need::Read),
            Call::Me if method == Method::Get => Some(Need::Read),
            Call::Create(_)
            | Call::Replace(..)
            | Call::Modify(..)
            | Call::Delete(..)
            | Call::Me
            | Call::Bulk => Some(Need::Write),
        }
    }

    fn id(&self) -> Option<&str> {
        match self {
            Call::ResourceType(id)
            | Call::Schema(id)
            | Call::Read(_, id)
            | Call::Replace(_, id)
            | Call::Modify(_, id)
            | Call::Delete(_, id) => Some(id),
            _ => None,
        }
    }
}

/// An answer, whole.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// What a refusal is recorded under. Never part of the answer.
    pub code: Option<ErrorCode>,
    /// Who was let through, for the counters.
    pub caller: Option<Caller>,
    /// Whether the turnstile let it past: with no caller, a request for
    /// what is published to anybody.
    pub admitted: bool,
}

/// Where a request is answered, in a service of several cells
/// (`scim/scim_cells.ts`). A service of one cell answers everything here.
pub trait Cells: Send + Sync {
    /// `Ok(None)` to answer here, `Ok(Some(_))` with the answer another
    /// cell gave, or the refusal of a request no one cell can answer.
    fn place(
        &self,
        call: &Call,
        request: &Request,
    ) -> Result<Option<Answer>, ScimError>;
}

/// One cell.
#[derive(Debug, Clone, Copy, Default)]
pub struct OneCell;

impl Cells for OneCell {
    fn place(
        &self,
        _call: &Call,
        _request: &Request,
    ) -> Result<Option<Answer>, ScimError> {
        Ok(None)
    }
}

/// `/scim/v2` in one realm.
#[derive(Clone)]
pub struct Endpoint {
    pub service: Deps,
    pub auth: AuthDeps,
    pub cells: Arc<dyn Cells>,
}

fn coded(code: ErrorCode, status: u16, detail: impl Into<String>) -> Thrown {
    ScimError::new(status, None, detail).coded(code).into()
}

fn answered(status: u16, body: String) -> Answer {
    let headers = [
        ("Content-Type", "application/scim+json"),
        ("Cache-Control", "no-store"),
    ];
    Answer {
        status,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body,
        code: None,
        caller: None,
        admitted: false,
    }
}

// `sendScimError()`.
fn refusal(error: ScimError) -> Answer {
    let error = error.sendable();
    let code = error.recorded_as();
    Answer {
        code: Some(code),
        ..answered(error.status, format!("{:#}", error.body()))
    }
}

// `forTheWire()`: a resource with what it does not hold left out.
fn for_the_wire(body: Value) -> Value {
    let prune = |one: Value| match one.pointer("/meta/resourceType") {
        Some(t) if t == "User" || t == "Group" => map::prune(&one),
        _ => one,
    };
    match body {
        Value::Object(mut page) if page.contains_key("Resources") => {
            if let Some(Value::Array(all)) = page.get_mut("Resources") {
                *all = std::mem::take(all).into_iter().map(prune).collect();
            }
            Value::Object(page)
        }
        one => prune(one),
    }
}

/// A BulkRequest that was let in, and how far it has come.
#[derive(Debug, Clone)]
pub struct Bulking {
    progress: Progress,
    caller: Caller,
}

impl Bulking {
    // A hot path: one operation of a Bulk, inside its span.
    /// The operation to take next, if there is one.
    pub fn begin(&mut self) -> Option<Step> {
        self.progress.begin()
    }

    // A hot path: one operation of a Bulk, inside its span.
    /// Keeps what came of an operation.
    pub fn keep(&mut self, came: Came) {
        self.progress.keep(came);
    }

    // A hot path: one per BulkRequest, inside the operation's own span.
    /// The answer, every operation taken.
    pub fn answer(self) -> Answer {
        let done = Outcome::ok(self.progress.response());
        finished(Ok(done), &Call::Bulk, Some(self.caller))
    }
}

/// A request as far as it was taken: answered, or a BulkRequest whose
/// operations are still to be done, each of them by itself.
pub enum Begun {
    Answered(Box<Answer>),
    Bulk(Box<Bulking>),
}

enum Ran {
    Done(Outcome),
    Bulk(Progress),
}

fn finished(
    done: Result<Outcome, Thrown>,
    call: &Call,
    caller: Option<Caller>,
) -> Answer {
    let mut out = match done {
        Ok(done) => {
            let body = done.body.map(for_the_wire);
            let text = body.map_or(String::new(), |b| format!("{b:#}"));
            let mut out = answered(done.status, text);
            let location = done.location.map(|at| ("Location".to_string(), at));
            out.headers.extend(location);
            out
        }
        Err(e) => {
            if let Thrown::Type(why) = &e {
                tracing::error!(
                    "{}scim: {call:?} failed: {why}",
                    tag(codes::STS_SCIM_0020)
                );
            }
            refusal(e.into_error())
        }
    };
    if let Some(caller) = &caller {
        out.headers.extend(caller.headers().iter().cloned());
    }
    out.caller = caller;
    out.admitted = true;
    out
}

impl Endpoint {
    /// Answers a request, a BulkRequest's operations one after another on
    /// the caller's thread. [`Self::begin`] is for one who gives each of
    /// them a unit of its own.
    #[tracing::instrument(level = "debug", skip_all, fields(call = ?call))]
    pub fn answer(
        &self,
        settings: &AuthSettings,
        sent: &Presented<'_>,
        if_match: Option<&str>,
        call: &Call,
        request: &Request,
    ) -> Answer {
        match self.begin(settings, sent, if_match, call, request) {
            Begun::Answered(answer) => *answer,
            Begun::Bulk(mut run) => {
                while let Some(step) = run.begin() {
                    let came = self.operation(&run, request, step);
                    run.keep(came);
                }
                run.answer()
            }
        }
    }

    // A hot path: one operation of a Bulk, inside its span.
    /// Does one operation of a BulkRequest. It reads what it needs itself
    /// and changes nothing of `run`, so it may be done again.
    pub fn operation(
        &self,
        run: &Bulking,
        request: &Request,
        step: Step,
    ) -> Came {
        let work = Work::new(&self.service, request, &run.caller);
        run.progress.act(&work, step)
    }

    /// Answers a request, or lets a BulkRequest in. CPU work (D22): it verifies a credential, and
    /// waits for the directory.
    #[tracing::instrument(level = "debug", skip_all, fields(call = ?call))]
    pub fn begin(
        &self,
        settings: &AuthSettings,
        sent: &Presented<'_>,
        if_match: Option<&str>,
        call: &Call,
        request: &Request,
    ) -> Begun {
        if !settings.enabled {
            return Begun::Answered(Box::new(refusal(
                ScimError::new(
                    501,
                    None,
                    "SCIM is turned off on this service (scim.enabled). The \
                     routes are registered, which is why this is a 501 and \
                     not a 404. Turn it back on at /admin/scim or with \
                     SCIM_ENABLED=true.",
                )
                .coded(codes::STS_SCIM_0001),
            )));
        }
        match self.cells.place(call, request) {
            Ok(None) => {}
            Ok(Some(answer)) => return Begun::Answered(Box::new(answer)),
            Err(e) => return Begun::Answered(Box::new(refusal(e))),
        }
        let turnstile = Turnstile {
            deps: &self.auth,
            settings,
        };
        let admitted = match call.need(request.method) {
            Some(need) => turnstile.admit(sent, need).map(Some),
            None => turnstile.discover(sent),
        };
        let caller = match admitted {
            Ok(caller) => caller,
            Err(Denied { error, headers }) => {
                let mut out = refusal(error);
                out.headers.extend(headers);
                return Begun::Answered(Box::new(out));
            }
        };
        let changes = matches!(
            request.method,
            Method::Put | Method::Patch | Method::Delete
        );
        let bounded = bounds::precondition(changes, if_match)
            .or_else(|| bounds::texts(&request.query, call.id(), &request.body))
            .map_or(Ok(()), |e| Err(Thrown::from(e)));
        let done = bounded
            .and_then(|()| self.run(settings, caller.as_ref(), call, request));
        let done = match (done, &caller) {
            (Ok(Ran::Bulk(progress)), Some(caller)) => {
                let caller = caller.clone();
                return Begun::Bulk(Box::new(Bulking { progress, caller }));
            }
            // `run()` lets nobody unnamed that far.
            (Ok(Ran::Bulk(_)), None) => Err(unnamed()),
            (Ok(Ran::Done(done)), _) => Ok(done),
            (Err(e), _) => Err(e),
        };
        Begun::Answered(Box::new(finished(done, call, caller)))
    }

    fn run(
        &self,
        settings: &AuthSettings,
        caller: Option<&Caller>,
        call: &Call,
        request: &Request,
    ) -> Result<Ran, Thrown> {
        if let Some(done) = self.published(settings, call, request)? {
            return Ok(Ran::Done(done));
        }
        // Nothing below answers anybody who is not somebody.
        let Some(caller) = caller else {
            return Err(unnamed());
        };
        let mut work = Work::new(&self.service, request, caller);
        let done = match call {
            Call::List(kind) => work.list(*kind, &work.params()?),
            Call::Search(kind) => {
                let body = self.search_body(&work)?;
                let most = work.settings.max_results;
                work.list(*kind, &Params::from_search(&body, most)?)
            }
            Call::SearchAll => work.search_all(&self.search_body(&work)?),
            Call::Create(kind) => work.create(*kind),
            Call::Read(kind, id) => work.read(*kind, id, &work.params()?),
            Call::Replace(kind, id) => work.replace(*kind, id),
            Call::Modify(kind, id) => work.modify(*kind, id, true),
            Call::Delete(kind, id) => work.delete(*kind, id),
            Call::Me => me(&mut work, request.method),
            Call::Bulk => {
                let body = work.body()?;
                let size = request.body.len();
                let most = work.settings.bulk_max_payload_size;
                if size > most {
                    return Err(coded(
                        codes::STS_SCIM_0019,
                        413,
                        format!(
                            "This BulkRequest is {size} bytes and the \
                             advertised maximum is {most} \
                             (scim.bulkMaxPayloadSize, published as \
                             bulk.maxPayloadSize in the \
                             ServiceProviderConfig)."
                        ),
                    ));
                }
                let most = work.settings.bulk_max_operations;
                let bulk = Bulk::read(body.as_ref(), most)?;
                return Ok(Ran::Bulk(Progress::of(bulk)));
            }
            _ => Err(nothing_at(request.method, "")),
        };
        done.map(Ran::Done)
    }

    fn search_body(&self, work: &Work<'_>) -> Result<Value, Thrown> {
        let body = work.body()?.unwrap_or_default();
        list::is_search(&body)?;
        Ok(body)
    }

    // The documents a client reads before it has a credential, and the
    // answer for a path that is none.
    fn published(
        &self,
        settings: &AuthSettings,
        call: &Call,
        request: &Request,
    ) -> Result<Option<Outcome>, Thrown> {
        let realm = || RealmSchema::read(self.service.attributes.as_ref());
        // RFC 7644 section 4: these lists take no filter.
        let unfiltered = |what: &str| -> Result<(), Thrown> {
            let most = self.service.configuration.settings().max_results;
            let params = Params::from_query(&request.query, most)?;
            if params.filter.is_none() {
                return Ok(());
            }
            Err(Thrown::scim(
                403,
                None,
                format!("{what} does not support retrieval by filter"),
            ))
        };
        let body = match call {
            Call::ServiceProviderConfig => {
                let own = self.service.configuration.settings();
                let limits = Limits {
                    max_results: own.max_results.max(0).unsigned_abs(),
                    bulk_max_operations: own.bulk_max_operations as u64,
                    bulk_max_payload_size: own.bulk_max_payload_size as u64,
                };
                let schemes = schemes::published(settings, &request.base);
                discovery::service_provider_config(
                    &limits,
                    &schemes,
                    &request.base,
                )
            }
            Call::ResourceTypes => {
                unfiltered("ResourceType")?;
                discovery::resource_types(&realm())
            }
            Call::ResourceType(id) => discovery::resource_type(&realm(), id)?,
            Call::Schemas => {
                unfiltered("Schema")?;
                discovery::schemas(&realm())
            }
            Call::Schema(id) => discovery::schema(&realm(), id)?,
            Call::Unknown(path) => {
                return Err(nothing_at(request.method, path))
            }
            _ => return Ok(None),
        };
        Ok(Some(Outcome::ok(body)))
    }
}

fn unnamed() -> Thrown {
    coded(
        codes::STS_SCIM_0058,
        401,
        "This operation requires a credential.",
    )
}

fn nothing_at(method: Method, path: &str) -> Thrown {
    coded(
        codes::STS_SCIM_0080,
        404,
        format!(
            "{} {path} is not a SCIM endpoint here. The resource types are \
             at {BASE}/ResourceTypes, and every endpoint is listed at /scim.",
            method.as_str()
        ),
    )
}

fn me(work: &mut Work<'_>, method: Method) -> Result<Outcome, Thrown> {
    let id = work.me()?;
    let kind = ResourceKind::User;
    match method {
        Method::Get => work.read(kind, &id, &work.params()?),
        Method::Put => work.replace(kind, &id),
        Method::Patch => work.modify(kind, &id, false),
        Method::Delete => work.delete(kind, &id),
        Method::Post => Err(coded(
            codes::STS_SCIM_0017,
            501,
            format!(
                "POST /Me would create the subject this request \
                 authenticated as, and that subject already exists — it is \
                 what the credential named. Create somebody with POST \
                 {BASE}/Users. The other four methods on /Me do work."
            ),
        )),
    }
}
