// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PROFILE'S ENDPOINTS: a submission, its status and its cancellation,
//! the schema of a submission, and the catalogs of a denial. Each but the
//! schema is asked by a caller that may ask the AuthZEN API, and answers
//! only about what is that caller's.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_authzen::access_request::shown::{self, problem_of};
use sts_authzen::access_request::{
    text, whole, BUNDLE_PREFIX, CAPABILITY, MAX_ID, PENDING, REQUESTS_PATH,
    SCHEMA_PATH,
};
use sts_authzen::caller::Caller;
use sts_authzen::model;
use sts_authzen::service::body_of;
use sts_core::errors::codes;
use sts_xacml::js::js_slice;
use tokio::runtime::Handle;

use super::submit::{Bundle, Made, Problem, Sent};
use super::Requests;
use crate::family_authzen::{headed, made, Authzen, Refused, Told};
use crate::family_xacml::Arrived;

const PROBLEM_TYPE: &str = "application/problem+json; charset=utf-8";
const LANGUAGE: &str = "accept-language";

/// `problem()`: a refusal as RFC 9457 has it, with its code recorded.
fn problem(of: &Problem) -> Refused {
    let body = problem_of(&of.refusal, of.named);
    let body = model::held("problem", body, "an access request endpoint");
    let out = made(of.refusal.status, format!("{body:#}"));
    let out = headed(out, "content-type", PROBLEM_TYPE);
    Box::new(sts_http::mark(out, of.refusal.code))
}

fn sent_as(status: StatusCode, body: &Json) -> Response {
    made(status.as_u16(), format!("{body:#}"))
}

// Where a task is asked about, and whether it is made or still to be.
fn accepted(body: &Json) -> Response {
    let task = &body["task"];
    let status = if task["status"] == PENDING {
        StatusCode::ACCEPTED
    } else {
        StatusCode::CREATED
    };
    let out = sent_as(status, body);
    headed(out, "location", &text(&task["status_endpoint"]))
}

fn none_such() -> Problem {
    Problem::of(
        404,
        "unknown_task",
        codes::STS_AUTHZEN_0080,
        "There is no such task for this caller.",
    )
}

fn over(why: impl Into<String>) -> Problem {
    Problem::of(409, "invalid_task_state", codes::STS_AUTHZEN_0082, why)
}

// What a PEP says of its cancellation.
fn reason_of(sent: &Arrived) -> String {
    match text(&body_of(sent.body.as_bytes())["reason"]) {
        none if none.is_empty() => String::new(),
        why => format!(" ({})", js_slice(&why, 64)),
    }
}

impl Requests {
    // `callersTask()`.
    fn callers_task(&self, caller: &str, id: &str) -> Result<Json, Problem> {
        let task = self
            .task(&js_slice(id, MAX_ID))
            .filter(|task| task["requester"] == caller)
            .ok_or_else(none_such)?;
        if whole(&task["keepUntil"]) <= self.now() {
            return Err(Problem::of(
                410,
                "task_expired",
                codes::STS_AUTHZEN_0081,
                "The task handle has expired.",
            ));
        }
        Ok(task)
    }

    fn callers_bundle(
        &self,
        caller: &str,
        id: &str,
    ) -> Result<Bundle, Problem> {
        self.bundle(id)
            .filter(|one| one.row["requester"] == caller)
            .ok_or_else(none_such)
    }

    // `status()`.
    fn status(
        &self,
        caller: &str,
        id: &str,
        languages: &str,
    ) -> Result<Response, Problem> {
        let body = if id.starts_with(BUNDLE_PREFIX) {
            let bundle = self.callers_bundle(caller, id)?;
            self.bundle_body(&bundle, languages)
        } else {
            self.body_of(&self.callers_task(caller, id)?, languages)
        };
        let out = sent_as(StatusCode::OK, &body);
        if body["task"]["status"] != PENDING {
            return Ok(out);
        }
        let after = self.number("authzen.accessRequestRetryAfterS").to_string();
        Ok(headed(out, "retry-after", &after))
    }

    // `cancel()`.
    fn cancel(
        &self,
        caller: &str,
        id: &str,
        why: &str,
        languages: &str,
    ) -> Result<Response, Problem> {
        if id.starts_with(BUNDLE_PREFIX) {
            return self.cancel_bundle(caller, id, why, languages);
        }
        let task = self.callers_task(caller, id)?;
        if task["status"] != PENDING {
            let status = text(&task["status"]);
            return Err(over(format!("The task is already {status}.")));
        }
        let id = text(&task["id"]);
        let why = format!("by the requesting PEP{why}");
        let task = self.withdraw(&id, caller, &why).map_err(|no| {
            if no.code == codes::STS_AUTHZEN_0161 {
                return Problem::of(
                    503,
                    "",
                    no.code,
                    "The cancellation could not be recorded just now.",
                );
            }
            let now = self.task(&id).filter(|now| now["status"] != PENDING);
            let is = now.map(|now| text(&now["status"]));
            let is = is.unwrap_or_else(|| "being decided".into());
            over(format!("The task is already {is}."))
        })?;
        let handle =
            shown::handle_of(&task, self.dress(&task, Some(languages)));
        let body = json!({ "task": handle });
        let body = model::held("task-response", body, "the cancellation");
        Ok(sent_as(StatusCode::OK, &body))
    }

    // `bundleCancel()`: each of them that still waits.
    fn cancel_bundle(
        &self,
        caller: &str,
        id: &str,
        why: &str,
        languages: &str,
    ) -> Result<Response, Problem> {
        let bundle = self.callers_bundle(caller, id)?;
        let why =
            format!("with its bulk request {id}, by the requesting PEP{why}");
        let waiting = bundle
            .tasks
            .iter()
            .flatten()
            .filter(|one| one["status"] == PENDING);
        let done: Vec<_> = waiting
            .map(|one| self.withdraw(&text(&one["id"]), caller, &why))
            .collect();
        if !done.iter().any(Result::is_ok) {
            let is_unclaimed = done.iter().any(|one| {
                one.as_ref()
                    .is_err_and(|no| no.code == codes::STS_AUTHZEN_0161)
            });
            return Err(if is_unclaimed {
                Problem::of(
                    503,
                    "",
                    codes::STS_AUTHZEN_0161,
                    "The cancellation could not be recorded just now, so \
                     nothing was cancelled. Try again.",
                )
            } else {
                over("Every item of this request has already finished.")
            });
        }
        let now = self.bundle(id).unwrap_or(bundle);
        let body = self.bundle_body(&now, languages);
        Ok(sent_as(StatusCode::OK, &body))
    }
}

impl Authzen {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn requests(&self) -> Requests {
        Requests::over(&self.shared)
    }

    /// The profile's members of the configuration document.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn advertise(
        &self,
        out: &mut serde_json::Map<String, Json>,
        base: &str,
    ) {
        if !self.requests().on().enabled {
            return;
        }
        // Not the direct address the other endpoints may be given: a token
        // that binds a denial is for this one.
        let at = format!("{base}{REQUESTS_PATH}");
        out.insert("access_request_endpoint".into(), json!(at));
        out.insert("jwks_uri".into(), json!(format!("{base}/oauth2/jwks")));
        // They come last, as in Node.
        let held = out.shift_remove("capabilities");
        let mut all = held.unwrap_or_else(|| json!([]));
        if let Some(all) = all.as_array_mut() {
            all.push(json!(CAPABILITY));
        }
        out.insert("capabilities".into(), all);
    }

    fn is_profile_on(&self) -> Result<Requests, Refused> {
        self.is_open()?;
        let requests = self.requests();
        if requests.on().enabled {
            return Ok(requests);
        }
        Err(problem(&Problem::of(
            403,
            "",
            codes::STS_AUTHZEN_0070,
            "The Access Request and Approval Profile is turned off in this \
             realm (authzen.accessRequests).",
        )))
    }

    // `requestsOpen()`.
    fn asking(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Result<(Requests, Caller), Refused> {
        let requests = self.is_profile_on()?;
        let caller = self.authenticate(rt, sent)?;
        self.may_ask(sent, &caller)?;
        Ok((requests, caller))
    }

    /// `POST /access/v1/access-requests`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn submit_request(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Told {
        let (requests, caller) = self.asking(rt, sent)?;
        self.is_json(sent).map_err(|()| {
            problem(&Problem::of(
                415,
                "",
                codes::STS_AUTHZEN_0122,
                "The request must carry Content-Type: application/json \
                 (AuthZEN 1.0 section 10.1).",
            ))
        })?;
        let from = Sent {
            caller: &caller,
            scope: &self.scope_of(&caller),
            base: &sent.base,
            key: sent.header("idempotency-key"),
        };
        let given = body_of(sent.body.as_bytes());
        let made = requests.submit(&from, &given).map_err(|no| problem(&no))?;
        let languages = sent.header(LANGUAGE);
        Ok(accepted(&match made {
            Made::Task(task) => requests.body_of(&task, languages),
            Made::Bundle(one) => requests.bundle_body(&one, languages),
        }))
    }

    /// `GET /access/v1/access-requests/schema`, which anybody may read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn request_schema(
        &self,
        _rt: &Handle,
        sent: &Arrived,
    ) -> Told {
        let on = self.is_profile_on()?.on();
        let id = format!("{}{SCHEMA_PATH}", sent.base);
        let schema = shown::submission_schema(&id, on.catalogs, on.scopes);
        Ok(made(200, schema.to_string()))
    }

    /// `GET /access/v1/access-requests/{id}`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn request_status(
        &self,
        rt: &Handle,
        sent: &Arrived,
        id: &str,
    ) -> Told {
        let (requests, caller) = self.asking(rt, sent)?;
        requests
            .status(caller.name(), id, sent.header(LANGUAGE))
            .map_err(|no| problem(&no))
    }

    /// `POST` and `DELETE /access/v1/access-requests/{id}/cancel`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn cancel_request(
        &self,
        rt: &Handle,
        sent: &Arrived,
        id: &str,
    ) -> Told {
        let (requests, caller) = self.asking(rt, sent)?;
        let why = reason_of(sent);
        requests
            .cancel(caller.name(), id, &why, sent.header(LANGUAGE))
            .map_err(|no| problem(&no))
    }

    /// `GET /access/v1/access-requests/catalogs/{evaluation}` and what is
    /// under it: `scoped` is none for the document itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(in crate::family_authzen) fn request_catalog(
        &self,
        rt: &Handle,
        sent: &Arrived,
        evaluation: &str,
        scoped: Option<bool>,
    ) -> Told {
        let (requests, caller) = self.asking(rt, sent)?;
        let from = Sent {
            caller: &caller,
            scope: &self.scope_of(&caller),
            base: &sent.base,
            key: "",
        };
        let read = match scoped {
            None => requests.catalogs(&from, evaluation),
            Some(scoped) => {
                requests.catalog(&from, evaluation, &sent.raw_query, scoped)
            }
        };
        read.map(|body| sent_as(StatusCode::OK, &body))
            .map_err(|no| problem(&no))
    }
}
