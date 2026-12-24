// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SUBMISSION: a denial that is asked to be made a permit, alone or with
//! others in one bundle.
//!
//! ONE TASK COMES OF ONE DENIAL and of one Idempotency-Key, however many
//! times it is sent and to however many nodes. Each is claimed before the
//! task is written, for as long as it could be sent again; who does not get
//! the claim waits for what the other makes, and answers with that.

use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_authzen::access_request::asked::{
    client_of, without_assertion, Acting, Asked, Vouched,
};
use sts_authzen::access_request::shown;
use sts_authzen::access_request::{
    bound, canonical, relevant, second_of, text, texts, whole, BUNDLE_PREFIX,
    MAX_ID, PENDING, RETENTION_S, SKEW_S,
};
use sts_authzen::caller::{application_of, Caller, Who};
use sts_authzen::model::{self, Refusal};
use sts_cluster::scheduler::{release_unless_committed, Claim, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_xacml::js::js_slice;

use super::decide::Approver;
use super::stores::By;
use super::{wait, Requests};

/// The claim one submission of a denial, or of a key, holds.
const SUBMITTED: &str = "authzen.access-request-submission";
/// How long a key is claimed: until the row that names it is everywhere.
const KEY_CLAIM_S: i64 = 120;
/// How long another's submission of the same is waited for.
const PATIENCE: Duration = Duration::from_secs(2);
const BETWEEN: Duration = Duration::from_millis(50);
const MAX_KEY: usize = 256;

/// What a bundle is filed with.
struct Filed<'a> {
    tasks: Vec<Json>,
    checked: &'a [Checked],
    key: &'a str,
    fingerprint: &'a str,
}

/// A refusal in the profile's shape: a refusal, and the problem type it has.
#[derive(Debug)]
pub(super) struct Problem {
    pub refusal: Refusal,
    pub named: &'static str,
}

impl Problem {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of(
        status: u16,
        named: &'static str,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Problem {
        Problem {
            named,
            refusal: Refusal {
                status,
                code,
                message: message.into(),
            },
        }
    }

    fn binding(code: ErrorCode, message: impl Into<String>) -> Problem {
        Problem::of(400, "invalid_denial_binding", code, message)
    }

    // Of an item of a bundle.
    fn at(mut self, i: usize) -> Problem {
        self.refusal.message = format!("items[{i}]: {}", self.refusal.message);
        self
    }
}

impl From<Refusal> for Problem {
    fn from(refusal: Refusal) -> Problem {
        Problem { refusal, named: "" }
    }
}

/// Who submits, where, and what about.
pub(super) struct Sent<'a> {
    pub caller: &'a Caller,
    /// The applications the caller may ask about.
    pub scope: &'a [String],
    pub base: &'a str,
    pub key: &'a str,
}

impl<'a> Sent<'a> {
    fn opener(&self) -> Opener<'a> {
        Opener {
            base: self.base,
            requester: self.caller.name(),
            kind: self.caller.kind(),
            by_form: None,
        }
    }
}

/// What a submission is answered with.
#[derive(Debug, Clone)]
pub(super) enum Made {
    Task(Json),
    Bundle(Bundle),
}

/// A bundle, and its tasks as they are now.
#[derive(Debug, Clone)]
pub(super) struct Bundle {
    pub row: Json,
    pub tasks: Vec<Option<Json>>,
}

/// A denial a submission named, and what was asked for under it.
pub(super) struct Checked {
    pub bound: Json,
    pub application: String,
    pub asked: Asked,
}

/// Whose task one is.
pub(super) struct Opener<'a> {
    pub base: &'a str,
    pub requester: &'a str,
    pub kind: &'a str,
    /// The person who made it on the form, for the requester.
    pub by_form: Option<&'a str>,
}

/// What a task is opened with.
struct Opening<'a> {
    by: Opener<'a>,
    checked: &'a Checked,
    client: Json,
    acting: &'a Acting,
    /// The callback asked for; null for what the application subscribed.
    callback: Json,
    key: &'a str,
    fingerprint: &'a str,
    /// The bundle, the place in it, and the callback of all of it.
    bundle: Option<(&'a str, usize, Json)>,
}

fn duplicate(what: &str) -> Problem {
    Problem::of(
        409,
        "duplicate_request",
        codes::STS_AUTHZEN_0076,
        format!(
            "This {what} was already used for a request whose body differs."
        ),
    )
}

/// The name an administrator registered the caller by.
fn registered_as(caller: &Caller) -> String {
    match &caller.who {
        Who::Application { identifier, .. } if !identifier.is_empty() => {
            identifier.clone()
        }
        _ => caller.name().to_string(),
    }
}

fn names_of(caller: &Caller) -> Vec<String> {
    let mut names = vec![caller.name().to_string()];
    if let Who::Application { identifier, .. } = &caller.who {
        names.push(identifier.clone());
    }
    names.retain(|one| !one.is_empty());
    names
}

impl Requests {
    /// `verifyOne()`: the denial a submission names, whose it is, and that
    /// it is about what was denied.
    #[tracing::instrument(level = "debug", skip_all)]
    fn denied(&self, sent: &Sent<'_>, given: &Json) -> Result<Json, Problem> {
        model::read("access-request", given)?;
        let named = given.get("denial");
        if let Some(refusal) = model::field("access-request", "denial", named) {
            return Err(Problem {
                refusal,
                named: "not_requestable",
            });
        }
        let denial = &given["denial"];
        let token = text(&denial["binding_token"]);
        let evaluation = text(&denial["evaluation_id"]);
        let mut held = if token.is_empty() {
            self.bound_to(&evaluation, sent.base).ok_or_else(|| {
                Problem::binding(
                    codes::STS_AUTHZEN_0073,
                    "denial.evaluation_id names no requestable denial this \
                     realm issued for this endpoint.",
                )
            })?
        } else {
            let held = self.bound_by(&token, sent.base).ok_or_else(|| {
                Problem::binding(
                    codes::STS_AUTHZEN_0073,
                    "denial.binding_token is not one this realm issued for \
                     this endpoint.",
                )
            })?;
            let is_named = denial.get("evaluation_id").is_some();
            if is_named && held["evaluation_id"] != *evaluation {
                return Err(Problem::binding(
                    codes::STS_AUTHZEN_0074,
                    "denial.evaluation_id is not the evaluation the \
                     binding_token names.",
                ));
            }
            held
        };
        let echoed = text(&denial["expires_at"]);
        if echoed.is_empty() || held["denial_expires_at"] != *echoed {
            return Err(Problem::binding(
                codes::STS_AUTHZEN_0074,
                "denial.expires_at is not the value the denial carried; echo \
                 it unchanged.",
            ));
        }
        let deadline = whole(&held["exp"]).min(second_of(&echoed).unwrap_or(0));
        if deadline <= 0 || self.now() > deadline + SKEW_S {
            return Err(Problem::of(
                410,
                "expired_denial",
                codes::STS_AUTHZEN_0075,
                format!(
                    "The requestable denial expired at {echoed}; evaluate \
                     again for a fresh one."
                ),
            ));
        }
        let caller = sent.caller.name();
        if let Some(why) = self.mismatch(&held, given, caller) {
            return Err(Problem::binding(
                codes::STS_AUTHZEN_0074,
                format!(
                    "The request does not match the denial it names: {why}."
                ),
            ));
        }
        // A token without the question, whose hash was matched above.
        if !held["subject"].is_object() {
            let members = texts(&held["binding_context_members"]);
            for part in ["subject", "resource", "action"] {
                held[part] = bound(part, &given[part]);
            }
            held["context"] = relevant(&given["context"], &members);
        }
        Ok(held)
    }

    // The denial, and that its caller may still ask about its application.
    fn scoped(
        &self,
        sent: &Sent<'_>,
        given: &Json,
    ) -> Result<(Json, String), Problem> {
        let bound = self.denied(sent, given)?;
        let asked = text(&bound["application"]);
        let application = application_of(sent.scope, &asked).map_err(|_| {
            Problem::of(
                403,
                "",
                codes::STS_AUTHZEN_0077,
                format!(
                    "This caller may no longer ask about the application \
                         \"{}\".",
                    js_slice(&asked, 120)
                ),
            )
        })?;
        Ok((bound, application))
    }

    fn is_room(&self, more: usize) -> Result<(), Problem> {
        let most = self.number("authzen.accessRequestMaxPending");
        let most = usize::try_from(most).unwrap_or(0);
        // As Node: one more only under the bound, several up to it.
        if !self.stores().is_room(more, most) {
            return Err(Problem::of(
                503,
                "",
                codes::STS_AUTHZEN_0078,
                "This realm holds as many pending access requests as it may \
                 (authzen.accessRequestMaxPending); try again later.",
            ));
        }
        Ok(())
    }

    /// Does `open` as the only one, on any node, that does it for these
    /// values; or answers what `earlier` finds, which another did.
    fn opening_once<T>(
        &self,
        wants: &[(String, i64)],
        earlier: impl Fn() -> Result<Option<T>, Problem>,
        open: impl FnOnce() -> Result<T, Problem>,
    ) -> Result<T, Problem> {
        let busy = |why: &str| {
            tracing::warn!(
                "{}authzen: an access request was not submitted: {why}",
                tag(codes::STS_AUTHZEN_0161)
            );
            Problem::of(
                503,
                "",
                codes::STS_AUTHZEN_0161,
                "The request could not be recorded just now, so nothing was \
                 submitted. Try again.",
            )
        };
        let claims = &self.shared.deps.claims;
        let give_back = |won: &[Claim]| {
            for one in won {
                wait(claims.release(&one.handle));
            }
        };
        let since = Instant::now();
        let won = loop {
            if let Some(made) = earlier()? {
                return Ok(made);
            }
            match self.claim_all(wants) {
                Ok(won) => break won,
                Err(ClaimRefused::Store(why)) => return Err(busy(&why)),
                Err(ClaimRefused::Held) if since.elapsed() >= PATIENCE => {
                    return Err(busy("another submission of it is under way"));
                }
                Err(ClaimRefused::Held) => {
                    wait(tokio::time::sleep(BETWEEN));
                }
            }
        };
        for one in &won {
            release_unless_committed(claims, one);
        }
        // Made between the look and the claim.
        let done = match earlier() {
            Ok(None) => open(),
            Ok(Some(made)) => {
                give_back(&won);
                return Ok(made);
            }
            Err(no) => Err(no),
        };
        if done.is_err() {
            give_back(&won);
        }
        done
    }

    // All of them or none.
    fn claim_all(
        &self,
        wants: &[(String, i64)],
    ) -> Result<Vec<Claim>, ClaimRefused> {
        let claims = &self.shared.deps.claims;
        let here = realm::current_id();
        let mut won = Vec::new();
        for (value, ttl_s) in wants {
            let ttl_ms = (*ttl_s).max(1) as f64 * 1000.0;
            match wait(claims.claim(SUBMITTED, value, &here, ttl_ms)) {
                Ok(claim) => won.push(claim),
                Err(refused) => {
                    for one in &won {
                        wait(claims.release(&one.handle));
                    }
                    return Err(refused);
                }
            }
        }
        Ok(won)
    }

    // What is claimed for a denial: as long as it could be requested.
    fn denial_claim(&self, bound: &Json) -> (String, i64) {
        let left = whole(&bound["exp"]) + 2 * SKEW_S - self.now();
        (By::Denial.key(&text(&bound["jti"])), left)
    }

    /// `submit()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn submit(
        &self,
        sent: &Sent<'_>,
        given: &Json,
    ) -> Result<Made, Problem> {
        let names = names_of(sent.caller);
        let asserted = self.asserted(given, &names, sent.base)?;
        let caller = sent.caller;
        let mut issuers = vec![sent.base.to_string(), caller.iss.clone()];
        issuers.retain(|one| !one.is_empty());
        let vouched = Vouched {
            names,
            issuers,
            token_issuer: caller.iss.clone(),
            act: caller.act.clone(),
            asserted,
        };
        if given.get("items").is_some() && self.on().bulk {
            return self.submit_bulk(sent, given, &vouched);
        }
        let (bound, application) = self.scoped(sent, given)?;
        let fingerprint = fingerprint_of(given);
        let key = idempotency_key(sent);
        let jti = By::Denial.key(&text(&bound["jti"]));
        let earlier = || self.earlier(sent, given, &key, &jti, &fingerprint);
        if let Some(task) = earlier()? {
            return Ok(Made::Task(task));
        }
        let on = self.on();
        let now = self.now();
        let asked = Asked::read(given, &bound["terms"], &on, false, now)?;
        let tries = self.tries();
        let registered = self.registered(&registered_as(caller));
        let callback = registered.unwrap_or_default().callback(
            given.get("callback"),
            false,
            tries,
        )?;
        let acting = Acting::read(given.get("client"), &vouched, &on)?;
        self.is_room(1)?;
        let mut wants = vec![self.denial_claim(&bound)];
        if !key.is_empty() {
            wants.push((key.clone(), KEY_CLAIM_S));
        }
        let checked = Checked {
            bound,
            application,
            asked,
        };
        let task = self.opening_once(&wants, earlier, || {
            Ok(self.open(Opening {
                by: sent.opener(),
                checked: &checked,
                client: client_of(given),
                acting: &acting,
                callback: callback.unwrap_or(Json::Null),
                key: &key,
                fingerprint: &fingerprint,
                bundle: None,
            }))
        })?;
        Ok(Made::Task(task))
    }

    /// The task made of the same submission before, by its key or by its
    /// denial.
    fn earlier(
        &self,
        sent: &Sent<'_>,
        given: &Json,
        key: &str,
        jti: &str,
        fingerprint: &str,
    ) -> Result<Option<Json>, Problem> {
        let now = self.now();
        let by_key = Some(key).filter(|key| !key.is_empty());
        let again = by_key
            .and_then(|key| self.stores().filed(key, now))
            .or_else(|| self.stores().filed(jti, now));
        let Some(again) = again else {
            return Ok(None);
        };
        // What its subject made of it on the form is the PEP's answer too,
        // where the PEP asks for nothing else.
        let of_form = |task: &Json| {
            task["origin"] == "form"
                && Asked::is_of(task, given, &self.on(), now)
        };
        let task = self.task(&text(&again["task"])).filter(|task| {
            (again["fingerprint"] == fingerprint || of_form(task))
                && task["requester"] == sent.caller.name()
        });
        task.map(Some).ok_or_else(|| {
            duplicate(if key.is_empty() {
                "denial"
            } else {
                "Idempotency-Key"
            })
        })
    }

    /// `openTask()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn open(&self, of: Opening<'_>) -> Json {
        let now = self.now();
        let by = &of.by;
        let Checked {
            bound,
            application,
            asked,
        } = of.checked;
        let id = format!("arq_{}", crate::oauth::random_id(24));
        let expires = now + self.number("authzen.accessRequestLifetimeS");
        let or = |value: &Json, otherwise: Json| match value {
            Json::Null => otherwise,
            value => value.clone(),
        };
        let mut task = json!({
            "id": id, "status": PENDING, "realm": realm::current_id(),
            "base": by.base, "requester": by.requester,
            "requesterKind": by.kind, "client": of.client,
            "application": application,
            "evaluationId": text(&bound["evaluation_id"]),
            "subject": bound["subject"], "resource": bound["resource"],
            "action": bound["action"],
            "context": or(&bound["context"], json!({})),
            "contextMembers": or(&bound["binding_context_members"], json!([])),
            "terms": or(&bound["terms"], json!({})),
            "requestedUntil": asked.until, "emergency": asked.emergency,
            "justification": asked.justification,
            "entitlement": asked.entitlement,
            "entitlementScope": asked.scope, "callback": self.standing_or(of.callback, by),
            "createdAt": now, "expiresAt": expires,
            "keepUntil": expires + RETENTION_S,
            "approval": null, "decidedBy": "", "idempotency": null
        });
        if let Some(who) = by.by_form {
            task["origin"] = json!("form");
            task["formSubmittedBy"] = json!(who);
        }
        if let Some(actor) = &of.acting.actor {
            task["actor"] = actor.clone();
        }
        if let Some((bundle, position, callback)) = &of.bundle {
            task["bundle"] = json!(bundle);
            task["position"] = json!(position);
            if callback.is_object() {
                task["bundleCallback"] = callback.clone();
            }
        }
        if let Some(source) = &of.acting.source {
            task["source"] = source.clone();
        }
        let mut filed = json!({ "task": id, "fingerprint": of.fingerprint });
        if !of.key.is_empty() {
            task["idempotency"] = json!({ "key": of.key, "row": filed });
        }
        let stores = self.stores();
        stores.tasks.set(&id, task.clone());
        stores.note(&task);
        if !of.key.is_empty() {
            filed["until"] = task["keepUntil"].clone();
            stores.file(of.key, filed.clone());
        }
        // A bundle's are filed by file_bundle(), when it can be found.
        if of.bundle.is_none() {
            self.file_denial(bound, filed);
        }
        self.say_submitted(by, &task, !of.key.is_empty());
        if !asked.emergency {
            return task;
        }
        let nobody = Approver {
            door: "emergency",
            ..Approver::default()
        };
        let why = format!(
            "emergency access the policy allows, justified: {}",
            js_slice(&asked.justification, 200)
        );
        self.approve(&task, &nobody, why, false).unwrap_or(task)
    }

    // Notes that a denial was requested, for as long as it could be again.
    fn file_denial(&self, bound: &Json, mut row: Json) {
        row["until"] = json!(whole(&bound["exp"]) + SKEW_S);
        let key = By::Denial.key(&text(&bound["jti"]));
        self.stores().file(&key, row);
    }

    // What the application of the requester subscribed to, where the
    // request names no callback.
    fn standing_or(&self, callback: Json, by: &Opener<'_>) -> Json {
        if callback.is_object() || !self.on().standing {
            return callback;
        }
        let registered = self.registered(by.requester);
        let standing = registered.and_then(|one| one.standing(self.tries()));
        standing.unwrap_or(Json::Null)
    }

    fn say_submitted(&self, by: &Opener<'_>, task: &Json, has_key: bool) {
        let part = |of: &str, name: &str| text(&task[of][name]);
        let mut detail = format!(
            "The access request {} was submitted for a {} to {} a {}, \
             application \"{}\"",
            text(&task["id"]),
            part("subject", "type"),
            part("action", "name"),
            part("resource", "type"),
            text(&task["application"])
        );
        if task["emergency"] == json!(true) {
            detail += ", as an emergency";
        }
        let entitlement = text(&task["entitlement"]);
        if !entitlement.is_empty() {
            let named = js_slice(&entitlement, 128);
            detail += &format!(", for the entitlement \"{named}\"");
        }
        if let Some(chain) = task["actor"]["chain"].as_array() {
            let names: Vec<String> = chain
                .iter()
                .map(|one| js_slice(&text(&one["id"]), 128))
                .collect();
            detail += &format!(", acted for by {}", names.join(" for "));
        }
        if has_key {
            detail += ", with an Idempotency-Key";
        }
        if by.by_form.is_some() {
            detail += &format!(
                ", by its subject on the hosted form, for the PEP {}",
                by.requester
            );
        }
        detail.push('.');
        let actor = by.by_form.unwrap_or(by.requester);
        self.audit("submitted", actor, detail, None);
    }

    /// The task a person makes of a denial about them, on the form, once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn open_by_form(
        &self,
        by: Opener<'_>,
        checked: &Checked,
        augmented: &Json,
    ) -> Result<Json, Problem> {
        self.is_room(1)?;
        let wants = [self.denial_claim(&checked.bound)];
        let jti = By::Denial.key(&text(&checked.bound["jti"]));
        let earlier = || match self.stores().filed(&jti, self.now()) {
            None => Ok(None),
            Some(_) => Err(Problem::of(
                409,
                "",
                codes::STS_AUTHZEN_0076,
                "This access request was already made.",
            )),
        };
        let evaluation = &checked.bound["evaluation_id"];
        let form = json!({ "form": augmented, "evaluation_id": evaluation });
        let fingerprint = digest_of(&form);
        self.opening_once(&wants, earlier, || {
            Ok(self.open(Opening {
                by,
                checked,
                client: Json::Null,
                acting: &Acting::default(),
                callback: Json::Null,
                key: "",
                fingerprint: &fingerprint,
                bundle: None,
            }))
        })
    }

    // ---- several at once --------------------------------------------------

    // The shape of a bulk request, and its items.
    fn items<'a>(&self, given: &'a Json) -> Result<&'a [Json], Problem> {
        let most = self.number("authzen.accessRequestMaxBulkItems");
        let items = given["items"].as_array().map(Vec::as_slice);
        let items = items.filter(|all| {
            !all.is_empty()
                && i64::try_from(all.len()).is_ok_and(|n| n <= most)
                && all.iter().all(Json::is_object)
        });
        let no =
            |code, message: String| Err(Problem::of(400, "", code, message));
        let Some(items) = items else {
            return no(
                codes::STS_AUTHZEN_0157,
                format!(
                    "items must hold from 1 to {most} objects, each with \
                     resource, action and its own denial."
                ),
            );
        };
        if given.get("resource").is_some() || given.get("action").is_some() {
            return no(
                codes::STS_AUTHZEN_0156,
                "With items, the top-level resource and action are omitted \
                 (the BULK companion's section 3.1)."
                    .into(),
            );
        }
        let is_each = items.iter().all(|one| one.get("denial").is_some());
        if given.get("denial").is_some() || !is_each {
            return Err(Problem::binding(
                codes::STS_AUTHZEN_0158,
                "Every item carries its own denial: this service issues no \
                 bundle denial, so a top-level denial binds nothing.",
            ));
        }
        Ok(items)
    }

    // An item as a submission of its own.
    fn single(given: &Json, item: &Json) -> Json {
        let mut asked = serde_json::Map::new();
        for from in [given, item] {
            if let Some(more) = from["requested_access"].as_object() {
                asked.extend(more.clone());
            }
        }
        let mut one = json!({ "denial": item["denial"] });
        let from = [
            ("subject", given),
            ("resource", item),
            ("action", item),
            ("context", given),
        ];
        for (name, of) in from {
            if let Some(value) = of.get(name) {
                one[name] = value.clone();
            }
        }
        if !asked.is_empty() {
            one["requested_access"] = Json::Object(asked);
        }
        one
    }

    // Every item, of one application, and no denial twice.
    fn check_items(
        &self,
        sent: &Sent<'_>,
        given: &Json,
        items: &[Json],
    ) -> Result<Vec<Checked>, Problem> {
        let mut all: Vec<Checked> = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let one = Requests::single(given, item);
            let (bound, application) =
                self.scoped(sent, &one).map_err(|no| no.at(i))?;
            if all.first().is_some_and(|a| a.application != application) {
                return Err(Problem::of(
                    400,
                    "",
                    codes::STS_AUTHZEN_0159,
                    format!(
                        "items[{i}]'s denial is about another application: \
                         one bulk request is one application's."
                    ),
                ));
            }
            if all.iter().any(|done| done.bound["jti"] == bound["jti"]) {
                return Err(requested(i));
            }
            self.is_new(i, &bound)?;
            let (on, now) = (self.on(), self.now());
            let asked = Asked::read(&one, &bound["terms"], &on, false, now)
                .map_err(|no| Problem::from(no).at(i))?;
            all.push(Checked {
                bound,
                application,
                asked,
            });
        }
        Ok(all)
    }

    fn is_new(&self, i: usize, bound: &Json) -> Result<(), Problem> {
        let key = By::Denial.key(&text(&bound["jti"]));
        match self.stores().filed(&key, self.now()) {
            Some(_) => Err(requested(i)),
            None => Ok(()),
        }
    }

    /// `submitBulk()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn submit_bulk(
        &self,
        sent: &Sent<'_>,
        given: &Json,
        vouched: &Vouched,
    ) -> Result<Made, Problem> {
        let on = self.on();
        let items = self.items(given)?;
        let asked_back = given.get("callback");
        if asked_back.is_some() && !on.bulk_callbacks {
            return Err(Problem::of(
                400,
                "",
                codes::STS_AUTHZEN_0160,
                "A bulk submission takes no callback in this realm \
                 (authzen.accessRequestBulkCallbacks); poll the bundle's \
                 status endpoint.",
            ));
        }
        let registered = self.registered(&registered_as(sent.caller));
        let registered = registered.unwrap_or_default();
        let callback = registered.callback(asked_back, true, self.tries())?;
        let key = idempotency_key(sent);
        let fingerprint = fingerprint_of(given);
        let by_key = || self.earlier_bundle(sent, &key, &fingerprint);
        if let Some(bundle) = by_key()? {
            return Ok(Made::Bundle(bundle));
        }
        // A denial is seen as requested after the key it was requested with
        // is there, so the same request looks for that once more.
        let or_earlier = |no: Problem| by_key()?.ok_or(no);
        let checked = match self.check_items(sent, given, items) {
            Ok(checked) => checked,
            Err(no) => return or_earlier(no).map(Made::Bundle),
        };
        let acting = Acting::read(given.get("client"), vouched, &on)?;
        self.is_room(checked.len())?;
        let mut wants: Vec<(String, i64)> = checked
            .iter()
            .map(|one| self.denial_claim(&one.bound))
            .collect();
        // In one order, so that two of the same denials do not each hold
        // what the other wants.
        wants.sort();
        if !key.is_empty() {
            wants.push((key.clone(), KEY_CLAIM_S));
        }
        let earlier = || {
            if let Some(bundle) = by_key()? {
                return Ok(Some(bundle));
            }
            for (i, one) in checked.iter().enumerate() {
                if let Err(no) = self.is_new(i, &one.bound) {
                    return or_earlier(no).map(Some);
                }
            }
            Ok(None)
        };
        let bundle = self.opening_once(&wants, earlier, || {
            let id = format!("{BUNDLE_PREFIX}{}", crate::oauth::random_id(24));
            let tasks: Vec<Json> = checked
                .iter()
                .enumerate()
                .map(|(i, one)| {
                    let mut back = Json::Null;
                    if let (0, Some(callback)) = (i, &callback) {
                        back = callback.clone();
                        back["bundle"] = json!(id);
                    }
                    let opening = Opening {
                        by: sent.opener(),
                        checked: one,
                        client: client_of(given),
                        acting: &acting,
                        callback: Json::Null,
                        key: "",
                        fingerprint: &fingerprint,
                        bundle: Some((&id, i, back)),
                    };
                    self.open(opening)
                })
                .collect();
            let of = Filed {
                tasks,
                checked: &checked,
                key: &key,
                fingerprint: &fingerprint,
            };
            Ok(self.file_bundle(sent, &id, of))
        })?;
        Ok(Made::Bundle(bundle))
    }

    // The bundle, the key it is found by, and last the denials it is made
    // of: who finds one of those requested finds the rest.
    fn file_bundle(&self, sent: &Sent<'_>, id: &str, of: Filed<'_>) -> Bundle {
        let Filed {
            tasks,
            checked,
            key,
            fingerprint,
        } = of;
        let now = self.now();
        let until = now
            + self.number("authzen.accessRequestLifetimeS")
            + self.number("authzen.accessRequestMaxApprovalS")
            + RETENTION_S;
        let ids: Vec<String> =
            tasks.iter().map(|one| text(&one["id"])).collect();
        let row = json!({ "id": id, "tasks": ids,
            "requester": sent.caller.name(), "base": sent.base,
            "createdAt": now, "until": until });
        self.stores().file(&By::Bundle.key(id), row.clone());
        if !key.is_empty() {
            let row = json!({ "task": id, "until": until,
                              "fingerprint": fingerprint });
            self.stores().file(key, row);
        }
        for (one, task) in checked.iter().zip(&ids) {
            let row = json!({ "task": task, "fingerprint": fingerprint });
            self.file_denial(&one.bound, row);
        }
        let detail = format!(
            "The bulk access request {id} was submitted with {} item(s): {}.",
            ids.len(),
            ids.join(", ")
        );
        self.audit("submitted", sent.caller.name(), detail, None);
        Bundle {
            row,
            tasks: tasks.into_iter().map(Some).collect(),
        }
    }

    fn earlier_bundle(
        &self,
        sent: &Sent<'_>,
        key: &str,
        fingerprint: &str,
    ) -> Result<Option<Bundle>, Problem> {
        let by_key = Some(key).filter(|key| !key.is_empty());
        let again = by_key.and_then(|key| self.stores().filed(key, self.now()));
        let Some(again) = again else {
            return Ok(None);
        };
        let bundle = self.bundle(&text(&again["task"])).filter(|one| {
            again["fingerprint"] == fingerprint
                && one.row["requester"] == sent.caller.name()
        });
        bundle.map(Some).ok_or_else(|| duplicate("Idempotency-Key"))
    }

    /// `bundleOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn bundle(&self, id: &str) -> Option<Bundle> {
        let key = By::Bundle.key(&js_slice(id, MAX_ID));
        let row = id.starts_with(BUNDLE_PREFIX).then_some(key);
        let row = row.and_then(|key| self.stores().filed(&key, self.now()))?;
        let tasks = texts(&row["tasks"]);
        Some(Bundle {
            tasks: tasks.iter().map(|one| self.task(one)).collect(),
            row,
        })
    }

    /// `bundleBody()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn bundle_body(&self, bundle: &Bundle, languages: &str) -> Json {
        let status = shown::aggregate_of(&bundle.tasks);
        let display = self.display_of(&status, languages);
        let body = shown::bundle_body(&bundle.row, &bundle.tasks, display);
        model::held("task-response", body, "a bulk access request")
    }
}

fn requested(i: usize) -> Problem {
    Problem::of(
        409,
        "duplicate_request",
        codes::STS_AUTHZEN_0076,
        format!("items[{i}]'s denial was already requested."),
    )
}

// What a second submission has to be the same as.
fn fingerprint_of(given: &Json) -> String {
    digest_of(&without_assertion(given))
}

fn digest_of(said: &Json) -> String {
    sts_gnap::store::digest(&canonical(said))
}

// The row a caller's Idempotency-Key is filed under, '' for none.
fn idempotency_key(sent: &Sent<'_>) -> String {
    match js_slice(sent.key, MAX_KEY) {
        none if none.is_empty() => String::new(),
        key => By::Key.key(&format!("{}\n{key}", sent.caller.name())),
    }
}
