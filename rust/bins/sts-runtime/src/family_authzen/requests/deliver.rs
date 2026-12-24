// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS TOLD THAT A TASK ENDED: the endpoint its request named, or that
//! its application subscribed; the bundle's; and the streams of the
//! application (Shared Signals).
//!
//! A CALLBACK IS SENT ONCE WHAT IT TELLS OF IS STORED, by a task of its own
//! that holds nothing while it waits for the endpoint: the row says a sender
//! has it, and until when. Several processes may see that one is due, so the
//! first attempt of each is claimed too, before the row that says so has
//! reached the others. That claim is spent and never given back: a sender
//! that stops half way leaves it to run out, and the job sends it then.

use hyper::Method;
use serde_json::{json, Value as Json};
use sts_authzen::access_request::deliveries::{Outcome, Sending, Settled};
use sts_authzen::access_request::shown;
use sts_authzen::access_request::{
    text, whole, CALLBACK_TYPE, PENDING, REQUESTS_PATH,
};
use sts_authzen::model;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::{realm, unit};
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;
use tokio::runtime::Handle;

use super::{warn, Requests, SERVICE};
use crate::outbound::{Ask, Effect, How, Unanswered};

const WHY: &str = "who is told of an access request is told once it is kept";
/// The scopes of the claims, which are Node's.
const STANDING: &str = "authzen.standing-callback";
const BUNDLE: &str = "authzen.bundle-callback";
const SIGNAL: &str = "authzen.access-request-signal";
/// How long an ended task's event is still due.
pub(super) const SIGNAL_WINDOW_S: i64 = 3_600;
const BEARER_S: i64 = 300;
const CLAIM_MIN_S: i64 = 120;

/// An access request that ended, as Shared Signals tells its application.
#[derive(Debug, Clone)]
pub(crate) struct Finished {
    pub application: String,
    pub task: String,
    pub status: String,
    pub status_endpoint: String,
    pub at_s: i64,
}

impl Requests {
    /// Tells everybody, once the operation that ended the task is kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn tell(&self, row: &Json) {
        let (me, one) = (self.clone(), realm::current());
        let (id, bundle) = (text(&row["id"]), text(&row["bundle"]));
        let runtime = Handle::current();
        unit::after_commit(move || {
            let _in = runtime.enter();
            let telling = async move {
                me.told_of_bundle(&bundle).await;
                me.signal(&id).await;
                me.told_of_task(&id).await;
            };
            drop(unit::background(WHY, realm::run(one, telling)));
        });
    }

    /// `notify()`: the callback of a task, where it is due.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) async fn told_of_task(&self, id: &str) -> bool {
        let Some(row) = self.stores().tasks.get(id) else {
            return false;
        };
        self.deliver(row, Sending::of_task).await
    }

    /// `notifyBundleOf()`: that of a bundle, which its first item carries.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) async fn told_of_bundle(&self, id: &str) -> bool {
        let first = self.bundle(id).and_then(|one| {
            let first = one.tasks.into_iter().next().flatten();
            first.filter(|row| row["bundleCallback"].is_object())
        });
        let Some(row) = first else {
            return false;
        };
        let sending = self.of_bundle(&row);
        self.deliver(row, |_| sending).await
    }

    /// The state of the bundle a task carries the callback of.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of_bundle(&self, row: &Json) -> Sending {
        let id = text(&row["bundleCallback"]["bundle"]);
        let state = self.bundle(&id);
        let state = state.map(|one| shown::aggregate_of(&one.tasks));
        Sending::of_bundle(&state.unwrap_or_default())
    }

    async fn deliver(
        &self,
        row: Json,
        of: impl FnOnce(&Json) -> Sending,
    ) -> bool {
        let (sending, tries) = (of(&row), self.tries());
        if !sending.is_due(&row, self.now()) {
            return false;
        }
        if sending.record(&row).is_none()
            && !self.is_first(&row, &sending).await
        {
            return false;
        }
        let id = text(&row["id"]);
        let now = self.now();
        let taken = self.stores().change(&id, |row| {
            sending.take(row, tries, now).then(|| row.clone())
        });
        let Some(row) = taken.flatten() else {
            return false;
        };
        let stored = self.shared.deps.persistence.settle_writes().await;
        let out = match stored {
            Ok(()) => self.send(&row, &sending).await,
            Err(why) => Outcome {
                may_return: true,
                why: format!("the task could not be stored: {why}"),
                ..Outcome::default()
            },
        };
        let now = self.now();
        let settled = self.stores().change(&id, |row| {
            (sending.settle(row, &out, tries, now), row.clone())
        });
        let Some((settled, row)) = settled else {
            return false;
        };
        self.say_sent(&row, &sending, &out, settled);
        out.ok
    }

    async fn is_first(&self, row: &Json, sending: &Sending) -> bool {
        let spec = sending.callback(row);
        let (scope, of, code) = if sending.bundle {
            (BUNDLE, &spec["bundle"], codes::STS_AUTHZEN_0162)
        } else {
            (STANDING, &row["id"], codes::STS_AUTHZEN_0170)
        };
        let ttl_s = whole(&spec["backoffS"]).max(CLAIM_MIN_S) * 2;
        let of = text(of);
        let value = format!("{of}#{}", sending.event);
        match self.claimed(scope, &value, ttl_s).await {
            Ok(is_won) => is_won,
            Err(why) => {
                warn(
                    code,
                    format_args!(
                        "the {} callback of the access request {of} could \
                         not be claimed ({why}); the job tries again.",
                        sending.event
                    ),
                );
                false
            }
        }
    }

    // Whether this is the one that claims it.
    async fn claimed(
        &self,
        scope: &str,
        value: &str,
        ttl_s: i64,
    ) -> Result<bool, String> {
        let claims = &self.shared.deps.claims;
        let ttl_ms = ttl_s as f64 * 1000.0;
        let here = realm::current_id();
        match claims.claim(scope, value, &here, ttl_ms).await {
            Ok(_) => Ok(true),
            Err(ClaimRefused::Held) => Ok(false),
            Err(ClaimRefused::Store(why)) => Err(why),
        }
    }

    // `sendCallback()`: the task as its requester would read it, under a
    // token this realm signs for that endpoint alone.
    async fn send(&self, row: &Json, sending: &Sending) -> Outcome {
        let not = |why: String| Outcome {
            why,
            ..Outcome::default()
        };
        let spec = sending.callback(row);
        let endpoint = text(&spec["endpoint"]);
        let (id, handle) = if sending.bundle {
            let id = text(&spec["bundle"]);
            let Some(held) = self.bundle(&id) else {
                return not("the bulk access request is gone".into());
            };
            let mut body = shown::bundle_body(&held.row, &held.tasks, None);
            (id, body["task"].take())
        } else {
            (
                text(&row["id"]),
                shown::handle_of(row, self.dress(row, None)),
            )
        };
        let mut payload = json!({ "task": handle });
        if let Some(state) = spec.get("state") {
            payload["state"] = state.clone();
        }
        let claims = json!({ "aud": endpoint, "sub": row["requester"],
            "jti": crate::oauth::random_id(18), "typ": CALLBACK_TYPE,
            "task_id": id, "status": sending.event });
        let signed = self.sign(claims, &text(&row["base"]), BEARER_S).await;
        let bearer = match signed {
            Ok(bearer) => bearer,
            Err(why) => {
                tracing::debug!("authzen: a callback was not signed: {why}");
                return not("the notification could not be signed".into());
            }
        };
        let payload = model::held(
            "callback-notification",
            payload,
            "an access request callback",
        );
        self.post(&endpoint, &bearer, payload.to_string()).await
    }

    async fn post(&self, url: &str, bearer: &str, body: String) -> Outcome {
        let deps = &self.shared.deps;
        let number = |key: &str| {
            u64::try_from(deps.settings.value_of(key).as_int()).unwrap_or(0)
        };
        let ask = Ask {
            family: &FEDERATION,
            effect: Effect::Changes,
            url,
            method: Method::POST,
            headers: vec![
                ("content-type", "application/json".to_string()),
                ("authorization", format!("Bearer {bearer}")),
            ],
            body: body.into_bytes(),
            agent: "federation",
            timeout: std::time::Duration::from_millis(number(
                "federation.outboundTimeoutMs",
            )),
            cap: usize::try_from(number("federation.maxResponseBytes"))
                .unwrap_or(usize::MAX),
            ca: Vec::new(),
            identity: None,
            exemption: Exemption::default(),
            signed_artifact: false,
        };
        // Boxed: what a dial awaits is large.
        match Box::pin(deps.trust.outbound.send(ask)).await {
            Ok(answer) => {
                let ok = (200..300).contains(&answer.status);
                let why = format!("it answered {}", answer.status);
                Outcome {
                    ok,
                    status: answer.status,
                    may_return: false,
                    why: if ok { String::new() } else { why },
                }
            }
            Err(no) => Outcome {
                may_return: may_return(&no),
                why: no.why,
                ..Outcome::default()
            },
        }
    }

    fn say_sent(
        &self,
        row: &Json,
        sending: &Sending,
        out: &Outcome,
        settled: Settled,
    ) {
        let (event, named) = (&sending.event, named(row, sending));
        let of = format!("The {event} callback for {named}");
        if settled == Settled::Delivered {
            let detail = format!("{of} was delivered ({}).", out.status);
            self.audit("callback", SERVICE, detail, None);
            return;
        }
        let code = codes::STS_AUTHZEN_0091;
        let detail = format!("{of} was not delivered: {}.", out.why);
        self.audit("callback", SERVICE, detail, Some(code));
        warn(
            code,
            format_args!(
                "the callback for the access request {named} was not \
                 delivered: {}",
                out.why
            ),
        );
        if let Settled::GivenUp { tried, most } = settled {
            let why = "will not be tried again";
            self.say_given_up(row, sending, (tried, most), why);
        }
    }

    // `giveUp()`, once the row says so.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn say_given_up(
        &self,
        row: &Json,
        sending: &Sending,
        (tried, most): (usize, i64),
        why: &str,
    ) {
        let code: ErrorCode = codes::STS_AUTHZEN_0135;
        let named = named(row, sending);
        let detail = format!(
            "The {} callback for {named} {why} ({tried} of {most}). The task \
             status is unchanged.",
            sending.event
        );
        self.audit("callback", SERVICE, detail, Some(code));
        warn(
            code,
            format_args!("the callback for the access request {named} {why}."),
        );
    }

    /// `signal()`: the event of an ended task, to the streams its
    /// application has, once.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) async fn signal(&self, id: &str) {
        let Some(row) = self.stores().tasks.get(id) else {
            return;
        };
        if !self.on().signals || !is_unsaid(&row) {
            return;
        }
        let registered = self.registered(&text(&row["requester"]));
        let Some(to) = registered.filter(|one| one.is_application) else {
            return;
        };
        let status = text(&row["status"]);
        let left = whole(&row["keepUntil"]) - self.now();
        let value = format!("{id}#{status}");
        let won = self
            .claimed(SIGNAL, &value, left.max(SIGNAL_WINDOW_S))
            .await;
        let is_won = match won {
            Ok(is_won) => is_won,
            Err(why) => {
                warn(
                    codes::STS_AUTHZEN_0171,
                    format_args!(
                        "the Shared Signals event of the access request \
                         {id} ({status}) could not be claimed ({why}); the \
                         job tries again."
                    ),
                );
                return;
            }
        };
        // What another told is noted as well: it is not asked again.
        self.stores().change(id, |row| {
            if !row["signalled"].is_object() {
                row["signalled"] = json!({});
            }
            row["signalled"][status.as_str()] = json!(true);
        });
        let Some(ssf) = self.shared.signals().filter(|_| is_won) else {
            return;
        };
        let base = text(&row["base"]);
        ssf.access_request_finished(Finished {
            application: to.name,
            task: id.to_string(),
            status,
            status_endpoint: format!("{base}{REQUESTS_PATH}/{id}"),
            at_s: whole(&row["finishedAt"]),
        })
        .await;
    }
}

/// Whether the event of a task's end was not told yet.
// Hot path (every task of the job's sweep): no span.
pub(super) fn is_unsaid(row: &Json) -> bool {
    let status = text(&row["status"]);
    status != PENDING
        && !status.is_empty()
        && row["signalled"][status.as_str()] != json!(true)
}

fn named(row: &Json, sending: &Sending) -> String {
    if sending.bundle {
        let bundle = text(&row["bundleCallback"]["bundle"]);
        return format!("the bulk access request {bundle}");
    }
    text(&row["id"])
}

// `deliveryRetryable()`: whether nothing but the way there failed.
fn may_return(no: &Unanswered) -> bool {
    no.unresolved || matches!(no.how, How::Network | How::TimedOut | How::Peer)
}
