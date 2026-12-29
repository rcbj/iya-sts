// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS TRANSMITTER SENDS (`ssf/ssf.ts`): an event put on a stream, a
//! change of a stream's status announced, and the push of an event over RFC
//! 8935 with everything its answer does to the stream.
//!
//! **THE PUSH ITSELF IS A PORT** ([`Outbound`]), filled with the runtime's
//! one door out (`dial.rs`). The turns, the retries and the settling are
//! here.
//!
//! **NOTHING IS PUSHED BEFORE WHAT IT TELLS OF IS KEPT.** Inside a unit of
//! work the push starts once that is committed, and never where it is not;
//! outside one it waits for the writes before it. So an operation that
//! raised an event answers before the event is delivered. Only an event sent
//! by hand is waited for ([`Here::came_of`]): what became of it is what was
//! asked, and nothing is held while the receiver takes its time.
//!
//! What a push came to is written as nobody's, as Node writes it: it is true
//! whatever becomes of the operation that raised the event.
//!
//! Everything but the push runs on the blocking pool, where a signature is
//! waited for.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit;
use sts_ssf::owner::{self, Receiver};
use sts_ssf::ports::World;
use sts_ssf::push::{self, Answer, PushGate, PushRequest, PushResult, Turn};
use sts_ssf::register;
use sts_ssf::risc::Risc;
use sts_ssf::streams::{self, StreamRefusal, StreamStore as _};
use sts_ssf::transmit::{
    self, BuiltSet, Changed, Desk, Event, NewStatus, Placed, Prepared, Probe,
    PushJob, Sent, Settled, TransmitRefusal,
};
use tokio::runtime::Handle;
use tokio::sync::{oneshot, Notify};

use super::here::Here;
use super::stores::Object;
use crate::let_go::while_nothing_is_held;

/// One request out of this service.
pub(super) trait Outbound: Send + Sync {
    /// The answer, whatever became of it. The implementation is what checks
    /// the address, the certificate and the size, as `request` says.
    fn send<'a>(&'a self, request: &'a PushRequest) -> BoxFuture<'a, Answer>;
}

/// Why a push is no part of the operation that raised it.
const OF_ITSELF: &str = "what a push came to is true whatever becomes of \
                         the operation that raised it";

/// This process's pushes.
pub(super) struct Pushes {
    door: Arc<dyn Outbound>,
    gate: PushGate,
    waiting: Mutex<HashMap<u64, oneshot::Sender<()>>>,
    /// Tasks that push, from their start to what they came to.
    begun: AtomicUsize,
    /// The same, by the realm they are of: what a realm's removal waits for.
    // realm: only while something of it is on its way.
    of_realm: Mutex<HashMap<String, usize>>,
    ended: Notify,
}

/// One such task, however it ends.
struct Begun(Arc<Pushes>, String);

impl Begun {
    fn of(pushes: &Arc<Pushes>) -> Begun {
        pushes.begun.fetch_add(1, Ordering::AcqRel);
        let realm = realm::current_id();
        let mut all = pushes
            .of_realm
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *all.entry(realm.clone()).or_default() += 1;
        drop(all);
        Begun(pushes.clone(), realm)
    }
}

impl Drop for Begun {
    fn drop(&mut self) {
        self.0.begun.fetch_sub(1, Ordering::AcqRel);
        let mut all = self
            .0
            .of_realm
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(left) = all.get_mut(&self.1) {
            *left -= 1;
            if *left == 0 {
                all.remove(&self.1);
            }
        }
        drop(all);
        self.0.ended.notify_waiters();
    }
}

impl Pushes {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn through(door: Arc<dyn Outbound>) -> Pushes {
        Pushes {
            door,
            gate: PushGate::default(),
            waiting: Mutex::default(),
            begun: AtomicUsize::new(0),
            of_realm: Mutex::default(),
            ended: Notify::new(),
        }
    }

    /// `pushGateState()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn state(&self, world: World<'_>) -> Json {
        let (active, waiting) = self.gate.state();
        let (concurrency, backlog) = PushGate::limits(world);
        json!({ "active": active, "waiting": waiting,
                "concurrency": concurrency, "backlog": backlog })
    }

    /// Until nothing of a realm is being told, or pushed, or waits to be.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn idle_in(&self, realm: &str) {
        self.until(|| {
            let all =
                self.of_realm.lock().unwrap_or_else(PoisonError::into_inner);
            !all.contains_key(realm)
        })
        .await;
    }

    async fn until(&self, idle: impl Fn() -> bool) {
        loop {
            // Asked for before the look, so an end between the two is heard.
            let mut ended = std::pin::pin!(self.ended.notified());
            ended.as_mut().enable();
            if idle() {
                return;
            }
            ended.await;
        }
    }

    // The ticket is taken and its bell hung under one lock, so a turn that
    // comes at once finds the bell.
    fn ask(
        &self,
        here: &Here,
        url: &str,
    ) -> Result<Option<oneshot::Receiver<()>>, usize> {
        let mut bells =
            self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        match self.gate.ask(here.world(), url) {
            Turn::Go => Ok(None),
            Turn::Full { waiting } => Err(waiting),
            Turn::Wait(ticket) => {
                let (bell, rung) = oneshot::channel();
                bells.insert(ticket, bell);
                Ok(Some(rung))
            }
        }
    }

    fn done(&self, here: &Here) {
        let mut bells =
            self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        for ticket in self.gate.done(here.world()) {
            let rung = bells.remove(&ticket).map(|bell| bell.send(()));
            if rung != Some(Ok(())) {
                tracing::warn!("ssf: a push that was next was not there.");
            }
        }
    }
}

/// Runs `work` with a unit of work around it, where there is one. `None`
/// where it was not run.
// A hot path, so it carries no span.
pub(super) fn in_unit<T>(
    around: Option<unit::Around>,
    work: impl FnOnce() -> T,
) -> Option<T> {
    let Some(around) = around else {
        return Some(work());
    };
    let (mut work, mut out) = (Some(work), None);
    around(&mut || out = work.take().map(|work| work()));
    out
}

// A retry delay inside one operation, and so not a job.
async fn before_the_next_try(wait_ms: f64) {
    tokio::time::sleep(Duration::from_millis(wait_ms as u64)).await;
}

fn not_stored() -> TransmitRefusal {
    TransmitRefusal {
        code: codes::STS_SSF_0168,
        why: "The event was not pushed: what was written before it could not \
              be stored just now. Try again."
            .to_string(),
        built: None,
    }
}

fn not_changed(why: String) -> StreamRefusal {
    StreamRefusal {
        code: codes::STS_SSF_0168,
        errors: vec![format!("The stream was not changed: {why}.")],
    }
}

// The report of an event that was not put on a stream.
fn refused(no: &TransmitRefusal) -> Json {
    let mut out = json!({ "ok": false, "delivered": false, "jti": "" });
    if let Some(set) = &no.built {
        out["jti"] = json!(set.claims.get("jti"));
        out["token"] = json!(set.token);
        out["claims"] = json!(set.claims);
    }
    out["why"] = json!(no.why);
    out
}

// A `TransmitReport`. An event to be pushed is answered as Node answers one
// whose push waits for the operation, but for its `deferred`, which the
// management API's model of a report does not have.
fn report(placed: &Placed, set: &BuiltSet) -> Json {
    let mut out = json!({ "ok": true, "delivered": false,
                          "jti": set.claims.get("jti") });
    if !set.token.is_empty() {
        out["token"] = json!(set.token);
    }
    out["claims"] = json!(set.claims);
    let why = match placed {
        Placed::Queued => {
            "Queued. This is a poll stream, so nothing is sent until the \
             receiver asks at /ssf/poll."
                .to_string()
        }
        Placed::Held { status } => {
            out["held"] = json!(true);
            format!(
                "Held. This push stream is {status}, so the event is kept \
                 and pushed when the stream is enabled again."
            )
        }
        Placed::DeadLettered => {
            out["ok"] = json!(false);
            out["deadLettered"] = json!(true);
            "This stream is DEAD — its pushes all failed for \
             ssf.deadStreamTimeoutS — so the event was put on its \
             dead-letter queue and not pushed. Revive it on /admin/ssf or \
             with POST /admin-api/ssf/revive."
                .to_string()
        }
        Placed::Push(_) => {
            "Queued, and pushed once the operation that raised it has \
             committed."
                .to_string()
        }
    };
    out["why"] = json!(why);
    out
}

// The report of a push that has been made (`pushEntry()`).
fn made(mut out: Json, result: &PushResult) -> Json {
    out["ok"] = json!(result.ok);
    out["delivered"] = json!(result.ok);
    if !result.ok {
        out["deadLettered"] = json!(true);
        out["err"] = json!(result.err);
    }
    out["status"] = json!(result.status);
    out["why"] = json!(result.why);
    out
}

/// A push that is on its way: what it came to, once it has and its stream
/// is settled. Nothing where it was not made.
pub(super) struct UnderWay(oneshot::Receiver<Option<PushResult>>);

/// What is said of an event as long as its push is on its way, and the push.
#[must_use = "a report is said by Here::came_of"]
pub(super) struct Reported {
    report: Json,
    push: Option<UnderWay>,
}

/// The slot of one push, given back however the push ends.
struct Slot<'a>(&'a Here);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.pushes.done(self.0);
    }
}

impl Here {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn owner_of(&self, record: &Object) -> Result<Receiver, String> {
        owner::receiver_of(self, record).map_err(|e| e.to_string())
    }

    // A hot path, so it carries no span.
    pub fn stream(&self, id: &str) -> Option<Object> {
        self.stores.streams.get(id).map(super::stores::object)
    }

    /// `transmit()`: the event built, signed and queued, the registers told,
    /// and the push of it under way.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn transmit(
        &self,
        runtime: &Handle,
        record: &Object,
        event: &Event,
    ) -> Result<Sent, TransmitRefusal> {
        let done = self.put(runtime, record, event)?;
        drop(self.pushing(runtime, Some(&done.placed), None));
        Ok(done)
    }

    /// The same, for [`Here::came_of`] to say what became of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn transmit_reported(
        &self,
        runtime: &Handle,
        record: &Object,
        event: &Event,
    ) -> Reported {
        match self.put(runtime, record, event) {
            Ok(done) => Reported {
                report: report(&done.placed, &done.set),
                push: self.pushing(runtime, Some(&done.placed), None),
            },
            Err(no) => Reported {
                report: refused(&no),
                push: None,
            },
        }
    }

    /// `now: true`, `writeScope.outside('ssf.push')`: waits for the pushes
    /// of what was sent by hand, and says what became of each. What the
    /// operation wrote is committed first, and neither the registers nor a
    /// unit of work is held meanwhile, so what was read before is old.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn came_of(&self, runtime: &Handle, all: Vec<Reported>) -> Vec<Json> {
        if all.iter().all(|one| one.push.is_none()) {
            return all.into_iter().map(|one| one.report).collect();
        }
        let (reports, pushes): (Vec<Json>, Vec<_>) =
            all.into_iter().map(|one| (one.report, one.push)).unzip();
        let wait = || {
            runtime.block_on(async {
                let mut came = Vec::new();
                for push in pushes {
                    came.push(match push {
                        // A sender that is gone sent nothing.
                        Some(UnderWay(push)) => Some(push.await.ok().flatten()),
                        None => None,
                    });
                }
                came
            })
        };
        let came = while_nothing_is_held(runtime, wait);
        self.shared.door.refresh();
        match came {
            Ok(came) => reports
                .into_iter()
                .zip(came)
                .map(|(report, came)| match came {
                    None => report,
                    Some(Some(result)) => made(report, &result),
                    Some(None) => refused(&not_stored()),
                })
                .collect(),
            Err(no) => {
                tracing::warn!(
                    "{}ssf: a Security Event Token was not pushed, because \
                     what was written before it could not be committed: {no}",
                    tag(codes::STS_SSF_0168)
                );
                reports.iter().map(|_| refused(&not_stored())).collect()
            }
        }
    }

    // The push an event is owed, begun once the event is kept, and then, one
    // after another, those of what its stream held (`drainHeld()`).
    fn pushing(
        &self,
        runtime: &Handle,
        placed: Option<&Placed>,
        held: Option<(Receiver, String)>,
    ) -> Option<UnderWay> {
        let job = match placed {
            Some(Placed::Push(job)) => Some(job.as_ref().clone()),
            _ => None,
        };
        if job.is_none() && held.is_none() {
            return None;
        }
        let kept = unit::inside();
        let (tell, told) = oneshot::channel();
        self.after(runtime, OF_ITSELF, move |me| async move {
            let result = match job {
                Some(job) => me.push_one(job, kept).await,
                None => None,
            };
            if let Some((owner, id)) = held {
                me.drain(&owner, &id, kept).await;
            }
            // Most are waited for by nobody.
            drop(tell.send(result));
        });
        Some(UnderWay(told))
    }

    /// Starts a task for what this operation raised once the operation is
    /// kept, in this realm; what the task writes is nobody's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn after<F>(
        &self,
        runtime: &Handle,
        why: &'static str,
        work: impl FnOnce(Here) -> F + Send + 'static,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        let (me, runtime) = (self.clone(), runtime.clone());
        unit::after_commit(move || {
            let begun = Begun::of(&me.pushes);
            // This may be a thread of the blocking pool.
            let _in = runtime.enter();
            let one = realm::current();
            let task = realm::run(one, async move {
                work(me).await;
                drop(begun);
            });
            drop(unit::background(why, task));
        });
    }

    // The event built, signed and queued, and the registers told.
    fn put(
        &self,
        runtime: &Handle,
        record: &Object,
        event: &Event,
    ) -> Result<Sent, TransmitRefusal> {
        let issuer = self.issuer(None);
        let desk = Desk {
            world: self.world(),
            reach: self,
            receivers: self,
            store: self.stores.as_ref(),
            signer: self,
            issuer: &issuer,
        };
        let done = runtime
            .block_on(transmit::transmit(&desk, record, event))
            .unwrap_or_else(|e| {
            tracing::warn!(
                "{}ssf: a Security Event Token was not sent: {e}",
                tag(codes::STS_SSF_0168)
            );
            Err(not_stored())
        })?;
        if done.placed != Placed::DeadLettered {
            self.note_sent(record, &done, event);
        }
        Ok(done)
    }

    // `caep.noteTransmitted()` and `risc.noteTransmitted()`: each answers
    // nothing for an event of the other's.
    fn note_sent(&self, record: &Object, sent: &Sent, event: &Event) {
        let id = record["stream_id"].as_str().unwrap_or("");
        let claims = json!(sent.set.claims);
        let world = self.world();
        let session = sts_ssf::caep::session_id_of(&claims["sub_id"]);
        if !session.is_empty() {
            self.stores.caep_row(world, session, &mut |rows| {
                let said =
                    sts_ssf::caep::note_transmitted(world, rows, id, &claims);
                tracing::debug!(told = said.is_some(), "caep: noted");
            });
        }
        if !event.uri.starts_with(sts_ssf::events::RISC_PREFIX) {
            return;
        }
        let told = register::change(&self.stores.risc(), |rows| {
            Risc::new(world, rows).note_transmitted(id, &claims, &event.payload)
        });
        if let Err(e) = told {
            tracing::warn!(
                "{}ssf: a register was not told of an event: {e}",
                tag(codes::STS_SSF_0056)
            );
        }
    }

    /// `changeStatus()`: the change and its announcement, and what the
    /// stream held pushed where it is enabled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn change_status(
        &self,
        runtime: &Handle,
        record: &Object,
        to: NewStatus<'_>,
    ) -> Result<Changed, StreamRefusal> {
        let (changed, _) = self.change_to(runtime, record, to)?;
        drop(self.announcing(runtime, &changed)?);
        Ok(changed)
    }

    /// The same, with the announcement's report for [`Here::came_of`],
    /// `null` where there was none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn change_status_reported(
        &self,
        runtime: &Handle,
        record: &Object,
        to: NewStatus<'_>,
    ) -> Result<(Changed, Reported), StreamRefusal> {
        let (changed, set) = self.change_to(runtime, record, to)?;
        let report = match (&changed.announced, &set) {
            (Some(Ok(placed)), Some(set)) => report(placed, set),
            (Some(Err(no)), _) => refused(no),
            _ => Json::Null,
        };
        let push = self.announcing(runtime, &changed)?;
        Ok((changed, Reported { report, push }))
    }

    // The receiver is told of the change before it is sent what was held.
    fn announcing(
        &self,
        runtime: &Handle,
        changed: &Changed,
    ) -> Result<Option<UnderWay>, StreamRefusal> {
        let held = if changed.drain {
            let id = changed.record["stream_id"].as_str().unwrap_or("");
            let owner = self.owner_of(&changed.record).map_err(not_changed)?;
            Some((owner, id.to_string()))
        } else {
            None
        };
        let placed = changed.announced.as_ref().and_then(|of| of.as_ref().ok());
        Ok(self.pushing(runtime, placed, held))
    }

    // The change, its announcement placed and nothing pushed yet.
    fn change_to(
        &self,
        runtime: &Handle,
        record: &Object,
        to: NewStatus<'_>,
    ) -> Result<(Changed, Option<BuiltSet>), StreamRefusal> {
        let id = record["stream_id"].as_str().unwrap_or("").to_string();
        let owner = self.owner_of(record).map_err(not_changed)?;
        let world = self.world();
        let mut refused = None;
        let mut told: Option<(Prepared, String)> = None;
        let known = sts_ssf::events::statuses().contains(&to.status);
        let event = if known {
            transmit::announcement(world, record, to.status, to.reason)
        } else {
            None
        };
        if let Some(event) = &event {
            let ready = transmit::prepare(
                world,
                self,
                &owner,
                &self.issuer(None),
                record,
                event,
            )
            .map_err(|e| not_changed(e.to_string()))?;
            let signed = ready.and_then(|ready| {
                let token =
                    runtime.block_on(transmit::sign(world, self, &ready))?;
                Ok((ready, token))
            });
            match signed {
                Ok(both) => told = Some(both),
                Err(no) => refused = Some(no),
            }
        }
        let mut changed = streams::change(self.stores.as_ref(), &id, |unit| {
            transmit::change_status(
                world,
                self,
                &owner,
                unit,
                &id,
                to,
                told.as_ref().map(|(r, t)| (r, t.as_str())),
            )
        })
        .map_err(|e| not_changed(e.to_string()))??;
        if let Some(no) = refused {
            changed.announced = Some(Err(no));
        }
        match &changed.announced {
            Some(Ok(placed)) => {
                if *placed != Placed::DeadLettered {
                    self.audit_announcement(&id, told.as_ref());
                }
            }
            Some(Err(no)) => self.audit(json!({
                "action": "protocol.failure",
                "errorCode": no.code.as_str(),
                "outcome": "refused",
                "target": id,
                "summary": format!(
                    "A stream-updated was not transmitted on {id}"
                ),
                "detail": { "type": event.as_ref().map(|e| &e.uri),
                            "why": no.why },
            })),
            None => {}
        }
        let set = told.map(|(ready, token)| BuiltSet {
            claims: ready.claims,
            token,
        });
        Ok((changed, set))
    }

    fn audit_announcement(&self, id: &str, told: Option<&(Prepared, String)>) {
        let Some((ready, _)) = told else {
            return;
        };
        self.audit(json!({
            "action": "ssf.event.transmit",
            "outcome": "success",
            "target": id,
            "summary": format!("Queued stream-updated on {id}"),
            "detail": { "jti": ready.claims.get("jti"),
                        "type": ready.uri, "subject": "" },
        }));
    }

    // `drainHeld()`: what an enabled push stream held is pushed in its
    // order, one after another.
    async fn drain(&self, owner: &Receiver, id: &str, mut kept: bool) {
        loop {
            let (here, owner, id) =
                (self.clone(), owner.clone(), id.to_string());
            let next = self
                .apart(move |_| {
                    streams::change(here.stores.as_ref(), &id, |unit| {
                        transmit::next_held(here.world(), &owner, unit)
                    })
                })
                .await;
            match next {
                Some(Ok(Some(job))) => {
                    if self.push_one(job, kept).await.is_none() {
                        return;
                    }
                    kept = false;
                }
                Some(Err(e)) => {
                    tracing::warn!(
                        "{}ssf: a held event was not read: {e}",
                        tag(codes::STS_SSF_0168)
                    );
                    return;
                }
                Some(Ok(None)) | None => return,
            }
        }
    }

    /// Runs `work` on the blocking pool, in the realm and the unit of work
    /// this is called in. `None` where it did not run to its end, which is
    /// logged.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn apart<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Handle) -> T + Send + 'static,
    ) -> Option<T> {
        let (one, runtime) = (realm::current(), Handle::current());
        let pool = &self.shared.deps.threads.blocking;
        let around = unit::carried();
        let done = pool.run(move || {
            realm::run_sync(one, || in_unit(around, || work(&runtime)))
        });
        done.await
            .inspect_err(|e| {
                tracing::error!(
                    "{}ssf: work on a stream stopped: {e}",
                    tag(codes::STS_SSF_0056)
                );
            })
            .ok()
            .flatten()
    }

    // `pushEntry()`: one event POSTed, and its stream settled. `None` where
    // it was not made, or not settled. `kept` says that a unit of work has
    // committed the event.
    async fn push_one(&self, job: PushJob, kept: bool) -> Option<PushResult> {
        // What was written before the push is stored first (STS-SSF-0168):
        // the event stays queued where it could not be.
        if !kept {
            let stored = self.shared.deps.persistence.settle_writes().await;
            if let Err(e) = stored {
                tracing::warn!(
                    "{}ssf: a Security Event Token was not pushed, because \
                     what was written before it could not be committed ({e}).",
                    tag(codes::STS_SSF_0168)
                );
                return None;
            }
        }
        let result = self.deliver(&job).await;
        let me = self.clone();
        self.apart(move |runtime| {
            me.settle(runtime, &job, &result);
            result
        })
        .await
    }

    // The request, its turn and its retries.
    async fn deliver(&self, job: &PushJob) -> PushResult {
        let request = match push::request(self.endpoints(), job) {
            Ok(request) => request,
            Err(no) => return no,
        };
        match self.pushes.ask(self, &job.endpoint_url) {
            Err(waiting) => return PushGate::full(self.world(), waiting),
            Ok(None) => {}
            Ok(Some(turn)) => {
                if turn.await.is_err() {
                    tracing::warn!("ssf: a push lost its turn and goes now.");
                }
            }
        }
        let _slot = Slot(self);
        let mut made = 0;
        loop {
            let answer = self.pushes.door.send(&request).await;
            let result = push::judge(&request, &answer);
            made += 1;
            let Some(wait) = push::retry_after_ms(&job.options, made, &result)
            else {
                return result;
            };
            before_the_next_try(wait).await;
        }
    }

    fn settle(&self, runtime: &Handle, job: &PushJob, result: &PushResult) {
        let Some(record) = self.stream(&job.stream_id) else {
            return;
        };
        let settled = self.owner_of(&record).and_then(|owner| {
            streams::change(self.stores.as_ref(), &job.stream_id, |unit| {
                transmit::settle(self.world(), &owner, unit, job, result)
            })
            .map_err(|e| e.to_string())
        });
        let settled = match settled {
            Ok(settled) => settled,
            Err(e) => {
                tracing::warn!(
                    "{}ssf: a push was not recorded: {e}",
                    tag(codes::STS_SSF_0168)
                );
                return;
            }
        };
        self.health(runtime, &job.stream_id, settled);
    }

    // `streamDeclaredDead()` and `streamRevived()`.
    fn health(&self, runtime: &Handle, id: &str, settled: Settled) {
        if let Some(moved) = settled.declared_dead {
            if self.once(runtime, "dead", id) {
                self.now_dead(runtime, id, moved);
            }
        }
        if settled.revived {
            self.now_alive(runtime, id, "a push was delivered");
        }
    }

    fn now_dead(&self, runtime: &Handle, id: &str, moved: usize) {
        let Some(record) = self.stream(id) else {
            return;
        };
        let world = self.world();
        transmit::declared_dead(world, &realm::current_id(), &record, moved);
        if let Some(reason) = transmit::pause_for_health(world, &record) {
            self.for_health(runtime, &record, "paused", &reason);
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn now_alive(&self, runtime: &Handle, id: &str, how: &str) {
        if !self.once(runtime, "revived", id) {
            return;
        }
        let Some(record) = self.stream(id) else {
            return;
        };
        if let Some(reason) = transmit::revived(self.world(), &record, how) {
            self.for_health(runtime, &record, "enabled", &reason);
        }
    }

    fn for_health(
        &self,
        runtime: &Handle,
        record: &Object,
        status: &str,
        reason: &str,
    ) {
        let to = NewStatus {
            status,
            reason,
            for_health: true,
        };
        if let Err(no) = self.change_status(runtime, record, to) {
            tracing::debug!("ssf: not {status}: {}", no.errors.join(" "));
        }
    }

    // `transitionOnce()`: whether this process is the one that says it.
    fn once(&self, runtime: &Handle, kind: &str, id: &str) -> bool {
        let scope = format!("ssf.stream-{kind}");
        let timeout = self.number("ssf.deadStreamTimeoutS");
        let ttl = if timeout > 0 {
            (timeout as f64 * 500.0).max(5000.0)
        } else {
            150_000.0
        };
        let here = realm::current_id();
        let claims = &self.shared.deps.claims;
        match runtime.block_on(claims.claim(&scope, id, &here, ttl)) {
            Ok(_) => true,
            Err(ClaimRefused::Held) => false,
            Err(ClaimRefused::Store(why)) => {
                tracing::warn!(
                    "{}ssf: whether another process already reported stream \
                     {id} as {kind} could not be asked ({why}); it is \
                     reported here and may be reported twice.",
                    tag(codes::STS_SSF_0098)
                );
                true
            }
        }
    }

    /// `probeDeadStream()`: one push at a dead stream that is due.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn probe(&self, runtime: &Handle, record: &Object) {
        let id = record["stream_id"].as_str().unwrap_or("").to_string();
        let world = self.world();
        let asked = self.owner_of(record).and_then(|owner| {
            streams::change(self.stores.as_ref(), &id, |unit| {
                transmit::probe(world, &owner, unit)
            })
            .map_err(|e| e.to_string())
        });
        let mut job = match asked {
            Ok(Probe::Push(job)) => *job,
            Ok(Probe::NotDue) => return,
            Ok(Probe::HalfOpen) => {
                tracing::info!(
                    "ssf: stream {id} in the \"{}\" realm is dead with \
                     nothing left to probe with; its next SET will be pushed \
                     as the probe.",
                    realm::current_id()
                );
                return;
            }
            Err(e) => {
                tracing::warn!("{}ssf: {e}", tag(codes::STS_SSF_0097));
                return;
            }
        };
        if job.entry.token.is_empty() {
            // A letter of a dead stream was never signed.
            let signed = runtime.block_on(sts_ssf::set::sign_set(
                world,
                self,
                &job.entry.claims,
                None,
            ));
            match signed {
                Ok(token) => job.entry.token = token,
                Err(e) => {
                    tracing::warn!("{}ssf: {e}", tag(codes::STS_SSF_0031));
                    return;
                }
            }
        }
        let result = runtime.block_on(self.deliver(&job));
        let jti = job.entry.jti.clone();
        let back = streams::change(self.stores.as_ref(), &id, |unit| {
            transmit::settle_probe(world, unit, &jti, &result)
        });
        match back {
            Ok(true) => {
                let how = format!(
                    "a probe push of the dead letter {jti} was delivered"
                );
                self.now_alive(runtime, &id, &how);
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!("{}ssf: {e}", tag(codes::STS_SSF_0097));
            }
        }
    }

    /// `removeStream()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn remove_stream(&self, id: &str) -> Result<(), String> {
        self.stores
            .change(id, &mut |unit| unit.record = None)
            .map_err(|e| e.to_string())
    }
}
