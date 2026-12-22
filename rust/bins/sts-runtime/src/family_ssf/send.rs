// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS TRANSMITTER SENDS (`ssf/ssf.ts`): an event put on a stream, a
//! change of a stream's status announced, and the push of an event over RFC
//! 8935 with everything its answer does to the stream.
//!
//! **THE PUSH ITSELF IS A PORT** ([`Outbound`]). This runtime has no door
//! out yet, so [`NoDoor`] refuses every request before a socket is opened
//! and the event becomes a dead letter that says so. The door replaces that
//! one value; the turns, the retries and the settling are here already.
//!
//! Everything but the push runs on the blocking pool, where a signature is
//! waited for. A push is a task of its own, and starts once what was
//! written before it is stored: a receiver is never told of something that
//! was then not kept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_ssf::owner::{self, Receiver};
use sts_ssf::push::{self, Answer, PushGate, PushRequest, PushResult, Turn};
use sts_ssf::register;
use sts_ssf::risc::Risc;
use sts_ssf::streams::{self, StreamRefusal, StreamStore as _};
use sts_ssf::transmit::{
    self, Changed, Desk, Event, NewStatus, Placed, Prepared, Probe, PushJob,
    Sent, Settled, TransmitRefusal,
};
use tokio::runtime::Handle;
use tokio::sync::{oneshot, Notify};

use super::here::Here;
use super::stores::Object;

/// One request out of this service.
pub(super) trait Outbound: Send + Sync {
    /// The answer, whatever became of it. The implementation is what checks
    /// the address, the certificate and the size, as `request` says.
    fn send<'a>(&'a self, request: &'a PushRequest) -> BoxFuture<'a, Answer>;
}

/// No door out: nothing is resolved, dialled or sent.
pub(super) struct NoDoor;

impl Outbound for NoDoor {
    fn send<'a>(&'a self, _: &'a PushRequest) -> BoxFuture<'a, Answer> {
        Box::pin(async {
            Answer::AddressRefused {
                why: "this runtime makes no outbound request yet".to_string(),
            }
        })
    }
}

/// This process's pushes.
pub(super) struct Pushes {
    door: Arc<dyn Outbound>,
    gate: PushGate,
    waiting: Mutex<HashMap<u64, oneshot::Sender<()>>>,
    ended: Notify,
}

impl Pushes {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn through(door: Arc<dyn Outbound>) -> Pushes {
        Pushes {
            door,
            gate: PushGate::default(),
            waiting: Mutex::default(),
            ended: Notify::new(),
        }
    }

    /// Until nothing is being pushed or waits to be.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn idle(&self) {
        loop {
            // Asked for before the look, so an end between the two is heard.
            let ended = self.ended.notified();
            if self.gate.state() == (0, 0) {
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
        self.ended.notify_waiters();
    }
}

// A retry delay inside one operation, and so not a job.
async fn before_the_next_try(wait_ms: f64) {
    tokio::time::sleep(Duration::from_millis(wait_ms as u64)).await;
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
            Err(TransmitRefusal {
                code: codes::STS_SSF_0168,
                why: "The event was not pushed: what was written before \
                          it could not be stored just now. Try again."
                    .to_string(),
            })
        })?;
        if done.placed != Placed::DeadLettered {
            self.note_sent(record, &done, event);
        }
        if let Placed::Push(job) = &done.placed {
            self.push(runtime, job.as_ref().clone());
        }
        Ok(done)
    }

    // `caep.noteTransmitted()` and `risc.noteTransmitted()`: each answers
    // nothing for an event of the other's.
    fn note_sent(&self, record: &Object, sent: &Sent, event: &Event) {
        let id = record["stream_id"].as_str().unwrap_or("");
        let claims = json!(sent.claims);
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
        let id = record["stream_id"].as_str().unwrap_or("").to_string();
        let broken = |why: String| StreamRefusal {
            code: codes::STS_SSF_0168,
            errors: vec![format!("The stream was not changed: {why}.")],
        };
        let owner = self.owner_of(record).map_err(broken)?;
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
            .map_err(|e| broken(e.to_string()))?;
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
        .map_err(|e| broken(e.to_string()))??;
        if let Some(no) = refused {
            changed.announced = Some(Err(no));
        }
        match &changed.announced {
            Some(Ok(placed)) => {
                if *placed != Placed::DeadLettered {
                    self.audit_announcement(&id, told.as_ref());
                }
                if let Placed::Push(job) = placed {
                    self.push(runtime, job.as_ref().clone());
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
        if changed.drain {
            self.drain(runtime, &owner, &id);
        }
        Ok(changed)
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
    fn drain(&self, runtime: &Handle, owner: &Receiver, id: &str) {
        let (me, owner, id) = (self.clone(), owner.clone(), id.to_string());
        let one = realm::current();
        runtime.spawn(realm::run(one, async move {
            loop {
                let next = {
                    let (here, owner, id) =
                        (me.clone(), owner.clone(), id.clone());
                    me.apart(move |_| {
                        streams::change(here.stores.as_ref(), &id, |unit| {
                            transmit::next_held(here.world(), &owner, unit)
                        })
                    })
                    .await
                };
                match next {
                    Some(Ok(Some(job))) => me.push_one(job).await,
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
        }));
    }

    /// Runs `work` on the blocking pool, in the realm this is called in.
    /// `None` where it did not run to its end, which is logged.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn apart<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Handle) -> T + Send + 'static,
    ) -> Option<T> {
        let (one, runtime) = (realm::current(), Handle::current());
        let pool = &self.shared.deps.threads.blocking;
        let done = pool.run(move || realm::run_sync(one, || work(&runtime)));
        done.await
            .inspect_err(|e| {
                tracing::error!(
                    "{}ssf: work on a stream stopped: {e}",
                    tag(codes::STS_SSF_0056)
                );
            })
            .ok()
    }

    fn push(&self, runtime: &Handle, job: PushJob) {
        let me = self.clone();
        let one = realm::current();
        runtime.spawn(realm::run(one, async move { me.push_one(job).await }));
    }

    // `pushEntry()`: one event POSTed, and its stream settled.
    async fn push_one(&self, job: PushJob) {
        // What was written before the push is stored first (STS-SSF-0168):
        // the event stays queued where it could not be.
        if let Err(e) = self.shared.deps.persistence.settle_writes().await {
            tracing::warn!(
                "{}ssf: a Security Event Token was not pushed, because what \
                 was written before it could not be committed ({e}).",
                tag(codes::STS_SSF_0168)
            );
            return;
        }
        let result = self.deliver(&job).await;
        let me = self.clone();
        let done = self.apart(move |runtime| me.settle(runtime, &job, &result));
        if done.await.is_none() {
            tracing::debug!("ssf: a push was not settled.");
        }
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
