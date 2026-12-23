// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE gRPC CALL, WHATEVER ITS METHOD (`spiffe/spiffe_grpc.ts`): who is
//! asking is settled, the method runs, what it changed has committed, and
//! the call is in the audit log.
//!
//! **A METHOD RUNS IN A TASK OF ITS OWN**, as Node's promises do: a client
//! that goes away does not cut a change to the registry in half.
//!
//! **WHAT A METHOD WRITES IS ONE UNIT OF WORK**
//! (`cluster_barrier.asUnit()`; `rust/UNITS_OF_WORK.md`), where
//! `persistence.atomicUnits` is set on: kept for an answer and for a refusal
//! of the client's, undone where the call failed or could not be stored.
//! Where it is off, a change whose commit failed is answered UNAVAILABLE and
//! stays in this process's copy.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::{self, FuturesUnordered, Stream, StreamExt};
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::{background, Ended, Refusal};
use sts_spiffe::attest::{Conversation, Refusal as Refused};
use tokio::sync::{mpsc, oneshot};
use tonic::metadata::MetadataMap;
use tonic::{Code, Request, Response, Status, Streaming};

use super::caller::{Caller, Connected, Denied, Surface};
use super::{Failed, Spiffe};

/// A call that did not succeed. The code is recorded and never sent.
#[derive(Clone, Debug)]
pub struct Fault {
    pub status: Code,
    pub code: Option<ErrorCode>,
    pub message: String,
    /// `grpc-status-details-bin`, where the specification asks for one.
    pub details: Vec<u8>,
}

impl Fault {
    // A hot path, a constructor: no span.
    pub fn new(
        status: Code,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Fault {
        Fault {
            status,
            code: Some(code),
            message: message.into(),
            details: Vec::new(),
        }
    }

    /// `refuseField()`: a refusal the model declares.
    #[tracing::instrument(level = "debug")]
    pub fn field(
        message: &str,
        field: &str,
        when: &str,
        method: Option<&str>,
        reason: &str,
    ) -> Fault {
        match sts_spiffe::model::refusal(message, field, when, method, reason) {
            Ok(r) => Fault::new(code_of(r.status), r.code, r.message),
            Err(why) => why.into(),
        }
    }

    fn status(self, surface: Surface, method: &str) -> Status {
        let code = self.status;
        sts_spiffe::model::hold_status(surface.name(), method, code as u32);
        if self.details.is_empty() {
            Status::new(code, self.message)
        } else {
            Status::with_details(code, self.message, self.details.into())
        }
    }
}

/// Something that is no answer to the client: a defect, or a store that
/// failed.
impl From<String> for Fault {
    fn from(message: String) -> Fault {
        tracing::error!(
            "{}spiffe: a method failed with something that was not a \
             status, which is a defect in this service rather than in the \
             call: {message}",
            tag(codes::STS_SPIFFE_0001)
        );
        Fault::new(Code::Unknown, codes::STS_SPIFFE_0001, message)
    }
}

impl From<Failed> for Fault {
    fn from(failed: Failed) -> Fault {
        match failed {
            Failed::Pool(e) if e.is_refusal() => {
                Fault::new(Code::Unavailable, e.code(), e.to_string())
            }
            Failed::Pool(e) => e.to_string().into(),
            Failed::Work(why) => why.into(),
        }
    }
}

impl From<Refused> for Fault {
    fn from(r: Refused) -> Fault {
        Fault::new(code_of(r.status), r.code, r.message)
    }
}

impl From<Denied> for Fault {
    fn from(d: Denied) -> Fault {
        let status = if d.unauthenticated {
            Code::Unauthenticated
        } else {
            Code::PermissionDenied
        };
        Fault::new(status, d.code, d.message)
    }
}

/// The gRPC status of a number.
// A hot path, a conversion: no span.
pub fn code_of(status: u32) -> Code {
    i32::try_from(status).map_or(Code::Unknown, Code::from_i32)
}

/// The statuses that say the call FAILED, and so keeps nothing. Any other
/// refusal keeps what it recorded.
// A hot path, a comparison: no span.
fn undoes(status: Code) -> bool {
    matches!(
        status,
        Code::Unknown
            | Code::Internal
            | Code::Unavailable
            | Code::DataLoss
            | Code::DeadlineExceeded
            | Code::Unimplemented
    )
}

/// Why an operation that was undone did not happen.
#[tracing::instrument(level = "debug")]
fn undone(name: &str, why: &Refusal) -> Fault {
    // Another operation's commit, not the store.
    if why.conflict_in().is_some() {
        return Fault::new(
            Code::Unavailable,
            why.code,
            "This server could not complete the call just now. Retry.",
        );
    }
    if why.permanent {
        tracing::error!(
            "{}spiffe: {} wrote a value the store can never hold ({why}); \
             it is answered INTERNAL.",
            tag(why.code),
            name
        );
        return Fault::new(
            Code::Internal,
            why.code,
            "This server could not store what the call changed.",
        );
    }
    tracing::error!(
        "{}spiffe: {} changed the store and the commit of that change \
         failed ({why}); it is answered UNAVAILABLE and what it changed \
         is rolled back, so the client's retry meets nothing of it.",
        tag(codes::STS_SPIFFE_0159),
        name
    );
    Fault::new(
        Code::Unavailable,
        codes::STS_SPIFFE_0159,
        "This server could not store what the call changed just now. \
         Retry.",
    )
}

/// Why a call's task is nobody's part.
const CALLS: &str = "a client's own call, begun by no operation";

/// One method of one surface, asked of one realm.
#[derive(Clone)]
pub struct Method {
    pub spiffe: Arc<Spiffe>,
    pub surface: Surface,
    pub name: &'static str,
}

/// What a method is handed beside its message.
#[derive(Clone)]
pub struct Call {
    pub spiffe: Arc<Spiffe>,
    pub caller: Arc<Caller>,
}

pub type Answers<T> =
    Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

/// What a stream sends again after [`Again::period`].
pub enum Next<T> {
    Message(T),
    /// The stream ends: the caller is no longer entitled, or is gone.
    End(Fault),
}

type Building<T> =
    Pin<Box<dyn Future<Output = Result<Next<T>, Fault>> + Send + 'static>>;

/// The re-sending half of a server stream (`pushOnRotation()`).
pub struct Again<T> {
    /// Asked before each wait, because an SVID's life decides it.
    pub period: Box<dyn Fn() -> Duration + Send + Sync>,
    pub build: Box<dyn Fn() -> Building<T> + Send + Sync>,
}

struct Turned {
    caller: Option<Arc<Caller>>,
    fault: Fault,
    /// Already in the audit log as `spiffe.call.refuse`.
    said: bool,
}

fn turned(caller: Option<&Arc<Caller>>, fault: Fault) -> Turned {
    Turned {
        caller: caller.cloned(),
        fault,
        said: false,
    }
}

fn says_true(meta: &MetadataMap, header: &str) -> bool {
    meta.get_all(header).iter().any(|value| {
        value
            .to_str()
            .is_ok_and(|text| text.trim().eq_ignore_ascii_case("true"))
    })
}

/// Runs work to its end in the ambient realm, whoever waits for it.
async fn detached<T: Send + 'static>(
    work: impl Future<Output = Result<T, Status>> + Send + 'static,
) -> Result<T, Status> {
    let task = background(CALLS, realm::run(realm::current(), work));
    task.await.unwrap_or_else(|e| {
        tracing::error!(
            "{}spiffe: a gRPC call ended without an answer: {e}",
            tag(codes::STS_SPIFFE_0143)
        );
        Err(Status::internal("The call failed inside the service."))
    })
}

fn connection<Q>(request: &Request<Q>) -> Result<Arc<Connected>, Status> {
    let held = request.extensions().get::<Arc<Connected>>();
    held.cloned().ok_or_else(|| {
        tracing::error!(
            "{}spiffe: a call arrived with no connection behind it.",
            tag(codes::STS_SPIFFE_0143)
        );
        Status::internal("The call failed inside the service.")
    })
}

impl Method {
    /// `recordCall()`.
    fn record(&self, caller: Option<&Caller>, ended: Result<Json, &Turned>) {
        let (detail, code, failed) = match ended {
            Ok(detail) => (detail, String::new(), false),
            Err(t) => {
                let detail = json!({ "refused": t.fault.message });
                let code = match t.fault.code {
                    Some(code) if !t.said => code.to_string(),
                    _ => String::new(),
                };
                (detail, code, true)
            }
        };
        self.row(caller, detail, &code, failed);
    }

    fn row(
        &self,
        caller: Option<&Caller>,
        detail: Json,
        code: &str,
        failed: bool,
    ) {
        let actor = caller.filter(|c| c.authenticated);
        let mut row = json!({
            "action": "protocol.call",
            "actor": actor.map_or("", |c| c.spiffe_id.as_str()),
            "protocol": self.surface.protocol(), "channel": "grpc",
            "target": self.name, "errorCode": code,
            "summary": format!(
                "A {}{} gRPC call: {}",
                if failed { "refused " } else { "" },
                self.surface.name(),
                self.name
            ),
            "detail": detail,
        });
        if code == codes::STS_SPIFFE_0001.as_str() {
            row["outcome"] = json!("error");
        }
        self.spiffe.audit.audit(&row);
    }

    /// A method that ran and failed.
    fn failed(&self, caller: &Caller, fault: Fault) -> Status {
        let code = fault.code.map(|c| c.to_string()).unwrap_or_default();
        let detail = json!({ "status": fault.status as i32 });
        self.row(Some(caller), detail, &code, true);
        fault.status(self.surface, self.name)
    }

    fn turned_away(&self, t: Turned) -> Status {
        self.record(t.caller.as_deref(), Err(&t));
        t.fault.status(self.surface, self.name)
    }

    /// `prepareAfterCatchUp()`: a certificate no authority here signed is
    /// looked at once more after this process has caught up, because
    /// another node may have made the authority a moment ago.
    async fn prepare(
        &self,
        of: &Arc<Connected>,
        meta: &MetadataMap,
    ) -> Result<Arc<Caller>, Turned> {
        let first = self.prepare_once(of, meta).await;
        let late = first.as_ref().err().is_some_and(|t| {
            let of_caller = t.caller.as_ref().and_then(|c| c.refusal.as_ref());
            t.fault.code == Some(codes::STS_SPIFFE_0024)
                || of_caller.is_some_and(|r| r.code == codes::STS_SPIFFE_0024)
        });
        if !late {
            return first;
        }
        let store = &self.spiffe.shared.deps.persistence;
        let bound = Duration::from_secs(3);
        if tokio::time::timeout(bound, store.sync_now()).await.is_err() {
            tracing::debug!("spiffe: the store did not catch up in time.");
        }
        self.prepare_once(of, meta).await
    }

    /// `prepareCall()` and `prepareBrokerCall()`.
    async fn prepare_once(
        &self,
        of: &Arc<Connected>,
        meta: &MetadataMap,
    ) -> Result<Arc<Caller>, Turned> {
        let me = &self.spiffe;
        if !me.enabled() {
            return Err(turned(
                None,
                Fault::new(
                    Code::Unavailable,
                    codes::STS_SPIFFE_0002,
                    "SPIFFE is turned off on this service (spiffe.enabled). \
                     The listeners are still bound and GET /spiffe still \
                     says what this is; nothing will be issued until it is \
                     turned back on, which needs no restart.",
                ),
            ));
        }
        self.header(meta).map_err(|fault| turned(None, fault))?;
        let mut caller = self.caller(of).await?;
        match self.surface {
            Surface::Workload => self.workload(of, meta, &mut caller)?,
            Surface::Server => return self.server(caller).await,
            Surface::Broker => match me.broker_of(&caller) {
                Ok(types) => {
                    caller.broker_types = types;
                    caller.broker_id = caller.spiffe_id.clone();
                }
                Err(denied) => {
                    return Err(turned(Some(&Arc::new(caller)), denied.into()))
                }
            },
        }
        me.record_caller(&caller);
        Ok(Arc::new(caller))
    }

    fn header(&self, meta: &MetadataMap) -> Result<(), Fault> {
        match self.surface {
            Surface::Workload => {
                let asked = self
                    .spiffe
                    .mode
                    .value_in_force("spiffe.requireSecurityHeader")
                    .as_bool();
                if !asked || says_true(meta, "workload.spiffe.io") {
                    return Ok(());
                }
                Err(Fault::new(
                    Code::InvalidArgument,
                    codes::STS_SPIFFE_0003,
                    "Every call to the SPIFFE Workload API must carry the \
                     metadata header \"workload.spiffe.io: true\" (SPIFFE \
                     Workload Endpoint specification). This one did not. \
                     Every conforming Workload API will refuse it, which is \
                     why this service does too; \
                     spiffe.requireSecurityHeader turns the check off if you \
                     are deliberately testing something else.",
                ))
            }
            Surface::Server => Ok(()),
            // Exactly one value, and exactly `true`.
            Surface::Broker => {
                let mut said = meta.get_all("broker.spiffe.io").iter();
                let (one, more) = (said.next(), said.next());
                if more.is_none() && one.is_some_and(|v| v == "true") {
                    return Ok(());
                }
                Err(Fault::new(
                    Code::InvalidArgument,
                    codes::STS_SPIFFE_0132,
                    "security header missing from request: every call to the \
                     SPIFFE Broker Endpoint must carry the metadata header \
                     \"broker.spiffe.io: true\" (SPIFFE Broker Endpoint \
                     section 3).",
                ))
            }
        }
    }

    /// Who is calling: on a crypto thread where there is a certificate to
    /// verify, and in line where there is none.
    async fn caller(&self, of: &Arc<Connected>) -> Result<Caller, Turned> {
        let (me, of, on) = (self.spiffe.clone(), of.clone(), self.surface);
        if of.certificate.is_none() {
            return Ok(me.caller_of(&of, on));
        }
        let pool = self.spiffe.threads.crypto.clone();
        pool.run(move || me.caller_of(&of, on))
            .await
            .map_err(|e| turned(None, Failed::Pool(e).into()))
    }

    fn workload(
        &self,
        of: &Connected,
        meta: &MetadataMap,
        caller: &mut Caller,
    ) -> Result<(), Turned> {
        let refuse = |caller: &Caller, status, code, message: String| {
            let caller = Arc::new(caller.clone());
            Err(turned(Some(&caller), Fault::new(status, code, message)))
        };
        if !of.unix {
            if let Some(r) = self.spiffe.workload_tcp_posture().refusal {
                let why = format!(
                    "The Workload API is not served over TCP here: {}.",
                    r.why
                );
                return refuse(caller, Code::Unavailable, r.code, why);
            }
        }
        let mut attested = &[][..];
        if let Some(facts) = &of.observed {
            if !facts.error.is_empty() {
                let why = format!(
                    "Workload attestation failed for this connection: {}",
                    facts.error
                );
                let code = codes::STS_SPIFFE_0111;
                return refuse(caller, Code::Unavailable, code, why);
            }
            if let Some(changed) = facts.changed() {
                let why = format!(
                    "This connection was attested for a process that is no \
                     longer the one holding it: {changed}. Reconnect."
                );
                let code = codes::STS_SPIFFE_0112;
                return refuse(caller, Code::PermissionDenied, code, why);
            }
            attested = &facts.selectors;
        }
        let asserted: Vec<String> = meta
            .get_all("x-sts-workload-selector")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        caller.selectors =
            self.spiffe.workload_selectors(caller, attested, &asserted);
        Ok(())
    }

    async fn server(&self, caller: Caller) -> Result<Arc<Caller>, Turned> {
        let me = self.spiffe.clone();
        let caller = Arc::new(caller);
        let mut allowed = me.authorize(&caller, self.name);
        if allowed.is_ok() && caller.authenticated {
            // The policy reads the directory and writes a session: a
            // blocking thread's, as every family's is.
            let (asked, name) = (caller.clone(), self.name);
            let one = realm::current();
            let work = move || {
                realm::run_sync(one, || me.policy_refusal(&asked, name))
            };
            allowed = match self.spiffe.threads.blocking.run(work).await {
                Ok(answer) => answer,
                Err(e) => {
                    let why = format!("the access policy did not answer: {e}");
                    return Err(turned(Some(&caller), why.into()));
                }
            };
        }
        let Err(denied) = allowed else {
            self.spiffe.record_caller(&caller);
            return Ok(caller);
        };
        let status = if denied.unauthenticated {
            "UNAUTHENTICATED"
        } else {
            "PERMISSION_DENIED"
        };
        self.spiffe.audit.audit(&json!({
            "action": "spiffe.call.refuse", "actor": caller.spiffe_id,
            "protocol": "SPIRE Server API", "channel": "grpc",
            "target": self.name, "errorCode": denied.code.as_str(),
            "summary": format!(
                "{} was refused for {}", self.name, caller.describe()
            ),
            "detail": { "status": status, "caller": caller.describe() },
        }));
        Err(Turned {
            said: true,
            ..turned(Some(&caller), denied.into())
        })
    }

    /// What every call does first. Node goes on when the barrier refuses.
    async fn arrive(&self) {
        let Some(services) = self.spiffe.services.get() else {
            return;
        };
        if let Err(e) = services.barrier.wait().await {
            tracing::debug!(
                "spiffe: {} is answered from this process's own copy: the \
                 read barrier waited {} ms.",
                self.name,
                e.waited_ms
            );
        }
    }

    /// `asUnit()`: the work, answered once what it wrote has committed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn as_unit<T>(
        &self,
        work: impl Future<Output = Result<T, Fault>>,
    ) -> Result<T, Fault> {
        let Some(services) = self.spiffe.services.get() else {
            return work.await;
        };
        let before = services.gate.mark();
        let name = format!("the SPIFFE call {}", self.name);
        let keep = |answer: &Result<T, Fault>| {
            !answer.as_ref().is_err_and(|fault| undoes(fault.status))
        };
        let answer = match services.units.run(&name, work, keep).await {
            Ended::Committed(answer) | Ended::RolledBack(answer) => answer,
            Ended::Refused(_, why) => return Err(undone(self.name, &why)),
        };
        if services.gate.hold(before).await.is_err() {
            tracing::error!(
                "{}spiffe: {} changed the store and the commit of that \
                 change failed; it is answered UNAVAILABLE.",
                tag(codes::STS_SPIFFE_0159),
                self.name
            );
            return Err(Fault::new(
                Code::Unavailable,
                codes::STS_SPIFFE_0159,
                "This server could not store what the call changed just \
                 now. Retry.",
            ));
        }
        answer
    }

    // What keeps the call counted while it runs.
    fn running(&self) -> impl Send + 'static {
        let load = self.spiffe.services.get().map(|s| s.load.enter());
        let name = format!("GRPC {}", self.name);
        (load, self.spiffe.threads.request.begin(name))
    }

    /// `unary()`.
    #[tracing::instrument(level = "debug", skip_all, fields(self.name))]
    pub async fn unary<Q, A, W>(
        self,
        request: Request<Q>,
        work: impl FnOnce(Call, Q) -> W + Send + 'static,
    ) -> Result<Response<A>, Status>
    where
        Q: Send + 'static,
        A: Send + 'static,
        W: Future<Output = Result<A, Fault>> + Send,
    {
        let of = connection(&request)?;
        let (meta, _, message) = request.into_parts();
        detached(async move {
            let _running = self.running();
            self.arrive().await;
            let caller = match self.prepare(&of, &meta).await {
                Ok(caller) => caller,
                Err(t) => return Err(self.turned_away(t)),
            };
            let call = Call {
                spiffe: self.spiffe.clone(),
                caller: caller.clone(),
            };
            match self.as_unit(Box::pin(work(call, message))).await {
                Ok(answer) => {
                    self.record(Some(&caller), Ok(json!({})));
                    Ok(Response::new(answer))
                }
                Err(fault) => Err(self.failed(&caller, fault)),
            }
        })
        .await
    }

    /// `serverStream()`: the first message, then `again` for as long as the
    /// client is there. The wait between two messages belongs to the
    /// response body, so a client that leaves ends it.
    #[tracing::instrument(level = "debug", skip_all, fields(self.name))]
    pub async fn server_stream<Q, A, W>(
        self,
        request: Request<Q>,
        work: impl FnOnce(Call, Q) -> W + Send + 'static,
    ) -> Result<Response<Answers<A>>, Status>
    where
        Q: Send + 'static,
        A: Send + 'static,
        W: Future<Output = Result<(A, Again<A>), Fault>> + Send,
    {
        let of = connection(&request)?;
        let (meta, _, message) = request.into_parts();
        let me = self.clone();
        let (first, again) = detached(async move {
            let _running = me.running();
            me.arrive().await;
            let caller = match me.prepare(&of, &meta).await {
                Ok(caller) => caller,
                Err(t) => return Err(me.turned_away(t)),
            };
            let call = Call {
                spiffe: me.spiffe.clone(),
                caller: caller.clone(),
            };
            match work(call, message).await {
                Ok(opened) => {
                    let detail = json!({ "streaming": true });
                    me.record(Some(&caller), Ok(detail));
                    Ok(opened)
                }
                Err(fault) => Err(me.failed(&caller, fault)),
            }
        })
        .await?;
        let rest = self.resent(again);
        let all = stream::once(async move { Ok(first) }).chain(rest);
        Ok(Response::new(Box::pin(all)))
    }

    fn resent<A: Send + 'static>(
        self,
        again: Again<A>,
    ) -> impl Stream<Item = Result<A, Status>> + Send {
        let one = realm::current();
        let state = Some((self, Arc::new(again), one));
        stream::unfold(state, |state| async move {
            let (me, again, one) = state?;
            let wait = realm::run_sync(one.clone(), || (again.period)());
            tokio::time::sleep(wait).await;
            let building = realm::run_sync(one.clone(), || (again.build)());
            // In a task of its own: a client that leaves while an SVID is
            // being made does not leave half of the record of it.
            let building = realm::run(one.clone(), building);
            let built = background(CALLS, building).await;
            let why = match built {
                Ok(Ok(Next::Message(message))) => {
                    return Some((Some(Ok(message)), Some((me, again, one))))
                }
                Ok(Ok(Next::End(fault))) => {
                    let status = fault.status(me.surface, me.name);
                    return Some((Some(Err(status)), None));
                }
                Ok(Err(fault)) => fault.message,
                Err(e) => e.to_string(),
            };
            tracing::error!(
                "{}spiffe: could not re-send {}: {why}",
                tag(codes::STS_SPIFFE_0030),
                me.name
            );
            Some((None, Some((me, again, one))))
        })
        .filter_map(|item| async move { item })
    }

    /// `bidiStream()`: a handler per message, several at once, and at most
    /// one challenge outstanding.
    #[tracing::instrument(level = "debug", skip_all, fields(self.name))]
    pub async fn bidi<Q, A, W>(
        self,
        request: Request<Streaming<Q>>,
        work: impl Fn(Call, Q, Talk<Q, A>) -> W + Send + Sync + 'static,
    ) -> Result<Response<Answers<A>>, Status>
    where
        Q: Send + 'static,
        A: Send + 'static,
        W: Future<Output = Result<Option<A>, Fault>> + Send + 'static,
    {
        let of = connection(&request)?;
        let (meta, _, inbound) = request.into_parts();
        let me = self.clone();
        let running = self.running();
        let caller = detached(async move {
            me.arrive().await;
            let prepared = me.prepare(&of, &meta).await;
            prepared.map_err(|t| me.turned_away(t))
        })
        .await?;
        let (out, answers) = mpsc::channel(16);
        let driver = async move {
            let _running = running;
            self.drive(caller, inbound, out, work).await;
        };
        // It ends with the client's half of the stream, so it is waited for
        // by nobody.
        drop(background(CALLS, realm::run(realm::current(), driver)));
        let answers = stream::unfold(answers, |mut answers| async move {
            answers.recv().await.map(|one| (one, answers))
        });
        Ok(Response::new(Box::pin(answers)))
    }

    async fn drive<Q, A, W>(
        self,
        caller: Arc<Caller>,
        mut inbound: Streaming<Q>,
        out: mpsc::Sender<Result<A, Status>>,
        work: impl Fn(Call, Q, Talk<Q, A>) -> W + Send + Sync + 'static,
    ) where
        Q: Send + 'static,
        A: Send + 'static,
        W: Future<Output = Result<Option<A>, Fault>> + Send + 'static,
    {
        let talk = Talk {
            waiting: Arc::default(),
            out: out.clone(),
        };
        let mut handling = FuturesUnordered::new();
        let mut open = true;
        while open || !handling.is_empty() {
            tokio::select! {
                next = inbound.message(), if open => match next {
                    Ok(Some(message)) => {
                        let Some(message) = talk.answered(message) else {
                            continue;
                        };
                        let call = Call {
                            spiffe: self.spiffe.clone(),
                            caller: caller.clone(),
                        };
                        // Dropping a task's handle does not stop it: one
                        // that is changing the registry finishes.
                        let work = work(call, message, talk.clone());
                        let work = realm::run(realm::current(), work);
                        handling.push(background(CALLS, work));
                    }
                    Ok(None) => {
                        open = false;
                        talk.close(Gone::Ended);
                    }
                    Err(e) => {
                        // The client left, or sent what is no message.
                        tracing::debug!("spiffe: {}: {e}", self.name);
                        talk.close(Gone::Cancelled);
                        let e = super::connection::too_large(e);
                        if out.send(Err(e)).await.is_err() {
                            tracing::debug!("spiffe: nobody is left to tell.");
                        }
                        return;
                    }
                },
                Some(done) = handling.next() => {
                    let fault = match done {
                        Ok(Ok(answer)) => {
                            if let Some(answer) = answer {
                                talk.send(answer).await;
                            }
                            continue;
                        }
                        Ok(Err(fault)) => fault,
                        Err(e) => e.to_string().into(),
                    };
                    talk.close(Gone::Failed);
                    let status = self.failed(&caller, fault);
                    if out.send(Err(status)).await.is_err() {
                        tracing::debug!("spiffe: nobody is left to tell.");
                    }
                    return;
                }
            }
        }
        self.record(Some(&caller), Ok(json!({ "streaming": true })));
    }
}

/// Why nobody will answer a challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gone {
    Ended,
    Failed,
    Cancelled,
}

#[derive(Default)]
enum Waiting<Q> {
    #[default]
    No,
    For(oneshot::Sender<Result<Q, Gone>>),
    Closed,
}

/// One stream, as a handler talks on it.
pub struct Talk<Q, A> {
    waiting: Arc<Mutex<Waiting<Q>>>,
    out: mpsc::Sender<Result<A, Status>>,
}

impl<Q, A> Clone for Talk<Q, A> {
    fn clone(&self) -> Talk<Q, A> {
        Talk {
            waiting: self.waiting.clone(),
            out: self.out.clone(),
        }
    }
}

/// Why a challenge brought no answer.
pub enum Unanswered {
    Timeout(String),
    Closed(String),
}

impl<Q, A> Talk<Q, A> {
    fn swap(&self, next: Waiting<Q>) -> Waiting<Q> {
        let mut held =
            self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *held, next)
    }

    /// A message handed to the challenge that waits for it, or back.
    fn answered(&self, message: Q) -> Option<Q> {
        match self.swap(Waiting::No) {
            Waiting::For(waiter) => match waiter.send(Ok(message)) {
                // It gave up as this arrived: a message like any other.
                Err(Ok(message)) => Some(message),
                _ => None,
            },
            _ => Some(message),
        }
    }

    fn close(&self, why: Gone) {
        if let Waiting::For(waiter) = self.swap(Waiting::Closed) {
            if waiter.send(Err(why)).is_err() {
                tracing::debug!("spiffe: a challenge had already given up.");
            }
        }
    }

    async fn send(&self, answer: A) {
        if self.out.send(Ok(answer)).await.is_err() {
            tracing::debug!("spiffe: the client left before its answer.");
        }
    }

    /// `conversation.challenge(message, timeoutMs)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn ask(
        &self,
        message: A,
        limit: Duration,
    ) -> Result<Q, Unanswered> {
        let closed = |why: &str| Err(Unanswered::Closed(why.to_string()));
        let (waiter, told) = oneshot::channel();
        {
            let mut held =
                self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            match &*held {
                Waiting::For(one) if !one.is_closed() => {
                    return closed(
                        "A challenge is already outstanding on this stream.",
                    )
                }
                Waiting::Closed => {
                    return closed(
                        "The client ended the stream before it could be \
                         challenged.",
                    )
                }
                _ => *held = Waiting::For(waiter),
            }
        }
        self.send(message).await;
        match tokio::time::timeout(limit, told).await {
            Ok(Ok(Ok(message))) => Ok(message),
            Ok(Ok(Err(Gone::Cancelled))) => {
                closed("The client cancelled the stream.")
            }
            Ok(Ok(Err(Gone::Failed))) => closed("The stream failed."),
            Ok(_) => closed(
                "The client ended the stream with a challenge outstanding.",
            ),
            Err(_) => Err(Unanswered::Timeout(format!(
                "No challenge response arrived within {} second(s).",
                limit.as_secs()
            ))),
        }
    }
}

/// An attestor's challenge, asked over a stream of the caller's messages.
pub struct Challenge<Q, A> {
    pub talk: Talk<Q, A>,
    pub kind: String,
    pub limit: Duration,
    pub wrap: fn(Vec<u8>) -> A,
    /// The response in a message, or `None` where it is no response.
    pub read: fn(Q) -> Option<Vec<u8>>,
}

#[async_trait]
impl<Q: Send + 'static, A: Send + 'static> Conversation for Challenge<Q, A> {
    async fn challenge(&self, bytes: Vec<u8>) -> Result<Vec<u8>, Refused> {
        let refuse = |code, status: Code, message: String| Refused {
            code,
            status: status as u32,
            message,
        };
        let kind = &self.kind;
        match self.talk.ask((self.wrap)(bytes), self.limit).await {
            Ok(message) => (self.read)(message).ok_or_else(|| {
                refuse(
                    codes::STS_SPIFFE_0081,
                    Code::InvalidArgument,
                    "The message after an attestation challenge must carry \
                     challenge_response."
                        .into(),
                )
            }),
            Err(Unanswered::Timeout(why)) => Err(refuse(
                codes::STS_SPIFFE_0080,
                Code::DeadlineExceeded,
                format!(
                    "The {kind} attestor challenged and no response \
                     arrived: {why} (spiffe.attestationChallengeTimeout)."
                ),
            )),
            Err(Unanswered::Closed(why)) => Err(refuse(
                codes::STS_SPIFFE_0082,
                Code::Cancelled,
                format!(
                    "The attestation stream closed during the {kind} \
                     challenge: {why}"
                ),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    type Line = Talk<Vec<u8>, Vec<u8>>;

    fn line() -> (Line, mpsc::Receiver<Result<Vec<u8>, Status>>) {
        let (out, sent) = mpsc::channel(4);
        let waiting = Arc::default();
        (Talk { waiting, out }, sent)
    }

    fn challenge(talk: &Line, limit: Duration) -> Challenge<Vec<u8>, Vec<u8>> {
        Challenge {
            talk: talk.clone(),
            kind: "x509pop".into(),
            limit,
            wrap: |bytes| bytes,
            read: |bytes| (!bytes.is_empty()).then_some(bytes),
        }
    }

    #[test]
    fn a_failure_keeps_nothing_and_a_refusal_what_it_recorded() {
        for status in [Code::Unknown, Code::Internal, Code::Unavailable] {
            assert!(undoes(status), "{status:?}");
        }
        for status in [Code::NotFound, Code::PermissionDenied] {
            assert!(!undoes(status), "{status:?}");
        }
    }

    #[test]
    fn a_call_that_was_undone_says_whether_to_send_it_again() {
        let of = |why: &Refusal| {
            let fault = undone("Entry.BatchCreateEntry", why);
            (fault.status, fault.code)
        };
        let unstored = Some(codes::STS_SPIFFE_0159);
        let why = Refusal::not_stored("no store");
        assert_eq!(of(&why), (Code::Unavailable, unstored));
        let why = Refusal::permanent("no such character");
        assert_eq!(of(&why), (Code::Internal, Some(why.code)));
        let why = Refusal::from(sts_core::cells::Conflict {
            place: sts_core::cells::Place {
                kind: sts_core::cells::Kind::Store,
                store: "spiffe.authorities".into(),
                realm: "default".into(),
            },
            key: "x509".into(),
            within: false,
        });
        assert_eq!(of(&why), (Code::Unavailable, Some(why.code)));
    }

    #[tokio::test]
    async fn a_challenge_takes_the_next_message_and_one_at_a_time() {
        let (talk, mut sent) = line();
        let asked = challenge(&talk, Duration::from_secs(5));
        let waits = tokio::spawn(async move { asked.challenge(vec![1]).await });
        assert_eq!(sent.recv().await.unwrap().unwrap(), [1]);
        let second = challenge(&talk, Duration::from_secs(5));
        let refused = second.challenge(vec![2]).await.unwrap_err();
        assert_eq!(refused.code, codes::STS_SPIFFE_0082);
        assert!(talk.answered(vec![9]).is_none(), "it was the response");
        assert_eq!(waits.await.unwrap().unwrap(), [9]);
        assert!(talk.answered(vec![8]).is_some(), "nobody waits for this");
    }

    #[tokio::test]
    async fn a_challenge_nobody_answers_ends() {
        let (talk, _sent) = line();
        let asked = challenge(&talk, Duration::from_millis(20));
        let refused = asked.challenge(vec![1]).await.unwrap_err();
        assert_eq!(refused.code, codes::STS_SPIFFE_0080);
        let asked = challenge(&talk, Duration::from_secs(5));
        let waits = tokio::spawn(async move { asked.challenge(vec![1]).await });
        while !matches!(*talk.waiting.lock().unwrap(), Waiting::For(ref w) if !w.is_closed())
        {
            tokio::task::yield_now().await;
        }
        talk.close(Gone::Cancelled);
        let refused = waits.await.unwrap().unwrap_err();
        assert_eq!(refused.code, codes::STS_SPIFFE_0082);
        let asked = challenge(&talk, Duration::from_secs(5));
        let refused = asked.challenge(vec![1]).await.unwrap_err();
        assert_eq!(refused.code, codes::STS_SPIFFE_0082);
    }
}
