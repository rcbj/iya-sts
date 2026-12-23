// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS SERVICE SET OUT TO CHANGE AT ANOTHER PARTY, AND HAS NOT
//! RECORDED THE END OF (`persistence/remote_intents.js`): a stream made,
//! replaced or deleted at a partner, a client registered there. No rollback
//! here takes such a thing back, so [`RemoteIntents::perform`] makes the call
//! between two units, and a row says so meanwhile:
//!
//! 1. the INTENT is written and committed;
//! 2. the call is made with nothing held ([`crate::let_go`]);
//! 3. what undoes it (a stream's id, a client's token) is added to the row;
//! 4. the result is settled in a new unit, which deletes the row. So a row
//!    that is left always means the result was NOT recorded here.
//!
//! A settle that refuses, because what the act relied on has changed, or
//! whose unit is not stored, is undone at the partner at once. A process
//! that stopped leaves the row, and the job `persistence.remote-compensate`
//! finds it. Both ask the row's KIND, which first looks whether the result
//! stands here after all.
//!
//! **NO CLAIM IS HELD WHILE A PARTNER IS ASKED**, where Node holds one for
//! the whole act. The claim here covers only the look at the rows of a lane
//! and the writing of one more; the row then says that a change is being
//! made, and another act on the same thing is refused as busy. Two nodes
//! that did not see each other's row are told apart when they settle, which
//! is the settle's to check. A row being recovered says so the same way.
//!
//! A recovery that fails is tried again, further apart each time, and given
//! up after [`MAX_ATTEMPTS`]: `STS-STORE-0213`, and an audit row that names
//! what is left at the partner for a person to remove.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock, Weak};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::time::now_ms_f64;
use sts_core::unit::{self, Refusal};
use sts_federation::secrets;
use tokio::runtime::Handle;

use crate::family::{FamilyDeps, Shared};
use crate::family_federation::Keys;
use crate::let_go::while_nothing_is_held;

const JOB: &str = "persistence.remote-compensate";
const CLAIM_SCOPE: &str = "persistence.remote-intent";
/// How long a row is its process's own.
const LEASE_MS: f64 = 5.0 * 60.0 * 1000.0;
/// How long before that a result is no longer settled.
const MARGIN_MS: f64 = 60.0 * 1000.0;
const EVERY_MS: f64 = 60.0 * 1000.0;
const MAX_ATTEMPTS: u64 = 8;
const BACKOFF_MS: f64 = 60.0 * 1000.0;
const BACKOFF_MAX_MS: f64 = 60.0 * 60.0 * 1000.0;
/// The state of a row somebody is recovering, until its `nextAt`.
const RECOVERING: &str = "recovering";

/// What putting a row right came to.
pub(crate) enum Recovered {
    Done(String),
    Retry(String),
    Abandon(String),
}

/// `recover(row, secret)`, in the row's realm with nothing held.
type Recover = Arc<dyn Fn(&Handle, &Json, &str) -> Recovered + Send + Sync>;

struct Kind {
    /// Kinds that act on one thing share it.
    lane: &'static str,
    title: &'static str,
    recover: Recover,
}

/// What came of a call, as far as undoing it goes.
#[derive(Clone)]
pub(crate) enum Told {
    /// It was done; `data` and `secret` are what undoes it.
    Done { data: Json, secret: String },
    /// Refused, or never sent: there is nothing to undo.
    Nothing,
    /// It may have arrived.
    Unknown,
}

impl Told {
    /// `outcomeOf()`, of an answer that is no success: a gateway's 502 and
    /// 504, and a success whose content could not be used, may have been
    /// acted on. `None` is an answer that never came.
    // Hot path: a comparison.
    pub fn failed(status: Option<u16>) -> Told {
        match status {
            None | Some(..=299 | 502 | 504) => Told::Unknown,
            Some(_) => Told::Nothing,
        }
    }
}

/// One change at another party.
pub(crate) struct Act<'a> {
    pub kind: &'static str,
    /// What it is a change to: a relationship.
    pub target: &'a str,
    pub data: Json,
    pub secret: &'a str,
}

/// Why nothing was recorded.
pub(crate) enum NotSettled<E> {
    /// Another change to it is being made or undone. Nothing was sent. The
    /// words are this file's: what a store said is no part of an answer.
    Busy(&'static str),
    /// Whether one is could not be asked, or what was written before could
    /// not be stored. Nothing was sent.
    NotSent(Refusal),
    /// The settle refused, and what was done is undone or owed.
    Refused(E),
    /// The result could not be stored, or came too late, and what was done
    /// is undone or owed.
    NotStored(ErrorCode, String),
}

/// The rows, and the kinds that know how to put one right.
pub(crate) struct RemoteIntents {
    rows: RealmMap<Json>,
    kinds: RwLock<HashMap<&'static str, Arc<Kind>>>,
}

const BEING_CHANGED: &str = "another request is already making a change there";

/// The store could not say whether somebody else is at it. What it said is
/// logged, and the caller is told that much.
fn unasked(lane: &str, why: &str) -> Refusal {
    let code = codes::STS_CLUSTER_0013;
    tracing::error!(
        "{}persistence: whether another change is being made ({}) could not \
         be asked, so nothing was sent: {why}",
        tag(code),
        lane.replace('\n', " ")
    );
    Refusal {
        code,
        ..Refusal::not_stored(
            "Whether another change is being made there could not be asked \
             just now, so nothing was sent. Try again shortly.",
        )
    }
}

fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

fn number(row: &Json, name: &str) -> f64 {
    row[name].as_f64().unwrap_or(0.0)
}

// Whether a row is nobody's: a recovery of it failed before, or its process
// has had longer than its lease.
fn orphaned(row: &Json, now: f64) -> bool {
    number(row, "attempts") > 0.0 || now - number(row, "at") >= LEASE_MS
}

fn being_recovered(row: &Json, now: f64) -> bool {
    text(row, "state") == RECOVERING && number(row, "nextAt") > now
}

impl RemoteIntents {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(deps: &FamilyDeps) -> RemoteIntents {
        RemoteIntents {
            rows: RealmMap::new(
                &deps.lifecycle,
                &deps.handles,
                StoreSpec::persisted("persistence.remoteIntents"),
            ),
            kinds: RwLock::default(),
        }
    }

    /// Declares a kind of act, from the family that makes it.
    #[tracing::instrument(level = "debug", skip(self, recover))]
    pub fn define(
        &self,
        name: &'static str,
        lane: &'static str,
        title: &'static str,
        recover: impl Fn(&Handle, &Json, &str) -> Recovered + Send + Sync + 'static,
    ) {
        let kind = Kind {
            lane,
            title,
            recover: Arc::new(recover),
        };
        let mut all =
            self.kinds.write().unwrap_or_else(PoisonError::into_inner);
        all.insert(name, Arc::new(kind));
    }

    fn kind(&self, name: &str) -> Option<Arc<Kind>> {
        let all = self.kinds.read().unwrap_or_else(PoisonError::into_inner);
        all.get(name).cloned()
    }

    fn lane_of(&self, row: &Json) -> String {
        let name = text(row, "kind");
        let lane = self.kind(name).map_or(name.to_string(), |k| k.lane.into());
        format!("{lane}\n{}", text(row, "target"))
    }

    // The rows of one lane, oldest first.
    fn in_lane(&self, lane: &str) -> Vec<Json> {
        let view = self.rows.in_realm(&realm::current_id());
        let rows = view.pick(|_, row| self.lane_of(row) == lane);
        rows.into_iter().map(|(_, row)| row).collect()
    }

    fn put(&self, row: &Json) {
        self.rows.set(text(row, "id"), row.clone());
    }

    // Runs `work`, which reads and writes rows of a lane, while no other
    // node does. The claim is given back once what it wrote is committed.
    fn alone<R>(
        &self,
        deps: &FamilyDeps,
        rt: &Handle,
        lane: &str,
        work: impl FnOnce() -> Result<R, &'static str>,
    ) -> Result<R, NotSettled<std::convert::Infallible>> {
        let here = realm::current_id();
        let asked = deps.claims.claim(CLAIM_SCOPE, lane, &here, LEASE_MS);
        let claim = rt.block_on(asked).map_err(|no| match no {
            ClaimRefused::Held => NotSettled::Busy(BEING_CHANGED),
            ClaimRefused::Store(why) => {
                NotSettled::NotSent(unasked(lane, &why))
            }
        })?;
        let out = work().map_err(NotSettled::Busy);
        let out = out.and_then(|out| {
            rt.block_on(unit::step()).map_err(NotSettled::NotSent)?;
            Ok(out)
        });
        rt.block_on(deps.claims.release(&claim.handle));
        out
    }

    // The act's row written, and the rows an act before it left, which are
    // recovered first: two of them would otherwise undo each other.
    fn reserve(
        &self,
        deps: &FamilyDeps,
        act: &Act<'_>,
    ) -> Result<(Json, Vec<Json>), &'static str> {
        let now = now_ms_f64();
        let row = json!({
            "id": crate::oauth::random_id(12), "kind": act.kind,
            "target": act.target, "at": now, "state": "intended",
            "attempts": 0, "nextAt": 0, "data": act.data,
            "secret": sealed(deps, act.secret), "lastError": "",
        });
        let mut older = self.in_lane(&self.lane_of(&row));
        if older
            .iter()
            .any(|one| !orphaned(one, now) || being_recovered(one, now))
        {
            return Err(BEING_CHANGED);
        }
        for one in &mut older {
            self.mark(one);
        }
        self.put(&row);
        Ok((row, older))
    }

    // Says that a row is being recovered from now on.
    fn mark(&self, row: &mut Json) {
        row["state"] = json!(RECOVERING);
        row["nextAt"] = json!(now_ms_f64() + LEASE_MS);
        self.put(row);
    }

    /// Makes one change at another party. `call` makes it, with nothing
    /// held, and is given the reference the act is known by; `settle`
    /// records the answer, in a unit of its own, and refuses where what the
    /// act relied on no longer stands.
    #[tracing::instrument(level = "debug", skip_all, fields(kind = act.kind))]
    pub fn perform<A, R, E>(
        &self,
        deps: &FamilyDeps,
        rt: &Handle,
        act: &Act<'_>,
        call: impl FnOnce(&str) -> (Told, A),
        settle: impl FnOnce(&str, A) -> Result<R, E>,
    ) -> Result<R, NotSettled<E>> {
        let lane = self.lane_of(&json!({ "kind": act.kind,
                                         "target": act.target }));
        let reserved = self.alone(deps, rt, &lane, || self.reserve(deps, act));
        let (mut row, older) = reserved.map_err(|no| match no {
            NotSettled::NotSent(no) => NotSettled::NotSent(no),
            NotSettled::Busy(why) => NotSettled::Busy(why),
            NotSettled::NotStored(code, why) => {
                NotSettled::NotStored(code, why)
            }
            NotSettled::Refused(never) => match never {},
        })?;
        let id = text(&row, "id").to_string();
        let asked = while_nothing_is_held(rt, || {
            for one in older {
                if !self.recover(deps, rt, one) {
                    return None;
                }
            }
            let (told, answer) = call(&id);
            let kept = match &told {
                Told::Done { data, secret } => {
                    self.answered(deps, rt, &mut row, data, secret);
                    false
                }
                Told::Unknown => {
                    row["state"] = json!("unknown");
                    !self.recover(deps, rt, row.clone())
                }
                Told::Nothing => false,
            };
            Some((told, answer, kept))
        });
        let (told, answer, kept) = match asked {
            Ok(Some(asked)) => asked,
            Ok(None) => {
                self.rows.delete(&id);
                let why = "an earlier change there is still being undone";
                return Err(NotSettled::Busy(why));
            }
            Err(no) => {
                self.rows.delete(&id);
                return Err(NotSettled::NotSent(no));
            }
        };
        let was_done = matches!(told, Told::Done { .. });
        let late = now_ms_f64() - number(&row, "at") > LEASE_MS - MARGIN_MS;
        let settled = if was_done && late {
            let why = "the partner answered after this request's time for \
                       the change was about to end";
            Err(NotSettled::NotStored(codes::STS_STORE_0215, why.into()))
        } else {
            unit::savepoint_blocking(rt, || settle(&id, answer))
                .map_err(NotSettled::Refused)
        };
        let settled = settled.and_then(|out| {
            // In the settle's own unit. Not where the call's own recovery
            // has kept the row for the job.
            if !kept {
                self.rows.delete(&id);
            }
            rt.block_on(unit::step())
                .map_err(|no| NotSettled::NotStored(no.code, no.why))?;
            Ok(out)
        });
        if settled.is_err() {
            self.undo(deps, rt, row, was_done, kept);
        }
        settled
    }

    // What undoes the call, kept before anything else is done with it.
    fn answered(
        &self,
        deps: &FamilyDeps,
        rt: &Handle,
        row: &mut Json,
        data: &Json,
        secret: &str,
    ) {
        row["state"] = json!("answered");
        for (name, value) in data.as_object().into_iter().flatten() {
            row["data"][name] = value.clone();
        }
        if !secret.is_empty() {
            row["secret"] = json!(sealed(deps, secret));
        }
        let (rows, kept) = (self.rows.clone(), row.clone());
        let id = text(row, "id").to_string();
        let write = async move { rows.set(&id, kept) };
        let ended = rt.block_on(deps.units.run(
            "persistence.remote-intent",
            write,
            |()| true,
        ));
        if let unit::Ended::Refused(_, no) = ended {
            // The settle fails for the same reason, and then undoes it from
            // what is held here.
            tracing::warn!("persistence: an answer was not kept: {}", no.why);
        }
    }

    // After a settle that was not kept.
    fn undo(
        &self,
        deps: &FamilyDeps,
        rt: &Handle,
        row: Json,
        was_done: bool,
        kept: bool,
    ) {
        if !was_done {
            if !kept {
                self.rows.delete(text(&row, "id"));
            }
            return;
        }
        let id = text(&row, "id").to_string();
        let undone = while_nothing_is_held(rt, || self.recover(deps, rt, row));
        if let Err(no) = undone {
            tracing::warn!(
                "persistence: the remote act {id} is left to {JOB}: {}",
                no.why
            );
        }
    }

    // Recovers one row with its kind: gone when it is done or given up, and
    // then true; else kept for a later attempt. With nothing held.
    fn recover(&self, deps: &FamilyDeps, rt: &Handle, mut row: Json) -> bool {
        let kind = self.kind(text(&row, "kind"));
        let attempts = row["attempts"].as_u64().unwrap_or(0) + 1;
        row["attempts"] = json!(attempts);
        let (name, target) = (
            text(&row, "kind").to_string(),
            text(&row, "target").to_string(),
        );
        let title = kind.as_ref().map_or(name.as_str(), |kind| kind.title);
        let answer = match &kind {
            None => Recovered::Retry(
                "nothing in this process knows this kind of act".into(),
            ),
            Some(kind) => {
                let vault = Keys(deps);
                let secret =
                    secrets::open_partner_token(&vault, text(&row, "secret"));
                (kind.recover)(rt, &row, &secret)
            }
        };
        let say = |what: &str| {
            json!({
                "action": "persistence.remote-compensation",
                "category": "service", "protocol": "persistence",
                "channel": "internal", "target": target,
                "summary": format!("{title} ({target}): {what}"),
                "detail": { "kind": name, "attempts": attempts,
                            "what": what },
            })
        };
        let why = match answer {
            Recovered::Done(what) => {
                self.rows.delete(text(&row, "id"));
                let mut said = say(&what);
                said["outcome"] = json!("success");
                if deps.audit.audit(&said).is_none() {
                    tracing::debug!("persistence: an audit row was not kept");
                }
                tracing::info!(
                    "persistence: a remote act that was not recorded here \
                     was settled: {name} ({target}), {what}."
                );
                return true;
            }
            Recovered::Retry(why) if attempts < MAX_ATTEMPTS => why,
            Recovered::Retry(why) | Recovered::Abandon(why) => {
                self.rows.delete(text(&row, "id"));
                let mut said = say(&why);
                said["outcome"] = json!("error");
                deps.audit.failure(codes::STS_STORE_0213.as_str(), &said);
                tracing::error!(
                    "{}persistence: what this service did at another party \
                     could not be undone, and is given up after {attempts} \
                     attempt(s): {name} ({target}): {why}.",
                    tag(codes::STS_STORE_0213)
                );
                return true;
            }
        };
        let wait = BACKOFF_MS * 2f64.powi(attempts.min(20) as i32 - 1);
        row["state"] = json!("unknown");
        row["lastError"] = json!(why);
        row["nextAt"] = json!(now_ms_f64() + wait.min(BACKOFF_MAX_MS));
        self.put(&row);
        tracing::warn!(
            "{}persistence: undoing a remote act failed and is tried again: \
             {name} ({target}), attempt {attempts} of {MAX_ATTEMPTS}: {why}.",
            tag(codes::STS_STORE_0214)
        );
        false
    }

    /// Drops the rows of one target whose owner is gone. What could still be
    /// undone is undone first, by the caller.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, lane: &str, target: &str) {
        for row in self.in_lane(&format!("{lane}\n{target}")) {
            self.rows.delete(text(&row, "id"));
        }
    }

    // `recoverDue()`, in the ambient realm.
    fn recover_due(&self, deps: &FamilyDeps, rt: &Handle, total: &mut Total) {
        let due = |row: &Json, now: f64| {
            orphaned(row, now) && number(row, "nextAt") <= now
        };
        let now = now_ms_f64();
        let view = self.rows.in_realm(&realm::current_id());
        for (id, seen) in view.pick(|_, row| due(row, now)) {
            // Read again under the claim: another node may be at it.
            let mine = self.alone(deps, rt, &self.lane_of(&seen), || {
                let row = view.get(&id).filter(|row| due(row, now_ms_f64()));
                let mut row = row.ok_or("it is somebody else's")?;
                self.mark(&mut row);
                Ok(row)
            });
            match mine {
                Ok(row) => {
                    if self.recover(deps, rt, row) {
                        total.settled += 1;
                    } else {
                        total.retry += 1;
                    }
                }
                Err(_) => total.busy += 1,
            }
        }
    }
}

#[derive(Default)]
struct Total {
    settled: usize,
    retry: usize,
    busy: usize,
}

// A partner's credential, as its refresh token is sealed. One that cannot be
// sealed is not kept.
fn sealed(deps: &FamilyDeps, secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    secrets::seal_partner_token(&Keys(deps), secret).unwrap_or_default()
}

/// The job that finds what a process left behind.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn job(shared: &Arc<Shared>) -> JobSpec {
    let mut one = JobSpec::new(
        JOB,
        "Unrecorded changes at other parties",
        "Finds what this service set out to change at a partner (a client \
         registration, a Shared Signals stream) and never recorded the \
         result of, because a process stopped or a commit failed, and undoes \
         it there.",
        "persistence/remote_intents.js",
        Schedule::Every(Arc::new(|| EVERY_MS)),
    );
    let shared = Arc::downgrade(shared);
    one.run = Some(Arc::new(move |_| {
        let shared = shared.clone();
        Box::pin(async move { run(&shared).await })
    }));
    one
}

async fn run(shared: &Weak<Shared>) -> Result<Json, String> {
    let shared = shared.upgrade().ok_or("the service is stopping")?;
    shared.deps.oauth.reload_directory();
    let (me, rt) = (shared.clone(), Handle::current());
    let done = shared.deps.threads.blocking.run(move || {
        let mut total = Total::default();
        me.door.refresh();
        for one in me.deps.registry.list() {
            realm::run_sync(one, || {
                me.intents.recover_due(&me.deps, &rt, &mut total);
            });
        }
        json!({ "settled": total.settled, "retry": total.retry,
                "busy": total.busy })
    });
    done.await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_store_said_is_not_in_the_refusal() {
        let no = unasked("lane\nop", "relation \"claims\" does not exist");
        assert_eq!(no.code, codes::STS_CLUSTER_0013);
        assert!(!no.permanent);
        assert!(no.why.contains("could not be asked"), "{}", no.why);
        assert!(!no.why.contains("relation"), "{}", no.why);
    }
}
