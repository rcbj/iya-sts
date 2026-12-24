// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW A TASK ENDS. An approval, a denial and a cancellation each hold the
//! task's one claim, so of any number of them at any number of nodes one is
//! made and the others are told it was; and each is written only over a task
//! that still waits. Its end by time holds no claim: every process may see
//! that the time came, and a decision that held the claim outranks it where
//! two nodes wrote both.

use serde_json::{json, Value as Json};
use sts_authzen::access_request::shown::{approval_claims, view_of};
use sts_authzen::access_request::{
    approved_until, states, text, whole, APPROVED, MAX_ID, PENDING, RETENTION_S,
};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_pdp::access::{action, resource};
use sts_xacml::js::js_slice;

use super::approvers::Decider;
use super::stores::{with, By};
use super::{wait, Requests, SERVICE};

/// The claim one decision of a task holds; Node's scope, so neither service
/// decides what the other did.
const DECIDED: &str = "authzen.access-request";
/// How much longer than its task a decision's claim is held.
const SLACK_S: i64 = 3_600;

/// Who decides, and through which door.
#[derive(Debug, Clone, Default)]
pub(crate) struct Approver {
    pub username: String,
    pub door: &'static str,
    pub roles: Vec<String>,
}

impl Approver {
    /// A person on the portal, who holds no role of the console there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn by_portal(username: &str) -> Approver {
        Approver {
            username: username.into(),
            door: "portal",
            ..Approver::default()
        }
    }

    fn name(&self) -> &str {
        if self.username.is_empty() {
            self.door
        } else {
            &self.username
        }
    }
}

/// What an administrator or an approver does to a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    Approve,
    Deny,
    Revoke,
    Cancel,
}

impl Act {
    /// By the action's name, without `-access-request`.
    // Hot path: no span.
    pub(crate) fn named(name: &str) -> Option<Act> {
        match name {
            "approve" => Some(Act::Approve),
            "deny" => Some(Act::Deny),
            "revoke" => Some(Act::Revoke),
            "cancel" => Some(Act::Cancel),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Act::Approve => "approve",
            Act::Deny => "deny",
            Act::Revoke => "revoke",
            Act::Cancel => "cancel",
        }
    }
}

/// Why nothing was decided.
#[derive(Debug, Clone)]
pub(crate) struct Undecided {
    pub code: ErrorCode,
    pub message: String,
}

impl Undecided {
    fn of(code: ErrorCode, message: impl Into<String>) -> Undecided {
        Undecided {
            code,
            message: message.into(),
        }
    }

    fn nothing_waits() -> Undecided {
        Undecided::of(
            codes::STS_AUTHZEN_0089,
            "There is no pending access request with that id in this realm.",
        )
    }
}

/// How a task ends, and by whom.
pub(super) struct End<'a> {
    pub status: &'static str,
    pub actor: &'a str,
    pub why: String,
    pub code: Option<ErrorCode>,
    /// Whether the task's claim is held.
    pub once: bool,
}

impl<'a> End<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of(
        status: &'static str,
        actor: &'a str,
        why: impl Into<String>,
    ) -> End<'a> {
        End {
            status,
            actor,
            why: why.into(),
            code: None,
            once: false,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn once(self) -> End<'a> {
        End { once: true, ..self }
    }
}

impl Requests {
    /// `task()`: as it is now, which is over once its time is.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn task(&self, id: &str) -> Option<Json> {
        let row = self.stores().tasks.get(id)?;
        if row["status"] != PENDING || whole(&row["expiresAt"]) > self.now() {
            return Some(row);
        }
        let end = End::of("expired", SERVICE, "it reached its expires_at");
        // Ended by somebody else meanwhile, it is what they made it.
        self.finish(id, &end, |_| {})
            .or_else(|| self.stores().tasks.get(id))
    }

    /// `finish()`: ends a task that waits, with what `edit` adds, and
    /// answers it. `None` where it does not wait any more.
    #[tracing::instrument(level = "debug", skip(self, end, edit))]
    pub(super) fn finish(
        &self,
        id: &str,
        end: &End<'_>,
        edit: impl FnOnce(&mut Json),
    ) -> Option<Json> {
        if !states().iter().skip(1).any(|one| *one == end.status) {
            return None;
        }
        let now = self.now();
        let stores = self.stores();
        let row = stores.change(id, |row| {
            if row["status"] != PENDING {
                return None;
            }
            edit(row);
            row["status"] = json!(end.status);
            row["finishedAt"] = json!(now);
            if end.once {
                row["decidedOnce"] = json!(true);
            }
            let until = whole(&row["approval"]["approvedUntil"]);
            row["keepUntil"] = json!(until.max(now + RETENTION_S));
            Some(row.clone())
        })??;
        stores.note(&row);
        let key = text(&row["idempotency"]["key"]);
        if !key.is_empty() {
            let kept = [("until", row["keepUntil"].clone())];
            stores.file(&key, with(&row["idempotency"]["row"], &kept));
        }
        let why = match end.why.as_str() {
            "" => String::new(),
            why => format!(": {why}"),
        };
        let detail = format!(
            "The access request {id} from {} (application \"{}\") is \
             {}{why}.",
            text(&row["requester"]),
            text(&row["application"]),
            end.status
        );
        self.audit(end.status, end.actor, detail, end.code);
        self.tell(&row);
        Some(row)
    }

    /// `approve()`: the approval, signed before it is written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn approve(
        &self,
        task: &Json,
        by: &Approver,
        why: String,
        once: bool,
    ) -> Option<Json> {
        let now = self.now();
        let is_emergency = by.door == "emergency";
        let until = approved_until(
            &task["terms"],
            whole(&task["requestedUntil"]),
            now,
            self.number("authzen.accessRequestMaxApprovalS"),
            is_emergency
                .then(|| self.number("authzen.accessRequestEmergencyS")),
        );
        let id = format!("apr_{}", crate::oauth::random_id(24));
        let mut approval = json!({ "id": id, "approvedAt": now,
            "approvedUntil": until, "approver": by.name(), "door": by.door,
            "revokedAt": 0 });
        let claims = approval_claims(task, &approval);
        let base = text(&task["base"]);
        match wait(self.sign(claims, &base, until - now)) {
            Ok(state) => approval["state"] = json!(state),
            Err(why) => tracing::error!(
                "{}authzen: an approval's state could not be signed, so the \
                 approval stands by id: {why}",
                tag(codes::STS_AUTHZEN_0140)
            ),
        }
        let end = End {
            once,
            ..End::of(APPROVED, by.name(), why)
        };
        let row = self.finish(&text(&task["id"]), &end, |row| {
            row["approval"] = approval;
            row["decidedBy"] = json!(by.name());
        })?;
        let filed = json!({ "task": row["id"], "until": row["keepUntil"] });
        self.stores().file(&By::Approval.key(&id), filed);
        Some(row)
    }

    /// `decidingOnce()`: what is done to a task that waits, by the one who
    /// holds its claim. Given back where it was not done, or not kept.
    #[tracing::instrument(level = "debug", skip(self, act))]
    fn deciding_once(
        &self,
        id: &str,
        act: impl FnOnce() -> Result<Json, Undecided>,
    ) -> Result<Json, Undecided> {
        let waits = || self.task(id).filter(|one| one["status"] == PENDING);
        // `act` says why nothing can be done to one that does not wait.
        let Some(task) = waits() else {
            return act();
        };
        let left = (whole(&task["expiresAt"]) - self.now()).max(0);
        let ttl_ms = (left + RETENTION_S + SLACK_S) as f64 * 1000.0;
        let claims = &self.shared.deps.claims;
        let asked = claims.claim(DECIDED, id, &realm::current_id(), ttl_ms);
        let claim = match wait(asked) {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) if waits().is_none() => return act(),
            Err(ClaimRefused::Held) => {
                return Err(Undecided::of(
                    codes::STS_AUTHZEN_0089,
                    "Somebody else is deciding this access request at this \
                     moment, so your decision was not taken. Read it again \
                     to see how it was decided.",
                ));
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}authzen: the decision of access request {id} could \
                     not be claimed ({why}); nothing was decided.",
                    tag(codes::STS_AUTHZEN_0161)
                );
                return Err(Undecided::of(
                    codes::STS_AUTHZEN_0161,
                    "The decision could not be recorded just now, so nothing \
                     was decided. Try again.",
                ));
            }
        };
        release_unless_committed(claims, &claim);
        let done = act();
        if done.is_err() {
            wait(claims.release(&claim.handle));
        }
        done
    }

    /// `decideOnce()` and `cancelByAdministratorOnce()`: the act, and the
    /// task as an administrator sees it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn act(
        &self,
        id: &str,
        act: Act,
        by: &Approver,
    ) -> Result<Json, Undecided> {
        let id = js_slice(id, MAX_ID);
        // The person is read once, before anything is claimed.
        let who = self.decider(by);
        let done = match act {
            Act::Revoke => self.revoke(&id, &who),
            Act::Cancel => self.deciding_once(&id, || {
                let why = "by an administrator";
                let end = End::of("cancelled", by.name(), why).once();
                self.finish(&id, &end, |_| {})
                    .ok_or_else(Undecided::nothing_waits)
            }),
            Act::Approve | Act::Deny => {
                self.deciding_once(&id, || self.decide(&id, act, &who))
            }
        };
        done.map(|task| view_of(&task))
    }

    /// `cancel()`, by the PEP that asked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn withdraw(
        &self,
        id: &str,
        actor: &str,
        why: &str,
    ) -> Result<Json, Undecided> {
        self.deciding_once(id, || {
            let end = End::of("cancelled", actor, why).once();
            self.finish(id, &end, |_| {})
                .ok_or_else(Undecided::nothing_waits)
        })
    }

    // `decide()`, but for a revocation.
    fn decide(
        &self,
        id: &str,
        act: Act,
        decider: &Decider,
    ) -> Result<Json, Undecided> {
        let by = &decider.by;
        let task = self.task(id).filter(|one| one["status"] == PENDING);
        let task = task.ok_or_else(Undecided::nothing_waits)?;
        self.may(&task, act, decider, action::APPROVE_ACCESS_REQUEST)?;
        let who = &by.username;
        let done = if act == Act::Approve {
            let why = format!("approved by {who} via the {}", by.door);
            self.approve(&task, by, why, true)
        } else {
            let why = format!("denied by {who} via the {}", by.door);
            let end = End::of("denied", who, why).once();
            self.finish(id, &end, |row| row["decidedBy"] = json!(who))
        };
        done.ok_or_else(Undecided::nothing_waits)
    }

    // What an approval was given for is over at once: every question that
    // carries it reads the task.
    fn revoke(&self, id: &str, who: &Decider) -> Result<Json, Undecided> {
        let by = &who.by;
        let is_live = |task: &Json| {
            task["status"] == APPROVED
                && task["approval"].is_object()
                && whole(&task["approval"]["revokedAt"]) == 0
        };
        let none = || {
            Undecided::of(
                codes::STS_AUTHZEN_0095,
                "There is no live approval with that id in this realm.",
            )
        };
        let task = self.task(id).filter(is_live).ok_or_else(none)?;
        let asked = if self.policy_names_revoke() {
            action::REVOKE_ACCESS_REQUEST
        } else {
            action::APPROVE_ACCESS_REQUEST
        };
        // A policy that permits the revocation needs to name nothing else.
        let first = action::REVOKE_ACCESS_REQUEST;
        if asked == first || self.may_decide(&task, who, first).is_err() {
            self.may(&task, Act::Revoke, who, asked)?;
        }
        let now = self.now();
        let row = self.stores().change(id, |row| {
            is_live(row).then(|| {
                row["approval"]["revokedAt"] = json!(now);
                row.clone()
            })
        });
        let row = row.flatten().ok_or_else(none)?;
        let detail = format!(
            "The approval of {id} was revoked by {} via the {}; a \
             re-evaluation carrying it is not approved from now on.",
            by.username, by.door
        );
        self.audit("revoked", &by.username, detail, None);
        Ok(row)
    }

    fn may(
        &self,
        task: &Json,
        act: Act,
        who: &Decider,
        asked: &str,
    ) -> Result<(), Undecided> {
        let Err(why) = self.may_decide(task, who, asked) else {
            return Ok(());
        };
        let by = &who.by;
        let code = codes::STS_AUTHZEN_0088;
        let detail = format!(
            "The access-control policy refused {} the {} of {} (via {}): {}",
            by.username,
            act.name(),
            text(&task["id"]),
            by.door,
            js_slice(&why, 300)
        );
        self.audit("approver-refused", &by.username, detail, Some(code));
        let named = match act {
            Act::Revoke => action::REVOKE_ACCESS_REQUEST,
            _ => action::APPROVE_ACCESS_REQUEST,
        };
        Err(Undecided::of(
            code,
            format!(
                "The access-control policy does not let you decide this \
                 request (action {named} on {}). {why}",
                resource::AUTHZEN_ACCESS_REQUEST
            ),
        ))
    }
}
