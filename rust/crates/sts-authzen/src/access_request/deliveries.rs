// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHEN A CALLBACK IS SENT, TRIED AGAIN AND GIVEN UP (`deliver()`,
//! `settleDelivery()`, `giveUp()`). Every step is one change of the task's
//! row, made where the row is held: a sender first marks the delivery as in
//! flight ([`Sending::take`]), dials with nothing held, and then writes what
//! came of it on the row as it is by then ([`Sending::settle`]).
//!
//! A mark that nobody settles, since its sender died, lapses, and the job
//! sends again: a callback may arrive twice and is not lost.

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_xacml::js::js_slice;

use super::asked::Tries;
use super::{text, whole, PENDING};

const BACKOFF_CAP_S: i64 = 86_400;
/// The least time a sender is given before another may try.
pub const INFLIGHT_MIN_S: i64 = 120;
/// How often the job looks.
pub const JOB_EVERY_S: i64 = 60;

/// One event of one task, or of the bundle its first item carries the
/// callback of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sending {
    pub bundle: bool,
    pub event: String,
}

/// What the endpoint, or the way to it, answered.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub ok: bool,
    /// 0 where there was no answer.
    pub status: u16,
    /// Whether no answer is one that may be had later.
    pub may_return: bool,
    pub why: String,
}

/// What came of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    Delivered,
    Later,
    /// After so many tries of so many.
    GivenUp {
        tried: usize,
        most: i64,
    },
}

impl Settled {
    /// The code the attempt is kept under.
    // Hot path: no span.
    pub fn code(self) -> Option<ErrorCode> {
        match self {
            Settled::Delivered => None,
            Settled::Later => Some(codes::STS_AUTHZEN_0091),
            Settled::GivenUp { .. } => Some(codes::STS_AUTHZEN_0135),
        }
    }
}

fn is_over(delivery: &Value) -> bool {
    matches!(delivery["state"].as_str(), Some("delivered" | "failed"))
}

fn tried(delivery: &Value) -> usize {
    delivery["attempts"].as_array().map_or(0, Vec::len)
}

fn wait_after(backoff_s: i64, n: i64) -> i64 {
    let first = Tries::of(1, backoff_s).backoff_s;
    let doubled = u32::try_from(n - 1).unwrap_or(0).min(20);
    (first << doubled).min(BACKOFF_CAP_S)
}

impl Sending {
    /// The end of a task itself.
    // Hot path: no span.
    pub fn of_task(row: &Value) -> Sending {
        Sending {
            bundle: false,
            event: text(&row["status"]),
        }
    }

    /// The state of the bundle whose callback a task carries.
    // Hot path: no span.
    pub fn of_bundle(event: &str) -> Sending {
        Sending {
            bundle: true,
            event: event.to_string(),
        }
    }

    /// The callback this is sent to, null for none.
    // Hot path: no span.
    pub fn callback<'a>(&self, row: &'a Value) -> &'a Value {
        let name = if self.bundle {
            "bundleCallback"
        } else {
            "callback"
        };
        &row[name]
    }

    /// Whether the event is an end, and one the callback asked for.
    // Hot path: no span.
    pub fn is_wanted(&self, row: &Value) -> bool {
        let events = self.callback(row)["events"].as_array();
        !self.event.is_empty()
            && self.event != PENDING
            && events.is_some_and(|all| all.iter().any(|e| *e == self.event))
    }

    /// The record of this delivery, once there is one.
    // Hot path: no span.
    pub fn record<'a>(&self, row: &'a Value) -> Option<&'a Value> {
        if self.bundle {
            return row["bundleDeliveries"].get(&self.event);
        }
        let own = Some(&row["callbackDelivery"]).filter(|one| one.is_object());
        own.filter(|one| {
            let of = text(&one["forStatus"]);
            of.is_empty() || of == self.event
        })
    }

    /// `callbackDue()`: whether somebody should send it now.
    #[tracing::instrument(level = "debug", skip(row))]
    pub fn is_due(&self, row: &Value, now: i64) -> bool {
        self.is_wanted(row)
            && self.record(row).is_none_or(|one| {
                let is_waiting = tried(one) > 0 && whole(&one["nextAt"]) > now;
                let is_flying = whole(&one["inflightUntil"]) > now;
                !is_over(one) && !is_flying && !is_waiting
            })
    }

    /// Whether it is wanted and neither delivered nor given up.
    #[tracing::instrument(level = "debug", skip(row))]
    pub fn is_outstanding(&self, row: &Value) -> bool {
        self.is_wanted(row) && !self.record(row).is_some_and(is_over)
    }

    fn tries(&self, row: &Value, realm: Tries) -> Tries {
        let callback = self.callback(row);
        let or = |name: &str, otherwise: i64| match whole(&callback[name]) {
            0 => otherwise,
            n => n,
        };
        Tries::of(
            or("attempts", realm.attempts),
            or("backoffS", realm.backoff_s),
        )
    }

    /// `horizonS()`: how long every try together may take.
    #[tracing::instrument(level = "debug", skip(row))]
    pub fn horizon_s(&self, row: &Value, realm: Tries) -> i64 {
        let tries = self.tries(row, realm);
        let each = |n| {
            wait_after(tries.backoff_s, n).max(INFLIGHT_MIN_S) + JOB_EVERY_S
        };
        JOB_EVERY_S + (1..=tries.attempts).map(each).sum::<i64>()
    }

    /// `ensureDelivery()`: the record, made where there is none. That of
    /// another end of the same task is put aside.
    fn made<'a>(
        &self,
        row: &'a mut Value,
        tries: Tries,
        now: i64,
    ) -> &'a mut Value {
        let mut fresh = json!({
            "forStatus": self.event, "state": "pending", "attempts": [],
            "nextAt": 0, "inflightUntil": 0, "bound": tries.attempts,
            "backoffS": tries.backoff_s
        });
        if self.bundle {
            fresh["since"] = json!(now);
            if !row["bundleDeliveries"].is_object() {
                row["bundleDeliveries"] = json!({});
            }
            let held = &mut row["bundleDeliveries"][self.event.as_str()];
            if !held.is_object() {
                *held = fresh;
            }
            return held;
        }
        if self.record(row).is_none() {
            let other = row["callbackDelivery"].take();
            let of = text(&other["forStatus"]);
            if !of.is_empty() {
                if !row["otherDeliveries"].is_object() {
                    row["otherDeliveries"] = json!({});
                }
                row["otherDeliveries"][of] = other;
            }
            row["callbackDelivery"] = fresh;
        }
        &mut row["callbackDelivery"]
    }

    /// Marks it as in flight, and says whether this sender is the one to
    /// send it.
    #[tracing::instrument(level = "debug", skip(row))]
    pub fn take(&self, row: &mut Value, realm: Tries, now: i64) -> bool {
        if !self.is_due(row, now) {
            return false;
        }
        let tries = self.tries(row, realm);
        let until = now + tries.backoff_s.max(INFLIGHT_MIN_S);
        let one = self.made(row, tries, now);
        one["inflightUntil"] = json!(until);
        one["nextAt"] = json!(until);
        one["state"] = json!("pending");
        one["bound"] = json!(tries.attempts);
        one["backoffS"] = json!(tries.backoff_s);
        true
    }

    /// Writes what came of an attempt.
    #[tracing::instrument(level = "debug", skip(row))]
    pub fn settle(
        &self,
        row: &mut Value,
        out: &Outcome,
        realm: Tries,
        now: i64,
    ) -> Settled {
        let tries = self.tries(row, realm);
        let one = self.made(row, tries, now);
        let most = whole(&one["bound"]).max(1);
        let count = tried(one) + 1;
        let is_open = i64::try_from(count).unwrap_or(i64::MAX) < most;
        let may_return = out.status >= 500 || out.status == 0 && out.may_return;
        let settled = if out.ok {
            Settled::Delivered
        } else if may_return && is_open {
            Settled::Later
        } else {
            Settled::GivenUp { tried: count, most }
        };
        let code = settled.code().map_or("", |code| code.as_str());
        let attempt = json!({ "at": now, "status": out.status, "ok": out.ok,
                              "why": js_slice(&out.why, 300), "code": code });
        if let Some(all) = one["attempts"].as_array_mut() {
            all.push(attempt);
            let kept = usize::try_from(most).unwrap_or(1);
            all.drain(..all.len().saturating_sub(kept));
        }
        let backoff_s = whole(&one["backoffS"]);
        let n = i64::try_from(count).unwrap_or(1);
        let (state, next) = match settled {
            Settled::Delivered => ("delivered", 0),
            Settled::Later => ("pending", now + wait_after(backoff_s, n)),
            Settled::GivenUp { .. } => ("failed", 0),
        };
        one["state"] = json!(state);
        one["nextAt"] = json!(next);
        one["inflightUntil"] = json!(0);
        settled
    }

    /// Ends one that was not delivered while there was time, and says after
    /// how many tries of how many.
    #[tracing::instrument(level = "debug", skip(row))]
    pub fn give_up(
        &self,
        row: &mut Value,
        realm: Tries,
        now: i64,
    ) -> (usize, i64) {
        let tries = self.tries(row, realm);
        let one = self.made(row, tries, now);
        one["state"] = json!("failed");
        one["nextAt"] = json!(0);
        one["inflightUntil"] = json!(0);
        (tried(one), whole(&one["bound"]).max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: Tries = Tries {
        attempts: 2,
        backoff_s: 60,
    };

    fn finished() -> Value {
        json!({ "id": "arq_1", "status": "approved",
                "callback": { "endpoint": "https://a/cb", "attempts": 2,
                              "backoffS": 60, "events": ["approved"] } })
    }

    fn unreachable() -> Outcome {
        Outcome {
            may_return: true,
            why: "refused".into(),
            ..Outcome::default()
        }
    }

    #[test]
    fn one_sender_at_a_time_and_no_more_tries_than_allowed() {
        let mut row = finished();
        let sending = Sending::of_task(&row);
        assert!(sending.take(&mut row, REALM, 1000));
        assert!(!sending.take(&mut row, REALM, 1001), "in flight");
        let out = unreachable();
        assert_eq!(sending.settle(&mut row, &out, REALM, 1002), Settled::Later);
        assert!(!sending.is_due(&row, 1003), "it waits");
        assert!(sending.take(&mut row, REALM, 1062));
        assert_eq!(
            sending.settle(&mut row, &out, REALM, 1063),
            Settled::GivenUp { tried: 2, most: 2 }
        );
        assert!(!sending.is_due(&row, i64::MAX));
        assert!(!sending.is_outstanding(&row));
    }

    #[test]
    fn a_sender_that_died_is_followed_by_another() {
        let mut row = finished();
        let sending = Sending::of_task(&row);
        assert!(sending.take(&mut row, REALM, 1000));
        assert!(sending.take(&mut row, REALM, 1000 + INFLIGHT_MIN_S));
    }

    #[test]
    fn a_refusal_is_not_tried_again() {
        let mut row = finished();
        let sending = Sending::of_task(&row);
        let out = Outcome {
            status: 404,
            ..Outcome::default()
        };
        assert!(sending.take(&mut row, REALM, 1000));
        assert_eq!(
            sending.settle(&mut row, &out, REALM, 1001),
            Settled::GivenUp { tried: 1, most: 2 }
        );
    }

    #[test]
    fn an_event_nobody_asked_for_is_not_sent() {
        let mut row = finished();
        row["status"] = json!("denied");
        assert!(!Sending::of_task(&row).take(&mut row, REALM, 1));
    }

    #[test]
    fn each_wait_is_twice_the_last_up_to_a_day() {
        assert_eq!(wait_after(60, 1), 60);
        assert_eq!(wait_after(60, 3), 240);
        assert_eq!(wait_after(60, 20), BACKOFF_CAP_S);
    }
}
