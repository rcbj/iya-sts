// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! When the grace for Kerberos keys derived with too few iterations began,
//! recorded once per realm, and who still holds one: the body of the job
//! `krb5.s2k-grace` (`kerberos/krb5_s2k_grace.js`, #2618).
//!
//! The scheduler runs [`S2kGrace::run_once`] every five minutes in each
//! realm; nothing here repeats by itself.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::ndr::iso_ms;
use crate::ports::{KdcClock, KdcSettings};
use crate::trusts::iso_to_ms;

/// The job's id.
pub const JOB: &str = "krb5.s2k-grace";
/// The scope of the claim that decides who records the start.
pub const CLAIM_SCOPE: &str = "krb5.s2k-grace.start";
/// Held once the instant is written, long enough for the change log to
/// carry the row to every node.
pub const CLAIM_MS: f64 = 600_000.0;
const DAY_MS: f64 = 86_400_000.0;

/// One realm's half of the job.
pub trait GraceRealm: Send + Sync {
    /// The trust realm's id.
    fn id(&self) -> String;
    /// The KDC here is a product one, which refuses such a key in the end.
    fn product_kdc(&self) -> bool;
    /// Would a record written here survive a restart?
    fn durable(&self) -> bool;
    /// The record `{ at }` of `krb5.s2kGraceStart`, as stored.
    fn record(&self) -> Option<Json>;
    /// Records the start. The next run reads it, never this one (D17).
    fn write(&self, record: Json) -> Result<(), String>;
    /// Brings this process's copy up to the change log.
    fn catch_up(&self) -> BoxFuture<'_, Result<(), String>>;
    /// The people whose keys are below the count a new key gets.
    fn outdated(&self) -> Result<Vec<String>, String>;
}

/// The grace as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Grace {
    /// Empty when the start is not recorded.
    pub started_at: String,
    pub days: i64,
    pub ends_at: String,
    pub passed: bool,
}

/// The recorded start, when it is one.
fn started_at(record: Option<Json>) -> Option<(String, i64)> {
    let at = record?["at"].as_str()?.to_string();
    let ms = iso_to_ms(&at)?;
    Some((at, ms))
}

fn grace_of(
    start: Option<(String, i64)>,
    settings: &dyn KdcSettings,
    now_ms: i64,
) -> Grace {
    // A setting that is no number is no grace.
    let days = settings.number("krb5.s2kIterationsGraceDays").floor();
    let days = if days > 0.0 { days } else { 0.0 };
    let Some((started_at, ms)) = start else {
        return Grace {
            days: days as i64,
            ..Grace::default()
        };
    };
    let ends = ms + (days * DAY_MS) as i64;
    Grace {
        started_at,
        days: days as i64,
        ends_at: iso_ms(ends),
        passed: now_ms >= ends,
    }
}

/// `state()`: the grace of a realm at an instant.
#[tracing::instrument(level = "debug", skip_all)]
pub fn state(
    realm: &dyn GraceRealm,
    settings: &dyn KdcSettings,
    now_ms: i64,
) -> Grace {
    grace_of(started_at(realm.record()), settings, now_ms)
}

/// `offReason()`: why the job does not run in a realm, or empty.
#[tracing::instrument(level = "debug", skip_all)]
pub fn off_reason(realm: &dyn GraceRealm) -> &'static str {
    if realm.durable() {
        ""
    } else {
        "minted state does not persist in this process, so the start would \
         be recorded again after a restart; nothing is refused"
    }
}

/// What `startOnce()` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Started {
    /// The start would not survive a restart here.
    Off,
    /// Another process is recording it.
    Busy,
    Already(String),
    Now(String),
}

/// The job, one per process: it remembers the day each realm was last
/// counted, bounded by the realms.
#[derive(Default)]
pub struct S2kGrace {
    // realm: only which log lines were said.
    summarised: Mutex<HashMap<String, String>>,
}

impl S2kGrace {
    /// A job that has counted nobody yet.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new() -> Self {
        S2kGrace::default()
    }

    /// `startOnce()`: records the instant the grace began. The claim is the
    /// one atomic step, so of two processes one writes; the record is read
    /// again after it, for one that wrote before this process looked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn start_once(
        &self,
        realm: &dyn GraceRealm,
        claims: &dyn Claims,
        clock: &dyn KdcClock,
        settings: &dyn KdcSettings,
    ) -> Result<Started, String> {
        if !realm.durable() {
            return Ok(Started::Off);
        }
        if let Some((at, _)) = started_at(realm.record()) {
            return Ok(Started::Already(at));
        }
        let id = realm.id();
        let claim = match claims.claim(CLAIM_SCOPE, &id, &id, CLAIM_MS).await {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) => return Ok(Started::Busy),
            Err(ClaimRefused::Store(why)) => {
                tracing::debug!("Caught in start_once(): {why}");
                return Ok(Started::Busy);
            }
        };
        if let Err(why) = realm.catch_up().await {
            // The grace may have begun on another node: beginning it again
            // would move its end. The next turn asks again.
            tracing::debug!("Caught in start_once(): {why}");
            claims.release(&claim.handle).await;
            return Ok(Started::Busy);
        }
        if let Some((at, _)) = started_at(realm.record()) {
            claims.release(&claim.handle).await;
            return Ok(Started::Already(at));
        }
        let now = clock.now_ms();
        let at = iso_ms(now);
        if let Err(why) = realm.write(json!({ "at": at })) {
            // Given back only when nothing was written, so that another
            // process may try.
            claims.release(&claim.handle).await;
            return Err(why);
        }
        let grace = grace_of(Some((at.clone(), now)), settings, now);
        tracing::info!(
            "krb5: the grace for Kerberos keys derived below \
             krb5.s2kIterations began in realm {id} at {at}; from {} ({} \
             day(s)) a product KDC refuses such a key until the person \
             signs in on the web once.",
            grace.ends_at,
            grace.days
        );
        Ok(Started::Now(at))
    }

    /// `runOnce()`: the job's body in one realm, answering its summary.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn run_once(
        &self,
        realm: &dyn GraceRealm,
        claims: &dyn Claims,
        clock: &dyn KdcClock,
        settings: &dyn KdcSettings,
    ) -> Result<String, String> {
        if !realm.product_kdc() {
            return Ok("development KDC: nothing is refused".to_string());
        }
        let id = realm.id();
        let started = self
            .start_once(realm, claims, clock, settings)
            .await
            .inspect_err(|why| {
                tracing::error!(
                    "{}krb5: the start of the grace for old-count Kerberos \
                     keys could not be recorded in realm {id} ({why}); the \
                     next run tries again, and nothing is refused meanwhile.",
                    tag(codes::STS_KRB_0269)
                );
            })?;
        let at = match started {
            Started::Off => return Ok("not durable here".to_string()),
            Started::Busy => {
                return Ok("another process is recording the start".to_string())
            }
            Started::Already(at) | Started::Now(at) => at,
        };
        let now = clock.now_ms();
        let start = iso_to_ms(&at).map(|ms| (at, ms));
        let grace = grace_of(start, settings, now);
        let day = iso_ms(now)[..10].to_string();
        if !self.first_today(&id, day) {
            return Ok(format!(
                "grace began {}, ends {}",
                grace.started_at, grace.ends_at
            ));
        }
        let names = realm.outdated()?;
        if !names.is_empty() {
            let sample: Vec<&str> =
                names.iter().take(5).map(String::as_str).collect();
            tracing::info!(
                "krb5: {} person(s) in realm {id} hold Kerberos keys \
                 derived below krb5.s2kIterations ({}{}); {}{} until they \
                 sign in on the web once.",
                names.len(),
                sample.join(", "),
                if names.len() > 5 { ", ..." } else { "" },
                if grace.passed {
                    "they are refused since "
                } else {
                    "they are refused from "
                },
                grace.ends_at
            );
        }
        Ok(format!(
            "{} person(s) below the count; {}{}",
            names.len(),
            if grace.passed {
                "refused since "
            } else {
                "refused from "
            },
            grace.ends_at
        ))
    }

    /// Marks a realm counted today; false when it already was.
    fn first_today(&self, id: &str, day: String) -> bool {
        let mut held = self
            .summarised
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        held.insert(id.to_string(), day.clone()) != Some(day)
    }
}
