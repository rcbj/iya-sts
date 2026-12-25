// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What has been used of a grant's limits (`gnap/gnap_spend.ts`): one total
//! for each grant, access type and identifier, counted across every token of
//! the grant.
//!
//! The totals are rows every node spends in ([`SharedTotals`]), under one
//! lock each, so operations at any number of nodes together stay within a
//! limit. A row outlives no grant: [`SharedTotals::purge`] deletes it.

use std::future::Future;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_store::risk::budgets::{BudgetTables, Spend, Spent};
use sts_store::{StoreError, StoreResult};

use crate::js;
use crate::limits::{self, Period};

const DEFAULT_HOLD_S: i64 = 86_400;
/// The rows' scope, as every node names it.
pub const SCOPE: &str = "gnap.spend";

/// An operation the limits do not allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendRefusal {
    pub code: ErrorCode,
    pub why: String,
    pub status: u16,
    pub error: &'static str,
}

/// What a total holds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Totals {
    /// The number of the interval's period it is of.
    pub period: i64,
    /// In millionths.
    pub amount: i128,
    pub count: i64,
    /// When no token of the grant is left to present.
    pub expires_at: i64,
}

/// What one operation adds to a total, and how far it may go.
#[derive(Debug, Clone, PartialEq)]
pub struct Ask {
    pub key: String,
    pub period: i64,
    pub amount: i128,
    pub count: i64,
    pub limit_amount: Option<i128>,
    pub limit_count: Option<f64>,
    pub expires_at: i64,
}

/// What was added, for handing back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub key: String,
    pub period: i64,
    pub amount: i128,
    pub count: i64,
}

/// The totals could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unread;

/// The running totals.
pub trait Ledger: Send + Sync {
    /// Read the total of `ask.key`, apply [`add`] and store what it answers:
    /// ONE atomic operation outside any unit of work. `None` when the
    /// operation would pass a limit, and then nothing is stored.
    fn add(
        &self,
        ask: &Ask,
    ) -> impl Future<Output = Result<Option<Totals>, Unread>> + Send;
    /// Apply [`take_back`], as one atomic operation too: whether it did.
    fn take_back(&self, added: &Added) -> impl Future<Output = bool> + Send;
}

/// The total after an operation, or `None` when it would pass a limit or the
/// total is already of a later period.
#[tracing::instrument(level = "debug", skip_all)]
pub fn add(held: Option<&Totals>, ask: &Ask) -> Option<Totals> {
    let same = match held {
        Some(held) if held.period > ask.period => return None,
        Some(held) if held.period == ask.period => Some(held),
        _ => None,
    };
    let amount = same.map_or(0, |h| h.amount).checked_add(ask.amount)?;
    let count = same.map_or(0, |h| h.count).checked_add(ask.count)?;
    if ask.limit_amount.is_some_and(|limit| amount > limit)
        || ask.limit_count.is_some_and(|limit| count as f64 > limit)
    {
        return None;
    }
    Some(Totals {
        period: ask.period,
        amount,
        count,
        expires_at: held.map_or(0, |h| h.expires_at).max(ask.expires_at),
    })
}

/// The total with an operation handed back, or `None` when a new period has
/// begun or it holds less than that.
#[tracing::instrument(level = "debug", skip_all)]
pub fn take_back(held: &Totals, added: &Added) -> Option<Totals> {
    (held.period == added.period
        && held.amount >= added.amount
        && held.count >= added.count)
        .then(|| Totals {
            amount: held.amount - added.amount,
            count: held.count - added.count,
            ..*held
        })
}

/// The totals of one realm, in the rows every node spends in.
pub struct SharedTotals<'a> {
    pub tables: &'a dyn BudgetTables,
    pub realm: String,
    /// A key as every node names it in the store: `(scope, key)`.
    pub digest: &'a (dyn Fn(&str, &str) -> String + Send + Sync),
}

impl SharedTotals<'_> {
    /// `None` for an amount no row can hold.
    fn row(&self, added: &Added) -> Option<Spend> {
        Some(Spend {
            scope: SCOPE,
            realm: self.realm.clone(),
            key: (self.digest)(SCOPE, &added.key),
            period: added.period,
            amount: i64::try_from(added.amount).ok()?,
            count: added.count,
            limit: None,
            expires_at: 0,
        })
    }

    /// Deletes the totals of grants that have ended, of which no token can
    /// be presented: how many.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn purge(&self) -> StoreResult<u64> {
        self.tables.purge_budgets(SCOPE, &self.realm).await
    }
}

fn not_counted(why: &StoreError) -> Unread {
    tracing::error!(
        "{}gnap: the store could not be asked to spend against a grant's \
         limits: {why}. The operation is refused.",
        tag(codes::STS_CLUSTER_0162)
    );
    Unread
}

impl Ledger for SharedTotals<'_> {
    async fn add(&self, ask: &Ask) -> Result<Option<Totals>, Unread> {
        let added = Added {
            key: ask.key.clone(),
            period: ask.period,
            amount: ask.amount,
            count: ask.count,
        };
        let Some(mut row) = self.row(&added) else {
            // More than any row holds, so more than a limit allows it.
            return Ok(None);
        };
        // A limit of more than a row holds is one no total can pass.
        let most = ask
            .limit_amount
            .map_or(i64::MAX, |limit| i64::try_from(limit).unwrap_or(i64::MAX));
        // A count is whole: of 2.5 operations, two are allowed.
        let times = ask.limit_count.map_or(i64::MAX, |n| n.floor() as i64);
        row.limit = Some((most, times));
        row.expires_at = ask.expires_at.saturating_mul(1000);
        let all = [row];
        match self.tables.spend(&all).await {
            Ok(Spent::All(came_to)) => {
                let total = came_to.first().ok_or(Unread)?;
                Ok(Some(Totals {
                    period: ask.period,
                    amount: i128::from(total.0),
                    count: total.1,
                    expires_at: ask.expires_at,
                }))
            }
            Ok(Spent::Over(_)) => Ok(None),
            Err(why) => Err(not_counted(&why)),
        }
    }

    async fn take_back(&self, added: &Added) -> bool {
        let Some(row) = self.row(added) else {
            return false;
        };
        match self.tables.refund(&[row]).await {
            Ok(done) => done == 1,
            Err(why) => {
                tracing::error!(
                    "{}gnap: what was spent against a grant's limits could \
                     not be handed back: {why}",
                    tag(codes::STS_CLUSTER_0163)
                );
                false
            }
        }
    }
}

/// `keyOf()`: what a total is kept under.
// A hot path, one string: no span.
pub fn key_of(grant: &str, right: &Json) -> String {
    format!(
        "{grant}\n{}\n{}",
        js::or_empty(right.get("type")),
        js::or_empty(right.get("identifier"))
    )
}

/// What [`check`] read of an operation the limits' conditions allow.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Checked {
    pub period: i64,
    /// The period's start and end, for a right with an interval.
    pub span: Option<(Option<i64>, Option<i64>)>,
    /// In millionths.
    pub units: i128,
}

fn no(code: ErrorCode, why: String) -> SpendRefusal {
    SpendRefusal {
        code,
        why,
        status: 403,
        error: "insufficient_scope",
    }
}

fn quoted(value: Option<&Json>) -> String {
    match value.and_then(Json::as_str) {
        Some(text) => format!("\"{text}\""),
        None => "nobody named".to_string(),
    }
}

/// `check()`: an operation against the limits' conditions, before anything
/// is counted.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check(
    limits: &Json,
    operation: &Json,
    now: i64,
) -> Result<Checked, SpendRefusal> {
    if let Some(window) = limits.get("window").filter(|w| js::truthy(w)) {
        let end = |name: &str| window[name].as_str().map(limits::time_of);
        let (from, to) = (end("notBefore"), end("notAfter"));
        // An end nobody can read bounds nothing, so nothing is allowed.
        let unread = from == Some(None) || to == Some(None);
        if unread
            || from.flatten().is_some_and(|at| now < at)
            || to.flatten().is_some_and(|at| now >= at)
        {
            return Err(no(
                codes::STS_GNAP_0871,
                format!(
                    "the operation is outside the window the token's limits \
                     allow ({}).",
                    js::stringify(window)
                ),
            ));
        }
    }
    let mut checked = Checked {
        period: 0,
        span: None,
        units: 0,
    };
    if let Some(text) = limits.get("interval").and_then(Json::as_str) {
        let period = limits::interval_of(text)
            .map_or(Period::After, |one| limits::period_at(&one, now));
        let outside = match period {
            Period::Within { index, start, end } => {
                checked.period = index;
                checked.span = Some((start, end));
                None
            }
            Period::Before => Some("before the start"),
            Period::After => Some("after the last repetition"),
        };
        if let Some(outside) = outside {
            return Err(no(
                codes::STS_GNAP_0871,
                format!(
                    "the operation is {outside} of the interval the token's \
                     limits allow ({text})."
                ),
            ));
        }
    }
    if let Some(receivers) = limits::receivers_of(limits) {
        let receiver = operation.get("receiver");
        let named = receiver
            .and_then(Json::as_str)
            .is_some_and(|one| receivers.iter().any(|r| r == one));
        if !named {
            return Err(no(
                codes::STS_GNAP_0872,
                format!(
                    "the token's limits allow operations for {} only, and \
                     this one is for {}.",
                    receivers.join(", "),
                    quoted(receiver)
                ),
            ));
        }
    }
    let amount = operation.get("amount");
    if let Some(amount) = amount {
        checked.units = limits::units(amount).ok_or_else(|| SpendRefusal {
            code: codes::STS_GNAP_0874,
            why: "the operation's amount is not a non-negative decimal."
                .to_string(),
            status: 400,
            error: "invalid_request",
        })?;
    }
    let currency = operation.get("currency");
    if limits.get("amount").is_some()
        && (amount.is_none() || currency != limits.get("currency"))
    {
        let states = if amount.is_none() {
            "states no amount".to_string()
        } else {
            let named = js::or_empty(currency);
            let named = if named.is_empty() {
                "no currency"
            } else {
                &named
            };
            format!("is in {named}")
        };
        return Err(no(
            codes::STS_GNAP_0873,
            format!(
                "the token's limits count amounts in {}, and this operation \
                 {states}.",
                js::string_of(limits.get("currency"))
            ),
        ));
    }
    Ok(checked)
}

/// An operation that was counted.
#[derive(Debug, Clone, PartialEq)]
pub struct Counted {
    pub added: Added,
    pub amount: Option<String>,
    pub currency: Option<Json>,
    pub count: i64,
    pub remaining_amount: Option<String>,
    pub remaining_count: Option<f64>,
    /// The period's start and end, in seconds, when it has an end.
    pub period: Option<(Option<i64>, i64)>,
}

/// `spend()`: count one operation against a right's limits.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn spend(
    ledger: &impl Ledger,
    grant: &str,
    right: &Json,
    operation: &Json,
    expires_at: i64,
    now: i64,
) -> Result<Counted, SpendRefusal> {
    let limits = &right["limits"];
    let checked = check(limits, operation, now)?;
    // A limit nobody can read leaves nothing to spend.
    let limit_amount = limits
        .get("amount")
        .map(|amount| limits::units(amount).unwrap_or(-1));
    let limit_count = limits.get("count").and_then(Json::as_f64);
    let ask = Ask {
        key: key_of(grant, right),
        period: checked.period,
        amount: limit_amount.map_or(0, |_| checked.units),
        count: 1,
        limit_amount,
        limit_count,
        expires_at: if expires_at > now {
            expires_at
        } else {
            now + DEFAULT_HOLD_S
        },
    };
    let ends = checked.span.and_then(|(start, end)| Some((start, end?)));
    let totals = match ledger.add(&ask).await {
        Ok(Some(totals)) => totals,
        Ok(None) => {
            let until = ends.map_or_else(String::new, |(_, end)| {
                format!(" for the period ending {}", limits::date_text(end))
            });
            return Err(no(
                codes::STS_GNAP_0870,
                format!("the operation would pass the token's limits{until}."),
            ));
        }
        Err(Unread) => {
            return Err(SpendRefusal {
                code: codes::STS_GNAP_0875,
                why: "the running totals could not be read, so the operation \
                      is refused."
                    .to_string(),
                status: 503,
                error: "temporarily_unavailable",
            })
        }
    };
    Ok(Counted {
        added: Added {
            key: ask.key,
            period: ask.period,
            amount: ask.amount,
            count: ask.count,
        },
        amount: limit_amount.map(|_| limits::decimal(totals.amount)),
        currency: limit_amount.and(limits.get("currency").cloned()),
        count: totals.count,
        remaining_amount: limit_amount
            .map(|limit| limits::decimal(limit - totals.amount)),
        remaining_count: limit_count.map(|limit| limit - totals.count as f64),
        period: ends,
    })
}

/// `refund()`: hand back what an operation that failed had counted.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn refund(ledger: &impl Ledger, added: &Added) -> bool {
    if added.key.is_empty() {
        return false;
    }
    let back = ledger.take_back(added).await;
    if !back {
        tracing::warn!(
            code = %codes::STS_GNAP_0877,
            "gnap: a spend could not be refunded (a new period began, or the \
             store could not be asked)."
        );
    }
    back
}
