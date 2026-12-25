// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TOTALS EVERY NODE SPENDS AGAINST (`sts_cluster_budgets`, the budgets of
//! `cluster/cluster_counters.js`): an amount and a count in a period, held
//! to a limit under the row's lock, so two nodes that race for the last
//! place cannot both have it.
//!
//! **SEVERAL ROWS ARE SPENT TOGETHER OR NOT AT ALL.** What is counted for a
//! person and for their realm is one transaction, and a refusal by either
//! leaves nothing to give back.
//!
//! A row holds one period. A newer one starts it again; a spend in an older
//! one is refused, and a refund in one is a refund of nothing.

use std::collections::HashMap;

use super::sql::{either, n, t, Held};
use crate::dialect::{MARIADB_NOW, POSTGRES_NOW};
use crate::driver::{Fault, StoreError, StoreFuture, StoreResult};

/// One row's spend. `key` is as the store names it: a digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
    pub scope: &'static str,
    pub realm: String,
    pub key: String,
    pub period: i64,
    pub amount: i64,
    pub count: i64,
    /// The most the row may come to, an amount and a count; `None` for no
    /// limit, and `i64::MAX` for none on one of the two.
    pub limit: Option<(i64, i64)>,
    /// When the row may be deleted, in milliseconds.
    pub expires_at: i64,
}

impl Spend {
    /// What the row comes to with this, from the period, amount and count
    /// it holds; `None` for more than it may.
    fn on(&self, held: Option<(i64, i64, i64)>) -> Option<(i64, i64)> {
        let (amount, count) = match held {
            Some((period, ..)) if period > self.period => return None,
            Some((period, amount, count)) if period == self.period => {
                (amount, count)
            }
            _ => (0, 0),
        };
        let amount = amount.checked_add(self.amount)?;
        let count = count.checked_add(self.count)?;
        self.limit
            .is_none_or(|(most, times)| amount <= most && count <= times)
            .then_some((amount, count))
    }
}

/// What a set of spends came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Spent {
    /// All of them: the amount and the count each row came to.
    All(Vec<(i64, i64)>),
    /// None of them: this one, by its place in the set, would pass its
    /// limit.
    Over(usize),
}

impl Default for Spent {
    fn default() -> Spent {
        Spent::All(Vec::new())
    }
}

/// The totals.
pub trait BudgetTables: Send + Sync {
    fn spend<'a>(&'a self, all: &'a [Spend]) -> StoreFuture<'a, Spent>;
    /// Takes spends back, each where its row still holds that period and as
    /// much. Answers how many it did.
    fn refund<'a>(&'a self, all: &'a [Spend]) -> StoreFuture<'a, u64>;
    /// Deletes the rows of a scope whose end has passed.
    fn purge_budgets<'a>(
        &'a self,
        scope: &'a str,
        realm: &'a str,
    ) -> StoreFuture<'a, u64>;
}

const ROW: &str = "scope = ? AND realm = ? AND key = ?";
const QUOTED_ROW: &str = "scope = ? AND realm = ? AND `key` = ?";

fn now(postgres: bool) -> &'static str {
    either(postgres, POSTGRES_NOW, MARIADB_NOW)
}

/// Every row locked in the order given, which every caller keeps, then all
/// of them written or none.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn spend<H: Held>(
    held: &mut H,
    process: &str,
    all: &[Spend],
) -> StoreResult<Spent> {
    let now = now(H::POSTGRES);
    let columns = either(
        H::POSTGRES,
        crate::written!(
            POSTGRES,
            "sts_cluster_budgets",
            scope,
            realm,
            key,
            period,
            amount,
            count,
            origin,
            expires_at,
            updated_at
        ),
        crate::written!(
            MARIADB,
            "sts_cluster_budgets",
            scope,
            realm,
            key,
            period,
            amount,
            count,
            origin,
            expires_at,
            updated_at
        ),
    );
    let row = either(H::POSTGRES, ROW, QUOTED_ROW);
    let mut writes = Vec::with_capacity(all.len());
    for (at, one) in all.iter().enumerate() {
        // The row exists before it is locked, so that two nodes that both
        // see it missing wait for each other.
        let sql = format!(
            "{} INTO sts_cluster_budgets ({columns}) VALUES (?, ?, ?, ?, 0, \
             0, ?, ?, {now}) {}",
            either(H::POSTGRES, "INSERT", "INSERT IGNORE"),
            either(H::POSTGRES, "ON CONFLICT DO NOTHING", "")
        );
        let args = vec![
            t(one.scope),
            t(&one.realm),
            t(&one.key),
            n(one.period),
            t(process),
            n(one.expires_at),
        ];
        held.run(sql, args).await?;
        let sql = format!(
            "SELECT period, amount, {} FROM sts_cluster_budgets WHERE {row} \
             FOR UPDATE",
            either(H::POSTGRES, "count", "`count`")
        );
        let args = vec![t(one.scope), t(&one.realm), t(&one.key)];
        let rows = held.read(sql, args).await?;
        let Some(found) = rows.first() else {
            // Purged between the two statements: from the beginning.
            return Err(StoreError::of(
                Fault::Conflict,
                "a budget's row was deleted as it was spent",
            ));
        };
        let holds =
            (found.int("period"), found.int("amount"), found.int("count"));
        match one.on(Some(holds)) {
            Some(total) => writes.push((one, total)),
            None => return Ok(Spent::Over(at)),
        }
    }
    let came_to = writes.iter().map(|(_, total)| *total).collect();
    for (one, (amount, count)) in writes {
        let sql = format!(
            "UPDATE sts_cluster_budgets SET period = ?, amount = ?, {} = ?, \
             origin = ?, expires_at = GREATEST(expires_at, ?), updated_at = \
             {now} WHERE {row}",
            either(H::POSTGRES, "count", "`count`")
        );
        let args = vec![
            n(one.period),
            n(amount),
            n(count),
            t(process),
            n(one.expires_at),
            t(one.scope),
            t(&one.realm),
            t(&one.key),
        ];
        held.run(sql, args).await?;
    }
    Ok(Spent::All(came_to))
}

/// The statement a refund is, with a value for each `?`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn refund_sql(postgres: bool) -> String {
    let count = either(postgres, "count", "`count`");
    format!(
        "UPDATE sts_cluster_budgets SET amount = amount - ?, {count} = \
         {count} - ?, updated_at = {} WHERE {} AND period = ? AND amount >= \
         ? AND {count} >= ?",
        now(postgres),
        either(postgres, ROW, QUOTED_ROW)
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn purge_sql(postgres: bool) -> String {
    format!(
        "DELETE FROM sts_cluster_budgets WHERE scope = ? AND realm = ? AND \
         expires_at <= {}",
        now(postgres)
    )
}

/// One process's totals, for a store with no such table.
#[derive(Default)]
pub(super) struct InProcess(HashMap<(String, String, String), Row>);

struct Row {
    period: i64,
    amount: i64,
    count: i64,
    expires_at: i64,
}

fn key_of(one: &Spend) -> (String, String, String) {
    (one.scope.to_string(), one.realm.clone(), one.key.clone())
}

impl InProcess {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn spend(&mut self, all: &[Spend]) -> Spent {
        let mut writes = Vec::with_capacity(all.len());
        for (at, one) in all.iter().enumerate() {
            let held = self.0.get(&key_of(one));
            match one.on(held.map(|r| (r.period, r.amount, r.count))) {
                Some(total) => writes.push((one, total)),
                None => return Spent::Over(at),
            }
        }
        let came_to = writes.iter().map(|(_, total)| *total).collect();
        for (one, (amount, count)) in writes {
            let before = self.0.get(&key_of(one)).map_or(0, |r| r.expires_at);
            let row = Row {
                period: one.period,
                amount,
                count,
                expires_at: before.max(one.expires_at),
            };
            self.0.insert(key_of(one), row);
        }
        Spent::All(came_to)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn refund(&mut self, all: &[Spend]) -> u64 {
        let mut done = 0;
        for one in all {
            let row = self.0.get_mut(&key_of(one)).filter(|r| {
                r.period == one.period
                    && r.amount >= one.amount
                    && r.count >= one.count
            });
            if let Some(row) = row {
                row.amount -= one.amount;
                row.count -= one.count;
                done += 1;
            }
        }
        done
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn purge(&mut self, scope: &str, realm: &str, now: i64) -> u64 {
        let before = self.0.len();
        self.0.retain(|(s, r, _), row| {
            s != scope || r != realm || row.expires_at > now
        });
        (before - self.0.len()) as u64
    }
}
