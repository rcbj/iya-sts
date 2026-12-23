// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TRANSACTION REGISTRY'S STATEMENTS (#2447,
//! `persistence/transactions_portable.js`), over the rows Node reads and
//! writes, on both engines.
//!
//! **ONE UPDATE DECIDES A REDEMPTION.** `redeem()` moves a row from ISSUED
//! to REDEEMED only while every column it is bound by matches and its
//! lifetime has not passed, and the count of rows it changed is the answer:
//! of any number of presentations, on any number of nodes, one changes it.
//! Nothing here reads a row to decide about it.
//!
//! **EVERY TIME IS THE DATABASE'S STATEMENT CLOCK**, so two nodes whose own
//! clocks differ agree on what has expired.
//!
//! **NO STATEMENT HERE IS PART OF A UNIT OF WORK.** Each runs on the pool
//! by itself and stands when it returns, whatever becomes of the operation
//! it is made for (`rust/UNITS_OF_WORK.md`): Node's run on the pool too,
//! outside the request's write scope. A redemption that was undone with a
//! failed act would let the same identifier start the act again.
//!
//! The rows hold no secret: the identifier and the status handle are here
//! as their SHA-256 only, and the caller hashed them.

use mysql_async::prelude::Queryable;
use tokio_postgres::types::ToSql;

use crate::dialect::{MARIADB_NOW, POSTGRES_NOW};
use crate::driver::StoreFuture;
use crate::mariadb::MariadbDriver;
use crate::postgres::PostgresDriver;

/// A row of `sts_transactions`, with the clock it was read by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransactionRow {
    pub id_hash: String,
    pub status_hash: String,
    pub bound: Bound,
    /// `ISSUED`, `REDEEMED`, `EXPIRED`, `REVOKED` or `TOMBSTONE`.
    pub redemption: String,
    /// `''`, `PENDING`, `COMPLETED`, `FAILED` or `UNKNOWN`.
    pub outcome: String,
    pub redemption_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub redeemed_at: i64,
    pub finished_at: i64,
    pub revoked_at: i64,
    pub tombstoned_at: i64,
    /// The store's clock when it was read.
    pub db_now: i64,
}

/// What an identifier is bound to: all of it must match to redeem it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bound {
    /// `api` or `navigation`.
    pub kind: String,
    pub realm: String,
    pub client_id: String,
    pub subject: String,
    pub session_id: String,
    pub operation: String,
    pub resource: String,
}

/// The registry's rows, wherever they are kept.
pub trait TransactionRows: Send + Sync {
    /// Whether every process of the service reads and writes these rows. A
    /// map of one process has nobody to sweep for.
    fn shared(&self) -> bool;
    /// One ISSUED row, living `ttl_ms` from now. `false`: a row of that hash
    /// is there already, and the caller draws again.
    fn insert<'a>(
        &'a self,
        id_hash: &'a str,
        status_hash: &'a str,
        bound: &'a Bound,
        ttl_ms: i64,
    ) -> StoreFuture<'a, bool>;
    /// ISSUED to REDEEMED, for the one presentation that is first.
    fn redeem<'a>(
        &'a self,
        id_hash: &'a str,
        bound: &'a Bound,
        redemption_id: &'a str,
    ) -> StoreFuture<'a, bool>;
    /// PENDING to an outcome, for the redemption that won.
    fn settle<'a>(
        &'a self,
        id_hash: &'a str,
        redemption_id: &'a str,
        outcome: &'a str,
    ) -> StoreFuture<'a, u64>;
    /// ISSUED to REVOKED, for the caller it was issued to.
    fn revoke<'a>(
        &'a self,
        status_hash: &'a str,
        realm: &'a str,
        client_id: &'a str,
        subject: &'a str,
    ) -> StoreFuture<'a, u64>;
    fn by_id<'a>(
        &'a self,
        id_hash: &'a str,
    ) -> StoreFuture<'a, Option<TransactionRow>>;
    fn by_status<'a>(
        &'a self,
        status_hash: &'a str,
    ) -> StoreFuture<'a, Option<TransactionRow>>;
    /// How many of a realm's rows are live, each of the two kinds counted no
    /// further than `most`.
    fn count_live<'a>(
        &'a self,
        realm: &'a str,
        most: i64,
    ) -> StoreFuture<'a, i64>;
    /// ISSUED and past its lifetime, to EXPIRED.
    fn expire(&self) -> StoreFuture<'_, u64>;
    /// Finished longer ago than this, to a tombstone: the hash and nothing
    /// else. A pending redemption is not finished.
    fn purge_bodies(&self, retention_ms: i64) -> StoreFuture<'_, u64>;
    fn purge_tombstones(&self, retention_ms: i64) -> StoreFuture<'_, u64>;
    /// Every tombstone older than the `keep`-th newest. Those of its very
    /// instant stay.
    fn trim_tombstones(&self, keep: i64) -> StoreFuture<'_, u64>;
    /// PENDING for longer than this, to UNKNOWN. It stays REDEEMED.
    fn retire_pending(&self, older_than_ms: i64) -> StoreFuture<'_, u64>;
}

/// `WIDTH`: the columns' widths, in characters.
const HASH: usize = 80;
const KIND: usize = 16;
const REALM: usize = 64;
const CLIENT: usize = 128;
const SUBJECT: usize = 256;
const SESSION: usize = 128;
const OPERATION: usize = 256;
const RESOURCE: usize = 256;
const OUTCOME: usize = 16;
const REDEMPTION_ID: usize = 32;

/// `clip()`: a backstop. The registry refuses a value that is too wide.
fn clip(text: &str, most: usize) -> Arg<'_> {
    Arg::Text(match text.char_indices().nth(most) {
        Some((at, _)) => &text[..at],
        None => text,
    })
}

/// A value of a statement.
#[derive(Clone, Copy)]
enum Arg<'a> {
    Text(&'a str),
    Number(i64),
}

/// What the statements below ask of an engine.
trait Statements: Send + Sync {
    /// The engine's statement clock.
    const NOW: &'static str;
    /// The names of the columns a row is read by, checked against the model.
    const READ: &'static str;
    const WRITE: &'static str;
    /// `INSERT` that leaves a row whose key is taken alone.
    const INSERT: (&'static str, &'static str);
    /// A tombstone's `status_hash`: unique still, and naming nothing.
    const TOMBSTONE: &'static str;

    /// Runs a statement whose values are `?`, and counts what it changed.
    fn change<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, u64>;
    fn number<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Option<i64>>;
    fn row<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Option<TransactionRow>>;
}

fn bound_args(b: &Bound) -> [Arg<'_>; 7] {
    [
        clip(&b.kind, KIND),
        clip(&b.realm, REALM),
        clip(&b.client_id, CLIENT),
        clip(&b.subject, SUBJECT),
        clip(&b.session_id, SESSION),
        clip(&b.operation, OPERATION),
        clip(&b.resource, RESOURCE),
    ]
}

fn read_by<S: Statements>(column: &str) -> String {
    format!(
        "SELECT {}, ({}) AS db_now FROM sts_transactions WHERE {} = ? LIMIT 1",
        S::READ,
        S::NOW,
        column
    )
}

impl<S: Statements> TransactionRows for S {
    fn shared(&self) -> bool {
        true
    }

    fn insert<'a>(
        &'a self,
        id_hash: &'a str,
        status_hash: &'a str,
        bound: &'a Bound,
        ttl_ms: i64,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let sql = format!(
                "{} INTO sts_transactions ({}) VALUES (?, ?, ?, ?, ?, ?, ?, \
                 ?, ?, 'ISSUED', '', '', {now}, {now} + ?, 0, 0, 0, 0, '') {}",
                S::INSERT.0,
                S::WRITE,
                S::INSERT.1,
                now = S::NOW
            );
            let mut args = vec![clip(id_hash, HASH), clip(status_hash, HASH)];
            args.extend(bound_args(bound));
            args.push(Arg::Number(ttl_ms));
            Ok(self.change(sql, args).await? > 0)
        })
    }

    fn redeem<'a>(
        &'a self,
        id_hash: &'a str,
        bound: &'a Bound,
        redemption_id: &'a str,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let sql = format!(
                "UPDATE sts_transactions SET redemption = 'REDEEMED', \
                 outcome = 'PENDING', redemption_id = ?, redeemed_at = {now} \
                 WHERE id_hash = ? AND redemption = 'ISSUED' AND type = ? AND \
                 realm = ? AND client_id = ? AND subject = ? AND session_id = \
                 ? AND operation = ? AND resource = ? AND expires_at > {now}",
                now = S::NOW
            );
            let mut args =
                vec![clip(redemption_id, REDEMPTION_ID), clip(id_hash, HASH)];
            args.extend(bound_args(bound));
            Ok(self.change(sql, args).await? > 0)
        })
    }

    fn settle<'a>(
        &'a self,
        id_hash: &'a str,
        redemption_id: &'a str,
        outcome: &'a str,
    ) -> StoreFuture<'a, u64> {
        self.change(
            format!(
                "UPDATE sts_transactions SET outcome = ?, finished_at = {} \
                 WHERE id_hash = ? AND redemption = 'REDEEMED' AND outcome = \
                 'PENDING' AND redemption_id = ?",
                S::NOW
            ),
            vec![
                clip(outcome, OUTCOME),
                clip(id_hash, HASH),
                clip(redemption_id, REDEMPTION_ID),
            ],
        )
    }

    fn revoke<'a>(
        &'a self,
        status_hash: &'a str,
        realm: &'a str,
        client_id: &'a str,
        subject: &'a str,
    ) -> StoreFuture<'a, u64> {
        self.change(
            format!(
                "UPDATE sts_transactions SET redemption = 'REVOKED', \
                 revoked_at = {} WHERE status_hash = ? AND redemption = \
                 'ISSUED' AND realm = ? AND client_id = ? AND subject = ?",
                S::NOW
            ),
            vec![
                clip(status_hash, HASH),
                clip(realm, REALM),
                clip(client_id, CLIENT),
                clip(subject, SUBJECT),
            ],
        )
    }

    fn by_id<'a>(
        &'a self,
        id_hash: &'a str,
    ) -> StoreFuture<'a, Option<TransactionRow>> {
        self.row(read_by::<S>("id_hash"), vec![clip(id_hash, HASH)])
    }

    fn by_status<'a>(
        &'a self,
        status_hash: &'a str,
    ) -> StoreFuture<'a, Option<TransactionRow>> {
        self.row(read_by::<S>("status_hash"), vec![clip(status_hash, HASH)])
    }

    // Each half stops at the cap, over `sts_transactions_live`, so a create
    // reads its own realm's live rows and no other row (#2482).
    fn count_live<'a>(
        &'a self,
        realm: &'a str,
        most: i64,
    ) -> StoreFuture<'a, i64> {
        let most = Arg::Number(most.max(1));
        let realm = clip(realm, REALM);
        let sql = format!(
            "SELECT (SELECT COUNT(*) FROM (SELECT 1 AS one FROM \
             sts_transactions WHERE realm = ? AND redemption = 'ISSUED' AND \
             outcome = '' AND expires_at > {} LIMIT ?) i) + (SELECT COUNT(*) \
             FROM (SELECT 1 AS one FROM sts_transactions WHERE realm = ? AND \
             redemption = 'REDEEMED' AND outcome = 'PENDING' LIMIT ?) p) AS n",
            S::NOW
        );
        Box::pin(async move {
            let counted =
                self.number(sql, vec![realm, most, realm, most]).await?;
            Ok(counted.unwrap_or(0))
        })
    }

    fn expire(&self) -> StoreFuture<'_, u64> {
        self.change(
            format!(
                "UPDATE sts_transactions SET redemption = 'EXPIRED' WHERE \
                 redemption = 'ISSUED' AND expires_at <= {}",
                S::NOW
            ),
            Vec::new(),
        )
    }

    fn purge_bodies(&self, retention_ms: i64) -> StoreFuture<'_, u64> {
        let kept = Arg::Number(retention_ms);
        self.change(
            format!(
                "UPDATE sts_transactions SET status_hash = {stone}, \
                 redemption = 'TOMBSTONE', tombstoned_at = {now}, type = '', \
                 realm = '', client_id = '', subject = '', session_id = '', \
                 operation = '', resource = '', outcome = '', redemption_id = \
                 '', origin = '' WHERE (redemption = 'EXPIRED' AND expires_at \
                 <= {now} - ? AND expires_at > 0) OR (redemption = 'REVOKED' \
                 AND revoked_at <= {now} - ? AND revoked_at > 0) OR \
                 (redemption = 'REDEEMED' AND outcome IN ('COMPLETED', \
                 'FAILED', 'UNKNOWN') AND finished_at <= {now} - ? AND \
                 finished_at > 0)",
                stone = S::TOMBSTONE,
                now = S::NOW
            ),
            vec![kept, kept, kept],
        )
    }

    fn purge_tombstones(&self, retention_ms: i64) -> StoreFuture<'_, u64> {
        self.change(
            format!(
                "DELETE FROM sts_transactions WHERE redemption = 'TOMBSTONE' \
                 AND tombstoned_at <= {} - ? AND tombstoned_at > 0",
                S::NOW
            ),
            vec![Arg::Number(retention_ms)],
        )
    }

    fn trim_tombstones(&self, keep: i64) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let edge = self
                .number(
                    "SELECT tombstoned_at AS n FROM sts_transactions WHERE \
                     redemption = 'TOMBSTONE' ORDER BY tombstoned_at DESC \
                     LIMIT 1 OFFSET ?"
                        .to_string(),
                    vec![Arg::Number(keep.max(1))],
                )
                .await?;
            let Some(edge) = edge else {
                return Ok(0);
            };
            self.change(
                "DELETE FROM sts_transactions WHERE redemption = 'TOMBSTONE' \
                 AND tombstoned_at < ?"
                    .to_string(),
                vec![Arg::Number(edge)],
            )
            .await
        })
    }

    fn retire_pending(&self, older_than_ms: i64) -> StoreFuture<'_, u64> {
        self.change(
            format!(
                "UPDATE sts_transactions SET outcome = 'UNKNOWN', \
                 finished_at = {now} WHERE redemption = 'REDEEMED' AND \
                 outcome = 'PENDING' AND redeemed_at <= {now} - ? AND \
                 redeemed_at > 0",
                now = S::NOW
            ),
            vec![Arg::Number(older_than_ms)],
        )
    }
}

/// The nineteen columns, in the order `insert()` gives them their values.
macro_rules! all_columns {
    ($check:ident, $engine:ident) => {
        crate::$check!(
            $engine,
            "sts_transactions",
            id_hash,
            status_hash,
            type,
            realm,
            client_id,
            subject,
            session_id,
            operation,
            resource,
            redemption,
            outcome,
            redemption_id,
            created_at,
            expires_at,
            redeemed_at,
            finished_at,
            revoked_at,
            tombstoned_at,
            origin
        )
    };
}

/// PostgreSQL's `$1`, `$2`, for the `?` the statements are written with. No
/// statement above has one in a literal.
fn numbered(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut n = 0;
    for c in sql.chars() {
        if c == '?' {
            n += 1;
            out.push('$');
            out.push_str(&n.to_string());
        } else {
            out.push(c);
        }
    }
    out
}

fn of_postgres<'b>(args: &'b [Arg<'b>]) -> Vec<&'b (dyn ToSql + Sync)> {
    args.iter()
        .map(|a| match a {
            Arg::Text(t) => t as &(dyn ToSql + Sync),
            Arg::Number(n) => n as &(dyn ToSql + Sync),
        })
        .collect()
}

impl Statements for PostgresDriver {
    const NOW: &'static str = POSTGRES_NOW;
    const READ: &'static str = all_columns!(columns, POSTGRES);
    const WRITE: &'static str = all_columns!(written, POSTGRES);
    // Either unique column: a status handle drawn twice is drawn again too.
    const INSERT: (&'static str, &'static str) =
        ("INSERT", "ON CONFLICT DO NOTHING");
    const TOMBSTONE: &'static str = "'tombstone:' || id_hash";

    fn change<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let client = self.client().await?;
            client
                .execute(&numbered(&sql), &of_postgres(&args))
                .await
                .map_err(crate::postgres::err)
        })
    }

    fn number<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Option<i64>> {
        Box::pin(async move {
            let client = self.client().await?;
            let row = client
                .query_opt(&numbered(&sql), &of_postgres(&args))
                .await
                .map_err(crate::postgres::err)?;
            Ok(row.map(|r| r.get("n")))
        })
    }

    fn row<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Option<TransactionRow>> {
        Box::pin(async move {
            let client = self.client().await?;
            let row = client
                .query_opt(&numbered(&sql), &of_postgres(&args))
                .await
                .map_err(crate::postgres::err)?;
            Ok(row.map(|r| TransactionRow {
                id_hash: r.get("id_hash"),
                status_hash: r.get("status_hash"),
                bound: Bound {
                    kind: r.get("type"),
                    realm: r.get("realm"),
                    client_id: r.get("client_id"),
                    subject: r.get("subject"),
                    session_id: r.get("session_id"),
                    operation: r.get("operation"),
                    resource: r.get("resource"),
                },
                redemption: r.get("redemption"),
                outcome: r.get("outcome"),
                redemption_id: r.get("redemption_id"),
                created_at: r.get("created_at"),
                expires_at: r.get("expires_at"),
                redeemed_at: r.get("redeemed_at"),
                finished_at: r.get("finished_at"),
                revoked_at: r.get("revoked_at"),
                tombstoned_at: r.get("tombstoned_at"),
                db_now: r.get("db_now"),
            }))
        })
    }
}

fn of_mariadb(args: &[Arg<'_>]) -> mysql_async::Params {
    if args.is_empty() {
        return mysql_async::Params::Empty;
    }
    mysql_async::Params::Positional(
        args.iter()
            .map(|a| match a {
                Arg::Text(t) => mysql_async::Value::from(*t),
                Arg::Number(n) => mysql_async::Value::from(*n),
            })
            .collect(),
    )
}

/// A column of a row, or what it is worth where it cannot be read as one:
/// an empty redemption, which is no state a row redeems from.
fn cell<T: mysql_async::prelude::FromValue + Default>(
    row: &mysql_async::Row,
    name: &str,
) -> T {
    row.get_opt::<T, _>(name)
        .and_then(Result::ok)
        .unwrap_or_default()
}

impl Statements for MariadbDriver {
    const NOW: &'static str = MARIADB_NOW;
    const READ: &'static str = all_columns!(columns, MARIADB);
    const WRITE: &'static str = all_columns!(written, MARIADB);
    const INSERT: (&'static str, &'static str) = ("INSERT IGNORE", "");
    const TOMBSTONE: &'static str = "CONCAT('tombstone:', id_hash)";

    fn change<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_drop(sql, of_mariadb(&args))
                .await
                .map_err(crate::mariadb::err)?;
            Ok(conn.affected_rows())
        })
    }

    fn number<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Option<i64>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            conn.exec_first(sql, of_mariadb(&args))
                .await
                .map_err(crate::mariadb::err)
        })
    }

    fn row<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Option<TransactionRow>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let row: Option<mysql_async::Row> = conn
                .exec_first(sql, of_mariadb(&args))
                .await
                .map_err(crate::mariadb::err)?;
            Ok(row.map(|r| TransactionRow {
                id_hash: cell(&r, "id_hash"),
                status_hash: cell(&r, "status_hash"),
                bound: Bound {
                    kind: cell(&r, "type"),
                    realm: cell(&r, "realm"),
                    client_id: cell(&r, "client_id"),
                    subject: cell(&r, "subject"),
                    session_id: cell(&r, "session_id"),
                    operation: cell(&r, "operation"),
                    resource: cell(&r, "resource"),
                },
                redemption: cell(&r, "redemption"),
                outcome: cell(&r, "outcome"),
                redemption_id: cell(&r, "redemption_id"),
                created_at: cell(&r, "created_at"),
                expires_at: cell(&r, "expires_at"),
                redeemed_at: cell(&r, "redeemed_at"),
                finished_at: cell(&r, "finished_at"),
                revoked_at: cell(&r, "revoked_at"),
                tombstoned_at: cell(&r, "tombstoned_at"),
                db_now: cell(&r, "db_now"),
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_numbers_its_values_and_a_wide_one_is_clipped() {
        assert_eq!(numbered("a = ? AND b = ?"), "a = $1 AND b = $2");
        let wide = "é".repeat(20);
        match clip(&wide, 16) {
            Arg::Text(t) => assert_eq!(t.chars().count(), 16),
            Arg::Number(_) => panic!("a text"),
        }
        assert_eq!(
            <PostgresDriver as Statements>::WRITE.split(", ").count(),
            19
        );
    }
}
