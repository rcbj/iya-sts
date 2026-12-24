// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PostgreSQL's statements over what is sealed (`sealed_rows.rs`). The
//! directory's counts are kept by triggers, so a write of an entry's
//! `dek_keys` is all they need.

use crate::commit::{conflict_pause, Changes, CONFLICT_RETRIES};
use crate::sealed_rows::{
    Counts, EntryRow, EntrySwap, Held, SealedColumn, SealedEngine, Swap,
    COLUMNS,
};

use super::*;

/// The data key of every value sealed inside a text, as `sealed_value_ids()`
/// finds it.
const SEALED_ID: &str = r"\$aes(?:gcm|siv)\$[23]\$([A-Za-z0-9_.-]+)\$";

// The LIKE pattern of what is sealed under a data key (`sealedLike()`).
fn like(id: &str) -> String {
    let mut safe = String::new();
    for c in id.chars() {
        if matches!(c, '\\' | '%' | '_') {
            safe.push('\\');
        }
        safe.push(c);
    }
    format!("%$aes___$_${safe}$%")
}

fn text_of(column: &SealedColumn) -> String {
    match column.json {
        true => format!("{}::text", column.column),
        false => column.column.to_string(),
    }
}

// The one key column that is a number is compared as one.
fn key_value(name: &str, n: usize) -> String {
    match name {
        "seq" => format!("${n}::text::bigint"),
        _ => format!("${n}::text"),
    }
}

fn counts_of(rows: &[Row]) -> Counts {
    rows.iter()
        .map(|r| (r.get(0), r.get::<_, i64>(1).max(0) as u64))
        .collect()
}

fn entry_row(r: &Row) -> EntryRow {
    EntryRow {
        realm: r.get("realm"),
        key: r.get("dn_key"),
        dn: r.get("dn"),
        attrs: r.get("attrs"),
    }
}

type Args<'a> = Vec<&'a (dyn tokio_postgres::types::ToSql + Sync)>;

impl PostgresDriver {
    async fn swap_once(
        &self,
        column: &SealedColumn,
        swaps: &[Swap],
    ) -> StoreResult<u64> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(err)?;
        let n = column.keys.len();
        let at: Vec<String> = column
            .keys
            .iter()
            .enumerate()
            .map(|(i, k)| format!("{k} = {}", key_value(k, i + 1)))
            .collect();
        let cast = if column.json {
            "::text::jsonb"
        } else {
            "::text"
        };
        let written = match column.table {
            "sts_minted" => ", written_at = now()",
            _ => "",
        };
        let statement = tx
            .prepare(&format!(
                "UPDATE {} SET {c} = ${}{cast}{written} WHERE {} AND {c} = \
                 ${}{cast}",
                column.table,
                n + 1,
                at.join(" AND "),
                n + 2,
                c = column.column,
            ))
            .await
            .map_err(err)?;
        let mut done = 0;
        for one in swaps {
            let mut args: Args<'_> = Vec::new();
            for value in &one.held.at {
                args.push(value);
            }
            args.push(&one.next);
            args.push(&one.held.text);
            done += tx.execute(&statement, &args).await.map_err(err)?;
        }
        tx.commit().await.map_err(err)?;
        Ok(done)
    }

    async fn swap_entries_once(&self, swaps: &[EntrySwap]) -> StoreResult<u64> {
        let txn = self.txns.next();
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(err)?;
        let mut changes = Changes::default();
        let mut done = 0;
        for one in swaps {
            let (row, deks) = (&one.row, &one.dek_keys);
            let n = match &one.next {
                Some(next) => {
                    tx.execute(
                        "UPDATE sts_ldap_entries SET attrs = $3, dek_keys = \
                         $5 WHERE realm = $1 AND dn_key = $2 AND attrs = $4",
                        &[&row.realm, &row.key, next, &row.attrs, deks],
                    )
                    .await
                }
                // Whoever wrote the entry since has written its keys too.
                None => {
                    tx.execute(
                        "UPDATE sts_ldap_entries SET dek_keys = $4 WHERE \
                         realm = $1 AND dn_key = $2 AND attrs = $3 AND \
                         dek_keys IS NULL",
                        &[&row.realm, &row.key, &row.attrs, deks],
                    )
                    .await
                }
            };
            let n = n.map_err(err)?;
            done += n;
            if n > 0 && one.next.is_some() {
                changes.add("directory", &row.realm, &row.dn);
            }
        }
        self.record_changes(&tx, &changes, txn).await?;
        tx.commit().await.map_err(err)?;
        Ok(done)
    }
}

impl SealedEngine for PostgresDriver {
    fn held<'a>(
        &'a self,
        column: &'a SealedColumn,
        ids: Option<&'a [String]>,
        after: Option<&'a [String]>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<Held>> {
        Box::pin(async move {
            let client = self.client().await?;
            let keys = column.keys;
            let patterns: Vec<String> = match ids {
                Some(ids) => ids.iter().map(|id| like(id)).collect(),
                None => vec!["%$aes%$_$%".to_string()],
            };
            let limit = limit as i64;
            let mut args: Args<'_> = vec![&patterns, &limit];
            let mut only = String::new();
            if let Some(also) = column.only {
                only.push_str(&format!(" AND {also}"));
            }
            if let Some(after) = after {
                let places: Vec<String> = (keys.iter().zip(3..))
                    .map(|(k, n)| key_value(k, n))
                    .collect();
                only.push_str(&format!(
                    " AND ({}) > ({})",
                    keys.join(", "),
                    places.join(", ")
                ));
                for value in after {
                    args.push(value);
                }
            }
            let shown: Vec<String> =
                keys.iter().map(|k| format!("{k}::text")).collect();
            let rows = client
                .query(
                    &format!(
                        "SELECT {}, {v} FROM {} WHERE {v} LIKE \
                         ANY($1::text[]){only} ORDER BY {} LIMIT $2",
                        shown.join(", "),
                        column.table,
                        keys.join(", "),
                        v = text_of(column),
                    ),
                    &args,
                )
                .await
                .map_err(err)?;
            let one = |r: &Row| Held {
                at: (0..keys.len()).map(|i| r.get(i)).collect(),
                text: r.get(keys.len()),
            };
            Ok(rows.iter().map(one).collect())
        })
    }

    fn swap<'a>(
        &'a self,
        column: &'a SealedColumn,
        swaps: &'a [Swap],
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let mut attempt = 0;
            loop {
                match self.swap_once(column, swaps).await {
                    Err(e)
                        if e.fault == Fault::Conflict
                            && attempt < CONFLICT_RETRIES =>
                    {
                        conflict_pause(attempt).await;
                        attempt += 1;
                    }
                    other => return other,
                }
            }
        })
    }

    // `countAllSealed()`'s pass over each table, whatever the number of
    // keys: a statement for each key read every table once for each.
    fn values(&self) -> StoreFuture<'_, Counts> {
        Box::pin(async move {
            let client = self.client().await?;
            let each: Vec<String> = COLUMNS
                .iter()
                .map(|c| {
                    format!(
                        "SELECT m[1] AS id, count(*) AS n FROM {}, \
                         regexp_matches({}, $1, 'g') AS m{} GROUP BY 1",
                        c.table,
                        text_of(c),
                        c.only
                            .map(|o| format!(" WHERE {o}"))
                            .unwrap_or_default(),
                    )
                })
                .collect();
            let rows = client
                .query(
                    &format!(
                        "SELECT id, sum(n)::bigint FROM ({}) AS t GROUP BY id",
                        each.join(" UNION ALL ")
                    ),
                    &[&SEALED_ID],
                )
                .await
                .map_err(err)?;
            Ok(counts_of(&rows))
        })
    }

    fn entry_counts<'a>(
        &'a self,
        ids: Option<&'a [String]>,
    ) -> StoreFuture<'a, Counts> {
        Box::pin(async move {
            let client = self.client().await?;
            let ids: Option<Vec<String>> = ids.map(<[String]>::to_vec);
            // A key's shards together: one alone is no count.
            let rows = client
                .query(
                    "SELECT dek_id, sum(n)::bigint FROM sts_ldap_dek_counts \
                     WHERE $1::text[] IS NULL OR dek_id = ANY($1) GROUP BY \
                     dek_id",
                    &[&ids],
                )
                .await
                .map_err(err)?;
            Ok(counts_of(&rows))
        })
    }

    fn entries<'a>(
        &'a self,
        ids: &'a [String],
        after: Option<&'a (String, String)>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<EntryRow>> {
        Box::pin(async move {
            let client = self.client().await?;
            let (realm, key) =
                after.map_or(("", ""), |(r, k)| (r.as_str(), k.as_str()));
            let rows = client
                .query(
                    "SELECT realm, dn_key, dn, attrs FROM sts_ldap_entries \
                     WHERE dek_keys ?| $1::text[] AND (realm, dn_key) > \
                     ($2, $3) ORDER BY realm, dn_key LIMIT $4",
                    &[&ids, &realm, &key, &(limit as i64)],
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(entry_row).collect())
        })
    }

    fn swap_entries<'a>(
        &'a self,
        swaps: &'a [EntrySwap],
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let mut attempt = 0;
            loop {
                match self.swap_entries_once(swaps).await {
                    Err(e)
                        if e.fault == Fault::Conflict
                            && attempt < CONFLICT_RETRIES =>
                    {
                        conflict_pause(attempt).await;
                        attempt += 1;
                    }
                    other => return other,
                }
            }
        })
    }

    // By the partial index, and in its order: without the ORDER BY the
    // planner took the whole table to find that there is none.
    fn unindexed<'a>(
        &'a self,
        after: Option<&'a (String, String)>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<EntryRow>> {
        Box::pin(async move {
            let client = self.client().await?;
            let (realm, key) =
                after.map_or(("", ""), |(r, k)| (r.as_str(), k.as_str()));
            let rows = client
                .query(
                    "SELECT realm, dn_key, dn, attrs FROM sts_ldap_entries \
                     WHERE dek_keys IS NULL AND (realm, dn_key) > ($1, $2) \
                     ORDER BY realm, dn_key LIMIT $3",
                    &[&realm, &key, &(limit as i64)],
                )
                .await
                .map_err(err)?;
            Ok(rows.iter().map(entry_row).collect())
        })
    }

    fn sealed_codec(&self) -> StoreResult<EntryCodec> {
        self.codec()
    }
}
