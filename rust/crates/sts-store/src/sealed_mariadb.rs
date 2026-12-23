// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! MariaDB's statements over what is sealed (`sealed_rows.rs`). No trigger
//! counts here: a write of an entry moves its `dek` key rows and the counts
//! with it, in its own transaction.

use crate::commit::{conflict_pause, Changes, CONFLICT_RETRIES};
use crate::sealed_rows::{
    Counts, EntryRow, EntrySwap, Held, SealedColumn, SealedEngine, Swap,
};

use super::*;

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

fn quoted(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| format!("`{n}`")).collect()
}

// The rows after a place, written out: a row constructor is no range here.
fn after_row(keys: &[String], at: &[String], args: &mut Vec<Value>) -> String {
    let mut any = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        let mut all: Vec<String> = Vec::new();
        for (same, value) in keys.iter().zip(at).take(i) {
            all.push(format!("{same} = ?"));
            args.push(Value::from(value.as_str()));
        }
        all.push(format!("{key} > ?"));
        args.push(at.get(i).map_or(Value::NULL, |v| v.as_str().into()));
        any.push(format!("({})", all.join(" AND ")));
    }
    format!("({})", any.join(" OR "))
}

impl MariadbDriver {
    async fn swap_once(
        &self,
        column: &SealedColumn,
        swaps: &[Swap],
    ) -> StoreResult<u64> {
        let mut tx = self
            .pool
            .start_transaction(TxOpts::default())
            .await
            .map_err(err)?;
        let at: Vec<String> = quoted(column.keys)
            .into_iter()
            .map(|k| format!("{k} = ?"))
            .collect();
        let written = match column.table {
            "sts_minted" => ", written_at = CURRENT_TIMESTAMP(6)",
            _ => "",
        };
        let sql = format!(
            "UPDATE {} SET `{c}` = ?{written} WHERE {} AND `{c}` = ?",
            column.table,
            at.join(" AND "),
            c = column.column,
        );
        let mut done = 0;
        for one in swaps {
            let mut args = vec![Value::from(one.next.as_str())];
            args.extend(one.held.at.iter().map(|v| Value::from(v.as_str())));
            args.push(Value::from(one.held.text.as_str()));
            tx.exec_drop(sql.as_str(), args).await.map_err(err)?;
            done += tx.affected_rows();
        }
        tx.commit().await.map_err(err)?;
        Ok(done)
    }

    async fn swap_entries_once(&self, swaps: &[EntrySwap]) -> StoreResult<u64> {
        let txn = self.txns.next();
        let mut tx = self
            .pool
            .start_transaction(TxOpts::default())
            .await
            .map_err(err)?;
        let places: Vec<(String, String)> = swaps
            .iter()
            .map(|s| (s.row.realm.clone(), s.row.key.clone()))
            .collect();
        let locked = MariadbDriver::lock_rows(&mut tx, &places).await?;
        let mut tally = Tally::default();
        let mut changes = Changes::default();
        let mut done = 0;
        for (one, place) in swaps.iter().zip(&places) {
            let (realm, key) = (place.0.as_str(), place.1.as_str());
            let held = locked.get(place);
            let as_read = held.and_then(|r| json_of(r, "attrs"));
            let (Some(next), Some(held)) = (&one.next, held) else {
                continue;
            };
            if as_read.as_ref() != Some(&one.row.attrs) {
                continue;
            }
            tx.exec_drop(
                "UPDATE sts_ldap_entries SET attrs = ?, dek_keys = ? WHERE \
                 realm = ? AND dn_key = ?",
                (next.to_string(), one.dek_keys.to_string(), realm, key),
            )
            .await
            .map_err(err)?;
            // The data keys' counts alone: no entry came or went.
            for (dek_keys, sign) in [
                (json_of(held, "dek_keys"), -1),
                (Some(one.dek_keys.clone()), 1),
            ] {
                tally.contribute_deks(dek_keys.as_ref(), sign);
            }
            tx.exec_drop(
                "DELETE FROM sts_ldap_entry_keys WHERE realm = ? AND dn_key = \
                 ? AND kind = 'dek'",
                (realm, key),
            )
            .await
            .map_err(err)?;
            let ids = one.dek_keys.as_object().into_iter().flatten();
            let ids: Vec<String> = ids.map(|(id, _)| table_key(id)).collect();
            if !ids.is_empty() {
                let values: Vec<Value> = ids
                    .iter()
                    .flat_map(|id| [realm, "dek", id.as_str(), key])
                    .map(Value::from)
                    .collect();
                tx.exec_drop(
                    format!(
                        "INSERT INTO sts_ldap_entry_keys (realm, kind, k, \
                         dn_key) VALUES {}",
                        vec!["(?, ?, ?, ?)"; ids.len()].join(", ")
                    ),
                    values,
                )
                .await
                .map_err(err)?;
            }
            changes.add("directory", realm, &one.row.dn);
            done += 1;
        }
        // LAST, so the shard's rows are locked for as little as they can be.
        self.fold_tally(&mut tx, &tally).await?;
        self.record_changes(&mut tx, &changes, txn).await?;
        tx.commit().await.map_err(err)?;
        Ok(done)
    }
}

impl SealedEngine for MariadbDriver {
    fn held<'a>(
        &'a self,
        column: &'a SealedColumn,
        ids: Option<&'a [String]>,
        after: Option<&'a [String]>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<Held>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let keys = quoted(column.keys);
            let patterns: Vec<String> = match ids {
                Some([]) => return Ok(Vec::new()),
                Some(ids) => ids.iter().map(|id| like(id)).collect(),
                None => vec!["%$aes%$_$%".to_string()],
            };
            let one = format!("`{}` LIKE ? ESCAPE '\\\\'", column.column);
            let mut only =
                format!("({})", vec![one; patterns.len()].join(" OR "));
            let mut args: Vec<Value> =
                patterns.into_iter().map(Value::from).collect();
            if let Some(also) = column.only {
                only.push_str(&format!(" AND {also}"));
            }
            if let Some(after) = after {
                only.push_str(" AND ");
                only.push_str(&after_row(&keys, after, &mut args));
            }
            args.push(Value::from(limit as u64));
            let rows: Vec<Row> = conn
                .exec(
                    format!(
                        "SELECT {k}, `{}` AS sealed_text FROM {} WHERE {only} \
                         ORDER BY {k} LIMIT ?",
                        column.column,
                        column.table,
                        k = keys.join(", "),
                    ),
                    args,
                )
                .await
                .map_err(err)?;
            let one = |r: &Row| Held {
                at: column
                    .keys
                    .iter()
                    .map(|k| text(r, k).unwrap_or_default())
                    .collect(),
                text: text(r, "sealed_text").unwrap_or_default(),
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

    fn entry_counts<'a>(
        &'a self,
        ids: Option<&'a [String]>,
    ) -> StoreFuture<'a, Counts> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let only = match ids {
                Some([]) => return Ok(Counts::new()),
                Some(ids) => format!("WHERE dek_id IN ({}) ", marks(ids.len())),
                None => String::new(),
            };
            let args: Vec<Value> = ids
                .unwrap_or_default()
                .iter()
                .map(|id| Value::from(id.as_str()))
                .collect();
            let rows: Vec<(String, i64)> = conn
                .exec(
                    format!(
                        "SELECT dek_id, CAST(SUM(n) AS SIGNED) FROM \
                         sts_ldap_dek_counts {only}GROUP BY dek_id"
                    ),
                    mysql_async::Params::from(args),
                )
                .await
                .map_err(err)?;
            let count = |(id, n): (String, i64)| (id, n.max(0) as u64);
            Ok(rows.into_iter().map(count).collect())
        })
    }

    // By the `dek` key rows, a realm at a time: their key begins with it.
    fn entries<'a>(
        &'a self,
        ids: &'a [String],
        after: Option<&'a (String, String)>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<EntryRow>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            let mut out = Vec::new();
            if ids.is_empty() {
                return Ok(out);
            }
            let realms: Vec<String> = conn
                .query("SELECT DISTINCT realm FROM sts_ldap_entries ORDER BY realm")
                .await
                .map_err(err)?;
            let (from, key) =
                after.map_or(("", ""), |(r, k)| (r.as_str(), k.as_str()));
            for realm in realms.iter().filter(|r| r.as_str() >= from) {
                let key = if realm == from { key } else { "" };
                let mut args = vec![Value::from(realm.as_str())];
                args.extend(ids.iter().map(|id| Value::from(table_key(id))));
                args.push(Value::from(key));
                args.push(Value::from((limit - out.len()) as u64));
                args.push(Value::from(realm.as_str()));
                let rows: Vec<Row> = conn
                    .exec(
                        format!(
                            "SELECT e.realm, e.dn_key, e.dn, e.attrs FROM \
                             (SELECT DISTINCT dn_key FROM sts_ldap_entry_keys \
                             WHERE realm = ? AND kind = 'dek' AND k IN ({}) \
                             AND dn_key > ? ORDER BY dn_key LIMIT ?) AS u JOIN \
                             sts_ldap_entries AS e ON e.realm = ? AND e.dn_key \
                             = u.dn_key ORDER BY e.dn_key",
                            marks(ids.len())
                        ),
                        args,
                    )
                    .await
                    .map_err(err)?;
                out.extend(rows.iter().map(|r| EntryRow {
                    realm: text(r, "realm").unwrap_or_default(),
                    key: text(r, "dn_key").unwrap_or_default(),
                    dn: text(r, "dn").unwrap_or_default(),
                    attrs: json_of(r, "attrs").unwrap_or(Json::Null),
                }));
                if out.len() >= limit {
                    break;
                }
            }
            Ok(out)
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

    /// None: the schema of this engine began with the index.
    fn unindexed<'a>(
        &'a self,
        _after: Option<&'a (String, String)>,
        _limit: usize,
    ) -> StoreFuture<'a, Vec<EntryRow>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn sealed_codec(&self) -> StoreResult<EntryCodec> {
        self.codec()
    }
}
