// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two engines the risk statements run on: how each binds a value,
//! reads a row, takes a batch of a dataset, and holds a transaction.

use std::net::IpAddr;

use mysql_async::prelude::Queryable;
use mysql_async::{Params, TxOpts, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use tokio_postgres::types::{ToSql, Type};

use super::sql::{
    fits, keyed, named, step, Arg, Cell, Cells, Done, Engine, Held, Locked,
};
use super::*;
use crate::commit::{conflict_pause, CONFLICT_RETRIES};
use crate::driver::{Fault, StoreError, StoreResult};
use crate::mariadb::MariadbDriver;
use crate::postgres::PostgresDriver;

/// `FIDO_STATEMENT_BYTES`: how much of a batch one statement carries, below
/// the smallest `max_allowed_packet` a server is run with.
const STATEMENT_BYTES: usize = 4 * 1024 * 1024;
/// A prepared statement numbers its values in sixteen bits.
const STATEMENT_VALUES: usize = 60_000;

/// Whether what failed was undone by the engine and may be run again, after
/// a pause; the attempt is counted.
async fn again<T>(answer: &StoreResult<T>, attempt: &mut u32) -> bool {
    let conflict = matches!(answer, Err(e) if e.fault == Fault::Conflict);
    if !conflict || *attempt >= CONFLICT_RETRIES {
        return false;
    }
    conflict_pause(*attempt).await;
    *attempt += 1;
    true
}

fn undone<E: std::fmt::Display>(undo: Result<(), E>) {
    if let Err(e) = undo {
        tracing::warn!(
            "{}persistence: a ROLLBACK failed: {}",
            tag(codes::STS_STORE_0032),
            e
        );
    }
}

/// PostgreSQL's `$1` for each `?`, with the type the value is sent as. No
/// statement has a `?` of any other meaning.
fn typed(sql: &str, args: &[Arg<'_>]) -> String {
    let mut out = String::with_capacity(sql.len() + args.len() * 12);
    let mut args = args.iter().enumerate();
    for c in sql.chars() {
        let Some((at, arg)) = (c == '?').then(|| args.next()).flatten() else {
            out.push(c);
            continue;
        };
        let cast = match arg {
            Arg::Text(_) => "text",
            Arg::Int(_) => "bigint",
            Arg::Real(_) => "float8",
            Arg::Bool(_) => "bool",
            Arg::Json(_) => "text::jsonb",
            Arg::Net(_) => "text::cidr",
            Arg::Address(_) => "inet",
            Arg::Texts(_) => "text[]",
        };
        out.push_str(&format!("${}::{cast}", at + 1));
    }
    out
}

fn sent<'b>(args: &'b [Arg<'b>]) -> Vec<&'b (dyn ToSql + Sync)> {
    args.iter()
        .map(|arg| match arg {
            Arg::Text(v) => v as &(dyn ToSql + Sync),
            Arg::Int(v) => v as &(dyn ToSql + Sync),
            Arg::Real(v) => v as &(dyn ToSql + Sync),
            Arg::Bool(v) => v as &(dyn ToSql + Sync),
            Arg::Json(v) => v as &(dyn ToSql + Sync),
            Arg::Net(v) => v as &(dyn ToSql + Sync),
            Arg::Address(v) => v as &(dyn ToSql + Sync),
            Arg::Texts(v) => v as &(dyn ToSql + Sync),
        })
        .collect()
}

fn postgres_cells(row: &tokio_postgres::Row) -> StoreResult<Cells> {
    let mut out = Cells::default();
    for (at, column) in row.columns().iter().enumerate() {
        macro_rules! read {
            ($of:ty, $cell:expr) => {
                row.try_get::<_, Option<$of>>(at)
                    .map_err(crate::postgres::err)?
                    .map_or(Cell::Null, $cell)
            };
        }
        let cell = match *column.type_() {
            Type::INT8 => read!(i64, Cell::Int),
            Type::INT4 => read!(i32, |v| Cell::Int(i64::from(v))),
            Type::FLOAT8 => read!(f64, Cell::Real),
            Type::FLOAT4 => read!(f32, |v| Cell::Real(f64::from(v))),
            Type::BOOL => read!(bool, Cell::Bool),
            Type::JSONB => read!(Json, Cell::Json),
            Type::INET => read!(IpAddr, Cell::Address),
            Type::TEXT_ARRAY => read!(Vec<String>, Cell::Texts),
            _ => read!(String, Cell::Text),
        };
        out.0.insert(column.name().to_string(), cell);
    }
    Ok(out)
}

/// A connection or a transaction of the client library, asked alike.
async fn postgres_run(
    on: &(impl tokio_postgres::GenericClient + Sync),
    sql: &str,
    args: &[Arg<'_>],
) -> StoreResult<u64> {
    on.execute(&typed(sql, args), &sent(args))
        .await
        .map_err(crate::postgres::err)
}

async fn postgres_read(
    on: &(impl tokio_postgres::GenericClient + Sync),
    sql: &str,
    args: &[Arg<'_>],
) -> StoreResult<Vec<Cells>> {
    let rows = on
        .query(&typed(sql, args), &sent(args))
        .await
        .map_err(crate::postgres::err)?;
    rows.iter().map(postgres_cells).collect()
}

struct PostgresHeld<'c>(deadpool_postgres::Transaction<'c>);

impl Held for PostgresHeld<'_> {
    const POSTGRES: bool = true;

    fn run<'t>(
        &'t mut self,
        sql: String,
        args: Vec<Arg<'t>>,
    ) -> StoreFuture<'t, u64> {
        Box::pin(async move { postgres_run(&*self.0, &sql, &args).await })
    }

    fn read<'t>(
        &'t mut self,
        sql: String,
        args: Vec<Arg<'t>>,
    ) -> StoreFuture<'t, Vec<Cells>> {
        Box::pin(async move { postgres_read(&*self.0, &sql, &args).await })
    }
}

impl PostgresDriver {
    async fn risk_step(&self, one: Locked<'_>) -> StoreResult<Done> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(crate::postgres::err)?;
        let mut held = PostgresHeld(tx);
        let done = async {
            if one.fenced() {
                self.check_origin_fence(&held.0).await?;
            }
            let (done, changes) = step(&mut held, one).await?;
            self.record_changes(&held.0, &changes, self.txns.next())
                .await?;
            Ok(done)
        }
        .await;
        match done {
            Ok(done) => {
                held.0.commit().await.map_err(crate::postgres::err)?;
                Ok(done)
            }
            Err(e) => {
                undone(held.0.rollback().await);
                Err(e)
            }
        }
    }
}

/// One column of a batch.
fn column<'r, R, T>(rows: &'r [R], of: impl Fn(&'r R) -> T) -> Vec<T> {
    rows.iter().map(of).collect()
}

impl Engine for PostgresDriver {
    const POSTGRES: bool = true;

    fn process(&self) -> String {
        self.origin.id()
    }

    fn run<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let mut attempt = 0;
            loop {
                let client = self.client().await?;
                let answer = postgres_run(&**client, &sql, &args).await;
                drop(client);
                if !again(&answer, &mut attempt).await {
                    return answer;
                }
            }
        })
    }

    fn read<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Vec<Cells>> {
        Box::pin(async move {
            let client = self.client().await?;
            postgres_read(&**client, &sql, &args).await
        })
    }

    fn numbered<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            let client = self.client().await?;
            let sql = format!("{} RETURNING id", typed(&sql, &args));
            let row = client
                .query_one(&sql, &sent(&args))
                .await
                .map_err(crate::postgres::err)?;
            Ok(row.get::<_, i64>("id").to_string())
        })
    }

    // A column at a time: a batch is one statement of a few arrays, however
    // many rows it holds.
    fn put_rows<'a>(
        &'a self,
        of: &'a VersionName,
        rows: &'a Rows,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            if rows.is_empty() {
                return Ok(0);
            }
            let client = self.client().await?;
            let (dataset, version) = (&of.dataset, &of.version);
            let answer = match rows {
                Rows::Geo(rows) => {
                    let columns = crate::written!(
                        POSTGRES,
                        "sts_risk_geo_ranges",
                        dataset,
                        version,
                        range_start,
                        range_end,
                        location_id,
                        continent,
                        country,
                        subdivision,
                        city,
                        registered_country,
                        latitude,
                        longitude,
                        accuracy_km,
                        anonymous_proxy,
                        satellite
                    );
                    let sql = format!(
                        "INSERT INTO sts_risk_geo_ranges ({columns}) SELECT \
                         $1, $2, u.* FROM unnest($3::inet[], $4::inet[], \
                         $5::bigint[], $6::text[], $7::text[], $8::text[], \
                         $9::text[], $10::text[], $11::float8[], \
                         $12::float8[], $13::bigint[], $14::bool[], \
                         $15::bool[]) AS u ON CONFLICT DO NOTHING"
                    );
                    client
                        .execute(
                            &sql,
                            &[
                                dataset,
                                version,
                                &column(rows, |r| r.start),
                                &column(rows, |r| r.end),
                                &column(rows, |r| r.location_id),
                                &column(rows, |r| r.continent.as_str()),
                                &column(rows, |r| r.country.as_str()),
                                &column(rows, |r| r.subdivision.as_str()),
                                &column(rows, |r| r.city.as_str()),
                                &column(rows, |r| {
                                    r.registered_country.as_str()
                                }),
                                &column(rows, |r| r.latitude),
                                &column(rows, |r| r.longitude),
                                &column(rows, |r| r.accuracy_km),
                                &column(rows, |r| r.anonymous_proxy),
                                &column(rows, |r| r.satellite),
                            ],
                        )
                        .await
                }
                Rows::Asn(rows) => {
                    let columns = crate::written!(
                        POSTGRES,
                        "sts_risk_asn_ranges",
                        dataset,
                        version,
                        range_start,
                        range_end,
                        asn,
                        as_org,
                        as_domain
                    );
                    let sql = format!(
                        "INSERT INTO sts_risk_asn_ranges ({columns}) SELECT \
                         $1, $2, u.* FROM unnest($3::inet[], $4::inet[], \
                         $5::bigint[], $6::text[], $7::text[]) AS u ON \
                         CONFLICT DO NOTHING"
                    );
                    client
                        .execute(
                            &sql,
                            &[
                                dataset,
                                version,
                                &column(rows, |r| r.start),
                                &column(rows, |r| r.end),
                                &column(rows, |r| r.asn),
                                &column(rows, |r| r.as_org.as_str()),
                                &column(rows, |r| r.as_domain.as_str()),
                            ],
                        )
                        .await
                }
                Rows::IpList(rows) => {
                    let columns = crate::written!(
                        POSTGRES,
                        "sts_risk_ip_lists",
                        realm,
                        dataset,
                        version,
                        range_start,
                        range_end,
                        category,
                        note
                    );
                    let sql = format!(
                        "INSERT INTO sts_risk_ip_lists ({columns}) SELECT $1, \
                         $2, $3, u.* FROM unnest($4::inet[], $5::inet[], \
                         $6::text[], $7::text[]) AS u ON CONFLICT DO NOTHING"
                    );
                    client
                        .execute(
                            &sql,
                            &[
                                &of.realm,
                                dataset,
                                version,
                                &column(rows, |r| r.start),
                                &column(rows, |r| r.end),
                                &column(rows, |r| r.category.as_str()),
                                &column(rows, |r| r.note.as_str()),
                            ],
                        )
                        .await
                }
                Rows::Fido(rows) => {
                    let columns = crate::written!(
                        POSTGRES,
                        "sts_risk_fido_authenticators",
                        dataset,
                        version,
                        key_kind,
                        authenticator_key,
                        description,
                        protocol_family,
                        certification_level,
                        latest_status,
                        latest_status_at,
                        compromised,
                        status_reports,
                        metadata_statement
                    );
                    let sql = format!(
                        "INSERT INTO sts_risk_fido_authenticators ({columns}) \
                         SELECT $1, $2, u.* FROM unnest($3::text[], \
                         $4::text[], $5::text[], $6::text[], $7::text[], \
                         $8::text[], $9::bigint[], $10::bool[], \
                         $11::text[]::jsonb[], $12::text[]::jsonb[]) AS u ON \
                         CONFLICT DO NOTHING"
                    );
                    client
                        .execute(
                            &sql,
                            &[
                                dataset,
                                version,
                                &column(rows, |r| r.key_kind.as_str()),
                                &column(rows, |r| r.key.to_lowercase()),
                                &column(rows, |r| r.description.as_str()),
                                &column(rows, |r| r.protocol_family.as_str()),
                                &column(rows, |r| {
                                    r.certification_level.as_str()
                                }),
                                &column(rows, |r| r.latest_status.as_str()),
                                &column(rows, |r| r.latest_status_at),
                                &column(rows, |r| r.compromised),
                                &column(rows, |r| r.status_reports.to_string()),
                                &column(rows, |r| {
                                    r.metadata_statement.to_string()
                                }),
                            ],
                        )
                        .await
                }
            };
            answer.map_err(crate::postgres::err)
        })
    }

    fn locked<'a>(&'a self, one: Locked<'a>) -> StoreFuture<'a, Done> {
        Box::pin(async move {
            let mut attempt = 0;
            loop {
                let answer = self.risk_step(one).await;
                if !again(&answer, &mut attempt).await {
                    return answer;
                }
            }
        })
    }
}

/// An address as MariaDB's `INET6` holds it: an IPv4 one mapped.
fn inet6(at: IpAddr) -> String {
    match address::plain(at) {
        IpAddr::V4(v4) => format!("::ffff:{v4}"),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

fn value(arg: &Arg<'_>) -> Value {
    match arg {
        Arg::Text(v) => Value::from(v.as_ref()),
        Arg::Int(v) => Value::from(*v),
        Arg::Real(v) => v.map_or(Value::NULL, Value::from),
        Arg::Bool(v) => v.map_or(Value::NULL, Value::from),
        Arg::Json(v) => Value::from(v.as_str()),
        Arg::Net(v) => Value::from(*v),
        Arg::Address(v) => Value::from(inet6(*v)),
        Arg::Texts(v) => Value::from(json!(v).to_string()),
    }
}

/// An address is compared as one: a text beside the column would be.
fn compared(sql: &str, args: &[Arg<'_>]) -> String {
    let mut out = String::with_capacity(sql.len() + 32);
    let mut args = args.iter();
    for c in sql.chars() {
        let arg = (c == '?').then(|| args.next()).flatten();
        match arg {
            Some(Arg::Address(_)) => out.push_str("CAST(? AS INET6)"),
            _ => out.push(c),
        }
    }
    out
}

fn bound(args: &[Arg<'_>]) -> Params {
    if args.is_empty() {
        return Params::Empty;
    }
    Params::Positional(args.iter().map(value).collect())
}

fn mariadb_cells(row: &mysql_async::Row) -> Cells {
    let mut out = Cells::default();
    for (at, column) in row.columns_ref().iter().enumerate() {
        let cell = match row.as_ref(at) {
            None | Some(Value::NULL) => Cell::Null,
            Some(Value::Bytes(b)) => {
                Cell::Text(String::from_utf8_lossy(b).into_owned())
            }
            Some(Value::Int(v)) => Cell::Int(*v),
            Some(Value::UInt(v)) => {
                Cell::Int(i64::try_from(*v).unwrap_or(i64::MAX))
            }
            Some(Value::Double(v)) => Cell::Real(*v),
            Some(Value::Float(v)) => Cell::Real(f64::from(*v)),
            Some(other) => Cell::Text(other.as_sql(true)),
        };
        out.0.insert(column.name_str().into_owned(), cell);
    }
    out
}

async fn mariadb_read(
    on: &mut impl Queryable,
    sql: &str,
    args: &[Arg<'_>],
) -> StoreResult<Vec<Cells>> {
    let rows: Vec<mysql_async::Row> = on
        .exec(compared(sql, args), bound(args))
        .await
        .map_err(crate::mariadb::err)?;
    Ok(rows.iter().map(mariadb_cells).collect())
}

struct MariadbHeld(mysql_async::Transaction<'static>);

impl Held for MariadbHeld {
    const POSTGRES: bool = false;

    fn run<'t>(
        &'t mut self,
        sql: String,
        args: Vec<Arg<'t>>,
    ) -> StoreFuture<'t, u64> {
        Box::pin(async move {
            self.0
                .exec_drop(compared(&sql, &args), bound(&args))
                .await
                .map_err(crate::mariadb::err)?;
            Ok(self.0.affected_rows())
        })
    }

    fn read<'t>(
        &'t mut self,
        sql: String,
        args: Vec<Arg<'t>>,
    ) -> StoreFuture<'t, Vec<Cells>> {
        Box::pin(async move { mariadb_read(&mut self.0, &sql, &args).await })
    }
}

impl MariadbDriver {
    async fn risk_step(&self, one: Locked<'_>) -> StoreResult<Done> {
        let tx = self
            .pool
            .start_transaction(TxOpts::default())
            .await
            .map_err(crate::mariadb::err)?;
        let mut held = MariadbHeld(tx);
        let done = async {
            if one.fenced() {
                self.check_origin_fence(&mut held.0).await?;
            }
            let (done, changes) = step(&mut held, one).await?;
            self.record_changes(&mut held.0, &changes, self.txns.next())
                .await?;
            Ok(done)
        }
        .await;
        match done {
            Ok(done) => {
                held.0.commit().await.map_err(crate::mariadb::err)?;
                Ok(done)
            }
            Err(e) => {
                undone(held.0.rollback().await);
                Err(e)
            }
        }
    }
}

/// The rows of a batch as MariaDB takes them: the columns, and each row's
/// values with about how many bytes they are.
fn flat(
    of: &VersionName,
    rows: &Rows,
) -> StoreResult<(&'static str, Vec<Vec<Value>>)> {
    let head = || vec![Value::from(&of.dataset), Value::from(&of.version)];
    let ends = |start: IpAddr, end: IpAddr| {
        [Value::from(inet6(start)), Value::from(inet6(end))]
    };
    let number = |v: Option<f64>| match v {
        None => Ok(Value::NULL),
        Some(v) if v.is_finite() => Ok(Value::from(v)),
        Some(v) => Err(StoreError::of(
            Fault::Permanent,
            format!(
                "{}persistence: \"{v}\" is not a value a coordinate holds, \
                 and is refused on MariaDB rather than stored as a \
                 substitute.",
                tag(codes::STS_STORE_0160)
            ),
        )),
    };
    Ok(match rows {
        Rows::Geo(rows) => {
            let columns = crate::written!(
                MARIADB,
                "sts_risk_geo_ranges",
                dataset,
                version,
                range_start,
                range_end,
                location_id,
                continent,
                country,
                subdivision,
                city,
                registered_country,
                latitude,
                longitude,
                accuracy_km,
                anonymous_proxy,
                satellite
            );
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let mut one = head();
                one.extend(ends(r.start, r.end));
                one.extend([
                    Value::from(r.location_id),
                    Value::from(&r.continent),
                    Value::from(&r.country),
                    Value::from(&r.subdivision),
                    Value::from(&r.city),
                    Value::from(&r.registered_country),
                    number(r.latitude)?,
                    number(r.longitude)?,
                    Value::from(r.accuracy_km),
                    Value::from(r.anonymous_proxy),
                    Value::from(r.satellite),
                ]);
                out.push(one);
            }
            (columns, out)
        }
        Rows::Asn(rows) => {
            let columns = crate::written!(
                MARIADB,
                "sts_risk_asn_ranges",
                dataset,
                version,
                range_start,
                range_end,
                asn,
                as_org,
                as_domain
            );
            let of = |r: &AsnRow| {
                let mut one = head();
                one.extend(ends(r.start, r.end));
                one.extend([
                    Value::from(r.asn),
                    Value::from(&r.as_org),
                    Value::from(&r.as_domain),
                ]);
                one
            };
            (columns, rows.iter().map(of).collect())
        }
        Rows::IpList(rows) => {
            let columns = crate::written!(
                MARIADB,
                "sts_risk_ip_lists",
                dataset,
                version,
                realm,
                range_start,
                range_end,
                category,
                note
            );
            let of = |r: &ListRow| {
                let mut one = head();
                one.push(Value::from(&of.realm));
                one.extend(ends(r.start, r.end));
                one.extend([Value::from(&r.category), Value::from(&r.note)]);
                one
            };
            (columns, rows.iter().map(of).collect())
        }
        Rows::Fido(rows) => {
            let columns = crate::written!(
                MARIADB,
                "sts_risk_fido_authenticators",
                dataset,
                version,
                key_kind,
                authenticator_key,
                description,
                protocol_family,
                certification_level,
                latest_status,
                latest_status_at,
                compromised,
                status_reports,
                metadata_statement
            );
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                keyed(false, r)?;
                let mut one = head();
                one.extend([
                    Value::from(&r.key_kind),
                    Value::from(r.key.to_lowercase()),
                    Value::from(&r.description),
                    Value::from(&r.protocol_family),
                    Value::from(&r.certification_level),
                    Value::from(&r.latest_status),
                    Value::from(r.latest_status_at),
                    Value::from(r.compromised),
                    Value::from(r.status_reports.to_string()),
                    Value::from(r.metadata_statement.to_string()),
                ]);
                out.push(one);
            }
            (columns, out)
        }
    })
}

/// About how much of a statement a row is.
fn weight(row: &[Value]) -> usize {
    row.iter()
        .map(|v| match v {
            Value::Bytes(b) => b.len() + 5,
            _ => 9,
        })
        .sum()
}

/// A batch cut into statements the server takes.
fn statements(rows: Vec<Vec<Value>>) -> Vec<Vec<Vec<Value>>> {
    let mut out: Vec<Vec<Vec<Value>>> = Vec::new();
    let (mut bytes, mut values) = (0, 0);
    for row in rows {
        let (more, width) = (weight(&row), row.len());
        let full =
            bytes + more > STATEMENT_BYTES || values + width > STATEMENT_VALUES;
        if full || out.is_empty() {
            out.push(Vec::new());
            (bytes, values) = (0, 0);
        }
        bytes += more;
        values += width;
        if let Some(last) = out.last_mut() {
            last.push(row);
        }
    }
    out
}

impl Engine for MariadbDriver {
    const POSTGRES: bool = false;

    fn process(&self) -> String {
        self.origin.id()
    }

    fn run<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let sql = compared(&sql, &args);
            let mut attempt = 0;
            loop {
                let mut conn = self.conn().await?;
                let answer = conn
                    .exec_drop(sql.as_str(), bound(&args))
                    .await
                    .map_err(crate::mariadb::err);
                let answer = answer.map(|()| conn.affected_rows());
                drop(conn);
                if !again(&answer, &mut attempt).await {
                    return answer;
                }
            }
        })
    }

    fn read<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, Vec<Cells>> {
        Box::pin(async move {
            let mut conn = self.conn().await?;
            mariadb_read(&mut conn, &sql, &args).await
        })
    }

    fn numbered<'a>(
        &'a self,
        sql: String,
        args: Vec<Arg<'a>>,
    ) -> StoreFuture<'a, String> {
        Box::pin(async move {
            for arg in &args {
                if let Arg::Net(prefix) = arg {
                    fits(
                        false,
                        "sts_risk_failures.address_prefix",
                        prefix,
                        50,
                    )?;
                }
            }
            let mut conn = self.conn().await?;
            conn.exec_drop(sql, bound(&args))
                .await
                .map_err(crate::mariadb::err)?;
            Ok(conn
                .last_insert_id()
                .map(|id| id.to_string())
                .unwrap_or_default())
        })
    }

    // The rows of a version that is loading are nobody's to read, so a
    // batch of several statements needs no transaction: a load that fails
    // between two leaves a version that is refused.
    fn put_rows<'a>(
        &'a self,
        of: &'a VersionName,
        rows: &'a Rows,
    ) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            named(false, of)?;
            let table = match rows.kind() {
                RowKind::Geo => "sts_risk_geo_ranges",
                RowKind::Asn => "sts_risk_asn_ranges",
                RowKind::IpList => "sts_risk_ip_lists",
                RowKind::Fido => "sts_risk_fido_authenticators",
            };
            let (columns, rows) = flat(of, rows)?;
            let mut added = 0;
            for part in statements(rows) {
                let width = part.first().map_or(0, Vec::len);
                let marks = format!("({})", vec!["?"; width].join(", "));
                let sql = format!(
                    "INSERT IGNORE INTO {table} ({columns}) VALUES {}",
                    vec![marks; part.len()].join(", ")
                );
                let values: Vec<Value> = part.into_iter().flatten().collect();
                let mut attempt = 0;
                added += loop {
                    let mut conn = self.conn().await?;
                    let answer = conn
                        .exec_drop(
                            sql.as_str(),
                            Params::Positional(values.clone()),
                        )
                        .await
                        .map_err(crate::mariadb::err);
                    let answer = answer.map(|()| conn.affected_rows());
                    drop(conn);
                    if !again(&answer, &mut attempt).await {
                        break answer?;
                    }
                };
            }
            Ok(added)
        })
    }

    fn locked<'a>(&'a self, one: Locked<'a>) -> StoreFuture<'a, Done> {
        Box::pin(async move {
            let mut attempt = 0;
            loop {
                let answer = self.risk_step(one).await;
                if !again(&answer, &mut attempt).await {
                    return answer;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_sent_as_what_it_is() {
        let args = [Arg::Int(1), Arg::Json("{}".into()), Arg::Net("a")];
        let sql = typed("a = ? AND b = ? AND c = ?", &args);
        assert_eq!(
            sql,
            "a = $1::bigint AND b = $2::text::jsonb AND c = $3::text::cidr"
        );
        let at: IpAddr = [192, 0, 2, 1].into();
        let args = [Arg::Int(1), Arg::Address(at)];
        assert_eq!(
            compared("a = ? AND b <= ?", &args),
            "a = ? AND b <= CAST(? AS INET6)"
        );
        assert_eq!(inet6(at), "::ffff:192.0.2.1");
    }

    #[test]
    fn a_batch_is_cut_to_what_a_statement_carries() {
        let rows = vec![vec![Value::from(1); 15]; 5000];
        let parts = statements(rows);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.iter().map(Vec::len).sum::<usize>(), 5000);
        let wide = vec![vec![Value::from("x".repeat(3 << 20))]; 3];
        assert_eq!(statements(wide).len(), 3);
        assert!(statements(Vec::new()).is_empty());
    }
}
