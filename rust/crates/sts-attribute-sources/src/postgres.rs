// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PostgreSQL source (Node's `pg` through Knex).
//!
//! A LOOKUP IS A TRANSACTION OF ITS OWN, sent in one go: what holds for the
//! statement (its time limit, how it writes an instant) is set for that
//! transaction alone, so a pooler that hands the server's session to
//! somebody else hands on nothing of ours. The statement is unnamed for the
//! same reason.
//!
//! THE COLUMNS COME AS TEXT, each with its type's name beside it: the binary
//! form is another for every type, and a type this client has never heard of
//! would cost it more questions.

use std::error::Error as _;
use std::future::Future;

use bytes::BytesMut;
use sts_core::errors::codes;
use tokio_postgres::config::SslMode;
use tokio_postgres::tls::{ChannelBinding, TlsConnect, TlsStream};
use tokio_postgres::types::{to_sql_checked, Format, IsNull, ToSql, Type};
use tokio_postgres::{Client, Connection, Row};

use crate::definition::identifier_problem;
use crate::pool::{Found, Question};
use crate::texts;
use crate::wire::{Allowance, Bounded, BoxFuture, Link, Unread};

/// SQLSTATE `query_canceled`, which the time limit is answered with.
const CANCELED: &str = "57014";

struct Secure(Allowance);

impl TlsStream for Bounded {
    fn channel_binding(&self) -> ChannelBinding {
        // The server is known by its certificate, which was verified.
        ChannelBinding::none()
    }
}

// For a link of any lifetime, though each is `'static`: the compiler forgets
// that where it asks whether a future that dials is `Send`.
impl<'l> TlsConnect<Box<dyn Link + 'l>> for Secure {
    type Stream = Bounded;
    type Error = Unread;
    type Future = BoxFuture<'l, Result<Bounded, Unread>>;

    fn connect(self, link: Box<dyn Link + 'l>) -> Self::Future {
        Box::pin(async move {
            let wire = link.secure().await?;
            Ok(Bounded::new(wire, &self.0))
        })
    }
}

/// A value sent as the text it is, for the server to read as the column's
/// type, as `pg` sends one.
#[derive(Debug)]
struct AsText<'a>(&'a str);

impl ToSql for AsText<'_> {
    fn to_sql(
        &self,
        _: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        out.extend_from_slice(self.0.as_bytes());
        Ok(IsNull::No)
    }

    fn accepts(_: &Type) -> bool {
        true
    }

    fn encode_format(&self, _: &Type) -> Format {
        Format::Text
    }

    to_sql_checked!();
}

/// What the server or the connection said, without the words around it.
fn unread(e: &tokio_postgres::Error) -> Unread {
    let mut cause = e.source();
    while let Some(inner) = cause {
        if let Some(ours) = inner.downcast_ref::<Unread>() {
            return ours.clone();
        }
        cause = inner.source();
    }
    match e.as_db_error() {
        Some(said) if said.code().code() == CANCELED => {
            Unread::new(codes::STS_ATTR_0003, said.message())
        }
        Some(said) => Unread::failed(said.message()),
        None => match e.source() {
            Some(cause) => Unread::failed(format!("{e}: {cause}")),
            None => Unread::failed(e),
        },
    }
}

/// An open session. Its connection is driven by whoever asks something of
/// it, and stands still in between: nothing runs in the background for a
/// source nobody reads.
pub struct Session {
    client: Client,
    connection: Connection<Box<dyn Link>, Bounded>,
    allowance: Allowance,
}

impl Session {
    /// Signs in over a connection, which goes to TLS first or not at all.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn open(
        link: Box<dyn Link>,
        database: &str,
        user: &str,
        password: Option<&str>,
    ) -> Result<Session, Unread> {
        let allowance = Allowance::default();
        let mut config = tokio_postgres::Config::new();
        config
            .dbname(database)
            .user(user)
            .ssl_mode(SslMode::Require);
        if let Some(password) = password {
            config.password(password);
        }
        let (client, connection) = config
            .connect_raw(link, Secure(allowance.clone()))
            .await
            .map_err(|e| unread(&e))?;
        Ok(Session {
            client,
            connection,
            allowance,
        })
    }

    /// Asks one question. After an error the session is not used again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn ask(&mut self, asked: &Question<'_>) -> Result<Found, Unread> {
        self.allowance.renew();
        let sql = statement(asked)?;
        let limits = format!(
            "BEGIN; SET LOCAL statement_timeout = {}; SET LOCAL DateStyle = \
             'ISO'; SET LOCAL TimeZone = 'UTC'",
            asked.timeout_ms
        );
        let client = &self.client;
        let key = AsText(asked.key);
        let work = async {
            let given: [(&(dyn ToSql + Sync), Type); 1] =
                [(&key, Type::UNKNOWN)];
            // Polled in this order, so they are sent in it, together.
            let (began, rows, ended) = tokio::join!(
                biased;
                client.batch_execute(&limits),
                client.query_typed(&sql, &given),
                client.batch_execute("COMMIT"),
            );
            began?;
            let rows = rows?;
            ended?;
            Ok(rows)
        };
        let rows = beside(work, &mut self.connection).await?;
        found(asked, &rows)
    }
}

/// Runs what is asked beside the connection that carries it.
async fn beside<T>(
    work: impl Future<Output = Result<T, tokio_postgres::Error>>,
    connection: &mut Connection<Box<dyn Link>, Bounded>,
) -> Result<T, Unread> {
    let mut work = std::pin::pin!(work);
    tokio::select! {
        biased;
        done = &mut work => done.map_err(|e| unread(&e)),
        ended = connection => Err(match ended {
            Err(e) => unread(&e),
            Ok(()) => Unread::failed("the server closed the connection"),
        }),
    }
}

fn quoted(name: &str) -> String {
    let parts: Vec<String> = name
        .split('.')
        .map(|part| format!("\"{}\"", part.replace('"', "\"\"")))
        .collect();
    parts.join(".")
}

/// The one statement. Names are held to letters and digits and quoted; the
/// key is a parameter.
fn statement(asked: &Question<'_>) -> Result<String, Unread> {
    check_names(asked)?;
    let columns: Vec<String> = asked
        .columns
        .iter()
        .map(|column| {
            let name = quoted(column);
            // `format()` writes a value as its type does, where a cast to
            // text would cut a char(n) short.
            format!(
                "CASE WHEN {name} IS NULL THEN NULL ELSE format('%s', \
                 {name}) END, pg_typeof({name})::text"
            )
        })
        .collect();
    Ok(format!(
        "SELECT {} FROM {} WHERE {} = $1 LIMIT 2",
        columns.join(", "),
        quoted(asked.table),
        quoted(asked.key_column)
    ))
}

/// The names of a statement, held to the definition's rule again: a stored
/// definition may have been written by somebody who never met it.
// Hot path (each lookup): no span.
pub(crate) fn check_names(asked: &Question<'_>) -> Result<(), Unread> {
    let problem = identifier_problem("table", asked.table)
        .or_else(|| identifier_problem("column", asked.key_column))
        .or_else(|| {
            asked
                .columns
                .iter()
                .find_map(|column| identifier_problem("column", column))
        });
    match problem {
        Some(why) => Err(Unread::new(codes::STS_ATTR_0005, why)),
        None if asked.columns.is_empty() => Err(Unread::new(
            codes::STS_ATTR_0005,
            "the source maps no column",
        )),
        None => Ok(()),
    }
}

fn found(asked: &Question<'_>, rows: &[Row]) -> Result<Found, Unread> {
    let row = match rows {
        [] => return Ok(Found::Nobody),
        [row] => row,
        _ => return Ok(Found::Several),
    };
    let mut out = Vec::with_capacity(asked.columns.len());
    for (i, column) in asked.columns.iter().enumerate() {
        let text = |at: usize| {
            row.try_get::<_, Option<&str>>(at).map_err(|e| unread(&e))
        };
        let kind = text(2 * i + 1)?.unwrap_or("");
        let value = text(2 * i)?;
        let values = value.map(|v| texts::postgres(kind, v));
        out.push((column.to_string(), values.unwrap_or_default()));
    }
    Ok(Found::Row(out))
}
