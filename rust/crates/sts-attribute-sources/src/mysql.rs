// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A MySQL or MariaDB source (Node's `mysql2` through Knex), over
//! `mysql_common`'s packets.
//!
//! What is spoken is what one lookup needs: the greeting, TLS, the sign-in
//! by the methods `mysql2` has, and one prepared statement. A method this
//! does not know (MariaDB's `ed25519` and `parsec`, a Kerberos one) is
//! refused by its name. THE PASSWORD ITSELF is sent only where the method
//! asks for it, over a connection whose server was verified: there is no
//! other kind here.

use std::sync::Arc;

use mysql_common::constants::{CapabilityFlags, ColumnType};
use mysql_common::io::ParseBuf;
use mysql_common::packets::{
    AuthPlugin, AuthSwitchRequest, Column, ComStmtExecuteRequestBuilder,
    ErrPacket, HandshakePacket, HandshakeResponse, SslRequest, StmtPacket,
};
use mysql_common::proto::{Binary, MyDeserialize, MySerialize};
use mysql_common::row::RowDeserializer;
use mysql_common::value::{ServerSide, Value};
use sts_core::errors::codes;
use sts_credentials::js;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::pool::{Found, Question};
use crate::postgres::check_names;
use crate::wire::{Allowance, Bounded, Link, Unread, ANSWER_MAX};

const MAX_PACKET: u32 = 16 * 1024 * 1024 - 1;
/// `utf8mb4_general_ci`, which every server since 5.5.3 has.
const UTF8MB4: u8 = 45;
/// The character set of a column of bytes.
const BINARY: u16 = 63;
const COM_QUERY: u8 = 0x03;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_CLOSE: u8 = 0x19;
/// What a server answers a statement that ran out of its time with:
/// MariaDB, then MySQL.
const OUT_OF_TIME: [u16; 3] = [1969, 3024, 1317];
/// More steps than any method of signing in has.
const SIGN_IN_STEPS: usize = 8;

fn capabilities(server: CapabilityFlags) -> CapabilityFlags {
    (CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_LONG_PASSWORD
        | CapabilityFlags::CLIENT_TRANSACTIONS
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB
        | CapabilityFlags::CLIENT_SSL)
        & server
}

fn malformed(e: impl std::fmt::Display) -> Unread {
    Unread::failed(format!("the server's answer is not the protocol's: {e}"))
}

fn parsed<'a, T>(bytes: &'a [u8], context: T::Ctx) -> Result<T, Unread>
where
    T: MyDeserialize<'a>,
{
    ParseBuf(bytes).parse(context).map_err(malformed)
}

/// What an error packet says.
fn refused(bytes: &[u8]) -> Unread {
    let context = CapabilityFlags::CLIENT_PROTOCOL_41;
    match parsed::<ErrPacket>(bytes, context) {
        Ok(ErrPacket::Error(said)) => {
            let code = if OUT_OF_TIME.contains(&said.error_code()) {
                codes::STS_ATTR_0003
            } else {
                codes::STS_ATTR_0002
            };
            Unread::new(code, said.message_str())
        }
        Ok(ErrPacket::Progress(_)) => malformed("a report of progress"),
        Err(e) => e,
    }
}

/// Packets over a connection, each numbered after the one before it.
struct Packets<S> {
    stream: S,
    next: u8,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Packets<S> {
    async fn send(&mut self, payload: &[u8]) -> Result<(), Unread> {
        let length = u32::try_from(payload.len())
            .ok()
            .filter(|n| *n < MAX_PACKET)
            .ok_or_else(|| Unread::failed("the question is too long"))?;
        let mut out = length.to_le_bytes();
        out[3] = self.next;
        self.next = self.next.wrapping_add(1);
        let mut whole = Vec::with_capacity(payload.len() + 4);
        whole.extend_from_slice(&out);
        whole.extend_from_slice(payload);
        let sent = async {
            self.stream.write_all(&whole).await?;
            self.stream.flush().await
        };
        sent.await.map_err(Unread::failed)
    }

    async fn message(
        &mut self,
        message: &impl MySerialize,
    ) -> Result<(), Unread> {
        let mut out = Vec::new();
        message.serialize(&mut out);
        self.send(&out).await
    }

    /// The next packet; an error packet is the refusal it says.
    async fn read(&mut self) -> Result<Vec<u8>, Unread> {
        let mut head = [0u8; 4];
        self.stream
            .read_exact(&mut head)
            .await
            .map_err(Unread::failed)?;
        self.next = head[3].wrapping_add(1);
        let length = usize::from(head[0])
            | usize::from(head[1]) << 8
            | usize::from(head[2]) << 16;
        if length == 0 || length > ANSWER_MAX {
            return Err(malformed(format!("a packet of {length} bytes")));
        }
        let mut payload = vec![0; length];
        self.stream
            .read_exact(&mut payload)
            .await
            .map_err(Unread::failed)?;
        if payload[0] == 0xff {
            return Err(refused(&payload));
        }
        Ok(payload)
    }

    /// Skips `count` definitions and the packet that ends them.
    async fn columns(&mut self, count: usize) -> Result<Vec<Column>, Unread> {
        let mut out = Vec::new();
        if count == 0 {
            return Ok(out);
        }
        for _ in 0..count {
            let one = self.read().await?;
            out.push(parsed::<Column>(&one, ())?);
        }
        let end = self.read().await?;
        if !is_end(&end) {
            return Err(malformed("no end of the columns"));
        }
        Ok(out)
    }
}

/// An EOF packet, which no row is as short as.
fn is_end(packet: &[u8]) -> bool {
    packet.first() == Some(&0xfe) && packet.len() < 9
}

/// What a method of signing in answers a challenge with. The hashes are the
/// protocol's own, made by its library.
fn answer(
    method: &AuthPlugin<'_>,
    password: &str,
    challenge: &[u8],
) -> Result<Vec<u8>, Unread> {
    let mut clear = password.as_bytes().to_vec();
    clear.push(0);
    match method {
        AuthPlugin::MysqlNativePassword | AuthPlugin::CachingSha2Password => {
            Ok(method
                .gen_data((!password.is_empty()).then_some(password), challenge)
                .map(|data| data.to_vec())
                .unwrap_or_default())
        }
        AuthPlugin::MysqlClearPassword => Ok(clear),
        AuthPlugin::Other(name) if &**name == b"sha256_password" => Ok(clear),
        other => Err(Unread::failed(format!(
            "the server signs this user in by \"{}\", which this service \
             does not speak",
            String::from_utf8_lossy(other.as_bytes())
        ))),
    }
}

/// An open session.
pub struct Session {
    packets: Packets<Bounded>,
    allowance: Allowance,
    maria: bool,
    timeout_ms: Option<u64>,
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
        let mut plain = Packets {
            stream: link,
            next: 0,
        };
        let greeting = plain.read().await?;
        let greeting = parsed::<HandshakePacket>(&greeting, ())?.into_owned();
        let flags = capabilities(greeting.capabilities());
        if !flags.contains(CapabilityFlags::CLIENT_SSL) {
            return Err(Unread::failed("the server does not support TLS"));
        }
        plain
            .message(&SslRequest::new(flags, MAX_PACKET, UTF8MB4))
            .await?;
        let allowance = Allowance::default();
        let mut packets = Packets {
            stream: Bounded::new(plain.stream.secure().await?, &allowance),
            next: plain.next,
        };
        let password = password.unwrap_or("");
        // The method the server names first is its default; what the user's
        // is comes in a request to switch.
        let named = greeting.auth_plugin();
        let method = match named {
            Some(AuthPlugin::CachingSha2Password) => {
                AuthPlugin::CachingSha2Password
            }
            _ => AuthPlugin::MysqlNativePassword,
        };
        let first = answer(&method, password, &greeting.nonce())?;
        packets
            .message(&HandshakeResponse::new(
                Some(first),
                (8, 0, 0),
                Some(user.as_bytes()),
                Some(database.as_bytes()),
                Some(method),
                flags,
                None,
                MAX_PACKET,
            ))
            .await?;
        signed_in(&mut packets, password).await?;
        let version = greeting.server_version_str().to_lowercase();
        Ok(Session {
            packets,
            allowance,
            maria: version.contains("mariadb"),
            timeout_ms: None,
        })
    }

    async fn command(&mut self, what: u8, with: &[u8]) -> Result<(), Unread> {
        self.packets.next = 0;
        let mut out = vec![what];
        out.extend_from_slice(with);
        self.packets.send(&out).await
    }

    /// The server's own limit on a statement, so that it stops when nobody
    /// waits for it any more. An older server has none, and says so; the
    /// lookup has its own limit whatever the server does.
    async fn limit(&mut self, timeout_ms: u64) -> Result<(), Unread> {
        if self.timeout_ms == Some(timeout_ms) {
            return Ok(());
        }
        let sql = if self.maria {
            let seconds = timeout_ms as f64 / 1000.0;
            format!("SET SESSION max_statement_time = {seconds}")
        } else {
            format!("SET SESSION max_execution_time = {timeout_ms}")
        };
        self.command(COM_QUERY, sql.as_bytes()).await?;
        if let Err(e) = self.packets.read().await {
            if e.why.starts_with("Unknown system variable") {
                tracing::debug!("no limit on a statement: {}", e.why);
            } else {
                return Err(e);
            }
        }
        self.timeout_ms = Some(timeout_ms);
        Ok(())
    }

    /// Asks one question. After an error the session is not used again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn ask(&mut self, asked: &Question<'_>) -> Result<Found, Unread> {
        self.allowance.renew();
        let sql = statement(asked)?;
        self.limit(asked.timeout_ms).await?;
        self.command(COM_STMT_PREPARE, sql.as_bytes()).await?;
        let prepared = self.packets.read().await?;
        let prepared = parsed::<StmtPacket>(&prepared, ())?;
        if prepared.num_params() != 1
            || usize::from(prepared.num_columns()) != asked.columns.len()
        {
            return Err(malformed("another statement than was asked"));
        }
        self.packets.columns(1).await?;
        self.packets.columns(asked.columns.len()).await?;
        let given = [Value::Bytes(asked.key.as_bytes().to_vec())];
        let (execute, too_long) =
            ComStmtExecuteRequestBuilder::new(prepared.statement_id())
                .build(&given);
        if too_long {
            return Err(Unread::failed("the person's key is too long"));
        }
        self.packets.next = 0;
        self.packets.message(&execute).await?;
        let count = self.packets.read().await?;
        if count.as_slice() != [asked.columns.len() as u8] {
            return Err(malformed("another number of columns"));
        }
        let columns = self.packets.columns(asked.columns.len()).await?;
        let columns: Arc<[Column]> = columns.into();
        let mut rows = Vec::new();
        loop {
            let packet = self.packets.read().await?;
            if is_end(&packet) {
                break;
            }
            let row = parsed::<RowDeserializer<ServerSide, Binary>>(
                &packet,
                columns.clone(),
            )?;
            rows.push(row.into_inner().unwrap());
        }
        let id = prepared.statement_id().to_le_bytes();
        // It is answered by nothing.
        self.command(COM_STMT_CLOSE, &id).await?;
        found(asked, &columns, rows)
    }
}

/// Answers whatever the server asks until it says the user is signed in.
async fn signed_in(
    packets: &mut Packets<Bounded>,
    password: &str,
) -> Result<(), Unread> {
    for _ in 0..SIGN_IN_STEPS {
        let packet = packets.read().await?;
        match packet.as_slice() {
            [0x00, ..] => return Ok(()),
            // The method before 4.1, by a hash that proves nothing.
            [0xfe] => {
                return Err(Unread::failed(
                    "the server signs this user in by \"mysql_old_password\", \
                     which this service does not speak",
                ))
            }
            [0xfe, ..] => {
                let asked = parsed::<AuthSwitchRequest>(&packet, ())?;
                let next =
                    answer(&asked.auth_plugin(), password, asked.plugin_data());
                packets.send(&next?).await?;
            }
            // `caching_sha2_password`: it knows the password already, or it
            // asks for it.
            [0x01, 0x03] => {}
            [0x01, 0x04] => {
                let mut clear = password.as_bytes().to_vec();
                clear.push(0);
                packets.send(&clear).await?;
            }
            _ => return Err(malformed("a step of signing in")),
        }
    }
    Err(malformed("signing in does not end"))
}

/// The one statement. Names are held to letters and digits and quoted; the
/// key is a parameter.
fn statement(asked: &Question<'_>) -> Result<String, Unread> {
    check_names(asked)?;
    // A result set says how many columns it has in one byte up to here.
    if asked.columns.len() > 250 {
        return Err(Unread::new(
            codes::STS_ATTR_0005,
            "a source maps at most 250 columns",
        ));
    }
    let quoted = |name: &str| {
        let parts: Vec<String> = name
            .split('.')
            .map(|part| format!("`{}`", part.replace('`', "``")))
            .collect();
        parts.join(".")
    };
    let columns: Vec<String> =
        asked.columns.iter().map(|name| quoted(name)).collect();
    Ok(format!(
        "SELECT {} FROM {} WHERE {} = ? LIMIT 2",
        columns.join(", "),
        quoted(asked.table),
        quoted(asked.key_column)
    ))
}

fn found(
    asked: &Question<'_>,
    columns: &[Column],
    mut rows: Vec<Vec<Value>>,
) -> Result<Found, Unread> {
    if rows.len() > 1 {
        return Ok(Found::Several);
    }
    let Some(row) = rows.pop() else {
        return Ok(Found::Nobody);
    };
    let mut out = Vec::with_capacity(columns.len());
    for ((name, column), value) in asked.columns.iter().zip(columns).zip(row) {
        out.push((name.to_string(), texts_of(column, value)?));
    }
    Ok(Found::Row(out))
}

/// `textsOf()` over what `mysql2` makes of a column.
// Hot path (each value of a row): no span.
fn texts_of(column: &Column, value: Value) -> Result<Vec<String>, Unread> {
    let kind = column.column_type();
    let one = match value {
        Value::NULL => return Ok(Vec::new()),
        Value::Int(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        // Through its shortest text, as `parseFloat()` reads the server's.
        Value::Float(n) => js::number_text(js::number_of_text(&n.to_string())),
        Value::Double(n) => js::number_text(n),
        // No calendar has it, and what is written for it is none of the
        // person's dates.
        Value::Date(_, 0, ..) | Value::Date(_, _, 0, ..) => {
            return Err(Unread::failed(format!(
                "column {} holds a date that is none",
                column.name_str()
            )))
        }
        Value::Date(year, month, day, hour, minute, second, micros) => {
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:\
                 {second:02}.{:03}Z",
                micros / 1000
            )
        }
        Value::Time(negative, days, hours, minutes, seconds, micros) => {
            let mut out = format!(
                "{}{:02}:{minutes:02}:{seconds:02}",
                if negative { "-" } else { "" },
                u64::from(days) * 24 + u64::from(hours)
            );
            let places = usize::from(column.decimals().min(6));
            if places > 0 {
                out.push('.');
                out.push_str(&format!("{micros:06}")[..places]);
            }
            out
        }
        Value::Bytes(bytes) => {
            let no_text = matches!(
                kind,
                ColumnType::MYSQL_TYPE_BIT | ColumnType::MYSQL_TYPE_GEOMETRY
            );
            let number = matches!(
                kind,
                ColumnType::MYSQL_TYPE_NEWDECIMAL
                    | ColumnType::MYSQL_TYPE_DECIMAL
            );
            if kind == ColumnType::MYSQL_TYPE_JSON {
                let text = String::from_utf8_lossy(&bytes);
                return Ok(crate::texts::postgres("json", &text));
            }
            // Bytes that are no text are nothing an attribute holds.
            if no_text || (column.character_set() == BINARY && !number) {
                return Ok(Vec::new());
            }
            match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(e) => return Err(Unread::failed(e)),
            }
        }
    };
    Ok(vec![one])
}
