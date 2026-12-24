// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One message handed to an SMTP relay (RFC 5321) over the outbound door:
//! what `mail_transports.ts` has nodemailer do.
//!
//! NOTHING IS SAID IN THE CLEAR. The connection is TLS from its first byte,
//! or it is taken there by STARTTLS (RFC 3207) before a name, a login or a
//! message is said; a relay that does not offer STARTTLS is sent nothing.
//! What a relay says before its TLS is believed for one thing, whether it
//! offers STARTTLS, and whatever it sent past its answer to that ends the
//! session: it would be read as if it had come over TLS.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sts_mail::transports::{
    BoxFuture, RelayFactory, SmtpAccepted, SmtpAuth, SmtpFailure, SmtpOptions,
    SmtpRelay,
};
use sts_trust::ports::Outbound as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::outbound::{
    Destination, Effect, How, Identity, OutboundDoor, Tls, Unanswered, Verify,
};

/// The truststores a relay's certificate is held to.
const USE_CASE: &str = "outbound-smtp";
/// What a relay may say in one answer.
const ANSWER_MAX: usize = 64 * 1024;

/// Opens sessions over the one outbound door.
pub struct Relays(pub Arc<OutboundDoor>);

impl RelayFactory for Relays {
    fn open(&self, options: &SmtpOptions) -> Arc<dyn SmtpRelay> {
        Arc::new(Relay {
            door: self.0.clone(),
            options: options.clone(),
        })
    }
}

struct Relay {
    door: Arc<OutboundDoor>,
    options: SmtpOptions,
}

fn failed(code: &str, message: impl Into<String>) -> SmtpFailure {
    SmtpFailure {
        code: code.to_string(),
        message: message.into(),
        ..SmtpFailure::default()
    }
}

fn network(e: std::io::Error) -> SmtpFailure {
    failed("ESOCKET", e.to_string())
}

fn refused(e: Unanswered) -> SmtpFailure {
    failed(
        if e.how == How::Peer {
            "ETLS"
        } else {
            "ESOCKET"
        },
        e.why,
    )
}

/// What a relay answered: its code, and its lines.
struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        let code = self.code;
        let line = |line: &String| format!("{code} {line}");
        self.lines.iter().map(line).collect::<Vec<_>>().join("\n")
    }

    fn offers(&self, name: &str) -> bool {
        self.lines.iter().any(|line| {
            let word = line.split_whitespace().next().unwrap_or("");
            word.eq_ignore_ascii_case(name)
        })
    }

    /// What it is taken for where it is not what was asked for.
    fn refusal(&self, code: &str) -> SmtpFailure {
        SmtpFailure {
            code: code.to_string(),
            response_code: self.code,
            response: self.text(),
            message: String::new(),
        }
    }
}

/// The conversation. `held` is what came and was not read yet.
struct Session<S> {
    stream: S,
    held: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    fn over(stream: S) -> Session<S> {
        Session {
            stream,
            held: Vec::new(),
        }
    }

    async fn line(&mut self, read: &mut usize) -> Result<String, SmtpFailure> {
        loop {
            if let Some(end) = self.held.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.held.drain(..=end).collect();
                *read += line.len();
                let line = String::from_utf8_lossy(&line);
                return Ok(line.trim_end_matches(['\r', '\n']).to_string());
            }
            if *read + self.held.len() > ANSWER_MAX {
                return Err(failed("EPROTOCOL", "the relay does not stop"));
            }
            let mut more = [0u8; 4096];
            match self.stream.read(&mut more).await.map_err(network)? {
                0 => {
                    let why = "the relay closed the connection";
                    return Err(failed("ECONNECTION", why));
                }
                n => self.held.extend_from_slice(&more[..n]),
            }
        }
    }

    async fn reply(&mut self) -> Result<Reply, SmtpFailure> {
        let mut lines = Vec::new();
        let mut read = 0;
        loop {
            let line = self.line(&mut read).await?;
            let code = line.get(..3).and_then(|c| c.parse::<u16>().ok());
            let more = line.as_bytes().get(3).copied();
            let (Some(code), Some(b'-' | b' ') | None) = (code, more) else {
                return Err(failed("EPROTOCOL", "the relay speaks no SMTP"));
            };
            lines.push(line.get(4..).unwrap_or("").to_string());
            if more != Some(b'-') {
                return Ok(Reply { code, lines });
            }
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), SmtpFailure> {
        self.stream.write_all(bytes).await.map_err(network)?;
        self.stream.flush().await.map_err(network)
    }

    /// One command. A line of ours holds no line ending of anybody's.
    async fn say(&mut self, command: &str) -> Result<Reply, SmtpFailure> {
        if command.contains(['\r', '\n', '\0']) {
            return Err(failed("EENVELOPE", "a command of more than a line"));
        }
        self.write(format!("{command}\r\n").as_bytes()).await?;
        self.reply().await
    }

    async fn greeted(&mut self) -> Result<(), SmtpFailure> {
        match self.reply().await? {
            Reply { code: 220, .. } => Ok(()),
            other => Err(other.refusal("ECONNECTION")),
        }
    }

    async fn hello(&mut self, name: &str) -> Result<Reply, SmtpFailure> {
        match self.say(&format!("EHLO {name}")).await? {
            hello @ Reply { code: 250, .. } => Ok(hello),
            other => Err(other.refusal("ECONNECTION")),
        }
    }

    async fn login(&mut self, auth: &SmtpAuth) -> Result<(), SmtpFailure> {
        let last = match auth {
            SmtpAuth::Password { user, pass, method } if method == "PLAIN" => {
                let given = STANDARD.encode(format!("\0{user}\0{pass}"));
                self.say(&format!("AUTH PLAIN {given}")).await?
            }
            SmtpAuth::Password { user, pass, .. } => {
                let mut last = self.say("AUTH LOGIN").await?;
                for one in [user, pass] {
                    if last.code != 334 {
                        break;
                    }
                    last = self.say(&STANDARD.encode(one)).await?;
                }
                last
            }
            SmtpAuth::OAuth2 {
                user, access_token, ..
            } => {
                if access_token.is_empty() {
                    let why = "an access token is not fetched with a refresh \
                               token by this runtime yet";
                    return Err(failed("EAUTH", why));
                }
                let given = format!(
                    "user={user}\u{1}auth=Bearer {access_token}\u{1}\u{1}"
                );
                let given = STANDARD.encode(given);
                match self.say(&format!("AUTH XOAUTH2 {given}")).await? {
                    // It says why, and wants an empty line before its no.
                    Reply { code: 334, .. } => self.say("").await?,
                    last => last,
                }
            }
        };
        match last.code {
            235 => Ok(()),
            _ => Err(last.refusal("EAUTH")),
        }
    }

    async fn deliver(
        &mut self,
        hello: &Reply,
        from: &str,
        to: &str,
        raw: &[u8],
    ) -> Result<SmtpAccepted, SmtpFailure> {
        let wide = !(from.is_ascii() && to.is_ascii());
        if wide && !hello.offers("SMTPUTF8") {
            let why = "the relay takes no address outside ASCII (SMTPUTF8)";
            return Err(SmtpFailure {
                response_code: 553,
                ..failed("EENVELOPE", why)
            });
        }
        let utf8 = if wide { " SMTPUTF8" } else { "" };
        for command in [
            format!("MAIL FROM:<{from}>{utf8}"),
            format!("RCPT TO:<{to}>"),
        ] {
            let answer = self.say(&command).await?;
            if !(250..=252).contains(&answer.code) {
                return Err(answer.refusal("EENVELOPE"));
            }
        }
        let go = self.say("DATA").await?;
        if go.code != 354 {
            return Err(go.refusal("EMESSAGE"));
        }
        self.write(&as_data(raw)).await?;
        let answer = self.reply().await?;
        if answer.code != 250 {
            return Err(answer.refusal("EMESSAGE"));
        }
        Ok(SmtpAccepted {
            response: answer.text(),
            ..SmtpAccepted::default()
        })
    }
}

/// A message as DATA has it (RFC 5321 section 4.5.2): lines that end in CR
/// LF, one that begins with a dot given another, and the dot that ends it.
fn as_data(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 64 + 8);
    let text = raw.strip_suffix(b"\n").unwrap_or(raw);
    for line in text.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.first() == Some(&b'.') {
            out.push(b'.');
        }
        // A bare CR is a line's end to some relays.
        out.extend(line.iter().filter(|b| **b != b'\r'));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

impl Relay {
    fn verified(&self) -> Result<Tls, SmtpFailure> {
        let own = [self.options.ca_pem.clone()];
        let extra = if own[0].is_empty() { &[][..] } else { &own[..] };
        let anchors = self
            .door
            .policy()
            .anchors(USE_CASE, extra)
            .map_err(|e| failed("ETLS", e.why))?;
        let identity =
            (!self.options.client_cert_pem.is_empty()).then(|| Identity {
                certificate_pem: self.options.client_cert_pem.clone(),
                key_pem: self.options.client_key_pem.clone(),
            });
        Ok(Tls {
            verify: Verify::Against(anchors),
            identity,
            assess: true,
            pin: None,
        })
    }

    async fn session(
        &self,
        from: &str,
        to: &str,
        raw: &[u8],
    ) -> Result<SmtpAccepted, SmtpFailure> {
        let options = &self.options;
        let address = self
            .door
            .vet_host(&options.host, false)
            .await
            .map_err(|why| failed("EDNS", why))?;
        let tls = self.verified()?;
        let mut at = Destination {
            host: options.host.clone(),
            port: u16::try_from(options.port).unwrap_or(0),
            address: address.and_then(|one| one.parse().ok()),
            path: None,
            tls: None,
        };
        let me = from.rsplit('@').next().filter(|name| name.is_ascii());
        let me = me.unwrap_or("localhost");
        let named = |at: &Destination| Destination {
            host: options.server_name.clone(),
            tls: Some(tls.clone()),
            ..at.clone()
        };
        let mut session = if options.implicit_tls {
            if at.address.is_none() && options.server_name != options.host {
                at.address = self.looked_up().await?;
            }
            let to = named(&at);
            let open = self.door.connect(&to, Effect::Changes);
            let mut session = Session::over(open.await.map_err(refused)?);
            session.greeted().await?;
            session
        } else {
            let open = self.door.connect(&at, Effect::Changes);
            let mut plain = Session::over(open.await.map_err(refused)?);
            plain.greeted().await?;
            if !plain.hello(me).await?.offers("STARTTLS") {
                let why = "the relay does not offer STARTTLS";
                return Err(failed("ETLS", why));
            }
            let answer = plain.say("STARTTLS").await?;
            if answer.code != 220 {
                return Err(answer.refusal("ETLS"));
            }
            if !plain.held.is_empty() {
                let why = "the relay said more than its answer to STARTTLS \
                           before TLS";
                return Err(failed("ETLS", why));
            }
            let secure = self.door.secure(plain.stream, &named(&at)).await;
            Session::over(secure.map_err(|e| failed("ETLS", e.why))?)
        };
        let hello = session.hello(me).await?;
        if let Some(auth) = &options.auth {
            session.login(auth).await?;
        }
        let sent = session.deliver(&hello, from, to, raw).await?;
        // It has the message: how it says goodbye changes nothing.
        if let Err(e) = session.write(b"QUIT\r\n").await {
            tracing::debug!("mail: the relay left first: {}", e.message);
        }
        Ok(sent)
    }

    /// The host's address, where the certificate names something else.
    async fn looked_up(&self) -> Result<Option<std::net::IpAddr>, SmtpFailure> {
        let name = (self.options.host.as_str(), 0);
        let mut found = tokio::net::lookup_host(name).await.map_err(network)?;
        Ok(found.next().map(|at| at.ip()))
    }
}

impl SmtpRelay for Relay {
    fn send<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<SmtpAccepted, SmtpFailure>> {
        Box::pin(async move {
            // All of it, so that an attempt ends within its lease.
            let ms = u64::try_from(self.options.timeout_ms).unwrap_or(0);
            let within = Duration::from_millis(ms.max(1000));
            let sent = self.session(from, to, raw);
            match tokio::time::timeout(within, sent).await {
                Ok(sent) => sent,
                Err(_) => Err(failed(
                    "ETIMEDOUT",
                    format!(
                        "the relay did not take the message within {} ms \
                         (mail.timeoutMs)",
                        within.as_millis()
                    ),
                )),
            }
        })
    }
}

#[cfg(test)]
#[path = "smtp_tests.rs"]
pub(crate) mod tests;
