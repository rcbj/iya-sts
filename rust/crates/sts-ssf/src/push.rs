// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PUSH DELIVERY (RFC 8935, `ssf/ssf_http.ts`), without the socket: where a
//! SET may be sent, the request that sends it, and what an answer means.
//!
//! The runtime makes the request a [`PushRequest`] describes, whole: it
//! follows no redirect, checks the address it resolved before it connects
//! and connects to that one, reads no more than `max_bytes`, and gives up
//! at `timeout_ms`. What came back is an [`Answer`], [`judge`]d here; when
//! to try again is [`retry_after_ms`]'s number, which a scheduler waits.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use indexmap::IndexMap;
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js;
use url::Url;

use crate::owner::Receiver;
use crate::ports::World;
use crate::streams::Endpoints;
use crate::transmit::PushJob;

/// RFC 8417 section 7.2.
pub const SET_MEDIA_TYPE: &str = "application/secevent+jwt";

/// What this deployment is on the network, and what its mode lets a push do.
pub trait Network: Send + Sync {
    /// `loopbackOrigin()`: this process as it reaches itself.
    fn loopback_origin(&self) -> String;
    /// `mode.dialsPlainHttpOutbound()`.
    fn dials_plain_http(&self) -> bool;
    /// `mode.skipsOutboundTlsVerification()`.
    fn skips_tls_verification(&self) -> bool;
}

/// Where a SET may be sent.
#[derive(Clone, Copy)]
pub struct PushPolicy<'a> {
    pub world: World<'a>,
    pub network: &'a dyn Network,
}

/// Why an endpoint may not be pushed to; no code of its own is
/// STS-SSF-0034 when a push is made and STS-SSF-0012 when a stream is.
type Problem = (Option<ErrorCode>, String);

impl PushPolicy<'_> {
    /// `isOwnLoopback(raw)`.
    fn is_own(&self, url: &Url) -> bool {
        let own = Url::parse(&self.network.loopback_origin());
        own.is_ok_and(|own| own.origin() == url.origin())
    }

    /// `urlVerdict(raw)`.
    fn target(&self, raw: &str) -> Result<Url, Problem> {
        let text = js::trim(raw);
        if text.is_empty() {
            let why = "there is no delivery.endpoint_url on the stream";
            return Err((None, why.into()));
        }
        let url = Url::parse(text).map_err(|why| {
            (None, format!("\"{text}\" is not a URL ({why})"))
        })?;
        if !["https", "http"].contains(&url.scheme()) {
            return Err((
                None,
                format!(
                    "its scheme is \"{}\", and a push endpoint is https (or \
                     http, with ssf.pushAllowHttp on, in development mode)",
                    url.scheme()
                ),
            ));
        }
        if self.is_own(&url) {
            return Ok(url);
        }
        if url.scheme() == "http" {
            self.plain_http()?;
        }
        let hosts: Vec<String> = self
            .world
            .list("ssf.pushAllowedHosts")
            .into_iter()
            .map(|host| host.to_lowercase())
            .collect();
        let host = url.host_str().unwrap_or("");
        if !hosts.is_empty() && !hosts.contains(&host.to_lowercase()) {
            return Err((
                None,
                format!(
                    "its host \"{host}\" is not in ssf.pushAllowedHosts \
                     ({}). That list is empty by default, meaning any host; \
                     this deployment has set it",
                    hosts.join(", ")
                ),
            ));
        }
        Ok(url)
    }

    fn plain_http(&self) -> Result<(), Problem> {
        let travels = "A Security Event Token is somebody's security posture \
                       in transit, and the receiver's own \
                       authorization_header travels beside it";
        if !self.world.on("ssf.pushAllowHttp") {
            return Err((
                None,
                format!(
                    "it is an http:// URL and ssf.pushAllowHttp is off. \
                     {travels}"
                ),
            ));
        }
        if !self.network.dials_plain_http() {
            return Err((
                Some(codes::STS_SSF_0108),
                format!(
                    "it is an http:// URL, and this realm is in product mode \
                     (global.mode=product), where an SSF push delivery goes \
                     over https only whatever ssf.pushAllowHttp says. \
                     {travels}"
                ),
            ));
        }
        Ok(())
    }

    fn verification(&self, url: &Url, own: bool) -> Verify {
        if own {
            return Verify::OwnCertificate;
        }
        if url.scheme() == "https"
            && self.world.on("ssf.pushSkipTlsVerification")
        {
            if self.network.skips_tls_verification() {
                return Verify::Nobody;
            }
            tracing::warn!(
                "{}outbound: ssf.pushSkipTlsVerification is on and is \
                 IGNORED, because this realm is in product mode.",
                sts_core::log::tag(codes::STS_SSF_0109)
            );
        }
        Verify::Truststores
    }
}

impl Endpoints for PushPolicy<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    fn problem(&self, url: &str) -> Option<(ErrorCode, String)> {
        let (code, why) = self.target(url).err()?;
        Some((code.unwrap_or(codes::STS_SSF_0012), why))
    }
}

/// How the receiver's certificate is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// Against the realm's truststores for `outbound-ssf`, and the host's
    /// name.
    Truststores,
    /// It is this process: its own listener certificate and no other.
    OwnCertificate,
    /// Not at all. Development only.
    Nobody,
}

/// How long and how often a push is tried.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PushOptions {
    pub timeout_ms: f64,
    pub retries: f64,
    pub retry_delay_ms: f64,
}

impl PushOptions {
    /// The receiver's application's, else the realm's (`pushOptionsFor()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(world: World<'_>, owner: &Receiver) -> PushOptions {
        let held = |key: &str, least: f64| {
            let n = js::number(&owner.setting(world, key).value);
            if n.is_finite() && n >= least {
                n
            } else {
                world.number(key)
            }
        };
        PushOptions {
            timeout_ms: held("ssf.pushTimeoutMs", 1.0),
            retries: held("ssf.pushRetries", 0.0),
            retry_delay_ms: held("ssf.pushRetryDelayMs", 0.0),
        }
    }
}

/// One POST. `Debug` draws neither the token nor the credential.
#[derive(Clone, PartialEq)]
pub struct PushRequest {
    pub url: Url,
    /// `Authorization`, as the receiver gave it; '' sends none.
    pub authorization: String,
    pub body: String,
    pub verify: Verify,
    /// The address the host resolves to is checked before it is dialled, as
    /// every federation request's is (STS-SSF-0158 where it may not be).
    pub check_address: bool,
    pub timeout_ms: f64,
    pub max_bytes: f64,
}

impl std::fmt::Debug for PushRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushRequest")
            .field("origin", &self.url.origin().ascii_serialization())
            .field("verify", &self.verify)
            .finish_non_exhaustive()
    }
}

/// What came of a push.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PushResult {
    pub ok: bool,
    pub status: u16,
    /// RFC 8935 section 2.4's `err` and `description`.
    pub err: String,
    pub description: String,
    pub why: String,
    pub code: Option<ErrorCode>,
    pub retryable: bool,
}

fn failed(code: ErrorCode, status: u16, why: impl Into<String>) -> PushResult {
    PushResult {
        status,
        why: why.into(),
        code: Some(code),
        ..PushResult::default()
    }
}

/// `dialPush()` up to the socket: the request, or why none is made.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request(
    policy: PushPolicy<'_>,
    job: &PushJob,
) -> Result<PushRequest, PushResult> {
    let world = policy.world;
    if !world.on("ssf.pushDelivery") {
        return Err(failed(
            codes::STS_SSF_0033,
            0,
            "ssf.pushDelivery is off, so this service makes no outbound \
             request at all. Poll delivery (urn:ietf:rfc:8936) needs none — \
             the receiver comes here.",
        ));
    }
    let url = policy.target(&job.endpoint_url).map_err(|(code, why)| {
        failed(
            code.unwrap_or(codes::STS_SSF_0034),
            0,
            format!("the delivery endpoint cannot be dialled: {why}"),
        )
    })?;
    let own = policy.is_own(&url);
    if url.scheme() == "http" && !own {
        tracing::warn!(
            "ssf: pushing a Security Event Token to {} over plain http \
             because ssf.pushAllowHttp is ON. The event and the receiver's \
             authorization_header both travel in clear.",
            url.origin().ascii_serialization()
        );
    }
    Ok(PushRequest {
        verify: policy.verification(&url, own),
        url,
        authorization: job.credential.clone(),
        body: job.entry.token.clone(),
        check_address: !own,
        timeout_ms: job.options.timeout_ms,
        max_bytes: world.number("ssf.pushMaxResponseBytes"),
    })
}

/// What a push got back.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Response {
        status: u16,
        location: Option<String>,
        body: Vec<u8>,
        /// It went on past `max_bytes`, and was cut off there.
        too_long: bool,
    },
    /// The address may not be dialled, and nothing was sent.
    AddressRefused {
        why: String,
    },
    TimedOut,
    /// The receiver's certificate is not one to trust.
    Untrusted {
        why: String,
    },
    /// The connection failed.
    Failed {
        why: String,
    },
    /// The response failed part way.
    Cut {
        status: u16,
        why: String,
    },
    /// This process's own certificate could not be read.
    NoOwnCertificate {
        why: String,
    },
}

/// `dialPush()` after the socket.
#[tracing::instrument(level = "debug", skip_all)]
pub fn judge(request: &PushRequest, answer: &Answer) -> PushResult {
    let again = |result: PushResult| PushResult {
        retryable: true,
        ..result
    };
    match answer {
        Answer::Response {
            status,
            location,
            body,
            too_long,
        } => {
            let to = location.as_deref().filter(|to| !to.is_empty());
            if let (300..=399, Some(to)) = (*status, to) {
                return failed(
                    codes::STS_SSF_0036,
                    *status,
                    format!(
                        "it answered {status} redirecting to \"{to}\", and \
                         this service does not follow a redirect on a push. \
                         The event and the receiver's authorization_header \
                         would go wherever that pointed."
                    ),
                );
            }
            if *too_long {
                return failed(
                    codes::STS_SSF_0037,
                    *status,
                    format!(
                        "it answered with more than {} bytes \
                         (ssf.pushMaxResponseBytes). RFC 8935 makes a \
                         success an EMPTY 202 and a failure a small JSON \
                         object, so this is not a push endpoint answering.",
                        js::number_text(request.max_bytes)
                    ),
                );
            }
            judge_status(*status, &String::from_utf8_lossy(body))
        }
        Answer::AddressRefused { why } => failed(
            codes::STS_SSF_0158,
            0,
            format!("the delivery endpoint cannot be dialled: {why}"),
        ),
        Answer::TimedOut => again(failed(
            codes::STS_SSF_0042,
            0,
            format!(
                "it did not answer within {}ms (ssf.pushTimeoutMs)",
                js::number_text(request.timeout_ms)
            ),
        )),
        Answer::Untrusted { why } => failed(
            codes::STS_SSF_0044,
            0,
            format!(
                "the request failed: {why}. Name the receiver's CA in \
                 ssf.pushCaFile to push to a receiver whose certificate \
                 nothing here trusts."
            ),
        ),
        Answer::Failed { why } => again(failed(
            codes::STS_SSF_0043,
            0,
            format!("the request failed: {why}"),
        )),
        Answer::Cut { status, why } => failed(
            codes::STS_SSF_0040,
            *status,
            format!("the response failed: {why}"),
        ),
        Answer::NoOwnCertificate { why } => failed(
            codes::STS_SSF_0035,
            0,
            format!(
                "this is one of this service's own receivers, on the \
                 loopback address, and its TLS certificate could not be read \
                 to verify the connection against: {why}"
            ),
        ),
    }
}

fn judge_status(status: u16, text: &str) -> PushResult {
    if [202, 200, 204].contains(&status) {
        return PushResult {
            ok: true,
            status,
            why: if status == 202 {
                String::new()
            } else {
                format!(
                    "it answered {status} rather than the 202 RFC 8935 \
                     section 2.3 specifies. The event was accepted; a \
                     stricter transmitter might not have treated it as \
                     delivered."
                )
            },
            ..PushResult::default()
        };
    }
    let json: Json = serde_json::from_str(text).unwrap_or_default();
    if status == 400 && js::truthy(&json["err"]) {
        let err = js::string(&json["err"]);
        let said = js::string_or(json.get("description"), "");
        let shown = if said.is_empty() {
            "(no description)"
        } else {
            &said
        };
        let why = format!("the receiver REFUSED the event: {err} — {shown}");
        return PushResult {
            err,
            description: said,
            ..failed(codes::STS_SSF_0038, status, why)
        };
    }
    let shown = if text.is_empty() {
        " with no body".to_string()
    } else {
        format!(": {}", text.chars().take(200).collect::<String>())
    };
    PushResult {
        retryable: status >= 500 || status == 429,
        ..failed(
            codes::STS_SSF_0039,
            status,
            format!("it answered {status}{shown}"),
        )
    }
}

/// `pushSetWithRetries()`: how long to wait before the next try, after
/// `made` of them; `None` gives up, and the event is a dead letter.
#[tracing::instrument(level = "debug", skip(options, result))]
pub fn retry_after_ms(
    options: &PushOptions,
    made: u32,
    result: &PushResult,
) -> Option<f64> {
    let more =
        !result.ok && result.retryable && f64::from(made) <= options.retries;
    more.then(|| options.retry_delay_ms * f64::from(made))
}

/// `transmitterIssuer(req)`: `ssf.issuer` where it is set, with the realm's
/// path after a value the realm only inherited; else the address the realm
/// answers on, which has its path already.
#[tracing::instrument(level = "debug")]
pub fn transmitter_issuer(
    configured: &str,
    own_to_realm: bool,
    realm_prefix: &str,
    base_url: &str,
) -> String {
    let configured = js::trim(configured);
    if configured.is_empty() {
        base_url.to_string()
    } else if own_to_realm {
        configured.to_string()
    } else {
        format!("{}{realm_prefix}", configured.trim_end_matches('/'))
    }
}

// ---- how many at once ----------------------------------------------------

#[derive(Default)]
struct Line {
    active: usize,
    /// Who waits, by receiver, the receiver whose turn is next first.
    waiting: IndexMap<String, VecDeque<u64>>,
    next: u64,
}

/// `acquirePushSlot()`: this process's pushes, no more than
/// `ssf.pushConcurrency` at once, the receivers taking turns so that a slow
/// one holds up only itself. Safe from any thread.
#[derive(Default)]
pub struct PushGate {
    line: Mutex<Line>,
}

/// The answer to asking for a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// Push now, then [`PushGate::done`].
    Go,
    /// Wait until [`PushGate::done`] answers this ticket.
    Wait(u64),
    /// `ssf.pushBacklog` pushes to this receiver wait already: this one is
    /// not made (STS-SSF-0092), and is a dead letter.
    Full { waiting: usize },
}

impl PushGate {
    fn with<T>(&self, work: impl FnOnce(&mut Line) -> T) -> T {
        // The line is whole between two calls, whoever panicked elsewhere.
        work(&mut self.line.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// `pushConcurrency()` (0 is no limit) and `pushBacklog()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn limits(world: World<'_>) -> (usize, usize) {
        (
            whole(world.number("ssf.pushConcurrency"), 0),
            whole(world.number("ssf.pushBacklog"), 2000),
        )
    }

    #[tracing::instrument(level = "debug", skip(self, world))]
    pub fn ask(&self, world: World<'_>, endpoint_url: &str) -> Turn {
        let (cap, backlog) = Self::limits(world);
        self.with(|line| {
            if cap == 0 || line.active < cap {
                line.active += 1;
                return Turn::Go;
            }
            let queue = line.waiting.get(endpoint_url);
            let waiting = queue.map_or(0, VecDeque::len);
            if waiting >= backlog {
                return Turn::Full { waiting };
            }
            line.next += 1;
            let ticket = line.next;
            line.waiting
                .entry(endpoint_url.to_string())
                .or_default()
                .push_back(ticket);
            Turn::Wait(ticket)
        })
    }

    /// A push ended: the tickets whose turn it now is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn done(&self, world: World<'_>) -> Vec<u64> {
        let cap = whole(world.number("ssf.pushConcurrency"), 0);
        self.with(|line| {
            line.active = line.active.saturating_sub(1);
            let mut out = Vec::new();
            while cap == 0 || line.active < cap {
                let Some((to, mut queue)) = line.waiting.shift_remove_index(0)
                else {
                    break;
                };
                let Some(ticket) = queue.pop_front() else {
                    continue;
                };
                if !queue.is_empty() {
                    line.waiting.insert(to, queue);
                }
                line.active += 1;
                out.push(ticket);
            }
            out
        })
    }

    /// `pushGateState()`: how many run, and how many wait.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn state(&self) -> (usize, usize) {
        self.with(|line| {
            (line.active, line.waiting.values().map(VecDeque::len).sum())
        })
    }

    /// The result of a push the line was too long for.
    #[tracing::instrument(level = "debug", skip(world))]
    pub fn full(world: World<'_>, waiting: usize) -> PushResult {
        failed(
            codes::STS_SSF_0092,
            0,
            format!(
                "the push was not made: {waiting} pushes to this receiver \
                 were already waiting for one of {} slots \
                 (ssf.pushConcurrency, ssf.pushBacklog)",
                whole(world.number("ssf.pushConcurrency"), 0)
            ),
        )
    }
}

fn whole(n: f64, fallback: usize) -> usize {
    if n.is_finite() && n > 0.0 {
        n.floor() as usize
    } else {
        fallback
    }
}
