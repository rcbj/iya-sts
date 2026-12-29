// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PUSH FINISH (RFC 9635 section 4.2.2; `gnap/gnap_http.ts`): whether
//! this service may POST to the address a client named, and what the answer
//! means. The dialling itself is the service's one outbound door, a trait.

use std::future::Future;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use url::Url;

/// Why a push was not made, or did not arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRefusal {
    pub code: ErrorCode,
    pub why: String,
    /// What the client answered, when it did.
    pub status: Option<u16>,
}

impl PushRefusal {
    fn new(code: ErrorCode, why: impl Into<String>) -> PushRefusal {
        PushRefusal {
            code,
            why: why.into(),
            status: None,
        }
    }
}

/// The `gnap.push*` settings and the mode's answer.
#[derive(Debug, Clone, Default)]
pub struct PushSettings {
    /// `gnap.pushFinish`.
    pub enabled: bool,
    /// `gnap.pushAllowHttp`.
    pub allow_http: bool,
    /// `gnap.pushAllowedHosts`; empty allows any.
    pub allowed_hosts: Vec<String>,
    /// `mode.dialsPlainHttpOutbound()`.
    pub plain_http_mode: bool,
    /// `gnap.pushTimeoutMs`; zero is 5000.
    pub timeout_ms: u64,
}

/// What the outbound door answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The response's status, its body read to the bound and dropped, no
    /// redirect followed.
    Answered(u16),
    /// The transport refused before anything was sent, under its own code.
    Refused(ErrorCode, String),
    TimedOut(String),
    Failed(String),
}

/// The one outbound door, as a push asks it.
pub trait PushDoor: Send + Sync {
    /// A host this service looked up and may dial.
    type Vetted: Send;

    /// `federation.outbound`.
    fn outbound_allowed(&self) -> bool;

    /// `vetHost(hostname)`: its addresses, or why none may be dialled.
    fn vet(
        &self,
        host: &str,
    ) -> impl Future<Output = Result<Self::Vetted, String>> + Send;

    /// POST `body` as JSON to the vetted address and no other, answering
    /// within `timeout_ms` and reading at most `max_bytes`.
    fn post(
        &self,
        url: &Url,
        vetted: Self::Vetted,
        body: Vec<u8>,
        timeout_ms: u64,
        max_bytes: usize,
    ) -> impl Future<Output = Delivery> + Send;
}

fn is_loopback(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host == "localhost" || host == "::1" || {
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4
            && parts[0] == "127"
            && parts.iter().all(|p| {
                (1..=3).contains(&p.len())
                    && p.bytes().all(|b| b.is_ascii_digit())
            })
    }
}

/// `urlVerdict(raw)`: whether the settings let this address be named. Asked
/// when a client names it, and again before it is dialled.
#[tracing::instrument(level = "debug", skip_all)]
pub fn url_verdict(
    raw: &str,
    settings: &PushSettings,
) -> Result<Url, PushRefusal> {
    let no = |why: String| Err(PushRefusal::new(codes::STS_GNAP_0601, why));
    let Ok(parsed) = Url::parse(raw) else {
        return no("the push finish URI is not an absolute URL".to_string());
    };
    let host = parsed.host_str().unwrap_or("").to_lowercase();
    match parsed.scheme() {
        "https" => {}
        "http" if !settings.allow_http => {
            return no("the push finish URI: it is an http:// URL and \
                       gnap.pushAllowHttp is off"
                .to_string())
        }
        "http" if settings.plain_http_mode || is_loopback(&host) => {}
        "http" => {
            return Err(PushRefusal::new(
                codes::STS_GNAP_0103,
                "the push finish URI: it is an http:// URL, and this realm is \
                 in product mode (global.mode=product), where a GNAP push \
                 interaction finish goes over https unless it is to a \
                 loopback address whatever gnap.pushAllowHttp says",
            ))
        }
        other => {
            return no(format!(
                "the push finish URI must be http(s); \"{other}:\" cannot be \
                 POSTed to"
            ))
        }
    }
    let allowed: Vec<String> = settings
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if !allowed.is_empty() && !allowed.contains(&host) {
        return no(format!(
            "the push finish URI's host {host} is not in \
             gnap.pushAllowedHosts"
        ));
    }
    Ok(parsed)
}

/// `addressVerdict()`: whether the outbound policy would dial `target`, asked
/// when a grant names it and again when the push is sent.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn address_verdict<D: PushDoor>(
    door: &D,
    target: &Url,
) -> Result<D::Vetted, PushRefusal> {
    let origin = target.origin().ascii_serialization();
    let undialled = |why: &str| {
        PushRefusal::new(
            codes::STS_GNAP_0606,
            format!("the push finish URI {origin} will not be dialled: {why}"),
        )
    };
    if !door.outbound_allowed() {
        return Err(undialled(
            "federation.outbound is off, so this service makes no outbound \
             request",
        ));
    }
    let host = target.host_str().unwrap_or("");
    door.vet(host).await.map_err(|why| {
        undialled(match why.trim_end_matches('.') {
            "" => "its host was refused",
            why => why,
        })
    })
}

/// `pushFinish(url, message)`. `unit` is the open unit of work, when there
/// is one: nothing is dialled from inside it.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn push_finish(
    door: &impl PushDoor,
    settings: &PushSettings,
    unit: Option<&str>,
    url: &str,
    message: &Json,
) -> Result<u16, PushRefusal> {
    let outcome = attempt(door, settings, unit, url, message).await;
    if let Err(e) = &outcome {
        tracing::warn!("{}gnap: {}", tag(e.code), e.why);
    }
    outcome
}

async fn attempt(
    door: &impl PushDoor,
    settings: &PushSettings,
    unit: Option<&str>,
    url: &str,
    message: &Json,
) -> Result<u16, PushRefusal> {
    if let Some(open) = unit {
        return Err(PushRefusal::new(codes::STS_STORE_0212, open));
    }
    if !settings.enabled {
        return Err(PushRefusal::new(
            codes::STS_GNAP_0600,
            "gnap.pushFinish is off, so this service makes no outbound \
             request.",
        ));
    }
    let target = url_verdict(url, settings)?;
    let vetted = address_verdict(door, &target).await?;
    let origin = target.origin().ascii_serialization();
    if target.scheme() == "http" {
        tracing::warn!(
            "gnap: pushing an interaction finish to {origin} over plain http \
             because gnap.pushAllowHttp is ON. The interaction reference \
             travels in clear."
        );
    }
    let timeout_ms = match settings.timeout_ms {
        0 => 5000,
        some => some,
    };
    let body = message.to_string().into_bytes();
    let answer = door
        .post(&target, vetted, body, timeout_ms, MAX_RESPONSE_BYTES)
        .await;
    classify(answer)
}

/// The bytes of an answer read before the connection is dropped.
pub const MAX_RESPONSE_BYTES: usize = 65536;

fn classify(answer: Delivery) -> Result<u16, PushRefusal> {
    let (code, why, status) = match answer {
        Delivery::Answered(status @ 200..=299) => return Ok(status),
        Delivery::Answered(status @ 300..=399) => (
            codes::STS_GNAP_0602,
            "the client answered the push with a redirect, which is not \
             followed"
                .to_string(),
            Some(status),
        ),
        Delivery::Answered(status) => (
            codes::STS_GNAP_0603,
            format!("the client answered the push with HTTP {status}"),
            Some(status),
        ),
        Delivery::Refused(code, why) => (code, why, None),
        Delivery::TimedOut(why) => {
            (codes::STS_GNAP_0605, format!("the push {why}"), None)
        }
        Delivery::Failed(why) => (
            codes::STS_GNAP_0604,
            format!("the push could not be delivered: {why}"),
            None,
        ),
    };
    Err(PushRefusal { code, why, status })
}
