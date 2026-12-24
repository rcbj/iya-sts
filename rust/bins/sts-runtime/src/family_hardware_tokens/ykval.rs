// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! YK-VAL 2.0, `/wsapi/2.0/verify` (`authn/ykval.ts`, #1955 P5): a client
//! that holds an HMAC-SHA1 key asks whether an OTP is good, and the OTP is
//! spent by the asking. The client is checked in every mode; while
//! `yubiotp.ykval` is off nothing is. The order of the checks is the
//! reference server's (#2094).
//!
//! **A nonce is spent by a claim of the cluster**, so one request sent to
//! two nodes is answered once.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::Request as HttpRequest;
use axum::response::Response;
use serde_json::json;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::yubiotp::YubiOtp;
use tokio::runtime::Handle;

use super::HardwareTokenFamily;
use crate::family_page::{put, Arrived};

pub(super) const PATH: &str = "/wsapi/2.0/verify";
const NONCE_SCOPE: &str = "yubiotp.ykval-nonce";
const NONCE_MS: f64 = 300_000.0;
const MOST_SHOWN: usize = 64;

type Params = BTreeMap<String, String>;

/// What is answered. `key` signs it, where the client is known.
struct Verdict {
    status: &'static str,
    code: Option<ErrorCode>,
    key: String,
    /// Whether it carries the time and what was asked.
    whole: bool,
    username: String,
}

impl Verdict {
    fn bare(status: &'static str, code: ErrorCode) -> Verdict {
        Verdict {
            status,
            code: Some(code),
            key: String::new(),
            whole: false,
            username: String::new(),
        }
    }

    fn whole(status: &'static str, code: ErrorCode, key: &str) -> Verdict {
        Verdict {
            key: key.to_string(),
            whole: true,
            ..Verdict::bare(status, code)
        }
    }
}

// The query's parameters and then the form's, the first of each name.
fn params_of(query: &str, body: &[u8]) -> Params {
    let mut out = Params::new();
    for source in [query.as_bytes(), body] {
        let mut read = Params::new();
        for (name, value) in url::form_urlencoded::parse(source) {
            read.entry(name.into_owned())
                .or_insert_with(|| value.into_owned());
        }
        out.extend(read);
    }
    out
}

fn is_nonce(text: &str) -> bool {
    (16..=40).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl HardwareTokenFamily {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn verify(
        self: Arc<Self>,
        request: HttpRequest,
    ) -> Response {
        let arrived = Arrived::of(&self.shared.deps, &request);
        let body = request
            .extensions()
            .get::<sts_http::body::ParsedBody>()
            .map(|body| body.bytes.clone())
            .unwrap_or_default();
        let params = params_of(&arrived.query, &body);
        let asked = params.clone();
        let me = self.clone();
        let runtime = Handle::current();
        let verdict = self
            .shared
            .waiting(arrived.address, move || {
                let verdict = runtime.block_on(me.decide(&asked));
                me.recorded(&asked, &verdict);
                verdict
            })
            .await
            .unwrap_or_else(|why| {
                let code = codes::STS_YUBIOTP_0027;
                tracing::error!("{}ykval: not verified: {why}", tag(code));
                Verdict::bare("BACKEND_ERROR", code)
            });
        answer(&params, &verdict)
    }

    async fn decide(&self, params: &Params) -> Verdict {
        let said = |name: &str| {
            params.get(name).map(String::as_str).unwrap_or_default()
        };
        if !self.shared.deps.credentials.yubiotp().ykval_enabled() {
            let off = codes::STS_YUBIOTP_0012;
            return Verdict::bare("OPERATION_NOT_ALLOWED", off);
        }
        let (id, otp, nonce) = (said("id"), said("otp"), said("nonce"));
        let key = self.yubi.client_key(id).unwrap_or_default();
        let missing =
            |code, key: &str| Verdict::whole("MISSING_PARAMETER", code, key);
        if nonce.is_empty() {
            return missing(codes::STS_YUBIOTP_0013, &key);
        }
        let Some((public_id, _)) = YubiOtp::parse(otp) else {
            return Verdict::whole("BAD_OTP", codes::STS_YUBIOTP_0033, &key);
        };
        if id.is_empty() {
            return missing(codes::STS_YUBIOTP_0013, "");
        }
        if !is_nonce(nonce) {
            return missing(codes::STS_YUBIOTP_0034, &key);
        }
        if key.is_empty() {
            let unknown = codes::STS_YUBIOTP_0015;
            return Verdict::bare("NO_SUCH_CLIENT", unknown);
        }
        if said("h").is_empty() {
            return missing(codes::STS_YUBIOTP_0013, &key);
        }
        if !YubiOtp::signature_ok(&key, params) {
            return Verdict::bare("BAD_SIGNATURE", codes::STS_YUBIOTP_0014);
        }
        let realm = realm::current_id();
        let spent = self
            .shared
            .deps
            .claims
            .claim(NONCE_SCOPE, &format!("{id}\n{nonce}"), &realm, NONCE_MS)
            .await;
        match spent {
            Ok(_) => self.checked(&public_id, otp, &key).await,
            Err(ClaimRefused::Held) => {
                let code = codes::STS_YUBIOTP_0016;
                Verdict::whole("REPLAYED_REQUEST", code, &key)
            }
            Err(ClaimRefused::Store(why)) => {
                let code = codes::STS_YUBIOTP_0031;
                tracing::error!(
                    "{}yubiotp: a YK-VAL nonce could not be proved unused: \
                     {why}",
                    tag(code)
                );
                Verdict::whole("BACKEND_ERROR", code, &key)
            }
        }
    }

    // `checkOtp()`: whose key it is, and the OTP spent.
    async fn checked(&self, public_id: &str, otp: &str, key: &str) -> Verdict {
        let credentials = &self.shared.deps.credentials;
        let bad = |code| Verdict::whole("BAD_OTP", code, key);
        let Some(who) = credentials.yubi_holder(public_id) else {
            return bad(codes::STS_YUBIOTP_0017);
        };
        // One that could not be read is refused too.
        let mut verdict = if credentials.account_disabled(&who) {
            bad(codes::STS_YUBIOTP_0032)
        } else {
            let done = credentials.verify_yubi_otp(&who, otp).await;
            let reason = done.value["reason"].as_str().unwrap_or_default();
            match (done.ok(), reason) {
                (true, _) => Verdict {
                    code: None,
                    ..Verdict::whole("OK", codes::STS_YUBIOTP_0017, key)
                },
                (_, "replay") => {
                    Verdict::whole("REPLAYED_OTP", codes::STS_YUBIOTP_0018, key)
                }
                (_, "store" | "unusable") => Verdict::whole(
                    "BACKEND_ERROR",
                    codes::STS_YUBIOTP_0027,
                    key,
                ),
                _ => bad(codes::STS_YUBIOTP_0017),
            }
        };
        verdict.username = who;
        verdict
    }

    fn recorded(&self, params: &Params, verdict: &Verdict) {
        let said = |name: &str| {
            params.get(name).map(String::as_str).unwrap_or_default()
        };
        let id: String = said("id").chars().take(MOST_SHOWN).collect();
        let public_id =
            YubiOtp::parse(said("otp")).map_or(String::new(), |(id, _)| id);
        let shown = if id.is_empty() { "?" } else { &id };
        let mut row = json!({
            "category": "authentication", "action": "ykval.verify",
            "protocol": "YK-VAL 2.0", "channel": "http",
            "actor": format!("ykval:{id}"), "target": verdict.username,
            "outcome":
                if verdict.status == "OK" { "success" } else { "refused" },
            "summary": format!("YK-VAL verify for client {shown}: {}",
                               verdict.status),
            "detail": { "status": verdict.status, "publicId": public_id },
        });
        if let Some(code) = verdict.code {
            row["errorCode"] = json!(code.as_str());
        }
        self.shared.deps.audit.audit(&row);
    }
}

fn answer(params: &Params, verdict: &Verdict) -> Response {
    let mut fields = Params::new();
    fields.insert("status".into(), verdict.status.into());
    if verdict.whole {
        let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
        fields.insert("t".into(), now.to_string());
        for name in ["otp", "nonce"] {
            let said = params.get(name).cloned().unwrap_or_default();
            fields.insert(name.into(), said);
        }
        if verdict.status == "OK" {
            fields.insert("sl".into(), "100".into());
        }
    }
    if !verdict.key.is_empty() {
        if let Some(signed) = YubiOtp::sign(&verdict.key, &fields) {
            fields.insert("h".into(), signed);
        }
    }
    let lines: String = fields
        .iter()
        .map(|(name, value)| format!("{name}={value}\r\n"))
        .collect();
    let mut out = Response::new(axum::body::Body::from(lines));
    let headers = out.headers_mut();
    put(headers, "Content-Type", "text/plain; charset=utf-8", true);
    put(headers, "Cache-Control", "no-store", true);
    match verdict.code {
        Some(code) => sts_http::mark(out, code),
        None => out,
    }
}
