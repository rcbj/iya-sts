// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Counter-based one-time codes as a MECHANISM: a port of `common/hotp.ts`
//! (RFC 4226, #1955 P4) — the look-ahead of section 7.4, the two-code
//! resynchronisation, the `otpauth://hotp/` URI and the settings that shape
//! them. Where the credential LIVES, and how its counter is spent once
//! across every node, is [`crate::credentials`]' business.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::secrets::constant_time_equals;

use crate::js;
use crate::ports::{Environment, Policies};
use crate::totp::{encode_uri_component, hotp, Totp};
use crate::Verdict;

/// The widest `hotp.window` (`common/properties.ts`).
pub const MAX_WINDOW: f64 = 100.0;
/// The widest `hotp.resyncWindow`.
pub const MAX_RESYNC_WINDOW: f64 = 1000.0;

/// `settings()`'s answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HotpSettings {
    pub enabled: bool,
    pub digits: f64,
    pub window: f64,
    pub resync_window: f64,
}

/// The mechanism.
pub struct Hotp {
    env: Arc<dyn Environment>,
    policies: Arc<dyn Policies>,
}

/// What a check reads out of a record before it looks at a code.
struct Held {
    digits: f64,
    algorithm: String,
    base: f64,
}

/// `numberOr()`: a whole number, or the fallback where it is not one.
/// Never "or the fallback where it is zero": zero is `hotp.window`'s legal
/// "no look-ahead".
fn number_or(value: &Json, fallback: f64) -> f64 {
    let n = js::number(value);
    if value.is_null() || value == &json!("") || !n.is_finite() {
        fallback
    } else {
        n.floor()
    }
}

impl Hotp {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(env: Arc<dyn Environment>, policies: Arc<dyn Policies>) -> Hotp {
        Hotp { env, policies }
    }

    /// `settings()`. Off stops an ENROLMENT, never a credential held.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn settings(&self) -> HotpSettings {
        let read = |key: &str, fallback: f64, lo: f64, hi: f64| {
            number_or(&self.env.setting(key), fallback).clamp(lo, hi)
        };
        HotpSettings {
            enabled: self.policies.allows("hotp", "second-factor"),
            digits: read("hotp.digits", 6.0, 6.0, 8.0),
            window: read("hotp.window", 10.0, 0.0, MAX_WINDOW),
            resync_window: read(
                "hotp.resyncWindow",
                100.0,
                2.0,
                MAX_RESYNC_WINDOW,
            ),
        }
    }

    /// `offered()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn offered(&self) -> bool {
        self.settings().enabled
    }

    fn held(&self, record: &Json) -> Held {
        let digits = match record.get("digits").filter(|v| js::truthy(v)) {
            Some(v) => js::number(v),
            None => self.settings().digits,
        };
        let base = js::number_or_fallback(record.get("counter"), 0.0).floor();
        Held {
            digits,
            algorithm: js::string_or(record.get("algorithm"), "SHA1"),
            base: if base > 0.0 { base } else { 0.0 },
        }
    }

    /// `secretOf()`: the decoded secret, or the refusal of a stored one
    /// nothing can read.
    fn secret_of(record: &Json) -> Result<Vec<u8>, Verdict> {
        let said = match Totp::base32_decode(&js::string_or_empty(
            record.get("secret"),
        )) {
            Ok(s) if !s.is_empty() => return Ok(s),
            Ok(_) => "it is empty".to_string(),
            Err(e) => e,
        };
        tracing::error!(
            "{}hotp: the stored secret could not be decoded: {}",
            tag(codes::STS_OATH_0002),
            said
        );
        Err(Verdict::coded(
            codes::STS_OATH_0002,
            json!({ "ok": false, "reason": "store",
                    "detail": "The stored shared secret could not be read." }),
        ))
    }

    /// `verify(record, presented, { window })`: `{ ok, counter, next,
    /// ahead }` or a refusal (`shape`, `store`, `mismatch`). Every counter
    /// of the window is computed even after a match, so the time taken does
    /// not say which matched; the match kept is the lowest. `Err` where
    /// Node throws: an algorithm `crypto.hotpCode()` does not know.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify(
        &self,
        record: &Json,
        presented: &Json,
        window: Option<&Json>,
    ) -> Result<Verdict, String> {
        let held = self.held(record);
        let window = match window {
            None => self.settings().window,
            Some(w) => js::number_or_fallback(Some(w), 0.0)
                .floor()
                .clamp(0.0, MAX_WINDOW),
        };
        let code = cleaned(presented);
        if !shaped(&code, held.digits) {
            return Ok(Verdict::coded(
                codes::STS_OATH_0001,
                json!({ "ok": false, "reason": "shape",
                    "detail": format!("A code is {} digits.",
                                      js::number_text(held.digits)) }),
            ));
        }
        let secret = match Hotp::secret_of(record) {
            Ok(s) => s,
            Err(refused) => return Ok(refused),
        };
        let mut matched = None;
        for (counter, one) in codes_from(&secret, &held, window)? {
            if constant_time_equals(one.as_bytes(), code.as_bytes())
                && matched.is_none()
            {
                matched = Some(counter);
            }
        }
        Ok(match matched {
            Some(counter) => accepted(counter, held.base),
            None => Verdict::coded(
                codes::STS_OATH_0003,
                json!({ "ok": false, "reason": "mismatch",
                    "detail": "That code is not right. If your token has \
                               been pressed many times without signing in, \
                               resynchronise it with two codes in a row." }),
            ),
        })
    }

    /// `resync(record, first, second)`: the counter two CONSECUTIVE codes
    /// came from, over the larger window (RFC 4226 section 7.4). `next` is
    /// past the second, so neither can be presented again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resync(
        &self,
        record: &Json,
        first: &Json,
        second: &Json,
    ) -> Result<Verdict, String> {
        let held = self.held(record);
        let window = self.settings().resync_window;
        let (one, two) = (cleaned(first), cleaned(second));
        if !shaped(&one, held.digits) || !shaped(&two, held.digits) {
            return Ok(Verdict::coded(
                codes::STS_OATH_0001,
                json!({ "ok": false, "reason": "shape",
                    "detail": format!("Resynchronising takes two codes of {} \
                                       digits, one after the other.",
                                      js::number_text(held.digits)) }),
            ));
        }
        let secret = match Hotp::secret_of(record) {
            Ok(s) => s,
            Err(refused) => return Ok(refused),
        };
        let at = codes_from(&secret, &held, window)?;
        let mut matched = None;
        for pair in at.windows(2) {
            let first =
                constant_time_equals(pair[0].1.as_bytes(), one.as_bytes());
            let second =
                constant_time_equals(pair[1].1.as_bytes(), two.as_bytes());
            if first & second && matched.is_none() {
                matched = Some(pair[1].0);
            }
        }
        Ok(match matched {
            Some(counter) => accepted(counter, held.base),
            None => Verdict::coded(
                codes::STS_OATH_0004,
                json!({ "ok": false, "reason": "mismatch",
                    "detail": format!("Those two codes are not consecutive \
                                       codes of this token within {} \
                                       presses. Press it twice more and \
                                       enter both codes.",
                                      js::number_text(window)) }),
            ),
        })
    }

    /// `otpauthUri(spec)`: the Key Uri Format, with `counter` in place of
    /// `period`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn otpauth_uri(
        issuer: &str,
        account: &str,
        secret: &str,
        digits: f64,
        counter: f64,
    ) -> String {
        let issuer = if issuer.is_empty() { "IYA STS" } else { issuer };
        let account = if account.is_empty() { "user" } else { account };
        format!(
            "otpauth://hotp/{}:{}?secret={}&issuer={}&algorithm=SHA1&\
             digits={}&counter={}",
            encode_uri_component(issuer),
            encode_uri_component(account),
            secret.trim_end_matches('='),
            encode_uri_component(issuer),
            js::number_text(if digits == 0.0 { 6.0 } else { digits }),
            js::number_text(counter.floor().max(0.0))
        )
    }
}

/// `cleaned()`: spaces and hyphens forgiven, as a token's display groups
/// its digits.
fn cleaned(presented: &Json) -> String {
    js::without_spaces_and_dashes(&match presented {
        Json::Null => String::new(),
        other => js::string(other),
    })
}

fn shaped(code: &str, digits: f64) -> bool {
    !code.is_empty()
        && code.bytes().all(|c| c.is_ascii_digit())
        && code.len() as f64 == digits
}

/// The codes from the record's counter to `window` past it.
fn codes_from(
    secret: &[u8],
    held: &Held,
    window: f64,
) -> Result<Vec<(f64, String)>, String> {
    (0..=window as u32)
        .map(|k| {
            let counter = held.base + f64::from(k);
            hotp(secret, counter, Some(held.digits), Some(&held.algorithm))
                .map(|code| (counter, code))
        })
        .collect()
}

fn accepted(counter: f64, base: f64) -> Verdict {
    Verdict::of(json!({ "ok": true, "counter": js::num(counter),
        "next": js::num(counter + 1.0), "ahead": js::num(counter - base) }))
}
