// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Yubico OTP as a MECHANISM, checked here and never at YubiCloud: a port
//! of `common/yubiotp.ts` (#1955 P5) as far as a person's credential goes —
//! the shape, the block opened under the key held, the moving factor, and a
//! slot minted to program. The inventory, its CSV and the YK-VAL endpoint
//! are the administrator's and are not here. The cipher is
//! `sts_crypto::yubiotp`'s; where the credential lives and how its counter
//! is spent is [`crate::credentials`]' business.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::secrets::constant_time_equals;
use sts_crypto::yubiotp::{self, modhex_decode, modhex_encode};

use crate::js;
use crate::ports::{Environment, Policies};
use crate::Verdict;

/// The shortest OTP accepted: a ciphertext and no public identity.
pub const MIN_OTP: usize = 32;
/// The longest: a sixteen-character public identity.
pub const MAX_OTP: usize = 48;
/// How many modhex characters of an OTP are the ciphertext.
pub const CIPHER_CHARS: usize = 32;

/// The mechanism.
pub struct YubiOtp {
    env: Arc<dyn Environment>,
    policies: Arc<dyn Policies>,
}

/// A slot to program: the AES key and private identity in hex, the public
/// identity in modhex. Neither secret is ever logged, so this has no
/// `Debug`.
pub struct Minted {
    pub key: String,
    pub private_id: String,
    pub public_id: String,
    /// The line that programs it, shown once.
    pub ykman: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of a hex text, or none.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn refuse(code: ErrorCode, reason: &str, detail: &str) -> Verdict {
    Verdict::coded(
        code,
        json!({ "ok": false, "reason": reason, "detail": detail }),
    )
}

/// `refusals.factor.yubiShape`.
pub(crate) const SHAPE: &str = "That is not a YubiKey OTP. Touch the key and \
                                enter the whole string it types.";
const NOT_DECRYPTED: &str =
    "That OTP does not decrypt under the key enrolled here.";

impl YubiOtp {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        env: Arc<dyn Environment>,
        policies: Arc<dyn Policies>,
    ) -> YubiOtp {
        YubiOtp { env, policies }
    }

    /// `offered()`: both `yubiotp.offered` and the authentication policy
    /// allow an enrolment. A credential held is checked either way.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn offered(&self) -> bool {
        self.env.setting("yubiotp.offered") == json!(true)
            && self.policies.allows("yubico-otp", "second-factor")
    }

    /// `looksLike(text)`: 32 to 48 characters, even, every one modhex.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn looks_like(text: &str) -> bool {
        let s = without_spaces(text);
        (MIN_OTP..=MAX_OTP).contains(&s.len()) && modhex_decode(&s).is_some()
    }

    /// `parse(text)`: the public identity and the ciphertext.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(text: &str) -> Option<(String, String)> {
        let s = without_spaces(text).to_lowercase();
        if !YubiOtp::looks_like(&s) {
            return None;
        }
        let (public_id, cipher) = s.split_at(s.len() - CIPHER_CHARS);
        Some((public_id.to_string(), cipher.to_string()))
    }

    /// `composite(use, session)`: the moving factor a replay is judged on.
    /// The use counter is FIFTEEN bits; its top bit says the key was
    /// touched with Caps Lock on, and counted in it would put one OTP 32768
    /// uses ahead of every later one.
    // Hot path (pure arithmetic): no span.
    pub fn composite(use_counter: u16, session: u8) -> i64 {
        i64::from(use_counter & 0x7fff) * 256 + i64::from(session)
    }

    /// `open({ k, p, publicId }, otp)`: `{ ok, fields: { publicId, use,
    /// session, composite } }`, or a refusal. A composite of zero is
    /// refused here, before any store is asked: a counter's 0-to-0 is "a
    /// counter that is always zero", which must never accept a code.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(secret: &Json, otp: &str) -> Verdict {
        let shape = codes::STS_YUBIOTP_0001;
        let Some((public_id, cipher)) = YubiOtp::parse(otp) else {
            return refuse(shape, "shape", SHAPE);
        };
        if public_id.is_empty() {
            return refuse(shape, "shape", SHAPE);
        }
        let mismatch = |said| refuse(codes::STS_YUBIOTP_0003, "mismatch", said);
        let wanted = js::string_or_empty(secret.get("publicId"));
        if !wanted.is_empty() && wanted != public_id {
            return mismatch(
                "That OTP was not made by the YubiKey enrolled here.",
            );
        }
        let key = unhex(&without_spaces(&js::string_or_empty(secret.get("k"))));
        let block = key.zip(modhex_decode(&cipher)).and_then(|(k, c)| {
            yubiotp::decrypt(&k, &c).filter(|block| block.crc_ok)
        });
        let private_id = js::string_or_empty(secret.get("p")).to_lowercase();
        let Some(block) = block.filter(|b| {
            !private_id.is_empty()
                && constant_time_equals(
                    hex(&b.private_id).as_bytes(),
                    private_id.as_bytes(),
                )
        }) else {
            return mismatch(NOT_DECRYPTED);
        };
        let composite = YubiOtp::composite(block.use_counter, block.session);
        if composite == 0 {
            return refuse(
                codes::STS_YUBIOTP_0025,
                "shape",
                "That OTP carries a zero counter, which this service does \
                 not accept. Touch the key again.",
            );
        }
        Verdict::of(json!({ "ok": true, "fields": {
            "publicId": public_id, "use": block.use_counter & 0x7fff,
            "session": block.session, "composite": composite } }))
    }

    /// `generate()`: a slot's secrets and the line that programs them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn generate(&self) -> Minted {
        let key = hex(&self.env.random_bytes(16));
        let private_id = hex(&self.env.random_bytes(6));
        let public_id = modhex_encode(&self.env.random_bytes(6));
        let ykman = format!(
            "ykman otp yubiotp 1 --public-id {public_id} --private-id \
             {private_id} --key {key}"
        );
        Minted {
            key,
            private_id,
            public_id,
            ykman,
        }
    }

    /// `otpFor(secret, use, session)`: what the key would type, for a test
    /// and for nothing a person is shown.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn otp_for(
        secret: &Json,
        use_counter: u16,
        session: u8,
    ) -> Option<String> {
        let mut plain = [0u8; 16];
        plain[..6].copy_from_slice(
            &unhex(&js::string_or_empty(secret.get("p")))
                .filter(|p| p.len() == 6)?,
        );
        plain[6..8].copy_from_slice(&use_counter.to_le_bytes());
        plain[11] = session;
        let crc = !yubiotp::crc16(&plain[..14]);
        plain[14..].copy_from_slice(&crc.to_le_bytes());
        let key = unhex(&js::string_or_empty(secret.get("k")))?;
        let block = yubiotp::encrypt(&key, &plain)?;
        Some(
            js::string_or_empty(secret.get("publicId"))
                + &modhex_encode(&block),
        )
    }
}

fn without_spaces(text: &str) -> String {
    text.chars().filter(|c| !js::is_space(*c)).collect()
}
