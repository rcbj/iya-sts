// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Yubico OTP as a MECHANISM, checked here and never at YubiCloud: a port
//! of `common/yubiotp.ts` (#1955 P5) as far as a person's credential goes —
//! the shape, the block opened under the key held, the moving factor, and a
//! slot minted to program, with the lines of an administrator's CSV and the
//! signature of YK-VAL. The inventory is [`crate::yubiotp_store`]'s. The
//! cipher is `sts_crypto::yubiotp`'s; where the credential lives and how its counter
//! is spent is [`crate::credentials`]' business.

use std::collections::BTreeMap;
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

const MOST_SERIAL: usize = 64;

/// The mechanism.
pub struct YubiOtp {
    env: Arc<dyn Environment>,
    policies: Arc<dyn Policies>,
}

/// One line of a CSV. It holds the key's secrets, so it has no `Debug`.
pub struct Row {
    pub serial: String,
    pub public_id: String,
    pub private_id: String,
    pub key: String,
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

    /// `parseCsv(text)`: its rows, and what is wrong with each other line.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse_csv(text: &str) -> (Vec<Row>, Vec<String>) {
        let (mut rows, mut problems) = (Vec::new(), Vec::new());
        for (index, line) in text.split('\n').enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cells: Vec<&str> = line.split(',').map(str::trim).collect();
            if index == 0 && cells[0].to_lowercase().contains("serial") {
                continue;
            }
            match row_of(&cells) {
                Ok(row) => rows.push(row),
                Err(why) => {
                    problems.push(format!("Line {} {why}", index + 1));
                }
            }
        }
        (rows, problems)
    }

    /// `paramString(params)`: what YK-VAL signs, the parameters by name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn param_string(params: &BTreeMap<String, String>) -> String {
        let signed = params
            .iter()
            .filter(|(name, value)| *name != "h" && !value.is_empty());
        let pairs: Vec<String> = signed
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        pairs.join("&")
    }

    /// `sign(secret, params)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sign(
        secret: &str,
        params: &BTreeMap<String, String>,
    ) -> Option<String> {
        yubiotp::hmac_sha1(secret, &YubiOtp::param_string(params))
    }

    /// `signatureOk(secret, params)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn signature_ok(
        secret: &str,
        params: &BTreeMap<String, String>,
    ) -> bool {
        let given = params.get("h").map(String::as_str).unwrap_or_default();
        !given.is_empty()
            && YubiOtp::sign(secret, params).is_some_and(|wanted| {
                constant_time_equals(given.as_bytes(), wanted.as_bytes())
            })
    }

    /// `ykvalEnabled()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ykval_enabled(&self) -> bool {
        self.env.setting("yubiotp.ykval") == json!(true)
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

// One line's four fields; what is wrong names none of its secrets.
fn row_of(cells: &[&str]) -> Result<Row, &'static str> {
    let [serial, public_id, private_id, key, ..] = cells else {
        return Err("does not have four fields.");
    };
    let hex = |text: &str, length: usize| {
        text.len() == length && text.bytes().all(|b| b.is_ascii_hexdigit())
    };
    if serial.is_empty()
        || serial.chars().count() > MOST_SERIAL
        || serial.chars().any(|c| c < ' ')
    {
        return Err("has no usable serial.");
    }
    let public_id = public_id.to_lowercase();
    let bytes = modhex_decode(&public_id).map_or(0, |id| id.len());
    if !(2..=8).contains(&bytes) {
        return Err("has a public id that is not modhex.");
    }
    if !hex(private_id, 12) || !hex(key, 32) {
        return Err("has a private id or an AES key that is not hex.");
    }
    Ok(Row {
        serial: serial.to_string(),
        public_id,
        private_id: private_id.to_lowercase(),
        key: key.to_lowercase(),
    })
}

fn without_spaces(text: &str) -> String {
    text.chars().filter(|c| !js::is_space(*c)).collect()
}
