// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OTP pre-authentication (RFC 6560) inside FAST: the password as the
//! otp-pin and an authenticator code as the otp-value
//! (`Krb5Fast.checkOtpRequest()`).
//!
//! **Both are proved before the code is used up**, and the code is used by
//! one atomic step ([`OtpCodes::spend`]): of two requests that present the
//! same one together, one is answered.

use sts_core::errors::codes;
use sts_crypto::CryptoError;
use sts_kerberos::crypto::{etype_name, Enctype};
use sts_kerberos::fast::{
    key_usage, read_otp_enc_data, OtpEncData, OtpRequest,
};
use sts_kerberos::messages::PaData;
use sts_kerberos::primitives::{equal_constant_time, to_hex};
use sts_kerberos::Krb5Result;

use super::fast::{Fast, COOKIE_LIFETIME_MS};
use super::{refuse, unseal};
use crate::enctypes::key_s2kparams;
use crate::kdc::ports::{FastState, KdcFuture, OtpProof, Refusal};
use crate::kdc::ticket::ms_of;
use crate::principals::Principal;

/// The indicator of a password and a code, proved together.
pub const OTP_INDICATOR: &str = "otp";

/// What presenting a code came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeVerdict {
    /// It was right, and is now used.
    Accepted,
    /// It is not this person's code now.
    Refused,
    /// It was right and had been used.
    Replayed,
    /// Whether it had been used could not be asked.
    Unproved,
}

/// The authenticator codes the people of this realm hold: Node's
/// `credentials`.
pub trait OtpCodes: Send + Sync {
    /// `secondFactorDemand().totp`: has this person an authenticator app?
    /// A source that cannot be asked answers `false`, and the code is
    /// refused.
    fn holds(&self, username: &str) -> bool;
    /// `verifyTotpAsync()`: checks a code and uses it, the check and the
    /// use being ONE ATOMIC OPERATION across every process. A code that
    /// cannot be recorded as used is [`CodeVerdict::Unproved`].
    fn spend<'a>(
        &'a self,
        username: &'a str,
        code: &'a str,
    ) -> KdcFuture<'a, CodeVerdict>;
}

/// `codeShaped()`: six to ten digits, or a hardware token's 32 to 48
/// modhex letters, however either is spaced.
#[tracing::instrument(level = "debug", skip_all)]
pub fn code_shaped(value: &str) -> bool {
    // JavaScript's `\s`, which has U+FEFF and not U+0085.
    let blank = |c: char| {
        c == '-' || c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
    };
    let code: Vec<char> = value.chars().filter(|c| !blank(*c)).collect();
    if (6..=10).contains(&code.len()) && code.iter().all(char::is_ascii_digit) {
        return true;
    }
    (32..=48).contains(&code.len())
        && code.len() % 2 == 0
        && code
            .iter()
            .all(|c| "cbdefghijklnrtuv".contains(c.to_ascii_lowercase()))
}

impl Fast<'_> {
    /// `checkOtpRequest()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn one_time_password(
        &self,
        client: &Principal,
        etype: i64,
        sent: &PaData,
        fast: &FastState,
    ) -> Result<OtpProof, Refusal> {
        let request = match OtpRequest::read(&sent.value) {
            Ok(request) => request,
            Err(e) => {
                tracing::debug!("Caught in one_time_password(): {e}");
                return refuse(
                    24,
                    codes::STS_KRB_0146,
                    "PA-OTP-REQUEST does not decode",
                );
            }
        };
        self.answers_a_challenge(client, &request, fast)?;
        let code =
            match request.value.as_deref() {
                Some(code) if !request.hashing => code,
                _ => return refuse(
                    24,
                    codes::STS_KRB_0152,
                    "the PA-OTP-REQUEST carries no otp-value: this KDC did \
                     not set must-encrypt-nonce and does not take a hashed \
                     OTP",
                ),
            };
        let Some(pin) = request.pin.as_deref().filter(|p| !p.is_empty()) else {
            return refuse(
                97,
                codes::STS_KRB_0147,
                "this KDC requires the password as the otp-pin \
                 (separate-pin-required)",
            );
        };
        // Only a person of this realm has codes here.
        let kerberos = self.realm.realm;
        let name = match client.name.as_slice() {
            [one] if kerberos.own_person(&client.name, &client.realm) => one,
            _ => "",
        };
        if name.is_empty() || !self.codes.holds(name) {
            return refuse(24, codes::STS_KRB_0149, "PREAUTH_FAILED");
        }
        if !code_shaped(code) {
            return refuse(24, codes::STS_KRB_0267, "PREAUTH_FAILED");
        }
        let right = match self.pin_matches(client, etype, pin).await {
            Ok(right) => right,
            Err(e) => {
                tracing::debug!("Caught in one_time_password(): {e}");
                false
            }
        };
        if !right {
            return refuse(24, codes::STS_KRB_0148, "PREAUTH_FAILED");
        }
        match self.codes.spend(name, code).await {
            CodeVerdict::Accepted => {}
            CodeVerdict::Replayed => {
                return refuse(
                    24,
                    codes::STS_KRB_0150,
                    "PREAUTH_FAILED: that code has already been used; wait \
                     for the next one",
                )
            }
            CodeVerdict::Unproved => {
                return refuse(
                    24,
                    codes::STS_KRB_0151,
                    "PREAUTH_FAILED: the code could not be proved unspent \
                     just now",
                )
            }
            CodeVerdict::Refused => {
                return refuse(24, codes::STS_KRB_0149, "PREAUTH_FAILED")
            }
        }
        tracing::info!(
            "krb5-fast: OTP pre-authentication verified the password and an \
             authenticator code for {name}"
        );
        Ok(OtpProof {
            reply_key: fast.armor_key.clone(),
            indicators: vec![OTP_INDICATOR.to_string()],
        })
    }

    /// Is this under the armor key, and does it answer a challenge of ours
    /// or carry the time?
    #[tracing::instrument(level = "debug", skip_all)]
    fn answers_a_challenge(
        &self,
        client: &Principal,
        request: &OtpRequest,
        fast: &FastState,
    ) -> Result<(), Refusal> {
        let armor = &fast.armor_key;
        if request.enc_data.etype != armor.etype {
            return refuse(
                14,
                codes::STS_KRB_0146,
                format!(
                    "the PA-OTP-REQUEST encData must be under the armor key \
                     ({})",
                    etype_name(armor.etype)
                ),
            );
        }
        let opened =
            unseal(&request.enc_data, &armor.key, key_usage::OTP_REQUEST)
                .and_then(|plain| read_otp_enc_data(&plain));
        match opened {
            Err(e) => {
                tracing::debug!("Caught in answers_a_challenge(): {e}");
                refuse(
                    24,
                    codes::STS_KRB_0146,
                    "the PA-OTP-REQUEST encData does not open under the \
                     armor key at key usage 45",
                )
            }
            Ok(OtpEncData::Nonce { nonce }) => {
                let ours = self
                    .challenged(client, fast)
                    .is_some_and(|n| !n.is_empty() && n == to_hex(&nonce));
                if ours {
                    return Ok(());
                }
                refuse(
                    24,
                    codes::STS_KRB_0146,
                    format!(
                        "the PA-OTP-REQUEST answers no PA-OTP-CHALLENGE \
                         this KDC issued for this principal in the last {} \
                         minutes",
                        COOKIE_LIFETIME_MS / 60_000
                    ),
                )
            }
            Ok(OtpEncData::Timestamp { timestamp }) => {
                if !self.realm.skewed(ms_of(timestamp)) {
                    return Ok(());
                }
                refuse(
                    37,
                    codes::STS_KRB_0146,
                    "the PA-OTP-REQUEST timestamp is outside the clock \
                     tolerance",
                )
            }
        }
    }

    /// Does the otp-pin derive the key this principal holds?
    ///
    /// **CPU WORK** (D22): PBKDF2, on the crypto threads.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn pin_matches(
        &self,
        client: &Principal,
        etype: i64,
        pin: &str,
    ) -> Krb5Result<bool> {
        let r = &self.realm;
        let held = r.database.long_term_key(client, etype, r.mode)?;
        let profile = Enctype::by_id(etype)?;
        let params = key_s2kparams(client, etype)?;
        let (pin, salt) = (pin.to_string(), client.salt.clone());
        let derived = r
            .threads
            .run(Box::new(move || {
                profile
                    .string_to_key(&pin, salt.as_bytes(), params.as_deref())
                    .map_err(|e| CryptoError::new(e.to_string()))
            }))
            .await?;
        Ok(equal_constant_time(&held, &derived))
    }
}
