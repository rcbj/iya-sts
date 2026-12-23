// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an accepted ticket says of how its client signed in to the KDC
//! (`kerberos/krb5_tokens.ts`, `factorsFor()`): the `amr` and `acr` of a
//! session, and the sentence its record carries.

/// How the client authenticated to the KDC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factors {
    pub amr: Vec<String>,
    pub acr: &'static str,
    pub method: String,
    pub password: bool,
    pub hardware: bool,
    pub otp: bool,
    pub pkinit: bool,
}

/// From the ticket's flags and its indicators (RFC 8129), which count for
/// nothing in a ticket of another realm. `via` begins the sentence.
#[tracing::instrument(level = "debug", skip(via))]
pub fn factors_for(
    flags: &[String],
    indicators: &[String],
    own_realm: bool,
    via: &str,
) -> Factors {
    let flagged = |name: &str| flags.iter().any(|f| f == name);
    let says = |name: &str| own_realm && indicators.iter().any(|i| i == name);
    let pkinit = says("pkinit");
    let password = flagged("pre-authent") && !pkinit;
    let hardware = flagged("hw-authent");
    let otp = says("otp");
    let smart_card = pkinit && hardware && says("pkinit-smartcard");
    let amr: Vec<String> = [
        (password, "pwd"),
        (hardware, "hwk"),
        (pkinit && !hardware, "swk"),
        (smart_card, "sc"),
        (otp, "otp"),
    ]
    .into_iter()
    .filter(|(is, _)| *is)
    .map(|(_, name)| name.to_string())
    .collect();
    let acr = if password && (hardware || otp) {
        "mfa"
    } else if amr.is_empty() {
        "0"
    } else {
        "1"
    };
    let checked = match (pkinit, password, hardware, otp) {
        (true, _, true, _) => {
            " (the KDC checked a certificate with PKINIT, a smart-card logon \
             certificate whose key this service never held)"
        }
        (true, _, false, _) => " (the KDC checked a certificate with PKINIT)",
        (_, true, _, true) => {
            " (the KDC checked the password and an authenticator app code, \
             with FAST and OTP pre-authentication)"
        }
        (_, true, true, _) => {
            " (the KDC required pre-authentication AND hardware)"
        }
        (_, true, _, _) => {
            " (the KDC required pre-authentication, so a long-term key \
             derived from a password was proven to it)"
        }
        (_, _, true, _) => {
            " (the KDC required hardware for the initial authentication)"
        }
        _ => {
            " (the ticket claims no pre-authentication at all, so nothing \
             here knows what the KDC checked)"
        }
    };
    Factors {
        amr,
        acr,
        method: format!("{via}{checked}"),
        password,
        hardware,
        otp,
        pkinit,
    }
}
