// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! This service's credentials at a partner, as the entry holds them: sealed
//! under the key-encryption key wherever keys persist, each under a label of
//! its own, so that one cannot be opened as another.

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

use crate::record::Record;

const PREFIX: &str = "sealed:";
const SIGNALS: &str = "federation-signals-credential";
const CLIENT_SECRET: &str = "federation-client-secret";
const SIGNING_KEY: &str = "federation-client-signing-key";
const PARTNER_REFRESH: &str = "federation-partner-refresh-token";

/// The keystore's sealing door.
pub trait Vault: Send + Sync {
    /// `keystore.persists()`.
    fn persists(&self) -> bool;
    /// `keystore.sealed()`: there is a key-encryption key.
    fn sealed(&self) -> bool;
    /// `keystore.hasEphemeralKek()`.
    fn ephemeral(&self) -> bool;
    fn seal(&self, text: &str, label: &str) -> Option<String>;
    fn open(&self, sealed: &str, label: &str) -> Option<String>;
}

fn closed(vault: &dyn Vault, text: &str, label: &str) -> Option<String> {
    vault.seal(text, label).map(|s| format!("{PREFIX}{s}"))
}

/// `sealClientSecret(value, label)`: in clear only where nothing persists
/// or there is no lasting key to seal it under.
fn seal(vault: &dyn Vault, text: &str, label: &str) -> Option<String> {
    if !vault.persists() || !vault.sealed() || vault.ephemeral() {
        return Some(text.to_string());
    }
    closed(vault, text, label)
}

/// What the entry holds, opened; '' where it will not open, which is said
/// once per use.
fn open(vault: &dyn Vault, stored: &str, label: &str, whose: &str) -> String {
    let Some(sealed) = stored.strip_prefix(PREFIX) else {
        return stored.to_string();
    };
    let opened = vault.open(sealed, label).filter(|text| !text.is_empty());
    opened.unwrap_or_else(|| {
        tracing::warn!(
            "{}federation: {whose} is sealed and will not open under this \
             process's key-encryption key; set it again.",
            tag(codes::STS_FED_0157)
        );
        String::new()
    })
}

/// A credential field as `update()` is to store it, or the code of one that
/// could not be sealed. A field that is no credential is left as it is.
#[tracing::instrument(level = "debug", skip_all, fields(field))]
pub fn stored_field(
    vault: &dyn Vault,
    field: &str,
    value: &str,
) -> Result<String, ErrorCode> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let label = match field {
        "fedClientSecret" => CLIENT_SECRET,
        "fedClientSigningKey" => SIGNING_KEY,
        "fedSignalsClientSecret" | "fedSignalsBearer" => {
            if !vault.persists() {
                return Ok(value.to_string());
            }
            return closed(vault, value, SIGNALS).ok_or(codes::STS_FED_0154);
        }
        _ => return Ok(value.to_string()),
    };
    // One sealed already is written as it is.
    if value.starts_with(PREFIX) {
        return Ok(value.to_string());
    }
    seal(vault, value, label).ok_or(codes::STS_FED_0157)
}

/// `clientSecretOf(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_secret(vault: &dyn Vault, record: &Record) -> String {
    let whose = format!("the client secret of \"{}\"", record.id());
    open(vault, record.text("fedClientSecret"), CLIENT_SECRET, &whose)
}

/// `clientSigningKeyOf(record)`, as PEM; '' where there is none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_signing_key(vault: &dyn Vault, record: &Record) -> String {
    let whose = format!("the client signing key of \"{}\"", record.id());
    let text = record.text("fedClientSigningKey");
    let body = strip_pem(&open(vault, text, SIGNING_KEY, &whose));
    if body.is_empty() {
        return String::new();
    }
    pem_of("PRIVATE KEY", &body)
}

/// `sealPartnerToken(value)`: a partner's refresh token.
#[tracing::instrument(level = "debug", skip_all)]
pub fn seal_partner_token(vault: &dyn Vault, value: &str) -> Option<String> {
    seal(vault, value, PARTNER_REFRESH)
}

/// `openPartnerToken(stored)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn open_partner_token(vault: &dyn Vault, stored: &str) -> String {
    open(vault, stored, PARTNER_REFRESH, "a partner's refresh token")
}

/// How this service is known to a partner's transmitter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalsCredential {
    Bearer(String),
    Client {
        token_endpoint: String,
        client_id: String,
        client_secret: String,
        scope: String,
    },
}

/// `signalsCredentialOf(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signals_credential(
    vault: &dyn Vault,
    record: &Record,
) -> SignalsCredential {
    let whose = format!("a Shared Signals credential of \"{}\"", record.id());
    let opened = |field: &str| open(vault, record.text(field), SIGNALS, &whose);
    let bearer = opened("fedSignalsBearer");
    if !bearer.is_empty() {
        return SignalsCredential::Bearer(bearer);
    }
    let or = |own: &str, other: &str| match record.trimmed(own) {
        "" => record.trimmed(other).to_string(),
        text => text.to_string(),
    };
    let own = opened("fedSignalsClientSecret");
    let secret = if own.is_empty() && !record.has("fedSignalsClientId") {
        client_secret(vault, record)
    } else {
        own
    };
    SignalsCredential::Client {
        token_endpoint: or("fedSignalsTokenUrl", "fedTokenUrl"),
        client_id: or("fedSignalsClientId", "fedClientId"),
        client_secret: secret,
        scope: match record.trimmed("fedSignalsScope") {
            "" => "ssf.read ssf.manage".to_string(),
            scope => scope.to_string(),
        },
    }
}

/// A certificate or a key with its armour and its white space taken off.
/// A hot path; no span.
pub fn strip_pem(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("-----") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 5..];
        match after.find("-----") {
            Some(end) if end > 0 && !after[..end].contains('-') => {
                rest = &after[end + 5..];
            }
            _ => {
                out.push('-');
                rest = &rest[at + 1..];
            }
        }
    }
    out.push_str(rest);
    out.retain(|c| !sts_registers::js::is_space(c));
    out
}

/// The same with it put back, sixty-four to a line. A hot path; no span.
pub fn pem_of(kind: &str, body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let lines: Vec<String> =
        chars.chunks(64).map(|line| line.iter().collect()).collect();
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        lines.join("\n")
    )
}
