// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the family asks of the service it runs in: the settings of the
//! ambient realm, the clock, randomness, the names of its people and the
//! audit log. Every other port is declared beside the module that asks it.
//!
//! **Every method answers for the AMBIENT REALM**, which the runtime
//! enters before anything here is called (`sts_core::realm`).

use serde_json::Value as Json;
use sts_core::errors::ErrorCode;
use sts_credentials::js::{self, Object};

/// The realm's settings and what its mode allows.
pub trait Settings: Send + Sync {
    /// `config.value(key)`.
    fn value(&self, key: &str) -> Json;
    /// `mode.valueInForce(key)`: a development-only value is read as the
    /// product value where the mode does not allow it.
    fn in_force(&self, key: &str) -> Json;
    /// `mode.inventsClaimValues()`.
    fn invents_claim_values(&self) -> bool;
}

/// The clock.
pub trait Clock: Send + Sync {
    /// Milliseconds since the epoch.
    fn now_ms(&self) -> i64;
}

/// `helpers.randomId(bytes)`: that many random bytes, base64url.
pub trait Random: Send + Sync {
    fn id(&self, bytes: usize) -> String;
}

/// The two names of a person, and the address a realm invents for one.
pub trait People: Send + Sync {
    /// `helpers.subjectForName(name)`: `urn:uuid:…`, '' for nobody.
    fn subject_for_name(&self, name: &str) -> String;
    /// `helpers.nameForSubject(sub)`: '' for nobody.
    fn name_for_subject(&self, sub: &str) -> String;
    /// `realms.inventedMailOf(name)`.
    fn invented_mail_of(&self, name: &str) -> String;
}

/// One audit row; the runtime writes it.
#[derive(Clone, Debug, PartialEq)]
pub struct AuditRow {
    pub action: &'static str,
    pub protocol: &'static str,
    pub target: String,
    pub summary: String,
    pub detail: Object,
    pub code: Option<ErrorCode>,
}

/// The audit log, category `signals`, channel `http`.
pub trait Audit: Send + Sync {
    fn record(&self, row: AuditRow);
}

/// The ports every step reads, as one argument.
#[derive(Clone, Copy)]
pub struct World<'a> {
    pub settings: &'a dyn Settings,
    pub clock: &'a dyn Clock,
    pub random: &'a dyn Random,
    pub people: &'a dyn People,
    pub audit: &'a dyn Audit,
}

impl World<'_> {
    // A hot path, read several times to an event: no span.
    pub(crate) fn on(&self, key: &str) -> bool {
        js::truthy(&self.settings.value(key))
    }

    /// `String(config.value(key) || fallback)`.
    // A hot path, read several times to an event: no span.
    pub(crate) fn text(&self, key: &str, fallback: &str) -> String {
        js::string_or(Some(&self.settings.value(key)), fallback)
    }

    /// `Number(config.value(key))`.
    // A hot path, read several times to an event: no span.
    pub(crate) fn number(&self, key: &str) -> f64 {
        js::number(&self.settings.value(key))
    }

    /// `slice(0, config.value(key))`'s bound.
    // A hot path, read several times to an event: no span.
    pub(crate) fn keep(&self, key: &str) -> usize {
        self.number(key).max(0.0) as usize
    }

    /// A list setting: a list as it is, text at its commas; trimmed, the
    /// empty dropped.
    // A hot path, read several times to an event: no span.
    pub(crate) fn list(&self, key: &str) -> Vec<String> {
        let value = self.settings.value(key);
        let raw: Vec<String> = match &value {
            Json::Array(list) => list.iter().map(js::string).collect(),
            other => js::string_or(Some(other), "")
                .split(',')
                .map(str::to_string)
                .collect(),
        };
        raw.iter()
            .map(|one| js::trim(one).to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }

    // A hot path, read several times to an event: no span.
    pub(crate) fn now_s(&self) -> i64 {
        self.clock.now_ms().div_euclid(1000)
    }

    /// `helpers.iso()`.
    // A hot path, read several times to an event: no span.
    pub(crate) fn iso(&self) -> String {
        crate::text::iso(self.clock.now_ms())
    }
}
