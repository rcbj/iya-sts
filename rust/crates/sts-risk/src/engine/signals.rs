// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The evidence beside the model, and what each piece multiplies a score by
//! (`SIGNALS` and `factors()` of `risk/risk_engine.ts`).

use std::collections::BTreeMap;

use serde_json::{json, Value as Json};
use sts_credentials::js;

/// (signal, factor, what it says)
pub const SIGNALS: [(&str, f64, &str); 23] = [
    ("tor-exit", 5.0, "the address is a Tor exit"),
    (
        "reputation",
        5.0,
        "the address is on the IP reputation list",
    ),
    (
        "operator-deny",
        20.0,
        "the address is on this realm's operator deny list",
    ),
    (
        "operator-allow",
        0.2,
        "the address is on this realm's operator allow list",
    ),
    (
        "automated-client",
        10.0,
        "the User-Agent is an automated client's",
    ),
    (
        "new-tls-stack",
        2.0,
        "a TLS client (JA4) this person has not signed in with before",
    ),
    (
        "new-device",
        2.0,
        "a browser (by its fingerprint) this person has not signed in from \
         before",
    ),
    (
        "account-failures",
        3.0,
        "refused passwords for this person in the last hour",
    ),
    (
        "network-failures",
        3.0,
        "refused passwords from this network in the last hour",
    ),
    (
        "network-signups",
        3.0,
        "accounts created by federated sign-ins from this network in the \
         last hour",
    ),
    (
        "new-federated-provider",
        2.0,
        "a federation partner or provider this person has not signed in \
         through before",
    ),
    (
        "federated-provider-weight",
        1.0,
        "the operator's factor for this federation relationship",
    ),
    (
        "reported-not-me",
        1.0,
        "the person reported a sign-in as not theirs",
    ),
    (
        "authenticator-compromised",
        50.0,
        "the security key's model is reported revoked or compromised in the \
         FIDO metadata, or the key's signature counter went backwards (a \
         clone)",
    ),
    (
        "totp-replay",
        2.0,
        "a one-time code was presented again for this person in the last hour",
    ),
    (
        "compromised-device",
        50.0,
        "the registered device that proved the sign-in is marked compromised",
    ),
    (
        "browser-token-replayed",
        50.0,
        "a remembered browser presented an older token than its device \
         holds: the cookie was copied, and the device is now compromised",
    ),
    (
        "browser-token-foreign",
        2.0,
        "the browser carries another person's remembered-browser cookie",
    ),
    (
        "browser-context-changed",
        2.0,
        "a remembered browser's cookie arrived from a different browser or \
         operating system than it was bound to",
    ),
    (
        "non-compliant-device",
        3.0,
        "the registered device that proved the sign-in is not compliant",
    ),
    (
        "unregistered-device",
        2.0,
        "no registered device of this person's was recognised, and they have \
         registered one (or the realm expects every person to)",
    ),
    (
        "compliant-attested-device",
        0.5,
        "the person's own registered device, compliant and attested",
    ),
    (
        "compliant-device",
        0.8,
        "the person's own registered device, compliant and self-asserted",
    ),
];

/// Evidence that can only lower a score: alone, it assesses nobody.
pub(super) const LOWERING_ONLY: [&str; 3] = [
    "compliant-attested-device",
    "compliant-device",
    "federated-provider-weight",
];

/// What a device says, in the order it is asked.
pub(super) const OF_A_DEVICE: [&str; 8] = [
    "browser-token-replayed",
    "compromised-device",
    "non-compliant-device",
    "browser-token-foreign",
    "browser-context-changed",
    "unregistered-device",
    "compliant-attested-device",
    "compliant-device",
];

/// What an address says: a person at a known address and browser is held
/// under HIGH where it is only these.
pub(super) const OF_AN_ADDRESS: [&str; 5] = [
    "tor-exit",
    "reputation",
    "operator-deny",
    "network-failures",
    "network-signups",
];

/// The lists that raise a score, which an internal address may be set aside
/// from.
pub(super) const RAISING_LISTS: [&str; 3] =
    ["tor-exit", "reputation", "operator-deny"];

/// Evidence that a credential or a device is in somebody else's hands: no
/// history makes that less than HIGH.
pub(super) const COMPROMISING: [&str; 2] =
    ["authenticator-compromised", "compromised-device"];

/// The signal's own name, where it is one.
// Hot path: no span.
pub fn signal(id: &str) -> Option<&'static str> {
    SIGNALS.iter().map(|(name, _, _)| *name).find(|n| *n == id)
}

// A hot path (every signal of every assessment): no span.
pub(super) fn what(id: &str) -> &'static str {
    SIGNALS
        .iter()
        .find(|(name, _, _)| *name == id)
        .map_or("", |(_, _, what)| what)
}

/// What an e-mailed alert calls a signal (`ALERT_KINDS`).
// A hot path (every signal of every assessment): no span.
pub(super) fn alert_kind(signal: &str) -> Option<&'static str> {
    match signal {
        "new-device" | "unregistered-device" => Some("new-device"),
        "tor-exit" | "reputation" | "operator-deny" => Some("anonymiser"),
        "account-failures" => Some("after-refusals"),
        _ => None,
    }
}

/// A piece of evidence on an assessment.
#[derive(Clone, Debug, PartialEq)]
pub struct Raised {
    pub signal: String,
    pub factor: f64,
    pub what: String,
    pub evidence: String,
}

impl Raised {
    // Hot path: no span.
    pub(super) fn of(
        id: &str,
        factors: &Factors,
        evidence: impl Into<String>,
    ) -> Raised {
        Raised {
            signal: id.to_string(),
            factor: factors.of(id),
            what: what(id).to_string(),
            evidence: evidence.into(),
        }
    }

    // A hot path (every signal of every assessment): no span.
    pub(super) fn to_json(&self) -> Json {
        json!({ "signal": self.signal, "factor": js::num(self.factor),
                "what": self.what, "evidence": self.evidence })
    }

    /// A row of an assessment's signals; none for the model's own.
    // A hot path (every signal of every assessment): no span.
    pub(super) fn read(row: &Json) -> Option<Raised> {
        let text = |name: &str| js::string_or(row.get(name), "");
        let signal = text("signal");
        if signal.is_empty() || signal == MODEL {
            return None;
        }
        Some(Raised {
            signal,
            factor: row.get("factor").and_then(Json::as_f64).unwrap_or(1.0),
            what: text("what"),
            evidence: text("evidence"),
        })
    }
}

/// The name of the first row of an assessment's signals, the model's.
pub(super) const MODEL: &str = "model";

/// What each signal multiplies by: this service's own, and what
/// `risk.signalFactors` sets.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Factors {
    pub factors: BTreeMap<&'static str, f64>,
    /// The factor of a federation relationship, by its id.
    pub relationships: BTreeMap<String, f64>,
    /// The entries that say nothing usable.
    pub invalid: Vec<String>,
}

impl Factors {
    /// `factors()`: `signal=factor` and `federation:<id>=factor`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(entries: &[String]) -> Factors {
        let mut out = Factors {
            factors: SIGNALS.iter().map(|(id, f, _)| (*id, *f)).collect(),
            ..Factors::default()
        };
        for entry in entries {
            let text = js::trim(entry);
            if text.is_empty() {
                continue;
            }
            let (id, value) = match text.split_once('=') {
                Some((id, value)) => (js::trim(id), js::trim(value)),
                None => ("", ""),
            };
            let value = js::number_of_text(value);
            let usable = value.is_finite() && value > 0.0;
            let partner = id.strip_prefix("federation:").filter(|name| {
                !name.is_empty()
                    && name.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'_' | b'-')
                    })
            });
            match (partner, signal(id)) {
                (Some(name), _) if usable => {
                    out.relationships.insert(name.to_string(), value);
                }
                (_, Some(id)) if usable => {
                    out.factors.insert(id, value);
                }
                _ => out.invalid.push(text.to_string()),
            }
        }
        out
    }

    // Hot path: no span.
    pub fn of(&self, id: &str) -> f64 {
        self.factors.get(id).copied().unwrap_or(1.0)
    }
}
