// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One relationship, as the register reads it (`recordFromAttributes()`):
//! every attribute of the schema, a single one as its text. Its readers are
//! asked on every step of a sign-in and carry no span.

use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};
use sts_registers::js;

use crate::surface::{self, ALGORITHMS, ATTRIBUTES};

/// `boolOf(value, dflt)`.
// A hot path: no span.
pub fn bool_of(value: &str, default: bool) -> bool {
    match js::trim(value).to_uppercase().as_str() {
        "TRUE" | "YES" | "1" | "ON" => true,
        "FALSE" | "NO" | "0" | "OFF" => false,
        _ => default,
    }
}

/// `boolText(value)`.
// A hot path: no span.
pub fn bool_text(value: bool) -> &'static str {
    if value {
        "TRUE"
    } else {
        "FALSE"
    }
}

/// `nonNegativeIntOf(value)`: 0 for anything that is not one.
// A hot path: no span.
pub fn non_negative_int(value: &str) -> f64 {
    let text = js::trim(value);
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return 0.0;
    }
    text.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .unwrap_or(0.0)
}

/// Which parts an authorization response carries (`responseTypeParts()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parts {
    pub code: bool,
    pub id_token: bool,
    pub token: bool,
}

/// A relationship.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Record {
    values: HashMap<String, Vec<String>>,
    pub dn: String,
    pub created_at: String,
    pub modified_at: String,
}

impl Record {
    /// `recordFromAttributes(attributes)`, the names in any case.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_attributes<'a, I>(attributes: I) -> Record
    where
        I: IntoIterator<Item = (&'a str, Vec<String>)>,
    {
        let held: HashMap<String, Vec<String>> = attributes
            .into_iter()
            .map(|(name, values)| (name.to_lowercase(), values))
            .collect();
        let mut out = Record::default();
        for row in ATTRIBUTES.iter() {
            if let Some(all) = held.get(&row.name.to_lowercase()) {
                let kept = if row.multi { all.len() } else { 1 };
                out.values.insert(
                    row.name.clone(),
                    all.iter().take(kept).cloned().collect(),
                );
            }
        }
        out
    }

    /// The same from a JSON object of texts and lists.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_json(value: &Json) -> Record {
        let empty = Map::new();
        let all = value.as_object().unwrap_or(&empty);
        Record::from_attributes(all.iter().map(|(name, value)| {
            let values = match value {
                Json::Array(list) => list.iter().map(js::string).collect(),
                other => vec![js::string(other)],
            };
            (name.as_str(), values)
        }))
    }

    /// `attributesFor(record)`: what is written, with nothing empty in it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn attributes(&self) -> Vec<(String, Vec<String>)> {
        let mut out = vec![(
            "objectClass".to_string(),
            ["top", "applicationProcess", "stsFederation"]
                .map(str::to_string)
                .to_vec(),
        )];
        for row in ATTRIBUTES.iter() {
            let kept: Vec<String> = self
                .list(&row.name)
                .iter()
                .filter(|one| !one.is_empty())
                .cloned()
                .collect();
            if row.name != "objectClass" && !kept.is_empty() {
                out.push((row.name.clone(), kept));
            }
        }
        out
    }

    /// Every attribute, as Node's record has them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn json(&self) -> Json {
        let mut out = Map::new();
        for row in ATTRIBUTES.iter() {
            let value = if row.multi {
                json!(self.list(&row.name))
            } else {
                json!(self.text(&row.name))
            };
            out.insert(row.name.clone(), value);
        }
        Json::Object(out)
    }

    /// An attribute's one value as it is; '' where there is none.
    // A hot path: no span.
    pub fn text(&self, name: &str) -> &str {
        self.list(name).first().map(String::as_str).unwrap_or("")
    }

    /// The same with no white space around it.
    // A hot path: no span.
    pub fn trimmed(&self, name: &str) -> &str {
        js::trim(self.text(name))
    }

    /// Whether an attribute says anything.
    // A hot path: no span.
    pub fn has(&self, name: &str) -> bool {
        !self.trimmed(name).is_empty()
    }

    /// An attribute's values.
    // A hot path: no span.
    pub fn list(&self, name: &str) -> &[String] {
        self.values.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    /// An attribute read as a switch.
    // A hot path: no span.
    pub fn on(&self, name: &str, default: bool) -> bool {
        bool_of(self.text(name), default)
    }

    // A hot path: no span.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.values.insert(name.to_string(), vec![value.into()]);
    }

    // A hot path: no span.
    pub fn set_list(&mut self, name: &str, values: Vec<String>) {
        self.values.insert(name.to_string(), values);
    }

    // A hot path: no span.
    pub fn id(&self) -> &str {
        self.text("fedId")
    }

    // A hot path: no span.
    pub fn protocol(&self) -> &str {
        self.text("fedProtocol")
    }

    /// This service consumes from the partner.
    // A hot path: no span.
    pub fn is_relying(&self) -> bool {
        self.text("fedRole") == "service-provider"
    }

    /// This service asserts to the partner.
    // A hot path: no span.
    pub fn is_asserting(&self) -> bool {
        self.text("fedRole") == "identity-provider"
    }

    /// `isEnabled(record)`.
    // A hot path: no span.
    pub fn enabled(&self) -> bool {
        self.on("fedEnabled", false)
    }

    /// `signsIn(record)`: an `ssf` relationship signs nobody in.
    // A hot path: no span.
    pub fn signs_in(&self) -> bool {
        self.protocol() != "ssf"
    }

    /// `ConsumerProviders.categoryOf(record) === 'consumer'`.
    // A hot path: no span.
    pub fn is_consumer(&self) -> bool {
        self.has("fedProvider")
    }

    /// Anchored in an OpenID Federation trust chain.
    // A hot path: no span.
    pub fn is_anchored(&self) -> bool {
        self.has("fedTrustAnchor")
    }

    /// `responseTypeOf(record)`.
    // A hot path: no span.
    pub fn response_type(&self) -> &str {
        match self.trimmed("fedResponseType") {
            "" => "code",
            named => named,
        }
    }

    /// `responseTypeParts(record)`.
    // A hot path: no span.
    pub fn parts(&self) -> Parts {
        let words: Vec<&str> =
            self.response_type().split_whitespace().collect();
        Parts {
            code: words.contains(&"code"),
            id_token: words.contains(&"id_token"),
            token: words.contains(&"token"),
        }
    }

    /// `discovers(record)`.
    // A hot path: no span.
    pub fn discovers(&self) -> bool {
        self.protocol() == "oidc"
            && !self.is_anchored()
            && self.on("fedDiscovery", false)
    }

    /// `registers(record)`.
    // A hot path: no span.
    pub fn registers(&self) -> bool {
        self.discovers() && self.on("fedRegister", false)
    }

    /// `webFingers(record)`.
    // A hot path: no span.
    pub fn web_fingers(&self) -> bool {
        self.discovers() && self.on("fedWebFinger", false)
    }

    /// `refreshesTokens(record)`.
    // A hot path: no span.
    pub fn refreshes_tokens(&self) -> bool {
        self.protocol() == "oidc" && self.on("fedRefreshTokens", false)
    }

    /// `asksUserinfo(record)`.
    // A hot path: no span.
    pub fn asks_userinfo(&self) -> bool {
        self.on("fedUserinfo", true)
    }

    /// `refreshAfterSeconds(record, expiresIn)`.
    // A hot path: no span.
    pub fn refresh_after_seconds(&self, expires_in: Option<f64>) -> f64 {
        let every = js_parse_int(self.text("fedRefreshEverySeconds"));
        if every > 0.0 {
            return every;
        }
        expires_in.filter(|n| *n > 0.0).unwrap_or(3600.0)
    }

    /// `encrypts(record)`.
    // A hot path: no span.
    pub fn encrypts(&self) -> bool {
        self.is_relying()
            && ALGORITHMS.protocols.iter().any(|p| p == self.protocol())
            && !self.is_consumer()
    }

    /// `encryptionFamilyOf(record) === 'jose'`.
    // A hot path: no span.
    pub fn encrypts_jose(&self) -> bool {
        self.protocol() == "oidc"
    }

    /// `signalsIssuerOf(record)`.
    // A hot path: no span.
    pub fn signals_issuer(&self) -> &str {
        match self.trimmed("fedSignalsIssuer") {
            "" => self.trimmed("fedPeer"),
            own => own,
        }
    }

    /// `signalsEnabled(record)`.
    // A hot path: no span.
    pub fn signals_enabled(&self) -> bool {
        self.is_relying()
            && (!self.signs_in() || self.on("fedSignalsEnabled", false))
    }

    /// `provisionIdleMinutesOf(record)`.
    // A hot path: no span.
    pub fn provision_idle_minutes(&self) -> f64 {
        non_negative_int(self.text("fedProvisionIdleMinutes"))
    }

    /// The label a page draws.
    // A hot path: no span.
    pub fn label(&self) -> &str {
        match self.text("fedName") {
            "" => self.id(),
            name => name,
        }
    }
}

/// `parseInt(text, 10)`; 0 where it answers NaN.
// A hot path: no span.
pub(crate) fn js_parse_int(text: &str) -> f64 {
    let text = js::trim(text);
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    sign * rest[..end].parse::<f64>().unwrap_or(0.0)
}

/// `fieldApplies(row, role, protocol)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn field_applies(
    row: &surface::Attribute,
    role: &str,
    protocol: &str,
) -> bool {
    if row.role != "both" && row.role != role {
        return false;
    }
    protocol != "ssf"
        || row.role == "both"
        || surface::SIGNAL_FIELDS.contains(&row.name)
}
