// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The refusals' sentences: `common/sentence.ts` over the `refusals`
//! catalogue, for the keys a decision names.
//!
//! Node carries a [`Sentence`] to whoever draws the page, which says it in
//! the reader's language, and turns it into English for a log line or an
//! audit row. This crate keeps the key and the values, and says the English
//! itself: the catalogue loader in `sts-http` renders no ICU `select`, and
//! this crate has fourteen sentences. `tests/pdp_vectors.rs` holds each to
//! Node's.
//!
//! A hot path (a sentence is made per refusal and read per log line), so
//! its functions carry no span (the logging rule's exemption).

use serde_json::{Map, Value};

/// A sentence by its key in the catalogue and the values it is said with.
#[derive(Debug, Clone, PartialEq)]
pub struct Sentence {
    pub key: &'static str,
    pub params: Vec<(&'static str, String)>,
}

impl Sentence {
    /// `Sentence.say(key)`.
    pub fn say(key: &'static str) -> Sentence {
        Sentence::with(key, Vec::new())
    }

    /// `Sentence.say(key, params)`.
    pub fn with(
        key: &'static str,
        params: Vec<(&'static str, String)>,
    ) -> Sentence {
        Sentence { key, params }
    }

    /// A value the sentence is said with; '' where it has none.
    fn param(&self, name: &str) -> &str {
        self.params
            .iter()
            .find(|(n, _)| *n == name)
            .map_or("", |(_, value)| value.as_str())
    }

    /// `select` on a `yes`/other value.
    fn yes(&self, name: &str) -> bool {
        self.param(name) == "yes"
    }

    /// `{named, select, yes {"{who}"} other {the caller}}`.
    fn caller(&self) -> String {
        if self.yes("named") {
            format!("\"{}\"", self.param("who"))
        } else {
            "the caller".to_string()
        }
    }

    /// The sentence in English, as `String(sentence)` is in Node. A key this
    /// crate does not say is the key itself, which is what the catalogue
    /// answers for one it does not hold.
    pub fn text(&self) -> String {
        match self.key {
            "refusals.authn.failed" => "Authentication failed.".to_string(),
            "refusals.account.disabledNoIssue" => format!(
                "The account \"{}\" is disabled, so nothing is issued on its \
                 behalf.",
                self.param("account")
            ),
            "refusals.policy.compliantDeviceRequired" => {
                "A compliant registered device is required.".to_string()
            }
            "refusals.policy.adminCompliantDeviceRequired" => {
                "The admin console requires a compliant registered device. \
                 Sign in from a device registered to you and marked \
                 compliant: register one on the user portal's Devices page, \
                 and ask another administrator or your device management to \
                 mark it compliant."
                    .to_string()
            }
            "refusals.policy.deviceBoundPending" => {
                "The application requires a device-bound session, and \
                 registration for this one has not finished."
                    .to_string()
            }
            "refusals.policy.deviceBoundRefused" => format!(
                "The application requires a device-bound session, and this \
                 one {}",
                if self.param("fact") == "skipped" {
                    "was skipped."
                } else {
                    "was not bound in time."
                }
            ),
            "refusals.policy.indeterminate" => format!(
                "the issuance policy could not be evaluated{}. Nothing is \
                 issued on an Indeterminate, because the alternative is \
                 issuing on an error.",
                if self.yes("anyStatus") {
                    format!(": {}", self.param("status"))
                } else {
                    String::new()
                }
            ),
            "refusals.policy.mechanismRequired" => format!(
                "This application requires signing in with {}.",
                self.param("mechanisms")
            ),
            "refusals.policy.noIssuanceDecision" => {
                "No issuance decision could be made.".to_string()
            }
            "refusals.policy.otherRuleDenied" => format!(
                "the issuance policy denied it with a rule other than the \
                 role requirement: \"{}\" requires {}, which {} holds. {}",
                self.param("application"),
                self.param("required"),
                self.caller(),
                if self.yes("anyCarried") {
                    format!("The Deny carried {}.", self.param("carried"))
                } else {
                    "The Deny carried no obligation naming the rule; \
                     /admin/xacml/decide shows which rule applies."
                        .to_string()
                }
            ),
            "refusals.policy.phishingResistance" => format!(
                "\"{}\" requires {}, and {}'s was not one. A passkey or \
                 security key already registered meets phr; phrh needs one \
                 whose attestation this realm trusts and that is not \
                 backup-eligible.",
                self.param("application"),
                if self.param("lacked") == "hardware-protected" {
                    "a phishing-resistant authentication with a \
                     hardware-protected key (OpenID Connect EAP ACR Values \
                     1.0, phrh)"
                } else {
                    "a phishing-resistant authentication (OpenID Connect EAP \
                     ACR Values 1.0, phr)"
                },
                self.caller()
            ),
            "refusals.policy.protocolNotConfigured" => {
                "The application is not configured for this protocol."
                    .to_string()
            }
            "refusals.policy.roleRequired" => format!(
                "\"{}\" requires {} and {} holds {}.",
                self.param("application"),
                if self.yes("anyRequired") {
                    self.param("required")
                } else {
                    "a role nothing named"
                },
                self.caller(),
                if self.yes("anyHeld") {
                    self.param("held")
                } else {
                    "no role at all"
                }
            ),
            "refusals.policy.secondFactorRequired" => format!(
                "This application requires the second factor {}.",
                self.param("factors")
            ),
            "refusals.policy.strongerAuthentication" => {
                "A stronger authentication is required.".to_string()
            }
            other => other.to_string(),
        }
    }

    /// The key and the values, as an answer carries them.
    pub fn to_json(&self) -> Value {
        let params: Map<String, Value> = self
            .params
            .iter()
            .map(|(n, v)| (n.to_string(), Value::from(v.as_str())))
            .collect();
        serde_json::json!({ "key": self.key, "params": params })
    }
}

/// Why a decision went as it did: words for an operator, or a sentence the
/// person may be shown.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    Text(String),
    Said(Sentence),
}

impl Why {
    /// The words, in English.
    pub fn text(&self) -> String {
        match self {
            Why::Text(text) => text.clone(),
            Why::Said(sentence) => sentence.text(),
        }
    }

    /// The sentence, where there is one to translate.
    pub fn sentence(&self) -> Option<&Sentence> {
        match self {
            Why::Text(_) => None,
            Why::Said(sentence) => Some(sentence),
        }
    }
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

impl From<String> for Why {
    fn from(text: String) -> Why {
        Why::Text(text)
    }
}

impl From<&str> for Why {
    fn from(text: &str) -> Why {
        Why::Text(text.to_string())
    }
}

impl From<Sentence> for Why {
    fn from(sentence: Sentence) -> Why {
        Why::Said(sentence)
    }
}
