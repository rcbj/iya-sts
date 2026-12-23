// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS SERVICE AS THE RELYING SIDE (`federation_sp.ts`): what is asked of
//! a partner, what is made of its answer, and why one is refused.
//!
//! | Module | Of `federation_sp.ts` |
//! |---|---|
//! | [`flow`] | a sign-in in flight, and one held between two steps |
//! | [`asks`] | the request that starts a sign-in |
//! | [`atproto`] | `atproto_client.ts` |
//! | [`client`] | WebFinger, dynamic registration, a held refresh token |
//! | [`jwt`] | `verifyForeignJwt()`, `familyAlgorithms()` |
//! | [`fapi`] | `fapi_client.ts`, and a request object |
//! | [`id_token`] | `verifyIdToken()` |
//! | [`material`] | `federation_encryption.ts`, `federation_client_certificate.ts` and the metadata |
//! | [`oauth`] | the answer's parameters, the token response, a plain OAuth 2.0 token |
//! | [`sign_in`] | what every protocol ends in |
//! | [`signout`] | a Logout Token of a partner's |
//! | [`slo`] | a sign-out that a browser carries, in both directions |
//!
//! Nothing here opens a connection, reads a store or draws a page.

pub mod asks;
pub mod assertion;
pub mod atproto;
pub mod client;
pub mod consumer;
pub mod encryption;
pub mod fapi;
pub mod flow;
pub mod id_token;
pub mod jwt;
pub mod material;
pub mod oauth;
pub mod sign_in;
pub mod signout;
pub mod slo;

use serde_json::Value as Json;
use sts_core::errors::ErrorCode;
use sts_registers::js;

/// A sentence of a refusal: words, or a message of the catalog, which the
/// page draws in the reader's language.
#[derive(Debug, Clone, PartialEq)]
pub enum Said {
    Text(String),
    Message(&'static str, Vec<(&'static str, Json)>),
}

impl From<String> for Said {
    fn from(text: String) -> Said {
        Said::Text(text)
    }
}

impl From<&str> for Said {
    fn from(text: &str) -> Said {
        Said::Text(text.to_string())
    }
}

/// A line of a refusal page's diagnostics: a catalog key, or a name the
/// partner gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub key: Option<&'static str>,
    pub label: String,
    pub value: String,
}

impl Row {
    // A hot path, a constructor: no span.
    pub fn keyed(key: &'static str, value: impl Into<String>) -> Row {
        Row {
            key: Some(key),
            label: String::new(),
            value: value.into(),
        }
    }
}

/// Why a sign-in stops: `refuse()`. The code is recorded, never shown.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub status: u16,
    pub code: ErrorCode,
    pub what: Said,
    pub why: Said,
    /// The partner's own error, where it sent one.
    pub error: String,
    pub rows: Vec<Row>,
}

impl Refused {
    #[tracing::instrument(level = "debug", skip(what, why))]
    pub fn new(
        status: u16,
        code: ErrorCode,
        what: impl Into<Said>,
        why: impl Into<Said>,
    ) -> Box<Refused> {
        Box::new(Refused {
            status,
            code,
            what: what.into(),
            why: why.into(),
            error: String::new(),
            rows: Vec::new(),
        })
    }
}

/// `bagRows(bag)`: what the partner sent, for whoever reads the refusal.
#[tracing::instrument(level = "debug", skip_all)]
pub fn bag_rows(bag: &serde_json::Map<String, Json>) -> Vec<Row> {
    let count = Row::keyed(
        "federationErrors.diag.attributeCount",
        bag.len().to_string(),
    );
    let rest = bag.iter().map(|(name, value)| {
        let values = match value {
            Json::Array(all) => all.iter().map(js::string).collect(),
            one => vec![js::string(one)],
        };
        Row {
            key: None,
            label: name.clone(),
            value: values.join(", "),
        }
    });
    std::iter::once(count).chain(rest).collect()
}
