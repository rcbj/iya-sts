// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The closed loader (`vc_jsonld.ts`'s `CONTEXT_FILES`): the JSON-LD
//! contexts this service ships, compiled in, byte for byte Node's files
//! (`tests/tools/export-rust-tables.js` copies them and
//! `tests/rust_tables.js` compares them).

use std::sync::LazyLock;

use serde_json::Value as Json;

use crate::{CryptoError, CryptoResult};

macro_rules! held {
    ($($url:literal => $file:literal),+ $(,)?) => {
        /// The contexts' URLs and bytes, in the order Node lists them.
        static FILES: &[(&str, &[u8])] = &[
            $(($url, include_bytes!(concat!("../../contexts/", $file)))),+
        ];
    };
}

held! {
    "https://www.w3.org/ns/credentials/v2" => "credentials_v2.json",
    "https://www.w3.org/2018/credentials/v1" => "credentials_v1.json",
    "https://iyasec.io/contexts/identity/v1" => "iya_identity_v1.json",
    "https://www.w3.org/ns/credentials/examples/v2" =>
        "credentials_examples_v2.json",
    "https://w3id.org/security/data-integrity/v1" => "data_integrity_v1.json",
    "https://w3id.org/security/data-integrity/v2" => "data_integrity_v2.json",
    "https://w3id.org/security/multikey/v1" => "multikey_v1.json",
    "https://www.w3.org/ns/did/v1" => "did_v1.json",
    "https://www.w3.org/ns/cid/v1" => "cid_v1.json",
    "https://w3id.org/security/v1" => "security_v1.json",
    "https://w3id.org/security/v2" => "security_v2.json",
    "https://w3id.org/security/suites/ed25519-2020/v1" =>
        "ed25519_2020_v1.json",
    "https://w3id.org/security/suites/jws-2020/v1" => "jws_2020_v1.json",
    "https://w3id.org/vc/status-list/2021/v1" => "status_list_2021_v1.json",
    "https://w3id.org/citizenship/v4rc1" => "citizenship_v4rc1.json",
}

/// The context whose terms an `ldp_vc`'s claims are.
pub const IDENTITY_CONTEXT_URL: &str = "https://iyasec.io/contexts/identity/v1";

/// How many of [`FILES`] `bbs2023.js` holds for itself.
const LEGACY_FILES: usize = 3;

static PARSED: LazyLock<Vec<Option<Json>>> = LazyLock::new(|| {
    FILES
        .iter()
        .map(|(_, bytes)| serde_json::from_slice(bytes).ok())
        .collect()
});

/// `knownContexts()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn known_contexts() -> Vec<&'static str> {
    FILES.iter().map(|(url, _)| *url).collect()
}

/// `contextFor()`: a held context document.
#[tracing::instrument(level = "debug", skip_all)]
pub fn context_for(url: &str) -> Option<&'static Json> {
    let at = FILES.iter().position(|(known, _)| *known == url)?;
    PARSED.get(at)?.as_ref()
}

/// `resourceBytes()`: the bytes a `relatedResource` digest is taken over.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resource_bytes(url: &str) -> Option<&'static [u8]> {
    FILES
        .iter()
        .find(|(known, _)| *known == url)
        .map(|(_, b)| *b)
}

/// Which contexts an operation may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Loader {
    All,
    Legacy,
}

impl Loader {
    // A hot path: no span.
    pub(super) fn load(self, url: &str) -> CryptoResult<&'static Json> {
        let count = match self {
            Loader::All => FILES.len(),
            Loader::Legacy => LEGACY_FILES,
        };
        let known = &FILES[..count];
        if known.iter().any(|(one, _)| *one == url) {
            if let Some(document) = context_for(url) {
                return Ok(document);
            }
        }
        let names: Vec<&str> = known.iter().map(|(one, _)| *one).collect();
        let cause = match self {
            Loader::All => format!(
                "the JSON-LD context \"{}\" is not one this service holds, \
                 and it fetches none (it holds {}) \u{2014} ",
                url,
                names.join(", ")
            ),
            // bbs2023.js passes jsonld.js's own error on, whose message
            // does not carry the loader's.
            Loader::Legacy => String::new(),
        };
        Err(CryptoError::new(format!(
            "{}Dereferencing a URL did not result in a valid JSON-LD object. \
             Possible causes are an inaccessible URL perhaps due to a \
             same-origin policy (ensure the server uses CORS if you are \
             using client-side JavaScript), too many redirects, a non-JSON \
             response, or more than one HTTP Link Header was provided for a \
             remote context. URL: \"{}\".",
            cause, url
        )))
    }
}
