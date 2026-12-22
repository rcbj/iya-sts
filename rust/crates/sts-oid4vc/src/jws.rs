// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Signing a compact JWS with a key this crate never holds: the header and
//! the claims are written here, and the caller's key signs them.

use serde_json::{Map, Value as Json};

use crate::js;
use crate::ports::HeldKey;
use crate::VcResult;

/// A compact JWS over `claims` with exactly the header given. The signature
/// is CPU work or another machine's (D22), and is awaited.
#[tracing::instrument(level = "debug", skip_all, fields(alg = key.alg()))]
pub async fn sign_compact(
    header: Map<String, Json>,
    claims: &Json,
    key: &dyn HeldKey,
) -> VcResult<String> {
    let segment = |value: &Json| {
        sts_crypto::b64::encode(js::stringify(Some(value)).as_bytes())
    };
    let input =
        format!("{}.{}", segment(&Json::Object(header)), segment(claims));
    let signature = key.sign(input.as_bytes()).await?;
    Ok(format!("{}.{}", input, sts_crypto::b64::encode(&signature)))
}

/// `{ alg, kid }`, the start of every header here.
#[tracing::instrument(level = "trace")]
pub fn header(alg: &str, kid: &str) -> Map<String, Json> {
    let mut out = Map::new();
    out.insert("alg".to_string(), Json::from(alg));
    out.insert("kid".to_string(), Json::from(kid));
    out
}
