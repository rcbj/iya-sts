// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An ID Token, or a Logout Token, encrypted to the client that registered
//! `id_token_encrypted_response_alg` (`oauth-oidc/id_token_encryption.ts`,
//! OpenID Connect Core section 10.2): signed first, then encrypted to a key
//! of the client's own.
//!
//! A registration that can no longer be honoured is an error and never a
//! token in the clear: the client could not notice that downgrade.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::mode::Mode;

use crate::client_auth::AssertionKeys;
use crate::metadata::{
    AUTHORIZATION_ENCRYPTION_ALG_VALUES_SUPPORTED as ALGS,
    AUTHORIZATION_ENCRYPTION_ENC_VALUES_SUPPORTED as ENCS,
};

const ALG: &str = "id_token_encrypted_response_alg";
const ENC: &str = "id_token_encrypted_response_enc";

/// A token as it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub token: String,
    /// `<alg> <enc>`, or empty for one that is signed alone.
    pub encrypted: String,
}

/// What encrypts to a client.
#[derive(Clone)]
pub struct ClientEncryption {
    pub mode: Arc<Mode>,
    /// Where the keys of a client's `jwks_uri` are read.
    pub keys: Arc<dyn AssertionKeys>,
}

fn said(registered: &Json, member: &str) -> String {
    crate::js::string_of(registered.get(member))
        .trim()
        .to_string()
}

impl ClientEncryption {
    /// `protectionFor()`: what the client registered, the default content
    /// encryption applied; `None` for one that is not encrypted to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn asked_of(
        &self,
        registered: &Json,
    ) -> Result<Option<(String, String)>, String> {
        let alg = said(registered, ALG);
        if alg.is_empty() {
            return Ok(None);
        }
        let offered = ALGS.contains(&alg.as_str())
            && (self.mode.allows_legacy_hashes() || alg != "RSA-OAEP");
        let cbc = self.mode.allows_cbc_jwe();
        let enc = match said(registered, ENC) {
            enc if !enc.is_empty() => enc,
            _ if cbc => "A128CBC-HS256".to_string(),
            _ => "A256GCM".to_string(),
        };
        let permitted =
            ENCS.contains(&enc.as_str()) && (cbc || !enc.contains("CBC"));
        let member = match (offered, permitted) {
            (true, true) => return Ok(Some((alg, enc))),
            (false, _) => format!("{ALG}: \"{alg}\" is not an algorithm"),
            (true, false) => format!("{ENC}: \"{enc}\" is not one"),
        };
        Err(format!(
            "This client's ID Token encryption cannot be honoured: {member} \
             this service encrypts an ID Token with."
        ))
    }

    /// `protect(signed, registered, typ)`. `typ` is the inner token's type,
    /// repeated on the outer header.
    #[tracing::instrument(level = "debug", skip(self, signed, registered))]
    pub async fn protect(
        &self,
        signed: String,
        registered: &Json,
        typ: &str,
    ) -> Result<Protected, String> {
        let Some((alg, enc)) = self.asked_of(registered)? else {
            return Ok(Protected {
                token: signed,
                encrypted: String::new(),
            });
        };
        let uri = said(registered, "jwks_uri");
        let inline = registered["jwks"].is_object()
            || !said(registered, "jwks").is_empty();
        let published;
        let registered = if inline || uri.is_empty() {
            registered
        } else {
            let mut with = registered.clone();
            if let (Some(keys), _) = self.keys.published(&uri, "").await {
                with["jwks"] = keys;
            }
            published = with;
            &published
        };
        let jwk = crate::jarm::recipient_key(registered, &alg, ALG)?;
        let token = sts_crypto::jwe::encrypt_compact(
            signed.as_bytes(),
            &sts_crypto::jwe::EncryptOptions {
                alg: Some(&alg),
                enc: &enc,
                typ: Some(typ),
                // RFC 7519 section 5.2: a nested JWT says so.
                cty: Some("JWT"),
                jwk: Some(&jwk),
                policy: crate::jwe_policy::of(&self.mode),
                ..sts_crypto::jwe::EncryptOptions::default()
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(Protected {
            token,
            encrypted: format!("{alg} {enc}"),
        })
    }
}
