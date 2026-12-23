// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AUTHORIZATION CODES A SIGN-OUT LISTS AND ENDS (`oauth2.ts`'s
//! `outstandingCodesFor()` and `dropCode()`). A code is known here by its
//! digest (#614), which is all the store holds of it.

use std::sync::Arc;

use serde_json::{json, Value};
use sts_oauth::grants::GrantStores;

use crate::js::{number_or_zero, or_empty};
use crate::ports::OAuth2Port;
use crate::wiring::IdentityKeys;

/// The codes of the ambient realm.
pub struct Codes {
    pub grants: Arc<GrantStores>,
    pub keys: IdentityKeys,
    pub now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
}

impl OAuth2Port for Codes {
    // An expired code has ended already, so it is not listed.
    fn outstanding_codes_for(&self, key: &str) -> Vec<Value> {
        let now = (self.now_ms)();
        let mut out = Vec::new();
        for (digest, row) in self.grants.codes.entries() {
            let user = row.get("user");
            let username = or_empty(user.and_then(|u| u.get("username")));
            if self.keys.key_of(&username) != key {
                continue;
            }
            let expires = number_or_zero(row.get("expires"));
            if expires > 0.0 && expires < now {
                continue;
            }
            let life = number_or_zero(row.get("ttlMs"));
            out.push(json!({
                "code": digest,
                "clientId": or_empty(row.get("client_id")),
                "redirectUri": or_empty(row.get("redirect_uri")),
                "scope": or_empty(row.get("scope")),
                "username": username,
                "sessionId": or_empty(row.get("session_id")),
                "issuedAt": if expires > 0.0 { expires - life } else { 0.0 },
                "expiresAt": expires,
            }));
        }
        out
    }

    // The redemption record goes too: it answers a repeat of the same token
    // request with the tokens it already got.
    fn drop_code(&self, code: &str) {
        let had = self.grants.codes.delete(code);
        let redeemed = self.grants.redeemed.delete(code);
        if !had && !redeemed {
            tracing::debug!("logout: that code had ended already.");
        }
    }

    // The default authorization server's issuer is the realm's base.
    fn issuer_of(&self, base: &str) -> String {
        base.to_string()
    }
}
