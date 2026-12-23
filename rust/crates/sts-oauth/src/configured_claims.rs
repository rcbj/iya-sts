// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLAIMS A TOKEN CARRIES BESIDE ITS PROTOCOL'S OWN (`admin_stats.js`'s
//! `jwtClaims(setId, context)`): what the registers say of whoever the
//! token is about. Asked at EACH ISSUE, so a role given or taken away
//! decides the next token and not the next sign-in.
//!
//! The protocol's own claims win over every one of these: each caller puts
//! in only a name the token does not have yet. That is what keeps a
//! setting (`roles.claimName`) from naming a claim that decides something.
//!
//! **OF NODE'S LAYERS ONLY THE ROLES CLAIM IS ANSWERED SO FAR.** The groups
//! claim, the ticked directory attributes, the rows typed in a claim set and
//! a federation relationship's release filter are still to come, behind this
//! same question.

use serde_json::{Map, Value as Json};

/// Whom and what a token is for (`customClaimContext()`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClaimContext {
    /// The person; empty where the token is about the client itself.
    pub username: String,
    pub client_id: String,
    pub audience: Vec<String>,
}

impl ClaimContext {
    /// The context of a token whose claims are `payload`, about `username`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(username: &str, payload: &Map<String, Json>) -> ClaimContext {
        let text = |name: &str| crate::js::string_of(payload.get(name));
        let client_id = match text("client_id") {
            id if !id.is_empty() => id,
            _ => text("azp"),
        };
        let audience = match payload.get("aud") {
            Some(Json::Array(many)) => many
                .iter()
                .map(|one| crate::js::string_of(Some(one)))
                .collect(),
            one => vec![crate::js::string_of(one)],
        };
        ClaimContext {
            username: username.to_string(),
            client_id,
            audience,
        }
    }
}

/// `stats.jwtClaims()`: the claims of one set (`access_token`, `id_token`,
/// `userinfo`). A register that cannot be read adds none and never fails
/// the issue it was asked during.
pub trait ConfiguredClaims: Send + Sync {
    fn jwt_claims(&self, set: &str, about: &ClaimContext) -> Map<String, Json>;
}

/// Adds them under what `payload` already says. A scope is never one: a
/// token granted none has no `scope` claim to lose to.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn add_under(
    payload: &mut Map<String, Json>,
    configured: Map<String, Json>,
) {
    for (name, value) in configured {
        if name != "scope" {
            payload.entry(name).or_insert(value);
        }
    }
}
