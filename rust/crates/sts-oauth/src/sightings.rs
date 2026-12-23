// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLIENTS THIS ENDPOINT SEES (`applications.seen()`). The person is
//! authenticated by a module that never reads a `client_id`, so here is the
//! first place both are known, and for client credentials and the
//! pre-authorized code grant the only one.
//!
//! Whether there is anything to write is asked of the register first: a
//! token request by a client that did the same before writes nothing.
//!
//! An address a request used is recorded as OBSERVED, never as registered:
//! the exact match reads the registered list (RFC 9700 section 2.1).

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_registers::applications::Sighting;

use crate::token_endpoint::{Awaited, TokenEndpoint};

/// Writes a sighting to the register of applications.
pub trait Sightings: Send + Sync {
    /// Answers once what is new is written; what is only counted may be
    /// written later.
    fn seen(&self, detail: Json, what: Sighting) -> Awaited<'_, ()>;
}

/// Filled once the register can be written, which is after the endpoint is
/// built.
pub type SightingsSlot = OnceLock<Arc<dyn Sightings>>;

/// `kind`, by whether an ID Token was asked for.
#[tracing::instrument(level = "debug")]
pub fn kind_of(scope: &str) -> &'static str {
    if scope.split_whitespace().any(|one| one == "openid") {
        "oidc-relying-party"
    } else {
        "oauth2-client"
    }
}

impl TokenEndpoint {
    /// `applications.seen()` for a client of this server's. `detail` names
    /// the kind, the note and the fields; whose it is and where are added.
    #[tracing::instrument(level = "debug", skip(self, detail))]
    pub async fn saw(&self, client_id: &str, mut detail: Json) {
        if client_id.is_empty() {
            return;
        }
        let Some(sightings) = self.sightings.get() else {
            return;
        };
        detail["identifier"] = json!(client_id);
        detail["protocol"] = json!("OAuth 2.0 / OIDC");
        detail["fields"]["oauthClientId"] = json!(client_id);
        detail["fields"]["appAuthorizationServer"] =
            json!(crate::authorization_servers::current());
        match self.clients.sighting(&detail) {
            Sighting::Nothing => {}
            what => sightings.seen(detail, what).await,
        }
    }
}
