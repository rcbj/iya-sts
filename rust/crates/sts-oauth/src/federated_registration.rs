// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DOOR A RELYING PARTY OF AN OPENID FEDERATION REGISTERS THROUGH with
//! its first request (OpenID Federation for OpenID Connect 1.1, section
//! 12.1). What its document is held to is what every registration is held
//! to: [`crate::registration::ClientRegistration::federated`].

use serde_json::{Map, Value as Json};
use sts_core::errors::ErrorCode;

/// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
const JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// What proves an automatic registration is the relying party's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof<'a> {
    Request(&'a str),
    Assertion(&'a str),
}

/// Why a client did not register, as the endpoint it came to answers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declined {
    pub code: ErrorCode,
    pub status: u16,
    pub error: String,
    pub description: String,
}

/// What an automatic registration comes to.
pub type Registering<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(), Declined>> + Send + 'a>,
>;

/// The door an unregistered client registers through before its request is
/// read. A service with no federation has none.
pub trait FederatedRegistration: Send + Sync {
    /// Whether this client may register automatically and has not.
    fn wants(&self, client_id: &str) -> bool;
    /// `root` is the service's base URL, with no realm's segment, and
    /// `address` who asks.
    fn automatic<'a>(
        &'a self,
        client_id: &'a str,
        root: &'a str,
        address: &'a str,
        proof: Option<Proof<'a>>,
    ) -> Registering<'a>;
}

/// The door, once a federation is here.
#[derive(Clone, Default)]
pub struct Door(
    std::sync::Arc<
        std::sync::OnceLock<std::sync::Arc<dyn FederatedRegistration>>,
    >,
);

impl std::fmt::Debug for Door {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Door({})", self.0.get().is_some())
    }
}

impl Door {
    /// Opens it, once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(&self, to: std::sync::Arc<dyn FederatedRegistration>) {
        if self.0.set(to).is_err() {
            tracing::debug!("the registration door was open already.");
        }
    }

    /// Registers the client a request names, where it is one that may.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn register(
        &self,
        ask: &crate::authorize::AuthorizeAsk,
        client_id: &str,
        asked: &Map<String, Json>,
        pushed: bool,
    ) -> Result<(), Declined> {
        let Some(door) = self.0.get().filter(|door| door.wants(client_id))
        else {
            return Ok(());
        };
        let text = |name: &str| {
            let held = asked.get(name).and_then(Json::as_str);
            held.map(str::trim).filter(|text| !text.is_empty())
        };
        let assertion = || {
            let kind = text("client_assertion_type");
            let ours = pushed && kind == Some(JWT_BEARER);
            text("client_assertion")
                .filter(|_| ours)
                .map(Proof::Assertion)
        };
        let proof = text("request").map(Proof::Request).or_else(assertion);
        use crate::authorization_servers as named;
        // The realm registers it, whichever of its servers was asked.
        let server =
            format!("{}{}", ask.prefix, named::path_of(&named::current()));
        let base = ask.base.as_str();
        let root = base.strip_suffix(server.as_str()).unwrap_or(base);
        door.automatic(client_id, root, &ask.request.address, proof)
            .await
    }
}
