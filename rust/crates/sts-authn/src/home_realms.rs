// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE A SIGN-IN HAPPENS WHEN IT IS NOT HERE: the partners the sign-in
//! asks federation about (`federationFor()`, `mechanismFor()`'s broker,
//! `homeRealmFor()` and `signInOptions()` of `authn/authn.ts`).
//!
//! The register of relationships is federation's, and that family is built
//! after the sign-in, so [`HomeRealmsSlot`] is what both hand-off and screen
//! hold and what the family fills. An empty slot knows of no partner: nobody
//! is sent anywhere, and an application that signs people in through a
//! partner alone is told that none can be used.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::Value;

/// What an identity-provider-side relationship says of its partner's people.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Broker {
    /// The relationship that says so.
    pub via: String,
    /// '' where it names a mechanism there is not.
    pub mechanism: String,
    /// The one partner it sends them on to, in the shape of
    /// [`HomeRealms::partners_of`]; none where there is none to use.
    pub onward: Option<Value>,
    pub problem: String,
}

/// The questions. Each is of the ambient realm, now.
pub trait HomeRealms: Send + Sync {
    /// `authenticationFor(identityProviderFor(application))`.
    fn broker_for(&self, application: &str) -> Option<Broker>;
    /// `federationFor(application)`: the partners its entry names, as the
    /// pending record's `federation` holds them. `{ ids, options, usable,
    /// id, relationship, auto, problem, problems }`; `relationship` is
    /// there when exactly one can be used, and holds its `fedId` alone.
    fn partners_of(&self, application: &str) -> Option<Value>;
    /// `homeRealmFor(domainHint)`: the one usable partner a domain is of.
    fn home_realm(&self, domain: &str) -> Option<String>;
    /// `signInOptions()`: every usable partner.
    fn offered(&self) -> Vec<Value>;
}

/// The port, filled once its family is built.
#[derive(Default)]
pub struct HomeRealmsSlot(OnceLock<Weak<dyn HomeRealms>>);

impl HomeRealmsSlot {
    /// The family's port. The first one given stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set(&self, port: &Arc<dyn HomeRealms>) {
        if self.0.set(Arc::downgrade(port)).is_err() {
            tracing::debug!("authn: the home realms' port was already set.");
        }
    }

    fn port(&self) -> Option<Arc<dyn HomeRealms>> {
        self.0.get()?.upgrade()
    }
}

impl HomeRealms for HomeRealmsSlot {
    fn broker_for(&self, application: &str) -> Option<Broker> {
        self.port()?.broker_for(application)
    }

    fn partners_of(&self, application: &str) -> Option<Value> {
        self.port()?.partners_of(application)
    }

    fn home_realm(&self, domain: &str) -> Option<String> {
        self.port()?.home_realm(domain)
    }

    fn offered(&self) -> Vec<Value> {
        self.port().map(|port| port.offered()).unwrap_or_default()
    }
}
