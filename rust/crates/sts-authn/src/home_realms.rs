// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE A SIGN-IN HAPPENS WHEN IT IS NOT HERE: the partners the sign-in
//! asks federation about (`federationFor()`, `mechanismFor()`'s broker,
//! `homeRealmFor()` and `signInOptions()` of `authn/authn.ts`).
//!
//! The register of relationships is federation's, and that family is built
//! after the sign-in, so [`HomeRealmsSlot`] is what both hand-off and screen
//! hold and what the family fills. **AN EMPTY SLOT IS NOT "NO PARTNER"**: read
//! so, an application bound to a partner would be given this service's own
//! sign-in screen. Each question that decides where somebody signs in answers
//! [`Unasked`] there, and no sign-in is begun. `offered` alone answers none,
//! which only leaves buttons off a screen.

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

/// Nothing is there to be asked where a sign-in happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unasked;

impl std::fmt::Display for Unasked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Whether this sign-in is made by a federation partner could not \
             be asked, so none was begun.",
        )
    }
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

    // A hot path (every sign-in's beginning): no span on what follows.
    fn port(&self) -> Result<Arc<dyn HomeRealms>, Unasked> {
        self.0.get().and_then(Weak::upgrade).ok_or(Unasked)
    }

    /// [`HomeRealms::broker_for`], or that it could not be asked.
    // A hot path: no span.
    pub fn broker_for(
        &self,
        application: &str,
    ) -> Result<Option<Broker>, Unasked> {
        Ok(self.port()?.broker_for(application))
    }

    /// [`HomeRealms::partners_of`], or that it could not be asked.
    // A hot path: no span.
    pub fn partners_of(
        &self,
        application: &str,
    ) -> Result<Option<Value>, Unasked> {
        Ok(self.port()?.partners_of(application))
    }

    /// [`HomeRealms::home_realm`], or that it could not be asked. No domain
    /// is no question.
    // A hot path: no span.
    pub fn home_realm(&self, domain: &str) -> Result<Option<String>, Unasked> {
        if domain.trim().is_empty() {
            return Ok(None);
        }
        Ok(self.port()?.home_realm(domain))
    }

    /// [`HomeRealms::offered`]; none where there is nothing to ask.
    // A hot path: no span.
    pub fn offered(&self) -> Vec<Value> {
        self.port().map(|port| port.offered()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nobody;
    impl HomeRealms for Nobody {
        fn broker_for(&self, _: &str) -> Option<Broker> {
            None
        }
        fn partners_of(&self, _: &str) -> Option<Value> {
            None
        }
        fn home_realm(&self, _: &str) -> Option<String> {
            None
        }
        fn offered(&self) -> Vec<Value> {
            Vec::new()
        }
    }

    #[test]
    fn an_empty_slot_is_not_the_answer_that_there_is_no_partner() {
        let slot = HomeRealmsSlot::default();
        assert_eq!(slot.broker_for("a"), Err(Unasked));
        assert_eq!(slot.partners_of("a"), Err(Unasked));
        assert_eq!(slot.home_realm("a.example"), Err(Unasked));
        assert_eq!(slot.home_realm(" "), Ok(None));

        let port: Arc<dyn HomeRealms> = Arc::new(Nobody);
        slot.set(&port);
        assert_eq!(slot.broker_for("a"), Ok(None));
        assert_eq!(slot.partners_of("a"), Ok(None));
        assert_eq!(slot.home_realm("a.example"), Ok(None));
        // And one whose family is gone is empty again.
        drop(port);
        assert_eq!(slot.broker_for("a"), Err(Unasked));
    }
}
