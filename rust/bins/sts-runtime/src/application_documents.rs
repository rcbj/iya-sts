// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN APPLICATIONS ACT ASKS OF THE SAML FAMILY: a metadata document
//! written on an application's page, or given as it is created, is consumed
//! by `saml/sp_metadata.ts`. The register's acts are built before the
//! families are, so the family fills this slot when it is declared, and
//! until then a document is refused, as `NoActionPorts` refuses it.
//!
//! **THE DOCUMENT IS WRITTEN IN THE CALLER'S REGISTER.** A family's own is
//! over a copy of the directory of its own, which the act that asks never
//! writes back: a document consumed there would be answered as consumed and
//! be nowhere.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::Value;
use sts_registers::applications::actions::{ActionPorts, NoActionPorts};
use sts_registers::applications::ApplicationRegistry;

/// What consumes a document, over the register it is given.
pub trait DocumentConsumer: Send + Sync {
    /// `{ok, message, errors}`; `create` for an application being made.
    fn consumed_in(
        &self,
        apps: &ApplicationRegistry,
        identifier: &str,
        text: &str,
        actor: &str,
        create: bool,
    ) -> Value;
}

#[derive(Default)]
pub struct DocumentSlot(OnceLock<Weak<dyn DocumentConsumer>>);

impl DocumentSlot {
    /// The family's consumer. The first one given stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set(&self, consumer: &Arc<dyn DocumentConsumer>) {
        if self.0.set(Arc::downgrade(consumer)).is_err() {
            tracing::debug!("saml: the documents' consumer was already set.");
        }
    }
}

/// The slot, for the acts of one register.
pub struct ApplicationDocuments {
    pub slot: Arc<DocumentSlot>,
    pub apps: Arc<ApplicationRegistry>,
    /// What answers for an application's own claims.
    pub claims: Arc<crate::claim_sets::Resolver>,
}

impl ActionPorts for ApplicationDocuments {
    fn sp_metadata(
        &self,
        identifier: &str,
        text: &str,
        actor: &str,
        create: bool,
    ) -> Value {
        match self.slot.0.get().and_then(Weak::upgrade) {
            Some(consumer) => consumer
                .consumed_in(&self.apps, identifier, text, actor, create),
            None => NoActionPorts.sp_metadata(identifier, text, actor, create),
        }
    }

    // `scope_policy.configuredScopeWarnings()` has no reader here yet.
    fn scope_warnings(&self, identifier: &str) -> Vec<Value> {
        NoActionPorts.scope_warnings(identifier)
    }

    fn check_claim_names(
        &self,
        set: &str,
        names: &[Value],
    ) -> (Vec<String>, Vec<String>) {
        self.claims.check_claim_names(set, names)
    }

    fn claim_selection(&self, set: &str, entry: &Value) -> (Vec<String>, bool) {
        self.claims.claim_selection(set, entry)
    }
}
