// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the `did` claim's decision (`sts_oauth::did_claim`) reads here: the
//! client's entry, the person's consents and account, and their DIDs.

use std::sync::{Arc, Weak};

use sts_oauth::did_claim::DidFacts;
use sts_oid4vc::js;

use crate::family::Shared;

/// Held by the token endpoint, which `Shared` holds.
struct Facts(Weak<Shared>);

impl Facts {
    // Nothing is released by a service that is shutting down.
    fn of<T: Default>(&self, read: impl FnOnce(&Shared) -> T) -> T {
        self.0.upgrade().map(|one| read(&one)).unwrap_or_default()
    }
}

impl DidFacts for Facts {
    fn enabled(&self) -> bool {
        self.of(|one| one.deps.settings.value_of("oauth2.didClaim").as_bool())
    }
    fn declares(&self, client: &str, scope: &str) -> bool {
        self.of(|one| one.declares(client, scope))
    }
    fn subject_type(&self, client: &str) -> String {
        self.of(|one| {
            let config = one.deps.oauth.tokens.clients.client_config_of(client);
            js::or_empty(config.get("subject_type"))
        })
    }
    fn with_pairwise(&self, client: &str) -> bool {
        self.of(|one| one.registers.apps.did_claim_with_pairwise_of(client))
    }
    fn is_disabled(&self, username: &str) -> bool {
        let shared = self.0.upgrade();
        shared.is_none_or(|one| one.dids.disabled(username))
    }
    fn consented(&self, username: &str, client: &str, scope: &str) -> bool {
        self.of(|one| {
            let consents = one.deps.oauth.tokens.consents.as_ref();
            consents.is_some_and(|register| {
                let all = register.consents_of(username);
                all.iter()
                    .any(|one| one.client == client && one.scope == scope)
            })
        })
    }
    fn preferred(&self, username: &str) -> String {
        self.of(|one| one.dids.preferred(username))
    }
}

/// Fills the token endpoint's slot.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn fill(shared: &Arc<Shared>) {
    let facts = Arc::new(Facts(Arc::downgrade(shared)));
    if shared.deps.oauth.tokens.did.facts.set(facts).is_err() {
        tracing::debug!("the did claim has its facts already");
    }
}
