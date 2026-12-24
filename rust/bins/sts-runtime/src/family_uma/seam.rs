// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REST OF THE SERVICE ASKS OF USER-MANAGED ACCESS. The
//! authorization server, the sign-out, the console's page of a person and
//! the person's own pages are made before this family is, so each has this,
//! and reaches the family through it once it is there. The family holds that
//! server, so this holds the family no longer than it lives.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_logout::ports::UmaPort;

use super::Uma;

#[derive(Clone, Default)]
pub struct Seam(Arc<OnceLock<Weak<Uma>>>);

impl Seam {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn join(&self, family: &Arc<Uma>) {
        if self.0.set(Arc::downgrade(family)).is_err() {
            tracing::debug!("uma: the family was declared already.");
        }
        let slot = &family.shared.deps.oauth.tokens.uma;
        if slot.set(Arc::new(self.clone())).is_err() {
            tracing::error!(
                "{}uma: the authorization server's place for it is taken.",
                tag(codes::STS_UMA_0200)
            );
        }
    }

    // A hot path (every token request): no span.
    pub fn family(&self) -> Option<Arc<Uma>> {
        self.0.get()?.upgrade()
    }

    /// What a person owns, shares, holds and is asked, for the console's
    /// page of them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn person_view(&self, username: &str) -> Option<Json> {
        Some(self.family()?.person_view(username))
    }
}

impl UmaPort for Seam {
    // A family that is not there yet has given nobody anything.
    #[tracing::instrument(level = "debug", skip_all)]
    fn pcts_of(&self, subject: &str) -> Vec<Json> {
        self.family()
            .map(|uma| uma.stores.pcts_of(subject))
            .unwrap_or_default()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn delete_pct(&self, key: &str) -> bool {
        self.family().is_some_and(|uma| uma.stores.delete_pct(key))
    }
}
