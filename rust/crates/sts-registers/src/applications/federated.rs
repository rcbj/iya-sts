// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CLIENTS REGISTERED THROUGH AN OPENID FEDERATION (#134): what is kept of
//! that beside the registration, and the ones that have ended. The
//! registration itself is written by `registration.rs`, as every other is.

use super::record::{first_of, Record};
use super::ApplicationRegistry;

/// What a federation says of a registration beside the client's metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct Federation {
    /// `automatic` or `explicit`.
    pub manner: String,
    /// When it ends, in seconds.
    pub expires_s: i64,
    pub trust_anchor: String,
}

impl ApplicationRegistry {
    /// `federatedRegistrations()` that have ended, by identifier. One whose
    /// end cannot be read has.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ended_federated_registrations(&self) -> Vec<String> {
        let now_s = self.env.now_ms().div_euclid(1000) as f64;
        let all = self.all_applications().into_iter();
        all.map(|entry| Record::from_attributes(&entry.attributes))
            .filter(|record| {
                let held = |name: &str| first_of(&record.fields, name);
                let ends = held("appFederationExpiresAt").parse::<f64>();
                !held("appFederationRegistration").is_empty()
                    && !ends.is_ok_and(|at| at > now_s)
            })
            .map(|record| record.identifier)
            .collect()
    }
}
