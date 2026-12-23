// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the doors ask of a SERVICE ACCOUNT (#221): which of them its policy
//! opens to it, whether a second factor is asked of it, and whether its
//! password is its rotation's alone to set.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_credentials::ports::{Hook, ServiceAccounts};
use sts_policy::kinds::service_account::ServiceAccountPolicy;

use crate::passkey_wiring::PasskeyProfiles;
use crate::wiring::DirectoryPorts;

/// The service accounts of the ambient realm, off the person entries, and
/// the profile each one names.
pub struct EntryServiceAccounts {
    pub directory: Arc<DirectoryPorts>,
    pub profiles: Arc<PasskeyProfiles>,
}

impl EntryServiceAccounts {
    fn one(&self, name: &str, attribute: &str) -> String {
        self.directory
            .person_attribute(name, attribute)
            .and_then(|held| held.into_iter().next())
            .unwrap_or_default()
    }

    // The profile of a service account, and `None` for anybody else.
    fn profile(&self, name: &str) -> Option<Json> {
        if !self.is_service_account_name(name) {
            return None;
        }
        let named = Json::from(self.one(name, "stsServiceAccountPolicy"));
        let realm = sts_core::realm::current_id();
        let kind = self.profiles.service_account();
        Some(kind.profile_for_reference(&realm, &named, name))
    }
}

impl ServiceAccounts for EntryServiceAccounts {
    // A hot path (asked at every sign-in), so it carries no span.
    fn is_service_account_name(&self, name: &str) -> bool {
        let flag = self.one(name, "stsServiceAccount");
        flag.eq_ignore_ascii_case("true")
    }

    fn refuses_door(&self, name: &str, door: &str) -> bool {
        self.profile(name)
            .is_some_and(|held| !ServiceAccountPolicy::allows(&held, door))
    }

    fn exempt_from_second_factor(&self, name: &str) -> bool {
        self.profile(name)
            .is_some_and(|held| held["exemptFromSecondFactor"] == true)
    }

    fn rotates_through_destination(&self, name: &str) -> bool {
        self.is_service_account_name(name)
            && !self.one(name, "stsSecretDestination").is_empty()
    }

    // The expiry is asked here, at the read: a hash no clean-up has reached
    // is not accepted after its time.
    fn previous_password_hash(&self, name: &str) -> Hook<Option<String>> {
        if !self.is_service_account_name(name) {
            return Ok(None);
        }
        let hash = self.one(name, "stsPreviousPassword");
        let expires = self.one(name, "stsPreviousPasswordExpires");
        let expires = expires.trim().parse::<f64>().unwrap_or(0.0);
        let now = chrono::Utc::now().timestamp_millis() as f64;
        Ok((!hash.is_empty() && expires > now).then_some(hash))
    }
}
