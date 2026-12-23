// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a service account may do at a door (`common/service_accounts.ts`'s
//! reads and `common/service_account_policy.ts`), over the live directory.
//!
//! A person entry holding `stsServiceAccount: TRUE` is a program's identity.
//! The policy it names, else the realm's `default`, says which doors are
//! open to it, and a browser is not one of them unless it says so. Until
//! this module the ports were filled with an answer that closed no door.
//!
//! Every read here is the account's one entry and the realm's policies by
//! the index of containers, so a sign-in costs the same in any directory.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_authn::ports as authn_ports;
use sts_credentials::ports as cred_ports;
use sts_credentials::ports::Hook;
use sts_policy::kinds::service_account::ServiceAccountPolicy;
use sts_policy::ports::Ports;
use sts_store::model::StoredEntry;

use crate::passkey_wiring::PasskeyProfiles;
use crate::wiring::{first, is_true, DirectoryPorts};

const FLAG: &str = "stsServiceAccount";
const POLICY: &str = "stsServiceAccountPolicy";
const DESTINATION: &str = "stsSecretDestination";
const PREVIOUS: &str = "stsPreviousPassword";
const PREVIOUS_EXPIRES: &str = "stsPreviousPasswordExpires";

/// The service accounts of the ambient realm.
pub struct ServiceAccounts {
    pub directory: Arc<DirectoryPorts>,
    pub profiles: Arc<PasskeyProfiles>,
}

impl ServiceAccounts {
    // `read(name)` and `isServiceAccount(values)`: the entry, where it is a
    // person's and flagged.
    fn account(&self, name: &str) -> Option<StoredEntry> {
        let (_, key, entry) = self.directory.person(name)?;
        (key.contains(",ou=users,") && is_true(&entry, FLAG)).then_some(entry)
    }

    // `profileFor(name)`: the profile the account names, else `default`.
    fn profile(&self, name: &str, account: &StoredEntry) -> Json {
        let kind = ServiceAccountPolicy::new(Ports {
            directory: self.profiles.as_ref(),
            applications: self.profiles.as_ref(),
            env: self.profiles.as_ref(),
        });
        let reference = first(account, POLICY).unwrap_or_default();
        kind.profile_for_reference(
            &sts_core::realm::current_id(),
            &Json::String(reference.trim().to_lowercase()),
            name,
        )
    }

    // `!allowsDoor(door, profile)`. A door the policy has no row for is shut.
    fn shut(profile: &Json, door: &str) -> bool {
        let open = |key: &str| profile[key] == Json::Bool(true);
        if door == "browser" {
            return !open("allowBrowserSignIn");
        }
        !ServiceAccountPolicy::doors()
            .iter()
            .any(|row| row.id == door && open(&row.key))
    }
}

impl cred_ports::ServiceAccounts for ServiceAccounts {
    fn is_service_account_name(&self, name: &str) -> bool {
        self.account(name).is_some()
    }

    fn refuses_door(&self, name: &str, door: &str) -> bool {
        self.account(name)
            .is_some_and(|held| Self::shut(&self.profile(name, &held), door))
    }

    fn exempt_from_second_factor(&self, name: &str) -> bool {
        self.account(name).is_some_and(|held| {
            self.profile(name, &held)["exemptFromSecondFactor"]
                == Json::Bool(true)
        })
    }

    fn rotates_through_destination(&self, name: &str) -> bool {
        self.account(name)
            .and_then(|held| first(&held, DESTINATION))
            .is_some_and(|dn| !dn.trim().is_empty())
    }

    // The expiry is asked at the read: a hash the clean-up has not reached
    // yet is never accepted after its time.
    fn previous_password_hash(&self, name: &str) -> Hook<Option<String>> {
        let live = self.account(name).and_then(|held| {
            let expires: f64 =
                first(&held, PREVIOUS_EXPIRES)?.trim().parse().ok()?;
            first(&held, PREVIOUS).filter(|hash| {
                !hash.is_empty() && expires > sts_core::time::now_ms_f64()
            })
        });
        Ok(live)
    }
}

/// The session core's question about an account, over the same reads.
impl authn_ports::Accounts for ServiceAccounts {
    fn disabled_state(&self, who: &str) -> authn_ports::AccountLock {
        self.directory.disabled_state(who)
    }

    fn service_account_refuses_door(&self, username: &str, door: &str) -> bool {
        cred_ports::ServiceAccounts::refuses_door(self, username, door)
    }
}
