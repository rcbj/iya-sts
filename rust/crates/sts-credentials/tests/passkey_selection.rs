// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The passkey profile one request selected is not read by another that the
//! same thread takes up while the first one waits.

#![allow(clippy::unwrap_used)] // tests

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_credentials::webauthn::policy::{
    with_own_selection, PolicySource, WebauthnPolicy,
};
use tokio::sync::Barrier;

/// Each person's profile has the person's name.
struct ByName;

impl PolicySource for ByName {
    fn setting(&self, _key: &str) -> Json {
        Json::Null
    }
    fn value_in_force(&self, _key: &str) -> Json {
        Json::Null
    }
    fn predicate(&self, _name: &str) -> bool {
        false
    }
    fn realm_id(&self) -> String {
        String::new()
    }
    fn realm_name(&self) -> String {
        String::new()
    }
    fn profile(&self, name: &str) -> Json {
        json!({ "name": name })
    }
    fn selection_for(&self, username: &str, _application: &str) -> String {
        username.into()
    }
    fn authn_allows(&self, _mechanism: &str, _role: &str) -> bool {
        false
    }
    fn passkey_verdict(&self, _question: &Json) -> Json {
        json!({ "verdict": "refuse" })
    }
    fn client_rule_for(&self, _profile: &Json, _client: &str) -> String {
        String::new()
    }
    fn person_attribute_values(&self, _: &str, _: &str) -> Vec<String> {
        Vec::new()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_selection_is_its_requests_own() {
    let policy = Arc::new(WebauthnPolicy::new(Arc::new(ByName)));
    let both = Arc::new(Barrier::new(2));
    let request = |who: &'static str| {
        let (policy, both) = (policy.clone(), both.clone());
        with_own_selection(async move {
            let as_it_arrived = policy.has_selection();
            both.wait().await;
            policy.select(who, "");
            both.wait().await;
            (as_it_arrived, policy.selected_name())
        })
    };
    let (alice, bob) = tokio::join!(request("alice"), request("bob"));
    assert_eq!(alice, (false, "alice".to_string()));
    assert_eq!(bob, (false, "bob".to_string()));
    assert!(!policy.has_selection(), "a request left its selection");
}
