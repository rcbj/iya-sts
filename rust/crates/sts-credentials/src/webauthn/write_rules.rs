// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A WEBAUTHN SETTING MAY NOT BE SET TO: the three rules
//! `authn/webauthn_policy.ts` hands `config.addWriteRule()`
//! (`laneWriteRule()`, `enterpriseWriteRule()`, `u2fAppIdWriteRule()`), each
//! asked of every door that writes an override.
//!
//! The readers skip what they cannot use, so without these a write was
//! accepted and then had no effect, and whoever made it was told it was in
//! force. A value that arrives another way (the environment, a file) is read
//! as it is, as in Node.

use std::sync::{Arc, Weak};

use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings, WriteRule};

use super::policy::{app_id_problem, WebauthnPolicy};
use crate::js;

const PQC_ONLY: &str = "webauthn.pqcOnly";
const ALONGSIDE: &str = "webauthn.pqcAlongsideClassical";
const CONVEYANCE: &str = "webauthn.attestation";
const ENTERPRISE_IDS: &str = "webauthn.attestationEnterpriseRpIds";
const APP_IDS: &str = "webauthn.u2fAppIds";

/// The three rules, as one: they read different settings, so at most one of
/// them answers for a key.
pub struct WebauthnWriteRules {
    settings: Weak<Settings>,
}

impl WebauthnWriteRules {
    /// The rules added to the settings they are asked by, which own them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn install(settings: &Arc<Settings>) {
        settings.add_write_rule(Arc::new(WebauthnWriteRules {
            settings: Arc::downgrade(settings),
        }));
    }

    /// `laneWriteRule()` (#643): post-quantum only, and a post-quantum key
    /// beside a classical one, contradict each other.
    fn lanes(
        settings: &Settings,
        key: &str,
        parsed: &SettingValue,
    ) -> Option<(String, ErrorCode)> {
        let other = match key {
            ALONGSIDE => PQC_ONLY,
            PQC_ONLY => ALONGSIDE,
            _ => return None,
        };
        if !parsed.as_bool() || !settings.value_of(other).as_bool() {
            return None;
        }
        Some((
            format!(
                "\"{key}\" cannot be on while \"{other}\" is: post-quantum \
                 only requests ML-DSA and nothing else, and a post-quantum \
                 passkey beside a classical one needs a classical lane. Turn \
                 \"{other}\" off first."
            ),
            codes::STS_AUTHN_0353,
        ))
    }

    /// `enterpriseWriteRule()` (#1114): `enterprise` names the RP IDs it is
    /// asked for, both ways round; the pair written together is judged by
    /// both new values.
    fn enterprise(
        settings: &Settings,
        key: &str,
        parsed: &SettingValue,
    ) -> Option<(String, ErrorCode)> {
        let (conveyance, ids) = match key {
            CONVEYANCE => (parsed.clone(), settings.beside(ENTERPRISE_IDS)),
            ENTERPRISE_IDS => (settings.beside(CONVEYANCE), parsed.clone()),
            _ => return None,
        };
        let named =
            !WebauthnPolicy::enterprise_rp_ids_of(&json_of(&ids)).is_empty();
        if conveyance.as_str() != "enterprise" || named {
            return None;
        }
        Some((
            "\"webauthn.attestation\" cannot be enterprise while \
             \"webauthn.attestationEnterpriseRpIds\" is empty: enterprise \
             attestation is asked for only for an RP ID that list names \
             (WebAuthn Level 3 section 5.4.7). List the RP IDs your \
             authenticators are provisioned for, or choose direct."
                .to_string(),
            codes::STS_AUTHN_0500,
        ))
    }

    /// `u2fAppIdWriteRule()` (#1955 P7): every entry an https AppID, so the
    /// list never holds one the browser would refuse the ceremony over.
    fn app_ids(
        key: &str,
        parsed: &SettingValue,
    ) -> Option<(String, ErrorCode)> {
        if key != APP_IDS {
            return None;
        }
        let mut seen: Vec<&str> = Vec::new();
        for one in parsed.as_list() {
            let one = js::trim(one);
            if !one.is_empty() && !seen.contains(&one) {
                seen.push(one);
            }
        }
        let problems: Vec<String> =
            seen.into_iter().filter_map(app_id_problem).collect();
        if problems.is_empty() {
            return None;
        }
        Some((
            format!(
                "\"webauthn.u2fAppIds\" lists what is not a U2F AppID: {}. An \
                 AppID is the https URL the legacy U2F relying party \
                 registered its keys under (FIDO AppID and Facet \
                 Specification section 3.1.1).",
                problems.join("; ")
            ),
            codes::STS_AUTHN_0566,
        ))
    }
}

/// A list as the policy's own reader takes it.
// A hot path in name only: called for two settings, so no span.
fn json_of(value: &SettingValue) -> serde_json::Value {
    match value {
        SettingValue::List(list) => serde_json::json!(list),
        other => serde_json::json!(other.as_str()),
    }
}

impl WriteRule for WebauthnWriteRules {
    #[tracing::instrument(level = "debug", skip(self, parsed))]
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        if let Some(refused) = Self::app_ids(key, parsed) {
            return Some(refused);
        }
        // The settings own their rules: they are gone only when nothing is
        // left to write to.
        let settings = self.settings.upgrade()?;
        Self::lanes(&settings, key, parsed)
            .or_else(|| Self::enterprise(&settings, key, parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(of: &[&str]) -> SettingValue {
        SettingValue::List(of.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn an_app_id_is_an_https_url_with_a_host_and_no_fragment() {
        let code = |of: &[&str]| {
            WebauthnWriteRules::app_ids(APP_IDS, &list(of)).map(|r| r.1)
        };
        assert_eq!(code(&["https://rp.example/app-id.json"]), None);
        assert_eq!(code(&[]), None);
        for bad in [
            "http://rp.example/app-id.json",
            "https://rp.example/#f",
            "https://a@rp.example/",
            "rp.example",
        ] {
            assert_eq!(
                code(&["https://rp.example/", bad]),
                Some(codes::STS_AUTHN_0566),
                "{bad}"
            );
        }
    }
}
