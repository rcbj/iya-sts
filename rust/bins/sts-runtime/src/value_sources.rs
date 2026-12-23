// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a value written on an application is held to outside its register:
//! the claim rows' rules, the catalogue of attributes, the realm's named
//! policies and its cryptographic policy, of the ambient realm.
//!
//! A list that cannot be read is EMPTY, so a value that would have to be on
//! it is refused.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value as Json;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_directory::directory::Directory;
use sts_registers::applications::checks::oauth::offered_asymmetric_jws_algs;
use sts_registers::applications::checks::values::ValueSources;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::claim_rows::check_entries;
use sts_registers::js;

use crate::claim_sets::{check_names, rows_with};
use crate::family_policy::PolicyReads;

/// The most of a permission's name a refusal repeats.
const SHOWN_NAME: usize = 80;

/// The answers, over the directory a register writes in.
pub struct Sources {
    pub tree: Arc<Mutex<Directory>>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
}

impl Sources {
    fn names_problems(&self, credential: bool, names: &[Json]) -> Vec<String> {
        let custom = {
            let tree = self.tree.lock();
            let tree = tree.unwrap_or_else(PoisonError::into_inner);
            PolicyReads::within(&tree, &self.settings, &self.mode)
                .definitions(&realm::current_id())
        };
        check_names(rows_with(custom), names, !credential).1
    }
}

impl ValueSources for Sources {
    fn check_claim_entries(&self, set_id: &str, rows: &Json) -> Vec<String> {
        let rows = rows.as_array().map(Vec::as_slice).unwrap_or_default();
        check_entries(set_id, rows).errors
    }

    fn check_claim_names(&self, credential: bool, names: &Json) -> Vec<String> {
        let names = names.as_array().map(Vec::as_slice).unwrap_or_default();
        self.names_problems(credential, names)
    }

    fn permission_claims_problem(
        &self,
        value: &str,
        exposed: &[String],
    ) -> String {
        let text = js::trim(value);
        if text.is_empty() {
            return String::new();
        }
        let Ok(Json::Object(map)) = serde_json::from_str::<Json>(text) else {
            return "oauthPermissionClaims holds a JSON object from a \
                    permission name to a list of attribute names."
                .to_string();
        };
        let mut problems: Vec<String> = Vec::new();
        for (name, claims) in &map {
            let shown = js::slice_utf16(name, SHOWN_NAME);
            if !exposed.contains(name) {
                problems.push(format!(
                    "\"{shown}\" is not a permission this application \
                     exposes (oauthPermission). Define it on the \
                     Permissions tab first."
                ));
                continue;
            }
            match claims.as_array() {
                Some(names) => {
                    problems.extend(self.names_problems(false, names));
                }
                None => problems.push(format!(
                    "The claims of \"{shown}\" are not a list of attribute \
                     names."
                )),
            }
        }
        problems.join(" ")
    }

    fn token_responses_allowed(&self, _: &ApplicationRegistry) -> bool {
        sts_oauth::reports::token_responses_allowed(&self.settings, &self.mode)
    }

    fn offered_asymmetric_jws_algs(
        &self,
        reg: &ApplicationRegistry,
    ) -> Vec<String> {
        offered_asymmetric_jws_algs(reg)
    }

    fn policy_names(&self, kind: &str) -> Vec<String> {
        let tree = self.tree.lock();
        let tree = tree.unwrap_or_else(PoisonError::into_inner);
        PolicyReads::within(&tree, &self.settings, &self.mode)
            .names_of(kind, &realm::current_id())
    }

    fn xml_signature_key_problem(&self, der_base64: &str) -> String {
        sts_crypto::xmldsig::xml_signature_key_problem(
            der_base64,
            &crate::saml::xml_policy(&self.settings, &self.mode),
        )
        .unwrap_or_default()
    }
}
