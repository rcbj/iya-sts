// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an administrator's edit of a person's attributes reads and writes:
//! the registers' directory, and the policies of the ambient realm.

use std::sync::Arc;

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_directory::error::LdapError;
use sts_directory::identity_values::binding_value_of;
use sts_ldap::service_dn::{rdn_pairs, split_rdns};
use sts_registers::people::editor::{EditedPerson, PersonEditing};
use sts_registers::persona::{editor_rows, EditableRow};
use sts_registers::port::PolicyRefusal;

use crate::admin_api::LiveDir;
use crate::family_policy::PersonAttributes;
use crate::person_rules::object_of;

/// The attribute a service account names its policy in.
const ACCOUNT_POLICY: &str = "stsServiceAccountPolicy";
/// The attribute of a person's certificate sign-in bindings.
const BINDING: &str = "stsCertificateBinding";

/// The editor's directory and policies.
pub struct Editing {
    pub dir: Arc<LiveDir>,
    pub policies: PersonAttributes,
}

fn refusal_of(error: LdapError) -> PolicyRefusal {
    PolicyRefusal {
        code: error.code.unwrap_or(codes::STS_LDAP_0110),
        message: error.message,
    }
}

impl PersonEditing for Editing {
    fn locate(&self, key: &str) -> Option<EditedPerson> {
        self.dir.with(|t| {
            let r = LiveDir::realm_index(t, &realm::current_id())?;
            let entry = t.locate(r, key)?;
            if !t.is_person_dn(r, &entry.dn) {
                return None;
            }
            let first = split_rdns(Some(&entry.dn)).into_iter().next();
            let naming = rdn_pairs(first.as_deref()).into_iter();
            Some(EditedPerson {
                dn: entry.dn.clone(),
                attributes: object_of(&entry.attributes),
                naming: naming.map(|p| p.attribute.to_lowercase()).collect(),
            })
        })
    }

    fn rows(&self) -> Vec<EditableRow> {
        editor_rows(self.policies.reads().editable_rows(&realm::current_id()))
    }

    fn required(&self, person: &EditedPerson) -> Vec<String> {
        self.policies.required_of(&person.attributes)
    }

    fn holder_refusal(
        &self,
        attribute: &str,
        person: &EditedPerson,
    ) -> Option<PolicyRefusal> {
        if !attribute.eq_ignore_ascii_case(ACCOUNT_POLICY) {
            return None;
        }
        self.policies
            .reads()
            .service_accounts()
            .holder_refusal(&realm::current_id(), &person.attributes)
            .map(|(code, message)| PolicyRefusal { code, message })
    }

    fn edit_refusal(
        &self,
        before: &Map<String, Json>,
        after: &Map<String, Json>,
        whole: &Map<String, Json>,
    ) -> Option<String> {
        self.policies.edit_refusal_of(before, after, whole)
    }

    fn stored_form(&self, attribute: &str, value: &str) -> String {
        let binding = attribute.eq_ignore_ascii_case(BINDING);
        let formed = binding.then(|| binding_value_of(value)).flatten();
        formed.unwrap_or_else(|| value.to_string())
    }

    fn value_refusal(
        &self,
        dn: &str,
        attribute: &str,
        values: &[String],
    ) -> Option<PolicyRefusal> {
        self.dir.with(|t| {
            let r = LiveDir::realm_index(t, &realm::current_id())?;
            t.person_value_refusal(r, dn, attribute, values)
                .map(refusal_of)
        })
    }

    fn write(
        &self,
        dn: &str,
        changes: &[(String, Vec<String>)],
    ) -> Result<bool, PolicyRefusal> {
        let written = {
            let mut tree = self.dir.tree();
            match LiveDir::realm_index(&tree, &realm::current_id()) {
                Some(r) => tree.write_person_attributes(r, dn, changes),
                None => Ok(false),
            }
        };
        let written = written.map_err(refusal_of)?;
        if written {
            self.dir.write_back();
        }
        Ok(written)
    }
}
