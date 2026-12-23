// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `writePersonAttribute()`: attributes of a person's entry written whole,
//! for the editor an administrator uses. What the directory refuses of any
//! writer it refuses here, and nothing is written then.

use sts_core::errors::codes;

use crate::directory::{
    carries_operator_code, Directory, DESCRIPTION_OPERATOR_CODE, OPERATIONAL,
};
use crate::entry::Attributes;
use crate::error::LdapError;

impl Directory {
    /// Why these values of one attribute would not be stored on this
    /// person's entry; `None` where they would be.
    #[tracing::instrument(level = "debug", skip(self, values))]
    pub fn person_value_refusal(
        &self,
        r: usize,
        dn: &str,
        name: &str,
        values: &[String],
    ) -> Option<LdapError> {
        let key = name.to_lowercase();
        if key == "description"
            && values.iter().any(|v| carries_operator_code(v))
        {
            return Some(LdapError::new(
                "ConstraintViolationError",
                DESCRIPTION_OPERATOR_CODE,
                Some(codes::STS_LDAP_0211),
            ));
        }
        let mut held = Attributes::new();
        held.insert(key, values.to_vec());
        self.identity_value_refusal(r, dn, &mut held)
            .map(|(code, why)| {
                LdapError::new("ConstraintViolationError", why, Some(code))
            })
    }

    /// Each attribute named here written whole, an empty list a clear; all
    /// of them or none. False where there is no such person.
    #[tracing::instrument(level = "debug", skip(self, changes))]
    pub fn write_person_attributes(
        &mut self,
        r: usize,
        dn: &str,
        changes: &[(String, Vec<String>)],
    ) -> Result<bool, LdapError> {
        let held = self.get(r, dn).filter(|e| self.is_person_dn(r, &e.dn));
        let Some(mut entry) = held.cloned() else {
            return Ok(false);
        };
        for (name, values) in changes {
            let name = name.to_lowercase();
            if values.is_empty() {
                entry.attributes.shift_remove(&name);
            } else {
                entry.attributes.insert(name, values.clone());
            }
        }
        let pairs: Vec<(String, Vec<String>)> = entry
            .attributes
            .iter()
            .filter(|(name, _)| !OPERATIONAL.contains(&name.as_str()))
            .map(|(name, values)| (name.clone(), values.clone()))
            .collect();
        let origin = entry.origin.as_deref();
        self.put_entry(r, &entry.dn, &pairs, origin, None)?;
        if let Some(created) = &entry.created_at {
            self.restamp_created(r, &entry.dn, created);
        }
        Ok(true)
    }
}
