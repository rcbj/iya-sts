// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Certificate Workbench's object store (`common/pki.js`'s
//! `putObject()`, `removeObject()` and `clearObjects()`): the certificates a
//! realm's administrator issued by hand, each with its key pair where one
//! was kept, in the scope's own row.
//!
//! A FULL STORE REFUSES AND EVICTS NOTHING: the oldest object may carry a
//! private key somebody chose to keep.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

use super::catalog::scope_id;
use super::hierarchy::{str_of, Authority, Refusal};

impl Authority {
    /// `roomForObject()`: whether another object may be stored, asked
    /// before a key is generated for one that could not be kept.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn room_for_object(&self, scope: &str, max: usize) -> bool {
        self.objects(scope).len() < max
    }

    /// `objectFor()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn object_for(&self, scope: &str, id: &str) -> Option<Json> {
        self.objects(scope)
            .into_iter()
            .find(|one| !id.is_empty() && str_of(one, "id") == id)
    }

    /// `putObject()`: stored, replacing one of its id.
    #[tracing::instrument(level = "debug", skip(self, object))]
    pub fn put_object(
        &self,
        scope: &str,
        object: &Json,
        max: usize,
    ) -> Result<(), Refusal> {
        let id = scope_id(scope);
        let _row = self.lock_row();
        let mut row = self.raw_row_for(&id).unwrap_or_else(|| {
            json!({ "version": 1, "realm": id,
                    "createdAt": sts_core::time::now_ms_f64() })
        });
        let mut kept = objects_of(&row);
        kept.retain(|one| str_of(one, "id") != str_of(object, "id"));
        if kept.len() >= max {
            tracing::warn!(
                "{}pki: the \"{id}\" realm already holds {} object(s), the \
                 most `pki.maxStoredObjects` allows ({max}), so \"{}\" was \
                 NOT stored. Nothing already stored was touched.",
                tag(codes::STS_PKI_0027),
                kept.len(),
                str_of(object, "id")
            );
            return Err(Refusal::new(
                codes::STS_PKI_0027,
                format!(
                    "This realm's certificate store is full: it holds {} \
                     object(s) and pki.maxStoredObjects is {max}. Nothing \
                     was stored and nothing already stored was discarded — \
                     an older object may carry a private key somebody chose \
                     to keep. Delete objects that are no longer wanted, or \
                     raise pki.maxStoredObjects.",
                    kept.len()
                ),
            ));
        }
        kept.push(object.clone());
        row["objects"] = Json::Array(kept);
        row["realm"] = json!(id);
        self.save_row(&id, &row);
        Ok(())
    }

    /// `removeObject()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_object(&self, scope: &str, id: &str) -> Result<(), Refusal> {
        let scope = scope_id(scope);
        let _row = self.lock_row();
        let mut row = self.held_row(&scope)?;
        let mut kept = objects_of(&row);
        let before = kept.len();
        kept.retain(|one| str_of(one, "id") != id);
        if kept.len() == before {
            return Err(no_object(id));
        }
        row["objects"] = Json::Array(kept);
        self.save_row(&scope, &row);
        Ok(())
    }

    /// `clearObjects()`: how many went.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn clear_objects(&self, scope: &str) -> Result<usize, Refusal> {
        let scope = scope_id(scope);
        let _row = self.lock_row();
        let mut row = self.held_row(&scope)?;
        let count = objects_of(&row).len();
        row["objects"] = json!([]);
        self.save_row(&scope, &row);
        tracing::warn!(
            "pki: the \"{scope}\" realm's object store was emptied. {count} \
             key pair(s) are gone; anything they signed is still a valid \
             document and still chains to whatever signed IT."
        );
        Ok(count)
    }

    /// The row of a scope that holds at least one object.
    fn held_row(&self, scope: &str) -> Result<Json, Refusal> {
        self.raw_row_for(scope)
            .filter(|row| !objects_of(row).is_empty())
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_PKI_0028,
                    "There is nothing in this realm's store.",
                )
            })
    }
}

/// The refusal of an id the store does not hold.
#[tracing::instrument(level = "debug")]
pub fn no_object(id: &str) -> Refusal {
    Refusal::new(
        codes::STS_PKI_0029,
        format!("There is no object \"{id}\" in this realm's store."),
    )
}

fn objects_of(row: &Json) -> Vec<Json> {
    row["objects"].as_array().cloned().unwrap_or_default()
}
