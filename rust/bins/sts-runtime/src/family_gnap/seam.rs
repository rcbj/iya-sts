// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REST OF THE SERVICE ASKS OF GNAP. The sign-out, the application
//! register and the person's API are declared before this family is, so each
//! has this instead, and reaches the family through it once it is there.
//! Before that there is no grant to answer with.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_gnap::grants::{By, Ending};
use sts_gnap::js;
use sts_gnap::revocation;
use sts_gnap::store::Grant;
use sts_logout::ports::GnapPort;
use sts_mgmt_api::request::Query;

use super::{console, Gnap};

/// The person's page draws this many (`portal_gnap.ts`).
const PER_PAGE: i64 = 20;

/// The family, once it is declared.
#[derive(Clone, Default)]
pub struct Seam(Arc<OnceLock<Weak<Gnap>>>);

// Who ends a grant from outside the protocol, and why.
fn ending(how: &Json) -> Ending {
    let said = |name: &str| {
        Some(js::or_empty(how.get(name))).filter(|text| !text.is_empty())
    };
    Ending {
        by: By::System,
        actor: said("actor"),
        via: said("via").unwrap_or_default(),
        why: said("why"),
        entity: said("initiatingEntity"),
        action: None,
    }
}

impl Seam {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn join(&self, family: &Arc<Gnap>) {
        if self.0.set(Arc::downgrade(family)).is_err() {
            tracing::debug!("gnap: the family was declared already.");
        }
    }

    // A hot path (every operation here): no span.
    fn family(&self) -> Option<Arc<Gnap>> {
        self.0.get()?.upgrade()
    }

    /// `endGnapGrants()` of the application register: the grants of a client
    /// that was deleted, or whose key was taken off its entry: `key_of` is
    /// that entry as the register that changed it now holds it.
    #[tracing::instrument(level = "debug", skip(self, key_of, how))]
    pub fn end_for_application(
        &self,
        identifier: &str,
        key_of: Option<Option<Json>>,
        how: &Json,
    ) -> i64 {
        let Some(family) = self.family() else {
            return 0;
        };
        let how = ending(how);
        let ended = family.apart(|world, grants| {
            let Some(entry) = &key_of else {
                return grants.end_for_client(identifier, &how);
            };
            match entry.as_ref().map(|row| world.read_application(row)) {
                Some(app) => grants.end_for_keys_left(&app, &how),
                None => grants.end_for_client_key_change(identifier, &how),
            }
        });
        let Some(ended) = ended else {
            tracing::warn!(
                "{}applications: the GNAP grants of \"{identifier}\" could \
                 not be ended: the service has not started.",
                tag(codes::STS_GNAP_0737)
            );
            return 0;
        };
        if ended > 0 {
            tracing::info!(
                "applications: {ended} GNAP grant(s) of \"{identifier}\" \
                 ended ({}).",
                how.why.unwrap_or_default()
            );
        }
        i64::try_from(ended).unwrap_or(i64::MAX)
    }

    /// `personGrantsView()`, a page of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn person_view(&self, username: &str, page: i64) -> Option<Json> {
        let mut query = Query::default();
        query.insert("per".to_string(), json!(PER_PAGE.to_string()));
        query.insert("gnapGrantsPage".to_string(), json!(page.to_string()));
        let family = self.family()?;
        family.shared().door.refresh();
        family.apart(|world, grants| {
            console::person_view(world, grants, username, &query)
        })
    }

    /// `revokeOwnGrant()`: the grant ended, `None` where nothing was.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn revoke_own(&self, username: &str, id: &str) -> Option<Json> {
        self.family()?.apart(|world, grants| {
            console::revoke_own(world, grants, username, id)
        })?
    }
}

impl GnapPort for Seam {
    #[tracing::instrument(level = "debug", skip_all)]
    fn grants_by_key(&self, keys: &[String]) -> Map<String, Json> {
        let none = || keys.iter().map(|k| (k.clone(), json!([]))).collect();
        let Some(family) = self.family() else {
            return none();
        };
        family
            .apart(|_, grants| {
                grants
                    .grants_by_key(keys)
                    .into_iter()
                    .map(|(key, held)| {
                        let held = held.iter().map(|g| (**g).clone());
                        (key, Json::Array(held.collect()))
                    })
                    .collect()
            })
            .unwrap_or_else(none)
    }

    // A hot path (every grant listed): no span.
    fn is_live(&self, grant: &Json) -> bool {
        revocation::is_live(grant)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn grants_held_by(&self, key: &str) -> Vec<Json> {
        if key.is_empty() {
            return Vec::new();
        }
        let mut held = self.grants_by_key(&[key.to_string()]);
        match held.remove(key) {
            Some(Json::Array(all)) => all,
            _ => Vec::new(),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn live_tokens_of(&self, grant: &Json) -> Vec<Json> {
        self.family()
            .and_then(|f| f.apart(|_, grants| grants.live_tokens_of(grant)))
            .unwrap_or_default()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn end_grant(&self, grant: &Json, how: &Json) -> bool {
        let how = ending(how);
        self.family()
            .and_then(|family| {
                family.apart(|_, grants| {
                    grants.end(&mut Grant::read(grant.clone()), &how)
                })
            })
            .unwrap_or(false)
    }
}
