// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REST OF THE SERVICE ASKS OF GNAP. The sign-out, the application
//! register and the person's API are declared before this family is, so each
//! has this instead, and reaches the family through it once it is there.
//! Before that there is no grant to answer with.

use std::sync::{Arc, OnceLock, Weak};

use axum::http::HeaderMap;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_gnap::grants::{By, Ending, Grants};
use sts_gnap::interact::{PortalAnswer, PortalAnswered};
use sts_gnap::js;
use sts_gnap::proof::TlsPeer;
use sts_gnap::refusal::Refusal;
use sts_gnap::resource_servers::{Authenticated, Demand};
use sts_gnap::revocation;
use sts_gnap::service::Incoming;
use sts_gnap::store::Grant;
use sts_logout::ports::GnapPort;
use sts_mgmt_api::request::Query;

use super::signals::Transmitter;
use super::{console, mint_over, Door, Gnap};

/// The person's page draws this many (`portal_gnap.ts`).
const PER_PAGE: i64 = 20;

/// A request to another family's endpoint that carries a GNAP access token,
/// with everything a key proof is made over.
pub struct Carrying<'a> {
    pub method: &'a str,
    /// The realm's own address, which `target` is put after.
    pub base: &'a str,
    /// The path and the query as they were sent.
    pub target: &'a str,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
    /// The certificate of the connection, for a token bound to one.
    pub peer: Option<&'a TlsPeer>,
}

/// The family, once it is declared, and what sends its events.
#[derive(Clone, Default)]
pub struct Seam {
    joined: Arc<OnceLock<Weak<Gnap>>>,
    pub(super) transmitter: Arc<OnceLock<Transmitter>>,
}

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
        if self.joined.set(Arc::downgrade(family)).is_err() {
            tracing::debug!("gnap: the family was declared already.");
        }
    }

    // A hot path (every operation here): no span.
    pub(super) fn family(&self) -> Option<Arc<Gnap>> {
        self.joined.get()?.upgrade()
    }

    /// `gnap_rs.authenticate()` for another family's gate: the token is this
    /// realm's and live, its key is proved, and the proof is SPENT, so one
    /// request is asked about once. What the token may do and which resource
    /// server it is for are the gate's to judge, from the record. `None`
    /// where GNAP cannot judge it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn authenticate(
        &self,
        asked: &Carrying<'_>,
    ) -> Option<Result<Authenticated, Refusal>> {
        let family = self.family()?;
        let runtime = family.runtime.get()?.clone();
        let world = family.world(vec![asked.base.to_string()], runtime);
        if !world.on("gnap.enabled") {
            return None;
        }
        let door = Door(&world);
        let mint = mint_over(&door);
        let headers = super::spelled(asked.headers);
        let target = format!("{}{}", asked.base, asked.target);
        let issuer = family.issuers.issuer_for(asked.base);
        let incoming = Incoming {
            request: sts_crypto::httpsig::Request {
                method: asked.method,
                target_uri: &target,
                headers: &headers,
            },
            raw: asked.body,
            peer: asked.peer,
            base: asked.base,
            gnap_base: asked.base,
            issuer: &issuer,
        };
        let grants = Grants::new(&world, &mint);
        let demand = Demand::default();
        Some(Box::pin(grants.authenticate(&incoming, &demand)).await)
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

    /// `endForDeviceKeys()`: the grants bound to a key of a device, by any
    /// of the names the key has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end_for_device(&self, keys: &[String], how: &Json) -> usize {
        let how = ending(how);
        self.family()
            .and_then(|family| {
                family.apart(|_, grants| grants.end_for_device_keys(keys, &how))
            })
            .unwrap_or(0)
    }

    /// `personGrantsView()`, a page of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn person_view(&self, username: &str, page: i64) -> Option<Json> {
        let mut query = Query::default();
        query.insert("per".to_string(), json!(PER_PAGE.to_string()));
        query.insert("gnapGrantsPage".to_string(), json!(page.to_string()));
        self.person_page(username, &query)
    }

    /// The same, as the console's person page asks for it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn person_page(&self, username: &str, query: &Query) -> Option<Json> {
        let family = self.family()?;
        family.shared().door.refresh();
        family.apart(|world, grants| {
            console::person_view(world, grants, username, query)
        })
    }

    /// `Approval.pendingFor()`: the requests that wait for this person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn waiting_for(&self, username: &str) -> Vec<Json> {
        self.family()
            .and_then(|family| {
                family.apart(|_, grants| {
                    grants.approval_rules().pending_for(username)
                })
            })
            .unwrap_or_default()
    }

    /// `gnapAsk()`: the levels a waiting request's step-up asks for, the
    /// strongest first; none where it asks for none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn asks_of(&self, username: &str, id: &str) -> Vec<String> {
        let waiting = self.waiting_for(username);
        let Some(one) = waiting.iter().find(|one| one["id"] == id) else {
            return Vec::new();
        };
        let acrs: Vec<String> = one["acr"]
            .as_array()
            .into_iter()
            .flatten()
            .map(js::string)
            .collect();
        if acrs.is_empty() {
            return acrs;
        }
        self.family()
            .and_then(|family| {
                family.apart(|_, grants| {
                    grants.approval_rules().assess(&acrs, &json!({}), None).ask
                })
            })
            .unwrap_or_default()
    }

    /// `Approval.answer()`, on a thread that may wait; `None` before the
    /// service has started.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answer_for(
        &self,
        username: &str,
        session: &Json,
        id: &str,
        answer: &PortalAnswer<'_>,
    ) -> Option<Result<PortalAnswered, Refusal>> {
        self.family()?.apart(|_, grants| {
            let work = grants.answer_as_owner(username, session, id, answer);
            // Boxed: what an answer starts is too large for a stack.
            tokio::runtime::Handle::current().block_on(Box::pin(work))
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

    #[tracing::instrument(level = "debug", skip_all)]
    fn live_held_grants(&self) -> Vec<Json> {
        self.family()
            .and_then(|family| {
                family.apart(|_, grants| {
                    let held = grants.live_held_grants();
                    held.iter().map(|grant| (**grant).clone()).collect()
                })
            })
            .unwrap_or_default()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn holder_key_of(&self, grant: &Json) -> String {
        self.family()
            .and_then(|f| f.apart(|_, grants| grants.holder_key_of(grant)))
            .unwrap_or_default()
    }
}
