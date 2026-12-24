// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The imported OATH tokens of Directory → Hardware tokens: the inventory
//! over the runtime's own claims, credentials and entries, and its four
//! operations (`mgmt-api/hardware_tokens_api.ts`'s `oathView()` and
//! `oathAction()`).
//!
//! The seed file and what opens it reach the inventory and nothing else: no
//! log line names them.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_credentials::oath_tokens::{
    credential_type, Actor, Later, NotTaken, OathTokens, Parts, Refused,
    Reserve, ASSIGN_SCOPE, ASSIGN_TTL_MS, ATTRIBUTE, HANDLE,
};
use sts_credentials::ports::AccountSignals;
use sts_credentials::pskc::Given;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use tokio::runtime::Handle;

use super::{paged, text, Audited, Entries, HardwareTokenFamily};
use crate::family::Shared;

/// A token reserved in the cluster's claim store. An assignment whose
/// request is not committed gives it back.
pub(super) struct Reserved {
    pub claims: Arc<dyn Claims>,
    pub scope: &'static str,
}

impl Reserve for Reserved {
    fn take<'a>(&'a self, key: &'a str) -> Later<'a, Result<Json, NotTaken>> {
        Box::pin(async move {
            let here = realm::current_id();
            let taken = self
                .claims
                .claim(self.scope, key, &here, ASSIGN_TTL_MS)
                .await;
            match taken {
                Ok(claim) => {
                    release_unless_committed(&self.claims, &claim);
                    Ok(claim.handle)
                }
                Err(ClaimRefused::Held) => Err(NotTaken::Held),
                Err(ClaimRefused::Store(why)) => {
                    tracing::debug!("the token was not reserved: {why}");
                    Err(NotTaken::Unknown)
                }
            }
        })
    }

    fn release<'a>(&'a self, handle: &'a Json) -> Later<'a, ()> {
        Box::pin(self.claims.release(handle))
    }
}

/// The inventory of every realm.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn inventory(shared: &Arc<Shared>) -> Arc<OathTokens> {
    let deps = &shared.deps;
    Arc::new(OathTokens::new(Parts {
        env: Arc::new(sts_authn_api::wiring::Environment {
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            registry: deps.registry.clone(),
        }),
        holders: Arc::new(Entries(shared.clone(), ATTRIBUTE)),
        recorder: Arc::new(Audited(shared.clone())),
        keystore: Arc::new(sts_authn_api::wiring::KeystorePort {
            persistence: deps.persistence.clone(),
        }),
        signals: Arc::new(deps.signals.clone()),
        credentials: deps.credentials.clone(),
        reserve: Arc::new(Reserved {
            claims: deps.claims.clone(),
            scope: ASSIGN_SCOPE,
        }),
        inventory: RealmMap::new(
            &deps.lifecycle,
            &deps.handles,
            StoreSpec::persisted(HANDLE),
        ),
    }))
}

fn refusal(no: Refused) -> Answered {
    let status = match no.code {
        codes::STS_OATH_0040 => 404,
        codes::STS_OATH_0041 | codes::STS_OATH_0049 => 409,
        _ => 400,
    };
    Answered {
        status,
        body: json!({ "ok": false, "errors": [no.why] }),
        code: Some(no.code),
    }
}

/// THE CALLER is the subject of the token the gate verified, never the
/// body's.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn actor(asked: &Asked<'_>) -> Actor {
    Actor {
        name: asked.caller.map(|one| one.name.clone()).unwrap_or_default(),
        via: "api".into(),
    }
}

impl HardwareTokenFamily {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn oath_view(&self, asked: &Asked<'_>) -> Json {
        paged(asked, |q, status, offset, limit| {
            self.oath.list(q, status, offset, limit)
        })
    }

    /// The file's password derivation runs here, on the blocking thread
    /// this act has: bounded by `sts_crypto::pskc::MAX_ITERATIONS`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn import_pskc(&self, asked: &Asked<'_>) -> Answered {
        let said = |name: &str| asked.body[name].as_str().unwrap_or_default();
        let given = Given {
            pre_shared_key: said("preSharedKey"),
            password: said("password"),
        };
        match self.oath.import(said("pskc"), given, &actor(asked)) {
            Err(no) => refusal(no),
            Ok(done) => Answered::ok(json!({
                "ok": true,
                "message": format!("{} token(s) imported, {} skipped.",
                                   done.tokens.len(), done.skipped.len()),
                "protection": done.protection,
                "imported": done.tokens, "skipped": done.skipped,
            })),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn assign_oath(&self, asked: &Asked<'_>) -> Answered {
        let key = text(asked.body, "key");
        let who = text(asked.body, "username");
        let by = actor(asked);
        let given =
            Handle::current().block_on(self.oath.assign(&key, &who, &by));
        let token = match given {
            Ok(token) => token,
            Err(no) => return refusal(no),
        };
        self.oath.register_with(&self.tokens, &key, &who, &by);
        let kind = credential_type(token["kind"] == "totp");
        self.told_assigned(&who, &key, kind, &by.name);
        Answered::ok(json!({
            "ok": true,
            "message": format!(
                "Token {} is assigned to {}.",
                text(&token, "key"), text(&token, "holder")),
            "token": token,
        }))
    }

    /// `tokenAssigned()`: CAEP's credential-change of an assignment.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn told_assigned(
        &self,
        who: &str,
        key: &str,
        kind: &str,
        by: &str,
    ) {
        let by = if by.is_empty() { "unnamed" } else { by };
        self.shared.deps.signals.credential_changed(&json!({
            "username": who, "credentialType": kind,
            "changeType": "create", "initiatingEntity": "admin",
            "via": "api",
            "reasonAdmin": format!(
                "An administrator ({by}) assigned token {key} to {who}."),
            "reasonUser": "An administrator gave you a one-time code token.",
        }));
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn remove_oath(&self, asked: &Asked<'_>) -> Answered {
        let key = text(asked.body, "key");
        match self.oath.remove(&key, &actor(asked)) {
            Err(no) => refusal(no),
            Ok(()) => Answered::ok(json!({
                "ok": true,
                "message": format!(
                    "Token {key} is removed from the inventory."),
                "key": key,
            })),
        }
    }
}
