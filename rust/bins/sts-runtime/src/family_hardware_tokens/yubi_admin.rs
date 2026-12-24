// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The YubiKey OTP keys of Directory → Hardware tokens, and the YK-VAL
//! clients (`mgmt-api/hardware_tokens_api.ts`'s `yubiView()` and
//! `yubiAction()`).
//!
//! The CSV, an OTP and a client's key reach the inventory and nothing else:
//! no log line names them, and the key of a client is answered once.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_credentials::oath_tokens::Refused;
use sts_credentials::yubiotp_store::{
    Parts, YubiKeys, ASSIGN_SCOPE, ATTRIBUTE, CLIENTS_HANDLE, CREDENTIAL_TYPE,
    HANDLE,
};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use tokio::runtime::Handle;

use super::oath_admin::{actor, Reserved};
use super::{paged, text, Audited, Entries, HardwareTokenFamily};
use crate::family::Shared;

/// The inventory and the clients of every realm.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn inventory(shared: &Arc<Shared>) -> Arc<YubiKeys> {
    let deps = &shared.deps;
    let store = |handle| {
        let spec = StoreSpec::persisted(handle);
        RealmMap::new(&deps.lifecycle, &deps.handles, spec)
    };
    Arc::new(YubiKeys::new(Parts {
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
        inventory: store(HANDLE),
        clients: store(CLIENTS_HANDLE),
    }))
}

fn refusal(no: Refused) -> Answered {
    let status = match no.code {
        codes::STS_YUBIOTP_0015 | codes::STS_YUBIOTP_0023 => 404,
        codes::STS_YUBIOTP_0022 => 409,
        _ => 400,
    };
    Answered {
        status,
        body: json!({ "ok": false, "errors": [no.why] }),
        code: Some(no.code),
    }
}

fn answered(done: Result<Json, Refused>) -> Answered {
    done.map_or_else(refusal, Answered::ok)
}

impl HardwareTokenFamily {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn yubi_view(&self, asked: &Asked<'_>) -> Json {
        paged(asked, |q, status, offset, limit| {
            self.yubi.list(q, status, offset, limit)
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn import_yubi(&self, asked: &Asked<'_>) -> Answered {
        let csv = asked.body["csv"].as_str().unwrap_or_default();
        answered(self.yubi.import(csv, &actor(asked)).map(|done| {
            json!({
                "ok": true,
                "message": format!(
                    "{} YubiKey OTP row(s) imported, {} skipped.",
                    done.keys.len(), done.skipped.len()),
                "imported": done.keys, "skipped": done.skipped,
            })
        }))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn assign_yubi(&self, asked: &Asked<'_>) -> Answered {
        let serial = text(asked.body, "serial");
        let who = text(asked.body, "username");
        let otp = asked.body["otp"].as_str().unwrap_or_default();
        let by = actor(asked);
        let given = Handle::current()
            .block_on(self.yubi.assign(&serial, &who, otp, &by));
        answered(given.map(|token| {
            self.yubi.register_with(&self.tokens, &serial, &who, &by);
            self.told_assigned(&who, &serial, CREDENTIAL_TYPE, &by.name);
            json!({
                "ok": true,
                "message": format!(
                    "YubiKey OTP {serial} is assigned to {who}."),
                "token": token,
            })
        }))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn remove_yubi(&self, asked: &Asked<'_>) -> Answered {
        let serial = text(asked.body, "serial");
        answered(self.yubi.remove(&serial, &actor(asked)).map(|()| {
            json!({
                "ok": true,
                "message": format!(
                    "YubiKey OTP {serial} is removed from the inventory."),
                "serial": serial,
            })
        }))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn add_client(&self, asked: &Asked<'_>) -> Answered {
        let id = text(asked.body, "id");
        answered(self.yubi.add_client(&id, &actor(asked)).map(|key| {
            json!({
                "ok": true,
                "message": format!(
                    "YK-VAL client {id} is created. Its key is shown once."),
                "id": id, "key": key,
            })
        }))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn remove_client(&self, asked: &Asked<'_>) -> Answered {
        let id = text(asked.body, "id");
        answered(self.yubi.remove_client(&id, &actor(asked)).map(|()| {
            json!({
                "ok": true,
                "message": format!("YK-VAL client {id} is removed."),
                "id": id,
            })
        }))
    }
}
