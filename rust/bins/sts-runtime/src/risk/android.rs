// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CHAINS HELD, ASKED ABOUT AGAIN (`attestation_revocation.ts`): a
//! chain that was good when its key was registered may be on Google's list
//! later. Where it is, the key signs in as before and is attested no more.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::RunContext;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::{realm, unit};
use sts_credentials::credentials::is_android_recheckable;
use sts_credentials::js::string_or;
use sts_credentials::ports::AccountSignals as _;
use sts_devices::model;
use sts_devices::register::Refused;
use sts_trust::android::{Android, AndroidStatus, AndroidVerdict};
use tokio::runtime::Handle;

use super::{now_ms, Risk};
use crate::family::Shared;

pub(super) const REFRESH_JOB: &str = "devices.android-status-refresh";
pub(super) const RECHECK_JOB: &str = "devices.android-status-recheck";

/// The markers are written with the keys here, and one Node wrote before it
/// had them is found by reading the keys, so a realm is always covered.
const BACKFILLED: i64 = 1;
/// How many chains are asked about between two looks at who owns the run.
const BATCH: usize = 50;

/// What a run did.
#[derive(Default)]
struct Tally {
    realms: usize,
    checked: usize,
    downgraded: usize,
    unchecked: usize,
    failed: usize,
    skipped: usize,
    holders: usize,
    stopped: bool,
    why: BTreeSet<String>,
}

impl Tally {
    fn summary(&self) -> String {
        let why: Vec<&str> = self.why.iter().map(String::as_str).collect();
        format!(
            "asked about {} stored chain(s) of {} holder(s) in {} realm(s): \
             {} downgraded, {} unchecked, {} failed; {} realm(s) skipped \
             ({}){}",
            self.checked,
            self.holders,
            self.realms,
            self.downgraded,
            self.unchecked,
            self.failed,
            self.skipped,
            if why.is_empty() {
                "none".to_string()
            } else {
                why.join("; ")
            },
            if self.stopped {
                "; stopped, this node no longer owns the run"
            } else {
                ""
            }
        )
    }

    fn to_json(&self) -> Json {
        json!({ "realms": self.realms, "checked": self.checked,
            "downgraded": self.downgraded, "unchecked": self.unchecked,
            "failed": self.failed, "skipped": self.skipped,
            "backfilled": 0, "holders": self.holders, "walked": 0,
            "stopped": self.stopped, "summary": self.summary() })
    }
}

/// A key whose chain is asked about.
enum Held {
    Device {
        device: String,
        key: String,
    },
    Passkey {
        username: String,
        credential: String,
    },
}

fn serials_of(of: &Json) -> Vec<String> {
    let all = of["chainSerials"].as_array().into_iter().flatten();
    all.map(|one| string_or(Some(one), "")).collect()
}

/// One realm's recheck, on a thread that may wait.
struct Recheck<'a> {
    risk: &'a Risk,
    shared: &'a Shared,
    on: &'a Handle,
    android: Android,
    still_owner: Arc<dyn Fn() -> bool + Send + Sync>,
    out: &'a mut Tally,
}

impl Recheck<'_> {
    fn device_keys(&self) -> Vec<(Held, Vec<String>)> {
        let all = self.shared.deps.devices.read(|reader| reader.all());
        let mut out = Vec::new();
        for device in all {
            for key in &device.keys {
                if model::is_android_recheckable(key) {
                    let held = Held::Device {
                        device: device.id.clone(),
                        key: string_or(key.get("id"), ""),
                    };
                    out.push((held, serials_of(&key["attestation"])));
                }
            }
        }
        out
    }

    fn passkeys(&self) -> Vec<(Held, Vec<String>)> {
        let mut out = Vec::new();
        let rows = self.shared.deps.live.committed_rows(&realm::current_id());
        for (_, entry) in rows {
            let stored = entry.attributes.get("stswebauthncredential");
            let of_android: Vec<Json> = stored
                .into_iter()
                .flatten()
                .filter(|key| key.contains("android-key"))
                .filter_map(|key| serde_json::from_str(key).ok())
                .filter(is_android_recheckable)
                .collect();
            let named = entry.attributes.get("uid").and_then(|v| v.first());
            let Some(username) = named.filter(|_| !of_android.is_empty())
            else {
                continue;
            };
            for key in of_android {
                let held = Held::Passkey {
                    username: username.clone(),
                    credential: string_or(key.get("credentialId"), ""),
                };
                let of = &key["attestation"]["androidRevocation"];
                out.push((held, serials_of(of)));
            }
        }
        out
    }

    /// `recheckRealm()`.
    fn run(&mut self, forced: bool) {
        let state = &self.risk.rechecked;
        let covered = state.get("covered").unwrap_or(Json::Null);
        // Read before the keys are: one registered meanwhile leaves another
        // mark, and the next run asks about it.
        let registered = state.get("registered").unwrap_or(Json::Null);
        let mark = string_or(registered.get("mark"), "");
        let cover = |version: &str, mark: &str| {
            state.set(
                "covered",
                json!({ "listVersion": version, "mark": mark,
                    "backfill": BACKFILLED, "at": now_ms() }),
            );
        };
        let list = self.on.block_on(self.risk.datasets.android_status());
        let list = list.unwrap_or_else(|e| {
            tracing::warn!("devices: Google's list was not read: {}", e.why);
            Json::Null
        });
        let version = string_or(list.get("active"), "");
        if version.is_empty() || list["stale"] == json!(true) {
            self.out.skipped += 1;
            self.out.why.insert(if version.is_empty() {
                "no list is active".to_string()
            } else {
                format!("the list {version} is stale")
            });
            cover("", "");
            return;
        }
        if !forced
            && covered["listVersion"] == json!(version)
            && string_or(covered.get("mark"), "") == mark
        {
            self.out.skipped += 1;
            self.out.why.insert(format!(
                "the list {version} and the registrations are as the last \
                 recheck found them"
            ));
            return;
        }
        let mut work = self.device_keys();
        work.extend(self.passkeys());
        let holders: BTreeSet<String> = work
            .iter()
            .map(|(held, _)| match held {
                Held::Device { device, .. } => format!("device {device}"),
                Held::Passkey { username, .. } => format!("person {username}"),
            })
            .collect();
        self.out.holders += holders.len();
        for (at, (held, serials)) in work.into_iter().enumerate() {
            if at % BATCH == 0 && !(self.still_owner)() {
                self.out.stopped = true;
                return;
            }
            self.one(&held, serials);
        }
        cover(&version, &mark);
    }

    /// `recheckOne()`. A list that is gone or stale meanwhile changes
    /// nothing.
    fn one(&mut self, held: &Held, serials: Vec<String>) {
        self.out.checked += 1;
        let verdict = self.on.block_on(self.android.verdict_of(serials));
        match verdict.status {
            AndroidStatus::Good => return,
            AndroidStatus::Unchecked => {
                self.out.unchecked += 1;
                return;
            }
            AndroidStatus::Revoked | AndroidStatus::Suspended => {}
        }
        let said = serde_json::to_value(&verdict).unwrap_or_default();
        let done = match held {
            Held::Device { device, key } => self.downgrade(device, key, &said),
            Held::Passkey {
                username,
                credential,
            } => {
                let credentials = &self.shared.deps.credentials;
                let done = credentials
                    .untrust_key_attestation(username, credential, &said);
                if done {
                    self.tell(username, credential, &verdict);
                }
                done.then_some(true)
            }
        };
        match done {
            Some(true) => self.out.downgraded += 1,
            Some(false) => {}
            None => self.out.failed += 1,
        }
    }

    // Whether it changed anything; none where it could not be written.
    fn downgrade(&self, device: &str, key: &str, said: &Json) -> Option<bool> {
        let devices = &self.shared.deps.devices;
        let done = devices.act(false, |register| {
            register.downgrade_attestation(device, key, said)
        });
        match done {
            Ok(Some(done)) => {
                devices.follow(&done.steps);
                Some(true)
            }
            Ok(None) => Some(false),
            Err(Refused { code, why }) => {
                tracing::warn!("{}devices: {why}", tag(code));
                None
            }
        }
    }

    /// `credentialDowngraded()`.
    fn tell(&self, username: &str, credential: &str, of: &AndroidVerdict) {
        let why = of.describe();
        tracing::warn!(
            "{}webauthn: the attestation of a security key of {username} is \
             no longer trusted: {why}.",
            tag(codes::STS_AUTHN_0297)
        );
        let deps = &self.shared.deps;
        self.risk.audit(json!({
            "category": "authentication",
            "action": "webauthn.attestation-revoked", "actor": "system",
            "target": username, "outcome": "success",
            "errorCode": codes::STS_AUTHN_0297.as_str(),
            "summary": format!(
                "the attestation of a security key of {username} is no \
                 longer trusted: {why}"
            ),
            "detail": { "credentialId": credential, "serial": of.serial,
                "status": of.status, "reason": of.reason,
                "listVersion": of.list_version }
        }));
        let short: String = credential.chars().take(16).collect();
        deps.signals.credential_changed(&json!({
            "username": username, "credentialType": "fido2-roaming",
            "changeType": "update", "initiatingEntity": "system",
            "friendlyName": format!("security key {short}"),
            "via": "the Android attestation status list",
            "reasonAdmin": format!(
                "The attestation of a security key of {username} is no \
                 longer trusted: {why}."
            ),
            "reasonUser": "The attestation of one of your security keys is \
                no longer trusted; the key still signs you in."
        }));
    }
}

/// The later of two marks. Any of them asks for one more recheck, so of two
/// people who register at once neither is refused for the other's.
// Hot path (every registration of a chain): no span.
pub(super) fn later_mark(mine: &Json, theirs: &Json) -> Json {
    let when = |row: &Json| {
        (
            row["at"].as_i64().unwrap_or(0),
            string_or(row.get("mark"), ""),
        )
    };
    if when(mine) >= when(theirs) {
        mine.clone()
    } else {
        theirs.clone()
    }
}

impl Risk {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn audit(&self, event: Json) {
        use sts_risk::ports::DatasetPorts as _;
        self.around.audit(event);
    }

    /// `noteRegistration()`: a chain was registered, so the realm is asked
    /// about again. The mark is part of the registration's own operation,
    /// and is made once more when that is kept: where the two are not
    /// written together, a recheck in between would otherwise cover the
    /// first mark without the key.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_registration(&self, what: &str) {
        tracing::debug!("devices: an Android chain was registered: {what}");
        let mark = |rows: &sts_core::realm_store::RealmMap<Json>| {
            let drawn = sts_crypto::random::random_token(Some(128));
            let mark = sts_crypto::random::or_stop(drawn);
            rows.set("registered", json!({ "mark": mark, "at": now_ms() }));
        };
        mark(&self.rechecked);
        let (rows, one) = (self.rechecked.clone(), realm::current());
        unit::after_commit(move || realm::run_sync(one, || mark(&rows)));
    }

    /// `recheckAll()`: every realm, on the blocking pool.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn recheck_all(
        self: Arc<Self>,
        ctx: RunContext,
    ) -> Result<Json, String> {
        let shared = self.shared().ok_or("the service is not started")?;
        let forced = ctx.trigger == "manual";
        let on = Handle::current();
        let threads = shared.deps.threads.blocking.clone();
        let done = threads.run(move || {
            let mut out = Tally::default();
            for one in self.registry.list() {
                if !(ctx.still_owner)() {
                    out.stopped = true;
                }
                if out.stopped {
                    break;
                }
                out.realms += 1;
                realm::run_sync(one, || {
                    shared.door.refresh();
                    Recheck {
                        risk: &self,
                        shared: &shared,
                        on: &on,
                        android: self.android(),
                        still_owner: ctx.still_owner.clone(),
                        out: &mut out,
                    }
                    .run(forced);
                });
            }
            out
        });
        let out = done.await.map_err(|e| e.to_string())?;
        tracing::info!(
            "devices: the Android attestation recheck {}.",
            out.summary()
        );
        Ok(out.to_json())
    }
}
