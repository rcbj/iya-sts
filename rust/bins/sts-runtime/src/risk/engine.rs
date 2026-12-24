// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The engine's service (`risk/risk_engine.ts`' `deps`, and its `take()`):
//! what it seals and digests with, who holds a device or a session, what
//! the risk-response policy permits, and the reactions themselves.
//!
//! What acts on the directory or the sessions waits for other work, so it
//! is done where a thread may wait ([`tokio::task::block_in_place`]).

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::{self, Realm, RealmRegistry};
use sts_logout::logout::TerminateOptions;
use sts_risk::engine::{Change, Decided, EnginePorts, LiveSession, Risk};
use sts_risk::failures::FailurePorts;
use sts_risk::ports::PortFuture;
use sts_ssf::account_signals::credential_type;
use sts_store::persistence::Persistence;

use crate::account_events::{self, Change as Said};
use crate::family::Shared;
use crate::risk::jobs::OWED_JOB;
use crate::risk::Around;

const ACTOR: &str = "risk scoring";
/// What an address is sealed under, as Node seals it.
const ADDRESS: &str = "risk.address";

/// The service around the engine and the register of refusals.
pub(super) struct Service {
    pub registry: Arc<RealmRegistry>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub persistence: Arc<Persistence>,
    pub mode: Arc<Mode>,
    /// What it acts through, once the families are declared.
    pub shared: OnceLock<Weak<Shared>>,
    pub around: Arc<Around>,
}

impl Service {
    // A hot path (every sign-in): no span.
    pub fn shared(&self) -> Option<Arc<Shared>> {
        self.shared.get()?.upgrade()
    }

    fn acting(&self) -> Result<Arc<Shared>, String> {
        self.shared()
            .ok_or_else(|| "the service is not started, or stopping".into())
    }

    /// The same, with the directory as it is now. A change of risk is
    /// answered after the request that made it, or in a job, so no request
    /// has brought the copy the policies are read from up to date.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn deciding(&self) -> Result<Arc<Shared>, String> {
        let shared = self.acting()?;
        tokio::task::block_in_place(|| shared.door.refresh());
        Ok(shared)
    }

    fn seal(&self, address: &str) -> String {
        let keys = self.persistence.data_keys();
        keys.seal(address, ADDRESS, &realm::current_id())
            .unwrap_or_default()
    }

    // `accountState.endEverything()`: the sessions the person had, and what
    // hangs on them. An empty selection means everything there, so one the
    // person had none in ends nothing.
    fn end_sessions(
        shared: &Shared,
        change: &Change,
        reason: &str,
    ) -> Result<(), String> {
        let before = change.held_before.as_deref();
        if before.is_some_and(<[String]>::is_empty) {
            return Ok(());
        }
        let because = if reason.is_empty() {
            String::new()
        } else {
            format!(" ({reason})")
        };
        let options = TerminateOptions {
            by: format!("the person's risk going to {}{because}", change.level),
            actor: ACTOR.to_string(),
            channel: "internal".to_string(),
            initiating_entity: "policy".to_string(),
            ..Default::default()
        };
        let logout = &shared.deps.logout;
        logout
            .terminate(&change.username, before.unwrap_or_default(), &options)
            .map(|ended| tracing::debug!("risk: ended {ended}"))
    }

    // `accountState.setDisabled()`, for RISC's reason `hijacking`.
    fn disable(
        &self,
        shared: &Shared,
        change: &Change,
        reason: &str,
    ) -> Result<(), String> {
        let name = &change.username;
        let done = account_events::because("hijacking", || {
            shared.deps.credentials.set_account_disabled(name, true)
        });
        if done.value["ok"] != json!(true) {
            let errors = done.value["errors"].as_array();
            let all: Vec<&str> = errors
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .collect();
            return Err(if all.is_empty() {
                "not disabled".to_string()
            } else {
                all.join(" ")
            });
        }
        let score = change.score.map_or("none".to_string(), |score| {
            sts_credentials::js::number_text(score)
        });
        let options = TerminateOptions {
            by: format!(
                "risk scoring disabling the account (its risk went to {} at \
                 a score of {score})",
                change.level
            ),
            actor: ACTOR.to_string(),
            channel: "internal".to_string(),
            initiating_entity: "policy".to_string(),
            ..Default::default()
        };
        let ended = shared.deps.logout.terminate(name, &[], &options);
        let count = ended.as_ref().map_or(0, |done| {
            done["terminated"].as_array().map_or(0, Vec::len)
        });
        EnginePorts::audit(
            self,
            json!({
                "action": "account.disable", "actor": ACTOR,
                "channel": "internal", "protocol": "Directory",
                "target": name,
                "summary": format!("{name}'s account was DISABLED from \
                                    {ACTOR}; {count} live item(s) were ended"),
                "detail": {
                    "username": name, "attribute": "pwdAccountLockedTime",
                    "reason": format!("risk {} ({reason})", change.level),
                    "ended": count.to_string(),
                },
            }),
        );
        ended.map(|_| ())
    }

    fn act(&self, reaction: &str, change: &Change) -> Result<(), String> {
        let shared = self.acting()?;
        let reason = change.signals.join(", ");
        match reaction {
            "risk-announce" => {
                shared.deps.signals.say(Said::Risk(json!({
                    "username": change.username, "sub": change.subject,
                    "previous": change.previous, "current": change.level,
                    "reason": reason,
                })));
                Ok(())
            }
            "risk-end-sessions" => {
                Service::end_sessions(&shared, change, &reason)
            }
            "risk-credential-compromise" => {
                let key = change
                    .signals
                    .iter()
                    .any(|one| one == "authenticator-compromised");
                let (kind, what, user) = if key {
                    (
                        credential_type::SECURITY_KEY,
                        "security key",
                        "The model of security key you signed in with is \
                         reported compromised. Replace it.",
                    )
                } else {
                    (
                        "password",
                        "password",
                        "Your password may be known to somebody else. \
                         Change it.",
                    )
                };
                shared.deps.signals.say(Said::Compromised(json!({
                    "username": change.username, "credentialType": kind,
                    "initiatingEntity": "system",
                    "reasonAdmin": format!(
                        "{}'s risk went to {} on evidence about their {what} \
                         ({reason}).", change.username, change.level),
                    "reasonUser": user,
                })));
                Ok(())
            }
            "risk-disable" => self.disable(&shared, change, &reason),
            // A reaction with nothing behind it was not taken.
            other => Err(format!("there is no reaction \"{other}\"")),
        }
    }
}

impl EnginePorts for Service {
    fn now_ms(&self) -> i64 {
        super::now_ms()
    }

    fn sealed(&self) -> bool {
        self.persistence.data_keys().sealed()
    }

    fn keyed_digest(&self, label: &str, text: &str) -> Option<String> {
        self.persistence.data_keys().keyed_digest(label, text)
    }

    fn seal_address(&self, address: &str) -> String {
        self.seal(address)
    }

    fn observes_risk_only(&self) -> bool {
        self.mode.observes_risk_only()
    }

    fn is_internal(&self, address: &str) -> bool {
        let read = address.parse();
        read.is_ok_and(sts_trust::outbound::hosts::is_internal)
    }

    fn holds_device(&self, username: &str) -> bool {
        self.shared().is_some_and(|shared| {
            shared.deps.devices.read(|all| all.holds_any(username))
        })
    }

    fn set_device_level(
        &self,
        id: &str,
        level: &str,
        reason: &str,
    ) -> Result<(), String> {
        let shared = self.acting()?;
        let devices = &shared.deps.devices;
        tokio::task::block_in_place(|| {
            let done = devices.act(false, |register| {
                let by = sts_devices::register::By::default();
                register.set_risk_level(id, level, reason, "risk", ACTOR, &by)
            });
            let done = done.map_err(|no| no.why)?;
            devices.follow(&done.steps);
            Ok(())
        })
    }

    fn held_by(&self, username: &str) -> Option<Vec<String>> {
        let shared = self.shared()?;
        let held = shared.deps.logout.held_ids(username);
        held.inspect_err(|e| {
            tracing::debug!("risk: what {username} holds is not known: {e}");
        })
        .ok()
    }

    // A row that does not say when it began is one the person held.
    fn held_before(
        &self,
        username: &str,
        at: i64,
    ) -> Result<Vec<String>, String> {
        let shared = self.acting()?;
        shared.deps.logout.held_ids_before(username, at as f64)
    }

    // A decision nobody could make permits nothing, and is not the answer
    // that nothing is permitted.
    fn decide(&self, change: &Change) -> Result<Decided, String> {
        let asked = json!({
            "username": change.username, "level": change.level,
            "previousLevel": change.previous, "signals": change.signals,
            "score": change.score,
        });
        let shared = self.deciding()?;
        let found = shared.access.on_risk(&asked);
        let found = found.map_err(|fault| fault.to_string())?;
        Ok(Decided {
            reactions: found
                .reactions
                .iter()
                .map(|one| (*one).to_string())
                .collect(),
            policy: found.policy,
            undecided: found.undecided,
        })
    }

    fn stays_owed(&self) {
        self.around.ask_for(OWED_JOB, "a reaction that is owed");
    }

    fn realm(&self, id: &str) -> Option<Arc<Realm>> {
        self.registry.get(id)
    }

    fn take<'a>(
        &'a self,
        reaction: &'a str,
        change: &'a Change,
    ) -> PortFuture<'a, Result<(), String>> {
        Box::pin(async move {
            tokio::task::block_in_place(|| self.act(reaction, change))
        })
    }

    fn audit(&self, event: Json) {
        if self.audit.audit(&event).is_none() {
            tracing::debug!("risk: an audit row was not kept");
        }
    }

    fn live_sessions(&self) -> Vec<LiveSession> {
        let Some(shared) = self.shared() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for one in self.registry.list() {
            let held = realm::run_sync(one.clone(), || {
                shared.deps.sessions.sessions_for_risk()
            });
            out.extend(held.into_iter().map(|(id, session)| LiveSession {
                realm: one.clone(),
                id,
                session,
            }));
        }
        out
    }

    fn adopt(&self, session: &str, risk: &Risk) -> bool {
        self.shared().is_some_and(|shared| {
            shared.deps.sessions.adopt_risk(session, &risk.to_json())
        })
    }
}

impl FailurePorts for Service {
    fn now_ms(&self) -> i64 {
        super::now_ms()
    }
    fn sealed(&self) -> bool {
        self.persistence.data_keys().sealed()
    }
    fn keyed_digest(&self, label: &str, text: &str) -> Option<String> {
        self.persistence.data_keys().keyed_digest(label, text)
    }
    fn seal_address(&self, address: &str) -> String {
        self.seal(address)
    }
    fn subject_of(&self, name: &str) -> String {
        use sts_authn::ports::People;
        let shared = self.shared();
        shared.map_or(String::new(), |s| s.deps.people.subject_for_name(name))
    }
    fn name_of(&self, subject: &str) -> String {
        use sts_authn::ports::People;
        let shared = self.shared();
        shared
            .map_or(String::new(), |s| s.deps.people.name_for_subject(subject))
    }
}
