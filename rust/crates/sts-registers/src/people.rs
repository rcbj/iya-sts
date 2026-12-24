// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PEOPLE AND GROUPS: the account state (`common/account_state.ts`, rule
//! 3at), and the `/admin-api/users` and `/admin-api/groups` acts that make
//! a person, switch an account and write a group
//! (`admin-core/admin_actions.ts`'s `usersAction()` and `groupsAction()`).
//!
//! **A DISABLED ACCOUNT HAS ONE PLACE** (3at): `pwdAccountLockedTime` on
//! the person's entry, written through [`Credentials`] by the console, the
//! API and SCIM alike, and a disable ENDS everything the person holds
//! through the same global sign-out ([`Logout`]). Enabling brings nothing
//! back.
//!
//! **A PERSON IS AN ENTRY** (`users/create`): the directory's writer makes
//! it, with the attributes the caller typed and — unless `invent` is off —
//! the invented person behind the name; then the credential the caller
//! chose. A person whose credential failed still EXISTS, and the answer
//! says so rather than refusing. The password's rules are the password
//! policy's (the policy slice), behind [`Credentials`].
//!
//! **A GROUP GRANTS NOTHING BY BEING A GROUP** (`common/CLAUDE.md` 3d-ii):
//! the answer to every group create says so. The group acts are the
//! directory's writer's; this layer only reads the body and keeps the
//! writer's code. `add-member` here is idempotent (`changed: false`) where
//! a role's is not.

use std::sync::Arc;

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};

use crate::js;
use crate::outcome::Outcome;
use crate::port::*;

#[path = "people_editor.rs"]
pub mod editor;
#[path = "people_factors.rs"]
pub mod factors;
#[path = "people_resets.rs"]
mod resets;
#[path = "people_second_factors.rs"]
mod second_factors;
#[path = "people_service.rs"]
mod service;

/// `USERS_ACTIONS`, in Node's order.
pub const USERS_ACTIONS: [&str; 62] = [
    "create",
    "set-password",
    "issue-activation",
    "clear-totp",
    "clear-key",
    "clear-backup-codes",
    "clear-hotp",
    "clear-yubi",
    "rename-key",
    "import-u2f-key",
    "clear-email-factor",
    "set-mail",
    "set-pseudonyms",
    "set-localized-claims",
    "set-aud-sub",
    "reset-password",
    "issue-password-reset",
    "disable-primary-keys",
    "disable-mfa",
    "require-mfa",
    "stop-requiring-mfa",
    "disable",
    "enable",
    "delete",
    "federation-link",
    "federation-unlink",
    "create-app-password",
    "revoke-app-password",
    "set-not-delegated",
    "set-may-act",
    "set-delegation-semantics",
    "record-verification",
    "remove-verification",
    "enrol-self-issued-subject",
    "remove-self-issued-subject",
    "set-preferred-self-issued-subject",
    "deactivate-published-did",
    "remove-device",
    "answer-ciba-request",
    "set-attribute",
    "add-attribute",
    "remove-attribute",
    "update-fields",
    "set-service-account",
    "rotate-password",
    "add-service-account-owner",
    "remove-service-account-owner",
    "set-service-account-destination",
    "begin-passkey-upgrade",
    "prove-passkey-upgrade",
    "finish-passkey-upgrade",
    "cancel-passkey-upgrade",
    "begin-passkey-enrolment",
    "finish-passkey-enrolment",
    "add-certificate",
    "remove-certificate",
    "issue-signing-certificate",
    "revoke-signing-certificate",
    "issue-tls-client-certificate",
    "revoke-tls-client-certificate",
    "export-ldif",
    "import-ldif",
];

/// `DEFAULT_CREDENTIAL`.
pub const DEFAULT_CREDENTIAL: &str = "generate";

/// `USER_FIELD_PREFIX`.
pub const USER_FIELD_PREFIX: &str = "field.";

fn refused(code: ErrorCode, errors: Vec<String>) -> Outcome {
    Outcome::marked(code, json!({"ok": false, "errors": errors}))
}

/// `refusedBy(code, result)`: the owner's code wins.
fn refused_by(code: ErrorCode, result: Marked) -> Outcome {
    Outcome {
        code: Some(result.code.unwrap_or(code)),
        answer: result.value,
    }
}

/// `encodeURIComponent(text)`.
#[tracing::instrument(level = "debug")]
pub fn encode_uri_component(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `AdminActions.truthy(value)`: `true`, or `true`/`yes`/`on`/`1` as text.
#[tracing::instrument(level = "debug", skip_all)]
pub fn form_truthy(value: Option<&Value>) -> bool {
    if value == Some(&Value::Bool(true)) {
        return true;
    }
    let text = js::lower(js::trim(&js::unless_null(value)));
    matches!(text.as_str(), "true" | "yes" | "on" | "1")
}

/// `userFieldsFrom(body)`: `attributes`, then each `field.<name>` (and
/// `field.<name>.<n>` for a value of a multi-valued attribute).
#[tracing::instrument(level = "debug", skip_all)]
pub fn user_fields_from(body: &Value) -> Map<String, Value> {
    let mut fields = Map::new();
    if let Some(given) = body.get("attributes").and_then(Value::as_object) {
        for (k, v) in given {
            fields.insert(k.clone(), v.clone());
        }
    }
    let Some(map) = body.as_object() else {
        return fields;
    };
    for (key, raw) in map {
        let Some(name) = key.strip_prefix(USER_FIELD_PREFIX) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let value = js::trim(&js::string(raw)).to_string();
        let boxed = name.rsplit_once('.').filter(|(head, n)| {
            !head.is_empty()
                && !n.is_empty()
                && n.chars().all(|c| c.is_ascii_digit())
        });
        if let Some((head, _)) = boxed {
            if !value.is_empty() {
                let mut held = match fields.get(head) {
                    Some(Value::Array(list)) => list.clone(),
                    None => Vec::new(),
                    Some(other) => vec![other.clone()],
                };
                held.push(json!(value));
                fields.insert(head.to_string(), Value::Array(held));
            }
            continue;
        }
        if !value.is_empty() {
            fields.insert(name.to_string(), json!(value));
        }
    }
    fields
}

/// The account state.
pub struct AccountState {
    credentials: Arc<dyn Credentials>,
    keys: Arc<dyn IdentityKeys>,
    logout: Option<Arc<dyn Logout>>,
    effects: Arc<dyn AccountEffects>,
    audit: Arc<dyn Audit>,
}

/// The options of a disable or enable (`setDisabled()`'s `opts`).
#[derive(Debug, Clone, Default)]
pub struct AccountChange {
    pub actor: String,
    /// `api` from `/admin-api`, else the console.
    pub via: String,
    pub reason: String,
    pub risc_reason: String,
    /// A door that is not an administrator (risk scoring, a policy).
    pub door: String,
    pub by: String,
    pub initiating_entity: String,
}

impl AccountChange {
    /// From Node's `opts` object.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_json(o: &Value) -> AccountChange {
        let f = |k: &str| js::or_empty(o.get(k));
        AccountChange {
            actor: f("actor"),
            via: f("via"),
            reason: f("reason"),
            risc_reason: f("riscReason"),
            door: f("door"),
            by: f("by"),
            initiating_entity: f("initiatingEntity"),
        }
    }
}

impl AccountState {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        credentials: Arc<dyn Credentials>,
        keys: Arc<dyn IdentityKeys>,
        logout: Option<Arc<dyn Logout>>,
        effects: Arc<dyn AccountEffects>,
        audit: Arc<dyn Audit>,
    ) -> AccountState {
        AccountState {
            credentials,
            keys,
            logout,
            effects,
            audit,
        }
    }

    fn key_of(&self, who: &str) -> String {
        let text = js::trim(who);
        if text.is_empty() {
            return String::new();
        }
        match self.keys.identity_key_of(text) {
            k if k.is_empty() => text.to_string(),
            k => k,
        }
    }

    /// `disabledState(who)`: a person is asked for by the name given and by
    /// the key they are filed under.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn disabled_state(&self, who: &str) -> AccountLock {
        let raw = js::trim(who);
        if raw.is_empty() || raw == "anonymous" {
            return AccountLock::Enabled;
        }
        let state = self.credentials.account_disabled_state(raw);
        let key = self.key_of(raw);
        if state == AccountLock::Disabled || key == raw {
            return state;
        }
        match self.credentials.account_disabled_state(&key) {
            AccountLock::Enabled => state,
            keyed => keyed,
        }
    }

    /// `isDisabled(who)`: a directory that could not be read answers
    /// disabled (#2865), because every caller asks this to refuse. A caller
    /// that acts on a disabled account asks [`AccountState::disabled_state`].
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn is_disabled(&self, who: &str) -> bool {
        self.disabled_state(who).refuses()
    }

    /// The sessions a removed factor signed in, ended.
    fn end_factor_sessions(
        &self,
        who: &str,
        factor: &Value,
        o: &Value,
    ) -> Value {
        let Some(logout) = self.logout.as_ref() else {
            tracing::warn!(
                "{}admin: a factor of \"{who}\" was removed, and no sign-out \
                 module is loaded in this process, so no session it signed \
                 in was ended.",
                sts_core::log::tag(codes::STS_ADMIN_0870)
            );
            return json!({"ok": false, "sessionsEnded": 0, "failed": 0});
        };
        logout.end_factor_sessions(who, factor, o)
    }

    /// `endEverything(who, opts)` and `signOutEverywhere()`: the global
    /// sign-out.
    fn end_everything(&self, who: &str, o: &Value) -> Value {
        let Some(logout) = self.logout.as_ref() else {
            return json!({"ended": false, "terminated": 0, "backchannel": [],
                "message": "No sign-out module is loaded in this process, \
                    so nothing the person held was ended here."});
        };
        let get = |k: &str, d: &str| match js::or_empty(o.get(k)) {
            v if v.is_empty() => d.to_string(),
            v => v,
        };
        let mut options = json!({
            "actor": get("actor", ""),
            "channel": get("channel", "internal"),
            "by": get("by", "an administrator disabling the account"),
            "initiatingEntity": get("initiatingEntity", "admin"),
        });
        // A sign-out sends its OpenID Provider Command unless the caller
        // says otherwise: only a disable does, which sends its own.
        if let Some(sent) = o.get("providerCommand") {
            options["providerCommand"] = sent.clone();
        }
        let result = logout.terminate(&self.key_of(who), &json!([]), &options);
        let count = |k: &str| {
            result.get(k).and_then(Value::as_array).map_or(0, Vec::len)
        };
        json!({
            "ended": true,
            "terminated": count("terminated"),
            "skipped": count("skipped"),
            "notifications": count("notifications"),
            "backchannel": result.get("backchannel").cloned()
                .filter(|b| !b.is_null()).unwrap_or(json!([])),
            "message": js::or_empty(result.get("message")),
        })
    }

    /// `setDisabled(who, disabled, opts)`.
    #[tracing::instrument(level = "debug", skip(self, o))]
    pub fn set_disabled(
        &self,
        who: &str,
        disabled: bool,
        o: &AccountChange,
    ) -> Outcome {
        let name = js::trim(who).to_string();
        if name.is_empty() {
            return refused(
                codes::STS_ADMIN_0792,
                vec![format!(
                    "Name the person to {}.",
                    if disabled { "disable" } else { "enable" }
                )],
            );
        }
        if name == "anonymous" {
            return refused(
                codes::STS_ADMIN_0792,
                vec!["The anonymous principal is not an account and cannot \
                      be disabled; turn authn.unauthenticatedSessions off \
                      instead."
                    .to_string()],
            );
        }
        // "Could not tell" is not "already so": the write is attempted and
        // says whether it took.
        let was = match self.disabled_state(&name) {
            AccountLock::Unknown => !disabled,
            state => state == AccountLock::Disabled,
        };
        let door = if !o.door.is_empty() {
            o.door.clone()
        } else if o.via == "api" {
            "/admin-api/users".to_string()
        } else {
            "the admin console".to_string()
        };
        if was == disabled {
            return Outcome::ok(json!({
                "ok": true, "username": name, "disabled": disabled,
                "changed": false,
                "message": format!("{name} is already {}; nothing was \
                    changed.", if disabled { "disabled" } else { "enabled" }),
            }));
        }
        let written = self.credentials.set_account_disabled(
            &name,
            disabled,
            &json!({"riscReason": o.risc_reason}),
        );
        if !written.value.get("ok").is_some_and(js::truthy) {
            return Outcome {
                answer: written.value,
                code: written.code,
            };
        }
        if disabled {
            self.effects.note_revoking_write("an account disabled");
        }
        let ended = if disabled {
            let by = if !o.by.is_empty() {
                o.by.clone()
            } else if !o.door.is_empty() {
                format!("{door} disabling the account")
            } else {
                format!("an administrator disabling the account ({door})")
            };
            let initiating = if !o.initiating_entity.is_empty() {
                o.initiating_entity.clone()
            } else if !o.door.is_empty() {
                "policy".to_string()
            } else {
                "admin".to_string()
            };
            Some(self.end_everything(
                &name,
                &json!({
                    "actor": o.actor,
                    "channel": if o.via.is_empty() { "http" } else { &o.via },
                    "initiatingEntity": initiating, "by": by,
                    // The disable's own `suspend` says it.
                    "providerCommand": false,
                }),
            ))
        } else {
            None
        };
        let terminated = ended
            .as_ref()
            .map(|e| js::string(&e["terminated"]))
            .unwrap_or_default();
        let back_count = ended
            .as_ref()
            .and_then(|e| e["backchannel"].as_array().map(Vec::len))
            .unwrap_or(0);
        self.audit.audit(&json!({
            "action": if disabled { "account.disable" } else {
                "account.enable" },
            "actor": o.actor,
            "channel": if o.via == "api" { "api" } else { "http" },
            "protocol": "Directory",
            "target": name,
            "summary": format!("{name}'s account was {} from {door}{}",
                if disabled { "DISABLED" } else { "enabled" },
                match &ended {
                    Some(_) => format!("; {terminated} live item(s) were \
                        ended"),
                    None => String::new(),
                }),
            "detail": {
                "username": name,
                "attribute": "pwdAccountLockedTime",
                "reason": o.reason,
                "ended": terminated,
                "backchannel": if ended.is_some() {
                    back_count.to_string()
                } else {
                    String::new()
                },
            },
        }));
        tracing::info!(
            "account state: {name} was {} from {door}.",
            if disabled { "DISABLED" } else { "enabled" }
        );
        if disabled {
            self.effects.mail_account_disabled(
                &name,
                &o.reason,
                !o.door.is_empty(),
            );
        }
        let message = if disabled {
            let e = ended.clone().unwrap_or(Value::Null);
            let said = if e.get("ended").is_some_and(js::truthy) {
                format!(
                    "{terminated} live item(s) they held were ended{}. \
                     Front-channel notifications need the person's own \
                     browser and are not sent from here.",
                    if back_count > 0 {
                        format!(
                            ", with {back_count} back-channel Logout \
                                 Token(s) queued"
                        )
                    } else {
                        String::new()
                    }
                )
            } else {
                format!(
                    "nothing they held could be ended here: {}",
                    js::or_empty(e.get("message"))
                )
            };
            format!(
                "{name} is disabled: every door refuses them from now on, \
                 and {said} RISC receivers are told account-disabled."
            )
        } else {
            format!(
                "{name} is enabled again. Nothing they held before the \
                 disable comes back; they sign in afresh. RISC receivers are \
                 told account-enabled."
            )
        };
        Outcome::ok(json!({
            "ok": true, "username": name, "disabled": disabled,
            "changed": true, "ended": ended, "message": message,
        }))
    }
}

/// The ports `usersAction()` and `groupsAction()` reach.
pub struct PeopleDeps {
    pub people: Option<Arc<dyn PersonWriter>>,
    pub groups: Option<Arc<dyn GroupWriter>>,
    pub credentials: Arc<dyn Credentials>,
    pub service_accounts: Arc<dyn ServiceAccounts>,
    pub signals: Arc<dyn AccountSignals>,
    pub mailer: Arc<dyn LinkMailer>,
    pub editing: Arc<dyn editor::PersonEditing>,
    pub mode: Arc<dyn Mode>,
    pub audit: Arc<dyn Audit>,
}

/// The users and groups acts.
pub struct People {
    deps: PeopleDeps,
    accounts: Arc<AccountState>,
}

impl People {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(deps: PeopleDeps, accounts: Arc<AccountState>) -> People {
        People { deps, accounts }
    }

    /// The lock of an account, for a door that is no administrator's.
    // A hot path: a borrow; no span.
    pub fn accounts(&self) -> &AccountState {
        &self.accounts
    }

    /// `usersAction(body, context)` for the actions this crate ports:
    /// `create`, `disable`, `enable`, and the refusal of an unknown one.
    /// `None` for an action Node has that is not ported here.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn users(
        &self,
        body: &Value,
        via: &str,
        actor: &str,
    ) -> Option<Outcome> {
        let action = js::or_empty(body.get("action"));
        let done = self
            .factor_act(&action, body, via, actor)
            .or_else(|| self.second_factor_act(&action, body, via, actor))
            .or_else(|| self.service_account_act(&action, body, via, actor))
            .or_else(|| self.attribute_act(&action, body, via, actor));
        if done.is_some() {
            return done;
        }
        match action.as_str() {
            "create" => Some(self.create_user(body, via, actor)),
            "disable" | "enable" => {
                Some(self.switch(body, action == "disable", via, actor))
            }
            "set-pseudonyms" => Some(self.set_pseudonyms(body, via, actor)),
            "set-password" => Some(self.set_password(body, via, actor)),
            "reset-password" => Some(self.reset(body, false, via, actor)),
            "issue-password-reset" => Some(self.reset(body, true, via, actor)),
            "issue-activation" => Some(self.issue_activation(body, actor)),
            known if USERS_ACTIONS.contains(&known) => None,
            _ => Some(refused(
                codes::STS_ADMIN_0500,
                vec![format!(
                    "Unknown action \"{action}\". The {} are: {}.",
                    js::number_word(USERS_ACTIONS.len()),
                    USERS_ACTIONS.join(", ")
                )],
            )),
        }
    }

    // `setPasswordAction()`. NO PASSWORD AND NO HASH in the audit row or the
    // log, and only a GENERATED one in the answer: the caller holds the one
    // it typed.
    fn set_password(&self, body: &Value, via: &str, actor: &str) -> Outcome {
        let d = &self.deps;
        let who = js::trim(&match js::or_empty(body.get("user")) {
            u if u.is_empty() => js::or_empty(body.get("username")),
            u => u,
        })
        .to_string();
        if who.is_empty() {
            return refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person whose password to set.".to_string()],
            );
        }
        let wanted = js::or_empty(body.get("password"));
        let generate = form_truthy(body.get("generate"));
        if wanted.is_empty() && !generate {
            return refused(
                codes::STS_ADMIN_0523,
                vec!["Send `password` with the password to set, or \
                      `generate` to have one made up and returned once."
                    .to_string()],
            );
        }
        // Checked where one was sent, and not required.
        if !generate
            && body
                .get("passwordConfirm")
                .is_some_and(|c| js::string(c) != wanted)
        {
            return refused(
                codes::STS_ADMIN_0524,
                vec!["The two passwords do not match. Nothing was changed."
                    .to_string()],
            );
        }
        let password = if generate {
            match d.credentials.generate_password(&who) {
                Ok(made) => made,
                Err(why) => return refused(codes::STS_ADMIN_0525, vec![why]),
            }
        } else {
            wanted
        };
        let set = d.credentials.set_password(
            &who,
            &password,
            &json!({"generated": generate}),
        );
        // The credential store's own code wins (`refusedBy()`).
        if !set.value.get("ok").is_some_and(js::truthy) {
            return Outcome {
                code: Some(set.code.unwrap_or(codes::STS_ADMIN_0525)),
                answer: set.value,
            };
        }
        // The administrator knows a typed one as well as a generated one
        // (`typedPasswordIsTemporary()`), so it is changed at first use
        // where a password is checked; a service account chooses nothing.
        let temporary = generate
            || (d.mode.verifies_credentials()
                && !d.service_accounts.is_service_account_name(&who));
        if temporary {
            d.credentials.set_password_reset_required(&who, true);
        }
        d.credentials.note_recovery(&who, "admin-password");
        d.signals.credential_changed(&json!({
            "username": who, "credentialType": "password",
            "changeType": "update", "via": via,
            "reasonAdmin":
                format!("An administrator set the password of {who}."),
            "reasonUser": "Your password was changed by an administrator.",
        }));
        d.audit.record(&json!({
            "category": "authentication", "action": "password.set",
            "actor": actor, "target": who, "outcome": "success",
            "summary":
                format!("a password was set for {who} by an administrator"),
            "detail": {"generated": generate, "mustChange": temporary},
        }));
        let mut answer = json!({"ok": true, "username": who,
            "generated": generate});
        if generate {
            answer["password"] = json!(password);
        }
        answer["message"] = json!(if generate {
            format!(
                "A password for {who} has been generated and set. IT IS \
                 SHOWN ONCE — this service stores a scrypt hash and cannot \
                 produce it again, only replace it. It must be changed at \
                 the next sign-in."
            )
        } else {
            format!(
                "The password for {who} is set. It is stored as a hash and \
                 cannot be shown again.{}",
                if temporary {
                    " It is a temporary password: they must choose their \
                     own at their next sign-in."
                } else {
                    ""
                }
            )
        });
        Outcome { answer, code: None }
    }

    fn switch(
        &self,
        body: &Value,
        disable: bool,
        via: &str,
        actor: &str,
    ) -> Outcome {
        let who = js::trim(&match js::or_empty(body.get("user")) {
            u if u.is_empty() => js::or_empty(body.get("username")),
            u => u,
        })
        .to_string();
        if who.is_empty() {
            return refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person in `user`.".to_string()],
            );
        }
        let risc = js::unless_null(body.get("riscReason"));
        if !risc.is_empty() && risc != "hijacking" && risc != "bulk-account" {
            return refused(
                codes::STS_ADMIN_0794,
                vec![format!(
                    "\"{risc}\" is not a reason RISC account-disabled \
                     carries; it is hijacking or bulk-account (RISC 1.0 \
                     section 2.2), or none."
                )],
            );
        }
        let answer = self.accounts.set_disabled(
            &who,
            disable,
            &AccountChange {
                actor: actor.to_string(),
                via: via.to_string(),
                reason: js::or_empty(body.get("reason")),
                risc_reason: risc,
                ..AccountChange::default()
            },
        );
        if !answer.is_ok() {
            let errors = answer
                .answer
                .get("errors")
                .filter(|e| js::truthy(e))
                .cloned()
                .unwrap_or_else(|| {
                    json!([format!(
                        "The account could not be {}d.",
                        if disable { "disable" } else { "enable" }
                    )])
                });
            return Outcome::marked(
                answer.code.unwrap_or(codes::STS_ADMIN_0793),
                json!({"ok": false, "errors": errors}),
            );
        }
        let a = &answer.answer;
        Outcome::ok(json!({
            "ok": true, "username": who, "disabled": a["disabled"],
            "changed": a["changed"],
            "ended": a.get("ended").cloned().unwrap_or(Value::Null),
            "message": a["message"],
        }))
    }

    /// `usersAction()`'s `set-pseudonyms`: the person and EXACTLY ONE of
    /// `add`, `remove` or `cancelPending`, written by the directory
    /// (`writePseudonyms()`, `source: admin`, so an address is live at
    /// once). Audited either way.
    ///
    /// A refusal from the directory is answered as Node answers it, in ONE
    /// sentence whatever the directory's reason — no person, a shape the
    /// rules refuse, a name another person answers to — and STS-ADMIN-0909:
    /// the writer's own code and sentence are not carried (a Node defect,
    /// ported as it is).
    fn set_pseudonyms(&self, body: &Value, via: &str, actor: &str) -> Outcome {
        let who = js::trim(&match js::or_empty(body.get("user")) {
            u if u.is_empty() => js::or_empty(body.get("username")),
            u => u,
        })
        .to_string();
        let has = |k: &str| body.get(k).is_some();
        let (has_add, has_remove, has_cancel) =
            (has("add"), has("remove"), has("cancelPending"));
        let picked = [has_add, has_remove, has_cancel]
            .iter()
            .filter(|b| **b)
            .count();
        let text = |k: &str| match body.get(k) {
            None | Some(Value::Null) => String::new(),
            Some(v) => js::trim(&js::string(v)).to_string(),
        };
        let add = text("add");
        let remove = text("remove");
        let cancel = text("cancelPending").to_lowercase();
        let cancel_yes = ["true", "on", "1", "yes"].contains(&cancel.as_str());
        if who.is_empty()
            || picked != 1
            || (has_add && add.is_empty())
            || (has_remove && remove.is_empty())
            || (has_cancel && !cancel_yes)
        {
            return refused(
                codes::STS_ADMIN_0908,
                vec!["Name the person and exactly one of add, remove or \
                      cancelPending."
                    .to_string()],
            );
        }
        let (op, value) = if has_add {
            ("add", add)
        } else if has_remove {
            ("remove", remove)
        } else {
            ("cancel", String::new())
        };
        let written = match self.deps.people.as_ref() {
            Some(writer) => writer.write_pseudonyms(&who, op, &value, "admin"),
            None => Value::Null,
        };
        let ok = written.get("ok") == Some(&Value::Bool(true));
        let names = if ok {
            written.get("pseudonyms").cloned().unwrap_or(json!([]))
        } else {
            json!([])
        };
        let email = !value.is_empty()
            && self
                .deps
                .people
                .as_ref()
                .is_some_and(|w| w.is_email(&value));
        self.deps.audit.record(&json!({
            "category": "admin", "action": "admin.pseudonym.set",
            "actor": actor, "target": who,
            "outcome": if ok { "success" } else { "failure" },
            "summary": format!("{} the sign-in names of {who}",
                if ok { "changed" } else { "could not change" }),
            "detail": { "username": who, "via": via, "op": op,
                        "length": names.as_array().map_or(0, Vec::len),
                        "email": email },
        }));
        if !ok {
            return refused(
                codes::STS_ADMIN_0909,
                vec![format!(
                    "There is no person called \"{who}\" in this realm, or \
                     the directory would not write the name."
                )],
            );
        }
        // `written.pending === true ? null : (written.pending || null)`.
        let pending = match written.get("pending") {
            Some(Value::Bool(true)) | None | Some(Value::Null) => Value::Null,
            Some(v) if !js::truthy(v) => Value::Null,
            Some(v) => v.clone(),
        };
        Outcome::ok(json!({
            "ok": true, "pseudonyms": names, "pending": pending,
            "message": format!("The sign-in names of {who} were changed."),
        }))
    }

    fn create_user(&self, body: &Value, via: &str, actor: &str) -> Outcome {
        let d = &self.deps;
        let Some(writer) = d.people.as_ref() else {
            return refused(
                codes::STS_ADMIN_0501,
                vec!["No LDAP directory is loaded in this process, so there \
                      is nowhere to put a person. The rest of this page is \
                      unaffected — it reports what this service has seen, \
                      which does not come from the directory."
                    .to_string()],
            );
        };
        let username = js::trim(&match js::or_empty(body.get("username")) {
            u if u.is_empty() => js::or_empty(body.get("user")),
            u => u,
        })
        .to_string();
        let typed = user_fields_from(body);
        let invent = match body.get("invent") {
            None => true,
            v => form_truthy(v),
        };
        let as_service = form_truthy(body.get("serviceAccount"));
        let reference = match typed.get("stsServiceAccountPolicy") {
            Some(Value::Array(list)) => list.first().cloned(),
            other => other.cloned(),
        };
        let reference_text =
            reference.as_ref().map(js::string).unwrap_or_default();
        if let Some(refusal) = d.service_accounts.write_refusal(&json!({
            "stsServiceAccount": if as_service { "TRUE" } else { "" },
            "stsServiceAccountPolicy": reference_text,
        })) {
            return Outcome::marked(
                refusal.code,
                json!({"ok": false, "errors": [refusal.message]}),
            );
        }
        if as_service {
            let mut asked = body.clone();
            if let Some(map) = asked.as_object_mut() {
                map.insert("policy".into(), json!(reference_text));
            }
            let pre = d.service_accounts.check(&asked, "");
            if pre.value.get("ok") != Some(&Value::Bool(true)) {
                return refused_by(codes::STS_SVCACCT_0027, pre);
            }
        }
        let note = js::trim(&js::or_empty(body.get("note"))).to_string();
        let result = writer.create_user(
            &username,
            &json!({
                "origin": "console",
                "note": if note.is_empty() {
                    "created by hand on the admin console rather than by \
                     authenticating".to_string()
                } else {
                    note
                },
                "channel": "console",
                "attributes": Value::Object(typed),
                "invent": invent,
                "requiredExempt": if as_service { "service account" } else {
                    "" },
            }),
        );
        if !result.value.get("ok").is_some_and(js::truthy) {
            return refused_by(codes::STS_ADMIN_0526, result);
        }
        let r = &result.value;
        let user = js::unless_null(r.get("username"));
        let dn = js::unless_null(r.get("dn"));
        let credential = match js::trim(&js::or_empty(body.get("credential"))) {
            "" => DEFAULT_CREDENTIAL.to_string(),
            c => c.to_string(),
        };
        let typed_names = r
            .get("typed")
            .filter(|t| js::truthy(t))
            .cloned()
            .unwrap_or(json!([]));
        let invented = r.get("invented").is_some_and(js::truthy);
        let mut answer = Map::new();
        answer.insert("ok".into(), json!(true));
        answer.insert("dn".into(), json!(dn));
        answer.insert("username".into(), json!(user));
        if let Some(entry) = r.get("entry").filter(|e| !e.is_null()) {
            answer.insert("entry".into(), entry.clone());
        }
        answer.insert("typed".into(), typed_names.clone());
        answer.insert("invented".into(), json!(invented));
        answer.insert("credential".into(), json!(credential));
        let mut said = String::new();
        let mut error = String::new();
        if as_service {
            let mut change = json!({"serviceAccount": true});
            if let Some(map) = change.as_object_mut() {
                for k in ["owners", "destination", "secretName"] {
                    if let Some(v) = body.get(k) {
                        map.insert(k.into(), v.clone());
                    }
                }
            }
            let flagged = d.service_accounts.set(&user, &change);
            let ok = flagged.get("ok").is_some_and(js::truthy);
            answer.insert("serviceAccount".into(), json!(ok));
            if !ok {
                let errors: Vec<String> = flagged
                    .get("errors")
                    .and_then(Value::as_array)
                    .map(|e| e.iter().map(js::string).collect())
                    .unwrap_or_default();
                answer.insert(
                    "serviceAccountError".into(),
                    json!(errors.join(" ")),
                );
            } else {
                let owners: Vec<Value> = flagged
                    .get("account")
                    .and_then(|a| a.get("owners"))
                    .and_then(Value::as_array)
                    .map(|l| l.iter().map(|o| o["dn"].clone()).collect())
                    .unwrap_or_default();
                d.audit.record(&json!({
                    "category": "admin",
                    "action": "admin.service-account.set",
                    "actor": actor, "target": user, "outcome": "success",
                    "summary": format!("{user} was created as a service \
                        account"),
                    "detail": {"owners": owners,
                        "destination": js::or_empty(body.get("destination")),
                        "via": via},
                }));
            }
        }
        if credential == "password" || credential == "generate" {
            let generated = credential == "generate";
            let typed_password = js::or_empty(body.get("password"));
            let confirm = body.get("passwordConfirm");
            if !generated && typed_password.is_empty() {
                error = "No password was sent, so none was set.".to_string();
            } else if !generated
                && confirm.is_some()
                && js::unless_null(confirm) != typed_password
            {
                error = "The two passwords do not match, so none was set."
                    .to_string();
            } else {
                let made = if generated {
                    d.credentials.generate_password(&user)
                } else {
                    Ok(typed_password)
                };
                let password = made.clone().unwrap_or_default();
                let set = match made {
                    Ok(password) => {
                        d.credentials
                            .set_password(
                                &user,
                                &password,
                                &json!({"generated": generated}),
                            )
                            .value
                    }
                    Err(why) => json!({"ok": false, "errors": [why]}),
                };
                if !set.get("ok").is_some_and(js::truthy) {
                    let errors: Vec<String> = set
                        .get("errors")
                        .and_then(Value::as_array)
                        .map(|e| e.iter().map(js::string).collect())
                        .unwrap_or_default();
                    error = errors.join(" ");
                } else {
                    // The administrator knows a typed one (#2160) as well as a
                    // generated one, so it must be changed at first use
                    // where a password is checked; a service account
                    // chooses nothing.
                    let temporary = d.mode.verifies_credentials()
                        && (generated
                            || !d
                                .service_accounts
                                .is_service_account_name(&user));
                    d.audit.record(&json!({
                        "category": "authentication", "action": "password.set",
                        "actor": actor, "target": user, "outcome": "success",
                        "summary": format!("a password was set for {user} as \
                            they were created"),
                        "detail": {"generated": generated, "mustChange": temporary},
                    }));
                    d.signals.credential_changed(&json!({
                        "username": user, "credentialType": "password",
                        "changeType": "create", "initiatingEntity": "admin",
                        "via": via,
                        "reasonAdmin": format!("An administrator set a \
                            password for {user} as they were created."),
                        "reasonUser": "A password was set for your new \
                            account.",
                    }));
                    answer.insert("passwordSet".into(), json!(true));
                    answer.insert("generated".into(), json!(generated));
                    if generated {
                        if d.mode.verifies_credentials() {
                            d.credentials
                                .set_password_reset_required(&user, true);
                        }
                        answer.insert("password".into(), json!(password));
                        said = " A password has been GENERATED for them and \
                            is shown once: this service stores a scrypt hash \
                            and cannot produce it again, only replace it."
                            .to_string();
                    } else {
                        said = " The password you typed is set, stored as a \
                            scrypt hash, and cannot be shown again by anybody \
                            including this console."
                            .to_string();
                        if temporary {
                            d.credentials
                                .set_password_reset_required(&user, true);
                            said.push_str(
                                " It is a temporary password: they must \
                                 choose their own at their next sign-in.",
                            );
                        }
                    }
                }
            }
        } else if credential == "activation" {
            let issued = d.credentials.issue_activation(&user).value;
            if !issued.get("ok").is_some_and(js::truthy) {
                let errors: Vec<String> = issued
                    .get("errors")
                    .and_then(Value::as_array)
                    .map(|e| e.iter().map(js::string).collect())
                    .unwrap_or_default();
                error = errors.join(" ");
            } else {
                let expires = js::unless_null(issued.get("expiresAt"));
                let token = js::unless_null(issued.get("token"));
                d.audit.record(&json!({
                    "category": "authentication",
                    "action": "activation.issued",
                    "actor": actor, "target": user, "outcome": "success",
                    "summary": format!("an activation link was issued for \
                        {user} as they were created"),
                    "detail": {"expiresAt": issued.get("expiresAt")},
                }));
                answer.insert("expiresAt".into(), json!(expires));
                let mailed = d.mailer.mailed_link(
                    "activation",
                    &user,
                    &token,
                    body,
                    actor,
                    "the new user screen",
                );
                if mailed.get("ok").is_some_and(js::truthy) {
                    let to = js::unless_null(mailed.get("mailedTo"));
                    answer.insert("mailedTo".into(), json!(to));
                    said = format!(
                        " They have NO credential and an activation link \
                         instead, valid until {expires}, which was MAILED to \
                         {to} and is not shown here."
                    );
                } else {
                    answer.insert(
                        "activationUrl".into(),
                        json!(format!(
                            "/portal/activate?user={}#token={}",
                            encode_uri_component(&user),
                            encode_uri_component(&token)
                        )),
                    );
                    let mut lead = String::new();
                    if js::truthy(&mailed) {
                        let errors: Vec<String> = mailed
                            .get("errors")
                            .and_then(Value::as_array)
                            .map(|e| e.iter().map(js::string).collect())
                            .unwrap_or_default();
                        let joined = errors.join(" ");
                        answer.insert("mailError".into(), json!(joined));
                        lead = format!(" THE LINK WAS NOT MAILED: {joined}");
                    }
                    said = format!(
                        "{lead} They have NO credential and an activation \
                         link instead, valid until {expires} and shown once. \
                         They choose a password, a security key or both at \
                         it; nothing about this account is decided until \
                         they do."
                    );
                }
            }
        } else if credential != "none" {
            error = format!(
                "Unknown credential option \"{credential}\". The four are: \
                 none, password, generate, activation. Nothing was set."
            );
        }
        if !error.is_empty() {
            answer.insert("credentialError".into(), json!(error));
            said = format!(
                " THE PERSON EXISTS AND HAS NO CREDENTIAL: {error} Set one \
                 from their row on Users rather than creating them again — \
                 the name is taken now, by this entry."
            );
        }
        let count = typed_names.as_array().map_or(0, Vec::len);
        let held = if invented {
            format!(
                ", with the invented person behind that name written onto it \
                 — so a credential issued for {user} and an ldapsearch for \
                 that entry say the same thing."
            )
        } else {
            format!(
                ", carrying {}. Nothing was invented for it.",
                if count > 0 {
                    format!(
                        "the {count} attribute(s) you typed and nothing \
                             else"
                    )
                } else {
                    "no attributes at all beyond its object classes and its \
                     uid"
                    .to_string()
                }
            )
        };
        answer.insert(
            "message".into(),
            json!(format!(
                "{dn} now exists in the directory{held}{said} They will NOT \
                 appear in the table on the Users page until they \
                 authenticate somewhere: that list is who this service has \
                 seen, and the entry is what the directory HOLDS."
            )),
        );
        Outcome::ok(Value::Object(answer))
    }

    /// `groupsAction(body, context)`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn groups(&self, body: &Value, actor: &str) -> Outcome {
        let Some(writer) = self.deps.groups.as_ref() else {
            return refused(
                codes::STS_ADMIN_0501,
                vec!["No LDAP directory is loaded in this process, so there \
                      is nowhere to put a group. The rest of this page is \
                      unaffected — if it is showing you groups, they are \
                      being read through a different slot and only the \
                      writes are missing."
                    .to_string()],
            );
        };
        let field = |k: &str| js::trim(&js::or_empty(body.get(k))).to_string();
        let options = json!({"origin": "console", "channel": "console",
                             "actor": actor});
        let action = js::or_empty(body.get("action"));
        match action.as_str() {
            "create" => {
                let name = match field("group") {
                    g if g.is_empty() => field("displayName"),
                    g => g,
                };
                let listed: Vec<String> = match body.get("members") {
                    Some(Value::Array(items)) => {
                        items.iter().map(|v| js::unless_null(Some(v))).collect()
                    }
                    other => js::unless_null(other)
                        .split(['\r', '\n', ','])
                        .map(str::to_string)
                        .collect(),
                };
                let members: Vec<String> = listed
                    .iter()
                    .map(|one| js::trim(one).to_string())
                    .filter(|one| !one.is_empty())
                    .collect();
                let note = field("note");
                let result = writer.create_group(
                    &name,
                    &json!({
                        "origin": "console",
                        "note": if note.is_empty() {
                            "created by hand on the admin console rather \
                             than by a directory client".to_string()
                        } else {
                            note
                        },
                        "channel": "console", "actor": actor,
                        "members": members, "mail": field("mail"),
                    }),
                );
                if !result.value.get("ok").is_some_and(js::truthy) {
                    return refused_by(codes::STS_ADMIN_0527, result);
                }
                let mut answer = result.value.clone();
                let dn = js::unless_null(answer.get("dn"));
                let count = answer
                    .get("members")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let listing = if count > 0 {
                    format!(", listing {count} member(s)")
                } else {
                    " with no members at all — an empty groupOfNames is \
                     something a real directory refuses (RFC 4519 makes \
                     `member` MUST) and this one has no schema, so it is \
                     here because you asked for it"
                        .to_string()
                };
                if let Some(map) = answer.as_object_mut() {
                    map.insert(
                        "message".into(),
                        json!(format!(
                            "{dn} now exists{listing}. IT GRANTS NOTHING. No \
                         endpoint in this service checks a group, and the \
                         only two that decide anything are the console roles \
                         on /admin/rbac. What it does change is what a \
                         directory client sees and what the groups claim in \
                         an issued token says."
                        )),
                    );
                }
                Outcome {
                    answer,
                    code: result.code,
                }
            }
            "add-member" => {
                let member = ["member", "user", "username"]
                    .iter()
                    .map(|k| js::or_empty(body.get(*k)))
                    .find(|v| !v.is_empty())
                    .unwrap_or_default();
                let result = writer.add_group_member(
                    &field("group"),
                    js::trim(&member),
                    &options,
                );
                self.handed(result, codes::STS_ADMIN_0528)
            }
            "set-mail" => {
                let result = writer.set_group_mail(
                    &field("group"),
                    &field("mail"),
                    &options,
                );
                self.handed(result, codes::STS_ADMIN_0896)
            }
            "set-policy" => {
                let result = writer.set_group_policy(
                    &field("group"),
                    &field("attribute"),
                    &field("policy"),
                    &options,
                );
                self.handed(result, codes::STS_ADMIN_0907)
            }
            "add-owner" => {
                let result = writer.add_group_owner(
                    &field("group"),
                    &field("owner"),
                    &options,
                );
                self.handed(result, codes::STS_ADMIN_0852)
            }
            "remove-owner" => {
                let result = writer.remove_group_owner(
                    &field("group"),
                    &field("owner"),
                    &options,
                );
                self.handed(result, codes::STS_ADMIN_0853)
            }
            _ => refused(
                codes::STS_ADMIN_0500,
                vec![format!(
                    "Unknown action \"{action}\". The six are: create, \
                     add-member, set-mail, set-policy, add-owner, \
                     remove-owner. Removing a member is /admin/rbac for the \
                     two console roles, and an ldapmodify or a SCIM PATCH \
                     for every other group; deleting one is an ldapdelete or \
                     a SCIM DELETE."
                )],
            ),
        }
    }

    fn handed(&self, result: Marked, code: ErrorCode) -> Outcome {
        if !result.value.get("ok").is_some_and(js::truthy) {
            return refused_by(code, result);
        }
        Outcome {
            answer: result.value,
            code: result.code,
        }
    }
}
