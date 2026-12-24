// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON DOES TO THE FACTORS THEY HOLD, at the portal and by an
//! administrator: the authenticator app removed, a passkey removed or
//! renamed, and a passkey in the words a page shows (`credentials.ts`).
//!

use serde_json::{json, Value as Json};
use sts_core::errors::codes;

use super::{errors, trimmed, Credentials};
use crate::js;
use crate::webauthn::enrolment::{
    default_key_name, is_user_handle, key_name, lane_user, suffixed,
};
use crate::Verdict;

/// The most UTF-16 code units of a passkey's name.
const MOST_NAME_UNITS: usize = 60;

fn id_of(key: &Json) -> String {
    js::string_or_empty(key.get("credentialId"))
}

// `keySummary(one)`.
fn key_summary(key: &Json) -> Json {
    json!({ "credentialId": key["credentialId"],
            "label": key["label"].as_str().unwrap_or(""),
            "enrolledAt": match &key["enrolledAt"] {
                Json::Null => json!(0),
                at => at.clone(),
            } })
}

fn no_store() -> Verdict {
    errors(
        codes::STS_AUTHN_0059,
        "No credential store is installed.".into(),
    )
}

/// `Credentials.keyKind(key)`: `{ kind, linkable, name, text }`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_kind(key: &Json) -> Json {
    let held = |name: &str| {
        let value = key.get(name).filter(|v| js::truthy(v));
        value.map(js::string)
    };
    let label = held("label").unwrap_or_else(|| "security key".into());
    let att = &key["attestation"];
    let model = att.get("model").filter(|v| js::truthy(v));
    let name = match model {
        Some(model) if js::truthy_opt(att.get("trusted")) => {
            format!("{label} ({})", js::string(model))
        }
        _ => label,
    };
    let (kind, linkable, text) = match held("attachment").as_deref() {
        Some("platform") => ("platform", true, "built into a device"),
        Some("cross-platform") => (
            "roaming",
            false,
            "roaming — carried between devices (USB, NFC, Bluetooth or \
             another phone)",
        ),
        _ => ("unreported", true, "not reported by your browser"),
    };
    json!({ "kind": kind, "linkable": linkable, "name": name, "text": text })
}

/// `Credentials.withoutUsername(key)`: `{ ready, text }`, whether the key
/// can sign somebody in who typed no name.
#[tracing::instrument(level = "debug", skip_all)]
pub fn without_username(key: &Json) -> Json {
    if !is_user_handle(&key["userHandle"]) {
        return json!({ "ready": false,
            "text": "no — it was created before passkeys could sign in \
                     without a username; create it again to use it that way" });
    }
    match key["discoverable"].as_bool() {
        Some(false) => json!({ "ready": false,
            "text": "no — it is not stored on the authenticator, so the \
                     browser cannot find it by itself" }),
        Some(true) => json!({ "ready": true, "text": "yes" }),
        None => json!({ "ready": true,
            "text": "probably — the browser did not say whether it is \
                     stored on the authenticator" }),
    }
}

/// `Credentials.keyUpgradeHistory(key)` (#939), or null where it has none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_upgrades(key: &Json) -> Json {
    let has = |name: &str| js::truthy_opt(key.get(name));
    if !has("upgradedAt") && !has("upgradedTo") && !has("previousCredentialId")
    {
        return Json::Null;
    }
    let at = js::number_opt(key.get("upgradedAt"));
    let text = |name: &str| js::string_or_empty(key.get(name));
    let mode = if !has("previousCredentialId") {
        ""
    } else if key["upgradeMode"] == json!("alongside") {
        "alongside"
    } else {
        "replace"
    };
    json!({ "upgradedAt": js::num(if at.is_nan() { 0.0 } else { at }),
            "mode": mode,
            "previousAlgorithm": text("previousAlgorithm"),
            "previousCredentialId": text("previousCredentialId"),
            "upgradedTo": text("upgradedTo") })
}

/// `Credentials.laneSignalUser(username, display, lane, keys)` (#643): the
/// names a credential manager is told. The post-quantum lane's say the
/// algorithm where every key of the lane uses the one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn lane_signal_user(
    username: &str,
    display: &str,
    lane: &str,
    keys: &[Json],
) -> Json {
    let mut names: Vec<String> = keys
        .iter()
        .map(Credentials::key_algorithm)
        .filter(|algorithm| algorithm["lane"] == json!("pqc"))
        .map(|algorithm| js::string_or_empty(algorithm.get("name")))
        .collect();
    names.sort();
    names.dedup();
    let numbered = |name: &str| {
        name.strip_prefix("ML-DSA-").is_some_and(|n| {
            !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())
        })
    };
    match names.as_slice() {
        [one] if lane == "pqc" && numbered(one) => suffixed(
            username,
            display,
            &format!("+{}", one.to_lowercase()),
            &format!(" ({one})"),
        ),
        _ => lane_user(username, display, lane),
    }
}

impl Credentials {
    /// `removeTotp(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_totp(&self, username: &str) -> Verdict {
        let Some(directory) = &self.d.directory else {
            return no_store();
        };
        let name = trimmed(username);
        self.abandon_totp_enrolment(&name);
        if self.totp_of(&name).is_none() {
            return errors(
                codes::STS_AUTHN_0076,
                format!("No authenticator app is enrolled for {name}."),
            );
        }
        if let Err(e) = directory.write_totp(&name, None) {
            return errors(
                codes::STS_AUTHN_0073,
                format!("The credential store refused the write: {e}"),
            );
        }
        tracing::info!(
            "credentials: the authenticator enrolment for {name} was \
             removed. That account is down to one factor."
        );
        Verdict::of(json!({ "ok": true, "username": name }))
    }

    /// `removeBackupCodes(username)`: the set is cleared and nothing issues
    /// another; the person generates one themselves.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_backup_codes(&self, username: &str) -> Verdict {
        let Some(directory) = &self.d.directory else {
            return no_store();
        };
        let name = trimmed(username);
        if !self.holds_backup_codes(&name) {
            return errors(
                codes::STS_AUTHN_0087,
                format!("No recovery codes have been issued for {name}."),
            );
        }
        if let Err(e) = directory.write_backup_codes(&name, None) {
            return errors(
                codes::STS_AUTHN_0081,
                format!("The credential store refused the write: {e}"),
            );
        }
        tracing::info!(
            "credentials: the recovery codes for {name} were cleared."
        );
        Verdict::of(json!({ "ok": true, "username": name }))
    }

    /// A person's keys changed in one write over the keys held at that
    /// write, so one enrolled or removed in between is neither lost nor
    /// brought back. `change` may run again, and asks no store anything;
    /// its `Err` writes nothing.
    fn change_keys_or<T>(
        &self,
        name: &str,
        mut change: impl FnMut(&[Json]) -> Result<(T, Vec<Json>), Verdict>,
    ) -> Result<T, Verdict> {
        let mut out = Err(no_store());
        let written = self.change_keys(name, &mut |held| match change(held) {
            Ok((done, keys)) => {
                out = Ok(done);
                Some(keys)
            }
            Err(refusal) => {
                out = Err(refusal);
                None
            }
        });
        written.map_err(|e| {
            errors(
                codes::STS_AUTHN_0068,
                format!("The credential store refused the write: {e}"),
            )
        })?;
        out
    }

    /// Every key a person holds, removed; answers which they were.
    fn take_every_key(&self, name: &str) -> Result<Vec<Json>, Verdict> {
        self.change_keys_or(name, |held| Ok((held.to_vec(), Vec::new())))
    }

    /// `removeKey(username, credentialId, { lost })`: never the only way in,
    /// unless it was reported lost. A key a later one may have replaced
    /// (`possiblyReplacedBy`) counts as no way in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_key(
        &self,
        username: &str,
        credential_id: &str,
        lost: bool,
    ) -> Verdict {
        if self.d.directory.is_none() {
            return no_store();
        }
        let name = trimmed(username);
        let without = |held: &[Json]| {
            let kept: Vec<Json> = held
                .iter()
                .filter(|one| id_of(one) != credential_id)
                .cloned()
                .collect();
            if kept.len() < held.len() {
                return Ok(kept);
            }
            Err(errors(
                codes::STS_AUTHN_0069,
                format!("No security key of that id is enrolled for {name}."),
            ))
        };
        if let Err(refusal) = without(&self.keys_of(&name)) {
            return refusal;
        }
        // Asked before the write, which holds the entry.
        let needs_one = self.d.policies.key_use_allowed("primary")
            && !lost
            && !self.has_password(&name);
        let remaining = self.change_keys_or(&name, |held| {
            let kept = without(held)?;
            let still = kept
                .iter()
                .any(|one| !js::truthy_opt(one.get("possiblyReplacedBy")));
            if needs_one && !still {
                return Err(errors(
                    codes::STS_AUTHN_0070,
                    format!(
                        "That is the only way {name} can sign in — there is \
                         no password and no other passkey. Set a password \
                         first, or enrol another key."
                    ),
                ));
            }
            Ok((kept.len(), kept))
        });
        let remaining = match remaining {
            Ok(remaining) => remaining,
            Err(refusal) => return refusal,
        };
        tracing::info!("credentials: a passkey was removed for {name}.");
        // One reported lost stays on its token's record, as retired.
        if let Some(register) = self.register().filter(|_| !lost) {
            register.forget(&name, "fido", credential_id);
        }
        Verdict::of(json!({ "ok": true, "remaining": remaining }))
    }

    /// `removePrimaryKeys(username)`: every passkey, refused where a person
    /// with no password would be left no way in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_primary_keys(&self, username: &str) -> Verdict {
        if self.d.directory.is_none() {
            return no_store();
        }
        let name = trimmed(username);
        let keys = self.keys_of(&name);
        if keys.is_empty() {
            return errors(
                codes::STS_AUTHN_0160,
                format!(
                    "{name} holds no passkey, so there is no passwordless \
                     sign-in to disable."
                ),
            );
        }
        if self.keys_are_the_only_way_in(&name) {
            return errors(
                codes::STS_AUTHN_0161,
                format!(
                    "{name} has no password, so their passkeys are the only \
                     way they can sign in. Reset their password (or issue a \
                     reset link) first, then disable the keys."
                ),
            );
        }
        let keys = match self.take_every_key(&name) {
            Ok(keys) => keys,
            Err(refusal) => {
                return Verdict::coded(codes::STS_AUTHN_0163, refusal.value);
            }
        };
        tracing::info!(
            "credentials: {} passkey(s) of {name} were removed; they sign in \
             with their password now.",
            keys.len()
        );
        let removed: Vec<Json> = keys.iter().map(key_summary).collect();
        Verdict::of(json!({ "ok": true, "username": name,
                            "removed": removed }))
    }

    // Whether taking every key away would shut the person out.
    fn keys_are_the_only_way_in(&self, name: &str) -> bool {
        !self.has_password(name) && self.d.policies.key_use_allowed("primary")
    }

    /// `removeSecondFactors(username)`: the authenticator app, the recovery
    /// codes, the YubiKey OTP and every passkey. A write refused part way
    /// says what had gone before it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_second_factors(&self, username: &str) -> Verdict {
        if self.d.directory.is_none() {
            return no_store();
        }
        let name = trimmed(username);
        let keys = self.keys_of(&name);
        let had_totp = self.totp_of(&name).is_some();
        let had_codes = self.holds_backup_codes(&name);
        let had_yubi = self.yubi_status_of(&name).is_some();
        if keys.is_empty() && !had_totp && !had_codes && !had_yubi {
            return errors(
                codes::STS_AUTHN_0162,
                format!(
                    "{name} holds no second factor — no authenticator app, \
                     no passkey and no recovery codes — so there is nothing \
                     to disable."
                ),
            );
        }
        if !keys.is_empty() && self.keys_are_the_only_way_in(&name) {
            return errors(
                codes::STS_AUTHN_0161,
                format!(
                    "{name} has no password, so their passkeys are the only \
                     way they can sign in. Reset their password (or issue a \
                     reset link) first, then disable their second factors."
                ),
            );
        }
        let mut gone = json!({ "totp": false, "keys": [],
                               "backupCodes": false, "yubi": false });
        if let Err(refusal) = self.remove_each(
            &name,
            &keys,
            [had_totp, had_codes, had_yubi],
            &mut gone,
        ) {
            let why = refusal.value["errors"][0].as_str().unwrap_or("");
            tracing::error!(
                "{}credentials: removing the second factors of {name} \
                 stopped part way: {why}",
                sts_core::log::tag(codes::STS_AUTHN_0163)
            );
            return Verdict::coded(
                codes::STS_AUTHN_0163,
                json!({ "ok": false, "removed": gone, "errors": [format!(
                    "The credential store refused a write part way through: \
                     {why} What was removed before it is listed."
                )] }),
            );
        }
        tracing::info!(
            "credentials: every second factor of {name} was removed \
             (authenticator app: {had_totp}, mfa keys: {}, recovery codes: \
             {had_codes}).",
            keys.len()
        );
        Verdict::of(json!({ "ok": true, "username": name,
                            "removed": gone }))
    }

    fn remove_each(
        &self,
        name: &str,
        keys: &[Json],
        [totp, codes, yubi]: [bool; 3],
        gone: &mut Json,
    ) -> Result<(), Verdict> {
        let done = |verdict: Verdict| {
            if verdict.ok() {
                Ok(json!(true))
            } else {
                Err(verdict)
            }
        };
        if !keys.is_empty() {
            let keys = self.take_every_key(name)?;
            gone["keys"] = keys.iter().map(key_summary).collect();
        }
        if totp {
            gone["totp"] = done(self.remove_totp(name))?;
        }
        if codes {
            gone["backupCodes"] = done(self.remove_backup_codes(name))?;
        }
        if yubi {
            gone["yubi"] = done(self.remove_yubi_otp(name, None))?;
        }
        self.abandon_totp_enrolment(name);
        Ok(())
    }

    /// `setMfaRequired(username, required)`: a second factor asked of the
    /// person on their own entry, or no longer.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn set_mfa_required(&self, username: &str, required: bool) -> Verdict {
        let name = trimmed(username);
        let directory = self.d.directory.as_ref();
        let Some(directory) = directory.filter(|_| !name.is_empty()) else {
            return no_store();
        };
        if !self.entry_exists(&name) {
            return errors(
                codes::STS_AUTHN_0061,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     directory."
                ),
            );
        }
        let written = directory.write_mfa_required(&name, required);
        if let Err(e) = &written {
            tracing::error!(
                "{}credentials: stsMfaRequired for {name} could not be \
                 written: {e}",
                sts_core::log::tag(codes::STS_AUTHN_0170)
            );
        }
        if !written.unwrap_or(false) {
            return errors(
                codes::STS_AUTHN_0170,
                format!(
                    "The second-factor requirement could not be written onto \
                     {name}'s entry."
                ),
            );
        }
        tracing::info!(
            "credentials: a second factor is {} of {name}.",
            if required {
                "now REQUIRED"
            } else {
                "no longer required"
            }
        );
        Verdict::of(json!({ "ok": true, "username": name,
                            "required": required }))
    }

    /// `renameKey(username, credentialId, label)`; an empty name puts the
    /// default one back.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn rename_key(
        &self,
        username: &str,
        credential_id: &str,
        label: &str,
    ) -> Verdict {
        if self.d.directory.is_none() {
            return no_store();
        }
        let wanted = js::trim(label);
        let long = wanted.encode_utf16().count() > MOST_NAME_UNITS;
        if long || js::has_control(wanted) {
            return errors(
                codes::STS_AUTHN_0300,
                "A passkey's name is at most 60 characters, with no control \
                 characters."
                    .into(),
            );
        }
        let name = trimmed(username);
        let renamed = self.change_keys_or(&name, |held| {
            let mut keys = held.to_vec();
            let found = keys.iter_mut().find(|k| id_of(k) == credential_id);
            let Some(found) = found else {
                return Err(errors(
                    codes::STS_AUTHN_0299,
                    format!("No passkey of that id is registered for {name}."),
                ));
            };
            let previous = key_name(found);
            let now = if wanted.is_empty() {
                default_key_name(found)
            } else {
                wanted.to_string()
            };
            found["label"] = json!(now);
            Ok(((now, previous), keys))
        });
        let (now, previous) = match renamed {
            Ok(names) => names,
            Err(refusal) => return refusal,
        };
        tracing::info!("credentials: a passkey of {name} was renamed.");
        Verdict::of(json!({ "ok": true, "label": now, "previous": previous }))
    }
}
