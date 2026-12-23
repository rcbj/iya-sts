// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE CREDENTIAL STORE'S CRATE DOES NOT DO YET, over the same
//! directory port it writes through: an authenticator app removed, a
//! passkey removed or renamed, and what a passkey is in words. Each is a
//! method of `common/credentials.ts` and belongs in `sts-credentials`,
//! which replaces it here when it has it.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::credentials::Credentials;
use sts_credentials::ports::CredentialDirectory;
use sts_credentials::webauthn::enrolment::{
    default_key_name, is_user_handle, key_name, lane_user,
};
use sts_credentials::Verdict;

use super::Account;

fn refused(code: ErrorCode, why: String) -> Verdict {
    Verdict::coded(code, json!({ "ok": false, "errors": [why] }))
}

fn id_of(key: &Json) -> &str {
    key["credentialId"].as_str().unwrap_or("")
}

impl Account {
    /// `credentials.removeTotp(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn remove_totp(&self, who: &str) -> Verdict {
        let deps = &self.shared.deps;
        deps.credentials.abandon_totp_enrolment(who);
        if deps.credentials.totp_of(who).is_none() {
            return refused(
                codes::STS_AUTHN_0076,
                format!("No authenticator app is enrolled for {who}."),
            );
        }
        if let Err(e) = deps.people.write_totp(who, None) {
            tracing::error!("credentials: removing the app of {who}: {e}");
            return refused(
                codes::STS_AUTHN_0073,
                format!("The credential store refused the write: {e}"),
            );
        }
        tracing::info!(
            "credentials: the authenticator enrolment for {who} was removed. \
             That account is down to one factor."
        );
        Verdict::of(json!({ "ok": true, "username": who }))
    }

    fn write_keys(&self, who: &str, keys: &[Json]) -> Result<(), Verdict> {
        let rows: Vec<String> = keys.iter().map(Json::to_string).collect();
        let written = self.shared.deps.people.replace_webauthn(who, &rows);
        written.map(|_| ()).map_err(|e| {
            refused(
                codes::STS_AUTHN_0068,
                format!("The credential store refused the write: {e}"),
            )
        })
    }

    /// `credentials.removeKey(username, credentialId)`: never the only way
    /// in. A key a later one may have replaced counts as no way in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn remove_key(&self, who: &str, id: &str) -> Verdict {
        let deps = &self.shared.deps;
        let keys = deps.credentials.keys_of(who);
        let held = keys.len();
        let kept: Vec<Json> =
            keys.into_iter().filter(|one| id_of(one) != id).collect();
        if kept.len() == held {
            return refused(
                codes::STS_AUTHN_0069,
                format!("No security key of that id is enrolled for {who}."),
            );
        }
        let still = kept.iter().any(|one| {
            one["possiblyReplacedBy"].as_str().unwrap_or("").is_empty()
        });
        if deps.signin.webauthn.use_allowed("primary").ok()
            && !still
            && !deps.credentials.has_password(who)
        {
            return refused(
                codes::STS_AUTHN_0070,
                format!(
                    "That is the only way {who} can sign in — there is no \
                     password and no other passkey. Set a password first, or \
                     enrol another key."
                ),
            );
        }
        if let Err(refusal) = self.write_keys(who, &kept) {
            return refusal;
        }
        tracing::info!("credentials: a passkey was removed for {who}.");
        Verdict::of(json!({ "ok": true, "remaining": kept.len() }))
    }

    /// `credentials.renameKey(username, credentialId, label)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn rename_key(
        &self,
        who: &str,
        id: &str,
        label: &str,
    ) -> Verdict {
        let wanted = label.trim();
        let long = wanted.encode_utf16().count() > 60;
        if long || wanted.chars().any(|c| c.is_ascii_control()) {
            return refused(
                codes::STS_AUTHN_0300,
                "A passkey's name is at most 60 characters, with no control \
                 characters."
                    .into(),
            );
        }
        let mut keys = self.shared.deps.credentials.keys_of(who);
        let Some(found) = keys.iter_mut().find(|one| id_of(one) == id) else {
            return refused(
                codes::STS_AUTHN_0299,
                format!("No passkey of that id is registered for {who}."),
            );
        };
        let previous = key_name(found);
        let now = if wanted.is_empty() {
            default_key_name(found)
        } else {
            wanted.to_string()
        };
        found["label"] = json!(now);
        if let Err(refusal) = self.write_keys(who, &keys) {
            return refusal;
        }
        tracing::info!("credentials: a passkey of {who} was renamed.");
        Verdict::of(json!({ "ok": true, "label": now, "previous": previous }))
    }
}

/// `Credentials.keyKind(key).text`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn key_kind(key: &Json) -> &'static str {
    match key["attachment"].as_str() {
        Some("platform") => "built into a device",
        Some("cross-platform") => {
            "roaming — carried between devices (USB, NFC, Bluetooth or \
             another phone)"
        }
        _ => "not reported by your browser",
    }
}

/// `Credentials.withoutUsername(key).text`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn without_username(key: &Json) -> &'static str {
    if !is_user_handle(&key["userHandle"]) {
        return "no — it was created before passkeys could sign in without a \
                username; create it again to use it that way";
    }
    match key["discoverable"].as_bool() {
        Some(false) => {
            "no — it is not stored on the authenticator, so the browser \
             cannot find it by itself"
        }
        Some(true) => "yes",
        None => {
            "probably — the browser did not say whether it is stored on the \
             authenticator"
        }
    }
}

/// `Credentials.keyUpgradeHistory(key)`, `null` where it has none.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn key_upgrades(key: &Json) -> Json {
    let text = |name: &str| key[name].as_str().unwrap_or("").to_string();
    let at = key["upgradedAt"].as_i64().unwrap_or(0);
    let (before, after) = (text("previousCredentialId"), text("upgradedTo"));
    if at == 0 && before.is_empty() && after.is_empty() {
        return Json::Null;
    }
    let mode = match (before.is_empty(), text("upgradeMode").as_str()) {
        (true, _) => "",
        (false, "alongside") => "alongside",
        (false, _) => "replace",
    };
    json!({ "upgradedAt": at, "mode": mode,
            "previousAlgorithm": text("previousAlgorithm"),
            "previousCredentialId": before, "upgradedTo": after })
}

/// `Credentials.laneSignalUser()`: the post-quantum lane's name says the
/// algorithm where every key of it has one.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn lane_signal_user(
    who: &str,
    display: &str,
    lane: &str,
    keys: &[Json],
) -> Json {
    let mut names: Vec<String> = keys
        .iter()
        .map(Credentials::key_algorithm)
        .filter(|algorithm| algorithm["lane"] == json!("pqc"))
        .filter_map(|algorithm| algorithm["name"].as_str().map(str::to_string))
        .collect();
    names.sort();
    names.dedup();
    let digits = |n: &str| n.bytes().all(|c| c.is_ascii_digit());
    match names.as_slice() {
        [one]
            if lane == "pqc"
                && one
                    .strip_prefix("ML-DSA-")
                    .is_some_and(|n| !n.is_empty() && digits(n)) =>
        {
            // `suffixed()`: within 64 characters, the suffix whole.
            let suffix = format!(" ({one})");
            let room = 64usize.saturating_sub(suffix.len());
            let shown: String = display.chars().take(room).collect();
            json!({ "name": format!("{who}+{}", one.to_lowercase()),
                    "displayName": format!("{}{suffix}", shown.trim()) })
        }
        _ => lane_user(who, display, lane),
    }
}
