// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON CAN SIGN IN WITH, as the administrator's pages count and
//! draw it (`credentials.ts`): `mechanismsFor()`, one row of the
//! second-factor roster, and the facts the users list filters by.
//!
//! The emailed factor is not one of them yet: nothing in this runtime
//! sends mail, so nobody holds it.

use serde_json::{json, Value as Json};

use super::{trimmed, Credentials};
use crate::js;

impl Credentials {
    /// The factors, without the recovery codes: `factorCensus()`'s facts of
    /// one name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn factor_facts(&self, username: &str) -> Json {
        let name = trimmed(username);
        let (primary, mfa) = self.key_uses(self.keys_of(&name).len());
        let password = self.has_password(&name);
        let mut out = self.one_time_code_mechanisms(&name);
        let code = js::truthy_opt(out.get("oneTimeCode"));
        let second = match (mfa > 0, code) {
            (true, _) => "webauthn",
            (false, true) => "totp",
            _ => "",
        };
        out["password"] = json!(password);
        out["primaryKeys"] = json!(primary);
        out["mfaKeys"] = json!(mfa);
        out["mfaRequired"] = json!(mfa > 0 || code);
        out["secondFactor"] = json!(second);
        out["usable"] = json!(password || primary > 0);
        out
    }

    /// `mechanismsFor(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn mechanisms_for(&self, username: &str) -> Json {
        let name = trimmed(username);
        let keys = self.keys_of(&name);
        let mut out = self.factor_facts(&name);
        let holds = |k: &str| js::truthy_opt(out.get(k));
        let advised = self.backup.offered()
            && ((out["mfaKeys"] != json!(0) && holds("password"))
                || holds("oneTimeCode"))
            && !self.holds_backup_codes(&name);
        let activated = holds("password") || !keys.is_empty();
        out["username"] = json!(name);
        out["activated"] = json!(activated);
        out["recoveryAdvised"] = json!(advised);
        out["keys"] = json!(keys);
        out["backupCodes"] = self.backup_code_status(&name);
        out["mfaRequirement"] = self.mfa_requirement_for(&name);
        out["passwordResetLink"] = self.password_reset_pending(&name);
        out["disabled"] = json!(self.account_disabled(&name));
        out
    }

    /// `passwordResetPending(username)`: `{ expires, expired }`, or null.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn password_reset_pending(&self, username: &str) -> Json {
        let Some(directory) = &self.d.directory else {
            return Json::Null;
        };
        match directory.read_password_reset_expiry(&trimmed(username)) {
            Ok(Some(expires)) => {
                let expired = expires as f64 <= self.now();
                json!({ "expires": expires, "expired": expired })
            }
            Ok(None) => Json::Null,
            Err(e) => {
                tracing::debug!("a password reset link was not read: {e}");
                Json::Null
            }
        }
    }

    /// `discardBackupCodes(username, handle)`: a set shown and not
    /// confirmed is thrown away, by the person it was shown to only.
    #[tracing::instrument(level = "debug", skip(self, handle))]
    pub fn discard_backup_codes(&self, username: &str, handle: &str) -> Json {
        if self.pending_backup_codes_for(username, handle).is_none() {
            return json!({ "ok": true, "discarded": false });
        }
        self.d
            .pending
            .backup_codes
            .in_realm(&self.d.env.realm_id())
            .delete(&Credentials::pending_codes_key(handle));
        tracing::info!(
            "credentials: a pending set of recovery codes for {username} was \
             discarded without being stored."
        );
        json!({ "ok": true, "discarded": true })
    }
}
