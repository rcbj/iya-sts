// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S ADDRESS SET BY AN ADMINISTRATOR, and their emailed second
//! factor turned off (#64; `AdminActions.setMailAction()` and
//! `clearEmailFactorAction()`), with what the emailed factor
//! (`sts_credentials::mail_factor`) reaches outside itself for.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_authn_api::passkey_wiring::PasskeyProfiles;
use sts_core::errors::codes;
use sts_core::realm;
use sts_credentials::mail_factor::{MailFactorPorts, PersonValues};
use sts_credentials::ports::AccountSignals;
use sts_directory::EntryExt;
use sts_mail::channel::{Mail, SendRequest};
use sts_mail::transports::address_problem;
use sts_mgmt_api::gate::Caller;
use sts_mgmt_api::setup::Answered;
use sts_registers::people::factors::ended_sentence;

use super::person_delete::{text, PersonActs};
use super::LiveDir;
use crate::account_events::Signals;

const FACTOR: &str = "stsMailFactor";
const FAILURES: &str = "stsMailFactorFailures";

/// What the emailed factor is made of here. **No sign-in offers it yet**
/// (`sts_authn_api::passkey_wiring`), so nobody may opt in to it either: a
/// person whom Node gave it is read, and it can be taken away.
pub(super) struct Factor {
    pub dir: Arc<LiveDir>,
    pub policies: Arc<PasskeyProfiles>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub signals: Signals,
    pub mail: Arc<Mail>,
}

impl AccountSignals for Factor {
    fn credential_changed(&self, facts: &Json) {
        AccountSignals::credential_changed(&self.signals, facts);
    }
    fn credential_compromised(&self, facts: &Json) -> bool {
        AccountSignals::credential_compromised(&self.signals, facts)
    }
    fn recovery_information_changed(&self, facts: &Json) {
        AccountSignals::recovery_information_changed(&self.signals, facts);
    }
    fn recovery_activated(&self, facts: &Json) {
        AccountSignals::recovery_activated(&self.signals, facts);
    }
    fn credential_change_required(&self, facts: &Json) {
        AccountSignals::credential_change_required(&self.signals, facts);
    }
}

impl MailFactorPorts for Factor {
    fn person(&self, username: &str) -> Option<PersonValues> {
        self.dir.with(|tree| {
            let r = LiveDir::realm_index(tree, &realm::current_id())?;
            let held = tree.locate(r, username)?;
            if !tree.is_person_dn(r, &held.dn) {
                return None;
            }
            let first = |name: &str| {
                held.first(&name.to_lowercase()).unwrap_or("").to_string()
            };
            Some(PersonValues {
                mail: first("mail"),
                verified: first("stsMailVerified"),
                factor: first(FACTOR),
                failures: first(FAILURES),
            })
        })
    }

    fn write_flag(&self, username: &str, name: &str, value: &str) -> bool {
        if ![FACTOR, FAILURES].contains(&name) {
            return false;
        }
        let mut tree = self.dir.tree();
        let Some(r) = LiveDir::realm_index(&tree, &realm::current_id()) else {
            return false;
        };
        let Some(dn) = tree.locate(r, username).map(|e| e.dn.clone()) else {
            return false;
        };
        let values = Some(value.to_string()).filter(|v| !v.is_empty());
        let change = [(name.to_string(), values.into_iter().collect())];
        match tree.write_person_attributes(r, &dn, &change) {
            Ok(written) => written,
            Err(why) => {
                tracing::warn!(
                    "ldap: {name} of {dn} was not written: {}",
                    why.message
                );
                false
            }
        }
    }

    fn allows(&self, _: &str, _: &str) -> bool {
        false
    }

    fn active(&self, _: &str, _: &str) -> bool {
        false
    }

    /// `emailSettings().failureLimit`; one that cannot be read is the
    /// lowest there is.
    fn failure_limit(&self) -> f64 {
        let limit = self.policies.authn_value("emailFailureLimit");
        limit.parse::<f64>().unwrap_or(5.0).clamp(5.0, 100.0)
    }

    fn audit(&self, row: &Json) {
        self.audit.audit(row);
    }

    fn send(&self, message: &Json) {
        self.mail.send(&SendRequest::from_json(message));
    }

    fn now_iso(&self) -> String {
        sts_core::time::iso_now()
    }
}

fn who(body: &Json) -> String {
    match text(body, "user") {
        none if none.is_empty() => text(body, "username"),
        named => named,
    }
}

impl PersonActs {
    /// The address as `?user=` shows it: whether it is verified, the
    /// emailed factor, and the ids clients know the person by.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn mail_page(&self, who: &str) -> Json {
        json!({ "status": self.mail_factor.status(who),
                "usable": self.mail.available(),
                "audSubs": self.aud_subs_of(who) })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn clear_email_factor(
        &self,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Answered {
        let who = who(body);
        if who.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person whose emailed second factor is being \
                      turned off."
                    .to_string()],
            );
        }
        if let Some(unproved) = self.register.evidence_refusal(body) {
            return Answered {
                status: 400,
                body: unproved.answer,
                code: unproved.code,
            };
        }
        let evidence = match self.register.evidence_of(body) {
            none if none.is_empty() => none,
            said => format!("; identity verified by: {said}"),
        };
        let actor = caller.map_or("", |c| c.name.as_str());
        let result = self.mail_factor.clear(
            &who,
            actor,
            "api",
            &format!("turned off by an administrator{evidence}"),
        );
        if result["ok"] != true {
            return Answered::refused(
                codes::STS_ADMIN_0814,
                vec![format!(
                    "The emailed second factor of {who} could not be turned \
                     off."
                )],
            );
        }
        let removed = result["removed"] == true;
        tracing::info!(
            "admin: the emailed second factor of \"{who}\" was {} by {} \
             (api).",
            if removed { "turned off" } else { "already off" },
            if actor.is_empty() {
                "an unnamed caller"
            } else {
                actor
            }
        );
        if !removed {
            return Answered::ok(json!({
                "ok": true, "removed": false, "sessionsEnded": 0,
                "message": format!("{who} had no emailed second factor.") }));
        }
        // The sessions the factor signed in end (#722).
        let ended = self.register.end_factor_sessions(
            &who,
            &json!({ "kind": "email" }),
            "api",
            actor,
            "the emailed second factor",
        );
        Answered::ok(json!({
            "ok": true, "removed": true,
            "sessionsEnded": ended["sessionsEnded"],
            "message": format!(
                "The emailed second factor of {who} is off. They turn it on \
                 again at /portal/mfa.{}", ended_sentence(&ended)) }))
    }

    /// `set-mail`: VERIFIED, because an administrator is a trusted source;
    /// the former address is told by whoever hears the directory's writes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn set_mail(
        &self,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Answered {
        let (who, address) = (who(body), text(body, "mail"));
        if who.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person whose address is being set.".to_string()],
            );
        }
        let bad = if address.is_empty() {
            "is empty".to_string()
        } else {
            address_problem(&address)
        };
        if !bad.is_empty() {
            let shown = sts_registers::js::slice_utf16(&address, 80);
            return Answered::refused(
                codes::STS_ADMIN_0815,
                vec![format!(
                    "\"{shown}\" is not an address this service can send \
                     to: it {bad}."
                )],
            );
        }
        let (written, was) = self.write_address(&who, &address);
        let actor = caller.map_or("", |c| c.name.as_str());
        self.audit.audit(&json!({
            "category": "admin", "action": "admin.mail.set",
            "actor": actor, "target": who,
            "outcome": if written { "success" } else { "failure" },
            "summary": format!("{} the address of {who}",
                if written { "set" } else { "could not set" }),
            "detail": { "username": who, "via": "api" } }));
        if !written {
            return Answered::refused(
                codes::STS_ADMIN_0816,
                vec![format!(
                    "There is no person called \"{who}\" in this realm, or \
                     the directory would not write the address."
                )],
            );
        }
        if let Some((dn, _)) =
            was.filter(|(_, was)| was.to_lowercase() != address.to_lowercase())
        {
            self.audit.audit(&json!({
                "action": "mail.verified", "actor": "", "target": dn,
                "protocol": "LDAP", "channel": "internal",
                "summary": format!(
                    "the address of {dn} is verified: it was written by a \
                     trusted source (admin)"),
                "detail": { "source": "admin" } }));
        }
        Answered::ok(json!({
            "ok": true, "mail": address, "verified": true,
            "message": format!(
                "The address of {who} is {address}, and it is verified: an \
                 administrator set it.") }))
    }

    // `writeAddress(…, 'admin')`: whether it was written, and the entry's DN
    // with the address before. An address that is somebody else's name is
    // refused: a sign-in by it would be a sign-in as either.
    fn write_address(
        &self,
        who: &str,
        address: &str,
    ) -> (bool, Option<(String, String)>) {
        let mut tree = self.registers.dir.tree();
        let Some(r) = LiveDir::realm_index(&tree, &realm::current_id()) else {
            return (false, None);
        };
        let found = tree.locate(r, who).map(|held| {
            let mail = held.first("mail").unwrap_or("").to_string();
            (held.dn.clone(), mail)
        });
        let Some((dn, was)) = found.filter(|(dn, _)| tree.is_person_dn(r, dn))
        else {
            return (false, None);
        };
        let other = tree.existing_user_entry(r, address);
        if other.is_some_and(|e| !e.dn.eq_ignore_ascii_case(&dn)) {
            tracing::info!(
                "{}ldap: an address is already somebody else's name.",
                sts_core::log::tag(codes::STS_LDAP_0202)
            );
            return (false, None);
        }
        let mut change = vec![("mail".into(), vec![address.to_string()])];
        if was.to_lowercase() != address.to_lowercase() {
            let verified = vec![address.to_string()];
            change.push(("stsMailVerified".into(), verified));
        }
        match tree.write_person_attributes(r, &dn, &change) {
            Ok(done) => (done, Some((dn, was))),
            Err(why) => {
                tracing::warn!(
                    "ldap: the address of {dn} was not written: {}",
                    why.message
                );
                (false, None)
            }
        }
    }
}
