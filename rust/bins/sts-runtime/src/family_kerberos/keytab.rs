// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S KEYTAB (`krb5_person_keys.ts`' `personKeytab()`, and
//! `admin_actions.ts`' `resetPersonKeytab()`).
//!
//! A keytab is as good as the person's password. So it is DERIVED from a
//! password in hand and from nothing else: a stored key is opened only to be
//! compared with the derived one, in constant time, and a keytab the KDC
//! would not accept is never handed over.
//!
//! An administrator has no password of the person's in hand, so for them the
//! act is a password reset, and the password, the keys and the keytab are
//! one act: either all of them stand or none does.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_kdc::ports::Secret;
use sts_kerberos::crypto::{etype_name, Enctype};
use sts_kerberos::keytab::KeytabEntry;
use sts_registers::applications::Marked;

use super::basics::KdcRules;
use super::keys::{is_person_name, number, pairs, stamp_of};
use super::person_keys::{info_of, iso, seen_in, Act, Actor, Derived};
use super::realm::Context;
use super::service_keys::{file_name, keytab_of, text_of, Done};
use super::KerberosFamily;
use crate::account_events::Change;
use crate::family_saml::admin::{no, said};

/// Tries at the mark of an export, which another write may beat.
const MARK_TRIES: usize = 4;

struct Made {
    kvno: i64,
    keys: Vec<(i64, Vec<u8>)>,
    /// `password`, or `development`.
    source: &'static str,
}

impl KerberosFamily {
    /// `personKeytabRefusal()`: asked before anything is changed for one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn keytab_refusal(
        &self,
        who: &str,
    ) -> Done<std::sync::Arc<Context>> {
        let ctx = self.kdc_here()?;
        if !is_person_name(who) {
            return Err(no(
                codes::STS_KRB_0130,
                "Name the person whose keytab to make, as `username`: a \
                 single-component name, which is what a Kerberos user \
                 principal is.",
            ));
        }
        let Some(entry) = self.keys.person(who) else {
            return Err(no(
                codes::STS_KRB_0130,
                format!(
                    "There is nobody called \"{who}\" in this trust realm's \
                     directory, which is the one its KDC reads."
                ),
            ));
        };
        if entry.disabled {
            return Err(no(
                codes::STS_KRB_0134,
                format!(
                    "{who}'s account is disabled, and the KDC refuses a \
                     disabled account KDC_ERR_CLIENT_REVOKED whatever key it \
                     presents, so a keytab for it would be a file that \
                     cannot sign in. Enable the account first."
                ),
            ));
        }
        let settings = &self.shared.deps.settings;
        if self.product_kdc() && !settings.value_of("krb5.personKeys").as_bool()
        {
            return Err(no(
                codes::STS_KRB_0131,
                "krb5.personKeys is off, so this KDC authenticates no person \
                 with keys of their own and a keytab would sign nobody in.",
            ));
        }
        Ok(ctx)
    }

    // `productPersonKeys()`: the keys the KDC holds, made again from the
    // password and compared.
    fn product_keys(
        &self,
        ctx: &Context,
        who: &str,
        password: &str,
    ) -> Done<Made> {
        let none = |code, why: String| Err(no(code, why));
        if password.is_empty() {
            return none(
                codes::STS_KRB_0132,
                "A keytab is derived from the person's password, and none \
                 was given."
                    .to_string(),
            );
        }
        let entry = self.keys.person(who).unwrap_or_default();
        // The password may be in hand before its keys are derived.
        self.settle_keys(who, password, &entry)?;
        let entry = self.keys.person(who).unwrap_or_default();
        let record = self.keys.record(&entry.keys).filter(|record| {
            record["name"] == json!(who)
                && record["realm"] == json!(ctx.kerberos.realm)
                && !entry.password_hash.is_empty()
                && record["stamp"] == json!(stamp_of(&entry.password_hash))
        });
        let Some(record) = record else {
            return none(
                codes::STS_KRB_0131,
                format!(
                    "{who} holds no Kerberos keys for the password on their \
                     entry, so the KDC would refuse any keytab. Their keys \
                     are derived when a password is set or verified here; a \
                     password written behind this service (an ldapmodify) \
                     derives none until then."
                ),
            );
        };
        let held = pairs(&record["keys"], &self.keys.offered(ctx)).1;
        if held.is_empty() {
            return none(
                codes::STS_KRB_0131,
                format!(
                    "{who}'s stored keys cover no enctype in krb5.enctypes; \
                     their next verified sign-in derives the ones it lists."
                ),
            );
        }
        let salt = record["salt"].as_str().unwrap_or("");
        let mut keys = Vec::new();
        for (etype, stored) in &held {
            let derived = Enctype::by_id(*etype).and_then(|found| {
                let usual = i64::from(found.default_iterations);
                let count = number(&record["iterations"][etype.to_string()])
                    .filter(|count| *count > 0)
                    .unwrap_or(usual);
                let params = u32::try_from(count)
                    .ok()
                    .filter(|count| *count > 0)
                    .map(u32::to_be_bytes);
                found.string_to_key(
                    password,
                    salt.as_bytes(),
                    params.as_ref().map(<[u8; 4]>::as_slice),
                )
            });
            match derived {
                Ok(key)
                    if sts_crypto::secrets::constant_time_equals(
                        &key, &stored.0,
                    ) =>
                {
                    keys.push((*etype, key));
                }
                _ => {
                    return none(
                        codes::STS_KRB_0132,
                        format!(
                            "That password does not give the Kerberos key \
                             the KDC holds for {who}, so no keytab was made."
                        ),
                    )
                }
            }
        }
        Ok(Made {
            kvno: number(&record["kvno"]).unwrap_or(0),
            keys,
            source: "password",
        })
    }

    // The keys of a password just set or verified, now rather than when
    // their turn comes: the keytab is of these.
    fn settle_keys(
        &self,
        who: &str,
        password: &str,
        entry: &super::register::PersonEntry,
    ) -> Done<()> {
        let act = Act {
            name: who.to_string(),
            password: Secret(password.to_string()),
            event: "verified".to_string(),
            hash: entry.password_hash.clone(),
            previous_hash: String::new(),
            hold_ms: 0,
            initiator: String::new(),
            at_ms: 0,
            seen: seen_in(Some(entry)),
        };
        match self.derive(&act) {
            Ok(Derived::Now(_) | Derived::Not(_)) => Ok(()),
            Ok(Derived::Lost) => Err(no(
                codes::STS_KRB_0131,
                format!(
                    "{who}'s entry was changed by another request while \
                     their Kerberos keys were being derived, so no keytab \
                     was made. Try again."
                ),
            )),
            Err((code, what, why)) => Err(no(
                code,
                format!("The Kerberos keys of {who} {what} ({why})."),
            )),
        }
    }

    // `developmentPersonKeys()`: what a development KDC keys the person
    // with, which is not their password.
    fn development_keys(
        &self,
        ctx: &std::sync::Arc<Context>,
        who: &str,
    ) -> Done<Made> {
        let mode = KdcRules(self.shared.deps.mode.clone());
        let realm = &ctx.kerberos.realm;
        let accounts = self.accounts(ctx, &mode);
        let name = [who.to_string()];
        let Some(principal) = accounts.user_in_database(&name, realm) else {
            return Err(no(
                codes::STS_KRB_0133,
                format!(
                    "The development KDC has no principal {who}@{realm} and \
                     will not make one (a name krb5.unknownUsers keeps \
                     unknown), so a keytab would name nobody it knows."
                ),
            ));
        };
        let etypes = sts_kdc::enctypes::supported(
            &principal,
            &ctx.kerberos.etypes,
            &mode,
        );
        let mut keys = Vec::new();
        for etype in etypes {
            let key =
                sts_kdc::principals::long_term_key(&principal, etype, &mode)
                    .map_err(|e| no(codes::STS_KRB_0133, e.to_string()))?;
            keys.push((etype, key));
        }
        if keys.is_empty() {
            return Err(no(
                codes::STS_KRB_0133,
                format!("{who}@{realm} supports no enctype this KDC offers."),
            ));
        }
        Ok(Made {
            kvno: principal.kvno,
            keys,
            source: "development",
        })
    }

    /// `personKeytab()`: only the current version, which is what an AS-REQ
    /// is checked against. CPU work: on the crypto pool only.
    #[tracing::instrument(level = "debug", skip(self, password, by))]
    pub(super) fn person_keytab(
        &self,
        name: &str,
        password: &str,
        by: &Actor,
    ) -> Done {
        let who = name.trim();
        let ctx = self.keytab_refusal(who)?;
        let made = match self.product_kdc() {
            true => self.product_keys(&ctx, who, password)?,
            false => self.development_keys(&ctx, who)?,
        };
        let realm = &ctx.kerberos.realm;
        let now = sts_core::time::now_ms_f64() as i64;
        let entries: Vec<KeytabEntry> = made
            .keys
            .iter()
            .map(|(etype, key)| KeytabEntry {
                realm: realm.clone(),
                components: vec![who.to_string()],
                name_type: None,
                timestamp: Some(now / 1000),
                kvno: made.kvno as u32,
                etype: *etype,
                key: key.clone(),
            })
            .collect();
        let bytes =
            keytab_of(&entries).map_err(|why| no(codes::STS_KRB_0131, why))?;
        let etypes: Vec<i64> = made.keys.iter().map(|(e, _)| *e).collect();
        let names: Vec<String> =
            etypes.iter().map(|e| etype_name(*e)).collect();
        let principal = format!("{who}@{realm}");
        let via = match by.via.as_str() {
            "" => "console",
            via => via,
        };
        let password_made = made.source == "password";
        let mut fingerprint = sts_crypto::content_hash::sha256_hex(&bytes);
        fingerprint.truncate(16);
        self.shared.deps.audit.audit(&json!({
            "action": "krb5.keytab.person",
            "actor": if by.name.is_empty() { who } else { &by.name },
            "protocol": "Kerberos", "channel": "internal",
            "target": principal,
            "summary": format!(
                "A keytab for {principal} (kvno {}, {}) was made from {} \
                 through the {via}",
                made.kvno,
                names.join(", "),
                match password_made {
                    true => "a password in hand",
                    false => "the development KDC's password for the \
                              principal",
                }
            ),
            "detail": { "kvno": made.kvno, "etypes": etypes,
                        "source": made.source, "via": via,
                        "fingerprint": fingerprint },
        }));
        if password_made {
            self.mark_export(who, made.kvno, now);
        }
        let file = file_name(who, made.kvno);
        let holds = match password_made {
            true => {
                "It holds the keys derived from the password, and stops \
                 working when that password changes."
            }
            false => {
                "This is a DEVELOPMENT KDC, which keys this principal from \
                 the password on its principal record (krb5.userPassword for \
                 every user) rather than the person's, so that is what the \
                 keytab was derived from."
            }
        };
        Ok(json!({
            "ok": true, "username": who, "principal": principal,
            "realm": realm, "trustRealm": ctx.kerberos.id,
            "kvno": made.kvno, "etypes": etypes,
            "keytabKvnos": [made.kvno], "source": made.source,
            "keytabFilename": file, "keytab": text_of(&bytes),
            "message": format!(
                "A keytab for {principal} at kvno {} is in this answer and \
                 is not kept: this service cannot show it again. {holds} \
                 kinit -k -t {file} {principal} uses it.",
                made.kvno
            ),
        }))
    }

    // `writeKeytabMark()`: the version somebody holds a keytab of, so that
    // its owner is told when it stops working. The keys go back as they were
    // read, and a mark at an older version replaces no newer one.
    fn mark_export(&self, who: &str, kvno: i64, at: i64) {
        for _ in 0..MARK_TRIES {
            let entry = self.keys.person(who);
            let Some(entry) = entry.filter(|e| !e.keys.is_empty()) else {
                return;
            };
            let mut info = info_of(&entry.info);
            let marked = number(&info["keytab"]["kvno"]);
            if !info.is_object() || marked.is_some_and(|held| held > kvno) {
                return;
            }
            info["keytab"] = json!({ "kvno": kvno, "exportedAt": iso(at) });
            let text = info.to_string();
            if self.register.write_person(
                &entry,
                Some(&entry.keys),
                Some(&text),
            ) {
                return;
            }
        }
        tracing::warn!(
            "krb5-keys: that {who} exported a keytab at kvno {kvno} was not \
             recorded: the entry kept changing."
        );
    }

    /// `resetPersonKeytab()`: a password reset whose only product is the
    /// keytab. An `Err` undoes the whole act where units of work are on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn reset_keytab(&self, body: &Json, by: &Actor) -> Done {
        let who = match said(body, "username") {
            who if who.trim().is_empty() => said(body, "user"),
            who => who,
        };
        let who = who.trim();
        let random = truthy(&body["random"]);
        let typed = body["password"].as_str().unwrap_or("");
        if random == !typed.is_empty() {
            return Err(no(
                codes::STS_ADMIN_0802,
                "Either give the new password in `password`, or set `random` \
                 for a generated one that is never shown — one of the two, \
                 not both.",
            ));
        }
        self.keytab_refusal(who)?;
        let deps = &self.shared.deps;
        let credentials = &deps.credentials;
        if deps.mode.verifies_credentials()
            && credentials.password_reset_required(who)
        {
            return Err(no(
                codes::STS_ADMIN_0969,
                format!(
                    "{who} must change their password at their next sign-in, \
                     and the KDC refuses a password that must be changed, so \
                     a keytab made now would not work. A keytab reset no \
                     longer clears that. Ask them to sign in and choose \
                     their own password first, then make the keytab. Nothing \
                     was changed."
                ),
            ));
        }
        let failed = |why: String| no(codes::STS_ADMIN_0802, why);
        let password = match random {
            true => credentials.generate_password(who).map_err(failed)?,
            false => typed.to_string(),
        };
        let options = match random {
            true => json!({ "generated": true }),
            false => json!({}),
        };
        let set = credentials
            .set_password(who, &password, &options)
            .map_err(failed)?;
        if !set.ok() {
            return Err(Marked {
                code: Some(set.code.unwrap_or(codes::STS_ADMIN_0802)),
                answer: set.value,
            });
        }
        self.recovered(who)?;
        credentials.consume_password_reset(who);
        let signed_out = self.signed_out(who, by);
        let ended = &signed_out["terminated"];
        deps.audit.audit(&json!({
            "category": "admin", "action": "admin.password.reset-keytab",
            "actor": by.name, "target": who, "outcome": "success",
            "summary": format!(
                "an administrator reset the password of {who} to make a \
                 Kerberos keytab"
            ),
            "detail": { "username": who, "via": by.via,
                        "generated": random, "sessionsEnded": ended },
        }));
        deps.signals.say(Change::Credential(json!({
            "username": who, "credentialType": "password",
            "changeType": "update", "via": by.via,
            "reasonAdmin": format!(
                "An administrator reset the password of {who} to make a \
                 Kerberos keytab."
            ),
            "reasonUser": "Your password was reset by an administrator.",
        })));
        let mut made =
            self.person_keytab(who, &password, by).map_err(|refused| {
                let errors = refused.answer["errors"].as_array().cloned();
                let why: Vec<String> = errors
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|e| e.as_str().map(String::from))
                    .collect();
                let generated = match random {
                    true => " (to a generated one nobody was shown)",
                    false => "",
                };
                let mut no = no(
                    codes::STS_ADMIN_0803,
                    format!(
                        "The password of {who} WAS reset{generated}, and \
                         signed them out, but the keytab could not be made: \
                         {} Set a password again to let them sign in with \
                         one.",
                        why.join(" ")
                    ),
                );
                no.answer["passwordSet"] = json!(true);
                no
            })?;
        let to = match random {
            true => {
                "to a GENERATED one that was not shown and cannot be — the \
                 keytab is now the only thing that signs them in, until a \
                 password is set again"
            }
            false => "to the one you typed",
        };
        let message = format!(
            "The password of {who} was reset {to}, they were signed out of \
             everything, and they are not asked to change it (that would end \
             the keytab). {}",
            made["message"].as_str().unwrap_or("")
        );
        made["passwordSet"] = json!(true);
        made["generated"] = json!(random);
        made["signedOut"] = signed_out;
        made["message"] = json!(message);
        Ok(made)
    }

    // A password that would sign in past a recovery hold that was not
    // written is taken off again, as an administrator's reset does (#962).
    fn recovered(&self, who: &str) -> Done<()> {
        let credentials = &self.shared.deps.credentials;
        let rules = &self.shared.deps.signin.webauthn;
        let hold = credentials.recovery_hold_required(rules, who);
        if credentials.note_recovery(rules, who, "admin-password") || !hold {
            return Ok(());
        }
        let removed = credentials.remove_password(who);
        tracing::error!(
            "{}admin: the password of \"{who}\" was not kept and the reset \
             is not complete (removed: {}).",
            sts_core::log::tag(codes::STS_AUTHN_0382),
            removed.ok()
        );
        Err(no(
            codes::STS_AUTHN_0382,
            "The password was not kept and the reset is not complete.",
        ))
    }

    // `signOutEverywhere()`.
    fn signed_out(&self, who: &str, by: &Actor) -> Json {
        let door = match by.via.as_str() {
            "api" => "/admin-api/users",
            _ => "the admin console",
        };
        let actor = if by.name.is_empty() { who } else { &by.name };
        let options = sts_logout::TerminateOptions {
            actor: actor.to_string(),
            by: format!("a password reset for a keytab ({door})"),
            channel: by.via.clone(),
            initiating_entity: "admin".to_string(),
            no_provider_command: true,
            ..Default::default()
        };
        match self.shared.deps.logout.terminate(who, &[], &options) {
            Ok(done) => {
                let count = done["terminated"].as_array().map_or(0, Vec::len);
                json!({ "ended": true, "terminated": count,
                        "message": done["message"] })
            }
            Err(e) => {
                tracing::error!(
                    "admin: what {who} holds could not all be ended: {e}"
                );
                json!({ "ended": false, "terminated": 0, "message": e })
            }
        }
    }
}

// `truthy()`: a form's box, or a boolean.
fn truthy(value: &Json) -> bool {
    match value {
        Json::Bool(on) => *on,
        Json::String(text) => {
            ["true", "on", "1", "yes"].contains(&text.as_str())
        }
        Json::Number(n) => n.as_f64() == Some(1.0),
        _ => false,
    }
}
