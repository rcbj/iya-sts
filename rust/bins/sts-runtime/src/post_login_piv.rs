// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PIV CERTIFICATES' ACTIVITY AFTER A SIGN-IN
//! (`common/post_login_piv.ts`): a person who holds a slot certificate of
//! this realm is asked for a new one where a classical authority signed it
//! and a post-quantum one would sign the next, where it is about to lapse,
//! or (`pivTarget` `rekey`) where its key is classical.
//!
//! What a new certificate replaces is revoked at the FIRST SIGN-IN with the
//! new one, and not at its issue: it has to be written to the card yet, and
//! a person whose import fails would be left with a card that signs nobody
//! in. `piv.supersedes` says, by the new serial, what goes.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Map, Value as Json};
use sts_authn_api::ports::PivReissue;
use sts_authn_api::post_login::{Activity, Reason, PIV_REISSUE};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{expiry_field, RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_credentials::js::{string_or, truthy_opt};
use sts_enroll::core::{normal_serial, Core, Entry};
use sts_enroll::wiring::Families;
use sts_pki::x509::details::{pqc_of, pqc_of_signature};

use crate::family_piv::{enrol_slot, SlotAsk};

/// Each slot's profile, in the order the step draws them.
const SLOTS: [(&str, &str); 4] = [
    ("9a", "piv-auth"),
    ("9c", "piv-sign"),
    ("9d", "piv-key-management"),
    ("9e", "piv-card-auth"),
];

/// A key-management key cannot sign a certificate request, so no new one is
/// asked of its slot.
const KEY_MANAGEMENT: &str = "9d";

const DAY_MS: f64 = 86_400_000.0;

/// The activity.
pub struct PivActivity {
    itself: Weak<PivActivity>,
    /// The enrolment core, which is built after the sign-in.
    enroll: OnceLock<Weak<Families>>,
    authority: OnceLock<Arc<sts_pki::authority::Authority>>,
    settings: Arc<Settings>,
    audit: Arc<sts_audit::AuditLog>,
    units: Arc<unit::Units>,
    supersedes: RealmMap<Json>,
}

fn is_signing_pq(marked: &Json) -> bool {
    matches!(marked["kind"].as_str(), Some("pq" | "composite"))
}

fn number(rules: &Json, row: &str, otherwise: f64) -> f64 {
    let held = rules[row].as_f64().filter(|n| *n != 0.0);
    held.unwrap_or(otherwise)
}

fn time_of(text: &Json) -> f64 {
    let read =
        chrono::DateTime::parse_from_rfc3339(text.as_str().unwrap_or_default());
    read.map_or(f64::NAN, |at| at.timestamp_millis() as f64)
}

impl PivActivity {
    /// Declares its store, under Node's name, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        settings: Arc<Settings>,
        audit: Arc<sts_audit::AuditLog>,
        units: Arc<unit::Units>,
    ) -> Arc<PivActivity> {
        let spec = StoreSpec {
            tombstone: true,
            expires_at: Some(expiry_field(Some("expiresAt"), 1.0)),
            ..StoreSpec::persisted("piv.supersedes")
        };
        Arc::new_cyclic(|itself| PivActivity {
            itself: itself.clone(),
            units,
            enroll: OnceLock::new(),
            authority: OnceLock::new(),
            settings,
            audit,
            supersedes: RealmMap::new(lifecycle, handles, spec),
        })
    }

    /// What it issues with, once that is made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issues_with(
        &self,
        families: &Arc<Families>,
        authority: &Arc<sts_pki::authority::Authority>,
    ) {
        if self.enroll.set(Arc::downgrade(families)).is_err()
            || self.authority.set(authority.clone()).is_err()
        {
            tracing::debug!("post-login: the enrolment was already given.");
        }
    }

    fn families(&self) -> Result<Arc<Families>, String> {
        self.enroll
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| "the enrolment is not running".to_string())
    }

    // `issuerIsPostQuantum()`: the realm's EST issuer as built, or as a
    // build would make it.
    fn has_pq_issuer(&self) -> Result<bool, String> {
        let pki = self.authority.get().ok_or_else(|| {
            "the certificate authority is not here".to_string()
        })?;
        let built = pki.describe_issuer(&realm::current_id(), "est");
        let algorithm = built
            .map(|ca| string_or(ca.get("keyAlg"), ""))
            .filter(|alg| !alg.is_empty())
            .unwrap_or_else(|| {
                let set = self.settings.value_of("pki.keyAlgorithm");
                set.as_str().to_string()
            });
        let pqc = sts_pki::x509::details::pqc_of_algorithm(&algorithm);
        Ok(is_signing_pq(&pqc))
    }

    // Why the certificate of one slot is due to be replaced.
    fn reason_for(
        &self,
        slot: &str,
        held: &Json,
        rules: &Json,
        has_pq_issuer: bool,
    ) -> Option<&'static str> {
        let pem = string_or(held.get("certificatePem"), "");
        if rules["pivTarget"] == "rekey" {
            let is_moved = matches!(
                pqc_of(&pem)["kind"].as_str(),
                Some("pq" | "composite" | "kem")
            );
            return (slot != KEY_MANAGEMENT && !is_moved)
                .then_some("classical-subject");
        }
        let trigger = rules["pivTrigger"].as_str().unwrap_or("both");
        if trigger != "expiring"
            && has_pq_issuer
            && !is_signing_pq(&pqc_of_signature(&pem))
        {
            return Some("classical-issuer");
        }
        let left = time_of(&held["notAfter"]) - now();
        let window = number(rules, "pivRenewDays", 30.0).max(1.0) * DAY_MS;
        (trigger != "classical-issuer" && left < window).then_some("expiring")
    }

    // Revokes what a certificate replaces: the audit row of it, to be told
    // once the revocation is stored. What could not be revoked is tried
    // again at the next sign-in.
    fn supersede(
        &self,
        core: &Core,
        username: &str,
        serial: &str,
        row: &Json,
    ) -> Option<Json> {
        let mut revoked = 0;
        let mut left = 0;
        let replaced: Vec<String> = row["replaces"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| string_or(Some(one), ""))
            .collect();
        let whose = Entry::new("person", username);
        for old in &replaced {
            let found = core.find_enrolled(old, None);
            if found.is_none_or(|one| truthy_opt(one.record.get("revoked"))) {
                continue;
            }
            match core.revoke_enrolled(
                old,
                "superseded",
                username,
                Some(&whose),
                None,
                true,
            ) {
                Ok(_) => revoked += 1,
                Err(no) => {
                    left += 1;
                    tracing::error!(
                        "{}post-login: certificate {old} of \"{username}\", \
                         superseded by {serial}, could not be revoked ({}); \
                         the next sign-in with {serial} tries again.",
                        tag(codes::STS_PIV_0038),
                        no.sentence
                    );
                }
            }
        }
        if left == 0 {
            self.supersedes.delete(serial);
        }
        (revoked > 0).then(|| {
            let profile = string_or(row.get("profile"), "PIV");
            json!({
                "action": "piv.superseded", "outcome": "success",
                "actor": username, "target": username, "channel": "http",
                "summary": format!("{username}'s new {profile} certificate \
                    {serial} was used to sign in, so the certificate it \
                    replaces was revoked (superseded)"),
                "detail": { "serialHex": serial, "replaces": replaced,
                    "profile": string_or(row.get("profile"), ""),
                    "slot": string_or(row.get("slot"), "") } })
        })
    }
}

fn now() -> f64 {
    sts_core::time::now_ms_f64()
}

impl Activity for PivActivity {
    fn id(&self) -> &'static str {
        PIV_REISSUE
    }

    fn turned_on(&self, profile: &Json) -> Json {
        let mut out = profile.clone();
        out["pivEnabled"] = json!(true);
        out
    }

    fn timing(&self, rules: &Json) -> (f64, f64) {
        (
            number(rules, "pivSnoozeDays", 7.0),
            number(rules, "pivGraceDays", 0.0),
        )
    }

    fn due(
        &self,
        username: &str,
        rules: &Json,
        _application: &str,
    ) -> Result<Option<Reason>, String> {
        let families = self.families()?;
        let core = &families.core;
        // Newest first.
        let held = core.enrolled_of(&Entry::new("person", username));
        let allowed = core.allowed_profiles("est", None);
        let has_pq_issuer = !held.is_empty() && self.has_pq_issuer()?;
        let named = rules["pivSlots"].as_str().map(str::to_lowercase);
        let is_named = |slot: &str| {
            named.as_deref().is_none_or(|all| {
                all.split([' ', ',']).any(|one| one.trim() == slot)
            })
        };
        let slots: Vec<Json> = SLOTS
            .iter()
            .filter(|(slot, _)| is_named(slot))
            .filter(|(_, profile)| allowed.iter().any(|p| p == profile))
            .filter_map(|(slot, profile)| {
                let newest = held.iter().find(|one| {
                    one["profile"] == *profile
                        && !truthy_opt(one.get("revoked"))
                        && time_of(&one["notAfter"]) > now()
                })?;
                let why =
                    self.reason_for(slot, newest, rules, has_pq_issuer)?;
                Some(json!({ "slot": slot, "profile": profile,
                             "serialHex": string_or(newest.get("serialHex"), ""),
                             "notAfter": string_or(newest.get("notAfter"), ""),
                             "reason": why }))
            })
            .collect();
        // The first of them where a classical issuer is among the reasons.
        let reasons = ["classical-subject", "classical-issuer", "expiring"];
        let reason = reasons
            .iter()
            .find(|why| slots.iter().any(|one| one["reason"] == **why));
        Ok(reason.map(|reason| Reason {
            reason: (*reason).to_string(),
            enforceable: true,
            method: if rules["pivTarget"] == "rekey" {
                "rekey"
            } else {
                "reissue"
            }
            .to_string(),
            fallback: "none".to_string(),
            facts: Map::from_iter([("slots".to_string(), json!(slots))]),
        }))
    }
}

impl PivReissue for PivActivity {
    fn can_issue(&self, profile: &str) -> bool {
        self.families().is_ok_and(|families| {
            let allowed = families.core.allowed_profiles("est", None);
            allowed.iter().any(|one| one == profile)
        })
    }

    fn enrol<'a>(
        &'a self,
        username: &'a str,
        due: &'a Json,
        body: &'a Map<String, Json>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Json, (ErrorCode, String)>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let slot = string_or(body.get("slot"), "").to_lowercase();
            let slots = due["slots"].as_array().into_iter().flatten();
            let Some(wanted) = slots.into_iter().find(|s| s["slot"] == slot)
            else {
                let shown: String = slot.chars().take(8).collect();
                return Err((
                    codes::STS_AUTHN_0620,
                    format!(
                        "This step does not ask for a certificate in slot \
                         \"{shown}\"."
                    ),
                ));
            };
            let profile = string_or(wanted.get("profile"), "");
            if !self.can_issue(&profile) {
                return Err((
                    codes::STS_AUTHN_0621,
                    format!(
                        "This realm no longer enrols the {profile} profile \
                         (est.allowedProfiles)."
                    ),
                ));
            }
            let families =
                self.families().map_err(|e| (codes::STS_AUTHN_0621, e))?;
            let record = enrol_slot(
                &families.core,
                SlotAsk {
                    username,
                    actor: username,
                    is_admin: false,
                    profile: &profile,
                    csr: &string_or(body.get("csr"), ""),
                    slot_pem: &string_or(body.get("slotPem"), ""),
                    attestation_pem: &string_or(body.get("attestationPem"), ""),
                    via: "post-login:piv",
                },
            )
            .await
            .map_err(|no| (no.code, no.sentence))?;
            let fresh = normal_serial(&string_or(record.get("serialHex"), ""));
            let old = normal_serial(&string_or(wanted.get("serialHex"), ""));
            if !fresh.is_empty() && !old.is_empty() && fresh != old {
                let at = sts_enroll::core::iso(now());
                self.supersedes.set(
                    &fresh,
                    json!({ "username": username, "profile": profile,
                            "slot": slot, "replaces": [old],
                            "expiresAt": string_or(wanted.get("notAfter"), ""),
                            "at": at }),
                );
                self.audit.audit(&json!({
                    "action": "piv.reissued", "outcome": "success",
                    "actor": username, "target": username, "channel": "http",
                    "summary": format!("{username} enrolled a new {profile} \
                        certificate ({fresh}) for slot {slot} after signing \
                        in; {old} is revoked when the new one is first used"),
                    "detail": { "slot": slot, "profile": profile,
                        "serialHex": fresh, "replaces": old,
                        "reason": string_or(wanted.get("reason"), "") } }));
            }
            Ok(
                json!({ "slot": slot, "profile": profile, "serialHex": fresh,
                "certificatePem": string_or(record.get("certificatePem"), ""),
                "chainPem": record["chainPem"],
                "command": format!("ykman piv certificates import {slot} \
                                    certificate.pem") }),
            )
        })
    }

    // Hot path (every sign-in with a certificate): no span.
    fn certificate_used(&self, username: &str, serial: &str) {
        let serial = normal_serial(serial);
        let Some(row) = self.supersedes.get(&serial) else {
            return;
        };
        if row["username"] != username {
            tracing::warn!(
                "{}post-login: certificate {serial} replaces a certificate \
                 of \"{}\" and was used by \"{username}\"; nothing is \
                 revoked.",
                tag(codes::STS_PIV_0039),
                string_or(row.get("username"), "")
            );
            return;
        }
        let Some(activity) = self.itself.upgrade() else {
            return;
        };
        let username = username.to_string();
        let ambient = realm::current();
        unit::background(
            "a replaced certificate's end is no part of the sign-in that \
             used the new one",
            realm::run(ambient, async move {
                let work = async {
                    let families = activity.families()?;
                    let core = &families.core;
                    Ok(activity.supersede(core, &username, &serial, &row))
                };
                let ended =
                    activity.units.run("piv.superseded", work, Result::is_ok);
                let why: String = match ended.await {
                    unit::Ended::Committed(Ok(told)) => {
                        if let Some(told) = told {
                            activity.audit.audit(&told);
                        }
                        return;
                    }
                    unit::Ended::Committed(Err(why))
                    | unit::Ended::RolledBack(Err(why)) => why,
                    unit::Ended::RolledBack(Ok(_)) => "put back".to_string(),
                    unit::Ended::Refused(_, refusal) => refusal.to_string(),
                };
                tracing::error!(
                    "{}post-login: what certificate {serial} replaces was \
                     not revoked, and is at the next sign-in with it: {why}.",
                    tag(codes::STS_PIV_0038)
                );
            }),
        );
    }
}
