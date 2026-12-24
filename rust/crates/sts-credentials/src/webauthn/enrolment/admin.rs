// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PASSKEY AN ADMINISTRATOR ENROLS FOR SOMEBODY ELSE (#945):
//! `beginAdminKeyEnrolment()` and `confirmAdminKeyEnrolment()` of
//! `common/credentials.ts`, over the one writer every other door uses.
//!
//! The ceremony runs in the administrator's own browser against an
//! authenticator they hand over afterwards, so its challenge is bound to
//! both of them: the pending record is kept under the administrator and the
//! person. It is short-lived, and it is spent by the first finish whatever
//! that finish comes to. The challenge is claimed across the cluster before
//! anything is verified, so two finishes of one ceremony that reach two
//! nodes register one passkey.

use super::*;

/// The claim scope of a challenge (`ADMIN_ENROLMENT_SCOPE`).
const ADMIN_ENROLMENT_SCOPE: &str = "authn.webauthn-admin-enrolment";
/// `ADMIN_ENROLMENT_TTL_MS`: the administrator is at the console with the
/// authenticator in hand.
const ADMIN_ENROLMENT_TTL_MS: f64 = 5.0 * 60.0 * 1000.0;

/// `credentials.pendingAdminKeys`, under Node's persist name: the begin and
/// the finish can land on two nodes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn declare_pending_admin_keys(
    lifecycle: &Arc<RealmLifecycle>,
    handles: &Arc<StoreHandles>,
) -> RealmMap<Json> {
    RealmMap::new(
        lifecycle,
        handles,
        StoreSpec {
            retain: Retain::Age,
            expires_at: Some(expiry_field(Some("expires"), 1.0)),
            ..StoreSpec::persisted("credentials.pendingAdminKeys")
        },
    )
}

/// `adminEnrolmentKey(admin, username)`: joined by a character neither name
/// may hold, which the callers have refused before this is asked.
fn pending_key(admin: &str, username: &str) -> String {
    format!(
        "{}\n{}",
        js::trim(admin).to_lowercase(),
        js::trim(username).to_lowercase()
    )
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| (c as u32) <= 0x1f || c as u32 == 0x7f)
}

impl KeyDoors {
    /// `beginAdminKeyEnrolment(username, admin, { kind, lane })`. `admin` is
    /// `{ username, sub }`, the person whose access token asked.
    #[tracing::instrument(level = "debug", skip(self, admin, opts))]
    pub fn begin_admin_key_enrolment(
        &self,
        username: &str,
        admin: &Json,
        opts: &Json,
    ) -> Verdict {
        let name = js::trim(username).to_string();
        let Some(by) = enrolled_by_of(admin) else {
            return reasoned(
                codes::STS_AUTHN_0445,
                "admin",
                "An administrator's enrolment names the administrator, and \
                 this request names nobody: it carried no access token whose \
                 subject is a person. Sign in to the console and try again.",
            );
        };
        if !self.d.ports.writes_keys() {
            return errors(
                codes::STS_AUTHN_0059,
                "No credential store is installed, so a security key cannot \
                 be enrolled.",
            );
        }
        if name.is_empty() || !self.d.credentials.entry_exists(&name) {
            let shown: String = name.chars().take(80).collect();
            return reasoned(
                codes::STS_AUTHN_0441,
                "person",
                &format!(
                    "There is nobody called \"{shown}\" in this realm's \
                     directory, so there is nobody to enrol a passkey for."
                ),
            );
        }
        self.d.profile.select(&name);
        if !self.d.profile.admin_enrolment_allowed() {
            return reasoned(
                codes::STS_AUTHN_0440,
                "admin-enrolment",
                ADMIN_ENROLMENT_OFF,
            );
        }
        let allowed = self.d.rules.enrolment_allowed();
        if !allowed.ok() {
            return errors(
                allowed.code.unwrap_or(codes::STS_AUTHN_0044),
                &why_of(&allowed),
            );
        }
        let lane = self
            .d
            .rules
            .enrolment_lane(&js::string_or_empty(opts.get("lane")));
        let lane_allowed = self.d.rules.lane_refusal(&lane);
        if !lane_allowed.ok() {
            return reasoned(
                lane_allowed.code.unwrap_or(codes::STS_AUTHN_0351),
                "lane",
                &why_of(&lane_allowed),
            );
        }
        let held = self.d.credentials.keys_of(&name);
        if held.len() as f64 >= self.d.rules.max_keys_per_person() {
            return errors(
                codes::STS_AUTHN_0067,
                &format!(
                    "{name} already holds {} security key(s), which is the \
                     most this realm allows (webauthn.maxKeysPerPerson). \
                     Remove one first.",
                    held.len()
                ),
            );
        }
        self.sweep_pending_admin();
        let record = self.admin_pending(&name, &by, &lane, &held, opts);
        let admin_name = js::string_or_empty(by.get("username"));
        self.d
            .pending_admin
            .in_realm(&self.realm())
            .set(&pending_key(&admin_name, &name), record.clone());
        tracing::info!(
            "credentials: {admin_name} started enrolling a passkey for \
             {name}{}, in their own browser. {} authenticator(s) already \
             enrolled are excluded.",
            if lane == PRIMARY_LANE {
                String::new()
            } else {
                format!(" in the {lane} lane")
            },
            record["exclude"].as_array().map_or(0, Vec::len)
        );
        let expires = js::number_opt(record.get("expires"));
        Verdict::of(json!({ "ok": true, "enrolmentId": record["id"],
            "challenge": record["challenge"], "kind": record["kind"],
            "lane": lane, "userHandle": record["userHandle"],
            "exclude": record["exclude"], "algorithms": record["offered"],
            "expiresAt": sts_pki::foreign::iso_ms(expires as i64) }))
    }

    fn admin_pending(
        &self,
        name: &str,
        by: &Json,
        lane: &str,
        held: &[Json],
        opts: &Json,
    ) -> Json {
        let asked_kind = js::string_or_empty(opts.get("kind"));
        let known = self.d.rules.authenticator_kinds().contains(&asked_kind);
        let mut handle = self.user_handle_of(name, true, lane);
        if handle.is_empty() {
            handle = self.new_user_handle();
        }
        let exclude: Vec<Json> = held
            .iter()
            .filter(|key| crate::evidence::key_lane(key) == lane)
            .map(|key| key["credentialId"].clone())
            .collect();
        let offered: Vec<Json> = self
            .d
            .rules
            .algorithm_ids(lane, false)
            .iter()
            .map(|id| js::num(*id))
            .collect();
        // The person's own time to live where that is the shorter one.
        let own = self.key_enrolment_ttl_ms();
        let ttl = if own < ADMIN_ENROLMENT_TTL_MS {
            own
        } else {
            ADMIN_ENROLMENT_TTL_MS
        };
        let now = self.now();
        json!({
            "id": b64u(&self.d.env.random_bytes(24)), "username": name,
            "admin": by["username"],
            "challenge": b64u(&self.d.env.random_bytes(32)),
            "kind": if known { asked_kind } else { String::new() },
            "lane": lane, "label": "", "userHandle": handle,
            "exclude": exclude, "offered": offered,
            "enrolledBy": { "username": by["username"], "sub": by["sub"],
                            "at": 0 },
            "issuedAt": js::num(now), "expires": js::num(now + ttl),
        })
    }

    fn sweep_pending_admin(&self) {
        let now = self.now();
        self.d
            .pending_admin
            .in_realm(&self.realm())
            .retain(|_, held| js::number_opt(held.get("expires")) >= now);
    }

    /// `abandonAdminKeyEnrolment(admin, username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn abandon_admin_key_enrolment(&self, admin: &str, username: &str) {
        if has_control(admin) || has_control(username) {
            tracing::debug!(
                "credentials: a name no person holds has no enrolment."
            );
            return;
        }
        self.d
            .pending_admin
            .in_realm(&self.realm())
            .delete(&pending_key(admin, username));
    }

    /// `confirmAdminKeyEnrolment(username, admin, enrolmentId, credential,
    /// { origin, rpId })`, with the ceremony's row recorded however it ends.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn confirm_admin_key_enrolment(
        &self,
        username: &str,
        admin: &Json,
        enrolment_id: &str,
        credential: &Json,
        opts: &Json,
    ) -> Verdict {
        let name = js::trim(username).to_string();
        let by = enrolled_by_of(admin);
        let held = by.as_ref().and_then(|by| {
            self.sweep_pending_admin();
            let admin_name = js::string_or_empty(by.get("username"));
            self.d
                .pending_admin
                .in_realm(&self.realm())
                .get(&pending_key(&admin_name, &name))
        });
        let answer = match (&by, &held) {
            (None, _) => reasoned(
                codes::STS_AUTHN_0445,
                "admin",
                "An administrator's enrolment names the administrator, and \
                 this request names nobody.",
            ),
            (Some(_), None) => {
                let shown: String = name.chars().take(80).collect();
                reasoned(
                    codes::STS_AUTHN_0442,
                    "expired",
                    &format!(
                        "There is no enrolment of yours in progress for \
                         {shown}: it expired, it was already finished, or it \
                         was begun by another administrator. Start again."
                    ),
                )
            }
            (Some(by), Some(held)) => {
                self.check_admin_key_enrolment(
                    &name,
                    by,
                    held,
                    enrolment_id,
                    credential,
                    opts,
                )
                .await
            }
        };
        self.note_admin_ceremony(&name, held.as_ref(), credential, &answer);
        answer
    }

    async fn check_admin_key_enrolment(
        &self,
        name: &str,
        by: &Json,
        held: &Json,
        enrolment_id: &str,
        credential: &Json,
        opts: &Json,
    ) -> Verdict {
        let admin_name = js::string_or_empty(by.get("username"));
        // Spent before anything is looked at.
        self.abandon_admin_key_enrolment(&admin_name, name);
        if enrolment_id != js::string_or_empty(held.get("id")) {
            return reasoned(
                codes::STS_AUTHN_0443,
                "mismatch",
                "That enrolment is not the one in progress, so nothing was \
                 registered and the one in progress is cancelled. Start \
                 again.",
            );
        }
        let claimed = self
            .d
            .ports
            .claim(
                ADMIN_ENROLMENT_SCOPE,
                &js::string_or_empty(held.get("challenge")),
                ADMIN_ENROLMENT_TTL_MS,
                &self.realm(),
            )
            .await;
        if claimed["ok"] != json!(true) {
            return self.admin_claim_refused(name, &claimed);
        }
        self.d.profile.select(name);
        let sub = match js::string_or_empty(by.get("sub")) {
            none if none.is_empty() => held["enrolledBy"]["sub"].clone(),
            sub => json!(sub),
        };
        let mut pending = held.clone();
        pending["enrolledBy"] = json!({ "username": admin_name, "sub": sub,
                                        "at": js::num(self.now()) });
        let stored = match self
            .verify_key_registration(name, &pending, credential, opts)
            .await
        {
            Ok(stored) => stored,
            Err(refusal) => return refusal,
        };
        if !stored.ok() {
            let reason = match stored.reason() {
                "" => "refused".to_string(),
                reason => reason.to_string(),
            };
            return coded(
                stored.code.unwrap_or(codes::STS_AUTHN_0068),
                json!({ "ok": false, "reason": reason,
                        "errors": stored.value["errors"] }),
            );
        }
        let count = self.d.credentials.keys_of(name).len();
        tracing::info!(
            "credentials: {admin_name} enrolled a passkey for {name}. They \
             now hold {count}."
        );
        Verdict::of(json!({ "ok": true, "username": name,
            "credentialId": stored.value["credentialId"],
            "lane": held["lane"], "enrolledBy": pending["enrolledBy"],
            "held": count }))
    }

    fn admin_claim_refused(&self, name: &str, claimed: &Json) -> Verdict {
        if claimed["reason"] == json!("used") {
            tracing::warn!(
                "credentials: an administrator's passkey enrolment for \
                 {name} was REFUSED: its challenge had already been answered, \
                 by another node or a request racing this one."
            );
            return reasoned(
                codes::STS_AUTHN_0443,
                "replay",
                "That enrolment has already been answered. Start again.",
            );
        }
        let why = claimed.get("why").filter(|w| js::truthy(w));
        tracing::error!(
            "{}credentials: whether the challenge of an administrator's \
             passkey enrolment for {name} was already answered could not be \
             asked ({}), so it was refused.",
            tag(codes::STS_AUTHN_0444),
            js::string_or_empty(why.or(claimed.get("reason")))
        );
        reasoned(
            codes::STS_AUTHN_0444,
            "store",
            "The passkey could not be registered just now. Start again.",
        )
    }

    fn note_admin_ceremony(
        &self,
        name: &str,
        held: Option<&Json>,
        credential: &Json,
        answer: &Verdict,
    ) {
        let nothing = Json::Null;
        let held = held.unwrap_or(&nothing);
        let ok = answer.ok();
        let made = js::string_or_empty(answer.value.get("credentialId"));
        let key = self
            .d
            .credentials
            .keys_of(name)
            .into_iter()
            .find(|key| {
                ok && js::string_or_empty(key.get("credentialId")) == made
            })
            .unwrap_or_default();
        let lane = js::string_or_empty(held.get("lane"));
        let issued = js::number_opt(held.get("issuedAt"));
        let offered = match &held["offered"] {
            Json::Null => json!([]),
            offered => offered.clone(),
        };
        self.d.ports.ceremony(&json!({
            "ceremony": "registration", "door": "admin-enrolment",
            "username": name, "lane": lane_or_primary(&lane),
            "outcome": if ok { "success" } else { "refused" },
            "errorCode": if ok { "" } else { answer.code_text() },
            "offered": offered,
            "algorithm": if ok {
                Credentials::key_algorithm(&key)["name"].clone()
            } else {
                json!("")
            },
            "posted": credential, "attestation": key["attestation"],
            "issuedAt": js::num(if issued.is_nan() { 0.0 } else { issued }),
        }));
    }
}
