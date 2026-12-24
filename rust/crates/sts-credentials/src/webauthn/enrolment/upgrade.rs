// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLASSICAL PASSKEY UPGRADED TO AN ML-DSA ONE (#939):
//! `beginKeyUpgrade()`, `proveKeyUpgrade()` and `confirmKeyUpgrade()` of
//! `common/credentials.ts`, on the one pending record an enrolment uses.
//!
//! The classical key is proved first, over a challenge of its own that is
//! spent across the cluster, and only a proven upgrade arms a registration:
//! made in place, the new credential takes the old one's user handle, so the
//! authenticator replaces the old one as soon as it makes the new one, and
//! before this service has seen it. The classical key's row is written by
//! nothing before the one write that replaces it, so a refusal leaves it.

use super::*;
use crate::webauthn::ceremony::{verify_assertion, AssertionInput};
use sts_core::sentence::Sentence;

/// What the write does to the classical key's row.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// The new key in its place, under its name.
    Replace,
    /// The new key beside it, in the post-quantum lane.
    Alongside,
}

impl Mode {
    // Hot path (a name): no span.
    pub(super) fn name(self) -> &'static str {
        match self {
            Mode::Replace => "replace",
            Mode::Alongside => "alongside",
        }
    }
}

/// The key a registration upgrades.
pub(super) struct Upgrade {
    pub credential_id: String,
    pub mode: Mode,
}

fn id_of(key: &Json) -> String {
    js::string_or_empty(key.get("credentialId"))
}

fn algorithm_of(key: &Json) -> String {
    js::string_or_empty(Credentials::key_algorithm(key).get("name"))
}

fn is_classical(key: &Json) -> bool {
    Credentials::key_algorithm(key)["postQuantum"] != json!(true)
}

fn said(code: ErrorCode, reason: &str, key: &str) -> Verdict {
    told(code, reason, Sentence::say(key, &[]))
}

fn told(code: ErrorCode, reason: &str, why: Sentence) -> Verdict {
    let mut value = json!({ "ok": false, "reason": reason });
    Sentence::put(&[why], &mut value);
    coded(code, value)
}

impl KeyDoors {
    fn held_key(&self, name: &str, id: &str) -> Option<Json> {
        let keys = self.d.credentials.keys_of(name);
        keys.into_iter().find(|key| id_of(key) == id)
    }

    fn upgrade_mode(&self) -> Mode {
        if self.d.rules.alongside_classical() {
            Mode::Alongside
        } else {
            Mode::Replace
        }
    }

    // `keyUpgradeRefusal(username, key, mode)`.
    fn upgrade_problem(
        &self,
        name: &str,
        key: Option<&Json>,
        mode: Mode,
    ) -> Option<Verdict> {
        const WHAT: &str = "upgrade";
        let realm = self.d.rules.upgrade_refusal();
        if !realm.ok() {
            return Some(coded(
                realm.code.unwrap_or(codes::STS_AUTHN_0450),
                json!({ "ok": false, "reason": WHAT,
                        "errors": [realm.value["why"]] }),
            ));
        }
        let Some(key) = key else {
            return Some(told(
                codes::STS_AUTHN_0451,
                WHAT,
                Sentence::say(
                    "refusals.passkey.upgradeNotTheirs",
                    &[("name", name.into())],
                ),
            ));
        };
        if !is_classical(key) {
            return Some(told(
                codes::STS_AUTHN_0452,
                WHAT,
                Sentence::say(
                    "refusals.passkey.upgradeAlreadyPq",
                    &[("algorithm", algorithm_of(key).into())],
                ),
            ));
        }
        if self.has_successor(name, key) {
            return Some(said(
                codes::STS_AUTHN_0453,
                WHAT,
                "refusals.passkey.upgradeDone",
            ));
        }
        let allowed = self.d.rules.enrolment_allowed();
        if !allowed.ok() {
            return Some(coded(
                allowed.code.unwrap_or(codes::STS_AUTHN_0044),
                json!({ "ok": false, "reason": WHAT,
                        "errors": [allowed.value["why"]] }),
            ));
        }
        let held = self.d.credentials.keys_of(name).len();
        let is_full = held as f64 >= self.d.rules.max_keys_per_person();
        (mode == Mode::Alongside && is_full).then(|| {
            told(
                codes::STS_AUTHN_0067,
                WHAT,
                Sentence::say(
                    "refusals.passkey.upgradeAtCap",
                    &[("count", held.to_string().into())],
                ),
            )
        })
    }

    // Whether the key was upgraded beside another that is still held.
    fn has_successor(&self, name: &str, key: &Json) -> bool {
        let to = js::string_or_empty(
            key.get("upgradedTo").filter(|to| js::truthy(to)),
        );
        !to.is_empty() && self.held_key(name, &to).is_some()
    }

    /// The key a write upgrades, as it is NOW and not as it was at the
    /// proof. Gone or upgraded meanwhile, nothing is written: a key added
    /// in the place of one nobody holds is a registration nobody began.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn upgraded_key(
        &self,
        name: &str,
        upgrade: &Upgrade,
    ) -> Result<Json, Verdict> {
        self.held_key(name, &upgrade.credential_id)
            .filter(|key| {
                is_classical(key)
                    && (upgrade.mode == Mode::Replace
                        || !self.has_successor(name, key))
            })
            .ok_or_else(|| {
                tracing::info!(
                    "credentials: the passkey upgrade of {name} found the \
                     classical passkey gone or already upgraded at the \
                     write; nothing was written."
                );
                said(
                    codes::STS_AUTHN_0457,
                    "upgrade",
                    "refusals.passkey.upgradeGone",
                )
            })
    }

    /// `pendingKeyUpgradeFor(username)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pending_key_upgrade_for(&self, username: &str) -> Option<Json> {
        self.pending_key_enrolment_for(username)
            .filter(|held| js::truthy_opt(held.get("upgrade")))
    }

    /// `beginKeyUpgrade(username, credentialId, { mode })`: the challenge
    /// the classical key proves possession over. In its place where
    /// `in_place` says so, and as the lanes have it otherwise.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn begin_key_upgrade(
        &self,
        username: &str,
        credential_id: &str,
        in_place: bool,
    ) -> Verdict {
        let name = js::trim(username).to_string();
        self.select(&name);
        if !self.d.ports.writes_keys() {
            let why = Sentence::say("refusals.passkey.upgradeNoStore", &[]);
            return coded(
                codes::STS_AUTHN_0059,
                json!({ "ok": false, "errors": [why] }),
            );
        }
        let mode = if in_place {
            Mode::Replace
        } else {
            self.upgrade_mode()
        };
        let key = self.held_key(&name, credential_id);
        if let Some(refused) = self.upgrade_problem(&name, key.as_ref(), mode) {
            return refused;
        }
        let key = key.unwrap_or(Json::Null);
        let previous = algorithm_of(&key);
        // The issuance policy, before any ceremony, with what is known now.
        let asked = json!({ "username": name, "upgrade": {
            "mode": mode.name(), "previousAlgorithm": previous } });
        if let Some(no) = self.d.profile.refusal_for("registration", &asked) {
            let code = js::string_or_empty(no.get("code"));
            return coded(
                sts_core::errors::known(&code).unwrap_or(codes::STS_AUTHN_0044),
                json!({ "ok": false, "reason": "upgrade",
                        "errors": [no["why"]] }),
            );
        }
        self.sweep_pending();
        let id = b64u(&self.d.env.random_bytes(24));
        let challenge = b64u(&self.d.env.random_bytes(32));
        let label: String = key_name(&key).chars().take(60).collect();
        let lane = if mode == Mode::Alongside {
            "pqc"
        } else {
            PRIMARY_LANE
        };
        let kind = if key_group(&key) == "security-key" {
            "security-key"
        } else {
            "passkey"
        };
        let expires = self.now() + self.key_enrolment_ttl_ms();
        self.keep(
            &name,
            json!({
                "id": id, "username": name, "challenge": challenge,
                "kind": kind, "lane": lane, "classicalOnly": false,
                "label": label, "userHandle": "", "exclude": [],
                "upgrade": { "credentialId": id_of(&key),
                    "mode": mode.name(), "phase": "proof",
                    "previousAlgorithm": previous, "provenAt": 0 },
                "issuedAt": js::num(self.now()), "expires": js::num(expires),
            }),
        );
        tracing::info!(
            "credentials: {name} began upgrading a {previous} passkey to a \
             post-quantum one ({}).",
            mode.name()
        );
        Verdict::of(json!({ "ok": true, "upgradeId": id,
            "challenge": challenge, "credentialId": id_of(&key),
            "mode": mode.name(), "lane": lane, "previousAlgorithm": previous,
            "expiresAt": sts_pki::foreign::iso_ms(expires as i64) }))
    }

    fn keep(&self, name: &str, record: Json) {
        let pending = self.d.pending.in_realm(&self.realm());
        pending.set(&name.to_lowercase(), record);
    }

    // `upgradeInHand(name, upgradeId, phase)`.
    fn upgrade_in_hand(
        &self,
        name: &str,
        id: &str,
        phase: &str,
    ) -> Result<Json, Verdict> {
        let held = self
            .pending_key_upgrade_for(name)
            .filter(|held| held["id"] == id)
            .ok_or_else(|| {
                said(
                    codes::STS_AUTHN_0454,
                    "expired",
                    "refusals.passkey.upgradeNotInProgress",
                )
            })?;
        if held["upgrade"]["phase"] != phase {
            let why = if phase == "proof" {
                "refusals.passkey.upgradeProofDone"
            } else {
                "refusals.passkey.upgradeProofFirst"
            };
            return Err(said(codes::STS_AUTHN_0456, "mismatch", why));
        }
        Ok(held)
    }

    /// `proveKeyUpgrade(username, upgradeId, assertion, { origin, rpId,
    /// application })`: the classical key's assertion verified and spent,
    /// and the registration armed. A refused proof drops the upgrade.
    #[tracing::instrument(level = "debug", skip(self, assertion, opts))]
    pub async fn prove_key_upgrade(
        &self,
        username: &str,
        upgrade_id: &str,
        assertion: &Json,
        opts: &Json,
    ) -> Verdict {
        let name = js::trim(username).to_string();
        let held = match self.upgrade_in_hand(&name, upgrade_id, "proof") {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let of = js::string_or_empty(held["upgrade"].get("credentialId"));
        let key = self.held_key(&name, &of);
        let (answer, algorithm) = match self
            .proved(&name, &held, key.as_ref(), assertion, opts)
            .await
        {
            Ok((armed, algorithm)) => (Verdict::of(armed), algorithm),
            Err(refused) => {
                self.abandon_key_enrolment(&name);
                (refused, String::new())
            }
        };
        // The ceremony's row, however it ends.
        let is_ok = answer.ok();
        self.d.ports.ceremony(&json!({
            "ceremony": "assertion", "door": "upgrade", "username": name,
            "lane": key.as_ref().map_or(PRIMARY_LANE.to_string(),
                crate::evidence::key_lane),
            "outcome": if is_ok { "success" } else { "refused" },
            "errorCode": if is_ok { "" } else { answer.code_text() },
            "offered": key.iter().map(algorithm_of).collect::<Vec<_>>(),
            "algorithm": algorithm, "posted": assertion,
            "application": js::string_or_empty(opts.get("application")),
            "issuedAt": held["issuedAt"],
        }));
        answer
    }

    async fn proved(
        &self,
        name: &str,
        held: &Json,
        key: Option<&Json>,
        assertion: &Json,
        opts: &Json,
    ) -> Result<(Json, String), Verdict> {
        let no = |code: ErrorCode, why: &str| reasoned(code, "proof", why);
        let Some(key) = key else {
            return Err(no(
                codes::STS_AUTHN_0457,
                "The passkey you were upgrading is no longer registered, so \
                 nothing was changed.",
            ));
        };
        let response = &assertion["response"];
        let text = |of: &Json, name: &str| {
            js::string_or_empty(of.get(name).filter(|v| js::truthy(v)))
        };
        let error = text(assertion, "error");
        if !error.is_empty()
            || text(response, "authenticatorData").is_empty()
            || text(response, "signature").is_empty()
        {
            let named = match error.as_str() {
                "" => String::new(),
                error => format!(" ({error})"),
            };
            return Err(no(
                codes::STS_AUTHN_0455,
                &format!(
                    "Your browser did not use the passkey{named}. Nothing \
                     was changed; start the upgrade again when you are ready."
                ),
            ));
        }
        let answered = [text(assertion, "rawId"), text(assertion, "id")]
            .into_iter()
            .find(|id| !id.is_empty());
        if answered.as_deref() != Some(id_of(key).as_str()) {
            return Err(no(
                codes::STS_AUTHN_0455,
                "That was a different passkey from the one you are \
                 upgrading. Nothing was changed; start again and use the \
                 passkey you chose.",
            ));
        }
        let rp_id = text(opts, "rpId");
        let expected = self
            .d
            .rules
            .assertion_expectations(key, &rp_id, assertion)
            .map_err(|(code, why)| told(code, "proof", why))?;
        let verdict = verify_assertion(&AssertionInput {
            authenticator_data: text(response, "authenticatorData"),
            client_data_json: text(response, "clientDataJSON"),
            signature: text(response, "signature"),
            expected_challenge: held["challenge"].clone(),
            expected_origin: json!(text(opts, "origin")),
            expected_rp_id: rp_id,
            require_user_verification: expected.user_verification,
            previous_sign_count: Some(js::number_opt(key.get("signCount")))
                .filter(|count| count.is_finite()),
            public_key_jwk: key["publicKeyJwk"].clone(),
            allow_insecure: self.d.rules.insecure_algorithms_allowed(),
            expected_app_id: expected.app_id,
            appid_used: expected.appid_used,
        })
        .map_err(|why| {
            no(
                codes::STS_AUTHN_0027,
                &format!(
                    "The passkey could not be checked: {why}. Nothing was \
                     changed."
                ),
            )
        })?;
        if cloned_key_verdict(&verdict) {
            self.note_key_cloned(
                name,
                &id_of(key),
                &format!(
                    "signature counter {}, last recorded {} (a passkey \
                     upgrade)",
                    js::string(&verdict["signCount"]),
                    js::string(&key["signCount"])
                ),
            );
        }
        if verdict["ok"] != json!(true) {
            return Err(no(
                failure_code_for(&verdict),
                &format!(
                    "The passkey did not verify; this check failed: {}. \
                     Nothing was changed.",
                    failed_checks(&verdict)
                ),
            ));
        }
        let spent = self
            .spend_assertion(&json!({
                "username": name, "credentialId": id_of(key),
                "signCount": verdict["signCount"], "flags": verdict["flags"],
                "challenge": held["challenge"],
                "ttlMs": js::num(self.key_enrolment_ttl_ms()),
            }))
            .await;
        if !spent.ok() {
            let detail = text(&spent.value, "detail");
            return Err(no(
                spent.code.unwrap_or(codes::STS_AUTHN_0182),
                &format!(
                    "The passkey could not be accepted just now ({detail}). \
                     Nothing was changed."
                ),
            ));
        }
        let algorithm = match text(&verdict, "algorithm") {
            named if named.is_empty() => algorithm_of(key),
            named => named,
        };
        Ok((self.arm(name, held, key), algorithm))
    }

    // The registration of a proven upgrade: its challenge, the handle it is
    // made under, and the lane's other keys to exclude.
    fn arm(&self, name: &str, held: &Json, key: &Json) -> Json {
        let lane = js::string_or_empty(held.get("lane"));
        let lane = lane_or_primary(&lane);
        let own = key["userHandle"]
            .as_str()
            .filter(|_| lane != "pqc" && is_user_handle(&key["userHandle"]));
        let handle = own.map_or_else(
            || match self.user_handle_of(name, true, lane) {
                none if none.is_empty() => self.new_user_handle(),
                handle => handle,
            },
            str::to_string,
        );
        let exclude: Vec<String> = self
            .d
            .credentials
            .keys_of(name)
            .iter()
            .filter(|one| crate::evidence::key_lane(one) == lane)
            .map(id_of)
            .filter(|id| *id != id_of(key))
            .collect();
        let challenge = b64u(&self.d.env.random_bytes(32));
        let mut armed = held.clone();
        armed["userHandle"] = json!(handle);
        armed["exclude"] = json!(exclude);
        armed["challenge"] = json!(challenge);
        armed["upgrade"]["phase"] = json!("registration");
        armed["upgrade"]["provenAt"] = js::num(self.now());
        armed["expires"] = js::num(self.now() + self.key_enrolment_ttl_ms());
        self.keep(name, armed);
        tracing::info!(
            "credentials: {name} proved possession of the passkey being \
             upgraded; the post-quantum registration is armed."
        );
        json!({ "ok": true, "challenge": challenge, "userHandle": handle,
                "exclude": exclude, "lane": lane })
    }

    /// `confirmKeyUpgrade(username, upgradeId, credential, { origin, rpId,
    /// application })`: the new passkey verified against ML-DSA only, and
    /// written in the classical one's place or beside it, in one write.
    #[tracing::instrument(level = "debug", skip(self, credential, opts))]
    pub async fn confirm_key_upgrade(
        &self,
        username: &str,
        upgrade_id: &str,
        credential: &Json,
        opts: &Json,
    ) -> Verdict {
        let name = js::trim(username).to_string();
        let held = match self.upgrade_in_hand(&name, upgrade_id, "registration")
        {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let answer = self.upgraded(&name, &held, credential, opts).await;
        let is_ok = answer.ok();
        let written = is_ok
            .then(|| js::string_or_empty(answer.value.get("credentialId")))
            .and_then(|id| self.held_key(&name, &id));
        let offered: Vec<Json> = self
            .d
            .rules
            .upgrade_algorithm_ids()
            .into_iter()
            .map(js::num)
            .collect();
        self.d.ports.ceremony(&json!({
            "ceremony": "registration", "door": "upgrade", "username": name,
            "lane": held["lane"],
            "outcome": if is_ok { "success" } else { "refused" },
            "errorCode": if is_ok { "" } else { answer.code_text() },
            "offered": offered,
            "algorithm": written.as_ref().map(algorithm_of)
                .unwrap_or_default(),
            "posted": credential,
            "attestation": written.as_ref().map(|k| k["attestation"].clone()),
            "application": js::string_or_empty(opts.get("application")),
            "issuedAt": held["upgrade"]["provenAt"],
        }));
        answer
    }

    async fn upgraded(
        &self,
        name: &str,
        held: &Json,
        credential: &Json,
        opts: &Json,
    ) -> Verdict {
        let error = js::string_or_empty(
            credential.get("error").filter(|e| js::truthy(e)),
        );
        let made = &credential["response"];
        if !error.is_empty() || !js::truthy_opt(made.get("attestationObject")) {
            // Dropped, so that the page offers the upgrade again and not a
            // ceremony over this challenge.
            self.abandon_key_enrolment(name);
            let named = match error.as_str() {
                "" => String::new(),
                error => format!(" ({error})"),
            };
            return reasoned(
                codes::STS_AUTHN_0458,
                "browser",
                &format!(
                    "Your browser did not create the post-quantum \
                     passkey{named}. Your passkey is unchanged."
                ),
            );
        }
        // ML-DSA ONLY: a classical credential is an algorithm that was not
        // offered.
        let offered = self.d.rules.upgrade_algorithm_ids();
        let registration =
            match self.registration_of(held, credential, opts, offered) {
                Ok(registration) => registration,
                Err(why) => {
                    return told(
                        codes::STS_AUTHN_0027,
                        "invalid",
                        Sentence::say(
                            "refusals.passkey.upgradeUnchecked",
                            &[("detail", why.into())],
                        ),
                    )
                }
            };
        let verdict = &registration.answer;
        if verdict["ok"] != json!(true) {
            return told(
                failure_code_for(verdict),
                "invalid",
                Sentence::say(
                    "refusals.passkey.upgradeNotVerified",
                    &[("checks", failed_checks(verdict).into())],
                ),
            );
        }
        let made = id_of(verdict);
        let of = js::string_or_empty(held["upgrade"].get("credentialId"));
        let excluded = held["exclude"].as_array().into_iter().flatten();
        if made == of || excluded.into_iter().any(|one| *one == made) {
            return said(
                codes::STS_AUTHN_0095,
                "duplicate",
                "refusals.passkey.upgradeDuplicate",
            );
        }
        let attested =
            Attestation::new(self.d.attestation.as_ref()).assess(&registration);
        if !attested.ok() {
            let why = js::string_or_empty(attested.value.get("why"));
            return reasoned(
                attested.code.unwrap_or(codes::STS_AUTHN_0241),
                "attestation",
                &format!("{why} Your passkey is unchanged."),
            );
        }
        let key = self.registered_key(held, credential, verdict, &attested);
        let mode = if held["upgrade"]["mode"] == Mode::Alongside.name() {
            Mode::Alongside
        } else {
            Mode::Replace
        };
        let stored = self
            .add_claimed(
                name,
                &key,
                Some(&Upgrade {
                    credential_id: of.clone(),
                    mode,
                }),
            )
            .await;
        if !stored.ok() {
            // The proof stands over a refusal that may go away. Where the
            // classical key itself is gone there is nothing to upgrade.
            if stored.code == Some(codes::STS_AUTHN_0457) {
                self.abandon_key_enrolment(name);
            }
            let errors: Vec<String> = stored.value["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|one| {
                    format!("{} Your passkey is unchanged.", js::string(one))
                })
                .collect();
            let reason = js::string_or(stored.value.get("reason"), "refused");
            return coded(
                stored.code.unwrap_or(codes::STS_AUTHN_0068),
                json!({ "ok": false, "reason": reason, "errors": errors }),
            );
        }
        self.abandon_key_enrolment(name);
        let algorithm = self
            .held_key(name, &made)
            .as_ref()
            .map(algorithm_of)
            .unwrap_or_default();
        let previous = held["upgrade"]["previousAlgorithm"].clone();
        tracing::info!(
            "credentials: {name} upgraded a {} passkey to {algorithm} ({}).",
            js::string(&previous),
            mode.name()
        );
        Verdict::of(json!({ "ok": true, "username": name,
            "credentialId": made, "previousCredentialId": of,
            "previousAlgorithm": previous, "algorithm": algorithm,
            "mode": mode.name(),
            "lane": lane_or_primary(&js::string_or_empty(held.get("lane"))),
            "held": self.d.credentials.keys_of(name).len() }))
    }

    /// The upgrade's part of the new key's row, and the whole set as the
    /// one write leaves it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn with_upgrade(
        &self,
        name: &str,
        record: &mut Map<String, Json>,
        old: &Json,
        mode: Mode,
    ) -> Vec<String> {
        let before = Credentials::key_algorithm(old);
        let at = record["enrolledAt"].clone();
        for (field, value) in [
            ("upgradedAt", at.clone()),
            ("previousAlgorithm", before["name"].clone()),
            ("previousCoseAlg", before["coseAlg"].clone()),
            ("previousCredentialId", json!(id_of(old))),
            ("upgradeMode", json!(mode.name())),
        ] {
            record.insert(field.into(), value);
        }
        let label: String = key_name(old).chars().take(60).collect();
        record.insert("label".into(), json!(label));
        if mode == Mode::Replace && js::truthy_opt(old.get("enrolledAt")) {
            record.insert("enrolledAt".into(), old["enrolledAt"].clone());
        }
        let new = Json::Object(record.clone());
        let mut set: Vec<String> = Vec::new();
        for key in self.d.credentials.keys_of(name) {
            if id_of(&key) != id_of(old) {
                set.push(key.to_string());
            } else if mode == Mode::Replace {
                set.push(new.to_string());
            } else {
                let mut marked = key;
                marked["upgradedTo"] = new["credentialId"].clone();
                marked["upgradedAt"] = at.clone();
                set.push(marked.to_string());
            }
        }
        if mode == Mode::Alongside {
            set.push(new.to_string());
        }
        set
    }
}
