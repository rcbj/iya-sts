// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERSON'S PASSKEYS (`portal/account_keys.ts`): each one, the ceremony
//! that creates another, and its removal and renaming.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::credentials::Credentials;
use sts_credentials::js::truthy;
use sts_credentials::webauthn::enrolment::{
    key_credential_type, key_group, key_name, key_provider, lane_user,
};
use sts_credentials::webauthn::policy::{clear_selection, lane_or_primary};
use sts_credentials::Verdict;
use sts_mgmt_api::account::{refuse, Asked, Out};

use super::lacking::{
    key_kind, key_upgrades, lane_signal_user, without_username,
};
use super::secrets::{or, why};
use super::Account;

/// The person's passkey profile, chosen for the work on this thread and
/// forgotten after it: a pool's thread serves somebody else next.
pub(super) struct Chosen;

impl Drop for Chosen {
    fn drop(&mut self) {
        clear_selection();
    }
}

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

impl Account {
    // Hot path: a thread's own cell is set.
    pub(super) fn chosen(&self, who: &str) -> Chosen {
        let chosen = Chosen;
        self.shared.deps.signin.webauthn.select(who, "");
        chosen
    }

    // The sentence of a rule a held key no longer meets, or ''.
    fn unmet(&self, facts: &Json) -> String {
        let policy = &self.shared.deps.signin.webauthn;
        policy
            .refusal_for("sign-in", facts, None)
            .map(|refusal| match &refusal["why"] {
                Json::String(why) => why.clone(),
                sentence => text(&sentence["text"]),
            })
            .unwrap_or_default()
    }

    fn key_row(&self, key: &Json) -> Json {
        let policy = &self.shared.deps.signin.webauthn;
        let algorithm = Credentials::key_algorithm(key);
        let eligible = &key["backupEligible"];
        let synced = eligible.is_boolean()
            && !self
                .unmet(&json!({ "backupEligible": eligible }))
                .is_empty();
        let rules = policy.read(None);
        let refused = &key["attestationRefused"];
        let attestation_refused = if truthy(refused)
            && rules["enforceAttestationAtSignIn"] == json!(true)
        {
            match refused["why"].as_str() {
                Some(why) if !why.is_empty() => why.to_string(),
                _ => "This passkey no longer meets this service's rules."
                    .to_string(),
            }
        } else {
            String::new()
        };
        let pin = json!({ "minPinLength": key["minPinLength"] });
        let post_quantum = policy.post_quantum_refusal(&algorithm, "sign-in");
        let att = &key["attestation"];
        let revoked = &att["androidRevocation"];
        json!({
            "credentialId": text(&key["credentialId"]),
            "group": key_group(key), "name": key_name(key),
            "provider": key_provider(key),
            "enrolledAt": or(&key["enrolledAt"], json!(0)),
            "lastUsedAt": or(&key["lastUsedAt"], json!(0)),
            "syncedRefused": synced,
            "attestationRefused": attestation_refused,
            "pinRefused": self.unmet(&pin),
            "postQuantumRefused": post_quantum.is_some(),
            "backupEligible": eligible.as_bool(),
            "backupState": key["backupState"] == json!(true),
            "transports": if key["transports"].is_array() {
                key["transports"].clone()
            } else {
                json!([])
            },
            "kind": key_kind(key),
            "withoutUsername": without_username(key),
            "algorithm": { "text": algorithm["text"],
                           "postQuantum": algorithm["postQuantum"],
                           "insecure": algorithm["insecure"] },
            "lane": algorithm["lane"],
            "upgrade": key_upgrades(key),
            "possiblyReplaced": if truthy(&key["possiblyReplacedBy"]) {
                json!({ "at": or(&key["possiblyReplacedAt"], json!(0)) })
            } else {
                Json::Null
            },
            "attestation": if truthy(att) {
                json!({
                    "verified": truthy(&att["verified"]),
                    "trusted": truthy(&att["trusted"]),
                    "model": text(&att["model"]),
                    "type": text(&att["type"]),
                    "androidStatus":
                        if att["format"] == json!("android-key") {
                            text(&revoked["status"])
                        } else {
                            String::new()
                        },
                    "deviceSerial": text(&att["deviceSerial"]) })
            } else {
                Json::Null
            },
            "aaguid": text(&key["aaguid"]),
        })
    }

    // The name the browser shows, as the profile says it.
    fn display(&self, asked: &Asked<'_>) -> String {
        let who = asked.who();
        let named = asked
            .caller
            .and_then(|c| c.sign_on.as_ref())
            .and_then(|s| s["user"]["name"].as_str())
            .filter(|n| !n.is_empty())
            .unwrap_or(who);
        let policy = &self.shared.deps.signin.webauthn;
        policy.display_name_for(who, named)
    }

    /// `AccountKeys.enrolView()`.
    fn enrol_view(&self, asked: &Asked<'_>, held: usize) -> Json {
        let signin = &self.shared.deps.signin;
        let policy = &signin.webauthn;
        let live = policy.settings();
        let most = live["maxKeysPerPerson"].as_f64().unwrap_or(0.0);
        let waiting = signin
            .keys
            .pending_key_enrolment_for(asked.who())
            .filter(|held| !truthy(&held["upgrade"]));
        let pending = waiting.map(|held| {
            let rp_id = signin.rp_id_of(asked.base);
            let lane = lane_or_primary(held["lane"].as_str().unwrap_or(""));
            let user = lane_user(asked.who(), &self.display(asked), lane);
            let classical = held["classicalOnly"] == json!(true);
            let kind = text(&held["kind"]);
            json!({
                "id": held["id"], "kind": kind, "lane": lane,
                "challenge": held["challenge"], "rpId": rp_id,
                "user": user["name"], "userHandle": text(&held["userHandle"]),
                "display": user["displayName"],
                "exclude": or(&held["exclude"], json!([])),
                "options":
                    policy.creation_options(&rp_id, &kind, lane, classical),
                "fallback": {
                    "asksPostQuantum":
                        policy.asks_post_quantum(lane, classical),
                    "classical": !classical
                        && policy.classical_fallback_offered(
                            lane, "registration"),
                    "retrying": classical
                        && !truthy(&held["clientRule"]["narrowed"]),
                },
            })
        });
        json!({
            "enabled": truthy(&live["enabled"]), "count": held,
            "atCap": held as f64 >= most,
            "allowed": policy.enrolment_allowed().ok(),
            "kinds": policy.authenticator_kinds(), "pending": pending,
            "lanes": policy.lanes(),
        })
    }

    /// `AccountKeys.signalView()`: what the browser's Signal API is told
    /// this person's passkeys are, for each lane they have a handle in.
    fn signal_view(&self, asked: &Asked<'_>, keys: &[Json]) -> Vec<Json> {
        let signin = &self.shared.deps.signin;
        let who = asked.who();
        let display = self.display(asked);
        let rp_id = signin.rp_id_of(asked.base);
        ["primary", "pqc"]
            .iter()
            .filter_map(|lane| {
                let handle = signin.keys.user_handle_of(who, false, lane);
                if handle.is_empty() {
                    return None;
                }
                let of_lane = |key: &&Json| {
                    Credentials::key_algorithm(key)["lane"] == json!(lane)
                };
                let accepted: Vec<&Json> = keys
                    .iter()
                    .filter(of_lane)
                    .map(|key| &key["credentialId"])
                    .collect();
                let user = lane_signal_user(who, &display, lane, keys);
                Some(json!({ "lane": lane, "rpId": rp_id, "userId": handle,
                             "accepted": accepted, "name": user["name"],
                             "display": user["displayName"] }))
            })
            .collect()
    }

    fn keys_view(&self, asked: &Asked<'_>) -> Json {
        let who = asked.who();
        let _chosen = self.chosen(who);
        let held = self.held_by(who);
        let keys = self.shared.deps.credentials.keys_of(who);
        let enrol = self.enrol_view(asked, keys.len());
        let signals = if enrol["pending"].is_null() {
            self.signal_view(asked, &keys)
        } else {
            Vec::new()
        };
        let rows: Vec<Json> = keys.iter().map(|k| self.key_row(k)).collect();
        json!({ "password": held["password"],
                "mfaRequired": held["mfaRequired"], "keys": rows,
                "enrol": enrol, "signals": signals })
    }

    /// `GET /account-api/keys`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn keys(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.keys_view(asked))
    }

    fn keys_refused(
        &self,
        asked: &Asked<'_>,
        code: ErrorCode,
        why: String,
    ) -> Out {
        refuse(400, code, why, json!({ "view": self.keys_view(asked) }))
    }

    /// `POST /account-api/keys`: `begin`, `finish` and `cancel`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn enrol_key(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let _chosen = self.chosen(who);
        let done = || Out::ok(json!({ "ok": true, "message": "" }));
        let doors = &self.shared.deps.signin.keys;
        match asked.said("action").as_str() {
            "cancel" => {
                doors.abandon_key_enrolment(who);
                done()
            }
            "begin" => {
                let begun = doors.begin_key_enrolment(who, &json!({
                    "kind": asked.said("kind"),
                    "lane": lane_or_primary(&asked.said("lane")),
                    "classicalOnly": asked.said("algorithms") == "classical",
                }));
                let row = &begun.value;
                if !begun.ok() {
                    let code = begun.code.unwrap_or(codes::STS_PORTAL_0033);
                    let or = "The enrolment could not be started.";
                    return self.keys_refused(asked, code, why(row, or));
                }
                let kind = text(&row["kind"]);
                self.record(
                    asked,
                    json!({
                        "action": "portal.key.started",
                        "summary": format!("{who} started creating a passkey"),
                        "detail": {
                            "kind": if kind.is_empty() { "any" } else { &kind },
                            "lane": lane_or_primary(
                                row["lane"].as_str().unwrap_or("")),
                            "classicalOnly": truthy(&row["classicalOnly"]),
                            "excluded":
                                row["exclude"].as_array().map_or(0, Vec::len),
                        },
                    }),
                );
                done()
            }
            "finish" => self.finish_key(asked),
            other => {
                let why = format!(
                    "Unknown action \"{other}\". There are three: begin, \
                     finish and cancel."
                );
                self.keys_refused(asked, codes::STS_PORTAL_0026, why)
            }
        }
    }

    // `keepsClassicalRetry()`: the browser that could not make a
    // post-quantum key may still be offered the classical one.
    fn keeps_retry(&self, credential: &Json, waiting: &Json) -> bool {
        let policy = &self.shared.deps.signin.webauthn;
        let lane = lane_or_primary(waiting["lane"].as_str().unwrap_or(""));
        credential.get("capabilities").is_some()
            && !truthy(&waiting["upgrade"])
            && truthy(&waiting["id"])
            && waiting["classicalOnly"] != json!(true)
            && policy.asks_post_quantum(lane, false)
            && policy.classical_fallback_offered(lane, "registration")
    }

    fn finish_key(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let signin = &self.shared.deps.signin;
        let credential =
            serde_json::from_str::<Json>(&asked.said("credential"))
                .unwrap_or_else(|e| {
                    tracing::debug!(
                        "portal: a passkey's answer is not JSON: {e}"
                    );
                    Json::Null
                });
        if !truthy(&credential) {
            return self.keys_refused(
                asked,
                codes::STS_PORTAL_0034,
                "Your browser did not run the ceremony, so there is nothing \
                 to register. A passkey is created by the browser and there \
                 is no form that can do it."
                    .into(),
            );
        }
        let elsewhere = signin.rp_id_problem(asked.base);
        if !elsewhere.is_empty() {
            let code = codes::STS_PORTAL_0035;
            return self.keys_refused(asked, code, elsewhere.to_string());
        }
        let waiting = signin
            .keys
            .pending_key_enrolment_for(who)
            .unwrap_or(Json::Null);
        let done = crate::family::asked_of_the_cluster(
            signin.keys.confirm_key_enrolment(
                who,
                &asked.said("enrolment_id"),
                &credential,
                &json!({ "origin":
                         signin.expected_origin_for(asked.base, &credential),
                     "rpId": signin.rp_id_of(asked.base) }),
            ),
        );
        if !done.ok() {
            return self.key_not_made(asked, &done, &credential, &waiting);
        }
        let row = &done.value;
        let made = self
            .shared
            .deps
            .credentials
            .keys_of(who)
            .into_iter()
            .find(|key| key["credentialId"] == row["credentialId"])
            .unwrap_or(Json::Null);
        self.changed(
            who,
            json!({
                "credentialType": key_credential_type(&made),
                "fido2Aaguid": text(&made["aaguid"]),
                "friendlyName": text(&made["label"]), "changeType": "create",
                "reasonAdmin": format!("{who} created a passkey."),
                "reasonUser": "You created a passkey.",
            }),
        );
        let algorithm = Credentials::key_algorithm(&made);
        self.record(
            asked,
            json!({
                "action": "portal.key.enrolled",
                "summary": format!("{who} created a passkey"),
                "detail": { "held": row["held"], "algorithm": algorithm["text"],
                            "lane": algorithm["lane"] },
            }),
        );
        let held = row["held"].as_i64().unwrap_or(0);
        tracing::info!("portal: {who} created a passkey and now holds {held}.");
        let message = if held > 1 {
            use sts_mgmt_api::account::AccountPorts;
            let many = held.to_string();
            let key = "portal.done.passkeyMany";
            format!(
                "{} {}",
                self.text(who, key, &[("n", &many)]),
                self.said(who, "portal.done.endOthers")
            )
        } else {
            self.done_text(who, "portal.done.passkeyOne")
        };
        Out::ok(json!({ "ok": true, "message": message,
                        "go": "/portal/keys" }))
    }

    fn key_not_made(
        &self,
        asked: &Asked<'_>,
        done: &Verdict,
        credential: &Json,
        waiting: &Json,
    ) -> Out {
        let who = asked.who();
        let code = done.code.unwrap_or(codes::STS_PORTAL_0036);
        self.record(
            asked,
            json!({
                "action": "portal.key.refused", "outcome": "failure",
                "errorCode": code.as_str(),
                "summary": format!(
                    "a security key enrolment was not completed for {who}"),
                "detail": { "reason": done.reason() },
            }),
        );
        let mut said = why(&done.value, "The passkey could not be created.");
        if done.reason() != "browser" {
            return self.keys_refused(asked, code, said);
        }
        // With the ceremony left as it is, and no view: the page offers the
        // classical retry over what it has drawn.
        if self.keeps_retry(credential, waiting) {
            return refuse(400, code, said, json!({}));
        }
        self.shared.deps.signin.keys.abandon_key_enrolment(who);
        said.push_str(if waiting["kind"] == json!("security-key") {
            " Nothing was registered. If you have no security key to hand, \
             choose \"Create a passkey\" instead."
        } else {
            " Nothing was registered. You can try again below, save it to \
             your phone when the browser offers, or choose \"Use a security \
             key\"."
        });
        self.keys_refused(asked, code, said)
    }

    /// `POST /account-api/keys/remove`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn drop_key(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let id = asked.said("credentialId");
        let going = self
            .shared
            .deps
            .credentials
            .keys_of(who)
            .into_iter()
            .find(|key| key["credentialId"] == json!(id))
            .unwrap_or(Json::Null);
        let gone = self.shared.deps.credentials.remove_key(who, &id, false);
        if !gone.ok() {
            let code = gone.code.unwrap_or(codes::STS_PORTAL_0037);
            let or = "The passkey could not be removed.";
            return self.keys_refused(asked, code, why(&gone.value, or));
        }
        self.changed(
            who,
            json!({
                "credentialType": key_credential_type(&going),
                "fido2Aaguid": text(&going["aaguid"]),
                "friendlyName": text(&going["label"]), "changeType": "delete",
                "reasonAdmin": format!("{who} removed a passkey."),
                "reasonUser": "You removed a passkey.",
            }),
        );
        let factor = json!({ "kind": "webauthn", "credentialId": id });
        let ended = self.end_factor_sessions(who, &factor, "a passkey");
        self.record(
            asked,
            json!({
                "action": "portal.key.removed",
                "summary": format!("{who} removed one of their passkeys"),
                "detail": { "remaining": gone.value["remaining"],
                            "sessionsEnded": ended.count },
            }),
        );
        ended.answer(self.done_text(who, "portal.done.passkeyRemoved"))
    }

    /// `POST /account-api/keys/rename`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn name_key(&self, asked: &Asked<'_>) -> Out {
        use sts_mgmt_api::account::AccountPorts;
        let who = asked.who();
        let (id, label) = (asked.said("credentialId"), asked.said("label"));
        let named = self.shared.deps.credentials.rename_key(who, &id, &label);
        let row = &named.value;
        if !named.ok() {
            let code = named.code.unwrap_or(codes::STS_PORTAL_0245);
            let or = "The passkey could not be renamed.";
            return self.keys_refused(asked, code, why(row, or));
        }
        self.record(
            asked,
            json!({
                "action": "portal.key.renamed",
                "summary": format!("{who} renamed one of their passkeys"),
                "detail": { "from": row["previous"], "to": row["label"] },
            }),
        );
        let now = text(&row["label"]);
        let message = self.text(who, "portal.done.renamed", &[("name", &now)]);
        Out::ok(json!({ "ok": true, "message": message }))
    }
}
