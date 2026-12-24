// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO HOLDS WHICH SECOND FACTOR (#444): `admin_views.ts`'s `mfaJson()`,
//! one person's factors on their page, and `mfaRosterJson()`, with the
//! facts the users list counts and filters by.
//!
//! **NOT HERE YET**: the emailed factor, since nothing in this runtime
//! sends mail.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_credentials::app_passwords::{AppPasswords, DOORS};
use sts_credentials::credentials::{without_username, Credentials};
use sts_credentials::evidence::key_lane;
use sts_credentials::webauthn::enrolment::{key_group, key_name, key_provider};
use sts_credentials::webauthn::policy::{clear_selection, WebauthnPolicy};
use sts_credentials::webauthn::trust::recorded_algorithms;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_registers::js;

use super::views::text_of;

/// What decides whether one person matches `?factor=`, and what the tiles
/// count.
const COUNTED: [&str; 7] = [
    "withSecond",
    "withTotp",
    "withKeys",
    "primaryKeys",
    "passwordOnly",
    "unreadable",
    "noCredential",
];

pub struct ConsoleFactors {
    pub credentials: Arc<Credentials>,
    pub webauthn: Arc<WebauthnPolicy>,
    pub settings: Arc<Settings>,
    pub risk: Arc<crate::risk::Risk>,
}

fn on(facts: &Json, name: &str) -> bool {
    js::truthy(&facts[name])
}

/// A number, or 0.
fn count(row: &Json, name: &str) -> Json {
    match &row[name] {
        held if js::truthy(held) => held.clone(),
        _ => json!(0),
    }
}

/// `!!f && test(f)` for every tile, in [`COUNTED`]'s order.
// A hot path (asked of every person listed), so it carries no span.
fn tiles_of(facts: &Json, is_client: bool) -> [bool; 7] {
    [
        on(facts, "mfaRequired"),
        on(facts, "totp"),
        on(facts, "mfaKeys"),
        on(facts, "primaryKeys"),
        on(facts, "password") && !on(facts, "mfaRequired"),
        on(facts, "totp") && !on(facts, "totpUsable"),
        !on(facts, "usable") && !is_client,
    ]
}

/// The tiles over every row listed.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn tiles<'a>(rows: impl Iterator<Item = (&'a Json, bool)>) -> Json {
    let mut counted = [0usize; 7];
    for (facts, is_client) in rows.filter(|(f, _)| !f.is_null()) {
        for (n, held) in counted.iter_mut().zip(tiles_of(facts, is_client)) {
            *n += usize::from(held);
        }
    }
    COUNTED
        .iter()
        .zip(counted)
        .map(|(name, n)| (name.to_string(), json!(n)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Whether a row is one `?factor=` asks for; a word nobody defined asks
/// for everybody.
// A hot path (asked of every person listed), so it carries no span.
pub(super) fn matches(facts: &Json, wanted: &str) -> bool {
    let known = !facts.is_null();
    match wanted {
        "totp" => known && on(facts, "totp"),
        "key" => known && on(facts, "mfaKeys"),
        "any" => known && on(facts, "mfaRequired"),
        "none" => known && !on(facts, "mfaRequired"),
        "unreadable" => known && on(facts, "totp") && !on(facts, "totpUsable"),
        _ => true,
    }
}

/// `mergeFactors(into, holder)`: two spellings of one person in one row.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn merged(into: Json, holder: &Json) -> Json {
    let mut out = json!({
        "password": on(holder, "password"),
        "primaryKeys": count(holder, "primaryKeys"),
        "mfaKeys": count(holder, "mfaKeys"),
        "totp": on(holder, "totp"),
        "totpUsable": on(holder, "totpUsable"),
        "totpDetail": holder["totpDetail"],
        "mfaRequired": on(holder, "mfaRequired"),
        "secondFactor": js::or_empty(holder.get("secondFactor")),
        "usable": on(holder, "usable"),
        "backupCodes": holder["backupCodes"],
        "recoveryAdvised": on(holder, "recoveryAdvised"),
    });
    if into.is_null() {
        return out;
    }
    for name in ["password", "mfaRequired", "usable", "recoveryAdvised"] {
        out[name] = json!(on(&into, name) || on(&out, name));
    }
    for name in ["primaryKeys", "mfaKeys"] {
        let of = |row: &Json| row[name].as_u64().unwrap_or(0);
        out[name] = json!(of(&into) + of(&out));
    }
    if on(&into, "totp") {
        for name in ["totp", "totpUsable", "totpDetail"] {
            out[name] = into[name].clone();
        }
    }
    let present = |row: &Json| on(&row["backupCodes"], "present");
    if present(&into) || !present(&out) && !into["backupCodes"].is_null() {
        out["backupCodes"] = into["backupCodes"].clone();
    }
    if present(&out) {
        out["recoveryAdvised"] = json!(false);
    }
    out["secondFactor"] = json!(if on(&out, "mfaKeys") {
        "webauthn"
    } else if on(&out, "totp") {
        "totp"
    } else {
        ""
    });
    out
}

/// A member that is a boolean, or null.
fn flag(key: &Json, name: &str) -> Json {
    key[name].as_bool().map_or(Json::Null, |v| json!(v))
}

/// `value || null`.
fn or_null(value: &Json) -> Json {
    if js::truthy(value) {
        value.clone()
    } else {
        Json::Null
    }
}

impl ConsoleFactors {
    /// One passkey's archived attestation and its RFC 4998 record, as it
    /// was kept when the passkey was enrolled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn passkey_evidence(&self, asked: &Asked<'_>) -> Answered {
        let said = |name: &str| {
            let given = asked.query.get(name).and_then(Json::as_str);
            given.unwrap_or_default()
        };
        let (username, id) = (said("username").trim(), said("credentialId"));
        let refuse = |status, code, why: &str| Answered {
            status,
            body: json!({ "errors": [why] }),
            code: Some(code),
        };
        if username.is_empty() || id.is_empty() {
            return refuse(
                400,
                codes::STS_AUTHN_0421,
                "username and credentialId are required.",
            );
        }
        let keys = self.credentials.keys_of(username);
        let evidence = keys
            .iter()
            .find(|key| key["credentialId"] == id)
            .map(|key| &key["attestation"]["evidence"])
            .filter(|evidence| js::truthy(evidence));
        match evidence {
            Some(evidence) => Answered::ok(json!({
                "username": username, "credentialId": id,
                "evidence": evidence })),
            None => refuse(
                404,
                codes::STS_AUTHN_0422,
                "This passkey has no archived attestation evidence.",
            ),
        }
    }

    /// `appPasswordsJson(query)`: one person's app passwords, never a hash.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn app_passwords_json(&self, asked: &Asked<'_>) -> Json {
        let who = match text_of(asked.query, "user") {
            none if none.is_empty() => text_of(asked.query, "username"),
            named => named,
        };
        let who = who.trim();
        let live = self.credentials.app_passwords().settings();
        let held = if who.is_empty() {
            json!({ "unreadable": false, "passwords": [] })
        } else {
            self.credentials.app_passwords_of(who)
        };
        let all = held["passwords"].as_array().cloned().unwrap_or_default();
        let paging = Paging::of(
            asked.query,
            all.len(),
            Options {
                noun: "app passwords",
                ..Options::default()
            },
        );
        let doors: Vec<Json> = DOORS
            .iter()
            .map(|(id, label, what)| {
                json!({ "id": id, "label": label, "what": what })
            })
            .collect();
        json!({
            "user": who, "enabled": live["enabled"],
            "maxPerPerson": live["maxPerPerson"],
            "unreadable": held["unreadable"] == true, "doors": doors,
            "passwordOnlyDoors": self.doors_json(who),
            "passwords": paging.slice(&all),
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "total": paging.total,
            "paging": paging.to_json(),
        })
    }

    /// One key as the person's page draws it.
    fn key_json(&self, key: &Json) -> Json {
        let algorithm = Credentials::key_algorithm(key);
        let refused = self.webauthn.post_quantum_refusal(&algorithm, "sign-in");
        let replaced = if on(key, "possiblyReplacedBy") {
            json!({ "by": js::or_empty(key.get("possiblyReplacedBy")),
                    "at": count(key, "possiblyReplacedAt") })
        } else {
            Json::Null
        };
        json!({
            "credentialId": key["credentialId"],
            "label": or_null(&key["label"]),
            "signCount": count(key, "signCount"),
            "enrolledAt": count(key, "enrolledAt"),
            "aaguid": or_null(&key["aaguid"]),
            "algorithm": algorithm,
            "lane": key_lane(key),
            "attestation": or_null(&key["attestation"]),
            "attestationAlgorithms": recorded_algorithms(&key["attestation"]),
            "name": key_name(key),
            "group": key_group(key),
            "provider": or_null(&json!(key_provider(key))),
            "lastUsedAt": count(key, "lastUsedAt"),
            "backupEligible": flag(key, "backupEligible"),
            "backupState": flag(key, "backupState"),
            "transports": if key["transports"].is_array() {
                key["transports"].clone()
            } else {
                json!([])
            },
            "discoverable": flag(key, "discoverable"),
            "deviceSerial": or_null(&key["attestation"]["deviceSerial"]),
            "credProtect": key["credProtect"].as_f64()
                .map_or(Json::Null, |_| key["credProtect"].clone()),
            "appid": or_null(&json!(key["appid"].as_str())),
            "possiblyReplaced": replaced,
            "withoutUsername": without_username(key),
            "postQuantumRefused":
                refused.map_or(String::new(), |r| js::or_empty(r.get("why"))),
        })
    }

    /// `passwordOnlyDoorsFor(key)`.
    fn doors_json(&self, name: &str) -> Json {
        let doors = self.credentials.password_only_doors(name);
        let labels = |list: &Json| {
            let labels: Vec<String> = list
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .map(AppPasswords::door_label)
                .collect();
            labels.join(", ")
        };
        let (refused, alone) =
            (labels(&doors["refused"]), labels(&doors["alone"]));
        let sentence = if !on(&doors, "secondFactor") {
            "They hold no second factor and none is required of them, so \
             their password is accepted at every password-only door."
                .to_string()
        } else if !on(&doors, "applies") {
            "This service is in development mode, which checks no password \
             at the password-only doors; in product mode their own password \
             would be refused there while they hold or must hold a second \
             factor."
                .to_string()
        } else {
            let first = if refused.is_empty() {
                "Their own password is still accepted at every password-only \
                 door."
                    .to_string()
            } else {
                format!(
                    "Their own password is REFUSED at {refused}, which \
                     cannot ask for a second factor; an app password scoped \
                     to the door is what they use there."
                )
            };
            let then = if alone.is_empty() {
                String::new()
            } else {
                format!(
                    " authn.passwordAloneDoors lets it through at {alone} — \
                     ONE factor there."
                )
            };
            first + &then
        };
        json!({ "secondFactor": doors["secondFactor"],
                "refused": doors["refused"], "accepted": doors["accepted"],
                "passwordAloneDoors": doors["alone"], "sentence": sentence })
    }

    /// `mfaJson(key)`: what one person can sign in with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(&self, name: &str) -> Json {
        let held = self.credentials.mechanisms_for(name);
        let keys = &self.webauthn.settings();
        let recovery = self.credentials.backup_codes().settings();
        // The words a key is refused in are the person's own profile's.
        self.webauthn.select(name, "");
        let drawn: Vec<Json> = held["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|key| self.key_json(key))
            .collect();
        clear_selection();
        let mut out = json!({
            "passwordChangeRequired":
                self.credentials.password_reset_required(name),
            "secondFactor": or_null(&held["secondFactor"]),
            "keys": drawn,
            "appPasswords":
                self.credentials.app_passwords_of(name)["passwords"],
            "passwordOnlyDoors": self.doors_json(name),
            "policy": {
                "totpEnabled": self.credentials.totp().settings().enabled,
                "backupCodesEnabled": recovery.enabled,
                "backupCodesCount": sts_credentials::js::num(recovery.count),
                "webauthnEnabled": keys["enabled"],
                "primaryAllowed": keys["primaryAllowed"],
                "mfaAllowed": keys["mfaAllowed"],
                "maxKeysPerPerson": keys["maxKeysPerPerson"],
                "legacyAppIds": self.webauthn.legacy_app_ids(),
            },
        });
        for same in [
            "password",
            "passwordResetLink",
            "disabled",
            "mfaRequirement",
            "usable",
            "activated",
            "mfaRequired",
            "totp",
            "totpUsable",
            "totpDetail",
            "hotp",
            "hotpUsable",
            "hotpDetail",
            "yubi",
            "yubiUsable",
            "yubiDetail",
            "backupCodes",
            "primaryKeys",
            "mfaKeys",
        ] {
            out[same] = held[same].clone();
        }
        out
    }

    /// The `status` a second factor's settings page carries: the mechanism
    /// as it stands, told by the module that performs it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn mechanism(&self, operation: &str) -> Option<Json> {
        match operation {
            "getTotpSettings" => Some(self.credentials.totp().report()),
            "getBackupCodesSettings" => {
                Some(self.credentials.backup_codes().report())
            }
            "getWebauthnSettings" => {
                let mut report = self.webauthn.report();
                if let Some(mds) = self.metadata_in_force() {
                    report["mds"] = mds;
                }
                Some(report)
            }
            _ => None,
        }
    }

    /// `riskDatasets.mdsSnapshot()`: the FIDO metadata a passkey is judged
    /// by. Nothing where the store cannot say: the page then says that it
    /// is unknown.
    #[tracing::instrument(level = "debug", skip_all)]
    fn metadata_in_force(&self) -> Option<Json> {
        let read = self.risk.settle(self.risk.datasets.mds_state());
        let (code, why) = match read {
            Ok(Ok(state)) => return Some(state),
            Ok(Err(refusal)) => (refusal.code, refusal.why),
            Err(why) => (codes::STS_RISK_0005, why),
        };
        tracing::warn!(
            "{}webauthn: the FIDO metadata in force could not be read: {why}",
            tag(code)
        );
        None
    }

    /// `mfaRosterJson(req)`, from the users list of the same query.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn roster(&self, list: &Json) -> Json {
        let people: Vec<Json> = list["users"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let mut one = merged(Json::Null, &row["factors"]);
                one["username"] = row["name"].clone();
                one["inDirectory"] = json!(on(row, "inDirectory"));
                one["known"] = json!(
                    on(row, "authenticated")
                        || row["knownBy"] != json!("directory")
                );
                one
            })
            .collect();
        let mut counts = json!({ "people": list["known"] });
        if let (Some(into), Some(tiles)) =
            (counts.as_object_mut(), list["factors"].as_object())
        {
            into.extend(tiles.clone());
        }
        let totp = self.credentials.totp();
        let mut out = json!({
            "offered": totp.settings().enabled, "totp": totp.report(),
            "webauthn": self.webauthn.report(), "counts": counts,
            "people": people,
        });
        for same in [
            "store",
            "scanned",
            "capped",
            "scanLimit",
            "directoryPeople",
            "directoryCounts",
            "directoryCountedAt",
            "directoryCountsKeptFor",
            "filter",
            "page",
            "pages",
            "perPage",
            "firstRow",
            "lastRow",
            "matched",
            "shown",
        ] {
            out[same] = list[same].clone();
        }
        out
    }

    /// `factorScanLimit()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn scan_limit(&self) -> usize {
        let limit = self.settings.value_of("credentials.factorScanLimit");
        match usize::try_from(limit.as_int()) {
            Ok(n) if n > 0 => n,
            _ => 5000,
        }
    }
}
