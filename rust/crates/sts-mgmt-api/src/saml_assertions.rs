// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/saml-assertions`: how long a SAML assertion lives, whether it
//! is signed and encrypted, and the skew written into it
//! (`admin_views.ts`' `samlAssertionsJson()`, `admin_actions.ts`'
//! `samlAssertionsAction()`).
//!
//! **A NARROW DOOR.** It sets sixteen settings that `/config/set-many` sets
//! as well, and refuses a key that is not one of them by its name, where that
//! one ignores it: a caller that misspells a lifetime is told.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::settings::SettingValue;

use crate::setup::{override_durability, Answered, Setup};

/// One setting of the page.
struct Row {
    key: &'static str,
    unit: &'static str,
    /// The artifact whose count belongs beside it: the two lifetimes'.
    kind: Option<&'static str>,
    profile: &'static str,
    /// The application's attribute that overrides it.
    field: &'static str,
}

const fn row(
    key: &'static str,
    unit: &'static str,
    kind: Option<&'static str>,
    profile: &'static str,
    field: &'static str,
) -> Row {
    Row {
        key,
        unit,
        kind,
        profile,
        field,
    }
}

const SAML2: &str = "saml2";
const SAML11: &str = "saml11";

/// `SAML_ASSERTION_SETTINGS`. The skew has no application's exception: it is
/// a fact about the clocks of the whole estate.
const ROWS: [Row; 16] = [
    row(
        "saml2.assertionLifetimeMin",
        "min",
        Some("SAML 2.0"),
        SAML2,
        "saml2AssertionLifetimeMin",
    ),
    row("saml2.signAssertion", "", None, SAML2, "saml2SignAssertion"),
    row("saml2.signResponse", "", None, SAML2, "saml2SignResponse"),
    row("saml2.nameIdFormat", "", None, SAML2, "saml2NameIdFormat"),
    row("saml2.artifactTtlS", "s", None, SAML2, "saml2ArtifactTtlS"),
    row(
        "saml2.encryptAssertion",
        "",
        None,
        SAML2,
        "saml2EncryptAssertion",
    ),
    row(
        "saml2.encryptionAlgorithm",
        "",
        None,
        SAML2,
        "saml2EncryptionAlgorithm",
    ),
    row(
        "saml2.keyTransportAlgorithm",
        "",
        None,
        SAML2,
        "saml2KeyTransportAlgorithm",
    ),
    row(
        "saml2.encryptLogoutNameId",
        "",
        None,
        SAML2,
        "saml2EncryptLogoutNameId",
    ),
    row(
        "saml11.assertionLifetimeMin",
        "min",
        Some("SAML 1.1"),
        SAML11,
        "saml11AssertionLifetimeMin",
    ),
    row(
        "saml11.signAssertion",
        "",
        None,
        SAML11,
        "saml11SignAssertion",
    ),
    row(
        "saml11.signResponse",
        "",
        None,
        SAML11,
        "saml11SignResponse",
    ),
    row(
        "saml11.nameIdFormat",
        "",
        None,
        SAML11,
        "saml11NameIdFormat",
    ),
    row(
        "saml11.artifactTtlS",
        "s",
        None,
        SAML11,
        "saml11ArtifactTtlS",
    ),
    row(
        "wsfed.assertionLifetimeMin",
        "min",
        None,
        "wsfed",
        "wsfedAssertionLifetimeMin",
    ),
    row("saml.clockSkewS", "s", None, "", ""),
];

/// `FORM_FURNITURE`: what a form carries that names no setting.
const FURNITURE: [&str; 4] = ["action", "csrf_token", "back", "from"];

fn keys() -> String {
    ROWS.map(|row| row.key).join(", ")
}

impl Setup<'_> {
    // `Number(config.value(key)) || 0`.
    fn number_of(&self, key: &str) -> i64 {
        match self.settings.value_of(key) {
            SettingValue::Bool(yes) => i64::from(yes),
            other => other.as_int(),
        }
    }

    // `samlAssertionSeconds(key)`, whole numbers written as such.
    fn seconds_of(&self, key: &str) -> i64 {
        let minutes = ROWS.iter().any(|r| r.key == key && r.unit == "min");
        self.number_of(key) * if minutes { 60 } else { 1 }
    }

    /// `samlAssertionsJson()`. `issued` is the artifact register's word on
    /// itself: `{ held, forgotten, cap, byKind }`, over every kind.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn saml_assertions(&self, issued: &Json) -> Json {
        let skew = self.seconds_of("saml.clockSkewS");
        let window = |key: &str| self.seconds_of(key) + 2 * skew;
        let kinds: Vec<Json> = ROWS
            .iter()
            .filter_map(|row| row.kind)
            .map(|kind| {
                issued["byKind"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|one| one["kind"] == kind)
                    .cloned()
                    .unwrap_or_else(|| {
                        json!({ "kind": kind, "issued": 0, "valid": 0,
                                "expired": 0, "noExpiry": 0 })
                    })
            })
            .collect();
        let block = self.page_settings("/admin/saml-assertions");
        let seconds: Map<String, Json> = ROWS
            .iter()
            .map(|row| (row.key.to_string(), json!(self.seconds_of(row.key))))
            .collect();
        json!({
            "assertions": {
                "saml2LifetimeMin": self.number_of("saml2.assertionLifetimeMin"),
                "saml11LifetimeMin": self.number_of("saml11.assertionLifetimeMin"),
                "clockSkewS": self.number_of("saml.clockSkewS"),
                "saml2WindowS": window("saml2.assertionLifetimeMin"),
                "saml11WindowS": window("saml11.assertionLifetimeMin"),
            },
            "perApplication": ROWS
                .iter()
                .filter(|row| !row.field.is_empty())
                .map(|row| json!({ "setting": row.key,
                                   "attribute": row.field,
                                   "profile": row.profile }))
                .collect::<Vec<Json>>(),
            "settings": ROWS
                .iter()
                .map(|row| self.described(row.key))
                .collect::<Vec<Json>>(),
            "assertionsIssued": {
                "held": issued["held"], "forgotten": issued["forgotten"],
                "cap": issued["cap"], "byKind": kinds,
            },
            "now": sts_core::time::now_ms_f64() as i64,
            "context": block["context"],
            "rows": ROWS
                .iter()
                .map(|row| json!({ "key": row.key, "unit": row.unit,
                                   "kind": row.kind, "profile": row.profile,
                                   "field": row.field }))
                .collect::<Vec<Json>>(),
            "seconds": seconds,
        })
    }

    /// `samlAssertionsAction(body)`: `set`, all or nothing, and `defaults`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn saml_assertions_action(
        &self,
        action: &str,
        body: &Json,
    ) -> Answered {
        match action.trim() {
            "set" => self.set_saml_assertions(body),
            "defaults" => self.reset_saml_assertions(),
            other => Answered::refused(
                codes::STS_ADMIN_0500,
                vec![format!(
                    "Unknown action \"{other}\". The two are: set, defaults."
                )],
            ),
        }
    }

    fn set_saml_assertions(&self, body: &Json) -> Answered {
        let empty = Map::new();
        let posted = body.as_object().unwrap_or(&empty);
        let wanted: Vec<&String> = posted
            .keys()
            .filter(|name| !FURNITURE.contains(&name.as_str()))
            .collect();
        let unknown: Vec<&str> = wanted
            .iter()
            .map(|name| name.as_str())
            .filter(|name| !ROWS.iter().any(|row| row.key == *name))
            .collect();
        if !unknown.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_0566,
                vec![format!(
                    "This action sets only {}. It was also given: {}. Every \
                     other setting is on /admin/config and POST \
                     /admin-api/config/set.",
                    keys(),
                    unknown.join(", ")
                )],
            );
        }
        if wanted.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_0565,
                vec![format!(
                    "No setting was posted. Name at least one of {}.",
                    keys()
                )],
            );
        }
        let errors: Vec<String> = wanted
            .iter()
            .filter_map(|key| self.check_write(key, &posted[key.as_str()]))
            .map(|(problem, _)| problem)
            .collect();
        if !errors.is_empty() {
            return Answered::refused(codes::STS_ADMIN_0564, errors);
        }
        let mut changed: Vec<String> = Vec::new();
        for key in &wanted {
            let before = self.settings.text_named(key);
            let value = posted[key.as_str()].clone();
            // Checked above; what is refused now met another write between.
            if let Err(why) = self.settings.set_override(key, value) {
                return Answered::refused(why.code, vec![why.problem]);
            }
            if self.settings.text_named(key) != before {
                changed.push((*key).clone());
            }
        }
        let said = if changed.is_empty() {
            "Nothing changed — every value posted was the one already in \
             force."
                .to_string()
        } else {
            let each: Vec<String> = changed
                .iter()
                .map(|key| {
                    let unit = ROWS
                        .iter()
                        .find(|row| row.key == key)
                        .map_or("", |row| row.unit);
                    format!("{key} = {}{unit}", self.settings.text_named(key))
                })
                .collect();
            format!(
                "{} setting(s) changed: {}.",
                changed.len(),
                each.join(", ")
            )
        };
        let kept = if changed.is_empty() {
            String::new()
        } else {
            format!(
                " {}",
                override_durability(self.facts, self.realm, &changed)
            )
        };
        Answered::ok(json!({
            "ok": true, "applied": wanted, "changed": changed,
            "settings": wanted
                .iter()
                .map(|key| self.described(key))
                .collect::<Vec<Json>>(),
            "message": format!(
                "{said} It applies to the NEXT assertion signed; nothing \
                 already issued is affected, because a validity window is \
                 stamped into an assertion when it is signed.{kept}"
            ),
        }))
    }

    // One that was never overridden is where it belongs already, so a refused
    // clear is counted out and not returned.
    fn reset_saml_assertions(&self) -> Answered {
        let cleared: Vec<&str> = ROWS
            .iter()
            .map(|row| row.key)
            .filter(|key| self.settings.reset_override(key).is_ok())
            .collect();
        let message = if cleared.is_empty() {
            "None of the sixteen was overridden here, so nothing changed — \
             they are already coming from the environment or from one of the \
             two appconfig files."
                .to_string()
        } else {
            format!(
                "{} override(s) cleared: {}. Each is back to its environment \
                 or appconfig value.",
                cleared.len(),
                cleared.join(", ")
            )
        };
        Answered::ok(json!({
            "ok": true, "cleared": cleared,
            "settings": ROWS
                .iter()
                .map(|row| self.described(row.key))
                .collect::<Vec<Json>>(),
            "message": message,
        }))
    }
}
