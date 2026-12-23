// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT IS ASKED OF THE LISTENERS AND NOT DONE HERE YET (#472): which
//! application a listener answers (`listeners.applications`), and a realm's
//! own listeners (`listeners.realm`).
//!
//! Whoever maps the console to a listener that asks for a client certificate
//! believes that the main port no longer answers it. So a start with either
//! of them set is refused rather than gone on with, and so is a write of
//! one, which would otherwise stop the next start.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings, WriteRule};

const APPLICATIONS: &str = "listeners.applications";
const REALM: &str = "listeners.realm";

/// Whether a value asks for anything: an empty list or mapping does not.
fn asks(raw: &str) -> bool {
    !matches!(raw.trim(), "" | "{}" | "[]")
}

fn not_done(key: &str) -> &'static str {
    match key {
        REALM => {
            "a realm's own listeners are not served by this runtime yet, so \
             nothing would answer on them"
        }
        _ => {
            "this runtime does not keep an application to its listeners yet, \
             so the main port would go on answering every one of them"
        }
    }
}

/// Why this process may not start: a setting of the service or of one of its
/// realms (`RealmLifecycle::rows()`) that asks for what is not done here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn startup_problem(settings: &Settings, realms: &[Json]) -> Option<String> {
    if asks(&settings.text_named(APPLICATIONS)) {
        return Some(format!(
            "{APPLICATIONS} (STS_LISTENERS_APPLICATIONS) is set, and {}. \
             Remove it, or go on with the Node.js runtime.",
            not_done(APPLICATIONS)
        ));
    }
    realms.iter().find_map(|row| {
        // One being removed answers nothing any more.
        if row["retiringSince"].as_f64().is_some_and(|at| at > 0.0) {
            return None;
        }
        [REALM, APPLICATIONS].iter().find_map(|key| {
            let own = row["overrides"][*key].as_str()?;
            let id = row["id"].as_str().unwrap_or("");
            asks(own).then(|| {
                format!(
                    "{key} is set on the realm \"{id}\", and {}. Remove it \
                     there, or go on with the Node.js runtime.",
                    not_done(key)
                )
            })
        })
    })
}

/// The refusal of a write, of the service's and of a realm's alike.
struct Unserved;

impl WriteRule for Unserved {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let code = match key {
            APPLICATIONS => codes::STS_CORE_0154,
            REALM => codes::STS_CORE_0153,
            _ => return None,
        };
        let said = || format!("{key} cannot be set: {}.", not_done(key));
        asks(parsed.as_str()).then(|| (said(), code))
    }
}

/// Refuses every write of either from now on.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refuse_writes(settings: &Settings) {
    settings.add_write_rule(Arc::new(Unserved));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;

    use serde_json::json;

    use super::*;

    const MAPPED: &str = r#"{"admin-console":{"listeners":["staff"]}}"#;

    fn settings(applications: &str) -> Settings {
        let file = json!({ "listeners": { "applications": applications } });
        Settings::new(file, HashMap::new())
    }

    #[test]
    fn a_mapping_stops_the_start_and_an_empty_one_does_not() {
        let said = startup_problem(&settings(MAPPED), &[]).unwrap();
        assert!(said.contains("STS_LISTENERS_APPLICATIONS"), "{said}");
        for nothing in ["", "  ", "{}"] {
            assert_eq!(startup_problem(&settings(nothing), &[]), None);
        }
    }

    #[test]
    fn a_realm_with_either_stops_the_start_until_it_is_being_removed() {
        for (key, value) in
            [(REALM, r#"[{"id":"own"}]"#), (APPLICATIONS, MAPPED)]
        {
            let mut row = json!({ "id": "acme", "overrides": { key: value } });
            let said = startup_problem(&settings(""), &[row.clone()]).unwrap();
            assert!(said.contains(key) && said.contains("acme"), "{said}");
            row["retiringSince"] = json!(1);
            assert_eq!(startup_problem(&settings(""), &[row]), None);
        }
    }

    #[test]
    fn neither_can_be_written_and_both_can_be_emptied() {
        let settings = settings("");
        refuse_writes(&settings);
        let write = |key: &str, value: &str| {
            let asked = settings.check_override(key, &json!(value), Some(true));
            asked.map(|refused| refused.code)
        };
        assert_eq!(write(APPLICATIONS, MAPPED), Some(codes::STS_CORE_0154));
        let own = r#"[{"id":"own"}]"#;
        assert_eq!(write(REALM, own), Some(codes::STS_CORE_0153));
        assert_eq!(write(APPLICATIONS, ""), None);
        assert_eq!(write(REALM, ""), None);
    }
}
