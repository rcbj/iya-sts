// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ENVIRONMENT A TEST'S SERVICE IS STARTED IN. A whole service runs its
//! jobs as it starts, and by default one of them downloads a list from its
//! provider. A test dials nobody: the variables are those
//! `docker-compose-run-tests.yml` gives the service of the protocol jobs.

use std::collections::HashMap;
use std::path::Path;

/// For `Settings::new`, wherever a test builds a whole service.
#[tracing::instrument(level = "debug")]
pub(crate) fn dials_nobody() -> HashMap<String, String> {
    [
        ("STS_DEVICES_ANDROID_STATUS_URL", ""),
        ("STS_RISK_BREACH_CHECK", "off"),
        ("STS_RISK_MDS_URL", ""),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .into()
}

#[test]
fn what_would_dial_a_provider_is_off() {
    let own = serde_json::json!({
        "devices": { "androidStatusUrl": "https://list.example" },
    });
    let settings = sts_core::settings::Settings::new(own, dials_nobody());
    for key in ["devices.androidStatusUrl", "risk.mdsUrl"] {
        assert_eq!(settings.value_of(key).as_str(), "", "{key}");
    }
    assert_eq!(settings.value_of("risk.breachCheck").as_str(), "off");
}

/// A file that builds a whole service gives none an empty environment.
#[test]
fn every_service_a_test_builds_is_given_it() {
    fn read(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                // A comment between the arguments ends no statement.
                let code: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .collect();
                let text = code.join("\n");
                let bare = text.split("Settings::new(").skip(1).any(|made| {
                    let made = made.split(';').next().unwrap_or("");
                    !made.contains("dials_nobody()")
                        && (made.contains("HashMap::new()")
                            || made.contains("Default::default()"))
                });
                if text.contains("Stack::build(") && bare {
                    found.push(path.display().to_string());
                }
            }
        }
    }
    let mut found = Vec::new();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    read(&src, &mut found);
    found.retain(|path| !path.ends_with("test_environment.rs"));
    assert!(found.is_empty(), "use dials_nobody(): {found:#?}");
}
