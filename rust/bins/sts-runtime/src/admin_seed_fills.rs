// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A START GIVES THE APPLICATIONS AN EARLIER RELEASE SEEDED
//! (`common/applications.js`'s `seedInternalApplications()` after its
//! rows): an entry that is there is left alone by the seed, so what this
//! release added to it is filled in where it is ABSENT and nothing held is
//! changed. The values are Node's own, in the table's `fills`.
//!
//! * `fillApiPermissions()`: a permission an API defines now.
//! * `fillClientGrants()`: a delegated permission grant, and its consent.
//! * `fillRetiredClientFlags()`: a flag no longer seeded, taken off.
//! * `fillStaticSurfaceResponseModes()`: the static surfaces' response
//!   modes, where the entry lists none.
//! * In the default realm alone, `retireDebuggerApiApplication()` (#1717)
//!   and `adoptPinnedSecret()` (#2220): a changed `adminApi.clientSecret`
//!   becomes a new client secret, and the one it replaces goes on
//!   authenticating for `oauth2.clientSecretOverlapS`.
//!
//! `finishClientSecretWrite()` is private to the register, so the adoption
//! writes what that would of an entry the seed made: the registration
//! document's secret and its expiry, and the method where it names none.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_registers::applications::checks::values::record_oauth_confidential;
use sts_registers::applications::record::{first_of, values_of, Record};
use sts_registers::applications::write::How;

use super::{RealmBuilder, TABLE};

/// The client this service's own management API is called as.
pub(super) const API_CLIENT: &str = "sts-api-client";

/// The debugger's api, an application of its own until #1717.
const DEBUGGER_API: &str = "sts-debugger-api";

fn quiet() -> How {
    How {
        quiet: true,
        ..How::default()
    }
}

fn texts(value: &Json) -> Vec<String> {
    values_of(Some(value))
}

fn rows(of: &str) -> Map<String, Json> {
    TABLE["fills"][of].as_object().cloned().unwrap_or_default()
}

/// The wanted values an attribute does not hold.
fn missing(record: &Record, name: &str, wanted: Vec<String>) -> Vec<String> {
    let held = values_of(record.fields.get(name));
    wanted.into_iter().filter(|v| !held.contains(v)).collect()
}

impl RealmBuilder {
    /// `pinnedSecretOf('sts-api-client')`, in the default realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pinned_secret(&self) -> String {
        self.settings
            .value_of("adminApi.clientSecret")
            .as_str()
            .to_string()
    }

    // The entry, where the realm holds it.
    fn seeded(&self, identifier: &str) -> Option<Record> {
        let loaded = self.apps.load(identifier);
        loaded.known.then_some(loaded.record)
    }

    // `setField()`, which ADDS to a multi-valued attribute.
    fn add(&self, record: &mut Record, name: &str, values: &[String]) -> bool {
        if values.is_empty() {
            return true;
        }
        self.apps
            .set_field(record, name, &json!(values))
            .unwrap_or_else(|e| {
                tracing::warn!("{}{}", tag(e.code), e.message);
                false
            })
    }

    // A record written, and the audit row; or why it was not.
    fn fill(
        &self,
        record: &mut Record,
        changed: bool,
        done: (&str, Json),
        not: &str,
    ) {
        let identifier = record.identifier.clone();
        if !changed || !self.apps.save(record, &quiet()) {
            tracing::warn!(
                "{}applications: \"{}\" {} — the directory would not take \
                 the write.",
                tag(codes::STS_REG_0020),
                identifier,
                not
            );
            return;
        }
        let (what, mut detail) = done;
        detail["identifier"] = json!(identifier);
        detail["seeded"] = json!(true);
        self.audit.audit(&json!({
            "action": "application.update", "actor": "",
            "protocol": "internal", "channel": "internal",
            "target": identifier,
            "summary": format!("Application \"{identifier}\" {what}"),
            "detail": detail,
        }));
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn fill_api_permissions(&self) {
        for (identifier, wanted) in rows("permissions") {
            let Some(mut record) = self.seeded(&identifier) else {
                continue;
            };
            let name = |v: &String| {
                v.split('|').next().unwrap_or("").trim().to_string()
            };
            let held: Vec<String> =
                values_of(record.fields.get("oauthPermission"))
                    .iter()
                    .map(name)
                    .collect();
            let absent: Vec<String> = texts(&wanted)
                .into_iter()
                .filter(|v| !held.contains(&name(v)))
                .collect();
            if absent.is_empty() {
                continue;
            }
            let names = absent.iter().map(name).collect::<Vec<_>>().join(", ");
            let set = self.add(&mut record, "oauthPermission", &absent);
            self.fill(
                &mut record,
                set,
                (
                    &format!(
                        "was given the permission(s) {names} this release \
                         defines on it"
                    ),
                    json!({ "attribute": "oauthPermission", "added": names }),
                ),
                &format!("was not given the permission(s) {names}"),
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn fill_client_grants(&self) {
        let (grant, consent) =
            ("oauthDelegatedPermission", "oauthGlobalConsent");
        for (identifier, wanted) in rows("grants") {
            let Some(mut record) = self.seeded(&identifier) else {
                continue;
            };
            let grants = missing(&record, grant, texts(&wanted["grants"]));
            let consents =
                missing(&record, consent, texts(&wanted["consents"]));
            if grants.is_empty() && consents.is_empty() {
                continue;
            }
            let set = self.add(&mut record, grant, &grants)
                && self.add(&mut record, consent, &consents);
            let or_none = |l: &[String]| {
                if l.is_empty() {
                    "(none)".to_string()
                } else {
                    l.join(", ")
                }
            };
            let added = [grants.clone(), consents.clone()].concat().join(", ");
            self.fill(
                &mut record,
                set,
                (
                    &format!(
                        "was given the delegated permission grant(s) {} and \
                         the global consent(s) {} this release seeds it with",
                        or_none(&grants),
                        or_none(&consents)
                    ),
                    json!({ "attribute": grant, "added": added }),
                ),
                &format!(
                    "was not given the delegated permission grant(s) {added}"
                ),
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn fill_retired_client_flags(&self) {
        for (identifier, flags) in rows("retiredFlags") {
            let Some(mut record) = self.seeded(&identifier) else {
                continue;
            };
            let cleared: Vec<String> = texts(&flags)
                .into_iter()
                .filter(|name| {
                    first_of(&record.fields, name).eq_ignore_ascii_case("true")
                })
                .collect();
            if cleared.is_empty() {
                continue;
            }
            for name in &cleared {
                record.fields.shift_remove(name);
            }
            let names = cleared.join(", ");
            self.fill(
                &mut record,
                true,
                (
                    &format!(
                        "no longer declares {names}, which this release does \
                         not seed it with"
                    ),
                    json!({ "attribute": names, "removed": names }),
                ),
                &format!("still declares {names}"),
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn fill_static_surface_response_modes(&self) {
        let modes = texts(&TABLE["fills"]["responseModes"]);
        for identifier in texts(&TABLE["fills"]["staticSurfaces"]) {
            let Some(mut record) = self.seeded(&identifier) else {
                continue;
            };
            let name = "oauthResponseMode";
            let held = values_of(record.fields.get(name));
            if held.iter().any(|v| !v.trim().is_empty()) {
                continue;
            }
            record.fields.shift_remove(name);
            // An entry seeded before the mark existed is the seed's; one
            // somebody else registered keeps its mark.
            if values_of(record.fields.get("appRegisteredBy")).is_empty() {
                self.add(
                    &mut record,
                    "appRegisteredBy",
                    &["startup".to_string()],
                );
            }
            let set = self.add(&mut record, name, &modes);
            let listed = modes.join(", ");
            self.fill(
                &mut record,
                set,
                (
                    &format!(
                        "was given the response modes {listed} this release \
                         seeds it with"
                    ),
                    json!({ "attribute": name, "added": listed }),
                ),
                &format!("was not given the response modes {listed}"),
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn retire_debugger_api_application(&self) {
        let by_startup =
            |r: &Record| first_of(&r.fields, "appRegisteredBy") == "startup";
        if let Some(api) = self.seeded(DEBUGGER_API) {
            let base = first_of(&api.fields, "oauthPermissionBaseUri");
            if by_startup(&api) && base == "urn:sts:debugger-api:" {
                let gone = self
                    .apps
                    .delete_application(DEBUGGER_API, &json!({ "actor": "" }));
                if gone.answer["ok"] == true {
                    tracing::info!(
                        "applications: the seeded \"{}\" resource row was \
                         removed — the debugger's UI and api are one client, \
                         \"sts-debugger-ui\", since #1717.",
                        DEBUGGER_API
                    );
                }
            }
        }
        let Some(mut ui) = self.seeded("sts-debugger-ui").filter(by_startup)
        else {
            return;
        };
        let permission = "urn:sts:debugger-api:debugger";
        let mut touched = false;
        for name in [
            "oauthDelegatedPermission",
            "oauthGlobalConsent",
            "oauthAllowedScope",
        ] {
            let held = values_of(ui.fields.get(name));
            if !held.iter().any(|v| v == permission) {
                continue;
            }
            let kept: Vec<String> =
                held.into_iter().filter(|v| v != permission).collect();
            ui.fields.shift_remove(name);
            self.add(&mut ui, name, &kept);
            touched = true;
        }
        if touched {
            self.fill(
                &mut ui,
                true,
                (
                    "no longer holds the retired debugger api permission \
                     (#1717)",
                    json!({ "attribute": permission }),
                ),
                "still holds the retired debugger api permission",
            );
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn adopt_pinned_secret(&self) {
        let pinned = self.pinned_secret();
        if pinned.is_empty() {
            return;
        }
        let Some(mut record) = self.seeded(API_CLIENT) else {
            return;
        };
        let held = self.apps.client_secret_records_of(&record.fields);
        if held.iter().any(|one| one.secret == pinned) {
            return;
        }
        let number = |key: &str| self.settings.value_of(key).as_int();
        let overlap = number("oauth2.clientSecretOverlapS").max(0);
        let most = number("oauth2.clientSecretsMax").max(1) as usize;
        let added = self.apps.new_client_secret_record(
            &pinned,
            None,
            "adminApi.clientSecret",
        );
        let at = added.created_at;
        let mut all = vec![added.clone()];
        all.extend(
            held.into_iter()
                .filter(|one| {
                    overlap > 0 && !(one.expires_at > 0 && one.expires_at <= at)
                })
                .map(|mut one| {
                    let until = at + overlap;
                    one.expires_at = if one.expires_at > 0 {
                        one.expires_at.min(until)
                    } else {
                        until
                    };
                    one
                })
                .take(most - 1),
        );
        let kept = all.len() - 1;
        if let Err(e) = self.apps.write_client_secret_records(&mut record, &all)
        {
            tracing::error!(
                "{}applications: the adminApi.clientSecret value could not \
                 be written to \"{}\": {}",
                tag(codes::STS_REG_0213),
                API_CLIENT,
                e.message
            );
            return;
        }
        let method = self.finish_secret(&mut record);
        if !self.apps.save(&mut record, &How::actor("startup")) {
            tracing::error!(
                "{}applications: the adminApi.clientSecret value could not \
                 be written to \"{}\": the directory would not take it.",
                tag(codes::STS_REG_0213),
                API_CLIENT
            );
            return;
        }
        let mut summary = "the adminApi.clientSecret value was adopted as a \
                           new client secret"
            .to_string();
        if kept > 0 {
            summary.push_str(&format!(
                ", and the {kept} it replaces go on authenticating for \
                 oauth2.clientSecretOverlapS"
            ));
        }
        self.audit.audit(&json!({
            "action": "application.update", "actor": "startup",
            "protocol": "console", "channel": "internal",
            "target": API_CLIENT,
            "summary": format!("Application \"{API_CLIENT}\": {summary}"),
            "detail": { "identifier": API_CLIENT,
                        "attribute": "oauthClientSecret",
                        "tokenEndpointAuthMethod": method,
                        "mode": "adopt-pinned", "secretId": added.id,
                        "overlapUntil": if kept > 0 {
                            (at + overlap) * 1000
                        } else { 0 } },
        }));
        tracing::info!("applications: \"{}\" — {}.", API_CLIENT, summary);
    }

    // `finishClientSecretWrite()` before its save: the method a secret is
    // presented by, where the entry names none, and the registration
    // document. The method set, or ''.
    fn finish_secret(&self, record: &mut Record) -> &'static str {
        let name = "oauthTokenEndpointAuthMethod";
        let before = first_of(&record.fields, name);
        let set = matches!(before.trim(), "" | "none");
        let basic = "client_secret_basic";
        if set {
            record.fields.shift_remove(name);
            self.add(record, name, &[basic.to_string()]);
        }
        record_oauth_confidential(record, None);
        let document = first_of(&record.fields, "appRegistrationJson");
        let primary = self.apps.primary_client_secret_of(&record.fields, None);
        if let (false, Some(primary)) = (document.is_empty(), primary) {
            match serde_json::from_str::<Json>(&document) {
                Ok(mut held) if held.is_object() => {
                    held["client_secret"] = json!(primary.secret);
                    held["client_secret_expires_at"] =
                        json!(primary.expires_at);
                    if set {
                        held["token_endpoint_auth_method"] = json!(basic);
                    }
                    let text = [held.to_string()];
                    self.add(record, "appRegistrationJson", &text);
                }
                other => tracing::warn!(
                    "{}applications: appRegistrationJson on \"{}\" is not \
                     valid JSON, so the client secret is on the attribute \
                     and not in the stored document. {}",
                    tag(codes::STS_REG_0024),
                    record.identifier,
                    other.err().map(|e| e.to_string()).unwrap_or_default()
                ),
            }
        }
        if set {
            basic
        } else {
            ""
        }
    }
}
