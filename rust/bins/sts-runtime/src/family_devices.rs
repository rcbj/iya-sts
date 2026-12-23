// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! DEVICES ON THE MANAGEMENT API (`admin-ui/devices_admin.ts`): the
//! register's list and its acts, a person's devices on their page, the
//! posture feed, the monitor, and what is told of registration.
//!
//! The register itself is `devices.rs`, which the sign-in service and the
//! gates ask too.

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm_store::RealmMap;
use sts_credentials::js::{string_or, trim};
use sts_devices::admin::{self, Reported};
use sts_devices::model::Device;
use sts_devices::register::{By, Reader, Refused, World as _};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_trust::shipped::{self, Kind};

use crate::admin_api::roles::create_fields;
use crate::devices::Register;
use crate::family::{Family, Opened, Shared};

/// Who acts, where the caller is the management API.
const VIA: &str = "the management API at /admin-api/devices";
const PURPOSES: [&str; 3] = ["key", "webauthn", "csr-attestation"];

/// The family.
pub struct Devices {
    shared: Arc<Shared>,
    challenges: OnceLock<RealmMap<Json>>,
}

fn answered(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

fn refused(code: ErrorCode, body: Json) -> Answered {
    Answered {
        status: 400,
        body,
        code: Some(code),
    }
}

// The register's refusal, which says it twice, and the page's own.
fn no(of: &Refused, page: bool) -> Answered {
    let mut body = json!({ "ok": false });
    if !page {
        body["error"] = json!(of.why);
    }
    body["errors"] = json!([of.why]);
    refused(of.code, body)
}

impl Devices {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(Devices {
            challenges: OnceLock::new(),
            shared,
        })
    }

    // A hot path, an accessor: no span.
    fn register(&self) -> &Arc<Register> {
        &self.shared.deps.devices
    }

    // Whether a session is its owner's and lasts, for a row's words.
    fn live(&self) -> impl Fn(&str, &str) -> bool + '_ {
        |session, owner| self.register().is_live(session, owner)
    }

    fn row(&self, reader: &Reader<'_>, device: &Device) -> Json {
        admin::row(reader, device, &self.live())
    }

    /// `listView()`.
    fn list(&self, asked: &Asked<'_>) -> Answered {
        let query = Json::Object(asked.query.clone().into_iter().collect());
        let vocabulary = admin::vocabulary();
        if let Some(named) = query.get("device") {
            let id = string_or(Some(named), "");
            let row = self.register().read(|reader| {
                reader.by_id(&id).map(|device| self.row(reader, &device))
            });
            let found = row.is_some();
            return Answered {
                status: 200,
                body: json!({
                    "found": found, "id": id, "device": row,
                    "vocabulary": vocabulary,
                }),
                code: (!found).then_some(codes::STS_DEVICE_0007),
            };
        }
        let filter = admin::filter_of(&query);
        self.register().read(|reader| {
            let rows = reader.list(&filter);
            let paging = Paging::of(
                asked.query,
                rows.len(),
                Options {
                    noun: "devices",
                    ..Options::default()
                },
            );
            let shown: Vec<Json> = paging
                .slice(&rows)
                .iter()
                .map(|device| self.row(reader, device))
                .collect();
            answered(json!({
                "total": reader.count(), "matched": rows.len(),
                "filter": filter, "devices": shown,
                "page": paging.page, "pages": paging.pages,
                "perPage": paging.per_page,
                "devicesPaging": paging.to_json(),
                "vocabulary": vocabulary,
            }))
        })
    }

    /// `action()`.
    fn act(&self, asked: &Asked<'_>) -> Answered {
        let mut body = asked.body.clone();
        if !body.is_object() {
            body = json!({});
        }
        body["action"] = json!(asked.action);
        let done = self
            .register()
            .act(true, |register| admin::act(register, &body, VIA));
        let done = match done {
            Ok(done) => done,
            // The page's two refusals are not the register's.
            Err(why) => {
                let page = why.code == codes::STS_DEVICE_0013
                    || why.why == admin::NAME_IT;
                return no(&why, page);
            }
        };
        let ended = self.register().follow(&done.done.steps);
        let body = done.answer(&ended, |device| {
            self.register().read(|reader| {
                // As it is now: what followed may have changed it.
                let held = reader.by_id(&device.id);
                self.row(reader, held.as_ref().unwrap_or(device))
            })
        });
        answered(body)
    }

    /// `mdmFeed()`: each report its own act, so one that is refused takes
    /// none of the others with it.
    fn feed(&self, asked: &Asked<'_>) -> Answered {
        let client = asked.caller.map_or("", |c| c.client_id.as_str());
        let reports = match admin::reports(self.register().as_ref(), asked.body)
        {
            Ok(reports) => reports,
            Err(why) => return no(&why, true),
        };
        let taken: Vec<Reported> = reports
            .iter()
            .enumerate()
            .map(|(index, one)| self.report(one, index, client))
            .collect();
        let (body, code) = admin::feed_answer(&taken);
        tracing::info!(
            "devices: mdm feed {client} reported {} device(s); {} applied.",
            taken.len(),
            body["applied"]
        );
        match code {
            Some(code) => refused(code, body),
            None => answered(body),
        }
    }

    fn report(&self, one: &Json, index: usize, client: &str) -> Reported {
        let done = self.register().act(true, |register| {
            Ok(admin::report(register, one, index, client))
        });
        match done {
            Ok(done) => {
                self.register().follow(&done.steps);
                done
            }
            Err(why) => Reported {
                row: json!({
                    "index": index, "ok": false, "error": why.why,
                    "errors": [why.why],
                }),
                code: Some(why.code),
                steps: Vec::new(),
            },
        }
    }

    /// `devicesJson()`: a person's, on their page.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn of_person(&self, named: &str) -> Json {
        let who = trim(named);
        let held = self.register().read(|reader| {
            let held = if who.is_empty() {
                Vec::new()
            } else {
                reader.list_for(who)
            };
            let live = |session: &str| self.register().is_live(session, who);
            held.iter().map(|one| one.view(live)).collect::<Vec<Json>>()
        });
        json!({
            "user": who,
            "maxPerPerson": self.register().setting("devices.maxPerPerson"),
            "devices": held,
        })
    }

    fn users_devices(&self, asked: &Asked<'_>) -> Answered {
        let named = |name: &str| string_or(asked.query.get(name), "");
        let who = match named("user") {
            who if who.is_empty() => named("username"),
            who => who,
        };
        answered(self.of_person(&who))
    }

    /// `remove-device` of `credentialAdminAction()`.
    fn remove_of_person(&self, asked: &Asked<'_>) -> Answered {
        let named = |name: &str| string_or(asked.body.get(name), "");
        let who = match named("user") {
            who if who.is_empty() => named("username"),
            who => who,
        };
        let who = trim(&who).to_string();
        let id = trim(&named("id")).to_string();
        if who.is_empty() {
            let why = "Name the person in `user`.";
            return refused(
                codes::STS_ADMIN_0518,
                json!({ "ok": false, "errors": [why] }),
            );
        }
        let by = By {
            entity: "admin",
            ..By::default()
        };
        let gone = self
            .register()
            .act(true, |register| register.remove(&id, Some(&who), "", &by));
        let said = if gone.is_ok() {
            "removed"
        } else {
            "could not remove"
        };
        let actor = asked.caller.map_or("", |c| c.name.as_str());
        let mut detail = json!({
            "username": who, "via": "/admin-api/users", "id": id,
        });
        if let Err(why) = &gone {
            detail["errors"] = json!([why.why]);
        }
        let row = json!({
            "category": "admin", "action": "admin.device.removed",
            "actor": actor, "target": who,
            "outcome": if gone.is_ok() { "success" } else { "failure" },
            "summary": format!("{said} device {id} of {who}"),
            "detail": detail,
        });
        if self.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("devices: an audit row was not kept.");
        }
        match gone {
            Ok(done) => {
                self.register().follow(&done.steps);
                answered(json!({
                    "ok": true, "username": who, "removed": id,
                    "message": format!(
                        "Device {id} of {who} is removed, with its Native \
                         SSO secret; the apps on it sign in again."),
                }))
            }
            Err(why) => {
                refused(why.code, json!({ "ok": false, "errors": [why.why] }))
            }
        }
    }

    /// `trustAnchors()`.
    fn trust_anchors(&self) -> Json {
        let row = |kind: &str, setting: &str, ships: Option<Kind>| {
            let configured =
                string_or(Some(&self.register().setting(setting)), "");
            let own = sts_pki::foreign::certificate_bundle(&configured).0.len();
            let held = ships.map(shipped::certificates).unwrap_or_default();
            let (source, count) = if own > 0 {
                ("configured", own)
            } else if held.is_empty() {
                ("none", 0)
            } else {
                ("shipped", held.len())
            };
            json!({
                "kind": kind, "setting": setting, "source": source,
                "count": count,
                "shipped": ships.map(shipped::describe).unwrap_or_default(),
            })
        };
        json!([
            row(
                "android-key-attestation",
                "devices.androidAttestationTrustAnchors",
                Some(Kind::AndroidKeyAttestation),
            ),
            row(
                "apple-app-attest",
                "devices.appleAppAttestTrustAnchors",
                Some(Kind::AppleAppAttest),
            ),
            row("tcg-tpm2-key", "devices.tpmTrustAnchors", None),
            {
                "kind": "webauthn",
                "setting": "webauthn.attestationTrustAnchors",
                "source": "the FIDO Metadata Service import and the setting, \
                           verified at the credential's registration (#105)",
                "count": null, "shipped": [],
            },
        ])
    }

    /// `describeChallenges()`.
    fn challenges(&self) -> Json {
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let live = self.challenges.get().map_or(0, |held| {
            held.entries()
                .iter()
                .filter(|(_, row)| {
                    row["expiresAt"].as_f64().is_some_and(|at| at > now)
                })
                .count()
        });
        json!({
            "store": "devices.challenges", "perRealm": true,
            "persisted": true, "live": live,
            "ttlSeconds":
                self.register().setting("devices.challengeTtlSeconds"),
            "max": self.register().setting("devices.maxChallenges"),
            "purposes": PURPOSES,
        })
    }

    /// `registrationViewWithStatus()`.
    fn registration(&self, asked: &Asked<'_>) -> Answered {
        let mode = &self.shared.deps.mode;
        let register = self.register();
        answered(admin::registration_view(
            register.as_ref(),
            admin::Registration {
                admin_device: register.requirement_view(),
                accepts_unattested: mode.accepts_unattested_device_keys(),
                requires_fresh: mode.requires_fresh_key_attestation(),
                trust_anchors: self.trust_anchors(),
                challenges: self.challenges(),
                settings: asked.setup.map_or(Json::Null, |setup| {
                    setup.page_settings("/admin/device-registration")
                }),
                // The datasets Google's list is one of are not in this
                // runtime, which the page then says.
                android_status: json!({
                    "active": "",
                    "error": "the Android status list is not kept by this \
                              service yet",
                }),
            },
        ))
    }

    /// `monitorView()`.
    fn monitor(&self, asked: &Asked<'_>) -> Answered {
        let days = sts_credentials::js::number_opt(asked.query.get("days"));
        let register = self.register();
        let activity = register.activity.view(&sts_core::realm::current_id());
        answered(register.read(|reader| {
            admin::monitor_view(
                reader,
                &self.live(),
                &register.events(),
                if days == 0.0 || days.is_nan() {
                    30.0
                } else {
                    days
                },
                activity,
                register.now_ms(),
            )
        }))
    }
}

impl Family for Devices {
    fn name(&self) -> &'static str {
        "devices"
    }

    fn administers(&self, name: &str) -> bool {
        matches!(
            name,
            "devices" | "device-registration" | "device-compliance"
        )
    }

    fn opened(&self, services: &Opened) {
        self.register().opened(&services.pki);
        if self.challenges.set(services.challenges.clone()).is_err() {
            tracing::debug!("devices: the challenges were given already.");
        }
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        Some(match (asked.family, asked.path, asked.action) {
            ("device-registration", _, "") => self.registration(asked),
            ("device-compliance", _, _) => self.feed(asked),
            (_, "/admin-api/users/devices", _) => self.users_devices(asked),
            (_, _, "remove-device") => self.remove_of_person(asked),
            (_, "/admin-api/devices/monitor", _) => self.monitor(asked),
            (_, "/admin-api/devices/new", _) => {
                answered(admin::new_view(create_fields("devices")))
            }
            (_, "/admin-api/devices", "") => self.list(asked),
            _ => self.act(asked),
        })
    }
}
