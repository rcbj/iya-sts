// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ADMINISTRATORS' SIDE (`admin-ui/devices_admin.ts`): an act of the
//! Devices page as its body says it, a report of the MDM feed, and what the
//! pages are told.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{number, string, string_or, trim, truthy_opt};

use crate::follow::Ended;
use crate::model::{
    counts, sentence, text, timeline, Device, ATTESTATION_FORMATS,
    ATTESTATION_LEVELS, COMPLIANCE_SOURCES, COMPLIANCE_STATES,
    DEVICE_KEY_CREDENTIAL_TYPE, DEVICE_SECRET_CREDENTIAL_TYPE, KEY_KINDS,
    KEY_KIND_FILTERS, KEY_PROOFS, OWNER_KINDS, PLATFORMS, STATUSES,
};
use crate::register::{
    cut, spki_thumbprint, By, Done, Reader, Refused, Register, World,
};

/// The refusal of an act on no device in particular.
pub const NAME_IT: &str = "Name the device in `id`.";

const ACTIONS: [&str; 7] = [
    "create",
    "update",
    "remove",
    "add-key",
    "remove-key",
    "set-compliance",
    "set-status",
];
const FEED_STATES: [&str; 2] = ["compliant", "not-compliant"];
const FILTERS: [&str; 8] = [
    "q",
    "ownerKind",
    "owner",
    "application",
    "compliance",
    "attestation",
    "keyKind",
    "status",
];

static REGISTRATION: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/registration.json"))
        .unwrap_or_default()
});

/// What `GET /admin-api/ldap/devices` says of the container: whose word its
/// entries are (`sourceOfTruth`), and the `schema` of one.
// A constant's reading, which is a hot path: no span.
pub fn directory_table() -> &'static Json {
    &REGISTRATION["directory"]
}

// `String(value || '').trim()`.
fn trimmed(value: Option<&Json>) -> String {
    trim(&string_or(value, "")).to_string()
}

/// `row()`: a device as the pages show it, with its owner and its
/// applications by name. `is_live(session, owner)` says whether a sign-on
/// session is that person's and lasts.
#[tracing::instrument(level = "debug", skip_all)]
pub fn row(
    reader: &Reader<'_>,
    device: &Device,
    is_live: &dyn Fn(&str, &str) -> bool,
) -> Json {
    let owner = reader.owner(&device.owner);
    let mut out =
        device.view(|session| lives(reader, device, session, is_live));
    let names: Vec<String> = device
        .applications
        .iter()
        .map(|dn| reader.owner(dn).map(|o| o.name).unwrap_or_default())
        .collect();
    out["ownerFound"] = json!(owner.is_some());
    out["ownerName"] = json!(owner.map(|o| o.name).unwrap_or_default());
    out["applicationNames"] = json!(names);
    out
}

// `liveness()`.
fn lives(
    reader: &Reader<'_>,
    device: &Device,
    session: &str,
    is_live: &dyn Fn(&str, &str) -> bool,
) -> bool {
    device.owner_kind == "person"
        && !session.is_empty()
        && reader
            .owner(&device.owner)
            .is_some_and(|owner| is_live(session, &owner.name))
}

/// The words a page draws its choices from.
#[tracing::instrument(level = "debug")]
pub fn vocabulary() -> Json {
    json!({
        "ownerKinds": OWNER_KINDS, "keyKinds": KEY_KIND_FILTERS,
        "compliance": COMPLIANCE_STATES, "attestation": ATTESTATION_LEVELS,
        "statuses": STATUSES, "platforms": PLATFORMS,
    })
}

/// `filterOf()`: what a query narrows the list by.
#[tracing::instrument(level = "debug", skip_all)]
pub fn filter_of(query: &Json) -> Json {
    let mut out = crate::model::Object::new();
    for name in FILTERS {
        let value = match query.get(name) {
            Some(Json::Array(list)) => list.first(),
            other => other,
        };
        let value = value.map(string).unwrap_or_default();
        if !trim(&value).is_empty() {
            out.insert(name.into(), json!(trim(&value)));
        }
    }
    Json::Object(out)
}

/// `newView()`; `fields` are the create form's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn new_view(fields: Json) -> Json {
    json!({
        "ownerKinds": OWNER_KINDS, "platforms": PLATFORMS,
        "keyKinds": KEY_KINDS, "createFields": fields,
    })
}

/// `keySpecOf()`: a key typed in by value, proven by nobody.
fn key_spec_of(b: &Json) -> Json {
    let kind = b.get("keyKind").filter(|k| truthy_opt(Some(k)));
    let value = ["key", "value", "certificate", "jwk", "credentialId"]
        .iter()
        .find_map(|name| b.get(*name));
    let mut out = json!({
        "kind": trimmed(kind.or(b.get("kind"))), "proof": "admin",
    });
    if let Some(value) = value {
        out["value"] = value.clone();
    }
    if let Some(label) = b.get("keyLabel").or(b.get("label")) {
        out["label"] = label.clone();
    }
    out
}

/// An act of the page, done, and how its answer is made.
#[derive(Debug)]
pub struct Acted {
    pub done: Done,
    action: String,
    id: String,
}

/// `action()`: `actor` is who acts.
#[tracing::instrument(level = "debug", skip(register, body))]
pub fn act(
    register: &mut Register<'_>,
    body: &Json,
    actor: &str,
) -> Result<Acted, Refused> {
    let action = string_or(body.get("action"), "");
    if !ACTIONS.contains(&action.as_str()) {
        return Err(Refused {
            code: codes::STS_DEVICE_0013,
            why: format!(
                "Unknown action \"{action}\". The seven are: {}.",
                sentence(&ACTIONS)
            ),
        });
    }
    let named = body.get("id").filter(|id| truthy_opt(Some(id)));
    let id = trimmed(named.or(body.get("device")));
    if action != "create" && id.is_empty() {
        return Err(Refused {
            code: codes::STS_DEVICE_0007,
            why: NAME_IT.into(),
        });
    }
    let reason = cut(&string_or(body.get("reason"), ""), 500);
    let by = By::default();
    let mut spec = crate::model::Object::new();
    for name in [
        "label",
        "ownerKind",
        "owner",
        "platform",
        "model",
        "os",
        "applications",
    ] {
        if let Some(value) = body.get(name) {
            spec.insert(name.into(), value.clone());
        }
    }
    let done = match action.as_str() {
        "create" => {
            let typed = !trimmed(body.get("keyKind")).is_empty()
                && body
                    .get("key")
                    .is_some_and(|key| !trim(&string(key)).is_empty());
            let keys: Vec<Json> = match body.get("keys") {
                Some(Json::Array(keys)) => {
                    keys.iter().map(key_spec_of).collect()
                }
                _ if typed => vec![key_spec_of(body)],
                _ => Vec::new(),
            };
            spec.insert("keys".into(), json!(keys));
            spec.insert("method".into(), json!("admin"));
            register.create(&Json::Object(spec), actor, &by)
        }
        "update" => register.update(&id, &Json::Object(spec), actor),
        "remove" => register.remove(&id, None, actor, &by),
        "add-key" => register.add_key(&id, &key_spec_of(body), actor, &by),
        "remove-key" => {
            let key = body.get("key").filter(|key| truthy_opt(Some(key)));
            let key = string_or(key.or(body.get("keyId")), "");
            register.remove_key(&id, &key, actor, &by)
        }
        "set-compliance" => {
            let status = body.get("status").filter(|s| truthy_opt(Some(s)));
            let status = trimmed(status.or(body.get("compliance")));
            register.set_compliance(&id, &status, "admin", actor, &reason)
        }
        _ => {
            let status = trimmed(body.get("status"));
            let by = By {
                entity: "admin",
                ..By::default()
            };
            register.set_status(&id, &status, actor, &reason, &by)
        }
    }?;
    Ok(Acted { done, action, id })
}

impl Acted {
    /// The answer, once what follows from the act is done. `row` is the
    /// device as the pages show it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answer(
        &self,
        ended: &Ended,
        row: impl FnOnce(&Device) -> Json,
    ) -> Json {
        let (done, id) = (&self.done, &self.id);
        let message = match self.action.as_str() {
            "remove" => done.removal_message(ended),
            "set-compliance" => {
                let was = if done.moved {
                    format!(" (was {})", done.previous)
                } else {
                    " (unchanged)".into()
                };
                format!("Device {id} is {}{was}.", done.status)
            }
            "set-status" if done.moved => {
                let secret = if done.secret_revoked {
                    " and its Native SSO secret revoked"
                } else {
                    ""
                };
                format!(
                    "Device {id} is {}: {} sign-on session(s) it \
                     authenticated were ended, {} certificate(s) \
                     revoked{secret}.",
                    done.status, ended.sessions, ended.certificates
                )
            }
            "set-status" => format!("Device {id} is {}.", done.status),
            _ => done.message.clone(),
        };
        let gone = self.action == "remove";
        let mut out = json!({
            "ok": true, "message": message,
            "id": if gone { &done.removed } else { &done.device.id },
        });
        if !gone {
            out["device"] = row(&done.device);
        }
        if let Some(key) = &done.key {
            out["key"] = key["id"].clone();
        }
        if self.action.starts_with("set-") {
            out["previous"] = json!(done.previous);
            out["status"] = json!(done.status);
        }
        if gone || (self.action == "set-status" && done.moved) {
            out["sessionsEnded"] = json!(ended.sessions);
            out["certificatesRevoked"] = json!(ended.certificates);
        }
        out
    }
}

/// The reports of a feed's request, or why it is not taken.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reports(world: &dyn World, body: &Json) -> Result<Vec<Json>, Refused> {
    let reports = match body.get("reports") {
        Some(Json::Array(list)) => list.clone(),
        _ => vec![body.clone()],
    };
    let max = number(&world.setting("devices.complianceFeedMaxReports"));
    if reports.is_empty() || reports.len() as f64 > max {
        return Err(Refused {
            code: codes::STS_DEVICE_0034,
            why: format!(
                "A compliance report carries between 1 and {0} reports \
                 (devices.complianceFeedMaxReports); this one carries {1}.",
                sts_credentials::js::number_text(max),
                reports.len()
            ),
        });
    }
    Ok(reports)
}

// `deviceNamedBy()`: the device, and what the report named it by.
fn named_by(
    reader: &Reader<'_>,
    report: &Json,
) -> (Option<Device>, &'static str) {
    let id = text(report, "id");
    let thumbprint = text(report, "thumbprint");
    let certificate = text(report, "certificate");
    if !id.is_empty() {
        return (reader.by_id(&id), "id");
    }
    if !thumbprint.is_empty() {
        let kind = trimmed(report.get("keyKind"));
        let kind = if KEY_KINDS.contains(&kind.as_str()) {
            kind
        } else {
            String::new()
        };
        return (reader.by_key(trim(&thumbprint), &kind), "thumbprint");
    }
    if !certificate.is_empty() {
        let found = spki_thumbprint(trim(&certificate));
        let found = found.unwrap_or_else(|e| {
            tracing::debug!("devices: a report's certificate: {e}");
            String::new()
        });
        return (reader.by_key(&found, "x509"), "certificate");
    }
    (None, "report — give id, thumbprint or certificate")
}

/// One report taken: what its row of the answer says, and what follows.
pub struct Reported {
    pub row: Json,
    pub code: Option<ErrorCode>,
    pub steps: Vec<crate::follow::Step>,
}

/// One report of the MDM feed `client`, at its place in the request.
#[tracing::instrument(level = "debug", skip(register, report))]
pub fn report(
    register: &mut Register<'_>,
    report: &Json,
    index: usize,
    client: &str,
) -> Reported {
    let refused = |mut row: Json, code: ErrorCode, why: String| {
        row["ok"] = json!(false);
        row["errors"] = json!([why]);
        Reported {
            row,
            code: Some(code),
            steps: Vec::new(),
        }
    };
    let status = trimmed(report.get("status"));
    let (device, by) = named_by(&register.read(), report);
    let Some(device) = device else {
        return refused(
            json!({ "index": index }),
            codes::STS_DEVICE_0007,
            format!("No device in this realm is named by that {by}."),
        );
    };
    let row = json!({ "index": index, "id": device.id });
    if !FEED_STATES.contains(&status.as_str()) {
        let why = format!(
            "A report's status is compliant or not-compliant, not \"{}\".",
            cut(&status, 32)
        );
        return refused(row, codes::STS_DEVICE_0011, why);
    }
    let reason = cut(&string_or(report.get("reason"), ""), 500);
    let reason = match (reason.is_empty(), client.is_empty()) {
        (false, _) => reason,
        (true, true) => "Reported by the MDM feed.".into(),
        (true, false) => format!("Reported by the MDM feed {client}."),
    };
    let actor = if client.is_empty() { "mdm" } else { client };
    let done =
        register.set_compliance(&device.id, &status, "mdm", actor, &reason);
    match done {
        Ok(done) => Reported {
            row: json!({
                "index": index, "id": device.id, "ok": true,
                "previous": done.previous, "status": done.status,
                "changed": done.moved, "signalled": done.signalled,
            }),
            code: None,
            steps: done.steps,
        },
        Err(no) => {
            let mut out = refused(row, no.code, no.why.clone());
            // The register's own refusal is answered whole.
            out.row["error"] = json!(no.why);
            out
        }
    }
}

/// `mdmFeed()`'s answer over what became of each report, and the code of a
/// feed none of whose was taken.
#[tracing::instrument(level = "debug", skip_all)]
pub fn feed_answer(taken: &[Reported]) -> (Json, Option<ErrorCode>) {
    let applied = taken.iter().filter(|one| one.code.is_none()).count();
    let rows: Vec<&Json> = taken.iter().map(|one| &one.row).collect();
    let mut out = json!({
        "ok": applied > 0, "applied": applied,
        "refused": taken.len() - applied, "results": rows,
        "message": format!("{applied} of {} report(s) applied.", taken.len()),
    });
    if applied > 0 {
        return (out, None);
    }
    let said: Vec<String> = rows
        .iter()
        .map(|row| {
            let errors = row["errors"].as_array().into_iter().flatten();
            errors.map(string).collect::<Vec<_>>().join(" ")
        })
        .collect();
    out["errors"] =
        json!([format!("No report was applied: {}", said.join(" | "))]);
    let code = taken.first().and_then(|one| one.code);
    (out, code.or(Some(codes::STS_DEVICE_0007)))
}

/// What the registration page is told that is not the register's own.
pub struct Registration {
    pub admin_device: Json,
    /// `mode.acceptsUnattestedDeviceKeys()`.
    pub accepts_unattested: bool,
    /// `mode.requiresFreshKeyAttestation()`.
    pub requires_fresh: bool,
    pub trust_anchors: Json,
    pub challenges: Json,
    pub settings: Json,
    /// The snapshot of Google's status list.
    pub android_status: Json,
}

/// `registrationView()`, with Google's status list.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registration_view(world: &dyn World, of: Registration) -> Json {
    let table = &*REGISTRATION;
    let notes = &table["notes"];
    let on = |key: &str| world.setting(key) == true;
    let max = number(&world.setting("devices.complianceFeedMaxReports"));
    json!({
        "enrolment": table["enrolment"],
        "recognition": table["recognition"],
        "ownerKinds": OWNER_KINDS,
        "keyKinds": KEY_KINDS,
        "keyProofs": KEY_PROOFS,
        "attestationLevels": ATTESTATION_LEVELS,
        "attestationFormats": ATTESTATION_FORMATS,
        "complianceStates": COMPLIANCE_STATES,
        "complianceSources": COMPLIANCE_SOURCES,
        "mdmFeed": {
            "built": true,
            "path": "POST /admin-api/device-compliance",
            "scope": "device:compliance",
            "role": "DEVICE_COMPLIANCE",
            "maxReports": sts_credentials::js::num(max),
            "identifiedBy":
                ["id", "thumbprint (with keyKind)", "certificate"],
            "source": "mdm",
        },
        "receivedCaep": {
            "built": true, "source": "caep", "via": "/admin/federation",
        },
        "signals": {
            "caep": [
                "device-compliance-change",
                "risk-level-change (principal DEVICE)",
                format!(
                    "credential-change (x509, fido2-platform, \
                     fido2-roaming, {DEVICE_KEY_CREDENTIAL_TYPE}, \
                     {DEVICE_SECRET_CREDENTIAL_TYPE})"
                ),
                notes["caepSessions"],
            ],
            "risc": ["credential-compromise", notes["riscSessionsRevoked"]],
            "subject": notes["subject"],
        },
        "recordedAt": {
            "signIn": notes["recordedAtSignIn"],
            "tokenEndpoint": notes["recordedAtTokenEndpoint"],
        },
        "decisions": {
            "riskSignals": [
                "compromised-device", "non-compliant-device",
                "unregistered-device", "compliant-attested-device",
                "compliant-device", "browser-token-replayed",
                "browser-token-foreign", "browser-context-changed",
            ],
            "expectRegistered": on("devices.expectRegistered"),
            "refuseCompromised":
                world.setting("devices.refuseCompromised") != false,
            "requireCompliantDevice": on("devices.requireCompliantDevice"),
            "compliantDeviceAttested": on("devices.compliantDeviceAttested"),
            "adminDevice": of.admin_device,
            "policy": "role-issuance: device-compromised, device-required \
                       and device-required-admin, reading \
                       urn:sts:xacml:device-* and \
                       urn:sts:xacml:device-requirement",
            "acr": "urn:sts:acr:compliant-device",
            "claim": "device_id — the register's id for a public client, \
                      sector-derived for a pairwise one, none for an \
                      ephemeral one; in the ID Token, the access token and \
                      introspection",
        },
        "unattestedKeys": {
            "accepted": of.accepts_unattested,
            "predicate": "acceptsUnattestedDeviceKeys",
            "adminKeys": notes["adminKeys"],
        },
        "freshKeyAttestation": {
            "required": of.requires_fresh,
            "predicate": "requiresFreshKeyAttestation",
            "nonce": "/.well-known/est[/<label>]/nonce",
            "scep": notes["scepFreshness"],
        },
        "trustAnchors": of.trust_anchors,
        "challenges": of.challenges,
        "settings": of.settings,
        "androidStatus": of.android_status,
    })
}

/// `monitorView()`: the register tallied, its last days, and what this
/// process recognised. `days` is the query's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn monitor_view(
    reader: &Reader<'_>,
    is_live: &dyn Fn(&str, &str) -> bool,
    events: &[Json],
    days: f64,
    activity: Json,
    now_ms: i64,
) -> Json {
    let all = reader.all();
    let tally = counts(all.iter(), |d| lives(reader, d, &d.session, is_live));
    json!({
        "counts": tally,
        "timeline": timeline(events, days, now_ms),
        "activity": activity,
        "complianceSources": COMPLIANCE_SOURCES,
    })
}
