// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PARANOID PKI MODE, THE SIGNER TRUSTSTORE AND WHAT IS PINNED, on
//! `/admin-api/pki/trust` (`admin_views.ts`'s `pkiTrustJson()`,
//! `admin_actions.ts`'s `pkiTrustAction()`, #1360). The rules are
//! [`sts_trust`]'s; here is what an administrator is told and what the
//! audit log is given.
//!
//! The view carries certificates and sentences only. A refusal's code is
//! recorded and never drawn, so a pin leaves here without its `code`.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_mgmt_api::config_view::ProcessFacts;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::{override_durability, Answered};
use sts_trust::door::Door;
use sts_trust::pins::{PinnedCertificate, Pins};
use sts_trust::signers::AddOptions;
use sts_trust::{purposes, Fault};

use super::{finish, ok, refused, text};

const ACTIONS: [&str; 4] = ["add", "remove", "recheck", "set-row"];

pub(super) struct SignerTrust<'a> {
    pub door: &'a Door,
    pub pins: &'a Pins,
    pub settings: &'a Settings,
    pub facts: ProcessFacts,
    pub audit: &'a sts_audit::AuditLog,
    /// How many anchors the client-certificate truststore holds.
    pub client_anchors: usize,
    /// The caller, whom a row says it was added by.
    pub actor: String,
}

fn failed(fault: &Fault) -> Answered {
    tracing::error!("admin-api: the signer truststore: {fault}");
    Answered {
        status: 500,
        body: json!({ "ok": false,
                      "errors": ["The signer truststore could not be read."] }),
        code: Some(codes::STS_API_0141),
    }
}

/// A pin as it is drawn: no certificate, and no code.
fn drawn(pin: &PinnedCertificate) -> Json {
    let mut row = json!(pin);
    if let Some(row) = row.as_object_mut() {
        for name in ["code", "pem", "chain"] {
            row.remove(name);
        }
    }
    row
}

/// The body's `purposes`: one, or a list of them.
fn purposes_of(body: &Json) -> Vec<String> {
    let said = |one: &Json| match one {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    };
    match body.get("purposes") {
        Some(Json::Array(all)) => all.iter().map(said).collect(),
        None | Some(Json::Null) => Vec::new(),
        Some(Json::String(s)) if s.is_empty() => Vec::new(),
        Some(one) => vec![said(one)],
    }
}

/// The body's `certificates`: a text, or a list of them.
fn certificates_of(body: &Json) -> String {
    match body.get("certificates") {
        Some(Json::Array(all)) => all
            .iter()
            .filter_map(Json::as_str)
            .collect::<Vec<_>>()
            .join("\n"),
        _ => text(body, "certificates"),
    }
}

impl SignerTrust<'_> {
    /// `GET /admin-api/pki/trust`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn view(&self, query: &Query) -> Answered {
        self.read(query).map_or_else(|fault| failed(&fault), ok)
    }

    fn read(&self, query: &Query) -> Result<Json, Fault> {
        let rules = self.door.rules();
        let master = rules.in_force(None);
        let counters = self.door.counters(None);
        let rows: Vec<Json> = purposes::rows()
            .iter()
            .map(|one| {
                let on = rules.row_on(&one.id, None);
                let count = counters.get(&one.id).cloned().unwrap_or_default();
                let exempt: Vec<Json> = one
                    .exemptions
                    .iter()
                    .map(|ex| json!({ "check": ex.check, "spec": ex.spec }))
                    .collect();
                json!({
                    "purpose": one.id, "setting": one.setting,
                    "title": one.title, "covers": one.covers,
                    "adds": one.adds, "anchors": one.anchors,
                    "exemptions": exempt, "phase": one.phase, "on": on,
                    "inForce": master.in_force && on,
                    "assessed": count.assessed, "refused": count.refused,
                    "lastRefusal":
                        count.last_refusal.map_or(String::new(), |r| r.why),
                })
            })
            .collect();
        let signers = self.door.signer_store();
        let entries = signers.list(None)?;
        let of = |kind: &str| entries.iter().filter(|e| e.kind == kind).count();
        let limits = signers.limits();
        let audited = self.pins.last(None);
        let options = Options {
            noun: "pins",
            name: "pins",
            ..Options::default()
        };
        let paging = Paging::of(query, audited.pins.len(), options);
        let shown: Vec<Json> =
            paging.slice(&audited.pins).iter().map(drawn).collect();
        Ok(json!({
            "realm": realm::current_id(),
            "master": {
                "value": master.master, "inForce": master.in_force,
                "decidedBy": master.decided_by,
                "product": rules.mode.current() == "product",
            },
            "rows": rows,
            "truststore": {
                "installed": limits.installed, "file": limits.file,
                "loadedFromFile": limits.loaded_from_file,
                "maxAnchors": limits.max_anchors,
                "maxIntermediates": limits.max_intermediates,
                "anchors": of("anchor"), "intermediates": of("intermediate"),
                "entries": entries,
            },
            "assessedAt": audited.assessed_at,
            "pins": shown,
            "pinsTotal": audited.pins.len(),
            "pinsPaging": paging.to_json(),
            "clientTruststore": { "href": "/admin/tls/trust",
                                  "count": self.client_anchors },
            "actions": ACTIONS,
        }))
    }

    /// `POST /admin-api/pki/trust/{action}`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn act(&self, action: &str, body: &Json) -> Answered {
        match action {
            "add" => self.add(body),
            "remove" => self.remove(body),
            "recheck" => self.recheck(),
            "set-row" => self.set_row(body),
            other => refused(
                codes::STS_ADMIN_0910,
                vec![format!(
                    "Unknown action \"{other}\". The four are: {}.",
                    ACTIONS.join(", ")
                )],
            ),
        }
    }

    fn record(&self, summary: String, mut detail: Json) {
        detail["via"] = json!("api");
        self.audit.audit(&json!({
            "action": "admin.pki.trust.change", "actor": self.actor,
            "protocol": "PKI", "channel": "http",
            "target": realm::current_id(),
            "summary": format!("{summary} through the api"),
            "detail": detail,
        }));
    }

    fn add(&self, body: &Json) -> Answered {
        let purposes = purposes_of(body);
        let unknown: Vec<&str> = purposes
            .iter()
            .map(String::as_str)
            .filter(|one| purposes::get(one).is_none())
            .collect();
        if !unknown.is_empty() {
            return refused(
                codes::STS_ADMIN_0914,
                vec![format!(
                    "This service has no use case named {}.",
                    unknown.join(", ")
                )],
            );
        }
        let options = AddOptions {
            kind: text(body, "kind"),
            purposes,
            added_by: self.actor.clone(),
        };
        let store = self.door.signer_store();
        let result = match store.add(None, &certificates_of(body), &options) {
            Ok(result) => result,
            Err(fault) => return failed(&fault),
        };
        let why: Vec<String> =
            result.refused.iter().map(|one| one.why.clone()).collect();
        if result.added.is_empty() && result.duplicates == 0 {
            let first = result.refused.first().map(|one| one.code);
            return refused(first.unwrap_or(codes::STS_ADMIN_0911), why);
        }
        if !result.added.is_empty() {
            let prints: Vec<&str> = result
                .added
                .iter()
                .map(|one| one.fingerprint256.as_str())
                .collect();
            self.record(
                format!(
                    "The signer truststore was given {} certificate(s)",
                    prints.len()
                ),
                json!({ "action": "add", "fingerprints": prints }),
            );
        }
        let left_out: Vec<Json> = result
            .refused
            .iter()
            .map(|one| json!({ "subject": one.subject, "why": one.why }))
            .collect();
        let said = if why.is_empty() {
            String::new()
        } else {
            format!("; refused: {}", why.join("; "))
        };
        ok(json!({
            "ok": true, "added": result.added,
            "duplicates": result.duplicates, "refused": left_out,
            "message": format!("Added {}, {} already held{said}.",
                               result.added.len(), result.duplicates),
        }))
    }

    fn remove(&self, body: &Json) -> Answered {
        let print = text(body, "fingerprint");
        match self.door.signer_store().remove(None, &print) {
            Err(fault) => failed(&fault),
            Ok(Err(why)) => refused(codes::STS_ADMIN_0912, vec![why]),
            Ok(Ok(())) => {
                self.record(
                    "A signer truststore entry was removed".to_string(),
                    json!({ "action": "remove", "fingerprint": print }),
                );
                ok(json!({ "ok": true, "message": "Removed." }))
            }
        }
    }

    /// The daily audit, now: every pin and every entry assessed again.
    fn recheck(&self) -> Answered {
        let found = match finish(self.pins.audit(None, None)) {
            Ok(found) => found,
            Err(fault) => return failed(&fault),
        };
        let ending = if found.truststore == 1 { "y" } else { "ies" };
        ok(json!({
            "ok": true, "pins": found.pins, "truststore": found.truststore,
            "changes": found.changes,
            "message": format!(
                "Rechecked {} pinned certificate(s) and {} truststore \
                 entr{ending}; {} changed.",
                found.pins, found.truststore, found.changes),
        }))
    }

    /// The ordinary write of one paranoid setting, with its own checks.
    fn set_row(&self, body: &Json) -> Answered {
        let setting = text(body, "setting");
        let known = setting == "pki.paranoid"
            || purposes::rows().iter().any(|row| row.setting == setting);
        if !known {
            return refused(
                codes::STS_ADMIN_0913,
                vec![format!("\"{setting}\" is not a paranoid PKI setting.")],
            );
        }
        let value = body.get("value").cloned().unwrap_or(Json::Null);
        if let Err(r) = self.settings.set_override(&setting, value) {
            return refused(r.code, vec![r.problem]);
        }
        self.record(
            format!("The setting {setting} was changed"),
            json!({ "action": "set-row", "setting": setting,
                    "value": text(body, "value") }),
        );
        let kept = override_durability(
            &self.facts,
            &realm::current_id(),
            std::slice::from_ref(&setting),
        );
        ok(json!({ "ok": true, "setting": setting,
                   "message": format!("{setting} was changed.{kept}") }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_purpose_and_a_list_are_both_taken() {
        assert_eq!(purposes_of(&json!({ "purposes": "a" })), ["a"]);
        assert_eq!(purposes_of(&json!({ "purposes": ["a", "b"] })), ["a", "b"]);
        assert!(purposes_of(&json!({ "purposes": "" })).is_empty());
        assert!(purposes_of(&json!({})).is_empty());
    }

    #[test]
    fn a_pin_is_drawn_without_its_certificate_or_its_code() {
        let mut pin = PinnedCertificate {
            code: "a-code".into(),
            subject: "CN=a".into(),
            ..PinnedCertificate::default()
        };
        pin.pin.pem = "a certificate".into();
        let row = drawn(&pin);
        assert_eq!(row["subject"], "CN=a");
        for name in ["code", "pem", "chain"] {
            assert!(row.get(name).is_none(), "{name}");
        }
    }
}
