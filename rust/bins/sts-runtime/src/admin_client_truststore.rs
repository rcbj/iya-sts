// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLIENT-CERTIFICATE TRUSTSTORE on `/admin-api/tls/trust`
//! (`admin_actions.ts`'s `truststoreAction()`, `admin_views.ts`'s
//! `truststoreJson()`): ONE for the process, the same under every realm's
//! prefix, because the listeners it configures are shared by all of them.
//!
//! The store is written in the operation and the listeners change once it
//! is stored: an add that is rolled back never verified anybody.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::unit;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_tls::truststore::{Anchor, Source, MAX_ANCHORS};

use super::{ok, refused, text};
use crate::listeners::Listeners;

const ACTIONS: [&str; 2] = ["add", "remove"];

pub(super) struct ClientTruststore<'a> {
    pub listeners: Option<&'a Arc<Listeners>>,
    pub audit: &'a sts_audit::AuditLog,
    /// `tls.trustAnchorsFile`.
    pub file: String,
    /// Who acts.
    pub actor: String,
}

fn source_of(anchor: &Anchor) -> &'static str {
    match anchor.source {
        Source::File => "file",
        Source::Runtime => "runtime",
    }
}

/// `publicAnchor()`.
fn drawn(anchor: &Anchor, shadowed_by: Option<String>) -> Json {
    let facts = &anchor.facts;
    let mut row = json!({
        "subject": facts.subject, "issuer": facts.issuer,
        "serial": facts.serial_hex.to_uppercase(),
        "notBefore": facts.not_before, "notAfter": facts.not_after,
        "fingerprint256": facts.fingerprint256, "ca": facts.ca,
        "readable": true, "spkiSha256": facts.spki_sha256,
        "source": source_of(anchor), "unadmittable": anchor.unadmittable,
        "persisted": anchor.source == Source::File || anchor.stored,
        "addedAt": anchor.added_at, "pem": anchor.pem,
    });
    if let Some(other) = shadowed_by {
        row["shadowedBy"] = json!(other);
    }
    row
}

fn named(anchor: &Anchor) -> Json {
    json!({ "subject": anchor.facts.subject,
            "fingerprint256": anchor.facts.fingerprint256,
            "source": source_of(anchor) })
}

impl ClientTruststore<'_> {
    /// `GET /admin-api/tls/trust`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn view(&self, query: &Query) -> Answered {
        let doors = json!({ "console": "/admin/tls/trust",
                            "api": "/admin-api/tls/trust" });
        let notes = json!({
            "persisted": "A RUNTIME ANCHOR IS WRITTEN TO ou=trustAnchors in \
                the directory as it is added, so it survives a restart \
                wherever the directory is persisted (persistence.mode ldif \
                or postgres) and reaches every other process against the \
                same store; each row says whether it was. An anchor from \
                tls.trustAnchorsFile is not stored there and comes back at \
                the next start however it was removed.",
            "scope": "ONE TRUSTSTORE FOR THE PROCESS, not one per trust \
                realm: the main port and LDAPS 636 are shared by every \
                realm, so this answer is the same under every realm prefix.",
            "effect": "A change applies to the NEXT handshake. Connections \
                already open keep the truststore they were made under.",
            "revocation": "Nothing checks revocation against these anchors \
                — a certificate revoked by its issuer still verifies here.",
        });
        let Some(listeners) = self.listeners else {
            return Answered {
                status: 503,
                body: json!({
                    "installed": false, "anchors": [], "total": 0,
                    "fromFile": 0, "atRuntime": 0, "max": 0,
                    "anchorsFile": "", "persisted": false, "actions": [],
                    "doors": doors, "notes": notes,
                    "note": "This process has no TLS listener yet, so there \
                             is no truststore to report on.",
                }),
                code: Some(codes::STS_API_0017),
            };
        };
        let held = &listeners.truststore;
        let rows: Vec<Json> = held
            .list_with_collisions()
            .iter()
            .map(|(anchor, other)| drawn(anchor, other.clone()))
            .collect();
        let from_file = rows.iter().filter(|r| r["source"] == "file").count();
        let paging = Paging::of(
            query,
            rows.len(),
            Options {
                noun: "anchors",
                ..Options::default()
            },
        );
        ok(json!({
            "installed": true, "anchors": paging.slice(&rows),
            "total": rows.len(), "fromFile": from_file,
            "atRuntime": rows.len() - from_file, "max": MAX_ANCHORS,
            "anchorsFile": self.file, "loadedFromFile": held.loaded(),
            "persisted": held.is_kept(), "actions": ACTIONS,
            "doors": doors, "notes": notes,
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "paging": paging.to_json(),
        }))
    }

    /// `POST /admin-api/tls/trust/{action}`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn act(&self, action: &str, body: &Json) -> Answered {
        let Some(listeners) = self.listeners else {
            return refused(
                codes::STS_ADMIN_0501,
                vec!["The client-certificate truststore is not installed in \
                      this process, so there is nothing to change."
                    .into()],
            );
        };
        match action {
            "add" => self.add(listeners, body),
            "remove" => self.remove(listeners, body),
            other => refused(
                codes::STS_ADMIN_0500,
                vec![format!(
                    "Unknown action \"{other}\". There are two: {}.",
                    ACTIONS.join(", ")
                )],
            ),
        }
    }

    fn record(&self, target: &str, summary: String, detail: Json) {
        self.audit.audit(&json!({
            "action": "admin.truststore.change", "actor": self.actor,
            "protocol": "TLS", "channel": "http", "target": target,
            "summary": summary, "detail": detail,
        }));
    }

    fn add(&self, listeners: &Arc<Listeners>, body: &Json) -> Answered {
        let given = match body.get("certificates") {
            Some(Json::Array(all)) => all
                .iter()
                .filter_map(Json::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            _ => text(body, "certificates"),
        };
        let held = &listeners.truststore;
        let result = held.propose(&given, &self.actor);
        let problem = match result.refusal {
            Some((code, why)) if result.moved.is_empty() => {
                let mut refusal = refused(code, vec![why]);
                refusal.body["anchors"] = json!(result.total);
                refusal.body["duplicates"] = json!(result.duplicates);
                return refusal;
            }
            other => other.map(|(_, why)| why),
        };
        let added = result.moved;
        if !added.is_empty() {
            let (listeners, added) = (listeners.clone(), added.clone());
            unit::after_commit(move || {
                listeners.truststore.accept(added);
                listeners.reapply(false);
            });
        }
        let subjects: Vec<&str> =
            added.iter().map(|one| one.facts.subject.as_str()).collect();
        let prints: Vec<&str> = added
            .iter()
            .map(|one| one.facts.fingerprint256.as_str())
            .collect();
        let count = added.len();
        self.record(
            &subjects.join("; "),
            format!(
                "{count} client-certificate trust anchor(s) added through \
                 the api"
            ),
            json!({ "action": "add", "via": "api", "fingerprints": prints,
                    "duplicates": result.duplicates }),
        );
        let persisted = held.is_kept() && added.iter().all(|one| one.stored);
        let note: Vec<String> = [Some(result.warning), problem]
            .into_iter()
            .flatten()
            .filter(|one| !one.is_empty())
            .collect();
        let note = note.join(" ");
        let already = match result.duplicates {
            0 => String::new(),
            n => format!(", {n} already held"),
        };
        let kept = if persisted {
            "Written to ou=trustAnchors in the directory, so it survives a \
             restart wherever the directory is persisted and reaches every \
             other process against the same store."
        } else {
            "NOT PERSISTED — a runtime anchor is gone at the next start; \
             tls.trustAnchorsFile is the door for one that must survive a \
             restart."
        };
        let total = result.total;
        let message = format!(
            "{count} anchor(s) added{already}. The next handshake on the main \
             port and LDAPS 636 is judged against {total} anchor(s); \
             connections already open keep the truststore they were made \
             under. {kept} {note}"
        );
        let anchors: Vec<Json> = added.iter().map(named).collect();
        ok(json!({
            "ok": true, "added": count, "duplicates": result.duplicates,
            "anchors": total, "addedAnchors": anchors,
            "persisted": persisted, "warning": note,
            "message": message.trim_end(),
        }))
    }

    fn remove(&self, listeners: &Arc<Listeners>, body: &Json) -> Answered {
        let held = &listeners.truststore;
        let result = held.withdraw(&text(body, "fingerprint"));
        let gone = match (result.refusal, result.moved.into_iter().next()) {
            (None, Some(gone)) => gone,
            (refusal, _) => {
                let (code, why) = refusal.unwrap_or_else(|| {
                    (codes::STS_ADMIN_0569, "Nothing was removed.".into())
                });
                let mut refusal = refused(code, vec![why]);
                refusal.body["anchors"] = json!(result.total);
                return refusal;
            }
        };
        let print = gone.facts.fingerprint256.clone();
        {
            let (listeners, print) = (listeners.clone(), print.clone());
            unit::after_commit(move || {
                listeners.truststore.drop_anchor(&print);
                listeners.reapply(false);
            });
        }
        let subject = &gone.facts.subject;
        self.record(
            subject,
            "A client-certificate trust anchor was removed through the api"
                .into(),
            json!({ "action": "remove", "via": "api", "fingerprint": print,
                    "source": source_of(&gone) }),
        );
        let back = if gone.source == Source::File {
            "IT CAME FROM tls.trustAnchorsFile AND COMES BACK AT THE NEXT \
             START — take it out of that file to remove it for good."
        } else {
            "It was added at runtime, so nothing brings it back."
        };
        ok(json!({
            "ok": true, "removed": 1, "anchors": result.total,
            "persisted": held.is_kept(), "removedAnchor": named(&gone),
            "message": format!(
                "Removed {subject}. The next handshake no longer verifies a \
                 client certificate that chains only to it; connections \
                 already open keep the truststore they were made under. {back}"
            ),
        }))
    }
}
