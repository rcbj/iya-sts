// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S SELF-ISSUED IDS AND PUBLISHED DIDS
//! (`portal/portal_self_issued.ts`): the subjects their wallets sign in as,
//! the DIDs this realm publishes for them, and which one they are known by.
//! A wallet proves a key at `/authn/wallet`, not here.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use sts_oid4vc::did_resolver::self_contained_document;
use sts_oid4vc::person_did;
use sts_oid4vc::siop::{self, Enrolled, SubjectRegister as _};

use super::Account;
use crate::family_oid4vc::person_dids::Turn;

const SETTING: &str = "oid4vp.signInSelfIssued";
const SETTING_ENV: &str = "OID4VP_SIGN_IN_SELF_ISSUED";
const SETTING_PAGE: &str = "/admin/vc#vc-tab-oid4vp";
/// What a key handed over is saved as.
const KEY_FILE: &str = "did-private-key.jwk.json";

fn row_of(one: &Enrolled) -> Json {
    let web = one.subject.starts_with("did:web:");
    let url = web.then_some(&one.subject);
    let url = url.and_then(|did| siop::did_web_url(did).ok());
    let at = Some(&one.enrolled_at).filter(|at| !at.is_empty());
    json!({
        "subject": one.subject, "label": one.label, "enrolledAt": at,
        "by": one.by, "proof": one.proof.as_str(),
        "preferred": one.preferred,
        "location": one.location.as_ref().and_then(siop::location_of),
        "didDocumentUrl": url.unwrap_or_default(),
        "didResolved": one.subject.starts_with("did:jwk:")
            || one.subject.starts_with("did:key:"),
    })
}

impl Account {
    /// `view(username)`.
    fn self_issued_view(&self, who: &str, held: &[Enrolled]) -> Json {
        let settings = &self.shared.deps.settings;
        let on = |key: &str| settings.value_of(key).as_bool();
        let enabled = on(SETTING);
        let turn_on = (!enabled).then(|| {
            let administrator = self.may_configure(who);
            json!({ "setting": SETTING, "env": SETTING_ENV,
                    "administrator": administrator,
                    "page": administrator.then_some(SETTING_PAGE) })
        });
        let rows: Vec<Json> = held.iter().map(row_of).collect();
        json!({
            "enabled": enabled, "turnOn": turn_on, "loginHint": who,
            "didClaim": on("oauth2.didClaim"),
            "published": self.published_dids(who),
            "subjects": rows,
        })
    }

    /// Whether they may turn the setting on themselves.
    fn may_configure(&self, who: &str) -> bool {
        use sts_registers::port::RosterRoles as _;
        let realm = sts_core::realm::current_id();
        let held = self.shared.registers.roster.roles_of(who, &realm);
        let groups = held["groups"].as_array();
        !who.is_empty()
            && groups
                .is_some_and(|all| all.iter().any(|g| g["role"] == "write"))
    }

    fn published_dids(&self, who: &str) -> Json {
        let rules = self.shared.dids.rules();
        let dids = self.shared.dids.listed(who).unwrap_or_default();
        let live = dids.iter().filter(|one| one["state"] != "deactivated");
        let active = live.count();
        let room =
            i64::try_from(active).unwrap_or(i64::MAX) < rules.max_per_person;
        json!({
            "enabled": rules.publishing, "custody": rules.custody.as_str(),
            "maxPerPerson": rules.max_per_person,
            "keyAlgorithm": rules.key_algorithm, "active": active,
            "canPublish": rules.publishing && room, "dids": dids,
        })
    }

    /// The page as it is now, for the answer to an act.
    fn self_issued_now(&self, who: &str) -> Json {
        let held = self.shared.dids.list(who).unwrap_or_default();
        self.self_issued_view(who, &held)
    }

    /// `GET /account-api/self-issued`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn self_issued(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        self.shared.door.refresh();
        let Some(held) = self.shared.dids.list(who) else {
            let why = format!(
                "The directory holds no entry for {}, the person your \
                 sign-in names, so there is no list of self-issued IDs to \
                 show. Sign out and sign in again; if this persists, ask an \
                 administrator to look at your account.",
                json!(who)
            );
            let sub = asked.caller.map_or("", |c| c.sub.as_str());
            let mut detail = json!({ "errors": [why] });
            if !sub.is_empty() {
                detail["sub"] = json!(sub);
            }
            let code = codes::STS_PORTAL_0616;
            self.audit_self_issued(
                who,
                "portal.siop.view",
                Some(code),
                "could not be shown their self-issued IDs on \
                 /portal/self-issued: the directory holds no entry for them",
                detail,
            );
            return refuse(404, code, why, json!({}));
        };
        let mut view = self.self_issued_view(who, &held);
        let done = match asked.asked("did").as_str() {
            "" if asked.asked("enrolled") == "1" => "doneEnrolled",
            "" => "",
            "published" => "pubPublishedDone",
            "authorized" => "pubAuthorizedDone",
            _ => "pubChangedDone",
        };
        if !done.is_empty() {
            view["notice"] = json!(self.self_issued_said(who, done));
        }
        Out::ok(view)
    }

    fn self_issued_said(&self, who: &str, key: &str) -> String {
        self.said(who, &format!("portalSelfIssued.{key}"))
    }

    fn audit_self_issued(
        &self,
        who: &str,
        action: &str,
        failed: Option<ErrorCode>,
        summary: &str,
        detail: Json,
    ) {
        let mut row = json!({
            "category": "authentication", "action": action,
            "actor": who, "target": who,
            "outcome": if failed.is_some() { "failure" } else { "success" },
            "summary": summary, "detail": detail,
        });
        if let Some(code) = failed {
            row["errorCode"] = json!(code.as_str());
        }
        self.audit(&row);
    }

    /// `GET /account-api/self-issued/did`: the document of a DID that is its
    /// own key. A did:web's is where its owner publishes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn self_issued_document(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let named = asked.asked("subject");
        if named.is_empty() {
            let none = json!({ "ok": true, "subject": "", "document": null });
            return Out::ok(none);
        }
        self.shared.door.refresh();
        let wanted = siop::normalise(&named);
        let held = self.shared.dids.list(who).unwrap_or_default();
        let refused = |status: u16, code: ErrorCode, why: String| {
            let shown: String = named.chars().take(256).collect();
            self.audit_self_issued(
                who,
                "portal.siop.did",
                Some(code),
                "could not be shown a DID document on \
                 /portal/self-issued/did",
                json!({ "subject": shown, "errors": [why] }),
            );
            refuse(status, code, why, json!({}))
        };
        let mine =
            !wanted.is_empty() && held.iter().any(|one| one.subject == wanted);
        if !mine {
            let why = "That is not one of your enrolled self-issued IDs, so \
                       there is no document of it to show here. Open one \
                       from /portal/self-issued.";
            return refused(404, codes::STS_PORTAL_0618, why.into());
        }
        let not_shown = |why: String| refused(400, codes::STS_PORTAL_0619, why);
        match self_contained_document(&wanted) {
            Some(Ok(document)) => Out::ok(json!({
                "ok": true, "subject": wanted, "document": document })),
            Some(Err(e)) => not_shown(format!(
                "This DID could not be resolved from the identifier: {}.",
                e.message
            )),
            None if wanted.starts_with("did:web:") => not_shown(
                "A did:web's document is the one its owner publishes; its \
                 link on /portal/self-issued opens it where it is published."
                    .into(),
            ),
            None => not_shown(
                "A JWK thumbprint is a key's digest, not a DID, and has no \
                 DID document."
                    .into(),
            ),
        }
    }

    /// `POST /account-api/self-issued`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_self_issued(&self, asked: &Asked<'_>) -> Out {
        self.shared.door.refresh();
        match asked.said("action").as_str() {
            "prefer" => self.prefer_subject(asked, false),
            "unprefer" => self.prefer_subject(asked, true),
            _ => self.remove_self_issued(asked),
        }
    }

    fn prefer_subject(&self, asked: &Asked<'_>, clearing: bool) -> Out {
        let who = asked.who();
        let subject = if clearing {
            String::new()
        } else {
            asked.said("subject")
        };
        let dids = &self.shared.dids;
        let done = dids.set_preferred(Turn::Wanted, who, &subject);
        let what = if clearing {
            "cleared the preferred DID".to_string()
        } else {
            format!("marked {subject} as the preferred DID")
        };
        let mut detail = json!({});
        if !clearing {
            detail["subject"] = json!(subject);
        }
        let action = "portal.siop.prefer";
        match done {
            Err(why) => {
                let code = codes::STS_PORTAL_0615;
                detail["errors"] = json!([why]);
                let summary =
                    format!("could not {what} on /portal/self-issued");
                self.audit_self_issued(
                    who,
                    action,
                    Some(code),
                    &summary,
                    detail,
                );
                let view = json!({ "view": self.self_issued_now(who) });
                refuse(400, code, why, view)
            }
            Ok((_, was)) => {
                if !was.is_empty() {
                    detail["was"] = json!(was);
                }
                let summary = format!("{what} on /portal/self-issued");
                self.audit_self_issued(who, action, None, &summary, detail);
                let key = if clearing {
                    "doneUnpreferred"
                } else {
                    "donePreferred"
                };
                let said = self.self_issued_said(who, key);
                Out::ok(json!({ "ok": true, "message": said }))
            }
        }
    }

    fn remove_self_issued(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let subject = asked.said("subject");
        let dids = &self.shared.dids;
        // One this realm publishes is not only forgotten: its address says
        // that it is gone.
        let hosted = siop::normalise(&subject);
        if dids.is_hosted(&hosted) {
            return self.deactivate_did(asked, person_did::rid_of(&hosted));
        }
        let done = dids.remove(Turn::Wanted, who, &subject, who);
        let action = "portal.siop.remove";
        let what = format!(
            "removed the self-issued subject {subject} on /portal/self-issued"
        );
        match done {
            Err(why) => {
                let code = codes::STS_PORTAL_0087;
                self.audit_self_issued(
                    who,
                    action,
                    Some(code),
                    &format!("could not {what}"),
                    json!({ "subject": subject, "errors": [why] }),
                );
                let view = json!({ "view": self.self_issued_now(who) });
                refuse(400, code, why, view)
            }
            Ok(_) => {
                let detail = json!({ "subject": subject });
                self.audit_self_issued(who, action, None, &what, detail);
                let said = self.self_issued_said(who, "doneRemoved");
                Out::ok(json!({ "ok": true, "message": said }))
            }
        }
    }

    /// `POST /account-api/self-issued/dids`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act_on_published_did(&self, asked: &Asked<'_>) -> Out {
        self.shared.door.refresh();
        let who = asked.who();
        let dids = &self.shared.dids;
        let action = asked.said("action");
        let rid = asked.said("rid");
        if action != "publish" && rid.is_empty() {
            let why = "Name the published DID (rid) this act is about.";
            let view = json!({ "view": self.self_issued_now(who) });
            return refuse(400, codes::STS_VC_0172, why.into(), view);
        }
        match action.as_str() {
            "publish" => {
                let made = dids.publish_generated(who, &dids.base(asked.base));
                let made = match made {
                    Ok(made) => made,
                    Err(no) => return self.did_refused(who, &no),
                };
                let fresh = made.private_jwk.as_ref().map(|jwk| {
                    let text =
                        serde_json::to_string_pretty(jwk).unwrap_or_default();
                    json!({ "kind": "did-key", "rid": made.done.rid(),
                            "did": made.done.did(),
                            "file": { "name": KEY_FILE,
                                      "mime": "application/json",
                                      "base64": STANDARD.encode(&text) } })
                });
                self.did_done(who, "pubPublishedDone", fresh)
            }
            "deactivate" => self.deactivate_did(asked, &rid),
            other => {
                match dids.change_realm_key(who, &rid, other == "add-key") {
                    Ok(_) => self.did_done(who, "pubChangedDone", None),
                    Err(no) => self.did_refused(who, &no),
                }
            }
        }
    }

    fn deactivate_did(&self, asked: &Asked<'_>, rid: &str) -> Out {
        let who = asked.who();
        let dids = &self.shared.dids;
        match dids.deactivate(Turn::Wanted, who, rid, who, false) {
            Ok(_) => self.did_done(who, "pubDeactivatedDone", None),
            Err(no) => self.did_refused(who, &no),
        }
    }

    fn did_refused(&self, who: &str, no: &person_did::Refusal) -> Out {
        let view = json!({ "view": self.self_issued_now(who) });
        refuse(400, no.code, no.error.text().to_string(), view)
    }

    fn did_done(&self, who: &str, key: &str, fresh: Option<Json>) -> Out {
        let mut view = self.self_issued_now(who);
        if let Some(fresh) = fresh {
            view["fresh"] = fresh;
        }
        let said = self.self_issued_said(who, key);
        Out::ok(json!({ "ok": true, "view": view, "message": said }))
    }
}
