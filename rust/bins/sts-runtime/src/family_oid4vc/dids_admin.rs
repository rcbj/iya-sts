// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S SELF-ISSUED SUBJECTS AND PUBLISHED DIDS ON THE MANAGEMENT API
//! (`credentialAdminAction()`'s four acts of them, `selfIssuedSubjectsJson()`
//! and `publishedDidsJson()`). Nothing an administrator enrols by value is
//! proved, so none of it is ever preferred or released.
//!
//! An act runs with the request's turn at writing the directory. Enrolling
//! a did:web fetches its document first: the turn is given up while it is
//! asked for, and what may be enrolled is decided again when it is written.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::sentence::Sentence;
use sts_credentials::js::{string_or, trim};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oid4vc::siop::{
    authentication_keys, did_web_url, normalise, NewSubject, Proof,
};

use super::fetched::fetch_published;
use super::person_dids::{subject_json, Enrolment, NotDone, Turn};
use super::Vc;

/// The family [`sts_mgmt_api::families::family_of`] gives these paths.
pub(super) const FAMILY: &str = "oid4vc/person-dids";

fn refused(code: ErrorCode, why: &Sentence) -> Answered {
    let mut body = json!({ "ok": false });
    Sentence::put(std::slice::from_ref(why), &mut body);
    Answered {
        status: 400,
        body,
        code: Some(code),
    }
}

fn done(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

// The person a body or a query names: `user`, else `username`.
fn person(named: &dyn Fn(&str) -> String) -> String {
    let who = match named("user") {
        who if who.is_empty() => named("username"),
        who => who,
    };
    trim(&who).to_string()
}

/// One act on a person, as it is recorded.
struct Act<'a> {
    asked: &'a Asked<'a>,
    who: &'a str,
}

impl Act<'_> {
    fn text(&self, name: &str) -> String {
        trim(&string_or(self.asked.body.get(name), "")).to_string()
    }

    fn by(&self) -> &str {
        self.asked.caller.map_or("", |c| c.name.as_str())
    }

    // `audited()`: a detail that is null is not in the row.
    fn audit(&self, vc: &Vc, action: &str, summary: &str, more: Json) {
        let failed = more.get("errors").is_some();
        let mut detail =
            json!({ "username": self.who, "via": "/admin-api/users" });
        let evidence = self.text("evidence");
        let evidence = sts_registers::js::slice_utf16(&evidence, 500);
        if !evidence.is_empty() {
            detail["evidence"] = json!(evidence);
        }
        for (name, value) in more.as_object().into_iter().flatten() {
            if !value.is_null() {
                detail[name] = value.clone();
            }
        }
        let row = json!({
            "category": "admin", "action": action, "actor": self.by(),
            "target": self.who,
            "outcome": if failed { "failure" } else { "success" },
            "summary": if failed {
                format!("could not {summary}")
            } else {
                summary.to_string()
            },
            "detail": detail,
        });
        if vc.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("person-did: an audit row was not kept.");
        }
    }
}

impl Vc {
    /// What the paths of this family answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn person_dids_admin(&self, asked: &Asked<'_>) -> Answered {
        tokio::task::block_in_place(|| {
            if asked.action.is_empty() {
                return self.person_dids_view(asked);
            }
            let named = |name: &str| string_or(asked.body.get(name), "");
            let who = person(&named);
            if who.is_empty() {
                let why = "Name the person in `user`.".into();
                return refused(codes::STS_ADMIN_0518, &why);
            }
            let act = Act { asked, who: &who };
            match asked.action {
                "enrol-self-issued-subject" => self.enrol_by_value(&act),
                "remove-self-issued-subject" => self.remove_subject(&act),
                "set-preferred-self-issued-subject" => self.prefer(&act),
                _ => self.deactivate_published(&act),
            }
        })
    }

    fn person_dids_view(&self, asked: &Asked<'_>) -> Answered {
        self.shared.door.refresh();
        let who = person(&|name| string_or(asked.query.get(name), ""));
        let dids = &self.shared.dids;
        done(if asked.operation_id == "getUserPublishedDids" {
            dids.published_json(&who)
        } else {
            dids.subjects_json(&who)
        })
    }

    /// The keys a did:web enrolled by value is pinned to: those its
    /// document names now. None for any other subject.
    fn keys_to_pin(
        &self,
        who: &str,
        did: &str,
    ) -> Result<Vec<String>, NotDone> {
        if !did.starts_with("did:web:") {
            return Ok(Vec::new());
        }
        self.shared
            .dids
            .may_enrol(who, did, Proof::Admin)
            .map_err(|e| (e.code, e.message))?;
        let deps = &self.shared.deps;
        let read = did_web_url(did).map_err(|e| e.message).and_then(|url| {
            let asked = fetch_published(
                &deps.trust.outbound,
                &deps.settings,
                &url,
                "application/did+json, application/json",
            );
            let body = tokio::runtime::Handle::current().block_on(asked)?;
            let document: Json =
                serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            authentication_keys(&document, did).map_err(|e| e.message)
        });
        read.map_err(|why| {
            let why =
                format!("the DID document of {did} gave no key to pin: {why}");
            (Some(codes::STS_ADMIN_0871), why)
        })
    }

    /// `enrol-self-issued-subject`.
    fn enrol_by_value(&self, act: &Act<'_>) -> Answered {
        let (who, subject) = (act.who, act.text("subject"));
        let label = string_or(act.asked.body.get("label"), "");
        let made = self.keys_to_pin(who, &normalise(&subject)).and_then(
            |pinned_keys| {
                let new = NewSubject {
                    username: who,
                    subject: &subject,
                    label: &label,
                    by: act.by(),
                    proof: Proof::Admin,
                    pinned_keys: &pinned_keys,
                    location: None,
                    key_alg: "",
                };
                self.shared.dids.enrol(Turn::Held, &new)
            },
        );
        let action = "admin.siop.enrolled";
        let summary = format!(
            "enrol the self-issued subject {subject} for {who} by value \
             (unproven)"
        );
        let mut detail = json!({ "subject": subject, "proof": "admin" });
        let record = match made {
            Err((code, why)) => {
                detail["errors"] = json!([why]);
                act.audit(self, action, &summary, detail);
                let code = code.unwrap_or(codes::STS_ADMIN_0809);
                return refused(code, &why.into());
            }
            Ok(Enrolment { record, .. }) => record,
        };
        let pinned = &record.pinned_keys;
        if !pinned.is_empty() {
            detail["pinnedKeys"] = json!(pinned.join(" "));
        }
        act.audit(self, action, &summary, detail);
        let mut message = format!(
            "{} is enrolled for {who}: a self-issued ID Token (SIOPv2) \
             signed by that key now signs them in.",
            record.subject
        );
        if !pinned.is_empty() {
            message += " Its document's authentication keys are pinned; a \
                        key it names later signs nobody in until the person \
                        proves it.";
        }
        done(json!({ "ok": true, "username": who,
                     "enrolled": subject_json(&record), "message": message }))
    }

    /// `remove-self-issued-subject`. A DID this realm published is
    /// deactivated: its address answers that it is gone.
    fn remove_subject(&self, act: &Act<'_>) -> Answered {
        let (who, subject) = (act.who, act.text("subject"));
        let (dids, wanted) = (&self.shared.dids, normalise(&subject));
        let gone: Result<String, (ErrorCode, Sentence)> =
            if dids.is_hosted(&wanted) {
                dids.deactivate(Turn::Held, who, &wanted, act.by(), true)
                    .map(|done| done.did().to_string())
                    .map_err(|no| (no.code, no.error))
            } else {
                dids.remove(Turn::Held, who, &subject, act.by())
                    .map_err(|why| (codes::STS_ADMIN_0810, why.into()))
            };
        let action = "admin.siop.removed";
        let summary =
            format!("remove the self-issued subject {subject} of {who}");
        let mut detail = json!({ "subject": subject });
        match gone {
            Err((code, why)) => {
                detail["errors"] = json!([why.text()]);
                act.audit(self, action, &summary, detail);
                refused(code, &why)
            }
            Ok(removed) => {
                act.audit(self, action, &summary, detail);
                let message = format!("{removed} no longer signs {who} in.");
                done(json!({ "ok": true, "username": who,
                             "removed": removed, "message": message }))
            }
        }
    }

    /// `set-preferred-self-issued-subject`.
    fn prefer(&self, act: &Act<'_>) -> Answered {
        let (who, subject) = (act.who, act.text("subject"));
        let made = self.shared.dids.set_preferred(Turn::Held, who, &subject);
        let summary = if subject.is_empty() {
            format!("clear {who}'s preferred DID")
        } else {
            format!("mark {subject} as {who}'s preferred DID")
        };
        let named =
            |text: &str| Some(text.to_string()).filter(|text| !text.is_empty());
        let mut detail = json!({ "subject": named(&subject) });
        let action = "admin.siop.preferred";
        match made {
            Err(why) => {
                detail["errors"] = json!([why]);
                act.audit(self, action, &summary, detail);
                refused(codes::STS_ADMIN_0872, &why.into())
            }
            Ok((now, was)) => {
                detail["was"] = json!(named(&was));
                act.audit(self, action, &summary, detail);
                let message = if now.is_empty() {
                    format!(
                        "{who} has no preferred DID; the did claim is \
                         released to nobody."
                    )
                } else {
                    format!(
                        "{now} is {who}'s preferred DID: a client allowed \
                         the did scope, and consented to, is told it as the \
                         did claim where oauth2.didClaim is on."
                    )
                };
                done(json!({ "ok": true, "username": who, "preferred": now,
                             "message": message }))
            }
        }
    }

    /// `deactivate-published-did`.
    fn deactivate_published(&self, act: &Act<'_>) -> Answered {
        let (who, asked) = (act.who, act.text("did"));
        if asked.is_empty() {
            let why = "Which published DID? Send `did`: the DID, or its \
                       random id, as GET /admin-api/users/published-dids \
                       lists it.";
            return refused(codes::STS_VC_0172, &why.into());
        }
        let dids = &self.shared.dids;
        match dids.deactivate(Turn::Held, who, &asked, act.by(), true) {
            Err(no) => refused(no.code, &no.error),
            Ok(gone) => {
                let did = gone.did();
                let message = format!(
                    "{did} is deactivated: its address answers 410 Gone, its \
                     history stays resolvable, and it no longer signs {who} \
                     in."
                );
                done(json!({ "ok": true, "username": who,
                             "deactivated": did, "message": message }))
            }
        }
    }
}
