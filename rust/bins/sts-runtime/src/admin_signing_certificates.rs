// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `issue-signing-certificate` and `revoke-signing-certificate` on
//! `/admin-api/users` and `/admin-api/applications` (#521):
//! `admin_actions.ts`'s `signingCertificateAction()` and the two arms that
//! lead to it, over [`sts_enroll::message_signing`].
//!
//! **THE ANSWER IS THE ONLY COPY OF THE PRIVATE KEY**, in files under the
//! password the caller sent; neither is stored, logged or audited.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_enroll::message_signing::{
    password_problem, Asked, Kind, MessageSigning, Refused,
};
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::ApplicationRegistry;

use super::{finish, ok, refused, text};

/// The registers the acts read and write.
pub(super) struct SigningCertificates<'a> {
    pub apps: &'a ApplicationRegistry,
    pub signing: &'a MessageSigning,
}

fn handed_on(refusal: Refused) -> Answered {
    refused(refusal.code, refusal.errors)
}

impl SigningCertificates<'_> {
    /// One of the two acts, for the holder its path is about.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act(
        &self,
        action: &str,
        kind: Kind,
        body: &Json,
    ) -> Answered {
        let holder = match self.holder(kind, body) {
            Ok(holder) => holder,
            Err(answered) => return answered,
        };
        if action == "revoke-signing-certificate" {
            self.revoke(kind, &holder, body)
        } else {
            self.issue(kind, &holder, body)
        }
    }

    /// The holder, who must exist: a certificate creates nobody.
    fn holder(&self, kind: Kind, body: &Json) -> Result<String, Answered> {
        if kind == Kind::Application {
            let named = text(body, "application");
            let found = self.apps.get(&named).and_then(|entry| {
                entry["identifier"].as_str().map(str::to_string)
            });
            return found.ok_or_else(|| {
                refused(
                    codes::STS_ADMIN_0904,
                    vec![format!(
                        "There is no application called \"{named}\" here."
                    )],
                )
            });
        }
        let named = match text(body, "user") {
            none if none.is_empty() => text(body, "username"),
            user => user,
        };
        if named.is_empty() {
            return Err(refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person in `user`.".into()],
            ));
        }
        if self.signing.entries.read("person", &named).is_none() {
            return Err(refused(
                codes::STS_ADMIN_0905,
                vec![format!(
                    "There is no person called \"{named}\" here, and issuing \
                     a certificate creates nobody."
                )],
            ));
        }
        Ok(named)
    }

    /// The holder as it now stands, on a successful answer.
    fn standing(&self, kind: Kind, holder: &str, answer: &mut Json) {
        if kind == Kind::Application {
            answer["application"] = self.apps.get(holder).unwrap_or(Json::Null);
        } else {
            answer["user"] = json!(holder);
            answer["signing"] = self.signing.standing(kind, holder);
        }
    }

    fn revoke(&self, kind: Kind, holder: &str, body: &Json) -> Answered {
        let done = self.signing.revoke(
            kind,
            holder,
            &text(body, "serialHex"),
            &text(body, "reason"),
        );
        let done = match done {
            Ok(done) => done,
            Err(e) => return handed_on(e),
        };
        let mut answer = json!({
            "ok": true,
            "certificate": done.certificate,
            "reason": done.reason,
            "entry": done.entry,
            "already": done.already,
            "message": format!(
                "The message-signing certificate {} of {} was revoked ({}). \
                 A WS-Trust request signed with it is refused from now on.",
                text(&done.certificate, "serialHex"),
                whose(kind, holder),
                done.reason
            ),
        });
        self.standing(kind, holder, &mut answer);
        ok(answer)
    }

    fn issue(&self, kind: Kind, holder: &str, body: &Json) -> Answered {
        // As sent: a space may be one of its characters.
        let password = body["password"].as_str().unwrap_or_default();
        let confirm = body.get("confirm").map(|c| c.as_str().unwrap_or(""));
        if let Some(why) = password_problem(password, confirm) {
            return refused(codes::STS_ADMIN_0902, vec![why]);
        }
        let replaces = body["replaces"].as_array().map(|all| {
            all.iter()
                .map(|one| one.as_str().unwrap_or_default().to_string())
                .collect()
        });
        let asked = Asked {
            key_alg: Some(text(body, "keyAlg")).filter(|a| !a.is_empty()),
            label: text(body, "label"),
            days: super::key_pairs::days_of(body),
            replaces: replaces.unwrap_or_default(),
        };
        let page = match kind {
            Kind::Application => "/admin/applications",
            Kind::Person => "/admin/users",
        };
        let issued = finish(self.signing.issue(kind, holder, &asked, page));
        let issued = match issued {
            Ok(issued) => issued,
            Err(e) => return handed_on(e),
        };
        let files = match MessageSigning::files(&issued, password) {
            Ok(files) => files,
            Err(e) => {
                self.signing.abandon(&issued);
                return handed_on(e);
            }
        };
        let record = &issued.record;
        let mut certificate = json!({ "implicitName": issued.implicit_name });
        for name in [
            "serialHex",
            "subject",
            "keyAlg",
            "label",
            "notBefore",
            "notAfter",
            "thumbprint",
            "certificatePem",
            "chainPem",
        ] {
            certificate[name] = record[name].clone();
        }
        let mut answer = json!({
            "ok": true,
            "message": format!(
                "A message-signing certificate was issued to {} (serial {}). \
                 This is the only time its private key can be downloaded.",
                whose(kind, holder),
                text(record, "serialHex")
            ),
            "purpose": "message-signing",
            "certificate": certificate,
            "files": files,
        });
        self.standing(kind, holder, &mut answer);
        ok(answer)
    }
}

fn whose(kind: Kind, holder: &str) -> String {
    match kind {
        Kind::Application => format!("the application \"{holder}\""),
        Kind::Person => format!("\"{holder}\""),
    }
}
