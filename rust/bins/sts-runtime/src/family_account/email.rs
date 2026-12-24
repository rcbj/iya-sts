// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERSON'S ADDRESS (`portal/portal_mail.ts`): what it is, what they are
//! sent, the link that proves it and the change of it, which is not the
//! account's address until the link sent to the NEW one is followed.

use axum::http::StatusCode;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mail::templates::Templates;
use sts_mgmt_api::account::{refuse, Asked, Out};

use super::secrets::detail;
use super::Account;

/// `SENT_PER_PAGE`.
const SENT_PER_PAGE: usize = 20;
const VIA: &str = "the portal";
const DOOR: &str = "mail-verify";
const NO_MAIL: &str =
    "This service has no way to send mail here at the moment.";

fn says_yes(value: &str) -> bool {
    ["on", "true", "1", "yes"].contains(&value)
}

impl Account {
    fn email_view(&self, who: &str, wanted: usize) -> Json {
        let mail = &self.shared.deps.mail.mail;
        let (address, verified) = mail
            .recipient(who)
            .map_or((String::new(), false), |to| (to.address, to.verified));
        let pending = self.first(who, "stsmailverifyaddress");
        let is_change = pending.to_lowercase() != address.to_lowercase();
        let changing = if is_change { pending } else { String::new() };
        let declined = mail.declined(who);
        let categories: Vec<Json> = Templates::get()
            .map(Templates::categories)
            .unwrap_or_default()
            .iter()
            .map(|one| {
                json!({ "id": one.id, "label": one.label, "what": one.what,
                        "optional": one.optional,
                        "sent": !declined.contains(&one.id) })
            })
            .collect();
        let all = mail.list("", who, "");
        let pages = all.len().div_ceil(SENT_PER_PAGE).max(1);
        let at = wanted.clamp(1, pages);
        let sent: Vec<Json> = all
            .iter()
            .skip((at - 1) * SENT_PER_PAGE)
            .take(SENT_PER_PAGE)
            .map(|row| {
                json!({ "queuedAt": row["queuedAt"],
                        "subject": row["subject"], "to": row["to"],
                        "state": row["state"] })
            })
            .collect();
        json!({ "address": address, "verified": verified,
            "changing": changing, "available": mail.available(),
            "categories": categories, "sent": sent,
            "sentPaging": { "page": at, "pages": pages,
                            "per": SENT_PER_PAGE, "total": all.len() } })
    }

    /// `GET /account-api/email`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn email(&self, asked: &Asked<'_>) -> Out {
        let page = asked.asked("sentPage").parse().unwrap_or(1);
        Out::ok(self.email_view(asked.who(), page))
    }

    /// `POST /account-api/email`: a link, a change or what is sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_email(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let action = asked.said("action");
        let mail = &self.shared.deps.mail;
        let no = |status: StatusCode, code: ErrorCode, why: String| {
            let view = json!({ "view": self.email_view(who, 1) });
            refuse(status.as_u16(), code, why, view)
        };
        let done = match action.as_str() {
            "verify" | "change" => {
                let allowed = self.attempt(DOOR, asked);
                if !allowed.ok() {
                    return no(
                        StatusCode::TOO_MANY_REQUESTS,
                        allowed.code.unwrap_or(codes::STS_HTTP_0017),
                        detail(&allowed),
                    );
                }
                if !mail.mail.available() {
                    return no(
                        StatusCode::BAD_REQUEST,
                        codes::STS_MAIL_0032,
                        NO_MAIL.to_string(),
                    );
                }
                if action == "verify" {
                    mail.start_verification(who, VIA, who)
                } else {
                    let to = asked.said("address");
                    mail.start_address_change(who, &to, VIA, who)
                }
            }
            "preferences" => {
                let wants = says_yes(&asked.said("notification"));
                mail.mail.set_declined(who, "notification", !wants, who)
            }
            _ => {
                return no(
                    StatusCode::BAD_REQUEST,
                    codes::STS_MAIL_0025,
                    "That is not something this page does.".to_string(),
                )
            }
        };
        match done {
            Ok(done) => {
                let message = self.email_done(asked, &action, &done);
                Out::ok(json!({ "ok": true, "message": message }))
            }
            Err(refused) => no(
                StatusCode::BAD_REQUEST,
                refused.code,
                refused.errors.into_iter().next().unwrap_or_default(),
            ),
        }
    }

    // `doneText()`.
    fn email_done(&self, asked: &Asked<'_>, act: &str, done: &Json) -> String {
        use sts_mgmt_api::account::AccountPorts as _;
        let who = asked.who();
        let deps = &self.shared.deps;
        let now = deps.mail.mail.recipient(who);
        let now = now.map(|to| to.address).unwrap_or_default();
        let lives = deps.settings.value_of("mail.verificationTtlMinutes");
        let lives = lives.as_int().to_string();
        let wanted = asked.said("address").trim().to_string();
        let said = |key: &str, params: &[(&str, &str)]| {
            self.text(who, &format!("portalMail.done.{key}"), params)
        };
        let minutes = ("minutes", lives.as_str());
        match act {
            "verify" if done["verified"] == json!(true) => {
                said("alreadyVerified", &[("address", &now)])
            }
            "verify" => said("verifySent", &[("address", &now), minutes]),
            "change" if now.is_empty() => {
                said("changeSentUnset", &[("address", &wanted), minutes])
            }
            "change" => said(
                "changeSent",
                &[("address", &wanted), minutes, ("current", &now)],
            ),
            _ if says_yes(&asked.said("notification")) => {
                said("notificationsOn", &[])
            }
            _ => said("notificationsOff", &[]),
        }
    }

    // ----- the link ----------------------------------------------------------

    fn may_follow(&self, asked: &Asked<'_>, who: &str) -> Result<(), Out> {
        let allowed = self.attempt_for(DOOR, asked, who);
        if allowed.ok() {
            return Ok(());
        }
        let why = detail(&allowed);
        Err(refuse(
            StatusCode::TOO_MANY_REQUESTS.as_u16(),
            allowed.code.unwrap_or(codes::STS_HTTP_0017),
            why.clone(),
            json!({ "view": { "refused": why } }),
        ))
    }

    /// `GET /account-api/verify-email`: what the link proves. Nothing is
    /// spent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn open_verification(&self, asked: &Asked<'_>) -> Out {
        let who = asked.asked("user").trim().to_string();
        let token = super::link_token(asked);
        if let Err(out) = self.may_follow(asked, &who) {
            return out;
        }
        let (mail, door) = (&self.shared.deps.mail, &self.shared.door);
        match mail.check_verification(door, &who, &token) {
            Ok(address) => Out::ok(json!({ "address": address,
                "username": who, "token": token })),
            Err((_, why)) => not_proved(why),
        }
    }

    /// `POST /account-api/verify-email`: the link followed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verify_email(&self, asked: &Asked<'_>) -> Out {
        let who = asked.said("user").trim().to_string();
        let token = asked.said("token");
        if let Err(out) = self.may_follow(asked, &who) {
            return out;
        }
        let deps = &self.shared.deps;
        let door = &self.shared.door;
        let done = deps.mail.complete_verification(door, &who, &token);
        match done {
            Ok(address) => Out::ok(json!({ "ok": true,
                "view": { "verified": true, "address": address,
                          "username": who } })),
            Err((_, why)) => not_proved(why),
        }
    }
}

// Whatever refused it, on this page it is one code.
fn not_proved(why: String) -> Out {
    refuse(
        StatusCode::BAD_REQUEST.as_u16(),
        codes::STS_MAIL_0024,
        why.clone(),
        json!({ "view": { "refused": why } }),
    )
}
