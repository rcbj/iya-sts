// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S HARDWARE TOKENS (`portal/account_tokens.ts`, #1955): which
//! they hold, one reported lost, and one taken by the serial on it and a
//! code it shows now.
//!
//! **THE PERSON IS THE SUBJECT OF THE TOKEN, NEVER THE BODY'S**, and a key
//! that names somebody else's hardware token matches nothing. The acts on a
//! PIV card go with their enrolment, which is another family's.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::hardware_tokens::Loss;
use sts_credentials::oath_tokens::{credential_type, Actor};
use sts_enroll::core::Entry;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use tokio::runtime::Handle;

use super::secrets::detail;
use super::Account;
use crate::family_hardware_tokens::HardwareTokenFamily;

const PER_PAGE: usize = 20;
const PIV_ACTS: [&str; 3] = ["enrol-piv", "recover-key", "attach-key"];

fn text<'a>(row: &'a Json, key: &str) -> &'a str {
    row[key].as_str().unwrap_or("")
}

/// `row()`: a token as the portal draws it.
fn row(one: &Json) -> Json {
    let on_it = one["credentials"].as_array().into_iter().flatten();
    let on_it = on_it.map(|c| {
        let mut row = json!({
            "kind": text(c, "kind"), "label": text(c, "label"),
            "addedAt": text(c, "addedAt"),
            "retired": c["retired"] == json!(true),
        });
        if !text(c, "algorithm").is_empty() {
            row["algorithm"] = c["algorithm"].clone();
        }
        row
    });
    let on_it: Json = on_it.collect();
    json!({
        "key": text(one, "key"), "vendor": text(one, "vendor"),
        "serial": text(one, "serial"), "model": text(one, "model"),
        "formFactor": text(one, "formFactor"),
        "attested": one["attested"] == json!(true),
        "status": text(one, "status"), "lostAt": text(one, "lostAt"),
        "registeredAt": text(one, "registeredAt"), "credentials": on_it,
    })
}

impl Account {
    fn hardware(&self) -> Option<Arc<HardwareTokenFamily>> {
        self.shared.hardware_tokens.get()?.upgrade()
    }

    /// `view()`; an act's answer has its first page.
    fn tokens_view(&self, asked: &Asked<'_>) -> Json {
        let who = asked.who();
        let all = self.hardware().map(|all| all.tokens.tokens_of(who));
        let all: Vec<Json> = all.unwrap_or_default().iter().map(row).collect();
        let pages = all.len().div_ceil(PER_PAGE).max(1);
        let wanted = &asked.query.get("tokensPage");
        let wanted = wanted.and_then(|page| {
            let read = page.as_str().and_then(|page| page.trim().parse().ok());
            read.or(page.as_u64())
        });
        let at = usize::try_from(wanted.unwrap_or(1)).unwrap_or(1);
        let at = at.clamp(1, pages);
        let shown: Json = all
            .iter()
            .skip((at - 1) * PER_PAGE)
            .take(PER_PAGE)
            .cloned()
            .collect();
        let choices = all.iter().filter(|one| one["status"] != "lost");
        let choices: Json = choices
            .map(|one| {
                json!({ "key": one["key"], "vendor": one["vendor"],
                        "serial": one["serial"], "model": one["model"] })
            })
            .collect();
        json!({
            "tokens": shown,
            "tokensPaging": { "page": at, "pages": pages, "per": PER_PAGE,
                              "total": all.len() },
            "tokenChoices": choices,
            // No key is escrowed yet: that goes with the PIV enrolment.
            "escrowed": [],
            "pivCertificates": self.piv_certificates(who),
            "piv": crate::family_hardware_tokens::piv_rules(
                &self.shared.deps.settings),
        })
    }

    /// `pivCertificates()`: nothing of a key.
    fn piv_certificates(&self, who: &str) -> Json {
        let held = self.enrolled_as(who).into_iter().filter(|one| {
            let profile = text(one, "profile");
            crate::family_hardware_tokens::PIV_PROFILES.contains(&profile)
        });
        held.map(|one| {
            let status = match text(&one, "status") {
                "" => "valid",
                status => status,
            };
            json!({
                "serialHex": text(&one, "serialHex"),
                "profile": text(&one, "profile"),
                "subject": text(&one, "subject"),
                "keyAlg": text(&one, "keyAlg"),
                "notAfter": text(&one, "notAfter"),
                "issuedAt": text(&one, "issuedAt"), "status": status,
            })
        })
        .collect()
    }

    /// The certificates on the person's own entry.
    fn enrolled_as(&self, who: &str) -> Vec<Json> {
        let core = self.shared.deps.trust.enrollment();
        let me = Entry::new("person", who);
        core.map(|core| core.enrolled_of(&me)).unwrap_or_default()
    }

    /// `GET /account-api/tokens` and `/account-api/tokens-and-keys`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn hardware_tokens(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.tokens_view(asked))
    }

    fn tokens_refused(
        &self,
        asked: &Asked<'_>,
        status: u16,
        no: (ErrorCode, String),
    ) -> Out {
        let view = json!({ "view": self.tokens_view(asked) });
        refuse(status, no.0, no.1, view)
    }

    /// `POST /account-api/tokens`; `None` for an act on a PIV card.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act_on_tokens(&self, asked: &Asked<'_>) -> Option<Out> {
        let family = self.hardware()?;
        let action = asked.said("action");
        Some(match action.as_str() {
            "" | "lost" => self.token_lost(asked, &family),
            "claim" => self.token_claimed(asked, &family),
            piv if PIV_ACTS.contains(&piv) => return None,
            _ => {
                let why = format!(
                    "Unknown action \"{action}\". The actions are: lost, \
                     claim, {}.",
                    PIV_ACTS.join(", ")
                );
                let code = codes::STS_HWTOKEN_0012;
                self.tokens_refused(asked, 400, (code, why))
            }
        })
    }

    fn token_lost(
        &self,
        asked: &Asked<'_>,
        family: &HardwareTokenFamily,
    ) -> Out {
        let who = asked.who();
        let loss = Loss {
            actor: who.to_string(),
            via: "portal".into(),
            by_admin: false,
            username: String::new(),
        };
        let key = asked.said("key");
        let done = match family.tokens.mark_lost(&key, &loss, Some(who)) {
            Ok(done) => done,
            Err(no) => {
                let already = no.code == codes::STS_HWTOKEN_0006;
                let status = if already { 409 } else { 404 };
                let no = (no.code, no.why);
                return self.tokens_refused(asked, status, no);
            }
        };
        let rows = |name: &str| done[name].as_array().into_iter().flatten();
        let ended = rows("retired").filter_map(|r| r["sessionsEnded"].as_i64());
        let ended: i64 = ended.sum();
        let counted = |key: &str, n: i64| {
            let n = n.to_string();
            self.text(who, &format!("portalTokens.done.{key}"), &[("n", &n)])
        };
        let many = |name| i64::try_from(rows(name).count()).unwrap_or(0);
        let mut said = vec![counted("lost", many("retired"))];
        if many("notRetired") > 0 {
            said.push(counted("notAll", many("notRetired")));
        }
        if ended > 0 {
            said.push(counted("sessionsEnded", ended));
        }
        // Somebody left with no way in is told, and one whose next sign-in
        // registers a new passkey is told that instead.
        let credentials = &self.shared.deps.credentials;
        let is_stranded = || {
            credentials.keys_of(who).is_empty()
                && !credentials.has_password(who)
        };
        if rows("recoveryNoted").any(|one| one == who) {
            said.push(self.said(who, "portalTokens.done.recovery"));
        } else if is_stranded() {
            said.push(self.said(who, "portalTokens.done.noWayIn"));
        }
        Out::ok(json!({ "ok": true, "message": said.join(" "),
                        "view": self.tokens_view(asked) }))
    }

    fn token_claimed(
        &self,
        asked: &Asked<'_>,
        family: &HardwareTokenFamily,
    ) -> Out {
        let who = asked.who();
        // It answers whether something is a code of a token in stock.
        let allowed = self.attempt("mfa-code", asked);
        if !allowed.ok() {
            let no = (codes::STS_OATH_0050, detail(&allowed));
            return self.tokens_refused(asked, 429, no);
        }
        let (serial, code) = (asked.said("serial"), json!(asked.said("code")));
        let done =
            Handle::current().block_on(family.oath.claim(who, &serial, &code));
        let token = match done {
            Ok(token) => token,
            Err(no) => {
                let no = (no.code, no.why);
                return self.tokens_refused(asked, 400, no);
            }
        };
        let by = Actor {
            name: who.to_string(),
            via: "claim".into(),
        };
        let key = text(&token, "key");
        family.oath.register_with(&family.tokens, key, who, &by);
        self.succeeded("mfa-code", asked);
        let serial = text(&token, "serial");
        self.changed(
            who,
            json!({
                "credentialType": credential_type(token["kind"] == "totp"),
                "changeType": "create", "via": "portal",
                "reasonAdmin":
                    format!("{who} claimed one-time code token {serial}."),
                "reasonUser": "You claimed a one-time code token.",
            }),
        );
        let key = "portalTokens.done.claimed";
        let message = self.text(who, key, &[("serial", serial)]);
        Out::ok(json!({ "ok": true, "message": message,
                        "view": self.tokens_view(asked) }))
    }
}
