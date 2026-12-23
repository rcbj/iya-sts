// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/consent` (`admin_views.ts`'s `consentPageView()`,
//! `admin_actions.ts`'s `consentAction()`): what applications hold for
//! everybody, what each person agreed to, and the withdrawals.
//! [`sts_oauth::consent_withdrawal`] withdraws; this writes the audit row,
//! because the actor is the administrator and only this door knows them.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_directory::EntryExt;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_oauth::consent::{ConsentRegister, USER_ATTRIBUTE};
use sts_oauth::consent_withdrawal::{
    NotWithdrawn, Withdrawing, Withdrawn, WITHDRAWN_ATTRIBUTE,
};
use sts_oauth::token_endpoint::TokenEndpoint;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::js;

use super::views::text_of;
use super::LiveDir;
use crate::admin_families::finish;

const GLOBAL_ATTRIBUTE: &str = "oauthGlobalConsent";

/// `DELEGATION_PER_PAGE`.
const PER_PAGE: i64 = 10;

/// What the page reads and what its acts write through.
pub struct ConsoleConsents {
    pub apps: Arc<ApplicationRegistry>,
    pub dir: Arc<LiveDir>,
    pub endpoint: Arc<TokenEndpoint>,
    pub audit: Arc<sts_audit::AuditLog>,
}

/// One value of a person's as the register's row. One that does not parse
/// is shown: an `ldapmodify` wrote it, and somebody should see that it is
/// ignored.
fn recorded_row(username: &str, dn: &str, value: &str) -> Json {
    let agreed = ConsentRegister::parse_consent_value(value);
    let unreadable = agreed.is_none();
    let raw = if unreadable { value } else { value.trim() };
    let (at, scope, client) = agreed
        .map(|one| (one.at, one.scope, one.client))
        .unwrap_or_default();
    json!({ "username": username, "dn": dn, "scope": scope,
            "client": client, "at": at, "raw": raw,
            "unreadable": unreadable })
}

impl ConsoleConsents {
    /// What each application holds for everybody.
    fn globals(&self, applications: &[Json]) -> Vec<Json> {
        let mut out = Vec::new();
        for row in applications {
            let id = js::or_empty(row.get("identifier"));
            let name = js::or_empty(row.get("name"));
            let name = if name.is_empty() { &id } else { &name };
            for scope in js::strings(row["fields"].get(GLOBAL_ATTRIBUTE)) {
                // A scope no application defines is no error, a client may
                // simply ask for one; it is said.
                let permission = self.apps.for_permission(&scope);
                let of = |member: &str| {
                    let held = permission.as_ref();
                    js::or_empty(held.and_then(|p| p.get(member)))
                };
                out.push(json!({
                    "client": id, "clientName": name, "scope": scope,
                    "permission": of("name"), "resource": of("identifier"),
                    "granted": permission.is_some()
                        && self.apps.holds_permission(&id, &of("id")),
                }));
            }
        }
        out
    }

    /// Every person's, the newest first.
    fn recorded(&self) -> Vec<Json> {
        let here = realm::current_id();
        let mut rows = self.dir.with(|tree| {
            let Some(r) = LiveDir::realm_index(tree, &here) else {
                return Vec::new();
            };
            let mut rows = Vec::new();
            for entry in tree.realms()[r].entries.values() {
                let held = entry.values("oauthconsent");
                if held.is_empty() || !tree.is_person_dn(r, &entry.dn) {
                    continue;
                }
                let name = sts_directory::Directory::person_name_of(entry);
                rows.extend(
                    held.iter().map(|v| recorded_row(&name, &entry.dn, v)),
                );
            }
            rows
        });
        rows.sort_by_key(|row| std::cmp::Reverse(js::or_empty(row.get("at"))));
        rows
    }

    /// `consentPageView(query)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn view(&self, asked: &Asked<'_>) -> Json {
        let applications = self.apps.list();
        let globals = self.globals(&applications);
        let users = self.recorded();
        let people: BTreeSet<String> = users
            .iter()
            .map(|row| js::or_empty(row.get("username")))
            .collect();
        let unreadable =
            users.iter().filter(|row| row["unreadable"] == true).count();
        let counts = json!({
            "globals": globals.len(), "consents": users.len(),
            "people": people.len(), "unreadable": unreadable,
        });
        let q = text_of(asked.query, "q").trim().to_lowercase();
        let matched: Vec<Json> = users
            .into_iter()
            .filter(|row| {
                q.is_empty()
                    || ["username", "client", "scope"].iter().any(|member| {
                        js::or_empty(row.get(*member))
                            .to_lowercase()
                            .contains(&q)
                    })
            })
            .collect();
        let paged = |name, noun, total| {
            let options = Options {
                name,
                noun,
                default_per: Some(PER_PAGE),
                ..Options::default()
            };
            Paging::of(asked.query, total, options)
        };
        let global_page = paged("globals", "overrides", globals.len());
        let user_page = paged("users", "consents", matched.len());
        let register = self.endpoint.consents.as_ref();
        let choices: Vec<Json> = applications
            .iter()
            .map(|row| {
                json!({ "identifier": row["identifier"],
                        "name": js::or_empty(row.get("name")) })
            })
            .collect();
        json!({
            "required": register.is_some_and(|r| r.required()),
            "storable": register.is_some(),
            "attribute": USER_ATTRIBUTE,
            "globalAttribute": GLOBAL_ATTRIBUTE,
            "withdrawnAttribute": WITHDRAWN_ATTRIBUTE,
            "globals": global_page.slice(&globals),
            "users": user_page.slice(&matched),
            "counts": counts,
            "matched": matched.len(),
            "windowed": false,
            "globalsPaging": global_page.to_json(),
            "usersPaging": user_page.to_json(),
            "query": { "q": q },
            "applicationChoices": choices,
        })
    }

    fn dn_of(&self, name: &str) -> String {
        let here = realm::current_id();
        self.dir
            .with(|tree| {
                let r = LiveDir::realm_index(tree, &here)?;
                tree.existing_user_entry(r, name).map(|e| e.dn.clone())
            })
            .unwrap_or_default()
    }

    fn told(&self, actor: &str, target: &str, detail: String) {
        self.audit.audit(&json!({
            "action": "consent.revoke", "actor": actor, "target": target,
            "protocol": "OAuth 2.0 / OIDC", "channel": "http",
            "detail": detail,
        }));
    }

    /// `consentAction()`'s withdrawals.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act(&self, action: &str, body: &Json, by: &str) -> Answered {
        let said = |member: &str| {
            js::trim(&js::or_empty(body.get(member))).to_string()
        };
        let (client, username, scope) =
            (said("client"), said("username"), said("scope"));
        let withdraw =
            |what| finish(self.endpoint.withdraw_consent(&username, what, by));
        let (done, target, summary): (Result<Withdrawn, NotWithdrawn>, _, _) =
            match action {
                "revoke-global-consent" => {
                    return self.revoke_global(&client, &scope, by)
                }
                "revoke-consent" => (
                    withdraw(Withdrawing::Scope {
                        client: &client,
                        scope: &scope,
                    }),
                    &client,
                    format!("revoked \"{scope}\" for {username}; "),
                ),
                "revoke-application-consent" => (
                    withdraw(Withdrawing::Application(&client)),
                    &client,
                    String::new(),
                ),
                "forget-user-consent" => (
                    withdraw(Withdrawing::Everything),
                    &username,
                    String::new(),
                ),
                other => {
                    return Answered::refused(
                        codes::STS_ADMIN_0500,
                        vec![format!(
                            "Unknown action \"{other}\". The five are: \
                             grant-global-consent, revoke-global-consent, \
                             revoke-consent, revoke-application-consent, \
                             forget-user-consent."
                        )],
                    )
                }
            };
        let done = match done {
            Ok(done) => done,
            Err(no) => return Answered::refused(no.code, vec![no.why]),
        };
        let (removed, revoked) = (done.removed, done.revoked);
        let detail = match action {
            "revoke-consent" => format!(
                "{summary}{revoked} token(s) issued under it revoked (#172)"
            ),
            "revoke-application-consent" => format!(
                "withdrew every consent ({removed}) to \"{client}\" for \
                 {username}; {revoked} token(s) issued under them revoked"
            ),
            _ => format!(
                "forgot every consent ({removed}) for {username}; {revoked} \
                 token(s) issued under them revoked"
            ),
        };
        self.told(by, target, detail);
        Answered::ok(json!({
            "ok": true, "removed": removed, "dn": self.dn_of(&done.key),
            "revoked": revoked, "withdrawnAt": done.at,
            "message": done.message,
        }))
    }

    /// `revokeGlobal()`: the value off the application's entry, the instant
    /// on it, and then the tokens.
    fn revoke_global(&self, client: &str, scope: &str, by: &str) -> Answered {
        let taken = self.apps.update_application(
            client,
            &json!({ "attribute": GLOBAL_ATTRIBUTE, "mode": "remove",
                     "value": scope, "actor": by, "consentRegister": true }),
        );
        if taken.answer["ok"] != true {
            let code = taken.code.unwrap_or(codes::STS_ADMIN_0540);
            return Answered {
                status: 400,
                body: taken.answer,
                code: Some(code),
            };
        }
        let note = |at: &str| {
            self.apps.note_global_consent_withdrawn(client, scope, at)
        };
        let done = finish(
            self.endpoint
                .withdraw_global_consent(client, scope, by, &note),
        );
        self.told(
            by,
            client,
            format!(
                "withdrew the global consent to \"{scope}\"; {} token(s) \
                 issued under it revoked",
                done.revoked
            ),
        );
        let mut body: Map<String, Json> =
            taken.answer.as_object().cloned().unwrap_or_default();
        body.insert("revoked".into(), json!(done.revoked));
        body.insert("withdrawnAt".into(), json!(done.at));
        body.insert("message".into(), json!(done.message));
        Answered::ok(Json::Object(body))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_value_that_is_no_consent_is_shown() {
        let row = recorded_row("dora", "uid=dora", "20261212000000Z api rp");
        assert_eq!(
            (&row["client"], &row["unreadable"]),
            (&json!("rp"), &json!(false))
        );
        let row = recorded_row("dora", "uid=dora", " what is this ");
        assert_eq!(row["raw"], " what is this ");
        assert_eq!(row["unreadable"], true);
    }
}
