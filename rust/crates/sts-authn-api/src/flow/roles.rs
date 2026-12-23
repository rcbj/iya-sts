// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ROLE STEP (#1072), from Node's `authn.ts` and `role_selection.ts`:
//!
//! | Here | Node |
//! |---|---|
//! | [`SignIn::role_step`] | `roleStep()` |
//! | [`SignIn::roles_view`] | `stepView()`'s `roles` |
//! | [`SignIn::roles_act`] | `rolesAct()` |
//! | [`SignIn::finish_roles`] | `finishRoles()` |
//! | [`choice_problem`] | `validateChoice()` |
//!
//! The session core HOLDS a session where a dynamic role may be chosen. What
//! may be chosen is the step's own record of what was offered, never what a
//! browser says; and each role chosen is decided again when it is chosen, so
//! a policy changed since the page was drawn is seen.

use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};
use sts_authn::ports::{Request, Response, RoleOffer, RoleQuestion};
use sts_core::errors::{codes, ErrorCode};
use sts_core::sentence::Sentence;

use super::{num, text, truthy, Answer, Call, SignIn};

/// The page of the role step.
pub const ROLES_PATH: &str = "/authn/roles";

fn strings(list: Option<&Json>) -> Vec<String> {
    let rows = list.and_then(Json::as_array).into_iter().flatten();
    rows.map(|one| text(Some(one))).collect()
}

/// Why what was ticked may not be chosen from what was offered: a role that
/// was not offered, two of one exclusive group, a required one left out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn choice_problem(
    offered: &[Json],
    chosen: &[String],
) -> Option<(ErrorCode, Sentence)> {
    let named =
        |name: &String| offered.iter().find(|row| row["name"] == json!(name));
    let mut groups: HashMap<String, usize> = HashMap::new();
    for name in chosen {
        let Some(row) = named(name) else {
            let why = Sentence::say("refusals.authn.roleNotOffered", &[]);
            return Some((codes::STS_XACML_0325, why));
        };
        let group = text(row.get("exclusiveGroup"));
        if !group.is_empty() {
            *groups.entry(group).or_default() += 1;
        }
    }
    if groups.values().any(|count| *count > 1) {
        let why = Sentence::say("refusals.authn.roleExclusive", &[]);
        return Some((codes::STS_XACML_0326, why));
    }
    let mut required =
        offered.iter().filter(|row| row["selection"] == "required");
    let asked = required.clone().next().is_some();
    if asked && !required.any(|row| chosen.contains(&text(row.get("name")))) {
        let why = Sentence::say("refusals.authn.roleRequiredLeftOut", &[]);
        return Some((codes::STS_XACML_0327, why));
    }
    None
}

impl SignIn {
    /// What is offered to a step's person, as things are now.
    fn offered_again(&self, step: &Json) -> RoleOffer {
        let held = &step["held"];
        self.facts.roles().role_offer(&RoleQuestion {
            username: &text(step.get("username")),
            application: &text(held.get("application")),
            amr: &strings(held.get("amr")),
            acr: &text(held.get("acr")),
        })
    }

    /// `roleStep(res, base, record, username, said)`: the step for a session
    /// held for its roles, or that session at once where nobody asked to
    /// choose and none is required. `None` where nothing was held for them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn role_step(
        &self,
        call: &Call,
        record: &Json,
        username: &str,
        said: &Map<String, Json>,
    ) -> Option<Answer> {
        let hold = said.get("roleSelection").filter(|h| h.is_object())?;
        let offered = hold["offer"]["offered"].as_array()?;
        let required = hold["offer"]["required"] == json!(true);
        let step = json!({
            "authn": record, "username": username,
            "challenge": self.facts.random_id(32),
            "factor": "roles", "alternate": "", "backup": false,
            "passwordless": false, "proved": true,
            "roles": { "offered": offered, "required": required },
            "held": {
                "amr": strings(hold.get("amr")),
                "acr": text(hold.get("acr")), "via": text(hold.get("via")),
                "application": text(said.get("application")),
                "credential":
                    said.get("credential").cloned().unwrap_or(Json::Null),
                "gated": said.get("gated") == Some(&json!(true)),
                "method": text(said.get("method")),
                "postLoginAsked": strings(said.get("postLoginAsked")),
                "postLoginSkippableAsked":
                    said.get("postLoginSkippableAsked") == Some(&json!(true)) },
            "risk": said.get("risk").cloned().unwrap_or(Json::Null),
            "riskDecision":
                said.get("riskDecision").cloned().unwrap_or(Json::Null),
            "expires": num(self.facts.now_ms() + self.mfa_step_ttl_ms()) });
        if !truthy(record.get("chooseRoles")) && !required {
            return Some(self.finish_roles(call, step, &[]));
        }
        let id = self.facts.random_id(24);
        let names: Vec<String> =
            offered.iter().map(|one| text(one.get("name"))).collect();
        self.stores.mfa.set(&id, step);
        self.facts.audit(&json!({
            "action": "roles.selection.offered", "outcome": "success",
            "actor": username, "target": username, "channel": "http",
            "protocol": record.get("protocol").cloned().unwrap_or(Json::Null),
            "summary": format!(
                "{username} was offered {} dynamic role(s) at sign-in{}",
                names.len(), if required { ", one required" } else { "" }),
            "detail": { "application": text(said.get("application")),
                        "offered": names } }));
        Some(self.step_answer(call, "mfa", "roles", &id, ROLES_PATH, "mfa"))
    }

    /// What may be chosen: each role's name, the label people read, its
    /// description and how it is chosen, and never its policy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn roles_view(step: &Json) -> Json {
        let roles = &step["roles"];
        let offered = roles["offered"].as_array().into_iter().flatten();
        let rows = offered.map(|one| {
            let label = ["displayName", "localName", "name"]
                .iter()
                .map(|key| text(one.get(*key)))
                .find(|label| !label.is_empty());
            json!({ "name": text(one.get("name")),
                    "label": label.unwrap_or_default(),
                    "description": text(one.get("description")),
                    "required": one["selection"] == "required",
                    "exclusiveGroup": text(one.get("exclusiveGroup")) })
        });
        json!({ "required": roles["required"] == json!(true),
                "offered": rows.collect::<Vec<Json>>() })
    }

    /// `finishRoles(req, res, base, step, rows)`: the session the step held,
    /// started with the choice on it.
    fn finish_roles(&self, call: &Call, step: Json, rows: &[Json]) -> Answer {
        let held = &step["held"];
        let mut said = Map::new();
        for (name, value) in [
            ("rolesDone", json!(true)),
            ("postLoginHold", json!(true)),
            ("postLoginAsked", held["postLoginAsked"].clone()),
            (
                "postLoginSkippableAsked",
                held["postLoginSkippableAsked"].clone(),
            ),
            ("selectedRoles", json!(rows)),
            ("gated", held["gated"].clone()),
            ("application", held["application"].clone()),
            (
                "credential",
                if truthy(held.get("credential")) {
                    held["credential"].clone()
                } else {
                    json!({ "kind": "password" })
                },
            ),
        ] {
            said.insert(name.to_string(), value);
        }
        for name in ["risk", "riskDecision"] {
            if let Some(value) = step.get(name).filter(|v| !v.is_null()) {
                said.insert(name.to_string(), value.clone());
            }
        }
        if truthy(held.get("method")) {
            said.insert("method".to_string(), held["method"].clone());
        }
        let or = |value: String, other: &dyn Fn() -> String| {
            if value.is_empty() {
                other()
            } else {
                value
            }
        };
        let username = text(step.get("username"));
        let acr = or(text(held.get("acr")), &|| "1".to_string());
        let via = or(text(held.get("via")), &|| {
            text(step["authn"].get("protocol"))
        });
        let mut response = Response::default();
        let started = self.sessions.start_session(
            &mut response,
            &username,
            &strings(held.get("amr")),
            &acr,
            &via,
            &mut said,
            Some(&call.request as &Request),
        );
        let mut record = step["authn"].clone();
        self.after_session(
            call,
            &mut record,
            &username,
            started,
            &said,
            response,
            true,
        )
    }

    /// `rolesAct(req, res, stepId, chosen)`.
    #[tracing::instrument(level = "debug", skip(self, call, id))]
    pub fn roles_act(
        &self,
        call: &Call,
        id: &str,
        chosen: &[String],
    ) -> Answer {
        let step = match self.step_problem("roles", id) {
            Ok(step) => step,
            Err((code, why)) => {
                return SignIn::step_refused(why, 400).marked(code)
            }
        };
        let mut names: Vec<String> = Vec::new();
        for one in chosen {
            if !one.is_empty() && !names.contains(one) {
                names.push(one.clone());
            }
        }
        let username = text(step.get("username"));
        let held = step["held"].clone();
        let application = text(held.get("application"));
        let protocol = step["authn"]["protocol"].clone();
        let gate = self.facts.roles();
        let offered = step["roles"]["offered"].as_array().cloned();
        let amr = strings(held.get("amr"));
        let question = RoleQuestion {
            username: &username,
            application: &application,
            amr: &amr,
            acr: &text(held.get("acr")),
        };
        let mut problem = choice_problem(&offered.unwrap_or_default(), &names);
        // NOW, NOT WHEN THE PAGE WAS DRAWN.
        if problem.is_none()
            && !names.iter().all(|role| gate.role_eligible(role, &question))
        {
            let why = Sentence::say("refusals.authn.roleLapsed", &[]);
            problem = Some((codes::STS_XACML_0328, why));
        }
        if let Some((code, why)) = problem {
            self.facts.audit(&json!({
                "action": "roles.selection.refused", "outcome": "failure",
                "actor": username, "target": username, "channel": "http",
                "errorCode": code.as_str(), "protocol": protocol,
                "summary":
                    format!("{username}'s choice of dynamic roles was refused"),
                "detail": { "application": application,
                    "chosen": names.iter().take(20).collect::<Vec<_>>() } }));
            if code == codes::STS_XACML_0328 {
                // Asked again, so the page draws what may be chosen now; and
                // only for a step that nobody finished meanwhile.
                let again = self.offered_again(&step);
                let now = json!({ "offered": again.offered,
                                  "required": again.required });
                self.stores.mfa.update(id, |held| held["roles"] = now);
            }
            return SignIn::step_refused(why, 400).marked(code);
        }
        // ONE CHOICE ENDS THE STEP: whoever takes it off the store starts
        // the session, and a second submission of it finds nothing.
        if !self.stores.mfa.delete(id) {
            let why = Sentence::say("refusals.authn.afterStepGone", &[]);
            return SignIn::step_refused(why, 400)
                .marked(codes::STS_AUTHN_0019);
        }
        self.facts.audit(&json!({
            "action": "roles.selection.chosen", "outcome": "success",
            "actor": username, "target": username, "channel": "http",
            "protocol": protocol,
            "summary": format!("{username} chose {} dynamic role(s) at sign-in",
                               names.len()),
            "detail": { "application": application, "chosen": names } }));
        let named = gate.role_application(&application);
        let at = num(self.facts.now_ms());
        let rows: Vec<Json> = names
            .iter()
            .map(|role| json!({ "role": role, "application": named, "at": at }))
            .collect();
        self.finish_roles(call, step, &rows)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn offered() -> Vec<Json> {
        vec![
            json!({ "name": "on-call", "selection": "optional",
                    "exclusiveGroup": "shift" }),
            json!({ "name": "off-call", "selection": "optional",
                    "exclusiveGroup": "shift" }),
            json!({ "name": "teller", "selection": "required" }),
            json!({ "name": "manager", "selection": "required" }),
        ]
    }

    fn code(chosen: &[&str], offered: &[Json]) -> Option<ErrorCode> {
        let chosen: Vec<String> =
            chosen.iter().map(|one| one.to_string()).collect();
        choice_problem(offered, &chosen).map(|(code, _)| code)
    }

    #[test]
    fn a_choice_is_held_to_what_the_step_offered() {
        let all = offered();
        assert_eq!(code(&["teller", "on-call"], &all), None);
        assert_eq!(code(&["manager"], &all), None);
        for (chosen, refused) in [
            (&["teller", "root"][..], codes::STS_XACML_0325),
            (
                &["teller", "on-call", "off-call"][..],
                codes::STS_XACML_0326,
            ),
            (&["on-call"][..], codes::STS_XACML_0327),
            (&[][..], codes::STS_XACML_0327),
        ] {
            assert_eq!(code(chosen, &all), Some(refused), "{chosen:?}");
        }
        assert_eq!(code(&[], &all[..2]), None);
        assert_eq!(code(&["teller"], &[]), Some(codes::STS_XACML_0325));
    }
}
