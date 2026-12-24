// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET` and `POST /account-api/gnap` (`portal/portal_gnap.ts`): the GNAP
//! grants the person gave, and the end of one. And the requests that wait
//! for the person's answer, which are part of `/account-api/ciba`
//! (`portal/portal_ciba.ts`). The person is the token's, and nothing else
//! names them.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_gnap::interact::{PortalAnswer, PortalAnswered};
use sts_gnap::limits_form::{controls, PostedForm};
use sts_http::express::escape_html;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};

use super::Account;

// A page's number; the first where none is said. A hot path: no span.
pub(super) fn page(value: Option<&Json>) -> i64 {
    let read = match value {
        Some(Json::String(text)) => text.trim().parse().ok(),
        Some(value) => value.as_i64(),
        None => None,
    };
    read.filter(|page| *page > 0).unwrap_or(1)
}

/// `helpers.bodyValues()`: one value, or several. A hot path: no span.
fn values(value: Option<&Json>) -> Vec<String> {
    let one = |value: &Json| value.as_str().map(str::to_string);
    match value {
        Some(Json::Array(all)) => all.iter().filter_map(one).collect(),
        Some(value) => one(value).into_iter().collect(),
        None => Vec::new(),
    }
}

/// The limits as they were posted.
struct Sent<'a>(&'a Map<String, Json>);

impl PostedForm for Sent<'_> {
    fn value(&self, name: &str) -> Option<String> {
        self.0.get(name)?.as_str().map(str::to_string)
    }

    fn values(&self, name: &str) -> Vec<String> {
        values(self.0.get(name))
    }
}

/// `rightOf()`: a reference, or a type and its dimensions.
#[tracing::instrument(level = "trace", skip_all)]
fn right_of(right: &Json) -> Json {
    if right.is_string() {
        return json!({ "reference": right });
    }
    let mut parts: Vec<String> = Vec::new();
    for name in ["actions", "datatypes", "locations", "privileges"] {
        let all = values(right.get(name).filter(|held| held.is_array()));
        if !all.is_empty() {
            parts.push(format!("{name}: {}", all.join(", ")));
        }
    }
    let identifier = right["identifier"].as_str().unwrap_or("");
    if !identifier.is_empty() {
        parts.push(format!("identifier: {identifier}"));
    }
    json!({ "type": right["type"].as_str().unwrap_or(""),
            "parts": parts.join("; ") })
}

/// One waiting request, as the page draws it.
#[tracing::instrument(level = "debug", skip_all)]
fn shown(one: &Json) -> Json {
    let none = Vec::new();
    let mut rights = Vec::new();
    let tokens = one["tokens"].as_array().unwrap_or(&none);
    for (t, token) in tokens.iter().enumerate() {
        let access = token["access"].as_array().unwrap_or(&none);
        for (r, right) in access.iter().enumerate() {
            let mut row = json!({
                "field": format!("t{t}r{r}"),
                "bearer": token["bearer"] == true,
                "limitsHtml": controls(&right["limits"], t, r, &escape_html),
            });
            if let (Some(row), Json::Object(said)) =
                (row.as_object_mut(), right_of(right))
            {
                row.extend(said);
            }
            rights.push(row);
        }
    }
    json!({
        "id": one["id"], "display": one["display"], "client": one["client"],
        "declared": one["declared"], "requestedBy": one["requestedBy"],
        "acr": one["acr"], "subject": one["subject"],
        "expiresAt": one["expiresAt"], "rights": rights,
        "shown": one["shown"],
    })
}

impl Account {
    /// `gnapWaiting()`: the grants that wait for this person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn gnap_waiting(&self, who: &str) -> Vec<Json> {
        let waiting = self.shared.deps.oauth.gnap.waiting_for(who);
        waiting.iter().map(shown).collect()
    }

    /// The sign-in a waiting request asks for before it may be approved;
    /// `None` where it asks for none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn gnap_step_up(&self, who: &str, id: &str) -> Option<Json> {
        let ask = self.shared.deps.oauth.gnap.asks_of(who, id).join(" ");
        (!ask.is_empty())
            .then(|| json!({ "acrValues": ask, "prompt": "login" }))
    }

    /// `answerGnap()`: the person's answer to a waiting request.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn answer_gnap(&self, asked: &Asked<'_>) -> Out {
        let deps = &self.shared.deps;
        let who = asked.who();
        let approve = asked.said("action") == "gnap-approve";
        let id = asked.said("id");
        let shown = asked.said("shown");
        let ticked = match approve {
            true => values(asked.body.get("right")),
            false => Vec::new(),
        };
        let none = json!({});
        let sign_on = asked
            .caller
            .and_then(|caller| caller.sign_on.as_ref())
            .unwrap_or(&none);
        let form = Sent(&asked.body);
        let answer = PortalAnswer {
            approve,
            ticked: &ticked,
            subject: asked.said("subject") == "yes",
            shown: &shown,
            form: Some(&form),
        };
        let done = deps.oauth.gnap.answer_for(who, sign_on, &id, &answer);
        let (approved, client) = match done {
            Some(Ok(PortalAnswered::Recorded { approved, client })) => {
                (approved, client)
            }
            Some(Ok(PortalAnswered::StepUp { refusal, .. })) => {
                let more = self
                    .gnap_step_up(who, &id)
                    .map_or(json!({}), |ask| json!({ "stepUp": ask }));
                return refuse(403, refusal.code, refusal.why, more);
            }
            Some(Err(refusal)) => {
                return refuse(400, refusal.code, refusal.why, json!({}));
            }
            None => {
                return refuse(
                    400,
                    codes::STS_PORTAL_0243,
                    "No such request is waiting for you.".into(),
                    json!({}),
                );
            }
        };
        let session = sign_on["id"].as_str().unwrap_or("");
        if approved && !session.is_empty() {
            deps.sessions.note_presented(session, "GNAP", None, &client);
        }
        let key = if approved {
            "portalCiba.done.gnapApproved"
        } else {
            "portalCiba.done.denied"
        };
        Out::ok(json!({ "ok": true, "message": self.said(who, key) }))
    }

    /// `personGrantsView()`; `None` before the family has started.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn gnap_grants(&self, asked: &Asked<'_>) -> Option<Out> {
        let seam = &self.shared.deps.oauth.gnap;
        let at = page(asked.query.get("page"));
        Some(Out::ok(seam.person_view(asked.who(), at)?))
    }

    /// `revokeOwnGrant()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn revoke_gnap_grant(&self, asked: &Asked<'_>) -> Option<Out> {
        let seam = &self.shared.deps.oauth.gnap;
        let who = asked.who();
        let at = page(asked.body.get("page"));
        let Some(ended) = seam.revoke_own(who, &asked.said("grant")) else {
            return Some(refuse(
                400,
                codes::STS_PORTAL_0163,
                "There is no such grant of yours with anything left to \
                 revoke. It may already have ended."
                    .into(),
                json!({ "view": seam.person_view(who, at)? }),
            ));
        };
        let name = ended["clientName"].as_str().unwrap_or("");
        let said = [("name", name)];
        Some(Out::ok(json!({
            "ok": true, "go": format!("/portal/gnap?page={at}"),
            "message": self.text(who, "portalGnap.doneRevoked", &said),
        })))
    }
}
