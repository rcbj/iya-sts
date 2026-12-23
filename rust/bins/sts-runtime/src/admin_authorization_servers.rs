// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/authorization-servers`: a realm's named authorization
//! servers, and the five acts on one (`authorizationServersJson()` of
//! `admin_views.ts` and `asAction()` of `admin_actions.ts`).

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_oauth::authorization_servers::changes::{
    groups, members, Changed, Together,
};
use sts_oauth::authorization_servers::{document_of, AuthorizationServers};
use sts_registers::js;

use super::{finish, ok, refused, text};

/// The members of the document an authorization server that configures
/// nothing would publish, by whether the default one's own profile is on
/// it.
pub(super) type OwnDocument<'a> = &'a dyn Fn(bool) -> Json;

pub(super) struct NamedServers<'a> {
    pub servers: &'a AuthorizationServers,
    pub mode: &'a Mode,
    pub together: &'a Together,
    pub document: OwnDocument<'a>,
}

impl NamedServers<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn view(&self, query: &Query) -> Answered {
        let wanted = js::or_empty(query.get("profile"));
        let wanted = wanted.trim();
        ok(if wanted.is_empty() {
            self.list(query)
        } else {
            self.one(wanted)
        })
    }

    /// `asListJson()`. The tiles count every profile, not the page shown.
    fn list(&self, query: &Query) -> Json {
        let truth = (self.document)(true);
        let mut rows = self.servers.list();
        for row in &mut rows {
            let id = text(row, "id");
            row["drift"] = json!(self.servers.drift_of(&id, &truth));
        }
        let count = |row: &Json, name: &str| match &row[name] {
            Json::Object(all) => all.len(),
            Json::Array(all) => all.len(),
            _ => 0,
        };
        let total = |name: &str| -> usize {
            rows.iter().map(|row| count(row, name)).sum()
        };
        let options = Options {
            noun: "authorization servers",
            ..Options::default()
        };
        let paging = Paging::of(query, rows.len(), options);
        let shown = paging.slice(&rows);
        json!({
            "profileCount": rows.len(), "shown": shown.len(),
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "firstRow": paging.first_row,
            "lastRow": paging.last_row, "members": members(),
            "paging": paging.to_json(),
            "overrideTotal": total("overrides"),
            "driftTotal": total("drift"),
            "authorizationServers": shown,
        })
    }

    /// `asDetailJson()`. An overridden member is among the profile's
    /// `overrides` and not in `capabilities`, whose model is closed (#2671).
    fn one(&self, id: &str) -> Json {
        let Some(mut out) = self.servers.view(id) else {
            return json!({ "found": false, "id": id });
        };
        let raw = (self.document)(false);
        let published = self.servers.capabilities_of(id, raw, "oauth");
        let built: Map<String, Json> = published
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, _)| {
                out["overrides"].get(name.as_str()).is_none()
                    || document_of(name) != "oauth"
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let truth = (self.document)(true);
        out["found"] = json!(true);
        out["drift"] = json!(self.servers.drift_of(id, &truth));
        out["capabilities"] = Json::Object(built);
        out["members"] = json!(members());
        out["memberGroups"] = json!(groups());
        out
    }

    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn act(&self, action: &str, body: &Json) -> Answered {
        let id = match text(body, "profile") {
            none if none.is_empty() => text(body, "id"),
            named => named,
        };
        let member = text(body, "member");
        let value = body.get("value").cloned().unwrap_or(Json::Null);
        let (label, about) = (text(body, "label"), text(body, "description"));
        let act = || -> Changed {
            match action {
                "create" => self.servers.create(&id, &label, &about),
                "set" => {
                    self.servers.set_member(self.mode, &id, &member, &value)
                }
                "remove" => self.servers.remove_member(&id, &member),
                "reset" => self.servers.reset_member(&id, &member),
                _ => self.servers.delete(&id),
            }
        };
        if !["create", "set", "remove", "reset", "delete"].contains(&action) {
            return refused(
                codes::STS_ADMIN_0500,
                vec![format!(
                    "Unknown action \"{action}\". The five are: create, set, \
                     remove, reset, delete."
                )],
            );
        }
        match finish(self.servers.change(&id, self.together, act)) {
            Ok(done) => ok(done),
            Err(no) => Answered {
                status: no.status,
                body: json!({ "ok": false, "errors": [no.why] }),
                code: Some(no.code),
            },
        }
    }
}
