// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR SEES AND DOES (`uma/uma_console.ts`): the UMA page
//! and its nine acts, the monitor, and what one person shares and holds.
//!
//! **A PERSON'S DOCUMENT IS THEIRS.** It is shown here and never written: the
//! four acts on a document are for an application that owns what it
//! registered.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::Marked;
use sts_uma::claims::Claims;
use sts_uma::js;
use sts_uma::permissions::Permission;
use sts_uma::properties::{
    API_GRANT, API_OBJECT, GRANT_TYPE, PROTOCOL, QUERY_MAX,
};

use super::owner::Edited;
use super::pep::{Pep, Question};
use super::stores::{By, Listed};
use super::{surface, Uma};

const ACTIONS: [&str; 9] = [
    "enable-resource-server",
    "disable-resource-server",
    "set-owns-resources",
    "delete-resource",
    "revoke-rpt",
    "owner-share",
    "owner-unshare",
    "owner-approve",
    "owner-refuse",
];

/// Why an act changed nothing.
struct Refusal {
    code: ErrorCode,
    why: String,
}

type Done = Result<Json, Refusal>;

fn refuse<T>(code: ErrorCode, why: String) -> Result<T, Refusal> {
    Err(Refusal { code, why })
}

fn ok(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

// `q()`: a value of the query, or `""` for one too long to be a name.
fn asked_for(query: &Query, name: &str) -> String {
    let value = match query.get(name) {
        Some(Json::Array(all)) => all.first(),
        one => one,
    };
    let text = value.and_then(Json::as_str).unwrap_or("");
    match js::length(text) <= QUERY_MAX {
        true => text.trim().to_string(),
        false => String::new(),
    }
}

// Whose something is, as the page names an owner.
struct Owner {
    is_application: bool,
    key: String,
    label: String,
    owns: bool,
}

impl Uma {
    // The person of a subject by name, or the subject itself.
    fn named(&self, subject: &str) -> String {
        match self.name_of(subject) {
            name if name.is_empty() => subject.to_string(),
            name => name,
        }
    }

    fn owner_label(&self, row: &Json) -> String {
        let key = js::member(row, "owner");
        match row["ownerKind"] == "application" {
            true => key,
            false => self.named(&key),
        }
    }

    // `ownerKeyOf()`.
    fn owner_named(&self, given: &str) -> Option<Owner> {
        use sts_authn::ports::People as _;
        let given = given.trim();
        if given.is_empty() {
            return None;
        }
        if let Some(app) = self.shared.registers.apps.get(given) {
            let id = match js::member(&app, "identifier") {
                id if id.is_empty() => given.to_string(),
                id => id,
            };
            return Some(Owner {
                is_application: true,
                owns: self.owns_resources(&id),
                label: id.clone(),
                key: id,
            });
        }
        let is_subject = given.to_lowercase().starts_with("urn:uuid:");
        let subject = match is_subject {
            true => given.to_string(),
            false => self.shared.deps.people.subject_for_name(given),
        };
        (!subject.is_empty()).then(|| Owner {
            is_application: false,
            owns: true,
            label: self.named(&subject),
            key: subject,
        })
    }

    fn permission_rows(&self, row: &Json) -> Vec<Json> {
        let all = Permission::of(row.get("permissions")).into_iter();
        all.map(|one| {
            let held = self.stores.resource(&one.resource);
            let name = held.map(|row| js::member(&row, "name"));
            json!({ "resource": one.resource, "scopes": one.scopes,
                    "name": name.unwrap_or_default() })
        })
        .collect()
    }

    fn resource_row(&self, row: &Json) -> Json {
        let said = |name: &str| js::member(row, name);
        json!({
            "id": said("_id"), "name": said("name"), "type": said("type"),
            "scopes": js::list(row.get("resource_scopes")),
            "resourceServer": said("resourceServer"),
            "owner": self.owner_label(row), "ownerKind": kind_of(row),
            "createdAt": js::number(row.get("createdAt")),
        })
    }

    // Never the token: a row holds none.
    fn rpt_row(&self, row: &Json) -> Json {
        let said = |name: &str| js::member(row, name);
        json!({
            "jti": said("jti"),
            "requestingParty": self.named(&said("requestingParty")),
            "client": said("client"),
            "resourceServer": said("resourceServer"),
            "permissions": self.permission_rows(row),
            "upgradedFrom": said("upgradedFrom"),
            "createdAt": js::number(row.get("createdAt")),
            "exp": js::number(row.get("exp")),
        })
    }

    fn ticket_row(&self, row: &Json) -> Json {
        let said = |name: &str| js::member(row, name);
        json!({
            "key": said("key").chars().take(12).collect::<String>(),
            "state": said("state"),
            "resourceServer": said("resourceServer"),
            "owner": self.owner_label(row),
            "permissions": self.permission_rows(row),
            "pending": said("pendingId"),
            "issuedAt": js::number(row.get("issuedAt")),
            "expiresAt": js::number(row.get("expiresAt")),
        })
    }

    fn pending_row(&self, row: &Json) -> Json {
        let said = |name: &str| js::member(row, name);
        let requester = match said("requester") {
            name if name.is_empty() => self.name_of(&said("requestingParty")),
            name => name,
        };
        json!({
            "id": said("id"), "state": said("state"),
            "owner": self.owner_label(row), "ownerKind": kind_of(row),
            "requester": requester, "client": said("client"),
            "resourceServer": said("resourceServer"),
            "permissions": self.permission_rows(row),
            "createdAt": js::number(row.get("createdAt")),
            "expiresAt": js::number(row.get("expiresAt")),
        })
    }

    // `resourceServers()`.
    fn resource_servers(&self) -> Vec<Json> {
        let apps = &self.shared.registers.apps;
        let rpts = self.stores.all(Listed::Rpts);
        let mut all = apps.applications_declared_for("uma");
        all.retain(|id| id != API_OBJECT);
        all.iter()
            .map(|id| {
                let app = apps.get(id).unwrap_or_default();
                let held = app["fields"].get("oauthDelegatedPermission");
                let is_granted =
                    js::list(held).iter().any(|one| one == API_GRANT);
                json!({
                    "identifier": id, "name": js::member(&app, "name"),
                    "ownsResources": self.owns_resources(id),
                    "protectionGranted": is_granted,
                    "resources": self.stores.resources_of_server(id).len(),
                    "rpts": count_of(&rpts, id),
                })
            })
            .collect()
    }

    // `ownerView()`.
    fn owner_view(&self, given: &str) -> Json {
        let Some(owner) = self.owner_named(given) else {
            return json!({ "found": false, "asked": given });
        };
        // Not readable is said, and is no failure of the page.
        let document = self
            .owner_document(&owner.key)
            .unwrap_or_else(|no| json!({ "ok": false, "why": no.why }));
        let resources = self.stores.resources_of(&owner.key);
        let pending = self.stores.pending_of(&owner.key);
        json!({
            "found": true, "owner": owner.label,
            "kind": if owner.is_application { "application" } else { "user" },
            "ownsResources": owner.owns,
            "editable": owner.is_application && owner.owns,
            "resources": drawn(&resources, |row| self.resource_row(row)),
            "document": document,
            "documentXml": self.document_xml(&owner.key),
            "pending": drawn(&pending, |row| self.pending_row(row)),
        })
    }

    // `whatIf()`: what would be decided, and nothing recorded of it.
    fn what_if(&self, query: &Query) -> Json {
        use sts_authn::ports::People as _;
        let said = |name: &str| asked_for(query, name);
        let (scope, client) = (said("scope"), said("client"));
        let (id, named) = (said("resource"), said("party"));
        let asked = json!({ "resource": id, "scope": scope, "party": named,
                            "client": client });
        let problem = |what: &str| json!({ "asked": asked, "problem": what });
        let Some(resource) = self.stores.resource(&id) else {
            return problem("resource");
        };
        if !js::list(resource.get("resource_scopes")).contains(&scope) {
            return problem("scope");
        }
        let subject = match named.as_str() {
            "" => String::new(),
            name => self.shared.deps.people.subject_for_name(name),
        };
        if subject.is_empty() && !named.is_empty() {
            return problem("party");
        }
        let party = self.party_of(&subject, "console", "", "");
        let flows = self.shared.registers.clients.declared_flows_of(&client);
        let grants = flows.map(|all| js::list(all.get("grant_types")));
        let pep = Pep::of(self, &js::member(&resource, "owner"));
        let decided = pep.decide(&Question {
            resource: &resource,
            scope: &scope,
            party: party.as_ref(),
            client: &client,
            is_client_declared: grants
                .is_some_and(|all| all.iter().any(|one| one == GRANT_TYPE)),
            claims: &Claims::default(),
            ticket_age_s: 0,
            has_rpt: false,
            stage: "token",
            is_dry: true,
        });
        let layers = decided.layers.iter().map(|one| {
            json!({
                "layer": one.layer.name(), "outcome": one.outcome.name(),
                "policy": one.policy, "decision": one.decision,
                "missing": one.missing, "approval": one.approval,
                "why": one.why,
            })
        });
        let code = decided.verdict.code.map(|code| code.to_string());
        json!({
            "asked": asked, "outcome": decided.verdict.outcome.name(),
            "code": code.unwrap_or_default(),
            "layers": layers.collect::<Vec<_>>(),
        })
    }

    // The decisions counted at this enforcement point.
    fn counted(&self) -> Json {
        let monitor = &self.shared.deps.watch.monitor;
        let mut rows = monitor.rows(&realm::current_id()).into_iter();
        rows.find(|row| row["id"] == "uma").unwrap_or_default()
    }

    // `view()`.
    fn page(&self, asked: &Asked<'_>) -> Json {
        let query = asked.query;
        let server = asked_for(query, "resourceServer");
        let owner = asked_for(query, "owner");
        let key = self.owner_named(&owner).map(|one| one.key);
        let mut resources = self.stores.all(Listed::Resources);
        resources.retain(|row| {
            let is_theirs = key
                .as_ref()
                .is_some_and(|key| js::member(row, "owner") == *key);
            (server.is_empty() || js::member(row, "resourceServer") == server)
                && (owner.is_empty() || is_theirs)
        });
        let mut pending = self.stores.all(Listed::Pending);
        pending.retain(|row| row["state"] == "pending");
        let tickets = self.stores.all(Listed::Tickets);
        let rpts = self.stores.all(Listed::Rpts);
        let is_what_if = ["resource", "scope"]
            .iter()
            .any(|name| !asked_for(query, name).is_empty());
        let on_its_own =
            |given: &str| (!given.is_empty()).then(|| self.owner_view(given));
        json!({
            "page": "/admin/uma", "title": "UMA 2.0",
            "enabled": self.enabled(),
            "specifications": ["UMA 2.0 Grant for OAuth 2.0 Authorization",
                               "Federated Authorization for UMA 2.0"],
            "endpoints": match self.enabled() {
                true => surface::metadata(self, asked.base),
                false => json!({}),
            },
            "resourceServers": self.resource_servers(),
            "filter": { "resourceServer": server, "owner": owner },
            "resources": paged(query, &resources, "resources", "resources",
                               |row| self.resource_row(row)),
            "tickets": paged(query, &tickets, "tickets", "tickets",
                             |row| self.ticket_row(row)),
            "rpts": paged(query, &rpts, "rpts", "RPTs",
                          |row| self.rpt_row(row)),
            "pending": paged(query, &pending, "pending", "requests",
                             |row| self.pending_row(row)),
            "owner": on_its_own(&owner),
            "whatIf": is_what_if.then(|| self.what_if(query)),
            "monitor": self.counted(),
            "actions": ACTIONS,
            "settings": asked.setup
                .map_or(Json::Null, |s| s.page_settings("/admin/uma")),
        })
    }

    // `monitorView()`.
    fn monitor_view(&self) -> Json {
        let tickets = self.stores.all(Listed::Tickets);
        let mut pending = self.stores.all(Listed::Pending);
        pending.retain(|row| row["state"] == "pending");
        let mut servers = self.resource_servers();
        for row in &mut servers {
            let id = js::member(row, "identifier");
            row["tickets"] = json!(count_of(&tickets, &id));
            row["pending"] = json!(count_of(&pending, &id));
        }
        json!({
            "pep": self.counted(), "resourceServers": servers,
            "totals": {
                "resources": self.stores.all(Listed::Resources).len(),
                "tickets": tickets.len(),
                "rpts": self.stores.all(Listed::Rpts).len(),
                "pending": pending.len(),
            },
        })
    }

    /// `personView()`: what a person owns, shares, holds and is asked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn person_view(&self, username: &str) -> Json {
        use sts_authn::ports::People as _;
        let who = username.trim();
        let subject = match who {
            "" => String::new(),
            who => self.shared.deps.people.subject_for_name(who),
        };
        if subject.is_empty() {
            return json!({ "user": who, "resources": [], "shares": [],
                           "held": [], "pending": [] });
        }
        let document = self.owner_document(&subject);
        let shares = document.map(|view| view["shares"].clone());
        let resources = self.stores.resources_of(&subject);
        let held = self.stores.rpts_by(By::Party(&subject));
        let pending = self.stores.pending_of(&subject);
        json!({
            "user": who,
            "resources": drawn(&resources, |row| self.resource_row(row)),
            // Logged where it was not readable.
            "shares": shares.unwrap_or_else(|_| json!([])),
            "held": drawn(&held, |row| self.rpt_row(row)),
            "pending": drawn(&pending, |row| self.pending_row(row)),
        })
    }

    fn acted(&self, by: &str, action: &str, target: &str, summary: String) {
        self.audit(json!({
            "action": action, "actor": by, "target": target,
            "protocol": PROTOCOL, "channel": "api", "summary": summary,
        }));
    }

    // Changes of one application's entry, all of them or none. Whether
    // anything was not so already.
    fn change(&self, id: &str, changes: &[Json]) -> Result<bool, Refusal> {
        let apps = &self.shared.registers.apps;
        let once = |_: &_| -> Result<bool, Marked> {
            let mut is_changed = false;
            for change in changes {
                let named = js::member(change, "attribute");
                let app = apps.get(id).unwrap_or_default();
                let held = js::list(app["fields"].get(&named));
                let is_held = held.contains(&js::member(change, "value"));
                if (change["mode"] == "add" && is_held)
                    || (change["mode"] == "remove" && !is_held)
                {
                    continue;
                }
                let made = apps.update_application(id, change);
                if made.answer["ok"] != true {
                    return Err(made);
                }
                is_changed = true;
            }
            Ok(is_changed)
        };
        let contended = || Marked {
            answer: json!({ "errors": ["The directory was being changed by \
                                        somebody else. Try again."] }),
            code: Some(codes::STS_REG_0005),
        };
        self.shared
            .door
            .act_in_turn(once, contended)
            .or_else(|made| {
                let mut said = js::list(made.answer.get("errors"));
                for name in ["error", "message"] {
                    said.extend(js::list(made.answer.get(name)));
                }
                let why = said.join(" ");
                let code = made.code.map(|code| code.to_string());
                tracing::info!(
                    "{}uma: an application was not changed ({}): {why}",
                    tag(codes::STS_UMA_0503),
                    code.unwrap_or_default()
                );
                refuse(
                    codes::STS_UMA_0503,
                    format!("The application could not be changed: {why}"),
                )
            })
    }

    fn delete_registered(&self, id: &str, by: &str) -> Done {
        let Some(row) = self.stores.resource(id) else {
            return refuse(
                codes::STS_UMA_0504,
                format!("There is no registered resource \"{id}\"."),
            );
        };
        let _mine =
            self.mine(&js::member(&row, "owner"))
                .map_err(|no| Refusal {
                    code: no.code,
                    why: no.why,
                })?;
        let via = "the resource deleted on the console";
        let revoked = self.revoke_for(id, None, via);
        self.stores.delete_resource(id);
        self.acted(
            by,
            "uma.resource.delete",
            id,
            format!(
                "A UMA resource deleted on the console; {revoked} RPT(s) \
                 revoked."
            ),
        );
        Ok(json!({ "ok": true, "resource": id, "revoked": revoked }))
    }

    fn revoke_held(&self, jti: &str, by: &str) -> Done {
        let Some(row) = self.stores.rpt(jti) else {
            return refuse(
                codes::STS_UMA_0505,
                format!("There is no live RPT \"{jti}\"."),
            );
        };
        let revoked = self.stores.revoke_rpts(&[row], "revoked on the console");
        let summary = "A UMA RPT revoked on the console.".to_string();
        self.acted(by, "uma.rpt.revoke", jti, summary);
        Ok(json!({ "ok": true, "rpt": jti, "revoked": revoked }))
    }

    // An application made a resource server, or no longer one.
    fn set_resource_server(&self, id: &str, is_on: bool, by: &str) -> Done {
        let mode = if is_on { "add" } else { "remove" };
        let change = |attribute: &str, value: &str| json!({ "mode": mode, "attribute": attribute, "value": value });
        let changed = self.change(
            id,
            &[
                change("appAllowedProtocol", "uma"),
                change("oauthDelegatedPermission", API_GRANT),
            ],
        )?;
        let mut revoked = 0;
        if !is_on {
            let mut rpts = self.stores.rpts_by(By::Server(id));
            let now = self.stores.now();
            rpts.retain(|row| match js::number(row.get("exp")) {
                until if until <= 0 => true,
                until => until > now,
            });
            let via = "the resource server disabled on the console";
            revoked = self.stores.revoke_rpts(&rpts, via);
        }
        let (action, summary) = match is_on {
            true => (
                "uma.resource-server.enable",
                "An application made a UMA resource server.".to_string(),
            ),
            false => (
                "uma.resource-server.disable",
                format!(
                    "An application is no longer a UMA resource server; \
                     {revoked} RPT(s) revoked."
                ),
            ),
        };
        self.acted(by, action, id, summary);
        Ok(json!({ "ok": true, "application": id, "changed": changed,
                   "revoked": revoked }))
    }

    fn set_owns(&self, id: &str, is_on: bool, by: &str) -> Done {
        let value = if is_on { "TRUE" } else { "" };
        let change = json!({ "mode": "set", "attribute": "umaOwnsResources",
                             "value": value });
        self.change(id, &[change])?;
        let did = if is_on { "set" } else { "cleared" };
        let summary = format!("umaOwnsResources {did} on the console.");
        self.acted(by, "uma.owns-resources.set", id, summary);
        Ok(json!({ "ok": true, "application": id, "ownsResources": is_on }))
    }

    fn on_document(&self, id: &str, asked: &Asked<'_>, by: &str) -> Done {
        if !self.owns_resources(id) {
            return refuse(
                codes::STS_UMA_0506,
                format!(
                    "The application \"{id}\" does not carry \
                     umaOwnsResources TRUE, so it has no document of its \
                     own. A person's is theirs, on /portal/shared."
                ),
            );
        }
        let said = |name: &str| js::member(asked.body, name);
        let (made, action): (Edited, _) = match asked.action {
            "owner-share" => {
                let given = share_of(asked.body);
                (self.share(id, &given), "uma.share.add")
            }
            "owner-unshare" => {
                (self.unshare(id, &said("share")), "uma.share.remove")
            }
            one => (
                self.answer_pending(
                    id,
                    &said("pending"),
                    one == "owner-approve",
                ),
                "uma.approval.answer",
            ),
        };
        let mut out = made.map_err(|no| Refusal {
            code: no.code,
            why: no.why,
        })?;
        let summary = format!(
            "An application's UMA document changed on the console ({}).",
            asked.action
        );
        self.acted(by, action, id, summary);
        out["owner"] = json!(id);
        Ok(out)
    }

    // `act()`.
    fn act(&self, asked: &Asked<'_>) -> Done {
        let by = asked.caller.map_or("", |c| c.name.as_str());
        let said = |name: &str| js::member(asked.body, name);
        if !ACTIONS.contains(&asked.action) {
            let shown: String = asked.action.chars().take(60).collect();
            return refuse(
                codes::STS_UMA_0501,
                format!(
                    "Unknown action \"{shown}\". The {} are: {}.",
                    ACTIONS.len(),
                    ACTIONS.join(", ")
                ),
            );
        }
        match asked.action {
            "delete-resource" => {
                return self.delete_registered(&said("resource"), by);
            }
            "revoke-rpt" => return self.revoke_held(&said("rpt"), by),
            _ => {}
        }
        let named = match said("application") {
            one if one.is_empty() => said("owner"),
            one => one,
        };
        let named = named.trim();
        let app = match named {
            "" => None,
            named => self.shared.registers.apps.get(named),
        };
        let Some(app) = app else {
            return refuse(
                codes::STS_UMA_0502,
                format!("There is no application \"{named}\" in this realm."),
            );
        };
        let id = match js::member(&app, "identifier") {
            id if id.is_empty() => named.to_string(),
            id => id,
        };
        match asked.action {
            "enable-resource-server" => self.set_resource_server(&id, true, by),
            "disable-resource-server" => {
                self.set_resource_server(&id, false, by)
            }
            "set-owns-resources" => {
                let is_on = said("value").eq_ignore_ascii_case("true");
                self.set_owns(&id, is_on, by)
            }
            _ => self.on_document(&id, asked, by),
        }
    }

    /// The console's operations, by their ids.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn answer(&self, asked: &Asked<'_>) -> Option<Answered> {
        Some(match (asked.operation_id, asked.action) {
            ("getUma", _) => ok(self.page(asked)),
            ("getUmaMonitor", _) => ok(self.monitor_view()),
            (_, action) if asked.family == "uma" && !action.is_empty() => {
                self.act(asked).map_or_else(
                    |no| Answered {
                        status: 400,
                        body: json!({ "ok": false, "errors": [no.why] }),
                        code: Some(no.code),
                    },
                    ok,
                )
            }
            _ => return None,
        })
    }
}

/// A share as a form of either page sends one, under the names
/// `Share::read` takes.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn share_of(body: &Json) -> Json {
    let mut out: Map<String, Json> =
        body.as_object().cloned().unwrap_or_default();
    let scopes = out.remove("scope").unwrap_or_default();
    out.insert("scopes".to_string(), scopes);
    Json::Object(out)
}

fn kind_of(row: &Json) -> String {
    match js::member(row, "ownerKind") {
        kind if kind.is_empty() => "user".to_string(),
        kind => kind,
    }
}

fn count_of(rows: &[Json], server: &str) -> usize {
    let of = |row: &&Json| js::member(row, "resourceServer") == server;
    rows.iter().filter(of).count()
}

fn drawn(rows: &[Json], shape: impl Fn(&Json) -> Json) -> Vec<Json> {
    rows.iter().map(shape).collect()
}

fn paged(
    query: &Query,
    rows: &[Json],
    name: &str,
    noun: &str,
    shape: impl Fn(&Json) -> Json,
) -> Json {
    let options = Options {
        name,
        noun,
        ..Options::default()
    };
    let paging = Paging::of(query, rows.len(), options);
    json!({ "total": rows.len(), "rows": drawn(&paging.slice(rows), shape),
            "paging": paging.to_json() })
}
