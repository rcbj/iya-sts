// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR AND A PERSON SEE AND DO (`gnap/gnap_console.ts`):
//! the two console pages and their acts, a person's own grants, and the
//! access types an application declares (`admin-core/admin_actions.ts`).
//!
//! An act here runs while the request holds the registers' lock, on their
//! copy, which the request writes back when it has answered. So nothing here
//! asks for that lock, waits, or calls another party.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_gnap::application::{KIND_CLIENT, KIND_RS};
use sts_gnap::grants::{By, Ending, Grants};
use sts_gnap::js;
use sts_gnap::revocation::is_live;
use sts_gnap::store::Grant;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::checks::oauth::authorization_details_attribute_problem;
use sts_registers::applications::ApplicationRegistry;

use super::catalogue::{definition_in, DECLARED};
use super::service::World;
use super::tokens::{self, Mint};

type Held<'a, 'w> = Grants<'a, World, Mint<'w>>;

const STATES: [&str; 4] = ["processing", "pending", "approved", "finalized"];
const ACTIONS: [&str; 2] = ["revoke-grant", "delete-resource-set"];

fn ok(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

fn refused(code: ErrorCode, why: String) -> Answered {
    Answered {
        status: 400,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

fn text(body: &Json, name: &str) -> String {
    js::or_empty(body.get(name)).trim().to_string()
}

fn or_null(value: Option<&Json>) -> Json {
    value.filter(|v| js::truthy(v)).cloned().unwrap_or_default()
}

fn count(value: &Json) -> usize {
    value.as_array().map_or(0, Vec::len)
}

fn page_of(query: &Query, total: usize, name: &str, noun: &str) -> Paging {
    let options = Options {
        name,
        noun,
        ..Options::default()
    };
    Paging::of(query, total, options)
}

// `grantRow()`.
fn grant_row(grant: &Grant) -> Json {
    let decision = &grant["decision"];
    let decided = if !js::truthy(decision) {
        Json::Null
    } else if js::truthy(&decision["approved"]) {
        json!("approved")
    } else {
        match js::or_empty(decision.get("error")).as_str() {
            "" => json!("denied"),
            error => json!(error),
        }
    };
    let held = &grant["interaction"];
    let interaction = js::truthy(held).then(|| {
        let modes = held["modes"].as_object().into_iter().flatten();
        json!({
            "modes": modes.map(|(name, _)| name).collect::<Vec<_>>(),
            "finish": held["finish"]["method"],
            "started": or_null(held.get("started")),
            "expiresAt": or_null(held.get("expiresAt")),
        })
    });
    let history = grant["history"].as_array().cloned().unwrap_or_default();
    let last = history.len().saturating_sub(10);
    json!({
        "id": grant.id(), "state": grant.state(),
        "authorizationServer": grant["as"],
        "grantEndpoint": grant["grantEndpoint"],
        "client": grant["client"]["identifier"],
        "proof": grant["client"]["proof"],
        "resourceOwner": grant["ro"]["username"],
        "decision": decided, "interaction": interaction,
        "tokens": count(&grant["tokens"]),
        "derivedFrom": or_null(grant.get("derivedFrom")),
        "createdAt": grant["createdAt"], "updatedAt": grant["updatedAt"],
        "finalization": or_null(grant.get("finalization")),
        "grantExpiresAt": or_null(grant.get("grantExpiresAt")),
        "history": history[last..],
    })
}

// `tokenRowsOf()`: never a token's value.
fn token_rows(grants: &Held<'_, '_>, grant: &Grant, now: i64) -> Vec<Json> {
    let all = grant["tokens"].as_array().into_iter().flatten();
    all.filter_map(|jti| grants.store().token(jti.as_str()?))
        .map(|record| {
            let revoked = js::truthy(&record["revoked"]);
            let over = record["exp"].as_i64().is_some_and(|e| e < now);
            let state = match (revoked, js::truthy(&record["rotatedTo"])) {
                (true, true) => "rotated",
                (true, false) => "revoked",
                _ if over => "expired",
                _ => "live",
            };
            let flags = record["flags"].as_array().into_iter().flatten();
            json!({
                "jti": record["jti"], "label": or_null(record.get("label")),
                "format": record["format"],
                "issuedAt": or_null(record.get("iat")),
                "expiresAt": or_null(record.get("exp")), "state": state,
                "bearer": flags.into_iter().any(|one| one == "bearer"),
                "access": record["access"].as_array().cloned()
                    .unwrap_or_default(),
                "revokedWhy": if revoked {
                    or_null(record.get("revokedWhy"))
                } else {
                    Json::Null
                },
            })
        })
        .collect()
}

// `personGrantRow()`.
fn person_row(world: &World, grants: &Held<'_, '_>, grant: &Grant) -> Json {
    let client = grant.client();
    let named = world
        .application_named(client)
        .map(|app| app.name)
        .filter(|name| !name.is_empty() && name != client)
        .unwrap_or_else(|| client.to_string());
    let approved = &grant["approvedAccess"];
    let holds = count(approved) > 0;
    let rights = if holds {
        approved.clone()
    } else {
        let asked = grant.asked().iter();
        let all = asked.filter_map(|one| one["access"].as_array()).flatten();
        all.cloned().collect()
    };
    let amr = grant["ro"]["amr"].as_array().into_iter().flatten();
    let by = match js::or_empty(grant.get("subjectReleasedBy")) {
        by if !by.is_empty() => by,
        _ if amr.into_iter().any(|a| a == "assertion") => "delegation".into(),
        _ => "interaction".into(),
    };
    let or_none = |text: &str| (!text.is_empty()).then(|| json!(text));
    json!({
        "id": grant.id(), "state": grant.state(),
        "finalization": or_null(grant.get("finalization")),
        "client": or_none(client), "clientName": or_none(&named),
        "authorizationServer": or_null(grant.get("as")),
        "createdAt": or_null(grant.get("createdAt")),
        "updatedAt": or_null(grant.get("updatedAt")),
        "grantExpiresAt": or_null(grant.get("grantExpiresAt")),
        "approvedBy": by, "rights": rights,
        "rightsAre": if holds { "approved" } else { "requested" },
        "subjectReleasedAt": or_null(grant.get("subjectReleasedAt")),
        "derivedFrom": or_null(grant.get("derivedFrom")),
        "tokens": token_rows(grants, grant, world.seconds()),
        "revocable": is_live(grant),
    })
}

fn is_of(grant: &Grant, who: &str) -> bool {
    !who.is_empty() && grant.owner().to_lowercase() == who
}

/// `personGrantsView()`: the grants a person is the resource owner of.
#[tracing::instrument(level = "debug", skip_all)]
pub fn person_view(
    world: &World,
    grants: &Held<'_, '_>,
    username: &str,
    query: &Query,
) -> Json {
    let who = username.trim().to_lowercase();
    let mut mine = grants.store().grants();
    mine.retain(|grant| is_of(grant, &who));
    let paging = page_of(query, mine.len(), "gnapGrants", "grants");
    let rows: Vec<Json> = paging
        .slice(&mine)
        .iter()
        .map(|grant| person_row(world, grants, grant))
        .collect();
    json!({
        "user": who, "total": mine.len(), "rows": rows,
        "paging": paging.to_json(),
        "cells": { "multiCell": false, "cell": "", "complete": true,
                   "note": "" },
    })
}

/// `revokeOwnGrant()`: the grant ended, or `None` where there is none of
/// theirs with anything left to revoke.
#[tracing::instrument(level = "debug", skip_all)]
pub fn revoke_own(
    world: &World,
    grants: &Held<'_, '_>,
    username: &str,
    id: &str,
) -> Option<Json> {
    let who = username.trim().to_lowercase();
    let mut grant = grants.store().grant(id)?;
    let how = Ending {
        by: By::Person,
        actor: Some(who.clone()),
        via: "portal".to_string(),
        why: None,
        entity: None,
        action: None,
    };
    if !is_of(&grant, &who) || !grants.end(&mut grant, &how) {
        return None;
    }
    Some(person_row(world, grants, &grant))
}

/// The console's operations, by their ids.
#[tracing::instrument(level = "debug", skip_all)]
pub fn answer(
    world: &World,
    grants: &Held<'_, '_>,
    asked: &Asked<'_>,
) -> Option<Answered> {
    Some(match (asked.operation_id, asked.action) {
        ("getGnap", _) => ok(view(world, grants, asked)),
        ("getGnapMonitor", _) => ok(monitor(world, grants, asked.query)),
        ("setApplicationAccessType", _) => {
            set_type(world, asked).map_or_else(|refusal| refusal, ok)
        }
        ("removeApplicationAccessType", _) => {
            remove_type(world, asked).map_or_else(|refusal| refusal, ok)
        }
        (_, "revoke-grant") => revoke(grants, asked.body),
        (_, "delete-resource-set") => delete_set(world, grants, asked.body),
        (_, action) if asked.family == "gnap" && !action.is_empty() => refused(
            codes::STS_GNAP_0662,
            format!(
                "Unknown action \"{action}\". The two are: {}.",
                ACTIONS.join(", ")
            ),
        ),
        _ => return None,
    })
}

// `gnapView()`.
fn view(world: &World, grants: &Held<'_, '_>, asked: &Asked<'_>) -> Json {
    let query = asked.query;
    let wanted = js::or_empty(query.get("state"));
    let wanted = STATES.contains(&wanted.as_str()).then_some(wanted);
    let mut held = grants.store().grants();
    held.retain(|g| wanted.as_deref().is_none_or(|w| g.state() == w));
    let held_page = page_of(query, held.len(), "grants", "grants");
    let sets = grants.store().resources();
    let sets_page = page_of(query, sets.len(), "resources", "resource sets");
    let held_servers = &world.parts.shared.deps.oauth.servers.profiles;
    let mut servers: Vec<Json> = held_servers
        .entries()
        .into_iter()
        .map(|(_, profile)| profile)
        .filter(|profile| !js::truthy(&profile["deleted"]))
        .collect();
    servers.sort_by_key(|profile| js::or_empty(profile.get("id")));
    let servers_page =
        page_of(query, servers.len(), "servers", "authorization servers");
    let profiles: Vec<Json> = servers_page
        .slice(&servers)
        .iter()
        .map(|one| {
            let id = js::or_empty(one.get("id"));
            json!({ "id": id, "label": js::or_empty(one.get("label")),
                    "capabilities": grants.capabilities(&id) })
        })
        .collect();
    let material = tokens::material(world, asked.base).unwrap_or_else(|e| {
        tracing::debug!("gnap: verification material is not available: {e}");
        json!({})
    });
    let at = |path: &str| format!("{}{path}", asked.base);
    let set_rows: Vec<Json> = sets_page
        .slice(&sets)
        .iter()
        .map(|row| {
            json!({
                "reference": row["reference"],
                "resourceServer": row["rsIdentifier"],
                "access": row["access"],
                "tokenFormats": or_null(row.get("tokenFormats")),
                "introspectionRequired":
                    js::truthy(&row["introspectionRequired"]),
                "createdAt": row["createdAt"],
            })
        })
        .collect();
    let grant_rows: Vec<Json> =
        held_page.slice(&held).iter().map(grant_row).collect();
    json!({
        "page": "/admin/gnap", "title": "GNAP",
        "enabled": world.on("gnap.enabled"),
        "specifications": ["RFC 9635", "RFC 9767", "RFC 9421", "RFC 9530",
                           "RFC 9493"],
        "endpoints": {
            "grant": at("/gnap"),
            "discovery": format!("OPTIONS {}", at("/gnap")),
            "rsDiscovery": at("/.well-known/gnap-as-rs"),
            "continuation": at("/gnap/continue/{grant}"),
            "tokenManagement": at("/gnap/token/{handle}"),
            "introspection": at("/gnap/introspect"),
            "resourceRegistration": at("/gnap/resource"),
            "userCode": at("/gnap/code"),
            "keys": at("/gnap/keys"),
            "zcapController": at("/gnap/zcap/controller"),
            "accessTokenStatusList": at("/status-lists/access-tokens"),
            "biscuitRevocations": at("/gnap/biscuit/revocations"),
        },
        "capabilities": grants.capabilities(""),
        "authorizationServers": profiles,
        "authorizationServersPaging": servers_page.to_json(),
        "tokenFormats": sts_gnap::tokens::FORMATS,
        "verificationMaterial": material,
        "grants": { "state": wanted, "states": STATES,
                    "paging": held_page.to_json(), "rows": grant_rows },
        "resourceSets": { "paging": sets_page.to_json(), "rows": set_rows },
        "actions": ACTIONS,
        "settings": asked.setup
            .map_or(Json::Null, |s| s.page_settings("/admin/gnap")),
    })
}

// `gnapMonitorView()`: the grants and the live tokens are walked once, and
// each row reads what is its client's.
fn monitor(world: &World, grants: &Held<'_, '_>, query: &Query) -> Json {
    let snapshot = world.counted();
    let empty = Map::new();
    let counted = snapshot["rows"].as_object().unwrap_or(&empty);
    let mut apps: BTreeMap<String, Json> = BTreeMap::new();
    let registered = world.parts.shared.registers.apps.list();
    let speaks: Vec<String> = grants
        .applications()
        .into_iter()
        .map(|app| app.identifier)
        .collect();
    for row in registered {
        let id = js::or_empty(row.get("identifier"));
        if speaks.contains(&id) || counted.contains_key(&id) {
            apps.insert(id, row);
        }
    }
    for id in counted.keys() {
        apps.entry(id.clone())
            .or_insert_with(|| json!({ "kinds": [] }));
    }
    let mut states: HashMap<String, [usize; 4]> = HashMap::new();
    let mut live: HashMap<String, usize> = HashMap::new();
    for grant in grants.store().grants() {
        let of = states.entry(grant.client().to_string()).or_default();
        of[0] += 1;
        match grant.state() {
            "pending" => of[1] += 1,
            "approved" => of[2] += 1,
            "finalized" => of[3] += 1,
            _ => {}
        }
        // A token's instance is its grant's client.
        *live.entry(grant.client().to_string()).or_default() +=
            grants.live_tokens_of(&grant).len();
    }
    let rows: Vec<Json> = apps
        .iter()
        .map(|(id, app)| {
            let counters = counted.get(id).unwrap_or(&snapshot["blank"]);
            let kinds = app["kinds"].as_array().cloned().unwrap_or_default();
            let is = |kind: &str| kinds.iter().any(|one| one == kind);
            let uris = match &app["fields"]["gnapFinishUri"] {
                Json::Array(all) => all.clone(),
                Json::Null => Vec::new(),
                one => vec![one.clone()],
            };
            let held = states.get(id).copied().unwrap_or_default();
            json!({
                "identifier": id, "name": or_null(app.get("name")),
                "kinds": kinds,
                "role": match (is(KIND_RS), is(KIND_CLIENT)) {
                    (true, true) => "client and resource server",
                    (true, false) => "resource server",
                    _ => "client",
                },
                "registered": js::truthy(&app["registered"]),
                "webApplication": !uris.is_empty(), "finishUris": uris,
                "grantsHeld": { "total": held[0], "pending": held[1],
                                "approved": held[2], "finalized": held[3] },
                "activeTokens": live.get(id).copied().unwrap_or(0),
                "counters": counters, "lastAt": counters["lastAt"],
                "lastEvent": counters["lastEvent"],
            })
        })
        .collect();
    let sum = |of: &dyn Fn(&Json) -> i64| rows.iter().map(of).sum::<i64>();
    let names = snapshot["events"].as_array().into_iter().flatten();
    let totals: Map<String, Json> = names
        .map(|event| {
            let name = js::or_empty(event.get("counter"));
            let all = sum(&|r| r["counters"][&name].as_i64().unwrap_or(0));
            (name, json!(all))
        })
        .collect();
    let formats: Map<String, Json> = sts_gnap::tokens::FORMATS
        .iter()
        .map(|format| {
            let all = sum(&|r| {
                r["counters"]["formats"][format].as_i64().unwrap_or(0)
            });
            (format.to_string(), json!(all))
        })
        .collect();
    let paging = page_of(query, rows.len(), "", "applications");
    json!({
        "page": "/admin/gnap/monitor", "title": "GNAP grants",
        "since": snapshot["startedAt"], "events": snapshot["events"],
        "totals": totals, "tokensByFormat": formats,
        "applications": rows.len(), "paging": paging.to_json(),
        "rows": paging.slice(&rows),
    })
}

fn revoke(grants: &Held<'_, '_>, body: &Json) -> Answered {
    let id = text(body, "grant");
    let Some(mut grant) = grants.store().grant(&id) else {
        return refused(
            codes::STS_GNAP_0660,
            format!(
                "There is no grant \"{id}\" in this realm. Name one from \
                 the list on /admin/gnap."
            ),
        );
    };
    let named = text(body, "user").to_lowercase();
    if !named.is_empty() && !is_of(&grant, &named) {
        return refused(
            codes::STS_GNAP_0792,
            format!(
                "The grant \"{id}\" is not one \"{named}\" approved, so \
                 nothing was revoked. Name one from their GNAP grants."
            ),
        );
    }
    let how = Ending {
        by: By::Administrator,
        actor: Some("administrator".to_string()),
        via: "api".to_string(),
        why: None,
        entity: None,
        action: None,
    };
    let message = if grants.end(&mut grant, &how) {
        format!(
            "Grant {} is finalized and its {} token(s) are revoked.",
            grant.id(),
            count(&grant["tokens"])
        )
    } else {
        "The grant was already finalized; nothing changed.".to_string()
    };
    ok(json!({ "ok": true, "grant": grant_row(&grant), "message": message }))
}

fn delete_set(world: &World, grants: &Held<'_, '_>, body: &Json) -> Answered {
    let reference = text(body, "reference");
    let Some(row) = grants.store().resource(&reference) else {
        return refused(
            codes::STS_GNAP_0661,
            format!(
                "There is no registered resource set \"{reference}\" in this \
                 realm."
            ),
        );
    };
    let stores = &world.parts.stores;
    stores.remove(sts_gnap::store::Table::Resources, &reference);
    world.parts.shared.deps.audit.audit(&json!({
        "action": "gnap.rs.register", "category": "protocol",
        "protocol": "GNAP", "channel": "http", "outcome": "success",
        "actor": "", "target": row["rsIdentifier"],
        "summary": "An administrator deleted a GNAP resource set",
        "detail": { "reference": reference, "via": "api" },
    }));
    ok(json!({
        "ok": true, "reference": reference,
        "message": format!(
            "The resource set {reference} is deleted; the reference no \
             longer resolves in a grant request."
        ),
    }))
}

// ---------------------------------------------------------------------------
// THE ACCESS TYPES AN APPLICATION DECLARES
// ---------------------------------------------------------------------------

// `accessTypeDefinitionFrom()`.
fn definition_from(body: &Json) -> Json {
    let given = |name: &str| {
        let value = body.get(name)?;
        (!value.is_null() && *value != json!("")).then_some(value)
    };
    // Text that is not JSON is handed on as text, which the grammar refuses.
    let read = |name: &str| match given(name)? {
        Json::String(text) => {
            Some(serde_json::from_str(text).unwrap_or(json!(text)))
        }
        value => Some(value.clone()),
    };
    let mut out = json!({ "type": text(body, "type") });
    let mut keep = |name: &str, value: Json| out[name] = value;
    if !text(body, "description").is_empty() {
        keep("description", json!(text(body, "description")));
    }
    for (name, member) in [
        ("locations", "locations"),
        ("actions", "actions"),
        ("datatypes", "datatypes"),
        ("privileges", "privileges"),
        ("requiredMembers", "required"),
        ("consentActions", "consentActions"),
        ("derivableFrom", "derivableFrom"),
        ("introspectionClaims", "introspectionClaims"),
        ("notForPolicy", "notForPolicy"),
    ] {
        let Some(value) = given(name) else { continue };
        let all: Vec<String> = match value {
            Json::Array(all) => all.iter().map(js::string).collect(),
            one => js::string(one).lines().map(String::from).collect(),
        };
        let all: Vec<&str> = all
            .iter()
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .collect();
        if !all.is_empty() {
            keep(member, json!(all));
        }
    }
    if !text(body, "interaction").is_empty() {
        keep("interaction", json!(text(body, "interaction")));
    }
    let bearer = match body.get("bearer") {
        Some(Json::Bool(on)) => on.to_string(),
        _ => text(body, "bearer"),
    };
    match bearer.as_str() {
        "" => {}
        "true" => keep("bearer", json!(true)),
        "false" => keep("bearer", json!(false)),
        other => keep("bearer", json!(other)),
    }
    let lifetime = text(body, "maxLifetimeS");
    if !lifetime.is_empty() {
        let read = lifetime.parse::<f64>().ok().filter(|n| n.is_finite());
        keep(
            "maxLifetimeS",
            match read {
                Some(n) if n.fract() == 0.0 => json!(n as i64),
                Some(n) => json!(n),
                None => json!(lifetime),
            },
        );
    }
    if !text(body, "acr").is_empty() {
        keep("acr", json!(text(body, "acr")));
    }
    for name in ["schema", "limits", "xacml"] {
        if let Some(value) = read(name) {
            keep(name, value);
        }
    }
    out
}

/// An application's declarations of one type, as its entry holds them, and
/// the register that is changed: the request's own copy, which it writes
/// back.
struct Declared<'a> {
    register: Arc<ApplicationRegistry>,
    world: &'a World,
    identifier: String,
    kind: String,
    mine: Vec<String>,
}

impl Declared<'_> {
    // One value put on the entry or taken off it, or what refused it.
    fn change(&self, how: &str, value: &str) -> Result<(), Answered> {
        let done = self.register.update_application(
            &self.identifier,
            &json!({ "mode": how, "attribute": DECLARED, "value": value }),
        );
        self.world.forget_applications();
        if done.answer["ok"] == true {
            return Ok(());
        }
        let fallback = if how == "add" {
            codes::STS_REG_0294
        } else {
            codes::STS_REG_0295
        };
        Err(Answered {
            status: 400,
            body: done.answer,
            code: Some(done.code.unwrap_or(fallback)),
        })
    }
}

fn declared<'a>(
    world: &'a World,
    asked: &Asked<'_>,
) -> Result<Declared<'a>, Answered> {
    let identifier = text(asked.body, "application");
    let kind = text(asked.body, "type");
    if identifier.is_empty() {
        return Err(refused(
            codes::STS_ADMIN_0529,
            "Which application? Send `application` with the identifier \
             exactly as this registry holds it — the client_id, wtrealm, \
             AppliesTo, entityID or service principal name."
                .to_string(),
        ));
    }
    let register = asked.setup.and_then(|s| s.ports.applications());
    let register = register.ok_or_else(|| {
        refused(
            codes::STS_REG_0294,
            "The application register is not available.".to_string(),
        )
    })?;
    let row = register.get(&identifier).ok_or_else(|| {
        refused(
            codes::STS_REG_0294,
            format!("There is no application called \"{identifier}\"."),
        )
    })?;
    let mut mine = world.read_application(&row).values(DECLARED);
    mine.retain(|value| {
        definition_in(value).is_some_and(|held| held["type"] == kind.as_str())
    });
    Ok(Declared {
        register,
        world,
        identifier,
        kind,
        mine,
    })
}

fn set_type(world: &World, asked: &Asked<'_>) -> Result<Json, Answered> {
    let of = declared(world, asked)?;
    let definition = definition_from(asked.body);
    let value = definition.to_string();
    let problem =
        authorization_details_attribute_problem(&of.register, DECLARED, &value);
    if let Some(problem) = problem {
        // The register's sentence is about the attribute; this one is about
        // the type.
        let said = problem.message.trim_end_matches('.');
        let said = said.strip_prefix(DECLARED).unwrap_or(said);
        let said = said.trim_start_matches(": ");
        return Err(refused(
            codes::STS_REG_0294,
            format!("The access type was not saved: {said}."),
        ));
    }
    for old in &of.mine {
        of.change("remove", old)?;
    }
    if let Err(refusal) = of.change("add", &value) {
        // What was there is put back: a refused replacement does not leave
        // the type undeclared.
        for old in &of.mine {
            of.change("add", old)?;
        }
        return Err(refusal);
    }
    let done = if of.mine.is_empty() {
        "declared"
    } else {
        "replaced"
    };
    Ok(json!({
        "ok": true, "application": of.identifier, "type": of.kind,
        "definition": definition,
        "message": format!(
            "The access type \"{}\" is {done} on \"{}\": RFC 9396 \
             authorization_details and GNAP access rights of it are read \
             against this definition from the next request.",
            of.kind, of.identifier
        ),
    }))
}

fn remove_type(world: &World, asked: &Asked<'_>) -> Result<Json, Answered> {
    let of = declared(world, asked)?;
    if of.mine.is_empty() {
        return Err(refused(
            codes::STS_REG_0295,
            format!(
                "The application \"{}\" declares no access type \"{}\".",
                of.identifier,
                js::slice(&of.kind, 120)
            ),
        ));
    }
    for old in &of.mine {
        of.change("remove", old)?;
    }
    Ok(json!({
        "ok": true, "application": of.identifier, "type": of.kind,
        "message": format!(
            "The access type \"{}\" was taken off \"{}\". A right of it is \
             now refused by RFC 9396 in every mode and by GNAP in product \
             mode.",
            of.kind, of.identifier
        ),
    }))
}
