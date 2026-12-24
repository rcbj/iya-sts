// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `/admin-api/applications` operations (`mgmt-api/admin_api.ts`'s
//! rows for the application registry) over `sts-registers`' application
//! register:
//!
//! * `GET /admin-api/applications` — `getApplications`, the list
//!   (`adminViews.applicationsJson(req)` without `?application=`), and the
//!   drill-down (`?application=`) IN PART: the entry, masked, and its two
//!   paged lists. The sections that read a dozen other registers — the
//!   roles, the claims preview, the delegated permissions, the signals, the
//!   enrolment, the audit log's attempts — are absent rather than empty;
//!   `credentials` is the runtime's
//!   (`ApplicationRegistry::application_detail_json()`).
//! * `POST /admin-api/applications/{action}` — the register's own acts
//!   (`adminActions.applicationsAction()`): `create`, `set`, `add`,
//!   `remove`, `update-fields`, `confirm-address`, `discard-address`,
//!   `add-owner`, `remove-owner`, the four secret acts and `forget`. An
//!   unknown action is refused in the register's words (STS-ADMIN-0500); an
//!   act of another family is not routed here.
//!
//! The answer is 200 for `ok`, 400 otherwise, marked with the register's
//! code or STS-API-0050, as the route's handler marks it.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use crate::gate::Caller;
use crate::request::Query;
use crate::setup::{Answered, Setup};

/// `listField(req, body, name)` for a JSON body: an array as strings, one
/// value as one, nothing for null or ''.
fn list_field(body: &Json, name: &str) -> Vec<String> {
    match body.get(name) {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::String(s)) if s.is_empty() => Vec::new(),
        Some(Json::Array(l)) => l.iter().map(js_string).collect(),
        Some(v) => vec![js_string(v)],
    }
}

fn js_string(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Null => "null".into(),
        other => other.to_string(),
    }
}

/// `familiesOfChoices(values)`: a combined choice (`vc`) stands for the
/// families it names.
fn families_of_choices(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let id = value.trim().to_lowercase();
        let ids: Vec<String> = if id == "vc" {
            vec!["oid4vci".into(), "oid4vp".into()]
        } else {
            vec![id]
        };
        for one in ids {
            if !one.is_empty() && !out.contains(&one) {
                out.push(one);
            }
        }
    }
    out
}

/// `applications.PAGE_TAB_ATTRIBUTES`: what a tab of its own edits.
const PAGE_TAB_ATTRIBUTES: [&str; 2] = ["appCorsOrigin", "appRequiredRole"];

/// The page's Configuration tab (`applicationPageData()`'s `config`): every
/// field but the credentials and those another tab edits, with the entry's
/// values. What the application was seen doing, and the scopes its grants
/// declare, are not read here.
fn configuration(setup: &Setup<'_>, row: &Json) -> Json {
    let form = &crate::tables::tables().new_application_form;
    let mut fields = form["fields"].as_array().cloned().unwrap_or_default();
    fields.retain(|one| {
        let own = one["attribute"].as_str().unwrap_or("");
        one["sensitive"] != json!(true) && !PAGE_TAB_ATTRIBUTES.contains(&own)
    });
    let mut values = Map::new();
    for one in &mut fields {
        if one.get("described").is_some() {
            let key = one["overrides"].as_str().unwrap_or("").to_string();
            one["described"] = setup.described(&key);
        }
        let name = one["attribute"].as_str().unwrap_or("");
        let held = match &row["fields"][name] {
            Json::Null => Vec::new(),
            Json::Array(all) => all.iter().map(js_string).collect(),
            one => vec![js_string(one)],
        };
        values.insert(name.to_string(), json!(held));
    }
    json!({
        "fields": fields, "values": values, "groups": form["fieldGroups"],
        "familyChoices": form["familyChoices"],
        "protocols": form["protocols"],
        "longTextAttributes": form["longTextAttributes"],
        "fieldSearches": {
            "appAllowedToDelegateTo": "applications",
            "appAllowedToActOnBehalfOf": "applications",
            "appDelegationSubjectGroup": "groups",
            "appMayAct": "parties",
        },
    })
}

// The realms `krb5S4uSelfRealm` may name are the field's choices, with
// whatever it holds now: a value whose trust was removed is still drawn and
// can be taken out.
fn offer_realms(config: &mut Json, across: &Json) {
    const FIELD: &str = "krb5S4uSelfRealm";
    let mut offered: Vec<Json> = Vec::new();
    let held = [&across["choices"][FIELD], &config["values"][FIELD]];
    for one in held.into_iter().filter_map(Json::as_array).flatten() {
        if !offered.contains(one) {
            offered.push(one.clone());
        }
    }
    if across.is_null() || offered.is_empty() {
        return;
    }
    for one in config["fields"].as_array_mut().into_iter().flatten() {
        if one["attribute"] == FIELD {
            one["choices"] = json!(offered);
        }
    }
}

/// `GET /admin-api/applications`: the list, or one application's
/// drill-down with `?application=` (`applicationsJson(req)`), in part.
#[tracing::instrument(level = "debug", skip(setup, query))]
pub fn list(setup: &Setup<'_>, query: &Query, base: &str) -> Option<Answered> {
    let registry = setup.ports.applications()?;
    let one = query.get("application").map(js_string).unwrap_or_default();
    let q: Map<String, Json> =
        query.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let body = if one.trim().is_empty() {
        registry.applications_list_json(
            &q,
            setup.page_settings("/admin/applications"),
        )
    } else {
        // `String(req.query.application || '').trim()`.
        let one = one.trim();
        let mut body = registry.application_detail_json(&q, one, base);
        if let Some(row) = registry.get(one) {
            if let Some(held) = setup.ports.application_credentials(&row) {
                body["credentials"] = held;
            }
            if let Some(roles) = setup.ports.application_roles(&row) {
                body["applicationRoles"] = roles.clone();
                body["page"]["roles"] = roles;
            }
            let points = setup.ports.application_points(&row);
            for (name, value) in
                points.iter().filter_map(Json::as_object).flatten()
            {
                body["page"][name] = value.clone();
            }
            let mut config = configuration(setup, &row);
            offer_realms(&mut config, &body["page"]["krb5Across"]);
            body["page"]["config"] = config;
            body["page"]["fga"] = json!(setup.ports.application_fga(one));
            if let Some(held) = setup.ports.application_passkey_policies(&row) {
                body["page"]["passkeyPolicies"] = held;
            }
            if let Some(held) =
                setup.ports.application_software_statements(&row)
            {
                body["softwareStatements"] = held;
            }
        }
        body
    };
    Some(Answered {
        status: 200,
        body,
        code: None,
    })
}

/// `POST /admin-api/applications/{action}`: None when there is no register.
#[tracing::instrument(level = "debug", skip(setup, body, caller))]
pub fn action(
    setup: &Setup<'_>,
    action: &str,
    body: &Json,
    caller: Option<&Caller>,
) -> Option<Answered> {
    let registry = setup.ports.applications()?;
    let mut asked = body.as_object().cloned().unwrap_or_default();
    asked.insert("action".into(), Json::from(action));
    let asked = Json::Object(asked);
    let mut names = list_field(&asked, "protocol");
    names.extend(list_field(&asked, "protocols"));
    let protocols = families_of_choices(&names);
    let actor = caller.map(|c| c.name.clone()).unwrap_or_default();
    let ports = setup.ports.application_ports();
    let result = registry.applications_action(
        &asked,
        Some(protocols),
        &actor,
        ports.as_ref(),
    );
    registry.flush_credential_writes();
    let ok = result.is_ok();
    Some(Answered {
        status: if ok { 200 } else { 400 },
        code: if ok {
            None
        } else {
            Some(result.code.unwrap_or(codes::STS_API_0050))
        },
        body: result.answer,
    })
}
