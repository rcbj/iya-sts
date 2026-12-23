// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE POLICY PAGES SHOW (`overviewJson()`, `policiesJson()`,
//! `editorJson()` and `decideJson()` of `xacml/xacml_admin.ts`). Nothing
//! here changes anything, and the decision tester neither audits nor counts.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_pdp::access;
use sts_pdp::builtin::BuiltIn;
use sts_pdp::engine::Engine;
use sts_pdp::js;
use sts_pdp::pattern_safety;
use sts_pdp::ports::Asked;
use sts_pdp::role_pep;
use sts_pdp::root::{enforce, Bias};
use sts_pdp::store::{PolicyRow, Snapshot};
use sts_xacml::builder::AuthorizationRequest;
use sts_xacml::model::{attribute, category, types};
use sts_xacml::request::Response;
use sts_xacml::validate;

use crate::admin::{holder_of, Applications};
use crate::{alfa, editor, surface, templates, tree};

/// The most rows one page of the list holds.
const MOST_A_PAGE: f64 = 300.0;
const A_PAGE: usize = 50;

/// The views.
pub struct PolicyViews {
    engine: Arc<Engine>,
    applications: Arc<dyn Applications>,
}

fn first(value: Option<&Json>) -> String {
    let value = match value {
        Some(Json::Array(list)) => list.first(),
        other => other,
    };
    js::trim(&js::text(value)).to_string()
}

impl PolicyViews {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        engine: Arc<Engine>,
        applications: Arc<dyn Applications>,
    ) -> PolicyViews {
        PolicyViews {
            engine,
            applications,
        }
    }

    /// Whether a switch of the realm's is on: anything but `false`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn is_on(&self, realm: &str, key: &str) -> bool {
        self.engine.environment().value(realm, key) != Json::Bool(false)
    }

    /// `overviewJson()`. `settings` is the XACML group as every settings
    /// page has it.
    #[tracing::instrument(level = "debug", skip(self, settings))]
    pub fn overview(&self, realm: &str, settings: Json) -> Asked<Json> {
        let now = self.engine.snapshot(realm)?;
        Ok(json!({
            "enabled": self.is_on(realm, "xacml.enabled"),
            "policies": now.rows.len(),
            "enabledPolicies": now.rows.iter().filter(|r| r.enabled).count(),
            "root": now.root().map(|root| &root.name),
            // The directory is always there; Node's may not be loaded.
            "pipAvailable": true,
            "settings": settings,
        }))
    }

    /// The monitor's `{ total, enabled, root }`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn policy_counts(&self, realm: &str) -> Asked<Json> {
        let now = self.engine.snapshot(realm)?;
        Ok(json!({
            "total": now.rows.len(),
            "enabled": now.rows.iter().filter(|r| r.enabled).count(),
            "root": now.root().map(|root| &root.name),
        }))
    }

    // `withheldNames()`: this service's own policies, in lower case.
    fn withheld(&self, realm: &str) -> Vec<String> {
        [
            BuiltIn::Access,
            BuiltIn::Issuance,
            BuiltIn::RiskResponse,
            BuiltIn::SignalResponse,
        ]
        .into_iter()
        .map(|kind| self.engine.policy_name(realm, kind).to_lowercase())
        .collect()
    }

    fn service_own(&self, realm: &str) -> Asked<Json> {
        let mut out = Vec::new();
        for (key, state) in [
            ("issuance", role_pep::policy_state_of(&self.engine, realm)?),
            ("access", access::policy_state_of(&self.engine, realm)?),
        ] {
            let mut row = surface::table("serviceOwn")[key].clone();
            if let (Some(row), Json::Object(state)) =
                (row.as_object_mut(), state)
            {
                row.extend(state);
            }
            out.push(row);
        }
        Ok(json!(out))
    }

    // `ownedPolicies()`: the applications' own, by application.
    fn application_policies(&self, realm: &str, now: &Snapshot) -> Asked<Json> {
        let mut groups: indexmap::IndexMap<&str, Json> = Default::default();
        let mut rows: Vec<&PolicyRow> = now.rows.iter().collect();
        rows.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
        for row in rows {
            let Some(owner) = &row.application else {
                continue;
            };
            if !groups.contains_key(owner.as_str()) {
                let state = self.applications.fga_state_of(realm, owner)?;
                let known = js::truthy(state.get("known"));
                let enforced = known && js::truthy(state.get("enforced"));
                groups.insert(
                    owner,
                    json!({ "application": owner, "known": known,
                            "enforced": enforced, "policies": [] }),
                );
            }
            let holder = holder_of(self.applications.as_ref(), realm, row)?;
            let held = groups
                .get_mut(owner.as_str())
                .and_then(|group| group["policies"].as_array_mut());
            if let Some(held) = held {
                held.push(json!({
                    "name": row.name, "policyId": row.id,
                    "version": row.version, "enabled": row.enabled,
                    "orphanedAt": row.orphaned_at,
                    "referenced": holder.is_some(),
                }));
            }
        }
        let mut groups: Vec<(&str, Json)> = groups.into_iter().collect();
        groups.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        Ok(groups.into_iter().map(|(_, group)| group).collect())
    }

    fn problems_of(&self, row: &PolicyRow) -> Vec<String> {
        match self.engine.parsed(&row.document) {
            Ok(policy) => {
                let mut found = validate::problems_in(&policy);
                found.extend(pattern_safety::problems_in(&policy));
                found
            }
            Err(why) => vec![why],
        }
    }

    /// `policiesJson()`. `revision` is the repository's as it is recorded.
    #[tracing::instrument(level = "debug", skip(self, query))]
    pub fn policies(
        &self,
        realm: &str,
        revision: u64,
        query: &Json,
    ) -> Asked<Json> {
        let now = self.engine.snapshot(realm)?;
        let withheld = self.withheld(realm);
        let root = now.root().map(|root| root.name.clone());
        let routable = |row: &PolicyRow| {
            row.enabled
                && !row.owned()
                && !withheld.contains(&row.name.to_lowercase())
        };
        let view = |row: &PolicyRow| {
            json!({
                "name": row.name, "policyId": row.id, "kind": row.kind,
                "version": row.version, "enabled": row.enabled,
                "revision": row.revision,
                "isRoot": root.as_ref() == Some(&row.name),
                "combiningAlgId": row.combining_alg_id,
                "description": row.description,
                "application": row.application, "role": row.role,
                "orphanedAt": row.orphaned_at, "pepRoute": row.pep_route,
                "routable": routable(row),
                "problems": self.problems_of(row),
            })
        };
        let mut answer = json!({
            "root": root, "revision": revision, "policies": [],
            "applicationPolicies": self.application_policies(realm, &now)?,
            "templates": templates::catalogue(),
            "serviceOwn": self.service_own(realm)?,
        });
        let q = first(query.get("q")).to_lowercase();
        // `Number('')` is 0 and anything else that is no number NaN: both
        // are no size, and only the first is no question.
        let per = first(query.get("per"));
        let per = js::number_of_text(&per);
        let only_routable = first(query.get("routable")) == "true";
        let asked =
            !q.is_empty() || per.is_some_and(|n| n != 0.0) || only_routable;
        if !asked {
            answer["policies"] = now.rows.iter().map(view).collect();
            return Ok(answer);
        }
        let matched: Vec<&PolicyRow> = now
            .rows
            .iter()
            .filter(|row| !only_routable || routable(row))
            .filter(|row| {
                let id = row.id.as_deref().unwrap_or("");
                q.is_empty()
                    || [row.name.as_str(), id, &row.description]
                        .iter()
                        .any(|text| text.to_lowercase().contains(&q))
            })
            .collect();
        let size = match per {
            Some(n) if n >= 1.0 => n.floor().min(MOST_A_PAGE) as usize,
            _ => A_PAGE,
        };
        let pages = matched.len().div_ceil(size).max(1);
        let page = js::number_of_text(&first(query.get("page")))
            .map_or(1.0, f64::floor)
            .clamp(1.0, pages as f64) as usize;
        answer["policies"] = matched
            .iter()
            .skip((page - 1) * size)
            .take(size)
            .map(|row| view(row))
            .collect();
        answer["matched"] = json!(matched.len());
        answer["page"] = json!(page);
        answer["pages"] = json!(pages);
        answer["query"] = json!({ "q": q, "routable": only_routable });
        Ok(answer)
    }

    /// `editorJson()`: the policy named, or the root, or the first one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn editor(&self, realm: &str, name: &str) -> Asked<Json> {
        let now = self.engine.snapshot(realm)?;
        let names: Vec<&str> =
            now.rows.iter().map(|row| row.name.as_str()).collect();
        let service_own = self.service_own(realm)?;
        let chosen = if name.is_empty() {
            now.root().or(now.rows.first())
        } else {
            now.read(name)
        };
        let Some(row) = chosen else {
            return Ok(json!({ "policies": names, "serviceOwn": service_own,
                              "policy": null }));
        };
        let mut policy = json!({
            "name": row.name, "enabled": row.enabled, "isRoot": row.is_root,
            "policyId": null, "kind": null, "version": null,
            "combiningAlgId": null, "description": "",
            "pepRoute": row.pep_route,
        });
        let parsed = match self.engine.parsed(&row.document) {
            Ok(parsed) => parsed,
            Err(why) => {
                return Ok(json!({
                    "policies": names, "serviceOwn": service_own,
                    "policy": policy, "problem": why, "tree": [],
                    "menus": null, "problems": [why],
                    "xpathVersionGaps": [], "document": row.document,
                    "alfa": null,
                }))
            }
        };
        let whole = tree::to_json(&parsed);
        for (name, member) in [
            ("policyId", "id"),
            ("kind", "kind"),
            ("version", "version"),
            ("combiningAlgId", "combiningAlgId"),
            ("description", "description"),
        ] {
            policy[name] = whole[member].clone();
        }
        Ok(json!({
            "policies": names, "serviceOwn": service_own, "policy": policy,
            "problem": null, "tree": rows_of(&whole), "menus": menus(),
            "problems": validate::problems_in(&parsed),
            "xpathVersionGaps": editor::xpath_version_gaps(&whole),
            "document": row.document, "alfa": alfa::write(&parsed),
        }))
    }

    /// `decideJson()`: the root asked one question, for a person trying a
    /// policy out.
    #[tracing::instrument(level = "debug", skip(self, query))]
    pub fn decide(&self, realm: &str, query: &Json) -> Asked<Json> {
        let subject = js::text(query.get("subject"));
        let action = js::text_or(query.get("action"), "GET");
        let resource = js::text(query.get("resource"));
        if subject.is_empty() && resource.is_empty() {
            return Ok(json!({ "asked": false }));
        }
        let mut built = AuthorizationRequest::default();
        for id in [
            category::ACCESS_SUBJECT,
            category::ACTION,
            category::ENVIRONMENT,
        ] {
            built.category(id);
        }
        if !subject.is_empty() {
            built.subject(attribute::SUBJECT_ID, [subject.as_str()]);
        }
        built.requested_action(&action);
        if !resource.is_empty() {
            built.target(&resource, Some(types::ANYURI));
        }
        let answer = self.engine.decide(realm, &mut built.build())?.answer;
        let enforcements = [Bias::Deny, Bias::Permit].map(|bias| {
            let one = enforce(&answer, bias);
            json!({ "allowed": one.allowed, "bias": one.bias.name(),
                    "why": one.why })
        });
        Ok(decided(
            &answer,
            &subject,
            &action,
            &resource,
            &enforcements,
        ))
    }
}

fn decided(
    answer: &Response,
    subject: &str,
    action: &str,
    resource: &str,
    enforcements: &[Json; 2],
) -> Json {
    let ids = |of: &[sts_xacml::request::ResolvedObligation]| -> Json {
        of.iter().map(|one| one.id.as_str()).collect()
    };
    let mut status = json!({ "code": answer.status.code.uri() });
    if let Some(message) = &answer.status.message {
        status["message"] = json!(message);
    }
    let applicable: Vec<Json> = answer
        .policy_identifiers
        .iter()
        .map(|one| {
            let kind = if one.is_policy_set {
                "PolicySet"
            } else {
                "Policy"
            };
            json!({ "kind": kind, "id": one.id, "version": one.version })
        })
        .collect();
    json!({
        "asked": true, "subject": subject, "action": action,
        "resource": Some(resource).filter(|one| !one.is_empty()),
        "decision": answer.decision.as_str(), "status": status,
        "obligations": ids(&answer.obligations),
        "advice": ids(&answer.advice),
        "applicablePolicies": applicable,
        "enforcement": enforcements[0], "enforcements": enforcements,
    })
}

/// A policy's rows as the editor's page draws them: what may be added at
/// each, and what its form is filled in from.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rows_of(policy: &Json) -> Json {
    editor::tree(policy)
        .iter()
        .map(|row| {
            json!({ "path": row.path, "depth": row.depth, "kind": row.kind,
                    "label": row.label, "detail": row.detail,
                    "options": editor::options_at(policy, &row.path),
                    "edit": edit_data(policy, row) })
        })
        .collect()
}

// `editDataFor()`: what a row's form is filled in from.
fn edit_data(policy: &Json, row: &editor::TreeRow) -> Json {
    let Some(node) = editor::node_at(policy, &row.path) else {
        return Json::Null;
    };
    let mut own = Map::new();
    let of_node = node.as_object().into_iter().flatten();
    for (name, value) in of_node.clone() {
        if !value.is_array() && !value.is_object() {
            own.insert(name.clone(), value.clone());
        }
    }
    for name in ["value", "reference", "namespaces"] {
        if let Some(held) = node.get(name).filter(|v| v.is_object()) {
            own.insert(name.to_string(), held.clone());
        }
    }
    let mut out = json!({ "node": own });
    if matches!(row.kind, "policy" | "policySet") {
        out["algorithms"] = editor::algorithm_menu_for(node)
            .iter()
            .map(|one| {
                json!({ "uri": one["uri"], "label": one["label"],
                        "what": js::text(one.get("what")) })
            })
            .collect();
    }
    let value = node.get("value").filter(|v| v.is_object());
    if let Some(value) = value.filter(|_| row.kind == "match") {
        let of = value.get("type").and_then(Json::as_str);
        out["valueShortType"] = json!(editor::short_type(of));
    }
    if node["kind"] == "variableRef" {
        out["scope"] = editor::variables_in_scope(policy, &row.path)
            .iter()
            .map(|one| json!({ "id": one["id"], "detail": one["detail"] }))
            .collect();
    }
    out
}

fn menu(rows: &[Json], label: impl Fn(&Json) -> Json) -> Json {
    rows.iter()
        .map(|one| json!({ "value": one["uri"], "label": label(one) }))
        .collect()
}

/// `editorMenus()`.
#[tracing::instrument(level = "debug")]
pub fn menus() -> Json {
    let plain = |one: &Json| one["label"].clone();
    json!({
        "types": menu(&editor::type_menu(), plain),
        "categories": menu(surface::rows("categories"), plain),
        "functions": menu(&editor::apply_functions(), |one| {
            json!(format!(
                "{}  ({} → {})",
                js::text(one.get("label")),
                js::string(one.get("arity")),
                js::text(one.get("returns"))
            ))
        }),
        "matchFunctions": menu(&editor::match_functions(), plain),
        "xpathType": types::XPATH_EXPRESSION,
        "resourceCategory": category::RESOURCE,
    })
}
