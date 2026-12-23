// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONSOLE'S ROLE PAGES (`admin-core/admin_views.ts`'s
//! `rolesRegister()`, `rolesView()`, `roleDetail()`, `rolesPreview()` and
//! `newRoleJson()`, #444): the register as `GET /admin-api/roles` answers
//! it, the dry run of an issuance, and a dynamic role's own policy.
//!
//! The dry run is asked through the enforcement point itself
//! ([`RolePep::preview`]), over the registers the acts write, so it is
//! decided as an issuance would be and nothing is audited or counted.
//!
//! **NOT HERE YET**: an application's passkey profile is not asked whether it wants a device-bound session, which the enforcement
//! point reads as "no" with a line in the log.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Setup;
use sts_pap::admin::description_of;
use sts_pdp::eligibility::{
    Eligibility, EligibleRoles, PolicySource, Question, Refusal,
    RoleEligibility, RoleRow as EligibleRole,
};
use sts_pdp::issuance::Kind;
use sts_pdp::ports::{Asked as Read, Fault, SignInFacts};
use sts_pdp::role_pep::RolePep;
use sts_pdp::store::PolicyStore;
use sts_registers::app_permissions::permissions_of;
use sts_registers::applications::read::{narrowed_roles, required_roles_from};
use sts_registers::applications::store::StoredApplication;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::ownership::Ownership;
use sts_registers::port as rp;
use sts_registers::role_actions::ROLE_ACTIONS;
use sts_registers::roles::{
    self, built_in_catalogue, is_built_in, RoleRow, Roles, MAX_OWNERS,
};

use super::{LiveDir, Registers};
use crate::family_gate::Engines;

/// The roles' pages, over the registers.
pub struct ConsoleRoles {
    settings: Arc<Settings>,
    apps: Arc<ApplicationRegistry>,
    roles: Arc<Roles>,
    ownership: Arc<Ownership>,
    dir: Arc<LiveDir>,
    pep: RolePep,
    eligibility: RoleEligibility,
    /// The realm's policies, for the lifecycle of an application's own.
    pub store: Arc<PolicyStore>,
}

/// What a preview could ask of the person and is not told: see the module.
struct NoSignIn;

impl SignInFacts for NoSignIn {
    fn held_factors(&self, _: &str, _: &str) -> Read<Vec<String>> {
        Err(Fault("a preview assesses no risk".to_string()))
    }
    fn device_bound_required(&self, _: &str, _: &str) -> Read<bool> {
        Err(Fault(
            "an application's passkey profile is not read here yet".to_string(),
        ))
    }
}

/// The role register as eligibility asks it, in the ambient realm.
struct Eligible {
    roles: Arc<Roles>,
    apps: Arc<ApplicationRegistry>,
}

fn eligible(row: RoleRow) -> EligibleRole {
    EligibleRole {
        is_dynamic: row.is_dynamic(),
        is_required: row.selection == "required",
        name: row.name,
        local_name: row.local_name,
        display_name: row.display_name,
        description: row.description,
        application: row.application,
        eligibility_policy: row.eligibility_policy,
        exclusive_group: row.exclusive_group,
    }
}

impl EligibleRoles for Eligible {
    fn role(&self, _: &str, name: &str) -> Read<Option<EligibleRole>> {
        Ok(self.roles.read(name).map(eligible))
    }
    fn dynamic_roles(&self, _: &str) -> Read<Vec<EligibleRole>> {
        Ok(self
            .roles
            .dynamic_roles()
            .into_iter()
            .map(eligible)
            .collect())
    }
    fn refer(
        &self,
        _: &str,
        role: &str,
        policy: &str,
    ) -> Read<Result<(), String>> {
        let Some(row) = self.roles.read(role) else {
            return Ok(Err(String::new()));
        };
        let done = self.roles.write(
            role,
            &json!({
                "description": row.description, "users": row.users,
                "groups": row.groups, "applications": row.applications,
                "permissions": row.permissions,
                "application": row.application,
                "displayName": row.display_name,
                "memberTypes": row.member_types,
                "eligibilityPolicy": policy,
            }),
        );
        Ok(if done.is_ok() {
            Ok(())
        } else {
            Err(done.why().as_str().unwrap_or("").to_string())
        })
    }
    fn application_of(&self, _: &str, named: &str) -> Read<Option<String>> {
        let found = self
            .apps
            .get(named)
            .or_else(|| self.apps.for_client_id(named))
            .or_else(|| self.apps.for_applies_to(named))
            .or_else(|| self.apps.for_service_principal(named));
        Ok(found.and_then(|a| a["identifier"].as_str().map(String::from)))
    }
    fn selection_on(&self, _: &str, application: &str) -> Read<bool> {
        let key = "roles.dynamicSelection";
        Ok(self.apps.setting_for(application, key) == json!(true))
    }
}

fn text(query: &sts_mgmt_api::request::Query, key: &str) -> String {
    super::views::text_of(query, key).trim().to_string()
}

fn strings(list: &Json) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// `applicationChoices`: every application, for a form's menu.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn application_choices(listed: &[Json]) -> Json {
    listed
        .iter()
        .map(|row| {
            json!({ "identifier": row["identifier"],
                    "name": row["name"].as_str().unwrap_or("") })
        })
        .collect()
}

/// `CreateForms.fieldsOf(object)`, off the exported table.
#[tracing::instrument(level = "debug")]
pub(crate) fn create_fields(object: &str) -> Json {
    let fields = &sts_mgmt_api::tables::tables().create_forms[object];
    if fields.is_array() {
        fields.clone()
    } else {
        json!([])
    }
}

impl ConsoleRoles {
    /// `applicationRolesState()`: what an application holds and requires.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn of_application(&self, id: &str, required: &[String]) -> Json {
        self.roles.application_state(id, required)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        settings: &Arc<Settings>,
        registers: &Registers,
        engines: &Engines,
    ) -> ConsoleRoles {
        let pep = RolePep::new(
            engines.engine.clone(),
            Arc::new(NoSignIn),
            engines.journal.clone(),
        );
        let eligibility = RoleEligibility::new(
            engines.engine.clone(),
            engines.store.clone(),
            Arc::new(Eligible {
                roles: registers.roles.clone(),
                apps: registers.apps.clone(),
            }),
            engines.journal.clone(),
        );
        ConsoleRoles {
            settings: settings.clone(),
            apps: registers.apps.clone(),
            roles: registers.roles.clone(),
            ownership: registers.ownership.clone(),
            dir: registers.dir.clone(),
            pep,
            eligibility,
            store: engines.store.clone(),
        }
    }

    // The applications that narrowed what they require, each with the names
    // nobody could ever hold.
    fn requiring(&self, listed: &[Json], configured: &[RoleRow]) -> Vec<Json> {
        listed
            .iter()
            .filter_map(|row| {
                let required = required_roles_from(row["fields"].as_object());
                if !narrowed_roles(&required) {
                    return None;
                }
                let id = row["identifier"].as_str().unwrap_or("");
                let name = row["name"].as_str().filter(|n| !n.is_empty());
                let meets = |role: &RoleRow, wanted: &str| {
                    if role.application.is_empty() {
                        role.name == wanted
                    } else {
                        role.application == id && role.local_name == wanted
                    }
                };
                let unknown: Vec<&String> = required
                    .iter()
                    .filter(|wanted| {
                        !is_built_in(wanted)
                            && !configured.iter().any(|r| meets(r, wanted))
                    })
                    .collect();
                Some(json!({
                    "application": id, "name": name.unwrap_or(id),
                    "required": required, "unknown": unknown,
                }))
            })
            .collect()
    }

    /// `rolesRegister()`, over one listing of the applications.
    fn register(&self, listed: &[Json], configured: &[RoleRow]) -> Json {
        let requiring = self.requiring(listed, configured);
        let permissions: Vec<Json> = listed
            .iter()
            .flat_map(|row| {
                let gated = sts_registers::app_permissions::values_of(
                    row["fields"].get("oauthRoleGatedPermission"),
                );
                permissions_of(row)
                    .into_iter()
                    .filter(|one| one["id"].as_str() != Some(""))
                    .map(|one| {
                        let is_gated = gated
                            .iter()
                            .any(|g| Some(g.as_str()) == one["name"].as_str());
                        json!({ "id": one["id"],
                                "application": row["identifier"],
                                "name": one["name"], "gated": is_gated })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let on = |key: &str| {
            use rp::Settings as _;
            super::RegSettings(self.settings.clone()).value(key) != json!(false)
        };
        let claim_name = self
            .settings
            .value_of("roles.claimName")
            .as_str()
            .to_string();
        let realm_id = realm::current_id();
        let policy = self.pep.policy_state(&realm_id).unwrap_or_else(|fault| {
            tracing::error!("roles: the policy could not be read: {fault}");
            json!({ "ok": false, "why": fault.0 })
        });
        let built_in = built_in_catalogue();
        let unsatisfiable = requiring
            .iter()
            .filter(|one| !strings(&one["unknown"]).is_empty())
            .count();
        let ids: Vec<&Json> = permissions.iter().map(|p| &p["id"]).collect();
        json!({
            "container": "ou=roles", "storable": true,
            "defaultRequired": roles::DEFAULT_REQUIRED_ROLE,
            "claim": on("roles.claim"),
            "claimName": if claim_name.is_empty() {
                "roles"
            } else {
                &claim_name
            },
            "enforced": on("roles.enforceIssuance"),
            "gated": true,
            "policy": policy,
            "counts": {
                "builtIn": built_in.len(),
                "configured": configured.len(),
                "members": configured.iter().map(holders).sum::<usize>(),
                "requiring": requiring.len(),
                "unsatisfiable": unsatisfiable,
            },
            "permissionIds": ids,
            "builtIn": built_in,
            "roles": configured,
            "permissions": permissions,
            "requiring": requiring,
        })
    }

    /// `ownershipOf(kind, name)`.
    fn ownership_of(&self, kind: &str, name: &str) -> Json {
        let facts = self.ownership.object_of(kind, name);
        json!({ "kind": kind, "name": name, "marked": facts["marked"],
                "protected": facts["protected"],
                "reasons": facts["reasons"] })
    }

    /// `roleDetail(name, register)`.
    fn detail(
        &self,
        name: &str,
        register: &Json,
        configured: &[RoleRow],
    ) -> Json {
        let built_in = register["builtIn"].as_array();
        let named = |one: &&Json| one["name"].as_str() == Some(name);
        if let Some(one) = built_in.and_then(|l| l.iter().find(named)) {
            return json!({ "found": true, "builtIn": true, "name": name,
                           "what": one["what"], "owners": [],
                           "requiredBy": [], "entry": null });
        }
        let Some(row) = configured.iter().find(|one| one.name == name) else {
            return json!({ "found": false, "name": name });
        };
        let required_by: Vec<Json> = register["requiring"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|one| {
                let required = strings(&one["required"]);
                if row.application.is_empty() {
                    required.contains(&row.name)
                } else {
                    one["application"].as_str() == Some(&row.application)
                        && required.contains(&row.local_name)
                }
            })
            .map(|one| {
                json!({ "application": one["application"],
                        "name": one["name"] })
            })
            .collect();
        let entry = self.dir.with(|t| {
            let r = LiveDir::realm_index(t, &realm::current_id())?;
            t.get(r, &row.dn).map(StoredApplication::of)
        });
        let entry = entry.map(|e| {
            json!({ "dn": e.dn, "createdAt": e.created_at,
                    "modifiedAt": e.modified_at,
                    "operational": e.operational,
                    "attributes": e.attributes })
        });
        let mut out = json!(row);
        for (key, value) in [
            ("found", json!(true)),
            ("owners", json!(self.roles.owners_of(row))),
            ("maxOwners", json!(MAX_OWNERS)),
            ("ownership", self.ownership_of("role", &row.name)),
            ("requiredBy", json!(required_by)),
            ("holderCount", json!(holders(row))),
            ("canWrite", register["storable"].clone()),
            ("entry", json!(entry)),
        ] {
            out[key] = value;
        }
        out
    }

    /// `rolesView(query)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>, setup: &Setup<'_>) -> Json {
        let listed = self.apps.list();
        let configured = self.roles.all();
        let mut out = self.register(&listed, &configured);
        let wanted = text(asked.query, "role");
        let detail = (!wanted.is_empty())
            .then(|| self.detail(&wanted, &out, &configured));
        let q = text(asked.query, "q").to_lowercase();
        let holds = |text: &String| text.to_lowercase().contains(&q);
        let matched: Vec<&RoleRow> = configured
            .iter()
            .filter(|one| {
                q.is_empty()
                    || [&one.name, &one.description]
                        .into_iter()
                        .chain(&one.users)
                        .chain(&one.groups)
                        .chain(&one.applications)
                        .any(holds)
            })
            .collect();
        let paging = Paging::of(
            asked.query,
            matched.len(),
            Options {
                name: "roles",
                noun: "roles",
                default_per: Some(25),
                ..Options::default()
            },
        );
        let shown = paging.slice(&matched);
        let requiring = out["requiring"].as_array().cloned();
        let requiring = requiring.unwrap_or_default();
        let requiring_paging = Paging::of(
            asked.query,
            requiring.len(),
            Options {
                name: "requiring",
                noun: "applications",
                ..Options::default()
            },
        );
        for (key, value) in [
            ("requiring", json!(requiring_paging.slice(&requiring))),
            ("requiringPaging", requiring_paging.to_json()),
            ("matched", json!(matched.len())),
            ("shown", json!(shown.len())),
            ("paging", paging.to_json()),
            ("query", json!({ "q": q })),
            (
                "memberKinds",
                sts_mgmt_api::tables::tables().role_member_kinds.clone(),
            ),
            ("issuanceKinds", json!(Kind::ALL.map(Kind::name))),
            ("actions", json!(ROLE_ACTIONS)),
            ("settings", setup.page_settings("/admin/roles")),
            ("shownRoles", json!(shown)),
            ("applicationChoices", application_choices(&listed)),
        ] {
            out[key] = value;
        }
        if let Some(detail) = detail {
            out["role"] = detail;
        }
        out
    }

    /// `newRoleJson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new_form(&self) -> Json {
        json!({
            "canWrite": true, "container": "ou=roles",
            "realm": { "id": realm::current_id(),
                       "name": realm::current().name.clone() },
            "applicationChoices": application_choices(&self.apps.list()),
            "createFields": create_fields("roles"),
        })
    }

    /// `rolesPreview(query)`, as `GET /admin-api/roles/preview` answers it:
    /// nothing asked is `answered: false`, never a Permit.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn preview(&self, asked: &Asked<'_>) -> Json {
        let application = text(asked.query, "application");
        let who = match text(asked.query, "subject") {
            s if s.is_empty() => text(asked.query, "username"),
            s => s,
        };
        let kind = match text(asked.query, "subjectKind").as_str() {
            "application" => "application",
            _ => "user",
        };
        let issuance = super::views::text_of(asked.query, "kind");
        if application.is_empty() || who.is_empty() {
            return json!({ "answered": false, "available": true,
                "why": "`application` and `subject` are both needed. A \
                        decision needs something being issued FOR and \
                        somebody it is being issued TO, and an issuance \
                        named with neither is allowed by definition rather \
                        than by policy — so nothing was asked and there is \
                        no decision here to read." });
        }
        let mut question = json!({
            "application": application,
            "subject": { "kind": kind, "name": who, "authenticated": true },
        });
        if !issuance.is_empty() {
            question["kind"] = json!(issuance);
        }
        let mut out = json!({
            "answered": true,
            "asked": { "application": application, "subject": who,
                       "subjectKind": kind, "kind": issuance },
            "available": true,
        });
        // A question that could not be decided is no Permit.
        let decided = self.pep.preview(&realm::current_id(), &question);
        let answer = decided.map(|a| a.to_json()).unwrap_or_else(|fault| {
            tracing::error!("roles: the preview was not decided: {fault}");
            json!({ "allowed": false, "decision": "Indeterminate",
                    "why": "The decision could not be made.",
                    "roles": [], "required": [], "policy": null })
        });
        if let (Some(out), Json::Object(answer)) = (out.as_object_mut(), answer)
        {
            out.extend(answer);
            // The translatable form is `issuance_gate.js`'s to add, for a
            // page somebody is refused on; Node's preview asks the
            // enforcement point itself, which carries the words alone.
            out.remove("said");
            for part in out.values_mut().filter_map(Json::as_object_mut) {
                part.remove("said");
            }
        }
        if let Some(Json::Object(passkey)) = out.get_mut("passkey") {
            passkey.remove("code");
        }
        out
    }

    /// `GET /admin-api/roles/eligibility`: `RoleEligibility.test()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn eligibility(&self, asked: &Asked<'_>, actor: &str) -> Json {
        let role = text(asked.query, "role");
        let user = text(asked.query, "user");
        if role.is_empty() || user.is_empty() {
            return json!({ "ok": true, "answered": false,
                "why": "`role` and `user` are both needed: eligibility is \
                        one person's for one role." });
        }
        let question = Question {
            role,
            username: user,
            application: text(asked.query, "application"),
            acr: text(asked.query, "acr"),
            amr: text(asked.query, "amr")
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            actor: actor.to_string(),
            ..Question::default()
        };
        let answer = self.eligibility.test(&realm::current_id(), &question);
        tested(&question, answer)
    }

    /// `GET /admin-api/ownership`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn owned(&self, asked: &Asked<'_>) -> Json {
        self.ownership.object_of(
            &super::views::text_of(asked.query, "kind"),
            &super::views::text_of(asked.query, "name"),
        )
    }

    /// `POST /admin-api/ownership/set-protected`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_protected(
        &self,
        body: &Json,
        actor: &str,
    ) -> sts_registers::outcome::Outcome {
        let word = |key: &str| match &body[key] {
            Json::String(s) => s.clone(),
            Json::Null => String::new(),
            other => other.to_string(),
        };
        self.ownership.set_protected(
            &word("kind"),
            &word("name"),
            &body["protected"],
            &json!({ "actor": actor, "channel": "http",
                     "protocol": "management API",
                     "origin": "management API" }),
        )
    }
}

fn holders(row: &RoleRow) -> usize {
    row.users.len() + row.groups.len() + row.applications.len()
}

fn or_null(text: &str) -> Json {
    if text.is_empty() {
        Json::Null
    } else {
        json!(text)
    }
}

// `test()`'s answer.
fn tested(asked: &Question, answer: Eligibility) -> Json {
    let status = answer.status.map(|s| {
        json!({ "code": s["code"].as_str().unwrap_or(""),
                "message": s["message"].as_str().unwrap_or(""),
                "missing": s.get("missing").cloned().unwrap_or(Json::Null) })
    });
    json!({
        "ok": true, "answered": true,
        "role": asked.role, "username": asked.username,
        "application": or_null(&asked.application),
        "eligible": answer.is_eligible,
        "code": answer.code.map(|c| c.to_string()),
        "why": answer.why,
        "decision": or_null(&answer.decision),
        "policy": or_null(&answer.policy),
        "policyId": or_null(&answer.policy_id),
        "status": status,
        "applicable": answer.policies,
        "asked": { "stage": "test", "acr": or_null(&asked.acr),
                   "amr": asked.amr },
    })
}

impl rp::RolePolicies for ConsoleRoles {
    fn set_policy(&self, role: &str, source: &Json, actor: &str) -> rp::Marked {
        let given = |k: &str| source[k].as_str().unwrap_or("").to_string();
        let (document, alfa) = (given("document"), given("alfa"));
        let refused = |code, why: String| rp::Marked {
            value: json!({ "ok": false, "why": why }),
            code: Some(code),
        };
        // Both given is no source, as neither is: the register's own order
        // (an unknown role and a static one first) is `set_policy()`'s.
        let is_alfa = !alfa.trim().is_empty();
        let both = is_alfa && !document.trim().is_empty();
        let source = || {
            if both || !is_alfa {
                let document = if both { "" } else { document.as_str() };
                return Ok(PolicySource {
                    document: document.to_string(),
                    ..PolicySource::default()
                });
            }
            let policy = sts_pap::alfa::parse(&alfa).map_err(|why| {
                Refusal::new(codes::STS_XACML_0037, "unparseable", why)
            })?;
            Ok(PolicySource {
                document: sts_xacml::xml::write_policy(&policy),
                description: Some(description_of(&policy).to_string())
                    .filter(|said| !said.is_empty()),
                is_alfa,
            })
        };
        let realm_id = realm::current_id();
        match self
            .eligibility
            .set_policy_from(&realm_id, role, &source, actor)
        {
            Ok(Ok(set)) => rp::Marked::plain(json!({
                "ok": true, "policy": set.policy, "created": set.is_created,
                "id": set.id,
            })),
            Ok(Err(refusal)) => refused(refusal.code, refusal.why),
            Err(fault) => refused(codes::STS_XACML_0027, fault.0),
        }
    }

    fn remove_policy(&self, role: &str, policy: &str, actor: &str) -> bool {
        let realm_id = realm::current_id();
        self.eligibility
            .remove_policy(&realm_id, role, policy, actor)
            .unwrap_or_else(|fault| {
                tracing::error!(
                    "roles: the policy of a deleted role was not removed: \
                     {fault}"
                );
                false
            })
    }
}
