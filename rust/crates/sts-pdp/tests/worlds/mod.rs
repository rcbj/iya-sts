// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(dead_code)] // each test file uses a part of it

//! The world a recorded decision was made in, behind the crate's ports:
//! `tests/tools/pdp-decision-vectors.js` has the same world behind Node's
//! modules, and says what each member is.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sts_pdp::eligibility::{EligibleRoles, RoleRow};
use sts_pdp::engine::Engine;
use sts_pdp::issuance::{HeldToken, IssuanceFacts, SignIn};
use sts_pdp::js::Object;
use sts_pdp::ports::{
    Asked, Environment, Fault, Information, Journal, OwnedObject,
    PolicyDirectory, Registers, SignInFacts, StoredPolicy,
};
use sts_pdp::store::PolicyStore;

pub mod people;

pub const REALM: &str = "default";

pub struct World {
    of: Value,
    settings: Value,
    fault: String,
    seen: Mutex<Vec<Value>>,
}

/// The engine over a world, with a store of its own.
pub fn engine_of(world: &World) -> Engine {
    let of = Arc::new(world.again());
    let store = PolicyStore::new(of.clone(), None, None);
    Engine::new(Arc::new(store), of.clone(), of.clone(), of)
}

fn strings(v: &Value) -> Vec<String> {
    let all = v.as_array().into_iter().flatten();
    all.filter_map(|one| one.as_str().map(String::from))
        .collect()
}

fn given(v: &Value) -> Option<Value> {
    (!v.is_null()).then(|| v.clone())
}

impl World {
    /// `node` is the whole vector file, for the settings every world has.
    pub fn new(node: &Value, of: &Value) -> World {
        let fault = node["decisions"]["fault"].as_str();
        World {
            of: of.clone(),
            settings: node["decisions"]["settings"].clone(),
            fault: fault.unwrap_or("a fault").to_string(),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn again(&self) -> World {
        World {
            of: self.of.clone(),
            settings: self.settings.clone(),
            fault: self.fault.clone(),
            seen: Mutex::new(Vec::new()),
        }
    }

    pub fn saw(&self, row: Value) {
        self.seen.lock().unwrap().push(row);
    }

    pub fn seen(&self) -> Value {
        json!(*self.seen.lock().unwrap())
    }

    pub fn list(&self, name: &str) -> Vec<String> {
        strings(&self.of[name])
    }

    fn yes(&self, name: &str) -> bool {
        self.of[name] == true
    }

    fn holds(&self, name: &str, one: &str) -> bool {
        self.list(name).iter().any(|held| held == one)
    }

    fn may(&self, name: &str) -> Asked<()> {
        if self.holds("faults", name) {
            return Err(Fault(self.fault.clone()));
        }
        Ok(())
    }

    fn lists(&self, name: &str) -> Asked<Vec<String>> {
        self.may(name)?;
        Ok(self.list(name))
    }

    fn is_development(&self) -> bool {
        self.of["mode"] == "development"
    }
}

impl Environment for World {
    fn value(&self, _: &str, key: &str) -> Value {
        let own = self.of["settings"].get(key);
        own.unwrap_or(&self.settings[key]).clone()
    }

    fn mode(&self, _: &str) -> String {
        self.of["mode"].as_str().unwrap_or("product").to_string()
    }

    fn fails_open_on_policy_fault(&self, _: &str) -> bool {
        self.is_development()
    }

    fn issues_through_undeclared_protocols(&self, _: &str) -> bool {
        self.is_development()
    }
}

impl PolicyDirectory for World {
    fn all(&self, _: &str) -> Asked<Vec<StoredPolicy>> {
        self.may("policies")?;
        let rows = self.of["policies"].as_array().into_iter().flatten();
        let rows = rows.map(|row| {
            let name = row["name"].as_str().unwrap().to_string();
            StoredPolicy {
                dn: format!("cn={name},ou=policies"),
                name,
                attributes: row["attributes"].as_object().unwrap().clone(),
            }
        });
        Ok(rows.collect())
    }

    fn generation(&self, _: &str) -> Asked<Option<String>> {
        Ok(None)
    }

    fn write(&self, _: &str, _: &str, _: &Object) -> Asked<bool> {
        Ok(false)
    }

    fn delete(&self, _: &str, _: &str) -> Asked<bool> {
        Ok(false)
    }
}

impl Registers for World {
    fn required_roles_of(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        self.lists("required")
    }

    fn requires_narrowed_roles(&self, _: &str, _: &str) -> Asked<bool> {
        self.may("narrowed")?;
        Ok(self.yes("narrowed"))
    }

    fn roles_of(&self, _: &str, _: &Object) -> Asked<Vec<String>> {
        self.lists("held")
    }

    fn roles_in_claims(&self, _: &str, _: &Value) -> Vec<String> {
        self.list("fromToken")
    }

    fn configured_roles_of(&self, _: &str, _: &Object) -> Asked<Vec<String>> {
        Ok(self.list("configured"))
    }
}

impl Information for World {
    fn entry_of(&self, _: &str, subject: &str) -> Asked<Option<Object>> {
        self.may("entries")?;
        Ok(self.of["entries"][subject].as_object().cloned())
    }

    fn object_of(
        &self,
        _: &str,
        kind: &str,
        id: &str,
    ) -> Asked<Option<OwnedObject>> {
        self.may("object")?;
        let found = &self.of["objects"][format!("{kind}/{id}")];
        Ok(found.is_object().then(|| OwnedObject {
            owners: strings(&found["owners"]),
            protected: found["protected"] == true,
        }))
    }

    fn owner_identity_of(&self, _: &str, person: &str) -> Asked<Vec<String>> {
        self.may("owner")?;
        Ok(strings(&self.of["owners"][person]))
    }
}

impl SignInFacts for World {
    fn held_factors(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        self.lists("heldFactors")
    }

    fn device_bound_required(&self, _: &str, name: &str) -> Asked<bool> {
        self.may("profile")?;
        Ok(self.holds("deviceBoundApplications", name))
    }
}

impl Journal for World {
    fn audit(&self, _: &str, row: Object) {
        self.saw(json!({ "audit": row }));
    }

    fn record(&self, _: &str, asker: &str, decision: &str, allowed: bool) {
        self.saw(json!({ "record": asker, "decision": decision,
                         "allowed": allowed }));
    }
}

impl IssuanceFacts for World {
    fn retiring(&self, _: &str) -> Asked<Option<String>> {
        self.may("retiring")?;
        Ok(self.of["retiring"].as_str().map(String::from))
    }

    fn is_disabled(&self, _: &str, username: &str) -> Asked<bool> {
        self.may("disabled")?;
        Ok(self.holds("disabled", username))
    }

    fn registration_blocks(&self, _: &str, username: &str) -> Asked<bool> {
        self.may("blocked")?;
        Ok(self.holds("blocked", username))
    }

    fn risk(&self, _: &str, _: &Value) -> Asked<Option<Value>> {
        self.may("risk")?;
        Ok(given(&self.of["risk"]))
    }

    fn current_device(&self, _: &str, fact: &Value) -> Asked<Option<Value>> {
        self.may("device")?;
        if self.of["device"] == "gone" {
            return Ok(None);
        }
        let mut now = fact.clone();
        if let Some(changed) = self.of["device"].as_object() {
            for (name, value) in changed {
                now[name] = value.clone();
            }
        }
        Ok(Some(now))
    }

    fn admin_device_in_force(&self, _: &str) -> bool {
        self.yes("adminDeviceInForce")
    }

    fn admin_device_enforced(&self, _: &str) -> bool {
        self.yes("adminDeviceEnforced")
    }

    fn note_admin_allowed(
        &self,
        _: &str,
        asked: &Value,
        device: Option<&Value>,
    ) {
        self.saw(json!({ "noted": asked["kind"], "device": device }));
    }

    fn is_application(&self, _: &str, name: &str) -> Asked<bool> {
        self.may("applications")?;
        Ok(self.holds("applications", name))
    }

    fn kerberos_service_of(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Option<String>> {
        self.may("applications")?;
        Ok(self.of["kerberosListed"].as_str().map(String::from))
    }

    fn declared_families(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        self.lists("families")
    }

    fn allowed_mechanisms(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Vec<String>> {
        self.lists("allowedMechanisms")
    }

    fn mechanisms_of(&self, _: SignIn<'_>) -> Vec<String> {
        self.list("mechanisms")
    }

    fn allowed_second_factors(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Vec<String>> {
        self.lists("allowedFactors")
    }

    fn second_factors_of(&self, _: SignIn<'_>) -> Vec<String> {
        self.list("factors")
    }

    fn phishing_resistance(&self, _: SignIn<'_>) -> Asked<Value> {
        self.may("phishing")?;
        Ok(self.of["phishing"].clone())
    }

    fn latest_event_of(&self, _: &Value) -> Asked<Option<Value>> {
        Ok(given(&self.of["latestEvent"]))
    }

    fn hardware_token(&self, _: &str, key: &str) -> Asked<Option<HeldToken>> {
        self.may("tokens")?;
        let found = &self.of["tokens"][key];
        let text =
            |name: &str| found[name].as_str().unwrap_or_default().to_string();
        Ok(found.is_object().then(|| HeldToken {
            status: text("status"),
            holder: text("holder"),
        }))
    }

    fn audit(&self, _: &str, row: Object) {
        self.saw(json!({ "audit": row }));
    }
}

fn role_row(of: &Value) -> RoleRow {
    let text = |name: &str| of[name].as_str().unwrap_or_default().to_string();
    RoleRow {
        name: text("name"),
        local_name: text("localName"),
        display_name: text("displayName"),
        description: text("description"),
        application: text("application"),
        is_dynamic: of["membershipMode"] == "dynamic-selectable",
        eligibility_policy: text("eligibilityPolicy"),
        is_required: of["selection"] == "required",
        exclusive_group: text("exclusiveGroup"),
    }
}

impl EligibleRoles for World {
    fn role(&self, _: &str, name: &str) -> Asked<Option<RoleRow>> {
        self.may("role")?;
        let found = &self.of["roles"][name];
        Ok(found.is_object().then(|| role_row(found)))
    }

    fn dynamic_roles(&self, _: &str) -> Asked<Vec<RoleRow>> {
        self.may("dynamicRoles")?;
        let all = self.of["roles"].as_object().unwrap().values();
        let mut all: Vec<RoleRow> = all.map(role_row).collect();
        all.retain(|role| role.is_dynamic);
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }

    fn refer(
        &self,
        _: &str,
        role: &str,
        policy: &str,
    ) -> Asked<Result<(), String>> {
        self.saw(json!({ "referred": role, "policy": policy }));
        self.may("refer")?;
        let refused = self.of["refuses"].as_str();
        Ok(refused.map_or(Ok(()), |why| Err(why.to_string())))
    }

    fn application_of(&self, _: &str, named: &str) -> Asked<Option<String>> {
        self.may("applications")?;
        Ok(match named {
            "shop" | "shop-client" => Some("shop".to_string()),
            "back" => Some("back".to_string()),
            _ => None,
        })
    }

    fn selection_on(&self, _: &str, application: &str) -> Asked<bool> {
        self.may("selection")?;
        Ok(application == "shop")
    }
}
