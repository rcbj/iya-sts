// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What conditional access asks, for its tests: people, a clock that is
//! set, and rows in memory
//! (`tests/tools/pdp-conditional-vectors.js` has the same behind Node's).

use std::collections::BTreeMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sts_pdp::ca::facts::People;
use sts_pdp::ca::service::Surroundings;
use sts_pdp::ca::store::{Change, Rows};
use sts_pdp::js::Object;
use sts_pdp::ports::{Asked, Environment, Fault, Registers};

pub type Table = BTreeMap<String, Value>;

#[derive(Default)]
pub struct State {
    pub now: i64,
    pub mode: String,
    pub is_off: bool,
    pub risk: Value,
    pub ends: Value,
    pub seen: Vec<Value>,
    pub sent_home: Vec<Value>,
    /// Stores that fail when they are touched.
    pub broken: Vec<String>,
}

pub struct Town {
    vectors: Value,
    pub state: Mutex<State>,
    tables: Mutex<BTreeMap<String, Table>>,
    keys: Mutex<u32>,
}

impl Town {
    /// `node` is the `conditional` part of the vectors.
    pub fn new(node: &Value, mode: &str) -> Town {
        let part = |name: &str| node[name].clone();
        Town {
            vectors: json!({ "people": part("people"),
                             "groups": part("groups"),
                             "roles": part("roles"),
                             "fault": part("fault") }),
            state: Mutex::new(State {
                now: node["now"].as_i64().unwrap(),
                mode: mode.to_string(),
                ends: json!(true),
                ..Default::default()
            }),
            tables: Mutex::default(),
            keys: Mutex::default(),
        }
    }

    /// People and nothing recorded, for tests of the crate's own.
    pub fn plain() -> Town {
        Town::new(
            &json!({
                "now": 1_773_156_600_000_i64, "fault": "the store is gone",
                "people": { "ada": "a-uuid", "bob": "b-uuid" },
                "groups": { "ada": ["staff"], "bob": [] },
                "roles": { "ada": ["EVERYBODY"], "bob": ["EVERYBODY"] },
            }),
            "product",
        )
    }

    fn fault(&self) -> Fault {
        Fault(self.vectors["fault"].as_str().unwrap().to_string())
    }

    fn list(&self, of: &str, name: &str) -> Vec<String> {
        let all = self.vectors[of][name].as_array().into_iter().flatten();
        all.map(|one| one.as_str().unwrap().to_string()).collect()
    }

    fn touch(&self, store: &str) -> Asked<()> {
        let broken = &self.state.lock().unwrap().broken;
        if broken.iter().any(|one| store.ends_with(one.as_str())) {
            return Err(self.fault());
        }
        Ok(())
    }
}

impl Environment for Town {
    fn value(&self, _: &str, key: &str) -> Value {
        match key {
            "conditionalAccess.enabled" => {
                json!(!self.state.lock().unwrap().is_off)
            }
            "conditionalAccess.maxPolicies" => json!(4),
            "conditionalAccess.signalTtlMinutes" => json!(60),
            _ => Value::Null,
        }
    }

    fn mode(&self, _: &str) -> String {
        self.state.lock().unwrap().mode.clone()
    }

    fn fails_open_on_policy_fault(&self, _: &str) -> bool {
        self.state.lock().unwrap().mode == "development"
    }

    fn issues_through_undeclared_protocols(&self, _: &str) -> bool {
        false
    }
}

impl Registers for Town {
    fn required_roles_of(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        Ok(Vec::new())
    }

    fn requires_narrowed_roles(&self, _: &str, _: &str) -> Asked<bool> {
        Ok(false)
    }

    fn roles_of(&self, _: &str, subject: &Object) -> Asked<Vec<String>> {
        Ok(self.list("roles", subject["name"].as_str().unwrap()))
    }

    fn roles_in_claims(&self, _: &str, _: &Value) -> Vec<String> {
        Vec::new()
    }

    fn configured_roles_of(&self, _: &str, _: &Object) -> Asked<Vec<String>> {
        Ok(Vec::new())
    }
}

impl People for Town {
    fn uuid_of(&self, _: &str, name: &str) -> Asked<Option<String>> {
        if name == "burning" {
            return Err(self.fault());
        }
        let found = self.vectors["people"][name].as_str();
        Ok(found.map(String::from))
    }

    fn groups_of(&self, _: &str, name: &str) -> Asked<Vec<String>> {
        Ok(self.list("groups", name))
    }
}

impl Surroundings for Town {
    fn standing_risk(&self, _: &str, _: &str) -> Asked<Option<Value>> {
        let risk = self.state.lock().unwrap().risk.clone();
        if risk == "fails" {
            return Err(self.fault());
        }
        Ok((!risk.is_null()).then_some(risk))
    }

    fn end_everything(&self, _: &str, name: &str) -> Asked<bool> {
        let mut state = self.state.lock().unwrap();
        state.seen.push(json!({ "ended": name }));
        if state.ends == "fails" {
            return Err(self.fault());
        }
        Ok(state.ends == true)
    }

    fn send_home(&self, realm: &str, name: &str, kind: &str) {
        let row = json!([realm, name, kind]);
        self.state.lock().unwrap().sent_home.push(row);
    }

    fn is_realm(&self, realm: &str) -> bool {
        realm == super::REALM
    }

    fn audit(&self, _: &str, row: Object) {
        let row = json!({ "audit": row });
        self.state.lock().unwrap().seen.push(row);
    }

    fn now(&self) -> DateTime<Utc> {
        let now = self.state.lock().unwrap().now;
        DateTime::from_timestamp_millis(now).unwrap()
    }
}

fn changed(table: &mut Table, key: &str, change: Change) {
    match change {
        Change::Keep => {}
        Change::Set(row) => {
            table.insert(key.to_string(), row);
        }
        Change::Delete => {
            table.remove(key);
        }
    }
}

impl Rows for Town {
    fn get(&self, _: &str, store: &str, key: &str) -> Asked<Option<Value>> {
        self.touch(store)?;
        let tables = self.tables.lock().unwrap();
        Ok(tables.get(store).and_then(|t| t.get(key)).cloned())
    }

    fn all(&self, _: &str, store: &str) -> Asked<Vec<(String, Value)>> {
        self.touch(store)?;
        let tables = self.tables.lock().unwrap();
        let rows = tables.get(store).cloned().unwrap_or_default();
        Ok(rows.into_iter().collect())
    }

    fn update(
        &self,
        _: &str,
        store: &str,
        key: &str,
        change: &mut dyn FnMut(Option<&Value>) -> Change,
    ) -> Asked<()> {
        self.touch(store)?;
        let mut tables = self.tables.lock().unwrap();
        let table = tables.entry(store.to_string()).or_default();
        let next = change(table.get(key));
        changed(table, key, next);
        Ok(())
    }

    fn apply(
        &self,
        _: &str,
        store: &str,
        changes: Vec<(String, Change)>,
    ) -> Asked<()> {
        self.touch(store)?;
        let mut tables = self.tables.lock().unwrap();
        let table = tables.entry(store.to_string()).or_default();
        for (key, change) in changes {
            changed(table, &key, change);
        }
        Ok(())
    }

    fn new_key(&self, _: &str) -> Asked<String> {
        let mut keys = self.keys.lock().unwrap();
        *keys += 1;
        Ok(format!("key-{:06}", *keys))
    }
}
