// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SCIM held to Node: `scim-node.json`, written by
//! `tests/tools/scim-vectors.js` in the image that compiles the service.
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! each test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::{json, Value as Json};
use sts_directory::{Attributes, Entry};
use sts_scim::error::Thrown;
use sts_scim::filter;
use sts_scim::instance::Instance;
use sts_scim::list::{self, Params, Query};
use sts_scim::map::{self, GroupRef, Locations, MemberRef};
use sts_scim::patch::{self, Patch};
use sts_scim::realm_schema::{
    apply_to, Definition, RealmAttributes, RealmSchema, Verb,
};
use sts_scim::schema::{Direction, ResourceKind, Schemas};
use sts_scim::{discovery, js};

fn vectors() -> Option<Json> {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set; no SCIM vectors");
        return None;
    };
    let file = std::path::Path::new(&dir).join("scim-node.json");
    if !file.exists() {
        eprintln!("{} is missing; no SCIM vectors", file.display());
        return None;
    }
    Some(serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap())
}

fn rows(v: &Json) -> &[Json] {
    v.as_array().unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_default()
}

fn attributes(v: &Json) -> Attributes {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                rows(v).iter().map(|x| s(x).to_string()).collect(),
            )
        })
        .collect()
}

fn entry(v: &Json) -> Entry {
    let text = |k: &str| v[k].as_str().map(str::to_string);
    Entry {
        dn: s(&v["dn"]).to_string(),
        attributes: attributes(&v["attributes"]),
        created_at: text("createdAt"),
        modified_at: text("modifiedAt"),
        ..Entry::default()
    }
}

/// What differed, all of it at once.
#[derive(Default)]
struct Differences {
    asked: usize,
    wrong: Vec<String>,
}

impl Differences {
    fn same(&mut self, what: &str, ours: &Json, nodes: &Json) {
        self.asked += 1;
        // As text: the order of the members is part of the answer.
        let (a, b) = (ours.to_string(), nodes.to_string());
        if a != b {
            // The two texts from a little before where they part.
            let same = a.chars().zip(b.chars()).take_while(|(x, y)| x == y);
            let from = same.count().saturating_sub(60);
            let part = |t: &str| -> String {
                t.chars().skip(from).take(300).collect()
            };
            let (a, b) = (part(&a), part(&b));
            self.wrong
                .push(format!("{what} @{from}\n  rust {a}\n  node {b}"));
        }
    }

    fn done(self, what: &str) {
        eprintln!("{what}: {} compared", self.asked);
        assert!(self.asked > 0, "{what}: nothing was compared");
        assert!(
            self.wrong.is_empty(),
            "{what}: {} of {} differ\n{}",
            self.wrong.len(),
            self.asked,
            self.wrong[..self.wrong.len().min(12)].join("\n")
        );
    }
}

#[test]
fn a_value_reads_as_javascripts() {
    let Some(v) = vectors() else { return };
    let v = &v["text"];
    let mut d = Differences::default();
    for one in rows(&v["strings"]) {
        let value = &one["value"];
        d.same("String()", &json!(js::string(value)), &one["text"]);
        d.same("truthy", &json!(js::truthy(value)), &one["truthy"]);
    }
    for one in rows(&v["numbers"]) {
        let n = js::float_text(js::to_number(s(&one["text"])));
        d.same(s(&one["text"]), &json!(n), &one["number"]);
    }
    for one in rows(&v["dates"]) {
        let text = s(&one["text"]);
        let ms = js::date_ms(text);
        d.same(text, &json!(ms), &one["ms"]);
        d.same(text, &json!(ms.map(js::iso)), &one["iso"]);
        d.same(text, &json!(js::is_iso_date(text)), &one["isIso"]);
    }
    for one in rows(&v["encoded"]) {
        let ours = js::encode_uri_component(s(&one["text"]));
        d.same("encoded", &json!(ours), &one["encoded"]);
    }
    let mut words: Vec<&str> = rows(&v["words"]).iter().map(s).collect();
    words.sort_by(|a, b| js::locale_compare(a, b));
    d.same("sorted", &json!(words), &v["sorted"]);
    d.done("values");
}

#[test]
fn an_entry_and_a_resource_map_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["map"];
    let at = Locations {
        users: s(&v["locations"]["User"]).to_string(),
        groups: s(&v["locations"]["Group"]).to_string(),
    };
    let groups: Vec<GroupRef> = rows(&v["groups"])
        .iter()
        .map(|g| GroupRef {
            dn: s(&g["dn"]).to_string(),
            cn: s(&g["cn"]).to_string(),
            id: s(&g["id"]).to_string(),
        })
        .collect();
    let members: Vec<MemberRef> = rows(&v["members"])
        .iter()
        .map(|m| MemberRef {
            dn: s(&m["dn"]).to_string(),
            id: s(&m["id"]).to_string(),
            is_group: s(&m["kind"]) == "group",
            present: m["present"] == true,
        })
        .collect();
    let mut d = Differences::default();
    for one in rows(&v["users"]) {
        let e = entry(&one["entry"]);
        let ours = map::to_scim_user(&e, &groups, &at, s(&one["rdnName"]));
        d.same(&e.dn, &ours, &one["resource"]);
    }
    for one in rows(&v["groupResources"]) {
        let e = entry(&one["entry"]);
        let ours = map::to_scim_group(&e, &members, &at);
        d.same(&e.dn, &ours, &one["resource"]);
    }
    for (name, convert) in [
        (
            "fromUsers",
            map::from_scim_user as fn(&Json, &Attributes) -> _,
        ),
        ("fromGroups", map::from_scim_group),
    ] {
        for one in rows(&v[name]) {
            let ours = convert(&one["resource"], &attributes(&one["existing"]));
            let ours = json!({
                "attributes": ours.attributes, "errors": ours.errors });
            d.same(
                &format!("{name} {}", one["resource"]),
                &ours,
                &one["answer"],
            );
        }
    }
    for one in rows(&v["pruned"]) {
        d.same("pruned", &map::prune(&one["resource"]), &one["pruned"]);
    }
    let mapping = map::Mapping::get().describe();
    d.same("mapping", &mapping, &v["mapping"]);
    d.done("mapping");
}

#[test]
fn a_null_among_values_is_refused() {
    let asked = json!({ "userName": "a", "emails": [null] });
    let answer = map::from_scim_user(&asked, &Attributes::new());
    assert_eq!(
        answer.errors,
        ["emails holds a null, which is not a value."]
    );
}

struct Realm {
    definitions: Vec<Definition>,
    required: Option<Vec<String>>,
}

impl RealmAttributes for Realm {
    fn definitions(&self) -> Vec<Definition> {
        self.definitions.clone()
    }

    fn required(&self) -> Option<Vec<String>> {
        self.required.clone()
    }

    fn check_values(
        &self,
        name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        if values.iter().any(|v| v == "refused") {
            return Err(format!("refused is not a value of {name}"));
        }
        Ok(values.iter().map(|v| v.trim().to_string()).collect())
    }
}

fn realm_of(one: &Json) -> Realm {
    Realm {
        definitions: rows(&one["definitions"])
            .iter()
            .map(|d| Definition {
                name: s(&d["name"]).to_string(),
                label: s(&d["label"]).to_string(),
                syntax: s(&d["syntax"]).to_string(),
                multi: d["multi"] == true,
                description: s(&d["description"]).to_string(),
            })
            .collect(),
        required: one["required"]
            .as_array()
            .map(|list| list.iter().map(|x| s(x).to_string()).collect()),
    }
}

#[test]
fn a_realm_publishes_its_schemas_as_nodes() {
    let Some(v) = vectors() else { return };
    let mut d = Differences::default();
    for one in rows(&v["realm"]) {
        let realm = realm_of(one);
        let schema = RealmSchema::read(&realm);
        let about = format!("{} {}", realm.definitions.len(), one["required"]);
        d.same(&about, &discovery::schemas(&schema), &one["schemas"]);
        d.same(&about, &discovery::resource_types(&schema), &one["types"]);
        let user = s(&v["urns"]["user"]);
        let single = discovery::schema(&schema, user).unwrap();
        d.same(&about, &single, &one["single"]);
        for case in rows(&one["toScim"]) {
            let ours = schema.to_scim(&attributes(&case["attributes"]));
            d.same(&about, &json!(ours), &case["answer"]);
        }
        for case in rows(&one["fromScim"]) {
            let verb = match s(&case["verb"]) {
                "POST" => Verb::Create,
                "PUT" => Verb::Replace,
                _ => Verb::Modify,
            };
            let raw = Some(&case["raw"]).filter(|r| !r.is_null());
            let answer = schema.from_scim(&case["data"], verb, raw, &realm);
            let mut held = Attributes::new();
            held.insert("Badge".to_string(), vec!["old".to_string()]);
            held.insert("keep".to_string(), vec!["k".to_string()]);
            let ours = match answer {
                Err(e) => json!({ "error": e }),
                Ok(None) => Json::Null,
                Ok(Some(c)) => {
                    apply_to(&mut held, &c);
                    let values: serde_json::Map<String, Json> = c
                        .values
                        .iter()
                        .map(|(k, v)| (k.clone(), json!(v)))
                        .collect();
                    json!({ "window": c.window, "values": values })
                }
            };
            let about = format!("{about} {} {}", case["verb"], case["data"]);
            d.same(&about, &ours, &case["answer"]);
            d.same(&about, &json!(held), &case["applied"]);
        }
    }
    d.done("realm schemas");
}

/// An outcome as the tool writes one. A sentence the engine made is not
/// compared, only that the step failed that way.
fn outcome(answer: Result<Json, Thrown>) -> Json {
    match answer {
        Ok(v) => json!({ "ok": v }),
        Err(Thrown::Type(text)) => json!({ "crashed": text }),
        Err(Thrown::Scim(e)) => json!({
            "status": e.status,
            "scimType": e.scim_type.map(|t| t.as_str()),
            "detail": e.detail,
            "code": e.code.map(|c| c.as_str()),
        }),
    }
}

fn settled(v: &Json) -> Json {
    if v.get("crashed").is_some() {
        return json!("crashed");
    }
    let mut v = v.clone();
    if let Some((head, _)) = s(&v["detail"]).split_once("resources here: ") {
        v["detail"] = json!(head);
    }
    // The sentences that are the engine's own, and this crate's for them.
    let detail = s(&v["detail"])
        .replace(
            "Cannot read properties of undefined (reading 'filter')",
            "There are no values to remove from",
        )
        .to_string();
    if !detail.is_empty() {
        v["detail"] = json!(detail);
    }
    if let Some(held) = v.get("ok").filter(|h| h.is_object()) {
        v = json!({ "ok": map::prune(held) });
    }
    v
}

#[test]
fn filters_answer_as_nodes() {
    let Some(v) = vectors() else { return };
    let v = &v["filter"];
    let people = rows(&v["people"]);
    let user = Schemas::built_in().of(ResourceKind::User);
    let mut d = Differences::default();
    for one in rows(&v["evaluated"]) {
        let text = s(&one["filter"]);
        let params = Params {
            filter: Some(text.to_string()),
            ..Params::default()
        };
        let ours = Query::many(&params)
            .and_then(|q| list::keep(q.filter.as_ref(), people, user))
            .map(|kept| {
                kept.iter().map(|at| people[*at]["id"].clone()).collect()
            });
        d.same(text, &settled(&outcome(ours)), &settled(&one["answer"]));
    }
    for one in rows(&v["projected"]) {
        let (name, text) = (s(&one["name"]), s(&one["text"]));
        let who = people.iter().find(|p| p["id"] == one["id"]).unwrap();
        let read = if name == "attributes" {
            filter::wanted(text)
        } else {
            filter::unwanted(text)
        };
        let ours = read.and_then(|f| {
            Instance::new(user, who, Direction::Out, Some(&f))
                .map(Instance::into_value)
        });
        let about = format!("{name}={text} {}", one["id"]);
        d.same(&about, &settled(&outcome(ours)), &settled(&one["answer"]));
    }
    d.done("filters");
}

#[test]
fn a_patch_does_what_nodes_does() {
    let Some(v) = vectors() else { return };
    let v = &v["patch"];
    let people = rows(&v["people"]);
    let user = Schemas::built_in().of(ResourceKind::User);
    let mut d = Differences::default();
    for one in rows(&v["cases"]) {
        // A `replace` with no value: Node writes the text "undefined" into
        // the list and refuses the resource; here the operation is refused.
        let op = &one["body"]["Operations"][0];
        if op["path"] == "schemas"
            && op["op"] == "replace"
            && op.get("value").is_none()
        {
            continue;
        }
        let who = &people[one["source"].as_u64().unwrap() as usize];
        let body = (one["absent"] != true)
            .then(|| patch::normalise(user, one["body"].clone()));
        let source = Instance::new(user, who, Direction::Out, None).unwrap();
        let mut differs = Json::Null;
        let ours = Patch::read(body.as_ref())
            .and_then(|p| p.apply(&source))
            .and_then(|t| {
                let again =
                    Instance::new(user, &t.to_value(), Direction::Both, None)?;
                differs = json!(again.differs(&source));
                Instance::new(user, &t.to_value(), Direction::Out, None)
                    .map(Instance::into_value)
            });
        let about = format!("{} {}", who["id"], one["body"]);
        d.same(&about, &settled(&outcome(ours)), &settled(&one["answer"]));
        d.same(&format!("differs {about}"), &differs, &one["differs"]);
    }
    d.done("patches");
}
