// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGISTERS AS THE DIRECTORY HOLDS THEM: `GET /admin-api/ldap/`
//! `applications`, `roles`, `policies` and `peps`
//! (`ldap_server.js`'s `ldapApplicationsView()` and its three siblings).
//!
//! Each is one container read through the directory's index of it, a page
//! of its entries with every stored credential masked, and what the
//! register says about itself, which is Node's own words
//! (`tables/admin_api.json`, `directoryPages`).
//!
//! NOT PORTED: the liveness a remote PEP last reported to this process,
//! laid over its entry: the PEP register is not in this runtime.

use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_registers::applications::store::StoredApplication;

use super::views::{text_of, Views, MASK};

/// What differs between the four.
struct Register {
    name: &'static str,
    ceiling: &'static str,
    enabled: Option<&'static str>,
}

fn register(name: &str) -> Option<Register> {
    let (name, ceiling, enabled) = match name {
        "applications" => ("applications", "applications.max", None),
        "roles" => ("roles", "roles.maxRoles", None),
        "policies" => ("policies", "xacml.maxPolicies", Some("xacmlEnabled")),
        "peps" => ("peps", "xacml.maxPeps", Some("xacmlPepEnabled")),
        _ => return None,
    };
    Some(Register {
        name,
        ceiling,
        enabled,
    })
}

fn values(value: &Json) -> Vec<&Json> {
    match value {
        Json::Array(all) => all.iter().collect(),
        one => vec![one],
    }
}

fn said(value: &Json) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_string)
}

/// The name, the DN, or a value of any attribute whose values are shown: a
/// search over a masked one would tell what it holds.
fn matches(row: &Json, handles: &[&str], needle: &str) -> bool {
    let model = sts_directory::DirectoryModel::get();
    handles
        .iter()
        .any(|k| said(&row[*k]).to_lowercase().contains(needle))
        || row["attributes"].as_object().is_some_and(|all| {
            all.iter()
                .filter(|(name, _)| !model.is_secret(&name.to_lowercase()))
                .any(|(_, held)| {
                    values(held)
                        .iter()
                        .any(|v| said(v).to_lowercase().contains(needle))
                })
        })
}

/// `DirectorySecrets.withoutSecrets(row)`.
fn without_secrets(mut row: Json) -> Json {
    fn mask(bag: &mut Json) {
        let model = sts_directory::DirectoryModel::get();
        let Some(bag) = bag.as_object_mut() else {
            return;
        };
        for (name, held) in bag.iter_mut() {
            if !model.is_secret(&name.to_lowercase()) {
                continue;
            }
            match held {
                Json::Array(all) => {
                    all.iter_mut().for_each(|one| *one = json!(MASK));
                }
                Json::Null => {}
                Json::String(s) if s.is_empty() => {}
                other => *other = json!(MASK),
            }
        }
    }
    for bag in ["attributes", "fields"] {
        if row.get(bag).is_some() {
            mask(&mut row[bag]);
        }
    }
    if row["entry"]["attributes"].is_object() {
        mask(&mut row["entry"]["attributes"]);
    }
    row
}

fn holds(row: &Json, attribute: &str) -> Option<String> {
    row["attributes"]
        .as_object()?
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .and_then(|(_, held)| values(held).first().map(|v| said(v)))
        .filter(|v| !v.is_empty())
}

impl Views {
    /// `directoryPageJson(name, req)`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub(super) fn directory_page(
        &self,
        name: &str,
        asked: &Asked<'_>,
    ) -> Option<Json> {
        let page = register(name)?;
        let wanted = text_of(asked.query, "q").trim().to_string();
        let needle = wanted.to_lowercase();
        let realm_id = realm::current_id();
        let (base, held) = self.dir.with(|t| {
            let r = t.realms().iter().position(|x| x.id == realm_id)?;
            let held: Vec<Json> = if page.name == "applications" {
                Vec::new()
            } else {
                t.in_container(r, page.name)
                    .into_iter()
                    .map(|e| {
                        let mut row = StoredApplication::of(e).to_json();
                        let cn = e
                            .attributes
                            .get("cn")
                            .and_then(|v| v.first())
                            .cloned()
                            .unwrap_or_else(|| {
                                let rdn = e.dn.split(',').next();
                                let rdn = rdn.unwrap_or("");
                                match rdn.get(..3) {
                                    Some(p)
                                        if p.eq_ignore_ascii_case("cn=") =>
                                    {
                                        rdn[3..].to_string()
                                    }
                                    _ => rdn.to_string(),
                                }
                            });
                        row["name"] = json!(cn);
                        row
                    })
                    .collect()
            };
            Some((t.realms()[r].base.clone(), held))
        })?;
        let (all, handles) = if page.name == "applications" {
            (self.apps.list(), &["identifier", "name", "dn"][..])
        } else {
            (held, &["name", "dn"][..])
        };
        let count = all.len();
        let mut out = Map::new();
        out.insert("baseDn".into(), json!(base));
        out.insert(
            "container".into(),
            json!(format!("ou={},{base}", page.name)),
        );
        out.insert("count".into(), json!(count));
        out.insert(
            "max".into(),
            json!(self.settings.value_of(page.ceiling).as_int()),
        );
        if let Some(switch) = page.enabled {
            let on = all
                .iter()
                .filter(|row| holds(row, switch).as_deref() != Some("FALSE"))
                .count();
            out.insert("enabledCount".into(), json!(on));
        }
        if page.name == "policies" {
            // Two kinds and two ceilings: the administrators' own, and
            // applications' own.
            let theirs = all
                .iter()
                .filter(|row| holds(row, "xacmlApplication").is_some())
                .count();
            out.insert("ownCount".into(), json!(count - theirs));
            out.insert("applicationCount".into(), json!(theirs));
            out.insert(
                "applicationMax".into(),
                json!(self
                    .settings
                    .value_of("xacml.maxApplicationPolicies")
                    .as_int()),
            );
        }
        let filtered: Vec<Json> = all
            .into_iter()
            .filter(|row| needle.is_empty() || matches(row, handles, &needle))
            .collect();
        let paging = Paging::of(
            asked.query,
            filtered.len(),
            Options {
                noun: page.name,
                ..Options::default()
            },
        );
        let shown: Vec<Json> = paging
            .slice(&filtered)
            .into_iter()
            .map(|row| without_secrets(row.clone()))
            .collect();
        out.insert("matched".into(), json!(filtered.len()));
        out.insert("shown".into(), json!(shown.len()));
        out.insert(
            "filter".into(),
            json!({ "q": if wanted.is_empty() { Json::Null }
                         else { json!(wanted) } }),
        );
        for (name, value) in [
            ("page", json!(paging.page)),
            ("pages", json!(paging.pages)),
            ("perPage", json!(paging.per_page)),
            ("firstRow", json!(paging.first_row)),
            ("lastRow", json!(paging.last_row)),
            ("paging", paging.to_json()),
            (page.name, json!(shown)),
        ] {
            out.insert(name.into(), value);
        }
        let words = &sts_mgmt_api::tables::tables().directory_pages[page.name];
        for (name, value) in words.as_object().into_iter().flatten() {
            out.insert(name.clone(), value.clone());
        }
        Some(Json::Object(out))
    }
}
