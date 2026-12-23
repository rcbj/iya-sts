// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this realm's credentials say about a person, as an administrator
//! reads and changes it (`admin_views.ts`'s `vcJson()`, `admin_actions.ts`'s
//! `vcAction()`), and the sweep that gives the people who are already here
//! what a changed selection asks for (`ldap_server.js`'s
//! `populateVcAttributes()`).

use std::collections::HashMap;
use std::sync::PoisonError;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::jws_alg::Hash;
use sts_directory::protected::ProtectedFields;
use sts_directory::Entry;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oid4vc::claims::{self, Row, CATALOGUE};
use sts_oid4vc::js;
use sts_registers::persona::{plain_identity_key, Persona};

use super::stores::Selection;
use super::verifier_config::{joined, list_field};
use super::Vc;
use crate::admin_api::LiveDir;

type Refusal = (ErrorCode, String);

fn text(values: Option<&Vec<String>>) -> &str {
    values
        .and_then(|all| all.first())
        .map_or("", String::as_str)
}

/// `personaKeyOf()`: the name a person is made up from. A DID or a SPIFFE ID
/// is it only where it NAMED the entry, whose `uid` is then a digest of it.
fn persona_key(entry: &Entry) -> String {
    let uid = text(entry.attributes.get("uid"));
    for (attribute, kind) in
        [("didsubject", "did"), ("spiffesubject", "spiffe")]
    {
        let id = text(entry.attributes.get(attribute));
        let named = || {
            let digest = Hash::Sha256.digest(id.as_bytes());
            let start = digest.iter().take(6);
            let start: String = start.map(|b| format!("{b:02x}")).collect();
            uid.is_empty() || uid == format!("{kind}-{start}")
        };
        if !id.is_empty() && named() {
            return id.to_string();
        }
    }
    let cn = text(entry.attributes.get("cn"));
    let name = [uid, cn].into_iter().find(|one| !one.is_empty());
    name.unwrap_or(&entry.dn).to_string()
}

/// `DN_SHAPED`: an entry named by a certificate's subject, which gets no
/// `uid` made up from it.
fn dn_shaped(name: &str) -> bool {
    name.split_once('=').is_some_and(|(kind, _)| {
        kind.starts_with(|c: char| c.is_ascii_alphabetic())
            && kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// What an entry is without, of the attributes asked for.
fn missing(entry: &Entry, rows: &[&'static Row]) -> Vec<(String, String)> {
    let without: Vec<(&Row, String)> = rows
        .iter()
        .filter(|row| !row.from.is_empty())
        .map(|row| (*row, row.ldap.to_lowercase()))
        .filter(|(_, name)| {
            entry.attributes.get(name).is_none_or(Vec::is_empty)
        })
        .collect();
    if without.is_empty() {
        return Vec::new();
    }
    let key = persona_key(entry);
    let is_dn = dn_shaped(&key);
    let persona = Persona::for_name(&plain_identity_key(&key));
    without
        .into_iter()
        .filter(|(_, name)| !(is_dn && name == "uid"))
        .map(|(row, name)| (name, js::or_empty(persona.get(row.from))))
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

/// `populateVcAttributes()`: how many people were looked at, how many of
/// them gained something, and how many values that was.
fn sweep(dir: &LiveDir, rows: &[&'static Row]) -> Result<[usize; 3], String> {
    let mut tree = dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(r) = LiveDir::realm_index(&tree, &realm::current_id()) else {
        return Ok([0; 3]);
    };
    let mut examined = 0;
    let mut without: Vec<(Entry, Vec<(String, String)>)> = Vec::new();
    for entry in tree.realms()[r].entries.values() {
        if !tree.is_person_dn(r, &entry.dn) {
            continue;
        }
        examined += 1;
        let gained = missing(entry, rows);
        if !gained.is_empty() {
            without.push((entry.clone(), gained));
        }
    }
    let (changed, mut values) = (without.len(), 0);
    let _own = ProtectedFields::enter_directory();
    for (entry, gained) in without {
        values += gained.len();
        let mut held = entry.attributes;
        for (name, value) in gained {
            held.insert(name, vec![value]);
        }
        let held: Vec<(String, Vec<String>)> = held.into_iter().collect();
        tree.put_entry(r, &entry.dn, &held, entry.origin.as_deref(), None)
            .map_err(|e| e.message)?;
    }
    Ok([examined, changed, values])
}

/// `sweepText()`.
fn sweep_text(sweep: &Json) -> String {
    if sweep["ok"] != true {
        return format!(
            " The directory could not be populated: {}",
            js::or_empty(sweep["errors"].get(0))
        );
    }
    if let Some(why) = sweep["skipped"].as_str() {
        return format!(" No directory entry was populated: {why}.");
    }
    format!(
        " Swept {} directory entry/entries; {} of them gained {} value(s).",
        sweep["examined"], sweep["changed"], sweep["values"]
    )
}

fn names(rows: &[&'static Row]) -> Vec<String> {
    rows.iter().map(|row| row.ldap.to_string()).collect()
}

/// What a change of the selection came to.
struct Selected {
    selected: Vec<String>,
    added: Vec<String>,
    removed: Vec<String>,
}

impl Vc {
    /// `populateDirectory()`.
    fn populate(&self) -> Json {
        let rows = claims::selected(&self.stores.selected());
        let wanted = names(&rows);
        if !self.shared.deps.mode.invents_claim_values() {
            return json!({
                "ok": true, "loaded": true, "examined": 0, "changed": 0,
                "values": 0, "attributes": wanted,
                "skipped": "product mode invents no claim value \
                            (mode.inventsClaimValues())",
            });
        }
        let swept = self.shared.door.act_in_turn(
            |dir| sweep(dir, &rows),
            || "the directory never held still".to_string(),
        );
        match swept {
            Ok([examined, changed, values]) => json!({
                "ok": true, "loaded": true, "examined": examined,
                "changed": changed, "values": values, "attributes": wanted,
            }),
            Err(why) => {
                tracing::error!(
                    "{}populating the directory for credential claims \
                     failed: {why}",
                    tag(codes::STS_VC_0048)
                );
                json!({
                    "ok": false, "loaded": true, "examined": 0,
                    "changed": 0, "values": 0,
                    "errors": [format!(
                        "The directory threw while being populated: {why}"
                    )],
                })
            }
        }
    }

    /// `setSelection()`.
    fn set_selection(&self, given: &[String]) -> Result<Selected, Vec<String>> {
        let (mut wanted, mut unknown) = (Vec::new(), Vec::new());
        for name in given {
            if name.trim_matches(js::is_space).is_empty() {
                continue;
            }
            match claims::listed(name) {
                Some(row) if wanted.contains(&row) => {}
                Some(row) => wanted.push(row),
                None => unknown.push(format!(
                    "There is no attribute called \"{name}\" in the \
                     catalogue."
                )),
            }
        }
        if !unknown.is_empty() {
            return Err(unknown);
        }
        let before: Vec<&'static Row> = self
            .stores
            .selected()
            .iter()
            .filter_map(|name| claims::listed(name))
            .collect();
        let not_in = |these: &[&'static Row], those: &[&'static Row]| {
            let these = these.iter().filter(|one| !those.contains(one));
            these.map(|row| row.ldap.to_string()).collect::<Vec<_>>()
        };
        let selection: Vec<String> =
            wanted.iter().map(|row| row.ldap.to_lowercase()).collect();
        let changed = Selected {
            selected: names(&claims::selected(&selection)),
            added: not_in(&wanted, &before),
            removed: not_in(&before, &wanted),
        };
        self.stores.selection.set("", Selection { selection });
        tracing::info!(
            "vc: the credential claim set is now {}. Added: {}. Removed: {}.",
            joined(&changed.selected, "(empty)"),
            joined(&changed.added, "nothing"),
            joined(&changed.removed, "nothing")
        );
        Ok(changed)
    }

    fn selected_names(&self) -> Vec<String> {
        names(&claims::selected(&self.stores.selected()))
    }

    fn select_claims(&self, given: &[String]) -> Result<Json, Vec<String>> {
        let done = self.set_selection(given)?;
        let sweep = self.populate();
        let message = format!(
            "A credential issued from now on carries {} claim(s). Added: {}. \
             Removed: {}.{}",
            done.selected.len(),
            joined(&done.added, "nothing"),
            joined(&done.removed, "nothing"),
            sweep_text(&sweep)
        );
        Ok(json!({ "ok": true, "selected": done.selected,
                   "added": done.added, "removed": done.removed,
                   "sweep": sweep, "message": message }))
    }

    fn change_claim(&self, body: &Json, adds: bool) -> Result<Json, Refusal> {
        let given = js::or_empty(body.get("attribute"));
        let given = if given.is_empty() {
            js::or_empty(body.get("name"))
        } else {
            given
        };
        let name = given.trim_matches(js::is_space);
        let act = if adds { "add" } else { "remove" };
        if name.is_empty() {
            let why = format!("Name the attribute to {act}.");
            return Err((codes::STS_ADMIN_0557, why));
        }
        let mut wanted = self.selected_names();
        let is_it = |one: &String| one.to_lowercase() == name.to_lowercase();
        let already = wanted.iter().any(is_it);
        if adds && already {
            let why = format!("\"{name}\" is already in the claim set.");
            return Err((codes::STS_ADMIN_0558, why));
        }
        if !adds && !already {
            let why = format!("\"{name}\" is not in the claim set.");
            return Err((codes::STS_ADMIN_0559, why));
        }
        if adds {
            wanted.push(name.to_string());
        } else {
            wanted.retain(|one| !is_it(one));
        }
        let done = self
            .set_selection(&wanted)
            .map_err(|why| (codes::STS_ADMIN_0556, why.join(" ")))?;
        let sweep = self.populate();
        let message = format!(
            "{} {name}. A credential issued from now on carries {} \
             claim(s).{}",
            if adds { "Added" } else { "Removed" },
            done.selected.len(),
            sweep_text(&sweep)
        );
        Ok(
            json!({ "ok": true, "selected": done.selected, "sweep": sweep,
                   "message": message }),
        )
    }

    fn reset_claims(&self) -> Result<Json, Vec<String>> {
        let done = self.set_selection(&claims::default_selection())?;
        let sweep = self.populate();
        let message = format!(
            "The claim set is the default {} attribute(s) again — the six \
             claims this issuer carried before this page existed.{}",
            done.selected.len(),
            sweep_text(&sweep)
        );
        Ok(
            json!({ "ok": true, "selected": done.selected, "sweep": sweep,
                   "message": message }),
        )
    }

    fn populate_directory(&self) -> Answered {
        let sweep = self.populate();
        let ok = sweep["ok"] == true;
        let message = format!(
            "Populated the directory for the current claim set.{}",
            sweep_text(&sweep)
        );
        let mut body = json!({ "ok": ok });
        if !ok {
            body["errors"] = sweep["errors"].clone();
        }
        body["selected"] = json!(self.selected_names());
        body["sweep"] = sweep;
        body["message"] = json!(message);
        Answered {
            status: if ok { 200 } else { 400 },
            body,
            code: (!ok).then_some(codes::STS_ADMIN_0560),
        }
    }

    /// `POST /admin-api/credential-claims/{action}`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn credential_claims_action(
        &self,
        asked: &Asked<'_>,
    ) -> Answered {
        let body = asked.body;
        let several = |why: Vec<String>| (codes::STS_ADMIN_0556, json!(why));
        let done = match asked.action {
            "select" | "replace" => {
                let mut given = list_field(body, "attribute");
                given.extend(list_field(body, "attributes"));
                self.select_claims(&given).map_err(several)
            }
            "add" | "remove" => self
                .change_claim(body, asked.action == "add")
                .map_err(|(code, why)| (code, json!([why]))),
            "defaults" => self.reset_claims().map_err(several),
            "populate" => return self.populate_directory(),
            other => Err((
                codes::STS_ADMIN_0500,
                json!([format!(
                    "Unknown action \"{other}\". The five are: select, add, \
                     remove, defaults, populate."
                )]),
            )),
        };
        match done {
            Ok(body) => Answered {
                status: 200,
                body,
                code: None,
            },
            Err((code, errors)) => Answered {
                status: 400,
                body: json!({ "ok": false, "errors": errors }),
                code: Some(code),
            },
        }
    }

    /// `GET /admin-api/credential-claims`: `vcJson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn credential_claims(&self, asked: &Asked<'_>) -> Json {
        let user = Some(js::or_empty(asked.query.get("user")))
            .filter(|one| !one.is_empty())
            .unwrap_or_else(|| "alice".to_string());
        let user: String =
            user.trim_matches(js::is_space).chars().take(64).collect();
        let user = if user.is_empty() {
            "alice".into()
        } else {
            user
        };
        let rows = claims::selected(&self.stores.selected());
        let (said, report) = self.people.report(&user, &json!({}), &rows);
        // The last row of an attribute is the one that is shown.
        let shown: HashMap<&str, &Json> = report
            .iter()
            .filter_map(|one| Some((one["ldap"].as_str()?, one)))
            .collect();
        let persona = Persona::for_name(&self.people.key_of(&user));
        let example = |row: &Row| match shown.get(row.ldap) {
            Some(one) => json!({
                "value": sts_oauth::js::string_of(Some(&one["value"])),
                "source": one["source"],
            }),
            // `description`, which says what a person has used.
            None if row.from.is_empty() => {
                json!({ "value": null, "source": "the entry's own" })
            }
            None => json!({
                "value": row.reads.write(&js::or_empty(persona.get(row.from))),
                "source": "would be generated",
            }),
        };
        let attributes: Vec<Json> = CATALOGUE
            .iter()
            .map(|row| {
                json!({
                    "ldap": row.ldap, "claim": row.claim.join("."),
                    "label": row.label, "schema": row.schema,
                    "ldpTerm": row.ldp_term,
                    "selected": rows.contains(&row),
                    "example": example(row),
                })
            })
            .collect();
        let omitted = rows.iter().filter(|row| row.ldp_term.is_empty());
        json!({
            "selected": names(&rows),
            "defaults": names(&claims::selected(&claims::default_selection())),
            "ldpOmitted": omitted.map(|row| row.ldap).collect::<Vec<_>>(),
            "attributes": attributes,
            "preview": { "user": user, "claims": {
                "claims": said, "report": report,
                "entryFound": self.people.has_entry(&user),
            } },
        })
    }
}
