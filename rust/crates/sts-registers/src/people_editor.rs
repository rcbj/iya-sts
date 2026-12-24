// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ADMINISTRATOR'S EDIT OF A PERSON'S ATTRIBUTES (`ldap/person_editor.ts`
//! and `updatePersonFields()`): one attribute set, added to or taken from,
//! or several saved at once.
//!
//! What may be edited is the schema's attributes, the credential
//! catalogue's, the realm's own and the policies a person names; what a door
//! of its own writes is refused with that door's name. A save of several is
//! ALL OR NOTHING: each change is decided against the entry as the ones
//! before it leave it, and the entry is written once, with all of them.
//!
//! The rows of the audit log name the attribute and the act, and never the
//! value: it is personal data, and the directory is where it is kept.

use serde_json::{json, Map, Value};
use sts_core::errors::codes;

use super::{refused, refused_by, People};
use crate::applications::actions::{
    application_fields_from, empty_list_boxes_in, empty_list_boxes_sentence,
    fields_covered_by,
};
use crate::js;
use crate::outcome::Outcome;
use crate::persona::{
    editor_view, find_row, normal_value, withheld_view, withheld_why,
    EditableRow,
};
use crate::port::{Marked, PolicyRefusal};

const SHOWN_NAME: usize = 64;
const SHOWN_VALUE: usize = 80;

/// A person's entry, as the editor reads it: the values by the lower-cased
/// attribute, and the attributes its DN is named by.
#[derive(Debug, Clone, Default)]
pub struct EditedPerson {
    pub dn: String,
    pub attributes: Map<String, Value>,
    pub naming: Vec<String>,
}

impl EditedPerson {
    fn values(&self, name: &str) -> Vec<String> {
        js::strings(self.attributes.get(&name.to_lowercase()))
    }
}

/// The directory and the realm's policies, as an edit asks them.
pub trait PersonEditing: Send + Sync {
    /// The person a username, a DN or a subject names.
    fn locate(&self, key: &str) -> Option<EditedPerson>;
    /// What may be edited here now: the realm's own attributes included, and
    /// a policy reference with the policies there are to name.
    fn rows(&self) -> Vec<EditableRow>;
    /// What the realm's attribute policy requires of this person, whether it
    /// is enforced here or not.
    fn required(&self, person: &EditedPerson) -> Vec<String>;
    /// Why this person may not name a policy in this attribute.
    fn holder_refusal(
        &self,
        attribute: &str,
        person: &EditedPerson,
    ) -> Option<PolicyRefusal>;
    /// Why the realm's attribute policy refuses an edit that takes a value
    /// away; `whole` is the entry as the edit leaves it.
    fn edit_refusal(
        &self,
        before: &Map<String, Value>,
        after: &Map<String, Value>,
        whole: &Map<String, Value>,
    ) -> Option<String>;
    /// A value in the form the directory stores it.
    fn stored_form(&self, attribute: &str, value: &str) -> String;
    /// Why the directory would not store these values of one attribute.
    fn value_refusal(
        &self,
        dn: &str,
        attribute: &str,
        values: &[String],
    ) -> Option<PolicyRefusal>;
    /// Writes each attribute whole, an empty list a clear, all of them or
    /// none. False where the entry is nobody's any more.
    fn write(
        &self,
        dn: &str,
        changes: &[(String, Vec<String>)],
    ) -> Result<bool, PolicyRefusal>;
}

/// The three edits of one attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Set,
    Add,
    Remove,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Set => "set",
            Mode::Add => "add",
            Mode::Remove => "remove",
        }
    }
}

/// One edit, decided: what the attribute holds after it.
struct Edit {
    name: String,
    mode: Mode,
    after: Vec<String>,
}

/// Who edits, and by which door.
#[derive(Clone, Copy)]
struct By<'a> {
    actor: &'a str,
    via: &'a str,
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn no(code: sts_core::errors::ErrorCode, why: String) -> Marked {
    Marked {
        value: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

fn denied(refusal: PolicyRefusal) -> Marked {
    no(refusal.code, refusal.message)
}

fn named_in(body: &Value) -> String {
    let user = js::or_empty(body.get("user"));
    let named = if user.is_empty() {
        js::or_empty(body.get("username"))
    } else {
        user
    };
    js::trim(&named).to_string()
}

fn nobody_named() -> Outcome {
    refused(
        codes::STS_ADMIN_0518,
        vec!["Name the person in `user`.".to_string()],
    )
}

fn no_person(who: &str) -> Marked {
    no(
        codes::STS_LDAP_0102,
        format!(
            "There is no person called \"{}\" in this realm's directory.",
            js::slice_utf16(who, SHOWN_VALUE)
        ),
    )
}

fn one_member(name: &str, values: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert(name.to_string(), json!(values));
    out
}

// What the attribute holds after the edit, or why it is refused.
fn applied(
    row: &EditableRow,
    mode: Mode,
    value: &str,
    before: &[String],
) -> Result<Vec<String>, Marked> {
    let shown = js::slice_utf16(value, SHOWN_VALUE);
    let held = before.iter().any(|one| same(one, value));
    match mode {
        Mode::Set if value.is_empty() => Ok(Vec::new()),
        Mode::Set => Ok(vec![value.to_string()]),
        Mode::Add if held => Err(no(
            codes::STS_LDAP_0107,
            format!("{} already holds \"{shown}\".", row.name),
        )),
        Mode::Add => {
            let mut after = before.to_vec();
            after.push(value.to_string());
            Ok(after)
        }
        Mode::Remove if !held => Err(no(
            codes::STS_LDAP_0108,
            format!("{} does not hold \"{shown}\".", row.name),
        )),
        Mode::Remove => {
            let kept = before.iter().filter(|one| !same(one, value));
            Ok(kept.cloned().collect())
        }
    }
}

fn not_edited(rows: &[EditableRow], name: &str) -> Marked {
    let why = match withheld_why(name) {
        Some((name, why)) => format!("{name} is not edited here. {why}"),
        None => format!(
            "A person here has no attribute called \"{}\" that this editor \
             changes. The {} it does are listed on the person's page and \
             under `attributeEditor` in GET /admin-api/users?user=; \
             credentials, group memberships and what this service records \
             about sign-ins are not among them.",
            js::slice_utf16(name, SHOWN_NAME),
            rows.len()
        ),
    };
    no(codes::STS_LDAP_0103, why)
}

fn named_by(person: &EditedPerson, row: &EditableRow) -> bool {
    person.naming.contains(&row.name.to_lowercase())
}

impl People {
    /// `editorFor(key)`: each attribute that is edited here with what the
    /// entry holds of it, and what is not edited and by which door it is;
    /// `None` for nobody.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn editor_for(&self, key: &str) -> Option<Value> {
        let editing = &self.deps.editing;
        let person = editing.locate(key)?;
        let first = |name: &str| {
            person.values(name).into_iter().next().unwrap_or_default()
        };
        let named = |key: &str| {
            person.naming.iter().any(|n| n == key).then(|| {
                format!(
                    "The entry is named by it ({}), so an edit would leave \
                     the DN and the entry disagreeing.",
                    person.dn
                )
            })
        };
        let attributes = editor_view(
            &editing.rows(),
            |key| person.values(key),
            &editing.required(&person),
            named,
        );
        Some(json!({
            "dn": person.dn, "attributes": attributes,
            "withheld": withheld_view(), "mail": first("mail"),
            "pseudonyms": person.values("stsPseudonym"),
            "pseudonymPending": first("stsPseudonymVerifyAddress"),
        }))
    }

    /// The act a word names, or None where it is not one of these.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn attribute_act(
        &self,
        action: &str,
        body: &Value,
        via: &str,
        actor: &str,
    ) -> Option<Outcome> {
        let mode = match action {
            "set-attribute" => Mode::Set,
            "add-attribute" => Mode::Add,
            "remove-attribute" => Mode::Remove,
            "update-fields" => {
                return Some(self.update_fields(body, By { actor, via }));
            }
            _ => return None,
        };
        Some(self.edit_one(mode, body, By { actor, via }))
    }

    // `update()`'s checks, in its order: nothing is written.
    fn decided(
        &self,
        person: &EditedPerson,
        rows: &[EditableRow],
        attribute: &str,
        mode: Mode,
        value: &str,
    ) -> Result<Edit, Marked> {
        let editing = &self.deps.editing;
        let Some(row) = find_row(rows, attribute) else {
            return Err(not_edited(rows, attribute));
        };
        if named_by(person, row) {
            return Err(no(
                codes::STS_LDAP_0104,
                format!(
                    "{} names this entry ({}), so it is not edited here: \
                     the DN and the entry would disagree.",
                    row.name, person.dn
                ),
            ));
        }
        if mode == Mode::Add && !row.multi {
            return Err(no(
                codes::STS_LDAP_0105,
                format!(
                    "{} holds one value, so it is set rather than added to.",
                    row.name
                ),
            ));
        }
        let value = normal_value(row, value).map_err(|why| {
            no(
                codes::STS_LDAP_0106,
                format!("The value for {} {why}.", row.name),
            )
        })?;
        let value = if value.is_empty() {
            value
        } else {
            editing.stored_form(&row.name, &value)
        };
        if mode != Mode::Set && value.is_empty() {
            let why = format!("Name the value to {}.", mode.name());
            return Err(no(codes::STS_LDAP_0106, why));
        }
        if let Some(choices) = &row.choices {
            if let Some(why) = sts_policy::selection::reference_problem(
                &json!(value),
                Some(choices),
                &row.name,
            ) {
                return Err(no(codes::STS_LDAP_0106, why));
            }
            let refusal = editing.holder_refusal(&row.name, person);
            if let Some(refusal) = refusal.filter(|_| !value.is_empty()) {
                return Err(denied(refusal));
            }
        }
        let before = person.values(&row.name);
        let after = applied(row, mode, &value, &before)?;
        if row.must && after.is_empty() {
            return Err(no(
                codes::STS_LDAP_0109,
                format!(
                    "{} is required of every person by the schema (RFC 4519 \
                     3.12), so it cannot be left empty. Set another value \
                     instead.",
                    row.name
                ),
            ));
        }
        let key = row.name.to_lowercase();
        let mut whole = person.attributes.clone();
        whole.insert(key.clone(), json!(after));
        let (was, is) = (one_member(&key, &before), one_member(&key, &after));
        if let Some(why) = editing.edit_refusal(&was, &is, &whole) {
            return Err(no(codes::STS_LDAP_0164, why));
        }
        Ok(Edit {
            name: row.name.clone(),
            mode,
            after,
        })
    }

    // One row of the audit log for one edit, kept or refused at the write.
    fn edit_row(
        &self,
        by: By<'_>,
        dn: &str,
        edit: &Edit,
        code: Option<sts_core::errors::ErrorCode>,
    ) {
        let mut row = json!({
            "category": "admin", "action": "admin.user.attribute",
            "actor": by.actor, "target": dn,
            "outcome": if code.is_some() { "failure" } else { "success" },
            "summary": format!("{}{} {} on {dn}",
                if code.is_some() { "could not " } else { "" },
                edit.mode.name(), edit.name),
            "detail": { "attribute": edit.name, "mode": edit.mode.name(),
                        "values": edit.after.len(), "via": by.via } });
        if let Some(code) = code {
            row["errorCode"] = json!(code.as_str());
        }
        self.deps.audit.record(&row);
    }

    // Writes what the edits come to, once; the refusal is the directory's.
    fn kept(
        &self,
        by: By<'_>,
        dn: &str,
        edits: &[Edit],
        changes: &[(String, Vec<String>)],
    ) -> Result<(), Marked> {
        let refusal = match self.deps.editing.write(dn, changes) {
            Ok(true) => None,
            Ok(false) => Some(PolicyRefusal {
                code: codes::STS_LDAP_0110,
                message: format!(
                    "The directory did not store the change to {} on {dn}.",
                    edits.first().map_or("", |e| e.name.as_str())
                ),
            }),
            Err(refusal) => Some(refusal),
        };
        for edit in edits {
            self.edit_row(by, dn, edit, refusal.as_ref().map(|r| r.code));
        }
        refusal.map_or(Ok(()), |r| Err(denied(r)))
    }

    fn edit_one(&self, mode: Mode, body: &Value, by: By<'_>) -> Outcome {
        let who = named_in(body);
        if who.is_empty() {
            return nobody_named();
        }
        match self.one_edit(&who, mode, body, by) {
            Ok(answer) => Outcome::ok(answer),
            Err(no) => refused_by(codes::STS_ADMIN_0819, no),
        }
    }

    fn one_edit(
        &self,
        who: &str,
        mode: Mode,
        body: &Value,
        by: By<'_>,
    ) -> Result<Value, Marked> {
        let editing = &self.deps.editing;
        let rows = editing.rows();
        let asked = js::or_empty(body.get("attribute"));
        let asked = js::trim(&asked);
        if find_row(&rows, asked).is_none() {
            return Err(not_edited(&rows, asked));
        }
        let person = editing.locate(who).ok_or_else(|| no_person(who))?;
        let value = js::unless_null(body.get("value"));
        let edit = self.decided(&person, &rows, asked, mode, &value)?;
        let changes = [(edit.name.to_lowercase(), edit.after.clone())];
        let dn = &person.dn;
        self.kept(by, dn, std::slice::from_ref(&edit), &changes)?;
        let name = &edit.name;
        let quoted: Vec<String> =
            edit.after.iter().map(|v| format!("\"{v}\"")).collect();
        let message = if quoted.is_empty() {
            format!("{name} was removed from {dn}.")
        } else {
            format!("{name} on {dn} is now {}.", quoted.join(", "))
        };
        Ok(json!({ "ok": true, "dn": dn, "attribute": name,
            "mode": mode.name(), "values": edit.after, "message": message }))
    }

    fn update_fields(&self, body: &Value, by: By<'_>) -> Outcome {
        let who = named_in(body);
        if who.is_empty() {
            return nobody_named();
        }
        let empty = empty_list_boxes_in(body);
        if !empty.is_empty() {
            return refused(
                codes::STS_ADMIN_0834,
                vec![empty_list_boxes_sentence(&empty)],
            );
        }
        let editing = &self.deps.editing;
        let Some(person) = editing.locate(&who) else {
            return refused_by(codes::STS_LDAP_0102, no_person(&who));
        };
        let given = application_fields_from(body);
        let covered = fields_covered_by(body);
        if covered.is_empty() {
            return refused(
                codes::STS_ADMIN_0838,
                vec!["Name the attributes to change in `fields`: each member \
                      an attribute, a string or an array of strings; empty \
                      clears it."
                    .to_string()],
            );
        }
        let rows = editing.rows();
        let unsaved = |mut errors: Vec<String>| {
            errors.insert(
                0,
                "Nothing was saved, because part of it was refused:".into(),
            );
            let mut out = refused(codes::STS_ADMIN_0839, errors);
            out.answer["changed"] = json!([]);
            out
        };
        // Each attribute asked for that is edited here and changes, and what
        // it is to hold.
        let mut wanted: Vec<(&EditableRow, Vec<String>)> = Vec::new();
        let (mut early, mut errors) = (Vec::new(), Vec::new());
        for asked in &covered {
            let Some(row) = find_row(&rows, asked) else {
                let no = not_edited(&rows, asked);
                errors.extend(js::strings(no.value.get("errors")));
                continue;
            };
            let values = given.get(asked).or_else(|| given.get(&row.name));
            let values = match values {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(all)) => all.clone(),
                Some(one) => vec![one.clone()],
            };
            let mut holds: Vec<String> = Vec::new();
            for one in &values {
                let one = js::trim(&js::string(one)).to_string();
                if !one.is_empty() && !holds.iter().any(|h| same(h, &one)) {
                    holds.push(one);
                }
            }
            let now = person.values(&row.name);
            if now.len() == holds.len() && now.iter().all(|v| holds.contains(v))
            {
                continue;
            }
            if named_by(&person, row) {
                early.push(format!(
                    "{} is not edited here. The entry is named by it ({}), \
                     so an edit would leave the DN and the entry \
                     disagreeing.",
                    row.name, person.dn
                ));
            } else if !row.multi && holds.len() > 1 {
                early.push(format!(
                    "{} holds one value, and {} were given.",
                    row.name,
                    holds.len()
                ));
            } else {
                wanted.push((row, holds));
            }
        }
        if !early.is_empty() {
            return unsaved(early);
        }
        // The entry as the changes so far leave it.
        let mut working = person.clone();
        let mut edits: Vec<Edit> = Vec::new();
        let mut changes: Vec<(String, Vec<String>)> = Vec::new();
        for (row, holds) in &wanted {
            let key = row.name.to_lowercase();
            let now = working.values(&key);
            // A list's new values go in before the old ones come out, so
            // one that may not be empty never is in between.
            let steps: Vec<(Mode, String)> =
                if !row.multi || (holds.len() <= 1 && now.is_empty()) {
                    let one = holds.first().cloned().unwrap_or_default();
                    vec![(Mode::Set, one)]
                } else {
                    let missing = |of: &[String], from: &[String]| {
                        of.iter()
                            .filter(|v| !from.iter().any(|h| same(h, v)))
                            .cloned()
                            .collect::<Vec<_>>()
                    };
                    let added = missing(holds, &now);
                    let gone = missing(&now, holds);
                    added
                        .into_iter()
                        .map(|v| (Mode::Add, v))
                        .chain(gone.into_iter().map(|v| (Mode::Remove, v)))
                        .collect()
                };
            for (mode, value) in steps {
                let done = self
                    .decided(&working, &rows, &row.name, mode, &value)
                    .and_then(|edit| {
                        let refusal = editing.value_refusal(
                            &person.dn,
                            &key,
                            &edit.after,
                        );
                        refusal.map_or(Ok(edit), |r| Err(denied(r)))
                    });
                match done {
                    Ok(edit) => {
                        let after = json!(edit.after);
                        working.attributes.insert(key.clone(), after);
                        edits.push(edit);
                    }
                    Err(no) => {
                        errors.extend(js::strings(no.value.get("errors")));
                    }
                }
            }
            changes.push((key.clone(), working.values(&key)));
        }
        if !errors.is_empty() {
            return unsaved(errors);
        }
        if !changes.is_empty() {
            if let Err(no) = self.kept(by, &person.dn, &edits, &changes) {
                return unsaved(js::strings(no.value.get("errors")));
            }
        }
        let changed: Vec<&str> =
            wanted.iter().map(|(row, _)| row.name.as_str()).collect();
        let message = if changed.is_empty() {
            "Nothing changed: every field already held what was submitted."
                .to_string()
        } else {
            format!(
                "Saved {} attribute(s) of {who}: {}.",
                changed.len(),
                changed.join(", ")
            )
        };
        Outcome::ok(json!({ "ok": true, "changed": changed, "user": who,
                            "message": message }))
    }
}
