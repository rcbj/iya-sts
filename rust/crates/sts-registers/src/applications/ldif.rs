// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN APPLICATION AS AN LDIF FILE, OUT AND BACK IN (#546):
//! `exportApplicationLdif()` and `importApplicationLdif()`.
//!
//! The file holds one RFC 2849 record: the application's declared
//! attributes, and nothing this service recorded about its use. Its
//! credentials are left out unless asked for, and then they are in the
//! clear, a file sealed under this process's key opening nowhere else; one
//! that will not open refuses the whole export. An import goes through the
//! create, never overwrites, and refuses by name what a create would not
//! take.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use sts_core::errors::codes;
use sts_store::ldif::{from_ldif, to_ldif};
use sts_store::model::StoredEntry;

use super::checks::{seal_label_of, SEALED_FIELDS};
use super::read::WITHHELD_FIELDS;
use super::record::{iso_string, values_of};
use super::secrets::SecretRecord;
use super::tables::Tables;
use super::write::How;
use super::{refused, ApplicationRegistry, Marked};

/// `PORTABLE_CREDENTIALS`: what an export may carry and an import write.
const PORTABLE: [&str; 10] = [
    "oauthClientSecret",
    "appRegistrationAccessToken",
    "oauthAssertionPrivateKey",
    "oauthSamlAssertionPrivateKey",
    "didPrivateKeys",
    "secretDestCredential",
    "gnapSymmetricKey",
    "scimClientPassword",
    "scimClientOAuthClientSecret",
    "scimClientTlsPrivateKey",
];

/// `LDIF_NAMING`: written by the create itself.
const NAMING: [&str; 4] = [
    "appIdentifier",
    "appName",
    "appAllowedProtocol",
    "description",
];

/// `LDIF_STRUCTURAL`: read past, the create writing its own.
const STRUCTURAL: [&str; 5] = [
    "objectclass",
    "cn",
    "entrydn",
    "createtimestamp",
    "modifytimestamp",
];

/// A name a file may have: every run of anything else is one underscore.
#[tracing::instrument(level = "debug")]
pub fn file_name_of(label: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in label.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
            gap = false;
        } else if !gap {
            out.push('_');
            gap = true;
        }
    }
    out + ".ldif"
}

/// The members a file is answered with (`files`), which the console saves.
#[tracing::instrument(level = "debug", skip(ldif))]
pub fn file_member(name: &str, ldif: &str) -> Value {
    json!([{ "name": name, "mime": "text/plain",
             "base64": STANDARD.encode(ldif) }])
}

/// The document an import is given: `ldif`, or the console's file.
#[tracing::instrument(level = "debug", skip_all)]
pub fn document_of(body: &Value) -> String {
    let typed = crate::js::or_empty(body.get("ldif"));
    if !crate::js::trim(&typed).is_empty() {
        return typed;
    }
    match body.get("file") {
        Some(Value::String(text)) => text.clone(),
        Some(file) => crate::js::or_empty(file.get("text")),
        None => String::new(),
    }
}

/// Whether credential material was asked for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn credentials_asked(body: &Value) -> bool {
    match body.get("credentials") {
        Some(Value::Bool(asked)) => *asked,
        other => matches!(
            crate::js::or_empty(other).to_lowercase().as_str(),
            "true" | "on" | "1"
        ),
    }
}

impl ApplicationRegistry {
    // `openedCredentialValues()`: none where one will not open.
    fn opened_values(
        &self,
        name: &str,
        values: &[String],
        identifier: &str,
    ) -> Option<Vec<String>> {
        let mut out = Vec::new();
        for stored in values {
            let opened = if self.env().is_sealed(stored) {
                self.open_credential_text(stored, seal_label_of(name))
            } else {
                stored.clone()
            };
            if opened.is_empty() || self.env().is_sealed(&opened) {
                tracing::warn!(
                    "{}applications: \"{identifier}\"'s {name} will not open \
                     under this process's key-encryption key, so it cannot \
                     be exported in the clear.",
                    sts_core::log::tag(codes::STS_REG_0346)
                );
                return None;
            }
            out.push(opened);
        }
        Some(out)
    }

    /// The `export-ldif` act.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn export_ldif(
        &self,
        identifier: &str,
        with_credentials: bool,
        actor: &str,
    ) -> Marked {
        let id = crate::js::trim(identifier).to_string();
        let loaded = self.load(&id);
        let Some(entry) = loaded.entry.filter(|_| !id.is_empty()) else {
            return refused(
                codes::STS_REG_0345,
                vec![format!(
                    "No application called \"{id}\" is recorded in this \
                     realm, so there is nothing to export."
                )],
            );
        };
        let held = |name: &str| -> Vec<String> {
            entry
                .attributes
                .iter()
                .filter(|(held, _)| held.eq_ignore_ascii_case(name))
                .flat_map(|(_, value)| values_of(Some(value)))
                .collect()
        };
        let label = self.label_for(&id);
        let cn = if loaded.record.label.is_empty() {
            label.clone()
        } else {
            loaded.record.label
        };
        let tables = Tables::get();
        let mut row = StoredEntry {
            dn: entry.dn.clone(),
            attributes: Default::default(),
            origin: None,
            created_at: None,
            modified_at: None,
        };
        let classes = tables.object_classes();
        row.attributes.insert("objectClass".into(), classes);
        row.attributes.insert("cn".into(), vec![cn]);
        row.attributes
            .insert("appIdentifier".into(), vec![id.clone()]);
        let mut left_out: Vec<&str> = Vec::new();
        for one in &tables.schema.attributes {
            let name = one.name.as_str();
            if matches!(name, "appIdentifier" | "cn") || one.editable.is_empty()
            {
                continue;
            }
            let mut values = held(name);
            if values.is_empty() {
                continue;
            }
            if PORTABLE.contains(&name) {
                if !with_credentials {
                    left_out.push(name);
                    continue;
                }
                let Some(opened) = self.opened_values(name, &values, &id)
                else {
                    return refused(
                        codes::STS_REG_0346,
                        vec![format!(
                            "A credential on \"{id}\" is sealed under a \
                             key-encryption key this process does not hold, \
                             so it cannot be written in the clear. Nothing \
                             was exported. Export without credential \
                             material, or issue the credential again."
                        )],
                    );
                };
                values = opened;
            }
            row.attributes.insert(name.to_string(), values);
        }
        let attributes: Vec<String> = row.attributes.keys().cloned().collect();
        let first = format!(
            "One application of this identity service, exported {} from the \
             \"{}\" realm.",
            iso_string(self.env().now_ms()),
            sts_core::realm::current_id()
        );
        let third = if with_credentials {
            "CREDENTIAL MATERIAL IS INCLUDED, UNENCRYPTED. Keep this file as \
             you would keep the secrets in it."
                .to_string()
        } else if left_out.is_empty() {
            "No credential material: it held none.".to_string()
        } else {
            format!("No credential material: {}.", left_out.join(", "))
        };
        let header = [
            first.as_str(),
            "Its declared attributes only: nothing this service recorded \
             about its use.",
            third.as_str(),
            "Import it on Directory > Applications > Import / export, or \
             POST /admin-api/applications/import-ldif, in any realm.",
        ];
        let ldif = to_ldif(&[row], &header);
        let how = if with_credentials {
            ", WITH its credential material in the clear"
        } else {
            ", without credential material"
        };
        self.effects.audit(&json!({
            "action": "application.export", "actor": actor,
            "protocol": "console", "channel": "internal", "target": id,
            "summary": format!("Application \"{id}\" was exported to \
                                LDIF{how}"),
            "detail": { "identifier": id, "credentials": with_credentials,
                        "attributes": attributes.join(", ") },
        }));
        let file = file_name_of(&label);
        let message = if with_credentials {
            format!(
                "\"{id}\" exported to {file}, WITH its credential material, \
                 unencrypted."
            )
        } else {
            format!("\"{id}\" exported to {file}, without credential material.")
        };
        Marked::ok(json!({
            "ok": true, "changed": false, "application": id,
            "credentials": with_credentials, "attributes": attributes,
            "leftOut": left_out, "ldif": ldif, "message": message,
            "files": file_member(&file, &ldif),
        }))
    }

    /// The `import-ldif` act: one application made through the create.
    #[tracing::instrument(level = "debug", skip(self, text))]
    pub(super) fn import_ldif(&self, text: &str, actor: &str) -> Marked {
        let records = from_ldif(text);
        let [record] = records.as_slice() else {
            return refused(
                codes::STS_REG_0347,
                vec![format!(
                    "An import reads LDIF holding exactly one application \
                     record, as an export writes it; this holds {}.",
                    records.len()
                )],
            );
        };
        let given = |name: &str| -> Vec<String> {
            record.attributes.get(name).cloned().unwrap_or_default()
        };
        let first = |name: &str| given(name).into_iter().next();
        let identifier = first("appidentifier").unwrap_or_default();
        let identifier = crate::js::trim(&identifier).to_string();
        let mut rdns = record
            .dn
            .split(',')
            .map(|part| crate::js::trim(part).to_lowercase());
        let named = rdns.next().is_some_and(|one| one.starts_with("cn="));
        if !named
            || rdns.next().as_deref() != Some("ou=applications")
            || identifier.is_empty()
        {
            return refused(
                codes::STS_REG_0348,
                vec![format!(
                    "That record is not an application entry: its DN must be \
                     cn=…,ou=applications,… and it must carry appIdentifier. \
                     It names \"{}\".",
                    record.dn
                )],
            );
        }
        if self.load(&identifier).known {
            return refused(
                codes::STS_REG_0349,
                vec![format!(
                    "\"{identifier}\" is already recorded in this realm, and \
                     an import never overwrites. Delete it, or change the \
                     file's appIdentifier, and import again."
                )],
            );
        }
        let rows = &Tables::get().schema.attributes;
        let (mut derived, mut unknown) = (Vec::new(), Vec::new());
        let mut fields = Map::new();
        let mut secrets = Vec::new();
        for (lower, values) in &record.attributes {
            if STRUCTURAL.contains(&lower.as_str()) {
                continue;
            }
            let row = rows.iter().find(|r| r.name.eq_ignore_ascii_case(lower));
            let Some(row) = row else {
                unknown.push(lower.clone());
                continue;
            };
            let name = row.name.as_str();
            let naming = NAMING.contains(&name);
            if row.editable.is_empty() && !naming {
                let minted = WITHHELD_FIELDS.contains(&name)
                    || SEALED_FIELDS.contains(&name);
                if minted { &mut unknown } else { &mut derived }
                    .push(name.to_string());
            } else if name == "oauthClientSecret" {
                secrets.clone_from(values);
            } else if !naming {
                let value = if row.kind == "multi" {
                    json!(values)
                } else {
                    json!(values.first())
                };
                fields.insert(name.to_string(), value);
            }
        }
        if !derived.is_empty() {
            return refused(
                codes::STS_REG_0350,
                vec![format!(
                    "The record carries what this service records about an \
                     application's use, which an import may not assert: {}. \
                     Remove them, or export the application again (an export \
                     leaves them out).",
                    derived.join(", ")
                )],
            );
        }
        if !unknown.is_empty() {
            return refused(
                codes::STS_REG_0351,
                vec![format!(
                    "The record carries what no import can write: {}. An \
                     attribute must be one of the application schema's \
                     editable ones; a Kerberos service key, an enrollment \
                     key or challenge and a GNAP macaroon key are minted by \
                     their own subsystems.",
                    unknown.join(", ")
                )],
            );
        }
        if let Some(said) = first("description") {
            fields.insert("description".into(), json!(said));
        }
        let mut names: Vec<String> = fields.keys().cloned().collect();
        let made = self.create_application(&json!({
            "identifier": identifier,
            "name": first("appname").unwrap_or_else(|| identifier.clone()),
            "protocols": given("appallowedprotocol"),
            "fields": fields, "actor": actor,
        }));
        if made.refused() {
            return made;
        }
        if !secrets.is_empty() {
            if !self.keep_secrets(&identifier, &secrets) {
                return self.not_imported(&identifier, actor);
            }
            names.push("oauthClientSecret".to_string());
        }
        let with = names.iter().any(|one| PORTABLE.contains(&one.as_str()));
        let how = if with {
            ", with credential material"
        } else {
            ""
        };
        self.effects.audit(&json!({
            "action": "application.import", "actor": actor,
            "protocol": "console", "channel": "internal",
            "target": identifier,
            "summary": format!("Application \"{identifier}\" was imported \
                                from LDIF{how}"),
            // The names only.
            "detail": { "identifier": identifier,
                        "attributes": names.join(", ") },
        }));
        Marked::ok(json!({
            "ok": true, "changed": true, "application": identifier,
            "message": format!("\"{identifier}\" was imported."),
        }))
    }

    // The client secrets as the file holds them, each a record or a bare
    // secret: through the create they would become one, a create's secret
    // replacing what is there.
    fn keep_secrets(&self, identifier: &str, secrets: &[String]) -> bool {
        let mut record = self.load(identifier).record;
        let mut kept = Vec::new();
        for one in secrets {
            let Some(one) = self.parse_client_secret_value(one) else {
                continue;
            };
            if kept.iter().any(|k: &SecretRecord| k.secret == one.secret) {
                continue;
            }
            kept.push(if one.created_at > 0 {
                one
            } else {
                self.new_client_secret_record(&one.secret, None, "")
            });
        }
        match self.write_client_secret_records(&mut record, &kept) {
            Ok(()) => self.save(&mut record, &How::quiet()),
            Err(why) => {
                tracing::warn!("applications: {}", why.message);
                false
            }
        }
    }

    // An application without the secrets its file gave it is not the one
    // that was imported: a second import would find it there, so it goes.
    fn not_imported(&self, identifier: &str, actor: &str) -> Marked {
        let undone =
            self.delete_application(identifier, &json!({ "actor": actor }));
        let why = if undone.is_ok() {
            format!(
                "Nothing was imported: the client secrets in the file could \
                 not be written (they would not seal, or the directory \
                 refused the write), so \"{identifier}\" was not kept \
                 without them."
            )
        } else {
            format!(
                "\"{identifier}\" was created, but its client secrets could \
                 not be written, and it could not be removed again: delete it \
                 and import the file once more."
            )
        };
        refused(codes::STS_REG_0352, vec![why])
    }
}
