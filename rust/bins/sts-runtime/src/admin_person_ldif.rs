// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON AS AN LDIF FILE, OUT AND BACK IN (`ldap/person_ldif.ts`;
//! `POST /admin-api/users/{export-ldif,import-ldif}`).
//!
//! One RFC 2849 record: the attributes a create takes and, only where they
//! are asked for, the credentials that sign the person in, in the clear (the
//! password as its hash). What this service recorded about the person, their
//! memberships, their `entryUUID` and what its own subsystems mint are in no
//! file, and refused by name in one that is imported. An import goes through
//! the one create and never overwrites.
//!
//! **A certificate or a passkey's user handle stands on one person.** That is
//! asked before the person is made, so a refusal leaves nobody, and again in
//! the turn that writes them.
//!
//! NOT PORTED: the Android attestation marker, which no Rust write derives.

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_credentials::credentials::portable::{portable, Portable};
use sts_credentials::ports::AccountSignals as _;
use sts_directory::{Directory, EntryExt};
use sts_mgmt_api::gate::Caller;
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::ldif::{
    credentials_asked, document_of, file_member, file_name_of,
};
use sts_registers::port::PersonWriter as _;
use sts_store::codec::certificate_der_of;
use sts_store::ldif::{from_ldif, to_ldif};
use sts_store::model::StoredEntry;

use super::person_delete::{text, PersonActs};
use super::LiveDir;

/// The door, as the notices name it.
const DOOR: &str = "POST /admin-api/users/import-ldif";

/// One person's record, credentials included, is kilobytes.
const MOST_BYTES: usize = 1_048_576;

/// What an import reads past: the create writes its own.
const STRUCTURAL: [&str; 4] = [
    "objectclass",
    "entrydn",
    "createtimestamp",
    "modifytimestamp",
];

/// The credentials as they are written, by the lower-cased attribute.
type Written = IndexMap<&'static str, Vec<String>>;

/// Why a value may not stand on a new person: somebody else holds it.
fn held_elsewhere(
    tree: &Directory,
    r: usize,
    row: &Portable,
    values: &[String],
) -> Option<String> {
    let name = row.name;
    if row.lower.ends_with("userhandle") {
        let handle = values.first()?;
        let holder = tree.user_handle_holders(r, handle);
        let holder = holder.first()?;
        let who = holder.first("uid").unwrap_or(&holder.dn);
        return Some(format!(
            "{name} is already the user handle of \"{who}\" in this realm, \
             and a passkey finds one person by it."
        ));
    }
    if row.kind != "certificate" {
        return None;
    }
    values.iter().find_map(|value| {
        let der = certificate_der_of(value)?;
        let digest = sts_crypto::content_hash::sha256_hex(&der);
        let holders = tree.certificate_holders(r, &digest);
        (!holders.is_empty()).then(|| {
            let dns: Vec<&str> =
                holders.iter().map(|one| one.dn.as_str()).collect();
            format!(
                "A certificate in {name} is already stored on {}. Stored on \
                 two entries it signs nobody in.",
                dns.join(", ")
            )
        })
    })
}

impl PersonActs {
    /// `exportLdifAction()` over `PersonLdif.exportPerson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn export_ldif(
        &self,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Answered {
        let who = match text(body, "user") {
            none if none.is_empty() => text(body, "username"),
            named => named,
        };
        if who.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person in `user`.".to_string()],
            );
        }
        let asked = credentials_asked(body);
        // Copied out, so that nothing is opened under the directory's lock.
        let found = {
            let tree = self.registers.dir.tree();
            LiveDir::realm_index(&tree, &realm::current_id())
                .and_then(|r| {
                    let held = tree.locate(r, &who)?;
                    tree.is_person_dn(r, &held.dn).then(|| held.clone())
                })
                .map(|entry| (entry, self.editable(&tree)))
        };
        let Some((entry, rows)) = found else {
            return Answered::refused(
                codes::STS_LDAP_0214,
                vec![format!(
                    "Nobody called \"{who}\" is in this realm's directory, \
                     so there is nothing to export."
                )],
            );
        };
        let username = entry.first("uid").unwrap_or(&who).to_string();
        let mut out: IndexMap<String, Vec<String>> = IndexMap::new();
        out.insert("objectClass".into(), entry.values("objectclass").to_vec());
        out.insert("uid".into(), vec![username.clone()]);
        let mut left_out: Vec<&str> = Vec::new();
        let mut names: Vec<&String> = entry.attributes.keys().collect();
        names.sort();
        for lower in names {
            if lower == "objectclass" || lower == "uid" {
                continue;
            }
            let mut values = entry.values(lower).to_vec();
            values.retain(|one| !one.is_empty());
            if values.is_empty() {
                continue;
            }
            if let Some(row) = portable(lower) {
                if !asked {
                    if !left_out.contains(&row.name) {
                        left_out.push(row.name);
                    }
                    continue;
                }
                let Some(opened) =
                    self.credentials.opened_for_export(&username, row, values)
                else {
                    return self.sealed_shut(row, &username);
                };
                out.entry(row.name.into()).or_default().extend(opened);
            } else if let Some(name) =
                sts_registers::persona::creatable(lower, &rows)
            {
                out.insert(name, values);
            }
        }
        let first = format!(
            "One person of this identity service, exported {} from the \
             \"{}\" realm.",
            sts_core::time::iso_now(),
            realm::current_id()
        );
        let third = if asked {
            "CREDENTIAL MATERIAL IS INCLUDED, UNENCRYPTED (the password as \
             its stored hash). Keep this file as you would keep the secrets \
             in it."
                .to_string()
        } else if left_out.is_empty() {
            "No credential material: they held none.".to_string()
        } else {
            format!("No credential material: {}.", left_out.join(", "))
        };
        let header = [
            first.as_str(),
            "The attributes a create takes only: nothing this service \
             recorded about them, no group membership, no entryUUID.",
            third.as_str(),
            "Kerberos keys, signing key pairs and enrolment secrets are \
             never exported.",
            "Import it on Directory > Users > (a person) > Import / export, \
             or POST /admin-api/users/import-ldif, in any realm.",
        ];
        let attributes: Vec<String> = out.keys().cloned().collect();
        let row = StoredEntry {
            dn: entry.dn.clone(),
            attributes: out,
            origin: None,
            created_at: None,
            modified_at: None,
        };
        let ldif = to_ldif(&[row], &header);
        let how = if asked {
            ", WITH their credential material in the clear"
        } else {
            ", without credential material"
        };
        self.audit.audit(&json!({
            "action": "user.export", "category": "directory",
            "actor": caller.map_or("", |c| c.name.as_str()),
            "protocol": "console", "channel": "internal", "target": username,
            "summary": format!("Person \"{username}\" was exported to \
                                LDIF{how}"),
            // The names only, never a value.
            "detail": { "username": username, "credentials": asked,
                        "attributes": attributes.join(", "),
                        "leftOut": left_out.join(", ") },
        }));
        let file = file_name_of(&username);
        let how = if asked {
            ", WITH their credential material, unencrypted."
        } else {
            ", without credential material."
        };
        Answered::ok(json!({
            "ok": true, "changed": false, "username": username,
            "credentials": asked, "attributes": attributes,
            "leftOut": left_out, "ldif": ldif,
            "message": format!("\"{username}\" exported to {file}{how}"),
            "files": file_member(&file, &ldif),
        }))
    }

    fn sealed_shut(&self, row: &Portable, username: &str) -> Answered {
        tracing::warn!(
            "{}ldap: the {} on \"{username}\" will not open under this \
             process's key-encryption key, so it cannot be exported in the \
             clear.",
            sts_core::log::tag(codes::STS_LDAP_0215),
            row.name
        );
        Answered::refused(
            codes::STS_LDAP_0215,
            vec![format!(
                "A credential on \"{username}\" is sealed under a \
                 key-encryption key this process does not hold, so it \
                 cannot be written in the clear. Nothing was exported. \
                 Export without credential material, or have the person \
                 enrol it again."
            )],
        )
    }

    fn editable(
        &self,
        tree: &Directory,
    ) -> Vec<sts_registers::persona::EditableRow> {
        crate::family_policy::PolicyReads::within(
            tree,
            &self.settings,
            &self.mode,
        )
        .editable_rows(&realm::current_id())
    }

    /// `importLdifAction()` over `PersonLdif.importPerson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn import_ldif(
        &self,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Answered {
        let document = document_of(body);
        if document.len() > MOST_BYTES {
            return Answered::refused(
                codes::STS_LDAP_0229,
                vec!["An import reads one person's record, and this file is \
                      larger than 1 MiB."
                    .to_string()],
            );
        }
        let records = from_ldif(&document);
        let [record] = records.as_slice() else {
            return Answered::refused(
                codes::STS_LDAP_0216,
                vec![format!(
                    "An import reads LDIF holding exactly one person's \
                     record, as an export writes it; this holds {}.",
                    records.len()
                )],
            );
        };
        let username = match named_by(record) {
            Ok(username) => username,
            Err(why) => {
                return Answered::refused(codes::STS_LDAP_0217, vec![why])
            }
        };
        let mut declared = serde_json::Map::new();
        let mut given: IndexMap<&'static str, (&Portable, Vec<String>)> =
            IndexMap::new();
        let mut not_importable: Vec<&str> = Vec::new();
        {
            let tree = self.registers.dir.tree();
            let Some(r) = LiveDir::realm_index(&tree, &realm::current_id())
            else {
                return Answered::refused(
                    codes::STS_LDAP_0008,
                    vec!["This realm has no directory.".to_string()],
                );
            };
            if let Some(held) = tree.locate(r, &username) {
                return Answered::refused(
                    codes::STS_LDAP_0218,
                    vec![format!(
                        "There is already a person called \"{username}\" in \
                         this realm, at {}, and an import never overwrites. \
                         Delete them, or change the file's uid and its DN, \
                         and import again.",
                        held.dn
                    )],
                );
            }
            let rows = self.editable(&tree);
            for (lower, values) in &record.attributes {
                if STRUCTURAL.contains(&lower.as_str()) || lower == "uid" {
                    continue;
                }
                if let Some(row) = portable(lower) {
                    let kept = given
                        .entry(row.lower)
                        .or_insert_with(|| (row, Vec::new()));
                    kept.1.extend(values.iter().cloned());
                } else if let Some(name) =
                    sts_registers::persona::creatable(lower, &rows)
                {
                    declared.insert(name, json!(values));
                } else {
                    not_importable.push(lower);
                }
            }
        }
        if !not_importable.is_empty() {
            return Answered::refused(
                codes::STS_LDAP_0219,
                vec![format!(
                    "The record carries what no import may write: {}. An \
                     import takes the attributes a create takes and the \
                     credentials an export writes. What this service \
                     records about a person, the entryUUID (their subject, \
                     which a create mints), and the Kerberos keys, key \
                     pairs and enrolment secrets its subsystems mint are \
                     refused. Remove them, or export the person again.",
                    not_importable.join(", ")
                )],
            );
        }
        let stored = match self.stored(given) {
            Ok(stored) => stored,
            Err(problems) => {
                return Answered::refused(codes::STS_LDAP_0220, problems)
            }
        };
        let actor = caller.map_or("", |c| c.name.as_str());
        let attributes: Vec<String> = declared.keys().cloned().collect();
        let made = self.people.create_user(
            &username,
            &json!({
                "origin": "console", "channel": "console", "invent": false,
                "attributes": declared, "actor": actor,
                "note": "imported from an LDIF file on the admin console or \
                         the management API",
            }),
        );
        if made.value["ok"] != true {
            let errors = made.value["errors"].as_array();
            let errors = errors.into_iter().flatten().filter_map(Json::as_str);
            return Answered::refused(
                made.code.unwrap_or(codes::STS_LDAP_0219),
                errors.map(str::to_string).collect(),
            );
        }
        let dn = made.value["dn"].as_str().unwrap_or("").to_string();
        if !stored.is_empty() && !self.write_credentials(&dn, &stored) {
            return Answered::refused(
                codes::STS_LDAP_0221,
                vec![format!(
                    "\"{username}\" was created, but the credentials in the \
                     file could not be written. Set them again from their \
                     page."
                )],
            );
        }
        let rows: Vec<&Portable> =
            stored.keys().filter_map(|lower| portable(lower)).collect();
        let names: Vec<&str> = rows.iter().map(|row| row.name).collect();
        let how = if rows.is_empty() {
            ""
        } else {
            ", with credential material"
        };
        self.audit.audit(&json!({
            "action": "user.import", "category": "directory",
            "actor": actor, "protocol": "console", "channel": "internal",
            "target": username,
            "summary": format!("Person \"{username}\" was imported from \
                                LDIF{how}"),
            "detail": { "username": username, "dn": dn,
                        "attributes": attributes.join(", "),
                        "credentials": names.join(", ") },
        }));
        self.tell_imported(&username, &rows);
        let with = if names.is_empty() {
            ", with no credential.".to_string()
        } else {
            format!(
                " with {}. No Kerberos key is derived from a stored hash: \
                 set the password again for Kerberos.",
                names.join(", ")
            )
        };
        Answered::ok(json!({
            "ok": true, "changed": true, "username": username, "dn": dn,
            "attributes": attributes, "credentials": names,
            "kerberosKeys": false,
            "message": format!("\"{username}\" was imported{with}"),
        }))
    }

    // `storedCredentials()`: each value checked and put in its stored form.
    // Nothing is written here.
    fn stored(
        &self,
        given: IndexMap<&'static str, (&Portable, Vec<String>)>,
    ) -> Result<Written, Vec<String>> {
        let mut out = Written::new();
        let mut problems = Vec::new();
        for (_, (row, values)) in given {
            let checked = match row.kind {
                "certificate" => one_certificate_each(row, &values),
                _ => self.credentials.stored_from_export(row, values),
            };
            let checked = checked.and_then(|values| {
                let tree = self.registers.dir.tree();
                let r = LiveDir::realm_index(&tree, &realm::current_id());
                match r.and_then(|r| held_elsewhere(&tree, r, row, &values)) {
                    Some(why) => Err(why),
                    None => Ok(values),
                }
            });
            match checked {
                Ok(values) => {
                    let lower = if row.kind == "certificate" {
                        "usercertificate;binary"
                    } else {
                        row.lower
                    };
                    out.entry(lower).or_default().extend(values);
                }
                Err(why) => problems.push(why),
            }
        }
        if out.contains_key("stswebauthnpqcuserhandle")
            && !out.contains_key("stswebauthnuserhandle")
        {
            problems.push(
                "stsWebauthnPqcUserHandle is written only beside \
                 stsWebauthnUserHandle."
                    .to_string(),
            );
        }
        if problems.is_empty() {
            Ok(out)
        } else {
            Err(problems)
        }
    }

    // `writeImportedCredentials()`.
    fn write_credentials(&self, dn: &str, stored: &Written) -> bool {
        let mut tree = self.registers.dir.tree();
        let Some(r) = LiveDir::realm_index(&tree, &realm::current_id()) else {
            return false;
        };
        let mut changes: Vec<(String, Vec<String>)> = Vec::new();
        for (lower, values) in stored {
            let taken = portable(lower)
                .and_then(|row| held_elsewhere(&tree, r, row, values));
            if let Some(why) = taken {
                tracing::warn!("ldap: {dn} was given no credentials: {why}");
                return false;
            }
            changes.push((lower.to_string(), values.clone()));
        }
        if stored.contains_key("userpassword") {
            let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
            changes.push(("pwdchangedtime".to_string(), vec![now]));
        }
        match tree.write_person_attributes(r, dn, &changes) {
            Ok(written) => written,
            Err(why) => {
                tracing::warn!(
                    "ldap: {dn} was given no credentials: {}",
                    why.message
                );
                false
            }
        }
    }

    fn tell_imported(&self, username: &str, rows: &[&Portable]) {
        for (kinds, told) in [
            (&["password", "app-passwords"][..], "password"),
            (&["totp"][..], "app"),
            (&["passkey"][..], "fido2-roaming"),
            (&["certificate"][..], "x509"),
        ] {
            if !rows.iter().any(|row| kinds.contains(&row.kind)) {
                continue;
            }
            self.signals.credential_changed(&json!({
                "username": username, "changeType": "create",
                "credentialType": told, "initiatingEntity": "admin",
                "via": DOOR,
                "reasonAdmin": format!(
                    "An administrator imported {username} from an LDIF \
                     file, with credentials."),
                "reasonUser": "Your account was created with credentials an \
                               administrator imported.",
            }));
        }
    }
}

fn one_certificate_each(
    row: &Portable,
    values: &[String],
) -> Result<Vec<String>, String> {
    use base64::Engine as _;
    let kept: Option<Vec<String>> = values
        .iter()
        .map(|value| {
            let der = certificate_der_of(value)?;
            Some(base64::engine::general_purpose::STANDARD.encode(der))
        })
        .collect();
    kept.ok_or_else(|| {
        format!("{} holds a value that is not one certificate.", row.name)
    })
}

// The username a record is of: `uid=<name>,ou=users,…` and that one `uid`.
fn named_by(record: &StoredEntry) -> Result<String, String> {
    let rdns: Vec<&str> = record.dn.split(',').map(str::trim).collect();
    let second = rdns.get(1).copied().unwrap_or("").to_lowercase();
    if second == "ou=applications" {
        return Err(format!(
            "That record is an application entry ({}). Import it on \
             Directory > Applications > (an application) > Import / export, \
             or POST /admin-api/applications/import-ldif.",
            record.dn
        ));
    }
    let uids = record.attributes.get("uid").map_or(&[][..], Vec::as_slice);
    let username = uids.first().map_or("", |one| one.trim());
    let named = rdns.first().and_then(|rdn| rdn.split_once('='));
    let same = named.is_some_and(|(attribute, value)| {
        attribute.eq_ignore_ascii_case("uid")
            && value.trim().to_lowercase() == username.to_lowercase()
    });
    if !same || second != "ou=users" || username.is_empty() || uids.len() != 1 {
        return Err(format!(
            "That record is not a person's entry: its DN must be \
             uid=<name>,ou=users,… and it must carry that name as its one \
             uid. It names \"{}\".",
            record.dn
        ));
    }
    Ok(username.to_string())
}
