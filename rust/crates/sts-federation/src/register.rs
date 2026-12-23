// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register of relationships (`federation/federation.js`): what
//! `ou=federations` holds, made, changed and deleted.
//!
//! **The directory is the store**, and this keeps nothing beside it. Each
//! act reads an entry, decides, and writes it once, in the unit of work of
//! whoever asked; what it answers is what it wrote, never read back.
//!
//! A relationship is created DISABLED, always.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_registers::js;
use sts_registers::port::Audit;

use crate::providers::{self, Profile};
use crate::record::{bool_of, bool_text, field_applies, Record};
use crate::rules::{self, Facts, DEFAULT_SUBJECT_POLICY};
use crate::secrets::{self, Vault};
use crate::surface::{self, Editable};

/// `ou=federations` of the ambient realm.
pub trait Tree {
    /// Whether there is a directory at all.
    fn available(&self) -> bool {
        true
    }
    fn read(&self, id: &str) -> Option<Record>;
    /// Every one of them, in any order.
    fn all(&self) -> Vec<Record>;
    /// Whether it was kept: a new one is refused at the container's most.
    fn write(&self, record: &Record) -> bool;
    fn delete(&self, id: &str) -> bool;
    /// `federation.max`.
    fn most(&self) -> usize;
}

/// What a signing certificate is held to as it is registered.
pub trait Certificates {
    /// The RSA floor and the paranoid checks, over the base64 of its DER.
    fn problem(&self, id: &str, der: &str) -> Option<(ErrorCode, String)>;
}

/// A refusal, and what the caller is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub errors: Vec<String>,
}

/// A relationship as it is now.
#[derive(Debug, Clone, PartialEq)]
pub struct Changed {
    pub record: Record,
    /// What is still to configure.
    pub missing: Vec<String>,
    pub message: String,
    /// What it released before: a change of that reshapes tokens there are.
    pub released: Option<Release>,
}

/// Which attributes a partner is released (`releasePolicyOf()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub application: String,
    pub names: Vec<String>,
}

impl Release {
    /// Nothing where the relationship restricts nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(record: &Record) -> Option<Release> {
        if !record.is_asserting() || !record.enabled() {
            return None;
        }
        let names: Vec<String> = record
            .list("fedRelease")
            .iter()
            .map(|one| js::trim(one).to_string())
            .filter(|one| !one.is_empty())
            .collect();
        let application = record.trimmed("fedApplication").to_string();
        (!application.is_empty() && !names.is_empty())
            .then_some(Release { application, names })
    }
}

/// `idProblem(id)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn id_problem(id: &str) -> Option<String> {
    let text = js::trim(id);
    if text.is_empty() {
        return Some(
            "Name the relationship. An id is required — it is the key, the \
             RDN and the URL segment."
                .to_string(),
        );
    }
    let mut bytes = text.bytes();
    let shaped = bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && text.len() <= 63
        && bytes.all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
        });
    (!shaped).then(|| {
        format!(
            "The id \"{text}\" will not do. It has to start with a letter or \
             a digit and hold only letters, digits, dot, dash and \
             underscore, up to 63 characters — it is an RDN and a URL \
             segment as well as a key."
        )
    })
}

/// How an attribute is to be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// The one value, or one more of a list's.
    Set,
    /// One taken off a list.
    Remove,
    /// One added to a list, asked for as such.
    Add,
}

/// The register, over one realm.
pub struct Register<'a> {
    pub tree: &'a dyn Tree,
    pub facts: &'a dyn Facts,
    pub vault: &'a dyn Vault,
    pub certificates: &'a dyn Certificates,
    pub audit: &'a dyn Audit,
}

impl Register<'_> {
    /// `list()`, by id.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self) -> Vec<Record> {
        let mut all = self.tree.all();
        all.sort_by(|a, b| js::locale_compare(a.id(), b.id()));
        all
    }

    /// `actionRefused(code, id, why)`.
    fn refused<T>(
        &self,
        code: ErrorCode,
        id: &str,
        why: &str,
        errors: Vec<String>,
    ) -> Result<T, Refused> {
        let named = if id.is_empty() { "(unnamed)" } else { id };
        self.audit.failure(
            code,
            &json!({
                "protocol": "Federation", "channel": "internal",
                "target": id, "outcome": "refused",
                "summary": format!(
                    "a change to the federation relationship {named} was \
                     refused: {why}"),
            }),
        );
        Err(Refused { code, errors })
    }

    /// `recordChange(action, record, summary, detail)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note(
        &self,
        action: &str,
        record: &Record,
        summary: &str,
        detail: Json,
    ) {
        let mut all = json!({
            "id": record.id(), "role": record.text("fedRole"),
            "protocol": record.protocol(), "peer": record.text("fedPeer"),
        });
        if let (Some(all), Json::Object(more)) = (all.as_object_mut(), detail) {
            all.extend(more);
        }
        self.audit.audit(&json!({
            "action": action, "actor": "",
            "protocol": surface::family_of(record.protocol()),
            "channel": "internal", "target": record.id(),
            "summary": summary, "detail": all,
        }));
    }

    /// `create(spec)`, the members under either of their names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create(&self, spec: &Json) -> Result<Changed, Refused> {
        let said = |long: &str, short: &str| {
            let one = js::or_empty(spec.get(long));
            let one = if one.is_empty() {
                js::or_empty(spec.get(short))
            } else {
                one
            };
            js::trim(&one).to_string()
        };
        let id = said("fedId", "id");
        let mut errors: Vec<String> = id_problem(&id).into_iter().collect();
        let provider = said("fedProvider", "provider");
        let mut role = said("fedRole", "role");
        if role.is_empty() && !provider.is_empty() {
            role = "service-provider".to_string();
        }
        let roles = surface::ids(surface::roles(), "role");
        if !roles.contains(&role) {
            errors.push(format!(
                "Unknown role \"{role}\". The two are: {}.",
                roles.join(", ")
            ));
        }
        let profile = providers::profile(&provider);
        let mut protocol = said("fedProtocol", "protocol");
        if let (true, Some(p)) = (protocol.is_empty(), profile) {
            protocol = p.protocol.clone();
        }
        if !provider.is_empty() && profile.is_none() {
            let ids = providers::ids();
            errors.push(format!(
                "Unknown provider \"{provider}\". The {} are: {}.",
                ids.len(),
                ids.join(", ")
            ));
        }
        let fits = profile.is_none_or(|p| {
            role == "service-provider" && protocol == p.protocol
        });
        if let (false, Some(p)) = (fits, profile) {
            errors.push(format!(
                "A {} relationship is a {} relationship with this service as \
                 the service provider: this service consumes from it.",
                p.label, p.protocol
            ));
        }
        let protocols = surface::ids(surface::protocols(), "protocol");
        if !protocols.contains(&protocol) {
            errors.push(format!(
                "Unknown protocol \"{protocol}\". The {} are: {}.",
                protocols.len(),
                protocols.join(", ")
            ));
        }
        if protocol == "ssf" && role == "identity-provider" {
            errors.push(
                "An ssf relationship is one this service RECEIVES signals \
                 from, so its role is service-provider."
                    .to_string(),
            );
        }
        if !errors.is_empty() {
            let of_provider =
                !provider.is_empty() && (profile.is_none() || !fits);
            let (code, why) = if of_provider {
                (
                    codes::STS_FED_0170,
                    "the provider, or the role or protocol beside it, is not \
                     valid",
                )
            } else {
                (codes::STS_FED_0061, "the id, role or protocol is not valid")
            };
            return self.refused(code, &id, why, errors);
        }
        if profile.is_some() && !rules::consumer_providers_on(self.facts) {
            return self.refused(
                codes::STS_FED_0171,
                &id,
                "federation.consumerProviders is off in this realm",
                vec!["Consumer and social providers are off in this realm. \
                      Turn on federation.consumerProviders first; enterprise \
                      relationships are not affected by it."
                    .to_string()],
            );
        }
        if !self.tree.available() {
            return self.refused(
                codes::STS_FED_0062,
                &id,
                "there is no embedded directory to hold it",
                vec!["There is no embedded directory loaded, so there is no \
                      ou=federations to hold a relationship."
                    .to_string()],
            );
        }
        if self.tree.read(&id).is_some() {
            return self.refused(
                codes::STS_FED_0063,
                &id,
                "a relationship with that id already exists",
                vec![format!(
                    "A relationship called \"{id}\" is already registered. \
                     An id names ONE relationship here, so the answer to \"it \
                     is already there\" is to change what it holds rather \
                     than to create it twice."
                )],
            );
        }
        let (record, note) = self.fresh(spec, &id, &role, &protocol, profile);
        if !self.tree.write(&record) {
            return self.refused(
                codes::STS_FED_0064,
                &id,
                "the directory would not hold another relationship",
                vec![format!(
                    "The directory would not hold another relationship: \
                     ou=federations is at its maximum of {} \
                     (federation.max), or the directory itself is full.",
                    self.tree.most()
                )],
            );
        }
        self.note(
            "federation.create",
            &record,
            &format!(
                "the federation relationship {id} was registered ({note})"
            ),
            json!({
                "enabled": false,
                "note": "created disabled; a relationship does nothing until \
                         it is enabled deliberately",
            }),
        );
        tracing::info!(
            "federation: registered {id} — {note}. It is DISABLED and will \
             do nothing until it is enabled."
        );
        Ok(self.changed(record, String::new(), None))
    }

    /// The entry a new relationship starts as, and the note it carries.
    fn fresh(
        &self,
        spec: &Json,
        id: &str,
        role: &str,
        protocol: &str,
        profile: Option<&Profile>,
    ) -> (Record, String) {
        let said = |long: &str, short: &str| {
            let one = js::or_empty(spec.get(long));
            let one = if one.is_empty() {
                js::or_empty(spec.get(short))
            } else {
                one
            };
            js::trim(&one).to_string()
        };
        let mut r = Record::default();
        for (name, value) in [
            ("fedId", id),
            ("cn", id),
            ("fedRole", role),
            ("fedProtocol", protocol),
            ("fedEnabled", "FALSE"),
            ("fedAuthentications", "0"),
            ("fedUsers", "0"),
        ] {
            r.set(name, value);
        }
        let name = said("fedName", "name");
        r.set("fedName", if name.is_empty() { id } else { name.as_str() });
        r.set("fedPeer", said("fedPeer", "peer"));
        let relying = role == "service-provider";
        if relying {
            r.set("fedSignalsEnabled", bool_text(protocol == "ssf"));
            r.set("fedSignalsDelivery", "poll");
            r.set("fedSignalEmailMatch", "FALSE");
        }
        if relying && protocol != "ssf" {
            let creates = self.facts.mode("defaultsFederatedAutocreate");
            for (name, value) in [
                ("fedAutocreateUsers", bool_text(creates)),
                ("fedUpdateUserAttributes", "TRUE"),
                ("fedProvisionGroups", "FALSE"),
                ("fedSubjectPolicy", DEFAULT_SUBJECT_POLICY),
                ("fedMayAssertAdministrators", "FALSE"),
                ("fedSignRequest", "FALSE"),
                ("fedAcceptSignout", "TRUE"),
                ("fedRequireSignedLogout", "TRUE"),
            ] {
                r.set(name, value);
            }
            match protocol {
                "saml2" => {
                    r.set("fedSloBinding", "HTTP-Redirect");
                    r.set("fedBinding", "HTTP-Redirect");
                    r.set("fedAllowUnsolicited", "FALSE");
                }
                "saml11" => {
                    r.set("fedBinding", "HTTP-Redirect");
                    r.set("fedAllowUnsolicited", "TRUE");
                }
                "oidc" => {
                    r.set("fedResponseType", "code");
                    r.set("fedScope", "openid profile email");
                }
                "oauth2" => r.set("fedResponseType", "code"),
                _ => {}
            }
            if profile.is_none() {
                rules::encryption_defaults(&mut r);
            }
        }
        if role == "identity-provider" {
            r.set("fedApplication", said("fedApplication", "application"));
        }
        if let Some(p) = profile {
            r.set("fedProvider", p.id.as_str());
            for (name, value) in &p.defaults {
                let mine = js::unless_null(spec.get(name));
                let mine = js::trim(&mine);
                r.set(name, if mine.is_empty() { value } else { mine });
            }
            r.set("fedSubjectPolicy", "jit-namespaced");
            r.set("fedAutocreateUsers", "TRUE");
            r.set("fedUsernameSource", "");
            let cap = js::unless_null(spec.get("fedProvisionCap"));
            let cap = js::trim(&cap);
            let given =
                !cap.is_empty() && cap.bytes().all(|b| b.is_ascii_digit());
            r.set("fedProvisionCap", if given { cap } else { "" });
            if !given {
                let most = rules::provision_cap(self.facts, &r);
                r.set("fedProvisionCap", format!("{most}"));
            }
        }
        let label = surface::protocol_label(protocol);
        let side = surface::row(surface::roles(), "role", role)
            .map(|row| js::or_empty(row.get("short")).to_lowercase())
            .unwrap_or_default();
        let of = match profile {
            Some(p) => format!("{} ({label})", p.label),
            None => label,
        };
        let note = format!(
            "registered as a federation relationship: {of}, with this \
             service as the {side}"
        );
        r.set_list("description", vec![note.clone()]);
        (r, note)
    }

    fn changed(
        &self,
        record: Record,
        message: String,
        released: Option<Release>,
    ) -> Changed {
        Changed {
            missing: rules::missing(self.facts, &record),
            record,
            message,
            released,
        }
    }

    fn unknown<T>(&self, id: &str, why: &str) -> Result<T, Refused> {
        self.refused(
            codes::STS_FED_0065,
            id,
            why,
            vec![format!(
                "There is no federation relationship called \"{id}\"."
            )],
        )
    }

    /// `update(id, change)`: one attribute.
    #[tracing::instrument(level = "debug", skip(self, value))]
    pub fn update(
        &self,
        id: &str,
        field: &str,
        value: &str,
        how: How,
    ) -> Result<Changed, Refused> {
        let Some(mut record) = self.tree.read(id) else {
            return self.unknown(id, "there is no such relationship to update");
        };
        let released = Release::of(&record);
        let field = js::trim(field);
        let no = |code, why: String, said: String| {
            self.refused(code, id, &why, vec![said])
        };
        let Some(row) = surface::attribute(field) else {
            return no(
                codes::STS_FED_0066,
                format!("\"{field}\" is not an attribute of a relationship"),
                format!(
                    "\"{field}\" is not an attribute of a federation \
                     relationship. GET /admin/ldap/federations publishes the \
                     whole schema."
                ),
            );
        };
        if how != How::Set && row.editable == Editable::Set {
            return no(
                codes::STS_FED_0234,
                format!("\"{field}\" holds one value"),
                format!(
                    "\"{field}\" holds one value, so there is no list to add \
                     to or remove from. Nothing was changed. Use `set`."
                ),
            );
        }
        if row.editable == Editable::No {
            let identity = matches!(field, "fedId" | "fedRole" | "fedProtocol");
            return no(
                codes::STS_FED_0067,
                format!("\"{field}\" is not editable"),
                format!(
                    "\"{field}\" is not editable here. {} An ldapmodify can \
                     still change it.",
                    if identity {
                        "It is part of the relationship's identity — delete \
                         it and make another; there is no state to lose but \
                         the counters."
                    } else {
                        "It records what HAPPENED, and a form that could \
                         rewrite it would make this page lie about the \
                         service's own behaviour."
                    }
                ),
            );
        }
        let role = record.text("fedRole");
        if row.role != "both" && row.role != role {
            return no(
                codes::STS_FED_0068,
                format!("\"{field}\" belongs to the other direction"),
                format!(
                    "\"{field}\" applies to a {}-side relationship, and {id} \
                     is {role}-side. Nothing was changed.",
                    row.role
                ),
            );
        }
        if !field_applies(row, role, record.protocol()) {
            return no(
                codes::STS_FED_0068,
                format!("\"{field}\" does not apply to an ssf relationship"),
                format!(
                    "\"{field}\" configures signing people in, and {id} is \
                     an ssf relationship, which signs nobody in. Nothing was \
                     changed."
                ),
            );
        }
        let value = match field {
            "fedSubjectDomain" | "fedHomeRealmDomain" => {
                js::trim(value).trim_start_matches('@').to_lowercase()
            }
            _ => value.to_string(),
        };
        let multi = row.editable == Editable::Multi;
        let removing = multi && how == How::Remove;
        if let Err(p) =
            rules::field_problem(self.facts, &record, field, &value, removing)
        {
            return no(p.code, p.why, p.message);
        }
        if let Some(allowed) = &row.values {
            if !value.is_empty() && !allowed.contains(&value) {
                let quoted: Vec<String> =
                    allowed.iter().map(|v| format!("\"{v}\"")).collect();
                return no(
                    codes::STS_FED_0150,
                    format!("\"{value}\" is not one of {field}'s values"),
                    format!(
                        "\"{field}\" is \"{value}\", which is not one of the \
                         {} values it accepts: {}.",
                        allowed.len(),
                        quoted.join(", ")
                    ),
                );
            }
        }
        if multi {
            let values =
                self.list_changed(id, field, &record, &value, removing)?;
            record.set_list(field, values);
        } else {
            let before = record.text(field).to_string();
            let kept = self.kept(id, field, &value)?;
            record.set(field, kept);
            if field == "fedEncryptionKeyType"
                && !value.is_empty()
                && value != before
            {
                rules::fit_management(&mut record, &value);
            }
        }
        if !self.tree.write(&record) {
            return no(
                codes::STS_FED_0072,
                format!("the directory refused the write to {field}"),
                "The directory refused the write.".to_string(),
            );
        }
        let mut out = self.changed(record, String::new(), released);
        let missing = out.missing.join(", ");
        let ready = out.missing.is_empty();
        let mode = match (multi, removing) {
            (false, _) => "set",
            (true, true) => "remove",
            (true, false) => "add",
        };
        self.note(
            "federation.update",
            &out.record,
            &format!("{field} was changed on the federation relationship {id}"),
            json!({
                "field": field, "mode": mode, "sensitive": row.sensitive,
                "ready": ready, "missing": missing,
            }),
        );
        out.message = format!(
            "{field} changed. {}",
            match (out.record.enabled(), ready) {
                (true, true) => {
                    "The relationship is enabled and ready.".to_string()
                }
                (true, false) => format!(
                    "The relationship is ENABLED but NOT READY: {missing} \
                     still to configure. It will refuse rather than \
                     half-work."
                ),
                (false, _) => "The relationship is still disabled.".to_string(),
            }
        );
        Ok(out)
    }

    fn list_changed(
        &self,
        id: &str,
        field: &str,
        record: &Record,
        value: &str,
        removing: bool,
    ) -> Result<Vec<String>, Refused> {
        let mut values = record.list(field).to_vec();
        let at = values.iter().position(|one| one == value);
        match (removing, at) {
            (true, Some(at)) => {
                values.remove(at);
            }
            (true, None) => {
                return self.refused(
                    codes::STS_FED_0069,
                    id,
                    &format!("the value to remove from {field} is not there"),
                    vec![format!(
                        "\"{value}\" is not one of {field}'s values."
                    )],
                )
            }
            (false, _) if value.is_empty() => {
                return self.refused(
                    codes::STS_FED_0070,
                    id,
                    &format!("no value was given to add to {field}"),
                    vec![format!("Give a value to add to {field}.")],
                )
            }
            (false, Some(_)) => {
                return self.refused(
                    codes::STS_FED_0071,
                    id,
                    &format!("{field} already carries that value"),
                    vec![format!("{field} already carries \"{value}\".")],
                )
            }
            (false, None) => values.push(value.to_string()),
        }
        Ok(values)
    }

    /// A single value as the entry is to hold it.
    fn kept(
        &self,
        id: &str,
        field: &str,
        value: &str,
    ) -> Result<String, Refused> {
        let text = match field {
            "fedSigningCertificate" => {
                let der = secrets::strip_pem(value);
                let problem = (!der.is_empty())
                    .then(|| self.certificates.problem(id, &der))
                    .flatten();
                if let Some((code, why)) = problem {
                    return Err(Refused {
                        code,
                        errors: vec![format!(
                            "fedSigningCertificate is refused: {why}."
                        )],
                    });
                }
                der
            }
            "fedEnabled"
            | "fedAutocreateUsers"
            | "fedUpdateUserAttributes"
            | "fedProvisionGroups"
            | "fedMayAssertAdministrators"
            | "fedSignalEmailMatch"
            | "fedSignalsEnabled"
            | "fedSignRequest"
            | "fedAllowUnsolicited"
            | "fedAllowUnencrypted" => {
                bool_text(bool_of(value, false)).to_string()
            }
            "fedAcceptSignout" | "fedRequireSignedLogout" => {
                bool_text(bool_of(value, true)).to_string()
            }
            "fedUserinfo" if !js::trim(value).is_empty() => {
                bool_text(bool_of(value, true)).to_string()
            }
            "fedUserinfo" | "fedProvisionCap" | "fedProvisionIdleMinutes" => {
                js::trim(value).to_string()
            }
            _ => value.to_string(),
        };
        secrets::stored_field(self.vault, field, &text).or_else(|code| {
            self.refused(
                code,
                id,
                &format!("{field} could not be sealed"),
                vec![format!(
                    "{field} could not be sealed under the key-encryption \
                     key, and a credential at a partner is never written in \
                     clear where keys persist."
                )],
            )
        })
    }

    /// `remove(id)`: the relationship, and nobody it signed in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, id: &str) -> Result<Changed, Refused> {
        let Some(record) = self.tree.read(id) else {
            return self.unknown(id, "there is no such relationship to delete");
        };
        if !self.tree.delete(record.id()) {
            return self.refused(
                codes::STS_FED_0073,
                id,
                "the directory would not delete it",
                vec![format!("The directory would not delete {}.", record.dn)],
            );
        }
        self.note(
            "federation.delete",
            &record,
            &format!("the federation relationship {id} was deleted"),
            json!({
                "dn": record.dn,
                "note": "nothing else was deleted: the people this partner \
                         authenticated keep their entries under ou=users, \
                         which is the rule everywhere in this directory",
            }),
        );
        let released = Release::of(&record);
        Ok(Changed {
            missing: Vec::new(),
            record,
            message: "Deleted. The people this partner authenticated keep \
                      their entries under ou=users — nothing is ever deleted \
                      from there — and any session they hold is unaffected \
                      until it expires or is ended."
                .to_string(),
            released,
        })
    }
}
