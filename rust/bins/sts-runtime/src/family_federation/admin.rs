// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR DOES TO A RELATIONSHIP (`admin_actions.ts`'s
//! `federationAction()`): the acts of `POST /admin-api/federation/{action}`.
//! `sts-federation`'s register decides every one of them.
//!
//! **AN ACT OF THE MANAGEMENT API ALREADY HAS THE REGISTERS' TURN**, so its
//! writes are [`Turns::Held`]. An answer carries no credential and no
//! private key of the relationship.
//!
//! The acts on a partner's Shared Signals are that family's
//! (`family_ssf/partner_acts.rs`). The read is `console.rs`.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_directory::Entry;
use sts_federation::record::Record;
use sts_federation::register::{Certificates, How, Register, Tree};
use sts_federation::relying::fapi::Profile;
use sts_federation::relying::material;
use sts_federation::{register, rules, surface};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::js;
use sts_registers::port::Audit;
use tokio::runtime::Handle;

use super::ports::{
    entry_of, record_of, relationship, relationships, Keys, Rules,
};
use super::{Federation, Turns};
use crate::admin_api::LiveDir;
use crate::family::Shared;

/// The register's entries, as an act of the registers has them.
struct Held<'a> {
    shared: &'a Shared,
    dir: &'a Arc<LiveDir>,
}

impl Tree for Held<'_> {
    fn read(&self, id: &str) -> Option<Record> {
        relationship(self.shared, id)
    }

    fn all(&self) -> Vec<Record> {
        relationships(self.shared).iter().map(record_of).collect()
    }

    fn write(&self, record: &Record) -> bool {
        let all = relationships(self.shared);
        if entry_of(&all, record.id()).is_none() && all.len() >= self.most() {
            return false;
        }
        match write(self.shared, self.dir, record) {
            Ok(()) => true,
            Err(why) => {
                tracing::warn!(
                    "federation: the directory refused the relationship {}: \
                     {why}",
                    record.id()
                );
                false
            }
        }
    }

    fn delete(&self, id: &str) -> bool {
        let all = relationships(self.shared);
        let Some(entry) = entry_of(&all, id) else {
            return false;
        };
        let mut tree =
            self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
        LiveDir::realm_index(&tree, &realm::current_id())
            .and_then(|r| tree.remove_entry(r, &entry.dn, "federation"))
            .is_some()
    }

    fn most(&self) -> usize {
        let most = self.shared.deps.settings.value_of("federation.max");
        usize::try_from(most.as_int()).unwrap_or(0)
    }
}

/// Puts a relationship in the copy, over its entry or as a new one.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn write(
    shared: &Shared,
    dir: &Arc<LiveDir>,
    record: &Record,
) -> Result<(), String> {
    let all = relationships(shared);
    let held = entry_of(&all, record.id());
    let mut tree = dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
    let r = LiveDir::realm_index(&tree, &realm::current_id())
        .ok_or("the realm has no directory")?;
    let dn = match held {
        Some(entry) => entry.dn.clone(),
        None => format!(
            "cn={},ou=federations,{}",
            record.id(),
            tree.realms()[r].base
        ),
    };
    let origin = held.and_then(|e| e.origin.as_deref());
    tree.put_entry(
        r,
        &dn,
        &record.attributes(),
        origin.or(Some("federation")),
        None,
    )
    .map_err(|e| e.message)?;
    if let Some(created) = held.and_then(|e| e.created_at.as_deref()) {
        tree.restamp_created(r, &dn, created);
    }
    Ok(())
}

/// A partner's certificate, by the realm's floor and its paranoid checks.
impl Certificates for Rules<'_> {
    fn problem(&self, _id: &str, der: &str) -> Option<(ErrorCode, String)> {
        let deps = self.0;
        let policy = crate::saml::xml_policy(&deps.settings, &deps.mode);
        let weak = sts_crypto::xmldsig::xml_signature_key_problem(der, &policy);
        if let Some(why) = weak {
            return Some((codes::STS_KEYS_0256, why));
        }
        let ask = sts_trust::checks::Ask::default();
        deps.trust
            .door
            .registration_problem("federation-partner", &der.into(), &ask)
            .map(|one| (one.code, one.why))
    }
}

/// What an act says on the audit log, kept until it has been written: an
/// act is worked out again where somebody else wrote meanwhile.
#[derive(Default)]
struct Kept(Mutex<Vec<(Option<ErrorCode>, Json)>>);

impl Kept {
    fn push(&self, code: Option<ErrorCode>, row: &Json) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.push((code, row.clone()));
    }
}

impl Audit for Kept {
    fn audit(&self, row: &Json) {
        self.push(None, row);
    }
    fn record(&self, row: &Json) {
        self.push(None, row);
    }
    fn failure(&self, code: ErrorCode, row: &Json) {
        self.push(Some(code), row);
    }
}

/// What an act came to.
type Acted = Result<Json, (ErrorCode, Vec<String>)>;

fn refused(code: ErrorCode, why: impl Into<String>) -> Acted {
    Err((code, vec![why.into()]))
}

// `federationAnswer()`: a relationship without its credentials.
fn shown(entry: &Entry) -> Json {
    let mut out = record_of(entry).json();
    out["dn"] = json!(entry.dn);
    out["createdAt"] = json!(entry.created_at.as_deref().unwrap_or(""));
    out["modifiedAt"] = json!(entry.modified_at.as_deref().unwrap_or(""));
    if let Some(all) = out.as_object_mut() {
        all.shift_remove("entry");
        for row in surface::ATTRIBUTES.iter().filter(|a| a.sensitive) {
            all.shift_remove(&row.name);
        }
    }
    out
}

impl Federation {
    fn registered<T>(
        &self,
        work: impl Fn(&Register<'_>) -> Result<T, register::Refused>,
    ) -> Result<T, (ErrorCode, Vec<String>)> {
        self.registered_in(Turns::Held, work)
    }

    /// One act of the register's, and its rows once it is written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn registered_in<T>(
        &self,
        turns: Turns,
        work: impl Fn(&Register<'_>) -> Result<T, register::Refused>,
    ) -> Result<T, (ErrorCode, Vec<String>)> {
        let shared = &self.shared;
        let deps = &shared.deps;
        let rules = Rules(deps);
        let vault = Keys(deps);
        let mut rows = Kept::default();
        let done = turns.act(
            shared,
            |dir| {
                rows = Kept::default();
                let tree = Held { shared, dir };
                work(&Register {
                    tree: &tree,
                    facts: &rules,
                    vault: &vault,
                    certificates: &rules,
                    audit: &rows,
                })
                .map_err(|no| (no.code, no.errors))
            },
            || {
                let why = "The directory never held still. Try again.";
                (codes::STS_FED_0064, vec![why.to_string()])
            },
        );
        let rows = rows.0.into_inner().unwrap_or_else(PoisonError::into_inner);
        for (code, row) in rows {
            match code {
                Some(code) => deps.audit.failure(code.as_str(), &row),
                None => deps.audit.audit(&row),
            };
        }
        done
    }

    // A relationship as it stands, and what it still lacks.
    fn stands(&self, id: &str, message: String) -> Json {
        let all = relationships(&self.shared);
        let Some(entry) = entry_of(&all, id) else {
            return json!({ "ok": true, "message": message });
        };
        let record = record_of(entry);
        let missing = rules::missing(&Rules(&self.shared.deps), &record);
        json!({
            "ok": true,
            "relationship": shown(entry),
            "readiness": { "ready": missing.is_empty(), "missing": missing },
            "message": message,
        })
    }

    // `federation.create()`, with what a provider issues, and its key.
    fn create(self: &Arc<Self>, rt: &Handle, id: &str, body: &Json) -> Acted {
        let said = |name: &str| js::or_empty(body.get(name));
        let spec = json!({
            "fedId": id, "fedRole": said("role"),
            "fedProtocol": said("protocol"), "fedName": said("name"),
            "fedPeer": said("peer"), "fedApplication": said("application"),
            "fedProvider": said("provider"),
        });
        self.registered(|register| register.create(&spec))?;
        let mut notes = String::new();
        if !said("provider").is_empty() {
            for (field, given) in [
                ("fedClientId", "clientId"),
                ("fedClientSecret", "clientSecret"),
            ] {
                let value = js::trim(&said(given)).to_string();
                if value.is_empty() {
                    continue;
                }
                let set = self.registered(|register| {
                    register.update(id, field, &value, How::Set)
                });
                if let Err((_, errors)) = set {
                    notes.push_str(&format!(
                        " {field} was not set: {}",
                        errors.join(" ")
                    ));
                }
            }
        }
        let made = relationship(&self.shared, id);
        let key = match made.filter(Record::encrypts) {
            None => String::new(),
            Some(_) => {
                let why = "the encryption key was issued with the relationship";
                match self.rotate_key(rt, id, why) {
                    Ok(kid) => format!(
                        " Its encryption key, {kid}, is issued: give the \
                         partner the certificate or JWKS on its page."
                    ),
                    Err(no) => format!(
                        " ITS ENCRYPTION KEY WAS NOT ISSUED: {} Use \
                         rotate-key once the cause is fixed.",
                        no.why
                    ),
                }
            }
        };
        let mut out = self.stands(id, String::new());
        let missing: Vec<String> = out["readiness"]["missing"]
            .as_array()
            .into_iter()
            .flatten()
            .map(js::string)
            .collect();
        let missing = match missing.is_empty() {
            true => "nothing is missing".to_string(),
            false => missing.join(", "),
        };
        out["message"] = json!(format!(
            "Registered, and DISABLED.{key}{notes} Set what it needs — \
             {missing} — and then enable it. A relationship does nothing at \
             all until both are done."
        ));
        Ok(out)
    }

    // `federation.update()`, and the key or certificate a change asks for.
    fn set(
        self: &Arc<Self>,
        rt: &Handle,
        id: &str,
        field: &str,
        value: &str,
        how: How,
    ) -> Acted {
        let done =
            self.registered(|register| register.update(id, field, value, how))?;
        let (record, message) = (done.record, done.message);
        if field == "fedEncryptionKeyType" && record.encrypts() {
            let wanted = rules::encryption_policy(&record).key_type;
            let held = rules::current_encryption_key(&record);
            if held.is_none_or(|row| row["keyType"] != wanted.as_str()) {
                let why = format!("a key of the new type {wanted} was issued");
                let kid = self
                    .rotate_key(rt, id, &why)
                    .map_err(|no| (no.code, vec![no.why]))?;
                let message =
                    format!("{message} {}", rotated(&wanted, &kid, &record));
                return Ok(self.stands(id, message));
            }
        }
        let now = sts_core::time::now_ms_f64();
        if field == "fedFapi"
            && Profile::of(&record) == Some(Profile::Advanced)
            && material::presents_certificate(&record)
            && material::usable_certificate(&record, now).is_none()
        {
            let made = self.issue_client_certificate(
                rt,
                id,
                "a client certificate was issued when fedFapi became \
                 1-advanced",
                "the federation action set fedFapi",
                Turns::Held,
                false,
            );
            let more = match made {
                Ok(row) => format!(
                    "A TLS client certificate, serial {}, valid until {}, is \
                     current. Give the partner the certificate (or its \
                     subject DN, for tls_client_auth) published on the \
                     relationship's page.",
                    js::string(&row["serialHex"]),
                    js::string(&row["notAfter"])
                ),
                Err(no) => format!(
                    "ITS TLS CLIENT CERTIFICATE WAS NOT ISSUED: {} The \
                     scheduler job federation.client-certificate-renew and \
                     the first sign-in try again.",
                    no.why
                ),
            };
            return Ok(self.stands(id, format!("{message} {more}")));
        }
        Ok(self.stands(id, message))
    }

    fn rotate(self: &Arc<Self>, rt: &Handle, id: &str) -> Acted {
        let why = "the encryption key was rotated by an administrator";
        let kid = self
            .rotate_key(rt, id, why)
            .map_err(|no| (no.code, vec![no.why]))?;
        let Some(record) = relationship(&self.shared, id) else {
            return Ok(json!({ "ok": true, "kid": kid }));
        };
        let kind = rules::encryption_policy(&record).key_type;
        let mut out = self.stands(id, rotated(&kind, &kid, &record));
        out["kid"] = json!(kid);
        Ok(out)
    }

    /// One operation of the page. `None` for one that is not served here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(
        self: &Arc<Self>,
        asked: &Asked<'_>,
    ) -> Option<Answered> {
        if asked.family != "federation" {
            return None;
        }
        if asked.action.starts_with("federation-") {
            let rt = Handle::try_current().ok()?;
            return Some(answered(tokio::task::block_in_place(|| {
                self.shared.door.refresh();
                self.link_act(&rt, asked)
            })));
        }
        if asked.operation_id == "getFederationMap" {
            return Some(self.map(asked));
        }
        if asked.action.is_empty() {
            return Some(Answered {
                status: 200,
                body: self.view(asked),
                code: None,
            });
        }
        let served = [
            "create",
            "set",
            "add-value",
            "remove-value",
            "enable",
            "disable",
            "rotate-key",
            "check-partner",
            "register-partner",
            "delete",
        ];
        if asked.action.starts_with("signals-") {
            let signals = self.shared.signals()?;
            let rt = Handle::try_current().ok()?;
            return Some(answered(tokio::task::block_in_place(|| {
                self.shared.door.refresh();
                signals.partner_act(&rt, asked.action, asked.body, asked.base)
            })));
        }
        if !served.contains(&asked.action) {
            let why = format!(
                "Unknown action \"{}\". The ten are: {}.",
                asked.action,
                served.join(", ")
            );
            return Some(Answered {
                status: 400,
                body: json!({ "ok": false, "errors": [why] }),
                code: Some(codes::STS_ADMIN_0500),
            });
        }
        let rt = Handle::try_current()
            .inspect_err(|e| tracing::error!("federation: no runtime: {e}"))
            .ok()?;
        let acted = tokio::task::block_in_place(|| {
            self.shared.door.refresh();
            self.acted(&rt, asked)
        });
        Some(answered(acted))
    }

    fn acted(self: &Arc<Self>, rt: &Handle, asked: &Asked<'_>) -> Acted {
        let (action, body) = (asked.action, asked.body);
        let said = |name: &str| js::or_empty(body.get(name));
        let id = said("id");
        let id = js::trim(&id);
        if action == "create" {
            return self.create(rt, id, body);
        }
        if id.is_empty() {
            return refused(
                codes::STS_ADMIN_0576,
                "Name the relationship by its id, in `id`.",
            );
        }
        let (field, value) = (said("field"), said("value"));
        match action {
            "set" => self.set(rt, id, &field, &value, How::Set),
            "add-value" => self.set(rt, id, &field, &value, How::Add),
            "remove-value" => self.set(rt, id, &field, &value, How::Remove),
            "enable" => self.set(rt, id, "fedEnabled", "TRUE", How::Set),
            "disable" => self.set(rt, id, "fedEnabled", "FALSE", How::Set),
            "rotate-key" => self.rotate(rt, id),
            "check-partner" | "register-partner" => {
                let Some(record) = relationship(&self.shared, id) else {
                    return refused(
                        codes::STS_ADMIN_0575,
                        format!("There is no relationship called \"{id}\"."),
                    );
                };
                if action == "check-partner" {
                    let checked =
                        crate::let_go::while_nothing_is_held(rt, || {
                            self.check_partner(rt, &record)
                        });
                    checked.unwrap_or_else(|no| {
                        Err(super::keys::NotDone {
                            code: no.code,
                            why: no.why,
                        })
                    })
                } else {
                    self.register_partner(rt, asked.base, &record)
                }
                .map_err(|no| (no.code, vec![no.why]))
            }
            _ => {
                let remove = || self.registered(|register| register.remove(id));
                let gone = match self.shared.signals() {
                    Some(signals) => signals.forgetting(rt, id, remove),
                    None => remove(),
                }?;
                Ok(json!({ "ok": true, "message": gone.message }))
            }
        }
    }
}

fn answered(acted: Acted) -> Answered {
    match acted {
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

fn rotated(kind: &str, kid: &str, record: &Record) -> String {
    let keys = rules::encryption_keys(record);
    let more = if keys.len() > 1 {
        "The one it replaces still decrypts for \
         federation.encryptionKeyGraceS. "
    } else {
        ""
    };
    let what = if kind.starts_with("ml-kem") {
        "JWKS"
    } else {
        "certificate or JWKS"
    };
    format!(
        "A new {kind} encryption key, {kid}, is current. {more}Give the \
         partner the {what} published now."
    )
}
