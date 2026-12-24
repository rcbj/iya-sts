// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEYS AN ADMINISTRATOR ACTS ON: a service principal's, made, replaced
//! and deleted, and the versions a person's or a service's keys keep
//! (`krb5_person_keys.ts`' administrative half).
//!
//! **ONE ENTRY IS THE WHOLE APPLICATION**: an application that lists an SPN
//! on `krb5ServicePrincipalName` is that Kerberos service, so its key goes
//! on that entry; without one, on the `SPN@REALM` entry. The resolution is
//! the KDC's own, and an SPN two entries claim gets no key at all.
//!
//! **A KEYTAB IS HANDED OVER ONCE**, by the act that made the key, and
//! nothing here reads a stored key out again.

use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::realm as ambient;
use sts_kerberos::crypto::etype_name;
use sts_kerberos::keytab::{write_keytab, KeytabEntry};
use sts_registers::applications::Marked;

use super::keys::{instant, number, pairs, RECORD_VERSION};
use super::person_keys::{
    generation, info_of, is_tombstone, iso, kvnos_of, listed, Actor,
};
use super::realm::Context;
use super::register::{PersonEntry, ServiceEntry, Via};
use super::KerberosFamily;
use crate::family_saml::admin::no;

/// The mark on a key made for the acceptor rather than asked for.
const GENERATED: &str = "generated";

/// What an act answers, or why it is refused.
pub(super) type Done<T = Json> = Result<T, Marked>;

/// A service principal's name (`normaliseSpn()`).
pub(super) struct Spn {
    pub components: Vec<String>,
    pub spn: String,
    pub identifier: String,
}

/// The entry a service principal's key is on.
struct Holder {
    identifier: String,
    via: Via,
    entry: Option<ServiceEntry>,
    /// The other SPN the entry's one key is for, or ''.
    other: String,
}

/// What a new service key is made from.
struct Minting<'a> {
    spn: &'a Spn,
    holder: &'a str,
    entry: &'a ServiceEntry,
    kvno: i64,
    outgoing: Option<Json>,
    act: &'a str,
}

/// What dropping the previous versions needs to know of the entry.
pub(super) struct Dropping<'a> {
    pub kind: &'a str,
    pub label: &'a str,
    pub keys: &'a str,
    pub info: &'a str,
    pub ttl_seconds: i64,
}

/// `[{ etype, name }]`. A hot path of the lists, so it carries no span.
pub(super) fn etype_rows(etypes: &Json) -> Json {
    let all = etypes.as_array().into_iter().flatten();
    let row = |etype| json!({ "etype": etype, "name": etype_name(etype) });
    all.filter_map(number).map(row).collect()
}

/// A name a file can have.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn file_name(name: &str, kvno: i64) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || ".-".contains(c) {
            out.push(c);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    format!("{out}.kvno{kvno}.keytab")
}

fn via_of(by: &Actor) -> &str {
    if by.via.is_empty() {
        "console"
    } else {
        &by.via
    }
}

fn now() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

// A keytab's entries for one version of a key.
fn entries_of(
    realm: &str,
    components: &[String],
    kvno: i64,
    at_ms: i64,
    (order, keys): &(Vec<i64>, super::keys::KeyMap),
) -> Vec<KeytabEntry> {
    // In the order the key says its types, the strongest first.
    order
        .iter()
        .filter_map(|etype| keys.get_key_value(etype))
        .map(|(etype, key)| KeytabEntry {
            realm: realm.to_string(),
            components: components.to_vec(),
            name_type: None,
            timestamp: Some(at_ms / 1000),
            kvno: kvno as u32,
            etype: *etype,
            key: key.0.clone(),
        })
        .collect()
}

/// A keytab's text, as an answer carries it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn keytab_of(entries: &[KeytabEntry]) -> Result<Vec<u8>, String> {
    write_keytab(entries).map_err(|e| e.to_string())
}

/// Base64, for an answer.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn text_of(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl KerberosFamily {
    /// `noKdcHere()`: a realm without a KDC keeps no key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn kdc_here(&self) -> Done<std::sync::Arc<Context>> {
        let ctx = self.principals.contexts.of(&ambient::current_id());
        let state = super::admin::realm_state(self, &ctx);
        if ctx.kerberos.active {
            return Ok(ctx);
        }
        let reason = state["reason"].as_str().unwrap_or("");
        Err(no(
            codes::STS_KRB_0128,
            format!(
                "Trust realm \"{}\" has no KDC, so there is nothing here to \
                 hold a Kerberos key for: {}. Give the realm a krb5.realm of \
                 its own and turn krb5.enabled on, and its principals become \
                 the people and applications in its own directory.",
                ctx.kerberos.id,
                if reason.is_empty() {
                    "krb5.enabled is off for it"
                } else {
                    reason
                }
            ),
        ))
    }

    fn spn_of(ctx: &Context, raw: &str) -> Done<Spn> {
        let bad = |why: String| Err(no(codes::STS_ADMIN_0603, why));
        let realm = &ctx.kerberos.realm;
        let mut text = raw.trim();
        if let Some((spn, named)) = text.rsplit_once('@') {
            if named != realm {
                return bad(format!(
                    "\"{text}\" names the realm {named}, and this KDC is \
                     {realm}."
                ));
            }
            text = spn;
        }
        let components: Vec<String> =
            text.split('/').map(String::from).collect();
        let odd = |c: char| {
            c.is_whitespace() || c == '@' || c == '\\' || c < '\u{20}'
        };
        if components.len() < 2
            || components.iter().any(|c| c.is_empty() || c.contains(odd))
            || text.encode_utf16().count() > 255
        {
            return bad(format!(
                "\"{text}\" is not a service principal name: one is two or \
                 more non-empty components separated by \"/\", like \
                 HTTP/web.example.com, with no spaces and no \"@\" inside it."
            ));
        }
        if components[0].eq_ignore_ascii_case("krbtgt") {
            return bad(
                "krbtgt is the ticket-granting key every TGT in the realm is \
                 sealed under: it is not a service principal an operator \
                 creates, and has a rotation of its own (rotate-krbtgt and \
                 rotate-krbtgt-invalidate)."
                    .to_string(),
            );
        }
        Ok(Spn {
            components,
            spn: text.to_string(),
            identifier: format!("{text}@{realm}"),
        })
    }

    // `serviceHolder()` and `keyedForAnother()`.
    fn holder_of(&self, ctx: &Context, spn: &Spn) -> Done<Holder> {
        let realm = &ctx.kerberos.realm;
        let (holder, listers) = self
            .register
            .with(|view| view.service_of(&spn.identifier, realm));
        if !listers.is_empty() {
            let own = holder.via == Via::Entry;
            let mut claimants = listers.clone();
            if own {
                claimants.insert(0, spn.identifier.clone());
            }
            let how = if own {
                format!(
                    "an entry of its own, and {} listing it on \
                     krb5ServicePrincipalName",
                    listers.join(", ")
                )
            } else {
                "applications that each list it on krb5ServicePrincipalName"
                    .to_string()
            };
            return Err(no(
                codes::STS_ADMIN_1103,
                format!(
                    "{0} is claimed by {1} entries ({2}): {how}. One \
                     principal is one service, so its key is not changed \
                     until one entry remains: delete the entry {0} (once \
                     nothing needs the key it holds) or remove the SPN from \
                     all but one application.",
                    spn.identifier,
                    claimants.len(),
                    claimants.join(", ")
                ),
            ));
        }
        let entry = self
            .register
            .with(|view| view.service_entry(&holder.identifier));
        let other = entry
            .as_ref()
            .filter(|e| holder.via == Via::Listed && !e.keys.is_empty())
            .map(|e| self.held_spn(e))
            .filter(|held| *held != spn.spn)
            .unwrap_or_default();
        Ok(Holder {
            identifier: holder.identifier,
            via: holder.via,
            entry,
            other,
        })
    }

    // `heldSpnOf()`.
    fn held_spn(&self, entry: &ServiceEntry) -> String {
        let info = info_of(&entry.info);
        if let Some(spn) = info["spn"].as_str().filter(|s| !s.is_empty()) {
            return spn.to_string();
        }
        let record = self.keys.record(&entry.keys).unwrap_or(Json::Null);
        record["spn"].as_str().unwrap_or("").to_string()
    }

    /// `createServicePrincipal()`.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn create_service(&self, raw: &str, by: &Actor) -> Done {
        let ctx = self.kdc_here()?;
        let spn = KerberosFamily::spn_of(&ctx, raw)?;
        let holder = self.holder_of(&ctx, &spn)?;
        let (id, realm) = (&holder.identifier, &ctx.kerberos.realm);
        if !holder.other.is_empty() {
            return Err(no(
                codes::STS_ADMIN_1104,
                format!(
                    "The application {id} lists {} and already holds the key \
                     of {}@{realm}. One entry holds one service key, so {2} \
                     cannot get one of its own there: delete that key first, \
                     or list {2} on an application of its own.",
                    spn.identifier, holder.other, spn.spn
                ),
            ));
        }
        if holder.entry.as_ref().is_some_and(|e| !e.keys.is_empty()) {
            let on = if *id == spn.identifier {
                String::new()
            } else {
                format!(" on the application {id}")
            };
            return Err(no(
                codes::STS_ADMIN_0604,
                format!(
                    "{} already holds a stored key{on}. Rotate it to get a \
                     new keytab; creating it again would silently strand \
                     every service holding the current one.",
                    spn.identifier
                ),
            ));
        }
        if holder.entry.is_none() && holder.via == Via::Listed {
            return Err(no(
                codes::STS_ADMIN_0606,
                format!(
                    "The application {id}, which lists {}, has no entry any \
                     more.",
                    spn.identifier
                ),
            ));
        }
        let entry = match holder.entry {
            Some(entry) => entry,
            None => self.service_made(&spn, by)?,
        };
        self.mint_service(
            &ctx,
            Minting {
                spn: &spn,
                holder: id,
                entry: &entry,
                kvno: ctx.kerberos.kvno,
                outgoing: None,
                act: "created",
            },
            by,
        )
    }

    // The application entry, through the registry's own door.
    fn service_made(&self, spn: &Spn, by: &Actor) -> Done<ServiceEntry> {
        let made = self.register.with(|view| {
            view.apps.create_application(&json!({
                "identifier": spn.identifier, "kind": "kerberos-service",
                "protocols": ["krb5"],
                "fields": { "krb5ServicePrincipalName": spn.identifier },
                "actor": by.name,
            }))
        });
        let found = self.register.with(|v| v.service_entry(&spn.identifier));
        if let Some(entry) = found.filter(|_| made.answer["ok"] == true) {
            return Ok(entry);
        }
        let errors = made.answer["errors"].as_array().into_iter().flatten();
        let errors: Vec<&str> = errors.filter_map(Json::as_str).collect();
        let why = if errors.is_empty() {
            "the directory did not hold it afterwards".to_string()
        } else {
            errors.join(" ")
        };
        Err(no(
            codes::STS_ADMIN_0606,
            format!(
                "No application entry could be made for {}: {why}.",
                spn.identifier
            ),
        ))
    }

    // The holder of a key that is there, or 0605.
    fn keyed(
        &self,
        ctx: &Context,
        spn: &Spn,
        what: &str,
        end: &str,
    ) -> Done<(Holder, ServiceEntry)> {
        let holder = self.holder_of(ctx, spn)?;
        let entry = holder
            .entry
            .clone()
            .filter(|e| !e.keys.is_empty() && holder.other.is_empty());
        if let Some(entry) = entry {
            return Ok((holder, entry));
        }
        let other = if holder.other.is_empty() {
            String::new()
        } else {
            format!(
                " (its application {} holds the key of {})",
                holder.identifier, holder.other
            )
        };
        Err(no(
            codes::STS_ADMIN_0605,
            format!(
                "{} holds no stored key{what}{other}.{end}",
                spn.identifier
            ),
        ))
    }

    /// `rotateServicePrincipal()`.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn rotate_service(&self, raw: &str, by: &Actor) -> Done {
        let ctx = self.kdc_here()?;
        let spn = KerberosFamily::spn_of(&ctx, raw)?;
        let (holder, entry) =
            self.keyed(&ctx, &spn, " to rotate", " Create it first.")?;
        // A record that cannot be opened is replaced with nothing kept: no
        // ticket could be opened with it either.
        let record = self.keys.record(&entry.keys);
        let was = match &record {
            Some(record) => number(&record["kvno"]),
            None => number(&info_of(&entry.info)["kvno"]),
        };
        self.mint_service(
            &ctx,
            Minting {
                spn: &spn,
                holder: &holder.identifier,
                entry: &entry,
                kvno: was.unwrap_or(ctx.kerberos.kvno) + 1,
                outgoing: record
                    .filter(|record| record["spn"] == json!(spn.spn)),
                act: "rotated",
            },
            by,
        )
    }

    // `mintServiceKeys()`: random keys, sealed and written over the entry as
    // it was read, and the keytab that carries every version still kept, as
    // `ktadd` leaves it. No keytab leaves for a key that was not stored.
    fn mint_service(&self, ctx: &Context, of: Minting<'_>, by: &Actor) -> Done {
        let (keys, spn) = (&self.keys, of.spn);
        let (realm, kvno) = (&ctx.kerberos.realm, of.kvno);
        let at = now();
        let ttl = keys.ttl_seconds(false);
        let etypes = keys.offered(ctx);
        let unstored = |what: &str| {
            no(
                codes::STS_ADMIN_0607,
                format!(
                    "The new key for {} could not be {what}, so nothing was \
                     stored and no keytab was made.",
                    spn.spn
                ),
            )
        };
        let made = keys
            .random_keys(ctx)
            .map_err(|why| unstored(&format!("made ({why})")))?;
        let kept = keys.retire(of.outgoing.as_ref(), kvno, at, ttl, 0);
        let record = json!({
            "v": RECORD_VERSION, "spn": spn.spn, "realm": realm,
            "kvno": kvno, "createdAt": iso(at), "keys": made,
            "previous": kept,
        });
        let (value, sealed) = keys.seal(&record).ok_or_else(|| {
            unstored("encrypted under the key-encryption key")
        })?;
        let before = info_of(&of.entry.info);
        let first = before["createdAt"].as_str().filter(|t| !t.is_empty());
        let turned = if of.act == "rotated" {
            iso(at)
        } else {
            String::new()
        };
        let mut info = json!({
            "spn": spn.spn, "kvno": kvno, "etypes": etypes,
            "sealed": sealed,
            "createdAt": first.map_or_else(|| iso(at), String::from),
            "rotatedAt": turned,
            "retained": keys.retained_info(&json!(kept), at, ttl),
        });
        // A key made for this service's own acceptor stays one: an
        // operator's krb5.servicePassword wins over it.
        if let Some(as_) = before[GENERATED].as_str().filter(|g| !g.is_empty())
        {
            info[GENERATED] = json!(as_);
        }
        let keytab = |at_ms, kvno, keys: &Json| {
            let found = pairs(keys, &etypes);
            entries_of(realm, &spn.components, kvno, at_ms, &found)
        };
        let mut entries = keytab(at, kvno, &record["keys"]);
        for one in &kept {
            entries.extend(keytab(
                instant(&one["createdAt"]).unwrap_or(at),
                number(&one["kvno"]).unwrap_or(0),
                &one["keys"],
            ));
        }
        let bytes = keytab_of(&entries)
            .map_err(|why| unstored(&format!("put in a keytab ({why})")))?;
        let text = info.to_string();
        if !self
            .register
            .write_service(of.entry, Some(&value), Some(&text))
        {
            return Err(no(
                codes::STS_ADMIN_1105,
                format!(
                    "The Kerberos key of {} on {} was {} by another request \
                     at the same moment, and the store kept that one, so NO \
                     keytab is handed over here: it would hold a key nothing \
                     accepts. Look at the principal again; rotate it for a \
                     keytab of the key that stands.",
                    spn.identifier, of.holder, of.act
                ),
            ));
        }
        Ok(self.minted(&of, by, &info, &kept, &bytes))
    }

    // `mintedService()`: the audit row, the log line and the answer.
    fn minted(
        &self,
        of: &Minting<'_>,
        by: &Actor,
        info: &Json,
        kept: &[Json],
        bytes: &[u8],
    ) -> Json {
        let (spn, act, kvno) = (of.spn, of.act, of.kvno);
        let on = if of.holder == spn.identifier {
            String::new()
        } else {
            format!(" on the application {}", of.holder)
        };
        let kvnos = kvnos_of(kept);
        self.shared.deps.audit.audit(&json!({
            "action": format!("admin.krb5.service.{act}"),
            "actor": by.name, "protocol": "Kerberos",
            "channel": "internal", "target": spn.identifier,
            "summary": format!(
                "The Kerberos service principal {} was {act}{on} with a \
                 random key (kvno {kvno}) through the {}",
                spn.identifier, via_of(by)
            ),
            "detail": { "kvno": kvno, "etypes": info["etypes"],
                        "application": of.holder, "via": via_of(by),
                        "retainedKvnos": kvnos },
        }));
        tracing::info!(
            "krb5-keys: {}{on} {act} at kvno {kvno} (kept: {}); its keytab \
             was handed to the caller and is not kept.",
            spn.identifier,
            listed(&kvnos)
        );
        let ttl = self.keys.ttl_seconds(false);
        let retained = self.keys.retained_rows(&info["retained"], ttl);
        let also = if kvnos.is_empty() {
            String::new()
        } else {
            format!(
                " The keytab also carries the previous kvno {}, which this \
                 KDC and its acceptor still accept for tickets already \
                 issued under it until {} (krb5.retainedKeyTtlS).",
                listed(&kvnos),
                expiries(&retained)
            )
        };
        let mut all = vec![kvno];
        all.extend(&kvnos);
        json!({
            "ok": true, "act": act, "spn": spn.spn,
            "principal": spn.identifier, "application": of.holder,
            "kvno": kvno, "etypes": info["etypes"],
            "sealed": info["sealed"], "retained": retained,
            "keytabKvnos": all, "keytabFilename": file_name(&spn.spn, kvno),
            "keytab": text_of(bytes),
            "message": format!(
                "The Kerberos service principal {} was {act}{on} at kvno \
                 {kvno}. Its keytab is in this answer and is not kept: it \
                 cannot be downloaded again, only replaced by \
                 rotating.{also}",
                spn.identifier
            ),
        })
    }

    /// `deleteServicePrincipal()`.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn delete_service(&self, raw: &str, by: &Actor) -> Done {
        let ctx = self.kdc_here()?;
        let spn = KerberosFamily::spn_of(&ctx, raw)?;
        let (holder, entry) = self.keyed(&ctx, &spn, "", "")?;
        if !self.register.write_service(&entry, None, None) {
            return Err(no(
                codes::STS_ADMIN_0607,
                format!(
                    "The stored key for {} could not be removed from its \
                     application entry.",
                    spn.identifier
                ),
            ));
        }
        let on = if holder.identifier == spn.identifier {
            String::new()
        } else {
            format!(" on the application {}", holder.identifier)
        };
        self.shared.deps.audit.audit(&json!({
            "action": "admin.krb5.service.deleted", "actor": by.name,
            "protocol": "Kerberos", "channel": "internal",
            "target": spn.identifier,
            "summary": format!(
                "The stored key for the Kerberos service principal {}{on} \
                 was deleted through the {}",
                spn.identifier, via_of(by)
            ),
            "detail": { "kvno": info_of(&entry.info)["kvno"],
                        "application": holder.identifier,
                        "via": via_of(by) },
        }));
        Ok(json!({
            "ok": true, "spn": spn.spn, "principal": spn.identifier,
            "application": holder.identifier,
            "message": format!(
                "The stored key for {} is gone. The application entry stays, \
                 as every entry this registry records does; a ticket for \
                 that SPN is now keyed as it was before a key was stored — \
                 from krb5.servicePassword if it is the acceptor's own name, \
                 and not at all in product mode otherwise.",
                spn.identifier
            ),
        }))
    }

    // A person by the name given, or 0608.
    fn person_named(&self, raw: &str, to: &str) -> Done<(String, PersonEntry)> {
        let who = raw.trim().to_string();
        if !super::keys::is_person_name(&who) {
            return Err(no(
                codes::STS_ADMIN_0608,
                format!("Name the person whose {to}, as `username`."),
            ));
        }
        match self.keys.person(&who) {
            Some(entry) => Ok((who, entry)),
            None => Err(no(
                codes::STS_ADMIN_0608,
                format!(
                    "There is nobody called \"{who}\" in this trust realm's \
                     directory, which is the one its KDC reads."
                ),
            )),
        }
    }

    /// `clearPersonKeys()`.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn clear_person(&self, raw: &str, by: &Actor) -> Done {
        let ctx = self.kdc_here()?;
        let (who, entry) = self.person_named(raw, "Kerberos keys to clear")?;
        if entry.keys.is_empty()
            && (entry.info.is_empty() || is_tombstone(&info_of(&entry.info)))
        {
            return Ok(json!({
                "ok": true, "cleared": false, "username": who,
                "message": format!(
                    "{who} holds no Kerberos keys, so there was nothing to \
                     clear."
                ),
            }));
        }
        // ONE GENERATION UP: a derivation that read the one before abandons
        // itself when it next looks.
        let left = json!({
            "clearGeneration": generation(&entry.info) + 1,
            "clearedAt": iso(now()),
        });
        if !self
            .register
            .write_person(&entry, None, Some(&left.to_string()))
        {
            return Err(changed(&who));
        }
        let through = format!("cleared through the {}", via_of(by));
        self.shared.deps.audit.audit(&json!({
            "action": "admin.krb5.keys.cleared", "actor": by.name,
            "protocol": "Kerberos", "channel": "internal",
            "target": format!("{who}@{}", ctx.kerberos.realm),
            "summary": format!("The Kerberos keys of {who} were {through}"),
            "detail": { "via": via_of(by) },
        }));
        self.signal(&who, "delete", Some(by), &through, None);
        Ok(json!({
            "ok": true, "cleared": true, "username": who,
            "message": format!(
                "The Kerberos keys of {who} are cleared, previous versions \
                 included. Their next AS-REQ is refused with \"sign in \
                 once\"; their next verified sign-in derives new keys at the \
                 next kvno."
            ),
        }))
    }

    /// `dropPrevious()`: a window ended now, the current key untouched.
    /// `write` says whether both halves went over the entry as it was read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn drop_previous(
        &self,
        of: &Dropping<'_>,
        by: &Actor,
        write: impl FnOnce(&str, &str) -> bool,
    ) -> Done<Map<String, Json>> {
        let label = of.label;
        if of.keys.is_empty() {
            return Err(no(
                codes::STS_ADMIN_0605,
                format!(
                    "{label} holds no stored Kerberos key, so there are no \
                     previous versions to drop."
                ),
            ));
        }
        let mut record = self.keys.opened(of.keys).map_err(|why| {
            no(
                codes::STS_ADMIN_0607,
                format!(
                    "The stored Kerberos key for {label} cannot be opened on \
                     this service ({why}), so its previous versions cannot \
                     be dropped without rewriting a key it cannot read. \
                     Clear or rotate it instead."
                ),
            )
        })?;
        let answer = |body: Json| match body {
            Json::Object(body) => Ok(body),
            _ => Ok(Map::new()),
        };
        let stored = record["previous"].clone();
        if stored.as_array().is_none_or(Vec::is_empty) {
            return answer(json!({
                "ok": true, "dropped": 0, "kvnos": [], "principal": label,
                "message": format!(
                    "{label} keeps no previous key version, so there was \
                     nothing to drop."
                ),
            }));
        }
        let live = self.keys.retained_info(&stored, now(), of.ttl_seconds);
        let kvnos = kvnos_of(&live);
        record["previous"] = json!([]);
        let mut info = info_of(of.info);
        if !info.is_object() {
            info = json!({});
        }
        info["retained"] = json!([]);
        let Some((value, _)) = self.keys.seal(&record) else {
            return Err(no(
                codes::STS_ADMIN_0607,
                format!(
                    "The previous Kerberos key versions of {label} could not \
                     be removed from its entry."
                ),
            ));
        };
        if !write(&value, &info.to_string()) {
            return Err(changed(label));
        }
        let which = if kvnos.is_empty() {
            "none still in their window".to_string()
        } else {
            format!("kvno {}", listed(&kvnos))
        };
        self.shared.deps.audit.audit(&json!({
            "action": "admin.krb5.previous.dropped", "actor": by.name,
            "protocol": "Kerberos", "channel": "internal", "target": label,
            "summary": format!(
                "The previous Kerberos key versions of {label} ({which}) \
                 were dropped through the {}",
                via_of(by)
            ),
            "detail": { "kind": of.kind, "kvnos": kvnos,
                        "via": via_of(by) },
        }));
        let current = number(&record["kvno"]).unwrap_or(0);
        let message =
            if kvnos.is_empty() {
                format!(
                    "{label} kept only previous versions already past their \
                 window; they are removed from storage now."
                )
            } else {
                format!(
                "Dropped previous kvno {} of {label}. A ticket issued under \
                 {} is now refused KRB_AP_ERR_BADKEYVER; kvno {current} is \
                 untouched.",
                listed(&kvnos),
                if kvnos.len() == 1 { "it" } else { "any of them" }
            )
            };
        answer(json!({
            "ok": true, "dropped": kvnos.len(), "kvnos": kvnos,
            "principal": label, "currentKvno": current, "message": message,
        }))
    }

    /// `dropPreviousPersonKeys()`.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn drop_person(&self, raw: &str, by: &Actor) -> Done {
        let ctx = self.kdc_here()?;
        let (who, entry) =
            self.person_named(raw, "previous Kerberos key versions to drop")?;
        let of = Dropping {
            kind: "person",
            label: &format!("{who}@{}", ctx.kerberos.realm),
            keys: &entry.keys,
            info: &entry.info,
            ttl_seconds: self.keys.ttl_seconds(false),
        };
        let mut done = self.drop_previous(&of, by, |keys, info| {
            self.register.write_person(&entry, Some(keys), Some(info))
        })?;
        done.insert("username".into(), json!(who));
        let kvnos: Vec<i64> = done["kvnos"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(number)
            .collect();
        if !kvnos.is_empty() {
            let why = format!("previous kvno {} dropped", listed(&kvnos));
            self.signal(&who, "revoke", Some(by), &why, None);
        }
        Ok(done.into())
    }

    /// `dropPreviousServiceKeys()`: this realm's krbtgt is accepted too.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn drop_service(&self, raw: &str, by: &Actor) -> Done {
        let ctx = self.kdc_here()?;
        let own = super::keys::Keys::krbtgt_identifier(&ctx);
        let text = raw.trim();
        let krbtgt = own.split('@').next().unwrap_or("").to_string();
        let (kind, spn, entry, application) = if text == own || text == krbtgt {
            let entry = self.register.with(|v| v.service_entry(&own));
            ("krbtgt", krbtgt, entry, None)
        } else {
            let spn = KerberosFamily::spn_of(&ctx, raw)?;
            let holder = self.holder_of(&ctx, &spn)?;
            if !holder.other.is_empty() {
                return Err(no(
                    codes::STS_ADMIN_0605,
                    format!(
                        "{} holds no stored key: its application {} holds \
                         another SPN's.",
                        spn.identifier, holder.identifier
                    ),
                ));
            }
            ("service", spn.spn, holder.entry, Some(holder.identifier))
        };
        let entry = entry.unwrap_or_default();
        let of = Dropping {
            kind,
            label: &format!("{spn}@{}", ctx.kerberos.realm),
            keys: &entry.keys,
            info: &entry.info,
            ttl_seconds: self.keys.ttl_seconds(kind == "krbtgt"),
        };
        let mut done = self.drop_previous(&of, by, |keys, info| {
            self.register.write_service(&entry, Some(keys), Some(info))
        })?;
        done.insert("spn".into(), json!(spn));
        if let Some(application) = application {
            done.insert("application".into(), json!(application));
        }
        Ok(done.into())
    }

    /// `listPeopleKeys()`: who holds keys, by name. What a clear leaves is
    /// no row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn people_keyed(&self) -> Vec<PersonEntry> {
        let mut rows = self.register.with(super::register::View::people_keyed);
        rows.retain(|one| {
            !one.keys.is_empty() || !is_tombstone(&info_of(&one.info))
        });
        rows.sort_by(|a, b| {
            sts_registers::js::locale_compare(&a.username, &b.username)
        });
        rows
    }

    /// One row of `describePeople()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn person_row(&self, ctx: &Context, one: &PersonEntry) -> Json {
        let info = info_of(&one.info);
        let stamp = super::keys::stamp_of(&one.password_hash);
        let ttl = self.keys.ttl_seconds(false);
        json!({
            "retained": self.keys.retained_rows(&info["retained"], ttl),
            "username": one.username,
            "principal": format!("{}@{}", one.username, ctx.kerberos.realm),
            "kvno": number(&info["kvno"]),
            "etypes": etype_rows(&info["etypes"]),
            "derivedAt": info["derivedAt"].as_str().unwrap_or(""),
            "derivedOn": info["event"].as_str().unwrap_or(""),
            "sealed": info["sealed"] == json!(true),
            "current": !one.password_hash.is_empty()
                && info["stamp"] == json!(stamp),
            "iterationsCurrent": !self.info_below_count(&info),
        })
    }

    /// `listServices()`, with whether the key is one made for this service's
    /// own acceptor (`servicesForRotation()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn services_keyed(&self, ctx: &Context) -> Vec<(Json, bool)> {
        let ttl = self.keys.ttl_seconds(false);
        let held = self.register.with(super::register::View::services_keyed);
        let mut rows: Vec<(Json, bool)> = held
            .into_iter()
            .filter(|(id, _)| !id.to_lowercase().starts_with("krbtgt/"))
            .map(|(application, entry)| {
                let info = info_of(&entry.info);
                let said = |key: &str| info[key].as_str().unwrap_or("");
                let principal = if said("spn").is_empty() {
                    application.clone()
                } else {
                    format!("{}@{}", said("spn"), ctx.kerberos.realm)
                };
                let spn = principal
                    .rsplit_once('@')
                    .map_or(principal.as_str(), |(spn, _)| spn);
                let row = json!({
                    "retained":
                        self.keys.retained_rows(&info["retained"], ttl),
                    "principal": principal, "application": application,
                    "spn": spn, "kvno": number(&info["kvno"]),
                    "etypes": etype_rows(&info["etypes"]),
                    "createdAt": said("createdAt"),
                    "rotatedAt": said("rotatedAt"),
                    "sealed": info["sealed"] == json!(true),
                    "held": !entry.keys.is_empty(),
                });
                (row, said(GENERATED) == "acceptor")
            })
            .collect();
        rows.sort_by(|(a, _), (b, _)| {
            sts_registers::js::locale_compare(
                a["principal"].as_str().unwrap_or(""),
                b["principal"].as_str().unwrap_or(""),
            )
        });
        rows
    }
}

/// The instants a list of kept versions ends at.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn expiries(retained: &[Json]) -> String {
    let all: Vec<&str> = retained
        .iter()
        .filter_map(|one| one["expiresAt"].as_str())
        .collect();
    all.join(", ")
}

fn changed(label: &str) -> Marked {
    no(
        codes::STS_ADMIN_0999,
        format!(
            "The Kerberos keys of {label} were changed by another request \
             meanwhile, so nothing was changed here. Look at them again and \
             retry."
        ),
    )
}
