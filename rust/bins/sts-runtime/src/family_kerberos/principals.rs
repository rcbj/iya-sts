// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PRINCIPAL DATABASE (`kerberos/krb5_principals.js`), per trust
//! realm: the accounts the settings build, those made on first sight in a
//! demonstration realm, and a row per directory person that has asked for
//! a ticket, which is where their RID and their sign-outs are kept.
//!
//! A row is `krb5.principals`' own JSON, so a node of either runtime reads
//! the other's. A KEY IS NEVER IN ONE: a person's and a service's come
//! from the directory each time they are used, and a key derived from a
//! password is kept in a bounded cache.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_cache::{BoundedLru, CacheRegistry, LruOptions};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, Reconcile, StoreHandles, StoreSpec};
use sts_crypto::jws_alg::Hash;
use sts_kdc::ports::Secret;
use sts_kdc::principals::{
    auto_rid, rid, service_domain_of, service_salt, successor_rid, uac,
    user_salt, PacIdentity, Principal, RidHolder, SignOut,
};

use super::keys::{Held, Keys, PersonKeys};
use super::realm::{Context, Contexts, PERSON_SIDS};

/// `MAX_KEYED_PRINCIPALS`, for each of the five encryption types.
const MAX_DERIVED_KEYS: usize = 4096 * 5;
/// The members of a row that a running service changes; every other one of
/// a configured account is what the settings build.
const RUNTIME_FIELDS: [&str; 3] =
    ["signedOutAt", "signOutHorizon", "signOutClearedAt"];

/// An instant as a row holds one; `null` for none.
// A hot path, once for each instant of a row: no span.
pub(super) fn iso(ms: Option<i64>) -> Json {
    ms.and_then(chrono::DateTime::from_timestamp_millis)
        .map_or(Json::Null, |t| {
            json!(t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        })
}

fn ms(value: &Json) -> Option<i64> {
    if let Some(n) = value.as_f64() {
        return Some(n as i64);
    }
    chrono::DateTime::parse_from_rfc3339(value.as_str()?)
        .ok()
        .map(|t| t.timestamp_millis())
}

fn whole(value: &Json) -> Option<i64> {
    value.as_f64().map(|n| n as i64)
}

fn wholes(value: &Json) -> Vec<i64> {
    let all = value.as_array().into_iter().flatten();
    all.filter_map(whole).collect()
}

/// A principal as `krb5.principals` keeps it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn row_of(p: &Principal) -> Json {
    let mut row = json!({
        "name": p.name, "type": p.r#type, "realm": p.realm,
        "password": p.password.as_ref().map(|s| s.0.clone()),
        "directoryKeys": p.directory_keys, "salt": p.salt,
        "etypes": p.etypes, "requiresPreAuth": p.requires_pre_auth,
        "revoked": p.revoked, "passwordExpired": p.password_expired,
        "description": p.description, "autoCreated": p.auto_created,
        "pac": {
            "rid": p.pac.rid, "primaryGroupRid": p.pac.primary_group_rid,
            "groups": p.pac.groups,
            "userAccountControl": p.pac.user_account_control,
            "extraSids": p.pac.extra_sids, "fullName": p.pac.full_name,
            "passwordMustChange": iso(p.pac.password_must_change),
        },
        "kvno": p.kvno,
        "signedOutAt": iso(p.sign_out.signed_out_at),
        "signOutHorizon": iso(p.sign_out.horizon),
        "signOutClearedAt": iso(p.sign_out.cleared_at),
    });
    if !p.iterations.is_empty() {
        let counts: serde_json::Map<String, Json> = p
            .iterations
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        row["iterations"] = Json::Object(counts);
    }
    if !p.entry_uuid.is_empty() {
        row["entryUuid"] = json!(p.entry_uuid);
    }
    if p.retired {
        row["retired"] = json!(true);
    }
    if !p.retired_rids.is_empty() {
        row["retiredRids"] = json!(p.retired_rids);
    }
    row
}

fn sign_out_of(row: &Json) -> SignOut {
    SignOut {
        signed_out_at: ms(&row["signedOutAt"]),
        horizon: ms(&row["signOutHorizon"]),
        cleared_at: ms(&row["signOutClearedAt"]),
    }
}

/// A principal read back from its row; `None` for what is not one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn principal_of(row: &Json) -> Option<Principal> {
    let strings = |v: &Json| -> Vec<String> {
        let all = v.as_array().into_iter().flatten();
        all.filter_map(|s| s.as_str().map(String::from)).collect()
    };
    let text = |v: &Json| v.as_str().unwrap_or("").to_string();
    let name = strings(&row["name"]);
    if !row["name"].is_array() || name.is_empty() {
        return None;
    }
    let small = |v: &Json, or: u32| {
        v.as_f64()
            .map_or(or, |n| u32::try_from(n as i64).unwrap_or(or))
    };
    let usual = PacIdentity::default();
    let pac = &row["pac"];
    let counts = row["iterations"].as_object().into_iter().flatten();
    Some(Principal {
        name,
        r#type: whole(&row["type"]).unwrap_or(1),
        realm: text(&row["realm"]),
        password: row["password"].as_str().map(|s| Secret(s.to_string())),
        salt: text(&row["salt"]),
        etypes: wholes(&row["etypes"]),
        kvno: whole(&row["kvno"]).unwrap_or(0),
        requires_pre_auth: row["requiresPreAuth"] != false,
        revoked: row["revoked"] == true,
        password_expired: row["passwordExpired"] == true,
        directory_keys: row["directoryKeys"] == true,
        auto_created: row["autoCreated"] == true,
        description: text(&row["description"]),
        pac: PacIdentity {
            rid: small(&pac["rid"], usual.rid),
            primary_group_rid: small(
                &pac["primaryGroupRid"],
                usual.primary_group_rid,
            ),
            groups: wholes(&pac["groups"])
                .into_iter()
                .filter_map(|n| u32::try_from(n).ok())
                .collect(),
            user_account_control: small(
                &pac["userAccountControl"],
                usual.user_account_control,
            ),
            extra_sids: strings(&pac["extraSids"]),
            full_name: pac["fullName"].as_str().map(String::from),
            password_must_change: ms(&pac["passwordMustChange"]),
        },
        iterations: counts
            .filter_map(|(k, v)| Some((k.parse().ok()?, whole(v)?)))
            .collect(),
        sign_out: sign_out_of(row),
        entry_uuid: text(&row["entryUuid"]),
        retired: row["retired"] == true,
        retired_rids: wholes(&row["retiredRids"]),
        ..Principal::default()
    })
}

fn with_sign_out(mut row: Json, from: &SignOut) -> Json {
    let mut kept = sign_out_of(&row);
    kept.merge(from);
    row["signedOutAt"] = iso(kept.signed_out_at);
    row["signOutHorizon"] = iso(kept.horizon);
    row["signOutClearedAt"] = iso(kept.cleared_at);
    row
}

/// `reconcileRestored()` and `reconcileRemoved()`: what another node's or
/// an earlier start's row may change here.
///
/// RUN UNDER THE STORE'S OWN LOCK, so it reads the contexts and never the
/// store.
struct Rules(Arc<Contexts>);

impl Reconcile<Json> for Rules {
    fn restore(
        &self,
        key: &str,
        incoming: Json,
        held: Option<&Json>,
        realm: &str,
    ) -> Result<Option<Json>, String> {
        if principal_of(&incoming).is_none() {
            tracing::warn!(
                "{}krb5: a stored row under \"{key}\" is not a principal \
                 record, so it was not restored.",
                tag(codes::STS_KRB_0112)
            );
            return Ok(None);
        }
        let ctx = self.0.of(realm);
        if let Some(built) = ctx.configured.get(key) {
            let here = held.cloned().unwrap_or_else(|| row_of(built));
            let differing: Vec<&str> = here
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, _)| name.as_str())
                .filter(|n| !RUNTIME_FIELDS.contains(n))
                .filter(|n| here[*n] != incoming[*n])
                .collect();
            if !differing.is_empty() {
                tracing::warn!(
                    "{}krb5: the stored row for the configured principal \
                     {key} differs from what this process's settings build, \
                     in {}. The settings were kept; only {} were merged from \
                     the row, each as the later of the two. The stored row \
                     is corrected the next time this principal is written.",
                    tag(codes::STS_KRB_0111),
                    differing.join(", "),
                    RUNTIME_FIELDS.join(", ")
                );
            }
            return Ok(Some(with_sign_out(here, &sign_out_of(&incoming))));
        }
        if incoming["autoCreated"] == true || incoming["directoryKeys"] == true
        {
            return Ok(Some(match held {
                Some(held) => with_sign_out(incoming, &sign_out_of(held)),
                None => incoming,
            }));
        }
        tracing::warn!(
            "{}krb5: the stored principal {key} was not restored: it is not \
             auto-created or directory-keyed, and this process's settings do \
             not configure it (a different mode, a refused published \
             password, or a renamed principal).",
            tag(codes::STS_KRB_0112)
        );
        Ok(None)
    }

    fn remove(
        &self,
        key: &str,
        _held: Option<&Json>,
        realm: &str,
    ) -> Result<bool, String> {
        if self.0.of(realm).configured.contains_key(key) {
            tracing::warn!(
                "{}krb5: a stored removal of the configured principal {key} \
                 was refused; it exists because this process's settings \
                 build it.",
                tag(codes::STS_KRB_0113)
            );
            return Ok(false);
        }
        Ok(true)
    }
}

/// Every trust realm's principals.
pub struct Principals {
    pub contexts: Arc<Contexts>,
    pub rows: RealmMap<Json>,
    derived: BoundedLru<Vec<u8>, Secret<Vec<u8>>>,
    /// Held while a principal is made or replaced, so two requests never
    /// give two principals one RID, or one principal two.
    making: Mutex<()>,
    /// The realms whose configured accounts are in the store, by the
    /// context they came from.
    // realm: forgotten with it.
    placed: Mutex<BTreeMap<String, Arc<Context>>>,
}

impl Principals {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        contexts: Arc<Contexts>,
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        caches: Option<&CacheRegistry>,
    ) -> Principals {
        let rows = RealmMap::with_reconcile(
            lifecycle,
            handles,
            StoreSpec::persisted("krb5.principals"),
            Some(Arc::new(Rules(contexts.clone()))),
        );
        let mut options =
            LruOptions::new("krb5.long-term-keys", || MAX_DERIVED_KEYS);
        options.title = Some("Kerberos long-term keys".to_string());
        options.description = Some(
            "Each registered principal's long-term keys, derived from its \
             password with string-to-key once per encryption type and held \
             for every ticket after it."
                .to_string(),
        );
        options.owner = Some("kerberos/krb5_principals.js".to_string());
        options.lifetime = Some(
            "No expiry: filed under a hash of what a key is derived from, \
             so a changed password is another entry; never persisted."
                .to_string(),
        );
        Principals {
            contexts,
            rows,
            derived: BoundedLru::new(options, caches),
            making: Mutex::new(()),
            placed: Mutex::new(BTreeMap::new()),
        }
    }

    /// `registerConfigured()` for a whole realm: its configured accounts
    /// put into the store, each keeping the sign-outs it holds; and those
    /// a changed setting no longer builds taken out. Once a context.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn realm(&self, id: &str) -> Arc<Context> {
        let ctx = self.contexts.of(id);
        let mut placed =
            self.placed.lock().unwrap_or_else(PoisonError::into_inner);
        let before = placed.get(id).cloned();
        let same = |old: &Arc<Context>| old.configured == ctx.configured;
        if !ctx.kerberos.active || before.as_ref().is_some_and(same) {
            return ctx;
        }
        let rows = self.rows.in_realm(id);
        for (key, account) in &ctx.configured {
            let row = row_of(account);
            let held = rows.get(key);
            let row = match &held {
                Some(held) => with_sign_out(row, &sign_out_of(held)),
                None => row,
            };
            if held.as_ref() != Some(&row) {
                rows.set(key, row);
            }
        }
        if let Some(old) = before {
            let served = ctx.kerberos.served();
            let gone = rows.retain(|key, row| {
                let dropped = old.configured.contains_key(key)
                    && !ctx.configured.contains_key(key);
                let of = row["realm"].as_str().unwrap_or("");
                !dropped && served.iter().any(|one| one == of)
            });
            tracing::info!(
                "krb5: trust realm \"{id}\" changed a setting its principal \
                 database is built from, so the database was rebuilt: \
                 Kerberos realm {}, {} configured account(s); {gone} \
                 account(s) the new settings no longer build were removed.",
                ctx.kerberos.realm,
                ctx.configured.len()
            );
        }
        placed.insert(id.to_string(), ctx.clone());
        ctx
    }

    /// A removed realm, forgotten.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, id: &str) {
        self.contexts.forget(id);
        self.placed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    /// The key a password gives, derived once and kept. Slow on purpose
    /// where it is not kept, so it is asked on the crypto pool only.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn derived_key(
        &self,
        principal: &Principal,
        etype: i64,
        derive: impl FnOnce() -> sts_kerberos::Krb5Result<Vec<u8>>,
    ) -> sts_kerberos::Krb5Result<Vec<u8>> {
        let password = principal.password.as_ref().map_or("", |p| &p.0);
        let mut of = Vec::new();
        for part in [password.as_bytes(), principal.salt.as_bytes()] {
            of.extend_from_slice(&(part.len() as u64).to_be_bytes());
            of.extend_from_slice(part);
        }
        of.extend_from_slice(&etype.to_be_bytes());
        let name = Hash::Sha256.digest(&of).to_vec();
        if let Some(key) = self.derived.get(&name) {
            return Ok(key.0);
        }
        let key = derive()?;
        self.derived.insert(name, Secret(key.clone()));
        Ok(key)
    }
}

/// One trust realm's database, for one request.
pub struct RealmPrincipals {
    pub all: Arc<Principals>,
    pub keys: Arc<Keys>,
    pub ctx: Arc<Context>,
    /// The etypes the mode lets this KDC use.
    pub offered: Vec<i64>,
    pub auto_creates: bool,
    pub unknown: Vec<String>,
}

fn keyed(mut p: Principal, held: Held) -> Principal {
    p.kvno = held.kvno;
    p.etypes = held.etypes;
    p.keys = held.keys;
    p.retained = held.retained;
    p
}

impl RealmPrincipals {
    fn realm(&self) -> &str {
        &self.ctx.kerberos.realm
    }

    fn row(&self, key: &str) -> Option<Principal> {
        self.all
            .rows
            .in_realm(&self.ctx.kerberos.id)
            .get(key)
            .as_ref()
            .and_then(principal_of)
    }

    fn put(&self, p: &Principal) {
        self.all
            .rows
            .in_realm(&self.ctx.kerberos.id)
            .set(&p.key(), row_of(p));
    }

    fn holders(&self) -> Vec<RidHolder> {
        self.all
            .rows
            .in_realm(&self.ctx.kerberos.id)
            .entries()
            .into_iter()
            .map(|(key, row)| RidHolder {
                key,
                rid: whole(&row["pac"]["rid"]),
                retired: wholes(&row["retiredRids"]),
            })
            .collect()
    }

    fn making(&self) -> std::sync::MutexGuard<'_, ()> {
        self.all
            .making
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    // A person's record under a RID of their own: the one held, kept in
    // step with the directory, or a new one where nobody's or somebody
    // else's was there.
    fn person_record(
        &self,
        name: &str,
        entry_uuids: &[String],
        fresh: impl FnOnce(&mut Principal),
        update: impl FnOnce(&mut Principal) -> bool,
        replaces: impl FnOnce(&Principal) -> bool,
    ) -> Option<Principal> {
        let realm = self.realm().to_string();
        let key = format!("{name}@{realm}");
        let _making = self.making();
        let mut held = self.row(&key);
        if let Some(one) = &mut held {
            if !one.retired && one.bound_elsewhere(entry_uuids) {
                tracing::info!(
                    "krb5: {key} was bound to a deleted entry; the person \
                     now under the name gets a RID of their own."
                );
                one.retire();
            }
        }
        if let Some(mut one) =
            held.clone().filter(|one| !one.retired && !replaces(one))
        {
            let changed = update(&mut one);
            let unbound = one.unbound(entry_uuids);
            if unbound {
                one.inherit_from(None, entry_uuids);
            }
            if changed || unbound {
                self.put(&one);
            }
            return Some(one);
        }
        let rid =
            match successor_rid(name, &realm, held.as_ref(), &self.holders()) {
                Ok(rid) => u32::try_from(rid).ok()?,
                Err(e) => {
                    tracing::error!("krb5: {key} was given no RID: {e}");
                    return None;
                }
            };
        let mut made = self.ctx.account(&[name], 1, "");
        made.password = None;
        made.directory_keys = true;
        made.pac.rid = rid;
        fresh(&mut made);
        made.inherit_from(held.as_ref(), entry_uuids);
        self.put(&made);
        Some(made)
    }

    /// `directoryUser()`: a person of the directory with the keys their
    /// entry holds now, or why the KDC refuses them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn directory_user(
        &self,
        name: &str,
    ) -> Result<Principal, sts_kdc::principals::PersonKeysState> {
        use sts_kdc::principals::PersonKeysState as State;
        let (held, entry_uuids) = match self.keys.person_keys(name, &self.ctx) {
            PersonKeys::Usable { held, entry_uuids } => (*held, entry_uuids),
            PersonKeys::Refused { state, .. } => {
                tracing::info!(
                    "krb5: {name}@{} was refused before pre-authentication: \
                     {}",
                    self.realm(),
                    state.e_text()
                );
                return Err(state);
            }
        };
        let record = self.person_record(
            name,
            &entry_uuids,
            |made| {
                made.description = "a person in the directory, keyed from \
                                    their own password"
                    .to_string();
                made.salt = held.salt.clone();
                made.etypes = held.etypes.clone();
                made.kvno = held.kvno;
                made.iterations = held.iterations.clone();
                made.pac.extra_sids = PERSON_SIDS.map(String::from).to_vec();
            },
            |one| {
                let same = one.kvno == held.kvno
                    && one.salt == held.salt
                    && one.etypes == held.etypes
                    && one.iterations == held.iterations;
                one.kvno = held.kvno;
                one.salt = held.salt.clone();
                one.etypes = held.etypes.clone();
                one.iterations = held.iterations.clone();
                !same
            },
            |one| !one.directory_keys,
        );
        record
            .map(|p| keyed(p, held.clone()))
            .ok_or(State::Unreadable)
    }

    /// `certificatePerson()`: a person with no usable Kerberos key, who a
    /// certificate may still name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn certificate_user(&self, name: &str) -> Option<Principal> {
        use sts_kdc::principals::PersonKeysState as State;
        let entry_uuids = match self.keys.person_keys(name, &self.ctx) {
            PersonKeys::Refused {
                state: State::None | State::Stale,
                entry_uuids,
            } => entry_uuids,
            _ => return None,
        };
        let mut record = self.person_record(
            name,
            &entry_uuids,
            |made| {
                made.description = "a person in the directory with no \
                                    Kerberos keys, authenticated by a \
                                    certificate (PKINIT)"
                    .to_string();
                made.etypes = self.offered.clone();
                made.pac.extra_sids = vec!["S-1-5-11".to_string()];
            },
            |_| false,
            |_| false,
        )?;
        record.keys = BTreeMap::new();
        record.retained = Vec::new();
        record.keyless = true;
        Some(record)
    }

    /// `storedService()`: a service principal's random key, or the realm's
    /// krbtgt's, over whatever row it has.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn stored_service(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        if !self.ctx.kerberos.active
            || name.len() < 2
            || (!realm.is_empty() && realm != self.realm())
        {
            return None;
        }
        let held = if name[0].eq_ignore_ascii_case("krbtgt") {
            if name.len() != 2 || name[1] != self.realm() {
                return None;
            }
            self.keys.krbtgt_keys(&self.ctx)?
        } else {
            self.keys.service_keys(&name.join("/"), &self.ctx)?
        };
        let base = self
            .row(&format!("{}@{}", name.join("/"), self.realm()))
            .unwrap_or_else(|| Principal {
                name: name.to_vec(),
                r#type: 3,
                realm: self.realm().to_string(),
                requires_pre_auth: true,
                description: "a service principal with a stored random key"
                    .to_string(),
                pac: PacIdentity {
                    primary_group_rid: rid::DOMAIN_COMPUTERS,
                    groups: vec![rid::DOMAIN_COMPUTERS],
                    user_account_control: uac::WORKSTATION_TRUST_ACCOUNT,
                    ..PacIdentity::default()
                },
                ..Principal::default()
            });
        let mut p = keyed(base, held);
        p.password = None;
        p.directory_keys = true;
        p.stored_service_key = true;
        if p.salt.is_empty() {
            p.salt = user_salt(self.realm(), &name.concat());
        }
        Some(p)
    }

    /// `find()`, but for the inter-realm keys, which the KDC reads from
    /// the trusts.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn find(&self, name: &[String], realm: &str) -> Option<Principal> {
        let k = &self.ctx.kerberos;
        if name.is_empty() || !k.active {
            return None;
        }
        if let Some(stored) = self.stored_service(name, realm) {
            return Some(stored);
        }
        let of = if realm.is_empty() {
            self.realm()
        } else {
            realm
        };
        let mut held = self.row(&format!("{}@{of}", name.join("/")))?;
        if !held.directory_keys {
            return Some(held);
        }
        // This realm's krbtgt with no usable key is no principal.
        if held.r#type == 2
            && held.name[0] == "krbtgt"
            && held.realm == self.realm()
            && held.name.get(1).is_some_and(|r| r == self.realm())
        {
            return None;
        }
        if k.person_shaped(name, realm) {
            if let Ok(fresh) = self.directory_user(&name[0]) {
                return Some(fresh);
            }
            held.keys = BTreeMap::new();
            held.retained = Vec::new();
        }
        Some(held)
    }

    /// `all()`: every principal held for this realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn every(&self) -> Vec<Principal> {
        self.all
            .rows
            .in_realm(&self.ctx.kerberos.id)
            .entries()
            .iter()
            .filter_map(|(_, row)| principal_of(row))
            .collect()
    }

    /// Changes the sign-out of a principal there is, and answers it as it
    /// is then. The row is read again under the lock: what another request
    /// wrote since the look-up stands.
    #[tracing::instrument(level = "debug", skip(self, change))]
    pub fn change_sign_out(
        &self,
        name: &[String],
        realm: &str,
        change: impl FnOnce(&mut SignOut),
    ) -> Option<Principal> {
        let found = self.find(name, realm)?;
        let _making = self.making();
        let mut held = self.row(&found.key()).unwrap_or(found);
        let before = held.sign_out;
        change(&mut held.sign_out);
        if held.sign_out != before {
            self.put(&held);
        }
        Some(held)
    }

    /// `findOrCreateUserInDatabase()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn user_in_database(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        let of = if realm.is_empty() {
            self.realm()
        } else {
            realm
        };
        let existing = self.find(name, of);
        if existing.as_ref().is_some_and(|p| !p.retired) {
            return existing;
        }
        let whose = format!("{}@{of}", name.join("/"));
        if !self.ctx.kerberos.served().iter().any(|one| one == of) {
            return None;
        }
        if !self.auto_creates {
            tracing::info!(
                "krb5: product mode, so {whose} was NOT created on demand. \
                 Principals must be provisioned ahead of time."
            );
            return None;
        }
        let [one] = name else {
            return None;
        };
        if one.is_empty() {
            return None;
        }
        if self.unknown.contains(&one.to_lowercase()) {
            tracing::info!(
                "krb5: {one} is a reserved name and stays unknown, so \
                 KDC_ERR_C_PRINCIPAL_UNKNOWN can still be produced on purpose"
            );
            return None;
        }
        let _making = self.making();
        // Another request may have made them while this one waited.
        let held = self.row(&whose);
        if held.as_ref().is_some_and(|p| !p.retired) {
            return held;
        }
        let rid =
            successor_rid(one, of, held.as_ref(), &self.holders()).ok()?;
        let mut made = self.ctx.account(
            &[one],
            1,
            "created on first sight — every username authenticates here, \
             with the one password every user shares",
        );
        made.realm = of.to_string();
        made.salt = user_salt(of, one);
        made.auto_created = true;
        made.pac.rid = u32::try_from(rid).ok()?;
        made.pac.extra_sids = PERSON_SIDS.map(String::from).to_vec();
        made.inherit_from(held.as_ref(), &[]);
        self.put(&made);
        Some(made)
    }

    /// `findOrCreateService()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn service_in_database(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        let of = if realm.is_empty() {
            self.realm()
        } else {
            realm
        };
        if let Some(found) = self.find(name, of) {
            return Some(found);
        }
        let whose = format!("{}@{of}", name.join("/"));
        if !self.ctx.kerberos.served().iter().any(|one| one == of) {
            return None;
        }
        if !self.auto_creates {
            tracing::info!(
                "krb5: product mode, so the service principal {whose} was \
                 NOT created on demand."
            );
            return None;
        }
        if name.len() < 2 || name.iter().any(String::is_empty) {
            return None;
        }
        let host = name[name.len() - 1].to_lowercase();
        let domains = &self.ctx.kerberos.service_domains;
        let Some(matched) = service_domain_of(&host, domains) else {
            tracing::info!(
                "krb5: {} names a host this service is not willing to be \
                 ({host} matches none of {}), so it stays \
                 KDC_ERR_S_PRINCIPAL_UNKNOWN",
                name.join("/"),
                domains.join(", ")
            );
            return None;
        };
        let _making = self.making();
        if let Some(found) = self.row(&whose) {
            return Some(found);
        }
        let parts: Vec<&str> = name.iter().map(String::as_str).collect();
        let mut made = self.ctx.account(
            &parts,
            3,
            &format!(
                "created on first sight because {host} matches {matched} — \
                 the shared auto-service password, published by this \
                 endpoint"
            ),
        );
        made.realm = of.to_string();
        made.password = Some(Secret(self.ctx.auto_service_password.clone()));
        made.salt = service_salt(of, name);
        made.auto_created = true;
        let rid = auto_rid(name, of, &[], &self.holders()).ok()?;
        made.pac = PacIdentity {
            rid: u32::try_from(rid).ok()?,
            groups: vec![rid::DOMAIN_COMPUTERS],
            user_account_control: uac::WORKSTATION_TRUST_ACCOUNT,
            ..PacIdentity::default()
        };
        self.put(&made);
        Some(made)
    }
}
