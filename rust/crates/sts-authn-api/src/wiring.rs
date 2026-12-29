// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE COMPOSITION ROOT'S ONE CALL (`common/protocol_stack.ts`'s `8` and
//! `8-api`: `authn/authn`, then `authn/authn_api`): the session core, the
//! credentials and the sign-in surface built over what the runtime holds —
//! the settings, the mode, the realms, the declared stores, the live
//! directory and the keystore — and the two things mounted.
//!
//! [`SignInStack::declare`] runs BEFORE the store opens (the stores it
//! declares are restored from what a node wrote); [`SignInStack::mount`]
//! after the HTTP layer is built.
//!
//! WHAT EACH PORT IS ANSWERED WITH. The directory's — a person's entry,
//! their subject, their password, authenticator app, recovery codes and
//! keys — are the live directory's ([`DirectoryPorts`], over
//! `sts_store::persistence::MemoryDirectory`, a write marked for the next
//! flush). The settings and the mode are `sts-core`'s. The rest are
//! families later phases port, answered as Node answers them where that
//! family has nothing configured, each said at its port below:
//!
//! * the authentication policy is the realm's own
//!   (`cn=default,ou=authnPolicies`, else the default realm's, else the
//!   built-in profile), with product mode's "everybody" (#1490) and
//!   `authn.allowOptionalSecondFactor`; what a NAMED policy allows, an
//!   application's or a group's, is `RuntimeParts::gate`'s to say, as the
//!   issuance policy is; the emailed factors are off;
//! * no device is recognised, no browser is remembered, no client display is
//!   registered, no service account and no console role is known;
//! * the identity register's refusal rows go to the log; the audit rows go
//!   to the audit log the runtime hands in (`RuntimeParts::audit`).

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_authn::ports::{self as authn_ports, Request};
use sts_authn::{Sessions, SessionsDeps};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::StoreHandles;
use sts_core::settings::{SettingValue, Settings};
use sts_credentials::credentials::{
    android_marker_of, Credentials, CredentialsDeps,
    PendingStores as CredentialPending,
};
use sts_credentials::limits::{MemoryBuckets, RateLimiter};
use sts_credentials::ports::{self as cred_ports, Hook};
use sts_credentials::session_checks::SessionChecks;
use sts_credentials::webauthn::ceremonies::Ceremonies;
use sts_credentials::webauthn::enrolment::{
    declare_pending_admin_keys, declare_pending_keys, KeyDoors, KeyDoorsDeps,
};
use sts_credentials::webauthn::policy::WebauthnPolicy;
use sts_directory::{AccountLock, Field, LiveIndex};
use sts_store::counters::StoreCounters;
use sts_store::model::StoredEntry;
use sts_store::persistence::{LiveDirectory, MemoryDirectory, Persistence};
use sts_store::shadow::EntryLookup;
use sts_store::windows::StoreWindows;

use crate::breached::BreachedPasswords;
use crate::door::AuthnApi;
use crate::flow::SignIn;
use crate::pending::PendingStores;
use crate::ports::{SignInFacts, SignInGate};
use crate::post_login::{PasskeyMigration, PostLoginRegister};

/// A setting as Node's `config.value()` answers it.
#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn json_of(value: SettingValue) -> Json {
    match value {
        SettingValue::Text(t) => Json::String(t),
        SettingValue::Int(n) => json!(n),
        SettingValue::Bool(b) => Json::Bool(b),
        SettingValue::List(l) => json!(l),
    }
}

/// The settings, the mode and the clock.
pub struct Environment {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
}

impl Environment {
    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn setting(&self, key: &str) -> Json {
        json_of(self.settings.value_of(key))
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn predicate(&self, name: &str) -> bool {
        self.mode.predicate(name).unwrap_or(false)
    }
}

impl authn_ports::Settings for Environment {
    fn value(&self, key: &str) -> Json {
        self.setting(key)
    }

    fn cookie_domain_attribute(&self) -> String {
        let domain = self.settings.value_of("authn.cookieDomain");
        let domain = domain.as_str().trim();
        if domain.is_empty() {
            String::new()
        } else {
            format!("; Domain={}", domain)
        }
    }
}

impl authn_ports::ModeQuestions for Environment {
    fn verifies_credentials(&self) -> bool {
        self.predicate("verifiesCredentials")
    }

    fn revokes_access_tokens_at_sign_out(&self) -> bool {
        self.predicate("revokesAccessTokensAtSignOut")
    }

    fn requires_attested_hardware_of_everyone(&self) -> bool {
        self.predicate("requiresAttestedHardwareOfEveryone")
    }
}

impl authn_ports::Realms for Environment {
    fn retiring_refusal(&self) -> Option<Json> {
        None
    }

    fn ids(&self) -> Vec<String> {
        self.registry.list().iter().map(|r| r.id.clone()).collect()
    }

    fn run_in(&self, id: &str, work: &mut dyn FnMut()) {
        // A realm removed since the ids were listed has nothing to do.
        if let Some(realm) = self.registry.get(id) {
            sts_core::realm::run_sync(realm, work);
        }
    }
}

impl cred_ports::Environment for Environment {
    fn setting(&self, key: &str) -> Json {
        Environment::setting(self, key)
    }

    fn predicate(&self, name: &str) -> bool {
        Environment::predicate(self, name)
    }

    fn now_ms(&self) -> f64 {
        sts_core::time::now_ms_f64()
    }

    fn realm_id(&self) -> String {
        sts_core::realm::current_id()
    }

    fn random_bytes(&self, n: usize) -> Vec<u8> {
        sts_crypto::random::or_stop(sts_crypto::random::random_bytes(n))
    }

    fn random_int(&self, min: u64, max: u64) -> u64 {
        sts_crypto::random::or_stop(sts_crypto::random::random_int(min, max))
    }

    fn hash_secret(&self, plaintext: &str) -> String {
        sts_crypto::secrets::hash_secret(
            plaintext,
            sts_crypto::secrets::ScryptCost::of(&self.settings),
        )
        .unwrap_or_default()
    }
}

/// The live directory, as the session and the credentials read and write
/// a person's entry.
pub struct DirectoryPorts {
    pub directory: Arc<MemoryDirectory>,
    /// Who a name, a subject or a passkey's handle is, one per process.
    pub index: Arc<LiveIndex>,
    pub persistence: Arc<Persistence>,
    pub registry: Arc<RealmRegistry>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
}

/// The first value of an attribute.
// A hot path (each door's look at an entry): no span.
pub(crate) fn first(entry: &StoredEntry, attribute: &str) -> Option<String> {
    entry
        .attributes
        .get(&attribute.to_ascii_lowercase())
        .and_then(|v| v.first())
        .cloned()
}

// A hot path (each door's look at an entry): no span.
pub(crate) fn is_true(entry: &StoredEntry, attribute: &str) -> bool {
    first(entry, attribute).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

impl DirectoryPorts {
    fn realm(&self) -> (String, String) {
        let realm = sts_core::realm::current();
        (realm.id.clone(), self.registry.base_dn_of(&realm))
    }

    fn key_of(&self, name: &str) -> (String, String) {
        let (realm, base) = self.realm();
        (
            realm,
            format!("uid={},ou=users,{}", name.trim(), base).to_lowercase(),
        )
    }

    /// `locateEntry(name)` for a person: by their subject (a token's or a
    /// session's `urn:uuid:<entryUUID>`), else `existingUserEntry(name)`,
    /// by the `uid` DN. Until #444's phase 2b a subject was looked up as a
    /// NAME and never found, so a disabled person's live session and their
    /// `/admin-api` token were both honoured.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn person(&self, name: &str) -> Option<(String, String, StoredEntry)> {
        if name.trim().is_empty() {
            return None;
        }
        if name
            .trim()
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("urn:uuid:"))
        {
            let entry = self.entry_by_uuid(name)?;
            let (realm, _) = self.realm();
            let key = entry.dn.to_lowercase();
            return Some((realm, key, entry));
        }
        let (realm, key) = self.key_of(name);
        if let Some(e) = self.directory.entry_at(&realm, &key) {
            return Some((realm, key, e));
        }
        // A NAME THE PERSON ANSWERS TO that is not the one they are filed
        // under (`usernameKeysOf()`: a `uid` value or a live `stsPseudonym`,
        // #644), in the realm's users container (#444, the `apis5` slice).
        let wanted = name.trim().to_lowercase();
        self.person_filed(Field::Name, &wanted, &|_| true)
    }

    /// The person of the ambient realm filed under a value of the index.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn person_holding(
        &self,
        field: Field,
        value: &str,
    ) -> Option<StoredEntry> {
        let found = self.person_filed(field, value, &|_| true);
        found.map(|(_, _, entry)| entry)
    }

    // The first person directly under the realm's users container filed
    // under a value, and holding what `test` asks.
    fn person_filed(
        &self,
        field: Field,
        value: &str,
        test: &dyn Fn(&StoredEntry) -> bool,
    ) -> Option<(String, String, StoredEntry)> {
        let (realm, base) = self.realm();
        let users = format!(",ou=users,{}", base).to_lowercase();
        self.index
            .holding(&realm, field, value)
            .into_iter()
            .find(|(k, e)| {
                k.strip_suffix(&users).is_some_and(|n| !n.contains(','))
                    && test(e)
            })
            .map(|(k, e)| (realm, k, e))
    }

    fn write(
        &self,
        name: &str,
        attribute: &str,
        values: Option<Vec<String>>,
    ) -> Hook<bool> {
        self.write_over(name, attribute, None, values)
            .map(|written| written == Some(true))
    }

    /// [`DirectoryPorts::write`], and only while the attribute's first
    /// value is `seen` where one is given: `None` where it is another. The
    /// compare is made on the entry as it is held at the write.
    fn write_over(
        &self,
        name: &str,
        attribute: &str,
        seen: Option<&str>,
        values: Option<Vec<String>>,
    ) -> Hook<Option<bool>> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(Some(false));
        };
        Ok(self.write_all(
            &realm,
            &key,
            seen.map(|seen| (attribute, seen)),
            &[(attribute, values)],
        ))
    }

    // Several attributes of one entry in one write: one version of it, so
    // no reader and no other node sees half of a change.
    fn write_all(
        &self,
        realm: &str,
        key: &str,
        seen: Option<(&str, &str)>,
        changes: &[(&str, Option<Vec<String>>)],
    ) -> Option<bool> {
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        // Into the entry as it is held now, not as it was found: another
        // attribute written in between is kept.
        let mut written = false;
        let mut moved = false;
        if let Some((attribute, seen)) = seen {
            self.directory.over_the_seen(realm, key, attribute, seen);
        }
        self.directory.update_entry(realm, key, &mut |held| {
            let held = held?;
            if seen.is_some_and(|(attribute, seen)| {
                first(held, attribute).as_deref().unwrap_or("") != seen
            }) {
                moved = true;
                return None;
            }
            let mut entry = held.clone();
            for (attribute, values) in changes {
                let attr = attribute.to_ascii_lowercase();
                match values.as_ref().filter(|v| !v.is_empty()) {
                    Some(v) => {
                        entry.attributes.insert(attr.clone(), v.clone());
                    }
                    None => {
                        entry.attributes.shift_remove(&attr);
                    }
                }
                if attr == "stswebauthncredential" {
                    // `deriveAndroidMarker()`: who holds a key whose chain
                    // Google's list is asked about again.
                    let keys = values.as_deref().unwrap_or_default();
                    let marked = android_marker_of(keys);
                    let marker = "stsandroidattestedcredential";
                    if marked.is_empty() {
                        entry.attributes.shift_remove(marker);
                    } else {
                        entry.attributes.insert(marker.into(), marked);
                    }
                }
            }
            entry
                .attributes
                .insert("modifytimestamp".into(), vec![stamp.clone()]);
            written = true;
            Some(Some(entry))
        });
        if written {
            self.persistence.directory_changed(Some(key));
        }
        (!moved).then_some(written)
    }

    /// `personAttributeValues(username, attribute)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn person_attribute(
        &self,
        name: &str,
        attribute: &str,
    ) -> Option<Vec<String>> {
        self.person(name).and_then(|(_, _, e)| {
            e.attributes.get(&attribute.to_ascii_lowercase()).cloned()
        })
    }

    /// One attribute of a person's entry written, a write marked for the
    /// next flush.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn write_attribute(
        &self,
        name: &str,
        attribute: &str,
        values: Option<Vec<String>>,
    ) -> Hook<bool> {
        self.write(name, attribute, values)
    }

    /// One attribute's values as `change` makes them of the ones the entry
    /// holds at the write, so a value written in between is not lost:
    /// `None` where it asks for no write, `false` where nobody has the name.
    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn change_attribute(
        &self,
        name: &str,
        attribute: &str,
        change: &mut dyn FnMut(&[String]) -> Option<Vec<String>>,
    ) -> Hook<Option<bool>> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(Some(false));
        };
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        let attribute = attribute.to_ascii_lowercase();
        let mut answer = Some(false);
        self.directory.update_entry(&realm, &key, &mut |held| {
            let mut entry = held?.clone();
            let now = entry.attributes.get(&attribute);
            let Some(rows) = change(now.map_or(&[], Vec::as_slice)) else {
                answer = None;
                return None;
            };
            if rows.is_empty() {
                entry.attributes.shift_remove(&attribute);
            } else {
                entry.attributes.insert(attribute.clone(), rows);
            }
            entry
                .attributes
                .insert("modifytimestamp".into(), vec![stamp.clone()]);
            answer = Some(true);
            Some(Some(entry))
        });
        if answer == Some(true) {
            self.persistence.directory_changed(Some(&key));
        }
        Ok(answer)
    }

    /// Several attributes of a person's entry in one write, so no reader and
    /// no other node sees half of the change.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn write_attributes(
        &self,
        name: &str,
        values: &[(&str, Option<Vec<String>>)],
    ) -> Hook<bool> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(false);
        };
        Ok(self.write_all(&realm, &key, None, values) == Some(true))
    }

    /// `webauthnUserHandleOwner(handle)` (#474): the person whose entry
    /// holds the handle, in either lane. A walk of the realm's people
    /// from the index Node keeps too (`userHandleIndexes()`).
    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn user_handle_owner(&self, handle: &str) -> String {
        if handle.is_empty() {
            return String::new();
        }
        self.person_filed(Field::UserHandle, handle, &|e| {
            first(e, "stsWebauthnUserHandle").is_some_and(|h| {
                h == handle
                    || first(e, "stsWebauthnPqcUserHandle").as_deref()
                        == Some(handle)
            })
        })
        .and_then(|(_, _, e)| first(&e, "uid"))
        .unwrap_or_default()
    }

    fn entry_by_uuid(&self, subject: &str) -> Option<StoredEntry> {
        let wanted = subject.trim().to_lowercase();
        let wanted = wanted.strip_prefix("urn:uuid:").unwrap_or(&wanted);
        // The value the entry has now, and then one it had before
        // (`entryByUuid()`: a primary before an alias).
        [Field::Uuid, Field::UuidAlias]
            .into_iter()
            .find_map(|f| self.person_filed(f, wanted, &|_| true))
            .map(|(_, _, e)| e)
    }
}

impl authn_ports::People for DirectoryPorts {
    fn user_for(&self, username: &str) -> Json {
        let typed = if username.is_empty() {
            "mock-user"
        } else {
            username
        };
        let mut sub = self.subject_for_name(typed);
        // The whole of what was typed names nobody: where no password is
        // checked, what is before the '@' is asked for (`identityKeyOf()`).
        // Where one is, it was checked for the whole name or not at all, so
        // nobody else's name is looked for.
        if sub.is_empty()
            && !sts_directory::funnel::names_whole(typed)
            && self.mode.predicate("verifiesCredentials") == Some(false)
        {
            let key = sts_directory::funnel::plain_identity_key(typed);
            if key != typed {
                sub = self.subject_for_name(&key);
            }
        }
        let filed = if sub.is_empty() {
            String::new()
        } else {
            self.name_for_subject(&sub)
        };
        let name = if filed.is_empty() {
            typed.to_string()
        } else {
            filed
        };
        let mut user =
            json!({ "sub": sub, "username": name, "preferred_username": name });
        if self.mode.predicate("inventsClaimValues").unwrap_or(false) {
            user["name"] = json!(format!("{} (mock)", name));
            user["given_name"] = json!(name);
            user["family_name"] = json!("Mock");
            user["email"] = json!(self.registry.invented_mail_of(&name));
            user["email_verified"] = json!(true);
        }
        user
    }

    fn subject_for_name(&self, name: &str) -> String {
        self.person(name)
            .and_then(|(_, _, e)| first(&e, "entryUUID"))
            .map(|u| format!("urn:uuid:{}", u.to_lowercase()))
            .unwrap_or_default()
    }

    fn name_for_subject(&self, subject: &str) -> String {
        self.entry_by_uuid(subject)
            .and_then(|e| first(&e, "uid"))
            .unwrap_or_default()
    }

    fn has_subject_resolver(&self) -> bool {
        true
    }
}

/// `ADMINISTRATIVE_LOCK` (`ldap_server.js`): the `pwdAccountLockedTime`
/// value of an account an administrator disabled, as RFC draft-behera's
/// "locked until an administrator unlocks it".
const ADMINISTRATIVE_LOCK: &str = "000001010000Z";

impl DirectoryPorts {
    /// `accountState.disabledState(who)`: asked of the name a door holds —
    /// a username, a token's `sub`, a `name@REALM` — and then of the key it
    /// is filed under. THE LIVE DIRECTORY IS THIS PROCESS'S MEMORY and its
    /// read cannot fail today, so `Unknown` is what a directory read through
    /// the store will answer here; the doors above treat it already.
    // HOT PATH: asked at every door, so no span.
    pub fn disabled_state(&self, who: &str) -> AccountLock {
        let raw = who.trim();
        if raw.is_empty() || raw == "anonymous" {
            return AccountLock::Enabled;
        }
        let read = |name: &str| {
            match cred_ports::CredentialDirectory::read_account_disabled(
                self, name,
            ) {
                Ok(disabled) => AccountLock::of(disabled),
                Err(_) => AccountLock::Unknown,
            }
        };
        read(raw).or_keyed(|| {
            let key = sts_directory::funnel::plain_identity_key(raw);
            if key == raw {
                AccountLock::Enabled
            } else {
                read(&key)
            }
        })
    }
}

impl cred_ports::CredentialDirectory for DirectoryPorts {
    fn read_password(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, sts_credentials::credentials::PASSWORD_ATTRIBUTE)
        }))
    }

    fn write_password(
        &self,
        name: &str,
        hash: &str,
        history: Option<&[String]>,
    ) -> Hook<bool> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(false);
        };
        // `writeStoredPassword()`: the password, its history and its time
        // are one logical change.
        let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        let mut changes = vec![(
            sts_credentials::credentials::PASSWORD_ATTRIBUTE,
            Some(vec![hash.to_string()]),
        )];
        if let Some(h) = history {
            changes.push(("pwdHistory", Some(h.to_vec())));
            changes.push(("pwdChangedTime", Some(vec![now])));
        }
        Ok(self.write_all(&realm, &key, None, &changes) == Some(true))
    }

    fn replace_password(
        &self,
        name: &str,
        seen: &str,
        hash: &str,
    ) -> Hook<Option<bool>> {
        self.write_over(
            name,
            sts_credentials::credentials::PASSWORD_ATTRIBUTE,
            Some(seen),
            Some(vec![hash.to_string()]),
        )
    }

    fn read_password_reset(&self, name: &str) -> Hook<bool> {
        Ok(self
            .person(name)
            .is_some_and(|(_, _, e)| is_true(&e, "pwdReset")))
    }

    fn write_password_reset(&self, name: &str, required: bool) -> Hook<bool> {
        self.write(name, "pwdReset", required.then(|| vec!["TRUE".into()]))
    }

    fn read_password_history(&self, name: &str) -> Hook<Vec<String>> {
        Ok(self
            .person(name)
            .and_then(|(_, _, e)| e.attributes.get("pwdhistory").cloned())
            .unwrap_or_default())
    }

    fn clear_password(
        &self,
        name: &str,
        seen: &str,
        history: &[String],
    ) -> Hook<Option<bool>> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(Some(false));
        };
        let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        let password = sts_credentials::credentials::PASSWORD_ATTRIBUTE;
        Ok(self.write_all(
            &realm,
            &key,
            Some((password, seen)),
            &[
                (password, None),
                ("pwdHistory", Some(history.to_vec())),
                ("pwdChangedTime", Some(vec![now])),
            ],
        ))
    }

    fn write_password_reset_link(
        &self,
        name: &str,
        link: Option<sts_credentials::credentials::ResetLink>,
    ) -> Hook<bool> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(false);
        };
        let of = |value: Option<String>| value.map(|v| vec![v]);
        let (hash, expires, source) = match link {
            Some(l) => (
                Some(l.hash),
                Some(l.expires_ms.to_string()),
                Some(l.source.to_string()),
            ),
            None => (None, None, None),
        };
        let changes = [
            ("stsPasswordResetToken", of(hash)),
            ("stsPasswordResetExpires", of(expires)),
            ("stsPasswordResetSource", of(source)),
        ];
        Ok(self.write_all(&realm, &key, None, &changes) == Some(true))
    }

    fn read_password_reset_link(
        &self,
        name: &str,
    ) -> Hook<Option<sts_credentials::credentials::ResetLink>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            let expires = first(&e, "stsPasswordResetExpires");
            let source = first(&e, "stsPasswordResetSource");
            Some(sts_credentials::credentials::ResetLink {
                hash: first(&e, "stsPasswordResetToken")?.to_string(),
                expires_ms: expires.and_then(|v| v.parse().ok()).unwrap_or(0),
                // One written before the source was recorded is an
                // operator's, the only door there was then.
                source: match source.as_deref() {
                    Some("self") => "self",
                    _ => "operator",
                },
            })
        }))
    }

    fn take_password_reset_link(&self, name: &str, seen: &str) -> Hook<bool> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(false);
        };
        let changes = [
            ("stsPasswordResetToken", None),
            ("stsPasswordResetExpires", None),
            ("stsPasswordResetSource", None),
        ];
        let over = Some(("stsPasswordResetToken", seen));
        Ok(self.write_all(&realm, &key, over, &changes) == Some(true))
    }

    fn read_password_reset_expiry(&self, name: &str) -> Hook<Option<i64>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, "stsPasswordResetToken")?;
            let expires = first(&e, "stsPasswordResetExpires");
            Some(expires.and_then(|v| v.parse().ok()).unwrap_or(0))
        }))
    }

    fn read_activation(
        &self,
        name: &str,
    ) -> Hook<Option<sts_credentials::credentials::ActivationLink>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            let hash = first(&e, "stsActivationToken")?;
            let expires = first(&e, "stsActivationExpires");
            Some(sts_credentials::credentials::ActivationLink {
                hash: hash.to_string(),
                expires_ms: expires.and_then(|v| v.parse().ok()).unwrap_or(0),
            })
        }))
    }

    fn write_activation(
        &self,
        name: &str,
        link: Option<sts_credentials::credentials::ActivationLink>,
    ) -> Hook<bool> {
        let Some((realm, key, _)) = self.person(name) else {
            return Ok(false);
        };
        let (hash, expires) = match link {
            Some(l) => {
                (Some(vec![l.hash]), Some(vec![l.expires_ms.to_string()]))
            }
            None => (None, None),
        };
        let changes = [
            ("stsActivationToken", hash),
            ("stsActivationExpires", expires),
        ];
        Ok(self.write_all(&realm, &key, None, &changes) == Some(true))
    }

    fn is_person(&self, name: &str) -> Hook<bool> {
        Ok(self.person(name).is_some())
    }

    fn person_exists(&self, name: &str) -> Hook<bool> {
        Ok(self.person(name).is_some())
    }

    fn read_account_disabled(&self, name: &str) -> Hook<bool> {
        // Of the committed entry too, now and when the operation ends: what
        // it wrote to the entry itself, signing the person in, does not
        // hide a lock set meanwhile. An account deleted since may not act.
        Ok(self.person(name).is_some_and(|(realm, key, _)| {
            self.directory.stops(&realm, &key, "lock", |e| {
                e.is_none_or(|e| first(e, "pwdAccountLockedTime").is_some())
            })
        }))
    }

    /// `writeAccountDisabled(key, value)`: `writePersonFlag(key,
    /// 'pwdAccountLockedTime', value ? ADMINISTRATIVE_LOCK : '')`.
    fn write_account_disabled(
        &self,
        name: &str,
        disabled: bool,
    ) -> Option<Hook<bool>> {
        Some(self.write(
            name,
            "pwdAccountLockedTime",
            disabled.then(|| vec![ADMINISTRATIVE_LOCK.to_string()]),
        ))
    }

    fn read_mfa_required(&self, name: &str) -> Hook<bool> {
        Ok(self
            .person(name)
            .is_some_and(|(_, _, e)| is_true(&e, "stsMfaRequired")))
    }

    fn entry_uuids(&self, name: &str) -> Vec<String> {
        let Some((_, _, e)) = self.person(name) else {
            return Vec::new();
        };
        let mut out: Vec<String> = Vec::new();
        for attribute in ["entryuuid", "stsentryuuidalias"] {
            for one in e.attributes.get(attribute).into_iter().flatten() {
                let one = one.to_lowercase();
                if !one.is_empty() && !out.contains(&one) {
                    out.push(one);
                }
            }
        }
        out
    }

    fn read_totp(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, sts_credentials::credentials::TOTP_ATTRIBUTE)
        }))
    }

    fn write_mfa_required(&self, name: &str, required: bool) -> Hook<bool> {
        self.write(
            name,
            "stsMfaRequired",
            required.then(|| vec!["TRUE".to_string()]),
        )
    }

    fn write_totp(&self, name: &str, value: Option<&str>) -> Hook<bool> {
        self.write(
            name,
            sts_credentials::credentials::TOTP_ATTRIBUTE,
            value.map(|v| vec![v.to_string()]),
        )
    }

    fn read_hotp(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, sts_credentials::credentials::HOTP_ATTRIBUTE)
        }))
    }

    fn write_hotp(&self, name: &str, value: Option<&str>) -> Hook<bool> {
        self.write(
            name,
            sts_credentials::credentials::HOTP_ATTRIBUTE,
            value.map(|v| vec![v.to_string()]),
        )
    }

    fn read_yubi(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, sts_credentials::credentials::YUBI_ATTRIBUTE)
        }))
    }

    fn write_yubi(&self, name: &str, value: Option<&str>) -> Hook<bool> {
        self.write(
            name,
            sts_credentials::credentials::YUBI_ATTRIBUTE,
            value.map(|v| vec![v.to_string()]),
        )
    }

    fn read_backup_codes(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, sts_credentials::credentials::BACKUP_CODES_ATTRIBUTE)
        }))
    }

    fn write_backup_codes(
        &self,
        name: &str,
        value: Option<&str>,
    ) -> Hook<bool> {
        self.write(
            name,
            sts_credentials::credentials::BACKUP_CODES_ATTRIBUTE,
            value.map(|v| vec![v.to_string()]),
        )
    }

    fn replace_backup_codes(
        &self,
        name: &str,
        seen: &str,
        value: &str,
    ) -> Hook<Option<bool>> {
        self.write_over(
            name,
            sts_credentials::credentials::BACKUP_CODES_ATTRIBUTE,
            Some(seen),
            Some(vec![value.to_string()]),
        )
    }

    fn read_app_passwords(&self, name: &str) -> Hook<Option<String>> {
        Ok(self.person(name).and_then(|(_, _, e)| {
            first(&e, sts_credentials::credentials::APP_PASSWORDS_ATTRIBUTE)
        }))
    }

    fn write_app_passwords(
        &self,
        name: &str,
        value: Option<&str>,
    ) -> Hook<bool> {
        self.write(
            name,
            sts_credentials::credentials::APP_PASSWORDS_ATTRIBUTE,
            value.map(|v| vec![v.to_string()]),
        )
    }

    fn read_webauthn(&self, name: &str) -> Hook<Vec<Json>> {
        Ok(self
            .person(name)
            .and_then(|(_, _, e)| {
                e.attributes.get("stswebauthncredential").cloned()
            })
            .unwrap_or_default()
            .into_iter()
            .map(Json::String)
            .collect())
    }

    fn replace_webauthn(&self, name: &str, values: &[String]) -> Hook<Json> {
        let done =
            self.write(name, "stsWebauthnCredential", Some(values.to_vec()))?;
        Ok(json!({ "ok": done }))
    }

    fn change_webauthn(
        &self,
        name: &str,
        change: &mut dyn FnMut(&[String]) -> Option<Vec<String>>,
    ) -> Hook<Option<Json>> {
        self.change_attribute(name, "stsWebauthnCredential", change)
            .map(|written| written.map(|ok| json!({ "ok": ok })))
    }

    fn read_recovery_pending(&self, name: &str) -> Hook<Option<String>> {
        Ok(self
            .person(name)
            .and_then(|(_, _, e)| first(&e, "stsRecoveryPending")))
    }

    fn write_recovery_pending(&self, name: &str, value: &str) -> Hook<bool> {
        self.write(
            name,
            "stsRecoveryPending",
            (!value.is_empty()).then(|| vec![value.to_string()]),
        )
    }
}

/// `common/keystore.js` over the store's data keys.
pub struct KeystorePort {
    pub persistence: Arc<Persistence>,
}

impl cred_ports::Keystore for KeystorePort {
    fn persists(&self) -> bool {
        self.persistence.data_keys().sealed()
    }

    /// `scope` is Node's data-key TIER, and this store holds the service's
    /// only; the realm is the ambient one, as `keystore.seal()` takes it.
    fn seal(&self, plain: &str, label: &str, scope: &str) -> Option<String> {
        self.seal_bound(plain, label, scope, None)
    }

    fn seal_bound(
        &self,
        plain: &str,
        label: &str,
        _scope: &str,
        binding: Option<&str>,
    ) -> Option<String> {
        self.persistence.data_keys().seal_bound(
            plain,
            label,
            &sts_core::realm::current_id(),
            binding,
        )
    }

    fn open_bound(
        &self,
        sealed: &str,
        label: &str,
        bindings: &[String],
    ) -> Option<String> {
        let realm = sts_core::realm::current_id();
        let named = !bindings.is_empty();
        self.persistence.data_keys().open_as(
            sealed,
            label,
            sts_store::keystore::OpenAs {
                realm: named.then_some(realm.as_str()),
                bindings,
                any_class: false,
            },
        )
    }

    fn open(&self, sealed: &str, label: &str) -> Option<String> {
        self.persistence.data_keys().open(sealed, label)
    }
}

/// Who derives something from a password while it is in hand: the KDC's
/// keys for a person.
pub trait PasswordHeard: Send + Sync {
    /// `observePassword()`: the facts are the credential module's own.
    fn heard(&self, name: &str, password: &str, facts: &Json);
}

/// Where the Kerberos family says that it is one. Nobody there derives
/// nothing, so the KDC has no keys and refuses.
#[derive(Default)]
pub struct PasswordSlot(std::sync::OnceLock<Arc<dyn PasswordHeard>>);

impl PasswordSlot {
    /// Installs it, at start; the first one stays.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fill(&self, heard: Arc<dyn PasswordHeard>) {
        if self.0.set(heard).is_err() {
            tracing::warn!("the password observer is installed already");
        }
    }

    /// Tells it of a password that is in hand.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn tell(&self, name: &str, password: &str, facts: &Json) {
        if let Some(heard) = self.0.get() {
            heard.heard(name, password, facts);
        }
    }
}

/// The families not in this runtime yet, answered as Node answers them with
/// nothing configured (the module header lists them).
pub struct Unconfigured {
    /// Who hears a password set or verified.
    pub passwords: Arc<PasswordSlot>,
    pub env: Arc<Environment>,
    pub webauthn: Arc<WebauthnPolicy>,
    pub ceremonies: Arc<Ceremonies>,
    pub audit: Option<Arc<sts_audit::AuditLog>>,
    /// The realm's stored authentication policy.
    pub profiles: Arc<crate::passkey_wiring::PasskeyProfiles>,
    /// Who hears of a changed or compromised credential.
    pub signals: Arc<dyn cred_ports::AccountSignals>,
    /// The breached passwords.
    pub breached: Arc<BreachedPasswords>,
    /// The issuance policy: not one of those answered here.
    pub gate: Arc<dyn SignInGate>,
    /// Who is asked for what after signing in.
    pub post_login: Arc<PostLoginRegister>,
    /// What a screen shows about the client that asks. The register of
    /// applications is made after the sign-in, which this waits for.
    pub client_display: Arc<OnceLock<ClientDisplay>>,
    /// Who keeps the refusals a sign-in's risk is read from.
    pub risk: Option<Arc<dyn authn_ports::RiskAssessment>>,
}

/// `applications.clientDisplayOf(clientId)`.
pub type ClientDisplay = Arc<dyn Fn(&str) -> Json + Send + Sync>;

impl Unconfigured {
    fn everyone(&self) -> bool {
        self.env.predicate("requiresSecondFactorOfEveryone")
    }
}

impl authn_ports::SignInPolicy for Unconfigured {
    fn allows(&self, mechanism: &str, role: &str) -> bool {
        self.profiles.authn_allows(mechanism, role)
    }

    fn require_attested_hardware(&self) -> bool {
        self.profiles.authn_value("requireAttestedHardware") == "always"
    }

    fn declared_mechanisms(
        &self,
        application: &str,
        username: &str,
    ) -> Vec<String> {
        self.profiles
            .mechanisms_for(application, username)
            .mechanisms
    }

    // An application nobody named narrows nothing, as in Node.
    fn mfa_allowed(&self, application: &str, username: &str) -> Vec<String> {
        if application.trim().is_empty() {
            return Vec::new();
        }
        self.profiles
            .mechanisms_for(application, username)
            .second_factors
    }

    fn post_login_next(
        &self,
        username: &str,
        application: &str,
        asked: &[String],
        skippable_asked: bool,
    ) -> Option<Json> {
        self.post_login
            .next_due(username, application, asked, skippable_asked)
    }

    fn certificate_used(&self, username: &str, serial: &str) {
        if let Some(piv) = self.post_login.piv() {
            piv.certificate_used(username, serial);
        }
    }

    fn select_passkey_policy(&self, username: &str, application: &Json) {
        let application = match application {
            Json::String(a) => a.clone(),
            Json::Null => String::new(),
            other => other.to_string(),
        };
        self.webauthn.select(username, &application);
    }
}

/// [`SignInGate`] as the session core has it.
struct SessionGate(Arc<dyn SignInGate>);

// Hot path (every session's start, twice): no span; the gate has its own.
impl authn_ports::Gate for SessionGate {
    fn role_offer(
        &self,
        asked: &authn_ports::RoleQuestion<'_>,
    ) -> authn_ports::RoleOffer {
        self.0.role_offer(asked)
    }

    fn role_application(&self, named: &str) -> String {
        self.0.role_application(named)
    }

    fn check(&self, ask: &Json) -> Json {
        self.0.check(ask)
    }

    fn device_requirement(&self) -> Vec<String> {
        self.0.device_requirement()
    }
}

impl authn_ports::Devices for Unconfigured {
    fn recognize(
        &self,
        _ask: &Json,
        _request: &Request,
    ) -> Result<Json, String> {
        Ok(Json::Null)
    }

    fn client_hello(&self, _request: &Request) -> Option<Json> {
        None
    }
}

impl authn_ports::Records for Unconfigured {
    fn record_authentication(&self, record: &Json, _request: Option<&Request>) {
        tracing::debug!(
            "authn: an authentication of {} recorded.",
            record.get("username").and_then(Json::as_str).unwrap_or("")
        );
    }

    fn revoke_session_tokens(
        &self,
        _sid: &str,
        _revokes_access: bool,
        _reason: &str,
        _opts: &Json,
        _tags: &[String],
    ) -> usize {
        0
    }

    fn note_key_enrolled(&self, username: &str) {
        tracing::debug!("authn: a passkey is enrolled for {username}.");
    }

    fn note_activity(&self, _username: &str, _subject: &str) {
        tracing::debug!("authn: somebody's activity.");
    }

    fn record_account_choice(&self, kind: &str, n: Option<u64>) {
        tracing::debug!("authn: an account choice ({}, {:?}).", kind, n);
    }
}

impl authn_ports::AuditLog for Unconfigured {
    fn audit(&self, row: &Json) {
        match &self.audit {
            Some(log) => {
                log.audit(row);
            }
            None => tracing::info!("audit: {}", row),
        }
    }
}

impl authn_ports::DeviceBinding for Unconfigured {
    fn offer(&self, _session: &Json) -> Option<Json> {
        None
    }

    fn honours(&self, _session: &Json, _request: Option<&Request>) -> bool {
        true
    }

    fn note_skipped(
        &self,
        _session: &Json,
        _request: Option<&Request>,
    ) -> Option<Json> {
        None
    }

    // `bindingOf()` of a session no browser key was offered for.
    fn binding_of(&self, _session: &Json) -> Json {
        json!({ "bound": false, "alg": "", "boundAt": 0, "refreshes": 0,
                "refreshedAt": 0, "fact": "none", "reasons": [] })
    }
}

impl cred_ports::Policies for Unconfigured {
    fn allows(&self, mechanism: &str, role: &str) -> bool {
        self.profiles.authn_allows(mechanism, role)
    }

    fn require_second_factor(&self) -> String {
        if self.everyone() {
            "always".into()
        } else {
            self.profiles.authn_value("requireSecondFactor")
        }
    }

    fn configured_second_factor(&self) -> String {
        self.profiles.authn_value("requireSecondFactor")
    }

    fn require_second_factor_for_administrators(&self) -> String {
        if self.everyone() {
            "always".into()
        } else {
            self.profiles
                .authn_value("requireSecondFactorForAdministrators")
        }
    }

    fn key_use_allowed(&self, key_use: &str) -> bool {
        self.webauthn.use_allowed(key_use).ok()
    }

    fn password_profile_for(&self, name: &str, application: &str) -> Json {
        let realm = sts_core::realm::current_id();
        self.profiles
            .password()
            .profile_for(&realm, name, application)
    }

    fn password_hash_spec(&self, profile: &Json) -> Json {
        let row = |name: &str| profile.get(name).cloned().unwrap_or(Json::Null);
        if row("hashAlgorithm") == json!("scrypt") {
            // OWASP's table at this cost (#1544, ASVS 5.0.0 11.4.2).
            let least = self.env.mode.min_scrypt_parallelism();
            let p = row("scryptParallelism").as_i64().unwrap_or(least);
            json!({ "algorithm": "scrypt", "logN": row("scryptLogN"),
                    "r": row("scryptBlockSize"), "p": p.max(least) })
        } else {
            json!({ "algorithm": "argon2id", "memory": row("argon2Memory"),
                    "passes": row("argon2Iterations"),
                    "parallelism": row("argon2Parallelism") })
        }
    }

    fn password_problems(&self, password: &str, profile: &Json) -> Vec<String> {
        let realm = sts_core::realm::current_id();
        self.profiles
            .password()
            .problems_with(&realm, password, Some(profile))
    }

    fn generate_password(&self, profile: &Json) -> Result<String, String> {
        let realm = sts_core::realm::current_id();
        self.profiles
            .password()
            .generate(&realm, Some(profile))
            .map_err(|refused| refused.value["errors"][0].to_string())
    }

    fn password_history_value(&self, hash: &str) -> String {
        format!(
            "{}#1.3.6.1.4.1.1466.115.121.1.40#{}#{}",
            chrono::Utc::now().format("%Y%m%d%H%M%SZ"),
            hash.len(),
            hash
        )
    }

    fn breach_screening(&self) -> bool {
        self.breached.enabled()
    }

    fn breach_verdict(&self, password: &str) -> cred_ports::Breach {
        self.breached.verdict(password)
    }
}

impl cred_ports::People for Unconfigured {
    fn console_roles_of(&self, name: &str) -> (bool, bool) {
        self.gate.console_roles_of(name)
    }

    fn bootstrap_name(&self) -> String {
        self.gate.bootstrap_name()
    }
}

impl cred_ports::Observers for Unconfigured {
    fn password(&self, name: &str, password: &str, facts: &Json) {
        self.passwords.tell(name, password, facts);
    }

    fn failure(&self, username: &str, via: &str, code: &str) {
        tracing::info!("{} risk: a failure for {} at {}", code, username, via);
        if let Some(risk) = &self.risk {
            risk.refused(username, via, code);
        }
    }
}

impl cred_ports::AccountSignals for Unconfigured {
    fn recovery_information_changed(&self, facts: &Json) {
        self.signals.recovery_information_changed(facts);
    }

    fn recovery_activated(&self, facts: &Json) {
        self.signals.recovery_activated(facts);
    }

    fn credential_changed(&self, facts: &Json) {
        self.signals.credential_changed(facts);
    }

    fn credential_compromised(&self, facts: &Json) -> bool {
        self.signals.credential_compromised(facts)
    }

    fn credential_change_required(&self, facts: &Json) {
        self.signals.credential_change_required(facts);
    }

    fn heard(&self) -> bool {
        self.signals.heard()
    }
}

impl cred_ports::PasskeyRules for Unconfigured {
    fn refusal_for(&self, at: &str, facts: &Json) -> Option<Json> {
        self.webauthn.refusal_for(at, facts, None)
    }

    fn recovery_refusal(&self, ask: &Json) -> Option<Json> {
        self.webauthn.recovery_refusal(ask)
    }

    fn requires_post_quantum(&self, at: &str) -> bool {
        self.webauthn.requires_post_quantum(at, None)
    }

    fn algorithm_mismatch(&self, row: &Json) -> Hook<()> {
        self.ceremonies.algorithm_mismatch(row);
        Ok(())
    }

    fn audit(&self, row: &Json) {
        authn_ports::AuditLog::audit(self, row);
    }
}

/// What the screen asks beyond the session and the credentials.
pub struct Facts {
    pub env: Arc<Environment>,
    pub directory: Arc<DirectoryPorts>,
    pub unconfigured: Arc<Unconfigured>,
    pub resets: Resets,
    pub refused_factors: RefusedFactors,
}

/// Whether a forgotten password can be reset by its person, in the ambient
/// realm: the mail channel's to say.
pub type Resets = Arc<dyn Fn() -> bool + Send + Sync>;

/// Tells a person, by name, of a refused second factor: which it was, and
/// whether a password came before it.
pub type RefusedFactors = Arc<dyn Fn(&str, &str, bool) + Send + Sync>;

impl cred_ports::AccountSignals for Facts {
    fn recovery_information_changed(&self, facts: &Json) {
        self.unconfigured.recovery_information_changed(facts);
    }

    fn recovery_activated(&self, facts: &Json) {
        self.unconfigured.recovery_activated(facts);
    }

    fn credential_changed(&self, facts: &Json) {
        self.unconfigured.credential_changed(facts);
    }

    fn credential_compromised(&self, facts: &Json) -> bool {
        self.unconfigured.credential_compromised(facts)
    }

    fn credential_change_required(&self, facts: &Json) {
        self.unconfigured.credential_change_required(facts);
    }

    fn heard(&self) -> bool {
        self.unconfigured.heard()
    }
}

impl SignInFacts for Facts {
    fn setting(&self, key: &str) -> Json {
        self.env.setting(key)
    }

    fn predicate(&self, name: &str) -> bool {
        self.env.predicate(name)
    }

    fn now_ms(&self) -> f64 {
        sts_core::time::now_ms_f64()
    }

    fn random_id(&self, bytes: usize) -> String {
        authn_ports::Clock::random_id(&authn_ports::SystemClock, bytes)
    }

    fn authn_allows(&self, mechanism: &str, role: &str) -> bool {
        authn_ports::SignInPolicy::allows(&*self.unconfigured, mechanism, role)
    }

    fn authn_active(&self, mechanism: &str, role: &str) -> bool {
        self.authn_allows(mechanism, role)
    }

    fn key_policy(&self) -> Json {
        crate::passkey_wiring::key_policy_of(&self.unconfigured.webauthn)
    }

    fn key_use_allowed(
        &self,
        key_use: &str,
    ) -> Result<(), (String, ErrorCode)> {
        let allowed = self.unconfigured.webauthn.use_allowed(key_use);
        if allowed.ok() {
            Ok(())
        } else {
            Err((
                allowed
                    .value
                    .get("why")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
                allowed.code.unwrap_or(codes::STS_AUTHN_0044),
            ))
        }
    }

    fn realms_active(&self) -> bool {
        self.env.registry.list().len() > 1
    }

    fn gate_session(
        &self,
        application: &str,
        username: &str,
        authenticated: bool,
        risk: Option<&Json>,
    ) -> Json {
        // Not the device, yet: the key that may name it has not been
        // presented, and the session's start asks about it.
        let mut ask = json!({
            "application": application, "kind": "start-session",
            "subject": { "kind": "user", "name": username,
                         "authenticated": authenticated },
            "claims": null, "deviceDeferred": true,
        });
        if let Some(risk) = risk {
            ask["risk"] = risk.clone();
        }
        self.unconfigured.gate.check(&ask)
    }

    fn mfa_allowed_for(
        &self,
        application: &str,
        username: &str,
    ) -> Vec<String> {
        authn_ports::SignInPolicy::mfa_allowed(
            &*self.unconfigured,
            application,
            username,
        )
    }

    fn roles(&self) -> &dyn SignInGate {
        &*self.unconfigured.gate
    }

    fn client_display(&self, application: &str) -> Json {
        let shown = self.unconfigured.client_display.get();
        shown.map_or(Json::Null, |shown| shown(application))
    }

    fn preferred_language_of(&self, username: &str) -> Option<Json> {
        let (_, _, entry) = self.directory.person(username)?;
        first(&entry, "preferredLanguage")
            .map(|v| json!({ "value": v, "populated": true }))
    }

    fn remembers_browsers(&self) -> bool {
        self.env.setting("devices.browserDevices") != Json::Bool(false)
    }

    fn offers_password_reset(&self) -> bool {
        (self.resets)()
    }

    fn fingerprinting(&self) -> Json {
        Json::Bool(self.env.setting("risk.fingerprinting") == Json::Bool(true))
    }

    fn breached<'a>(&'a self, password: &'a str) -> crate::ports::Screened<'a> {
        Box::pin(self.unconfigured.breached.screen(password))
    }

    fn keyed_digest(&self, label: &str, text: &str) -> Option<String> {
        self.directory
            .persistence
            .data_keys()
            .keyed_digest(label, text)
    }

    fn clear_password_reset(&self, username: &str) -> bool {
        self.directory
            .write(username, "pwdReset", None)
            .unwrap_or(false)
    }

    fn audit(&self, row: &Json) {
        authn_ports::AuditLog::audit(self.unconfigured.as_ref(), row);
    }

    fn note_refused(&self, row: &Json) {
        tracing::info!("authn: a refused authentication: {}", row);
    }

    fn second_factor_refused(
        &self,
        username: &str,
        method: &str,
        after_password: bool,
    ) {
        (self.refused_factors)(username, method, after_password);
    }
}

/// The in-memory rate-limit buckets (`security.rateLimitBuckets` is a
/// shared map in Node; one process here, so one map).
fn buckets() -> Arc<MemoryBuckets> {
    Arc::new(MemoryBuckets::default())
}

/// The `csrf` cluster secret (`cluster/cluster_secrets.ts`): the
/// environment's `STS_CSRF_SECRET`, or 32 random bytes in base64 made for
/// this process.
fn csrf_secret() -> String {
    if let Ok(text) = std::env::var("STS_CSRF_SECRET") {
        if !text.is_empty() {
            return text;
        }
    }
    let bytes =
        sts_crypto::random::or_stop(sts_crypto::random::random_bytes(32));
    standard_base64(&bytes)
}

/// RFC 4648 base64 with padding, as Node's `toString('base64')`.
fn standard_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n =
            (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Everything the sign-in surface built: the session core and the API.
pub struct SignInStack {
    pub sessions: Arc<Sessions>,
    pub signin: Arc<SignIn>,
    pub api: Arc<AuthnApi>,
    /// The directory as the session sees it (the subject resolver), for
    /// the families built after this one (the sign-out's, `sts-logout`).
    pub people: Arc<dyn authn_ports::People>,
    /// Where the KDC hears a password that is in hand.
    pub passwords: Arc<PasswordSlot>,
    /// The realm's stored policies, for the endpoints that start a sign-in.
    pub profiles: Arc<crate::passkey_wiring::PasskeyProfiles>,
    /// The breached passwords, which every door that takes a new one asks.
    pub breached: Arc<BreachedPasswords>,
    /// Who is asked for what after signing in (`post_login.rs`).
    pub post_login: Arc<PostLoginRegister>,
    /// Filled once the register of applications is there.
    pub client_display: Arc<OnceLock<ClientDisplay>>,
}

/// What the composition root hands [`SignInStack::declare`].
pub struct RuntimeParts {
    /// The live directory's index, shared with the runtime's own readers.
    pub index: Arc<LiveIndex>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub handles: Arc<StoreHandles>,
    pub directory: Arc<MemoryDirectory>,
    pub persistence: Arc<Persistence>,
    pub resets: Resets,
    pub refused_factors: RefusedFactors,
    /// The claims every node shares.
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    /// The build's version (`version.json`).
    pub version: String,
    /// The identity register's session door — `sts-oauth`'s
    /// `SessionTokens`, so a sign-out revokes what its session was issued
    /// (#1449 in product, RFC 9700's refresh rule always); `None` revokes
    /// nothing, the identity register not being in the runtime.
    pub records: Option<Arc<dyn authn_ports::Records>>,
    /// The audit log the session core's and the ceremonies' rows land in
    /// (`common/audit.js`); `None` writes them to the log.
    pub audit: Option<Arc<sts_audit::AuditLog>>,
    /// The register of devices, asked which one a sign-in comes from;
    /// `None` recognises none.
    pub devices: Option<Arc<dyn authn_ports::Devices>>,
    /// Sessions bound to a key their browser holds; `None` binds none.
    pub binding: Option<Arc<dyn authn_ports::DeviceBinding>>,
    /// Who hears of a changed or compromised credential: every door of
    /// this surface says it here.
    pub signals: Arc<dyn cred_ports::AccountSignals>,
    /// Whether an application may have a session for a person: asked at the
    /// screen, and of every door's session where it starts.
    pub gate: Arc<dyn SignInGate>,
    /// The threads passwords are hashed on.
    pub crypto: Arc<sts_threads::crypto::CryptoPool>,
    /// Tells a session's relying parties that it ended.
    pub backchannel: Option<Arc<dyn authn_ports::Backchannel>>,
    /// The OP browser state's cookie (OpenID Connect Session Management),
    /// cleared where a sign-out ends; `None` writes none.
    pub session_management: Option<Arc<dyn authn_ports::SessionManagement>>,
    /// The transaction registry, one for the process.
    pub transactions: Arc<sts_transactions::Transactions>,
    /// What is known of authenticators from outside.
    pub authenticators: Arc<dyn crate::passkey_wiring::Authenticators>,
    /// Who assesses the risk of a sign-in; `None` assesses none.
    pub risk: Option<Arc<dyn authn_ports::RiskAssessment>>,
}

impl SignInStack {
    /// Builds the session core, the credentials and the screen's logic,
    /// declaring their stores (before the store opens).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: RuntimeParts) -> SignInStack {
        let env = Arc::new(Environment {
            settings: parts.settings.clone(),
            mode: parts.mode.clone(),
            registry: parts.registry.clone(),
        });
        let directory = Arc::new(DirectoryPorts {
            directory: parts.directory.clone(),
            index: parts.index.clone(),
            persistence: parts.persistence.clone(),
            registry: parts.registry.clone(),
            settings: parts.settings.clone(),
            mode: parts.mode.clone(),
        });
        let directory_people: Arc<dyn authn_ports::People> = directory.clone();
        let profiles = Arc::new(crate::passkey_wiring::PasskeyProfiles {
            directory: parts.directory.clone(),
            index: parts.index.clone(),
            registry: parts.registry.clone(),
            settings: parts.settings.clone(),
            mode: parts.mode.clone(),
        });
        let webauthn = Arc::new(WebauthnPolicy::new(Arc::new(
            crate::passkey_wiring::Source {
                env: env.clone(),
                profiles: profiles.clone(),
                directory: directory.clone(),
                gate: parts.gate.clone(),
            },
        )));
        let ceremonies = Arc::new(Ceremonies::new(Arc::new(
            crate::passkey_wiring::LogAudit(parts.audit.clone()),
        )));
        let breached = Arc::new(BreachedPasswords::new(env.clone()));
        let post_login = Arc::new(PostLoginRegister::declare(
            &parts.lifecycle,
            &parts.handles,
            profiles.clone(),
        ));
        let client_display = Arc::new(OnceLock::new());
        let passwords = Arc::new(PasswordSlot::default());
        let unconfigured = Arc::new(Unconfigured {
            passwords: passwords.clone(),
            post_login: post_login.clone(),
            client_display: client_display.clone(),
            env: env.clone(),
            webauthn: webauthn.clone(),
            ceremonies: ceremonies.clone(),
            audit: parts.audit.clone(),
            profiles: profiles.clone(),
            signals: parts.signals.clone(),
            breached: breached.clone(),
            gate: parts.gate.clone(),
            risk: parts.risk.clone(),
        });
        let service_accounts =
            Arc::new(crate::service_accounts::ServiceAccounts {
                directory: directory.clone(),
                profiles: profiles.clone(),
            });
        let credentials = Arc::new(Credentials::new(CredentialsDeps {
            env: env.clone(),
            policies: unconfigured.clone(),
            keystore: Arc::new(KeystorePort {
                persistence: parts.persistence.clone(),
            }),
            service_accounts: service_accounts.clone(),
            people: unconfigured.clone(),
            observers: unconfigured.clone(),
            directory: Some(directory.clone()),
            pending: CredentialPending::declare(
                &parts.lifecycle,
                &parts.handles,
            ),
            counters: Arc::new(StoreCounters::new(&parts.persistence)),
            claims: parts.claims.clone(),
        }));
        let checks = Arc::new(SessionChecks::new(
            credentials.clone(),
            unconfigured.clone(),
        ));
        let sessions = Arc::new(Sessions::new(
            SessionsDeps {
                settings: env.clone(),
                mode: env.clone(),
                realms: env.clone(),
                people: directory.clone(),
                accounts: service_accounts,
                policy: unconfigured.clone(),
                gate: Arc::new(SessionGate(parts.gate)),
                credentials: checks,
                devices: match &parts.devices {
                    Some(devices) => devices.clone(),
                    None => unconfigured.clone(),
                },
                records: match &parts.records {
                    Some(r) => r.clone(),
                    None => unconfigured.clone(),
                },
                audit: unconfigured.clone(),
                binding: match &parts.binding {
                    Some(binding) => binding.clone(),
                    None => unconfigured.clone(),
                },
                backchannel: parts.backchannel.clone(),
                session_management: parts.session_management.clone(),
                risk: parts.risk,
                claims: None,
                shared_claims: Some(parts.claims.clone()),
                clock: Arc::new(authn_ports::SystemClock),
            },
            &parts.lifecycle,
            &parts.handles,
        ));
        // The refused passwords every node counts (#1590). Filled here and
        // not by the caller, so no stack can be built that counts alone by
        // an omission; without a shared store the windows say so.
        let limits = Arc::new(
            RateLimiter::new(env.clone(), buckets())
                .shared_by(Arc::new(StoreWindows::new(&parts.persistence))),
        );
        let keys = Arc::new(KeyDoors::new(KeyDoorsDeps {
            credentials: credentials.clone(),
            env: env.clone(),
            rules: webauthn.clone(),
            profile: webauthn.clone(),
            ports: Arc::new(crate::passkey_wiring::KeyStore {
                credentials: credentials.clone(),
                directory: directory.clone(),
                ceremonies: ceremonies.clone(),
                claims: parts.claims.clone(),
                counters: Arc::new(StoreCounters::new(&parts.persistence)),
                signals: parts.signals.clone(),
                authenticators: parts.authenticators.clone(),
            }),
            attestation: Arc::new(crate::passkey_wiring::AttestationOver {
                webauthn: webauthn.clone(),
                env: env.clone(),
                authenticators: parts.authenticators.clone(),
            }),
            pending: declare_pending_keys(&parts.lifecycle, &parts.handles),
            pending_admin: declare_pending_admin_keys(
                &parts.lifecycle,
                &parts.handles,
            ),
        }));
        let passkeys = PasskeyMigration {
            credentials: credentials.clone(),
            webauthn: webauthn.clone(),
        };
        if !post_login.answered_by(Arc::new(passkeys)) {
            tracing::warn!("post-login: the passkeys were answered for twice.");
        }
        let signin = Arc::new(SignIn {
            stores: PendingStores::declare(&parts.lifecycle, &parts.handles),
            sessions: sessions.clone(),
            credentials,
            crypto: parts.crypto,
            limits,
            facts: Arc::new(Facts {
                env: env.clone(),
                directory,
                unconfigured,
                resets: parts.resets.clone(),
                refused_factors: parts.refused_factors.clone(),
            }),
            keys,
            webauthn,
            ceremonies,
            metadata: parts.authenticators,
            post_login: post_login.clone(),
            homes: Arc::default(),
            sources: std::sync::OnceLock::new(),
        });
        let api = Arc::new(AuthnApi {
            signin: signin.clone(),
            csrf_secret: csrf_secret(),
            shared_csrf: OnceLock::new(),
            version: parts.version,
            https: parts.settings.value_of("global.https").as_bool(),
            sign_out: OnceLock::new(),
            consent: OnceLock::new(),
            wallet: OnceLock::new(),
            certificates: OnceLock::new(),
            transactions: parts.transactions,
        });
        SignInStack {
            sessions,
            signin,
            api,
            people: directory_people,
            passwords,
            profiles,
            breached,
            post_login,
            client_display,
        }
    }

    /// Mounts the shells on the HTTP layer and answers the router to put
    /// behind it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mount(
        &self,
        http: &Arc<sts_http::HttpLayer>,
        surfaces: Arc<sts_http::surfaces::SurfaceHost>,
        settings: Arc<Settings>,
    ) -> axum::Router {
        http.add_routes(Arc::new(crate::router::SignInShells {
            signin: self.signin.clone(),
            shells: Arc::new(crate::router::ShellsSource(surfaces)),
        }));
        crate::router::router(self.api.clone(), http.clone(), settings)
    }
}
