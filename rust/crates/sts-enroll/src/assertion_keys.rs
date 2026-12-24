// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEY PAIRS A PERSON SIGNS ASSERTIONS ABOUT THEMSELVES WITH:
//! `common/person_assertions.js` (#1290), the doors that issue one and
//! revoke one. Several per profile, up to `pki.personSigningKeyMax`, each
//! one value of an attribute of the person's entry; the verifiers read them
//! where they verify (`assertion_issuers.rs` in the runtime).
//!
//! **THE PRIVATE HALF IS HANDED OVER ONCE AND NOT STORED** (#3036). A value
//! an earlier version stored stays with a key pair that stays, and goes
//! with one that is revoked, replaced or expired.
//!
//! A key certified from a request may replace the others in the act that
//! issues it ([`AssertionKeys::certify`], a remote PEP's rotation).
//!
//! NOT PORTED: the job that lists a replaced key pair whose revocation
//! could not be made in the act: its record is withdrawn all the same, and
//! a verifier reads the record. Nor the marker of an issuance whose process
//! stopped before its write: with `persistence.atomicUnits` the certificate
//! and the entry are one commit, and without it that certificate stays on
//! its authority's register, to be revoked there.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_credentials::ports::Keystore;
use sts_pki::authority::merge::normal_serial;
use sts_pki::authority::signing_key::{SigningKey, SigningKeySpec};
use sts_pki::authority::Authority;

use crate::holder_lock::{Held, Holder, HolderLock, LockRefused};
use crate::ports::{Entries, EntryRead, Signals};

/// `REVOCATION_REASONS`: what a holder's key pair may be revoked for.
pub const REVOCATION_REASONS: [&str; 2] =
    ["cessationOfOperation", "keyCompromise"];

/// `SEAL_LABEL`: what an earlier version sealed a private half under.
const SEAL_LABEL: &str = "person-private-key";

/// `KEY_PAIR_ATTRIBUTES[purpose]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// `jwt` or `saml`.
    pub id: &'static str,
    pub rfc: &'static str,
    /// What the profile calls a key pair's name.
    pub handle_label: &'static str,
    pub issuer: &'static str,
    pub keys: &'static str,
    pub private_key: &'static str,
}

/// The two assertion profiles, in the pages' order.
pub const PROFILES: [Profile; 2] = [
    Profile {
        id: "jwt",
        rfc: "RFC 7523",
        handle_label: "kid",
        issuer: "stsAssertionIssuer",
        keys: "stsAssertionKeyPair",
        private_key: "stsAssertionPrivateKey",
    },
    Profile {
        id: "saml",
        rfc: "RFC 7522",
        handle_label: "thumbprint",
        issuer: "stsSamlAssertionIssuer",
        keys: "stsSamlAssertionKeyPair",
        private_key: "stsSamlAssertionPrivateKey",
    },
];

impl Profile {
    /// `purposeIdOf()`: `jwt` where nothing is named.
    #[tracing::instrument(level = "debug")]
    pub fn named(purpose: &str) -> Option<Profile> {
        let asked = match purpose.trim() {
            "" => "jwt",
            other => other,
        };
        PROFILES.into_iter().find(|one| one.id == asked)
    }
}

/// Why an act on a person's key pairs was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysRefused {
    pub code: ErrorCode,
    pub errors: Vec<String>,
}

impl KeysRefused {
    fn new(code: ErrorCode, why: impl Into<String>) -> KeysRefused {
        KeysRefused {
            code,
            errors: vec![why.into()],
        }
    }
}

impl From<LockRefused> for KeysRefused {
    fn from(refused: LockRefused) -> KeysRefused {
        KeysRefused::new(refused.code, refused.why)
    }
}

/// Who asked, for the signals and the revocation entry's note.
#[derive(Debug, Clone, Copy)]
pub struct By<'a> {
    /// `admin` or `user`.
    pub initiating: &'a str,
    pub via: &'a str,
}

/// A key pair a person is to be issued.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    pub label: String,
    /// The issuer to declare, where the person is to assert under a name
    /// other than their own.
    pub issuer: String,
    pub common_name: String,
    pub key_alg: Option<String>,
    /// `pki.leafLifetimeDays` where it is not above zero.
    pub days: i64,
}

/// A key pair issued: the private half is here and nowhere else.
#[derive(Debug, Clone)]
pub struct IssuedToPerson {
    pub key: SigningKey,
    pub written: Vec<&'static str>,
}

/// What a person holds for one profile.
#[derive(Debug, Clone)]
pub struct HeldKeys {
    /// Every record with its state, newest first; no private half.
    pub keys: Vec<Json>,
    /// `effectiveIssuers`: the declared ones, or the person's own name.
    pub issuers: Vec<String>,
    /// Whether another would be refused.
    pub at_cap: bool,
}

/// A key pair revoked.
#[derive(Debug, Clone)]
pub struct RevokedKey {
    /// The record as it now reads, no private half in it.
    pub key: Json,
    pub reason: String,
    pub already: bool,
    /// Whether it is on a revocation list of this service's.
    pub on_list: bool,
    /// Whether the issuer declaration went with the last valid one.
    pub undeclared: bool,
    pub remaining: usize,
    pub why: String,
}

/// The register of a realm's people's assertion key pairs, over their
/// entries.
pub struct AssertionKeys {
    pub entries: Arc<dyn Entries>,
    pub authority: Arc<Authority>,
    pub settings: Arc<Settings>,
    pub keystore: Arc<dyn Keystore>,
    pub signals: Arc<dyn Signals>,
    pub lock: HolderLock,
}

fn text(one: &Json, name: &str) -> String {
    one[name].as_str().unwrap_or_default().to_string()
}

/// A stored key pair record, or none for a value that is not one: one
/// damaged value does not take the person's others with it.
fn record(value: &str, username: &str) -> Option<Json> {
    match serde_json::from_str::<Json>(value) {
        Ok(one) => Some(one).filter(|one| !text(one, "id").is_empty()),
        Err(e) => {
            tracing::warn!(
                "person_assertions: a key pair record on \"{username}\" is \
                 not JSON and is ignored: {e}"
            );
            None
        }
    }
}

/// `expiredByDate()`: by its date, whatever its state: one revoked and then
/// expired has expired.
fn expired(one: &Json) -> bool {
    sts_pki::authority::hierarchy::ms_of(&text(one, "notAfter"))
        .is_some_and(|ends| ends <= chrono::Utc::now().timestamp_millis())
}

/// `storedOf()`: the record without what a reader worked out.
fn stored_of(one: &Json) -> String {
    let mut out = one.as_object().cloned().unwrap_or_default();
    for name in [
        "state",
        "revokedAt",
        "reason",
        "privateKeyHeld",
        "privateKeyPem",
    ] {
        out.shift_remove(name);
    }
    Json::Object(out).to_string()
}

fn iso(at: chrono::DateTime<chrono::Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// `labelProblem()`: a label is on the person's page and on the console, so
/// nothing in it needs escaping to be read.
#[tracing::instrument(level = "debug")]
pub fn label_problem(label: &str) -> Option<&'static str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || " ._()-".contains(c);
    (label.len() > 40 || !label.chars().all(plain)).then_some(
        "A name for the key pair is at most 40 letters, digits, spaces, \
         dots, dashes, underscores and brackets.",
    )
}

impl AssertionKeys {
    /// `maxPerPerson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn max_per_person(&self) -> usize {
        let most = self.settings.value_of("pki.personSigningKeyMax").as_int();
        usize::try_from(most).unwrap_or(0)
    }

    /// `recordFor()`, one profile of it; `None` for nobody's name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held_by(
        &self,
        username: &str,
        profile: Profile,
    ) -> Option<HeldKeys> {
        let entry = self.entries.read("person", username)?;
        let keys = self.keys_of(username, &entry, profile);
        let mut issuers = entry.values(profile.issuer);
        if issuers.is_empty() {
            issuers.push(username.to_string());
        }
        let at_cap = Self::counting(&keys) >= self.max_per_person();
        Some(HeldKeys {
            keys,
            issuers,
            at_cap,
        })
    }

    /// `entryExists()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn entry_exists(&self, username: &str) -> bool {
        !username.is_empty() && self.entries.read("person", username).is_some()
    }

    /// `stateOf()`: the issuing authority's list wins over the record,
    /// being what a relying party reads.
    fn state_of(&self, one: &Json) -> (&'static str, Json, Json) {
        let (ca, serial) = (text(one, "caId"), text(one, "serialHex"));
        let listed = (!ca.is_empty() && !serial.is_empty())
            .then(|| {
                self.authority
                    .is_revoked(&realm::current_id(), &ca, &serial)
            })
            .flatten();
        let (at, reason) = match &listed {
            Some(entry) => {
                (entry["revokedAt"].clone(), entry["reason"].clone())
            }
            None => {
                (one["withdrawnAt"].clone(), one["withdrawnReason"].clone())
            }
        };
        if !at.is_null() && at != json!("") {
            let state = match reason.as_str() {
                Some("superseded") => "superseded",
                _ => "revoked",
            };
            return (state, at, reason);
        }
        let state = if expired(one) { "expired" } else { "valid" };
        (state, Json::Null, reason)
    }

    /// Whether a stored pair may still sign: neither revoked nor expired.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stands(&self, one: &Json) -> bool {
        self.state_of(one).0 == "valid"
    }

    /// `keysOf()`: a profile's records with their state, newest first. No
    /// private half is opened.
    fn keys_of(
        &self,
        username: &str,
        entry: &EntryRead,
        profile: Profile,
    ) -> Vec<Json> {
        let mut rows: Vec<Json> = entry
            .values(profile.keys)
            .iter()
            .filter_map(|value| record(value, username))
            .map(|mut one| {
                let (state, at, reason) = self.state_of(&one);
                one["state"] = json!(state);
                one["revokedAt"] = at;
                one["reason"] = reason;
                one
            })
            .collect();
        rows.sort_by_key(|one| std::cmp::Reverse(text(one, "createdAt")));
        rows
    }

    /// `holders()`: every person holding a key pair or a declaration, as
    /// `GET /admin-api/pki` lists them. No private half is opened.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn holders(&self) -> Vec<Json> {
        let names = PROFILES.map(|one| [one.issuer, one.keys]).concat();
        let people = self.entries.people_holding(&names);
        people
            .iter()
            .filter_map(|(username, entry)| self.holder(username, entry))
            .collect()
    }

    /// `recordFor()`: one person's, whether or not they hold a key pair;
    /// `None` for nobody's name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record_for(&self, username: &str) -> Option<Json> {
        let entry = self.entries.read("person", username)?;
        Some(self.record_of(username, &entry).0)
    }

    fn holder(&self, username: &str, entry: &EntryRead) -> Option<Json> {
        let (mut out, holds) = self.record_of(username, entry);
        // The PKI page's rows say nothing of the cap.
        for profile in PROFILES {
            if let Some(row) = out[profile.id].as_object_mut() {
                row.remove("atCap");
            }
        }
        holds.then_some(out)
    }

    /// `recordOf()`, and whether anything is held or declared.
    fn record_of(&self, username: &str, entry: &EntryRead) -> (Json, bool) {
        let mut out = json!({ "username": username });
        let mut holds = false;
        for profile in PROFILES {
            let keys = self.keys_of(username, entry, profile);
            let declared = entry.values(profile.issuer);
            holds |= !keys.is_empty() || !declared.is_empty();
            let issuers = if declared.is_empty() {
                vec![username.to_string()]
            } else {
                declared.clone()
            };
            let sealed = entry.values(profile.private_key);
            let at_cap = Self::counting(&keys) >= self.max_per_person();
            out[profile.id] = json!({
                "atCap": self.max_per_person() > 0 && at_cap,
                "hasKeyPair": keys.iter().any(|k| k["state"] == "valid"),
                "keys": keys.into_iter()
                    .map(|one| Self::published(one, &sealed))
                    .collect::<Vec<_>>(),
                "declaredIssuers": declared,
                "issuers": issuers,
                "declared": !declared.is_empty(),
            });
        }
        (out, holds)
    }

    /// A row as the page reads it: whether an earlier version kept its
    /// private half, and none of this register's own bookkeeping.
    fn published(mut one: Json, privates: &[String]) -> Json {
        let id = text(&one, "id");
        let live = matches!(one["state"].as_str(), Some("valid" | "expired"));
        // A sealed value names no key pair until it is opened, and none is.
        let sealed = privates.iter().any(|v| v.starts_with("$aesgcm$"));
        let plain = || {
            privates
                .iter()
                .filter(|v| !v.starts_with('$'))
                .any(|value| {
                    serde_json::from_str::<Json>(value)
                        .is_ok_and(|private| text(&private, "id") == id)
                })
        };
        let issued = matches!(one["source"].as_str(), None | Some("issued"));
        let held = one["privateKeyKept"] != json!(false)
            && (plain() || (issued && sealed && live));
        one["privateKeyHeld"] = json!(held);
        for (name, absent) in [("label", ""), ("source", "issued")] {
            if one[name].is_null() {
                one[name] = json!(absent);
            }
        }
        if one["chainPem"].is_null() {
            one["chainPem"] = json!("");
        }
        if let Some(row) = one.as_object_mut() {
            row.shift_remove("listPending");
            row.shift_remove("privateKeyKept");
        }
        one
    }

    /// The rows of [`AssertionKeys::keys_of`] the cap counts: every one not
    /// yet expired, revoked ones too, except one replaced in the act that
    /// issued its successor.
    fn counting(rows: &[Json]) -> usize {
        rows.iter()
            .filter(|one| !expired(one) && text(one, "replacedBy").is_empty())
            .count()
    }

    /// The private halves an earlier version stored that stay on the entry:
    /// those of `kept`, and one that will not open, which this may not
    /// destroy.
    fn privates_of(
        &self,
        username: &str,
        entry: &EntryRead,
        profile: Profile,
        kept: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let mut out = entry.values(profile.private_key);
        out.retain(|value| {
            let opened = if value.starts_with("$aesgcm$") {
                self.keystore.open(value, SEAL_LABEL)
            } else {
                Some(value.clone())
            };
            let Some(opened) = opened else {
                tracing::warn!(
                    "{}person_assertions: an assertion private key on \
                     \"{username}\" is sealed and will not open under this \
                     process's key-encryption key — it was written under a \
                     different one. It is counted as held and cannot be \
                     read; revoke that key pair and issue another.",
                    tag(codes::STS_OAUTH_0088)
                );
                return true;
            };
            record(&opened, username).is_none_or(|one| kept(&text(&one, "id")))
        });
        out
    }

    fn unknown_profile(purpose: &str) -> KeysRefused {
        KeysRefused::new(
            codes::STS_PKI_0011,
            format!(
                "\"{purpose}\" is not a profile a person may hold a key pair \
                 for. There are jwt and saml."
            ),
        )
    }

    /// `issueToPerson()` over `pki.issueSigningKeyPair()` and `write()`:
    /// one key pair ADDED to those the person holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn issue(
        &self,
        username: &str,
        purpose: &str,
        asked: &Asked,
        by: By<'_>,
    ) -> Result<IssuedToPerson, KeysRefused> {
        let Some(profile) = Profile::named(purpose) else {
            return Err(Self::unknown_profile(purpose));
        };
        // Before a key pair is made: one made only to be refused is lost.
        if let Some(why) = label_problem(&asked.label) {
            return Err(KeysRefused::new(codes::STS_PKI_0225, why));
        }
        let holder = Holder {
            kind: "signing-key",
            purpose: profile.id,
            holder_kind: "person",
            name: username,
            noun: "signing key pair",
        };
        self.lock
            .with(holder, |held| async move {
                self.issue_held(username, profile, asked, by, &held)
            })
            .await?
    }

    /// `uploadForPerson()`'s count and write: a certificate over a key the
    /// person keeps, ADDED as an issued key pair is. `verified` has been
    /// through the trust door, before the lock is taken, because that may
    /// ask another authority whether it was revoked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn upload(
        &self,
        username: &str,
        purpose: &str,
        label: &str,
        verified: &SigningKey,
        source: &str,
    ) -> Result<Vec<&'static str>, KeysRefused> {
        let Some(profile) = Profile::named(purpose) else {
            return Err(Self::unknown_profile(purpose));
        };
        let holder = Holder {
            kind: "signing-key",
            purpose: profile.id,
            holder_kind: "person",
            name: username,
            noun: "signing key pair",
        };
        let asked = Asked {
            label: label.to_string(),
            ..Asked::default()
        };
        self.lock
            .with(holder, |held| async move {
                self.capped(username, profile)?;
                held.still_held()?;
                self.add(username, profile, &asked, verified, source, &[])
            })
            .await?
    }

    /// Whether the person may hold one more, and their entry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn capped(
        &self,
        username: &str,
        profile: Profile,
    ) -> Result<EntryRead, KeysRefused> {
        let Some(entry) = self.entries.read("person", username) else {
            return Err(KeysRefused::new(
                codes::STS_PKI_0109,
                format!("There is nobody called \"{username}\" in this realm."),
            ));
        };
        let rows = self.keys_of(username, &entry, profile);
        if Self::counting(&rows) < self.max_per_person() {
            return Ok(entry);
        }
        Err(KeysRefused::new(
            codes::STS_PKI_0223,
            format!(
                "\"{username}\" already holds {} unexpired {} key pairs, \
                 revoked ones included, which is pki.personSigningKeyMax. A \
                 revoked key pair stops counting when it expires.",
                self.max_per_person(),
                profile.rfc
            ),
        ))
    }

    /// The count, the certificate and the write, under the holder's lock.
    fn issue_held(
        &self,
        username: &str,
        profile: Profile,
        asked: &Asked,
        by: By<'_>,
        held: &Held,
    ) -> Result<IssuedToPerson, KeysRefused> {
        let entry = self.capped(username, profile)?;
        let service_account = entry
            .first("stsServiceAccount")
            .eq_ignore_ascii_case("TRUE");
        let scope = realm::current_id();
        let key = self
            .authority
            .issue_signing_key(
                &scope,
                &SigningKeySpec {
                    identifier: username.to_string(),
                    purpose: profile.id.to_string(),
                    subject_kind: "person".to_string(),
                    service_account,
                    common_name: asked.common_name.clone(),
                    key_alg: asked.key_alg.clone(),
                    days: asked.days,
                    public_key_pem: None,
                },
            )
            .map_err(|refused| KeysRefused {
                code: refused.code,
                errors: refused.errors,
            })?;
        let written =
            held.still_held().map_err(KeysRefused::from).and_then(|()| {
                self.add(username, profile, asked, &key, "issued", &[])
            });
        let written = written.inspect_err(|refused| {
            self.revoke_orphan(username, &key, &refused.errors.join(" "));
        })?;
        self.tell_issued(username, profile, asked, &key, by);
        Ok(IssuedToPerson { key, written })
    }

    fn tell_issued(
        &self,
        username: &str,
        profile: Profile,
        asked: &Asked,
        key: &SigningKey,
        by: By<'_>,
    ) {
        self.signals.certificate_changed(&json!({
            "username": username,
            "pem": key.certificate_pem,
            "changeType": "create",
            "friendlyName": if asked.label.is_empty() {
                format!("{} assertion signing key", profile.rfc)
            } else {
                asked.label.clone()
            },
            "initiatingEntity": by.initiating,
            "via": by.via,
            "reasonAdmin": format!(
                "A signing key pair for {} assertions about {username} was \
                 issued.",
                if profile.id == "saml" { "SAML" } else { "JWT" }
            ),
            "reasonUser": "A key that signs assertions about you was issued.",
        }));
    }

    /// `certifyRequest()`: the key of a request the person's own software
    /// made, whose proof of possession has been checked, ADDED as an issued
    /// key pair is. `replace` withdraws every other valid one of the
    /// profile in the same act, and their ids are answered.
    #[tracing::instrument(level = "debug", skip(self, public_key_pem))]
    pub async fn certify(
        &self,
        username: &str,
        public_key_pem: &str,
        asked: &Asked,
        replace: bool,
        by: By<'_>,
    ) -> Result<(SigningKey, Vec<String>), KeysRefused> {
        if let Some(why) = label_problem(&asked.label) {
            return Err(KeysRefused::new(codes::STS_PKI_0225, why));
        }
        let profile = PROFILES[0];
        let holder = Holder {
            kind: "signing-key",
            purpose: profile.id,
            holder_kind: "person",
            name: username,
            noun: "signing key pair",
        };
        self.lock
            .with(holder, |held| async move {
                self.certify_held(
                    username,
                    profile,
                    public_key_pem,
                    asked,
                    replace,
                    by,
                    &held,
                )
            })
            .await?
    }

    #[allow(clippy::too_many_arguments)]
    fn certify_held(
        &self,
        username: &str,
        profile: Profile,
        public_key_pem: &str,
        asked: &Asked,
        replace: bool,
        by: By<'_>,
        held: &Held,
    ) -> Result<(SigningKey, Vec<String>), KeysRefused> {
        let Some(entry) = self.entries.read("person", username) else {
            return Err(KeysRefused::new(
                codes::STS_PKI_0109,
                format!(
                    "There is nobody called \"{username}\" in this realm, \
                     so there is no entry to certify a key for."
                ),
            ));
        };
        let rows = self.keys_of(username, &entry, profile);
        for one in rows.iter().filter(|o| o["listPending"] == true) {
            self.list_replaced(
                username,
                profile,
                one,
                &text(one, "replacedBy"),
            );
        }
        let goes = |one: &Json| replace && one["state"] == "valid";
        let old: Vec<Json> = rows.iter().filter(|o| goes(o)).cloned().collect();
        let stays: Vec<Json> =
            rows.iter().filter(|o| !goes(o)).cloned().collect();
        let counted = Self::counting(&stays);
        if counted >= self.max_per_person() {
            return Err(KeysRefused::new(
                codes::STS_PKI_0223,
                format!(
                    "\"{username}\" already holds {counted} unexpired {} \
                     key pairs, revoked ones included, which is \
                     pki.personSigningKeyMax. A revoked key pair stops \
                     counting when it expires; a rotation that revokes the \
                     key it replaces in the same act (revokePrevious) makes \
                     room.",
                    profile.rfc
                ),
            ));
        }
        let service_account = entry
            .first("stsServiceAccount")
            .eq_ignore_ascii_case("TRUE");
        let key = self
            .authority
            .issue_signing_key(
                &realm::current_id(),
                &SigningKeySpec {
                    identifier: username.to_string(),
                    purpose: profile.id.to_string(),
                    subject_kind: "person".to_string(),
                    service_account,
                    key_alg: asked.key_alg.clone(),
                    days: asked.days,
                    public_key_pem: Some(public_key_pem.to_string()),
                    ..SigningKeySpec::default()
                },
            )
            .map_err(|refused| KeysRefused {
                code: refused.code,
                errors: refused.errors,
            })?;
        let mut replaced: Vec<String> =
            old.iter().map(|one| text(one, "id")).collect();
        replaced.retain(|id| *id != key.kid);
        held.still_held()
            .map_err(KeysRefused::from)
            .and_then(|()| {
                self.add(
                    username,
                    profile,
                    asked,
                    &key,
                    "issued-from-csr",
                    &replaced,
                )
            })
            .inspect_err(|refused| {
                self.revoke_orphan(username, &key, &refused.errors.join(" "));
            })?;
        for one in old.iter().filter(|o| replaced.contains(&text(o, "id"))) {
            self.list_replaced(username, profile, one, &key.kid);
            self.tell_replaced(username, profile, one, by);
        }
        self.tell_issued(username, profile, asked, &key, by);
        Ok((key, replaced))
    }

    /// `listOne()`: a replaced key pair's certificate on its authority's
    /// list. Its record is withdrawn already, so a verifier refuses it
    /// whether or not this can be done.
    fn list_replaced(
        &self,
        username: &str,
        profile: Profile,
        one: &Json,
        by_id: &str,
    ) {
        let (ca, serial) = (text(one, "caId"), text(one, "serialHex"));
        if ca.is_empty() || serial.is_empty() {
            return;
        }
        let done = self.authority.revoke(
            &realm::current_id(),
            &ca,
            &serial,
            Some("cessationOfOperation"),
            &text(one, "subject"),
            &format!(
                "replaced by {by_id} for {username} in the act that issued it"
            ),
        );
        if let Err(e) = done {
            tracing::error!(
                "{}person_assertions: the replaced key pair {} of \
                 \"{username}\" is revoked on the entry and could not be \
                 put on the \"{ca}\" authority's CRL: {}. It is listed \
                 again at the next key certified for them.",
                tag(codes::STS_PKI_0321),
                text(one, "id"),
                e.sentence()
            );
            return;
        }
        let entry = self.entries.read("person", username).unwrap_or_default();
        let records: Vec<String> = entry
            .values(profile.keys)
            .iter()
            .map(|value| match record(value, username) {
                Some(mut row) if row["id"] == one["id"] => {
                    row["listPending"] = json!(false);
                    row.to_string()
                }
                _ => value.clone(),
            })
            .collect();
        if !self
            .entries
            .write("person", username, profile.keys, &records)
        {
            tracing::debug!("a listed key pair is still marked as owed");
        }
    }

    fn tell_replaced(
        &self,
        username: &str,
        profile: Profile,
        one: &Json,
        by: By<'_>,
    ) {
        let label = text(one, "label");
        self.signals.certificate_changed(&json!({
            "username": username,
            "initiatingEntity": by.initiating,
            "via": by.via,
            "pem": one["certificatePem"],
            "x509Serial": one["serialHex"],
            "changeType": "revoke",
            "friendlyName": if label.is_empty() {
                format!("{} assertion signing key", profile.rfc)
            } else {
                label
            },
            "reasonAdmin": format!(
                "A {} signing key pair of {username} was replaced and \
                 revoked.",
                profile.rfc
            ),
            "reasonUser": "A key that signs assertions about you was \
                           replaced.",
        }));
    }

    /// `write()`: the record beside those that have not expired, and the
    /// issuer declared, where one is.
    fn add(
        &self,
        username: &str,
        profile: Profile,
        asked: &Asked,
        key: &SigningKey,
        source: &str,
        replaces: &[String],
    ) -> Result<Vec<&'static str>, KeysRefused> {
        let lost = |what: &str| {
            tracing::error!(
                "{}person_assertions: a signing key pair was issued to \
                 \"{username}\" and {what} could not be written. The private \
                 key is not stored anywhere else and is now lost; issue \
                 again.",
                tag(codes::STS_OAUTH_0087)
            );
            KeysRefused::new(
                codes::STS_OAUTH_0087,
                format!(
                    "`{what}` could not be written onto \"{username}\". This \
                     service keeps no second copy of a private key, so that \
                     key pair is gone. Issue again."
                ),
            )
        };
        let entry = self
            .entries
            .read("person", username)
            .ok_or_else(|| lost("the entry"))?;
        let mut kept = self.keys_of(username, &entry, profile);
        let id = if profile.id == "saml" {
            &key.certificate_thumbprint
        } else {
            &key.kid
        };
        // The same key certified again takes its own record's place.
        kept.retain(|one| !expired(one) && text(one, "id") != *id);
        let privates = self.privates_of(username, &entry, profile, |id| {
            !replaces.iter().any(|one| one == id)
                && kept.iter().any(|one| text(one, "id") == id)
        });
        let now = iso(chrono::Utc::now());
        for one in &mut kept {
            if replaces.contains(&text(one, "id")) {
                one["withdrawnAt"] = json!(now);
                one["withdrawnReason"] = json!("cessationOfOperation");
                one["replacedBy"] = json!(id);
                one["listPending"] = json!(!text(one, "caId").is_empty());
            }
        }
        let mut stored = json!({
            "id": id,
            "label": asked.label,
            "kid": key.kid,
            "thumbprint": key.certificate_thumbprint,
            "source": source,
            "serialHex": key.serial_hex.to_lowercase(),
            "caId": key.use_case,
            "subject": key.subject,
            "keyAlg": key.key_alg,
            "jwsAlg": key.jws_alg,
            "notBefore": key.not_before,
            "notAfter": key.not_after,
            "expiresAt": generalized(&key.not_after),
            "certificatePem": key.certificate_pem,
            "chainPem": key.chain_pem.concat(),
            "createdAt": iso(chrono::Utc::now()),
            "privateKeyKept": false,
        });
        if profile.id == "jwt" {
            stored["jwk"] = key.jwks["keys"][0].clone();
        }
        let mut records: Vec<String> = kept.iter().map(stored_of).collect();
        records.push(stored.to_string());
        let mut plan =
            vec![(profile.private_key, privates), (profile.keys, records)];
        let mut declared = entry.values(profile.issuer);
        if !asked.issuer.is_empty() && !declared.contains(&asked.issuer) {
            declared.push(asked.issuer.clone());
            plan.push((profile.issuer, declared));
        }
        let mut written = Vec::new();
        for (attribute, values) in plan {
            if !self.entries.write("person", username, attribute, &values) {
                return Err(lost(attribute));
            }
            written.push(attribute);
        }
        tracing::info!(
            "person_assertions: \"{username}\" now holds another {} signing \
             key pair ({source}), {}={id}, valid until {}. It signs assertions \
             ABOUT THAT PERSON and about nobody else.",
            profile.rfc,
            profile.handle_label,
            key.not_after
        );
        Ok(written)
    }

    /// `revokeOrphan()`: a certificate whose private half nobody holds.
    fn revoke_orphan(&self, username: &str, key: &SigningKey, why: &str) {
        let done = self.authority.revoke(
            &realm::current_id(),
            &key.use_case,
            &key.serial_hex,
            Some("cessationOfOperation"),
            &key.subject,
            &format!(
                "issued to {username} and never written onto the entry: {why}"
            ),
        );
        tracing::warn!(
            "{}person_assertions: a signing key pair certified for \
             \"{username}\" (serial {}) was not written onto the entry \
             ({why}) and {}.",
            tag(codes::STS_PKI_0322),
            key.serial_hex,
            match done {
                Ok(_) => "was revoked".to_string(),
                Err(e) => format!(
                    "COULD NOT BE REVOKED ({}); revoke it on /admin/pki",
                    e.sentence()
                ),
            }
        );
    }

    /// `revoke()`: one key pair, found among this person's own and nowhere
    /// else, by its `kid`, its thumbprint or its certificate's serial.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn revoke(
        &self,
        username: &str,
        purpose: &str,
        handle: &str,
        reason: &str,
        by: By<'_>,
    ) -> Result<RevokedKey, KeysRefused> {
        let Some(profile) = Profile::named(purpose) else {
            return Err(Self::unknown_profile(purpose));
        };
        let reason = REVOCATION_REASONS
            .into_iter()
            .find(|one| *one == reason)
            .unwrap_or(REVOCATION_REASONS[0]);
        // Under the holder's lock, which Node, whose read and write are one
        // turn, does not need here: an issue at the same time would write
        // the records it read, and the mark would be gone.
        let holder = Holder {
            kind: "signing-key",
            purpose: profile.id,
            holder_kind: "person",
            name: username,
            noun: "signing key pair",
        };
        self.lock
            .with(holder, |_| async move {
                self.revoke_held(username, profile, handle.trim(), reason, by)
            })
            .await?
    }

    fn revoke_held(
        &self,
        username: &str,
        profile: Profile,
        handle: &str,
        reason: &str,
        by: By<'_>,
    ) -> Result<RevokedKey, KeysRefused> {
        let entry = self.entries.read("person", username);
        let entry = entry.unwrap_or_default();
        let rows = self.keys_of(username, &entry, profile);
        let hex = |c: char| c.is_ascii_hexdigit() || c == ':';
        let serial = (!handle.is_empty() && handle.chars().all(hex))
            .then(|| normal_serial(handle));
        let mine = rows.iter().find(|one| {
            let own = text(one, "serialHex");
            text(one, "id") == handle
                || (!own.is_empty()
                    && serial.as_ref() == Some(&normal_serial(&own)))
        });
        let Some(mine) = mine.filter(|_| !handle.is_empty()) else {
            return Err(KeysRefused::new(
                codes::STS_PKI_0224,
                format!(
                    "\"{username}\" holds no {} signing key pair with that \
                     {} or serial number.",
                    profile.rfc, profile.handle_label
                ),
            ));
        };
        let id = text(mine, "id");
        let (ca, serial) = (text(mine, "caId"), text(mine, "serialHex"));
        let on_list = !ca.is_empty() && !serial.is_empty();
        let mut revoked_at = mine["revokedAt"].clone();
        if on_list {
            let note = if by.initiating == "user" {
                format!("revoked by {username} on the user portal")
            } else {
                format!("revoked for {username} by an administrator")
            };
            let done = self
                .authority
                .revoke(
                    &realm::current_id(),
                    &ca,
                    &serial,
                    Some(reason),
                    &text(mine, "subject"),
                    &note,
                )
                .map_err(|refused| KeysRefused {
                    code: refused.code,
                    errors: refused.errors,
                })?;
            revoked_at = done.entry["revokedAt"].clone();
        }
        if revoked_at.is_null() {
            revoked_at = json!(iso(chrono::Utc::now()));
        }
        let state = text(mine, "state");
        let already = state == "revoked" || state == "superseded";
        // One already revoked keeps the reason it was revoked for.
        let marked_reason = match &mine["reason"] {
            Json::Null => json!(reason),
            earlier => earlier.clone(),
        };
        let records: Vec<String> = rows
            .iter()
            .map(|one| {
                let mut one = one.clone();
                if text(&one, "id") == id {
                    one["withdrawnAt"] = revoked_at.clone();
                    one["withdrawnReason"] = marked_reason.clone();
                    one["listPending"] = json!(false);
                }
                stored_of(&one)
            })
            .collect();
        let privates =
            self.privates_of(username, &entry, profile, |other| other != id);
        let write = |attribute: &str, values: &[String]| {
            self.entries.write("person", username, attribute, values)
        };
        let dropped = write(profile.private_key, &privates);
        if !write(profile.keys, &records) || !dropped {
            tracing::error!(
                "{}person_assertions: the {} key pair {id} of \"{username}\" \
                 was revoked and its record could not be marked.",
                tag(codes::STS_OAUTH_0087),
                profile.rfc
            );
        }
        // The declaration goes with the last valid key pair.
        let remaining = rows
            .iter()
            .filter(|one| {
                text(one, "id") != id && text(one, "state") == "valid"
            })
            .count();
        let undeclared = remaining == 0
            && !entry.values(profile.issuer).is_empty()
            && write(profile.issuer, &[]);
        tracing::info!(
            "person_assertions: the {} key pair {}={id} of \"{username}\" \
             was REVOKED ({reason}). Assertions signed with it are refused \
             from now on; {remaining} valid key pair(s) of the profile \
             remain.",
            profile.rfc,
            profile.handle_label
        );
        if !already {
            self.tell_revoked(username, profile, mine, reason, by);
        }
        let mut key = mine.as_object().cloned().unwrap_or_else(Map::new);
        key.insert("state".into(), json!("revoked"));
        key.insert("revokedAt".into(), revoked_at);
        key.insert("reason".into(), marked_reason);
        key.insert("privateKeyHeld".into(), json!(false));
        let told = if on_list {
            format!(
                "The certificate is on the \"{ca}\" authority's CRL and its \
                 OCSP responder answers `revoked` for it"
            )
        } else {
            "An external authority issued that certificate, so it is on no \
             list of this service's — revoking it at its own authority is \
             that authority's act — and this service has marked it revoked"
                .to_string()
        };
        Ok(RevokedKey {
            key: Json::Object(key),
            reason: reason.to_string(),
            already,
            on_list,
            undeclared,
            remaining,
            why: format!(
                "{told}. Assertions signed with it are refused from now on."
            ),
        })
    }

    /// CAEP's credential-change, and RISC's credential-compromise where
    /// somebody else may have the key (#231).
    fn tell_revoked(
        &self,
        username: &str,
        profile: Profile,
        mine: &Json,
        reason: &str,
        by: By<'_>,
    ) {
        let label = match text(mine, "label") {
            own if own.is_empty() => {
                format!("{} assertion signing key", profile.rfc)
            }
            own => own,
        };
        self.signals.certificate_changed(&json!({
            "username": username,
            "initiatingEntity": by.initiating,
            "via": by.via,
            "pem": mine["certificatePem"],
            "x509Serial": mine["serialHex"],
            "changeType": "revoke",
            "friendlyName": label,
            "reasonAdmin": format!(
                "A {} signing key pair of {username} was revoked ({reason}).",
                profile.rfc
            ),
            "reasonUser": if by.initiating == "user" {
                "You revoked a key that signs assertions about you."
            } else {
                "A key that signs assertions about you was revoked."
            },
        }));
        if reason == "keyCompromise" {
            self.signals.credential_compromised(&json!({
                "username": username,
                "initiatingEntity": by.initiating,
                "via": by.via,
                "credentialType": "x509",
                "reasonAdmin": format!(
                    "A {} signing key pair of {username} ({} {}) was revoked \
                     because its key was compromised.",
                    profile.rfc,
                    profile.handle_label,
                    text(mine, "id")
                ),
                "reasonUser": "A key that signs assertions about you was \
                               revoked because somebody else may have it.",
            }));
        }
    }
}

/// `generalizedTime()`: RFC 4517's, never with fractional seconds.
#[tracing::instrument(level = "debug")]
pub fn generalized(iso: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|at| at.to_utc().format("%Y%m%d%H%M%SZ").to_string())
        .unwrap_or_default()
}
