// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DIDS THIS REALM PUBLISHES FOR PEOPLE (`oid4vc/person_did.ts`,
//! #1291) AND THE SELF-ISSUED SUBJECTS THEY HAVE (`oid4vc/siop.ts`), over
//! the directory. What an act comes to is `sts_oid4vc::person_did`'s and
//! `sts_oid4vc::siop`'s; here an entry is read, and what an act makes of it
//! is written.
//!
//! A person's published DIDs and their subjects are two attributes of one
//! entry, and each published DID is one of the subjects: both are read and
//! written in ONE act of the directory, so none of them stands without the
//! other, and two acts on one person lose nothing of each other's. Whom a
//! subject is enrolled for is read in the same act.
//!
//! The address of a document names a person by an index row
//! (`did.personDids`), which is written with the entry in the caller's unit
//! of work and is never taken away: the address of a DID that is gone
//! answers that it is gone.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::sentence::Sentence;
use sts_core::settings::Settings;
use sts_crypto::algorithms::Surface;
use sts_crypto::jws::{
    generate_signing_jwk_pair, pq_signing_jwk_pair_algs, SIGNING_JWK_PAIR_ALGS,
};
use sts_directory::entries::Field;
use sts_directory::{AccountLock, Entry, EntryExt};
use sts_oid4vc::offers::random_id;
use sts_oid4vc::person_did::{
    self, bare, is_rid, key_entry, listed, nothing_served, rid_of, Act, Acts,
    Base, Custody, Done, Found, Held, NewKey, ProvedKey, Refusal, Rules,
    Served, WalletAct, SELF_BY,
};
use sts_oid4vc::ports::{SystemRandom, VersionAsked};
use sts_oid4vc::proofs::NamedKey;
use sts_oid4vc::properties::{MAX_SUBJECTS, RID_BYTES};
use sts_oid4vc::siop::{
    self, Enrolled, NewSubject, Pinning, PinningRegister, Proof,
    SubjectRegister,
};
use sts_oid4vc::VcResult;
use sts_store::persistence::Persistence;
use sts_threads::crypto::CryptoPool;

use super::now_ms;
use crate::account_events::{Change, Signals};
use crate::admin_api::LiveDir;
use crate::family::{Door, FamilyDeps};

const PUBLISHED: &str = "stsPublishedDid";
const SUBJECTS: &str = "stsSelfIssuedSubject";
/// What a private key this realm keeps is sealed for.
const KEY_LABEL: &str = "person-private-key";
const DEFAULT_ALG: &str = "ES384";
const NOT_STORED: &str = "the directory did not store the change.";

/// Whose document an address is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Address {
    did: String,
    sub: String,
}

/// Whether the caller has the turn at writing the directory already, as an
/// operation of `/admin-api` has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    Held,
    Wanted,
}

/// A subject that was enrolled.
pub(crate) struct Enrolment {
    pub record: Enrolled,
    /// It was proved before.
    pub again: bool,
}

/// Why an act on a subject was refused; the code where it is not the
/// operation's own.
pub(crate) type NotDone = (Option<ErrorCode>, String);

/// A DID with a key this realm made.
pub(crate) struct Published {
    pub done: Done,
    /// The private half, where it is handed over: once, and not kept.
    pub private_jwk: Option<Json>,
}

pub(crate) struct PersonDids {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    persistence: Arc<Persistence>,
    audit: Arc<sts_audit::AuditLog>,
    signals: Signals,
    people: Arc<DirectoryPorts>,
    crypto: Arc<CryptoPool>,
    door: Arc<Door>,
    addresses: RealmMap<Address>,
}

/// A person's DIDs and subjects, as their entry has them.
fn held_of(entry: &Entry) -> Held {
    let subjects = entry.values(&SUBJECTS.to_lowercase()).iter();
    Held {
        records: person_did::read(entry.values(&PUBLISHED.to_lowercase())),
        subjects: subjects.filter_map(|one| Enrolled::read(one)).collect(),
    }
}

fn subject_values(all: &[Enrolled]) -> Vec<String> {
    all.iter().map(Enrolled::value).collect()
}

fn subject_of<'a>(held: &'a Held, subject: &str) -> Option<&'a Enrolled> {
    held.subjects.iter().find(|one| one.subject == subject)
}

/// A key's public JWK as its document names it, and its private one.
struct Made {
    entry: Json,
    private: Json,
}

fn make(alg: &str) -> Result<Made, String> {
    let (public, mut private) =
        generate_signing_jwk_pair(alg).map_err(|e| e.to_string())?;
    let entry = key_entry(&public, alg).ok_or("the key has no thumbprint")?;
    private["kid"] = entry["id"].clone();
    Ok(Made { entry, private })
}

/// `Siop.list(username)`: `None` where the realm has no such person.
#[tracing::instrument(level = "debug", skip(people))]
pub(crate) fn subjects_in(
    people: &DirectoryPorts,
    username: &str,
) -> Option<Vec<Enrolled>> {
    let (_, _, entry) = people.person(username)?;
    Some(held_of(&entry).subjects)
}

/// `Siop.ownerOf(subject)`: the name whom it is enrolled for signs in
/// under, or ''.
#[tracing::instrument(level = "debug", skip(people))]
pub(crate) fn owner_in(people: &DirectoryPorts, subject: &str) -> String {
    let entry = people.person_holding(Field::SelfIssued, subject);
    entry.map_or_else(String::new, |entry| {
        sts_directory::Directory::person_name_of(&entry)
    })
}

/// The subjects a sign-in's wallet and an issuer's proofs are checked
/// against, read as the directory is now.
impl SubjectRegister for PersonDids {
    fn owner_of(&self, subject: &str) -> String {
        owner_in(&self.people, subject)
    }

    fn list(&self, username: &str) -> Option<Vec<Enrolled>> {
        subjects_in(&self.people, username)
    }
}

impl PinningRegister for PersonDids {
    /// `pinnedKeyProblem()`'s write, in development mode alone: the pin
    /// stands only where no key was pinned meanwhile.
    fn pin(&self, username: &str, subject: &str, thumbprint: &str) -> Pinning {
        let done = self.write(Turn::Wanted, username, |held, _| {
            let mut subjects = held.subjects.clone();
            let one = subjects
                .iter_mut()
                .find(|one| one.subject == subject)
                .ok_or(Pinning::NotStored)?;
            if !one.pinned_keys.is_empty() {
                return Err(Pinning::Held(one.pinned_keys.clone()));
            }
            one.pinned_keys = vec![thumbprint.to_string()];
            let records = held.records.clone();
            Ok((Held { records, subjects }, ()))
        });
        match done {
            Some(Ok(())) => Pinning::Pinned,
            Some(Err(why)) => why,
            None => Pinning::NotStored,
        }
    }
}

impl PersonDids {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(d: &FamilyDeps, door: &Arc<Door>) -> Arc<PersonDids> {
        Arc::new(PersonDids {
            settings: d.settings.clone(),
            mode: d.mode.clone(),
            persistence: d.persistence.clone(),
            audit: d.audit.clone(),
            signals: d.signals.clone(),
            people: d.people.clone(),
            crypto: d.threads.crypto.clone(),
            door: door.clone(),
            addresses: RealmMap::new(
                &d.lifecycle,
                &d.handles,
                StoreSpec::persisted("did.personDids"),
            ),
        })
    }

    fn text(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    /// `settings()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn rules(&self) -> Rules {
        Rules {
            publishing: self.publishing(),
            custody: Custody::of(&self.text("did.personCustody")),
            max_per_person: self
                .settings
                .value_of("did.personMaxPerPerson")
                .as_int(),
            key_algorithm: self.key_algorithm(),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn publishing(&self) -> bool {
        self.settings.value_of("did.personPublishing").as_bool()
    }

    /// Whether this realm makes a key for an algorithm: a post-quantum one
    /// only while it signs with it.
    fn makes(alg: &str) -> bool {
        SIGNING_JWK_PAIR_ALGS.contains(&alg)
            || (pq_signing_jwk_pair_algs().iter().any(|one| one == alg)
                && sts_crypto::signature_policy::installed()
                    .sign_cause(Surface::Jose, alg)
                    .is_none())
    }

    fn key_algorithm(&self) -> String {
        let asked = self.text("did.personKeyAlgorithm");
        if PersonDids::makes(&asked) {
            asked
        } else {
            DEFAULT_ALG.to_string()
        }
    }

    /// `baseFor(req)`: the base a request reached this realm at, and
    /// whether an administrator pinned it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn base(&self, of_request: &str) -> Base {
        Base {
            base: of_request.to_string(),
            pinned: !self.text("global.publicBaseUrl").trim().is_empty(),
        }
    }

    fn entry(&self, username: &str) -> Option<Entry> {
        self.people.person(username).map(|(_, _, entry)| entry)
    }

    /// One that cannot be read counts as disabled: its DID says nothing.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn disabled(&self, username: &str) -> bool {
        self.people.disabled_state(username) != AccountLock::Enabled
    }

    /// `list(username)`: `None` where there is no such person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn listed(&self, username: &str) -> Option<Vec<Json>> {
        let held = held_of(&self.entry(username)?);
        Some(listed(&held, self.disabled(username), now_ms()))
    }

    /// `publishedThumbprints(username)`.
    fn published(held: &Held) -> Vec<String> {
        person_did::published_thumbprints(&held.records)
    }

    /// `lookup(rid)`: the DID published under an id, in its person's entry
    /// as it is now.
    #[tracing::instrument(level = "debug", skip(self))]
    fn found(&self, rid: &str) -> Option<Found> {
        if !is_rid(rid) {
            return None;
        }
        let Address { did, sub } = self.addresses.get(rid)?;
        let entry = self.entry(&sub);
        let record = entry.as_ref().and_then(|entry| {
            let mut all = held_of(entry).records.into_iter();
            all.find(|one| one["rid"] == rid && one["did"] == did.as_str())
        });
        let disabled = entry.is_some_and(|entry| {
            let name = sts_directory::Directory::person_name_of(&entry);
            self.disabled(&name)
        });
        Some(Found {
            did,
            record,
            disabled,
        })
    }

    /// The published DID a DID, or a DID URL, names.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn named(&self, did_url: &str) -> Option<Found> {
        let did = bare(did_url);
        self.found(rid_of(did)).filter(|found| found.did == did)
    }

    /// `isHosted(did)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn is_hosted(&self, did: &str) -> bool {
        self.named(did).is_some()
    }

    /// `keyOfDidUrl()`: `None` for a DID this realm did not publish.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn key(
        &self,
        did_url: &str,
        current_only: bool,
    ) -> Option<Result<NamedKey, String>> {
        let found = self.named(did_url)?;
        Some(found.key(did_url, current_only))
    }

    /// `served(rid, query)`: the document at its address.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn served(&self, rid: &str, asked: &VersionAsked) -> Served {
        match self.found(rid) {
            Some(found) => found.served(asked),
            None => nothing_served(),
        }
    }

    /// One act on a person's entry: `work` is given what it holds, and whom
    /// any other subject is enrolled for, and answers what it is to hold.
    /// It may be asked again, where another door wrote meanwhile. `None`
    /// where the directory has no such person, or did not store it.
    fn write<T, E>(
        &self,
        turn: Turn,
        username: &str,
        mut work: impl FnMut(
            &Held,
            &(dyn Fn(&str) -> String + Send + Sync),
        ) -> Result<(Held, T), E>,
    ) -> Option<Result<T, E>> {
        let realm = realm::current_id();
        // The outer error is the directory's, the inner one the act's.
        let act = |dir: &Arc<LiveDir>| -> Result<T, Option<E>> {
            let mut tree = dir.tree();
            let r = LiveDir::realm_index(&tree, &realm).ok_or(None)?;
            let entry = tree.locate(r, username).cloned().ok_or(None)?;
            let held = held_of(&entry);
            let (next, out) = {
                let tree = &*tree;
                work(&held, &|one| tree.self_issued_owner(r, one))
                    .map_err(Some)?
            };
            let changes = [
                (PUBLISHED.to_string(), person_did::written(&next.records)),
                (SUBJECTS.to_string(), subject_values(&next.subjects)),
            ];
            match tree.write_person_attributes(r, &entry.dn, &changes) {
                Ok(true) => Ok(out),
                Ok(false) => Err(None),
                Err(e) => {
                    tracing::warn!("person-did: {}: {}", entry.dn, e.message);
                    Err(None)
                }
            }
        };
        let done = match turn {
            Turn::Held => self.door.act_in_turn(act, || None),
            Turn::Wanted => self.door.act(act, || None),
        };
        match done {
            Ok(out) => Some(Ok(out)),
            Err(Some(refused)) => Some(Err(refused)),
            Err(None) => None,
        }
    }

    /// One act on a published DID. `not_stored` is why, where the directory
    /// kept nothing of it.
    fn act(
        &self,
        turn: Turn,
        username: &str,
        not_stored: Refusal,
        work: impl Fn(&Acts<'_>) -> Act<Done>,
    ) -> Act<Done> {
        let rules = self.rules();
        let mut before = Vec::new();
        let done = self.write(turn, username, |held, owners| {
            before.clone_from(&held.subjects);
            let done = work(&Acts {
                username,
                held,
                rules: &rules,
                owners,
                now_ms: now_ms(),
            })?;
            Ok((done.held.clone(), done))
        });
        let done = done.unwrap_or(Err(not_stored))?;
        self.tell_apart(username, &before, &done);
        Ok(done)
    }

    // What an act on a DID did to the subject the DID is.
    fn tell_apart(&self, username: &str, before: &[Enrolled], done: &Done) {
        let did = done.did();
        let was = before.iter().find(|one| one.subject == did);
        match (was, subject_of(&done.held, did)) {
            (None, Some(new)) => self.signal(username, "create", new, &new.by),
            (Some(old), Some(new)) if old != new => {
                self.signal(username, "update", new, &new.by);
            }
            (Some(old), None) => {
                let by = done.record["deactivated"]["by"].as_str();
                self.signal(username, "delete", old, by.unwrap_or(""));
            }
            _ => {}
        }
    }

    /// `signalChange()`: CAEP's credential change of a self-issued key.
    fn signal(&self, name: &str, change: &str, of: &Enrolled, by: &str) {
        let themselves =
            by.to_lowercase() == name.to_lowercase() || by == SELF_BY;
        let label = if of.label.is_empty() {
            &of.subject
        } else {
            &of.label
        };
        let (did, was) = match change {
            "create" => ("enrolled", "enrolled on"),
            "update" => ("proved again", "proved again on"),
            _ => ("removed", "removed from"),
        };
        let who = if themselves { name } else { "An administrator" };
        self.signals.say(Change::Credential(json!({
            "username": name,
            "credentialType":
                sts_ssf::account_signals::credential_type::SELF_ISSUED_KEY,
            "changeType": change,
            "initiatingEntity": if themselves { "user" } else { "admin" },
            "friendlyName": label, "via": "siop",
            "reasonAdmin":
                format!("{who} {did} a self-issued subject for {name}."),
            "reasonUser": format!(
                "A self-issued (wallet) key was {was} your account."
            ),
        })));
    }

    // `audited()`.
    fn audited(
        &self,
        (action, actor, username): (&str, &str, &str),
        summary: &str,
        detail: Json,
        refused: Option<&Refusal>,
    ) {
        let mut row = json!({
            "category": "authentication", "action": action, "actor": actor,
            "target": username, "outcome": "success", "summary": summary,
            "detail": detail,
        });
        let kept = match refused {
            None => self.audit.audit(&row),
            Some(no) => {
                row["outcome"] = json!("failure");
                row["summary"] = json!(format!("could not {summary}"));
                row["detail"]["errors"] = json!([no.error.text()]);
                self.audit.failure(no.code.as_str(), &row)
            }
        };
        if kept.is_none() {
            tracing::debug!("person-did: an audit row was not kept.");
        }
    }

    /// `seal()`: a private key as an entry keeps it, `None` where it could
    /// not be sealed. It is kept as it is only where nothing here is.
    fn sealed(&self, private: &Json) -> Option<Json> {
        let text = private.to_string();
        let keys = self.persistence.data_keys();
        if !keys.sealed() {
            return Some(json!({ "value": text, "sealed": false }));
        }
        let value = keys.seal(&text, KEY_LABEL, &realm::current_id())?;
        Some(json!({ "value": value, "sealed": true }))
    }

    /// A key made on a crypto thread, for a thread that may wait.
    fn made(&self, alg: &str) -> Result<Made, String> {
        let asked = self.text("did.personKeyAlgorithm");
        if !PersonDids::makes(&asked) {
            tracing::warn!(
                "{}person-did: the \"{}\" realm makes an {alg} key where \
                 did.personKeyAlgorithm names {asked}.",
                tag(codes::STS_KEYS_0178),
                realm::current_id()
            );
        }
        let alg = alg.to_string();
        let made = self.crypto.run(move || make(&alg));
        tokio::runtime::Handle::current()
            .block_on(made)
            .map_err(|e| e.to_string())?
    }

    /// An id no address has.
    fn fresh_rid(&self) -> Result<String, String> {
        loop {
            let rid = random_id(&SystemRandom, RID_BYTES)
                .map_err(|e| e.message.clone())?;
            if !self.addresses.has(&rid) {
                return Ok(rid);
            }
        }
    }

    /// The DID and its address, together: no document is published at an
    /// address nothing answers at.
    fn create(
        &self,
        username: &str,
        base: &Base,
        work: impl Fn(&Acts<'_>, &str) -> Act<Done>,
    ) -> Act<Done> {
        let not_stored = |why: String| Refusal {
            code: codes::STS_VC_0174,
            error: Sentence::plain(why),
        };
        let rid = self.fresh_rid().map_err(not_stored)?;
        let mints = self.mode.mints_person_dids_on_request_address();
        let no = not_stored("the directory did not store the DID.".into());
        let done = self.act(Turn::Wanted, username, no, |acts| {
            acts.may_create(base, mints)?;
            work(acts, &rid)
        })?;
        let sub =
            sts_authn::ports::People::subject_for_name(&*self.people, username);
        let did = done.did().to_string();
        tracing::info!(
            "person-did: {username} published {did} ({} custody), version \
             1.",
            done.record["custody"].as_str().unwrap_or("")
        );
        self.addresses.set(&rid, Address { did, sub });
        Ok(done)
    }

    /// `publishGenerated()`: a DID with a key this realm makes. For a
    /// thread that may wait.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn publish_generated(
        &self,
        username: &str,
        base: &Base,
    ) -> Act<Published> {
        let rules = self.rules();
        let custody = rules.custody;
        let action = ("did.person.published", username, username);
        let done = self.generated(username, base, &rules);
        match &done {
            Err(no) => self.audited(
                action,
                &format!("publish a DID ({} custody)", custody.as_str()),
                json!({ "custody": custody.as_str() }),
                Some(no),
            ),
            Ok(one) => self.audited(
                action,
                &format!(
                    "published {} ({} custody)",
                    one.done.did(),
                    custody.as_str()
                ),
                json!({ "did": one.done.did(), "custody": custody.as_str(),
                        "versionId": 1, "key": last_key(&one.done) }),
                None,
            ),
        }
        done
    }

    fn generated(
        &self,
        username: &str,
        base: &Base,
        rules: &Rules,
    ) -> Act<Published> {
        let no = |code, why: String| Refusal {
            code,
            error: Sentence::plain(why),
        };
        if rules.custody == Custody::Wallet {
            return Err(no(
                codes::STS_VC_0173,
                "this realm publishes a DID only for a key your wallet \
                 proves (did.personCustody is wallet): use Publish a DID, \
                 which asks your wallet."
                    .into(),
            ));
        }
        // Asked before a key is made, and again as it is written.
        let mints = self.mode.mints_person_dids_on_request_address();
        self.look(username, |acts| acts.may_create(base, mints))?;
        let unsealed = || {
            let why = "the DID's private key could not be sealed, so \
                       nothing was published.";
            no(codes::STS_VC_0175, why.into())
        };
        let made = self.made(&rules.key_algorithm).map_err(|e| {
            tracing::error!(
                "{}person-did: no {} key was made: {e}",
                tag(codes::STS_VC_0175),
                rules.key_algorithm
            );
            unsealed()
        })?;
        let kept = match rules.custody {
            Custody::Realm => {
                Some(self.sealed(&made.private).ok_or_else(unsealed)?)
            }
            _ => None,
        };
        let done = self.create(username, base, |acts, rid| {
            if acts.rules.custody != rules.custody {
                let why = "how this realm keeps the keys of the DIDs it \
                           publishes was changed. Try again.";
                return Err(no(codes::STS_VC_0173, why.into()));
            }
            let key = NewKey::Made {
                entry: &made.entry,
                kept: kept.clone(),
            };
            acts.create(base, rid, key, "", None)
        })?;
        let handed = rules.custody == Custody::Download;
        Ok(Published {
            done,
            private_jwk: handed.then_some(made.private),
        })
    }

    /// A question about a person's DIDs, asked of their entry as it is.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    fn look<T>(
        &self,
        username: &str,
        ask: impl FnOnce(&Acts<'_>) -> Act<T>,
    ) -> Act<T> {
        let Some(entry) = self.entry(username) else {
            return Err(Refusal {
                code: codes::STS_VC_0172,
                error: Sentence::plain(format!(
                    "there is no directory entry for \"{username}\" in this \
                     realm."
                )),
            });
        };
        ask(&Acts {
            username,
            held: &held_of(&entry),
            rules: &self.rules(),
            owners: &|subject| self.owner_of(subject),
            now_ms: now_ms(),
        })
    }

    /// `actProblem()`: asked before a wallet is asked to prove anything.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn may_act(&self, username: &str, act: &str) -> Act<WalletAct> {
        self.look(username, |acts| acts.may_act(act))
    }

    /// `changeRealmKey()`: for a thread that may wait.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn change_realm_key(
        &self,
        username: &str,
        rid: &str,
        adds: bool,
    ) -> Act<Done> {
        let change = if adds { "add-key" } else { "rotate-key" };
        let action = ("did.person.version", username, username);
        let done = self.realm_key_changed(username, rid, adds);
        match &done {
            Err(no) => self.audited(
                action,
                &format!("{change} on a published DID"),
                json!({ "rid": rid }),
                Some(no),
            ),
            Ok(done) => self.audited(
                action,
                &format!(
                    "{change} on {}, now version {}",
                    done.did(),
                    done.version()
                ),
                json!({ "did": done.did(), "versionId": done.version(),
                        "change": change, "key": last_key(done) }),
                None,
            ),
        }
        done
    }

    fn realm_key_changed(
        &self,
        username: &str,
        rid: &str,
        adds: bool,
    ) -> Act<Done> {
        let held =
            self.look(username, |acts| acts.may_change_realm_key(rid))?;
        let alg = if PersonDids::makes(&held) {
            held
        } else {
            self.key_algorithm()
        };
        let no = |code, key: &str| Refusal {
            code,
            error: Sentence::say(&format!("refusals.did.{key}"), &[]),
        };
        let unsealed = || no(codes::STS_VC_0175, "keyNotSealed");
        let made = self.made(&alg).map_err(|e| {
            tracing::error!(
                "{}person-did: no {alg} key was made: {e}",
                tag(codes::STS_VC_0175)
            );
            unsealed()
        })?;
        let kept = self.sealed(&made.private).ok_or_else(unsealed)?;
        let not_stored = no(codes::STS_VC_0174, "versionNotStored");
        self.act(Turn::Wanted, username, not_stored, |acts| {
            acts.change_realm_key(rid, adds, &made.entry, kept.clone())
        })
    }

    /// `deactivate()`: by the person, or by an administrator.
    #[tracing::instrument(level = "debug", skip(self, turn))]
    pub(crate) fn deactivate(
        &self,
        turn: Turn,
        username: &str,
        asked: &str,
        by: &str,
        admin: bool,
    ) -> Act<Done> {
        let action = if admin {
            "admin.did.deactivated"
        } else {
            "did.person.deactivated"
        };
        let not_stored = Refusal {
            code: codes::STS_VC_0174,
            error: "the directory did not store the deactivation.".into(),
        };
        let done = if self.entry(username).is_some() {
            self.act(turn, username, not_stored, |acts| {
                acts.deactivate(asked, by, admin)
            })
        } else {
            // Said as of a person who has none.
            Acts {
                username,
                held: &Held::default(),
                rules: &self.rules(),
                owners: &|_| String::new(),
                now_ms: now_ms(),
            }
            .deactivate(asked, by, admin)
        };
        let row = (action, by, username);
        match &done {
            Err(no) => {
                let rid: String = asked.trim().chars().take(200).collect();
                self.audited(
                    row,
                    "deactivate a published DID",
                    json!({ "rid": rid }),
                    Some(no),
                );
            }
            Ok(done) => {
                let did = done.did();
                self.audited(
                    row,
                    &format!("deactivated {did}"),
                    json!({ "did": did,
                            "reason": if admin { "admin" } else { "person" } }),
                    None,
                );
                tracing::info!(
                    "person-did: {did} ({username}) was deactivated by {by}; \
                     its address answers 410 Gone."
                );
            }
        }
        done
    }

    /// `finishWalletAct()`: what a wallet proved its key for, and the step
    /// the portal is told of.
    #[tracing::instrument(level = "debug", skip(self, proved, location))]
    pub(crate) fn finish_wallet_act(
        &self,
        username: &str,
        act: &str,
        proved: &ProvedKey,
        base: &Base,
        transaction: &str,
        location: &Json,
    ) -> Act<(Done, &'static str)> {
        if act == "publish" {
            let done = self.publish_wallet(
                username,
                proved,
                base,
                transaction,
                location,
            )?;
            return Ok((done, WalletAct::Publish.step()));
        }
        let (kind, rid) = act.split_once('.').unwrap_or((act, ""));
        let new_key = kind == "key";
        let action = if new_key {
            "did.person.version"
        } else {
            "did.person.authorized"
        };
        let not_stored = Refusal {
            code: codes::STS_VC_0174,
            error: Sentence::say(
                if new_key {
                    "refusals.did.versionNotStored"
                } else {
                    "refusals.did.authorizationNotStored"
                },
                &[],
            ),
        };
        let row = (action, SELF_BY, username);
        let done = self.act(Turn::Wanted, username, not_stored, |acts| {
            acts.finish_change(act, proved, transaction)
        });
        let done = done.inspect_err(|no| {
            let what = if new_key {
                "change the key of a published DID"
            } else {
                "authorize a change of a published DID"
            };
            self.audited(
                row,
                what,
                json!({ "rid": rid, "transaction": transaction,
                        "subject": proved.subject }),
                Some(no),
            );
        })?;
        let (did, version) = (done.did(), done.version());
        if new_key {
            let current = done.record["versions"].as_array();
            let current = current.and_then(|all| all.last());
            let current = current.unwrap_or(&Json::Null);
            let change = current["change"].as_str().unwrap_or("");
            self.audited(
                row,
                &format!("{change} on {did}, now version {version}"),
                json!({ "did": did, "versionId": version, "change": change,
                        "key": last_key(&done),
                        "authorizedBy":
                            current["authorizedBy"][0]["keyThumbprint"],
                        "provedBy": proved.subject,
                        "transaction": transaction }),
                None,
            );
            return Ok((done, "changed"));
        }
        let change = done.record["pending"]["change"].as_str().unwrap_or("");
        self.audited(
            row,
            &format!(
                "authorized {change} on {did} with the key {} of version \
                 {version}",
                proved.thumbprint
            ),
            json!({ "did": did, "change": change,
                    "keyThumbprint": proved.thumbprint,
                    "transaction": transaction }),
            None,
        );
        Ok((done, "authorized"))
    }

    /// `publishWallet()`.
    fn publish_wallet(
        &self,
        username: &str,
        proved: &ProvedKey,
        base: &Base,
        transaction: &str,
        location: &Json,
    ) -> Act<Done> {
        let row = ("did.person.published", SELF_BY, username);
        let done = self.create(username, base, |acts, rid| {
            let custody = acts.rules.custody;
            if custody != Custody::Wallet {
                return Err(Refusal {
                    code: codes::STS_VC_0173,
                    error: Sentence::plain(format!(
                        "this realm generates the key of a DID it publishes \
                         (did.personCustody is {}), so a wallet's key is not \
                         published.",
                        custody.as_str()
                    )),
                });
            }
            let key = NewKey::Proved(proved);
            acts.create(base, rid, key, transaction, Some(location.clone()))
        });
        match &done {
            Err(no) => self.audited(
                row,
                "publish a DID (wallet custody)",
                json!({ "custody": "wallet", "transaction": transaction }),
                Some(no),
            ),
            Ok(done) => self.audited(
                row,
                &format!("published {} (wallet custody)", done.did()),
                json!({ "did": done.did(), "custody": "wallet",
                        "versionId": 1, "key": last_key(done),
                        "provedBy": proved.subject,
                        "transaction": transaction }),
                None,
            ),
        }
        done
    }

    /// `enrolProblem()`, asked of the directory as it is: before a document
    /// is fetched.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn may_enrol(
        &self,
        username: &str,
        wanted: &str,
        proof: Proof,
    ) -> VcResult<()> {
        let held = self.entry(username).map(|one| held_of(&one));
        let published =
            held.as_ref().map(PersonDids::published).unwrap_or_default();
        siop::may_enrol(username, wanted, proof, self, &published).map(|_| ())
    }

    /// `enrol()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn enrol(
        &self,
        turn: Turn,
        new: &NewSubject<'_>,
    ) -> Result<Enrolment, NotDone> {
        let name = new.username.trim();
        let wanted = siop::normalise(new.subject);
        if self.entry(name).is_none() {
            // It says which: no subject, or no such person.
            let refused = self.may_enrol(name, &wanted, new.proof);
            let why = refused.err().map_or(NOT_STORED.into(), |e| e.message);
            return Err((None, why));
        }
        let done = self.write(turn, name, |held, owners| {
            let register = Seen { name, held, owners };
            let published = PersonDids::published(held);
            let subjects = siop::enrol(new, &register, &published, now_ms())
                .map_err(|e| (e.code, e.message))?;
            let again = subject_of(held, &wanted).is_some();
            let records = held.records.clone();
            let next = Held { records, subjects };
            let record = subject_of(&next, &wanted).cloned();
            let record = record.ok_or((None, String::new()))?;
            Ok((next, Enrolment { record, again }))
        });
        let not_stored = "the directory did not store it.".to_string();
        let done = done.unwrap_or(Err((None, not_stored)))?;
        let change = if done.again { "update" } else { "create" };
        self.signal(name, change, &done.record, new.by);
        Ok(done)
    }

    /// `remove()`: the subject that signs its person in no more.
    #[tracing::instrument(level = "debug", skip(self, turn))]
    pub(crate) fn remove(
        &self,
        turn: Turn,
        username: &str,
        subject: &str,
        by: &str,
    ) -> Result<String, String> {
        let name = username.trim();
        let wanted = siop::normalise(subject);
        let done = self.subjects(turn, name, |register| {
            siop::remove(name, subject, register)
        });
        let before = done?;
        if let Some(gone) = before.iter().find(|one| one.subject == wanted) {
            self.signal(name, "delete", gone, by);
        }
        Ok(wanted)
    }

    /// `setPreferred()`: the DID a person is known by, or none for ''. The
    /// one it is now, and the one it was.
    #[tracing::instrument(level = "debug", skip(self, turn))]
    pub(crate) fn set_preferred(
        &self,
        turn: Turn,
        username: &str,
        subject: &str,
    ) -> Result<(String, String), String> {
        let name = username.trim();
        let before = self.subjects(turn, name, |register| {
            siop::set_preferred(name, subject, register)
        })?;
        let was = before.into_iter().find(|one| one.preferred);
        let now = if subject.trim().is_empty() {
            String::new()
        } else {
            siop::normalise(subject)
        };
        Ok((now, was.map(|one| one.subject).unwrap_or_default()))
    }

    // One change of a person's subjects alone; what they were.
    fn subjects(
        &self,
        turn: Turn,
        name: &str,
        work: impl Fn(&dyn SubjectRegister) -> VcResult<Vec<Enrolled>>,
    ) -> Result<Vec<Enrolled>, String> {
        if self.entry(name).is_none() {
            // Asked of the directory, which says so in its own words.
            let refused = work(self).err();
            return Err(refused.map_or(NOT_STORED.into(), |e| e.message));
        }
        let done = self.write(turn, name, |held, owners| {
            let register = Seen { name, held, owners };
            let subjects = work(&register).map_err(|e| e.message)?;
            let records = held.records.clone();
            Ok((Held { records, subjects }, held.subjects.clone()))
        });
        done.unwrap_or_else(|| Err(NOT_STORED.to_string()))
    }

    /// `preferredSubjectOf()`: the DID its person proved and chose, or ''.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn preferred(&self, username: &str) -> String {
        let all = self.list(username).unwrap_or_default();
        all.into_iter()
            .find(|one| {
                one.preferred
                    && one.proof.releasable()
                    && one.subject.starts_with("did:")
            })
            .map(|one| one.subject)
            .unwrap_or_default()
    }

    /// `selfIssuedSubjectsJson()`: what the console and `/admin-api` list.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn subjects_json(&self, who: &str) -> Json {
        let held = self.list(who);
        let rows = held.iter().flatten().map(subject_json);
        json!({
            "user": who, "entryFound": held.is_some(),
            "signInEnabled": self
                .settings
                .value_of("oid4vp.signInSelfIssued")
                .as_bool(),
            "maxPerPerson": MAX_SUBJECTS,
            "subjectSyntaxTypes": siop::SUBJECT_SYNTAX_TYPES,
            "subjects": rows.collect::<Vec<Json>>(),
        })
    }

    /// `publishedDidsJson()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn published_json(&self, who: &str) -> Json {
        let held = self.listed(who);
        let rules = self.rules();
        json!({
            "user": who, "entryFound": held.is_some(),
            "publishing": rules.publishing,
            "custody": rules.custody.as_str(),
            "maxPerPerson": rules.max_per_person,
            "dids": held.unwrap_or_default(),
        })
    }
}

/// The key a DID's newest version was given last.
fn last_key(done: &Done) -> Json {
    let versions = done.record["versions"].as_array();
    let last = versions.and_then(|all| all.last());
    let keys = last.and_then(|one| one["keys"].as_array());
    keys.and_then(|all| all.last())
        .map_or(Json::Null, |key| key["id"].clone())
}

/// `list()`'s row of a subject.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn subject_json(one: &Enrolled) -> Json {
    let kept: Json = serde_json::from_str(&one.value()).unwrap_or_default();
    let mut out = Map::new();
    for (name, value) in kept.as_object().into_iter().flatten() {
        out.insert(name.clone(), value.clone());
    }
    out.insert("preferred".into(), json!(one.preferred));
    Json::Object(out)
}

/// The realm's subjects as one act of the directory reads them.
struct Seen<'a> {
    name: &'a str,
    held: &'a Held,
    owners: &'a (dyn Fn(&str) -> String + Send + Sync),
}

impl SubjectRegister for Seen<'_> {
    fn owner_of(&self, subject: &str) -> String {
        if subject_of(self.held, subject).is_some() {
            return self.name.to_string();
        }
        (self.owners)(subject)
    }
    fn list(&self, _: &str) -> Option<Vec<Enrolled>> {
        Some(self.held.subjects.clone())
    }
}
