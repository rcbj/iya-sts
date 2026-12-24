// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The policy repository: `xacml/xacml_store.ts` over the realm's
//! `ou=policies`.
//!
//! **A DECISION READS THE REPOSITORY ONCE.** Node is one thread, and a
//! decision there runs to its end before a write can begin; here decisions
//! run while a policy is being saved. So the rows are taken as a
//! [`Snapshot`], and the policy in force and everything a
//! `PolicyIdReference` may reach both come from that one value: a change is
//! seen whole or not at all. A snapshot is kept under the container's
//! generation, which is read BEFORE the rows, so rows newer than the
//! generation they are kept under are read again rather than trusted, and
//! rows older than it cannot be kept.
//!
//! There is no cache of DECISIONS, in Node or here. What is kept is each
//! document parsed, by the SHA-256 of its text, so an edited policy is a
//! new entry whichever door changed it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use serde_json::{json, Value};
use sts_cache::{BoundedLru, CacheRegistry, LruOptions};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_xacml::pdp::Repository;
use sts_xacml::policy::PolicyNode;
use sts_xacml::{validate, xml};

use crate::builtin::without_licence;
use crate::js::{self, Object};
use crate::pattern_safety;
use crate::ports::{Asked, Fault, PolicyDirectory, StoredPolicy};

/// `XacmlProperties.MAX_PARSED_POLICIES`.
pub const MAX_PARSED_POLICIES: usize = 1024;

/// The policy a new default realm starts with.
pub const SEED_NAME: &str = "seeded-rbac";

/// `SEED_DOCUMENT`, as Node writes it.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn seed_document() -> String {
    without_licence(include_str!("../policies/seeded-rbac.xml"))
}

/// A row of the repository, as `XacmlStore.all()` answers one.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRow {
    pub name: String,
    pub dn: String,
    pub id: Option<String>,
    pub kind: String,
    pub version: String,
    pub combining_alg_id: String,
    pub description: String,
    pub enabled: bool,
    pub is_root: bool,
    pub document: String,
    /// The application whose authorization details it decides.
    pub application: Option<String>,
    pub orphaned_at: Option<String>,
    /// The remote PEP's route it was generated for.
    pub pep_route: Option<String>,
    /// The role whose eligibility it decides.
    pub role: Option<String>,
    pub revision: Option<u64>,
    pub revision_digest: String,
}

/// `DomainMap.valuesOf()`: an attribute's values whatever the case of its
/// name, the `;binary` ones first.
fn values_of(attributes: &Object, name: &str) -> Vec<String> {
    let mut held = Vec::new();
    for wanted in [format!("{name};binary"), name.to_string()] {
        let found = attributes
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(&wanted));
        match found {
            Some((_, Value::Array(list))) => {
                let values = list.iter().filter(|v| !v.is_null());
                held.extend(values.map(|v| js::string(Some(v))));
            }
            Some((_, Value::Null)) | None => {}
            Some((_, value)) => held.push(js::string(Some(value))),
        }
    }
    held
}

/// The first value, where it is not empty.
fn text_of(attributes: &Object, name: &str) -> Option<String> {
    let first = values_of(attributes, name).into_iter().next();
    first.filter(|v| !v.is_empty())
}

/// The first value that is a directory boolean.
fn flag_of(attributes: &Object, name: &str) -> Option<bool> {
    values_of(attributes, name).iter().find_map(|v| {
        match v.to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    })
}

impl PolicyRow {
    /// A row out of its directory entry.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn from_entry(entry: &StoredPolicy) -> PolicyRow {
        let a = &entry.attributes;
        let or = |name: &str, fallback: &str| {
            text_of(a, name).unwrap_or_else(|| fallback.to_string())
        };
        let revision = values_of(a, "xacmlRevision")
            .iter()
            .find_map(|v| v.parse::<u64>().ok())
            .filter(|n| *n > 0);
        PolicyRow {
            name: entry.name.clone(),
            dn: entry.dn.clone(),
            id: values_of(a, "xacmlPolicyId").into_iter().next(),
            kind: or("xacmlKind", "Policy"),
            version: or("xacmlVersion", "1.0"),
            combining_alg_id: or("xacmlCombiningAlgId", ""),
            description: or("description", ""),
            enabled: flag_of(a, "xacmlEnabled") != Some(false),
            is_root: flag_of(a, "xacmlIsRoot") == Some(true),
            document: or("xacmlPolicyDocument", ""),
            application: text_of(a, "xacmlApplication"),
            orphaned_at: text_of(a, "xacmlOrphanedAt"),
            pep_route: text_of(a, "xacmlPepRoute"),
            role: text_of(a, "xacmlRole"),
            revision,
            revision_digest: or("xacmlRevisionDigest", ""),
        }
    }

    /// `XacmlStore.owned()`: a policy an application or a role owns decides
    /// for its owner alone; it is never the root and never referenced.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn owned(&self) -> bool {
        self.application.is_some() || self.role.is_some()
    }

    /// The row as Node's object.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name, "dn": self.dn, "id": self.id,
            "kind": self.kind, "version": self.version,
            "combiningAlgId": self.combining_alg_id,
            "description": self.description, "enabled": self.enabled,
            "isRoot": self.is_root, "document": self.document,
            "application": self.application, "orphanedAt": self.orphaned_at,
            "pepRoute": self.pep_route, "role": self.role,
            "revision": self.revision,
            "revisionDigest": self.revision_digest,
        })
    }
}

/// The repository at one moment: what one decision is made from.
pub struct Snapshot {
    generation: Option<String>,
    pub rows: Vec<PolicyRow>,
    repository: OnceLock<Arc<Repository>>,
    /// The repository without the policies named, for the names last asked.
    without: Mutex<Option<(Vec<String>, Arc<Repository>)>>,
}

impl Snapshot {
    fn of(generation: Option<String>, entries: &[StoredPolicy]) -> Snapshot {
        Snapshot {
            generation,
            rows: entries.iter().map(PolicyRow::from_entry).collect(),
            repository: OnceLock::new(),
            without: Mutex::new(None),
        }
    }

    /// The generation it was read at, where the directory keeps one.
    pub const fn generation(&self) -> Option<&String> {
        self.generation.as_ref()
    }

    /// `read(name)`.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn read(&self, name: &str) -> Option<&PolicyRow> {
        self.rows.iter().find(|row| row.name == name)
    }

    /// `root()`: the one enabled policy flagged as the root, or the only
    /// enabled one there is. Two roots are no root.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn root(&self) -> Option<&PolicyRow> {
        let enabled = || {
            self.rows.iter().filter(|row| {
                row.enabled && !row.owned() && row.pep_route.is_none()
            })
        };
        let mut flagged = enabled().filter(|row| row.is_root);
        match (flagged.next(), flagged.next()) {
            (Some(root), None) => Some(root),
            (Some(_), Some(_)) => None,
            (None, _) => {
                let mut every = enabled();
                every.next().filter(|_| every.next().is_none())
            }
        }
    }
}

/// What `write()` is told besides the document. An owner or a mark that is
/// `None` is left as it was; an empty one is taken off.
#[derive(Debug, Clone, Default)]
pub struct WriteOptions {
    pub is_root: bool,
    /// `None` is enabled.
    pub enabled: Option<bool>,
    pub description: String,
    pub application: Option<String>,
    pub orphaned_at: Option<String>,
    pub pep_route: Option<String>,
    pub role: Option<String>,
}

/// A policy that was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub id: String,
    pub kind: String,
}

/// A write that was refused, with Node's sentence and code.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
    pub problems: Option<Vec<String>>,
}

impl Refused {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Refused {
        Refused {
            code,
            why: why.into(),
            problems: None,
        }
    }
}

/// Told of every change to a realm's repository.
pub type ChangeObserver = Arc<dyn Fn(&str, &str) -> Asked<()> + Send + Sync>;

/// The repository.
pub struct PolicyStore {
    directory: Arc<dyn PolicyDirectory>,
    parsed: BoundedLru<String, Arc<PolicyNode>>,
    // realm: forgotten with it.
    snapshots: Mutex<HashMap<String, Arc<Snapshot>>>,
    /// Held across a write's checks and its write: Node's are one turn of
    /// its loop, and two saves here could otherwise both become the root.
    writing: Mutex<()>,
    observer: Option<ChangeObserver>,
}

/// A lock whatever a panicking holder did: every value here is replaced
/// whole, so none is ever half written.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `/^[A-Za-z0-9._-]{1,128}$/`.
fn is_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
        })
}

impl PolicyStore {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        directory: Arc<dyn PolicyDirectory>,
        caches: Option<&CacheRegistry>,
        observer: Option<ChangeObserver>,
    ) -> PolicyStore {
        let mut options =
            LruOptions::new("xacml.parsed-policies", || MAX_PARSED_POLICIES);
        options.title = Some("Parsed XACML policies".to_string());
        options.description = Some(
            "Policies and policy sets from ou=policies, parsed and \
             statically validated once per document text, keyed by the \
             SHA-256 of that text so a change through any door is a new \
             entry."
                .to_string(),
        );
        options.owner = Some("sts-pdp::store".to_string());
        PolicyStore {
            directory,
            parsed: BoundedLru::new(options, caches),
            snapshots: Mutex::new(HashMap::new()),
            writing: Mutex::new(()),
            observer,
        }
    }

    /// The repository as it is now. Nothing is remembered of a read that
    /// failed: the next decision asks again.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn snapshot(&self, realm: &str) -> Asked<Arc<Snapshot>> {
        // BEFORE the rows: see the module's comment.
        let generation = self.directory.generation(realm)?;
        if generation.is_some() {
            let held = locked(&self.snapshots).get(realm).cloned();
            if let Some(held) = held.filter(|h| h.generation == generation) {
                return Ok(held);
            }
        }
        let entries = {
            // A change of several policies is seen whole: see `change()`.
            let _nothing_half_done = locked(&self.writing);
            self.directory.all(realm)?
        };
        let taken = Arc::new(Snapshot::of(generation.clone(), &entries));
        if generation.is_some() {
            locked(&self.snapshots).insert(realm.to_string(), taken.clone());
        }
        Ok(taken)
    }

    /// Lets go of what is kept of a realm that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, realm: &str) {
        locked(&self.snapshots).remove(realm);
    }

    /// `parseDocument()`: the document parsed and statically validated.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn parsed(&self, document: &str) -> Result<Arc<PolicyNode>, String> {
        let digest = crate::hashing::sha256_hex(document.as_bytes());
        if let Some(found) = self.parsed.get(&digest) {
            return Ok(found);
        }
        let policy =
            xml::parse_policy(document).map_err(|e| e.message.clone())?;
        let policy = Arc::new(policy);
        // The digest is '' where it could not be computed, and a key two
        // documents share would answer one with the other.
        if !digest.is_empty() {
            self.parsed.insert(digest, policy.clone());
        }
        Ok(policy)
    }

    /// `repository()`: what a `PolicyIdReference` may name, made once per
    /// snapshot. An owned policy is not in it, and one that does not parse
    /// is reported and left out.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn repository(&self, snapshot: &Snapshot) -> Arc<Repository> {
        let made = snapshot
            .repository
            .get_or_init(|| Arc::new(self.repository_of(snapshot, &[])));
        made.clone()
    }

    /// `repository(withhold)`: without the policies of those names, in lower
    /// case. Kept with the snapshot, since the names are settings and
    /// change more rarely than anybody asks.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn repository_without(
        &self,
        snapshot: &Snapshot,
        withheld: &[String],
    ) -> Arc<Repository> {
        let locked = || {
            snapshot
                .without
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if let Some((names, held)) = &*locked() {
            if names == withheld {
                return held.clone();
            }
        }
        let made = Arc::new(self.repository_of(snapshot, withheld));
        *locked() = Some((withheld.to_vec(), made.clone()));
        made
    }

    fn repository_of(
        &self,
        snapshot: &Snapshot,
        withheld: &[String],
    ) -> Repository {
        let mut map = Repository::new();
        for row in &snapshot.rows {
            let id = row.id.as_deref().filter(|id| !id.is_empty());
            let is_in = row.enabled
                && !row.owned()
                && !withheld.contains(&row.name.to_lowercase());
            let Some(id) = id.filter(|_| is_in) else {
                continue;
            };
            match self.parsed(&row.document) {
                Ok(policy) => {
                    map.insert(id.to_string(), (*policy).clone());
                }
                Err(why) => tracing::warn!(
                    "{}xacml: policy \"{}\" is in the repository and does \
                     not parse, so nothing can reference it: {}",
                    tag(codes::STS_XACML_0058),
                    row.name,
                    why
                ),
            }
        }
        map
    }

    /// `write()`: checks and writes one policy. The outer error is the
    /// directory failing, the inner one a refusal.
    #[tracing::instrument(level = "debug", skip(self, document, options))]
    pub fn write(
        &self,
        realm: &str,
        name: &str,
        document: &str,
        options: &WriteOptions,
    ) -> Asked<Result<Written, Refused>> {
        self.change(realm, |changing| changing.write(name, document, options))
    }

    /// One change made of reads and writes: what `act` reads is what it
    /// writes over, and nobody decides from half of it. **`act` may not ask
    /// this store anything but through [`Changing`]**, which holds its lock.
    #[tracing::instrument(level = "debug", skip(self, act))]
    pub fn change<T>(
        &self,
        realm: &str,
        act: impl FnOnce(&mut Changing<'_>) -> Asked<T>,
    ) -> Asked<T> {
        let (done, told) = {
            let _one_at_a_time = locked(&self.writing);
            let mut changing = Changing {
                store: self,
                realm,
                told: Vec::new(),
            };
            let done = act(&mut changing);
            (done, changing.told)
        };
        // What was written was written, whatever became of the rest.
        for what in told {
            self.changed(realm, &what);
        }
        done
    }

    fn write_now(
        &self,
        realm: &str,
        name: &str,
        document: &str,
        options: &WriteOptions,
    ) -> Asked<Result<Written, Refused>> {
        if !is_name(name) {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0029,
                "A policy name is 1 to 128 characters of letters, digits, \
                 dot, dash or underscore. It names the DIRECTORY ENTRY; the \
                 PolicyId inside the document is a separate thing and may be \
                 any URI.",
            )));
        }
        let policy = match self.parsed(document) {
            Ok(policy) => policy,
            Err(why) => {
                let problems = xml::parse_policy_unchecked(document)
                    .map(|p| validate::problems_in(&p))
                    .unwrap_or_default();
                let mut refused = Refused::new(codes::STS_XACML_0028, why);
                refused.problems = Some(problems).filter(|p| !p.is_empty());
                return Ok(Err(refused));
            }
        };
        // Read afresh rather than from a snapshot: what is checked here is
        // what the write below replaces.
        let entries = self.directory.all(realm)?;
        let rows: Vec<PolicyRow> =
            entries.iter().map(PolicyRow::from_entry).collect();
        let before = rows.iter().find(|row| row.name == name);
        // Only a document that changed: one stored before #2220 may still
        // be enabled, disabled or made the root.
        if before.is_none_or(|row| row.document != document) {
            let patterns = pattern_safety::problems_in(&policy);
            if !patterns.is_empty() {
                let mut refused = Refused::new(
                    codes::STS_XACML_0338,
                    format!(
                        "The policy \"{}\" carries a regular expression this \
                         service does not evaluate: {}",
                        policy.id(),
                        patterns.join(" ")
                    ),
                );
                refused.problems = Some(patterns);
                return Ok(Err(refused));
            }
        }
        let marks = Marks::of(options, before);
        if options.is_root {
            if let Some(refused) = marks.refuse_root(name, &rows) {
                return Ok(Err(refused));
            }
        }
        let (kind, version, algorithm) = described(&policy);
        let mut attributes = Object::new();
        let mut set = |key: &str, value: Value| {
            attributes.insert(key.to_string(), value);
        };
        let directory_boolean = |on: bool| if on { "TRUE" } else { "FALSE" };
        set("objectClass", json!(["top", "xacmlPolicy"]));
        set("xacmlPolicyId", json!(policy.id()));
        set("xacmlPolicyDocument", json!(document));
        set("xacmlVersion", json!(version));
        set("xacmlKind", json!(kind));
        set("xacmlCombiningAlgId", json!(algorithm));
        let enabled = options.enabled != Some(false);
        set("xacmlEnabled", json!(directory_boolean(enabled)));
        set("xacmlIsRoot", json!(directory_boolean(options.is_root)));
        if !options.description.is_empty() {
            set("description", json!(options.description));
        }
        for (key, value) in [
            ("xacmlApplication", &marks.application),
            ("xacmlOrphanedAt", &marks.orphaned_at),
            ("xacmlPepRoute", &marks.pep_route),
            ("xacmlRole", &marks.role),
        ] {
            if let Some(value) = value {
                set(key, json!(value));
            }
        }
        if let Some((row, revision)) =
            before.and_then(|row| row.revision.map(|n| (row, n)))
        {
            set("xacmlRevision", json!(revision.to_string()));
            set("xacmlRevisionDigest", json!(row.revision_digest));
        }
        if !self.directory.write(realm, name, &attributes)? {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0027,
                "The directory refused the entry. The container may be at \
                 its maximum.",
            )));
        }
        Ok(Ok(Written {
            id: policy.id().to_string(),
            kind: kind.to_string(),
        }))
    }

    /// `remove()`: whether there was one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, realm: &str, name: &str) -> Asked<bool> {
        self.change(realm, |changing| changing.remove(name))
    }

    /// `seed()`: the policy a new default realm starts with. A refusal is
    /// logged and nothing more: a service without it decides from the
    /// built-in policies.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn seed(&self, realm: &str) -> Asked<bool> {
        let options = WriteOptions {
            is_root: true,
            enabled: Some(true),
            description: "Seeded role-based policy. Replace it rather than \
                          editing it."
                .to_string(),
            ..WriteOptions::default()
        };
        let written =
            self.write(realm, SEED_NAME, &seed_document(), &options)?;
        if let Err(refused) = &written {
            tracing::warn!(
                "{}xacml: the seeded policy was refused: {}",
                tag(codes::STS_XACML_0059),
                refused.why
            );
        }
        Ok(written.is_ok())
    }

    /// Tells the observer. The change stands whatever it answers.
    fn changed(&self, realm: &str, what: &str) {
        // A directory that keeps no generation keeps no snapshot either;
        // this is for one whose generation has not moved yet.
        self.forget(realm);
        let Some(observer) = &self.observer else {
            return;
        };
        if let Err(Fault(why)) = observer(realm, what) {
            tracing::warn!(
                "{}xacml: the repository change observer threw and the \
                 change itself was fine: {}",
                tag(codes::STS_XACML_0060),
                why
            );
        }
    }
}

/// The repository while one act changes it ([`PolicyStore::change`]).
pub struct Changing<'s> {
    store: &'s PolicyStore,
    realm: &'s str,
    told: Vec<String>,
}

impl Changing<'_> {
    /// The rows as they are now, this act's own writes with them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rows(&self) -> Asked<Snapshot> {
        let entries = self.store.directory.all(self.realm)?;
        Ok(Snapshot::of(None, &entries))
    }

    /// [`PolicyStore::write`].
    #[tracing::instrument(level = "debug", skip(self, document, options))]
    pub fn write(
        &mut self,
        name: &str,
        document: &str,
        options: &WriteOptions,
    ) -> Asked<Result<Written, Refused>> {
        let done = self.store.write_now(self.realm, name, document, options)?;
        if done.is_ok() {
            self.told.push(format!("policy \"{name}\" was written"));
        }
        Ok(done)
    }

    /// [`PolicyStore::remove`].
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&mut self, name: &str) -> Asked<bool> {
        let removed = self.store.directory.delete(self.realm, name)?;
        if removed {
            self.told.push(format!("policy \"{name}\" was removed"));
        }
        Ok(removed)
    }

    /// Why this policy could not be made the root beside `others`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refuse_as_root(
        row: &PolicyRow,
        others: &[PolicyRow],
    ) -> Option<Refused> {
        Marks::of(&WriteOptions::default(), Some(row))
            .refuse_root(&row.name, others)
    }
}

/// `describe()`: the kind, the version and the combining algorithm.
fn described(policy: &PolicyNode) -> (&'static str, &str, &str) {
    match policy {
        PolicyNode::Policy(p) => ("Policy", &p.version, &p.combining_alg_id),
        PolicyNode::PolicySet(s) => {
            ("PolicySet", &s.version, &s.combining_alg_id)
        }
        // The reader answers one of the two above for a document.
        PolicyNode::PolicyIdReference { .. } => ("PolicyIdReference", "", ""),
        PolicyNode::PolicySetIdReference { .. } => {
            ("PolicySetIdReference", "", "")
        }
    }
}

/// Who owns the policy after the write, and its orphan mark.
struct Marks {
    application: Option<String>,
    orphaned_at: Option<String>,
    pep_route: Option<String>,
    role: Option<String>,
}

impl Marks {
    fn of(options: &WriteOptions, before: Option<&PolicyRow>) -> Marks {
        let kept = |asked: &Option<String>, held: Option<&String>| {
            asked
                .as_ref()
                .or(held)
                .filter(|value| !value.is_empty())
                .cloned()
        };
        Marks {
            application: kept(
                &options.application,
                before.and_then(|b| b.application.as_ref()),
            ),
            orphaned_at: kept(
                &options.orphaned_at,
                before.and_then(|b| b.orphaned_at.as_ref()),
            ),
            pep_route: kept(
                &options.pep_route,
                before.and_then(|b| b.pep_route.as_ref()),
            ),
            role: kept(&options.role, before.and_then(|b| b.role.as_ref())),
        }
    }

    /// Why this policy may not be the root, in Node's order.
    fn refuse_root(&self, name: &str, rows: &[PolicyRow]) -> Option<Refused> {
        if let Some(role) = &self.role {
            return Some(Refused::new(
                codes::STS_XACML_0310,
                format!(
                    "Policy \"{name}\" belongs to the role \"{role}\" \
                     (xacmlRole) and decides who may be offered that dynamic \
                     role at sign-in. It cannot be the root of this \
                     repository; make an ordinary policy the root instead."
                ),
            ));
        }
        if let Some(route) = &self.pep_route {
            return Some(Refused::new(
                codes::STS_XACML_0267,
                format!(
                    "Policy \"{name}\" was generated for the remote PEP \
                     route {route} (xacmlPepRoute) and decides that route \
                     alone. It cannot be the root of this repository; make \
                     an ordinary policy the root instead."
                ),
            ));
        }
        if let Some(application) = &self.application {
            return Some(Refused::new(
                codes::STS_FGA_0001,
                format!(
                    "Policy \"{name}\" belongs to the application \
                     \"{application}\" (xacmlApplication) and decides that \
                     application's authorization details. It cannot be the \
                     root of this repository; make an ordinary policy the \
                     root instead."
                ),
            ));
        }
        let clash = rows.iter().find(|row| row.is_root && row.name != name)?;
        Some(Refused::new(
            codes::STS_XACML_0030,
            format!(
                "Policy \"{}\" is already the root of this repository. A PDP \
                 evaluates one document and reaches the rest through \
                 PolicyIdReference, so there is exactly one root. Clear the \
                 flag there first.",
                clash.name
            ),
        ))
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for PolicyStore {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.forget(id);
    }
}
