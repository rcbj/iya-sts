// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `person_did.ts` (#1291): the did:web a realm publishes for a person, its
//! versions, and the acts on one.
//!
//! A RECORD IS A VALUE OF THE PERSON'S ENTRY (`stsPublishedDid`), and every
//! act here works out the values the entry is to have from the ones it has,
//! for the caller to read and write in ONE act of the directory. Both
//! attributes are of that act: a published DID is one of the person's
//! self-issued subjects too, with its current keys pinned.
//!
//! A person has no published DID that is only half theirs: the index names
//! an entry, and the entry's own record decides.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::sentence::{Param, Sentence};
use sts_oauth::dpop::thumbprint;

use crate::js::{self, Zone};
use crate::multikey::{public_jwk_of, resolve_verification_method};
use crate::ports::{HostedDid, VersionAsked};
use crate::proofs::NamedKey;
use crate::properties::{
    MAX_RECORDS, MAX_SUBJECTS, MAX_VERSIONS, PENDING_TTL_S,
};
use crate::siop::{
    self, is_thumbprint, Enrolled, NewSubject, Proof, SubjectRegister,
    VerifiedIdToken, THUMBPRINT_URI,
};

/// Who acts where a person's wallet did.
pub const SELF_BY: &str = "self (SIOPv2)";
/// What a published DID is called among the person's subjects.
const LABEL: &str = "published by this realm";
const DID_V1: &str = "https://www.w3.org/ns/did/v1";
const JWS_2020_V1: &str = "https://w3id.org/security/suites/jws-2020/v1";

/// Who has the private key of a DID this realm publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Custody {
    /// The person's wallet, which proved it.
    Wallet,
    /// This realm, sealed.
    Realm,
    /// The person, who was handed it once.
    Download,
}

impl Custody {
    /// Anything else is a wallet's.
    #[tracing::instrument(level = "trace")]
    pub fn of(name: &str) -> Custody {
        match name {
            "realm" => Custody::Realm,
            "download" => Custody::Download,
            _ => Custody::Wallet,
        }
    }

    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            Custody::Wallet => "wallet",
            Custody::Realm => "realm",
            Custody::Download => "download",
        }
    }

    fn proof(self) -> Proof {
        match self {
            Custody::Wallet => Proof::Wallet,
            Custody::Realm => Proof::Realm,
            Custody::Download => Proof::Issued,
        }
    }
}

/// `settings()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub publishing: bool,
    pub custody: Custody,
    pub max_per_person: i64,
    pub key_algorithm: String,
}

/// Where a DID is published, and whether an administrator said so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub base: String,
    pub pinned: bool,
}

/// Why an act was refused.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub error: Sentence,
}

/// What an act, or a question about one, answers.
pub type Act<T> = Result<T, Refusal>;

fn refuse<T>(code: ErrorCode, error: impl Into<Sentence>) -> Act<T> {
    let error = error.into();
    Err(Refusal { code, error })
}

fn say<T>(code: ErrorCode, key: &str, params: &[(&str, Param)]) -> Act<T> {
    let error = Sentence::say(&format!("refusals.did.{key}"), params);
    Err(Refusal { code, error })
}

/// One person, as their entry is: the DIDs published for them, and the
/// self-issued subjects they have.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Held {
    pub records: Vec<Json>,
    pub subjects: Vec<Enrolled>,
}

/// `instant()`: to the second, as a version is dated.
fn instant(ms: i64) -> String {
    let text = js::iso(ms);
    match text.rsplit_once('.') {
        Some((seconds, _)) => format!("{seconds}Z"),
        None => text,
    }
}

/// A UTC dateTime, which is written with a `Z` and four digits of a year.
fn utc(text: &str) -> Option<i64> {
    let ours = text.ends_with('Z') && !text.starts_with('-');
    ours.then(|| js::date_time(text, Zone::Required)).flatten()
}

fn ms_of(value: &Json) -> Option<i64> {
    utc(value.as_str()?)
}

fn text<'a>(record: &'a Json, name: &str) -> &'a str {
    record[name].as_str().unwrap_or("")
}

/// `RID`: 128 bits in base64url, and the tag of the cell that drew it.
#[tracing::instrument(level = "trace")]
pub fn is_rid(text: &str) -> bool {
    matches!(text.len(), 22 | 34)
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `didOf()`: the DID a base URL and an id make.
#[tracing::instrument(level = "debug")]
pub fn did_of(base: &str, rid: &str) -> String {
    let rest = base.split_once("://").map_or(base, |(_, rest)| rest);
    let mut parts = rest.split('/');
    let host = parts.next().unwrap_or("");
    let mut out = format!("did:web:{}", host.replace(':', "%3A"));
    let named = parts.filter(|one| !one.is_empty());
    for part in named.chain(["users", rid]) {
        out.push(':');
        out.push_str(&part.replace(':', "%3A"));
    }
    out
}

/// `ridOf()`: the id in a DID of a person's, or empty.
#[tracing::instrument(level = "debug")]
pub fn rid_of(did: &str) -> &str {
    let of_person = did
        .strip_prefix("did:web:")
        .filter(|rest| !rest.contains(['?', '#']))
        .and_then(|rest| rest.rsplit_once(":users:"));
    match of_person {
        Some((_, rid)) if is_rid(rid) => rid,
        _ => "",
    }
}

/// A DID URL without its query and its fragment.
#[tracing::instrument(level = "trace")]
pub fn bare(did_url: &str) -> &str {
    did_url.split(['?', '#']).next().unwrap_or("")
}

/// `read()`: the records of an entry's values. One that cannot be read is
/// no record.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read(values: &[String]) -> Vec<Json> {
    let one = |value: &String| {
        let record: Json = serde_json::from_str(value).ok()?;
        let versions = record["versions"].as_array()?;
        let ok = is_rid(text(&record, "rid")) && !versions.is_empty();
        ok.then_some(record)
    };
    values.iter().filter_map(one).collect()
}

/// The values the entry keeps of them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn written(records: &[Json]) -> Vec<String> {
    let one = |record: &Json| js::stringify(Some(record));
    records.iter().map(one).collect()
}

fn versions(record: &Json) -> &[Json] {
    record["versions"].as_array().map_or(&[], Vec::as_slice)
}

fn current(record: &Json) -> &Json {
    versions(record).last().unwrap_or(&Json::Null)
}

fn keys(version: &Json) -> &[Json] {
    version["keys"].as_array().map_or(&[], Vec::as_slice)
}

fn prints(version: &Json) -> Vec<String> {
    let id = |key: &Json| text(key, "id").to_string();
    keys(version).iter().map(id).collect()
}

fn version_id(version: &Json) -> u64 {
    version["versionId"].as_u64().unwrap_or(0)
}

fn deactivated(record: &Json) -> bool {
    record["deactivated"].is_object()
}

/// `publishedThumbprints()`: every key a DID published for the person has
/// ever named.
#[tracing::instrument(level = "debug", skip_all)]
pub fn published_thumbprints(records: &[Json]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for print in records.iter().flat_map(versions).flat_map(prints) {
        if !out.contains(&print) {
            out.push(print);
        }
    }
    out
}

/// `keyEntry()`: a key as a version names it.
#[tracing::instrument(level = "debug", skip_all, fields(alg = alg))]
pub fn key_entry(jwk: &Json, alg: &str) -> Option<Json> {
    let mut public = public_jwk_of(jwk).ok()?;
    let id = thumbprint(&public)?;
    if !alg.is_empty() {
        public["alg"] = json!(siop::cut(alg, 32));
    }
    Some(json!({ "id": id, "publicKeyJwk": public }))
}

/// `stateOf()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Deactivated,
    /// The person's account is disabled.
    Suspended,
}

impl State {
    fn of(record: &Json, disabled: bool) -> State {
        match (deactivated(record), disabled) {
            (true, _) => State::Deactivated,
            (false, true) => State::Suspended,
            (false, false) => State::Active,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            State::Active => "active",
            State::Deactivated => "deactivated",
            State::Suspended => "suspended",
        }
    }
}

/// The change a key authorized, while it still waits for the new key.
fn live_pending(record: &Json, now_ms: i64) -> Option<&Json> {
    let pending = &record["pending"];
    let until = ms_of(&pending["expiresAt"])?;
    (until > now_ms).then_some(pending)
}

/// `list()`: a person's published DIDs as a page draws them. No private
/// key is in it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn listed(held: &Held, disabled: bool, now_ms: i64) -> Vec<Json> {
    let key = |key: &Json| {
        let jwk = &key["publicKeyJwk"];
        let mut out = json!({ "id": key["id"], "kty": jwk["kty"] });
        for name in ["crv", "alg"] {
            if let Some(value) = jwk.get(name) {
                out[name] = value.clone();
            }
        }
        out
    };
    let version = |one: &Json| {
        json!({
            "versionId": one["versionId"], "created": one["created"],
            "change": one["change"],
            "keys": keys(one).iter().map(key).collect::<Vec<Json>>(),
            "authorizedBy":
                one["authorizedBy"].as_array().cloned().unwrap_or_default(),
        })
    };
    let row = |record: &Json| {
        let did = text(record, "did");
        let subject = held.subjects.iter().find(|one| one.subject == did);
        let pending = live_pending(record, now_ms).map(|one| {
            json!({ "change": one["change"], "expiresAt": one["expiresAt"] })
        });
        let address = format!(
            "{}/users/{}/did.json",
            text(record, "base"),
            text(record, "rid")
        );
        json!({
            "rid": record["rid"], "did": did, "custody": record["custody"],
            "documentUrl": address, "createdAt": record["createdAt"],
            "by": record["by"],
            "state": State::of(record, disabled).as_str(),
            "deactivated": record.get("deactivated"),
            "proof": subject.map_or("", |one| one.proof.as_str()),
            "preferred": subject.is_some_and(|one| one.preferred),
            "currentVersion": current(record)["versionId"],
            "pending": pending,
            "versions":
                versions(record).iter().map(version).collect::<Vec<Json>>(),
        })
    };
    held.records.iter().map(row).collect()
}

/// Which version of a DID was asked for, and the one after it.
struct Chosen<'a> {
    version: &'a Json,
    next: Option<&'a Json>,
}

/// Why a version was not found: the error of DID resolution, and in words.
type NoVersion = (&'static str, String);

/// `versionOf()`.
fn version_of<'a>(
    record: &'a Json,
    asked: &VersionAsked,
) -> Result<Chosen<'a>, NoVersion> {
    fn given(one: &Option<String>) -> Option<&str> {
        one.as_deref().filter(|text| !text.is_empty())
    }
    let all = versions(record);
    let at = match (given(&asked.version_id), given(&asked.version_time)) {
        (Some(_), Some(_)) => {
            let why = "versionId and versionTime name a version two ways; \
                       give one.";
            return Err(("invalidOptions", why.to_string()));
        }
        (Some(id), None) => {
            let number = matches!(id.len(), 1..=6)
                && !id.starts_with('0')
                && id.bytes().all(|b| b.is_ascii_digit());
            let Some(number) = number.then(|| id.parse::<usize>().ok()) else {
                let why = format!(
                    "versionId \"{}\" is not a version number.",
                    siop::cut(id, 32)
                );
                return Err(("invalidOptions", why));
            };
            let at = number.unwrap_or(0).wrapping_sub(1);
            if at >= all.len() {
                let why =
                    format!("this DID has {} version(s), not {id}.", all.len());
                return Err(("notFound", why));
            }
            at
        }
        (None, Some(time)) => {
            let Some(at) = utc(time) else {
                let why = format!(
                    "versionTime \"{}\" is not a UTC dateTime \
                     (YYYY-MM-DDThh:mm:ssZ).",
                    siop::cut(time, 40)
                );
                return Err(("invalidOptions", why));
            };
            let by_then = |one: &Json| {
                ms_of(&one["created"]).is_some_and(|created| created <= at)
            };
            match all.iter().rposition(by_then) {
                Some(at) => at,
                None => {
                    let why = format!("this DID did not exist at {time}.");
                    return Err(("notFound", why));
                }
            }
        }
        (None, None) => all.len().saturating_sub(1),
    };
    Ok(Chosen {
        version: all.get(at).unwrap_or(&Json::Null),
        next: all.get(at + 1),
    })
}

/// `documentOf()`.
fn document_of(did: &str, version: &Json) -> Json {
    let method = |key: &Json| {
        json!({
            "id": format!("{did}#{}", text(key, "id")),
            "type": "JsonWebKey2020", "controller": did,
            "publicKeyJwk": key["publicKeyJwk"],
        })
    };
    let methods: Vec<Json> = keys(version).iter().map(method).collect();
    let ids: Vec<&Json> = methods.iter().map(|one| &one["id"]).collect();
    json!({
        "@context": [DID_V1, JWS_2020_V1], "id": did,
        "verificationMethod": methods,
        "authentication": ids, "assertionMethod": ids,
    })
}

/// A DID this realm published, as it was found: by the index of its id,
/// and in the entry of the person that names.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub did: String,
    /// `None` where the person's entry has it no more, or there is no such
    /// person.
    pub record: Option<Json>,
    pub disabled: bool,
}

/// The answer at a document's address.
#[derive(Debug, Clone, PartialEq)]
pub struct Served {
    pub status: u16,
    pub content_type: &'static str,
    pub code: Option<ErrorCode>,
    pub body: Json,
}

impl Found {
    /// Its record, where the DID stands.
    fn active(&self) -> Option<&Json> {
        let record = self.record.as_ref()?;
        (State::of(record, self.disabled) == State::Active).then_some(record)
    }

    /// `metadataOf()`.
    fn metadata(&self, record: &Json, chosen: &Chosen) -> Json {
        let first = versions(record).first().unwrap_or(&Json::Null);
        let mut out = json!({
            "created": first["created"],
            "updated": chosen.version["created"],
            "versionId": version_id(chosen.version).to_string(),
        });
        let gone = &record["deactivated"]["at"];
        if let Some(next) = chosen.next {
            out["nextVersionId"] = json!(version_id(next).to_string());
            out["nextUpdate"] = next["created"].clone();
        } else if gone.is_string() {
            out["updated"] = gone.clone();
        }
        if self.active().is_none() {
            out["deactivated"] = json!(true);
        }
        out
    }

    /// `resolve()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resolve(&self, asked: &VersionAsked) -> HostedDid {
        let Some(record) = &self.record else {
            return HostedDid::Document {
                document: None,
                metadata: json!({ "deactivated": true }),
            };
        };
        match version_of(record, asked) {
            Err((error, message)) => HostedDid::Error {
                error: error.to_string(),
                message,
            },
            Ok(chosen) => HostedDid::Document {
                metadata: self.metadata(record, &chosen),
                document: self
                    .active()
                    .map(|_| document_of(&self.did, chosen.version)),
            },
        }
    }

    /// `keyOfDidUrl()` of a URL that names this DID. `current_only` for a
    /// sign-in and a holder's proof, which name no version.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn key(
        &self,
        did_url: &str,
        current_only: bool,
    ) -> Result<NamedKey, String> {
        let did = &self.did;
        let rest = did_url.strip_prefix(did.as_str()).unwrap_or("");
        let asked = rest.split_once('#').filter(|(query, fragment)| {
            let version = query.strip_prefix("?versionId=");
            let number = version.is_some_and(|one| {
                matches!(one.len(), 1..=6)
                    && !one.starts_with('0')
                    && one.bytes().all(|b| b.is_ascii_digit())
            });
            !fragment.is_empty() && (query.is_empty() || number)
        });
        let Some((query, fragment)) = asked else {
            return Err(format!(
                "{} does not name a key of {did}: a DID URL is the DID, an \
                 optional ?versionId=<n>, and the key's #fragment.",
                siop::cut(did_url, 160)
            ));
        };
        let version = query.strip_prefix("?versionId=");
        if version.is_some() && current_only {
            return Err(format!(
                "a sign-in names a key of the current version of {did}, \
                 without a versionId."
            ));
        }
        let Some(record) = self.active() else {
            return Err(format!("{did} is deactivated, so it names no key."));
        };
        let asked = VersionAsked {
            version_id: version.map(str::to_string),
            version_time: None,
        };
        let chosen = version_of(record, &asked).map_err(|(_, why)| why)?;
        let number = version_id(chosen.version);
        let named = keys(chosen.version)
            .iter()
            .find(|key| text(key, "id") == fragment);
        let Some(key) = named else {
            return Err(format!(
                "#{} is not a key version {number} of {did} authenticates \
                 with.",
                siop::cut(fragment, 64)
            ));
        };
        Ok(NamedKey {
            jwk: key["publicKeyJwk"].clone(),
            // `versionedKid()`: what a credential bound to it names.
            kid: format!("{did}?versionId={number}#{fragment}"),
            did: did.clone(),
        })
    }

    /// `served()` where the realm publishes a DID at the address.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn served(&self, asked: &VersionAsked) -> Served {
        let Some(record) = self.active() else {
            return Served {
                status: 410,
                content_type: "application/json",
                code: Some(codes::STS_VC_0162),
                body: json!({ "id": self.did, "deactivated": true }),
            };
        };
        match version_of(record, asked) {
            Err((error, why)) => {
                let missing = error == "notFound";
                let error = if missing {
                    "not_found"
                } else {
                    "invalid_request"
                };
                Served {
                    status: if missing { 404 } else { 400 },
                    content_type: "application/json",
                    code: Some(codes::STS_VC_0163),
                    body: json!({ "error": error, "error_description": why }),
                }
            }
            Ok(chosen) => {
                let mut body = document_of(&self.did, chosen.version);
                if let Some(body) = body.as_object_mut() {
                    body.shift_remove("@context");
                }
                Served {
                    status: 200,
                    content_type: "application/did+json",
                    code: None,
                    body,
                }
            }
        }
    }
}

/// `served()` where it publishes none.
#[tracing::instrument(level = "debug")]
pub fn nothing_served() -> Served {
    Served {
        status: 404,
        content_type: "application/json",
        code: Some(codes::STS_VC_0161),
        body: json!({
            "error": "not_found",
            "error_description": "This realm publishes no DID at this \
                                  address.",
        }),
    }
}

/// What the entry is to be after an act, and the record the act was on.
#[derive(Debug, Clone, PartialEq)]
pub struct Done {
    pub held: Held,
    pub record: Json,
}

impl Done {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn did(&self) -> &str {
        text(&self.record, "did")
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn rid(&self) -> &str {
        text(&self.record, "rid")
    }

    /// The number of its current version.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn version(&self) -> u64 {
        version_id(current(&self.record))
    }
}

/// The wallet's answer to a round trip: the subject it signed as, and the
/// key that signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvedKey {
    pub subject: String,
    pub jwk: Json,
    pub thumbprint: String,
    pub alg: String,
}

impl ProvedKey {
    /// `provedKey()`: the key an ID Token that verified was signed with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(token: &VerifiedIdToken) -> ProvedKey {
        ProvedKey {
            subject: token.subject().to_string(),
            jwk: token.jwk().clone(),
            thumbprint: token.key_thumbprint().to_string(),
            alg: token.alg().to_string(),
        }
    }
}

/// Where the key of a new DID, or of a new version, came from.
pub enum NewKey<'a> {
    /// This realm made it. `kept` is the private half as it is kept, for
    /// a DID whose key the realm keeps.
    Made { entry: &'a Json, kept: Option<Json> },
    /// The person's wallet proved it.
    Proved(&'a ProvedKey),
}

/// One person's acts, over their entry as an act of the directory reads it.
pub struct Acts<'a> {
    pub username: &'a str,
    pub held: &'a Held,
    pub rules: &'a Rules,
    /// Whom a subject is enrolled for in the realm.
    pub owners: &'a (dyn Fn(&str) -> String + Send + Sync),
    pub now_ms: i64,
}

/// A person's subjects as the enrolment rules read them.
struct Subjects<'a>(&'a Acts<'a>);

impl SubjectRegister for Subjects<'_> {
    fn owner_of(&self, subject: &str) -> String {
        let own = &self.0.held.subjects;
        if own.iter().any(|one| one.subject == subject) {
            return self.0.username.to_string();
        }
        (self.0.owners)(subject)
    }
    fn list(&self, _: &str) -> Option<Vec<Enrolled>> {
        Some(self.0.held.subjects.clone())
    }
}

impl Acts<'_> {
    /// `createProblem()`. `mints_on_request` is
    /// `mode.mintsPersonDidsOnRequestAddress()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn may_create(&self, base: &Base, mints_on_request: bool) -> Act<()> {
        if !self.rules.publishing {
            return refuse(
                codes::STS_VC_0167,
                "this realm does not publish DIDs for people \
                 (did.personPublishing is off).",
            );
        }
        if base.base.is_empty() {
            return refuse(
                codes::STS_VC_0168,
                "there is no base URL to publish a DID on.",
            );
        }
        if !base.pinned && !mints_on_request {
            return refuse(
                codes::STS_VC_0168,
                "a DID is fixed when it is created, and this realm's public \
                 base URL is not pinned: set global.publicBaseUrl first, so \
                 that no Host header becomes part of a stored identifier.",
            );
        }
        let name = self.username;
        let records = &self.held.records;
        let active = records.iter().filter(|one| !deactivated(one)).count();
        if active as i64 >= self.rules.max_per_person {
            return refuse(
                codes::STS_VC_0169,
                format!(
                    "{name} already holds {active} active published DID(s), \
                     the most this realm allows (did.personMaxPerPerson); \
                     deactivate one first."
                ),
            );
        }
        if records.len() >= MAX_RECORDS {
            return refuse(
                codes::STS_VC_0169,
                format!(
                    "{name} has published {} DIDs here, the most one person \
                     may, counting deactivated ones, whose addresses are \
                     kept.",
                    records.len()
                ),
            );
        }
        if self.held.subjects.len() >= MAX_SUBJECTS {
            return refuse(
                codes::STS_VC_0169,
                format!(
                    "{name} already has {MAX_SUBJECTS} self-issued subjects \
                     enrolled, and a published DID is one; remove one first."
                ),
            );
        }
        Ok(())
    }

    /// `signInThumbprints()`: every key that signs the person in.
    fn sign_in_thumbprints(&self) -> Vec<String> {
        let mut out = Vec::new();
        for one in &self.held.subjects {
            let subject = one.subject.as_str();
            if subject.starts_with("did:jwk:")
                || subject.starts_with("did:key:")
            {
                let found = resolve_verification_method(subject).ok();
                out.extend(found.and_then(|one| thumbprint(&one.jwk)));
            }
            let print = subject.strip_prefix(THUMBPRINT_URI);
            let print = print.unwrap_or(subject);
            if is_thumbprint(print) {
                out.push(print.to_string());
            }
            out.extend(one.pinned_keys.iter().cloned());
        }
        out
    }

    /// `newKeyProblem()`: a published document is no public copy of a key
    /// somebody signs in with.
    fn may_name(&self, proved: &ProvedKey, except: &[String]) -> Act<()> {
        if proved.subject.starts_with("did:web:") {
            return refuse(
                codes::STS_VC_0170,
                format!(
                    "a DID's key is proved with the wallet's own did:jwk, \
                     did:key or JWK thumbprint, not with a did:web ({}).",
                    proved.subject
                ),
            );
        }
        let owner = Subjects(self).owner_of(&siop::normalise(&proved.subject));
        let theirs = !owner.is_empty();
        let own = owner.to_lowercase() == self.username.to_lowercase();
        if theirs && !own {
            return refuse(
                codes::STS_VC_0170,
                "that key is enrolled for another person in this realm; one \
                 key signs in one person.",
            );
        }
        let same = self
            .sign_in_thumbprints()
            .iter()
            .any(|one| !except.contains(one) && *one == proved.thumbprint);
        if theirs || same {
            return refuse(
                codes::STS_VC_0178,
                "that key is already enrolled for you as a sign-in key. A \
                 DID this realm publishes takes a key that is not enrolled \
                 for sign-in, so the document is not a public copy of one.",
            );
        }
        Ok(())
    }

    /// `create()`, after [`Acts::may_create`]: the DID with this id, whose
    /// first version names this key.
    #[tracing::instrument(level = "debug", skip_all, fields(rid = rid))]
    pub fn create(
        &self,
        base: &Base,
        rid: &str,
        key: NewKey,
        transaction: &str,
        location: Option<Json>,
    ) -> Act<Done> {
        let at = instant(self.now_ms);
        let (entry, custody, by, how, kept) = match key {
            NewKey::Made { entry, kept } => {
                let custody = self.rules.custody;
                let kind = if custody == Custody::Realm {
                    "realm-key"
                } else {
                    "downloaded-key"
                };
                let how = json!({ "kind": kind, "actor": self.username,
                                  "at": at });
                (entry.clone(), custody, self.username, how, kept)
            }
            NewKey::Proved(proved) => {
                self.may_name(proved, &[])?;
                let entry = self.entry_of(proved)?;
                let how = json!({
                    "kind": "wallet-proof", "subject": proved.subject,
                    "keyThumbprint": proved.thumbprint,
                    "transaction": transaction, "at": at,
                });
                (entry, Custody::Wallet, SELF_BY, how, None)
            }
        };
        let did = did_of(&base.base, rid);
        let id = text(&entry, "id").to_string();
        let mut record = json!({
            "rid": rid, "did": did, "base": base.base,
            "custody": custody.as_str(), "createdAt": at, "by": by,
            "versions": [{ "versionId": 1, "created": at, "change": "create",
                           "keys": [entry], "authorizedBy": [how] }],
        });
        if let Some(kept) = kept {
            record["privateKeys"] = json!({ id.as_str(): kept });
        }
        let new = NewSubject {
            username: self.username,
            subject: &did,
            label: LABEL,
            by,
            proof: custody.proof(),
            pinned_keys: std::slice::from_ref(&id),
            location,
            key_alg: text(&entry["publicKeyJwk"], "alg"),
        };
        let subjects = siop::enrol(&new, &Subjects(self), &[], self.now_ms)
            .or_else(|e| {
                refuse(
                    codes::STS_VC_0174,
                    format!(
                        "the DID could not be enrolled as a self-issued \
                         subject: {}",
                        e.message
                    ),
                )
            })?;
        let mut records = self.held.records.clone();
        records.push(record.clone());
        Ok(Done {
            held: Held { records, subjects },
            record,
        })
    }

    fn entry_of(&self, proved: &ProvedKey) -> Act<Json> {
        match key_entry(&proved.jwk, &proved.alg) {
            Some(entry) => Ok(entry),
            None => no_key(),
        }
    }

    /// `ownActive()`: a DID of the person's that may still change.
    fn own_active(&self, rid: &str) -> Act<&Json> {
        let mut all = self.held.records.iter();
        let found = all.find(|one| is_rid(rid) && text(one, "rid") == rid);
        let Some(record) = found else {
            return say(codes::STS_VC_0172, "noSuchDid", &[]);
        };
        if deactivated(record) {
            return say(codes::STS_VC_0172, "deactivated", &[]);
        }
        if versions(record).len() >= MAX_VERSIONS {
            let params = [
                ("did", text(record, "did").into()),
                ("versions", (MAX_VERSIONS as i64).into()),
            ];
            return say(codes::STS_VC_0176, "historyFull", &params);
        }
        Ok(record)
    }

    fn with(&self, record: &Json) -> Vec<Json> {
        let rid = text(record, "rid");
        let mut records = self.held.records.clone();
        for one in &mut records {
            if text(one, "rid") == rid {
                *one = record.clone();
            }
        }
        records
    }

    /// `append()`: the next version, with its keys pinned for the subject.
    fn append(
        &self,
        record: &Json,
        change: &str,
        names: Vec<Json>,
        authorized_by: Json,
        by: &str,
        private_keys: Option<Json>,
    ) -> Act<Done> {
        let did = text(record, "did").to_string();
        let mut next = record.clone();
        let version = json!({
            "versionId": versions(record).len() + 1,
            "created": instant(self.now_ms), "change": change,
            "keys": names, "authorizedBy": authorized_by,
        });
        if let Some(all) = next["versions"].as_array_mut() {
            all.push(version);
        }
        if let Some(next) = next.as_object_mut() {
            next.shift_remove("pending");
            if let Some(kept) = private_keys {
                next.insert("privateKeys".to_string(), kept);
            }
        }
        let was = self.held.subjects.iter().find(|one| one.subject == did);
        let custody = Custody::of(text(record, "custody"));
        let pins = prints(current(&next));
        let new = NewSubject {
            username: self.username,
            subject: &did,
            label: LABEL,
            by,
            proof: was.map_or(custody.proof(), |one| one.proof),
            pinned_keys: &pins,
            location: was.and_then(|one| one.location.clone()),
            key_alg: "",
        };
        let subjects = siop::enrol(&new, &Subjects(self), &[], self.now_ms)
            .or_else(|_| say(codes::STS_VC_0174, "versionNotStored", &[]))?;
        Ok(Done {
            held: Held {
                records: self.with(&next),
                subjects,
            },
            record: next,
        })
    }

    /// The algorithm a new key of a DID this realm keeps the key of is
    /// made for: the key's own. Where the realm makes none such, the
    /// setting's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn may_change_realm_key(&self, rid: &str) -> Act<String> {
        let record = self.own_active(rid)?;
        if Custody::of(text(record, "custody")) != Custody::Realm {
            let params = [("did", text(record, "did").into())];
            return say(codes::STS_VC_0173, "walletKeyChange", &params);
        }
        let first = keys(current(record)).first();
        let alg = first.map_or("", |key| text(&key["publicKeyJwk"], "alg"));
        Ok(if alg.is_empty() {
            self.rules.key_algorithm.clone()
        } else {
            alg.to_string()
        })
    }

    /// `changeRealmKey()`: a key this realm made is added to the keys of a
    /// DID it keeps the keys of, or replaces them.
    #[tracing::instrument(level = "debug", skip(self, entry, kept))]
    pub fn change_realm_key(
        &self,
        rid: &str,
        adds: bool,
        entry: &Json,
        kept: Json,
    ) -> Act<Done> {
        self.may_change_realm_key(rid)?;
        let record = self.own_active(rid)?;
        let mut names = Vec::new();
        if adds {
            names.extend(keys(current(record)).iter().cloned());
        }
        names.push(entry.clone());
        let mut private_keys = Map::new();
        for key in &names {
            let id = text(key, "id");
            if let Some(held) = record["privateKeys"].get(id) {
                private_keys.insert(id.to_string(), held.clone());
            }
        }
        private_keys.insert(text(entry, "id").to_string(), kept);
        let how = json!([{ "kind": "person", "actor": self.username,
                           "at": instant(self.now_ms) }]);
        let private_keys = Some(Json::Object(private_keys));
        let change = if adds { "add-key" } else { "rotate-key" };
        self.append(record, change, names, how, self.username, private_keys)
    }

    /// `actProblem()`: why a wallet's act may not be started, asked before
    /// a wallet is asked to prove anything.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn may_act(&self, act: &str) -> Act<WalletAct> {
        let Some(act) = WalletAct::of(act) else {
            return say(codes::STS_VC_0172, "notAnAct", &[]);
        };
        let (WalletAct::Authorize { rid, .. } | WalletAct::NewKey { rid }) =
            &act
        else {
            if !self.rules.publishing {
                return say(codes::STS_VC_0167, "publishingOff", &[]);
            }
            if self.rules.custody != Custody::Wallet {
                return say(codes::STS_VC_0173, "realmGeneratesKey", &[]);
            }
            return Ok(act);
        };
        let record = self.own_active(rid)?;
        let did = text(record, "did");
        let mut all = self.held.subjects.iter();
        let subject = all.find(|one| one.subject == did);
        if subject.map(|one| one.proof) != Some(Proof::Wallet) {
            let kept = Custody::of(text(record, "custody"));
            let key = if kept == Custody::Realm {
                "realmHoldsKey"
            } else {
                "keyNotProved"
            };
            return say(codes::STS_VC_0173, key, &[("did", did.into())]);
        }
        let waits = matches!(act, WalletAct::NewKey { .. });
        if waits && live_pending(record, self.now_ms).is_none() {
            let params =
                [("did", did.into()), ("seconds", PENDING_TTL_S.into())];
            return say(codes::STS_VC_0171, "newKeyUnauthorized", &params);
        }
        Ok(act)
    }

    /// `finishWalletAct()` of a change to a DID: a key its current version
    /// names authorizes the change, and then the new key proves itself.
    #[tracing::instrument(level = "debug", skip(self, proved))]
    pub fn finish_change(
        &self,
        act: &str,
        proved: &ProvedKey,
        transaction: &str,
    ) -> Act<Done> {
        let act = self.may_act(act)?;
        let (adds, rid) = match &act {
            WalletAct::Publish => {
                return say(codes::STS_VC_0172, "notAnAct", &[])
            }
            WalletAct::NewKey { rid } => {
                return self.new_key(rid, proved, transaction)
            }
            WalletAct::Authorize { adds, rid } => (*adds, rid),
        };
        let record = self.own_active(rid)?;
        let did = text(record, "did");
        let now = current(record);
        let named = prints(now).contains(&proved.thumbprint);
        if proved.subject != did || !named {
            let params = [
                ("did", did.into()),
                ("version", version_id(now).to_string().into()),
                ("signer", proved.subject.as_str().into()),
            ];
            return say(codes::STS_VC_0171, "changeSignedBy", &params);
        }
        let mut next = record.clone();
        next["pending"] = json!({
            "change": if adds { "add" } else { "rotate" },
            "authorizedBy": {
                "kind": "current-key-proof", "subject": did,
                "keyThumbprint": proved.thumbprint,
                "versionId": version_id(now), "transaction": transaction,
                "at": instant(self.now_ms),
            },
            "expiresAt": instant(self.now_ms + PENDING_TTL_S * 1000),
        });
        Ok(Done {
            held: Held {
                records: self.with(&next),
                subjects: self.held.subjects.clone(),
            },
            record: next,
        })
    }

    fn new_key(
        &self,
        rid: &str,
        proved: &ProvedKey,
        transaction: &str,
    ) -> Act<Done> {
        let record = self.own_active(rid)?;
        let pending = &record["pending"];
        let named = prints(current(record));
        self.may_name(proved, &named)?;
        if named.contains(&proved.thumbprint) {
            let params = [("did", text(record, "did").into())];
            return say(codes::STS_VC_0170, "keyAlreadyCurrent", &params);
        }
        let adds = pending["change"] == "add";
        let mut names = Vec::new();
        if adds {
            names.extend(keys(current(record)).iter().cloned());
        }
        names.push(self.entry_of(proved)?);
        let how = json!([
            pending["authorizedBy"],
            { "kind": "new-key-proof", "subject": proved.subject,
              "keyThumbprint": proved.thumbprint,
              "transaction": transaction, "at": instant(self.now_ms) },
        ]);
        let change = if adds { "add-key" } else { "rotate-key" };
        self.append(record, change, names, how, SELF_BY, None)
    }

    /// `deactivate()`: the DID, or its id. Its address is kept, and answers
    /// that it is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn deactivate(&self, asked: &str, by: &str, admin: bool) -> Act<Done> {
        let asked = asked.trim_matches(js::is_space);
        let rid = if is_rid(asked) { asked } else { rid_of(asked) };
        let mut all = self.held.records.iter();
        let found = all.find(|one| !rid.is_empty() && text(one, "rid") == rid);
        let Some(record) = found else {
            return refuse(
                codes::STS_VC_0172,
                format!(
                    "there is no published DID {} for \"{}\".",
                    js::stringify(Some(&json!(siop::cut(asked, 200)))),
                    self.username
                ),
            );
        };
        let did = text(record, "did");
        if deactivated(record) {
            let why = format!("{did} is already deactivated.");
            return refuse(codes::STS_VC_0172, why);
        }
        let mut next = record.clone();
        if let Some(next) = next.as_object_mut() {
            next.shift_remove("pending");
            // A deactivated DID signs nothing, so its key is not kept.
            next.shift_remove("privateKeys");
        }
        next["deactivated"] = json!({
            "at": instant(self.now_ms), "by": by,
            "reason": if admin { "admin" } else { "person" },
        });
        let mut subjects = self.held.subjects.clone();
        subjects.retain(|one| one.subject != did);
        Ok(Done {
            held: Held {
                records: self.with(&next),
                subjects,
            },
            record: next,
        })
    }
}

fn no_key<T>() -> Act<T> {
    let why = "the wallet's answer carried no key.";
    refuse(codes::STS_VC_0170, why)
}

/// What a wallet is asked to prove its key for (`did_act`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletAct {
    Publish,
    /// A key of the current version authorizes a change.
    Authorize {
        adds: bool,
        rid: String,
    },
    /// The new key a change was authorized for.
    NewKey {
        rid: String,
    },
}

impl WalletAct {
    #[tracing::instrument(level = "debug")]
    pub fn of(text: &str) -> Option<WalletAct> {
        if text == "publish" {
            return Some(WalletAct::Publish);
        }
        let (kind, rid) = text.split_once('.')?;
        let rid = Some(rid).filter(|rid| is_rid(rid))?.to_string();
        match kind {
            "authorize-add" => Some(WalletAct::Authorize { adds: true, rid }),
            "authorize-rotate" => {
                Some(WalletAct::Authorize { adds: false, rid })
            }
            "key" => Some(WalletAct::NewKey { rid }),
            _ => None,
        }
    }

    /// What the portal is told was done.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn step(&self) -> &'static str {
        match self {
            WalletAct::Publish => "published",
            WalletAct::Authorize { .. } => "authorized",
            WalletAct::NewKey { .. } => "changed",
        }
    }
}
