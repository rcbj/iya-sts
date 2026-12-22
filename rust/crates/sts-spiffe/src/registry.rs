// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SPIFFE REGISTRY'S RULES (`spiffe/spiffe_registry.ts`): registration
//! entries and agents, kept in the embedded directory through
//! [`RegistryStore`]; what a selector is; which entries a workload or an
//! agent is answered with.
//!
//! **Nothing written is read back** (D17): a write answers with the entry as
//! it will stand, and "does another entry still name this identity" is
//! counted without the entry being deleted, so neither depends on whether
//! the operation's own writes are visible to it. Two operations at once on
//! one entry or agent are the unit of work's to refuse when they end: a ban
//! and an attestation of the same agent both write its entry.
//!
//! **A store that cannot be read is an error, never an empty register**:
//! "no such agent" would be an agent no ban applies to.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::raw_sig::Sha256Digester;

use crate::id::SpiffeId;
use crate::js::{self, locale_compare};
use crate::ports::{number, Clock, Mode, Random, Settings};

/// Selector types that say how a caller arrived and not who it is.
const DESCRIPTIVE_SELECTOR_TYPES: [&str; 2] = ["transport", "endpoint"];

/// The entries already said to be inert, once each per process, and how many
/// are remembered; past that one more is not said again and again.
static INERT_ANNOUNCED: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
const INERT_KEPT: usize = 10_000;

/// `type:value`, as SPIRE writes one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Selector {
    pub kind: String,
    pub value: String,
}

impl Selector {
    /// A selector from its two halves.
    // A hot path, a constructor of two fields: no span.
    pub fn new(kind: &str, value: impl Into<String>) -> Selector {
        Selector {
            kind: kind.to_string(),
            value: value.into(),
        }
    }

    /// `parseSelector(text)`: the first colon divides it, and both halves
    /// are required.
    #[tracing::instrument(level = "debug")]
    pub fn parse(text: &str) -> Option<Selector> {
        let (kind, value) = js::trim(text).split_once(':')?;
        if kind.is_empty() || value.is_empty() {
            return None;
        }
        Some(Selector::new(kind, value))
    }

    /// `selectorText(selector)`: '' where either half is empty.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn text(&self) -> String {
        let (kind, value) = (js::trim(&self.kind), js::trim(&self.value));
        if kind.is_empty() || value.is_empty() {
            return String::new();
        }
        format!("{kind}:{value}")
    }
}

fn selectors_json(selectors: &[Selector]) -> Json {
    selectors
        .iter()
        .map(|s| json!({ "type": s.kind, "value": s.value }))
        .collect()
}

fn selector_texts(selectors: &[Selector]) -> Vec<String> {
    selectors
        .iter()
        .map(Selector::text)
        .filter(|text| !text.is_empty())
        .collect()
}

/// `selectorsMatch(entrySelectors, workloadSelectors)`: every selector of
/// the entry is one the workload has. An entry with none matches everybody.
#[tracing::instrument(level = "debug", skip_all)]
pub fn selectors_match(entry: &[Selector], workload: &[Selector]) -> bool {
    let have: HashSet<String> = selector_texts(workload).into_iter().collect();
    selector_texts(entry).iter().all(|want| have.contains(want))
}

/// `identifiesWorkload(selectors)`: whether one says who a workload is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn identifies_workload(selectors: &[Selector]) -> bool {
    selectors.iter().any(|selector| {
        let kind = js::trim(&selector.kind).to_lowercase();
        !kind.is_empty() && !DESCRIPTIVE_SELECTOR_TYPES.contains(&&*kind)
    })
}

/// An entry as the directory holds it, its attribute names in lower case and
/// each value a list of strings.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HeldEntry {
    pub dn: String,
    pub attributes: Map<String, Json>,
    pub created_at: String,
    pub modified_at: String,
}

fn many(attributes: &Map<String, Json>, name: &str) -> Vec<String> {
    match attributes.get(name) {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(list)) => {
            list.iter().map(|one| js::string(Some(one))).collect()
        }
        one => vec![js::string(one)],
    }
}

fn one(attributes: &Map<String, Json>, name: &str) -> String {
    many(attributes, name)
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn flag(attributes: &Map<String, Json>, name: &str) -> bool {
    one(attributes, name).eq_ignore_ascii_case("true")
}

/// `parseInt(text, 10)`, 0 where it is no number.
fn whole(attributes: &Map<String, Json>, name: &str) -> i64 {
    let text = one(attributes, name);
    let text = js::trim(&text);
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let n: f64 = rest[..end].parse().unwrap_or(0.0);
    (sign * n) as i64
}

fn selectors_of(attributes: &Map<String, Json>, name: &str) -> Vec<Selector> {
    many(attributes, name)
        .iter()
        .filter_map(|text| Selector::parse(text))
        .collect()
}

/// A registration entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Registration {
    pub id: String,
    pub dn: String,
    pub spiffe_id: String,
    pub parent_id: String,
    pub selectors: Vec<Selector>,
    pub x509_svid_ttl: i64,
    pub jwt_svid_ttl: i64,
    pub dns_names: Vec<String>,
    pub federates_with: Vec<String>,
    pub hint: String,
    pub admin: bool,
    pub downstream: bool,
    pub store_svid: bool,
    /// Seconds since the epoch; 0 for one that does not expire.
    pub expires_at: i64,
    pub revision_number: i64,
    pub origin: String,
    pub svids_issued: i64,
    pub last_svid_at: String,
    pub created_at: String,
    pub modified_at: String,
    pub expired: bool,
    pub attributes: Map<String, Json>,
}

impl Registration {
    /// `recordFromEntry(entry)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_entry(entry: &HeldEntry, now_ms: i64) -> Registration {
        let a = &entry.attributes;
        let or = |first: String, second: String| {
            if first.is_empty() {
                second
            } else {
                first
            }
        };
        let expires_at = whole(a, "spiffeentryexpiresat");
        Registration {
            id: or(one(a, "spiffeentryid"), one(a, "cn")),
            dn: entry.dn.clone(),
            spiffe_id: one(a, "spiffeid"),
            parent_id: one(a, "spiffeparentid"),
            selectors: selectors_of(a, "spiffeselector"),
            x509_svid_ttl: whole(a, "spiffex509svidttl"),
            jwt_svid_ttl: whole(a, "spiffejwtsvidttl"),
            dns_names: many(a, "spiffednsname"),
            federates_with: many(a, "spiffefederateswith"),
            hint: one(a, "spiffehint"),
            admin: flag(a, "spiffeadmin"),
            downstream: flag(a, "spiffedownstream"),
            store_svid: flag(a, "spiffestoresvid"),
            expires_at,
            revision_number: whole(a, "spifferevisionnumber"),
            origin: or(one(a, "spiffeorigin"), "unstated".into()),
            svids_issued: whole(a, "spiffesvidsissued"),
            last_svid_at: one(a, "spiffelastsvidat"),
            created_at: or(one(a, "spiffecreatedat"), entry.created_at.clone()),
            modified_at: entry.modified_at.clone(),
            expired: expires_at > 0 && expires_at < now_ms.div_euclid(1000),
            attributes: a.clone(),
        }
    }

    /// The record as `/admin-api` answers it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({
            "id": self.id, "dn": self.dn, "spiffeId": self.spiffe_id,
            "parentId": self.parent_id,
            "selectors": selectors_json(&self.selectors),
            "x509SvidTtl": self.x509_svid_ttl,
            "jwtSvidTtl": self.jwt_svid_ttl,
            "dnsNames": self.dns_names, "federatesWith": self.federates_with,
            "hint": self.hint, "admin": self.admin,
            "downstream": self.downstream, "storeSvid": self.store_svid,
            "expiresAt": self.expires_at,
            "revisionNumber": self.revision_number, "origin": self.origin,
            "svidsIssued": self.svids_issued, "lastSvidAt": self.last_svid_at,
            "createdAt": self.created_at, "modifiedAt": self.modified_at,
            "attributes": self.attributes, "expired": self.expired,
        })
    }

    /// `attributesFromRecord(record, existing)`.
    fn to_attributes(
        &self,
        description: Option<String>,
        now: &str,
    ) -> Map<String, Json> {
        let previous = &self.attributes;
        let or = |first: String, second: &str| {
            if first.is_empty() {
                second.to_string()
            } else {
                first
            }
        };
        let origin = or(self.origin.clone(), &one(previous, "spiffeorigin"));
        let description =
            description.unwrap_or_else(|| one(previous, "description"));
        let mut out = Map::new();
        out.insert(
            "objectclass".into(),
            json!(["top", "applicationProcess", "spiffeRegistrationEntry"]),
        );
        let mut put = |name: &str, value: String| {
            out.insert(name.into(), json!([value]));
        };
        put("cn", self.id.clone());
        put("spiffeentryid", self.id.clone());
        put("spiffeid", self.spiffe_id.clone());
        put("spiffeparentid", self.parent_id.clone());
        put("spiffecreatedat", or(one(previous, "spiffecreatedat"), now));
        put("spiffeorigin", or(origin, "unstated"));
        put("spifferevisionnumber", self.revision_number.to_string());
        put("spiffesvidsissued", self.svids_issued.to_string());
        put(
            "description",
            or(description, "A SPIFFE registration entry."),
        );
        let mut lists = |name: &str, values: Vec<String>| {
            if !values.is_empty() {
                out.insert(name.into(), json!(values));
            }
        };
        let trimmed = |values: &[String], lower: bool| -> Vec<String> {
            values
                .iter()
                .map(|v| js::trim(v))
                .filter(|v| !v.is_empty())
                .map(|v| if lower { v.to_lowercase() } else { v.into() })
                .collect()
        };
        lists("spiffeselector", selector_texts(&self.selectors));
        lists("spiffednsname", trimmed(&self.dns_names, false));
        lists("spiffefederateswith", trimmed(&self.federates_with, true));
        for (name, n) in [
            ("spiffex509svidttl", self.x509_svid_ttl),
            ("spiffejwtsvidttl", self.jwt_svid_ttl),
            ("spiffeentryexpiresat", self.expires_at),
        ] {
            if n != 0 {
                lists(name, vec![n.to_string()]);
            }
        }
        for (name, on) in [
            ("spiffeadmin", self.admin),
            ("spiffedownstream", self.downstream),
            ("spiffestoresvid", self.store_svid),
        ] {
            if on {
                lists(name, vec!["TRUE".into()]);
            }
        }
        for (name, text) in [
            ("spiffehint", &self.hint),
            ("spiffelastsvidat", &self.last_svid_at),
        ] {
            if !text.is_empty() {
                lists(name, vec![text.clone()]);
            }
        }
        out
    }
}

/// An attested agent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Agent {
    pub id: String,
    pub dn: String,
    pub attestation_type: String,
    pub selectors: Vec<Selector>,
    pub banned: bool,
    pub can_reattest: bool,
    pub svid_hash: String,
    pub expires_at: i64,
    pub first_seen: String,
    pub last_seen: String,
    pub attestations: i64,
    pub attributes: Map<String, Json>,
}

impl Agent {
    /// `agentFromEntry(entry)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_entry(entry: &HeldEntry) -> Agent {
        let a = &entry.attributes;
        Agent {
            id: one(a, "spiffeagentid"),
            dn: entry.dn.clone(),
            attestation_type: one(a, "spiffeattestationtype"),
            selectors: selectors_of(a, "spiffeagentselector"),
            banned: flag(a, "spiffeagentbanned"),
            can_reattest: flag(a, "spiffeagentcanreattest"),
            svid_hash: one(a, "spiffeagentsvidhash"),
            expires_at: whole(a, "spiffeagentexpiresat"),
            first_seen: one(a, "spiffefirstseen"),
            last_seen: one(a, "spiffelastseen"),
            attestations: whole(a, "spiffeattestations"),
            attributes: a.clone(),
        }
    }

    /// The record as `/admin-api` answers it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({
            "id": self.id, "dn": self.dn,
            "attestationType": self.attestation_type,
            "selectors": selectors_json(&self.selectors),
            "banned": self.banned, "canReattest": self.can_reattest,
            "svidHash": self.svid_hash, "expiresAt": self.expires_at,
            "firstSeen": self.first_seen, "lastSeen": self.last_seen,
            "attestations": self.attestations, "attributes": self.attributes,
        })
    }
}

/// `ou=entries` and `ou=agents` of the realm's directory
/// (`setDirectory()`). `Err` is a store that could not be asked.
pub trait RegistryStore: Send + Sync {
    fn all_entries(&self) -> Result<Vec<HeldEntry>, String>;
    fn read_entry(&self, id: &str) -> Result<Option<HeldEntry>, String>;
    /// Replaces the entry, answering it as it will stand.
    fn write_entry(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String>;
    fn delete_entry(&self, id: &str) -> Result<(), String>;
    fn count_entries(&self) -> Result<usize, String>;
    fn all_agents(&self) -> Result<Vec<HeldEntry>, String>;
    fn read_agent(&self, id: &str) -> Result<Option<HeldEntry>, String>;
    fn write_agent(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<HeldEntry, String>;
    fn delete_agent(&self, id: &str) -> Result<(), String>;
    fn count_agents(&self) -> Result<usize, String>;
}

/// An audit row of the registry; its protocol is SPIFFE.
#[derive(Clone, Debug, PartialEq)]
pub struct AuditNote {
    pub action: &'static str,
    pub actor: String,
    pub channel: &'static str,
    pub target: String,
    pub summary: String,
    pub detail: Json,
}

/// `account_signals.SPIFFE_REGISTRATION_CREDENTIAL_TYPE`, the credential type
/// an [`EntryRemoved`] is sent as.
pub const REGISTRATION_CREDENTIAL_TYPE: &str =
    "urn:iya:sts:credential-type:spiffe-registration";

/// The `credential-change` of a registration entry that was removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryRemoved {
    pub workload: String,
    /// `update` while another entry names the identity, `delete` after.
    pub change_type: &'static str,
    pub friendly_name: String,
    /// `admin` or `system`.
    pub initiating_entity: &'static str,
    pub reason_admin: String,
    pub reason_user: &'static str,
}

/// Who is told what the registry did.
pub trait RegistryObserver: Send + Sync {
    fn audit(&self, note: AuditNote);
    /// `stats.recordCredentialStatus()`: `active` or `revoked`.
    fn credential_status(&self, id: &str, status: &str, reason: &str);
    /// `account_signals.credentialChanged()`, sent and not waited for.
    fn entry_removed(&self, removed: EntryRemoved) -> Result<(), String>;
}

/// Why the registry did not do something. The code is recorded, never sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub errors: Vec<String>,
    pub code: Option<ErrorCode>,
}

impl Refused {
    fn because(error: impl Into<String>) -> Refused {
        Refused {
            errors: vec![error.into()],
            code: None,
        }
    }
}

impl From<String> for Refused {
    fn from(why: String) -> Refused {
        Refused::because(why)
    }
}

/// What an attestation established, for [`Registry::record_attestation`].
#[derive(Clone, Debug, Default)]
pub struct Attestation {
    pub attestation_type: String,
    pub selectors: Vec<Selector>,
    pub can_reattest: bool,
    /// The digest of the agent's SVID; the certificate is not kept.
    pub svid_hash: String,
    pub expires_at: i64,
}

/// What recording one came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Recorded {
    /// The agent is banned: nothing was written and no SVID may be issued.
    Banned(Agent),
    Agent {
        agent: Agent,
        created: bool,
    },
}

const NO_REVOCATION: &str = "Nothing was revoked — SPIFFE has no revocation \
                             — and any SVID already issued verifies until it \
                             expires.";

/// The registry of one realm.
#[derive(Clone, Copy)]
pub struct Registry<'a> {
    pub store: &'a dyn RegistryStore,
    pub observer: &'a dyn RegistryObserver,
    pub settings: &'a dyn Settings,
    pub mode: &'a dyn Mode,
    pub clock: &'a dyn Clock,
    pub random: &'a dyn Random,
}

impl Registry<'_> {
    fn now(&self) -> String {
        generalized_time(self.clock.now_ms())
    }

    /// `newEntryId()`: 32 hexadecimal characters.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new_entry_id(&self) -> Result<String, String> {
        Ok(sts_pki::der::hex(&self.random.bytes(16)?))
    }

    /// `checkRecord(record, trustDomain)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check(
        &self,
        record: &Registration,
        trust_domain: &str,
    ) -> Result<(), Refused> {
        let mut errors = Vec::new();
        match SpiffeId::parse(&record.spiffe_id) {
            Err(why) => errors.push(format!("spiffeId: {why}")),
            Ok(id) if id.trust_domain != trust_domain => errors.push(format!(
                "spiffeId: {} is in the trust domain {}, and this service is \
                 the issuing authority for {trust_domain} only. It cannot \
                 sign an SVID naming somebody else's trust domain — that is \
                 what federation is for, and a federated bundle is somebody \
                 ELSE's authority, published here.",
                id.id, id.trust_domain
            )),
            Ok(id) if id.is_reserved() => errors.push(format!(
                "spiffeId: {} is under the reserved /spire path, which \
                 belongs to this server and the agents it attests. An entry \
                 there would be an identifier issued for two unrelated \
                 reasons.",
                id.id
            )),
            Ok(_) => {}
        }
        if record.parent_id.is_empty() {
            let server = SpiffeId::server(trust_domain)?;
            errors.push(format!(
                "parentId: an entry hangs beneath a parent — this server ({}) \
                 or an agent under it. SPIRE requires one and so does this.",
                server.id
            ));
        } else {
            match SpiffeId::parse(&record.parent_id) {
                Err(why) => errors.push(format!("parentId: {why}")),
                Ok(id) if id.trust_domain != trust_domain => {
                    errors.push(format!(
                        "parentId: a parent is an agent or a server in this \
                         trust domain; {} is in {}.",
                        id.id, id.trust_domain
                    ));
                }
                Ok(_) => {}
            }
        }
        for (i, selector) in record.selectors.iter().enumerate() {
            if selector.text().is_empty() {
                errors.push(format!(
                    "selector {}: a selector is written type:value, and both \
                     halves are required.",
                    i + 1
                ));
            }
        }
        let mut code = None;
        if !self.mode.registers_unidentifying_entries()
            && !identifies_workload(&record.selectors)
        {
            code = Some(codes::STS_SPIFFE_0122);
            errors.push(format!(
                "selectors: {}. This realm is in product mode, where an \
                 entry must select something that identifies its workload: an \
                 attested selector (unix:, docker:, k8s:) for the Unix \
                 socket, or peer:<address> for TCP where \
                 spiffe.workloadTcpSourceAuthenticated declares the network \
                 authenticates source addresses.",
                if record.selectors.is_empty() {
                    "an entry with no selectors is issued to every caller"
                } else {
                    "transport: and endpoint: say only how a caller arrived, \
                     so an entry selecting nothing else is issued to EVERY \
                     caller of that transport"
                }
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Refused { errors, code })
        }
    }

    /// `answersWorkloads(entry)`: whether an entry may answer a Workload API
    /// caller in this realm's mode. Said once per entry per process.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answers_workloads(&self, entry: &Registration) -> bool {
        if self.mode.registers_unidentifying_entries()
            || identifies_workload(&entry.selectors)
        {
            return true;
        }
        let mut said = INERT_ANNOUNCED
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let new = said.len() < INERT_KEPT && said.insert(entry.id.clone());
        drop(said);
        if new {
            tracing::warn!(
                "{}spiffe: the registration entry {} ({}) selects nothing \
                 that identifies a workload, and this realm is in product \
                 mode, so it answers no Workload API caller. Give it an \
                 identifying selector or delete it. Said once per entry per \
                 process.",
                tag(codes::STS_SPIFFE_0123),
                entry.id,
                entry.spiffe_id
            );
        }
        false
    }

    /// `allEntries()`, by SPIFFE ID and then by id.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn all_entries(&self) -> Result<Vec<Registration>, String> {
        let now = self.clock.now_ms();
        let mut rows: Vec<Registration> = self
            .store
            .all_entries()?
            .iter()
            .map(|entry| Registration::from_entry(entry, now))
            .collect();
        rows.sort_by(|a, b| {
            locale_compare(&a.spiffe_id, &b.spiffe_id)
                .then_with(|| locale_compare(&a.id, &b.id))
        });
        Ok(rows)
    }

    /// `entryById(id)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn entry(&self, id: &str) -> Result<Option<Registration>, String> {
        let key = js::trim(id);
        if key.is_empty() {
            return Ok(None);
        }
        let now = self.clock.now_ms();
        let held = self.store.read_entry(key)?;
        Ok(held.map(|entry| Registration::from_entry(&entry, now)))
    }

    /// `entriesForSpiffeId(id)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn entries_for_spiffe_id(
        &self,
        id: &str,
    ) -> Result<Vec<Registration>, String> {
        let wanted = js::trim(id);
        let mut rows = self.all_entries()?;
        rows.retain(|entry| entry.spiffe_id == wanted);
        Ok(rows)
    }

    /// `entriesForWorkload(selectors, parentId)`: the live entries whose
    /// every selector the workload has, beneath one parent when it is given.
    #[tracing::instrument(level = "debug", skip(self, selectors))]
    pub fn entries_for_workload(
        &self,
        selectors: &[Selector],
        parent_id: &str,
    ) -> Result<Vec<Registration>, String> {
        let parent = js::trim(parent_id);
        let mut rows = self.all_entries()?;
        rows.retain(|entry| {
            !entry.expired
                && (parent.is_empty() || entry.parent_id == parent)
                && selectors_match(&entry.selectors, selectors)
        });
        Ok(rows)
    }

    /// `entriesAuthorizedFor(agentId, trustDomain)`: the live entries an
    /// agent may be told of and be issued SVIDs for — those beneath it, those
    /// beneath an alias of it (an entry on this server whose selectors the
    /// agent's attestation established), and everything beneath those.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn entries_authorized_for(
        &self,
        agent_id: &str,
        trust_domain: &str,
    ) -> Result<Vec<Registration>, String> {
        let agent = js::trim(agent_id);
        if agent.is_empty() {
            return Ok(Vec::new());
        }
        let mut live = self.all_entries()?;
        live.retain(|entry| !entry.expired);
        let server = SpiffeId::server(trust_domain)?.id;
        let mine = self.agent(agent)?.map(|a| a.selectors).unwrap_or_default();
        let mut reached: HashSet<String> = HashSet::from([agent.to_string()]);
        let mut chosen = vec![false; live.len()];
        let mut order = Vec::new();
        for (i, entry) in live.iter().enumerate() {
            // Neither side empty: an entry that selects nothing is not an
            // alias of every agent.
            if entry.parent_id == server
                && !entry.selectors.is_empty()
                && !mine.is_empty()
                && selectors_match(&entry.selectors, &mine)
            {
                chosen[i] = true;
                order.push(i);
                reached.insert(entry.spiffe_id.clone());
            }
        }
        loop {
            let before = order.len();
            for (i, entry) in live.iter().enumerate() {
                if !chosen[i] && reached.contains(&entry.parent_id) {
                    chosen[i] = true;
                    order.push(i);
                    reached.insert(entry.spiffe_id.clone());
                }
            }
            if order.len() == before {
                break;
            }
        }
        Ok(order.into_iter().map(|i| live[i].clone()).collect())
    }

    /// `createEntry(record, origin, trustDomain, actor)`. An id given is
    /// used; one already here is refused.
    #[tracing::instrument(level = "debug", skip(self, record))]
    pub fn create_entry(
        &self,
        record: &Registration,
        origin: &str,
        trust_domain: &str,
        actor: &str,
    ) -> Result<Registration, Refused> {
        self.check(record, trust_domain)?;
        let most = number(self.settings, "spiffe.maxEntries");
        if self.store.count_entries()? as i64 >= most {
            return Err(Refused::because(format!(
                "This registry holds its maximum of {most} entry/entries \
                 (spiffe.maxEntries)."
            )));
        }
        let id = match js::trim(&record.id) {
            "" => self.new_entry_id()?,
            given => given.to_string(),
        };
        if self.entry(&id)?.is_some() {
            return Err(Refused::because(format!(
                "A registration entry with the id {id} is already here."
            )));
        }
        let full = Registration {
            id: id.clone(),
            origin: origin.to_string(),
            revision_number: 1,
            svids_issued: 0,
            attributes: Map::new(),
            ..record.clone()
        };
        let now = self.now();
        let attributes =
            full.to_attributes(Some(format!("Created by {origin}.")), &now);
        let written = self.write(&id, attributes)?;
        self.audit_entry(
            "spiffe.entry.create",
            &full,
            actor,
            format!(
                "A SPIFFE registration entry for {} was created",
                full.spiffe_id
            ),
        );
        self.observer.credential_status(
            &full.spiffe_id,
            "active",
            &format!(
                "a SPIFFE registration entry naming this identity ({id}) \
                 exists, so an SVID can be issued for it"
            ),
        );
        Ok(written)
    }

    fn write(
        &self,
        id: &str,
        attributes: Map<String, Json>,
    ) -> Result<Registration, Refused> {
        let held = self.store.write_entry(id, attributes).map_err(|why| {
            tracing::warn!("spiffe: the entry {id} was not stored: {why}");
            Refused::because(
                "The directory would not hold it; see the service log.",
            )
        })?;
        Ok(Registration::from_entry(&held, self.clock.now_ms()))
    }

    /// `updateEntry(id, changes, trustDomain, actor)`: `change` edits a copy
    /// of the entry, and its id, its origin and what this service counts are
    /// put back whatever it did.
    #[tracing::instrument(level = "debug", skip(self, change))]
    pub fn update_entry(
        &self,
        id: &str,
        change: &dyn Fn(&mut Registration),
        trust_domain: &str,
        actor: &str,
    ) -> Result<Registration, Refused> {
        let existing = self.required(id)?;
        let mut merged = existing.clone();
        change(&mut merged);
        merged.id = existing.id;
        merged.origin = existing.origin;
        merged.svids_issued = existing.svids_issued;
        merged.last_svid_at = existing.last_svid_at;
        merged.revision_number = existing.revision_number + 1;
        merged.attributes = existing.attributes;
        self.check(&merged, trust_domain)?;
        let attributes = merged.to_attributes(None, &self.now());
        let written = self.write(id, attributes)?;
        self.audit_entry(
            "spiffe.entry.update",
            &merged,
            actor,
            format!(
                "The SPIFFE registration entry for {} was updated",
                merged.spiffe_id
            ),
        );
        Ok(written)
    }

    fn required(&self, id: &str) -> Result<Registration, Refused> {
        self.entry(id)?.ok_or_else(|| {
            Refused::because(format!("No registration entry has the id {id}."))
        })
    }

    /// `deleteEntry(id, actor)`. No SVID is revoked, since SPIFFE has no
    /// revocation; none is issued for the identity again once no entry names
    /// it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete_entry(&self, id: &str, actor: &str) -> Result<(), Refused> {
        let existing = self.required(id)?;
        let others = self.others_naming(&existing)?;
        self.store.delete_entry(id)?;
        self.audit_entry(
            "spiffe.entry.delete",
            &existing,
            actor,
            format!(
                "The SPIFFE registration entry for {} was deleted",
                existing.spiffe_id
            ),
        );
        self.removed(&existing, others, actor, "");
        Ok(())
    }

    /// `noteEntryRemovedOutside(entry, actor)`: an entry deleted over LDAP.
    #[tracing::instrument(level = "debug", skip(self, entry))]
    pub fn note_entry_removed_outside(
        &self,
        entry: &HeldEntry,
        actor: &str,
    ) -> Result<(), String> {
        let existing = Registration::from_entry(entry, self.clock.now_ms());
        if existing.spiffe_id.is_empty() {
            return Ok(());
        }
        let others = self.others_naming(&existing)?;
        self.removed(&existing, others, actor, " over LDAP");
        Ok(())
    }

    /// How many other entries name the identity, whether or not the entry
    /// itself is still to be seen.
    fn others_naming(&self, entry: &Registration) -> Result<usize, String> {
        let named = self.entries_for_spiffe_id(&entry.spiffe_id)?;
        Ok(named.iter().filter(|e| e.id != entry.id).count())
    }

    fn removed(
        &self,
        entry: &Registration,
        remaining: usize,
        actor: &str,
        how: &str,
    ) {
        let (id, named) = (&entry.id, &entry.spiffe_id);
        if remaining == 0 {
            self.observer.credential_status(
                named,
                "revoked",
                &format!(
                    "the last SPIFFE registration entry naming this identity \
                     ({id}) was deleted{how}, so no further SVID can be \
                     issued for it here. {NO_REVOCATION}"
                ),
            );
        }
        let rest = if remaining == 0 {
            ", the last naming it, so no SVID can be issued for it here."
                .to_string()
        } else {
            format!("; {remaining} other entry/entries still name it.")
        };
        let told = self.observer.entry_removed(EntryRemoved {
            workload: named.clone(),
            change_type: if remaining == 0 { "delete" } else { "update" },
            friendly_name: format!("SPIFFE registration entry {id}"),
            initiating_entity: if actor.is_empty() {
                "system"
            } else {
                "admin"
            },
            reason_admin: format!(
                "The SPIFFE registration entry {id} for {named} was \
                 deleted{rest}"
            ),
            reason_user: "A registration that lets this workload be issued \
                          an SVID was removed.",
        });
        if let Err(why) = told {
            tracing::warn!(
                "{}spiffe: the credential-change for the removed registration \
                 entry {id} could not be started: {why}",
                tag(codes::STS_SSF_0140)
            );
        }
    }

    /// `noteSvidIssued(id)`: one more SVID for an entry that is still here.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_svid_issued(&self, id: &str) -> Result<(), String> {
        let Some(mut entry) = self.entry(id)? else {
            return Ok(());
        };
        let now = self.now();
        entry.svids_issued += 1;
        entry.last_svid_at.clone_from(&now);
        self.store
            .write_entry(id, entry.to_attributes(None, &now))?;
        Ok(())
    }

    /// `allAgents()`, by id.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn all_agents(&self) -> Result<Vec<Agent>, String> {
        let mut rows: Vec<Agent> = self
            .store
            .all_agents()?
            .iter()
            .map(Agent::from_entry)
            .collect();
        rows.sort_by(|a, b| locale_compare(&a.id, &b.id));
        Ok(rows)
    }

    /// `agentById(id)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn agent(&self, id: &str) -> Result<Option<Agent>, String> {
        let key = js::trim(id);
        if key.is_empty() {
            return Ok(None);
        }
        Ok(self.store.read_agent(key)?.as_ref().map(Agent::from_entry))
    }

    /// `recordAttestation(id, detail)`: the agent an attestation made or
    /// renewed. A banned agent is answered as banned and nothing is written.
    /// A full register drops the agent seen longest ago.
    #[tracing::instrument(level = "debug", skip(self, info))]
    pub fn record_attestation(
        &self,
        id: &str,
        info: &Attestation,
    ) -> Result<Recorded, String> {
        let existing = self.agent(id)?;
        if let Some(agent) = existing.as_ref().filter(|a| a.banned) {
            return Ok(Recorded::Banned(agent.clone()));
        }
        let most = number(self.settings, "spiffe.maxAgents");
        if existing.is_none() && self.store.count_agents()? as i64 >= most {
            let mut agents = self.all_agents()?;
            agents.sort_by(|a, b| locale_compare(&a.last_seen, &b.last_seen));
            if let Some(oldest) = agents.first() {
                tracing::warn!(
                    "spiffe: ou=agents holds its maximum of {most} \
                     (spiffe.maxAgents); dropping the least recently seen \
                     agent {} to make room for {id}.",
                    oldest.id
                );
                self.store.delete_agent(&oldest.id)?;
            }
        }
        let now = self.now();
        let or = |text: &str, other: &str| {
            if text.is_empty() { other } else { text }.to_string()
        };
        let first_seen = existing
            .as_ref()
            .map_or("", |agent| agent.first_seen.as_str());
        let times = existing.as_ref().map_or(0, |agent| agent.attestations);
        let selectors = selector_texts(&info.selectors);
        let said_type = or(&info.attestation_type, "unknown");
        let mut attributes = Map::new();
        attributes.insert(
            "objectclass".into(),
            json!(["top", "applicationProcess", "spiffeAgent"]),
        );
        let truth = |on: bool| if on { "TRUE" } else { "FALSE" };
        for (name, value) in [
            ("cn", agent_cn_for(id)?),
            ("spiffeagentid", id.to_string()),
            ("spiffeattestationtype", said_type.clone()),
            ("spiffefirstseen", or(first_seen, &now)),
            ("spiffelastseen", now.clone()),
            ("spiffeattestations", (times + 1).to_string()),
            ("spiffeagentbanned", "FALSE".to_string()),
            (
                "spiffeagentcanreattest",
                truth(info.can_reattest).to_string(),
            ),
            (
                "description",
                format!(
                    "A SPIFFE agent, attested with {}.",
                    or(&info.attestation_type, "an unstated attestor")
                ),
            ),
        ] {
            attributes.insert(name.into(), json!([value]));
        }
        if !selectors.is_empty() {
            attributes.insert("spiffeagentselector".into(), json!(selectors));
        }
        if !info.svid_hash.is_empty() {
            attributes
                .insert("spiffeagentsvidhash".into(), json!([info.svid_hash]));
        }
        if info.expires_at != 0 {
            attributes.insert(
                "spiffeagentexpiresat".into(),
                json!([info.expires_at.to_string()]),
            );
        }
        let held = self.store.write_agent(id, attributes)?;
        let created = existing.is_none();
        self.observer.audit(AuditNote {
            action: if created {
                "spiffe.agent.create"
            } else {
                "spiffe.agent.attest"
            },
            actor: String::new(),
            channel: "grpc",
            target: id.to_string(),
            summary: format!(
                "The SPIFFE agent {id}{}",
                if created {
                    " attested for the first time"
                } else {
                    " attested again"
                }
            ),
            detail: json!({ "attestationType": said_type,
                            "selectors": selectors.len() }),
        });
        self.observer.credential_status(
            id,
            "active",
            "this agent attested successfully, so it may be issued an SVID",
        );
        Ok(Recorded::Agent {
            agent: Agent::from_entry(&held),
            created,
        })
    }

    fn required_agent(&self, id: &str) -> Result<Agent, Refused> {
        self.agent(id)?.ok_or_else(|| {
            Refused::because(format!("No agent has the id {id}."))
        })
    }

    fn audit_agent(
        &self,
        action: &'static str,
        id: &str,
        actor: &str,
        what: &str,
    ) {
        self.observer.audit(AuditNote {
            action,
            actor: actor.to_string(),
            channel: "internal",
            target: id.to_string(),
            summary: format!("The SPIFFE agent {id} was {what}"),
            detail: json!({}),
        });
    }

    /// `setAgentBanned(id, banned, actor)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn set_agent_banned(
        &self,
        id: &str,
        banned: bool,
        actor: &str,
    ) -> Result<Agent, Refused> {
        let mut attributes = self.required_agent(id)?.attributes;
        attributes.insert(
            "spiffeagentbanned".into(),
            json!([if banned { "TRUE" } else { "FALSE" }]),
        );
        let held = self.store.write_agent(id, attributes)?;
        let (action, what, status) = if banned {
            ("spiffe.agent.ban", "banned", "revoked")
        } else {
            ("spiffe.agent.unban", "unbanned", "active")
        };
        self.audit_agent(action, id, actor, what);
        let reason = if banned {
            format!(
                "this agent is banned on this server, so AttestAgent and \
                 RenewAgent refuse it and no further SVID can be issued for \
                 it. {NO_REVOCATION}"
            )
        } else {
            "this agent was unbanned, so it may attest and renew again".into()
        };
        self.observer.credential_status(id, status, &reason);
        Ok(Agent::from_entry(&held))
    }

    /// `deleteAgent(id, actor)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete_agent(&self, id: &str, actor: &str) -> Result<(), Refused> {
        self.required_agent(id)?;
        self.store.delete_agent(id)?;
        self.audit_agent("spiffe.agent.delete", id, actor, "deleted");
        self.observer.credential_status(
            id,
            "revoked",
            &format!(
                "this agent was deleted from the server, so RenewAgent \
                 refuses it and it must call AttestAgent again before it can \
                 be issued another SVID. {NO_REVOCATION}"
            ),
        );
        Ok(())
    }

    fn audit_entry(
        &self,
        action: &'static str,
        entry: &Registration,
        actor: &str,
        summary: String,
    ) {
        let named = [&entry.spiffe_id, &entry.id];
        self.observer.audit(AuditNote {
            action,
            actor: actor.to_string(),
            channel: "internal",
            target: named
                .into_iter()
                .find(|n| !n.is_empty())
                .cloned()
                .unwrap_or_default(),
            summary,
            detail: json!({ "entryId": entry.id, "parentId": entry.parent_id,
                            "selectors": entry.selectors.len() }),
        });
    }

    /// `seed(trustDomain)`: development's three sample entries, where the
    /// registry holds none. Answers how many were made.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn seed(&self, trust_domain: &str) -> Result<usize, String> {
        if !self.mode.seeds_demo_data() {
            tracing::info!(
                "spiffe: no sample registration entries were seeded — this \
                 realm is in product mode (global.mode), where the registry \
                 holds only what was created through /admin/spiffe, \
                 /admin-api/spiffe or the SPIRE Server API."
            );
            return Ok(0);
        }
        if self.store.count_entries()? > 0 {
            return Ok(0);
        }
        let parent = SpiffeId::server(trust_domain)?.id;
        let row = |path: &str, selectors: &[(&str, &str)], hint: &str| {
            Ok::<_, String>(Registration {
                spiffe_id: SpiffeId::make(trust_domain, path)?.id,
                parent_id: parent.clone(),
                selectors: selectors
                    .iter()
                    .map(|(kind, value)| Selector::new(kind, *value))
                    .collect(),
                hint: hint.to_string(),
                ..Registration::default()
            })
        };
        let mut web = row(
            "/ns/default/sa/web",
            &[("k8s", "ns:default"), ("k8s", "sa:web")],
            "external",
        )?;
        web.dns_names = vec![
            "web.default.svc".into(),
            "web.default.svc.cluster.local".into(),
        ];
        let rows = [
            row("/workload", &[("unix", "uid:1000")], "")?,
            web,
            row(
                "/ns/default/sa/db",
                &[("k8s", "ns:default"), ("k8s", "sa:db")],
                "internal",
            )?,
        ];
        let mut made = 0;
        for one in &rows {
            match self.create_entry(one, "seed", trust_domain, "") {
                Ok(_) => made += 1,
                Err(refused) => tracing::warn!(
                    "spiffe: a seed entry could not be created: {}",
                    refused.errors.join("; ")
                ),
            }
        }
        tracing::info!(
            "spiffe: {made} registration entry/entries were seeded. They are \
             ordinary entries — delete them and they stay deleted until a \
             restart."
        );
        Ok(made)
    }
}

/// `generalizedTime(when)`: `YYYYMMDDHHMMSSZ`.
#[tracing::instrument(level = "debug")]
pub fn generalized_time(ms: i64) -> String {
    let iso = sts_pki::foreign::iso_ms(ms);
    let seconds = iso.split('.').next().unwrap_or("");
    let mut out: String =
        seconds.chars().filter(char::is_ascii_digit).collect();
    out.push('Z');
    out
}

/// `agentCnFor(id)`: the agent entry's name, a shortened digest of its id.
#[tracing::instrument(level = "debug")]
pub fn agent_cn_for(id: &str) -> Result<String, String> {
    Ok(format!("agent-{}", &sha256_hex(id)?[..12]))
}

/// `crypto.digest('sha256', text, 'hex')`.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn sha256_hex(text: &str) -> Result<String, String> {
    let mut digest = Sha256Digester::new().map_err(|e| e.to_string())?;
    digest.update(text.as_bytes()).map_err(|e| e.to_string())?;
    digest.hex().map_err(|e| e.to_string())
}
