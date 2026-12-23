// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DELEGATION REGISTER, READ (`common/delegation.js`'s `list()`,
//! `summary()`, `chainList()`, `applicationList()`, `identityList()` and
//! `graph()`).
//!
//! Every process writes its own acts and none adopts another's, so a reader
//! merges them on the way out, by time: this process's from memory, every
//! other's from the store's fan-in. The register is held to
//! `delegation.maxRecords` a process, which bounds everything here.
//!
//! A party is one box however it was named: a client_id, an audience and a
//! listed service principal are their application. [`Names`] looks each
//! spelling up once for a request, not once for each act.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};

use indexmap::IndexMap;
use serde_json::{json, Map, Value as Json};
use sts_oauth::delegation_acts::{table, Act, DelegationActs, HANDLE};
use sts_registers::applications::ApplicationRegistry;
use sts_registers::js::{locale_compare, trim};
use sts_store::persistence::Persistence;

/// `ROLE_IDS`, in the order a request moves through them.
pub const ROLES: [&str; 3] = ["initial", "intermediary", "target"];

/// `MAX_IDENTIFIERS_PER_KIND`, and how many notes a kind keeps.
const MAX_IDENTIFIERS_PER_KIND: usize = 6;
const MAX_NOTES_PER_KIND: usize = 3;

/// `MAX_TOKEN_ROWS`.
const MAX_TOKEN_ROWS: usize = 250;

/// The box this service itself is.
pub const STS: &str = " sts";

// A hot path (each member of a row): no span.
pub(super) fn text<'a>(row: &'a Json, key: &str) -> &'a str {
    row[key].as_str().unwrap_or("")
}

// A hot path (each member of a row): no span.
pub(super) fn number(row: &Json, key: &str) -> i64 {
    row[key].as_i64().unwrap_or(0)
}

fn issued(row: &Json) -> bool {
    row["outcome"] == "issued"
}

/// Adds `value` to a list of texts that holds it once.
// A hot path (each member of a row): no span.
pub(super) fn once(list: &mut Json, value: &str) {
    if let Some(l) = list.as_array_mut() {
        if !l.iter().any(|v| v == value) {
            l.push(json!(value));
        }
    }
}

// A hot path (each member of a row): no span.
pub(super) fn bump(row: &mut Json, key: &str) {
    row[key] = json!(number(row, key) + 1);
}

/// Widens `firstAt` and `lastAt` to take in an act.
// A hot path (each member of a row): no span.
pub(super) fn seen_at(row: &mut Json, at: i64) {
    let first = number(row, "firstAt");
    row["firstAt"] = json!(if first == 0 { at } else { first.min(at) });
    row["lastAt"] = json!(number(row, "lastAt").max(at));
}

/// Counts an act and how it came out.
fn count(row: &mut Json, act: &Json) {
    bump(row, "acts");
    bump(row, if issued(act) { "issued" } else { "refused" });
}

/// The register's acts, merged.
pub struct Acts {
    /// Newest first.
    pub rows: Vec<Json>,
    held_here: usize,
    processes: usize,
}

impl Acts {
    /// `list()` with what `summary()` says of who holds them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(acts: &DelegationActs, persistence: &Persistence) -> Acts {
        let mut rows = acts.acts.to_vec();
        let held_here = rows.len();
        let mut processes = 1;
        if let Some(minted) = persistence.minted() {
            for one in minted.fan_in().remote_rows(HANDLE, None, "") {
                processes += 1;
                if let Json::Array(theirs) = one {
                    rows.extend(theirs);
                }
            }
        }
        if processes > 1 {
            rows.sort_by(|a, b| {
                number(a, "at")
                    .cmp(&number(b, "at"))
                    .then_with(|| text(a, "origin").cmp(text(b, "origin")))
                    .then_with(|| number(a, "seq").cmp(&number(b, "seq")))
            });
        }
        rows.reverse();
        Acts {
            rows,
            held_here,
            processes,
        }
    }

    /// `summary()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn summary(&self, acts: &DelegationActs) -> Json {
        let zeroes = |ids: Vec<&str>| -> Json {
            ids.into_iter()
                .map(|id| (id.to_string(), json!(0)))
                .collect::<Map<String, Json>>()
                .into()
        };
        let named = |name: &str, key: &str| -> Vec<&'static str> {
            table(name)
                .as_array()
                .map(|l| {
                    l.iter()
                        .filter_map(|r| r.get(key).unwrap_or(r).as_str())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut by_type = zeroes(Act::ALL.map(Act::id).to_vec());
        let mut by_mode = zeroes(named("modes", "mode"));
        let mut by_outcome = zeroes(named("outcomes", ""));
        let mut by_protocol = json!({});
        let mut chains = HashSet::new();
        for row in self.rows.iter().rev() {
            bump(&mut by_type, text(row, "type"));
            bump(&mut by_outcome, text(row, "outcome"));
            for (by, key) in
                [(&mut by_mode, "mode"), (&mut by_protocol, "protocol")]
            {
                if !text(row, key).is_empty() {
                    bump(by, text(row, key));
                }
            }
            chains.insert(text(row, "chainKey"));
        }
        let tally = acts.tally.get();
        let seq = |row: Option<&Json>| row.map_or(0, |r| number(r, "seq"));
        json!({
            "held": self.rows.len(), "heldHere": self.held_here,
            "processes": self.processes,
            "recorded": tally.recorded, "dropped": tally.dropped,
            "maxRecords": acts.max_records(), "chains": chains.len(),
            "oldestSeq": seq(self.rows.last()),
            "newestSeq": seq(self.rows.first()),
            "byType": by_type, "byMode": by_mode, "byOutcome": by_outcome,
            "byProtocol": by_protocol,
        })
    }
}

/// `chainList(rows)`: every distinct chain, newest act first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn chain_list(rows: &[Json]) -> Vec<Json> {
    let mut chains: IndexMap<&str, Json> = IndexMap::new();
    for row in rows {
        let chain = chains.entry(text(row, "chainKey")).or_insert_with(|| {
            let mut one = Map::new();
            for key in [
                "chainKey",
                "protocol",
                "type",
                "typeLabel",
                "mode",
                "initial",
                "intermediary",
                "target",
            ] {
                one.insert(key.into(), row[key].clone());
            }
            for key in ["acts", "issued", "refused"] {
                one.insert(key.into(), json!(0));
            }
            one.insert("firstAt".into(), row["at"].clone());
            one.insert("lastAt".into(), row["at"].clone());
            // The latest explanation, whichever kind it was.
            for key in ["authorizedBy", "reason"] {
                one.insert(key.into(), row[key].clone());
            }
            Json::Object(one)
        });
        count(chain, row);
        seen_at(chain, number(row, "at"));
    }
    chains.into_values().collect()
}

/// `actsOfChain(rows, chainKey)`.
#[tracing::instrument(level = "debug", skip(rows))]
pub fn acts_of_chain(rows: &[Json], chain: &str) -> Vec<Json> {
    rows.iter()
        .filter(|r| !chain.is_empty() && r["chainKey"] == chain)
        .cloned()
        .collect()
}

/// What a name is, looked up once for a request.
pub struct Names<'a> {
    apps: &'a ApplicationRegistry,
    identity: &'a (dyn Fn(&str) -> String + Send + Sync),
    /// The realm's Kerberos realm (`krb5.realm`).
    kerberos_realm: String,
    keys: RefCell<HashMap<String, String>>,
    applications: RefCell<HashMap<String, String>>,
    clients: RefCell<HashMap<String, String>>,
}

impl<'a> Names<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        apps: &'a ApplicationRegistry,
        identity: &'a (dyn Fn(&str) -> String + Send + Sync),
        kerberos_realm: String,
    ) -> Names<'a> {
        Names {
            apps,
            identity,
            kerberos_realm,
            keys: RefCell::default(),
            applications: RefCell::default(),
            clients: RefCell::default(),
        }
    }

    // Hot paths, everything below (each party of each act): no span.
    fn cached(
        of: &RefCell<HashMap<String, String>>,
        name: &str,
        find: impl FnOnce() -> String,
    ) -> String {
        if let Some(known) = of.borrow().get(name) {
            return known.clone();
        }
        let found = find();
        of.borrow_mut().insert(name.to_string(), found.clone());
        found
    }

    /// `identityKeyOf(value)`.
    // A hot path; no span.
    pub fn key_of(&self, value: &str) -> String {
        Self::cached(&self.keys, value, || (self.identity)(value))
    }

    fn identifier(row: Option<Json>) -> Option<String> {
        row.map(|r| text(&r, "identifier").to_string())
    }

    // `forClientId()`, except where several entries have the client_id. The
    // token endpoint of development files what it saw under the bare
    // client_id, so one that is registered on an entry of another name is
    // on two, and the newest is the sighting: the registered one is meant.
    fn registered_client(&self, client_id: &str) -> Option<Json> {
        let mut all = self.apps.every_for_client_id(client_id);
        let registered = all
            .iter()
            .position(|one| !text(one, "registeredBy").is_empty())
            .unwrap_or(0);
        (!all.is_empty()).then(|| all.swap_remove(registered))
    }

    /// `applicationNameOf(name)`: the identifier of the application a name
    /// is of, or the name.
    // A hot path; no span.
    pub fn application_of(&self, name: &str) -> String {
        let wanted = trim(name);
        if wanted.is_empty() {
            return String::new();
        }
        Self::cached(&self.applications, wanted, || {
            Self::identifier(
                self.apps
                    .get(wanted)
                    .or_else(|| self.apps.for_audience(wanted))
                    .or_else(|| self.registered_client(wanted)),
            )
            .or_else(|| self.kerberos_listed(wanted))
            .unwrap_or_else(|| wanted.to_string())
        })
    }

    /// `clientApplicationOf(presented)`: the application a presented name
    /// is a client of, or nothing.
    // A hot path; no span.
    pub fn client_of(&self, presented: &str) -> String {
        let value = trim(presented);
        if value.is_empty() {
            return String::new();
        }
        if let Some(rest) = value.strip_prefix("urn:sts:client:") {
            if !rest.is_empty() {
                return self.application_of(rest);
            }
        }
        Self::cached(&self.clients, value, || {
            Self::identifier(self.registered_client(value))
                .or_else(|| self.kerberos_listed(value))
                .unwrap_or_default()
        })
    }

    /// `kerberosApplicationOf(name)`: the ONE application listing a service
    /// principal that has no entry of its own.
    fn kerberos_listed(&self, name: &str) -> Option<String> {
        let (spn, realm) = match name.rsplit_once('@') {
            Some((spn, realm)) => (spn, realm),
            None => (name, self.kerberos_realm.as_str()),
        };
        if !spn.contains('/') {
            return None;
        }
        let full = match realm {
            "" => spn.to_string(),
            _ => format!("{spn}@{realm}"),
        };
        if self.apps.get(&full).is_some() {
            return None;
        }
        let local = !realm.is_empty() && realm == self.kerberos_realm;
        let mut listing: BTreeSet<String> = BTreeSet::new();
        for item in self.apps.listing() {
            let listed = sts_registers::applications::record::values_of(
                item.record.fields.get("krb5ServicePrincipalName"),
            );
            if listed.iter().any(|v| *v == full || (local && v == spn)) {
                listing.insert(item.record.identifier.clone());
            }
        }
        match listing.len() {
            1 => listing.pop_first(),
            _ => None,
        }
    }

    /// `nodeIdOf(party)`: the box a party is drawn as.
    // A hot path; no span.
    pub fn node_of(&self, party: &Json) -> String {
        let (key, presented) = (text(party, "key"), text(party, "presented"));
        if !key.is_empty() {
            let client = self.client_of(presented);
            return match client.is_empty() {
                true => key.to_string(),
                false => self.key_of(&client),
            };
        }
        let application = text(party, "application");
        if !application.is_empty() {
            return self.key_of(&self.application_of(application));
        }
        presented.to_string()
    }

    /// `applicationKeyOf(identifier)`.
    // A hot path; no span.
    pub fn application_key(&self, identifier: &str) -> String {
        match trim(identifier) {
            "" => String::new(),
            raw => self.key_of(raw),
        }
    }
}

/// Which party a list is of: what [`identity_list`] and
/// [`application_list`] differ in.
struct Listing<'a> {
    key: &'a dyn Fn(&Json) -> String,
    /// A first entry's own members.
    entry: &'a dyn Fn(&str, &Json) -> Json,
    spelling: &'a dyn Fn(&Json) -> String,
    /// A member taken from the first party that has one.
    also: (&'a str, &'a str),
}

impl Listing<'_> {
    fn of(&self, rows: &[Json]) -> Vec<Json> {
        let mut by_key: IndexMap<String, (Json, HashSet<&str>)> =
            IndexMap::new();
        for row in rows {
            let keyed: Vec<(&str, String)> = ROLES
                .iter()
                .map(|role| (*role, (self.key)(&row[*role])))
                .filter(|(_, key)| !key.is_empty())
                .collect();
            for (role, key) in &keyed {
                let party = &row[*role];
                let (entry, chains) =
                    by_key.entry(key.clone()).or_insert_with(|| {
                        let mut one = json!({
                            "spellings": [],
                            "roles": { "initial": 0, "intermediary": 0,
                                       "target": 0 },
                            "protocols": [], "acts": 0, "issued": 0,
                            "refused": 0, "credentials": 0, "firstAt": 0,
                            "lastAt": 0,
                        });
                        let own = (self.entry)(key, party);
                        if let (Some(one), Json::Object(own)) =
                            (one.as_object_mut(), own)
                        {
                            one.extend(own);
                        }
                        (one, HashSet::new())
                    });
                let spelling = (self.spelling)(party);
                if !spelling.is_empty() {
                    once(&mut entry["spellings"], &spelling);
                }
                let (to, from) = self.also;
                if text(entry, to).is_empty() {
                    entry[to] = json!(text(party, from));
                }
                bump(&mut entry["roles"], role);
                chains.insert(text(row, "chainKey"));
                if !text(row, "protocol").is_empty() {
                    once(&mut entry["protocols"], text(row, "protocol"));
                }
            }
            // One act, however many of its places this party is in.
            let mut counted: HashSet<&str> = HashSet::new();
            for (_, key) in &keyed {
                if !counted.insert(key) {
                    continue;
                }
                let Some((entry, _)) = by_key.get_mut(key) else {
                    continue;
                };
                count(entry, row);
                if issued(row) {
                    let made = row["produced"].as_array().map_or(0, Vec::len);
                    entry["credentials"] =
                        json!(number(entry, "credentials") + made as i64);
                }
                seen_at(entry, number(row, "at"));
            }
        }
        let mut out: Vec<Json> = by_key
            .into_values()
            .map(|(mut entry, chains)| {
                entry["chains"] = json!(chains.len());
                entry
            })
            .collect();
        out.sort_by(|a, b| {
            number(b, "acts")
                .cmp(&number(a, "acts"))
                .then_with(|| locale_compare(text(a, "key"), text(b, "key")))
        });
        out
    }
}

/// `actsForIdentity(rows, key)`: the acts somebody is in, in any part.
#[tracing::instrument(level = "debug", skip(names, rows))]
pub fn acts_for_identity(
    names: &Names<'_>,
    rows: &[Json],
    key: &str,
) -> Vec<Json> {
    let is_in =
        |act: &Json| ROLES.iter().any(|role| names.node_of(&act[*role]) == key);
    let theirs = rows.iter().filter(|act| !key.is_empty() && is_in(act));
    theirs.cloned().collect()
}

/// `actsForApplication(rows, key)`: the acts an application is in.
#[tracing::instrument(level = "debug", skip(names, rows))]
pub fn acts_for_application(
    names: &Names<'_>,
    rows: &[Json],
    key: &str,
) -> Vec<Json> {
    let is_in = |act: &Json| !application_roles_in(names, act, key).is_empty();
    let its = rows.iter().filter(|act| !key.is_empty() && is_in(act));
    its.cloned().collect()
}

/// `identityList(rows)`: every party an act names, by its box.
#[tracing::instrument(level = "debug", skip_all)]
pub fn identity_list(names: &Names<'_>, rows: &[Json]) -> Vec<Json> {
    let spelt = |p: &Json| match text(p, "presented") {
        "" => text(p, "application").to_string(),
        presented => presented.to_string(),
    };
    Listing {
        key: &|p| names.node_of(p),
        entry: &|key, p| {
            let presented = match spelt(p) {
                s if s.is_empty() => key.to_string(),
                s => s,
            };
            json!({ "key": key, "presented": presented, "application": "" })
        },
        spelling: &spelt,
        also: ("application", "application"),
    }
    .of(rows)
}

/// `applicationList(rows)`: every application an act names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_list(names: &Names<'_>, rows: &[Json]) -> Vec<Json> {
    Listing {
        key: &|p| names.application_key(text(p, "application")),
        entry: &|key, p| {
            json!({ "key": key, "identifier": text(p, "application"),
                    "identityKey": "" })
        },
        spelling: &|p| text(p, "application").to_string(),
        also: ("identityKey", "key"),
    }
    .of(rows)
}

/// `applicationRolesIn(row, key)`.
// A hot path (each act of a page): no span.
pub fn application_roles_in(
    names: &Names<'_>,
    row: &Json,
    key: &str,
) -> Vec<&'static str> {
    ROLES
        .into_iter()
        .filter(|role| {
            !key.is_empty()
                && names.application_key(text(&row[*role], "application"))
                    == key
        })
        .collect()
}

/// `foldCredentials()`: a line's credentials by kind.
#[derive(Default)]
struct Folded(IndexMap<String, Json>);

impl Folded {
    fn add(&mut self, list: &Json) {
        for one in list.as_array().into_iter().flatten() {
            let kind = match text(one, "kind") {
                "" => "(unnamed)",
                kind => kind,
            };
            let held = self.0.entry(kind.to_string()).or_insert_with(|| {
                json!({ "kind": kind, "count": 0, "identifiers": [],
                        "moreIdentifiers": 0, "notes": [] })
            });
            bump(held, "count");
            let has = |held: &Json, key: &str, value: &str| {
                held[key]
                    .as_array()
                    .is_some_and(|l| l.iter().any(|v| v == value))
            };
            let len = |held: &Json, key: &str| {
                held[key].as_array().map_or(0, Vec::len)
            };
            let id = text(one, "identifier");
            if !id.is_empty() && !has(held, "identifiers", id) {
                if len(held, "identifiers") < MAX_IDENTIFIERS_PER_KIND {
                    once(&mut held["identifiers"], id);
                } else {
                    bump(held, "moreIdentifiers");
                }
            }
            let note = text(one, "note");
            if !note.is_empty() && len(held, "notes") < MAX_NOTES_PER_KIND {
                once(&mut held["notes"], note);
            }
        }
    }

    fn list(self) -> Json {
        let mut out: Vec<Json> = self.0.into_values().collect();
        out.sort_by(|a, b| {
            number(b, "count")
                .cmp(&number(a, "count"))
                .then_with(|| locale_compare(text(a, "kind"), text(b, "kind")))
        });
        Json::Array(out)
    }
}

/// A line of the picture while it is drawn together.
struct Edge {
    row: Json,
    consumed: Folded,
    produced: Folded,
}

/// The realm a picture is of, as its own box says it.
pub struct Realm {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub issuer: String,
}

/// The boxes and lines while they are drawn together.
struct Drawing<'a> {
    names: &'a Names<'a>,
    nodes: IndexMap<String, Json>,
    edges: IndexMap<String, Edge>,
}

impl Drawing<'_> {
    fn node(&mut self, id: &str, party: &Json) -> &mut Json {
        let names = self.names;
        let node = self.nodes.entry(id.to_string()).or_insert_with(|| {
            json!({
                "id": id, "kind": "party", "key": "", "presented": "",
                "application": "", "aliases": [], "what": "",
                "roles": { "initial": 0, "intermediary": 0, "target": 0 },
                "protocols": [], "acts": 0, "issued": 0, "refused": 0,
                "firstAt": 0, "lastAt": 0, "selfTarget": false,
            })
        });
        for key in ["key", "presented"] {
            if text(node, key).is_empty() {
                node[key] = json!(text(party, key));
            }
        }
        let mut called = |raw: &str, resolved: String| {
            if raw.is_empty() || resolved.is_empty() {
                return;
            }
            if text(node, "application").is_empty() {
                node["application"] = json!(resolved);
            }
            if node["application"] != raw {
                once(&mut node["aliases"], raw);
            }
        };
        let application = text(party, "application");
        called(application, names.application_of(application));
        let presented = text(party, "presented");
        called(presented, names.client_of(presented));
        if text(node, "what").is_empty() {
            node["what"] = json!(text(party, "what"));
        }
        node
    }

    fn edge(&mut self, id: String, seed: impl FnOnce() -> Json) -> &mut Edge {
        self.edges.entry(id.clone()).or_insert_with(|| {
            let mut row = json!({ "id": id, "acts": 0, "issued": 0,
                                  "refused": 0, "firstAt": 0, "lastAt": 0,
                                  "authorizedBy": "", "reason": "" });
            if let (Some(row), Json::Object(seed)) =
                (row.as_object_mut(), seed())
            {
                row.extend(seed);
            }
            Edge {
                row,
                consumed: Folded::default(),
                produced: Folded::default(),
            }
        })
    }

    /// The boxes of an act and the lines between them; who asked for it.
    fn act(&mut self, row: &Json) -> String {
        let at = number(row, "at");
        let present: Vec<(usize, String)> = ROLES
            .iter()
            .enumerate()
            .map(|(i, role)| (i, self.names.node_of(&row[*role])))
            .filter(|(_, id)| !id.is_empty())
            .collect();
        for (role, id) in &present {
            let role = ROLES[*role];
            let node = self.node(id, &row[role]);
            bump(&mut node["roles"], role);
            count(node, row);
            seen_at(node, at);
            if !text(row, "protocol").is_empty() {
                once(&mut node["protocols"], text(row, "protocol"));
            }
        }
        let subject = self.names.node_of(&row["initial"]);
        let actor = self.names.node_of(&row["intermediary"]);
        for pair in present.windows(2) {
            let ((from, from_id), (to, to_id)) = (&pair[0], &pair[1]);
            if from_id == to_id {
                self.node(to_id, &row[ROLES[*to]])["selfTarget"] = json!(true);
                continue;
            }
            let (from_role, to_role) = (ROLES[*from], ROLES[*to]);
            let id =
                format!("{} | {from_role} > {to_role}", text(row, "chainKey"));
            let edge = self.edge(id, || {
                let mut seed = json!({
                    "from": from_id, "to": to_id,
                    "fromRole": from_role, "toRole": to_role,
                    "relation": if to_role == "target" { "reaches" }
                                else { "acts-for" },
                    "skipped": ROLES[from + 1..*to],
                    "subject": subject, "actor": actor,
                });
                for key in [
                    "chainKey",
                    "protocol",
                    "type",
                    "typeLabel",
                    "mode",
                    "spec",
                    "policed",
                ] {
                    seed[key] = row[key].clone();
                }
                seed
            });
            count(&mut edge.row, row);
            seen_at(&mut edge.row, at);
            for key in ["authorizedBy", "reason"] {
                if text(&edge.row, key).is_empty() {
                    edge.row[key] = json!(text(row, key));
                }
            }
            edge.consumed.add(&row["consumed"]);
            if to_role == "target" || present.len() < 3 {
                edge.produced.add(&row["produced"]);
            }
        }
        if actor.is_empty() {
            subject
        } else {
            actor
        }
    }

    /// The line from this service to who asked it.
    fn asked(&mut self, asker: &str, row: &Json) {
        let edge = self.edge(format!(" sts > {asker}"), || {
            json!({
                "from": STS, "to": asker, "fromRole": "issuer",
                "toRole": "asker", "relation": "issued", "skipped": [],
                "chainKey": "", "protocols": [], "protocol": "", "type": "",
                "typeLabel": "", "mode": "", "spec": "", "policed": false,
                "subject": "", "actor": asker,
            })
        });
        count(&mut edge.row, row);
        seen_at(&mut edge.row, number(row, "at"));
        if !text(row, "protocol").is_empty() {
            once(&mut edge.row["protocols"], text(row, "protocol"));
        }
        edge.produced.add(&row["produced"]);
        if let Some(sts) = self.nodes.get_mut(STS) {
            count(sts, row);
        }
    }

    /// The pairs somebody configured, each said to be used or not.
    fn configured(&mut self, pairs: &[Json]) {
        for pair in pairs {
            let party = |side: &str| json!({ "application": text(pair, side) });
            let from = self.names.node_of(&party("from"));
            let to = self.names.node_of(&party("to"));
            if from.is_empty() || to.is_empty() || from == to {
                continue;
            }
            self.node(&from, &party("from"));
            self.node(&to, &party("to"));
            let mechanism = text(pair, "mechanism");
            let id = format!("configured | {mechanism} | {from} > {to}");
            self.edge(id, || {
                json!({
                    "from": from, "to": to, "fromRole": "intermediary",
                    "toRole": "target", "relation": "may-delegate",
                    "skipped": [], "chainKey": "", "protocol": "",
                    "type": "", "typeLabel": "", "mode": "", "spec": "",
                    "policed": false, "subject": "", "actor": "",
                    "attribute": text(pair, "attribute"),
                    "mechanism": mechanism, "setOn": text(pair, "setOn"),
                    "used": false,
                })
            });
        }
        let ends = |row: &Json| {
            (text(row, "from").to_string(), text(row, "to").to_string())
        };
        let crossed: HashSet<(String, String)> = self
            .edges
            .values()
            .map(|e| &e.row)
            .filter(|r| {
                !["may-delegate", "issued"].contains(&text(r, "relation"))
                    && number(r, "issued") > 0
            })
            .map(ends)
            .collect();
        for edge in self.edges.values_mut() {
            if edge.row["relation"] == "may-delegate" {
                edge.row["used"] = json!(crossed.contains(&ends(&edge.row)));
            }
        }
    }
}

/// The place a box was mostly in, the first of those it was equally in.
fn chief_role(node: &Json) -> &'static str {
    let (mut chief, mut best) = ("", 0);
    for role in ROLES {
        let n = number(&node["roles"], role);
        if n > best {
            (chief, best) = (role, n);
        }
    }
    chief
}

/// `graph(rows, { configured })`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn graph(
    names: &Names<'_>,
    realm: &Realm,
    rows: &[Json],
    configured: &[Json],
) -> Json {
    let mut drawing = Drawing {
        names,
        nodes: IndexMap::new(),
        edges: IndexMap::new(),
    };
    let here = json!({ "id": realm.id, "name": realm.name,
                       "isDefault": realm.is_default });
    drawing.nodes.insert(
        STS.to_string(),
        json!({
            "id": STS, "kind": "sts", "realm": here, "issuer": realm.issuer,
            "roles": { "initial": 0, "intermediary": 0, "target": 0 },
            "acts": 0, "issued": 0, "refused": 0,
        }),
    );
    let mut tokens: Vec<Json> = Vec::new();
    let mut left_off = 0;
    let mut chains: HashSet<&str> = HashSet::new();
    for row in rows {
        chains.insert(text(row, "chainKey"));
        let asker = drawing.act(row);
        if !asker.is_empty() {
            drawing.asked(&asker, row);
        }
        if !issued(row) {
            continue;
        }
        for one in row["produced"].as_array().into_iter().flatten() {
            if tokens.len() >= MAX_TOKEN_ROWS {
                left_off += 1;
                continue;
            }
            let mut token = json!({
                "subject": names.node_of(&row["initial"]),
                "actor": names.node_of(&row["intermediary"]),
                "target": names.node_of(&row["target"]),
            });
            for key in ["kind", "identifier", "note"] {
                token[key] = one[key].clone();
            }
            for key in [
                "seq",
                "at",
                "protocol",
                "type",
                "typeLabel",
                "mode",
                "chainKey",
            ] {
                token[key] = row[key].clone();
            }
            tokens.push(token);
        }
    }
    if !configured.is_empty() {
        drawing.configured(configured);
    }
    let nodes: Vec<Json> = drawing
        .nodes
        .into_values()
        .map(|mut node| {
            if node["kind"] != "sts" {
                node["chiefRole"] = json!(chief_role(&node));
            }
            node
        })
        .collect();
    let edges: Vec<Json> = drawing
        .edges
        .into_values()
        .map(|edge| {
            let mut row = edge.row;
            row["consumed"] = edge.consumed.list();
            row["produced"] = edge.produced.list();
            row
        })
        .collect();
    json!({
        "realm": here, "issuer": realm.issuer, "nodes": nodes,
        "edges": edges, "tokens": tokens, "tokensLeftOff": left_off,
        "maxTokenRows": MAX_TOKEN_ROWS, "acts": rows.len(),
        "chains": chains.len(),
    })
}

/// The latest first, then by key (`byActivity()`).
// A hot path (a comparator): no span.
pub fn by_activity(a: &Json, b: &Json) -> Ordering {
    number(b, "lastAt")
        .cmp(&number(a, "lastAt"))
        .then_with(|| locale_compare(text(a, "key"), text(b, "key")))
}
