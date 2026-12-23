// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CLUSTERS OF REMOTE ENFORCEMENT POINTS (`xacml/xacml_pep_clusters.ts`):
//! one configuration held once in `ou=pepClusters`, which every member pulls
//! as its own but for its name and its addresses.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pdp::js::{self, Object};
use sts_pdp::ports::Asked;
use sts_pdp::store::Refused;

use super::listeners::{self, is_id, MAX_NAMES};
use super::registry::{first, some, PepRow, Registry};
use super::settings::{self, Permits, URL_MAX};
use super::{control, parsed, proxy, resolve, tuning};

/// `MAX_MEMBERS`.
pub const MAX_MEMBERS: usize = 256;
const MEMBER_MEMBERS: [&str; 4] =
    ["pep", "publicBaseUrl", "notifyUrl", "listeners"];
const OVERRIDE_MEMBERS: [&str; 3] = ["address", "port", "names"];

/// `Member`: a point's own part of its cluster's configuration.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Member {
    pub pep: String,
    pub public_base_url: String,
    pub notify_url: String,
    /// The listeners it moves, by id: `{ address, port, names }`.
    pub listeners: Object,
}

impl Member {
    /// As Node answers one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self) -> Json {
        json!({ "pep": self.pep, "publicBaseUrl": self.public_base_url,
                "notifyUrl": self.notify_url, "listeners": self.listeners })
    }

    // As it is stored: what it does not have is left out.
    fn to_store(&self) -> Json {
        let mut out = json!({ "pep": self.pep });
        if !self.public_base_url.is_empty() {
            out["publicBaseUrl"] = json!(self.public_base_url);
        }
        if !self.notify_url.is_empty() {
            out["notifyUrl"] = json!(self.notify_url);
        }
        if !self.listeners.is_empty() {
            out["listeners"] = json!(self.listeners);
        }
        out
    }
}

/// `ClusterRow`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cluster {
    pub name: String,
    pub dn: String,
    pub description: String,
    pub proxy: String,
    pub settings: String,
    pub listeners: String,
    pub members: Vec<Member>,
    pub members_problem: Option<String>,
}

/// The three documents a point pulls.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Documents {
    pub proxy: String,
    pub settings: String,
    pub listeners: String,
}

/// `nameOk()`.
#[tracing::instrument(level = "debug")]
pub fn name_ok(name: &str) -> bool {
    is_id(name)
}

/// `ownerOf()`: how a cluster is named as the owner of a route's policy. No
/// point's name can start with it.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn owner_of(name: &str) -> String {
    format!("@{name}")
}

fn malformed(why: String) -> Refused {
    Refused::new(codes::STS_XACML_0277, why)
}

fn override_of(id: &str, one: &Json, place: &str) -> Result<Object, Refused> {
    let given = one.as_object().filter(|one| {
        is_id(id) && one.keys().all(|k| OVERRIDE_MEMBERS.contains(&k.as_str()))
    });
    let Some(given) = given else {
        return Err(malformed(format!(
            "{place}: listener \"{id}\" is overridden by an object of {}, \
             its key a listener id.",
            OVERRIDE_MEMBERS.join(", ")
        )));
    };
    let mut out = Object::new();
    let stated = |key: &str| given.get(key).filter(|v| **v != json!(""));
    if let Some(address) = stated("address") {
        let text = address.as_str().filter(|text| js::length(text) <= 64);
        let Some(text) = text else {
            return Err(malformed(format!(
                "{place}: listener \"{id}\"'s `address` is an IP address."
            )));
        };
        out.insert("address".into(), json!(text));
    }
    if let Some(port) = stated("port") {
        let number = match port {
            Json::String(text) if text.bytes().all(|b| b.is_ascii_digit()) => {
                text.parse().ok()
            }
            Json::Number(_) => js::integer(Some(port)),
            _ => None,
        };
        let Some(number) = number.filter(|n: &f64| (1.0..=65535.0).contains(n))
        else {
            return Err(malformed(format!(
                "{place}: listener \"{id}\"'s `port` is an integer from 1 \
                 to 65535."
            )));
        };
        out.insert("port".into(), js::json_number(number));
    }
    if let Some(names) = given.get("names") {
        let alone;
        let names = match names {
            Json::Array(list) => list,
            one => {
                alone = vec![one.clone()];
                &alone
            }
        };
        let read: Option<Vec<&str>> = names
            .iter()
            .map(|n| n.as_str().filter(|n| (1..=253).contains(&js::length(n))))
            .collect();
        let Some(read) = read.filter(|all| all.len() <= MAX_NAMES) else {
            return Err(malformed(format!(
                "{place}: listener \"{id}\"'s `names` are at most \
                 {MAX_NAMES} DNS names."
            )));
        };
        if !read.is_empty() {
            let names: Vec<String> =
                read.iter().map(|n| js::trim(n).to_lowercase()).collect();
            out.insert("names".into(), json!(names));
        }
    }
    Ok(out)
}

/// `memberOf()`.
#[tracing::instrument(level = "debug", skip(raw))]
pub fn member_of(raw: &Json, place: &str) -> Result<Member, Refused> {
    let every = MEMBER_MEMBERS.join(", ");
    let Some(node) = raw.as_object() else {
        return Err(malformed(format!("{place} is an object of {every}.")));
    };
    let stray = |key: &&String| !MEMBER_MEMBERS.contains(&key.as_str());
    if let Some(stray) = node.keys().find(stray) {
        return Err(malformed(format!(
            "{place} carries \"{stray}\", which a member does not have. A \
             member has {every}."
        )));
    }
    let pep = node.get("pep").and_then(Json::as_str).unwrap_or("");
    let is_name = (1..=128).contains(&pep.len())
        && pep
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !is_name {
        return Err(malformed(format!(
            "{place}'s `pep` is a remote PEP's name: 1 to 128 letters, \
             digits, dots, dashes or underscores."
        )));
    }
    let place = format!("{place} (\"{pep}\")");
    let url = |key: &str| match node.get(key) {
        None | Some(Json::Null) => Some(String::new()),
        Some(Json::String(text)) => (js::length(text) <= URL_MAX
            && !control(text)
            && !text.chars().any(js::is_space))
        .then(|| text.clone()),
        Some(_) => None,
    };
    let (Some(public_base_url), Some(notify_url)) =
        (url("publicBaseUrl"), url("notifyUrl"))
    else {
        return Err(malformed(format!(
            "{place}: `publicBaseUrl` and `notifyUrl` are URLs of at most \
             2048 characters with no space, or empty."
        )));
    };
    let mut held = Object::new();
    match node.get("listeners") {
        None | Some(Json::Null) => {}
        Some(Json::Object(given)) => {
            for (id, one) in given {
                let moved = override_of(id, one, &place)?;
                if !moved.is_empty() {
                    held.insert(id.clone(), Json::Object(moved));
                }
            }
        }
        Some(_) => {
            return Err(malformed(format!(
                "{place}: `listeners` is an object of listener id → {{ \
                 address, port, names }}."
            )))
        }
    }
    Ok(Member {
        pep: pep.to_string(),
        public_base_url,
        notify_url,
        listeners: held,
    })
}

/// `membersOf()` of what is stored.
#[tracing::instrument(level = "debug", skip_all)]
pub fn members_of(text: &str) -> Result<Vec<Member>, Refused> {
    let list = if text.is_empty() {
        Some(json!([]))
    } else {
        parsed(text)
    };
    let list = list.as_ref().and_then(Json::as_array);
    let Some(list) = list.filter(|list| list.len() <= MAX_MEMBERS) else {
        return Err(malformed(format!(
            "The members are a JSON array of at most {MAX_MEMBERS} members."
        )));
    };
    let mut out: Vec<Member> = Vec::new();
    for (i, one) in list.iter().enumerate() {
        let member = member_of(one, &format!("Member {}", i + 1))?;
        if out.iter().any(|other| other.pep == member.pep) {
            return Err(Refused::new(
                codes::STS_XACML_0271,
                format!(
                    "\"{}\" is listed twice; a PEP is a member once.",
                    member.pep
                ),
            ));
        }
        out.push(member);
    }
    Ok(out)
}

/// `documentsFor()`: the cluster's configuration as one member has it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn documents_for(cluster: &Cluster, member: &Member) -> Documents {
    let read = |text: &str| {
        if text.is_empty() {
            Some(Json::Null)
        } else {
            parsed(text)
        }
    };
    let mut out = Documents {
        proxy: cluster.proxy.clone(),
        settings: cluster.settings.clone(),
        listeners: cluster.listeners.clone(),
    };
    if let Some(Json::Object(mut doc)) = read(&cluster.proxy) {
        if !member.public_base_url.is_empty() {
            doc.insert("publicBaseUrl".into(), json!(member.public_base_url));
        }
        out.proxy = Json::Object(doc).to_string();
    }
    if !member.notify_url.is_empty() {
        let held = match read(&cluster.settings) {
            Some(Json::Null) => Some(Object::new()),
            Some(Json::Object(held)) => Some(held),
            _ => None,
        };
        if let Some(mut held) = held {
            held.insert("notifyUrl".into(), json!(member.notify_url));
            out.settings = Json::Object(held).to_string();
        }
    }
    let list = match read(&cluster.listeners) {
        Some(Json::Array(list)) => Some(list),
        Some(Json::Object(mut doc)) => match doc.remove("listeners") {
            Some(Json::Array(list)) => Some(list),
            _ => None,
        },
        _ => None,
    };
    if let Some(list) = list {
        let list: Vec<Json> =
            list.into_iter().map(|one| moved(one, member)).collect();
        out.listeners = json!(list).to_string();
    }
    out
}

// A listener as the member has it.
fn moved(mut one: Json, member: &Member) -> Json {
    let over = one["id"].as_str().and_then(|id| member.listeners.get(id));
    let Some(over) = over.cloned() else {
        return one;
    };
    for key in ["address", "port"] {
        if let Some(value) = over.get(key) {
            one[key] = value.clone();
        }
    }
    let names = js::strings(over.get("names"));
    if !names.is_empty() {
        let mut held = js::strings(one.get("dnsNames"));
        for name in names {
            if !held.contains(&name) {
                held.push(name);
            }
        }
        one["dnsNames"] = json!(held);
    }
    one
}

/// `resourceProblem()`: a generated policy needs a resource, and a
/// cluster's is never one member's address.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resource_problem(doc: &Json) -> Option<Refused> {
    if doc["publicBaseUrl"].as_str().is_some_and(|b| !b.is_empty()) {
        return None;
    }
    let route = doc["routes"].as_array()?.iter().find(|one| {
        let choice = &one["authorization"];
        let resource = choice.get("resource");
        (choice["kind"] == "simple" || choice["kind"] == "public")
            && resource.is_none_or(|r| *r == json!(""))
    })?;
    Some(Refused::new(
        codes::STS_XACML_0274,
        format!(
            "Route \"{}\" has a generated ({}) policy and names no resource, \
             and the cluster has no publicBaseUrl, its logical base URL, to \
             build the default from: every member decides with the one \
             policy, so the resource is the cluster's, not a member's \
             address. Give the route its resource, or the cluster a \
             publicBaseUrl.",
            js::string(route.get("id")),
            js::text(route["authorization"].get("kind")),
        ),
    ))
}

/// The clusters, over the register.
pub struct Clusters {
    pub(crate) registry: Arc<Registry>,
}

impl Clusters {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(registry: Arc<Registry>) -> Clusters {
        Clusters { registry }
    }

    /// What the realm's mode allows a point.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn permits(&self, realm: &str) -> Permits {
        self.registry.registers.permits(realm)
    }

    /// `all()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn all(&self, realm: &str) -> Asked<Vec<Cluster>> {
        let entries = self.registry.directory.clusters(realm)?;
        Ok(entries
            .into_iter()
            .map(|entry| {
                let text = |name: &str| first(&entry.attributes, name);
                let read = members_of(&text("xacmlPepClusterMembers"));
                if let Err(refused) = &read {
                    tracing::warn!(
                        "{}xacml: the members stored for remote PEP cluster \
                         \"{}\" do not validate ({}); the cluster is read \
                         with none, so no PEP pulls its configuration.",
                        tag(codes::STS_XACML_0280),
                        entry.name,
                        refused.why
                    );
                }
                Cluster {
                    description: text("description"),
                    proxy: text("xacmlPepClusterProxy"),
                    settings: text("xacmlPepClusterSettings"),
                    listeners: text("xacmlPepClusterListeners"),
                    members_problem: read.as_ref().err().map(|r| r.why.clone()),
                    members: read.unwrap_or_default(),
                    name: entry.name,
                    dn: entry.dn,
                }
            })
            .collect())
    }

    /// `read()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn read(&self, realm: &str, name: &str) -> Asked<Option<Cluster>> {
        Ok(self.all(realm)?.into_iter().find(|row| row.name == name))
    }

    /// `clusterOf()`: the cluster a point is a member of.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn cluster_of(&self, realm: &str, pep: &str) -> Asked<Option<Cluster>> {
        let has = |row: &Cluster| row.members.iter().any(|m| m.pep == pep);
        Ok(self.all(realm)?.into_iter().find(has))
    }

    /// `write()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write(&self, realm: &str, row: &Cluster) -> Asked<bool> {
        let members: Vec<Json> =
            row.members.iter().map(Member::to_store).collect();
        let mut out = Object::new();
        out.insert("objectClass".into(), json!(["top", "xacmlPepCluster"]));
        out.insert(
            "xacmlPepClusterMembers".into(),
            json!(json!(members).to_string()),
        );
        for (name, value) in [
            ("description", &row.description),
            ("xacmlPepClusterProxy", &row.proxy),
            ("xacmlPepClusterSettings", &row.settings),
            ("xacmlPepClusterListeners", &row.listeners),
        ] {
            if !value.is_empty() {
                out.insert(name.into(), json!(value));
            }
        }
        self.registry
            .directory
            .write_cluster(realm, &row.name, &out)
    }

    /// `remove()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, realm: &str, name: &str) -> Asked<bool> {
        self.registry.directory.delete_cluster(realm, name)
    }

    // A row with its member's documents, its environment's tuning its own.
    fn over(mut row: PepRow, cluster: &Cluster, member: &Member) -> PepRow {
        let docs = documents_for(cluster, member);
        let environment = tuning::environment_from(&row.listeners);
        row.proxy = docs.proxy;
        row.settings = docs.settings;
        row.listeners =
            tuning::with_environment_text(&docs.listeners, &environment);
        row.cluster = Some(cluster.name.clone());
        row
    }

    /// `effectiveRow()`: the row with the configuration it pulls, its
    /// cluster's where it is a member of one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn effective(&self, realm: &str, row: PepRow) -> Asked<PepRow> {
        let cluster = self.cluster_of(realm, &row.name)?;
        Ok(Self::effective_in(cluster.as_ref(), row))
    }

    /// [`Clusters::effective`] where the clusters are read already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn effective_in(cluster: Option<&Cluster>, row: PepRow) -> PepRow {
        let member = cluster.and_then(|cluster| {
            let member = cluster.members.iter().find(|m| m.pep == row.name)?;
            Some((cluster, member))
        });
        match member {
            Some((cluster, member)) => Self::over(row, cluster, member),
            None => row,
        }
    }

    /// The register the clusters are over.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// `notifiable()`: the enabled points with an address to nudge, and the
    /// address.
    #[tracing::instrument(level = "debug", skip(self, permits))]
    pub fn notifiable(
        &self,
        realm: &str,
        permits: Permits,
    ) -> Asked<Vec<(String, String)>> {
        let clusters = self.all(realm)?;
        let rows = self.registry.all(realm)?;
        let address = |row: PepRow| {
            let own = clusters
                .iter()
                .find(|c| c.members.iter().any(|m| m.pep == row.name));
            let row = Self::effective_in(own, row);
            let url = settings::notify_url_of(
                &row.settings,
                &row.notify_url,
                permits,
            );
            (row.enabled && !url.is_empty()).then_some((row.name, url))
        };
        Ok(rows.into_iter().filter_map(address).collect())
    }

    // `memberProblem()` of one member.
    fn problem_of(
        &self,
        realm: &str,
        cluster: &Cluster,
        member: &Member,
    ) -> Asked<Option<Refused>> {
        let permits = self.permits(realm);
        let owner = owner_of(&cluster.name);
        let held = self.registry.read(realm, &member.pep)?;
        let row = held.unwrap_or_else(|| PepRow {
            name: member.pep.clone(),
            ..PepRow::default()
        });
        let row = Self::over(row, cluster, member);
        match proxy::stored(&row.proxy, &owner, permits) {
            Ok(None) => {}
            Ok(Some(doc)) => {
                let registers = self.registry.registers.as_ref();
                let found = resolve::problem(registers, realm, &doc)?;
                if found.is_some() {
                    return Ok(found);
                }
            }
            Err(refused) => return Ok(Some(refused)),
        }
        if !member.notify_url.is_empty() {
            let set = json!({ "settings":
                              { "notifyUrl": member.notify_url } });
            if let Err(refused) = settings::validate(&set, permits) {
                return Ok(Some(refused));
            }
        }
        if row.listeners.is_empty() {
            return Ok(None);
        }
        let list = Json::String(row.listeners.clone());
        let in_use = some(&row.listeners_in_use);
        Ok(listeners::validate(&list, in_use, true, permits).err())
    }

    /// `memberProblem()`: why a member could not use the configuration;
    /// `only` asks about one of them.
    #[tracing::instrument(level = "debug", skip(self, cluster))]
    pub fn member_problem(
        &self,
        realm: &str,
        cluster: &Cluster,
        only: Option<&str>,
    ) -> Asked<Option<Refused>> {
        for member in &cluster.members {
            if only.is_some_and(|only| member.pep != only) {
                continue;
            }
            if let Some(found) = self.problem_of(realm, cluster, member)? {
                let why = format!("Member \"{}\": {}", member.pep, found.why);
                return Ok(Some(Refused::new(found.code, why)));
            }
        }
        Ok(None)
    }
}
