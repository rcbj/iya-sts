// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO HOLDS WHICH KIND OF PASSKEY (`common/passkey_report.ts`, #942): what
//! a person's keys count for, the sums of those counts, the tables a page
//! draws from them, and the lists behind them.
//!
//! A count is by FACET, so a difference and a sum are one loop each:
//!
//! * `p|<kind>`: the person, once; nobody holding no key has one;
//! * `k|<algorithm>|<coseAlg>|<lane>`: each key;
//! * `m|<aaguid>|<algorithm>|<coseAlg>`: each key, by its model;
//! * `t|<algorithm>|<coseAlg>|<1|0>`: each key's attestation certificate.
//!
//! Everything here is asked once for each holder of a realm, so nothing
//! below carries a span.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value as Json};
use sts_credentials::credentials::Credentials;
use sts_credentials::evidence::aaguid_string;
use sts_credentials::webauthn::enrolment::key_provider;

use crate::formats::csv_cell;
use crate::js::member;

/// The four kinds of person, in the order a page offers them.
pub const KINDS: [&str; 4] =
    ["post-quantum-only", "classical-only", "both", "none"];
/// The lists behind the counts.
pub const LISTS: [&str; 7] = [
    "post-quantum-only",
    "classical-only",
    "both",
    "none",
    "holding",
    "algorithm",
    "model",
];
/// How many people one list request may answer from.
pub const LIST_SCAN: usize = 20_000;
/// How many members a group or a profile filter reads.
pub const POPULATION_LIMIT: usize = 50_000;
/// How many rows an export carries at most.
pub const EXPORT_LIMIT: usize = 100_000;
/// A model is what an authenticator says it is, so a table of them is one a
/// client can grow: past this many the rest are `(other)`.
pub const MAX_MODELS: usize = 1_000;
/// How many profiles a day's history counts the population of.
pub const HISTORY_PROFILES: usize = 25;
const PER_DEFAULT: usize = 50;
pub const PER_MAX: usize = 500;
/// The most of a model's name that is kept.
const NAME_MAX: usize = 120;

pub type Counts = BTreeMap<String, i64>;
pub type Names = BTreeMap<String, String>;

/// What one person's keys count for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facets {
    pub kind: &'static str,
    pub counts: Counts,
    pub names: Names,
    /// Each key's algorithm, lane, AAGUID and model, for a list's row.
    pub keys: Vec<Json>,
}

/// `keysOfValues()`: the stored values that are keys.
// A hot path: no span.
pub fn keys_of(values: &[String]) -> Vec<Json> {
    let said = |key: &Json, name: &str| match &key[name] {
        Json::Null => false,
        Json::String(text) => !text.is_empty(),
        _ => true,
    };
    values
        .iter()
        .filter_map(|value| serde_json::from_str::<Json>(value).ok())
        .filter(|key| said(key, "credentialId") && said(key, "publicKeyJwk"))
        .collect()
}

/// `attestationFacetOf()`: the leaf certificate's own signature algorithm
/// (#941), or the anchor's where the statement carried no certificate.
fn attestation_of(key: &Json) -> Option<String> {
    let algorithms = &key["attestation"]["algorithms"];
    if !algorithms.is_object() {
        return None;
    }
    let readable = |one: &&Json| {
        !["", "unreadable"].contains(&member(one, "algorithm").as_str())
    };
    let members = algorithms["members"].as_array().into_iter().flatten();
    let leaf = std::iter::once(algorithms)
        .chain(members)
        .filter_map(|part| part["certificates"].get(0))
        .find(readable)
        .or_else(|| Some(&algorithms["anchor"]).filter(readable))?;
    // A `|` would split the facet.
    let name = member(leaf, "algorithm").replace('|', "/");
    let cose = sts_credentials::webauthn::policy::alg_id(&name)
        .filter(|_| name.starts_with("ML-DSA-"))
        .map(|id| id.to_string())
        .unwrap_or_default();
    let is_pq = u8::from(leaf["postQuantum"] == json!(true));
    Some(format!("t|{name}|{cose}|{is_pq}"))
}

/// `facetsOfValues()`.
// A hot path: no span.
pub fn facets_of(values: &[String]) -> Facets {
    let mut out = Facets::default();
    let (mut pq, mut classical) = (false, false);
    for key in keys_of(values) {
        let alg = Credentials::key_algorithm(&key);
        let (name, lane) = (member(&alg, "name"), member(&alg, "lane"));
        let cose = member(&alg, "coseAlg");
        let aaguid = aaguid_string(&member(&key, "aaguid"));
        let model = key_provider(&key);
        let is_pq = alg["postQuantum"] == json!(true);
        pq |= is_pq;
        classical |= !is_pq;
        let mut add = |facet| *out.counts.entry(facet).or_insert(0) += 1;
        add(format!("k|{name}|{cose}|{lane}"));
        add(format!("m|{aaguid}|{name}|{cose}"));
        attestation_of(&key).into_iter().for_each(&mut add);
        if !aaguid.is_empty() && !model.is_empty() {
            let short = model.chars().take(NAME_MAX).collect();
            out.names.insert(aaguid.clone(), short);
        }
        out.keys.push(json!({
            "algorithm": name, "coseAlg": alg["coseAlg"],
            "postQuantum": is_pq, "lane": lane, "aaguid": aaguid,
            "model": model,
        }));
    }
    out.kind = match (pq, classical) {
        (true, true) => "both",
        (true, false) => "post-quantum-only",
        (false, true) => "classical-only",
        (false, false) => "none",
    };
    if out.kind != "none" {
        out.counts.insert(format!("p|{}", out.kind), 1);
    }
    out
}

/// The primary lane was called `classical` before #2444, and a row stored
/// then still says so: summed apart, the one key would be two.
fn renamed(facet: &str) -> String {
    match facet.strip_suffix("|classical") {
        Some(start) if facet.starts_with("k|") => format!("{start}|primary"),
        _ => facet.to_string(),
    }
}

/// `addCounts()`: adds `from` into `into`, times `sign`; a zero is dropped.
// A hot path: no span.
pub fn add(into: &mut Counts, from: &Counts, sign: i64) {
    let models = |all: &Counts| {
        all.keys().filter(|facet| facet.starts_with("m|")).count()
    };
    let mut held = models(into);
    for (facet, n) in from {
        let mut key = renamed(facet);
        if key.starts_with("m|") && !into.contains_key(&key) {
            if held >= MAX_MODELS {
                let rest = key.splitn(3, '|').nth(2).unwrap_or("");
                key = format!("m|(other)|{rest}");
            } else {
                held += 1;
            }
        }
        let sum = into.get(&key).copied().unwrap_or(0) + sign * n;
        if sum == 0 {
            into.remove(&key);
        } else {
            into.insert(key, sum);
        }
    }
}

/// `addNames()`: the models' names, bounded as their counts are.
// A hot path: no span.
pub fn add_names(into: &mut Names, from: &Names) {
    for (aaguid, name) in from {
        if into.contains_key(aaguid) || into.len() < MAX_MODELS {
            into.insert(aaguid.clone(), name.clone());
        }
    }
}

/// The counts of a stored row, the lane's old name read as its own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn counts_in(row: &Json) -> Counts {
    let mut out = Counts::new();
    for (facet, n) in row["counts"].as_object().into_iter().flatten() {
        let one = Counts::from([(facet.clone(), n.as_i64().unwrap_or(0))]);
        add(&mut out, &one, 1);
    }
    out
}

/// The names of a stored row.
#[tracing::instrument(level = "debug", skip_all)]
pub fn names_in(row: &Json) -> Names {
    let all = row["names"].as_object().into_iter().flatten();
    all.filter_map(|(id, name)| Some((id.clone(), name.as_str()?.into())))
        .collect()
}

/// `withoutModels()`: what a day's history keeps.
#[tracing::instrument(level = "debug", skip_all)]
pub fn without_models(counts: &Counts) -> Counts {
    let kept = counts.iter().filter(|(facet, _)| !facet.starts_with("m|"));
    kept.map(|(facet, n)| (facet.clone(), *n)).collect()
}

/// `tablesOf()`: the tables the page draws from one count. `people` is how
/// many there are, where that is known.
#[tracing::instrument(level = "debug", skip_all)]
pub fn tables(
    counts: &Counts,
    names: &Names,
    people: Option<i64>,
) -> Map<String, Json> {
    let is_pq = |algorithm: &str| algorithm.starts_with("ML-DSA-");
    let of_kind = |kind: &str| {
        let n = counts.get(&format!("p|{kind}")).copied();
        n.unwrap_or(0).max(0)
    };
    let (mut keys, mut pq_keys) = (0, 0);
    let mut lanes = Map::from_iter([
        ("primary".to_string(), json!(0)),
        ("pqc".to_string(), json!(0)),
    ]);
    let mut algorithms: Vec<(i64, String, String, Json)> = Vec::new();
    let mut models: BTreeMap<String, (i64, Vec<(i64, Json)>)> = BTreeMap::new();
    let mut attestation = Vec::new();
    for (facet, n) in counts.iter().filter(|(_, n)| **n > 0) {
        let parts: Vec<&str> = facet.split('|').collect();
        let number = |at: usize| -> Json {
            let said = parts.get(at).and_then(|p| p.parse::<i64>().ok());
            said.map_or(Json::Null, Json::from)
        };
        match parts.as_slice() {
            ["k", name, _, lane] => {
                keys += n;
                pq_keys += if is_pq(name) { *n } else { 0 };
                let held = lanes.get(*lane).and_then(Json::as_i64);
                lanes.insert(lane.to_string(), json!(held.unwrap_or(0) + n));
                let row = json!({
                    "algorithm": name, "coseAlg": number(2), "lane": lane,
                    "postQuantum": is_pq(name), "count": n,
                });
                let (name, lane) = (name.to_string(), lane.to_string());
                algorithms.push((*n, name, lane, row));
            }
            ["m", aaguid, name, _] => {
                let model = models.entry(aaguid.to_string()).or_default();
                model.0 += n;
                model.1.push((
                    *n,
                    json!({ "algorithm": name, "coseAlg": number(3),
                            "postQuantum": is_pq(name), "count": n }),
                ));
            }
            ["t", name, rest @ ..] => attestation.push(json!({
                "algorithm": name, "coseAlg": number(2),
                // A row of before the flag is known by its name.
                "postQuantum": rest.get(1)
                    .map_or(is_pq(name), |flag| *flag == "1"),
                "count": n,
            })),
            _ => {}
        }
    }
    algorithms.sort_by(|a, b| {
        b.0.cmp(&a.0).then_with(|| (&a.1, &a.2).cmp(&(&b.1, &b.2)))
    });
    let mut models: Vec<(i64, Json)> = models
        .into_iter()
        .map(|(aaguid, (total, mut held))| {
            held.sort_by_key(|one| std::cmp::Reverse(one.0));
            let held: Vec<Json> = held.into_iter().map(|one| one.1).collect();
            let name = match names.get(&aaguid) {
                _ if aaguid == "(other)" || aaguid.is_empty() => String::new(),
                Some(name) => name.clone(),
                None => key_provider(&json!({ "aaguid": aaguid })),
            };
            let any_pq = held.iter().any(|a| a["postQuantum"] == json!(true));
            let row = json!({
                "aaguid": aaguid, "name": name, "total": total,
                "algorithms": held, "postQuantum": any_pq,
            });
            (total, row)
        })
        .collect();
    models.sort_by_key(|one| std::cmp::Reverse(one.0));
    let [pq, classical, both, _] = KINDS.map(of_kind);
    let holding = pq + classical + both;
    let total = people.map(|people| people.max(holding));
    let out = json!({
        "people": {
            "total": total, "holding": holding, "postQuantumOnly": pq,
            "classicalOnly": classical, "both": both,
            "none": total.map(|total| total - holding),
            "withPostQuantum": pq + both,
        },
        "keys": {
            "total": keys, "postQuantum": pq_keys,
            "classical": keys - pq_keys, "byLane": lanes,
            "byAlgorithm": algorithms.into_iter().map(|one| one.3)
                .collect::<Vec<Json>>(),
        },
        "models": models.into_iter().map(|one| one.1).collect::<Vec<Json>>(),
        "attestation": {
            "recorded": !attestation.is_empty(), "rows": attestation,
        },
    });
    out.as_object().cloned().unwrap_or_default()
}

/// The list asked for (`listOf()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    pub list: String,
    pub algorithm: String,
    pub lane: String,
    pub aaguid: String,
    pub page: usize,
    pub per: usize,
    /// The DN the page before stopped at, or ''.
    pub from: String,
}

impl List {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(query: &Json) -> List {
        let text = |name: &str| member(query, name).trim().to_string();
        // A number that is 0, or none, is not one; a negative one is 1.
        let number = |name: &str| {
            let said = member(query, name).trim().parse::<f64>().ok();
            said.filter(|n| !n.is_nan() && *n != 0.0)
                .map(|n| (n.floor() as usize).max(1))
        };
        let list = member(query, "list");
        let is_known = LISTS.contains(&list.as_str());
        let aaguid = text("aaguid").to_lowercase();
        List {
            list: if is_known { list } else { "holding".into() },
            algorithm: text("algorithm"),
            lane: match member(query, "lane").as_str() {
                "pqc" => "pqc",
                // The old name, which a link of an older page still has.
                "primary" | "classical" => "primary",
                _ => "",
            }
            .into(),
            // The keys whose authenticator named no model.
            aaguid: if aaguid == "unreported" {
                String::new()
            } else {
                aaguid
            },
            page: number("page").unwrap_or(1),
            per: number("per").unwrap_or(PER_DEFAULT).min(PER_MAX),
            from: member(query, "from"),
        }
    }

    /// Whether a person is on it.
    // A hot path: no span.
    pub fn matches(&self, of: &Facets) -> bool {
        match self.list.as_str() {
            "holding" => of.kind != "none",
            "algorithm" => of.keys.iter().any(|key| {
                key["algorithm"] == self.algorithm.as_str()
                    && (self.lane.is_empty()
                        || key["lane"] == self.lane.as_str())
            }),
            "model" => of
                .keys
                .iter()
                .any(|key| key["aaguid"] == self.aaguid.as_str()),
            kind => of.kind == kind,
        }
    }

    /// The model it names, as an answer says it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn model(&self) -> &str {
        match self.aaguid.as_str() {
            _ if self.list != "model" => "",
            "" => "unreported",
            aaguid => aaguid,
        }
    }

    /// The export's file name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn file_name(&self, realm: &str, format: &str) -> String {
        let mut stem = format!("passkeys-{realm}-{}", self.list);
        for part in [self.algorithm.as_str(), self.model()] {
            if !part.is_empty() {
                stem.push('-');
                stem.push_str(part);
            }
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
        let stem = stem.chars().map(|c| if plain(c) { c } else { '_' });
        format!("{}.{format}", stem.collect::<String>())
    }
}

/// `personRow()`: one person, as a list and an export say them.
// A hot path: no span.
pub fn person(username: &str, dn: &str, of: Facets) -> Json {
    json!({ "username": username, "dn": dn, "kind": of.kind,
            "passkeys": of.keys.len(), "keys": of.keys })
}

/// `csvOf()`: the export, a line for each person.
#[tracing::instrument(level = "debug", skip_all)]
pub fn csv(rows: &[Json]) -> String {
    let mut out = String::from(
        "username,dn,kind,passkeys,algorithms,lanes,aaguids,models\r\n",
    );
    for row in rows {
        let keys = row["keys"].as_array().map_or(&[][..], Vec::as_slice);
        let join = |with: &str, pick: &dyn Fn(&Json) -> String| {
            json!(keys.iter().map(pick).collect::<Vec<_>>().join(with))
        };
        let or_dash = |key: &Json, name: &str| match member(key, name) {
            none if none.is_empty() => "-".to_string(),
            said => said,
        };
        let cells = [
            row["username"].clone(),
            row["dn"].clone(),
            row["kind"].clone(),
            row["passkeys"].clone(),
            join(" ", &|key| {
                let cose = member(key, "coseAlg");
                format!("{}({cose})", member(key, "algorithm"))
            }),
            join(" ", &|key| member(key, "lane")),
            join(" ", &|key| or_dash(key, "aaguid")),
            join("; ", &|key| or_dash(key, "model")),
        ];
        out.push_str(&cells.each_ref().map(csv_cell).join(","));
        out.push_str("\r\n");
    }
    out
}
