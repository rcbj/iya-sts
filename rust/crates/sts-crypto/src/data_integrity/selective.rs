// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_ecdsa_sd.ts`'s generic steps, which both suites with selective
//! disclosure use (Data Integrity ECDSA Cryptosuites v1.0, section 3.4):
//! blank nodes named so that they survive being compacted, a document's
//! canonical statements under labels only the parties can recompute, and
//! which of them a set of JSON pointers selects.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::{Map, Value as Json};

use crate::jsonld::url::is_space;
use crate::jsonld::JsonLd;
use crate::random::random_uuid;
use crate::raw_sig::hmac_sha256;
use crate::{CryptoError, CryptoResult};

const SKOLEM_PREFIX: &str = "urn:bnid:";

type Labels = BTreeMap<String, String>;

/// How a canonical label (`c14n0`) becomes the suite's.
#[derive(Debug, Clone, Copy)]
pub(super) enum Relabel<'a> {
    /// `hmacLabelMapFactory()`: the label's HMAC.
    Hmac(&'a [u8]),
    /// `shuffledLabelMapFactory()`: the rank of its HMAC among them all.
    Shuffled(&'a [u8]),
    /// `labelMapFactory()`: what a derived proof says it was.
    Given(&'a Labels),
}

impl Relabel<'_> {
    /// Input label to new label, a blank node the map does not name left
    /// out.
    fn labels(self, canonical: &Labels) -> CryptoResult<Labels> {
        let hmac = |key: &[u8]| -> CryptoResult<Labels> {
            canonical
                .iter()
                .map(|(input, c14n)| {
                    let digest = hmac_sha256(key, c14n.as_bytes())?;
                    let label = format!("u{}", crate::b64::encode(&digest));
                    Ok((input.clone(), label))
                })
                .collect()
        };
        Ok(match self {
            Relabel::Hmac(key) => hmac(key)?,
            Relabel::Shuffled(key) => {
                let digests = hmac(key)?;
                let ranks: BTreeMap<&String, usize> = digests
                    .values()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .enumerate()
                    .map(|(rank, digest)| (digest, rank))
                    .collect();
                digests
                    .iter()
                    .map(|(input, digest)| {
                        (input.clone(), format!("b{}", ranks[digest]))
                    })
                    .collect()
            }
            Relabel::Given(map) => canonical
                .iter()
                .filter_map(|(input, c14n)| {
                    Some((input.clone(), map.get(c14n)?.clone()))
                })
                .collect(),
        })
    }
}

/// A document's canonical statements under a suite's labels.
#[derive(Debug)]
pub(super) struct Statements {
    pub lines: Vec<String>,
    /// Input label to new label.
    pub labels: Labels,
}

/// Every blank node label of a line replaced; a label nothing replaces
/// refuses the document, since what it says could not be told apart.
fn relabel(
    line: &str,
    label: impl Fn(&str) -> Option<String>,
) -> CryptoResult<String> {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find("_:") {
        out.push_str(&rest[..at + 2]);
        rest = &rest[at + 2..];
        let end = rest.find(is_space).unwrap_or(rest.len());
        if end == 0 {
            continue;
        }
        let new = label(&rest[..end]).ok_or_else(|| {
            CryptoError::new(format!(
                "a statement names \"_:{}\", which is no blank node of the \
                 document that has a label.",
                &rest[..end]
            ))
        })?;
        out.push_str(&new);
        rest = &rest[end..];
    }
    out.push_str(rest);
    Ok(out)
}

fn lines_of(nquads: &str) -> impl Iterator<Item = &str> {
    nquads.split_inclusive('\n').filter(|line| *line != "\n")
}

/// `relabelCanonical()`: the lines sorted again, by code point, which is
/// the order of a Rust string.
fn relabelled(
    canonical: &str,
    ids: &Labels,
    how: Relabel<'_>,
) -> CryptoResult<Statements> {
    let labels = how.labels(ids)?;
    if labels.len() != ids.len() {
        return Err(CryptoError::new(
            "PROOF_VERIFICATION_ERROR: the label map does not name every \
             blank node of the reveal document.",
        ));
    }
    let new: BTreeMap<&str, &str> = labels
        .iter()
        .map(|(input, label)| (ids[input].as_str(), label.as_str()))
        .collect();
    let mut lines = lines_of(canonical)
        .map(|line| relabel(line, |old| new.get(old).map(|s| s.to_string())))
        .collect::<CryptoResult<Vec<_>>>()?;
    lines.sort();
    Ok(Statements { lines, labels })
}

/// `labelReplacementCanonicalizeJsonLd()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn canonical_statements(
    ld: &JsonLd,
    document: &Json,
    how: Relabel<'_>,
) -> CryptoResult<Statements> {
    let (canonical, ids) = ld.canonize(document)?;
    relabelled(&canonical, &ids, how)
}

/// `skolemizeExpanded()`.
fn skolemize(element: &Json, random: &str, count: &mut u64) -> Json {
    match element {
        Json::Array(list) => list
            .iter()
            .map(|one| skolemize(one, random, count))
            .collect(),
        Json::Object(map) if !map.contains_key("@value") => {
            let mut node = Map::new();
            for (name, value) in map {
                node.insert(name.clone(), skolemize(value, random, count));
            }
            match node.get("@id") {
                None => {
                    let id = format!("{}_{}_{}", SKOLEM_PREFIX, random, count);
                    *count += 1;
                    node.insert("@id".to_string(), Json::String(id));
                }
                Some(Json::String(id)) => {
                    if let Some(label) = id.strip_prefix("_:") {
                        let id = format!("{}{}", SKOLEM_PREFIX, label);
                        node.insert("@id".to_string(), Json::String(id));
                    }
                }
                Some(_) => {}
            }
            Json::Object(node)
        }
        other => other.clone(),
    }
}

/// `toDeskolemizedNQuads()`: the statements, their named blank nodes blank
/// again.
fn deskolemized(ld: &JsonLd, document: &Json) -> CryptoResult<String> {
    let nquads = ld.to_nquads(document)?;
    let mut out = String::with_capacity(nquads.len());
    let mut rest = nquads.as_str();
    let open = format!("<{}", SKOLEM_PREFIX);
    while let Some(at) = rest.find(&open) {
        let label = &rest[at + open.len()..];
        out.push_str(&rest[..at]);
        match label.find('>').filter(|end| *end > 0) {
            Some(end) => {
                out.push_str("_:");
                out.push_str(&label[..end]);
                rest = &label[end + 1..];
            }
            None => {
                out.push_str(&open);
                rest = label;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// `parsePointer()` (RFC 6901).
fn parse_pointer(pointer: &str) -> CryptoResult<Vec<String>> {
    if !pointer.is_empty() && !pointer.starts_with('/') {
        return Err(CryptoError::new(format!(
            "\"{}\" is not a JSON pointer (RFC 6901).",
            pointer
        )));
    }
    let paths: Vec<String> = pointer
        .split('/')
        .skip(1)
        .map(|path| {
            let mut out = String::new();
            let mut rest = path;
            while let Some(at) = rest.find('~') {
                out.push_str(&rest[..at]);
                rest = &rest[at..];
                if let Some(after) = rest.strip_prefix("~1") {
                    out.push('/');
                    rest = after;
                } else {
                    // `~0`, or a `~` that escapes nothing, seen below.
                    out.push('~');
                    rest = rest.strip_prefix("~0").unwrap_or(&rest[1..]);
                }
            }
            out + rest
        })
        .collect();
    // Node looks at the path once the escapes are read, so a path that
    // holds a `~` is refused too unless a 0 or a 1 follows it.
    let stray = |path: &String| {
        path.split('~')
            .skip(1)
            .any(|after| !after.starts_with(['0', '1']))
    };
    if paths.iter().any(stray) {
        return Err(CryptoError::new(format!(
            "\"{}\" has an invalid escape.",
            pointer
        )));
    }
    Ok(paths)
}

/// Every pointer is one, or the first that is not refuses.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_pointers(pointers: &[String]) -> CryptoResult<()> {
    for pointer in pointers {
        parse_pointer(pointer)?;
    }
    Ok(())
}

/// A selection being made.
enum Selected {
    Map(BTreeMap<String, Selected>, Vec<String>),
    /// By index, so that what is not selected leaves no hole.
    List(BTreeMap<usize, Selected>),
    Whole(Json),
}

impl Selected {
    /// `initialSelection()`: a node always shows its id, unless it is
    /// blank, and its type.
    fn initial(source: &Json) -> Selected {
        let mut out = Selected::Map(BTreeMap::new(), Vec::new());
        if let Some(id) = source["id"].as_str() {
            if !id.starts_with("_:") {
                out.put("id", Selected::Whole(source["id"].clone()));
            }
        }
        if let Some(type_) = source.get("type") {
            out.put("type", Selected::Whole(type_.clone()));
        }
        out
    }

    fn put(&mut self, name: &str, value: Selected) {
        if let Selected::Map(map, order) = self {
            if map.insert(name.to_string(), value).is_none() {
                order.push(name.to_string());
            }
        }
    }

    /// One pointer's value, from `source`, into the selection.
    fn select(&mut self, source: &Json, paths: &[String]) -> Option<()> {
        let Some((path, rest)) = paths.split_first() else {
            let whole = match (&*self, source) {
                // What was selected first stays first.
                (Selected::Map(_, order), Json::Object(map)) => {
                    let mut out = Map::new();
                    for name in order.iter().chain(map.keys()) {
                        if let Some(value) = map.get(name) {
                            out.insert(name.clone(), value.clone());
                        }
                    }
                    Json::Object(out)
                }
                _ => source.clone(),
            };
            *self = Selected::Whole(whole);
            return Some(());
        };
        let index = || {
            let plain = path == "0"
                || (!path.starts_with('0')
                    && path.bytes().all(|b| b.is_ascii_digit()));
            path.parse::<usize>().ok().filter(|_| plain)
        };
        let value = match source {
            Json::Object(map) => map.get(path)?,
            Json::Array(list) => list.get(index()?)?,
            _ => return None,
        };
        let fresh = || match value {
            Json::Array(_) => Selected::List(BTreeMap::new()),
            _ => Selected::initial(value),
        };
        match self {
            // The whole of it is shown already; the pointer has only to
            // fit.
            Selected::Whole(_) => fresh().select(value, rest),
            Selected::List(items) => items
                .entry(index()?)
                .or_insert_with(fresh)
                .select(value, rest),
            Selected::Map(map, order) => map
                .entry(path.clone())
                .or_insert_with(|| {
                    order.push(path.clone());
                    fresh()
                })
                .select(value, rest),
        }
    }

    fn json(self) -> Json {
        match self {
            Selected::Whole(json) => json,
            Selected::List(items) => {
                items.into_values().map(Selected::json).collect()
            }
            Selected::Map(mut map, order) => {
                let mut out = Map::new();
                for name in order {
                    if let Some(value) = map.remove(&name) {
                        out.insert(name, value.json());
                    }
                }
                Json::Object(out)
            }
        }
    }
}

/// `selectJsonLd()`: the document less what no pointer names; `None` where
/// there is no pointer.
#[tracing::instrument(level = "debug", skip_all)]
pub fn select_json_ld(
    document: &Json,
    pointers: &[String],
) -> CryptoResult<Option<Json>> {
    if pointers.is_empty() {
        return Ok(None);
    }
    let mut out = Selected::Map(BTreeMap::new(), Vec::new());
    if let Some(context) = document.get("@context") {
        out.put("@context", Selected::Whole(context.clone()));
    }
    if let Selected::Map(map, order) = Selected::initial(document) {
        let mut map = map;
        for name in order {
            if let Some(value) = map.remove(&name) {
                out.put(&name, value);
            }
        }
    }
    for pointer in pointers {
        let paths = parse_pointer(pointer)?;
        if paths.is_empty() {
            return Ok(Some(document.clone()));
        }
        out.select(document, &paths).ok_or_else(|| {
            CryptoError::new(format!(
                "PROOF_GENERATION_ERROR: the JSON pointer \"{}\" does not \
                 match the document.",
                pointer
            ))
        })?;
    }
    Ok(Some(out.json()))
}

/// Which statements one set of pointers selects, by their place among them
/// all.
#[derive(Debug)]
pub(super) struct Group {
    pub matching: BTreeSet<usize>,
    /// The selection's own statements, before their labels are replaced.
    pub nquads: String,
}

/// `canonicalizeAndGroup()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn canonicalize_and_group<const N: usize>(
    ld: &JsonLd,
    document: &Json,
    how: Relabel<'_>,
    pointers: [&[String]; N],
) -> CryptoResult<(Statements, [Group; N])> {
    let context = document.get("@context").ok_or_else(|| {
        CryptoError::new(
            "a compact JSON-LD document with an @context is needed.",
        )
    })?;
    let expanded = Json::Array(ld.expand(document)?);
    let named = skolemize(&expanded, &random_uuid()?, &mut 0);
    let compact = ld.compact(&named, context)?;
    let nquads = deskolemized(ld, &named)?;
    let (canonical, ids) = ld.canonize_nquads(&nquads)?;
    let all = relabelled(&canonical, &ids, how)?;
    let mut groups = Vec::with_capacity(N);
    for pointers in pointers {
        let nquads = match select_json_ld(&compact, pointers)? {
            Some(selection) => deskolemized(ld, &selection)?,
            None => String::new(),
        };
        let selected = lines_of(&nquads)
            .map(|line| relabel(line, |old| all.labels.get(old).cloned()))
            .collect::<CryptoResult<HashSet<_>>>()?;
        let matching = all
            .lines
            .iter()
            .enumerate()
            .filter(|(_, line)| selected.contains(*line))
            .map(|(at, _)| at)
            .collect();
        groups.push(Group { matching, nquads });
    }
    let groups = groups.try_into().map_err(|_| {
        CryptoError::new("PROOF_GENERATION_ERROR: the groups were lost.")
    })?;
    Ok((all, groups))
}

impl Statements {
    /// The statements in a group and those outside it, each in order.
    // A hot path: no span.
    pub(super) fn split(
        self,
        inside: impl Fn(usize) -> bool,
    ) -> (Vec<String>, Vec<String>) {
        let mut yes = Vec::new();
        let mut no = Vec::new();
        for (at, line) in self.lines.into_iter().enumerate() {
            if inside(at) {
                yes.push(line);
            } else {
                no.push(line);
            }
        }
        (yes, no)
    }
}

/// `mandatoryIndexes`: the places, among the combined group's statements,
/// of those that are mandatory.
// A hot path: no span.
pub(super) fn mandatory_indexes(
    combined: &Group,
    mandatory: &Group,
) -> Vec<usize> {
    combined
        .matching
        .iter()
        .enumerate()
        .filter(|(_, at)| mandatory.matching.contains(at))
        .map(|(relative, _)| relative)
        .collect()
}

/// The verifier's canonical label (its number) and the signer's label of
/// each blank node the combined selection shows.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn verifier_labels(
    ld: &JsonLd,
    combined: &Group,
    labels: &Labels,
) -> CryptoResult<BTreeMap<i64, String>> {
    let (_, ids) = ld.canonize_nquads(&combined.nquads)?;
    ids.iter()
        .map(|(input, c14n)| {
            let number = c14n.strip_prefix("c14n").and_then(|n| n.parse().ok());
            number.zip(labels.get(input).cloned()).ok_or_else(|| {
                CryptoError::new(
                    "PROOF_GENERATION_ERROR: a blank node has no label.",
                )
            })
        })
        .collect()
}
