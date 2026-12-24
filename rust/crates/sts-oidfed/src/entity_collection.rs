// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/entity_collection.ts`: THE ENTITY COLLECTION (draft 01) — every
//! entity beneath the realm whose Trust Chain to it validates, with its UI
//! infos and Trust Marks, filtered and paged, answered from a bounded crawl.
//!
//! [`Entity::collect`] walks and keeps nothing. What it found without
//! fetching the runtime keeps for a moment, under
//! [`Entity::collection_fingerprint`]; what a crawl found it writes to the
//! register, and [`Entity::collection_now`] puts the two together.

use std::collections::{HashSet, VecDeque};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};

use crate::entity::Entity;
use crate::entity_statement::{is_entity_id, iso_of};
use crate::extended_listing::{limit_of, unpaged, Params};
use crate::page_pointer::order;
use crate::properties::MAX_PROBLEMS;
use crate::refused::Denied;
use crate::resolving::{Reach, Resolution, VerifiedMark};
use crate::store::{digest, Kind};
use crate::text::{count, field, strings_of};
use crate::trust_chain::{Given, TrustAnchor, Walk};

/// The scheduler job that crawls.
pub const CRAWL_JOB: &str = "oidfed.collection-crawl";

/// The informational metadata claims of 5.2.2 a UI Info carries.
const UI_CLAIMS: [&str; 6] = [
    "display_name",
    "description",
    "keywords",
    "logo_uri",
    "policy_uri",
    "information_uri",
];
const ENTITY_CLAIMS: [&str; 4] =
    ["entity_id", "entity_types", "ui_infos", "trust_marks"];

/// An entity the crawl keeps.
#[derive(Clone, Debug, PartialEq)]
pub struct EntityInfo {
    pub entity_id: String,
    pub entity_types: Vec<String>,
    pub ui_infos: Object,
    pub trust_marks: Vec<Json>,
    pub superior: String,
    /// The immediate subordinate of the realm it was reached through.
    pub via: String,
    pub expires_ms: f64,
}

impl EntityInfo {
    fn stored(&self) -> Json {
        json!({
            "entity_id": self.entity_id, "entity_types": self.entity_types,
            "ui_infos": self.ui_infos, "trust_marks": self.trust_marks,
            "superior": self.superior, "via": self.via,
            "expMs": js::num(self.expires_ms),
        })
    }

    fn of(stored: &Json) -> EntityInfo {
        let list = |name: &str| {
            stored
                .get(name)
                .and_then(Json::as_array)
                .cloned()
                .unwrap_or_default()
        };
        EntityInfo {
            entity_id: field(stored, "entity_id"),
            entity_types: strings_of(stored.get("entity_types")),
            ui_infos: stored
                .get("ui_infos")
                .and_then(Json::as_object)
                .cloned()
                .unwrap_or_default(),
            trust_marks: list("trust_marks"),
            superior: field(stored, "superior"),
            via: field(stored, "via"),
            expires_ms: count(stored, "expMs"),
        }
    }
}

/// What a walk of everything beneath the realm found.
#[derive(Clone, Debug, PartialEq)]
pub struct Collected {
    pub entity_id: String,
    pub crawled_ms: f64,
    /// Whether it was let fetch.
    pub dialled: bool,
    pub truncated: bool,
    pub problems: Vec<String>,
    pub entities: Vec<EntityInfo>,
}

impl Collected {
    /// The collection as the register keeps it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stored(&self) -> Json {
        let entities: Vec<Json> =
            self.entities.iter().map(EntityInfo::stored).collect();
        json!({
            "entityId": self.entity_id, "crawledAt": js::num(self.crawled_ms),
            "dialled": self.dialled, "truncated": self.truncated,
            "problems": self.problems, "entities": entities,
        })
    }

    fn sort(&mut self) {
        self.entities
            .sort_by(|a, b| order(&a.entity_id, &b.entity_id));
    }
}

fn base_of(name: &str) -> &str {
    name.split('#').next().unwrap_or(name)
}

fn fallback_of(kind: &str) -> Option<&'static str> {
    match kind {
        "openid_relying_party" | "oauth_client" => Some("client_name"),
        "oauth_resource" => Some("resource_name"),
        _ => None,
    }
}

/// The UI infos of a resolved entity: per entity type, the informational
/// claims of its metadata with their language-tagged forms, and a
/// `display_name` from the type's own name where it has none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ui_infos_of(metadata: &Object) -> Object {
    let mut kinds: Vec<&String> = metadata.keys().collect();
    kinds.sort_by(|a, b| order(a, b));
    let mut out = Object::new();
    for kind in kinds {
        let Some(held) = metadata[kind].as_object() else {
            continue;
        };
        let mut info: Object = held
            .iter()
            .filter(|(name, _)| UI_CLAIMS.contains(&base_of(name)))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        if let Some(fallback) =
            fallback_of(kind).filter(|_| !info.contains_key("display_name"))
        {
            for (name, value) in held {
                if base_of(name) != fallback {
                    continue;
                }
                let tag = name.split('#').nth(1).unwrap_or("");
                let name = match tag {
                    "" => "display_name".to_string(),
                    tag => format!("display_name#{tag}"),
                };
                info.insert(name, value.clone());
            }
        }
        if !info.is_empty() {
            out.insert(kind.clone(), Json::Object(info));
        }
    }
    out
}

/// Whether an entity matches a free-text query: its identifier, or any
/// display name, description or keyword, case folded.
fn matches(info: &EntityInfo, query: &str) -> bool {
    let needle = query.to_lowercase();
    let has = |text: &str| text.to_lowercase().contains(&needle);
    has(&info.entity_id)
        || info
            .ui_infos
            .values()
            .filter_map(Json::as_object)
            .flatten()
            .filter(|(name, _)| {
                matches!(
                    base_of(name),
                    "display_name" | "description" | "keywords"
                )
            })
            .any(|(_, value)| match value {
                Json::Array(list) => {
                    list.iter().any(|one| has(&js::string(one)))
                }
                one => has(&js::string(one)),
            })
}

fn shaped(
    info: &EntityInfo,
    types: &[String],
    entity_claims: &[String],
    ui_claims: &[String],
) -> Json {
    let wants = |name: &str| {
        entity_claims.is_empty() || entity_claims.iter().any(|one| one == name)
    };
    let mut one = Object::new();
    one.insert("entity_id".to_string(), json!(info.entity_id));
    if wants("entity_types") {
        one.insert("entity_types".to_string(), json!(info.entity_types));
    }
    if wants("ui_infos") {
        let mut infos = Object::new();
        for (kind, held) in &info.ui_infos {
            if !types.is_empty()
                && !types.contains(kind)
                && kind != "federation_entity"
            {
                continue;
            }
            let shown: Object = held
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(name, _)| {
                    ui_claims.is_empty()
                        || ui_claims.iter().any(|one| one == base_of(name))
                })
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            if !shown.is_empty() {
                infos.insert(kind.clone(), Json::Object(shown));
            }
        }
        if !infos.is_empty() {
            one.insert("ui_infos".to_string(), Json::Object(infos));
        }
    }
    if wants("trust_marks") && !info.trust_marks.is_empty() {
        one.insert("trust_marks".to_string(), json!(info.trust_marks));
    }
    Json::Object(one)
}

/// An entity whose subordinates are to be asked for.
struct Node {
    id: String,
    depth: usize,
    /// `None` for the realm itself.
    list_url: Option<String>,
    via: String,
}

/// What a crawl may spend, and has spent, on lists.
struct Budget {
    fetches: usize,
    most_fetches: usize,
    most_entities: usize,
    exhausted: bool,
}

impl Entity {
    async fn children_of(
        &self,
        node: &Node,
        dial: bool,
        budget: &mut Budget,
    ) -> Result<Vec<String>, String> {
        let own = match &node.list_url {
            None => Some(self.clone()),
            Some(_) => self.local(&node.id),
        };
        if let Some(own) = own {
            let subordinates = own.active_subordinates();
            return Ok(subordinates
                .into_iter()
                .map(|one| one.entity_id)
                .collect());
        }
        let id = &node.id;
        if !dial {
            return Err(format!(
                "{id}: an Intermediate outside this service, whose \
                 subordinates only a crawl fetches."
            ));
        }
        if budget.fetches >= budget.most_fetches {
            budget.exhausted = true;
            return Err(format!(
                "{id}: not listed — the crawl fetched \
                 oidfed.collectionMaxFetches lists already."
            ));
        }
        budget.fetches += 1;
        let url = node.list_url.clone().unwrap_or_default();
        let got = self.fetch(url, "application/json").await;
        if !got.ok {
            let why = match got.why.as_str() {
                "" => got.status.to_string(),
                why => why.to_string(),
            };
            return Err(format!(
                "{id}: its list could not be fetched ({why})."
            ));
        }
        let most = budget.most_entities;
        match serde_json::from_str::<Json>(&got.body) {
            Ok(Json::Array(list)) => Ok(list
                .iter()
                .filter_map(Json::as_str)
                .filter(|one| is_entity_id(one))
                .take(most)
                .map(str::to_string)
                .collect()),
            _ => Err(format!(
                "{id}: its list endpoint did not answer a JSON array (8.2.2)."
            )),
        }
    }

    fn info_of(id: &str, node: &Node, got: &Resolution) -> EntityInfo {
        let metadata = &got.chain.metadata;
        let mut entity_types: Vec<String> = metadata.keys().cloned().collect();
        entity_types.sort_by(|a, b| order(a, b));
        EntityInfo {
            entity_id: id.to_string(),
            entity_types,
            ui_infos: ui_infos_of(metadata),
            trust_marks: got.marks.iter().map(VerifiedMark::as_claim).collect(),
            superior: node.id.clone(),
            via: if node.depth == 0 {
                id.to_string()
            } else {
                node.via.clone()
            },
            expires_ms: got.ends_s() * 1000.0,
        }
    }

    /// Everything beneath the realm, breadth first, each entity resolved to
    /// the realm before it is kept and before its own list is asked for.
    /// Without `dial` it is only what this service answers itself. `None`
    /// where the realm has no key to be resolved to.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn collect(&self, dial: bool) -> Result<Collected, Denied> {
        self.signer().await?;
        let own = self.entity_id();
        let anchor = TrustAnchor {
            entity_id: own.clone(),
            jwks: self.keys().jwks(self.now_ms()),
        };
        let anchors = std::slice::from_ref(&anchor);
        let reach = Reach::of(self, dial);
        let deepest = self.whole("oidfed.maxChainDepth", 2);
        let mut budget = Budget {
            fetches: 0,
            most_fetches: self.whole("oidfed.collectionMaxFetches", 0),
            most_entities: self.whole("oidfed.collectionMaxEntities", 1),
            exhausted: false,
        };
        let mut out = Collected {
            entity_id: own.clone(),
            crawled_ms: 0.0,
            dialled: dial,
            truncated: false,
            problems: Vec::new(),
            entities: Vec::new(),
        };
        let mut seen = HashSet::from([own.clone()]);
        let mut queue = VecDeque::from([Node {
            id: own,
            depth: 0,
            list_url: None,
            via: String::new(),
        }]);
        'walk: while let Some(node) = queue.pop_front() {
            let mut ids = match self.children_of(&node, dial, &mut budget).await
            {
                Ok(ids) => ids,
                Err(problem) => {
                    note(&mut out.problems, problem);
                    continue;
                }
            };
            ids.sort_by(|a, b| order(a, b));
            for id in ids {
                if !seen.insert(id.clone()) {
                    continue;
                }
                if out.entities.len() >= budget.most_entities {
                    out.truncated = true;
                    break 'walk;
                }
                let mut walk = Walk::default();
                let got = reach
                    .resolve(&id, anchors, Given::default(), &mut walk)
                    .await;
                let chain = match got {
                    Ok(chain) => chain,
                    Err(broken) => {
                        note(
                            &mut out.problems,
                            format!("{id}: {}", broken.why),
                        );
                        continue;
                    }
                };
                let marks =
                    reach.verified_marks(&chain, &anchor, &mut walk).await;
                let got = Resolution { chain, marks };
                out.entities.push(Entity::info_of(&id, &node, &got));
                let list = got
                    .chain
                    .metadata
                    .get("federation_entity")
                    .and_then(|fe| fe.get("federation_list_endpoint"))
                    .and_then(Json::as_str);
                if let Some(list) = list.filter(|_| node.depth + 1 < deepest) {
                    queue.push_back(Node {
                        via: if node.depth == 0 {
                            id.clone()
                        } else {
                            node.via.clone()
                        },
                        list_url: Some(list.to_string()),
                        depth: node.depth + 1,
                        id,
                    });
                }
            }
        }
        out.sort();
        out.truncated = out.truncated || budget.exhausted;
        out.crawled_ms = self.now_ms();
        Ok(out)
    }

    /// What a collection made without fetching depends on: the realms, the
    /// register and the subordinates.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn collection_fingerprint(&self) -> String {
        let mut parts: Vec<String> = self
            .host
            .realms()
            .iter()
            .map(|realm| {
                format!("{}:{}", realm.id, js::number_text(realm.created_ms))
            })
            .collect();
        parts.push(format!("generation:{}", self.host.generation(&self.realm)));
        for one in self.active_subordinates() {
            let at = js::number_text(one.updated_ms);
            parts.push(format!("{}@{at}", one.key));
        }
        parts.sort();
        digest(&parts.join("|"))
    }

    /// The collection to serve: what was made in process, and of the kept
    /// crawl — while it is for this identifier and young enough — what it
    /// reached through a subordinate that is still active.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn collection_now(&self, local: &Collected) -> Collected {
        let mut out = local.clone();
        let register = self.register();
        let kept = register
            .entries(Kind::Collection)
            .next()
            .map(|entry| &entry.data)
            .filter(|kept| kept.is_object());
        let Some(kept) = kept else {
            return out;
        };
        let oldest = self.number("oidfed.collectionMaxAgeS", 60.0) * 1000.0;
        if field(kept, "entityId") != out.entity_id
            || count(kept, "crawledAt") + oldest <= self.now_ms()
        {
            return out;
        }
        let active: HashSet<String> = self
            .active_subordinates()
            .into_iter()
            .map(|one| one.entity_id)
            .collect();
        let have: HashSet<String> =
            out.entities.iter().map(|e| e.entity_id.clone()).collect();
        let crawled = kept.get("entities").and_then(Json::as_array);
        out.entities.extend(
            crawled
                .into_iter()
                .flatten()
                .map(EntityInfo::of)
                .filter(|e| {
                    !have.contains(&e.entity_id) && active.contains(&e.via)
                }),
        );
        out.dialled = true;
        out.truncated = out.truncated || js::truthy_opt(kept.get("truncated"));
        out.sort();
        out
    }

    /// Checks a request before anything is collected for it.
    fn collection_asked(&self, asked: &Params) -> Result<usize, Denied> {
        let bad = |why: &str| {
            Denied::new(codes::STS_OIDFED_0060, why, "invalid_request", 400)
        };
        let own = self.entity_id();
        let anchors = asked.some("trust_anchor");
        if anchors.len() > 1 {
            return Err(bad("trust_anchor names one Trust Anchor."));
        }
        if anchors.first().is_some_and(|one| *one != own) {
            return Err(Denied::new(
                codes::STS_OIDFED_0062,
                format!(
                    "this entity collects only the entities beneath itself; \
                     trust_anchor may name {own} alone."
                ),
                "invalid_trust_anchor",
                404,
            ));
        }
        let cap = self.whole("oidfed.listPageMax", 1);
        let limit = match asked.some("limit").as_slice() {
            [] => Some(cap),
            [one] => limit_of(one).map(|limit| limit.min(cap)),
            _ => None,
        };
        let limit = limit.ok_or_else(|| bad("limit is a positive integer."))?;
        let unknown: Vec<String> = [
            ("entity_claims", &ENTITY_CLAIMS[..]),
            ("ui_claims", &UI_CLAIMS[..]),
        ]
        .iter()
        .flat_map(|(name, known)| {
            let mut named = asked.some(name);
            named.retain(|one| !known.contains(&one.as_str()));
            named
        })
        .collect();
        if !unknown.is_empty() {
            return Err(Denied::new(
                codes::STS_OIDFED_0061,
                format!(
                    "this entity does not support the claim{} {}.",
                    if unknown.len() > 1 { "s" } else { "" },
                    unknown.join(", ")
                ),
                "unsupported_claim",
                400,
            ));
        }
        if asked.some("query").len() > 1 {
            return Err(bad("query is given once."));
        }
        Ok(limit)
    }

    /// The answer to one request, from the collection `current` gives once
    /// the request is known to be a good one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn collection<F>(
        &self,
        asked: &Params,
        current: impl FnOnce() -> F,
    ) -> Result<Json, Denied>
    where
        F: std::future::Future<Output = Result<Collected, Denied>>,
    {
        let limit = self.collection_asked(asked)?;
        let types = asked.some("entity_type");
        let kinds = asked.some("trust_mark_type");
        let query = asked.some("query");
        let collected = current().await?;
        let now = self.now_ms();
        let wanted = |e: &&EntityInfo| {
            e.expires_ms > now
                && (types.is_empty()
                    || types.iter().any(|one| e.entity_types.contains(one)))
                && kinds.iter().all(|kind| {
                    let held = &e.trust_marks;
                    held.iter()
                        .any(|mark| mark["trust_mark_type"] == json!(kind))
                })
                && query.first().is_none_or(|text| matches(e, text))
        };
        let found: Vec<&EntityInfo> =
            collected.entities.iter().filter(wanted).collect();
        let from = asked.text("from");
        let paged = self.pointing("collection", |listing| {
            listing
                .page(&found, |e| &e.entity_id, &from, limit)
                .map(|page| page.map(|page| (page.items, page.next)))
                .map_err(|e| unpaged(e.to_string()))
        })??;
        let Some((items, next)) = paged else {
            return Err(Denied::new(
                codes::STS_OIDFED_0059,
                "from is not, or no longer, a pointer this entity returned \
                 as next.",
                "page_not_found",
                404,
            ));
        };
        let entity_claims = asked.some("entity_claims");
        let ui_claims = asked.some("ui_claims");
        let entities: Vec<Json> = items
            .iter()
            .map(|e| shaped(e, &types, &entity_claims, &ui_claims))
            .collect();
        let mut body = Object::new();
        body.insert("entities".to_string(), json!(entities));
        body.insert(
            "last_updated".to_string(),
            js::num((collected.crawled_ms / 1000.0).floor()),
        );
        if let Some(next) = next {
            body.insert("next".to_string(), json!(next));
        }
        Ok(Json::Object(body))
    }

    /// Why the crawl job cannot run now, or ''.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn crawl_off(&self) -> &'static str {
        if self.host.has_pinned_base(&self.realm) {
            ""
        } else {
            "needs global.publicBaseUrl: a job has no request to take the \
             realm's Entity Identifier from — Crawl now on /admin/oidfed uses \
             the administrator's"
        }
    }

    /// The kept crawl, for the console page and the API.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn collection_view(&self) -> Json {
        let register = self.register();
        let kept = register.entries(Kind::Collection).next();
        self.crawl_view(kept.map_or(&Json::Null, |entry| &entry.data))
    }

    /// The same of a crawl that was just made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn crawl_view(&self, kept: &Json) -> Json {
        let crawl = Some(kept).filter(|kept| kept.is_object()).map(|kept| {
            let entities = kept.get("entities").and_then(Json::as_array);
            json!({
                "entityId": kept["entityId"],
                "forThisIdentifier":
                    field(kept, "entityId") == self.entity_id(),
                "crawledAt": iso_of(count(kept, "crawledAt")),
                "entities": entities.map_or(0, Vec::len),
                "truncated": js::truthy_opt(kept.get("truncated")),
                "problems":
                    kept.get("problems").cloned().unwrap_or(json!([])),
            })
        });
        json!({
            "crawl": crawl,
            "crawlEveryS": self.host.setting(&self.realm,
                                             "oidfed.collectionCrawlS"),
            "jobOff": self.crawl_off(),
        })
    }
}

fn note(problems: &mut Vec<String>, problem: String) {
    if problems.len() < MAX_PROBLEMS {
        problems.push(problem);
    }
}
