// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LISTINGS OF A REALM'S SUBORDINATES: the plain one of section 8.2
//! (`oidfed/oidfed.ts`) and the Extended Subordinate Listing, draft 03
//! (`oidfed/extended_listing.ts`) — filtered and paged, with what a consumer
//! would otherwise fetch one statement at a time.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};

use crate::entity::{Entity, Fact, Subordinate};
use crate::entity_statement::DEFINED_CLAIMS;
use crate::page_pointer::{order, Listing};
use crate::refused::Denied;
use crate::text::field;

/// A request's parameters, in order, each as often as it was given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Params(pub Vec<(String, String)>);

impl Params {
    /// Every value of one, the empty ones included.
    // A hot path, read per parameter; no span.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(one, _)| one == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every value that says something.
    // A hot path, read per parameter; no span.
    pub fn some(&self, name: &str) -> Vec<String> {
        self.all(name)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// The values of one, joined as JavaScript reads a repeated one for a
    /// text.
    // A hot path, read per parameter; no span.
    pub fn text(&self, name: &str) -> String {
        self.all(name).collect::<Vec<_>>().join(",")
    }

    /// The one value: `Ok(None)` where there is none, and `Err` where it
    /// was given more than once.
    fn single(&self, name: &str) -> Result<Option<&str>, ()> {
        let mut all = self
            .0
            .iter()
            .filter(|(one, _)| one == name)
            .map(|(_, value)| value.as_str());
        match (all.next(), all.next()) {
            (found, None) => Ok(found),
            _ => Err(()),
        }
    }

    fn truth(&self, name: &str) -> Result<Option<bool>, ()> {
        match self.single(name)? {
            None => Ok(None),
            Some("true") => Ok(Some(true)),
            Some("false") => Ok(Some(false)),
            Some(_) => Err(()),
        }
    }

    /// A NumericDate of at most twelve digits.
    fn time(&self, name: &str) -> Result<Option<f64>, ()> {
        let Some(text) = self.single(name)? else {
            return Ok(None);
        };
        let digits = (1..=12).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_digit());
        if digits {
            Ok(Some(js::number_of_text(text)))
        } else {
            Err(())
        }
    }

    /// Every value of a parameter that may be repeated or hold several
    /// between commas or spaces, each once.
    fn values(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for value in self.all(name) {
            for part in value.split(|c: char| c == ',' || js::is_space(c)) {
                if !part.is_empty() && !out.iter().any(|one| one == part) {
                    out.push(part.to_string());
                }
            }
        }
        out
    }
}

/// A `limit`: a positive integer of at most nine digits.
// A hot path, read many times to an answer; no span.
pub(crate) fn limit_of(text: &str) -> Option<usize> {
    let whole = (1..=9).contains(&text.len())
        && !text.starts_with('0')
        && text.bytes().all(|b| b.is_ascii_digit());
    whole.then(|| text.parse().ok()).flatten()
}

fn has_all(held: &[String], wanted: &[String]) -> bool {
    wanted.iter().all(|one| held.contains(one))
}

fn put(out: &mut Object, name: &str, value: Json) {
    out.insert(name.to_string(), value);
}

impl Entity {
    /// The entity as the owner of a listing's page pointers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn pointing<R>(
        &self,
        endpoint: &str,
        f: impl FnOnce(&Listing<'_>) -> R,
    ) -> Result<R, Denied> {
        let secrets = self.host.page_secrets().map_err(unpaged)?;
        Ok(f(&Listing {
            secrets: &secrets,
            realm: &self.realm,
            endpoint,
        }))
    }

    /// The subordinates whose types and place match, described only where
    /// the question needs it: a realm's description is its signed
    /// configuration.
    async fn matching(
        &self,
        types: &[String],
        intermediate: Option<bool>,
    ) -> Vec<(Subordinate, Option<Fact>)> {
        let describe = !types.is_empty() || intermediate.is_some();
        let mut out = Vec::new();
        for one in self.active_subordinates() {
            if !describe {
                out.push((one, None));
                continue;
            }
            let fact = self.described(one.clone()).await;
            if has_all(&fact.entity_types, types)
                && intermediate.is_none_or(|it| fact.intermediate == it)
            {
                out.push((one, Some(fact)));
            }
        }
        out
    }

    fn holds_a_mark(&self, kind: &str, sub: &str) -> bool {
        !self.valid_issued(kind, Some(sub)).is_empty()
    }

    /// The subordinate listing (8.2).
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub async fn listing(&self, asked: &Params) -> Result<Json, Denied> {
        let (Ok(marked), Ok(intermediate)) =
            (asked.truth("trust_marked"), asked.truth("intermediate"))
        else {
            return Err(Denied::new(
                codes::STS_OIDFED_0044,
                "trust_marked and intermediate are true or false (8.2.1).",
                "invalid_request",
                400,
            ));
        };
        let types = asked.some("entity_type");
        let kind = asked.text("trust_mark_type");
        let by_mark = marked == Some(true) || !kind.is_empty();
        let found = self.matching(&types, intermediate).await;
        let out: Vec<Json> = found
            .into_iter()
            .map(|(one, _)| one.entity_id)
            .filter(|id| !by_mark || self.holds_a_mark(&kind, id))
            .map(Json::from)
            .collect();
        Ok(Json::Array(out))
    }

    /// The Extended Subordinate Listing's answer.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub async fn extended_listing(
        &self,
        asked: &Params,
    ) -> Result<Json, Denied> {
        let bad = |why: &str| {
            Denied::new(codes::STS_OIDFED_0060, why, "invalid_request", 400)
        };
        let cap = self.whole("oidfed.listPageMax", 1);
        let limit = match asked.single("limit") {
            Ok(None) => Some(cap),
            Ok(Some(text)) => limit_of(text).map(|limit| limit.min(cap)),
            Err(()) => None,
        };
        let Some(limit) = limit else {
            return Err(bad(
                "limit is a positive integer (draft 03, table 1).",
            ));
        };
        let (Ok(after), Ok(before)) =
            (asked.time("updated_after"), asked.time("updated_before"))
        else {
            return Err(bad(
                "updated_after and updated_before are NumericDates (draft 03, \
                 table 1).",
            ));
        };
        let (Ok(audit), Ok(marked), Ok(intermediate)) = (
            asked.truth("audit_timestamps"),
            asked.truth("trust_marked"),
            asked.truth("intermediate"),
        ) else {
            return Err(bad(
                "audit_timestamps, trust_marked and intermediate are true or \
                 false.",
            ));
        };
        let kinds = asked.values("trust_mark_type");
        let claims = asked.values("claims");
        let types = asked.values("entity_type");
        let mut rows = Vec::new();
        for (one, fact) in self.matching(&types, intermediate).await {
            let id = &one.entity_id;
            if marked == Some(true) && !self.holds_a_mark("", id)
                || !kinds.is_empty()
                    && !kinds.iter().any(|kind| self.holds_a_mark(kind, id))
            {
                continue;
            }
            let times = self.audit_times(&one);
            if after.is_some_and(|after| times.1 < after)
                || before.is_some_and(|before| times.1 > before)
            {
                continue;
            }
            rows.push((one, fact, times));
        }
        rows.sort_by(|a, b| order(&a.0.entity_id, &b.0.entity_id));
        let from = asked.text("from");
        let paged = self.pointing("extended-list", |listing| {
            listing
                .page(&rows, |row| &row.0.entity_id, &from, limit)
                .map(|page| page.map(|page| (page.items, page.next)))
                .map_err(|e| unpaged(e.to_string()))
        })??;
        let Some((items, next)) = paged else {
            return Err(Denied::new(
                codes::STS_OIDFED_0059,
                "from is not a pointer this entity returned as next (draft \
                 03, table 1).",
                "page_not_found",
                404,
            ));
        };
        let timed = audit == Some(true) || after.is_some() || before.is_some();
        let mut out = Vec::new();
        for (one, fact, (registered, updated)) in items {
            let mut row = Object::new();
            put(&mut row, "id", json!(one.entity_id));
            if timed {
                put(&mut row, "registered", js::num(*registered));
                put(&mut row, "updated", js::num(*updated));
            }
            self.add_claims(&mut row, one, fact.as_ref(), &claims).await;
            out.push(Json::Object(row));
        }
        let mut body = Object::new();
        put(&mut body, "immediate_subordinate_entities", json!(out));
        if let Some(next) = next {
            put(&mut body, "next", json!(next));
        }
        Ok(Json::Object(body))
    }

    async fn add_claims(
        &self,
        row: &mut Object,
        one: &Subordinate,
        fact: Option<&Fact>,
        claims: &[String],
    ) {
        if claims.is_empty() {
            return;
        }
        let statement =
            self.subordinate_claims(&one.entity_id).unwrap_or_default();
        for name in claims {
            match name.as_str() {
                "id" | "registered" | "updated" => {}
                "subordinate_statement" => {
                    let signed =
                        self.subordinate_statement(&one.entity_id).await;
                    if let Ok(signed) = signed {
                        put(row, name, json!(signed.jwt));
                    }
                }
                "trust_marks" => {
                    let marks = match fact {
                        Some(fact) => self.marks_of(fact),
                        None => {
                            self.marks_of(&self.described(one.clone()).await)
                        }
                    };
                    if !marks.is_empty() {
                        put(row, name, json!(marks));
                    }
                }
                _ if DEFINED_CLAIMS.contains(&name.as_str()) => {
                    if let Some(value) = statement.get(name) {
                        put(row, name, value.clone());
                    }
                }
                _ => {}
            }
        }
    }

    /// The marks this realm issued a subordinate, and those a realm of this
    /// service carries.
    fn marks_of(&self, fact: &Fact) -> Vec<Json> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        let mut add = |kind: String, jwt: String| {
            if !jwt.is_empty() && seen.insert(jwt.clone()) {
                out.push(json!({ "trust_mark_type": kind,
                                 "trust_mark": jwt }));
            }
        };
        let issued = self.valid_issued("", Some(&fact.subordinate.entity_id));
        for mark in &issued {
            add(field(mark, "type"), field(mark, "jwt"));
        }
        let carried = fact
            .configuration
            .as_ref()
            .and_then(|claims| claims.get("trust_marks"))
            .and_then(Json::as_array);
        for mark in carried.into_iter().flatten() {
            add(field(mark, "trust_mark_type"), field(mark, "trust_mark"));
        }
        out
    }
}

// A hot path, read many times to an answer; no span.
pub(crate) fn unpaged(why: String) -> Denied {
    Denied::new(
        codes::STS_OIDFED_0050,
        format!("the page could not be made: {why}"),
        "server_error",
        500,
    )
}
