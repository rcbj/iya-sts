// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RESOLVING AN ENTITY FROM A REALM (`oidfed/oidfed.ts`): the walk over
//! what the realm may ask, the Trust Marks its anchor's federation trusts,
//! what is kept of it, and the signed resolve response (OpenID Federation
//! 1.1, sections 7.3, 8.3 and 10).

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};

use crate::entity::{Anchor, Entity, MarkStatus, Signed};
use crate::entity_statement::{decode, iso_of, typ};
use crate::properties::MAX_MARKS;
use crate::refused::{Denied, Refused};
use crate::text::{as_object, field};
use crate::trust_chain::{
    validate_trust_mark, Broken, Chain, Clock, Fetched, Given, Limits,
    LocalEntity, MarkContext, Obtained, Resolver, Sources, Step, TrustAnchor,
    Walk,
};

/// A Trust Mark of a resolved subject that its federation trusts.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedMark {
    pub kind: Json,
    pub jwt: String,
    pub exp: Option<f64>,
}

impl VerifiedMark {
    // A hot path, two members; no span.
    pub fn as_claim(&self) -> Json {
        json!({ "trust_mark_type": self.kind, "trust_mark": self.jwt })
    }
}

/// A resolution, as it is kept and answered.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolution {
    pub chain: Chain,
    pub marks: Vec<VerifiedMark>,
}

impl Resolution {
    /// The least of the chain's end and the marks', in seconds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ends_s(&self) -> f64 {
        self.marks
            .iter()
            .filter_map(|mark| mark.exp)
            .fold(self.chain.exp, f64::min)
    }

    /// The resolution as the page and the API show it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self) -> Json {
        let link = |claims: &Json| {
            json!({ "iss": claims["iss"], "sub": claims["sub"],
                    "exp": claims["exp"] })
        };
        let kinds: Vec<&Json> =
            self.marks.iter().map(|mark| &mark.kind).collect();
        json!({
            "subject": self.chain.subject, "anchor": self.chain.anchor,
            "expiresAt": iso_of(self.chain.exp * 1000.0).unwrap_or_default(),
            "chain": self.chain.claims.iter().map(link).collect::<Vec<_>>(),
            "metadata": self.chain.metadata, "trustMarks": kinds,
        })
    }
}

/// What a walk asks of a realm.
pub(crate) struct Reach {
    entity: Entity,
    /// Whether it may fetch from other entities; never for a caller nobody
    /// authenticated (18.1).
    discover: bool,
}

struct Local(Entity);

impl LocalEntity for Local {
    // A step of a walk; the calls it makes carry the spans.
    fn configuration(&self) -> Step<'_, Option<String>> {
        Box::pin(async {
            self.0.configuration().await.ok().map(|signed| signed.jwt)
        })
    }

    // A step of a walk; the calls it makes carry the spans.
    fn subordinate_statement<'a>(
        &'a self,
        sub: &'a str,
    ) -> Step<'a, Option<String>> {
        Box::pin(async move {
            let signed = self.0.subordinate_statement(sub).await;
            signed.ok().map(|signed| signed.jwt)
        })
    }
}

impl Sources for Reach {
    // A step of a walk; no span.
    fn fetch(&self, url: String, accept: &'static str) -> Step<'_, Fetched> {
        if self.discover {
            return Box::pin(self.entity.fetch(url, accept));
        }
        Box::pin(std::future::ready(Fetched {
            why: "this resolution may not fetch from other entities (an \
                  unauthenticated resolve answers only from what is already \
                  resolved, 18.1)"
                .to_string(),
            ..Fetched::default()
        }))
    }

    // A step of a walk; no span.
    fn local<'a>(
        &'a self,
        entity_id: &'a str,
    ) -> Step<'a, Option<Arc<dyn LocalEntity>>> {
        let found = self.entity.local(entity_id);
        Box::pin(std::future::ready(found.map(|entity| {
            let local: Arc<dyn LocalEntity> = Arc::new(Local(entity));
            local
        })))
    }

    // A step of a walk; no span.
    fn work(
        &self,
        job: Box<dyn FnOnce() + Send>,
    ) -> Step<'_, Result<(), String>> {
        self.entity.host.work(job)
    }

    // Three settings; no span.
    fn limits(&self) -> Limits {
        Limits {
            hints: self.entity.whole("oidfed.maxAuthorityHints", 1),
            depth: self.entity.whole("oidfed.maxChainDepth", 2),
            fetches: self.entity.whole("oidfed.maxFetchesPerResolution", 1),
        }
    }

    // A clock; no span.
    fn now_s(&self) -> f64 {
        self.entity.now_s()
    }

    // A setting; no span.
    fn skew_s(&self) -> f64 {
        self.entity.number("oidfed.clockSkewS", 0.0)
    }
}

impl Reach {
    // A hot path, read many times to an answer; no span.
    pub(crate) fn of(entity: &Entity, discover: bool) -> Reach {
        Reach {
            entity: entity.clone(),
            discover,
        }
    }

    // A hot path, read many times to an answer; no span.
    pub(crate) fn clock(&self) -> Clock {
        Clock {
            now_s: self.now_s(),
            skew_s: self.skew_s(),
        }
    }

    /// CPU work, off this thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn off<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refused> {
        Resolver { sources: self }.off(job).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn configuration_of(
        &self,
        entity_id: &str,
    ) -> Result<Arc<Obtained>, String> {
        Resolver { sources: self }
            .configuration_of(entity_id, &mut Walk::default())
            .await
            .map_err(|e| e.why)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn resolve(
        &self,
        entity_id: &str,
        anchors: &[TrustAnchor],
        given: Given<'_>,
        walk: &mut Walk,
    ) -> Result<Chain, Broken> {
        Resolver { sources: self }
            .resolve(entity_id, anchors, given, walk)
            .await
    }

    /// The keys a Trust Mark's issuer signs with: the anchor's own, or
    /// those its chain to the same anchor vouches for.
    async fn issuer_jwks(
        &self,
        issuer: &str,
        anchor: &TrustAnchor,
        walk: &mut Walk,
    ) -> Option<Json> {
        if issuer == anchor.entity_id {
            return Some(anchor.jwks.clone());
        }
        let anchors = std::slice::from_ref(anchor);
        self.resolve(issuer, anchors, Given::default(), walk)
            .await
            .ok()?
            .vouched_jwks()
            .cloned()
    }

    /// The Trust Marks of a resolved subject that the anchor's federation
    /// trusts (7.3, 8.3.2), at most [`MAX_MARKS`] of them looked at.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn verified_marks(
        &self,
        chain: &Chain,
        anchor: &TrustAnchor,
        walk: &mut Walk,
    ) -> Vec<VerifiedMark> {
        let marks = chain
            .claims
            .first()
            .and_then(|subject| subject.get("trust_marks"))
            .and_then(Json::as_array)
            .filter(|marks| !marks.is_empty());
        let (Some(marks), Some(last)) = (marks, chain.claims.last()) else {
            return Vec::new();
        };
        let anchor_claims = if last["iss"] == last["sub"] {
            last.clone()
        } else {
            Resolver { sources: self }
                .configuration_of(&anchor.entity_id, walk)
                .await
                .map_or_else(|_| json!({}), |found| found.claims.clone())
        };
        let own = self.entity.entity_id();
        let mut out = Vec::new();
        for mark in marks.iter().take(MAX_MARKS) {
            let jwt = field(mark, "trust_mark");
            let Ok(read) = decode(&jwt) else {
                continue;
            };
            let issuer = field(&read.claims, "iss");
            let Some(jwks) = self.issuer_jwks(&issuer, anchor, walk).await
            else {
                continue;
            };
            let (text, subject) = (jwt.clone(), chain.subject.clone());
            let (claims, clock) = (anchor_claims.clone(), self.clock());
            let valid = self
                .off(move || {
                    let context = MarkContext {
                        subject: &subject,
                        anchor_claims: &claims,
                        issuer_jwks: &jwks,
                        federation_trusted: true,
                    };
                    validate_trust_mark(&text, &context, clock).is_ok()
                })
                .await
                .unwrap_or(false);
            // A mark this realm issued is judged by its register too.
            let ours = issuer == own;
            if !valid
                || ours
                    && self.entity.mark_status(&jwt) != Some(MarkStatus::Active)
            {
                continue;
            }
            out.push(VerifiedMark {
                kind: mark["trust_mark_type"].clone(),
                jwt,
                exp: read.claims.get("exp").and_then(Json::as_f64),
            });
        }
        out
    }
}

fn key_of(sub: &str, anchor: &str) -> String {
    format!("{sub} {anchor}")
}

// A hot path, read many times to an answer; no span.
/// Whether a Trust Anchor is known by no key.
fn is_bare(anchor: &Anchor) -> bool {
    let keys = anchor.trusted.jwks.get("keys").and_then(Json::as_array);
    keys.is_none_or(Vec::is_empty)
}

impl Entity {
    /// The Trust Anchors a chain is checked against. A realm of this
    /// service that has no key yet is given its first one here: made while
    /// the chain is built, it would sign what these anchors do not know.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) async fn trusted_anchors(&self) -> Vec<TrustAnchor> {
        let mut anchors = self.anchors();
        let mut made = false;
        for one in anchors.iter().filter(|one| is_bare(one)) {
            if let Some(realm) = &one.local_realm {
                made |= self.host.signer(realm).await.is_some();
            }
        }
        if made {
            anchors = self.anchors();
        }
        anchors.into_iter().map(|one| one.trusted).collect()
    }

    /// An entity resolved to one of the anchors named, or of the realm's
    /// where none is: kept while its chain lives, and walked for otherwise.
    /// `discover` is whether the walk may fetch from other entities.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn resolve(
        &self,
        sub: &str,
        anchor_ids: &[String],
        discover: bool,
    ) -> Result<Arc<Resolution>, Denied> {
        let mut anchors = self.trusted_anchors().await;
        if !anchor_ids.is_empty() {
            anchors.retain(|one| anchor_ids.contains(&one.entity_id));
        }
        if anchors.is_empty() {
            let named = match anchor_ids {
                [] => "the anchors".to_string(),
                some => some.join(", "),
            };
            return Err(Denied::new(
                codes::STS_OIDFED_0035,
                format!(
                    "none of {named} is a Trust Anchor this realm is \
                     configured with."
                ),
                "invalid_trust_anchor",
                404,
            ));
        }
        let at = self.now_ms();
        let generation = self.host.generation(&self.realm);
        for anchor in &anchors {
            let key = key_of(sub, &anchor.entity_id);
            if let Some(kept) = self.host.remembered(&self.realm, &key) {
                return Ok(kept);
            }
        }
        let reach = Reach::of(self, discover);
        let mut walk = Walk::default();
        let chain = reach
            .resolve(sub, &anchors, Given::default(), &mut walk)
            .await
            .map_err(|broken| self.unresolved(sub, broken, discover))?;
        let marks =
            match anchors.iter().find(|one| one.entity_id == chain.anchor) {
                Some(anchor) => {
                    reach.verified_marks(&chain, anchor, &mut walk).await
                }
                None => Vec::new(),
            };
        let cap_ms = self.number("oidfed.resolveCacheS", 0.0) * 1000.0;
        let expires_ms = (chain.exp * 1000.0).min(at + cap_ms);
        let key = key_of(sub, &chain.anchor);
        let kept = Arc::new(Resolution { chain, marks });
        if expires_ms > at {
            self.host.remember(
                &self.realm,
                &key,
                kept.clone(),
                expires_ms,
                &generation,
            );
        }
        Ok(kept)
    }

    fn unresolved(&self, sub: &str, broken: Broken, discover: bool) -> Denied {
        if discover || self.local(sub).is_some() {
            return Denied::new(broken.code, broken.why, broken.error, 400);
        }
        Denied::new(
            codes::STS_OIDFED_0036,
            format!(
                "{sub} has not been resolved by this entity, and an \
                 unauthenticated resolve request does not start one (18.1). \
                 {}",
                broken.why
            ),
            "not_found",
            404,
        )
    }

    /// The signed resolve response (8.3.2), from what is kept or this
    /// service answers itself.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn resolve_response(
        &self,
        sub: &str,
        anchor_ids: &[String],
        entity_types: &[String],
    ) -> Result<Signed, Denied> {
        if sub.is_empty() || anchor_ids.is_empty() {
            return Err(Denied::new(
                codes::STS_OIDFED_0034,
                "sub and trust_anchor are required (8.3.1).",
                "invalid_request",
                400,
            ));
        }
        let got = self.resolve(sub, anchor_ids, false).await?;
        let signer = self.signer().await?;
        let mut metadata: Object = got.chain.metadata.clone();
        metadata.retain(|kind, _| {
            entity_types.is_empty() || entity_types.contains(kind)
        });
        let mut claims = as_object(json!({
            "iss": self.entity_id(), "sub": sub,
            "iat": js::num(self.now_s()), "exp": js::num(got.ends_s()),
            "metadata": metadata, "trust_chain": got.chain.jwts,
        }));
        if !got.marks.is_empty() {
            let marks = got.marks.iter().map(VerifiedMark::as_claim);
            claims.insert("trust_marks".to_string(), marks.collect());
        }
        self.signed(claims, typ::RESOLVE_RESPONSE, &signer).await
    }
}
