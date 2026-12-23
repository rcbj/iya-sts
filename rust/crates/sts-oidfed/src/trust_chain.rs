// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/trust_chain.ts`: Trust Chains (OpenID Federation 1.1, sections 4
//! and 10) and the Trust Marks they carry (7.3) — a chain validated, one
//! assembled by walking `authority_hints` towards a configured Trust Anchor,
//! and the subject's metadata resolved through it.
//!
//! **EVERY STEP A REMOTE DOCUMENT CAN ASK FOR IS COUNTED.** The hints
//! followed, the depth, the fetches, and — this port's own — the steps of
//! the walk and the chains it assembles, because a step answered from
//! memory costs no fetch.
//!
//! The walk awaits its fetches and holds nothing meanwhile. Checking what
//! was fetched is CPU work and goes to [`Sources::work`], which the runtime
//! answers from its crypto threads.
//!
//! Beside Node: the shortest chain is looked for shortest first, and the
//! checking stops at the first that is valid, which is the one Node picks.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};
use url::Url;

use crate::entity_statement::{
    self as statement, configuration_url_of, decode, hints_of, is_endpoint_url,
    is_entity_id, time_problem, typ, validate_claims, Checks,
};
use crate::metadata_policy;
use crate::properties::{
    MAX_CHAINS, MAX_PRESENTED_STATEMENTS, MAX_PROBLEMS, MAX_STEPS,
};
use crate::refused::Refused;
use crate::text::said;

const STATEMENT_TYPE: &str = "application/entity-statement+jwt";

/// What an asynchronous step answers with.
pub type Step<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A configured Trust Anchor, and the keys it is trusted by.
#[derive(Clone, Debug, PartialEq)]
pub struct TrustAnchor {
    pub entity_id: String,
    pub jwks: Json,
}

/// What a fetch came to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fetched {
    pub ok: bool,
    /// 0 for no answer.
    pub status: u16,
    pub body: String,
    pub content_type: String,
    pub why: String,
}

/// An entity this process answers for itself: a realm of its own.
pub trait LocalEntity: Send + Sync {
    fn configuration(&self) -> Step<'_, Option<String>>;
    fn subordinate_statement<'a>(
        &'a self,
        sub: &'a str,
    ) -> Step<'a, Option<String>>;
}

/// How far a walk may go: the settings `oidfed.maxAuthorityHints`,
/// `oidfed.maxChainDepth` and `oidfed.maxFetchesPerResolution`.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub hints: usize,
    pub depth: usize,
    pub fetches: usize,
}

/// What a walk asks of the service it runs in.
pub trait Sources: Send + Sync {
    /// A document at a URL somebody else chose, within the outbound rules.
    fn fetch(&self, url: String, accept: &'static str) -> Step<'_, Fetched>;
    fn local<'a>(
        &'a self,
        entity_id: &'a str,
    ) -> Step<'a, Option<Arc<dyn LocalEntity>>>;
    /// Runs CPU work off the thread that awaits it. The error is why it
    /// could not be run.
    fn work(
        &self,
        job: Box<dyn FnOnce() + Send>,
    ) -> Step<'_, Result<(), String>>;
    fn limits(&self) -> Limits;
    fn now_s(&self) -> f64;
    fn skew_s(&self) -> f64;
}

/// Why a chain is none: the code, the sentence, and the federation error
/// a caller is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    pub code: ErrorCode,
    pub why: String,
    pub error: &'static str,
}

impl Broken {
    // Built for every chain refused; no span.
    fn new(code: ErrorCode, why: impl Into<String>) -> Broken {
        Broken {
            code,
            why: why.into(),
            error: "invalid_trust_chain",
        }
    }

    fn within(what: &str, from: Refused) -> Broken {
        Broken::new(from.code, format!("{what}: {}", from.why))
    }
}

/// A chain that was validated.
#[derive(Clone, Debug, PartialEq)]
pub struct Chain {
    pub jwts: Vec<String>,
    /// The claims, in chain order.
    pub claims: Vec<Json>,
    pub subject: String,
    pub anchor: String,
    /// The least `exp`, in seconds.
    pub exp: f64,
    pub metadata: Object,
    pub policy: Object,
}

impl Chain {
    /// The subject's keys as its Immediate Superior vouches for them, or
    /// none for a chain that is the subject's own configuration.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn vouched_jwks(&self) -> Option<&Json> {
        self.claims.get(1).and_then(|one| one.get("jwks"))
    }
}

impl From<Refused> for Broken {
    // A conversion; no span.
    fn from(refused: Refused) -> Broken {
        Broken::new(refused.code, refused.why)
    }
}

fn anchor_for<'a>(
    anchors: &'a [TrustAnchor],
    entity_id: &str,
) -> Option<&'a TrustAnchor> {
    anchors.iter().find(|one| one.entity_id == entity_id)
}

/// The clock a chain is validated by.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub now_s: f64,
    pub skew_s: f64,
}

/// A Trust Chain validated (4, 10.2): every check of 10.2, then the
/// constraints (6.2) and the subject's resolved metadata (6.1). `audience`
/// is the OP an Explicit Registration request's first statement must name.
///
/// CPU work, a signature or two to a statement.
#[tracing::instrument(level = "debug", skip_all)]
pub fn validate(
    jwts: &[String],
    anchors: &[TrustAnchor],
    clock: Clock,
    audience: Option<&str>,
) -> Result<Chain, Broken> {
    let shape = |why: String| Broken::new(codes::STS_OIDFED_0020, why);
    if jwts.is_empty() {
        return Err(shape(
            "a Trust Chain is a non-empty array of Entity Statements (4)."
                .to_string(),
        ));
    }
    if jwts.len() > MAX_PRESENTED_STATEMENTS {
        return Err(shape(format!(
            "a Trust Chain of {} statements is longer than the \
             {MAX_PRESENTED_STATEMENTS} this service reads.",
            jwts.len()
        )));
    }
    let mut claims: Vec<Json> = Vec::with_capacity(jwts.len());
    for (j, jwt) in jwts.iter().enumerate() {
        claims.push(read_statement(j, jwt, clock, audience)?);
    }
    let iss = |j: usize| said(claims[j].get("iss"));
    let sub = |j: usize| said(claims[j].get("sub"));
    let last = claims.len() - 1;
    if iss(0) != sub(0) {
        return Err(shape(
            "a Trust Chain begins with its subject's Entity Configuration \
             (iss == sub, 10.2)."
                .to_string(),
        ));
    }
    if let Some(j) = (1..last).find(|j| iss(*j) == sub(*j)) {
        return Err(shape(format!(
            "statement {j} is an Entity Configuration in the middle of a \
             chain."
        )));
    }
    if let Some(j) = (0..last).find(|j| iss(*j) != sub(j + 1)) {
        return Err(Broken::new(
            codes::STS_OIDFED_0021,
            format!(
                "statement {j} was issued by {} and the next is about {} \
                 (10.2).",
                iss(j),
                sub(j + 1)
            ),
        ));
    }
    if last >= 1 && iss(1) != sub(1) && !hints_of(&claims[0]).contains(&iss(1))
    {
        return Err(Broken::new(
            codes::STS_OIDFED_0023,
            format!(
                "{} is not among {}'s authority_hints (3.2).",
                iss(1),
                sub(0)
            ),
        ));
    }
    let anchor_id = iss(last);
    let Some(anchor) = anchor_for(anchors, &anchor_id) else {
        return Err(Broken {
            error: "invalid_trust_anchor",
            ..Broken::new(
                codes::STS_OIDFED_0022,
                format!(
                    "the chain ends at {anchor_id}, which is not a Trust \
                     Anchor this realm is configured with (10.2)."
                ),
            )
        });
    };
    let signed = |jwt: &str, jwks: Option<&Json>, what: &str| {
        statement::verify(jwt, jwks, typ::ENTITY_STATEMENT)
            .map(|_| ())
            .map_err(|e| Broken::within(what, e))
    };
    signed(
        &jwts[0],
        claims[0].get("jwks"),
        &format!("{}'s Entity Configuration", sub(0)),
    )?;
    for j in 0..last {
        signed(
            &jwts[j],
            claims[j + 1].get("jwks"),
            &format!(
                "statement {j} against the keys statement {} names",
                j + 1
            ),
        )?;
    }
    signed(
        &jwts[last],
        Some(&anchor.jwks),
        &format!("the last statement against {anchor_id}'s configured keys"),
    )?;
    metadata_policy::check_constraints(&claims).map_err(Broken::from)?;
    let resolved =
        metadata_policy::resolved_metadata(&claims).map_err(|e| Broken {
            error: "invalid_metadata",
            ..Broken::new(e.code, e.why)
        })?;
    let exp = claims
        .iter()
        .filter_map(|one| one.get("exp").and_then(Json::as_f64))
        .fold(f64::INFINITY, f64::min);
    Ok(Chain {
        jwts: jwts.to_vec(),
        subject: sub(0),
        anchor: anchor_id,
        exp,
        metadata: resolved.metadata,
        policy: resolved.policy,
        claims,
    })
}

fn read_statement(
    j: usize,
    jwt: &str,
    clock: Clock,
    audience: Option<&str>,
) -> Result<Json, Broken> {
    let what = format!("statement {j}");
    let read = decode(jwt).map_err(|e| Broken::within(&what, e))?;
    let kind = read.header.get("typ");
    if kind.and_then(Json::as_str) != Some(typ::ENTITY_STATEMENT) {
        return Err(Broken::new(
            codes::STS_OIDFED_0011,
            format!(
                "statement {j} is typed \"{}\", not an Entity Statement.",
                said(kind)
            ),
        ));
    }
    if ["trust_chain", "peer_trust_chain"]
        .iter()
        .any(|name| read.header.contains_key(*name))
    {
        return Err(Broken::new(
            codes::STS_OIDFED_0020,
            format!(
                "statement {j} carries a trust_chain header, which an Entity \
                 Statement may not (4.3, 4.4)."
            ),
        ));
    }
    validate_claims(
        &read.claims,
        &Checks {
            now_s: clock.now_s,
            skew_s: clock.skew_s,
            understood: &[],
            audience: audience.filter(|_| j == 0),
        },
    )
    .map_err(|e| Broken::within(&what, e))?;
    Ok(read.claims)
}

/// A statement that was obtained and verified.
#[derive(Clone, Debug, PartialEq)]
pub struct Obtained {
    pub jwt: String,
    pub claims: Json,
}

type Known = Result<Arc<Obtained>, Refused>;

/// What one resolution has seen and spent. The Trust Marks of a resolved
/// subject are looked up with the same one, so that they share its memory
/// and its budget.
#[derive(Debug, Default)]
pub struct Walk {
    seen: HashMap<String, Known>,
    fetches: usize,
    steps: usize,
    exhausted: bool,
}

/// One resolution's own part of a walk.
#[derive(Default)]
struct Search {
    problems: Vec<String>,
    chains: Vec<Vec<String>>,
}

impl Search {
    fn note(&mut self, problem: String) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(problem);
        }
    }
}

/// What a resolution was handed rather than left to fetch.
#[derive(Clone, Copy, Debug, Default)]
pub struct Given<'a> {
    /// The subject's Entity Configuration.
    pub configuration: Option<&'a str>,
    pub audience: Option<&'a str>,
}

/// The resolver, over what it asks of the service.
pub struct Resolver<'a> {
    pub sources: &'a dyn Sources,
}

impl Resolver<'_> {
    fn clock(&self) -> Clock {
        Clock {
            now_s: self.sources.now_s(),
            skew_s: self.sources.skew_s(),
        }
    }

    /// CPU work, off this thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn off<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refused> {
        let slot = Arc::new(Mutex::new(None));
        let into = slot.clone();
        let ran = self
            .sources
            .work(Box::new(move || {
                let made = job();
                *into.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(made);
            }))
            .await;
        let made = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        match (ran, made) {
            (Ok(()), Some(made)) => Ok(made),
            (ran, _) => Err(Refused::new(
                codes::STS_OIDFED_0027,
                format!(
                    "the statement could not be checked: {}.",
                    ran.err().unwrap_or_else(|| "it did not end".to_string())
                ),
            )),
        }
    }

    /// An entity's Entity Configuration, verified by its own keys (9, 3.2):
    /// in process for this service's own realms, fetched otherwise, and out
    /// of the walk's memory where it is there.
    #[tracing::instrument(level = "debug", skip(self, walk))]
    pub async fn configuration_of(
        &self,
        entity_id: &str,
        walk: &mut Walk,
    ) -> Known {
        let key = format!("ec {entity_id}");
        if let Some(known) = walk.seen.get(&key) {
            return known.clone();
        }
        let got = if is_entity_id(entity_id) {
            self.obtained_configuration(entity_id, walk).await
        } else {
            Err(Refused::new(
                codes::STS_OIDFED_0024,
                format!("\"{entity_id}\" is not an Entity Identifier."),
            ))
        };
        let known = got.map(Arc::new);
        walk.seen.insert(key, known.clone());
        known
    }

    async fn obtained_configuration(
        &self,
        entity_id: &str,
        walk: &mut Walk,
    ) -> Result<Obtained, Refused> {
        let url = configuration_url_of(entity_id);
        let jwt = self.obtain(url, entity_id, None, walk).await?;
        let (clock, id) = (self.clock(), entity_id.to_string());
        self.off(move || checked_configuration(jwt, &id, clock))
            .await?
    }

    /// The Subordinate Statement a superior makes about an entity, from the
    /// fetch endpoint its verified configuration names (8.1).
    #[tracing::instrument(level = "debug", skip(self, superior, walk))]
    pub async fn subordinate_statement_of(
        &self,
        superior: &Obtained,
        sub: &str,
        walk: &mut Walk,
    ) -> Known {
        let issuer = said(superior.claims.get("iss"));
        let key = format!("ss {issuer} {sub}");
        if let Some(known) = walk.seen.get(&key) {
            return known.clone();
        }
        let got = self
            .obtained_statement(superior, &issuer, sub, walk)
            .await
            .map(Arc::new);
        walk.seen.insert(key, got.clone());
        got
    }

    async fn obtained_statement(
        &self,
        superior: &Obtained,
        issuer: &str,
        sub: &str,
        walk: &mut Walk,
    ) -> Result<Obtained, Refused> {
        let endpoint = superior
            .claims
            .get("metadata")
            .and_then(|m| m.get("federation_entity"))
            .and_then(|fe| fe.get("federation_fetch_endpoint"));
        let url = endpoint
            .filter(|_| is_endpoint_url(endpoint))
            .and_then(Json::as_str)
            .and_then(|text| fetch_url(text, sub));
        let Some(url) = url else {
            return Err(Refused::new(
                codes::STS_OIDFED_0025,
                format!(
                    "{issuer} publishes no federation_fetch_endpoint (5.1.1), \
                     so it vouches for nobody."
                ),
            ));
        };
        let jwt = self.obtain(url, issuer, Some(sub), walk).await?;
        let clock = self.clock();
        let jwks = superior.claims.get("jwks").cloned();
        let (issuer, sub) = (issuer.to_string(), sub.to_string());
        self.off(move || {
            checked_statement(jwt, jwks.as_ref(), &issuer, &sub, clock)
        })
        .await?
    }

    /// `sub` is who the statement is about, `None` for the owner's own
    /// configuration.
    async fn obtain(
        &self,
        url: String,
        owner: &str,
        sub: Option<&str>,
        walk: &mut Walk,
    ) -> Result<String, Refused> {
        let most = self.sources.limits().fetches;
        walk.fetches += 1;
        if walk.fetches > most {
            walk.exhausted = true;
            return Err(Refused::new(
                codes::STS_OIDFED_0028,
                format!(
                    "the resolution reached oidfed.maxFetchesPerResolution \
                     ({most}) and stopped (18.1)."
                ),
            ));
        }
        if let Some(mine) = self.sources.local(owner).await {
            let jwt = match sub {
                None => mine.configuration().await,
                Some(sub) => mine.subordinate_statement(sub).await,
            };
            return jwt.ok_or_else(|| {
                Refused::new(
                    codes::STS_OIDFED_0026,
                    format!("{owner} (this service) holds no such statement."),
                )
            });
        }
        let refused = |why| Err(Refused::new(codes::STS_OIDFED_0024, why));
        let answer = self.sources.fetch(url.clone(), STATEMENT_TYPE).await;
        if !answer.ok || answer.status != 200 {
            let status = match answer.status {
                0 => "nothing".to_string(),
                status => status.to_string(),
            };
            let why = match answer.why.as_str() {
                "" => String::new(),
                why => format!(": {why}"),
            };
            return refused(format!("{url} answered {status}{why}."));
        }
        let kind = answer.content_type.split(';').next().unwrap_or("");
        let kind = js::trim(kind).to_lowercase();
        if kind != STATEMENT_TYPE {
            return refused(format!(
                "{url} answered with \"{kind}\", not {STATEMENT_TYPE} (8.1.2, \
                 9.2)."
            ));
        }
        Ok(js::trim(&answer.body).to_string())
    }

    /// Every chain from an entity to a Trust Anchor, within the bounds.
    fn walk_up<'a>(
        &'a self,
        entity_id: &'a str,
        anchors: &'a [TrustAnchor],
        path: &'a [String],
        walk: &'a mut Walk,
        found: &'a mut Search,
    ) -> Step<'a, Vec<Vec<String>>> {
        Box::pin(async move {
            walk.steps += 1;
            if walk.steps > MAX_STEPS {
                walk.exhausted = true;
                found.note(format!(
                    "the resolution took {MAX_STEPS} steps and stopped (18.1)."
                ));
                return Vec::new();
            }
            let own = match self.configuration_of(entity_id, walk).await {
                Ok(own) => own,
                Err(e) => {
                    found.note(e.why);
                    return Vec::new();
                }
            };
            if anchor_for(anchors, entity_id).is_some() {
                return vec![vec![own.jwt.clone()]];
            }
            let limits = self.sources.limits();
            if path.len() + 1 >= limits.depth {
                found.note(format!(
                    "the chain above {entity_id} would be deeper than \
                     oidfed.maxChainDepth ({}).",
                    limits.depth
                ));
                return Vec::new();
            }
            let hints = hints_of(&own.claims);
            if hints.len() > limits.hints {
                found.note(format!(
                    "{entity_id} names {} authority hints; only the first {} \
                     are followed (oidfed.maxAuthorityHints, 18.1).",
                    hints.len(),
                    limits.hints
                ));
            }
            let mut below = path.to_vec();
            below.push(entity_id.to_string());
            let mut out: Vec<Vec<String>> = Vec::new();
            for hint in hints.iter().take(limits.hints) {
                if below.contains(hint) {
                    found.note(format!(
                        "a loop at {hint} is not followed (10.1)."
                    ));
                    continue;
                }
                let superior = match self.configuration_of(hint, walk).await {
                    Ok(superior) => superior,
                    Err(e) => {
                        found.note(e.why);
                        continue;
                    }
                };
                let about = self
                    .subordinate_statement_of(&superior, entity_id, walk)
                    .await;
                let about = match about {
                    Ok(about) => about,
                    Err(e) => {
                        found.note(e.why);
                        continue;
                    }
                };
                let upper =
                    self.walk_up(hint, anchors, &below, walk, found).await;
                for chain in upper {
                    // The anchor's own configuration ends a chain of one;
                    // above an Intermediate, its configuration is replaced
                    // by the statement about it.
                    let above = usize::from(chain.len() > 1);
                    let mut whole = vec![own.jwt.clone(), about.jwt.clone()];
                    whole.extend(chain.into_iter().skip(above));
                    out.push(whole);
                }
                if out.len() >= MAX_CHAINS {
                    out.truncate(MAX_CHAINS);
                    walk.exhausted = true;
                    found.note(format!(
                        "the resolution assembled {MAX_CHAINS} chains and \
                         stopped (18.1)."
                    ));
                }
                if walk.exhausted {
                    break;
                }
            }
            out
        })
    }

    /// An entity resolved (10): every configured Trust Anchor within reach
    /// is walked to, and the shortest valid chain chosen, then the anchor
    /// configured first.
    #[tracing::instrument(level = "debug", skip(self, anchors, given, walk))]
    pub async fn resolve(
        &self,
        entity_id: &str,
        anchors: &[TrustAnchor],
        given: Given<'_>,
        walk: &mut Walk,
    ) -> Result<Chain, Broken> {
        if anchors.is_empty() {
            return Err(Broken {
                error: "invalid_trust_anchor",
                ..Broken::new(
                    codes::STS_OIDFED_0022,
                    "this realm is configured with no Trust Anchor, so it can \
                     trust nobody through a federation.",
                )
            });
        }
        if let Some(jwt) = given.configuration {
            let own = self
                .given_configuration(jwt, entity_id, given.audience)
                .await?;
            walk.seen
                .insert(format!("ec {entity_id}"), Ok(Arc::new(own)));
        }
        let mut search = Search::default();
        search.chains = self
            .walk_up(entity_id, anchors, &[], walk, &mut search)
            .await;
        self.shortest(entity_id, anchors, given.audience, walk, search)
            .await
    }

    async fn given_configuration(
        &self,
        jwt: &str,
        entity_id: &str,
        audience: Option<&str>,
    ) -> Result<Obtained, Broken> {
        let clock = self.clock();
        let (jwt, id) = (jwt.to_string(), entity_id.to_string());
        let audience = audience.map(str::to_string);
        let checked = self
            .off(move || {
                let claims = verified_by_itself(&jwt)?;
                validate_claims(
                    &claims,
                    &Checks {
                        now_s: clock.now_s,
                        skew_s: clock.skew_s,
                        understood: &[],
                        audience: audience.as_deref(),
                    },
                )?;
                if !about(&claims, &id, &id) {
                    return Err(Refused::new(
                        codes::STS_OIDFED_0024,
                        "it is about somebody else.",
                    ));
                }
                Ok(Obtained { jwt, claims })
            })
            .await;
        checked.and_then(|inner| inner).map_err(|e| {
            Broken::within(
                &format!("the Entity Configuration given for {entity_id}"),
                e,
            )
        })
    }

    async fn shortest(
        &self,
        entity_id: &str,
        anchors: &[TrustAnchor],
        audience: Option<&str>,
        walk: &Walk,
        search: Search,
    ) -> Result<Chain, Broken> {
        let clock = self.clock();
        // Its place among the anchors decides between two of one length.
        let place = |chain: &[String]| {
            let ends = chain
                .last()
                .and_then(|jwt| decode(jwt).ok())
                .map(|read| said(read.claims.get("iss")))
                .unwrap_or_default();
            anchors
                .iter()
                .position(|one| one.entity_id == ends)
                .unwrap_or(anchors.len())
        };
        let mut order: Vec<(usize, usize, usize)> = search
            .chains
            .iter()
            .enumerate()
            .map(|(at, chain)| (chain.len(), place(chain), at))
            .collect();
        order.sort_unstable();
        let mut problems: Vec<(usize, String)> = Vec::new();
        for (_, _, at) in order {
            let jwts = search.chains[at].clone();
            let trusted = anchors.to_vec();
            let audience = audience.map(str::to_string);
            let checked = self
                .off(move || {
                    validate(&jwts, &trusted, clock, audience.as_deref())
                })
                .await
                .map_err(Broken::from)
                .and_then(|inner| inner);
            match checked {
                Ok(chain) => return Ok(chain),
                Err(e) => problems.push((at, e.why)),
            }
        }
        problems.sort_unstable();
        let said: Vec<String> = search
            .problems
            .into_iter()
            .chain(problems.into_iter().map(|(_, why)| why))
            .take(5)
            .collect();
        let why = if said.is_empty() {
            ".".to_string()
        } else {
            format!(": {}", said.join(" / "))
        };
        Err(Broken::new(
            if walk.exhausted {
                codes::STS_OIDFED_0028
            } else {
                codes::STS_OIDFED_0027
            },
            format!(
                "{entity_id} could not be resolved to a configured Trust \
                 Anchor{why}"
            ),
        ))
    }
}

/// `endpoint?sub=…`, as `URLSearchParams.append()` writes it.
fn fetch_url(endpoint: &str, sub: &str) -> Option<String> {
    let mut url = Url::parse(endpoint).ok()?;
    let held: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(held)
        .append_pair("sub", sub);
    Some(url.to_string())
}

fn about(claims: &Json, iss: &str, sub: &str) -> bool {
    let is = |name: &str, whom: &str| {
        claims.get(name).and_then(Json::as_str) == Some(whom)
    };
    is("iss", iss) && is("sub", sub)
}

/// A configuration verified by the keys it carries: proof that whoever
/// published it holds them, and no more.
fn verified_by_itself(jwt: &str) -> Result<Json, Refused> {
    let read = decode(jwt)?;
    statement::verify(jwt, read.claims.get("jwks"), typ::ENTITY_STATEMENT)
        .map(|read| read.claims)
}

fn checked_configuration(
    jwt: String,
    entity_id: &str,
    clock: Clock,
) -> Result<Obtained, Refused> {
    let theirs = |e: Refused| {
        Refused::new(
            e.code,
            format!("{entity_id}'s Entity Configuration: {}", e.why),
        )
    };
    let claims = verified_by_itself(&jwt).map_err(theirs)?;
    if !about(&claims, entity_id, entity_id) {
        return Err(Refused::new(
            codes::STS_OIDFED_0024,
            format!(
                "the configuration published for {entity_id} is about {}, \
                 issued by {}.",
                said(claims.get("sub")),
                said(claims.get("iss"))
            ),
        ));
    }
    validate_claims(&claims, &plain(clock)).map_err(theirs)?;
    Ok(Obtained { jwt, claims })
}

fn plain(clock: Clock) -> Checks<'static> {
    Checks {
        now_s: clock.now_s,
        skew_s: clock.skew_s,
        understood: &[],
        audience: None,
    }
}

fn checked_statement(
    jwt: String,
    jwks: Option<&Json>,
    issuer: &str,
    sub: &str,
    clock: Clock,
) -> Result<Obtained, Refused> {
    let theirs = |e: Refused| {
        Refused::new(
            e.code,
            format!("the statement {issuer} made about {sub}: {}", e.why),
        )
    };
    let read =
        statement::verify(&jwt, jwks, typ::ENTITY_STATEMENT).map_err(theirs)?;
    let claims = read.claims;
    if !about(&claims, issuer, sub) {
        return Err(Refused::new(
            codes::STS_OIDFED_0026,
            format!(
                "asked {issuer} about {sub} and was answered with a statement \
                 by {} about {}.",
                said(claims.get("iss")),
                said(claims.get("sub"))
            ),
        ));
    }
    validate_claims(&claims, &plain(clock)).map_err(theirs)?;
    Ok(Obtained { jwt, claims })
}

/// A Trust Mark's delegation (7.2.2), against the owner the Trust Anchor's
/// `trust_mark_owners` names for its type.
#[tracing::instrument(level = "debug", skip_all)]
pub fn validate_delegation(
    delegation: &str,
    mark: &Json,
    owner: &Json,
    clock: Clock,
) -> Result<(), Refused> {
    let refused = |why: String| {
        Err(Refused::new(
            codes::STS_OIDFED_0031,
            format!("the delegation: {why}"),
        ))
    };
    let read = match statement::verify(
        delegation,
        owner.get("jwks"),
        typ::TRUST_MARK_DELEGATION,
    ) {
        Ok(read) => read,
        Err(e) => return refused(e.why),
    };
    let held = &read.claims;
    let problem = if held.get("sub") != mark.get("iss") {
        format!(
            "it delegates to {}, not to the mark's issuer {}",
            said(held.get("sub")),
            said(mark.get("iss"))
        )
    } else if held.get("iss") != owner.get("sub") {
        format!(
            "it was issued by {}, not the owner {}",
            said(held.get("iss")),
            said(owner.get("sub"))
        )
    } else if held.get("trust_mark_type") != mark.get("trust_mark_type") {
        format!("it is for the type {}", said(held.get("trust_mark_type")))
    } else {
        time_problem(held, clock.now_s, clock.skew_s, true)
    };
    if problem.is_empty() {
        return Ok(());
    }
    refused(format!("{problem} (7.2.2)."))
}

/// What a Trust Mark is judged against.
#[derive(Clone, Copy, Debug)]
pub struct MarkContext<'a> {
    /// The entity that presents it.
    pub subject: &'a str,
    /// The Trust Anchor's Entity Configuration.
    pub anchor_claims: &'a Json,
    /// The issuer's Federation Entity Keys, as its own chain established
    /// them.
    pub issuer_jwks: &'a Json,
    /// Also require the anchor to list the type and allow the issuer.
    pub federation_trusted: bool,
}

/// A Trust Mark validated (7.3); answers its claims.
#[tracing::instrument(level = "debug", skip_all)]
pub fn validate_trust_mark(
    jwt: &str,
    context: &MarkContext<'_>,
    clock: Clock,
) -> Result<Json, Refused> {
    let read =
        statement::verify(jwt, Some(context.issuer_jwks), typ::TRUST_MARK)
            .map_err(|e| {
                Refused::new(e.code, format!("the Trust Mark: {}", e.why))
            })?;
    let mark = read.claims;
    let kind = mark
        .get("trust_mark_type")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let issuer = said(mark.get("iss"));
    let problem = if kind.is_empty() {
        "it names no trust_mark_type".to_string()
    } else if !mark
        .get("iss")
        .and_then(Json::as_str)
        .is_some_and(is_entity_id)
    {
        "its iss is not an Entity Identifier".to_string()
    } else if mark.get("sub").and_then(Json::as_str) != Some(context.subject) {
        format!(
            "it was issued to {}, not {}",
            said(mark.get("sub")),
            context.subject
        )
    } else {
        time_problem(&mark, clock.now_s, clock.skew_s, true)
    };
    if !problem.is_empty() {
        return Err(Refused::new(
            codes::STS_OIDFED_0029,
            format!("the Trust Mark: {problem} (7.3)."),
        ));
    }
    let named = |claim: &str| {
        context
            .anchor_claims
            .get(claim)
            .and_then(|map| map.get(&kind))
    };
    if context.federation_trusted {
        let allowed = named("trust_mark_issuers")
            .and_then(Json::as_array)
            .is_some_and(|list| {
                list.is_empty() || list.iter().any(|one| one == &issuer)
            });
        if !allowed {
            return Err(Refused::new(
                codes::STS_OIDFED_0030,
                format!(
                    "{issuer} is not trusted by the Trust Anchor to issue \
                     {kind} (3.1.2, 7)."
                ),
            ));
        }
    }
    if let Some(owner) = named("trust_mark_owners").filter(|o| js::truthy(o)) {
        let Some(delegation) = mark.get("delegation").and_then(Json::as_str)
        else {
            return Err(Refused::new(
                codes::STS_OIDFED_0031,
                format!(
                    "the Trust Anchor names an owner for {kind} and the mark \
                     carries no delegation (7.3)."
                ),
            ));
        };
        validate_delegation(delegation, &mark, owner, clock)?;
    }
    Ok(mark)
}
