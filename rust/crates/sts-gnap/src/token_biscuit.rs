// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! BISCUIT ACCESS TOKENS (`gnap/token_biscuit.ts`): the Datalog a token
//! model is written as, the question an authorizer is asked, and the model
//! read back from the answers.
//!
//! The engine — the protobuf, the block signatures and the Datalog — is a
//! trait: nothing in the workspace is one yet. Minting signs, so it is an
//! awaited step of its own and CPU work (rust/DESIGN.md D22), as is running
//! the authorizer.

use std::collections::BTreeSet;
use std::future::Future;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_pki::foreign::iso_ms;

use crate::access::{
    actor_chain, check_presentation, nest_actors, validate_model, Actor,
    Confirmation, Narrowed, Presentation,
};
use crate::js;
use crate::limits;
use crate::refusal::Refusal;
use crate::tokens::{Minted, Verified};

/// What a run of the authorizer may cost. Past any of them it is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    pub max_facts: u64,
    pub max_iterations: u64,
    pub max_time_micro: u64,
}

/// `LIMITS`.
pub const LIMITS: RunLimits = RunLimits {
    max_facts: 10_000,
    max_iterations: 100,
    max_time_micro: 250_000,
};

/// A Datalog term.
#[derive(Debug, Clone, PartialEq)]
pub enum Term {
    Integer(i64),
    String(String),
    Boolean(bool),
    /// Seconds since the epoch.
    Date(i64),
    /// Bytes, a set and the rest, which no fact here carries.
    Other,
}

impl Term {
    fn json(&self) -> Json {
        match self {
            Term::Integer(n) => json!(n),
            Term::String(text) => json!(text),
            Term::Boolean(b) => json!(b),
            Term::Date(at) => json!({ "date": iso_ms(at * 1000) }),
            Term::Other => json!({}),
        }
    }
}

impl From<&str> for Term {
    fn from(text: &str) -> Term {
        Term::String(text.to_string())
    }
}

/// Datalog and the terms its `{p0}` placeholders stand for. A value is
/// never written into the source.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Program {
    lines: Vec<String>,
    pub params: Vec<(String, Term)>,
}

impl Program {
    fn add(&mut self, template: &str, values: Vec<Term>) {
        let mut line = template.to_string();
        for value in values {
            let name = format!("p{}", self.params.len());
            line = line.replacen('?', &format!("{{{name}}}"), 1);
            self.params.push((name, value));
        }
        self.lines.push(line);
    }

    /// The source.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn source(&self) -> String {
        self.lines.join("\n")
    }

    /// The parameters as Node hands them to its engine.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn params_json(&self) -> Json {
        self.params
            .iter()
            .map(|(name, value)| (name.clone(), value.json()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

/// Where the engine stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// The key is not an Ed25519 one.
    Key,
    /// The engine is not there.
    Load(String),
    /// The token does not parse, or its signature chain does not verify.
    Parse(String),
    /// The program could not be built, or the engine refused.
    Refused(String),
}

/// A biscuit made.
#[derive(Clone)]
pub struct BiscuitMinted {
    pub value: String,
    pub revocation_ids: Vec<String>,
}

/// Why a run did not authorize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// The checks that failed, each `block N: rule` or `authorizer: rule`.
    Checks(Vec<String>),
    /// A run limit was reached.
    RunLimit(String),
    Other(String),
}

/// What a run answered.
#[derive(Debug, Clone, Default)]
pub struct Answers {
    /// The rows of each query that ran, in the order asked.
    pub rows: Vec<Vec<Vec<Term>>>,
    /// Why a query did not run.
    pub query_error: Option<Denied>,
    pub denied: Option<Denied>,
    pub blocks: u32,
}

/// The Biscuit format, its signatures and its Datalog.
pub trait BiscuitEngine: Send + Sync {
    /// Sign an authority block with this realm's current Ed25519 key.
    fn mint(
        &self,
        program: &Program,
    ) -> impl Future<Output = Result<BiscuitMinted, EngineError>> + Send;

    /// Verify the chain under `public_key` (32 octets), then answer the
    /// queries and authorize, within `limits`.
    fn authorize(
        &self,
        value: &str,
        public_key: &[u8],
        authorizer: &Program,
        queries: &[&str],
        limits: RunLimits,
    ) -> impl Future<Output = Result<Answers, EngineError>> + Send;

    /// Append a block to a token that verifies.
    fn attenuate(
        &self,
        value: &str,
        public_key: &[u8],
        source: &str,
        params: &[(String, Term)],
    ) -> impl Future<Output = Result<String, EngineError>> + Send;
}

/// The queries the model is read with, in order.
pub const MODEL_QUERIES: [&str; 19] = [
    "data($v) <- gnap_token($v)",
    "data($v) <- issuer($v)",
    "data($v) <- issued_at($v)",
    "data($v) <- expires($v)",
    "data($v) <- not_before($v)",
    "data($v) <- subject($v)",
    "data($v) <- client_instance($v)",
    "data($v) <- label($v)",
    "data($v) <- grant($v)",
    "data($v) <- audience($v)",
    "data($i, $v) <- audience_at($i, $v)",
    "data($v) <- flag($v)",
    "data($i, $j) <- access($i, $j)",
    "data($i, $s) <- actor($i, $s)",
    "data($i, $s) <- actor_iss($i, $s)",
    "data($v) <- cnf_jkt($v)",
    "data($v) <- cnf_x5t($v)",
    "data($v) <- cnf_kid($v)",
    "data($v) <- bearer($v)",
];

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(code, why))
}

const LISTS: [(&str, &str); 4] = [
    ("actions", "action"),
    ("locations", "location"),
    ("datatypes", "datatype"),
    ("privileges", "privilege"),
];

fn limit_facts(p: &mut Program, i: i64, limits: &Json) {
    if !limits.is_object() {
        return;
    }
    let at = || Term::Integer(i);
    if let Some(amount) = limits.get("amount") {
        p.add(
            "access_limit_amount(?, ?, ?);",
            vec![
                at(),
                Term::String(js::string(amount)),
                Term::String(js::or_empty(limits.get("currency"))),
            ],
        );
    }
    let count = limits.get("count").and_then(Json::as_f64);
    if let Some(n) =
        count.filter(|n| n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)
    {
        p.add(
            "access_limit_count(?, ?);",
            vec![at(), Term::Integer(n as i64)],
        );
    }
    for receiver in limits::receivers_of(limits).unwrap_or_default() {
        p.add(
            "access_limit_receiver(?, ?);",
            vec![at(), Term::String(receiver)],
        );
    }
    if let Some(interval) = limits.get("interval").and_then(Json::as_str) {
        p.add(
            "access_limit_interval(?, ?);",
            vec![at(), Term::from(interval)],
        );
    }
    for (member, fact) in [
        ("notBefore", "access_limit_not_before(?, ?);"),
        ("notAfter", "access_limit_not_after(?, ?);"),
    ] {
        let when = limits
            .get("window")
            .and_then(|w| w.get(member))
            .and_then(Json::as_str)
            .and_then(limits::time_of);
        if let Some(when) = when {
            p.add(fact, vec![at(), Term::Date(when)]);
        }
    }
}

/// `authorityProgram(model)`: a valid model as Datalog.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authority_program(model: &Json) -> Program {
    let mut p = Program::default();
    let text = |name: &str| Term::String(js::string_of(model.get(name)));
    let date =
        |name: &str| Term::Date(js::number_or_zero(model.get(name)) as i64);
    let given = |name: &str| !model[name].is_null();
    let list = |name: &str| js::string_list(&model[name]).unwrap_or_default();
    p.add("gnap_token(?);", vec![text("jti")]);
    p.add("issuer(?);", vec![text("iss")]);
    p.add("issued_at(?);", vec![date("iat")]);
    p.add("expires(?);", vec![date("exp")]);
    if given("nbf") {
        p.add("not_before(?);", vec![date("nbf")]);
    }
    if given("sub") {
        p.add("subject(?);", vec![text("sub")]);
    }
    let audience = list("aud");
    for (i, one) in (0..).zip(&audience) {
        p.add("audience(?);", vec![Term::from(*one)]);
        p.add(
            "audience_at(?, ?);",
            vec![Term::Integer(i), Term::from(*one)],
        );
    }
    p.add("client_instance(?);", vec![text("instanceId")]);
    let rights = model["access"].as_array().map_or(&[][..], Vec::as_slice);
    for (i, right) in (0..).zip(rights) {
        let at = || Term::Integer(i);
        p.add(
            "access(?, ?);",
            vec![at(), Term::String(js::stringify(right))],
        );
        if let Some(reference) = right.as_str() {
            p.add("access_ref(?);", vec![Term::from(reference)]);
            continue;
        }
        p.add(
            "access_type(?, ?);",
            vec![at(), Term::String(js::string_of(right.get("type")))],
        );
        for (member, fact) in LISTS {
            for one in js::string_list(&right[member]).unwrap_or_default() {
                p.add(
                    &format!("access_{fact}(?, ?);"),
                    vec![at(), Term::from(one)],
                );
            }
        }
        if let Some(identifier) = right.get("identifier") {
            p.add(
                "access_identifier(?, ?);",
                vec![at(), Term::String(js::string(identifier))],
            );
        }
        limit_facts(&mut p, i, &right["limits"]);
    }
    for flag in list("flags") {
        p.add("flag(?);", vec![Term::from(flag)]);
    }
    if given("label") {
        p.add("label(?);", vec![text("label")]);
    }
    let actors = actor_chain(model.get("act")).unwrap_or_default();
    for (i, actor) in (0..).zip(&actors) {
        p.add(
            "actor(?, ?);",
            vec![Term::Integer(i), Term::from(actor.sub.as_str())],
        );
        if let Some(iss) = &actor.iss {
            p.add(
                "actor_iss(?, ?);",
                vec![Term::Integer(i), Term::from(iss.as_str())],
            );
        }
    }
    if given("grant") {
        p.add("grant(?);", vec![text("grant")]);
    }
    match Confirmation::from_json(&model["cnf"]) {
        Err(_) => p.add("bearer(true);", Vec::new()),
        Ok(cnf) => {
            let (fact, member) = match &cnf {
                Confirmation::Jkt(_) => ("cnf_jkt", "jkt"),
                Confirmation::X5t(_) => ("cnf_x5t", "x5t#S256"),
                Confirmation::Kid(_) => ("cnf_kid", "kid"),
            };
            p.add(&format!("{fact}(?);"), vec![Term::from(cnf.value())]);
            p.add(
                &format!(
                    "check if presented_key(\"{member}\", $k), {fact}($k);"
                ),
                Vec::new(),
            );
        }
    }
    p.add("check if time($t), $t < ?;", vec![date("exp")]);
    if given("nbf") {
        p.add("check if time($t), $t >= ?;", vec![date("nbf")]);
    }
    if !audience.is_empty() {
        p.add("check if rs($r), audience($r);", Vec::new());
    }
    p
}

/// `authorizerProgram(context, now)`: what is known of this presentation.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authorizer_program(with: &Presentation) -> Program {
    let mut p = Program::default();
    p.add("time(?);", vec![Term::Date(with.now)]);
    match &with.audience {
        Some(audience) => {
            p.add("rs(?);", vec![Term::from(audience.as_str())]);
        }
        None => p.add("rs($a) <- audience($a);", Vec::new()),
    }
    if let Some(key) = &with.key {
        p.add(
            "presented_key(?, ?);",
            vec![Term::from(key.member()), Term::from(key.value())],
        );
    }
    let required = with.required_access.as_ref().and_then(Json::as_array);
    for (i, right) in (0..).zip(required.map_or(&[][..], Vec::as_slice)) {
        if let Some(reference) = right.as_str() {
            p.add("request_ref(?);", vec![Term::from(reference)]);
            continue;
        }
        let Some(kind) = right.get("type").and_then(Json::as_str) else {
            continue;
        };
        let at = || Term::Integer(i);
        p.add("request_type(?, ?);", vec![at(), Term::from(kind)]);
        for (member, fact) in LISTS {
            let list = right[member].as_array().map_or(&[][..], Vec::as_slice);
            for one in list.iter().filter_map(Json::as_str) {
                p.add(
                    &format!("request_{fact}(?, ?);"),
                    vec![at(), Term::from(one)],
                );
            }
        }
        if let Some(id) = right.get("identifier").and_then(Json::as_str) {
            p.add("request_identifier(?, ?);", vec![at(), Term::from(id)]);
        }
    }
    p.add("allow if true;", Vec::new());
    p
}

fn load_refusal(why: &str) -> Refusal {
    let refusal = Refusal::new(
        codes::STS_GNAP_0321,
        format!("the biscuit library could not be loaded: {why}"),
    );
    tracing::error!("{}{refusal}", tag(refusal.code));
    refusal
}

/// `mint(model, keys)`.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn mint(
    model: &Json,
    engine: &impl BiscuitEngine,
) -> Result<Minted, Refusal> {
    let model = validate_model(model)?;
    let made = match engine.mint(&authority_program(&model)).await {
        Ok(made) => made,
        Err(EngineError::Key) => {
            return refuse(
                codes::STS_GNAP_0320,
                "a biscuit is minted with an Ed25519 private KeyObject.",
            )
        }
        Err(EngineError::Load(why)) => return Err(load_refusal(&why)),
        Err(EngineError::Parse(why) | EngineError::Refused(why)) => {
            return refuse(
                codes::STS_GNAP_0320,
                format!("the biscuit library refused to mint: {why}"),
            )
        }
    };
    if !is_value(&made.value) {
        return refuse(
            codes::STS_GNAP_0320,
            "the biscuit library emitted a value that is not token68.",
        );
    }
    let hex = |id: &String| {
        !id.is_empty()
            && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    if made.revocation_ids.is_empty() || !made.revocation_ids.iter().all(hex) {
        return refuse(
            codes::STS_GNAP_0750,
            "the biscuit's revocation identifiers could not be read.",
        );
    }
    let jti = js::string_of(model.get("jti"));
    let mut minted = Minted::new(made.value, "biscuit", jti);
    minted.revocation_ids = made.revocation_ids;
    Ok(minted)
}

fn is_value(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    !body.is_empty()
        && value.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A read of the authority block that found it wanting.
fn wanting<T>(why: impl Into<String>) -> Result<T, Refusal> {
    refuse(codes::STS_GNAP_0323, why)
}

struct Facts<'a>(&'a Answers);

impl Facts<'_> {
    fn rows(&self, name: &str) -> Result<&[Vec<Term>], Refusal> {
        let at = MODEL_QUERIES
            .iter()
            .position(|q| q.ends_with(&format!("<- {name}($v)")))
            .or_else(|| {
                MODEL_QUERIES
                    .iter()
                    .position(|q| q.contains(&format!("<- {name}($i, ")))
            });
        if let Some(rows) = at.and_then(|at| self.0.rows.get(at)) {
            return Ok(rows);
        }
        match &self.0.query_error {
            Some(limit @ Denied::RunLimit(_)) => Err(denied(limit)),
            Some(Denied::Other(why)) => wanting(format!(
                "the biscuit's authority block could not be read: {why}"
            )),
            other => wanting(format!(
                "the biscuit's authority block could not be read: {name} was \
                 not answered ({other:?})"
            )),
        }
    }

    /// The one value of a fact, `None` when it is absent; a fact said twice
    /// is refused.
    fn one(&self, name: &str) -> Result<Option<&Term>, Refusal> {
        match self.rows(name)? {
            [] => Ok(None),
            [row] => Ok(Some(row.first().unwrap_or(&Term::Other))),
            _ => singular(),
        }
    }

    fn values(&self, name: &str) -> Result<Vec<Json>, Refusal> {
        Ok(self
            .rows(name)?
            .iter()
            .map(|row| row.first().unwrap_or(&Term::Other).json())
            .collect())
    }

    /// A numbered fact's values in order; `None` unless they are 0..n-1.
    fn numbered(&self, name: &str) -> Result<Option<Vec<&Term>>, Refusal> {
        let mut rows: Vec<(i64, &Term)> = Vec::new();
        for row in self.rows(name)? {
            match row.as_slice() {
                [Term::Integer(i), value] => rows.push((*i, value)),
                _ => return Ok(None),
            }
        }
        rows.sort_by_key(|row| row.0);
        let whole = (0..).zip(&rows).all(|(i, row)| row.0 == i);
        Ok(whole.then(|| rows.into_iter().map(|row| row.1).collect()))
    }
}

fn singular<T>() -> Result<T, Refusal> {
    wanting(
        "the biscuit's authority block repeats a fact that must be singular, \
         or does not carry exactly one key binding.",
    )
}

/// `readModel(answers)`.
fn read_model(answers: &Answers) -> Result<Json, Refusal> {
    let facts = Facts(answers);
    let audience = facts
        .numbered("audience_at")?
        .map(|list| list.into_iter().map(Term::json).collect::<Vec<_>>());
    let named = facts.values("audience")?;
    let Some(audience) = audience.filter(|list| {
        list.len() == named.len() && named.iter().all(|a| list.contains(a))
    }) else {
        return wanting(
            "the biscuit's audience_at facts are not 0..n-1 over exactly its \
             audience facts.",
        );
    };
    let mut access = Vec::new();
    let rights = facts.numbered("access")?.unwrap_or_default();
    let all = rights.len() == facts.rows("access")?.len();
    for (i, right) in rights.iter().enumerate() {
        let Term::String(text) = right else {
            return unnumbered_access();
        };
        match serde_json::from_str::<Json>(text) {
            Ok(right) => access.push(right),
            Err(e) => {
                tracing::debug!("read_model(): {e}");
                return wanting(format!(
                    "the biscuit's access fact {i} is not JSON."
                ));
            }
        }
    }
    if !all {
        return unnumbered_access();
    }
    let mut actors = Vec::new();
    let named = facts.numbered("actor")?;
    for actor in named.iter().flatten() {
        if let Term::String(sub) = actor {
            actors.push(Actor {
                sub: sub.clone(),
                iss: None,
            });
        }
    }
    if named.is_none_or(|named| named.len() != actors.len()) {
        return wanting(
            "the biscuit's actor facts are not numbered 0..n-1 with one actor \
             each.",
        );
    }
    for row in facts.rows("actor_iss")? {
        let named = match row.as_slice() {
            [Term::Integer(i), Term::String(iss)] => usize::try_from(*i)
                .ok()
                .and_then(|i| actors.get_mut(i))
                .filter(|actor| actor.iss.is_none())
                .map(|actor| actor.iss = Some(iss.clone())),
            _ => None,
        };
        if named.is_none() {
            return wanting(
                "the biscuit's actor_iss facts must name an actor, one issuer \
                 each.",
            );
        }
    }
    let mut cnf = Vec::new();
    for (fact, member) in [
        ("cnf_jkt", "jkt"),
        ("cnf_x5t", "x5t#S256"),
        ("cnf_kid", "kid"),
    ] {
        if let Some(value) = facts.one(fact)? {
            cnf.push(json!({ member: value.json() }));
        }
    }
    if cnf.len() + facts.rows("bearer")?.len() != 1 {
        return singular();
    }
    // A time that is not a date is not a time.
    let seconds = |name: &str| -> Result<Json, Refusal> {
        Ok(match facts.one(name)? {
            Some(Term::Date(at)) => json!(at),
            Some(_) => json!(false),
            None => Json::Null,
        })
    };
    let text = |name: &str| -> Result<Json, Refusal> {
        Ok(facts.one(name)?.map_or(Json::Null, Term::json))
    };
    let model = json!({
        "jti": text("gnap_token")?, "iss": text("issuer")?,
        "sub": text("subject")?, "aud": audience,
        "instanceId": text("client_instance")?, "access": access,
        "flags": facts.values("flag")?,
        "cnf": cnf.into_iter().next(), "iat": seconds("issued_at")?,
        "nbf": seconds("not_before")?, "exp": seconds("expires")?,
        "label": text("label")?, "act": nest_actors(&actors),
        "grant": text("grant")?,
    });
    validate_model(&model).or_else(|e| {
        wanting(format!(
            "the biscuit's authority block is not a GNAP token model: {}",
            e.why
        ))
    })
}

fn unnumbered_access<T>() -> Result<T, Refusal> {
    wanting("the biscuit's access facts are not numbered 0..n-1.")
}

/// `authorizationRefusal(e)`.
fn denied(why: &Denied) -> Refusal {
    match why {
        Denied::RunLimit(limit) => Refusal::new(
            codes::STS_GNAP_0325,
            format!(
                "biscuit authorization exceeded its run limits ({limit}), \
                 which is a refusal and never a pass."
            ),
        ),
        Denied::Checks(rules) if !rules.is_empty() => Refusal::new(
            codes::STS_GNAP_0324,
            format!("a biscuit check failed — {}.", rules.join("; ")),
        ),
        Denied::Checks(_) => Refusal::new(
            codes::STS_GNAP_0324,
            "a biscuit check failed: no policy allowed it.",
        ),
        Denied::Other(why) => Refusal::new(
            codes::STS_GNAP_0324,
            format!("a biscuit check failed: {why}."),
        ),
    }
}

fn check_value(value: &str) -> Result<(), Refusal> {
    if is_value(value) {
        return Ok(());
    }
    refuse(
        codes::STS_GNAP_0322,
        "the token value is not URL-safe base64.",
    )
}

/// A refusal of the token itself: its key, its parse, or the engine.
fn unread(error: EngineError, otherwise: (ErrorCode, &str)) -> Refusal {
    match error {
        EngineError::Key => Refusal::new(
            codes::STS_GNAP_0320,
            "a biscuit is verified with an Ed25519 public KeyObject.",
        ),
        EngineError::Load(why) => load_refusal(&why),
        EngineError::Parse(why) => Refusal::new(
            codes::STS_GNAP_0322,
            format!(
                "the biscuit did not parse, or its signature chain does not \
                 verify under this authorization server's public key: {why}"
            ),
        ),
        EngineError::Refused(why) => {
            Refusal::new(otherwise.0, format!("{}: {why}", otherwise.1))
        }
    }
}

/// `verify(value, { publicKey }, context)`: the model the authority block
/// says, held to the presentation, and every block's checks.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn verify(
    value: &str,
    public_key: &[u8],
    with: &Presentation,
    engine: &impl BiscuitEngine,
) -> Result<Verified, Refusal> {
    check_value(value)?;
    let answers = engine
        .authorize(
            value,
            public_key,
            &authorizer_program(with),
            &MODEL_QUERIES,
            LIMITS,
        )
        .await
        .map_err(|e| {
            unread(
                e,
                (
                    codes::STS_GNAP_0324,
                    "the biscuit authorizer could not be built for this \
                     presentation",
                ),
            )
        })?;
    let model = read_model(&answers)?;
    check_presentation(&model, with, &Narrowed::default())?;
    if let Some(why) = &answers.denied {
        return Err(denied(why));
    }
    Ok(Verified {
        model,
        attenuated: answers.blocks > 1,
    })
}

/// `attenuate(value, datalogSource, keys, parameters)`.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn attenuate(
    value: &str,
    public_key: &[u8],
    source: &str,
    params: &[(String, Term)],
    engine: &impl BiscuitEngine,
) -> Result<String, Refusal> {
    if source.trim().is_empty() {
        return refuse(
            codes::STS_GNAP_0326,
            "an attenuation is a non-empty block of Datalog.",
        );
    }
    check_value(value)?;
    let mut names = BTreeSet::new();
    for (name, term) in params {
        if matches!(term, Term::Other) || !names.insert(name) {
            return refuse(
                codes::STS_GNAP_0326,
                format!(
                    "attenuation parameter \"{name}\" must be a string, \
                     boolean, integer or Date."
                ),
            );
        }
    }
    engine
        .attenuate(value, public_key, source, params)
        .await
        .map_err(|e| {
            unread(
                e,
                (codes::STS_GNAP_0326, "the attenuation block was refused"),
            )
        })
}
