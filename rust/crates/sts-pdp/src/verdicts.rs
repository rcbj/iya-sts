// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The verdicts the issuance policy gives besides Permit and Deny, each in
//! an obligation: what to do with a scope, whether a token may be exchanged
//! and as what, whether a session may be held or served across a
//! jurisdiction, whether a passkey may be registered or used, and which
//! GNAP access rights are issued
//! (`xacml/xacml_{scope,exchange,transfer,passkey,gnap_right}_verdicts`).
//!
//! **THE POLICY IN FORCE IS ASKED FIRST, THEN THE BUILT-IN ONE.** A realm's
//! own policy written before a question existed says nothing about it, and
//! the built-in one then answers. Where neither does, each question has its
//! own answer, and it is the strict one.
//!
//! They run inside a decision: a hot path, so the functions carry no span
//! (the logging rule's exemption).

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_xacml::builder::{vocabulary as v, AuthorizationRequest, Fact};
use sts_xacml::model::{category, types};
use sts_xacml::request::{Request, Response};

use crate::builtin::BuiltIn;
use crate::engine::{all_assigned, assigned, obligation, Engine, InForce};
use crate::js::{self, get, strings, text, truthy};
use crate::passkey_rules;
use crate::request;
use crate::store::Snapshot;
use crate::vocabulary::{
    exchange as ex, gnap_right as gr, passkey as pk, scope, transfer as tr,
};

/// Whose verdict it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecidedBy {
    /// The realm's own issuance policy.
    Policy,
    BuiltIn,
    /// No policy: the strict answer.
    Nothing,
}

impl DecidedBy {
    pub const fn as_str(self) -> &'static str {
        match self {
            DecidedBy::Policy => "policy",
            DecidedBy::BuiltIn => "built-in",
            DecidedBy::Nothing => "none",
        }
    }
}

/// Whom a question is put to.
pub enum Panel<'a> {
    /// The policy in force, then the built-in one, with the repository and
    /// the PIP: an enforcement point's question.
    InForce {
        engine: &'a Engine,
        realm: &'a str,
        /// `None` where policies are switched off or none is loaded.
        policy: Option<&'a InForce>,
        name: &'a str,
        snapshot: &'a Snapshot,
    },
    /// The built-in policy and nothing else: the gate's answer where the
    /// enforcement point gave none.
    BuiltInAlone { engine: &'a Engine, name: &'a str },
}

impl Panel<'_> {
    /// Asks each policy in turn until one's answer can be read.
    fn ask<T>(
        &self,
        request: &Request,
        read: impl Fn(&Response) -> Option<T>,
    ) -> Option<(T, DecidedBy)> {
        let (engine, name) = match self {
            Panel::InForce { engine, name, .. }
            | Panel::BuiltInAlone { engine, name } => (engine, name),
        };
        let mut fallen_back = true;
        if let Panel::InForce {
            realm,
            policy: Some(in_force),
            snapshot,
            ..
        } = self
        {
            if let Ok(policy) = &in_force.policy {
                fallen_back = !in_force.built_in;
                let by = if in_force.built_in {
                    DecidedBy::BuiltIn
                } else {
                    DecidedBy::Policy
                };
                let answer = engine.evaluate(realm, policy, request, snapshot);
                if let Some(found) = read(&answer) {
                    return Some((found, by));
                }
            }
        }
        if !fallen_back {
            return None;
        }
        let built = match engine.built_in(BuiltIn::Issuance, name) {
            Ok(built) => built,
            Err(why) => {
                tracing::debug!("the built-in policy did not load: {why}");
                return None;
            }
        };
        let answer = match self {
            Panel::InForce {
                realm, snapshot, ..
            } => engine.evaluate(realm, &built, request, snapshot),
            Panel::BuiltInAlone { .. } => {
                engine.evaluate_alone(&built, request)
            }
        };
        read(&answer).map(|found| (found, DecidedBy::BuiltIn))
    }
}

/// `application` or `user`.
fn kind_of(subject: Option<&Value>) -> &'static str {
    let kind = subject.and_then(|s| get(s, "kind"));
    if kind.and_then(Value::as_str) == Some("application") {
        "application"
    } else {
        "user"
    }
}

/// A new request of the kind every issuance question is.
fn new_request() -> AuthorizationRequest {
    AuthorizationRequest::new(true, false, true)
}

// ---- Scopes ---------------------------------------------------------------

/// What to do with one scope.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeVerdict {
    pub scope: String,
    pub verdict: String,
    pub code: String,
    pub decided_by: DecidedBy,
}

impl ScopeVerdict {
    pub fn to_json(&self) -> Value {
        json!({ "scope": self.scope, "verdict": self.verdict,
                "code": self.code, "decidedBy": self.decided_by.as_str() })
    }
}

/// `requestFor(question, fact)` of the scope question.
pub fn scope_request(q: &Value, fact: &Value) -> Request {
    let subject = get(q, "subject");
    let mut req = new_request();
    let name = text(subject.and_then(|s| get(s, "name")));
    req.principal(&name, Some(kind_of(subject)))
        .roles(strings(get(q, "held")))
        .target(&js::string(get(fact, "scope")), None)
        .requested_action(&js::text_or(get(q, "action"), scope::ACTION))
        .requested_scopes(strings(get(q, "requested")));
    let client = text(get(q, "client"));
    if !client.is_empty() {
        req.client(Some(&client));
    }
    if let Some(rows) = get(fact, "attributes").and_then(Value::as_array) {
        for row in rows {
            request::attribute_row(&mut req, row);
        }
    }
    req.category(category::ENVIRONMENT);
    let grant_type = text(get(q, "grantType"));
    if !grant_type.is_empty() {
        req.grant_type(Some(&grant_type));
    }
    let protocol = text(get(q, "protocol"));
    if !protocol.is_empty() {
        req.protocol(Some(&protocol));
    }
    let mode = text(get(q, "mode"));
    if !mode.is_empty() {
        req.mode(Some(&mode));
    }
    let stage = text(get(q, "stage"));
    if !stage.is_empty() {
        req.stage(Some(&stage));
    }
    if let Some(settings) = get(q, "settings").and_then(Value::as_object) {
        for (key, value) in settings {
            request::setting(&mut req, key, Some(value));
        }
    }
    if let Some(on) = get(q, "consentRequired").and_then(Value::as_bool) {
        let id = crate::vocabulary::issuance::CONSENT_REQUIRED;
        req.attribute(category::ENVIRONMENT, id, [on], Some(types::BOOLEAN));
    }
    req.build()
}

/// `verdictOf()`: an obligation whose verdict is none of the four drops.
fn scope_verdict_of(answer: &Response) -> Option<(String, String)> {
    let found = obligation(answer, scope::OBLIGATION)?;
    let said = assigned(found, scope::VERDICT);
    let known = scope::VERDICTS.contains(&said);
    let verdict = if known { said } else { "drop" };
    Some((
        verdict.to_string(),
        assigned(found, scope::CODE).to_string(),
    ))
}

/// The verdict on a scope no policy decided: a gated one is dropped.
pub fn undecided_scope(fact: &Value) -> ScopeVerdict {
    let gated = truthy(get(fact, "gated"));
    let dropped = codes::STS_ADMIN_0821.to_string();
    ScopeVerdict {
        scope: js::string(get(fact, "scope")),
        verdict: if gated { "drop" } else { "keep" }.to_string(),
        code: if gated { dropped } else { String::new() },
        decided_by: DecidedBy::Nothing,
    }
}

/// `decide()` of the scope question: a verdict for every scope.
pub fn scopes(panel: &Panel<'_>, q: &Value) -> Vec<ScopeVerdict> {
    let facts = get(q, "facts").and_then(Value::as_array);
    let each = facts.into_iter().flatten().map(|fact| {
        let request = scope_request(q, fact);
        match panel.ask(&request, scope_verdict_of) {
            Some(((verdict, code), decided_by)) => ScopeVerdict {
                scope: js::string(get(fact, "scope")),
                verdict,
                code,
                decided_by,
            },
            None => {
                let answer = undecided_scope(fact);
                tracing::warn!(
                    "{}xacml: no issuance policy, not even the built-in one, \
                     gave a verdict on \"{}\"; it is {}.",
                    tag(codes::STS_XACML_0078),
                    answer.scope,
                    if answer.verdict == "drop" {
                        "DROPPED, because its resource gates it"
                    } else {
                        "kept"
                    }
                );
                answer
            }
        }
    });
    each.collect()
}

// ---- Token exchange -------------------------------------------------------

/// Whether a token may be exchanged, and as what.
#[derive(Debug, Clone, PartialEq)]
pub enum ExchangeVerdict {
    Exchange {
        allowed: bool,
        refusal: String,
        enforced: bool,
        semantics: String,
        chosen: String,
        audience: String,
        decided_by: DecidedBy,
    },
    /// Whom a person's `may_act` names.
    MayAct {
        parties: Vec<String>,
        decided_by: DecidedBy,
    },
}

impl ExchangeVerdict {
    /// What is answered where nothing decided an exchange.
    pub fn undecided(chosen: String) -> ExchangeVerdict {
        ExchangeVerdict::Exchange {
            allowed: false,
            refusal: "policy".to_string(),
            enforced: true,
            semantics: String::new(),
            chosen,
            audience: String::new(),
            decided_by: DecidedBy::Nothing,
        }
    }

    pub fn allowed(&self) -> bool {
        match self {
            ExchangeVerdict::Exchange { allowed, .. } => *allowed,
            ExchangeVerdict::MayAct { .. } => true,
        }
    }

    pub fn refusal(&self) -> &str {
        match self {
            ExchangeVerdict::Exchange { refusal, .. } => refusal,
            ExchangeVerdict::MayAct { .. } => "",
        }
    }

    pub fn decided_by(&self) -> DecidedBy {
        match self {
            ExchangeVerdict::Exchange { decided_by, .. }
            | ExchangeVerdict::MayAct { decided_by, .. } => *decided_by,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            ExchangeVerdict::Exchange {
                allowed,
                refusal,
                enforced,
                semantics,
                chosen,
                audience,
                decided_by,
            } => json!({
                "verdict": if *allowed { "allow" } else { "refuse" },
                "refusal": refusal, "enforced": enforced,
                "semantics": semantics, "chosen": chosen,
                "audience": audience, "decidedBy": decided_by.as_str(),
            }),
            ExchangeVerdict::MayAct {
                parties,
                decided_by,
            } => json!({
                "verdict": "allow", "mayAct": parties,
                "decidedBy": decided_by.as_str(),
            }),
        }
    }
}

/// `requestFor(question)` of the exchange question, for one of its actions.
pub fn exchange_request(q: &Value, action: &str, facts: &Value) -> Request {
    let nothing = Value::Null;
    let settings = get(q, "settings").unwrap_or(&nothing);
    let mut req = new_request();
    req.requested_action(action);
    request::exchange(&mut req, facts);
    let mode = text(get(q, "mode"));
    let protocol = text(get(q, "protocol"));
    req.mode(Some(&mode)).protocol(Some(&protocol));
    for (key, name) in [
        ("delegation.defaultSemantics", "defaultSemantics"),
        ("delegation.actorRole", "actorRole"),
    ] {
        req.setting(key, Some(Fact::Text(text(get(settings, name)))));
    }
    if let Some(classic) = get(settings, "crossRealmClassicDelegation") {
        req.setting(
            "krb5.crossRealmClassicDelegation",
            Some(Fact::Boolean(truthy(Some(classic)))),
        );
    }
    realm_of(&mut req, q);
    req.build()
}

/// The realm, where the question names one.
fn realm_of(req: &mut AuthorizationRequest, q: &Value) {
    let realm = text(get(q, "realm"));
    if !realm.is_empty() {
        req.environment(v::REALM, [realm]);
    }
}

/// `chosenOf()`: delegation or impersonation, or no answer.
fn chosen_of(answer: &Response) -> Option<String> {
    all_assigned(answer, ex::CHOOSE_OBLIGATION, ex::CHOSEN)
        .into_iter()
        .next()
        .filter(|said| ex::SEMANTICS_VALUES.contains(&said.as_str()))
}

/// What a policy said of an exchange: refused where anything refuses it, or
/// where nothing allows it.
struct Said {
    allowed: bool,
    refusal: String,
    enforced: bool,
    semantics: String,
    audience: String,
}

fn exchange_said(answer: &Response) -> Option<Said> {
    let all = |id: &str| all_assigned(answer, ex::OBLIGATION, id);
    let first = |id: &str| all(id).into_iter().next().unwrap_or_default();
    let verdicts = all(ex::VERDICT);
    if verdicts.is_empty() {
        return None;
    }
    let says = |word: &str| verdicts.iter().any(|one| one == word);
    let allowed = says("allow") && !says("refuse");
    let mut refusal = first(ex::REFUSAL);
    if !allowed && refusal.is_empty() {
        refusal = "policy".to_string();
    }
    Some(Said {
        allowed,
        refusal,
        enforced: all(ex::ENFORCED).iter().any(|one| one == "true"),
        semantics: first(ex::ISSUED_SEMANTICS),
        audience: first(ex::AUDIENCE),
    })
}

/// `decide()` of the exchange question: the semantics are chosen first, and
/// the exchange is asked about with them.
pub fn exchange(panel: &Panel<'_>, q: &Value) -> ExchangeVerdict {
    let nothing = Value::Null;
    let facts = get(q, "facts").unwrap_or(&nothing);
    if get(q, "action").and_then(Value::as_str) == Some(ex::MAY_ACT_ACTION) {
        return may_act(panel, q, facts);
    }
    let choice = exchange_request(q, ex::CHOOSE_ACTION, facts);
    let chosen = panel
        .ask(&choice, chosen_of)
        .map(|(semantics, _)| semantics)
        .unwrap_or_default();
    let mut with = facts.as_object().cloned().unwrap_or_default();
    with.insert("semantics".to_string(), json!(chosen));
    let request =
        exchange_request(q, ex::EXCHANGE_ACTION, &Value::Object(with));
    let Some((said, decided_by)) = panel.ask(&request, exchange_said) else {
        let actor = get(facts, "actor").and_then(|a| get(a, "id"));
        tracing::error!(
            "{}xacml: no issuance policy, not even the built-in one, gave a \
             verdict on an exchange by \"{}\"; it is refused.",
            tag(codes::STS_XACML_0085),
            text(actor)
        );
        return ExchangeVerdict::undecided(chosen);
    };
    ExchangeVerdict::Exchange {
        allowed: said.allowed,
        refusal: said.refusal,
        enforced: said.enforced,
        semantics: said.semantics,
        chosen,
        audience: said.audience,
        decided_by,
    }
}

/// `decideMayAct()`: whom the person's tokens say may act for them. Where
/// nothing answers, their own choice stands.
fn may_act(panel: &Panel<'_>, q: &Value, facts: &Value) -> ExchangeVerdict {
    let subject = get(facts, "subject");
    let declared = strings(subject.and_then(|s| get(s, "delegates")));
    let request = exchange_request(q, ex::MAY_ACT_ACTION, facts);
    let read = |answer: &Response| {
        obligation(answer, ex::MAY_ACT_OBLIGATION)?;
        let id = ex::MAY_ACT_OBLIGATION;
        let parties = all_assigned(answer, id, ex::MAY_ACT_PARTY);
        Some(
            parties
                .into_iter()
                .filter(|one| !one.is_empty())
                .collect::<Vec<_>>(),
        )
    };
    match panel.ask(&request, read) {
        Some((parties, decided_by)) => ExchangeVerdict::MayAct {
            parties,
            decided_by,
        },
        None => {
            if !declared.is_empty() {
                tracing::error!(
                    "{}xacml: no issuance policy, not even the built-in one, \
                     answered the may_act question for \"{}\"; their own \
                     choice stands.",
                    tag(codes::STS_XACML_0087),
                    text(subject.and_then(|s| get(s, "id")))
                );
            }
            ExchangeVerdict::MayAct {
                parties: declared,
                decided_by: DecidedBy::Nothing,
            }
        }
    }
}

// ---- Transfers ------------------------------------------------------------

/// Whether a session may be held, a request served or attributes released
/// across a jurisdiction.
#[derive(Debug, Clone, PartialEq)]
pub struct TransferVerdict {
    pub verdict: String,
    pub decided_by: DecidedBy,
}

impl TransferVerdict {
    pub fn to_json(&self) -> Value {
        json!({ "verdict": self.verdict,
                "decidedBy": self.decided_by.as_str() })
    }

    /// Whether it lets the act go on.
    pub fn allowed(&self) -> bool {
        matches!(self.verdict.as_str(), "hold" | "serve" | "release")
    }
}

/// `requestFor(question)` of the transfer question.
pub fn transfer_request(q: &Value) -> Request {
    let mut req = new_request();
    req.principal(&text(get(q, "subject")), Some("user"))
        .target(&text(get(q, "category")), None)
        .requested_action(&text(get(q, "action")));
    request::transfer(&mut req, q);
    let hard = truthy(get(q, "hardGeofence"));
    req.setting("cells.hardGeofence", Some(Fact::Boolean(hard)));
    req.build()
}

/// The two verdicts that fit an action, the one that goes on first.
fn fits(action: &str) -> [&'static str; 2] {
    match action {
        tr::SERVE_ACTION => ["serve", "refuse"],
        tr::RELEASE_ACTION => ["release", "withhold"],
        _ => ["hold", "relay"],
    }
}

/// `strictReading()`: within a jurisdiction, or to one listed; a request is
/// still served elsewhere unless the geofence is hard.
pub fn strict_transfer(q: &Value) -> TransferVerdict {
    let home = get(q, "home").filter(|v| truthy(Some(v)));
    let same = home.is_some() && home == get(q, "serving");
    let permitted = same || truthy(get(q, "listed"));
    let action = text(get(q, "action"));
    let goes_on = if action == tr::SERVE_ACTION {
        permitted || !truthy(get(q, "hardGeofence"))
    } else {
        permitted
    };
    let [on, off] = fits(&action);
    TransferVerdict {
        verdict: if goes_on { on } else { off }.to_string(),
        decided_by: DecidedBy::Nothing,
    }
}

/// `decide()` of the transfer question.
pub fn transfer(panel: &Panel<'_>, q: &Value) -> TransferVerdict {
    let action = text(get(q, "action"));
    let read = |answer: &Response| {
        let found = obligation(answer, tr::OBLIGATION)?;
        let said = assigned(found, tr::VERDICT);
        let fits = fits(&action);
        // A verdict that does not fit the action is the one that stops it.
        let fitting = fits.iter().find(|one| **one == said);
        Some(fitting.unwrap_or(&fits[1]).to_string())
    };
    let request = transfer_request(q);
    if let Some((verdict, decided_by)) = panel.ask(&request, read) {
        return TransferVerdict {
            verdict,
            decided_by,
        };
    }
    let answer = strict_transfer(q);
    tracing::warn!(
        "{}xacml: no issuance policy, not even the built-in one, gave a \
         verdict on {} for {}>{}; the strict default answered {}.",
        tag(codes::STS_CELL_0180),
        action,
        js::text_or(get(q, "home"), "?"),
        js::text_or(get(q, "serving"), "?"),
        answer.verdict
    );
    answer
}

// ---- Passkeys -------------------------------------------------------------

/// Whether a passkey may be registered or used, or an account recovered.
#[derive(Debug, Clone, PartialEq)]
pub struct PasskeyVerdict {
    pub verdict: String,
    pub code: String,
    pub reason: String,
    pub decided_by: DecidedBy,
}

impl PasskeyVerdict {
    pub fn to_json(&self) -> Value {
        json!({ "verdict": self.verdict, "code": self.code,
                "reason": self.reason,
                "decidedBy": self.decided_by.as_str() })
    }

    pub fn allowed(&self) -> bool {
        self.verdict == "allow"
    }
}

/// `requestFor(question)` of the passkey question.
pub fn passkey_request(q: &Value) -> Request {
    let mut req = new_request();
    req.principal(&text(get(q, "subject")), Some("user"))
        .target("passkey", None)
        .requested_action(&text(get(q, "action")));
    request::passkey(&mut req, q);
    realm_of(&mut req, q);
    req.build()
}

/// `decide()` of the passkey question.
pub fn passkey(panel: &Panel<'_>, q: &Value) -> PasskeyVerdict {
    let action = text(get(q, "action"));
    let read = |answer: &Response| {
        let found = obligation(answer, pk::OBLIGATION)?;
        // Anything but `allow` refuses.
        if assigned(found, pk::VERDICT) == "allow" {
            return Some(("allow", String::new(), String::new()));
        }
        let reason = assigned(found, pk::REASON);
        let mut code = assigned(found, pk::CODE).to_string();
        if code.is_empty() {
            code = passkey_rules::code_for(reason, &action)
                .unwrap_or(codes::STS_AUTHN_0322)
                .to_string();
        }
        Some(("refuse", code, reason.to_string()))
    };
    let request = passkey_request(q);
    if let Some(((verdict, code, reason), by)) = panel.ask(&request, read) {
        return PasskeyVerdict {
            verdict: verdict.to_string(),
            code,
            reason,
            decided_by: by,
        };
    }
    let answer = passkey_rules::strict_reading(q);
    tracing::warn!(
        "{}xacml: no issuance policy, not even the built-in one, gave a \
         verdict on {}; the passkey rules read from the facts answered {}.",
        tag(codes::STS_AUTHN_0323),
        action,
        answer.verdict
    );
    answer
}

// ---- GNAP access rights ---------------------------------------------------

/// What to do with one access right.
#[derive(Debug, Clone, PartialEq)]
pub struct GnapRightVerdict {
    pub id: String,
    /// `keep`, `narrow` or `refuse`.
    pub verdict: String,
    pub code: String,
    /// The values taken off `actions`, `locations`, `datatypes` and
    /// `privileges`.
    pub drop: [Vec<String>; 4],
    pub max_lifetime_s: Option<f64>,
    /// `none`, `skippable`, `always`, or empty where nothing said.
    pub interaction: String,
    /// The levels the approving session must meet, every one.
    pub acr: Vec<String>,
    pub decided_by: DecidedBy,
}

/// The dimensions of [`GnapRightVerdict::drop`], in order.
pub const DROPPED: [&str; 4] =
    ["actions", "locations", "datatypes", "privileges"];

impl GnapRightVerdict {
    /// What is answered where no policy decided: a right is not issued
    /// because the engine broke.
    pub fn undecided(id: String) -> GnapRightVerdict {
        GnapRightVerdict {
            id,
            verdict: "refuse".to_string(),
            code: codes::STS_GNAP_0816.to_string(),
            drop: Default::default(),
            max_lifetime_s: None,
            interaction: String::new(),
            acr: Vec::new(),
            decided_by: DecidedBy::Nothing,
        }
    }

    pub fn to_json(&self) -> Value {
        let drop: js::Object = DROPPED
            .iter()
            .zip(&self.drop)
            .map(|(name, values)| (name.to_string(), json!(values)))
            .collect();
        json!({
            "id": self.id, "verdict": self.verdict, "code": self.code,
            "drop": drop,
            "maxLifetimeS": self.max_lifetime_s.map(js::json_number),
            "interaction": self.interaction, "acr": self.acr,
            "decidedBy": self.decided_by.as_str(),
        })
    }
}

/// `requestFor(question, facts)` of the access right question.
pub fn gnap_right_request(q: &Value, facts: &Value) -> Request {
    let subject = get(q, "subject");
    let mut req = new_request();
    let name = text(subject.and_then(|s| get(s, "name")));
    let id = text(get(facts, "right").and_then(|r| get(r, "id")));
    req.principal(&name, Some(kind_of(subject)))
        .target(&id, None)
        .requested_action(gr::ACTION);
    request::gnap_right(&mut req, facts);
    req.category(category::ENVIRONMENT);
    let of = |name: &str| text(get(q, name));
    let protocol = of("protocol");
    if !protocol.is_empty() {
        req.protocol(Some(&protocol));
    }
    let mode = of("mode");
    if !mode.is_empty() {
        req.mode(Some(&mode));
    }
    let stage = of("stage");
    if !stage.is_empty() {
        req.stage(Some(&stage));
    }
    if let Some(settings) = get(q, "settings").and_then(Value::as_object) {
        for (key, value) in settings {
            request::setting(&mut req, key, Some(value));
        }
    }
    req.build()
}

/// `verdictOf()`: every obligation about the right, merged — the most
/// severe verdict, the values dropped together, the shortest lifetime, the
/// most demanding interaction and every level asked for. A word nobody
/// knows refuses, or asks the person.
fn gnap_right_verdict_of(answer: &Response) -> Option<GnapRightVerdict> {
    let mut out = GnapRightVerdict::undecided(String::new());
    out.verdict = "keep".to_string();
    out.code = String::new();
    let rank = |word: &str| {
        gr::VERDICTS
            .iter()
            .position(|one| *one == word)
            .unwrap_or(2)
    };
    let asking =
        |word: &str| gr::INTERACTIONS.iter().position(|one| *one == word);
    let mut found = false;
    let about = answer
        .obligations
        .iter()
        .filter(|one| one.id == gr::OBLIGATION);
    for obligation in about {
        found = true;
        let mut verdict = assigned(obligation, gr::VERDICT).to_string();
        let mut code = assigned(obligation, gr::CODE).to_string();
        if !gr::VERDICTS.contains(&verdict.as_str()) {
            verdict = "refuse".to_string();
            if code.is_empty() {
                code = codes::STS_GNAP_0815.to_string();
            }
        }
        if rank(&verdict) > rank(&out.verdict) {
            out.verdict = verdict;
            out.code = code;
        } else if verdict == out.verdict && out.code.is_empty() {
            out.code = code;
        }
    }
    if !found {
        return None;
    }
    let every = |id: &str| all_assigned(answer, gr::OBLIGATION, id);
    for (into, id) in out.drop.iter_mut().zip([
        gr::DROP_ACTION,
        gr::DROP_LOCATION,
        gr::DROP_DATATYPE,
        gr::DROP_PRIVILEGE,
    ]) {
        for value in every(id) {
            if !into.contains(&value) {
                into.push(value);
            }
        }
    }
    for said in every(gr::INTERACTION) {
        let known = asking(&said).is_some();
        let wanted = if known { said } else { "always".to_string() };
        if out.interaction.is_empty()
            || asking(&wanted) > asking(&out.interaction)
        {
            out.interaction = wanted;
        }
    }
    for level in every(gr::REQUIRED_ACR) {
        if !level.is_empty() && !out.acr.contains(&level) {
            out.acr.push(level);
        }
    }
    for said in every(gr::MAX_LIFETIME) {
        let seconds =
            js::number_of_text(&said).filter(|n| n.fract() == 0.0 && *n > 0.0);
        if let Some(seconds) = seconds {
            let held = out.max_lifetime_s.unwrap_or(f64::INFINITY);
            out.max_lifetime_s = Some(held.min(seconds));
        }
    }
    if out.verdict == "keep" && out.drop.iter().any(|one| !one.is_empty()) {
        out.verdict = "narrow".to_string();
    }
    Some(out)
}

/// `decide()` of the access right question: a verdict for every right, and
/// a right nobody decided on is refused.
pub fn gnap_rights(panel: &Panel<'_>, q: &Value) -> Vec<GnapRightVerdict> {
    let rights = get(q, "rights").and_then(Value::as_array);
    let each = rights.into_iter().flatten().map(|facts| {
        let id = text(get(facts, "right").and_then(|r| get(r, "id")));
        let request = gnap_right_request(q, facts);
        match panel.ask(&request, gnap_right_verdict_of) {
            Some((found, decided_by)) => GnapRightVerdict {
                id,
                decided_by,
                ..found
            },
            None => {
                tracing::warn!(
                    "{}xacml: no issuance policy, not even the built-in one, \
                     gave a verdict on the GNAP access right \"{id}\"; it is \
                     REFUSED.",
                    tag(codes::STS_XACML_0168),
                );
                GnapRightVerdict::undecided(id)
            }
        }
    });
    each.collect()
}
