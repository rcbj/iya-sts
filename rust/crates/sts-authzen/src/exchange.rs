// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE OAUTH 2.0 TOKEN-EXCHANGE BINDING, ANSWERED (AuthZEN Token Issuance
//! Profile, `authzen/authzen_exchange.ts`): another authorization server
//! asks this one, before it issues, whether a token exchange may be done.
//!
//! **ONE POLICY DECIDES BOTH.** A gate tuple becomes the question an
//! exchange at this service's own token endpoint asks, a scope tuple the
//! scope question, and an authorization detail the fine-grained one, so the
//! answer sent to somebody else's server is the answer this one would act
//! on. Those questions are the [`ExchangeWorld`]'s; what is here is which
//! tuple is which, the types of the binding's context, and what each gate
//! says of a refusal.
//!
//! **EVERYTHING THE CALLER SAYS IS A CLAIM.** The subject token's members are
//! read for their type and are never verified again, so they can only
//! narrow: a scope outside the subject token's is refused, a lifetime is a
//! ceiling, and `authorization_details` bound a cell only where the token's
//! issuer is this realm's.
//!
//! `shape()`'s treatment of an `audience` and of `claims` is not ported:
//! nothing in this service builds an issuance that has either.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_xacml::js::{js_length, js_text, js_words};

use crate::catalogue::BINDING_CONTEXT;
use crate::map::Evaluation;
use crate::model::Refusal;

/// The token type short names, in the order a refusal lists them.
pub const TOKEN_TYPES: [&str; 8] = [
    "access_token",
    "refresh_token",
    "id_token",
    "jwt",
    "saml1",
    "saml2",
    "id_jag",
    "txn_token",
];
pub const SUBJECT_TYPES: [&str; 3] = ["user", "client", "workload"];
pub const CAPABILITY: &str = "urn:openid:authzen:capability:token-issuance";
pub const GATE_RESOURCE: &str = "audience";
pub const SCOPE_RESOURCE: &str = "protected_resource";
const GRANT: &str = "token_exchange";
/// The deepest `act` read, or sent.
pub const MAX_ACT_DEPTH: usize = 32;

/// Which half of a refusal each gate carries (`SUBJECT_REFUSALS`,
/// `PARTY_REFUSALS`).
const SUBJECT_REFUSALS: [&str; 4] =
    ["authority", "unregistered-target", "no-target", "targets"];
const PARTY_REFUSALS: [&str; 4] =
    ["intermediary", "semantics", "target", "may-act"];

/// One party of an exchange, as a tuple names it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Party {
    pub kind: String,
    pub id: String,
}

impl Party {
    fn of(body: &Value) -> Party {
        let subject = &body["subject"];
        Party {
            kind: js_text(&subject["type"]),
            id: js_text(&subject["id"]),
        }
    }

    /// `partyName()`: `urn:sts:client:<id>` is `<id>`.
    fn name(&self) -> &str {
        self.id
            .strip_prefix("urn:sts:client:")
            .filter(|rest| !rest.is_empty())
            .unwrap_or(&self.id)
    }
}

/// What a tuple of a batch is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryKind {
    /// An ordinary evaluation.
    #[default]
    None,
    SubjectGate,
    PartyGate,
    ExtraGate,
    OtherGate,
    UnregisteredGate,
    SubjectScope,
    PartyScope,
    StrangerScope,
    OrphanScope,
    SubjectDetail,
    StrangerDetail,
}

impl EntryKind {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub const fn name(self) -> &'static str {
        match self {
            EntryKind::None => "",
            EntryKind::SubjectGate => "subject-gate",
            EntryKind::PartyGate => "party-gate",
            EntryKind::ExtraGate => "extra-gate",
            EntryKind::OtherGate => "other-gate",
            EntryKind::UnregisteredGate => "unregistered-gate",
            EntryKind::SubjectScope => "subject-scope",
            EntryKind::PartyScope => "party-scope",
            EntryKind::StrangerScope => "stranger-scope",
            EntryKind::OrphanScope => "orphan-scope",
            EntryKind::SubjectDetail => "subject-detail",
            EntryKind::StrangerDetail => "stranger-detail",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub kind: EntryKind,
    pub token_type: String,
    group: Option<usize>,
}

/// The gates of one target and token type: the two parties of one exchange.
#[derive(Debug, Clone)]
struct Group {
    audience: String,
    token_type: String,
    subject: Party,
    party: Option<Party>,
    decided: Option<DecidedGroup>,
}

#[derive(Debug, Clone)]
struct DecidedGroup {
    decision: ExchangeDecision,
    expired: bool,
    issuance: Option<Map<String, Value>>,
}

/// A scope kept, or why it is not.
#[derive(Debug, Clone, PartialEq)]
struct ScopeAnswer {
    refused: Option<(&'static str, String)>,
}

type ScopeAnswers = HashMap<String, ScopeAnswer>;

/// A batch read as a whole, because what one tuple is depends on the others.
#[derive(Debug, Default)]
pub struct Plan {
    pub entries: Vec<Entry>,
    /// The base URL the request was asked at, for the realm's own issuer.
    pub as_base: String,
    groups: Vec<Group>,
    exchange_subject: Option<Party>,
    has_scopes: bool,
    scope_names: HashMap<Party, Vec<String>>,
    scope_answers: HashMap<(Party, bool, String), ScopeAnswers>,
}

/// The question put to the issuance policy, `delegation_policy.decide()`'s.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExchangeQuestion {
    pub actor: String,
    pub subject: String,
    pub source: Vec<String>,
    pub targets: Vec<String>,
    pub may_act_present: bool,
    pub may_act_names_actor: bool,
    /// What the policy may read of the AuthZEN request itself.
    pub authzen: Value,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExchangeDecision {
    pub allowed: bool,
    /// Whether a refusal refuses, or is only recorded (development).
    pub enforced: bool,
    pub refusal: String,
    pub why: String,
    pub semantics: String,
    pub authorized_by: String,
    pub decided_by: String,
}

/// Who a scope or a detail is decided for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PartyFacts {
    pub id: String,
    pub is_application: bool,
}

/// One scope the issuance policy did not keep.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeRefused {
    pub scope: String,
    /// `refuse` or `drop`.
    pub verdict: String,
    pub code: Option<ErrorCode>,
}

/// The scopes one party asks for, put to the exchange stage.
#[derive(Debug)]
pub struct ScopeStage<'a> {
    pub client: &'a str,
    pub asked: &'a [String],
    /// The subject token's scopes, `None` where it carries no `scope`.
    pub granted: Option<&'a [String]>,
}

/// One authorization detail put to its application's fine-grained policy.
#[derive(Debug)]
pub struct DetailQuestion<'a> {
    pub cell: &'a Value,
    pub client: &'a str,
    pub subject: &'a PartyFacts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailDecision {
    Permitted,
    Denied,
    /// The policy cannot be used, with its code: an error, never an answer.
    Unusable(&'static str),
}

/// What the binding asks of the rest of the service.
pub trait ExchangeWorld {
    fn now_s(&self) -> i64;
    /// The declared `authorization_details` types by name.
    fn declared_types(&self) -> Result<Value, String>;
    fn may_act_names(
        &self,
        may_act: &Value,
        sub: &str,
        aliases: &[String],
    ) -> bool;
    fn decide_exchange(&self, question: &ExchangeQuestion) -> ExchangeDecision;
    fn party_facts(&self, name: &str) -> PartyFacts;
    /// `oauth2.accessTokenTtlS` for one client; 0 where there is none.
    fn access_token_ttl_s(&self, client: &str) -> i64;
    fn scopes_refused(&self, asked: &ScopeStage<'_>) -> Vec<ScopeRefused>;
    /// The scopes the client does not declare (`scope_policy.judge()`).
    fn undeclared_scopes(&self, client: &str, asked: &[String]) -> Vec<String>;
    /// The scopes no role of the party authorizes, and why.
    fn unauthorized_scopes(
        &self,
        who: &PartyFacts,
        client: &str,
        asked: &[String],
    ) -> (Vec<String>, String);
    /// The issuer this realm signs with, '' where it cannot be told.
    fn own_issuer(&self, as_base: &str) -> String;
    /// `fgaStateOf(identifier).enforced`; an error is not `false`.
    fn enforces_fga(&self, identifier: &str) -> Result<bool, String>;
    /// Whether the subject token's details cover the cell.
    fn is_covered(&self, cell: &Value, details: Option<&Value>) -> bool;
    fn decide_detail(&self, asked: &DetailQuestion<'_>) -> DetailDecision;
}

/// The binding's own context, read (`readContext()`).
#[derive(Debug, Clone, Default)]
pub struct Fixed {
    pub client_id: String,
    pub subject_token_type: String,
    pub actor_token_type: String,
    pub subject_token: Map<String, Value>,
    pub act_depth: usize,
    pub may_act: Option<Value>,
    pub supplied: Vec<String>,
}

impl Fixed {
    // The subject token's scopes, `None` where it says nothing of any.
    fn token_scopes(&self) -> Option<Vec<String>> {
        self.subject_token
            .get("scope")
            .and_then(Value::as_str)
            .map(js_words)
    }
}

/// What a tuple of the binding is answered with.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    pub decision: bool,
    pub code: Option<&'static str>,
    pub why: String,
    pub issuance: Option<Map<String, Value>>,
    pub semantics: String,
    pub decided_by: String,
    pub xacml_decision: String,
    /// The question could not be decided: an error of the request.
    pub fault: bool,
}

impl Answer {
    fn no(code: &'static str, by: &str, why: impl Into<String>) -> Answer {
        Answer {
            code: Some(code),
            why: why.into(),
            decided_by: by.to_string(),
            ..Answer::default()
        }
    }

    fn denied(code: &'static str, by: &str, why: impl Into<String>) -> Answer {
        Answer {
            xacml_decision: "Deny".to_string(),
            ..Answer::no(code, by, why)
        }
    }
}

const FIXED_RULE: &str = "fixed rule";
const FINE_GRAINED: &str = "fine-grained authorization";

// `classify()`: a gate by its action, a scope by its resource type.
fn classify(body: &Value) -> (Classified, String) {
    let resource = body["resource"]["type"].as_str().unwrap_or("");
    if resource == SCOPE_RESOURCE {
        return (Classified::Scope, String::new());
    }
    if resource != GATE_RESOURCE {
        return (Classified::None, String::new());
    }
    let action = body["action"]["name"].as_str().unwrap_or("");
    let parts = action
        .strip_prefix("issue:")
        .and_then(|rest| rest.split_once(':'))
        .filter(|(kind, grant)| is_short_name(kind) && is_short_name(grant));
    let Some((kind, grant)) = parts else {
        return (Classified::None, String::new());
    };
    let what = if grant != GRANT {
        Classified::OtherGate
    } else if TOKEN_TYPES.contains(&kind) {
        Classified::Gate
    } else {
        Classified::UnregisteredGate
    };
    (what, kind.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classified {
    None,
    Scope,
    Gate,
    OtherGate,
    UnregisteredGate,
}

// `[a-z][a-z0-9_]{0,20}`.
fn is_short_name(text: &str) -> bool {
    text.len() <= 21
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The binding, over what it asks.
pub struct TokenExchange<'w> {
    world: &'w dyn ExchangeWorld,
    is_on: bool,
}

impl<'w> TokenExchange<'w> {
    /// `is_on` is `authzen.tokenExchange`.
    pub const fn new(
        world: &'w dyn ExchangeWorld,
        is_on: bool,
    ) -> TokenExchange<'w> {
        TokenExchange { world, is_on }
    }

    /// `plan()` and `noteScopes()`: which tuple is which. The first gate of
    /// a target and type is the subject's, one naming somebody else is the
    /// requesting party's, and a third is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn plan(&self, bodies: &[Value], as_base: &str) -> Plan {
        let mut out = Plan {
            as_base: as_base.to_string(),
            ..Plan::default()
        };
        if !self.is_on {
            out.entries = vec![Entry::default(); bodies.len()];
            return out;
        }
        let mut declared: Option<Value> = None;
        let mut transaction_parties: Vec<Party> = Vec::new();
        let mut classified = Vec::with_capacity(bodies.len());
        for body in bodies {
            let (what, token_type) = classify(body);
            let mut entry = Entry {
                token_type,
                ..Entry::default()
            };
            match what {
                Classified::Gate => {
                    self.gate(&mut out, &mut entry, body);
                    let is_transaction = entry.kind == EntryKind::PartyGate
                        && entry.token_type == "txn_token";
                    if is_transaction {
                        transaction_parties.push(Party::of(body));
                    }
                }
                Classified::OtherGate => entry.kind = EntryKind::OtherGate,
                Classified::UnregisteredGate => {
                    entry.kind = EntryKind::UnregisteredGate;
                }
                Classified::Scope => {
                    out.has_scopes = true;
                    entry.kind = EntryKind::OrphanScope;
                }
                Classified::None => {
                    let kind = body["resource"]["type"].as_str().unwrap_or("");
                    if !kind.is_empty() && kind != GATE_RESOURCE {
                        let types = declared
                            .get_or_insert_with(|| self.types_planned());
                        if types.get(kind).is_some() {
                            entry.kind = EntryKind::StrangerDetail;
                        }
                    }
                }
            }
            classified.push(what);
            out.entries.push(entry);
        }
        for (i, body) in bodies.iter().enumerate() {
            let subject = Party::of(body);
            let is_subject = out.exchange_subject.as_ref() == Some(&subject);
            let has_gate = out.exchange_subject.is_some();
            let entry = &mut out.entries[i];
            if classified[i] == Classified::Scope {
                entry.kind = if !has_gate {
                    EntryKind::OrphanScope
                } else if is_subject {
                    EntryKind::SubjectScope
                } else if transaction_parties.contains(&subject) {
                    EntryKind::PartyScope
                } else {
                    EntryKind::StrangerScope
                };
            } else if entry.kind == EntryKind::StrangerDetail {
                if !has_gate {
                    entry.kind = EntryKind::None;
                } else if is_subject {
                    entry.kind = EntryKind::SubjectDetail;
                }
            }
            if matches!(
                entry.kind,
                EntryKind::SubjectScope | EntryKind::PartyScope
            ) {
                let scope = js_text(&body["action"]["name"]);
                let names = out.scope_names.entry(subject).or_default();
                if !scope.is_empty() && !names.contains(&scope) {
                    names.push(scope);
                }
            }
        }
        out
    }

    fn types_planned(&self) -> Value {
        self.world.declared_types().unwrap_or_else(|why| {
            tracing::error!(
                "{}authzen: the authorization-detail types could not be read \
                 while planning a token-exchange batch, so no detail tuple is \
                 recognized: {why}",
                sts_core::log::tag(codes::STS_AUTHZEN_0131)
            );
            json!({})
        })
    }

    fn gate(&self, out: &mut Plan, entry: &mut Entry, body: &Value) {
        let audience = js_text(&body["resource"]["id"]);
        let subject = Party::of(body);
        let found = out.groups.iter().position(|one| {
            one.audience == audience && one.token_type == entry.token_type
        });
        let Some(at) = found else {
            out.exchange_subject.get_or_insert_with(|| subject.clone());
            out.groups.push(Group {
                audience,
                token_type: entry.token_type.clone(),
                subject,
                party: None,
                decided: None,
            });
            entry.kind = EntryKind::SubjectGate;
            entry.group = Some(out.groups.len() - 1);
            return;
        };
        let group = &mut out.groups[at];
        entry.group = Some(at);
        entry.kind = if subject == group.subject {
            EntryKind::SubjectGate
        } else if group.party.is_none() {
            group.party = Some(subject);
            EntryKind::PartyGate
        } else if group.party.as_ref() == Some(&subject) {
            EntryKind::PartyGate
        } else {
            EntryKind::ExtraGate
        };
    }

    /// `strayContext()`: the binding's context on a request that is not one
    /// of its tuples, which nothing would read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stray_context(&self, body: &Value) -> Option<String> {
        let context = body["context"].as_object()?;
        let named = BINDING_CONTEXT
            .iter()
            .find(|key| context.contains_key(**key))?;
        let end = if self.is_on {
            "."
        } else {
            "; the binding is off in this realm (authzen.tokenExchange)."
        };
        Some(format!(
            "context.{named} is read by the OAuth token-exchange binding's \
             fixed rules, and only on its gate, scope and \
             authorization-detail tuples (resource.type audience, \
             protected_resource, or a declared authorization_details type \
             beside a gate){end}"
        ))
    }

    /// `answer()`: one tuple decided.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answer(
        &self,
        plan: &mut Plan,
        index: usize,
        body: &Value,
        fixed: &Fixed,
        evaluation: &Evaluation,
        trusted: (&str, &str),
    ) -> Answer {
        let entry = plan.entries[index].clone();
        let fixed_false = |code: sts_core::errors::ErrorCode, why: String| {
            Answer::no(code.as_str(), FIXED_RULE, why)
        };
        match entry.kind {
            EntryKind::None => fixed_false(
                codes::STS_AUTHZEN_0105,
                "The tuple is not one of the binding's.".to_string(),
            ),
            EntryKind::StrangerDetail => fixed_false(
                codes::STS_AUTHZEN_0128,
                "An authorization-detail tuple names the exchange subject; \
                 this one names somebody else."
                    .to_string(),
            ),
            EntryKind::SubjectDetail => {
                self.detail_verdict(body, fixed, &plan.as_base)
            }
            EntryKind::OtherGate => fixed_false(
                codes::STS_AUTHZEN_0103,
                format!(
                    "This PDP decides the token-exchange gate only; {} names \
                     another grant.",
                    js_text(&body["action"]["name"])
                ),
            ),
            EntryKind::UnregisteredGate => fixed_false(
                codes::STS_AUTHZEN_0104,
                format!(
                    "\"{}\" is not a registered token type short name ({}).",
                    entry.token_type,
                    TOKEN_TYPES.join(", ")
                ),
            ),
            EntryKind::ExtraGate => fixed_false(
                codes::STS_AUTHZEN_0107,
                "A token exchange has two parties; this gate names a third \
                 subject for the same target and token type."
                    .to_string(),
            ),
            EntryKind::OrphanScope => fixed_false(
                codes::STS_AUTHZEN_0105,
                "A scope tuple is decided beside its token-exchange gate \
                 (issue:<type>:token_exchange on an audience), and this \
                 request carries none."
                    .to_string(),
            ),
            EntryKind::StrangerScope => fixed_false(
                codes::STS_AUTHZEN_0106,
                "A scope tuple names the exchange subject (or, for a \
                 Txn-Token, the requesting party); this one names somebody \
                 else."
                    .to_string(),
            ),
            EntryKind::SubjectScope | EntryKind::PartyScope => {
                self.scope_answer(plan, body, fixed)
            }
            EntryKind::SubjectGate | EntryKind::PartyGate => {
                self.gate_answer(plan, &entry, fixed, evaluation, trusted)
            }
        }
    }

    fn scope_answer(
        &self,
        plan: &mut Plan,
        body: &Value,
        fixed: &Fixed,
    ) -> Answer {
        let scope = js_text(&body["action"]["name"]);
        let party = Party::of(body);
        let asked = plan.scope_names.get(&party).cloned().unwrap_or_default();
        let answers = self.scope_answers(plan, &party, fixed, &asked, false);
        let refused = match answers.get(&scope) {
            Some(one) => one.refused.clone(),
            None => Some((
                codes::STS_AUTHZEN_0111.as_str(),
                "not decided".to_string(),
            )),
        };
        let by = "issuance policy";
        match refused {
            Some((code, why)) => Answer::denied(
                code,
                by,
                format!("\"{scope}\" is not granted: {why}."),
            ),
            None => Answer {
                decision: true,
                why: format!(
                    "The issuance policy, the client's declaration and the \
                     roles keep \"{scope}\"."
                ),
                decided_by: by.to_string(),
                xacml_decision: "Permit".to_string(),
                ..Answer::default()
            },
        }
    }

    // `questionFor()`.
    fn question_for(
        &self,
        group: &Group,
        fixed: &Fixed,
        evaluation: &Evaluation,
        trusted: (&str, &str),
    ) -> ExchangeQuestion {
        let party = group.party.as_ref().unwrap_or(&group.subject);
        let actor = party.name().to_string();
        let token = &fixed.subject_token;
        let member = |name: &str| token.get(name).map(js_text);
        let mut source = match token.get("aud") {
            Some(Value::Array(all)) => all.iter().map(js_text).collect(),
            other => other
                .map(js_text)
                .filter(|one| !one.is_empty())
                .into_iter()
                .collect::<Vec<String>>(),
        };
        source.push(member("client_id").unwrap_or_default());
        source.push(member("azp").unwrap_or_default());
        let aliases: Vec<String> =
            [actor.clone(), format!("urn:sts:client:{actor}")]
                .into_iter()
                .filter(|one| *one != party.id)
                .collect();
        let names_actor = fixed.may_act.as_ref().is_some_and(|may_act| {
            self.world.may_act_names(may_act, &party.id, &aliases)
        });
        let mut supplied = evaluation.supplied.clone();
        supplied.extend(fixed.supplied.iter().cloned());
        let attributes: Vec<Value> = evaluation
            .attributes
            .iter()
            .map(|one| {
                json!({ "category": one.category,
                        "attributeId": one.attribute_id,
                        "dataType": one.data_type, "values": one.values })
            })
            .collect();
        ExchangeQuestion {
            actor,
            subject: group.subject.name().to_string(),
            source,
            targets: Some(group.audience.clone())
                .filter(|one| !one.is_empty())
                .into_iter()
                .collect(),
            may_act_present: fixed.may_act.is_some(),
            may_act_names_actor: names_actor,
            authzen: json!({
                "caller": trusted.0, "application": trusted.1,
                "subjectType": group.subject.kind, "actorType": party.kind,
                "tokenType": group.token_type,
                "subjectTokenType": fixed.subject_token_type,
                "actorTokenType": fixed.actor_token_type,
                "actDepth": fixed.act_depth, "supplied": supplied,
                "attributes": attributes,
            }),
        }
    }

    // `decideGroup()`: the two gates of one exchange are one question.
    fn decide_group(
        &self,
        plan: &mut Plan,
        at: usize,
        fixed: &Fixed,
        evaluation: &Evaluation,
        trusted: (&str, &str),
    ) -> DecidedGroup {
        if let Some(decided) = &plan.groups[at].decided {
            return decided.clone();
        }
        let group = plan.groups[at].clone();
        let question = self.question_for(&group, fixed, evaluation, trusted);
        let decision = self.world.decide_exchange(&question);
        let mut out = DecidedGroup {
            expired: false,
            issuance: None,
            decision,
        };
        if out.decision.allowed || !out.decision.enforced {
            match self.issuance(plan, &group, fixed) {
                Some(issuance) if issuance.is_empty() => {}
                Some(issuance) => out.issuance = Some(issuance),
                None => out.expired = true,
            }
        }
        plan.groups[at].decided = Some(out.clone());
        out
    }

    // `issuance()`: what the token may be, and `None` where the subject
    // token has no lifetime left.
    fn issuance(
        &self,
        plan: &mut Plan,
        group: &Group,
        fixed: &Fixed,
    ) -> Option<Map<String, Value>> {
        let mut ceiling: Option<i64> = None;
        let expires = fixed.subject_token.get("exp").and_then(whole);
        if let Some(expires) = expires {
            let left = expires.saturating_sub(self.world.now_s());
            if left <= 0 {
                return None;
            }
            ceiling = Some(left);
        }
        if group.token_type == "access_token" {
            let client = if fixed.client_id.is_empty() {
                group.party.as_ref().map(Party::name).unwrap_or("")
            } else {
                &fixed.client_id
            };
            let ttl = self.world.access_token_ttl_s(client);
            if ttl > 0 {
                ceiling = Some(ceiling.map_or(ttl, |held| held.min(ttl)));
            }
        }
        let mut out = Map::new();
        if let Some(ceiling) = ceiling {
            out.insert("token_lifetime".to_string(), json!(ceiling));
        }
        if let Some(asked) = fixed.token_scopes().filter(|_| !plan.has_scopes) {
            let answers =
                self.scope_answers(plan, &group.subject, fixed, &asked, true);
            let kept: Vec<String> = asked
                .into_iter()
                .filter(|one| {
                    answers.get(one).is_some_and(|a| a.refused.is_none())
                })
                .collect();
            out.insert("granted_scope".to_string(), json!(kept.join(" ")));
        }
        Some(out)
    }

    // `scopeVerdicts()`: the issuance policy at the exchange stage, then the
    // client's declaration, then the roles, the first to refuse a scope
    // saying why. `inherited` is a scope read off the subject token rather
    // than asked for, which the exchange stage has nothing to say about.
    fn scope_answers(
        &self,
        plan: &mut Plan,
        party: &Party,
        fixed: &Fixed,
        asked: &[String],
        inherited: bool,
    ) -> ScopeAnswers {
        let key = (party.clone(), inherited, asked.join(" "));
        if let Some(held) = plan.scope_answers.get(&key) {
            return held.clone();
        }
        let is_subject = plan
            .exchange_subject
            .as_ref()
            .is_none_or(|one| one == party);
        let client = if is_subject {
            fixed.client_id.as_str()
        } else {
            party.name()
        };
        let mut out: ScopeAnswers = asked
            .iter()
            .map(|one| (one.clone(), ScopeAnswer { refused: None }))
            .collect();
        let mut refuse = |scope: &str, code: &'static str, why: String| {
            if let Some(held) = out.get_mut(scope) {
                held.refused.get_or_insert((code, why));
            }
        };
        if !asked.is_empty() {
            if is_subject && !inherited {
                let granted = fixed.token_scopes();
                let stage = ScopeStage {
                    client,
                    asked,
                    granted: granted.as_deref(),
                };
                for one in self.world.scopes_refused(&stage) {
                    let verb = if one.verdict == "refuse" {
                        "refuses"
                    } else {
                        "drops"
                    };
                    let code = one
                        .code
                        .map(|code| format!(" ({})", code.as_str()))
                        .unwrap_or_default();
                    refuse(
                        &one.scope,
                        codes::STS_AUTHZEN_0111.as_str(),
                        format!(
                            "the issuance policy {verb} it at the exchange \
                             stage{code}"
                        ),
                    );
                }
            }
            for one in self.world.undeclared_scopes(client, asked) {
                refuse(
                    &one,
                    codes::STS_AUTHZEN_0112.as_str(),
                    format!(
                        "the client \"{client}\" does not declare it \
                         (oauthAllowedScope)"
                    ),
                );
            }
            let mut who = self.world.party_facts(party.name());
            if who.id.is_empty() {
                who.id = party.name().to_string();
            }
            let (removed, why) =
                self.world.unauthorized_scopes(&who, client, asked);
            let why = if why.is_empty() {
                format!("no role of \"{}\" authorizes it", who.id)
            } else {
                why
            };
            for one in removed {
                let code = codes::STS_AUTHZEN_0113.as_str();
                refuse(&one, code, why.clone());
            }
        }
        plan.scope_answers.insert(key, out.clone());
        out
    }

    fn gate_answer(
        &self,
        plan: &mut Plan,
        entry: &Entry,
        fixed: &Fixed,
        evaluation: &Evaluation,
        trusted: (&str, &str),
    ) -> Answer {
        let Some(at) = entry.group else {
            return Answer::denied(
                codes::STS_AUTHZEN_0108.as_str(),
                FIXED_RULE,
                "The gate belongs to no exchange.",
            );
        };
        let decided = self.decide_group(plan, at, fixed, evaluation, trusted);
        let decision = &decided.decision;
        let is_party = entry.kind == EntryKind::PartyGate;
        let refusal = decision.refusal.as_str();
        // One policy answer, said on the gate it is about. A refusal neither
        // list names is said on both.
        let (mine, theirs) = if is_party {
            (PARTY_REFUSALS, SUBJECT_REFUSALS)
        } else {
            (SUBJECT_REFUSALS, PARTY_REFUSALS)
        };
        let about_me = !theirs.contains(&refusal) || mine.contains(&refusal);
        let has_party = plan.groups[at].party.is_some();
        let refuses_this = !decision.allowed && (!has_party || about_me);
        let mut out = Answer {
            semantics: decision.semantics.clone(),
            decided_by: decision.decided_by.clone(),
            xacml_decision: "Deny".to_string(),
            ..Answer::default()
        };
        if refuses_this && decision.enforced {
            let code = if is_party {
                codes::STS_AUTHZEN_0109
            } else {
                codes::STS_AUTHZEN_0108
            };
            out.code = Some(code.as_str());
            out.why = format!(
                "The issuance policy refused the exchange ({refusal}): {}",
                decision.why
            );
            return out;
        }
        if decided.expired && !is_party {
            out.code = Some(codes::STS_AUTHZEN_0114.as_str());
            out.why = "The subject token has no lifetime left \
                       (subject_token.exp), so any token_lifetime would be 0, \
                       which the profile reads as a denial."
                .to_string();
            return out;
        }
        out.decision = true;
        out.xacml_decision = "Permit".to_string();
        if refuses_this {
            out.code = Some(codes::STS_AUTHZEN_0110.as_str());
            out.why = format!(
                "Development mode: the local token endpoint would issue this \
                 exchange, so this gate answers true; product would refuse \
                 it ({refusal}): {}",
                decision.why
            );
        } else if !decision.allowed {
            out.why =
                format!("The other gate carries the refusal ({refusal}).");
        } else {
            out.why = format!(
                "The issuance policy allowed {}: {}",
                out.semantics, decision.authorized_by
            );
        }
        if !is_party {
            out.issuance = decided.issuance;
        }
        out
    }

    // `detailVerdict()`: one cell of an authorization detail.
    fn detail_verdict(
        &self,
        body: &Value,
        fixed: &Fixed,
        as_base: &str,
    ) -> Answer {
        let cell = detail_cell(body);
        let refused = codes::STS_AUTHZEN_0129.as_str();
        let types = match self.world.declared_types() {
            Ok(types) => types,
            Err(why) => {
                tracing::error!(
                    "{}authzen: the authorization-detail types could not be \
                     read, so the cell is not granted: {why}",
                    sts_core::log::tag(codes::STS_AUTHZEN_0131)
                );
                return Answer::denied(
                    refused,
                    FIXED_RULE,
                    "The authorization-detail types could not be read, so \
                     the cell is not granted.",
                );
            }
        };
        let kind = cell["type"].as_str().unwrap_or("");
        let Some(definition) = types.get(kind).filter(|d| !d.is_null()) else {
            return Answer::denied(
                refused,
                FIXED_RULE,
                "The type is not one this realm declares, so the cell is not \
                 granted.",
            );
        };
        let unusable = |code: &'static str| Answer {
            fault: true,
            ..Answer::no(
                code,
                FINE_GRAINED,
                "The application's fine-grained authorization policy cannot \
                 be used, so the request could not be evaluated.",
            )
        };
        let owner = js_text(&definition["identifier"]);
        let enforced = match self.world.enforces_fga(&owner) {
            Ok(enforced) => enforced,
            Err(why) => {
                tracing::error!(
                    "{}authzen: whether \"{owner}\" enforces fine-grained \
                     authorization could not be read: {why}",
                    sts_core::log::tag(codes::STS_AUTHZEN_0046)
                );
                return unusable(codes::STS_FGA_0015.as_str());
            }
        };
        if !enforced {
            return Answer {
                decision: true,
                decided_by: FIXED_RULE.to_string(),
                xacml_decision: "Permit".to_string(),
                why: "The type is declared and does not enforce fine-grained \
                      authorization, so the cell is granted as asked."
                    .to_string(),
                ..Answer::default()
            };
        }
        let token = &fixed.subject_token;
        let own = self.world.own_issuer(as_base);
        let issued_here = !own.is_empty()
            && token.get("iss").and_then(Value::as_str) == Some(own.as_str());
        // Only a token this realm issued bounds anything.
        let bound = token.get("authorization_details").filter(|_| issued_here);
        if !issued_here || !self.world.is_covered(&cell, bound) {
            return Answer::denied(
                refused,
                FIXED_RULE,
                "The cell is not covered by the subject token's \
                 authorization_details, or the subject token was not issued \
                 here.",
            );
        }
        let party = Party::of(body);
        let mut subject = self.world.party_facts(party.name());
        if subject.id.is_empty() {
            subject.id = party.name().to_string();
        }
        let decided = self.world.decide_detail(&DetailQuestion {
            cell: &cell,
            client: &fixed.client_id,
            subject: &subject,
        });
        match decided {
            DetailDecision::Permitted => Answer {
                decision: true,
                decided_by: FINE_GRAINED.to_string(),
                xacml_decision: "Permit".to_string(),
                why: "The application's fine-grained authorization policy \
                      permits the cell."
                    .to_string(),
                ..Answer::default()
            },
            DetailDecision::Denied => Answer::denied(
                codes::STS_AUTHZEN_0130.as_str(),
                FINE_GRAINED,
                "The application's fine-grained authorization policy does \
                 not permit the cell.",
            ),
            DetailDecision::Unusable(code) => unusable(code),
        }
    }
}

/// `detailCell()`: the authorization detail one tuple stands for, its
/// action split at the LAST colon into an action and a datatype.
#[tracing::instrument(level = "debug", skip_all)]
pub fn detail_cell(body: &Value) -> Value {
    let mut cell = Map::new();
    cell.insert(
        "type".to_string(),
        json!(js_text(&body["resource"]["type"])),
    );
    let id = body["resource"]["id"].as_str().unwrap_or("");
    if !id.is_empty() {
        cell.insert("locations".to_string(), json!([id]));
    }
    let name = body["action"]["name"].as_str().unwrap_or("");
    if !name.is_empty() && name != "authorization_detail" {
        match name.rsplit_once(':') {
            Some((action, datatype)) => {
                cell.insert("actions".to_string(), json!([action]));
                cell.insert("datatypes".to_string(), json!([datatype]));
            }
            None => {
                cell.insert("actions".to_string(), json!([name]));
            }
        }
    }
    Value::Object(cell)
}

/// `describe()`: the audit row's words for a tuple.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(entry: &Entry, answer: &Answer) -> String {
    let mut out = format!("token exchange binding: {}", entry.kind.name());
    if !entry.token_type.is_empty() {
        out.push_str(&format!(" ({})", entry.token_type));
    }
    if !answer.semantics.is_empty() {
        out.push_str(&format!(", semantics {}", answer.semantics));
    }
    if !answer.decided_by.is_empty() {
        out.push_str(&format!(", decided by {}", answer.decided_by));
    }
    if let Some(code) = answer.code {
        out.push_str(&format!(", {code}"));
    }
    if let Some(issuance) = &answer.issuance {
        let names: Vec<&str> = issuance.keys().map(String::as_str).collect();
        out.push_str(&format!(", shaped {}", names.join("+")));
    }
    out
}

// ---------------------------------------------------------------------------
// THE BINDING'S CONTEXT.
// ---------------------------------------------------------------------------

/// The JSON type of a member the binding reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    Text,
    Texts,
    TextOrTexts,
    Integer,
    Object,
    Objects,
}

const CONTEXT_TYPES: [(&str, Type); 11] = [
    ("client_id", Type::Text),
    ("acr", Type::Text),
    ("amr", Type::Texts),
    ("auth_time", Type::Integer),
    ("cnf", Type::Object),
    ("jti", Type::Text),
    ("subject_token_type", Type::Text),
    ("actor_token_type", Type::Text),
    ("subject_token", Type::Object),
    ("act", Type::Object),
    ("may_act", Type::Object),
];

const SUBJECT_TOKEN_CLAIMS: [(&str, Type); 7] = [
    ("iss", Type::Text),
    ("aud", Type::TextOrTexts),
    ("client_id", Type::Text),
    ("azp", Type::Text),
    ("scope", Type::Text),
    ("exp", Type::Integer),
    ("authorization_details", Type::Objects),
];

const MAX_TEXT: usize = 2048;
const MAX_LIST: usize = 64;
const MAX_ITEM: usize = 256;

/// `Number.isSafeInteger()`'s bound.
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// A whole number JavaScript holds exactly.
/// A hot path, so it carries no span (the logging rule's exemption).
pub(crate) fn whole(value: &Value) -> Option<i64> {
    let n = value.as_f64()?;
    (n.fract() == 0.0 && n.abs() <= MAX_SAFE).then_some(n as i64)
}

impl Type {
    /// Whether a value is of the type, and within its bound.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn fits(self, value: &Value) -> bool {
        match self {
            Type::Text => {
                value.as_str().is_some_and(|t| js_length(t) <= MAX_TEXT)
            }
            Type::Texts => value.as_array().is_some_and(|all| {
                all.len() <= MAX_LIST
                    && all.iter().all(|one| {
                        one.as_str().is_some_and(|t| js_length(t) <= MAX_ITEM)
                    })
            }),
            Type::TextOrTexts => {
                Type::Text.fits(value) || Type::Texts.fits(value)
            }
            Type::Integer => whole(value).is_some(),
            Type::Object => value.is_object(),
            Type::Objects => value.as_array().is_some_and(|all| {
                all.len() <= MAX_LIST && all.iter().all(Value::is_object)
            }),
        }
    }

    const fn phrase(self) -> &'static str {
        match self {
            Type::Text => "a string",
            Type::Texts => "an array of strings",
            Type::TextOrTexts => "a string or an array of strings",
            Type::Integer => "a whole number",
            Type::Object => "a JSON object",
            Type::Objects => "an array of JSON objects",
        }
    }
}

/// How deep `act` is nested, `None` past [`MAX_ACT_DEPTH`].
#[tracing::instrument(level = "debug", skip_all)]
pub fn act_depth(act: &Value) -> Option<usize> {
    let mut depth = 0;
    let mut link = act;
    while link.is_object() {
        depth += 1;
        if depth > MAX_ACT_DEPTH {
            return None;
        }
        link = &link["act"];
    }
    Some(depth)
}

/// `readContext()`: the binding's members, and the request without them,
/// which the catalogue then reads as any other.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read_context(body: &Value) -> Result<(Fixed, Value), Refusal> {
    let bad = |message: String| Refusal::bad(codes::STS_AUTHZEN_0100, message);
    let mut rest = body.clone();
    let mut fixed = Fixed::default();
    let Some(context) = body["context"].as_object() else {
        return Ok((fixed, rest));
    };
    for (key, kind) in CONTEXT_TYPES {
        let Some(value) = context.get(key) else {
            continue;
        };
        if !kind.fits(value) {
            return Err(bad(format!(
                "context.{key} must be {} (the token-exchange binding gives \
                 each of its context keys one JSON type).",
                kind.phrase()
            )));
        }
        fixed.supplied.push(format!("context.{key}"));
    }
    let member = |key: &str| {
        context
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    if let Some(token) = context.get("subject_token").and_then(Value::as_object)
    {
        for (claim, kind) in SUBJECT_TOKEN_CLAIMS {
            if token.get(claim).is_some_and(|value| !kind.fits(value)) {
                return Err(bad(format!(
                    "context.subject_token.{claim} must be {}.",
                    kind.phrase()
                )));
            }
        }
        fixed.subject_token = token.clone();
    }
    let act = context.get("act").unwrap_or(&Value::Null);
    fixed.act_depth = act_depth(act).ok_or_else(|| {
        bad(format!(
            "context.act is nested more than {MAX_ACT_DEPTH} deep."
        ))
    })?;
    fixed.may_act = context.get("may_act").cloned();
    if fixed
        .may_act
        .as_ref()
        .is_some_and(|m| !m["sub"].is_string())
    {
        return Err(bad("context.may_act must carry sub, a string (RFC 8693 \
                        section 4.4)."
            .to_string()));
    }
    fixed.client_id = member("client_id");
    fixed.subject_token_type = member("subject_token_type");
    fixed.actor_token_type = member("actor_token_type");
    let others: Map<String, Value> = context
        .iter()
        .filter(|(key, _)| !BINDING_CONTEXT.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if let Some(members) = rest.as_object_mut() {
        if others.is_empty() {
            members.shift_remove("context");
        } else {
            members.insert("context".to_string(), Value::Object(others));
        }
    }
    Ok((fixed, rest))
}

/// `SUBJECT_TYPES`' check on a tuple whose subject the binding reads.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_type_problem(kind: EntryKind, body: &Value) -> Option<Refusal> {
    let is_typed =
        !matches!(kind, EntryKind::OtherGate | EntryKind::UnregisteredGate);
    let given = body["subject"].get("type")?;
    let known = given
        .as_str()
        .is_some_and(|one| SUBJECT_TYPES.contains(&one));
    (is_typed && !known).then(|| {
        Refusal::bad(
            codes::STS_AUTHZEN_0102,
            format!(
                "subject.type of a token-exchange tuple is one of {} (the \
                 Token Issuance Profile's registry).",
                SUBJECT_TYPES.join(", ")
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A world whose policy answers what a test says.
    #[derive(Default)]
    struct World {
        decision: ExchangeDecision,
        undeclared: Vec<&'static str>,
        issuer: &'static str,
        covers: bool,
        detail: Option<DetailDecision>,
        asked: RefCell<Vec<ExchangeQuestion>>,
    }

    impl ExchangeWorld for World {
        fn now_s(&self) -> i64 {
            1000
        }
        fn declared_types(&self) -> Result<Value, String> {
            Ok(json!({ "payment": { "identifier": "bank" } }))
        }
        fn may_act_names(&self, m: &Value, sub: &str, _: &[String]) -> bool {
            m["sub"] == sub
        }
        fn decide_exchange(&self, q: &ExchangeQuestion) -> ExchangeDecision {
            self.asked.borrow_mut().push(q.clone());
            self.decision.clone()
        }
        fn party_facts(&self, _: &str) -> PartyFacts {
            PartyFacts::default()
        }
        fn access_token_ttl_s(&self, _: &str) -> i64 {
            300
        }
        fn scopes_refused(&self, a: &ScopeStage<'_>) -> Vec<ScopeRefused> {
            let outside = |one: &&String| {
                a.granted.is_none_or(|held| !held.contains(one))
            };
            let refused = a.asked.iter().filter(outside);
            refused
                .map(|scope| ScopeRefused {
                    scope: scope.clone(),
                    verdict: "refuse".into(),
                    code: None,
                })
                .collect()
        }
        fn undeclared_scopes(&self, _: &str, a: &[String]) -> Vec<String> {
            let all = a.iter();
            all.filter(|one| self.undeclared.contains(&one.as_str()))
                .cloned()
                .collect()
        }
        fn unauthorized_scopes(
            &self,
            _: &PartyFacts,
            _: &str,
            _: &[String],
        ) -> (Vec<String>, String) {
            (Vec::new(), String::new())
        }
        fn own_issuer(&self, _: &str) -> String {
            self.issuer.to_string()
        }
        fn enforces_fga(&self, _: &str) -> Result<bool, String> {
            Ok(self.detail.is_some())
        }
        fn is_covered(&self, _: &Value, details: Option<&Value>) -> bool {
            self.covers && details.is_some()
        }
        fn decide_detail(&self, _: &DetailQuestion<'_>) -> DetailDecision {
            self.detail.unwrap()
        }
    }

    fn tuple(who: &str, action: &str, kind: &str, id: &str) -> Value {
        json!({ "subject": { "type": "user", "id": who },
                "action": { "name": action },
                "resource": { "type": kind, "id": id } })
    }

    fn gate(who: &str) -> Value {
        let action = "issue:access_token:token_exchange";
        tuple(who, action, "audience", "https://api")
    }

    fn scope(who: &str, name: &str) -> Value {
        tuple(who, name, "protected_resource", "https://api")
    }

    fn kinds(world: &World, bodies: &[Value]) -> Vec<&'static str> {
        let plan = TokenExchange::new(world, true).plan(bodies, "");
        plan.entries.iter().map(|one| one.kind.name()).collect()
    }

    fn ask(world: &World, bodies: &[Value], token: Value) -> Vec<Answer> {
        let binding = TokenExchange::new(world, true);
        let mut plan = binding.plan(bodies, "");
        let fixed = Fixed {
            subject_token: token.as_object().cloned().unwrap(),
            ..Fixed::default()
        };
        let read = |body: &Value| crate::map::read(body, &[]).unwrap();
        (0..bodies.len())
            .map(|i| {
                let asked = read(&bodies[i]);
                let trusted = ("pep", "app");
                let body = &bodies[i];
                binding.answer(&mut plan, i, body, &fixed, &asked, trusted)
            })
            .collect()
    }

    #[test]
    fn a_batch_is_read_as_one_exchange() {
        let world = World::default();
        let cell = tuple("alice", "pay:eur", "payment", "https://bank");
        let all = [
            scope("alice", "read"),
            gate("alice"),
            gate("gateway"),
            gate("mallory"),
            scope("gateway", "read"),
            cell.clone(),
            tuple("bob", "pay", "payment", ""),
            tuple("alice", "issue:jwt:ciba", "audience", "a"),
            tuple("alice", "issue:paper:token_exchange", "audience", "a"),
            tuple("alice", "read", "document", "1"),
        ];
        assert_eq!(
            kinds(&world, &all),
            [
                "subject-scope",
                "subject-gate",
                "party-gate",
                "extra-gate",
                "stranger-scope",
                "subject-detail",
                "stranger-detail",
                "other-gate",
                "unregistered-gate",
                ""
            ]
        );
        assert_eq!(
            kinds(&world, &[scope("a", "b"), cell]),
            ["orphan-scope", ""]
        );
        let off = TokenExchange::new(&world, false).plan(&all, "");
        assert!(off.entries.iter().all(|one| one.kind == EntryKind::None));
    }

    #[test]
    fn a_refusal_is_said_on_the_gate_it_is_about() {
        let mut world = World::default();
        world.decision.enforced = true;
        let both = [gate("alice"), gate("gateway")];
        for (refusal, subject, party) in [
            ("authority", false, true),
            ("intermediary", true, false),
            ("trust-disabled", false, false),
        ] {
            world.decision.refusal = refusal.into();
            let all = ask(&world, &both, json!({}));
            assert_eq!(all[0].decision, subject, "{refusal}");
            assert_eq!(all[1].decision, party, "{refusal}");
            // Alone, the one gate carries every refusal.
            assert!(!ask(&world, &both[..1], json!({}))[0].decision);
        }
        // The two gates are one question.
        assert_eq!(world.asked.borrow().len(), 6);
    }

    #[test]
    fn what_is_issued_is_capped_and_narrowed() {
        let mut world = World::default();
        world.decision.allowed = true;
        world.undeclared = vec!["admin"];
        let token = json!({ "exp": 1060, "scope": "read admin" });
        let one = &ask(&world, &[gate("alice")], token.clone())[0];
        assert!(one.decision);
        assert_eq!(
            json!(one.issuance),
            json!({ "token_lifetime": 60, "granted_scope": "read" })
        );
        let gone = &ask(&world, &[gate("alice")], json!({ "exp": 1000 }))[0];
        assert!(!gone.decision);
        assert_eq!(gone.code, Some(codes::STS_AUTHZEN_0114.as_str()));
        let all = [
            gate("alice"),
            scope("alice", "read"),
            scope("alice", "admin"),
            scope("alice", "other"),
        ];
        let said = ask(&world, &all, token);
        let codes_said: Vec<_> = said.iter().map(|a| a.code).collect();
        assert_eq!(
            codes_said,
            [
                None,
                None,
                Some(codes::STS_AUTHZEN_0112.as_str()),
                Some(codes::STS_AUTHZEN_0111.as_str())
            ]
        );
    }

    #[test]
    fn a_cell_of_an_enforcing_type_stands_on_a_token_issued_here() {
        let mut world = World {
            issuer: "https://sts",
            covers: true,
            detail: Some(DetailDecision::Permitted),
            ..World::default()
        };
        world.decision.allowed = true;
        let all = [
            gate("alice"),
            tuple("alice", "pay:eur", "payment", "https://bank"),
        ];
        let ask = |world: &World, iss: &str, details: bool| {
            let mut token = json!({ "iss": iss });
            if details {
                token["authorization_details"] = json!([{}]);
            }
            ask(world, &all, token).remove(1)
        };
        assert!(ask(&world, "https://sts", true).decision);
        assert!(!ask(&world, "https://sts", false).decision);
        assert!(!ask(&world, "https://other", true).decision);
        // An issuer that cannot be told matches nobody, not even ''.
        world.issuer = "";
        assert!(!ask(&world, "", true).decision);
        world.issuer = "https://sts";
        world.detail = Some(DetailDecision::Denied);
        assert!(!ask(&world, "https://sts", true).decision);
        let broken = codes::STS_FGA_0015.as_str();
        world.detail = Some(DetailDecision::Unusable(broken));
        let fault = ask(&world, "https://sts", true);
        assert!(fault.fault && !fault.decision);
    }

    #[test]
    fn a_cell_is_split_at_the_last_colon() {
        let cell = detail_cell(&tuple("a", "x:y:z", "payment", "https://b"));
        assert_eq!(
            cell,
            json!({ "type": "payment", "locations": ["https://b"],
                    "actions": ["x:y"], "datatypes": ["z"] })
        );
        let whole = tuple("a", "authorization_detail", "payment", "");
        assert_eq!(detail_cell(&whole), json!({ "type": "payment" }));
    }

    #[test]
    fn the_context_is_typed_and_bounded() {
        let code = |context: Value| {
            let body = json!({ "context": context });
            read_context(&body).map(|_| ()).unwrap_err().message
        };
        for (context, member) in [
            (json!({ "client_id": 1 }), "context.client_id"),
            (json!({ "amr": ["a", 1] }), "context.amr"),
            (json!({ "auth_time": 1.5 }), "context.auth_time"),
            (json!({ "may_act": {} }), "context.may_act"),
            (
                json!({ "subject_token": { "exp": "1" } }),
                "subject_token.exp",
            ),
        ] {
            assert!(code(context).contains(member));
        }
        let mut act = json!({ "sub": "a" });
        for _ in 0..MAX_ACT_DEPTH {
            act = json!({ "act": act });
        }
        assert!(code(json!({ "act": act })).contains("nested"));
        let body = json!({ "context": { "client_id": "c", "tier": 1 } });
        let (fixed, rest) = read_context(&body).unwrap();
        assert_eq!(fixed.client_id, "c");
        assert_eq!(rest, json!({ "context": { "tier": 1 } }));
    }
}
