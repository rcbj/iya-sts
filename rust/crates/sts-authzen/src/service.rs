// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE THREE QUESTIONS OF THE API, ANSWERED (`authzen/authzen.ts`): one
//! evaluation, a batch and a search, from a caller already admitted.
//!
//! **AN ANSWER IS TRUE ONLY WHERE A POLICY SAID SO.** A question that could
//! not be evaluated is an error and never a decision, in a batch as in a
//! single request; an application that enforces fine-grained authorization
//! and whose policy cannot be used is one of those.
//!
//! An approval a PEP presents is a fact of the question only once this realm
//! verified it for the same caller, application and question; anything else
//! is audited, answered with its reason, and adds nothing. A denial whose
//! policy says how it may be requested carries the way to.
//!
//! An evaluation about a `uma_resource` is User-Managed Access's to decide, by
//! the layers its own grant asks.

use serde_json::{json, Map, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_xacml::request::{Request, Response};

use crate::access_request::shown::{reevaluation, Unused, Verified};
use crate::access_request::terms_of;
use crate::caller;
use crate::catalogue::{self, Row};
use crate::exchange::{self, EntryKind, ExchangeWorld, Plan, TokenExchange};
use crate::map::{self, Enforced, Evaluation, Outcome, Trusted};
use crate::model::{self, Refusal};
use crate::search::{self, Candidates, Kind};

pub const EVALUATION_PATH: &str = "/access/v1/evaluation";
pub const EVALUATIONS_PATH: &str = "/access/v1/evaluations";
pub const SEARCH_PATH: &str = "/access/v1/search/";
pub const METADATA_PATH: &str = "/.well-known/authzen-configuration";

const UMA_RESOURCE_TYPE: &str = "uma_resource";
const UNUSABLE: &str = "The application's fine-grained authorization policy \
                        cannot be used, so the request could not be \
                        evaluated.";

/// The realm's settings a question is answered under.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub obligations_profile: bool,
    pub return_reasons: bool,
    pub token_exchange: bool,
    pub resolve_subject_types: Vec<String>,
    pub max_body_bytes: usize,
    pub max_evaluations: usize,
    pub search_max_candidates: usize,
    pub search_page_size: usize,
}

/// One row of the audit log.
#[derive(Debug, Clone, PartialEq)]
pub struct Recorded {
    pub action: &'static str,
    pub actor: String,
    pub code: Option<&'static str>,
    pub detail: String,
}

/// A decision of the realm's root policy, or of an application's own.
pub struct Decided {
    pub answer: Response,
    /// The code of a decision that could not be made.
    pub fault: Option<&'static str>,
    pub enforced: Enforced,
}

/// The application's own policy that decided.
#[derive(Debug, Clone, PartialEq)]
pub struct DecidedBy {
    pub policy: String,
    pub policy_id: String,
    pub version: String,
}

/// An application's own policy that cannot be used.
#[derive(Debug, Clone, PartialEq)]
pub struct Unusable {
    pub code: &'static str,
    pub policy: String,
}

/// A denial whose policy says how it may be requested.
pub struct Requestable<'a> {
    pub body: &'a Value,
    pub terms: Value,
    pub caller: &'a str,
    pub application: &'a str,
    /// The base URL the question was asked at.
    pub base: &'a str,
    /// The asker's `Accept-Language`.
    pub languages: &'a str,
}

/// What the answers stand on.
pub trait World: ExchangeWorld + Candidates {
    fn realm(&self) -> String;
    fn settings(&self) -> Settings;
    /// The stored rows of the attribute catalogue.
    fn catalogue(&self) -> Vec<Value>;
    /// The applications the caller may ask about.
    fn scope_of(&self, caller: &caller::Caller) -> Vec<String>;
    /// `decide(request, { resolve })` by the realm's root policy.
    fn decide(&self, request: &mut Request, resolve: bool) -> Decided;
    /// `decideAccess()` by the application's own policy.
    fn decide_own(
        &self,
        application: &str,
        request: &mut Request,
        resolve: bool,
    ) -> Result<(Decided, DecidedBy), Unusable>;
    /// Whether an approval is one of this realm's for this very question.
    fn approval(
        &self,
        presented: &Value,
        body: &Value,
        caller: &str,
        application: &str,
    ) -> Result<Verified, Unused>;
    /// The members a denial that may be requested adds to its context, and
    /// `None` where it is an ordinary one.
    fn requestable(
        &self,
        denied: Requestable<'_>,
    ) -> Option<Map<String, Value>>;
    fn audit(&self, row: &Recorded);
    /// A question about a resource registered under User-Managed Access, and
    /// the code of one that could not be decided.
    fn decide_uma(
        &self,
        asked: &Evaluation,
        application: &str,
    ) -> (Outcome, Option<&'static str>);
    /// The decision monitor's count, for the `authzen` PEP.
    fn count(&self, decision: &str);
    /// The first 16 hex digits of the text's SHA-256, '' where it could not
    /// be made, which is no request's fingerprint.
    fn fingerprint(&self, text: &str) -> String;
    /// A new id for a batch that brought none.
    fn batch_id(&self) -> Result<String, String>;
}

/// An answer: a decision with its context, or an error.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Decided {
        decision: bool,
        context: Map<String, Value>,
    },
    Failed(Refusal),
}

impl Item {
    fn is_denial(&self) -> bool {
        !matches!(self, Item::Decided { decision: true, .. })
    }

    /// The evaluation answer of a decision.
    /// A hot path, so it carries no span (the logging rule's exemption).
    fn body(self) -> Result<Value, Refusal> {
        match self {
            Item::Failed(refusal) => Err(refusal),
            Item::Decided { decision, context } if context.is_empty() => {
                Ok(json!({ "decision": decision }))
            }
            Item::Decided { decision, context } => {
                Ok(json!({ "decision": decision, "context": context }))
            }
        }
    }
}

/// What a decision came to.
struct Judged {
    outcome: Outcome,
    fault: Option<&'static str>,
    by: Option<DecidedBy>,
}

/// The approval a question presented, and what became of it.
type Presented = Option<Result<Verified, Unused>>;

/// One request's answers, over the world it is asked in.
pub struct Evaluator<'w> {
    world: &'w dyn World,
    caller: &'w caller::Caller,
    settings: Settings,
    rows: Vec<Row>,
    scope: Vec<String>,
    /// The base URL the request was asked at.
    base: String,
    languages: String,
}

impl<'w> Evaluator<'w> {
    /// Reads the settings, the catalogue and the caller's scope once, so
    /// every item of a batch is answered under the same ones.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        world: &'w dyn World,
        caller: &'w caller::Caller,
        base: &str,
    ) -> Evaluator<'w> {
        let (rows, problems) = catalogue::rows_of(&world.catalogue());
        if !problems.is_empty() {
            let first: Vec<String> = problems.iter().take(3).cloned().collect();
            tracing::warn!(
                "{}authzen: {} value(s) of authzenAttribute on {} are not \
                 used: {}",
                tag(codes::STS_AUTHZEN_0010),
                problems.len(),
                caller::API_OBJECT,
                first.join("; ")
            );
        }
        Evaluator {
            settings: world.settings(),
            scope: world.scope_of(caller),
            rows,
            world,
            caller,
            base: base.to_string(),
            languages: String::new(),
        }
    }

    /// The asker's `Accept-Language`, for what is written for a person.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn speaking(mut self, languages: &str) -> Evaluator<'w> {
        self.languages = languages.to_string();
        self
    }

    fn binding(&self) -> TokenExchange<'w> {
        TokenExchange::new(self.world, self.settings.token_exchange)
    }

    fn resolves(&self, kind: &str) -> bool {
        let types = &self.settings.resolve_subject_types;
        types.iter().any(|one| one == kind)
    }

    fn audit(
        &self,
        action: &'static str,
        code: Option<&'static str>,
        detail: String,
    ) {
        self.world.audit(&Recorded {
            action,
            actor: self.caller.name().to_string(),
            code,
            detail,
        });
    }

    /// `POST /access/v1/evaluation`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn evaluation(&self, body: &Value, id: &str) -> Result<Value, Refusal> {
        let at = format!("POST {EVALUATION_PATH}");
        let item = self.single(body, id, &at);
        item.body()
            .map(|one| model::held("evaluation-response", one, EVALUATION_PATH))
    }

    fn single(&self, body: &Value, id: &str, at: &str) -> Item {
        let bodies = std::slice::from_ref(body);
        let mut plan = self.binding().plan(bodies, &self.base);
        self.evaluate(body, id, at, &mut plan, 0)
    }

    // `evaluateOne()`.
    fn evaluate(
        &self,
        body: &Value,
        id: &str,
        at: &str,
        plan: &mut Plan,
        index: usize,
    ) -> Item {
        let result = if plan.entries[index].kind != EntryKind::None {
            self.evaluate_binding(body, id, at, plan, index)
        } else {
            self.evaluate_plain(body, id, at)
        };
        result.unwrap_or_else(Item::Failed)
    }

    fn evaluate_plain(
        &self,
        body: &Value,
        id: &str,
        at: &str,
    ) -> Result<Item, Refusal> {
        if let Some(stray) = self.binding().stray_context(body) {
            return Err(Refusal::bad(codes::STS_AUTHZEN_0101, stray));
        }
        let asked = map::read(body, &self.rows)?;
        let application =
            caller::application_of(&self.scope, &asked.application)?;
        let presented: Presented = asked.approval.as_ref().map(|one| {
            self.world
                .approval(one, body, self.caller.name(), &application)
        });
        let verified = presented.as_ref().and_then(|one| one.as_ref().ok());
        let judged = match self.judge(&asked, &application, verified) {
            Ok(judged) => judged,
            Err(unusable) => {
                self.record_unusable(&asked, &application, id, at, &unusable);
                return Err(unusable_refusal());
            }
        };
        let outcome = &judged.outcome;
        let code = if outcome.fault {
            Some(judged.fault.unwrap_or(codes::STS_AUTHZEN_0028.as_str()))
        } else if !outcome.obligation_problems.is_empty() {
            Some(codes::STS_AUTHZEN_0041.as_str())
        } else if !outcome.undischargeable.is_empty() {
            Some(codes::STS_AUTHZEN_0029.as_str())
        } else {
            let unused = presented.as_ref().and_then(|one| one.as_ref().err());
            unused.map(|why| {
                match why {
                    Unused::Unverifiable => codes::STS_AUTHZEN_0084,
                    Unused::Expired => codes::STS_AUTHZEN_0085,
                    Unused::OutOfScope => codes::STS_AUTHZEN_0086,
                }
                .as_str()
            })
        };
        let denial = self.denial(body, &application, outcome);
        let mut said = decision_text(&asked, &application, id, at, &judged);
        match &presented {
            Some(Ok(held)) => said.push_str(&format!(
                "; an approval was presented and verified ({})",
                held.task_id
            )),
            Some(Err(why)) => said.push_str(&format!(
                "; an approval was presented and not used: {}",
                why.reason()
            )),
            None => {}
        }
        if let Some(denial) = &denial {
            said.push_str(&format!(
                "; the denial is requestable ({})",
                denial["evaluation_id"].as_str().unwrap_or("")
            ));
        }
        said.push('.');
        self.audit("authzen.decision", code, said);
        if outcome.fault {
            tracing::error!(
                "{}authzen: the PDP could not evaluate a request: {}",
                tag(codes::STS_AUTHZEN_0028),
                outcome.why
            );
            return Err(Refusal {
                status: 500,
                code: codes::STS_AUTHZEN_0028,
                message: "The PDP could not evaluate the request.".to_string(),
            });
        }
        let mut context = Map::new();
        if self.settings.return_reasons {
            if let Value::Object(reasons) = map::reasons(outcome) {
                context = reasons;
            }
        }
        if !outcome.obligations.is_empty() {
            context.insert("obligations".into(), json!(outcome.obligations));
        }
        let is_requestable = denial.is_some();
        context.extend(denial.unwrap_or_default());
        if let Some(verdict) = &presented {
            let decision = outcome.decision;
            context.extend(reevaluation(verdict, decision, is_requestable));
        }
        Ok(Item::Decided {
            decision: outcome.decision,
            context,
        })
    }

    /// Only a policy's own denial may be requested: never a fault, nor a
    /// permit whose obligation the caller could not take.
    fn denial(
        &self,
        body: &Value,
        application: &str,
        outcome: &Outcome,
    ) -> Option<Map<String, Value>> {
        let is_denied = !outcome.fault
            && !outcome.decision
            && matches!(
                outcome.xacml_decision.as_str(),
                "Deny" | "NotApplicable"
            );
        let terms = terms_of(&outcome.advice).filter(|_| is_denied)?;
        self.world.requestable(Requestable {
            body,
            terms,
            caller: self.caller.name(),
            application,
            base: &self.base,
            languages: &self.languages,
        })
    }

    // `evaluateBinding()`.
    fn evaluate_binding(
        &self,
        body: &Value,
        id: &str,
        at: &str,
        plan: &mut Plan,
        index: usize,
    ) -> Result<Item, Refusal> {
        let (fixed, rest) = exchange::read_context(body)?;
        let entry = plan.entries[index].clone();
        if let Some(problem) = exchange::subject_type_problem(entry.kind, body)
        {
            return Err(problem);
        }
        let asked = map::read(&rest, &self.rows)?;
        let application =
            caller::application_of(&self.scope, &asked.application)?;
        let trusted = (self.caller.name(), application.as_str());
        let answer = self
            .binding()
            .answer(plan, index, body, &fixed, &asked, trusted);
        let decided = if answer.fault {
            "nothing (a fault)".to_string()
        } else {
            answer.decision.to_string()
        };
        self.audit(
            "authzen.decision",
            answer.code,
            format!(
                "{at} decided {decided} for a {}{}; {}.",
                asked_text(&asked, &application),
                request_text(id),
                exchange::describe(&entry, &answer)
            ),
        );
        if answer.fault {
            return Err(unusable_refusal());
        }
        let xacml = match (answer.xacml_decision.as_str(), answer.decision) {
            ("", true) => "Permit",
            ("", false) => "Deny",
            (said, _) => said,
        };
        self.world.count(xacml);
        let mut context = Map::new();
        if let Some(issuance) = answer.issuance {
            context.insert("issuance".into(), Value::Object(issuance));
        }
        if self.settings.return_reasons {
            context
                .insert("xacml_decision".into(), json!(answer.xacml_decision));
            context.insert("reason_admin".into(), json!({ "en": answer.why }));
            if !answer.semantics.is_empty() {
                context.insert(
                    "exchange_semantics".into(),
                    json!(answer.semantics),
                );
            }
        }
        Ok(Item::Decided {
            decision: answer.decision,
            context,
        })
    }

    // `decideEvaluation()`.
    fn judge(
        &self,
        asked: &Evaluation,
        application: &str,
        approval: Option<&Verified>,
    ) -> Result<Judged, Unusable> {
        if asked.resource_type == UMA_RESOURCE_TYPE {
            let (outcome, fault) = self.world.decide_uma(asked, application);
            self.world.count(if outcome.fault {
                "Indeterminate"
            } else {
                &outcome.xacml_decision
            });
            return Ok(Judged {
                outcome,
                fault,
                by: None,
            });
        }
        let is_own = self.world.enforces_fga(application).map_err(|why| {
            tracing::error!(
                "{}authzen: whether \"{application}\" enforces fine-grained \
                 authorization could not be read: {why}",
                tag(codes::STS_AUTHZEN_0046)
            );
            Unusable {
                code: codes::STS_FGA_0015.as_str(),
                policy: String::new(),
            }
        })?;
        let realm = self.world.realm();
        let mut request = map::request(
            asked,
            &Trusted {
                realm: &realm,
                caller: self.caller.name(),
                application,
                fga: is_own,
                approval: approval.map(|held| held.facts.clone()),
            },
        );
        let resolve = self.resolves(&asked.subject_type);
        let (decided, by) = if is_own {
            let world = self.world;
            let (decided, by) = world
                .decide_own(application, &mut request, resolve)
                .inspect_err(|unusable| {
                    tracing::warn!(
                        "{}authzen: \"{application}\" enforces fine-grained \
                         authorization and its policy cannot be used ({}); \
                         the evaluation is an error.",
                        tag(codes::STS_AUTHZEN_0046),
                        unusable.code
                    );
                })?;
            (decided, Some(by))
        } else {
            (self.world.decide(&mut request, resolve), None)
        };
        let supported = asked
            .supported_obligations
            .as_deref()
            .filter(|_| self.settings.obligations_profile);
        let outcome = map::outcome(
            &decided.answer,
            &decided.enforced,
            decided.fault.is_some(),
            supported,
        );
        self.world.count(decided.answer.decision.as_str());
        Ok(Judged {
            outcome,
            fault: decided.fault,
            by,
        })
    }

    fn record_unusable(
        &self,
        asked: &Evaluation,
        application: &str,
        id: &str,
        at: &str,
        unusable: &Unusable,
    ) {
        self.audit(
            "authzen.decision",
            Some(unusable.code),
            format!(
                "{at} decided nothing (the fine-grained authorization \
                 policy{} of application \"{application}\" cannot be used, \
                 {}) for a {} to {} a {}{}.",
                quoted(&unusable.policy),
                unusable.code,
                asked.subject_type,
                asked.action_name,
                asked.resource_type,
                request_text(id)
            ),
        );
    }

    /// `batch()`: `POST /access/v1/evaluations` with the bytes it came in.
    /// Without an `evaluations` list it is one evaluation, answered as one.
    #[tracing::instrument(level = "debug", skip(self, raw))]
    pub fn evaluations(&self, raw: &[u8], id: &str) -> Result<Value, Refusal> {
        let most = self.settings.max_body_bytes;
        if raw.len() > most {
            return Err(Refusal::bad(
                codes::STS_AUTHZEN_0037,
                format!(
                    "The request is larger than this realm's \
                     authzen.maxBodyBytes ({most} bytes)."
                ),
            ));
        }
        let body = body_of(raw);
        model::read("evaluations", &body)?;
        let semantic = body["options"]["evaluations_semantic"]
            .as_str()
            .unwrap_or_else(|| {
                model::default_of("evaluations", "options.evaluations_semantic")
            });
        let none = Vec::new();
        let items = body["evaluations"].as_array().unwrap_or(&none);
        let most = self.settings.max_evaluations;
        if items.len() > most {
            return Err(Refusal::bad(
                codes::STS_AUTHZEN_0038,
                format!(
                    "The request carries {} evaluations, and this realm \
                     answers at most {most} in one (authzen.maxEvaluations).",
                    items.len()
                ),
            ));
        }
        let at = format!("POST {EVALUATIONS_PATH}");
        if items.is_empty() {
            let single = merged(&body, &Map::new());
            let one = self.single(&single, id, &at).body()?;
            return Ok(model::held(
                "evaluation-response",
                one,
                EVALUATIONS_PATH,
            ));
        }
        let id = if id.is_empty() {
            self.world.batch_id().map_err(|why| {
                tracing::error!(
                    "{}authzen: a batch could not be named: {why}",
                    tag(codes::STS_AUTHZEN_0028)
                );
                Refusal {
                    status: 500,
                    code: codes::STS_AUTHZEN_0028,
                    message: "The PDP could not evaluate the request."
                        .to_string(),
                }
            })?
        } else {
            id.to_string()
        };
        // What is no object is refused in its place, and plans as nothing.
        let requests: Vec<Result<Value, Refusal>> = items
            .iter()
            .map(|item| {
                model::item("evaluations", "evaluations", item)?;
                let empty = Map::new();
                Ok(merged(&body, item.as_object().unwrap_or(&empty)))
            })
            .collect();
        let planned: Vec<Value> = requests
            .iter()
            .map(|one| one.as_ref().map_or(Value::Null, Clone::clone))
            .collect();
        let mut plan = self.binding().plan(&planned, &self.base);
        let mut out = Vec::with_capacity(requests.len());
        for (i, request) in requests.into_iter().enumerate() {
            let one = match request {
                Ok(body) => {
                    let id = format!("{id}#{i}");
                    self.evaluate(&body, &id, &at, &mut plan, i)
                }
                Err(refusal) => Item::Failed(refusal),
            };
            let is_last = match semantic {
                "deny_on_first_deny" => one.is_denial(),
                "permit_on_first_permit" => !one.is_denial(),
                _ => false,
            };
            out.push(one.body().unwrap_or_else(|refusal| {
                json!({ "decision": false, "context": { "error": {
                    "status": refusal.status, "message": refusal.message } } })
            }));
            if is_last {
                break;
            }
        }
        Ok(model::held(
            "evaluations-response",
            json!({ "evaluations": out }),
            EVALUATIONS_PATH,
        ))
    }

    /// `runSearch()`: every candidate asked as an evaluation, and one page
    /// of those permitted.
    #[tracing::instrument(level = "debug", skip(self, given))]
    pub fn search(
        &self,
        kind: Kind,
        given: &Value,
        id: &str,
    ) -> Result<Value, Refusal> {
        self.search_as(kind, given, id, None)
    }

    /// The same for a person this service asks for, who is no caller of the
    /// API: the application is named here, and no scope is asked. `at` is
    /// where it was asked, as the audit row says it.
    #[tracing::instrument(level = "debug", skip(self, given))]
    pub fn search_for(
        &self,
        kind: Kind,
        given: &Value,
        application: &str,
        at: &str,
    ) -> Result<Value, Refusal> {
        self.search_as(kind, given, "", Some((application, at)))
    }

    fn search_as(
        &self,
        kind: Kind,
        given: &Value,
        id: &str,
        named: Option<(&str, &str)>,
    ) -> Result<Value, Refusal> {
        let path = format!("{SEARCH_PATH}{}", kind.name());
        let (application, at) = match named {
            Some((application, at)) => (Some(application), at.to_string()),
            None => (None, format!("POST {path}")),
        };
        let asked = search::read(kind, given)?;
        let evaluation = map::read(&asked.body, &self.rows)?;
        let application = match application {
            Some(named) => named.to_string(),
            None => {
                caller::application_of(&self.scope, &evaluation.application)?
            }
        };
        let print = self.world.fingerprint(&asked.fingerprint_text);
        let Some(offset) = search::offset_of(&asked.token, &print) else {
            return Err(Refusal::bad(
                codes::STS_AUTHZEN_0043,
                "page.token is not one this search issued, or the request \
                 changed since it was issued; a continued request must \
                 repeat every entity and the limit unchanged (section 8.2).",
            ));
        };
        let most = self.settings.search_max_candidates;
        let named = search::candidates(
            kind,
            (&evaluation.resource_type, &evaluation.resource_id),
            self.resolves(&evaluation.subject_type),
            most,
            self.world,
        );
        let mut permitted: Vec<&String> = Vec::new();
        let mut faults = 0;
        for candidate in &named.values {
            let mut one = evaluation.clone();
            match kind {
                Kind::Subject => one.subject_id = candidate.clone(),
                Kind::Resource => one.resource_id = candidate.clone(),
                Kind::Action => one.action_name = candidate.clone(),
            }
            match self.judge(&one, &application, None) {
                Ok(judged) if judged.outcome.fault => faults += 1,
                Ok(judged) if judged.outcome.decision => {
                    permitted.push(candidate);
                }
                Ok(_) => {}
                Err(unusable) => {
                    self.audit(
                        "authzen.search",
                        Some(unusable.code),
                        format!(
                            "{at} searched {}s and decided nothing (the \
                             fine-grained authorization policy{} of \
                             application \"{application}\" cannot be used, \
                             {}){}.",
                            kind.name(),
                            quoted(&unusable.policy),
                            unusable.code,
                            request_text(id)
                        ),
                    );
                    return Err(unusable_refusal());
                }
            }
        }
        let limit = asked.limit.unwrap_or(self.settings.search_page_size);
        let results: Vec<Value> = permitted
            .iter()
            .skip(offset)
            .take(limit)
            .map(|one| match kind {
                Kind::Action => json!({ "name": one }),
                Kind::Subject => {
                    json!({ "type": evaluation.subject_type, "id": one })
                }
                Kind::Resource => {
                    json!({ "type": evaluation.resource_type, "id": one })
                }
            })
            .collect();
        let total = permitted.len();
        let next = search::next_token(offset + results.len(), total, &print);
        let mut out = json!({
            "page": { "next_token": next, "count": results.len(),
                      "total": total },
            "results": results,
        });
        if named.truncated || faults > 0 {
            let mut why = String::new();
            if named.truncated {
                why.push_str(&format!(
                    "More than authzen.searchMaxCandidates ({most}) \
                     candidates; only the first were decided. "
                ));
            }
            if faults > 0 {
                why.push_str(&format!(
                    "{faults} candidate(s) could not be decided."
                ));
            }
            out["context"] = json!({ "incomplete": true,
                                     "reason_admin": { "en": why } });
        }
        let code = if named.truncated {
            Some(codes::STS_AUTHZEN_0045.as_str())
        } else {
            (faults > 0).then_some(codes::STS_AUTHZEN_0028.as_str())
        };
        let more = if named.truncated {
            ", more not decided"
        } else {
            ""
        };
        self.audit(
            "authzen.search",
            code,
            format!(
                "{at} searched {}s: {} candidate(s) decided, {total} \
                 permitted{more}, application \"{application}\"{}.",
                kind.name(),
                named.values.len(),
                request_text(id)
            ),
        );
        Ok(model::held("search-response", out, &path))
    }
}

fn unusable_refusal() -> Refusal {
    Refusal {
        status: 500,
        code: codes::STS_AUTHZEN_0046,
        message: UNUSABLE.to_string(),
    }
}

/// `bodyOf()`: what does not parse is `null`, which no request is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn body_of(raw: &[u8]) -> Value {
    serde_json::from_slice(raw)
        .inspect_err(|e| tracing::debug!("authzen: not JSON: {e}"))
        .unwrap_or(Value::Null)
}

// `merged()`: an item's own members over the batch's.
fn merged(defaults: &Value, item: &Map<String, Value>) -> Value {
    let members = model::field_names("evaluation", "");
    let mut out = Map::new();
    for name in &members {
        if let Some(value) = item.get(*name).or_else(|| defaults.get(*name)) {
            out.insert(name.to_string(), value.clone());
        }
    }
    for (name, value) in item {
        out.entry(name.clone()).or_insert_with(|| value.clone());
    }
    Value::Object(out)
}

fn request_text(id: &str) -> String {
    if id.is_empty() {
        String::new()
    } else {
        format!(", request {id}")
    }
}

fn quoted(policy: &str) -> String {
    if policy.is_empty() {
        String::new()
    } else {
        format!(" \"{policy}\"")
    }
}

fn asked_text(asked: &Evaluation, application: &str) -> String {
    format!(
        "{} to {} a {}, application \"{application}\"",
        asked.subject_type, asked.action_name, asked.resource_type
    )
}

// The words of a decision's audit row.
fn decision_text(
    asked: &Evaluation,
    application: &str,
    id: &str,
    at: &str,
    judged: &Judged,
) -> String {
    let outcome = &judged.outcome;
    let mut out = if outcome.fault {
        format!("{at} decided nothing (a fault)")
    } else {
        format!(
            "{at} decided {} (XACML {})",
            outcome.decision, outcome.xacml_decision
        )
    };
    out.push_str(&format!(" for a {}", asked_text(asked, application)));
    if let Some(by) = &judged.by {
        let or_dash = |text: &str| {
            if text.is_empty() {
                "-".to_string()
            } else {
                text.to_string()
            }
        };
        out.push_str(&format!(
            ", decided by its fine-grained authorization policy \"{}\" \
             (PolicyId {}, version {})",
            by.policy,
            or_dash(&by.policy_id),
            or_dash(&by.version)
        ));
    }
    out.push_str(&request_text(id));
    let types: Vec<&str> = outcome
        .obligations
        .iter()
        .filter_map(|one| one["type"].as_str())
        .collect();
    for (words, all) in [
        ("; discharged ", outcome.discharged.join(", ")),
        (
            "; refused for the obligation ",
            outcome.undischargeable.join(", "),
        ),
        ("; handed the obligation type(s) ", types.join(", ")),
        ("; ", outcome.obligation_problems.join("; ")),
    ] {
        if !all.is_empty() {
            out.push_str(&format!("{words}{all}"));
        }
    }
    out
}
