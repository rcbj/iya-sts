// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! FINE-GRAINED AUTHORIZATION, DECIDED (#564, `xacml/fga_map.ts`,
//! `xacml/fga_pep.ts` and `resolve()` of `xacml/fga_policies.ts`): one
//! authorization detail, or one AuthZEN access question, put to the policy
//! of the application it belongs to.
//!
//! **A POLICY THAT CANNOT BE USED PERMITS NOTHING.** The reference empty, the
//! entry gone, somebody else's, orphaned, disabled or unreadable is a
//! FAILURE with its own code, and so is a policy that would not evaluate:
//! never a Permit, and never the realm's root asked in its place.
//!
//! **A MEMBER NOBODY DECLARED IS REFUSED**, not dropped: a detail carrying
//! one could not have been decided on it, and a policy that cannot see it
//! would permit it unseen. [`Definition::uncovered`] says the same of a type
//! before enforcement is turned on.

use std::sync::Arc;

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_xacml::attribute_rows::{
    category_of, data_type_of, segments_of, Kind, Walk, WalkRow, Walked,
    MAX_DEPTH, MULTIPLICITIES,
};
use sts_xacml::builder::{AuthorizationRequest, FgaFacts, FGA_STAGES};
use sts_xacml::js::{canonical_json, js_keys, js_slice, js_trim};
use sts_xacml::model::{category, types, Decision, StatusCode};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, Response};

use crate::engine::Engine;
use crate::hashing::sha256_hex;
use crate::ports::Journal;
use crate::root::{enforce, Bias, Decided};
use crate::store::{PolicyRow, Snapshot};

/// RFC 9396 section 2.2's common data fields, which a built-in row always
/// maps: the member, its attribute, and whether it is the action's.
const COMMON: [(&str, &str, bool, &str); 5] = {
    use sts_xacml::builder::vocabulary as v;
    [
        ("locations", v::FGA_DETAIL_LOCATION, false, "bag"),
        ("actions", v::FGA_DETAIL_ACTION, true, "bag"),
        ("datatypes", v::FGA_DETAIL_DATATYPE, false, "bag"),
        ("identifier", v::FGA_DETAIL_IDENTIFIER, false, "single"),
        ("privileges", v::FGA_DETAIL_PRIVILEGE, true, "bag"),
    ]
};

/// What the registry adds to a stored definition, which its digest is not
/// taken over.
const ADDED: [&str; 6] = [
    "identifier",
    "name",
    "clientId",
    "primary",
    "identifiers",
    "fgaEnforced",
];

/// What an uncovered path ends in where the schema is open.
const OPEN: &str = "*";
const APPLICATORS: [&str; 9] = [
    "allOf",
    "anyOf",
    "oneOf",
    "$ref",
    "$dynamicRef",
    "if",
    "then",
    "else",
    "dependentSchemas",
];

/// One mapped member of a type.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    path: String,
    attribute_id: String,
    category: &'static str,
    data_type: &'static str,
    multiplicity: String,
}

/// An `authorization_details` type an application declares, as its policy
/// needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct Definition {
    pub type_name: String,
    rows: Vec<Row>,
    skipped: Vec<String>,
    schema: Option<Value>,
    digest: String,
}

fn within(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

impl Definition {
    /// A definition the registry has read and found usable. The error is a
    /// row it cannot map, which the registry's own check refuses first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(stored: &Map<String, Value>) -> Result<Definition, String> {
        let type_name = stored
            .get("type")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or("it names no type")?
            .to_string();
        let mut rows = Vec::new();
        for (i, one) in list(stored.get("xacml"))?.iter().enumerate() {
            let row = row_of(one)
                .ok_or_else(|| format!("xacml[{i}] is not a mapping row"))?;
            rows.push(row);
        }
        let mut skipped = Vec::new();
        for (i, one) in list(stored.get("notForPolicy"))?.iter().enumerate() {
            let path = one
                .as_str()
                .and_then(|text| segments_of(js_trim(text)))
                .ok_or_else(|| {
                    format!("notForPolicy[{i}] is not a member path")
                })?;
            skipped.push(path.join("."));
        }
        let source: Map<String, Value> = stored
            .iter()
            .filter(|(name, _)| !ADDED.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        Ok(Definition {
            type_name,
            rows,
            skipped,
            schema: stored.get("schema").cloned(),
            digest: digest_of(&Value::Object(source)),
        })
    }

    /// `digest(definition)`: what a decision's audit row names the
    /// definition by.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// How many members the type maps itself.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn mapped(&self) -> usize {
        self.rows.len()
    }

    /// The members listed as deliberately not for the policy.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn not_for_policy(&self) -> &[String] {
        &self.skipped
    }

    /// `uncovered(definition)`: the members a detail of the type may carry
    /// that no row maps and `notForPolicy` does not list; `*` is every
    /// member an open schema lets in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn uncovered(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.uncovered_at(self.schema.as_ref(), "", 0, &mut out);
        out.sort_by(|a, b| sts_xacml::datatypes::utf16_order(a, b));
        out
    }

    fn uncovered_at(
        &self,
        schema: Option<&Value>,
        prefix: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) {
        let under = |name: &str| {
            if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}.{name}")
            }
        };
        if schema == Some(&Value::Bool(false)) {
            return;
        }
        let Some(schema) = schema.and_then(Value::as_object) else {
            out.push(under(OPEN));
            return;
        };
        let empty = Map::new();
        let properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        for name in js_keys(properties) {
            let path = under(name);
            let is_fixed = prefix.is_empty()
                && (name == "type" || COMMON.iter().any(|one| one.0 == name));
            let is_covered = self.rows.iter().any(|row| row.path == path)
                || self.skipped.iter().any(|one| within(&path, one));
            if is_fixed || is_covered {
                continue;
            }
            let below = format!("{path}.");
            let is_reached = self
                .rows
                .iter()
                .map(|row| &row.path)
                .chain(&self.skipped)
                .any(|one| one.starts_with(&below));
            if is_reached && depth + 1 < MAX_DEPTH {
                let deeper = properties.get(name);
                self.uncovered_at(deeper, &path, depth + 1, out);
            } else {
                out.push(path);
            }
        }
        if !is_closed(schema) {
            out.push(under(OPEN));
        }
    }

    /// `request(detail, definition, trusted)`: the question, or why the
    /// detail cannot be put to a policy.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn request(
        &self,
        asked: &Question<'_>,
    ) -> Result<Request, (ErrorCode, String)> {
        let shown = js_slice(&self.type_name, 200);
        let detail = asked
            .detail
            .as_object()
            .filter(|one| {
                one.get("type").and_then(Value::as_str)
                    == Some(self.type_name.as_str())
            })
            .ok_or_else(|| {
                (
                    codes::STS_FGA_0101,
                    format!("the detail is not an object of type \"{shown}\""),
                )
            })?;
        if !FGA_STAGES.contains(&asked.stage) || asked.application.is_empty() {
            return Err((
                codes::STS_FGA_0102,
                format!(
                    "the adapter must name the owning application and a \
                     stage, one of {}",
                    FGA_STAGES.join(", ")
                ),
            ));
        }
        let mut rows: Vec<WalkRow<'_>> = COMMON
            .iter()
            .map(|(path, id, is_action, multiplicity)| WalkRow {
                path,
                attribute_id: id,
                category: if *is_action {
                    category::ACTION
                } else {
                    category::RESOURCE
                },
                data_type: types::STRING,
                multiplicity,
            })
            .collect();
        rows.extend(self.rows.iter().map(|row| WalkRow {
            path: &row.path,
            attribute_id: &row.attribute_id,
            category: row.category,
            data_type: row.data_type,
            multiplicity: &row.multiplicity,
        }));
        let skip = |path: &str| {
            path == "type" || self.skipped.iter().any(|one| within(path, one))
        };
        let walk = Walk {
            shown: "",
            rows: &rows,
            skip: Some(&skip),
        };
        let mut walked = Walked {
            attributes: Vec::new(),
            supplied: Vec::new(),
        };
        walk.run(detail, &mut walked).map_err(|problem| {
            let code = match problem.kind {
                Kind::Undeclared => {
                    return (
                        codes::STS_FGA_0103,
                        format!(
                            "{} is a member of the detail that the type \
                             \"{shown}\" neither maps (xacml) nor lists in \
                             notForPolicy, so it cannot reach the policy, \
                             and a member nobody declared is never read as \
                             an attribute.",
                            problem.named
                        ),
                    );
                }
                Kind::Null => codes::STS_FGA_0104,
                Kind::Type => codes::STS_FGA_0105,
                Kind::Array => codes::STS_FGA_0106,
                Kind::Object | Kind::Depth => codes::STS_FGA_0107,
            };
            (code, problem.message)
        })?;
        let mut builder = AuthorizationRequest::default();
        builder.fga(&FgaFacts {
            realm: asked.realm.to_string(),
            protocol: "oauth2".to_string(),
            subject_id: asked.subject.id.to_string(),
            subject_kind: Some(asked.subject.kind.to_string())
                .filter(|kind| !kind.is_empty()),
            client_id: asked.client.to_string(),
            application: asked.application.to_string(),
            detail_type: self.type_name.clone(),
            definition_digest: self.digest.clone(),
            stage: asked.stage.to_string(),
            action: String::new(),
            resource_id: String::new(),
            grant_type: asked.grant_type.to_string(),
            supplied: walked.supplied,
            attributes: walked.attributes,
        });
        Ok(builder.build())
    }
}

fn list(value: Option<&Value>) -> Result<&[Value], String> {
    match value {
        None => Ok(&[]),
        Some(Value::Array(all)) => Ok(all),
        Some(_) => Err("a mapping is not an array".to_string()),
    }
}

// A stored row, its category and type as URIs whichever way they were
// written, with Node's defaults.
fn row_of(value: &Value) -> Option<Row> {
    let text = |key: &str| js_trim(value[key].as_str().unwrap_or(""));
    let category = match text("category") {
        "" => category::RESOURCE,
        named => category_of(named)?,
    };
    let multiplicity = match text("multiplicity") {
        "" => MULTIPLICITIES[0],
        named => MULTIPLICITIES.into_iter().find(|one| *one == named)?,
    };
    Some(Row {
        path: segments_of(text("path"))?.join("."),
        attribute_id: Some(text("attributeId"))
            .filter(|id| !id.is_empty())?
            .to_string(),
        category,
        data_type: data_type_of(text("dataType"))?,
        multiplicity: multiplicity.to_string(),
    })
}

// Whether a schema admits no member it does not name.
fn is_closed(schema: &Map<String, Value>) -> bool {
    let has_patterns = schema
        .get("patternProperties")
        .and_then(Value::as_object)
        .is_some_and(|all| !all.is_empty());
    let is_false = |key: &str| schema.get(key) == Some(&Value::Bool(false));
    let is_applied = APPLICATORS.iter().any(|key| schema.contains_key(*key));
    !has_patterns
        && (is_false("additionalProperties")
            || (is_false("unevaluatedProperties") && !is_applied))
}

fn digest_of(value: &Value) -> String {
    sha256_hex(canonical_json(value).as_bytes())
}

/// `fgaStateOf(identifier)`: what the application's entry says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub is_known: bool,
    pub is_enforced: bool,
    /// `appFgaPolicy`, '' where it has none.
    pub policy: String,
}

/// Why an application's policy cannot be used.
#[derive(Debug, Clone, PartialEq)]
pub struct Unresolved {
    pub code: ErrorCode,
    pub failure: &'static str,
    pub why: String,
    /// The entry the reference names, where there is one.
    pub policy: String,
}

/// An application's own policy, read and loaded.
pub struct Own<'s> {
    pub row: &'s PolicyRow,
    pub parsed: Arc<PolicyNode>,
}

/// `resolve(identifier)`: the application's own live policy.
#[tracing::instrument(level = "debug", skip(engine, state, held))]
pub fn resolve<'s>(
    engine: &Engine,
    held: &'s Snapshot,
    id: &str,
    state: &State,
) -> Result<Own<'s>, Unresolved> {
    let refused = |code, failure, policy: &str, why: String| Unresolved {
        code,
        failure,
        why,
        policy: policy.to_string(),
    };
    if !state.is_known {
        return Err(refused(
            codes::STS_FGA_0009,
            "unknown-application",
            "",
            format!("There is no application called \"{id}\" in this realm."),
        ));
    }
    if state.policy.is_empty() {
        return Err(refused(
            codes::STS_FGA_0003,
            "no-policy",
            "",
            format!(
                "The application \"{id}\" has no fine-grained policy \
                 (appFgaPolicy is empty)."
            ),
        ));
    }
    let Some(row) = held.read(&state.policy) else {
        return Err(refused(
            codes::STS_FGA_0004,
            "missing-policy",
            "",
            format!(
                "The fine-grained policy \"{}\" of the application \"{id}\" \
                 is not in ou=policies.",
                state.policy
            ),
        ));
    };
    let name = row.name.as_str();
    let orphaned = row.orphaned_at.as_deref().unwrap_or("");
    let owner = row.application.as_deref().unwrap_or("");
    if owner != id || !orphaned.is_empty() {
        let whose = if !orphaned.is_empty() {
            format!("it is orphaned since {orphaned}.")
        } else if owner.is_empty() {
            "it carries no xacmlApplication.".to_string()
        } else {
            format!("it belongs to \"{owner}\".")
        };
        return Err(refused(
            codes::STS_FGA_0005,
            "not-its-policy",
            name,
            format!(
                "The policy \"{name}\" that the application \"{id}\" names \
                 is not its own: {whose}"
            ),
        ));
    }
    if !row.enabled {
        return Err(refused(
            codes::STS_FGA_0006,
            "disabled-policy",
            name,
            format!(
                "The fine-grained policy \"{name}\" of the application \
                 \"{id}\" is disabled."
            ),
        ));
    }
    let parsed = engine.parsed(&row.document).map_err(|error| {
        refused(
            codes::STS_FGA_0007,
            "unparseable-policy",
            name,
            format!(
                "The fine-grained policy \"{name}\" of the application \
                 \"{id}\" does not parse: {error}"
            ),
        )
    })?;
    Ok(Own { row, parsed })
}

/// Whose the grant would be.
#[derive(Debug, Clone, Copy, Default)]
pub struct Who<'a> {
    pub id: &'a str,
    /// `user`, `application`, or '' where there is nobody yet.
    pub kind: &'a str,
}

/// One authorization detail to decide.
#[derive(Debug, Clone, Copy)]
pub struct Question<'a> {
    pub realm: &'a str,
    pub application: &'a str,
    pub state: &'a State,
    pub detail: &'a Value,
    /// The declared type, as the registry reads it.
    pub definition: &'a Map<String, Value>,
    pub stage: &'a str,
    pub client: &'a str,
    pub subject: Who<'a>,
    pub grant_type: &'a str,
    /// Asked for a page to draw: decided, and not recorded.
    pub is_dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Permit,
    Deny,
    Failure,
}

impl Outcome {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub const fn name(self) -> &'static str {
        match self {
            Outcome::Permit => "permit",
            Outcome::Deny => "deny",
            Outcome::Failure => "failure",
        }
    }
}

/// `FgaAnswer`.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub outcome: Outcome,
    pub code: Option<ErrorCode>,
    pub why: String,
    pub decision: String,
    pub policy: Named,
}

/// The policy a decision was made by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Named {
    pub name: String,
    pub id: String,
    pub version: String,
}

impl Named {
    fn of(row: &PolicyRow) -> Named {
        Named {
            name: row.name.clone(),
            id: row.id.clone().unwrap_or_default(),
            version: row.version.clone(),
        }
    }
}

/// An access question an application's own policy cannot answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Unusable {
    pub code: ErrorCode,
    pub policy: String,
}

/// The enforcement point of an application's own policy.
pub struct FgaPep {
    engine: Arc<Engine>,
    journal: Arc<dyn Journal>,
}

fn is_broken(answer: &Response) -> bool {
    answer.decision == Decision::Indeterminate
        && matches!(
            answer.status.code,
            StatusCode::ProcessingError | StatusCode::SyntaxError
        )
}

impl FgaPep {
    /// The engine the realm's policies are in, and where a decision is
    /// recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(engine: Arc<Engine>, journal: Arc<dyn Journal>) -> FgaPep {
        FgaPep { engine, journal }
    }

    /// `decide(question)`: recorded whatever it came to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(&self, asked: &Question<'_>) -> Answer {
        let definition = Definition::read(asked.definition);
        let answer = self.evaluate(asked, &definition);
        if !asked.is_dry_run {
            let digest = definition.as_ref().map_or("", |d| d.digest());
            self.record(asked, &answer, digest);
        }
        answer
    }

    fn evaluate(
        &self,
        asked: &Question<'_>,
        definition: &Result<Definition, String>,
    ) -> Answer {
        let id = asked.application;
        let failure = |code: ErrorCode, policy: Named, why: String| Answer {
            outcome: Outcome::Failure,
            code: Some(code),
            why,
            decision: String::new(),
            policy,
        };
        let held = match self.engine.snapshot(asked.realm) {
            Ok(held) => held,
            Err(fault) => {
                tracing::error!(
                    "{}fga_pep: deciding a detail of \"{id}\" failed: {fault}",
                    tag(codes::STS_FGA_0015)
                );
                return failure(
                    codes::STS_FGA_0015,
                    Named::default(),
                    format!(
                        "The fine-grained authorization decision could not \
                         be made: {fault}"
                    ),
                );
            }
        };
        let own = match self.own(&held, id, asked.state) {
            Ok(own) => own,
            Err(unusable) => {
                let code = unusable.code;
                let policy = Named {
                    name: unusable.policy,
                    ..Named::default()
                };
                let why = format!(
                    "The fine-grained authorization policy of \"{id}\" cannot \
                     be used ({code})."
                );
                return failure(code, policy, why);
            }
        };
        let policy = Named::of(own.row);
        let built = match definition {
            Ok(definition) => definition.request(asked),
            Err(why) => Err((
                codes::STS_FGA_0100,
                format!("the type's definition is not usable: {why}"),
            )),
        };
        let mut request = match built {
            Ok(request) => request,
            Err((code, why)) => {
                return Answer {
                    outcome: Outcome::Deny,
                    code: Some(code),
                    why: format!(
                        "The authorization detail cannot be put to the \
                         fine-grained policy of \"{id}\": {why}"
                    ),
                    decision: String::new(),
                    policy,
                };
            }
        };
        self.engine.note_policy_ids(asked.realm, &mut request);
        // The policy alone, with no repository, so what an application may
        // refer to is its own document. The PIP is asked of a person only.
        let answer = if asked.subject.kind == "user" {
            self.engine
                .evaluate_owned(asked.realm, &own.parsed, &request)
        } else {
            self.engine.evaluate_alone(&own.parsed, &request)
        };
        let enforcement = enforce(&answer, Bias::Deny);
        let decision = answer.decision.as_str();
        self.journal
            .record(asked.realm, "fga", decision, enforcement.allowed);
        let (outcome, code, why) = if is_broken(&answer) {
            tracing::error!(
                "{}fga_pep: the fine-grained policy \"{}\" of \"{id}\" could \
                 not be evaluated: {}",
                tag(codes::STS_FGA_0015),
                policy.name,
                answer.status.message.as_deref().unwrap_or("")
            );
            (
                Outcome::Failure,
                Some(codes::STS_FGA_0015),
                format!(
                    "The fine-grained authorization policy of \"{id}\" could \
                     not be evaluated."
                ),
            )
        } else if !enforcement.allowed {
            let kind = asked.definition.get("type").and_then(Value::as_str);
            (
                Outcome::Deny,
                Some(codes::STS_FGA_0014),
                format!(
                    "The fine-grained authorization policy of \"{id}\" does \
                     not grant this authorization detail of type \"{}\" ({})",
                    js_slice(kind.unwrap_or(""), 200),
                    enforcement.why
                ),
            )
        } else {
            (
                Outcome::Permit,
                None,
                format!(
                    "The fine-grained authorization policy of \"{id}\" \
                     permits it."
                ),
            )
        };
        Answer {
            outcome,
            code,
            why,
            decision: decision.to_string(),
            policy,
        }
    }

    // `policyOf()`: the policy, or the refusal logged under its own code.
    fn own<'s>(
        &self,
        held: &'s Snapshot,
        id: &str,
        state: &State,
    ) -> Result<Own<'s>, Unusable> {
        resolve(&self.engine, held, id, state).map_err(|found| {
            tracing::warn!(
                "{}fga_pep: \"{id}\" enforces fine-grained authorization and \
                 its policy cannot be used: {} The question is refused.",
                tag(found.code),
                found.why
            );
            Unusable {
                code: found.code,
                policy: found.policy,
            }
        })
    }

    /// `decideAccess(application, request, { resolve })`: an access
    /// question, with the realm's repository but for the policies this
    /// service decides its own admissions with.
    #[tracing::instrument(level = "debug", skip(self, state, request))]
    pub fn decide_access(
        &self,
        realm: &str,
        application: &str,
        state: &State,
        request: &mut Request,
        resolve: bool,
    ) -> Result<(Decided, Named), Unusable> {
        let held = self.engine.snapshot(realm).map_err(|fault| {
            tracing::error!(
                "{}fga_pep: deciding an access question about \
                 \"{application}\" failed: {fault}",
                tag(codes::STS_FGA_0015)
            );
            Unusable {
                code: codes::STS_FGA_0015,
                policy: String::new(),
            }
        })?;
        let own = self.own(&held, application, state)?;
        let decided = self.engine.decide_for_pep(
            realm,
            &own.parsed,
            request,
            &held,
            resolve,
        );
        Ok((decided, Named::of(own.row)))
    }

    // `recordDecision()`. The detail itself is not on the row: its digest
    // is, because what a detail says is the application's to keep.
    fn record(&self, asked: &Question<'_>, answer: &Answer, definition: &str) {
        let subject = asked.subject;
        let kind = asked
            .definition
            .get("type")
            .or_else(|| asked.detail.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let (outcome, verb) = match answer.outcome {
            Outcome::Permit => ("success", "granted"),
            Outcome::Deny => ("refused", "refused"),
            Outcome::Failure => ("error", "could not decide"),
        };
        let mut summary = format!(
            "Fine-grained authorization {verb} an authorization detail of \
             type \"{}\" for the application \"{}\" at stage {}",
            js_slice(kind, 200),
            asked.application,
            asked.stage
        );
        if !answer.policy.name.is_empty() {
            summary.push_str(&format!(", policy \"{}\"", answer.policy.name));
        }
        if !answer.decision.is_empty() {
            summary.push_str(&format!(" (XACML {})", answer.decision));
        }
        summary.push('.');
        let code = answer.code.map(|code| code.to_string());
        let mut row = json!({
            "action": "fga.decision", "outcome": outcome,
            "actor": if subject.id.is_empty() { asked.client }
                     else { subject.id },
            "target": asked.application,
            "protocol": "OAuth 2.0", "channel": "internal",
            "summary": summary,
            "detail": {
                "application": asked.application,
                "policy": answer.policy.name,
                "policyId": answer.policy.id,
                "policyVersion": answer.policy.version,
                "type": kind,
                "definitionDigest": definition,
                "subject": subject.id,
                "subjectKind": subject.kind,
                "client": asked.client,
                "stage": asked.stage,
                "grantType": asked.grant_type,
                "outcome": answer.outcome.name(),
                "decision": answer.decision,
                "code": code.clone().unwrap_or_default(),
                "detailDigest": digest_of(asked.detail),
            },
        });
        if let Some(code) = code {
            row["errorCode"] = json!(code);
        }
        if let Value::Object(row) = row {
            self.journal.audit(asked.realm, row);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: Value) -> Result<Definition, String> {
        Definition::read(value.as_object().unwrap())
    }

    #[test]
    fn a_type_is_covered_where_every_member_is_accounted_for() {
        let closed = json!({ "type": "payment", "schema": {
            "additionalProperties": false,
            "properties": { "type": {}, "actions": {}, "amount": {
                "additionalProperties": false,
                "properties": { "currency": {}, "value": {} } },
                "note": {} } } });
        let uncovered =
            |value: &Value| read(value.clone()).unwrap().uncovered();
        assert_eq!(uncovered(&closed), ["amount", "note"]);
        let mut some = closed.clone();
        some["xacml"] = json!([{ "path": "amount.value",
            "attributeId": "urn:x:value", "dataType": "integer" }]);
        some["notForPolicy"] = json!(["note"]);
        assert_eq!(uncovered(&some), ["amount.currency"]);
        some["schema"]["additionalProperties"] = json!(true);
        assert_eq!(uncovered(&some), ["*", "amount.currency"]);
        assert_eq!(uncovered(&json!({ "type": "x" })), ["*"]);
        // A combinator may let in what `unevaluatedProperties` seems to
        // keep out.
        let open = json!({ "type": "x", "schema": {
            "unevaluatedProperties": false, "anyOf": [] } });
        assert_eq!(uncovered(&open), ["*"]);
    }

    #[test]
    fn a_digest_is_the_stored_definitions() {
        let stored = json!({ "type": "x", "description": "d" });
        let mut read_back = stored.clone();
        read_back["fgaEnforced"] = json!(true);
        read_back["identifier"] = json!("bank");
        let digest = |v: Value| read(v).unwrap().digest().to_string();
        assert_eq!(digest(stored), digest(read_back));
    }

    #[test]
    fn a_member_nobody_declared_never_reaches_a_policy() {
        let definition = read(json!({ "type": "payment",
            "xacml": [{ "path": "amount", "attributeId": "urn:x:amount",
                        "dataType": "integer" }],
            "notForPolicy": ["memo"] }))
        .unwrap();
        let state = State::default();
        let declared = Map::new();
        let ask = |detail: Value| {
            definition
                .request(&Question {
                    realm: "default",
                    application: "bank",
                    state: &state,
                    detail: &detail,
                    definition: &declared,
                    stage: "token",
                    client: "c",
                    subject: Who::default(),
                    grant_type: "",
                    is_dry_run: false,
                })
                .map(|_| ())
                .map_err(|(code, _)| code)
        };
        let good = json!({ "type": "payment", "amount": 5, "memo": {},
                           "actions": ["pay"], "locations": ["https://b"] });
        assert_eq!(ask(good.clone()), Ok(()));
        for (member, value, code) in [
            ("extra", json!(1), codes::STS_FGA_0103),
            ("amount", json!(null), codes::STS_FGA_0104),
            ("amount", json!("five"), codes::STS_FGA_0105),
            ("amount", json!([5, 6]), codes::STS_FGA_0106),
            ("amount", json!({}), codes::STS_FGA_0107),
            ("type", json!("other"), codes::STS_FGA_0101),
        ] {
            let mut bad = good.clone();
            bad[member] = value;
            assert_eq!(ask(bad), Err(code), "{member}");
        }
    }
}
