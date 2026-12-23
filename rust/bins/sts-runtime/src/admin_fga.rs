// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN APPLICATION'S FINE-GRAINED AUTHORIZATION POLICY AND ITS LIFECYCLE
//! (`xacml/fga_policies.ts`, #564): made with the application from the
//! `fga-default` template, named on it as `appFgaPolicy`, and disabled and
//! marked orphaned when the application is deleted.
//!
//! The registry's lifecycle slot (`setFgaLifecycle()`) is what calls it, so
//! every door an application is made at gives it one. [`FgaSwitch`] is the
//! application's tab: the switch, the two acts on its policy, and what its
//! declared types leave uncovered.

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::jws_alg::Hash;
use sts_mgmt_api::setup::Answered;
use sts_oauth::delegation_policy::values_of;
use sts_pdp::engine::Engine;
use sts_pdp::fga::{self, Definition, Unresolved};
use sts_pdp::ports::Asked;
use sts_pdp::store::{PolicyRow, PolicyStore, Snapshot, WriteOptions};
use sts_registers::applications::{ApplicationRegistry, FgaLifecycle};
use sts_registers::people::encode_uri_component;
use sts_xacml::attribute_rows::{CATEGORY_NAMES, MULTIPLICITIES, TYPE_NAMES};
use sts_xacml::js::js_slice;
use sts_xacml::model::{rule_alg, Effect};
use sts_xacml::policy::{Policy, PolicyNode, Rule};
use sts_xacml::xml::write_policy;

use super::authzen::Callers;
use crate::family_authzen::fga_state;
use crate::policy_watch::PolicyWatch;

/// `XacmlProperties.MAX_NAME_ATTEMPTS`.
const MAX_NAME_ATTEMPTS: usize = 50;
/// `XacmlProperties.MAX_SLUG`.
const MAX_SLUG: usize = 80;
const TEMPLATE: &str = "fga-default";

pub(crate) struct FgaPolicies {
    pub settings: Arc<Settings>,
    pub store: Arc<PolicyStore>,
    pub audit: Arc<sts_audit::AuditLog>,
    /// The register whose slot this fills, so not a strong hold.
    pub apps: Weak<ApplicationRegistry>,
}

/// What was done, or why nothing was.
type Done = Asked<Result<Json, Unresolved>>;

fn refused(code: ErrorCode, failure: &'static str, why: String) -> Done {
    Ok(Err(Unresolved {
        code,
        failure,
        why,
        policy: String::new(),
    }))
}

fn unknown(id: &str) -> Done {
    refused(
        codes::STS_FGA_0009,
        "unknown-application",
        format!("There is no application called \"{id}\" in this realm."),
    )
}

/// `PolicyBuilders.slug()`.
fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let kept = out.trim_end_matches('-');
    if kept.is_empty() {
        "x".to_string()
    } else {
        kept.to_string()
    }
}

/// `nameFor()`: `fga-<slug>-<12 hex digits>`, the slug for a reader and the
/// digest because two identifiers may slug alike.
fn name_for(identifier: &str) -> String {
    let slug: String = slug(identifier).chars().take(MAX_SLUG).collect();
    let digest = Hash::Sha256.digest(identifier.as_bytes());
    let hex: String =
        digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("fga-{}-{hex}", slug.trim_end_matches('-'))
}

/// `PolicyBuilders.fgaPolicyId()`: every octet outside RFC 3986's
/// unreserved set percent-encoded, so no two identifiers share one.
fn policy_id(identifier: &str) -> String {
    let mut encoded = encode_uri_component(identifier);
    for (bare, hex) in [
        ('!', "%21"),
        ('\'', "%27"),
        ('(', "%28"),
        (')', "%29"),
        ('*', "%2A"),
    ] {
        encoded = encoded.replace(bare, hex);
    }
    format!("urn:sts:xacml:fga:{encoded}")
}

/// The `fga-default` template: one rule permitting every detail, under
/// deny-unless-permit, so removing the rule makes the policy deny.
fn default_policy(application: &str) -> Policy {
    let id = policy_id(application);
    Policy {
        description: format!(
            "The fine-grained authorization policy of the application \
             \"{application}\". It decides each authorization detail of that \
             application's types, and permits every one until its rule is \
             narrowed."
        ),
        version: "1.0".into(),
        combining_alg_id: rule_alg::DENY_UNLESS_PERMIT.into(),
        xpath_version: None,
        target: None,
        variables: Default::default(),
        rules: vec![Rule {
            id: format!("{id}:rule:permit-every-detail"),
            effect: Effect::Permit,
            description: "Every authorization detail of this application's \
                          types is permitted. Narrow this rule's Target or \
                          add a Condition to decide otherwise."
                .into(),
            target: None,
            condition: None,
            obligations: Vec::new(),
            advice: Vec::new(),
        }],
        combiner_parameters: Vec::new(),
        rule_combiner_parameters: Vec::new(),
        obligations: Vec::new(),
        advice: Vec::new(),
        max_delegation_depth: None,
        id,
    }
}

/// The application's own live policy through its reference (`ownPolicy()`).
fn own<'s>(
    held: &'s Snapshot,
    identifier: &str,
    reference: &str,
) -> Option<&'s PolicyRow> {
    held.read(reference).filter(|row| {
        row.application.as_deref() == Some(identifier)
            && row.orphaned_at.is_none()
    })
}

impl FgaPolicies {
    fn wrote(&self, actor: &str, detail: String) {
        self.audit.audit(&json!({
            "action": "xacml.policy.write", "actor": actor,
            "protocol": "XACML", "detail": detail }));
    }

    /// `ensure()`: a policy for an application that has none of its own.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn ensure(&self, id: &str, actor: &str) -> Done {
        let state = match self.apps.upgrade() {
            Some(apps) => apps.fga_state_of(id),
            None => json!({}),
        };
        if state["known"] != json!(true) {
            return unknown(id);
        }
        let at = realm::current_id();
        let held = self.store.snapshot(&at)?;
        let reference = state["policy"].as_str().unwrap_or("");
        if let Some(row) = own(&held, id, reference) {
            return Ok(Ok(json!({ "policy": row.name, "created": false })));
        }
        let most = self
            .settings
            .value_of("xacml.maxApplicationPolicies")
            .as_int();
        let there = held
            .rows
            .iter()
            .filter(|row| row.application.is_some())
            .count();
        if there as i64 >= most {
            return refused(
                codes::STS_FGA_0024,
                "not-written",
                format!(
                    "The fine-grained policy of \"{id}\" was not created: \
                     ou=policies already holds {there} applications' own \
                     policies, the maximum (xacml.maxApplicationPolicies = \
                     {most}; applications.max is {}). Raise it, or remove \
                     orphaned policies on XACML → Policies.",
                    self.settings.value_of("applications.max").as_int()
                ),
            );
        }
        let base = name_for(id);
        let free = (1..=MAX_NAME_ATTEMPTS)
            .map(|n| match n {
                1 => base.clone(),
                n => format!("{base}-{n}"),
            })
            .find(|name| held.read(name).is_none());
        let Some(name) = free else {
            return refused(
                codes::STS_FGA_0008,
                "not-written",
                format!(
                    "No entry name is free for the fine-grained policy of \
                     \"{id}\": {base} and {} alternatives are all taken.",
                    MAX_NAME_ATTEMPTS - 1
                ),
            );
        };
        let policy = default_policy(id);
        let options = WriteOptions {
            enabled: Some(true),
            description: policy.description.clone(),
            application: Some(id.to_string()),
            orphaned_at: Some(String::new()),
            ..WriteOptions::default()
        };
        let document = write_policy(&PolicyNode::Policy(policy));
        if let Err(e) = self.store.write(&at, &name, &document, &options)? {
            return refused(
                codes::STS_FGA_0008,
                "not-written",
                format!(
                    "The fine-grained policy of \"{id}\" could not be \
                     written: {}",
                    e.why
                ),
            );
        }
        let referenced = self.apps.upgrade().is_some_and(|apps| {
            let done = apps.set_fga_state(
                id,
                &json!({ "policy": name }),
                &json!({ "actor": actor }),
            );
            done.is_ok()
        });
        if !referenced {
            // TAKEN BACK, or a policy that carries the identifier and that
            // nothing names would stay: ensure() follows the reference.
            self.store.remove(&at, &name)?;
            return refused(
                codes::STS_FGA_0012,
                "not-referenced",
                "The application would not take the reference.".into(),
            );
        }
        self.wrote(
            actor,
            format!(
                "Created \"{name}\", the fine-grained authorization policy \
                 of the application \"{id}\", from the {TEMPLATE} template."
            ),
        );
        Ok(Ok(json!({ "policy": name, "created": true })))
    }

    /// `retire()`: a deleted application's policy, disabled, marked and
    /// kept. One that is not its own is never touched.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn retire(&self, id: &str, actor: &str, policy: &str) -> Done {
        let at = realm::current_id();
        let held = self.store.snapshot(&at)?;
        let row = own(&held, id, policy).or_else(|| {
            // `fgaPolicyFor()`: the first by name.
            let mut theirs: Vec<&PolicyRow> = held
                .rows
                .iter()
                .filter(|r| own(&held, id, &r.name).is_some())
                .collect();
            theirs.sort_by(|a, b| a.name.cmp(&b.name));
            theirs.first().copied()
        });
        let Some(row) = row else {
            return Ok(Ok(json!({ "changed": false })));
        };
        let when = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        let options = WriteOptions {
            enabled: Some(false),
            description: row.description.clone(),
            application: Some(id.to_string()),
            orphaned_at: Some(when.clone()),
            ..WriteOptions::default()
        };
        let (name, document) = (&row.name, &row.document);
        if let Err(e) = self.store.write(&at, name, document, &options)? {
            return refused(
                codes::STS_FGA_0013,
                "not-retired",
                format!(
                    "The fine-grained policy \"{name}\" of the deleted \
                     application \"{id}\" could not be disabled and marked \
                     orphaned: {}",
                    e.why
                ),
            );
        }
        self.wrote(
            actor,
            format!(
                "Retired \"{name}\": the application \"{id}\" was deleted, \
                 so its fine-grained authorization policy is disabled and \
                 kept, orphaned since {when}, until an administrator removes \
                 it."
            ),
        );
        Ok(Ok(json!({ "policy": name, "changed": true })))
    }
}

// The directory failing is a refusal here: the application is written or
// gone already, and the register logs the hook's answer.
fn answered(done: Done, code: ErrorCode) -> Json {
    let (code, why) = match done {
        Ok(Ok(mut body)) => {
            body["ok"] = json!(true);
            return body;
        }
        Ok(Err(not)) => (not.code, not.why),
        Err(fault) => (code, fault.to_string()),
    };
    tracing::warn!("{}fga: {why}", sts_core::log::tag(code));
    json!({ "ok": false, "why": why })
}

impl FgaLifecycle for FgaPolicies {
    fn created(&self, identifier: &str, actor: &str) -> Json {
        answered(self.ensure(identifier, actor), codes::STS_FGA_0008)
    }
    fn deleted(&self, identifier: &str, actor: &str, policy: &str) -> Json {
        answered(self.retire(identifier, actor, policy), codes::STS_FGA_0013)
    }
}

/// One type an application declares: what a detail of it may carry that its
/// policy would never see.
struct Coverage {
    type_name: String,
    uncovered: Vec<String>,
    rows: usize,
    not_for_policy: Vec<String>,
}

/// The fine-grained authorization tab of an application.
pub(crate) struct FgaSwitch {
    pub policies: Arc<FgaPolicies>,
    pub apps: Arc<ApplicationRegistry>,
    pub engine: Arc<Engine>,
    pub callers: Arc<Callers>,
    pub watch: Arc<PolicyWatch>,
}

impl FgaSwitch {
    // The types an application declares, and the values that are none.
    fn types(&self, id: &str) -> (Vec<Coverage>, Vec<Json>) {
        let entry = self.apps.get(id).unwrap_or_default();
        let stored = &entry["fields"]["oauthAuthorizationDetailsType"];
        let (mut types, mut unreadable) = (Vec::new(), Vec::new());
        for value in values_of(Some(stored)) {
            let read =
                sts_registers::applications::checks::oauth::access_type_of(
                    &value,
                )
                .and_then(|one| Definition::read(&one));
            match read {
                Ok(one) => types.push(Coverage {
                    uncovered: one.uncovered(),
                    rows: one.mapped(),
                    not_for_policy: one.not_for_policy().to_vec(),
                    type_name: one.type_name,
                }),
                Err(problem) => unreadable.push(json!({
                    "stored": js_slice(&value, 200), "problem": problem })),
            }
        }
        (types, unreadable)
    }

    fn set(&self, id: &str, is_enforced: bool, actor: &str) -> Done {
        let done = self.apps.set_fga_state(
            id,
            &json!({ "enforced": is_enforced }),
            &json!({ "actor": actor }),
        );
        if !done.is_ok() {
            let why = values_of(done.answer.get("errors")).join(" ");
            let why = if why.is_empty() {
                "The application would not take the switch.".to_string()
            } else {
                why
            };
            return refused(codes::STS_FGA_0012, "not-referenced", why);
        }
        Ok(Ok(json!({ "enforced": is_enforced })))
    }

    fn tell(&self, what: String) {
        self.watch.tell(&realm::current_id(), &what);
    }

    // `enable()`: only an application whose every declared member its policy
    // would see, and whose policy can decide.
    fn enable(&self, id: &str, actor: &str) -> Done {
        let gaps: Vec<String> = self
            .types(id)
            .0
            .into_iter()
            .filter(|one| !one.uncovered.is_empty())
            .map(|one| {
                format!("{} ({})", one.type_name, one.uncovered.join(", "))
            })
            .collect();
        if !gaps.is_empty() {
            return refused(
                codes::STS_FGA_0018,
                "uncovered-type",
                format!(
                    "Fine-grained authorization cannot be enforced on \"{id}\" \
                     while a type it declares has members that are neither \
                     mapped (xacml) nor listed in notForPolicy: {}. A detail \
                     carrying such a member could never reach the policy, so \
                     every one would be refused. Map each, list it in \
                     notForPolicy, or close the schema \
                     (additionalProperties: false) where \"*\" is shown.",
                    gaps.join("; ")
                ),
            );
        }
        let made = match self.policies.ensure(id, actor)? {
            Ok(made) => made,
            Err(not) => return Ok(Err(not)),
        };
        let held = self.engine.snapshot(&realm::current_id())?;
        let state = fga_state(&self.apps, id);
        if let Err(not) = fga::resolve(&self.engine, &held, id, &state) {
            return Ok(Err(not));
        }
        if let Err(not) = self.set(id, true, actor)? {
            return Ok(Err(not));
        }
        let peps = self.callers.grant_remote_peps(id, actor);
        self.tell(format!("fine-grained authorization was enabled on {id}"));
        Ok(Ok(json!({ "policy": made["policy"], "enforced": true,
                      "peps": peps })))
    }

    fn disable(&self, id: &str, actor: &str) -> Done {
        if !fga_state(&self.apps, id).is_known {
            return unknown(id);
        }
        let done = self.set(id, false, actor)?;
        if done.is_ok() {
            let what = "fine-grained authorization was disabled on";
            self.tell(format!("{what} {id}"));
        }
        Ok(done)
    }

    // `reset()`: the application's own policy, written over with the
    // template and left enabled or disabled as it is.
    fn reset(&self, id: &str, actor: &str, is_confirmed: bool) -> Done {
        let state = fga_state(&self.apps, id);
        if !state.is_known {
            return unknown(id);
        }
        if !is_confirmed {
            return refused(
                codes::STS_FGA_0020,
                "not-confirmed",
                format!(
                    "Resetting the fine-grained policy of \"{id}\" replaces \
                     every rule in it with one that permits every detail. \
                     Confirm it (confirm: true) to go ahead; nothing was \
                     changed."
                ),
            );
        }
        let at = realm::current_id();
        let held = self.policies.store.snapshot(&at)?;
        let Some(row) = own(&held, id, &state.policy) else {
            let named = if state.policy.is_empty() {
                String::new()
            } else {
                format!(
                    " (appFgaPolicy names \"{}\", which is not its own)",
                    state.policy
                )
            };
            return refused(
                codes::STS_FGA_0021,
                "no-own-policy",
                format!(
                    "The application \"{id}\" has no fine-grained policy of \
                     its own to reset{named}. Create the default policy \
                     instead."
                ),
            );
        };
        let policy = default_policy(id);
        let options = WriteOptions {
            enabled: Some(row.enabled),
            description: policy.description.clone(),
            application: Some(id.to_string()),
            orphaned_at: Some(String::new()),
            ..WriteOptions::default()
        };
        let name = &row.name;
        let document = write_policy(&PolicyNode::Policy(policy));
        let store = &self.policies.store;
        if let Err(e) = store.write(&at, name, &document, &options)? {
            return refused(
                codes::STS_FGA_0008,
                "not-written",
                format!(
                    "The fine-grained policy \"{name}\" of \"{id}\" could \
                     not be rewritten: {}",
                    e.why
                ),
            );
        }
        self.policies.wrote(
            actor,
            format!(
                "Reset \"{name}\", the fine-grained authorization policy of \
                 the application \"{id}\", to the {TEMPLATE} template{}",
                if row.enabled {
                    "."
                } else {
                    "; it stays disabled."
                }
            ),
        );
        Ok(Ok(json!({ "policy": name, "enforced": state.is_enforced })))
    }

    /// `fgaAction()`: one of the tab's four acts; `None` for another.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(crate) fn act(
        &self,
        action: &str,
        body: &Json,
        actor: &str,
    ) -> Option<Answered> {
        let id = sts_pdp::js::text(body.get("application"));
        let id = id.trim();
        if id.is_empty() {
            let why = "Which application? Send `application` with the \
                       identifier exactly as this registry holds it — the \
                       client_id, wtrealm, AppliesTo, entityID or service \
                       principal name.";
            return Some(Answered {
                status: 400,
                body: json!({ "ok": false, "errors": [why] }),
                code: Some(codes::STS_ADMIN_0529),
            });
        }
        let confirm = &body["confirm"];
        let is_confirmed = *confirm == json!(true)
            || *confirm == json!("true")
            || *confirm == json!("on");
        let done = match action {
            "fga-enable" => self.enable(id, actor),
            "fga-disable" => self.disable(id, actor),
            "fga-create-policy" => self.policies.ensure(id, actor),
            "fga-reset-policy" => self.reset(id, actor, is_confirmed),
            _ => return None,
        };
        let not = match done {
            Ok(Ok(made)) => {
                let mut body = made;
                let message = told(action, id, &body);
                body["ok"] = json!(true);
                body["application"] = json!(id);
                body["message"] = json!(message);
                if body.get("policy").is_none() {
                    body["policy"] = json!("");
                }
                return Some(Answered {
                    status: 200,
                    body,
                    code: None,
                });
            }
            Ok(Err(not)) => not,
            Err(fault) => {
                tracing::error!(
                    "{}fga: {action} on \"{id}\" failed: {fault}",
                    sts_core::log::tag(codes::STS_FGA_0008)
                );
                Unresolved {
                    code: codes::STS_FGA_0008,
                    failure: "not-written",
                    why: "The policies could not be read or written.".into(),
                    policy: String::new(),
                }
            }
        };
        Some(Answered {
            status: 400,
            body: json!({ "ok": false, "application": id,
                          "failure": not.failure, "errors": [not.why] }),
            code: Some(not.code),
        })
    }

    /// `applicationFgaState()`: what the tab draws, `None` where the
    /// policies cannot be read.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn state(&self, id: &str) -> Option<Json> {
        let read = self.read_state(id);
        read.map_err(|why| {
            tracing::warn!("fga: the state of \"{id}\" was not read: {why}");
        })
        .ok()
    }

    fn read_state(&self, id: &str) -> Asked<Json> {
        let names = |table: &[(&str, &str)]| -> Vec<String> {
            table.iter().map(|(name, _)| name.to_string()).collect()
        };
        let choices = json!({ "categories": names(&CATEGORY_NAMES),
                              "dataTypes": names(&TYPE_NAMES),
                              "multiplicities": MULTIPLICITIES });
        let state = fga_state(&self.apps, id);
        if !state.is_known {
            return Ok(json!({
                "known": false, "enforced": false, "reference": "",
                "policy": null, "usable": false,
                "failure": "unknown-application", "why": "", "types": [],
                "unreadable": [], "template": TEMPLATE, "choices": choices,
            }));
        }
        let held = self.engine.snapshot(&realm::current_id())?;
        let policy = held.read(&state.policy).map(|row| {
            json!({
                "name": row.name, "policyId": row.id, "version": row.version,
                "enabled": row.enabled, "application": row.application,
                "orphanedAt": row.orphaned_at,
                "own": own(&held, id, &state.policy).is_some(),
                "editor": format!("/admin/xacml/editor?policy={}",
                                  encode_uri_component(&row.name)),
            })
        });
        let usable = fga::resolve(&self.engine, &held, id, &state).err();
        let (failure, why) =
            usable.as_ref().map_or(("", ""), |n| (n.failure, &n.why));
        let (types, unreadable) = self.types(id);
        let types: Vec<Json> = types
            .into_iter()
            .map(|one| {
                json!({ "type": one.type_name,
                        "covered": one.uncovered.is_empty(),
                        "uncovered": one.uncovered, "rows": one.rows,
                        "notForPolicy": one.not_for_policy })
            })
            .collect();
        let owned = held.rows.iter().filter(|r| r.application.is_some());
        let max = &self.policies.settings;
        Ok(json!({
            "known": true, "enforced": state.is_enforced,
            "reference": state.policy, "policy": policy,
            "usable": usable.is_none(), "failure": failure, "why": why,
            "types": types, "unreadable": unreadable, "template": TEMPLATE,
            "peps": self.callers.remote_peps_of(id),
            "applicationPolicies": {
                "count": owned.count(),
                "max": max.value_of("xacml.maxApplicationPolicies").as_int(),
            },
            "choices": choices,
        }))
    }
}

// The act's sentence.
fn told(action: &str, id: &str, made: &Json) -> String {
    let policy = made["policy"].as_str().unwrap_or("");
    match action {
        "fga-enable" => format!(
            "Fine-grained authorization is enforced on \"{id}\": every \
             authorization detail of its types, and every AuthZEN evaluation \
             about it, is decided by its policy \"{policy}\" from the next \
             request.{}",
            grant_sentence(&made["peps"])
        ),
        "fga-disable" => format!(
            "Fine-grained authorization is no longer enforced on \"{id}\". \
             Its policy is kept as it is."
        ),
        "fga-create-policy" if made["created"] == json!(true) => format!(
            "Created \"{policy}\", the fine-grained authorization policy of \
             \"{id}\", from the fga-default template."
        ),
        "fga-create-policy" => {
            format!("\"{id}\" already has its policy \"{policy}\".")
        }
        _ => format!(
            "The policy \"{policy}\" of \"{id}\" was reset to the \
             fga-default template: one rule permitting every detail.{}",
            if made["enforced"] == json!(true) {
                " It is enforced, so every detail of its types is permitted \
                 until that rule is narrowed."
            } else {
                ""
            }
        ),
    }
}

/// `pepGrantSentence()`.
fn grant_sentence(peps: &Json) -> String {
    let list = |name: &str| peps[name].as_array().cloned().unwrap_or_default();
    let names = |all: &[Json]| {
        let all: Vec<&str> =
            all.iter().filter_map(|one| one["name"].as_str()).collect();
        all.join(", ")
    };
    let mut parts = Vec::new();
    let (granted, held) = (list("granted"), list("held"));
    if !granted.is_empty() {
        parts.push(format!(
            "Granted the remote PEP(s) {} membership of {} and this \
             application in their AuthZEN scope.",
            names(&granted),
            peps["authzenGroup"].as_str().unwrap_or("")
        ));
    }
    if !held.is_empty() {
        parts.push(format!("Already held: {}.", names(&held)));
    }
    for one in list("failed") {
        parts.push(format!(
            "Not granted: {} — {}",
            one["name"].as_str().unwrap_or("?"),
            one["why"].as_str().unwrap_or("")
        ));
    }
    if parts.is_empty() {
        parts.push(format!(
            "No remote PEP holds REMOTE_PEPS in this realm (group \"{}\"), so \
             none was granted.",
            peps["group"].as_str().unwrap_or("")
        ));
    }
    format!(" {}", parts.join(" "))
}
