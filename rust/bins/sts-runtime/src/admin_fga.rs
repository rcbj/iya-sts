// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN APPLICATION'S FINE-GRAINED AUTHORIZATION POLICY AND ITS LIFECYCLE
//! (`xacml/fga_policies.ts`, #564): made with the application from the
//! `fga-default` template, named on it as `appFgaPolicy`, and disabled and
//! marked orphaned when the application is deleted.
//!
//! The registry's lifecycle slot (`setFgaLifecycle()`) is what calls it, so
//! every door an application is made at gives it one. Not ported yet: the
//! switch (`fga-enable`, `fga-disable`), the two policy acts, and what the
//! coverage of a declared type decides.

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::jws_alg::Hash;
use sts_pdp::ports::Asked;
use sts_pdp::store::{PolicyRow, PolicyStore, Snapshot, WriteOptions};
use sts_registers::applications::{ApplicationRegistry, FgaLifecycle};
use sts_registers::people::encode_uri_component;
use sts_xacml::model::{rule_alg, Effect};
use sts_xacml::policy::{Policy, PolicyNode, Rule};
use sts_xacml::xml::write_policy;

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

/// A refusal, coded where it is logged: the slot's caller reads only `ok`
/// and `why`.
fn refused(code: ErrorCode, why: String) -> Json {
    tracing::warn!("{}fga: {why}", sts_core::log::tag(code));
    json!({ "ok": false, "why": why })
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
    pub(crate) fn ensure(&self, id: &str, actor: &str) -> Asked<Json> {
        let state = match self.apps.upgrade() {
            Some(apps) => apps.fga_state_of(id),
            None => json!({}),
        };
        if state["known"] != json!(true) {
            return Ok(refused(
                codes::STS_FGA_0009,
                format!(
                    "There is no application called \"{id}\" in this realm."
                ),
            ));
        }
        let at = realm::current_id();
        let held = self.store.snapshot(&at)?;
        let reference = state["policy"].as_str().unwrap_or("");
        if let Some(row) = own(&held, id, reference) {
            return Ok(json!({ "ok": true, "policy": row.name,
                              "created": false }));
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
            return Ok(refused(
                codes::STS_FGA_0024,
                format!(
                    "The fine-grained policy of \"{id}\" was not created: \
                     ou=policies already holds {there} applications' own \
                     policies, the maximum (xacml.maxApplicationPolicies = \
                     {most}; applications.max is {}). Raise it, or remove \
                     orphaned policies on XACML → Policies.",
                    self.settings.value_of("applications.max").as_int()
                ),
            ));
        }
        let base = name_for(id);
        let free = (1..=MAX_NAME_ATTEMPTS)
            .map(|n| match n {
                1 => base.clone(),
                n => format!("{base}-{n}"),
            })
            .find(|name| held.read(name).is_none());
        let Some(name) = free else {
            return Ok(refused(
                codes::STS_FGA_0008,
                format!(
                    "No entry name is free for the fine-grained policy of \
                     \"{id}\": {base} and {} alternatives are all taken.",
                    MAX_NAME_ATTEMPTS - 1
                ),
            ));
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
            return Ok(refused(
                codes::STS_FGA_0008,
                format!(
                    "The fine-grained policy of \"{id}\" could not be \
                     written: {}",
                    e.why
                ),
            ));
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
            return Ok(refused(
                codes::STS_FGA_0012,
                "The application would not take the reference.".into(),
            ));
        }
        self.wrote(
            actor,
            format!(
                "Created \"{name}\", the fine-grained authorization policy \
                 of the application \"{id}\", from the {TEMPLATE} template."
            ),
        );
        Ok(json!({ "ok": true, "policy": name, "created": true }))
    }

    /// `retire()`: a deleted application's policy, disabled, marked and
    /// kept. One that is not its own is never touched.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn retire(
        &self,
        id: &str,
        actor: &str,
        policy: &str,
    ) -> Asked<Json> {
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
            return Ok(json!({ "ok": true, "changed": false }));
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
            return Ok(refused(
                codes::STS_FGA_0013,
                format!(
                    "The fine-grained policy \"{name}\" of the deleted \
                     application \"{id}\" could not be disabled and marked \
                     orphaned: {}",
                    e.why
                ),
            ));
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
        Ok(json!({ "ok": true, "policy": name, "changed": true }))
    }
}

// The directory failing is a refusal here: the application is written or
// gone already, and the register logs the hook's answer.
fn answered(done: Asked<Json>, code: ErrorCode) -> Json {
    done.unwrap_or_else(|e| refused(code, e.to_string()))
}

impl FgaLifecycle for FgaPolicies {
    fn created(&self, identifier: &str, actor: &str) -> Json {
        answered(self.ensure(identifier, actor), codes::STS_FGA_0008)
    }
    fn deleted(&self, identifier: &str, actor: &str, policy: &str) -> Json {
        answered(self.retire(identifier, actor, policy), codes::STS_FGA_0013)
    }
}
