// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A verdict of the door, how one is composed and counted, and the field
//! checks (`certificate_trust.ts`'s `blank()`, `compose()`, `count()`,
//! `fieldChecks()` and `fields()`).
//!
//! Apart from the door because the revocation engine holds a list's signer
//! and a responder to the `revocation-signer` purpose, and the door asks
//! the engine: this is the piece both stand on.

use std::sync::Arc;

use indexmap::IndexMap;
use serde::Serialize;
use serde_json::json;
use sts_core::errors::{codes, ErrorCode};
use sts_pki::fields::{
    certificate_facts, certificate_field_problems, ExpectedNames, FieldProblem,
};
use sts_pki::path::entry::Entry;
use sts_pki::path::rules::PolicyInputs;

use crate::material::Cert;
use crate::ports::{AuditSink, Clock, DoorStore, HeldKeys, LastRefusal};
use crate::purposes::{self, Purpose, Rule};
use crate::revocation::Verdict as RevocationVerdict;
use crate::rules::Rules;
use crate::truststores::Context;

/// What became of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    NotAsked,
    Passed,
    Failed,
    ExemptBySpec,
    WaivedByAdministrator,
}

/// One certificate of the path a verdict stands on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    #[serde(skip)]
    pub der: Vec<u8>,
    pub subject: String,
    pub fingerprint256: String,
}

/// `TrustVerdict`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustVerdict {
    pub ok: bool,
    pub purpose: String,
    /// Whether paranoid PKI mode held it to the whole row.
    pub in_force: bool,
    /// Where the path ended: `realm`, `signer-truststore`, `caller`,
    /// `client-truststore`, `registered-root`, `pinned` or `none`.
    pub anchor: String,
    pub path: Vec<Step>,
    pub revocation: Option<Box<RevocationVerdict>>,
    pub checks: IndexMap<String, Outcome>,
    #[serde(serialize_with = "code_text")]
    pub code: Option<ErrorCode>,
    pub why: String,
    /// The chain a path was built through, leaf first, where one was.
    #[serde(skip)]
    pub built_chain: Vec<Vec<u8>>,
    /// The path rule that failed, in the path builder's own words.
    #[serde(skip)]
    pub path_check: String,
}

/// Serde's shape: a code, or the empty text Node writes for none.
// Hot path: asked of every certificate, and no span.
pub(crate) fn code_text<S: serde::Serializer>(
    code: &Option<ErrorCode>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(code.map_or("", |c| c.as_str()))
}

impl TrustVerdict {
    /// `blank()`: nothing asked yet.
    // Hot path: asked of every certificate, and no span.
    pub(crate) fn blank(purpose: &str, in_force: bool) -> TrustVerdict {
        TrustVerdict {
            ok: false,
            purpose: purpose.to_string(),
            in_force,
            anchor: "none".to_string(),
            path: Vec::new(),
            revocation: None,
            checks: purposes::check_order()
                .iter()
                .map(|check| (check.clone(), Outcome::NotAsked))
                .collect(),
            code: None,
            why: String::new(),
            built_chain: Vec::new(),
            path_check: String::new(),
        }
    }

    /// What one check came to.
    // Hot path: a lookup.
    pub fn check(&self, name: &str) -> Outcome {
        self.checks.get(name).copied().unwrap_or(Outcome::NotAsked)
    }

    // Hot path: asked of every certificate, and no span.
    pub(crate) fn set(&mut self, name: &str, outcome: Outcome) {
        self.checks.insert(name.to_string(), outcome);
    }
}

/// Why each failed check failed; the FIRST reason given for a check stands.
#[derive(Debug, Default)]
pub(crate) struct Reasons(IndexMap<String, (Option<ErrorCode>, String)>);

impl Reasons {
    // Hot path: asked of every certificate, and no span.
    pub(crate) fn give(
        &mut self,
        check: &str,
        code: Option<ErrorCode>,
        why: impl Into<String>,
    ) {
        self.0
            .entry(check.to_string())
            .or_insert_with(|| (code, why.into()));
    }

    // Hot path: asked of every certificate, and no span.
    pub(crate) fn of(check: &str, code: ErrorCode, why: &str) -> Reasons {
        let mut out = Reasons::default();
        out.give(check, Some(code), why);
        out
    }
}

/// The name a certificate has to carry (`opts.expectName`).
#[derive(Debug, Clone, Default)]
pub struct ExpectName {
    pub names: ExpectedNames,
    /// A distinguished name, compared as `certificate_subject.js` does.
    pub dn: String,
}

/// What a caller says beside the certificate: the door's `options`, one
/// type for every door so that an option means one thing.
#[derive(Debug, Clone, Default)]
pub struct Ask {
    /// The realm asked in; the ambient one where none is named.
    pub realm: Option<String>,
    pub variant: String,
    /// The moment the path and the window are judged at; the clock's where
    /// none is said.
    pub now_ms: Option<i64>,
    pub skew_ms: i64,
    pub allow_sha1: bool,
    /// Critical extensions the caller reads itself.
    pub allow_critical: Vec<String>,
    /// `leaf` where nothing else is said.
    pub field_role: Option<String>,
    pub rfc_rsa_floor: bool,
    /// An administrator waived the keyUsage of an encryption recipient.
    pub ignore_key_usage: bool,
    /// The caller's own anchors.
    pub anchors: Vec<Cert>,
    /// Replaces the purpose's own anchor sources.
    pub anchor_sources: Option<Vec<String>>,
    pub expect_name: Option<ExpectName>,
    /// The site asks the revocation status itself.
    pub site_asks_revocation: bool,
    pub policy: PolicyInputs,
    pub trust_context: Context,
    /// The audit's own question: every check, and nothing counted.
    pub force: bool,
    /// `anchor-admission`'s: the role asked for, and what is held.
    pub role: Option<String>,
    pub held_anchors: Vec<Cert>,
    pub may_be_ca: bool,
    /// Only these checks of `fields()`; the rest are read as passed.
    pub only: Option<Vec<String>>,
    /// The certificate is one the party registered by name.
    pub named: bool,
    /// `hold_peer()`: the register is asked too.
    pub register: bool,
    /// The certificates a TLS client was configured with, as PEM.
    pub pinned_to: Vec<String>,
    /// The OCSP response a server stapled.
    pub staple: Option<Vec<u8>>,
}

/// `fields()`'s and `pinnedSync()`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Held {
    pub ok: bool,
    #[serde(serialize_with = "code_text")]
    pub code: Option<ErrorCode>,
    pub why: String,
}

impl Held {
    // Hot path: asked of every certificate, and no span.
    pub(crate) fn passed() -> Held {
        Held {
            ok: true,
            code: None,
            why: String::new(),
        }
    }

    // Hot path: asked of every certificate, and no span.
    pub(crate) fn of(verdict: TrustVerdict) -> Held {
        Held {
            ok: verdict.ok,
            code: verdict.code,
            why: verdict.why,
        }
    }
}

/// `readable()`: whether every fact the checks need can be read.
// Hot path: asked of every certificate, and no span.
pub(crate) fn readable<'a>(ders: impl IntoIterator<Item = &'a [u8]>) -> bool {
    ders.into_iter().all(|der| match certificate_facts(der) {
        Ok(_) => true,
        Err(e) => {
            tracing::debug!("a certificate cannot be read: {}", e);
            false
        }
    })
}

const FIELD_CHECKS: [&str; 7] = [
    "validity",
    "basic-constraints",
    "key-usage",
    "extended-key-usage",
    "signature-strength",
    "key-strength",
    "critical-extensions",
];

/// The field checks and the counters.
pub struct Checks {
    pub rules: Arc<Rules>,
    pub keys: Arc<dyn HeldKeys>,
    pub store: Arc<dyn DoorStore>,
    pub audit: Arc<dyn AuditSink>,
    pub clock: Arc<dyn Clock>,
}

impl Checks {
    /// `compose()`: the verdict from its checks. In force, a check nobody
    /// asked is a refusal: silence is not a pass.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn compose(
        &self,
        purpose: &Purpose,
        mut verdict: TrustVerdict,
        reasons: &Reasons,
        realm: &str,
        quiet: bool,
    ) -> TrustVerdict {
        let order = purposes::check_order();
        let failed = order
            .iter()
            .find(|c| verdict.check(c) == Outcome::Failed)
            .or_else(|| {
                order.iter().find(|c| {
                    verdict.in_force
                        && verdict.check(c) == Outcome::NotAsked
                        && c.as_str() != "name-match"
                })
            });
        verdict.ok = failed.is_none();
        if let Some(first) = failed {
            let given = reasons.0.get(first);
            verdict.code =
                Some(given.and_then(|g| g.0).unwrap_or_else(|| purpose.code()));
            verdict.why = given
                .map(|g| g.1.clone())
                .filter(|w| !w.is_empty())
                .unwrap_or_else(|| {
                    format!(
                        "nothing established \"{}\" for {}",
                        first, purpose.id
                    )
                });
        }
        if !quiet {
            self.count(purpose, &verdict, realm);
        }
        verdict
    }

    fn count(&self, purpose: &Purpose, verdict: &TrustVerdict, realm: &str) {
        let code = verdict.code.unwrap_or_else(|| purpose.code());
        self.store.count(
            realm,
            &purpose.id,
            (!verdict.ok).then(|| LastRefusal {
                code,
                why: verdict.why.clone(),
                at: self.clock.now_ms(),
            }),
        );
        if !verdict.ok && verdict.in_force {
            let mut detail = json!({ "purpose": purpose.id });
            if let Some(held) = detail.as_object_mut() {
                for (check, outcome) in &verdict.checks {
                    held.insert(check.clone(), json!(outcome));
                }
            }
            self.audit.failure(
                code,
                json!({
                    "action": "service.failure",
                    "protocol": purpose.id,
                    "channel": "internal",
                    "summary": verdict.why,
                    "outcome": "refused",
                    "detail": detail
                }),
            );
        }
    }

    fn holds_key_of(&self, der: &[u8]) -> bool {
        Entry::from_der(der)
            .is_some_and(|entry| self.keys.holds_signing_key(&entry.pem))
    }

    /// `fieldChecks()`: the leaf's own fields under a purpose's rule. A key
    /// of this service's own is held to RFC 8017's floor rather than to a
    /// peer's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn field_checks(
        &self,
        verdict: &mut TrustVerdict,
        der: &[u8],
        rule: &Rule,
        ask: &Ask,
        may_be_ca: bool,
    ) -> Vec<FieldProblem> {
        let mut options = rule.leaf.options();
        options.role =
            Some(ask.field_role.clone().unwrap_or_else(|| "leaf".to_string()));
        options.now_ms =
            Some(ask.now_ms.unwrap_or_else(|| self.clock.now_ms()));
        options.skew_ms = ask.skew_ms;
        options.allow_sha1 = ask.allow_sha1;
        options.allow_critical.clone_from(&ask.allow_critical);
        options.may_be_ca = may_be_ca || rule.leaf.may_be_ca;
        options.rfc_rsa_floor |= ask.rfc_rsa_floor;
        if rule.validity == "not-before-by-spec" {
            options.validity_at_ms =
                certificate_facts(der).ok().map(|f| f.not_before);
            verdict.set("validity", Outcome::ExemptBySpec);
        }
        // A certificate these cannot read was refused before they are
        // asked; one that slipped past is refused here.
        let unreadable = |why: String| {
            vec![FieldProblem {
                check: "critical-extensions",
                code: codes::STS_PKI_0238,
                why,
            }]
        };
        let mut problems = certificate_field_problems(der, &options)
            .unwrap_or_else(unreadable);
        let weak = problems.iter().any(|p| p.check == "key-strength");
        if weak && !options.rfc_rsa_floor && self.holds_key_of(der) {
            options.rfc_rsa_floor = true;
            problems = certificate_field_problems(der, &options)
                .unwrap_or_else(unreadable);
        }
        for check in FIELD_CHECKS {
            if verdict.check(check) == Outcome::NotAsked {
                verdict.set(check, Outcome::Passed);
            }
        }
        if ask.ignore_key_usage && verdict.purpose == "encryption-recipient" {
            problems.retain(|p| p.check != "key-usage");
            verdict.set("key-usage", Outcome::WaivedByAdministrator);
        }
        for one in &problems {
            verdict.set(one.check, Outcome::Failed);
        }
        problems
    }

    /// `fields()`: a certificate's own fields under a purpose, where the
    /// site has already established the path.
    #[tracing::instrument(level = "debug", skip(self, cert, ask))]
    pub fn fields(&self, id: &str, cert: &Cert, ask: &Ask) -> Held {
        let realm = self.rules.realm_id(ask.realm.as_deref());
        let Some(purpose) = purposes::get(id) else {
            return no_such_purpose(id);
        };
        if !self.rules.applies(id, Some(&realm)) {
            return Held::passed();
        }
        let mut verdict = TrustVerdict::blank(id, true);
        let mut reasons = Reasons::default();
        match cert.der().filter(|der| readable([der.as_slice()])) {
            None => {
                verdict.set("path", Outcome::Failed);
                reasons.give(
                    "path",
                    Some(codes::STS_PKI_0238),
                    "it is not an X.509 certificate",
                );
            }
            Some(der) => {
                let found = self.field_checks(
                    &mut verdict,
                    &der,
                    &purpose.rule(&ask.variant),
                    ask,
                    ask.may_be_ca,
                );
                for one in found {
                    let asked = ask
                        .only
                        .as_ref()
                        .is_none_or(|only| only.iter().any(|c| c == one.check));
                    if asked {
                        reasons.give(one.check, Some(one.code), one.why);
                    } else {
                        verdict.set(one.check, Outcome::Passed);
                    }
                }
            }
        }
        for check in purposes::check_order() {
            if verdict.check(check) == Outcome::NotAsked {
                verdict.set(check, Outcome::ExemptBySpec);
            }
        }
        Held::of(self.compose(purpose, verdict, &reasons, &realm, false))
    }
}

/// A purpose the table does not have. Node throws, which every caller
/// reads as a refusal.
// Hot path: asked of every certificate, and no span.
pub(crate) fn no_such_purpose(id: &str) -> Held {
    Held {
        ok: false,
        code: Some(codes::STS_PKI_0238),
        why: format!("certificate_trust: no such purpose \"{}\"", id),
    }
}
