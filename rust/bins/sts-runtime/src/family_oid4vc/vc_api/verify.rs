// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `verifyCredentialDocument()` and `verifyPresentationDocument()`: what
//! the VC API answers of a document it was sent. All of it is CPU work and
//! runs on a crypto thread. Nothing is dialled: a key is one the document
//! carries (did:key, did:jwk) or the caller names, and the one status that
//! is read is of a list this realm publishes.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::settings::Settings;
use sts_crypto::algorithms::SignaturePolicy;
use sts_oid4vc::checks::Check;
use sts_oid4vc::data_integrity::{
    verify_all_proofs, AllProofs, Expectations, Expected, ProofReport,
};
use sts_oid4vc::data_model::{DataModel, Problem};
use sts_oid4vc::jose_cose::{Kind, Report, Verifier};
use sts_oid4vc::js;
use sts_oid4vc::ports::JosePolicy as _;
use sts_oid4vc::status_codec::read_bitstring_entry;

use super::super::keys::RealmJose;
use super::super::{now_ms, Vc};
use super::{issuer_id_of, json_ld_problem, stated};

/// The suites a proof is verified in here.
const SUITES: &[&str] = &[
    "eddsa-rdfc-2022",
    "eddsa-jcs-2022",
    "ecdsa-rdfc-2019",
    "ecdsa-jcs-2019",
    "ecdsa-sd-2023",
    "mldsa44-jcs-2024",
    "slhdsa128-jcs-2024",
];

/// What a verification came to.
#[derive(Debug, Default)]
pub struct Verdict {
    checks: Vec<&'static str>,
    warnings: Vec<Json>,
    errors: Vec<Json>,
}

impl Verdict {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn verified(&self) -> bool {
        self.errors.is_empty()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({
            "verified": self.verified(), "checks": self.checks,
            "warnings": self.warnings, "errors": self.errors,
        })
    }

    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(json!({ "message": message.into() }));
    }

    fn fail(&mut self, kind: &str, message: impl Into<String>) {
        self.errors
            .push(json!({ "type": kind, "message": message.into() }));
    }

    fn malformed(&mut self, problems: &[Problem]) {
        self.errors.extend(problems.iter().map(|one| {
            json!({ "type": "MALFORMED_VALUE_ERROR", "where": one.member,
                    "message": one.message })
        }));
    }

    /// What was in an envelope, after what was said of the envelope.
    fn then(mut self, inner: Verdict) -> Verdict {
        self.checks.extend(inner.checks);
        self.warnings.extend(inner.warnings);
        self.errors.extend(inner.errors);
        self
    }
}

const PROOF: &str = "PROOF_VERIFICATION_ERROR";

fn has_type(document: &Json, wanted: &str) -> bool {
    js::many(document.get("type"))
        .iter()
        .any(|one| *one == wanted)
}

/// `proofFailures()`.
fn proof_failures(proofs: &AllProofs) -> String {
    if !proofs.reason.is_empty() {
        return proofs.reason.to_string();
    }
    let mut failed = Vec::new();
    for (i, one) in proofs.results.iter().enumerate() {
        let bad = |check: &&Check| !check.ok;
        failed.extend(one.checks.list().iter().filter(bad).map(|check| {
            format!("proof {i}, {}: {}", check.name, check.detail)
        }));
    }
    if failed.is_empty() {
        "the proof did not verify.".to_string()
    } else {
        failed.join(" ")
    }
}

/// One request's verifier.
pub struct Checker {
    pub me: Arc<Vc>,
    pub model: DataModel,
    pub options: Map<String, Json>,
    /// The realm's segment, which its status lists are published under.
    pub prefix: String,
}

impl Checker {
    fn settings(&self) -> &Settings {
        &self.me.shared.deps.settings
    }

    fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).and_then(Json::as_str)
    }

    fn proofs(
        &self,
        document: &Json,
        purpose: &str,
        challenge: Option<&str>,
        domain: Option<&str>,
        policy: &dyn SignaturePolicy,
    ) -> AllProofs {
        let bound = |to| match to {
            Some(to) => Expected::Is(to),
            None => Expected::NotAskedFor,
        };
        let how = Expectations {
            purpose,
            challenge: bound(challenge),
            domain: bound(domain),
            cryptosuites: Some(SUITES),
            created_required: false,
            max_age_s: None,
            clock_skew_s: self
                .settings()
                .value_of("oauth2.clockSkewS")
                .as_int(),
            now_ms: now_ms(),
            resolve: None,
            policy,
        };
        verify_all_proofs(document, &how)
    }

    fn opened(&self, envelope: &Json, kind: Kind) -> Report {
        let settings = self.me.shared.deps.settings.clone();
        let policy = sts_crypto::signature_policy::installed();
        Verifier {
            clock_skew_s: settings.value_of("oauth2.clockSkewS").as_int(),
            post_quantum_on: RealmJose(settings).post_quantum_on(),
            policy: &*policy,
            key_policy: self.me.key_policy(),
            now_ms: now_ms(),
            verification_method: self.options.get("verificationMethod"),
        }
        .verify_envelope(envelope, kind)
    }

    /// `verifyCredentialDocument()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn credential(&self, vc: &Json) -> Verdict {
        if !has_type(vc, "EnvelopedVerifiableCredential") {
            return self.plain_credential(vc, false);
        }
        let mut out = Verdict::default();
        let shape = self.model.check_enveloped_credential(vc);
        if !shape.ok() {
            out.malformed(&shape.problems);
            return out;
        }
        let opened = self.opened(vc, Kind::Credential);
        out.checks.push("envelope");
        for warning in &opened.warnings {
            out.warn(warning.as_str());
        }
        for error in &opened.errors {
            out.fail(PROOF, error.as_str());
        }
        match opened.verified() {
            Some(opened) => {
                let inner = self.plain_credential(opened.document(), true);
                out.then(inner)
            }
            None => out,
        }
    }

    /// A credential that is no envelope; `enveloped` where one held it and
    /// was verified.
    fn plain_credential(&self, vc: &Json, enveloped: bool) -> Verdict {
        let mut out = Verdict::default();
        let checked = self.model.check_credential(vc, Some(now_ms()));
        out.malformed(&checked.problems);
        for warning in &checked.warnings {
            out.warn(warning.as_str());
        }
        if !checked.ok() {
            return out;
        }
        if let Some(problem) = json_ld_problem(vc) {
            out.fail("PARSING_ERROR", problem);
            return out;
        }
        if enveloped {
            if vc.get("proof").is_some() {
                out.warn(
                    "an enveloped credential carries an embedded proof as \
                     well; the envelope is what was verified.",
                );
            }
        } else {
            let policy = sts_crypto::signature_policy::installed();
            let proofs =
                self.proofs(vc, "assertionMethod", None, None, &*policy);
            out.checks.push("proof");
            if proofs.ok() {
                by_whom(vc, &proofs.results, &mut out);
            } else {
                out.fail(PROOF, proof_failures(&proofs));
            }
        }
        self.standing(vc, &mut out);
        out
    }

    /// The status of a credential nothing else is wrong with.
    fn standing(&self, vc: &Json, out: &mut Verdict) {
        let entries = js::many(vc.get("credentialStatus"));
        let wanted = match self.options.get("checks").and_then(Json::as_array) {
            Some(asked) => asked.iter().any(|one| one == "credentialStatus"),
            None => true,
        };
        if !wanted || entries.is_empty() || !out.verified() {
            return;
        }
        out.checks.push("credentialStatus");
        let bitstrings: Vec<&Json> = entries
            .iter()
            .filter(|one| one["type"] == "BitstringStatusListEntry")
            .copied()
            .collect();
        if bitstrings.len() != entries.len() {
            out.warn(
                "a credentialStatus entry of a type other than \
                 BitstringStatusListEntry was not checked.",
            );
        }
        let statuses = self.me.statuses();
        let answers: Vec<(bool, String)> = bitstrings
            .into_iter()
            .map(|entry| {
                let read = read_bitstring_entry(entry);
                statuses.own_bitstring_status(&read, &self.prefix)
            })
            .collect();
        if answers.iter().any(|(ok, _)| !ok) {
            let said: Vec<String> =
                answers.into_iter().map(|(_, said)| said).collect();
            out.fail("STATUS_VERIFICATION_ERROR", said.join("; "));
        }
    }

    /// `verifyPresentationDocument()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn presentation(&self, vp: &Json) -> Verdict {
        if !has_type(vp, "EnvelopedVerifiablePresentation") {
            return self.plain_presentation(vp, false);
        }
        let mut out = Verdict::default();
        out.checks.push("envelope");
        let shape = self.model.check_presentation(vp, None);
        if !shape.ok() {
            for one in &shape.problems {
                out.fail(PROOF, format!("{}: {}", one.member, one.message));
            }
            return out;
        }
        let opened = self.opened(vp, Kind::Presentation);
        for warning in &opened.warnings {
            out.warn(warning.as_str());
        }
        for error in &opened.errors {
            out.fail(PROOF, error.as_str());
        }
        let Some(opened) = opened.verified() else {
            return out;
        };
        let document = opened.document();
        if let Some(asked) = self.option("challenge") {
            let nonce = document.get("nonce");
            if nonce.and_then(Json::as_str) != Some(asked) {
                out.fail(
                    PROOF,
                    format!(
                        "its nonce is {}; the challenge was \"{asked}\".",
                        js::stringify(nonce)
                    ),
                );
            }
        }
        if let Some(asked) = self.option("domain") {
            let aud = document.get("aud");
            if !js::many(aud).iter().any(|one| *one == asked) {
                out.fail(
                    PROOF,
                    format!(
                        "its aud is {}; the domain was \"{asked}\".",
                        js::stringify(aud)
                    ),
                );
            }
        }
        if !out.verified() {
            return out;
        }
        // Compared above, and claims of the envelope rather than statements
        // of the presentation: the credentials context gives `nonce` no
        // meaning outside a proof.
        let mut statements = document.clone();
        if let Some(members) = statements.as_object_mut() {
            members.remove("nonce");
            members.remove("aud");
        }
        let inner = self.plain_presentation(&statements, true);
        out.then(inner)
    }

    fn plain_presentation(&self, vp: &Json, enveloped: bool) -> Verdict {
        let mut out = Verdict::default();
        let checked = self.model.check_presentation(vp, Some(now_ms()));
        out.malformed(&checked.problems);
        if !checked.ok() {
            return out;
        }
        if let Some(problem) = json_ld_problem(vp) {
            out.fail("PARSING_ERROR", problem);
            return out;
        }
        let (challenge, domain) =
            (self.option("challenge"), self.option("domain"));
        if enveloped {
            // The envelope is who presented it.
        } else if vp.get("proof").is_none() {
            if challenge.is_some() || domain.is_some() {
                out.fail(
                    PROOF,
                    "the presentation carries no proof, so the challenge or \
                     domain asked for cannot have been answered.",
                );
            } else {
                out.warn(
                    "the presentation carries no proof: its credentials were \
                     verified, and nothing about who presented them.",
                );
            }
        } else {
            out.checks.push("proof");
            let policy = sts_crypto::signature_policy::installed();
            let proofs =
                self.proofs(vp, "authentication", challenge, domain, &*policy);
            if !proofs.ok() {
                out.fail(PROOF, proof_failures(&proofs));
            }
        }
        let held = js::many(vp.get("verifiableCredential"));
        for (i, vc) in held.into_iter().enumerate() {
            let one = self.credential(vc);
            out.warnings.extend(one.warnings);
            out.errors.extend(one.errors.into_iter().map(|mut error| {
                error["message"] = json!(format!(
                    "verifiableCredential[{i}]: {}",
                    stated(&error["message"])
                ));
                error
            }));
        }
        out
    }
}

/// Whether a key of the issuer's made one of the proofs. Whether another's
/// key speaks for it is for the relying party.
fn by_whom(vc: &Json, results: &[ProofReport], out: &mut Verdict) {
    let issuer = issuer_id_of(vc);
    if results.iter().any(|one| one.controller == issuer) {
        return;
    }
    let by: Vec<&str> =
        results.iter().map(|one| one.controller.as_str()).collect();
    out.warn(format!(
        "no proof was made by a key the credential's issuer {issuer} \
         controls (they were made by {}); whether that is the issuer is for \
         the relying party to decide.",
        by.join(", ")
    ));
}
