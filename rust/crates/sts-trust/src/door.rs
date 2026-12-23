// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ONE DOOR every certificate this service relies on goes through
//! (`certificate_trust.ts`): a purpose, the certificate, and a verdict that
//! says what became of each check.
//!
//! While paranoid PKI mode holds for the purpose, every check of its row is
//! made and a check nobody made refuses. While it does not, the purpose's
//! `baseline` is made: what its caller checked before the door existed.
//!
//! [`Door::assess`] may wait for a revocation answer. [`Door::assess_now`],
//! [`Door::hold_peer`] and [`Door::pinned`] answer at once, from what is
//! held. A [`Fault`] is Node's exception: the caller refuses.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use serde_json::Value as Json;
use sts_cache::{clip_key, CacheRegistry, Descriptor, Row, Scope};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm::{self, DEFAULT_ID};
use sts_core::unit;
use sts_pki::fields::{
    certificate_facts, certificate_field_problem, certificate_name_matches,
    ExpectedNames, FieldOptions, FieldProblem,
};
use sts_pki::path::anchors::{anchor_problem, AnchorOptions, CertificateInput};
use sts_pki::path::build::{
    chain_rule_problem_under, path_signed, verify_issued_directly, PathVerdict,
};
use sts_pki::path::entry::Entry;
use sts_pki::path::rules::{rule_check, rule_code};
use sts_pki::status::Held as HeldCertificate;

use crate::checks::{
    readable, Ask, Checks, ExpectName, Held, Outcome, Reasons, Step,
    TrustVerdict,
};
use crate::material::{blocks_of, der_of_pem, Cert};
use crate::names::{normal_dn, subject_of};
use crate::paths::{Anchors, Paths};
use crate::ports::{ClientTruststore, Clock, Counts, SystemRoots};
use crate::purposes::{self, Purpose, Rule};
use crate::realm_chain::{Anchor, ChainVerdict, RealmChains, Registered};
use crate::revocation::{
    names_source, Counted, Options, Presented, Revocation, Status, Verdict,
};
use crate::rules::Rules;
use crate::signers::SignerTruststore;
use crate::truststores::Truststores;
use crate::Fault;

const MAX_PIN_VERDICTS: usize = 1024;
const PIN_VERDICT_MS: i64 = 300_000;
/// How far a peer's chain is followed.
const PEER_LINKS: usize = 16;

/// What is handed to the door.
#[derive(Debug, Clone, Default)]
pub struct Material {
    pub leaf: Option<Cert>,
    pub chain: Vec<Cert>,
    /// The chain a TLS connection verified, leaf first, in place of `leaf`.
    pub peer: Option<Vec<Vec<u8>>>,
    /// The TLS stack verified `peer` to the client truststore.
    pub verified: bool,
    /// The certificate itself is what was registered.
    pub pinned: bool,
    /// The chain registered beside it.
    pub registered: Option<Vec<Cert>>,
    pub key: Option<crate::realm_chain::SigningKey>,
    pub source: String,
}

impl Material {
    // Hot path: a constructor.
    pub fn of(leaf: impl Into<Cert>, chain: Vec<Cert>) -> Material {
        Material {
            leaf: Some(leaf.into()),
            chain,
            ..Material::default()
        }
    }

    // Hot path: a constructor.
    pub fn of_peer(chain: Vec<Vec<u8>>, verified: bool) -> Material {
        Material {
            peer: Some(chain),
            verified,
            ..Material::default()
        }
    }
}

/// `holdPeer()`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerHeld {
    pub ok: bool,
    pub in_force: bool,
    pub check: String,
    #[serde(serialize_with = "crate::checks::code_text")]
    pub code: Option<ErrorCode>,
    pub why: String,
}

impl PeerHeld {
    fn passed(in_force: bool) -> PeerHeld {
        PeerHeld {
            ok: true,
            in_force,
            check: String::new(),
            code: None,
            why: String::new(),
        }
    }

    fn refused(
        in_force: bool,
        check: &str,
        code: ErrorCode,
        why: impl Into<String>,
    ) -> PeerHeld {
        PeerHeld {
            ok: false,
            in_force,
            check: check.to_string(),
            code: Some(code),
            why: why.into(),
        }
    }
}

/// `assessPeer()`'s answer: the TLS rules alone while paranoid PKI mode is
/// not in force, the whole verdict while it is.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerVerdict {
    Rules(PeerHeld),
    Whole(Box<TrustVerdict>),
}

impl PeerVerdict {
    // Hot path: an accessor.
    pub fn ok(&self) -> bool {
        match self {
            PeerVerdict::Rules(held) => held.ok,
            PeerVerdict::Whole(verdict) => verdict.ok,
        }
    }

    // Hot path: an accessor.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            PeerVerdict::Rules(held) => held.code,
            PeerVerdict::Whole(verdict) => verdict.code,
        }
    }

    // Hot path: an accessor.
    pub fn why(&self) -> &str {
        match self {
            PeerVerdict::Rules(held) => &held.why,
            PeerVerdict::Whole(verdict) => &verdict.why,
        }
    }
}

/// `path()`'s and `direct()`'s answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathAnswer {
    pub ok: bool,
    /// The path rule that failed, or `paranoid` where another check did.
    pub check: String,
    pub reason: String,
    pub code: Option<ErrorCode>,
    /// Leaf first, the anchor last.
    pub chain: Vec<Vec<u8>>,
    pub anchor: String,
}

impl PathAnswer {
    fn of(verdict: PathVerdict) -> PathAnswer {
        PathAnswer {
            ok: verdict.ok,
            check: verdict.check,
            reason: verdict.reason,
            code: None,
            chain: verdict.chain,
            anchor: String::new(),
        }
    }
}

/// `registrationProblem()`'s refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: ErrorCode,
    pub why: String,
}

/// The certificates of a material, read.
#[derive(Debug, Clone)]
struct Certs {
    leaf: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

impl Certs {
    /// `certificatesOf()`: `None` where any of them is no certificate.
    fn of(material: &Material) -> Option<Certs> {
        let given: Option<Vec<Vec<u8>>> =
            material.chain.iter().map(Cert::der).collect();
        let (leaf, mut chain) = match material.peer.as_deref() {
            Some([leaf, above @ ..]) => (
                leaf.clone(),
                above.iter().take(PEER_LINKS).cloned().collect(),
            ),
            _ => (material.leaf.as_ref()?.der()?, Vec::new()),
        };
        chain.extend(given?);
        Some(Certs { leaf, chain })
    }

    /// The same where the leaf's own fields can be read too.
    fn legible(material: &Material) -> Option<Certs> {
        Certs::of(material).filter(|c| readable([c.leaf.as_slice()]))
    }
}

fn step_of(der: &[u8]) -> Step {
    let facts = certificate_facts(der).ok();
    Step {
        der: der.to_vec(),
        subject: facts
            .as_ref()
            .map(|f| f.subject.clone())
            .unwrap_or_default(),
        fingerprint256: facts.map(|f| f.fingerprint256).unwrap_or_default(),
    }
}

/// `isSelfSigned()`: one name, and its own key verifies it.
// Hot path: asked of every certificate, and no span.
pub(crate) fn is_self_signed(der: &[u8]) -> bool {
    let Some(cert) = HeldCertificate::from_der(der) else {
        return false;
    };
    cert.subject == cert.issuer
        && Entry::from_der(der).is_some_and(|e| path_signed(&e, &e))
}

/// `nameMatches()`: every name asked for, by the subjectAltName; the
/// distinguished name beside them where one is given.
fn name_matches(der: &[u8], expected: &ExpectName) -> bool {
    let asked = expected.names != ExpectedNames::default();
    if asked {
        match certificate_name_matches(der, &expected.names) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) => {
                tracing::debug!("a name could not be compared: {}", e);
                return false;
            }
        }
    }
    if expected.dn.is_empty() {
        return asked;
    }
    let subject = Entry::from_der(der).map(|entry| subject_of(&entry));
    match (normal_dn(&expected.dn), subject.map(|s| normal_dn(&s))) {
        (Some(wanted), Some(Some(held))) => wanted == held,
        _ => false,
    }
}

/// An anchor by name and key, which is what a cross-signed certificate and
/// the root it stands for have in common.
fn anchor_id(der: &[u8]) -> Option<String> {
    certificate_facts(der)
        .ok()
        .map(|f| format!("{}|{}", f.subject, f.spki_sha256))
}

type AnchorMap = HashMap<String, Vec<u8>>;

/// `cutAtAnchor()`: a chain ended at the first certificate that is an
/// anchor held, which is put in its place. A server may send a
/// cross-signed root above the one the client stopped at, and nothing above
/// an anchor is this path's.
fn cut_at_anchor(chain: &[Vec<u8>], anchors: &[&AnchorMap]) -> Vec<Vec<u8>> {
    for (at, der) in chain.iter().enumerate() {
        let Some(id) = anchor_id(der) else {
            continue;
        };
        if let Some(anchor) = anchors.iter().rev().find_map(|m| m.get(&id)) {
            let mut out = chain[..at].to_vec();
            out.push(anchor.clone());
            return out;
        }
    }
    chain.to_vec()
}

/// `readRevocation()`.
fn read_revocation(
    verdict: &mut TrustVerdict,
    answer: Verdict,
    reasons: &mut Reasons,
) {
    if answer.refused {
        verdict.set("revocation", Outcome::Failed);
        reasons.give(
            "revocation",
            Some(answer.code.unwrap_or(codes::STS_PKI_0118)),
            answer.why.clone(),
        );
    } else if answer.status == Status::Unchecked {
        verdict.set("revocation", Outcome::NotAsked);
        reasons.give(
            "revocation",
            None,
            "revocation was not consulted (pki.revocationCheck is off)",
        );
    } else if answer.unknown.iter().any(|u| u.kind == "not-consulted") {
        verdict.set("revocation", Outcome::NotAsked);
        reasons.give(
            "revocation",
            None,
            "this door cannot wait for a revocation fetch",
        );
    } else {
        verdict.set("revocation", Outcome::Passed);
    }
    verdict.revocation = Some(Box::new(answer));
}

/// `nothingToAsk()`: a revocation nobody asked is no silence where no
/// certificate of the chain says where to ask.
fn nothing_to_ask(verdict: &mut TrustVerdict, chain: &[Vec<u8>]) {
    if verdict.check("revocation") == Outcome::NotAsked
        && !chain.iter().any(|der| names_source(der))
    {
        verdict.set("revocation", Outcome::Passed);
    }
}

/// The path a verdict stands on, or the rule that refused it.
struct Built {
    ok: bool,
    anchor: String,
    check: String,
    reason: String,
    chain: Vec<Vec<u8>>,
}

impl Built {
    fn refused(check: &str, reason: &str) -> Built {
        Built {
            ok: false,
            anchor: String::new(),
            check: check.to_string(),
            reason: reason.to_string(),
            chain: Vec::new(),
        }
    }
}

/// What was last learned about a pinned certificate.
#[derive(Clone)]
struct PinVerdict {
    until_ms: i64,
    /// `None` while the first answer is on its way.
    verdict: Option<Arc<Verdict>>,
}

/// What the door stands on.
pub struct Parts {
    pub rules: Arc<Rules>,
    pub truststores: Arc<Truststores>,
    pub checks: Arc<Checks>,
    pub paths: Arc<Paths>,
    pub revocation: Arc<Revocation>,
    pub chains: Arc<RealmChains>,
    pub client: Arc<dyn ClientTruststore>,
    pub system: Arc<dyn SystemRoots>,
    pub clock: Arc<dyn Clock>,
}

/// The door.
pub struct Door {
    pub(crate) rules: Arc<Rules>,
    pub(crate) truststores: Arc<Truststores>,
    checks: Arc<Checks>,
    paths: Arc<Paths>,
    revocation: Arc<Revocation>,
    chains: Arc<RealmChains>,
    client: Arc<dyn ClientTruststore>,
    system: Arc<dyn SystemRoots>,
    pub(crate) clock: Arc<dyn Clock>,
    bundled: OnceLock<AnchorMap>,
    pins: Counted<PinVerdict>,
}

const BEING_ESTABLISHED: &str =
    "its revocation is being established: ask again in a moment";

impl Door {
    // Hot path: a constructor.
    pub fn new(parts: Parts) -> Door {
        Door {
            rules: parts.rules,
            truststores: parts.truststores,
            checks: parts.checks,
            paths: parts.paths,
            revocation: parts.revocation,
            chains: parts.chains,
            client: parts.client,
            system: parts.system,
            clock: parts.clock,
            bundled: OnceLock::new(),
            pins: Counted::new("pki.pinned-verdicts"),
        }
    }

    /// The revocation engine behind the door.
    // Hot path: an accessor.
    pub fn revocation(&self) -> &Arc<Revocation> {
        &self.revocation
    }

    /// Which purposes are in force, and their switches.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    // Hot path: asked of every certificate, and no span.
    pub fn signer_store(&self) -> &Arc<SignerTruststore> {
        self.truststores.signers()
    }

    // Hot path: asked of every certificate, and no span.
    pub(crate) fn store(&self) -> &Arc<dyn crate::ports::DoorStore> {
        &self.checks.store
    }

    /// `purpose(id)`: Node throws for one the table does not have.
    fn purpose(id: &str) -> Result<&'static Purpose, Fault> {
        purposes::get(id).ok_or_else(|| {
            Fault::new(format!("certificate_trust: no such purpose \"{}\"", id))
        })
    }

    /// `refusedNoRealm()`.
    fn no_realm(&self, purpose: &Purpose) -> TrustVerdict {
        let mut verdict = TrustVerdict::blank(&purpose.id, true);
        verdict.set("path", Outcome::Failed);
        let reasons = Reasons::of(
            "path",
            codes::STS_PKI_0271,
            "the realm this was asked about does not exist",
        );
        self.checks.compose(purpose, verdict, &reasons, "", true)
    }

    fn unreadable(
        &self,
        purpose: &Purpose,
        mut verdict: TrustVerdict,
        why: &str,
        realm: &str,
        quiet: bool,
    ) -> TrustVerdict {
        verdict.set("path", Outcome::Failed);
        let reasons = Reasons::of("path", codes::STS_PKI_0238, why);
        self.checks
            .compose(purpose, verdict, &reasons, realm, quiet)
    }

    /// The rules of a verified TLS chain (`peerChainProblem()`).
    fn peer_problem(
        &self,
        chain: &[Vec<u8>],
    ) -> Option<sts_pki::path::rules::Problem> {
        chain_rule_problem_under(chain, &self.rules.accepted_algorithms())
    }

    // -----------------------------------------------------------------
    // The verdict that may wait.
    // -----------------------------------------------------------------

    /// `assess()`: a certificate held to a purpose.
    #[tracing::instrument(level = "debug", skip(self, material, ask))]
    pub async fn assess(
        &self,
        id: &str,
        material: &Material,
        ask: &Ask,
    ) -> Result<TrustVerdict, Fault> {
        let purpose = Door::purpose(id)?;
        let realm = self.rules.realm_id(ask.realm.as_deref());
        match self
            .rules
            .within_async(
                &realm,
                Box::pin(self.assess_in(purpose, material, ask, &realm)),
            )
            .await
        {
            Ok(verdict) => verdict,
            Err(_) => Ok(self.no_realm(purpose)),
        }
    }

    async fn assess_in(
        &self,
        purpose: &Purpose,
        material: &Material,
        ask: &Ask,
        realm: &str,
    ) -> Result<TrustVerdict, Fault> {
        let quiet = ask.force;
        let in_force = quiet || self.rules.applies(&purpose.id, Some(realm));
        let blank = TrustVerdict::blank(&purpose.id, in_force);
        let Some(certs) = Certs::of(material) else {
            return Ok(self.unreadable(
                purpose,
                blank,
                "what was handed to the door is not an X.509 certificate",
                realm,
                quiet,
            ));
        };
        if !in_force {
            return self.baseline(purpose, &certs, material, ask, realm, quiet);
        }
        let all = std::iter::once(&certs.leaf).chain(&certs.chain);
        if !readable(all.map(Vec::as_slice)) {
            return Ok(self.unreadable(
                purpose,
                blank,
                "what was handed to the door cannot be read as X.509",
                realm,
                quiet,
            ));
        }
        if purpose.id == "anchor-admission" {
            return Ok(self.admission(purpose, blank, &certs, ask, realm));
        }
        self.whole(purpose, blank, &certs, material, ask, realm)
            .await
    }

    /// The caller's anchors with the truststores' assigned to the purpose.
    fn callers_anchors(
        &self,
        purpose: &Purpose,
        ask: &Ask,
        realm: &str,
        assigned: bool,
    ) -> Result<Anchors, Fault> {
        let mut out = Anchors {
            anchors: ask.anchors.iter().filter_map(Cert::der).collect(),
            ..Anchors::default()
        };
        if assigned {
            let held =
                self.paths.assigned(&purpose.id, &in_realm(ask, realm))?;
            out.anchors.extend(held.anchors);
            out.intermediates = held.intermediates;
            out.names = held.names;
        }
        Ok(out)
    }

    /// `baseline()`: the check a caller made before paranoid PKI mode.
    fn baseline(
        &self,
        purpose: &Purpose,
        certs: &Certs,
        material: &Material,
        ask: &Ask,
        realm: &str,
        quiet: bool,
    ) -> Result<TrustVerdict, Fault> {
        let mut verdict = TrustVerdict::blank(&purpose.id, false);
        let mut reasons = Reasons::default();
        // What Node hands the path builder here: the moment, and no more.
        let bare = Ask {
            now_ms: ask.now_ms,
            skew_ms: ask.skew_ms,
            ..Ask::default()
        };
        let mut settle =
            |anchor: &str, outcome: Result<(), (ErrorCode, String)>| {
                match outcome {
                    Ok(()) => {
                        verdict.set("path", Outcome::Passed);
                        if !anchor.is_empty() {
                            verdict.anchor = anchor.to_string();
                        }
                    }
                    Err((code, why)) => {
                        verdict.set("path", Outcome::Failed);
                        reasons.give("path", Some(code), why);
                    }
                }
            };
        let refused = |code: Option<ErrorCode>, why: String| {
            Err((code.unwrap_or_else(|| purpose.code()), why))
        };
        let as_certs = |ders: &[Vec<u8>]| -> Vec<Cert> {
            ders.iter().cloned().map(Cert::Der).collect()
        };
        match purpose.baseline.as_str() {
            "peer-chain" => {
                if let Some(peer) = &material.peer {
                    settle(
                        "",
                        match self.peer_problem(peer) {
                            Some(p) => refused(
                                Some(
                                    rule_code(p.check)
                                        .unwrap_or(codes::STS_PKI_0198),
                                ),
                                p.why,
                            ),
                            None => Ok(()),
                        },
                    );
                }
            }
            "signer-chain" => {
                let answer = self.chains.verify_signer_chain(
                    Some(realm),
                    &Registered {
                        certificate: Some(Cert::Der(certs.leaf.clone())),
                        chain: as_certs(&certs.chain),
                        key: material.key.clone(),
                        source: material.source.clone(),
                    },
                );
                let anchor = answer.anchor.map_or("", Anchor::as_str);
                settle(
                    anchor,
                    if answer.ok {
                        Ok(())
                    } else {
                        refused(answer.code, answer.why)
                    },
                );
            }
            "caller-path" => {
                let to = self.callers_anchors(purpose, ask, realm, true)?;
                let built =
                    self.paths.build(&certs.leaf, &certs.chain, &to, &bare);
                settle(
                    "caller",
                    if built.ok {
                        Ok(())
                    } else {
                        refused(None, built.reason)
                    },
                );
            }
            "direct" => {
                let to = self.callers_anchors(purpose, ask, realm, true)?;
                let (built, _) = verify_issued_directly(
                    &certs.leaf,
                    &to.anchors,
                    &self.paths.options(&bare),
                );
                settle(
                    "caller",
                    if built.ok {
                        Ok(())
                    } else {
                        refused(None, built.reason)
                    },
                );
            }
            "realm-leaf" => {
                let answer = self.chains.verify_leaf(
                    Some(realm),
                    &Cert::Der(certs.leaf.clone()),
                    &as_certs(&certs.chain),
                    true,
                );
                let ok = answer.ok;
                settle(
                    "realm",
                    if ok {
                        Ok(())
                    } else {
                        refused(answer.code, answer.why)
                    },
                );
                if ok {
                    verdict.revocation = answer.revocation;
                }
            }
            _ => {}
        }
        Ok(self
            .checks
            .compose(purpose, verdict, &reasons, realm, quiet))
    }

    /// `assessAdmission()`: whether a certificate may be an anchor.
    fn admission(
        &self,
        purpose: &Purpose,
        mut verdict: TrustVerdict,
        certs: &Certs,
        ask: &Ask,
        realm: &str,
    ) -> TrustVerdict {
        let held: Vec<Vec<u8>> =
            ask.held_anchors.iter().filter_map(Cert::der).collect();
        let problem = anchor_problem(
            CertificateInput::Der(&certs.leaf),
            &AnchorOptions {
                role: ask.role.as_deref(),
                held_anchors: held
                    .iter()
                    .map(|der| CertificateInput::Der(der))
                    .collect(),
                now_ms: Some(ask.now_ms.unwrap_or_else(|| self.clock.now_ms())),
                ..AnchorOptions::default()
            },
        );
        for check in purposes::check_order() {
            verdict.set(check, Outcome::Passed);
        }
        verdict.set("revocation", Outcome::ExemptBySpec);
        verdict.set("name-match", Outcome::NotAsked);
        let mut reasons = Reasons::default();
        if let Some(problem) = problem {
            verdict.set("path", Outcome::Failed);
            reasons.give("path", Some(problem.code), problem.why);
        }
        verdict.anchor = "caller".to_string();
        self.checks
            .compose(purpose, verdict, &reasons, realm, ask.force)
    }

    /// `assessInForce()`: every check of the row.
    async fn whole(
        &self,
        purpose: &Purpose,
        mut verdict: TrustVerdict,
        certs: &Certs,
        material: &Material,
        ask: &Ask,
        realm: &str,
    ) -> Result<TrustVerdict, Fault> {
        let rule = purpose.rule(&ask.variant);
        let mut reasons = Reasons::default();
        let self_signed = is_self_signed(&certs.leaf);
        let pinned = self_signed
            && rule.self_signed == "allow-by-spec"
            && (material.pinned
                || material.registered.is_some()
                || purpose.anchors.len() == 1);
        let found = self.checks.field_checks(
            &mut verdict,
            &certs.leaf,
            &rule,
            ask,
            pinned,
        );
        give_all(&mut reasons, found);
        let mut chain = vec![certs.leaf.clone()];
        if pinned {
            verdict.anchor = "pinned".to_string();
            for check in ["path", "self-signed-allowed", "name-constraints"] {
                verdict.set(check, Outcome::ExemptBySpec);
            }
        } else if self_signed
            && ((!rule.leaf.may_be_ca && rule.self_signed == "refuse")
                || rule.self_signed == "allow-by-spec")
        {
            verdict.set("self-signed-allowed", Outcome::Failed);
            verdict.set("path", Outcome::Failed);
            let why = if rule.self_signed == "refuse" {
                format!(
                    "a self-signed certificate is not accepted for {}",
                    purpose.id
                )
            } else {
                format!(
                    "a self-signed certificate is accepted for {} only when it is the one registered",
                    purpose.id
                )
            };
            reasons.give("self-signed-allowed", Some(purpose.code()), why);
        } else {
            verdict.set("self-signed-allowed", Outcome::Passed);
            let built =
                self.build(purpose, &rule, certs, material, ask, realm)?;
            if built.ok {
                verdict.anchor = built.anchor;
                verdict.set("path", Outcome::Passed);
                verdict.set("name-constraints", Outcome::Passed);
                verdict.built_chain.clone_from(&built.chain);
                chain = built.chain;
            } else {
                let named = rule_check(&built.check).unwrap_or("path");
                let code =
                    rule_code(&built.check).unwrap_or_else(|| purpose.code());
                verdict.set("path", Outcome::Failed);
                verdict.set(named, Outcome::Failed);
                reasons.give(named, Some(code), built.reason.clone());
                reasons.give("path", Some(code), built.reason);
                verdict.set(
                    "name-constraints",
                    if named == "name-constraints" {
                        Outcome::Failed
                    } else {
                        Outcome::NotAsked
                    },
                );
                verdict.path_check = built.check;
            }
        }
        verdict.path = chain.iter().map(|der| step_of(der)).collect();
        if let Some(expected) = &ask.expect_name {
            let matched = name_matches(&certs.leaf, expected);
            verdict.set(
                "name-match",
                if matched {
                    Outcome::Passed
                } else {
                    Outcome::Failed
                },
            );
            if !matched {
                reasons.give(
                    "name-match",
                    None,
                    "the certificate does not carry the name expected",
                );
            }
        }
        self.revocation_check(
            &mut verdict,
            &rule,
            &chain,
            certs,
            &mut reasons,
            ask,
        )
        .await?;
        Ok(self
            .checks
            .compose(purpose, verdict, &reasons, realm, ask.force))
    }

    /// `buildPath()`: the purpose's anchor sources, in order. The failure
    /// told is the most telling one: a path that was built and refused
    /// before one that was never found.
    fn build(
        &self,
        purpose: &Purpose,
        rule: &Rule,
        certs: &Certs,
        material: &Material,
        ask: &Ask,
        realm: &str,
    ) -> Result<Built, Fault> {
        let asked = in_realm(ask, realm);
        let sources = ask.anchor_sources.as_ref().unwrap_or(&purpose.anchors);
        let mut failure: Option<Built> = None;
        for source in sources {
            let path = |to: &Anchors, offered: &[Vec<u8>]| {
                let v = self.paths.build(&certs.leaf, offered, to, &asked);
                Built {
                    ok: v.ok,
                    anchor: String::new(),
                    check: v.check,
                    reason: v.reason,
                    chain: v.chain,
                }
            };
            let presented = || {
                let mut chain = vec![certs.leaf.clone()];
                chain.extend(certs.chain.iter().cloned());
                Built {
                    ok: true,
                    anchor: String::new(),
                    check: String::new(),
                    reason: String::new(),
                    chain,
                }
            };
            let result = match source.as_str() {
                "realm" if rule.leaf.may_be_ca => {
                    Some(path(&self.paths.realm(Some(realm)), &certs.chain))
                }
                "realm" => {
                    let above: Vec<Cert> =
                        certs.chain.iter().cloned().map(Cert::Der).collect();
                    let leafy = self.chains.verify_leaf(
                        Some(realm),
                        &Cert::Der(certs.leaf.clone()),
                        &above,
                        false,
                    );
                    Some(if leafy.ok {
                        presented()
                    } else {
                        Built::refused("no-path", &leafy.why)
                    })
                }
                "registered-root" => {
                    let registered: Vec<Vec<u8>> = material
                        .registered
                        .iter()
                        .flatten()
                        .filter_map(Cert::der)
                        .collect();
                    let roots: Vec<Vec<u8>> = registered
                        .iter()
                        .filter(|der| {
                            HeldCertificate::from_der(der)
                                .is_some_and(|c| c.subject == c.issuer)
                        })
                        .cloned()
                        .collect();
                    (!roots.is_empty()).then(|| {
                        let mut offered = registered;
                        offered.extend(certs.chain.iter().cloned());
                        path(
                            &Anchors {
                                anchors: roots,
                                ..Anchors::default()
                            },
                            &offered,
                        )
                    })
                }
                "signer-truststore" => Some(path(
                    &self.paths.signers(&purpose.id, &asked)?,
                    &certs.chain,
                )),
                "client-truststore" => {
                    material.peer.as_ref().filter(|_| material.verified).map(
                        |peer| match self.peer_problem(peer) {
                            Some(p) => Built::refused(p.check, &p.why),
                            None => presented(),
                        },
                    )
                }
                "caller" => {
                    // The signer truststore's own turn brings what is
                    // assigned.
                    let assigned =
                        !sources.iter().any(|s| s == "signer-truststore");
                    let to =
                        self.callers_anchors(purpose, ask, realm, assigned)?;
                    (!to.anchors.is_empty()).then(|| path(&to, &certs.chain))
                }
                _ => None,
            };
            match result {
                Some(built) if built.ok => {
                    return Ok(Built {
                        anchor: source.clone(),
                        ..built
                    });
                }
                Some(refused)
                    if failure.is_none()
                        || (refused.check != "no-anchor"
                            && refused.check != "no-path") =>
                {
                    failure = Some(refused);
                }
                _ => {}
            }
        }
        Ok(failure.unwrap_or_else(|| {
            Built::refused(
                "no-anchor",
                "no anchor this use case may reach was configured",
            )
        }))
    }

    /// `revocationCheck()`: asked only of a path that held.
    async fn revocation_check(
        &self,
        verdict: &mut TrustVerdict,
        rule: &Rule,
        chain: &[Vec<u8>],
        certs: &Certs,
        reasons: &mut Reasons,
        ask: &Ask,
    ) -> Result<(), Fault> {
        if rule.revocation == "exempt-by-spec" {
            verdict.set("revocation", Outcome::ExemptBySpec);
            return Ok(());
        }
        if !matches!(
            verdict.check("path"),
            Outcome::Passed | Outcome::ExemptBySpec
        ) {
            return Ok(());
        }
        if ask.site_asks_revocation {
            if self.rules.settings.text_named("pki.revocationCheck") == "off" {
                reasons.give(
                    "revocation",
                    None,
                    "revocation was not consulted (pki.revocationCheck is off)",
                );
            } else {
                verdict.set("revocation", Outcome::Passed);
            }
            return Ok(());
        }
        let above = chain.get(1..).unwrap_or_default();
        let answer = self
            .revocation
            .verdict_for(
                &Presented {
                    leaf: certs.leaf.clone(),
                    chain: above.to_vec(),
                    verified: true,
                },
                &Options::default(),
            )
            .await?;
        read_revocation(verdict, answer, reasons);
        let mut asked = vec![certs.leaf.clone()];
        asked.extend(above.iter().cloned());
        nothing_to_ask(verdict, &asked);
        Ok(())
    }

    // -----------------------------------------------------------------
    // The verdicts that do not wait.
    // -----------------------------------------------------------------

    /// `assessSync()`: issued directly by one of the caller's anchors, and
    /// revocation from what is held.
    #[tracing::instrument(level = "debug", skip(self, material, ask))]
    pub fn assess_now(
        &self,
        id: &str,
        material: &Material,
        ask: &Ask,
    ) -> Result<TrustVerdict, Fault> {
        let purpose = Door::purpose(id)?;
        let realm = self.rules.realm_id(ask.realm.as_deref());
        Ok(self
            .rules
            .within(Some(&realm), || {
                self.assess_now_in(purpose, material, ask, &realm)
            })
            .unwrap_or_else(|_| self.no_realm(purpose)))
    }

    fn assess_now_in(
        &self,
        purpose: &Purpose,
        material: &Material,
        ask: &Ask,
        realm: &str,
    ) -> TrustVerdict {
        let in_force = self.rules.applies(&purpose.id, Some(realm));
        let mut verdict = TrustVerdict::blank(&purpose.id, in_force);
        let certs = Certs::of(material)
            .filter(|c| !in_force || readable([c.leaf.as_slice()]));
        let Some(certs) = certs else {
            return self.unreadable(
                purpose,
                verdict,
                "what was handed to the door is not an X.509 certificate",
                realm,
                false,
            );
        };
        let rule = purpose.rule(&ask.variant);
        let pinned = rule.self_signed == "allow-by-spec" && material.pinned;
        let mut reasons = Reasons::default();
        if !in_force && purpose.baseline == "none" {
            return self
                .checks
                .compose(purpose, verdict, &reasons, realm, false);
        }
        let mut above: Option<Vec<Vec<u8>>> = pinned.then(Vec::new);
        if pinned {
            verdict.set("path", Outcome::ExemptBySpec);
            verdict.set("name-constraints", Outcome::ExemptBySpec);
            verdict.anchor = "pinned".to_string();
        } else {
            let direct = self.issued_directly(
                &certs.leaf,
                &ask.anchors.iter().filter_map(Cert::der).collect::<Vec<_>>(),
                ask,
            );
            if direct.ok {
                verdict.set("path", Outcome::Passed);
                verdict.set("name-constraints", Outcome::Passed);
                verdict.anchor = "caller".to_string();
                above = Some(direct.chain.into_iter().skip(1).collect());
            } else {
                verdict.set("path", Outcome::Failed);
                reasons.give("path", Some(purpose.code()), direct.reason);
            }
        }
        if in_force {
            verdict.set("self-signed-allowed", Outcome::Passed);
            let found = self.checks.field_checks(
                &mut verdict,
                &certs.leaf,
                &rule,
                ask,
                pinned,
            );
            give_all(&mut reasons, found);
            if rule.revocation == "exempt-by-spec" {
                verdict.set("revocation", Outcome::ExemptBySpec);
            } else if let Some(chain) = above {
                let mut asked = vec![certs.leaf.clone()];
                asked.extend(chain.iter().cloned());
                let answer = self.revocation.local_verdict_for(&Presented {
                    leaf: certs.leaf,
                    chain,
                    verified: true,
                });
                read_revocation(&mut verdict, answer, &mut reasons);
                nothing_to_ask(&mut verdict, &asked);
            }
        }
        self.checks
            .compose(purpose, verdict, &reasons, realm, false)
    }

    /// `verifyIssuedDirectly()` with what a caller of the door may say.
    fn issued_directly(
        &self,
        leaf: &[u8],
        authorities: &[Vec<u8>],
        ask: &Ask,
    ) -> PathVerdict {
        let bare = Ask {
            now_ms: ask.now_ms,
            skew_ms: ask.skew_ms,
            allow_critical: ask.allow_critical.clone(),
            ..Ask::default()
        };
        verify_issued_directly(leaf, authorities, &self.paths.options(&bare)).0
    }

    /// `holdPeer()`: a chain the TLS stack verified, held to its purpose
    /// before the connection carries a byte. Nothing is fetched.
    #[tracing::instrument(level = "debug", skip(self, peer, ask))]
    pub fn hold_peer(
        &self,
        id: &str,
        peer: &[Vec<u8>],
        ask: &Ask,
    ) -> Result<PeerHeld, Fault> {
        let purpose = Door::purpose(id)?;
        let in_force = self.rules.applies(id, ask.realm.as_deref());
        if let Some(rule) = self.peer_problem(peer) {
            return Ok(PeerHeld::refused(
                in_force,
                rule.check,
                codes::STS_PKI_0198,
                rule.why,
            ));
        }
        if !in_force {
            return Ok(PeerHeld::passed(false));
        }
        let not_x509 = || {
            PeerHeld::refused(
                true,
                "path",
                codes::STS_PKI_0238,
                "what was presented is not an X.509 certificate",
            )
        };
        let read = Certs::legible(&Material::of_peer(peer.to_vec(), true));
        let Some(certs) = read else {
            return Ok(not_x509());
        };
        let named = self.accepted_by_name(id, &certs.leaf, ask)?;
        let options = FieldOptions {
            now_ms: Some(ask.now_ms.unwrap_or_else(|| self.clock.now_ms())),
            may_be_ca: named,
            ..purpose.leaf.options()
        };
        match certificate_field_problem(&certs.leaf, &options) {
            Ok(None) => {}
            Ok(Some(field)) => {
                return Ok(PeerHeld::refused(
                    true,
                    field.check,
                    field.code,
                    field.why,
                ))
            }
            Err(e) => {
                tracing::debug!("a peer certificate cannot be read: {}", e);
                return Ok(not_x509());
            }
        }
        let Ok(facts) = certificate_facts(&certs.leaf) else {
            return Ok(not_x509());
        };
        if facts.self_issued && !facts.ca && !named {
            return Ok(PeerHeld::refused(
                true,
                "self-signed-allowed",
                purpose.code(),
                format!(
                    "\"{}\" is a self-signed leaf, which is not accepted for {}",
                    facts.subject, id
                ),
            ));
        }
        if ask.register {
            let answer = self.revocation.local_verdict_for(&Presented {
                leaf: certs.leaf,
                chain: certs.chain,
                verified: true,
            });
            if answer.refused {
                return Ok(PeerHeld::refused(
                    true,
                    "revocation",
                    answer.code.unwrap_or(codes::STS_PKI_0118),
                    answer.why,
                ));
            }
        }
        Ok(PeerHeld::passed(true))
    }

    /// The roots the runtime ships, by name and key; read once.
    fn bundled(&self) -> &AnchorMap {
        self.bundled.get_or_init(|| {
            self.system
                .bundled()
                .iter()
                .filter_map(|pem| der_of_pem(pem))
                .filter_map(|der| anchor_id(&der).map(|id| (id, der)))
                .collect()
        })
    }

    /// `endingAtAnchor()`, for the servers this service dials.
    fn ending_at_anchor(
        &self,
        chain: &[Vec<u8>],
        realm: &str,
    ) -> Result<Vec<Vec<u8>>, Fault> {
        let held: AnchorMap = self
            .signer_store()
            .anchors_for(Some(realm), "tls-server-outbound")?
            .anchors
            .into_iter()
            .filter_map(|der| anchor_id(&der).map(|id| (id, der)))
            .collect();
        Ok(cut_at_anchor(chain, &[self.bundled(), &held]))
    }

    /// `endingAtClientAnchor()`: a client's chain, ended at the truststore's
    /// anchor it verified to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ending_at_client_anchor(&self, chain: &[Vec<u8>]) -> Vec<Vec<u8>> {
        if !self.rules.applies("tls-client", Some(DEFAULT_ID)) {
            return chain.to_vec();
        }
        let held: AnchorMap = self
            .client
            .anchor_pems()
            .iter()
            .filter_map(|pem| der_of_pem(pem))
            .filter_map(|der| anchor_id(&der).map(|id| (id, der)))
            .collect();
        cut_at_anchor(chain, &[&held])
    }

    /// `fromSocket()`: what a TLS client presented, ready to be asked about.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn presented(
        &self,
        seen: &crate::revocation::presented::Handshake,
    ) -> Option<Presented> {
        let mut out = self.revocation.from_handshake(seen)?;
        if out.verified {
            out.chain = self.ending_at_client_anchor(&out.chain);
        }
        Some(out)
    }

    /// `acceptedByName()`: a server certificate trusted by itself — accepted
    /// in the signer truststore, or the very one the client was configured
    /// with and no anchor anywhere else.
    fn accepted_by_name(
        &self,
        id: &str,
        leaf: &[u8],
        ask: &Ask,
    ) -> Result<bool, Fault> {
        if id != "tls-server-outbound" {
            return Ok(false);
        }
        let realm = self.rules.realm_id(ask.realm.as_deref());
        if self.signer_store().accepted(Some(&realm), leaf)? {
            return Ok(true);
        }
        let configured = blocks_of(&ask.pinned_to.join("\n"))
            .iter()
            .any(|pem| der_of_pem(pem).is_some_and(|der| der == leaf));
        if !configured {
            return Ok(false);
        }
        let bundled = anchor_id(leaf)
            .is_some_and(|anchor| self.bundled().contains_key(&anchor));
        let elsewhere = bundled
            || self
                .signer_store()
                .pems_for(Some(&realm), id)?
                .iter()
                .any(|pem| der_of_pem(pem).is_some_and(|der| der == leaf));
        Ok(!elsewhere)
    }

    /// `assessPeer()`: a server this service dialled, its revocation
    /// included; the caller holds the connection until it answers.
    #[tracing::instrument(level = "debug", skip(self, peer, ask))]
    pub async fn assess_peer(
        &self,
        id: &str,
        peer: &[Vec<u8>],
        ask: &Ask,
    ) -> Result<PeerVerdict, Fault> {
        let purpose = Door::purpose(id)?;
        let realm = self.rules.realm_id(ask.realm.as_deref());
        match self
            .rules
            .within_async(
                &realm,
                Box::pin(self.peer_in(purpose, peer, ask, &realm)),
            )
            .await
        {
            Ok(answer) => answer,
            Err(_) => Ok(PeerVerdict::Whole(Box::new(self.no_realm(purpose)))),
        }
    }

    async fn peer_in(
        &self,
        purpose: &Purpose,
        peer: &[Vec<u8>],
        ask: &Ask,
        realm: &str,
    ) -> Result<PeerVerdict, Fault> {
        let held = self.hold_peer(
            &purpose.id,
            peer,
            &Ask {
                realm: Some(realm.to_string()),
                now_ms: ask.now_ms,
                pinned_to: ask.pinned_to.clone(),
                ..Ask::default()
            },
        )?;
        if !held.in_force {
            return Ok(PeerVerdict::Rules(held));
        }
        let mut verdict = TrustVerdict::blank(&purpose.id, true);
        let mut reasons = Reasons::default();
        for check in purposes::check_order() {
            verdict.set(check, Outcome::Passed);
        }
        verdict.set("name-match", Outcome::NotAsked);
        verdict.set("revocation", Outcome::NotAsked);
        let certs = Certs::of(&Material::of_peer(peer.to_vec(), true));
        match certs.filter(|_| held.ok) {
            None => {
                let named = rule_check(&held.check).unwrap_or(&held.check);
                let known = purposes::check_order().iter().any(|c| c == named);
                let check = if known { named } else { "path" };
                verdict.set(check, Outcome::Failed);
                reasons.give(check, held.code, held.why.clone());
            }
            Some(certs) => {
                let rule = purpose.rule(&ask.variant);
                let answer = self
                    .revocation
                    .verdict_for(
                        &Presented {
                            leaf: certs.leaf.clone(),
                            chain: self
                                .ending_at_anchor(&certs.chain, realm)?,
                            verified: true,
                        },
                        &Options {
                            stapled: ask.staple.clone(),
                            ..Options::default()
                        },
                    )
                    .await?;
                if rule.soft_revocation
                    && answer.refused
                    && answer.status != Status::Revoked
                {
                    verdict.set("revocation", Outcome::Passed);
                    verdict.revocation = Some(Box::new(answer));
                } else {
                    read_revocation(&mut verdict, answer, &mut reasons);
                    let mut asked = vec![certs.leaf];
                    asked.extend(certs.chain);
                    nothing_to_ask(&mut verdict, &asked);
                }
            }
        }
        Ok(PeerVerdict::Whole(Box::new(
            self.checks
                .compose(purpose, verdict, &reasons, realm, false),
        )))
    }

    // -----------------------------------------------------------------
    // The doors of one kind of caller.
    // -----------------------------------------------------------------

    /// `signerChain()`: the chain behind a registered key, with the signer
    /// truststore beside it and the leaf's fields after it.
    #[tracing::instrument(level = "debug", skip(self, material, ask))]
    pub fn signer_chain(
        &self,
        id: &str,
        material: &Registered,
        ask: &Ask,
    ) -> Result<ChainVerdict, Fault> {
        let purpose = Door::purpose(id)?;
        let realm = ask.realm.as_deref();
        let answer = self.chains.verify_signer_chain(realm, material);
        if !self.rules.applies(id, realm) {
            return Ok(answer);
        }
        let refuse = |code: ErrorCode, why: String, path: Vec<String>| {
            let mut verdict = TrustVerdict::blank(id, true);
            verdict.set("path", Outcome::Failed);
            let reasons = Reasons::of("path", code, &why);
            self.checks.compose(
                purpose,
                verdict,
                &reasons,
                &self.rules.realm_id(realm),
                false,
            );
            let mut out = ChainVerdict::refused(code, why);
            out.path = path;
            out
        };
        let read = Certs::legible(&Material {
            leaf: material.certificate.clone(),
            chain: material.chain.clone(),
            ..Material::default()
        });
        let Some(certs) = read else {
            return Ok(if answer.ok {
                refuse(
                    codes::STS_PKI_0238,
                    "its certificate is not X.509".to_string(),
                    answer.path,
                )
            } else {
                answer
            });
        };
        let pinned = answer.anchor == Some(Anchor::Pinned);
        let mut result = answer.clone();
        if !answer.ok {
            let asked = Ask {
                realm: ask.realm.clone(),
                ..Ask::default()
            };
            let to = self.paths.signers(id, &asked)?;
            let built =
                self.paths.build(&certs.leaf, &certs.chain, &to, &asked);
            if !built.ok {
                return Ok(answer);
            }
            result = ChainVerdict {
                ok: true,
                code: None,
                why: String::new(),
                anchor: Some(Anchor::SignerTruststore),
                links: answer.links,
                path: answer.path.clone(),
                chain: built.chain,
                revocation: None,
            };
        } else if pinned && purpose.self_signed == "refuse" {
            return Ok(refuse(
                purpose.code(),
                format!(
                    "a self-signed certificate is not accepted for {}: register the authority that issued it, or add it to the signer truststore",
                    id
                ),
                answer.path,
            ));
        }
        let options = FieldOptions {
            now_ms: Some(self.clock.now_ms()),
            may_be_ca: pinned,
            ..purpose.leaf.options()
        };
        Ok(match field_refusal(&certs.leaf, &options) {
            Some(field) => refuse(field.code, field.why, answer.path),
            None => result,
        })
    }

    /// `anchorsAvailable()`: whether anything is configured that a path
    /// could end at, which is another refusal than a path that does not.
    #[tracing::instrument(level = "debug", skip(self, anchors, ask))]
    pub fn anchors_available(
        &self,
        id: &str,
        anchors: &[Cert],
        ask: &Ask,
    ) -> Result<bool, Fault> {
        Ok(!anchors.is_empty()
            || !self.paths.assigned(id, ask)?.anchors.is_empty())
    }

    /// `path()`: a path to the caller's anchors and the truststores'
    /// assigned to the purpose.
    #[tracing::instrument(
        level = "debug",
        skip(self, leaf, intermediates, anchors, ask)
    )]
    pub async fn path(
        &self,
        id: &str,
        leaf: &Cert,
        intermediates: &[Cert],
        anchors: &[Cert],
        ask: &Ask,
    ) -> Result<PathAnswer, Fault> {
        if !self.rules.applies(id, ask.realm.as_deref()) {
            let purpose = Door::purpose(id)?;
            let realm = self.rules.realm_id(ask.realm.as_deref());
            let asked = Ask {
                anchors: anchors.to_vec(),
                ..ask.clone()
            };
            let to = self.callers_anchors(purpose, &asked, &realm, true)?;
            let offered: Vec<Vec<u8>> =
                intermediates.iter().filter_map(Cert::der).collect();
            let bare = Ask {
                now_ms: ask.now_ms,
                skew_ms: ask.skew_ms,
                allow_critical: ask.allow_critical.clone(),
                ..Ask::default()
            };
            return Ok(PathAnswer::of(self.paths.build(
                &leaf.der().unwrap_or_default(),
                &offered,
                &to,
                &bare,
            )));
        }
        let verdict = self
            .assess(
                id,
                &Material {
                    leaf: Some(leaf.clone()),
                    chain: intermediates.to_vec(),
                    ..Material::default()
                },
                &Ask {
                    anchors: anchors.to_vec(),
                    ..ask.clone()
                },
            )
            .await?;
        Ok(if verdict.ok {
            PathAnswer {
                ok: true,
                chain: verdict.built_chain,
                anchor: verdict.anchor,
                ..PathAnswer::default()
            }
        } else {
            paranoid_refusal(verdict.path_check, verdict.why, verdict.code)
        })
    }

    /// `direct()`: issued directly by one of the authorities given.
    #[tracing::instrument(level = "debug", skip(self, leaf, authorities, ask))]
    pub fn direct(
        &self,
        id: &str,
        leaf: &Cert,
        authorities: &[Cert],
        ask: &Ask,
    ) -> Result<PathAnswer, Fault> {
        let mut all: Vec<Vec<u8>> =
            authorities.iter().filter_map(Cert::der).collect();
        all.extend(self.paths.assigned(id, ask)?.anchors);
        let answer =
            self.issued_directly(&leaf.der().unwrap_or_default(), &all, ask);
        if !self.rules.applies(id, ask.realm.as_deref())
            || (!answer.ok && answer.check == "no-path")
        {
            return Ok(PathAnswer::of(answer));
        }
        let verdict = self.assess_now(
            id,
            &Material {
                leaf: Some(leaf.clone()),
                ..Material::default()
            },
            &Ask {
                anchors: all.into_iter().map(Cert::Der).collect(),
                ..ask.clone()
            },
        )?;
        Ok(if verdict.ok {
            PathAnswer::of(answer)
        } else {
            paranoid_refusal(answer.check, verdict.why, verdict.code)
        })
    }

    /// `realmLeaf()`: a certificate of the realm's own, and its fields.
    #[tracing::instrument(level = "debug", skip(self, leaf, chain, ask))]
    pub fn realm_leaf(
        &self,
        id: &str,
        realm: Option<&str>,
        leaf: &Cert,
        chain: &[Cert],
        ask: &Ask,
    ) -> ChainVerdict {
        let answer = self.chains.verify_leaf(realm, leaf, chain, true);
        if !answer.ok || !self.rules.applies(id, realm) {
            return answer;
        }
        let held = self.checks.fields(
            id,
            leaf,
            &Ask {
                realm: realm.map(str::to_string),
                ..ask.clone()
            },
        );
        if held.ok {
            return answer;
        }
        let mut out = ChainVerdict::refused(
            held.code.unwrap_or(codes::STS_PKI_0238),
            held.why,
        );
        out.revocation = answer.revocation;
        out
    }

    /// `fields()`.
    // Hot path: a delegation; the callee has the span.
    pub fn fields(&self, id: &str, cert: &Cert, ask: &Ask) -> Held {
        self.checks.fields(id, cert, ask)
    }

    // -----------------------------------------------------------------
    // Certificates pinned by configuration.
    // -----------------------------------------------------------------

    /// `pinnedSync()`: a certificate a party registered, at the moment it
    /// verifies something. Its revocation is fetched BESIDE the answer: the
    /// first time it is asked about, the answer is "ask again in a moment".
    #[tracing::instrument(level = "debug", skip(self, cert, ask))]
    pub fn pinned(
        self: &Arc<Self>,
        id: &str,
        cert: &Cert,
        ask: &Ask,
    ) -> Result<Held, Fault> {
        let realm = self.rules.realm_id(ask.realm.as_deref());
        if !self.rules.applies(id, Some(&realm)) {
            return Ok(Held::passed());
        }
        let purpose = Door::purpose(id)?;
        let mut verdict = TrustVerdict::blank(id, true);
        let mut reasons = Reasons::default();
        // In the realm meant: its revocation policy is what the verdict is
        // made of, and what it is kept under.
        let asked = self.rules.within(Some(&realm), || {
            self.pin_checks(
                purpose,
                &mut verdict,
                &mut reasons,
                cert,
                ask,
                &realm,
            )
        });
        match asked {
            Ok(done) => done?,
            Err(_) => return Ok(Held::of(self.no_realm(purpose))),
        }
        for check in purposes::check_order() {
            if verdict.check(check) == Outcome::NotAsked
                && check != "revocation"
                && check != "name-match"
            {
                verdict.set(check, Outcome::Passed);
            }
        }
        Ok(Held::of(
            self.checks
                .compose(purpose, verdict, &reasons, &realm, false),
        ))
    }

    fn pin_checks(
        self: &Arc<Self>,
        purpose: &Purpose,
        verdict: &mut TrustVerdict,
        reasons: &mut Reasons,
        cert: &Cert,
        ask: &Ask,
        realm: &str,
    ) -> Result<(), Fault> {
        let der = cert.der().filter(|der| readable([der.as_slice()]));
        let facts = der.as_ref().and_then(|der| certificate_facts(der).ok());
        let (Some(der), Some(facts)) = (der, facts) else {
            verdict.set("path", Outcome::Failed);
            reasons.give(
                "path",
                Some(codes::STS_PKI_0238),
                "it is not an X.509 certificate",
            );
            return Ok(());
        };
        // A key OpenSSL cannot load is taken as its own signer.
        let self_signed = facts.self_issued
            && HeldCertificate::from_der(&der)
                .is_some_and(|c| c.verify_under(&c).unwrap_or(true));
        let found = self.checks.field_checks(
            verdict,
            &der,
            &purpose.rule(&ask.variant),
            ask,
            self_signed,
        );
        give_all(reasons, found);
        let mut issuers = Vec::new();
        if self_signed {
            if !ask.named && purpose.self_signed != "allow-by-spec" {
                verdict.set("self-signed-allowed", Outcome::Failed);
                reasons.give(
                    "self-signed-allowed",
                    Some(purpose.code()),
                    format!(
                        "a self-signed certificate is not accepted for {}",
                        purpose.id
                    ),
                );
                return Ok(());
            }
            verdict.set("path", Outcome::ExemptBySpec);
        } else {
            let held =
                self.paths.assigned(&purpose.id, &in_realm(ask, realm))?;
            issuers = held.anchors;
            issuers.extend(held.intermediates);
            if !ask.named {
                let direct = self.issued_directly(
                    &der,
                    &issuers,
                    &Ask {
                        now_ms: ask.now_ms,
                        ..Ask::default()
                    },
                );
                if !direct.ok {
                    verdict.set("path", Outcome::Failed);
                    reasons.give(
                        "path",
                        Some(purpose.code()),
                        format!(
                            "it chains to nothing in the truststores {} trusts in this realm: {}",
                            purpose.id, direct.reason
                        ),
                    );
                    return Ok(());
                }
            }
        }
        self.pin_revocation(
            verdict,
            reasons,
            Presented {
                leaf: der,
                chain: issuers,
                verified: true,
            },
            &facts.fingerprint256,
        );
        Ok(())
    }

    /// `pinRevocation()`.
    fn pin_revocation(
        self: &Arc<Self>,
        verdict: &mut TrustVerdict,
        reasons: &mut Reasons,
        input: Presented,
        key: &str,
    ) {
        let local = self.revocation.local_verdict_for(&input);
        if local.refused {
            read_revocation(verdict, local, reasons);
            return;
        }
        if !self.revocation.path_names_source(&input) {
            verdict.set("revocation", Outcome::Passed);
            verdict.revocation = Some(Box::new(local));
            return;
        }
        // A verdict is a realm's: its policy and its settings made it.
        let key = &format!("{}|{}", self.rules.realm_id(None), key);
        let now = self.clock.now_ms();
        if let Some(held) = self.pins.live(key, |v| v.until_ms <= now) {
            match held.verdict {
                Some(answer) => {
                    read_revocation(verdict, (*answer).clone(), reasons);
                }
                None => {
                    // Refused under the code of a revocation, as Node
                    // refuses it.
                    verdict.set("revocation", Outcome::Failed);
                    reasons.give(
                        "revocation",
                        Some(codes::STS_PKI_0118),
                        BEING_ESTABLISHED,
                    );
                }
            }
            return;
        }
        self.establish(key.to_string(), input);
        verdict.set("revocation", Outcome::NotAsked);
        reasons.give("revocation", None, BEING_ESTABLISHED);
    }

    /// Fetches what a pinned certificate's authorities say, off the
    /// request; in the realm that asked.
    fn establish(self: &Arc<Self>, key: String, input: Presented) {
        if tokio::runtime::Handle::try_current().is_err() {
            tracing::debug!("no runtime to establish a revocation on");
            return;
        }
        let keep = |verdict: Option<Arc<Verdict>>| PinVerdict {
            until_ms: self.clock.now_ms().saturating_add(PIN_VERDICT_MS),
            verdict,
        };
        self.pins.put(&key, keep(None), MAX_PIN_VERDICTS);
        let door = self.clone();
        let work = realm::run(realm::current(), async move {
            let pending = Forget {
                door: &door,
                key: &key,
                answered: std::cell::Cell::new(false),
            };
            match door
                .revocation
                .verdict_for(&input, &Options::default())
                .await
            {
                Ok(answer) => {
                    pending.answered.set(true);
                    let until_ms =
                        door.clock.now_ms().saturating_add(PIN_VERDICT_MS);
                    door.pins.put(
                        &key,
                        PinVerdict {
                            until_ms,
                            verdict: Some(Arc::new(answer)),
                        },
                        MAX_PIN_VERDICTS,
                    );
                }
                Err(e) => {
                    tracing::debug!("a pinned certificate's revocation: {}", e)
                }
            }
        });
        // Nobody waits for it: the answer is for the next request.
        drop(unit::background(
            "what an authority says of a certificate is a cache's, whatever \
             becomes of the request that asked",
            work,
        ));
    }

    /// `bareKey()`: the certificate a registered JWK carries, if any.
    #[tracing::instrument(level = "debug", skip(self, jwk, ask))]
    pub fn bare_key(
        self: &Arc<Self>,
        jwk: &Json,
        ask: &Ask,
    ) -> Result<Held, Fault> {
        let Some(first) = jwk["x5c"].as_array().and_then(|all| all.first())
        else {
            return Ok(Held::passed());
        };
        self.pinned(
            "jose-bare-key",
            &Cert::from(first.as_str().unwrap_or("")),
            &Ask {
                named: true,
                ..ask.clone()
            },
        )
    }

    /// `registerCertificate()`: whether an uploaded certificate may stand
    /// for its holder's key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn register_upload(
        &self,
        upload: &crate::realm_chain::uploads::Upload,
    ) -> Result<
        crate::realm_chain::uploads::Uploaded,
        crate::realm_chain::uploads::Refused,
    > {
        let found = self.chains.register(upload).await?;
        // One rule at the upload and at the use, in paranoid mode (#1360).
        let leaf = Cert::Text(found.certificate_pem.clone());
        match self.registration_problem("jose-signer", &leaf, &Ask::default()) {
            Some(problem) => Err((problem.code, problem.why)),
            None => Ok(found),
        }
    }

    /// `registrationProblem()`: why a certificate may not be registered.
    #[tracing::instrument(level = "debug", skip(self, cert, ask))]
    pub fn registration_problem(
        &self,
        id: &str,
        cert: &Cert,
        ask: &Ask,
    ) -> Option<Problem> {
        if !self.rules.applies(id, ask.realm.as_deref()) {
            return None;
        }
        let not_x509 = || Problem {
            code: codes::STS_PKI_0238,
            why: "it is not an X.509 certificate".to_string(),
        };
        let der = cert.der();
        let facts = der.as_ref().and_then(|der| certificate_facts(der).ok());
        let (Some(der), Some(facts)) = (der, facts) else {
            return Some(not_x509());
        };
        let Some(purpose) = purposes::get(id) else {
            return Some(Problem {
                code: codes::STS_PKI_0238,
                why: format!("certificate_trust: no such purpose \"{}\"", id),
            });
        };
        let options = FieldOptions {
            now_ms: Some(ask.now_ms.unwrap_or_else(|| self.clock.now_ms())),
            may_be_ca: facts.self_issued,
            ..purpose.leaf.options()
        };
        field_refusal(&der, &options).map(|p| Problem {
            code: p.code,
            why: p.why,
        })
    }

    /// `counters()`: what every purpose came to in a realm, over every
    /// process.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn counters(
        &self,
        realm: Option<&str>,
    ) -> indexmap::IndexMap<String, Counts> {
        let id = self.rules.realm_id(realm);
        let known = !self.rules.missing(realm);
        purposes::rows()
            .iter()
            .map(|purpose| {
                let mut all = Counts::default();
                let rows = if known {
                    self.checks.store.counts(&id, &purpose.id)
                } else {
                    Vec::new()
                };
                for row in rows {
                    all.assessed = all.assessed.saturating_add(row.assessed);
                    all.refused = all.refused.saturating_add(row.refused);
                    let newer = row.last_refusal.as_ref().is_some_and(|r| {
                        all.last_refusal
                            .as_ref()
                            .is_none_or(|held| r.at > held.at)
                    });
                    if newer {
                        all.last_refusal = row.last_refusal;
                    }
                }
                (purpose.id.clone(), all)
            })
            .collect()
    }

    /// Puts the door's own cache on the registry, which ejects it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register_caches(self: &Arc<Self>, registry: &CacheRegistry) {
        let counter = registry.register(Arc::new(PinCache(self.clone())));
        self.pins.counted_by(counter);
    }
}

/// Drops the row that says an answer is on its way, where the fetch ended
/// without one: the next request asks again.
struct Forget<'a> {
    door: &'a Door,
    key: &'a str,
    answered: std::cell::Cell<bool>,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        if !self.answered.get() {
            self.door.pins.remove(self.key);
        }
    }
}

/// The caller's options with the realm the door resolved.
fn in_realm(ask: &Ask, realm: &str) -> Ask {
    Ask {
        realm: Some(realm.to_string()),
        ..ask.clone()
    }
}

fn give_all(reasons: &mut Reasons, problems: Vec<FieldProblem>) {
    for one in problems {
        reasons.give(one.check, Some(one.code), one.why);
    }
}

fn paranoid_refusal(
    check: String,
    why: String,
    code: Option<ErrorCode>,
) -> PathAnswer {
    PathAnswer {
        check: if check.is_empty() {
            "paranoid".to_string()
        } else {
            check
        },
        reason: why,
        code,
        ..PathAnswer::default()
    }
}

/// The first field that refuses; one that cannot be read refuses too.
fn field_refusal(der: &[u8], options: &FieldOptions) -> Option<FieldProblem> {
    certificate_field_problem(der, options).unwrap_or_else(|why| {
        Some(FieldProblem {
            check: "critical-extensions",
            code: codes::STS_PKI_0238,
            why,
        })
    })
}

/// `pki.pinned-verdicts` on the registry.
struct PinCache(Arc<Door>);

impl Descriptor for PinCache {
    fn name(&self) -> &str {
        "pki.pinned-verdicts"
    }

    fn title(&self) -> &str {
        "Revocation of pinned certificates"
    }

    fn description(&self) -> &str {
        "What was last fetched about a pinned certificate, for the doors \
         that answer in one tick under paranoid PKI mode. Keyed by the \
         certificate's fingerprint."
    }

    fn owner(&self) -> &str {
        "common/certificate_trust.ts"
    }

    fn scope(&self) -> Scope {
        Scope::Process
    }

    fn max_entries(&self) -> usize {
        MAX_PIN_VERDICTS
    }

    fn bound(&self) -> String {
        "Enforced: 1024 entries, the oldest write dropped and fetched again \
         when next needed."
            .to_string()
    }

    fn lifetime(&self) -> String {
        "5 minutes".to_string()
    }

    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        Ok(self.0.pins.rows(|key, held| Row {
            basis: held
                .verdict
                .as_ref()
                .map_or(Status::Unknown, |v| v.status)
                .as_str()
                .to_string(),
            ..Row::timed(None, clip_key(key, 0), Some(held.until_ms), now)
        }))
    }

    fn ejects(&self) -> bool {
        true
    }

    fn eject(&self, now: i64) -> Result<usize, String> {
        Ok(self.0.pins.eject(|held| held.until_ms <= now))
    }
}
