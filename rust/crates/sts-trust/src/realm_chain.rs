// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two chains `pki.js` verifies itself: a certificate of THIS realm's
//! (`verifyLeaf()`), and the chain behind a key a party registered
//! (`verifySignerChain()`).
//!
//! `verify_leaf()` ends at the service's Root AND passes through the
//! realm's own Intermediate, which is the boundary between two realms.
//! `verify_signer_chain()` ends at a certificate the party registered: the
//! certificate itself, the self-signed root it came with, or this realm.

use std::sync::Arc;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::keys::JwsKey;
use sts_crypto::pq_x509;
use sts_pki::path::build::{verify_path_to_anchors, PathOptions};
use sts_pki::path::entry::{one_line_name, Entry};
use sts_pki::path::rules::{path_rule_problem, Problem, RuleOptions};
use sts_pki::status::Held;
use sts_pki::x509::extensions::SUBJECT_ALT_PUBLIC_KEY_INFO;
use sts_pki::x509::read::{key_usage_permits, verify_chain_at};

use crate::checks::code_text;
use crate::material::{blocks_of, der_of_pem, Cert};
use crate::ports::{Clock, OwnAuthorities};
use crate::revocation::{Presented, Revocation, Verdict};
use crate::rules::Rules;

pub mod uploads;

/// Where a chain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Anchor {
    /// This service's Root, through the realm's Intermediate.
    Realm,
    /// The self-signed root registered beside the certificate.
    RegisteredRoot,
    /// The registered certificate is self-signed and stands for itself.
    Pinned,
    /// The realm's signer truststore (the door's addition).
    SignerTruststore,
}

impl Anchor {
    // Hot path: a static table.
    pub fn as_str(self) -> &'static str {
        match self {
            Anchor::Realm => "realm",
            Anchor::RegisteredRoot => "registered-root",
            Anchor::Pinned => "pinned",
            Anchor::SignerTruststore => "signer-truststore",
        }
    }
}

/// What a chain came to.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChainVerdict {
    pub ok: bool,
    #[serde(serialize_with = "code_text")]
    pub code: Option<ErrorCode>,
    pub why: String,
    pub anchor: Option<Anchor>,
    /// `x509VerifyChain()`'s rows, one a link.
    pub links: Vec<Json>,
    /// The subjects, leaf first.
    pub path: Vec<String>,
    /// The chain it verified through, where one was built.
    #[serde(skip)]
    pub chain: Vec<Vec<u8>>,
    pub revocation: Option<Box<Verdict>>,
}

impl ChainVerdict {
    // Hot path: asked of every certificate, and no span.
    pub(crate) fn refused(
        code: ErrorCode,
        why: impl Into<String>,
    ) -> ChainVerdict {
        ChainVerdict {
            ok: false,
            code: Some(code),
            why: why.into(),
            anchor: None,
            links: Vec::new(),
            path: Vec::new(),
            chain: Vec::new(),
            revocation: None,
        }
    }

    fn accepted(anchor: Anchor, links: Vec<Json>) -> ChainVerdict {
        ChainVerdict {
            ok: true,
            code: None,
            why: String::new(),
            anchor: Some(anchor),
            links,
            path: Vec::new(),
            chain: Vec::new(),
            revocation: None,
        }
    }

    fn with_links(mut self, links: Vec<Json>) -> ChainVerdict {
        self.links = links;
        self
    }

    fn with_path(mut self, path: &[String]) -> ChainVerdict {
        self.path = path.to_vec();
        self
    }

    /// `signerChainSummary()`, for a log line.
    // Hot path: a formatter.
    pub fn summary(&self) -> String {
        if !self.ok {
            return format!("chain: refused — {}", self.why);
        }
        let where_to = match self.anchor {
            Some(Anchor::Realm) => "in this realm",
            Some(Anchor::RegisteredRoot) => "at the registered root",
            Some(Anchor::Pinned) => "as a pinned certificate",
            Some(Anchor::SignerTruststore) => "signer-truststore",
            None => "",
        };
        format!(
            "chain: valid, anchored {} ({} certificate(s))",
            where_to,
            self.path.len()
        )
    }
}

/// The key that verified a signature, which the leaf has to hold.
#[derive(Debug, Clone, PartialEq)]
pub enum SigningKey {
    Jwk(Json),
    /// A SubjectPublicKeyInfo.
    Spki(Vec<u8>),
}

impl SigningKey {
    /// Its SubjectPublicKeyInfo; `None` for a key with no X.509 encoding.
    fn spki(&self) -> Option<Vec<u8>> {
        match self {
            SigningKey::Spki(der) => Some(der.clone()),
            SigningKey::Jwk(jwk) if jwk["kty"] == "AKP" => akp_spki(jwk),
            SigningKey::Jwk(jwk) => JwsKey::from_jwk(jwk)
                .and_then(|key| key.public_key())
                .ok()?
                .public_key_to_der()
                .ok(),
        }
    }
}

/// `pqSubjectPublicKeyPem()`: an AKP JWK as X.509 encodes it. A composite
/// of draft -03 has no `0x04` in front of its ECDSA half and gets one.
fn akp_spki(jwk: &Json) -> Option<Vec<u8>> {
    let alg = jwk["alg"].as_str()?;
    let id = Registry::get()
        .by_spelling(Surface::Jose, alg)
        .filter(|row| row.is_post_quantum())?
        .spelled(Surface::X509)?;
    let known = pq_x509::alg(&id)?;
    let mut public =
        BASE64_URL_SAFE_NO_PAD.decode(jwk["pub"].as_str()?).ok()?;
    if public.is_empty() {
        return None;
    }
    let field = match alg.rsplit('-').next() {
        Some("ES256") => 32,
        Some("ES384") => 48,
        _ => 0,
    };
    if known.composite.is_some() && field > 0 {
        let first = match alg {
            a if a.starts_with("ML-DSA-44") => 1312,
            a if a.starts_with("ML-DSA-65") => 1952,
            _ => 2592,
        };
        let point = public.get(first..)?;
        let whole = point.len() == 1 + 2 * field && point[0] == 4;
        if !whole {
            if point.len() != 2 * field {
                return None;
            }
            public.insert(first, 4);
        }
    }
    pq_x509::encode_spki(&id, &public).ok()
}

/// What a party registered.
#[derive(Debug, Clone, Default)]
pub struct Registered {
    pub certificate: Option<Cert>,
    pub chain: Vec<Cert>,
    pub key: Option<SigningKey>,
    /// Who names it, for the sentence.
    pub source: String,
}

/// A certificate with its names as RFC 5280 compares them.
struct Link {
    held: Arc<Held>,
    names: Option<(String, String)>,
}

impl Link {
    fn of(held: Arc<Held>) -> Link {
        let names = Entry::from_der(&held.der).and_then(|entry| {
            let facts = entry.facts();
            facts.problem.is_empty().then(|| {
                (facts.subject_rdns.join(","), facts.issuer_rdns.join(","))
            })
        });
        Link { held, names }
    }

    fn read(cert: &Cert) -> Option<Link> {
        Some(Link::of(Held::from_der(&cert.der()?)?))
    }

    /// `namesChain()`.
    fn names_chain(&self, issuer: &Link) -> bool {
        match (&self.names, &issuer.names) {
            (Some((_, issuer_name)), Some((subject, _))) => {
                issuer_name == subject
            }
            _ => self.held.issuer == issuer.held.subject,
        }
    }

    /// `issuedBy()`: 0 where the names do not chain, 2 where the key
    /// verifies it too, 1 between.
    fn issued_by(&self, issuer: &Link) -> u8 {
        if !self.names_chain(issuer) {
            return 0;
        }
        let signed = self.held.may_be_issued_by(&issuer.held)
            && self.held.verify_under(&issuer.held).unwrap_or(false);
        if signed {
            2
        } else {
            1
        }
    }

    /// `selfSignedCert()`: a key OpenSSL cannot load is taken as signed by
    /// itself, and the chain rules judge it.
    fn self_signed(&self) -> bool {
        self.names_chain(self)
            && self.held.verify_under(&self.held).unwrap_or(true)
    }
}

fn pem(der: &[u8]) -> String {
    sts_pki::x509::keys::der_to_pem(der, "CERTIFICATE")
}

fn text<'a>(link: &'a Json, key: &str) -> &'a str {
    link[key].as_str().unwrap_or("")
}

fn flag(link: &Json, key: &str) -> bool {
    link[key].as_bool().unwrap_or(false)
}

fn failed_with(link: &Json) -> String {
    match text(link, "error") {
        "" => String::new(),
        error => format!(" ({})", error),
    }
}

/// `authorityCode()`.
fn authority_code(check: &str, otherwise: ErrorCode) -> ErrorCode {
    match check {
        "name-constraints" => codes::STS_PKI_0194,
        "critical" => codes::STS_PKI_0195,
        "malformed" | "unusable" => codes::STS_PKI_0196,
        "weak-signature" => codes::STS_PKI_0197,
        "unaccepted-signature" => codes::STS_KEYS_0185,
        "policy" => codes::STS_PKI_0199,
        _ => otherwise,
    }
}

/// `authoritySentence()`.
fn authority_sentence(
    problem: &Problem,
    path: &[Entry],
    subject: &str,
) -> String {
    match problem.check {
        "not-ca" => format!(
            "The certificate \"{}\" signs the one below it and is not a certificate authority (it carries no basicConstraints cA=TRUE). A chain through an end-entity certificate verifies every signature and vouches for nothing.",
            subject
        ),
        "key-cert-sign" => format!(
            "The certificate \"{}\" carries a KeyUsage that does not permit keyCertSign, so it may not sign the certificate below it.",
            subject
        ),
        "path-len" => {
            let allowed = path
                .get(problem.index)
                .and_then(|e| e.facts().path_len)
                .unwrap_or(0);
            let below = path
                .iter()
                .take(problem.index)
                .skip(1)
                .filter(|e| !e.facts().self_issued)
                .count();
            format!(
                "The certificate \"{}\" allows {} intermediate CA certificate(s) below it and the chain puts {} there.",
                subject, allowed, below
            )
        }
        _ => format!("The certificate path breaks RFC 5280: {}.", problem.why),
    }
}

/// `authorityProblem()`: the path rules over the certificates presented.
fn authority_problem(
    ders: &[Vec<u8>],
    options: &RuleOptions,
) -> Option<(Problem, Vec<Entry>)> {
    let path: Vec<Entry> =
        ders.iter().filter_map(|der| Entry::from_der(der)).collect();
    if path.len() != ders.len() {
        let problem = Problem {
            check: "unusable",
            index: path.len(),
            why: "a certificate of the path cannot be read".to_string(),
            code: None,
        };
        return Some((problem, path));
    }
    let refs: Vec<&Entry> = path.iter().collect();
    path_rule_problem(&refs, options).map(|problem| (problem, path))
}

/// `signerProblem()`, worded: what stops a leaf's key from signing.
fn signer_problem(
    leaf: &[u8],
    links: &[Json],
    may_be_ca: bool,
    subject: &str,
) -> Option<String> {
    let is_ca = || Held::from_der(leaf).is_some_and(|cert| cert.is_ca());
    if !may_be_ca && is_ca() {
        return Some(format!(
            "The certificate \"{}\" is a certificate authority (basicConstraints cA=TRUE). A signature on an assertion is made with a LEAF's key; a CA's key signs certificates.",
            subject
        ));
    }
    let usage = links.first().map_or(&Json::Null, |link| &link["keyUsage"]);
    (!key_usage_permits(usage, "digitalSignature")).then(|| {
        format!(
            "The certificate \"{}\" carries a KeyUsage that does not permit digitalSignature, so its key may not sign an assertion.",
            subject
        )
    })
}

/// `alternativeProblem()` and its sentence: a hybrid certificate's second
/// signature. `required` for this service's own hierarchy, whose
/// authorities sign with both keys.
fn alternative_problem(
    ders: &[Vec<u8>],
    links: &[Json],
    required: bool,
    subject: impl Fn(usize) -> String,
) -> Option<(ErrorCode, String)> {
    let holds_alternative = |at: usize| {
        ders.get(at + 1)
            .or_else(|| ders.get(at))
            .and_then(|der| Held::from_der(der))
            .is_some_and(|c| c.extension(SUBJECT_ALT_PUBLIC_KEY_INFO).is_some())
    };
    for (at, link) in links.iter().enumerate() {
        let alt = &link["alternative"];
        let present = flag(alt, "present");
        let valid = alt["valid"].as_bool();
        if present && valid == Some(false) {
            let algorithm = match text(alt, "algorithm") {
                "" => "post-quantum",
                named => named,
            };
            return Some((
                codes::STS_PKI_0201,
                format!(
                    "The certificate \"{}\" carries an alternative ({}) signature, ITU-T X.509 clause 9.8, that does NOT verify under its issuer's alternative key. A hybrid certificate whose second signature fails is not a certificate its issuer signed, whatever the first one says.",
                    subject(at),
                    algorithm
                ),
            ));
        }
        if present && valid != Some(true) {
            if required {
                let reason = match text(alt, "reason") {
                    "" => String::new(),
                    why => format!(" ({})", why),
                };
                return Some((
                    codes::STS_PKI_0201,
                    format!(
                        "The certificate \"{}\" carries an alternative signature that cannot be checked{}. In this service's own hierarchy every alternative signature is checked, so one that cannot be is refused rather than ignored.",
                        subject(at),
                        reason
                    ),
                ));
            }
            continue;
        }
        if !present && required && holds_alternative(at) {
            return Some((
                codes::STS_PKI_0202,
                format!(
                    "The certificate \"{}\" was issued by an authority that holds an alternative (post-quantum) key and carries NO alternative signature. Every authority here signs everything it issues with both keys, so a certificate with only the classical signature is refused: accepting it would make the post-quantum half optional, which is no protection at all.",
                    subject(at)
                ),
            ));
        }
    }
    None
}

/// `pathByIssuer()`: the best issuer at every hop, each used once.
fn path_by_issuer(leaf: Link, candidates: Vec<Link>) -> Vec<Link> {
    let mut left: Vec<Option<Link>> =
        candidates.into_iter().map(Some).collect();
    let mut path = vec![leaf];
    for hop in 0..10 {
        let Some(top) = path.last().filter(|t| hop == 0 || !t.self_signed())
        else {
            break;
        };
        let mut best = (0u8, 0usize);
        for (at, one) in left.iter().enumerate() {
            let score = one.as_ref().map_or(0, |c| top.issued_by(c));
            if score > best.0 {
                best = (score, at);
            }
        }
        if best.0 == 0 {
            break;
        }
        path.extend(left[best.1].take());
    }
    path
}

/// The two verifiers.
pub struct RealmChains {
    pub rules: Arc<Rules>,
    pub own: Arc<dyn OwnAuthorities>,
    pub revocation: Arc<Revocation>,
    pub clock: Arc<dyn Clock>,
}

impl RealmChains {
    fn moment(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.clock.now_ms())
            .unwrap_or_else(Utc::now)
    }

    fn links_of(&self, ders: &[Vec<u8>]) -> Result<Vec<Json>, String> {
        let pems: Vec<String> = ders.iter().map(|der| pem(der)).collect();
        let refs: Vec<&str> = pems.iter().map(String::as_str).collect();
        verify_chain_at(&refs, self.moment()).map_err(|e| e.0)
    }

    /// The realm's own tiers that may continue a path: its Issuing CAs, its
    /// Intermediate, the Root.
    fn tiers(&self, scope: &str) -> Vec<Arc<Held>> {
        let row = self.own.row(scope).unwrap_or(Json::Null);
        let mut pems: Vec<String> = Vec::new();
        let mut push = |tier: &Json| {
            if let Some(pem) = tier["certificatePem"].as_str() {
                pems.push(pem.to_string());
            }
        };
        if let Some(issuing) = row["issuing"].as_object() {
            issuing.values().for_each(&mut push);
        }
        push(&row["intermediate"]);
        pems.extend(self.own.root_pem());
        pems.iter().filter_map(|pem| Held::from_pem(pem)).collect()
    }

    /// `verifyLeaf()`: whether a certificate is this realm's. The register
    /// is asked unless the caller asks it itself.
    #[tracing::instrument(level = "debug", skip(self, leaf, presented))]
    pub fn verify_leaf(
        &self,
        realm: Option<&str>,
        leaf: &Cert,
        presented: &[Cert],
        ask_register: bool,
    ) -> ChainVerdict {
        let id = self.rules.realm_id(realm);
        let anchors = self.own.trust_anchors(&id);
        if anchors.is_empty() {
            return ChainVerdict::refused(
                codes::STS_PKI_0014,
                format!(
                    "The \"{}\" realm has no certificate authority, so there is no anchor to build a path to.",
                    id
                ),
            );
        }
        let unread = |why: &str| {
            ChainVerdict::refused(
                codes::STS_PKI_0015,
                format!("The certificate path could not be read: {}", why),
            )
        };
        let mut path: Vec<Arc<Held>> = Vec::new();
        for cert in std::iter::once(leaf).chain(presented) {
            match cert.der().and_then(|der| Held::from_der(&der)) {
                Some(held) => path.push(held),
                None => return unread("it is not an X.509 certificate"),
            }
        }
        let tiers = self.tiers(&id);
        for _ in 0..8 {
            let Some(top) = path.last().filter(|t| t.subject != t.issuer)
            else {
                break;
            };
            let next = tiers.iter().find(|tier| {
                tier.subject == top.issuer
                    && !path.iter().any(|had| had.der == tier.der)
            });
            match next.cloned() {
                Some(tier) => path.push(tier),
                None => break,
            }
        }
        let ders: Vec<Vec<u8>> = path.iter().map(|c| c.der.clone()).collect();
        let links = match self.links_of(&ders) {
            Ok(links) => links,
            Err(why) => return unread(&why),
        };
        match self.judge(&id, &path, &ders, &links, &anchors) {
            Err((code, why)) => {
                ChainVerdict::refused(code, why).with_links(links)
            }
            Ok(()) if !ask_register => {
                ChainVerdict::accepted(Anchor::Realm, links)
            }
            Ok(()) => {
                let asked = self.revocation.local_verdict_for(&Presented {
                    leaf: ders[0].clone(),
                    chain: ders[1..].to_vec(),
                    verified: true,
                });
                let mut out = if asked.refused {
                    ChainVerdict::refused(
                        asked.code.unwrap_or(codes::STS_PKI_0118),
                        format!(
                            "The path anchors at this realm and was REFUSED ON REVOCATION (pki.revocationCheck is {}): {}",
                            asked.policy, asked.why
                        ),
                    )
                    .with_links(links)
                } else {
                    ChainVerdict::accepted(Anchor::Realm, links)
                };
                out.revocation = Some(Box::new(asked));
                out
            }
        }
    }

    /// Every rule a path to this realm has to pass, in the order a refusal
    /// is reported.
    fn judge(
        &self,
        id: &str,
        path: &[Arc<Held>],
        ders: &[Vec<u8>],
        links: &[Json],
        anchors: &[String],
    ) -> Result<(), (ErrorCode, String)> {
        for link in links {
            let subject = text(link, "subject");
            if !flag(link, "signatureValid") {
                return Err((
                    codes::STS_PKI_0016,
                    format!(
                        "The certificate \"{}\" is not signed by \"{}\"{}.",
                        subject,
                        text(link, "signedBy"),
                        failed_with(link)
                    ),
                ));
            }
            if !flag(link, "namesMatch") {
                return Err((
                    codes::STS_PKI_0017,
                    format!(
                        "The certificate \"{}\" names \"{}\" as its issuer and the next certificate in the path is \"{}\".",
                        subject,
                        text(link, "issuer"),
                        text(link, "signedBy")
                    ),
                ));
            }
            if flag(link, "expired") {
                return Err((
                    codes::STS_PKI_0018,
                    format!("The certificate \"{}\" has expired.", subject),
                ));
            }
            if flag(link, "notYetValid") {
                return Err((
                    codes::STS_PKI_0019,
                    format!(
                        "The certificate \"{}\" is not valid yet.",
                        subject
                    ),
                ));
            }
        }
        let anchored = path.last().is_some_and(|top| {
            anchors
                .iter()
                .any(|a| der_of_pem(a).is_some_and(|der| der == top.der))
        });
        if !anchored {
            return Err((
                codes::STS_PKI_0020,
                "The path is internally consistent and does not end at this \
                 service's Root CA. A chain to somebody else's anchor \
                 verifies every link and proves nothing here."
                    .to_string(),
            ));
        }
        let row = self.own.row(id).unwrap_or(Json::Null);
        let ours = row["intermediate"]["certificatePem"]
            .as_str()
            .and_then(der_of_pem);
        let through =
            ours.is_some_and(|ours| path.iter().any(|one| one.der == ours));
        if !through {
            return Err((
                codes::STS_PKI_0021,
                format!(
                    "The path ends at this service's Root CA and does NOT pass through the \"{}\" realm's own Intermediate CA, so it was issued somewhere else in this service. One Root is shared by every realm — the Intermediate is what a realm has of its own, and it is the boundary.",
                    id
                ),
            ));
        }
        let name = |at: usize| {
            links
                .get(at)
                .map_or("", |link| text(link, "subject"))
                .to_string()
        };
        let options = RuleOptions {
            allow_sha1: self.rules.mode.uses_broken_algorithms(),
            ..self.rules.path_rules()
        };
        if let Some((problem, entries)) = authority_problem(ders, &options) {
            return Err((
                authority_code(problem.check, codes::STS_PKI_0158),
                authority_sentence(&problem, &entries, &name(problem.index)),
            ));
        }
        if let Some(why) = signer_problem(&ders[0], links, false, &name(0)) {
            return Err((codes::STS_PKI_0159, why));
        }
        match alternative_problem(ders, links, true, name) {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    /// `verifySignerChain()`: whether the chain behind a registered
    /// certificate holds, up to what was registered.
    #[tracing::instrument(level = "debug", skip(self, material))]
    pub fn verify_signer_chain(
        &self,
        realm: Option<&str>,
        material: &Registered,
    ) -> ChainVerdict {
        let id = self.rules.realm_id(realm);
        let source = if material.source.is_empty() {
            "the registered certificate"
        } else {
            &material.source
        };
        let present = |cert: &&Cert| match cert {
            Cert::Text(text) => !text.trim().is_empty(),
            Cert::Der(der) => !der.is_empty(),
        };
        // A PEM text with no CERTIFICATE block in it is no certificate, and
        // is not one that could not be read.
        let armoured_other = |cert: &Cert| {
            matches!(cert, Cert::Text(t)
                if t.contains("-----BEGIN") && blocks_of(t).is_empty())
        };
        let given = material
            .certificate
            .as_ref()
            .filter(present)
            .filter(|cert| !armoured_other(cert));
        let Some(given) = given else {
            return ChainVerdict::refused(
                codes::STS_PKI_0161,
                format!(
                    "There is no certificate to validate — {} holds nothing readable where one is expected.",
                    source
                ),
            );
        };
        let unread = || {
            ChainVerdict::refused(
                codes::STS_PKI_0161,
                format!(
                    "A certificate in {} could not be read: it is not an X.509 certificate.",
                    source
                ),
            )
        };
        let Some(leaf) = Link::read(given) else {
            return unread();
        };
        let mut registered: Vec<Link> = Vec::new();
        for cert in material.chain.iter().filter(present) {
            let members = match cert {
                Cert::Text(t) if t.contains("-----BEGIN") => {
                    blocks_of(t).into_iter().map(Cert::Text).collect()
                }
                other => vec![other.clone()],
            };
            for one in members {
                let Some(link) = Link::read(&one) else {
                    return unread();
                };
                if link.held.der != leaf.held.der {
                    registered.push(link);
                }
            }
        }
        let leaf_name = leaf.held.subject_line();
        let holds = material.key.as_ref().is_none_or(|key| {
            key.spki()
                .is_some_and(|want| leaf.held.spki_der() == Some(want))
        });
        if !holds {
            return ChainVerdict::refused(
                codes::STS_PKI_0160,
                format!(
                    "The certificate \"{}\" in {} does not hold the key that verified the signature. RFC 7517 section 4.7 requires the first x5c certificate to hold the key the JWK represents; a chain beside a different key vouches for nothing about it.",
                    leaf_name, source
                ),
            );
        }
        if leaf.self_signed() {
            return self.pinned(&leaf.held.der, &leaf_name, source);
        }
        self.registered_path(&id, leaf, registered, &leaf_name, source)
    }

    /// A self-signed certificate registered by value: its own whole chain,
    /// and it has to hold.
    fn pinned(&self, der: &[u8], name: &str, source: &str) -> ChainVerdict {
        let ders = [der.to_vec()];
        let links = match self.links_of(&ders) {
            Ok(links) => links,
            Err(why) => {
                return ChainVerdict::refused(
                    codes::STS_PKI_0161,
                    format!(
                        "The certificate \"{}\" in {} could not be read: {}.",
                        name,
                        source,
                        why.trim_end_matches('.')
                    ),
                )
            }
        };
        if let Some(broken) = links.iter().find_map(link_problem) {
            return ChainVerdict::refused(
                codes::STS_PKI_0157,
                format!(
                    "The self-signed certificate {}. A certificate registered by value is its own whole chain, and it has to hold.",
                    broken
                ),
            )
            .with_links(links);
        }
        if let Some((problem, entries)) =
            authority_problem(&ders, &self.rules.path_rules())
        {
            return ChainVerdict::refused(
                authority_code(problem.check, codes::STS_PKI_0157),
                authority_sentence(&problem, &entries, name),
            )
            .with_links(links);
        }
        if let Some(why) = signer_problem(der, &links, true, name) {
            return ChainVerdict::refused(codes::STS_PKI_0159, why)
                .with_links(links);
        }
        ChainVerdict::accepted(Anchor::Pinned, links)
            .with_path(&[name.to_string()])
    }

    /// A certificate somebody issued: this realm, or an authority whose
    /// whole chain was registered with it.
    fn registered_path(
        &self,
        id: &str,
        leaf: Link,
        registered: Vec<Link>,
        leaf_name: &str,
        source: &str,
    ) -> ChainVerdict {
        let roots: Vec<Vec<u8>> = registered
            .iter()
            .filter(|one| one.self_signed())
            .map(|one| one.held.der.clone())
            .collect();
        let between: Vec<Vec<u8>> = registered
            .iter()
            .filter(|one| !one.self_signed())
            .map(|one| one.held.der.clone())
            .collect();
        let leaf_der = leaf.held.der.clone();
        let mut candidates = registered;
        candidates.extend(self.tiers(id).into_iter().map(Link::of));
        let path = path_by_issuer(leaf, candidates);
        let subjects: Vec<String> =
            path.iter().map(|one| one.held.subject_line()).collect();
        let Some(top) = path.last() else {
            return ChainVerdict::refused(codes::STS_PKI_0156, String::new());
        };
        let root = self.own.root_pem().and_then(|pem| der_of_pem(&pem));
        if root.as_ref() == Some(&top.held.der) {
            let above: Vec<Cert> = path[1..]
                .iter()
                .map(|one| Cert::Der(one.held.der.clone()))
                .collect();
            let verdict =
                self.verify_leaf(Some(id), &Cert::Der(leaf_der), &above, false);
            if verdict.ok {
                return verdict.with_path(&subjects);
            }
            return ChainVerdict::refused(
                verdict.code.unwrap_or(codes::STS_PKI_0157),
                format!(
                    "The certificate \"{}\" chains to this service's Root CA and the path was refused: {}",
                    leaf_name, verdict.why
                ),
            )
            .with_links(verdict.links)
            .with_path(&subjects);
        }
        if roots.is_empty() || path.len() == 1 {
            return ChainVerdict::refused(
                codes::STS_PKI_0156,
                format!(
                    "The chain of \"{}\" in {} is incomplete: nothing registered with it issued \"{}\" (its issuer is \"{}\"). A certificate that is not this realm's must be registered with its WHOLE chain, up to and including the self-signed root, and the whole chain is validated every time the key verifies a signature.",
                    leaf_name,
                    source,
                    top.held.subject_line(),
                    top.held.issuer.replace('\n', ", ")
                ),
            )
            .with_path(&subjects);
        }
        let anchors: Vec<Entry> = roots
            .iter()
            .filter_map(|der| Entry::from_der(der))
            .collect();
        let built = verify_path_to_anchors(
            &leaf_der,
            &between,
            &anchors,
            &PathOptions {
                rules: self.rules.path_rules(),
                now_ms: self.clock.now_ms(),
                skew_ms: 0,
            },
        );
        if !built.ok {
            let code = match built.check.as_str() {
                "no-path" | "exhausted" => codes::STS_PKI_0156,
                "signature" | "validity" => codes::STS_PKI_0157,
                check => authority_code(check, codes::STS_PKI_0158),
            };
            return ChainVerdict::refused(
                code,
                format!(
                    "The chain of \"{}\" in {} does not hold: {}.",
                    leaf_name, source, built.reason
                ),
            )
            .with_path(&subjects);
        }
        let names: Vec<String> = built
            .chain
            .iter()
            .filter_map(|der| Entry::from_der(der))
            .filter_map(|e| {
                e.facts()
                    .cert
                    .as_ref()
                    .map(|c| one_line_name(&c.subject_der))
            })
            .collect();
        let links = match self.links_of(&built.chain) {
            Ok(links) => links,
            Err(why) => {
                return ChainVerdict::refused(
                    codes::STS_PKI_0161,
                    format!(
                        "The chain of \"{}\" could not be read: {}.",
                        leaf_name,
                        why.trim_end_matches('.')
                    ),
                )
                .with_path(&names)
            }
        };
        // Judged over the path that names chose, as Node judges it: only a
        // signature that FAILS refuses here, and it is looked up by index.
        let chosen: Vec<Vec<u8>> =
            path.iter().map(|one| one.held.der.clone()).collect();
        let name = |at: usize| subjects.get(at).cloned().unwrap_or_default();
        if let Some((_, why)) =
            alternative_problem(&chosen, &links, false, name)
        {
            return ChainVerdict::refused(codes::STS_PKI_0201, why)
                .with_links(links)
                .with_path(&subjects);
        }
        if let Some(why) = signer_problem(&leaf_der, &links, false, leaf_name) {
            return ChainVerdict::refused(codes::STS_PKI_0159, why)
                .with_links(links)
                .with_path(&names);
        }
        let mut out = ChainVerdict::accepted(Anchor::RegisteredRoot, links)
            .with_path(&names);
        out.chain = built.chain;
        out
    }
}

/// The first thing wrong with a link, worded.
fn link_problem(link: &Json) -> Option<String> {
    let problem = if !flag(link, "signatureValid") {
        format!(
            "is not signed by \"{}\"{}",
            text(link, "signedBy"),
            failed_with(link)
        )
    } else if !flag(link, "namesMatch") {
        format!(
            "names \"{}\" as its issuer and the next certificate is \"{}\"",
            text(link, "issuer"),
            text(link, "signedBy")
        )
    } else if flag(link, "expired") {
        "has expired".to_string()
    } else if flag(link, "notYetValid") {
        "is not valid yet".to_string()
    } else {
        return None;
    };
    Some(format!("\"{}\" {}", text(link, "subject"), problem))
}
