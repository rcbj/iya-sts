// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `ldp_vc`: a W3C credential with an embedded bbs-2023 proof, issued
//! (`vc_issuer.ts`'s `buildLdpVc()`) and presented (`vc_verifier.ts`'s
//! `verifyLdpVc()`).
//!
//! **THE HOLDER IS THE CREDENTIAL'S SUBJECT**: there is no `cnf` here, so
//! `credentialSubject.id` is the did:jwk of the key the wallet proved, or
//! the DID the person proved. A presentation that signs somebody in is a
//! VerifiablePresentation proved by that key; a bare derived proof is bound
//! to the request's nonce alone.
//!
//! **THE FORMAT BEFORE 1.1** is issued and read only where the realm has
//! `oid4vc.bbs2023LegacyFormat` on, and is refused by name where it is off.
//!
//! EVERY FUNCTION HERE THAT SIGNS OR VERIFIES IS CPU WORK, called on a
//! crypto thread.

use async_trait::async_trait;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::algorithms::{SignaturePolicy, Surface};
use sts_crypto::data_integrity::bbs2023::{self, legacy};
use sts_crypto::data_integrity::PROOF_TYPE;
use sts_crypto::jsonld::contexts::{context_for, IDENTITY_CONTEXT_URL};
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{iso_instant, node_base64url, truthy};

use crate::checks::Checks;
use crate::claims::Row;
use crate::configs::{config, Format, JWT_TYPES};
use crate::credential_request::lifetime_s;
use crate::data_integrity::{verify_proof, Expectations, Expected};
use crate::js::{self, Zone};
use crate::multikey::{did_jwk_of, resolve_verification_method};
use crate::ports::Settings;
use crate::sd_jwt::Holder;
use crate::vp_answer::{Facts, LdpPresentations};
use crate::vp_request::Transaction;
use crate::{VcError, VcResult};

const CREDENTIALS_V2: &str = "https://www.w3.org/ns/credentials/v2";
/// `oid4vc.bbs2023LegacyFormat`.
const LEGACY: &str = "oid4vc.bbs2023LegacyFormat";
/// The IRIs a credential's disclosed statements are read by.
const CRED: &str = "https://www.w3.org/2018/credentials#";
const STATUS_NS: &str = "https://www.w3.org/ns/credentials/status#";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const STATUS_ENTRY: &str = "BitstringStatusListEntry";

/// One generation of the realm's BBS key: its public half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BbsGeneration {
    pub kid: String,
    pub public: Vec<u8>,
    /// `current`, `next` or `retired`.
    pub role: String,
}

/// `bbsGenerations()`: every generation of the ambient realm's BBS key that
/// still verifies, the current one first.
#[async_trait]
pub trait BbsKeys: Send + Sync {
    async fn generations(&self) -> VcResult<Vec<BbsGeneration>>;
}

/// `ldpSubjectFrom()` over the terms the identity context defines
/// (`ldpSubjectMembers()`): a term it does not define would fail the
/// signature, so it is left out and logged.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_members(rows: &[&Row], claims: &Json) -> Map<String, Json> {
    let terms = context_for(IDENTITY_CONTEXT_URL)
        .and_then(|held| held["@context"].as_object());
    let mut out = Map::new();
    for row in rows.iter().filter(|row| !row.ldp_term.is_empty()) {
        let mut node = Some(claims);
        for step in row.claim {
            node = node.and_then(|held| held.get(*step));
        }
        match node {
            None | Some(Json::Null) => continue,
            Some(Json::String(text)) if text.is_empty() => continue,
            Some(value) => {
                let term = row.ldp_term;
                if !terms.is_some_and(|held| held.contains_key(term)) {
                    tracing::error!(
                        "{}a configured attribute is mapped to the JSON-LD \
                         term \"{term}\", which the identity context does \
                         not define; it is left out of this credential.",
                        tag(codes::STS_VC_0005)
                    );
                    continue;
                }
                out.insert(term.to_string(), json!(js::text(Some(value))));
            }
        }
    }
    out
}

/// `ldpMandatoryPointers()`: what every proof derived from a credential of
/// this configuration must show.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn mandatory_pointers(
    settings: &dyn Settings,
    config_id: &str,
) -> VcResult<Vec<String>> {
    let key = if config(config_id).is_some_and(|one| one.issuer_did) {
        "oid4vci.ldpVcDidMandatoryPointers"
    } else {
        "oid4vci.ldpVcMandatoryPointers"
    };
    let pointers: Vec<String> = settings
        .list(key)
        .iter()
        .map(|one| one.trim().to_string())
        .filter(|one| !one.is_empty())
        .collect();
    match pointers.iter().find(|one| !one.starts_with('/')) {
        None => Ok(pointers),
        Some(bad) => {
            let why =
                format!("{key} holds \"{bad}\", which is not a JSON pointer");
            tracing::error!(
                "{}{why} (RFC 6901: it starts with \"/\"); no {config_id} \
                 credential is issued until it is corrected.",
                tag(codes::STS_VC_0180)
            );
            Err(VcError::coded(why, codes::STS_VC_0180))
        }
    }
}

/// The realm's current BBS key.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    pub secret: &'a [u8],
    pub public: &'a [u8],
    pub kid: &'a str,
}

/// A credential to be issued.
pub struct NewLdpVc<'a> {
    pub config_id: &'a str,
    /// The credential issuer's URL.
    pub base: &'a str,
    /// Its DID, where the credential names that as its issuer.
    pub issuer_did: Option<&'a str>,
    pub holder: Holder<'a>,
    /// What [`subject_members`] made.
    pub members: Map<String, Json>,
    /// Bitstring Status List entries.
    pub credential_status: Option<&'a Json>,
    pub now_ms: i64,
}

/// An issued credential, which goes to the wallet and is not kept.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuedLdpVc {
    pub credential: Json,
    pub subject: String,
    pub valid_from: String,
    pub valid_until: String,
    pub expires_at_ms: i64,
}

/// `bbsPairWorks()`: whether the pair signs a document of its own, asked
/// only once a credential did not verify, to tell the key from the document.
fn pair_works(key: Signer<'_>) -> &'static str {
    let control = json!({
        "@context": [CREDENTIALS_V2],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:control",
        "credentialSubject": { "id": "did:example:subject" },
    });
    let made = bbs2023::create_base_proof(
        &control,
        &bbs2023::BaseProof {
            secret: key.secret,
            public: key.public,
            verification_method: "did:example:control#bbs",
            purpose: None,
            created: None,
            mandatory: &["/issuer".to_string()],
        },
    );
    match made {
        Ok(made) if bbs2023::verify_base_proof(&made, key.public).ok => {
            "the pair signs and verifies a control document, so the fault is \
             in the credential that was built."
        }
        Ok(_) => {
            "the pair fails on a control document too, so its halves are not \
             a pair."
        }
        Err(e) => {
            tracing::debug!(error = %e, "the control document");
            "a control document could not be signed at all."
        }
    }
}

fn not_verified(kid: &str, why: &str) -> VcError {
    tracing::error!(
        "{}the ldp_vc credential this issuer just built does not verify under \
         the key that signed it ({kid}): {why}",
        tag(codes::STS_VC_0079)
    );
    VcError::new("the ldp_vc credential this issuer just built does not verify")
}

/// `buildLdpVc()`: the credential, signed and verified before it is handed
/// out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn issue(
    new: NewLdpVc<'_>,
    key: Signer<'_>,
    settings: &dyn Settings,
    policy: &dyn SignaturePolicy,
) -> VcResult<IssuedLdpVc> {
    let method = match new.issuer_did {
        Some(did) => format!("{did}#{}", key.kid),
        None => format!("{}/bbs/keys/{}", new.base, key.kid),
    };
    let subject = match new.holder {
        Holder::Kid(kid) => {
            kid.split(['?', '#']).next().unwrap_or(kid).to_string()
        }
        Holder::Jwk(jwk) => did_jwk_of(jwk)?,
    };
    let now_s = new.now_ms.div_euclid(1000);
    let expires_at_ms = (now_s + lifetime_s(settings)) * 1000;
    let valid_from = iso_instant(now_s * 1000);
    let valid_until = iso_instant(expires_at_ms);
    let mut about = Map::new();
    about.insert("id".to_string(), json!(subject));
    about.extend(new.members);
    let mut unsecured = json!({
        "@context": [CREDENTIALS_V2, IDENTITY_CONTEXT_URL],
        "type": JWT_TYPES,
        "issuer": new.issuer_did.unwrap_or(new.base),
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": about,
    });
    if let Some(status) = new.credential_status {
        unsecured["credentialStatus"] = status.clone();
    }
    if let Some(cause) = policy.sign_cause(Surface::Di, bbs2023::CRYPTOSUITE) {
        return Err(VcError::coded(cause.message, cause.code));
    }
    let credential = if settings.flag(LEGACY) {
        issue_legacy(&unsecured, &method, &valid_from, key)?
    } else {
        let pointers = mandatory_pointers(settings, new.config_id)?;
        issue_w3c(&unsecured, &method, &pointers, key)?
    };
    Ok(IssuedLdpVc {
        credential,
        subject,
        valid_from,
        valid_until,
        expires_at_ms,
    })
}

fn issue_w3c(
    unsecured: &Json,
    method: &str,
    mandatory: &[String],
    key: Signer<'_>,
) -> VcResult<Json> {
    let made = bbs2023::create_base_proof(
        unsecured,
        &bbs2023::BaseProof {
            secret: key.secret,
            public: key.public,
            verification_method: method,
            purpose: Some("assertionMethod"),
            created: None,
            mandatory,
        },
    );
    let credential = made.map_err(|e| {
        let misfit = [
            "the JSON pointer",
            "is not a JSON pointer",
            "invalid escape",
        ];
        if !misfit.iter().any(|one| e.0.contains(one)) {
            return VcError::from(e);
        }
        tracing::error!(
            "{}the ldp_vc mandatory pointers {} do not fit this credential: \
             {}",
            tag(codes::STS_VC_0180),
            json!(mandatory),
            e.0
        );
        VcError::coded(
            "an ldp_vc mandatory pointer does not fit the credential",
            codes::STS_VC_0180,
        )
    })?;
    let check = bbs2023::verify_base_proof(&credential, key.public);
    if check.ok {
        return Ok(credential);
    }
    let why = format!("{} {}", check.detail, pair_works(key));
    Err(not_verified(key.kid, &why))
}

fn issue_legacy(
    unsecured: &Json,
    method: &str,
    created: &str,
    key: Signer<'_>,
) -> VcResult<Json> {
    let mut options = Map::new();
    options.insert("verificationMethod".to_string(), json!(method));
    options.insert("created".to_string(), json!(created));
    let (credential, _) =
        legacy::issue(unsecured, &options, key.secret, key.public)?;
    if !legacy::verify_base(&credential, key.public) {
        return Err(not_verified(key.kid, "it is in the pre-1.1 format."));
    }
    tracing::warn!(
        "{}an ldp_vc credential was issued in the pre-1.1 bbs-2023 format \
         ({}) because {LEGACY} is on in this realm.",
        tag(codes::STS_VC_0183),
        legacy::CRYPTOSUITE
    );
    Ok(credential)
}

/// What a derived proof that verified shows, and the place of each statement.
struct Shown {
    statements: Vec<String>,
    numbers: Vec<u64>,
}

/// What a credential's disclosed statements say of the credential
/// (`ldpFacts()`). Nothing here is trusted until the proof over exactly
/// those statements has verified.
#[derive(Debug, Default, PartialEq)]
struct Said {
    subject: String,
    issuer: String,
    valid_from: String,
    valid_until: String,
    credential_status: Vec<Json>,
}

/// One N-Quads term off the front of `text`, and what follows it.
fn term(text: &str) -> Option<(String, &str)> {
    if let Some(rest) = text.strip_prefix('<') {
        let (iri, rest) = rest.split_once('>')?;
        return Some((iri.to_string(), rest));
    }
    if text.starts_with("_:") {
        let end = text.find(js::is_space).unwrap_or(text.len());
        return (end > 2).then(|| (text[..end].to_string(), &text[end..]));
    }
    let body = text.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((out, &body[at + 1..])),
            '\\' => out.push(match chars.next()?.1 {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'b' => '\u{8}',
                'f' => '\u{c}',
                other => other,
            }),
            other => out.push(other),
        }
    }
    None
}

/// The subject, predicate and object of a statement.
fn triple(line: &str) -> Option<(String, String, String)> {
    let gap = |rest: &str| -> Option<usize> {
        let cut = rest.trim_start_matches(js::is_space);
        (cut.len() < rest.len()).then(|| rest.len() - cut.len())
    };
    let line = line.trim_matches(js::is_space);
    let (subject, rest) = term(line).filter(|_| !line.starts_with('"'))?;
    let rest = &rest[gap(rest)?..];
    let (predicate, rest) = term(rest).filter(|_| rest.starts_with('<'))?;
    let (object, _) = term(&rest[gap(rest)?..])?;
    Some((subject, predicate, object))
}

fn said_by(statements: &[String]) -> Said {
    let mut out = Said::default();
    let mut nodes: Map<String, Json> = Map::new();
    for (subject, predicate, object) in
        statements.iter().filter_map(|line| triple(line))
    {
        let status = predicate.strip_prefix(STATUS_NS);
        let entry = predicate == RDF_TYPE
            && object.strip_prefix(STATUS_NS) == Some(STATUS_ENTRY);
        if status.is_some() || entry {
            let node = nodes
                .entry(subject.clone())
                .or_insert_with(|| json!({ "id": subject }));
            match status {
                Some(name) => node[name] = json!(object),
                None => node["type"] = json!(STATUS_ENTRY),
            }
            continue;
        }
        match predicate.strip_prefix(CRED) {
            Some("credentialSubject")
                if object.starts_with("did:jwk:")
                    || object.starts_with("did:key:") =>
            {
                out.subject = object;
            }
            Some("issuer") => out.issuer = object,
            Some("validFrom") => out.valid_from = object,
            Some("validUntil") => out.valid_until = object,
            _ => {}
        }
    }
    for node in nodes.values() {
        let Some(index) = node.get("statusListIndex") else {
            continue;
        };
        if !truthy(node.get("type")) {
            continue;
        }
        let mut entry = json!({
            "id": node["id"],
            "type": STATUS_ENTRY,
            "statusListIndex": index,
        });
        for name in ["statusPurpose", "statusListCredential"] {
            if let Some(value) = node.get(name) {
                entry[name] = value.clone();
            }
        }
        out.credential_status.push(entry);
    }
    out
}

/// `verifyLdpVc()`.
pub struct LdpVerifier<'a> {
    pub settings: &'a dyn Settings,
    pub policy: &'a dyn SignaturePolicy,
    pub keys: &'a dyn BbsKeys,
    pub now_ms: i64,
}

#[async_trait]
impl LdpPresentations for LdpVerifier<'_> {
    async fn verify(
        &self,
        presentation: &Json,
        transaction: &Transaction,
        audience: &str,
    ) -> (Checks, Facts) {
        let mut checks = Checks::default();
        let mut facts = Facts::empty(Format::LdpVc);
        let Some((held, vp)) = opened(presentation, &mut checks) else {
            return (checks, facts);
        };
        // Refused before any key is used.
        let suite = bbs2023::CRYPTOSUITE;
        if let Some(cause) = self.policy.accept_cause(Surface::Di, suite) {
            tracing::warn!("{}{}", tag(cause.code), cause.message);
            checks.add("Cryptosuite", false, cause.message);
            return (checks, facts);
        }
        let envelope = match vp {
            Some(()) => {
                let listed = js::many(held.get("verifiableCredential"));
                listed.first().copied().unwrap_or(&Json::Null)
            }
            None => &held,
        };
        let generations = match self.keys.generations().await {
            Ok(all) => all,
            Err(e) => {
                checks.add("Issuer key", false, e.message);
                return (checks, facts);
            }
        };
        let before = envelope["disclosedStatements"].is_array()
            || envelope["disclosedIndexes"].is_array()
            || envelope["proof"].is_string();
        let nonce = transaction.nonce.as_bytes();
        let shown = if before {
            self.legacy(envelope, nonce, &generations, &mut checks)
        } else {
            revealed(envelope, nonce, &generations, vp.is_some(), &mut checks)
        };
        let Some(shown) = shown else {
            return (checks, facts);
        };
        for (line, number) in shown.statements.iter().zip(&shown.numbers) {
            let name = format!("statement {number}");
            let line = line.trim_matches(js::is_space);
            facts.claims.insert(name.clone(), json!(line));
            facts.disclosed.push(name);
        }
        let said = said_by(&shown.statements);
        let signs_in = transaction.sign_in.as_ref();
        self.window(&said, signs_in.is_some(), &mut checks);
        if let Some(sign_in) = signs_in {
            let named = match said.issuer.as_str() {
                "" => "(not disclosed)",
                issuer => issuer,
            };
            checks.add(
                "Issuer",
                sign_in.issuers.contains(&said.issuer),
                format!(
                    "the disclosed issuer is \"{named}\"; this realm issues \
                     as {}.",
                    sign_in.issuers.join(" or ")
                ),
            );
        }
        match vp {
            None if signs_in.is_some() => {
                checks.add(
                    "Holder binding",
                    false,
                    "a bare derived proof proves nothing about who presents \
                     it; this request needs a VerifiablePresentation whose \
                     Data Integrity proof is made with the key the \
                     credential names.",
                );
            }
            None => {
                checks.add(
                    "Holder binding",
                    true,
                    "none asked for: this request said \
                     require_cryptographic_holder_binding is false, and a \
                     bare derived proof binds only the nonce.",
                );
            }
            Some(()) => {
                facts.holder_jwk = self.holder(
                    &held,
                    &said.subject,
                    &transaction.nonce,
                    audience,
                    &mut checks,
                );
            }
        }
        facts.sub = said.subject;
        facts.credential_status = said.credential_status;
        facts.valid_from = said.valid_from;
        facts.valid_until = said.valid_until;
        (checks, facts)
    }
}

/// The document presented, and whether it is a VerifiablePresentation.
/// `None` where it holds no derived credential.
fn opened(
    presentation: &Json,
    checks: &mut Checks,
) -> Option<(Json, Option<()>)> {
    let held = match presentation {
        Json::String(text) => match serde_json::from_str(text) {
            Ok(held) => held,
            Err(e) => {
                checks.add(
                    "Format",
                    false,
                    format!(
                        "an ldp_vc presentation here is a bbs-2023 reveal \
                         document, or a VerifiablePresentation carrying one; \
                         this is not JSON: {e}"
                    ),
                );
                return None;
            }
        },
        held => held.clone(),
    };
    let vp = js::many(held.get("type"))
        .iter()
        .any(|one| *one == "VerifiablePresentation")
        .then_some(());
    let carries = match vp {
        Some(()) => js::many(held.get("verifiableCredential"))
            .first()
            .is_some_and(|one| one.is_object()),
        None => held.is_object(),
    };
    if !carries {
        checks.add(
            "Format",
            false,
            match vp {
                Some(()) => {
                    "the VerifiablePresentation carries no derived credential \
                     in verifiableCredential."
                }
                None => {
                    "an ldp_vc presentation here is a bbs-2023 reveal \
                     document, or a VerifiablePresentation carrying one."
                }
            },
        );
        return None;
    }
    Some((held, vp))
}

/// `verifyBbsRevealDocument()`: the issuer key the proof names, the derived
/// proof under that key, and the header it was derived for.
fn revealed(
    document: &Json,
    nonce: &[u8],
    generations: &[BbsGeneration],
    in_presentation: bool,
    checks: &mut Checks,
) -> Option<Shown> {
    let proof = &document["proof"];
    if proof["type"] != PROOF_TYPE
        || proof["cryptosuite"] != bbs2023::CRYPTOSUITE
    {
        let or_null = |name: &str| {
            let value = proof.get(name).filter(|one| truthy(Some(one)));
            value.cloned().unwrap_or(Json::Null)
        };
        checks.add(
            "Format",
            false,
            format!(
                "an ldp_vc presentation here is a credential with an embedded \
                 bbs-2023 DataIntegrityProof; this one's proof is {}.",
                json!([or_null("type"), or_null("cryptosuite")])
            ),
        );
        return None;
    }
    checks.add(
        "Format",
        true,
        format!(
            "a bbs-2023 reveal document (W3C Data Integrity BBS Cryptosuites \
             v1.0){}",
            if in_presentation {
                ", inside a VerifiablePresentation."
            } else {
                ", with no presentation around it."
            }
        ),
    );
    let method = js::or_empty(proof.get("verificationMethod"));
    let named = |one: &&BbsGeneration| {
        !one.kid.is_empty()
            && (method.ends_with(&format!("#{}", one.kid))
                || method.ends_with(&format!("/bbs/keys/{}", one.kid)))
    };
    let Some(key) = generations.iter().find(named) else {
        let shown: String = method.chars().take(200).collect();
        tracing::warn!(
            "{}a bbs-2023 derived proof names the verification method \
             \"{shown}\", which is no BBS key this realm publishes.",
            tag(codes::STS_VC_0184)
        );
        checks.add(
            "Issuer key",
            false,
            format!(
                "the verificationMethod \"{method}\" is none of this realm's \
                 BBS keys, so no issuer this Verifier trusts stands behind \
                 the proof."
            ),
        );
        return None;
    };
    checks.add(
        "Issuer key",
        true,
        format!(
            "the verificationMethod is this realm's BBS key {}.",
            key.kid
        ),
    );
    let verdict = bbs2023::verify_derived_proof(document, &key.public);
    if !verdict.ok {
        tracing::warn!(
            "{}a bbs-2023 derived proof did not verify: {}",
            tag(codes::STS_VC_0186),
            verdict.detail
        );
        let why = format!("does not verify: {}", verdict.detail);
        checks.add("Derived proof", false, why);
        return None;
    }
    checks.add(
        "Derived proof",
        true,
        format!(
            "verifies against this issuer's BBS key over the mandatory \
             statements and exactly the ones revealed: {}",
            verdict.detail
        ),
    );
    let header = verdict.presentation_header.unwrap_or_default();
    let fits = header == nonce || (in_presentation && header.is_empty());
    let detail = match (fits, in_presentation) {
        (true, _) if !header.is_empty() => {
            "is this request's nonce, so the proof was derived for THIS \
             request and cannot be replayed."
        }
        (true, _) => {
            "is empty; the presentation's own proof binds this request's \
             nonce as its challenge."
        }
        (false, true) => "is neither this request's nonce nor empty.",
        (false, false) => {
            "is not this request's nonce, which a derived proof presented on \
             its own must carry: it was derived for another request."
        }
    };
    checks.add("Presentation header", fits, detail);
    if !fits {
        tracing::warn!(
            "{}a bbs-2023 derived proof carries a presentation header that is \
             not this request's nonce.",
            tag(codes::STS_VC_0185)
        );
        return None;
    }
    let numbers = (1..=verdict.statements.len() as u64).collect();
    Some(Shown {
        statements: verdict.statements,
        numbers,
    })
}

/// What a pre-1.1 envelope discloses, where it is one: the proof, and as
/// many places as statements.
fn legacy_parts(envelope: &Json) -> Option<(Vec<u8>, Vec<String>, Vec<u64>)> {
    let proof = node_base64url(envelope["proof"].as_str()?);
    let statements = js::many(envelope.get("disclosedStatements"));
    let statements: Option<Vec<String>> = statements
        .iter()
        .map(|one| one.as_str().map(str::to_string))
        .collect();
    let indexes = js::many(envelope.get("disclosedIndexes"));
    let indexes: Option<Vec<u64>> =
        indexes.iter().map(|one| one.as_u64()).collect();
    Some((proof, statements?, indexes?))
}

impl LdpVerifier<'_> {
    /// `verifyLegacyBbsEnvelope()`.
    fn legacy(
        &self,
        envelope: &Json,
        nonce: &[u8],
        generations: &[BbsGeneration],
        checks: &mut Checks,
    ) -> Option<Shown> {
        if !self.settings.flag(LEGACY) {
            tracing::warn!(
                "{}an ldp_vc presentation in the pre-W3C bbs-2023 format was \
                 refused: this realm accepts only W3C bbs-2023 ({LEGACY} is \
                 off).",
                tag(codes::STS_VC_0181)
            );
            let label = js::or_empty(envelope.get("cryptosuite"));
            let label: String = label.chars().take(40).collect();
            checks.add(
                "Format",
                false,
                format!(
                    "this is the pre-W3C, non-standard bbs-2023 format \
                     iya-sts 1.0 used (disclosed statements beside a raw BBS \
                     proof, here labelled \"{label}\"). This realm accepts \
                     only W3C bbs-2023 (W3C Data Integrity BBS Cryptosuites \
                     v1.0): a reveal document with an embedded proof, derived \
                     from a credential issued since 1.1.0. The holder needs a \
                     new credential."
                ),
            );
            return None;
        }
        let count = |name| js::many(envelope.get(name)).len();
        let shown = count("disclosedStatements");
        let placed = count("disclosedIndexes");
        let parts =
            legacy_parts(envelope).filter(|_| shown > 0 && shown == placed);
        let Some((proof, statements, indexes)) = parts else {
            checks.add(
                "Format",
                false,
                format!(
                    "expected proof, disclosedStatements and disclosedIndexes \
                     of equal length; got {shown} statement(s) and {placed} \
                     index(es)."
                ),
            );
            return None;
        };
        tracing::warn!(
            "{}an ldp_vc presentation in the pre-W3C bbs-2023 format ({}) is \
             being read because {LEGACY} is on in this realm.",
            tag(codes::STS_VC_0182),
            legacy::CRYPTOSUITE
        );
        checks.add(
            "Format",
            true,
            format!(
                "the pre-W3C bbs-2023 format ({}, not the W3C cryptosuite), \
                 disclosing {shown} canonical statement(s); read because this \
                 realm has {LEGACY} on.",
                legacy::CRYPTOSUITE
            ),
        );
        let options = match envelope.get("proofOptions") {
            Some(options) if truthy(Some(options)) => options.clone(),
            _ => json!({}),
        };
        let header = match legacy::header(&options) {
            Ok(header) => header,
            Err(e) => {
                let why = format!("could not be canonicalized: {}", e.0);
                checks.add("Proof options", false, why);
                return None;
            }
        };
        // The key its options name is tried first.
        let named = js::or_empty(options.get("verificationMethod"));
        let mut ordered: Vec<&BbsGeneration> = generations.iter().collect();
        ordered.sort_by_key(|one| !named.contains(&one.kid));
        let places: Option<Vec<usize>> = indexes
            .iter()
            .map(|one| usize::try_from(*one).ok())
            .collect();
        let ok = places.is_some_and(|places| {
            ordered.iter().any(|one| {
                legacy::verify_derived(
                    &one.public,
                    &proof,
                    &header,
                    nonce,
                    &statements,
                    &places,
                )
            })
        });
        checks.add(
            "Derived proof",
            ok,
            if ok {
                "verifies against this issuer's BBS key over exactly the \
                 statements disclosed, and against this request's nonce."
            } else {
                "does not verify. Either it was not derived from a credential \
                 this issuer signed, the statements do not match what was \
                 proved, or it was derived against a different nonce."
            },
        );
        if !ok {
            tracing::warn!(
                "{}a pre-1.1 bbs-2023 envelope did not verify.",
                tag(codes::STS_VC_0186)
            );
            return None;
        }
        Some(Shown {
            statements,
            numbers: indexes.iter().map(|at| at.saturating_add(1)).collect(),
        })
    }

    fn window(&self, said: &Said, signs_in: bool, checks: &mut Checks) {
        let (from, until) = (&said.valid_from, &said.valid_until);
        if from.is_empty() && until.is_empty() && !signs_in {
            return;
        }
        let now_s = self.now_ms.div_euclid(1000);
        let at = |text: &str| js::date_time(text, Zone::Optional);
        let begun = if from.is_empty() {
            !signs_in
        } else {
            at(from).is_some_and(|from| from <= (now_s + 60) * 1000)
        };
        let lasts = if until.is_empty() {
            !signs_in
        } else {
            at(until).is_some_and(|until| until > now_s * 1000)
        };
        let shown = |text: &str| match text {
            "" => "(not disclosed)".to_string(),
            text => text.to_string(),
        };
        checks.add(
            "Validity window",
            begun && lasts,
            format!(
                "validFrom {}, validUntil {}, now {now_s}.{}",
                shown(from),
                shown(until),
                if signs_in {
                    " A sign-in asks for both."
                } else {
                    ""
                }
            ),
        );
    }

    /// The holder's proof over the whole presentation, by the key the
    /// credential names as its subject. Answers that key.
    fn holder(
        &self,
        vp: &Json,
        subject: &str,
        nonce: &str,
        audience: &str,
        checks: &mut Checks,
    ) -> Option<Json> {
        let max_age_s = self.settings.number("oid4vp.kbMaxAgeS");
        let report = verify_proof(
            vp,
            &Expectations {
                purpose: "authentication",
                challenge: Expected::Is(nonce),
                domain: Expected::Is(audience),
                cryptosuites: None,
                created_required: true,
                max_age_s: (max_age_s != 0).then_some(max_age_s),
                clock_skew_s: self.settings.number("oauth2.clockSkewS"),
                now_ms: self.now_ms,
                resolve: None,
                policy: self.policy,
            },
        );
        checks.extend_named("Holder proof — ", &report.checks);
        let named = if subject.is_empty() {
            None
        } else {
            resolve_verification_method(subject).ok().map(|one| one.jwk)
        };
        let print = |jwk: &Option<Json>| jwk.as_ref().and_then(thumbprint);
        let same =
            print(&named).is_some() && print(&named) == print(&report.jwk);
        let by = match report.controller.as_str() {
            "" => "no key",
            controller => controller,
        };
        checks.add(
            "Holder binding",
            report.ok() && same,
            if subject.is_empty() {
                "the credentialSubject statement was not disclosed, so \
                 nothing says which key may present this credential."
                    .to_string()
            } else if same {
                format!(
                    "the presentation is proved by {subject}, the key the \
                     credential names as its subject."
                )
            } else {
                format!(
                    "the presentation is proved by {by}, and the credential \
                     names {subject}."
                )
            },
        );
        named.filter(|_| same)
    }
}
