// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CERTIFICATE AN OPERATOR UPLOADS in place of a key pair issued here
//! (`pki.js`'s `registerCertificate()`): the application or the person keeps
//! the private key, and what is registered is the certificate and the
//! authorities above it.
//!
//! A certificate of this realm's may arrive alone. Any other brings its
//! WHOLE chain, up to a self-signed root: a registration that cannot say who
//! vouched for its key cannot be checked for revocation either. A path that
//! ends at this service's own Root is never "external", because every realm
//! shares that Root: it is held to [`RealmChains::verify_leaf`], or one
//! realm's key pair could be registered in another.

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use sts_pki::fields::{certificate_facts, CertificateFacts};

use super::*;
use crate::revocation::registered::Material;

const PERSON: &str = "urn:sts:person:";
const SERVICE_ACCOUNT: &str = "urn:sts:sa:";
const APPLICATION: &str = "urn:sts:application:";

/// What was uploaded, and whose key it is to be.
#[derive(Debug, Clone, Default)]
pub struct Upload {
    /// The PEM text of the leaf; the chain may follow it.
    pub certificate: String,
    pub chain: String,
    pub identifier: String,
    /// `person` or `application`.
    pub holder: &'static str,
    /// `jwt` or `saml`.
    pub purpose: &'static str,
    /// Whether the person is a service account NOW, by their entry.
    pub service_account: bool,
}

/// `record.revocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Asked {
    pub status: String,
    pub policy: String,
}

/// A certificate that holds.
#[derive(Debug, Clone)]
pub struct Uploaded {
    /// `uploaded-realm-ca` or `uploaded-external-ca`.
    pub source: &'static str,
    pub certificate_pem: String,
    /// Above the leaf. An external root is stored with its chain, because
    /// nobody else holds it; this service's Root is handed out separately.
    pub chain_pem: Vec<String>,
    /// The whole path above the leaf, by subject.
    pub chain_subjects: Vec<String>,
    pub issuer: String,
    pub revocation: Option<Asked>,
}

/// Why nothing was registered.
pub type Refused = (ErrorCode, String);

/// `pemBlocksOf()`: the label and text of every PEM block, in order.
fn pem_blocks(text: &str) -> Vec<(String, String)> {
    // The `regex` crate has no back-reference: the end line is compared.
    static BEGIN: OnceLock<Option<Regex>> = OnceLock::new();
    let begin = BEGIN
        .get_or_init(|| Regex::new("-----BEGIN ([A-Z0-9 ]+)-----").ok())
        .as_ref();
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(found) = begin.and_then(|r| r.captures(rest)) {
        let (Some(whole), Some(label)) = (found.get(0), found.get(1)) else {
            break;
        };
        let end = format!("-----END {}-----", label.as_str());
        let Some(at) = rest[whole.end()..].find(&end) else {
            rest = &rest[whole.end()..];
            continue;
        };
        let stop = whole.end() + at + end.len();
        out.push((
            label.as_str().to_string(),
            rest[whole.start()..stop].to_string(),
        ));
        rest = &rest[stop..];
    }
    out
}

fn issuer_line(held: &Held) -> String {
    held.issuer.replace('\n', ", ")
}

/// `uploadedKeyProblem()`: a key the profile's verifier cannot check would
/// register and then fail every assertion it signs.
fn key_problem(facts: &CertificateFacts, purpose: &str) -> Option<String> {
    let saml = purpose == "saml";
    let accepted = if saml {
        "an RSA key of at least 2048 bits, or an ECDSA, EdDSA, DSA, ML-DSA or \
         SLH-DSA key"
    } else {
        "an RSA key of at least 2048 bits, an ECDSA key on P-256, P-384, \
         P-521 or secp256k1, or an Ed25519 key"
    };
    let kind = facts.key_alg.as_str();
    let curve = facts.curve.as_str();
    let what = match kind {
        "rsa" if facts.key_bits >= 2048 => return None,
        "rsa" => {
            return Some(format!(
                "The certificate carries a {}-bit RSA key. This service \
                 accepts {accepted}.",
                facts.key_bits
            ))
        }
        "ec" | "ed25519" | "ed448" | "dsa" | "rsa-pss" if saml => return None,
        "" if saml && pq_x509::alg_for_oid(&facts.spki_oid).is_some() => {
            return None
        }
        "ed25519" => return None,
        "ec" if ["prime256v1", "secp384r1", "secp521r1", "secp256k1"]
            .contains(&curve) =>
        {
            return None
        }
        "ec" => format!("an ECDSA key on \"{curve}\""),
        "" => format!("a \"{}\" key", facts.spki_oid),
        other => format!("a \"{other}\" key"),
    };
    let verifier = if saml { "XML Signature" } else { "JWS" };
    Some(format!(
        "The certificate carries {what}, which the {verifier} verifier behind \
         this profile cannot check. This service accepts {accepted}."
    ))
}

/// What the names in a certificate of this realm's stop it from being
/// registered for. A key pair is ONE holder's: a person's registered for an
/// application would let that person speak for others, and anybody else's
/// registered for a person would let its holder assert as them. One
/// application's moved to another is an operator's own decision.
fn name_problem(uris: &[String], upload: &Upload) -> Option<Refused> {
    let person_named = |uri: &str| -> Option<String> {
        [PERSON, SERVICE_ACCOUNT]
            .iter()
            .find_map(|prefix| uri.strip_prefix(prefix))
            .filter(|name| !name.is_empty())
            .map(str::to_string)
    };
    let named: Vec<&String> = uris
        .iter()
        .filter(|uri| {
            person_named(uri).is_some()
                || uri
                    .strip_prefix(APPLICATION)
                    .is_some_and(|name| !name.is_empty())
        })
        .collect();
    let who = &upload.identifier;
    let person = upload.holder == "person";
    let widens = if person {
        !named.is_empty()
            && !named
                .iter()
                .any(|uri| person_named(uri).as_ref() == Some(who))
    } else {
        named.iter().any(|uri| person_named(uri).is_some())
    };
    let prefix = if person { PERSON } else { APPLICATION };
    if widens {
        let names: Vec<String> =
            named.iter().map(|uri| format!("\"{uri}\"")).collect();
        return Some((
            codes::STS_PKI_0155,
            format!(
                "The certificate was issued by this realm's certificate \
                 authority to {}, and it is being registered for \
                 \"{prefix}{who}\". A certificate this service issued says in \
                 its subjectAltName who it belongs to, and the token endpoint \
                 reads that name; {} Issue a key pair to this {} instead.",
                names.join(" and "),
                if person {
                    "a person's key pair is that one person's credential, and \
                     registering somebody else's would let its holder assert \
                     as them."
                } else {
                    "a person's certificate registered for an application \
                     would let that person speak for others."
                },
                upload.holder
            ),
        ));
    }
    let as_service = named.iter().any(|uri| uri.starts_with(SERVICE_ACCOUNT));
    if person && as_service && !upload.service_account {
        return Some((
            codes::STS_PKI_0277,
            format!(
                "The certificate was issued by this realm's certificate \
                 authority as a SERVICE ACCOUNT's ({SERVICE_ACCOUNT}{who}), \
                 and \"{who}\" is not a service account in this realm. This \
                 service writes that name only for a service account, so a \
                 person who is not one cannot hold such a certificate."
            ),
        ));
    }
    None
}

/// The certificates of an upload, each once, the leaf first.
fn read_upload(upload: &Upload) -> Result<Vec<Link>, Refused> {
    let given = pem_blocks(&upload.certificate);
    let none_given = given.is_empty();
    let mut blocks = given;
    blocks.extend(pem_blocks(&upload.chain));
    // By name: dropping it would say nothing to somebody who has just
    // pasted a private key into a form.
    if let Some((label, _)) = blocks
        .iter()
        .find(|(label, _)| label.contains("PRIVATE KEY"))
    {
        return Err((
            codes::STS_PKI_0141,
            format!(
                "The upload carries a \"{label}\" block. Uploading replaces \
                 the key pair with a CERTIFICATE — the {} keeps its own \
                 private key and this service never holds it — so nothing was \
                 stored. If that key was pasted here by mistake, treat it as \
                 exposed.",
                upload.holder
            ),
        ));
    }
    if let Some((label, _)) =
        blocks.iter().find(|(label, _)| label != "CERTIFICATE")
    {
        return Err((
            codes::STS_PKI_0142,
            format!(
                "The upload carries a \"{label}\" block, and only CERTIFICATE \
                 blocks are read: the leaf first, then the chain above it."
            ),
        ));
    }
    if none_given {
        return Err((
            codes::STS_PKI_0142,
            "No PEM certificate was uploaded. Paste the leaf as \
             \"-----BEGIN CERTIFICATE-----\" and the chain above it in the \
             same form."
                .into(),
        ));
    }
    let mut out: Vec<Link> = Vec::new();
    for (at, (_, block)) in blocks.iter().enumerate() {
        let Some(link) = Link::read(&Cert::Text(block.clone())) else {
            return Err((
                codes::STS_PKI_0143,
                format!(
                    "Certificate {} of {} in the upload could not be read: it \
                     is not an X.509 certificate.",
                    at + 1,
                    blocks.len()
                ),
            ));
        };
        if !out.iter().any(|had| had.held.der == link.held.der) {
            out.push(link);
        }
    }
    Ok(out)
}

impl RealmChains {
    /// What stops the first certificate being an assertion signer's.
    fn leaf_problem(&self, leaf: &Link, upload: &Upload) -> Option<Refused> {
        let subject = leaf.held.subject_line();
        if leaf.held.is_ca() {
            return Some((
                codes::STS_PKI_0144,
                format!(
                    "The first certificate, \"{subject}\", is a certificate \
                     authority (basicConstraints cA=TRUE). The key pair an \
                     assertion is signed with is a LEAF; put the {}'s own \
                     certificate first and its issuers after it.",
                    upload.holder
                ),
            ));
        }
        let Ok(facts) = certificate_facts(&leaf.held.der) else {
            return Some((
                codes::STS_PKI_0143,
                format!("The certificate \"{subject}\" could not be read."),
            ));
        };
        if !leaf.held.valid_at(self.clock.now_ms(), 0) {
            return Some((
                codes::STS_PKI_0145,
                format!(
                    "The certificate \"{subject}\" is valid from {} to {}, \
                     and it is not valid now. A key pair registered outside \
                     its validity would verify nothing.",
                    facts.valid_from, facts.valid_to
                ),
            ));
        }
        if let Some(why) = key_problem(&facts, upload.purpose) {
            return Some((codes::STS_PKI_0146, why));
        }
        if !leaf.self_signed() {
            return None;
        }
        let instead = if upload.holder == "person" {
            ". A person has no by-value registration, so a self-signed key \
             cannot be used for one."
                .to_string()
        } else {
            format!(
                " — or register a self-signed key by value on {}.",
                if upload.purpose == "saml" {
                    "oauthSamlAssertionSigningCertificate"
                } else {
                    "oauthJwks"
                }
            )
        };
        Some((
            codes::STS_PKI_0147,
            format!(
                "The certificate \"{subject}\" is self-signed, so no \
                 certificate authority vouches for it and there is no chain \
                 to check. Upload a certificate issued by this realm's \
                 certificate authority or by another one, with that \
                 authority's chain{instead}"
            ),
        ))
    }

    /// `registerCertificate()`, up to what is written down.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn register(&self, upload: &Upload) -> Result<Uploaded, Refused> {
        let id = self.rules.realm_id(None);
        let mut parsed = read_upload(upload)?;
        let leaf = parsed.remove(0);
        if let Some(refused) = self.leaf_problem(&leaf, upload) {
            return Err(refused);
        }
        let subject = leaf.held.subject_line();
        let above: Vec<Arc<Held>> =
            parsed.iter().map(|one| one.held.clone()).collect();
        let mut candidates = parsed;
        candidates.extend(self.tiers(&id).into_iter().map(Link::of));
        // Built by ISSUER, as the path is every time the key is used, and
        // not by the order things were pasted in.
        let path = path_by_issuer(leaf, candidates);
        let Some(top) = path.last().filter(|_| path.len() > 1) else {
            return Err(incomplete(path.last(), &subject));
        };
        if !top.self_signed() {
            return Err(incomplete(Some(top), &subject));
        }
        let unused = above
            .iter()
            .find(|had| !path.iter().any(|one| one.held.der == had.der));
        if let Some(unused) = unused {
            return Err((
                codes::STS_PKI_0148,
                format!(
                    "The certificate \"{}\" was uploaded and is not on the \
                     path from \"{subject}\" to its root. Upload the leaf and \
                     exactly the chain above it, so that what is stored is \
                     the path that was checked.",
                    unused.subject_line()
                ),
            ));
        }
        let root = self.own.root_pem().and_then(|pem| der_of_pem(&pem));
        let ours = root.as_ref() == Some(&top.held.der);
        let (source, revocation) = if ours {
            ("uploaded-realm-ca", self.of_this_realm(&id, &path, upload)?)
        } else {
            ("uploaded-external-ca", self.external(&path, upload).await?)
        };
        let stored = path.len() - usize::from(ours);
        let leaf = &path[0].held;
        Ok(Uploaded {
            source,
            certificate_pem: pem(&leaf.der),
            chain_pem: path[1..stored]
                .iter()
                .map(|one| pem(&one.held.der))
                .collect(),
            chain_subjects: path[1..]
                .iter()
                .map(|one| one.held.subject_line())
                .collect(),
            issuer: issuer_line(leaf),
            revocation: revocation.map(|asked| Asked {
                status: asked.status.as_str().to_string(),
                policy: asked.policy,
            }),
        })
    }

    /// A path to this service's Root: this realm's, and naming nobody else.
    fn of_this_realm(
        &self,
        id: &str,
        path: &[Link],
        upload: &Upload,
    ) -> Result<Option<Verdict>, Refused> {
        let above: Vec<Cert> = path[1..]
            .iter()
            .map(|one| Cert::Der(one.held.der.clone()))
            .collect();
        let leaf = &path[0].held.der;
        let verdict =
            self.verify_leaf(Some(id), &Cert::Der(leaf.clone()), &above, true);
        if !verdict.ok {
            return Err((
                verdict.code.unwrap_or(codes::STS_PKI_0149),
                format!(
                    "The certificate chains to this service's own Root CA and \
                     was refused: {}",
                    verdict.why
                ),
            ));
        }
        let facts = certificate_facts(leaf)
            .map_err(|e| (codes::STS_PKI_0143, e.to_string()))?;
        match name_problem(&facts.san.uri, upload) {
            Some(refused) => Err(refused),
            None => Ok(verdict.revocation.map(|asked| *asked)),
        }
    }

    /// Another authority's: every link, every issuer's right to issue, the
    /// leaf's right to sign, and what would refuse its first assertion.
    async fn external(
        &self,
        path: &[Link],
        upload: &Upload,
    ) -> Result<Option<Verdict>, Refused> {
        let ders: Vec<Vec<u8>> =
            path.iter().map(|one| one.held.der.clone()).collect();
        let subject = |at: usize| {
            path.get(at)
                .map(|one| one.held.subject_line())
                .unwrap_or_default()
        };
        let links = self.links_of(&ders).map_err(|why| {
            let why = why.trim_end_matches('.');
            (
                codes::STS_PKI_0143,
                format!("The chain could not be read: {why}."),
            )
        })?;
        if let Some(broken) = links.iter().find_map(link_problem) {
            return Err((
                codes::STS_PKI_0150,
                format!("The chain does not verify: {broken}."),
            ));
        }
        if let Some((problem, entries)) =
            authority_problem(&ders, &self.rules.path_rules())
        {
            return Err((
                authority_code(problem.check, codes::STS_PKI_0151),
                authority_sentence(&problem, &entries, &subject(problem.index)),
            ));
        }
        // Another authority may issue a classical leaf under a hybrid key,
        // and may not issue one whose second signature fails.
        if let Some(refused) =
            alternative_problem(&ders, &links, false, subject)
        {
            return Err(refused);
        }
        if let Some(why) = signer_problem(&ders[0], &links, false, &subject(0))
        {
            return Err((codes::STS_PKI_0146, why));
        }
        let asked = self
            .revocation
            .registered_verdict_for(&Material {
                certificate: Some(Cert::Der(ders[0].clone())),
                chain: ders[1..].iter().cloned().map(Cert::Der).collect(),
                source: format!(
                    "the certificate uploaded for \"{}\"",
                    upload.identifier
                ),
            })
            .await
            .map_err(|fault| (codes::STS_PKI_0152, fault.to_string()))?;
        if asked.refused {
            return Err((
                asked.code.unwrap_or(codes::STS_PKI_0152),
                format!(
                    "The chain verifies and was REFUSED ON REVOCATION: {}",
                    asked.why
                ),
            ));
        }
        Ok(Some(asked))
    }
}

fn incomplete(top: Option<&Link>, leaf: &str) -> Refused {
    let (subject, issuer) = match top {
        Some(top) => (top.held.subject_line(), issuer_line(&top.held)),
        None => (leaf.to_string(), String::new()),
    };
    (
        codes::STS_PKI_0147,
        format!(
            "The chain is incomplete: nothing uploaded issued \"{subject}\" \
             (its issuer is \"{issuer}\"). A certificate from a certificate \
             authority other than this realm's must be uploaded with its \
             WHOLE chain — every intermediate and the self-signed root — so \
             that this service can verify who vouched for the key and check \
             every list that could revoke it."
        ),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn upload(holder: &'static str, service_account: bool) -> Upload {
        Upload {
            identifier: "one".into(),
            holder,
            purpose: "jwt",
            service_account,
            ..Upload::default()
        }
    }

    #[test]
    fn a_certificate_of_this_realms_is_registered_for_whom_it_names() {
        let said = |uri: &str, to: &Upload| {
            name_problem(&[uri.to_string()], to).map(|(code, _)| code)
        };
        let (person, app) =
            (upload("person", false), upload("application", false));
        assert_eq!(said("urn:sts:person:one", &person), None);
        assert_eq!(said("https://elsewhere.example", &person), None);
        let widens = Some(codes::STS_PKI_0155);
        assert_eq!(said("urn:sts:person:two", &person), widens);
        assert_eq!(said("urn:sts:application:one", &person), widens);
        assert_eq!(said("urn:sts:person:one", &app), widens);
        assert_eq!(said("urn:sts:sa:one", &app), widens);
        assert_eq!(said("urn:sts:application:two", &app), None);
        assert_eq!(said("urn:sts:sa:one", &person), Some(codes::STS_PKI_0277));
        assert_eq!(said("urn:sts:sa:one", &upload("person", true)), None);
    }

    #[test]
    fn what_is_not_a_certificate_is_refused_by_name() {
        let said = |certificate: &str, chain: &str| {
            let given = Upload {
                certificate: certificate.into(),
                chain: chain.into(),
                ..upload("application", false)
            };
            read_upload(&given).map(|all| all.len()).unwrap_err().0
        };
        let block = |label: &str| {
            format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n")
        };
        assert_eq!(said("", ""), codes::STS_PKI_0142);
        assert_eq!(said("AAAA", ""), codes::STS_PKI_0142);
        assert_eq!(said(&block("X509 CRL"), ""), codes::STS_PKI_0142);
        assert_eq!(said(&block("CERTIFICATE"), ""), codes::STS_PKI_0143);
        let key = block("EC PRIVATE KEY");
        assert_eq!(said(&block("CERTIFICATE"), &key), codes::STS_PKI_0141);
        assert_eq!(said(&key, ""), codes::STS_PKI_0141);
    }
}
