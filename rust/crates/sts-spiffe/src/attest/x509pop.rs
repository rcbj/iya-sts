// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `x509pop` (`spiffe/spiffe_attestor_x509pop.ts`): a certificate chaining
//! to the realm's anchors — or to its own SPIFFE bundle, in `spiffe` mode —
//! and a signature over both sides' nonces with its key. RSA and ECDSA are
//! SPIRE's; a post-quantum key is challenged with `pqc_signature`, which a
//! stock agent never sees.

use std::sync::Arc;

use async_trait::async_trait;
use num_bigint::BigUint;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::jws_alg::Hash;
use sts_crypto::raw_sig::{
    ecdsa_integers_to_p1363, public_key_from_spki, verify_raw_signature,
    DescribedKey, EcdsaEncoding, RawFamily, RawHash, RawScheme,
};
use sts_pki::fields::{certificate_facts, CertificateFacts};
use sts_pki::foreign::{certificate_bundle, rsa_key_bits};
use sts_pki::path::entry::name_lines;
use sts_pki::path::Entry;
use sts_pki::x509::Certificate;
use url::Url;

use super::{
    agent_from, base64, bytes_of, object, selectors, template_of, Attested,
    Context, NodeAttestor, Refusal, Status,
};
use crate::agent_path::AgentPathTemplate;
use crate::js;
use crate::ports::{list, number, on, text, PathAsk, Random, Settings, Trust};

const NONCE_LENGTH: usize = 32;

/// `X509popAttestor`.
pub struct X509pop {
    pub settings: Arc<dyn Settings>,
    pub random: Arc<dyn Random>,
    pub trust: Arc<dyn Trust>,
}

struct Rules {
    /// `spiffe` mode: the realm's own bundle is what is trusted.
    spiffe: bool,
    roots: Vec<Vec<u8>>,
    template: AgentPathTemplate,
    group: Option<AgentPathTemplate>,
    allowed_groups: Vec<String>,
}

impl X509pop {
    fn rules(&self) -> Result<Rules, String> {
        let s = &*self.settings;
        let spiffe = match text(s, "spiffe.x509popMode").as_str() {
            "" | "external_pki" => false,
            // Any other word is `spiffe`, as Node reads it.
            _ => true,
        };
        let pems = self
            .trust
            .configured_pems("spiffe-attestation-x509pop")
            .join("\n");
        let group = text(s, "spiffe.x509popGroupTemplate");
        let allowed_groups = list(s, "spiffe.x509popAllowedGroups");
        if spiffe && !js::trim(&pems).is_empty() {
            return Err(
                "spiffe.x509popCaBundle cannot be used in spiffe mode".into()
            );
        }
        if !group.is_empty() && allowed_groups.is_empty() {
            return Err("spiffe.x509popAllowedGroups must be set when \
                        spiffe.x509popGroupTemplate is"
                .into());
        }
        if group.is_empty() && !allowed_groups.is_empty() {
            return Err("spiffe.x509popGroupTemplate must be set when \
                        spiffe.x509popAllowedGroups is"
                .into());
        }
        let roots = if spiffe {
            self.trust.bundle_anchors()?
        } else {
            let (roots, _) = certificate_bundle(&pems);
            if roots.is_empty() {
                return Err(
                    "spiffe.x509popCaBundle holds no certificate".into()
                );
            }
            roots.into_iter().map(|one| one.der).collect()
        };
        let or = if spiffe {
            "/{{ .PluginName }}/{{ .SVIDPathTrimmed }}"
        } else {
            "/{{ .PluginName }}/{{ .Fingerprint }}"
        };
        let no_parse = |why| format!("a template does not parse: {why}");
        let template = text(s, "spiffe.x509popAgentPathTemplate");
        Ok(Rules {
            spiffe,
            roots,
            template: template_of(&template, or).map_err(no_parse)?,
            group: (!group.is_empty())
                .then(|| AgentPathTemplate::parse(&group))
                .transpose()
                .map_err(no_parse)?,
            allowed_groups,
        })
    }

    /// The certificates of the payload, leaf first, each readable and none
    /// with an RSA key above the realm's limit.
    fn certificates(&self, payload: &[u8]) -> Result<Vec<Vec<u8>>, Refusal> {
        let bad = |code, why: String| {
            Refusal::new(code, Status::InvalidArgument, why)
        };
        let certificates = object(payload)
            .and_then(|data| {
                let list = data["certificates"].as_array()?;
                list.iter().map(bytes_of).collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| {
                bad(
                    codes::STS_SPIFFE_0086,
                    "failed to unmarshal data: an x509pop payload is \
                     {\"certificates\": [<base64 DER>, …]}, leaf first"
                        .into(),
                )
            })?;
        if certificates.is_empty() {
            return Err(bad(
                codes::STS_SPIFFE_0086,
                "no certificate to attest".into(),
            ));
        }
        let most = number(&*self.settings, "spiffe.x509popMaxIntermediates");
        if certificates.len() as i64 - 1 > most {
            return Err(bad(
                codes::STS_SPIFFE_0087,
                "too many intermediate certificates".into(),
            ));
        }
        let max_rsa = number(&*self.settings, "spiffe.x509popMaxRsaKeySize");
        for (i, der) in certificates.iter().enumerate() {
            let entry = Entry::from_der(der).ok_or_else(|| {
                let which = match i {
                    0 => "leaf certificate".to_string(),
                    _ => format!("intermediate certificate {}", i - 1),
                };
                bad(codes::STS_SPIFFE_0086, format!("unable to parse {which}"))
            })?;
            if i64::from(rsa_key_bits(&entry)) > max_rsa {
                let which = match i {
                    0 => "leaf certificate".to_string(),
                    _ => format!("intermediate certificate {}", i - 1),
                };
                return Err(bad(
                    codes::STS_SPIFFE_0088,
                    format!("{which} key size too large"),
                ));
            }
        }
        Ok(certificates)
    }

    /// The path of the leaf's SVID beneath `spiffe.x509popSpiffePrefix`.
    fn svid_path(&self, facts: &CertificateFacts) -> Result<String, Refusal> {
        let denied = |why: &str| {
            Refusal::new(codes::STS_SPIFFE_0094, Status::PermissionDenied, why)
        };
        let uri = facts
            .san
            .uri
            .iter()
            .find(|uri| uri.starts_with("spiffe://"))
            .and_then(|uri| Url::parse(uri).ok())
            .ok_or_else(|| denied("valid SVID x509 cert not found"))?;
        let mut prefix = text(&*self.settings, "spiffe.x509popSpiffePrefix");
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        uri.path()
            .strip_prefix(prefix.as_str())
            .map(str::to_string)
            .ok_or_else(|| denied("x509 cert doesnt match SVID prefix"))
    }
}

/// `verifyResponse()`: whether the key signed both nonces.
///
/// CPU work: one signature verification; a post-quantum one is the slowest.
fn verify_response(key: &DescribedKey, nonce: &[u8], response: &Json) -> bool {
    let member = &response[match key.kind {
        "rsa" => "rsa_signature",
        "ec" => "ecdsa_signature",
        _ => "pqc_signature",
    }];
    let Some(theirs) =
        bytes_of(&member["nonce"]).filter(|n| n.len() == NONCE_LENGTH)
    else {
        return false;
    };
    let both = [nonce, &theirs].concat();
    let part = |name: &str| bytes_of(&member[name]).unwrap_or_default();
    match key.kind {
        "rsa" => verify_raw_signature(
            &RawScheme::new(RawFamily::RsaPss, Some(RawHash::Sha256)),
            key,
            &both,
            &part("signature"),
        ),
        "ec" => ecdsa_integers_to_p1363(&key.curve, &part("r"), &part("s"))
            .is_some_and(|raw| {
                let scheme =
                    RawScheme::new(RawFamily::Ecdsa, Some(RawHash::Sha256))
                        .with_encoding(EcdsaEncoding::P1363);
                verify_raw_signature(&scheme, key, &both, &raw)
            }),
        _ => verify_raw_signature(
            &RawScheme::new(RawFamily::PostQuantum, None),
            key,
            &Hash::Sha256.digest(&both),
            &part("signature"),
        ),
    }
}

/// `pkixName()`: a name as Go's `pkix.Name`, for a template.
fn pkix_name(name_der: &[u8]) -> Json {
    let mut out = json!({ "Country": [], "Organization": [],
        "OrganizationalUnit": [], "Locality": [], "Province": [],
        "StreetAddress": [], "PostalCode": [], "SerialNumber": "",
        "CommonName": "" });
    for line in name_lines(name_der) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let member = match key {
            "CN" => {
                out["CommonName"] = json!(value);
                continue;
            }
            "serialNumber" => {
                out["SerialNumber"] = json!(value);
                continue;
            }
            "C" => "Country",
            "O" => "Organization",
            "OU" => "OrganizationalUnit",
            "L" => "Locality",
            "ST" => "Province",
            "street" => "StreetAddress",
            "postalCode" => "PostalCode",
            _ => continue,
        };
        if let Some(list) = out[member].as_array_mut() {
            list.push(json!(value));
        }
    }
    out
}

/// The `x509pop://<trust domain>/key/value…` URIs of a leaf, by key.
fn san_selectors(
    facts: &CertificateFacts,
    trust_domain: &str,
) -> Result<Map<String, Json>, String> {
    let prefix = format!("x509pop://{trust_domain}/");
    let mut out = Map::new();
    for uri in facts.san.uri.iter().filter(|u| u.starts_with(&prefix)) {
        let url = Url::parse(uri).map_err(|e| e.to_string())?;
        match url.path().trim_matches('/').split_once('/') {
            Some((key, rest)) => {
                out.insert(key.to_string(), json!(rest));
            }
            None => tracing::warn!(
                "spiffe: cannot extract x509pop san selectors from {uri}"
            ),
        }
    }
    Ok(out)
}

#[async_trait]
impl NodeAttestor for X509pop {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "x509pop"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "An X.509 certificate chaining to the realm's x509pop anchors (or its \
         own SPIFFE bundle, in spiffe mode), and a signature over a fresh \
         challenge with its key — RSA, ECDSA or a post-quantum key."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let rules = self.rules().map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!("x509pop is not configured in this realm: {why}."),
            )
        })?;
        let certificates = self.certificates(ctx.payload)?;
        let chain = self
            .trust
            .path(
                &certificates[0],
                &certificates[1..],
                &rules.roots,
                PathAsk::default(),
            )
            .await
            .map_err(|why| {
                Refusal::new(
                    codes::STS_SPIFFE_0089,
                    Status::PermissionDenied,
                    format!("certificate verification failed: {why}"),
                )
            })?;
        // What is read from here on is the certificate the path was built
        // for.
        let unreadable = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0092, Status::Internal, why)
        };
        let leaf = Certificate::from_der(&certificates[0])
            .map_err(|e| unreadable(e.to_string()))?;
        let facts = certificate_facts(&certificates[0]).map_err(unreadable)?;
        if on(&*self.settings, "spiffe.x509popVerifyClientIp") {
            if ctx.client_ip.is_empty() {
                return Err(Refusal::new(
                    codes::STS_SPIFFE_0091,
                    Status::Internal,
                    "client IP not available for verification",
                ));
            }
            if !facts.san.ip.iter().any(|ip| ip == ctx.client_ip) {
                return Err(Refusal::new(
                    codes::STS_SPIFFE_0090,
                    Status::PermissionDenied,
                    format!(
                        "client IP {} does not match any certificate IP SAN",
                        ctx.client_ip
                    ),
                ));
            }
        }
        let signs = facts
            .key_usage
            .as_ref()
            .is_some_and(|usage| usage.contains(&"digitalSignature"));
        if !signs {
            return Err(unreadable(
                "unable to generate challenge: certificate not intended for \
                 digital signature use"
                    .into(),
            ));
        }
        let key = public_key_from_spki(&leaf.spki);
        let pq = key.pq_algorithm.unwrap_or("");
        let failed = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0092, Status::Internal, why)
        };
        let nonce = self.random.bytes(NONCE_LENGTH).map_err(failed)?;
        let sent = base64(&nonce);
        let (challenge, name) = match key.kind {
            "rsa" => (
                json!({ "rsa_signature": { "nonce": sent },
                        "ecdsa_signature": null }),
                "RSA",
            ),
            "ec" => (
                json!({ "rsa_signature": null,
                        "ecdsa_signature": { "nonce": sent } }),
                "ECDSA",
            ),
            "pq" => (
                json!({ "rsa_signature": null, "ecdsa_signature": null,
                        "pqc_signature": { "nonce": sent,
                                           "algorithm": pq } }),
                pq,
            ),
            other => {
                return Err(failed(format!(
                    "unable to generate challenge: unsupported public key \
                     type {}",
                    if other.is_empty() { "unknown" } else { other }
                )))
            }
        };
        let answer = ctx
            .conversation
            .challenge(challenge.to_string().into_bytes())
            .await?;
        let response = object(&answer).ok_or_else(|| {
            Refusal::new(
                codes::STS_SPIFFE_0086,
                Status::InvalidArgument,
                "unable to unmarshal challenge response",
            )
        })?;
        if !verify_response(&key, &nonce, &response) {
            return Err(Refusal::new(
                codes::STS_SPIFFE_0093,
                Status::PermissionDenied,
                format!(
                    "challenge response verification failed: {name} signature \
                     verify failed"
                ),
            ));
        }
        let svid_path = if rules.spiffe {
            self.svid_path(&facts)?
        } else {
            String::new()
        };
        let no_id = || {
            Refusal::new(
                codes::STS_SPIFFE_0095,
                Status::Internal,
                "failed to make spiffe id from the agent path template",
            )
        };
        let sans =
            san_selectors(&facts, ctx.trust_domain).map_err(|_| no_id())?;
        let fingerprint = |der: &[u8]| {
            sts_pki::der::hex(&sts_crypto::content_hash::sha1(der))
        };
        let serial_number = BigUint::from_bytes_be(&leaf.serial);
        // Whole octets, without the sign's.
        let serial = sts_pki::der::hex(&serial_number.to_bytes_be());
        let subject = pkix_name(&leaf.subject_der);
        let data = json!({
            "PluginName": self.kind(),
            "TrustDomain": ctx.trust_domain,
            "Fingerprint": fingerprint(&leaf.der),
            "SerialNumberHex": serial,
            "SVIDPathTrimmed": svid_path,
            "URISanSelectors": sans,
            "Subject": subject,
            "Issuer": pkix_name(&leaf.issuer_der),
            "SerialNumber": serial_number.to_string(),
            "DNSNames": facts.san.dns,
            "EmailAddresses": facts.san.email,
            "IPAddresses": facts.san.ip,
            "URIs": facts.san.uri,
        });
        let agent_id = agent_from(&rules.template, ctx.trust_domain, &data)
            .ok_or_else(no_id)?;
        let mut values = Vec::new();
        let cn = js::text_or_empty(&subject["CommonName"]);
        if !cn.is_empty() {
            values.push(format!("subject:cn:{cn}"));
        }
        for one in chain.iter().skip(1) {
            values.push(format!("ca:fingerprint:{}", fingerprint(one)));
        }
        values.push(format!("serialnumber:{serial}"));
        for (key, value) in &sans {
            values.push(format!("san:{key}:{}", js::string(Some(value))));
        }
        if let Some(template) = &rules.group {
            match template.execute(&data) {
                Ok(group) => {
                    let group = js::trim(&group).to_string();
                    if !group.is_empty()
                        && rules.allowed_groups.contains(&group)
                    {
                        values.push(format!("group:{group}"));
                    } else {
                        tracing::debug!(
                            "spiffe: x509pop group \"{group}\" is not in \
                             spiffe.x509popAllowedGroups."
                        );
                    }
                }
                Err(why) => {
                    tracing::debug!("spiffe: no x509pop group: {why}");
                }
            }
        }
        Ok(Attested {
            agent_id,
            selectors: selectors(self.kind(), values),
            can_reattest: true,
            method: format!("agent attestation (x509pop, {name})"),
            note: format!(
                "attested by proof of possession of the key in a certificate \
                 chaining to {}",
                if rules.spiffe {
                    "this realm's SPIFFE bundle"
                } else {
                    "spiffe.x509popCaBundle"
                }
            ),
            evidence: None,
        })
    }
}
