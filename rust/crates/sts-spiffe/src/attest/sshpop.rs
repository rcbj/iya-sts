// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `sshpop` (`spiffe/spiffe_attestor_sshpop.ts`): an SSH host certificate
//! signed by one of the realm's authorities, and a signature with its host
//! key over both sides' nonces. Almost every refusal is INTERNAL, because
//! SPIRE's handshake wraps it so.

use std::net::IpAddr;
use std::sync::Arc;

use ::base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ::base64::Engine;
use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::jws_alg::Hash;
use sts_pki::foreign::{
    check_ssh_host_certificate, node_base64, parse_ssh_authorized_key,
    parse_ssh_public_key, verify_ssh_signature, SshKey,
};

use super::{
    agent_from, base64, bytes_of, object, template_of, Attested, Context,
    NodeAttestor, Refusal, Status,
};
use crate::agent_path::AgentPathTemplate;
use crate::js;
use crate::ports::{on, text, Clock, Random, Settings, Trust};

const NONCE_LENGTH: usize = 32;

/// `SshpopAttestor`.
pub struct Sshpop {
    pub settings: Arc<dyn Settings>,
    pub random: Arc<dyn Random>,
    pub clock: Arc<dyn Clock>,
    pub trust: Arc<dyn Trust>,
}

impl Sshpop {
    fn rules(&self) -> Result<(Vec<SshKey>, AgentPathTemplate), String> {
        let trusted = self.trust.ssh_authorities();
        let authorities: Vec<SshKey> = trusted
            .keys
            .iter()
            .filter_map(|line| parse_ssh_authorized_key(line))
            .collect();
        if authorities.is_empty() {
            return Err(format!(
                "{} no SSH public key",
                if trusted.assigned {
                    "the spiffe-sshpop truststores hold"
                } else {
                    "spiffe.sshpopCertAuthorities holds"
                }
            ));
        }
        let template = text(&*self.settings, "spiffe.sshpopAgentPathTemplate");
        let template =
            template_of(&template, "/{{ .PluginName }}/{{ .Fingerprint }}")
                .map_err(|why| {
                    format!(
                        "spiffe.sshpopAgentPathTemplate does not parse: {why}"
                    )
                })?;
        Ok((authorities, template))
    }
}

/// `sourceAddressProblem()`: why an address is not in a certificate's
/// `source-address` list, `None` when it is. An element nobody can read ends
/// the search, refused.
fn source_address_problem(ip: &str, list: &str) -> Option<String> {
    let client = ip.parse::<IpAddr>().ok();
    for entry in list.split(',').map(js::trim) {
        if entry.parse::<IpAddr>().is_ok() {
            if entry == ip {
                return None;
            }
            continue;
        }
        let block = entry.split_once('/').and_then(|(net, bits)| {
            let net = net.parse::<IpAddr>().ok()?;
            let digits = bits.bytes().all(|b| b.is_ascii_digit());
            let bits: u32 = bits.parse().ok().filter(|_| digits)?;
            let most = if net.is_ipv4() { 32 } else { 128 };
            (bits <= most).then_some((net, bits))
        });
        let Some((net, bits)) = block else {
            return Some(format!(
                "error parsing source-address restriction \"{entry}\""
            ));
        };
        if client.is_some_and(|client| within(client, net, bits)) {
            return None;
        }
    }
    Some(format!(
        "client IP {ip} is not allowed by source-address restriction"
    ))
}

fn within(ip: IpAddr, net: IpAddr, bits: u32) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let shift = 32 - bits;
            u32::from(a).checked_shr(shift) == u32::from(b).checked_shr(shift)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let shift = 128 - bits;
            u128::from(a).checked_shr(shift) == u128::from(b).checked_shr(shift)
        }
        _ => false,
    }
}

fn pairs(list: &[(String, String)]) -> Json {
    list.iter()
        .map(|(name, value)| (name.clone(), json!(value)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

#[async_trait]
impl NodeAttestor for Sshpop {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "sshpop"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "An SSH host certificate signed by one of the realm's sshpop \
         certificate authorities, and a signature over a fresh challenge with \
         its host key."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let (authorities, template) = self.rules().map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!("sshpop is not configured in this realm: {why}."),
            )
        })?;
        let internal =
            |code, why: String| Refusal::new(code, Status::Internal, why);
        let data = object(ctx.payload).unwrap_or(Json::Null);
        let blob = node_base64(&js::text_or_empty(&data["Certificate"]));
        let key = parse_ssh_public_key(&blob).ok();
        let Some((key, cert)) = key
            .as_ref()
            .and_then(|key| Some((key, key.cert.as_deref()?)))
        else {
            return Err(internal(
                codes::STS_SPIFFE_0086,
                "pubkey in response is not a certificate: an sshpop payload \
                 is {\"Certificate\": <base64 SSH certificate>}"
                    .into(),
            ));
        };
        let Some(principal) = cert.principals.first() else {
            return Err(internal(
                codes::STS_SPIFFE_0096,
                "cert has no valid principals".into(),
            ));
        };
        let now = self.clock.now_ms().div_euclid(1000);
        let refused = check_ssh_host_certificate(
            key,
            principal,
            &authorities,
            now as f64,
        );
        if !refused.is_empty() {
            return Err(internal(
                codes::STS_SPIFFE_0096,
                format!("failed to check host key: {refused}"),
            ));
        }
        if on(&*self.settings, "spiffe.sshpopVerifyClientIp") {
            let denied = |why: String| {
                Refusal::new(
                    codes::STS_SPIFFE_0090,
                    Status::PermissionDenied,
                    why,
                )
            };
            let sources = cert
                .critical_options
                .iter()
                .find(|(name, value)| {
                    name == "source-address" && !value.is_empty()
                })
                .map(|(_, value)| value.as_str())
                .ok_or_else(|| {
                    denied(
                        "certificate has no \"source-address\" critical \
                         option"
                            .into(),
                    )
                })?;
            if ctx.client_ip.is_empty() {
                return Err(internal(
                    codes::STS_SPIFFE_0091,
                    "client IP not available for verification".into(),
                ));
            }
            if let Some(why) = source_address_problem(ctx.client_ip, sources) {
                return Err(denied(format!(
                    "client IP verification failed: {why}"
                )));
            }
        }
        let domain = text(&*self.settings, "spiffe.sshpopCanonicalDomain");
        let hostname = if domain.is_empty() {
            principal.as_str()
        } else {
            let suffix = format!(".{domain}");
            principal.strip_suffix(suffix.as_str()).ok_or_else(|| {
                internal(
                    codes::STS_SPIFFE_0096,
                    format!(
                        "failed to decanonicalize hostname: cert principal is \
                         not in domain \"{suffix}\""
                    ),
                )
            })?
        };
        let unproved =
            |why: &str| internal(codes::STS_SPIFFE_0093, why.to_string());
        let nonce =
            self.random.bytes(NONCE_LENGTH).map_err(|e| unproved(&e))?;
        let challenge = json!({ "Nonce": base64(&nonce) }).to_string();
        let answer = ctx.conversation.challenge(challenge.into_bytes()).await?;
        let answer = object(&answer).unwrap_or(Json::Null);
        let signature = &answer["Signature"];
        let theirs = bytes_of(&answer["Nonce"])
            .filter(|_| signature.is_object() || signature.is_array())
            .ok_or_else(|| {
                internal(
                    codes::STS_SPIFFE_0086,
                    "failed to unmarshal challenge response".into(),
                )
            })?;
        if theirs.len() != NONCE_LENGTH {
            return Err(unproved(
                "failed to combine nonces: invalid response nonce size",
            ));
        }
        let signed = Hash::Sha256.digest(&[nonce, theirs].concat());
        if !verify_ssh_signature(
            key,
            &signed,
            &js::text_or_empty(&signature["Format"]),
            &node_base64(&js::text_or_empty(&signature["Blob"])),
        ) {
            return Err(unproved("failed to verify signature"));
        }
        let fingerprint =
            URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(&key.blob));
        let data = json!({
            "PluginName": self.kind(),
            "Fingerprint": fingerprint,
            "Hostname": hostname,
            "Nonce": base64(&cert.nonce),
            "Serial": cert.serial.to_string(),
            "CertType": cert.kind,
            "KeyId": cert.key_id,
            "ValidPrincipals": cert.principals,
            "ValidAfter": cert.valid_after.to_string(),
            "ValidBefore": cert.valid_before.to_string(),
            "Permissions": {
                "CriticalOptions": pairs(&cert.critical_options),
                "Extensions": pairs(&cert.extensions),
            },
        });
        let agent_id = agent_from(&template, ctx.trust_domain, &data)
            .ok_or_else(|| {
                internal(
                    codes::STS_SPIFFE_0095,
                    "failed to create AgentID from the agent path template"
                        .into(),
                )
            })?;
        Ok(Attested {
            agent_id,
            selectors: Vec::new(),
            can_reattest: true,
            method: format!("agent attestation (sshpop, {})", key.key_type),
            note: format!(
                "attested by proof of possession of the host key in an SSH \
                 host certificate for {principal}"
            ),
            evidence: None,
        })
    }
}
