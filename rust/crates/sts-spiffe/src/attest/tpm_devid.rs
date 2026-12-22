// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `tpm_devid` (`spiffe/spiffe_attestor_tpm_devid.ts`): a DevID certificate
//! whose key lives in a TPM with a manufacturer-certified endorsement key.
//! The chain of proof, each link checked here:
//!
//! 1. the DevID certificate chains to the realm's DevID anchors;
//! 2. the endorsement certificate is for the endorsement key presented, and
//!    chains to the realm's endorsement anchors;
//! 3. the attestation key is a restricted signing key of a TPM, and
//!    certified the DevID key's name;
//! 4. **that DevID key is the one in the DevID certificate** — without which
//!    the certified key and the certificate's could be two;
//! 5. the DevID key signs a fresh nonce, and the TPM holding the endorsement
//!    key opens a secret made for that attestation key.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::raw_sig::{
    public_key_from_spki, verify_raw_signature, EcdsaEncoding, RawFamily,
    RawHash, RawScheme,
};
use sts_crypto::secrets::constant_time_equals;
use sts_pki::foreign::certificate_bundle;
use sts_pki::path::entry::name_lines;
use sts_pki::path::Entry;
use sts_pki::x509::Certificate;

use super::{
    base64, bytes_of, object, selectors, Attested, Context, NodeAttestor,
    Refusal, Status,
};
use crate::id::SpiffeId;
use crate::js;
use crate::ports::{PathAsk, Random, Trust};
use crate::tpm::{decode_certify_name, TpmPublic};

const NONCE_LENGTH: usize = 32;

/// `TpmDevidAttestor`.
pub struct TpmDevid {
    pub random: Arc<dyn Random>,
    pub trust: Arc<dyn Trust>,
}

fn invalid(
    code: sts_core::errors::ErrorCode,
    why: impl Into<String>,
) -> Refusal {
    Refusal::new(code, Status::InvalidArgument, why)
}

/// The last CN of a name.
fn common_name(name_der: &[u8]) -> String {
    name_lines(name_der)
        .iter()
        .filter_map(|line| line.strip_prefix("CN="))
        .next_back()
        .unwrap_or("")
        .to_string()
}

/// A certificate both the path rules and the field reader can read.
fn certificate(der: &[u8]) -> Option<(Entry, Certificate)> {
    let entry = Entry::from_der(der)?;
    let read = Certificate::from_der(&entry.der).ok()?;
    Some((entry, read))
}

impl TpmDevid {
    fn anchors(&self, use_case: &str) -> Vec<Vec<u8>> {
        let pems = self.trust.configured_pems(use_case).join("\n");
        certificate_bundle(&pems)
            .0
            .into_iter()
            .map(|one| one.der)
            .collect()
    }

    async fn path(
        &self,
        what: &str,
        leaf: &[u8],
        intermediates: &[Vec<u8>],
        roots: &[Vec<u8>],
        ask: PathAsk,
    ) -> Result<Vec<Vec<u8>>, Refusal> {
        self.trust
            .path(leaf, intermediates, roots, ask)
            .await
            .map_err(|why| {
                invalid(codes::STS_SPIFFE_0089, format!("{what}: {why}"))
            })
    }
}

/// The three public areas of a payload, each decoded.
fn public_areas(data: &Json) -> Result<[TpmPublic; 3], Refusal> {
    let read = |member: &str, name: &str| {
        let bytes = bytes_of(&data[member]).unwrap_or_default();
        TpmPublic::decode(&bytes).map_err(|why| {
            invalid(
                codes::STS_SPIFFE_0086,
                format!("cannot decode {name} public blob: {why}"),
            )
        })
    };
    Ok([
        read("DevIDPub", "DevID key")?,
        read("AKPub", "attestation key")?,
        read("EKPub", "endorsement key")?,
    ])
}

#[async_trait]
impl NodeAttestor for TpmDevid {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "tpm_devid"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "A DevID certificate chaining to the realm's DevID anchors, whose key \
         a TPM with a manufacturer-certified endorsement key holds — proved \
         by a certification with the TPM's attestation key, a DevID signature \
         and a credential activation."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let devid_roots = self.anchors("spiffe-attestation-tpm-devid");
        let ek_roots = self.anchors("spiffe-attestation-tpm-ek");
        if !self.trust.anchors_available(devid_roots.len())
            || !self.trust.anchors_available(ek_roots.len())
        {
            return Err(Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!(
                    "tpm_devid is not configured in this realm: {} holds no \
                     certificate.",
                    if devid_roots.is_empty() {
                        "spiffe.tpmDevidCaBundle"
                    } else {
                        "spiffe.tpmEndorsementCaBundle"
                    }
                ),
            ));
        }
        let malformed = |why: &str| invalid(codes::STS_SPIFFE_0086, why);
        let data = object(ctx.payload).ok_or_else(|| {
            malformed("unable to unmarshall attestation data")
        })?;
        let chain: Vec<Vec<u8>> = data["DevIDCert"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| bytes_of(one).unwrap_or_default())
            .collect();
        if chain.is_empty() {
            return Err(malformed("no DevID certificate to attest"));
        }
        let (devid_entry, devid) = certificate(&chain[0])
            .ok_or_else(|| malformed("unable to parse DevID certificate"))?;
        let devid_path = self
            .path(
                "unable to verify DevID signature: verification failed",
                &chain[0],
                &chain[1..],
                &devid_roots,
                PathAsk::default(),
            )
            .await?;
        for (member, name) in [
            ("AKPub", "attestation key public blob"),
            ("DevIDPub", "DevID key public blob"),
            ("EKCert", "endorsement certificate"),
            ("EKPub", "endorsement key public blob"),
        ] {
            if !js::truthy(&data[member]) {
                return Err(invalid(
                    codes::STS_SPIFFE_0097,
                    format!("missing {name}"),
                ));
            }
        }
        let ek_der = bytes_of(&data["EKCert"]).unwrap_or_default();
        let (ek_entry, ek_cert) = certificate(&ek_der)
            .ok_or_else(|| malformed("cannot parse endorsement certificate"))?;
        let [devid_pub, ak_pub, ek_pub] = public_areas(&data)?;
        if !ek_pub.is_rsa() || !ek_pub.is_key_of(&ek_cert.spki) {
            return Err(invalid(
                codes::STS_SPIFFE_0097,
                "public key in EK certificate differs from public key created \
                 via EK template",
            ));
        }
        self.path(
            "cannot verify EK signature: endorsement certificate \
             verification failed",
            &ek_entry.der,
            &[],
            &ek_roots,
            PathAsk {
                variant: "tpm-ek",
                allow_critical: &["subjectAltName"],
            },
        )
        .await?;
        let elsewhere = |code, why: String| {
            invalid(
                code,
                format!(
                    "cannot verify that DevID is in the same TPM than AK: \
                     {why}"
                ),
            )
        };
        if let Some(problem) = ak_pub.attestation_key_problem() {
            return Err(elsewhere(codes::STS_SPIFFE_0158, problem));
        }
        let member = |v: &Json| bytes_of(v).unwrap_or_default();
        let certified = member(&data["CertifiedDevID"]);
        ak_pub
            .check_signature(
                &certified,
                &member(&data["CertificationSignature"]),
            )
            .and_then(|()| decode_certify_name(&certified))
            .and_then(|name| {
                devid_pub
                    .is_named(&name)
                    .then_some(())
                    .ok_or_else(|| "certify failed".to_string())
            })
            .map_err(|why| elsewhere(codes::STS_SPIFFE_0097, why))?;
        if !devid_pub.is_key_of(&devid.spki) {
            return Err(invalid(
                codes::STS_SPIFFE_0157,
                "public key in DevID certificate differs from the DevID key \
                 public blob",
            ));
        }
        let no_challenge = |why: String| {
            Refusal::new(
                codes::STS_SPIFFE_0097,
                Status::Internal,
                format!(
                    "cannot generate credential activation challenge: {why}"
                ),
            )
        };
        let nonce = self.random.bytes(NONCE_LENGTH).map_err(no_challenge)?;
        let secret = ek_pub
            .digest_size()
            .and_then(|n| self.random.bytes(n))
            .map_err(no_challenge)?;
        let made = ak_pub
            .name()
            .and_then(|name| ek_pub.make_credential(&name, &secret))
            .map_err(no_challenge)?;
        let challenge = json!({
            "DevID": base64(&nonce),
            "CredActivation": { "Credential": base64(&made.credential),
                                "Secret": base64(&made.secret) },
        });
        let answer = ctx
            .conversation
            .challenge(challenge.to_string().into_bytes())
            .await?;
        let answer = object(&answer).ok_or_else(|| {
            malformed("unable to unmarshall challenges response")
        })?;
        let key = public_key_from_spki(&devid.spki);
        let scheme = match key.kind {
            "rsa" => RawScheme::new(RawFamily::RsaPkcs1, Some(RawHash::Sha256)),
            _ => RawScheme::new(RawFamily::Ecdsa, Some(RawHash::Sha256))
                .with_encoding(EcdsaEncoding::Der),
        };
        if !verify_raw_signature(
            &scheme,
            &key,
            &nonce,
            &member(&answer["DevID"]),
        ) {
            return Err(invalid(
                codes::STS_SPIFFE_0093,
                "devID challenge verification failed",
            ));
        }
        if !constant_time_equals(&member(&answer["CredActivation"]), &secret) {
            return Err(invalid(
                codes::STS_SPIFFE_0098,
                "credential activation failed: nonces are different",
            ));
        }
        let agent_id = SpiffeId::make(
            ctx.trust_domain,
            &format!("/spire/agent/tpm_devid/{}", devid_entry.sha1),
        )
        .map_err(|why| {
            Refusal::new(codes::STS_SPIFFE_0095, Status::Internal, why)
        })?
        .id;
        let mut values = Vec::new();
        for (name, der) in [
            ("subject", &devid.subject_der),
            ("issuer", &devid.issuer_der),
        ] {
            let cn = common_name(der);
            if !cn.is_empty() {
                values.push(format!("{name}:cn:{cn}"));
            }
        }
        for one in devid_path.iter().skip(1) {
            values.push(format!(
                "ca:fingerprint:{}",
                sts_pki::der::hex(&sts_crypto::content_hash::sha1(one))
            ));
        }
        Ok(Attested {
            agent_id,
            selectors: selectors(self.kind(), values),
            can_reattest: true,
            method: "agent attestation (tpm_devid)".into(),
            note: "attested by a DevID key resident in a TPM whose \
                   endorsement key chains to spiffe.tpmEndorsementCaBundle"
                .into(),
            evidence: None,
        })
    }
}
