// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_mdoc.ts`: an ISO/IEC 18013-5 mdoc presented over OpenID4VP
//! (Appendix B.2). The issuer's certificate chains to an anchor an
//! administrator named, the Mobile Security Object is what it signed, every
//! element hashes to a digest in it, and the device signed THIS request's
//! session transcript.
//!
//! A presentation is read into an [`MdocReport`], whose contents are shown
//! to an operator whether or not they hold; [`MdocReport::verified`] is the
//! one way to a [`VerifiedMdoc`].

use std::sync::Arc;

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::webauthn::{cbor as webauthn_cbor, ceremony};
use sts_crypto::algorithms::{Registry, SignaturePolicy, Surface};
use sts_crypto::cose::{cose_sign1_verify, Sign1};
use sts_crypto::jws::certificate_spki_der;
use sts_crypto::jws_alg::Hash;
use sts_crypto::raw_sig::{public_key_from_spki, DescribedKey};
use sts_crypto::webauthn::{CoseKey, CoseOptions};
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{iso_instant, node_base64url, number};

use crate::algorithms::Algorithms;
use crate::cbor::{decode, encode, Cbor};
use crate::checks::{sentence, Checks};
use crate::js::{self, Zone};
use crate::ports::{CertificatePaths, PathAnswer, TrustedPath};
use crate::properties::{TAG_COSE_SIGN1, TAG_ENCODED_CBOR, X5CHAIN};
use crate::status_codec::{reference_of_cose, Reference};
use crate::{VcError, VcResult};

const TAG_TDATE: u64 = 0;

/// The COSE algorithms an mdoc is signed with, in the registry's order.
fn signature_ids() -> Vec<i64> {
    Registry::get().cose_ids("cose.mdoc")
}

fn post_quantum(id: i64) -> bool {
    Registry::get()
        .by_spelling(Surface::Cose, &id.to_string())
        .is_some_and(|row| row.is_post_quantum())
}

/// What the request a presentation answers said.
#[derive(Debug, Clone)]
pub struct MdocContext<'a> {
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub response_uri: &'a str,
    /// The RFC 7638 thumbprint of the key the response was encrypted to.
    pub jwk_thumbprint: Option<Vec<u8>>,
    pub doctype: &'a str,
    pub namespace: &'a str,
    pub elements: Vec<String>,
    /// `oid4vp.mdocTrustAnchors`.
    pub anchors_pem: &'a str,
    pub now_ms: i64,
}

/// `sessionTranscript()` (OpenID4VP Appendix B.2.6.1).
#[tracing::instrument(level = "debug", skip_all)]
pub fn session_transcript(ctx: &MdocContext) -> VcResult<Cbor> {
    let info = encode(&Cbor::Array(vec![
        Cbor::from(ctx.client_id),
        Cbor::from(ctx.nonce),
        ctx.jwk_thumbprint.clone().map_or(Cbor::Null, Cbor::Bytes),
        Cbor::from(ctx.response_uri),
    ]))?;
    Ok(Cbor::Array(vec![
        Cbor::Null,
        Cbor::Null,
        Cbor::Array(vec![
            Cbor::from("OpenID4VPHandover"),
            Cbor::Bytes(Hash::Sha256.digest(&info).to_vec()),
        ]),
    ]))
}

/// `thumbprintBytes()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn thumbprint_bytes(jwk: &Json) -> VcResult<Vec<u8>> {
    let text = thumbprint(jwk).ok_or_else(|| {
        VcError::new("the encryption key has no RFC 7638 thumbprint.")
    })?;
    Ok(node_base64url(&text))
}

/// The COSE_Sign1 inside an mdoc: its payload may be detached.
struct Parts<'a> {
    protected_bytes: &'a [u8],
    protected: Cbor,
    unprotected: &'a Cbor,
    payload: Option<&'a [u8]>,
    signature: &'a [u8],
}

impl<'a> Parts<'a> {
    /// `coseParts()`.
    fn read(item: Option<&'a Cbor>) -> VcResult<Parts<'a>> {
        let body = match item {
            Some(Cbor::Tag(tagged)) if tagged.tag == TAG_COSE_SIGN1 => {
                Some(&*tagged.value)
            }
            other => other,
        };
        let Some([protected, unprotected, payload, signature]) =
            body.and_then(Cbor::as_array)
        else {
            return Err(VcError::new("not a COSE_Sign1 (an array of four)"));
        };
        let shape =
            || VcError::new("a COSE_Sign1 is [bstr, map, bstr / nil, bstr]");
        let protected_bytes = protected.as_bytes().ok_or_else(shape)?;
        let signature = signature.as_bytes().ok_or_else(shape)?;
        unprotected.as_map().ok_or_else(shape)?;
        let payload = match payload {
            Cbor::Null => None,
            other => Some(other.as_bytes().ok_or_else(shape)?),
        };
        let protected = if protected_bytes.is_empty() {
            Cbor::Map(Vec::new())
        } else {
            decode(protected_bytes)?
        };
        if protected.as_map().is_none() {
            return Err(VcError::new("its protected header is not a map"));
        }
        if unprotected.at(1).is_some() || protected.at(1).is_none() {
            return Err(VcError::new(
                "its algorithm (1) must be in the protected header",
            ));
        }
        Ok(Parts {
            protected_bytes,
            protected,
            unprotected,
            payload,
            signature,
        })
    }

    fn alg(&self) -> String {
        shown(self.protected.at(1))
    }

    /// `x5chainOf()`: DER, the signer's certificate first; empty for one
    /// that is malformed.
    fn x5chain(&self) -> Vec<Vec<u8>> {
        let value = self
            .protected
            .at(X5CHAIN)
            .or_else(|| self.unprotected.at(X5CHAIN));
        match value {
            Some(Cbor::Bytes(one)) => vec![one.clone()],
            Some(Cbor::Array(list)) => list
                .iter()
                .map(|one| one.as_bytes().map(<[u8]>::to_vec))
                .collect::<Option<_>>()
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

/// `String(value)` of a CBOR value, for a sentence.
fn shown(value: Option<&Cbor>) -> String {
    match value {
        None | Some(Cbor::Undefined) => "undefined".to_string(),
        Some(Cbor::Null) => "null".to_string(),
        Some(Cbor::Bool(b)) => b.to_string(),
        Some(Cbor::Int(n)) => n.to_string(),
        Some(Cbor::Float(f)) => js::js_number(*f),
        Some(Cbor::Text(text)) => text.clone(),
        Some(Cbor::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        Some(Cbor::Array(list)) => {
            let parts: Vec<String> =
                list.iter().map(|one| shown(Some(one))).collect();
            parts.join(",")
        }
        Some(Cbor::Map(_)) => "[object Map]".to_string(),
        Some(Cbor::Tag(_)) => "[object Object]".to_string(),
    }
}

/// `embedded()`: the CBOR inside `#6.24(bstr)`.
fn embedded(item: Option<&Cbor>, what: &str) -> VcResult<Cbor> {
    let bytes = item
        .and_then(Cbor::as_tag)
        .filter(|tagged| tagged.tag == TAG_ENCODED_CBOR)
        .and_then(|tagged| tagged.value.as_bytes())
        .ok_or_else(|| {
            VcError::new(format!("{} is not encoded CBOR (#6.24 bstr)", what))
        })?;
    Ok(decode(bytes)?)
}

/// `plain()`: an element's value as JSON; bytes are base64url and a tag is
/// what it holds.
fn plain(value: &Cbor) -> Json {
    match value {
        Cbor::Bytes(bytes) => Json::from(sts_crypto::b64::encode(bytes)),
        Cbor::Tag(tagged) => plain(&tagged.value),
        Cbor::Map(entries) => Json::Object(
            entries
                .iter()
                .filter(|(_, v)| *v != Cbor::Undefined)
                .map(|(k, v)| (shown(Some(k)), plain(v)))
                .collect(),
        ),
        Cbor::Array(list) => list.iter().map(plain).collect(),
        Cbor::Text(text) => Json::from(text.as_str()),
        Cbor::Int(n) => Json::from(*n),
        Cbor::Float(f) => number(*f),
        Cbor::Bool(b) => Json::from(*b),
        Cbor::Null | Cbor::Undefined => Json::Null,
    }
}

/// `tdate()`: `#6.0`, an RFC 3339 date-time.
fn tdate(value: Option<&Cbor>) -> Option<i64> {
    let tagged = value?.as_tag().filter(|one| one.tag == TAG_TDATE)?;
    js::date_time(tagged.value.as_text()?, Zone::Required)
}

fn safe_key(name: &str) -> bool {
    !["__proto__", "constructor", "prototype"].contains(&name)
}

/// Elements by namespace.
type Claims = Map<String, Json>;

fn set_claim(claims: &mut Claims, ns: &str, name: &str, value: Json) {
    if !(safe_key(ns) && safe_key(name)) {
        return;
    }
    let held = claims
        .entry(ns.to_string())
        .or_insert_with(|| Json::Object(Map::new()));
    if let Json::Object(held) = held {
        held.insert(name.to_string(), value);
    }
}

/// What a presentation held.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MdocContents {
    pub doctype: String,
    /// Every element, by its name in the namespace asked for and by
    /// `namespace/name` in another.
    pub claims: Claims,
    pub namespaces: Claims,
    pub disclosed: Vec<String>,
    /// What was disclosed and not asked for.
    pub extra_disclosed: Vec<String>,
    /// The device's key, which only a signature that verified sets.
    pub holder_jwk: Option<Json>,
    pub issuer_certificate_pem: String,
    pub anchor_certificate_pem: String,
    /// The bytes the issuer signed, in base64url: what names this
    /// credential.
    pub signed_object: String,
    pub status: Option<Reference>,
}

/// A presentation as it was read, and what each check of it answered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MdocReport {
    pub checks: Checks,
    pub contents: MdocContents,
}

/// A presentation every check of which passed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedMdoc {
    contents: MdocContents,
}

impl VerifiedMdoc {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn contents(&self) -> &MdocContents {
        &self.contents
    }
}

impl MdocReport {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        self.checks.ok()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(self) -> Option<VerifiedMdoc> {
        self.ok().then_some(VerifiedMdoc {
            contents: self.contents,
        })
    }
}

/// `VcMdoc`, over the ambient realm.
pub struct MdocVerifier {
    algorithms: Algorithms,
    /// The realm's `cose` accept list.
    policy: Arc<dyn SignaturePolicy>,
    /// The mode's key floors.
    options: CoseOptions,
    paths: Arc<dyn CertificatePaths>,
}

impl MdocVerifier {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        algorithms: Algorithms,
        policy: Arc<dyn SignaturePolicy>,
        options: CoseOptions,
        paths: Arc<dyn CertificatePaths>,
    ) -> MdocVerifier {
        MdocVerifier {
            algorithms,
            policy,
            options,
            paths,
        }
    }

    /// `coseAlgs()`: what this verifier accepts, and advertises.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cose_algs(&self) -> Vec<i64> {
        let on = self.algorithms.policy().post_quantum_on()
            && !self.algorithms.wallet_compatibility();
        signature_ids()
            .into_iter()
            .filter(|id| on || !post_quantum(*id))
            .collect()
    }

    /// `vpFormat()`: `vp_formats_supported.mso_mdoc`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn vp_format(&self) -> Json {
        let algs = self.cose_algs();
        serde_json::json!({
            "issuerauth_alg_values": algs, "deviceauth_alg_values": algs
        })
    }

    /// `coseVerifies()`: why it does not, or `None`. `named` is the
    /// algorithm a post-quantum JWK is of.
    fn cose_problem(
        &self,
        parts: &Parts,
        payload: &[u8],
        key: CoseKey,
        named: Option<&str>,
    ) -> Option<String> {
        let accepted = self.cose_algs();
        let alg = parts.protected.at(1).and_then(Cbor::as_int);
        let Some(alg) = alg.filter(|alg| accepted.contains(alg)) else {
            let accepted: Vec<String> =
                accepted.iter().map(i64::to_string).collect();
            return Some(format!(
                "it is signed with COSE algorithm {}, and this Verifier \
                 accepts {}",
                parts.alg(),
                accepted.join(", ")
            ));
        };
        let row = Registry::get().by_spelling(Surface::Cose, &alg.to_string());
        if let Some(named) =
            named.filter(|named| row.is_none_or(|row| row.id != **named))
        {
            return Some(format!(
                "it is signed with COSE algorithm {} by a {} key",
                alg, named
            ));
        }
        let message = Sign1 {
            protected: parts.protected_bytes,
            payload,
            external: &[],
        };
        match cose_sign1_verify(
            alg,
            key,
            &message,
            parts.signature,
            &self.options,
            &*self.policy,
        ) {
            Ok(true) => None,
            Ok(false) => Some(format!(
                "the COSE algorithm {} signature does not verify",
                alg
            )),
            Err(e) => Some(e.0),
        }
    }

    /// `chainToAnchors()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn chain_to_anchors(
        &self,
        chain: &[Vec<u8>],
        anchors_pem: &str,
        now_ms: i64,
        variant: Option<&str>,
    ) -> VcResult<TrustedPath> {
        if chain.is_empty() {
            return Err(VcError::new(
                "it carries no x5chain (33) naming its signer's certificate",
            ));
        }
        match self.paths.path(chain, anchors_pem, now_ms, variant).await {
            PathAnswer::Trusted(path) => Ok(path),
            PathAnswer::NoAnchors => Err(VcError::new(
                "oid4vp.mdocTrustAnchors names no certificate, so no mdoc \
                 issuer is trusted",
            )),
            PathAnswer::Refused(reason) => Err(VcError::new(format!(
                "its signer's certificate does not chain to \
                 oid4vp.mdocTrustAnchors: {}",
                reason
            ))),
        }
    }

    /// `statusListKey()`: the key a CWT status list is signed with, whose
    /// certificate chains to the same anchors.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn status_list_key(
        &self,
        cwt: &[u8],
        anchors_pem: &str,
        now_ms: i64,
    ) -> VcResult<DescribedKey> {
        let item = decode(cwt)?;
        let chain = Parts::read(Some(&item))?.x5chain();
        let path = self
            .chain_to_anchors(&chain, anchors_pem, now_ms, None)
            .await
            .map_err(|e| {
                let why = e.message.strip_prefix("its ");
                let why = why.unwrap_or(&e.message);
                VcError::new(format!("the status list's {}", why))
            })?;
        leaf_key(&path)
    }

    /// `verify()`: an `mso_mdoc` presentation against the request it
    /// answers. CPU work, with a certificate path built in the middle of
    /// it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify(
        &self,
        token: &str,
        ctx: &MdocContext<'_>,
    ) -> MdocReport {
        let mut report = MdocReport::default();
        let checks = &mut report.checks;
        let contents = &mut report.contents;
        let response = match read_response(token) {
            Ok(response) => response,
            Err(e) => {
                tracing::error!(
                    "{}oid4vp: an mso_mdoc presentation could not be read: {}",
                    tag(codes::STS_VC_0156),
                    e
                );
                checks.add(
                    "Format",
                    false,
                    format!(
                        "an mso_mdoc presentation is a base64url \
                         DeviceResponse holding one Document; {}",
                        sentence(&e.message)
                    ),
                );
                return report;
            }
        };
        let document = &response.document;
        contents.doctype = document
            .get("docType")
            .filter(|one| **one != Cbor::Null)
            .map(|one| shown(Some(one)))
            .unwrap_or_default();
        let doctype = contents.doctype.clone();
        checks.add(
            "Format",
            true,
            format!(
                "a DeviceResponse (version {}) holding one Document.",
                response.version
            ),
        );
        checks.add(
            "Document type (docType)",
            doctype == ctx.doctype,
            format!(
                "docType is \"{}\"; this Verifier asked for \"{}\" \
                 (oid4vp.expectedDoctype).",
                doctype, ctx.doctype
            ),
        );
        let issuer_signed = document.get("issuerSigned");
        let (issuer_auth, payload) = match read_issuer_auth(issuer_signed) {
            Ok(read) => read,
            Err(e) => {
                tracing::error!(
                    "{}oid4vp: an mdoc's issuerAuth could not be read: {}",
                    tag(codes::STS_VC_0156),
                    e
                );
                checks.add(
                    "Issuer signature",
                    false,
                    format!(
                        "issuerAuth cannot be read: {}",
                        sentence(&e.message)
                    ),
                );
                return report;
            }
        };
        let path = self
            .chain_to_anchors(
                &issuer_auth.x5chain(),
                ctx.anchors_pem,
                ctx.now_ms,
                Some("mdoc"),
            )
            .await;
        let path = match path {
            Ok(path) => path,
            Err(e) => {
                tracing::error!(
                    "{}oid4vp: an mdoc was refused: {}",
                    tag(codes::STS_VC_0157),
                    e
                );
                let detail = format!("{}.", e.message);
                checks.add("Issuer certificate chain", false, detail);
                return report;
            }
        };
        checks.add(
            "Issuer certificate chain",
            true,
            format!(
                "the document signer \"{}\" chains to a certificate in \
                 oid4vp.mdocTrustAnchors.",
                path.leaf_subject.replace('\n', ", ")
            ),
        );
        contents.issuer_certificate_pem = path.leaf_pem.clone();
        contents.anchor_certificate_pem = path.anchor_pem.clone();
        let problem = match leaf_key(&path) {
            Ok(key) => self.cose_problem(
                &issuer_auth,
                payload,
                CoseKey::Spki(&key),
                None,
            ),
            Err(e) => Some(e.message),
        };
        if let Some(problem) = problem {
            checks.add("Issuer signature", false, format!("{}.", problem));
            return report;
        }
        checks.add(
            "Issuer signature",
            true,
            format!(
                "issuerAuth verifies against the document signer's key (COSE \
                 algorithm {}).",
                issuer_auth.alg()
            ),
        );
        contents.signed_object = sts_crypto::b64::encode(payload);
        let mso = match read_mso(payload) {
            Ok(mso) => mso,
            Err(e) => {
                tracing::error!(
                    "{}oid4vp: an mdoc's MSO could not be read: {}",
                    tag(codes::STS_VC_0156),
                    e
                );
                checks.add(
                    "Mobile Security Object",
                    false,
                    sentence(&e.message),
                );
                return report;
            }
        };
        let hash = check_mso(&mso, &doctype, checks);
        check_validity(&mso, &path, ctx.now_ms, checks);
        let mut claims = Claims::new();
        let named = issuer_signed.and_then(|one| one.get("nameSpaces"));
        check_digests(&mso, named, hash, &mut claims, checks);
        let device = self.device_signed(
            document,
            &mso,
            &doctype,
            ctx,
            &mut claims,
            &mut contents.holder_jwk,
        );
        checks.add(
            "Device signature",
            device.is_ok(),
            match device {
                Ok(()) => "verifies against the device key in the Mobile \
                           Security Object, over this request's session \
                           transcript."
                    .to_string(),
                Err(e) => format!("{}.", e.message),
            },
        );
        check_requested(ctx, claims, contents, checks);
        match reference_of_cose(mso.get("status")) {
            Ok(status) => contents.status = status,
            Err(e) => {
                checks.add(
                    "Credential status",
                    false,
                    format!(
                        "the Mobile Security Object's status is malformed: {}",
                        sentence(&e.message)
                    ),
                );
            }
        }
        report
    }

    /// The device's half: its signature over this request, and the elements
    /// it was authorized to sign itself.
    fn device_signed(
        &self,
        document: &Cbor,
        mso: &Cbor,
        doctype: &str,
        ctx: &MdocContext,
        claims: &mut Claims,
        holder: &mut Option<Json>,
    ) -> VcResult<()> {
        let map = |value: Option<&'_ Cbor>| value.is_some_and(is_map);
        let signed = document.get("deviceSigned");
        if !map(signed) {
            return Err(VcError::new("the Document has no deviceSigned map"));
        }
        let names_bytes = signed.and_then(|one| one.get("nameSpaces"));
        let names = embedded(names_bytes, "DeviceNameSpacesBytes")?;
        let Some(names) = names.as_map() else {
            return Err(VcError::new("DeviceNameSpaces is not a map"));
        };
        let auth = signed
            .and_then(|one| one.get("deviceAuth"))
            .filter(|one| is_map(one))
            .ok_or_else(|| {
                VcError::new("the Document has no deviceAuth map")
            })?;
        if auth.get("deviceMac").is_some() {
            tracing::error!(
                "{}oid4vp: an mdoc authenticated its device by MAC, which an \
                 OpenID4VP request gives it no reader key for.",
                tag(codes::STS_VC_0159)
            );
            return Err(VcError::new(
                "deviceAuth is a deviceMac, whose key is agreed with a \
                 reader's ephemeral key that an OpenID4VP request does not \
                 carry; a deviceSignature is required",
            ));
        }
        let signature = Parts::read(auth.get("deviceSignature"))?;
        if signature.payload.is_some_and(|payload| !payload.is_empty()) {
            return Err(VcError::new(
                "the deviceSignature carries its payload; ISO/IEC 18013-5 \
                 section 9.1.3.6 detaches it",
            ));
        }
        let info = mso.get("deviceKeyInfo");
        let key = device_key(info.and_then(|one| one.get("deviceKey")))?;
        let names_bytes = names_bytes.cloned().unwrap_or(Cbor::Null);
        let authentication = encode(&Cbor::tagged(
            TAG_ENCODED_CBOR,
            Cbor::Bytes(encode(&Cbor::Array(vec![
                Cbor::from("DeviceAuthentication"),
                session_transcript(ctx)?,
                Cbor::from(doctype),
                names_bytes,
            ]))?),
        ))?;
        let named = key["alg"].as_str().filter(|_| key["kty"] == "AKP");
        let problem = self.cose_problem(
            &signature,
            &authentication,
            CoseKey::Jwk(&key),
            named,
        );
        if problem.is_none() {
            *holder = Some(key.clone());
        } else if let Some(problem) = &problem {
            tracing::error!(
                "{}oid4vp: an mdoc's device signature was refused: {}",
                tag(codes::STS_VC_0160),
                problem
            );
        }
        let authorized = info.and_then(|one| one.get("keyAuthorizations"));
        for (ns, items) in names {
            for (name, value) in items.as_map().unwrap_or(&[]) {
                if !authorizes(authorized, ns, name) {
                    return Err(VcError::new(format!(
                        "the device signed {}/{}, which the issuer's \
                         keyAuthorizations do not authorize",
                        shown(Some(ns)),
                        shown(Some(name))
                    )));
                }
                let (ns, name) = (shown(Some(ns)), shown(Some(name)));
                set_claim(claims, &ns, &name, plain(value));
            }
        }
        match problem {
            None => Ok(()),
            Some(problem) => Err(VcError::new(format!(
                "{} over this request's session transcript (its client_id, \
                 nonce, response URI and encryption key) under the Mobile \
                 Security Object's device key",
                problem
            ))),
        }
    }
}

fn is_map(value: &Cbor) -> bool {
    value.as_map().is_some()
}

/// Whether the issuer let the device sign an element itself.
fn authorizes(authorized: Option<&Cbor>, ns: &Cbor, name: &Cbor) -> bool {
    let Some(authorized) = authorized.filter(|one| is_map(one)) else {
        return false;
    };
    // `[].concat(value)`.
    let holds = |list: Option<&Cbor>, one: &Cbor| match list {
        Some(Cbor::Array(list)) => list.contains(one),
        Some(only) => only == one,
        None => false,
    };
    let elements = authorized.get("dataElements").and_then(Cbor::as_map);
    let of_namespace = elements.and_then(|elements| {
        elements.iter().find(|(k, _)| k == ns).map(|(_, v)| v)
    });
    let named = |one: &Cbor| matches!(one, Cbor::Text(_) | Cbor::Int(_));
    named(ns)
        && named(name)
        && (holds(authorized.get("nameSpaces"), ns)
            || holds(of_namespace, name))
}

/// `coseKeyToJwk()`, over the one reader of a COSE_Key there is.
fn device_key(key: Option<&Cbor>) -> VcResult<Json> {
    let bytes = encode(key.unwrap_or(&Cbor::Null))?;
    let (read, _) =
        webauthn_cbor::decode_first(&bytes, 0).map_err(VcError::new)?;
    let (jwk, _, _) = ceremony::cose_key_to_jwk(&read).map_err(VcError::new)?;
    Ok(jwk)
}

/// `leafKey()`.
fn leaf_key(path: &TrustedPath) -> VcResult<DescribedKey> {
    Ok(public_key_from_spki(&certificate_spki_der(&path.leaf_pem)?))
}

struct Response {
    version: String,
    document: Cbor,
}

/// The DeviceResponse and its one Document.
fn read_response(token: &str) -> VcResult<Response> {
    let alphabet = token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if token.is_empty() || !alphabet {
        return Err(VcError::new(
            "it is not base64url (OpenID4VP Appendix B.2.4)",
        ));
    }
    let response = decode(&node_base64url(token))?;
    if !is_map(&response) {
        return Err(VcError::new("the DeviceResponse is not a map"));
    }
    let documents = response.get("documents").and_then(Cbor::as_array);
    let document = match documents {
        Some([document]) if is_map(document) => document.clone(),
        _ => {
            return Err(VcError::new(format!(
                "the DeviceResponse carries {} Document(s); one is presented \
                 per credential query",
                documents
                    .map_or("no".to_string(), |list| list.len().to_string())
            )))
        }
    };
    if response.get("status") != Some(&Cbor::Int(0)) {
        return Err(VcError::new(format!(
            "its status is {}, not 0 (OK)",
            shown(response.get("status"))
        )));
    }
    Ok(Response {
        version: shown(response.get("version")),
        document,
    })
}

fn read_issuer_auth(signed: Option<&Cbor>) -> VcResult<(Parts<'_>, &[u8])> {
    let signed = signed
        .filter(|one| is_map(one))
        .ok_or_else(|| VcError::new("the Document has no issuerSigned map"))?;
    let parts = Parts::read(signed.get("issuerAuth"))?;
    let payload = parts
        .payload
        .ok_or_else(|| VcError::new("issuerAuth carries no payload"))?;
    Ok((parts, payload))
}

fn read_mso(payload: &[u8]) -> VcResult<Cbor> {
    let item = decode(payload)?;
    let mso = embedded(Some(&item), "the Mobile Security Object")?;
    if !is_map(&mso) {
        return Err(VcError::new("the Mobile Security Object is not a map"));
    }
    Ok(mso)
}

/// The MSO is of this document, and its digests are of an algorithm that is
/// read here, which is answered.
fn check_mso(mso: &Cbor, doctype: &str, checks: &mut Checks) -> Option<Hash> {
    let said = mso.get("digestAlgorithm");
    let hash = match said.and_then(Cbor::as_text) {
        Some("SHA-256") => Some(Hash::Sha256),
        Some("SHA-384") => Some(Hash::Sha384),
        Some("SHA-512") => Some(Hash::Sha512),
        _ => None,
    };
    let named = mso.get("docType");
    checks.add(
        "Mobile Security Object",
        named.and_then(Cbor::as_text) == Some(doctype) && hash.is_some(),
        format!(
            "docType \"{}\" (the Document's is \"{}\"), digest algorithm {}{}",
            shown(named),
            doctype,
            shown(said),
            if hash.is_some() {
                "."
            } else {
                ", which is not SHA-256, SHA-384 or SHA-512."
            }
        ),
    );
    hash
}

fn check_validity(
    mso: &Cbor,
    path: &TrustedPath,
    now: i64,
    checks: &mut Checks,
) {
    let info = mso.get("validityInfo");
    let at = |name: &str| tdate(info.and_then(|info| info.get(name)));
    let (signed, from, until) =
        (at("signed"), at("validFrom"), at("validUntil"));
    let ok = from.is_some_and(|from| from <= now)
        && until.is_some_and(|until| now < until)
        && signed.is_some_and(|signed| {
            signed >= path.leaf_valid_from_ms && signed <= path.leaf_valid_to_ms
        });
    let said = |at: Option<i64>| {
        at.map_or("no date-time (#6.0 tstr)".to_string(), iso_instant)
    };
    checks.add(
        "Validity window",
        ok,
        format!(
            "validFrom {}, validUntil {}, signed {} (the document signer's \
             certificate is valid from {} to {}), now {}.",
            said(from),
            said(until),
            said(signed),
            path.leaf_valid_from,
            path.leaf_valid_to,
            iso_instant(now)
        ),
    );
}

/// An IssuerSignedItem whose digest the issuer signed: its name and value.
fn signed_item(
    item: &Cbor,
    ns: &str,
    signed_here: Option<&Cbor>,
    hash: Option<Hash>,
) -> VcResult<(String, Json)> {
    let element = embedded(Some(item), "an IssuerSignedItem")?;
    let id = element.get("digestID");
    let name = element.get("elementIdentifier");
    let expected = id
        .and_then(Cbor::as_int)
        .and_then(|id| signed_here?.at(id)?.as_bytes());
    let raw = item.as_tag().and_then(|tagged| tagged.raw());
    let actual = hash.zip(raw).map(|(hash, raw)| hash.digest(raw));
    let (Some(expected), Some(actual), Some(text)) =
        (expected, actual, name.and_then(Cbor::as_text))
    else {
        return Err(unsigned(ns, name, id));
    };
    if actual[..] != *expected {
        return Err(unsigned(ns, name, id));
    }
    let value = element.get("elementValue").map_or(Json::Null, plain);
    Ok((text.to_string(), value))
}

fn unsigned(ns: &str, name: Option<&Cbor>, id: Option<&Cbor>) -> VcError {
    VcError::new(format!(
        "the item {}/{} (digestID {}) does not hash to a digest the issuer \
         signed",
        ns,
        shown(name),
        shown(id)
    ))
}

fn check_digests(
    mso: &Cbor,
    named: Option<&Cbor>,
    hash: Option<Hash>,
    claims: &mut Claims,
    checks: &mut Checks,
) {
    let digests = mso.get("valueDigests");
    let (mut unmatched, mut presented) = (0, 0);
    let namespaces = named.and_then(Cbor::as_map);
    if named.is_some() && namespaces.is_none() {
        unmatched += 1;
    }
    for (ns, items) in namespaces.unwrap_or(&[]) {
        let (Some(items), Some(ns)) = (items.as_array(), ns.as_text()) else {
            unmatched += 1;
            continue;
        };
        let signed_here = digests.and_then(|digests| digests.get(ns));
        for item in items {
            presented += 1;
            match signed_item(item, ns, signed_here, hash) {
                Ok((name, value)) => set_claim(claims, ns, &name, value),
                Err(e) => {
                    unmatched += 1;
                    tracing::error!("{}oid4vp: {}", tag(codes::STS_VC_0158), e);
                }
            }
        }
    }
    let detail = if unmatched == 0 {
        format!(
            "all {} disclosed element(s) hash to a digest in the Mobile \
             Security Object.",
            presented
        )
    } else {
        format!(
            "{} disclosed element(s) were not signed by the issuer.",
            unmatched
        )
    };
    checks.add("Element digests", unmatched == 0, detail);
}

fn check_requested(
    ctx: &MdocContext,
    claims: Claims,
    contents: &mut MdocContents,
    checks: &mut Checks,
) {
    for (ns, held) in &claims {
        for (name, value) in held.as_object().into_iter().flatten() {
            let key = if ns == ctx.namespace {
                name.clone()
            } else {
                format!("{}/{}", ns, name)
            };
            contents.claims.insert(key.clone(), value.clone());
            contents.disclosed.push(key);
        }
    }
    let mine = claims.get(ctx.namespace);
    let missing: Vec<&str> = ctx
        .elements
        .iter()
        .map(String::as_str)
        .filter(|name| mine.is_none_or(|mine| mine.get(*name).is_none()))
        .collect();
    let detail = if !missing.is_empty() {
        format!("missing from {}: {}.", ctx.namespace, missing.join(", "))
    } else if ctx.elements.is_empty() {
        "this request named no elements, so there was nothing to be missing."
            .to_string()
    } else {
        format!(
            "every element the DCQL query asked for is present ({} in {}).",
            ctx.elements.join(", "),
            ctx.namespace
        )
    };
    checks.add("Requested claims", missing.is_empty(), detail);
    if !ctx.elements.is_empty() {
        contents.extra_disclosed = contents
            .disclosed
            .iter()
            .filter(|name| !ctx.elements.contains(name))
            .cloned()
            .collect();
    }
    contents.namespaces = claims;
}
