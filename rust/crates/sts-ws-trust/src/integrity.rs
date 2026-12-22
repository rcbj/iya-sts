// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-SECURITY MESSAGE INTEGRITY (`ws-trust/ws_integrity.ts`, #1917): a
//! request held to what its application requires signed, and an answer
//! signed with the realm's XML signing key, before its encryption or after.
//!
//! The signature is made through [`SigningKey`], which is awaited: the key
//! may be in an HSM, and a software key signs on the crypto threads (D22).
//! Where an answer is encrypted too, [`protect`] is CPU work around that
//! await, for [`encryption`](crate::encryption)'s reason.

use chrono::{DateTime, TimeDelta, Utc};
use sts_core::errors::codes;
use sts_crypto::signer::SigningKey;
use sts_crypto::xmldsig::{
    sign_ws_security_message_by, WsSecurityMessageOptions, WSSE_NS, WSU_NS,
};
use sts_xml::dom::{Document, NodeId, XmlError};

use crate::encryption::{
    answer_security, protect_response, serialize_document, Arrival,
    RecipientTrust,
};
use crate::protection::{
    attr, attr_ns, element, is_named, set_attr_ns, CryptoPolicy, Protection,
    BODY,
};
use crate::soap::{Refusal, TrustFault};
use crate::xml_format::js_space;
use crate::xpath::select;

/// How long an answer's Timestamp lasts: WSS4J's default for the one it
/// writes. The token inside carries its own Lifetime.
const TIMESTAMP_SECONDS: i64 = 300;
/// The most elements one map may select in one message (#2007): a broad
/// expression on a large request is a walk per node.
const MOST_SELECTED: usize = 256;

const X509V3: &str = "http://docs.oasis-open.org/wss/2004/01/\
     oasis-200401-wss-x509-token-profile-1.0#X509v3";
const BASE64: &str = "http://docs.oasis-open.org/wss/2004/01/\
     oasis-200401-wss-soap-message-security-1.0#Base64Binary";

/// The answer's signature, for `sp:EncryptSignature`.
const SIGNATURE_PATH: &str = "/soap11:Envelope/soap11:Header/wsse:Security/\
     ds:Signature | /soap12:Envelope/soap12:Header/wsse:Security/ds:Signature";

/// The ids of the parts this module lays out. Each answer is a document of
/// its own, so a fixed id is unique within it.
const TIMESTAMP_ID: &str = "iya-ts";
const TOKEN_ID: &str = "iya-bst";
const SIGNATURE_ID: &str = "iya-sig";

type Held<T> = Result<T, Refusal>;

/// The map, or the SOAP Body where it is empty.
fn paths_of(map: &[String]) -> Vec<&str> {
    if map.is_empty() {
        return vec![BODY];
    }
    map.iter().map(String::as_str).collect()
}

/// `holdRequest()`: where the application requires its requests signed, a
/// signature was accepted, and it covers every element the map names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hold_request(
    request: &Arrival,
    app: &Protection,
    crypto: &CryptoPolicy,
) -> Held<()> {
    if !app.sign_request {
        return Ok(());
    }
    let refused = |code, reason: String| {
        Refusal::protection(code, TrustFault::FailedCheck, reason)
    };
    if !request.signature_accepted() {
        return Err(refused(
            codes::STS_WSTRUST_0084,
            "the request carries no accepted WS-Security message signature, \
             and its application requires one"
                .into(),
        ));
    }
    let doc = request.document();
    let mut selected = 0;
    for path in paths_of(&app.sign_request_elements) {
        let found = select(doc, path)?;
        if found.is_empty() {
            return Err(refused(
                codes::STS_WSTRUST_0085,
                "an expression of the request signing map matched nothing"
                    .into(),
            ));
        }
        selected += found.len();
        if selected > MOST_SELECTED {
            return Err(refused(
                codes::STS_WSTRUST_0087,
                format!(
                    "the request signing map selects more than \
                     {MOST_SELECTED} elements"
                ),
            ));
        }
        for node in found {
            if !request.covered_by_signature(node, crypto) {
                let local = doc.element(node).map_or("", |e| e.local.as_str());
                return Err(refused(
                    codes::STS_WSTRUST_0085,
                    format!(
                        "the request signing map names {local}, which the \
                         request's signature does not cover"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// What an answer is signed with (`helpers.STS.xmlSigner` and
/// `documentSettings.signatureOptions()`).
#[derive(Clone, Copy, Debug)]
pub struct AnswerSigner<'a> {
    pub key: &'a dyn SigningKey,
    /// The key's certificate; empty where it has none.
    pub certificate_pem: &'a str,
    /// The SignatureMethod.
    pub algorithm: &'a str,
}

/// `protect()`: a success answer as its application asks: signed, encrypted,
/// both in the configured order, or neither. An `Err` is a fault sent in the
/// clear, and the answer is not sent.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn protect(
    xml: String,
    request: &Arrival,
    app: &Protection,
    signer: &AnswerSigner<'_>,
    trust: &dyn RecipientTrust,
    crypto: &CryptoPolicy,
    now: DateTime<Utc>,
) -> Held<String> {
    if !app.sign_response {
        return protect_response(xml, request, app, trust, crypto, None);
    }
    if app.encrypt_before_signing {
        let sealed = protect_response(xml, request, app, trust, crypto, None)?;
        return sign_response(sealed, app, signer, crypto, true, now).await;
    }
    let also = app.encrypt_signature.then_some(SIGNATURE_PATH);
    let signed = sign_response(xml, app, signer, crypto, false, now).await?;
    protect_response(signed, request, app, trust, crypto, also)
}

fn not_signed(reason: impl Into<String>) -> Refusal {
    Refusal::protection(
        codes::STS_WSTRUST_0086,
        TrustFault::RequestFailed,
        reason,
    )
}

/// `signResponse()`: a `wsu:Timestamp`, a BinarySecurityToken holding the
/// realm's certificate, and a `ds:Signature` over the Timestamp and every
/// element the map names, in the answer's security header. `encrypted` says
/// the answer was encrypted first, so the signature goes ahead of the
/// encrypted keys.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn sign_response(
    xml: String,
    app: &Protection,
    signer: &AnswerSigner<'_>,
    crypto: &CryptoPolicy,
    encrypted: bool,
    now: DateTime<Utc>,
) -> Held<String> {
    if signer.certificate_pem.is_empty() {
        return Err(not_signed(
            "the realm's XML signing key has no certificate, so the response \
             signature would reference no token",
        ));
    }
    let mut doc = Document::parse(&xml).map_err(|_| {
        not_signed("the response could not be read for signing")
    })?;
    let mut ids = vec![TIMESTAMP_ID.to_string()];
    ids.extend(part_ids(&mut doc, &app.sign_response_elements)?);
    let failed = |why: String| {
        tracing::info!("wstrust: the response could not be signed: {why}.");
        not_signed("the response could not be signed")
    };
    lay_out(&mut doc, signer.certificate_pem, encrypted, now)
        .map_err(|e| failed(e.to_string()))?;
    let laid_out = serialize_document(&doc);
    // The document is not held across the await.
    drop(doc);
    let options = WsSecurityMessageOptions {
        sig_alg: Some(signer.algorithm),
        ids,
        token_id: TOKEN_ID,
        after: Some(TOKEN_ID),
        signature_id: Some(SIGNATURE_ID),
        policy: crypto.signatures.clone(),
    };
    sign_ws_security_message_by(&laid_out, signer.key, &options)
        .await
        .map_err(|e| failed(e.to_string()))
}

/// The id an element already carries, in the spellings a signature's
/// Reference resolves.
fn id_of(doc: &Document, node: NodeId) -> &str {
    [
        attr_ns(doc, node, WSU_NS, "Id"),
        attr(doc, node, "ID"),
        attr(doc, node, "AssertionID"),
        attr(doc, node, "Id"),
    ]
    .into_iter()
    .find(|id| !id.is_empty())
    .unwrap_or("")
}

/// `partIds()`: the parts the signature covers beside the Timestamp. Each
/// gets a `wsu:Id` unless it carries an id already: a SAML assertion's own
/// signature covers its attributes, and one added there would break it.
fn part_ids(doc: &mut Document, map: &[String]) -> Held<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut n = 0;
    for path in paths_of(map) {
        let found = select(doc, path)?;
        if found.is_empty() {
            return Err(not_signed(
                "an expression of the response signing map matched nothing",
            ));
        }
        if out.len() + found.len() > MOST_SELECTED {
            return Err(not_signed(format!(
                "the response signing map selects more than {MOST_SELECTED} \
                 elements"
            )));
        }
        for node in found {
            if is_named(doc, node, WSSE_NS, "Security") {
                return Err(not_signed(
                    "the response signing map selects the wsse:Security \
                     header, which holds the signature and cannot be signed \
                     whole",
                ));
            }
            let mut id = id_of(doc, node).to_string();
            if id.is_empty() {
                n += 1;
                id = format!("iya-signed-{n}");
                set_attr_ns(doc, node, ("wsu", WSU_NS), "Id", &id);
            }
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    Ok(out)
}

/// `layOut()`: THE SECURITY HEADER, IN THE ORDER A RECEIVER PROCESSES IT.
/// Signed first, the Timestamp and the token go last and the encryption that
/// follows puts its keys above them. Encrypted first, they go first, ahead
/// of the keys already there. The signature is put after the token.
fn lay_out(
    doc: &mut Document,
    certificate_pem: &str,
    encrypted: bool,
    now: DateTime<Utc>,
) -> Result<(), XmlError> {
    let security = answer_security(doc)?;
    let wsu = ("wsu", WSU_NS);
    let stamp = element(doc, "wsu", WSU_NS, "Timestamp")?;
    set_attr_ns(doc, stamp, wsu, "Id", TIMESTAMP_ID);
    let ends = now + TimeDelta::seconds(TIMESTAMP_SECONDS);
    for (name, at) in [("Created", now), ("Expires", ends)] {
        let instant = element(doc, "wsu", WSU_NS, name)?;
        let text = doc.create_text(&sts_core::time::iso(at));
        doc.append(instant, text);
        doc.append(stamp, instant);
    }
    let token = element(doc, "wsse", WSSE_NS, "BinarySecurityToken")?;
    set_attr_ns(doc, token, wsu, "Id", TOKEN_ID);
    doc.set_attr(token, "ValueType", X509V3);
    doc.set_attr(token, "EncodingType", BASE64);
    let der: String = certificate_pem
        .lines()
        .filter(|line| !line.contains("-----"))
        .flat_map(str::chars)
        .filter(|&c| !js_space(c))
        .collect();
    let der = doc.create_text(&der);
    doc.append(token, der);
    let first = doc.children(security).first().copied();
    let before = first.filter(|_| encrypted);
    doc.insert_before(security, stamp, before);
    doc.insert_before(security, token, before);
    Ok(())
}
