// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_did_resolver.ts`: DID Resolution (DID Core section 7) for did:key,
//! did:jwk and the did:web identifiers this realm publishes. Resolving any
//! other would be a request to an address the caller chose, so it is
//! `notFound` or `methodNotSupported` and nothing is dialled.

use serde_json::{json, Map, Value as Json};

use crate::js;
use crate::multikey::{jwk_of_did_jwk, jwk_of_multikey, raw_did_jwk};
use crate::ports::{HostedDid, RealmDids, VersionAsked};
use crate::VcResult;

pub const JSON_TYPE: &str = "application/did+json";
pub const JSONLD_TYPE: &str = "application/did+ld+json";

const DID_V1: &str = "https://www.w3.org/ns/did/v1";
const MULTIKEY_V1: &str = "https://w3id.org/security/multikey/v1";
const JWS_2020_V1: &str = "https://w3id.org/security/suites/jws-2020/v1";

/// `idchar`s of DID Core section 3.1, percent-encoded ones whole.
fn idchars(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let hex = |i| bytes.get(i).is_some_and(u8::is_ascii_hexdigit);
                if !(hex(at + 1) && hex(at + 2)) {
                    return false;
                }
                at += 3;
            }
            b if b.is_ascii_alphanumeric() || b"._-".contains(&b) => at += 1,
            _ => return false,
        }
    }
    true
}

/// `isDid()`: DID Core section 3.1's syntax.
#[tracing::instrument(level = "trace")]
pub fn is_did(value: &str) -> bool {
    let mut parts = value.splitn(3, ':');
    let (Some("did"), Some(method), Some(id)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let last = id.rsplit(':').next().unwrap_or("");
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !last.is_empty()
        && id.split(':').all(idchars)
}

/// `decodeURIComponent`, or `None` where it throws.
#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn decode_uri_component(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let digit =
                |i| Some(char::from(*bytes.get(i)?).to_digit(16)? as u8);
            out.push(digit(at + 1)? << 4 | digit(at + 2)?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `versionParams()`: a DID URL query naming one version, and nothing else.
#[tracing::instrument(level = "debug")]
pub fn version_params(query: &str) -> Option<VersionAsked> {
    let (name, value) = query.strip_prefix('?')?.split_once('=')?;
    if value.is_empty() || value.contains(['&', '=']) {
        return None;
    }
    let value =
        Some(decode_uri_component(value).unwrap_or_else(|| value.to_string()));
    match name {
        "versionId" => Some(VersionAsked {
            version_id: value,
            version_time: None,
        }),
        "versionTime" => Some(VersionAsked {
            version_id: None,
            version_time: value,
        }),
        _ => None,
    }
}

fn did_key_document(did: &str, multikey: &str) -> VcResult<Json> {
    // The key itself is read, so a DID that is not one is refused.
    jwk_of_multikey(multikey)?;
    let vm = format!("{}#{}", did, multikey);
    Ok(json!({
        "@context": [DID_V1, MULTIKEY_V1],
        "id": did,
        "verificationMethod": [{
            "id": vm, "type": "Multikey", "controller": did,
            "publicKeyMultibase": multikey,
        }],
        "authentication": [vm],
        "assertionMethod": [vm],
        "capabilityInvocation": [vm],
        "capabilityDelegation": [vm],
    }))
}

/// A did:jwk's `use` says which relationships its key has: `enc` signs
/// nothing, and `sig` agrees no key.
fn did_jwk_document(did: &str) -> VcResult<Json> {
    let jwk = jwk_of_did_jwk(did)?;
    let used = raw_did_jwk(did)?.get("use").cloned();
    let vm = format!("{}#0", did);
    let mut document = json!({
        "@context": [DID_V1, JWS_2020_V1],
        "id": did,
        "verificationMethod": [{
            "id": vm, "type": "JsonWebKey2020", "controller": did,
            "publicKeyJwk": jwk,
        }],
    });
    if used != Some(json!("enc")) {
        for name in [
            "assertionMethod",
            "authentication",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            document[name] = json!([vm]);
        }
    }
    if used != Some(json!("sig")) {
        document["keyAgreement"] = json!([vm]);
    }
    Ok(document)
}

/// Why a DID has no document: DID Core's error and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidError {
    pub error: String,
    pub message: String,
}

fn failed(error: &str, message: String) -> DidError {
    DidError {
        error: error.to_string(),
        message,
    }
}

/// `document` is `None` for a deactivated DID; `metadata` for one that keeps
/// no versions.
struct Found {
    document: Option<Json>,
    metadata: Option<Json>,
}

/// What `resolve()` answers.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    pub document: Option<Json>,
    pub error: Option<DidError>,
    pub metadata: Json,
}

/// What `resolveRepresentation()` and `dereference()` answer: a stream, or
/// an error and an empty one.
#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub content: String,
    pub content_type: &'static str,
    pub error: Option<DidError>,
    pub metadata: Json,
}

impl Stream {
    fn failed(error: DidError) -> Stream {
        Stream {
            content: String::new(),
            content_type: "",
            error: Some(error),
            metadata: json!({}),
        }
    }
}

fn without_context(document: &Json) -> Json {
    let members = document.as_object().cloned().unwrap_or_default();
    Json::Object(
        members
            .into_iter()
            .filter(|(name, _)| name != "@context")
            .collect(),
    )
}

/// A document in the representation asked for.
fn represented(document: &Json, content_type: &str) -> String {
    if content_type == JSON_TYPE {
        js::stringify(Some(&without_context(document)))
    } else {
        js::stringify(Some(document))
    }
}

/// `^(did:[^/?#]+)([^?#]*)(\?[^#]*)?(#.*)?$`: a DID URL's four parts.
fn url_parts(text: &str) -> Option<(&str, &str, &str, &str)> {
    let (rest, fragment) = text.split_at(text.find('#').unwrap_or(text.len()));
    let (rest, query) = rest.split_at(rest.find('?').unwrap_or(rest.len()));
    let (did, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if fragment.contains(['\n', '\r', '\u{2028}', '\u{2029}']) || !is_did(did) {
        return None;
    }
    Some((did, path, query, fragment))
}

/// The document of a DID that is its own key, made of the identifier alone.
/// `None` for a DID of any other method.
#[tracing::instrument(level = "debug")]
pub fn self_contained_document(did: &str) -> Option<VcResult<Json>> {
    if let Some(multikey) = did.strip_prefix("did:key:") {
        return Some(did_key_document(did, multikey));
    }
    did.starts_with("did:jwk:").then(|| did_jwk_document(did))
}

/// `VcDidResolver`, over the DIDs one realm answers for.
pub struct Resolver<'a> {
    realm: &'a dyn RealmDids,
}

impl<'a> Resolver<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(realm: &'a dyn RealmDids) -> Resolver<'a> {
        Resolver { realm }
    }

    /// `Ok(Err(_))` is a DID with no document here; `Err` is the realm
    /// failing to build its own.
    async fn found(
        &self,
        did: &str,
        asked: &VersionAsked,
    ) -> VcResult<Result<Found, DidError>> {
        if !is_did(did) {
            return Ok(Err(failed(
                "invalidDid",
                format!(
                    "{} is not a DID (DID Core section 3.1).",
                    js::js_string(did)
                ),
            )));
        }
        if let Some(made) = self_contained_document(did) {
            return Ok(match made {
                Ok(document) => Ok(Found {
                    document: Some(document),
                    metadata: None,
                }),
                Err(e) => Err(failed("invalidDid", e.message)),
            });
        }
        if !did.starts_with("did:web:") {
            return Ok(Err(failed(
                "methodNotSupported",
                format!(
                    "did:{} is not a method this resolver supports (key, \
                     jwk, and this realm's web).",
                    did.split(':').nth(1).unwrap_or("")
                ),
            )));
        }
        match self.realm.hosted(did, asked).await {
            Some(HostedDid::Error { error, message }) => {
                return Ok(Err(DidError { error, message }))
            }
            Some(HostedDid::Document { document, metadata }) => {
                return Ok(Ok(Found {
                    document,
                    metadata: Some(metadata),
                }))
            }
            None => {}
        }
        let own = self.realm.own();
        if did != own {
            return Ok(Err(failed(
                "notFound",
                format!(
                    "this resolver answers this realm's own did:web ({}) and \
                     fetches no other.",
                    own
                ),
            )));
        }
        Ok(Ok(Found {
            document: Some(self.realm.own_document().await?),
            metadata: None,
        }))
    }

    /// `resolve()`. `accept` belongs to the other function (section 7.1.1),
    /// and naming one here is refused.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn resolve(
        &self,
        did: &str,
        accept: Option<&str>,
        asked: &VersionAsked,
    ) -> VcResult<Resolution> {
        let none = |error: DidError| Resolution {
            document: None,
            error: Some(error),
            metadata: json!({}),
        };
        if accept.is_some() {
            return Ok(none(failed(
                "invalidOptions",
                "accept MUST NOT be used with resolve (section 7.1.1)."
                    .to_string(),
            )));
        }
        Ok(match self.found(did, asked).await? {
            Err(error) => none(error),
            Ok(found) => Resolution {
                document: found.document,
                error: None,
                metadata: found.metadata.unwrap_or_else(|| json!({})),
            },
        })
    }

    /// `resolveRepresentation()`, in JSON or JSON-LD.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn resolve_representation(
        &self,
        did: &str,
        accept: Option<&str>,
        asked: &VersionAsked,
    ) -> VcResult<Stream> {
        let content_type = match accept {
            None | Some(JSONLD_TYPE) => JSONLD_TYPE,
            Some(JSON_TYPE) => JSON_TYPE,
            Some(other) => {
                return Ok(Stream::failed(failed(
                    "representationNotSupported",
                    format!(
                        "{} is not a representation this resolver produces \
                         ({}, {}).",
                        other, JSON_TYPE, JSONLD_TYPE
                    ),
                )))
            }
        };
        Ok(match self.found(did, asked).await? {
            Err(error) => Stream::failed(error),
            Ok(found) => Stream {
                content: found
                    .document
                    .map(|one| represented(&one, content_type))
                    .unwrap_or_default(),
                content_type,
                error: None,
                metadata: found.metadata.unwrap_or_else(|| json!({})),
            },
        })
    }

    /// `dereference()`: a DID URL's document, or the verification method or
    /// service its fragment names.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn dereference(
        &self,
        did_url: &str,
        accept: Option<&str>,
    ) -> VcResult<Stream> {
        let fail = |error: &str, message: String| {
            Ok(Stream::failed(failed(error, message)))
        };
        let Some((did, path, query, fragment)) = url_parts(did_url) else {
            return fail(
                "invalidDidUrl",
                format!(
                    "{} is not a DID URL (DID Core section 3.2).",
                    js::js_string(did_url)
                ),
            );
        };
        let version = version_params(query);
        let asked = version.clone().unwrap_or_default();
        let found = match self.found(did, &asked).await? {
            Ok(found) => found,
            Err(e) if e.error == "invalidDid" => {
                return fail("invalidDidUrl", e.message)
            }
            Err(e) => return Ok(Stream::failed(e)),
        };
        let versioned = version.is_some() && found.metadata.is_some();
        if !path.is_empty() || (!query.is_empty() && !versioned) {
            return fail(
                "notFound",
                format!(
                    "this service defines no resource at a DID URL path or \
                     query ({}{}).",
                    path, query
                ),
            );
        }
        let Some(document) = found.document else {
            return fail("notFound", format!("{} is deactivated.", did));
        };
        let content_type = match accept {
            Some(JSON_TYPE) => JSON_TYPE,
            _ => JSONLD_TYPE,
        };
        if fragment.is_empty() {
            return Ok(Stream {
                content: represented(&document, content_type),
                content_type,
                error: None,
                metadata: found.metadata.unwrap_or_else(|| json!({})),
            });
        }
        let wanted = format!("{}{}", did, fragment);
        let named = js::many(document.get("verificationMethod"))
            .into_iter()
            .chain(js::many(document.get("service")))
            .find(|one| one["id"] == wanted.as_str() || one["id"] == fragment);
        let Some(named) = named.and_then(Json::as_object) else {
            return fail(
                "notFound",
                format!("the DID document has nothing with the id {}.", wanted),
            );
        };
        let mut content = Map::new();
        if content_type == JSONLD_TYPE {
            if let Some(context) = document.get("@context") {
                content.insert("@context".to_string(), context.clone());
            }
        }
        for (name, value) in named {
            content.insert(name.clone(), value.clone());
        }
        Ok(Stream {
            content: js::stringify(Some(&Json::Object(content))),
            content_type,
            error: None,
            metadata: json!({}),
        })
    }
}
