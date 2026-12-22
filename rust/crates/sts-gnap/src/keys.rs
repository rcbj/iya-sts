// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLIENT'S KEY (RFC 9635 section 7.1; `gnap/gnap_keys.ts`): the proofing
//! method it names, the format it came in, and what it is known by after.
//!
//! **A [`PresentedKey`] is a key somebody NAMED.** Nothing is granted on
//! one: what a grant, a continuation or a token management request needs is
//! a [`crate::proof::VerifiedKey`], which only a spent proof makes.

use std::fmt;
use std::sync::LazyLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::jws::certificate_spki_der;
use sts_crypto::jws_alg::{Family, JwsAlg, ALGS};
use sts_crypto::keys::{JwsKey, Material};
use sts_crypto::pq_x509;
use sts_crypto::raw_sig::public_key_from_spki;
use sts_oauth::dpop::thumbprint;
use sts_oauth::mtls::certificate_thumbprint;
use sts_pki::foreign::node_base64;
use sts_pki::path::Entry;

use crate::access::Confirmation;
use crate::js;
use crate::refusal::Refusal;

/// The members of a JWK that no public key has.
const PRIVATE_MEMBERS: [&str; 9] =
    ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

const CLIENT: &str = "invalid_client";

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(code, why).answered(CLIENT))
}

/// A proofing method (RFC 9635 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Httpsig,
    Mtls,
    Jwsd,
    Jws,
}

impl Method {
    const ALL: [Method; 4] =
        [Method::Httpsig, Method::Mtls, Method::Jwsd, Method::Jws];

    /// The registered name.
    pub const fn name(self) -> &'static str {
        match self {
            Method::Httpsig => "httpsig",
            Method::Mtls => "mtls",
            Method::Jwsd => "jwsd",
            Method::Jws => "jws",
        }
    }

    /// The method of a name, where this service implements it: the model's
    /// registry decides.
    #[tracing::instrument(level = "trace")]
    pub fn named(name: &str) -> Option<Method> {
        crate::model::registry_values("proof-methods")
            .contains(&name)
            .then(|| Method::ALL.into_iter().find(|m| m.name() == name))
            .flatten()
    }
}

/// `httpsig`'s parameters in the object form (section 7.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsigParams {
    pub alg: String,
    pub content_digest_alg: String,
}

/// A normalised proof. `==` is `sameProof()`: the method and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub method: Method,
    pub params: Option<HttpsigParams>,
}

impl Proof {
    /// The proof as a token's record keeps it.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn to_json(&self) -> Json {
        let params = self.params.as_ref().map_or_else(
            || serde_json::json!({}),
            |params| {
                serde_json::json!({
                    "alg": params.alg,
                    "contentDigestAlg": params.content_digest_alg,
                })
            },
        );
        serde_json::json!({
            "ok": true, "method": self.method.name(), "params": params,
        })
    }
}

/// `normaliseProof(proof)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn normalise_proof(proof: Option<&Json>) -> Result<Proof, Refusal> {
    let methods = || crate::model::registry_values("proof-methods").join(", ");
    if let Some(name) = proof.and_then(Json::as_str) {
        return match Method::named(name) {
            Some(method) => Ok(Proof {
                method,
                params: None,
            }),
            None => refuse(
                codes::STS_GNAP_0001,
                format!(
                    "the key names the proofing method \"{name}\", and this \
                     authorization server implements {}.",
                    methods()
                ),
            ),
        };
    }
    let Some(object) = proof.and_then(Json::as_object) else {
        return Err(Refusal::new(
            codes::STS_GNAP_0002,
            "a key's \"proof\" must be a method name or an object with a \
             \"method\" member (RFC 9635 section 7.3).",
        ));
    };
    let text = |name: &str| object.get(name).and_then(Json::as_str);
    let Some(method) = text("method").and_then(Method::named) else {
        return refuse(
            codes::STS_GNAP_0001,
            format!(
                "the key's proof object names no method this authorization \
                 server implements ({}).",
                methods()
            ),
        );
    };
    if method != Method::Httpsig {
        return Err(Refusal::new(
            codes::STS_GNAP_0003,
            format!(
                "the \"{}\" proofing method is defined in string form only \
                 (RFC 9635 section 10.16).",
                method.name()
            ),
        ));
    }
    let held =
        |name: &str| text(name).filter(|v| !v.is_empty()).map(str::to_string);
    let (Some(alg), Some(content_digest_alg)) =
        (held("alg"), held("content-digest-alg"))
    else {
        return Err(Refusal::new(
            codes::STS_GNAP_0004,
            "an httpsig proof in object form must carry both \"alg\" and \
             \"content-digest-alg\" (RFC 9635 section 7.3.1).",
        ));
    };
    Ok(Proof {
        method,
        params: Some(HttpsigParams {
            alg,
            content_digest_alg,
        }),
    })
}

/// How a key was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jwk,
    Cert,
    CertThumbprint,
    /// A reference to a shared secret this service knows.
    Reference,
}

/// A key somebody named. Its proof has not been checked.
pub struct PresentedKey {
    pub proof: Proof,
    pub format: Format,
    /// `jkt:`, `x5t:` or `ref:` and what follows: what a grant is found by.
    pub identity: String,
    pub jwk: Option<Json>,
    /// The certificate, as DER.
    pub certificate: Option<Vec<u8>>,
    pub thumbprint: Option<String>,
    /// The JWS algorithm it proves with, when the key says one.
    pub alg: Option<String>,
    pub reference: Option<String>,
    /// What the client sent: the key object, or the reference.
    pub value: Json,
    pub(crate) key: Option<JwsKey>,
}

/// Never the key itself: it may be a shared secret.
impl fmt::Debug for PresentedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedKey")
            .field("format", &self.format)
            .field("method", &self.proof.method)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl PresentedKey {
    /// Whether the key is a shared secret.
    // A hot path, one comparison: no span.
    pub fn is_secret(&self) -> bool {
        self.key
            .as_ref()
            .is_some_and(|k| matches!(k.material, Material::Secret(_)))
    }

    /// The `kid` of a key presented as a JWK.
    // A hot path, one lookup: no span.
    pub fn kid(&self) -> Option<&str> {
        self.jwk.as_ref()?.get("kid")?.as_str()
    }

    /// `confirmationOf(descriptor)`: what a token bound to this key says.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn confirmation(&self) -> Confirmation {
        let thumbprint = || self.thumbprint.clone().unwrap_or_default();
        match self.format {
            Format::Jwk => Confirmation::Jkt(thumbprint()),
            Format::Cert | Format::CertThumbprint => {
                Confirmation::X5t(thumbprint())
            }
            Format::Reference => {
                Confirmation::Kid(self.reference.clone().unwrap_or_default())
            }
        }
    }
}

/// What a key reference stands for (section 7.1.1). The caller looks it up
/// before [`describe`] is asked.
pub enum Resolved {
    /// A shared secret, its algorithm and its proof as registered.
    Secret {
        secret: Vec<u8>,
        alg: Option<String>,
        proof: Option<Json>,
    },
    /// A registered key object.
    Key(Json),
}

/// Never the secret.
impl fmt::Debug for Resolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Resolved::Secret { .. } => "Resolved::Secret",
            Resolved::Key(_) => "Resolved::Key",
        })
    }
}

/// A certificate refused by the trust rules, under their own code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub code: ErrorCode,
    pub why: String,
}

/// What `common/certificate_trust.ts` and `common/certificate_subject.js`
/// answer about a certificate.
pub trait CertificateRules: Send + Sync {
    /// `registrationProblem('jose-bare-key', certificate)`.
    fn registration_problem(&self, der: &[u8]) -> Option<Held>;

    /// `assessSync('tls-client-self-signed', { leaf, pinned: true })`.
    fn pinned_problem(&self, der: &[u8]) -> Option<Held>;

    /// `certificateSubject.matches(member, value, der)`: the names of that
    /// kind the certificate carries, when none is the one registered.
    fn subject_matches(
        &self,
        member: &str,
        value: &str,
        der: &[u8],
    ) -> Result<(), Vec<String>>;
}

/// The reference a key member is, when it is one.
// A hot path, one comparison: no span.
pub fn reference_of(key: &Json) -> Option<&str> {
    key.as_str().filter(|r| !r.is_empty())
}

/// `describe(key, { resolveReference })`: the key a member presents.
/// `resolved` is what [`reference_of`] was looked up as.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(
    key: &Json,
    resolved: Option<Resolved>,
    rules: &dyn CertificateRules,
) -> Result<PresentedKey, Refusal> {
    if let Some(reference) = key.as_str() {
        if reference.is_empty() {
            return Err(Refusal::new(
                codes::STS_GNAP_0005,
                "a key reference must be a non-empty string.",
            ));
        }
        return by_reference(reference, resolved, rules);
    }
    let Some(object) = key.as_object() else {
        return Err(Refusal::new(
            codes::STS_GNAP_0005,
            "a key must be an object (RFC 9635 section 7.1) or a reference \
             string (section 7.1.1).",
        ));
    };
    let proof = normalise_proof(object.get("proof"))?;
    let formats = crate::model::registry_values("key-formats");
    let present: Vec<&str> = formats
        .iter()
        .map(|f| f.as_ref())
        .filter(|f| object.contains_key(*f))
        .collect();
    let [format] = present.as_slice() else {
        return refuse(
            codes::STS_GNAP_0007,
            format!(
                "a key by value must be presented in exactly one format \
                 (jwk, cert or cert#S256); this one has {} (RFC 9635 \
                 sections 7.1 and 11.35).",
                present.len()
            ),
        );
    };
    let sent = object.get(*format).unwrap_or(&Json::Null);
    match *format {
        "jwk" => by_jwk(sent, proof, key),
        "cert" => by_certificate(sent, proof, key, rules),
        _ => by_thumbprint(sent, proof, key),
    }
}

fn by_reference(
    reference: &str,
    resolved: Option<Resolved>,
    rules: &dyn CertificateRules,
) -> Result<PresentedKey, Refusal> {
    let value = Json::String(reference.to_string());
    match resolved {
        Some(Resolved::Secret { secret, alg, proof }) if !secret.is_empty() => {
            let named = proof.filter(js::truthy);
            let proof =
                normalise_proof(Some(&named.unwrap_or(json!("httpsig"))))?;
            Ok(PresentedKey {
                proof,
                format: Format::Reference,
                identity: format!("ref:{reference}"),
                jwk: None,
                certificate: None,
                thumbprint: None,
                alg: alg
                    .filter(|a| !a.is_empty())
                    .or_else(|| Some("HS256".to_string())),
                reference: Some(reference.to_string()),
                value,
                key: Some(JwsKey::secret(secret)),
            })
        }
        Some(Resolved::Key(inner)) => {
            let mut found = describe(&inner, None, rules)?;
            found.reference = Some(reference.to_string());
            found.value = value;
            Ok(found)
        }
        _ => refuse(
            codes::STS_GNAP_0006,
            "the key reference is not one this authorization server knows \
             (RFC 9635 section 7.1.1).",
        ),
    }
}

fn by_thumbprint(
    sent: &Json,
    proof: Proof,
    value: &Json,
) -> Result<PresentedKey, Refusal> {
    let thumbprint = js::or_empty(Some(sent));
    let shaped = thumbprint.len() == 43
        && thumbprint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !shaped {
        return refuse(
            codes::STS_GNAP_0009,
            "the key's \"cert#S256\" member is not a base64url SHA-256 \
             thumbprint (RFC 8705).",
        );
    }
    Ok(PresentedKey {
        proof,
        format: Format::CertThumbprint,
        identity: format!("x5t:{thumbprint}"),
        jwk: None,
        certificate: None,
        thumbprint: Some(thumbprint),
        alg: None,
        reference: None,
        value: value.clone(),
        key: None,
    })
}

static PEM_LABEL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new("-----(BEGIN|END) CERTIFICATE-----")
        .map_err(|e| tracing::error!("the PEM label pattern: {e}"))
        .ok()
});

/// `certificateFrom(value)`: PEM, or its base64 alone.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_from(value: &Json) -> Option<Entry> {
    let text = js::or_empty(Some(value));
    let text: String = PEM_LABEL
        .as_ref()?
        .replace_all(&text, "")
        .chars()
        .filter(|c| !(c.is_whitespace() || *c == '\u{feff}'))
        .collect();
    let base64 = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
    if !base64 {
        return None;
    }
    Entry::from_der(&node_base64(&text))
}

fn by_certificate(
    sent: &Json,
    proof: Proof,
    value: &Json,
    rules: &dyn CertificateRules,
) -> Result<PresentedKey, Refusal> {
    let unreadable = || {
        refuse(
            codes::STS_GNAP_0008,
            "the key's \"cert\" member is not a PEM X.509 certificate.",
        )
    };
    let Some(certificate) = certificate_from(sent) else {
        return unreadable();
    };
    if let Some(held) = rules.registration_problem(&certificate.der) {
        return refuse(
            held.code,
            format!("the key's \"cert\" member is refused: {}", held.why),
        );
    }
    let (key, alg) = match post_quantum_key(&certificate.der)? {
        Some((key, alg)) => (key, Some(alg)),
        None => {
            let Ok(public) = certificate.x509.public_key() else {
                return unreadable();
            };
            let key = JwsKey::of(Material::Public(public));
            let alg = alg_of_key(&key).map(str::to_string);
            (key, alg)
        }
    };
    let thumbprint = certificate_thumbprint(&certificate.der);
    Ok(PresentedKey {
        proof,
        format: Format::Cert,
        identity: format!("x5t:{thumbprint}"),
        jwk: None,
        certificate: Some(certificate.der),
        thumbprint: Some(thumbprint),
        alg,
        reference: None,
        value: value.clone(),
        key: Some(key),
    })
}

/// `akpOfCertificate(certificate)`: a post-quantum certificate's key.
fn post_quantum_key(der: &[u8]) -> Result<Option<(JwsKey, String)>, Refusal> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let Some((found, public)) = certificate_spki_der(&encoded)
        .ok()
        .and_then(|spki| pq_x509::decode_spki(&spki))
    else {
        return Ok(None);
    };
    let registry = Registry::get();
    let alg = registry.post_quantum_jose_names().into_iter().find(|name| {
        registry
            .spelling(name, Surface::X509)
            .and_then(Json::as_str)
            .is_some_and(|x509| x509.eq_ignore_ascii_case(found.id))
    });
    let problem = match &alg {
        Some(alg) => length_problem(alg, public.len()),
        None => Some(format!(
            "a {} key, which no post-quantum JWS algorithm names",
            found.id
        )),
    };
    match (problem, alg) {
        (None, Some(alg)) => Ok(Some((
            JwsKey::of(Material::Akp {
                alg: Some(alg.clone()),
                public,
                private: None,
            }),
            alg,
        ))),
        (problem, _) => refuse(
            codes::STS_GNAP_0015,
            format!(
                "the key's \"cert\" member carries {}, so it cannot prove a \
                 request (RFC 9964).",
                problem.unwrap_or_default()
            ),
        ),
    }
}

/// `jwsAlgForKeyObject(key)`.
fn alg_of_key(key: &JwsKey) -> Option<&'static str> {
    let spki = key.public_key().ok()?.public_key_to_der().ok()?;
    let found = public_key_from_spki(&spki);
    let kind = found.kind.to_string();
    Some(match (kind.as_str(), found.curve.as_str()) {
        ("rsa" | "rsa-pss", _) => "RS256",
        ("ec", "secp384r1") => "ES384",
        ("ec", "secp521r1") => "ES512",
        ("ec", _) => "ES256",
        ("ed25519", _) => "EdDSA",
        _ => return None,
    })
}

fn is_post_quantum(family: Family) -> bool {
    matches!(
        family,
        Family::MlDsa { .. } | Family::SlhDsa { .. } | Family::Composite(_)
    )
}

fn kty_of(family: Family) -> &'static str {
    match family {
        Family::Rsa(_) | Family::RsaPss(_) => "RSA",
        Family::Ec { .. } => "EC",
        family if is_post_quantum(family) => "AKP",
        Family::Hmac(_) => "oct",
        _ => "OKP",
    }
}

/// `pqKeyShapeProblem(alg, jwk, pub)`: the length of a public key.
fn length_problem(alg: &str, length: usize) -> Option<String> {
    let lengths = JwsAlg::by_name(alg)?.akp_public_lengths();
    if lengths.is_empty() || lengths.contains(&length) {
        return None;
    }
    let wanted: Vec<String> = lengths.iter().map(usize::to_string).collect();
    Some(format!(
        "an AKP \"pub\" of {length} bytes, where an {alg} public key is {} \
         bytes",
        wanted.join(" or ")
    ))
}

/// `akpPublicKeyProblem(jwk)`, of a key whose algorithm is a post-quantum
/// one, or the public key.
fn akp_public(alg: &str, jwk: &Json) -> Result<Vec<u8>, String> {
    let sent = jwk.get("pub").and_then(Json::as_str).unwrap_or("");
    let public = URL_SAFE_NO_PAD
        .decode(sent)
        .ok()
        .filter(|public| !public.is_empty())
        .ok_or("an AKP key whose \"pub\" is not canonical base64url")?;
    match length_problem(alg, public.len()) {
        Some(problem) => Err(problem),
        None => Ok(public),
    }
}

fn by_jwk(
    jwk: &Json,
    proof: Proof,
    value: &Json,
) -> Result<PresentedKey, Refusal> {
    let Some(object) = jwk.as_object() else {
        return refuse(
            codes::STS_GNAP_0010,
            "the key's \"jwk\" member must be a JSON Web Key object.",
        );
    };
    let kty = object.get("kty");
    if kty.and_then(Json::as_str) == Some("oct")
        || PRIVATE_MEMBERS.iter().any(|m| object.contains_key(*m))
    {
        return refuse(
            codes::STS_GNAP_0011,
            "a key by value must be a PUBLIC key; this JWK carries private \
             or symmetric key material (RFC 9635 sections 7.1 and 7.1.2).",
        );
    }
    let text = |name: &str| {
        object
            .get(name)
            .and_then(Json::as_str)
            .filter(|v| !v.is_empty())
    };
    let (Some(alg), Some(_)) =
        (text("alg").filter(|a| *a != "none"), text("kid"))
    else {
        return refuse(
            codes::STS_GNAP_0012,
            "a JWK presented in GNAP must carry \"alg\" (not \"none\") and \
             \"kid\" (RFC 9635 section 7.1).",
        );
    };
    let family = ALGS.iter().find(|row| row.name == alg).map(|r| r.family);
    let Some(family) = family.filter(|f| {
        !matches!(f, Family::Hmac(_))
            && kty.and_then(Json::as_str) == Some(kty_of(*f))
    }) else {
        return refuse(
            codes::STS_GNAP_0013,
            format!(
                "the JWK's alg \"{alg}\" is not an asymmetric JWS algorithm \
                 for a {} key.",
                js::string_of(kty)
            ),
        );
    };
    let unusable = |why: String| {
        refuse(
            codes::STS_GNAP_0014,
            format!("the JWK does not import as a public key: {why}"),
        )
    };
    let key = if is_post_quantum(family) {
        if let Err(problem) = akp_public(alg, jwk) {
            return unusable(format!("it is {problem} (RFC 9964 section 3)."));
        }
        // An AKP key carries its `use` and `key_ops` to the verifier.
        JwsKey::from_jwk(jwk)
    } else {
        JwsKey::from_jwk(jwk).map(|key| JwsKey::of(key.material))
    };
    let key = match key {
        Ok(key) => key,
        Err(e) => return unusable(e.to_string()),
    };
    let Some(thumbprint) = thumbprint(jwk) else {
        return unusable(format!(
            "this {} key is missing a member its thumbprint is over.",
            js::string_of(kty)
        ));
    };
    Ok(PresentedKey {
        proof,
        format: Format::Jwk,
        identity: format!("jkt:{thumbprint}"),
        jwk: Some(jwk.clone()),
        certificate: None,
        thumbprint: Some(thumbprint),
        alg: Some(alg.to_string()),
        reference: None,
        value: value.clone(),
        key: Some(key),
    })
}
