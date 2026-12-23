// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The rules of a Credential Request (`vc_issuer.ts`, OpenID4VCI sections 8
//! to 11): which credential it may ask for, how the answer is encrypted,
//! which proofs it carries, and whose DID a credential may be bound to.
//!
//! NOTHING IS ISSUED THAT THE ACCESS TOKEN DOES NOT AUTHORIZE.
//! [`authorize`] is the one maker of an [`Authorized`] configuration: by a
//! `credential_identifier` the token response granted, or by a
//! configuration the token's scope or `authorization_details` names.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_oauth::js::{node_base64url, truthy};

use crate::configs::{
    config, config_of_identifier, CredentialConfig, Format, CONFIGS,
};
use crate::data_integrity::{suite_for, unsupported_reason};
use crate::js;
use crate::offers::{key_of, random_id};
use crate::ports::{Claimed, OneTimeValues, Randomness, Settings};
use crate::proofs::{HolderKeys, Proofs, VciRefusal};
use crate::properties::{CLAIM_SKEW_MS, DAY_MS, STATUS_SIGNING_SKEW_MS};
use crate::VcResult;

type Outcome<T> = Result<T, VciRefusal>;

/// The scope of the claim that spends a transaction_id: only who won it
/// takes the row out (`StoreSpec::spent_by`).
pub const DEFERRED_CLAIM: &str = "oid4vci.deferred-transaction";

/// An access token as the credential endpoint was presented one
/// (`presentedIssuerToken()`), which has been refused already if it is
/// revoked, or not verified where the mode says it must be.
#[derive(Debug, Clone, PartialEq)]
pub struct PresentedToken {
    /// What it says. In development a token nobody verified is read too.
    pub claims: Json,
    /// Whether this realm signed it (`verifyOwnJws()`).
    pub own: bool,
}

impl PresentedToken {
    fn details(&self) -> impl Iterator<Item = &Json> {
        let details = self.claims.get("authorization_details");
        details.and_then(Json::as_array).into_iter().flatten()
    }

    /// `grantedIdentifiers()`: only a token this realm signed grants any.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn granted_identifiers(&self) -> Vec<&str> {
        if !self.own {
            return Vec::new();
        }
        self.details()
            .filter_map(|one| one["credential_identifiers"].as_array())
            .flatten()
            .filter_map(Json::as_str)
            .collect()
    }

    /// `requestedClaimPaths()`: the claims the wallet asked for when it
    /// asked for the token.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn requested_claims(&self, config_id: &str) -> Option<Vec<Json>> {
        if !self.own {
            return None;
        }
        self.details()
            .filter(|one| {
                let named = one.get("credential_configuration_id");
                !truthy(named)
                    || named.and_then(Json::as_str) == Some(config_id)
            })
            .filter_map(|one| one["claims"].as_array())
            .filter(|claims| !claims.is_empty())
            .last()
            .map(|claims| {
                let paths = claims.iter().map(|one| &one["path"]);
                paths.filter(|path| path.is_array()).cloned().collect()
            })
    }

    /// `configurationRefusal()`'s question.
    fn names(&self, one: &CredentialConfig) -> bool {
        let by_scope = match self.claims.get("scope") {
            Some(Json::Array(list)) => {
                list.iter().any(|scope| js::text(Some(scope)) == one.scope)
            }
            None | Some(Json::Null) => false,
            other => {
                js::text(other).split(js::is_space).any(|s| s == one.scope)
            }
        };
        by_scope
            || self.details().any(|detail| {
                detail["type"] == "openid_credential"
                    && detail["credential_configuration_id"] == one.id
            })
    }
}

/// A configuration this request may be issued. Only [`authorize`] makes
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorized {
    config: &'static CredentialConfig,
}

impl Authorized {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn config(&self) -> &'static CredentialConfig {
        self.config
    }
}

/// Which credential the request names, and that its token may have it.
/// `issues_unauthorized` is
/// `mode.issuesUnauthorizedCredentialConfigurations()`, which product
/// answers no.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authorize(
    body: &Json,
    token: &PresentedToken,
    issues_unauthorized: bool,
) -> Outcome<Authorized> {
    let member = |name: &str| body.get(name).filter(|one| truthy(Some(one)));
    let identifier = member("credential_identifier");
    let config_id = member("credential_configuration_id");
    let granted = token.granted_identifiers();
    let refuse = |error, code, description: String| {
        Err(VciRefusal::new(error, code, description))
    };
    if identifier.is_some() && config_id.is_some() {
        return refuse(
            "invalid_credential_request",
            codes::STS_VC_0009,
            "credential_identifier and credential_configuration_id are \
             mutually exclusive; send one."
                .to_string(),
        );
    }
    if let Some(identifier) = identifier {
        let unknown = "unknown_credential_identifier";
        if granted.is_empty() {
            return refuse(
                unknown,
                codes::STS_VC_0010,
                "credential_identifier may only be used when the token \
                 response granted credential_identifiers (this authorization \
                 used a scope, so send credential_configuration_id instead)."
                    .to_string(),
            );
        }
        let named = identifier.as_str().filter(|one| granted.contains(one));
        let Some(named) = named else {
            return refuse(
                unknown,
                codes::STS_VC_0011,
                format!(
                    "credential_identifier \"{}\" was not granted by the \
                     token response. Granted: {}",
                    js::text(Some(identifier)),
                    granted.join(", ")
                ),
            );
        };
        let config = config_of_identifier(named).unwrap_or(&CONFIGS[0]);
        return Ok(Authorized { config });
    }
    let Some(config_id) = config_id else {
        return refuse(
            "invalid_credential_request",
            codes::STS_VC_0014,
            "Name the credential: credential_identifier (when one was \
             granted) or credential_configuration_id."
                .to_string(),
        );
    };
    if !granted.is_empty() {
        return refuse(
            "invalid_credential_request",
            codes::STS_VC_0012,
            "the token response granted credential_identifiers, so \
             credential_configuration_id MUST NOT be used (OID4VCI section \
             8.2)."
                .to_string(),
        );
    }
    let unknown = "unknown_credential_configuration";
    let Some(config) = config_id.as_str().and_then(config) else {
        let ids: Vec<String> = CONFIGS
            .iter()
            .map(|one| format!("\"{}\"", one.id))
            .collect();
        return refuse(
            unknown,
            codes::STS_VC_0013,
            format!(
                "This issuer offers credential_configuration_id {}.",
                ids.join(" and ")
            ),
        );
    };
    if !token.names(config) {
        if !issues_unauthorized {
            return refuse(
                unknown,
                codes::STS_VC_0188,
                format!(
                    "credential_configuration_id \"{}\" is not authorized by \
                     this access token: its scope does not carry \"{}\" and \
                     its authorization_details name no openid_credential \
                     entry for it. Ask for that scope, or for that \
                     configuration in authorization_details, when the token \
                     is requested (OpenID4VCI section 8.2).",
                    config.id, config.scope
                ),
            );
        }
        tracing::info!(
            "oid4vci: issuing \"{}\" on a token that does not authorize it, \
             as development does; product mode refuses it.",
            config.id
        );
    }
    Ok(Authorized { config })
}

/// The key algorithms a response may be encrypted to beside the two
/// classical ones: ML-KEM's and HPKE's (`helpers.offeredJweAlgs()` over
/// them, and `crypto.js`'s two questions about a key).
pub trait KemRecipients: Send + Sync {
    /// Empty where `keys.offerKemEncryption` is off.
    fn offered(&self) -> Vec<String>;
    /// `jweRecipientKeyFits(alg, jwk)`.
    fn fits(&self, alg: &str, jwk: &Json) -> bool;
    /// `jweRecipientKeyNeed(alg)`, with its article.
    fn need(&self, alg: &str) -> String;
}

/// The curves a response may be encrypted to with ECDH-ES.
pub const ENCRYPTION_CURVES: [&str; 3] = ["P-256", "P-384", "P-521"];
pub const RSA_ALG: &str = "RSA-OAEP-256";
pub const EC_ALG: &str = "ECDH-ES";
/// `IMPLEMENTED_ENC_VALUES`.
pub const ENC_VALUES: [&str; 2] = ["A128GCM", "A256GCM"];

/// `encValuesFrom()`: a setting's content encryptions that are implemented
/// here, or all of them where it names none.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn enc_values(settings: &dyn Settings, key: &str) -> Vec<&'static str> {
    let usable: Vec<&'static str> = settings
        .list(key)
        .iter()
        .filter_map(|named| ENC_VALUES.into_iter().find(|one| one == named))
        .collect();
    if usable.is_empty() {
        tracing::error!(
            "{}{} names no content encryption this issuer implements, so {} \
             are used instead.",
            sts_core::log::tag(codes::STS_VC_0001),
            key,
            ENC_VALUES.join(" and ")
        );
        return ENC_VALUES.to_vec();
    }
    usable
}

/// How the answer is encrypted. Only [`response_encryption`] makes one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseEncryption {
    pub jwk: Json,
    pub alg: String,
    pub enc: String,
    /// `zip: DEF`.
    pub deflate: bool,
}

/// `encryptionProblem()`, and the refusal of an answer in the clear where
/// `oid4vci.responseEncryptionRequired` asks for an encrypted one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn response_encryption(
    body: &Json,
    settings: &dyn Settings,
    kem: &dyn KemRecipients,
) -> Outcome<Option<ResponseEncryption>> {
    let refuse = |code, description: String| {
        Err(VciRefusal::new(
            "invalid_encryption_parameters",
            code,
            description,
        ))
    };
    let asked = body.get("credential_response_encryption");
    let Some(asked) = asked.filter(|one| truthy(Some(one))) else {
        if settings.flag("oid4vci.responseEncryptionRequired") {
            return refuse(
                codes::STS_VC_0015,
                "This issuer advertises \
                 credential_response_encryption.encryption_required = true, \
                 so the Credential Request must carry \
                 credential_response_encryption."
                    .to_string(),
            );
        }
        return Ok(None);
    };
    match encryption_of(asked, settings, kem) {
        Ok(encryption) => Ok(Some(encryption)),
        Err(problem) => refuse(codes::STS_VC_0016, problem),
    }
}

/// The algorithm a KEM key names, or why the key it is may not be used.
fn kem_alg(jwk: &Json, kem: &dyn KemRecipients) -> Result<String, String> {
    let offered = kem.offered();
    let alg = js::or_empty(jwk.get("alg"));
    if !offered.contains(&alg) {
        if jwk["kty"] != "AKP" {
            return Ok(String::new());
        }
        if offered.is_empty() {
            return Err("credential_response_encryption.jwk is an AKP key, \
                        and this issuer offers no ML-KEM or HPKE encryption \
                        (keys.offerKemEncryption is off in this realm)."
                .to_string());
        }
        return Err(format!(
            "credential_response_encryption.jwk is an AKP key, and an AKP \
             key names its algorithm: this issuer encrypts to one whose \
             `alg` is one of {}; this one says \"{}\".",
            offered.join(", "),
            if alg.is_empty() { "(none)" } else { &alg }
        ));
    }
    if !kem.fits(&alg, jwk) {
        return Err(format!(
            "credential_response_encryption.jwk names alg \"{}\", which \
             needs {}, and this key is not one.",
            alg,
            kem.need(&alg)
        ));
    }
    Ok(alg)
}

fn encryption_of(
    asked: &Json,
    settings: &dyn Settings,
    kem: &dyn KemRecipients,
) -> Result<ResponseEncryption, String> {
    let jwk = &asked["jwk"];
    let kem_alg = kem_alg(jwk, kem)?;
    let has =
        |names: [&str; 2]| names.iter().all(|name| truthy(jwk.get(*name)));
    let rsa = jwk["kty"] == "RSA" && has(["n", "e"]);
    let curve = jwk["crv"].as_str().unwrap_or("");
    let ec = jwk["kty"] == "EC"
        && has(["x", "y"])
        && ENCRYPTION_CURVES.contains(&curve);
    if !rsa && !ec && kem_alg.is_empty() {
        return Err(format!(
            "credential_response_encryption.jwk must be an RSA public key \
             (for {}) or an EC public key on {} (for ECDH-ES).",
            RSA_ALG,
            ENCRYPTION_CURVES.join(", ")
        ));
    }
    let native = if rsa { RSA_ALG } else { EC_ALG };
    let named = [jwk.get("alg"), asked.get("alg")];
    let named = named.into_iter().find(|one| truthy(*one));
    let alg = named.map_or(native.to_string(), js::text);
    if kem_alg.is_empty() && alg != native {
        return Err(format!(
            "This issuer encrypts to {} key with {} only; \"{}\" was \
             requested.",
            if rsa { "an RSA" } else { "an EC" },
            native,
            alg
        ));
    }
    let offered = enc_values(settings, "oid4vci.responseEncryptionEncValues");
    let enc = asked.get("enc");
    if !truthy(enc) {
        return Err(format!(
            "credential_response_encryption.enc is required ({}).",
            offered.join(" or ")
        ));
    }
    let Some(enc) = enc
        .and_then(Json::as_str)
        .filter(|enc| offered.contains(enc))
    else {
        return Err(format!(
            "This issuer supports enc {}; \"{}\" was requested.",
            offered.join(" or "),
            js::text(enc)
        ));
    };
    let zip = asked.get("zip");
    if zip.is_some_and(|zip| zip != "DEF") {
        return Err(format!(
            "This issuer compresses responses with zip DEF only; \"{}\" was \
             requested.",
            js::text(zip)
        ));
    }
    Ok(ResponseEncryption {
        jwk: jwk.clone(),
        alg: if kem_alg.is_empty() { alg } else { kem_alg },
        enc: enc.to_string(),
        deflate: zip.is_some(),
    })
}

/// The proofs of a request: `proofs`, or the single `proof` of an earlier
/// draft.
#[tracing::instrument(level = "debug", skip(body))]
pub fn proofs(body: &Json, batch: usize) -> Outcome<Proofs> {
    let texts = |list: &Vec<Json>| -> Vec<String> {
        list.iter().map(|one| js::text(Some(one))).collect()
    };
    let named = |kind: &str| {
        body["proofs"][kind]
            .as_array()
            .filter(|list| !list.is_empty())
    };
    let single = body["proof"].get("jwt").filter(|one| truthy(Some(one)));
    let found =
        match (named("jwt"), named("attestation"), single) {
            (Some(list), _, _) => Proofs::Jwt(texts(list)),
            (_, Some(list), _) => Proofs::Attestation(texts(list)),
            (_, _, Some(one)) => Proofs::Jwt(vec![js::text(Some(one))]),
            _ => return Err(VciRefusal::new(
                "invalid_proof",
                codes::STS_VC_0017,
                "A proof is required: proofs.jwt (a proof of possession) or \
                 proofs.attestation (a key attestation).",
            )),
        };
    // How many keys the attestations may attest is asked once they are read.
    if let Proofs::Jwt(list) = &found {
        if list.len() > batch {
            return Err(VciRefusal::new(
                "invalid_credential_request",
                codes::STS_VC_0018,
                format!(
                    "This issuer accepts at most {} proofs in one request \
                     (batch_credential_issuance.batch_size); {} were sent.",
                    batch,
                    list.len()
                ),
            ));
        }
    }
    Ok(found)
}

/// An `ldp_vc` is bound to a key its holder can make a Data Integrity proof
/// with.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fit_for(config: &CredentialConfig, keys: &HolderKeys) -> Outcome<()> {
    if config.format != Format::LdpVc {
        return Ok(());
    }
    let unfit = keys
        .keys()
        .iter()
        .find(|key| suite_for(key.jwk()).is_none());
    match unfit {
        None => Ok(()),
        Some(key) => Err(VciRefusal::new(
            "invalid_proof",
            codes::STS_VC_0080,
            format!(
                "An ldp_vc credential is bound to a key its holder proves \
                 with a Data Integrity cryptosuite, and none covers this \
                 key: {} Use a P-256, P-384, Ed25519 or ML-DSA-44 key.",
                unsupported_reason(key.jwk())
            ),
        )),
    }
}

/// How a DID came to be enrolled for a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enrolment {
    /// Published with a key this realm keeps.
    RealmKept,
    /// Published with a key this realm handed over, not proved since.
    HandedOver,
    Other,
}

/// The people of the realm and their DIDs (`siop.ts`, `account_state.ts`).
pub trait People: Send + Sync {
    /// `nameForSubject(subject)`, or empty.
    fn name_for_subject(&self, subject: &str) -> String;
    /// `subjectForName(name)`, or empty.
    fn subject_for_name(&self, name: &str) -> String;
    fn account_disabled(&self, username: &str) -> bool;
    /// The DIDs this person proved.
    fn proven(&self, username: &str) -> Vec<String>;
    /// Every DID enrolled for them.
    fn enrolled(&self, username: &str) -> Vec<(String, Enrolment)>;
    /// Whom a DID is enrolled for, or empty.
    fn owner_of(&self, did: &str) -> String;
}

/// `vcIssued.subjectFromToken()`: the person an access token this realm
/// verified was issued to for credentials, or empty. `disowned` is whether
/// a sign-out revoked it since.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_subject(
    token: &PresentedToken,
    verified: bool,
    disowned: bool,
    people: &dyn People,
) -> String {
    let sub = js::or_empty(token.claims.get("sub"));
    let urn = sub.get(..9).unwrap_or("");
    if !verified || disowned || !urn.eq_ignore_ascii_case("urn:uuid:") {
        return String::new();
    }
    let name = people.name_for_subject(&sub);
    if name.is_empty() || people.subject_for_name(&name) != sub {
        return String::new();
    }
    let scope = js::or_empty(token.claims.get("scope"));
    let by_scope = scope
        .split(js::is_space)
        .any(|one| CONFIGS.iter().any(|config| config.scope == one));
    let details = token.claims.get("authorization_details");
    let by_details = js::many(details)
        .iter()
        .any(|one| one["type"] == "openid_credential");
    if by_scope || by_details {
        sub
    } else {
        String::new()
    }
}

/// `didBindingRefusal()`: a credential bound to a person's DID is bound to
/// one they proved, by proofs that name it. Asked again when a deferred
/// credential is collected.
#[tracing::instrument(level = "debug", skip_all, fields(kids = kids.len()))]
pub fn did_binding(
    person: &str,
    kids: &[&str],
    format: Format,
    people: &dyn People,
) -> Outcome<()> {
    let refuse = |code, description: &str| {
        Err(VciRefusal::new("invalid_proof", code, description))
    };
    let deny = |code, description: &str| {
        Err(VciRefusal::new(
            "credential_request_denied",
            code,
            description,
        ))
    };
    if kids.is_empty() || kids.iter().any(|kid| kid.is_empty()) {
        return refuse(
            codes::STS_VC_0145,
            "This credential is bound to your DID: every proof must name its \
             key by a kid that is a did:jwk or did:key URL, not by a jwk or \
             a key attestation.",
        );
    }
    let username = if person.is_empty() {
        String::new()
    } else {
        people.name_for_subject(person)
    };
    if username.is_empty() {
        return deny(
            codes::STS_VC_0146,
            "This credential is bound to the DID of the person the access \
             token names, and this token names nobody this issuer can vouch \
             for (it was not verified here, was revoked by a sign-out, was \
             not granted for credential issuance, or names no account).",
        );
    }
    if people.account_disabled(&username) {
        return deny(
            codes::STS_VC_0147,
            "The account this credential would be about is disabled.",
        );
    }
    let proven = people.proven(&username);
    let enrolled = people.enrolled(&username);
    for kid in kids {
        let did = kid.split(['?', '#']).next().unwrap_or("");
        if did.starts_with("did:web:") && format == Format::LdpVc {
            return refuse(
                codes::STS_VC_0166,
                "An ldp_vc names its holder by the DID alone, with no \
                 version of its keys, so it is not bound to a did:web; prove \
                 with a did:jwk or did:key, or ask for a dc+sd-jwt or \
                 jwt_vc_json.",
            );
        }
        if proven.iter().any(|one| one == did) {
            continue;
        }
        let row = enrolled.iter().find(|(subject, _)| subject == did);
        match row.map(|(_, how)| how) {
            Some(Enrolment::RealmKept) => {
                return refuse(
                    codes::STS_VC_0165,
                    "The proof's DID was published for you with a key this \
                     realm keeps, which no wallet holds, so a credential is \
                     not bound to it.",
                )
            }
            Some(Enrolment::HandedOver) => {
                return refuse(
                    codes::STS_VC_0165,
                    "The proof's DID was published for you with a key this \
                     realm handed over, and nobody has proved it with a \
                     wallet. Prove it on your portal's Self-issued IDs page, \
                     then ask again.",
                )
            }
            Some(Enrolment::Other) => {
                return refuse(
                    codes::STS_VC_0149,
                    "The proof's DID was enrolled for you by an \
                     administrator and never proved. Prove it with your \
                     wallet on your portal's Self-issued IDs page, then ask \
                     again.",
                )
            }
            None => {}
        }
        let owner = people.owner_of(did);
        if !owner.is_empty() && owner != username {
            return refuse(
                codes::STS_VC_0150,
                "The proof's DID is enrolled for somebody else, and this \
                 credential is bound to a DID of yours.",
            );
        }
        return refuse(
            codes::STS_VC_0148,
            "The proof's DID is not one you have enrolled here (or it was \
             removed). Enrol it with your wallet on your portal's \
             Self-issued IDs page, then ask again.",
        );
    }
    Ok(())
}

/// `unlinkableTimes()`: when a credential issued at `now_s` is valid, in
/// whole hours, so that the times single out nobody.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn unlinkable_times(settings: &dyn Settings, now_s: i64) -> (i64, i64) {
    const HOUR: i64 = 3600;
    let until = now_s + lifetime_s(settings);
    let nbf = now_s.div_euclid(HOUR) * HOUR;
    (nbf, (until + HOUR - 1).div_euclid(HOUR) * HOUR)
}

/// `credentialLifetimeSeconds()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn lifetime_s(settings: &dyn Settings) -> i64 {
    match settings.number("oid4vci.credentialLifetimeS") {
        seconds if seconds > 0 => seconds,
        _ => 30 * 24 * 3600,
    }
}

/// `mdocValidityMs()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn mdoc_validity_ms(settings: &dyn Settings) -> i64 {
    match settings.number("oid4vci.mdocValidityDays") {
        days if days >= 1 => days * DAY_MS,
        _ => 365 * DAY_MS,
    }
}

/// `statusExpiryFor()`: how long a credential's status entry is kept.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn status_expiry_ms(
    settings: &dyn Settings,
    format: Format,
    now_ms: i64,
) -> i64 {
    let until = match format {
        Format::MsoMdoc => now_ms + mdoc_validity_ms(settings),
        Format::SdJwtVc | Format::JwtVcJson => {
            unlinkable_times(settings, now_ms.div_euclid(1000)).1 * 1000
        }
        Format::LdpVc => now_ms + lifetime_s(settings) * 1000,
    };
    until + STATUS_SIGNING_SKEW_MS
}

/// A credential a wallet collects later. It holds the person's claims and
/// their keys, and no token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Deferred {
    pub config_id: String,
    pub claims: Json,
    pub holder_name: String,
    pub holder_jwks: Vec<Json>,
    /// The DID URLs it is bound to, or empty.
    pub holder_kids: Vec<String>,
    pub sign_in_subject: String,
    pub signing_alg: String,
    pub encryption: Option<ResponseEncryption>,
    #[serde(rename = "readyAt")]
    pub ready_at_ms: i64,
    #[serde(rename = "expires")]
    pub expires_ms: i64,
}

/// The deferred credentials, keyed by [`key_of`].
pub trait DeferredStore: Send + Sync {
    fn put(&self, key: &str, record: Deferred);
    fn get(&self, key: &str) -> Option<Deferred>;
    fn remove(&self, key: &str);
}

/// What the deferred endpoint does with a `transaction_id`.
#[derive(Debug, Clone, PartialEq)]
pub enum Collected {
    /// Not yet: 202, and the same `transaction_id`.
    Pending,
    /// It is this request's, and is no longer in the store.
    Ready(Box<Deferred>),
}

/// Records a deferred credential, and answers its `transaction_id`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn defer(
    store: &dyn DeferredStore,
    random: &dyn Randomness,
    record: Deferred,
) -> VcResult<String> {
    let id = random_id(random, 16)?;
    store.put(&key_of(&id)?, record);
    Ok(id)
}

/// `POST /oid4vci/deferred_credential`'s rule. The CLAIM is what makes a
/// credential one request's, on every node; only the request that won it
/// takes the row out, because a loser that did would end first and undo the
/// one still signing.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn collect(
    store: &dyn DeferredStore,
    once: &dyn OneTimeValues,
    transaction_id: &str,
    now_ms: i64,
) -> Outcome<Collected> {
    let unknown = || {
        VciRefusal::new(
            "invalid_transaction_id",
            codes::STS_VC_0020,
            "That transaction_id was not issued by this Credential Issuer, \
             or it has already been used.",
        )
    };
    let key = key_of(transaction_id)?;
    let record = store.get(&key).ok_or_else(unknown)?;
    if record.expires_ms < now_ms {
        return Err(unknown());
    }
    if now_ms < record.ready_at_ms {
        return Ok(Collected::Pending);
    }
    let ttl_ms = record.expires_ms - now_ms + CLAIM_SKEW_MS;
    match once.claim(DEFERRED_CLAIM, transaction_id, ttl_ms).await {
        Claimed::First => {
            store.remove(&key);
            Ok(Collected::Ready(Box::new(record)))
        }
        Claimed::Used | Claimed::Unavailable(_) => Err(unknown()),
    }
}

/// `NOTIFICATION_EVENTS`.
pub const NOTIFICATION_EVENTS: [&str; 3] = [
    "credential_accepted",
    "credential_failure",
    "credential_deleted",
];

/// A wallet's notification (section 11), read. `expires_ms` is when the
/// `notification_id` it names expires, where this realm issued one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn notification(
    body: &Json,
    expires_ms: &dyn Fn(&str) -> Option<i64>,
    now_ms: i64,
) -> Outcome<(String, &'static str, String)> {
    let id = js::or_empty(body.get("notification_id"));
    if !expires_ms(&id).is_some_and(|expires| expires >= now_ms) {
        return Err(VciRefusal::new(
            "invalid_notification_id",
            codes::STS_VC_0022,
            "That notification_id was not issued by this Credential Issuer, \
             or it has expired.",
        ));
    }
    let said = js::or_empty(body.get("event"));
    let event = NOTIFICATION_EVENTS.into_iter().find(|one| *one == said);
    let Some(event) = event else {
        return Err(VciRefusal::new(
            "invalid_notification_request",
            codes::STS_VC_0023,
            format!(
                "event must be one of {}; got \"{}\".",
                NOTIFICATION_EVENTS.join(", "),
                said
            ),
        ));
    };
    let description = body["event_description"].as_str().unwrap_or("");
    Ok((id, event, description.to_string()))
}

/// The key id and algorithm an encrypted request names, which choose the
/// key it is opened with (`decryptJweRequest()`) and prove nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn request_key_named(jwe: &str) -> (String, String) {
    let first = jwe.split('.').next().unwrap_or("");
    let header: Json =
        serde_json::from_slice(&node_base64url(first)).unwrap_or_default();
    let member = |name: &str| js::or_empty(header.get(name));
    (member("alg"), member("kid"))
}
