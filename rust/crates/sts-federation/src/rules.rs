// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register's rules over one relationship: whether it is ready, how it
//! encrypts, what each attribute may be set to, and what an application may
//! authenticate through. Nothing here reads or writes the directory; what a
//! rule asks of the service comes through [`Facts`].

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_registers::js;

use crate::pattern;
use crate::providers;
use crate::record::{bool_of, non_negative_int, Record};
use crate::surface::{self, ALGORITHMS};

/// What the rules ask of the realm they run in.
pub trait Facts: Send + Sync {
    /// `config.value(key)`.
    fn setting(&self, key: &str) -> Json;
    /// A predicate of `common/mode.js`, by its name.
    fn mode(&self, predicate: &str) -> bool;
}

/// Why something was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: ErrorCode,
    /// What is recorded.
    pub why: String,
    /// What the caller is told.
    pub message: String,
}

fn problem<T>(
    code: ErrorCode,
    why: impl Into<String>,
    message: impl Into<String>,
) -> Result<T, Problem> {
    Err(Problem {
        code,
        why: why.into(),
        message: message.into(),
    })
}

/// `consumerProvidersOn()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn consumer_providers_on(facts: &dyn Facts) -> bool {
    let value = facts.setting("federation.consumerProviders");
    bool_of(&js::or_empty(Some(&value)), false)
}

/// `provisionCapOf(record)`: 0 is no cap.
#[tracing::instrument(level = "debug", skip_all)]
pub fn provision_cap(facts: &dyn Facts, record: &Record) -> f64 {
    let own = record.trimmed("fedProvisionCap");
    if own.is_empty() && record.is_consumer() {
        let value = facts.setting("federation.consumerProvisionCap");
        return non_negative_int(&js::unless_null(Some(&value)));
    }
    non_negative_int(own)
}

// ---------------------------------------------------------------------------
// Encryption.
// ---------------------------------------------------------------------------

/// How what a partner sends is encrypted (`encryptionPolicyOf()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionPolicy {
    pub jose: bool,
    pub key_type: String,
    pub management: String,
    pub content: String,
}

/// `defaultKeyTypeFor(protocol)`.
fn default_key_type(protocol: &str) -> &'static str {
    if protocol == "oidc" {
        "ec-p256"
    } else {
        "rsa-3072"
    }
}

/// `defaultManagementFor(family, keyType)`.
fn default_management(jose: bool, key_type: &str) -> String {
    if ALGORITHMS.jose_only_key_types.iter().any(|t| t == key_type) {
        if let Some(first) = ALGORITHMS.management_for(key_type).first() {
            return first.clone();
        }
    }
    match (jose, key_type.starts_with("ec-")) {
        (true, true) => "ECDH-ES",
        (true, false) => "RSA-OAEP-256",
        (false, true) => "ecdh-es",
        (false, false) => "rsa-oaep",
    }
    .to_string()
}

fn has(list: &[String], one: &str) -> bool {
    list.iter().any(|held| held == one)
}

/// `encryptionPolicyOf(record)`: a value that is not one of the algorithms,
/// or does not fit the key, is read as the default.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encryption_policy(record: &Record) -> EncryptionPolicy {
    let jose = record.encrypts_jose();
    let typed = record.trimmed("fedEncryptionKeyType");
    let usable = has(&ALGORITHMS.key_types, typed)
        && (jose || !has(&ALGORITHMS.jose_only_key_types, typed));
    let key_type = if usable {
        typed
    } else {
        default_key_type(record.protocol())
    };
    let managed = record.trimmed("fedKeyManagementAlgorithm");
    let (managements, contents) = if jose {
        (&ALGORITHMS.jose_key_management, &ALGORITHMS.jose_content)
    } else {
        (&ALGORITHMS.xml_key_management, &ALGORITHMS.xml_content)
    };
    let fits = has(managements, managed)
        && has(ALGORITHMS.management_for(key_type), managed);
    let content = record.trimmed("fedContentEncryptionAlgorithm");
    EncryptionPolicy {
        jose,
        key_type: key_type.to_string(),
        management: if fits {
            managed.to_string()
        } else {
            default_management(jose, key_type)
        },
        content: if has(contents, content) {
            content.to_string()
        } else {
            contents.first().cloned().unwrap_or_default()
        },
    }
}

/// `encryptionKeysOf(record)`: the rows that can be read, as they are.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encryption_keys(record: &Record) -> Vec<Json> {
    record
        .list("fedEncryptionKey")
        .iter()
        .filter_map(|value| match serde_json::from_str::<Json>(value) {
            Ok(row) => {
                let told = |name: &str| row.get(name).is_some_and(js::truthy);
                (told("kid")
                    && (told("certificate")
                        || (told("kem") && told("publicJwk"))))
                .then_some(row)
            }
            Err(e) => {
                tracing::warn!(
                    "federation: {} holds a fedEncryptionKey value that is \
                     not JSON, and it is ignored: {e}",
                    record.id()
                );
                None
            }
        })
        .collect()
}

/// `currentEncryptionKeyOf(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn current_encryption_key(record: &Record) -> Option<Json> {
    encryption_keys(record)
        .into_iter()
        .find(|row| row["state"] == "current")
}

/// `encryptionRequired(record)`: what comes through the browser is
/// encrypted, unless the mode or the relationship says it need not be.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encryption_required(facts: &dyn Facts, record: &Record) -> bool {
    record.encrypts()
        && (record.protocol() != "oidc" || record.parts().id_token)
        && !facts.mode("acceptsUnencryptedFederatedAssertions")
        && !record.on("fedAllowUnencrypted", false)
}

// ---------------------------------------------------------------------------
// Readiness.
// ---------------------------------------------------------------------------

/// `readinessOf(record).missing`: what is still to configure, nothing where
/// the relationship is ready.
#[tracing::instrument(level = "debug", skip_all)]
pub fn missing(facts: &dyn Facts, record: &Record) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let anchored = record.is_anchored();
    if record.is_relying() && record.protocol() == "oidc" && anchored {
        if !record.has("fedPeer") {
            out.push("fedPeer".to_string());
        }
        if !matches!(record.text("fedResponseType"), "" | "code") {
            out.push(
                "fedResponseType=code (an OP discovered through a Trust \
                 Chain is used with the authorization code flow)"
                    .to_string(),
            );
        }
    } else if record.is_relying() {
        missing_of_partner(facts, record, &mut out);
    }
    let certified = record.protocol() == "oidc"
        && record.trimmed("fedFapi") == "1-advanced"
        && !anchored;
    if record.is_relying()
        && record.text("fedTokenAuth") == "tls_client_auth"
        && !certified
    {
        out.push(
            "fedFapi=1-advanced (fedTokenAuth tls_client_auth authenticates \
             with the client certificate only that profile holds)"
                .to_string(),
        );
    }
    if encryption_required(facts, record)
        && current_encryption_key(record).is_none()
    {
        out.push(
            "fedEncryptionKey (rotate the encryption key to issue one)"
                .to_string(),
        );
    }
    if record.is_asserting() {
        if !record.has("fedApplication") {
            out.push("fedApplication".to_string());
        }
        let mechanism = record.trimmed("fedAuthnMechanism");
        if !mechanism.is_empty() && mechanism_label(mechanism).is_none() {
            out.push(format!(
                "fedAuthnMechanism (\"{mechanism}\" is not one of {})",
                mechanism_ids()
            ));
        }
        if mechanism == "federation" && !record.has("fedAuthnRelationship") {
            out.push("fedAuthnRelationship".to_string());
        }
    }
    out
}

fn missing_of_partner(
    facts: &dyn Facts,
    record: &Record,
    out: &mut Vec<String>,
) {
    let discovers = record.discovers();
    let excused = |name: &str| {
        (discovers && has(&surface::DISCOVERED_FIELDS, name))
            || (record.registers() && name == "fedClientId")
            || (name == "fedTokenUrl"
                && providers::adapts(record, "discourse-connect"))
    };
    let protocol = record.protocol();
    let row = surface::row(surface::protocols(), "protocol", protocol);
    for name in js::strings(row.and_then(|row| row.get("needs"))) {
        if !excused(&name) && !record.has(&name) {
            out.push(name);
        }
    }
    if record.is_consumer() {
        match providers::profile(record.text("fedProvider")) {
            None => out.push(format!(
                "fedProvider ({} is not a provider this service has a \
                 profile for)",
                record.text("fedProvider")
            )),
            Some(profile) => {
                for name in &profile.needs {
                    if !record.has(name) && !has(out, name) {
                        out.push(name.clone());
                    }
                }
            }
        }
        if !consumer_providers_on(facts) {
            out.push(
                "federation.consumerProviders (off in this realm)".to_string(),
            );
        }
    }
    if protocol == "ssf" {
        for one in signals_missing(record) {
            if !has(out, &one) {
                out.push(one);
            }
        }
    }
    let keys = record.has("fedJwks") || record.has("fedJwksUri");
    if protocol == "oidc" {
        let parts = record.parts();
        if parts.code && !discovers && !record.has("fedTokenUrl") {
            out.push("fedTokenUrl".to_string());
        }
        if parts.id_token && !discovers && !keys {
            out.push("fedJwks or fedJwksUri".to_string());
        }
        if (parts.id_token || parts.token)
            && record.text("fedResponseMode") == "query"
        {
            out.push(format!(
                "fedResponseMode other than query ({} cannot come back on a \
                 query string)",
                record.response_type()
            ));
        }
    }
    if protocol == "oauth2" {
        if !excused("fedTokenUrl") && !keys && !record.has("fedUserinfoUrl") {
            out.push(
                "fedUserinfoUrl (or fedJwks / fedJwksUri, if the access \
                 token is a JWT)"
                    .to_string(),
            );
        }
        if keys && !record.has("fedAccessTokenAudience") {
            out.push(
                "fedAccessTokenAudience (the aud a JWT access token must \
                 carry, RFC 9068 section 4; fedJwks / fedJwksUri say the \
                 access token is read as a JWT)"
                    .to_string(),
            );
        }
    }
}

/// `signalsReadinessOf(record).missing`. Whether a stored credential opens
/// is not asked here: one that does not is refused where it is used.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signals_missing(record: &Record) -> Vec<String> {
    let mut out = Vec::new();
    if record.signals_issuer().is_empty() {
        out.push("fedSignalsIssuer (or fedPeer)".to_string());
    }
    let either = |own: &str, other: &str| record.has(own) || record.has(other);
    if record.text("fedSignalsBearer").is_empty()
        && !(either("fedSignalsTokenUrl", "fedTokenUrl")
            && either("fedSignalsClientId", "fedClientId"))
    {
        out.push(
            "fedSignalsBearer, or fedSignalsTokenUrl and fedSignalsClientId \
             (or the sign-in relationship's fedTokenUrl and fedClientId)"
                .to_string(),
        );
    }
    out
}

/// `isUsable(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn usable(facts: &dyn Facts, record: &Record) -> bool {
    record.enabled() && missing(facts, record).is_empty()
}

// ---------------------------------------------------------------------------
// Which partner an application signs in through.
// ---------------------------------------------------------------------------

fn mechanism_ids() -> String {
    surface::ids(surface::mechanisms(), "mechanism").join(", ")
}

fn mechanism_label(id: &str) -> Option<String> {
    surface::row(surface::mechanisms(), "mechanism", id)
        .map(|row| js::or_empty(row.get("label")))
}

/// `optionOf(record)`: a partner as the sign-in screen offers it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn option(record: &Record) -> Json {
    json!({
        "id": record.id(),
        "label": record.label(),
        "protocol": record.protocol(),
        "protocolLabel": surface::protocol_label(record.protocol()),
        "peer": record.text("fedPeer"),
        "category": if record.is_consumer() { "consumer" }
                    else { "enterprise" },
        "provider": record.text("fedProvider"),
        "providerLabel": providers::profile(record.text("fedProvider"))
            .map(|p| p.label.clone()).unwrap_or_default(),
    })
}

/// `usableServiceProvider(id, subject)`: the relationship, or the sentence
/// that says why nobody can sign in through it. `subject` is who names it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn usable_partner(
    facts: &dyn Facts,
    id: &str,
    found: Option<&Record>,
    subject: &str,
) -> Result<Record, String> {
    let Some(record) = found else {
        return Err(format!(
            "{subject} is configured to authenticate through the federation \
             relationship \"{id}\", and there is no such relationship in \
             this trust realm."
        ));
    };
    if !record.is_relying() {
        return Err(format!(
            "{subject} names the federation relationship \"{id}\", which is \
             identity-provider-side: this service ASSERTS to that partner \
             rather than consuming from it, so there is nothing to sign in \
             to there."
        ));
    }
    if !record.signs_in() {
        return Err(format!(
            "{subject} names the federation relationship \"{id}\", which is \
             an ssf relationship: that partner only sends Shared Signals, \
             and signs nobody in."
        ));
    }
    if !record.enabled() {
        return Err(format!(
            "{subject} authenticates through the federation relationship \
             \"{id}\", which is DISABLED. Every relationship is created \
             disabled deliberately; enable it on /admin/federation."
        ));
    }
    let missing = missing(facts, record);
    if !missing.is_empty() {
        return Err(format!(
            "{subject} authenticates through the federation relationship \
             \"{id}\", which is enabled and not fully configured: {} still \
             to set.",
            missing.join(", ")
        ));
    }
    Ok(record.clone())
}

/// What an identity-provider-side relationship authenticates with.
#[derive(Debug, Clone, Default)]
pub struct Broker {
    /// The relationship that says so.
    pub via: String,
    /// '' where it names one there is not.
    pub mechanism: String,
    pub label: String,
    /// The partner it goes on to.
    pub onward: String,
    pub relationship: Option<Record>,
    pub problem: String,
}

/// `authenticationFor(record)`; `get` reads a relationship by its id.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authentication_for(
    facts: &dyn Facts,
    record: &Record,
    get: &dyn Fn(&str) -> Option<Record>,
) -> Option<Broker> {
    let mechanism = record.trimmed("fedAuthnMechanism");
    if mechanism.is_empty() {
        return None;
    }
    let mut out = Broker {
        via: record.id().to_string(),
        ..Broker::default()
    };
    let Some(label) = mechanism_label(mechanism) else {
        out.problem = format!(
            "The federation relationship \"{}\" configures the \
             authentication mechanism \"{mechanism}\", which is not one this \
             service has: they are {}.",
            record.id(),
            mechanism_ids()
        );
        return Some(out);
    };
    out.mechanism = mechanism.to_string();
    out.label = label;
    if mechanism != "federation" {
        return Some(out);
    }
    let onward = record.trimmed("fedAuthnRelationship");
    if onward.is_empty() {
        out.problem = format!(
            "The federation relationship \"{}\" authenticates through \
             another federation relationship and names none. Set \
             fedAuthnRelationship on it.",
            record.id()
        );
        return Some(out);
    }
    out.onward = onward.to_string();
    let who = format!("The federation relationship \"{}\"", record.id());
    match usable_partner(facts, onward, get(onward).as_ref(), &who) {
        Ok(found) => out.relationship = Some(found),
        Err(why) => out.problem = why,
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// The subject policy.
// ---------------------------------------------------------------------------

/// Which entry here a partner's subject may sign in as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectPolicy {
    AnyExisting,
    LinkAtFirstSignIn,
    PreLinked,
    JitNamespaced,
}

/// `DEFAULT_SUBJECT_POLICY`.
pub const DEFAULT_SUBJECT_POLICY: &str = "link-at-first-sign-in";

impl SubjectPolicy {
    /// `subjectPolicyOf(record)`: none is the default, and one there is not
    /// is the strictest.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(record: &Record) -> SubjectPolicy {
        match record.trimmed("fedSubjectPolicy") {
            "" | DEFAULT_SUBJECT_POLICY => SubjectPolicy::LinkAtFirstSignIn,
            "any-existing" => SubjectPolicy::AnyExisting,
            "jit-namespaced" => SubjectPolicy::JitNamespaced,
            "pre-linked" => SubjectPolicy::PreLinked,
            other => {
                tracing::warn!(
                    "federation: the relationship {} carries \
                     fedSubjectPolicy \"{other}\", which is none there is; \
                     it is read as pre-linked, the strictest.",
                    record.id()
                );
                SubjectPolicy::PreLinked
            }
        }
    }

    /// Its id. A hot path; no span.
    pub fn id(self) -> &'static str {
        match self {
            SubjectPolicy::AnyExisting => "any-existing",
            SubjectPolicy::LinkAtFirstSignIn => DEFAULT_SUBJECT_POLICY,
            SubjectPolicy::PreLinked => "pre-linked",
            SubjectPolicy::JitNamespaced => "jit-namespaced",
        }
    }
}

// ---------------------------------------------------------------------------
// What an attribute may be set to.
// ---------------------------------------------------------------------------

/// Every rule of `update()` over a value, in Node's order. `removing` is a
/// value taken off a list, which is never refused for what it is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn field_problem(
    facts: &dyn Facts,
    record: &Record,
    field: &str,
    value: &str,
    removing: bool,
) -> Result<(), Problem> {
    subject_field(facts, field, value)?;
    if !removing {
        consumer_field(facts, record, field, value)?;
    }
    encryption_field(record, field, value)?;
    if field == "fedAttributeMap" && !removing {
        attribute_map(value)?;
    }
    Ok(())
}

fn subject_field(
    facts: &dyn Facts,
    field: &str,
    value: &str,
) -> Result<(), Problem> {
    if field == "fedSubjectPolicy" && !value.is_empty() {
        let known = surface::ids(surface::subject_policies(), "policy");
        if !has(&known, value) {
            return problem(
                codes::STS_FED_0102,
                format!("\"{value}\" is not a subject policy"),
                format!(
                    "\"{value}\" is not a fedSubjectPolicy. It is one of {}, \
                     or empty for {DEFAULT_SUBJECT_POLICY}.",
                    known.join(", ")
                ),
            );
        }
        if value == "any-existing" && !facts.mode("matchesFederatedNames") {
            return problem(
                codes::STS_FED_0095,
                "any-existing is refused in product mode",
                "any-existing is refused in product mode: it matches the \
                 name a partner sends onto any local person, which OpenID \
                 Connect Core section 5.7 says a relying party must not rely \
                 on. Use link-at-first-sign-in, pre-linked or \
                 jit-namespaced.",
            );
        }
    }
    if field == "fedSubjectPattern" {
        let why = pattern::problem(value);
        if !why.is_empty() {
            return problem(
                codes::STS_FED_0103,
                format!("fedSubjectPattern is unusable: {why}"),
                format!("fedSubjectPattern was not changed: {why}."),
            );
        }
    }
    if field == "fedSloBinding"
        && !matches!(value, "" | "HTTP-Redirect" | "HTTP-POST")
    {
        return problem(
            codes::STS_FED_0133,
            format!("\"{value}\" is not a single logout binding"),
            format!(
                "\"{value}\" is not a fedSloBinding. It is HTTP-Redirect or \
                 HTTP-POST, or empty for HTTP-Redirect."
            ),
        );
    }
    let cap = field == "fedProvisionCap";
    let number = js::trim(value);
    if (cap || field == "fedProvisionIdleMinutes")
        && !number.bytes().all(|b| b.is_ascii_digit())
    {
        return problem(
            codes::STS_FED_0163,
            format!("{field} is not a non-negative integer"),
            format!(
                "{field} is a number of {}, or empty. 0 means {}.",
                if cap { "people" } else { "minutes" },
                if cap { "unlimited" } else { "off" }
            ),
        );
    }
    if field == "fedRequireSignedLogout"
        && !bool_of(value, true)
        && !facts.mode("acceptsUnsignedFederatedLogout")
    {
        return problem(
            codes::STS_FED_0132,
            "fedRequireSignedLogout off is refused in product mode",
            "fedRequireSignedLogout cannot be turned off in product mode: \
             saml-profiles-2.0-os section 4.4.4.1 says a logout message MUST \
             be signed, and an unsigned one is anybody signing anybody out.",
        );
    }
    Ok(())
}

fn consumer_field(
    facts: &dyn Facts,
    record: &Record,
    field: &str,
    value: &str,
) -> Result<(), Problem> {
    let consumer = record.is_consumer();
    if consumer && field == "fedSubjectPolicy" && value == "any-existing" {
        return problem(
            codes::STS_FED_0172,
            "any-existing is refused on a consumer relationship",
            "any-existing is refused on a consumer relationship in every \
             mode: it would let anybody with an account at the provider sign \
             in as the local person their name matches.",
        );
    }
    if consumer
        && field == "fedEnabled"
        && bool_of(value, false)
        && !consumer_providers_on(facts)
    {
        return problem(
            codes::STS_FED_0171,
            "federation.consumerProviders is off in this realm",
            "Consumer and social providers are off in this realm, so this \
             relationship cannot be enabled. Turn on \
             federation.consumerProviders first.",
        );
    }
    if field == "fedAuthorizeParams" && !value.is_empty() {
        let name = value.split_once('=').map_or("", |(name, _)| js::trim(name));
        let shaped = (1..=64).contains(&name.len())
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
            });
        let reserved = &surface::RESERVED_AUTHORIZE_PARAMS;
        if !shaped || has(reserved, &name.to_lowercase()) {
            return problem(
                codes::STS_FED_0180,
                format!(
                    "fedAuthorizeParams \"{name}\" is not a parameter that \
                     may be added"
                ),
                format!(
                    "fedAuthorizeParams takes `<name>=<value>`, and the name \
                     may not be one this service sets itself ({}).",
                    reserved.join(", ")
                ),
            );
        }
    }
    if field == "fedSubjectClaim" && !value.is_empty() {
        if record.protocol() != "oauth2" || consumer {
            return problem(
                codes::STS_FED_0173,
                "fedSubjectClaim applies to a plain OAuth 2.0 enterprise \
                 relationship only",
                "fedSubjectClaim applies to a plain OAuth 2.0 relationship \
                 that names no provider. An OpenID Connect subject is the ID \
                 Token's sub, and a consumer provider's is its profile's.",
            );
        }
        if let Some(why) = providers::path_problem(value) {
            return problem(
                codes::STS_FED_0174,
                format!("fedSubjectClaim is not a path: {why}"),
                format!("fedSubjectClaim was not changed: {why}."),
            );
        }
    }
    Ok(())
}

fn encryption_field(
    record: &Record,
    field: &str,
    value: &str,
) -> Result<(), Problem> {
    if !matches!(
        field,
        "fedEncryptionKeyType"
            | "fedKeyManagementAlgorithm"
            | "fedContentEncryptionAlgorithm"
            | "fedAllowUnencrypted"
    ) {
        return Ok(());
    }
    if !record.encrypts() {
        return problem(
            codes::STS_FED_0143,
            format!(
                "{field} applies to SAML 2.0, WS-Federation and OpenID \
                 Connect only"
            ),
            format!(
                "{field} applies to a SAML 2.0, WS-Federation or OpenID \
                 Connect relationship. SAML 1.1 has no encryption construct \
                 and a plain OAuth 2.0 relationship reads no ID Token."
            ),
        );
    }
    if value.is_empty() || field == "fedAllowUnencrypted" {
        return Ok(());
    }
    if has(&ALGORITHMS.refused, value) {
        let why = if value.to_lowercase().contains("cbc") {
            "AES-CBC in XML Encryption is a padding oracle (Jager and \
             Somorovsky, 2011), and every partner that has it has GCM"
        } else {
            "RSAES-PKCS1-v1_5 is Bleichenbacher's decryption oracle (XML \
             Encryption 1.1 section 6.1.2, RFC 8017)"
        };
        return problem(
            codes::STS_FED_0139,
            format!("{value} is refused in every mode"),
            format!("{value} is refused in every mode: {why}."),
        );
    }
    let jose = record.encrypts_jose();
    let a = &*ALGORITHMS;
    if field == "fedEncryptionKeyType"
        && !jose
        && has(&a.jose_only_key_types, value)
    {
        let classical: Vec<String> = a
            .key_types
            .iter()
            .filter(|t| !has(&a.jose_only_key_types, t))
            .cloned()
            .collect();
        return problem(
            codes::STS_FED_0143,
            format!("{value} is a JOSE key type and this relationship is XML"),
            format!(
                "{value} is a post-quantum key for an OpenID Connect ID \
                 Token (JWE). A SAML 2.0 or WS-Federation assertion is XML \
                 Encryption, which defines no post-quantum key transport; \
                 use {}.",
                classical.join(", ")
            ),
        );
    }
    let allowed = match (field, jose) {
        ("fedEncryptionKeyType", _) => &a.key_types,
        ("fedKeyManagementAlgorithm", true) => &a.jose_key_management,
        ("fedKeyManagementAlgorithm", false) => &a.xml_key_management,
        (_, true) => &a.jose_content,
        (_, false) => &a.xml_content,
    };
    if !has(allowed, value) {
        return problem(
            codes::STS_FED_0143,
            format!("\"{value}\" is not a {field} for this protocol"),
            format!(
                "\"{value}\" is not a {field} for {} relationship. It is one \
                 of {}.",
                if jose {
                    "an OpenID Connect"
                } else {
                    "a SAML 2.0 or WS-Federation"
                },
                allowed.join(", ")
            ),
        );
    }
    if field == "fedKeyManagementAlgorithm" {
        let key_type = encryption_policy(record).key_type;
        let can = a.management_for(&key_type);
        if !has(can, value) {
            return problem(
                codes::STS_FED_0143,
                format!("{value} does not fit a {key_type} key"),
                format!(
                    "{value} cannot be done with this relationship's \
                     {key_type} key. Set fedEncryptionKeyType first; it is \
                     one of {} for this key.",
                    can.join(", ")
                ),
            );
        }
    }
    Ok(())
}

/// `attributeMapProblem(value)`.
fn attribute_map(text: &str) -> Result<(), Problem> {
    let (incoming, target) = text
        .split_once('=')
        .map_or(("", ""), |(a, b)| (js::trim(a), js::trim(b)));
    if incoming.is_empty() || target.is_empty() {
        return problem(
            codes::STS_FED_0151,
            format!("\"{text}\" is not a mapping"),
            format!(
                "\"{text}\" is not a mapping. A mapping is <incoming \
                 name>=<LDAP attribute>, split at the first equals sign."
            ),
        );
    }
    match surface::sourced_refusal(target) {
        Some(why) => problem(
            codes::STS_FED_0152,
            format!(
                "a mapping targets {target}, which a partner may not write"
            ),
            format!("A partner may not write \"{target}\": {why}."),
        ),
        None => Ok(()),
    }
}

/// What a change of the key's type does to its key management: one the new
/// key cannot do is replaced by the default.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn fit_management(record: &mut Record, key_type: &str) {
    let kept = record.text("fedKeyManagementAlgorithm").to_string();
    if !has(ALGORITHMS.management_for(key_type), &kept) {
        let jose = record.encrypts_jose();
        record.set(
            "fedKeyManagementAlgorithm",
            default_management(jose, key_type),
        );
    }
}

/// What a new relationship encrypts with.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn encryption_defaults(record: &mut Record) {
    let protocol = record.protocol().to_string();
    if !has(&ALGORITHMS.protocols, &protocol) || record.is_consumer() {
        return;
    }
    let jose = protocol == "oidc";
    let key_type = default_key_type(&protocol);
    let content = if jose {
        &ALGORITHMS.jose_content
    } else {
        &ALGORITHMS.xml_content
    };
    record.set("fedEncryptionKeyType", key_type);
    record.set(
        "fedKeyManagementAlgorithm",
        default_management(jose, key_type),
    );
    record.set(
        "fedContentEncryptionAlgorithm",
        content.first().cloned().unwrap_or_default(),
    );
    record.set("fedAllowUnencrypted", "FALSE");
}
