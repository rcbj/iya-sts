// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The request builders of the embedded enforcement points that the engine
//! crate's `AuthorizationRequest` does not have: `transfer()`, `exchange()`,
//! `passkey()` and `gnapRight()` of `xacml/xacml_request.js`.
//!
//! Each reads the question as Node does, and the ORDER of the attributes is
//! Node's too, so that a request compared member by member says the same
//! thing. They run once or more per decision: a hot path, so the functions
//! carry no span (the logging rule's exemption).

use serde_json::Value;
use sts_xacml::builder::{vocabulary as v, AuthorizationRequest, Fact};
use sts_xacml::model::{attribute, category, types};
use sts_xacml::value::js_number_string;

use crate::js::{
    self, defined, get, is_true, named_strings, strings, text, truthy,
};
use crate::vocabulary::passkey as pk;

const SUBJECT: &str = category::ACCESS_SUBJECT;
const ACTOR: &str = category::INTERMEDIARY_SUBJECT;
const RESOURCE: &str = category::RESOURCE;
const ACTION: &str = category::ACTION;
const ENVIRONMENT: &str = category::ENVIRONMENT;

static NOTHING: Value = Value::Null;

/// A member that is an object, or nothing: `given.x || {}`.
fn part<'a>(of: &'a Value, name: &str) -> &'a Value {
    get(of, name).unwrap_or(&NOTHING)
}

/// A string attribute.
fn put(
    req: &mut AuthorizationRequest,
    category: &str,
    id: &str,
    values: Vec<String>,
) {
    req.attribute(category, id, values, None);
}

/// A boolean attribute of one value.
fn flag(req: &mut AuthorizationRequest, category: &str, id: &str, on: bool) {
    req.attribute(category, id, [on], None);
}

/// An integer attribute; empty where there is no number.
fn count(
    req: &mut AuthorizationRequest,
    category: &str,
    id: &str,
    value: Option<f64>,
) {
    let values: Vec<String> = value.map(js_number_string).into_iter().collect();
    req.attribute(category, id, values, Some(types::INTEGER));
}

/// A boolean attribute that is empty unless the question states a boolean.
fn stated(
    req: &mut AuthorizationRequest,
    category: &str,
    id: &str,
    value: Option<&Value>,
) {
    let values: Vec<bool> =
        value.and_then(Value::as_bool).into_iter().collect();
    req.attribute(category, id, values, Some(types::BOOLEAN));
}

/// `value ? [String(value)] : []`.
fn one(value: Option<&Value>) -> Vec<String> {
    if truthy(value) {
        vec![js::string(value)]
    } else {
        Vec::new()
    }
}

/// `value == null || String(value) === '' ? [] : [String(value)]`.
fn given(value: Option<&Value>) -> Vec<String> {
    let text = defined(value);
    if text.is_empty() {
        Vec::new()
    } else {
        vec![text]
    }
}

/// `Number(value) || 0`.
fn or_zero(value: Option<&Value>) -> Option<f64> {
    Some(js::number(value).unwrap_or(0.0))
}

/// An attribute a question hands over whole, its id and its type under the
/// members named.
fn whole_attribute(
    req: &mut AuthorizationRequest,
    row: &Value,
    id: &str,
    data_type: &str,
) {
    let type_uri = text(get(row, data_type));
    req.attribute(
        &js::string(get(row, "category")),
        &js::string(get(row, id)),
        strings(get(row, "values")),
        Some(type_uri.as_str()).filter(|t| !t.is_empty()),
    );
}

/// A scope fact's attribute: `{ category, id, values, type }`.
pub fn attribute_row(req: &mut AuthorizationRequest, row: &Value) {
    whole_attribute(req, row, "id", "type");
}

/// `setting(key, value)` with the value a question carries.
pub fn setting(
    req: &mut AuthorizationRequest,
    key: &str,
    value: Option<&Value>,
) {
    let fact = match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(on)) => Some(Fact::Boolean(*on)),
        some => Some(Fact::Text(js::string(some))),
    };
    req.setting(key, fact);
}

/// `transfer(facts)`: the jurisdictions a transfer question is about.
pub fn transfer(req: &mut AuthorizationRequest, q: &Value) {
    let field = |name: &str| one(get(q, name));
    put(req, SUBJECT, v::HOME_JURISDICTION, field("home"));
    put(req, ENVIRONMENT, v::SERVING_JURISDICTION, field("serving"));
    put(req, ENVIRONMENT, v::CLIENT_COUNTRY, field("clientCountry"));
    let listed = truthy(get(q, "listed"));
    flag(req, ENVIRONMENT, v::TRANSFER_LISTED, listed);
    put(req, RESOURCE, v::DATA_CATEGORY, field("category"));
    put(req, ENVIRONMENT, v::REALM, field("realm"));
    put(req, ENVIRONMENT, v::PURPOSE, field("purpose"));
}

/// `exchange(facts)`: the subject, the actor, the source and the target of
/// a token exchange.
pub fn exchange(req: &mut AuthorizationRequest, facts: &Value) {
    let subject = part(facts, "subject");
    let actor = part(facts, "actor");
    let source = part(facts, "source");
    let target = part(facts, "target");
    // Anything but the one kind Node names is the other.
    let kind = |of: &Value, wanted: &str, other: &str| {
        let is = get(of, "kind").and_then(Value::as_str) == Some(wanted);
        vec![if is { wanted } else { other }.to_string()]
    };
    let list = |of: &Value, name: &str| named_strings(get(of, name));
    let single = |of: &Value, name: &str| one(get(of, name));
    let is = |of: &Value, name: &str| truthy(get(of, name));

    put(req, SUBJECT, attribute::SUBJECT_ID, single(subject, "id"));
    let subject_kind = kind(subject, "application", "user");
    put(req, SUBJECT, v::SUBJECT_KIND, subject_kind);
    put(req, SUBJECT, v::ROLE, list(subject, "roles"));
    let not_delegated = is(subject, "notDelegated");
    flag(
        req,
        SUBJECT,
        v::EXCHANGE_SUBJECT_NOT_DELEGATED,
        not_delegated,
    );
    for (id, values) in [
        (v::EXCHANGE_SUBJECT_GROUP, list(subject, "groups")),
        (v::EXCHANGE_ALLOWED_SEMANTICS, list(subject, "semantics")),
        (
            v::EXCHANGE_DEFAULT_SEMANTICS,
            single(subject, "defaultSemantics"),
        ),
        (v::EXCHANGE_SUBJECT_DELEGATE, list(subject, "delegates")),
    ] {
        put(req, SUBJECT, id, values);
    }

    put(req, ACTOR, attribute::SUBJECT_ID, single(actor, "id"));
    let actor_kind = kind(actor, "user", "application");
    put(req, ACTOR, v::EXCHANGE_ACTOR_KIND, actor_kind);
    let registered = is(actor, "registered");
    flag(req, ACTOR, v::EXCHANGE_ACTOR_REGISTERED, registered);
    for (id, values) in [
        (v::ROLE, list(actor, "roles")),
        (v::EXCHANGE_ALLOWED_SEMANTICS, list(actor, "semantics")),
        (
            v::EXCHANGE_DEFAULT_SEMANTICS,
            single(actor, "defaultSemantics"),
        ),
        (v::EXCHANGE_ACTOR_DELEGATES_TO, list(actor, "delegatesTo")),
        (
            v::EXCHANGE_ACTOR_SUBJECT_GROUP,
            list(actor, "subjectGroups"),
        ),
    ] {
        put(req, ACTOR, id, values);
    }

    put(req, RESOURCE, attribute::RESOURCE_ID, single(target, "id"));
    let targets = or_zero(get(target, "count"));
    count(req, RESOURCE, v::EXCHANGE_TARGET_COUNT, targets);
    let registered = is(target, "registered");
    flag(req, RESOURCE, v::EXCHANGE_TARGET_REGISTERED, registered);
    for (id, values) in [
        (
            v::EXCHANGE_TARGET_REQUIRED_ROLE,
            list(target, "requiredRoles"),
        ),
        (v::EXCHANGE_TARGET_ACCEPTS, list(target, "accepts")),
        (v::EXCHANGE_SOURCE, single(source, "id")),
        (
            v::EXCHANGE_SOURCE_REQUIRED_ROLE,
            list(source, "requiredRoles"),
        ),
        (v::EXCHANGE_SOURCE_DELEGATES_TO, list(source, "delegatesTo")),
    ] {
        put(req, RESOURCE, id, values);
    }

    let requested = single(facts, "requestedSemantics");
    put(req, ACTION, v::EXCHANGE_REQUESTED_SEMANTICS, requested);
    put(
        req,
        ACTION,
        v::EXCHANGE_SEMANTICS,
        single(facts, "semantics"),
    );
    let present = is(facts, "mayActPresent");
    flag(req, ENVIRONMENT, v::EXCHANGE_MAY_ACT_PRESENT, present);
    let names_actor = is(facts, "mayActNamesActor");
    flag(
        req,
        ENVIRONMENT,
        v::EXCHANGE_MAY_ACT_NAMES_ACTOR,
        names_actor,
    );
    let protected = list(facts, "protectedGroups");
    put(req, ENVIRONMENT, v::EXCHANGE_PROTECTED_GROUP, protected);
    for (category, id, of) in [
        (SUBJECT, v::EXCHANGE_SUBJECT_REALM, subject),
        (ACTOR, v::EXCHANGE_ACTOR_REALM, actor),
        (RESOURCE, v::EXCHANGE_TARGET_REALM, target),
    ] {
        // Only where it is known: an absent attribute, not an empty one.
        if is(of, "realm") {
            put(req, category, id, single(of, "realm"));
        }
    }
    if is(facts, "trust") {
        exchange_trust(req, facts, actor, target);
    }
    if is(facts, "authzen") {
        exchange_authzen(req, part(facts, "authzen"));
    }
}

/// The Kerberos trust an exchange crosses, where it crosses one.
fn exchange_trust(
    req: &mut AuthorizationRequest,
    facts: &Value,
    actor: &Value,
    target: &Value,
) {
    let trust = part(facts, "trust");
    let list = |name: &str| named_strings(get(trust, name));
    let single = |name: &str| one(get(trust, name));
    for (id, values) in [
        (v::EXCHANGE_TRUST_PARTNER, single("partner")),
        (v::EXCHANGE_TRUST_TYPE, single("type")),
        (v::EXCHANGE_TRUST_DIRECTION, single("direction")),
        (v::EXCHANGE_TRUST_ATTRIBUTE, list("attributes")),
        (v::EXCHANGE_TRUST_PATH, list("path")),
    ] {
        put(req, ENVIRONMENT, id, values);
    }
    let hops = or_zero(get(trust, "hops"));
    count(req, ENVIRONMENT, v::EXCHANGE_TRUST_HOPS, hops);
    let enabled = !js::is_false(get(trust, "enabled"));
    flag(req, ENVIRONMENT, v::EXCHANGE_TRUST_ENABLED, enabled);
    let local = one(get(facts, "localRealm"));
    put(req, ENVIRONMENT, v::EXCHANGE_LOCAL_REALM, local);
    let mechanism = one(get(facts, "mechanism"));
    put(req, ACTION, v::EXCHANGE_MECHANISM, mechanism);
    let own = named_strings(get(actor, "selfRealms"));
    put(req, ACTOR, v::EXCHANGE_ACTOR_SELF_REALM, own);
    put(
        req,
        RESOURCE,
        v::EXCHANGE_TARGET_FOREIGN_TGT_DELEGATION,
        one(get(target, "foreignTgtDelegation")),
    );
}

/// What an AuthZEN caller says about the exchange it asks to be decided.
fn exchange_authzen(req: &mut AuthorizationRequest, asked: &Value) {
    let field = |name: &str| one(get(asked, name));
    let subject_token = v::AUTHZEN_SUBJECT_TOKEN_TYPE;
    let actor_token = v::AUTHZEN_ACTOR_TOKEN_TYPE;
    for (category, id, values) in [
        (SUBJECT, v::AUTHZEN_SUBJECT_TYPE, field("subjectType")),
        (ACTOR, v::AUTHZEN_SUBJECT_TYPE, field("actorType")),
        (ACTION, v::AUTHZEN_TOKEN_TYPE, field("tokenType")),
        (ENVIRONMENT, v::AUTHZEN_CALLER, field("caller")),
        (ENVIRONMENT, v::AUTHZEN_APPLICATION, field("application")),
        (ENVIRONMENT, subject_token, field("subjectTokenType")),
        (ENVIRONMENT, actor_token, field("actorTokenType")),
    ] {
        put(req, category, id, values);
    }
    let depth = or_zero(get(asked, "actDepth"));
    count(req, ENVIRONMENT, v::AUTHZEN_ACT_DEPTH, depth);
    let supplied = named_strings(get(asked, "supplied"));
    put(req, ENVIRONMENT, v::AUTHZEN_SUPPLIED, supplied);
    if let Some(Value::Array(rows)) = get(asked, "attributes") {
        for row in rows {
            whole_attribute(req, row, "attributeId", "dataType");
        }
    }
}

/// `passkey(facts)`: what is known of a passkey and what the realm's
/// passkey policy asks of one. A group's attributes are sent only where the
/// question says the group was looked up (`groups`), so a policy can tell
/// "not known" from "no".
pub fn passkey(req: &mut AuthorizationRequest, q: &Value) {
    let groups = strings(get(q, "groups"));
    let has = |group: &str| groups.iter().any(|g| g == group);
    let yes = |name: &str| is_true(get(q, name));
    let value = |name: &str| given(get(q, name));
    let whole = |name: &str| js::integer(get(q, name));
    put(req, ENVIRONMENT, v::PASSKEY_FACTS, groups.clone());
    let eligible = get(q, "backupEligible").and_then(Value::as_bool);
    if let Some(on) = eligible.filter(|_| has("backup-eligible")) {
        flag(req, RESOURCE, v::PASSKEY_BACKUP_ELIGIBLE, on);
    }
    if has("pin-length") {
        let length = whole("minPinLength");
        count(req, RESOURCE, v::PASSKEY_MIN_PIN_LENGTH, length);
    }
    if has("cred-protect") {
        count(req, RESOURCE, pk::CRED_PROTECT, whole("credProtect"));
        let reported = yes("credProtectReported");
        flag(req, RESOURCE, pk::CRED_PROTECT_REPORTED, reported);
    }
    if has("serial") {
        put(req, RESOURCE, v::PASSKEY_SERIAL, value("serial"));
        let held = truthy(get(q, "serialHeld"));
        flag(req, RESOURCE, v::PASSKEY_SERIAL_HELD, held);
    }
    if has("attestation") && truthy(get(q, "attestation")) {
        passkey_attestation(req, part(q, "attestation"));
    }
    if has("algorithm") {
        put(req, RESOURCE, v::PASSKEY_ALGORITHM, value("algorithm"));
        flag(req, RESOURCE, v::PASSKEY_POST_QUANTUM, yes("postQuantum"));
        // The primary lane was called `classical`, and a policy written
        // then still tests for that word: both are sent.
        let lane = get(q, "lane").and_then(Value::as_str);
        let lanes = if lane == Some("primary") {
            vec!["primary".to_string(), "classical".to_string()]
        } else {
            value("lane")
        };
        put(req, RESOURCE, v::PASSKEY_LANE, lanes);
    }
    if has("attestation-algorithm") {
        passkey_attestation_algorithm(req, q, has("attestation"));
    }
    if has("upgrade") {
        let upgrade = part(q, "upgrade");
        flag(req, RESOURCE, v::PASSKEY_UPGRADE, true);
        let mode = given(get(upgrade, "mode"));
        put(req, RESOURCE, v::PASSKEY_UPGRADE_MODE, mode);
        let before = given(get(upgrade, "previousAlgorithm"));
        let id = v::PASSKEY_UPGRADE_PREVIOUS_ALGORITHM;
        put(req, RESOURCE, id, before);
    }
    if has("profile-algorithm") {
        let offered = yes("profileAlgorithmOffered");
        let id = v::PASSKEY_PROFILE_ALGORITHM_OFFERED;
        flag(req, RESOURCE, id, offered);
    }
    if has("enrolment") {
        let by_admin = yes("enrolledByAdmin");
        flag(req, RESOURCE, v::PASSKEY_ENROLLED_BY_ADMIN, by_admin);
        put(req, RESOURCE, v::PASSKEY_ENROLLED_BY, value("enrolledBy"));
    }
    passkey_policy(req, part(q, "policy"));
    if has("recovery") && truthy(get(q, "recovery")) {
        passkey_recovery(req, part(q, "recovery"));
    }
    if has("attestation") && truthy(get(q, "settings")) {
        passkey_settings(req, part(q, "settings"));
    }
}

/// What the metadata said of the authenticator's model.
fn passkey_attestation(req: &mut AuthorizationRequest, att: &Value) {
    let verified = truthy(get(att, "verified"));
    flag(req, RESOURCE, v::PASSKEY_ATTESTATION_VERIFIED, verified);
    let trusted = truthy(get(att, "trusted"));
    flag(req, RESOURCE, v::PASSKEY_ATTESTATION_TRUSTED, trusted);
    put(req, RESOURCE, v::PASSKEY_AAGUID, given(get(att, "aaguid")));
    let listed = get(att, "listed");
    stated(req, RESOURCE, v::PASSKEY_MODEL_LISTED, listed);
    let compromised = get(att, "compromised");
    stated(req, RESOURCE, v::PASSKEY_MODEL_COMPROMISED, compromised);
    let rank = js::integer(get(att, "rank"));
    count(req, RESOURCE, v::PASSKEY_CERTIFICATION_RANK, rank);
    stated(req, RESOURCE, v::PASSKEY_FIPS, get(att, "fips"));
    // Sent as true or as nothing, never as false.
    let unchecked = Value::Bool(true);
    let unchecked = truthy(get(att, "unchecked")).then_some(&unchecked);
    stated(req, RESOURCE, v::PASSKEY_METADATA_UNCHECKED, unchecked);
}

/// The algorithms the attestation was signed with.
fn passkey_attestation_algorithm(
    req: &mut AuthorizationRequest,
    q: &Value,
    attestation_sent: bool,
) {
    let a = part(q, "attestationAlgorithm");
    let yes = |name: &str| is_true(get(a, name));
    put(
        req,
        RESOURCE,
        v::PASSKEY_ATTESTATION_STATEMENT_ALGORITHM,
        given(get(a, "statement")),
    );
    put(
        req,
        RESOURCE,
        v::PASSKEY_ATTESTATION_CERTIFICATE_ALGORITHM,
        named_strings(get(a, "certificates")),
    );
    let quantum = yes("postQuantum");
    flag(req, RESOURCE, v::PASSKEY_ATTESTATION_POST_QUANTUM, quantum);
    if !attestation_sent {
        let (verified, trusted) = (yes("verified"), yes("trusted"));
        flag(req, RESOURCE, v::PASSKEY_ATTESTATION_VERIFIED, verified);
        flag(req, RESOURCE, v::PASSKEY_ATTESTATION_TRUSTED, trusted);
    }
    let allowed = is_true(get(q, "attestationAlgorithmAllowed"));
    let id = v::PASSKEY_ATTESTATION_ALGORITHM_ALLOWED;
    flag(req, RESOURCE, id, allowed);
}

/// How a member of the passkey policy is written.
enum As {
    Text,
    Flag,
    Whole,
    List,
}

/// The passkey policy in force, a member per environment attribute.
fn passkey_policy(req: &mut AuthorizationRequest, policy: &Value) {
    for (name, how) in [
        ("backupEligibility", As::Text),
        ("enforcePinLength", As::Flag),
        ("minPinLength", As::Whole),
        ("pinLengthOnlyIfSupported", As::Flag),
        ("enforceAttestationAtSignIn", As::Flag),
        ("enterpriseSerialAttribute", As::Text),
        ("postQuantumRequired", As::Text),
        ("postQuantumAllowCredentials", As::Text),
        ("recoveryAssurance", As::Text),
        ("adminEnrolment", As::Text),
        ("credProtectLevel", As::Whole),
        ("enforceCredProtect", As::Flag),
        ("attestationAlgorithms", As::List),
        ("registrationMode", As::Text),
        ("registrationAlgorithms", As::List),
        ("registrationAlgorithmsFrom", As::Text),
    ] {
        let id = format!("{}{}", v::PASSKEY_POLICY_PREFIX, name);
        let value = get(policy, name);
        match how {
            As::Text => put(req, ENVIRONMENT, &id, given(value)),
            As::Flag => flag(req, ENVIRONMENT, &id, is_true(value)),
            As::Whole => count(req, ENVIRONMENT, &id, js::integer(value)),
            As::List => put(req, ENVIRONMENT, &id, strings(value)),
        }
    }
}

/// How the person recovers, or did.
fn passkey_recovery(req: &mut AuthorizationRequest, recovery: &Value) {
    for (id, name) in [
        (v::PASSKEY_RECOVERY_DOOR, "door"),
        (v::PASSKEY_RECOVERY_AT, "at"),
        (v::PASSKEY_RECOVERY_CREDENTIAL, "credential"),
    ] {
        put(req, RESOURCE, id, given(get(recovery, name)));
    }
    for (id, name) in [
        (v::PASSKEY_RECOVERY_SELF_SERVICE, "selfService"),
        (v::PASSKEY_RECOVERY_COVERED, "covered"),
        (v::PASSKEY_RECOVERY_PENDING, "pending"),
    ] {
        flag(req, RESOURCE, id, is_true(get(recovery, name)));
    }
}

/// The realm's attestation settings.
fn passkey_settings(req: &mut AuthorizationRequest, settings: &Value) {
    let policy = text(get(settings, "attestationPolicy"));
    req.setting("webauthn.attestationPolicy", Some(Fact::Text(policy)));
    let allowed =
        format!("{}webauthn.attestationAllowedAaguids", v::SETTING_PREFIX);
    let aaguids = strings(get(settings, "allowedAaguids"));
    put(req, ENVIRONMENT, &allowed, aaguids);
    let rank = js::number(get(settings, "requiredRank")).filter(|n| *n > 0.0);
    count(req, ENVIRONMENT, v::PASSKEY_REQUIRED_RANK, rank);
    let fips = is_true(get(settings, "requireFips"));
    req.setting("webauthn.attestationRequireFips", Some(Fact::Boolean(fips)));
}

/// `gnapRight(facts)`: one GNAP access right, the token it would go in, the
/// client asking and the person approving.
pub fn gnap_right(req: &mut AuthorizationRequest, facts: &Value) {
    let right = part(facts, "right");
    let catalogue = part(facts, "catalogue");
    let owner = part(facts, "owner");
    let token = part(facts, "token");
    let client = part(facts, "client");
    let session = part(facts, "session");
    let risk = part(facts, "risk");
    let device = part(facts, "device");
    let list = |of: &Value, name: &str| named_strings(get(of, name));
    let single = |of: &Value, name: &str| one(get(of, name));
    // A number only where the question carries one: a text is none.
    let number = |of: &Value, name: &str| -> Vec<String> {
        get(of, name)
            .filter(|v| v.is_number())
            .and_then(Value::as_f64)
            .map(js_number_string)
            .into_iter()
            .collect()
    };

    put(req, RESOURCE, v::GNAP_RIGHT_KIND, single(right, "kind"));
    put(req, RESOURCE, v::GNAP_RIGHT_ACTION, list(right, "actions"));
    let locations = list(right, "locations");
    put(req, RESOURCE, v::GNAP_RIGHT_LOCATION, locations);
    let datatypes = list(right, "datatypes");
    put(req, RESOURCE, v::GNAP_RIGHT_DATATYPE, datatypes);
    let identifier = single(right, "identifier");
    put(req, RESOURCE, v::GNAP_RIGHT_IDENTIFIER, identifier);
    let privileges = list(right, "privileges");
    put(req, RESOURCE, v::GNAP_RIGHT_PRIVILEGE, privileges);
    for (id, name) in [
        (v::GNAP_RIGHT_LISTED, "listed"),
        (v::GNAP_REFERENCE_REGISTERED, "referenceRegistered"),
        (v::GNAP_PROTECTED, "protected"),
        (v::GNAP_PROTECTED_DECLARED, "protectedDeclared"),
    ] {
        stated(req, RESOURCE, id, get(right, name));
    }

    let limits = part(right, "limits");
    if truthy(Some(limits)) {
        put(req, RESOURCE, v::GNAP_LIMITS, single(limits, "json"));
        req.attribute(
            RESOURCE,
            v::GNAP_LIMIT_AMOUNT,
            number(limits, "amount"),
            Some(types::DOUBLE),
        );
        let currency = single(limits, "currency");
        put(req, RESOURCE, v::GNAP_LIMIT_CURRENCY, currency);
        req.attribute(
            RESOURCE,
            v::GNAP_LIMIT_COUNT,
            number(limits, "count"),
            Some(types::INTEGER),
        );
        let receivers = list(limits, "receivers");
        put(req, RESOURCE, v::GNAP_LIMIT_RECEIVER, receivers);
        for (id, name) in [
            (v::GNAP_LIMIT_INTERVAL, "interval"),
            (v::GNAP_LIMIT_NOT_BEFORE, "notBefore"),
            (v::GNAP_LIMIT_NOT_AFTER, "notAfter"),
        ] {
            put(req, RESOURCE, id, single(limits, name));
        }
    }

    stated(req, RESOURCE, v::GNAP_OWNER_KNOWN, get(owner, "known"));
    put(req, RESOURCE, v::GNAP_OWNER, single(owner, "owner"));
    put(req, RESOURCE, v::GNAP_OWNER_SOURCE, single(owner, "source"));
    let unresolved = get(owner, "unresolved");
    stated(req, RESOURCE, v::GNAP_OWNER_UNRESOLVED, unresolved);
    stated(req, RESOURCE, v::GNAP_OWNER_MATCHES, get(owner, "matches"));

    let catalogued = get(catalogue, "catalogued");
    stated(req, RESOURCE, v::GNAP_CATALOGUED, catalogued);
    put(
        req,
        RESOURCE,
        v::GNAP_TYPE_OWNER,
        single(catalogue, "owner"),
    );
    stated(req, RESOURCE, v::GNAP_TYPE_BEARER, get(catalogue, "bearer"));
    req.attribute(
        RESOURCE,
        v::GNAP_TYPE_MAX_LIFETIME,
        number(catalogue, "maxLifetimeS"),
        Some(types::INTEGER),
    );
    for (id, values) in [
        (v::GNAP_TYPE_ACR, single(catalogue, "acr")),
        (v::GNAP_TYPE_INTERACTION, single(catalogue, "interaction")),
        (
            v::GNAP_TYPE_CONSENT_ACTION,
            list(catalogue, "consentActions"),
        ),
        (
            v::GNAP_TYPE_DERIVABLE_FROM,
            list(catalogue, "derivableFrom"),
        ),
        (
            v::GNAP_TYPE_INTROSPECTION_CLAIM,
            list(catalogue, "introspectionClaims"),
        ),
    ] {
        put(req, RESOURCE, id, values);
    }

    put(req, ACTION, v::GNAP_TOKEN_LABEL, single(token, "label"));
    stated(req, ACTION, v::GNAP_TOKEN_BEARER, get(token, "bearer"));
    put(req, ACTION, v::GNAP_TOKEN_FORMAT, single(token, "format"));
    put(req, ACTION, v::GNAP_TOKEN_TARGET, list(token, "targets"));

    put(req, SUBJECT, v::CLIENT_ID, single(client, "id"));
    put(req, SUBJECT, v::GNAP_CLIENT_CLASS, single(client, "class"));
    let has_allowed = get(client, "hasAllowedAccess");
    stated(req, SUBJECT, v::GNAP_CLIENT_HAS_ALLOWED_ACCESS, has_allowed);
    let refused = get(client, "bearerRefused");
    stated(req, SUBJECT, v::GNAP_CLIENT_BEARER_REFUSED, refused);

    for (id, values) in [
        (v::GNAP_APPROVER, single(facts, "approver")),
        (v::GNAP_APPROVAL, single(facts, "approval")),
        (v::GNAP_SESSION_ACR, single(session, "acr")),
        (v::GNAP_SESSION_AMR, list(session, "amr")),
        (v::GNAP_RISK_LEVEL, single(risk, "level")),
        (v::GNAP_RISK_SIGNAL, list(risk, "signals")),
    ] {
        put(req, ENVIRONMENT, id, values);
    }
    let recognized = get(device, "recognized");
    stated(req, ENVIRONMENT, v::GNAP_DEVICE_RECOGNIZED, recognized);
    for (id, name) in [
        (v::GNAP_DEVICE_STATUS, "status"),
        (v::GNAP_DEVICE_COMPLIANCE, "compliance"),
        (v::GNAP_DEVICE_ATTESTATION, "attestation"),
    ] {
        put(req, ENVIRONMENT, id, single(device, name));
    }
    let matches = get(device, "ownerMatches");
    stated(req, ENVIRONMENT, v::GNAP_DEVICE_OWNER_MATCHES, matches);
}
