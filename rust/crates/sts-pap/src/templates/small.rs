// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The two response policies, the two examples and the documents that start
//! nearly empty.

use serde_json::{json, Value as Json};
use sts_pdp::builtin::slug;
use sts_pdp::js;
use sts_pdp::vocabulary::{risk, risk_response, signal, signal_response};
use sts_xacml::builder::vocabulary as v;
use sts_xacml::model::{attribute, policy_alg, rule_alg, types};
use sts_xacml::value::js_number_string;

use super::build::{
    action_is, and, bag, counted, designator, f1, f3, holds, is_boolean,
    matching, matching_as, not, or, policy, rule, shares, strings, target_of,
    text, value, ACTION, ENVIRONMENT, RESOURCE, SUBJECT,
};
use super::Given;

// `encodeURIComponent()` with the five characters it leaves encoded too, so
// no two identifiers share a policy id.
fn encoded(identifier: &str) -> String {
    let mut out = String::with_capacity(identifier.len());
    for b in identifier.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `fgaPolicyId()`: the id of an application's fine-grained policy.
#[tracing::instrument(level = "debug")]
pub fn fga_policy_id(application: &str) -> String {
    format!("urn:sts:xacml:fga:{}", encoded(application))
}

/// `umaOwnerPolicyId()`: the id of a resource owner's document.
#[tracing::instrument(level = "debug")]
pub fn uma_owner_policy_id(owner: &str) -> String {
    format!("urn:sts:xacml:uma-owner:{}", encoded(owner))
}

fn permit(base: &str, slug: &str, said: String, conjuncts: Vec<Json>) -> Json {
    rule(
        format!("{base}:rule:{slug}"),
        "Permit",
        said,
        and(conjuncts),
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn risk_response(given: &Given<'_>, base: &str) -> Json {
    let credential = given.list("credentialSignals");
    let disable_from = given.text("disableFromScore");
    let level = |id: &str, wanted: &str| holds(ENVIRONMENT, id, wanted);
    let into_high = |action: &str, more: Option<Json>| -> Vec<Json> {
        [
            action_is(action),
            level(risk::LEVEL, "HIGH"),
            not(level(risk::PREVIOUS_LEVEL, "HIGH")),
        ]
        .into_iter()
        .chain(more)
        .collect()
    };
    let one_value = |id: &str| counted(ENVIRONMENT, id, "integer-equal", "1");
    let mut rules = vec![
        permit(
            base,
            "announce",
            "Announce every change of level over CAEP (risk-level-change): a \
             level is known, it is not the level before, and it is not a \
             person's FIRST level being LOW — every new person's second \
             sign-in is that, and announcing it would be noise a receiver \
             learns to ignore."
                .to_string(),
            vec![
                action_is(risk_response::ANNOUNCE),
                or(vec![
                    one_value(risk::PREVIOUS_LEVEL),
                    not(level(risk::LEVEL, "LOW")),
                ]),
                one_value(risk::LEVEL),
                not(shares(
                    strings(ENVIRONMENT, risk::LEVEL),
                    strings(ENVIRONMENT, risk::PREVIOUS_LEVEL),
                )),
            ],
        ),
        permit(
            base,
            "end-sessions",
            "On crossing into HIGH, end everything the person holds."
                .to_string(),
            into_high(risk_response::END_SESSIONS, None),
        ),
    ];
    if !credential.is_empty() {
        let evidence =
            shares(strings(ENVIRONMENT, risk::SIGNAL), bag(&credential));
        rules.push(permit(
            base,
            "credential-compromise",
            format!(
                "On crossing into HIGH on evidence about a credential ({}), \
                 tell RISC the credential is compromised.",
                credential.join(", ")
            ),
            into_high(risk_response::CREDENTIAL_COMPROMISE, Some(evidence)),
        ));
    }
    let score = (!disable_from.is_empty())
        .then(|| js::number_of_text(disable_from))
        .flatten()
        .filter(|n| n.is_finite());
    if let Some(score) = score {
        let reached = f1(
            "double-greater-than-or-equal",
            vec![
                f1(
                    "double-one-and-only",
                    vec![designator(ENVIRONMENT, risk::SCORE, types::DOUBLE)],
                ),
                value(types::DOUBLE, &js_number_string(score)),
            ],
        );
        rules.push(permit(
            base,
            "disable",
            format!(
                "On crossing into HIGH at a score of {disable_from} or more, \
                 disable the account."
            ),
            into_high(risk_response::DISABLE, Some(reached)),
        ));
    }
    let told = if credential.is_empty() {
        String::new()
    } else {
        format!(
            ", tells RISC a credential is compromised when the evidence is \
             about one ({})",
            credential.join(", ")
        )
    };
    let disables = if disable_from.is_empty() {
        ", and never disables the account".to_string()
    } else {
        format!(", and disables the account from a score of {disable_from}")
    };
    policy(
        base,
        format!(
            "THE RISK RESPONSE POLICY. The embedded PEP asks it, once per \
             reaction, when a person's risk level changes. It announces \
             every change over CAEP, ends everything the person holds on \
             crossing into HIGH{told}{disables}. Anything no rule permits \
             does not happen."
        ),
        rule_alg::DENY_UNLESS_PERMIT,
        rules,
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn signal_response(given: &Given<'_>, base: &str) -> Json {
    let any_in = |id: &str, values: &[String]| {
        shares(strings(ENVIRONMENT, id), bag(values))
    };
    let from_partner = || {
        f3(
            "string-starts-with",
            vec![
                text("federation:"),
                f1(
                    "string-one-and-only",
                    vec![strings(ENVIRONMENT, signal::SURFACE)],
                ),
            ],
        )
    };
    let own_surface = || not(from_partner());
    let kind = |of: &str| any_in(signal::KIND, &[of.to_string()]);
    let on = |slug: &str, said: &str, parameter: &str, mut when: Vec<Json>| {
        let events = given.list(parameter);
        if events.is_empty() {
            return None;
        }
        when.push(any_in(signal::EVENT, &events));
        let said = format!("{said} on {}.", events.join(", "));
        Some(permit(base, slug, said, when))
    };
    let partner = |action: &str, of: &str| {
        vec![action_is(action), from_partner(), kind(of)]
    };
    let levels = given.list("endSessionsOnRiskLevels");
    let on_risk = (!levels.is_empty()).then(|| {
        permit(
            base,
            "end-sessions-on-risk",
            format!(
                "End them on a risk-level-change to {}.",
                levels.join(", ")
            ),
            vec![
                action_is(signal_response::END_SESSIONS),
                own_surface(),
                any_in(signal::EVENT, &["risk-level-change".to_string()]),
                any_in(signal::LEVEL, &levels),
            ],
        )
    });
    let rules: Vec<Json> = [
        on(
            "end-sessions",
            "End the receiving surface's own sessions for the person",
            "endSessionEvents",
            vec![action_is(signal_response::END_SESSIONS), own_surface()],
        ),
        on_risk,
        on(
            "partner-end-sessions",
            "From a sign-in partner, end the sessions it started for the \
             person",
            "partnerEndSessionEvents",
            partner(signal_response::END_PARTNER_SESSIONS, "sign-in"),
        ),
        on(
            "partner-block",
            "From a sign-in partner, block its sign-ins of the person",
            "partnerBlockEvents",
            partner(signal_response::BLOCK_RELATIONSHIP, "sign-in"),
        ),
        on(
            "partner-unblock",
            "From a sign-in partner, lift its own block",
            "partnerUnblockEvents",
            partner(signal_response::UNBLOCK_RELATIONSHIP, "sign-in"),
        ),
        on(
            "partner-revoke-grants",
            "From a sign-in partner, revoke the person's grants and tokens",
            "partnerRevokeGrantEvents",
            partner(signal_response::REVOKE_GRANTS, "sign-in"),
        ),
        on(
            "signals-only-revoke-grants",
            "From a signals-only partner, revoke the person's grants and \
             tokens",
            "signalsOnlyRevokeGrantEvents",
            partner(signal_response::REVOKE_GRANTS, "signals-only"),
        ),
        on(
            "partner-global-sign-out",
            "From a sign-in partner, end every session the person holds",
            "partnerGlobalSignOutEvents",
            partner(signal_response::END_PERSON_SESSIONS, "sign-in"),
        ),
        on(
            "signals-only-end-sessions",
            "From a signals-only partner, end every session the person holds",
            "signalsOnlyEndSessionEvents",
            partner(signal_response::END_PERSON_SESSIONS, "signals-only"),
        ),
        on(
            "signals-only-disable",
            "From a signals-only partner, disable the account",
            "signalsOnlyDisableEvents",
            partner(signal_response::DISABLE_ACCOUNT, "signals-only"),
        ),
        on(
            "signals-only-enable",
            "From a signals-only partner, enable it again (its own lock only)",
            "signalsOnlyEnableEvents",
            partner(signal_response::ENABLE_ACCOUNT, "signals-only"),
        ),
        on(
            "device-compliance",
            "From a federation partner, set the device's compliance",
            "deviceComplianceEvents",
            vec![
                action_is(signal_response::SET_DEVICE_COMPLIANCE),
                from_partner(),
            ],
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    policy(
        base,
        format!(
            "THE SIGNAL RESPONSE POLICY. The embedded PEP asks it when this \
             service's own console or portal, or a federation relationship \
             whose partner transmits, receives a verified CAEP or RISC event \
             — once per reaction. {} rule(s) permit one; anything no rule \
             permits does not happen.",
            rules.len()
        ),
        rule_alg::DENY_UNLESS_PERMIT,
        rules,
    )
}

fn actions_match(actions: &[String]) -> Vec<Json> {
    actions
        .iter()
        .map(|one| matching(ACTION, attribute::ACTION_ID, one))
        .collect()
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn rbac(given: &Given<'_>, base: &str) -> Json {
    let role_attribute = match given.text("roleAttribute") {
        "" => "employeeType",
        other => other,
    };
    let actions = given.list("readerActions");
    let one = |role: &str, slug_end: &str, may: &str, more: Vec<Json>| {
        let mut made = rule(
            format!("{base}:rule:{}-{slug_end}", slug(role)),
            "Permit",
            format!("Anyone whose {role_attribute} is \"{role}\" may {may}."),
            Json::Null,
        );
        made["target"] = target_of(vec![
            vec![matching(SUBJECT, role_attribute, role)],
            more,
        ]);
        made
    };
    let limited = format!(
        "perform {}",
        if actions.is_empty() {
            "any action".to_string()
        } else {
            actions.join(", ")
        }
    );
    let admins = given.list("adminRoles");
    let readers = given.list("readerRoles");
    let rules = admins
        .iter()
        .map(|r| one(r, "anything", "perform any action", Vec::new()))
        .chain(
            readers
                .iter()
                .map(|r| one(r, "limited", &limited, actions_match(&actions))),
        )
        .collect();
    policy(
        base,
        format!(
            "Role-based access control on the subject attribute \
             \"{role_attribute}\". Anything not granted below is denied, \
             because the combining algorithm is deny-unless-permit."
        ),
        rule_alg::DENY_UNLESS_PERMIT,
        rules,
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn abac(given: &Given<'_>, base: &str) -> Json {
    let resource = given.text("resource");
    let mut groups = Vec::new();
    if !resource.is_empty() {
        groups.push(vec![matching_as(
            "anyURI-equal",
            types::ANYURI,
            (RESOURCE, attribute::RESOURCE_ID),
            resource,
        )]);
    }
    groups.push(actions_match(&given.list("actions")));
    let mut tests = Vec::new();
    let subject = given.text("subjectAttribute");
    if !subject.is_empty() {
        tests.push(holds(SUBJECT, subject, given.text("subjectValue")));
    }
    let clearance = given.text("clearanceAttribute");
    if !clearance.is_empty() {
        let minimum = match given.text("clearanceMinimum") {
            "" => "0",
            other => other,
        };
        tests.push(f1(
            "integer-greater-than-or-equal",
            vec![
                f1(
                    "integer-one-and-only",
                    vec![designator(SUBJECT, clearance, types::INTEGER)],
                ),
                value(types::INTEGER, minimum),
            ],
        ));
    }
    let condition = match tests.len() {
        0 => Json::Null,
        1 => tests.remove(0),
        _ => and(tests),
    };
    let mut only = rule(
        format!("{base}:rule:permit"),
        "Permit",
        "Permit when every attribute test holds.".to_string(),
        condition,
    );
    only["target"] = target_of(groups);
    policy(
        base,
        "Attribute-based access control. The Target selects the resource and \
         action; the Condition is what must be true about the subject. \
         Anything not permitted is denied."
            .to_string(),
        rule_alg::DENY_UNLESS_PERMIT,
        vec![only],
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn fga_default(given: &Given<'_>) -> Json {
    let application = given.text("application");
    let id = fga_policy_id(application);
    let every = rule(
        format!("{id}:rule:permit-every-detail"),
        "Permit",
        "Every authorization detail of this application's types is permitted. \
         Narrow this rule's Target or add a Condition to decide otherwise."
            .to_string(),
        Json::Null,
    );
    policy(
        &id,
        format!(
            "The fine-grained authorization policy of the application \
             \"{application}\". It decides each authorization detail of that \
             application's types, and permits every one until its rule is \
             narrowed."
        ),
        rule_alg::DENY_UNLESS_PERMIT,
        vec![every],
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn uma_owner_default(given: &Given<'_>) -> Json {
    let owner = given.text("owner");
    let own = rule(
        "owner-self".to_string(),
        "Permit",
        "The owner may always reach their own resources.".to_string(),
        is_boolean(SUBJECT, v::UMA_REQUESTING_PARTY_IS_OWNER, true),
    );
    policy(
        &uma_owner_policy_id(owner),
        format!(
            "The User-Managed Access document of the resource owner \
             \"{owner}\": who may reach which of their registered resources, \
             with which scopes. It shares nothing until a share rule is \
             added."
        ),
        rule_alg::DENY_UNLESS_PERMIT,
        vec![own],
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn blank(given: &Given<'_>, base: &str) -> Json {
    let set = js::trim(given.text("kind")).to_lowercase() == "policyset";
    let (kind, held) = if set {
        ("PolicySet", "policies")
    } else {
        ("Policy", "rules")
    };
    let mut made = policy(
        base,
        format!(
            "An empty {kind} to build on. It holds no {held} yet, and \
             deny-unless-permit over nothing at all is a DENY — so this \
             document refuses every request until you put something in it. \
             Edit this description: it is what the next person reads first."
        ),
        if set {
            policy_alg::DENY_UNLESS_PERMIT
        } else {
            rule_alg::DENY_UNLESS_PERMIT
        },
        Vec::new(),
    );
    if set {
        made["kind"] = json!("PolicySet");
        made["children"] = json!([]);
    }
    made
}
