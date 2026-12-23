// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `access-control`: the policy asked before a subject reaches one of this
//! service's own doors.

use serde_json::Value as Json;
use sts_pdp::vocabulary::issuance as i;
use sts_xacml::model::{attribute, rule_alg, types};

use super::build::{
    absent, all_within, and, bag, counted, holds, is_boolean, matching, not,
    or, policy, rule, shares, strings, target_of, value, ACTION, ENVIRONMENT,
    RESOURCE, SUBJECT,
};
use super::Given;

const ROLE: &str = sts_xacml::builder::vocabulary::ROLE;
const SUBJECT_KIND: &str = sts_xacml::builder::vocabulary::SUBJECT_KIND;

// Nothing is permitted by this arm.
fn never() -> Json {
    value(types::BOOLEAN, "false")
}

fn authenticated() -> Json {
    is_boolean(SUBJECT, i::AUTHENTICATED, true)
}

fn holds_required_role() -> Json {
    shares(strings(SUBJECT, ROLE), strings(RESOURCE, i::REQUIRED_ROLE))
}

fn holds_role(role: &str) -> Json {
    holds(SUBJECT, ROLE, role)
}

// A report over a source for administrators is an administrator's.
fn report_source_allowed(sources: &[String]) -> Json {
    let unmarked = absent(RESOURCE, i::REPORT_ADMIN_SOURCE);
    let allowed = if sources.is_empty() {
        unmarked
    } else {
        let listed = shares(strings(RESOURCE, i::REPORT_SOURCE), bag(sources));
        and(vec![unmarked, not(listed)])
    };
    or(vec![holds_role("REPORT_ADMIN"), allowed])
}

fn may_reach_it(given: &Given<'_>, sources: &[String]) -> Json {
    let role = if given.yes("permitWhenNothingRequired", true) {
        or(vec![
            holds_required_role(),
            absent(RESOURCE, i::REQUIRED_ROLE),
        ])
    } else {
        holds_required_role()
    };
    let ownerless = absent(RESOURCE, i::OWNER);
    let ownership = if given.yes("permitOwner", true) {
        let is_owner = shares(
            strings(SUBJECT, attribute::SUBJECT_ID),
            strings(RESOURCE, i::OWNER),
        );
        or(vec![ownerless, is_owner])
    } else {
        ownerless
    };
    let mut conjuncts = Vec::new();
    if given.yes("requireAuthenticated", true) {
        conjuncts.push(authenticated());
    }
    conjuncts.extend([
        role,
        all_within(
            strings(RESOURCE, i::REQUIRED_ALL_ROLE),
            strings(SUBJECT, ROLE),
        ),
        ownership,
        not(holds(
            RESOURCE,
            attribute::RESOURCE_ID,
            "authzen-access-request",
        )),
        report_source_allowed(sources),
    ]);
    and(conjuncts)
}

fn owner_rule(given: &Given<'_>, base: &str) -> Json {
    let admin_action = || strings(ACTION, i::ADMIN_ACTION);
    let mut arms: Vec<Json> = [
        ("role", "ownerRoleActions"),
        ("group", "ownerGroupActions"),
        ("service-account", "ownerServiceAccountActions"),
        ("application", "ownerApplicationActions"),
    ]
    .into_iter()
    .map(|(kind, parameter)| (kind, given.list(parameter)))
    .filter(|(_, actions)| !actions.is_empty())
    .map(|(kind, actions)| {
        and(vec![
            holds(RESOURCE, i::OBJECT_KIND, kind),
            shares(admin_action(), bag(&actions)),
        ])
    })
    .collect();
    let action = match arms.len() {
        0 => never(),
        1 => arms.remove(0),
        _ => or(arms),
    };
    let attributes = given.list("ownerApplicationAttributes");
    let written = if attributes.is_empty() {
        absent(RESOURCE, i::OBJECT_ATTRIBUTE)
    } else {
        all_within(strings(RESOURCE, i::OBJECT_ATTRIBUTE), bag(&attributes))
    };
    let removals =
        ["remove-owner", "remove-service-account-owner"].map(str::to_string);
    let not_the_last = or(vec![
        not(shares(admin_action(), bag(&removals))),
        counted(RESOURCE, i::OBJECT_OWNER, "integer-greater-than", "1"),
    ]);
    rule(
        format!("{base}:rule:owner-administers-what-they-own"),
        "Permit",
        "Permit an OWNER (#607) to read or change, through the management \
         API, a role, group, service account or application whose owners \
         name them or a group they are in: holding the owner role the \
         operation names, the object not closed to its owners, the action \
         one this kind allows, every attribute written one an owner may \
         write, and never the last owner taken off."
            .to_string(),
        and(vec![
            authenticated(),
            shares(
                strings(SUBJECT, ROLE),
                strings(RESOURCE, i::OWNER_REQUIRED_ROLE),
            ),
            is_boolean(RESOURCE, i::OBJECT_PROTECTED, false),
            shares(
                strings(SUBJECT, i::OWNER_IDENTITY),
                strings(RESOURCE, i::OBJECT_OWNER),
            ),
            action,
            written,
            not_the_last,
        ]),
    )
}

fn report_rule(given: &Given<'_>, base: &str, sources: &[String]) -> Json {
    let actions = given.list("reportSharedActions");
    let shared_action = if actions.is_empty() {
        never()
    } else {
        shares(strings(ACTION, attribute::ACTION_ID), bag(&actions))
    };
    let shared = and(vec![
        shared_action,
        shares(
            strings(SUBJECT, i::OWNER_IDENTITY),
            strings(RESOURCE, i::REPORT_SHARED_GROUP),
        ),
    ]);
    let listed = if actions.is_empty() {
        "(none)".to_string()
    } else {
        actions.join(", ")
    };
    let mut made = rule(
        format!("{base}:rule:report-administrators-and-shares"),
        "Permit",
        format!(
            "Permit a PERSON holding REPORT_ADMIN any report definition or \
             job of the realm, and a person holding a report role the \
             actions {listed} on one shared with a group they are in \
             (#1030). An owner reaches their own through the first rule; an \
             application reaches only what it defined. A report over a \
             source for administrators is REPORT_ADMIN's alone (#2126)."
        ),
        and(vec![
            authenticated(),
            holds_required_role(),
            holds(SUBJECT, SUBJECT_KIND, "user"),
            or(vec![holds_role("REPORT_ADMIN"), shared]),
            report_source_allowed(sources),
        ]),
    );
    made["target"] = target_of(vec![vec![matching(
        RESOURCE,
        attribute::RESOURCE_ID,
        "report-api",
    )]]);
    made
}

fn approval_rule(given: &Given<'_>, base: &str) -> Json {
    let by_administrator = given.yes("permitAdministratorApproval", true);
    let forbid_self = given.yes("forbidSelfApproval", true);
    let named = is_boolean(SUBJECT, i::APPROVER_ELIGIBLE, true);
    let approver = if by_administrator {
        let administrator = and(vec![
            holds(ENVIRONMENT, i::APPROVER_DOOR, "admin-api"),
            holds_role("ADMIN_WRITE"),
        ]);
        or(vec![named, administrator])
    } else {
        named
    };
    let not_them = |id: &str| {
        not(shares(
            strings(SUBJECT, i::APPROVER_IDENTITY),
            strings(RESOURCE, id),
        ))
    };
    let mut conjuncts = vec![authenticated(), approver];
    if forbid_self {
        conjuncts.push(not_them(i::ACCESS_REQUEST_SUBJECT));
        conjuncts.push(not_them(i::ACCESS_REQUEST_REQUESTER));
    }
    let or_administrator = if by_administrator {
        " — or they hold ADMIN_WRITE and act through the management API"
    } else {
        ""
    };
    let and_not_self = if forbid_self {
        ", and none of their names is the request's subject or the PEP that \
         asked it"
    } else {
        ""
    };
    let mut made = rule(
        format!("{base}:rule:access-request-approvers"),
        "Permit",
        format!(
            "Permit a person to approve, deny or revoke an AuthZEN access \
             request (#1180) when the denying policy's advice named them — \
             its approver role, its approver group, or the application's \
             owners{or_administrator}{and_not_self}."
        ),
        and(conjuncts),
    );
    let action = |one: &str| matching(ACTION, attribute::ACTION_ID, one);
    made["target"] = target_of(vec![
        vec![matching(
            RESOURCE,
            attribute::RESOURCE_ID,
            "authzen-access-request",
        )],
        vec![
            action("approve-access-request"),
            action("revoke-access-request"),
        ],
    ]);
    made
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn build(given: &Given<'_>, base: &str) -> Json {
    let sources = given.list("reportAdminSources");
    let on = |name: &str| given.yes(name, true);
    let when = |name: &str, said: &'static str| {
        if on(name) {
            said
        } else {
            ""
        }
    };
    let or_over = if sources.is_empty() {
        String::new()
    } else {
        format!(", or over {}", sources.join(", "))
    };
    let said = [
        "THE ACCESS-CONTROL POLICY. The embedded PEP asks this before a \
         subject reaches the admin console, the management API, the User \
         Portal, SCIM or the SPIRE Server API. It permits when the subject \
         satisfies the resource's ROLE requirement — holding a role it \
         requires",
        when(
            "permitWhenNothingRequired",
            ", or the resource requiring none",
        ),
        " — AND holds EVERY role it names as required-all, where it names \
         any, AND satisfies its OWNERSHIP requirement: the resource names no \
         owner",
        when(
            "permitOwner",
            ", or the subject IS that owner, which is how a person reaches \
             their own account and nobody else's",
        ),
        when(
            "requireAuthenticated",
            ". A subject that did not authenticate is refused whatever else \
             is true",
        ),
        when(
            "permitOwnerAdministration",
            ". A second rule (#607) permits an OWNER to administer what they \
             own through the management API, within the actions its kind \
             allows",
        ),
        when(
            "permitReportSharing",
            ". A third rule (#1030) permits a report administrator any \
             report definition or job, and a shared group's member the \
             listed actions on one shared with them",
        ),
        ". A report over a source the catalog marks for administrators",
        &or_over,
        ", is permitted only to a subject holding REPORT_ADMIN (#2126)",
        when(
            "permitAccessRequestApproval",
            ". A fourth rule (#1180) permits the approvers an AuthZEN access \
             request names to decide it, and the first rule never permits \
             that resource",
        ),
        ". Everything else is denied: the combining algorithm is \
         deny-unless-permit, so an access decision does not depend on a \
         PEP's bias.",
    ]
    .concat();
    let mut rules = vec![rule(
        format!("{base}:rule:may-reach-it"),
        "Permit",
        "Permit when the subject satisfies the resource's role requirement \
         AND its ownership requirement. Ownership is a constraint rather \
         than a way round the roles: a resource that names an owner is \
         reachable only by that owner."
            .to_string(),
        may_reach_it(given, &sources),
    )];
    if on("permitOwnerAdministration") {
        rules.push(owner_rule(given, base));
    }
    if on("permitReportSharing") {
        rules.push(report_rule(given, base, &sources));
    }
    if on("permitAccessRequestApproval") {
        rules.push(approval_rule(given, base));
    }
    policy(base, said, rule_alg::DENY_UNLESS_PERMIT, rules)
}
