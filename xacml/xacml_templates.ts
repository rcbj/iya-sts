// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_templates.ts
//
// ---------------------------------------------------------------------------
// STARTING POINTS: A POLICY SOMEBODY CAN EDIT, RATHER THAN A BLANK ONE.
//
// The guided editor can build any policy from nothing, one element at a time,
// and mostly nobody wants to. A template is the first twenty clicks already
// made — a working, valid, evaluable policy in a shape people actually write
// — and the editor takes it from there.
//
// **THE `blank` ROW IS THE EXCEPTION AND IT IS DELIBERATE.** "Mostly" is
// doing work in that paragraph: somebody who means to write the policy
// themselves had no door at all, because deleting the rules out of an RBAC
// document is not the same thing as starting from an empty one. That row
// makes no argument and produces nothing to read — see its own comment for
// what it costs, which is that an empty deny-unless-permit document DENIES.
//
// ADDING A TEMPLATE IS A ROW IN `TEMPLATES` BELOW AND NOTHING ELSE. That is
// the whole design and it is the promise this file has to keep: the console
// lists what is here, the management API offers what is here, and the
// parameter form is DERIVED from the row's `parameters`. If adding one ever
// needs an edit to `xacml_admin.ts` or to `mgmt-api/admin_api.ts`, this
// separation has gone wrong and the fix belongs here.
//
// ---------------------------------------------------------------------------
// A TEMPLATE BUILDS THE MODEL, NOT A STRING OF XML.
//
// It would be far easier to keep each template as XML with `{{placeholders}}`
// in it, and it would be wrong in a way that shows up late. A template's
// parameters are user input — a role name, an attribute id, a resource URI —
// and substituting them into XML text means escaping them correctly at every
// one of a dozen sites. Miss one and a role called `a"b` produces a document
// that will not parse, or worse, one that parses into something else.
//
// Building the model and handing it to `xacml_xml.js`'s writer moves that
// problem to the one place that already solves it: every value goes through
// `xmlEscape` on the way out, once, in code that is exercised by every policy
// this service writes. The template never sees a `<`.
//
// It also means a template is checked the same way a hand-authored policy is —
// `store.write()` validates it — so a template that stopped typechecking would
// be refused rather than becoming the broken policy everybody starts from.
//
// ---------------------------------------------------------------------------
// RBAC AND ABAC ARE THE TWO HALVES OF THE ARGUMENT XACML EXISTS FOR.
//
// RBAC asks "what ROLE do you hold", ABAC asks "what is TRUE about you, this
// resource, and right now". The first is what most deployments have and the
// second is what they wanted; having both here side by side, producing
// documents in the same language, is the clearest way to show what the
// difference actually costs in policy.
//
// The other three rows are not part of that argument and are not a third and
// fourth position in it: `role-issuance` and `access-control` are the two
// documents this service asks about ITSELF, and `blank` is an empty page.
// This comment said "TWO TEMPLATES" until 2026-09-06, when there were five.
// `fga-default` (#564) is outside the argument too: it is the policy every
// application is created with, and the console lists it for the reason it
// lists the service's own — so that somebody can build the same document.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape:
//
//   * **THE SMALL MODEL BUILDERS ARE `PolicyBuilders`' STATIC METHODS**, so a
//     row of the table below calls `B.apply(...)` rather than a free
//     function. They take nothing but their arguments.
//   * **THE TABLE STAYS A MODULE-LEVEL CONSTANT**, because it IS the design
//     (adding a template is a row and nothing else), and `XacmlTemplates`
//     takes it, the logger and nothing more through its constructor.
//   * **THE MODULE STILL EXPORTS `ISSUANCE_ATTRIBUTE`, `TEMPLATES`, `lookup`,
//     `build`, `catalogue`, `listOf` AND `slug`**, for the callers that are
//     not converted: `lookup`, `build` and `catalogue` are FACADES forwarding
//     to the `XacmlTemplates` the composition root builds and installs
//     (#50's R2), and a process without the root builds a default when this
//     module loads. Both classes are exported.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import model = require('./xacml_model');
// The access-control rules about AI agents (#3028), a leaf over the model.
import AgentAdminRules = require('./agent_admin_rules');
import AgentClassRule = require('./agent_class_rule');
// THE SHARED VOCABULARY (#306): the identifiers a remote PEP must spell the
// same way live with the one request builder, which that container copies;
// the ones below that it needs are taken from there.
import xacmlRequest = require('./xacml_request');

const { log } = helpers;

// One parameter of a template, as the form draws it.
interface TemplateParameter {
  name: string;
  label: string;
  dflt: string;
  type: string;
  help: string;
}

// What a row's `build` is handed besides the answers.
interface BuildOptions {
  idBase: string;
}

// One row of `TEMPLATES`. `build` answers a MODEL, whose shape is the
// engine's (`xacml_model.js`) and is not restated here.
interface TemplateRow {
  id: string;
  label: string;
  blurb: string;
  what: string;
  parameters: TemplateParameter[];
  build(answers: any, options: BuildOptions): any;
}

// What `build()` answers: `why` when it is not `ok`, the rest when it is.
interface BuildResult {
  ok: boolean;
  why?: string;
  policy?: any;
  answers?: Record<string, string>;
  template?: TemplateRow;
}

interface XacmlTemplatesDeps {
  log: { debug(message: string): void };
  templates: TemplateRow[];
}

const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
const F3 = 'urn:oasis:names:tc:xacml:3.0:function:';
const TYPE = model.TYPE;

// ---------------------------------------------------------------------------
// THE ATTRIBUTE VOCABULARY OF AN ISSUANCE DECISION.
//
// These four identifiers are the contract between the embedded PEP that
// ASSERTS them (`xacml/xacml_role_pep.ts`) and the policy that READS them —
// which is the one below, and any policy anybody writes afterwards. They are
// exported so there is ONE spelling of each: a template that built a policy
// reading `urn:sts:xacml:roles` while the PEP asserted
// `urn:sts:xacml:role` would produce an empty bag, an empty bag is no
// intersection, and no intersection is a Deny — a policy that refuses
// everybody for a reason invisible in both files.
//
// **THEY ARE URI-SHAPED ON PURPOSE.** `xacml_pip.ts` treats a BARE name as a
// directory attribute to look up on the subject's own entry, so an attribute
// called `roles` would send the PIP looking for a `roles` attribute in LDAP
// and quietly answer with whatever it found there instead of with what the PEP
// asserted. A colon in the name is what keeps these out of that path.
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers of an issuance decision: the one spelling the
 * PEP that asserts them and the policies that read them share.
 *
 * URI-shaped so the PIP never takes one for a directory attribute name.
 */
const ISSUANCE_ATTRIBUTE = {
  // On the SUBJECT: the roles the party being authenticated holds, from the
  // register and from the six built-in ones.
  ROLE: xacmlRequest.VOCABULARY.ROLE,
  // On the SUBJECT: whether it is a PERSON (`user`) or an APPLICATION acting
  // as itself (`application`) — #303. A name alone cannot say: `payroll-
  // worker` could be either, and the two hold roles through different
  // relations. Sent by the issuance PEP, and read by the PIP when it
  // resolves ROLE for a request that did not carry it (a remote PEP's); a
  // request without it is about a person.
  SUBJECT_KIND: xacmlRequest.VOCABULARY.SUBJECT_KIND,
  // THE SCOPE QUESTION (#304, part C of #88). On the RESOURCE, whose
  // resource-id is the one scope value being judged: whether its resource
  // application GATES it by role (#303, a boolean), and which configured
  // roles AUTHORIZE it (`rolePermission`). The subject's ROLE bag is what it
  // holds; the policy decides by intersecting the two — code supplies the
  // facts and never the verdict.
  SCOPE_GATED: 'urn:sts:xacml:scope-gated',
  AUTHORIZING_ROLE: 'urn:sts:xacml:authorizing-role',
  // THE FACTS OF #305 (part D of #88), each a boolean on the RESOURCE (the
  // scope), sent only by the subsystem that knows it — a rule requires its
  // facts to be PRESENT, so one subsystem's question never trips another's
  // rule.
  //   scope policy (#110)      protected, declared, in-defaults,
  //                            names-party, device-sso; and on the SUBJECT
  //                            (the client) has-declaration and
  //                            native-sso-enabled
  //   delegated permissions    delegated, granted
  //   consent                  consented, and consent-required in the
  //                            environment
  SCOPE_PROTECTED: 'urn:sts:xacml:scope-protected',
  SCOPE_DECLARED: 'urn:sts:xacml:scope-declared',
  SCOPE_IN_DEFAULTS: 'urn:sts:xacml:scope-in-defaults',
  SCOPE_NAMES_PARTY: 'urn:sts:xacml:scope-names-party',
  SCOPE_DEVICE_SSO: 'urn:sts:xacml:scope-device-sso',
  CLIENT_HAS_DECLARATION: 'urn:sts:xacml:client-has-declaration',
  CLIENT_NATIVE_SSO: 'urn:sts:xacml:client-native-sso',
  SCOPE_DELEGATED: 'urn:sts:xacml:scope-delegated',
  SCOPE_GRANTED: 'urn:sts:xacml:scope-granted',
  // #551: an application permission (a resource's base URI plus a name)
  // asked for by an APPLICATION subject — client_credentials, or an
  // exchange of a client's own token. Sent only by the role-permission
  // narrowing, beside AUTHORIZING_ROLE: an application's permission comes
  // from a role, never from `oauthDelegatedPermission`, which needs a person.
  SCOPE_APPLICATION_PERMISSION:
    'urn:sts:xacml:scope-application-permission',
  SCOPE_CONSENTED: 'urn:sts:xacml:scope-consented',
  CONSENT_REQUIRED: 'urn:sts:xacml:consent-required',
  // A TOKEN EXCHANGE (#108, in policy since #186), stage `exchange`: whether
  // the subject token carries this scope, and whether it carries a `scope`
  // claim at all — an ID Token or a WS-Trust JWT has no grant to compare.
  SCOPE_IN_SUBJECT_TOKEN: 'urn:sts:xacml:scope-in-subject-token',
  SUBJECT_TOKEN_HAS_SCOPE: 'urn:sts:xacml:subject-token-has-scope',
  // RFC 9396 AUTHORIZATION DETAILS (#305): one question per detail, action-id
  // `issue-authorization-detail`, the detail's TYPE as the resource-id; on
  // the resource, whether the client registered types at all and this one,
  // and whether the authorization server publishes a list and this type.
  CLIENT_HAS_DETAIL_TYPES: 'urn:sts:xacml:client-has-detail-types',
  DETAIL_TYPE_REGISTERED: 'urn:sts:xacml:detail-type-registered',
  SERVER_HAS_DETAIL_TYPES: 'urn:sts:xacml:server-has-detail-types',
  DETAIL_TYPE_PUBLISHED: 'urn:sts:xacml:detail-type-published',
  // On the SUBJECT: the roles found in a token the caller PRESENTED, read out
  // of the claim `roles.claimName` names. Separate from the above rather than
  // unioned into it, and that separation is the whole reason it is visible in
  // the policy: these two are not equally trustworthy. The register is this
  // service's own record; a claim is whatever was in a token, and this service
  // does not verify access tokens it did not issue.
  TOKEN_ROLE: 'urn:sts:xacml:role-from-token',
  // ON THE SUBJECT: whether anybody actually authenticated for the session the
  // decision is being made in. It is on the SESSION rather than worked out
  // again here — see authn.js — and it is what separates a person who signed
  // in from one who pressed "continue without signing in".
  AUTHENTICATED: 'urn:sts:xacml:authenticated',
  // ON THE RESOURCE: WHOSE it is, where that is a person. The User Portal sets
  // it; nothing else does yet. It is what lets a policy say "the subject is the
  // owner" — and, later, "or the subject holds a helpdesk role", which is the
  // whole reason the portal's own-data rule goes through a policy at all rather
  // than being an `if` in a handler.
  OWNER: 'urn:sts:xacml:resource-owner',
  // On the RESOURCE: the roles the application demands. `appRequiredRole` on
  // its entry, or EVERYBODY where it names none.
  REQUIRED_ROLE: 'urn:sts:xacml:required-role',
  // On the RESOURCE: roles the subject must hold EVERY one of (#454), beside
  // REQUIRED_ROLE's any-one. The access-control document's conjunct reads
  // it; an empty bag asks nothing. The management API's console operations
  // name ADMIN_CONSOLE in REQUIRED_ROLE and, where a page shows realm data,
  // ADMIN_READ here — the two kinds of role mixed in one decision.
  REQUIRED_ALL_ROLE: 'urn:sts:xacml:required-all-role',
  // -------------------------------------------------------------------------
  // THE OWNER RULE'S VOCABULARY (#607, 2026-10-13): delegated
  // administration of the four kinds of object a person may own, through
  // `/admin-api`. The PEP — the management API's gate — states WHAT is
  // reached; `xacml_pip.ts` answers WHO owns it, WHETHER it is closed to its
  // owners and WHO the person is as an owner, out of the directory
  // (`common/ownership.ts`), so `/admin/xacml/decide` and a remote PEP asking
  // the same question get the same answer.
  //
  // On the RESOURCE: the owner role the operation would need — OWNER_READ
  // for a read, OWNER_WRITE for anything else. Absent, the request is not an
  // owner's question at all and the owner rule cannot permit it.
  OWNER_REQUIRED_ROLE: 'urn:sts:xacml:owner-required-role',
  // On the RESOURCE: the kind of object — `role`, `group`,
  // `service-account` or `application`.
  OBJECT_KIND: 'urn:sts:xacml:object-kind',
  // On the RESOURCE: the object, as the request names it — a role's name, a
  // group's cn or DN, a service account's username, an application's
  // identifier. What the PIP looks the next two up by.
  OBJECT_ID: 'urn:sts:xacml:object-id',
  // On the RESOURCE, FROM THE PIP: the object's owner DNs as stored,
  // compared (lower case, no space around a comma).
  OBJECT_OWNER: 'urn:sts:xacml:object-owner',
  // On the RESOURCE, FROM THE PIP: whether the object is closed to its
  // owners — a native or protected role, a group or application this
  // service grants through, an administrator's mark. Boolean; the rule
  // demands `false`, so an object the PIP cannot answer for stays closed.
  OBJECT_PROTECTED: 'urn:sts:xacml:object-protected',
  // On the RESOURCE: the attributes an application action would write
  // (`set`, `add`, `remove`, `update-fields`), by name. Empty for every
  // other action.
  OBJECT_ATTRIBUTE: 'urn:sts:xacml:object-attribute',
  // On the RESOURCE: the single SSH user-certificate principal whose
  // issuance is being decided (#1955 P3).
  SSH_PRINCIPAL: 'urn:sts:xacml:ssh-principal',
  SSH_PRINCIPAL_KIND: 'urn:sts:xacml:ssh-principal-kind',
  // On the ACTION: what is done to the object — `read`, or the management
  // API action's own name (`add-member`, `remove-owner`, ...).
  ADMIN_ACTION: 'urn:sts:xacml:admin-action',
  // On the SUBJECT: the PERSON the token is for, by username. Not
  // `subject-id`, which the gate sets to the client a person's token was
  // issued to; the PIP resolves the next one from this.
  OWNER_SUBJECT: 'urn:sts:xacml:owner-subject',
  // On the SUBJECT, FROM THE PIP: the person's own DN and every group they
  // are in, compared as OBJECT_OWNER is.
  OWNER_IDENTITY: 'urn:sts:xacml:owner-identity',
  // -------------------------------------------------------------------------
  // THE REPORT RULE'S VOCABULARY (#1030, 2026-10-27): a definition or a job
  // of `/report-api`, decided one row at a time. The row's OWNER travels as
  // `resource-owner` (OWNER above) and is compared with `subject-id`, which
  // `report/rights.ts` sets to the token's `sub` — a `urn:uuid:` person or
  // a client — so the first rule permits the owner exactly as it permits a
  // person their own portal account. These two are what the third rule
  // reads beside it; the subject's groups come from the PIP as
  // OWNER_IDENTITY, looked up by OWNER_SUBJECT (the person by username).
  // -------------------------------------------------------------------------
  // On the RESOURCE: `definition` or `job`, and `query` for an ad hoc
  // query's source question (#2126).
  REPORT_OBJECT_KIND: 'urn:sts:xacml:report-object-kind',
  // On the RESOURCE: the group DNs the definition is shared with (a job's,
  // its definition's), compared as OBJECT_OWNER is. Empty for a row shared
  // with nobody, and for a question about the API rather than a row.
  REPORT_SHARED_GROUP: 'urn:sts:xacml:report-shared-group',
  // On the RESOURCE (#2126, ASVS 5.0.0 8.2.3): the catalog source the
  // report reads, sent on the question `report/rights.ts` asks before a
  // report is defined, run or downloaded — never on a plain read of a
  // row, so a definition the caller may no longer run stays visible.
  REPORT_SOURCE: 'urn:sts:xacml:report-source',
  // On the RESOURCE (#2126): those of the sources the catalog marks
  // `adminOnly` (auditEvents, authActivity, credentialHolders). The
  // first and third rules permit a question carrying one only to a
  // subject holding REPORT_ADMIN. Empty for every other question.
  REPORT_ADMIN_SOURCE: 'urn:sts:xacml:report-admin-source',
  // -------------------------------------------------------------------------
  // THE ACCESS REQUEST RULE'S VOCABULARY (#1180): an AuthZEN access request
  // a person would approve, deny or revoke (resource
  // `authzen-access-request`, action `approve-access-request`). On the
  // RESOURCE, the request: its id, the PEP that asked (requester), the
  // subject it is about and its type, the action, the resource and its
  // type, and the application — the requester and the subject lowercased.
  // -------------------------------------------------------------------------
  ACCESS_REQUEST_ID: 'urn:sts:xacml:authzen:access-request-id',
  ACCESS_REQUEST_REQUESTER: 'urn:sts:xacml:authzen:request-requester',
  ACCESS_REQUEST_SUBJECT: 'urn:sts:xacml:authzen:request-subject',
  ACCESS_REQUEST_SUBJECT_TYPE: 'urn:sts:xacml:authzen:request-subject-type',
  ACCESS_REQUEST_ACTION: 'urn:sts:xacml:authzen:request-action',
  ACCESS_REQUEST_RESOURCE: 'urn:sts:xacml:authzen:request-resource',
  ACCESS_REQUEST_RESOURCE_TYPE:
    'urn:sts:xacml:authzen:request-resource-type',
  ACCESS_REQUEST_APPLICATION: 'urn:sts:xacml:authzen:request-application',
  // On the SUBJECT: whether the policy's advice named the approver (a role
  // they hold, a group they are in, an owner of the application), a
  // boolean, and every name they go by, lowercased — for the
  // self-approval comparison.
  APPROVER_ELIGIBLE: 'urn:sts:xacml:authzen:approver-eligible',
  APPROVER_IDENTITY: 'urn:sts:xacml:authzen:approver-identity',
  // On the ENVIRONMENT: the door the approver acts through — `portal` or
  // `admin-api`.
  APPROVER_DOOR: 'urn:sts:xacml:authzen:approver-door'
};

// ---------------------------------------------------------------------------
// THE ATTRIBUTE VOCABULARY OF A RISK DECISION (#62 P3, 2026-09-22).
//
// rcbj's directive that day: EVERY AUTHORIZATION DECISION IS POLICY, so the
// rules can be changed in `ou=policies` without a rebuild. `risk/` supplies
// FACTS about the authentication an issuance rests on; the issuance policy
// below DECIDES on them, in the same evaluation that decides the roles. The
// facts are on the ENVIRONMENT category because they are about the
// circumstances of this request — where it came from, over what, after how
// many refused passwords — and neither the subject's standing attributes nor
// the resource's. URI-shaped for `ISSUANCE_ATTRIBUTE`'s reason: a bare name
// would send the PIP to the directory.
//
// **AN ABSENT LEVEL IS NOT A LEVEL.** No assessment — a first sign-in's
// UNSCORED is still sent, but a door that could not score, a stale dataset or
// the engine switched off sends nothing — makes every risk rule below
// inapplicable, so unknown never denies. That is the datasets' rule
// (`risk/CLAUDE.md`) carried into the decision.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE AUTHENTICATION A SESSION STANDS ON (#64, 2026-09-23), as environment
// attributes of the session's own issuance decision — facts, never a verdict,
// so a policy decides what they mean (rcbj's rule: authorization is policy).
// Sent at the session's start; an issuance later in the session's life sends
// none, because the session was decided on them already.
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers describing the authentication a session stands
 * on (#64), sent as environment attributes at the session's start.
 */
// ---------------------------------------------------------------------------
// THE PER-SCOPE VERDICT (#304, part C of #88; rcbj's decision 1 on #88's
// C/D/E). The issuance PEP asks one question per requested scope, action-id
// `issue-scope` and the scope as the resource-id, and the answer carries this
// obligation: KEEP it, DROP it (narrow, RFC 6749 section 3.3) or REFUSE the
// request, with the error code the PEP records. On a Permit as well as a
// Deny, so the PEP can tell a document that decided the scope from one that
// has no scope rules at all — an operator's override built from an older
// template — and ask the BUILT-IN policy instead (rcbj's decision on #304):
// gating never silently switches off.
// ---------------------------------------------------------------------------
const SCOPE_ATTRIBUTE = {
  ACTION: 'issue-scope',
  // #305: the same verdict, for one RFC 9396 authorization detail.
  DETAIL_ACTION: 'issue-authorization-detail',
  OBLIGATION: 'urn:sts:xacml:obligation:scope',
  VERDICT: 'urn:sts:xacml:scope-verdict',
  CODE: 'urn:sts:xacml:scope-code',
  // `consent` (#305): not issued until the person agrees — the consent
  // screen asks.
  VERDICTS: ['keep', 'drop', 'refuse', 'consent']
};

// ---------------------------------------------------------------------------
// THE PER-RIGHT VERDICT FOR GNAP (#432 phase 3). `gnap/gnap_rights.ts` asks
// one question per access right, action-id `issue-gnap-right` and the right's
// type (or reference string) as the resource-id, with the facts
// `xacml_request.js`'s `gnapRight()` spells; the answer carries this
// obligation, on a Permit as well as a Deny (the scope verdict's reason: a
// document with no GNAP rules says nothing, and the BUILT-IN policy is asked
// instead):
//
//   VERDICT       keep, narrow or refuse
//   CODE          the error code a refusal records
//   DROP_*        each one value a NARROW takes off the right — an action, a
//                 location, a datatype or a privilege; several assignments
//                 for several values
//   MAX_LIFETIME  seconds: the token carrying the right lives no longer
//
// Several Permit rules may apply and each carries its own obligation: the
// reader MERGES them — refuse over narrow over keep, the drops unioned, the
// shortest lifetime — so a lifetime rule and an operator's narrowing rule
// both take effect.
// ---------------------------------------------------------------------------
const GNAP_RIGHT_ATTRIBUTE = {
  ACTION: 'issue-gnap-right',
  OBLIGATION: 'urn:sts:xacml:obligation:gnap-right',
  VERDICT: 'urn:sts:xacml:gnap-right-verdict',
  CODE: 'urn:sts:xacml:gnap-right-code',
  DROP_ACTION: 'urn:sts:xacml:gnap-right-drop-action',
  DROP_LOCATION: 'urn:sts:xacml:gnap-right-drop-location',
  DROP_DATATYPE: 'urn:sts:xacml:gnap-right-drop-datatype',
  DROP_PRIVILEGE: 'urn:sts:xacml:gnap-right-drop-privilege',
  MAX_LIFETIME: 'urn:sts:xacml:gnap-right-max-lifetime',
  // #432 PHASE 6: whether the right may be issued without its resource
  // owner, and the authentication level an approval of it needs.
  //   INTERACTION   none (may be issued with nobody asked — the type is
  //                 `never`), skippable (a client trusted to skip the page,
  //                 `gnapSkipInteraction`, may; a remembered approval
  //                 counts) or always (the person sees the page, every time)
  //   REQUIRED_ACR  an acr value (RFC 9470's levels, `step_up.ts`) the
  //                 session approving the right must meet; several
  //                 assignments for several, every one required
  // No INTERACTION stated is `skippable`, the rule before #432. The reader
  // merges the most demanding: always over skippable over none.
  INTERACTION: 'urn:sts:xacml:gnap-right-interaction',
  REQUIRED_ACR: 'urn:sts:xacml:gnap-right-acr',
  INTERACTIONS: ['none', 'skippable', 'always'],
  VERDICTS: ['keep', 'narrow', 'refuse']
};

// ---------------------------------------------------------------------------
// THE USER-MANAGED ACCESS QUESTIONS (#1168). One RPT permission — one
// registered resource, one scope — is issued only when every layer answers
// Permit: the realm's `uma-authorization` policy (built in, CALLED like
// `role-issuance`, overridden by the `ou=policies` entry
// `uma.authorizationPolicy` names), the resource OWNER's own document (the
// `uma-owner-default` template's shape, written by the portal's share form,
// decided alone through `decidePolicy()` as an application's fine-grained
// policy is), and — where the resource server enforces it — that
// application's fine-grained policy (#564). `xacml_request.js`'s `uma()`
// spells the facts and FORCES the action-id by layer: `ACTION` for the
// realm's layer, the scope itself for the owner's, `FGA_ACTION` for the
// resource server's.
//
// `APPROVAL_OBLIGATION` is what a share saved with *Ask me each time*
// carries on its Permit: the PEP answers `request_submitted`, queues the
// request for the owner, and an approval APPENDS a time-bound Rule to the
// owner's document (phase 5) — so the record of what was approved IS the
// policy. The PEP discharges this one obligation and no other; a Permit
// carrying an obligation it does not know refuses, as every embedded PEP's
// does (`xacml.ts`'s `enforce()`).
// ---------------------------------------------------------------------------
/**
 * The action-ids and the one obligation of the User-Managed Access
 * questions (#1168).
 */
const UMA_ATTRIBUTE = {
  ACTION: 'issue-uma-permission',
  FGA_ACTION: 'grant-uma-permission',
  APPROVAL_OBLIGATION: 'urn:sts:xacml:obligation:uma-approval',
  // The assignment an approval obligation may carry: how long, in seconds,
  // an approval the owner gives is to hold. Absent, the PEP's own default.
  APPROVAL_SECONDS: 'urn:sts:xacml:uma-approval-seconds',
  // The template ids, and the built-in realm policy's name where no
  // `uma.authorizationPolicy` entry overrides it.
  REALM_TEMPLATE: 'uma-authorization',
  OWNER_TEMPLATE: 'uma-owner-default',
  // The owner document's own rule, and the id every share rule carries
  // after this prefix (phase 3's form writes them; `uma_owner_policy.ts`
  // reads them back).
  OWNER_SELF_RULE: 'owner-self',
  SHARE_RULE_PREFIX: 'share:'
};

// ---------------------------------------------------------------------------
// THE TRANSFER QUESTIONS (#98 D4, the design's section 6: "geofencing is
// policy, not code"). When the service is deployed as CELLS — each in one
// legal jurisdiction, each person homed in one — three questions go to the
// issuance policy, asked by `common/cell_transfer.ts` through
// `issuance_gate.checkTransfer()`:
//
//   * `hold-session` — may a session of a subject homed in one
//     jurisdiction, with the credential-free projection of their entry it
//     stands on, be HELD by a cell in another (#98 D9)? A Deny is not a
//     refusal: the session stays at home and the visiting cell relays.
//   * `serve-request` — may a request about that subject be served from
//     this cell AT ALL, even by relaying it home? A Deny is a refusal, the
//     hard geofence a realm asks for when its law forbids even carrying
//     the traffic.
//   * `release-attributes` — may personal data of people homed in one
//     jurisdiction be RELEASED to a reader at a cell in another (#98 D11):
//     an administrator listing another cell's residents, a management-API
//     call relayed with ?cell=? Asked by the cell that HOLDS the people,
//     before it answers; a Deny withholds them.
//
// The facts are `xacml_request.js`'s (home and serving jurisdiction, client
// country, whether the realm LISTS the transfer, the data category, the
// realm, the purpose of a release) and `cells.hardGeofence` as a setting
// fact. The answer carries `OBLIGATION` with one of `VERDICTS` on a Permit
// as well as a Deny, for the
// scope question's reason: a document that answers WITHOUT it — an
// operator's override built from a template older than these rules — has
// not decided the transfer, and the BUILT-IN rule is asked instead, so the
// strict default never silently switches off (the same decision rcbj made
// on #304).
// ---------------------------------------------------------------------------
/**
 * The action-ids, attribute identifiers and obligation of the two transfer
 * questions a cell asks the issuance policy (#98 D4).
 */
const TRANSFER_ATTRIBUTE = {
  HOLD_ACTION: 'hold-session',
  SERVE_ACTION: 'serve-request',
  RELEASE_ACTION: 'release-attributes',
  HOME_JURISDICTION: xacmlRequest.VOCABULARY.HOME_JURISDICTION,
  SERVING_JURISDICTION: xacmlRequest.VOCABULARY.SERVING_JURISDICTION,
  CLIENT_COUNTRY: xacmlRequest.VOCABULARY.CLIENT_COUNTRY,
  TRANSFER_LISTED: xacmlRequest.VOCABULARY.TRANSFER_LISTED,
  DATA_CATEGORY: xacmlRequest.VOCABULARY.DATA_CATEGORY,
  REALM: xacmlRequest.VOCABULARY.REALM,
  PURPOSE: xacmlRequest.VOCABULARY.PURPOSE,
  // The realm's `cells.hardGeofence`, as a setting fact.
  HARD_GEOFENCE: xacmlRequest.VOCABULARY.SETTING_PREFIX + 'cells.hardGeofence',
  OBLIGATION: 'urn:sts:xacml:obligation:transfer',
  VERDICT: 'urn:sts:xacml:transfer-verdict',
  // `hold` / `relay` answer `hold-session`; `serve` / `refuse` answer
  // `serve-request`; `release` / `withhold` answer `release-attributes`. A
  // verdict outside these is read as the strict one.
  VERDICTS: ['hold', 'relay', 'serve', 'refuse', 'release', 'withhold']
};

// ---------------------------------------------------------------------------
// THE PASSKEY QUESTIONS (#536). The passkey policy (#527-#535, Directory ->
// Policies) is where a realm CONFIGURES how its passkeys behave; whether a
// given passkey may be registered or may sign somebody in is DECIDED here,
// by rcbj's rule that every authorization decision is a rule of the issuance
// policy. `common/passkey_policy.ts` gathers the facts — the key's BE flag,
// the minimum PIN length it reported, the device serial its attestation
// named and whether the person holds it, what its recorded attestation and
// the FIDO Metadata Service say — and the selected profile's rows, and asks:
//
//   * REGISTER_ACTION when `credentials.addKey()` is about to write a key;
//   * USE_ACTION when a passkey has answered a sign-in (at the session's
//     start, and at the two assertion doors for the attestation rules);
//   * RECOVER_ACTION (#724) when a way back into an account that does not
//     ask for a passkey — a password reset link, an activation link, a
//     recovery code, an emailed code or link — is about to be used, or a
//     session is starting for somebody who used one: whether the person's
//     passkey policy (`recoveryAssurance`) lets that recovery restore
//     access, and whether the session may reach an application before a
//     passkey has signed them in.
//
// The answer's passkey obligation carries VERDICT (`allow` / `refuse`), CODE
// (the error code the door records — STS-AUTHN-0312 to 0317, 0320, 0321, the
// codes those refusals had as code, and 0355 and 0356 for #718's
// post-quantum requirement, which was a rule from its first day) and REASON
// (which rule, so the door
// says the sentence it always said). A question carries only the facts one
// door has, named in `urn:sts:xacml:passkey:facts`, and each rule fires only
// on a question carrying its group. A document that answers without the
// obligation — an override built before these rules — has not decided, and
// the BUILT-IN rules are asked instead, so a rebuilt policy never silently
// stops refusing.
// ---------------------------------------------------------------------------
/**
 * The action-ids, attribute identifiers and obligation of the two passkey
 * questions (#536).
 */
const PASSKEY_ATTRIBUTE = {
  REGISTER_ACTION: 'register-passkey',
  USE_ACTION: 'use-passkey',
  RECOVER_ACTION: 'recover-account',
  RECOVERY_DOOR: xacmlRequest.VOCABULARY.PASSKEY_RECOVERY_DOOR,
  RECOVERY_AT: xacmlRequest.VOCABULARY.PASSKEY_RECOVERY_AT,
  RECOVERY_CREDENTIAL: xacmlRequest.VOCABULARY.PASSKEY_RECOVERY_CREDENTIAL,
  RECOVERY_SELF_SERVICE: xacmlRequest.VOCABULARY.PASSKEY_RECOVERY_SELF_SERVICE,
  RECOVERY_COVERED: xacmlRequest.VOCABULARY.PASSKEY_RECOVERY_COVERED,
  RECOVERY_PENDING: xacmlRequest.VOCABULARY.PASSKEY_RECOVERY_PENDING,
  FACTS: xacmlRequest.VOCABULARY.PASSKEY_FACTS,
  BACKUP_ELIGIBLE: xacmlRequest.VOCABULARY.PASSKEY_BACKUP_ELIGIBLE,
  MIN_PIN_LENGTH: xacmlRequest.VOCABULARY.PASSKEY_MIN_PIN_LENGTH,
  // The credProtect level the key reported (#1955 P7), 1 for none.
  CRED_PROTECT: xacmlRequest.VOCABULARY.PASSKEY_CRED_PROTECT,
  SERIAL: xacmlRequest.VOCABULARY.PASSKEY_SERIAL,
  SERIAL_HELD: xacmlRequest.VOCABULARY.PASSKEY_SERIAL_HELD,
  ATTESTATION_TRUSTED: xacmlRequest.VOCABULARY.PASSKEY_ATTESTATION_TRUSTED,
  AAGUID: xacmlRequest.VOCABULARY.PASSKEY_AAGUID,
  MODEL_LISTED: xacmlRequest.VOCABULARY.PASSKEY_MODEL_LISTED,
  MODEL_COMPROMISED: xacmlRequest.VOCABULARY.PASSKEY_MODEL_COMPROMISED,
  CERTIFICATION_RANK: xacmlRequest.VOCABULARY.PASSKEY_CERTIFICATION_RANK,
  FIPS: xacmlRequest.VOCABULARY.PASSKEY_FIPS,
  METADATA_UNCHECKED: xacmlRequest.VOCABULARY.PASSKEY_METADATA_UNCHECKED,
  REQUIRED_RANK: xacmlRequest.VOCABULARY.PASSKEY_REQUIRED_RANK,
  POLICY_PREFIX: xacmlRequest.VOCABULARY.PASSKEY_POLICY_PREFIX,
  // The key's signature algorithm, whether it is post-quantum, and its lane
  // (#718). The built-in rule reads POST_QUANTUM alone.
  ALGORITHM: xacmlRequest.VOCABULARY.PASSKEY_ALGORITHM,
  POST_QUANTUM: xacmlRequest.VOCABULARY.PASSKEY_POST_QUANTUM,
  LANE: xacmlRequest.VOCABULARY.PASSKEY_LANE,
  // What the key's attestation was signed with (#941). The built-in rule
  // reads ATTESTATION_ALGORITHM_ALLOWED alone.
  ATTESTATION_STATEMENT_ALGORITHM:
    xacmlRequest.VOCABULARY.PASSKEY_ATTESTATION_STATEMENT_ALGORITHM,
  ATTESTATION_CERTIFICATE_ALGORITHM:
    xacmlRequest.VOCABULARY.PASSKEY_ATTESTATION_CERTIFICATE_ALGORITHM,
  ATTESTATION_POST_QUANTUM:
    xacmlRequest.VOCABULARY.PASSKEY_ATTESTATION_POST_QUANTUM,
  ATTESTATION_ALGORITHM_ALLOWED:
    xacmlRequest.VOCABULARY.PASSKEY_ATTESTATION_ALGORITHM_ALLOWED,
  // Whether the selected profile offers the key's algorithm at
  // registration (#940).
  PROFILE_ALGORITHM_OFFERED:
    xacmlRequest.VOCABULARY.PASSKEY_PROFILE_ALGORITHM_OFFERED,
  // Who enrolled the key (#945): an administrator, on the person's behalf.
  // No built-in rule reads them; a realm's own rule may.
  ENROLLED_BY_ADMIN: xacmlRequest.VOCABULARY.PASSKEY_ENROLLED_BY_ADMIN,
  ENROLLED_BY: xacmlRequest.VOCABULARY.PASSKEY_ENROLLED_BY,
  ATTESTATION_POLICY: xacmlRequest.VOCABULARY.SETTING_PREFIX +
                      'webauthn.attestationPolicy',
  ALLOWED_AAGUIDS: xacmlRequest.VOCABULARY.SETTING_PREFIX +
                   'webauthn.attestationAllowedAaguids',
  REQUIRE_FIPS: xacmlRequest.VOCABULARY.SETTING_PREFIX +
                'webauthn.attestationRequireFips',
  OBLIGATION: 'urn:sts:xacml:obligation:passkey',
  VERDICT: 'urn:sts:xacml:passkey-verdict',
  CODE: 'urn:sts:xacml:passkey-code',
  REASON: 'urn:sts:xacml:passkey-reason',
  VERDICTS: ['allow', 'refuse'],
  // The fact groups a question may carry.
  GROUPS: ['backup-eligible', 'pin-length', 'serial', 'attestation',
           'algorithm', 'attestation-algorithm', 'profile-algorithm',
           'enrolment', 'recovery', 'upgrade', 'cred-protect'],
  // The reasons the built-in rules give, and the code each records, per
  // action. A door words its refusal by the reason.
  REASONS: {
    'backup-eligible': { register: 'STS-AUTHN-0312', use: 'STS-AUTHN-0313' },
    'pin-length': { register: 'STS-AUTHN-0314', use: 'STS-AUTHN-0315' },
    'serial-missing': { register: 'STS-AUTHN-0321', use: '' },
    'serial-not-held': { register: 'STS-AUTHN-0320', use: '' },
    'attestation-unchecked': { register: '', use: 'STS-AUTHN-0317' },
    'attestation-compromised': { register: '', use: 'STS-AUTHN-0316' },
    'attestation-untrusted': { register: '', use: 'STS-AUTHN-0316' },
    'attestation-aaguid': { register: '', use: 'STS-AUTHN-0316' },
    'attestation-unlisted': { register: '', use: 'STS-AUTHN-0316' },
    'attestation-level': { register: '', use: 'STS-AUTHN-0316' },
    'attestation-fips': { register: '', use: 'STS-AUTHN-0316' },
    'post-quantum': { register: 'STS-AUTHN-0355', use: 'STS-AUTHN-0356' },
    // #941: the algorithms the attestation was signed with.
    'attestation-algorithm': { register: 'STS-AUTHN-0411',
                               use: 'STS-AUTHN-0412' },
    // #940: an algorithm the selected profile does not offer.
    'profile-algorithm': { register: 'STS-AUTHN-0432', use: '' },
    // #1955 P7: a credProtect level below the enforced one.
    'cred-protect': { register: 'STS-AUTHN-0559', use: '' },
    // #724: a RECOVER_ACTION question records the `use` column.
    'recovery-self-service': { register: '', use: 'STS-AUTHN-0380' },
    'recovery-enrol-first': { register: '', use: 'STS-AUTHN-0381' }
  } as Record<string, { register: string; use: string }>,
  // The certification levels in rank order, `none` first.
  LEVELS: ['none', 'L1', 'L1plus', 'L2', 'L2plus', 'L3', 'L3plus']
};

// ---------------------------------------------------------------------------
// WHO MAY ACT FOR WHOM, AND AS WHAT (#186). Two questions, asked by
// `common/delegation_policy.ts` through `issuance_gate.checkExchange()` for
// an RFC 8693 token exchange, a WS-Trust OnBehalfOf / ActAs and a Kerberos
// S4U request — one policy for the three protocols:
//
//   * CHOOSE_ACTION picks the SEMANTICS (delegation or impersonation): the
//     request's own choice, else the actor's default, else the subject's,
//     else `delegation.defaultSemantics`. Four mutually exclusive Permit
//     rules, so the precedence is a document an operator can change.
//   * EXCHANGE_ACTION decides whether the act is allowed, from the facts
//     `xacml_request.js`'s `exchange()` sends, and says what to issue.
//
// The answer carries OBLIGATION on a Permit as well as a Deny: VERDICT
// (`allow` / `refuse`), REFUSAL (which rule, so each door speaks its own
// protocol's error), ENFORCED (a Deny refuses in product and is recorded in
// development — the policy computes it from the mode, except a may_act
// mismatch, which the subject's own token says in every mode), SEMANTICS
// (`self`, `delegation`, `impersonation`) and AUDIENCE (R, or S for a self
// exchange that named none). A document that answers without it — an
// override built before these rules — has not decided, and the built-in
// policy is asked instead (the transfer question's arrangement).
// ---------------------------------------------------------------------------
/**
 * The action-ids, attribute identifiers and obligations of the two exchange
 * questions (#186).
 */
const EXCHANGE_ATTRIBUTE = {
  CHOOSE_ACTION: 'choose-exchange-semantics',
  EXCHANGE_ACTION: 'exchange-token',
  // THE THIRD QUESTION: what RFC 8693 section 4.4's `may_act` on a token
  // about the subject names. The built-in answer is the subject's own
  // choice; a realm's policy may name another party, or none with a Deny.
  MAY_ACT_ACTION: 'assign-may-act',
  SUBJECT_DELEGATE: xacmlRequest.VOCABULARY.EXCHANGE_SUBJECT_DELEGATE,
  SUBJECT_NOT_DELEGATED: xacmlRequest.VOCABULARY.EXCHANGE_SUBJECT_NOT_DELEGATED,
  SUBJECT_GROUP: xacmlRequest.VOCABULARY.EXCHANGE_SUBJECT_GROUP,
  ALLOWED_SEMANTICS: xacmlRequest.VOCABULARY.EXCHANGE_ALLOWED_SEMANTICS,
  DEFAULT_SEMANTICS: xacmlRequest.VOCABULARY.EXCHANGE_DEFAULT_SEMANTICS,
  ACTOR_KIND: xacmlRequest.VOCABULARY.EXCHANGE_ACTOR_KIND,
  ACTOR_REGISTERED: xacmlRequest.VOCABULARY.EXCHANGE_ACTOR_REGISTERED,
  ACTOR_DELEGATES_TO: xacmlRequest.VOCABULARY.EXCHANGE_ACTOR_DELEGATES_TO,
  ACTOR_SUBJECT_GROUP: xacmlRequest.VOCABULARY.EXCHANGE_ACTOR_SUBJECT_GROUP,
  SOURCE: xacmlRequest.VOCABULARY.EXCHANGE_SOURCE,
  SOURCE_REQUIRED_ROLE: xacmlRequest.VOCABULARY.EXCHANGE_SOURCE_REQUIRED_ROLE,
  SOURCE_DELEGATES_TO: xacmlRequest.VOCABULARY.EXCHANGE_SOURCE_DELEGATES_TO,
  TARGET_COUNT: xacmlRequest.VOCABULARY.EXCHANGE_TARGET_COUNT,
  TARGET_REGISTERED: xacmlRequest.VOCABULARY.EXCHANGE_TARGET_REGISTERED,
  TARGET_REQUIRED_ROLE: xacmlRequest.VOCABULARY.EXCHANGE_TARGET_REQUIRED_ROLE,
  TARGET_ACCEPTS: xacmlRequest.VOCABULARY.EXCHANGE_TARGET_ACCEPTS,
  REQUESTED_SEMANTICS: xacmlRequest.VOCABULARY.EXCHANGE_REQUESTED_SEMANTICS,
  SEMANTICS: xacmlRequest.VOCABULARY.EXCHANGE_SEMANTICS,
  MAY_ACT_PRESENT: xacmlRequest.VOCABULARY.EXCHANGE_MAY_ACT_PRESENT,
  MAY_ACT_NAMES_ACTOR: xacmlRequest.VOCABULARY.EXCHANGE_MAY_ACT_NAMES_ACTOR,
  PROTECTED_GROUP: xacmlRequest.VOCABULARY.EXCHANGE_PROTECTED_GROUP,
  // ACROSS A KERBEROS TRUST (#430 Phase 3): the facts the cross-realm rules
  // read, each sent only for a question that crossed a trust.
  SUBJECT_REALM: xacmlRequest.VOCABULARY.EXCHANGE_SUBJECT_REALM,
  ACTOR_REALM: xacmlRequest.VOCABULARY.EXCHANGE_ACTOR_REALM,
  TARGET_REALM: xacmlRequest.VOCABULARY.EXCHANGE_TARGET_REALM,
  LOCAL_REALM: xacmlRequest.VOCABULARY.EXCHANGE_LOCAL_REALM,
  MECHANISM: xacmlRequest.VOCABULARY.EXCHANGE_MECHANISM,
  TRUST_PARTNER: xacmlRequest.VOCABULARY.EXCHANGE_TRUST_PARTNER,
  TRUST_DIRECTION: xacmlRequest.VOCABULARY.EXCHANGE_TRUST_DIRECTION,
  TRUST_ATTRIBUTE: xacmlRequest.VOCABULARY.EXCHANGE_TRUST_ATTRIBUTE,
  TRUST_ENABLED: xacmlRequest.VOCABULARY.EXCHANGE_TRUST_ENABLED,
  ACTOR_SELF_REALM: xacmlRequest.VOCABULARY.EXCHANGE_ACTOR_SELF_REALM,
  TARGET_FOREIGN_TGT_DELEGATION:
    xacmlRequest.VOCABULARY.EXCHANGE_TARGET_FOREIGN_TGT_DELEGATION,
  CLASSIC_ACROSS_SETTING: xacmlRequest.VOCABULARY.SETTING_PREFIX +
                          'krb5.crossRealmClassicDelegation',
  // The refusal kinds the cross-realm rules give, which the KDC turns into
  // its own codes (`kerberos/krb5_kdc.js`).
  TRUST_REFUSALS: ['trust-disabled', 'trust-direction', 'self-realm',
                   'classic-across-realms', 'tgt-delegation'],
  // The realm's settings, as setting facts.
  DEFAULT_SETTING: xacmlRequest.VOCABULARY.SETTING_PREFIX +
                   'delegation.defaultSemantics',
  ACTOR_ROLE_SETTING: xacmlRequest.VOCABULARY.SETTING_PREFIX +
                      'delegation.actorRole',
  CHOOSE_OBLIGATION: 'urn:sts:xacml:obligation:exchange-semantics',
  MAY_ACT_OBLIGATION: 'urn:sts:xacml:obligation:may-act',
  MAY_ACT_PARTY: 'urn:sts:xacml:exchange-may-act-party',
  OBLIGATION: 'urn:sts:xacml:obligation:exchange',
  VERDICT: 'urn:sts:xacml:exchange-verdict',
  REFUSAL: 'urn:sts:xacml:exchange-refusal',
  ENFORCED: 'urn:sts:xacml:exchange-enforced',
  CHOSEN: 'urn:sts:xacml:exchange-chosen-semantics',
  ISSUED_SEMANTICS: 'urn:sts:xacml:exchange-issued-semantics',
  AUDIENCE: 'urn:sts:xacml:exchange-audience',
  VERDICTS: ['allow', 'refuse'],
  SEMANTICS_VALUES: ['delegation', 'impersonation']
};

const AUTHN_ATTRIBUTE = {
  // A BAG: RFC 8176 `amr` values of every factor the session was started
  // with — `pwd`, `otp`, `hwk`, `pop`...
  AMR: 'urn:sts:xacml:amr',
  // `0`, `1` or `mfa`.
  ACR: 'urn:sts:xacml:acr',
  // A BAG: which credential answered — `password`, `webauthn`, `totp`,
  // `backup-code`, `email-code`, `email-link`, `wallet`, `certificate`,
  // `kerberos`, `federation`. `amr` says `otp` for three different things;
  // this says which.
  CREDENTIAL_KIND: 'urn:sts:xacml:credential-kind',
  // The obligation a Deny about the AUTHENTICATION carries, so the PEP can
  // tell it from a Deny about roles — which is set aside when the role
  // question is waived — and refuse on it anyway.
  OBLIGATION: 'urn:sts:xacml:obligation:authentication',
  // A BAG (#457): the sign-in mechanisms the person's authentication
  // satisfies — `federation.MECHANISM_IDS`: password, password-mfa,
  // webauthn, federation, spnego, wallet — worked out from the session's
  // events by `common/authn_mechanisms.ts`. Sent on a browser issuance to an
  // application that allows only some.
  MECHANISM: 'urn:sts:xacml:authn-mechanism',
  // A BAG (#457): the mechanisms the application allows — its own
  // `appAuthnMechanism` until #1148, the first-factor list of the named
  // authentication policy it names (`appAuthnPolicy`) since. Absent where
  // it allows every one.
  ALLOWED_MECHANISM: 'urn:sts:xacml:allowed-authn-mechanism',
  // The obligation the `authn-mechanism` rule's Deny carries (#457): the PEP
  // reads it as "sign in again with one of the allowed mechanisms", never as
  // a refusal about roles.
  MECHANISM_OBLIGATION: 'urn:sts:xacml:obligation:authn-mechanism',
  // A BAG (#475): the second factors the person's authentication gave —
  // `common/mfa_mechanisms.ts`'s ids: password, securityKey, totp,
  // recoveryCode, emailCode, emailLink, wallet. Sent on a browser issuance
  // to an application that allows only some, and only when the
  // authentication gave one.
  MFA_MECHANISM: 'urn:sts:xacml:mfa-mechanism',
  // A BAG (#475): the second factors the application allows — its own
  // `appMfaMechanism` until #1148, the second-factor list of the named
  // authentication policy it names (`appAuthnPolicy`) since. Absent where
  // it leaves the realm's.
  ALLOWED_MFA_MECHANISM: 'urn:sts:xacml:allowed-mfa-mechanism',
  // The obligation the `mfa-mechanism` rule's Deny carries (#475): the PEP
  // reads it as "sign in again with one of the allowed second factors".
  MFA_MECHANISM_OBLIGATION: 'urn:sts:xacml:obligation:mfa-mechanism',
  // A FEDERATED AUTHENTICATION (#565), sent only when a federation partner
  // vouched for it: `consumer` for a consumer or social provider (a
  // relationship naming `fedProvider`) and `enterprise` otherwise …
  CATEGORY: 'urn:sts:xacml:authn-category',
  // … the provider — `google`, `discord`, `github`… — empty for an
  // enterprise partner …
  PROVIDER: 'urn:sts:xacml:authn-provider',
  // … and whether the address the partner sent counts as verified, `true` or
  // `false`: a consumer provider's is unverified unless the provider said so.
  EMAIL_VERIFIED: 'urn:sts:xacml:email-verified',
  // A BAG (#723): OpenID Connect EAP ACR Values 1.0's `phr` and `phrh` as
  // the authentication earned them (`common/phishing_resistance.ts`), or
  // `none` — never empty when sent, so a rule on `none` speaks only to an
  // issuance the gate described: the four browser kinds.
  PHISHING_RESISTANCE: 'urn:sts:xacml:phishing-resistance',
  // An assignment on the authentication obligation (#723) naming WHAT the
  // authentication lacked — `phishing-resistant`, `hardware-protected` or
  // `device-bound-session` (#740) — so the refusal the PEP writes says
  // that, and not the role sentence.
  REFUSAL: 'urn:sts:xacml:authentication-refusal',
  // THE DEVICE-BOUND SESSION (#740). The fact token (`bound`, `skipped`,
  // `pending`, `timedout`, `none`) and whether the application's passkey
  // profile requires a bound session (`true` only when it does). The PEP
  // sends both only while `authn.deviceBoundSessions` is on. A missing
  // attribute is an empty bag, and string-is-in on one is False, so a
  // rule about them does not fire when the feature is off.
  DEVICE_BOUND_SESSION: 'urn:sts:xacml:device-bound-session',
  DEVICE_BOUND_REQUIRED: 'urn:sts:xacml:device-bound-required'
};

// ---------------------------------------------------------------------------
// THE REGISTERED DEVICE AN ISSUANCE CAME FROM (#164 decision 3, phase 6,
// 2026-09-26), as environment attributes — facts from the device register
// (`common/device_recognition.ts`'s recognition, brought up to date), put in
// every issuance request the gate asks by `xacml_role_pep.ts`, and the
// REQUIREMENT the realm's settings switch on. The facts are about the
// circumstances of this request, not the subject's standing attributes, so
// they sit with risk's. With no device recognised only RECOGNIZED is sent
// (false), so a rule can ask for a device and a rule about one is
// inapplicable.
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers describing the registered device an issuance
 * came from (#164), sent as environment attributes.
 */
const DEVICE_ATTRIBUTE = {
  // A BOOLEAN: a registered device was recognised by one of its keys.
  RECOGNIZED: 'urn:sts:xacml:device-recognized',
  // The register's id for it (a UUID).
  ID: 'urn:sts:xacml:device-id',
  // HOW it was recognised: `x509`, `webauthn`, `jwk` or `native-sso` — the
  // kind of key that proved it.
  VIA: 'urn:sts:xacml:device-via',
  // A BOOLEAN: the device is the SUBJECT's own — a person's device for that
  // person, an application's for that application.
  OWNER_MATCHES: 'urn:sts:xacml:device-owner-matches',
  // `person` or `application`: who owns it, whoever the subject is.
  OWNER_KIND: 'urn:sts:xacml:device-owner-kind',
  // `compliant`, `not-compliant` or `unknown` (CAEP's words; absent in the
  // register is `unknown`).
  COMPLIANCE: 'urn:sts:xacml:device-compliance',
  // `attested` or `self-asserted` (#164 decision 7).
  ATTESTATION: 'urn:sts:xacml:device-attestation',
  // `active` or `compromised`.
  STATUS: 'urn:sts:xacml:device-status',
  // LOW, MEDIUM or HIGH — the device's own level (#164 phase 5), absent
  // while it is unassessed.
  RISK_LEVEL: 'urn:sts:xacml:device-risk-level',
  // A BAG: what this realm's settings require — `not-compromised`
  // (`devices.refuseCompromised`), `compliant`
  // (`devices.requireCompliantDevice`) and `attested` beside it
  // (`devices.compliantDeviceAttested`). The settings switch the rules; the
  // rules say what they mean.
  REQUIREMENT: 'urn:sts:xacml:device-requirement',
  // A BOOLEAN (#2179): a PERSON is being issued a credential for the
  // administrative surface — a token to the console, or one carrying an
  // admin:* scope, at the token endpoint. A fact the gate gathers
  // (`common/admin_device_requirement.ts`'s `isAdminSurface()`); the
  // `device-required-admin` rule reads it while the requirement bag holds
  // `compliant-admin`. Never true for a program.
  ADMIN_SURFACE: 'urn:sts:xacml:device-admin-surface',
  // The obligation every device rule carries, so the PEP can tell a Deny
  // about the DEVICE from one about roles — it refuses even where the role
  // question was waived, in both modes — and its one assignment, which
  // rule refused (`compromised` or `not-compliant`).
  OBLIGATION: 'urn:sts:xacml:obligation:device',
  REFUSAL: 'urn:sts:xacml:device-refusal'
};

// ---------------------------------------------------------------------------
// THE HARDWARE TOKEN THE SIGN-IN'S CREDENTIAL IS ON (#1955 P1, design X4),
// sent as environment attributes by `xacml_role_pep.ts` on every browser
// issuance the gate describes — `common/issuance_gate.js`'s
// `hardwareTokenFactsOf()`, from the authentication event's snapshot
// (`authn.ts`'s `hardwareTokenOf()`) brought up to date against the
// register (`common/hardware_tokens.ts`). With no token only ATTESTED is
// sent (false), so a rule can require one and a rule about one is
// inapplicable otherwise. No built-in rule reads them: "administrators sign
// in with an attested key" is an operator's rule, written against these
// (or the authentication policy's `attested-hardware` mechanism, which the
// built-in `authn-mechanism` rule enforces).
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers describing the hardware token an issuance's
 * authentication used (#1955), sent as environment attributes.
 */
const HARDWARE_TOKEN_ATTRIBUTE = {
  // A BOOLEAN: the credential that answered is on a hardware token the
  // register recorded from attestation, and the token is still in use (a
  // token reported lost since is false).
  ATTESTED: 'urn:sts:xacml:hardware-token-attested',
  // The register's key for it, `<vendor>/<serial>`.
  KEY: 'urn:sts:xacml:hardware-token-key',
  // Its vendor slug (`yubico`) and its model (`YubiKey 5 NFC`), as the
  // attestation named them.
  VENDOR: 'urn:sts:xacml:hardware-token-vendor',
  MODEL: 'urn:sts:xacml:hardware-token-model',
  // Where its serial came from: `fido-enterprise-attestation`,
  // `piv-attestation` or `vendor-import`.
  EVIDENCE: 'urn:sts:xacml:hardware-token-evidence',
  // A BOOLEAN: the evidence says the credential's key is on a smart card.
  SMART_CARD: 'urn:sts:xacml:hardware-token-smart-card',
  // A BOOLEAN: the register records the SUBJECT as the token's holder.
  HOLDER_MATCHES: 'urn:sts:xacml:hardware-token-holder-matches',
  // `active` or `lost`.
  STATUS: 'urn:sts:xacml:hardware-token-status',
  // WHAT A PIV ATTESTATION SAID OF THE KEY (#1955 P2, design X4), sent only
  // for an attested token whose evidence said it: the slot key's PIN policy
  // (`never`, `once`, `always`, `match-once`, `match-always`) and touch
  // policy (`never`, `cached`, `always`), and the token's firmware
  // (`5.4.3`), form factor (`usb-a`, `usb-c`, `lightning`, ...) and, a
  // BOOLEAN sent only when true, its FIPS certification. "An administrator
  // signs in only with touch always" is a rule over TOUCH_POLICY. The realm's
  // `piv.pinPolicy` and `piv.touchPolicy` stay the ENROLMENT gate.
  PIN_POLICY: 'urn:sts:xacml:hardware-token-pin-policy',
  TOUCH_POLICY: 'urn:sts:xacml:hardware-token-touch-policy',
  FIRMWARE: 'urn:sts:xacml:hardware-token-firmware',
  FORM_FACTOR: 'urn:sts:xacml:hardware-token-form-factor',
  FIPS: 'urn:sts:xacml:hardware-token-fips'
};

// ---------------------------------------------------------------------------
// THE PROTOCOL FAMILIES (2026-10-01): an application is declared for some
// protocol families (`appAllowedProtocol`), and an issuance belongs to some.
// `xacml_role_pep.ts` sends both — the declaration as a RESOURCE attribute,
// because it is a fact about the application, and the families this issuance
// would satisfy as an ENVIRONMENT one, because it is a fact about the request
// — and the issuance policy refuses, in product mode, an issuance through a
// family the application was not declared for. An application declared for
// nothing is not refused: most entries the service seeds or learns declare
// nothing, and the declaration is what an administrator opts in with.
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers the protocol-declaration rule reads.
 */
const PROTOCOL_ATTRIBUTE = {
  // A BAG on the resource: the family ids the application is declared for.
  DECLARED: 'urn:sts:xacml:application-declared-protocol',
  // A BAG in the environment: the family ids this issuance would satisfy —
  // an access token is one of OAuth 2.0's, OpenID Connect's, OpenID4VCI's
  // and mutual TLS's; an ID Token is OpenID Connect's alone.
  FAMILY: 'urn:sts:xacml:protocol-family',
  // The obligation on the rule's Deny, so the PEP can tell it from a Deny
  // about roles and refuse it even where the role question was waived.
  OBLIGATION: 'urn:sts:xacml:obligation:protocol'
};

/**
 * The attribute identifiers describing a sign-in's risk assessment (#62).
 *
 * An absent level makes every risk rule inapplicable, so unknown never
 * denies.
 */
const RISK_ATTRIBUTE = {
  // LOW, MEDIUM, HIGH or UNSCORED — CAEP's own words, plus the one for a
  // first sign-in with nothing to compare it to.
  LEVEL: 'urn:sts:xacml:risk-level',
  // The score the level was read from: the model's times every evaluator's
  // factor. A double, for a policy that wants a threshold of its own.
  SCORE: 'urn:sts:xacml:risk-score',
  // `true` when the rise is `new-tls-stack` alone and the score without
  // that factor is below MEDIUM (#1389). Sent only when it is true. Absent,
  // `string-is-in` is false, so a stored policy that does not read it keeps
  // the old step-up.
  TLS_ONLY: 'urn:sts:xacml:risk-tls-only',
  // A BAG: every evaluator that fired (`risk_engine.ts`'s SIGNALS keys —
  // tor-exit, reputation, operator-deny, operator-allow, automated-client,
  // new-tls-stack, account-failures, network-failures).
  SIGNAL: 'urn:sts:xacml:risk-signal',
  // A BAG: the step-ups the authentication ALREADY meets — `second-factor`
  // when it carried two (acr `mfa`), `security-key` when one of them was a
  // WebAuthn key (amr `hwk`). Computed from the session's events at each
  // decision, so a re-authentication with a key moves it at once.
  SATISFIED: 'urn:sts:xacml:risk-satisfied',
  // The obligation every risk rule carries, and its two assignments. It is
  // how the PEP tells a Deny about RISK from a Deny about ROLES — they are
  // enforced differently (a step-up, and observe-only in development) — and
  // what it reads to know which factor to ask for.
  OBLIGATION: 'urn:sts:xacml:obligation:risk',
  ACTION: 'urn:sts:xacml:risk-action',
  FACTOR: 'urn:sts:xacml:risk-step-up-factor',
  // A BAG (#226): the step-ups the person COULD answer — `second-factor`
  // when they hold an authenticator app or a security key, `security-key`
  // when they hold a key. What lets a policy tell "ask for a factor" from
  // "there is nothing to ask for", which is the difference between a
  // step-up and a lockout.
  HELD: 'urn:sts:xacml:risk-held',
  // The obligation on a PERMIT (#226) that the policy let an elevated
  // authentication through for an application risk may never lock out, with
  // nothing to step up to. The PEP raises the alarm on it: an audit row
  // (STS-RISK-0038) and a warning in the log.
  ALARM_OBLIGATION: 'urn:sts:xacml:obligation:risk-alarm',
  // A BAG (ASVS 5.0.0 8.4.2): what this realm's risk settings switch on in
  // the policy — `refuse-protected-high`
  // (`risk.refuseProtectedHighWithoutStepUp`), which turns the alarm above
  // into a refusal at HIGH. The settings switch the rules; the rules say
  // what they mean, as the device requirement bag does. Sent with the risk
  // facts; absent, no rule reading it applies.
  POLICY: 'urn:sts:xacml:risk-policy',
  // The risk obligation's action on that refusal: a refusal like `refuse`,
  // which an older PEP reads as one, recorded under its own code
  // (STS-RISK-0058) by this one.
  REFUSE_UNANSWERABLE: 'refuse-unanswerable',
  // The level the person's standing moved FROM (#62 P4) — the
  // `risk-response` policy's question is about a CHANGE, and a level with
  // nothing to compare it to is the person's first. Absent then.
  PREVIOUS_LEVEL: 'urn:sts:xacml:risk-previous-level'
};

// ---------------------------------------------------------------------------
// WHAT A CHANGE OF RISK CAN LEAD TO (#62 P4, 2026-09-22) — the action-ids the
// `risk-response` policy is asked about, one question per reaction. A Permit
// means DO IT. Asked one at a time rather than as one question whose Permit
// carries a list of obligations, because a combining algorithm that stops at
// its first Permit returns that rule's obligations and no other's, and a
// reaction silently dropped by the combining is the worst way for this to
// fail. One question per reaction also reads in the policy as what it is: a
// rule per thing that happens.
// ---------------------------------------------------------------------------
/**
 * The action-ids the `risk-response` policy is asked about, one question
 * per reaction to a change of risk; a Permit means do it.
 */
const RISK_RESPONSE = {
  // CAEP risk-level-change, to every stream that takes it — this service's
  // own console and portal among them (their signal inboxes).
  ANNOUNCE: 'risk-announce',
  // End everything the person holds: every session, every token, the
  // back-channel Logout Tokens.
  END_SESSIONS: 'risk-end-sessions',
  // RISC credential-compromise: the evidence is about a CREDENTIAL, so the
  // relying parties are told it is no longer to be trusted.
  CREDENTIAL_COMPROMISE: 'risk-credential-compromise',
  // Disable the account (pwdAccountLockedTime), RISC reason `hijacking`.
  DISABLE: 'risk-disable'
};

// ---------------------------------------------------------------------------
// WHAT AN AGENT'S ACTION IS, TO A POLICY (#3028). The facts the
// `agent-authorization` policy is asked about, each read from this service's
// own registers when the question is asked and never from the request
// (`xacml/agent_boundary.ts`).
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers of an agent, its delegation and its execution
 * session. The first five are the subject's, the rest the environment's.
 */
const AGENT_ATTRIBUTE = {
  // Who owns the agent and who answers for it, as the register names them.
  OWNER: 'urn:sts:xacml:agent:owner',
  SPONSOR: 'urn:sts:xacml:agent:sponsor',
  // `active` or `restricted`: an agent in any other state is refused before
  // a policy is asked.
  LIFECYCLE: 'urn:sts:xacml:agent:lifecycle',
  // What the agent says it can do: a description, and never a grant.
  CAPABILITY: 'urn:sts:xacml:agent:capability',
  // The SPIFFE IDs of its usable workload credentials.
  WORKLOAD: 'urn:sts:xacml:agent:workload',
  // The delegation being decided, who granted it, and the person or
  // application its chain begins with.
  DELEGATION: 'urn:sts:xacml:agent:delegation',
  DELEGATOR: 'urn:sts:xacml:agent:delegator',
  PRINCIPAL: 'urn:sts:xacml:agent:principal',
  // How many delegations stand between that principal and this agent: 1 for
  // an agent they delegated to themselves. An integer.
  DEPTH: 'urn:sts:xacml:agent:delegation-depth',
  // The execution session, and the agent hosts the agent's clients run on.
  SESSION: 'urn:sts:xacml:agent:session',
  HOST: 'urn:sts:xacml:agent:host',
  // `LOW` or `HIGH`.
  RISK: 'urn:sts:xacml:agent:risk-level',
  // `not-required`, or `approved` when the delegation asks for an approval
  // and this transaction has one. One without it never reaches a policy.
  APPROVAL: 'urn:sts:xacml:agent:approval',
  // What is asked: `issue`, `renew`, `use`, `act`, `open-session`. The
  // action's, beside its action-id, which is the operation where there is
  // one. Then the scope and the audience asked about, where there is one.
  ACTION: 'urn:sts:xacml:agent:action',
  SCOPE: 'urn:sts:xacml:agent:scope',
  AUDIENCE: 'urn:sts:xacml:agent:audience',
  // The door: its protocol (`oauth`, `gnap`, `ws-trust`, `authzen`,
  // `oid4vc`) and its grant type.
  DOOR: 'urn:sts:xacml:agent:door',
  GRANT: 'urn:sts:xacml:agent:grant',
  // What the principal is (`person`, `application`, `group`, `agent`), and
  // the approval the delegation asks for: `none`, `ciba` or `webauthn`.
  PRINCIPAL_KIND: 'urn:sts:xacml:agent:principal-kind',
  APPROVAL_KIND: 'urn:sts:xacml:agent:approval-kind',
  // Whether the agent acts on a delegation with nobody present. A boolean.
  NOBODY_PRESENT: 'urn:sts:xacml:agent:nobody-present',
  // The classes of the operation asked about, `unclassified` where the realm
  // gave it none; and what is asked for beside what a person approved, each
  // "operation <name>" or "resource <value>".
  OPERATION_CLASS: AgentClassRule.ATTRIBUTE.CLASS,
  ASKS_FOR: AgentClassRule.ATTRIBUTE.ASKS_FOR,
  APPROVED_FOR: AgentClassRule.ATTRIBUTE.APPROVED,
  // OF A STANDING APPROVAL, for `let-repeat` and `repeat` only. The days and
  // the runs a person asked for, or the day and the number of this run, each
  // counted from 1; who chose them (`policy`, `person`, `administrator`);
  // and whether the agent's last request failed in a way that is new.
  REPEAT_DAYS: 'urn:sts:xacml:agent:repeat-days',
  REPEAT_RUNS: 'urn:sts:xacml:agent:repeat-runs',
  REPEAT_CHOSEN_BY: 'urn:sts:xacml:agent:repeat-chosen-by',
  REPEAT_NEW_ERROR: 'urn:sts:xacml:agent:repeat-new-error'
};

/**
 * What a policy says of a standing approval beside its decision, as advice:
 * the most days and runs a person may be offered, with a Permit, and the
 * reason it ends for good (`error`, `risk`), with a Deny. Advice, because an
 * obligation this service cannot carry out refuses.
 */
const AGENT_REPEAT_ADVICE = {
  LIMITS: 'urn:sts:xacml:advice:agent-repeat-limits',
  ENDS: 'urn:sts:xacml:advice:agent-repeat-ends',
  DAYS: 'urn:sts:xacml:agent:repeat-most-days',
  RUNS: 'urn:sts:xacml:agent:repeat-most-runs',
  REASON: 'urn:sts:xacml:agent:repeat-ends-by'
};

/**
 * What only the `transaction-token-issuance` policy is asked about (#3028).
 * The scope asked for is `AGENT_ATTRIBUTE.SCOPE`, as many as there are.
 */
const TRANSACTION_TOKEN_ATTRIBUTE = {
  // The host of the client that asks, which may be a gateway: the agent runs
  // on `AGENT_ATTRIBUTE.HOST`.
  CLIENT_HOST: 'urn:sts:xacml:transaction-token:client-host',
  // How the client came by the subject token: `issued-to`, `addressed-to`,
  // `self-signed`, `transaction` for one that is replaced, or `none`.
  RELATION: 'urn:sts:xacml:transaction-token:subject-token-relation',
  // The scopes the subject token has.
  SUBJECT_SCOPE: 'urn:sts:xacml:transaction-token:subject-token-scope',
  // `live` or `ended`, where a person's own token names a sign-on session.
  SIGN_ON: 'urn:sts:xacml:transaction-token:sign-on-session',
  // Which replacement of the transaction this would be. 0 for a new one.
  REPLACEMENT: 'urn:sts:xacml:transaction-token:replacement',
  // The other issuer the work began at. Absent for work that began here.
  ORIGIN_ISSUER: 'urn:sts:xacml:transaction-token:origin-issuer',
  // The obligation of a Deny, and the word it carries.
  REFUSAL: 'urn:sts:xacml:obligation:transaction-token-refusal',
  REASON: 'urn:sts:xacml:transaction-token:reason'
};

// ---------------------------------------------------------------------------
// WHAT A RECEIVED SIGNAL IS, TO A POLICY (#62, 2026-09-22) — the environment
// the `signal-response` policy is asked about when this service's own console
// or portal RECEIVES a Security Event Token on its stream and it verified.
// ---------------------------------------------------------------------------
/**
 * The attribute identifiers describing a received, verified Security Event
 * Token to the `signal-response` policy.
 */
const SIGNAL_ATTRIBUTE = {
  // The event's short name — `session-revoked`, `account-disabled`,
  // `risk-level-change` — which is how CAEP and RISC name them after their
  // namespace, and which is unambiguous across the two.
  EVENT: 'urn:sts:xacml:signal-event',
  // `caep`, `risc` or `ssf`: the namespace the event's URI is in.
  FAMILY: 'urn:sts:xacml:signal-family',
  // Which of this service's surfaces received it: `admin-console`,
  // `user-portal` or `report` (`ssf/ssf_receivers.ts`'s SURFACES) — or,
  // since #373,
  // `federation:<id>`, a federation relationship whose partner transmits
  // (`ssf/ssf_transmitters.ts`).
  SURFACE: 'urn:sts:xacml:signal-surface',
  // A risk or assurance event's `current_level`, where it carries one.
  LEVEL: 'urn:sts:xacml:signal-current-level',
  // WHAT KIND OF PARTNER SENT IT (#373, #374), for a federation surface
  // only: `sign-in` — a partner people sign in through, whose statements
  // are about the sign-ins it vouches for — or `signals-only`, an `ssf`
  // relationship (an MDM, an EDR, an HR feed) that signs nobody in.
  KIND: 'urn:sts:xacml:signal-relationship-kind'
};

// What a received signal can lead to, one question per reaction as
// RISK_RESPONSE's header argues.
/**
 * The action-ids the `signal-response` policy is asked about, one question
 * per reaction to a received signal.
 */
const SIGNAL_RESPONSE = {
  // End what the receiving surface ITSELF holds for the person the event
  // names: its relying-party sessions, and since #1042 the tokens its own
  // client was issued — the console, the portal and the reports application
  // are static applications holding tokens. Never the provider's — a
  // receiver acts on what it holds, and what the provider holds is the
  // transmitter's to end.
  END_SESSIONS: 'signal-end-sessions',
  // FROM A FEDERATION PARTNER (#373): end the sessions THIS RELATIONSHIP
  // started for the person — the one a `complex` subject's session names,
  // else every one — as the partner's own sign-out does (#167). A local
  // sign-in and other partners' sessions are untouched.
  END_PARTNER_SESSIONS: 'signal-end-partner-sessions',
  // Refuse the person's sign-ins THROUGH THIS RELATIONSHIP
  // (`federation/federation_blocks.ts`), and lift that again — the latter
  // only for a block this relationship's own event put there.
  BLOCK_RELATIONSHIP: 'signal-block-relationship',
  UNBLOCK_RELATIONSHIP: 'signal-unblock-relationship',
  // End EVERY session the person holds here, as a global sign-out does —
  // for a signals-only partner, which started none (#374), or wherever an
  // operator's policy says a partner's word reaches that far.
  END_PERSON_SESSIONS: 'signal-end-person-sessions',
  // Disable the person's account here (the administrative lock), and enable
  // it again — the latter only for a lock that relationship's own event put
  // there, which the receiver checks, not the policy. OFF by default (#374).
  DISABLE_ACCOUNT: 'signal-disable-account',
  ENABLE_ACCOUNT: 'signal-enable-account',
  // CAEP device-compliance-change, onto the device register (#164, #374).
  SET_DEVICE_COMPLIANCE: 'signal-set-device-compliance',
  // REVOKE THE PERSON'S GRANTS (#432, rcbj's decision 1): every GNAP grant
  // they approved and every OAuth grant, token and code held for them — or,
  // for a `session-revoked`, what was issued on the sessions that partner
  // started. Sessions are other reactions' business. `ssf.signalsRevokeGrants`
  // turns the reaction off whatever this permits.
  REVOKE_GRANTS: 'signal-revoke-grants',
  // AN AI AGENT WHOSE RUNTIME IS REPORTED COMPROMISED (#3028): suspend it,
  // as an administrator would. The event names an agent and no person.
  SUSPEND_AGENT: 'signal-suspend-agent',
  // A partner's level of risk for an AI agent (#3028), as evidence: it can
  // raise the agent's level here and never lower it.
  SCORE_AGENT: 'signal-score-agent'
};

// ---------------------------------------------------------------------------
// SMALL MODEL BUILDERS.
//
// Named for what they produce rather than for the element they emit, because
// the point of building the model is that a template author does not have to
// know the element names — that is the writer's problem.
// ---------------------------------------------------------------------------
/**
 * Small builders of the policy model the templates are written in.
 *
 * Each takes only its arguments and returns a model node for
 * `xacml_xml.js`'s writer.
 */
class PolicyBuilders {
  /**
   * Builds an attribute value node.
   *
   * @param type - the datatype URI
   * @param lexical - the value, turned to a string
   * @returns the value node
   */
  static value(type: string, lexical: unknown): any {
    log.debug("Entering PolicyBuilders.value().");
    log.debug("Leaving PolicyBuilders.value().");
    return { kind: 'value', type: type, lexical: String(lexical) };
  }

  /**
   * Builds an attribute designator node that need not be present.
   *
   * @param category - the category URI
   * @param attributeId - the attribute identifier
   * @param type - the datatype URI
   * @returns the designator node
   */
  static designator(category: string, attributeId: string,
                    type: string): any {
    log.debug("Entering PolicyBuilders.designator().");
    log.debug("Leaving PolicyBuilders.designator().");
    return { kind: 'designator', category: category,
             attributeId: attributeId, dataType: type, issuer: null,
             mustBePresent: false };
  }

  /**
   * Builds a Match node.
   *
   * @param matchId - the match function identifier
   * @param literal - the value node matched against
   * @param reference - the designator or selector node
   * @returns the match node
   */
  static match(matchId: string, literal: any, reference: any): any {
    log.debug("Entering PolicyBuilders.match().");
    log.debug("Leaving PolicyBuilders.match().");
    return { matchId: matchId, value: literal, reference: reference };
  }

  // A Target that is satisfied when ALL of the given match-groups are — one
  // `AnyOf` per group, since a Target ANDs its AnyOf children. Each group is a
  // list of alternatives, ORed, since an AnyOf ORs its AllOf children.
  /**
   * Builds a Target satisfied when all the groups are, each group a list of
   * alternatives.
   *
   * @param groups - lists of match nodes; each list becomes one AnyOf
   * @returns the target node, or null when every group is empty
   */
  static targetOf(groups: any[][]): any {
    log.debug("Entering PolicyBuilders.targetOf().");
    const anyOf = groups.filter(function (group) {
      return group && group.length;
    }).map(function (group) {
      return { allOf: group.map(function (one) {
        return { matches: [one] };
      }) };
    });
    log.debug("Leaving PolicyBuilders.targetOf().");
    return anyOf.length ? { anyOf: anyOf } : null;
  }

  /**
   * Builds an Apply node.
   *
   * @param functionId - the function identifier
   * @param args - the argument expression nodes
   * @returns the apply node
   */
  static apply(functionId: string, args: any[]): any {
    log.debug("Entering PolicyBuilders.apply().");
    log.debug("Leaving PolicyBuilders.apply().");
    return { kind: 'apply', functionId: functionId, args: args };
  }

  // A list typed into a form: commas or newlines, blanks dropped. One reader
  // for every template parameter of list type, so that "a, b" and "a\nb"
  // cannot mean different things on two different templates.
  /**
   * Splits a list typed into a form on commas or newlines, dropping blanks.
   *
   * @param raw - the text as typed
   * @returns the trimmed, non-empty items
   */
  static listOf(raw: unknown): string[] {
    log.debug("Entering PolicyBuilders.listOf().");
    log.debug("Leaving PolicyBuilders.listOf().");
    return String(raw || '').split(/[,\n]/).map(function (one) {
      return one.trim();
    }).filter(function (one) {
      return one.length > 0;
    });
  }

  // A yes/no answer from a template parameter, which is a text field like
  // every other one. Anything that is not plainly a no is a yes, because these
  // two parameters both default to yes and the cost of misreading a typo as a
  // yes is a policy that permits slightly more than intended — while
  // misreading one as a no builds the issuance policy without an arm and
  // refuses people.
  /**
   * Reads a yes/no template parameter; anything not plainly a no is a yes.
   *
   * @param answer - the text as typed
   * @param dflt - the answer for an empty field; yes unless false
   * @returns the answer
   */
  static yes(answer: unknown, dflt?: boolean): boolean {
    log.debug("Entering PolicyBuilders.yes().");
    const text = String(answer === undefined || answer === null ? '' : answer)
      .trim().toLowerCase();
    if (!text) {
      log.debug("Leaving PolicyBuilders.yes().");
      return dflt !== false;
    }
    log.debug("Leaving PolicyBuilders.yes().");
    return !(text === 'no' || text === 'false' || text === 'off' ||
             text === '0' || text === 'n');
  }

  /**
   * Turns text into a lower-case, hyphen-separated identifier fragment.
   *
   * @param text - the text to turn
   * @returns the slug, or `x` when nothing is left
   */
  static slug(text: unknown): string {
    log.debug("Entering PolicyBuilders.slug().");
    log.debug("Leaving PolicyBuilders.slug().");
    return String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'x';
  }

  // ---------------------------------------------------------------------------
  // THE POLICYID OF AN APPLICATION'S FINE-GRAINED POLICY (#564).
  //
  // Derived from the application's realm-local identifier, deterministically
  // and UNAMBIGUOUSLY — which `slug()` is not: `a.b` and `a-b` slug alike, so
  // two applications would share a PolicyId and an audit row naming one
  // could not say which. Every octet of the identifier's UTF-8 outside RFC
  // 3986's unreserved set (letters, digits, `-`, `.`, `_`, `~`) is
  // percent-encoded, so the encoding is injective and the result is a valid
  // URI whatever the identifier holds — a client_id that is itself a URL, an
  // SPN with a `/` and an `@`, a SAML entityID with a `#`. `encodeURIComponent`
  // alone leaves `!'()*` bare; they are legal in a URN but are encoded here
  // too, so the one rule is "unreserved stays, everything else is %XX".
  // ---------------------------------------------------------------------------
  /**
   * Returns the PolicyId of an application's fine-grained policy:
   * `urn:sts:xacml:fga:` and the identifier with every octet outside RFC
   * 3986's unreserved characters percent-encoded.
   *
   * @param identifier - the application's identifier
   * @returns the PolicyId
   */
  static fgaPolicyId(identifier: unknown): string {
    log.debug("Entering PolicyBuilders.fgaPolicyId().");
    const encoded = encodeURIComponent(String(identifier || ''))
      .replace(/[!'()*]/g, function (one) {
        return '%' + one.charCodeAt(0).toString(16).toUpperCase();
      });
    log.debug("Leaving PolicyBuilders.fgaPolicyId().");
    return 'urn:sts:xacml:fga:' + encoded;
  }

  /**
   * The PolicyId of a resource owner's User-Managed Access document
   * (#1168): the owner's key — a person's subject, or an application's
   * identifier — percent-encoded as `fgaPolicyId()` encodes, under
   * `urn:sts:xacml:uma-owner:`, so the document says whose it is wherever
   * it is read.
   *
   * @param owner - the owner's key
   * @returns the PolicyId
   */
  static umaOwnerPolicyId(owner: unknown): string {
    log.debug("Entering PolicyBuilders.umaOwnerPolicyId().");
    const encoded = encodeURIComponent(String(owner || ''))
      .replace(/[!'()*]/g, function (one) {
        return '%' + one.charCodeAt(0).toString(16).toUpperCase();
      });
    log.debug("Leaving PolicyBuilders.umaOwnerPolicyId().");
    return 'urn:sts:xacml:uma-owner:' + encoded;
  }

  /**
   * A designator that MUST be present: the one way a policy makes an absent
   * attribute an Indeterminate over a missing attribute rather than an
   * empty bag, which is how the UMA realm policy says "nobody is known yet"
   * (#1168).
   *
   * @param category - the category URI
   * @param attributeId - the attribute identifier
   * @param type - the datatype URI
   * @returns the designator node, MustBePresent
   */
  static requiredDesignator(category: string, attributeId: string,
                            type: string): any {
    log.debug("Entering PolicyBuilders.requiredDesignator().");
    log.debug("Leaving PolicyBuilders.requiredDesignator().");
    return { kind: 'designator', category: category,
             attributeId: attributeId, dataType: type, issuer: null,
             mustBePresent: true };
  }

  /**
   * "The boolean attribute holds true": `any-of(boolean-equal, true, bag)`,
   * which is false for an absent attribute as for a false one — so a fact a
   * PEP forgot to send never reads as permission (#1168).
   *
   * @param category - the category URI
   * @param attributeId - the boolean attribute's identifier
   * @returns the apply node
   */
  static holdsTrue(category: string, attributeId: string): any {
    log.debug("Entering PolicyBuilders.holdsTrue().");
    log.debug("Leaving PolicyBuilders.holdsTrue().");
    return PolicyBuilders.apply(F3 + 'any-of', [
      { kind: 'function', functionId: F1 + 'boolean-equal' },
      PolicyBuilders.value(TYPE.BOOLEAN, 'true'),
      PolicyBuilders.designator(category, attributeId, TYPE.BOOLEAN)
    ]);
  }
}

// The table's short name for the builders.
const B = PolicyBuilders;

// ---------------------------------------------------------------------------
// THE TABLE.
//
// `parameters` drives the form, so a parameter's `label` and `help` are what a
// person reads and its `dflt` is what they get if they say nothing. `build`
// receives the answers already coerced and returns a MODEL.
// ---------------------------------------------------------------------------
/**
 * The template table. A row is the whole of a template: its id, label,
 * description, parameters (which drive the form) and a `build()` that
 * returns a policy model.
 */
const TEMPLATES: TemplateRow[] = [
  {
    // -----------------------------------------------------------------------
    // THE ONE TEMPLATE THIS SERVICE EVALUATES ABOUT ITSELF.
    //
    // Every other template here builds a policy about somebody ELSE's
    // boundary, which is what a PDP is for. This one builds the policy the
    // EMBEDDED PEP asks before this service issues anything — a token, a
    // ticket, an assertion, a session — and `xacml.issuancePolicy` names the
    // repository entry it lives in.
    //
    // IT IS BUILT IN RATHER THAN SEEDED (`xacml_role_pep.ts` calls this row
    // at decision time and says why), AND IT IS NOT THE REPOSITORY ROOT. Two
    // questions, two documents: the root answers what a caller asks at
    // /xacml/pdp and what every remote PEP pulls, and this answers who may be
    // issued something here. Making them one document would mean editing the
    // root policy changed who could sign in, and narrowing one application's
    // roles changed what /xacml/pdp told a remote PEP.
    //
    // WHY IT IS ONE POLICY FOR EVERY APPLICATION RATHER THAN ONE PER
    // APPLICATION. The alternative — a rule per application naming its roles —
    // was rejected because the requirement then lives in TWO places that can
    // disagree: `appRequiredRole` on the entry, which the console edits, and a
    // rule in a policy, which the editor edits. This way the policy states the
    // RULE ("you must hold one of the roles this application requires") and
    // the entry states the FACT, the PEP puts both in the request, and there
    // is nothing to keep in step.
    // -----------------------------------------------------------------------
    id: 'role-issuance',
    label: 'Role-based issuance (this service\'s own)',
    blurb: 'The policy the embedded PEP asks before this service issues ' +
           'anything: the party being authenticated must hold one of the ' +
           'roles the application requires, and the authentication must not ' +
           'be too risky (#62).',
    what: 'Produces ONE Permit rule whose condition is an intersection test ' +
          'between the roles the subject holds and the roles the resource ' +
          'requires — plus the same test against the roles found in a ' +
          'PRESENTED TOKEN\'s claim, and a permit for an application that ' +
          'requires nothing at all — and, with `decideRisk`, three Deny ' +
          'rules on the risk of the authentication (HIGH refused, MEDIUM ' +
          'refused until a step-up), each carrying an obligation that says ' +
          'what to ask for. The combining algorithm is ' +
          'ordered-deny-overrides with the risk rules and ' +
          'deny-unless-permit without, so either way anything the role rule ' +
          'does not permit is refused rather than left to the PEP\'s bias, ' +
          'and a risk Deny wins over a role Permit. Because the ' +
          'requirement travels in the REQUEST rather than being written into ' +
          'the policy, this one document decides for every application, and ' +
          'narrowing an application is editing its entry rather than editing ' +
          'a policy.',
    parameters: [
      { name: 'decideScopes',
        label: 'Decide which requested scopes are issued (#304)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, the policy answers the embedded PEP\'s ' +
              'per-scope question (action-id issue-scope): a scope its ' +
              'resource application gates by role is DROPPED unless the ' +
              'subject holds a role that authorizes it, and every other ' +
              'scope is kept. No leaves the rules out — and the PEP then ' +
              'asks the BUILT-IN policy about scopes instead, so role ' +
              'gating is never switched off by rebuilding this document.' },
      { name: 'decideGnapRights',
        label: 'Decide each GNAP access right (#432)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, the policy answers the GNAP grant ' +
              'engine\'s per-right question (action-id issue-gnap-right): ' +
              'a bearer token the realm (gnap.bearerTokens) or the client ' +
              '(gnapBearerTokens) refuses, one of this service\'s ' +
              'protected scopes the client does not declare, a right its ' +
              'gnapAllowedAccess does not list, an unregistered reference ' +
              'where gnap.unknownAccessReferences refuses one, and — in ' +
              'product mode — a type the access-type catalogue does not ' +
              'declare are REFUSED; a type declaring bearer: false refuses ' +
              'a bearer token; a type declaring maxLifetimeS caps the ' +
              'token; a type\'s interaction (never, always) and ' +
              'consentActions say whether its resource owner must be ' +
              'asked, and its acr what their session must meet (#432 ' +
              'phase 6); everything else is kept. No leaves the rules out — ' +
              'and the grant engine then asks the BUILT-IN policy instead, ' +
              'so the rules are never switched off by rebuilding this ' +
              'document.' },
      { name: 'decideTransfers',
        label: 'Decide where a traveller\'s session may be held (#98)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, the policy answers the two questions a ' +
              'cell asks when the service is deployed as cells: ' +
              'hold-session (a session of a person homed in another ' +
              'jurisdiction is HELD here only when it is the same ' +
              'jurisdiction or the realm lists the transfer in ' +
              'cells.permittedTransfers — otherwise every request is ' +
              'relayed to their home cell) and serve-request (refused only ' +
              'while cells.hardGeofence is on, for a transfer the realm ' +
              'does not list), and release-attributes (another cell\'s ' +
              'residents are released to a reader here only on the same ' +
              'terms as hold-session). No leaves the rules out — and ' +
              'the cell then asks the BUILT-IN policy instead, so the ' +
              'strict default is never switched off by rebuilding this ' +
              'document.' },
      { name: 'decidePasskeys',
        label: 'Decide which passkeys may be registered and used (#536)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, the policy answers the two questions ' +
              'a passkey is asked under the selected passkey policy: ' +
              'register-passkey (refused when the realm takes only ' +
              'device-bound passkeys and the key is backup eligible, when ' +
              'it reports a minimum PIN shorter than the policy\'s or none ' +
              'where one is required, or when the policy binds security ' +
              'keys to the serials on the person\'s entry and the ' +
              'attestation names none of theirs) and use-passkey (the same ' +
              'backup-eligible and PIN rules at sign-in, and — while the ' +
              'policy holds sign-ins to attestation — a model the FIDO ' +
              'Metadata Service reports compromised, an untrusted ' +
              'statement where trust is demanded, an AAGUID off the list, ' +
              'a certification level or FIPS certification not met, or ' +
              'metadata that could not be read); and, at both, a passkey ' +
              'whose signature algorithm is not post-quantum (ML-DSA) where ' +
              'the policy\'s postQuantumRequired requires one at that stage ' +
              '(#718); and recover-account ' +
              '(#724: under the passkey policy\'s recoveryAssurance, a ' +
              'self-service recovery refused for a person holding a ' +
              'passkey under operator-only, and a session after any ' +
              'recovery limited to registering a passkey under not-weaker ' +
              'and operator-only). No leaves the rules out — ' +
              'and the passkey doors then ask the BUILT-IN policy instead, ' +
              'so the rules are never switched off by rebuilding this ' +
              'document.' },
      { name: 'decideExchanges',
        label: 'Decide who may act for whom (#186)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, the policy answers the two questions ' +
              'an RFC 8693 token exchange, a WS-Trust OnBehalfOf / ActAs ' +
              'and a Kerberos S4U request ask: which semantics (the ' +
              'request\'s choice, else the actor\'s default, else the ' +
              'subject\'s, else delegation.defaultSemantics), and whether ' +
              'the act is allowed — the subject\'s authority, the ' +
              'delegation relationship between the two applications, the ' +
              'protected subjects, the semantics each party allows and ' +
              'may_act. No leaves the rules out — and the doors then ask ' +
              'the BUILT-IN policy instead, so the rules are never switched ' +
              'off by rebuilding this document.' },
      { name: 'allowTokenRoles',
        label: 'Also accept roles found in a presented token',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, a role named in the roles claim of a ' +
              'token the caller presented counts as held. THAT IS WEAKER ' +
              'THAN THE REGISTER and the policy says so in its own ' +
              'description: this service does not verify access tokens it ' +
              'did not issue, so a claim is evidence about a token rather ' +
              'than about a person. It is on by default because reading the ' +
              'claim back is the thing most people come here to watch.' },
      { name: 'permitWhenNothingRequired',
        label: 'Permit when the application requires no role at all',
        dflt: 'yes', type: 'string',
        help: 'yes or no. An application that names no required role is ' +
              'given EVERYBODY by the registry, so this arm is a belt-and- ' +
              'braces answer for a request that carries no requirement at ' +
              'all — a PEP written by somebody else, or this one after a ' +
              'future change. Saying no makes such a request a Deny.' },
      { name: 'decideRisk',
        label: 'Decide on the risk of the authentication (#62)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, the three risk rules are in the ' +
              'document: HIGH is refused, and MEDIUM is refused until the ' +
              'authentication carries the step-up the obligation names. ' +
              'Saying no builds the roles-only policy this was before risk ' +
              'scoring decided anything — assessments are still recorded.' },
      { name: 'neverLockOut',
        label: 'Applications risk may step up but never refuse (#226)',
        dflt: 'sts-admin-console', type: 'string',
        help: 'Application handles, comma separated. For these, a HIGH or ' +
              'MEDIUM authentication is never refused on risk: it is asked ' +
              'for a security key when the person holds one, a second ' +
              'factor when they hold only that, and PERMITTED WITH AN ' +
              'ALARM when they hold neither — the one place a step-up the ' +
              'person cannot answer is not a refusal. The default is the ' +
              'console, because a console nobody can sign in to is a ' +
              'cluster nobody can repair: that is how #226 locked every ' +
              'administrator out on one listed address. `none` puts every ' +
              'application under the three rules above (an empty answer is ' +
              'the default, as for every parameter here).' },
      { name: 'refuseEmailFactor',
        label: 'Refuse a session that stands on an emailed code or link (#64)',
        dflt: 'no', type: 'string',
        help: 'yes or no. When yes, a session whose authentication used an ' +
              'emailed code or sign-in link — as its first factor or its ' +
              'second — is refused, whatever the authentication policy on ' +
              'Directory > Policies allows. NIST SP 800-63B-4 section ' +
              '3.1.3.1 does not count email as an authenticator; this is ' +
              'the policy an operator writes when an application must not ' +
              'rest on one.' },
      { name: 'requirePhishingResistant',
        label: 'Applications that require a phishing-resistant sign-in ' +
               '(phr, #723)',
        dflt: '', type: 'string',
        help: 'Application handles, comma separated. A browser issuance to ' +
              'one of these is refused unless the authentication behind it ' +
              'was phishing-resistant in the sense of OpenID Connect EAP ' +
              'ACR Values 1.0 — a passkey or security key already ' +
              'registered, or a TLS client certificate — whatever the ' +
              'client asked for. Empty adds no rule. Set the application\'s ' +
              'default acr values (oauthDefaultAcrValues) to phr as well, so ' +
              'the sign-in screen asks for the key rather than refusing a ' +
              'password afterwards.' },
      { name: 'requireHardwareProtected',
        label: 'Applications that require a hardware-protected key (phrh, ' +
               '#723)',
        dflt: '', type: 'string',
        help: 'Application handles, comma separated. As the row above, and ' +
              'the key must also be hardware-protected: a passkey whose ' +
              'attestation this realm trusts and whose backup-eligible flag ' +
              'is clear. A synced passkey, an unattested key and a client ' +
              'certificate are refused. Empty adds no rule.' },
      { name: 'decideDevices',
        label: 'Decide on the registered device (#164)',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, two Deny rules read the registered ' +
              'device an issuance came from, each switched by a setting ' +
              'the request carries: a COMPROMISED device is refused while ' +
              'devices.refuseCompromised is on (the default), and — only ' +
              'while devices.requireCompliantDevice is on, OFF by default ' +
              'in both modes — anything but the subject\'s own (or an ' +
              'application\'s) compliant, uncompromised device, attested ' +
              'too where devices.compliantDeviceAttested says so. A third ' +
              'rule (#2179) asks the same of a person\'s credential for the ' +
              'administrative surface while ' +
              'devices.requireCompliantDeviceForAdmin is in force (on in ' +
              'product) and armed. No builds the policy with no device rule ' +
              'at all.' },
      { name: 'decideProtocols',
        label: 'Refuse a protocol the application is not declared for',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, in product mode, an issuance to an ' +
              'application through a protocol family it is not declared ' +
              'for (appAllowedProtocol) is refused: an ID Token to an ' +
              'application declared for OAuth 2.0 alone, a SAML assertion ' +
              'to one declared for OpenID Connect. An application declared ' +
              'for nothing is never refused by it. Development mode is not ' +
              'refused. No builds the policy without the rule.' },
      { name: 'decideMfaMechanisms',
        label: 'Require a second factor the application allows',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, in both modes, a browser sign-in to an ' +
              'application that lists the second factors it allows (the ' +
              'second factors of the authentication policy it names, ' +
              'appAuthnPolicy) is denied when the person\'s session gave a ' +
              'second factor and none of them is listed, with an ' +
              'obligation the sign-in door reads as "sign in again with one ' +
              'of these". A session on one factor is not denied by it, and ' +
              'a policy that lists none leaves the realm\'s second ' +
              'factors. No builds the policy without the rule.' },
      { name: 'decideAuthnMechanisms',
        label: 'Require a sign-in mechanism the application allows',
        dflt: 'yes', type: 'string',
        help: 'yes or no. When yes, in both modes, a browser sign-in to an ' +
              'application that lists the mechanisms it allows (the first ' +
              'factors of the authentication policy it names, ' +
              'appAuthnPolicy) is denied unless the person\'s session ' +
              'satisfies one of them, with an obligation the sign-in door ' +
              'reads as "sign in again with one of these". A policy that ' +
              'lists none allows every one. No builds the policy without ' +
              'the rule.' },
      { name: 'deviceExempt',
        label: 'Applications the compliant-device rule never refuses',
        dflt: 'sts-admin-console, sts-user-portal', type: 'string',
        help: 'Application handles, comma separated, that ' +
              'devices.requireCompliantDevice does not apply to. The ' +
              'console, because a console nobody can reach is a service ' +
              'nobody can repair (#226\'s lesson); the portal, because ' +
              'it is where a person REGISTERS a device, and a rule that ' +
              'refused them there would leave nobody able to meet it. A ' +
              'compromised device is refused everywhere, these included. ' +
              '`none` exempts nothing.' },
      { name: 'keySignals',
        label: 'Signals that demand a SECURITY KEY at MEDIUM',
        dflt: 'automated-client, new-tls-stack', type: 'string',
        help: 'The risk signals, comma separated, that are about the DEVICE ' +
              'or the TLS client rather than the network. At MEDIUM with ' +
              'one of them, a second factor is not enough: an attacker ' +
              'relaying a person\'s one-time code from another machine ' +
              'passes a code, and cannot pass a WebAuthn ceremony bound to ' +
              'this origin. A MEDIUM that is the TLS stack alone ' +
              '(risk-tls-only) is not stepped up by these rules: the stack ' +
              'stays in this list, so a companion signal still asks for a ' +
              'key. A stored policy that lists new-tls-stack and does not ' +
              'exclude that attribute keeps the old step-up until it is ' +
              'rebuilt. Empty makes every MEDIUM a second-factor step-up, ' +
              'still excepting a TLS-only rise.' },
      { name: 'stepUpSignals',
        label: 'Signals that demand a SECOND FACTOR below MEDIUM',
        dflt: 'tor-exit, reputation, operator-deny', type: 'string',
        help: 'The risk signals, comma separated, that ask for a second ' +
              'factor at LOW, where the level alone asks for nothing ' +
              '(#503). The score is a likelihood ratio and the MEDIUM line ' +
              'is set for the whole population (risk.mediumScorePercent, ' +
              '300 by default), so one signal lifts a familiar sign-in ' +
              'over it less often than it did when the line was 1: a Tor ' +
              'exit (×5) needs a model score of 0.6. A list the operator ' +
              'loaded is a statement about the ADDRESS, not about this ' +
              'person\'s habits, so what to do about it is decided here, ' +
              'as policy, rather than by rescaling the factors. At MEDIUM ' +
              'and HIGH the level\'s own rules decide. `none` builds no ' +
              'such rule.' },
      { name: 'refuseSignals',
        label: 'Signals that REFUSE whatever the level',
        dflt: '', type: 'string',
        help: 'The risk signals, comma separated, that refuse the issuance ' +
              'outright at any level, as HIGH does (#503). Empty by ' +
              'default: a refusal on an address signal is what locked ' +
              'every administrator out on #226, which is why a known ' +
              'context caps such evidence at MEDIUM. The applications ' +
              'neverLockOut names are stepped up instead, as at HIGH.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildRoleIssuance().');
      const given = answers || {};
      const useTokenRoles = B.yes(given.allowTokenRoles, true);
      const permitEmpty = B.yes(given.permitWhenNothingRequired, true);
      const decideRisk = B.yes(given.decideRisk, true);
      const refuseEmail = B.yes(given.refuseEmailFactor, false);
      const phrApps = B.listOf(given.requirePhishingResistant || '');
      const phrhApps = B.listOf(given.requireHardwareProtected || '');
      const decideDevices = B.yes(given.decideDevices, true);
      const decideProtocols = B.yes(given.decideProtocols, true);
      const decideMechanisms = B.yes(given.decideAuthnMechanisms, true);
      const decideMfa = B.yes(given.decideMfaMechanisms, true);
      const decideScopes = B.yes(given.decideScopes, true);
      const decideGnapRights = B.yes(given.decideGnapRights, true);
      const decideTransfers = B.yes(given.decideTransfers, true);
      const decidePasskeys = B.yes(given.decidePasskeys, true);
      const decideExchanges = B.yes(given.decideExchanges, true);
      const deviceExempt = B.listOf(given.deviceExempt === undefined
        ? 'sts-admin-console, sts-user-portal' : given.deviceExempt)
        .filter(function (one: string): boolean {
          return one.toLowerCase() !== 'none';
        });
      const keySignals = B.listOf(given.keySignals);
      // #503: the two signal-keyed lists. The step-up list has a default
      // and `none` empties it; the refuse list is empty unless given.
      const stepUpSignals = B.listOf(given.stepUpSignals === undefined
        ? 'tor-exit, reputation, operator-deny' : given.stepUpSignals)
        .filter(function (one: string): boolean {
          return one.toLowerCase() !== 'none';
        });
      const refuseSignals = B.listOf(given.refuseSignals);
      const neverLockOut = B.listOf(given.neverLockOut === undefined
        ? 'sts-admin-console' : given.neverLockOut)
        .filter(function (one: string): boolean {
          return one.toLowerCase() !== 'none';
        });

      // THE INTERSECTION TEST, and it is a HIGHER-ORDER function because that
      // is the only way XACML expresses "do these two bags share a member".
      // `any-of-any(string-equal, A, B)` is true when string-equal holds for
      // ANY pair — which is exactly the question, and which no ordinary
      // two-argument predicate can ask.
      function intersects(subjectAttribute) {
        log.debug("Entering intersects().");
        log.debug("Leaving intersects().");
        return B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.ACCESS_SUBJECT, subjectAttribute,
                       TYPE.STRING),
          B.designator(model.CATEGORY.RESOURCE,
                       ISSUANCE_ATTRIBUTE.REQUIRED_ROLE, TYPE.STRING)
        ]);
      }

      const arms = [intersects(ISSUANCE_ATTRIBUTE.ROLE)];
      if (useTokenRoles) {
        arms.push(intersects(ISSUANCE_ATTRIBUTE.TOKEN_ROLE));
      }
      if (permitEmpty) {
        // "The resource requires nothing." Written as a bag-size test because
        // XACML has no way to ask whether a designator matched — an absent
        // attribute and an attribute with no values are the same empty bag,
        // which is the right answer here: both mean nobody said.
        arms.push(B.apply(F1 + 'integer-equal', [
          B.apply(F1 + 'string-bag-size', [
            B.designator(model.CATEGORY.RESOURCE,
                         ISSUANCE_ATTRIBUTE.REQUIRED_ROLE, TYPE.STRING)
          ]),
          B.value(TYPE.INTEGER, '0')
        ]));
      }

      const condition = arms.length === 1 ? arms[0]
        : B.apply(F1 + 'or', arms);

      // -------------------------------------------------------------------
      // THE RISK RULES (#62 P3, 2026-09-22). Deny rules, each carrying the
      // `RISK_ATTRIBUTE.OBLIGATION` that says refuse or step up and with
      // what, and MUTUALLY EXCLUSIVE by construction — HIGH, MEDIUM with a
      // key signal, MEDIUM without one — so a Deny carries exactly one
      // instruction. Under ordered-deny-overrides a risk Deny beats the role
      // Permit, and a request no rule speaks to is still refused, as it was
      // under deny-unless-permit: NotApplicable is not a Permit to the PEP.
      // -------------------------------------------------------------------
      const env = model.CATEGORY.ENVIRONMENT;
      const levelIs = function (level: string): any {
        log.debug("Entering levelIs().");
        log.debug("Leaving levelIs().");
        return B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, level),
          B.designator(env, RISK_ATTRIBUTE.LEVEL, TYPE.STRING)]);
      };
      const satisfied = function (factor: string): any {
        log.debug("Entering satisfied().");
        log.debug("Leaving satisfied().");
        return B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, factor),
          B.designator(env, RISK_ATTRIBUTE.SATISFIED, TYPE.STRING)]);
      };
      const obligation = function (action: string, factor: string): any {
        log.debug("Entering obligation().");
        const assignments = [{ attributeId: RISK_ATTRIBUTE.ACTION,
          category: null, issuer: null,
          expression: B.value(TYPE.STRING, action) }];
        if (factor) {
          assignments.push({ attributeId: RISK_ATTRIBUTE.FACTOR,
            category: null, issuer: null,
            expression: B.value(TYPE.STRING, factor) });
        }
        log.debug("Leaving obligation().");
        return [{ id: RISK_ATTRIBUTE.OBLIGATION, on: model.EFFECT.DENY,
                  assignments: assignments }];
      };
      // "ONE OF THESE SIGNALS FIRED": the intersection of the SIGNAL bag
      // and a list, for the key signals and (#503) the two lists below.
      // `null` for an empty list, so a rule built on it is left out.
      const signalIn = function (names: string[]): any {
        log.debug("Entering signalIn().");
        log.debug("Leaving signalIn().");
        return names.length
          ? B.apply(F3 + 'any-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(env, RISK_ATTRIBUTE.SIGNAL, TYPE.STRING),
            B.apply(F1 + 'string-bag', names.map(function (one) {
              return B.value(TYPE.STRING, one);
            }))])
          : null;
      };
      const keySignal = signalIn(keySignals);
      const stepUpSignal = signalIn(stepUpSignals);
      const refuseSignal = signalIn(refuseSignals);
      const held = function (factor: string): any {
        log.debug("Entering held().");
        log.debug("Leaving held().");
        return B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, factor),
          B.designator(env, RISK_ATTRIBUTE.HELD, TYPE.STRING)]);
      };
      const not = function (expression: any): any {
        log.debug("Entering not().");
        log.debug("Leaving not().");
        return B.apply(F1 + 'not', [expression]);
      };
      // THE APPLICATIONS RISK MAY NEVER LOCK OUT (#226), by the resource-id
      // the PEP sends — the application handle. `null` when there are none,
      // and then the three rules below are exactly what they were.
      const protectedApp = neverLockOut.length
        ? B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.RESOURCE, model.ATTRIBUTE.RESOURCE_ID,
                       TYPE.STRING),
          B.apply(F1 + 'string-bag', neverLockOut.map(function (one) {
            return B.value(TYPE.STRING, one);
          }))])
        : null;
      // `condition`, and not for a protected application.
      const unprotected = function (condition: any): any {
        log.debug("Entering unprotected().");
        log.debug("Leaving unprotected().");
        return protectedApp
          ? B.apply(F1 + 'and', [condition, not(protectedApp)]) : condition;
      };
      // A TLS-ONLY MEDIUM (#1389) is not a rise the rules step up on. The
      // attribute is sent only when it is true; a missing attribute is an
      // empty bag and `string-is-in` is false, so `not(tlsOnly)` holds and
      // a stored policy that never reads the attribute keeps the old
      // step-up.
      const tlsOnly = B.apply(F1 + 'string-is-in', [
        B.value(TYPE.STRING, 'true'),
        B.designator(env, RISK_ATTRIBUTE.TLS_ONLY, TYPE.STRING)]);
      // "THE RISK ASKS FOR SOMETHING": HIGH, MEDIUM that is not the TLS
      // stack alone, and (#503) a signal on either list — what the
      // protected applications are stepped up on instead of refused, and
      // what their alarm is raised on.
      const elevated = B.apply(F1 + 'or', [levelIs('HIGH'),
        B.apply(F1 + 'and', [levelIs('MEDIUM'), not(tlsOnly)])]
        .concat(refuseSignal ? [refuseSignal] : [])
        .concat(stepUpSignal ? [stepUpSignal] : []));
      const elevatedWords = 'at HIGH, or at MEDIUM unless the rise is the ' +
        'TLS stack alone' +
        (refuseSignal || stepUpSignal
           ? ' (or with a signal of ' +
             refuseSignals.concat(stepUpSignals).join(', ') + ')'
           : '');
      const riskRules: any[] = [];
      if (decideRisk) {
        riskRules.push({
          id: options.idBase + ':rule:risk-high',
          effect: model.EFFECT.DENY,
          description: 'Refuse an authentication whose risk is HIGH, ' +
                       'whatever roles the subject holds and however many ' +
                       'factors it presented' + (protectedApp
                         ? ' — except for ' + neverLockOut.join(', ') +
                           ', which the step-up rules below decide'
                         : '') + '.',
          target: null, condition: unprotected(levelIs('HIGH')),
          obligations: obligation('refuse', ''), advice: []
        });
        // A SIGNAL THAT REFUSES WHATEVER THE LEVEL (#503). Empty by
        // default. HIGH is the rule above, so this one takes the rest and
        // the two stay exclusive; the MEDIUM rules below leave it out.
        if (refuseSignal) {
          riskRules.push({
            id: options.idBase + ':rule:risk-signal-refuse',
            effect: model.EFFECT.DENY,
            description: 'Refuse an authentication carrying one of these ' +
                         'signals, whatever its level: ' +
                         refuseSignals.join(', ') + '.',
            target: null,
            condition: unprotected(B.apply(F1 + 'and', [refuseSignal,
              not(levelIs('HIGH'))])),
            obligations: obligation('refuse', ''), advice: []
          });
        }
        if (keySignal) {
          const mediumKey = [levelIs('MEDIUM'), keySignal,
            not(satisfied('security-key')), not(tlsOnly)];
          if (refuseSignal) {
            mediumKey.push(not(refuseSignal));
          }
          riskRules.push({
            id: options.idBase + ':rule:risk-medium-key',
            effect: model.EFFECT.DENY,
            description: 'At MEDIUM, with a signal about the device or the ' +
                         'TLS client, refuse until the authentication used ' +
                         'a SECURITY KEY — the obligation asks for one. A ' +
                         'MEDIUM that is the TLS stack alone is not this ' +
                         'rule.',
            target: null,
            condition: unprotected(B.apply(F1 + 'and', mediumKey)),
            obligations: obligation('step-up', 'security-key'), advice: []
          });
        }
        const secondFactor = [levelIs('MEDIUM'),
          not(satisfied('second-factor')), not(tlsOnly)];
        if (keySignal) {
          secondFactor.push(not(keySignal));
        }
        if (refuseSignal) {
          secondFactor.push(not(refuseSignal));
        }
        riskRules.push({
          id: options.idBase + ':rule:risk-medium-second-factor',
          effect: model.EFFECT.DENY,
          description: 'At MEDIUM, refuse until the authentication carried ' +
                       'a SECOND FACTOR — the obligation asks for one. A ' +
                       'MEDIUM that is the TLS stack alone is not this rule.',
          target: null,
          condition: unprotected(B.apply(F1 + 'and', secondFactor)),
          obligations: obligation('step-up', 'second-factor'), advice: []
        });
        // A SIGNAL THAT DEMANDS A SECOND FACTOR BELOW MEDIUM (#503): at
        // LOW, where the level alone asks for nothing (UNSCORED never
        // carries a signal). MEDIUM and HIGH are the rules above, so the
        // risk rules stay exclusive and a Deny still carries exactly one
        // instruction. The ticket's arithmetic: with the MEDIUM line at 3
        // (#499) a Tor exit (×5) lifts the model's score over it only from
        // 0.6, where a line at 1 needed 0.2; the factors are evidence and
        // the line is the population's prior, so rescaling one by the
        // other would count the prior twice — the decision is policy.
        if (stepUpSignal) {
          const lowStepUp = [stepUpSignal, not(levelIs('HIGH')),
            not(levelIs('MEDIUM')), not(satisfied('second-factor'))];
          if (refuseSignal) {
            lowStepUp.push(not(refuseSignal));
          }
          riskRules.push({
            id: options.idBase + ':rule:risk-signal-step-up',
            effect: model.EFFECT.DENY,
            description: 'Below MEDIUM, with one of these signals (' +
                         stepUpSignals.join(', ') + '), refuse until the ' +
                         'authentication carried a SECOND FACTOR — the ' +
                         'obligation asks for one.',
            target: null,
            condition: unprotected(B.apply(F1 + 'and', lowStepUp)),
            obligations: obligation('step-up', 'second-factor'), advice: []
          });
        }
        // THE APPLICATIONS RISK MAY NEVER LOCK OUT (#226): a step-up to the
        // strongest factor the person HOLDS, at HIGH as at MEDIUM, and never
        // a refusal. Two rules, exclusive by what is held.
        if (protectedApp) {
          riskRules.push({
            id: options.idBase + ':rule:risk-protected-key',
            effect: model.EFFECT.DENY,
            description: 'For ' + neverLockOut.join(', ') + ', ' +
                         elevatedWords + ', ask a person who holds a ' +
                         'security key for it — never a refusal.',
            target: null,
            condition: B.apply(F1 + 'and', [protectedApp, elevated,
              held('security-key'), not(satisfied('security-key'))]),
            obligations: obligation('step-up', 'security-key'), advice: []
          });
          riskRules.push({
            id: options.idBase + ':rule:risk-protected-second-factor',
            effect: model.EFFECT.DENY,
            description: 'For ' + neverLockOut.join(', ') + ', ' +
                         elevatedWords + ', ask a person who holds a ' +
                         'second factor and no security key for it — ' +
                         'never a refusal.',
            target: null,
            condition: B.apply(F1 + 'and', [protectedApp, elevated,
              not(held('security-key')), held('second-factor'),
              not(satisfied('second-factor'))]),
            obligations: obligation('step-up', 'second-factor'), advice: []
          });
          // AT HIGH, WITH NOTHING TO STEP UP WITH, REFUSED WHEN THE REALM
          // SAYS SO (ASVS 5.0.0 8.4.2): `risk.refuseProtectedHighWithout-
          // StepUp`, off by default, puts `refuse-protected-high` in the
          // risk-policy bag. Off, the alarm rule below permits as before;
          // on, this Deny overrides it at HIGH only — MEDIUM keeps the
          // alarm.
          riskRules.push({
            id: options.idBase + ':rule:risk-protected-refuse',
            effect: model.EFFECT.DENY,
            description: 'For ' + neverLockOut.join(', ') + ', at HIGH, ' +
                         'with no second factor to ask for, refuse while ' +
                         'the realm says so ' +
                         '(risk.refuseProtectedHighWithoutStepUp).',
            target: null,
            condition: B.apply(F1 + 'and', [protectedApp, levelIs('HIGH'),
              not(held('second-factor')),
              B.apply(F1 + 'string-is-in', [
                B.value(TYPE.STRING, 'refuse-protected-high'),
                B.designator(env, RISK_ATTRIBUTE.POLICY, TYPE.STRING)])]),
            obligations: obligation(RISK_ATTRIBUTE.REFUSE_UNANSWERABLE, ''),
            advice: []
          });
        }
      }

      // A SESSION ON AN EMAILED FACTOR (#64), refused when asked to be. No
      // risk obligation: it is a refusal about the authentication, not a
      // step-up, and the PEP reads a Deny without one as a refusal.
      if (refuseEmail) {
        riskRules.push({
          id: options.idBase + ':rule:email-factor',
          effect: model.EFFECT.DENY,
          description: 'Refuse a session whose authentication used an ' +
                       'emailed code or sign-in link.',
          target: null,
          condition: B.apply(F3 + 'any-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(env, AUTHN_ATTRIBUTE.CREDENTIAL_KIND, TYPE.STRING),
            B.apply(F1 + 'string-bag', [
              B.value(TYPE.STRING, 'email-code'),
              B.value(TYPE.STRING, 'email-link')])]),
          obligations: [{ id: AUTHN_ATTRIBUTE.OBLIGATION,
                          on: model.EFFECT.DENY, assignments: [] }],
          advice: []
        });
      }

      // -------------------------------------------------------------------
      // A PHISHING-RESISTANT AUTHENTICATION, REQUIRED BY AN APPLICATION
      // (#723). Two Deny rules, each only for the applications listed (the
      // resource-id the PEP sends is the application handle), each reading
      // `PHISHING_RESISTANCE`, which the gate sends on a browser issuance
      // and which always holds a value there — `none` when neither class
      // was earned — so neither rule speaks to an issuance the gate did not
      // describe. The authentication obligation, `refuseEmail`'s: a refusal
      // about the authentication, which the PEP enforces where the role
      // question was waived too. A step-up is the client's to ask for —
      // `acr_values=phr`, or the application's default acr values — and
      // this is the operator's floor under it.
      // -------------------------------------------------------------------
      const appIn = function appIn(handles: string[]): any {
        log.debug("Entering appIn().");
        log.debug("Leaving appIn().");
        return B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.RESOURCE, model.ATTRIBUTE.RESOURCE_ID,
                       TYPE.STRING),
          B.apply(F1 + 'string-bag', handles.map(function (one) {
            return B.value(TYPE.STRING, one);
          }))]);
      };
      const earned = function earned(value: string): any {
        log.debug("Entering earned().");
        log.debug("Leaving earned().");
        return B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, value),
          B.designator(env, AUTHN_ATTRIBUTE.PHISHING_RESISTANCE,
                       TYPE.STRING)]);
      };
      const lacked = function lacked(what: string): any[] {
        log.debug("Entering lacked().");
        log.debug("Leaving lacked().");
        return [{ id: AUTHN_ATTRIBUTE.OBLIGATION, on: model.EFFECT.DENY,
                  assignments: [{ attributeId: AUTHN_ATTRIBUTE.REFUSAL,
                    category: null, issuer: null,
                    expression: B.value(TYPE.STRING, what) }] }];
      };
      if (phrApps.length) {
        riskRules.push({
          id: options.idBase + ':rule:phishing-resistant',
          effect: model.EFFECT.DENY,
          description: 'Refuse ' + phrApps.join(', ') + ' an issuance on ' +
                       'an authentication that was not phishing-resistant ' +
                       '(OpenID Connect EAP ACR Values 1.0, phr).',
          target: null,
          condition: B.apply(F1 + 'and', [appIn(phrApps), earned('none')]),
          obligations: lacked('phishing-resistant'),
          advice: []
        });
      }
      if (phrhApps.length) {
        riskRules.push({
          id: options.idBase + ':rule:hardware-protected',
          effect: model.EFFECT.DENY,
          description: 'Refuse ' + phrhApps.join(', ') + ' an issuance on ' +
                       'an authentication whose key was not shown to be ' +
                       'hardware-protected (OpenID Connect EAP ACR Values ' +
                       '1.0, phrh).',
          target: null,
          condition: B.apply(F1 + 'and', [
            appIn(phrhApps),
            B.apply(F1 + 'integer-greater-than', [
              B.apply(F1 + 'string-bag-size', [
                B.designator(env, AUTHN_ATTRIBUTE.PHISHING_RESISTANCE,
                             TYPE.STRING)]),
              B.value(TYPE.INTEGER, '0')]),
            B.apply(F1 + 'not', [earned('phrh')])]),
          obligations: lacked('hardware-protected'),
          advice: []
        });
      }

      // -------------------------------------------------------------------
      // A DEVICE-BOUND SESSION THE APPLICATION REQUIRES (#740). The
      // requirement attribute is sent only while the feature is on and the
      // passkey profile requires a binding, and the fact is the session's.
      // This rule refuses `skipped` and `timedout`. `pending` is held by
      // the PEP before the policy is asked, and `none` and `bound` are not
      // refusals. A missing attribute is an empty bag, so the rule is
      // inapplicable when the feature is off or the profile does not
      // require one. The authentication obligation, so a refusal is not
      // waived with the role question.
      // -------------------------------------------------------------------
      riskRules.push({
        id: options.idBase + ':rule:device-bound-session',
        effect: model.EFFECT.DENY,
        description: 'Refuse an issuance an application requires to be ' +
                     'device-bound when registration was skipped or the ' +
                     'wait elapsed without a binding.',
        target: null,
        condition: B.apply(F1 + 'and', [
          B.apply(F1 + 'string-is-in', [
            B.value(TYPE.STRING, 'true'),
            B.designator(env, AUTHN_ATTRIBUTE.DEVICE_BOUND_REQUIRED,
                         TYPE.STRING)]),
          B.apply(F1 + 'or', [
            B.apply(F1 + 'string-is-in', [
              B.value(TYPE.STRING, 'skipped'),
              B.designator(env, AUTHN_ATTRIBUTE.DEVICE_BOUND_SESSION,
                           TYPE.STRING)]),
            B.apply(F1 + 'string-is-in', [
              B.value(TYPE.STRING, 'timedout'),
              B.designator(env, AUTHN_ATTRIBUTE.DEVICE_BOUND_SESSION,
                           TYPE.STRING)])])
        ]),
        obligations: lacked('device-bound-session'),
        advice: []
      });

      // -------------------------------------------------------------------
      // THE REGISTERED DEVICE (#164 decision 3, phase 6). Two Deny rules,
      // each APPLICABLE ONLY WHILE THE REQUEST'S REQUIREMENT BAG NAMES IT —
      // the realm's settings, which the PEP puts there — so switching one
      // is a setting per realm and never an edit to this document, and an
      // operator's own document can still say something else entirely. Each
      // carries the device obligation, which the PEP enforces in both modes
      // and even where the role question was waived: a device refusal is
      // not about roles, and it is not observe-only as risk is in
      // development, because both rules are somebody's explicit choice.
      //
      //   * A COMPROMISED DEVICE, refused while `not-compromised` is
      //     required (`devices.refuseCompromised`, ON BY DEFAULT). A
      //     compromise ends the device's sessions and revokes its
      //     certificates and secret, but its JWK and WebAuthn keys still
      //     prove it — they belong to the hardware — so a token request
      //     bound to one is still possible, and is the one to refuse. Every
      //     application, the exempt ones included.
      //   * NOT THE SUBJECT'S COMPLIANT DEVICE, refused while `compliant` is
      //     required (`devices.requireCompliantDevice`, OFF by default in
      //     both modes — rcbj's decision 3): no device, somebody else's, one
      //     not known to be compliant, one compromised, or — where
      //     `attested` is required too — one only self-asserted. An
      //     APPLICATION's device satisfies it for a person as well: a kiosk
      //     or a managed host is the organisation's own, which is what the
      //     rule is for; another PERSON's device is not. `deviceExempt`
      //     applications are never refused by it.
      // -------------------------------------------------------------------
      const deviceIs = function (attribute: string, value: string): any {
        log.debug("Entering deviceIs().");
        log.debug("Leaving deviceIs().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, value),
          B.designator(env, attribute, TYPE.STRING)]);
      };
      const deviceTrue = function (attribute: string): any {
        log.debug("Entering deviceTrue().");
        log.debug("Leaving deviceTrue().");
        return B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + 'boolean-equal' },
          B.value(TYPE.BOOLEAN, 'true'),
          B.designator(env, attribute, TYPE.BOOLEAN)]);
      };
      const deviceObligation = function (refusal: string): any {
        log.debug("Entering deviceObligation().");
        log.debug("Leaving deviceObligation().");
        return [{ id: DEVICE_ATTRIBUTE.OBLIGATION, on: model.EFFECT.DENY,
                  assignments: [{ attributeId: DEVICE_ATTRIBUTE.REFUSAL,
                    category: null, issuer: null,
                    expression: B.value(TYPE.STRING, refusal) }] }];
      };
      const exemptApp = deviceExempt.length
        ? B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.RESOURCE, model.ATTRIBUTE.RESOURCE_ID,
                       TYPE.STRING),
          B.apply(F1 + 'string-bag', deviceExempt.map(function (one) {
            return B.value(TYPE.STRING, one);
          }))])
        : null;
      // FIRST IN THE DOCUMENT: under ordered-deny-overrides the first Deny
      // is the one whose obligation the PEP reads, and a device refusal is
      // final where a risk Deny may only ask for a step-up — asking for a
      // security key and then refusing the device anyway would be one
      // refusal made in two steps.
      const deviceRules: any[] = [];
      if (decideDevices) {
        deviceRules.push({
          id: options.idBase + ':rule:device-compromised',
          effect: model.EFFECT.DENY,
          description: 'Refuse an issuance from a registered device marked ' +
                       'COMPROMISED, while the realm refuses one ' +
                       '(devices.refuseCompromised).',
          target: null,
          condition: B.apply(F1 + 'and', [
            deviceIs(DEVICE_ATTRIBUTE.REQUIREMENT, 'not-compromised'),
            deviceIs(DEVICE_ATTRIBUTE.STATUS, 'compromised')]),
          obligations: deviceObligation('compromised'), advice: []
        });
        const compliantDevice = B.apply(F1 + 'and', [
          deviceTrue(DEVICE_ATTRIBUTE.RECOGNIZED),
          B.apply(F1 + 'or', [deviceTrue(DEVICE_ATTRIBUTE.OWNER_MATCHES),
                              deviceIs(DEVICE_ATTRIBUTE.OWNER_KIND,
                                       'application')]),
          deviceIs(DEVICE_ATTRIBUTE.COMPLIANCE, 'compliant'),
          not(deviceIs(DEVICE_ATTRIBUTE.STATUS, 'compromised')),
          B.apply(F1 + 'or', [
            not(deviceIs(DEVICE_ATTRIBUTE.REQUIREMENT, 'attested')),
            deviceIs(DEVICE_ATTRIBUTE.ATTESTATION, 'attested')])]);
        const required = [
          deviceIs(DEVICE_ATTRIBUTE.REQUIREMENT, 'compliant'),
          not(compliantDevice)];
        if (exemptApp) {
          required.push(not(exemptApp));
        }
        deviceRules.push({
          id: options.idBase + ':rule:device-required',
          effect: model.EFFECT.DENY,
          description: 'While the realm requires a compliant registered ' +
                       'device (devices.requireCompliantDevice), refuse an ' +
                       'issuance that did not come from the subject\'s own ' +
                       '(or an application\'s) compliant, uncompromised ' +
                       'device — attested as well where ' +
                       'devices.compliantDeviceAttested says so' +
                       (exemptApp ? ' — except for ' +
                         deviceExempt.join(', ') : '') + '.',
          target: null,
          condition: B.apply(F1 + 'and', required),
          obligations: deviceObligation('not-compliant'), advice: []
        });
        // THE ADMINISTRATIVE SURFACE (#2179, ASVS 5.0.0 8.4.2): while the
        // bag holds `compliant-admin` — the realm's
        // devices.requireCompliantDeviceForAdmin in force (on in product)
        // AND armed on first proof — a person's token to the console or
        // carrying an admin:* scope is refused unless it came from the same
        // compliant device the rule above asks for. `deviceExempt` does not
        // apply: the console is exempt from the REALM-WIDE rule, for #226's
        // reason, and this rule is the console's own, written so that it
        // cannot lock a realm out (`common/admin_device_requirement.ts`).
        deviceRules.push({
          id: options.idBase + ':rule:device-required-admin',
          effect: model.EFFECT.DENY,
          description: 'While the realm requires it of its administrators ' +
                       '(devices.requireCompliantDeviceForAdmin, armed), ' +
                       'refuse a person\'s credential for the ' +
                       'administrative surface — the console, an admin:* ' +
                       'scope — that did not come from their own (or an ' +
                       'application\'s) compliant, uncompromised registered ' +
                       'device, attested as well where ' +
                       'devices.compliantDeviceAttested says so.',
          target: null,
          condition: B.apply(F1 + 'and', [
            deviceIs(DEVICE_ATTRIBUTE.REQUIREMENT, 'compliant-admin'),
            deviceTrue(DEVICE_ATTRIBUTE.ADMIN_SURFACE),
            not(compliantDevice)]),
          obligations: deviceObligation('admin-not-compliant'), advice: []
        });
      }

      // -------------------------------------------------------------------
      // THE SCOPE RULES (#304). Targeted at action-id `issue-scope`, so no
      // other question reaches them and they reach no other question. A
      // Deny DROPS a scope its resource gates when none of the roles the
      // subject holds is one that authorizes it; a Permit KEEPS everything
      // else. Both carry the verdict obligation (see SCOPE_ATTRIBUTE). The
      // role rule below has no target and would also Permit a scope
      // question that names no required role — which is why this document
      // is ordered-deny-overrides whenever these rules are in it.
      // -------------------------------------------------------------------
      const scopeTarget = B.targetOf([[
        B.match(F1 + 'string-equal', B.value(TYPE.STRING,
                                             SCOPE_ATTRIBUTE.ACTION),
                B.designator(model.CATEGORY.ACTION,
                             model.ATTRIBUTE.ACTION_ID, TYPE.STRING))]]);
      const verdict = function (on: string, value: string,
                                code: string): any[] {
        log.debug("Entering verdict().");
        const assignments = [{ attributeId: SCOPE_ATTRIBUTE.VERDICT,
          category: null, issuer: null,
          expression: B.value(TYPE.STRING, value) }];
        if (code) {
          assignments.push({ attributeId: SCOPE_ATTRIBUTE.CODE,
            category: null, issuer: null,
            expression: B.value(TYPE.STRING, code) });
        }
        log.debug("Leaving verdict().");
        return [{ id: SCOPE_ATTRIBUTE.OBLIGATION, on: on,
                  assignments: assignments }];
      };
      // THE FACT TESTS. `fact()` is true only when the fact is PRESENT with
      // that value — `boolean-is-in` over an empty bag is false — so a rule
      // never fires on a question that did not carry its facts.
      const fact = function (category: string, id: string,
                             value: boolean): any {
        log.debug("Entering fact().");
        log.debug("Leaving fact().");
        return B.apply(F1 + 'boolean-is-in', [
          B.value(TYPE.BOOLEAN, value ? 'true' : 'false'),
          B.designator(category, id, TYPE.BOOLEAN)]);
      };
      const R = model.CATEGORY.RESOURCE;
      const stringIs = function (category: string, id: string,
                                 value: string): any {
        log.debug("Entering stringIs().");
        log.debug("Leaving stringIs().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, value),
          B.designator(category, id, TYPE.STRING)]);
      };
      const inProduct = stringIs(model.CATEGORY.ENVIRONMENT,
                                 xacmlRequest.VOCABULARY.MODE, 'product');
      const atStage = function (stage: string): any {
        log.debug("Entering atStage().");
        log.debug("Leaving atStage().");
        return stringIs(model.CATEGORY.ENVIRONMENT,
                        xacmlRequest.VOCABULARY.SCOPE_STAGE, stage);
      };
      // The grant the question is for (#549), told apart where a rule
      // differs for an RFC 8693 token exchange.
      const isTokenExchange = stringIs(model.CATEGORY.ENVIRONMENT,
        xacmlRequest.VOCABULARY.GRANT_TYPE,
        'urn:ietf:params:oauth:grant-type:token-exchange');
      const isClientCredentials = stringIs(model.CATEGORY.ENVIRONMENT,
        xacmlRequest.VOCABULARY.GRANT_TYPE, 'client_credentials');
      const settingOn = function (key: string): any {
        log.debug("Entering settingOn().");
        log.debug("Leaving settingOn().");
        return fact(model.CATEGORY.ENVIRONMENT,
                    xacmlRequest.VOCABULARY.SETTING_PREFIX + key, true);
      };
      const and = function (args: any[]): any {
        log.debug("Entering and().");
        log.debug("Leaving and().");
        return B.apply(F1 + 'and', args);
      };
      // -------------------------------------------------------------------
      // THE PROTOCOL-DECLARATION RULE (2026-10-01). In product mode, refuse
      // an issuance whose protocol families and the application's declared
      // ones share no member — and only when BOTH bags hold something: an
      // application declared for nothing, and a question that names no
      // family (a session), are not about a declaration. After the device
      // rules and before risk, so its obligation is the first Deny read and
      // a refusal here is never turned into a step-up.
      // -------------------------------------------------------------------
      const holdsSome = function (category: string, id: string): any {
        log.debug("Entering holdsSome().");
        log.debug("Leaving holdsSome().");
        return B.apply(F1 + 'integer-greater-than', [
          B.apply(F1 + 'string-bag-size', [
            B.designator(category, id, TYPE.STRING)]),
          B.value(TYPE.INTEGER, '0')]);
      };
      const protocolRules: any[] = decideProtocols ? [{
        id: options.idBase + ':rule:protocol-not-declared',
        effect: model.EFFECT.DENY,
        description: 'In product mode, refuse an issuance to an ' +
                     'application through a protocol family it is not ' +
                     'declared for (appAllowedProtocol). An application ' +
                     'declared for nothing is not refused.',
        target: null,
        condition: and([
          inProduct,
          holdsSome(R, PROTOCOL_ATTRIBUTE.DECLARED),
          holdsSome(model.CATEGORY.ENVIRONMENT, PROTOCOL_ATTRIBUTE.FAMILY),
          not(B.apply(F1 + 'string-at-least-one-member-of', [
            B.designator(model.CATEGORY.ENVIRONMENT,
                         PROTOCOL_ATTRIBUTE.FAMILY, TYPE.STRING),
            B.designator(R, PROTOCOL_ATTRIBUTE.DECLARED, TYPE.STRING)]))]),
        obligations: [{ id: PROTOCOL_ATTRIBUTE.OBLIGATION,
                        on: model.EFFECT.DENY, assignments: [] }],
        advice: []
      }] : [];
      // -------------------------------------------------------------------
      // THE SIGN-IN MECHANISM RULE (#457). Deny a browser issuance to an
      // application that lists the mechanisms it allows when the person's
      // authentication satisfies none of them — in both modes, and only
      // when the allowed bag holds something, which the PEP sends only for
      // such an application. Its obligation is a RE-PROMPT, not a refusal:
      // the door sends the person to sign in again with one of the allowed
      // mechanisms. After the protocol rule, whose refusal is final, and
      // before risk, so a session on the wrong mechanism is re-prompted for
      // the right one before it is assessed for a factor.
      // -------------------------------------------------------------------
      const mechanismRules: any[] = decideMechanisms ? [{
        id: options.idBase + ':rule:authn-mechanism',
        effect: model.EFFECT.DENY,
        description: 'Ask a person to sign in again when their ' +
                     'authentication used none of the mechanisms the ' +
                     'application allows (the first factors of the ' +
                     'authentication policy it names, appAuthnPolicy). A ' +
                     'policy that lists none allows every one.',
        target: null,
        condition: and([
          holdsSome(model.CATEGORY.ENVIRONMENT,
                    AUTHN_ATTRIBUTE.ALLOWED_MECHANISM),
          not(B.apply(F1 + 'string-at-least-one-member-of', [
            B.designator(model.CATEGORY.ENVIRONMENT,
                         AUTHN_ATTRIBUTE.MECHANISM, TYPE.STRING),
            B.designator(model.CATEGORY.ENVIRONMENT,
                         AUTHN_ATTRIBUTE.ALLOWED_MECHANISM, TYPE.STRING)]))]),
        obligations: [{ id: AUTHN_ATTRIBUTE.MECHANISM_OBLIGATION,
                        on: model.EFFECT.DENY, assignments: [] }],
        advice: []
      }] : [];
      // -------------------------------------------------------------------
      // THE SECOND-FACTOR RULE (#475), the sign-in mechanism rule's
      // companion and in the same place for the same reasons. Deny a browser
      // issuance to an application that lists the second factors it allows
      // when the person's authentication gave a second factor and none of
      // them is listed. The PEP sends the given bag only when it holds
      // something — the list says which second factors, never whether one
      // is needed (rcbj) — and the rule asks for both bags anyway, so a
      // request built some other way cannot turn "no second factor" into a
      // deny. Its obligation is a RE-PROMPT.
      // -------------------------------------------------------------------
      const mfaRules: any[] = decideMfa ? [{
        id: options.idBase + ':rule:mfa-mechanism',
        effect: model.EFFECT.DENY,
        description: 'Ask a person to sign in again when their ' +
                     'authentication gave a second factor and none of the ' +
                     'ones the application allows (the second factors of ' +
                     'the authentication policy it names, appAuthnPolicy). ' +
                     'A policy that lists none leaves the realm\'s.',
        target: null,
        condition: and([
          holdsSome(model.CATEGORY.ENVIRONMENT,
                    AUTHN_ATTRIBUTE.ALLOWED_MFA_MECHANISM),
          holdsSome(model.CATEGORY.ENVIRONMENT,
                    AUTHN_ATTRIBUTE.MFA_MECHANISM),
          not(B.apply(F1 + 'string-at-least-one-member-of', [
            B.designator(model.CATEGORY.ENVIRONMENT,
                         AUTHN_ATTRIBUTE.MFA_MECHANISM, TYPE.STRING),
            B.designator(model.CATEGORY.ENVIRONMENT,
                         AUTHN_ATTRIBUTE.ALLOWED_MFA_MECHANISM,
                         TYPE.STRING)]))]),
        obligations: [{ id: AUTHN_ATTRIBUTE.MFA_MECHANISM_OBLIGATION,
                        on: model.EFFECT.DENY, assignments: [] }],
        advice: []
      }] : [];
      // ONE RULE PER STAGE for the refusals #110 makes: an endpoint still
      // talking to the client REFUSES (`request`), and the backstop every
      // grant mints through DROPS (`mint`) — today's two answers, now each
      // written as a rule. The same code at both: the narrowing's own audit
      // code (STS-OAUTH-0579) is the caller's.
      const staged = function (id: string, description: string,
                               condition: any, code: string): any[] {
        log.debug("Entering staged().");
        log.debug("Leaving staged().");
        return [
          { id: options.idBase + ':rule:' + id + '-refused',
            effect: model.EFFECT.DENY,
            description: description + ' Refused where the request is ' +
                         'still being answered.',
            target: scopeTarget,
            condition: and([atStage('request'), condition]),
            obligations: verdict(model.EFFECT.DENY, 'refuse', code),
            advice: [] },
          { id: options.idBase + ':rule:' + id + '-dropped',
            effect: model.EFFECT.DENY,
            description: description + ' Dropped at the backstop every ' +
                         'grant mints through.',
            target: scopeTarget,
            condition: and([atStage('mint'), condition]),
            obligations: verdict(model.EFFECT.DENY, 'drop', code),
            advice: [] }];
      };
      const detailTarget = B.targetOf([[
        B.match(F1 + 'string-equal', B.value(TYPE.STRING,
                                             SCOPE_ATTRIBUTE.DETAIL_ACTION),
                B.designator(model.CATEGORY.ACTION,
                             model.ATTRIBUTE.ACTION_ID, TYPE.STRING))]]);
      const IA = ISSUANCE_ATTRIBUTE;
      const scopeRules: any[] = decideScopes ? [].concat(
        // device_sso (#130): only a client whose Native SSO is enabled.
        staged('native-sso-not-enabled', 'The device_sso scope, for a ' +
               'client whose Native SSO is not enabled (#130).',
               and([fact(R, IA.SCOPE_DEVICE_SSO, true),
                    fact(model.CATEGORY.ACCESS_SUBJECT, IA.CLIENT_NATIVE_SSO,
                         false)]), 'STS-OAUTH-0624'),
        // #110: this service's protected scopes, in BOTH modes.
        staged('protected-undeclared', 'One of this service\'s protected ' +
               'scopes the client does not declare (#110), in both modes.',
               and([fact(R, IA.SCOPE_PROTECTED, true),
                    fact(R, IA.SCOPE_DECLARED, false)]), 'STS-OAUTH-0577'),
        // #110: every other scope, in PRODUCT, unless declared, naming
        // another party, or in the default set of a client declaring none.
        staged('undeclared', 'Any other scope the client does not declare, ' +
               'in product mode — unless it names another application or ' +
               'permission, or the client declares nothing and it is in ' +
               'the default set (#110).',
               and([inProduct,
                    fact(R, IA.SCOPE_PROTECTED, false),
                    fact(R, IA.SCOPE_DEVICE_SSO, false),
                    fact(R, IA.SCOPE_NAMES_PARTY, false),
                    fact(R, IA.SCOPE_DECLARED, false),
                    B.apply(F1 + 'not', [and([
                      fact(model.CATEGORY.ACCESS_SUBJECT,
                           IA.CLIENT_HAS_DECLARATION, false),
                      fact(R, IA.SCOPE_IN_DEFAULTS, true)])])]),
               'STS-OAUTH-0578'),
        // A delegated permission the client was not granted: refused where
        // enforced — product always, development with the setting (#110).
        // NOT for a token exchange (#549): there the exchange stage decides
        // a delegated permission, and drops rather than refuses (below).
        [{ id: options.idBase + ':rule:permission-not-granted',
           effect: model.EFFECT.DENY,
           description: 'A delegated permission the client has not been ' +
                        'granted (oauthDelegatedPermission), in product ' +
                        'mode or with oauth2.delegatedPermissionsEnforced. ' +
                        'A token exchange is decided at its own stage.',
           target: scopeTarget,
           condition: and([atStage('request'),
             fact(R, IA.SCOPE_DELEGATED, true),
             fact(R, IA.SCOPE_GRANTED, false),
             B.apply(F1 + 'not', [isTokenExchange]),
             // #551: a delegated grant needs a person; client_credentials
             // has none, and its permissions are decided by role below.
             B.apply(F1 + 'not', [isClientCredentials]),
             B.apply(F1 + 'or', [inProduct,
               settingOn('oauth2.delegatedPermissionsEnforced')])]),
           obligations: verdict(model.EFFECT.DENY, 'refuse',
                                'STS-OAUTH-0155'),
           advice: [] }],
        // #108, in policy since #186: an exchange may narrow what the
        // subject token granted, never widen it — in product; development
        // issues and the endpoint logs it. A DELEGATED PERMISSION IS NOT
        // JUDGED HERE (#549): its one test is whether the caller holds it
        // (the next rule), so a permission the subject token did not carry
        // may be added by a caller it was delegated to. A question that
        // does not say whether a scope is a permission is judged here as
        // before.
        [{ id: options.idBase + ':rule:exchange-widens-scope',
           effect: model.EFFECT.DENY,
           description: 'A token exchange asking for a scope the verified ' +
                        'subject token does not carry, in product mode ' +
                        '(RFC 8693 leaves the scope to the server; this ' +
                        'one narrows and never widens). A delegated ' +
                        'permission is judged by the next rule instead.',
           target: scopeTarget,
           condition: and([atStage('exchange'), inProduct,
             fact(R, IA.SUBJECT_TOKEN_HAS_SCOPE, true),
             fact(R, IA.SCOPE_IN_SUBJECT_TOKEN, false),
             B.apply(F1 + 'not', [fact(R, IA.SCOPE_DELEGATED, true)])]),
           obligations: verdict(model.EFFECT.DENY, 'refuse',
                                'STS-OAUTH-0621'),
           advice: [] }],
        // #549: a delegated permission asked for in a token exchange is
        // issued only to a caller that holds it (oauthDelegatedPermission),
        // whether or not the subject token carried it — and one the caller
        // does not hold is DROPPED, in EVERY mode (rcbj, 2026-10-10). The
        // rest of the request is honoured: RFC 6749 section 3.3 lets the
        // server issue a narrower scope than was asked.
        [{ id: options.idBase + ':rule:exchange-permission-not-delegated',
           effect: model.EFFECT.DENY,
           description: 'Drop, in a token exchange, a delegated permission ' +
                        'the calling client has not been granted ' +
                        '(oauthDelegatedPermission), in every mode (#549).',
           target: scopeTarget,
           condition: and([atStage('exchange'),
             fact(R, IA.SCOPE_DELEGATED, true),
             fact(R, IA.SCOPE_GRANTED, false)]),
           obligations: verdict(model.EFFECT.DENY, 'drop',
                                'STS-OAUTH-0954'),
           advice: [] }],
        // #303/#304: a scope its resource gates by role.
        [{
          id: options.idBase + ':rule:scope-not-authorized',
          effect: model.EFFECT.DENY,
          description: 'Drop a requested scope its resource application ' +
                       'gates by role (#303) when no role the subject holds ' +
                       'authorizes it.',
          target: scopeTarget,
          condition: and([
            fact(R, IA.SCOPE_GATED, true),
            B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
              { kind: 'function', functionId: F1 + 'string-equal' },
              B.designator(model.CATEGORY.ACCESS_SUBJECT, IA.ROLE,
                           TYPE.STRING),
              B.designator(R, IA.AUTHORIZING_ROLE, TYPE.STRING)])])]),
          obligations: verdict(model.EFFECT.DENY, 'drop', 'STS-ADMIN-0821'),
          advice: []
        }],
        // #551: an APPLICATION's permission comes from a role. A permission
        // asked for by an application subject is dropped unless a role it
        // holds authorizes it (rolePermission), whether or not the resource
        // gates it — `oauthDelegatedPermission` authorizes a permission only
        // on a person's behalf. In every mode.
        [{
          id: options.idBase + ':rule:application-permission-not-authorized',
          effect: model.EFFECT.DENY,
          description: 'Drop an application permission asked for by an ' +
                       'application subject (client_credentials) when no ' +
                       'role it holds authorizes it — a delegated ' +
                       'permission needs a person (#551).',
          target: scopeTarget,
          condition: and([
            fact(R, IA.SCOPE_APPLICATION_PERMISSION, true),
            B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
              { kind: 'function', functionId: F1 + 'string-equal' },
              B.designator(model.CATEGORY.ACCESS_SUBJECT, IA.ROLE,
                           TYPE.STRING),
              B.designator(R, IA.AUTHORIZING_ROLE, TYPE.STRING)])])]),
          obligations: verdict(model.EFFECT.DENY, 'drop', 'STS-OAUTH-0957'),
          advice: []
        }],
        // Consent (#305): a scope the person has not agreed to, where the
        // realm requires consent — the screen asks.
        [{ id: options.idBase + ':rule:consent-outstanding',
           effect: model.EFFECT.DENY,
           description: 'A scope the person has not consented to (and no ' +
                        'global consent covers), while consent is required.',
           target: scopeTarget,
           condition: and([atStage('consent'),
             fact(R, IA.SCOPE_CONSENTED, false),
             fact(model.CATEGORY.ENVIRONMENT, IA.CONSENT_REQUIRED, true)]),
           obligations: verdict(model.EFFECT.DENY, 'consent', ''),
           advice: [] }],
        [{
          id: options.idBase + ':rule:scope-kept',
          effect: model.EFFECT.PERMIT,
          description: 'Keep every other requested scope.',
          target: scopeTarget,
          condition: null,
          obligations: verdict(model.EFFECT.PERMIT, 'keep', ''),
          advice: []
        }],
        // RFC 9396 (#305): the two authorization questions about a detail's
        // type — the client registered types and not this one (section 10),
        // or this authorization server publishes a list without it.
        [{ id: options.idBase + ':rule:detail-type-not-registered',
           effect: model.EFFECT.DENY,
           description: 'An authorization detail of a type the client did ' +
                        'not register (RFC 9396 section 10).',
           target: detailTarget,
           condition: and([fact(R, IA.CLIENT_HAS_DETAIL_TYPES, true),
                           fact(R, IA.DETAIL_TYPE_REGISTERED, false)]),
           obligations: verdict(model.EFFECT.DENY, 'refuse',
                                'STS-OAUTH-0454'),
           advice: [] },
         { id: options.idBase + ':rule:detail-type-not-published',
           effect: model.EFFECT.DENY,
           description: 'An authorization detail of a type this ' +
                        'authorization server does not publish.',
           target: detailTarget,
           condition: and([fact(R, IA.SERVER_HAS_DETAIL_TYPES, true),
                           fact(R, IA.DETAIL_TYPE_PUBLISHED, false)]),
           obligations: verdict(model.EFFECT.DENY, 'refuse',
                                'STS-OAUTH-0455'),
           advice: [] },
         { id: options.idBase + ':rule:detail-kept',
           effect: model.EFFECT.PERMIT,
           description: 'Keep every other authorization detail.',
           target: detailTarget,
           condition: null,
           obligations: verdict(model.EFFECT.PERMIT, 'keep', ''),
           advice: [] }]) : [];

      // -------------------------------------------------------------------
      // THE GNAP RIGHT RULES (#432 phase 3), targeted at `issue-gnap-right`,
      // so no other question reaches them and they reach no other question.
      // They RE-EXPRESS what `gnap_grants.ts` decided in code before #432 —
      // the bearer flag (section 2.1.1), this service's protected scopes
      // (#110), gnapAllowedAccess, an unknown reference — and add the
      // access-type catalogue's: an uncatalogued type in product mode, a
      // type refusing a bearer token, a type's maximum lifetime. The Denies
      // in the order the code asked them, so the refusal a client hears is
      // the one it heard; then the two Permits, whose obligations the reader
      // merges. A fact absent from the question makes its rule inapplicable
      // (`fact()` over an empty bag), so a realm's rule may read any fact
      // and the built-in ones never fire on what nobody sent.
      // -------------------------------------------------------------------
      const GR = GNAP_RIGHT_ATTRIBUTE;
      const GV = xacmlRequest.VOCABULARY;
      const gnapTarget = B.targetOf([[
        B.match(F1 + 'string-equal', B.value(TYPE.STRING, GR.ACTION),
                B.designator(model.CATEGORY.ACTION,
                             model.ATTRIBUTE.ACTION_ID, TYPE.STRING))]]);
      const rightVerdict = function (on: string, value: string,
                                     code: string, extra?: any[]): any[] {
        log.debug("Entering rightVerdict().");
        const assignments: any[] = [{ attributeId: GR.VERDICT,
          category: null, issuer: null,
          expression: B.value(TYPE.STRING, value) }];
        if (code) {
          assignments.push({ attributeId: GR.CODE, category: null,
            issuer: null, expression: B.value(TYPE.STRING, code) });
        }
        (extra || []).forEach(function (one: any): void {
          assignments.push(one);
        });
        log.debug("Leaving rightVerdict().");
        return [{ id: GR.OBLIGATION, on: on, assignments: assignments }];
      };
      const gnapRefusal = function (id: string, description: string,
                                    condition: any, code: string): any {
        log.debug("Entering gnapRefusal().");
        log.debug("Leaving gnapRefusal().");
        return { id: options.idBase + ':rule:' + id, effect: model.EFFECT.DENY,
                 description: description, target: gnapTarget,
                 condition: condition,
                 obligations: rightVerdict(model.EFFECT.DENY, 'refuse', code),
                 advice: [] };
      };
      // A Permit that keeps the right and states who must be asked (#432
      // phase 6).
      const gnapInteraction = function (id: string, description: string,
                                        condition: any, value: string): any {
        log.debug("Entering gnapInteraction().");
        log.debug("Leaving gnapInteraction().");
        return { id: options.idBase + ':rule:' + id,
                 effect: model.EFFECT.PERMIT,
                 description: description, target: gnapTarget,
                 condition: condition,
                 obligations: rightVerdict(model.EFFECT.PERMIT, 'keep', '', [
                   { attributeId: GR.INTERACTION, category: null,
                     issuer: null,
                     expression: B.value(TYPE.STRING, value) }]),
                 advice: [] };
      };
      const GA = model.CATEGORY.ACTION;
      const GS = model.CATEGORY.ACCESS_SUBJECT;
      const GE = model.CATEGORY.ENVIRONMENT;
      const gnapRightRules: any[] = decideGnapRights ? [
        gnapRefusal('gnap-bearer-refused', 'A bearer token (RFC 9635 ' +
          'section 2.1.1) where the realm (gnap.bearerTokens) or the ' +
          'client (gnapBearerTokens) refuses one.',
          and([fact(GA, GV.GNAP_TOKEN_BEARER, true),
               B.apply(F1 + 'or', [
                 fact(GE, GV.SETTING_PREFIX + 'gnap.bearerTokens', false),
                 fact(GS, GV.GNAP_CLIENT_BEARER_REFUSED, true)])]),
          'STS-GNAP-0111'),
        gnapRefusal('gnap-protected-undeclared', 'A right that is one of ' +
          'this service\'s protected scopes (#110), for a client whose ' +
          'entry does not declare it in oauthAllowedScope — in both modes.',
          and([fact(R, GV.GNAP_PROTECTED, true),
               fact(R, GV.GNAP_PROTECTED_DECLARED, false)]),
          'STS-GNAP-0719'),
        gnapRefusal('gnap-right-not-listed', 'A right the client\'s ' +
          'gnapAllowedAccess does not list, where it lists any.',
          and([fact(GS, GV.GNAP_CLIENT_HAS_ALLOWED_ACCESS, true),
               fact(R, GV.GNAP_RIGHT_LISTED, false)]),
          'STS-GNAP-0112'),
        gnapRefusal('gnap-reference-unknown', 'A reference string (RFC ' +
          '9635 section 8.1) that names no registered resource set, where ' +
          'gnap.unknownAccessReferences refuses one and the client\'s ' +
          'gnapAllowedAccess does not list it.',
          and([stringIs(R, GV.GNAP_RIGHT_KIND, 'reference'),
               fact(R, GV.GNAP_REFERENCE_REGISTERED, false),
               stringIs(GE, GV.SETTING_PREFIX + 'gnap.unknownAccessReferences',
                        'refuse'),
               fact(R, GV.GNAP_RIGHT_LISTED, false)]),
          'STS-GNAP-0112'),
        gnapRefusal('gnap-type-not-catalogued', 'In product mode, a right ' +
          'of a type the access-type catalogue does not declare (no ' +
          'resource application\'s oauthAuthorizationDetailsType names ' +
          'it).',
          and([inProduct, stringIs(R, GV.GNAP_RIGHT_KIND, 'object'),
               fact(R, GV.GNAP_CATALOGUED, false)]),
          'STS-GNAP-0810'),
        gnapRefusal('gnap-type-bearer-refused', 'A bearer token carrying a ' +
          'right of a type the catalogue declares bearer: false.',
          and([fact(GA, GV.GNAP_TOKEN_BEARER, true),
               fact(R, GV.GNAP_TYPE_BEARER, false)]),
          'STS-GNAP-0811'),
        // #432 PHASE 5: THE RESOURCE OWNER. A right naming an identifier the
        // resource server says somebody owns is granted only to that owner
        // (or a member of that group) — RFC 9635 section 1.4 — at whichever
        // stage the person is known: on the approval page, for a client
        // that skips it with a verified assertion, for a derivation, and at
        // issue. A realm's own policy may allow a delegate; this rule is
        // what applies where it says nothing. And a resource server that
        // declared an owner lookup and could not answer it has said the
        // identifier HAS an owner: not knowing which is not permission.
        gnapRefusal('gnap-owner-unresolved', 'A right naming an ' +
          'identifier whose resource server declares an owner lookup ' +
          '(gnapOwnerLookupUri) that could not be answered.',
          fact(R, GV.GNAP_OWNER_UNRESOLVED, true),
          'STS-GNAP-0863'),
        gnapRefusal('gnap-owner-mismatch', 'A right naming an identifier ' +
          'whose owner — on a registered resource set, or by the resource ' +
          'server\'s lookup — is not the person the grant is for, nor a ' +
          'group they are a member of.',
          and([fact(R, GV.GNAP_OWNER_KNOWN, true),
               fact(R, GV.GNAP_OWNER_MATCHES, false)]),
          'STS-GNAP-0861'),
        // -----------------------------------------------------------------
        // #432 PHASE 6: WHO MUST BE ASKED, AND HOW STRONGLY SIGNED IN. The
        // catalogue's `interaction`, `consentActions` and `acr`, until then
        // facts nothing read, as Permits whose obligations the engine
        // honours (`gnap_rights.ts` aggregates them, `gnap_grants.ts` acts
        // on them). A realm tightens any of them with a rule of its own —
        // `always` for a client class, an acr for an action — and the
        // reader keeps the most demanding answer.
        // -----------------------------------------------------------------
        gnapInteraction('gnap-type-interaction-never', 'A right of a type ' +
          'the catalogue declares interaction: never — a machine-to-machine ' +
          'API nobody approves — may be issued with nobody asked.',
          stringIs(R, GV.GNAP_TYPE_INTERACTION, 'never'), 'none'),
        gnapInteraction('gnap-type-interaction-always', 'A right of a type ' +
          'the catalogue declares interaction: always: its resource owner ' +
          'sees the approval page every time — no client skips it and no ' +
          'remembered approval stands in for it.',
          stringIs(R, GV.GNAP_TYPE_INTERACTION, 'always'), 'always'),
        gnapInteraction('gnap-type-consent-action', 'A right naming an ' +
          'action the catalogue lists in consentActions — or naming no ' +
          'actions, which is every action — needs its resource owner, as ' +
          'interaction: always does.',
          and([B.apply(F1 + 'integer-greater-than', [
                 B.apply(F1 + 'string-bag-size', [
                   B.designator(R, GV.GNAP_TYPE_CONSENT_ACTION,
                                TYPE.STRING)]),
                 B.value(TYPE.INTEGER, '0')]),
               B.apply(F1 + 'or', [
                 B.apply(F1 + 'string-at-least-one-member-of', [
                   B.designator(R, GV.GNAP_RIGHT_ACTION, TYPE.STRING),
                   B.designator(R, GV.GNAP_TYPE_CONSENT_ACTION,
                                TYPE.STRING)]),
                 B.apply(F1 + 'integer-equal', [
                   B.apply(F1 + 'string-bag-size', [
                     B.designator(R, GV.GNAP_RIGHT_ACTION, TYPE.STRING)]),
                   B.value(TYPE.INTEGER, '0')])])]),
          'always'),
        { id: options.idBase + ':rule:gnap-type-acr',
          effect: model.EFFECT.PERMIT,
          description: 'A right of a type the catalogue declares an acr ' +
                       'for: the session that approves it must meet that ' +
                       'level (RFC 9470), and nothing is issued without ' +
                       'one.',
          target: gnapTarget,
          condition: B.apply(F1 + 'integer-greater-than', [
            B.apply(F1 + 'string-bag-size', [
              B.designator(R, GV.GNAP_TYPE_ACR, TYPE.STRING)]),
            B.value(TYPE.INTEGER, '0')]),
          obligations: rightVerdict(model.EFFECT.PERMIT, 'keep', '', [
            { attributeId: GR.REQUIRED_ACR, category: null, issuer: null,
              expression: B.designator(R, GV.GNAP_TYPE_ACR, TYPE.STRING) }]),
          advice: [] },
        { id: options.idBase + ':rule:gnap-type-lifetime',
          effect: model.EFFECT.PERMIT,
          description: 'A right of a type the catalogue declares a ' +
                       'maxLifetimeS for: the token carrying it lives no ' +
                       'longer.',
          target: gnapTarget,
          condition: B.apply(F1 + 'integer-greater-than', [
            B.apply(F1 + 'integer-bag-size', [
              B.designator(R, GV.GNAP_TYPE_MAX_LIFETIME, TYPE.INTEGER)]),
            B.value(TYPE.INTEGER, '0')]),
          obligations: rightVerdict(model.EFFECT.PERMIT, 'keep', '', [
            { attributeId: GR.MAX_LIFETIME, category: null, issuer: null,
              expression: B.designator(R, GV.GNAP_TYPE_MAX_LIFETIME,
                                       TYPE.INTEGER) }]),
          advice: [] },
        { id: options.idBase + ':rule:gnap-right-kept',
          effect: model.EFFECT.PERMIT,
          description: 'Keep every other GNAP access right.',
          target: gnapTarget,
          condition: null,
          obligations: rightVerdict(model.EFFECT.PERMIT, 'keep', ''),
          advice: [] }] : [];

      // -------------------------------------------------------------------
      // THE TRANSFER RULES (#98 D4). Targeted at the two action-ids, so no
      // issuance question reaches them and they reach no other question —
      // and every rule above that has no target reads a fact a transfer
      // question never carries (a device requirement, a risk level, a
      // credential kind), so none of them fires on one. THE STRICT DEFAULT:
      // a session is held away from home only in the same jurisdiction or
      // where the realm LISTS the transfer; a request is refused only under
      // a hard geofence, for a transfer the realm does not list. "The same
      // jurisdiction" is the two bags sharing a member, which is false when
      // either fact is absent — an unknown jurisdiction is never home.
      // -------------------------------------------------------------------
      const TA = TRANSFER_ATTRIBUTE;
      const actionIs = function (action: string): any {
        log.debug("Entering actionIs().");
        log.debug("Leaving actionIs().");
        return B.targetOf([[
          B.match(F1 + 'string-equal', B.value(TYPE.STRING, action),
                  B.designator(model.CATEGORY.ACTION,
                               model.ATTRIBUTE.ACTION_ID, TYPE.STRING))]]);
      };
      const transferVerdict = function (on: string, value: string): any[] {
        log.debug("Entering transferVerdict().");
        log.debug("Leaving transferVerdict().");
        return [{ id: TA.OBLIGATION, on: on,
                  assignments: [{ attributeId: TA.VERDICT, category: null,
                                  issuer: null,
                                  expression: B.value(TYPE.STRING, value) }] }];
      };
      const sameJurisdiction = B.apply(F3 + 'any-of-any', [
        { kind: 'function', functionId: F1 + 'string-equal' },
        B.designator(model.CATEGORY.ACCESS_SUBJECT, TA.HOME_JURISDICTION,
                     TYPE.STRING),
        B.designator(env, TA.SERVING_JURISDICTION, TYPE.STRING)]);
      const unlistedTransfer = and([
        not(sameJurisdiction),
        not(fact(env, TA.TRANSFER_LISTED, true))]);
      const transferRules: any[] = decideTransfers ? [
        { id: options.idBase + ':rule:transfer-hold-relayed',
          effect: model.EFFECT.DENY,
          description: 'Do not hold a session away from its subject\'s ' +
                       'home jurisdiction unless the realm lists the ' +
                       'transfer (cells.permittedTransfers): the visiting ' +
                       'cell relays every request home instead (#98 D4).',
          target: actionIs(TA.HOLD_ACTION),
          condition: unlistedTransfer,
          obligations: transferVerdict(model.EFFECT.DENY, 'relay'),
          advice: [] },
        { id: options.idBase + ':rule:transfer-hold-kept',
          effect: model.EFFECT.PERMIT,
          description: 'Hold the session here: the same jurisdiction, or a ' +
                       'transfer the realm lists.',
          target: actionIs(TA.HOLD_ACTION),
          condition: null,
          obligations: transferVerdict(model.EFFECT.PERMIT, 'hold'),
          advice: [] },
        { id: options.idBase + ':rule:transfer-serve-geofenced',
          effect: model.EFFECT.DENY,
          description: 'Under a hard geofence (cells.hardGeofence), refuse ' +
                       'to serve — even by relaying — a request about a ' +
                       'subject homed in another jurisdiction, unless the ' +
                       'realm lists the transfer.',
          target: actionIs(TA.SERVE_ACTION),
          condition: and([fact(env, TA.HARD_GEOFENCE, true),
                          unlistedTransfer]),
          obligations: transferVerdict(model.EFFECT.DENY, 'refuse'),
          advice: [] },
        { id: options.idBase + ':rule:transfer-serve-kept',
          effect: model.EFFECT.PERMIT,
          description: 'Serve every other request, relaying it home where ' +
                       'the subject is homed elsewhere.',
          target: actionIs(TA.SERVE_ACTION),
          condition: null,
          obligations: transferVerdict(model.EFFECT.PERMIT, 'serve'),
          advice: [] },
        { id: options.idBase + ':rule:transfer-release-withheld',
          effect: model.EFFECT.DENY,
          description: 'Do not release personal data of people homed in ' +
                       'one jurisdiction to a reader at a cell in another ' +
                       'unless the realm lists the transfer — the same list ' +
                       'a held session is decided on (#98 D11).',
          target: actionIs(TA.RELEASE_ACTION),
          condition: unlistedTransfer,
          obligations: transferVerdict(model.EFFECT.DENY, 'withhold'),
          advice: [] },
        { id: options.idBase + ':rule:transfer-release-kept',
          effect: model.EFFECT.PERMIT,
          description: 'Release them: the same jurisdiction, or a transfer ' +
                       'the realm lists.',
          target: actionIs(TA.RELEASE_ACTION),
          condition: null,
          obligations: transferVerdict(model.EFFECT.PERMIT, 'release'),
          advice: [] }] : [];

      // -------------------------------------------------------------------
      // THE PASSKEY QUESTIONS (#536): `register-passkey` and `use-passkey`,
      // each rule targeted at its action-id and firing only on a question
      // that carries its fact group. See PASSKEY_ATTRIBUTE. In the order the
      // passkey policy's refusals were asked as code — backup eligibility,
      // the PIN length, the serial; and at sign-in the attestation rules in
      // signInVerdict()'s order — so the first Deny is the refusal a person
      // was always shown. THE POST-QUANTUM RULE (#718) comes after all of
      // them at each action, so a key refused today for its BE flag or its
      // PIN is refused for that still. Every Deny carries the code and the
      // reason; one Permit per action carries `allow`.
      // -------------------------------------------------------------------
      const PK = PASSKEY_ATTRIBUTE;
      const pkVerdict = function (on: string, value: string, code: string,
                                  reason: string): any[] {
        log.debug("Entering pkVerdict().");
        const text = function (id: string, v: string): any {
          log.debug("Entering text().");
          log.debug("Leaving text().");
          return { attributeId: id, category: null, issuer: null,
                   expression: B.value(TYPE.STRING, v) };
        };
        const assignments = [text(PK.VERDICT, value)];
        if (code) {
          assignments.push(text(PK.CODE, code));
        }
        if (reason) {
          assignments.push(text(PK.REASON, reason));
        }
        log.debug("Leaving pkVerdict().");
        return [{ id: PK.OBLIGATION, on: on, assignments: assignments }];
      };
      const carries = function (group: string): any {
        log.debug("Entering carries().");
        log.debug("Leaving carries().");
        return stringIs(env, PK.FACTS, group);
      };
      const pkSetting = function (row: string): string {
        log.debug("Entering pkSetting().");
        log.debug("Leaving pkSetting().");
        return PK.POLICY_PREFIX + row;
      };
      const sizeIs = function (bagFn: string, bag: any, op: string): any {
        log.debug("Entering sizeIs().");
        log.debug("Leaving sizeIs().");
        return B.apply(F1 + op, [B.apply(F1 + bagFn, [bag]),
                                 B.value(TYPE.INTEGER, '0')]);
      };
      const intBag = function (category: string, id: string): any {
        log.debug("Entering intBag().");
        log.debug("Leaving intBag().");
        return B.designator(category, id, TYPE.INTEGER);
      };
      const strBag = function (category: string, id: string): any {
        log.debug("Entering strBag().");
        log.debug("Leaving strBag().");
        return B.designator(category, id, TYPE.STRING);
      };
      // An integer fact below another: false over an empty bag on either
      // side, so an absent fact never compares.
      const below = function (left: any, right: any): any {
        log.debug("Entering below().");
        log.debug("Leaving below().");
        return B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'integer-less-than' },
          left, right]);
      };
      const anyOf = function (args: any[]): any {
        log.debug("Entering anyOf().");
        log.debug("Leaving anyOf().");
        return B.apply(F1 + 'or', args);
      };
      const R2 = model.CATEGORY.RESOURCE;
      const reportedPin = intBag(R2, PK.MIN_PIN_LENGTH);
      const aaguidList = strBag(env, PK.ALLOWED_AAGUIDS);
      const requiredRank = intBag(env, PK.REQUIRED_RANK);
      const serialBound = sizeIs('string-bag-size',
                                 strBag(env,
                                        pkSetting('enterpriseSerialAttribute')),
                                 'integer-greater-than');
      // Every setting that demands a TRUSTED statement (webauthn_policy.ts's
      // `demandsTrust`, as a rule): require-trusted, an AAGUID list, a
      // certification level, FIPS, or serials bound to the person.
      const demandsTrust = anyOf([
        stringIs(env, PK.ATTESTATION_POLICY, 'require-trusted'),
        sizeIs('string-bag-size', aaguidList, 'integer-greater-than'),
        sizeIs('integer-bag-size', requiredRank, 'integer-greater-than'),
        fact(env, PK.REQUIRE_FIPS, true),
        serialBound]);
      // The attestation rules apply only while the passkey policy holds
      // sign-ins to them, and only while the attestation policy is not off or
      // something still demands trust — signInVerdict()'s early answer.
      const attestationHeld = and([
        carries('attestation'),
        fact(env, pkSetting('enforceAttestationAtSignIn'), true),
        anyOf([not(stringIs(env, PK.ATTESTATION_POLICY, 'off')),
               demandsTrust])]);
      const levelDemanded = anyOf([
        sizeIs('integer-bag-size', requiredRank, 'integer-greater-than'),
        fact(env, PK.REQUIRE_FIPS, true)]);
      const pkRule = function (action: string, reason: string,
                               description: string, condition: any): any {
        log.debug("Entering pkRule().");
        const stage = action === PK.REGISTER_ACTION ? 'register' : 'use';
        const code = (PK.REASONS[reason] || { register: '', use: '' })[stage];
        log.debug("Leaving pkRule().");
        return { id: options.idBase + ':rule:passkey-' + stage + '-' + reason,
                 effect: model.EFFECT.DENY, description: description,
                 target: actionIs(action), condition: condition,
                 obligations: pkVerdict(model.EFFECT.DENY, 'refuse', code,
                                        reason),
                 advice: [] };
      };
      const backupRule = function (action: string): any {
        log.debug("Entering backupRule().");
        log.debug("Leaving backupRule().");
        return pkRule(action, 'backup-eligible',
          'Refuse a passkey whose authenticator set the backup-eligible ' +
          'flag where the passkey policy takes only device-bound ones ' +
          '(backupEligibility disallow, #528).',
          and([carries('backup-eligible'),
               fact(R2, PK.BACKUP_ELIGIBLE, true),
               stringIs(env, pkSetting('backupEligibility'), 'disallow')]));
      };
      const pinRule = function (action: string): any {
        log.debug("Entering pinRule().");
        log.debug("Leaving pinRule().");
        return pkRule(action, 'pin-length',
          'Refuse a passkey whose reported minimum PIN length is below the ' +
          'passkey policy\'s, or that reported none unless the policy ' +
          'accepts that (enforcePinLength, minPinLength, ' +
          'pinLengthOnlyIfSupported, #529).',
          and([carries('pin-length'),
               fact(env, pkSetting('enforcePinLength'), true),
               anyOf([
                 and([sizeIs('integer-bag-size', reportedPin,
                             'integer-equal'),
                      not(fact(env, pkSetting('pinLengthOnlyIfSupported'),
                               true))]),
                 below(reportedPin,
                       intBag(env, pkSetting('minPinLength')))])]));
      };
      // A PASSKEY WHOSE ALGORITHM IS NOT POST-QUANTUM (#718), where the
      // selected profile's postQuantumRequired names this stage: `sign-in`
      // and `registration-and-sign-in` at use-passkey, the second alone at
      // register-passkey. On the ALGORITHM's fact, never the lane's: an
      // ML-DSA key made with #643's switch off carries no lane and is
      // post-quantum. The fact is always sent with its group, so its
      // absence is not read as "classical"; a question without the group
      // never trips the rule.
      const postQuantumRule = function (action: string): any {
        log.debug("Entering postQuantumRule().");
        const stages = action === PK.REGISTER_ACTION
          ? [stringIs(env, pkSetting('postQuantumRequired'),
                      'registration-and-sign-in')]
          : [stringIs(env, pkSetting('postQuantumRequired'), 'sign-in'),
             stringIs(env, pkSetting('postQuantumRequired'),
                      'registration-and-sign-in')];
        log.debug("Leaving postQuantumRule().");
        return pkRule(action, 'post-quantum',
          'Refuse a passkey whose signature algorithm is not post-quantum ' +
          '(RFC 9964\'s ML-DSA) where the passkey policy requires one ' +
          (action === PK.REGISTER_ACTION ? 'at registration'
                                         : 'at sign-in') +
          ' (postQuantumRequired, #718).',
          and([carries('algorithm'),
               not(fact(R2, PK.POST_QUANTUM, true)),
               stages.length > 1 ? anyOf(stages) : stages[0]]));
      };
      // AN ATTESTATION NOT SIGNED WITH WHAT THE PROFILE'S
      // attestationAlgorithms LISTS (#941), after the post-quantum rule at
      // each action: at register-passkey whenever the list is set, and at
      // use-passkey only while enforceAttestationAtSignIn holds sign-ins to
      // the attestation rules, by what registration recorded. On the one
      // computed fact, ALLOWED, which question() decided and which is
      // always sent with its group; a question without the group never
      // trips it.
      const attestationAlgorithmRule = function (action: string): any {
        log.debug("Entering attestationAlgorithmRule().");
        const listed = sizeIs('string-bag-size',
                              strBag(env, pkSetting('attestationAlgorithms')),
                              'integer-greater-than');
        const held = action === PK.REGISTER_ACTION ? [listed]
          : [listed, fact(env, pkSetting('enforceAttestationAtSignIn'),
                          true)];
        log.debug("Leaving attestationAlgorithmRule().");
        return pkRule(action, 'attestation-algorithm',
          'Refuse a passkey whose attestation is not a trusted one signed, ' +
          'statement and every certificate of its chain, with an ' +
          'algorithm the passkey policy\'s attestationAlgorithms allows ' +
          (action === PK.REGISTER_ACTION
            ? '(#941).'
            : ', while sign-ins are held to the attestation rules (#941).'),
          and([carries('attestation-algorithm')].concat(held).concat([
            not(fact(R2, PK.ATTESTATION_ALGORITHM_ALLOWED, true))])));
      };
      // A PASSKEY WHOSE ALGORITHM THE SELECTED PROFILE DOES NOT OFFER
      // (#940), at register-passkey only, after the attestation-algorithm
      // rule: on the one computed fact, OFFERED, which question() decided
      // from the profile's resolved list. Only where the profile gives its
      // population registration rows of its own (`registrationAlgorithmsFrom`
      // `profile`): under the realm's settings the ceremony's own
      // offered-algorithm check is the rule, as it always was, and a key
      // written by value is not newly refused.
      const profileAlgorithmRule = function (): any {
        log.debug("Entering profileAlgorithmRule().");
        log.debug("Leaving profileAlgorithmRule().");
        return pkRule(PK.REGISTER_ACTION, 'profile-algorithm',
          'Refuse a passkey whose signature algorithm is not one the ' +
          'selected passkey policy profile offers at registration ' +
          '(registrationAlgorithms and registrationMode, #940).',
          and([carries('profile-algorithm'),
               stringIs(env, pkSetting('registrationAlgorithmsFrom'),
                        'profile'),
               not(fact(R2, PK.PROFILE_ALGORITHM_OFFERED, true))]));
      };
      // A CREDPROTECT LEVEL BELOW THE ENFORCED ONE (#1955 P7), at
      // register-passkey only and last there: the level the key reported
      // (1 where it reported none, which question() decided) below the
      // level the profile asks for, while enforceCredProtect holds. The
      // authenticator enforces the level at every later assertion, so
      // there is no use-passkey half.
      const credProtectRule = function (): any {
        log.debug("Entering credProtectRule().");
        log.debug("Leaving credProtectRule().");
        return pkRule(PK.REGISTER_ACTION, 'cred-protect',
          'Refuse a passkey whose authenticator protects its credential at ' +
          'a lower credProtect level (CTAP 2.1 section 12.1) than the ' +
          'passkey policy asks for, while it enforces it (credProtect, ' +
          'enforceCredProtect, #1955).',
          and([carries('cred-protect'),
               fact(env, pkSetting('enforceCredProtect'), true),
               below(intBag(R2, PK.CRED_PROTECT),
                     intBag(env, pkSetting('credProtectLevel')))]));
      };
      const passkeyRules: any[] = decidePasskeys ? [
        backupRule(PK.REGISTER_ACTION),
        pinRule(PK.REGISTER_ACTION),
        pkRule(PK.REGISTER_ACTION, 'serial-missing',
          'Where the passkey policy binds security keys to the serials on ' +
          'the person\'s entry (enterpriseSerialAttribute, #532), refuse a ' +
          'key whose attestation names no serial.',
          and([carries('serial'), serialBound,
               sizeIs('string-bag-size', strBag(R2, PK.SERIAL),
                      'integer-equal')])),
        pkRule(PK.REGISTER_ACTION, 'serial-not-held',
          'And refuse one whose serial is not one of the person\'s.',
          and([carries('serial'), serialBound,
               sizeIs('string-bag-size', strBag(R2, PK.SERIAL),
                      'integer-greater-than'),
               not(fact(R2, PK.SERIAL_HELD, true))])),
        postQuantumRule(PK.REGISTER_ACTION),
        attestationAlgorithmRule(PK.REGISTER_ACTION),
        profileAlgorithmRule(),
        credProtectRule(),
        { id: options.idBase + ':rule:passkey-register-allowed',
          effect: model.EFFECT.PERMIT,
          description: 'Register every other passkey.',
          target: actionIs(PK.REGISTER_ACTION), condition: null,
          obligations: pkVerdict(model.EFFECT.PERMIT, 'allow', '', ''),
          advice: [] },
        backupRule(PK.USE_ACTION),
        pinRule(PK.USE_ACTION),
        pkRule(PK.USE_ACTION, 'attestation-unchecked',
          'While the passkey policy holds sign-ins to the attestation rules ' +
          '(enforceAttestationAtSignIn, #530), refuse a passkey whose model ' +
          'the FIDO Metadata Service could not be asked about: an unchecked ' +
          'key is not a checked one.',
          and([attestationHeld, fact(R2, PK.METADATA_UNCHECKED, true)])),
        pkRule(PK.USE_ACTION, 'attestation-compromised',
          'And one whose model the FIDO Metadata Service now reports ' +
          'compromised.',
          and([attestationHeld, fact(R2, PK.MODEL_COMPROMISED, true)])),
        pkRule(PK.USE_ACTION, 'attestation-untrusted',
          'And one registered without a trusted attestation where a ' +
          'setting demands trust.',
          and([attestationHeld, demandsTrust,
               not(fact(R2, PK.ATTESTATION_TRUSTED, true))])),
        pkRule(PK.USE_ACTION, 'attestation-aaguid',
          'And one whose model is not on webauthn.attestationAllowedAaguids.',
          and([attestationHeld,
               sizeIs('string-bag-size', aaguidList, 'integer-greater-than'),
               not(B.apply(F3 + 'any-of-any', [
                 { kind: 'function', functionId: F1 + 'string-equal' },
                 strBag(R2, PK.AAGUID), aaguidList]))])),
        pkRule(PK.USE_ACTION, 'attestation-unlisted',
          'And one whose model the metadata service does not list, where a ' +
          'certification level or FIPS is required.',
          and([attestationHeld, levelDemanded,
               not(fact(R2, PK.MODEL_LISTED, true))])),
        pkRule(PK.USE_ACTION, 'attestation-level',
          'And one whose model is certified below ' +
          'webauthn.attestationMinCertificationLevel.',
          and([attestationHeld,
               below(intBag(R2, PK.CERTIFICATION_RANK), requiredRank)])),
        pkRule(PK.USE_ACTION, 'attestation-fips',
          'And one whose model holds no FIPS 140 certification where ' +
          'webauthn.attestationRequireFips is on.',
          and([attestationHeld, fact(env, PK.REQUIRE_FIPS, true),
               fact(R2, PK.MODEL_LISTED, true),
               not(fact(R2, PK.FIPS, true))])),
        postQuantumRule(PK.USE_ACTION),
        attestationAlgorithmRule(PK.USE_ACTION),
        { id: options.idBase + ':rule:passkey-use-allowed',
          effect: model.EFFECT.PERMIT,
          description: 'Let every other passkey sign somebody in.',
          target: actionIs(PK.USE_ACTION), condition: null,
          obligations: pkVerdict(model.EFFECT.PERMIT, 'allow', '', ''),
          advice: [] },
        // -----------------------------------------------------------------
        // ACCOUNT RECOVERY NO WEAKER THAN THE PASSKEY IT REPLACES (#724).
        // Both rules need a person who HOLDS a passkey (`covered`): with
        // none there is nothing for a recovery to be weaker than. The
        // self-service rule is first, so under operator-only a recovery
        // code at sign-in is refused rather than limited.
        // -----------------------------------------------------------------
        pkRule(PK.RECOVER_ACTION, 'recovery-self-service',
          'Under recoveryAssurance operator-only, refuse a SELF-SERVICE ' +
          'recovery — the forgot-password request and its link, a ' +
          'recovery code or an emailed code or link at sign-in — for a ' +
          'person who holds a passkey or a PIV card. An operator\'s reset or ' +
          'activation link remains.',
          and([carries('recovery'),
               fact(R2, PK.RECOVERY_COVERED, true),
               fact(R2, PK.RECOVERY_SELF_SERVICE, true),
               stringIs(env, pkSetting('recoveryAssurance'),
                        'operator-only')])),
        pkRule(PK.RECOVER_ACTION, 'recovery-enrol-first',
          'Under recoveryAssurance not-weaker or operator-only, a session ' +
          'for a person who holds a passkey or a PIV card, started after a ' +
          'recovery ' +
          '(one is pending on their entry, or this sign-in is itself a ' +
          'recovery code or an emailed code or link) by anything but a ' +
          'passkey or a PIV card, reaches no application: it is limited ' +
          'to registering a passkey that satisfies the policy.',
          and([carries('recovery'),
               stringIs(R2, PK.RECOVERY_AT, 'session'),
               fact(R2, PK.RECOVERY_COVERED, true),
               anyOf([fact(R2, PK.RECOVERY_PENDING, true),
                      sizeIs('string-bag-size',
                             strBag(R2, PK.RECOVERY_DOOR),
                             'integer-greater-than')]),
               not(stringIs(R2, PK.RECOVERY_CREDENTIAL, 'webauthn')),
               not(stringIs(R2, PK.RECOVERY_CREDENTIAL, 'smart-card')),
               anyOf([stringIs(env, pkSetting('recoveryAssurance'),
                               'not-weaker'),
                      stringIs(env, pkSetting('recoveryAssurance'),
                               'operator-only')])])),
        { id: options.idBase + ':rule:passkey-recover-allowed',
          effect: model.EFFECT.PERMIT,
          description: 'Let every other recovery restore access.',
          target: actionIs(PK.RECOVER_ACTION), condition: null,
          obligations: pkVerdict(model.EFFECT.PERMIT, 'allow', '', ''),
          advice: [] }] : [];

      // -------------------------------------------------------------------
      // WHO MAY ACT FOR WHOM (#186): the two exchange questions, each
      // targeted at its action-id. See EXCHANGE_ATTRIBUTE. Every fact test
      // is false over an empty bag, so an absent party never compares equal
      // to another, and every untargeted rule above reads a fact these
      // questions never carry.
      // -------------------------------------------------------------------
      const EX = EXCHANGE_ATTRIBUTE;
      const I = model.CATEGORY.INTERMEDIARY_SUBJECT;
      const S = model.CATEGORY.ACCESS_SUBJECT;
      const A = model.CATEGORY.ACTION;
      const bagOf = function (category: string, id: string): any {
        log.debug("Entering bagOf().");
        log.debug("Leaving bagOf().");
        return B.designator(category, id, TYPE.STRING);
      };
      const shares = function (left: any, right: any): any {
        log.debug("Entering shares().");
        log.debug("Leaving shares().");
        return B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' }, left, right]);
      };
      const empty = function (bag: any): any {
        log.debug("Entering empty().");
        log.debug("Leaving empty().");
        return B.apply(F1 + 'integer-equal', [
          B.apply(F1 + 'string-bag-size', [bag]), B.value(TYPE.INTEGER, '0')]);
      };
      const present = function (bag: any): any {
        log.debug("Entering present().");
        log.debug("Leaving present().");
        return not(empty(bag));
      };
      const or = function (args: any[]): any {
        log.debug("Entering or().");
        log.debug("Leaving or().");
        return B.apply(F1 + 'or', args);
      };
      const countIs = function (op: string, n: string): any {
        log.debug("Entering countIs().");
        log.debug("Leaving countIs().");
        return B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + op },
          B.value(TYPE.INTEGER, n),
          B.designator(R, EX.TARGET_COUNT, TYPE.INTEGER)]);
      };
      const subjectId = bagOf(S, model.ATTRIBUTE.SUBJECT_ID);
      const actorId = bagOf(I, model.ATTRIBUTE.SUBJECT_ID);
      const sourceId = bagOf(R, EX.SOURCE);
      const targetId = bagOf(R, model.ATTRIBUTE.RESOURCE_ID);
      const semanticsIs = function (value: string): any {
        log.debug("Entering semanticsIs().");
        log.debug("Leaving semanticsIs().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, value),
                                             bagOf(A, EX.SEMANTICS)]);
      };
      // SELF: nobody is acted for — the actor IS the subject, or the actor
      // is S and the token stays with S (R is S, or none was named).
      const isSelf = or([shares(actorId, subjectId),
        and([shares(actorId, sourceId),
             or([shares(targetId, sourceId), countIs('integer-equal',
                                                     '0')])])]);
      const notSelf = not(isSelf);
      // HAS AUTHORITY FOR an application: the subject's roles and the roles
      // it requires share a member, or it requires none.
      const authorityFor = function (requiredId: string): any {
        log.debug("Entering authorityFor().");
        log.debug("Leaving authorityFor().");
        return or([empty(bagOf(R, requiredId)),
                   shares(bagOf(S, ISSUANCE_ATTRIBUTE.ROLE),
                          bagOf(R, requiredId))]);
      };
      // S DELEGATES TO R, from either side: R on S's appAllowedToDelegateTo,
      // or S on R's appAllowedToActOnBehalfOf.
      const sourceDelegatesToTarget = or([
        shares(targetId, bagOf(R, EX.SOURCE_DELEGATES_TO)),
        shares(sourceId, bagOf(R, EX.TARGET_ACCEPTS))]);
      // An actor's EMPTY allowed set is delegation only; a subject's is both.
      const actorAllows = function (value: string): any {
        log.debug("Entering actorAllows().");
        log.debug("Leaving actorAllows().");
        const bag = bagOf(I, EX.ALLOWED_SEMANTICS);
        return or([B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, value),
                                                 bag]),
                   value === 'delegation' ? empty(bag)
                                          : B.value(TYPE.BOOLEAN, 'false')]);
      };
      const subjectAllows = function (value: string): any {
        log.debug("Entering subjectAllows().");
        log.debug("Leaving subjectAllows().");
        const bag = bagOf(S, EX.ALLOWED_SEMANTICS);
        return or([empty(bag), B.apply(F1 + 'string-is-in',
                                       [B.value(TYPE.STRING, value), bag])]);
      };
      const exchangeTarget = function (action: string): any {
        log.debug("Entering exchangeTarget().");
        log.debug("Leaving exchangeTarget().");
        return B.targetOf([[
          B.match(F1 + 'string-equal', B.value(TYPE.STRING, action),
                  B.designator(model.CATEGORY.ACTION,
                               model.ATTRIBUTE.ACTION_ID, TYPE.STRING))]]);
      };
      const assignment = function (id: string, expression: any): any {
        log.debug("Entering assignment().");
        log.debug("Leaving assignment().");
        return { attributeId: id, category: null, issuer: null,
                 expression: expression };
      };
      // A refusal: in product only, unless `always` (may_act).
      const refusal = function (kind: string, always: boolean): any[] {
        log.debug("Entering refusal().");
        log.debug("Leaving refusal().");
        return [{ id: EX.OBLIGATION, on: model.EFFECT.DENY, assignments: [
          assignment(EX.VERDICT, B.value(TYPE.STRING, 'refuse')),
          assignment(EX.REFUSAL, B.value(TYPE.STRING, kind)),
          assignment(EX.ENFORCED, always ? B.value(TYPE.BOOLEAN, 'true')
                                         : inProduct)] }];
      };
      const exchangeDeny = function (name: string, kind: string,
                                     description: string, condition: any,
                                     always?: boolean): any {
        log.debug("Entering exchangeDeny().");
        log.debug("Leaving exchangeDeny().");
        return { id: options.idBase + ':rule:exchange-' + name,
                 effect: model.EFFECT.DENY, description: description,
                 target: exchangeTarget(EX.EXCHANGE_ACTION),
                 condition: condition,
                 obligations: refusal(kind, !!always), advice: [] };
      };
      const allowed = function (semantics: any, audience: any): any[] {
        log.debug("Entering allowed().");
        log.debug("Leaving allowed().");
        return [{ id: EX.OBLIGATION, on: model.EFFECT.PERMIT, assignments: [
          assignment(EX.VERDICT, B.value(TYPE.STRING, 'allow')),
          assignment(EX.ISSUED_SEMANTICS, semantics),
          assignment(EX.AUDIENCE, audience)] }];
      };
      const chose = function (name: string, description: string,
                              condition: any, from: any): any {
        log.debug("Entering chose().");
        log.debug("Leaving chose().");
        return { id: options.idBase + ':rule:exchange-semantics-' + name,
                 effect: model.EFFECT.PERMIT, description: description,
                 target: exchangeTarget(EX.CHOOSE_ACTION),
                 condition: condition,
                 obligations: [{ id: EX.CHOOSE_OBLIGATION,
                                 on: model.EFFECT.PERMIT,
                                 assignments: [assignment(EX.CHOSEN, from)] }],
                 advice: [] };
      };
      // ACROSS A KERBEROS TRUST (#430 Phase 3). Every one of these is false
      // on a question that crossed no trust — the trust facts are sent only
      // with one — so the rules below are the rules they were for every
      // other question.
      const acrossTrust = present(bagOf(env, EX.TRUST_PARTNER));
      const mechanismIs = function (value: string): any {
        log.debug("Entering mechanismIs().");
        log.debug("Leaving mechanismIs().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, value),
                                             bagOf(A, EX.MECHANISM)]);
      };
      const localRealm = bagOf(env, EX.LOCAL_REALM);
      const foreign = function (category: string, id: string): any {
        log.debug("Entering foreign().");
        log.debug("Leaving foreign().");
        return and([present(bagOf(category, id)), present(localRealm),
                    not(shares(bagOf(category, id), localRealm))]);
      };
      const trustHas = function (name: string): any {
        log.debug("Entering trustHas().");
        log.debug("Leaving trustHas().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, name),
                                             bagOf(env, EX.TRUST_ATTRIBUTE)]);
      };
      const forwardedAcross = and([acrossTrust, mechanismIs('forwarded')]);
      const notForwarded = not(forwardedAcross);
      // CLASSIC DELEGATION ACROSS REALMS, VOUCHED FOR (decision 5): with the
      // realm's krb5.crossRealmClassicDelegation on, a classic S4U2Proxy
      // whose evidence arrived as the front end's realm's cross-realm TGT —
      // which that realm issues only after its own check of the front end's
      // appAllowedToDelegateTo — is taken as that realm checked it.
      const classicVouched = and([acrossTrust,
        mechanismIs('S4U2Proxy-classic'), foreign(I, EX.ACTOR_REALM),
        settingOn('krb5.crossRealmClassicDelegation')]);
      // RESOURCE-BASED DELEGATION TO A FOREIGN TARGET is the target realm's
      // to decide ([MS-SFU] 3.2.5.2.3): the front end's realm refers it.
      const rbcdDeferred = and([acrossTrust, mechanismIs('S4U2Proxy-rbcd'),
                                foreign(R, EX.TARGET_REALM)]);
      // A FOREIGN ACTOR the target accepts by name has no entry here, and
      // needs none: R's appAllowedToActOnBehalfOf names it `SPN@REALM`.
      const foreignActorAccepted = and([acrossTrust,
        foreign(I, EX.ACTOR_REALM),
        shares(actorId, bagOf(R, EX.TARGET_ACCEPTS))]);
      // [MS-KILE] 3.3.5.7.5's two conditions on the trust's attributes.
      const tgtDelegationEnabled = and([
        or([trustHas('within-forest'), trustHas('enable-tgt-delegation')]),
        not(or([trustHas('no-tgt-delegation'), trustHas('quarantined')]))]);
      const trustDeny = function (name: string, kind: string,
                                  description: string, condition: any): any {
        log.debug("Entering trustDeny().");
        log.debug("Leaving trustDeny().");
        return exchangeDeny(name, kind, description,
                            and([acrossTrust, condition]));
      };
      const requested = bagOf(A, EX.REQUESTED_SEMANTICS);
      const actorDefault = bagOf(I, EX.DEFAULT_SEMANTICS);
      const subjectDefault = bagOf(S, EX.DEFAULT_SEMANTICS);
      const exchangeRules: any[] = decideExchanges ? [
        // THE SEMANTICS, by precedence.
        chose('requested', 'The semantics the request asked for (the ' +
              'extension parameter, the WS-Trust element, the Kerberos ' +
              'mechanism).', present(requested), requested),
        chose('actor-default', 'Else the actor\'s default semantics.',
              and([empty(requested), present(actorDefault)]), actorDefault),
        chose('subject-default', 'Else the subject\'s default semantics.',
              and([empty(requested), empty(actorDefault),
                   present(subjectDefault)]), subjectDefault),
        chose('realm-default', 'Else the realm\'s ' +
              'delegation.defaultSemantics.',
              and([empty(requested), empty(actorDefault),
                   empty(subjectDefault)]),
              bagOf(model.CATEGORY.ENVIRONMENT, EX.DEFAULT_SETTING)),
        // THE ACT. The first Deny that applies is the refusal the door reads.
        exchangeDeny('may-act', 'may-act', 'Refuse, in every mode, when the ' +
          'subject token\'s may_act (RFC 8693 section 4.4) names somebody ' +
          'other than this actor: the token itself says no.',
          and([fact(env, EX.MAY_ACT_PRESENT, true),
               not(fact(env, EX.MAY_ACT_NAMES_ACTOR, true))]), true),
        exchangeDeny('several-targets', 'targets', 'Refuse a request naming ' +
          'more than one audience: the issued token is for exactly one.',
          countIs('integer-less-than', '1')),
        exchangeDeny('unregistered-target', 'unregistered-target', 'Refuse a ' +
          'target no application registers: there is no entry to read ' +
          'roles or relationships from — unless it is in another Kerberos ' +
          'realm across a trust (#430), whose own KDC holds its entry.',
          and([countIs('integer-equal', '1'),
               not(fact(R, EX.TARGET_REGISTERED, true)),
               not(foreign(R, EX.TARGET_REALM)), notForwarded])),
        exchangeDeny('no-target', 'no-target', 'Refuse a delegation or ' +
          'impersonation that names no target; only a self exchange ' +
          'defaults to the subject token\'s own audience.',
          and([countIs('integer-equal', '0'), notSelf])),
        exchangeDeny('protected-subject', 'subject', 'Refuse to act for a ' +
          'protected subject: one whose entry says it is never delegated ' +
          '(NOT_DELEGATED), or a member of a protected group ' +
          '(delegation.protectedGroups, the console roster).',
          and([notSelf, or([fact(S, EX.SUBJECT_NOT_DELEGATED, true),
                            shares(bagOf(S, EX.SUBJECT_GROUP),
                                   bagOf(env, EX.PROTECTED_GROUP))])])),
        // ACROSS A KERBEROS TRUST (#430 Phase 3), before the rest.
        trustDeny('trust-disabled', 'trust-disabled', 'Refuse anything ' +
          'across a trust that is disabled.',
          not(fact(env, EX.TRUST_ENABLED, true))),
        trustDeny('trust-direction', 'trust-direction', 'Refuse S4U2Self ' +
          'for a user of another realm unless this realm\'s trust ACCEPTS ' +
          'that realm\'s tickets (an incoming key: inbound or ' +
          'bidirectional).',
          and([mechanismIs('S4U2Self'), foreign(S, EX.SUBJECT_REALM),
               not(or([B.apply(F1 + 'string-is-in', [
                         B.value(TYPE.STRING, 'inbound'),
                         bagOf(env, EX.TRUST_DIRECTION)]),
                       B.apply(F1 + 'string-is-in', [
                         B.value(TYPE.STRING, 'bidirectional'),
                         bagOf(env, EX.TRUST_DIRECTION)])]))])),
        trustDeny('self-realm', 'self-realm', 'Refuse S4U2Self for a user ' +
          'of another realm unless the service lists that realm ' +
          '(krb5S4uSelfRealm): empty means its own realm only.',
          and([mechanismIs('S4U2Self'), foreign(S, EX.SUBJECT_REALM),
               not(shares(bagOf(S, EX.SUBJECT_REALM),
                          bagOf(I, EX.ACTOR_SELF_REALM)))])),
        trustDeny('classic-across-realms', 'classic-across-realms',
          'Refuse CLASSIC constrained delegation across a trust unless the ' +
          'realm allows it (krb5.crossRealmClassicDelegation): ' +
          'msDS-AllowedToDelegateTo is defined within one realm, and ' +
          'resource-based delegation is the one that crosses.',
          and([mechanismIs('S4U2Proxy-classic'),
               not(settingOn('krb5.crossRealmClassicDelegation'))])),
        trustDeny('tgt-delegation', 'tgt-delegation', 'Refuse a TGT ' +
          'delegated across a trust (ok-as-delegate, a forwarded TGT) ' +
          'unless [MS-KILE] 3.3.5.7.5\'s conditions hold — the trust is ' +
          'within the forest or enables TGT delegation, and neither forbids ' +
          'it nor is quarantined — and the service does not refuse it ' +
          '(krb5ForeignTgtDelegation deny narrows; it never widens).',
          and([mechanismIs('forwarded'), or([not(tgtDelegationEnabled),
            B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, 'deny'),
              bagOf(R, EX.TARGET_FOREIGN_TGT_DELEGATION)])])])),
        exchangeDeny('unknown-actor', 'intermediary', 'Refuse an actor with ' +
          'no entry in this realm: its entry is where the permission to act ' +
          'lives — unless it is in another Kerberos realm and the target ' +
          'accepts it by name, or its realm vouched for a classic ' +
          'delegation the realm allows across trusts (#430).',
          and([notSelf, not(fact(I, EX.ACTOR_REGISTERED, true)),
               not(foreignActorAccepted), not(classicVouched),
               notForwarded])),
        exchangeDeny('user-actor-role', 'intermediary', 'Refuse a PERSON as ' +
          'the actor unless they hold the role delegation.actorRole names.',
          and([notSelf, notForwarded, B.apply(F1 + 'string-is-in', [
            B.value(TYPE.STRING, 'user'), bagOf(I, EX.ACTOR_KIND)]),
               not(shares(bagOf(I, ISSUANCE_ATTRIBUTE.ROLE),
                          bagOf(env, EX.ACTOR_ROLE_SETTING)))])),
        exchangeDeny('semantics', 'semantics', 'Refuse semantics the actor ' +
          'or the subject does not allow: an actor allows delegation only ' +
          'unless its entry says otherwise; a subject allows both unless ' +
          'its entry says otherwise.',
          and([notSelf, notForwarded, or([
            not(or([semanticsIs('delegation'), semanticsIs('impersonation')])),
            and([semanticsIs('delegation'),
                 not(and([actorAllows('delegation'),
                          subjectAllows('delegation')]))]),
            and([semanticsIs('impersonation'),
                 not(and([actorAllows('impersonation'),
                          subjectAllows('impersonation')]))])])])),
        exchangeDeny('subject-group', 'subject', 'Refuse a subject outside ' +
          'the groups the actor may act for (appDelegationSubjectGroup), ' +
          'unless the subject named this actor in may_act.',
          and([notSelf, notForwarded,
               present(bagOf(I, EX.ACTOR_SUBJECT_GROUP)),
               not(fact(env, EX.MAY_ACT_NAMES_ACTOR, true)),
               not(shares(bagOf(S, EX.SUBJECT_GROUP),
                          bagOf(I, EX.ACTOR_SUBJECT_GROUP)))])),
        exchangeDeny('authority', 'authority', 'Refuse when the subject has ' +
          'no authority for the application the act stands on — S for a ' +
          'delegation, R otherwise: it holds none of the roles that ' +
          'application requires.',
          or([and([notSelf, semanticsIs('delegation'),
                   not(authorityFor(EX.SOURCE_REQUIRED_ROLE))]),
              and([or([isSelf, semanticsIs('impersonation')]),
                   countIs('integer-equal', '1'),
                   not(authorityFor(EX.TARGET_REQUIRED_ROLE))])])),
        exchangeDeny('delegation', 'target', 'Refuse a delegation unless S ' +
          'delegates to R (appAllowedToDelegateTo on S, or ' +
          'appAllowedToActOnBehalfOf on R) and the actor is S, is R, or is ' +
          'one R accepts by name (appAllowedToActOnBehalfOf) — the last is ' +
          'how a person or a third application acts. Across a Kerberos ' +
          'trust (#430), resource-based delegation to a foreign target is ' +
          'the target realm\'s to decide, a classic one its realm vouched ' +
          'for is allowed where the realm allows it, and a forwarded TGT ' +
          'has no S to delegate from.',
          and([notSelf, semanticsIs('delegation'), notForwarded,
               not(rbcdDeferred), not(classicVouched),
               not(and([or([shares(actorId, sourceId),
                            shares(actorId, targetId),
                            shares(actorId, bagOf(R, EX.TARGET_ACCEPTS))]),
                        sourceDelegatesToTarget]))])),
        exchangeDeny('impersonation', 'target', 'Refuse an impersonation ' +
          'unless the actor may reach R: R is the actor itself, or on the ' +
          'actor\'s appAllowedToDelegateTo, or R accepts the actor ' +
          '(appAllowedToActOnBehalfOf).',
          and([notSelf, notForwarded, semanticsIs('impersonation'),
               not(or([shares(actorId, targetId),
                       shares(targetId, bagOf(I, EX.ACTOR_DELEGATES_TO)),
                       shares(actorId, bagOf(R, EX.TARGET_ACCEPTS))]))])),
        // THE ALLOWS — mutually exclusive, so one audience comes back.
        { id: options.idBase + ':rule:exchange-self-default-audience',
          effect: model.EFFECT.PERMIT,
          description: 'A self exchange that named no target is for the ' +
                       'subject token\'s own audience, S.',
          target: exchangeTarget(EX.EXCHANGE_ACTION),
          condition: and([isSelf, countIs('integer-equal', '0')]),
          obligations: allowed(B.value(TYPE.STRING, 'self'), sourceId),
          advice: [] },
        { id: options.idBase + ':rule:exchange-self',
          effect: model.EFFECT.PERMIT,
          description: 'A self exchange: nobody is acted for.',
          target: exchangeTarget(EX.EXCHANGE_ACTION),
          condition: and([isSelf, countIs('integer-equal', '1')]),
          obligations: allowed(B.value(TYPE.STRING, 'self'), targetId),
          advice: [] },
        { id: options.idBase + ':rule:exchange-allowed',
          effect: model.EFFECT.PERMIT,
          description: 'Issue for R, as the semantics chosen.',
          target: exchangeTarget(EX.EXCHANGE_ACTION),
          condition: notSelf,
          obligations: allowed(bagOf(A, EX.SEMANTICS), targetId),
          advice: [] },
        // THE THIRD QUESTION: `may_act` on a token about the subject names
        // the party the subject chose, and nobody when they chose none.
        { id: options.idBase + ':rule:may-act-subject-choice',
          effect: model.EFFECT.PERMIT,
          description: 'RFC 8693 section 4.4: a token about the subject ' +
                       'carries may_act naming the party the subject named ' +
                       'as their delegate (stsMayAct, appMayAct).',
          target: exchangeTarget(EX.MAY_ACT_ACTION),
          condition: present(bagOf(S, EX.SUBJECT_DELEGATE)),
          obligations: [{ id: EX.MAY_ACT_OBLIGATION, on: model.EFFECT.PERMIT,
                          assignments: [assignment(EX.MAY_ACT_PARTY,
                            bagOf(S, EX.SUBJECT_DELEGATE))] }],
          advice: [] }] : [];

      log.debug('Leaving buildRoleIssuance(). ' + arms.length + ' arm(s), ' +
                riskRules.length + ' risk rule(s), ' + deviceRules.length +
                ' device rule(s), ' + protocolRules.length +
                ' protocol rule(s), ' + mechanismRules.length +
                ' mechanism rule(s), ' + mfaRules.length +
                ' mechanism rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'THE ISSUANCE POLICY. The embedded PEP asks this before ' +
                     'this service issues a token, a ticket, an assertion or ' +
                     'a session. It permits when the party being ' +
                     'authenticated holds one of the roles the application ' +
                     'requires' +
                     (useTokenRoles
                        ? ', or when a role in a PRESENTED TOKEN\'s claim is ' +
                          'one of them — which is weaker, because this ' +
                          'service does not verify tokens it did not issue'
                        : '') +
                     (permitEmpty
                        ? ', or when the application requires nothing at all'
                        : '') +
                     '. Everything else is denied: an issuance decision ' +
                     'must not depend on a PEP\'s bias.' +
                     (decideRisk
                        ? ' AND IT DECIDES ON RISK (#62): an authentication ' +
                          'whose risk is HIGH is refused, and one at MEDIUM ' +
                          'is refused until it carries the step-up the risk ' +
                          'obligation names — except a MEDIUM that is the ' +
                          'TLS stack alone, which is decided on roles ' +
                          '(#1389)' + (keySignals.length
                            ? ' — a security key where a signal is about the ' +
                              'device or TLS client (' + keySignals.join(', ') +
                              '), a second factor otherwise'
                            : ' — a second factor') +
                          (stepUpSignals.length
                            ? '; below MEDIUM, one carrying ' +
                              stepUpSignals.join(', ') + ' is refused until ' +
                              'it carries a second factor (#503)'
                            : '') +
                          (refuseSignals.length
                            ? '; one carrying ' + refuseSignals.join(', ') +
                              ' is refused at any level (#503)'
                            : '') + '. The risk rules deny ' +
                          'and override the role rule; an authentication ' +
                          'with no assessment is decided on roles alone.' +
                          (protectedApp
                            ? ' ' + neverLockOut.join(', ') + ' is never ' +
                              'refused on risk: it is stepped up to the ' +
                              'strongest factor the person holds, and ' +
                              'permitted with an alarm when they hold none ' +
                              '(#226) — refused instead, at HIGH, where ' +
                              'risk.refuseProtectedHighWithoutStepUp is on.'
                            : '')
                        : '') +
                     (decideDevices
                        ? ' AND ON THE REGISTERED DEVICE (#164): a ' +
                          'compromised device is refused while the realm ' +
                          'refuses one, and — while it requires one — ' +
                          'anything but the subject\'s own compliant ' +
                          'device' + (deviceExempt.length
                            ? ' (never for ' + deviceExempt.join(', ') + ')'
                            : '') + '; and, while the realm requires it of ' +
                          'its administrators (#2179), a person\'s ' +
                          'credential for the administrative surface from ' +
                          'anything but a compliant device of their own.'
                        : '') +
                     (decideProtocols
                        ? ' AND ON THE PROTOCOL: in product mode, an ' +
                          'issuance through a protocol family the ' +
                          'application is not declared for is refused, ' +
                          'unless it is declared for none.'
                        : '') +
                     (decideMechanisms
                        ? ' AND ON THE SIGN-IN MECHANISM (#457): a browser ' +
                          'sign-in to an application that lists the ' +
                          'mechanisms it allows is sent to sign in again ' +
                          'unless it used one of them.'
                        : '') +
                     (decideMfa
                        ? ' AND ON THE SECOND FACTOR (#475): a browser ' +
                          'sign-in to an application that lists the second ' +
                          'factors it allows is sent to sign in again when ' +
                          'it gave a second factor and none of them.'
                        : '') +
                     (decideScopes
                        ? ' AND ON EACH REQUESTED SCOPE (#304, #305): the ' +
                          'client\'s declared scopes (#110) — refused where ' +
                          'the request is answered, dropped where a grant ' +
                          'is minted — delegated permissions not granted, a ' +
                          'scope its resource gates by role that no held ' +
                          'role authorizes, and the scopes still needing ' +
                          'consent; and on each RFC 9396 authorization ' +
                          'detail\'s type.'
                        : '') +
                     (decideGnapRights
                        ? ' AND ON EACH GNAP ACCESS RIGHT (#432): the ' +
                          'bearer flag, the protected scopes, the client\'s ' +
                          'gnapAllowedAccess, unknown references, and the ' +
                          'access-type catalogue — an undeclared type ' +
                          'refused in product mode, a type\'s bearer rule ' +
                          'and its maximum token lifetime.'
                        : '') +
                     (decideTransfers
                        ? ' AND, WHERE THE SERVICE IS DEPLOYED AS CELLS ' +
                          '(#98), WHERE A PERSON\'S DATA MAY GO: a session ' +
                          'is held away from its subject\'s home ' +
                          'jurisdiction only where the realm lists the ' +
                          'transfer, and is otherwise relayed home; a ' +
                          'request is refused only under a hard geofence; ' +
                          'and another cell\'s residents are released to a ' +
                          'reader here only on the same terms.'
                        : '') +
                     (decidePasskeys
                        ? ' AND WHICH PASSKEYS MAY BE REGISTERED AND SIGN ' +
                          'SOMEBODY IN (#536), under the selected passkey ' +
                          'policy: backup eligibility, the minimum PIN ' +
                          'length, a security key\'s serial bound to the ' +
                          'person, and — where the policy holds sign-ins to ' +
                          'them — the attestation rules against the FIDO ' +
                          'Metadata Service as it is now.'
                        : '') +
                     (decideExchanges
                        ? ' AND WHO MAY ACT FOR WHOM (#186), at an RFC 8693 ' +
                          'token exchange, a WS-Trust OnBehalfOf / ActAs and ' +
                          'a Kerberos S4U request: the semantics by ' +
                          'precedence, a protected subject never acted for, ' +
                          'the semantics each party allows, the subject\'s ' +
                          'authority, and the delegation relationship ' +
                          'between the applications — the token is issued ' +
                          'for the one audience asked for.'
                        : ''),
        combiningAlgId: decideRisk || refuseEmail || decideDevices ||
                        decideProtocols || decideMechanisms || decideMfa ||
                        decideScopes || decideTransfers ||
                        decidePasskeys ||
                        decideExchanges || decideGnapRights
          ? model.RULE_ALG.ORDERED_DENY_OVERRIDES
          : model.RULE_ALG.DENY_UNLESS_PERMIT,
        // NO TARGET, and that is deliberate rather than an omission: this
        // document is evaluated by ONE caller that only ever asks about an
        // issuance, so a target restating that could only ever refuse a
        // request the PEP would not have made — and would do it as
        // NotApplicable, which under deny-unless-permit is a Deny nobody can
        // explain.
        target: null,
        variables: {},
        rules: deviceRules.concat(protocolRules).concat(mechanismRules)
          .concat(mfaRules)
          .concat(riskRules)
          .concat(scopeRules)
          .concat(gnapRightRules)
          .concat(transferRules)
          .concat(passkeyRules)
          .concat(exchangeRules)
          .concat(decideRisk &&
                                                     protectedApp ? [{
          // THE ALARM (#226): a protected application, an elevated risk, and
          // no factor to ask for. The role rule still decides — this rule
          // permits exactly what it permits, and adds the obligation that
          // makes the PEP say so loudly.
          id: options.idBase + ':rule:risk-protected-alarm',
          effect: model.EFFECT.PERMIT,
          description: 'For ' + neverLockOut.join(', ') + ', ' +
                       elevatedWords + ', with no second factor to ask ' +
                       'for: permit on the roles, and raise the alarm.',
          target: null,
          condition: B.apply(F1 + 'and', [protectedApp, elevated,
            not(held('second-factor')), condition]),
          obligations: [{ id: RISK_ATTRIBUTE.ALARM_OBLIGATION,
                          on: model.EFFECT.PERMIT, assignments: [] }],
          advice: []
        }] : []).concat([{
          id: options.idBase + ':rule:holds-a-required-role',
          effect: model.EFFECT.PERMIT,
          description: 'Permit when the roles the subject holds and the ' +
                       'roles the resource requires share a member.',
          target: null,
          condition: condition,
          obligations: [], advice: []
        }]),
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // THE RISK RESPONSE POLICY (#62 P4, 2026-09-22) — the third of this
    // service's own, and like the other two built in rather than seeded.
    //
    // `role-issuance` decides what is ISSUED on an authentication's risk.
    // This decides what HAPPENS when a person's risk CHANGES: whether the
    // change is announced (CAEP risk-level-change), whether everything they
    // hold is ended, whether RISC is told a credential is compromised, and
    // whether the account is disabled. rcbj's directive is that every
    // authorization decision is policy, and ending someone's access is one.
    //
    // `xacml/xacml_risk_pep.ts` asks it once per reaction (`RISK_RESPONSE`'s
    // action-ids) with the person as the subject and the change as the
    // environment; a Permit means do it. deny-unless-permit, so a reaction no
    // rule speaks to does not happen.
    //
    // **DISABLING IS OFF UNTIL SOMEBODY BUILDS IT IN.** The rule exists only
    // when `disableFromScore` is given: locking a person out on a score is the
    // one reaction an attacker can aim at somebody else (sign in as them from
    // a Tor exit, repeatedly), so it is the operator's decision, made in the
    // policy, with the threshold written where it is read.
    // -----------------------------------------------------------------------
    id: 'risk-response',
    label: 'Risk response (this service\'s own)',
    blurb: 'What happens when a person\'s risk level changes: announced ' +
           'over CAEP, everything they hold ended at HIGH, RISC told when ' +
           'the evidence is about a credential, and — only if you set a ' +
           'score — the account disabled.',
    what: 'Produces one Permit rule per reaction, each for its own ' +
          'action-id (risk-announce, risk-end-sessions, ' +
          'risk-credential-compromise, risk-disable), under ' +
          'deny-unless-permit. The embedded PEP asks one question per ' +
          'reaction with the person as the subject and the change — the ' +
          'level, the level before, the score and the signals — as the ' +
          'environment.',
    parameters: [
      { name: 'credentialSignals',
        label: 'Signals that are evidence about a CREDENTIAL',
        dflt: 'account-failures, authenticator-compromised, reported-not-me',
        type: 'string',
        help: 'Comma separated. Crossing into HIGH with one of them sends ' +
              'RISC credential-compromise: the password is being guessed or ' +
              'has been, or the security key\'s model is reported ' +
              'compromised in the FIDO metadata, and relying parties should ' +
              'stop trusting it.' },
      { name: 'disableFromScore',
        label: 'Disable the account from this score (empty: never)',
        dflt: '', type: 'string',
        help: 'A number. Empty builds no disable rule at all, which is the ' +
              'default: an attacker who can make somebody\'s sign-ins look ' +
              'risky could otherwise lock them out. With a value, crossing ' +
              'into HIGH at that score or above disables the account, with ' +
              'RISC reason hijacking.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildRiskResponse().');
      const given = answers || {};
      const credentialSignals = B.listOf(given.credentialSignals);
      const disableFrom = String(given.disableFromScore || '').trim();
      const env = model.CATEGORY.ENVIRONMENT;
      const actionIs = function (action: string): any {
        log.debug("Entering actionIs().");
        log.debug("Leaving actionIs().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, action),
          B.designator(model.CATEGORY.ACTION, model.ATTRIBUTE.ACTION_ID,
                       TYPE.STRING)]);
      };
      const levelIs = function (id: string, level: string): any {
        log.debug("Entering levelIs().");
        log.debug("Leaving levelIs().");
        return B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, level),
          B.designator(env, id, TYPE.STRING)]);
      };
      const crossedIntoHigh = [levelIs(RISK_ATTRIBUTE.LEVEL, 'HIGH'),
        B.apply(F1 + 'not', [levelIs(RISK_ATTRIBUTE.PREVIOUS_LEVEL, 'HIGH')])];
      const rule = function (slug: string, description: string,
                             conjuncts: any[]): any {
        log.debug("Entering rule().");
        log.debug("Leaving rule().");
        return { id: options.idBase + ':rule:' + slug,
                 effect: model.EFFECT.PERMIT, description: description,
                 target: null,
                 condition: B.apply(F1 + 'and', conjuncts),
                 obligations: [], advice: [] };
      };
      const rules = [
        rule('announce', 'Announce every change of level over CAEP ' +
             '(risk-level-change): a level is known, it is not the level ' +
             'before, and it is not a person\'s FIRST level being LOW — ' +
             'every new person\'s second sign-in is that, and announcing ' +
             'it would be noise a receiver learns to ignore.', [
          actionIs(RISK_RESPONSE.ANNOUNCE),
          B.apply(F1 + 'or', [
            B.apply(F1 + 'integer-equal', [
              B.apply(F1 + 'string-bag-size', [
                B.designator(env, RISK_ATTRIBUTE.PREVIOUS_LEVEL,
                             TYPE.STRING)]),
              B.value(TYPE.INTEGER, '1')]),
            B.apply(F1 + 'not', [levelIs(RISK_ATTRIBUTE.LEVEL, 'LOW')])]),
          B.apply(F1 + 'integer-equal', [
            B.apply(F1 + 'string-bag-size', [
              B.designator(env, RISK_ATTRIBUTE.LEVEL, TYPE.STRING)]),
            B.value(TYPE.INTEGER, '1')]),
          B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(env, RISK_ATTRIBUTE.LEVEL, TYPE.STRING),
            B.designator(env, RISK_ATTRIBUTE.PREVIOUS_LEVEL, TYPE.STRING)])])
        ]),
        rule('end-sessions', 'On crossing into HIGH, end everything the ' +
             'person holds.',
             [actionIs(RISK_RESPONSE.END_SESSIONS)].concat(crossedIntoHigh))
      ];
      if (credentialSignals.length) {
        rules.push(rule('credential-compromise', 'On crossing into HIGH on ' +
          'evidence about a credential (' + credentialSignals.join(', ') +
          '), tell RISC the credential is compromised.',
          [actionIs(RISK_RESPONSE.CREDENTIAL_COMPROMISE)]
            .concat(crossedIntoHigh).concat([
              B.apply(F3 + 'any-of-any', [
                { kind: 'function', functionId: F1 + 'string-equal' },
                B.designator(env, RISK_ATTRIBUTE.SIGNAL, TYPE.STRING),
                B.apply(F1 + 'string-bag',
                        credentialSignals.map(function (one) {
                          return B.value(TYPE.STRING, one);
                        }))])])));
      }
      if (disableFrom && isFinite(Number(disableFrom))) {
        rules.push(rule('disable', 'On crossing into HIGH at a score of ' +
          disableFrom + ' or more, disable the account.',
          [actionIs(RISK_RESPONSE.DISABLE)].concat(crossedIntoHigh).concat([
            B.apply(F1 + 'double-greater-than-or-equal', [
              B.apply(F1 + 'double-one-and-only', [
                B.designator(env, RISK_ATTRIBUTE.SCORE, TYPE.DOUBLE)]),
              B.value(TYPE.DOUBLE, String(Number(disableFrom)))])])));
      }
      log.debug('Leaving buildRiskResponse(). ' + rules.length + ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'THE RISK RESPONSE POLICY. The embedded PEP asks it, ' +
                     'once per reaction, when a person\'s risk level ' +
                     'changes. It announces every change over CAEP, ends ' +
                     'everything the person holds on crossing into HIGH' +
                     (credentialSignals.length
                        ? ', tells RISC a credential is compromised when the ' +
                          'evidence is about one (' +
                          credentialSignals.join(', ') + ')'
                        : '') +
                     (disableFrom
                        ? ', and disables the account from a score of ' +
                          disableFrom
                        : ', and never disables the account') +
                     '. Anything no rule permits does not happen.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: null,
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // THE SIGNAL RESPONSE POLICY (#62, 2026-09-22; rcbj: "surfaces act on
    // signals"). The console and the portal are registered receivers of this
    // service's own transmitter (`ssf/ssf_receivers.ts`), and until now they
    // only RECORDED what arrived. This decides what they DO with it: whether
    // a received event ends the receiving surface's own sessions for the
    // person it names. rcbj's directive — every authorization decision is
    // policy — covers ending access, so it is a rule an operator edits.
    //
    // `xacml/xacml_signal_pep.ts` asks it once per reaction per event type,
    // and only for a SET that passed every receiver check AND VERIFIED —
    // issue #117's rule, that nothing acts on a received SET unless it
    // verified, is enforced in the PEP's caller and is not the policy's to
    // relax.
    // -----------------------------------------------------------------------
    id: 'signal-response',
    label: 'Signal response (received CAEP and RISC events)',
    blurb: 'What a verified CAEP or RISC event leads to. This service\'s ' +
           'own console and portal end their own sessions for the person ' +
           'it names. A federation partner\'s events end the sessions that ' +
           'partner started, revoke the person\'s GNAP and OAuth grants ' +
           'and tokens, and block its sign-ins of the person, and a ' +
           'signals-only partner\'s are recorded — except a device\'s ' +
           'compliance, which is set, and an AI agent reported ' +
           'compromised, which is suspended.',
    what: 'Produces Permit rules under deny-unless-permit, one per ' +
          'reaction and list. The embedded PEP asks once per reaction with ' +
          'the received event\'s short name, namespace, receiving surface, ' +
          'current_level and — from a federation partner — the ' +
          'relationship kind (sign-in or signals-only) as the environment.',
    parameters: [
      { name: 'endSessionEvents',
        label: 'Events that end the receiving surface\'s sessions',
        dflt: 'session-revoked, credential-change, account-disabled, ' +
              'account-purged, account-credential-change-required, ' +
              'sessions-revoked, credential-compromise',
        type: 'string',
        help: 'This service\'s own console and portal receivers only. ' +
              'Comma separated short names. CAEP session-revoked and ' +
              'credential-change; RISC account-disabled, account-purged, ' +
              'account-credential-change-required, sessions-revoked and ' +
              'credential-compromise.' },
      { name: 'endSessionsOnRiskLevels',
        label: 'risk-level-change levels that end them',
        dflt: 'HIGH', type: 'string',
        help: 'Comma separated current_level values of CAEP ' +
              'risk-level-change. Empty builds no such rule.' },
      // A FEDERATION PARTNER THAT SIGNS PEOPLE IN (#373): its word is about
      // the sign-ins it vouches for.
      { name: 'partnerEndSessionEvents',
        label: 'A partner\'s events that end the sessions it started',
        dflt: 'session-revoked, credential-change, sessions-revoked, ' +
              'credential-compromise, account-purged',
        type: 'string',
        help: 'Comma separated short names, from a sign-in relationship. ' +
              'The sessions that relationship started for the person end ' +
              '— the one a complex subject\'s session names, else every ' +
              'one; a local sign-in is untouched. Empty builds no such ' +
              'rule.' },
      { name: 'partnerBlockEvents',
        label: 'A partner\'s events that block its sign-ins of the person',
        dflt: 'account-disabled', type: 'string',
        help: 'Comma separated short names. The person\'s sign-ins through ' +
              'that relationship are refused until it lifts them; other ' +
              'ways of signing in are unaffected.' },
      { name: 'partnerUnblockEvents',
        label: 'A partner\'s events that lift that block',
        dflt: 'account-enabled', type: 'string',
        help: 'Comma separated short names. Only a block the same ' +
              'relationship\'s event put there is lifted.' },
      // #432: a partner's word about a person reaches what they DELEGATED —
      // the grants and tokens clients hold for them — and not only the
      // sessions it started (rcbj's decision 1).
      { name: 'partnerRevokeGrantEvents',
        label: 'A partner\'s events that revoke the person\'s grants and ' +
               'tokens',
        dflt: 'session-revoked, account-disabled, account-purged, ' +
              'credential-compromise',
        type: 'string',
        help: 'Comma separated short names, from a sign-in relationship. ' +
              'Every GNAP grant the person approved and every OAuth grant, ' +
              'token and code held for them is revoked — for a ' +
              'session-revoked, only what was issued on the sessions that ' +
              'relationship started. ssf.signalsRevokeGrants turns it off. ' +
              'Empty builds no such rule.' },
      { name: 'signalsOnlyRevokeGrantEvents',
        label: 'A signals-only partner\'s events that revoke them',
        dflt: '', type: 'string',
        help: 'Comma separated short names, from an ssf relationship. Empty ' +
              '— the default, #374\'s rule that such a partner\'s word is ' +
              'recorded — revokes nothing.' },
      { name: 'partnerGlobalSignOutEvents',
        label: 'A partner\'s events that end EVERY session the person holds',
        dflt: '', type: 'string',
        help: 'Comma separated short names. Empty — the default — lets no ' +
              'partner end a sign-in it did not start.' },
      // A PARTNER THAT SIGNS NOBODY IN (#374): an MDM, an EDR, an HR feed.
      // rcbj's decision: record only, by default.
      { name: 'signalsOnlyEndSessionEvents',
        label: 'A signals-only partner\'s events that end every session',
        dflt: '', type: 'string',
        help: 'Comma separated short names, from an ssf relationship. ' +
              'Empty — the default — records them and ends nothing.' },
      { name: 'signalsOnlyDisableEvents',
        label: 'A signals-only partner\'s events that disable the account',
        dflt: '', type: 'string',
        help: 'Comma separated short names. Empty — the default — lets no ' +
              'such partner disable anybody here.' },
      { name: 'signalsOnlyEnableEvents',
        label: 'A signals-only partner\'s events that enable it again',
        dflt: 'account-enabled', type: 'string',
        help: 'Comma separated short names. Only a lock the same ' +
              'relationship\'s event put there is lifted.' },
      { name: 'deviceComplianceEvents',
        label: 'Events that set a device\'s compliance',
        dflt: 'device-compliance-change', type: 'string',
        help: 'From any federation relationship: the device the subject ' +
              'names is marked as the partner says (#164). Empty builds no ' +
              'such rule.' },
      { name: 'agentCompromiseEvents',
        label: 'Events that suspend an AI agent',
        dflt: 'agent-runtime-compromised', type: 'string',
        help: 'From any federation relationship: the agent the subject ' +
              'names is suspended. agent-runtime-compromised is the only ' +
              'one received. Empty builds no such rule.' },
      { name: 'agentRiskEvents',
        label: 'Events that raise the risk of an AI agent',
        dflt: 'risk-level-change', type: 'string',
        help: 'From any federation relationship: the level counts as one ' +
              'more assessment of the agent the subject names. It can raise ' +
              'the agent\'s level and never lowers it. Empty builds no such ' +
              'rule.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildSignalResponse().');
      const given = answers || {};
      const listed = function (name: string, dflt: string): string[] {
        log.debug("Entering listed(). " + name);
        log.debug("Leaving listed().");
        return B.listOf(given[name] === undefined ? dflt : given[name]);
      };
      const endOn = listed('endSessionEvents',
        'session-revoked, credential-change, account-disabled, ' +
        'account-purged, account-credential-change-required, ' +
        'sessions-revoked, credential-compromise');
      const riskLevels = listed('endSessionsOnRiskLevels', 'HIGH');
      const partnerEnd = listed('partnerEndSessionEvents',
        'session-revoked, credential-change, sessions-revoked, ' +
        'credential-compromise, account-purged');
      const partnerBlock = listed('partnerBlockEvents', 'account-disabled');
      const partnerUnblock = listed('partnerUnblockEvents', 'account-enabled');
      const partnerGlobal = listed('partnerGlobalSignOutEvents', '');
      const partnerGrants = listed('partnerRevokeGrantEvents',
        'session-revoked, account-disabled, account-purged, ' +
        'credential-compromise');
      const onlyGrants = listed('signalsOnlyRevokeGrantEvents', '');
      const onlyEnd = listed('signalsOnlyEndSessionEvents', '');
      const onlyDisable = listed('signalsOnlyDisableEvents', '');
      const onlyEnable = listed('signalsOnlyEnableEvents', 'account-enabled');
      const devices = listed('deviceComplianceEvents',
                             'device-compliance-change');
      const agents = listed('agentCompromiseEvents',
                            'agent-runtime-compromised');
      const agentRisk = listed('agentRiskEvents', 'risk-level-change');
      const env = model.CATEGORY.ENVIRONMENT;
      const bagOf = function (values: string[]): any {
        log.debug("Entering bagOf().");
        log.debug("Leaving bagOf().");
        return B.apply(F1 + 'string-bag', values.map(function (one) {
          return B.value(TYPE.STRING, one);
        }));
      };
      const anyIn = function (id: string, values: string[]): any {
        log.debug("Entering anyIn().");
        log.debug("Leaving anyIn().");
        return B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(env, id, TYPE.STRING), bagOf(values)]);
      };
      const rule = function (slug: string, description: string,
                             conjuncts: any[]): any {
        log.debug("Entering rule().");
        log.debug("Leaving rule().");
        return { id: options.idBase + ':rule:' + slug,
                 effect: model.EFFECT.PERMIT, description: description,
                 target: null,
                 condition: B.apply(F1 + 'and', conjuncts),
                 obligations: [], advice: [] };
      };
      const actionIs = function (action: string): any {
        log.debug("Entering actionIs().");
        log.debug("Leaving actionIs().");
        return B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, action),
          B.designator(model.CATEGORY.ACTION, model.ATTRIBUTE.ACTION_ID,
                       TYPE.STRING)]);
      };
      // A federation partner's surface is `federation:<id>`; this service's
      // own receivers never match, so their rules and these never mix.
      const fromPartner = B.apply(F3 + 'string-starts-with', [
        B.value(TYPE.STRING, 'federation:'),
        B.apply(F1 + 'string-one-and-only', [
          B.designator(env, SIGNAL_ATTRIBUTE.SURFACE, TYPE.STRING)])]);
      const kindIs = function (kind: string): any {
        log.debug("Entering kindIs(). " + kind);
        log.debug("Leaving kindIs().");
        return anyIn(SIGNAL_ATTRIBUTE.KIND, [kind]);
      };
      const rules: any[] = [];
      const add = function (slug: string, description: string,
                            values: string[], conjuncts: any[]): void {
        log.debug("Entering add(). " + slug);
        if (values.length) {
          rules.push(rule(slug, description + ' on ' + values.join(', ') +
                          '.', conjuncts.concat(
                            [anyIn(SIGNAL_ATTRIBUTE.EVENT, values)])));
        }
        log.debug("Leaving add().");
      };
      // THIS SERVICE'S OWN RECEIVERS ONLY: a partner's surface asks about
      // its own reactions, and a Permit it never acts on would be a rule
      // that says one thing and means another.
      const ownSurface = B.apply(F1 + 'not', [fromPartner]);
      add('end-sessions', 'End the receiving surface\'s own sessions for ' +
          'the person', endOn,
          [actionIs(SIGNAL_RESPONSE.END_SESSIONS), ownSurface]);
      if (riskLevels.length) {
        rules.push(rule('end-sessions-on-risk', 'End them on a ' +
          'risk-level-change to ' + riskLevels.join(', ') + '.',
          [actionIs(SIGNAL_RESPONSE.END_SESSIONS), ownSurface,
           anyIn(SIGNAL_ATTRIBUTE.EVENT, ['risk-level-change']),
           anyIn(SIGNAL_ATTRIBUTE.LEVEL, riskLevels)]));
      }
      add('partner-end-sessions', 'From a sign-in partner, end the ' +
          'sessions it started for the person', partnerEnd,
          [actionIs(SIGNAL_RESPONSE.END_PARTNER_SESSIONS), fromPartner,
           kindIs('sign-in')]);
      add('partner-block', 'From a sign-in partner, block its sign-ins of ' +
          'the person', partnerBlock,
          [actionIs(SIGNAL_RESPONSE.BLOCK_RELATIONSHIP), fromPartner,
           kindIs('sign-in')]);
      add('partner-unblock', 'From a sign-in partner, lift its own block',
          partnerUnblock,
          [actionIs(SIGNAL_RESPONSE.UNBLOCK_RELATIONSHIP), fromPartner,
           kindIs('sign-in')]);
      add('partner-revoke-grants', 'From a sign-in partner, revoke the ' +
          'person\'s grants and tokens', partnerGrants,
          [actionIs(SIGNAL_RESPONSE.REVOKE_GRANTS), fromPartner,
           kindIs('sign-in')]);
      add('signals-only-revoke-grants', 'From a signals-only partner, revoke ' +
          'the person\'s grants and tokens', onlyGrants,
          [actionIs(SIGNAL_RESPONSE.REVOKE_GRANTS), fromPartner,
           kindIs('signals-only')]);
      add('partner-global-sign-out', 'From a sign-in partner, end every ' +
          'session the person holds', partnerGlobal,
          [actionIs(SIGNAL_RESPONSE.END_PERSON_SESSIONS), fromPartner,
           kindIs('sign-in')]);
      add('signals-only-end-sessions', 'From a signals-only partner, end ' +
          'every session the person holds', onlyEnd,
          [actionIs(SIGNAL_RESPONSE.END_PERSON_SESSIONS), fromPartner,
           kindIs('signals-only')]);
      add('signals-only-disable', 'From a signals-only partner, disable the ' +
          'account', onlyDisable,
          [actionIs(SIGNAL_RESPONSE.DISABLE_ACCOUNT), fromPartner,
           kindIs('signals-only')]);
      add('signals-only-enable', 'From a signals-only partner, enable it ' +
          'again (its own lock only)', onlyEnable,
          [actionIs(SIGNAL_RESPONSE.ENABLE_ACCOUNT), fromPartner,
           kindIs('signals-only')]);
      add('device-compliance', 'From a federation partner, set the ' +
          'device\'s compliance', devices,
          [actionIs(SIGNAL_RESPONSE.SET_DEVICE_COMPLIANCE), fromPartner]);
      add('suspend-agent', 'From a federation partner, suspend the AI agent',
          agents, [actionIs(SIGNAL_RESPONSE.SUSPEND_AGENT), fromPartner]);
      add('score-agent', 'From a federation partner, raise the risk of the ' +
          'AI agent', agentRisk,
          [actionIs(SIGNAL_RESPONSE.SCORE_AGENT), fromPartner]);
      log.debug('Leaving buildSignalResponse(). ' + rules.length +
                ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'THE SIGNAL RESPONSE POLICY. The embedded PEP asks it ' +
                     'when this service\'s own console or portal, or a ' +
                     'federation relationship whose partner transmits, ' +
                     'receives a verified CAEP or RISC event — once per ' +
                     'reaction. ' + rules.length + ' rule(s) permit one; ' +
                     'anything no rule permits does not happen.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: null,
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // WHAT AN AGENT MAY DO WITH ITS DELEGATION (#3028).
    //
    // The delegation has already covered the operation and the resource when
    // this is asked, so a rule here only takes away. DENY-OVERRIDES: a rule
    // that refuses wins over every rule that permits, whatever the order.
    //
    // EVERY FACT IS A REQUIRED DESIGNATOR. An absent one is an Indeterminate,
    // which the enforcement point refuses, where an empty bag would make a
    // Deny rule quietly not match.
    // -----------------------------------------------------------------------
    id: 'agent-authorization',
    label: 'Agent authorization (AI agents)',
    blurb: 'What an AI agent may do with a delegation it holds. The ' +
           'delegation says which operations and resources; this policy can ' +
           'only take some of them away, by risk, by how far the ' +
           'delegation has been passed on, or by operation.',
    what: 'Produces one Permit rule for an agent in the lifecycle states ' +
          'given, and a Deny rule for each answer below that names ' +
          'something, under deny-overrides. The entry that decides is ' +
          'the one named agent-authorization.',
    parameters: [
      { name: 'lifecycles', label: 'Lifecycle states permitted',
        dflt: 'active, restricted', type: 'string',
        help: 'Comma separated. An agent in any state but active and ' +
              'restricted is refused whatever this says.' },
      { name: 'refuseRisk', label: 'Risk levels refused', dflt: 'HIGH',
        type: 'string',
        help: 'Comma separated: LOW, MEDIUM, HIGH. What an agent nobody ' +
              'assessed counts as is agents.unassessedRisk. "none" builds ' +
              'no such rule.' },
      { name: 'endSessionRisk', label: 'Risk levels that end a session',
        dflt: 'none', type: 'string',
        help: 'Comma separated: LOW, MEDIUM, HIGH. When the risk of an ' +
              'agent is assessed at one of these, its execution sessions ' +
              'end, with every token issued in them, and it is refused as ' +
              'above. "none" ends no session.' },
      { name: 'maximumDepth', label: 'Most delegations in a chain',
        dflt: '', type: 'string',
        help: 'A whole number. 1 permits only an agent the person ' +
              'delegated to themselves. Empty leaves the bound to the ' +
              'delegations.' },
      { name: 'deniedOperations', label: 'Operations no agent may do',
        dflt: '', type: 'string',
        help: 'Comma separated operation names, as a delegation spells ' +
              'them. Empty builds no such rule.' },
      AgentClassRule.PARAMETER, AgentClassRule.EVIDENCE_PARAMETER
    ],
    build: function (answers, options) {
      log.debug('Entering buildAgentAuthorization().');
      const given = answers || {};
      const listed = function (name: string, dflt: string): string[] {
        log.debug("Entering listed(). " + name);
        log.debug("Leaving listed().");
        return B.listOf(given[name] === undefined ? dflt : given[name]);
      };
      const subject = model.CATEGORY.ACCESS_SUBJECT;
      const env = model.CATEGORY.ENVIRONMENT;
      const rules: any[] = [];
      const rule = function (slug: string, effect: string,
                             description: string, condition: any): void {
        log.debug("Entering rule(). " + slug);
        rules.push({ id: options.idBase + ':rule:' + slug, effect: effect,
                     description: description, target: null,
                     condition: condition, obligations: [], advice: [] });
        log.debug("Leaving rule().");
      };
      const oneOf = function (category: string, id: string,
                              values: string[]): any {
        log.debug("Entering oneOf().");
        log.debug("Leaving oneOf().");
        return B.apply(F1 + 'string-at-least-one-member-of', [
          B.requiredDesignator(category, id, TYPE.STRING),
          B.apply(F1 + 'string-bag', values.map(function (one) {
            return B.value(TYPE.STRING, one);
          }))]);
      };
      // `continue` asks whether a live session goes on. A rule that refuses
      // what an agent asks for is not one that ends what it is doing, so
      // only the rule that names sessions answers it. An older question
      // names no action, and is not that one.
      const asking = function (condition: any): any {
        log.debug("Entering asking().");
        log.debug("Leaving asking().");
        return B.apply(F1 + 'and', [
          B.apply(F1 + 'not', [B.apply(
            F1 + 'string-at-least-one-member-of', [
              B.designator(model.CATEGORY.ACTION, AGENT_ATTRIBUTE.ACTION,
                           TYPE.STRING),
              B.apply(F1 + 'string-bag',
                      [B.value(TYPE.STRING, 'continue')])])]), condition]);
      };
      const denied = listed('deniedOperations', '');
      if (denied.length) {
        rule('denied-operation', model.EFFECT.DENY, 'No agent may do ' +
             denied.join(', ') + '.', asking(
          oneOf(model.CATEGORY.ACTION, model.ATTRIBUTE.ACTION_ID, denied)));
      }
      // The word, because an empty answer is the default (`build()`).
      const levels = function (name: string, dflt: string): string[] {
        log.debug("Entering levels(). " + name);
        log.debug("Leaving levels().");
        return listed(name, dflt).filter((one) => one !== 'none');
      };
      const ending = levels('endSessionRisk', 'none');
      if (ending.length) {
        rule('end-session', model.EFFECT.DENY, 'End the sessions of an ' +
             'agent whose risk is ' + ending.join(' or ') + ', and refuse ' +
             'it.', oneOf(env, AGENT_ATTRIBUTE.RISK, ending));
      }
      const risks = levels('refuseRisk', 'HIGH');
      if (risks.length) {
        rule('risk', model.EFFECT.DENY, 'Refuse an agent whose risk is ' +
             risks.join(' or ') + '.', asking(
          oneOf(env, AGENT_ATTRIBUTE.RISK, risks)));
      }
      const depth = String(given.maximumDepth === undefined ? ''
        : given.maximumDepth).trim();
      if (depth) {
        // Not a number: the engine cannot read the literal, so every
        // question is an Indeterminate and is refused.
        rule('depth', model.EFFECT.DENY, 'Refuse a chain of more than ' +
             depth + ' delegation(s).', asking(
          B.apply(F1 + 'integer-greater-than', [
            B.apply(F1 + 'integer-one-and-only', [
              B.requiredDesignator(env, AGENT_ATTRIBUTE.DEPTH,
                                   TYPE.INTEGER)]),
            B.value(TYPE.INTEGER, depth)])));
      }
      // Before the rule that asks a person: no approval makes up for it.
      const proven = levels(AgentClassRule.EVIDENCE_PARAMETER.name,
                            AgentClassRule.EVIDENCE_PARAMETER.dflt);
      if (proven.length) {
        rules.push(AgentClassRule.evidence(B, proven, options.idBase));
      }
      rules.push(AgentClassRule.rule(B, listed(
        AgentClassRule.PARAMETER.name, AgentClassRule.PARAMETER.dflt),
      options.idBase));
      const states = listed('lifecycles', 'active, restricted');
      rule('delegated', model.EFFECT.PERMIT, 'Permit what the delegation ' +
           'covers to an agent that is ' + states.join(' or ') + '.',
           oneOf(subject, AGENT_ATTRIBUTE.LIFECYCLE, states));
      log.debug('Leaving buildAgentAuthorization(). ' + rules.length +
                ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'THE AGENT AUTHORIZATION POLICY. Asked for every ' +
                     'action of an AI agent that its delegation already ' +
                     'covers. It can refuse one of those actions and can ' +
                     'never add one. Deleting or disabling it refuses ' +
                     'every agent.',
        combiningAlgId: model.RULE_ALG.DENY_OVERRIDES,
        target: null,
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // WHAT A PERSON MAY LET AN AGENT REPEAT (#3028).
    //
    // Asked beside the realm's agent authorization policy, and both have to
    // permit. NOTHING SEEDS IT, so a realm that made no entry named
    // agent-approval has no standing approval. The limits are advice of the
    // Permit, and `common/agent_standing.ts` uses no Permit without them.
    //
    // DENY-OVERRIDES, WITH THE TWO RULES THAT END ONE FIRST: the engine stops
    // at the first Deny, and theirs is the one that says why.
    // -----------------------------------------------------------------------
    id: 'agent-approval',
    label: 'Standing approvals (AI agents)',
    blurb: 'Whether a person who approves an agent\'s action may let the ' +
           'agent repeat it, for how long and how often, and what ends that.',
    what: 'Produces a Deny rule for each limit below and one Permit rule, ' +
          'under deny-overrides, for the actions let-repeat and repeat. The ' +
          'entry named agent-approval covers every agent that names no ' +
          'other. With no such entry nothing may be repeated.',
    parameters: [
      { name: 'personChooses', label: 'The person chooses the schedule',
        dflt: 'no', type: 'string',
        help: 'yes or no. yes: up to the limits below. no: they get exactly ' +
              'those limits.' },
      { name: 'administratorChooses',
        label: 'An administrator may shorten a schedule', dflt: 'no',
        type: 'string',
        help: 'yes or no. Nobody can lengthen one, and an administrator can ' +
              'revoke one either way.' },
      { name: 'maxDays', label: 'Most days', dflt: '90', type: 'string',
        help: 'From 1 to 366, counted from the day the person approved. ' +
              'Anything else allows no standing approval.' },
      { name: 'maxRuns', label: 'Most runs', dflt: '100', type: 'string',
        help: 'From 1 to 1000. The action the person approved is the first. ' +
              'Anything else allows no standing approval.' },
      { name: 'endOnNewError', label: 'End it on a new kind of error',
        dflt: 'yes', type: 'string',
        help: 'yes or no. yes: it ends when a request under its delegation ' +
              'is refused for a reason not seen before.' },
      { name: 'endAtRisk', label: 'Risk level that ends it', dflt: 'HIGH',
        type: 'string',
        help: 'HIGH, or MEDIUM for MEDIUM and HIGH. An unknown level gives ' +
              'no run.' }
    ],
    build: function (answers, options) {
      log.debug("Entering buildAgentApproval().");
      const given = answers || {};
      const env = model.CATEGORY.ENVIRONMENT;
      const repeating = ['let-repeat', 'repeat'];
      const rules: any[] = [];
      const rule = function (slug: string, effect: string,
                             description: string, condition: any,
                             advice?: any): void {
        log.debug("Entering rule().");
        rules.push({ id: options.idBase + ':rule:' + slug, effect: effect,
                     description: description, target: null,
                     condition: condition, obligations: [],
                     advice: advice ? [advice] : [] });
        log.debug("Leaving rule().");
      };
      const says = function (id: string, effect: string,
                             values: Array<[string, string, string]>): any {
        log.debug("Entering says().");
        log.debug("Leaving says().");
        return { id: id, on: effect, assignments: values.map(
          function (one) {
            return { attributeId: one[0], category: null, issuer: null,
                     expression: B.value(one[1], one[2]) };
          }) };
      };
      const oneOf = function (category: string, id: string,
                              values: string[]): any {
        log.debug("Entering oneOf().");
        log.debug("Leaving oneOf().");
        return B.apply(F1 + 'string-at-least-one-member-of', [
          B.requiredDesignator(category, id, TYPE.STRING),
          B.apply(F1 + 'string-bag', values.map(function (one) {
            return B.value(TYPE.STRING, one);
          }))]);
      };
      const doing = function (...acts: string[]): any {
        log.debug("Entering doing().");
        log.debug("Leaving doing().");
        return oneOf(model.CATEGORY.ACTION, AGENT_ATTRIBUTE.ACTION, acts);
      };
      const ends = function (reason: string): any {
        log.debug("Entering ends().");
        log.debug("Leaving ends().");
        return says(AGENT_REPEAT_ADVICE.ENDS, model.EFFECT.DENY,
          [[AGENT_REPEAT_ADVICE.REASON, TYPE.STRING, reason]]);
      };
      const above = function (id: string, most: string): any {
        log.debug("Entering above().");
        log.debug("Leaving above().");
        // Not a number: the engine cannot read the literal, so every
        // question is an Indeterminate and is refused.
        return B.apply(F1 + 'and', [doing(...repeating),
          B.apply(F1 + 'integer-greater-than', [
            B.apply(F1 + 'integer-one-and-only', [
              B.requiredDesignator(env, id, TYPE.INTEGER)]),
            B.value(TYPE.INTEGER, most)])]);
      };
      const days = String(given.maxDays === undefined ? '90'
        : given.maxDays).trim();
      const runs = String(given.maxRuns === undefined ? '100'
        : given.maxRuns).trim();
      if (B.yes(given.endOnNewError, true)) {
        rule('new-error', model.EFFECT.DENY, 'End it when a request fails ' +
             'in a way it had not failed before.',
             B.apply(F1 + 'and', [doing('repeat'),
               B.apply(F1 + 'boolean-one-and-only', [
                 B.requiredDesignator(env, AGENT_ATTRIBUTE.REPEAT_NEW_ERROR,
                                      TYPE.BOOLEAN)])]), ends('error'));
      }
      // A level that is neither is the stricter one.
      const risky = String(given.endAtRisk === undefined ? 'HIGH'
        : given.endAtRisk).trim().toUpperCase() === 'HIGH' ? ['HIGH']
        : ['MEDIUM', 'HIGH'];
      rule('risk', model.EFFECT.DENY, 'End it when the risk of the agent is ' +
           risky.join(' or ') + '.', B.apply(F1 + 'and', [
             doing(...repeating), oneOf(env, AGENT_ATTRIBUTE.RISK, risky)]),
           ends('risk'));
      [['person', given.personChooses, 'The person does not choose the ' +
          'schedule.'],
       ['administrator', given.administratorChooses, 'An administrator ' +
          'does not choose the schedule.']].forEach(function (one) {
        // Only a plain yes loosens: a typing error keeps the rule.
        if (!/^(yes|true|on|y|1)$/i.test(String(one[1] || '').trim())) {
          rule(one[0] + '-chooses', model.EFFECT.DENY, one[2],
               B.apply(F1 + 'and', [doing('let-repeat'),
                 oneOf(env, AGENT_ATTRIBUTE.REPEAT_CHOSEN_BY, [one[0]])]));
        }
      });
      rule('days', model.EFFECT.DENY, 'No more than ' + days + ' day(s).',
           above(AGENT_ATTRIBUTE.REPEAT_DAYS, days));
      rule('runs', model.EFFECT.DENY, 'No more than ' + runs + ' run(s).',
           above(AGENT_ATTRIBUTE.REPEAT_RUNS, runs));
      rule('repeat', model.EFFECT.PERMIT, 'Permit a person to let an agent ' +
           'repeat what they approved, and the agent to repeat it, at a ' +
           'risk level that is known.', B.apply(F1 + 'and', [
             doing(...repeating),
             oneOf(env, AGENT_ATTRIBUTE.RISK, ['LOW', 'MEDIUM'])]),
           says(AGENT_REPEAT_ADVICE.LIMITS, model.EFFECT.PERMIT, [
             [AGENT_REPEAT_ADVICE.DAYS, TYPE.INTEGER, days],
             [AGENT_REPEAT_ADVICE.RUNS, TYPE.INTEGER, runs]]));
      log.debug("Leaving buildAgentApproval(). " + rules.length +
                ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'WHAT A PERSON MAY LET AN AGENT REPEAT. Asked when a ' +
                     'person approves an agent\'s action, and before every ' +
                     'run. Its limits hold for the standing approvals ' +
                     'already given. Deleting or disabling it stops them ' +
                     'all.',
        combiningAlgId: model.RULE_ALG.DENY_OVERRIDES,
        target: null,
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // WHO MAY BE ISSUED A TRANSACTION TOKEN (#3028, section 22).
    //
    // Only what no other policy decides: whose token it is made from, the
    // words of its scope, how often one is replaced, and which clients ask.
    // What an agent's delegation covers and what must stand behind it is
    // `agent_verdicts.ts`'s question, asked beside this one.
    //
    // Built in: with no entry named transaction-token-issuance in the realm,
    // the default answers decide. They permit a client bound to an agent
    // host and nobody else, so a realm that binds none issues none.
    // -----------------------------------------------------------------------
    id: 'transaction-token-issuance',
    label: 'Transaction Token issuance',
    blurb: 'Which clients this service issues a Transaction Token to. By ' +
           'default, only a client that is bound to an agent host.',
    what: 'Produces Deny rules for another client\'s token, a scope beyond ' +
          'the subject token\'s, an ended sign-on session, one ' +
          'replacement too many and an outside issuer that is not named, ' +
          'then a Permit rule for a client bound to an ' +
          'agent host and one for the clients named. The first rule that ' +
          'applies decides, and the last denies. The entry that decides is ' +
          'the one named transaction-token-issuance.',
    parameters: [
      { name: 'boundClients', label: 'Clients bound to an agent host',
        dflt: 'yes', type: 'string',
        help: '"yes" permits a client that an administrator bound to an ' +
              'agent host. Anything else builds no such rule.' },
      { name: 'clients', label: 'Other clients permitted', dflt: '',
        type: 'string',
        help: 'Comma separated client ids. Empty names none.' },
      { name: 'maximumReplacements', label: 'Most replacements',
        dflt: '8', type: 'string',
        help: 'How often one transaction\'s token may be replaced by a ' +
              'later one. 0 allows none. This service never makes more ' +
              'than 32.' },
      { name: 'outsideIssuers', label: 'Outside issuers', dflt: 'any',
        type: 'string',
        help: 'Comma separated issuers. Work that began at another issuer ' +
              'is given a token only when that issuer is named. "any", or ' +
              'an empty field, is every issuer whose assertions this realm ' +
              'accepted, and "none" is none.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildTransactionTokenIssuance().');
      const given = answers || {};
      const text = function (name: string, dflt: string): string {
        log.debug("Entering text(). " + name);
        log.debug("Leaving text().");
        return String(given[name] === undefined ? dflt : given[name]).trim();
      };
      const env = model.CATEGORY.ENVIRONMENT;
      const subject = model.CATEGORY.ACCESS_SUBJECT;
      const resource = model.CATEGORY.RESOURCE;
      const rules: any[] = [];
      // A Deny rule has a reason, as the agent boundary's have.
      const rule = function (slug: string, effect: string,
                             description: string, condition: any): void {
        log.debug("Entering rule(). " + slug);
        rules.push({ id: options.idBase + ':rule:' + slug, effect: effect,
                     description: description, target: null,
                     condition: condition, advice: [],
                     obligations: effect === model.EFFECT.DENY ? [{
                       id: TRANSACTION_TOKEN_ATTRIBUTE.REFUSAL,
                       on: effect, assignments: [{
                         attributeId: TRANSACTION_TOKEN_ATTRIBUTE.REASON,
                         category: null, issuer: null,
                         expression: B.value(TYPE.STRING, slug) }] }] : [] });
        log.debug("Leaving rule().");
      };
      const bag = function (category: string, id: string): any {
        log.debug("Entering bag().");
        log.debug("Leaving bag().");
        return B.designator(category, id, TYPE.STRING);
      };
      const words = function (values: string[]): any {
        log.debug("Entering words().");
        log.debug("Leaving words().");
        return B.apply(F1 + 'string-bag', values.map(function (one) {
          return B.value(TYPE.STRING, one);
        }));
      };
      const beyond = function (some: any, all: any): any {
        log.debug("Entering beyond().");
        log.debug("Leaving beyond().");
        return B.apply(F1 + 'not', [B.apply(F1 + 'string-subset',
                                            [some, all])]);
      };
      const none = function (some: any): any {
        log.debug("Entering none().");
        log.debug("Leaving none().");
        return B.apply(F1 + 'integer-equal', [
          B.apply(F1 + 'string-bag-size', [some]),
          B.value(TYPE.INTEGER, '0')]);
      };
      rule('relation', model.EFFECT.DENY, 'The subject token was issued to ' +
           'the client, is addressed to it or is signed by it, or is a ' +
           'Transaction Token.', beyond(
        B.requiredDesignator(env, TRANSACTION_TOKEN_ATTRIBUTE.RELATION,
                             TYPE.STRING),
        words(['issued-to', 'addressed-to', 'self-signed', 'transaction'])));
      const wanted = bag(resource, AGENT_ATTRIBUTE.SCOPE);
      rule('scope', model.EFFECT.DENY, 'A scope is named, and none that the ' +
           'subject token does not have.', B.apply(F1 + 'or', [none(wanted),
        beyond(wanted, bag(resource,
                           TRANSACTION_TOKEN_ATTRIBUTE.SUBJECT_SCOPE))]));
      rule('sign-on', model.EFFECT.DENY, 'The sign-on session a person\'s ' +
           'own token names is live.', beyond(
        bag(env, TRANSACTION_TOKEN_ATTRIBUTE.SIGN_ON), words(['live'])));
      const most = text('maximumReplacements', '8');
      // Not a number: the engine cannot read the literal, so every request
      // is an Indeterminate and is refused.
      rule('replacements', model.EFFECT.DENY, 'One is replaced at most ' +
           most + ' time(s).', B.apply(F1 + 'integer-greater-than', [
             B.apply(F1 + 'integer-one-and-only', [
               B.requiredDesignator(env,
                 TRANSACTION_TOKEN_ATTRIBUTE.REPLACEMENT, TYPE.INTEGER)]),
             B.value(TYPE.INTEGER, most)]));
      // An empty answer is the default's (`build()`), so none has a word.
      const outside = text('outsideIssuers', 'any');
      if (outside.toLowerCase() !== 'any') {
        // Absent for work that began here, which is beyond no list.
        rule('origin', model.EFFECT.DENY, 'Work that began at another ' +
             'issuer began at one of: ' + outside + '.', beyond(
          bag(env, TRANSACTION_TOKEN_ATTRIBUTE.ORIGIN_ISSUER),
          words(B.listOf(outside))));
      }
      if (text('boundClients', 'yes').toLowerCase() === 'yes') {
        // An absent host is an ordinary client, and no error.
        rule('bound', model.EFFECT.PERMIT, 'Permit a client that is bound ' +
             'to an agent host.', B.apply(F1 + 'not', [none(
               bag(subject, TRANSACTION_TOKEN_ATTRIBUTE.CLIENT_HOST))]));
      }
      const clients = B.listOf(text('clients', ''));
      if (clients.length) {
        rule('named', model.EFFECT.PERMIT, 'Permit ' + clients.join(', ') +
             '.', B.apply(F1 + 'string-at-least-one-member-of', [
               B.requiredDesignator(subject, model.ATTRIBUTE.SUBJECT_ID,
                                    TYPE.STRING), words(clients)]));
      }
      rule('client', model.EFFECT.DENY, 'Refuse every other client.', null);
      log.debug('Leaving buildTransactionTokenIssuance(). ' + rules.length +
                ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'WHO MAY BE ISSUED A TRANSACTION TOKEN. Asked for ' +
                     'every request for one, a replacement included, after ' +
                     'the client authenticated and its subject token was ' +
                     'verified. Disabling this entry refuses every client. ' +
                     'Deleting it brings back the built-in one.',
        combiningAlgId: model.RULE_ALG.FIRST_APPLICABLE,
        target: null,
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // THE ACCESS-CONTROL POLICY (2026-09-06). The second of this service's own
    // two, and the sibling of `role-issuance` above.
    //
    // That one answers "may this be ISSUED"; this one answers "may this
    // SUBJECT do this to this RESOURCE" — the admin console, the management
    // API, the User Portal, SCIM, the SPIRE Server API and the other surfaces
    // `common/access_gate.ts` lists.
    //
    // **THE SUBJECT IS ALWAYS THE SECURITY CONTEXT'S PERSON**, taken from the
    // session by `common/access_gate.ts` and never from the request. That is
    // not this policy's business — a PDP decides about the subject it is
    // handed — but it is the reason the decision means anything: a policy
    // engine deciding faithfully about a subject the caller nominated is
    // broken access control with extra steps.
    //
    // TWO QUESTIONS, BOTH OF WHICH MUST BE ANSWERED YES, and the second is the
    // one that could not have been written as an `if` in a handler:
    //
    //   1. does the subject satisfy the resource's ROLE requirement — holding
    //      one the resource names, or the resource naming none? The console's
    //      two roles are the first half; the second is what lets a surface
    //      nobody has narrowed behave as it did before there was a policy.
    //   2. does the subject satisfy the resource's OWNERSHIP requirement — the
    //      resource naming no owner, or **the subject BEING the owner**? That
    //      is the User Portal's whole rule, expressed as a comparison between
    //      two attributes rather than as an equality buried in a route.
    //
    // **THEY ARE CONJOINED AND NOT ALTERNATIVES, AND THE FIRST DRAFT GOT THAT
    // WRONG.** Written as three OR'd arms, "the resource requires nothing" was
    // true for the portal — which narrows nobody — so it swallowed the owner
    // comparison and any signed-in person could reach ANY OTHER PERSON'S
    // account. The build function carries the full account of it.
    //
    // Question 2 is why this exists. "You may manage your own account" and "a
    // helpdesk role may manage anybody's" are the same policy with one more
    // rule, and only one of those two sentences can be added to a document.
    // -----------------------------------------------------------------------
    id: 'access-control',
    label: 'Access control (this service\'s own)',
    blurb: 'The policy the embedded PEP asks before a subject reaches the ' +
           'admin console, the management API, the User Portal, SCIM or the ' +
           'SPIRE Server API.',
    what: 'Produces ONE Permit rule whose condition conjoins three ' +
          'questions: does the subject satisfy the resource\'s ROLE ' +
          'requirement (holding one it names, or it naming none), does it ' +
          'hold EVERY role the resource names as required-all (#454; none ' +
          'named asks nothing), AND does it satisfy ' +
          'the resource\'s OWNERSHIP requirement (the resource naming no ' +
          'owner, or the subject being that owner). Both must hold, so ' +
          'ownership is a constraint rather than a way round the roles. The ' +
          'combining algorithm is deny-unless-permit, so anything not ' +
          'permitted is refused rather than left to the PEP\'s bias. Because ' +
          'the requirement and the owner both travel in the REQUEST, one ' +
          'document decides for every surface — and adding a helpdesk role ' +
          'that may manage somebody else\'s account is a SECOND RULE in this ' +
          'policy rather than a change to this one or to any handler. Since ' +
          '#607 there is such a second rule: an OWNER holding OWNER_READ or ' +
          'OWNER_WRITE may administer, through the management API, a role, ' +
          'group, service account or application they own, or an agent ' +
          'they own or operate, within the ' +
          'actions listed for its kind, never one closed to its owners and ' +
          'never removing its last owner. Since #1030 a third rule decides ' +
          'the report API\'s rows: a report administrator reaches any ' +
          'definition or job, a report user one shared with a group they ' +
          'are in, for the listed actions; an owner reaches their own ' +
          'through the first rule, and an application only those. Since ' +
          '#2126 a report over a source for administrators (auditEvents, ' +
          'authActivity, credentialHolders, and any listed below) is ' +
          'permitted, by both rules, only to a subject holding ' +
          'REPORT_ADMIN. Since #3028 the administration of an AI agent, ' +
          'and of its hosts, holds, delegations, sessions, evidence links ' +
          'and standing approvals, is decided by rules of its own: one ' +
          'Permit, and a Deny for each reason to refuse.',
    parameters: [
      { name: 'permitOwner',
        label: 'Permit a subject to act on a resource they own',
        dflt: 'yes', type: 'string',
        help: 'yes or no. This is the User Portal\'s rule: a person may ' +
              'manage their own account and nobody else\'s. It is a ' +
              'CONSTRAINT rather than an alternative — a resource that names ' +
              'an owner is reachable only by that owner, whatever roles are ' +
              'held. Saying no leaves only the ownerless surfaces reachable, ' +
              'so the portal refuses everybody including its owner, which is ' +
              'a useful thing to be able to demonstrate and a terrible thing ' +
              'to leave on.' },
      { name: 'permitWhenNothingRequired',
        label: 'Permit when the resource requires no role at all',
        dflt: 'yes', type: 'string',
        help: 'yes or no. A surface nobody has narrowed then behaves as it ' +
              'did before there was a policy. Saying no denies every request ' +
              'that carries no requirement, which is how to see what a fully ' +
              'closed deployment looks like.' },
      { name: 'requireAuthenticated',
        label: 'Refuse a subject that did not authenticate',
        dflt: 'yes', type: 'string',
        help: 'yes or no. An unauthenticated session — the sign-in screen\'s ' +
              '"continue without signing in" — is a real subject here, and ' +
              'this conjunct keeps it out of every gated surface without ' +
              'anybody having to name it in a role.' },
      // THE OWNER RULE (#607): delegated administration of what a person
      // owns, through the management API. Each kind's actions are a
      // parameter, so a realm's override widens or narrows them without a
      // rebuild; the protections and the last-owner rule are not, because
      // they are what keeps owning something from becoming Admin.
      { name: 'permitOwnerAdministration',
        label: 'Permit an owner to administer what they own',
        dflt: 'yes', type: 'string',
        help: 'yes or no. The SECOND rule (#607): a person holding ' +
              'OWNER_READ or OWNER_WRITE may read or change, through ' +
              '/admin-api, a role, group, service account or application ' +
              'whose owner values name them or a group they are in — only ' +
              'with the actions listed below for its kind, never one closed ' +
              'to its owners, and never removing its last owner. No builds ' +
              'only the first rule, and an owner\'s token then reaches ' +
              'nothing.' },
      { name: 'ownerRoleActions', label: 'What an owner may do to a role',
        dflt: 'read, describe-role, add-member, remove-member, add-owner, ' +
              'remove-owner',
        type: 'list',
        help: 'Comma- or newline-separated: `read`, or the actions of POST ' +
              '/admin-api/roles/{action}. Never create-role or delete-role, ' +
              'and add-permission would let an owner make the role ' +
              'authorize more.' },
      { name: 'ownerGroupActions', label: 'What an owner may do to a group',
        dflt: 'read, add-member, add-owner, remove-owner', type: 'list',
        help: 'Comma- or newline-separated: `read`, or the actions of POST ' +
              '/admin-api/groups/{action}. Never create.' },
      { name: 'ownerServiceAccountActions',
        label: 'What an owner may do to a service account',
        dflt: 'read, add-service-account-owner, ' +
              'remove-service-account-owner, set-service-account-destination, ' +
              'rotate-password',
        type: 'list',
        help: 'Comma- or newline-separated: `read`, or the service-account ' +
              'actions of POST /admin-api/users/{action}. Never ' +
              'set-service-account, which could make the account a person ' +
              'again or replace its owners whole.' },
      { name: 'ownerApplicationActions',
        label: 'What an owner may do to an application',
        dflt: 'read, set, add, remove, update-fields, add-owner, ' +
              'remove-owner, regenerate-secret, rotate-secret, add-secret, ' +
              'remove-secret, owner-share, owner-unshare, owner-approve, ' +
              'owner-refuse',
        type: 'list',
        help: 'Comma- or newline-separated: `read`, or the actions of POST ' +
              '/admin-api/applications/{action}, and the four owner-* ' +
              'actions of POST /admin-api/uma/{action} on the ' +
              'application\'s UMA document (#1195). The four that write ' +
              'attributes are held to the next list. Never create or ' +
              'forget, and never reveal-secret.' },
      { name: 'ownerAgentActions',
        label: 'What an owner or an operator may do to an agent',
        dflt: AgentAdminRules.DEFAULTS.agent,
        type: 'list',
        help: 'Comma- or newline-separated: `read`, or the actions of POST ' +
              '/admin-api/agents/{action} (#3028). An agent\'s operators ' +
              'reach it by this rule too, and what an operator may not ' +
              'change is a list of its own, below. Never create.' },
      { name: 'ownerAgentHostActions',
        label: 'What an owner or an operator may do on an agent host',
        dflt: AgentAdminRules.DEFAULTS.host, type: 'list',
        help: 'Comma- or newline-separated: `read`, the actions of POST ' +
              '/admin-api/agent-holds/{action} (#3028) — hold every agent ' +
              'acting for one person on that host, and lift that ' +
              'hold (`restore`) — and `update`, which changes the host ' +
              'in the user portal. The person held cannot lift the hold, ' +
              'whatever is listed ' +
              'here.' },
      { name: 'ownerApplicationAttributes',
        label: 'The application attributes an owner may write',
        dflt: 'appName, description, appHomePageUrl, appCorsOrigin, ' +
              'oauthRedirectUri, oauthPostLogoutRedirectUri, ' +
              'oauthFrontchannelLogoutUri, oauthBackchannelLogoutUri, ' +
              'samlAssertionConsumerService, samlSingleLogoutService, ' +
              'oauthAllowedTokenResponseTypes',
        type: 'list',
        help: 'Comma- or newline-separated attribute names. set, add, remove ' +
              'and update-fields are permitted only when EVERY attribute ' +
              'they write is listed. Leave out what turns an application ' +
              'into a bigger credential: its scopes, roles, grant types, ' +
              'keys and delegation. oauthAllowedTokenResponseTypes is in ' +
              'the default by rcbj\'s decision on #1296: an owner may ' +
              'enable a token response type their realm allows, and the ' +
              'registry refuses one it does not.' },
      // THE REPORT RULE (#1030): a report administrator on any row, and a
      // shared group's member on the listed actions. An owner needs none of
      // it — the first rule permits them — and an application is never a
      // report administrator nor a group's member here, so it reaches only
      // what it owns whatever role it holds (rcbj's decision 4 on #1030).
      { name: 'permitReportSharing',
        label: 'Permit report administrators and shared groups on the ' +
               'report API',
        dflt: 'yes', type: 'string',
        help: 'yes or no. The THIRD rule (#1030): a PERSON holding ' +
              'REPORT_ADMIN reaches every report definition and job in the ' +
              'realm, and a person holding REPORT_USE reaches one shared ' +
              'with a group they are in, for the actions listed below. An ' +
              'owner reaches their own rows through the first rule whatever ' +
              'this says, and an application holding either role reaches ' +
              'only what it defined. No leaves every row to its owner.' },
      { name: 'reportSharedActions',
        label: 'What a shared group\'s member may do with a definition',
        dflt: 'read, run', type: 'list',
        help: 'Comma- or newline-separated: `read` (see the definition and ' +
              'its jobs, download a result), `run` (run it), `write` ' +
              '(change, share or delete it, which the default leaves to ' +
              'the owner and a report administrator).' },
      // THE REPORT SOURCES FOR ADMINISTRATORS (#2126): the catalog marks
      // auditEvents, authActivity and credentialHolders `adminOnly`, and the
      // report gate sends those as `report-admin-source`; this list adds
      // sources a realm's policy treats the same way, by `report-source`.
      { name: 'reportAdminSources',
        label: 'Further report sources only a report administrator may ' +
               'query',
        dflt: '', type: 'list',
        help: 'Comma- or newline-separated catalog source ids (#2126). A ' +
              'report over one of them — defined, run, previewed, ' +
              'scheduled or downloaded — is permitted only to a subject ' +
              'holding REPORT_ADMIN, as it always is for the sources the ' +
              'catalog marks for administrators (auditEvents, ' +
              'authActivity, credentialHolders), which this list cannot ' +
              'open. Empty adds none.' },
      // THE ACCESS REQUEST RULE (#1180): who may approve, deny or revoke an
      // AuthZEN access request — rcbj's decision 2, that self-approval and
      // separation of duties are policy rather than an `if`.
      { name: 'permitAccessRequestApproval',
        label: 'Permit the approvers an AuthZEN access request names',
        dflt: 'yes', type: 'string',
        help: 'yes or no. The FOURTH rule (#1180): a person the denying ' +
              'policy\'s advice named — holding its approver role, in its ' +
              'approver group, or an owner of the application — may ' +
              'approve, deny or revoke that access request (actions ' +
              'approve-access-request and revoke-access-request on ' +
              'resource authzen-access-request). ' +
              'No refuses every approver, so no request is ever approved. ' +
              'The first rule never permits this resource.' },
      { name: 'permitAdministratorApproval',
        label: 'Permit an Admin Write administrator to decide any access ' +
               'request',
        dflt: 'yes', type: 'string',
        help: 'yes or no. With yes, a person holding ADMIN_WRITE who acts ' +
              'through the management API (the console) may decide an ' +
              'access request the advice did not name them for. The ' +
              'self-approval rule below still holds for them.' },
      { name: 'forbidSelfApproval',
        label: 'Refuse an approver who is the request\'s subject or ' +
               'requester',
        dflt: 'yes', type: 'string',
        help: 'yes or no. With yes, a person any of whose names — ' +
              'username, DN, mail, urn:uuid: subject — is the access ' +
              'request\'s subject or the PEP that asked is refused the ' +
              'decision, whatever role they hold. A separation-of-duties ' +
              'rule of your own is a further Deny rule over the same ' +
              'facts.' }
    ].concat(AgentAdminRules.PARAMETERS),
    build: function (answers, options) {
      log.debug('Entering buildAccessControl().');
      const given = answers || {};
      const permitOwner = B.yes(given.permitOwner, true);
      const permitEmpty = B.yes(given.permitWhenNothingRequired, true);
      const requireAuth = B.yes(given.requireAuthenticated, true);

      // The same intersection test `role-issuance` uses, and for the same
      // reason: `any-of-any` is the only way XACML asks whether two bags share
      // a member.
      const holdsRequiredRole = B.apply(F3 + 'any-of-any', [
        { kind: 'function', functionId: F1 + 'string-equal' },
        B.designator(model.CATEGORY.ACCESS_SUBJECT, ISSUANCE_ATTRIBUTE.ROLE,
                     TYPE.STRING),
        B.designator(model.CATEGORY.RESOURCE, ISSUANCE_ATTRIBUTE.REQUIRED_ROLE,
                     TYPE.STRING)
      ]);

      // ---------------------------------------------------------------------
      // **OWNERSHIP IS A CONSTRAINT AND NOT AN ALTERNATIVE**, and this was the
      // defect the first draft shipped with. It was written as a third ARM —
      // permit when the subject holds a required role, OR when nothing is
      // required, OR when the subject owns the resource — and the middle arm
      // then swallowed the third: the User Portal requires no role, so
      // `requiredRole` is an empty bag, so the second arm is TRUE for
      // everybody, and the policy permitted any signed-in person to reach
      // ANOTHER PERSON'S account. The owner comparison was evaluated, was
      // false, and made no difference, because an `or` does not care.
      //
      // So the shape is a CONJUNCTION of two independent questions:
      //
      //   1. does the subject satisfy the resource's ROLE requirement —
      //      holding one it names, or it naming none;
      //   2. does the subject satisfy the resource's OWNERSHIP requirement —
      //      the resource naming no owner, or the subject BEING the owner.
      //
      // Both must hold. A surface with no owner (the console, the management
      // API, SCIM, the SPIRE Server API) answers question 2 vacuously and
      // behaves exactly as an RBAC policy; a surface with one (the portal)
      // adds ownership on top of whatever role it also requires, rather than
      // offering it as a way round.
      //
      // **A HELPDESK ROLE IS STILL A RULE AND NOT AN EDIT TO THIS ONE.** Under
      // deny-unless-permit, adding a second Permit rule targeted at
      // `manage-own` whose condition is "holds the helpdesk role" reaches
      // somebody else's account without touching this rule at all — which is
      // the property the whole document exists for, and which the OR spelling
      // was pretending to have while giving it to everybody.
      // ---------------------------------------------------------------------
      const roleArms = [holdsRequiredRole];

      if (permitEmpty) {
        // A bag-size test, because XACML cannot ask whether a designator
        // matched: an absent attribute and one with no values are the same
        // empty bag, and here both mean "nobody narrowed this".
        roleArms.push(B.apply(F1 + 'integer-equal', [
          B.apply(F1 + 'string-bag-size', [
            B.designator(model.CATEGORY.RESOURCE,
                         ISSUANCE_ATTRIBUTE.REQUIRED_ROLE, TYPE.STRING)
          ]),
          B.value(TYPE.INTEGER, '0')
        ]));
      }

      const satisfiesRole = roleArms.length === 1
        ? roleArms[0]
        : B.apply(F1 + 'or', roleArms);

      // The resource names nobody. The same bag-size reading as above, and it
      // is what makes this one policy serve every gated surface: only the
      // portal sets an owner, so for the rest this is true and the whole
      // ownership question is vacuous.
      const ownerless = B.apply(F1 + 'integer-equal', [
        B.apply(F1 + 'string-bag-size', [
          B.designator(model.CATEGORY.RESOURCE, ISSUANCE_ATTRIBUTE.OWNER,
                       TYPE.STRING)
        ]),
        B.value(TYPE.INTEGER, '0')
      ]);

      // **THE COMPARISON THAT COULD NOT HAVE BEEN AN `if`.** Two designators
      // compared to each other — the subject's id and the resource's owner —
      // which is a statement about the RELATIONSHIP between them rather than
      // about either one. `any-of-any` because both are bags.
      const isTheOwner = B.apply(F3 + 'any-of-any', [
        { kind: 'function', functionId: F1 + 'string-equal' },
        B.designator(model.CATEGORY.ACCESS_SUBJECT, model.ATTRIBUTE.SUBJECT_ID,
                     TYPE.STRING),
        B.designator(model.CATEGORY.RESOURCE, ISSUANCE_ATTRIBUTE.OWNER,
                     TYPE.STRING)
      ]);

      // `permitOwner: no` leaves `ownerless` alone, so a resource that names
      // an owner is refused to EVERYBODY — including the owner. That is what
      // the parameter's help says it does, and it is the only reading that
      // makes the setting demonstrable: the ownerless surfaces are
      // untouched by it, which is how somebody can see that the portal is the
      // surface the setting is about.
      const satisfiesOwnership = permitOwner
        ? B.apply(F1 + 'or', [ownerless, isTheOwner])
        : ownerless;

      const conjuncts = [];
      if (requireAuth) {
        // AUTHENTICATION IS A CONJUNCT rather than an arm, because it is a
        // precondition and not an alternative: holding a role must not admit
        // somebody who never signed in.
        //
        // `any-of` IS A 3.0 FUNCTION (F3) and not a 1.0 one. Written with F1
        // it is a function id nothing implements, and the engine answers
        // Indeterminate — which under deny-unless-permit is a Deny, so every
        // surface refused everybody and the reason said only "the policy
        // denied it". `any-of-all` is the 1.0 one, which is a different
        // function; the neighbouring namespace is the trap.
        conjuncts.push(B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + 'boolean-equal' },
          B.value(TYPE.BOOLEAN, 'true'),
          B.designator(model.CATEGORY.ACCESS_SUBJECT,
                       ISSUANCE_ATTRIBUTE.AUTHENTICATED, TYPE.BOOLEAN)
        ]));
      }
      conjuncts.push(satisfiesRole);
      // EVERY ROLE THE RESOURCE NAMES AS REQUIRED-ALL (#454), a third
      // question beside the two above: `all-of-any` holds when each required
      // role is among the subject's, and vacuously for an empty bag, so a
      // surface that names none is decided exactly as before. A conjunct
      // rather than an arm of `satisfiesRole` for the reason ownership is
      // one — it narrows, and must never be a way round the any-one.
      conjuncts.push(B.apply(F1 + 'all-of-any', [
        { kind: 'function', functionId: F1 + 'string-equal' },
        B.designator(model.CATEGORY.RESOURCE,
                     ISSUANCE_ATTRIBUTE.REQUIRED_ALL_ROLE, TYPE.STRING),
        B.designator(model.CATEGORY.ACCESS_SUBJECT, ISSUANCE_ATTRIBUTE.ROLE,
                     TYPE.STRING)
      ]));
      conjuncts.push(satisfiesOwnership);
      // NEVER AN ACCESS REQUEST (#1180): a role the request's resource
      // required would otherwise let its holder approve their own request,
      // round the fourth rule's self-approval refusal. A conjunct, so every
      // other resource is decided exactly as before.
      // NOR THE ADMINISTRATION OF AN AGENT (#3028), whose own rules decide.
      conjuncts.push(B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
        { kind: 'function', functionId: F1 + 'string-equal' },
        B.designator(model.CATEGORY.RESOURCE, model.ATTRIBUTE.RESOURCE_ID,
                     TYPE.STRING),
        B.apply(F1 + 'string-bag', [
          B.value(TYPE.STRING, 'authzen-access-request'),
          B.value(TYPE.STRING, AgentAdminRules.RESOURCE)])])]));
      // A REPORT SOURCE FOR ADMINISTRATORS (#2126, ASVS 5.0.0 8.2.3): a
      // question carrying an administrators' source — the catalog's mark,
      // `report-admin-source`, or a source this realm's policy lists in
      // `reportAdminSources`, by `report-source` — is permitted only to a
      // subject holding REPORT_ADMIN. A conjunct, so it narrows the owner
      // too: a REPORT_USE owner may not run their own report over the
      // audit ring. Every other question carries neither attribute, and is
      // decided exactly as before.
      const reportAdminSources = B.listOf(
        given.reportAdminSources === undefined ? ''
                                               : given.reportAdminSources);
      const holdsReportAdmin = B.apply(F1 + 'string-is-in', [
        B.value(TYPE.STRING, 'REPORT_ADMIN'),
        B.designator(model.CATEGORY.ACCESS_SUBJECT, ISSUANCE_ATTRIBUTE.ROLE,
                     TYPE.STRING)]);
      const noAdminSource = B.apply(F1 + 'integer-equal', [
        B.apply(F1 + 'string-bag-size', [
          B.designator(model.CATEGORY.RESOURCE,
                       ISSUANCE_ATTRIBUTE.REPORT_ADMIN_SOURCE, TYPE.STRING)]),
        B.value(TYPE.INTEGER, '0')]);
      const noListedSource = reportAdminSources.length
        ? B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.RESOURCE,
                       ISSUANCE_ATTRIBUTE.REPORT_SOURCE, TYPE.STRING),
          B.apply(F1 + 'string-bag', reportAdminSources.map(
            function (one: string): any {
              return B.value(TYPE.STRING, one);
            }))])])
        : null;
      const reportSourceAllowed = B.apply(F1 + 'or', [
        holdsReportAdmin,
        noListedSource ? B.apply(F1 + 'and', [noAdminSource, noListedSource])
                       : noAdminSource]);
      conjuncts.push(reportSourceAllowed);

      const condition = conjuncts.length === 1
        ? conjuncts[0]
        : B.apply(F1 + 'and', conjuncts);

      // ---------------------------------------------------------------------
      // THE SECOND RULE: AN OWNER ADMINISTERS WHAT THEY OWN (#607).
      //
      // **A RULE OF ITS OWN, NOT AN ARM OF THE FIRST** — the template's own
      // argument for a helpdesk role: under deny-unless-permit a new kind of
      // access is a new Permit rule, and the first rule is untouched, so an
      // administrator reaches everything they did and an owner reaches only
      // what this rule says. The management API asks one question carrying
      // both: ADMIN_READ or ADMIN_WRITE as the required role (the first
      // rule's), and OWNER_READ or OWNER_WRITE as the owner-required role
      // (this one's).
      //
      // EVERY CONJUNCT NARROWS, and each fails closed on an empty bag:
      //   * the subject authenticated, and holds the owner role the
      //     operation names (held ∩ carried, so a token without owner:write
      //     is not OWNER_WRITE);
      //   * the object is NOT protected — `false` asked for, not the absence
      //     of `true`, so an object the PIP could not answer for is closed;
      //   * one of the object's owners is the person or a group of theirs;
      //   * the action is one this kind's list names;
      //   * every attribute it writes is one an owner may write (vacuous for
      //     an action that writes none);
      //   * and it does not take the LAST owner off (rcbj's decision 3: only
      //     an administrator may leave an object with no owner).
      // ---------------------------------------------------------------------
      const permitOwnerAdministration =
        B.yes(given.permitOwnerAdministration, true);
      const listedOr = function (name: string, dflt: string): string[] {
        log.debug("Entering listedOr(). " + name);
        log.debug("Leaving listedOr().");
        return B.listOf(given[name] === undefined ? dflt : given[name]);
      };
      const stringBag = function (values: string[]): any {
        log.debug("Entering stringBag().");
        log.debug("Leaving stringBag().");
        return B.apply(F1 + 'string-bag', values.map(function (one) {
          return B.value(TYPE.STRING, one);
        }));
      };
      const R = model.CATEGORY.RESOURCE;
      const ownerActions: Record<string, string[]> = {
        'role': listedOr('ownerRoleActions',
          'read, describe-role, add-member, remove-member, add-owner, ' +
          'remove-owner'),
        'group': listedOr('ownerGroupActions',
          'read, add-member, add-owner, remove-owner'),
        'service-account': listedOr('ownerServiceAccountActions',
          'read, add-service-account-owner, remove-service-account-owner, ' +
          'set-service-account-destination, rotate-password'),
        'application': listedOr('ownerApplicationActions',
          'read, set, add, remove, update-fields, add-owner, remove-owner, ' +
          'regenerate-secret, rotate-secret, add-secret, remove-secret, ' +
          'owner-share, owner-unshare, owner-approve, owner-refuse')
        // An agent and an agent host are not here (#3028): their own rules
        // decide, `xacml/agent_admin_rules.ts`.
      };
      // #1296: the token response types an application may use are an
      // owner's to enable (rcbj's decision), within what the realm allows —
      // applications.js refuses a value the realm does not (STS-REG-0364).
      const ownerAttributes = listedOr('ownerApplicationAttributes',
        'appName, description, appHomePageUrl, appCorsOrigin, ' +
        'oauthRedirectUri, oauthPostLogoutRedirectUri, ' +
        'oauthFrontchannelLogoutUri, oauthBackchannelLogoutUri, ' +
        'samlAssertionConsumerService, samlSingleLogoutService, ' +
        'oauthAllowedTokenResponseTypes');
      // One arm per kind with an action list: the object is of that kind
      // AND the action is on its list.
      const actionArms = Object.keys(ownerActions).filter(function (kind) {
        return ownerActions[kind].length > 0;
      }).map(function (kind) {
        return B.apply(F1 + 'and', [
          B.apply(F1 + 'string-is-in', [
            B.value(TYPE.STRING, kind),
            B.designator(R, ISSUANCE_ATTRIBUTE.OBJECT_KIND, TYPE.STRING)]),
          B.apply(F3 + 'any-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(model.CATEGORY.ACTION,
                         ISSUANCE_ATTRIBUTE.ADMIN_ACTION, TYPE.STRING),
            stringBag(ownerActions[kind])])]);
      });
      const ownerConjuncts = [
        B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + 'boolean-equal' },
          B.value(TYPE.BOOLEAN, 'true'),
          B.designator(model.CATEGORY.ACCESS_SUBJECT,
                       ISSUANCE_ATTRIBUTE.AUTHENTICATED, TYPE.BOOLEAN)]),
        B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.ACCESS_SUBJECT,
                       ISSUANCE_ATTRIBUTE.ROLE, TYPE.STRING),
          B.designator(R, ISSUANCE_ATTRIBUTE.OWNER_REQUIRED_ROLE,
                       TYPE.STRING)]),
        B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + 'boolean-equal' },
          B.value(TYPE.BOOLEAN, 'false'),
          B.designator(R, ISSUANCE_ATTRIBUTE.OBJECT_PROTECTED,
                       TYPE.BOOLEAN)]),
        B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.ACCESS_SUBJECT,
                       ISSUANCE_ATTRIBUTE.OWNER_IDENTITY, TYPE.STRING),
          B.designator(R, ISSUANCE_ATTRIBUTE.OBJECT_OWNER, TYPE.STRING)]),
        actionArms.length === 1 ? actionArms[0]
          : (actionArms.length ? B.apply(F1 + 'or', actionArms)
                               : B.value(TYPE.BOOLEAN, 'false')),
        ownerAttributes.length
          ? B.apply(F1 + 'all-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(R, ISSUANCE_ATTRIBUTE.OBJECT_ATTRIBUTE, TYPE.STRING),
            stringBag(ownerAttributes)])
          : B.apply(F1 + 'integer-equal', [
            B.apply(F1 + 'string-bag-size', [
              B.designator(R, ISSUANCE_ATTRIBUTE.OBJECT_ATTRIBUTE,
                           TYPE.STRING)]),
            B.value(TYPE.INTEGER, '0')]),
        // NEVER THE LAST OWNER (rcbj's decision 3 on #607).
        B.apply(F1 + 'or', [
          B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(model.CATEGORY.ACTION,
                         ISSUANCE_ATTRIBUTE.ADMIN_ACTION, TYPE.STRING),
            stringBag(['remove-owner', 'remove-service-account-owner'])])]),
          B.apply(F1 + 'integer-greater-than', [
            B.apply(F1 + 'string-bag-size', [
              B.designator(R, ISSUANCE_ATTRIBUTE.OBJECT_OWNER,
                           TYPE.STRING)]),
            B.value(TYPE.INTEGER, '1')])])
      ];
      // ---------------------------------------------------------------------
      // THE THIRD RULE: REPORT ADMINISTRATORS AND SHARED GROUPS (#1030).
      //
      // Until #1030 `report/rights.ts` decided this with an `if`: an
      // administrator sees everything, an owner their own, a shared group's
      // member what was shared. The owner is the first rule's business — the
      // report gate puts the row's owner in `resource-owner` and the token's
      // subject in `subject-id` — and this rule is the other two sentences,
      // TARGETED at the report API so that no other surface's question can
      // trip it, and conjoined so that each narrows:
      //   * the subject authenticated, and holding a role the resource
      //     requires (REPORT_USE or REPORT_ADMIN, the gate's any-one);
      //   * the subject a PERSON (`subject-kind` is `user`) — an application
      //     holding a report role is an owner and nothing else, which is
      //     rcbj's decision 4: it reaches, runs, edits and deletes only what
      //     it defined;
      //   * and then EITHER REPORT_ADMIN among its roles, OR the action one
      //     of `reportSharedActions` AND a group among the row's shared
      //     groups that the PIP says the person is in (`owner-identity`
      //     against `report-shared-group`, the owner rule's comparison).
      // A question about the API rather than a row carries no shared group,
      // so the second arm is false for it, and the first rule decides it.
      // ---------------------------------------------------------------------
      const permitReportSharing = B.yes(given.permitReportSharing, true);
      const sharedActions = listedOr('reportSharedActions', 'read, run');
      const isAPerson = B.apply(F1 + 'string-is-in', [
        B.value(TYPE.STRING, 'user'),
        B.designator(model.CATEGORY.ACCESS_SUBJECT,
                     ISSUANCE_ATTRIBUTE.SUBJECT_KIND, TYPE.STRING)]);
      const isReportAdmin = B.apply(F1 + 'string-is-in', [
        B.value(TYPE.STRING, 'REPORT_ADMIN'),
        B.designator(model.CATEGORY.ACCESS_SUBJECT, ISSUANCE_ATTRIBUTE.ROLE,
                     TYPE.STRING)]);
      const sharedWithTheirGroup = B.apply(F1 + 'and', [
        sharedActions.length
          ? B.apply(F3 + 'any-of-any', [
            { kind: 'function', functionId: F1 + 'string-equal' },
            B.designator(model.CATEGORY.ACTION, model.ATTRIBUTE.ACTION_ID,
                         TYPE.STRING),
            stringBag(sharedActions)])
          : B.value(TYPE.BOOLEAN, 'false'),
        B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(model.CATEGORY.ACCESS_SUBJECT,
                       ISSUANCE_ATTRIBUTE.OWNER_IDENTITY, TYPE.STRING),
          B.designator(R, ISSUANCE_ATTRIBUTE.REPORT_SHARED_GROUP,
                       TYPE.STRING)])]);
      const reportRule = {
        id: options.idBase + ':rule:report-administrators-and-shares',
        effect: model.EFFECT.PERMIT,
        description: 'Permit a PERSON holding REPORT_ADMIN any report ' +
                     'definition or job of the realm, and a person holding ' +
                     'a report role the actions ' +
                     (sharedActions.join(', ') || '(none)') + ' on one ' +
                     'shared with a group they are in (#1030). An owner ' +
                     'reaches their own through the first rule; an ' +
                     'application reaches only what it defined. A report ' +
                     'over a source for administrators is REPORT_ADMIN\'s ' +
                     'alone (#2126).',
        // `report-api` is `common/access_gate.ts`'s RESOURCE.REPORT_API,
        // which the report gate sends as the resource-id; written out
        // because this file may not require that module's dependents.
        target: B.targetOf([[
          B.match(F1 + 'string-equal', B.value(TYPE.STRING, 'report-api'),
                  B.designator(R, model.ATTRIBUTE.RESOURCE_ID,
                               TYPE.STRING))]]),
        condition: B.apply(F1 + 'and', [
          B.apply(F3 + 'any-of', [
            { kind: 'function', functionId: F1 + 'boolean-equal' },
            B.value(TYPE.BOOLEAN, 'true'),
            B.designator(model.CATEGORY.ACCESS_SUBJECT,
                         ISSUANCE_ATTRIBUTE.AUTHENTICATED, TYPE.BOOLEAN)]),
          holdsRequiredRole,
          isAPerson,
          B.apply(F1 + 'or', [isReportAdmin, sharedWithTheirGroup]),
          // An administrators' source (#2126) narrows a share as it
          // narrows the owner in the first rule: a REPORT_USE member of a
          // group an audit report is shared with may see it, not run it.
          reportSourceAllowed]),
        obligations: [], advice: []
      };

      // ---------------------------------------------------------------------
      // THE FOURTH RULE: WHO MAY DECIDE AN AUTHZEN ACCESS REQUEST (#1180).
      //
      // Asked by `authzen/authzen_access_request.ts` before a person
      // approves, denies or revokes one, from the portal or the console,
      // TARGETED at that question alone. Every conjunct narrows:
      //   * the subject authenticated;
      //   * EITHER the advice named them (`approver-eligible`, computed from
      //     the role, the group and the owners it names), OR — with
      //     `permitAdministratorApproval` — they hold ADMIN_WRITE and act
      //     through the management API;
      //   * and — with `forbidSelfApproval` — none of their names is the
      //     request's subject or its requester: the comparison is over
      //     lowercased bags, so `Alice` and `alice` are one person.
      // ---------------------------------------------------------------------
      const permitApproval = B.yes(given.permitAccessRequestApproval, true);
      const permitAdminApproval =
        B.yes(given.permitAdministratorApproval, true);
      const forbidSelf = B.yes(given.forbidSelfApproval, true);
      const S = model.CATEGORY.ACCESS_SUBJECT;
      const named = B.apply(F3 + 'any-of', [
        { kind: 'function', functionId: F1 + 'boolean-equal' },
        B.value(TYPE.BOOLEAN, 'true'),
        B.designator(S, ISSUANCE_ATTRIBUTE.APPROVER_ELIGIBLE, TYPE.BOOLEAN)]);
      const administrator = B.apply(F1 + 'and', [
        B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, 'admin-api'),
          B.designator(model.CATEGORY.ENVIRONMENT,
                       ISSUANCE_ATTRIBUTE.APPROVER_DOOR, TYPE.STRING)]),
        B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, 'ADMIN_WRITE'),
          B.designator(S, ISSUANCE_ATTRIBUTE.ROLE, TYPE.STRING)])]);
      const notThem = function (attribute: string): any {
        log.debug("Entering notThem().");
        log.debug("Leaving notThem().");
        return B.apply(F1 + 'not', [B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(S, ISSUANCE_ATTRIBUTE.APPROVER_IDENTITY, TYPE.STRING),
          B.designator(R, attribute, TYPE.STRING)])]);
      };
      const approvalConjuncts = [
        B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + 'boolean-equal' },
          B.value(TYPE.BOOLEAN, 'true'),
          B.designator(S, ISSUANCE_ATTRIBUTE.AUTHENTICATED, TYPE.BOOLEAN)]),
        permitAdminApproval ? B.apply(F1 + 'or', [named, administrator])
                            : named
      ].concat(forbidSelf
        ? [notThem(ISSUANCE_ATTRIBUTE.ACCESS_REQUEST_SUBJECT),
           notThem(ISSUANCE_ATTRIBUTE.ACCESS_REQUEST_REQUESTER)]
        : []);
      const approvalRule = {
        id: options.idBase + ':rule:access-request-approvers',
        effect: model.EFFECT.PERMIT,
        description: 'Permit a person to approve, deny or revoke an AuthZEN ' +
                     'access request (#1180) when the denying policy\'s ' +
                     'advice named them — its approver role, its approver ' +
                     'group, or the application\'s owners' +
                     (permitAdminApproval ? ' — or they hold ADMIN_WRITE ' +
                       'and act through the management API' : '') +
                     (forbidSelf ? ', and none of their names is the ' +
                       'request\'s subject or the PEP that asked it' : '') +
                     '.',
        // `authzen-access-request` and `approve-access-request` are
        // `common/access_gate.ts`'s RESOURCE.AUTHZEN_ACCESS_REQUEST and
        // ACTION.APPROVE_ACCESS_REQUEST, written out for the report rule's
        // reason.
        // `revoke-access-request` (#1203) is ACTION.REVOKE_ACCESS_REQUEST,
        // permitted wherever an approval is: the same approvers, the same
        // self-approval rule. A realm that wants the two apart overrides
        // this document.
        target: B.targetOf([[
          B.match(F1 + 'string-equal',
                  B.value(TYPE.STRING, 'authzen-access-request'),
                  B.designator(R, model.ATTRIBUTE.RESOURCE_ID,
                               TYPE.STRING))], [
          B.match(F1 + 'string-equal',
                  B.value(TYPE.STRING, 'approve-access-request'),
                  B.designator(model.CATEGORY.ACTION,
                               model.ATTRIBUTE.ACTION_ID, TYPE.STRING)),
          B.match(F1 + 'string-equal',
                  B.value(TYPE.STRING, 'revoke-access-request'),
                  B.designator(model.CATEGORY.ACTION,
                               model.ATTRIBUTE.ACTION_ID, TYPE.STRING))]]),
        condition: B.apply(F1 + 'and', approvalConjuncts),
        obligations: [], advice: []
      };

      const ownerRule = {
        id: options.idBase + ':rule:owner-administers-what-they-own',
        effect: model.EFFECT.PERMIT,
        description: 'Permit an OWNER (#607) to read or change, through ' +
                     'the management API, a role, group, service account ' +
                     'or application whose owners name them or a group ' +
                     'they are in: holding the owner role the operation ' +
                     'names, the object not closed to its owners, the ' +
                     'action one this kind allows, every attribute written ' +
                     'one an owner may write, and never the last owner ' +
                     'taken off.',
        target: null,
        condition: B.apply(F1 + 'and', ownerConjuncts),
        obligations: [], advice: []
      };

      log.debug('Leaving buildAccessControl(). ' + conjuncts.length +
                ' conjunct(s), ' + roleArms.length + ' role arm(s)' +
                (permitOwnerAdministration ? ', and the owner rule.' : '.'));
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'THE ACCESS-CONTROL POLICY. The embedded PEP asks this ' +
                     'before a subject reaches the admin console, the ' +
                     'management API, the User Portal, SCIM or the SPIRE ' +
                     'Server API. It permits when the subject satisfies the ' +
                     'resource\'s ROLE requirement — holding a role it ' +
                     'requires' +
                     (permitEmpty ? ', or the resource requiring none' : '') +
                     ' — AND holds EVERY role it names as required-all, ' +
                     'where it names any, AND satisfies its OWNERSHIP ' +
                     'requirement: the ' +
                     'resource names no owner' +
                     (permitOwner ? ', or the subject IS that owner, which ' +
                                    'is how a person reaches their own ' +
                                    'account and nobody else\'s' : '') +
                     (requireAuth ? '. A subject that did not authenticate ' +
                                    'is refused whatever else is true' : '') +
                     (permitOwnerAdministration
                       ? '. A second rule (#607) permits an OWNER to ' +
                         'administer what they own through the management ' +
                         'API, within the actions its kind allows'
                       : '') +
                     (permitReportSharing
                       ? '. A third rule (#1030) permits a report ' +
                         'administrator any report definition or job, and ' +
                         'a shared group\'s member the listed actions on ' +
                         'one shared with them'
                       : '') +
                     '. A report over a source the catalog marks for ' +
                     'administrators' +
                     (reportAdminSources.length ? ', or over ' +
                       reportAdminSources.join(', ') : '') +
                     ', is permitted only to a subject holding ' +
                     'REPORT_ADMIN (#2126)' +
                     (permitApproval
                       ? '. A fourth rule (#1180) permits the approvers an ' +
                         'AuthZEN access request names to decide it, and ' +
                         'the first rule never permits that resource'
                       : '') +
                     '. The rules about AI agents (#3028) decide who may ' +
                     'administer one and who may answer its approvals' +
                     '. Everything else is denied: the combining algorithm ' +
                     'is deny-unless-permit, so an access decision does not ' +
                     'depend on a PEP\'s bias.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        // NO TARGET, for `role-issuance`'s reason: one caller asks this
        // document and only ever about an access decision, so a target
        // restating that could only refuse a request the PEP would not have
        // made — as NotApplicable, which under deny-unless-permit reads as a
        // Deny nobody can explain.
        target: null,
        variables: {},
        rules: [{
          id: options.idBase + ':rule:may-reach-it',
          effect: model.EFFECT.PERMIT,
          description: 'Permit when the subject satisfies the resource\'s ' +
                       'role requirement AND its ownership requirement. ' +
                       'Ownership is a constraint rather than a way round ' +
                       'the roles: a resource that names an owner is ' +
                       'reachable only by that owner.',
          target: null,
          condition: condition,
          obligations: [], advice: []
        }].concat(permitOwnerAdministration ? [ownerRule] : [])
          .concat(permitReportSharing ? [reportRule] : [])
          .concat(permitApproval ? [approvalRule] : [])
          // The rules about AI agents (#3028), each targeted at its own
          // resource.
          .concat(AgentAdminRules.build(B, given, options.idBase)),
        obligations: [], advice: []
      };
    }
  },
  {
    id: 'rbac',
    label: 'Role-based (RBAC)',
    blurb: 'A permission is granted to a ROLE, and the role is an attribute ' +
           'of the subject. The shape most deployments already have.',
    what: 'Produces one Permit rule per role, each matching a role value ' +
          'against a subject attribute and — where the role is limited to ' +
          'certain actions — those actions too. The combining algorithm is ' +
          'deny-unless-permit, so anything not granted is denied and the ' +
          'answer never depends on the PEP\'s bias.',
    parameters: [
      { name: 'roleAttribute', label: 'The subject attribute holding the role',
        dflt: 'employeeType', type: 'string',
        help: 'A bare directory attribute name is read off the person\'s own ' +
              'entry by the PIP. `employeeType` is what the seeded people ' +
              'here carry.' },
      { name: 'adminRoles', label: 'Roles that may do anything',
        dflt: 'admin', type: 'list',
        help: 'Comma- or newline-separated. Each gets a rule with no action ' +
              'restriction.' },
      { name: 'readerRoles', label: 'Roles limited to certain actions',
        dflt: 'staff', type: 'list',
        help: 'Each gets a rule that also matches the actions below.' },
      { name: 'readerActions', label: 'The actions those roles may perform',
        dflt: 'GET, HEAD', type: 'list',
        help: 'Matched against the standard action-id attribute.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildRbac().');
      const roleAttribute = answers.roleAttribute || 'employeeType';
      const actions = B.listOf(answers.readerActions);
      const rules = [];
      B.listOf(answers.adminRoles).forEach(function (role) {
        rules.push({
          id: options.idBase + ':rule:' + B.slug(role) + '-anything',
          effect: model.EFFECT.PERMIT,
          description: 'Anyone whose ' + roleAttribute + ' is "' + role +
                       '" may perform any action.',
          target: B.targetOf([[
            B.match(F1 + 'string-equal', B.value(TYPE.STRING, role),
                    B.designator(model.CATEGORY.ACCESS_SUBJECT,
                                 roleAttribute, TYPE.STRING))
          ]]),
          condition: null, obligations: [], advice: []
        });
      });
      B.listOf(answers.readerRoles).forEach(function (role) {
        rules.push({
          id: options.idBase + ':rule:' + B.slug(role) + '-limited',
          effect: model.EFFECT.PERMIT,
          description: 'Anyone whose ' + roleAttribute + ' is "' + role +
                       '" may perform ' +
                       (actions.length ? actions.join(', ') : 'any action') +
                       '.',
          // TWO AnyOf GROUPS, WHICH IS AN AND. The role must match AND the
          // action must be one of the listed ones. Putting both matches in one
          // AllOf would also be an AND but would require BOTH to be about the
          // same category, and putting them in one AnyOf would be an OR —
          // which is the mistake that grants every action to anybody holding
          // the role.
          target: B.targetOf([
            [B.match(F1 + 'string-equal', B.value(TYPE.STRING, role),
                     B.designator(model.CATEGORY.ACCESS_SUBJECT,
                                  roleAttribute, TYPE.STRING))],
            actions.map(function (action) {
              return B.match(F1 + 'string-equal',
                             B.value(TYPE.STRING, action),
                             B.designator(model.CATEGORY.ACTION,
                                          model.ATTRIBUTE.ACTION_ID,
                                          TYPE.STRING));
            })
          ]),
          condition: null, obligations: [], advice: []
        });
      });
      log.debug('Leaving buildRbac(). ' + rules.length + ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'Role-based access control on the subject attribute "' +
                     roleAttribute + '". Anything not granted below is ' +
                     'denied, because the combining algorithm is ' +
                     'deny-unless-permit.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: null,
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // AN MCP SERVER BEHIND A GATEWAY (#3257): the policy that goes with the
    // ready set of gateway rules (`authzen/ext_authz_rules.ts`, mcpSet()),
    // which names three actions. An ordinary policy: it permits what it says,
    // for whoever asks with a token for the application, and an agent's
    // delegation is asked apart from it, as always.
    // -----------------------------------------------------------------------
    id: 'mcp-server',
    label: 'MCP server behind a gateway',
    blurb: 'Which tools of one MCP server may be called, asked by a gateway ' +
           'through AuthZEN or external authorization. It goes with the ' +
           'gateway rules an application gets for an MCP server.',
    what: 'Produces a Policy that applies to AuthZEN questions about one ' +
          'application. One rule permits a session with the server ' +
          '(mcp.connect) and the list of its tools (mcp.list), and one ' +
          'permits a call (mcp.call) of the tools you name. The combining ' +
          'algorithm is deny-unless-permit, so every other tool is refused. ' +
          'Add a condition to the second rule to say who may call them.',
    parameters: [
      { name: 'application', label: 'The application',
        dflt: 'example-mcp-server', type: 'string',
        help: 'The identifier of the application that stands for the MCP ' +
              'server.' },
      { name: 'tools', label: 'Tools that may be called',
        dflt: '', type: 'list',
        help: 'Names as the server lists them, separated by commas or line ' +
              'ends. With none, no call is permitted.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildMcpServer().');
      const is = function (value: string, category: string, id: string) {
        log.debug('Entering is(). ' + id);
        log.debug('Leaving is().');
        return B.match(F1 + 'string-equal', B.value(TYPE.STRING, value),
                       B.designator(category, id, TYPE.STRING));
      };
      const action = function (name: string) {
        log.debug('Entering action(). ' + name);
        log.debug('Leaving action().');
        return is(name, model.CATEGORY.ACTION, model.ATTRIBUTE.ACTION_ID);
      };
      const application = String(answers.application || '');
      const tools = B.listOf(answers.tools);
      const rules: any[] = [{
        id: options.idBase + ':rule:connect-and-list',
        effect: model.EFFECT.PERMIT,
        description: 'A session with the server, and the list of its tools.',
        target: B.targetOf([[action('mcp.connect'), action('mcp.list')]]),
        condition: null, obligations: [], advice: []
      }];
      if (tools.length) {
        rules.push({
          id: options.idBase + ':rule:call',
          effect: model.EFFECT.PERMIT,
          description: 'A call of ' + tools.join(', ') + '.',
          target: B.targetOf([[action('mcp.call')],
            [is('tool', model.CATEGORY.RESOURCE,
                'urn:sts:xacml:authzen:resource-type')],
            tools.map(function (tool: string) {
              return is(tool, model.CATEGORY.RESOURCE,
                        model.ATTRIBUTE.RESOURCE_ID);
            })]),
          condition: null, obligations: [], advice: []
        });
      }
      log.debug('Leaving buildMcpServer(). ' + rules.length + ' rule(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'What a gateway may let through to the MCP server "' +
                     application + '". Anything not permitted below is ' +
                     'denied.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: B.targetOf([
          [is('authzen', model.CATEGORY.ENVIRONMENT,
              'urn:sts:xacml:protocol')],
          [is(application, model.CATEGORY.ENVIRONMENT,
              'urn:sts:xacml:authzen:application')]]),
        variables: {},
        rules: rules,
        obligations: [], advice: []
      };
    }
  },
  {
    id: 'abac',
    label: 'Attribute-based (ABAC)',
    blurb: 'A permission is granted on what is TRUE about the subject, the ' +
           'resource and the action — no roles anywhere.',
    what: 'Produces one Permit rule whose Target selects the resource and ' +
          'whose Condition is the conjunction of every attribute test you ' +
          'ask for. This is the shape that shows what XACML is actually ' +
          'for: the condition is an expression rather than a lookup, so a ' +
          'rule can compare two attributes with each other rather than each ' +
          'against a constant.',
    parameters: [
      { name: 'resource', label: 'The resource this applies to',
        dflt: 'https://example.test/records', type: 'string',
        help: 'Matched against the standard resource-id attribute. Leave it ' +
              'empty to apply to every resource.' },
      { name: 'actions', label: 'The actions it permits',
        dflt: 'GET', type: 'list',
        help: 'Comma- or newline-separated. Empty means any action.' },
      { name: 'subjectAttribute', label: 'A subject attribute to test',
        dflt: 'departmentNumber', type: 'string',
        help: 'A bare directory attribute name, read off the person\'s own ' +
              'entry by the PIP.' },
      { name: 'subjectValue', label: 'The value it must equal',
        dflt: '42', type: 'string',
        help: 'Compared as a string.' },
      { name: 'clearanceAttribute',
        label: 'A numeric subject attribute (optional)',
        dflt: '', type: 'string',
        help: 'If set, the rule additionally requires this attribute to be ' +
              'at least the level below. This is the part RBAC cannot ' +
              'express without a role per level.' },
      { name: 'clearanceMinimum', label: 'The minimum it must reach',
        dflt: '3', type: 'string', help: 'An integer.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildAbac().');
      const actions = B.listOf(answers.actions);
      const groups = [];
      if (answers.resource) {
        groups.push([B.match(F1 + 'anyURI-equal',
                             B.value(TYPE.ANYURI, answers.resource),
                             B.designator(model.CATEGORY.RESOURCE,
                                          model.ATTRIBUTE.RESOURCE_ID,
                                          TYPE.ANYURI))]);
      }
      if (actions.length) {
        groups.push(actions.map(function (action) {
          return B.match(F1 + 'string-equal', B.value(TYPE.STRING, action),
                         B.designator(model.CATEGORY.ACTION,
                                      model.ATTRIBUTE.ACTION_ID,
                                      TYPE.STRING));
        }));
      }
      const tests = [];
      if (answers.subjectAttribute) {
        // `string-is-in(value, bag)` rather than
        // `string-equal(value, one-and-only(bag))`, and the difference is the
        // whole reason to prefer it: a person with TWO values for the
        // attribute makes `one-and-only` Indeterminate, and makes `is-in`
        // true if either matches. A multi-valued directory attribute is the
        // normal case, not the exception.
        tests.push(B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, answers.subjectValue || ''),
          B.designator(model.CATEGORY.ACCESS_SUBJECT,
                       answers.subjectAttribute, TYPE.STRING)
        ]));
      }
      if (answers.clearanceAttribute) {
        tests.push(B.apply(F1 + 'integer-greater-than-or-equal', [
          B.apply(F1 + 'integer-one-and-only', [
            B.designator(model.CATEGORY.ACCESS_SUBJECT,
                         answers.clearanceAttribute, TYPE.INTEGER)
          ]),
          B.value(TYPE.INTEGER, answers.clearanceMinimum || '0')
        ]));
      }
      // A Condition must be exactly one boolean. One test is that test; two or
      // more are an `and`; none at all means the Target alone decides, and the
      // rule carries no Condition rather than one that is trivially true —
      // `and()` with no arguments IS true, and writing it would be a puzzle
      // for the next reader.
      let condition = null;
      if (tests.length === 1) {
        condition = tests[0];
      } else if (tests.length > 1) {
        condition = B.apply(F1 + 'and', tests);
      }
      log.debug('Leaving buildAbac(). ' + tests.length + ' test(s).');
      return {
        kind: 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'Attribute-based access control. The Target selects the ' +
                     'resource and action; the Condition is what must be ' +
                     'true about the subject. Anything not permitted is ' +
                     'denied.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: null,
        variables: {},
        rules: [{
          id: options.idBase + ':rule:permit',
          effect: model.EFFECT.PERMIT,
          description: 'Permit when every attribute test holds.',
          target: B.targetOf(groups),
          condition: condition,
          obligations: [], advice: []
        }],
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // AN APPLICATION'S DEFAULT FINE-GRAINED POLICY (#564).
    //
    // Every application created gets one (rcbj's decision 2), written by
    // `xacml/fga_policies.ts` into `ou=policies` carrying the application's
    // identifier in `xacmlApplication`; it decides the details of the
    // `authorization_details` types that application declares, once FGA is
    // enforced on it.
    //
    // **ONE PERMIT RULE, AND THAT IS A DECISION RATHER THAN AN ABSENCE.**
    // An empty deny-unless-permit document (`blank`) would refuse every
    // detail the moment an administrator switched enforcement on; an empty
    // permit-unless-deny one would answer Permit by FALLING THROUGH, which
    // reads in an audit row exactly like a policy that decided. A rule whose
    // Effect is Permit and whose Target is empty says, in the document,
    // "this application allows every detail of its types", which is what a
    // new application should do, and gives the editor the obvious place to
    // narrow it: the rule's Target or Condition. deny-unless-permit around
    // it, so that the day somebody deletes the rule the policy refuses
    // rather than turning NotApplicable — and later phases refuse anything
    // that is not a Permit anyway.
    //
    // The PolicyId is derived from the identifier (`fgaPolicyId()`), not from
    // the entry name, so the document says whose it is wherever it is read.
    // -----------------------------------------------------------------------
    id: 'fga-default',
    label: 'Application fine-grained authorization (default)',
    blurb: 'The default policy an application owns for the details of its ' +
           'own authorization_details types: one rule permitting every ' +
           'detail. Every application gets one when it is created; edit ' +
           'its rule to narrow what the application allows.',
    what: 'Produces a Policy whose PolicyId is derived from the ' +
          'application\'s identifier, with one Permit rule and no Target, ' +
          'under deny-unless-permit. It is a real decision rather than a ' +
          'fallback: removing the rule makes the policy deny. A policy ' +
          'created from this template here is an ordinary policy; the one ' +
          'an application owns is created with the application.',
    parameters: [
      { name: 'application', label: 'The application\'s identifier',
        dflt: 'example-application', type: 'string',
        help: 'Its client_id, entityID, wtrealm, AppliesTo or service ' +
              'principal name. The PolicyId is derived from it, with every ' +
              'character outside letters, digits and -._~ percent-encoded.' }
    ],
    build: function (answers) {
      log.debug('Entering buildFgaDefault().');
      const application = String(answers.application || '');
      const policyId = PolicyBuilders.fgaPolicyId(application);
      log.debug('Leaving buildFgaDefault(). ' + policyId);
      return {
        kind: 'Policy',
        id: policyId,
        version: '1.0',
        description: 'The fine-grained authorization policy of the ' +
                     'application "' + application + '". It decides each ' +
                     'authorization detail of that application\'s types, ' +
                     'and permits every one until its rule is narrowed.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: null,
        variables: {},
        rules: [{
          id: policyId + ':rule:permit-every-detail',
          effect: model.EFFECT.PERMIT,
          description: 'Every authorization detail of this application\'s ' +
                       'types is permitted. Narrow this rule\'s Target or ' +
                       'add a Condition to decide otherwise.',
          target: null,
          condition: null, obligations: [], advice: []
        }],
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // THE REALM'S USER-MANAGED ACCESS POLICY (#1168 phase 1): the first of
    // the three layers an RPT permission is decided by. BUILT IN AND CALLED
    // rather than seeded, for `role-issuance`'s reason — every realm has it
    // out of the box, with nothing to delete, and an `ou=policies` entry
    // named in `uma.authorizationPolicy` overrides it (`uma/uma_pep.ts`
    // reads it as `xacml_role_pep.ts` reads the issuance policy; a DISABLED
    // entry does not fall back).
    //
    // IT IS THE ADMINISTRATOR'S LAYER: which resource servers, clients and
    // claim sources may take part at all, and whether anybody is known yet.
    // The rules are DENIES, one per gate, plus the two Permits below, under
    // deny-overrides so that a Deny wins over a Permit and — the point of
    // the algorithm — an Indeterminate reaches the PEP:
    //
    //   uma-resource-server-declared   Deny: the resource server is not
    //                                  declared for the protocol `uma`
    //   uma-client-grant-type          Deny: the client did not register
    //                                  the UMA grant type
    //   uma-claim-issuer-declared      Deny: a pushed claim_token's issuer
    //                                  is not one the realm declared
    //   uma-requesting-party-required  a MustBePresent subject-id, so with
    //                                  nobody known the answer is
    //                                  Indeterminate over a missing
    //                                  attribute of the access-subject
    //                                  category — which the PEP answers as
    //                                  `need_info` (decision 6). It never
    //                                  Denies: with somebody known its
    //                                  condition is false.
    //   uma-owner-self                 Permit: the requesting party is the
    //                                  owner
    //   uma-participants-permitted     Permit: a requesting party is known
    //
    // The last rule is what makes the OWNER's layer reachable: #1168's
    // design named `uma-owner-self` as the only built-in Permit, and read
    // literally that would refuse every share at this layer before the
    // owner's document was asked, which is the opposite of what a share is
    // for. The design's sentence that holds is "a realm tightens by adding
    // a rule": a Deny added here wins over both Permits.
    //
    // The TARGET is `protocol == uma`, so an operator's override named in
    // `uma.authorizationPolicy` that was built from another template still
    // speaks only to UMA questions.
    // -----------------------------------------------------------------------
    id: 'uma-authorization',
    label: 'User-Managed Access authorization (this service\'s own)',
    blurb: 'The realm\'s layer of every UMA 2.0 permission: which resource ' +
           'servers, clients and claim issuers may take part, that a ' +
           'requesting party must be known (or claims are asked for), and ' +
           'that an owner may always reach their own resources. The ' +
           'resource owner\'s own document and the resource server\'s ' +
           'fine-grained policy are asked after it.',
    what: 'Produces a Policy under deny-overrides: three Deny rules, one ' +
          'per gate (an undeclared resource server, a client without the ' +
          'UMA grant type, an undeclared claim issuer); a rule whose ' +
          'MustBePresent subject-id turns "nobody is known" into an ' +
          'Indeterminate over a missing attribute, which the UMA endpoint ' +
          'answers as need_info; and two Permits, one for the owner ' +
          'asking about their own resource and one for any known ' +
          'requesting party. A Deny a realm adds wins over both. The ' +
          'Target is protocol == uma.',
    parameters: [],
    build: function (answers, options) {
      log.debug('Entering buildUmaAuthorization().');
      const S = model.CATEGORY.ACCESS_SUBJECT;
      const R = model.CATEGORY.RESOURCE;
      const E = model.CATEGORY.ENVIRONMENT;
      const V = xacmlRequest.VOCABULARY;
      const base = options.idBase;
      const deny = function (id: string, description: string,
                             category: string, attributeId: string): any {
        log.debug('Entering deny().');
        log.debug('Leaving deny().');
        return {
          id: base + ':rule:' + id,
          effect: model.EFFECT.DENY,
          description: description,
          target: null,
          condition: B.apply(F1 + 'not',
                             [B.holdsTrue(category, attributeId)]),
          obligations: [], advice: []
        };
      };
      const policy = {
        kind: 'Policy',
        id: base,
        version: '1.0',
        description: 'The realm\'s User-Managed Access policy: the first ' +
                     'layer of every UMA 2.0 permission (#1168). The ' +
                     'resource owner\'s own document and, where the ' +
                     'resource server enforces one, its fine-grained ' +
                     'policy decide after it; every layer must Permit.',
        combiningAlgId: model.RULE_ALG.DENY_OVERRIDES,
        target: B.targetOf([[
          B.match(F1 + 'string-equal', B.value(TYPE.STRING, 'uma'),
                  B.designator(E, V.PROTOCOL, TYPE.STRING))
        ]]),
        variables: {},
        rules: [
          deny('uma-resource-server-declared',
               'The resource server that registered the resource is not ' +
               'an application declared for the protocol uma.',
               R, V.UMA_RESOURCE_SERVER_DECLARED),
          deny('uma-client-grant-type',
               'The client presenting the permission ticket did not ' +
               'register the UMA grant type ' +
               '(urn:ietf:params:oauth:grant-type:uma-ticket).',
               S, V.UMA_CLIENT_GRANT_DECLARED),
          deny('uma-claim-issuer-declared',
               'A pushed claim_token names an issuer this realm has not ' +
               'declared (its own, or a declared assertion issuer).',
               S, V.UMA_CLAIM_ISSUER_DECLARED),
          {
            id: base + ':rule:uma-requesting-party-required',
            effect: model.EFFECT.DENY,
            description: 'Nobody is known yet: the requesting party has ' +
                         'to be identified before anything is decided. ' +
                         'Its subject-id MUST be present, so with no ' +
                         'requesting party the answer is Indeterminate ' +
                         'over the missing attribute, which the UMA ' +
                         'endpoint answers as need_info; with one it ' +
                         'denies nothing.',
            target: null,
            condition: B.apply(F1 + 'integer-equal', [
              B.apply(F1 + 'string-bag-size', [
                B.requiredDesignator(S, model.ATTRIBUTE.SUBJECT_ID,
                                     TYPE.STRING)
              ]),
              B.value(TYPE.INTEGER, '0')
            ]),
            obligations: [], advice: []
          },
          {
            id: base + ':rule:uma-owner-self',
            effect: model.EFFECT.PERMIT,
            description: 'The requesting party is the resource owner: an ' +
                         'owner may always reach their own resources.',
            target: null,
            condition: B.holdsTrue(S, V.UMA_REQUESTING_PARTY_IS_OWNER),
            obligations: [], advice: []
          },
          {
            id: base + ':rule:uma-participants-permitted',
            effect: model.EFFECT.PERMIT,
            description: 'A requesting party is known, and no gate above ' +
                         'denied: the realm has nothing against this ' +
                         'question, and the owner\'s document decides ' +
                         'next. A realm tightens by adding a Deny rule.',
            target: null,
            condition: B.holdsTrue(S, V.UMA_REQUESTING_PARTY_KNOWN),
            obligations: [], advice: []
          }
        ],
        obligations: [], advice: []
      };
      log.debug('Leaving buildUmaAuthorization(). ' + policy.rules.length +
                ' rule(s).');
      return policy;
    }
  },
  {
    // -----------------------------------------------------------------------
    // A RESOURCE OWNER'S OWN DOCUMENT, AS IT STARTS (#1168 phase 1): the
    // second layer, created from this row at the owner's first share and
    // kept in `uma.ownerPolicies` — never in ou=policies, never the root,
    // never in `repository()`'s map, never sent to a remote PEP (rcbj's
    // decision 1 on #1168). Decided ALONE through `decidePolicy()` with no
    // repository, as an application's fine-grained policy is.
    //
    // deny-unless-permit, for `fga-default`'s reason the other way round: a
    // person's document starts by sharing NOTHING, and an owner with no
    // document at all is NotApplicable, which the PEP refuses — absence is
    // never consent. The one rule, `owner-self`, lets the owner reach their
    // own resource; every share the portal's form writes is a further
    // Permit rule of a fixed shape (phase 3), and a rule the form did not
    // write is drawn as a custom rule.
    //
    // A Policy rather than a PolicySet, though #1168's design says the
    // latter in passing: the form writes RULES, and a PolicySet would hold
    // them one Policy deeper for no reader's benefit. The PolicyId is
    // derived from the owner's key (`umaOwnerPolicyId()`), so the document
    // says whose it is wherever it is read.
    // -----------------------------------------------------------------------
    id: 'uma-owner-default',
    label: 'User-Managed Access, a resource owner\'s document (default)',
    blurb: 'What a resource owner\'s own UMA document is before they have ' +
           'shared anything: one rule letting the owner reach their own ' +
           'resources, under deny-unless-permit. Every share the portal ' +
           'form saves is a further rule in it.',
    what: 'Produces a Policy whose PolicyId is derived from the owner\'s ' +
          'key, with one Permit rule, owner-self (the requesting party is ' +
          'the owner), under deny-unless-permit. It shares nothing by ' +
          'itself. A policy created from this template here is an ' +
          'ordinary policy; the one an owner holds lives in the UMA ' +
          'store and is written by /portal/shared.',
    parameters: [
      { name: 'owner', label: 'The owner\'s key',
        dflt: 'urn:uuid:00000000-0000-4000-8000-000000000000',
        type: 'string',
        help: 'A person\'s subject (urn:uuid:<entryUUID>), or an ' +
              'application\'s identifier where the application owns ' +
              'resources (umaOwnsResources). The PolicyId is derived ' +
              'from it.' }
    ],
    build: function (answers) {
      log.debug('Entering buildUmaOwnerDefault().');
      const owner = String(answers.owner || '');
      const policyId = PolicyBuilders.umaOwnerPolicyId(owner);
      const V = xacmlRequest.VOCABULARY;
      log.debug('Leaving buildUmaOwnerDefault(). ' + policyId);
      return {
        kind: 'Policy',
        id: policyId,
        version: '1.0',
        description: 'The User-Managed Access document of the resource ' +
                     'owner "' + owner + '": who may reach which of their ' +
                     'registered resources, with which scopes. It shares ' +
                     'nothing until a share rule is added.',
        combiningAlgId: model.RULE_ALG.DENY_UNLESS_PERMIT,
        target: null,
        variables: {},
        rules: [{
          id: UMA_ATTRIBUTE.OWNER_SELF_RULE,
          effect: model.EFFECT.PERMIT,
          description: 'The owner may always reach their own resources.',
          target: null,
          condition: B.holdsTrue(model.CATEGORY.ACCESS_SUBJECT,
                                 V.UMA_REQUESTING_PARTY_IS_OWNER),
          obligations: [], advice: []
        }],
        obligations: [], advice: []
      };
    }
  },
  {
    // -----------------------------------------------------------------------
    // THE BLANK ONE, AND IT IS THE ODD ROW IN THIS TABLE.
    //
    // Every other template here is an argument — RBAC against ABAC, and the
    // two documents this service asks about itself. This one makes no
    // argument at all: it produces an EMPTY Policy or an EMPTY PolicySet with
    // a name, a version and a combining algorithm and nothing inside it, and
    // hands it to the editor.
    //
    // The header of this file says a template is "the first twenty clicks
    // already made", and that sentence is why this row did not exist for the
    // first four. It is still true of the other four; what it missed is that
    // SOMEBODY WHO WANTS TO WRITE THE POLICY THEMSELVES had no door at all.
    // Deleting the rules out of an RBAC policy is not the same starting point
    // — it leaves the RBAC PolicyId, the RBAC description and whatever the
    // template's own name was — and until this row the only way to reach an
    // empty document was to write ALFA, which is a second language to learn
    // before you may use the editor at all.
    //
    // **THIS IS ALSO THE ONLY WAY TO CREATE A PolicySet FROM THE CONSOLE.**
    // The other four all build a `Policy`, so the whole PolicySet half of the
    // editor — nested policies, `PolicyIdReference`, the policy-combining
    // menu, which is a different set of URIs from the rule-combining one —
    // was reachable only by importing ALFA's `policyset`. That was a gap
    // rather than a decision, and it is closed by a parameter rather than by
    // a fifth and sixth row, because the two documents differ in their
    // children and in nothing else a person choosing between them cares
    // about.
    //
    // WHAT IT DECIDES BEFORE YOU EDIT IT, which is the thing to know before
    // making it the root: an empty deny-unless-permit document DENIES. It
    // does not answer NotApplicable and it is not inert. That is the same
    // choice `xacml_editor.ts` makes for a child policy added in the editor,
    // and for the same reason — this editor is LIVE, so a blank document that
    // started life permitting whatever reached it would be a hole opened by
    // pressing Create. The `blurb` says so on the page, because the person
    // pressing Create is exactly the person who has not read this file.
    // -----------------------------------------------------------------------
    id: 'blank',
    label: 'Blank (for the brave)',
    blurb: 'An empty document with nothing in it: a name, a version and a ' +
           'combining algorithm. IT DENIES EVERYTHING until you add a rule, ' +
           'because deny-unless-permit over nothing at all is a Deny — so ' +
           'build it before you make it the root.',
    what: 'Produces a Policy with no rules, or a PolicySet with no policies. ' +
          'No Target, so it applies to every request; deny-unless-permit, so ' +
          'it refuses every one of them until you say otherwise. This is the ' +
          'starting point for writing a policy in the editor rather than ' +
          'editing one somebody else shaped, and it is the only way to ' +
          'create a PolicySet here without importing ALFA. The combining ' +
          'algorithm is a dropdown on the document\'s own row in the editor, ' +
          'so it is not a parameter here.',
    parameters: [
      { name: 'kind', label: 'Policy or PolicySet', dflt: 'policy',
        type: 'string',
        help: 'policy or policyset. A Policy holds RULES and a PolicySet ' +
              'holds POLICIES — a nested one, or a PolicyIdReference naming ' +
              'another entry in this repository, which is how a PDP reaches ' +
              'more than one document. ANYTHING BUT "policyset" MEANS A ' +
              'POLICY, which is the reading `yes` and `no` get everywhere ' +
              'else on these forms; the Kind column on this page says which ' +
              'you got before you have clicked anything else.' }
    ],
    build: function (answers, options) {
      log.debug('Entering buildBlank().');
      const given = answers || {};
      const set = String(given.kind || '').trim().toLowerCase() === 'policyset';
      const policy: any = {
        kind: set ? 'PolicySet' : 'Policy',
        id: options.idBase,
        version: '1.0',
        description: 'An empty ' + (set ? 'PolicySet' : 'Policy') +
                     ' to build on. It ' +
                     (set ? 'holds no policies' : 'holds no rules') +
                     ' yet, and deny-unless-permit over nothing at all is a ' +
                     'DENY — so this document refuses every request until ' +
                     'you put something in it. Edit this description: it is ' +
                     'what the next person reads first.',
        // DENY-UNLESS-PERMIT, and the two spellings are genuinely different
        // URIs rather than one with a word swapped — a PolicySet carrying the
        // rule-combining spelling names an algorithm that does not exist for
        // it. `xacml_editor.ts` chooses the menu by the node for the same
        // reason.
        combiningAlgId: set ? model.POLICY_ALG.DENY_UNLESS_PERMIT
                            : model.RULE_ALG.DENY_UNLESS_PERMIT,
        // NO TARGET, so it applies to every request. An empty document that
        // applied to nothing would be TWO things to undo before it decided
        // anything, and the second one is invisible: a target nobody added is
        // easy to add, where a target that is there and matches nothing looks
        // exactly like a policy that is working.
        target: null,
        obligations: [], advice: []
      };
      if (set) {
        policy.children = [];
      } else {
        policy.variables = {};
        policy.rules = [];
      }
      log.debug('Leaving buildBlank(). An empty ' + policy.kind + '.');
      return policy;
    }
  }
];

/**
 * The catalogue of policy templates and the builder that fills one in.
 *
 * Adding a template is a row in `TEMPLATES` and nothing else; the console
 * and the management API list what is there.
 */
class XacmlTemplates {
  /**
   * The issuance attribute identifiers.
   */
  static readonly ISSUANCE_ATTRIBUTE = ISSUANCE_ATTRIBUTE;
  static readonly SCOPE_ATTRIBUTE = SCOPE_ATTRIBUTE;
  /**
   * The per-right GNAP question's action-id and obligation (#432).
   */
  static readonly GNAP_RIGHT_ATTRIBUTE = GNAP_RIGHT_ATTRIBUTE;
  /**
   * The risk attribute identifiers.
   */
  static readonly RISK_ATTRIBUTE = RISK_ATTRIBUTE;
  /**
   * The authentication attribute identifiers.
   */
  static readonly AUTHN_ATTRIBUTE = AUTHN_ATTRIBUTE;
  /**
   * The device attribute identifiers.
   */
  static readonly DEVICE_ATTRIBUTE = DEVICE_ATTRIBUTE;
  static readonly HARDWARE_TOKEN_ATTRIBUTE = HARDWARE_TOKEN_ATTRIBUTE;
  static readonly PROTOCOL_ATTRIBUTE = PROTOCOL_ATTRIBUTE;
  /**
   * The transfer questions' action-ids and attribute identifiers (#98).
   */
  static readonly TRANSFER_ATTRIBUTE = TRANSFER_ATTRIBUTE;
  static readonly PASSKEY_ATTRIBUTE = PASSKEY_ATTRIBUTE;
  /** The User-Managed Access questions' action-ids and obligation (#1168). */
  static readonly UMA_ATTRIBUTE = UMA_ATTRIBUTE;
  static readonly EXCHANGE_ATTRIBUTE = EXCHANGE_ATTRIBUTE;
  /**
   * The risk-response action-ids.
   */
  static readonly RISK_RESPONSE = RISK_RESPONSE;
  /**
   * The received-signal attribute identifiers.
   */
  static readonly SIGNAL_ATTRIBUTE = SIGNAL_ATTRIBUTE;
  /**
   * The signal-response action-ids.
   */
  static readonly SIGNAL_RESPONSE = SIGNAL_RESPONSE;
  /**
   * The attribute identifiers of an agent and its delegation (#3028).
   */
  static readonly AGENT_ATTRIBUTE = AGENT_ATTRIBUTE;

  /** What a policy says of a standing approval beside its decision. */
  static readonly AGENT_REPEAT_ADVICE = AGENT_REPEAT_ADVICE;
  static readonly TRANSACTION_TOKEN_ATTRIBUTE = TRANSACTION_TOKEN_ATTRIBUTE;
  /**
   * The template table.
   */
  static readonly TEMPLATES = TEMPLATES;

  /**
   * Builds the catalogue over the dependencies given.
   *
   * @param deps - the logger and the template table
   */
  constructor(private readonly deps: XacmlTemplatesDeps) {
    deps.log.debug("Entering XacmlTemplates.constructor().");
    deps.log.debug("Leaving XacmlTemplates.constructor().");
  }

  // What the composition root passes: the real table and logger.
  /**
   * Returns the real table and logger, as the composition root passes them.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): XacmlTemplatesDeps {
    helpers.log.debug("Entering XacmlTemplates.defaultDeps().");
    helpers.log.debug("Leaving XacmlTemplates.defaultDeps().");
    return {
      log: log,
      templates: TEMPLATES
    };
  }

  /**
   * Finds a template by its id.
   *
   * @param id - the template id
   * @returns the template row, or null when there is none
   */
  lookup(id: string): TemplateRow | null {
    const { log, templates } = this.deps;
    log.debug("Entering XacmlTemplates.lookup().");
    log.debug("Leaving XacmlTemplates.lookup().");
    return templates.filter(function (one) {
      return one.id === id;
    })[0] || null;
  }

  // -------------------------------------------------------------------------
  // BUILD ONE.
  //
  // `answers` is whatever the form or the management API sent; missing
  // parameters fall back to the row's `dflt`, so a caller may send none at all
  // and get the documented example. That is deliberate: the management API's
  // "create from template" with an empty body should produce something,
  // because the first thing anybody does with an API is call it with nothing.
  // -------------------------------------------------------------------------
  /**
   * Builds a policy model from a template and the answers given.
   *
   * A missing or blank answer takes the parameter's default, so a caller
   * that sends nothing gets the documented example.
   * @param id - the template id
   * @param answers - the parameter answers by name
   * @param options - an optional `name` for the policy and `idBase` for its
   * identifiers
   * @returns `{ ok: true, policy, answers, template }`, or `{ ok: false, why }`
   * for an unknown template
   */
  build(id: string, answers?: Record<string, unknown> | null,
        options?: { name?: string; idBase?: string } | null): BuildResult {
    const { log, templates } = this.deps;
    log.debug('Entering XacmlTemplates.build(). template=' + id);
    const template = this.lookup(id);
    if (!template) {
      log.debug('Leaving XacmlTemplates.build(). No such template.');
      return { ok: false,
               why: 'There is no template "' + id + '". The ones here are: ' +
                    templates.map(function (one) {
                      return one.id;
                    }).join(', ') + '.' };
    }
    const settings = options || {};
    const filled: Record<string, string> = {};
    template.parameters.forEach(function (parameter) {
      const given = answers ? answers[parameter.name] : undefined;
      filled[parameter.name] = (given === undefined || given === null ||
                                String(given).trim() === '')
        ? parameter.dflt : String(given).trim();
    });
    const name = settings.name || template.id;
    const policy = template.build(filled, {
      idBase: settings.idBase || 'urn:sts:xacml:policy:' + B.slug(name)
    });
    // A PolicySet HAS NO `rules`, and this line said `undefined rule(s)` for
    // one from the moment the blank template could build one. What a document
    // holds is named by what it IS.
    log.debug('Leaving XacmlTemplates.build(). ' +
      (policy.kind === 'PolicySet'
        ? (policy.children || []).length + ' child policy(ies).'
        : (policy.rules || []).length + ' rule(s).'));
    return { ok: true, policy: policy, answers: filled, template: template };
  }

  // What the console and the management API list. Derived, so a template
  // added to the table above appears in both with no second edit.
  /**
   * Lists every template with its parameters, for the console and the
   * management API.
   *
   * @returns one summary object per template
   */
  catalogue(): object[] {
    const { log, templates } = this.deps;
    log.debug("Entering XacmlTemplates.catalogue().");
    log.debug("Leaving XacmlTemplates.catalogue().");
    return templates.map(function (one) {
      return { id: one.id, label: one.label, blurb: one.blurb, what: one.what,
               parameters: one.parameters.map(function (parameter) {
                 return { name: parameter.name, label: parameter.label,
                          help: parameter.help, type: parameter.type,
                          dflt: parameter.dflt };
               }) };
    });
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<XacmlTemplates>(
  'xacml/xacml_templates',
  () => new XacmlTemplates(XacmlTemplates.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Policy templates: working XACML policies to start editing from, built as
 * the policy model rather than as XML text.
 *
 * Exports both classes, the attribute vocabularies the PEPs and policies
 * share, and facades that forward to the installed instance.
 * @namespace
 */
export = {
  XacmlTemplates: XacmlTemplates,
  installInstance: (instance: XacmlTemplates): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  PolicyBuilders: PolicyBuilders,
  ISSUANCE_ATTRIBUTE: XacmlTemplates.ISSUANCE_ATTRIBUTE,
  SCOPE_ATTRIBUTE: XacmlTemplates.SCOPE_ATTRIBUTE,
  GNAP_RIGHT_ATTRIBUTE: XacmlTemplates.GNAP_RIGHT_ATTRIBUTE,
  RISK_ATTRIBUTE: XacmlTemplates.RISK_ATTRIBUTE,
  AUTHN_ATTRIBUTE: XacmlTemplates.AUTHN_ATTRIBUTE,
  DEVICE_ATTRIBUTE: XacmlTemplates.DEVICE_ATTRIBUTE,
  HARDWARE_TOKEN_ATTRIBUTE: XacmlTemplates.HARDWARE_TOKEN_ATTRIBUTE,
  PROTOCOL_ATTRIBUTE: XacmlTemplates.PROTOCOL_ATTRIBUTE,
  TRANSFER_ATTRIBUTE: XacmlTemplates.TRANSFER_ATTRIBUTE,
  PASSKEY_ATTRIBUTE: XacmlTemplates.PASSKEY_ATTRIBUTE,
  UMA_ATTRIBUTE: XacmlTemplates.UMA_ATTRIBUTE,
  EXCHANGE_ATTRIBUTE: XacmlTemplates.EXCHANGE_ATTRIBUTE,
  RISK_RESPONSE: XacmlTemplates.RISK_RESPONSE,
  SIGNAL_ATTRIBUTE: XacmlTemplates.SIGNAL_ATTRIBUTE,
  SIGNAL_RESPONSE: XacmlTemplates.SIGNAL_RESPONSE,
  AGENT_ATTRIBUTE: XacmlTemplates.AGENT_ATTRIBUTE,
  AGENT_REPEAT_ADVICE: XacmlTemplates.AGENT_REPEAT_ADVICE,
  TRANSACTION_TOKEN_ATTRIBUTE: XacmlTemplates.TRANSACTION_TOKEN_ATTRIBUTE,
  TEMPLATES: XacmlTemplates.TEMPLATES,
  lookup: slot.forward('lookup'),
  build: slot.forward('build'),
  catalogue: slot.forward('catalogue'),
  listOf: PolicyBuilders.listOf,
  slug: PolicyBuilders.slug,
  fgaPolicyId: PolicyBuilders.fgaPolicyId,
  umaOwnerPolicyId: PolicyBuilders.umaOwnerPolicyId
};
