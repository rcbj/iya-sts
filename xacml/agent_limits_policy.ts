// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_limits_policy.ts
//
// ---------------------------------------------------------------------------
// AN AGENT DOES NOT CHANGE WHAT LIMITS AGENTS, AS A POLICY (#3028,
// 2026-12-23).
//
// What limits an agent is settings, policies, roles and the revocations
// already made, and an administrator may edit every one of them. So this
// policy is not one of those: like `agent_boundary.ts` it is built here,
// never stored, and evaluated by the engine directly. Turning XACML off,
// replacing the access-control policy or answering its template another way
// changes nothing in it.
//
// `common/agent_limits.ts` gathers the facts and asks. FIRST-APPLICABLE: each
// rule denies one thing and names it in an obligation, and the last permits.
// `CALLER` and `READ` are required designators, so a question that leaves
// either out is Indeterminate, and that refuses.
//
// WHAT IS GOVERNED IS LISTED HERE and nowhere else. `tests/agent_limits.js`
// fails for a setting that is on no list, for one the agent rules read that is
// not on the first, and for a write of the management API whose area no list
// knows. A setting or an area on none is refused. ONE SETTING IS ASKED ABOUT
// AT A TIME, because an ordinary one beside another would answer for it.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import model = require('./xacml_model');
import templates = require('./xacml_templates');

type Json = any;

const { log } = helpers;
const B = templates.PolicyBuilders;
const TYPE = model.TYPE;
const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
const F3 = 'urn:oasis:names:tc:xacml:3.0:function:';
const NS = 'urn:sts:xacml:agent-governance:';

/** The facts. All are the environment's. */
const FACT = Object.freeze({
  // `agent`, or `unreadable` where who asks could not be told.
  CALLER: NS + 'caller',
  // Whether everything the question needs was read.
  READ: NS + 'read',
  // The settings a write names.
  SETTING: NS + 'setting',
  // The first part of a management API path, and the whole of it.
  AREA: NS + 'area',
  OPERATION: NS + 'operation',
  // What is written, where it is not a route: a word of `WRITES`.
  WRITE: NS + 'write',
  // What the entry or the role written is: a word of `STATES`.
  STATE: NS + 'state'
});

/** What a store says is being written. */
const WRITES = Object.freeze({
  setting: 'setting',
  policy: 'policy',
  reset: 'reset',
  realm: 'realm',
  // An agent's own SPIFFE ID or certificate, presented where it would
  // administer SPIFFE or be a person of the directory.
  trust: 'trust',
  bind: 'bind',
  entry: 'entry',
  route: 'route'
});

/** What an entry or a role is, to the caller and to this service. */
const STATES = Object.freeze({
  right: 'right-of-caller',
  administrator: 'administrator',
  // A group whose members nobody acts for, or one inside it.
  shielded: 'nobody-acts-for'
});

/** The settings that decide what an agent may do, by how a key begins. */
const SETTING_PREFIXES: ReadonlyArray<string> = Object.freeze([
  'agents.', 'attributeSources.', 'xacml.', 'conditionalAccess.', 'authzen.',
  'risk.', 'roles.', 'admin.', 'adminApi.', 'delegation.', 'transactions.',
  'scim.agent', 'scim.auth', 'scim.scope', 'portalPages.agent']);

/** And the others, each by its key. */
const SETTINGS: ReadonlyArray<string> = Object.freeze([
  'global.mode', 'scim.protectAdministrators', 'oid4vci.agentCredentials',
  'oauth2.delegatedPermissionsEnforced', 'oauth2.clientAssertionSkewS',
  // How far an agent's own actor token may be from this clock, and how
  // long it may live (`common/agent_proof.ts`, #3597).
  'oauth2.clockSkewS', 'oauth2.jwtBearerMaxLifetimeS',
  'authn.deviceBoundSessions']);

/** What this service trusts, its keys, and where its secrets are kept. */
const TRUST_SETTINGS: ReadonlyArray<string> = Object.freeze([
  'cells.', 'cluster.', 'cose.', 'crypto.', 'est.', 'acme.', 'scep.',
  'federation.', 'keys.', 'krb5.', 'oidfed.', 'openpgp.', 'outboundTls.',
  'persistence.', 'piv.', 'pki.', 'pskc.', 'scheduler.', 'secrets.',
  'signing.', 'spiffe.', 'tls.', 'workers.']);

/** What is recorded, and where the records and the signals go. */
const RECORD_SETTINGS: ReadonlyArray<string> = Object.freeze([
  'audit.', 'auditExport.', 'caep.', 'cspReports.', 'global.logLevel',
  'risc.', 'ssf.']);

/** Which credentials, clients and connections are accepted, and how many. */
const ACCEPTED_SETTINGS: ReadonlyArray<string> = Object.freeze([
  'account.', 'appPasswords.', 'applications.', 'authn.', 'backupCodes.',
  'certSignIn.', 'credentials.', 'debugger.', 'devices.', 'did.', 'global.',
  'gnap.', 'groups.', 'hardwareTokens.', 'hotp.', 'http.', 'ldap.', 'listener',
  'logout.', 'mail.', 'malwareScan.', 'oauth2.', 'oid4vc.', 'oid4vci.',
  'oid4vp.', 'oidcRp.', 'realms.', 'report.', 'saml.', 'saml11.', 'saml2.',
  'scim.', 'scimClient.', 'security.', 'selfService.', 'totp.', 'uma.', 'vc.',
  'vcApi.', 'webauthn.', 'wsfed.', 'wstrust.', 'yubiotp.']);

/**
 * What an agent with the right to write settings does write: how this service
 * looks and what it is called. By how a key begins, and by the whole key,
 * which counts before the three lists above.
 */
const ORDINARY_PREFIXES: ReadonlyArray<string> = Object.freeze([
  'branding.', 'portal.', 'portalPages.', 'profilePhoto.']);
const ORDINARY_SETTINGS: ReadonlyArray<string> = Object.freeze([
  'caep.reasonLanguage', 'mail.expiryReminderDays',
  'mail.expiryReminderKinds', 'mail.expiryReminders', 'mail.fromName',
  'oauth2.errorPageAutoRedirectS', 'oid4vci.issuerDisplayName',
  'oidfed.contacts', 'oidfed.logoUri', 'oidfed.organizationName',
  'oidfed.organizationUri', 'oidfed.policyUri', 'risc.reasonLanguage',
  'saml.organizationDisplayName', 'saml.organizationName',
  'saml.organizationUrl', 'scim.maxResults', 'totp.issuer', 'webauthn.rpName']);

/** The operations that write a policy or what one reads. */
const POLICY_OPERATIONS: ReadonlyArray<string> = Object.freeze([
  '/xacml/', '/conditional-access/', '/attribute-sources/', '/risk/',
  '/agent-risk/', '/signals/', '/policies/transfer/import',
  '/applications/fga-', '/roles/set-eligibility-policy']);

/** The operations that write what this service trusts or its keys. */
const TRUST_OPERATIONS: ReadonlyArray<string> = Object.freeze([
  '/pki/', '/keys/', '/encryption/', '/scep/reissue-ra', '/federation/',
  '/claim-providers/', '/oidfed/', '/truststores/', '/tls/', '/spiffe/',
  '/kerberos/trusts/', '/kerberos/principals/', '/secret-destinations/',
  '/hardware-tokens/recover-key', '/cells/', '/scheduler/']);

/** Those that write where records go. */
const RECORD_OPERATIONS: ReadonlyArray<string> = Object.freeze([
  '/audit-export/']);

/** And those that write which credentials and connections are accepted. */
const ACCEPTED_OPERATIONS: ReadonlyArray<string> = Object.freeze([
  '/listeners/', '/authorization-servers/', '/token-lifetimes/',
  '/policies/', '/verifier-request/', '/hardware-tokens/ykval-client-']);

/**
 * And those among them that write nothing, or only one person's or
 * application's own: whose that is, is asked about the entry.
 */
const HARMLESS: ReadonlyArray<string> = Object.freeze([
  '/conditional-access/simulate', '/conditional-access/export',
  '/conditional-access/history', '/attribute-sources/test-source',
  '/pki/issue', '/pki/revoke', '/pki/revoke-certificate',
  '/encryption/count-data-keys', '/truststores/show', '/oidfed/resolve',
  '/policies/transfer/export', '/policies/transfer/inspect',
  '/policies/define-person-attribute', '/policies/update-person-attribute',
  '/policies/remove-person-attribute', '/policies/save-locale-policy',
  '/policies/reset-locale-policy']);

/** Who administers this service. */
const RIGHTS_OPERATIONS: ReadonlyArray<string> = Object.freeze(['/rbac/']);

/** The operations that undo a revocation, or drop every limit at once. */
const RESTORE_OPERATIONS: ReadonlyArray<string> = Object.freeze([
  '/config/reset-all', '/realms/remove', '/tokens/restore',
  '/logout/restore-', '/vc-status/reinstate', '/pki/release-hold']);

/**
 * The areas of the management API that were read when this was written. A
 * write in any other is refused for an agent until somebody puts it here.
 */
const AREAS: ReadonlyArray<string> = Object.freeze([
  'acme', 'agent-delegations', 'agent-evidence', 'agent-holds',
  'agent-hosts', 'agent-platforms', 'agent-risk', 'agent-sessions',
  'agent-standing', 'agents', 'applications', 'approvals',
  'attribute-sources', 'audit-export',
  'authorization-servers', 'branding', 'broadcast', 'caep', 'cells',
  'claim-providers', 'claims', 'commands', 'conditional-access', 'config',
  'consent', 'console', 'credential-claims', 'deliveries',
  'device-compliance', 'devices', 'encryption', 'est', 'federation', 'gnap',
  'grants', 'groups', 'hardware-tokens', 'kerberos', 'keys', 'listeners',
  'logout', 'mail', 'malware-scanning', 'mfa', 'node-health', 'oauth2',
  'oidfed', 'openpgp', 'ownership', 'passkey-report', 'pep-audit',
  'permissions', 'pki', 'policies', 'post-login-activities', 'rbac',
  'realms', 'registration', 'risc', 'risk', 'roles', 'saml-assertions',
  'saml-attributes', 'saml11', 'saml2', 'scep', 'scheduler', 'scim',
  'secret-destinations', 'sessions', 'signals', 'spiffe', 'ssf', 'tls',
  'token-lifetimes', 'tokens', 'transactions', 'truststores', 'uma',
  'userinfo-claims', 'users', 'vc-status', 'verifications',
  'verifier-request', 'wsfed', 'xacml']);

/** The obligation that carries the reason, and its one assignment. */
const OBLIGATION = 'urn:sts:xacml:obligation:agent-governance-refusal';
const REASON = NS + 'reason';

/**
 * Builds the policy.
 */
class AgentLimitsPolicy {
  static bag(id: string): Json {
    return B.designator(model.CATEGORY.ENVIRONMENT, id, TYPE.STRING);
  }

  static words(list: ReadonlyArray<string>): Json {
    return B.apply(F1 + 'string-bag', list.map(function (one) {
      return B.value(TYPE.STRING, one);
    }));
  }

  // Whether any value of a fact is one of the list.
  static is(id: string, list: ReadonlyArray<string>): Json {
    return B.apply(F1 + 'string-at-least-one-member-of',
      [AgentLimitsPolicy.bag(id), AgentLimitsPolicy.words(list)]);
  }

  // Whether any value of a fact begins with one of the list.
  static begins(id: string, list: ReadonlyArray<string>): Json {
    return B.apply(F3 + 'any-of-any', [
      { kind: 'function', functionId: F3 + 'string-starts-with' },
      AgentLimitsPolicy.words(list), AgentLimitsPolicy.bag(id)]);
  }

  // Whether a fact has a value.
  static present(id: string): Json {
    return AgentLimitsPolicy.not(B.apply(F1 + 'integer-equal', [
      B.apply(F1 + 'string-bag-size', [AgentLimitsPolicy.bag(id)]),
      B.value(TYPE.INTEGER, '0')]));
  }

  static not(one: Json): Json {
    return B.apply(F1 + 'not', [one]);
  }

  static any(some: Json[]): Json {
    return B.apply(F1 + 'or', some);
  }

  static both(some: Json[]): Json {
    return B.apply(F1 + 'and', some);
  }

  // Whether an operation begins with one of the list and does write.
  static does(list: ReadonlyArray<string>): Json {
    const P = AgentLimitsPolicy;
    return P.both([P.begins(FACT.OPERATION, list),
      P.not(P.is(FACT.OPERATION, HARMLESS))]);
  }

  // Whether the setting is in a list and not an ordinary one.
  static governed(list: ReadonlyArray<string>): Json {
    const P = AgentLimitsPolicy;
    return P.both([P.begins(FACT.SETTING, list),
      P.not(P.is(FACT.SETTING, ORDINARY_SETTINGS))]);
  }

  /**
   * The rules as `[reason, description, condition]`, in order.
   *
   * @returns the rules
   */
  static rules(): Array<[string, string, Json]> {
    const P = AgentLimitsPolicy;
    const required = function (id: string, type: string, name: string): Json {
      return B.apply(F1 + name + '-one-and-only', [
        B.requiredDesignator(model.CATEGORY.ENVIRONMENT, id, type)]);
    };
    return [
      ['unknown', 'Who asks and what is written were both read.', P.any([
        P.not(B.apply(F1 + 'string-equal', [
          required(FACT.CALLER, TYPE.STRING, 'string'),
          B.value(TYPE.STRING, 'agent')])),
        P.not(required(FACT.READ, TYPE.BOOLEAN, 'boolean'))])],
      ['own-rights', 'It is not a role or a group that gives the caller ' +
        'what it may do.', P.is(FACT.STATE, [STATES.right])],
      ['administrator', 'It does not say who administers this service, ' +
        'and is no administrator.', P.any([
        P.is(FACT.STATE, [STATES.administrator]),
        P.begins(FACT.OPERATION, RIGHTS_OPERATIONS)])],
      ['setting', 'No setting the agent rules read is changed, nor who ' +
        'is in a group whose members nobody acts for.', P.any([
        P.is(FACT.STATE, [STATES.shielded]),
        P.begins(FACT.SETTING, SETTING_PREFIXES),
        P.is(FACT.SETTING, SETTINGS)])],
      ['policy', 'No policy is changed, and nothing one reads.', P.any([
        P.is(FACT.WRITE, [WRITES.policy]),
        P.does(POLICY_OPERATIONS)])],
      ['restore', 'No revocation is undone, and no realm\'s limits are ' +
        'dropped together.', P.any([
        P.is(FACT.WRITE, [WRITES.reset, WRITES.realm]),
        P.begins(FACT.OPERATION, RESTORE_OPERATIONS)])],
      ['trust', 'Nothing this service trusts is changed, no key, and not ' +
        'where secrets are kept.', P.any([
        P.is(FACT.WRITE, [WRITES.trust]), P.governed(TRUST_SETTINGS),
        P.does(TRUST_OPERATIONS)])],
      ['record', 'What is recorded, and where it goes, is not changed.',
        P.any([P.governed(RECORD_SETTINGS), P.does(RECORD_OPERATIONS)])],
      ['accepted', 'No credential, client, connection or proxy is accepted ' +
        'that was not.', P.any([P.governed(ACCEPTED_SETTINGS),
        P.does(ACCEPTED_OPERATIONS)])],
      ['bind', 'An agent\'s certificate makes nobody a person of the ' +
        'directory.', P.is(FACT.WRITE, [WRITES.bind])],
      ['unclassified', 'The operation and the setting are ones this policy ' +
        'knows.', P.any([P.both([P.is(FACT.WRITE, [WRITES.route]),
        P.not(P.is(FACT.AREA, AREAS))]),
      P.both([P.present(FACT.SETTING),
        P.not(P.begins(FACT.SETTING, ORDINARY_PREFIXES)),
        P.not(P.is(FACT.SETTING, ORDINARY_SETTINGS))])])]
    ];
  }

  /**
   * The policy as the engine reads it.
   *
   * @returns the policy model
   */
  static build(): Json {
    log.debug("Entering AgentLimitsPolicy.build().");
    const id = 'urn:sts:xacml:policy:agent-governance';
    const rules = AgentLimitsPolicy.rules().map(function (one): Json {
      return { id: id + ':rule:' + one[0], effect: model.EFFECT.DENY,
               description: one[1], target: null, condition: one[2],
               obligations: [{ id: OBLIGATION, on: model.EFFECT.DENY,
                 assignments: [{ attributeId: REASON, category: null,
                   issuer: null,
                   expression: B.value(TYPE.STRING, one[0]) }] }],
               advice: [] };
    });
    rules.push({ id: id + ':rule:ungoverned', effect: model.EFFECT.PERMIT,
                 description: 'Permit what no rule above denies.',
                 target: null, condition: null, obligations: [],
                 advice: [] });
    log.debug("Leaving AgentLimitsPolicy.build(). " + rules.length);
    return {
      kind: 'Policy', id: id, version: '1.0',
      description: 'WHAT LIMITS AGENTS IS NOT AN AGENT\'S TO CHANGE. This ' +
                   'service\'s own, and no document an administrator edits.',
      combiningAlgId: model.RULE_ALG.FIRST_APPLICABLE,
      target: null, variables: {}, rules: rules, obligations: [], advice: []
    };
  }
}

/**
 * The policy about what limits agents, and its vocabulary (#3028).
 *
 * @namespace
 */
export = {
  AgentLimitsPolicy: AgentLimitsPolicy,
  FACT: FACT,
  WRITES: WRITES,
  STATES: STATES,
  SETTING_PREFIXES: SETTING_PREFIXES,
  SETTINGS: SETTINGS,
  TRUST_SETTINGS: TRUST_SETTINGS,
  RECORD_SETTINGS: RECORD_SETTINGS,
  ACCEPTED_SETTINGS: ACCEPTED_SETTINGS,
  ORDINARY_PREFIXES: ORDINARY_PREFIXES,
  ORDINARY_SETTINGS: ORDINARY_SETTINGS,
  AREAS: AREAS,
  OPERATIONS: POLICY_OPERATIONS.concat(RIGHTS_OPERATIONS, RESTORE_OPERATIONS,
    TRUST_OPERATIONS, RECORD_OPERATIONS, ACCEPTED_OPERATIONS, HARMLESS),
  OBLIGATION: OBLIGATION,
  REASON: REASON,
  build: (): Json => AgentLimitsPolicy.build()
};
