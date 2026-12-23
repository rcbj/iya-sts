// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_stored_policy.js
//
// ===========================================================================
// AN AGENT DECISION WITH NO POLICY ON THE CALL (#3028, section 10).
//
// The real `AgentDecision.decide`. The stores are the ones the adapter
// uses: a delegation row, a live session, and a fact `evaluate`
// derives. `facts.policy` is omitted, which is what
// `agentServerFacts` does. The request is not a policy and not a
// relationship. A capability on the agent entry still grants nothing.
// A policy object that IS passed stays on today's `decide` path.
// HIGH denies by an explicit deny and does not rewrite the stored
// policy document.
//
// `judge` loads the relationship by id from `common/agent_delegations`,
// the module store. A private engine would be a second store the
// decision does not hand over, so the grant is on that module and the
// same object is the second argument's `delegations`. The session and
// the facts are instances, because those checks run here before
// `judge` and `judge` is not given them.
// ===========================================================================

delete process.env.CONFIG_FILE;

const decision = require('../authzen/agent_decision');
const authz = require('../xacml/agent_authorization');
const toolPolicy = require('../xacml/agent_tool_policy');
const errorCodes = require('../common/error_codes');
const delegations = require('../common/agent_delegations');
const agentSessions = require('../common/agent_sessions');
const agentFacts = require('../risk/agent_facts');
const xacmlStore = require('../xacml/xacml_store');

// The tool policy is written through the XACML store, which is the
// embedded directory. Requiring it fills the store's slot and seeds
// the repository. It registers routes and binds nothing.
require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_stored_policy',
  level: process.env.LOG_LEVEL || 'info' });

const CAPABILITY = 'A capability is a description. It grants nothing.';
const DENY_WINS = 'An explicit deny wins over the delegation.';
const PERSON = 'uid=alice,ou=users,dc=example,dc=com';
const SPONSOR = 'uid=bob,ou=users,dc=example,dc=com';
const FUTURE = '2099-01-01T00:00:00Z';
const AUDIENCE = 'https://payroll.example/api';
const CAP_SUBJECT = 'urn:uuid:11111111-2222-4333-8444-555555555551';
const DENY_SUBJECT = 'urn:uuid:11111111-2222-4333-8444-555555555552';
const HIGH_SUBJECT = 'urn:uuid:11111111-2222-4333-8444-555555555553';
const REALM_CAP = 'az-stored-policy-cap';
const REALM_DENY = 'az-stored-policy-deny';
const REALM_QUIET = 'az-stored-policy-quiet';
const REALM_HIGH = 'az-stored-policy-high';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  const keys = result ? Object.keys(result).sort().join(',') : '';
  t.check(codeOf(result) === code && result && result.ok === false &&
    result.decision === 'deny' && keys === 'decision,errors,ok' &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function permitted(t, result, what) {
  log.debug('Entering permitted().');
  const keys = result ? Object.keys(result).sort().join(',') : '';
  t.check(result && result.ok === true && result.decision === 'permit' &&
    !result.errors && keys === 'decision,ok' && clean(result),
    what, JSON.stringify(result));
  log.debug('Leaving permitted().');
}

function grant(t, options) {
  log.debug('Entering grant().');
  const made = delegations.grant({
    delegator: PERSON,
    delegate: options.delegate,
    sponsor: SPONSOR,
    scopes: options.scopes,
    heldScopes: options.scopes,
    audiences: [AUDIENCE],
    operations: options.operations,
    resources: ['payroll'],
    expiresAt: FUTURE
  });
  const id = made && made.ok === true && made.relationship ?
    made.relationship.id : '';
  t.check(!!id, options.realm + ' grant', JSON.stringify(made));
  log.debug('Leaving grant().');
  return id;
}

function prepare(t, options) {
  log.debug('Entering prepare().');
  const subject = options.subject;
  const realm = options.realm;
  const relationshipId = grant(t, options);
  const sessions = new agentSessions.constructor();
  const opened = sessions.open({
    agentId: subject,
    delegationId: relationshipId || 'missing',
    audience: AUDIENCE
  });
  const sessionId = opened.ok && opened.session ? opened.session.id : '';
  t.check(opened.ok === true && !!sessionId &&
    opened.session.live === true,
    realm + ' session', JSON.stringify(opened));
  const facts = new agentFacts.constructor();
  const recorded = facts.record({
    subject: subject,
    score: options.score,
    realm: realm
  });
  t.check(recorded.ok === true && recorded.level === options.level,
    realm + ' risk', JSON.stringify(recorded));
  log.debug('Leaving prepare().');
  return {
    subject: subject,
    realm: realm,
    capabilities: options.capabilities,
    eng: delegations,
    sessions: sessions,
    facts: facts,
    relationshipId: relationshipId,
    sessionId: sessionId
  };
}

function serverContext(prepared, extra) {
  log.debug('Entering serverContext().');
  const body = {
    agent: {
      id: prepared.subject,
      capabilities: prepared.capabilities
    },
    delegations: prepared.eng,
    sessions: prepared.sessions,
    facts: prepared.facts,
    realm: prepared.realm,
    relationshipId: prepared.relationshipId,
    sessionId: prepared.sessionId,
    relationship: {
      id: 'loose-relationship',
      operations: ['payroll.pay', 'payroll.read', 'payroll.list'],
      resources: ['payroll', 'other']
    },
    session: { id: 'loose-session', live: true },
    risk: { level: 'LOW' },
    capabilities: []
  };
  const merged = Object.assign(body, extra || {});
  log.debug('Leaving serverContext().');
  return merged;
}

function ask(subject, action) {
  log.debug('Entering ask().');
  const body = {
    subject: { type: 'user', id: subject },
    action: { name: action },
    resource: { type: 'tool', id: 'payroll' }
  };
  log.debug('Leaving ask().');
  return body;
}

function hasRevision(value) {
  log.debug('Entering hasRevision().');
  const text = JSON.stringify(value);
  log.debug('Leaving hasRevision().');
  return text.indexOf('revision') >= 0;
}

async function installed(realm) {
  log.debug('Entering installed().');
  const result = toolPolicy.install(realm);
  if (result && typeof result.then === 'function') {
    await result;
  }
  await xacmlStore.settleRevisions();
  const revision = xacmlStore.revision();
  log.debug('Leaving installed().');
  return revision;
}

async function repositoryRevision() {
  log.debug('Entering repositoryRevision().');
  await xacmlStore.settleRevisions();
  const revision = xacmlStore.revision();
  log.debug('Leaving repositoryRevision().');
  return revision;
}

function documents() {
  log.debug('Entering documents().');
  const rows = xacmlStore.all() || [];
  const text = rows.map(function (row) {
    return String(row.name) + '\n' + String(row.document);
  }).join('\n---\n');
  log.debug('Leaving documents().');
  return text;
}

function sawRevision(rows, revision) {
  log.debug('Entering sawRevision().');
  let found = false;
  const list = rows || [];
  for (let i = 0; i < list.length; i += 1) {
    if (list[i] && list[i].revision === revision) {
      found = true;
    }
  }
  log.debug('Leaving sawRevision().');
  return found;
}

async function capabilityNotGrant(t) {
  log.debug('Entering capabilityNotGrant().');
  const prepared = prepare(t, {
    realm: REALM_CAP,
    subject: CAP_SUBJECT,
    delegate: CAP_SUBJECT,
    scopes: ['payroll.read'],
    operations: ['payroll.read'],
    capabilities: ['payroll.pay'],
    score: 0,
    level: 'LOW'
  });
  const before = await installed(REALM_CAP);
  const question = ask(CAP_SUBJECT, 'payroll.pay');
  t.check(hasRevision(question) === false,
    '1. the request carries no revision', JSON.stringify(question));
  const denied = decision.decide(question, serverContext(prepared));
  expect(t, denied, 'STS-AGENT-0120', CAPABILITY,
    '1. payroll.pay on the entry, and not in the stored delegation, ' +
      'is denied');
  const revision = await repositoryRevision();
  const rows = toolPolicy.explanations(REALM_CAP);
  t.check(before === revision && rows.length === 1 &&
    rows[0].revision === revision && rows[0].decision === 'deny' &&
    rows[0].revision !== 99,
    '1. the explanation revision is the repository revision',
    JSON.stringify({ before: before, revision: revision, rows: rows }));
  log.debug('Leaving capabilityNotGrant().');
  return prepared;
}

async function requestIsNotPolicy(t, prepared) {
  log.debug('Entering requestIsNotPolicy().');
  const question = ask(CAP_SUBJECT, 'payroll.pay');
  question.context = {
    policy: { revision: 99, deny: [] },
    relationship: {
      operations: ['payroll.pay', 'payroll.read'],
      resources: ['payroll']
    },
    capabilities: []
  };
  question.subject.properties = {
    policy: { revision: 99, deny: [] },
    relationship: {
      operations: ['payroll.pay'],
      resources: ['payroll']
    },
    capabilities: []
  };
  const denied = decision.decide(question, serverContext(prepared));
  expect(t, denied, 'STS-AGENT-0120', CAPABILITY,
    '2. a permitting relationship on the request does not permit');
  const revision = await repositoryRevision();
  const rows = toolPolicy.explanations(REALM_CAP);
  const authzRows = authz.explanations(REALM_CAP);
  t.check(denied.ok !== true && rows.length === 2 &&
    rows[1].revision === revision && rows[1].decision === 'deny' &&
    sawRevision(rows, 99) === false &&
    sawRevision(authzRows, 99) === false,
    '2. revision 99 is not recorded',
    JSON.stringify({ revision: revision, rows: rows,
      authz: authzRows }));
  log.debug('Leaving requestIsNotPolicy().');
}

async function passedPolicy(t) {
  log.debug('Entering passedPolicy().');
  const prepared = prepare(t, {
    realm: REALM_DENY,
    subject: DENY_SUBJECT,
    delegate: DENY_SUBJECT,
    scopes: ['payroll.read'],
    operations: ['payroll.read'],
    capabilities: [],
    score: 0,
    level: 'LOW'
  });
  await installed(REALM_DENY);
  await installed(REALM_QUIET);
  const policy = {
    revision: 44,
    deny: [{ operation: 'payroll.read', resource: 'payroll' }]
  };
  const quietTool = toolPolicy.explanations(REALM_QUIET).length;
  const quietAuthz = authz.explanations(REALM_QUIET).length;
  const question = ask(DENY_SUBJECT, 'payroll.read');
  question.context = {
    policy: { revision: 99, deny: [] },
    relationship: {
      operations: ['payroll.read'],
      resources: ['payroll']
    }
  };
  const denied = decision.decide(question, serverContext(prepared, {
    policy: policy
  }));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '3. a policy passed on the call is still an explicit deny');
  const rows = authz.explanations(REALM_DENY);
  const last = rows[rows.length - 1];
  t.check(policy.deny.length === 1 && rows.length === 1 &&
    last && last.revision === 44 && last.decision === 'deny' &&
    last.revision !== 99 &&
    toolPolicy.explanations(REALM_QUIET).length === quietTool &&
    authz.explanations(REALM_QUIET).length === quietAuthz,
    '3. the passed revision is recorded, and another realm is not',
    JSON.stringify({ rows: rows, quietTool: quietTool,
      quietAuthz: quietAuthz }));
  log.debug('Leaving passedPolicy().');
}

async function highDoesNotRewrite(t) {
  log.debug('Entering highDoesNotRewrite().');
  const prepared = prepare(t, {
    realm: REALM_HIGH,
    subject: HIGH_SUBJECT,
    delegate: HIGH_SUBJECT,
    scopes: ['payroll.read', 'payroll.list'],
    operations: ['payroll.read', 'payroll.list'],
    capabilities: [],
    score: 10,
    level: 'HIGH'
  });
  await installed(REALM_HIGH);
  const beforeDocs = documents();
  const before = await repositoryRevision();
  const denied = decision.decide(ask(HIGH_SUBJECT, 'payroll.read'),
    serverContext(prepared, { capabilities: ['payroll.pay'] }));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '4. a stored HIGH denies a delegated read by explicit deny');
  const afterDocs = documents();
  const after = await repositoryRevision();
  const highRows = toolPolicy.explanations(REALM_HIGH);
  const highRow = highRows[highRows.length - 1];
  t.check(before === after && highRow && highRow.revision === after &&
    highRow.decision === 'deny' && highRow.revision !== 99,
    '4. the HIGH explanation keeps the repository revision',
    JSON.stringify({ before: before, after: after, row: highRow }));
  if (beforeDocs) {
    t.check(beforeDocs === afterDocs,
      '4. the stored policy documents are not modified',
      String(beforeDocs === afterDocs));
  }
  const lowered = prepared.facts.record({
    subject: HIGH_SUBJECT,
    score: 0,
    realm: REALM_HIGH
  });
  t.check(lowered.ok === true && lowered.level === 'LOW',
    '4. a later score is LOW', JSON.stringify(lowered));
  const allowed = decision.decide(ask(HIGH_SUBJECT, 'payroll.list'),
    serverContext(prepared, { capabilities: ['payroll.pay'] }));
  permitted(t, allowed,
    '4. a later LOW of another delegated operation still permits');
  log.debug('Leaving highDoesNotRewrite().');
}

async function run(t) {
  log.debug('Entering run().');
  const prepared = await capabilityNotGrant(t);
  await requestIsNotPolicy(t, prepared);
  await passedPolicy(t);
  await highDoesNotRewrite(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_stored_policy',
  describe: 'AuthZEN agent decision against the stored tool policy ' +
    '(#3028): a capability grants nothing, the request is not a ' +
    'policy, and HIGH does not rewrite the policy document',
  run: run
};
