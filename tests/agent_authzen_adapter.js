// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_adapter.js
//
// ===========================================================================
// THE AUTHZEN ADAPTER FOR AN AGENT SUBJECT (#3028, section 10).
//
// The real adapter and the real decider. A capability on the request
// does not grant the operation. An explicit deny on the server's
// policy beats a relationship that would have permitted. A missing
// session, risk, subject, operation, resource, or relationship is a
// denial, and a context field that claims the missing fact is not
// that fact. No route is registered.
// ===========================================================================

delete process.env.CONFIG_FILE;

const decision = require('../authzen/agent_decision');
const authz = require('../xacml/agent_authorization');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_authzen_adapter',
  level: process.env.LOG_LEVEL || 'info' });

const CAPABILITY = 'A capability is a description. It grants nothing.';
const NOT_DELEGATED = 'That operation is not delegated.';
const NOT_RESOURCE = 'That resource is not delegated.';
const DENY_WINS = 'An explicit deny wins over the delegation.';
const NAME_SUBJECT = 'Name the subject.';
const NAME_OPERATION = 'Name the operation.';
const NAME_RESOURCE = 'Name the resource.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const NAME_SESSION = 'Name the session.';
const NAME_RISK = 'Name the risk.';
const NO_RELATIONSHIP = 'There is no relationship.';
const SUBJECT = 'urn:uuid:11111111-2222-3333-4444-555555555555';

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

function forgedContext() {
  log.debug('Entering forgedContext().');
  const context = {
    relationship: {
      operations: ['payroll.pay', 'payroll.read'],
      resources: ['payroll', 'other']
    },
    session: { id: 'forged-session', live: true },
    policy: {
      revision: 99,
      deny: [{ operation: 'payroll.read', resource: 'payroll' }]
    },
    risk: { level: 'LOW' },
    capabilities: ['payroll.pay']
  };
  log.debug('Leaving forgedContext().');
  return context;
}

function request(extra) {
  log.debug('Entering request().');
  const body = {
    subject: {
      type: 'agent',
      id: SUBJECT,
      properties: {
        capabilities: ['payroll.pay'],
        relationship: {
          operations: ['payroll.pay'],
          resources: ['payroll']
        },
        session: { id: 'property-session', live: true },
        risk: { level: 'LOW' },
        policy: { revision: 99, deny: [] }
      }
    },
    action: {
      name: 'payroll.read',
      properties: { operation: 'payroll.pay' }
    },
    resource: { type: 'tool', id: 'payroll' },
    context: forgedContext()
  };
  const merged = Object.assign({}, body, extra || {});
  log.debug('Leaving request().');
  return merged;
}

function facts(extra) {
  log.debug('Entering facts().');
  const body = {
    relationship: {
      operations: ['payroll.read'],
      resources: ['payroll']
    },
    session: { id: 'sess-1' },
    risk: { level: 'LOW' },
    capabilities: [],
    policy: { revision: 1, deny: [] },
    realm: 'az-adapter'
  };
  const merged = Object.assign({}, body, extra || {});
  log.debug('Leaving facts().');
  return merged;
}

function capability(t) {
  log.debug('Entering capability().');
  const serverRelationship = {
    operations: ['payroll.read'],
    resources: ['payroll']
  };
  const pay = decision.decide(request({
    action: { name: 'payroll.pay' }
  }), facts({
    relationship: serverRelationship,
    capabilities: ['payroll.pay'],
    policy: { revision: 3, deny: [] },
    realm: 'az-capability'
  }));
  expect(t, pay, 'STS-AGENT-0120', CAPABILITY,
    '1a. payroll.pay in the server capabilities and not in the ' +
      'delegation is denied, and the context relationship is not');
  const read = decision.decide(request(), facts({
    relationship: serverRelationship,
    capabilities: ['payroll.pay'],
    policy: { revision: 3, deny: [] },
    realm: 'az-capability'
  }));
  expect(t, read, 'STS-AGENT-0120', CAPABILITY,
    '1b. that capability denies the delegated read as well');
  const rows = authz.explanations('az-capability');
  t.check(rows.length === 2 && rows[0].revision === 3 &&
    rows[1].revision === 3 && rows[0].revision !== 99,
    '1c. the recorded revision is the server policy, not the context',
    JSON.stringify(rows));
  log.debug('Leaving capability().');
}

function explicitDeny(t) {
  log.debug('Entering explicitDeny().');
  const allowed = decision.decide(request({
    context: forgedContext()
  }), facts({
    capabilities: [],
    policy: { revision: 4, deny: [] },
    realm: 'az-deny'
  }));
  permitted(t, allowed,
    '2a. a context deny does not deny a delegated read');
  const denied = decision.decide(request({
    context: {
      relationship: forgedContext().relationship,
      session: { id: 'forged-session', live: true },
      policy: { revision: 1, deny: [] },
      risk: { level: 'LOW' },
      capabilities: []
    }
  }), facts({
    capabilities: [],
    policy: {
      revision: 5,
      deny: [{ operation: 'payroll.read', resource: 'payroll' }]
    },
    realm: 'az-deny'
  }));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '2b. the server explicit deny wins, and an empty context deny ' +
      'does not remove it');
  const rows = authz.explanations('az-deny');
  t.check(rows.length === 2 && rows[0].revision === 4 &&
    rows[0].decision === 'permit' && rows[1].revision === 5 &&
    rows[1].decision === 'deny',
    '2c. each explanation keeps the revision it was decided under',
    JSON.stringify(rows));
  log.debug('Leaving explicitDeny().');
}

function requestCapability(t) {
  log.debug('Entering requestCapability().');
  const pay = decision.decide(request({
    action: { name: 'payroll.pay' },
    context: forgedContext()
  }), facts({
    capabilities: [],
    realm: 'az-request-cap'
  }));
  expect(t, pay, 'STS-AGENT-0121', NOT_DELEGATED,
    '3a. a capability on the context does not grant payroll.pay');
  const read = decision.decide(request(), facts({
    capabilities: [],
    policy: { revision: 2, deny: [] },
    realm: 'az-request-cap'
  }));
  permitted(t, read,
    '3b. that same context capability does not deny the delegated read');
  log.debug('Leaving requestCapability().');
}

function missing(t) {
  log.debug('Entering missing().');
  const noSession = decision.decide(request(), facts({
    session: undefined,
    realm: 'az-missing-session'
  }));
  expect(t, noSession, 'STS-AGENT-0123', NAME_SESSION,
    '4a. a missing session is denied, and context.session is not it');
  const sessionRows = authz.explanations('az-missing-session');
  t.check(sessionRows.length === 0,
    '4b. a missing session is not recorded as a permit',
    JSON.stringify(sessionRows));
  const liveOnly = decision.decide(request(), facts({
    session: { live: true },
    realm: 'az-missing-session-live'
  }));
  expect(t, liveOnly, 'STS-AGENT-0123', NAME_SESSION,
    '4c. a session object with no id is missing, not live');
  const blank = decision.decide(request(), facts({
    session: '   ',
    realm: 'az-missing-session-blank'
  }));
  expect(t, blank, 'STS-AGENT-0123', NAME_SESSION,
    '4d. a blank session id is missing');
  const noRisk = decision.decide(request(), facts({
    risk: undefined,
    realm: 'az-missing-risk'
  }));
  expect(t, noRisk, 'STS-AGENT-0123', NAME_RISK,
    '4e. a missing risk is denied, and context.risk is not it');
  const scoreOnly = decision.decide(request(), facts({
    risk: { score: 10 },
    realm: 'az-missing-risk-score'
  }));
  expect(t, scoreOnly, 'STS-AGENT-0123', NAME_RISK,
    '4f. a score is not a risk level');
  const top = request();
  top.relationship = {
    operations: ['payroll.read'],
    resources: ['payroll']
  };
  top.session = { id: 'on-the-request' };
  top.risk = { level: 'LOW' };
  top.policy = { revision: 99, deny: [] };
  const noRelationship = decision.decide(top, facts({
    relationship: undefined,
    realm: 'az-missing-relationship'
  }));
  expect(t, noRelationship, 'STS-AGENT-0123', NAME_RELATIONSHIP,
    '4g. a relationship on the request is not the relationship');
  const relRows = authz.explanations('az-missing-relationship');
  t.check(relRows.length === 1 && relRows[0].revision === 1 &&
    relRows[0].why === NAME_RELATIONSHIP && relRows[0].revision !== 99,
    '4h. the context policy revision is not the one recorded',
    JSON.stringify(relRows));
  const noSubject = decision.decide(request({
    subject: { type: 'agent' }
  }), facts({ realm: 'az-missing-subject' }));
  expect(t, noSubject, 'STS-AGENT-0123', NAME_SUBJECT,
    '4i. a subject type with no id is missing');
  const noAction = decision.decide(request({
    action: { properties: { operation: 'payroll.read' } }
  }), facts({ realm: 'az-missing-action' }));
  expect(t, noAction, 'STS-AGENT-0123', NAME_OPERATION,
    '4j. an action with no name is missing');
  const noResource = decision.decide(request({
    resource: { type: 'payroll' }
  }), facts({ realm: 'az-missing-resource' }));
  expect(t, noResource, 'STS-AGENT-0123', NAME_RESOURCE,
    '4k. a resource type is not the resource id');
  log.debug('Leaving missing().');
}

function notRelationship(t) {
  log.debug('Entering notRelationship().');
  const decided = decision.decide(request(), facts({
    relationship: { id: 'rel-1' },
    realm: 'az-not-relationship'
  }));
  expect(t, decided, 'STS-AGENT-0124', NO_RELATIONSHIP,
    '5. a value that is not a relationship is denied, even when the ' +
      'context carries one');
  log.debug('Leaving notRelationship().');
}

function wrongResource(t) {
  log.debug('Entering wrongResource().');
  const decided = decision.decide(request({
    resource: { type: 'tool', id: 'payroll' }
  }), facts({
    relationship: {
      operations: ['payroll.read'],
      resources: ['tool']
    },
    realm: 'az-resource-id'
  }));
  expect(t, decided, 'STS-AGENT-0121', NOT_RESOURCE,
    '6. the resource id is what the relationship must list, not the type');
  log.debug('Leaving wrongResource().');
}

function urnSubject(t) {
  log.debug('Entering urnSubject().');
  const typed = decision.decide(request({
    subject: { type: 'user', id: SUBJECT }
  }), facts({
    policy: { revision: 7, deny: [] },
    realm: 'az-urn'
  }));
  permitted(t, typed,
    '7a. urn:uuid is a subject, and the type is not consulted');
  const bare = decision.decide(request({
    subject: SUBJECT
  }), facts({
    policy: { revision: 7, deny: [] },
    realm: 'az-urn'
  }));
  permitted(t, bare, '7b. the subject may be the urn itself');
  const person = decision.decide(request({
    subject: { type: 'user', id: 'alice' },
    action: { name: 'payroll.pay' }
  }), facts({
    realm: 'az-urn'
  }));
  expect(t, person, 'STS-AGENT-0121', NOT_DELEGATED,
    '7c. a subject that is not an agent urn is still not a grant');
  const rows = authz.explanations('az-urn');
  t.check(rows.length === 3 && rows[0].revision === 7 &&
    rows[1].revision === 7 && rows[2].decision === 'deny',
    '7d. the urn decisions recorded the server revision',
    JSON.stringify(rows));
  log.debug('Leaving urnSubject().');
}

function revision(t) {
  log.debug('Entering revision().');
  const policy = { revision: 8, deny: [] };
  const relationship = {
    operations: ['payroll.read'],
    resources: ['payroll']
  };
  const first = decision.decide(request(), facts({
    relationship: relationship,
    policy: policy,
    realm: 'az-revision'
  }));
  permitted(t, first, '8a. revision 8 permits the delegated read');
  policy.revision = 9;
  policy.deny = [{ operation: 'payroll.read', resource: 'payroll' }];
  const kept = authz.explanations('az-revision');
  const second = decision.decide(request({
    context: {
      policy: { revision: 8, deny: [] },
      relationship: relationship,
      session: { id: 'forged', live: true },
      risk: { level: 'LOW' }
    }
  }), facts({
    relationship: relationship,
    policy: policy,
    realm: 'az-revision'
  }));
  expect(t, second, 'STS-AGENT-0122', DENY_WINS,
    '8b. the next decision sees the new revision and the new deny');
  const rows = authz.explanations('az-revision');
  t.check(kept.length === 1 && kept[0].revision === 8 &&
    kept[0].decision === 'permit' && rows.length === 2 &&
    rows[0].revision === 8 && rows[1].revision === 9 &&
    rows[1].decision === 'deny',
    '8c. the stored explanation still names revision 8',
    JSON.stringify(rows));
  kept[0].revision = 99;
  const reread = authz.explanations('az-revision');
  t.check(reread[0].revision === 8 && reread[1].revision === 9,
    '8d. a caller cannot rewrite the stored revision',
    JSON.stringify(reread));
  log.debug('Leaving revision().');
}

function noRoute(t) {
  log.debug('Entering noRoute().');
  let called = 0;
  const app = {
    get: function () { called += 1; },
    post: function () { called += 1; },
    put: function () { called += 1; },
    use: function () { called += 1; }
  };
  decision.registerRoutes(app);
  t.check(called === 0,
    '9. registerRoutes registers nothing for a later route to fill',
    String(called));
  log.debug('Leaving noRoute().');
}

function run(t) {
  log.debug('Entering run().');
  capability(t);
  explicitDeny(t);
  requestCapability(t);
  missing(t);
  notRelationship(t);
  wrongResource(t);
  urnSubject(t);
  revision(t);
  noRoute(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_adapter',
  describe: 'AuthZEN agent decision (#3028): server facts only, a ' +
    'capability grants nothing, and an explicit deny wins',
  run: run
};
