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
//
// An agent subject is an entry the server context names for
// `urn:uuid:` or a DN under `ou=agents`. Risk is the level
// `AgentFacts` derived from the stored score. A `level` on the
// request does not change it. A client id is not that subject.
// ===========================================================================

delete process.env.CONFIG_FILE;

const decision = require('../authzen/agent_decision');
const authz = require('../xacml/agent_authorization');
const errorCodes = require('../common/error_codes');
const delegations = require('../common/agent_delegations');
const agentSessions = require('../common/agent_sessions');
const agentFacts = require('../risk/agent_facts');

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
const UUID_TEXT = '11111111-2222-3333-4444-555555555555';
const PERSON = 'uid=alice,ou=users,dc=example,dc=com';
const SPONSOR = 'uid=bob,ou=users,dc=example,dc=com';
const FUTURE = '2099-01-01T00:00:00Z';
const NOT_YET = '2098-01-01T00:00:00Z';
const AUDIENCE = 'https://payroll.example/api';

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

function memoryStore() {
  log.debug('Entering memoryStore().');
  const rows = new Map();
  const api = {
    list: function () {
      const out = [];
      rows.forEach(function (row) {
        out.push(row);
      });
      return out;
    },
    write: function (row) {
      rows.set(row.id, row);
    },
    read: function (id) {
      return rows.has(id) ? rows.get(id) : null;
    },
    delete: function (id) {
      rows.delete(id);
    }
  };
  log.debug('Leaving memoryStore().');
  return api;
}

function delegationEngine() {
  log.debug('Entering delegationEngine().');
  const eng = new delegations.AgentDelegations({
    log: log,
    errorCodes: errorCodes,
    store: memoryStore()
  });
  log.debug('Leaving delegationEngine().');
  return eng;
}

function prepare(t, options) {
  log.debug('Entering prepare().');
  const subject = options.subject || SUBJECT;
  const realm = options.realm;
  const policy = options.policy || {
    revision: options.revision === undefined ? 2 : options.revision,
    deny: []
  };
  const eng = options.eng || delegationEngine();
  const granted = eng.grant({
    delegator: PERSON,
    delegate: options.delegate || subject,
    sponsor: SPONSOR,
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'],
    audiences: [AUDIENCE],
    operations: ['payroll.read'],
    resources: ['payroll'],
    expiresAt: FUTURE,
    notBefore: options.notBefore
  });
  const grantedId = granted.ok && granted.relationship ?
    granted.relationship.id : '';
  t.check(granted.ok === true && !!grantedId,
    realm + ' grant', JSON.stringify(granted));
  let revokedOk = true;
  if (options.revoke && grantedId) {
    const revoked = eng.revoke(grantedId);
    revokedOk = revoked.ok === true;
    t.check(revokedOk, realm + ' revoke', JSON.stringify(revoked));
  }
  const sessions = options.sessions || new agentSessions.constructor();
  const opened = sessions.open({
    agentId: options.agentId || subject,
    delegationId: options.delegationId || grantedId || 'missing',
    audience: AUDIENCE
  });
  const sessionId = opened.ok && opened.session ? opened.session.id : '';
  t.check(opened.ok === true && !!sessionId &&
    opened.session.live === true,
    realm + ' session', JSON.stringify(opened));
  if (options.terminate && sessionId) {
    sessions.terminate(sessionId);
  }
  const facts = options.facts || new agentFacts.constructor(
    options.highScore === undefined ? undefined :
      { highScore: options.highScore });
  if (typeof options.score === 'number') {
    const recorded = facts.record({
      subject: subject,
      score: options.score,
      realm: realm
    });
    const levelOk = !options.level || recorded.level === options.level;
    t.check(recorded.ok === true && levelOk,
      realm + ' risk', JSON.stringify(recorded));
  }
  const relationshipId = options.relationshipId === undefined ?
    grantedId : options.relationshipId;
  log.debug('Leaving prepare().');
  return {
    subject: subject,
    realm: realm,
    policy: policy,
    eng: eng,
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
      capabilities: []
    },
    delegations: prepared.eng,
    sessions: prepared.sessions,
    facts: prepared.facts,
    policy: prepared.policy,
    realm: prepared.realm,
    relationshipId: prepared.relationshipId,
    sessionId: prepared.sessionId,
    relationship: {
      id: 'loose-relationship',
      operations: ['payroll.pay', 'payroll.read'],
      resources: ['payroll', 'other']
    },
    session: { id: 'loose-session', live: true },
    risk: { level: 'LOW' },
    capabilities: ['payroll.pay']
  };
  const merged = Object.assign(body, extra || {});
  log.debug('Leaving serverContext().');
  return merged;
}

function ask(subject, action, riskLevel) {
  log.debug('Entering ask().');
  const level = riskLevel || 'LOW';
  const body = request({
    subject: {
      type: 'user',
      id: subject,
      properties: {
        risk: { level: level },
        capabilities: ['payroll.pay'],
        relationship: {
          operations: ['payroll.pay', 'payroll.read'],
          resources: ['payroll']
        },
        session: { id: 'property-session', live: true }
      }
    },
    action: { name: action || 'payroll.read' }
  });
  body.context.risk = { level: level };
  log.debug('Leaving ask().');
  return body;
}

function storedRisk(t) {
  log.debug('Entering storedRisk().');
  const highPolicy = { revision: 4, deny: [] };
  const high = prepare(t, {
    realm: 'az-stored-high',
    score: 10,
    level: 'HIGH',
    revision: 4,
    policy: highPolicy
  });
  let oneCalls = 0;
  const highServer = serverContext(high, {
    agents: {
      one: function () {
        oneCalls += 1;
        throw new Error('named entry');
      }
    }
  });
  const denied = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    highServer);
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '10a. a stored score of 10 denies, and a LOW on the request ' +
      'and on the server context does not');
  const highRows = authz.explanations('az-stored-high');
  t.check(oneCalls === 0 && highPolicy.deny.length === 0 &&
    highRows.length === 1 && highRows[0].revision === 4 &&
    highRows[0].decision === 'deny' && highRows[0].revision !== 99,
    '10b. the deny is a copy, and the revision is the server policy',
    JSON.stringify(highRows));
  const low = prepare(t, {
    realm: 'az-stored-nine',
    score: 9,
    level: 'LOW',
    revision: 4
  });
  const allowed = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    serverContext(low));
  permitted(t, allowed,
    '10c. a stored score of 9 permits, and the context deny does not');
  const lowRows = authz.explanations('az-stored-nine');
  t.check(lowRows.length === 1 && lowRows[0].revision === 4 &&
    lowRows[0].decision === 'permit' && lowRows[0].revision !== 99,
    '10d. the permit recorded the server revision',
    JSON.stringify(lowRows));
  log.debug('Leaving storedRisk().');
}

function lowBesideDeny(t) {
  log.debug('Entering lowBesideDeny().');
  const policy = {
    revision: 6,
    deny: [{ operation: 'payroll.read', resource: 'payroll' }]
  };
  const prepared = prepare(t, {
    realm: 'az-low-deny',
    score: 0,
    level: 'LOW',
    policy: policy
  });
  const body = ask(SUBJECT, 'payroll.read', 'LOW');
  body.context.policy = { revision: 99, deny: [] };
  const denied = decision.decide(body, serverContext(prepared));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '11a. a low stored score beside an explicit deny is still a deny');
  const rows = authz.explanations('az-low-deny');
  t.check(policy.deny.length === 1 && rows.length === 1 &&
    rows[0].revision === 6 && rows[0].decision === 'deny' &&
    rows[0].revision !== 99,
    '11b. an empty context deny does not remove the server deny',
    JSON.stringify(rows));
  log.debug('Leaving lowBesideDeny().');
}

function missingDelegation(t) {
  log.debug('Entering missingDelegation().');
  const policy = { revision: 11, deny: [] };
  const prepared = prepare(t, {
    realm: 'az-no-relationship-id',
    score: 0,
    level: 'LOW',
    policy: policy
  });
  const server = serverContext(prepared);
  delete server.relationshipId;
  delete server.relationship.id;
  const denied = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    server);
  expect(t, denied, 'STS-AGENT-0123', NAME_RELATIONSHIP,
    '12a. a missing relationship id is a refusal, and a permitting ' +
      'relationship on the request is not used');
  const rows = authz.explanations('az-no-relationship-id');
  t.check(rows.length === 1 && rows[0].why === NAME_RELATIONSHIP &&
    rows[0].revision === 11 && rows[0].revision !== 99,
    '12b. the stored grant is not selected when no id was named',
    JSON.stringify(rows));
  log.debug('Leaving missingDelegation().');
}

function storedCapability(t) {
  log.debug('Entering storedCapability().');
  const prepared = prepare(t, {
    realm: 'az-stored-cap',
    score: 0,
    level: 'LOW',
    revision: 2
  });
  const server = serverContext(prepared);
  const fromRequest = decision.decide(ask(SUBJECT, 'payroll.pay', 'LOW'),
    server);
  expect(t, fromRequest, 'STS-AGENT-0121', NOT_DELEGATED,
    '13a. a capability on the request does not grant payroll.pay');
  server.agent = {
    id: SUBJECT,
    capabilities: ['payroll.pay']
  };
  const fromEntry = decision.decide(ask(SUBJECT, 'payroll.pay', 'LOW'),
    server);
  expect(t, fromEntry, 'STS-AGENT-0120', CAPABILITY,
    '13b. a capability stored on the agent still denies');
  log.debug('Leaving storedCapability().');
}

function notAnAgentSubject(t) {
  log.debug('Entering notAnAgentSubject().');
  const shapes = [
    { id: 'payroll-client', label: 'a client id' },
    { id: 'alice', label: 'a username' },
    { id: 'urn:sts:client:' + UUID_TEXT, label: 'urn:sts:client:' },
    { id: UUID_TEXT, label: 'a bare uuid' },
    {
      id: 'cn=' + UUID_TEXT + ',ou=agentsmith,dc=example,dc=com',
      label: 'ou=agentsmith'
    },
    {
      id: 'uid=carol,ou=users,ou=agents,dc=example,dc=com',
      label: 'a person under ou=agents'
    }
  ];
  for (let i = 0; i < shapes.length; i += 1) {
    const shape = shapes[i];
    const calls = [];
    const decided = decision.decide(request({
      subject: { type: 'agent', id: shape.id }
    }), facts({
      realm: 'az-not-agent-' + i,
      agent: { id: shape.id, capabilities: ['payroll.pay'] },
      agents: {
        one: function (id) {
          calls.push(id);
          return { id: SUBJECT, capabilities: ['payroll.pay'] };
        }
      }
    }));
    permitted(t, decided,
      '14. ' + shape.label + ' stays on the loaded facts');
    t.check(calls.length === 0,
      '14. ' + shape.label + ' does not call agents.one',
      JSON.stringify(calls));
  }
  log.debug('Leaving notAnAgentSubject().');
}

function agentDn(t) {
  log.debug('Entering agentDn().');
  const dn = 'CN=' + UUID_TEXT.toUpperCase() +
    ',OU=Agents,dc=example,dc=com';
  const urn = 'urn:uuid:' + UUID_TEXT;
  let oneCalls = 0;
  const byEntry = prepare(t, {
    realm: 'az-agent-dn',
    subject: dn,
    delegate: dn,
    agentId: urn,
    score: 10,
    level: 'HIGH',
    revision: 5
  });
  const denied = decision.decide(ask(dn, 'payroll.read', 'LOW'),
    serverContext(byEntry, {
      agent: { id: urn, capabilities: [] },
      agents: {
        one: function () {
          oneCalls += 1;
          throw new Error('named entry');
        }
      }
    }));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '15a. a DN under ou=agents is the agent the entry names');
  t.check(oneCalls === 0,
    '15a. a matching agent entry does not call agents.one',
    String(oneCalls));
  let asked = '';
  const byLookup = prepare(t, {
    realm: 'az-agent-lookup',
    subject: dn,
    delegate: dn,
    agentId: urn,
    score: 10,
    level: 'HIGH',
    revision: 5
  });
  const server = serverContext(byLookup, {
    agents: {
      one: function (id) {
        asked = id;
        return { id: urn, capabilities: [] };
      }
    }
  });
  delete server.agent;
  const looked = decision.decide(ask(dn, 'payroll.read', 'LOW'), server);
  expect(t, looked, 'STS-AGENT-0122', DENY_WINS,
    '15b. agents.one is asked for the uuid only');
  t.check(asked === UUID_TEXT,
    '15b. the lookup argument is the uuid', asked);
  const typed = prepare(t, {
    realm: 'az-agent-type',
    score: 10,
    level: 'HIGH',
    revision: 5
  });
  const userType = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    serverContext(typed));
  expect(t, userType, 'STS-AGENT-0122', DENY_WINS,
    '15c. type user on the urn is still that agent');
  log.debug('Leaving agentDn().');
}

function customLine(t) {
  log.debug('Entering customLine().');
  const facts = new agentFacts.constructor({ highScore: 4 });
  const highPolicy = { revision: 4, deny: [] };
  const high = prepare(t, {
    realm: 'az-line-high',
    facts: facts,
    score: 4,
    level: 'HIGH',
    policy: highPolicy
  });
  const denied = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    serverContext(high));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '16a. highScore 4 denies a stored score of 4');
  t.check(highPolicy.deny.length === 0,
    '16a. the server deny list is not appended',
    String(highPolicy.deny.length));
  const low = prepare(t, {
    realm: 'az-line-low',
    facts: facts,
    score: 3,
    level: 'LOW',
    revision: 4
  });
  const allowed = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    serverContext(low));
  permitted(t, allowed,
    '16b. the same line permits a stored score of 3');
  log.debug('Leaving customLine().');
}

function bodyHighIgnored(t) {
  log.debug('Entering bodyHighIgnored().');
  const prepared = prepare(t, {
    realm: 'az-body-high',
    score: 1,
    level: 'LOW',
    revision: 3
  });
  const server = serverContext(prepared, {
    risk: { level: 'HIGH', score: 99 }
  });
  const allowed = decision.decide(ask(SUBJECT, 'payroll.read', 'HIGH'),
    server);
  permitted(t, allowed,
    '17. a HIGH on the request does not deny a stored low score');
  const rows = authz.explanations('az-body-high');
  t.check(rows.length === 1 && rows[0].decision === 'permit' &&
    rows[0].revision === 3,
    '17. the permit used the server revision', JSON.stringify(rows));
  log.debug('Leaving bodyHighIgnored().');
}

function sessionNotLive(t) {
  log.debug('Entering sessionNotLive().');
  const missing = prepare(t, {
    realm: 'az-no-session-id',
    score: 0,
    level: 'LOW',
    revision: 2
  });
  const missingServer = serverContext(missing);
  delete missingServer.sessionId;
  const noId = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    missingServer);
  expect(t, noId, 'STS-AGENT-0123', NAME_SESSION,
    '18a. a context session that says live is not the session');
  t.check(authz.explanations('az-no-session-id').length === 0,
    '18a. a missing session is not recorded',
    JSON.stringify(authz.explanations('az-no-session-id')));
  const ended = prepare(t, {
    realm: 'az-session-ended',
    score: 0,
    level: 'LOW',
    terminate: true
  });
  const endedDecision = decision.decide(
    ask(SUBJECT, 'payroll.read', 'LOW'), serverContext(ended));
  expect(t, endedDecision, 'STS-AGENT-0123', NAME_SESSION,
    '18b. a terminated session is not live');
  const unknown = prepare(t, {
    realm: 'az-session-unknown',
    score: 0,
    level: 'LOW'
  });
  const unknownServer = serverContext(unknown, {
    sessionId: 'no-such-session'
  });
  const unknownDecision = decision.decide(
    ask(SUBJECT, 'payroll.read', 'LOW'), unknownServer);
  expect(t, unknownDecision, 'STS-AGENT-0123', NAME_SESSION,
    '18c. an unknown session id is not live');
  log.debug('Leaving sessionNotLive().');
}

function riskNotInBody(t) {
  log.debug('Entering riskNotInBody().');
  const prepared = prepare(t, {
    realm: 'az-no-fact-store',
    score: 0,
    level: 'LOW',
    revision: 2
  });
  const server = serverContext(prepared, {
    risk: { level: 'LOW', score: 0 },
    agentFacts: { level: 'LOW' },
    riskFacts: { level: 'LOW' }
  });
  delete server.facts;
  const denied = decision.decide(ask(SUBJECT, 'payroll.read', 'LOW'),
    server);
  expect(t, denied, 'STS-AGENT-0123', NAME_RISK,
    '19. a LOW on the body is not a risk level when nothing is stored');
  t.check(authz.explanations('az-no-fact-store').length === 0,
    '19. a missing risk store is not recorded as a permit',
    JSON.stringify(authz.explanations('az-no-fact-store')));
  log.debug('Leaving riskNotInBody().');
}

function delegationNotLive(t) {
  log.debug('Entering delegationNotLive().');
  const revoked = prepare(t, {
    realm: 'az-revoked',
    score: 0,
    level: 'LOW',
    revoke: true
  });
  const revokedDecision = decision.decide(
    ask(SUBJECT, 'payroll.read', 'LOW'), serverContext(revoked));
  expect(t, revokedDecision, 'STS-AGENT-0121', NOT_DELEGATED,
    '20a. a revoked relationship is not a permit');
  const waiting = prepare(t, {
    realm: 'az-not-before',
    score: 0,
    level: 'LOW',
    notBefore: NOT_YET
  });
  const waitingDecision = decision.decide(
    ask(SUBJECT, 'payroll.read', 'LOW'), serverContext(waiting));
  expect(t, waitingDecision, 'STS-AGENT-0121', NOT_DELEGATED,
    '20b. a relationship that is not yet in force is not a permit');
  const unknown = prepare(t, {
    realm: 'az-unknown-rel',
    score: 0,
    level: 'LOW',
    relationshipId: 'no-such-rel',
    delegationId: 'no-such-rel'
  });
  const unknownDecision = decision.decide(
    ask(SUBJECT, 'payroll.read', 'LOW'), serverContext(unknown));
  expect(t, unknownDecision, 'STS-AGENT-0124', NO_RELATIONSHIP,
    '20c. an unknown relationship id is not a relationship');
  log.debug('Leaving delegationNotLive().');
}

function lookupClosed(t) {
  log.debug('Entering lookupClosed().');
  const calls = [];
  const thrown = decision.decide(request({
    subject: { type: 'user', id: SUBJECT }
  }), facts({
    realm: 'az-lookup-throws',
    agents: {
      one: function (id) {
        calls.push(id);
        throw new Error('directory down');
      }
    }
  }));
  expect(t, thrown, 'STS-AGENT-0123', NAME_SESSION,
    '21a. a lookup that throws is not decided from the loaded facts');
  t.check(calls.length === 1 && calls[0] === UUID_TEXT &&
    authz.explanations('az-lookup-throws').length === 0,
    '21a. one() was called with the uuid and nothing was recorded',
    JSON.stringify(calls));
  const empty = decision.decide(request({
    subject: { type: 'user', id: SUBJECT }
  }), facts({
    realm: 'az-lookup-null',
    agents: {
      one: function () {
        return null;
      }
    }
  }));
  permitted(t, empty,
    '21b. one() returning null leaves the loaded facts in force');
  log.debug('Leaving lookupClosed().');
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
  storedRisk(t);
  lowBesideDeny(t);
  missingDelegation(t);
  storedCapability(t);
  notAnAgentSubject(t);
  agentDn(t);
  customLine(t);
  bodyHighIgnored(t);
  sessionNotLive(t);
  riskNotInBody(t);
  delegationNotLive(t);
  lookupClosed(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_adapter',
  describe: 'AuthZEN agent decision (#3028): server facts only, a ' +
    'capability grants nothing, an explicit deny wins, and a stored ' +
    'HIGH risk is not a LOW on the request',
  run: require('./tools/delegators_hold_all').during(run)
};
