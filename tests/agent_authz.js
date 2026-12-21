// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authz.js
//
// ===========================================================================
// THE AGENT AUTHORIZATION DECISION (#3028, section 10), in process.
//
// The real decider, not a stub and not a scan of its source. A
// capability does not grant the operation it names. An explicit deny
// beats a relationship that would have permitted. A missing operation
// is a denial. The explanation keeps the revision it was decided
// under after the policy's revision changes. A relationship supplied
// only on a gateway object is not the relationship.
// ===========================================================================

delete process.env.CONFIG_FILE;

const authz = require('../xacml/agent_authorization');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_authz',
  level: process.env.LOG_LEVEL || 'info' });

const CAPABILITY = 'A capability is a description. It grants nothing.';
const NOT_DELEGATED = 'That operation is not delegated.';
const NOT_RESOURCE = 'That resource is not delegated.';
const DENY_WINS = 'An explicit deny wins over the delegation.';
const NAME_OPERATION = 'Name the operation.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const NO_RELATIONSHIP = 'There is no relationship.';
const PERMITTED = 'The operation and the resource are both delegated.';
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

function base(extra) {
  log.debug('Entering base().');
  const body = {
    subject: SUBJECT,
    operation: 'payroll.read',
    resource: 'payroll',
    relationship: {
      operations: ['payroll.read'],
      resources: ['payroll']
    },
    capabilities: [],
    policy: { revision: 1, deny: [] },
    realm: 'agent-authz'
  };
  const merged = Object.assign({}, body, extra || {});
  log.debug('Leaving base().');
  return merged;
}

function capability(t) {
  log.debug('Entering capability().');
  const policy = {
    revision: 1,
    deny: [{ operation: 'payroll.pay', resource: 'payroll' }]
  };
  const relationship = {
    operations: ['payroll.read'],
    resources: ['payroll']
  };
  const first = authz.decide(base({
    operation: 'payroll.pay',
    relationship: relationship,
    capabilities: ['payroll.pay'],
    policy: policy,
    realm: 'cap-pay'
  }));
  expect(t, first, 'STS-AGENT-0120', CAPABILITY,
    '1a. payroll.pay in the capabilities and not in the delegation ' +
      'is denied');
  policy.revision = 2;
  policy.deny = [];
  const second = authz.decide(base({
    operation: 'payroll.pay',
    relationship: relationship,
    capabilities: ['payroll.pay'],
    policy: policy,
    realm: 'cap-pay'
  }));
  expect(t, second, 'STS-AGENT-0120', CAPABILITY,
    '1b. dropping the explicit deny does not let the capability grant');
  const described = authz.decide(base({
    operation: 'payroll.read',
    relationship: relationship,
    capabilities: ['payroll.pay'],
    policy: policy,
    realm: 'cap-pay'
  }));
  expect(t, described, 'STS-AGENT-0120', CAPABILITY,
    '1c. an undelegated payroll.pay capability denies the request');
  const rows = authz.explanations('cap-pay');
  t.check(rows.length === 3 && rows[0].revision === 1 &&
    rows[1].revision === 2 && rows[2].revision === 2 &&
    rows[0].decision === 'deny' && rows[1].why === CAPABILITY &&
    rows[2].why === CAPABILITY,
    '1d. the first explanation keeps revision 1 after the policy ' +
      'moves to 2',
    JSON.stringify(rows));
  log.debug('Leaving capability().');
}

function explicitDeny(t) {
  log.debug('Entering explicitDeny().');
  const relationship = {
    operations: ['payroll.read'],
    resources: ['payroll']
  };
  const allowed = authz.decide(base({
    relationship: relationship,
    capabilities: [],
    policy: { revision: 4, deny: [] },
    realm: 'explicit-deny'
  }));
  permitted(t, allowed,
    '2a. the same relationship permits when nothing denies it');
  const denied = authz.decide(base({
    relationship: relationship,
    capabilities: [],
    policy: {
      revision: 5,
      deny: [{ operation: 'payroll.read', resource: 'payroll' }]
    },
    realm: 'explicit-deny'
  }));
  expect(t, denied, 'STS-AGENT-0122', DENY_WINS,
    '2b. an explicit deny wins over that delegation');
  const other = authz.decide(base({
    relationship: relationship,
    capabilities: [],
    policy: {
      revision: 6,
      deny: [{ operation: 'payroll.read', resource: 'other' }]
    },
    realm: 'explicit-deny'
  }));
  permitted(t, other,
    '2c. a deny for a different resource does not win');
  log.debug('Leaving explicitDeny().');
}

function missingOperation(t) {
  log.debug('Entering missingOperation().');
  const omitted = authz.decide(base({
    operation: undefined,
    realm: 'missing-operation'
  }));
  expect(t, omitted, 'STS-AGENT-0123', NAME_OPERATION,
    '3a. a missing operation is denied');
  const blank = authz.decide(base({
    operation: '   ',
    realm: 'missing-operation'
  }));
  expect(t, blank, 'STS-AGENT-0123', NAME_OPERATION,
    '3b. a blank operation is missing');
  const rows = authz.explanations('missing-operation');
  t.check(rows.length === 2 && rows[0].decision === 'deny' &&
    rows[0].why === NAME_OPERATION && rows[1].why === NAME_OPERATION,
    '3c. the missing operation is what was recorded',
    JSON.stringify(rows));
  log.debug('Leaving missingOperation().');
}

function revision(t) {
  log.debug('Entering revision().');
  const policy = { revision: 7, deny: [] };
  const relationship = {
    operations: ['payroll.read'],
    resources: ['payroll']
  };
  const first = authz.decide(base({
    relationship: relationship,
    capabilities: [],
    policy: policy,
    realm: 'revision'
  }));
  permitted(t, first, '4a. revision 7 permits the delegated read');
  policy.revision = 8;
  policy.deny = [{ operation: 'payroll.read', resource: 'payroll' }];
  const kept = authz.explanations('revision');
  const second = authz.decide(base({
    relationship: relationship,
    capabilities: [],
    policy: policy,
    realm: 'revision'
  }));
  expect(t, second, 'STS-AGENT-0122', DENY_WINS,
    '4b. the next decision sees the new revision and the new deny');
  const rows = authz.explanations('revision');
  t.check(kept.length === 1 && kept[0].revision === 7 &&
    kept[0].decision === 'permit' && kept[0].why === PERMITTED &&
    rows.length === 2 && rows[0].revision === 7 &&
    rows[0].decision === 'permit' && rows[0].why === PERMITTED &&
    rows[1].revision === 8 && rows[1].decision === 'deny' &&
    rows[1].why === DENY_WINS,
    '4c. the stored explanation keeps revision 7',
    JSON.stringify(rows));
  kept[0].revision = 99;
  const reread = authz.explanations('revision');
  t.check(reread[0].revision === 7 && reread[1].revision === 8,
    '4d. a caller cannot rewrite the stored revision',
    JSON.stringify(reread));
  log.debug('Leaving revision().');
}

function gateway(t) {
  log.debug('Entering gateway().');
  const decided = authz.decide(base({
    operation: 'payroll.pay',
    relationship: undefined,
    capabilities: ['payroll.pay'],
    policy: { revision: 4, deny: [] },
    realm: 'gateway',
    gateway: {
      relationship: {
        operations: ['payroll.pay'],
        resources: ['payroll']
      },
      session: { live: true },
      policy: { revision: 99, deny: [] },
      risk: { level: 'LOW' }
    }
  }));
  expect(t, decided, 'STS-AGENT-0123', NAME_RELATIONSHIP,
    '5a. a gateway relationship is not the relationship argument');
  const rows = authz.explanations('gateway');
  t.check(rows.length === 1 && rows[0].revision === 4 &&
    rows[0].decision === 'deny' && rows[0].why === NAME_RELATIONSHIP &&
    rows[0].revision !== 99,
    '5b. the gateway policy revision is not the one recorded',
    JSON.stringify(rows));
  log.debug('Leaving gateway().');
}

function emptyResources(t) {
  log.debug('Entering emptyResources().');
  const denied = authz.decide(base({
    relationship: { operations: ['payroll.read'], resources: [] },
    capabilities: [],
    realm: 'empty-resources'
  }));
  expect(t, denied, 'STS-AGENT-0121', NOT_RESOURCE,
    '6a. an empty resource list delegates nothing');
  const missing = authz.decide(base({
    relationship: { operations: [], resources: ['payroll'] },
    capabilities: [],
    realm: 'empty-resources'
  }));
  expect(t, missing, 'STS-AGENT-0121', NOT_DELEGATED,
    '6b. an operation the relationship does not list is denied');
  log.debug('Leaving emptyResources().');
}

function notARelationship(t) {
  log.debug('Entering notARelationship().');
  const decided = authz.decide(base({
    relationship: { id: 'rel-1' },
    capabilities: [],
    realm: 'no-relationship'
  }));
  expect(t, decided, 'STS-AGENT-0124', NO_RELATIONSHIP,
    '7. a value that is not a relationship is denied');
  log.debug('Leaving notARelationship().');
}

function urnSubject(t) {
  log.debug('Entering urnSubject().');
  const decided = authz.decide(base({
    subject: 'urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
    capabilities: ['payroll.read'],
    realm: 'urn-subject'
  }));
  permitted(t, decided,
    '8. urn:uuid of an agent is a subject and needs no subject type');
  log.debug('Leaving urnSubject().');
}

function cap(t) {
  log.debug('Entering cap().');
  let failed = null;
  for (let i = 0; i < 1001; i += 1) {
    const decided = authz.decide(base({
      policy: { revision: i, deny: [] },
      capabilities: [],
      realm: 'explanation-cap'
    }));
    if (!decided || decided.ok !== true || decided.decision !== 'permit') {
      failed = decided;
      break;
    }
  }
  const rows = authz.explanations('explanation-cap');
  const other = authz.explanations('urn-subject');
  t.check(!failed && rows.length === 1000 && rows[0].revision === 1 &&
    rows[999].revision === 1000 && rows[0].decision === 'permit' &&
    other.length === 1,
    '9. the cap is 1000 per realm and the oldest revision is dropped',
    JSON.stringify({
      failed: failed,
      length: rows.length,
      first: rows[0] && rows[0].revision,
      last: rows[999] && rows[999].revision,
      other: other.length
    }));
  log.debug('Leaving cap().');
}

function run(t) {
  log.debug('Entering run().');
  capability(t);
  explicitDeny(t);
  missingOperation(t);
  revision(t);
  gateway(t);
  emptyResources(t);
  notARelationship(t);
  urnSubject(t);
  cap(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authz',
  describe: 'Agent authorization (#3028): a capability grants nothing, ' +
    'an explicit deny wins, and the explanation keeps its revision',
  run: run
};
