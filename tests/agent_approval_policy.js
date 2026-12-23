// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval_policy.js
//
// ===========================================================================
// THE POLICY THAT LETS A PERSON REPEAT AN APPROVAL (#3028, section 13).
//
// Over the real directory and the real agent register, in realms of its own.
//
//   A  no profile allows a repeat until one says so
//   B  what is saved is read back, and a value out of bounds is refused
//   C  an agent has the policy it names, and none where that one is gone
//   D  a stored value nobody can read allows nothing
//   E  who names an agent's policy, and that it is a security change
//   F  a realm advertises `agent_transaction` once an agent has a client
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const details = require('../oauth-oidc/authorization_details');
const errorCodes = require('../common/error_codes');
const policy = require('../common/agent_approval_policy');
const realms = require('../common/realms');
const security = require('../common/security_operations');
const standing = require('../common/agent_standing');

const log = require('bunyan').createLogger({ name: 'agent_approval_policy',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + 'x' + nodeCrypto.randomBytes(3).toString('hex');
const ACTOR = 'policy-3028-admin';
const DAYS = 30;
const RUNS = 5;

function fields(changed) {
  log.debug('Entering fields().');
  log.debug('Leaving fields().');
  return Object.assign({ standing: true, personChooses: true,
    administratorChooses: true, maxDays: DAYS, maxRuns: RUNS,
    endOnNewError: true, endAtRisk: 'HIGH' }, changed || {});
}

function agentOf(name) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', { owner: 'alice', sponsor: 'alice',
    purpose: name }, ACTOR);
  agents.act('activate', { id: made.agent.id }, ACTOR);
  log.debug('Leaving agentOf().');
  return made.agent.id;
}

function name(id, which, actor) {
  log.debug('Entering name().');
  log.debug('Leaving name().');
  return agents.act('setApprovalPolicy', { id: id, policy: which },
    actor || ACTOR);
}

function refused(t, answer, code, what) {
  log.debug('Entering refused().');
  t.check(answer && answer.ok === false &&
    errorCodes.codeOf(answer) === code &&
    JSON.stringify(answer).indexOf('STS-') < 0, what,
  JSON.stringify(answer) + ' ' + errorCodes.codeOf(answer));
  log.debug('Leaving refused().');
}

function inRealm(t) {
  log.debug('Entering inRealm().');
  t.check(policy.read().standing === false &&
    policy.read().from === 'built-in',
  'A. the built-in profile allows no repeat', JSON.stringify(policy.read()));
  const id = agentOf('named policy');
  t.check(policy.forAgent(id).standing === false && !standing.offer(id),
    'A. so nothing is offered for an agent',
    JSON.stringify(standing.offer(id)));

  const saved = policy.save('monthly', fields());
  const read = policy.read('monthly');
  t.check(saved.ok === true && read.name === 'monthly' &&
    read.standing === true && read.maxDays === DAYS && read.maxRuns === RUNS,
  'B. a saved profile is read back', JSON.stringify(read));
  [{ maxDays: 0 }, { maxDays: 367 }, { maxRuns: 1001 }, { maxRuns: '1.5' },
   { standing: 'perhaps' }, { endAtRisk: 'LOW' }, { maxDays: undefined }]
    .forEach(function (changed) {
      refused(t, policy.save('monthly', fields(changed)), 'STS-AGENT-0510',
        'B. refused: ' + JSON.stringify(changed) + Object.keys(changed)[0]);
    });
  refused(t, policy.save('not a name', fields()), 'STS-AGENT-0509',
    'B. and so is a name that is not one');
  t.equal(policy.read('monthly').maxDays, DAYS, 'B. none of which changed it');

  const given = name(id, 'monthly');
  t.check(given.ok === true && policy.forAgent(id).maxRuns === RUNS,
    'C. an agent has the policy it names', JSON.stringify(given));
  // An approval names its agent so.
  const offer = standing.offer('urn:uuid:' + id);
  t.check(offer && offer.days === DAYS && offer.runs === RUNS,
    'C. and its limits are what a person is offered', JSON.stringify(offer));
  refused(t, name(id, 'weekly'), 'STS-AGENT-0513',
    'C. it cannot name a policy the realm does not hold');
  t.equal(agents.approvalPolicyOf(id), 'monthly', 'C. and keeps its own');
  policy.save('default', fields({ maxRuns: RUNS + 1 }));
  policy.reset('monthly');
  t.check(policy.forAgent(id) === null &&
    policy.forAgent('urn:uuid:' + id) === null &&
    !standing.offer('urn:uuid:' + id),
    'C. deleted, the agent has none, and not the default one',
    JSON.stringify(policy.forAgent(id)));
  t.check(name(id, 'default').ok === true &&
    policy.forAgent(id).maxRuns === RUNS + 1,
  'C. until it is put on the default one');

  const hooks = policy.directoryInstalled();
  policy.setDirectory(Object.assign({}, hooks, {
    allAgentApprovalPolicies: function () {
      return hooks.allAgentApprovalPolicies().map(function (row) {
        return Object.assign({}, row, { attributes: Object.assign({},
          row.attributes, { stsagentapprovalmaxruns: ['many'],
                            stsAgentApprovalMaxRuns: ['many'] }) });
      });
    } }));
  let odd = null;
  try {
    odd = policy.read();
  } finally {
    policy.setDirectory(hooks);
  }
  t.check(odd.standing === false && odd.problems.length === 1,
    'D. a value nobody can read allows no repeat', JSON.stringify(odd));

  refused(t, name(id, 'default', { name: 'alice', steward: true }),
    'STS-AGENT-0514', 'E. the agent\'s owner does not name its policy');
  refused(t, name(id, 'default', { name: 'urn:uuid:' + agentOf('caller') }),
    'STS-AGENT-0514', 'E. nor does an agent');
  const change = function (action) {
    return security.PATHS.indexOf('/admin/agents') >= 0 &&
      security.classify({ method: 'POST', path: '/admin/agents',
        action: action, body: { id: id } }, {});
  };
  t.check(change('setApprovalPolicy') &&
    change('setApprovalPolicy').kind === 'reference',
  'E. naming one is a security change',
  JSON.stringify(change('setApprovalPolicy')));
  t.check(!change('update'), 'E. and updating an agent is not');

  const before = details.typesSupported();
  t.check(before.indexOf('agent_transaction') < 0,
    'F. an agent with no client advertises nothing', before.join());
  const client = 'policy-client-' + STAMP;
  applications.createApplication({ identifier: client,
    protocols: ['oauth2'], fields: { oauthClientId: [client] } });
  const bound = agents.act('issueCredential', { id: id, kind: 'oauth-client',
    ref: client }, ACTOR);
  t.equal(JSON.stringify(details.typesSupported()),
    JSON.stringify(before.concat(['agent_transaction'])),
    'F. with one it is advertised, after the others ' +
    JSON.stringify(bound.errors || ''));
  log.debug('Leaving inRealm().');
}

async function run(t) {
  log.debug('Entering run().');
  const one = 'pol' + STAMP;
  realms.create({ id: one });
  const other = realms.create({ id: one + 'b' });
  realms.run(one, function () {
    inRealm(t);
  });
  realms.run(one + 'b', function () {
    t.check(other && policy.read().standing === false &&
      details.typesSupported().indexOf('agent_transaction') < 0,
    'F. and another realm has neither the policy nor the type');
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_approval_policy',
  describe: 'the policy that lets a person repeat an approval, who names ' +
            'it for an agent, and what a realm advertises (#3028)',
  run: run
};
