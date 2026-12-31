// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_operations.js
//
// ===========================================================================
// WHAT AN AGENT NEVER DOES, AND WHAT IT DOES ONLY WITH AN APPROVAL (#3028,
// section 23), through the real registers, policies and doors. Each section
// runs in a trust realm of its own.
//
//   1. how the lists are written and read, and who may change the realm's
//   2. the never list, the realm's and an agent's, at every door: it beats a
//      delegation and an approval, and counts at an agent below when its
//      hop is issued; a call made with a token already issued below reads
//      the lists of its own agent and the realm's (rcbj, 2026-12-30, #3689)
//   3. the class of an operation decides whether it runs alone, needs an
//      approval, or is left out of a token
//   4. only the class changes, or only the policy, and the answer changes
//   5. a policy stored before the rule still asks, and a list nobody can
//      read refuses
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');
const operations = require('../common/agent_operations');

const log = require('bunyan').createLogger({ name: 'agent_operations',
  level: process.env.LOG_LEVEL || 'info' });

const CLASSES = 'agents.operationClasses';
const NEVER_OP = 'agents.neverOperations';
const NEVER_RES = 'agents.neverResources';
const API = world.RESOURCE;
const NAME = 'agent-authorization';

function set(k, key, value) {
  log.debug('Entering set(). ' + key);
  world.must(require('../common/config').setOverride(key, value), key);
  log.debug('Leaving set().');
}

function detail(operation, resource) {
  log.debug('Entering detail(). ' + operation);
  log.debug('Leaving detail().');
  return { type: 'agent_transaction', actions: [operation],
           identifier: resource || API,
           transaction_id: 'tx-' + nodeCrypto.randomBytes(5).toString('hex') };
}

// A token exchange's code, or '' for a token.
async function code(w, over) {
  log.debug('Entering code().');
  const oauth2 = require('../oauth-oidc/oauth2');
  // As the token endpoint asks: what a detail may ride on is judged after.
  const got = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps())
    .withoutStrayTransaction(await world.exchange(w, over),
      over && over.details);
  log.debug('Leaving code().');
  return got.refused ? got.code : '';
}

function lists(t) {
  log.debug('Entering lists().');
  t.log.info('=== 1. the lists ===');
  const read = operations.classesOf('realm', ['a=b=read', ' File =Reversible']);
  t.equal(JSON.stringify(read.map((one) => [one.operation, one.of])),
    '[["a=b","read"],["File","reversible"]]', '1. the last = divides, and ' +
    'the class is read without its case');
  [['x'], ['x='], ['=read'], ['x=write'], [7], 'x=read', ['x=read\u0000']]
    .forEach(function (list) {
      let threw = false;
      try {
        operations.classesOf('realm', list);
      } catch (e) {
        log.debug('Caught in lists(): ' + e.message);
        threw = true;
      }
      t.check(threw, '1. ' + JSON.stringify(list) + ' is no list of classes');
      t.equal(operations.take(list, true), null, '1. nor may it be sent');
    });
  t.equal(operations.take(new Array(65).fill('x').map((x, i) => x + i)), null,
    '1. and not 65 entries');
  t.equal(operations.wordsFor(read, 'FILE').join(), 'reversible',
    '1. an operation is compared without its case');
  t.equal(operations.wordsFor(read, 'delete').join(), 'unclassified',
    '1. one the realm does not list is unclassified');
  t.equal(operations.wordsFor([{ from: 'agent:a', operation: 'x',
    of: 'read' }], 'x').join(), 'read,unclassified', '1. and an agent that ' +
    'classifies it does not change that');
  ['https://A.example:443/x', 'https://a.example/%78'].forEach((one) =>
    t.check(operations.spellings(one).indexOf('https://a.example/x') >= 0,
      '1. ' + one + ' is one address'));
  const config = require('../common/config');
  const wrong = config.setOverride(CLASSES, 'read=read,delete=maybe');
  t.check(!wrong || wrong.ok === false, '1. the setting refuses a class ' +
    'nobody knows', JSON.stringify(wrong));
  const SecurityOperations = require('../common/security_operations');
  [CLASSES, NEVER_OP, NEVER_RES].forEach(function (key) {
    const said = SecurityOperations.classify({ method: 'POST',
      path: '/admin/config', action: 'set', body: { key: key } },
    { settingOverridden: () => true });
    t.check(!!said && said.kind === 'agent-operations',
      '1. ' + key + ' is a Security Administrator\'s', JSON.stringify(said));
  });
  log.debug('Leaving lists().');
}

async function doorsSay(t, w, want, what) {
  log.debug('Entering doorsSay(). ' + want);
  const doors = world.doorsOf(w);
  for (const name of Object.keys(doors)) {
    t.equal(await doors[name](), want, what + ': ' + name);
  }
  log.debug('Leaving doorsSay().');
}

async function never(t, k) {
  log.debug('Entering never().');
  t.log.info('=== 2. never ===');
  const w = world.ready(k, { operations: ['read', 'shred'] });
  await doorsSay(t, w, '', '2. fixture: a token');
  t.equal(world.ask(k, w.agent.urn).code, '', '2. fixture: AuthZEN permits');
  set(k, NEVER_RES, 'https://payroll.example');
  await doorsSay(t, w, 'STS-AGENT-0710', '2. a resource nobody uses');
  t.equal(world.ask(k, w.agent.urn).code, 'STS-AGENT-0710',
    '2. a resource nobody uses: AuthZEN');
  set(k, NEVER_RES, 'https://other.example');
  await doorsSay(t, w, '', '2. another resource refuses nothing');
  set(k, NEVER_OP, 'SHRED');
  const got = await world.exchange(w);
  t.check(!got.refused && got.operations.join() === 'read',
    '2. the token leaves the operation out', JSON.stringify(got));
  t.equal(world.ask(k, w.agent.urn, { operation: 'shred' }).code,
    'STS-AGENT-0710', '2. and nobody may do it');
  const approvals = require('../common/agent_approvals');
  t.equal(await code(w, { details: [detail('shred')] }), 'STS-AGENT-0710',
    '2. it is not put to a person');
  const strict = world.ready(k, { operations: ['read', 'shred'],
                                  approval: 'ciba' });
  t.equal(await code(strict, { details: [detail('shred')] }),
    'STS-AGENT-0710', '2. nor where the delegation asks for approvals');
  t.equal(approvals.waitingFor(strict.owner.name).length +
    approvals.waitingFor(w.owner.name).length, 0, '2. so nobody was asked');
  const refused = require('../common/agent_issuance').mayIssue({
    agentId: w.agent.urn, relationshipId: w.relationship,
    sessionId: w.session, audience: API, audiences: [API],
    scopes: ['openid'], hostIds: [], door: 'oauth', grant: '',
    approval: { operation: 'shred', resource: API } });
  t.equal(k.errorCodes.codeOf(refused || {}), 'STS-AGENT-0710',
    '2. an approval already given does not lift it');
  set(k, NEVER_OP, '');

  t.log.info('=== 2. an agent\'s own list, at the agent below ===');
  const above = world.agent(k, w.owner);
  const below = world.agent(k, w.owner);
  const root = world.grant(k, w.owner.dn, above.urn,
    { depth: 2, delegates: [below.urn] });
  const child = world.grant(k, above.urn, below.urn,
    { parent: root.id, sponsor: w.owner.dn });
  const next = { owner: w.owner, agent: below, relationship: child.id,
                 session: world.session(k, below.urn, child.id) };
  t.equal(world.ask(k, below.urn, { named: {
    relationshipId: child.id } }).code, '', '2. fixture: the agent below');
  world.must(k.agents.act('update', { id: above.id,
    forbiddenResources: [API] }, 'the-admin'), 'never list');
  const verdicts = require('../xacml/agent_verdicts');
  const issued = verdicts.ask({ action: verdicts.ACTION.ISSUE,
    about: require('../common/agent_question').gather({
      agentId: below.urn, relationshipId: child.id, door: 'oauth',
      grant: 'token-exchange' }),
    questions: [{ operation: 'read', resource: API }] });
  t.equal(issued.ok ? '' : String(issued.refused.code), 'STS-AGENT-0710',
    '2. what the agent above never does, the one below is not issued');
  t.equal(world.ask(k, below.urn, { named: {
    relationshipId: child.id } }).code, '',
  '2. while a call made on its hop is decided by its own lists until the ' +
    'next exchange');
  t.equal(await world.doorsOf(next).use(), '',
    '2. and so is a use of its token');
  log.debug('Leaving never().');
}

async function classes(t, k) {
  log.debug('Entering classes().');
  t.log.info('=== 3. classes ===');
  const approvals = require('../common/agent_approvals');
  set(k, CLASSES, 'read=read,file=reversible,sign=consequential');
  const w = world.ready(k, { operations: ['read', 'file', 'sign', 'burn'] });
  const got = await world.exchange(w);
  t.equal(got.operations.join(), 'read,file', '3. a token carries what the ' +
    'agent does alone, and leaves out the rest');
  ['read', 'file'].forEach((one) => t.equal(world.ask(k, w.agent.urn,
    { operation: one }).code, '', '3. ' + one + ' runs alone'));
  ['sign', 'burn'].forEach((one) => t.equal(world.ask(k, w.agent.urn,
    { operation: one }).code, 'STS-AGENT-0711', '3. ' + one + ' does not'));
  t.equal(await code(w, { details: [detail('read')] }), 'STS-AGENT-0490',
    '3. nobody is asked about what runs alone');
  const asked = detail('burn');
  t.equal(await code(w, { details: [asked] }), 'STS-AGENT-0492',
    '3. an operation with no class waits for a person, on a delegation ' +
    'that asks for no approval');
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true, {}),
             'approval');
  const token = await world.exchange(w, { details: [asked] });
  t.check(!token.refused && token.approved === true &&
    token.operations.join() === 'burn' && token.renewable === false,
  '3. approved, the token is for that one operation', JSON.stringify(token));
  t.equal(await code(w, { details: [asked] }), 'STS-AGENT-0495',
    '3. and is issued once');

  const only = world.ready(k, { operations: ['burn'] });
  t.equal(await code(only), 'STS-AGENT-0490', '3. where nothing runs alone, ' +
    'the agent is told to name the transaction');
  t.equal(await world.doorsOf(only)['WS-Trust'](), 'STS-AGENT-0711',
    '3. and a door with no approvals refuses');
  t.equal(require('../oauth-oidc/agent_renewal').use({
    agentId: only.agent.urn, relationshipId: only.relationship,
    sessionId: only.session, scope: 'openid', aud: API,
    sts_agent: only.agent.urn, operations: ['burn'] }).code, '',
  '3. a token that was approved for it is good for it');

  t.log.info('=== 3. an agent and a delegation make it stricter ===');
  const strict = world.ready(k, { operations: ['read'],
    operationClasses: ['read=consequential'] });
  t.equal(world.ask(k, strict.agent.urn).code, 'STS-AGENT-0711',
    '3. a delegation may');
  const own = world.ready(k, { operations: ['read', 'burn'] });
  world.must(k.agents.act('update', { id: own.agent.id,
    operationClasses: ['read=consequential', 'burn=read'] }, 'the-admin'),
  'classes');
  t.equal(world.ask(k, own.agent.urn).code, 'STS-AGENT-0711',
    '3. an agent may');
  t.equal(world.ask(k, own.agent.urn, { operation: 'burn' }).code,
    'STS-AGENT-0711', '3. and neither can make one looser');
  t.log.info('=== 4. one thing changes ===');
  t.equal(world.ask(k, w.agent.urn, { operation: 'sign' }).code,
    'STS-AGENT-0711', '4. fixture: sign needs an approval');
  set(k, CLASSES, 'read=read,file=reversible,sign=read');
  t.equal(world.ask(k, w.agent.urn, { operation: 'sign' }).code, '',
    '4. its class changes, and it runs alone');
  world.editPolicy(k, { runsAlone: 'none' });
  t.equal(world.ask(k, w.agent.urn).code, 'STS-AGENT-0711',
    '4. the policy changes, and nothing does');
  world.editPolicy(k, { runsAlone: 'read, unclassified' });
  t.equal(world.ask(k, w.agent.urn, { operation: 'burn' }).code, '',
    '4. a policy may let what has no class run alone');
  t.equal(world.ask(k, w.agent.urn, { operation: 'file' }).code,
    'STS-AGENT-0711', '4. and no longer what is reversible');
  world.editPolicy(k);
  log.debug('Leaving classes().');
}

function older(t, k) {
  log.debug('Entering older().');
  t.log.info('=== 5. an older policy, and a list nobody can read ===');
  set(k, CLASSES, 'read=read');
  const w = world.ready(k, { operations: ['read', 'burn'] });
  const built = k.templates.build(NAME, {}, { name: NAME });
  const had = built.policy.rules.length;
  built.policy.rules = built.policy.rules.filter((rule) =>
    !/:rule:class-approval$/.test(rule.id));
  t.equal(built.policy.rules.length, had - 1, '5. fixture: the rule is out');
  world.must(k.store.write(NAME, k.xml.writePolicy(built.policy),
    { enabled: true }), 'policy');
  t.equal(world.ask(k, w.agent.urn).code, '', '5. it permits what runs alone');
  t.equal(world.ask(k, w.agent.urn, { operation: 'burn' }).code,
    'STS-AGENT-0711', '5. and still asks about what does not');
  world.editPolicy(k);

  const config = require('../common/config');
  const real = config.value;
  [[CLASSES, ['read']], [CLASSES, undefined], [NEVER_OP, 'shred'],
    [NEVER_RES, [null]]].forEach(function (row) {
    config.value = function (key) {
      return key === row[0] ? row[1] : real(key);
    };
    try {
      const said = world.ask(k, w.agent.urn);
      t.check(!said.permit && !!said.code, '5. ' + row[0] + ' as ' +
        JSON.stringify(row[1]) + ' refuses', JSON.stringify(said.code));
    } finally {
      config.value = real;
    }
  });
  log.debug('Leaving older().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  for (const [name, body] of [['oplists', lists], ['opnever', never],
    ['opclass', classes], ['opolder', older]]) {
    await world.inRealm(k, name, function () {
      return body(t, k);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_operations',
  describe: 'what no agent does, and what one does only with a person\'s ' +
            'approval, at every door (#3028)',
  run: run
};
