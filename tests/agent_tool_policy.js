// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tool_policy.js
//
// ===========================================================================
// THE AGENT AUTHORIZATION POLICY OF A REALM (#3028, section 10).
//
// The real engine and the real policy repository, in a realm of its own.
//
//   1. it is written before the realm's first agent, enabled, not the root,
//      and never over one that is there nor back once agents exist
//   2. an edit through the repository decides the next question, both ways,
//      and the answer names the document that decided
//   3. a deny beats the permit, by operation, by risk and by depth
//   4. missing, disabled, unreadable, inapplicable, not evaluable, obliging
//      and throwing each refuse, under a code of their own
//   5. a fact the policy asks about and is not given refuses
//   6. another realm's policy decides nothing here
//   7. the attributes an administrator writes a rule on are all in the
//      request, and a rule on each of them decides
//   8. the ALFA example of `docs/v1.3.x/agents.md` imports and decides
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_tool_policy',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'agent-authorization';

// What a door adds, for the attributes that are only on some questions.
const ASKED = Object.freeze({ action: 'issue', scope: 'reports.read',
  audience: 'https://archive.example', door: 'gnap', grant: 'refresh_token',
  principalKind: 'person', approvalKind: 'none', operationClasses: ['read'],
  asksFor: ['read'], approvedActs: ['read'], unattended: true });

const FACTS = Object.freeze({
  agentId: 'urn:uuid:11111111-2222-4333-8444-555555555555',
  operation: 'read', resource: world.RESOURCE,
  owner: 'uid=alice', sponsor: 'uid=bob', lifecycle: 'active',
  capabilities: ['payroll.pay'], workloads: ['spiffe://a/b'],
  relationshipId: 'rel-1', delegator: 'uid=alice', principal: 'uid=carol',
  depth: 2, sessionId: 'session-1', hostIds: ['host-1'], risk: 'LOW',
  approval: 'not-required' });

function judge(k, over) {
  log.debug('Entering judge().');
  const got = k.policy.judge(Object.assign({}, FACTS, over || {}));
  log.debug('Leaving judge(). ' + got.code);
  return got;
}

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(got.permit === !code && got.code === code && !!got.why,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

function seeded(t, k) {
  log.debug('Entering seeded().');
  t.log.info('=== 1. when it is written ===');
  t.check(!k.store.read(NAME), '1. a realm with no agent has none');
  const owner = world.person(k, 'pol-owner');
  world.agent(k, owner, { client: false });
  const row = k.store.read(NAME);
  t.check(!!row && row.enabled === true && row.isRoot !== true,
    '1. the first agent brings it: enabled, and not the root',
    JSON.stringify(row && [row.enabled, row.isRoot]));
  world.editPolicy(k, { deniedOperations: 'pay' });
  const edited = k.store.read(NAME).document;
  world.agent(k, owner, { client: false });
  t.check(k.store.read(NAME).document === edited && !k.policy.seed(),
    '1. another agent does not write over it');
  k.store.remove(NAME);
  world.agent(k, owner, { client: false });
  t.check(!k.store.read(NAME),
    '1. and it does not come back while there are agents');
  says(t, judge(k), 'STS-AGENT-0430', '4. with none, every agent is refused');
  world.editPolicy(k);
  log.debug('Leaving seeded().');
}

function edited(t, k) {
  log.debug('Entering edited().');
  t.log.info('=== 2, 3. an edit decides the next question ===');
  const before = judge(k);
  says(t, before, '', '2. the policy it is given permits');
  world.editPolicy(k, { deniedOperations: 'read, pay' });
  const after = judge(k);
  says(t, after, 'STS-AGENT-0122', '3. a denied operation beats the permit');
  t.check(before.policy.name === NAME && !!before.policy.digest &&
    !!after.policy.digest && before.policy.digest !== after.policy.digest &&
    !!after.policy.id, '2. each answer names the document that decided',
  JSON.stringify([before.policy, after.policy]));
  says(t, judge(k, { operation: 'list' }), '', '3. and no other operation');
  world.editPolicy(k);
  says(t, judge(k), '', '2. the edit undone, the answer is');
  says(t, judge(k, { risk: 'HIGH' }), 'STS-AGENT-0122', '3. a HIGH risk');
  world.editPolicy(k, { refuseRisk: 'none' });
  says(t, judge(k, { risk: 'HIGH' }), '', '3. which a policy may allow');
  world.editPolicy(k, { maximumDepth: '1' });
  says(t, judge(k), 'STS-AGENT-0122', '3. a chain too long');
  says(t, judge(k, { depth: 1 }), '', '3. and one that is not');
  log.debug('Leaving edited().');
}

function unusable(t, k) {
  log.debug('Entering unusable().');
  t.log.info('=== 4. what refuses ===');
  world.editPolicy(k, {}, { enabled: false });
  says(t, judge(k), 'STS-AGENT-0431', '4. a disabled policy');
  world.editPolicy(k, { lifecycles: 'restricted' });
  says(t, judge(k), 'STS-AGENT-0433', '4. no rule applies');
  world.editPolicy(k, { maximumDepth: 'many' });
  says(t, judge(k), 'STS-AGENT-0434', '4. a rule that cannot be evaluated');
  const built = k.templates.build(NAME, {}, { name: NAME });
  built.policy.obligations = [{ id: 'urn:x:tell', on: 'Permit',
                                assignments: [] }];
  world.must(k.store.write(NAME, k.xml.writePolicy(built.policy),
    { enabled: true }), 'policy');
  says(t, judge(k), 'STS-AGENT-0435', '4. a permit with an obligation');
  world.editPolicy(k);
  const real = k.policy.AgentToolPolicy.defaultDeps();
  const over = function (deps) {
    return new k.policy.AgentToolPolicy(Object.assign({}, real, deps))
      .judge(FACTS);
  };
  says(t, over({ store: function () {
    return Object.assign({}, k.store, { read: function () {
      return { id: 'x', enabled: true, document: '<not a policy' };
    }, contentDigestOf: function () {
      return 'd';
    }, parseDocument: k.store.parseDocument });
  } }), 'STS-AGENT-0432', '4. a document that does not parse');
  says(t, over({ store: function () {
    throw new Error('the directory is down');
  } }), 'STS-AGENT-0432', '4. a repository that cannot be read');
  says(t, over({ pdp: function () {
    throw new Error('the engine is down');
  } }), 'STS-AGENT-0434', '4. an engine that throws');
  log.debug('Leaving unusable().');
}

function absent(t, k) {
  log.debug('Entering absent().');
  t.log.info('=== 5. a fact that is not there ===');
  says(t, judge(k, { risk: '' }), 'STS-AGENT-0434', '5. no risk');
  says(t, judge(k, { lifecycle: '' }), 'STS-AGENT-0434', '5. no lifecycle');
  world.editPolicy(k, { maximumDepth: '3' });
  says(t, judge(k, { depth: 0 }), 'STS-AGENT-0434', '5. no depth');
  world.editPolicy(k);
  log.debug('Leaving absent().');
}

// A policy that denies when one attribute has one value.
function denyOn(k, category, id, type, value) {
  log.debug('Entering denyOn(). ' + id);
  const built = k.templates.build(NAME, { refuseRisk: 'none',
    deniedOperations: 'x' }, { name: NAME });
  const rule = built.policy.rules[0];
  // Beside "and the question is not whether a session goes on".
  rule.condition = (rule.condition.args || rule.condition.arguments)[1];
  // The functions of a type are named for it.
  const prefix = type.slice(type.indexOf('#') + 1) + '-';
  rule.condition.functionId = rule.condition.functionId.replace(
    'string-', prefix);
  const args = rule.condition.args || rule.condition.arguments;
  Object.assign(args[0], { category: category, attributeId: id,
                           dataType: type });
  const bag = args[1];
  bag.functionId = bag.functionId.replace('string-', prefix);
  const one = (bag.args || bag.arguments)[0];
  Object.assign(one, { type: type, lexical: value });
  world.must(k.store.write(NAME, k.xml.writePolicy(built.policy),
    { enabled: true }), 'policy');
  log.debug('Leaving denyOn().');
}

function catalogue(t, k) {
  log.debug('Entering catalogue().');
  t.log.info('=== 7. a rule on each attribute ===');
  const model = require('../xacml/xacml_model');
  const id = k.templates.AGENT_ATTRIBUTE;
  const text = model.TYPE.STRING;
  const rows = [
    [model.CATEGORY.ACCESS_SUBJECT, { OWNER: 'owner', SPONSOR: 'sponsor',
      LIFECYCLE: 'lifecycle', CAPABILITY: 'capabilities',
      WORKLOAD: 'workloads' }],
    [model.CATEGORY.ENVIRONMENT, { DELEGATION: 'relationshipId',
      DELEGATOR: 'delegator', PRINCIPAL: 'principal', DEPTH: 'depth',
      SESSION: 'sessionId', HOST: 'hostIds', RISK: 'risk',
      APPROVAL: 'approval', DOOR: 'door', GRANT: 'grant',
      PRINCIPAL_KIND: 'principalKind', APPROVAL_KIND: 'approvalKind',
      ASKS_FOR: 'asksFor', APPROVED_FOR: 'approvedActs',
      NOBODY_PRESENT: 'unattended' }],
    [model.CATEGORY.ACTION, { ACTION: 'action',
      OPERATION_CLASS: 'operationClasses' }],
    [model.CATEGORY.RESOURCE, { SCOPE: 'scope', AUDIENCE: 'audience' }]];
  // `agent_standing.js` holds the four of a standing approval.
  const seen = ['REPEAT_DAYS', 'REPEAT_RUNS', 'REPEAT_CHOSEN_BY',
                'REPEAT_NEW_ERROR'];
  rows.forEach(function (row) {
    Object.keys(row[1]).forEach(function (name) {
      const held = [].concat(Object.assign({}, FACTS,
        ASKED)[row[1][name]])[0];
      const type = name === 'DEPTH' ? model.TYPE.INTEGER
        : name === 'NOBODY_PRESENT' ? model.TYPE.BOOLEAN : text;
      denyOn(k, row[0], id[name], type, String(held));
      says(t, judge(k, ASKED), 'STS-AGENT-0122', '7. denied for its ' + name);
      denyOn(k, row[0], id[name], type, name === 'DEPTH' ? '9'
        : name === 'NOBODY_PRESENT' ? 'false' : 'another');
      says(t, judge(k, ASKED), '', '7. and not for another ' + name);
      seen.push(name);
    });
  });
  t.equal(seen.sort().join(), Object.keys(id).sort().join(),
    '7. every attribute of the catalogue is held here');
  world.editPolicy(k);
  log.debug('Leaving catalogue().');
}

// The documentation's own text, so that a reader's copy works.
function documented(t, k) {
  log.debug('Entering documented().');
  t.log.info('=== 8. the documented example ===');
  const file = path.join(__dirname, '..', 'docs', 'v1.3.x', 'agents.md');
  if (!fs.existsSync(file)) {
    t.log.info('no docs in this image; nothing to hold');
    log.debug('Leaving documented(). No docs.');
    return;
  }
  const text = /```\n(namespace example \{[\s\S]*?)```/.exec(
    fs.readFileSync(file, 'utf8'));
  const done = require('../xacml/xacml_admin').policyAction(
    { action: 'import-alfa', name: NAME, alfa: text ? text[1] : '' });
  t.check(!!done && done.ok !== false, '8. it is imported',
    JSON.stringify(done));
  says(t, judge(k), 'STS-AGENT-0122', '8. the API it names is denied');
  says(t, judge(k, { resource: 'https://other.example' }), '',
    '8. another is permitted');
  says(t, judge(k, { resource: 'https://other.example', risk: 'HIGH' }),
    'STS-AGENT-0122', '8. and denied at HIGH');
  world.editPolicy(k);
  log.debug('Leaving documented().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'atp', async function () {
    seeded(t, k);
    edited(t, k);
    unusable(t, k);
    absent(t, k);
    catalogue(t, k);
    documented(t, k);
    t.log.info('=== 6. another realm ===');
    world.editPolicy(k, { deniedOperations: 'read' });
    await world.inRealm(k, 'atq', function () {
      says(t, judge(k), 'STS-AGENT-0430', '6. the other realm has none');
      world.editPolicy(k);
      says(t, judge(k), '', '6. and its own permits');
    });
    says(t, judge(k), 'STS-AGENT-0122', '6. what this one denies');
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_tool_policy',
  describe: 'the realm\'s agent authorization policy decides an agent\'s ' +
            'action through the XACML engine, and refuses when it cannot ' +
            '(#3028)',
  run: run
};
