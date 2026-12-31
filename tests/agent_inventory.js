// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/agent_inventory.js
//
// ---------------------------------------------------------------------------
// THE INVENTORY OF AGENTS AND THE TWO REPORTS OVER IT (#3028, section 23):
// `common/agent_inventory.ts` and `report/agent_rows.ts`, with the real
// policy. The registers are this file's own.
//
//   1. A row names every live delegation, and none that is not.
//   2. A register that cannot be read stops the row, and the report.
//   3. A report shows what its owner may read: every agent with Admin Read,
//      their own otherwise, and none to somebody who only holds a report
//      role.
//   4. A finished report goes to who ran it, or to who may read every agent.
// ---------------------------------------------------------------------------

process.env.STS_LOG_LEVEL = process.env.STS_LOG_LEVEL || 'fatal';

const register = require('../common/agents');
const inventory = require('../common/agent_inventory');
const administration = require('../common/agent_administration');
const permissions = require('../common/role_permissions');
const AgentRows = require('../report/agent_rows');
const Catalog = require('../report/catalog');

const log = require('bunyan').createLogger({ name: 'agent_inventory',
  level: process.env.LOG_LEVEL || 'info' });

const { AgentInventory } = inventory;
const OLGA = 'uid=olga,ou=users,dc=example,dc=com';

function held(n) {
  log.debug('Entering held().');
  log.debug('Leaving held().');
  return { identifier: 'a' + n, id: 'a' + n, displayName: 'filing ' + n,
    owner: OLGA, sponsor: OLGA, operators: [], operationClasses: [],
    credentials: [{ kind: 'oauth-client', ref: 'filer', status: 'active' },
                  { kind: 'did', ref: 'did:old', status: 'revoked' }],
    forbiddenOperations: [], forbiddenResources: [], pauseConditions: [],
    pauseRules: [], review: { last: null, due: '' },
    effectiveLifecycle: 'active' };
}

const DELEGATIONS = [
  { id: 'd1', status: 'active', live: true },
  { id: 'd2', status: 'active', live: true },
  { id: 'd3', status: 'suspended', live: true },
  // Its parent is stopped, or it has expired.
  { id: 'd4', status: 'active', live: false }];

function rows(broken) {
  log.debug('Entering rows().');
  const out = new AgentInventory({
    register: () => ({ viewOf: (one) => one, inheritedOf: () => [],
      ids: () => ['a1', 'a2'], one: (id) => held(id.slice(1)) }),
    delegations: () => ({
      delegatorsOf: () => broken ? { ok: false }
        : { ok: true, relationships: DELEGATIONS },
      liveById: (id) => DELEGATIONS.some((one) => one.id === id && one.live)
        ? { ok: true, relationship: { id: id, delegator: OLGA,
          scopes: ['file'], audiences: ['https://records.example'],
          resources: [], operations: ['file', 'sign'], depth: 1,
          approval: 'none', operationClasses: ['file=reversible'] } }
        : { ok: false } }),
    approvers: () => ({ of: () => ({ person: 'olga', group: '' }) }),
    sessions: () => ({ forAgent: () => ({ sessions: [
      { openedAt: '2026-12-02T00:00:00.000Z' },
      { openedAt: '2026-12-01T00:00:00.000Z' }] }) }),
    hosts: () => ({ hostForClient: () => 'h1',
      get: () => ({ ok: true, host: { displayName: 'cellar' } }) }),
    governance: { stateOf: () => 'active' },
    // The realm's layer: these delegations are on no stored chain (#3584).
    chainClasses: () => require('../common/agent_operations').forChain([])
  });
  log.debug('Leaving rows().');
  return out;
}

async function run(t) {
  log.debug('Entering run().');
  const row = rows(false).rowOf(held(1));
  t.equal(row.reach.map((one) => one.id).join(), 'd1,d2',
    '1. every live delegation, and not a suspended or a stopped one');
  t.equal(row.reach[0].operations.join(),
    'file=reversible+unclassified,sign=unclassified',
    '1. with each operation\'s class, and that the realm gave it none');
  t.check(row.runsAs.join() === 'oauth-client filer' &&
    row.hosts.join() === 'cellar (h1)' &&
    row.lastSession === '2026-12-02T00:00:00.000Z',
  '1. the credential it can use, its host and its last session',
  JSON.stringify(row));
  t.check((function () {
    try {
      rows(true).rowOf(held(1));
      return false;
    } catch (e) {
      log.debug('Caught in run(): ' + e.message);
      return true;
    }
  }()), '2. delegations that cannot be read are not none');

  // The report over them.
  const real = { rowOf: inventory.rowOf, each: inventory.each,
    stewardedBy: register.stewardedBy, one: register.one,
    heldRoles: permissions.heldRoles, facts: administration.objectFacts };
  const listed = Array.from({ length: 5 }, (_one, n) => held(n));
  let roles = [];
  let unread = false;
  inventory.rowOf = (one) => {
    if (unread) {
      throw new Error('gone');
    }
    return rows(false).rowOf(one);
  };
  inventory.each = async (visit) => {
    listed.every((one) => visit(one) !== false);
  };
  register.stewardedBy = () => listed.slice(0, 2);
  register.one = (id) => listed.find((one) => one.identifier === id) || null;
  permissions.heldRoles = () => ({ configured: roles });
  // Olga owns the first of the two she is named on.
  administration.objectFacts = (caller, _kind, id) => ({ state: [],
    relations: caller.name === 'olga' && id === 'a0' ? ['owner'] : [] });
  const read = async function (source, name, ids, kind) {
    const out = [];
    const refused = await AgentRows.read(source, ids || null,
      { name: name, kind: kind === undefined ? 'user' : kind,
        realm: '' }, (one) => {
        out.push(one);
        return true;
      });
    return { refused: refused, rows: out,
      ids: out.map((one) => one.id || one.agent).join() };
  };
  try {
    const none = await read('agents', 'rita');
    t.check(none.refused === null && none.ids === '',
      '3. a report role alone shows no agent', JSON.stringify(none));
    t.equal((await read('agents', 'olga')).ids, 'a0',
      '3. an owner sees the agent that is theirs');
    t.equal((await read('agents', 'olga', ['a3', 'a0'])).ids, 'a0',
      '3. and no other one they name');
    t.equal((await read('agentDelegations', 'olga')).rows
      .map((one) => one.delegation).join(), 'd1,d2',
    '1. and each live delegation as a row');
    const job = { source: 'agents', owner: 'olga', ownerRealm: '' };
    const who = { subject: 'rita', username: 'rita', kind: 'user', realm: '' };
    t.equal(AgentRows.resultRefusal(job, who).code,
      'STS-AGENT-0733', '4. a finished report is not given to another reader');
    t.check(AgentRows.resultRefusal(job, Object.assign({}, who,
      { subject: 'olga' })) === null &&
      AgentRows.resultRefusal({ source: 'users', owner: 'olga' }, who) ===
      null, '4. its owner has it, and another source\'s is as it was');
    roles = ['ADMIN_READ'];
    t.equal((await read('agents', 'rita')).ids, 'a0,a1,a2,a3,a4',
      '3. with Admin Read, every agent');
    const unsaid = await read('agents', 'rita', null, '');
    t.check(unsaid.ids === '' && !!unsaid.refused &&
      unsaid.refused.code === 'STS-AGENT-0734',
    '3. an owner whose kind nobody recorded is not read as a person',
    JSON.stringify(unsaid));
    t.check(AgentRows.resultRefusal(job, who) === null,
      '4. and a report somebody else ran');
    unread = true;
    const failed = await read('agents', 'rita');
    t.check(failed.refused && failed.refused.code === 'STS-AGENT-0734',
      '2. an agent that cannot be read stops the report',
      JSON.stringify(failed.refused));
  } finally {
    Object.assign(inventory, { rowOf: real.rowOf, each: real.each });
    Object.assign(register, { stewardedBy: real.stewardedBy, one: real.one });
    permissions.heldRoles = real.heldRoles;
    administration.objectFacts = real.facts;
  }

  // Every field a row has is one the catalog names, and the other way round.
  const catalog = new Catalog();
  const shape = { agents: AgentRows.agentRow(row, true),
    agentDelegations: AgentRows.delegationRow(row, row.reach[0]) };
  Object.keys(shape).forEach(function (source) {
    t.equal(catalog.source(source).fields.map((one) => one.id).sort().join(),
      Object.keys(shape[source]).sort().join(),
      '1. the catalog names each field of ' + source);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_inventory',
  describe: 'the inventory of agents and the reports over it (#3028)',
  run: run
};
