// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approvals_nodes.js
//
// ===========================================================================
// AN APPROVAL, SEEN FROM TWO NODES (#3028, section 12).
//
// This process and another node over the real minted store. The approval was
// a Map in one process, so a person could approve at one worker what the
// next had never heard of, and two could spend one approval.
//
//   A  the store is declared and the job registered when the service loads
//   B  asked here, approved at the other node, spent here
//   C  spent at the other node, it is not spent here, and an older copy that
//      arrives late does not bring it back
//   D  two spends at once, one from each node: the claim gives it to one
//   E  and so it does two answers
//   F  two nodes asking at once make one request, counted once
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_approvals_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'agents.approvals';
const ASSERTIONS = 12;
const AGENT = 'urn:uuid:66666666-6666-4666-8666-666666666666';
let payment = 0;

const LIVE = {
  approvers: {
    agents: function () {
      return ['urn:uuid:one'];
    },
    nameOf: function () {
      return '';
    },
    of: function () {
      return { person: 'alice', group: '' };
    },
    available: function () {
      return true;
    },
    memberOf: function () {
      return false;
    },
    members: function () {
      return Promise.resolve([]);
    }
  },
  ended: function () {
    return null;
  },
  covers: function () {
    return true;
  },
  schemas: function () {
    return require('./tools/agent_schemas_open');
  }
};

function asking() {
  log.debug('Entering asking().');
  payment += 1;
  log.debug('Leaving asking().');
  return { agentId: AGENT, relationshipId: 'rel-1', sessionId: 'session-1',
    scopes: ['pay'], audiences: ['https://bank.example'],
    transaction: { transaction_id: 'inv-' + payment, actions: ['pay'],
                   identifier: 'https://bank.example', payee: 'Acme',
                   amount: '10.00', currency: 'EUR' },
    approval: 'ciba', subject: 'uid=alice', risk: 'LOW',
    refusal: function () {
      return null;
    } };
}

async function body(t, node) {
  log.debug('Entering body().');
  require('../common/protocol_stack');
  const codeOf = require('../common/error_codes').codeOf;
  t.check(require('../common/realms').handles().some(function (row) {
    return row.handle === HANDLE;
  }), 'A. the store is declared when the service loads');
  const job = require('../cluster/scheduler').job(HANDLE);
  t.check(!!job && job.kind === 'cluster' && job.scope === 'realm',
    'A. and its job is on the scheduler', JSON.stringify(job));
  const approvals = require('../common/agent_approvals');
  const Approvals = approvals.constructor;
  const here = new Approvals(LIVE);
  // The other node: a copy of its own, and the same claims.
  const rows = Approvals.localStore();
  const there = new Approvals(Object.assign({ store: rows }, LIVE));
  const keyOf = function (paymentId) {
    return approvals.deps.store.all().filter(function (row) {
      return row.transaction.transaction_id === paymentId;
    })[0].key;
  };

  let one = asking();
  t.equal(codeOf(await here.settle(one)), 'STS-AGENT-0492',
    'B. asked at this node');
  await node.minted.flush();
  let key = keyOf(one.transaction.transaction_id);
  const asked = node.stored(HANDLE, key);
  rows.put(key, asked);
  const said = await there.answer(asked.id, 'alice', true, { amr: ['pwd'] });
  node.write(HANDLE, key, rows.get(key));
  await node.arrives(HANDLE, key);
  t.check(said.ok === true && (await here.settle(one)).ok === true,
    'B. approved at the other, it is issued here', JSON.stringify(said));
  node.write(HANDLE, key, asked);
  await node.arrives(HANDLE, key);
  t.equal(codeOf(await here.settle(one)), 'STS-AGENT-0495',
    'C. an old copy that arrives late does not make it spendable again');

  one = asking();
  await here.settle(one);
  await here.answer(here.waitingFor('alice')[0].id, 'alice', true, {});
  await node.minted.flush();
  key = keyOf(one.transaction.transaction_id);
  rows.put(key, node.stored(HANDLE, key));
  t.equal((await there.settle(one)).ok, true, 'C. spent at the other node');
  t.equal(codeOf(await here.settle(one)), 'STS-AGENT-0495',
    'C. it is not spent here, though this node has not heard');
  node.write(HANDLE, key, rows.get(key));
  await node.arrives(HANDLE, key);
  t.equal(approvals.deps.store.get(key).state, 'spent',
    'C. and then this node has heard');

  one = asking();
  await here.settle(one);
  await here.answer(here.waitingFor('alice')[0].id, 'alice', true, {});
  await node.minted.flush();
  key = keyOf(one.transaction.transaction_id);
  rows.put(key, node.stored(HANDLE, key));
  const both = await Promise.all([here.settle(one), there.settle(one)]);
  t.equal(both.filter(function (answer) {
    return answer.ok === true;
  }).length, 1, 'D. both nodes at once: one is issued');

  one = asking();
  await here.settle(one);
  await node.minted.flush();
  key = keyOf(one.transaction.transaction_id);
  rows.put(key, node.stored(HANDLE, key));
  const id = rows.get(key).id;
  const answers = await Promise.all([here.answer(id, 'alice', true, {}),
                                   there.answer(id, 'alice', false, {})]);
  t.equal(answers.filter(function (answer) {
    return answer.ok === true;
  }).length, 1, 'E. two answers from two nodes: one counts');

  one = asking();
  const metrics = require('../common/agent_metrics');
  const record = metrics.record;
  const counted = [];
  metrics.record = function (counter) {
    counted.push(counter);
  };
  let told = [];
  try {
    told = await Promise.all([here.settle(one), there.settle(one)]);
  } finally {
    metrics.record = record;
  }
  const about = function (row) {
    return row.transaction.transaction_id === one.transaction.transaction_id;
  };
  t.equal(approvals.deps.store.all().concat(rows.all()).filter(about).length,
    1, 'F. two nodes asking at once: one request is made');
  t.check(counted.join() === 'approvalsRequested' &&
    told.every(function (answer) {
      return codeOf(answer) === 'STS-AGENT-0492';
    }), 'F. it is counted once, and both are told to wait',
    JSON.stringify([counted, told.map(codeOf)]));
  log.debug('Leaving body().');
}

function run(t) {
  log.debug('Entering run().');
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'agent_approvals_nodes',
  describe: 'an approval asked at one node, answered at another, is spent ' +
            'once (#3028)',
  run: run
};
