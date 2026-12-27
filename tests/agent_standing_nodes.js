// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_nodes.js
//
// ===========================================================================
// A STANDING APPROVAL, SEEN FROM TWO NODES (#3028, section 13).
//
// This process and another node over the real minted store.
//
//   A  the store is declared when the service loads
//   B  given here, it covers a run at the other node
//   C  eight runs at both nodes for the three that are left: three are
//      issued, and no more when both have heard
//   D  revoked at the other node, it covers nothing here, and an older copy
//      that arrives late does not bring it back
//   E  ended by a HIGH risk at the other node, it covers nothing here before
//      this one has heard, nor once the risk is LOW again
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_standing_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'agents.standing';
const ASSERTIONS = 14;
const AGENT = 'urn:uuid:99999999-9999-4999-8999-999999999999';
const FILES = 'https://files.example/exports';
let transactions = 0;

function asking(name) {
  log.debug('Entering asking().');
  transactions += 1;
  log.debug('Leaving asking().');
  return { agentId: AGENT, relationshipId: 'rel-nodes',
    sessionId: 'session-1', scopes: ['files'], audiences: [FILES],
    transaction: { transaction_id: name || 'run-' + transactions,
                   actions: ['delete'], identifier: FILES,
                   details: { reason: 'expired' } },
    approval: 'ciba', subject: 'uid=alice', risk: 'LOW', hostId: 'host-1',
    refusal: function () {
      return null;
    } };
}

function booked(engine, store) {
  log.debug('Entering booked().');
  const Approvals = require('../common/agent_approvals').constructor;
  log.debug('Leaving booked().');
  return new Approvals(Object.assign({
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
      }
    },
    kindOf: function () {
      return 'ciba';
    },
    ended: function () {
      return null;
    },
    covers: function () {
      return true;
    },
    schemas: function () {
      return require('./tools/agent_schemas_open');
    },
    standing: function () {
      return engine;
    }
  }, store ? { store: store } : {}));
}

function issued(answers) {
  log.debug('Entering issued().');
  log.debug('Leaving issued().');
  return answers.filter(function (one) {
    return one.ok === true;
  }).length;
}

async function body(t, node) {
  log.debug('Entering body().');
  require('../common/protocol_stack');
  const codeOf = require('../common/error_codes').codeOf;
  t.check(require('../common/realms').handles().some(function (row) {
    return row.handle === HANDLE;
  }), 'A. the store is declared when the service loads');
  const shared = require('../common/agent_standing');
  const Standing = shared.constructor;
  const Approvals = require('../common/agent_approvals').constructor;
  const kit = require('./tools/agent_standing_kit');
  const w = { policy: kit.CHOOSING };
  const engine = new Standing(kit.deps(w));
  const here = booked(engine);
  // The other node: a copy of its own, and the same claims and counters.
  const rows = Standing.localStore();
  const far = new Standing(Object.assign(kit.deps(w),
                                         { store: rows }));
  const there = booked(far, Approvals.localStore());
  const give = async function (runs) {
    const first = asking();
    await here.settle(first);
    const said = await here.answer(here.waitingFor('alice').filter(
      function (row) {
        return row.transactionId === first.transaction.transaction_id;
      })[0].id, 'alice', true, { standing: { runs: runs } });
    await node.minted.flush();
    rows.put(said.standing.id, node.stored(HANDLE, said.standing.id));
    return said.standing.id;
  };
  const heard = async function (id) {
    await node.minted.flush();
    node.write(HANDLE, id, rows.get(id));
    await node.arrives(HANDLE, id);
  };

  const id = await give(5);
  const run = await there.settle(asking());
  t.check(run.ok === true && run.standingId === id && run.run === 2,
    'B. given here, it covers a run at the other node', JSON.stringify(run));
  const many = await Promise.all([1, 2, 3, 4, 5, 6, 7, 8].map(
    function (n) {
      return (n % 2 ? here : there).settle(asking());
    }));
  t.equal(issued(many), 3, 'C. eight at both nodes: three are issued');
  t.equal(new Set(many.filter(function (one) {
    return one.ok === true;
  }).map(function (one) {
    return one.run;
  })).size, 3, 'C. each a run of its own');
  t.equal(many.filter(function (one) {
    return codeOf(one) === 'STS-AGENT-0492';
  }).length, 5, 'C. and the others ask the person');
  await heard(id);
  t.equal(shared.deps.store.get(id).state, 'ended', 'C. it has ended here');
  t.equal(issued([await here.settle(asking()), await there.settle(asking())]),
    0, 'C. and covers no more at either');

  const second = await give(50);
  const before = node.stored(HANDLE, second);
  t.equal((await here.settle(asking())).ok, true, 'D. another covers a run');
  const same = await Promise.all([here.settle(asking('the-same')),
                                  there.settle(asking('the-same'))]);
  t.equal(issued(same), 1, 'C. one transaction at both nodes is one run');
  await far.revoke(second, 'alice');
  await heard(second);
  t.equal(codeOf(await here.settle(asking())), 'STS-AGENT-0492',
    'D. revoked at the other node, the next one asks here');
  node.write(HANDLE, second, before);
  await node.arrives(HANDLE, second);
  t.equal(shared.deps.store.get(second).state, 'revoked',
    'D. an old copy that arrives late does not bring it back');

  for (const how of ['a run it would have covered', 'a run refused first']) {
    const third = await give(50);
    // An error it knows, as after a review: only the risk can end it.
    rows.touch(third, function (copy) {
      copy.knownErrors = ['STS-AGENT-0106'];
    });
    w.risk = 'HIGH';
    // The realm's own policy refuses a HIGH risk before a standing approval
    // is asked for, and the door says so.
    await (how === 'a run refused first'
      ? far.noteError('rel-nodes', 'STS-AGENT-0106') : there.settle(asking()));
    w.risk = 'LOW';
    const next = await here.settle(asking());
    t.check(rows.get(third).reason === 'risk' &&
      shared.deps.store.get(third).state === 'active' &&
      codeOf(next) === 'STS-AGENT-0492',
    'E. ' + how + ' at a HIGH risk ends it at the other node, and here at ' +
      'once', JSON.stringify([rows.get(third), next]));
    await heard(third);
  }
  t.equal(codeOf(await there.settle(asking())), 'STS-AGENT-0492',
    'E. and there too');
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
  name: 'agent_standing_nodes',
  describe: 'a standing approval given at one node is counted, ended and ' +
            'revoked for both (#3028)',
  run: run
};
