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
//   G  each of them in a session of its own, chosen for it: the one whose
//      session it is not waits as well, and is told which session to take.
//      One that named its session, or has another transaction, is refused.
//      A stricter schema stored between the calls changes none of that: what
//      was asked is judged, and spent, by the versions it was asked with
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_approvals_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'agents.approvals';
const ASSERTIONS = 22;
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

async function otherSession(t, here, codeOf) {
  log.debug('Entering otherSession().');
  const sessions = require('../common/agent_sessions');
  const alike = sessions.alike;
  const one = Object.assign(asking(), { sessionChosen: true });
  const later = Object.assign({}, one, { sessionId: 'session-2' });
  sessions.alike = function (a, b) {
    return [a, b].sort().join() === 'session-1,session-2';
  };
  try {
    await here.settle(one);
    t.equal(codeOf(await here.settle(later)), 'STS-AGENT-0492',
      'G. asked in the other session, it waits too');
    t.equal(here.sessionOf('rel-1', one.transaction.transaction_id),
      'session-1', 'G. the session it was asked in is known');
    await here.answer(here.waitingFor('alice').filter(function (row) {
      return row.transactionId === one.transaction.transaction_id;
    })[0].id, 'alice', true, {});
    const early = codeOf(await here.settle(later));
    t.check(early === 'STS-AGENT-0492' && (await here.settle(one)).ok === true,
      'G. approved, it is spent in that session and in no other', early);
    const other = Object.assign(asking(), { sessionChosen: true });
    await here.settle(other);
    const named = Object.assign({}, other, { sessionId: 'session-2',
                                             sessionChosen: false });
    const dearer = Object.assign({}, other, { sessionId: 'session-2',
      transaction: Object.assign({}, other.transaction,
                                 { amount: '99.00' }) });
    const third = Object.assign({}, other, { sessionId: 'session-3' });
    const told = [];
    for (const each of [named, dearer, third]) {
      told.push(codeOf(await here.settle(each)));
    }
    t.equal(told.join(), 'STS-AGENT-0491,STS-AGENT-0491,STS-AGENT-0491',
      'G. a session that was named, another amount, or a session of another ' +
      'kind is refused');
  } finally {
    sessions.alike = alike;
  }
  log.debug('Leaving otherSession().');
}

// The same, with the real schemas of a registered agent, and a stricter one
// registered after the first call.
async function newerSchema(t, codeOf) {
  log.debug('Entering newerSchema().');
  const world = require('./tools/agent_authz_world');
  const k = world.registers();
  const schemas = require('../common/agent_schemas');
  const shared = require('../common/agent_approvals');
  const Approvals = shared.constructor;
  // The harness runs in product, where a resource has to be registered.
  world.must(k.applications.createApplication({ identifier: 'newer-api',
    protocols: ['oauth2'], registeredBy: 'the-admin', fields: {
      oauthClientId: [world.RESOURCE] } }), 'the resource');
  const w = world.ready(k, { approval: 'ciba', operations: ['erase'] });
  const real = Object.assign({}, LIVE, { schemas: function () {
    return schemas;
  } });
  const here = new Approvals(real);
  const second = world.session(k, w.agent.urn, w.relationship);
  const request = function (id, sessionId, count) {
    return { agentId: w.agent.urn, relationshipId: w.relationship,
      sessionId: sessionId, sessionChosen: true, scopes: ['openid'],
      audiences: [world.RESOURCE], approval: 'ciba', subject: w.owner.dn,
      risk: 'LOW', transaction: { transaction_id: id, actions: ['erase'],
        identifier: world.RESOURCE, details: { count: count || '9' } },
      refusal: function () {
        return null;
      } };
  };
  const row = function (id) {
    return shared.deps.store.all().filter(function (each) {
      return each.agentId === w.agent.urn &&
        each.transaction.transaction_id === id;
    })[0];
  };
  const stricter = async function (most) {
    world.must(await k.agents.act('registerSchema', { id: w.agent.id,
      operation: 'erase', schema: JSON.stringify({ type: 'object',
        properties: { count: { type: 'integer', maximum: most } },
        required: ['count'] }) }, 'the-admin'), 'a stricter schema');
  };
  await here.settle(request('g-1', w.session));
  const asked = JSON.stringify(row('g-1').schemas);
  await stricter(3);
  t.equal(codeOf(await here.settle(request('g-new', w.session))),
    'STS-AGENT-0852', 'G. a stricter schema refuses what is asked after it');
  const told = [codeOf(await here.settle(request('g-1', second)))];
  await here.answer(row('g-1').id, 'alice', true, {});
  told.push(codeOf(await here.settle(request('g-1', second))));
  t.check(second !== w.session &&
    told.join() === 'STS-AGENT-0492,STS-AGENT-0492', 'G. and what was asked ' +
    'before it still waits in the other session, before and after the answer',
  told.join());
  const spent = await here.settle(request('g-1', w.session));
  t.check(spent.ok === true && JSON.stringify(row('g-1').schemas) === asked,
    'G. it is spent in its own session, by the versions it was asked with',
    JSON.stringify([spent, codeOf(spent)]));
  t.equal(codeOf(await here.settle(request('g-1', w.session))),
    'STS-AGENT-0495', 'G. and once');

  // The other call asks, a stricter schema is stored and a person approves,
  // all while this call waits for the schemas.
  let first = true;
  const between = new Approvals(Object.assign({}, real, {
    schemas: function () {
      return Object.assign({}, schemas, {
        check: async function (agentId, transaction, used) {
          if (first) {
            first = false;
            await here.settle(request('g-2', w.session, '3'));
            await stricter(2);
            await here.answer(row('g-2').id, 'alice', true, {});
          }
          return schemas.check(agentId, transaction, used);
        } });
    } }));
  const got = await between.settle(request('g-2', w.session, '3'));
  t.equal(codeOf(await here.settle(request('g-3', w.session, '3'))),
    'STS-AGENT-0852', 'G. fixture: the newest schema refuses it');
  t.check(got.ok === true && row('g-2').state === 'spent',
    'G. a call that waited meanwhile is judged by the versions a person was ' +
    'asked with', JSON.stringify([got, codeOf(got)]));
  log.debug('Leaving newerSchema().');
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

  await otherSession(t, here, codeOf);
  const world = require('./tools/agent_authz_world');
  await world.inRealm(world.registers(), 'newer', function () {
    return newerSchema(t, codeOf);
  });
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
