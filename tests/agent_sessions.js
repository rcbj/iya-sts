// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_sessions.js
//
// ===========================================================================
// AGENT EXECUTION SESSIONS (#3028, section 8), in process.
//
// The real store over rows two instances share, as two processes do. The
// delegation register and the agent register are small fakes whose rows a
// check changes, and the clock is one it moves.
// `tests/protocol/sts_agent_session.js` holds the same over HTTP with the
// real registers.
//
// 1. Terminating one leaves its sibling, and is seen by the other process.
// 2. A missing or unknown id, delegation or audience is refused, and so is
//    a delegation of another agent and an agent that is not active.
// 3. Ended sessions do not count. A delegation's cap ends its own oldest
//    and never another delegation's. Retention and the ended cap delete.
// 4. A revoked, suspended or expired delegation, one above it, and a
//    stopped agent end the session with nothing called; a resume brings
//    none back. A delegation that cannot be found is not written as ended.
// 5. `resolve()`: named, prior, newest, or a new one.
// 6. A session stays in its realm.
// 7. Two copies of one row become one, from either side.
// 8. What a session was for, and its end, are correlated.
// ===========================================================================

delete process.env.CONFIG_FILE;

const sessions = require('../common/agent_sessions');
const correlations = require('../common/agent_correlation');
const errorCodes = require('../common/error_codes');
const realms = require('../common/realms');

const log = require('bunyan').createLogger({ name: 'agent_sessions',
  level: process.env.LOG_LEVEL || 'info' });

const AgentSessions = sessions.constructor;
const ALICE = 'uid=alice,ou=users,dc=example,dc=com';
const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';
const ONE = 'https://tools.example/one';
const TWO = 'https://tools.example/two';
const DAY = 24 * 60 * 60 * 1000;
const START = Date.parse('2030-01-01T00:00:00Z');
const SHAPE = 'agentId,audience,delegationId,endReason,endedAt,expiresAt,' +
  'from,id,live,openedAt,workload,workloadExpiresAt';

// The two registers, a clock, and as many processes as a check asks for.
function world() {
  log.debug('Entering world().');
  const rows = {};
  const lifecycles = {};
  const audited = [];
  const clock = { now: START };
  const store = AgentSessions.localStore();
  const correlation = new correlations.constructor({
    store: correlations.constructor.localStore(),
    now: function () {
      return clock.now;
    }
  });
  function lifecycle(urn) {
    return lifecycles[String(urn).slice('urn:uuid:'.length)] || 'active';
  }
  const delegations = {
    read: function (id) {
      return rows[id] ? { ok: true, relationship: rows[id] }
        : { ok: false };
    },
    liveById: function (id) {
      let row = rows[id];
      let live = !!row;
      while (row && live) {
        live = row.status === 'active' &&
          Date.parse(row.expiresAt) > clock.now;
        live = live && (!row.parent || !!rows[row.parent]);
        row = rows[row.parent];
      }
      return live ? { ok: true, relationship: rows[id] } : { ok: false };
    }
  };
  const agents = {
    lifecycleOf: lifecycle,
    issuanceRefusal: function (urn) {
      const held = lifecycle(urn);
      return held === 'active' || held === 'restricted' ? null
        : { ok: false };
    },
    list: function () {
      return { agent: { sponsor: ALICE } };
    }
  };
  const out = {
    clock: clock, store: store, correlation: correlation, rows: rows,
    lifecycles: lifecycles, audited: audited,
    process: function () {
      return new AgentSessions({ store: store,
        now: function () {
          return clock.now;
        },
        delegations: function () {
          return delegations;
        },
        agents: function () {
          return agents;
        },
        correlation: function () {
          return correlation;
        },
        audit: function () {
          return { audit: function (row) {
            audited.push(row);
          } };
        } });
    },
    grant: function (id, agent, parent) {
      rows[id] = { id: id, delegator: parent ? rows[parent].delegate : ALICE,
        delegate: 'urn:uuid:' + agent, parent: parent || '',
        status: 'active', audiences: [ONE, TWO], history: [],
        expiresAt: new Date(START + 365 * DAY).toISOString() };
    },
    move: function (id, act, status) {
      clock.now += 1;
      rows[id].history = rows[id].history.concat([{ act: act,
        at: new Date(clock.now).toISOString() }]);
      rows[id].status = status;
    }
  };
  out.grant('d1', A);
  log.debug('Leaving world().');
  return out;
}

function open(store, delegation, audience, agent) {
  log.debug('Entering open().');
  log.debug('Leaving open().');
  return store.open({ agentId: agent || A, delegationId: delegation,
                      audience: audience || ONE });
}

function refusal(t, result, code, what) {
  log.debug('Entering refusal().');
  t.check(!!result && result.ok === false && result.errors.length === 1 &&
    errorCodes.codeOf(result) === code &&
    JSON.stringify(result).indexOf('STS-') < 0, what,
    errorCodes.codeOf(result) + ' ' + JSON.stringify(result));
  log.debug('Leaving refusal().');
}

function live(store) {
  log.debug('Entering live().');
  const rows = store.list().sessions.filter(function (row) {
    return row.live;
  });
  log.debug('Leaving live().');
  return rows;
}

function sibling(t) {
  log.debug('Entering sibling().');
  const w = world();
  const here = w.process();
  const there = w.process();
  const first = open(here, 'd1', ONE).session;
  const second = open(here, 'd1', TWO).session;
  t.check(first.live && second.live && first.id !== second.id &&
    Object.keys(first).sort().join(',') === SHAPE && first.endedAt === '' &&
    first.openedAt === new Date(START).toISOString(),
    '1a. two live sessions on one delegation', JSON.stringify(first));
  t.check(there.list().sessions.length === 2,
    '1b. the other process lists both');
  const stopped = there.terminate(first.id);
  t.check(stopped.ok && !stopped.session.live &&
    stopped.session.endReason === 'terminated',
    '1c. the other process ends one', JSON.stringify(stopped));
  t.check(!here.get(first.id).session.live && here.get(second.id).session.live,
    '1d. and the first sees that one ended and the other live');
  refusal(t, here.terminate(first.id), 'STS-AGENT-0092',
    '1e. an ended session is not ended again');
  log.debug('Leaving sibling().');
}

function refused(t) {
  log.debug('Entering refused().');
  const w = world();
  const store = w.process();
  refusal(t, store.open(), 'STS-AGENT-0090', '2a. no agent');
  refusal(t, store.open({ agentId: A }), 'STS-AGENT-0090',
    '2b. no delegation');
  refusal(t, store.open({ agentId: A, delegationId: 'd1', audience: ' ' }),
    'STS-AGENT-0090', '2c. no audience');
  refusal(t, open(store, 'invented'), 'STS-AGENT-0390',
    '2d. a delegation nobody made');
  refusal(t, open(store, 'd1', ONE, B), 'STS-AGENT-0391',
    '2e. a delegation of another agent');
  refusal(t, open(store, 'd1', 'https://elsewhere.example/'),
    'STS-AGENT-0392', '2f. an audience it does not name');
  ['pending', 'suspended', 'revoked'].forEach(function (lifecycle) {
    w.lifecycles[A] = lifecycle;
    refusal(t, open(store, 'd1'), 'STS-AGENT-0393',
      '2g. an agent that is ' + lifecycle);
  });
  w.lifecycles[A] = 'active';
  w.move('d1', 'suspend', 'suspended');
  refusal(t, open(store, 'd1'), 'STS-AGENT-0390',
    '2h. a suspended delegation');
  t.check(store.list().sessions.length === 0,
    '2i. no refusal left a session');
  refusal(t, store.get(''), 'STS-AGENT-0090', '2j. get with no id');
  refusal(t, store.get('nobody'), 'STS-AGENT-0091', '2k. an unknown id');
  refusal(t, store.terminate('nobody'), 'STS-AGENT-0091',
    '2l. terminating an unknown id');
  log.debug('Leaving refused().');
}

function caps(t) {
  log.debug('Entering caps().');
  const w = world();
  w.grant('d2', B);
  const store = w.process();
  const other = open(store, 'd2', ONE, B).session;
  const cap = AgentSessions.LIVE_CAP;
  for (let i = 0; i < cap * 2; i += 1) {
    store.terminate(open(store, 'd1').session.id);
  }
  const ids = [];
  for (let i = 0; i < cap; i += 1) {
    ids.push(open(store, 'd1').session.id);
  }
  t.check(ids.every(function (id) {
    return store.get(id).session.live;
  }), '3a. ended sessions do not count toward the live cap');
  const next = open(store, 'd1');
  t.check(next.ok && live(store).length === cap + 1 &&
    store.get(ids[0]).session.endReason === 'replaced' &&
    store.get(ids[1]).session.live && store.get(other.id).session.live,
    '3b. one more ends that delegation\'s oldest and no other\'s',
    JSON.stringify([live(store).length, store.get(ids[0])]));
  w.clock.now += AgentSessions.RETAIN_MS + 1;
  const swept = store.sweep();
  t.check(swept.removed === cap * 2 + 1 && !store.get(ids[0]).ok &&
    store.get(ids[1]).session.live,
    '3c. an ended session is deleted after its retention, a live one is not',
    JSON.stringify(swept));
  for (let i = 0; i <= AgentSessions.ENDED_CAP; i += 1) {
    w.store.put('e' + i, { id: 'e' + i, agentId: A, delegationId: 'd1',
      audience: ONE, openedAt: w.clock.now, expiresAt: w.clock.now + DAY,
      mark: '', endedAt: w.clock.now + i, endReason: 'terminated' });
  }
  open(store, 'd1');
  t.check(!store.get('e0').ok &&
    store.get('e' + AgentSessions.ENDED_CAP).ok &&
    w.store.keys('ended').length <= AgentSessions.ENDED_CAP &&
    store.get(other.id).session.live,
    '3d. a realm keeps its newest ended sessions, inside the cap',
    String(w.store.keys('ended').length));
  log.debug('Leaving caps().');
}

function endings(t) {
  log.debug('Entering endings().');
  const w = world();
  w.grant('child', B, 'd1');
  const here = w.process();
  const there = w.process();
  const first = open(here, 'd1').session;
  const below = open(here, 'child', ONE, B).session;
  w.move('d1', 'suspend', 'suspended');
  const during = there.get(below.id).session;
  t.check(!during.live && during.endReason === 'delegation-suspended',
    '4a. a suspension above ends the session below it',
    JSON.stringify(during));
  w.move('d1', 'resume', 'active');
  t.check(!there.get(first.id).session.live &&
    !there.get(below.id).session.live,
    '4b. a resume revives neither, though nobody read the first in between');
  const again = open(here, 'd1').session;
  t.check(again.live, '4c. and a new session can be opened');
  w.lifecycles[A] = 'suspended';
  t.check(!there.get(again.id).session.live,
    '4d. a suspended agent ends it');
  w.lifecycles[A] = 'active';
  t.check(!here.get(again.id).session.live,
    '4e. and a resumed one does not bring it back');
  const third = open(here, 'd1').session;
  w.move('d1', 'revoke', 'revoked');
  t.check(there.get(third.id).session.endReason === 'delegation-revoked',
    '4f. a revocation ends it');
  w.grant('d3', A);
  w.rows.d3.expiresAt = new Date(w.clock.now + DAY).toISOString();
  const fourth = open(here, 'd3').session;
  t.check(fourth.expiresAt === w.rows.d3.expiresAt,
    '4g. a session does not outlast its delegation');
  const held = w.rows.d3;
  delete w.rows.d3;
  t.check(!there.get(fourth.id).session.live &&
    w.store.get(fourth.id).endedAt === 0,
    '4h. a delegation that cannot be found is not live, and not written');
  w.rows.d3 = held;
  t.check(there.get(fourth.id).session.live, '4i. and is live once it is');
  w.clock.now += DAY + 1;
  t.check(here.sweep().ended === 1 && !here.get(fourth.id).session.live,
    '4j. the sweep writes down a session nobody read');
  log.debug('Leaving endings().');
}

function resolving(t) {
  log.debug('Entering resolving().');
  const w = world();
  w.grant('d2', B);
  const store = w.process();
  function ask(extra) {
    return store.resolve(Object.assign({ agentId: 'urn:uuid:' + A,
      delegationId: 'd1', audience: ONE }, extra));
  }
  const opened = ask();
  t.check(opened.ok && live(store).length === 1 &&
    w.audited.length === 1 && w.audited[0].action === 'agent.session.opened' &&
    w.audited[0].detail.sessionId === opened.session.id,
    '5a. with none live, one is opened and audited',
    JSON.stringify(w.audited));
  const second = open(store, 'd1').session;
  const elsewhere = open(store, 'd1', TWO).session;
  const theirs = open(store, 'd2', ONE, B).session;
  t.check(ask().session.id === second.id,
    '5b. of two live ones the newest is taken');
  t.check(ask({ named: opened.session.id }).session.id === opened.session.id &&
    ask({ prior: opened.session.id }).session.id === opened.session.id &&
    ask({ named: second.id, prior: opened.session.id }).session.id ===
      second.id,
    '5c. a named one is taken, and a token\'s own before the newest');
  refusal(t, ask({ named: elsewhere.id }), 'STS-AGENT-0394',
    '5d. a session at another audience');
  refusal(t, ask({ named: theirs.id }), 'STS-AGENT-0394',
    '5e. another agent\'s session');
  refusal(t, ask({ named: 'nobody' }), 'STS-AGENT-0091',
    '5f. a session nobody opened');
  store.terminate(second.id);
  refusal(t, ask({ prior: second.id }), 'STS-AGENT-0092',
    '5g. an ended one is refused and not replaced');
  t.check(ask().session.id === opened.session.id,
    '5h. with none named, the live one left is taken');
  log.debug('Leaving resolving().');
}

function realmSplit(t) {
  log.debug('Entering realmSplit().');
  const w = world();
  const store = w.process();
  const id = realms.run('sess-a', function () {
    return open(store, 'd1').session.id;
  });
  realms.run('sess-b', function () {
    t.check(store.list().sessions.length === 0,
      '6a. another realm lists none');
    refusal(t, store.terminate(id), 'STS-AGENT-0091',
      '6b. and ends none');
  });
  t.check(realms.run('sess-a', function () {
    return store.get(id).session.live;
  }), '6c. it stays live in its own');
  log.debug('Leaving realmSplit().');
}

function merging(t) {
  log.debug('Entering merging().');
  const merge = AgentSessions.SESSION_ROWS.mergeRow;
  const row = { id: 's', agentId: A, delegationId: 'd1', audience: ONE,
    openedAt: 1, expiresAt: 9, mark: '', endedAt: 0, endReason: '' };
  const early = Object.assign({}, row, { endedAt: 3, endReason: 'replaced' });
  const late = Object.assign({}, row, { endedAt: 5, endReason: 'expired' });
  const pairs = [[row, early], [early, late], [row, late]];
  t.check(pairs.every(function (pair) {
    const one = JSON.stringify(merge(pair[0], pair[1]));
    const settled = merge(pair[1], pair[0]);
    return one === JSON.stringify(settled) &&
      one === JSON.stringify(merge(settled, pair[0])) &&
      settled.endedAt > 0;
  }), '7a. an ending is never undone, from either side');
  t.check(merge(early, late).endedAt === 3, '7b. the first ending stands');
  log.debug('Leaving merging().');
}

function correlated(t) {
  log.debug('Entering correlated().');
  const w = world();
  w.grant('child', B, 'd1');
  const store = w.process();
  const id = open(store, 'child', ONE, B).session.id;
  store.terminate(id);
  const held = w.correlation.retrieve(id);
  t.check(held.ok && held.record.person === ALICE &&
    held.record.agent === 'urn:uuid:' + B &&
    held.record.sponsor === ALICE &&
    JSON.stringify(held.record.chain) === '["child","d1"]' &&
    held.events.length === 1 && held.events[0].kind === 'end' &&
    held.events[0].ref === 'terminated',
    '8. the person, the agent, the sponsor, the chain and the end',
    JSON.stringify(held));
  log.debug('Leaving correlated().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. one termination, two processes ===');
  sibling(t);
  t.log.info('=== 2. what is refused ===');
  refused(t);
  t.log.info('=== 3. caps and retention ===');
  caps(t);
  t.log.info('=== 4. what ends a session ===');
  endings(t);
  t.log.info('=== 5. the session of an issuance ===');
  resolving(t);
  t.log.info('=== 6. realms ===');
  realmSplit(t);
  t.log.info('=== 7. two copies of one row ===');
  merging(t);
  t.log.info('=== 8. correlation ===');
  correlated(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_sessions',
  describe: 'Agent execution sessions (#3028): each rests on a live ' +
    'delegation and an active agent, every process sees one end, and ' +
    'ended ones do not count',
  run: run
};
