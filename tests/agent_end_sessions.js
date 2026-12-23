// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_end_sessions.js
//
// ===========================================================================
// ENDING ONE AGENT'S SESSIONS READS THAT AGENT'S INDEX (#3028).
//
// endSessions used to list every session. It now asks the session
// store for that agent only. These checks open rows on the real
// singleton and do not stub forAgent on a path that should end a
// session: a stand-in would not show that the other agent's row
// stays, or that an ended row is not offered to terminate again.
// list is counted and still the real function if it is asked, so
// the spy itself changes no row. The two registers a session rests on
// answer "live" for the delegation each row is opened on. Every id opened here is terminated
// afterwards. The register built for the call carries only a logger,
// which is all endSessions reads besides the session store.
//
// 1. Two live sessions for A and one for B. Ending A by its
//    distinguished name ends both of A's and leaves B live.
// 2. An already ended session of A is not passed to terminate
//    again. B stays live on the store.
// 3. An empty id, and a distinguished name that is not cn=, end
//    nothing and do not call forAgent. B stays live.
// 4. A client id has no equals sign, so agentIdOf returns it. That
//    key has no sessions, and A's session stays live.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const sessions = require('../common/agent_sessions');
const Agents = require('../common/agents').Agents;

const log = require('bunyan').createLogger({
  name: 'agent_end_sessions',
  level: process.env.LOG_LEVEL || 'info'
});

// The delegate of each delegation opened here, by the delegation's id.
const DELEGATES = {};

function relation(id) {
  log.debug('Entering relation().');
  const out = { ok: true, relationship: { id: id, status: 'active',
    delegate: 'urn:uuid:' + DELEGATES[id], delegator: 'uid=alice',
    audiences: ['https://tools.example/' + id.slice(11)], scopes: [],
    history: [], parent: '', expiresAt: '2099-01-01T00:00:00Z' } };
  log.debug('Leaving relation().');
  return out;
}

const LIVE = {
  delegations: function () {
    return { read: relation, liveById: relation };
  },
  agents: function () {
    return {
      lifecycleOf: function () {
        return 'active';
      },
      issuanceRefusal: function () {
        return null;
      },
      one: function () {
        return null;
      }
    };
  }
};

function open(agentId, label, opened) {
  log.debug('Entering open().');
  DELEGATES['delegation-' + label] = agentId;
  const openedRow = sessions.open({
    agentId: agentId,
    delegationId: 'delegation-' + label,
    audience: 'https://tools.example/' + label
  });
  const id = openedRow && openedRow.ok === true && openedRow.session ?
    openedRow.session.id : '';
  if (id) {
    opened.push(id);
  }
  log.debug('Leaving open().');
  return openedRow;
}

function idOf(openedRow) {
  log.debug('Entering idOf().');
  const id = openedRow && openedRow.ok === true && openedRow.session ?
    openedRow.session.id : '';
  log.debug('Leaving idOf().');
  return id;
}

function end(id) {
  log.debug('Entering end().');
  if (id) {
    try {
      const row = sessions.get(id);
      const isLive = row && row.ok === true && row.session &&
        row.session.live === true;
      if (isLive) {
        sessions.terminate(id);
      }
    } catch (e) {
      // One id that cannot be read must not skip the rest, or the
      // singleton keeps a live session after this file.
      log.debug('Caught in end(): ' + ((e && e.message) || e));
    }
  }
  log.debug('Leaving end().');
}

function agentDn(id) {
  log.debug('Entering agentDn().');
  const dn = 'cn=' + id + ',ou=agents,dc=example,dc=com';
  log.debug('Leaving agentDn().');
  return dn;
}

function registerOf() {
  log.debug('Entering registerOf().');
  const register = new Agents({ log: log });
  log.debug('Leaving registerOf().');
  return register;
}

function bothLive(t, opened, state) {
  log.debug('Entering bothLive().');
  t.log.info('=== 1. one agent ends, the other stays ===');
  const a = nodeCrypto.randomUUID();
  const b = nodeCrypto.randomUUID();
  const first = open(a, 'a1', opened);
  const second = open(a, 'a2', opened);
  const other = open(b, 'b1', opened);
  const firstId = idOf(first);
  const secondId = idOf(second);
  const otherId = idOf(other);
  const register = registerOf();
  register.endSessions(agentDn(a), 'suspended');
  const firstRow = sessions.get(firstId);
  const secondRow = sessions.get(secondId);
  const otherRow = sessions.get(otherId);
  const firstLive = firstRow && firstRow.session &&
    firstRow.session.live;
  const secondLive = secondRow && secondRow.session &&
    secondRow.session.live;
  const otherLive = otherRow && otherRow.session &&
    otherRow.session.live;
  t.check(first.ok === true && second.ok === true &&
    other.ok === true && a !== b &&
    firstId && secondId && otherId &&
    firstId !== secondId && firstId !== otherId &&
    state.listCalls === 0 &&
    firstRow.ok === true && firstLive === false &&
    firstRow.session.agentId === a &&
    secondRow.ok === true && secondLive === false &&
    secondRow.session.agentId === a &&
    otherRow.ok === true && otherLive === true &&
    otherRow.session.agentId === b &&
    otherRow.session.id === otherId,
    '1. ending A by distinguished name ends both of A and leaves ' +
      'B live, and the store is not listed',
    JSON.stringify({
      first: firstLive,
      second: secondLive,
      other: otherLive,
      lists: state.listCalls
    }));
  log.debug('Leaving bothLive().');
}

function endedNotAgain(t, opened, state) {
  log.debug('Entering endedNotAgain().');
  t.log.info('=== 2. an ended session is not terminated again ===');
  const a = nodeCrypto.randomUUID();
  const b = nodeCrypto.randomUUID();
  const ended = open(a, 'ended', opened);
  const still = open(a, 'still', opened);
  const other = open(b, 'other', opened);
  const endedId = idOf(ended);
  const stillId = idOf(still);
  const otherId = idOf(other);
  const stopped = sessions.terminate(endedId);
  const seen = [];
  const realTerminate = sessions.terminate;
  sessions.terminate = function (id) {
    seen.push(id);
    return realTerminate.call(sessions, id);
  };
  const register = registerOf();
  let threw = '';
  try {
    register.endSessions(a, 'restricted');
  } catch (e) {
    // endSessions has to catch its own read. A throw is not an
    // ended session, so the error is recorded and the check fails
    // an escaping throw.
    log.debug('Caught in endedNotAgain(): ' +
      ((e && e.message) || e));
    threw = (e && e.message) || String(e);
  } finally {
    sessions.terminate = realTerminate;
  }
  const endedRow = sessions.get(endedId);
  const stillRow = sessions.get(stillId);
  const otherRow = sessions.get(otherId);
  const endedLive = endedRow && endedRow.session &&
    endedRow.session.live;
  const stillLive = stillRow && stillRow.session &&
    stillRow.session.live;
  const otherLive = otherRow && otherRow.session &&
    otherRow.session.live;
  t.check(!threw && stopped && stopped.ok === true &&
    a !== b && endedId && stillId && otherId &&
    endedId !== stillId && stillId !== otherId &&
    state.listCalls === 0 &&
    seen.length === 1 && seen[0] === stillId &&
    seen.indexOf(endedId) < 0 && seen.indexOf(otherId) < 0 &&
    endedRow.ok === true && endedLive === false &&
    stillRow.ok === true && stillLive === false &&
    otherRow.ok === true && otherLive === true &&
    otherRow.session.agentId === b,
    '2. an ended session of A is not terminated again, and B stays ' +
      'live on the store',
    JSON.stringify({
      seen: seen,
      threw: threw,
      ended: endedLive,
      still: stillLive,
      other: otherLive,
      lists: state.listCalls
    }));
  log.debug('Leaving endedNotAgain().');
}

function noAgent(t, opened, state) {
  log.debug('Entering noAgent().');
  t.log.info('=== 3. an empty agent id reads nothing ===');
  const b = nodeCrypto.randomUUID();
  const other = open(b, 'empty', opened);
  const otherId = idOf(other);
  const userDn = 'uid=alice,ou=users,dc=example,dc=com';
  const emptyId = Agents.agentIdOf('');
  const userId = Agents.agentIdOf(userDn);
  let calls = 0;
  const realForAgent = sessions.forAgent;
  // Counts a call and still reads the real index. Restored before
  // the next case, which has to see the store's own forAgent.
  sessions.forAgent = function (agentId) {
    calls += 1;
    return realForAgent.call(sessions, agentId);
  };
  const register = registerOf();
  let threw = '';
  try {
    register.endSessions('', 'suspended');
    const afterEmpty = sessions.get(otherId);
    register.endSessions(userDn, 'suspended');
    const afterDn = sessions.get(otherId);
    const emptyLive = afterEmpty && afterEmpty.session &&
      afterEmpty.session.live;
    const dnLive = afterDn && afterDn.session && afterDn.session.live;
    t.check(!threw && calls === 0 && state.listCalls === 0 &&
      emptyId === '' && userId === '' &&
      other.ok === true && otherId &&
      afterEmpty.ok === true && emptyLive === true &&
      afterDn.ok === true && dnLive === true &&
      afterDn.session.agentId === b &&
      afterDn.session.id === otherId,
      '3. an id agentIdOf turns into empty ends nothing and does ' +
        'not read the index',
      JSON.stringify({
        calls: calls,
        emptyId: emptyId,
        userId: userId,
        emptyLive: emptyLive,
        dnLive: dnLive,
        lists: state.listCalls
      }));
  } catch (e) {
    // endSessions returns before the read when the id is empty. A
    // throw is not "nothing ended", so the error is recorded and
    // the check fails an escaping throw.
    log.debug('Caught in noAgent(): ' + ((e && e.message) || e));
    threw = (e && e.message) || String(e);
    t.check(false,
      '3. an id agentIdOf turns into empty ends nothing and does ' +
        'not read the index',
      threw);
  } finally {
    sessions.forAgent = realForAgent;
  }
  log.debug('Leaving noAgent().');
}

function clientNotAgent(t, opened, state) {
  log.debug('Entering clientNotAgent().');
  t.log.info('=== 4. a client id is not an agent session ===');
  const a = nodeCrypto.randomUUID();
  const client = 'payroll-' + a;
  const mine = open(a, 'client', opened);
  const mineId = idOf(mine);
  const ofClient = Agents.agentIdOf(client);
  const indexed = sessions.forAgent(client);
  const rows = indexed && indexed.sessions;
  const register = registerOf();
  register.endSessions(client, 'suspended');
  const after = sessions.get(mineId);
  const live = after && after.session && after.session.live;
  t.check(client.indexOf('=') < 0 && ofClient === client &&
    indexed && indexed.ok === true && Array.isArray(rows) &&
    rows.length === 0 && state.listCalls === 0 &&
    mine.ok === true && mineId &&
    after.ok === true && live === true &&
    after.session.agentId === a && after.session.id === mineId &&
    after.session.agentId !== client,
    '4. a client id is itself to agentIdOf, matches no session, ' +
      'and does not end the agent',
    JSON.stringify({
      ofClient: ofClient,
      rows: rows && rows.length,
      live: live,
      lists: state.listCalls
    }));
  log.debug('Leaving clientNotAgent().');
}

function run(t) {
  log.debug('Entering run().');
  const opened = [];
  const state = { listCalls: 0 };
  const realList = sessions.list;
  const realTerminate = sessions.terminate;
  const realForAgent = sessions.forAgent;
  const registers = { delegations: sessions.deps.delegations,
    agents: sessions.deps.agents };
  Object.assign(sessions.deps, LIVE);
  sessions.list = function () {
    state.listCalls += 1;
    return realList.call(sessions);
  };
  try {
    bothLive(t, opened, state);
    endedNotAgain(t, opened, state);
    noAgent(t, opened, state);
    clientNotAgent(t, opened, state);
    t.check(state.listCalls === 0,
      '5. the session store was not listed',
      String(state.listCalls));
  } finally {
    sessions.list = realList;
    sessions.terminate = realTerminate;
    sessions.forAgent = realForAgent;
    opened.forEach(function (id) {
      end(id);
    });
    Object.assign(sessions.deps, registers);
  }
  t.check(sessions.list === realList &&
    sessions.terminate === realTerminate &&
    sessions.forAgent === realForAgent,
    '6. list, terminate and forAgent are the store again',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_end_sessions',
  describe: 'Ending an agent\'s sessions reads that agent\'s index, ' +
    'not every session (#3028)',
  run: run
};
