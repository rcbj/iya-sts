// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_session.js
//
// ===========================================================================
// WS-TRUST READS ONE AGENT'S SESSIONS (#3028).
//
// agentSessionId is the real method. It asks forAgent and walks that
// answer from the end, so the newest live row still wins. list() is
// replaced with a live decoy for these same agents, audiences and
// delegations: a scan of that answer cannot be the real session id,
// and the spy counts a call. An empty agent id returns before any
// read. A live row counts when its audience matches, or the audience
// asked is empty, and when its delegation matches, or the delegation
// id asked is empty. An ended row does not. A client id is not a
// session. A throw from forAgent is '' and does not escape. The spies
// are restored.
// ===========================================================================

delete process.env.CONFIG_FILE;

const wstrust = require('../ws-trust/wstrust');
const sessions = require('../common/agent_sessions');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_session',
  level: process.env.LOG_LEVEL || 'info'
});

const LATER_AGENT = 'c3028101-aaaa-4aaa-8aaa-000000000001';
const OTHER_AGENT = 'c3028102-bbbb-4bbb-8bbb-000000000002';
const ENDED_AGENT = 'c3028103-cccc-4ccc-8ccc-000000000003';
const ONLY_AGENT = 'c3028104-dddd-4ddd-8ddd-000000000004';
const FILTER_AGENT = 'c3028105-eeee-4eee-8eee-000000000005';
const CLIENT = 'wstrust-session-client';
const AUD = 'https://tools.example/wstrust-session';
const OTHER_AUD = 'https://tools.example/wstrust-other';
const DEL = 'delegation-wstrust-session';
const OTHER_DEL = 'delegation-wstrust-other';
const DECOY = 'list-scan-not-a-session';

const state = {
  listCalls: 0,
  forCalls: [],
  threw: false
};

let realForAgent = null;

function decoyRows() {
  log.debug('Entering decoyRows().');
  const names = [LATER_AGENT, OTHER_AGENT, ENDED_AGENT, ONLY_AGENT,
    FILTER_AGENT, CLIENT, ''];
  const rows = [];
  names.forEach(function (agentId) {
    rows.push({
      id: DECOY,
      agentId: agentId,
      delegationId: DEL,
      audience: AUD,
      live: true
    });
  });
  rows.push({
    id: DECOY,
    agentId: FILTER_AGENT,
    delegationId: DEL,
    audience: OTHER_AUD,
    live: true
  });
  rows.push({
    id: DECOY,
    agentId: FILTER_AGENT,
    delegationId: OTHER_DEL,
    audience: AUD,
    live: true
  });
  log.debug('Leaving decoyRows().');
  return rows;
}

function openId(agentId, delegationId, audience, ids) {
  log.debug('Entering openId().');
  const opened = sessions.open({
    agentId: agentId,
    delegationId: delegationId,
    audience: audience
  });
  const id = opened && opened.ok === true && opened.session ?
    opened.session.id : '';
  if (id) {
    ids.push(id);
  }
  log.debug('Leaving openId().');
  return id;
}

function stop(id) {
  log.debug('Entering stop().');
  let ended = null;
  if (id) {
    ended = sessions.terminate(id);
  }
  log.debug('Leaving stop().');
  return ended;
}

function end(id) {
  log.debug('Entering end().');
  if (id) {
    const row = sessions.get(id);
    const live = row && row.ok === true && row.session &&
      row.session.live === true;
    if (live) {
      sessions.terminate(id);
    }
  }
  log.debug('Leaving end().');
}

function engineOf() {
  log.debug('Entering engineOf().');
  const deps = wstrust.WsTrust.defaultDeps();
  const engine = new wstrust.WsTrust(deps);
  log.debug('Leaving engineOf().');
  return engine;
}

function ask(engine, agentId, audience, delegationId) {
  log.debug('Entering ask().');
  let id = null;
  let failed = '';
  try {
    id = engine.agentSessionId(agentId, audience, delegationId);
  } catch (e) {
    // agentSessionId has to catch a store throw. An escaping throw
    // is not an id, so the case records it and fails.
    log.debug('Caught in ask(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    id = null;
  }
  log.debug('Leaving ask().');
  return { id: id, failed: failed };
}

function callsSince(before) {
  log.debug('Entering callsSince().');
  const asked = [];
  let i = before;
  while (i < state.forCalls.length) {
    asked.push(state.forCalls[i]);
    i += 1;
  }
  log.debug('Leaving callsSince().');
  return asked;
}

function oneCall(asked, agentId) {
  log.debug('Entering oneCall().');
  const yes = asked.length === 1 && asked[0] === agentId;
  log.debug('Leaving oneCall().');
  return yes;
}

function laterLive(t, engine, ids) {
  log.debug('Entering laterLive().');
  t.log.info('=== 1. the later live session is the match ===');
  const first = openId(LATER_AGENT, DEL, AUD, ids);
  const second = openId(LATER_AGENT, DEL, AUD, ids);
  const before = state.forCalls.length;
  const got = ask(engine, LATER_AGENT, AUD, DEL);
  const asked = callsSince(before);
  const firstRow = sessions.get(first);
  const secondRow = sessions.get(second);
  t.check(first && second && first !== second && !got.failed &&
    got.id === second && got.id !== first && got.id !== DECOY &&
    typeof got.id === 'string' &&
    firstRow && firstRow.ok === true &&
    firstRow.session.live === true &&
    secondRow && secondRow.ok === true &&
    secondRow.session.live === true &&
    oneCall(asked, LATER_AGENT) && state.listCalls === 0,
    '1. two live sessions: the later id is returned when the ' +
      'audience and the delegation match, and the store is not ' +
      'listed',
    JSON.stringify({
      id: got.id,
      first: first,
      second: second,
      asked: asked,
      lists: state.listCalls,
      failed: got.failed
    }));
  log.debug('Leaving laterLive().');
}

function otherAgent(t, engine, ids) {
  log.debug('Entering otherAgent().');
  t.log.info('=== 2. another agent\'s session is not this one ===');
  const mine = openId(LATER_AGENT, DEL, AUD, ids);
  const foreign = openId(OTHER_AGENT, DEL, AUD, ids);
  const before = state.forCalls.length;
  const got = ask(engine, LATER_AGENT, AUD, DEL);
  const asked = callsSince(before);
  const foreignRow = sessions.get(foreign);
  t.check(mine && foreign && mine !== foreign && !got.failed &&
    got.id === mine && got.id !== foreign && got.id !== DECOY &&
    foreignRow && foreignRow.ok === true &&
    foreignRow.session.live === true &&
    foreignRow.session.agentId === OTHER_AGENT &&
    oneCall(asked, LATER_AGENT) && state.listCalls === 0,
    '2. a second agent\'s live session is not returned, and the ' +
      'store is not listed',
    JSON.stringify({
      id: got.id,
      mine: mine,
      foreign: foreign,
      asked: asked,
      lists: state.listCalls,
      failed: got.failed
    }));
  log.debug('Leaving otherAgent().');
}

function ended(t, engine, ids) {
  log.debug('Entering ended().');
  t.log.info('=== 3. an ended session is not a match ===');
  const first = openId(ENDED_AGENT, DEL, AUD, ids);
  const second = openId(ENDED_AGENT, DEL, AUD, ids);
  const stopped = stop(first);
  const before = state.forCalls.length;
  const kept = ask(engine, ENDED_AGENT, AUD, DEL);
  const keptAsked = callsSince(before);
  const only = openId(ONLY_AGENT, DEL, AUD, ids);
  const stoppedOnly = stop(only);
  const onlyBefore = state.forCalls.length;
  const none = ask(engine, ONLY_AGENT, AUD, DEL);
  const noneAsked = callsSince(onlyBefore);
  t.check(first && second && first !== second && only &&
    !kept.failed && !none.failed &&
    stopped && stopped.ok === true && stopped.session &&
    stopped.session.live === false && stopped.session.id === first &&
    kept.id === second && kept.id !== first && kept.id !== DECOY &&
    oneCall(keptAsked, ENDED_AGENT) &&
    stoppedOnly && stoppedOnly.ok === true &&
    stoppedOnly.session.live === false &&
    stoppedOnly.session.id === only &&
    none.id === '' && oneCall(noneAsked, ONLY_AGENT) &&
    state.listCalls === 0,
    '3. a later live session is kept, and an ended session alone ' +
      'is not a session id',
    JSON.stringify({
      kept: kept.id,
      second: second,
      first: first,
      none: none.id,
      lists: state.listCalls,
      failed: kept.failed || none.failed
    }));
  log.debug('Leaving ended().');
}

function filters(t, engine, ids) {
  log.debug('Entering filters().');
  t.log.info('=== 4. audience and delegation ===');
  const id = openId(FILTER_AGENT, DEL, AUD, ids);
  const anyAudienceAt = state.forCalls.length;
  const anyAudience = ask(engine, FILTER_AGENT, '', DEL);
  const anyAudienceAsked = callsSince(anyAudienceAt);
  const wrongAudienceAt = state.forCalls.length;
  const wrongAudience = ask(engine, FILTER_AGENT, OTHER_AUD, DEL);
  const wrongAudienceAsked = callsSince(wrongAudienceAt);
  const anyDelegationAt = state.forCalls.length;
  const anyDelegation = ask(engine, FILTER_AGENT, AUD, '');
  const anyDelegationAsked = callsSince(anyDelegationAt);
  const wrongDelegationAt = state.forCalls.length;
  const wrongDelegation = ask(engine, FILTER_AGENT, AUD, OTHER_DEL);
  const wrongDelegationAsked = callsSince(wrongDelegationAt);
  t.check(id && !anyAudience.failed && !wrongAudience.failed &&
    !anyDelegation.failed && !wrongDelegation.failed &&
    anyAudience.id === id && anyAudience.id !== DECOY &&
    wrongAudience.id === '' &&
    anyDelegation.id === id &&
    wrongDelegation.id === '' &&
    oneCall(anyAudienceAsked, FILTER_AGENT) &&
    oneCall(wrongAudienceAsked, FILTER_AGENT) &&
    oneCall(anyDelegationAsked, FILTER_AGENT) &&
    oneCall(wrongDelegationAsked, FILTER_AGENT) &&
    state.listCalls === 0,
    '4. an empty audience or delegation matches, and a different ' +
      'one does not, and the store is not listed',
    JSON.stringify({
      id: id,
      anyAudience: anyAudience.id,
      wrongAudience: wrongAudience.id,
      anyDelegation: anyDelegation.id,
      wrongDelegation: wrongDelegation.id,
      lists: state.listCalls
    }));
  log.debug('Leaving filters().');
}

function clientAndBlank(t, engine) {
  log.debug('Entering clientAndBlank().');
  t.log.info('=== 5. a client id and a blank agent id ===');
  const blankAt = state.forCalls.length;
  const blank = ask(engine, '', AUD, DEL);
  const blankAsked = callsSince(blankAt);
  const clientAt = state.forCalls.length;
  const client = ask(engine, CLIENT, AUD, DEL);
  const clientAsked = callsSince(clientAt);
  t.check(!blank.failed && !client.failed &&
    blank.id === '' && blankAsked.length === 0 &&
    client.id === '' && client.id !== DECOY &&
    oneCall(clientAsked, CLIENT) && state.listCalls === 0,
    '5. a blank agent id is not read, and a client id is not a ' +
      'session, and the store is not listed',
    JSON.stringify({
      blank: blank.id,
      blankAsked: blankAsked,
      client: client.id,
      clientAsked: clientAsked,
      lists: state.listCalls,
      failed: blank.failed || client.failed
    }));
  log.debug('Leaving clientAndBlank().');
}

function throwingForAgent() {
  log.debug('Entering throwingForAgent().');
  state.threw = true;
  log.debug('Leaving throwingForAgent().');
  throw new Error('forAgent down');
}

function thrownRead(t, engine) {
  log.debug('Entering thrownRead().');
  t.log.info('=== 6. forAgent throws ===');
  const previousFor = sessions.forAgent;
  state.threw = false;
  let got = null;
  try {
    sessions.forAgent = throwingForAgent;
    got = ask(engine, LATER_AGENT, AUD, DEL);
  } finally {
    sessions.forAgent = previousFor;
  }
  t.check(got && !got.failed && got.id === '' && state.threw === true &&
    state.listCalls === 0,
    '6. a throw from forAgent is not a session id and does not ' +
      'escape, and the store is not listed',
    JSON.stringify({
      id: got && got.id,
      threw: state.threw,
      lists: state.listCalls,
      failed: got && got.failed
    }));
  log.debug('Leaving thrownRead().');
}

function countingList() {
  log.debug('Entering countingList().');
  state.listCalls += 1;
  const rows = decoyRows();
  log.debug('Leaving countingList().');
  return { ok: true, sessions: rows };
}

function wrappingForAgent(agentId) {
  log.debug('Entering wrappingForAgent().');
  state.forCalls.push(agentId);
  const out = realForAgent.call(sessions, agentId);
  log.debug('Leaving wrappingForAgent().');
  return out;
}

function run(t) {
  log.debug('Entering run().');
  const previousList = sessions.list;
  const previousFor = sessions.forAgent;
  const ids = [];
  state.listCalls = 0;
  state.forCalls.length = 0;
  state.threw = false;
  realForAgent = previousFor;
  const engine = engineOf();
  try {
    sessions.list = countingList;
    sessions.forAgent = wrappingForAgent;
    t.check(typeof engine.agentSessionId === 'function' &&
      typeof previousFor === 'function' &&
      typeof previousList === 'function',
      'fixture: agentSessionId and the session index are present',
      typeof engine.agentSessionId);
    laterLive(t, engine, ids);
    otherAgent(t, engine, ids);
    ended(t, engine, ids);
    filters(t, engine, ids);
    clientAndBlank(t, engine);
    thrownRead(t, engine);
  } finally {
    sessions.list = previousList;
    sessions.forAgent = previousFor;
    realForAgent = null;
    ids.forEach(function (id) {
      end(id);
    });
  }
  t.check(sessions.list === previousList &&
    sessions.forAgent === previousFor,
    'list and forAgent are the real functions again',
    typeof sessions.forAgent);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_wstrust_session',
  describe: 'WS-Trust agentSessionId reads one agent index, not ' +
    'the session store (#3028)',
  run: run
};
