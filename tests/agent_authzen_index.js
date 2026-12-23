// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_index.js
//
// ===========================================================================
// AUTHZEN READS ONE AGENT, NOT THE STORE (#3028, sections 10 and 21).
// resourceOwners asks delegatorsOf. liveSession asks forAgent. Neither
// lists the delegation register or the session store. Reversing a
// control fails the check that names it. The calls grant nothing.
//
// 1. Two relationships for the delegate, one naming the resource.
//    That delegator is the owner, including when the row is revoked.
//    delegatorsOf is asked once with the subject text. list is not
//    called. The other delegator is not an owner.
// 2. A live session for another agent is not returned. The first live
//    session for this agent is, including one opened with the bare
//    uuid. A second live session is not deleted. A client id, a bare
//    username, urn:sts:client: and an application DN are not looked
//    up. A second store does not see this store's index. list is not
//    called.
// 3. Ending one of two live sessions for this agent leaves the other
//    selectable, and the ended row stays indexed. list is not called.
// 4. delegatorsOf throws. The answer is no owners and the throw does
//    not escape. list is not called.
// 5. delegatorsOf, delegations.list and sessions.list are the real
//    functions again. A stub left in place fails it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const authzen = require('../authzen/authzen');
const delegations = require('../common/agent_delegations');
const sessions = require('../common/agent_sessions');
const registers = require('./tools/agent_session_registers');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_index',
  level: process.env.LOG_LEVEL || 'info'
});

const BARE = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const AGENT = 'urn:uuid:' + BARE;
const OTHER = 'urn:uuid:bbbbbbbb-cccc-4ddd-8eee-ffffffffffff';
const AGENT_DN = 'cn=' + BARE + ',ou=agents,dc=example,dc=com';
const ALICE = 'uid=alice,ou=users,dc=example,dc=com';
const BOB = 'uid=bob,ou=users,dc=example,dc=com';
const RESOURCE = 'https://payroll.example/api';
const CLIENT = 'payroll-client';
const CLIENT_URN = 'urn:sts:client:' + CLIENT;
const USERNAME = 'alice';
const APP = 'cn=payroll-app,ou=applications,dc=example,dc=com';

function surfaceOf() {
  log.debug('Entering surfaceOf().');
  const surface = new authzen.AuthzenSurface(
    authzen.AuthzenSurface.defaultDeps());
  log.debug('Leaving surfaceOf().');
  return surface;
}

function ownersOf(surface, subject, resource) {
  log.debug('Entering ownersOf().');
  let owners = null;
  let failed = '';
  try {
    owners = surface.resourceOwners(subject, resource);
  } catch (e) {
    // resourceOwners has to catch this. A throw is not an answer,
    // so the error is recorded and the check fails an escaping throw.
    log.debug('Caught in ownersOf(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    owners = null;
  }
  log.debug('Leaving ownersOf().');
  return { owners: owners, failed: failed };
}

function sessionOf(surface, subject) {
  log.debug('Entering sessionOf().');
  let found = null;
  let failed = '';
  try {
    found = surface.liveSession(subject);
  } catch (e) {
    // liveSession has to catch this. A throw is not a session, so
    // the error is recorded and the check fails an escaping throw.
    log.debug('Caught in sessionOf(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    found = null;
  }
  log.debug('Leaving sessionOf().');
  return { found: found, failed: failed };
}

function open(agentId, audience) {
  log.debug('Entering open().');
  const opened = sessions.open({
    agentId: agentId,
    delegationId: 'delegation-' + audience,
    audience: 'https://tools.example/' + audience
  });
  log.debug('Leaving open().');
  return opened;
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

function idOf(opened) {
  log.debug('Entering idOf().');
  const id = opened && opened.ok === true && opened.session ?
    opened.session.id : '';
  log.debug('Leaving idOf().');
  return id;
}

function listed(who) {
  log.debug('Entering listed().');
  const got = sessions.forAgent(who);
  const rows = got && got.sessions ? got.sessions : [];
  const ids = [];
  rows.forEach(function (row) {
    if (row && row.id) {
      ids.push(row.id);
    }
  });
  log.debug('Leaving listed().');
  return { got: got, ids: ids };
}

function oneOwner(t, surface, state) {
  log.debug('Entering oneOwner().');
  t.log.info('=== 1. one delegator names the resource ===');
  state.calls.length = 0;
  state.delegationLists = 0;
  state.sessionLists = 0;
  state.throwOf = false;
  state.rows = [
    {
      delegator: ALICE,
      delegate: AGENT,
      resources: ['other-resource'],
      status: 'active'
    },
    {
      delegator: BOB,
      delegate: AGENT,
      resources: [RESOURCE],
      status: 'revoked'
    }
  ];
  const got = ownersOf(surface, AGENT, RESOURCE);
  const owners = got.owners;
  t.check(!got.failed && Array.isArray(owners) && owners.length === 1 &&
    owners[0] === BOB && owners.indexOf(ALICE) < 0 &&
    owners.indexOf(RESOURCE) < 0 && typeof owners[0] === 'string' &&
    state.delegationLists === 0 && state.sessionLists === 0 &&
    state.calls.length === 1 && state.calls[0] === AGENT,
    '1. the owner is the delegator delegatorsOf named for this ' +
    'resource, the revoked row is kept, and the store is not listed',
    JSON.stringify(owners) + ' calls=' + state.calls.join(',') +
    ' lists=' + state.delegationLists + '/' + state.sessionLists +
    ' ' + got.failed);
  log.debug('Leaving oneOwner().');
}

function otherAgent(t, surface, state) {
  log.debug('Entering otherAgent().');
  t.log.info('=== 2. another agent\'s session is not this one ===');
  state.calls.length = 0;
  state.delegationLists = 0;
  state.sessionLists = 0;
  const other = open(OTHER, 'other');
  const first = open(BARE, 'first');
  const second = open(AGENT, 'second');
  const client = open(CLIENT, 'client');
  const app = open(APP, 'app');
  state.other = idOf(other);
  state.first = idOf(first);
  state.second = idOf(second);
  state.client = idOf(client);
  state.app = idOf(app);
  const picked = sessionOf(surface, AGENT);
  const byUrn = listed(AGENT);
  const byBare = listed(BARE);
  const byDn = listed(AGENT_DN);
  const byName = listed(USERNAME);
  const byClient = listed(CLIENT);
  const byClientUrn = listed(CLIENT_URN);
  const byApp = listed(APP);
  const again = registers.isolated();
  const foreign = again.forAgent(AGENT);
  const firstRow = sessions.get(state.first);
  const secondRow = sessions.get(state.second);
  const otherRow = sessions.get(state.other);
  const keys = byUrn.got && byUrn.got.sessions && byUrn.got.sessions[0] ?
    Object.keys(byUrn.got.sessions[0]).sort().join(',') : '';
  const found = picked.found;
  t.check(!picked.failed && other.ok === true && first.ok === true &&
    second.ok === true && client.ok === true && app.ok === true &&
    found && found.id === state.first && found.id !== state.second &&
    found.id !== state.other && found.live === true &&
    found.agentId === BARE && found.authority === undefined &&
    firstRow.ok === true && firstRow.session.live === true &&
    secondRow.ok === true && secondRow.session.live === true &&
    otherRow.ok === true && otherRow.session.live === true &&
    byUrn.got.ok === true && byUrn.got.authority === false &&
    byUrn.ids[0] === state.first && byUrn.ids[1] === state.second &&
    byUrn.ids.indexOf(state.other) < 0 &&
    byUrn.ids.indexOf(state.client) < 0 &&
    byUrn.ids.indexOf(state.app) < 0 &&
    byBare.ids[0] === state.first && byBare.ids[1] === state.second &&
    byBare.got.authority === false &&
    byDn.ids[0] === state.first && byDn.ids[1] === state.second &&
    byName.got.ok === true && byName.got.authority === false &&
    byName.ids.length === 0 &&
    byClient.ids.length === 0 && byClient.got.authority === false &&
    byClientUrn.ids.length === 0 &&
    byClientUrn.got.authority === false &&
    byApp.ids.length === 0 && byApp.got.authority === false &&
    sessions.get(state.client).ok === true &&
    sessions.get(state.app).ok === true &&
    foreign && foreign.ok === true && foreign.authority === false &&
    foreign.sessions.length === 0 &&
    keys === 'agentId,audience,delegationId,endReason,endedAt,' +
      'expiresAt,id,live,openedAt' &&
    state.delegationLists === 0 && state.sessionLists === 0,
    '2. this agent\'s first live session is selected, another ' +
    'agent is not, a second live session stays, and list is not ' +
    'called',
    JSON.stringify({
      found: found && found.id,
      first: state.first,
      second: state.second,
      other: state.other,
      urn: byUrn.ids,
      foreign: foreign && foreign.sessions && foreign.sessions.length,
      lists: state.sessionLists
    }) + ' ' + picked.failed);
  log.debug('Leaving otherAgent().');
}

function endedStays(t, surface, state) {
  log.debug('Entering endedStays().');
  t.log.info('=== 3. ending one leaves the other selectable ===');
  state.delegationLists = 0;
  state.sessionLists = 0;
  const stopped = sessions.terminate(state.first);
  const picked = sessionOf(surface, AGENT);
  const indexed = listed(AGENT);
  const firstRow = sessions.get(state.first);
  const secondRow = sessions.get(state.second);
  const found = picked.found;
  const atFirst = indexed.ids.indexOf(state.first);
  const atSecond = indexed.ids.indexOf(state.second);
  t.check(!picked.failed && stopped.ok === true &&
    stopped.session.live === false && stopped.session.id === state.first &&
    found && found.id === state.second && found.live === true &&
    found.id !== state.other &&
    firstRow.ok === true && firstRow.session.live === false &&
    secondRow.ok === true && secondRow.session.live === true &&
    atFirst >= 0 && atSecond > atFirst &&
    indexed.got.sessions[atFirst].live === false &&
    indexed.got.sessions[atSecond].live === true &&
    indexed.got.authority === false &&
    state.delegationLists === 0 && state.sessionLists === 0,
    '3. the ended session stays indexed and the other live ' +
    'session is the one selected, and the store is not listed',
    JSON.stringify({
      found: found && found.id,
      second: state.second,
      atFirst: atFirst,
      atSecond: atSecond,
      lists: state.sessionLists
    }) + ' ' + picked.failed);
  log.debug('Leaving endedStays().');
}

function threw(t, surface, state) {
  log.debug('Entering threw().');
  t.log.info('=== 4. delegatorsOf throws ===');
  state.calls.length = 0;
  state.delegationLists = 0;
  state.sessionLists = 0;
  state.throwOf = true;
  const got = ownersOf(surface, AGENT, RESOURCE);
  t.check(!got.failed && Array.isArray(got.owners) &&
    got.owners.length === 0 && state.delegationLists === 0 &&
    state.sessionLists === 0 && state.calls.length === 1 &&
    state.calls[0] === AGENT,
    '4. a throw from delegatorsOf is no owners and does not ' +
    'escape, and the store is not listed',
    JSON.stringify(got.owners) + ' lists=' + state.delegationLists +
    ' calls=' + state.calls.length + ' ' + got.failed);
  log.debug('Leaving threw().');
}

function run(t) {
  log.debug('Entering run().');
  const previousOf = delegations.delegatorsOf;
  const previousList = delegations.list;
  const previousSessions = sessions.list;
  const surface = surfaceOf();
  const state = {
    calls: [],
    delegationLists: 0,
    sessionLists: 0,
    rows: [],
    throwOf: false,
    other: '',
    first: '',
    second: '',
    client: '',
    app: ''
  };
  const putBack = registers.believe(sessions);
  try {
    delegations.list = function () {
      state.delegationLists += 1;
      throw new Error('delegation list');
    };
    sessions.list = function () {
      state.sessionLists += 1;
      throw new Error('session list');
    };
    delegations.delegatorsOf = function (who) {
      state.calls.push(who);
      if (state.throwOf) {
        throw new Error('down');
      }
      return {
        ok: true,
        authority: false,
        relationships: state.rows
      };
    };
    t.check(typeof surface.resourceOwners === 'function' &&
      typeof surface.liveSession === 'function' &&
      typeof sessions.forAgent === 'function',
      'fixture: the indexed reads are on the instances',
      typeof surface.resourceOwners + ' ' + typeof sessions.forAgent);
    oneOwner(t, surface, state);
    otherAgent(t, surface, state);
    endedStays(t, surface, state);
    threw(t, surface, state);
  } finally {
    delegations.delegatorsOf = previousOf;
    delegations.list = previousList;
    sessions.list = previousSessions;
    end(state.first);
    end(state.second);
    end(state.other);
    end(state.client);
    end(state.app);
    putBack();
  }
  t.check(delegations.delegatorsOf === previousOf &&
    delegations.list === previousList &&
    sessions.list === previousSessions,
    '5. delegatorsOf and both list functions are restored',
    typeof delegations.delegatorsOf);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_index',
  describe: 'AuthZEN agent reads use one delegate and one agent ' +
    'index, not the whole store (#3028)',
  run: run
};
