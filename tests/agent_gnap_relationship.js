// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_relationship.js
//
// ===========================================================================
// THE GNAP DERIVED-TOKEN RELATIONSHIP (#3028). relationshipFor asks
// delegatorsOf for the agent text and does not list the store.
// Reversing a control fails the check that names it. The call issues
// nothing: it is the private read, not deriveToken.
//
// 1. Two active rows for the agent, one delegator the person's DN.
//    That row is chosen. delegatorsOf is called once with the
//    urn:uuid: agent id. list is not called. Stripping the urn, or
//    listing, fails it.
// 2. No person name and no person urn, exactly one active row. That
//    row is chosen. A revoked row for the same agent is ignored.
//    Choosing the revoked row, or none, fails it.
// 3. Two active rows and a person urn that matches neither. The
//    answer is null. list is not called. Guessing either row fails it.
// 4. delegatorsOf throws. The answer is null and the throw does not
//    escape. list is not called. An escaping throw fails it.
// 5. delegatorsOf and list are the real functions again. A stub left
//    in place fails it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
// The delegation's person is read in the directory.
require('../ldap/ldap_server');
const { GnapGrants } = require('../gnap/gnap_grants');
const delegations = require('../common/agent_delegations');
const agents = require('../common/agents');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_relationship',
  level: process.env.LOG_LEVEL || 'info'
});

const AGENT = 'urn:uuid:00000000-0000-4000-8000-0000000000cc';
const OTHER = 'urn:uuid:00000000-0000-4000-8000-0000000000aa';
const PERSON_URN = 'urn:uuid:00000000-0000-4000-8000-0000000000bb';

function row(delegator, delegate, status) {
  log.debug('Entering row().');
  const body = {
    id: nodeCrypto.randomUUID(),
    delegator: delegator,
    delegate: delegate,
    status: status
  };
  log.debug('Leaving row().');
  return body;
}

function personDn(name) {
  log.debug('Entering personDn().');
  const who = agents.person(name);
  let dn = '';
  if (who && who.kind === 'person') {
    dn = String(who.dn || '');
  }
  log.debug('Leaving personDn().');
  return dn;
}

function engine() {
  log.debug('Entering engine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  log.debug('Leaving engine().');
  return grants;
}

function ask(grants, username, personUrn) {
  log.debug('Entering ask().');
  let found = null;
  let failed = '';
  try {
    found = grants.relationshipFor(AGENT, username, personUrn);
  } catch (e) {
    // relationshipFor has to catch this. A throw is not an answer,
    // so the error is recorded and the check fails an escaping throw.
    log.debug('Caught in ask(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    found = null;
  }
  log.debug('Leaving ask().');
  return { found: found, failed: failed };
}

function matchesPerson(t, grants, state) {
  log.debug('Entering matchesPerson().');
  t.log.info('=== 1. the person DN picks one active row ===');
  const alice = personDn('alice');
  const bob = personDn('bob');
  const hers = row(alice, AGENT, 'active');
  const his = row(bob, AGENT, 'active');
  state.calls.length = 0;
  state.lists = 0;
  state.rows = [his, hers];
  state.throwOf = false;
  const got = ask(grants, 'alice', '');
  const picked = got.found;
  t.check(!got.failed && alice.length > 0 && bob.length > 0 &&
    alice !== bob && picked === hers && picked.delegator === alice &&
    picked.delegate === AGENT && picked.status === 'active' &&
    picked.authority === undefined && state.lists === 0 &&
    state.calls.length === 1 && state.calls[0] === AGENT,
    '1. the person\'s row is chosen, delegatorsOf is asked once ' +
    'for the agent urn, and the store is not listed',
    JSON.stringify(picked) + ' calls=' + state.calls.join(',') +
    ' lists=' + state.lists + ' ' + got.failed);
  log.debug('Leaving matchesPerson().');
}

function oneActive(t, grants, state) {
  log.debug('Entering oneActive().');
  t.log.info('=== 2. one active row and no person ===');
  const live = row(OTHER, AGENT, 'active');
  const dead = row(OTHER, AGENT, 'revoked');
  state.calls.length = 0;
  state.lists = 0;
  state.rows = [dead, live];
  state.throwOf = false;
  const got = ask(grants, '', '');
  t.check(!got.failed && got.found === live &&
    got.found.status === 'active' && got.found !== dead &&
    state.lists === 0 && state.calls.length === 1 &&
    state.calls[0] === AGENT,
    '2. the one active row is chosen and the revoked row is not',
    JSON.stringify(got.found) + ' lists=' + state.lists + ' ' +
    got.failed);
  log.debug('Leaving oneActive().');
}

function neither(t, grants, state) {
  log.debug('Entering neither().');
  t.log.info('=== 3. a person urn matches neither row ===');
  const alice = personDn('alice');
  const bob = personDn('bob');
  const left = row(alice, AGENT, 'active');
  const right = row(bob, AGENT, 'active');
  state.calls.length = 0;
  state.lists = 0;
  state.rows = [left, right];
  state.throwOf = false;
  const got = ask(grants, '', PERSON_URN);
  t.check(!got.failed && got.found === null && state.lists === 0 &&
    alice !== PERSON_URN && bob !== PERSON_URN &&
    state.calls.length === 1 && state.calls[0] === AGENT,
    '3. two active rows and a person urn that matches neither ' +
    'is none, and the store is not listed',
    JSON.stringify(got.found) + ' lists=' + state.lists + ' ' +
    got.failed);
  log.debug('Leaving neither().');
}

function threw(t, grants, state) {
  log.debug('Entering threw().');
  t.log.info('=== 4. delegatorsOf throws ===');
  state.calls.length = 0;
  state.lists = 0;
  state.rows = [row(OTHER, AGENT, 'active')];
  state.throwOf = true;
  const got = ask(grants, '', '');
  t.check(!got.failed && got.found === null && state.lists === 0 &&
    state.calls.length === 1 && state.calls[0] === AGENT,
    '4. a throw from delegatorsOf is no relationship and does ' +
    'not escape, and the store is not listed',
    JSON.stringify(got.found) + ' lists=' + state.lists +
    ' calls=' + state.calls.length + ' ' + got.failed);
  log.debug('Leaving threw().');
}

function run(t) {
  log.debug('Entering run().');
  const previousOf = delegations.delegatorsOf;
  const previousList = delegations.list;
  const previousById = delegations.liveById;
  const previousLive = delegations.live;
  const state = {
    calls: [],
    lists: 0,
    rows: [],
    throwOf: false
  };
  const grants = engine();
  try {
    delegations.list = function () {
      state.lists += 1;
      return {
        ok: true,
        authority: false,
        relationships: [row('uid=from-list,ou=users', AGENT, 'active')]
      };
    };
    // Live is what is stored here: the instants and the chain above a row
    // are agent_delegations.js's.
    delegations.live = function (delegator, delegate) {
      const found = state.rows.filter(function (one) {
        return one.delegator === delegator && one.delegate === delegate &&
          one.status === 'active';
      })[0];
      return found ? { ok: true, relationship: found } : { ok: false };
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
    delegations.liveById = function (id) {
      const kept = state.rows.filter(function (one) {
        return one.id === id && one.status === 'active';
      })[0];
      return kept ? { ok: true, authority: false, relationship: kept }
        : { ok: false, errors: ['none'] };
    };
    t.check(typeof grants.relationshipFor === 'function',
      'fixture: relationshipFor is on the instance',
      typeof grants.relationshipFor);
    matchesPerson(t, grants, state);
    oneActive(t, grants, state);
    neither(t, grants, state);
    threw(t, grants, state);
  } finally {
    delegations.delegatorsOf = previousOf;
    delegations.list = previousList;
    delegations.liveById = previousById;
    delegations.live = previousLive;
  }
  t.check(delegations.delegatorsOf === previousOf &&
    delegations.list === previousList,
    '5. delegatorsOf and list are restored',
    typeof delegations.delegatorsOf);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_relationship',
  describe: 'GNAP derived-token relationship is one delegate\'s ' +
    'index, not the delegation store (#3028)',
  run: run
};
