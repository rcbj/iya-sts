// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_relationship.js
//
// ===========================================================================
// THE GNAP DERIVED-TOKEN RELATIONSHIP (#3028). relationshipFor asks the
// register for the one row from whom the original token is about to the
// agent, and lists nothing. The call issues nothing: it is the private
// read, not deriveToken.
//
// 1. Two people delegated to the agent. The row of the token's person is
//    chosen, and a revoked one is none.
// 2. A token with no person is the client's that asked for itself, and the
//    agent's one row with somebody else is not chosen for it.
// 3. A token whose person delegated nothing has none.
// 4. The original token names another agent: the row is that agent's.
// 5. A register that throws is no relationship, and the throw does not
//    escape.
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

function ask(grants, delegating, existing) {
  log.debug('Entering ask().');
  let found = null;
  let failed = '';
  try {
    found = grants.relationshipFor(AGENT, delegating, existing);
  } catch (e) {
    // A throw is not an answer: the check that reads `failed` fails.
    log.debug('Caught in ask(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving ask().');
  return { found: found, failed: failed };
}

function run(t) {
  log.debug('Entering run().');
  const saved = { live: delegations.live, list: delegations.list,
    of: delegations.delegatorsOf };
  const state = { rows: [], asked: [], lists: 0, down: false };
  const grants = engine();
  const alice = personDn('alice');
  const bob = personDn('bob');
  const hers = row(alice, AGENT, 'active');
  const his = row(bob, AGENT, 'active');
  const other = row(OTHER, AGENT, 'active');
  const is = function (got, wanted, what) {
    t.check(!got.failed && got.found === wanted && state.lists === 0, what,
      JSON.stringify([got, state.asked, state.lists]));
  };
  try {
    delegations.list = delegations.delegatorsOf = function () {
      state.lists += 1;
      return { ok: true, authority: false, relationships: state.rows };
    };
    // Live is what is stored here: the instants and the chain above a row
    // are agent_delegations.js's.
    delegations.live = function (delegator, delegate) {
      state.asked.push([delegator, delegate]);
      if (state.down) {
        throw new Error('down');
      }
      const found = state.rows.filter(function (one) {
        return one.delegator === delegator && one.delegate === delegate &&
          one.status === 'active';
      })[0];
      return found ? { ok: true, relationship: found } : { ok: false };
    };
    t.check(alice && bob && alice !== bob, 'fixture: two people');
    state.rows = [his, hers, other];
    is(ask(grants, '', { sub: PERSON_URN, username: 'alice' }), hers,
      '1. the row of the token\'s person is chosen');
    t.check(state.asked.length === 1 && state.asked[0][0] === alice &&
      state.asked[0][1] === AGENT, '1. by one question to the register',
    JSON.stringify(state.asked));
    is(ask(grants, OTHER, { sub: PERSON_URN, username: 'alice' }), other,
      '4. the agent the token names is the delegator');
    state.rows = [row(alice, AGENT, 'revoked')];
    is(ask(grants, '', { username: 'alice' }), null,
      '1. a revoked row is none');
    state.rows = [hers];
    is(ask(grants, '', { sub: null, username: '',
      instanceId: 'no-such-client' }), null,
    '2. a client\'s own token does not take the agent\'s one row');
    is(ask(grants, '', {}), null, '2. nor does a token about nobody');
    is(ask(grants, '', { sub: PERSON_URN, username: 'bob' }), null,
      '3. a person who delegated nothing has none');
    state.down = true;
    is(ask(grants, '', { username: 'alice' }), null,
      '5. a register that throws is no relationship');
  } finally {
    delegations.live = saved.live;
    delegations.list = saved.list;
    delegations.delegatorsOf = saved.of;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_relationship',
  describe: 'a GNAP derivation is decided on the delegation of whom the ' +
    'original token is about (#3028)',
  run: run
};
