// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_session_registers.js
//
// ---------------------------------------------------------------------------
// AGENT SESSIONS WITH NO AGENT REGISTER, for a test of what READS a session
// (#3028). A session is live only while its delegation and its agent are, so
// a test about a decision point or an index would have to register both.
// Here the two registers answer that whatever a session is opened on is live
// and names its agent and audience. `tests/agent_sessions.js` and
// `tests/agent_wstrust_session.js` hold what the real ones refuse.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({
  name: 'agent_session_registers', level: process.env.LOG_LEVEL || 'info' });

// Makes `sessions` believe every delegation it is opened on; the answer puts
// it back as it was.
function believe(sessions) {
  log.debug('Entering believe().');
  const opened = Object.create(null);
  const saved = Object.assign({}, sessions.deps);
  const open = sessions.open;
  const read = function (id) {
    return { ok: true, relationship: Object.assign({ id: id,
      status: 'active', delegator: 'uid=alice,ou=users,dc=example,dc=com',
      scopes: [], history: [], parent: '',
      expiresAt: '2099-01-01T00:00:00Z' }, opened[id]) };
  };
  let at = Date.now();
  Object.assign(sessions.deps, {
    // Two sessions opened in one millisecond have no order of their own.
    now: function () {
      at += 1;
      return at;
    },
    delegations: function () {
      return { read: read, liveById: read };
    },
    agents: function () {
      return {
        lifecycleOf: function () {
          return 'active';
        },
        issuanceRefusal: function () {
          return null;
        },
        list: function () {
          return { agent: null };
        }
      };
    }
  });
  sessions.open = function (input) {
    opened[input.delegationId] = { delegate: input.agentId,
                                   audiences: [input.audience] };
    return open.call(sessions, input);
  };
  log.debug('Leaving believe().');
  return function () {
    Object.assign(sessions.deps, saved);
    sessions.open = open;
  };
}

// A session store of its own, which believes the same.
function isolated() {
  log.debug('Entering isolated().');
  const Sessions = require('../../common/agent_sessions').constructor;
  const out = new Sessions({ store: Sessions.localStore() });
  believe(out);
  log.debug('Leaving isolated().');
  return out;
}

module.exports = { believe: believe, isolated: isolated };
