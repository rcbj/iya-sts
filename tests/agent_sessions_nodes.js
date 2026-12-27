// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_sessions_nodes.js
//
// ===========================================================================
// AGENT SESSIONS, EXCHANGES AND CORRELATIONS, SEEN FROM TWO NODES (#3028).
//
// This process and another node, over the real minted store. Each of the
// three was a Map in one process, so a session terminated in one worker was
// live in the next. The registers a session rests on are fakes that answer
// "live": `agent_sessions.js` holds what they end.
//
//   A  the three stores are declared when the service loads, which is what
//      makes persistence restore them after a restart
//   B  a session opened here is in the store; one terminated at the other
//      node is not live here; an open row that arrives late revives nothing;
//      of two opened at once, the one a person was asked in is taken
//   C  a token bound at the other node is refused to another agent here
//   D  two nodes that append to one correlation at once keep both events
//   E  the scheduler holds the retention job, and its run answers what each
//      of the three stores did
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_sessions_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const SESSIONS = 'agents.sessions';
const EXCHANGES = 'agents.exchanges';
const CORRELATION = 'agents.correlation';
const ASSERTIONS = 14;

const AGENT = '11111111-1111-4111-8111-111111111111';
const AUDIENCE = 'https://tools.example/one';
const FUTURE = '2099-01-01T00:00:00Z';
const RELATION = { id: 'd1', delegator: 'uid=alice,ou=users,dc=example',
  delegate: 'urn:uuid:' + AGENT, status: 'active', expiresAt: FUTURE,
  audiences: [AUDIENCE], scopes: ['read'], history: [], parent: '' };

const LIVE = {
  delegations: function () {
    const found = function () {
      return { ok: true, relationship: RELATION };
    };
    return { read: found, liveById: found };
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
};

async function sessionCases(t, node) {
  log.debug("Entering sessionCases().");
  const Sessions = require('../common/agent_sessions').constructor;
  const here = new Sessions(LIVE);
  const opened = here.open({ agentId: AGENT, delegationId: 'd1',
                             audience: AUDIENCE });
  await node.minted.flush();
  const id = opened.session.id;
  const row = node.stored(SESSIONS, id);
  t.check(opened.session.live && row.agentId === AGENT,
          'B. a session opened here is in the store', JSON.stringify(row));
  const rows = Sessions.localStore();
  rows.put(id, row);
  const there = new Sessions(Object.assign({ store: rows }, LIVE));
  there.terminate(id);
  node.write(SESSIONS, id, rows.get(id));
  t.check(here.get(id).session.live,
          'B. (before it arrives, this node has not heard of it)');
  await node.arrives(SESSIONS, id);
  t.check(!here.get(id).session.live,
          'B. terminated at the other node, it is not live here');
  node.write(SESSIONS, id, row);
  await node.arrives(SESSIONS, id);
  t.check(!here.get(id).session.live,
          'B. the open row arriving late does not revive it');

  // Two nodes asked at once: each opened a session of its own.
  const wanted = { agentId: AGENT, delegationId: 'd1', audience: AUDIENCE };
  const first = here.resolve(wanted).session.id;
  await node.minted.flush();
  const second = Object.assign({}, node.stored(SESSIONS, first),
    { id: 'opened-at-the-other-node', openedAt: Date.now() + 1000 });
  node.write(SESSIONS, second.id, second);
  await node.arrives(SESSIONS, second.id);
  t.check(here.resolve(wanted).session.id === second.id &&
    here.resolve(Object.assign({ awaited: first }, wanted)).session.id ===
      first && here.alike(first, second.id),
  'B. of two opened at once, the one somebody was asked in is taken');
  const alone = here.resolve(Object.assign({ unattended: true }, wanted))
    .session.id;
  t.check(here.resolve(Object.assign({ awaited: alone }, wanted))
    .session.id === second.id && !here.alike(first, alone),
  'B. and not one that this request could not have had');
  here.terminate(first);
  t.check(here.resolve(Object.assign({ awaited: first }, wanted))
    .session.id === second.id && !here.alike(first, second.id),
  'B. nor one that has ended');
  log.debug("Leaving sessionCases().");
}

async function exchangeCases(t, node) {
  log.debug("Entering exchangeCases().");
  const projection = require('../common/agent_projection');
  // The first to bind the token is the one it belongs to.
  projection.deps.exchanges.put('token-1', { id: 'token-1', agentId: 'mine',
    sessionId: 'mine', audience: AUDIENCE, boundAt: Date.now(),
    expiresAt: Date.now() + 60000 });
  await node.minted.flush();
  node.write(EXCHANGES, 'token-1', { id: 'token-1', agentId: 'another',
    sessionId: 'theirs', audience: AUDIENCE, boundAt: Date.now() - 5000,
    expiresAt: Date.now() + 60000 });
  await node.arrives(EXCHANGES, 'token-1');
  const used = projection.accept({ exchangeId: 'token-1', agentId: AGENT,
    audience: AUDIENCE, relationship: RELATION,
    requested: { scopes: ['read'] } });
  t.check(used.ok === false &&
          require('../common/error_codes').codeOf(used) === 'STS-AGENT-0107',
          'C. a token bound at the other node is refused to another agent',
          JSON.stringify(used));
  log.debug("Leaving exchangeCases().");
}

async function correlationCases(t, node) {
  log.debug("Entering correlationCases().");
  const correlation = require('../common/agent_correlation');
  correlation.record({ correlationId: 'session-1', person: 'alice' });
  await node.minted.flush();
  correlation.append('session-1', 'issuance', 'jti-here');
  node.write(CORRELATION, 'there-1', { id: 'session-1', at: Date.now(),
    event: { kind: 'issuance', ref: 'jti-there' } });
  await node.minted.flush();
  await node.arrives(CORRELATION, 'there-1');
  const held = correlation.retrieve('session-1');
  t.check(held.ok && held.record.person === 'alice' &&
          held.events.length === 2,
          'D. two nodes that append at once keep both events',
          JSON.stringify(held));
  log.debug("Leaving correlationCases().");
}

function retentionCases(t) {
  log.debug("Entering retentionCases().");
  const job = require('../cluster/scheduler').job('agents.records-retention');
  t.check(!!job && job.kind === 'cluster' && job.scope === 'realm',
          'E. the retention job is on the scheduler', JSON.stringify(job));
  const sessions = require('../common/agent_sessions');
  // Opened on a delegation no register holds, and past its own time.
  sessions.deps.store.put('stale', { id: 'stale', agentId: AGENT,
    delegationId: 'gone', audience: AUDIENCE, openedAt: 1,
    expiresAt: Date.now() - 1000,
    endedAt: 0, endReason: '', mark: '' });
  const swept = require('../common/agent_retention').sweep();
  t.check(swept.sessionsEnded === 1 && swept.exchangesRemoved === 0 &&
          swept.correlationsRemoved === 0 &&
          sessions.get('stale').session.live === false,
          'E. a session that died unread is written as ended',
          JSON.stringify(swept));
  log.debug("Leaving retentionCases().");
}

async function body(t, node) {
  log.debug("Entering body().");
  require('../common/protocol_stack');
  const declared = require('../common/realms').handles()
    .map(function (row) {
      return row.handle;
    });
  [SESSIONS, EXCHANGES, CORRELATION].forEach(function (handle) {
    t.check(declared.indexOf(handle) >= 0, 'A. ' + handle +
            ' is declared when the service loads');
  });
  await sessionCases(t, node);
  await exchangeCases(t, node);
  await correlationCases(t, node);
  retentionCases(t);
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'agent_sessions_nodes',
  describe: 'agent sessions, exchange bindings and correlations are one set ' +
            'of rows for every node (#3028)',
  run: run
};
