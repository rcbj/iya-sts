// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_metrics_nodes.js
//
// ===========================================================================
// THE AGENT COUNTERS OF THREE PROCESSES OVER ONE STORE (#3028, section 17).
//
// Each step is a node process of its own over the real minted store, and
// hands what it wrote to the next as the store and its change log would:
//
//   1  counts in a host session, and ends
//   2  counts in the same session without having seen 1, then hears of it:
//      the figures are the sum, an agent both met is one agent, the session
//      is one session, and the peak is the higher and not the sum
//   3  starts later, a restart, and answers the same figures from the store
//
// What an agent is, and how many are present, come from the register, which
// is not what this is about: a small stand-in answers both.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_metrics_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const STEP = 'AGENT_METRICS_STEP';
const FILE = 'AGENT_METRICS_FILE';
const ADMIN = { dn: 'uid=root,ou=users,dc=example', name: 'root',
                administrator: true, groups: [] };
const ALICE = 'uid=alice,ou=users,dc=example,dc=com';
const ACTS = 200;

// The metrics over the real stores, with a register of three agents.
function metricsOf(present) {
  log.debug("Entering metricsOf().");
  const Metrics = require('../common/agent_metrics').constructor;
  require('../common/agent_hosts');
  const request = { stsAgentHostSession: 'hs-one' };
  const metrics = new Metrics({
    request: function () {
      return request;
    },
    agents: function () {
      return {
        counted: function (name) {
          return /^agent-/.test(name) ? { id: name, counted: true } : null;
        },
        presentCount: function () {
          return present;
        }
      };
    }
  });
  log.debug("Leaving metricsOf().");
  return metrics;
}

function rowOf(report) {
  log.debug("Entering rowOf().");
  log.debug("Leaving rowOf().");
  return report.hostSessions.rows[0] || {};
}

async function first(t, node, handed) {
  log.debug("Entering first().");
  const hosts = require('../common/agent_hosts');
  // The client id is its own application's (#3521); this is a child of its
  // own, so nothing else reads the register.
  hosts.deps.applications = hosts.constructor.namesakeApplications;
  // Somebody of the directory: a host names who has the DN.
  require('../ldap/ldap_server').createUser('alice', { invent: false,
    attributes: { cn: 'alice', givenName: 'Alice', sn: 'Metrics',
      mail: 'alice@example.test' } });
  const made = hosts.create(ADMIN, { displayName: 'Gateway',
                                     owners: [ALICE], clientId: 'gateway' });
  await node.minted.flush();
  hosts.openSession(made.host.id, { authenticated: true,
                                    sessionId: 'hs-one' });
  // Another process has the host and its session before it counts.
  handed.shared = node.dump();
  const metrics = metricsOf(5);
  metrics.registered('agent-1');
  metrics.registered('agent-2');
  for (let i = 0; i < ACTS; i += 1) {
    metrics.record('tokensIssued', 'agent-1');
  }
  await node.minted.flush();
  handed.first = node.dump();
  t.check(metrics.report().tokensIssued === ACTS,
          '1. one process counts what it did');
  log.debug("Leaving first().");
}

async function second(t, node, handed) {
  log.debug("Entering second().");
  const metrics = metricsOf(3);
  await node.take(handed.shared);
  metrics.registered('agent-3');
  for (let i = 0; i < ACTS; i += 1) {
    metrics.record('tokensIssued', i % 2 ? 'agent-1' : 'agent-3');
  }
  metrics.record('tokensIssued', 'a-client-id');
  const alone = metrics.report();
  await node.minted.flush();
  await node.take(handed.first);
  await node.minted.flush();
  const both = metrics.report();
  const row = rowOf(both);
  t.check(alone.tokensIssued === ACTS && alone.registered === 1,
          '2. (before the other is heard of, a process has its own)',
          JSON.stringify(alone));
  t.check(both.tokensIssued === 2 * ACTS && both.registered === 3 &&
          both.unique === 3, '2. two processes\' counts are added up',
          JSON.stringify(both));
  t.check(both.peakPresent === 5, '2. the peak is the higher of the two',
          String(both.peakPresent));
  t.check(both.hostSessions.live === 1 && both.hostSessions.held === 1 &&
          row.id === 'hs-one' && row.tokensIssued === 2 * ACTS &&
          row.registered === 3,
          '2. the host session is one session, with both\'s counts',
          JSON.stringify(row));
  t.check(row.peakPresent === 3, '2. and all that are present are its peak',
          JSON.stringify(row));
  t.check(row.unique === 3, '2. an agent both processes met is one agent',
          JSON.stringify(row));
  handed.second = node.dump();
  handed.figures = both;
  log.debug("Leaving second().");
}

async function third(t, node, handed) {
  log.debug("Entering third().");
  // The stores are declared before anything arrives, as in the service.
  const metrics = metricsOf(3);
  await node.take(handed.second);
  await node.take(handed.first);
  const after = metrics.report();
  t.check(JSON.stringify(after) === JSON.stringify(handed.figures),
          '3. a process started later answers the same figures',
          JSON.stringify([after, handed.figures]));
  // What this process counted goes when it hears the host is gone.
  const hosts = require('../common/agent_hosts');
  const own = metrics.deps.sessions;
  const id = hosts.find('')[0];
  metrics.dropped(id, 2);
  metrics.record('tokensIssued', 'agent-1');
  const had = own.size;
  hosts.deps.hosts.remove(id);
  hosts.deps.sessions.keys('live:' + id).forEach(function (key) {
    hosts.deps.sessions.remove(key);
  });
  metrics.sweep();
  metrics.sweep();
  await node.minted.flush();
  t.check(had === 2 && own.size === 0,
          '3. and forgets a host\'s counters once the host is gone',
          JSON.stringify([had, own.size]));
  log.debug("Leaving third().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const file = process.env[FILE];
  const handed = fs.existsSync(file)
    ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
  await [first, second, third][Number(process.env[STEP])](t, node, handed);
  fs.writeFileSync(file, JSON.stringify(handed), { mode: 0o600 });
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-agent-metrics-'));
  [1, 6, 2].forEach(function (count, step) {
    harness.runInChild(t, __filename, count,
      { [STEP]: String(step), [FILE]: path.join(dir, 'handed.json') });
  });
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'agent_metrics_nodes',
  describe: 'the agent counters of several processes add up, and survive a ' +
            'restart (#3028)',
  run: run
};
