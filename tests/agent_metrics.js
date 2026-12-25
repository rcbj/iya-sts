// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_metrics.js
//
// ===========================================================================
// THE AGENT COUNTERS AND A HOST'S SESSIONS (#3028, section 17), in process,
// over the real registers and the real directory. What only HTTP shows is
// `tests/protocol/sts_agent_host_metrics.js`'s, and what several processes
// add up to is `agent_metrics_nodes.js`'s.
//
// 1. Registered, unique, present, peak and destroyed; an agent ended twice
//    is destroyed once; nothing falls but present.
// 2. An entry an LDAP client added is counted when it is first used, once.
// 3. A name that is no agent's counts nothing, and a counter that fails
//    fails nothing else.
// 4. A session opens for an authenticated client of a host and for nobody
//    else; a refresh continues it; one that ended is not revived.
// 5. It is live as long as what it rests on.
// 6. Its figures are its own, and are kept when it ends.
// 7. Room is made at the cap, and a dropped row is still counted.
// 8. Two hosts cannot have one client.
// 9. The retention job writes an ending down and keeps the counts.
// 10. The console draws every figure the snapshot has, by a name of its own.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const hosts = require('../common/agent_hosts');
const hostSessions = require('../common/agent_host_sessions');
const metrics = require('../common/agent_metrics');
const stats = require('../common/admin_stats');
const errorCodes = require('../common/error_codes');
const AgentStore = require('../common/agent_store');

const log = require('bunyan').createLogger({ name: 'agent_metrics',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + 'x' + nodeCrypto.randomBytes(3).toString('hex');
const ACTOR = 'metrics-3028-admin';
const OWNER = 'metrics-owner-' + STAMP;
const HOUR = 60 * 60 * 1000;
const START = Date.parse('2030-01-01T00:00:00Z');
const ADMIN = { dn: 'uid=root,ou=users,dc=example,dc=com', name: 'root',
                administrator: true, groups: [] };
const ALICE = 'uid=alice,ou=users,dc=example,dc=com';

function figures() {
  log.debug('Entering figures().');
  log.debug('Leaving figures().');
  return stats.snapshot().agents;
}

function act(action, body) {
  log.debug('Entering act(). ' + action);
  log.debug('Leaving act().');
  return agents.act(action, body, ACTOR);
}

function register() {
  log.debug('Entering register().');
  const made = act('create', { owner: OWNER, sponsor: OWNER,
                               purpose: 'metrics' });
  log.debug('Leaving register().');
  return made.agent.id;
}

// A claim is answered on a later turn.
function settled() {
  log.debug('Entering settled().');
  log.debug('Leaving settled().');
  return new Promise(function (resolve) {
    setTimeout(resolve, 20);
  });
}

async function registerCases(t) {
  log.debug('Entering registerCases().');
  const before = figures();
  const ids = [register(), register(), register()];
  const made = figures();
  t.check(made.registered - before.registered === 3 &&
          made.unique - before.unique === 3 &&
          made.present - before.present === 3 &&
          made.peakPresent >= made.present,
          '1. three registrations are three unique agents, present',
          JSON.stringify([before, made]));
  ids.forEach(function (id) {
    act('activate', { id: id });
    metrics.record('authenticated', 'urn:uuid:' + id);
  });
  t.check(figures().unique === made.unique,
          '1. authenticating a known agent makes it no more unique');
  act('revoke', { id: ids[0] });
  act('terminate', { id: ids[0] });
  act('terminate', { id: ids[1] });
  act('terminate', { id: ids[2] });
  await settled();
  const after = figures();
  t.check(after.present === before.present && after.unique === made.unique &&
          after.registered === made.registered &&
          after.peakPresent === made.peakPresent,
          '1. ended, they are not present, and nothing else falls',
          JSON.stringify([made, after]));
  t.check(after.destroyed - before.destroyed === 3,
          '1. an agent revoked and then terminated is destroyed once',
          String(after.destroyed - before.destroyed));
  log.debug('Leaving registerCases().');
}

async function foreignCases(t) {
  log.debug('Entering foreignCases().');
  const model = register();
  const entry = ldap.directoryHooks;
  const row = require('../common/credentials').agentStore('readAgentEntry',
                                                          [model]);
  const id = nodeCrypto.randomUUID();
  const attributes = {};
  Object.keys(row.attributes).forEach(function (name) {
    if (name.toLowerCase() !== 'stsagentcounted') {
      attributes[name] = row.attributes[name].map(function (value) {
        return String(value).split(model).join(id);
      });
    }
  });
  const dn = row.dn.split(model).join(id);
  entry.applyEntry('default', dn.toLowerCase(), { dn: dn,
    attributes: attributes, origin: 'an LDAP client',
    createdAt: '20261223000000Z', modifiedAt: '20261223000000Z' });
  const before = figures();
  t.check(agents.counted(id) && agents.counted(id).counted === false,
          '2. (an entry without the marker)');
  metrics.record('tokensIssued', id);
  metrics.record('tokensIssued', id);
  await settled();
  metrics.record('tokensIssued', id);
  await settled();
  const after = figures();
  t.check(after.unique - before.unique === 1 &&
          after.registered - before.registered === 1 &&
          after.tokensIssued - before.tokensIssued === 3 &&
          agents.counted(id).counted === true,
          '2. an entry an LDAP client added is unique once, when first used',
          JSON.stringify([before, after]));
  log.debug('Leaving foreignCases().');
}

function strangerCases(t) {
  log.debug('Entering strangerCases().');
  const before = JSON.stringify(figures());
  ['a-client-id', OWNER, ALICE, 'urn:uuid:' + nodeCrypto.randomUUID(),
   'spiffe://example.org/workload', '', null, undefined, 7, {}]
    .forEach(function (name) {
      ['tokensIssued', 'authenticated', 'permits', 'registeredd']
        .forEach(function (counter) {
          metrics.record(counter, name);
        });
    });
  t.check(JSON.stringify(figures()) === before,
          '3. a client id, a person and another workload count nothing');
  const broken = new metrics.constructor({ agents: function () {
    throw new Error('the register cannot be read');
  } });
  let threw = '';
  try {
    broken.record('tokensIssued', 'x');
    broken.registered('x');
    broken.gone('x', true, true);
    broken.asked({ clientId: 'x' });
  } catch (e) {
    log.debug('Caught in strangerCases(): ' + ((e && e.message) || e));
    threw = e.message;
  }
  t.check(!threw, '3. a count that cannot be made fails nothing', threw);
  log.debug('Leaving strangerCases().');
}

// Hosts, sessions and metrics of their own, over a clock.
function world() {
  log.debug('Entering world().');
  const clock = { now: START };
  const revoked = new Set();
  const request = {};
  const now = function () {
    return clock.now;
  };
  const out = { clock: clock, revoked: revoked, request: request };
  const sessions = new Map();
  out.metrics = new metrics.constructor({
    counts: { unique: 0, peak: 0 },
    sessions: sessions,
    seen: AgentStore.local(metrics.constructor.SEEN_ROWS),
    remote: function () {
      return [];
    },
    request: function () {
      return out.request;
    },
    hosts: function () {
      return out.hosts;
    },
    agents: function () {
      return {
        counted: function (name) {
          return /^agent-/.test(name) ? { id: name, counted: true } : null;
        },
        holderOfClient: function () {
          return '';
        },
        presentCount: function () {
          return 0;
        }
      };
    }
  });
  out.hosts = new hosts.constructor(Object.assign(
    hosts.constructor.localStores(), { now: now,
      revoked: function (jti) {
        return revoked.has(jti);
      },
      metrics: function () {
        return out.metrics;
      } }));
  out.ended = [];
  out.sessions = new hostSessions.constructor({
    now: now,
    hosts: function () {
      return out.hosts;
    },
    metrics: function () {
      return out.metrics;
    },
    stats: function () {
      return { revoke: function (jti) {
        revoked.add(jti);
      } };
    },
    bcp: function () {
      return {
        grantMembersOf: function (family, jti) {
          return [family + '-member', jti];
        },
        revokeFamily: async function (family, client) {
          out.ended.push(family + ' ' + client);
          return true;
        }
      };
    }
  });
  const made = out.hosts.create(ADMIN, { displayName: 'Gateway',
    owners: [ALICE], clientId: 'gateway' });
  out.id = made.host.id;
  out.grant = function (more) {
    out.request = {};
    return out.sessions.issued(Object.assign({ clientId: 'gateway',
      authenticated: true, how: 'client_secret_basic', family: 'f1',
      refresh: { jti: 'r1', exp: START + 10 * 24 * HOUR },
      access: { jti: 'a1', exp: START + HOUR } }, more || {}));
  };
  log.debug('Leaving world().');
  return out;
}

function openingCases(t) {
  log.debug('Entering openingCases().');
  const one = world();
  t.check(one.grant({ authenticated: false }) === '' &&
          one.sessions.acting('gateway', false, 'x') === '' &&
          one.hosts.get(one.id).host.unique === 0,
          '4. a client that did not authenticate opens nothing');
  t.check(one.grant({ clientId: 'another' }) === '',
          '4. nor does a client of no host');
  const id = one.grant();
  const again = one.grant({ authenticated: false,
    refresh: { jti: 'r2', exp: START + 20 * 24 * HOUR },
    access: { jti: 'a2', exp: 0 } });
  t.check(/^hs-[0-9a-f]{40}$/.test(id) && again === id &&
          one.hosts.get(one.id).host.unique === 1,
          '4. an authenticated one opens one, which a refresh continues',
          id + ' ' + again);
  t.check(one.hosts.sessionFor('gateway', 'a2') === id &&
          one.hosts.sessionFor('gateway', 'f1') === id &&
          one.hosts.sessionFor('another', 'a2') === '' &&
          one.hosts.sessionFor('gateway', 'a3') === '',
          '4. it is found by a token issued in it, for that client only');
  const two = one.grant({ family: '', refresh: null,
                          access: { jti: 'b1', exp: START + HOUR } });
  t.check(two && two !== id && one.hosts.get(one.id).host.live === 2,
          '4. another grant is another session');
  t.check(one.sessions.acting('gateway', true, 'private_key_jwt') === two,
          '4. an exchange works in the one used last');
  const other = world();
  const direct = other.sessions.acting('gateway', true, 'gnap');
  t.check(direct && other.sessions.acting('gateway', true, 'gnap') === direct,
          '4. or opens one, and goes on in it');
  log.debug('Leaving openingCases().');
}

async function endingCases(t) {
  log.debug('Entering endingCases().');
  const one = world();
  const live = function () {
    return one.hosts.get(one.id).host.live;
  };
  const id = one.grant();
  one.clock.now += 9 * 24 * HOUR;
  t.check(live() === 1, '5. a session with a refresh token outlives a day');
  one.clock.now += 2 * 24 * HOUR;
  t.check(live() === 0 && one.hosts.get(one.id).host.unique === 1,
          '5. and ends when that expires, still counted');
  t.check(id && one.grant() === '' && live() === 0,
          '5. the same grant does not revive it');
  const two = world();
  two.grant();
  two.revoked.add('r1');
  t.check(two.hosts.get(two.id).host.live === 0,
          '5. or when that is revoked');
  const three = world();
  three.grant({ family: '', refresh: null });
  three.clock.now += 23 * HOUR;
  const day = three.hosts.get(three.id).host.live;
  three.clock.now += 2 * HOUR;
  t.check(day === 1 && three.hosts.get(three.id).host.live === 0,
          '5. one without a refresh token ends a day after its last use');
  const four = world();
  const ended = four.grant();
  const answer = four.hosts.endSession(four.id, ended);
  await four.sessions.released(four.id, ended);
  t.check(answer.ok === true && answer.host.live === 0 &&
          four.revoked.has('r1') && four.revoked.has('f1-member') &&
          four.revoked.has('a1') && four.ended[0] === 'f1 gateway' &&
          four.grant() === '' && four.hosts.get(four.id).host.live === 0,
          '5. ended by an administrator, its grant is revoked with it',
          JSON.stringify([answer, Array.from(four.revoked)]));
  const refused = four.hosts.endSession(four.id, ended);
  t.check(errorCodes.codeOf(refused) === 'STS-AGENT-0248',
          '5. and it cannot be ended again');
  log.debug('Leaving endingCases().');
}

async function figureCases(t) {
  log.debug('Entering figureCases().');
  const one = world();
  one.request = {};
  one.metrics.later(one.request);
  one.metrics.registered('agent-1');
  one.metrics.record('tokensIssued', ['agent-1', 'agent-2', ALICE]);
  one.request.stsAgentHostSession = undefined;
  const id = one.sessions.issued({ clientId: 'gateway', authenticated: true,
    how: 'device', family: 'f1', refresh: null, access: null });
  one.metrics.registered('agent-3');
  one.metrics.gone('agent-1', true, true);
  await settled();
  one.metrics.registered('agent-4');
  const row = one.metrics.report().hostSessions.rows[0];
  t.check(row.id === id && row.how === 'device' && row.registered === 3 &&
          row.tokensIssued === 1 && row.unique === 4 &&
          row.destroyed === 1 && row.peakPresent === 2,
          '6. what a request did before its session opened is counted in it',
          JSON.stringify(row));
  one.request = {};
  one.metrics.later(one.request);
  one.metrics.record('tokensRefused', 'agent-1');
  one.metrics.settle(one.request, '');
  t.check(one.metrics.report().tokensRefused === 1 &&
          one.metrics.report().hostSessions.rows[0].tokensRefused === 0,
          '6. and in the realm alone when none opened');
  one.hosts.endSession(one.id, id);
  const ended = one.metrics.report();
  const second = one.grant({ family: 'f2' });
  one.request = { stsAgentHostSession: second };
  one.metrics.registered('agent-9');
  const both = one.metrics.report();
  t.check(ended.registered === 3 && ended.hostSessions.live === 0 &&
          ended.hostSessions.rows[0].registered === 3 &&
          both.registered === 4 && both.hostSessions.rows.length === 2 &&
          both.hostSessions.rows.filter(function (each) {
            return each.id === second && each.registered === 1 &&
              each.unique === 1;
          }).length === 1 &&
          both.hostSessions.rows.filter(function (each) {
            return each.id === id && each.registered === 3 &&
              each.unique === 4 && each.endedAt;
          }).length === 1,
          '6. ended, it keeps them, and a second session has its own',
          JSON.stringify(both.hostSessions));
  log.debug('Leaving figureCases().');
}

function boundCases(t) {
  log.debug('Entering boundCases().');
  const one = world();
  const first = one.grant({ family: 'g0', refresh: null });
  for (let i = 1; i <= 1000; i += 1) {
    one.clock.now += 1;
    one.grant({ family: 'g' + i, refresh: null });
  }
  const host = one.hosts.get(one.id).host;
  t.check(host.live === 1000 && host.unique === 1001 &&
          one.hosts.isLive(one.hosts.sessionRow(one.id, first)) === false,
          '7. at the cap the session used longest ago makes room',
          host.live + ' ' + host.unique);
  for (let i = 1001; i <= 5200; i += 1) {
    one.clock.now += 1;
    one.grant({ family: 'g' + i, refresh: null });
  }
  const later = one.hosts.get(one.id).host;
  t.check(later.live === 1000 && later.unique === 5201 &&
          one.hosts.sessionList().held === 5000 &&
          one.hosts.sessionList().rows.length === 200,
          '7. a host keeps 5000 rows, and counts the ones it dropped',
          JSON.stringify([later.live, later.unique,
                          one.hosts.sessionList().held]));
  log.debug('Leaving boundCases().');
}

function clientCases(t) {
  log.debug('Entering clientCases().');
  const one = world();
  const taken = one.hosts.create(ADMIN, { displayName: 'Second',
    owners: [ALICE], clientId: 'gateway' });
  const other = one.hosts.create(ADMIN, { displayName: 'Second',
    owners: [ALICE], clientId: 'second' });
  const moved = one.hosts.update(ADMIN, other.host.id,
                                 { clientId: 'gateway' });
  const same = one.hosts.update(ADMIN, one.id, { clientId: 'gateway' });
  t.check(errorCodes.codeOf(taken) === 'STS-AGENT-0580' &&
          errorCodes.codeOf(moved) === 'STS-AGENT-0580' && same.ok === true &&
          one.hosts.hostForClient('gateway') === one.id,
          '8. a second host cannot name the first one\'s client',
          JSON.stringify([taken, moved, same]));
  log.debug('Leaving clientCases().');
}

// A process's own rows about a host that is gone, whoever deleted it.
function orphanCases(t) {
  log.debug('Entering orphanCases().');
  const one = world();
  const id = one.grant({ refresh: null });
  one.request = { stsAgentHostSession: id };
  one.metrics.registered('agent-1');
  one.metrics.dropped(one.id, 3);
  const rows = one.metrics.deps.sessions;
  one.metrics.sweep();
  const kept = one.metrics.sweep();
  t.check(kept === 0 && rows.has(id) && one.metrics.dropped(one.id) === 3,
          '10. the counters of a host that is there are kept',
          JSON.stringify([kept, Array.from(rows.keys())]));
  // Deleted at another process: only the register hears of it.
  one.hosts.deps.hosts.remove(one.id);
  one.hosts.deps.sessions.all().forEach(function (row) {
    one.hosts.deps.sessions.remove(row.host + ' ' + row.id);
  });
  const first = one.metrics.sweep();
  const second = one.metrics.sweep();
  t.check(first === 0 && second === 2 && rows.size === 0,
          '10. those of a host deleted elsewhere go at the second sweep',
          JSON.stringify([first, second, Array.from(rows.keys())]));
  const two = world();
  two.metrics.dropped(two.id, 3);
  two.hosts.delete(ADMIN, two.id);
  t.check(two.metrics.deps.sessions.size === 0 &&
          two.metrics.dropped(two.id) === 0,
          '10. and here, with the host');
  require('../common/agent_retention');
  const job = require('../cluster/scheduler').job('agents.host-counters');
  t.check(!!job && job.kind === 'per-process' && job.scope === 'realm',
          '10. each process has the job', JSON.stringify(job));
  log.debug('Leaving orphanCases().');
}

function sweepCases(t) {
  log.debug('Entering sweepCases().');
  const one = world();
  const id = one.grant({ refresh: null });
  one.request = { stsAgentHostSession: id };
  one.metrics.registered('agent-1');
  one.metrics.registered('agent-2');
  one.clock.now += 25 * HOUR;
  const first = one.hosts.sweep();
  const row = one.hosts.sessionRow(one.id, id);
  one.clock.now += 2 * HOUR;
  one.hosts.sweep();
  const after = one.metrics.report().hostSessions.rows[0];
  t.check(first.ended === 1 && row.live === false && row.ended > 0 &&
          one.metrics.seenIn(id) === 0 && after.unique === 2,
          '9. the job writes an ending down, and keeps the count of agents',
          JSON.stringify([first, row, after]));
  one.hosts.delete(ADMIN, one.id);
  t.check(one.hosts.sessionList().held === 0,
          '9. a deleted host has no sessions left');
  orphanCases(t);
  log.debug('Leaving sweepCases().');
}

function drawnCases(t) {
  log.debug('Entering drawnCases().');
  const page = require('../admin-ui/web_metrics');
  const words = require('../common/locales/consoleMetrics/en.json');
  const missing = [];
  const html = page.agents(Object.assign(figures(), { hostSessions: {
    live: 1, held: 1, rows: [Object.assign({}, figures(), {
      id: 'hs-1', host: 'h', hostName: '<b>Gateway</b>', live: true,
      openedAt: new Date(START).toISOString() })] } }), {
    html: function (key) {
      if (!words[key.replace('consoleMetrics.', '')]) {
        missing.push(key);
      }
      return key;
    }
  });
  const undrawn = Object.keys(figures()).filter(function (name) {
    return name !== 'hostSessions' &&
      html.indexOf('<td>consoleMetrics.agents.' + name + '</td>') < 0;
  });
  t.check(!missing.length && !undrawn.length && html.indexOf('<b>') < 0 &&
          html.indexOf('undefined') < 0,
          '10. the page draws every figure, and a host\'s name as text',
          JSON.stringify([missing, undrawn]));
  log.debug('Leaving drawnCases().');
}

function riskCases(t) {
  log.debug('Entering riskCases().');
  const Facts = require('../risk/agent_facts');
  const Class = typeof Facts === 'function' ? Facts : Facts.constructor;
  const facts = new Class();
  const id = register();
  const before = figures();
  facts.record({ subject: 'urn:uuid:' + id, score: 10, realm: 'default' });
  facts.record({ subject: ALICE, score: 10, realm: 'default' });
  t.check(figures().riskDecisions === before.riskDecisions + 1,
          '11. a risk decision of an agent is counted, a person\'s is not',
          String(figures().riskDecisions - before.riskDecisions));
  const Surface = require('../authzen/authzen').AuthzenSurface;
  const door = new Surface(Surface.defaultDeps());
  const answers = [true, false, false, null];
  door.decideAgent = function () {
    const permit = answers.shift();
    return permit === null ? null
      : { facts: {}, verdict: { permit: permit, policy: {}, code: '' } };
  };
  door.keepAgent = function () {};
  const first = figures();
  for (let i = 0; i < 4; i += 1) {
    door.agentGate({ subject: { type: 'agent', id: 'urn:uuid:' + id },
      action: { name: 'read' }, resource: { type: 'record', id: 'r1' } },
    { name: 'pep' }, 'app', '', 'a test');
  }
  t.check(figures().permits === first.permits + 1 &&
          figures().denies === first.denies + 2,
          '11. an access decision is a permit or a denial',
          JSON.stringify([first, figures()]));
  log.debug('Leaving riskCases().');
}

async function run(t) {
  log.debug('Entering run().');
  ldap.createUser(OWNER, { invent: false, attributes: {
    cn: [OWNER], sn: ['Metrics'] } });
  await registerCases(t);
  await foreignCases(t);
  strangerCases(t);
  openingCases(t);
  await endingCases(t);
  await figureCases(t);
  boundCases(t);
  clientCases(t);
  sweepCases(t);
  drawnCases(t);
  riskCases(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_metrics',
  describe: 'what the agents of a realm have done, counted, and the ' +
            'sessions of their hosts (#3028)',
  run: run
};
