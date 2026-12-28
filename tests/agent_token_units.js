// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_units.js
//
// ===========================================================================
// TOKEN REQUESTS OF ONE AGENT AT ONCE DO NOT UNDO EACH OTHER (#3028).
//
// Each request is one unit of work (#1590). A write on a row another open
// unit wrote waits for that unit, and two that wait for each other cost one
// of them its answer: 503, STS-STORE-0195. Every exchange of an agent wrote
// its session's one correlation row, several times, so many at once did.
//
// The registers and the exchange's own decision are the real modules, and
// the units are opened here so that they overlap every time:
//
//   A  many exchanges for one agent in one session share no row
//   B  so each is committed, and every issuance is in the session's record
//   C  the one that opened the session is rolled back: the session the
//      others were issued in stays live, and only its own issuance is gone
//   D  runs of one standing approval at once are committed too, each with a
//      number of its own, and a rolled-back one leaves its transaction free
//   E  a request that is rolled back over an error has still ended it
//
// `tests/protocol/sts_agent_token.js` sends them over HTTP.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const hostSessions = require('../common/agent_host_sessions');
const sessions = require('../common/agent_sessions');
const correlation = require('../common/agent_correlation');
const projection = require('../common/agent_projection');
const standing = require('../common/agent_standing');
const kit = require('./tools/agent_standing_kit');
const oauth2 = require('../oauth-oidc/oauth2');
const writeScope = require('../persistence/write_scope');

const log = require('bunyan').createLogger({ name: 'agent_token_units',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = process.pid + 'x' + nodeCrypto.randomBytes(3).toString('hex');
const ACTOR = 'token-units-admin';
const AUDIENCE = 'https://api.example/units-3028';
const SCOPE = 'units.read';
const FUTURE = '2099-01-01T00:00:00Z';
const DAY_MS = 86400000;
const MANY = 12;

// A person, an active agent of theirs with a client on a host, and a live
// delegation. Answers what an exchange needs.
function world() {
  log.debug('Entering world().');
  const name = 'units-' + STAMP;
  const dn = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Una', sn: 'Units', cn: 'Una Units',
    mail: name + '@example.test' } }).dn;
  const made = agents.act('create', { owner: name, sponsor: name,
    purpose: 'units', displayName: 'units' }, ACTOR);
  const id = made.agent.id;
  const client = 'units-client-' + STAMP;
  agents.act('activate', { id: id }, ACTOR);
  // The application registers its client id, which finds the host
  // (#3521).
  applications.createApplication({ identifier: client,
    protocols: ['oauth2'], fields: { oauthClientId: [client] } });
  agents.act('issueCredential', { id: id, kind: 'oauth-client',
    ref: client }, ACTOR);
  hosts.create({ administrator: true, name: ACTOR, realm: 'example' },
    { displayName: 'host ' + client, owners: [dn], clientId: client });
  delegations.grant({ delegator: dn, delegate: 'urn:uuid:' + id,
    sponsor: dn, scopes: [SCOPE], heldScopes: [SCOPE],
    operations: ['read'], audiences: [AUDIENCE], expiresAt: FUTURE });
  log.debug('Leaving world().');
  return { name: name, dn: dn, agent: id, client: client,
    server: new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps()) };
}

function open(count, name) {
  log.debug('Entering open().');
  log.debug('Leaving open().');
  return Array.from({ length: count }, function (_none, i) {
    return writeScope.begin(name + ' ' + i);
  });
}

// The rows more than one of these units has written.
function shared(units) {
  log.debug('Entering shared().');
  const seen = new Map();
  units.forEach(function (unit) {
    unit.ids.forEach(function (_at, id) {
      seen.set(id, (seen.get(id) || 0) + 1);
    });
  });
  log.debug('Leaving shared().');
  return Array.from(seen.keys()).filter(function (id) {
    return seen.get(id) > 1;
  }).map(function (id) {
    return id.replace(/\0/g, ' ');
  });
}

// Ends the first as a failure and the rest as answered. Their states.
function finish(units) {
  log.debug('Entering finish().');
  const states = units.map(function (unit, i) {
    return i ? '' : writeScope.end(unit, 'abort', 'the test').state;
  }).slice(0, 1).concat(units.slice(1).map(function (unit) {
    return writeScope.end(unit, 'commit').state;
  }));
  log.debug('Leaving finish().');
  return states;
}

async function exchanges(t, w) {
  log.debug('Entering exchanges().');
  const units = open(MANY, 'exchange');
  const got = [];
  for (const unit of units) {
    got.push(await writeScope.run(unit, function () {
      hostSessions.acting(w.client, true, 'client_secret_post');
      return w.server.projectTokenExchange({
        grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
        clientId: w.client, scope: SCOPE, audiences: [AUDIENCE],
        // The first two present one token.
        subject: { sub: w.dn, username: w.name, sid: 'sid-' + STAMP,
                   jti: 'subject-' + Math.max(1, got.length) } });
    }));
  }
  const rows = sessions.forAgent(w.agent).sessions;
  t.check(got.every(function (one) {
    return one && one.refused === false && one.scope === SCOPE;
  }) && rows.length === 1, 'A. each is given the overlap, in one session',
  JSON.stringify([got[0], rows]));
  const id = String((rows[0] || {}).id);
  // Every one of them is open when each signs its token.
  units.forEach(function (unit, i) {
    writeScope.run(unit, function () {
      correlation.append(id, 'issuance', 'jti-' + i);
    });
  });
  const common = shared(units);
  t.check(units.every(function (unit) {
    return unit.ids.size > 0;
  }) && !common.length, 'A. and no two write one row', common.join(', '));
  const states = finish(units);
  t.check(states[0] === 'rolledBack' && states.slice(1).every(
    function (state) {
      return state === 'committed';
    }), 'B. one fails, and none of the others with it', states.join(' '));
  const held = correlation.retrieve(id);
  const issuances = (held.events || []).filter(function (one) {
    return one.kind === 'issuance';
  }).map(function (one) {
    return one.ref;
  }).sort();
  t.check(JSON.stringify(issuances) === JSON.stringify(
    units.slice(1).map(function (_unit, i) {
      return 'jti-' + (i + 1);
    }).sort()), 'B. the session\'s record holds each token issued, and not ' +
      'the one that was not', JSON.stringify(issuances));
  const after = sessions.get(id);
  t.check(after.ok === true && after.session.live === true &&
    held.ok === true && held.record.person === w.dn, 'C. the session the ' +
    'failed one opened is still theirs', JSON.stringify([after, held]));
  const bound = projection.deps.exchanges.get('subject-1');
  t.check(!!bound && bound.sessionId === id, 'C. and the token the two ' +
    'presented is still bound to it', JSON.stringify(bound));
  const at = hosts.latestSession(hosts.hostForClient(w.client));
  t.check(!!at && at.live === true, 'C. so is the host\'s session it opened',
    JSON.stringify(at));
  // A level two of them read is one event, and does not go with either.
  const pair = open(2, 'level');
  pair.forEach(function (unit) {
    writeScope.run(unit, function () {
      correlation.append(id, 'signal', 'seen-' + STAMP);
    });
  });
  finish(pair);
  t.equal(correlation.retrieve(id).events.filter(function (one) {
    return one.ref === 'seen-' + STAMP;
  }).length, 1, 'C. what two recorded stands when one of them fails');
  log.debug('Leaving exchanges().');
}

async function runs(t) {
  log.debug('Entering runs().');
  const Standing = standing.constructor;
  const engine = new Standing(kit.deps({
    policy: Object.assign({}, kit.CHOOSING) }));
  const now = Date.now();
  const id = 'standing-' + STAMP;
  standing.deps.store.put(id, { id: id,
    agentId: 'urn:uuid:' + require('crypto').randomUUID(),
    relationshipId: 'rel-' + STAMP, hash: '', limits: [], maxRuns: 100,
    scopes: [SCOPE], audiences: ['https://units.example'],
    operation: 'read', resource: 'https://units.example/records',
    at: now, endsAt: now + DAY_MS, subject: 'una', person: 'una', hosts: [],
    chosenBy: 'una', scheduledBy: 'policy',
    approvalId: 'approval-' + STAMP, used: [], taken: 0,
    state: 'active', reason: '', knownErrors: [], generation: 0,
    revision: 0 });
  const units = open(MANY, 'run');
  const taken = await Promise.all(units.map(function (unit, i) {
    return writeScope.run(unit, async function () {
      const run = await engine.take(id);
      await new Promise(setImmediate);
      engine.ran(id, { relationshipId: 'rel-' + STAMP, hostId: '',
        transaction: { transaction_id: 'transaction-' + i } });
      return run.run;
    });
  }));
  const common = shared(units);
  const states = finish(units);
  t.check(new Set(taken).size === MANY && !common.length &&
    states.slice(1).every(function (state) {
      return state === 'committed';
    }), 'D. runs at once each have a number, share no row and are committed',
  JSON.stringify([taken, common, states]));
  const row = standing.deps.store.get(id);
  t.check(row.used.length === MANY - 1 && row.taken === MANY,
    'D. a failed one has taken its run and left its transaction free',
    JSON.stringify([row.used.length, row.taken]));
  // Two requests that fail end it, and the first of them is rolled back.
  const failing = open(2, 'an error');
  await Promise.all(failing.map(function (unit) {
    return writeScope.run(unit, function () {
      return engine.noteError('rel-' + STAMP, 'STS-AGENT-0106');
    });
  }));
  const met = shared(failing);
  finish(failing);
  const over = standing.deps.store.get(id);
  t.check(!met.length && over.state === 'ended' &&
    over.reason === 'error' && over.knownErrors.length === 1,
  'E. an error ends it, whatever becomes of the request that met it',
  JSON.stringify([met, over]));
  log.debug('Leaving runs().');
}

async function run(t) {
  log.debug('Entering run().');
  await exchanges(t, world());
  await runs(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_units',
  describe: 'many token requests of one agent at once write no row in ' +
            'common, so none is rolled back over another (#3028)',
  run: require('./tools/operation_classes').during('read=read,openid=read',
    run)
};
