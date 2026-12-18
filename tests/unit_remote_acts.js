// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_remote_acts.js
//
// ===========================================================================
// WHAT THIS SERVICE CHANGES AT ANOTHER PARTY, SITE BY SITE (ASVS 5.0.0
// 2.3.3, #1590; rcbj, 2026-12-16: "Our local database transaction shouldn't
// have a remote call wrapped up in it."). Each act is asked for inside an
// open unit, as every request is, with a partner that notes whether a unit
// was open when it was called:
//
//   A. A FEDERATION REGISTRATION (RFC 7591), against a partner on a socket:
//      sent with no unit open; a relationship deleted while the partner
//      answered has its new client deleted there (RFC 7592) with the token
//      the partner returned; a deletion that fails is owed and made by the
//      job; an answer that never came is given up with an audit row; two
//      administrators at once make one client;
//   B. A SHARED SIGNALS STREAM at a partner: created, replaced, paused and
//      deleted with no unit open; a commit that fails after the partner
//      acted has the stream deleted, put back, resumed, or its deletion
//      finished; a stream whose answer never came is found by its reference
//      and deleted; two creates at once make one stream;
//   C. A GNAP PUSH FINISH: not sent while the approval's unit is open, never
//      when it is rolled back, and after the caller has saved the grant;
//   D. AN AUTHZEN DECISION'S CALLBACK: the same, and a decision rolled back
//      is pending again;
//   E. A SET AN OPERATION RAISED, pushed once it committed, while the store
//      refuses some other pending write: delivered and off the queue (the
//      review of #2910).
//
// A commit that fails is the committer's answer (`setCommitter()`, the hook
// `persistence.js` fills): nothing in the product is told it is a test.
// ===========================================================================

const fs = require('fs');
const HttpStatus = require('../common/http_status');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'unit_remote_acts',
  level: process.env.LOG_LEVEL || 'info' });

const OUT = 'STS_TEST_REMOTE_ACTS_OUT';

function tick(ms) {
  log.debug("Entering tick().");
  log.debug("Leaving tick().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// `fn` in an open unit, as the barrier runs a request's handler, and the
// unit it ran in.
async function asRequest(name, fn) {
  log.debug("Entering asRequest(). " + name);
  const writeScope = require('../persistence/write_scope');
  const unit = writeScope.begin(name, null);
  const value = await writeScope.run(unit, fn);
  log.debug("Leaving asRequest().");
  return { unit: unit, value: value };
}

// The audit rows of compensations, newest first.
function compensations() {
  log.debug("Entering compensations().");
  log.debug("Leaving compensations().");
  return require('../common/audit').list().filter(function (row) {
    return row.action === 'persistence.remote-compensation';
  });
}

// The job's body, an hour from now.
async function later() {
  log.debug("Entering later().");
  const realNow = Date.now;
  Date.now = function () {
    return realNow() + 3600000;
  };
  try {
    const out = await require('../persistence/remote_intents').recoverDue();
    log.debug("Leaving later().");
    return out;
  } finally {
    Date.now = realNow;
  }
}

// --- A ---------------------------------------------------------------------

// A partner's registration endpoint, RFC 7591 and RFC 7592.
async function registrationPartner() {
  log.debug("Entering registrationPartner().");
  const http = require('http');
  const op = { posts: 0, clients: new Map(), deletes: [], during: null,
               drop: false, deleteStatus: 204 };
  const server = http.createServer(function (req, res) {
    req.resume();
    req.on('end', async function () {
      const base = 'http://127.0.0.1:' + server.address().port;
      if (req.url === '/.well-known/openid-configuration') {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ issuer: base,
          authorization_endpoint: base + '/authorize',
          token_endpoint: base + '/token', jwks_uri: base + '/jwks',
          registration_endpoint: base + '/register',
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'] }));
        return;
      }
      if (req.method === 'POST' && req.url === '/register') {
        op.posts += 1;
        const id = 'c-' + op.posts;
        op.clients.set(id, 'rat-' + id);
        await tick(20);
        if (op.during) {
          op.during();
        }
        if (op.drop) {
          res.destroy();
          return;
        }
        res.statusCode = HttpStatus.CREATED;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ client_id: id, client_secret: 's-' + id,
          registration_access_token: 'rat-' + id,
          registration_client_uri: base + '/register/' + id }));
        return;
      }
      if (req.method === 'DELETE') {
        const id = String(req.url).split('/').pop() || '';
        op.deletes.push([id, req.headers.authorization]);
        if (op.deleteStatus === 204) {
          op.clients.delete(id);
        }
        res.statusCode = op.deleteStatus;
        res.end();
        return;
      }
      res.statusCode = HttpStatus.NOT_FOUND;
      res.end();
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve(null);
    });
  });
  log.debug("Leaving registrationPartner().");
  return Object.assign(op, { server: server,
    base: 'http://127.0.0.1:' + server.address().port });
}

async function registrations(t) {
  log.debug("Entering registrations().");
  const writeScope = require('../persistence/write_scope');
  const config = require('../common/config');
  const federation = require('../federation/federation');
  const actions = require('../admin-core/admin_actions');
  const intents = require('../persistence/remote_intents');
  const http = require('http');
  config.setOverride('federation.enabled', 'true');
  config.setOverride('federation.outboundAllowHttp', 'true');
  const op = await registrationPartner();
  // Whether a unit was open at each request that is not a read, and
  // whether the intent row was in a commit made before it: the committer
  // notes how many intents the store was handed at its last commit.
  const openAt = [];
  const durableAt = [];
  let committedIntents = 0;
  writeScope.setCommitter(function () {
    committedIntents = intents.list().length;
    return Promise.resolve({ failed: [], lost: [] });
  });
  const request = http.request;
  http.request = /** @type {any} */ (function (...args) {
    const o = args.filter(function (one) {
      return one && typeof one === 'object' && one.method;
    })[0] || {};
    if (o.method && o.method !== 'GET') {
      openAt.push(!!writeScope.current());
      durableAt.push(committedIntents > 0);
    }
    return request.apply(http, /** @type {any} */ (args));
  });
  const make = function (id) {
    federation.create({ fedId: id, fedRole: 'service-provider',
                        fedProtocol: 'oidc', fedPeer: op.base });
    const set = { fedDiscovery: 'TRUE', fedRegister: 'TRUE',
                  fedScope: 'openid', fedEnabled: 'TRUE' };
    Object.keys(set).forEach(function (field) {
      federation.update(id, { field: field, value: set[field] });
    });
    return id;
  };
  const register = function (id) {
    return actions.federationAction({ action: 'register-partner', id: id,
                                      base: 'http://127.0.0.1:1' });
  };

  const one = await asRequest('register', function () {
    return register(make('ra-one'));
  });
  t.check(durableAt[0] === true,
          'A. the intent was in a commit made before the partner was called',
          JSON.stringify(durableAt));
  t.check(one.value.ok && op.posts === 1 && openAt.join() === 'false' &&
          one.unit.state === 'open' && !intents.list().length &&
          federation.get('ra-one').fedClientId === 'c-1',
          'A. a registration is sent with no unit open, its client is on ' +
          'the relationship, and nothing is owed',
          JSON.stringify([one.value, openAt, one.unit.state,
                          intents.list()]));
  writeScope.end(one.unit, 'abort', 'the test');
  t.equal(federation.get('ra-one').fedClientId, 'c-1', 'A. a request that ' +
          'fails afterwards leaves the client both sides have');

  op.during = function () {
    federation.remove('ra-two');
  };
  const two = await asRequest('register', function () {
    return register(make('ra-two'));
  });
  op.during = null;
  writeScope.end(two.unit, 'commit');
  t.check(!two.value.ok && JSON.stringify(op.deletes) ===
            JSON.stringify([['c-2', 'Bearer rat-c-2']]) &&
          !op.clients.has('c-2') && !intents.list().length &&
          (compensations()[0] || {}).outcome === 'success',
          'A. a client that cannot be written here is deleted at the ' +
          'partner with the token it returned, and audited',
          JSON.stringify([two.value, op.deletes, intents.list()]));

  op.during = function () {
    federation.remove('ra-three');
  };
  op.deleteStatus = 503;
  const three = await asRequest('register', function () {
    return register(make('ra-three'));
  });
  op.during = null;
  writeScope.end(three.unit, 'commit');
  const owed = intents.list();
  op.deleteStatus = 204;
  const total = await later();
  t.check(owed.length === 1 && owed[0].secret === 'held' &&
          op.clients.has('c-3') === false && total.done === 1 &&
          !intents.list().length,
          'A. a deletion the partner could not take is owed, and the job ' +
          'makes it', JSON.stringify([owed, total]));

  op.drop = true;
  const four = await asRequest('register', function () {
    return register(make('ra-four'));
  });
  op.drop = false;
  writeScope.end(four.unit, 'commit');
  const given = compensations()[0] || {};
  t.check(!four.value.ok && given.outcome === 'error' &&
          given.errorCode === 'STS-STORE-0213' &&
          given.target === 'ra-four' && !intents.list().length,
          'A. a registration whose answer never came is given up with an ' +
          'audit row naming the relationship (STS-STORE-0213)',
          JSON.stringify([four.value, given]));

  const posts = op.posts;
  make('ra-five');
  const pair = await Promise.all([0, 1].map(function () {
    return asRequest('register', function () {
      return register('ra-five');
    });
  }));
  pair.forEach(function (each) {
    writeScope.end(each.unit, 'commit');
  });
  t.check(op.posts === posts + 1 && pair.every(function (each) {
    return each.value.ok;
  }) && federation.get('ra-five').fedClientId === 'c-' + op.posts,
          'A. two administrators registering one relationship at once make ' +
          'one client at the partner', JSON.stringify([op.posts - posts,
            pair.map(function (each) {
              return each.value;
            })]));
  http.request = request;
  op.server.close();
  log.debug("Leaving registrations().");
}

// --- B ---------------------------------------------------------------------

async function signalStreams(t) {
  log.debug("Entering signalStreams().");
  const writeScope = require('../persistence/write_scope');
  const federation = require('../federation/federation');
  const intents = require('../persistence/remote_intents');
  const module_ = require('../ssf/ssf_transmitters');
  const TX = 'https://tx.test';
  const tx = { streams: new Map(), posts: 0, status: 'enabled', open: [],
               // The store fails from the partner's act until the first
               // request that undoes it.
               breaks: false, lost: false, during: null };
  let failing = false;
  writeScope.setCommitter(function () {
    return Promise.resolve({ failed: failing ? ['the store is away'] : [],
                             lost: [] });
  });
  const answer = function (status, json) {
    return Promise.resolve({ ok: status < HttpStatus.MULTIPLE_CHOICES,
      status: status,
      body: Buffer.from(json ? JSON.stringify(json) : ''),
      why: status < HttpStatus.MULTIPLE_CHOICES ? ''
        : 'it answered ' + status });
  };
  const fedHttp = { fetchPublished: async function (url, opts) {
    const o = opts || {};
    const method = o.method || 'GET';
    const at = new URL(url);
    if (/ssf-configuration/.test(url)) {
      return answer(200, { issuer: TX, jwks_uri: TX + '/jwks',
        configuration_endpoint: TX + '/stream',
        status_endpoint: TX + '/status',
        delivery_methods_supported: ['urn:ietf:rfc:8935',
                                     'urn:ietf:rfc:8936'] });
    }
    if (at.pathname === '/token') {
      return answer(200, { access_token: 't', expires_in: 300 });
    }
    if (method !== 'GET') {
      tx.open.push(!!writeScope.current());
      await tick(5);
    }
    const undoing = failing;
    failing = tx.breaks && !undoing && method !== 'GET';
    const id = at.searchParams.get('stream_id') || '';
    const body = o.body ? JSON.parse(o.body) : null;
    if (at.pathname === '/status') {
      if (body) {
        tx.status = body.status;
      }
      return answer(200, { stream_id: id || body.stream_id,
                           status: tx.status });
    }
    if (method === 'POST') {
      tx.posts += 1;
      const made = Object.assign({}, body, { stream_id: 'x-' + tx.posts,
        aud: 'rx', delivery: { method: 'urn:ietf:rfc:8936',
                               endpoint_url: TX + '/poll' } });
      tx.streams.set(made.stream_id, made);
      if (tx.during) {
        await tx.during();
      }
      return tx.lost ? { ok: false, status: 0, kind: 'timeout',
                         body: Buffer.alloc(0), why: 'no answer' }
        : answer(201, made);
    }
    if (method === 'PUT') {
      tx.streams.set(body.stream_id, Object.assign({},
        tx.streams.get(body.stream_id), body));
      return answer(200, tx.streams.get(body.stream_id));
    }
    if (method === 'DELETE') {
      return answer(tx.streams.delete(id) ? 204 : 404, null);
    }
    return id ? answer(200, tx.streams.get(id))
      : answer(200, Array.from(tx.streams.values()));
  } };
  const transmitters = new module_.SsfTransmitters(Object.assign(
    module_.SsfTransmitters.defaultDeps(), { fedHttp: function () {
      return fedHttp;
    }, jwks: function () {
      return { ensure: function () {
        return Promise.resolve({ ok: true, jwks: { keys: [] }, why: '' });
      }, forget: function () {
        return true;
      } };
    } }));
  // The recovery runs the module's own instance; give it this partner too.
  intents.define('ssf.create-stream', kindOver(transmitters));
  intents.define('ssf.change-stream', kindOver(transmitters));
  intents.define('ssf.delete-stream', kindOver(transmitters));
  const make = function (id) {
    federation.create({ fedId: id, fedRole: 'service-provider',
                        fedProtocol: 'oidc', fedPeer: TX });
    const set = { fedEnabled: 'TRUE', fedSignalsEnabled: 'TRUE',
                  fedSignalsTokenUrl: TX + '/token',
                  fedSignalsClientId: 'rx', fedSignalsClientSecret: 'shh' };
    Object.keys(set).forEach(function (field) {
      federation.update(id, { field: field, value: set[field] });
    });
    return id;
  };
  const act = async function (action, id, over) {
    const done = await asRequest(action, function () {
      return transmitters.act(Object.assign({ action: action, id: id },
                                            over || {}), { actor: 'tester' });
    });
    if (done.unit.state === 'open') {
      writeScope.end(done.unit, 'commit');
    }
    failing = false;
    return done.value;
  };
  const held = function (id) {
    return (transmitters.view(federation.get(id)) || {}).streamId || '';
  };

  make('rs-one');
  const created = await act('signals-create-stream', 'rs-one');
  const paused = await act('signals-set-status', 'rs-one',
                           { status: 'paused' });
  const replaced = await act('signals-replace-stream', 'rs-one');
  const dropped = await act('signals-delete-stream', 'rs-one');
  t.check(created.ok && paused.ok && replaced.ok && dropped.ok &&
          tx.open.length >= 4 && tx.open.every(function (one) {
            return one === false;
          }) && !tx.streams.size && !held('rs-one') &&
          !intents.list().length,
          'B. a stream is created, paused, replaced and deleted with no ' +
          'unit open, and nothing is owed',
          JSON.stringify([created.errors, paused.errors, replaced.errors,
                          dropped.errors, tx.open, held('rs-one')]));

  tx.breaks = true;
  const unmade = await act('signals-create-stream', 'rs-one');
  t.check(!unmade.ok && tx.posts === 2 && !tx.streams.size && !held('rs-one') &&
          !intents.list().length,
          'B. a stream that could not be recorded here is deleted at the ' +
          'partner', JSON.stringify([unmade.errors,
            Array.from(tx.streams.keys()), intents.list()]));
  tx.breaks = false;
  tx.lost = true;
  const lost = await act('signals-create-stream', 'rs-one');
  tx.lost = false;
  t.check(!lost.ok && tx.posts === 3 && !tx.streams.size && !held('rs-one'),
          'B. and so is one whose answer never came, found by the ' +
          'reference in its description',
          JSON.stringify([lost.errors, Array.from(tx.streams.values())]));

  // THE RELATIONSHIP FORGOTTEN while the partner makes the stream (#2879's
  // marker, met by the checkpoint): nothing is kept here, and since the
  // forget took the credential, the intent gives the stream up on the audit
  // log for a person, which the answer says.
  make('rs-gone');
  tx.during = function () {
    tx.during = null;
    return transmitters.forget(federation.get('rs-gone'),
                               { actor: 'tester' });
  };
  const streamsBefore = tx.streams.size;
  const gone = await act('signals-create-stream', 'rs-gone');
  const givenUp = compensations()[0] || {};
  t.check(!gone.ok && !held('rs-gone') && !intents.list().length &&
          tx.streams.size === streamsBefore + 1 &&
          givenUp.errorCode === 'STS-STORE-0213' &&
          /remove it at the partner/.test(String(gone.errors)),
          'B. a relationship forgotten while the partner made its stream ' +
          'keeps nothing here, and the stream it could not delete is given ' +
          'up on the audit log, as the answer says',
          JSON.stringify([gone.errors, Array.from(tx.streams.keys()),
                          intents.list(), givenUp.errorCode]));
  tx.streams.clear();

  await act('signals-create-stream', 'rs-one');
  const status = tx.status = 'enabled';
  await act('signals-set-status', 'rs-one', { status: 'enabled' });
  // The intent of that creation, found again after the pause replaced
  // `lastChange`: a process stopped before the row's removal was stored.
  const inUse = held('rs-one');
  const ref = (/\(([^()]+)\)$/.exec(String((tx.streams.get(inUse) || {})
    .description)) || [])[1];
  const late = [];
  for (const data of [{ streamId: inUse }, {}]) {
    late.push(await transmitters.recoverStream({ id: ref, target: 'rs-one',
      kind: 'ssf.create-stream',
      data: Object.assign({ endpoint: TX + '/stream' }, data) }, ''));
  }
  t.check(ref && late.every(function (one) {
    return !!one.done;
  }) && tx.streams.has(inUse) && held('rs-one') === inUse,
          'B. a late recovery of a recorded creation leaves the stream in ' +
          'use alone', JSON.stringify([ref, late,
                                       Array.from(tx.streams.keys())]));
  tx.breaks = true;
  const unpaused = await act('signals-set-status', 'rs-one',
                             { status: 'paused' });
  t.check(!unpaused.ok && held('rs-one') && tx.status === status,
          'B. a pause that could not be recorded is put back',
          JSON.stringify([unpaused.errors, tx.status]));
  const before = held('rs-one');
  const undeleted = await act('signals-delete-stream', 'rs-one');
  tx.breaks = false;
  t.check(!undeleted.ok && before && !tx.streams.size && !held('rs-one'),
          'B. a deletion that could not be recorded is finished on both ' +
          'sides', JSON.stringify([undeleted.errors, before,
                                   held('rs-one')]));

  make('rs-two');
  const posts = tx.posts;
  const pair = await Promise.all([act('signals-create-stream', 'rs-two'),
                                  act('signals-create-stream', 'rs-two')]);
  t.check(tx.posts === posts + 1 && tx.streams.size === 1 &&
          pair.filter(function (one) {
            return one.ok;
          }).length === 1, 'B. two creates of one relationship\'s stream at ' +
          'once make one stream', JSON.stringify([tx.posts - posts,
            pair.map(function (one) {
              return one.errors;
            })]));
  writeScope.setCommitter(function () {
    return Promise.resolve({ failed: [], lost: [] });
  });
  log.debug("Leaving signalStreams().");
}

// The kind `ssf_transmitters.ts` declares, over this test's instance.
function kindOver(transmitters) {
  log.debug("Entering kindOver().");
  log.debug("Leaving kindOver().");
  return { lane: 'ssf.stream', title: 'a stream',
           recover: function (row, secret) {
             return transmitters.recoverStream(row, secret);
           } };
}

// --- C ---------------------------------------------------------------------

async function gnapFinish(t) {
  log.debug("Entering gnapFinish().");
  const writeScope = require('../persistence/write_scope');
  const { GnapGrants } = require('../gnap/gnap_grants');
  const grants = Object.create(GnapGrants.prototype);
  const sent = [];
  const grant = { id: 'g1', client: { identifier: 'app' }, saved: false,
                  grantEndpoint: 'https://as.test/gnap',
                  interaction: { serverNonce: 'S', finish: { method: 'push',
                    uri: 'https://client.test/cb', nonce: 'N',
                    hashMethod: 'sha-256' } } };
  grants.deps = Object.assign({}, GnapGrants.defaultDeps(), {
    monitor: { record: function () {} },
    transport: { pushFinish: function (uri, body) {
      sent.push({ uri: uri, ref: body.interact_ref, saved: grant.saved,
                  open: !!writeScope.current() });
      return Promise.resolve({ ok: true, status: HttpStatus.OK });
    } } });
  const approve = async function () {
    grant.saved = false;
    const finished = await grants.finishInteraction({}, grant);
    grant.saved = true;
    return finished;
  };
  const aborted = await asRequest('approve', approve);
  await tick(10);
  const early = sent.length;
  writeScope.end(aborted.unit, 'abort', 'the test');
  await tick(10);
  t.check(early === 0 && sent.length === 0, 'C. a push finish is not sent ' +
          'while the approval\'s unit is open, nor after it is rolled back',
          JSON.stringify(sent));
  const kept = await asRequest('approve', approve);
  writeScope.end(kept.unit, 'commit');
  await tick(10);
  t.check(sent.length === 1 && !sent[0].open && sent[0].saved &&
          sent[0].ref === grant.interaction.interactRef &&
          kept.value.pushed === null,
          'C. it is sent once the unit commits, and the page is not told ' +
          'whether it arrived', JSON.stringify([sent, kept.value]));
  await approve();
  await tick(10);
  t.check(sent.length === 2 && sent[1].saved, 'C. and with no unit, after ' +
          'the caller has saved the grant', JSON.stringify(sent));
  log.debug("Leaving gnapFinish().");
}

// --- D ---------------------------------------------------------------------

async function authzenCallback(t) {
  log.debug("Entering authzenCallback().");
  const writeScope = require('../persistence/write_scope');
  const { AccessRequests } = require('../authzen/authzen_access_request');
  const requests = new AccessRequests(AccessRequests.defaultDeps());
  const told = [];
  requests.notify = function (task) {
    told.push([task.id, !!writeScope.current()]);
    return Promise.resolve(true);
  };
  const task = function (id) {
    const now = Math.floor(Date.now() / 1000);
    return { id: id, status: 'pending', createdAt: now, keepUntil: now + 60,
             caller: { kind: 'entry', id: 'pep' }, subject: {}, resource: {},
             action: {}, steps: [], history: [] };
  };
  const aborted = await asRequest('decide', function () {
    return requests.finish(task('d-1'), 'denied', { actor: 'x', why: 'no' });
  });
  await tick(5);
  const early = told.length;
  writeScope.end(aborted.unit, 'abort', 'the test');
  await tick(5);
  t.check(early === 0 && told.length === 0, 'D. a decision\'s callback is ' +
          'not sent while the decision\'s unit is open, nor after it is ' +
          'rolled back', JSON.stringify(told));
  const kept = await asRequest('decide', function () {
    return requests.finish(task('d-2'), 'denied', { actor: 'x', why: 'no' });
  });
  writeScope.end(kept.unit, 'commit');
  await tick(5);
  t.equal(JSON.stringify(told), JSON.stringify([['d-2', false]]),
          'D. and is sent once when it commits');
  log.debug("Leaving authzenCallback().");
}

// --- E ---------------------------------------------------------------------

// A SET an operation raised, pushed once the operation committed, while the
// store refuses some OTHER pending write (the review of #2910).
async function ssfAfterCommit(t) {
  log.debug("Entering ssfAfterCommit().");
  const http = require('http');
  const writeScope = require('../persistence/write_scope');
  const config = require('../common/config');
  const ssf = require('../ssf/ssf');
  const streams = require('../ssf/ssf_streams');
  const person = 'ura-e-person';
  config.setOverride('ssf.pushAllowHttp', true);
  const jtis = [];
  const server = http.createServer(function (req, res) {
    let text = '';
    req.on('data', function (chunk) {
      text += chunk;
    });
    req.on('end', function () {
      jtis.push(JSON.parse(Buffer.from(text.split('.')[1], 'base64url')
        .toString('utf8')).jti);
      res.statusCode = HttpStatus.ACCEPTED;
      res.end();
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve(null);
    });
  });
  try {
    require('../ldap/ldap_server').createUser(person, { invent: false });
    const made = streams.createStream({
      delivery: { method: 'urn:ietf:rfc:8935', endpoint_url:
        'http://127.0.0.1:' + server.address().port + '/events' },
      events_requested: ['https://schemas.openid.net/secevent/risc/' +
                         'event-type/sessions-revoked'] },
    { issuer: 'https://sts.test', principal: 'ura-e-receiver',
      audience: 'https://receiver.test/ura-e' });
    writeScope.setCommitter(function () {
      return Promise.resolve({ failed: ['an unrelated row could not be ' +
                                        'written, for the test'], lost: [] });
    });
    const unit = writeScope.begin('an operation that raises a SET', null);
    await writeScope.run(unit, function () {
      return ssf.riscAction('emit', { type: 'sessions-revoked',
                                      account_id: person }, { raised: true });
    });
    writeScope.end(unit, 'commit', 'the test');
    for (let i = 0; i < 40 && !jtis.length; i += 1) {
      await tick(50);
    }
    const rec = streams.getStream(made.stream.stream_id);
    t.check(jtis.length === 1 && streams.queueOf(rec).length === 0,
            'E. a SET raised by an operation that committed is pushed, and ' +
            'leaves the queue, while the store refuses an unrelated write',
            JSON.stringify({ delivered: jtis.length,
                             queued: streams.queueOf(rec).length }));
  } finally {
    writeScope.setCommitter(function () {
      return Promise.resolve({ failed: [], lost: [] });
    });
    server.close();
  }
  log.debug("Leaving ssfAfterCommit().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const findings = [];
  const t = {
    check: function (ok, what, detail) {
      findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
      return !!ok;
    },
    equal: function (got, wanted, what) {
      return t.check(got === wanted, what, 'expected ' +
                     JSON.stringify(wanted) + ', got ' + JSON.stringify(got));
    }
  };
  require('../common/protocol_stack');
  for (const part of [registrations, signalStreams, gnapFinish,
                      authzenCallback, ssfAfterCommit]) {
    try {
      await part(t);
    } catch (e) {
      log.debug("Caught in childMain(): " + ((e && e.message) || e));
      t.check(false, part.name + ' ran to its end', (e && e.stack) || e);
    }
  }
  fs.writeFileSync(String(process.env[OUT]), JSON.stringify(findings));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-remote-acts-'));
  const out = path.join(dir, 'out.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' });
  env[OUT] = out;
  const result = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 300000 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  t.check(findings.length > 0, 'the child reported', 'exit ' +
          result.status + ' ' + String(result.stderr || '').slice(-1200));
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

if (require.main === module && process.env[OUT]) {
  childMain();
}

module.exports = {
  name: 'unit_remote_acts',
  describe: 'what this service changes at another party (#1590): a ' +
            'federation registration and a Shared Signals stream made ' +
            'between two units and undone there when they cannot be ' +
            'recorded here; a GNAP push finish and an AuthZEN callback ' +
            'sent after the commit',
  run: run
};
