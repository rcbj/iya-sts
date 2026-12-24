// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_svid.js
//
// ===========================================================================
// AN AGENT'S WORKLOAD IDENTITY AT A TOKEN EXCHANGE (#3028, section 5).
//
// Registration entries are made through /admin-api, JWT-SVIDs are fetched
// from the Workload API over gRPC, and each is sent as the `actor_token` of
// an RFC 8693 exchange by an agent that authenticated as its own client.
//
// 1. The SVID of a SPIFFE ID bound to the agent is accepted, and audited.
// 2. The same SVID from an agent it is not bound to is refused, and so is
//    one bound to nobody.
// 3. An expired SVID, an altered one and one for another audience are.
// 4. A valid SVID and no delegation is issued nothing.
// 5. A suspended and then a revoked credential refuses an SVID that has not
//    expired.
//
// The default realm, because that is where the Workload API's socket is. Not
// in product, where the TCP port is not served or needs another selector.
// `local: true`.
// ===========================================================================

const assert = require('assert');
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const facts = require('./service_facts.js');
const { declineToRun } = require('./expectation.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_svid',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = chain.serviceBase();
const API = BASE + '/admin-api';
const JWT = exchangeKit.TYPE + 'jwt';
const SHORT_S = 5;
const job = kit.counter(log);
const entries = [];

async function svid(place, id, audience) {
  log.debug('Entering svid(). ' + id);
  let last = null;
  // The Workload API may be another node's, which reads the entry when the
  // store reaches it.
  for (let i = 0; i < 40; i += 1) {
    last = await new Promise(function (resolve) {
      const client = new place.Service(place.target,
        grpc.credentials.createInsecure(),
        { 'grpc.use_local_subchannel_pool': 1 });
      const metadata = new grpc.Metadata();
      metadata.set('workload.spiffe.io', 'true');
      client.FetchJWTSVID({ audience: [audience], spiffe_id: id }, metadata,
        { deadline: Date.now() + 10000 }, function (error, value) {
          client.close();
          resolve({ error: error, value: value });
        });
    });
    const got = !last.error && (last.value.svids || [])[0];
    if (got) {
      log.debug('Leaving svid().');
      return got.svid;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
  }
  log.debug('Leaving svid(). None.');
  return assert.fail('no JWT-SVID for ' + id + ': ' +
    (last.error && last.error.details));
}

async function register(place, id, ttl) {
  log.debug('Entering register(). ' + id);
  const made = await kit.call('POST', API + '/spiffe/entries/create', {
    spiffeId: id, selectors: place.selectors, jwtSvidTtl: ttl });
  assert.ok(made.status === HttpStatus.OK && made.json.id,
    made.text.slice(0, 300));
  entries.push(made.json.id);
  log.debug('Leaving register().');
}

async function bind(agent, id) {
  log.debug('Entering bind().');
  const held = await kit.admin(BASE, '/agents/issueCredential', {
    id: agent.id, kind: 'spiffe', ref: id });
  log.debug('Leaving bind().');
  return held.agent.credentials.filter(function (one) {
    return one.ref === id;
  })[0].id;
}

function denied(r) {
  log.debug('Entering denied().');
  log.debug('Leaving denied().');
  return r.status === HttpStatus.BAD_REQUEST &&
    r.json.error === 'invalid_grant' && !r.json.access_token;
}

async function audited(action, target) {
  log.debug('Entering audited(). ' + action);
  const r = await kit.call('GET', API + '/audit?per=200&action=' + action);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving audited().');
  return (r.json.rows || r.json.events || []).filter(function (row) {
    return row.target === target;
  });
}

async function walk(place) {
  log.debug('Entering walk().');
  const w = await exchangeKit.world(BASE);
  const root = place.trust + '/sts-test/agent/' + w.stamp;
  const ids = { a: root + '/a', b: root + '/b', none: root + '/none',
    short: root + '/short', alone: root + '/alone' };
  for (const name of Object.keys(ids)) {
    await register(place, ids[name], name === 'short' ? SHORT_S : 600);
  }
  const a = await w.agent('a');
  const b = await w.agent('b');
  const alone = await w.agent('alone', true);
  const credential = await bind(a, ids.a);
  await bind(a, ids.short);
  await bind(b, ids.b);
  await bind(alone, ids.alone);
  const here = BASE + '/oauth2/token';
  const tokens = {};
  for (const name of Object.keys(ids)) {
    tokens[name] = await svid(place, ids[name], here);
  }
  const shortBy = Date.now();
  const ask = async function (agent, actor) {
    return w.exchange(agent.client, await w.signIn(), { actor_token: actor,
      actor_token_type: JWT });
  };
  const own = await ask(a, tokens.a);
  const rows = await audited('agent.workload', a.urn);
  job.check('1. the agent\'s own workload is accepted and audited',
    function () {
      assert.ok(exchangeKit.issued(own), own.text.slice(0, 300));
      assert.ok(rows.length === 1 &&
        JSON.stringify(rows[0]).indexOf(ids.a) >= 0, JSON.stringify(rows));
    });
  for (const row of [['another agent\'s', tokens.b],
    ['nobody\'s', tokens.none]]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0375', function () {
      return ask(a, row[1]);
    }, denied);
    job.check('2. ' + row[0] + ' workload is refused', function () {});
  }
  await new Promise(function (resolve) {
    setTimeout(resolve, Math.max(0,
      shortBy + (SHORT_S + 2) * 1000 - Date.now()));
  });
  const parts = tokens.a.split('.');
  const mark = parts[2][0] === 'A' ? 'B' : 'A';
  const bad = [['an expired SVID', tokens.short],
    ['an altered SVID', parts[0] + '.' + parts[1] + '.' + mark +
      parts[2].slice(1)],
    ['an SVID for another audience',
      await svid(place, ids.a, 'https://elsewhere.example')]];
  for (const row of bad) {
    await kit.refusedAs(BASE, 'STS-AGENT-0374', function () {
      return ask(a, row[1]);
    }, denied);
    job.check('3. ' + row[0] + ' is refused', function () {});
  }
  await kit.refusedAs(BASE, 'STS-AGENT-0105', function () {
    return ask(alone, tokens.alone);
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.json.access_token;
  });
  job.check('4. a valid SVID with no delegation is issued nothing',
    function () {});
  for (const action of ['suspendCredential', 'revokeCredential']) {
    await kit.admin(BASE, '/agents/' + action, { id: a.id,
      credential: credential });
    await kit.refusedAs(BASE, 'STS-AGENT-0375', function () {
      return ask(a, tokens.a);
    }, denied);
    job.check('5. after ' + action + ' its unexpired SVID is refused',
      function () {});
  }
  const plain = await w.exchange(a.client, await w.signIn());
  job.check('5. and the agent\'s client still exchanges without one',
    function () {
      assert.ok(exchangeKit.issued(plain), plain.text.slice(0, 300));
    });
  log.debug('Leaving walk().');
}

async function main() {
  log.debug('Entering main().');
  const settings = await facts.settings(API);
  const port = Number(settings['spiffe.workloadPort']);
  if (await facts.isProduct(API) || settings['spiffe.enabled'] !== true ||
      !(port > 0) || process.env.STS_SPIFFE_WORKLOAD_URL ||
      String(process.env.STS_TEST_UNPUBLISHED || '').split(',')
        .indexOf('spiffe') >= 0) {
    declineToRun(log, 'this deployment does not serve the default realm\'s ' +
      'Workload API to this job over TCP.');
    log.debug('Leaving main(). Skipped.');
    return;
  }
  const definition = grpc.loadPackageDefinition(protoLoader.loadSync(
    'workloadapi.proto', { keepCase: true, longs: String, enums: String,
      defaults: true, oneofs: true,
      includeDirs: [path.join(__dirname, '..', '..', 'spiffe', 'protos')] }));
  const place = { Service: definition.SpiffeWorkloadAPI,
    target: new URL(BASE).hostname + ':' + port,
    trust: 'spiffe://' + settings['spiffe.trustDomain'],
    selectors: 'transport:tcp, endpoint:' + settings['spiffe.grpcHost'] +
      ':' + port };
  try {
    await kit.classified(BASE, function () {
      return walk(place);
    });
  } finally {
    for (const id of entries) {
      await kit.call('POST', API + '/spiffe/entries/delete', { entry: id });
    }
  }
  assert.ok(job.checks >= 10, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
