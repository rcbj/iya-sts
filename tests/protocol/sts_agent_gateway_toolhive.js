// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_toolhive.js
//
// ===========================================================================
// TOOLHIVE IN FRONT OF THE TOOLS, AND THIS SERVICE BEHIND IT (#3028,
// section 19). The container is the project's own Virtual MCP Server image,
// unmodified; its configuration is tests/agent-gateways/toolhive.yaml, filled
// in here once for each tool server.
//
// The gateway is an ordinary OAuth2 client. It takes the worker's access
// token at its door, reads it against the realm's keys, and exchanges it
// (RFC 8693) for a token for the tool server behind it. It asks no AuthZEN
// decision point, so the tool servers ask the realm.
//
// 1. Only a token of this realm, addressed to the gateway, gets in.
// 2. The caller sees what the realm lets it see.
// 3. The tool gets the exchanged token: the tool server is its audience, and
//    the person, the worker with the gateway that stood in for it, the
//    worker's delegation and an execution session are in it. No other token
//    reaches a tool.
// 4. A tool the caller sees and may not call is not run.
// 5. A hold stops the next call and its release lets the one after through.
//    A revoked delegation stops the next call for good.
// 6. A tool that cannot ask the realm runs nothing.
// 7. A gateway the worker no longer lets act for it gets no token, so nothing
//    is called.
//
// It runs twice, with the gateway registered as an application and as an
// agent (agent_gateway_kit.js, `play()`).
//
// `local: true`. The realm is removed when the job passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const jobKit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const gateways = require('./agent_gateway_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_gateway_toolhive',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'toolhive';
const ROOT = chain.serviceBase();
// The port of each tool server's virtual server (toolhive.sh).
const PORTS = { docs: 4483, calendar: 4484 };
const job = jobKit.counter(log);
const w = {};

function client(token, server) {
  log.debug('Entering client(). ' + server);
  const at = new URL(gateways.gatewayUrl(NAME));
  at.port = String(PORTS[server]);
  at.pathname = '/mcp';
  log.debug('Leaving client().');
  return gateways.mcp(at.toString(),
                      token ? { Authorization: 'Bearer ' + token } : {});
}

// The worker's tokens, one for each tool server, for one person's sign-in,
// and an MCP session with each virtual server.
async function open() {
  log.debug('Entering open().');
  w.token = { docs: await w.realm.workerToken() };
  w.token.calendar = await w.realm.workerToken(w.token.docs.person);
  w.mcp = {};
  for (const server of Object.keys(PORTS)) {
    w.mcp[server] = client(w.token[server].value, server);
    // After another realm's configuration it starts again.
    await gateways.until('toolhive opens a session for ' + server, 60,
      async function () {
        const r = await w.mcp[server].open();
        if (r.status !== HttpStatus.OK) {
          throw new Error(r.status + ' ' + r.text.slice(0, 400));
        }
        return true;
      });
  }
  log.debug('Leaving open().');
}

async function setUp() {
  log.debug('Entering setUp().');
  await gateways.realm(ROOT, w, { tag: 'th', asks: true,
    // It sends its secret by HTTP Basic and by nothing else.
    gatewayFields: { oauthTokenEndpointAuthMethod: 'client_secret_basic' },
    // It reads RSA and elliptic-curve signatures.
    overrides: { 'keys.signingAlgorithms': 'RS256,ES256' } });
  gateways.place(NAME, 'ca.pem', await serviceTrust.serviceRoot(ROOT));
  const metadata = w.realm.metadata;
  for (const server of Object.keys(PORTS)) {
    gateways.place(NAME, server + '.yaml', gateways.template('toolhive.yaml', {
      SERVER: server, TOOLS_URL: w.tools.url(server),
      ISSUER: metadata.issuer, TOKEN_ENDPOINT: metadata.token_endpoint,
      CLIENT: w.realm.clients.gateway, GATEWAY_AUDIENCE: w.realm.audience,
      AUDIENCE: w.realm.server(server).audience, SCOPE: 'agw.' + server }));
  }
  gateways.start(NAME, { SSL_CERT_FILE: '/gateway/ca.pem',
    TOOLHIVE_REALM_SECRET: w.realm.secrets[w.realm.clients.gateway] });
  for (const server of Object.keys(PORTS)) {
    await gateways.until('toolhive answers for ' + server, 90,
      async function () {
        return (await client('', server).request('ping')).status ===
          HttpStatus.UNAUTHORIZED;
      });
  }
  await open();
  log.debug('Leaving setUp().');
}

async function doors() {
  log.debug('Entering doors().');
  const good = w.token.docs.value;
  const other = await w.realm.exchangeAsGateway(good, 'docs');
  const before = w.tools.seen.length;
  for (const one of [['no token', ''],
    ['a token somebody changed', good.slice(0, -8) + 'AAAAAAAA'],
    ['a token addressed to a tool server', other]]) {
    const mcp = client(one[1], 'docs');
    const opened = await mcp.open();
    const called = await mcp.call('docs-search');
    job.check('1. ' + one[0] + ' does not get in', function () {
      assert.strictEqual(opened.status, HttpStatus.UNAUTHORIZED,
                         opened.text.slice(0, 300));
      assert.strictEqual(called.status, HttpStatus.UNAUTHORIZED,
                         called.text.slice(0, 300));
      assert.strictEqual(w.tools.seen.length, before);
    });
  }
  log.debug('Leaving doors().');
}

async function refused(what, name) {
  log.debug('Entering refused(). ' + what);
  const before = w.tools.ran.length;
  const r = await w.mcp[name.split('-')[0]].call(name);
  job.check(what, function () {
    assert.ok(!r.ok, r.status + ' ' + r.text.slice(0, 300));
    assert.strictEqual(w.tools.ran.length, before, 'the tool ran');
  });
  log.debug('Leaving refused().');
}

async function runs(what, name) {
  log.debug('Entering runs(). ' + what);
  const server = name.split('-')[0];
  const before = w.tools.ran.length;
  const r = await w.mcp[server].call(name, { text: 'hello' });
  const inbound = await w.realm.introspect(w.token[server].value);
  job.check(what, function () {
    assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 600));
    assert.strictEqual(w.tools.ran.length, before + 1);
    assert.strictEqual(w.tools.ran[before].tool, name.split('-')[1]);
    gateways.carries(w.realm, w.tools.ran[before], inbound);
  });
  log.debug('Leaving runs().');
}

async function seeing() {
  log.debug('Entering seeing().');
  const names = [];
  for (const server of Object.keys(PORTS)) {
    const listed = await w.mcp[server].list();
    names.push(listed.names.join(' ') || listed.text.slice(0, 600));
  }
  job.check('2. the caller sees what the realm lets it see', function () {
    assert.deepStrictEqual(names, ['docs-publish docs-search',
                                   'calendar-book']);
    assert.strictEqual(w.tools.ran.length, 0);
  });
  await runs('3. a permitted tool gets the exchanged token', 'docs-search');
  await runs('3. and the other server\'s gets another', 'calendar-book');
  await refused('4. a tool the caller saw is not run when the realm says no',
                'docs-publish');
  await refused('4. nor is one it was not shown', 'docs-purge');
  await refused('4. nor is one there is not', 'docs-nothing');
  await runs('3. a second call goes through', 'docs-search');
  const held = await gateways.sessions(w.realm, w.tools.ran);
  job.check('3. the calls to a tool server stay in one execution session',
    function () {
      assert.strictEqual(held, 2);
    });
  log.debug('Leaving seeing().');
}

async function stopped() {
  log.debug('Entering stopped().');
  w.tools.unreachable(true);
  await refused('6. a tool that cannot ask the realm runs nothing',
                'docs-search');
  w.tools.unreachable(false);
  const hold = await jobKit.hold(w.realm.base, w.realm.dn,
                                 w.realm.agents.worker.host);
  await refused('5. a hold stops the next call', 'docs-search');
  await jobKit.admin(w.realm.base, '/agent-holds/restore',
                     { holdId: hold });
  await runs('5. released, the next call goes through', 'docs-search');
  await jobKit.admin(w.realm.base, '/agent-delegations/revoke',
                     { id: w.realm.agents.worker.delegation });
  await refused('5. a revoked delegation stops the next call',
                'docs-search');
  log.debug('Leaving stopped().');
}

// The gateway holds its client and its secret still. What lets it act for the
// worker is the worker's application naming it or, where the gateway is an
// agent, the worker's delegation to it.
async function unnamed() {
  log.debug('Entering unnamed().');
  await w.realm.delegate();
  await open();
  await runs('7. a new delegation is good again', 'docs-search');
  await w.realm.disown();
  const calls = w.tools.seen.length;
  await refused('7. a gateway the worker no longer lets act for it gets ' +
    'no token', 'docs-search');
  job.check('7. and the tool server is not asked', function () {
    assert.strictEqual(w.tools.seen.length, calls);
  });
  log.debug('Leaving unnamed().');
}

gateways.play(NAME, log, w, async function () {
  job.checks = 0;
  await setUp();
  await doors();
  await seeing();
  const first = w.token;
  await stopped();
  await unnamed();
  job.check('3. no other token and no secret reached a tool', function () {
    gateways.kept(w.tools, { 'the person\'s token': first.docs.person,
      'the worker\'s token': first.docs.value,
      'the worker\'s token for the other server': first.calendar.value,
      'the person\'s second token': w.token.docs.person,
      'the worker\'s second token': w.token.docs.value,
      'the gateway\'s secret': w.realm.secrets[w.realm.clients.gateway] });
  });
  assert.ok(job.checks >= 18, 'only ' + job.checks + ' checks ran');
  return job.checks;
});
