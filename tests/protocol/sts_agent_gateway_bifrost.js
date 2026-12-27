// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_bifrost.js
//
// ===========================================================================
// BIFROST IN FRONT OF THE TOOLS, AND THIS SERVICE BEHIND IT (#3028, section
// 19). The container is the project's own image, unmodified; its
// configuration is tests/agent-gateways/bifrost.json, filled in here.
//
// WHAT IT CAN DO SHAPES THE JOB. The open-source edition exchanges no token
// (its `token_exchange` needs the enterprise edition) and does not take this
// realm's token at its own door: a caller presents a virtual key. What it
// does is send the person to the realm, once for each tool server, and hold
// the access token the realm issued to IT, an agent the person delegated to.
// So the chain a tool sees has one agent in it, the gateway. It asks no
// policy decision point either, so the tool servers ask the realm.
//
// 1. Nobody without the virtual key gets in, and nobody manages it without
//    its password.
// 2. A tool server is good only after the person signed in for it at the
//    realm. The gateway asks for no refresh token and gets none.
// 3. What a caller sees and what it may call are two answers of the realm's.
// 4. The tool gets the token issued for it, with the person and the gateway
//    in it. The virtual key and the client's secret reach no tool.
// 5. A denied tool does not run.
// 6. A hold stops the next call; a revoked delegation stops it for good, and
//    the person can sign in for no new token.
// 7. Where the realm cannot be asked, nothing runs.
//
// `local: true`. The realm is removed when the job passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const jobKit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const gateways = require('./agent_gateway_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_gateway_bifrost',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'bifrost';
const ROOT = chain.serviceBase();
const job = jobKit.counter(log);
const w = {};

function secret() {
  log.debug('Entering secret().');
  log.debug('Leaving secret().');
  return crypto.randomBytes(24).toString('hex');
}

// Bifrost's own management API.
function manage(method, path, body, headers) {
  log.debug('Entering manage(). ' + path);
  log.debug('Leaving manage().');
  return jobKit.call(method, gateways.gatewayUrl(NAME) + path, body,
    headers || { Authorization: 'Basic ' +
      Buffer.from('admin:' + w.password).toString('base64') });
}

async function managed(method, path, body) {
  log.debug('Entering managed(). ' + path);
  const r = await manage(method, path, body);
  assert.strictEqual(r.status, HttpStatus.OK, path + ': ' + r.status + ' ' +
    r.text.slice(0, 400));
  log.debug('Leaving managed().');
  return r.json;
}

async function setUp() {
  log.debug('Entering setUp().');
  w.password = secret();
  w.key = 'sk-bf-' + secret();
  await gateways.realm(ROOT, w, { tag: 'bf', direct: true, asks: true,
    byAddress: true, gatewayFields: {
      oauthRedirectUri: [gateways.gatewayUrl(NAME) + '/api/oauth/callback'],
      oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] } });
  gateways.place(NAME, 'ca.pem', await serviceTrust.serviceRoot(ROOT));
  // The same realm, and a token endpoint where nothing answers.
  const away = new URL(w.realm.metadata.token_endpoint);
  away.port = '9';
  gateways.place(NAME, 'config.json', gateways.template('bifrost.json', {
    GATEWAY_URL: gateways.gatewayUrl(NAME),
    // The two hosts inside this network that its OAuth client may dial.
    TOOLS_HOST: gateways.here(), REALM_HOST: new URL(ROOT).hostname,
    CLIENT_ID: w.realm.clients.gateway,
    AUTHORIZE_URL: w.realm.metadata.authorization_endpoint,
    OFFLINE_TOKEN_URL: away.toString(),
    DOCS_URL: w.tools.url('docs'), CALENDAR_URL: w.tools.url('calendar') }));
  gateways.start(NAME, {
    GATEWAY_CONFIG: '/app/data/config.json',
    GATEWAY_STATE: '/app/data',
    SSL_CERT_FILE: '/gateway/ca.pem',
    BIFROST_ENCRYPTION_KEY: secret(),
    BIFROST_ADMIN_USERNAME: 'admin',
    BIFROST_ADMIN_PASSWORD: w.password,
    BIFROST_VIRTUAL_KEY: w.key,
    BIFROST_CLIENT_SECRET: w.realm.secrets[w.realm.clients.gateway] });
  await gateways.until('bifrost answers with its configuration', 180,
    async function () {
      const r = await manage('GET', '/api/mcp/clients');
      return r.status === HttpStatus.OK && r.json.count === 3;
    });
  w.mcp = gateways.mcp(gateways.gatewayUrl(NAME) + '/mcp',
                       { 'x-bf-vk': w.key });
  log.debug('Leaving setUp().');
}

async function doors() {
  log.debug('Entering doors().');
  for (const one of [['no key', {}],
    ['a key it did not make', { 'x-bf-vk': 'sk-bf-' + secret() }]]) {
    const mcp = gateways.mcp(gateways.gatewayUrl(NAME) + '/mcp', one[1]);
    await mcp.open();
    const listed = await mcp.list();
    job.check('1. ' + one[0] + ' is shown nothing', function () {
      assert.deepStrictEqual(listed.names, [], listed.text.slice(0, 300));
    });
  }
  const r = await manage('GET', '/api/mcp/clients', undefined, {});
  job.check('1. and nobody manages it without its password', function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED);
  });
  log.debug('Leaving doors().');
}

// The administrator's one sign-in for a tool server, which Bifrost checks
// and then drops.
async function verify(server) {
  log.debug('Entering verify(). ' + server);
  const begun = await managed('POST', '/api/mcp/client/' + server +
    '/initiate-verification', {});
  const asked = new URL(begun.authorize_url);
  job.check('2. it asks the realm for a token for ' + server + ' alone, ' +
    'with PKCE and for no refresh token', function () {
    assert.strictEqual(asked.searchParams.get('resource'),
                       w.realm.server(server).audience);
    assert.strictEqual(asked.searchParams.get('code_challenge_method'),
                       'S256');
    assert.strictEqual(asked.searchParams.get('scope'), 'agw.' + server);
  });
  await w.realm.visit(begun.authorize_url);
  await gateways.until('the sign-in for ' + server + ' arrived', 30,
    async function () {
      return (await managed('GET', begun.status_url)).status ===
        'authorized';
    });
  await managed('POST', begun.complete_url, {});
  log.debug('Leaving verify().');
}

// The person's own sign-in, from the link the gateway gives a caller.
async function connect(server) {
  log.debug('Entering connect(). ' + server);
  const r = await w.mcp.call(server + '-connect');
  const flow = (/[?&]flow=([A-Za-z0-9_-]+)/.exec(r.text) || [])[1];
  assert.ok(flow, 'no sign-in link: ' + r.text.slice(0, 600));
  const begun = await managed('GET', '/api/oauth/per-user/flows/' + flow +
    '/start');
  const landed = await w.realm.visit(begun.authorize_url);
  log.debug('Leaving connect().');
  return landed;
}

async function refused(what, name) {
  log.debug('Entering refused(). ' + what);
  const before = w.tools.ran.length;
  const r = await w.mcp.call(name);
  job.check(what, function () {
    assert.ok(!r.ok, r.status + ' ' + r.text.slice(0, 300));
    assert.strictEqual(w.tools.ran.length, before, 'the tool ran');
  });
  log.debug('Leaving refused().');
}

async function runs(what, name) {
  log.debug('Entering runs(). ' + what);
  const before = w.tools.ran.length;
  const r = await w.mcp.call(name, { text: 'hello' });
  job.check(what, function () {
    assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 400));
    assert.strictEqual(w.tools.ran.length, before + 1);
    assert.strictEqual(w.tools.ran[before].tool, name.split('-')[1]);
    gateways.carries(w.realm, w.tools.ran[before], null);
  });
  log.debug('Leaving runs().');
}

// The person signs in at the realm, and the gateway cannot fetch the token.
async function offline() {
  log.debug('Entering offline().');
  const begun = await managed('POST', '/api/mcp/client/offline/' +
    'initiate-verification', {});
  const landed = await w.realm.visit(begun.authorize_url);
  const status = await managed('GET', begun.status_url);
  const seen = w.tools.seen.length;
  const r = await w.mcp.call('offline-search');
  job.check('7. a gateway that cannot reach the realm gets no token and ' +
    'calls nothing', function () {
    assert.ok(landed.callback.searchParams.get('code'),
              landed.callback.search);
    assert.notStrictEqual(status.status, 'authorized');
    assert.ok(!r.ok, r.text.slice(0, 300));
    assert.ok(w.tools.seen.slice(seen).every(function (row) {
      return row.why === 'no-token';
    }), 'the tool server was given something');
  });
  log.debug('Leaving offline().');
}

async function using() {
  log.debug('Entering using().');
  await verify('docs');
  await verify('calendar');
  await w.mcp.open();
  const before = await w.mcp.list();
  job.check('2. verified, a caller still has to sign in', function () {
    assert.deepStrictEqual(before.names, ['calendar-connect',
      'docs-connect'], before.text.slice(0, 600));
  });
  await connect('docs');
  await connect('calendar');
  const after = await w.mcp.list();
  job.check('3. the caller sees what the realm lets the gateway see for ' +
    'that person', function () {
    assert.deepStrictEqual(after.names, ['calendar-book', 'docs-publish',
      'docs-search'], after.text.slice(0, 600));
  });
  await runs('4. a permitted tool gets the token issued for it',
             'docs-search');
  await runs('4. and the other server\'s gets another', 'calendar-book');
  await refused('5. a tool the caller saw is not run when the realm says no',
                'docs-publish');
  await refused('5. nor is one it was not shown', 'docs-purge');
  log.debug('Leaving using().');
}

async function stopped() {
  log.debug('Entering stopped().');
  // Both tool servers were called, one of them at least twice.
  await runs('4. a second call goes through', 'docs-search');
  const held = await gateways.sessions(w.realm, w.tools.ran);
  job.check('4. the calls to a tool server stay in one execution session',
    function () {
      assert.strictEqual(held, 2);
    });
  const hold = await jobKit.hold(w.realm.base, w.realm.dn,
                                 w.realm.agents.gateway.host);
  await refused('6. a hold stops the next call', 'docs-search');
  await jobKit.admin(w.realm.base, '/agent-holds/restore',
                     { holdId: hold });
  w.tools.unreachable(true);
  await refused('7. a tool that cannot ask the realm runs nothing',
                'calendar-book');
  w.tools.unreachable(false);
  await jobKit.admin(w.realm.base, '/agent-delegations/revoke',
                     { id: w.realm.agents.gateway.delegation });
  await refused('6. a revoked delegation stops the next call',
                'calendar-book');
  log.debug('Leaving stopped().');
}

gateways.play(NAME, log, w, async function () {
  await setUp();
  await doors();
  await using();
  await offline();
  await stopped();
  job.check('4. neither the key nor a secret reached a tool', function () {
    gateways.kept(w.tools, { 'the virtual key': w.key,
      'the administrator\'s password': w.password,
      'the gateway\'s secret': w.realm.secrets[w.realm.clients.gateway] });
  });
  assert.ok(job.checks >= 18, 'only ' + job.checks + ' checks ran');
  return job.checks;
});
