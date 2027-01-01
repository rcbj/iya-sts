// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_litellm.js
//
// ===========================================================================
// LITELLM IN FRONT OF ONE TOOL SERVER, AND THIS SERVICE BEHIND IT (#3028).
// The container is the project's own image, unmodified. The guardrail
// (tests/agent-gateways/litellm_authzen.py) asks this realm before a tool
// is called, and exchanges the caller's token only after a plain yes.
//
// THE REALM IS THREE APPLICATIONS: the agent (the client the person signs
// in at), the gateway (the audience, the exchange credential and the
// certificate) and the one service. `pay` is consequential. An exchange
// that names it waits, the person approves that one payment in the portal,
// and a second call with the same token does not pay again. A hold, a
// suspension or a revoked delegation stops the next call. Cut off from the
// realm, LiteLLM runs nothing, including a token it already exchanged.
//
// Its database is postgres on the stack's private bridge and asks for no
// password, so none is written down. The image's process is root, and the
// gateway directory is that group. The same exchange the end-to-end adapter
// writes is the configuration here.
//
// `local: true`. The realm is removed when the job passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const jobKit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const gateways = require('./agent_gateway_kit.js');
const portalSignin = require('./portal_signin.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_gateway_litellm',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'litellm';
const ROOT = chain.serviceBase();
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
const job = jobKit.counter(log);
const w = {};

function masterKey() {
  log.debug('Entering masterKey().');
  log.debug('Leaving masterKey().');
  return 'sk-' + crypto.randomBytes(24).toString('hex');
}

// The same exchange the end-to-end adapter writes, for this one server.
function configuration() {
  log.debug('Entering configuration().');
  const docs = w.realm.server('docs');
  const out = { model_list: [],
    general_settings: { master_key: 'os.environ/LITELLM_MASTER_KEY',
      database_url: 'os.environ/DATABASE_URL' },
    mcp_servers: { docs: { url: w.tools.url('docs'), transport: 'http',
      auth_type: 'oauth2_token_exchange',
      token_exchange_endpoint: w.realm.metadata.token_endpoint,
      client_id: w.realm.clients.gateway,
      client_secret: 'os.environ/IYA_GATEWAY_CLIENT_SECRET',
      token_endpoint_auth_method: 'client_secret_post',
      audience: docs.audience, scopes: w.realm.scopes.slice(),
      subject_token_type: ACCESS, allow_all_keys: true } },
    guardrails: [{ guardrail_name: 'iya-authzen', litellm_params: {
      guardrail: 'litellm_authzen.IyaAuthzen', mode: 'pre_mcp_call',
      default_on: true } }] };
  log.debug('Leaving configuration().');
  return out;
}

function environment(extra) {
  log.debug('Entering environment().');
  const database = process.env.LITELLM_DATABASE_URL || '';
  assert.ok(database && !/['\n]/.test(database),
    'LITELLM_DATABASE_URL is missing or cannot be quoted');
  const tools = {};
  w.realm.server('docs').tools.forEach(function (tool) {
    tools['docs/' + tool.name] = { resource: w.realm.resource(tool.name),
                                    action: tool.operation };
  });
  log.debug('Leaving environment().');
  return Object.assign({
    LITELLM_MASTER_KEY: w.master,
    DATABASE_URL: database,
    PYTHONPATH: '/gateway',
    SSL_CERT_FILE: '/gateway/ca.pem',
    IYA_GATEWAY_CLIENT_SECRET: w.realm.secrets[w.realm.clients.gateway],
    IYA_AUTHZEN_URL: w.realm.metadata.issuer + '/access/v1/evaluation',
    IYA_ISSUER: w.realm.metadata.issuer,
    IYA_JWKS_URI: w.realm.metadata.jwks_uri,
    IYA_AUDIENCE: w.realm.audience,
    IYA_APPLICATION: w.realm.clients.gateway,
    IYA_PEP_CERT: '/gateway/pep.crt',
    IYA_PEP_KEY: '/gateway/pep.key',
    IYA_CA: '/gateway/ca.pem',
    IYA_TOOLS: JSON.stringify(tools) }, extra || {});
}

// A new master each start, so a process still on the last configuration
// refuses the probe and the one that read this file accepts it.
async function ready(what) {
  log.debug('Entering ready(). ' + what);
  const key = await gateways.until(what, 240, async function () {
    const r = await jobKit.call('POST', gateways.gatewayUrl(NAME) +
      '/key/generate', { key_alias: 'k-' + jobKit.stamp() },
    { Authorization: 'Bearer ' + w.master });
    return r.status === HttpStatus.OK && r.json.key ? r.json.key : '';
  });
  log.debug('Leaving ready().');
  return key;
}

async function restart(extra) {
  log.debug('Entering restart().');
  w.master = masterKey();
  gateways.start(NAME, environment(extra));
  await ready('litellm answers again');
  log.debug('Leaving restart().');
}

function client(token) {
  log.debug('Entering client().');
  log.debug('Leaving client().');
  return gateways.mcp(gateways.gatewayUrl(NAME) + '/docs/mcp', {
    Authorization: 'Bearer ' + token,
    'x-litellm-api-key': 'Bearer ' + w.key });
}

function calls() {
  log.debug('Entering calls().');
  log.debug('Leaving calls().');
  return w.tools.seen.filter(function (row) {
    return row.rpc === 'tools/call';
  }).length;
}

function payments() {
  log.debug('Entering payments().');
  log.debug('Leaving payments().');
  return w.tools.ran.filter(function (row) {
    return row.tool === 'pay';
  }).length;
}

// The name LiteLLM listed for one tool of the server.
function toolCalled(base) {
  log.debug('Entering toolCalled(). ' + base);
  const names = w.names;
  let found = base;
  if (names.indexOf(base) < 0) {
    const matches = names.filter(function (one) {
      return one === 'docs-' + base ||
        one.slice(-(base.length + 1)) === '-' + base;
    });
    assert.strictEqual(matches.length, 1, 'no one ' + base + ' in ' +
      names.join(','));
    found = matches[0];
  }
  log.debug('Leaving toolCalled(). ' + found);
  return found;
}

// The tool's token is for the server, and names the gateway then the
// worker. The person's sign-in client is that worker, so it is not a
// further party. Neither token the gateway was called with is the one
// the tool sees.
function carried(call, inbound, shown) {
  log.debug('Entering carried().');
  const claims = call.claims;
  const text = JSON.stringify(claims);
  assert.deepStrictEqual([].concat(claims.aud),
    [w.realm.server('docs').audience], text);
  assert.deepStrictEqual(gateways.actors(claims), [w.realm.named,
    w.realm.agents.worker.urn], text);
  assert.strictEqual(claims.relationshipId, w.realm.acting.delegation,
                     text);
  assert.ok(claims.sessionId, 'the tool\'s token names no session: ' +
    text);
  assert.strictEqual(claims.sub, inbound.sub, text);
  assert.strictEqual(inbound.relationshipId,
                     w.realm.agents.worker.delegation);
  const rows = w.tools.seen.filter(function (row) {
    return row.rpc === 'tools/call' && !row.why;
  });
  const header = String(((rows[rows.length - 1] || {}).headers || {})
    .authorization || '');
  [shown, w.worker.person].forEach(function (token) {
    assert.ok(header.indexOf(token) < 0,
              'a token the gateway was called with reached the tool');
  });
  log.debug('Leaving carried().');
}

async function setUp() {
  log.debug('Entering setUp().');
  await gateways.realm(ROOT, w, { tag: 'll', threeApplications: true,
    overrides: { 'keys.signingAlgorithms': 'RS256,ES384' } });
  job.check('the realm is the agent, the gateway and the service',
    function () {
      const ids = w.realm.applications.slice().sort();
      assert.strictEqual(ids.length, 3, ids.join(','));
      ids.forEach(function (one) {
        assert.ok(one.indexOf('-pep-') < 0 && one.indexOf('-api-') < 0 &&
          one.indexOf('-worker-') < 0, one);
      });
    });
  gateways.place(NAME, 'ca.pem', await serviceTrust.serviceRoot(ROOT));
  gateways.place(NAME, 'pep.crt', w.realm.pep.certPem);
  gateways.place(NAME, 'pep.key', w.realm.pep.keyPem);
  gateways.place(NAME, 'config.yaml', JSON.stringify(configuration(),
                                                     null, 2));
  gateways.place(NAME, 'litellm_authzen.py', fs.readFileSync(path.join(
    __dirname, '..', 'agent-gateways', 'litellm_authzen.py')));
  w.master = masterKey();
  gateways.start(NAME, environment());
  w.key = await ready('litellm makes a key');
  w.worker = await w.realm.workerToken();
  const session = client(w.worker.value);
  await session.open();
  const listed = await session.list();
  w.names = listed.names;
  w.tool = {};
  ['search', 'publish', 'pay', 'purge'].forEach(function (one) {
    w.tool[one] = toolCalled(one);
  });
  job.check('the catalog lists every tool', function () {
    assert.deepStrictEqual(Object.keys(w.tool).sort(),
      ['pay', 'publish', 'purge', 'search']);
  });
  log.debug('Leaving setUp().');
}

// A token that is not this realm's agent token for the gateway. The tool
// server is not called.
async function shut(what, headers) {
  log.debug('Entering shut(). ' + what);
  // `seen` and not only `calls()`: a bearer the tool rejects never sets
  // `rpc`, and a call that reached it would otherwise pass.
  const before = calls();
  const seen = w.tools.seen.length;
  const ran = w.tools.ran.length;
  const mcp = gateways.mcp(gateways.gatewayUrl(NAME) + '/docs/mcp',
    Object.assign({ 'x-litellm-api-key': 'Bearer ' + w.key }, headers));
  await mcp.open();
  const called = await mcp.call(w.tool.search);
  job.check(what, function () {
    assert.ok(!called.ok, called.status + ' ' + called.text.slice(0, 300));
    assert.strictEqual(w.tools.seen.length, seen,
                       'the tool server was called');
    assert.strictEqual(calls(), before, 'a tool call was sent');
    assert.strictEqual(w.tools.ran.length, ran, 'the tool ran');
  });
  log.debug('Leaving shut().');
}

async function doors() {
  log.debug('Entering doors().');
  const person = await w.realm.signIn();
  const other = await w.realm.exchangeAsGateway(w.worker.value, 'docs');
  await shut('no token gets in', {});
  await shut('a token addressed to the tool server does not get in',
    { Authorization: 'Bearer ' + other });
  await shut('a token somebody changed does not get in',
    { Authorization: 'Bearer ' + w.worker.value.slice(0, -8) +
      'AAAAAAAA' });
  await shut('the person\'s own token is not an agent token',
    { Authorization: 'Bearer ' + person });
  log.debug('Leaving doors().');
}

async function refused(what, token, name) {
  log.debug('Entering refused(). ' + what);
  const mcp = client(token);
  await mcp.open();
  const seen = w.tools.seen.length;
  const ran = w.tools.ran.length;
  const r = await mcp.call(name);
  job.check(what, function () {
    assert.ok(!r.ok, r.status + ' ' + r.text.slice(0, 300));
    assert.strictEqual(w.tools.ran.length, ran, 'the tool ran');
    assert.strictEqual(w.tools.seen.length, seen,
                       'the tool server was called');
  });
  log.debug('Leaving refused().');
}

async function runs(what, token, name) {
  log.debug('Entering runs(). ' + what);
  const before = w.tools.ran.length;
  const mcp = client(token);
  await mcp.open();
  const r = await mcp.call(name, { text: 'hello' });
  const inbound = await w.realm.introspect(token);
  job.check(what, function () {
    assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 400));
    assert.strictEqual(w.tools.ran.length, before + 1);
    carried(w.tools.ran[before], inbound, token);
  });
  log.debug('Leaving runs().');
}

// The worker's token for this one payment, after the person approves it.
async function approved() {
  log.debug('Entering approved().');
  const details = { type: 'agent_transaction',
    transaction_id: 'pay-' + jobKit.stamp(), actions: ['pay'],
    identifier: w.realm.resource('pay'), payee: 'payroll', amount: '1',
    currency: 'USD', details: { invoice: 'one' } };
  const go = function () {
    log.debug('Entering go().');
    log.debug('Leaving go().');
    return w.realm.token(w.realm.clients.worker, { grant_type: EXCHANGE,
      subject_token: w.worker.person, subject_token_type: ACCESS,
      audience: w.realm.audience, scope: w.realm.scopes.join(' '),
      authorization_details: JSON.stringify([details]) });
  };
  const asked = await go();
  assert.strictEqual(asked.json.error, 'authorization_pending',
                     asked.text.slice(0, 400));
  const portal = await portalSignin.signInToThePortal(w.realm.base,
    w.realm.username, null, { password: w.realm.password });
  const page = await portal.page('/portal/agent-approvals');
  assert.ok(Array.isArray(page.json.rows), page.text.slice(0, 300));
  const row = page.json.rows.filter(function (each) {
    return each.transactionId === details.transaction_id;
  })[0];
  assert.ok(row, 'nothing waits: ' + page.text.slice(0, 400));
  const said = await portal.api('POST', '/account-api/agent-approvals',
                                { action: 'approve', id: row.id });
  assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
  const got = await go();
  assert.ok(got.status === HttpStatus.OK && got.json.access_token,
            got.text.slice(0, 400));
  log.debug('Leaving approved().');
  return got.json.access_token;
}

async function payOnce() {
  log.debug('Entering payOnce().');
  const token = await approved();
  w.approved = token;
  const before = payments();
  const mcp = client(token);
  await mcp.open();
  const first = await mcp.call(w.tool.pay, { text: 'one' });
  const inbound = await w.realm.introspect(token);
  job.check('the approved payment runs once', function () {
    assert.ok(first.ok, first.status + ' ' + first.text.slice(0, 400));
    assert.strictEqual(payments(), before + 1);
    carried(w.tools.ran[w.tools.ran.length - 1], inbound, token);
  });
  const ran = payments();
  const again = await mcp.call(w.tool.pay, { text: 'one' });
  job.check('the same approved token does not pay again', function () {
    assert.ok(!again.ok, again.status + ' ' + again.text.slice(0, 300));
    assert.strictEqual(payments(), ran);
  });
  log.debug('Leaving payOnce().');
}

async function stopped() {
  log.debug('Entering stopped().');
  const held = await jobKit.hold(w.realm.base, w.realm.dn,
                                 w.realm.acting.host);
  await refused('a hold stops the next call', w.worker.value,
                w.tool.search);
  await jobKit.admin(w.realm.base, '/agent-holds/restore',
                     { holdId: held });
  await runs('a restored hold lets the call through', w.worker.value,
             w.tool.search);
  if (w.realm.agents.gateway) {
    const above = await jobKit.hold(w.realm.base, w.realm.dn,
                                    w.realm.agents.worker.host);
    const inbound = await w.realm.introspect(w.worker.value);
    job.check('a hold on the worker\'s host stops the worker\'s token',
      function () {
        assert.strictEqual(inbound.active, false, JSON.stringify(inbound));
      });
    await refused('and a gateway that is an agent does not call',
                  w.worker.value, w.tool.search);
    await jobKit.admin(w.realm.base, '/agent-holds/restore',
                       { holdId: above });
  }
  await jobKit.admin(w.realm.base, '/agents/suspend',
                     { id: w.realm.agents.worker.id });
  await refused('a suspended worker stops the next call', w.worker.value,
                w.tool.search);
  await jobKit.admin(w.realm.base, '/agents/resume',
                     { id: w.realm.agents.worker.id });
  await runs('a resumed worker calls again', w.worker.value,
             w.tool.search);
  await restart({ IYA_AUTHZEN_URL:
    'http://127.0.0.1:9/access/v1/evaluation' });
  const away = client(w.worker.value);
  await away.open();
  const seen = w.tools.seen.length;
  const ran = w.tools.ran.length;
  const blocked = await away.call(w.tool.search, { text: 'hello' });
  job.check('cut off from the realm, LiteLLM runs nothing', function () {
    assert.ok(!blocked.ok, blocked.status + ' ' +
      blocked.text.slice(0, 300));
    assert.strictEqual(w.tools.seen.length, seen,
                       'the tool server was called');
    assert.strictEqual(w.tools.ran.length, ran, 'the tool ran');
  });
  await restart();
  await runs('the realm answers again', w.worker.value, w.tool.search);
  await jobKit.admin(w.realm.base, '/agent-delegations/revoke',
                     { id: w.realm.agents.worker.delegation });
  await refused('a revoked delegation stops the next call',
                w.worker.value, w.tool.search);
  log.debug('Leaving stopped().');
}

gateways.play(NAME, log, w, async function () {
  job.checks = 0;
  await setUp();
  await doors();
  await runs('a permitted tool gets the exchanged token', w.worker.value,
             w.tool.search);
  await refused('a tool the caller may not call is not run',
                w.worker.value, w.tool.publish);
  await refused('a tool nobody named is not run', w.worker.value,
                'not-a-tool');
  await refused('a payment nobody approved is not run', w.worker.value,
                w.tool.pay);
  await payOnce();
  await stopped();
  job.check('no other token and no secret reached a tool', function () {
    gateways.kept(w.tools, {
      'the person\'s token': w.worker.person,
      'the worker\'s token': w.worker.value,
      'the approved token': w.approved,
      'the gateway\'s secret': w.realm.secrets[w.realm.clients.gateway],
      'the gateway\'s key': w.key });
  });
  assert.ok(job.checks >= 20, 'only ' + job.checks + ' checks ran');
  return job.checks;
});
