// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_agentgateway.js
//
// ===========================================================================
// AGENTGATEWAY IN FRONT OF THE TOOLS, AND THIS SERVICE BEHIND IT (#3028,
// section 19). The container is the project's own image, unmodified; its
// configuration is tests/agent-gateways/agentgateway.yaml, filled in here.
//
// The gateway keeps no policy. It reads the caller's token against the
// realm's keys, asks the realm's AuthZEN endpoint with a client certificate,
// and exchanges the token (RFC 8693) for each tool server.
//
// 1. Nobody without a token of this realm for this gateway gets in.
// 2. What a caller sees and what it may call are two answers of the realm's.
//    Both are read back in the realm's own record of its decisions.
// 3. The tool gets a token of its own, with the person, the gateway and the
//    worker in it, in the worker's execution session for that tool
//    server. No other token reaches it, and a token exchanged for one tool
//    server buys nothing at the other.
// 4. A denied tool does not run, whether or not the caller was shown it.
// 5. A hold stops the next call and its release lets the one after through.
//    A revoked delegation stops the next call for good.
// 6. The gateway's own token is refused at a tool, and one tool's token at
//    the other.
// 7. Where the decision cannot be had, nothing is called; where the token
//    cannot be had, nothing is called.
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
  name: 'sts_agent_gateway_agentgateway',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'agentgateway';
const ROOT = chain.serviceBase();
const job = jobKit.counter(log);
const w = {};

// Writes the gateway's configuration for this realm.
function configure() {
  log.debug('Entering configure().');
  const at = new URL(w.realm.base);
  w.values = {
    ISSUER: w.realm.metadata.issuer,
    JWKS_URI: w.realm.metadata.jwks_uri,
    GATEWAY_AUDIENCE: w.realm.audience,
    APPLICATION: w.realm.clients.gateway,
    REALM_HOST: at.host,
    REALM_PATH: at.pathname,
    SEEING: w.realm.seeing,
    SEARCH: w.realm.resource('search'),
    PUBLISH: w.realm.resource('publish'),
    PURGE: w.realm.resource('purge'),
    BOOK: w.realm.resource('book'),
    DOCS_URL: w.tools.url('docs'),
    DOCS_AUDIENCE: w.realm.server('docs').audience,
    CALENDAR_URL: w.tools.url('calendar'),
    CALENDAR_AUDIENCE: w.realm.server('calendar').audience
  };
  gateways.place(NAME, 'config.yaml',
                 gateways.template('agentgateway.yaml', w.values));
  log.debug('Leaving configure().');
}

function client(token, server) {
  log.debug('Entering client().');
  log.debug('Leaving client().');
  return gateways.mcp(gateways.gatewayUrl(NAME) + '/' + (server || 'docs') +
    '/mcp',
    token ? { Authorization: 'Bearer ' + token } : {});
}

// The worker's tokens, one for each tool server, for one person's sign-in.
async function tokens() {
  log.debug('Entering tokens().');
  w.token = await w.realm.workerToken();
  w.other = await w.realm.workerToken(w.token.person);
  w.claims = await w.realm.introspect(w.token.value);
  w.mcp = client(w.token.value);
  w.calendar = client(w.other.value, 'calendar');
  log.debug('Leaving tokens().');
}

async function setUp() {
  log.debug('Entering setUp().');
  // It refuses a JWK Set whole for one key of a type it does not know, so
  // the realm signs with, and publishes keys for, what it does know.
  await gateways.realm(ROOT, w, { tag: 'ag', overrides: {
    'keys.signingAlgorithms': 'RS256,ES256' } });
  gateways.place(NAME, 'ca.pem', await serviceTrust.serviceRoot(ROOT));
  gateways.place(NAME, 'pep.crt', w.realm.pep.certPem);
  gateways.place(NAME, 'pep.key', w.realm.pep.keyPem);
  gateways.place(NAME, 'client-secret',
                 w.realm.secrets[w.realm.clients.gateway]);
  configure();
  await gateways.until('agentgateway answers with its configuration', 90,
    async function () {
      return (await client('').request('ping')).status ===
        HttpStatus.UNAUTHORIZED;
    });
  await tokens();
  // The last realm's configuration answers until this one is read.
  await gateways.until('agentgateway reads this realm\'s', 30,
    async function () {
      return (await w.mcp.open()).status === HttpStatus.OK;
    });
  log.debug('Leaving setUp().');
}

// Holds that a call was refused and that no tool ran.
async function refused(what, mcp, name) {
  log.debug('Entering refused(). ' + what);
  const before = w.tools.ran.length;
  const r = await mcp.call(name);
  job.check(what, function () {
    assert.ok(!r.ok, r.status + ' ' + r.text.slice(0, 300));
    assert.strictEqual(w.tools.ran.length, before, 'the tool ran');
    assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent');
  });
  log.debug('Leaving refused().');
  return r;
}

async function runs(what, mcp, name) {
  log.debug('Entering runs(). ' + what);
  const before = w.tools.ran.length;
  const r = await mcp.call(name, { text: 'hello' });
  job.check(what, function () {
    assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 400));
    assert.strictEqual(w.tools.ran.length, before + 1);
    assert.strictEqual(w.tools.ran[before].tool, name);
    gateways.carries(w.realm, w.tools.ran[before], w.claims);
  });
  log.debug('Leaving runs().');
}

// The realm's record of what it decided about the worker.
async function decisions() {
  log.debug('Entering decisions().');
  const r = await jobKit.call('GET', w.realm.base +
    '/admin-api/agent-decisions?agent=' +
    encodeURIComponent(w.realm.agents.worker.urn));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving decisions().');
  return (r.json.decisions || []).map(function (one) {
    return [one.resource, one.operation, one.decision].join(' ');
  });
}

async function doors() {
  log.debug('Entering doors().');
  for (const one of [['no token', ''],
    ['a token somebody changed', w.token.value.replace(/.{8}$/,
                                                       'AAAAAAAA')]]) {
    const r = await client(one[1]).request('tools/list');
    job.check('1. ' + one[0] + ' is refused at the gateway', function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED,
                         r.text.slice(0, 300));
    });
  }
  const other = await w.realm.exchangeAsGateway(w.token.value, 'docs');
  const r = await client(other).request('tools/list');
  job.check('1. a token of this realm for something else is refused',
    function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED,
                         r.text.slice(0, 300));
    });
  log.debug('Leaving doors().');
}

async function seeing() {
  log.debug('Entering seeing().');
  const names = [];
  for (const mcp of [w.mcp, w.calendar]) {
    await mcp.open();
    const listed = await mcp.list();
    names.push(listed.names.join(' ') || listed.text.slice(0, 600));
  }
  job.check('2. the caller sees what the realm lets it see', function () {
    assert.deepStrictEqual(names, ['publish search', 'book']);
    assert.strictEqual(w.tools.ran.length, 0);
  });
  await runs('3. a permitted tool gets a token of its own', w.mcp, 'search');
  await runs('3. and the other server\'s tool gets another', w.calendar,
             'book');
  const calls = w.tools.seen.length;
  await refused('3. a token the realm exchanged for one tool server buys ' +
    'nothing at the other', client(w.token.value, 'calendar'), 'book');
  job.check('3. and the other tool server is not asked', function () {
    assert.strictEqual(w.tools.seen.length, calls);
  });
  await refused('4. a tool the caller saw is not run when the realm says no',
                w.mcp, 'publish');
  await refused('4. nor is one it was not shown', w.mcp, 'purge');
  await refused('4. nor is one there is not', w.mcp, 'nothing');
  const made = await decisions();
  job.check('2. the realm recorded a decision for seeing and another for ' +
    'calling', function () {
    const publish = w.realm.resource('publish');
    [publish + ' ' + w.realm.seeing + ' permit', publish + ' publish deny',
      w.realm.resource('purge') + ' ' + w.realm.seeing + ' deny',
      w.realm.resource('search') + ' read permit'].forEach(function (row) {
      assert.ok(made.indexOf(row) >= 0, row + ' is not in ' +
        made.join('\n'));
    });
  });
  log.debug('Leaving seeing().');
}

async function between() {
  log.debug('Entering between().');
  const onward = await w.realm.exchangeAsGateway(w.token.value, 'docs');
  const asked = [['the worker\'s token for the gateway', w.token.value,
    'docs', 'another-audience'], ['the person\'s token', w.token.person,
    'docs', 'another-audience'], ['one tool server\'s token at the other',
    onward, 'calendar', 'another-audience']];
  for (const one of asked) {
    const direct = gateways.mcp(w.tools.url(one[2]).replace(
      '//' + gateways.here() + ':', '//127.0.0.1:'),
    { Authorization: 'Bearer ' + one[1] });
    const r = await direct.call(one[2] === 'docs' ? 'search' : 'book');
    const row = w.tools.seen.pop();
    job.check('6. ' + one[0] + ' is refused by the tool', function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED);
      assert.strictEqual(row.why, one[3]);
    });
  }
  log.debug('Leaving between().');
}

async function stopped() {
  log.debug('Entering stopped().');
  // Both tool servers were called, one of them at least twice.
  await runs('3. a second call goes through', w.mcp, 'search');
  const held = await gateways.sessions(w.realm, w.tools.ran);
  job.check('3. the calls to a tool server stay in one execution session',
    function () {
      assert.strictEqual(held, 2);
    });
  const hold = await jobKit.hold(w.realm.base, w.realm.dn,
                                 w.realm.agents.worker.host);
  await refused('5. a hold stops the next call', w.mcp, 'search');
  await jobKit.admin(w.realm.base, '/agent-holds/restore',
                     { holdId: hold });
  await runs('5. released, the next call goes through', w.mcp, 'search');
  await jobKit.admin(w.realm.base, '/agent-delegations/revoke',
                     { id: w.realm.agents.worker.delegation });
  await refused('5. a revoked delegation stops the next call', w.mcp,
                'search');
  const listed = await w.mcp.list();
  job.check('5. and nothing is seen either', function () {
    assert.deepStrictEqual(listed.names, []);
  });
  log.debug('Leaving stopped().');
}

async function unreachable() {
  log.debug('Entering unreachable().');
  await w.realm.delegate();
  await tokens();
  await runs('7. a new delegation is good again', w.mcp, 'search');
  for (const one of [['decision', 0], ['token', 1]]) {
    // Nothing listens there.
    const text = gateways.template('agentgateway.yaml', w.values)
      .split('host: "' + w.values.REALM_HOST + '"');
    assert.strictEqual(text.length, 5, 'the template names the realm\'s ' +
      'host ' + (text.length - 1) + ' times');
    const dead = 'host: "' + new URL(w.realm.base).hostname + ':9"';
    const live = 'host: "' + w.values.REALM_HOST + '"';
    const said = one[1] === 0 ? [dead, dead, live, live]
      : [live, live, dead, dead];
    gateways.place(NAME, 'config.yaml', text.map(function (part, i) {
      return part + (said[i] || '');
    }).join(''));
    // The old configuration answers until the new one is read.
    await gateways.until('the gateway cannot reach the realm\'s ' + one[0] +
      ' endpoint', 30, async function () {
      return !(await w.mcp.call('search')).ok;
    });
    await refused('7. with no ' + one[0] + ' to be had, nothing is called',
                  w.mcp, 'search');
  }
  configure();
  await gateways.until('the gateway reaches the realm again', 30,
    async function () {
      return (await w.mcp.call('search')).ok;
    });
  log.debug('Leaving unreachable().');
}

gateways.play(NAME, log, w, async function () {
  job.checks = 0;
  await setUp();
  await doors();
  await seeing();
  await between();
  const first = w.token;
  const other = w.other;
  await stopped();
  await unreachable();
  job.check('3. no other token and no secret reached a tool', function () {
    gateways.kept(w.tools, { 'the person\'s token': first.person,
      'the worker\'s token': first.value,
      'the worker\'s token for the other server': other.value,
      'the person\'s second token': w.token.person,
      'the worker\'s second token': w.token.value,
      'the gateway\'s secret': w.realm.secrets[w.realm.clients.gateway] });
  });
  assert.ok(job.checks >= 25, 'only ' + job.checks + ' checks ran');
  return job.checks;
});
