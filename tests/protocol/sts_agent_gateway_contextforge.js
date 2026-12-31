// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_contextforge.js
//
// ===========================================================================
// CONTEXTFORGE IN FRONT OF THE TOOLS, AND THIS SERVICE BEHIND IT (#3028,
// section 19). The container is the project's own image, unmodified, set up
// here through its own management API.
//
// WHAT IT CAN DO SHAPES THE JOB. It takes this realm's access token at its
// door, as a trusted identity provider's, and exchanges it (RFC 8693) for a
// token for the one tool server a call goes to. It asks no AuthZEN decision
// point, so the tool servers ask the realm. Its catalog of tools is one for
// all its callers: it is filled by one caller's own exchange, and holds what
// the realm let that caller see. It keeps an exchanged token until the token
// expires, so a revocation is what the tool servers' introspection finds.
//
// 1. Only a token of this realm, addressed to the gateway, gets in. A person
//    the gateway never saw gets the provider's default role on their first
//    call, and nothing more: nobody grants a role per person.
// 2. The catalog is filled through an exchange, never with a credential of
//    the gateway's own, and lacks the tool nobody was given.
// 3. The tool gets the exchanged token: the tool server is its audience, and
//    the person, the worker with the gateway that stood in for it, the
//    worker's delegation and an execution session are in it.
// 4. A tool the caller sees and may not call is not run.
// 5. A hold stops the next call; so does a revoked delegation. Where the
//    gateway is registered as an agent, a hold on the host of the worker
//    above it stops a token the gateway kept as well.
// 6. Cut off from the realm, the gateway calls with the token it already
//    has, and with none it runs nothing. A tool that cannot ask runs nothing.
//
// `local: true`. The realm is removed when the job passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const dns = require('dns');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const jobKit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const gateways = require('./agent_gateway_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_gateway_contextforge',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'contextforge';
const ROOT = chain.serviceBase();
const ADMIN = 'admin@example.com';
// The role every person of the realm gets.
const ROLE = 'agent-caller';
// What ContextForge gives every person it makes (its `default_user_role`, and
// the owner's role of the person's own team).
const SET_ROLES = ['platform_viewer', 'team_admin'];
const job = jobKit.counter(log);
const w = {};

// Its password policy wants every class.
function secret() {
  log.debug('Entering secret().');
  log.debug('Leaving secret().');
  return 'Aa1!' + crypto.randomBytes(24).toString('hex');
}

function manage(method, path, body, bearer) {
  log.debug('Entering manage(). ' + method + ' ' + path);
  log.debug('Leaving manage().');
  return jobKit.call(method, gateways.gatewayUrl(NAME) + path, body,
                     bearer ? { Authorization: 'Bearer ' + bearer } : {});
}

// As the platform's administrator, or as `bearer`.
async function managed(method, path, body, bearer) {
  log.debug('Entering managed(). ' + path);
  const r = await manage(method, path, body, bearer || w.admin);
  assert.ok(r.status >= HttpStatus.OK &&
    r.status < HttpStatus.MULTIPLE_CHOICES, method + ' ' + path + ': ' +
    r.status + ' ' + r.text.slice(0, 500));
  log.debug('Leaving managed().');
  return r.json;
}

// The addresses it may dial inside: the service and this process, alone.
async function inside() {
  log.debug('Entering inside().');
  const nets = [];
  for (const name of [new URL(ROOT).hostname, gateways.here()]) {
    nets.push((await dns.promises.lookup(name, { family: 4 })).address +
              '/32');
  }
  log.debug('Leaving inside().');
  return nets;
}

// The worker's token for one tool server. The realm holds a token to the
// first audience it was exchanged for, so there is one for each.
function holder(server) {
  log.debug('Entering holder(). ' + server);
  log.debug('Leaving holder().');
  return server === 'calendar' ? w.other : w.worker;
}

// The caller's session for one tool.
function caller(name) {
  log.debug('Entering caller(). ' + name);
  log.debug('Leaving caller().');
  return name.indexOf('calendar-') === 0 ? w.calendar : w.mcp;
}

function exchange(server, tokenUrl) {
  log.debug('Entering exchange(). ' + server);
  log.debug('Leaving exchange().');
  return { grant_type: 'token-exchange', token_url: tokenUrl,
    client_id: w.realm.clients.gateway,
    client_secret: w.realm.secrets[w.realm.clients.gateway],
    token_endpoint_auth_method: 'client_secret_post',
    target_audience: w.realm.server(server).audience,
    scopes: ['agw.' + server],
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token' };
}

async function setUp() {
  log.debug('Entering setUp().');
  w.gateways = {};
  await gateways.realm(ROOT, w, { tag: 'cf', asks: true,
    // It knows a person by an address, which it takes from `username`.
    addressed: true });
  const root = await serviceTrust.serviceRoot(ROOT);
  const password = w.password = secret();
  gateways.place(NAME, 'ca.pem', root);
  gateways.start(NAME, {
    HOST: '0.0.0.0',
    SSL_CERT_FILE: '/gateway/ca.pem',
    DATABASE_URL: 'sqlite:////tmp/mcp.db',
    GATEWAY_STATE: '/tmp',
    JWT_SECRET_KEY: secret(),
    AUTH_ENCRYPTION_SECRET: secret(),
    BASIC_AUTH_PASSWORD: secret(),
    DEFAULT_USER_PASSWORD: secret(),
    PLATFORM_ADMIN_EMAIL: ADMIN,
    PLATFORM_ADMIN_PASSWORD: password,
    MCP_REQUIRE_AUTH: 'true',
    SSO_ENABLED: 'true',
    SSO_API_TOKEN_AUTH_ENABLED: 'true',
    // One process. Each keeps its own list of the providers trusted for API
    // tokens for a minute, and only the one that made the provider forgets
    // its list then: another that read it before the provider existed
    // takes the realm's tokens for its own JWTs for up to a minute, and
    // answers 401 "Invalid token" to a person it let in a moment before.
    GUNICORN_WORKERS: '1',
    SSRF_ALLOWED_NETWORKS: JSON.stringify(await inside()) });
  w.admin = await gateways.until('contextforge lets its administrator in',
    240, async function () {
      return (await manage('POST', '/auth/email/login', { email: ADMIN,
        password: password })).json.access_token;
    });
  const metadata = w.realm.metadata;
  // The one role a person of the realm gets, made once. The provider names
  // it as its default, so ContextForge gives it to a person it never saw on
  // their first call (`provider_metadata.default_role`): there is no step
  // per person.
  w.role = await managed('POST', '/rbac/roles', { name: ROLE,
    description: 'Calls tools for a person', scope: 'global',
    permissions: ['gateways.read', 'gateways.update', 'servers.read',
                  'servers.use', 'tools.read', 'tools.execute'] });
  await managed('POST', '/auth/sso/admin/providers', { id: 'realm',
    name: 'realm', display_name: 'The realm', provider_type: 'oidc',
    client_id: w.realm.clients.gateway,
    client_secret: w.realm.secrets[w.realm.clients.gateway],
    authorization_url: metadata.authorization_endpoint,
    token_url: metadata.token_endpoint,
    userinfo_url: metadata.userinfo_endpoint, issuer: metadata.issuer,
    jwks_uri: metadata.jwks_uri, ca_certificate: root,
    auto_create_users: true, trusted_for_api_auth: true,
    api_audience: w.realm.audience,
    provider_metadata: { email_claim: 'username', default_role: ROLE } });
  for (const server of ['docs', 'calendar']) {
    w.gateways[server] = (await managed('POST', '/gateways', {
      name: server, url: w.tools.url(server), transport: 'STREAMABLEHTTP',
      visibility: 'public', auth_type: 'oauth',
      oauth_config: exchange(server, metadata.token_endpoint) })).id;
  }
  w.worker = await w.realm.workerToken();
  w.other = await w.realm.workerToken(w.worker.person);
  w.email = w.realm.username;
  log.debug('Leaving setUp().');
}

// The person is made on their first call, with the provider's default role
// and the roles ContextForge gives everybody it makes. Nobody granted them
// anything.
async function catalog() {
  log.debug('Entering catalog().');
  const unknown = await managed('GET', '/rbac/users/' +
    encodeURIComponent(w.email) + '/roles');
  const first = await manage('POST', '/gateways/' + w.gateways.docs +
    '/tools/refresh', {}, w.worker.value);
  const roles = await managed('GET', '/rbac/users/' +
    encodeURIComponent(w.email) + '/roles');
  // Its answer names a role by its id alone.
  const names = {};
  (await managed('GET', '/rbac/roles')).forEach(function (one) {
    names[one.id] = one.name;
  });
  const own = await manage('POST', '/rbac/roles', { name: 'more',
    description: 'More than the default', scope: 'global',
    permissions: ['admin.system_config'] }, w.worker.value);
  const after = (await managed('GET', '/rbac/roles')).map(function (one) {
    return one.name;
  });
  job.check('1. a person the gateway never saw gets the provider\'s ' +
    'default role, and nothing more', function () {
    assert.deepStrictEqual(unknown, [], JSON.stringify(unknown));
    assert.strictEqual(first.status, HttpStatus.OK,
                       first.text.slice(0, 300));
    assert.ok(w.tools.seen.length > 0, 'the catalog was not filled');
    // What the provider gave: its default role, and that alone.
    const given = roles.filter(function (one) {
      return one.grant_source === 'sso';
    }).map(function (one) {
      return names[one.role_id] + '@' + one.scope;
    });
    assert.deepStrictEqual(given, [ROLE + '@global'], JSON.stringify(roles));
    // And no role of the gateway's own above a viewer's.
    roles.forEach(function (one) {
      assert.ok(SET_ROLES.indexOf(names[one.role_id]) >= 0 ||
                names[one.role_id] === ROLE, JSON.stringify(one));
    });
    // It cannot make itself more: 403, the person known and refused, and
    // the role is not there afterwards. (A 401 here was a second process
    // that did not yet trust the realm's tokens, which one process ends.)
    assert.strictEqual(own.status, HttpStatus.FORBIDDEN,
                       own.status + ' ' + own.text.slice(0, 300));
    assert.ok(after.indexOf('more') < 0, JSON.stringify(after));
  });
  for (const server of ['docs', 'calendar']) {
    await managed('POST', '/gateways/' + w.gateways[server] +
      '/tools/refresh', {}, holder(server).value);
  }
  const tools = await managed('GET', '/tools');
  const ids = tools.map(function (one) {
    return one.id;
  });
  w.server = (await managed('POST', '/servers', { server: {
    name: 'agent tools', associated_tools: ids },
  visibility: 'public' })).id;
  const url = gateways.gatewayUrl(NAME) + '/servers/' + w.server + '/mcp/';
  w.mcp = gateways.mcp(url, { Authorization: 'Bearer ' + w.worker.value });
  w.calendar = gateways.mcp(url, { Authorization: 'Bearer ' +
    w.other.value });
  await w.mcp.open();
  await w.calendar.open();
  const listed = await w.mcp.list();
  job.check('2. the catalog holds what the realm let the caller see',
    function () {
      assert.deepStrictEqual(listed.names, ['calendar-book', 'docs-publish',
        'docs-search'], listed.text.slice(0, 600));
    });
  job.check('2. and was filled with exchanged tokens alone', function () {
    assert.ok(w.tools.seen.length > 0);
    w.tools.seen.forEach(function (row) {
      assert.strictEqual(row.why, '', JSON.stringify(row));
      assert.strictEqual(gateways.actors(row.claims)[0],
                         w.realm.named);
    });
  });
  log.debug('Leaving catalog().');
}

async function doors() {
  log.debug('Entering doors().');
  const url = gateways.gatewayUrl(NAME) + '/servers/' + w.server + '/mcp/';
  const other = await w.realm.exchangeAsGateway(w.worker.value, 'docs');
  for (const one of [['no token', {}],
    ['a token addressed to a tool server',
     { Authorization: 'Bearer ' + other }],
    ['a token somebody changed', { Authorization: 'Bearer ' +
      w.worker.value.slice(0, -8) + 'AAAAAAAA' }]]) {
    const before = w.tools.seen.length;
    const mcp = gateways.mcp(url, one[1]);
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
  const r = await caller(name).call(name);
  job.check(what, function () {
    assert.ok(!r.ok, r.status + ' ' + r.text.slice(0, 300));
    assert.strictEqual(w.tools.ran.length, before, 'the tool ran');
  });
  log.debug('Leaving refused().');
}

async function runs(what, name) {
  log.debug('Entering runs(). ' + what);
  const before = w.tools.ran.length;
  const r = await caller(name).call(name, { text: 'hello' });
  const inbound = await w.realm.introspect(
    holder(name.split('-')[0]).value);
  job.check(what, function () {
    assert.ok(r.ok, r.status + ' ' + r.text.slice(0, 400));
    assert.strictEqual(w.tools.ran.length, before + 1);
    assert.strictEqual(w.tools.ran[before].tool, name.split('-')[1]);
    gateways.carries(w.realm, w.tools.ran[before], inbound);
  });
  log.debug('Leaving runs().');
}

async function stopped() {
  log.debug('Entering stopped().');
  // Both tool servers were called, one of them at least twice.
  await runs('3. a second call goes through', 'docs-search');
  const held = await gateways.sessions(w.realm, w.tools.ran);
  job.check('3. the calls to a tool server stay in one execution session',
    function () {
      assert.strictEqual(held, 2);
    });
  w.tools.unreachable(true);
  await refused('6. a tool that cannot ask the realm runs nothing',
                'docs-search');
  w.tools.unreachable(false);
  if (w.realm.agents.gateway) {
    // Where the gateway is registered as an agent, the agent that acts is
    // the gateway, on a host of its own. A hold on the host of the worker
    // above it still stops the token the gateway kept for the worker's
    // session, and the tool is not run.
    const above = await jobKit.hold(w.realm.base, w.realm.dn,
                                    w.realm.agents.worker.host);
    const inbound = await w.realm.introspect(w.worker.value);
    job.check('5. a hold on the worker\'s host stops the worker\'s token',
      function () {
        assert.strictEqual(inbound.active, false, JSON.stringify(inbound));
      });
    await refused('5. and the token a gateway that is an agent kept',
                  'docs-search');
    await jobKit.admin(w.realm.base, '/agent-holds/restore',
                       { holdId: above });
  }
  const hold = await jobKit.hold(w.realm.base, w.realm.dn,
                                 w.realm.acting.host);
  await refused('5. a hold stops the next call', 'docs-search');
  await jobKit.admin(w.realm.base, '/agent-holds/restore',
                     { holdId: hold });

  // The gateway's own exchange, pointed where nothing answers.
  const away = new URL(w.realm.metadata.token_endpoint);
  away.port = '9';
  await managed('PUT', '/gateways/' + w.gateways.calendar, {
    oauth_config: exchange('calendar', away.toString()) });
  // It keeps an exchanged token for the inbound token it came from, until it
  // expires, and calls with that one. The tool asks the realm all the same.
  await runs('6. a gateway cut off from the realm calls with the token it ' +
    'has', 'calendar-book');
  w.late = await w.realm.workerToken(w.worker.person);
  w.calendar = gateways.mcp(gateways.gatewayUrl(NAME) + '/servers/' +
    w.server + '/mcp/', { Authorization: 'Bearer ' + w.late.value });
  await w.calendar.open();
  const seen = w.tools.seen.length;
  await refused('6. and with none, and none to be had, it runs nothing',
                'calendar-book');
  job.check('6. and sends the tool server nothing in its place',
    function () {
      assert.strictEqual(w.tools.seen.length, seen);
    });
  await jobKit.admin(w.realm.base, '/agent-delegations/revoke',
                     { id: w.realm.agents.worker.delegation });
  await refused('5. a revoked delegation stops the next call',
                'docs-search');
  log.debug('Leaving stopped().');
}

gateways.play(NAME, log, w, async function () {
  job.checks = 0;
  await setUp();
  await catalog();
  await doors();
  await runs('3. a permitted tool gets the exchanged token', 'docs-search');
  await runs('3. and the other server\'s gets another', 'calendar-book');
  await refused('4. a tool the caller saw is not run when the realm says no',
                'docs-publish');
  await refused('4. nor is one that is in no catalog', 'docs-purge');
  await stopped();
  job.check('3. no other token and no secret reached a tool', function () {
    gateways.kept(w.tools, { 'the person\'s token': w.worker.person,
      'the worker\'s token': w.worker.value,
      'the worker\'s token for the other server': w.other.value,
      'the worker\'s last token': w.late.value,
      'the gateway\'s secret': w.realm.secrets[w.realm.clients.gateway],
      'the administrator\'s password': w.password });
  });
  assert.ok(job.checks >= 19, 'only ' + job.checks + ' checks ran');
  return job.checks;
});
