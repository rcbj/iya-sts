// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_resource_as.js
//
// ===========================================================================
// AN ID-JAG IS REDEEMED AT THE RESOURCE AUTHORIZATION SERVER (#3028,
// 2026-12-26), OVER HTTP.
//
// The default server is the identity provider. It can issue an identity
// assertion. It is not the authority for the API. Two named authorization
// servers in the same realm are Resource Authorization Servers. Each has
// its own issuer, and an assertion is redeemed only at the server whose
// issuer is the assertion's audience. Each has its own policy, applied
// after the realm has already permitted the grant, so one can narrow what
// the other refuses. The person is the one linked on the federation
// relationship that server configured for the issuer. A link on the
// platform registration's relationship is a different fact, and a mail
// address or a display name is nobody.
//
// `client_id` in the assertion is the agent's client at the Resource
// Authorization Server. The web client the person would use at the
// identity provider is a different client.
//
// The tool application is mapped to server A, so a token for its
// audience is issued there. Server B's own policy is reached by mapping
// that application to B for that one redemption, then mapping it back:
// a resource mapped to A is refused at B before B's policy is asked.
//
// The trust list is server configuration. It is not in either discovery
// document and not in the profile the admin API returns.
//
// RFC 9728 metadata is published only for a resource an administrator
// configured on that server. Until the list is present the well-known
// paths answer 404. The document is read at the URL the specification
// builds, with the well-known segment before the resource path. A query
// does not choose the document.
//
// `local: true`. The realm is removed. This job does not pin
// `oauth2.issuer`: a pin would make every server the same issuer, and the
// audience check would no longer tell them apart.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const chain = require('./token_exchange_chain_kit.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_resource_as',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const job = kit.counter(log);

const PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG_TYPE = 'urn:ietf:params:oauth:token-type:id-jag';
const CHAINING = 'identity_chaining_requested_token_types_supported';

const REALM = ('ras' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const LOGIN_P = 'lp-' + STAMP;
const LOGIN_A = 'la-' + STAMP;
const SUBJECT = 'person-' + STAMP;
const SERVER_A = 'rasa';
const SERVER_B = 'rasb';
const state = {};

function refused(error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token;
  };
}

function lists(doc, member, value) {
  log.debug('Entering lists(). ' + member);
  const found = [].concat(doc && doc[member] || []);
  log.debug('Leaving lists().');
  return found.indexOf(value) >= 0;
}

async function document(path) {
  log.debug('Entering document(). ' + path);
  const r = await kit.call('GET', BASE + path);
  assert.strictEqual(r.status, HttpStatus.OK, path + ': ' +
    r.text.slice(0, 300));
  log.debug('Leaving document().');
  return r.json;
}

function mapTool(server) {
  log.debug('Entering mapTool(). ' + (server || 'default'));
  log.debug('Leaving mapTool().');
  return kit.admin(BASE, '/applications/set', {
    application: state.world.tool,
    attribute: 'oauthResourceAuthorizationServer', value: server });
}

function tokenPath(server) {
  log.debug('Entering tokenPath(). ' + (server || 'default'));
  log.debug('Leaving tokenPath().');
  return (server ? '/' + server : '') + '/oauth2/token';
}

// `aud` is that server's issuer. `path` selects which token endpoint.
function redeem(aud, server, claims, client) {
  log.debug('Entering redeem(). ' + (server || 'default'));
  const path = tokenPath(server);
  const target = BASE + path;
  log.debug('Leaving redeem().');
  return state.world.token(client || state.agent.client, {
    grant_type: platforms.DPOP_GRANT, scope: state.both,
    resource: state.world.audience,
    assertion: state.outside.sign(Object.assign({ aud: aud, sub: SUBJECT,
      client_id: state.agent.client, scope: state.both,
      cnf: { jkt: state.holder.jkt }, email: state.mail,
      name: state.display }, claims || {}),
    { typ: platforms.ID_JAG })
  }, path, { DPoP: state.holder.proof(target) });
}

async function setUp() {
  log.debug('Entering setUp().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net',
    name: 'resource authorization servers (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const world = await exchanges.world(BASE, ['notes']);
  state.world = world;
  state.both = world.scope + ' ' + world.named('notes');
  state.mail = world.username + '@suite.example.test';
  state.display = 'Test ' + world.username;
  state.outside = platforms.issuer('https://login-' + STAMP +
    '.example.com');
  state.holder = platforms.issuer('holder');
  state.agent = await world.agent('desk');
  // The web client is who the person uses at the identity provider. It is
  // allowed the same grant so a presentation by it reaches the client
  // check rather than a grant-type refusal.
  await kit.admin(BASE, '/applications/add', { application: world.web,
    attribute: 'oauthGrantType', value: platforms.DPOP_GRANT });
  await kit.admin(BASE, '/federation/create', { id: LOGIN_P,
    role: 'service-provider', protocol: 'oidc',
    peer: state.outside.issuer });
  await kit.admin(BASE, '/federation/create', { id: LOGIN_A,
    role: 'service-provider', protocol: 'oidc',
    peer: state.outside.issuer });
  await kit.admin(BASE, '/agent-platforms/register', {
    name: 'Partner sign-in', profile: 'id-jag',
    issuer: state.outside.issuer,
    jwks: JSON.stringify(state.outside.jwks), federation: LOGIN_P,
    scopes: [world.scope, world.named('notes')],
    audiences: [world.audience] });
  await kit.admin(BASE, '/authorization-servers/create',
    { id: SERVER_A, label: 'Resource authorization server A' });
  await kit.admin(BASE, '/authorization-servers/create',
    { id: SERVER_B, label: 'Resource authorization server B' });
  const trust = function (policy) {
    log.debug('Entering trust().');
    log.debug('Leaving trust().');
    return { issuers: [{ issuer: state.outside.issuer,
      federation: LOGIN_A }], policy: policy };
  };
  state.setA = await kit.admin(BASE, '/authorization-servers/set', {
    id: SERVER_A, member: 'resource_authorization',
    value: trust({ scopes: [world.scope] }) });
  state.setB = await kit.admin(BASE, '/authorization-servers/set', {
    id: SERVER_B, member: 'resource_authorization',
    value: trust({ deny: true }) });
  await mapTool(SERVER_A);
  state.idp = (await document(
    '/.well-known/oauth-authorization-server')).issuer;
  state.a = (await document(
    '/.well-known/oauth-authorization-server/' + SERVER_A)).issuer;
  state.b = (await document(
    '/.well-known/oauth-authorization-server/' + SERVER_B)).issuer;
  assert.notStrictEqual(state.idp, state.a, state.idp + ' / ' + state.a);
  assert.notStrictEqual(state.a, state.b, state.a + ' / ' + state.b);
  assert.ok(String(state.a).endsWith('/' + SERVER_A), state.a);
  assert.ok(String(state.b).endsWith('/' + SERVER_B), state.b);
  log.debug('Leaving setUp().');
}

function privateMatter(text, where) {
  log.debug('Entering privateMatter(). ' + where);
  log.debug('Leaving privateMatter().');
  assert.ok(text.indexOf(LOGIN_A) < 0 && text.indexOf(LOGIN_P) < 0 &&
    text.indexOf('resource_authorization') < 0 &&
    text.indexOf(state.outside.issuer) < 0,
  where + ' publishes the trust list: ' + text.slice(0, 400));
}

async function discovery() {
  log.debug('Entering discovery().');
  const idpOauth = await document('/.well-known/oauth-authorization-server');
  const idpOidc = await document('/.well-known/openid-configuration');
  const aOauth = await document(
    '/.well-known/oauth-authorization-server/' + SERVER_A);
  const aOidc = await document('/' + SERVER_A +
    '/.well-known/openid-configuration');
  [idpOauth, idpOidc, aOauth, aOidc, state.setA, state.setB]
    .forEach(function (doc) {
      privateMatter(JSON.stringify(doc), 'a discovery or admin view');
    });
  job.check('4. the trust list is not in discovery and not in the admin ' +
    'view', function () {});
  job.check('4. the identity provider advertises issuance and not ' +
    'redemption', function () {
    [idpOauth, idpOidc].forEach(function (doc) {
      assert.ok(lists(doc, CHAINING, ID_JAG_TYPE),
        JSON.stringify(doc[CHAINING]));
      assert.ok(!lists(doc, 'authorization_grant_profiles_supported',
        PROFILE), JSON.stringify(doc.authorization_grant_profiles_supported));
    });
  });
  job.check('4. the Resource Authorization Server advertises redemption ' +
    'and the JWT bearer grant, and does not advertise issuance',
  function () {
    [aOauth, aOidc].forEach(function (doc) {
      assert.ok(lists(doc, 'authorization_grant_profiles_supported',
        PROFILE), JSON.stringify(doc.authorization_grant_profiles_supported));
      assert.ok(lists(doc, 'grant_types_supported', JWT_BEARER),
        JSON.stringify(doc.grant_types_supported));
      assert.ok(!lists(doc, CHAINING, ID_JAG_TYPE),
        JSON.stringify(doc[CHAINING]));
    });
  });
  log.debug('Leaving discovery().');
}

function narrowedTo(r) {
  log.debug('Entering narrowedTo().');
  const scope = String(r.json && r.json.scope || '');
  const words = scope.split(/\s+/).filter(Boolean);
  log.debug('Leaving narrowedTo(). ' + scope);
  return exchanges.issued(r) && words.length === 1 &&
    (words[0] === state.world.scope || words[0] === exchanges.SCOPE);
}

async function subjects() {
  log.debug('Entering subjects().');
  await kit.admin(BASE, '/users/federation-link', {
    user: state.world.username, relationship: LOGIN_P, subject: SUBJECT });
  await kit.refusedAs(BASE, 'STS-AGENT-0622', function () {
    return redeem(state.a, SERVER_A);
  }, refused('access_denied'));
  job.check('6. a subject linked only on the registration\'s federation ' +
    'is nobody at the Resource Authorization Server', function () {});
  await kit.refusedAs(BASE, 'STS-AGENT-0622', function () {
    return redeem(state.a, SERVER_A, { sub: 'nobody-' + STAMP });
  }, refused('access_denied'));
  job.check('6. a mail address and a display name link nobody',
    function () {});
  await kit.admin(BASE, '/users/federation-link', {
    user: state.world.username, relationship: LOGIN_A, subject: SUBJECT });
  log.debug('Leaving subjects().');
}

async function audiences() {
  log.debug('Entering audiences().');
  // The resource is mapped to the server that is asked, each time, so that
  // what refuses is the assertion's audience and not the mapping, which is
  // asked first.
  await mapTool('default');
  await kit.refusedAs(BASE, 'STS-AGENT-0615', function () {
    return redeem(state.a, '');
  }, refused('invalid_grant'));
  job.check('1. an assertion for Resource Authorization Server A is ' +
    'refused at the identity provider', function () {});
  await mapTool(SERVER_B);
  await kit.refusedAs(BASE, 'STS-AGENT-0615', function () {
    return redeem(state.a, SERVER_B);
  }, refused('invalid_grant'));
  job.check('1. and at Resource Authorization Server B, before B\'s policy',
    function () {});
  await mapTool(SERVER_A);
  const kept = await redeem(state.a, SERVER_A);
  job.check('2. redeemed at A, A\'s policy keeps one scope of the two the ' +
    'realm would allow', function () {
    assert.ok(narrowedTo(kept), kept.text.slice(0, 400));
    assert.notStrictEqual(state.agent.client, state.world.web);
  });
  job.check('3. client_id is A\'s agent client, not the web client',
    function () {
      assert.notStrictEqual(state.agent.client, state.world.web);
      assert.ok(exchanges.issued(kept), kept.text.slice(0, 300));
    });
  await kit.refusedAs(BASE, 'STS-AGENT-0621', function () {
    return redeem(state.a, SERVER_A, {}, state.world.web);
  }, refused('invalid_grant'));
  job.check('3. the web client cannot present the agent\'s assertion',
    function () {});
  // B's policy runs only once the resource is mapped to B. A resource
  // mapped to A is refused here as the wrong server, before that policy.
  await mapTool(SERVER_B);
  await kit.refusedAs(BASE, 'STS-AGENT-0904', function () {
    return redeem(state.b, SERVER_B);
  }, refused('access_denied'));
  await mapTool(SERVER_A);
  job.check('5. B refuses the same person the realm already allowed, and ' +
    'A\'s allow is not B\'s', function () {});
  log.debug('Leaving audiences().');
}

async function stillThere() {
  log.debug('Entering stillThere().');
  await kit.refusedAs(BASE, 'STS-ADMIN-1143', function () {
    return kit.call('POST', BASE + '/admin-api/authorization-servers/set',
      { id: SERVER_A, member: 'resource_authorization', value: 'nope' });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.ok === false;
  });
  job.check('4. a trust list that is not the configuration is refused',
    function () {});
  const again = await redeem(state.a, SERVER_A);
  job.check('2. refusing a bad configuration leaves A\'s policy in place',
    function () {
      assert.ok(narrowedTo(again), again.text.slice(0, 400));
    });
  log.debug('Leaving stillThere().');
}

async function answered(target) {
  log.debug('Entering answered(). ' + target);
  const response = await fetch(target, { redirect: 'manual' });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in answered(): ' + ((e && e.message) || e));
    json = null;
  }
  log.debug('Leaving answered(). ' + response.status);
  return {
    status: response.status, text: text, json: json || {},
    type: String(response.headers.get('content-type') || ''),
    cache: String(response.headers.get('cache-control') || '')
  };
}

async function protectedResources() {
  log.debug('Entering protectedResources().');
  const resource = BASE + '/payroll';
  const inserted = ROOT + '/.well-known/oauth-protected-resource/realm/' +
    REALM + '/payroll';
  const beforePath = await kit.call('GET', inserted);
  const beforeHost = await kit.call('GET', ROOT +
    '/.well-known/oauth-protected-resource');
  job.check('7. nothing is published until a resource is configured',
    function () {
      assert.strictEqual(beforePath.status, HttpStatus.NOT_FOUND, inserted);
      assert.strictEqual(beforeHost.status, HttpStatus.NOT_FOUND);
    });
  const set = await kit.admin(BASE, '/authorization-servers/set', {
    id: SERVER_A, member: 'resource_authorization',
    value: { issuers: [{ issuer: state.outside.issuer,
      federation: LOGIN_A }],
    policy: { scopes: [state.world.scope] },
    protectedResources: [{ resource: resource, scopes: ['notes.read'],
      resourceName: 'Payroll' }] }
  });
  const setText = JSON.stringify(set);
  privateMatter(setText, 'the protected-resource configuration');
  job.check('7. configuring a resource does not echo its URL', function () {
    assert.ok(setText.indexOf(resource) < 0, setText.slice(0, 400));
    assert.ok(setText.indexOf('/payroll') < 0, setText.slice(0, 400));
  });
  const doc = await answered(inserted);
  privateMatter(doc.text, 'the protected resource document');
  job.check('7. the inserted URL serves that resource and this server',
    function () {
      assert.strictEqual(doc.status, HttpStatus.OK, doc.text.slice(0, 300));
      assert.ok(doc.type.indexOf('application/json') >= 0, doc.type);
      assert.strictEqual(doc.cache.split(',')[0].trim(), 'no-store',
        doc.cache);
      assert.strictEqual(doc.json.resource, resource);
      assert.deepStrictEqual(doc.json.authorization_servers, [state.a]);
      assert.deepStrictEqual(doc.json.scopes_supported, ['notes.read']);
      assert.strictEqual(doc.json.resource_name, 'Payroll');
      assert.strictEqual(doc.json.jwks_uri, undefined);
      assert.strictEqual(doc.json.signed_metadata, undefined);
    });
  const asked = 'https://evil.example/payroll';
  const queried = await answered(inserted + '?resource=' +
    encodeURIComponent(asked));
  job.check('7. a query does not choose the document', function () {
    assert.strictEqual(queried.status, HttpStatus.OK);
    assert.strictEqual(queried.json.resource, resource);
    assert.ok(queried.text.indexOf('evil.example') < 0,
      queried.text.slice(0, 400));
  });
  const aOauth = await document(
    '/.well-known/oauth-authorization-server/' + SERVER_A);
  const aOidc = await document('/' + SERVER_A +
    '/.well-known/openid-configuration');
  const bOauth = await document(
    '/.well-known/oauth-authorization-server/' + SERVER_B);
  const bOidc = await document('/' + SERVER_B +
    '/.well-known/openid-configuration');
  const idpOauth = await document(
    '/.well-known/oauth-authorization-server');
  const idpOidc = await document('/.well-known/openid-configuration');
  privateMatter(JSON.stringify(aOauth), 'A after publication');
  job.check('7. only the configured server lists the resource',
    function () {
      assert.deepStrictEqual(aOauth.protected_resources, [resource]);
      assert.deepStrictEqual(aOidc.protected_resources, [resource]);
      assert.strictEqual(bOauth.protected_resources, undefined);
      assert.strictEqual(bOidc.protected_resources, undefined);
      assert.strictEqual(idpOauth.protected_resources, undefined);
      assert.strictEqual(idpOidc.protected_resources, undefined);
    });
  const other = await kit.call('GET', ROOT +
    '/.well-known/oauth-protected-resource/realm/' + REALM + '/other');
  job.check('7. another path under the realm is not a document',
    function () {
      assert.strictEqual(other.status, HttpStatus.NOT_FOUND);
    });
  const bad = await kit.refusedAs(BASE, 'STS-ADMIN-1144', function () {
    return kit.call('POST', BASE + '/admin-api/authorization-servers/set',
      { id: SERVER_A, member: 'resource_authorization',
        value: { issuers: [{ issuer: state.outside.issuer,
          federation: LOGIN_A }],
        policy: { scopes: [state.world.scope] },
        protectedResources: [{ resource: 'http://payroll.example/x' }] } });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.ok === false;
  });
  const kept = await answered(inserted);
  job.check('7. a resource that is not https leaves the document',
    function () {
      assert.ok(bad.text.indexOf('resource_authorization') < 0,
        bad.text.slice(0, 300));
      assert.strictEqual(kept.status, HttpStatus.OK);
      assert.strictEqual(kept.json.resource, resource);
    });
  log.debug('Leaving protectedResources().');
}

async function main() {
  log.debug('Entering main().');
  await setUp();
  await discovery();
  await protectedResources();
  await subjects();
  await audiences();
  await stillThere();
  assert.ok(job.checks >= 10, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
