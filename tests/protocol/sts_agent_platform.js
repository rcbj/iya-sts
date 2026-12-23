// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_platform.js
//
// ===========================================================================
// AN ASSERTION ABOUT AN AGENT FROM ANOTHER ISSUER (#3028, section 20), OVER
// HTTP.
//
// An application of the realm declares an outside issuer whose assertions
// about PEOPLE are accepted (RFC 7523). Everything below is signed with that
// issuer's real key, so each refusal is of what the assertion says and not of
// its signature.
//
// 1. A person's assertion is still accepted from an ordinary client.
// 2. With no platform registered, an assertion that declares itself a
//    workload grant or an identity assertion is not, from anybody.
// 3. A plain assertion never names an agent of this realm, as its subject or
//    as an actor, and an agent's own client never presents one.
// 4. Nor does either token of an exchange, and neither grant is a token to
//    exchange or a type an exchange issues.
//
// `local: true`. The realm is removed.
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

const log = require('bunyan').createLogger({ name: 'sts_agent_platform',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agf' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const SECRET = 'Secret-' + kit.stamp() + kit.stamp();
const PORTAL = 'agf-portal-' + STAMP;
const JWT = exchanges.TYPE + 'jwt';

const job = kit.counter(log);
const state = {};

function refused(error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token;
  };
}

// The ordinary client that may present an assertion.
function portal(form) {
  log.debug('Entering portal().');
  log.debug('Leaving portal().');
  return kit.call('POST', BASE + '/oauth2/token', new URLSearchParams(
    Object.assign({ client_id: PORTAL, client_secret: SECRET,
      scope: exchanges.SCOPE, resource: state.world.audience }, form)));
}

function present(claims, typ) {
  log.debug('Entering present(). ' + typ);
  log.debug('Leaving present().');
  return portal({ grant_type: platforms.GRANT,
    assertion: state.outside.sign(Object.assign({ aud: state.issuer,
      sub: state.world.username }, claims), { typ: typ || 'JWT' }) });
}

async function setUp() {
  log.debug('Entering setUp().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent platforms (#3028)',
    overrides: { 'mail.transport': 'off' } });
  state.world = await exchanges.world(BASE);
  state.outside = platforms.issuer('https://people-' + STAMP +
    '.example.com');
  await kit.admin(BASE, '/applications/create', { identifier: PORTAL,
    kind: 'oauth2-client', name: PORTAL, protocols: ['oauth2'],
    fields: { oauthClientId: [PORTAL], oauthClientSecret: SECRET,
      oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthAllowedScope: [exchanges.SCOPE],
      oauthGrantType: [platforms.GRANT,
        'urn:ietf:params:oauth:grant-type:token-exchange'],
      oauthAssertionIssuer: [state.outside.issuer],
      oauthJwks: JSON.stringify(state.outside.jwks) } });
  state.agent = await state.world.agent('local');
  const about = await kit.call('GET', BASE +
    '/.well-known/openid-configuration');
  state.issuer = about.json.issuer;
  assert.ok(state.issuer, about.text.slice(0, 200));
  log.debug('Leaving setUp().');
}

async function undeclared() {
  log.debug('Entering undeclared().');
  const person = await present({});
  job.check('1. a person\'s assertion is accepted', function () {
    assert.ok(exchanges.issued(person), person.text.slice(0, 300));
  });
  state.person = person.json.access_token;
  for (const typ of [platforms.WAG, platforms.ID_JAG,
    'application/' + platforms.WAG]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0600', function () {
      return present({}, typ);
    }, refused('invalid_grant'));
    job.check('2. with no platform registered, a "' + typ +
      '" is refused', function () {});
  }
  const naming = {
    'as its subject': { sub: state.agent.urn },
    'by its bare id': { sub: state.agent.id },
    'as the actor': { act: { sub: state.agent.urn } }
  };
  for (const how of Object.keys(naming)) {
    await kit.refusedAs(BASE, 'STS-AGENT-0601', function () {
      return present(naming[how]);
    }, refused('invalid_grant'));
    job.check('3. an assertion that names a local agent ' + how +
      ' is refused', function () {});
  }
  log.debug('Leaving undeclared().');
}

async function exchanged() {
  log.debug('Entering exchanged().');
  const swap = function (form) {
    return portal(Object.assign({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: state.person,
      subject_token_type: exchanges.TYPE + 'access_token' }, form));
  };
  const signed = function (claims, typ) {
    return state.outside.sign(Object.assign({ aud: state.issuer,
      sub: state.world.username }, claims), { typ: typ || 'JWT' });
  };
  const cases = [
    ['STS-AGENT-0601', 'a subject_token naming a local agent',
      { subject_token: signed({ sub: state.agent.urn }),
        subject_token_type: JWT }],
    ['STS-AGENT-0601', 'an actor_token naming one',
      { actor_token: signed({ sub: state.agent.urn }),
        actor_token_type: JWT }],
    ['STS-AGENT-0604', 'a workload grant as the subject_token',
      { subject_token: signed({}, platforms.WAG),
        subject_token_type: JWT }],
    ['STS-AGENT-0603', 'a request for a workload grant',
      { requested_token_type: exchanges.TYPE + 'wag' }],
    ['STS-AGENT-0603', 'a request for an identity assertion',
      { requested_token_type: exchanges.TYPE + 'id-jag' }]
  ];
  for (const one of cases) {
    await kit.refusedAs(BASE, one[0], function () {
      return swap(one[2]);
    }, refused('invalid_request'));
    job.check('4. an exchange refuses ' + one[1], function () {});
  }
  // The agent's own client holds a live delegation from this person.
  await kit.refusedAs(BASE, 'STS-AGENT-0602', function () {
    return state.world.exchange(state.agent.client, signed({}),
      { subject_token_type: JWT });
  }, refused('invalid_request'));
  job.check('3. an agent\'s own client presents no person\'s assertion',
    function () {});
  log.debug('Leaving exchanged().');
}

async function main() {
  log.debug('Entering main().');
  await setUp();
  await undeclared();
  await exchanged();
  assert.ok(job.checks >= 13, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
