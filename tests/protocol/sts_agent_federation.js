// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_federation.js
//
// ===========================================================================
// TWO REALMS AS TWO ISSUERS: NEITHER AUTHORIZES ANYTHING IN THE OTHER
// (#3028, section 20).
//
// Each realm has a person, an agent and a live delegation between them. The second TRUSTS the first: its real issuer identifier and
// its real published keys are registered as an identity provider for agents.
// Trust is only in what an assertion of the right kind says.
//
// 1. The first realm's own token for its agent is no assertion in the
//    second, whoever presents it and however it is typed.
// 2. It is not a token of the second's either: introspection knows nothing.
// 3. An agent of the first is no agent in the second.
// 4. The second realm issues to its own agent for its own person throughout,
//    so each refusal is about where the token came from.
//
// `local: true`. The realms are removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const facts = require('./service_facts.js');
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

const log = require('bunyan').createLogger({ name: 'sts_agent_federation',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const job = kit.counter(log);

function refused(error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token;
  };
}

const FIRST = ('aga' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const SECOND = ('agb' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);

async function realm(id) {
  log.debug('Entering realm(). ' + id);
  const base = ROOT + '/realm/' + id;
  await kit.admin(ROOT, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'agent federation (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const world = await exchanges.world(base);
  const agent = await world.agent('desk');
  const about = await kit.call('GET', base +
    '/.well-known/oauth-authorization-server');
  const keys = await kit.call('GET', about.json.jwks_uri);
  const got = await world.exchange(agent.client, await world.signIn());
  assert.ok(exchanges.issued(got), got.text.slice(0, 300));
  log.debug('Leaving realm().');
  return { base: base, world: world, agent: agent, keys: keys.json,
           issuer: about.json.issuer, token: got.json.access_token };
}

async function main() {
  log.debug('Entering main().');
  const first = await realm(FIRST);
  const second = await realm(SECOND);
  await kit.admin(second.base, '/federation/create', { id: 'first',
    role: 'service-provider', protocol: 'oidc', peer: first.issuer });
  await kit.admin(second.base, '/agent-platforms/register', {
    name: 'The first realm', profile: 'id-jag', issuer: first.issuer,
    jwks: JSON.stringify({ keys: first.keys.keys.filter(function (one) {
      return one.kty === 'RSA' || one.kty === 'EC';
    }) }), federation: 'first', scopes: [second.world.scope],
    audiences: [second.world.audience] });
  const theirs = exchanges.claimsOf(first.token);
  await kit.admin(second.base, '/users/federation-link', {
    user: second.world.username, relationship: 'first',
    subject: theirs.sub });
  const present = function (form) {
    return second.world.token(second.agent.client, Object.assign({
      resource: second.world.audience, scope: second.world.scope }, form));
  };
  // A platform's registration declares nobody whose assertions are about
  // people, so these two are from an issuer this realm does not know.
  const plain = await present({ grant_type: platforms.GRANT,
    assertion: first.token });
  job.check('1. the first realm\'s token is no assertion about its person',
    function () {
      assert.ok(refused('invalid_grant')(plain), plain.text.slice(0, 300));
    });
  const typed = await present({ grant_type: exchanges.EXCHANGE,
    subject_token: first.token, subject_token_type: exchanges.TYPE + 'jwt' });
  job.check('1. nor is it a subject_token of type jwt', function () {
    assert.ok(typed.status === HttpStatus.BAD_REQUEST &&
      !typed.json.access_token, typed.text.slice(0, 300));
  });
  // Product verifies every subject_token first, and development reads one it
  // cannot verify and holds it to whose client presents it.
  const product = await facts.isProduct(second.base + '/admin-api');
  await kit.refusedAs(second.base, product ? 'STS-OAUTH-0555'
    : 'STS-AGENT-0602', function () {
    return present({ grant_type: exchanges.EXCHANGE,
      subject_token: first.token,
      subject_token_type: exchanges.TYPE + 'access_token' });
  }, refused('invalid_request'));
  job.check('1. nor one of type access_token', function () {});
  const seen = await kit.call('POST', second.base + '/oauth2/introspect',
    new URLSearchParams({ client_id: second.agent.client,
      client_secret: second.world.secretOf(second.agent.client),
      token: first.token }));
  job.check('2. introspection in the second realm knows nothing of it',
    function () {
      assert.ok(seen.status === HttpStatus.OK &&
        seen.json.active === false && Object.keys(seen.json).length === 1,
      seen.text.slice(0, 300));
    });
  const agents = await kit.call('GET', second.base +
    '/admin-api/agents?agent=' + first.agent.id);
  job.check('3. the first realm\'s agent is none of the second\'s',
    function () {
      assert.ok(agents.text.indexOf('desk ' + first.world.stamp) < 0,
        agents.text.slice(0, 300));
    });
  const own = await second.world.exchange(second.agent.client,
    await second.world.signIn());
  job.check('4. the second realm still issues to its own agent',
    function () {
      assert.ok(exchanges.issued(own), own.text.slice(0, 300));
      const claims = exchanges.claimsOf(own.json.access_token);
      assert.ok(claims.iss === second.issuer &&
        claims.act.sub === second.agent.urn &&
        claims.sts_origin === undefined, JSON.stringify(claims));
    });
  assert.ok(job.checks >= 6, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: FIRST });
  await kit.admin(ROOT, '/realms/remove', { id: SECOND });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
