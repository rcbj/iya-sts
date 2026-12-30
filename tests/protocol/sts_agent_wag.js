// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_wag.js
//
// ===========================================================================
// AN AGENT OF ONE REALM GOES TO ANOTHER AS ITSELF (#3517), OVER HTTP.
//
// Two realms, each an authorization server with keys of its own. The first
// issues its agent a Workload Authorization Grant (an RFC 8693 exchange of
// the agent's own token). The second has registered the first as a platform,
// and redeems it (RFC 7523) for a token of its own agent.
//
// 1. Each metadata document says what its realm does.
// 2. None is issued before an administrator lists the other server.
// 3. What the grant says, and that it is no token here.
// 4. The second realm redeems it once, with the key it names and no other.
// 5. Its registration decides who may present one, and what a platform's
//    claims allow. A refusal says where to read on.
// 6. Only the agent's own token gets one.
//
// `local: true`. The realms are removed.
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

const log = require('bunyan').createLogger({ name: 'sts_agent_wag',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const WAG = exchanges.TYPE + 'wag';
const PROFILE = 'urn:ietf:params:oauth:grant-profile:wag';
const job = kit.counter(log);
const FIRST = ('agw1' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const SECOND = ('agw2' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);

function refused(error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token && r.text.indexOf('STS-AGENT') < 0;
  };
}

async function realm(id) {
  log.debug('Entering realm(). ' + id);
  const base = ROOT + '/realm/' + id;
  await kit.admin(ROOT, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'workload grants (#3517)',
    overrides: { 'mail.transport': 'off' } });
  const world = await exchanges.world(base);
  const agent = await world.agent('desk', true);
  const about = await kit.call('GET', base +
    '/.well-known/oauth-authorization-server');
  const keys = await kit.call('GET', about.json.jwks_uri);
  log.debug('Leaving realm().');
  return { base: base, world: world, agent: agent, about: about.json,
           issuer: about.json.issuer, keys: keys.json,
           target: base + '/oauth2/token' };
}

async function main() {
  log.debug('Entering main().');
  const [first, second] = [await realm(FIRST), await realm(SECOND)];
  const holder = platforms.issuer('holder');
  const thief = platforms.issuer('thief');

  // --- 1 and 2. Issuing.
  job.check('1. the first realm says it issues one', function () {
    assert.ok((first.about.identity_chaining_requested_token_types_supported ||
      []).indexOf(WAG) >= 0, JSON.stringify(first.about).slice(0, 400));
  });
  const own = await first.world.token(first.agent.client, {
    grant_type: 'client_credentials' }, '', {
    DPoP: holder.proof(first.target) });
  assert.ok(exchanges.issued(own), 'the agent\'s own token: ' +
    own.text.slice(0, 400));
  const issue = function (extra, key) {
    return first.world.token(first.agent.client, Object.assign({
      grant_type: exchanges.EXCHANGE, requested_token_type: WAG,
      subject_token: own.json.access_token,
      subject_token_type: exchanges.TYPE + 'access_token',
      audience: second.issuer }, extra || {}), '',
    { DPoP: (key || holder).proof(first.target) });
  };
  await kit.refusedAs(first.base, 'STS-AGENT-0972', issue,
    refused('invalid_target'));
  job.check('2. none is issued for a server nobody listed', function () {});
  await kit.admin(first.base, '/applications/add', {
    application: first.agent.client,
    attribute: 'oauthWorkloadGrantAudience', value: second.issuer });
  const made = await issue();
  assert.ok(exchanges.issued(made), made.text.slice(0, 400));
  const claims = exchanges.claimsOf(made.json.access_token);
  job.check('3. a grant is issued about the agent, for that server and ' +
    'bound to its key', function () {
    assert.strictEqual(made.json.token_type, 'N_A');
    assert.strictEqual(made.json.issued_token_type, WAG);
    assert.strictEqual(claims.iss, first.issuer);
    assert.strictEqual(claims.sub, first.agent.urn);
    assert.strictEqual(claims.aud, second.issuer);
    assert.ok(claims.cnf && claims.cnf.jkt && claims.exp - claims.iat <= 300,
      JSON.stringify(claims));
  });
  const seen = await first.world.introspect(made.json.access_token);
  job.check('3. it is no token of the realm that issued it', function () {
    assert.strictEqual(seen.active, false, JSON.stringify(seen));
  });

  // --- 4. Redeeming it in the second realm.
  await kit.admin(second.base, '/agents/issueCredential', {
    id: second.agent.id, kind: 'workload', issuer: first.issuer,
    subject: first.agent.urn });
  await second.world.delegation(second.agent);
  const hosts = await kit.call('GET', second.base + '/admin-api/agent-hosts');
  const host = (hosts.json.hosts || []).filter(function (one) {
    return one.clientId === second.agent.client;
  })[0];
  assert.ok(host, 'the second realm\'s host: ' + hosts.text.slice(0, 300));
  const registration = await kit.admin(second.base,
    '/agent-platforms/register', { name: 'The first realm', profile: 'wag',
      issuer: first.issuer, binding: 'assertion',
      jwks: JSON.stringify({ keys: first.keys.keys.filter(function (one) {
        return one.kty === 'RSA' || one.kty === 'EC';
      }) }), sponsor: second.world.username, host: host.id,
      scopes: [second.world.scope], audiences: [second.world.audience] });
  const after = await kit.call('GET', second.base +
    '/.well-known/oauth-authorization-server');
  job.check('1. and the second that it redeems one', function () {
    assert.ok((after.json.authorization_grant_profiles_supported || [])
      .indexOf(PROFILE) >= 0, after.text.slice(0, 400));
  });
  const redeem = function (assertion, key) {
    return kit.call('POST', second.target, new URLSearchParams({
      grant_type: platforms.GRANT, assertion: assertion,
      scope: second.world.scope, resource: second.world.audience }),
    key ? { DPoP: key.proof(second.target) } : {});
  };
  const grant = async function () {
    const r = await issue();
    assert.ok(exchanges.issued(r), r.text.slice(0, 400));
    return r.json.access_token;
  };
  const stolen = await grant();
  for (const key of [thief, null]) {
    await kit.refusedAs(second.base, 'STS-AGENT-0617', function () {
      return redeem(stolen, key);
    }, refused('invalid_grant'));
  }
  job.check('4. a stolen grant is no use without the agent\'s key',
    function () {});
  const once = await grant();
  const good = await redeem(once, holder);
  job.check('4. the agent redeems its own for a token of its agent there',
    function () {
      assert.ok(exchanges.issued(good), good.text.slice(0, 400));
      const said = exchanges.claimsOf(good.json.access_token);
      assert.strictEqual(said.iss, second.issuer);
      assert.ok(JSON.stringify(said).indexOf(second.agent.urn) > 0,
        JSON.stringify(said));
      assert.strictEqual(good.json.refresh_token, undefined);
    });
  // The grant type for an assertion that names a DPoP key is one too.
  const bound = await kit.call('POST', second.target, new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-dpop',
    assertion: await grant(), scope: second.world.scope,
    resource: second.world.audience }),
  { DPoP: holder.proof(second.target) });
  job.check('4. and under the JWT DPoP grant', function () {
    assert.ok(exchanges.issued(bound), bound.text.slice(0, 400));
  });
  const again = await redeem(once, holder);
  job.check('4. once', function () {
    assert.ok(refused('invalid_grant')(again), again.text.slice(0, 400));
  });
  const back = await kit.call('POST', first.target, new URLSearchParams({
    grant_type: platforms.GRANT, assertion: await grant() }),
  { DPoP: holder.proof(first.target) });
  job.check('4. and only in the realm it is for', function () {
    assert.ok(back.status === HttpStatus.BAD_REQUEST &&
      !back.json.access_token, back.text.slice(0, 400));
  });

  // --- 5. The registration's own limits, for a platform of this job's.
  const other = platforms.issuer('https://platform-' + STAMP +
    '.example.com');
  await kit.admin(second.base, '/agents/issueCredential', {
    id: second.agent.id, kind: 'workload', issuer: other.issuer,
    subject: 'desk-7' });
  await kit.admin(second.base, '/agent-platforms/register', {
    name: 'Rules', profile: 'wag', issuer: other.issuer,
    jwks: JSON.stringify(other.jwks), binding: 'assertion',
    sponsor: second.world.username, host: host.id,
    scopes: [second.world.scope], audiences: [second.world.audience],
    rules: [{ claim: 'roles', value: 'reader',
      scopes: [second.world.scope] }] });
  // The holder's thumbprint, as the first realm wrote it in its grant.
  const theirs = function (extra) {
    return other.sign(Object.assign({ aud: second.issuer, sub: 'desk-7',
      roles: ['reader'], cnf: claims.cnf }, extra || {}),
    { typ: platforms.WAG });
  };
  let last = null;
  const kept = function (code, error, extra) {
    return kit.refusedAs(second.base, code, async function () {
      last = await redeem(theirs(extra), holder);
      return last;
    }, refused(error));
  };
  await kept('STS-AGENT-0979', 'invalid_grant', { cnf: undefined });
  job.check('5. a grant that names no key is refused, and says where to ' +
    'read on', function () {
    assert.ok(/^https:\/\/.+#when-a-workload-grant-is-refused$/.test(
      last.json.error_uri), last.text.slice(0, 400));
  });
  await kept('STS-AGENT-0978', 'access_denied', { roles: ['guest'] });
  job.check('5. and so is one whose claims no rule allows', function () {});
  const ruled = await redeem(theirs(), holder);
  job.check('5. one whose claim a rule allows is redeemed', function () {
    assert.ok(exchanges.issued(ruled), ruled.text.slice(0, 400));
  });
  await kit.admin(second.base, '/agent-platforms/remove',
    { id: registration.platform.id });
  await kit.refusedAs(second.base, 'STS-AGENT-0600', async function () {
    return redeem(await grant(), holder);
  }, refused('invalid_grant'));
  job.check('5. with the first realm no longer registered, its grants are ' +
    'refused', function () {});

  // --- 6. Only the agent's own token.
  const person = await first.world.signIn();
  await kit.refusedAs(first.base, 'STS-AGENT-0974', function () {
    return issue({ subject_token: person });
  }, refused('invalid_request'));
  job.check('6. a person\'s token is issued no grant', function () {});
  await kit.refusedAs(first.base, 'STS-AGENT-0974', function () {
    return issue({}, thief);
  }, refused('invalid_request'));
  job.check('6. nor is the agent\'s, without its key', function () {});

  assert.ok(job.checks >= 16, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: FIRST });
  await kit.admin(ROOT, '/realms/remove', { id: SECOND });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
