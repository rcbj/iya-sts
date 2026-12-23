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
// 5. With a platform registered, by a Security Administrator's /admin-api
//    act, each thing wrong with a grant is its own refusal.
// 6. A valid one is issued the agent's token on the sponsor's delegation,
//    bound to the key it proved, once; and nothing without the delegation.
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
  state.profiles = about.json.authorization_grant_profiles_supported;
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

async function registered() {
  log.debug('Entering registered().');
  const platform = platforms.issuer('https://platform-' + STAMP +
    '.example.com');
  const stranger = platforms.issuer(platform.issuer);
  const holder = platforms.issuer('holder');
  const target = BASE + '/oauth2/token';
  const dn = await kit.personDn(BASE, state.world.username);
  const machine = await kit.host(BASE, dn, state.agent.client + '-platform');
  const wrong = await kit.call('POST', BASE +
    '/admin-api/agent-platforms/register', { name: 'none' });
  job.check('5. an incomplete registration is refused', function () {
    assert.ok(wrong.status >= HttpStatus.BAD_REQUEST &&
      wrong.json.ok !== true, wrong.text.slice(0, 300));
  });
  const made = await kit.admin(BASE, '/agent-platforms/register', {
    name: 'Night shift', profile: 'wag', issuer: platform.issuer,
    jwks: JSON.stringify(platform.jwks), sponsor: state.world.username,
    host: machine.id, scopes: [exchanges.SCOPE],
    audiences: [state.world.audience] });
  const listed = await kit.call('GET', BASE +
    '/admin-api/agent-platforms?platform=' + made.platform.id);
  const about = await kit.call('GET', BASE +
    '/.well-known/oauth-authorization-server');
  job.check('5. the metadata names the profile once one is registered',
    function () {
      assert.ok(state.profiles === undefined && JSON.stringify(
        about.json.authorization_grant_profiles_supported) ===
        '["urn:ietf:params:oauth:grant-profile:wag"]',
      about.text.slice(0, 300));
    });
  job.check('5. a registration is read back', function () {
    assert.ok(listed.status === HttpStatus.OK &&
      listed.text.indexOf(platform.issuer) > 0, listed.text.slice(0, 300));
  });
  const worker = await state.world.agent('worker', true);
  await kit.admin(BASE, '/agents/issueCredential', { id: worker.id,
    kind: 'workload', issuer: platform.issuer, subject: 'worker-7' });

  // A grant with no client, as the profile allows, and a DPoP proof.
  const redeem = function (claims, header, how) {
    const h = how || {};
    return kit.call('POST', target, new URLSearchParams({
      grant_type: platforms.GRANT, scope: exchanges.SCOPE,
      resource: state.world.audience,
      assertion: (h.signer || platform).sign(Object.assign({
        aud: state.issuer, sub: 'worker-7' }, claims),
      Object.assign({ typ: platforms.WAG }, header)) }),
    h.bare ? {} : { DPoP: holder.proof(target) });
  };
  const now = Math.floor(Date.now() / 1000);
  const cases = [
    ['STS-AGENT-0600', 'of the other kind', {},
      { typ: platforms.ID_JAG }],
    ['STS-AGENT-0613', 'with no subject', { sub: undefined }],
    ['STS-AGENT-0614', 'signed with another key', {},
      { kid: platform.kid }, { signer: stranger }],
    ['STS-AGENT-0614', 'that brings its own key', {},
      { kid: undefined, jwk: stranger.jwks.keys[0] }, { signer: stranger }],
    ['STS-AGENT-0615', 'for the token endpoint', { aud: target }],
    ['STS-AGENT-0615', 'for two audiences',
      { aud: [state.issuer, 'https://other.example'] }],
    ['STS-AGENT-0616', 'that has expired',
      { iat: now - 7200, exp: now - 3600 }],
    ['STS-AGENT-0616', 'not valid yet', { nbf: now + 3600 }],
    ['STS-AGENT-0617', 'with no key proven', {}, {}, { bare: true }],
    ['STS-AGENT-0617', 'bound to another key',
      { cnf: { jkt: 'B'.repeat(43) } }]
  ];
  for (const one of cases) {
    await kit.refusedAs(BASE, one[0], function () {
      return redeem(one[2], one[3], one[4]);
    }, refused('invalid_grant'));
    job.check('5. a workload grant ' + one[1] + ' is refused',
      function () {});
  }
  await kit.refusedAs(BASE, 'STS-AGENT-0398', function () {
    return redeem({});
  }, refused('access_denied'));
  job.check('6. a valid grant with no delegation behind it is refused',
    function () {});
  const bare = await state.world.empty(worker, function () {
    return redeem({});
  });
  job.check('6. nor is one whose delegation would list no operations',
    function () {
      assert.ok(bare.status === HttpStatus.BAD_REQUEST &&
        bare.json.error === 'access_denied', bare.text.slice(0, 300));
    });
  await state.world.delegation(worker);
  const spent = platform.sign({ aud: state.issuer, sub: 'worker-7' },
    { typ: platforms.WAG });
  const send = function (assertion) {
    return kit.call('POST', target, new URLSearchParams({
      grant_type: platforms.GRANT, scope: exchanges.SCOPE,
      resource: state.world.audience, assertion: assertion }),
    { DPoP: holder.proof(target) });
  };
  const got = await send(spent);
  const claims = exchanges.issued(got)
    ? exchanges.claimsOf(got.json.access_token) : null;
  job.check('6. with a delegation it is issued the agent\'s token, bound ' +
    'to its key, with no refresh token', function () {
    assert.ok(claims && got.json.token_type === 'DPoP' &&
      got.json.refresh_token === undefined &&
      claims.sub === worker.urn && claims.cnf && claims.cnf.jkt &&
      claims.situation === 'agent-for-sponsor' && claims.sessionId &&
      claims.relationshipId && claims.exp - claims.iat <= 121 &&
      claims.sts_origin.iss === platform.issuer &&
      claims.sts_origin.sub === 'worker-7',
    got.text.slice(0, 300) + ' ' + JSON.stringify(claims));
  });
  const passed = await portal({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: got.json.access_token,
    subject_token_type: exchanges.TYPE + 'access_token' });
  job.check('6. an ordinary client exchanges that token for nothing',
    function () {
      assert.ok(refused('invalid_request')(passed),
        passed.status + ' ' + passed.text.slice(0, 300));
    });
  await kit.refusedAs(BASE, 'STS-AGENT-0618', function () {
    return send(spent);
  }, refused('invalid_grant'));
  job.check('6. and its assertion is good once', function () {});
  const raced = platform.sign({ aud: state.issuer, sub: 'worker-7' },
    { typ: platforms.WAG });
  const answers = await Promise.all([0, 1, 2, 3, 4].map(function () {
    return send(raced);
  }));
  job.check('6. also for five requests at once', function () {
    assert.strictEqual(answers.filter(function (one) {
      return one.status === HttpStatus.OK;
    }).length, 1, JSON.stringify(answers.map(function (one) {
      return one.status + ' ' + one.text.slice(0, 120);
    })));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0625', function () {
    return redeem({ sub: 'worker-8' });
  }, refused('invalid_grant'));
  job.check('6. an agent this realm does not know is refused',
    function () {});
  await kit.admin(BASE, '/agent-platforms/suspend',
    { id: made.platform.id });
  await kit.refusedAs(BASE, 'STS-AGENT-0600', function () {
    return redeem({});
  }, refused('invalid_grant'));
  job.check('5. a grant of a suspended registration is refused',
    function () {});
  const id = made.platform.id;
  const read = function () {
    return kit.call('GET', BASE + '/admin-api/agent-platforms?platform=' +
      id);
  };
  await kit.admin(BASE, '/agent-platforms/update',
    { id: id, name: 'Day shift' });
  const renamed = await read();
  await kit.admin(BASE, '/agent-platforms/resume', { id: id });
  const again = await redeem({});
  job.check('5. a change keeps it suspended, and resumed its grants are ' +
    'redeemed again', function () {
    assert.strictEqual(renamed.json.platforms[0].name, 'Day shift');
    assert.strictEqual(renamed.json.platforms[0].status, 'suspended');
    assert.strictEqual(again.status, HttpStatus.OK,
      again.text.slice(0, 300));
  });
  await kit.admin(BASE, '/agent-platforms/remove', { id: id });
  const gone = await read();
  await kit.refusedAs(BASE, 'STS-AGENT-0600', function () {
    return redeem({});
  }, refused('invalid_grant'));
  job.check('5. a removed registration is gone, and so are its grants',
    function () {
      assert.strictEqual(gone.status, HttpStatus.NOT_FOUND,
        gone.text.slice(0, 300));
    });
  log.debug('Leaving registered().');
}

async function main() {
  log.debug('Entering main().');
  await setUp();
  await undeclared();
  await exchanged();
  await registered();
  assert.ok(job.checks >= 33, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
