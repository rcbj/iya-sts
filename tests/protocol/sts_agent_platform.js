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
// 7. An ordinary client's token says nothing of the other issuer. An agent's
//    exchange of it does.
// 8. An agent made at its first use, once, up to the registration's limit,
//    and none where the agent would be refused.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const facts = require('./service_facts.js');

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
const PORTAL_SITE = 'https://' + PORTAL + '.example.com/';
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
      scope: state.world.scope, resource: state.world.audience }, form)));
}

// `more` is what else the request says.
function present(claims, typ, more) {
  log.debug('Entering present(). ' + typ);
  log.debug('Leaving present().');
  return portal(Object.assign({ grant_type: platforms.GRANT,
    assertion: state.outside.sign(Object.assign({ aud: state.issuer,
      sub: state.world.username }, claims), { typ: typ || 'JWT' }) }, more));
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
    kind: 'oauth2-client', name: PORTAL, protocols: ['oauth2', 'oidc'],
    fields: { oauthClientId: [PORTAL], oauthClientSecret: SECRET,
      oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthAllowedScope: [state.world.scope, 'openid'],
      oauthDelegatedPermission: [state.world.scope],
      oauthAudience: [PORTAL_SITE],
      appAllowedToDelegateTo: [state.world.tool],
      appDelegationSemantics: ['delegation', 'impersonation'],
      oauthGrantType: [platforms.GRANT, 'refresh_token',
        'urn:ietf:params:oauth:grant-type:token-exchange'],
      oauthAssertionIssuer: [state.outside.issuer],
      oauthJwks: JSON.stringify(state.outside.jwks) } });
  // The tool accepts this client, so that in product mode too an exchange it
  // is refused is refused for what check 6 is about.
  await kit.admin(BASE, '/applications/add', {
    application: state.world.tool, attribute: 'appAllowedToActOnBehalfOf',
    value: PORTAL });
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
  if (await facts.isProduct(BASE + '/admin-api')) {
    // With no client there is nobody the tool's permission was granted to.
    // Only a registered platform's grant is excused from that.
    const alone = function (typ) {
      return kit.call('POST', BASE + '/oauth2/token', new URLSearchParams({
        grant_type: platforms.GRANT, scope: state.world.scope,
        resource: state.world.audience,
        assertion: state.outside.sign({ aud: state.issuer,
          sub: state.world.username }, { typ: typ }) }));
    };
    await kit.refusedAs(BASE, 'STS-OAUTH-0155', function () {
      return alone('JWT');
    }, refused('invalid_scope'));
    job.check('2. in product a person\'s assertion with no client gets no ' +
      'declared permission', function () {});
    await kit.refusedAs(BASE, 'STS-AGENT-0600', function () {
      return alone(platforms.WAG);
    }, refused('invalid_grant'));
    job.check('2. nor does one that only says it is a platform\'s',
      function () {});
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
    ['STS-AGENT-0902', 'a request for an identity assertion made from ' +
      'an access token',
      { requested_token_type: exchanges.TYPE + 'id-jag' }]
  ];
  for (const one of cases) {
    await kit.refusedAs(BASE, one[0], function () {
      return swap(one[2]);
    }, refused('invalid_request'));
    job.check('4. an exchange refuses ' + one[1], function () {});
  }
  await kit.refusedAs(BASE, 'STS-AGENT-0973', function () {
    return swap({ requested_token_type: exchanges.TYPE + 'wag' });
  }, refused('unauthorized_client'));
  job.check('4. an ordinary client is issued no workload grant',
    function () {});
  // The agent's own client holds a live delegation from this person.
  await kit.refusedAs(BASE, 'STS-AGENT-0602', function () {
    return state.world.exchange(state.agent.client, signed({}),
      { subject_token_type: JWT });
  }, refused('invalid_request'));
  job.check('3. an agent\'s own client presents no person\'s assertion',
    function () {});
  log.debug('Leaving exchanged().');
}

// What an agent's exchange says of who the work began with.
async function originAfter(token) {
  log.debug('Entering originAfter().');
  const got = await state.world.exchange(state.agent.client, token);
  assert.ok(exchanges.issued(got), got.text.slice(0, 300));
  log.debug('Leaving originAfter().');
  return exchanges.claimsOf(got.json.access_token).sts_origin;
}

async function began() {
  log.debug('Entering began().');
  const origin = { iss: state.outside.issuer, sub: state.world.username };
  // For the portal itself, which is how an agent's client may exchange it.
  const mine = { scope: 'openid', resource: PORTAL_SITE };
  const got = await present({}, 'JWT', mine);
  const token = got.json.access_token;
  assert.ok(exchanges.issued(got), got.text.slice(0, 300));
  job.check('7. an ordinary client\'s token does not name the other issuer',
    function () {
      assert.strictEqual(exchanges.claimsOf(token).sts_origin, undefined);
    });
  const direct = await originAfter(token);
  job.check('7. an agent\'s exchange of it does', function () {
    assert.deepStrictEqual(direct, origin);
  });
  const again = await portal(Object.assign({ grant_type: 'refresh_token',
    refresh_token: got.json.refresh_token || '' }, mine));
  assert.ok(exchanges.issued(again), again.text.slice(0, 300));
  const renewed = await originAfter(again.json.access_token);
  job.check('7. also after the client renewed it', function () {
    assert.strictEqual(exchanges.claimsOf(again.json.access_token)
      .sts_origin, undefined);
    assert.deepStrictEqual(renewed, origin);
  });
  const passed = await portal(Object.assign({
    grant_type: exchanges.EXCHANGE,
    subject_token: again.json.access_token,
    subject_token_type: exchanges.TYPE + 'access_token',
    exchange_semantics: 'impersonation' }, mine));
  assert.ok(exchanges.issued(passed), passed.text.slice(0, 300));
  const second = await originAfter(passed.json.access_token);
  job.check('7. or exchanged it itself', function () {
    assert.strictEqual(exchanges.claimsOf(passed.json.access_token)
      .sts_origin, undefined);
    assert.deepStrictEqual(second, origin);
  });
  const own = await originAfter(await state.world.signIn());
  job.check('7. work that began here has none', function () {
    assert.strictEqual(own, undefined);
  });
  log.debug('Leaving began().');
}

// A token of the machine client that carries admin:write and not
// admin:security, as a header.
async function writeOnly() {
  log.debug('Entering writeOnly().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET is set');
  const minted = await kit.call('POST', ROOT + '/oauth2/token',
    new URLSearchParams({ grant_type: 'client_credentials',
      client_id: 'sts-api-client', client_secret: secret,
      scope: 'admin:read admin:write', resource: ROOT + '/admin-api' }));
  assert.ok(minted.json.access_token, minted.text.slice(0, 300));
  log.debug('Leaving writeOnly().');
  return { Authorization: 'Bearer ' + minted.json.access_token };
}

async function firstUse() {
  log.debug('Entering firstUse().');
  const platform = platforms.issuer('https://first-' + STAMP +
    '.example.com');
  const holder = platforms.issuer('holder');
  const dn = await kit.personDn(BASE, state.world.username);
  // The host runs an application of its own (#3521).
  const machine = await kit.host(BASE, dn, await kit.hostApplication(BASE,
    state.agent.client + '-first'));
  const body = { name: 'First use', profile: 'wag',
    issuer: platform.issuer, jwks: JSON.stringify(platform.jwks),
    sponsor: state.world.username, host: machine.id,
    scopes: [state.world.scope], audiences: [state.world.audience],
    firstUse: true, operations: ['read'], agentLimit: 2 };
  const register = function (more, headers) {
    return kit.call('POST', BASE + '/admin-api/agent-platforms/register',
      Object.assign({}, body, more), headers);
  };
  const weak = await writeOnly();
  // The API's gate refuses it before the access-control policy is asked,
  // which refuses it too: STS-AGENT-0611, `tests/agent_admin_policy.js`.
  await kit.refusedAs(BASE, 'STS-API-0138', function () {
    return register({}, weak);
  }, function (r) {
    return r.status === HttpStatus.FORBIDDEN && !r.json.platform;
  });
  job.check('8. an administrator who is no Security Administrator ' +
    'registers no platform', function () {});
  await kit.refusedAs(BASE, 'STS-AGENT-0610', function () {
    return register({ sponsor: 'nobody-' + STAMP });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.ok === false;
  });
  job.check('8. nor does anybody one that no person here answers for',
    function () {});
  const none = await kit.call('GET', BASE + '/admin-api/agent-platforms');
  job.check('8. and neither is stored', function () {
    assert.ok(none.status === HttpStatus.OK &&
      none.text.indexOf(platform.issuer) < 0, none.text.slice(0, 300));
  });
  await kit.admin(BASE, '/agent-platforms/register', body);
  const redeem = function (sub) {
    const target = BASE + '/oauth2/token';
    return kit.call('POST', target, new URLSearchParams({
      grant_type: platforms.GRANT, scope: state.world.scope,
      resource: state.world.audience,
      assertion: platform.sign({ aud: state.issuer, sub: sub },
        { typ: platforms.WAG }) }), { DPoP: holder.proof(target) });
  };
  const agentOf = function (r) {
    return exchanges.issued(r)
      ? exchanges.claimsOf(r.json.access_token).sub : '';
  };
  const hold = await kit.hold(BASE, dn, machine.id);
  for (const sub of ['held-1', 'held-2']) {
    await kit.refusedAs(BASE, 'STS-AGENT-0223', function () {
      return redeem(sub);
    }, refused('access_denied'));
  }
  job.check('8. while its sponsor is held there a first use is refused',
    function () {});
  await kit.admin(BASE, '/agent-holds/restore', { holdId: hold });
  // Requests that lose the race are told to ask again.
  const together = await Promise.all([0, 1, 2, 3].map(function () {
    return redeem('first');
  }));
  const later = await redeem('first');
  job.check('8. an agent is made at its first use, and once for four ' +
    'requests at once', function () {
    const made = together.concat(later).map(agentOf).filter(Boolean);
    assert.ok(agentOf(later) && made.length >= 2 &&
      made.every(function (one) {
        return one === made[0];
      }) && together.every(function (one) {
      return exchanges.issued(one) ||
        one.status === HttpStatus.SERVICE_UNAVAILABLE;
    }), together.concat(later).map(function (one) {
      return one.status + ' ' + one.text.slice(0, 160);
    }).join('\n'));
  });
  const second = await redeem('second');
  job.check('8. the refused ones took no place: the limit still allows ' +
    'another', function () {
    assert.ok(agentOf(second) && agentOf(second) !== agentOf(later),
      second.text.slice(0, 300));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0628', function () {
    return redeem('third');
  }, refused('access_denied'));
  job.check('8. and no more than the limit are made', function () {});
  log.debug('Leaving firstUse().');
}

async function registered() {
  log.debug('Entering registered().');
  const platform = platforms.issuer('https://platform-' + STAMP +
    '.example.com');
  const stranger = platforms.issuer(platform.issuer);
  const holder = platforms.issuer('holder');
  const target = BASE + '/oauth2/token';
  const dn = await kit.personDn(BASE, state.world.username);
  const machine = await kit.host(BASE, dn, await kit.hostApplication(BASE,
    state.agent.client + '-platform'));
  const wrong = await kit.call('POST', BASE +
    '/admin-api/agent-platforms/register', { name: 'none' });
  job.check('5. an incomplete registration is refused', function () {
    assert.ok(wrong.status >= HttpStatus.BAD_REQUEST &&
      wrong.json.ok !== true, wrong.text.slice(0, 300));
  });
  const made = await kit.admin(BASE, '/agent-platforms/register', {
    name: 'Night shift', profile: 'wag', issuer: platform.issuer,
    jwks: JSON.stringify(platform.jwks), sponsor: state.world.username,
    host: machine.id, scopes: [state.world.scope],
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
      grant_type: platforms.GRANT, scope: state.world.scope,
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
      grant_type: platforms.GRANT, scope: state.world.scope,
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
  // Product mode's delegation policy refuses it before the agent is looked
  // at: the agent's own client delegates to nobody.
  const why = await facts.isProduct(BASE + '/admin-api') ? 'invalid_target'
    : 'invalid_request';
  job.check('6. an ordinary client exchanges that token for nothing',
    function () {
      assert.ok(refused(why)(passed),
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
  await began();
  await firstUse();
  assert.ok(job.checks >= 45, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
