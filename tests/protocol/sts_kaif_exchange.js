// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_kaif_exchange.js
//
// ===========================================================================
// A KAIF ACCESS TOKEN, FROM A GRANT AND AN AGENT'S JWT-SVID (#3625;
// draft-lundholm-kaif-00 sections 3.2, 3.3, 3.4 and 6), OVER HTTP.
//
// The SVIDs are real ones, from the Workload API, which serves the default
// realm here; KAIF is turned on in it for this job and given back after.
//
//   1. the exchange answers as the draft has it, and the token names the
//      person, the agent, its tier, the depth and what it came from;
//   2. introspection says the same;
//   3. the scope is never more than the grant's, and the tier sets the life;
//   4. another agent's SVID, none, an altered one and no client are refused;
//   5. passing the work on: a VERIFIED agent to another, with a delegation
//      of its own; not without the flag, the tier, the delegation, nor back;
//   6. a revoked grant ends what was issued from it, and so does turning
//      KAIF off;
//   7. with the client's authentication optional, the SVID alone is enough;
//   8. many at once are as many tokens;
//   9. the audit entries are the draft's, linked by their hashes.
//
// `local: true`: the switch, the tier and the delegation are ours.
// ===========================================================================

const assert = require('assert');
const nodeCrypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const facts = require('./service_facts.js');
const { place: workloadApi, svid } = require('./agent_svid_kit.js');
const { declineToRun } = require('./expectation.js');

const log = require('bunyan').createLogger({ name: 'sts_kaif_exchange',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = chain.serviceBase();
const API = BASE + '/admin-api';
const HERE = BASE + '/oauth2/token';
const JWT = exchangeKit.TYPE + 'jwt';
const ACCESS = exchangeKit.TYPE + 'access_token';
const VAULT = 'vault:read:*';
const KEY = 'vault:read:keys';
const LOG = 'vault:read:log';
const TTL_S = 600;
const AT_ONCE = 8;
const CHECKS = 25;
const SWITCH = 'oauth2.kaif';
const ALONE = 'oauth2.kaifClientAuthentication';

const job = kit.counter(log);
const entries = [];

function setting(key, value) {
  log.debug('Entering setting(). ' + key);
  log.debug('Leaving setting().');
  return kit.admin(BASE, '/config/set', { key: key, value: value });
}

// An agent with a registered workload, its SPIFFE ID and its SVID.
async function workload(w, place, name, alone) {
  log.debug('Entering workload(). ' + name);
  const agent = await w.agent(name, alone);
  agent.spiffe = place.trust + '/sts-test/kaif/' + w.stamp + '/' + name;
  const made = await kit.call('POST', API + '/spiffe/entries/create', {
    spiffeId: agent.spiffe, selectors: place.selectors, jwtSvidTtl: 3600 });
  assert.ok(made.status === HttpStatus.OK && made.json.id,
    made.text.slice(0, 300));
  entries.push(made.json.id);
  await kit.admin(BASE, '/agents/issueCredential', { id: agent.id,
    kind: 'spiffe', ref: agent.spiffe });
  agent.svid = await svid(place, agent.spiffe, HERE);
  log.debug('Leaving workload().');
  return agent;
}

async function grant(w, agent, idToken, extra) {
  log.debug('Entering grant().');
  const r = await kit.call('POST', BASE + '/provision', Object.assign({
    client_id: w.web, client_secret: w.secrets[w.web], id_token: idToken,
    agent_id: agent.spiffe, scope: VAULT, ttl_seconds: TTL_S },
  extra || {}));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
  log.debug('Leaving grant().');
  return r.json.delegation_token;
}

function exchange(w, agent, subject, extra) {
  log.debug('Entering exchange().');
  const form = Object.assign({ grant_type: exchangeKit.EXCHANGE,
    subject_token: subject, subject_token_type: ACCESS,
    actor_token: agent.svid, actor_token_type: JWT, scope: KEY,
    audience: w.audience }, extra || {});
  Object.keys(form).forEach(function (name) {
    if (form[name] === null) {
      delete form[name];
    }
  });
  log.debug('Leaving exchange().');
  return w.token(agent.client, form);
}

// The same with no client named.
function bare(w, agent, subject) {
  log.debug('Entering bare().');
  log.debug('Leaving bare().');
  return kit.call('POST', HERE, new URLSearchParams({
    grant_type: exchangeKit.EXCHANGE, subject_token: subject,
    subject_token_type: ACCESS, actor_token: agent.svid,
    actor_token_type: JWT, scope: KEY, audience: w.audience }));
}

async function refused(what, code, status, error, fn) {
  log.debug('Entering refused(). ' + what);
  await kit.refusedAs(BASE, code, fn, function (r) {
    return r.status === status && r.json.error === error &&
      !r.json.access_token;
  });
  job.check(what, function () {});
  log.debug('Leaving refused().');
}

function issued(r) {
  log.debug('Entering issued().');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
  log.debug('Leaving issued().');
  return exchangeKit.claimsOf(r.json.access_token);
}

function tier(agent, value) {
  log.debug('Entering tier().');
  log.debug('Leaving tier().');
  return kit.admin(BASE, '/agents/setAuthorizationTier', { id: agent.id,
                                                          tier: value });
}

async function direct(w, a, given, idToken) {
  log.debug('Entering direct().');
  const r = await exchange(w, a, given);
  const said = issued(r);
  const from = exchangeKit.claimsOf(given);
  job.check('1. the answer is the draft\'s', function () {
    assert.strictEqual(r.json.token_type, 'Bearer');
    assert.strictEqual(r.json.issued_token_type, ACCESS);
    assert.strictEqual(r.json.scope, KEY);
    assert.ok(!r.json.refresh_token && !r.json.id_token);
  });
  job.check('1. it names the person and the agent, twice', function () {
    assert.strictEqual(said.sub, exchangeKit.claimsOf(idToken).sub);
    assert.deepStrictEqual([].concat(said.aud), [w.audience]);
    assert.deepStrictEqual(said.actor, { sub: a.spiffe, svid_thumbprint:
      'sha256:' + nodeCrypto.createHash('sha256').update(a.svid)
        .digest('hex') });
    assert.strictEqual(said.act.sub, a.urn);
    assert.deepStrictEqual(said.may_act, { sub: a.spiffe });
    assert.strictEqual(said.email, from.email);
  });
  job.check('1. an agent nobody rated is PROVISIONAL, for 300 seconds',
    function () {
      assert.deepStrictEqual(said.kaif, {
        authorization_tier: 'PROVISIONAL', authorization_tier_value: 0,
        delegation_depth: 0, delegation_id: a.delegation,
        principal_chain: [said.sub], derived_from: [from.jti] });
      assert.ok(said.exp - said.iat <= 300 && r.json.expires_in <= 300);
      assert.strictEqual(said.may_sub_delegate, false);
    });
  const told = await w.introspect(r.json.access_token);
  job.check('2. introspection says who, how far and that it is active',
    function () {
      assert.strictEqual(told.active, true, JSON.stringify(told));
      assert.strictEqual(told.scope, KEY);
      ['actor', 'kaif', 'act', 'may_act'].forEach(function (name) {
        assert.deepStrictEqual(told[name], said[name], name);
      });
    });
  log.debug('Leaving direct().');
  return r.json.access_token;
}

async function limits(w, a, given) {
  log.debug('Entering limits().');
  const bad = HttpStatus.BAD_REQUEST;
  const whole = issued(await exchange(w, a, given, { scope: null }));
  job.check('3. no scope asked for is the grant\'s', function () {
    assert.strictEqual(whole.scope, VAULT);
  });
  for (const scope of ['vault:write:keys', 'vault:read:keys:old',
    KEY + ' admin:revoke']) {
    await refused('3. beyond the grant, ' + scope, 'STS-KAIF-0020', bad,
      'invalid_scope', function () {
        return exchange(w, a, given, { scope: scope });
      });
  }
  await tier(a, '0.6');
  const said = issued(await exchange(w, a, given));
  job.check('3. rated 0.6 it is STANDARD', function () {
    assert.strictEqual(said.kaif.authorization_tier, 'STANDARD');
    assert.strictEqual(said.kaif.authorization_tier_value, 0.6);
    assert.ok(said.exp - said.iat <= 600);
  });
  await refused('3. a tier that is none', 'STS-KAIF-0028', bad, undefined,
    function () {
      return kit.call('POST', API + '/agents/setAuthorizationTier',
        { id: a.id, tier: '1.5' });
    });
  log.debug('Leaving limits().');
}

async function wrong(w, a, b, given) {
  log.debug('Entering wrong().');
  const bad = HttpStatus.BAD_REQUEST;
  const no = HttpStatus.UNAUTHORIZED;
  const parts = a.svid.split('.');
  const altered = parts[0] + '.' + parts[1] + '.' +
    (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
  const each = [
    ['the grant with another agent\'s client and SVID', b, {},
      'STS-KAIF-0019', bad, 'invalid_grant'],
    ['no SVID', a, { actor_token: null, actor_token_type: null },
      'STS-KAIF-0016', bad, 'invalid_request'],
    ['the grant as its own SVID', a, { actor_token: given },
      'STS-KAIF-0016', bad, 'invalid_request'],
    ['no audience', a, { audience: null }, 'STS-KAIF-0016', bad,
      'invalid_request'],
    ['an altered SVID', a, { actor_token: altered }, 'STS-AGENT-1035', no,
      'invalid_client']];
  for (const [what, agent, extra, code, status, error] of each) {
    await refused('4. ' + what, code, status, error, function () {
      return exchange(w, agent, given, extra);
    });
  }
  const cut = given.split('.');
  await refused('4. an altered grant', 'STS-KAIF-0017', bad,
    'invalid_grant', function () {
      return exchange(w, a, cut[0] + '.' + cut[1] + '.' +
        (cut[2][0] === 'A' ? 'B' : 'A') + cut[2].slice(1));
    });
  await refused('4. no client', 'STS-KAIF-0018', no, 'invalid_client',
    function () {
      return bare(w, a, given);
    });
  log.debug('Leaving wrong().');
}

// The person lets A act, and pass it on to B; A lets B.
async function onward(w, place, idToken) {
  log.debug('Entering onward().');
  const a = await workload(w, place, 'first', true);
  const b = await workload(w, place, 'second', true);
  const terms = { scopes: [VAULT], heldScopes: [VAULT],
    audiences: [w.audience], operations: ['read', 'list'] };
  a.delegation = (await kit.delegate(BASE, w.dn, a.urn, w.dn,
    Object.assign({ depth: 2, delegates: [b.urn] }, terms))).id;
  const given = await grant(w, a, idToken, { may_sub_delegate: true });
  await tier(a, '0.6');
  await tier(b, '0.8');
  const forbidden = HttpStatus.FORBIDDEN;
  const first = (await exchange(w, a, given)).json.access_token;
  await refused('5. to an agent with no delegation from the first',
    'STS-KAIF-0023', HttpStatus.BAD_REQUEST, 'invalid_grant', function () {
      return exchange(w, b, first);
    });
  b.delegation = (await kit.delegate(BASE, a.urn, b.urn, w.dn,
    Object.assign({ depth: 1, parent: a.delegation }, terms))).id;
  await refused('5. from a STANDARD agent', 'STS-KAIF-0021', forbidden,
    'insufficient_trust', function () {
      return exchange(w, b, first);
    });
  await tier(a, '0.8');
  const verified = (await exchange(w, a, given)).json.access_token;
  const r = await exchange(w, b, verified);
  const said = issued(r);
  const above = exchangeKit.claimsOf(verified);
  job.check('5. a VERIFIED agent passes it on, one deeper', function () {
    assert.strictEqual(said.kaif.delegation_depth, 1);
    assert.strictEqual(said.kaif.delegation_id, b.delegation);
    assert.deepStrictEqual(said.kaif.principal_chain, [said.sub, a.spiffe]);
    assert.deepStrictEqual(said.kaif.derived_from,
      [exchangeKit.claimsOf(given).jti, above.jti]);
    assert.strictEqual(said.actor.sub, b.spiffe);
    assert.strictEqual(said.act.sub, b.urn);
    assert.strictEqual(said.act.act.sub, a.urn);
    assert.strictEqual(said.sub, above.sub);
    assert.ok(said.exp <= above.exp);
  });
  await refused('5. more than the token above has', 'STS-KAIF-0020',
    HttpStatus.BAD_REQUEST, 'invalid_scope', function () {
      return exchange(w, b, verified, { scope: LOG });
    });
  await refused('5. back to the one that gave it', 'STS-KAIF-0023',
    HttpStatus.BAD_REQUEST, 'invalid_grant', function () {
      return exchange(w, a, r.json.access_token);
    });
  const flat = (await exchange(w, a, await grant(w, a, idToken))).json
    .access_token;
  await refused('5. where the grant does not say it may be',
    'STS-KAIF-0022', forbidden, 'delegation_depth_exceeded', function () {
      return exchange(w, b, flat);
    });
  await tier(b, '0.3');
  await refused('5. to an agent whose own tier goes no deeper',
    'STS-KAIF-0022', forbidden, 'delegation_depth_exceeded', function () {
      return exchange(w, b, verified);
    });
  const revoked = await w.token(w.web, { token: given }, '/oauth2/revoke');
  const left = [await w.introspect(verified),
    await w.introspect(r.json.access_token), await w.introspect(flat)];
  job.check('6. a revoked grant ends both tokens under it and no other',
    function () {
      assert.strictEqual(revoked.status, HttpStatus.OK, revoked.text);
      assert.deepStrictEqual(left.map((one) => one.active),
        [false, false, true]);
    });
  await refused('6. and buys nothing more', 'STS-KAIF-0017',
    HttpStatus.BAD_REQUEST, 'invalid_grant', function () {
      return exchange(w, a, given);
    });
  log.debug('Leaving onward().');
}

// Section 7: the entries replay with no key, whichever process wrote them.
async function audited(token) {
  log.debug('Entering audited().');
  const jti = exchangeKit.claimsOf(token).jti;
  const said = await kit.auditRows(BASE, 'per=200&q=agent.kaif.',
    function (all) {
      return all.some((one) => one.detail && one.detail.jti === jti);
    });
  const rows = said.rows.filter((one) => /^agent\.kaif\./.test(one.action))
    .map((one) => one.detail);
  job.check('9. every KAIF act is an entry whose hash can be replayed',
    function () {
      ['DELEGATION_PROVISIONED', 'TOKEN_ISSUED', 'TOKEN_REVOKED'].forEach(
        function (action) {
          assert.ok(rows.some((one) => one.kaifAction === action), action);
        });
      rows.forEach(function (one) {
        assert.strictEqual(one.hash, nodeCrypto.createHash('sha256')
          .update(one.prevHash + one.ts + one.kaifAction + one.entry)
          .digest('hex'));
        assert.strictEqual(JSON.parse(one.entry).jti, one.jti);
      });
    });
  job.check('9. and each names the one before it, which no other does',
    function () {
      const before = rows.map((one) => one.prevHash);
      assert.strictEqual(new Set(before.filter((one) => !/^0+$/.test(one)))
        .size, before.filter((one) => !/^0+$/.test(one)).length);
      assert.ok(rows.filter((one) => rows.some((other) =>
        other.hash === one.prevHash)).length > 0);
    });
  log.debug('Leaving audited().');
}

async function alone(w, a, given) {
  log.debug('Entering alone().');
  await setting(ALONE, 'optional');
  const said = issued(await bare(w, a, given));
  job.check('7. the SVID alone, where the realm takes it', function () {
    assert.strictEqual(said.scope, KEY);
    assert.strictEqual(said.client_id, a.spiffe);
    assert.strictEqual(said.actor.sub, a.spiffe);
  });
  await setting(ALONE, 'required');
  log.debug('Leaving alone().');
}

async function together(w, a, given) {
  log.debug('Entering together().');
  const all = await Promise.all(Array(AT_ONCE).fill(0).map(function () {
    return exchange(w, a, given);
  }));
  job.check('8. ' + AT_ONCE + ' at once are as many tokens', function () {
    assert.strictEqual(new Set(all.map((one) => issued(one).jti)).size,
      AT_ONCE);
  });
  log.debug('Leaving together().');
}

async function walk(place) {
  log.debug('Entering walk().');
  await setting(SWITCH, '00');
  const w = await exchangeKit.world(BASE, [VAULT, KEY, LOG]);
  const tokens = await w.signIn({ whole: true });
  const a = await workload(w, place, 'worker');
  const b = await workload(w, place, 'other');
  const given = await grant(w, a, tokens.id_token);
  const token = await direct(w, a, given, tokens.id_token);
  await limits(w, a, given);
  await wrong(w, a, b, given);
  await onward(w, place, tokens.id_token);
  await alone(w, a, given);
  await together(w, a, given);
  await audited(token);
  await setting(SWITCH, 'off');
  const off = await w.introspect(token);
  job.check('6. turned off, its tokens are not active', function () {
    assert.deepStrictEqual(off, { active: false });
  });
  await refused('6. and none is issued', 'STS-KAIF-0001',
    HttpStatus.BAD_REQUEST, 'invalid_request', function () {
      return exchange(w, a, given);
    });
  log.debug('Leaving walk().');
}

async function main() {
  log.debug('Entering main().');
  const settings = await facts.settings(API);
  const port = Number(settings['spiffe.workloadPort']);
  if (await facts.isProduct(API) || settings['spiffe.enabled'] !== true ||
      !(port > 0) || process.env.STS_SPIFFE_WORKLOAD_URL ||
      String(process.env.STS_TEST_UNPUBLISHED || '').split(',')
        .indexOf('spiffe') >= 0) {
    declineToRun(log, 'this deployment does not serve the default realm\'s ' +
      'Workload API to this job over TCP.');
    log.debug('Leaving main(). Skipped.');
    return;
  }
  const place = Object.assign(workloadApi(new URL(BASE).hostname + ':' +
    port), {
    trust: 'spiffe://' + settings['spiffe.trustDomain'],
    selectors: 'transport:tcp, endpoint:' + settings['spiffe.grpcHost'] +
      ':' + port });
  try {
    await kit.classified(BASE, function () {
      return walk(place);
    });
  } finally {
    await setting(ALONE, String(settings[ALONE]));
    await setting(SWITCH, String(settings[SWITCH]));
    for (const id of entries) {
      await kit.call('POST', API + '/spiffe/entries/delete', { entry: id });
    }
  }
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
