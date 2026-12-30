// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_kaif.js
//
// ===========================================================================
// THE KINDRED AGENT IDENTITY FRAMEWORK (#3625; draft-lundholm-kaif-00), OVER
// HTTP.
//
// In a realm this job creates. A person signs in to a web application, and it
// asks for a grant that an agent may act for them.
//
//   1. off, as every realm starts, both paths answer 404 and say why;
//   2. the metadata names the endpoints the authorization server metadata
//      does, and the draft's four tiers;
//   3. a grant is issued inside the delegation the person gave, to the client
//      the ID token was issued to, and says what the draft asks and that
//      `sub` is no address;
//   4. without a delegation, beyond it, or once it is revoked there is none,
//      in one sentence whichever it was;
//   5. each thing a request may get wrong is refused under its own code;
//   6. a grant is no subject token, bearer token or introspected token here;
//   7. twelve at once are twelve grants of the one delegation.
//
// `local: true`: the switch and the delegation it needs are ours. The realm
// is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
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

const log = require('bunyan').createLogger({ name: 'sts_kaif',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('kaif' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const METADATA = BASE + '/.well-known/kaif-metadata.json';
const INVOKE = 'invoke:completion';
const VAULT = 'vault:read:*';
const TTL_S = 600;
const AT_ONCE = 12;
const CHECKS = 36;

const job = kit.counter(log);

function parts(token) {
  log.debug('Entering parts().');
  const read = token.split('.').slice(0, 2).map(function (one) {
    return JSON.parse(Buffer.from(one, 'base64url').toString('utf8'));
  });
  log.debug('Leaving parts().');
  return { header: read[0], claims: read[1] };
}

// A request for a grant, by the web application unless `client` says who.
function provision(w, agent, idToken, extra, client) {
  log.debug('Entering provision().');
  const body = Object.assign({ client_id: client || w.web,
    client_secret: w.secrets[client || w.web], id_token: idToken,
    agent_id: agent.spiffe, scope: INVOKE, ttl_seconds: TTL_S },
  extra || {});
  Object.keys(body).forEach(function (name) {
    if (body[name] === null) {
      delete body[name];
    }
  });
  log.debug('Leaving provision().');
  return kit.call('POST', BASE + '/provision', body);
}

// One refusal: the status, the error, no code in the answer, and the code in
// the audit log. Answers the sentence.
async function refused(what, code, status, error, fn) {
  log.debug('Entering refused(). ' + what);
  let said = '';
  await kit.refusedAs(BASE, code, fn, function (r) {
    said = r.json.error_description;
    return r.status === status && r.json.error === error &&
      !r.json.delegation_token && !r.json.access_token;
  });
  job.check(what, function () {});
  log.debug('Leaving refused().');
  return said;
}

async function off(w, agent, idToken) {
  log.debug('Entering off().');
  await refused('1. off, no grant', 'STS-KAIF-0001', HttpStatus.NOT_FOUND,
    'invalid_request', function () {
      return provision(w, agent, idToken);
    });
  await refused('1. and no metadata', 'STS-KAIF-0001', HttpStatus.NOT_FOUND,
    'invalid_request', function () {
      return kit.call('GET', METADATA);
    });
  log.debug('Leaving off().');
}

async function metadata() {
  log.debug('Entering metadata().');
  const r = await kit.call('GET', METADATA);
  const server = await kit.call('GET', BASE +
    '/.well-known/oauth-authorization-server');
  job.check('2. it names what the authorization server metadata names',
    function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
      ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri',
        'introspection_endpoint', 'revocation_endpoint']
        .forEach(function (name) {
          assert.ok(server.json[name], name);
          assert.strictEqual(r.json[name], server.json[name], name);
        });
    });
  job.check('2. and where a grant is asked for', function () {
    assert.ok(r.json.provision_endpoint.endsWith('/provision'));
    assert.deepStrictEqual(r.json.supported_grant_types,
      ['urn:ietf:params:oauth:grant-type:token-exchange']);
  });
  job.check('2. a client authenticates', function () {
    assert.ok(r.json.token_endpoint_auth_methods_supported.length > 0);
    assert.ok(r.json.token_endpoint_auth_methods_supported
      .indexOf('none') < 0);
  });
  job.check('2. the four tiers, and STANDARD goes no further', function () {
    assert.deepStrictEqual(r.json.kaif.authorization_tiers.map((one) =>
      [one.tier, one.min_value, one.max_value, one.token_ttl,
        one.max_delegation_depth].join(' ')),
    ['PROVISIONAL 0 0.49 300 0', 'STANDARD 0.5 0.69 600 0',
      'VERIFIED 0.7 0.89 900 2', 'TRUSTED 0.9 1 900 3']);
  });
  log.debug('Leaving metadata().');
}

async function granted(w, agent, idToken) {
  log.debug('Entering granted().');
  const r = await provision(w, agent, idToken,
    { scope: INVOKE + ' vault:read:keys' });
  job.check('3. the answer is the draft\'s', function () {
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
    assert.deepStrictEqual(Object.keys(r.json).sort(), ['agent_id',
      'delegation_id', 'delegation_token', 'expires_at', 'scope']);
    assert.strictEqual(r.json.agent_id, agent.spiffe);
    assert.strictEqual(r.json.delegation_id, agent.delegation);
  });
  const read = parts(r.json.delegation_token);
  const person = parts(idToken).claims;
  job.check('3. the grant names the person, the agent and what for',
    function () {
      assert.strictEqual(read.header.typ, 'kaif-grant+jwt');
      assert.strictEqual(read.claims.iss, person.iss);
      assert.strictEqual(read.claims.sub, person.sub);
      assert.strictEqual(read.claims.aud, agent.spiffe);
      assert.deepStrictEqual(read.claims.may_act, { sub: agent.spiffe });
      assert.strictEqual(read.claims.scope, INVOKE + ' vault:read:keys');
      assert.strictEqual(read.claims.delegation_id, agent.delegation);
      assert.strictEqual(read.claims.may_sub_delegate, false);
      assert.strictEqual(read.claims.exp - read.claims.iat, TTL_S);
      assert.strictEqual(read.claims.exp, r.json.expires_at);
    });
  job.check('3. sub is no address, and the address is email', function () {
    assert.ok(read.claims.sub.indexOf('@') < 0, read.claims.sub);
    assert.ok(!read.claims.email || read.claims.email.indexOf('@') > 0);
  });
  const its = function (one) {
    return one.detail && one.detail.jti === read.claims.jti;
  };
  const rows = await kit.auditRows(BASE,
    'per=200&action=agent.kaif.provisioned', function (all) {
      return all.some(its);
    });
  job.check('3. the audit log has it, and not the grant', function () {
    const row = rows.rows.filter(its)[0];
    assert.strictEqual(row.detail.relationshipId, agent.delegation);
    assert.ok(rows.text.indexOf(
      r.json.delegation_token.split('.')[2]) < 0);
  });
  const form = await w.token(w.web, { id_token: idToken, scope: INVOKE,
    agent_id: agent.id, ttl_seconds: '60' }, '/provision');
  job.check('3. a form is taken too, and the agent\'s own id', function () {
    assert.strictEqual(form.status, HttpStatus.OK, form.text.slice(0, 400));
    assert.strictEqual(parts(form.json.delegation_token).claims.aud,
      agent.spiffe);
  });
  log.debug('Leaving granted().');
  return r.json.delegation_token;
}

async function notAllowed(w, agent, idToken) {
  log.debug('Entering notAllowed().');
  const alone = await w.agent('alone', true);
  await spiffeId(alone);
  const said = [];
  const denied = async function (what, code, who, extra) {
    said.push(await refused('4. ' + what, code, HttpStatus.FORBIDDEN,
      'access_denied', function () {
        return provision(w, who, idToken, extra);
      }));
  };
  await denied('an agent the person delegated nothing to', 'STS-KAIF-0006',
    alone);
  const none = await kit.call('GET', BASE +
    '/admin-api/agent-delegations?q=' + alone.id);
  job.check('4. and asking made it no delegation', function () {
    assert.strictEqual(none.status, HttpStatus.OK, none.text.slice(0, 300));
    assert.ok((none.json.relationships || []).every(function (one) {
      return JSON.stringify(one).indexOf(alone.id) < 0;
    }), none.text.slice(0, 400));
  });
  await denied('an agent there is not', 'STS-KAIF-0005',
    { spiffe: 'spiffe://example.test/nobody-' + STAMP });
  for (const scope of ['admin:revoke', 'vault:write:keys', 'invoke:*',
    'vault:read:keys:old', INVOKE + ' admin:revoke']) {
    await denied('beyond the delegation, ' + scope, 'STS-KAIF-0007', agent,
      { scope: scope });
  }
  await denied('to be passed on, where the delegation is not',
    'STS-KAIF-0009', agent, { may_sub_delegate: true });
  const short = await w.agent('short');
  await spiffeId(short);
  const before = await provision(w, short, idToken);
  await kit.admin(BASE, '/agent-delegations/revoke',
    { id: short.delegation });
  job.check('4. one in force', function () {
    assert.strictEqual(before.status, HttpStatus.OK,
      before.text.slice(0, 300));
  });
  await denied('and once it is revoked, none', 'STS-KAIF-0006', short);
  job.check('4. every one of them in the same sentence', function () {
    assert.strictEqual(new Set(said).size, 1, JSON.stringify(said));
  });
  log.debug('Leaving notAllowed().');
}

async function wrong(w, agent, tokens) {
  log.debug('Entering wrong().');
  const bad = HttpStatus.BAD_REQUEST;
  const each = [
    ['no id_token', { id_token: null }, 'STS-KAIF-0002', 'invalid_request'],
    ['no agent', { agent_id: null }, 'STS-KAIF-0002', 'invalid_request'],
    ['no scope', { scope: null }, 'STS-KAIF-0002', 'invalid_request'],
    ['a scope with an empty segment', { scope: 'vault::x' }, 'STS-KAIF-0002',
      'invalid_request'],
    ['59 seconds', { ttl_seconds: 59 }, 'STS-KAIF-0003', 'invalid_request'],
    ['86401 seconds', { ttl_seconds: 86401 }, 'STS-KAIF-0003',
      'invalid_request'],
    ['the access token for the ID token', { id_token: tokens.access_token },
      'STS-KAIF-0004', 'invalid_grant'],
    ['a token that is none', { id_token: 'x.y.z' }, 'STS-KAIF-0004',
      'invalid_grant']];
  for (const [what, extra, code, error] of each) {
    await refused('5. ' + what, code, bad, error, function () {
      return provision(w, agent, tokens.id_token, extra);
    });
  }
  await refused('5. another client\'s ID token', 'STS-KAIF-0004', bad,
    'invalid_grant', function () {
      return provision(w, agent, tokens.id_token, {}, agent.client);
    });
  await refused('5. the wrong secret', 'STS-KAIF-0012',
    HttpStatus.UNAUTHORIZED, 'invalid_client', function () {
      return provision(w, agent, tokens.id_token,
        { client_secret: 'not-the-secret' });
    });
  log.debug('Leaving wrong().');
}

async function otherDoors(w, agent, grant) {
  log.debug('Entering otherDoors().');
  const said = await w.introspect(grant);
  job.check('6. introspection says it is not active', function () {
    assert.deepStrictEqual(said, { active: false });
  });
  const info = await kit.call('GET', BASE + '/oauth2/userinfo', undefined,
    { authorization: 'Bearer ' + grant });
  job.check('6. it is no access token', function () {
    assert.strictEqual(info.status, HttpStatus.UNAUTHORIZED);
  });
  const got = await w.exchange(agent.client, grant);
  job.check('6. and buys nothing without the agent\'s own proof',
    function () {
      assert.ok(got.status >= HttpStatus.BAD_REQUEST &&
        !got.json.access_token, got.text.slice(0, 300));
    });
  log.debug('Leaving otherDoors().');
}

async function together(w, agent, idToken) {
  log.debug('Entering together().');
  const all = await Promise.all(Array(AT_ONCE).fill(0).map(function () {
    return provision(w, agent, idToken);
  }));
  job.check('7. ' + AT_ONCE + ' at once are as many grants of one ' +
    'delegation', function () {
    assert.ok(all.every((one) => one.status === HttpStatus.OK),
      all.map((one) => one.status).join(' '));
    const read = all.map((one) => parts(one.json.delegation_token).claims);
    assert.strictEqual(new Set(read.map((one) => one.jti)).size, AT_ONCE);
    assert.deepStrictEqual([...new Set(read.map((one) =>
      one.delegation_id))], [agent.delegation]);
  });
  log.debug('Leaving together().');
}

async function spiffeId(agent) {
  log.debug('Entering spiffeId().');
  agent.spiffe = 'spiffe://example.test/kaif/' + agent.id;
  await kit.admin(BASE, '/agents/issueCredential', { id: agent.id,
    kind: 'spiffe', ref: agent.spiffe });
  log.debug('Leaving spiffeId().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'KAIF (#3625)',
    overrides: { 'mail.transport': 'off' } });
  const w = await exchangeKit.world(BASE, [INVOKE, VAULT]);
  const agent = await w.agent('worker');
  await spiffeId(agent);
  const tokens = await w.signIn({ whole: true });
  await off(w, agent, tokens.id_token);
  await kit.admin(BASE, '/config/set', { key: 'oauth2.kaif', value: '00' });
  await metadata();
  const grant = await granted(w, agent, tokens.id_token);
  await notAllowed(w, agent, tokens.id_token);
  await wrong(w, agent, tokens);
  await otherDoors(w, agent, grant);
  await together(w, agent, tokens.id_token);
  assert.ok(job.checks >= CHECKS, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
