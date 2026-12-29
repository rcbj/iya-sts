// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_tutorial.js
//
// ===========================================================================
// THE AGENTGATEWAY TUTORIAL, AS A JOB (#3028). What the tutorial video shows,
// scene by scene and in its order, over every gateway of the run
// (`agent_e2e_kit.js`), with what each token says checked claim by claim.
// The video is a recording of a story of its own; this file asserts the same
// things without one, so a change that would make the video wrong fails here.
//
//  1. The administrator registers the assistant: pending, then active, with
//     its OAuth client as a credential. A group of supervisors is named.
//  2. The realm's signing keys: no private member, a key id each, and where
//     the gateway knows only some kinds, only those.
//  3. The application Alice signs in to signs her ID Token with ES384, may
//     exchange tokens and present assertions, and is a credential of the
//     assistant, which now runs on its host.
//  4. A Resource Authorization Server: its discovery document, the protected
//     resource metadata (RFC 9728) of the payroll service, and the identity
//     assertion (ID-JAG) it is issued for, with its header and claims, its
//     lifetime and its refusals. Where the gateway exchanges there, the
//     payroll service is mapped to it, so the token the service receives is
//     that server's.
//  5. Alice delegates reading for one day. The assistant reads through the
//     gateway, with her ID Token as the subject: the ID Token, the
//     assistant's token and the payroll token, each claim by claim, and the
//     decision the gateway was given.
//  6. Paying, which she did not delegate, is refused, and nothing is paid.
//  7. She suspends the grant and it stops; she resumes it and it reads.
//  8. A supervisor, Dana, holds the agent for Alice on its host: it stops,
//     and the hold is recorded; she lifts it, and it reads again.
//  9. Revoked while it works, its next call is refused with the token it
//     already had.
// 10. A call that waits: she delegates paying with her approval, the call
//     waits, asking again neither runs it nor asks her again, she approves,
//     and the same call is made once. The same bill again waits again, she
//     denies it, and it is not paid twice.
// 11. The record: the delegation map, the session's audit trail and the
//     agent's schemas.
//
// THE GATEWAY IS AN APPLICATION, AS IN THE VIDEO (rcbj, 2026-12-28): no
// agent, no host, no delegation of its own, as in every world. The
// assistant's application names it in `oauthAgentGateway`, and its
// exchange is decided on Alice's delegation to the assistant. Scene 5 checks
// that it gets no more than that delegation, and that a client the
// assistant's application does not name is refused (STS-AGENT-0110).
//
// A payroll service, a bill and the people are this file's words. Nothing in
// the service, the companion or the kit knows them.
//
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const e2e = require('./agent_e2e_kit.js');
const kit = require('./agent_job_kit.js');
const worlds = require('./agent_e2e_world.js');
const tutorial = require('./agent_e2e_tutorial_world.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_tutorial',
  level: process.env.LOG_LEVEL || 'info' });

const NAME = 'Payroll assistant';
const { WORLD, TASK, PAY, BILL, FOUND, SERVER, AT_SERVER,
  MAILPIT } = tutorial;
const CLASSICAL = ['RSA', 'EC', 'OKP'];
const FEDERATION = 'payroll-idp';
const SUPERVISORS = 'agent-supervisors';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const ID_TOKEN = TYPE + 'id_token';
const ID_JAG = TYPE + 'id-jag';
const ACCESS_TOKEN = TYPE + 'access_token';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const MCP_LATEST = '2026-07-28';
// draft-ietf-oauth-identity-assertion-authz-grant: at most five minutes.
const ID_JAG_LIFE_S = 300;
// A clock the service and this job may disagree by.
const SKEW_S = 120;
const DAY_S = 86400;
// What the realm may publish of a key, and nothing private.
const PRIVATE = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth', 'priv'];


function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 1500);
}

function read(said) {
  log.debug('Entering read().');
  log.debug('Leaving read().');
  return said && said.status === 'done' &&
    String(said.answer).indexOf('Two overtime') >= 0;
}

// The two halves of a JWT that are not its signature, read.
function decoded(token) {
  log.debug('Entering decoded().');
  const parts = String(token || '').split('.');
  assert.strictEqual(parts.length, 3, 'not a signed JWT: ' +
                     String(token).slice(0, 40));
  const part = function (text) {
    return JSON.parse(Buffer.from(text, 'base64url').toString('utf8'));
  };
  log.debug('Leaving decoded().');
  return { header: part(parts[0]), claims: part(parts[1]), parts: parts };
}

// A JWT signed by one of the keys `jwks` holds, by the algorithm its header
// names: `{ header, claims }`.
function verified(token, jwks) {
  log.debug('Entering verified().');
  const got = decoded(token);
  const jwk = (jwks.keys || []).find(function (one) {
    return one.kid === got.header.kid;
  });
  assert.ok(jwk, 'the key ' + got.header.kid + ' is not published');
  const alg = String(got.header.alg);
  const m = /^(RS|PS|ES)(256|384|512)$/.exec(alg);
  assert.ok(m, 'an algorithm this job can check: ' + alg);
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const signed = Buffer.from(got.parts[0] + '.' + got.parts[1]);
  const signature = Buffer.from(got.parts[2], 'base64url');
  const options = m[1] === 'ES' ? { key: key, dsaEncoding: 'ieee-p1363' }
    : m[1] === 'PS' ? { key: key,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: Number(m[2]) / 8 } : key;
  assert.ok(crypto.verify('sha' + m[2], signed, options, signature),
            'the signature of a ' + alg + ' token');
  if (m[1] === 'ES') {
    assert.strictEqual(jwk.crv, { 256: 'P-256', 384: 'P-384',
                                  512: 'P-521' }[m[2]], 'its curve');
  }
  log.debug('Leaving verified().');
  return { header: got.header, claims: got.claims };
}

// The times every token of this file carries: issued now, not expired, and
// for no longer than `most` seconds.
function timely(claims, most, what) {
  log.debug('Entering timely(). ' + what);
  const now = Date.now() / 1000;
  assert.strictEqual(typeof claims.iat, 'number', what + ': iat');
  assert.strictEqual(typeof claims.exp, 'number', what + ': exp');
  assert.ok(claims.iat <= now + SKEW_S && claims.iat > now - DAY_S,
            what + ': iat ' + claims.iat);
  assert.ok(claims.exp > now, what + ': expired at ' + claims.exp);
  assert.ok(claims.exp > claims.iat, what + ': exp after iat');
  if (most) {
    assert.ok(claims.exp - claims.iat <= most, what + ' lives ' +
      (claims.exp - claims.iat) + ' s, more than ' + most);
  }
  log.debug('Leaving timely().');
}

// The agents a token's `act` names, the one that acted last first.
function chainOf(claims) {
  log.debug('Entering chainOf().');
  const out = [];
  for (let act = (claims || {}).act; act; act = act.act) {
    out.push(act.sub);
  }
  log.debug('Leaving chainOf().');
  return out;
}

// The gateway's client, in either of its subject forms, read as 'gateway'.
function gatewayAs(s) {
  log.debug('Entering gatewayAs().');
  const own = s.world.gatewayClient;
  // In the agent form (`GW_FORM`) a token names the gateway by its agent.
  const agent = s.agents.gateway.standsIn ? '' : s.agents.gateway.urn;
  log.debug('Leaving gatewayAs().');
  return function (one) {
    return one === own || one === 'urn:sts:client:' + own ||
      (agent && one === agent) ? 'gateway' : one;
  };
}

function scopesOf(claims) {
  log.debug('Entering scopesOf().');
  log.debug('Leaving scopesOf().');
  return String((claims || {}).scope || '').split(' ').filter(Boolean);
}

function audiencesOf(claims) {
  log.debug('Entering audiencesOf().');
  log.debug('Leaving audiencesOf().');
  return [].concat((claims || {}).aud || []).map(String);
}

// The audit rows of one action since `since`, for which `match` holds.
// A GET whose answer's headers are wanted: `kit.call()` keeps only the
// status and the body.
// The payroll Resource Authorization Server, made by the administrator.
// The gateway trusts its key set from the start, and a path nobody
// configured is made, with the defaults, when it is first asked for: an
// unconfigured one made that way is removed and made again, as the
// administrator would.
async function createdServer(base) {
  log.debug('Entering createdServer().');
  const asked = { id: SERVER, label: 'Payroll resource authorization server' };
  const api = base + '/admin-api/authorization-servers';
  const made = await kit.call('POST', api + '/create', asked);
  if (made.status !== HttpStatus.OK || made.json.ok === false) {
    const listed = await kit.call('GET', api);
    // Wherever the answer lists it.
    const find = function (value) {
      if (!value || typeof value !== 'object') {
        return null;
      }
      if (value.id === SERVER && 'autoCreated' in value) {
        return value;
      }
      return Object.keys(value).map(function (key) {
        return find(value[key]);
      }).filter(Boolean)[0] || null;
    };
    const one = find(listed.json);
    assert.ok(one && one.autoCreated === true && !one.memberCount,
      'create ' + made.status + ' ' + made.text.slice(0, 300) + ' ' +
      listed.text.slice(0, 600));
    await kit.admin(base, '/authorization-servers/delete', { id: SERVER });
    await kit.admin(base, '/authorization-servers/create', asked);
  }
  log.debug('Leaving createdServer().');
}

async function withHeaders(target) {
  log.debug('Entering withHeaders().');
  const response = await fetch(target, { redirect: 'manual' });
  const text = await response.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in withHeaders(): ' + ((e && e.message) || e));
    // Not JSON; the status and the text say what it was.
    json = {};
  }
  const headers = {};
  response.headers.forEach(function (value, name) {
    headers[name] = value;
  });
  log.debug('Leaving withHeaders(). ' + response.status);
  return { status: response.status, json: json, text: text,
           headers: headers };
}

// When an audit row was written: `at` is milliseconds since the epoch.
function whenOf(row) {
  log.debug('Entering whenOf().');
  const at = Number(row && row.at);
  const out = Number.isFinite(at) && at > 0 ? at
    : (Date.parse(String((row && row.time) || '')) || 0);
  log.debug('Leaving whenOf().');
  return out;
}

async function rowsOf(s, action, since, match, ready) {
  log.debug('Entering rowsOf(). ' + action);
  const got = await kit.auditRows(s.base, new URLSearchParams({
    per: '200', action: action }).toString(), function (rows) {
    const found = rows.filter(function (row) {
      return whenOf(row) >= since - 1000 &&
        (!match || match(row));
    });
    return ready ? ready(found) : found.length > 0;
  });
  log.debug('Leaving rowsOf().');
  return got.rows.filter(function (row) {
    return whenOf(row) >= since - 1000 &&
      (!match || match(row));
  });
}

// The gateway's decisions about one action since `since`.
async function decisions(s, operation, since, wanted) {
  log.debug('Entering decisions(). ' + operation);
  const rows = await rowsOf(s, 'authzen.decision', since, function (row) {
    return String(row.summary || '').indexOf(' to ' + operation + ' ') >= 0;
  }, function (found) {
    return found.some(function (row) {
      return String(row.summary).indexOf(' decided ' + wanted + ' ') >= 0;
    });
  });
  log.debug('Leaving decisions(). ' + rows.length);
  return rows.map(function (row) {
    return / decided (true|false|nothing) /.exec(String(row.summary)) ?
      / decided (true|false|nothing) /.exec(String(row.summary))[1] : '?';
  });
}

async function admins(s, path) {
  log.debug('Entering admins(). ' + path);
  const r = await kit.call('GET', s.base + '/admin-api' + path);
  assert.strictEqual(r.status, HttpStatus.OK, path + ': ' +
                     r.text.slice(0, 300));
  log.debug('Leaving admins().');
  return r.json;
}

// Every value of an attribute on an application, wherever the answer has it.
function valuesOf(entry, name) {
  log.debug('Entering valuesOf(). ' + name);
  let found;
  (function walk(o) {
    if (found !== undefined || !o || typeof o !== 'object') {
      return;
    }
    if (Object.prototype.hasOwnProperty.call(o, name) && o[name] !== null) {
      found = o[name];
      return;
    }
    Object.keys(o).forEach(function (k) {
      walk(o[k]);
    });
  })(entry);
  log.debug('Leaving valuesOf().');
  return [].concat(found === undefined ? [] : found).map(String);
}

// ------------------------------------------------------------- 1. the cast
async function registered(s) {
  log.debug('Entering registered().');
  const bot = s.agents.assistant;
  await s.register('assistant', { displayName: NAME + ' ' + kit.stamp(),
    purpose: 'Answers questions about payroll', owner: 'alice',
    sponsor: 'alice' });
  const record = await admins(s, '/agents?agent=' +
                              encodeURIComponent(bot.id));
  const agent = record.agent || record;
  s.check('1. the assistant is registered, active, owned and sponsored by ' +
    'Alice, and its OAuth client is its credential', function () {
    assert.ok(/^[0-9a-f-]{36}$/.test(bot.id), bot.id);
    assert.strictEqual(bot.urn, 'urn:uuid:' + bot.id);
    assert.strictEqual(agent.lifecycle, 'active', JSON.stringify(agent)
      .slice(0, 600));
    const text = JSON.stringify(record);
    assert.ok(text.indexOf(s.people.alice.username) >= 0, 'its owner');
    assert.ok(text.indexOf(bot.client) >= 0, 'its client');
    assert.ok(text.indexOf('oauth-client') >= 0, 'the kind of credential');
  });
  const activated = await rowsOf(s, 'agent.lifecycle', 0, function (row) {
    return JSON.stringify(row).indexOf(bot.id) >= 0;
  });
  s.check('1. its activation is in the audit log', function () {
    assert.ok(activated.length >= 1, 'no lifecycle row for ' + bot.id);
  });
  // The supervisors: a group, Dana in it, and the realm naming it.
  await kit.admin(s.base, '/groups/create', { group: SUPERVISORS });
  await kit.admin(s.base, '/groups/add-member', { group: SUPERVISORS,
    member: s.people.dana.username });
  await kit.admin(s.base, '/config/set', {
    key: 'roles.agentSupervisorGroup', value: SUPERVISORS });
  const config = JSON.stringify(await admins(s, '/config'));
  s.check('1. the realm names the group of agent supervisors', function () {
    assert.ok(config.indexOf(SUPERVISORS) >= 0, 'roles.agentSupervisorGroup');
  });
  log.debug('Leaving registered().');
}

// ------------------------------------------------------- 2. the keys
async function keys(s) {
  log.debug('Entering keys().');
  // The first read of a realm's keys makes them (#3251).
  const first = await kit.call('GET', s.metadata.jwks_uri);
  assert.strictEqual(first.status, HttpStatus.OK, first.text.slice(0, 300));
  const jwks = (await kit.call('GET', s.metadata.jwks_uri)).json;
  const signing = jwks.keys.filter(function (one) {
    return one.use !== 'enc';
  });
  s.check('2. every published key has an id, its type and no private part',
    function () {
      assert.ok(signing.length >= 1, 'no signing key');
      jwks.keys.forEach(function (one) {
        assert.ok(one.kid && one.kty, JSON.stringify(one).slice(0, 200));
        PRIVATE.forEach(function (name) {
          assert.ok(!(name in one), one.kid + ' publishes ' + name);
        });
      });
      const ids = jwks.keys.map(function (one) {
        return one.kid;
      });
      assert.strictEqual(new Set(ids).size, ids.length, 'a key id twice');
    });
  const limited = String((s.gateway.overrides || {})['keys.signingAlgorithms']
    || '');
  if (limited) {
    const kinds = [...new Set(signing.map(function (one) {
      return one.kty + (one.crv ? ' ' + one.crv : '');
    }))].sort();
    s.check('2. the realm signs only with what ' + s.gateway.title +
      ' knows: ' + limited, function () {
      assert.deepStrictEqual(kinds, ['EC P-384', 'RSA']);
    });
  }
  log.debug('Leaving keys().');
  return jwks;
}

// ------------------------------------------------- 3. the sign-in application
async function signInApplication(s, jwks) {
  log.debug('Entering signInApplication().');
  const w = s.world;
  const p384 = jwks.keys.some(function (one) {
    return one.crv === 'P-384' && one.use !== 'enc';
  });
  if (p384) {
    await kit.admin(s.base, '/applications/set', { application: w.web,
      attribute: 'oauthIdTokenSignedResponseAlg', value: 'ES384' });
  }
  const before = valuesOf(await admins(s, '/applications?application=' +
    encodeURIComponent(w.web)), 'oauthGrantType');
  for (const value of [EXCHANGE, JWT_BEARER]) {
    if (before.indexOf(value) < 0) {
      await kit.admin(s.base, '/applications/add', { application: w.web,
        attribute: 'oauthGrantType', value: value });
    }
  }
  // A request also passes through this server's own resource, so the
  // sign-in can carry `openid` on the delegation.
  await kit.admin(s.base, '/applications/add', { application: w.web,
    attribute: 'appAllowedToDelegateTo', value: 'sts-resource' });
  const entry = await admins(s, '/applications?application=' +
                             encodeURIComponent(w.web));
  s.check('3. the sign-in application may exchange tokens and present ' +
    'assertions' + (p384 ? ', and signs ID Tokens with ES384' : ''),
  function () {
    const grants = valuesOf(entry, 'oauthGrantType');
    assert.ok(grants.indexOf(EXCHANGE) >= 0, grants.join(' '));
    assert.ok(grants.indexOf(JWT_BEARER) >= 0, grants.join(' '));
    assert.ok(grants.indexOf('authorization_code') >= 0, grants.join(' '));
    if (p384) {
      assert.deepStrictEqual(valuesOf(entry,
        'oauthIdTokenSignedResponseAlg'), ['ES384']);
    }
  });
  // It is a credential of the assistant, and the assistant's host moves
  // onto it: a person grant counts a host only on the client that asks.
  await kit.admin(s.base, '/agents/issueCredential', {
    id: s.agents.assistant.id, kind: 'oauth-client', ref: w.web });
  const host = s.agents.assistant.host;
  assert.ok(host, 'the assistant has no host');
  const moved = await kit.admin(s.base, '/agent-hosts/update', {
    id: host, clientId: w.web });
  // The application the assistant signs in through names the gateway, as
  // the video's Payroll assistant entry does.
  await kit.admin(s.base, '/applications/add', { application: w.web,
    attribute: 'oauthAgentGateway', value: w.gatewayClient });
  s.check('3. the assistant\'s host runs it on the sign-in client',
    function () {
    assert.strictEqual((moved.host || {}).clientId, w.web,
                       JSON.stringify(moved).slice(0, 400));
  });
  const sts = await admins(s, '/applications?application=sts-resource');
  const own = valuesOf(sts, 'oauthAudience')[0];
  assert.ok(own, 'this realm\'s own resource has no audience');
  log.debug('Leaving signInApplication().');
  return { own: own, p384: p384 };
}

// The video's sign-in: an authorization code for the sign-in application,
// for `openid` at this realm's own resource, and the ID Token checked as
// OpenID Connect Core 1.0 section 3.1.3.7 says.
function signsInAtOwnResource(s, own) {
  log.debug('Entering signsInAtOwnResource().');
  const w = s.world;
  const other = w.signIn.bind(w);
  w.signIn = async function (who, audience, wanted) {
    log.debug('Entering signIn(). ' + who);
    if (audience) {
      log.debug('Leaving signIn(). Another audience.');
      return other(who, audience, wanted);
    }
    const verifier = crypto.randomBytes(32).toString('base64url');
    const state = crypto.randomBytes(12).toString('hex');
    const nonce = crypto.randomBytes(16).toString('base64url');
    const address = w.metadata.authorization_endpoint + '?' +
      new URLSearchParams({ response_type: 'code', client_id: w.web,
        redirect_uri: w.landing, scope: 'openid', state: state,
        code_challenge: crypto.createHash('sha256').update(verifier)
          .digest('base64url'),
        code_challenge_method: 'S256', resource: own, nonce: nonce });
    const landed = new URL(await w.people[who].visit(address, w.landing));
    assert.strictEqual(landed.searchParams.get('state'), state, who +
      '\'s sign-in ended with ' + landed.searchParams.get('error') + ' ' +
      landed.searchParams.get('error_description'));
    const got = await w.token(w.web, { grant_type: 'authorization_code',
      code: landed.searchParams.get('code'), redirect_uri: w.landing,
      code_verifier: verifier });
    assert.ok(got.json.access_token && got.json.id_token, who +
      '\'s token: ' + got.status + ' ' + got.text.slice(0, 300));
    w.idToken = await w.checksIdToken(got.json.id_token, nonce);
    w.rawIdToken = got.json.id_token;
    w.nonce = nonce;
    w.signedInAs = got.json;
    w.people[who].sub = w.idToken.claims.sub;
    log.debug('Leaving signIn().');
    return got.json.access_token;
  };
  log.debug('Leaving signsInAtOwnResource().');
}

// ---------------------------------- 4. the Resource Authorization Server
async function resourceServer(s, subject) {
  log.debug('Entering resourceServer().');
  const w = s.world;
  const svc = s.services.payroll;
  const scopes = w.permissions(w.audience, ['payroll.read', 'payroll.pay']);
  const jwks = await kit.call('GET', w.metadata.jwks_uri);
  await kit.admin(s.base, '/federation/create', { id: FEDERATION,
    role: 'service-provider', protocol: 'oidc', peer: w.metadata.issuer });
  await kit.admin(s.base, '/agent-platforms/register', { name: 'This realm',
    profile: 'id-jag', issuer: w.metadata.issuer,
    // The realm's classical keys: its post-quantum ones are larger than the
    // field's 64 KiB, and an ID Token is never signed with one here.
    jwks: JSON.stringify({ keys: jwks.json.keys.filter(function (one) {
      return CLASSICAL.indexOf(one.kty) >= 0;
    }) }), federation: FEDERATION, scopes: scopes,
    audiences: [w.audience] });
  await createdServer(s.base);
  const resource = s.base + '/payroll';
  await kit.admin(s.base, '/authorization-servers/set', { id: SERVER,
    member: 'resource_authorization', value: {
      issuers: [{ issuer: w.metadata.issuer, federation: FEDERATION }],
      policy: { scopes: scopes },
      protectedResources: [{ resource: resource, scopes: scopes,
        resourceName: 'Payroll', bearerMethods: ['header'] }] } });
  await kit.admin(s.base, '/users/federation-link', {
    user: s.people.alice.username, relationship: FEDERATION,
    subject: subject });
  const mapped = AT_SERVER.indexOf(s.gateway.name) >= 0;
  if (mapped) {
    await kit.admin(s.base, '/applications/set', { application: svc.client,
      attribute: 'oauthResourceAuthorizationServer', value: SERVER });
    // The gateway is a resource of that server too: the assistant's token
    // for it is the one that server issues when the identity assertion is
    // redeemed there (draft section 4.4), and the gateway exchanges it
    // there for the payroll token.
    await kit.admin(s.base, '/applications/set', {
      application: w.gatewayApp,
      attribute: 'oauthResourceAuthorizationServer', value: SERVER });
  } else {
    s.notCovered('the payroll service mapped to ' + SERVER, s.gateway.title +
      ' exchanges at the realm\'s default authorization server, so the ' +
      'service stays mapped there');
  }
  const disc = await kit.call('GET', s.base +
    '/.well-known/oauth-authorization-server/' + SERVER);
  // The sign-in application may be issued identity assertions for this
  // server, and for no other: an application lists each one (#3492).
  await kit.admin(s.base, '/applications/add', { application: w.web,
    attribute: 'oauthIdentityAssertionAudience',
    value: s.base + '/' + SERVER });
  s.check('4. the Resource Authorization Server publishes its own RFC 8414 ' +
    'document', function () {
    assert.strictEqual(disc.status, HttpStatus.OK, disc.text.slice(0, 300));
    assert.ok(disc.json.issuer && disc.json.issuer !== w.metadata.issuer,
              disc.json.issuer);
    assert.strictEqual(disc.json.issuer, s.base + '/' + SERVER);
    assert.strictEqual(disc.json.token_endpoint, disc.json.issuer +
                       '/oauth2/token');
    const grants = [].concat(disc.json.grant_types_supported || []);
    assert.ok(grants.indexOf(JWT_BEARER) >= 0, grants.join(' '));
    assert.ok(grants.indexOf(EXCHANGE) >= 0, grants.join(' '));
    assert.ok(disc.json.jwks_uri, 'its key set');
    // The gateway's configuration names it before the server exists.
    assert.strictEqual(disc.json.jwks_uri, disc.json.issuer + '/oauth2/jwks');
  });
  const parsed = new URL(resource);
  const metaAt = parsed.origin + '/.well-known/oauth-protected-resource' +
    parsed.pathname;
  const meta = await withHeaders(metaAt);
  s.check('4. the payroll service\'s protected resource metadata names the ' +
    'server (RFC 9728)', function () {
    assert.strictEqual(meta.status, HttpStatus.OK, meta.text.slice(0, 300));
    assert.ok(/^application\/json/.test(String(meta.headers['content-type'])),
              meta.headers['content-type']);
    assert.ok(/no-store/.test(String(meta.headers['cache-control'])),
              'Cache-Control: ' + meta.headers['cache-control']);
    assert.strictEqual(meta.json.resource, resource);
    assert.deepStrictEqual(meta.json.authorization_servers,
                           [disc.json.issuer]);
    assert.strictEqual(meta.json.resource_name, 'Payroll');
    assert.deepStrictEqual([].concat(meta.json.scopes_supported).sort(),
                           scopes.slice().sort());
    assert.deepStrictEqual(meta.json.bearer_methods_supported, ['header']);
  });
  const nothing = await kit.call('GET', metaAt + '-elsewhere');
  const asked = await kit.call('GET', metaAt + '?resource=' +
    encodeURIComponent(resource + '-elsewhere'));
  s.check('4. a path nobody configured is a 404, and a query chooses ' +
    'nothing', function () {
    assert.strictEqual(nothing.status, HttpStatus.NOT_FOUND,
                       nothing.text.slice(0, 200));
    assert.strictEqual(asked.status, HttpStatus.OK, asked.text.slice(0, 200));
    assert.strictEqual(asked.json.resource, resource);
  });
  // The companion's assistant asks with the ID Token, and its payroll
  // service accepts that server's tokens too.
  const film = await w.at('/film-identity', { client: w.web,
    secret: w.secretOf(w.web), audience: disc.json.issuer,
    issue: s.base + '/oauth2/token', redeem: disc.json.token_endpoint,
    redeems: mapped });
  assert.strictEqual(film.status, HttpStatus.OK, film.text.slice(0, 200));
  const list = await admins(s, '/authorization-servers');
  s.check('4. the console lists the server', function () {
    assert.ok(JSON.stringify(list).indexOf(
      'Payroll resource authorization server') >= 0,
    JSON.stringify(list).slice(0, 400));
  });
  log.debug('Leaving resourceServer().');
  return { issuer: disc.json.issuer, token: disc.json.token_endpoint,
           jwksUri: disc.json.jwks_uri, resource: resource, mapped: mapped };
}

// The identity assertion the sign-in application is issued from Alice's ID
// Token: its header, its claims, its life, and what is refused.
async function identityAssertion(s, ras, jwks) {
  log.debug('Entering identityAssertion().');
  const w = s.world;
  // Alice signs in to the application, as in the video, before it asks.
  await w.signIn('alice');
  const idToken = w.rawIdToken;
  const id = decoded(idToken);
  const ask = function (form) {
    return w.token(w.web, Object.assign({ grant_type: EXCHANGE,
      requested_token_type: ID_JAG, subject_token: idToken,
      subject_token_type: ID_TOKEN, audience: ras.issuer }, form || {}));
  };
  const got = await ask();
  s.check('4. the sign-in application is issued an identity assertion ' +
    'from Alice\'s ID Token', function () {
    assert.strictEqual(got.status, HttpStatus.OK, got.text.slice(0, 400));
    assert.strictEqual(got.json.issued_token_type, ID_JAG);
    assert.strictEqual(got.json.token_type, 'N_A');
    assert.strictEqual(got.json.refresh_token, undefined);
    assert.ok(Number(got.json.expires_in) > 0 &&
              Number(got.json.expires_in) <= ID_JAG_LIFE_S,
    'expires_in ' + got.json.expires_in);
  });
  const jag = verified(got.json.access_token, jwks);
  s.check('4. the assertion: typ oauth-id-jag+jwt, signed by the realm, for ' +
    'the server alone, about Alice, for the application, once', function () {
    assert.strictEqual(jag.header.typ, 'oauth-id-jag+jwt');
    assert.strictEqual(jag.header.alg, id.header.alg);
    const c = jag.claims;
    assert.strictEqual(c.iss, w.metadata.issuer);
    assert.strictEqual(c.sub, id.claims.sub);
    assert.strictEqual(c.aud, ras.issuer, 'one audience, as a string');
    assert.strictEqual(c.client_id, w.web);
    assert.ok(typeof c.jti === 'string' && c.jti.length >= 16, 'jti');
    timely(c, ID_JAG_LIFE_S, 'the assertion');
    assert.ok(c.exp <= id.claims.exp, 'it outlives the ID Token');
    assert.strictEqual(c.nonce, undefined, 'the sign-in\'s nonce');
    assert.strictEqual(c.act, undefined, 'it names no actor');
  });
  const again = await ask();
  s.check('4. a second assertion is another one', function () {
    assert.strictEqual(again.status, HttpStatus.OK, again.text.slice(0, 300));
    assert.notStrictEqual(decoded(again.json.access_token).claims.jti,
                          jag.claims.jti);
  });
  // The refusals: what the review of #3028 fixed, each beside what passed.
  const asIdToken = await ask({ subject_token: got.json.access_token });
  const toClient = await ask({ audience: w.web });
  // Two `audience` parameters (URLSearchParams would join an array into
  // one value), and that one value, which names no server.
  const two = new URLSearchParams({ client_id: w.web,
    client_secret: w.secretOf(w.web), grant_type: EXCHANGE,
    requested_token_type: ID_JAG, subject_token: idToken,
    subject_token_type: ID_TOKEN, audience: ras.issuer });
  two.append('audience', w.metadata.issuer);
  const twoServers = await kit.call('POST', s.base + '/oauth2/token', two);
  const joined = await ask({ audience: ras.issuer + ',' +
    w.metadata.issuer });
  // Checked at the end of the job, so that the scenes after this one run
  // whatever these answer.
  s.audiences = { joined: joined, toClient: toClient };
  const fromAccess = await ask({ subject_token: w.signedInAs.access_token,
    subject_token_type: ACCESS_TOKEN });
  const unauthenticated = await kit.call('POST', s.base + '/oauth2/token',
    new URLSearchParams({ client_id: w.web, grant_type: EXCHANGE,
      requested_token_type: ID_JAG, subject_token: idToken,
      subject_token_type: ID_TOKEN, audience: ras.issuer }));
  s.check('4. an assertion is not an ID Token, an access token is not its ' +
    'subject, it has one audience, and the client authenticates', function () {
    assert.strictEqual(asIdToken.status, HttpStatus.BAD_REQUEST,
                       asIdToken.text.slice(0, 300));
    assert.strictEqual(asIdToken.json.error, 'invalid_request');
    assert.strictEqual(twoServers.status, HttpStatus.BAD_REQUEST,
                       twoServers.text.slice(0, 300));
    assert.strictEqual(twoServers.json.error, 'invalid_target');
    assert.strictEqual(fromAccess.status, HttpStatus.BAD_REQUEST,
                       fromAccess.text.slice(0, 300));
    assert.strictEqual(fromAccess.json.error, 'invalid_request');
    assert.strictEqual(unauthenticated.status, HttpStatus.UNAUTHORIZED,
                       unauthenticated.text.slice(0, 300));
    assert.strictEqual(unauthenticated.json.error, 'invalid_client');
  });
  const named = await kit.call('POST', ras.token, new URLSearchParams({
    client_id: w.web, client_secret: w.secretOf(w.web), grant_type: EXCHANGE,
    requested_token_type: ID_JAG, subject_token: idToken,
    subject_token_type: ID_TOKEN, audience: ras.issuer }));
  s.check('4. the Resource Authorization Server issues no assertion itself',
    function () {
      assert.strictEqual(named.status, HttpStatus.BAD_REQUEST,
                         named.text.slice(0, 300));
      assert.ok(!named.json.access_token, 'it issued one');
    });
  log.debug('Leaving identityAssertion().');
  return jag;
}

// ------------------------------------------------------- 5. Alice delegates
// The video's grant: reading, for one day, through the gateway, with
// `openid` and this realm's own resource on the row, so that the sign-in of
// the application the assistant uses is that delegation too.
async function delegates(s, own, scopes, operations, approval) {
  log.debug('Entering delegates().');
  const w = s.world;
  const svc = s.services.payroll;
  const audiences = [w.audience, svc.audience];
  const permitted = w.permissions(audiences, scopes);
  const made = { person: 'alice', agent: 'assistant', depth: 2,
    scopes: scopes, operations: [worlds.SEEING].concat(operations),
    approval: approval || 'none', audiences: audiences };
  // In the agent form of the gateway (`GW_FORM`) the assistant may hand it
  // on to the gateway, which is not the video's.
  const asAgent = w.gatewayForm === 'agent';
  made.id = await s.people.alice.grant(Object.assign({
    agent: s.agents.assistant.urn,
    scopes: permitted.concat('openid'), audiences: audiences.concat(own),
    resources: audiences.concat(own), operations: made.operations,
    approval: made.approval, expiresInDays: 1 }, asAgent
    ? { delegates: [s.agents.gateway.urn] } : {}));
  // The gateway stands in for the assistant: no delegation below hers. In
  // the agent form it holds one below hers.
  made.onward = await w.toGateway(made, 'assistant');
  w.grants.assistant = made;
  const listed = await admins(s, '/agent-delegations?relationship=' +
                              encodeURIComponent(made.id));
  const above = listed.relationship;
  s.check('5. Alice\'s delegation: to the assistant, for one day, what she ' +
    'ticked, and the gateway is not its delegate', function () {
    assert.strictEqual(above.delegate, s.agents.assistant.urn);
    const left = Date.parse(above.expiresAt) - Date.now();
    assert.ok(left > 0 && left <= (DAY_S + SKEW_S) * 1000, above.expiresAt);
    const held = [].concat(above.scopes).map(String);
    assert.ok(held.indexOf('openid') >= 0, held.join(' '));
    permitted.forEach(function (one) {
      assert.ok(held.indexOf(one) >= 0, one + ' in ' + held.join(' '));
    });
    assert.ok([].concat(above.audiences).indexOf(own) >= 0, 'own resource');
    if (asAgent) {
      assert.ok(JSON.stringify(above).indexOf(s.agents.gateway.urn) >= 0,
                'the delegation does not name the gateway');
      assert.notStrictEqual(made.onward, made.id);
    } else {
      assert.ok(JSON.stringify(above).indexOf(w.gatewayClient) < 0,
                'the delegation names the gateway');
    }
  });
  log.debug('Leaving delegates(). ' + made.id);
  return made;
}

// ------------------------------------------------- 5. the assistant reads
async function reads(s, grant, ras, jwks) {
  log.debug('Entering reads().');
  const w = s.world;
  const svc = s.services.payroll;
  const since = Date.now();
  const said = await s.ask('assistant', { person: 'alice', message: TASK,
    services: ['payroll'], subjectTokenType: ID_TOKEN });
  const ran = await s.ran('payroll-read');
  s.check('5. the assistant answered from the payroll service', function () {
    assert.ok(read(said), told(said));
    assert.ok(ran, 'the tool never ran: ' + told(said));
  });
  const id = verified(w.rawIdToken, jwks);
  s.check('5. the ID Token: who signed in, for the application, this ' +
    'sign-in, signed by the realm', function () {
    assert.strictEqual(id.header.alg, s.site.p384 ? 'ES384'
      : id.header.alg);
    assert.strictEqual(id.claims.iss, w.metadata.issuer);
    assert.ok(audiencesOf(id.claims).indexOf(w.web) >= 0, 'its aud');
    assert.strictEqual(id.claims.sub, s.subject);
    assert.ok(/^urn:uuid:[0-9a-f-]{36}$/.test(id.claims.sub), id.claims.sub);
    assert.strictEqual(id.claims.nonce, w.nonce);
    timely(id.claims, DAY_S, 'the ID Token');
    if (audiencesOf(id.claims).length > 1) {
      assert.strictEqual(id.claims.azp, w.web, 'azp with several audiences');
    }
  });
  const assertion = (said.steps || []).filter(function (one) {
    return one.step === 'assertion';
  })[0] || {};
  const redeemed = (said.steps || []).filter(function (one) {
    return one.step === 'redeem';
  })[0] || null;
  if (ras.mapped) {
    s.check('5. the application redeemed the assertion at the Resource ' +
      'Authorization Server for the gateway\'s token, asking nothing the ' +
      'assertion did not say', function () {
      assert.ok(redeemed && redeemed.ok === true, told(said));
      assert.strictEqual(redeemed.place, ras.token);
      const c = assertion.claims || {};
      assert.strictEqual(c.resource, w.audience);
      assert.ok(String(c.scope || '').indexOf('payroll.read') >= 0,
                String(c.scope));
      assert.strictEqual(redeemed.claims.iss, ras.issuer);
      assert.deepStrictEqual(audiencesOf(redeemed.claims), [w.audience]);
    });
  } else {
    s.notCovered('the assertion redeemed', s.gateway.title + ' exchanges ' +
      'at the realm\'s default authorization server, so the assistant ' +
      'exchanges the ID Token there');
  }
  s.check('5. the application asked for an identity assertion with the ID ' +
    'Token, for the Resource Authorization Server', function () {
    assert.strictEqual(assertion.ok, true, told(assertion));
    assert.strictEqual(assertion.subjectTokenType, ID_TOKEN);
    const c = assertion.claims || {};
    assert.strictEqual(c.client_id, w.web);
    assert.strictEqual(c.aud, ras.issuer);
    assert.strictEqual(c.sub, s.subject);
    assert.strictEqual(c.iss, w.metadata.issuer);
  });
  const mine = s.tokenFor(said, 'payroll');
  s.check('5. the assistant\'s token: Alice\'s, the assistant acting, for ' +
    'the gateway alone, reading alone, on her delegation', function () {
    assert.ok(mine, told(said));
    assert.strictEqual(mine.iss, ras.mapped ? ras.issuer
      : w.metadata.issuer);
    assert.strictEqual(mine.sub, s.subject);
    assert.deepStrictEqual(chainOf(mine), [s.agents.assistant.urn]);
    assert.deepStrictEqual(audiencesOf(mine), [w.audience]);
    const scopes = scopesOf(mine);
    // A token carries a permission's last part alone (`w.permissions()`
    // spells the full identifiers a request asks with).
    assert.ok(scopes.indexOf('payroll.read') >= 0, scopes.join(' '));
    assert.ok(scopes.every(function (one) {
      return one.indexOf('payroll.pay') < 0;
    }), 'paying is in ' + scopes.join(' '));
    assert.strictEqual(mine.relationshipId, grant.id);
    assert.ok(mine.sessionId, 'its execution session');
    assert.strictEqual(mine.client_id, w.web);
    timely(mine, DAY_S, 'the assistant\'s token');
  });
  const c = ran.claims;
  s.check('5. the payroll token: still Alice, the gateway acting for the ' +
    'assistant, for the service alone, reading alone', function () {
    assert.strictEqual(c.iss, ras.mapped ? ras.issuer : w.metadata.issuer);
    assert.strictEqual(c.sub, s.subject);
    assert.deepStrictEqual(chainOf(c).map(gatewayAs(s)),
                           ['gateway', s.agents.assistant.urn]);
    assert.deepStrictEqual(audiencesOf(c), [svc.audience]);
    const scopes = scopesOf(c);
    assert.ok(scopes.length >= 1, 'no scope');
    assert.ok(scopes.every(function (one) {
      return one.indexOf('payroll.pay') < 0;
    }), 'paying is in ' + scopes.join(' '));
    assert.strictEqual(c.relationshipId, grant.onward);
    // The gateway's exchange opens a session of its own, which goes on
    // from the assistant's (scene 11 reads the trail).
    assert.ok(c.sessionId && c.sessionId !== mine.sessionId,
              'its own session: ' + c.sessionId);
    assert.notStrictEqual(c.jti, mine.jti, 'a new token');
    timely(c, DAY_S, 'the payroll token');
  });
  s.check('5. what reached the service is what the person asked for, and ' +
    'nothing of the model\'s', function () {
    assert.deepStrictEqual(ran.arguments || {}, {});
    assert.ok(String(said.answer).indexOf(FOUND.slice(0, 20)) >= 0,
              said.answer);
  });
  const yes = await decisions(s, 'payroll.read', since, 'true');
  s.check('5. the gateway asked, and the answer to reading was yes',
    function () {
      assert.ok(yes.indexOf('true') >= 0, yes.join(' '));
    });
  log.debug('Leaving reads().');
  return { said: said, mine: mine };
}

// A DPoP proof (RFC 9449) of `pair` for one POST to `url`.
function dpopProof(pair, url) {
  log.debug('Entering dpopProof().');
  const part = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  const input = part({ alg: 'ES256', typ: 'dpop+jwt',
    jwk: pair.publicKey.export({ format: 'jwk' }) }) + '.' +
    part({ jti: crypto.randomBytes(12).toString('base64url'), htm: 'POST',
      htu: url, iat: Math.floor(Date.now() / 1000) });
  const signature = crypto.sign('sha256', Buffer.from(input), {
    key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  log.debug('Leaving dpopProof().');
  return input + '.' + signature;
}

// The assistant's token for the gateway, got the way the assistant gets
// it: where the gateway is the Resource Authorization Server's resource,
// an identity assertion redeemed there with a proof of a key, as the draft
// has it; otherwise the ID Token exchanged at the realm.
async function assistantToken(s, ras) {
  log.debug('Entering assistantToken().');
  const w = s.world;
  const scope = w.permissions(w.audience, ['payroll.read']).join(' ');
  if (!ras.mapped) {
    log.debug('Leaving assistantToken(). Exchanged.');
    return w.token(w.web, { grant_type: EXCHANGE,
      subject_token: w.rawIdToken, subject_token_type: ID_TOKEN,
      resource: w.audience, scope: scope });
  }
  const jag = await w.token(w.web, { grant_type: EXCHANGE,
    requested_token_type: ID_JAG, subject_token: w.rawIdToken,
    subject_token_type: ID_TOKEN, audience: ras.issuer,
    resource: w.audience, scope: scope });
  assert.ok(jag.json.access_token, 'the assertion: ' + jag.text.slice(0, 300));
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const out = await kit.call('POST', ras.token, new URLSearchParams({
    client_id: w.web, client_secret: w.secretOf(w.web),
    grant_type: JWT_BEARER, assertion: jag.json.access_token }),
  { DPoP: dpopProof(pair, ras.token) });
  log.debug('Leaving assistantToken(). Redeemed.');
  return out;
}

// The gateway's own exchange of the assistant's token, done here: what it
// gets, and that it gets no more than Alice delegated; and another client
// with the same token, which the assistant's application does not name.
async function standsIn(s, grant, ras) {
  log.debug('Entering standsIn().');
  const w = s.world;
  const svc = s.services.payroll;
  const gw = w.gatewayClient;
  const read = w.permissions(svc.audience, ['payroll.read']);
  const pay = w.permissions(svc.audience, ['payroll.pay']);
  const own = await assistantToken(s, ras);
  assert.ok(own.json.access_token, 'the assistant\'s token: ' +
            own.text.slice(0, 300));
  // Where the payroll service is mapped to its own server, the gateway
  // exchanges there, as agentgateway is configured to.
  const asGateway = function (client, scope, secret) {
    return kit.call('POST', ras.mapped ? ras.token : s.base + '/oauth2/token',
      new URLSearchParams({ client_id: client,
        client_secret: secret || w.secretOf(client), grant_type: EXCHANGE,
        subject_token: own.json.access_token,
        subject_token_type: ACCESS_TOKEN, audience: svc.audience,
        scope: scope.join(' ') }));
  };
  const got = await asGateway(gw, read);
  s.check('5. the gateway, ' + (w.gatewayForm === 'agent'
    ? 'an agent, exchanges the assistant\'s token on the delegation the ' +
      'assistant handed it' : 'an application, exchanges the assistant\'s ' +
      'token on Alice\'s delegation'), function () {
    assert.strictEqual(got.status, HttpStatus.OK, got.text.slice(0, 400));
    const c = decoded(got.json.access_token).claims;
    assert.strictEqual(c.sub, s.subject);
    assert.deepStrictEqual(chainOf(c).map(gatewayAs(s)),
                           ['gateway', s.agents.assistant.urn]);
    assert.strictEqual(c.relationshipId, grant.onward);
    assert.deepStrictEqual(audiencesOf(c), [svc.audience]);
    assert.deepStrictEqual(scopesOf(c), ['payroll.read']);
  });
  const wider = await asGateway(gw, read.concat(pay));
  s.check('5. it gets nothing Alice did not delegate: paying', function () {
    const c = wider.json.access_token ?
      decoded(wider.json.access_token).claims : {};
    assert.ok(wider.status !== HttpStatus.OK ||
              scopesOf(c).every(function (one) {
                return one.indexOf('payroll.pay') < 0;
              }), wider.text.slice(0, 400));
  });
  // A client nothing names. The world's own clients are named by the
  // application the assistant's token was issued to (its receivers), so
  // they would stand in by configuration.
  const nobody = 'e2e-nobody-' + kit.stamp();
  const nobodySecret = 'Secret-' + kit.stamp() + kit.stamp();
  await kit.admin(s.base, '/applications/create', { identifier: nobody,
    protocols: ['oauth2'], fields: { oauthClientId: [nobody],
      oauthClientSecret: nobodySecret,
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: [EXCHANGE] } });
  const other = await asGateway(nobody, read, nobodySecret);
  s.check('5. a client the assistant\'s application does not name cannot ' +
    'exchange its token (STS-AGENT-0110)', function () {
    assert.strictEqual(other.status, HttpStatus.BAD_REQUEST,
      other.json.access_token
        ? JSON.stringify((function (c) {
          return { act: c.act, scope: c.scope, rel: c.relationshipId,
            may_act: c.may_act, sid: c.sessionId, aud: c.aud };
        })(decoded(other.json.access_token).claims))
        : other.text.slice(0, 400));
    assert.strictEqual(other.json.error_description,
                       'The act chain is not the grant.', other.text);
    assert.ok(!other.json.access_token, 'it was issued a token');
  });
  log.debug('Leaving standsIn().');
}

// ----------------------------------------------- 6. paying is refused
async function notPaid(s) {
  log.debug('Entering notPaid().');
  const since = Date.now();
  const paid = await s.ask('assistant', { person: 'alice', message: PAY,
    services: ['payroll'], subjectTokenType: ID_TOKEN });
  await s.stopped(paid, 'payroll-pay', '6. nobody was paid');
  const no = await decisions(s, 'payroll.pay', since, 'false');
  s.check('6. the answer to paying was no', function () {
    assert.ok(no.indexOf('false') >= 0 && no.indexOf('true') < 0,
              no.join(' '));
  });
  log.debug('Leaving notPaid().');
}

// ------------------------------------------- 7. suspended, then resumed
async function suspended(s, grant) {
  log.debug('Entering suspended().');
  const ask = function (more) {
    return s.ask('assistant', Object.assign({ person: 'alice',
      message: TASK, services: ['payroll'], subjectTokenType: ID_TOKEN },
    more || {}));
  };
  const page = await s.people.alice.delegation(grant.id, 'suspend');
  const held = await tried(ask);
  s.check('7. a suspended grant stops the assistant, before the gateway',
    function () {
      assert.ok(page.indexOf('Suspended') >= 0, page.slice(0, 300));
      assert.ok(!read(held), told(held));
    });
  await s.people.alice.delegation(grant.id, 'resume');
  const back = await ask();
  s.check('7. resumed, it reads again', function () {
    assert.ok(read(back), told(back));
  });
  log.debug('Leaving suspended().');
  return ask;
}

// A task the realm stops before it starts: a sign-in refused is a task
// refused.
async function tried(ask, more) {
  log.debug('Entering tried().');
  try {
    const said = await ask(more);
    log.debug('Leaving tried().');
    return said;
  } catch (e) {
    log.debug('Caught in tried(): ' + ((e && e.message) || e));
    log.debug('Leaving tried(). Refused.');
    return { status: 'failed', answer: '', refused: String(e.message) };
  }
}

// --------------------------------------------- 8. the supervisor holds it
async function supervised(s, ask) {
  log.debug('Entering supervised().');
  const dana = s.people.dana;
  const alice = s.people.alice;
  const bot = s.agents.assistant;
  const since = Date.now();
  await dana.open('/portal/agent-supervision?find=' +
                  encodeURIComponent(alice.username));
  const listed = await dana.shows();
  s.check('8. Dana, a supervisor, finds Alice\'s assistant', function () {
    assert.ok(listed.indexOf(bot.displayName) >= 0, listed.slice(0, 600));
  });
  await dana.open('/portal/agent-supervision/agent?id=' +
                  encodeURIComponent(bot.id));
  await dana.press('the hold', { form: 'form[data-act="place"]',
    values: { person: alice.username, reason: 'investigating' } });
  const problem = (await dana.told()).error;
  const holds = await admins(s, '/agent-holds?person=' +
                             encodeURIComponent(alice.username));
  s.check('8. the hold is placed on Alice and the assistant\'s host',
    function () {
      assert.strictEqual(problem, '', problem);
      const text = JSON.stringify(holds);
      assert.ok(text.indexOf(bot.host) >= 0, text.slice(0, 600));
    });
  const held = await tried(ask);
  s.check('8. the hold stops the assistant for Alice', function () {
    assert.ok(!read(held), told(held));
  });
  // A supervisor's act is recorded as theirs, `agent.supervision`, with
  // what they did (`agent.hold.placed` is the management API's).
  const recorded = await rowsOf(s, 'agent.supervision', since,
    function (row) {
      return row.actor === dana.username &&
        (row.detail || {}).act === 'place';
    });
  s.check('8. the hold is in the audit log, as Dana\'s', function () {
    assert.ok(recorded.length >= 1, 'no agent.supervision row for the ' +
      'hold by ' + dana.username);
  });
  await mailed(s, alice.username, /hold/i, since, '8. Alice is told of the ' +
               'hold');
  await dana.open('/portal/agent-supervision?show=held');
  await dana.press('restore', { form: 'form[data-act="restore"]',
    values: { reason: 'investigated' } });
  const restored = (await dana.told()).error;
  const lifted = await ask();
  s.check('8. lifted, it reads again', function () {
    assert.strictEqual(restored, '', restored);
    assert.ok(read(lifted), told(lifted));
  });
  log.debug('Leaving supervised().');
}

// What a person was mailed since `since`, where the run has a mail catcher.
async function mailed(s, username, subject, since, name) {
  log.debug('Entering mailed(). ' + username);
  if (!MAILPIT) {
    s.notCovered(name, 'MAILPIT_API_URL is not set, so no mail catcher');
    log.debug('Leaving mailed(). No catcher.');
    return [];
  }
  let found = [];
  for (let i = 0; i < 40 && !found.length; i++) {
    const r = await kit.call('GET', MAILPIT + '/api/v1/search?query=' +
      encodeURIComponent('to:' + username + '@suite.example.test'));
    found = ((r.json || {}).messages || []).filter(function (one) {
      return subject.test(String(one.Subject)) &&
        Date.parse(one.Created) >= since - 1000;
    });
    if (!found.length) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 500);
      });
    }
  }
  s.check(name, function () {
    assert.ok(found.length >= 1, 'no message to ' + username);
  });
  log.debug('Leaving mailed(). ' + found.length);
  return found;
}

// What the realm refused since a moment, each with its code, for a failure
// to say why.
async function refusedSince(s, since) {
  log.debug('Entering refusedSince().');
  const coded = (await kit.call('GET', s.base +
    '/admin-api/audit?per=200')).json;
  const out = ((coded && (coded.rows || coded.events)) || [])
    .filter(function (row) {
      return whenOf(row) >= since - 1000 && !!row.errorCode;
    }).map(function (row) {
      return row.action + ' ' + row.errorCode + ' ' +
        String(row.summary || '').slice(0, 240);
    });
  log.debug('Leaving refusedSince().');
  return out;
}

// ------------------------------------------- 9. revoked while it works
async function revoked(s, grant, ask) {
  log.debug('Entering revoked().');
  const again = await ask({ pauseAt: 'call' });
  s.waits(again, '9. it begins again');
  const page = await s.people.alice.delegation(grant.id, 'revoke');
  const since = Date.now();
  const late = await s.goOn('assistant', again);
  await s.stopped(late, 'payroll-read', '9. its next call is refused with ' +
                  'the token it already had');
  const no = await decisions(s, 'payroll.read', since, 'false');
  const refusals = await refusedSince(s, since);
  // Told no by the policies, or refused before they were asked, as a
  // gateway that checks the token first is (STS-AUTHZEN-0189).
  // Or the realm refused the token itself when it was read, as it does once
  // the revocation has reached the process that answers: no decision is
  // recorded then, and the gateway hands the realm's refusal back.
  const refusedDecision = refusals.some(function (one) {
    return one.indexOf('authzen.decision ') === 0;
  }) || (late.steps || []).some(function (one) {
    return one.step === 'call' && one.ok === false &&
      String(one.error).indexOf('invalid_token') >= 0;
  });
  s.check('9. the grant is revoked, and the gateway was told no', function () {
    assert.ok(page.indexOf('Revoked') >= 0, page.slice(0, 300));
    assert.ok((no.indexOf('false') >= 0 || refusedDecision) &&
              no.indexOf('true') < 0,
              no.join(' ') + ' | ' + refusals.join(' | ') + ' | ' +
              JSON.stringify({ answer: late.answer, steps: (late.steps || [])
                .map(function (one) {
                  return [one.step, one.place, one.ok, one.error];
                }) }).slice(0, 1500));
  });
  log.debug('Leaving revoked().');
}

// ------------------------------------------------- 10. a call that waits
async function waits(s, own) {
  log.debug('Entering waits().');
  const alice = s.people.alice;
  // Granted first: where the gateway cannot, the proof of it calls a
  // granted operation that needs an approval.
  const grant = await delegates(s, own, ['payroll.read', 'payroll.pay'],
                                ['payroll.read', 'payroll.pay']);
  // The assistant redeems its assertion at the payroll service's server,
  // and asks for the approval there itself, as the draft has it. The
  // gateway only carries the call (`agent_assistant.js`, `askApproval()`):
  // the approval is the assistant's, never the gateway's (rcbj,
  // 2026-12-28).
  const redeems = AT_SERVER.indexOf(s.gateway.name) >= 0;
  if (!redeems && !(await s.can('approves'))) {
    log.debug('Leaving waits(). The gateway cannot.');
    return;
  }
  const askPay = function (id) {
    // A call a person approves says what it does: the transaction, in
    // the call's `_meta.authorization_details`.
    return s.ask('assistant', { person: 'alice', message: PAY,
      services: ['payroll'], version: MCP_LATEST,
      subjectTokenType: ID_TOKEN,
      // The detail has its own members (payee, amount, currency), and
      // anything else the person is shown goes under `details`.
      meta: s.transaction('payroll-pay', id, {
        payee: BILL.payee, amount: BILL.amount, currency: BILL.currency,
        details: { invoice: BILL.invoice } }) });
  };
  const since = Date.now();
  const due = await askPay('invoice-1042');
  if (due.status !== 'waiting') {
    log.info('10. the payment did not wait: ' +
             (await refusedSince(s, since)).join(' | '));
  }
  s.waits(due, '10. the payment waits for Alice');
  s.check('10. nothing reached the payroll service', function () {
    assert.ok(!(due.steps || []).some(function (one) {
      return one.step === 'call' && one.ok && one.tool === 'payroll-pay';
    }), told(due));
  });
  const second = await s.goOn('assistant', due);
  s.waits(second, '10. asked again, it still waits');
  const third = await s.goOn('assistant', second);
  s.waits(third, '10. and again');
  const asked = await rowsOf(s, 'agent.approval.requested', since);
  s.check('10. one request for Alice, however often it asks', function () {
    assert.strictEqual(asked.length, 1, JSON.stringify(asked).slice(0, 800));
  });
  await mailed(s, alice.username, /approval/i, since,
               '10. Alice is mailed once');
  const shown = await alice.answer('', 'approve');
  s.check('10. her page shows the payee, the amount and the invoice',
    function () {
      [BILL.payee, BILL.amount, BILL.invoice].forEach(function (one) {
        assert.ok(shown.indexOf(one) >= 0, one + ' in ' + shown.slice(0, 600));
      });
    });
  const went = await s.goOn('assistant', third);
  const bill = await s.ran('payroll-pay');
  s.check('10. the same call went on, and it was paid once, as asked',
    function () {
      assert.ok(bill, told(went));
      assert.deepStrictEqual(bill.arguments, BILL);
      assert.strictEqual(bill.claims.sub, s.subject);
      assert.deepStrictEqual(chainOf(bill.claims).map(gatewayAs(s)),
                             ['gateway', s.agents.assistant.urn]);
      assert.strictEqual(bill.claims.relationshipId, grant.onward);
    });
  const paidRows = (await s.reached('service:payroll')).filter(
    function (row) {
      return row.tool === 'payroll-pay' && row.ok;
    });
  s.check('10. exactly one payment', function () {
    assert.strictEqual(paidRows.length, 1, JSON.stringify(paidRows));
  });
  // Paying the same bill again is a transaction of its own, which the agent
  // names afresh: an approval is spent once, and its transaction with it.
  const twice = await askPay('invoice-1042-again');
  s.waits(twice, '10. the same bill again has to be asked about again');
  await s.denies('alice', 'assistant', twice, 'payroll-pay',
                 'invoice-1042-again');
  log.debug('Leaving waits().');
}

// ------------------------------------------------------- 11. the record
async function record(s, session) {
  log.debug('Entering record().');
  // The console's delegation map is drawn from two facts the management
  // API serves (the map itself is a console operation, admin:console): who
  // delegated to the assistant, and whom the assistant's application lets
  // act for it.
  const assistant = s.agents.assistant;
  const held = await admins(s, '/agent-delegations');
  const app = await admins(s, '/applications?application=' +
                           encodeURIComponent(assistant.client));
  const trail = await admins(s, '/audit?per=50&session=' +
                             encodeURIComponent(session));
  const agent = await admins(s, '/agents?agent=' +
                             encodeURIComponent(assistant.id));
  s.check('11. the delegations name Alice and the assistant, and the ' +
    'assistant\'s application names the gateway', function () {
      const text = JSON.stringify(held);
      assert.ok(text.indexOf(s.people.alice.username) >= 0,
                'Alice: ' + text.slice(0, 600));
      assert.ok([assistant.urn, assistant.id].some(function (one) {
        return !!one && text.indexOf(one) >= 0;
      }), 'the assistant: ' + text.slice(0, 600));
      // The gateway is an application the assistant's names, not an agent.
      const named = JSON.stringify(app);
      assert.ok(named.indexOf('oauthAgentGateway') >= 0 &&
                named.indexOf(s.world.gatewayClient) >= 0,
                'the gateway: ' + named.slice(0, 600));
    });
  s.check('11. the session\'s audit trail has the decisions', function () {
    const rows = trail.events || trail.rows || [];
    assert.ok(rows.length >= 2, JSON.stringify(trail).slice(0, 400));
    assert.ok(rows.some(function (row) {
      return row.action === 'authzen.decision';
    }), rows.map(function (row) {
      return row.action;
    }).join(' '));
  });
  s.check('11. the agent\'s record has its schemas', function () {
    assert.ok(Object.prototype.hasOwnProperty.call(agent, 'schemas'),
              Object.keys(agent).join(' '));
  });
  log.debug('Leaving record().');
}

async function scenario(s) {
  log.debug('Entering scenario().');
  if (MAILPIT) {
    // The addresses the catcher is searched by.
    for (const who of ['alice', 'dana']) {
      await kit.admin(s.base, '/users/set-mail', {
        username: s.people[who].username,
        mail: s.people[who].username + '@suite.example.test' });
    }
  }
  await registered(s);
  const jwks = await keys(s);
  s.site = await signInApplication(s, jwks);
  const person = await admins(s, '/users?user=' +
                              encodeURIComponent(s.people.alice.username));
  s.subject = person.subject;
  assert.ok(/^urn:uuid:/.test(String(s.subject)), 'Alice has no subject');
  signsInAtOwnResource(s, s.site.own);
  const ras = await resourceServer(s, s.subject);
  const grant = await delegates(s, s.site.own, ['payroll.read'],
                                ['payroll.read']);
  await s.connect('alice', 'assistant');
  await identityAssertion(s, ras, jwks);
  const first = await reads(s, grant, ras, jwks);
  await standsIn(s, grant, ras);
  await notPaid(s);
  const ask = await suspended(s, grant);
  await supervised(s, ask);
  await revoked(s, grant, ask);
  await waits(s, s.site.own);
  await record(s, first.mine.sessionId);
  s.check('4. an audience that names no authorization server, or names a ' +
    'client, is not issued an assertion', function () {
    Object.keys(s.audiences).forEach(function (name) {
      const one = s.audiences[name];
      assert.ok(one.status === HttpStatus.BAD_REQUEST &&
        !one.json.access_token, name + ': ' +
        JSON.stringify(one.json.access_token ?
          decoded(one.json.access_token).claims : one.json));
    });
  });
  log.debug('Leaving scenario().');
}

e2e.play({ name: 'tutorial', paper: '14.1',
  title: 'The agentgateway tutorial: a person\'s assistant reads, and pays ' +
    'with her approval',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
