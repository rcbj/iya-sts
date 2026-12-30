// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
// ===========================================================================
// agent_e2e_payroll_as.js — ASK AND SPEND AT payroll-as (#3028).
//
// The tutorial's steps that put a scenario's payroll service behind its own
// Resource Authorization Server, `payroll-as`: the sign-in application is
// the assistant's credential and is issued ID Tokens, the realm is an
// identity-assertion platform for that server, the service and the gateway
// are its resources, and Alice delegates with this realm's own resource on
// the row. A payment's approval is then asked for and spent there (rcbj,
// 2026-12-28): the assistant asks for an identity assertion that carries
// the agent_transaction, redeems it at payroll-as, which answers
// authorization_pending until Alice approves, and the token that comes back
// goes through the gateway. `sts_agent_e2e_tutorial.js` is the first user;
// the approval and recurring scenarios reuse it.
//
// Each check's name starts with `n`, the step it is part of, so the
// tutorial's numbering is kept and another scenario names its own.
//
// Not a job.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const worlds = require('./agent_e2e_world.js');
const tutorial = require('./agent_e2e_tutorial_world.js');

const log = require('bunyan').createLogger({ name: 'agent_e2e_payroll_as',
  level: process.env.LOG_LEVEL || 'info' });

const { SERVER, AT_SERVER } = tutorial;
const CLASSICAL = ['RSA', 'EC', 'OKP'];
const FEDERATION = 'payroll-idp';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const ID_TOKEN = TYPE + 'id_token';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
// An assertion bound to a DPoP key is presented under this one (#3513).
const JWT_DPOP = 'urn:ietf:params:oauth:grant-type:jwt-dpop';
const MCP_LATEST = '2026-07-28';
const DAY_S = 86400;
const SKEW_S = 120;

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

async function admins(s, path) {
  log.debug('Entering admins(). ' + path);
  const r = await kit.call('GET', s.base + '/admin-api' + path);
  assert.strictEqual(r.status, HttpStatus.OK, path + ': ' +
                     r.text.slice(0, 300));
  log.debug('Leaving admins().');
  return r.json;
}

async function signInApplication(s, jwks, n = '3. ') {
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
  for (const value of [EXCHANGE, JWT_BEARER, JWT_DPOP]) {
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
  s.check(n + 'the sign-in application may exchange tokens and present ' +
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
  // Where the world gives the assistant ONE client (`signsInAs`), this
  // application is it already: the credential issued in step 1, the client
  // its host runs it on, and named the gateway. Otherwise it becomes a
  // credential of the assistant, and the assistant's host moves onto it: a
  // person grant counts a host only on the client that asks.
  const one = s.agents.assistant.client === w.web;
  const host = s.agents.assistant.host;
  assert.ok(host, 'the assistant has no host');
  if (!one) {
    await kit.admin(s.base, '/agents/issueCredential', {
      id: s.agents.assistant.id, kind: 'oauth-client', ref: w.web });
  }
  const moved = one ? await admins(s, '/agent-hosts?host=' +
    encodeURIComponent(host)) : await kit.admin(s.base,
    '/agent-hosts/update', { id: host, clientId: w.web });
  // So the assistant's own client is on no host now, and a token it
  // exchanged itself would be refused (STS-AGENT-0215). It shows her ID
  // Token from here on, which the sign-in application is issued an
  // assertion for: in every task, and where a gateway fills its catalog
  // or proves a gap, which name no subject token type of their own. With
  // one client that is so too: her sign-in's access token is this realm's
  // own resource's, and an agent's token stays in the session it was issued
  // in, that agent's at that audience, so it is not exchanged for another
  // audience (STS-AGENT-0394).
  w.subjectTokenType = ID_TOKEN;
  // The application the assistant signs in through names the gateway, as
  // the video's Payroll assistant entry does.
  if (valuesOf(entry, 'oauthAgentGateway').indexOf(w.gatewayClient) < 0) {
    await kit.admin(s.base, '/applications/add', { application: w.web,
      attribute: 'oauthAgentGateway', value: w.gatewayClient });
  }
  s.check(n + (one ? 'the assistant\'s one client is the sign-in client, ' +
    'and its host runs it there' : 'the assistant\'s host runs it on the ' +
    'sign-in client'), function () {
    if (one) {
      assert.strictEqual(s.agents.assistant.client, w.web);
    }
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
    // The sign-in application is the assistant's credential, so a person
    // with no live delegation to it is refused here, before any code.
    assert.ok(landed.searchParams.get('code'), who + '\'s sign-in was ' +
      'refused: ' + landed.searchParams.get('error') + ' ' +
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

async function resourceServer(s, subject, n = '4. ') {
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
  s.check(n + 'the Resource Authorization Server publishes its own RFC 8414 ' +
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
  s.check(n + 'the payroll service\'s protected resource metadata names the ' +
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
  s.check(n + 'a path nobody configured is a 404, and a query chooses ' +
    'nothing', function () {
    assert.strictEqual(nothing.status, HttpStatus.NOT_FOUND,
                       nothing.text.slice(0, 200));
    assert.strictEqual(asked.status, HttpStatus.OK, asked.text.slice(0, 200));
    assert.strictEqual(asked.json.resource, resource);
  });
  // The companion's assistant asks with the ID Token, and its payroll
  // service accepts that server's tokens too.
  const identity = { client: w.web, secret: w.secretOf(w.web),
    audience: disc.json.issuer, issue: s.base + '/oauth2/token',
    redeem: disc.json.token_endpoint, redeems: mapped };
  const film = await w.at('/film-identity', identity);
  assert.strictEqual(film.status, HttpStatus.OK, film.text.slice(0, 200));
  const list = await admins(s, '/authorization-servers');
  s.check(n + 'the console lists the server', function () {
    assert.ok(JSON.stringify(list).indexOf(
      'Payroll resource authorization server') >= 0,
    JSON.stringify(list).slice(0, 400));
  });
  log.debug('Leaving resourceServer().');
  return { issuer: disc.json.issuer, token: disc.json.token_endpoint,
           jwksUri: disc.json.jwks_uri, resource: resource, mapped: mapped,
           identity: identity };
}

// The video's grant: reading, for one day, through the gateway, with
// `openid` and this realm's own resource on the row, so that the sign-in of
// the application the assistant uses is that delegation too.
async function delegates(s, own, scopes, operations, approval,
                         n = '5. ', days = 1) {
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
  if (asAgent) {
    // What the portal's offer for the assistant hands on: the agents its
    // client delegates to. The gateway has to be among them, or a grant
    // made with the offer's boxes is one hop deep and the gateway's
    // delegation below it is refused (STS-AGENT-0074). With one client
    // (`signsInAs`) the list is the sign-in application's.
    await s.people.alice.open('/portal/agent-delegations?agent=' +
      encodeURIComponent(s.agents.assistant.urn));
    const offered = String(await s.people.alice.script('const one = ' +
      'document.querySelector("#agent-offer input[type=hidden]' +
      '[name=delegates]"); return one ? one.value : "";') || '');
    s.check(n + 'the portal offers Alice the gateway to hand on to, so ' +
      'her grant leaves it a hop', function () {
      assert.ok(offered.split(/\s+/).some(function (one) {
        return one && s.agents.gateway.urn.indexOf(one.replace(
          /^urn:uuid:/, '')) >= 0;
      }), 'the offer hands on to: ' + (offered || 'nobody'));
    });
  }
  made.id = await s.people.alice.grant(Object.assign({
    agent: s.agents.assistant.urn,
    scopes: permitted.concat('openid'), audiences: audiences.concat(own),
    resources: audiences.concat(own), operations: made.operations,
    approval: made.approval, expiresInDays: days }, asAgent
    ? { delegates: [s.agents.gateway.urn] } : {}));
  // The gateway stands in for the assistant: no delegation below hers. In
  // the agent form it holds one below hers.
  made.onward = await w.toGateway(made, 'assistant');
  w.grants.assistant = made;
  const listed = await admins(s, '/agent-delegations?relationship=' +
                              encodeURIComponent(made.id));
  const above = listed.relationship;
  s.check(n + 'Alice\'s delegation: to the assistant, for one day, what she ' +
    'ticked, and the gateway is not its delegate', function () {
    assert.strictEqual(above.delegate, s.agents.assistant.urn);
    const left = Date.parse(above.expiresAt) - Date.now();
    assert.ok(left > 0 && left <= (days * DAY_S + SKEW_S) * 1000,
              above.expiresAt);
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

/**
 * Puts the scenario's payroll service behind payroll-as, as the tutorial
 * does, with its checks named after step `n`.
 *
 * @param {object} s - the scenario's side of the world
 * @param {string} n - the step the checks belong to
 * @returns {Promise<object>} `{ ras, own, subject }`: the server (its
 *   `identity` is what the companion's assistant was told, to tell it
 *   again after a new setup), this realm's own resource and Alice's subject
 */
async function atPayrollAs(s, n) {
  log.debug('Entering atPayrollAs().');
  const w = s.world;
  const jwks = (await kit.call('GET', w.metadata.jwks_uri)).json;
  const site = await signInApplication(s, jwks, n);
  const person = await admins(s, '/users?user=' +
                              encodeURIComponent(s.people.alice.username));
  s.subject = person.subject;
  assert.ok(/^urn:uuid:/.test(String(s.subject)), 'Alice has no subject');
  signsInAtOwnResource(s, site.own);
  const ras = await resourceServer(s, s.subject, n);
  log.debug('Leaving atPayrollAs().');
  return { ras: ras, own: site.own, subject: s.subject };
}

module.exports = { atPayrollAs: atPayrollAs, valuesOf: valuesOf,
  createdServer: createdServer, withHeaders: withHeaders, admins: admins,
  signInApplication: signInApplication,
  signsInAtOwnResource: signsInAtOwnResource,
  resourceServer: resourceServer, delegates: delegates,
  ID_TOKEN: ID_TOKEN, MCP_LATEST: MCP_LATEST };
