// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gateway_idjag.js
//
// ===========================================================================
// A GATEWAY THAT ASKS FOR THE IDENTITY ASSERTION ITSELF (#3028, rcbj
// 2026-12-29), OVER HTTP, BETWEEN TWO TRUST DOMAINS.
//
// The person signs in to the GATEWAY's own client at their identity provider,
// one realm. The gateway exchanges that ID Token for an Identity Assertion
// JWT Authorization Grant (ID-JAG) and redeems it at the Resource
// Authorization Server of the tool's domain, another realm. Some MCP gateways
// work this way, and are registered at the identity provider as an AI agent.
//
// A GATEWAY IS ALWAYS AN APPLICATION. Registering it as an agent as well is
// optional, and this is what needs it (rcbj, 2026-12-29). Both are tried:
//
//   also an agent    the tool's domain registered the gateway as an agent and
//                    the person delegated to it. It gets a token for the tool,
//                    and that token names the GATEWAY as the agent: no agent
//                    behind it is in the token.
//   an application   the tool's domain knows the gateway as an application
//   only             alone, which an agent the person delegated to names in
//                    `oauthDownstreamDelegationActor`. The identity provider
//                    issues it the
//                    assertion all the same. A gateway that is not also
//                    registered as an agent cannot redeem an ID-JAG it asked
//                    for itself (STS-AGENT-0627), and that is intended: the
//                    assertion does not say which agent it stands in for.
//
// A gateway that is an application only works through the token exchange
// (sts_agent_gateway_*.js), where the agent's own token is what it shows.
//
// `local: true`. The realms are removed when the job passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const chain = require('./token_exchange_chain_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_gateway_idjag',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const job = kit.counter(log);
const FORMS = { APPLICATION: 'application', AGENT: 'agent' };
const SERVER = 'tools';
const LOGIN = 'login-' + STAMP;
// What the registration of the issuer reads. The realm publishes more.
const CLASSICAL = ['RSA', 'EC'];
const made = [];

async function realm(name, what) {
  log.debug('Entering realm(). ' + name);
  const id = (name + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
  await kit.admin(ROOT, '/realms/create', { id: id,
    domain: id + '.example.net', name: what,
    overrides: { 'mail.transport': 'off',
                 'keys.signingAlgorithms': 'RS256,ES256' } });
  made.push(id);
  log.debug('Leaving realm().');
  return exchanges.world(ROOT + '/realm/' + id);
}

async function document(base, path) {
  log.debug('Entering document(). ' + path);
  const r = await kit.call('GET', base + path);
  assert.strictEqual(r.status, HttpStatus.OK, path + ': ' +
    r.text.slice(0, 300));
  log.debug('Leaving document().');
  return r.json;
}

function refused(status, error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === status && r.json.error === error &&
      !r.json.access_token;
  };
}

// The two domains, with the gateway registered as `form` in the tool's.
async function setUp(form) {
  log.debug('Entering setUp(). ' + form);
  const w = { form: form, holder: platforms.issuer('holder') };
  w.home = await realm('gwh' + form.slice(0, 2), 'a person\'s identity ' +
    'provider (#3028)');
  w.there = await realm('gwt' + form.slice(0, 2), 'the tool\'s domain ' +
    '(#3028)');
  const there = w.there;
  // What the token is for is an operation, and one with no class waits for a
  // person's approval.
  await kit.classify(there.base, 'read=read,list=read,' + exchanges.SCOPE +
    '=read,' + there.scope + '=read');
  await kit.admin(there.base, '/authorization-servers/create',
    { id: SERVER, label: 'The tools\' authorization server' });
  w.issuer = (await document(there.base,
    '/.well-known/oauth-authorization-server/' + SERVER)).issuer;
  const about = await document(w.home.base,
    '/.well-known/openid-configuration');
  const keys = (await kit.call('GET', about.jwks_uri)).json.keys;
  await kit.admin(there.base, '/federation/create', { id: LOGIN,
    role: 'service-provider', protocol: 'oidc', peer: about.issuer });
  await kit.admin(there.base, '/agent-platforms/register', {
    name: 'The person\'s identity provider', profile: 'id-jag',
    issuer: about.issuer, jwks: JSON.stringify({ keys: keys.filter(
      function (one) {
        return CLASSICAL.indexOf(one.kty) >= 0;
      }) }), federation: LOGIN, scopes: [there.scope],
    audiences: [there.audience] });
  await kit.admin(there.base, '/authorization-servers/set', { id: SERVER,
    member: 'resource_authorization', value: { issuers: [
      { issuer: about.issuer, federation: LOGIN }],
    policy: { scopes: [there.scope] } } });
  await kit.admin(there.base, '/applications/set', {
    application: there.tool, attribute: 'oauthResourceAuthorizationServer',
    value: SERVER });

  if (form === FORMS.AGENT) {
    w.gateway = await there.agent('gateway');
  } else {
    w.agent = await there.agent('assistant');
    w.gateway = { client: await there.client('gateway') };
    await kit.admin(there.base, '/applications/add', {
      application: w.agent.client, attribute: 'oauthDownstreamDelegationActor',
      value: w.gateway.client });
  }
  // The same client at the identity provider, where the person signs in to
  // it. There it is an application in both forms.
  w.redirect = 'https://' + w.gateway.client + '.example.com/callback';
  await w.home.application(w.gateway.client, {
    oauthRedirectUri: [w.redirect], oauthResponseType: ['code'],
    oauthGrantType: ['authorization_code', exchanges.EXCHANGE],
    oauthIdentityAssertionAudience: [w.issuer] });
  log.debug('Leaving setUp().');
  return w;
}

// The person signs in to the gateway, and it holds their ID Token.
async function signIn(w) {
  log.debug('Entering signIn().');
  const granted = await chain.authorizationCode(w.home.base, {
    clientId: w.gateway.client, redirectUri: w.redirect,
    username: w.home.username, password: w.home.password, scope: 'openid' });
  const r = await w.home.token(w.gateway.client, {
    grant_type: 'authorization_code', code: granted.code,
    redirect_uri: w.redirect, code_verifier: granted.verifier });
  assert.ok(r.status === HttpStatus.OK && r.json.id_token,
            r.text.slice(0, 300));
  log.debug('Leaving signIn().');
  return r.json.id_token;
}

function assertion(w, idToken, audience) {
  log.debug('Entering assertion().');
  log.debug('Leaving assertion().');
  return w.home.token(w.gateway.client, { grant_type: exchanges.EXCHANGE,
    requested_token_type: exchanges.TYPE + 'id-jag', subject_token: idToken,
    subject_token_type: exchanges.TYPE + 'id_token',
    audience: audience || w.issuer, scope: w.there.scope,
    resource: w.there.audience });
}

function redeem(w, value) {
  log.debug('Entering redeem().');
  const path = '/' + SERVER + '/oauth2/token';
  log.debug('Leaving redeem().');
  return w.there.token(w.gateway.client, { grant_type: platforms.GRANT,
    assertion: value, scope: w.there.scope, resource: w.there.audience },
  path, { DPoP: w.holder.proof(w.there.base + path) });
}

async function issued(w) {
  log.debug('Entering issued().');
  w.idToken = await signIn(w);
  const got = await assertion(w, w.idToken);
  job.check('1. the identity provider issues the assertion to the ' +
    'gateway\'s client, for the tool\'s authorization server', function () {
    assert.ok(got.status === HttpStatus.OK &&
      got.json.issued_token_type === exchanges.TYPE + 'id-jag',
    got.text.slice(0, 400));
    const claims = exchanges.claimsOf(got.json.access_token);
    assert.strictEqual(claims.aud, w.issuer);
    assert.strictEqual(claims.client_id, w.gateway.client);
    assert.strictEqual(claims.act, undefined);
    w.subject = claims.sub;
  });
  await kit.refusedAs(w.home.base, 'STS-AGENT-0908', function () {
    return assertion(w, w.idToken, 'https://other-' + STAMP +
      '.example.com');
  }, refused(HttpStatus.BAD_REQUEST, 'invalid_target'));
  job.check('1. and for no other server', function () {});
  await kit.admin(w.there.base, '/users/federation-link', {
    user: w.there.username, relationship: LOGIN, subject: w.subject });
  log.debug('Leaving issued(). ' + w.form);
  return got.json.access_token;
}

async function asAgent(w, value) {
  log.debug('Entering asAgent().');
  const got = await redeem(w, value);
  job.check('2. an agent: the tool\'s domain redeems it', function () {
    assert.ok(exchanges.issued(got), got.text.slice(0, 400));
  });
  const seen = await w.there.introspect(got.json.access_token);
  job.check('2. the tool\'s token is the person\'s there, by the gateway, ' +
    'on their delegation to it, bound to its key', function () {
    const text = JSON.stringify(seen);
    assert.strictEqual(seen.active, true, text);
    assert.strictEqual(seen.username, w.there.username, text);
    assert.strictEqual(seen.act.sub, w.gateway.urn, text);
    assert.strictEqual(seen.act.act, undefined, text);
    assert.strictEqual(seen.relationshipId, w.gateway.delegation, text);
    assert.ok(seen.cnf && seen.cnf.jkt, text);
    assert.strictEqual(got.json.refresh_token, undefined);
  });
  const again = await redeem(w, value);
  job.check('2. an assertion is good once', function () {
    assert.ok(refused(HttpStatus.BAD_REQUEST, 'invalid_grant')(again),
              again.text.slice(0, 300));
  });
  const hold = await kit.hold(w.there.base, w.there.dn, w.gateway.host);
  const next = (await assertion(w, w.idToken)).json.access_token;
  const held = await redeem(w, next);
  const during = await w.there.introspect(got.json.access_token);
  job.check('3. a hold on the gateway\'s host stops the next one, and the ' +
    'token it has', function () {
    assert.ok(held.status !== HttpStatus.OK && !held.json.access_token,
              held.text.slice(0, 300));
    assert.strictEqual(during.active, false, JSON.stringify(during));
  });
  await kit.admin(w.there.base, '/agent-holds/restore', { holdId: hold });
  await kit.admin(w.there.base, '/agent-delegations/revoke',
                  { id: w.gateway.delegation });
  const last = (await assertion(w, w.idToken)).json.access_token;
  const none = await redeem(w, last);
  job.check('3. and so does the person who takes the delegation back',
    function () {
      assert.ok(last && none.status !== HttpStatus.OK &&
        !none.json.access_token, none.text.slice(0, 300));
    });
  log.debug('Leaving asAgent().');
}

async function asApplication(w, value) {
  log.debug('Entering asApplication().');
  await kit.refusedAs(w.there.base, 'STS-AGENT-0627', function () {
    return redeem(w, value);
  }, refused(HttpStatus.BAD_REQUEST, 'access_denied'));
  job.check('2. a gateway not also registered as an agent cannot redeem ' +
    'an ID-JAG it asked for itself, though an agent the person delegated ' +
    'to names it as a gateway',
  function () {});
  log.debug('Leaving asApplication().');
}

async function main() {
  log.debug('Entering main().');
  for (const form of [FORMS.APPLICATION, FORMS.AGENT]) {
    log.info('=== the gateway, an application' +
      (form === FORMS.AGENT ? ', also registered as an agent' : '') + ' ===');
    const w = await setUp(form);
    const value = await issued(w);
    await (form === FORMS.AGENT ? asAgent : asApplication)(w, value);
  }
  for (const id of made) {
    await kit.admin(ROOT, '/realms/remove', { id: id });
  }
  assert.ok(job.checks >= 10, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error((e && e.stack) || String(e));
  process.exit(1);
});
