// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_exchange_kit.js
//
// ---------------------------------------------------------------------------
// A PERSON, A WEB APPLICATION AND AGENTS THAT EXCHANGE ITS TOKEN (#3028).
//
// Shared by the agent jobs whose subject is something else (a credential, a
// workload, a lifecycle act) and that need a real RFC 8693 exchange to see
// it at. Not a job. `sts_agent_token.js` is the job for the exchange itself.
// ---------------------------------------------------------------------------

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const platforms = require('./agent_platform_kit.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'agent_exchange_kit',
  level: process.env.LOG_LEVEL || 'info' });

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const SCOPE = 'agw.read';

/**
 * Makes the person and the two applications in one realm.
 *
 * @param base - the realm's base URL
 * @returns the world: its people, its secrets and the ways to a token
 */
async function world(base) {
  log.debug('Entering world(). ' + base);
  const stamp = kit.stamp();
  const secrets = {};
  const web = 'agw-web-' + stamp;
  const tool = 'agw-tool-' + stamp;
  const audience = 'https://' + tool + '.example.com';
  const redirect = 'https://' + web + '.example.com/callback';
  const username = 'agw-p-' + stamp;
  const password = 'Agent-' + kit.stamp() + '-9a!B';

  async function application(identifier, fields) {
    log.debug('Entering application(). ' + identifier);
    secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier, protocols: ['oauth2'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: [SCOPE, 'openid'] }, fields) });
    log.debug('Leaving application().');
  }

  // A client an agent can exchange with. No agent holds it yet.
  async function client(name) {
    log.debug('Entering client(). ' + name);
    const identifier = 'agw-' + name + '-' + stamp;
    await application(identifier, {
      oauthAudience: ['https://' + identifier + '.example.com'],
      oauthGrantType: [EXCHANGE, 'client_credentials', 'refresh_token',
        platforms.GRANT],
      appDelegationSemantics: ['delegation', 'impersonation'],
      appAllowedToDelegateTo: [tool] });
    log.debug('Leaving client().');
    return identifier;
  }

  function token(identifier, form, headers) {
    log.debug('Entering token(). ' + form.grant_type);
    log.debug('Leaving token().');
    return kit.call('POST', base + '/oauth2/token', new URLSearchParams(
      Object.assign({ client_id: identifier,
        client_secret: secrets[identifier] }, form)), headers);
  }

  // What the API the tokens are for is told of one.
  async function introspect(value) {
    log.debug('Entering introspect().');
    const r = await kit.call('POST', base + '/oauth2/introspect',
      new URLSearchParams({ token: value, client_id: tool,
        client_secret: secrets[tool] }));
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    log.debug('Leaving introspect().');
    return r.json;
  }

  // A new token of the person's: one an agent exchanged is refused to
  // another.
  async function signIn(scope) {
    log.debug('Entering signIn().');
    const granted = await chain.authorizationCode(base, { clientId: web,
      redirectUri: redirect, username: username, password: password,
      scope: scope || SCOPE, extra: { resource: audience } });
    const r = await token(web, { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirect,
      code_verifier: granted.verifier });
    assert.ok(r.status === HttpStatus.OK && r.json.access_token,
      'the web application\'s code: ' + r.text.slice(0, 300));
    log.debug('Leaving signIn().');
    return r.json.access_token;
  }

  function exchange(identifier, subject, extra) {
    log.debug('Entering exchange(). ' + identifier);
    log.debug('Leaving exchange().');
    return token(identifier, Object.assign({ grant_type: EXCHANGE,
      subject_token: subject, subject_token_type: TYPE + 'access_token',
      resource: audience, scope: SCOPE }, extra || {}));
  }

  await registry.ensurePerson(base, username, password);
  await application(web, { oauthRedirectUri: [redirect],
    oauthGrantType: ['authorization_code', 'refresh_token'],
    oauthResponseType: ['code'] });
  await application(tool, { oauthAudience: [audience] });
  const dn = await kit.personDn(base, username);

  function delegation(agent) {
    log.debug('Entering delegation().');
    log.debug('Leaving delegation().');
    return kit.delegate(base, dn, agent.urn, dn, { scopes: [SCOPE],
      heldScopes: [SCOPE], audiences: [audience], operations: ['read'] });
  }

  // Tries to delegate with no operation listed, runs `use`, and answers what
  // it did. The delegation is refused when it is made, or stored and good for
  // nothing, and is revoked.
  async function empty(agent, use) {
    log.debug('Entering empty().');
    const made = await kit.call('POST', base +
      '/admin-api/agent-delegations/grant', { delegator: dn,
      delegate: agent.urn, sponsor: dn, scopes: [SCOPE],
      heldScopes: [SCOPE], audiences: [audience], resources: [audience],
      operations: [], expiresAt: '2099-01-01T00:00:00Z' });
    const answer = await use();
    if (made.json.relationship) {
      await kit.admin(base, '/agent-delegations/revoke',
        { id: made.json.relationship.id });
    }
    log.debug('Leaving empty().');
    return answer;
  }

  // An active agent with its client, its host and, unless `alone`, a live
  // delegation from the person.
  async function agent(name, alone) {
    log.debug('Entering agent(). ' + name);
    const identifier = await client(name);
    const made = await kit.agent(base, username, identifier,
      name + ' ' + stamp);
    made.host = (await kit.host(base, dn, identifier)).id;
    made.delegation = alone ? '' : (await delegation(made)).id;
    log.debug('Leaving agent().');
    return made;
  }

  log.debug('Leaving world().');
  return { base: base, username: username, password: password, dn: dn,
    audience: audience, stamp: stamp, client: client, token: token,
    signIn: signIn, exchange: exchange,
    secretOf: function (identifier) {
      return secrets[identifier];
    }, agent: agent,
    empty: empty, introspect: introspect,
    delegation: delegation };
}

function issued(r) {
  log.debug('Entering issued().');
  log.debug('Leaving issued().');
  return r.status === HttpStatus.OK && !!r.json.access_token;
}

// What a JWT says, unverified: a test reads its own token.
function claimsOf(token) {
  log.debug('Entering claimsOf().');
  log.debug('Leaving claimsOf().');
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
    .toString());
}

module.exports = { world: world, issued: issued, claimsOf: claimsOf,
                   EXCHANGE: EXCHANGE,
                   TYPE: TYPE, SCOPE: SCOPE };
