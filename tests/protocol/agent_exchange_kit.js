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
//
// IT IS SET UP AS AN INSTALLATION IS, so it works in product mode too: the
// tool defines each scope as a permission of its API, whose base URI is its
// audience, and the clients are granted what they ask for. A person holds a
// scope that an application defines, and in product mode no other. The scope
// is asked for and delegated by its identifier (`world.scope`, the base and
// the name), and a token for the tool carries the name alone (`SCOPE`).
//
// THE PERSON'S TOKEN IS FOR THE WEB APPLICATION and never for the tool. The
// web application delegates to the tool (`appAllowedToDelegateTo`), which
// accepts each agent's client as the one that acts there
// (`appAllowedToActOnBehalfOf`), so an agent handed that token exchanges it
// for its own at the tool.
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
 * @param more - scopes beside `SCOPE` that the person has and delegates: a
 *   name is another permission of the tool's, and one with a colon is
 *   defined elsewhere
 * @param resource - the audience to use instead of the tool's own address,
 *   which stays the base of its permissions
 * @param at - the base of its permissions, for a tool that has an address
 * @returns the world: its people, its secrets and the ways to a token
 */
async function world(base, more, resource, at) {
  log.debug('Entering world(). ' + base);
  const stamp = kit.stamp();
  const secrets = {};
  const web = 'agw-web-' + stamp;
  const tool = 'agw-tool-' + stamp;
  const api = at || 'https://' + tool + '.example.com/';
  const audience = resource || api;
  const permissions = [SCOPE].concat(more || []).filter(function (one) {
    return one.indexOf(':') < 0;
  });

  // A scope as a request and a delegation name it.
  function named(scope) {
    log.debug('Entering named(). ' + scope);
    log.debug('Leaving named().');
    return String(scope).split(' ').map(function (one) {
      return permissions.indexOf(one) >= 0 ? api + one : one;
    }).join(' ');
  }

  const scopes = [SCOPE].concat(more || []).map(named);
  const site = 'https://' + web + '.example.com/';
  const redirect = site + 'callback';
  const username = 'agw-p-' + stamp;
  const password = 'Agent-' + kit.stamp() + '-9a!B';

  await kit.classify(base);

  async function application(identifier, fields) {
    log.debug('Entering application(). ' + identifier);
    secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier,
      protocols: ['oauth2', 'oidc'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: scopes.concat('openid'),
        oauthDelegatedPermission: permissions.map(named) }, fields) });
    log.debug('Leaving application().');
  }

  // A client an agent can exchange with. No agent holds it yet.
  async function client(name) {
    log.debug('Entering client(). ' + name);
    const identifier = 'agw-' + name + '-' + stamp;
    await application(identifier, {
      oauthAudience: ['https://' + identifier + '.example.com'],
      oauthGrantType: [EXCHANGE, 'client_credentials', 'refresh_token',
        platforms.GRANT, platforms.DPOP_GRANT],
      appDelegationSemantics: ['delegation', 'impersonation'],
      appAllowedToDelegateTo: [tool] });
    await kit.admin(base, '/applications/add', { application: tool,
      attribute: 'appAllowedToActOnBehalfOf', value: identifier });
    log.debug('Leaving client().');
    return identifier;
  }

  // `path` is another endpoint a client authenticates at in the same way, of
  // this realm or, as a whole URL, of the same realm at another cell.
  function token(identifier, form, path, headers) {
    log.debug('Entering token(). ' + form.grant_type);
    log.debug('Leaving token().');
    return kit.call('POST', /^https?:/.test(path || '') ? path
      : base + (path || '/oauth2/token'),
      new URLSearchParams(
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
  // another. `how` is the scope to ask for, or may name another `username`,
  // `scope` or `resource`; with `whole` it answers the token response. It is
  // for the web application, or for the tool when it asks for a scope of the
  // tool's.
  async function signIn(how) {
    log.debug('Entering signIn().');
    const as = Object.assign({ username: username, whole: false,
      scope: 'openid' },
    typeof how === 'string' ? { scope: how } : how || {});
    as.scope = named(as.scope);
    as.resource = as.resource ||
      (as.scope.indexOf(api) >= 0 ? audience : site);
    const granted = await chain.authorizationCode(base, { clientId: web,
      redirectUri: redirect, username: as.username, password: password,
      scope: as.scope, extra: { resource: as.resource } });
    const r = await token(web, { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirect,
      code_verifier: granted.verifier });
    assert.ok(r.status === HttpStatus.OK && r.json.access_token,
      'the web application\'s code: ' + r.text.slice(0, 300));
    log.debug('Leaving signIn().');
    return as.whole ? r.json : r.json.access_token;
  }

  function exchange(identifier, subject, extra, at) {
    log.debug('Entering exchange(). ' + identifier);
    const form = Object.assign({ grant_type: EXCHANGE,
      subject_token: subject, subject_token_type: TYPE + 'access_token',
      resource: audience, scope: scopes.join(' ') }, extra || {});
    form.scope = named(form.scope);
    log.debug('Leaving exchange().');
    return token(identifier, form, at);
  }

  await registry.ensurePerson(base, username, password);
  // First: a permission is defined before it is granted.
  await application(tool, { oauthAudience: [...new Set([audience, api])],
    oauthPermissionBaseUri: api, oauthPermission: permissions,
    oauthDelegatedPermission: [] });
  await application(web, { oauthRedirectUri: [redirect],
    oauthAudience: [site], appAllowedToDelegateTo: [tool],
    oauthGrantType: ['authorization_code', 'refresh_token'],
    oauthResponseType: ['code'] });
  const dn = await kit.personDn(base, username);

  function delegation(agent) {
    log.debug('Entering delegation().');
    log.debug('Leaving delegation().');
    return kit.delegate(base, dn, agent.urn, dn, { scopes: scopes,
      heldScopes: scopes, audiences: [audience],
      operations: ['read', 'list'] });
  }

  // Tries to delegate with no operation listed, runs `use`, and answers what
  // it did. The delegation is refused when it is made, or stored and good for
  // nothing, and is revoked.
  async function empty(agent, use) {
    log.debug('Entering empty().');
    const made = await kit.call('POST', base +
      '/admin-api/agent-delegations/grant', { delegator: dn,
      delegate: agent.urn, sponsor: dn, scopes: [named(SCOPE)],
      heldScopes: [named(SCOPE)], audiences: [audience], resources: [audience],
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
    audience: audience, stamp: stamp, web: web, tool: tool,
    scope: named(SCOPE), named: named,
    secrets: secrets, client: client,
    application: application, token: token,
    signIn: signIn, exchange: exchange, agent: agent,
    secretOf: function (identifier) {
      return secrets[identifier];
    },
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
