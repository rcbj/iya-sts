// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_door_kit.js
//
// ---------------------------------------------------------------------------
// WHAT THE SCIM AGENT JOB AND THE AGENT CREDENTIAL JOB SHARE (#3028): a realm
// of their own, people who sign in through a web application, applications
// with a secret, and the tokens of both. Each is written through /admin-api.
// ---------------------------------------------------------------------------

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'agent_door_kit',
  level: process.env.LOG_LEVEL || 'info' });

/**
 * Makes a realm with one web application, and the ways into it.
 *
 * @param root - the service's base URL
 * @param tag - the start of every name made here
 * @param scopes - the scopes each application may ask for
 * @returns the realm's base, and `person`, `client`, `personToken`,
 *   `clientToken` and `remove`
 */
async function realm(root, tag, scopes) {
  log.debug('Entering realm(). ' + tag);
  const id = (tag + kit.stamp()).toLowerCase().replace(/[^a-z0-9]/g, '');
  const base = root + '/realm/' + id;
  const web = id + '-web';
  const redirect = 'https://' + web + '.example.com/callback';
  const secrets = {};
  const people = {};
  await kit.admin(root, '/realms/create', { id: id, name: id,
    domain: id + '.example.net', overrides: { 'mail.transport': 'off' } });
  await kit.classify(base);

  async function client(name, fields) {
    log.debug('Entering client(). ' + name);
    const identifier = id + '-' + name;
    secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier,
      // A client a person signs in at asks for `openid`, which product mode
      // answers only where OpenID Connect is one of its protocols.
      protocols: fields && fields.oauthRedirectUri ? ['oauth2', 'oidc']
        : ['oauth2'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthGrantType: ['client_credentials'],
        oauthAllowedScope: scopes }, fields || {}) });
    log.debug('Leaving client().');
    return identifier;
  }

  // A person with a password: `{ username, dn, id }`, the id their entryUUID.
  async function person(name) {
    log.debug('Entering person(). ' + name);
    const username = id + '-' + name;
    const password = 'Agent-' + kit.stamp() + '-9a!B';
    await registry.ensurePerson(base, username, password);
    people[username] = password;
    const dn = await kit.personDn(base, username);
    log.debug('Leaving person().');
    return { username: username, dn: dn };
  }

  function token(identifier, form) {
    log.debug('Entering token(). ' + form.grant_type);
    log.debug('Leaving token().');
    return kit.call('POST', base + '/oauth2/token', new URLSearchParams(
      Object.assign({ client_id: identifier,
        client_secret: secrets[identifier] }, form)));
  }

  function issued(r, what) {
    log.debug('Entering issued().');
    assert.ok(r.status === HttpStatus.OK && r.json.access_token,
      what + ': ' + r.status + ' ' + r.text.slice(0, 400));
    log.debug('Leaving issued().');
    return r.json.access_token;
  }

  // Through another client and for one resource, where `how` says so.
  async function personToken(username, scope, how) {
    log.debug('Entering personToken(). ' + username);
    if (how) {
      log.debug('Leaving personToken(). ' + how.client);
      return kit.personToken(base, { client: how.client,
        secret: secrets[how.client], redirectUri: redirect,
        username: username, password: people[username], scope: scope,
        resource: how.resource });
    }
    const granted = await chain.authorizationCode(base, { clientId: web,
      redirectUri: redirect, username: username,
      password: people[username], scope: scope });
    const r = await token(web, { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirect,
      code_verifier: granted.verifier });
    log.debug('Leaving personToken().');
    return issued(r, username + '\'s code');
  }

  // For `resource`, or for what the scope addresses when it is not said.
  async function clientToken(identifier, scope, resource) {
    log.debug('Entering clientToken(). ' + identifier);
    const r = await token(identifier, Object.assign({
      grant_type: 'client_credentials', scope: scope },
    resource ? { resource: resource } : {}));
    log.debug('Leaving clientToken().');
    return issued(r, identifier + '\'s token');
  }

  async function remove() {
    log.debug('Entering remove(). ' + id);
    await kit.admin(root, '/realms/remove', { id: id });
    log.debug('Leaving remove().');
  }

  function set(key, value) {
    log.debug('Entering set(). ' + key);
    log.debug('Leaving set().');
    return kit.admin(base, '/config/set', { key: key, value: value });
  }

  // One of the realm's own policies, from its template with these answers, or
  // the built-in one again for null.
  async function policy(name, answers) {
    log.debug('Entering policy(). ' + name);
    if (answers === null) {
      await kit.admin(base, '/xacml/delete', { name: name });
    } else {
      const form = { name: name, template: name };
      Object.keys(answers).forEach(function (one) {
        form['p_' + one] = answers[one];
      });
      await kit.admin(base, '/xacml/create-from-template', form);
    }
    log.debug('Leaving policy().');
  }

  await client('web', { oauthRedirectUri: [redirect],
    oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] });
  log.debug('Leaving realm().');
  return { id: id, base: base, redirect: redirect, client: client,
    person: person,
    personToken: personToken, clientToken: clientToken, set: set,
    policy: policy, remove: remove };
}

/**
 * Runs a job: its realm is removed when it passes and kept when it fails.
 *
 * @param jobLog - the job's logger
 * @param test - the job, answering the realm it made
 */
function main(jobLog, test) {
  log.debug('Entering main().');
  test().then(async function (made) {
    await made.remove();
    jobLog.info('Test completed successfully.');
  }).catch(function (e) {
    jobLog.error(e.stack || e.message);
    process.exit(1);
  });
  log.debug('Leaving main().');
}

module.exports = { realm: realm, main: main };
