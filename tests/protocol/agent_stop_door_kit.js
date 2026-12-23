// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_stop_door_kit.js
//
// ---------------------------------------------------------------------------
// THE DOORS AN AGENT IS STOPPED AT, AND THE PEOPLE WHO ANSWER FOR IT (#3028,
// section 23), for a job that changes something about one and looks at every
// door: the token exchange, client credentials, introspection and AuthZEN.
// AuthZEN is asked over mutual TLS, by an enforcement point of the realm.
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const https = require('https');
const { URL } = require('url');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const credentials = require('../tools/pep-credential.js');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');

const log = require('bunyan').createLogger({ name: 'agent_stop_door_kit',
  level: process.env.LOG_LEVEL || 'info' });

const APPLICATION = 'agent-door-app';
const OPERATION = 'read';
const OWNER_SCOPE = 'openid owner:read owner:write';

// Lets every AuthZEN question through the realm's own policy, so a denial is
// the agent decision's.
const OPEN = ['namespace doors {',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    policy open {', '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule all { permit }', '    }', '}'].join('\n');

/**
 * Makes the enforcement point of a realm.
 *
 * @param root - the service's base URL
 * @param realm - the realm's id
 * @returns `{ ask, close }`: a question to AuthZEN, and the clean-up
 */
async function enforcementPoint(root, realm) {
  log.debug('Entering enforcementPoint(). ' + realm);
  const base = root + '/realm/' + realm;
  const name = 'door-pep-' + kit.stamp();
  const anchors = [];
  await kit.admin(base, '/users/create', { username: name, invent: false,
    attributes: { cn: name, sn: name, givenName: name } });
  const pep = await credentials.mint({
    subject: 'CN=' + name + ',OU=agents,O=iya-sts tests' });
  const trusted = await credentials.trustRecorded(root, pep.anchorPem,
                                                  anchors);
  assert.ok(trusted.ok, 'the trust anchor was refused: ' + trusted.status);
  const http = {
    get: async function (url) {
      const r = await kit.call('GET', url);
      return { status: r.status, body: r.json, text: r.text };
    },
    post: async function (url, body) {
      const r = await kit.call('POST', url, body);
      return { status: r.status, body: r.json, text: r.text };
    }
  };
  await credentials.storeOnEntry(http, root, '/realm/' + realm, name,
                                 pep.leaf.pem);
  await kit.admin(base, '/groups/add-member',
                  { group: 'authzen-peps', member: name });
  await kit.admin(base, '/xacml/authzen/set-scope',
                  { caller: name, applications: [APPLICATION] });
  await kit.admin(base, '/xacml/import-alfa', { name: 'doors-open',
                                                alfa: OPEN });
  await kit.admin(base, '/xacml/set-root', { name: 'doors-open' });

  function ask(agentUrn, operation, resource, more) {
    log.debug('Entering ask(). ' + operation);
    const target = new URL(base + '/access/v1/evaluation');
    const data = JSON.stringify({ subject: { type: 'agent', id: agentUrn },
      action: { name: operation }, resource: { type: 'api', id: resource },
      context: Object.assign({ application: APPLICATION }, more || {}) });
    log.debug('Leaving ask().');
    return new Promise(function (resolve, reject) {
      const request = https.request({ host: target.hostname,
        port: target.port || 443, path: target.pathname, method: 'POST',
        ca: serviceTrust.trustedCa(), cert: pep.certPem, key: pep.keyPem,
        headers: { 'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data) } },
      function (response) {
        let text = '';
        response.on('data', function (chunk) {
          text += chunk;
        });
        response.on('end', function () {
          let json = {};
          try {
            json = JSON.parse(text);
          } catch (e) {
            // Not JSON; `text` says what it was.
            log.debug('Caught in ask(): ' + ((e && e.message) || e));
          }
          resolve({ status: response.statusCode, json: json, text: text });
        });
      });
      request.on('error', reject);
      request.end(data);
    });
  }

  log.debug('Leaving enforcementPoint().');
  return { ask: ask, close: function (failed) {
    log.debug('Entering close().');
    log.debug('Leaving close().');
    return credentials.settleAnchors(root, anchors, failed);
  } };
}

/**
 * The doors of one agent that has a token, each as `[name, () => whether it
 * answered]`.
 *
 * @param w - the world of `agent_exchange_kit.js`
 * @param pep - the enforcement point
 * @param agent - the agent, with its delegation
 * @param held - an access token it holds
 * @returns the doors
 */
function doorsOf(w, pep, agent, held) {
  log.debug('Entering doorsOf().');
  const out = [
    ['an exchange', async function () {
      return exchangeKit.issued(await w.exchange(agent.client,
                                                 await w.signIn()));
    }],
    ['client credentials', async function () {
      return exchangeKit.issued(await w.token(agent.client,
        { grant_type: 'client_credentials' }));
    }],
    ['introspection', async function () {
      const r = await kit.call('POST', w.base + '/oauth2/introspect',
        new URLSearchParams({ token: held }));
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
      return r.json.active === true;
    }],
    ['AuthZEN', async function () {
      const r = await pep.ask(agent.urn, OPERATION, w.audience);
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
      assert.ok(r.text.indexOf('STS-') < 0, r.text.slice(0, 300));
      return r.json.decision === true;
    }]];
  log.debug('Leaving doorsOf().');
  return out;
}

// The names of the doors that did not answer as they should.
async function wrong(doors, open) {
  log.debug('Entering wrong(). ' + open);
  const out = [];
  for (const door of doors) {
    if (await door[1]() !== open) {
      out.push(door[0]);
    }
  }
  log.debug('Leaving wrong(). ' + out.length);
  return out;
}

/**
 * Makes the client people sign in to for an `owner:write` token.
 *
 * @param base - the realm's base URL
 * @returns `(username, password, scope, api) =>` an access token
 */
async function owners(base) {
  log.debug('Entering owners().');
  const client = 'door-owners-' + kit.stamp();
  const secret = 'Secret-' + kit.stamp() + kit.stamp();
  await kit.admin(base, '/applications/create', { identifier: client,
    kind: 'oauth2-client', name: client, protocols: ['oauth2'],
    fields: { oauthClientId: [client], oauthClientSecret: secret,
      oauthConfidential: 'TRUE', oauthGrantType: ['password'],
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthAllowedScope: OWNER_SCOPE.split(' '),
      oauthDelegatedPermission: ['urn:sts:admin-api:owner:read',
        'urn:sts:admin-api:owner:write'] } });
  log.debug('Leaving owners().');
  return async function (username, password) {
    log.debug('Entering tokenOf(). ' + username);
    const r = await kit.call('POST', base + '/oauth2/token',
      new URLSearchParams({ grant_type: 'password', username: username,
        password: password, client_id: client, client_secret: secret,
        scope: OWNER_SCOPE, resource: base + '/admin-api' }));
    log.debug('Leaving tokenOf().');
    return exchangeKit.issued(r) ? r.json.access_token : '';
  };
}

module.exports = { enforcementPoint: enforcementPoint, doorsOf: doorsOf,
                   wrong: wrong, owners: owners, OPERATION: OPERATION };
