// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_scim.js
//
// ===========================================================================
// AN AGENT AND THE REGISTER OVER SCIM (#3028, sections 1 and 3).
//
// SCIM names people and groups, and a group is an entry of a group's
// objectClass wherever it sits. One placed directly under `ou=agents`, over
// LDAP, is in the register's container and is written over SCIM. An agent
// does not administer the register, and SCIM asks what /admin-api asks.
//
// The agent's token is a real RFC 8693 exchange of a person's: its subject
// is that person, and the agent is named by its client in `act`. The
// realm's SCIM scope is a permission the person holds through a role, since
// nobody holds `scim:write` to pass on. The person's own token is let
// through, which is what shows that the refusal is the agent and not the
// scope or the entry.
//
// Not in product, where a person who may write that entry over LDAP is an
// administrator and needs a second factor to become one. `local: true`.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const ldapjs = require('ldapjs');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const facts = require('./service_facts.js');
const { declineToRun } = require('./expectation.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_scim',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = 'ags' + STAMP;
const SITE = BASE + '/realm/' + REALM;
const NOT_ADMIN = 'An agent does not administer the register.';
const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
// The realm's SCIM scope is a permission of an application, held through a
// role: a person can delegate that, and cannot delegate `scim:write`.
const API = 'https://' + REALM + '-provisioning.example.net/';
const SCIM = API + 'provision';
const job = kit.counter(log);

// The permission, the role that gates it and its one holder.
async function provisioning(username) {
  log.debug('Entering provisioning().');
  const app = REALM + '-provisioning';
  await kit.admin(SITE, '/applications/create', { identifier: app,
    protocols: ['oauth2'], fields: { oauthClientId: app,
      oauthPermissionBaseUri: API, oauthPermission: ['provision'] } });
  await kit.admin(SITE, '/applications/add', { application: app,
    attribute: 'oauthRoleGatedPermission', value: 'provision' });
  await kit.admin(SITE, '/roles/create-role', { role: 'PROVISIONER' });
  await kit.admin(SITE, '/roles/add-permission', { role: 'PROVISIONER',
    permission: SCIM });
  await kit.admin(SITE, '/roles/add-member', { role: 'PROVISIONER',
    kind: 'user', member: username });
  log.debug('Leaving provisioning().');
}

// One group entry added over LDAP, bound as the person.
function place(binder, password, dn, member) {
  log.debug('Entering place(). ' + dn);
  const url = process.env.STS_LDAP_URL || ('ldap://' +
    new URL(BASE).hostname + ':' + (process.env.STS_LDAP_PORT || '389'));
  log.debug('Leaving place().');
  return new Promise(function (resolve, reject) {
    const client = ldapjs.createClient({ url: url, reconnect: false,
      timeout: 20000, connectTimeout: 15000 });
    const done = function (e) {
      client.unbind();
      if (e) {
        reject(new Error('LDAP at ' + url + ': ' + e.message));
      } else {
        resolve();
      }
    };
    client.on('error', reject);
    client.bind(binder, password, function (e) {
      if (e) {
        done(e);
        return;
      }
      client.add(dn, { objectClass: ['top', 'groupOfNames'],
        cn: dn.split(',')[0].slice(3), member: [member] }, done);
    });
  });
}

function scim(method, path, token, body) {
  log.debug('Entering scim(). ' + method + ' ' + path);
  log.debug('Leaving scim().');
  return kit.call(method, SITE + '/scim/v2' + path, body, {
    Authorization: 'Bearer ' + token,
    'Content-Type': 'application/scim+json' });
}

// The claims of a token, unread by anybody but this check.
function claimsOf(token) {
  log.debug('Entering claimsOf().');
  log.debug('Leaving claimsOf().');
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
    .toString('utf8'));
}

async function walk() {
  log.debug('Entering walk().');
  const world = await exchangeKit.world(SITE, [SCIM]);
  await provisioning(world.username);
  const scope = [exchangeKit.SCOPE, SCIM];
  const own = await world.signIn(SCIM);
  const agent = await world.agent('scim', true);
  await kit.delegate(SITE, world.dn, agent.urn, world.dn,
    { scopes: scope, heldScopes: scope, audiences: [world.audience] });
  const answer = await world.exchange(agent.client, own,
    { scope: scope.join(' ') });
  assert.ok(exchangeKit.issued(answer), answer.text.slice(0, 400));
  const token = answer.json.access_token;
  const claims = claimsOf(token);
  job.check('0. the agent\'s token is the person\'s by its subject, ' +
    'and names the agent', function () {
    assert.strictEqual(claims.sub, claimsOf(own).sub);
    assert.strictEqual(claims.act.sub.replace(/^urn:sts:client:/, ''),
      agent.client, JSON.stringify(claims));
    assert.ok(String(claims.scope).split(' ').indexOf(SCIM) >= 0,
      claims.scope);
  });
  const register = (await kit.call('GET', SITE + '/admin-api/agents?agent=' +
    agent.id)).json.agent.dn.split(',').slice(1).join(',');
  const cn = 'ags-' + crypto.randomBytes(4).toString('hex');
  await place(world.dn, world.password, 'cn=' + cn + ',' + register,
    world.dn);
  const found = await scim('GET', '/Groups?filter=' +
    encodeURIComponent('displayName eq "' + cn + '"'), own);
  const id = ((found.json.Resources || [])[0] || {}).id;
  job.check('1. an entry of the register\'s container is a SCIM group',
    function () {
      assert.strictEqual(found.status, HttpStatus.OK,
        found.text.slice(0, 400));
      assert.ok(id, found.text.slice(0, 400));
    });
  const change = function (value) {
    return { schemas: [PATCH], Operations: [{ op: 'replace',
      path: 'externalId', value: value }] };
  };
  const denied = function (r) {
    return r.status === HttpStatus.FORBIDDEN && r.json.detail === NOT_ADMIN &&
      r.text.indexOf('STS-') < 0;
  };
  await kit.refusedAs(SITE, 'STS-AGENT-0004', function () {
    return scim('PATCH', '/Groups/' + id, token, change('agent-' + STAMP));
  }, denied);
  job.check('2. the agent changes none of it', function () {});
  await kit.refusedAs(SITE, 'STS-AGENT-0004', function () {
    return scim('DELETE', '/Groups/' + id, token);
  }, denied);
  job.check('3. and deletes none of it', function () {});
  // An ordinary client exchanges that token onward: it is the client now,
  // and the agent is only behind it in `act`.
  const relay = await world.client('relay');
  const passed = await world.exchange(relay, token,
    { scope: scope.join(' ') });
  assert.ok(exchangeKit.issued(passed), passed.text.slice(0, 400));
  const onward = passed.json.access_token;
  await kit.refusedAs(SITE, 'STS-AGENT-0004', function () {
    return scim('PATCH', '/Groups/' + id, onward, change('on-' + STAMP));
  }, denied);
  job.check('3b. nor does a client that exchanged the agent\'s token',
    function () {
      assert.strictEqual(claimsOf(onward).client_id, relay);
      assert.ok(JSON.stringify(claimsOf(onward).act).indexOf(agent.client) > 0,
        JSON.stringify(claimsOf(onward)));
    });
  const made = await scim('POST', '/Groups', token, {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
    displayName: 'ordinary-' + STAMP });
  job.check('4. the same token writes an ordinary group', function () {
    assert.strictEqual(made.status, HttpStatus.CREATED,
      made.text.slice(0, 400));
  });
  const wrote = await scim('PATCH', '/Groups/' + id, own,
    change('own-' + STAMP));
  const gone = await scim('DELETE', '/Groups/' + id, own);
  job.check('5. and the person\'s own token is not refused', function () {
    assert.ok(wrote.status === HttpStatus.OK ||
      wrote.status === HttpStatus.NO_CONTENT,
    wrote.status + ' ' + wrote.text.slice(0, 400));
    assert.strictEqual(gone.status, HttpStatus.NO_CONTENT,
      gone.text.slice(0, 400));
  });
  log.debug('Leaving walk().');
}

async function main() {
  log.debug('Entering main().');
  if (await facts.isProduct(BASE + '/admin-api')) {
    declineToRun(log, 'this deployment does not let a person add an entry ' +
      'over plain LDAP.');
    log.debug('Leaving main(). Skipped.');
    return;
  }
  await kit.admin(BASE, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agents over SCIM (#3028)',
    overrides: { 'mail.transport': 'off', 'scim.scopeRead': SCIM,
      'scim.scopeWrite': SCIM } });
  await walk();
  assert.strictEqual(job.checks, 7);
  // Kept when a check failed, to be looked at.
  await kit.admin(BASE, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
