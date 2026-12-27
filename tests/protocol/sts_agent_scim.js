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
// is that person, and the agent is named in `act`. The
// realm's SCIM scope is a permission the person holds through a role, since
// nobody holds `scim:write` to pass on. The person's own token is let
// through, which is what shows that the refusal is the agent and not the
// scope or the entry.
//
// The entry is placed over LDAPS by a holder of Admin Write, whom product
// asks for; the person the rest is about administers nothing. `local: true`.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const ldapjs = require('ldapjs');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_scim',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = 'ags' + STAMP;
const SITE = BASE + '/realm/' + REALM;
const NOT_ADMIN = 'An agent does not administer the register.';
const NOT_STEWARD = 'An agent does not change who answers for it.';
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

// One group entry added over LDAPS, by a person of the realm who holds Admin
// Write.
async function place(register, cn, member) {
  log.debug('Entering place(). ' + cn);
  const name = 'ags-writer-' + STAMP;
  const password = 'Ags-' + kit.stamp() + '-Writer-1';
  await registry.ensurePerson(SITE, name, password);
  await kit.admin(SITE, '/rbac/grant', { username: name, role: 'write' });
  const binder = await kit.personDn(SITE, name);
  const host = new URL(BASE).hostname;
  const client = ldapjs.createClient({ url: process.env.STS_LDAPS_URL ||
    'ldaps://' + host + ':' + (process.env.STS_LDAPS_PORT || 636),
  reconnect: false, timeout: 20000, connectTimeout: 15000,
  // Verified where the launcher has the run verify; `sts_ldaps.js` asserts it.
  tlsOptions: { servername: host, rejectUnauthorized:
    process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0' } });
  const ask = function (how, args) {
    log.debug('Entering ask(). ' + how);
    log.debug('Leaving ask().');
    return new Promise(function (resolve, reject) {
      client.once('error', reject);
      client[how].apply(client, args.concat(function (e) {
        if (e) {
          reject(new Error('the ' + how + ' over LDAPS: ' + e.message));
          return;
        }
        resolve();
      }));
    });
  };
  try {
    await ask('bind', [binder, password]);
    await ask('add', ['cn=' + cn + ',' + register, {
      objectClass: ['top', 'groupOfNames'], cn: cn, member: [member] }]);
  } finally {
    client.destroy();
  }
  log.debug('Leaving place().');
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
  // SCIM takes a token addressed to this realm and no other.
  const world = await exchangeKit.world(SITE, [SCIM],
    SITE + '/resource');
  await provisioning(world.username);
  const scope = [SCIM];
  const own = await world.signIn({ scope: SCIM, resource: world.audience });
  // The agent is handed the web application's token, which in product mode is
  // the one it may exchange.
  const handed = await world.signIn({ scope: SCIM });
  const agent = await world.agent('scim', true);
  await kit.delegate(SITE, world.dn, agent.urn, world.dn,
    { scopes: scope, heldScopes: scope, audiences: [world.audience] });
  const answer = await world.exchange(agent.client, handed,
    { scope: scope.join(' ') });
  assert.ok(exchangeKit.issued(answer), answer.text.slice(0, 400));
  const token = answer.json.access_token;
  const claims = claimsOf(token);
  job.check('0. the agent\'s token is the person\'s by its subject, ' +
    'and names the agent', function () {
    assert.strictEqual(claims.sub, claimsOf(own).sub);
    assert.strictEqual(claims.act.sub, agent.urn, JSON.stringify(claims));
    assert.ok(String(claims.scope).split(' ').indexOf(SCIM) >= 0,
      claims.scope);
  });
  const register = (await kit.call('GET', SITE + '/admin-api/agents?agent=' +
    agent.id)).json.agent.dn.split(',').slice(1).join(',');
  const cn = 'ags-' + crypto.randomBytes(4).toString('hex');
  await place(register, cn, world.dn);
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
  // Nor is there a way round: an ordinary client cannot exchange that token
  // for one of its own, on which the agent would only be behind it in `act`.
  const relay = await world.client('relay');
  const passed = await world.exchange(relay, token,
    { scope: scope.join(' ') });
  job.check('3b. nor can another client exchange the agent\'s token onward',
    function () {
      assert.strictEqual(passed.status, HttpStatus.BAD_REQUEST,
        passed.text.slice(0, 400));
      assert.ok(!passed.json.access_token);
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
  await stewards(world, agent, token, own);
  log.debug('Leaving walk().');
}

// WHO ANSWERS FOR THE AGENT: its owner, and a group that owns it. The
// agent writes neither, over SCIM or the management API, and writes anybody
// else.
async function stewards(world, agent, token, own) {
  log.debug('Entering stewards().');
  const spare = 'ags-spare-' + STAMP;
  await registry.ensurePerson(SITE, spare, 'Agent-' + kit.stamp() + '-9a!B');
  const spareDn = await kit.personDn(SITE, spare);
  const names = ['inner', 'team', 'others'].map(function (one) {
    return 'ags-' + one + '-' + STAMP;
  });
  await kit.admin(SITE, '/groups/create', { group: names[0],
    members: [spareDn] });
  const groupOf = async function (name) {
    const r = await scim('GET', '/Groups?filter=' + encodeURIComponent(
      'displayName eq "' + name + '"'), own);
    assert.strictEqual(r.json.totalResults, 1, r.text.slice(0, 400));
    return r.json.Resources[0].id;
  };
  const userOf = async function (name) {
    const r = await scim('GET', '/Users?filter=' + encodeURIComponent(
      'userName eq "' + name + '"'), own);
    assert.strictEqual(r.json.totalResults, 1, r.text.slice(0, 400));
    return r.json.Resources[0].id;
  };
  const suffix = spareDn.split(',').slice(2).join(',');
  const dnOf = function (name) {
    return 'cn=' + name + ',ou=groups,' + suffix;
  };
  await kit.admin(SITE, '/groups/create', { group: names[1],
    members: [dnOf(names[0])] });
  await kit.admin(SITE, '/groups/create', { group: names[2],
    members: [world.dn] });
  const ownerAt = '/Users/' + await userOf(world.username);
  const spareAt = '/Users/' + await userOf(spare);
  const refusedAll = async function (writes) {
    for (const one of writes) {
      await kit.refusedAs(SITE, 'STS-AGENT-0680', function () {
        return scim(one[0], one[1], token, one[2]);
      }, function (r) {
        return r.status === HttpStatus.FORBIDDEN &&
          r.json.detail === NOT_STEWARD;
      });
    }
  };
  const set = function (path, value) {
    return { schemas: [PATCH], Operations: [{ op: 'replace', path: path,
      value: value }] };
  };
  await refusedAll([['PATCH', ownerAt, set('title', 'Mine')],
    ['PATCH', ownerAt, set('active', false)],
    ['PUT', ownerAt, { schemas:
      ['urn:ietf:params:scim:schemas:core:2.0:User'],
    userName: world.username, title: 'Mine' }],
    ['DELETE', ownerAt]]);
  const kept = await scim('GET', ownerAt, own);
  job.check('6. the agent does not write its owner', function () {
    assert.strictEqual(kept.status, HttpStatus.OK, kept.text.slice(0, 400));
    assert.notStrictEqual(kept.json.title, 'Mine');
    assert.notStrictEqual(kept.json.active, false);
  });
  const free = await scim('PATCH', spareAt, token, set('title', 'Theirs'));
  job.check('7. and writes another person', function () {
    assert.strictEqual(free.status, HttpStatus.OK, free.text.slice(0, 400));
  });

  // The group owns it from here on, and the person in the group nested
  // in it is one of those who do.
  await kit.admin(SITE, '/agents/update', { id: agent.id,
    owner: dnOf(names[1]) });
  const join = { schemas: [PATCH], Operations: [{ op: 'add',
    path: 'members', value: [{ value: spareAt.split('/').pop() }] }] };
  await refusedAll([
    ['PATCH', '/Groups/' + await groupOf(names[1]), join],
    ['PATCH', '/Groups/' + await groupOf(names[0]), join],
    ['DELETE', '/Groups/' + await groupOf(names[1])],
    ['PATCH', spareAt, set('title', 'Again')]]);
  // Who is in a group is an administrator's to change: that both ways round
  // is `sts_agent_scim_resource.js`'s, whose agent holds ADMIN_WRITE.
  const other = await scim('PATCH', '/Groups/' + await groupOf(names[2]),
    token, set('externalId', 'agent-' + STAMP));
  job.check('8. nor the group that owns it, one nested in that, or ' +
    'its people; another group it does', function () {
    assert.ok(other.status === HttpStatus.OK ||
      other.status === HttpStatus.NO_CONTENT, other.text.slice(0, 400));
  });
  const person = await scim('PATCH', ownerAt, own, set('title', 'Person'));
  const team = await scim('PATCH', '/Groups/' + await groupOf(names[1]),
    own, set('externalId', 'own-' + STAMP));
  job.check('9. the person\'s own token writes both', function () {
    assert.strictEqual(person.status, HttpStatus.OK,
      person.text.slice(0, 400));
    assert.ok(team.status === HttpStatus.OK ||
      team.status === HttpStatus.NO_CONTENT, team.text.slice(0, 400));
  });
  log.debug('Leaving stewards().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(BASE, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agents over SCIM (#3028)',
    overrides: { 'mail.transport': 'off', 'scim.scopeRead': SCIM,
      'scim.scopeWrite': SCIM } });
  await walk();
  assert.strictEqual(job.checks, 11);
  // Kept when a check failed, to be looked at.
  await kit.admin(BASE, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
