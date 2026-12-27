// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_own_client.js
//
// ===========================================================================
// AN AGENT CHANGES NEITHER WHO APPROVES FOR IT NOR ITS OWN CLIENT (#3028),
// OVER HTTP. The agent's client holds ADMIN_WRITE and asks with its own
// token, over the management API and SCIM.
//
// 1. Whoever may approve what it asks for, and a group nested in the backup
//    approver group; who owns the agent host it runs on.
// 2. Its own client, by each resource that writes one; the client of the
//    agent above it; and the application that owns it.
// 3. It writes another person, group and application, and an administrator
//    writes each of the ones it could not.
// 4. RFC 7592: a registered client an agent holds neither updates nor
//    deletes its registration, and another one does.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_own_client',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
const SCOPE = 'scim:read scim:write';
const MANAGE = 'admin:read admin:write';
const FUTURE = '2099-01-01T00:00:00Z';
const job = kit.counter(log);

function forbidden(r) {
  log.debug('Entering forbidden(). ' + r.status);
  log.debug('Leaving forbidden().');
  return r.status === HttpStatus.FORBIDDEN;
}

// Section 4: the registration endpoint, with each client's own registration
// access token.
async function registrations(R, agentId) {
  log.debug('Entering registrations().');
  await R.set('oauth2.openRegistration', true);
  const metadata = { client_name: 'As registered',
    redirect_uris: ['https://' + R.id + '-dcr.example.com/callback'] };
  const send = function (method, record, body) {
    return kit.call(method, R.base + '/oauth2/register' + (record ?
      '/' + encodeURIComponent(record.client_id) : ''), body, record ? {
      authorization: 'Bearer ' + record.registration_access_token } : {});
  };
  const held = await send('POST', null, metadata);
  const free = await send('POST', null, metadata);
  assert.strictEqual(held.status, HttpStatus.CREATED, held.text);
  assert.strictEqual(free.status, HttpStatus.CREATED, free.text);
  const change = function (record) {
    return Object.assign({}, metadata, { client_id: record.client_id,
      client_name: 'Changed' });
  };
  await kit.admin(R.base, '/agents/issueCredential', { id: agentId,
    kind: 'oauth-client', ref: held.json.client_id });
  const refused = await kit.refusedAs(R.base, 'STS-AGENT-0681', function () {
    return send('PUT', held.json, change(held.json));
  }, forbidden);
  await kit.refusedAs(R.base, 'STS-AGENT-0681', function () {
    return send('DELETE', held.json);
  }, forbidden);
  const read = await send('GET', held.json);
  job.check('4. an agent\'s registered client changes nothing of its ' +
    'registration, and reads it', function () {
    assert.strictEqual(refused.json.error, 'access_denied', refused.text);
    assert.strictEqual(read.json.client_name, 'As registered', read.text);
  });
  const put = await send('PUT', free.json, change(free.json));
  const gone = await send('DELETE', free.json);
  job.check('4. one that is no agent\'s updates and deletes it', function () {
    assert.strictEqual(put.json.client_name, 'Changed', put.text);
    assert.strictEqual(gone.status, HttpStatus.NO_CONTENT, gone.text);
  });
  log.debug('Leaving registrations().');
}

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'agoc', SCOPE.split(' '));
  const owner = await R.person('owner');
  const giver = await R.person('giver');
  const backup = await R.person('backup');
  const keeper = await R.person('keeper');
  const other = await R.person('other');
  const dn = other.dn.split(',').slice(2).join(',');
  const groupDn = function (name) {
    return 'cn=' + name + ',ou=groups,' + dn;
  };
  const inner = R.id + '-inner';
  const approving = R.id + '-approving';
  const guests = R.id + '-guests';
  await kit.admin(R.base, '/groups/create', { group: inner,
    members: [backup.dn] });
  await kit.admin(R.base, '/groups/create', { group: approving,
    members: [groupDn(inner)] });
  await kit.admin(R.base, '/groups/create', { group: guests,
    members: [other.dn] });
  const own = await R.client('agent', {
    oauthAllowedScope: SCOPE.split(' ').concat(MANAGE.split(' ')),
    oauthDelegatedPermission: ['urn:sts:admin-api:admin:read',
      'urn:sts:admin-api:admin:write'] });
  const above = await R.client('above');
  const owning = await R.client('owning');
  const free = await R.client('free');
  const audience = 'https://' + R.id + '-tool.example.com/';
  await R.client('tool', { oauthAudience: [audience],
    oauthPermissionBaseUri: audience, oauthPermission: ['a.read'] });
  await kit.admin(R.base, '/roles/add-member', { role: 'ADMIN_WRITE',
    kind: 'application', member: own });
  const upper = await kit.agent(R.base, owner.dn, above, 'above another');
  const lower = await kit.agent(R.base, owner.dn, own, 'below another');
  await kit.host(R.base, keeper.dn, own);
  const first = await kit.delegate(R.base, giver.dn, upper.urn, owner.dn, {
    audiences: [audience], scopes: [audience + 'a.read'], depth: 2,
    delegates: [lower.urn], backupApproverGroup: approving });
  await kit.delegate(R.base, upper.urn, lower.urn, owner.dn, {
    audiences: [audience], scopes: [audience + 'a.read'],
    parent: first.id, expiresAt: FUTURE });

  const managing = await R.clientToken(own, MANAGE, R.base + '/admin-api');
  const manage = function (path, body) {
    return kit.call('POST', R.base + '/admin-api' + path, body,
      { authorization: 'Bearer ' + managing });
  };
  const provisioning = await R.clientToken(own, SCOPE);
  const scim = function (method, path, body) {
    return kit.call(method, R.base + '/scim/v2' + path, body, {
      authorization: 'Bearer ' + provisioning,
      'Content-Type': 'application/scim+json' });
  };
  const locate = async function (type, attribute, value) {
    const r = await scim('GET', '/' + type + '?filter=' + encodeURIComponent(
      attribute + ' eq "' + value + '"'));
    assert.strictEqual(r.json.totalResults, 1, r.text.slice(0, 400));
    return '/' + type + '/' + r.json.Resources[0].id;
  };

  // 1. WHO APPROVES, AND WHO LIFTS A HOLD
  const title = { schemas: [PATCH], Operations: [{ op: 'replace',
    path: 'title', value: 'Mine' }] };
  const join = async function () {
    return { schemas: [PATCH], Operations: [{ op: 'add', path: 'members',
      value: [{ value: (await locate('Users', 'userName',
        other.username)).split('/')[2] }] }] };
  };
  for (const one of [['/users/disable', { user: giver.username }],
    ['/users/set-attribute', { user: backup.username, attribute: 'title',
      value: 'Mine' }],
    ['/users/disable', { user: keeper.username }],
    ['/groups/add-member', { group: approving, member: other.username }],
    ['/groups/add-member', { group: inner, member: other.username }]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
      return manage(one[0], one[1]);
    }, forbidden);
  }
  for (const one of [
    ['PATCH', await locate('Users', 'userName', giver.username), title],
    ['PATCH', await locate('Users', 'userName', backup.username), title],
    ['PATCH', await locate('Groups', 'displayName', inner), await join()],
    ['DELETE', await locate('Groups', 'displayName', approving)]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
      return scim(one[0], one[1], one[2]);
    }, forbidden);
  }
  job.check('1. an agent changes nobody who may approve for it, and no ' +
    'group they are in', function () {});

  // 2. AN APPLICATION
  const describe = function (name, value) {
    return { application: name, attribute: 'description', value: value };
  };
  for (const one of [['/applications/set', describe(own, 'Mine')],
    ['/applications/add-secret', { application: own }],
    ['/applications/forget', { application: own }],
    ['/permissions/grant-permission', { client: own,
      permission: 'urn:sts:admin-api:admin:security' }],
    ['/roles/add-member', { role: 'ADMIN_CONSOLE', kind: 'application',
      member: own }],
    ['/pki/issue', { identifier: own }],
    ['/consent/grant-global-consent', { client: own, scope: 'openid' }]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0681', function () {
      return manage(one[0], one[1]);
    }, forbidden);
  }
  for (const one of [['/applications/set', describe(above, 'Mine')],
    ['/applications/forget', { application: above }]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0682', function () {
      return manage(one[0], one[1]);
    }, forbidden);
  }
  const theirs = await manage('/applications/set', describe(owning, 'Free'));
  await kit.admin(R.base, '/agents/update', { id: lower.id,
    owner: 'cn=' + owning + ',ou=applications,' + dn });
  for (const one of [['/applications/set', describe(owning, 'Mine')],
    ['/applications/forget', { application: owning }]]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0680', function () {
      return manage(one[0], one[1]);
    }, forbidden);
  }
  job.check('2. nor its own client, the one above it, or the application ' +
    'that owns it, which it could write until it did', function () {
    assert.strictEqual(theirs.status, HttpStatus.OK, theirs.text);
  });

  // 3. BOTH WAYS
  const freely = [await manage('/applications/set', describe(free, 'Free')),
    await manage('/users/set-attribute', { user: other.username,
      attribute: 'title', value: 'Guide' }),
    await manage('/groups/add-member', { group: guests,
      member: owner.username }),
    await manage('/applications/forget', { application: free })];
  job.check('3. it writes another application, person and group',
    function () {
      freely.forEach(function (r) {
        assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
      });
    });
  for (const name of [own, above, owning]) {
    await kit.admin(R.base, '/applications/set', describe(name, 'Theirs'));
  }
  await kit.admin(R.base, '/users/set-attribute', { user: giver.username,
    attribute: 'title', value: 'Theirs' });
  await kit.admin(R.base, '/groups/add-member', { group: approving,
    member: other.username });
  job.check('3. an administrator writes each of the others', function () {});

  await registrations(R, lower.id);
  log.info(job.checks + ' checks passed.');
  log.debug('Leaving test().');
  return R;
}

door.main(log, test);
