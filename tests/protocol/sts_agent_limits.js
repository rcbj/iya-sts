// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_limits.js
//
// ===========================================================================
// AN AGENT CHANGES NOTHING THAT LIMITS AGENTS, OVER HTTP (#3028, rcbj
// 2026-12-23). An agent whose client holds ADMIN_WRITE and SECURITY_ADMIN
// asks the management API with a real token.
//
//   1. it changes no setting the agent rules read, alone or among others
//   2. nor a policy, by any door that writes one
//   3. nor the role it holds, who administers, or an administrator
//   4. nor does it undo a revocation or reset every setting
//   5. it writes another setting, role, group and person
//   6. an administrator writes each of the first
//   7. and the realm's own access-control policy, whatever it says, changes
//      nothing of 1 to 4
//   8. nor what the realm trusts, records or accepts, by an operation or by
//      a setting
//   9. nor its role or an administrator over SCIM, where it writes the rest,
//      and is issued no token for a person's account
//  10. an agent of the default realm is held to them there, and writes
//      nothing in this one
//
// The realm is the job's own, and removed when it passes, with what 10 made
// in the default realm.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_limits',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const MANAGE = 'admin:read admin:write admin:security';
const KEY = 'agents.reviewIntervalDays';
const job = kit.counter(log);

function forbidden(r) {
  log.debug('Entering forbidden(). ' + r.status);
  log.debug('Leaving forbidden().');
  return r.status === HttpStatus.FORBIDDEN;
}

// 9. THE OTHER TWO DOORS
async function otherDoors(R, cast) {
  log.debug('Entering otherDoors().');
  const token = await R.clientToken(cast.own, 'scim:read scim:write');
  const scim = function (method, path, body) {
    return kit.call(method, R.base + '/scim/v2' + path, body, {
      authorization: 'Bearer ' + token,
      'Content-Type': 'application/scim+json' });
  };
  const locate = async function (type, attribute, value) {
    const r = await scim('GET', '/' + type + '?filter=' + encodeURIComponent(
      attribute + ' eq "' + value + '"'));
    assert.strictEqual(r.json.totalResults, 1, r.text.slice(0, 400));
    return r.json.Resources[0].id;
  };
  const patch = function (operation) {
    return { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [operation] };
  };
  const title = patch({ op: 'replace', path: 'title', value: 'Mine' });
  const other = await locate('Users', 'userName', cast.other);
  const join = patch({ op: 'add', path: 'members',
    value: [{ value: other }] });
  const boss = await locate('Users', 'userName', cast.boss);
  const holding = await locate('Groups', 'displayName', cast.holding);
  const guests = await locate('Groups', 'displayName', cast.guests);
  await kit.refusedAs(R.base, 'STS-AGENT-0686', function () {
    return scim('PATCH', '/Users/' + boss, title);
  }, forbidden);
  await kit.refusedAs(R.base, 'STS-AGENT-0685', function () {
    return scim('PATCH', '/Groups/' + holding, join);
  }, forbidden);
  const freely = [await scim('PATCH', '/Users/' + other, title),
    await scim('PATCH', '/Groups/' + guests, join)];
  job.check('9. over SCIM the same, and it writes another', function () {
    freely.forEach(function (r) {
      assert.ok(r.status === HttpStatus.OK ||
        r.status === HttpStatus.NO_CONTENT, r.text.slice(0, 400));
    });
  });
  const manages = function (client) {
    return R.personToken(cast.other, 'openid account:manage',
      { client: client, resource: R.base + '/account-api' });
  };
  await assert.rejects(manages(cast.acting), /error=access_denied/);
  const grant = await kit.call('POST', R.base +
    '/admin-api/agent-delegations/grant', { delegator: cast.person,
    delegate: cast.actor.urn, sponsor: cast.sponsor,
    expiresAt: '2099-01-01T00:00:00Z', operations: ['read'],
    audiences: [R.base + '/account-api'], scopes: ['account:manage'] });
  const mine = await kit.call('GET', R.base + '/account-api/me', undefined,
    { authorization: 'Bearer ' + await manages(cast.plain) });
  job.check('9. an agent is issued no token for a person\'s account, nor ' +
    'delegated one, where another client is', function () {
    assert.strictEqual(grant.status, HttpStatus.BAD_REQUEST, grant.text);
    assert.ok(grant.text.indexOf('scope') > 0, grant.text);
    assert.strictEqual(mine.status, HttpStatus.OK, mine.text);
  });
  log.debug('Leaving otherDoors().');
}

// 10. AN AGENT OF THE DEFAULT REALM, IN THIS ONE
async function fromTheDefaultRealm(R, rows) {
  log.debug('Entering fromTheDefaultRealm().');
  const client = R.id + '-root';
  const secret = 'Secret-' + kit.stamp() + kit.stamp();
  const person = R.id + '-keeper';
  await kit.admin(root, '/applications/create', { identifier: client,
    kind: 'oauth2-client', name: client, protocols: ['oauth2'], fields: {
      oauthClientId: [client], oauthClientSecret: secret,
      oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: ['client_credentials'],
      oauthAllowedScope: ['admin:read', 'admin:write'],
      oauthDelegatedPermission: ['urn:sts:admin-api:admin:read',
        'urn:sts:admin-api:admin:write'] } });
  await registry.ensurePerson(root, person, 'Agent-' + kit.stamp() + '-9a!B');
  await kit.admin(root, '/roles/add-member', { role: 'ADMIN_WRITE',
    kind: 'application', member: client });
  const ask = async function () {
    const r = await kit.call('POST', root + '/oauth2/token',
      new URLSearchParams({ grant_type: 'client_credentials',
        client_id: client, client_secret: secret,
        scope: 'admin:read admin:write', resource: root + '/admin-api' }));
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    return r;
  };
  let issued = await ask();
  const manage = function (one, base) {
    return kit.call('POST', (base || R.base) + '/admin-api' + one[0], one[1],
      { authorization: 'Bearer ' + issued.json.access_token });
  };
  const name = ['/config/set', { key: 'mail.fromName', value: 'Root' }];
  const before = await manage(name);
  const agent = await kit.agent(root, await kit.personDn(root, person),
    client, 'limits of another realm');
  // At home its limits hold it. The tokens the client had are revoked by
  // their second, so one of that second is too.
  const limit = ['/config/set', { key: KEY, value: '99' }];
  let home = null;
  for (let i = 0; i < 10 && (!home ||
    home.status === HttpStatus.UNAUTHORIZED); i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
    issued = await ask();
    home = await manage(limit, root);
  }
  await kit.refusedAs(root, 'STS-AGENT-0683', function () {
    return manage(limit, root);
  }, forbidden);
  const away = [];
  for (const one of rows.concat([name])) {
    away.push(await manage(one));
  }
  job.check('10. an agent of the default realm is held at home, and writes ' +
    'nothing in this realm, where its client did', function () {
    assert.strictEqual(before.status, HttpStatus.OK, before.text);
    away.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.text);
    });
  });
  await kit.admin(root, '/agents/revoke', { id: agent.id });
  await kit.admin(root, '/applications/forget', { application: client });
  await kit.admin(root, '/users/delete', { user: person });
  log.debug('Leaving fromTheDefaultRealm().');
}

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'aglim', MANAGE.split(' ')
    .concat(['scim:read', 'scim:write', 'openid', 'account:manage']));
  const owner = await R.person('owner');
  const boss = await R.person('boss');
  const other = await R.person('other');
  const own = await R.client('agent', {
    oauthDelegatedPermission: ['urn:sts:admin-api:admin:read',
      'urn:sts:admin-api:admin:write', 'urn:sts:admin-api:admin:security'] });
  const people = { oauthGrantType: ['authorization_code'],
    oauthResponseType: ['code'], oauthRedirectUri: [R.redirect],
    oauthDelegatedPermission: ['urn:sts:account-api:account:manage'] };
  const guests = R.id + '-guests';
  const team = R.id.toUpperCase() + '_TEAM';
  await kit.admin(R.base, '/groups/create', { group: guests, members: [] });
  const free = await R.client('free', {});
  const held = R.id.toUpperCase() + '_HELD';
  await kit.admin(R.base, '/roles/create-role', { role: team });
  await kit.admin(R.base, '/roles/create-role', { role: held });
  await kit.admin(R.base, '/roles/add-member', { role: held,
    kind: 'application', member: own });
  const holding = R.id + '-holding';
  await kit.admin(R.base, '/groups/create', { group: holding, members: [] });
  await kit.admin(R.base, '/roles/add-member', { role: held,
    kind: 'group', member: holding });
  for (const one of ['ADMIN_WRITE', 'SECURITY_ADMIN']) {
    await kit.admin(R.base, '/roles/add-member', { role: one,
      kind: 'application', member: own });
  }
  await kit.admin(R.base, '/rbac/grant', { role: 'write',
    username: boss.username });
  await kit.agent(R.base, owner.dn, own, 'limits');
  await R.set(KEY, '30');

  const token = await R.clientToken(own, MANAGE, R.base + '/admin-api');
  const manage = function (path, body) {
    return kit.call('POST', R.base + '/admin-api' + path, body,
      { authorization: 'Bearer ' + token });
  };
  const refuse = async function (code, rows) {
    for (const one of rows) {
      await kit.refusedAs(R.base, code, function () {
        return manage(one[0], one[1]);
      }, forbidden);
    }
  };
  const template = { name: 'aglim-one',
    template: 'agent-authorization' };
  const settings = [['/config/set', { key: KEY, value: '99' }],
    ['/config/reset', { key: KEY }],
    ['/config/set', { key: 'agents.neverOperations', value: '' }],
    ['/config/set', { key: 'xacml.enforceAccess', value: 'false' }],
    ['/config/set', { key: 'conditionalAccess.enabled', value: 'false' }],
    ['/config/set-many', { 'mail.fromName': 'Mixed', [KEY]: '99' }]];
  const policies = [['/xacml/create-from-template', template],
    ['/xacml/disable', { name: 'access-control' }],
    ['/conditional-access/save', { id: 'x' }],
    ['/policies/transfer/import', {}]];
  const rights = [['/roles/add-member', { role: held,
    kind: 'application', member: free }],
  ['/rbac/grant', { role: 'write', username: other.username }],
  ['/rbac/revoke', { role: 'write', username: boss.username }],
  ['/roles/describe-role', { role: 'ADMIN_WRITE', description: 'Mine' }]];
  const administrators = [
    ['/users/reset-password', { user: boss.username }],
    ['/roles/describe-role', { role: 'ADMIN_READ', description: 'Mine' }],
    ['/applications/set', { application: 'sts-admin-console',
      attribute: 'description', value: 'Mine' }]];
  const undoing = [['/config/reset-all', {}],
    ['/tokens/restore', { id: 'x' }]];

  await refuse('STS-AGENT-0683', settings);
  const stands = await kit.call('GET', R.base + '/admin-api/config');
  const mixed = await manage('/config/set', { key: 'mail.fromName',
    value: 'By an agent' });
  job.check('1. it changes no setting the agent rules read', function () {
    assert.strictEqual(stands.status, HttpStatus.OK, stands.text);
    assert.ok(stands.text.indexOf('Mixed') < 0,
      'nothing of a mixed write is kept');
    assert.strictEqual(mixed.status, HttpStatus.OK, mixed.text);
  });
  await refuse('STS-AGENT-0684', policies);
  job.check('2. nor a policy', function () {});
  await refuse('STS-AGENT-0685', rights);
  await refuse('STS-AGENT-0686', administrators);
  job.check('3. nor its rights, nor who administers', function () {});
  await refuse('STS-AGENT-0687', undoing);
  const trust = [['/config/set', { key: 'oidfed.enabled', value: 'true' }],
    ['/config/set', { key: 'spiffe.adminIds', value: 'spiffe://x/y' }],
    ['/pki/build', {}], ['/keys/rotate', {}], ['/federation/create', {}],
    ['/truststores/add', {}], ['/secret-destinations/add-destination', {}]];
  const accepts = [['/config/set', { key: 'oauth2.rfc9700',
    value: 'false' }], ['/policies/save-password-policy', {}]];
  await refuse('STS-AGENT-0690', trust);
  await refuse('STS-AGENT-0691', [['/config/set', { key: 'audit.enabled',
    value: 'false' }], ['/audit-export/save', {}]]);
  await refuse('STS-AGENT-0692', accepts);
  job.check('8. nor what the realm trusts, records or accepts',
    function () {});
  job.check('4. nor does it undo what was done to hold it', function () {});

  const freely = [
    await manage('/config/set-many', { 'mail.fromName': 'Freely' }),
    await manage('/config/reset', { key: 'mail.fromName' }),
    await manage('/roles/describe-role', { role: team,
      description: 'By an agent' }),
    await manage('/groups/add-member', { group: guests,
      member: other.username }),
    await manage('/users/set-attribute', { user: other.username,
      attribute: 'title', value: 'Guide' })];
  job.check('5. it writes another setting, role, group and person',
    function () {
      freely.forEach(function (r) {
        assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
      });
    });

  const acting = await R.client('acting', people);
  const plain = await R.client('plain', people);
  const actor = await kit.agent(R.base, owner.dn, acting,
    'acts with a person');
  await kit.host(R.base, owner.dn, acting);
  await otherDoors(R, { own: own, other: other.username,
    boss: boss.username, holding: holding, guests: guests, acting: acting,
    plain: plain, actor: actor, person: other.dn, sponsor: owner.dn });
  await kit.classified(root, async function () {
    await kit.classify(root);
    await fromTheDefaultRealm(R, [settings[0], policies[0], rights[1],
      trust[0], accepts[0]]);
  });

  await kit.admin(R.base, '/config/set', { key: KEY, value: '31' });
  await kit.admin(R.base, '/config/set', { key: 'oidfed.organizationName',
    value: 'Theirs' });
  await kit.admin(R.base, '/xacml/create-from-template', template);
  await kit.admin(R.base, '/xacml/delete', { name: template.name });
  await kit.admin(R.base, '/roles/describe-role', { role: 'ADMIN_WRITE',
    description: 'By an administrator' });
  await kit.admin(R.base, '/rbac/grant', { role: 'read',
    username: other.username });
  job.check('6. an administrator writes each of those', function () {});

  await R.policy('access-control', { permitAgentAdministration: 'yes' });
  await refuse('STS-AGENT-0683', settings.slice(0, 1));
  await refuse('STS-AGENT-0684', policies.slice(0, 2));
  await refuse('STS-AGENT-0685', rights.slice(1));
  await refuse('STS-AGENT-0686', administrators.slice(0, 1));
  await refuse('STS-AGENT-0687', undoing.slice(0, 1));
  await R.policy('access-control', null);
  job.check('7. and the realm\'s own policy changes nothing of it',
    function () {});

  log.info(job.checks + ' checks passed.');
  log.debug('Leaving test().');
  return R;
}

door.main(log, test);
