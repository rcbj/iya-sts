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
//
// The realm is the job's own, and removed when it passes.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');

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

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'aglim', MANAGE.split(' '));
  const owner = await R.person('owner');
  const boss = await R.person('boss');
  const other = await R.person('other');
  const own = await R.client('agent', {
    oauthDelegatedPermission: ['urn:sts:admin-api:admin:read',
      'urn:sts:admin-api:admin:write', 'urn:sts:admin-api:admin:security'] });
  const guests = R.id + '-guests';
  const team = R.id.toUpperCase() + '_TEAM';
  await kit.admin(R.base, '/groups/create', { group: guests, members: [] });
  const free = await R.client('free', {});
  const held = R.id.toUpperCase() + '_HELD';
  await kit.admin(R.base, '/roles/create-role', { role: team });
  await kit.admin(R.base, '/roles/create-role', { role: held });
  await kit.admin(R.base, '/roles/add-member', { role: held,
    kind: 'application', member: own });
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

  await kit.admin(R.base, '/config/set', { key: KEY, value: '31' });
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
