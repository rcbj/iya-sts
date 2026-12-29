// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: role_group_settings.js
//
// ===========================================================================
// ONE COMPLETE LIST OF THE SETTINGS THAT NAME A ROLE'S GROUP (#3274).
//
// A built-in role is held through the group a setting names, and the console
// roles through the three roster groups. `common/roles.js` has the roles, so
// it has the list (`GROUP_SETTINGS`), and everything that keeps such a group
// closed reads it.
//
// 1. The list has the setting of every role held through a group, and no
//    setting of the configuration that names such a group is missing.
// 2. What reads it: `common/ownership.ts`, and the live names of
//    `common/registration_policy.ts`, which cannot require the roles and
//    keeps its own list.
// 3. For EACH setting, in a process of its own over the real directory: the
//    group is closed to its owner, and a partner's token neither creates nor
//    joins it. An ordinary group is open to both, so neither refusal is a
//    switch that is off.
//    A console role's group also stands with the groups nobody acts for
//    (`common/delegation_policy.ts`).
// 4. A group that is a member of such a group gives its members no role.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'role_group_settings',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.RGS_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const roles = require(ROOT + '/common/roles');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const ownership = require(ROOT + '/common/ownership');
    const federation = require(ROOT + '/federation/federation');
    const adminApi = require(ROOT + '/mgmt-api/admin_api');
    const delegation = require(ROOT + '/common/delegation_policy');
    const settings = JSON.parse(process.env.RGS_SETTINGS);
    const person = function (name) {
      return ldap.createUser(name, {}).dn;
    };
    const ownerDn = person('rgs-owner');
    const partner = person('rgs-partner');
    // What an owner's token may change, where the line has the rule.
    const changes = function (dn) {
      const may = adminApi.AdminApi.ownerMayChangeGroupMembers;
      return may ? may.call(adminApi.AdminApi, 'rgs-owner', dn, ['member'])
        : ownership.protectionOf('group', dn).length === 0;
    };
    const plain = ldap.createGroup('rgs-plain', { members: [ownerDn] }).dn;
    ldap.addGroupOwner(plain, ownerDn);
    note(!ownership.objectOf('group', plain).protected && changes(plain),
      '3. an ordinary group is open to its owner',
      JSON.stringify(ownership.objectOf('group', plain)));
    const joined = await federation.applyFederatedGroups('rgs-rel',
      'rgs-partner', ['rgs-made']);
    note(joined.joined.join() === 'rgs-made',
      '3. and one a partner names is made and joined',
      JSON.stringify(joined));

    ldap.addGroupMember(plain, person('rgs-ordinary'));
    note(!delegation.subjectProtected('rgs-ordinary'),
      '3. somebody in an ordinary group may be acted for');

    for (const key of settings) {
      // A name nobody has, so a partner's token would have to create it.
      const name = 'rgs-' + key.replace(/\W/g, '-').toLowerCase();
      config.setOverride(key, name);
      const got = await federation.applyFederatedGroups('rgs-rel',
        'rgs-partner', [name]);
      note(got.joined.length === 0 && got.created.length === 0 &&
        !ldap.readGroupEntry(ldap.groupDnFor(name)),
      '3. ' + key + ': a partner\'s token neither makes nor joins its group',
      JSON.stringify(got));
      if (!ldap.readGroupEntry(ldap.groupDnFor(name))) {
        ldap.createGroup(name, { members: [ownerDn] });
      }
      const dn = ldap.groupDnFor(name);
      const added = ldap.addGroupOwner(dn, ownerDn);
      const facts = ownership.objectOf('group', dn);
      note(added.ok && ownership.owns('rgs-owner', 'group', dn) &&
        facts.protected, '3. ' + key + ': the policy is told that its group ' +
        'is closed to its owner', JSON.stringify(facts));
      note(!changes(dn), '3. ' + key + ': an owner changes none of its ' +
        'members');
      if (/^admin\./.test(key)) {
        const held = name + '-member';
        ldap.addGroupMember(dn, person(held));
        note(delegation.list().protectedGroups.indexOf(name) >= 0 &&
          delegation.subjectProtected(held), '3. ' + key + ': nobody acts ' +
          'for a member of its group',
        JSON.stringify(delegation.list().protectedGroups));
      }
      // Whoever is in a group that is in it.
      const inner = ldap.createGroup(name + '-inner',
        { members: [partner] }).dn;
      ldap.addGroupMember(dn, inner);
      const of = ldap.groupsOfUser('rgs-partner').groups.map((one) =>
        String(one.cn).toLowerCase());
      note(of.indexOf(name + '-inner') >= 0 && of.indexOf(name) < 0,
        '4. ' + key + ': a member of a group in its group is not in it',
        of.join());
      config.clearOverride(key);
    }
    note(typeof roles.rolesOf === 'function', '3. the roles were read');
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(process.env.RGS_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

// Runs `body` with a setting at a value, and leaves the setting as it was:
// an override that was there before is put back, not cleared.
function withSetting(key, value, body) {
  log.debug('Entering withSetting().');
  const config = require('../common/config');
  const before = config.persistableOverrides();
  const had = Object.prototype.hasOwnProperty.call(before, key);
  config.setOverride(key, value);
  try {
    return body();
  } finally {
    if (had) {
      config.setOverride(key, before[key]);
    } else {
      config.clearOverride(key);
    }
    log.debug('Leaving withSetting().');
  }
}

// The settings `common/roles.js` knows: each built-in's group, found by
// pointing the setting somewhere else, and the console roles'.
function known(t) {
  log.debug('Entering known().');
  const config = require('../common/config');
  const roles = require('../common/roles');
  const keys = config.SETTINGS.map((row) => row.key).filter((key) =>
    /^(roles|admin)\.\w*Group$/.test(key));
  const found = [];
  roles.CONSOLE_ROLES.forEach(function (row) {
    row.groupSettings.forEach(function (key) {
      if (found.indexOf(key) < 0) {
        found.push(key);
      }
    });
  });
  roles.BUILT_IN.filter((row) => typeof row.groupOf === 'function')
    .forEach(function (row) {
      const key = keys.filter(function (one) {
        const probe = 'rgs-probe';
        return withSetting(one, probe, () => row.groupOf() === probe);
      })[0];
      t.check(!!key, '1. ' + row.name + ' is held through the group of a ' +
        'setting');
      found.push(key);
    });
  t.check(found.length >= 6 && keys.every((key) => found.indexOf(key) >= 0),
    '1. every setting that names a role\'s group is some role\'s',
    keys.join() + ' / ' + found.join());
  log.debug('Leaving known().');
  return found;
}

function run(t) {
  log.debug('Entering run().');
  const roles = require('../common/roles');
  const ownership = require('../common/ownership');
  const wanted = known(t);
  const same = function (list) {
    return (list || []).slice().sort().join() === wanted.slice().sort()
      .join();
  };
  t.check(same(roles.GROUP_SETTINGS), '1. and the list has each of them',
    JSON.stringify(roles.GROUP_SETTINGS));
  t.check(roles.CONSOLE_GROUP_SETTINGS.slice().sort().join() ===
    wanted.filter((key) => /^admin\./.test(key)).sort().join(),
  '1. and the console\'s part of it is each of the console\'s',
  JSON.stringify(roles.CONSOLE_GROUP_SETTINGS));
  t.check(same(ownership.GRANTING_GROUP_SETTINGS) &&
    same(ownership.Ownership.GRANTING_GROUP_SETTINGS),
  '2. ownership reads that list',
  JSON.stringify(ownership.GRANTING_GROUP_SETTINGS));
  if (fs.existsSync(path.join(ROOT, 'common', 'registration_policy.js'))) {
    const Policy = require('../common/registration_policy');
    const missing = wanted.filter(function (key) {
      return !withSetting(key, 'rgs-live',
        () => Policy.liveGroupNames().indexOf('rgs-live') >= 0);
    });
    t.check(!missing.length, '2. self-registration knows each of them',
            missing.join());
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rgs-'));
  const out = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')();'],
    { encoding: 'utf8', timeout: 180000, env: Object.assign({}, process.env,
      { RGS_ROOT: ROOT, RGS_OUT: out, LOG_LEVEL: 'fatal', CONFIG_FILE: '',
        RGS_SETTINGS: JSON.stringify(wanted) }) });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  t.check(findings.length > wanted.length * 4, '3. the child process ' +
    'reported every finding', String(child.stderr).slice(-1500));
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'role_group_settings',
  describe: 'The settings that name a role\'s group are one complete list, ' +
            'and each such group is closed to its owners and to a ' +
            'partner\'s token (#3274)',
  run: run
};
