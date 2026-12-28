// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_limits.js
//
// ===========================================================================
// AN AGENT CHANGES NOTHING THAT LIMITS AGENTS (#3028, rcbj 2026-12-23).
//
//   A. the management API's gate, by route and by the settings a body names;
//      a person makes each of the same writes
//   B. the stores' own question, whichever act reaches them
//   C. roles, groups and the entries that hold this service's rights
//   D. no editable policy or setting turns it off; what cannot be read, and
//      an engine that does not answer, refuse
//   E. an agent of the default realm in another realm
//   F. every setting the agent rules read is governed, and every write of
//      the management API is one the policy knows
//   G. an act that `common/applications.js` could not store says so, and no
//      success row is written, for each shape of caller
//
// The service runs in a child process. `tests/protocol/sts_agent_limits.js`
// asks with real tokens.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'agent_limits',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.AL_ROOT;
  const fs = require('fs');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: detail === undefined ? '' : String(detail).slice(0, 900) });
  };
  const finish = function () {
    fs.writeFileSync(process.env.AL_OUT,
      JSON.stringify({ findings: findings }));
    process.exit(0);
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const roles = require(ROOT + '/common/roles');
    const audit = require(ROOT + '/common/audit');
    const agents = require(ROOT + '/common/agents');
    const applications = require(ROOT + '/common/applications');
    const limits = require(ROOT + '/common/agent_limits');
    const errorCodes = require(ROOT + '/common/error_codes');
    const ProtectedFields = require(ROOT + '/common/protected_fields');
    const policy = require(ROOT + '/xacml/agent_limits_policy');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const store = require(ROOT + '/xacml/xacml_store');
    const templates = require(ROOT + '/xacml/xacml_templates');
    const xacmlXml = require(ROOT + '/xacml/xacml_xml');
    const caService = require(ROOT + '/conditional-access/ca_service');
    const { AdminApi } = require(ROOT + '/mgmt-api/admin_api');
    const api = new AdminApi(AdminApi.defaultDeps());
    const SETTING = 'STS-AGENT-0683';
    const POLICY = 'STS-AGENT-0684';
    const RIGHTS = 'STS-AGENT-0685';
    const ADMINS = 'STS-AGENT-0686';
    const RESTORE = 'STS-AGENT-0687';
    const UNCLASSIFIED = 'STS-AGENT-0688';
    const UNKNOWN = 'STS-AGENT-0689';
    const TRUST = 'STS-AGENT-0690';
    const RECORD = 'STS-AGENT-0691';
    const ACCEPTED = 'STS-AGENT-0692';
    const BIND = 'STS-AGENT-0693';

    await realms.run(realms.DEFAULT_REALM, async function () {
      const dn = {};
      ['owner', 'sponsor', 'other', 'boss', 'guest'].forEach(function (one) {
        ldap.createUser('al-' + one, { invent: false });
        dn[one] = ldap.existingUserEntry('al-' + one).dn;
      });
      const client = function (name) {
        return applications.createApplication({ identifier: 'al-' + name,
          kind: 'oauth2-client', protocols: ['oauth2'], fields: {
            oauthClientId: ['al-' + name + '-id'] } }).ok === true;
      };
      const made = agents.act('create', { owner: dn.owner,
        sponsor: dn.sponsor, purpose: 'limits' }, 'the-admin');
      const id = made.agent && made.agent.id;
      const ready = ['mine', 'free', 'admin'].every(client) &&
        agents.act('issueCredential', { id: id, kind: 'oauth-client',
          ref: 'al-mine-id' }, 'the-admin').ok === true;
      const adminGroup = String(config.value('admin.writeGroup'));
      const groups = [
        ldap.createGroup('al-plain', { members: [dn.other] }),
        ldap.createGroup('al-inner', { members: [dn.other] }),
        ldap.createGroup('al-held', { members: [dn.other] }),
        ldap.createGroup(adminGroup, { members: [dn.boss,
          ldap.groupDnFor('al-inner')] })];
      if (!groups[3].ok) {
        ldap.addGroupMember(adminGroup, dn.boss);
        ldap.addGroupMember(adminGroup, ldap.groupDnFor('al-inner'));
      }
      const role = function (name, more) {
        return roles.write(name, Object.assign({}, roles.read(name) || {},
          more)).ok === true;
      };
      const rolesReady = role('AL_HELD', { applications: ['al-mine'],
        groups: ['al-held'] }) && role('AL_FREE', { users: ['al-other'] }) &&
        role('ADMIN_WRITE', { applications: ['al-admin'] });
      note(ready && rolesReady && id, '0. precondition: the entries',
        JSON.stringify([ready, rolesReady, made, groups]));

      const AGENT = { name: id, kind: 'person', sub: '', clientId: '',
        realm: 'default' };
      const PERSON = { name: 'al-other', kind: 'person', sub: '',
        clientId: '', realm: 'default' };
      const said = function (answer) {
        return answer ? errorCodes.codeOf(answer) : 'Permit';
      };
      const at = function (route, body, caller) {
        return said(api.stewardRefusalOf({ body: JSON.stringify(body || {}),
          headers: { 'content-type': 'application/json' } }, route,
        caller || AGENT, {}));
      };

      // A. THE GATE
      const gate = [
        ['/config/set', { key: 'agents.neverOperations', value: '' },
          SETTING],
        ['/config/set', { key: ' xacml.enabled ', value: 'false' }, SETTING],
        ['/Config/%73et', { key: 'xacml.enabled' }, SETTING],
        ['/config/reset', { key: 'risk.signalFactors' }, SETTING],
        ['/config/set-many', { 'mail.fromName': 'x',
          'conditionalAccess.enabled': 'false' }, SETTING],
        ['/config/set', { key: 'adminApi.authRequired' }, SETTING],
        ['/config/set', { key: 'admin.openWhenEmpty' }, SETTING],
        ['/config/set', { key: 'roles.enforceIssuance' }, SETTING],
        ['/config/set', { key: 'delegation.enabled' }, SETTING],
        ['/config/set', { key: 'global.mode' }, SETTING],
        ['/config/set', { key: 'scim.agents' }, SETTING],
        ['/realms/set', { id: 'x', key: 'agents.reviewIntervalDays' },
          SETTING],
        ['/realms/unset', { id: 'x', key: 'xacml.accessPolicy' }, SETTING],
        ['/realms/create', { id: 'x', overrides: {
          'agents.requireAttestation': 'false' } }, SETTING],
        ['/xacml/disable', { name: 'access-control' }, POLICY],
        ['/xacml/create-from-template', { name: 'agent-authorization' },
          POLICY],
        ['/xacml/import-alfa', {}, POLICY],
        ['/xacml/authzen/approve-access-request', {}, POLICY],
        ['/conditional-access/save', {}, POLICY],
        ['/conditional-access/import', {}, POLICY],
        ['/attribute-sources/update-source', {}, POLICY],
        ['/risk/activate', {}, POLICY],
        ['/agent-risk/clearCompromise', {}, POLICY],
        ['/policies/transfer/import', {}, POLICY],
        ['/applications/fga-disable', { application: 'al-free' }, POLICY],
        ['/roles/set-eligibility-policy', { role: 'AL_FREE' }, POLICY],
        ['/rbac/grant', { role: 'write', username: 'al-other' }, ADMINS],
        ['/config/reset-all', {}, RESTORE],
        ['/realms/remove', { id: 'x' }, RESTORE],
        ['/tokens/restore', {}, RESTORE],
        ['/tokens/restore-set', {}, RESTORE],
        ['/logout/restore-token', {}, RESTORE],
        ['/vc-status/reinstate', {}, RESTORE],
        ['/pki/release-hold', {}, RESTORE],
        ['/pki/build', {}, TRUST],
        ['/pki/import-ca', {}, TRUST],
        ['/pki/export', {}, TRUST],
        ['/pki/issue-certificate', {}, TRUST],
        ['/keys/rotate', {}, TRUST],
        ['/scheduler/run', {}, TRUST],
        ['/federation/create', {}, TRUST],
        ['/claim-providers/create', {}, TRUST],
        ['/oidfed/add-trust-anchor', {}, TRUST],
        ['/truststores/add', {}, TRUST],
        ['/tls/trust', {}, TRUST],
        ['/spiffe/create-entry', {}, TRUST],
        ['/secret-destinations/add-destination', {}, TRUST],
        ['/config/set', { key: 'federation.enabled' }, TRUST],
        ['/config/set', { key: 'oidfed.enabled' }, TRUST],
        ['/config/set', { key: 'spiffe.adminIds' }, TRUST],
        ['/audit-export/save', {}, RECORD],
        ['/config/set', { key: 'audit.enabled' }, RECORD],
        ['/config/set', { key: 'auditExport.enabled' }, RECORD],
        ['/config/set', { key: 'oauth2.rfc9700' }, ACCEPTED],
        ['/config/set', { key: 'oauth2.oauth21' }, ACCEPTED],
        ['/config/set', { key: 'global.trustProxy' }, ACCEPTED],
        ['/config/set-many', { 'mail.fromName': 'x',
          'mail.transport': 'off' }, ACCEPTED],
        ['/realms/set', { id: 'x', key: 'oauth2.rfc9700' }, ACCEPTED],
        ['/policies/save-password-policy', {}, ACCEPTED],
        ['/listeners/add', {}, ACCEPTED],
        ['/something-new/set', {}, UNCLASSIFIED],
        ['/config/set', { key: 'mail.somethingNew' }, ACCEPTED],
        ['/config/set', { key: 'somethingNew.enabled' }, UNCLASSIFIED],
        ['/config/%zz', {}, UNKNOWN]];
      gate.forEach(function (row) {
        note(at(row[0], row[1]) === row[2] &&
          at(row[0], row[1], PERSON) === 'Permit', 'A1. ' + row[0] + ' ' +
          JSON.stringify(row[1]), at(row[0], row[1]) + ' ' +
          at(row[0], row[1], PERSON));
      });
      [['/config/set', { key: 'mail.fromName', value: 'x' }],
        ['/config/set-many', { 'mail.fromName': 'x' }],
        ['/realms/set', { id: 'x', key: 'mail.fromName' }],
        ['/realms/create', { id: 'x', overrides: { 'mail.fromName': 'x' } }],
        ['/conditional-access/simulate', {}],
        ['/policies/save-locale-policy', {}],
        ['/pki/revoke-certificate', {}],
        ['/oidfed/resolve', {}],
        ['/applications/set', { application: 'al-free',
          attribute: 'description', value: 'agents.max' }],
        ['/users/set-attribute', { user: 'al-guest' }],
        ['/roles/describe-role', { role: 'AL_FREE' }],
        ['/groups/add-member', { group: 'al-plain' }],
        ['/tokens/revoke', {}]].forEach(function (row) {
        note(at(row[0], row[1]) === 'Permit', 'A2. an agent still may: ' +
          row[0], at(row[0], row[1]));
      });

      // B. THE STORES
      const as = function (actor, run) {
        const principal = { door: 'admin-api', who: actor.name,
          holdsAdminWrite: function () {
            return true;
          },
          limits: limits.guard(actor) };
        const out = ProtectedFields.as(principal, run);
        const refused = principal.refused && principal.refused.answer;
        return { out: out, code: refused ? errorCodes.codeOf(refused) : '' };
      };
      const KEY = 'agents.reviewIntervalDays';
      const document = xacmlXml.writePolicy(templates.build(
        'agent-authorization', {}, { name: 'agent-authorization' }).policy);
      const stands = function () {
        return JSON.stringify([config.value(KEY), config.sourceOf(KEY),
          store.all().map(function (one) {
            return [one.name, one.enabled, one.document];
          }), realms.get('al-realm') &&
            realms.get('al-realm').overrides[KEY]]);
      };
      const realmMade = realms.create({ id: 'al-realm', name: 'al',
        domain: 'al.example.net', overrides: { [KEY]: '40' } });
      config.setOverride(KEY, '30');
      store.write('agent-authorization', document, {});
      const access = { id: 'al-access', name: 'al-access', conditions: [],
        actions: [{ type: 'deny' }], enabled: false };
      const held0 = caService.save(access, 'x');
      note(held0.ok && realmMade.ok && config.value(KEY) === 30,
        '0. precondition: a realm, a setting and a policy', JSON.stringify(realmMade));
      const writes = [
        ['a setting', () => config.setOverride(KEY, '31'), SETTING],
        ['its reset', () => config.clearOverride(KEY), SETTING],
        ['every reset', () => config.clearAllOverrides(), RESTORE],
        ['a realm\'s setting', () => realms.setOverride('al-realm', KEY,
          '41'), SETTING],
        ['its reset', () => realms.clearOverride('al-realm', KEY), SETTING],
        ['a realm\'s settings', () => realms.update('al-realm',
          { overrides: Object.assign({}, realms.get('al-realm').overrides,
            { [KEY]: '39' }) }), SETTING],
        ['a new realm\'s', () => realms.create({ id: 'al-two', name: 'two',
          domain: 'al2.example.net', overrides: { [KEY]: '1' } }), SETTING],
        ['a realm', () => realms.remove('al-realm'), RESTORE],
        ['a policy', () => store.write('agent-authorization', document,
          { enabled: false }), POLICY],
        ['its removal', () => ({ ok: store.remove('agent-authorization') }),
          POLICY],
        ['a conditional access policy', () => caService.save(
          Object.assign({}, access, { name: 'Changed' }), 'x'), POLICY],
        ['its removal', () => caService.remove('al-access', 'x'), POLICY],
        ['an import of them', () => caService.importSet({ policies: [],
          replace: true }, 'x'), POLICY]];
      writes.forEach(function (row) {
        const before = stands();
        const got = as(AGENT, row[1]);
        note(got.code === row[2] && got.out.ok === false &&
          stands() === before && !realms.get('al-two'),
        'B1. an agent does not write ' + row[0], JSON.stringify(got));
      });
      const freely = [
        as(AGENT, () => config.setOverride('mail.fromName', 'By an agent')),
        as(AGENT, () => realms.setOverride('al-realm', 'mail.fromName',
          'By an agent'))];
      note(freely.every((one) => one.code === '' && one.out.ok === true) &&
        config.value('mail.fromName') === 'By an agent',
      'B2. it writes another setting, here and on a realm',
      JSON.stringify(freely));
      const theirs = [
        as(PERSON, () => config.setOverride(KEY, '32')),
        as(PERSON, () => realms.setOverride('al-realm', KEY, '42')),
        as(PERSON, () => realms.clearOverride('al-realm', KEY)),
        as(PERSON, () => store.write('agent-authorization', document,
          { enabled: false })),
        as(PERSON, () => ({ ok: store.remove('agent-authorization') })),
        as(PERSON, () => caService.importSet({ policies: [] }, 'x')),
        as(PERSON, () => config.clearOverride(KEY))];
      note(theirs.every((one) => one.code === '' && one.out.ok === true),
        'B3. a person writes each of them', JSON.stringify(theirs));

      // C. ROLES, GROUPS AND WHO ADMINISTERS
      const change = function (name, more) {
        return () => roles.write(name, Object.assign({}, roles.read(name) ||
          {}, more));
      };
      const roleRows = [
        ['the role its client holds', change('AL_HELD',
          { description: 'x' }), RIGHTS],
        ['its removal', () => roles.remove('AL_HELD'), RIGHTS],
        ['a role, to join it', change('AL_FREE',
          { applications: ['al-mine'] }), RIGHTS],
        ['a role, to be conferred it', change('AL_FREE',
          { conferredBy: ['al-mine-id'] }), RIGHTS],
        ['a role that administers', change('ADMIN_WRITE',
          { applications: ['al-admin', 'al-free'] }), ADMINS],
        ['a role, to give it a permission of this service',
          change('AL_FREE', { permissions: ['admin:write'] }), ADMINS]];
      roleRows.forEach(function (row) {
        const before = JSON.stringify(roles.all());
        const got = as(AGENT, row[1]);
        note(got.code === row[2] && got.out.ok === false &&
          JSON.stringify(roles.all()) === before,
        'C1. an agent does not write ' + row[0], JSON.stringify(got));
      });
      const free = as(AGENT, change('AL_FREE', { description: 'By it' }));
      const held = as(PERSON, change('AL_HELD', { description: 'By one' }));
      note(free.code === '' && free.out.ok && held.code === '' &&
        held.out.ok, 'C2. it writes another role, and a person writes that ' +
        'one', JSON.stringify([free, held]));
      const { AccountApi } = require(ROOT + '/account-api/account_api');
      const account = new AccountApi(AccountApi.defaultDeps());
      const byAccount = function (caller, run) {
        const principal = account.writePrincipalFor(Object.assign({
          username: 'al-other', sub: '', realm: 'default', clientId: '',
          parties: [] }, caller));
        principal.holdsAdminWrite = () => true;
        const out = ProtectedFields.as(principal, run);
        const refused = principal.refused && principal.refused.answer;
        return refused ? errorCodes.codeOf(refused) : String(out && out.ok);
      };
      const rename = (name) => () => applications.updateApplication(name,
        { attribute: 'description', value: 'Mine', mode: 'set' });
      const overAccount = [
        byAccount({ clientId: 'al-mine-id' }, change('AL_HELD',
          { description: 'x' })),
        byAccount({ parties: [id] }, change('ADMIN_WRITE',
          { description: 'x' })),
        byAccount({ parties: [id] }, rename('al-mine')),
        byAccount({}, change('AL_HELD', { description: 'x' })),
        byAccount({}, rename('al-mine')),
        byAccount({ parties: [id] }, rename('al-free'))];
      note(overAccount.join() === [RIGHTS, RIGHTS, 'STS-AGENT-0681', 'true',
        'true', 'true'].join(), 'C6. the same over the account API',
      overAccount.join());
      const requests = require(ROOT + '/authzen/authzen_access_request');
      const decided = [{ parties: [id] }, { clientId: 'al-mine-id' }, {}]
        .map((caller) => {
          let out = null;
          byAccount(caller, () => {
            out = requests.decide('none', 'approve',
              { username: 'al-other', door: 'portal' });
            return out;
          });
          return errorCodes.codeOf(out);
        });
      note(decided.join() === [POLICY, POLICY, 'STS-AUTHZEN-0089'].join(),
        'C11. an agent with a person\'s token answers no access request',
        decided.join());
      const { Scim } = require(ROOT + '/scim/scim');
      const scim = new Scim(Scim.defaultDeps());
      const byScim = (clientId, claims) => {
        const refused = scim.writePrincipal({ scimAuth: { isClient: true,
          principal: clientId, clientId: clientId, claims: claims || null }
        }).limits({ write: 'entry', role: { name: 'AL_HELD',
          after: roles.read('AL_HELD') } });
        return said(refused);
      };
      note(byScim('al-mine-id') === RIGHTS &&
        byScim('al-free-id', { sts_agent: id }) === RIGHTS &&
        byScim('al-free-id') === 'Permit', 'C8. and under SCIM\'s principal',
      [byScim('al-mine-id'), byScim('al-free-id', { sts_agent: id }),
        byScim('al-free-id')].join());
      const steward = require(ROOT + '/common/agent_stewards');
      const asEntry = (name) => said(steward.refusal({ actor: AGENT,
        act: 'update', kind: 'directory-person', dn: dn[name],
        door: 'scim' }));
      note(asEntry('boss') === ADMINS && asEntry('guest') === 'Permit',
        'C9. a door that names an entry asks both rules',
        [asEntry('boss'), asEntry('guest')].join());
      client('gone');
      const given = role('AL_GIVEN', { applications: ['al-mine'],
        conferredBy: ['al-gone'], owners: [ldap.groupDnFor('al-plain')] });
      const gone = byAccount({ clientId: 'al-mine-id' }, () =>
        applications.deleteApplication('al-gone'));
      note(given && gone === 'true' && !applications.get('al-gone') &&
        (roles.read('AL_GIVEN').conferredBy || []).length === 0,
      'C7. what a permitted delete takes with it is not its write',
      gone + ' ' + JSON.stringify([given, roles.read('AL_GIVEN')]));
      const entry = function (kind, name, actor) {
        return said(limits.entryRefusal({ actor: actor || AGENT, dn: name,
          kind: 'directory-' + kind }));
      };
      const mineApp = Object.assign({}, AGENT, { clientId: 'al-mine-id' });
      const groupOf = ldap.groupDnFor;
      note(entry('group', groupOf(adminGroup)) === ADMINS &&
        entry('group', groupOf('al-inner')) === ADMINS &&
        entry('group', groupOf('al-plain')) === 'Permit' &&
        entry('group', groupOf('al-held'), mineApp) === RIGHTS &&
        entry('group', groupOf(adminGroup), PERSON) === 'Permit',
      'C3. a group that administers, one nested in it, one of a role it ' +
        'holds, and no other', [adminGroup, 'al-inner', 'al-plain',
        'al-held'].map((one) => entry('group', groupOf(one))).join());
      const appDn = (one) => ldap.applicationsNamed(one)[0].dn;
      note(entry('person', dn.boss) === ADMINS &&
        entry('person', dn.sponsor) === 'Permit' &&
        entry('application', appDn('al-admin')) === ADMINS &&
        entry('application', appDn('sts-admin-console')) === ADMINS &&
        entry('application', appDn('al-free')) === 'Permit' &&
        entry('person', dn.boss, PERSON) === 'Permit',
      'C4. an administrator, a person or an application, and no other',
      [entry('person', dn.boss), entry('person', dn.sponsor),
        entry('application', appDn('al-admin')),
        entry('application', appDn('sts-admin-console')),
        entry('application', appDn('al-free'))].join());
      const joined = as(AGENT, () =>
        ldap.addGroupMember(adminGroup, 'al-sponsor'));
      const kept = 'delegation.protectedGroups';
      config.setOverride(kept, ldap.groupDnFor('al-plain'));
      const shielded = [
        as(AGENT, () => ldap.addGroupMember('al-plain', 'al-sponsor')),
        as(PERSON, () => ldap.addGroupMember('al-plain', 'al-sponsor'))];
      const removed = [
        as(AGENT, () => ldap.addGroupMember('al-plain', 'al-guest')),
        entry('group', groupOf('al-plain')),
        entry('group', groupOf('al-inner'))];
      config.clearOverride(kept);
      const openAgain = entry('group', groupOf('al-plain'));
      note(shielded[0].code === SETTING && shielded[1].code === '' &&
        removed[0].code === SETTING && removed[1] === SETTING &&
        removed[2] === ADMINS && openAgain === 'Permit',
      'C10. nor who is in a group whose members nobody acts for',
      JSON.stringify([shielded, removed, openAgain]));
      note(joined.code === ADMINS && JSON.stringify(
        ldap.groupsOfUser('al-sponsor')).indexOf(adminGroup) < 0,
      'C5. nor who is in such a group, whichever act writes it',
      JSON.stringify(joined));

      // D. WHAT AN ADMINISTRATOR EDITS CHANGES NOTHING
      const sample = function () {
        return [at('/config/set', { key: 'xacml.enabled' }),
          at('/xacml/disable', {}), at('/rbac/grant', {}),
          at('/realms/remove', {})].join();
      };
      const expected = [SETTING, POLICY, ADMINS, RESTORE].join();
      const edited = [sample()];
      [{ permitAgentAdministration: 'yes' },
        { permitAgentAdministration: 'no' }].forEach(function (answers) {
        const built = templates.build('access-control', answers,
          { name: 'access-control' });
        store.write('access-control', xacmlXml.writePolicy(built.policy), {});
        edited.push(sample());
      });
      store.write('access-control', store.read('access-control').document,
        { enabled: false });
      edited.push(sample());
      store.remove('access-control');
      ['xacml.enforceAccess', 'xacml.enabled'].forEach(function (key) {
        const off = config.setOverride(key, 'false');
        edited.push(off.ok ? sample() : JSON.stringify(off));
        config.clearOverride(key);
      });
      note(edited.length === 6 && edited.every((got) => got === expected),
        'D1. the access-control policy permitting, refusing or disabled, ' +
        'and XACML not enforced or off', edited.join('; '));
      const over = function (part, value) {
        const deps = limits.AgentLimits.defaultDeps();
        const real = deps[part] && typeof deps[part] === 'function' ?
          deps[part]() : null;
        deps[part] = () => Object.assign({}, real, value);
        return new limits.AgentLimits(deps);
      };
      const fail = function () {
        throw new Error('unreadable');
      };
      const free2 = { key: 'mail.fromName' };
      const evaluated = (answer) => said(over('pdp', { evaluate:
        typeof answer === 'function' ? answer : () => answer })
        .routeRefusal(AGENT, '/config/set', free2));
      const closed = [
        said(over('agents', { actorIsAgent: fail }).routeRefusal(PERSON,
          '/config/set', free2)),
        said(over('directory', { groupsOfUser: fail }).entryRefusal({
          actor: AGENT, kind: 'directory-group', dn: groupOf('al-plain') })),
        said(over('roles', { all: fail }).entryRefusal({ actor: AGENT,
          kind: 'directory-group', dn: groupOf('al-plain') })),
        said(over('delegation', { protectedGroupKeys: fail }).entryRefusal({
          actor: AGENT, kind: 'directory-group', dn: groupOf('al-plain') })),
        said(over('agents', { agentForReference: fail }).credentialRefusal(
          'spiffe', 'spiffe://x/y', policy.WRITES.trust)),
        said(over('rbac', { administers: fail }).entryRefusal({
          actor: AGENT, kind: 'directory-person', dn: dn.sponsor })),
        said(limits.routeRefusal(Object.assign({}, PERSON,
          { realm: 'al-gone' }),
          '/config/set', free2)),
        evaluated(fail), evaluated(null), evaluated({}),
        evaluated({ decision: 'Indeterminate' }),
        evaluated({ decision: 'NotApplicable' }),
        evaluated({ decision: 'Permit', obligations: [{ id: 'x' }] })];
      note(closed.every((got) => got === UNKNOWN), 'D2. what cannot be ' +
        'read, and an engine that gives no answer, refuse', closed.join());
      note(evaluated({ decision: 'Permit', obligations: [] }) === 'Permit',
        'D3. and the engine\'s Permit is what permits');
      const pdp = require(ROOT + '/xacml/xacml_pdp');
      const { AuthorizationRequest } = require(ROOT + '/xacml/xacml_request');
      const { TYPE } = require(ROOT + '/xacml/xacml_model');
      const ask = function (caller, read) {
        const r = new AuthorizationRequest({ includeInResult: false });
        r.environment(policy.FACT.CALLER, caller, TYPE.STRING);
        r.environment(policy.FACT.READ, read, TYPE.BOOLEAN);
        return pdp.evaluate(policy.build(), r.build(), {}).decision;
      };
      note(ask(['agent'], [true]) === 'Permit' &&
        ask([], [true]) === 'Indeterminate' &&
        ask(['agent'], []) === 'Indeterminate' &&
        ask(['agent'], [false]) === 'Deny' &&
        ask(['unreadable'], [true]) === 'Deny',
      'D4. a question that leaves out who asks or whether it was read is ' +
        'not permitted', [ask([], [true]), ask(['agent'], [])].join());

      // D5. AN AGENT'S SPIFFE ID ADMINISTERS NOTHING
      const spiffeAuth = require(ROOT + '/spiffe/spiffe_auth');
      const spire = 'spiffe://al.example.org/';
      const bound = agents.act('issueCredential', { id: id, kind: 'spiffe',
        ref: spire + 'agent' }, 'the-admin');
      config.setOverride('spiffe.adminIds', spire + 'agent,' + spire +
        'operator');
      const spires = ['agent', 'operator'].map((one) =>
        new spiffeAuth.SpiffeAuth(spiffeAuth.SpiffeAuth.defaultDeps())
          .classify(spire + one).entities.admin);
      config.clearOverride('spiffe.adminIds');
      const print = 'certificate-sha256:' + 'ab'.repeat(32);
      const binds = () => said(limits.credentialRefusal('certificate', print,
        limits.WRITES.bind));
      const unbound = binds();
      agents.act('issueCredential', { id: id, kind: 'certificate',
        ref: print }, 'the-admin');
      note(unbound === 'Permit' && binds() === BIND, 'D6. nor does its ' +
        'certificate bind to the directory', unbound + ' ' + binds());
      note(bound.ok === true && spires.join() === 'false,true', 'D5. an ' +
        'agent\'s SPIFFE ID is no administrator of SPIFFE, and another is',
      JSON.stringify([bound.errors, spires]));

      // E. ANOTHER REALM
      const elsewhere = realms.run(realms.get('al-realm'), function () {
        return [at('/config/set', { key: KEY }, AGENT),
          at('/config/set', { key: 'mail.fromName' }, AGENT),
          at('/config/set', { key: KEY }, PERSON)];
      });
      note(elsewhere.join() === [SETTING, 'Permit', 'Permit'].join(),
        'E1. an agent of the default realm is one in every realm',
        elsewhere.join());
      const nowhere = said(limits.routeRefusal(Object.assign({}, PERSON,
        { realm: '' }), '/config/set', { key: 'mail.fromName' }));
      note(nowhere === UNKNOWN,
        'E2. a caller that carries no realm is of none, and is refused',
        nowhere);

      // F. NOTHING IS LEFT OUT
      const files = [];
      ['common', 'xacml', 'oauth-oidc', 'scim', 'oid4vc', 'authn', 'portal',
        'mgmt-api', 'admin-core', 'account-api'].forEach(function (dir) {
        fs.readdirSync(ROOT + '/' + dir).forEach(function (name) {
          if (name === 'agent_limits_policy.js') {
            return;
          }
          if (/^(vc_)?agents?(_[a-z_]+)?\.js$|^scim_agents?.*\.js$/
            .test(name) || name === 'transaction_token_policy.js') {
            files.push(ROOT + '/' + dir + '/' + name);
          }
        });
      });
      const read = new Set();
      const keys = new Set(config.SETTINGS.map((row) => row.key));
      files.forEach(function (file) {
        const text = fs.readFileSync(file, 'utf8');
        const names = /['"]([a-zA-Z0-9]+\.[A-Za-z0-9.]+)['"]/g;
        let found = names.exec(text);
        while (found) {
          if (keys.has(found[1])) {
            read.add(found[1]);
          }
          found = names.exec(text);
        }
      });
      const open = Array.from(read).filter((key) =>
        at('/config/set', { key: key }) !== SETTING);
      note(files.length > 40 && read.size > 12 && !open.length,
        'F1. every setting the agent rules read is governed',
        files.length + ' files, ' + read.size + ' settings: ' + open.join());
      // Every setting there is, and every entry of the lists.
      const byClass = {};
      keys.forEach(function (key) {
        const got = at('/config/set', { key: key });
        (byClass[got] = byClass[got] || []).push(key);
      });
      note(keys.size > 1500 && !(byClass[UNCLASSIFIED] || []).length &&
        !(byClass[UNKNOWN] || []).length, 'F3. every setting is on a list, ' +
        'so a new one is put on one', JSON.stringify([
        byClass[UNCLASSIFIED], byClass[UNKNOWN]]));
      const lists = [policy.SETTING_PREFIXES, policy.TRUST_SETTINGS,
        policy.RECORD_SETTINGS, policy.ACCEPTED_SETTINGS,
        policy.ORDINARY_PREFIXES];
      const stale = [].concat.apply([], lists).filter((one) =>
        !Array.from(keys).some((key) => key.indexOf(one) === 0))
        .concat(policy.SETTINGS.concat(policy.ORDINARY_SETTINGS)
          .filter((one) => !keys.has(one)));
      note(!stale.length, 'F4. and every entry of the lists is a setting\'s',
        stale.join());
      // What an agent does write says how this service looks or is called.
      const LOOKS = new RegExp('^portalPages\\.|' +
        '^branding\\.(\\w*Color|displayName|hideProduct|layout|logo\\w+)$|' +
        '^portal\\.applicationScanLimit$|^mail\\.expiryReminder|' +
        '^profilePhoto\\.(cacheFederated|selfService|m(ax|in)\\w+)$|' +
        '^(?!branding|portal|profile).*(Name|Uri|Url|Language|contacts|' +
        'issuer|AutoRedirectS|maxResults)$');
      const plainer = byClass.Permit || [];
      const loose = plainer.filter((key) => !LOOKS.test(key));
      note(plainer.length > 40 && !loose.length, 'F5. an agent writes no ' +
        'setting but those about how this service looks and is called',
      plainer.length + ': ' + loose.join());
      const areas = new Set();
      const writes2 = new Set();
      api.buildRoutes().forEach(function (row) {
        const route = String(row.route || row.path || '');
        if (row.method !== 'GET' && route.indexOf('/admin-api/') === 0) {
          areas.add(route.split('/')[2].toLowerCase());
          const at4 = route.slice('/admin-api'.length);
          (row.actions || [{ action: ':action' }]).forEach((one) =>
            writes2.add(at4.replace(':action', one.action).toLowerCase()));
        }
      });
      const unknown = Array.from(areas).filter((area) =>
        policy.AREAS.indexOf(area) < 0);
      note(areas.size > 60 && !unknown.length, 'F2. every write of the ' +
        'management API is in an area the policy knows', areas.size + ': ' +
        unknown.join());

      const listed = policy.OPERATIONS;
      const missing = listed.filter((one) => !Array.from(writes2)
        .some((route) => route.indexOf(one) === 0));
      note(listed.length > 50 && !missing.length, 'F6. and every operation ' +
        'the policy names is one of them', missing.join());

      // G. WHAT WAS NOT STORED IS NOT ANSWERED AS DONE
      const NO = errorCodes.mark({ ok: false, errors: ['Not this one.'] },
        'STS-AGENT-0681');
      // `only`: the one write refused, counted from 1; every one without it.
      const refusing = function (run, which, only) {
        let asked = 0;
        const name = which || 'al-stored';
        const before = JSON.stringify(applications.get(name));
        const principal = { door: 'admin-api', who: 'x',
          holdsAdminWrite: () => true, applicationRefusal: () => {
            asked += 1;
            return !only || asked === only ? NO : null;
          } };
        const seen = [];
        const real = audit.audit;
        audit.audit = function (row) {
          seen.push(row);
          return real(row);
        };
        const done = function (out) {
          audit.audit = real;
          return { out: out, rows: seen.filter((row) => !row.errorCode)
            .map((row) => row.action),
          same: JSON.stringify(applications.get(name)) === before };
        };
        let out = null;
        try {
          out = ProtectedFields.as(principal, run);
        } catch (e) {
          done(null);
          throw e;
        }
        return out && typeof out.then === 'function' ? out.then(done)
          : done(out);
      };
      const secrets = applications.createApplication({
        identifier: 'al-stored', kind: 'oauth2-client',
        protocols: ['oauth2'], fields: { oauthClientId: ['al-stored'],
          oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
      const added = applications.addClientSecret('al-stored',
        { lifetimeDays: 1 });
      applications.addClientSecret('al-stored', { lifetimeDays: 1 });
      const saml = applications.createApplication({ identifier: 'al-saml',
        kind: 'saml2-service-provider', fields: {
          samlEntityId: 'al-saml' } });
      const ACS = 'samlAssertionConsumerService';
      const SEEN = 'https://al.example.com/acs';
      applications.seen({ identifier: 'al-saml', counts: false,
        kind: 'saml2-service-provider', fields: { [ACS]: SEEN,
          samlObservedSigningCertificate: require(ROOT + '/common/crypto')
            .selfSignedRsaCertificate({ commonName: 'al', bits: 2048 })
            .certB64 } });
      const registered = applications.register('al-reg', { client_id: 'al-reg',
        redirect_uris: ['https://al.example.com/cb'],
        token_endpoint_auth_method: 'none' }, {});
      note(secrets.ok && added.ok && registered && saml.ok,
        '0. precondition: an application to refuse',
        JSON.stringify([secrets, added]));
      const secretId = added.secretId || (added.secret || {}).id ||
        added.id;
      const coded = [
        ['an attribute', () => applications.updateApplication('al-stored',
          { attribute: 'description', value: 'x', mode: 'set' })],
        ['a new application', () => applications.createApplication({
          identifier: 'al-new', kind: 'oauth2-client',
          protocols: ['oauth2'], fields: {} })],
        ['a new secret', () => applications.addClientSecret('al-stored',
          {})],
        ['a rotated one', () => applications.rotateClientSecret('al-stored',
          {})],
        ['a regenerated one', () => applications.regenerateClientSecret(
          'al-stored', {})],
        ['a removed one', () => applications.removeClientSecret('al-stored',
          { id: secretId })],
        ['an owner', () => applications.addOwner('al-stored', dn.other,
          {})],
        ['a deletion', () => applications.deleteApplication('al-stored',
          {})],
        ['a confirmed address', () => applications.confirmReturnAddress(
          'al-saml', { attribute: ACS, value: SEEN })],
        ['a discarded one', () => applications.discardReturnAddress(
          'al-saml', { attribute: ACS, value: SEEN })],
        ['a confirmed certificate', () =>
          applications.confirmSigningCertificate('al-saml', {})],
        ['a discarded one', () => applications.discardSigningCertificate(
          'al-saml', {})]];
      coded.forEach(function (row) {
        const got = refusing(row[1]);
        note(got.out && got.out.ok === false && errorCodes.codeOf(got.out) ===
          'STS-AGENT-0681' && !got.rows.length && got.same &&
          !got.out.clientSecret,
        'G1. ' + row[0] + ' that was refused says which refusal it was',
        JSON.stringify(got));
      });
      const plain = [
        ['a registration changed', () => applications.updateRegistration(
          'al-reg', { client_id: 'al-reg', client_name: 'x',
            redirect_uris: ['https://al.example.com/cb'] }), null],
        ['a registration withdrawn', () => applications.forgetRegistration(
          'al-reg'), false]];
      plain.forEach(function (row) {
        const got = refusing(row[1]);
        note(got.out === row[2] && !got.rows.length &&
          applications.get('al-reg').registered === true,
        'G2. ' + row[0] + ' that was not stored is not answered as made',
        JSON.stringify(got));
      });
      const row = refusing(() => applications.register('al-never', {
        client_id: 'al-never', redirect_uris: ['https://al.example.com/n'] },
      {}));
      note(row.out === null && !row.rows.length &&
        !applications.get('al-never'),
        'G3. nor a registration recorded as one', JSON.stringify(row));
      const later = Date.now() + 4e12;
      const swept = refusing(() => applications.sweepClientSecrets(later));
      note(swept.out.expired.indexOf('al-stored') >= 0 &&
        swept.out.cleared.length === 0 && swept.same &&
        swept.rows.indexOf('application.update') < 0,
      'G4. nor an expired secret as removed', JSON.stringify(swept));
      // The entry says what its method does not make, as an ldapmodify may.
      const entries = applications.directoryInstalled();
      entries.writeApplication('al-stored', Object.assign({},
        entries.readApplication('al-stored').attributes,
        { oauthConfidential: ['FALSE'] }));
      const typed = refusing(() =>
        applications.writeOauthConfidential('al-stored'));
      note(typed.out.ok === false && !typed.rows.length && typed.same,
        'G5. nor a client type', JSON.stringify(typed));
      const authzen = require(ROOT + '/authzen/authzen_admin');
      const actions = require(ROOT + '/admin-core/admin_actions');
      [['an AuthZEN caller\'s scope', (applied) => authzen.act({
        action: 'set-scope', caller: 'al-stored',
        applications: applied ? 'al-free' : '' }, {})],
      ['its callbacks', (applied) => authzen.act({ action: 'set-callbacks',
        caller: 'al-stored', callbacks: applied ?
          'https://al.example.com/called' : '' }, {})],
      ['an access type', (applied) => actions.applicationsAction({
        action: 'set-access-type', application: 'al-stored',
        type: 'al-type', description: applied ? 'One' : 'Two' })],
      ['a registration revoked on the console', (applied) => applied ?
        applications.register('al-stored', { client_id: 'al-stored',
          redirect_uris: ['https://al.example.com/cb'] }, {}) &&
          { ok: true } : actions.applicationsAction({
          action: 'revoke-registration', application: 'al-stored' })]
      ].forEach(function (row2) {
        const first = row2[1](true);
        const got = refusing(() => row2[1](false));
        note(first.ok === true && got.out.ok === false &&
          !got.rows.length && got.same, 'G6. nor ' + row2[0],
        JSON.stringify([first.errors, got]));
      });
      applications.createApplication({ identifier: 'al-did',
        protocols: ['did'], fields: {} });
      const didKey = () => actions.applicationsAction({
        action: 'generate-did-key', application: 'al-did' }, [],
      { base: 'https://al.example.com' });
      const scimClients = require(ROOT + '/scim/scim_client');
      const places = require(ROOT + '/common/secret_destinations');
      const by = { actor: 'al', via: 'test' };
      const later2 = [
        ['a DID key pair', 'al-did', didKey, didKey],
        ['the name of a SCIM client', 'al-scim',
          () => scimClients.act({ action: 'add-client',
            identifier: 'al-scim', name: 'One', authMethod: 'basic',
            baseUrl: 'https://al.example.com/scim/v2', username: 'al',
            password: 'Al-' + id }, by),
          () => scimClients.act({ action: 'update-client', id: 'al-scim',
            name: 'Two' }, by)],
        ['that of a secret destination', 'al-place',
          () => places.act({ action: 'add-destination',
            identifier: 'al-place', name: 'One', provider: 'aws',
            region: 'eu-west-1', credential: JSON.stringify({
              accessKeyId: 'AKIAAL', secretAccessKey: id }) }, by),
          () => places.act({ action: 'update-destination',
            id: places.get('al-place').id, name: 'Two' }, by)]];
      for (const one of later2) {
        const first = await one[2]();
        const got = await refusing(one[3], one[1]);
        const again = await one[3]();
        note(first.ok === true && got.out.ok === false &&
          errorCodes.codeOf(got.out) === 'STS-AGENT-0681' &&
          !got.rows.length && got.same && again.ok === true,
        'G9. nor ' + one[0], JSON.stringify([first.errors, got,
          again.errors]));
      }
      // ONE WRITE OF SEVERAL REFUSED: the act answers it, and a first one
      // refused leaves the entry as it was.
      const called = (path) => 'https://al.example.com/' + path;
      const type = (more) => actions.applicationsAction(Object.assign({
        action: 'set-access-type', application: 'al-stored',
        type: 'al-many' }, more));
      type({ description: 'One' });
      const several = [
        ['a scope', 'al-stored', [1, 2], (n) => authzen.act({
          action: 'set-scope', caller: 'al-stored',
          applications: n ? 'al-free' : 'al-admin' }, {})],
        ['callbacks', 'al-stored', [1, 2], (n) => authzen.act({
          action: 'set-callbacks', caller: 'al-stored',
          callbacks: called(n ? 'two' : 'one') }, {})],
        ['an access type', 'al-stored', [1, 2], (n) => type({
          description: n ? 'Two' : 'One' })],
        ['a row of one', 'al-stored', [1, 2], (n) =>
          actions.applicationsAction({ action: 'set-access-type-row',
            application: 'al-stored', type: 'al-many', path: 'amount',
            attributeId: 'urn:example:' + (n ? 'two' : 'one') })],
        ['a DID key pair', 'al-did', [1, 2, 3], () =>
          actions.applicationsAction({ action: 'generate-did-key',
            application: 'al-did', replace: 'true' }, [],
          { base: 'https://al.example.com' })]];
      for (const one of several) {
        for (const at3 of one[2]) {
          const first = await one[3](0);
          const got = await refusing(() => one[3](1), one[1], at3);
          note(first.ok === true && got.out.ok === false &&
            errorCodes.codeOf(got.out) === 'STS-AGENT-0681' &&
            (at3 > 1 || got.same), 'G11. write ' + at3 + ' of ' + one[0] +
            ' refused is answered', JSON.stringify([first.errors, got]));
        }
      }
      const pinned = 'adminApi.clientSecret';
      const reads = config.value;
      config.value = (key) => key === pinned ? 'Pinned-' + id : reads(key);
      const adopting = () => applications.seedInternalApplications({});
      const holds = () => JSON.stringify(
        applications.get('sts-api-client'));
      const start = holds();
      const adopted = refusing(adopting, 'sts-api-client');
      const afterRefusal = holds();
      adopting();
      const afterAdopting = holds();
      config.value = reads;
      note(adopted.same && afterRefusal === start &&
        adopted.rows.indexOf('application.update') < 0 &&
        afterAdopting !== start, 'G10. nor a pinned secret as adopted',
      JSON.stringify(adopted.rows));
      const http = require(ROOT + '/common/http_status');
      const app = require(ROOT + '/common/app');
      const server = require('http').createServer(app);
      await new Promise((done) => server.listen(0, '127.0.0.1', done));
      const at2 = 'http://127.0.0.1:' + server.address().port +
        '/oauth2/register';
      const document2 = { client_name: 'al dcr',
        redirect_uris: ['https://al.example.com/dcr'] };
      const send = async function (method, url, body, token) {
        const r = await fetch(url, { method: method,
          headers: Object.assign({ 'content-type': 'application/json' },
            token ? { authorization: 'Bearer ' + token } : {}),
          body: body ? JSON.stringify(body) : undefined });
        return { status: r.status, text: await r.text() };
      };
      const made2 = await send('POST', at2, document2);
      const client2 = JSON.parse(made2.text);
      const own2 = at2 + '/' + encodeURIComponent(client2.client_id);
      const writer = entries.writeApplication;
      entries.writeApplication = () => false;
      const answers = [
        await send('PUT', own2, Object.assign({}, document2,
          { client_id: client2.client_id, client_name: 'al changed' }),
        client2.registration_access_token),
        await send('DELETE', own2, null, client2.registration_access_token),
        await send('POST', at2, document2)];
      entries.writeApplication = writer;
      const left = await send('GET', own2, null,
        client2.registration_access_token);
      const good = await send('DELETE', own2, null,
        client2.registration_access_token);
      note(made2.status === http.CREATED && answers.every((r) =>
        r.status >= http.BAD_REQUEST &&
        r.text.indexOf('client_secret') < 0) &&
        left.status === http.OK &&
        left.text.indexOf('al changed') < 0 && good.status === http.NO_CONTENT,
      'G7. the registration endpoint answers no change the directory did ' +
        'not store', JSON.stringify([made2.status, answers, left.status,
        good.status]));
      server.close();
      const after = [applications.confirmReturnAddress('al-saml',
        { attribute: ACS, value: SEEN }),
      applications.discardSigningCertificate('al-saml', {}),
      applications.writeOauthConfidential('al-stored'),
      applications.addClientSecret('al-stored', {}),
        applications.updateApplication('al-stored', { mode: 'set',
          attribute: 'description', value: 'Theirs' })];
      note(after.every((one2) => one2.ok === true), 'G8. and each is made ' +
        'where nothing refuses it', JSON.stringify(after));
      realms.remove('al-realm');
    });
    finish();
  })().catch(function (e) {
    note(false, 'the child ran', e && e.stack);
    finish();
  });
}

function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'al-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { AL_ROOT: ROOT, AL_OUT: out });
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'],
    { cwd: ROOT, env: env, encoding: 'utf8', timeout: 240000,
      maxBuffer: 1 << 28 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8')).findings;
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    t.check(false, 'the child process answered', String(child.stderr ||
      child.stdout).slice(-1500));
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 90, 'every row ran', findings.length);
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_limits',
  describe: 'an agent changes no setting, policy, role, group or ' +
    'administrator that limits agents, and a write that was not stored is ' +
    'answered as one (#3028)',
  run: run
};
