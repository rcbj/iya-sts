// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_answers_for.js
//
// ===========================================================================
// AN AGENT DOES NOT CHANGE WHO ANSWERS FOR IT (#3028, rcbj 2026-12-23).
//
// The service runs in a child process and the agent is a SCIM caller over
// HTTP, named by its id: development checks no password. Every verb is asked
// about its owner, its sponsor and its operator, and about the groups that
// are one, a group nested in one included; each is refused and changes
// nothing. The same verbs on somebody else's entry are let through, and so
// is a person on the owner's.
//
//   A. a User: PUT, PATCH, DELETE, POST and Bulk
//   B. a Group: the same, and a nested one
//   C. what decides: one fact changed, and then only the policy
//   D. what cannot be read is refused, and which agents a token names
//
// `tests/protocol/sts_agent_scim.js` asks with real tokens, and asks the
// management API.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'agent_answers_for',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.AAF_ROOT;
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: detail === undefined ? '' : String(detail).slice(0, 900) });
  };
  const finish = function () {
    require('fs').writeFileSync(process.env.AAF_OUT,
      JSON.stringify({ findings: findings }));
    process.exit(0);
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const agents = require(ROOT + '/common/agents');
    const errorCodes = require(ROOT + '/common/error_codes');
    const HttpStatus = require(ROOT + '/common/http_status');
    const stewards = require(ROOT + '/common/agent_stewards');
    const store = require(ROOT + '/xacml/xacml_store');
    const templates = require(ROOT + '/xacml/xacml_templates');
    const xacmlXml = require(ROOT + '/xacml/xacml_xml');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:';
    const MESSAGE = 'urn:ietf:params:scim:api:messages:2.0:';
    const REFUSED = 'An agent does not change who answers for it.';

    await realms.run(realms.DEFAULT_REALM, async function () {
      const as = function (user) {
        return function (method, urlPath, json) {
          return new Promise(function (resolve, reject) {
            const body = json === undefined ? '' : JSON.stringify(json);
            const headers = { authorization: 'Basic ' +
              Buffer.from(user + ':whatever').toString('base64') };
            if (body) {
              headers['content-type'] = 'application/scim+json';
              headers['content-length'] = Buffer.byteLength(body);
            }
            const req = http.request({ host: '127.0.0.1', port: port,
              path: '/scim/v2' + urlPath, method: method, headers: headers },
            function (res) {
              let text = '';
              res.on('data', function (c) {
                text += c;
              });
              res.on('end', function () {
                resolve({ status: res.statusCode, text: text,
                  json: text ? JSON.parse(text) : {} });
              });
            });
            req.on('error', reject);
            req.end(body);
          });
        };
      };
      const NAMES = ['owner', 'deputy', 'sponsor', 'operator', 'member',
        'nested', 'other', 'spare'];
      const dn = {};
      NAMES.forEach(function (one) {
        ldap.createUser('aaf-' + one, { invent: false });
        dn[one] = ldap.existingUserEntry('aaf-' + one).dn;
      });
      const group = function (name, members) {
        const made = ldap.createGroup('aaf-' + name, { members: members });
        dn[name] = ldap.groupDnFor('aaf-' + name);
        return made.ok === true;
      };
      const groups = group('inner', [dn.nested]) &&
        group('answering', [dn.member, ldap.groupDnFor('aaf-inner')]) &&
        group('ordinary', [dn.other]) && group('emptied', [dn.other]);
      const made = agents.act('create', { owner: dn.owner,
        sponsor: dn.sponsor, deputy: dn.deputy, purpose: 'answers',
        operators: [dn.operator] }, 'the-admin');
      const id = made.agent && made.agent.id;
      // An operator is a person, and so is a sponsor that stands. A group
      // is an owner.
      const grouped = agents.act('create', { owner: dn.answering,
        sponsor: dn.sponsor, purpose: 'answers in a group' }, 'the-admin');
      const groupId = grouped.agent && grouped.agent.id;
      note(groups && made.ok === true && grouped.ok === true,
        '0. precondition: two agents and their groups',
        JSON.stringify(made) + JSON.stringify(grouped));
      const first = as(id);
      const second = as(groupId);
      const person = as('aaf-spare');
      const idOf = function (name) {
        return ldap.resourceIdOfDn(dn[name]);
      };
      const refused = function (r) {
        return r.status === HttpStatus.FORBIDDEN && r.json.detail === REFUSED &&
          r.text.indexOf('STS-') < 0;
      };
      const entry = function (name) {
        const held = ldap.readPerson(dn[name]) || ldap.readGroupEntry(dn[name]);
        return JSON.stringify(held && held.attributes);
      };
      const patch = function (at, value) {
        return { schemas: [MESSAGE + 'PatchOp'], Operations: [{
          op: 'replace', path: at, value: value }] };
      };
      const user = function (name, more) {
        return Object.assign({ schemas: [SCHEMA + 'User'],
          userName: 'aaf-' + name }, more || {});
      };
      const bulk = function (method, at, data) {
        return { schemas: [MESSAGE + 'BulkRequest'], Operations: [
          { method: method, path: at, bulkId: 'one', data: data }] };
      };
      const inBulk = function (r) {
        const one = (r.json.Operations || [])[0] || {};
        return one.status === '403' &&
          JSON.stringify(one.response || '').indexOf(REFUSED) >= 0;
      };

      // A. A USER
      for (const name of ['owner', 'deputy', 'sponsor', 'operator',
        'member', 'nested']) {
        const at = '/Users/' + idOf(name);
        const agent = ['member', 'nested'].indexOf(name) < 0 ? first : second;
        const before = entry(name);
        const answers = {
          PUT: await agent('PUT', at, user(name, { title: 'Mine' })),
          PATCH: await agent('PATCH', at, patch('title', 'Mine')),
          disable: await agent('PATCH', at, patch('active', false)),
          rename: await agent('PATCH', at, patch('userName', 'aaf-mine')),
          DELETE: await agent('DELETE', at)
        };
        Object.keys(answers).forEach(function (verb) {
          note(refused(answers[verb]), 'A1. the agent does not ' + verb +
            ' its ' + name, answers[verb].status + answers[verb].text);
        });
        note(inBulk(await agent('POST', '/Bulk', bulk('PATCH', at,
          patch('title', 'Mine')))) &&
          inBulk(await agent('POST', '/Bulk', bulk('DELETE', at))),
        'A2. nor in a Bulk: ' + name);
        note(entry(name) === before, 'A3. nothing changed: ' + name,
          entry(name));
      }
      const agent = second;
      const theirs = '/Users/' + idOf('other');
      const put = await agent('PATCH', theirs, patch('title', 'Theirs'));
      note(put.status === HttpStatus.OK && entry('other').indexOf('Theirs') > 0,
        'A4. it writes another person', put.status + put.text);
      const added = await agent('POST', '/Users', user('new'));
      const gone = await agent('DELETE', '/Users/' + added.json.id);
      note(added.status === HttpStatus.CREATED &&
        gone.status === HttpStatus.NO_CONTENT,
        'A5. and creates and deletes one', added.text + gone.status);
      const own = await person('PATCH', '/Users/' + idOf('owner'),
        patch('title', 'By a person'));
      note(own.status === HttpStatus.OK &&
        entry('owner').indexOf('By a person') > 0,
        'A6. a person writes the owner', own.status + own.text);

      // B. A GROUP
      for (const name of ['answering', 'inner']) {
        const at = '/Groups/' + idOf(name);
        const before = entry(name);
        const members = [{ value: idOf('other') }];
        const answers = {
          PUT: await agent('PUT', at, { schemas: [SCHEMA + 'Group'],
            displayName: 'aaf-' + name, members: members }),
          PATCH: await agent('PATCH', at, { schemas: [MESSAGE + 'PatchOp'],
            Operations: [{ op: 'add', path: 'members', value: members }] }),
          rename: await agent('PATCH', at, patch('displayName', 'aaf-mine')),
          DELETE: await agent('DELETE', at)
        };
        Object.keys(answers).forEach(function (verb) {
          note(refused(answers[verb]), 'B1. the agent does not ' + verb +
            ' the group ' + name, answers[verb].status + answers[verb].text);
        });
        note(inBulk(await agent('POST', '/Bulk', bulk('DELETE', at))) &&
          entry(name) === before,
        'B2. nor in a Bulk, and nothing changed: ' + name, entry(name));
      }
      const plain = await agent('PATCH', '/Groups/' + idOf('ordinary'),
        patch('externalId', 'theirs'));
      const dropped = await agent('DELETE', '/Groups/' + idOf('emptied'));
      note((plain.status === HttpStatus.OK ||
        plain.status === HttpStatus.NO_CONTENT) &&
        dropped.status === HttpStatus.NO_CONTENT,
      'B3. it writes and deletes another group', plain.status + plain.text +
        dropped.status + dropped.text);

      // C. WHAT DECIDES
      const ask = function (name, act, kind) {
        const answer = stewards.refusal({ actor: {
          name: kind ? groupId : id, sub: '',
          clientId: '', realm: 'default', parties: [] }, dn: dn[name],
        act: act || 'update',
        kind: kind || 'directory-person', door: 'scim' });
        return answer ? errorCodes.codeOf(answer) : 'Permit';
      };
      note(ask('owner', 'create') === 'STS-AGENT-0680' &&
        ask('answering', 'create', 'directory-group') === 'STS-AGENT-0680' &&
        ask('other', 'create') === 'Permit',
      'C1. nor does it create an entry under such a name',
      ask('owner', 'create') + ask('other', 'create'));
      note(ask('operator') === 'STS-AGENT-0680' && agents.act('update', {
        id: id, operators: [] }, 'the-admin').ok === true &&
        ask('operator') === 'Permit' &&
        (await first('PATCH', '/Users/' + idOf('operator'),
          patch('title', 'Free'))).status === HttpStatus.OK,
      'C2. one who is its operator no more is another person');
      const policy = function (options) {
        const built = templates.build('access-control', {},
          { name: 'access-control' });
        return store.write('access-control',
          xacmlXml.writePolicy(built.policy), options).ok === true;
      };
      const off = policy({ enabled: false });
      const none = await agent('PATCH', theirs, patch('title', 'No policy'));
      note(off && ask('other') === 'STS-AGENT-0518' &&
        none.status === HttpStatus.FORBIDDEN &&
        entry('other').indexOf('No policy') < 0,
      'C3. with no policy to say Permit it writes nobody',
      off + ask('other') + none.status);
      const still = await person('PATCH', theirs, patch('title', 'Person'));
      note(still.status === HttpStatus.OK,
        'C4. which is not asked about a person',
        still.status + still.text);
      store.remove('access-control');
      note(ask('other') === 'Permit' && ask('owner') === 'STS-AGENT-0680',
        'C5. and the built-in policy answers as before');

      // D. WHAT CANNOT BE READ, AND WHO ASKS
      const over = function (part, functions) {
        const deps = stewards.AgentStewards.defaultDeps();
        const real = deps[part]();
        deps[part] = function () {
          return Object.assign({}, real, functions);
        };
        const answer = new stewards.AgentStewards(deps).refusal({
          actor: { name: id, sub: '', clientId: '', realm: 'default',
            parties: [] },
          dn: dn.other, act: 'update', kind: 'directory-person',
          door: 'scim' });
        return answer ? errorCodes.codeOf(answer) : 'Permit';
      };
      const fail = function () {
        throw new Error('unreadable');
      };
      const nobody = function () {
        return null;
      };
      const seen = [over('directory', {}), over('directory', {
        groupsOfUser: fail }), over('agents', { actorIsAgent: fail }),
      over('agents', { one: nobody }), over('agents', { stewards: nobody }),
      over('agents', { agentsOf: function () {
        return [];
      } })];
      note(seen.join() === 'Permit' + ',STS-AGENT-0519'.repeat(4) +
        ',STS-AGENT-0875',
        'D1. a register or a directory that cannot be read is a fault, and ' +
        'an agent the register does not know which a refusal',
        seen.join());
      const party = function (parties, sub) {
        const answer = stewards.refusal({ actor: { name: 'aaf-spare',
          sub: sub || '', clientId: '', realm: 'default',
          parties: parties }, dn: dn.owner,
        act: 'update', kind: 'directory-person', door: 'scim' });
        return answer ? errorCodes.codeOf(answer) : 'Permit';
      };
      const third = agents.act('create', { owner: dn.other,
        sponsor: dn.sponsor, purpose: 'another' }, 'the-admin').agent.id;
      note(party([]) === 'Permit' &&
        party(['urn:uuid:' + id]) === 'STS-AGENT-0680' &&
        party([], 'urn:uuid:' + id) === 'STS-AGENT-0680' &&
        party(['urn:uuid:' + third]) === 'Permit' &&
        party(['urn:uuid:' + third, 'urn:uuid:' + id]) === 'STS-AGENT-0680',
      'D2. every agent the token names counts, and no other');

      // E. THE MANAGEMENT API: which entry each of its writes names
      const role = String(config.value('admin.writeGroup'));
      if (!ldap.readGroupEntry(ldap.groupDnFor(role))) {
        ldap.createGroup(role, { members: [] });
      }
      const roster = agents.act('create', { owner: ldap.groupDnFor(role),
        sponsor: dn.sponsor, purpose: 'a role\'s' }, 'the-admin');
      const { AdminApi } = require(ROOT + '/mgmt-api/admin_api');
      const api = new AdminApi(AdminApi.defaultDeps());
      const at = function (path, body, name) {
        const answer = api.stewardRefusalOf({ body: JSON.stringify(body),
          headers: { 'content-type': 'application/json' } }, path,
        { name: name || roster.agent.id, kind: 'person', sub: '',
          clientId: '', realm: 'default' }, {});
        return answer ? errorCodes.codeOf(answer) : 'Permit';
      };
      const ldif = function (name) {
        return 'dn: ' + dn[name] + '\nobjectClass: inetOrgPerson\nuid: aaf-' +
          name + '\ncn: x\nsn: x\n';
      };
      [['/users/disable', { user: 'aaf-owner' }],
        ['/users/delete', { username: 'aaf-sponsor' }],
        ['/users/set-attribute', { user: dn.nested }],
        ['/users/create', { username: 'aaf-owner' }],
        ['/users/import-ldif', { ldif: ldif('owner') }],
        ['/users/import-ldif', { file: { text: ldif('owner') } }],
        ['/mfa/disable-mfa', { user: 'aaf-owner' }],
        ['/groups/add-member', { group: 'aaf-inner', member: 'aaf-other' }],
        ['/groups/remove-member', { group: dn.answering }],
        ['/groups/create', { displayName: 'aaf-answering' }],
        ['/rbac/grant', { username: 'aaf-other', role: 'write' },
          roster.agent.id]
      ].forEach(function (row) {
        const by = row[2] || (/aaf-(owner|sponsor)/.test(
          JSON.stringify(row[1])) ? id : groupId);
        note(at(row[0], row[1], by) === 'STS-AGENT-0680', 'E1. refused: ' +
          row[0] + ' ' + JSON.stringify(row[1]).slice(0, 60),
        at(row[0], row[1], by));
        note(at(row[0], row[1], 'aaf-spare') === 'Permit',
          'E2. and not to a person');
      });
      note(roster.ok === true && at('/users/disable', { user: 'aaf-other' })
        === 'Permit' && at('/users/import-ldif', { ldif: ldif('other') }) ===
        'Permit' && at('/groups/add-member', { group: 'aaf-ordinary' }) ===
        'Permit' &&
        at('/applications/create', { user: 'aaf-owner' }) === 'Permit',
      'E3. another person, group or application is written');
      note(at('/rbac/grant', { username: 'aaf-other', role: 'read' }) ===
        'STS-AGENT-0686', 'E4. who administers is not its to say, whoever ' +
        'answers for it (`tests/agent_limits.js`)');
    });
    finish();
  })().catch(function (e) {
    note(false, 'the child ran', e && e.stack);
    finish();
  });
}

function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aaf-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { AAF_ROOT: ROOT, AAF_OUT: out });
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
  t.check(findings.length >= 60, 'every row ran', findings.length);
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_answers_for',
  describe: 'an agent does not write the people and groups that are its ' +
    'owner, sponsor or operator, over SCIM (#3028)',
  run: run
};
