// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_own_client.js
//
// ===========================================================================
// AN AGENT CHANGES NEITHER WHO APPROVES FOR IT NOR ITS OWN CLIENT (#3028,
// rcbj 2026-12-23). `tests/agent_answers_for.js` is about its owner, deputy,
// sponsor and operators; this is about the rest.
//
//   A. whoever may approve, on each delegation it acts on, and who lifts a
//      hold on its host; each is another person once the fact is gone
//   B. an application: its owner, its own client, a client of the agent
//      above it; and what the policy alone decides
//   C. what cannot be read is refused
//   D. the management API's gate, for every resource that names one
//   E. the directory's own question, under an act no route rule names
//   F. the registration endpoint, over HTTP (RFC 7592)
//
// The service runs in a child process. `tests/protocol/
// sts_agent_own_client.js` asks with real tokens.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'agent_own_client',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.AOC_ROOT;
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: detail === undefined ? '' : String(detail).slice(0, 900) });
  };
  const finish = function () {
    require('fs').writeFileSync(process.env.AOC_OUT,
      JSON.stringify({ findings: findings }));
    process.exit(0);
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const HttpStatus = require(ROOT + '/common/http_status');
    const realms = require(ROOT + '/common/realms');
    const agents = require(ROOT + '/common/agents');
    const applications = require(ROOT + '/common/applications');
    const delegations = require(ROOT + '/common/agent_delegations');
    const hosts = require(ROOT + '/common/agent_hosts');
    const stewards = require(ROOT + '/common/agent_stewards');
    const errorCodes = require(ROOT + '/common/error_codes');
    const ProtectedFields = require(ROOT + '/common/protected_fields');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const store = require(ROOT + '/xacml/xacml_store');
    const templates = require(ROOT + '/xacml/xacml_templates');
    const xacmlXml = require(ROOT + '/xacml/xacml_xml');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const ANSWERS = 'STS-AGENT-0680';
    const OWN = 'STS-AGENT-0681';
    const ABOVE = 'STS-AGENT-0682';

    await realms.run(realms.DEFAULT_REALM, async function () {
      const dn = {};
      ['owner', 'sponsor', 'giver', 'backup', 'nested', 'asker', 'lifter',
        'keeper', 'other', 'late'].forEach(function (one) {
        ldap.createUser('aoc-' + one, { invent: false });
        dn[one] = ldap.existingUserEntry('aoc-' + one).dn;
      });
      const group = function (name, members) {
        const made = ldap.createGroup('aoc-' + name, { members: members });
        dn[name] = ldap.groupDnFor('aoc-' + name);
        return made.ok === true;
      };
      const client = function (name) {
        const made = applications.createApplication({
          identifier: 'aoc-' + name, kind: 'oauth2-client',
          protocols: ['oauth2'], fields: {
            oauthClientId: ['aoc-' + name + '-id'] } });
        const at = ldap.applicationsNamed('aoc-' + name)[0];
        dn[name] = at.dn;
        return made.ok === true;
      };
      const agent = function (purpose, more) {
        const made = agents.act('create', Object.assign({ owner: dn.owner,
          sponsor: dn.sponsor, purpose: purpose }, more), 'the-admin');
        const id = made.agent && made.agent.id;
        // Only an active agent delegates.
        agents.act('activate', { id: id }, 'the-admin');
        return id;
      };
      const bind = function (id, name) {
        return agents.act('issueCredential', { id: id, kind: 'oauth-client',
          ref: 'aoc-' + name + '-id' }, 'the-admin').ok === true;
      };
      const grant = function (from, to, more) {
        const made = delegations.grant(Object.assign({ delegator: from,
          delegate: to, scopes: ['a.read'], heldScopes: ['a.read'],
          audiences: ['https://a.example'], operations: ['read'],
          sponsor: dn.sponsor, expiresAt: '2099-01-01T00:00:00Z' }, more));
        note(made.ok === true, '0. precondition: a delegation',
          JSON.stringify(made));
        return made.relationship && made.relationship.id;
      };
      const ready = group('inner', [dn.nested]) &&
        group('approving', [dn.backup, ldap.groupDnFor('aoc-inner')]) &&
        group('plain', [dn.other]) &&
        ['mine', 'above', 'owning', 'free'].every(client);
      const upper = agent('above another');
      const lower = agent('below another');
      const owned = agent('an application\'s', { owner: dn.owning });
      const bound = bind(lower, 'mine') && bind(upper, 'above');
      const first = grant(dn.giver, 'urn:uuid:' + upper, { depth: 2,
        sponsor: dn.asker, delegates: ['urn:uuid:' + lower],
        backupApproverGroup: dn.approving });
      const below = grant('urn:uuid:' + upper, 'urn:uuid:' + lower,
        { parent: first });
      const late = grant(dn.late, 'urn:uuid:' + lower);
      const host = hosts.create({ dn: 'uid=the-admin,ou=users,dc=example,' +
        'dc=com', administrator: true }, { displayName: 'aoc',
        owners: [dn.keeper], operators: [dn.lifter],
        clientId: 'aoc-mine-id' });
      note(ready && upper && lower && owned && bound && host.ok === true,
        '0. precondition: the entries', JSON.stringify([ready, bound, host]));

      const actorOf = function (id, clientId) {
        return { name: id, sub: '', clientId: clientId || '',
          realm: 'default', parties: [] };
      };
      const said = function (answer) {
        return answer ? errorCodes.codeOf(answer) : 'Permit';
      };
      const entry = function (id, name) {
        return said(stewards.refusal({ actor: actorOf(id), dn: dn[name],
          act: 'update', door: 'scim', kind: /ou=groups/.test(dn[name]) ?
            'directory-group' : 'directory-person' }));
      };
      const application = function (id, name, act, clientId) {
        return said(stewards.applicationRefusal({ door: 'admin-api',
          actor: actorOf(id, clientId), name: name, act: act || 'update' }));
      };

      // A. WHO APPROVES, AND WHO LIFTS
      [['giver', 'the person the chain begins with'],
        ['asker', 'the sponsor of its first delegation'],
        ['approving', 'the backup approver group'],
        ['backup', 'a member of it'], ['inner', 'a group nested in it'],
        ['nested', 'a member of that one'],
        ['late', 'the person of another delegation'],
        ['keeper', 'an owner of its host'],
        ['lifter', 'an operator of its host']].forEach(function (row) {
        note(entry(lower, row[0]) === ANSWERS, 'A1. ' + row[1],
          entry(lower, row[0]));
      });
      note(entry(upper, 'approving') === ANSWERS &&
        entry(upper, 'late') === 'Permit' &&
        entry(upper, 'keeper') === 'Permit' &&
        entry(lower, 'other') === 'Permit' &&
        entry(lower, 'plain') === 'Permit' &&
        entry(owned, 'giver') === 'Permit' &&
        entry('aoc-other', 'giver') === 'Permit',
      'A2. and nobody else: another agent\'s, another person, a person');
      delegations.revoke(late, { actor: 'the-admin' });
      note(entry(lower, 'late') === 'Permit',
        'A3. who delegated is another person once it is revoked',
        entry(lower, 'late'));
      delegations.suspend(below, { actor: 'the-admin' });
      note(entry(lower, 'backup') === ANSWERS,
        'A4. and not while it is suspended', entry(lower, 'backup'));

      // B. AN APPLICATION
      note(application(owned, 'aoc-owning') === ANSWERS &&
        application(owned, 'aoc-owning', 'delete') === ANSWERS &&
        application(lower, 'aoc-owning') === 'Permit',
      'B1. the application that owns it', application(owned, 'aoc-owning'));
      note(application(lower, 'aoc-mine') === OWN &&
        application(lower, 'aoc-mine-id') === OWN &&
        application(lower, dn.mine) === OWN &&
        application(lower, 'aoc-mine', 'delete') === OWN &&
        application(upper, 'aoc-mine') === 'Permit',
      'B2. its own client, by identifier, client id and DN',
      application(lower, 'aoc-mine'));
      note(application(lower, 'aoc-above') === ABOVE,
        'B3. the client of the agent above it',
        application(lower, 'aoc-above'));
      note(application(owned, 'aoc-free', 'update', 'aoc-free-id') === OWN,
        'B4. the client its token was issued to');
      note(application(lower, 'aoc-free') === 'Permit' &&
        application(lower, 'aoc-new', 'create') === 'Permit' &&
        application('aoc-other', 'aoc-mine') === 'Permit',
      'B5. another application, and not asked about a person');
      const policy = function (parameters, options) {
        const built = templates.build('access-control', parameters,
          { name: 'access-control' });
        return store.write('access-control',
          xacmlXml.writePolicy(built.policy), options).ok === true;
      };
      const off = policy({}, { enabled: false });
      note(off && application(lower, 'aoc-free') === 'STS-AGENT-0518' &&
        application('aoc-other', 'aoc-free') === 'Permit',
      'B6. with no policy to say Permit it writes no application',
      application(lower, 'aoc-free'));
      const no = policy({ permitAgentAdministration: 'no' });
      note(no && application(lower, 'aoc-free') !== 'Permit',
        'B7. nor with a policy that permits none',
        application(lower, 'aoc-free'));
      store.remove('access-control');
      note(application(lower, 'aoc-free') === 'Permit',
        'B8. and the built-in policy answers as before');

      // C. WHAT CANNOT BE READ
      const over = function (part, functions) {
        const deps = stewards.AgentStewards.defaultDeps();
        const real = deps[part]();
        deps[part] = function () {
          return Object.assign({}, real, functions);
        };
        return said(new stewards.AgentStewards(deps).refusal({
          actor: actorOf(lower), dn: dn.other, act: 'update',
          kind: 'directory-person', door: 'scim' }));
      };
      const fail = function () {
        throw new Error('unreadable');
      };
      const refuses = function () {
        return { ok: false, errors: ['unreadable'] };
      };
      const seen = [over('delegations', {}),
        over('delegations', { delegatorsOf: refuses }),
        over('delegations', { chainOf: refuses }),
        over('hosts', { hostsOfClient: fail }),
        over('hosts', { stewards: function () {
          return null;
        } }),
        over('agents', { Agents: { bundle: function () {
          return null;
        } } })];
      note(seen.join() === 'Permit' + ',STS-AGENT-0519'.repeat(5),
        'C1. a delegation, a host or a credential nobody can read',
        seen.join());

      // D. THE MANAGEMENT API'S GATE
      const { AdminApi } = require(ROOT + '/mgmt-api/admin_api');
      const api = new AdminApi(AdminApi.defaultDeps());
      const at = function (route, body, id) {
        return said(api.stewardRefusalOf({ body: JSON.stringify(body),
          headers: { 'content-type': 'application/json' } }, route,
        { name: id || lower, kind: 'person', sub: '', clientId: '',
          realm: 'default' }, {}));
      };
      const mine = 'aoc-mine';
      [['/applications/set', { application: mine }],
        ['/applications/forget', { application: mine }],
        ['/applications/rotate-secret', { application: mine }],
        ['/applications/create', { identifier: mine }],
        ['/saml2/upload-metadata', { application: mine }],
        ['/saml11/register', { application: mine }],
        ['/wsfed/upload-metadata', { application: mine }],
        ['/uma/enable-resource-server', { application: mine }],
        ['/permissions/grant-permission', { client: mine }],
        ['/permissions/define-permission', { resource: mine }],
        ['/roles/add-member', { role: 'R', kind: 'application',
          member: mine }],
        ['/roles/add-conferring-client', { role: 'R', client: mine }],
        ['/roles/delete-role', { role: 'R@' + mine }],
        ['/roles/create-role', { role: 'R', application: mine }],
        ['/kerberos/principals/create-service', { application: mine }],
        ['/xacml/issue-pep-credential', { application: mine }],
        ['/scim/clients/issue-certificate', { id: dn.mine }],
        ['/secret-destinations/update-destination', { id: mine }],
        ['/est/issue-server-key', { kind: 'application',
          identifier: mine }],
        ['/acme/create-eab', { kind: 'application', identifier: mine }],
        ['/scep/create-challenge', { kind: 'application',
          identifier: mine }],
        ['/pki/issue', { identifier: mine }],
        ['/ownership/set-protected', { kind: 'application', name: mine }],
        ['/ownership/set-protected', { kind: 'role', name: 'R@' + mine }]
      ].forEach(function (row) {
        note(at(row[0], row[1]) === OWN && at(row[0], row[1], 'aoc-other') ===
          'Permit', 'D1. its own client: ' + row[0], at(row[0], row[1]));
        const free = JSON.parse(JSON.stringify(row[1])
          .replace(/aoc-mine/g, 'aoc-free'));
        // Everything under /xacml is a policy's, and these two are what this
        // service trusts (`tests/agent_limits.js`).
        note(at(row[0], free) === (/^\/xacml/.test(row[0]) ?
          'STS-AGENT-0684' : (/^\/(kerberos|secret-)/.test(row[0]) ?
            'STS-AGENT-0690' : 'Permit')), 'D2. and not another: ' + row[0],
        at(row[0], free));
      });
      [['/est/issue-server-key', { kind: 'person',
        identifier: 'aoc-backup' }],
      ['/pki/issue', { target: 'person', identifier: 'aoc-backup' }],
      ['/hardware-tokens/issue-ssh', { username: 'aoc-backup' }],
      ['/openpgp/register', { user: 'aoc-backup' }],
      ['/kerberos/principals/reset-person-keytab',
        { username: 'aoc-backup' }],
      ['/ownership/set-protected', { kind: 'group', name: 'aoc-inner' }],
      ['/groups/add-member', { group: 'aoc-approving' }],
      ['/users/reset-password', { user: 'aoc-giver' }]
      ].forEach(function (row) {
        note(at(row[0], row[1]) === ANSWERS && at(row[0], row[1],
          'aoc-other') === 'Permit', 'D3. an approver: ' + row[0],
        at(row[0], row[1]));
      });
      note(at('/roles/add-member', { role: 'R', kind: 'user',
        member: mine }) === 'Permit' &&
        at('/config/set', { key: 'x', application: mine }) === 'Permit',
      'D4. what names no application is not asked about one');

      // E. THE DIRECTORY'S OWN QUESTION
      const asAgent = function (id, run) {
        const principal = { door: 'admin-api', who: id,
          holdsAdminWrite: function () {
            return true;
          },
          applicationRefusal: stewards.applicationGuard(actorOf(id),
            'admin-api') };
        const out = ProtectedFields.as(principal, run);
        const refused = principal.refused && principal.refused.answer;
        return { out: out, code: refused ? errorCodes.codeOf(refused) : '' };
      };
      const describe = function (name) {
        return applications.updateApplication('aoc-' + name, {
          attribute: 'description', value: 'By an agent', mode: 'set',
          actor: 'the-agent' });
      };
      const text = function (name) {
        return JSON.stringify(ldap.applicationsNamed('aoc-' + name)) +
          JSON.stringify(applications.get('aoc-' + name));
      };
      const before = text('mine');
      const wrote = asAgent(lower, () => describe('mine'));
      note(wrote.code === OWN && wrote.out.ok !== true &&
        text('mine') === before,
      'E1. an act that writes its client is refused, and writes nothing',
      wrote.code + JSON.stringify(wrote.out));
      const gone = asAgent(lower, () =>
        applications.deleteApplication('aoc-above', {}));
      note(gone.code === ABOVE && gone.out.ok !== true &&
        !!applications.get('aoc-above'),
      'E2. so is one that deletes the client above it',
      gone.code + JSON.stringify(gone.out));
      const takes = asAgent(lower, () => applications.createApplication({
        identifier: 'aoc-double', kind: 'oauth2-client',
        protocols: ['oauth2'], fields: { oauthClientId: ['aoc-mine-id'] } }));
      note(takes.out.ok !== true && !applications.get('aoc-double'),
        'E3. nor does it make a second entry with its client id',
        takes.code + JSON.stringify(takes.out));
      const free = asAgent(lower, () => describe('free'));
      const person = asAgent('aoc-other', () => describe('mine'));
      note(free.code === '' && free.out.ok === true &&
        text('free').indexOf('By an agent') > 0 && person.code === '' &&
        person.out.ok === true && text('mine').indexOf('By an agent') > 0,
      'E4. another application is written, and a person writes this one',
      JSON.stringify([free, person]));
      const enrollment = require(ROOT + '/common/cert_enrollment');
      const names = function (id, name) {
        return asAgent(id, () => enrollment.addHostName({
          kind: 'application', id: 'aoc-' + name }, name + '.example.com',
        id));
      };
      const named = [names(lower, 'mine'), names(lower, 'free'),
        names('aoc-other', 'mine')];
      note(named[0].code === OWN && named[0].out.ok === false &&
        named[1].code === '' && named[1].out.ok === true &&
        named[2].code === '' && named[2].out.ok === true,
      'E5. nor an enrollment attribute of it', JSON.stringify(named));

      // F. THE REGISTRATION ENDPOINT
      const send = function (method, at, token, json) {
        return new Promise(function (resolve, reject) {
          const body = json ? JSON.stringify(json) : '';
          const headers = token ? { authorization: 'Bearer ' + token } : {};
          if (body) {
            headers['content-type'] = 'application/json';
            headers['content-length'] = Buffer.byteLength(body);
          }
          const req = http.request({ host: '127.0.0.1', port: port,
            path: at, method: method, headers: headers }, function (res) {
            let all = '';
            res.on('data', function (c) {
              all += c;
            });
            res.on('end', function () {
              resolve({ status: res.statusCode, text: all,
                json: all && all[0] === '{' ? JSON.parse(all) : {} });
            });
          });
          req.on('error', reject);
          req.end(body);
        });
      };
      const metadata = { client_name: 'aoc registered',
        redirect_uris: ['https://aoc.example.com/callback'] };
      const made = [await send('POST', '/oauth2/register', '', metadata),
        await send('POST', '/oauth2/register', '', metadata)];
      const registered = made[0].json;
      const free2 = made[1].json;
      const held = agents.act('issueCredential', { id: owned,
        kind: 'oauth-client', ref: registered.client_id }, 'the-admin');
      note(made[0].status === HttpStatus.CREATED && held.ok === true,
        '0. precondition: an agent holds a registered client',
        made[0].text + JSON.stringify(held));
      const changed = function (record) {
        const next = Object.assign({}, metadata, {
          client_id: record.client_id, client_name: 'aoc changed' });
        return next;
      };
      const path = function (record) {
        return '/oauth2/register/' + encodeURIComponent(record.client_id);
      };
      const act = function (method, record, json) {
        return send(method, path(record), record.registration_access_token,
                    json);
      };
      const put = await act('PUT', registered, changed(registered));
      const del = await act('DELETE', registered);
      const read = await act('GET', registered);
      note([put, del].every(function (r) {
        return r.status === HttpStatus.FORBIDDEN &&
          r.json.error === 'access_denied' && r.text.indexOf('STS-') < 0;
      }), 'F1. it neither updates nor deletes the registration', put.status +
        put.text + del.status + del.text);
      note(read.status === HttpStatus.OK &&
        read.json.client_name === metadata.client_name,
      'F2. which reads as it was', read.status + read.text);
      const others = [await act('PUT', free2, changed(free2)),
        await act('DELETE', free2)];
      note(others[0].status === HttpStatus.OK &&
        others[0].json.client_name === 'aoc changed' &&
        others[1].status === HttpStatus.NO_CONTENT,
      'F3. a client that is no agent\'s does both', others[0].status +
        others[0].text + others[1].status);
    });
    finish();
  })().catch(function (e) {
    note(false, 'the child ran', e && e.stack);
    finish();
  });
}

function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aoc-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { AOC_ROOT: ROOT, AOC_OUT: out });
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
  t.check(findings.length >= 80, 'every row ran', findings.length);
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_own_client',
  describe: 'an agent writes neither who approves for it, nor the ' +
    'application that owns it, nor its own OAuth client (#3028)',
  run: run
};
