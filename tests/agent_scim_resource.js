// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_scim_resource.js
//
// ===========================================================================
// THE SCIM AGENT RESOURCE (#3028), over HTTP in a child process.
//
//   A. off by default: nothing in discovery, 501 at /Agents and in a Bulk;
//   B. on: discovery lists the resource type and both schemas;
//   C. who may: an administrator creates; a person with SCIM access and no
//      role is refused each verb, and an agent id does not help them; the
//      owner changes and reads the one agent and lists none;
//   D. an agent's own client is refused by the register although it holds
//      ADMIN_WRITE, on itself and on its owner and sponsor, and so is a token
//      a person holds that an agent acts for;
//   E. a write is the register's act: its audit rows say SCIM, `active` moves
//      the lifecycle, a restriction is not lifted, an ended agent does not
//      come back, and a PATCH does not undo a suspension made since the read;
//   F. a PUT that says nothing of the extension keeps the expiry;
//   G. an owner is an id or an exact DN, never a name;
//   H. Bulk and the search across types ask the same;
//   I. the governance extension (section 23): off by default, each lifecycle
//      read in the draft's words, each state written as the register's act,
//      and a state it does not reach refused with nothing stored;
//   J. onwardOnly (#3676) is read, and written only by a Security
//      Administrator: marking revokes a person's direct delegation, a PUT
//      that leaves it out keeps it, a PATCH that removes it takes it off; a
//      Security Administrator with no other role changes it, and only it.
//
// The child's console output is its report, so childMain() uses nothing of
// this file and has no Entering/Leaving pair.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const log = require('bunyan').createLogger({ name: 'agent_scim_resource',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.ASR_ROOT;
  const OUT = process.env.ASR_OUT;
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: detail === undefined ? '' : String(detail).slice(0, 900) });
  };
  const finish = function () {
    require('fs').writeFileSync(OUT, JSON.stringify({ findings: findings }));
    process.exit(0);
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const HttpStatus = require(ROOT + '/common/http_status');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const agents = require(ROOT + '/common/agents');
    const applications = require(ROOT + '/common/applications');
    const roles = require(ROOT + '/common/roles');
    const errorCodes = require(ROOT + '/common/error_codes');
    const ProtectedFields = require(ROOT + '/common/protected_fields');
    const ScimAgents = require(ROOT + '/scim/scim_agents');
    const SCIMMY = require('scimmy');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const AGENT = 'urn:ietf:params:scim:schemas:core:2.0:Agent';
    const EXT = 'urn:ietf:params:scim:schemas:extension:iya-sts:2.0:Agent';
    const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
    const BULK = 'urn:ietf:params:scim:api:messages:2.0:BulkRequest';
    const SEARCH = 'urn:ietf:params:scim:api:messages:2.0:SearchRequest';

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
      const people = ['asr-admin', 'asr-owner', 'asr-sponsor', 'asr-other'];
      people.forEach(function (one) {
        ldap.createUser(one, { invent: false });
      });
      const writeGroup = String(config.value('admin.writeGroup'));
      if (!ldap.readGroupEntry(ldap.groupDnFor(writeGroup))) {
        ldap.createGroup(writeGroup, { members: [] });
      }
      ldap.addGroupMember(writeGroup, 'asr-admin', { actor: 'test' });
      const dnOf = function (name) {
        return ldap.existingUserEntry(name).dn;
      };
      const idOf = function (name) {
        return ldap.resourceIdOfDn(dnOf(name));
      };
      const admin = as('asr-admin');
      const owner = as('asr-owner');
      const other = as('asr-other');
      const register = function (id) {
        return agents.list({ agent: id }).agent;
      };
      const count = function () {
        return agents.list({}).total;
      };
      const rows = function (test) {
        return audit.list().filter(test).length;
      };
      const resource = function (over) {
        return Object.assign({ schemas: [AGENT, EXT], active: false,
          displayName: 'Tour guide', owners: [{ value: idOf('asr-owner') }] },
        over || {}, { [EXT]: Object.assign({ sponsor: idOf('asr-sponsor') },
          (over || {})[EXT] || {}) });
      };
      const patch = function (operations) {
        return { schemas: [PATCH], Operations: operations };
      };

      // A. OFF
      let r = await admin('GET', '/ResourceTypes');
      let schemas = await admin('GET', '/Schemas');
      note(r.text.indexOf('Agent') < 0 && r.json.totalResults === 2 &&
        r.json.Resources.length === 2 &&
        schemas.text.indexOf(':Agent"') < 0 &&
        schemas.json.totalResults === schemas.json.Resources.length,
      'A1. off, discovery does not name the resource', r.text);
      r = await admin('GET', '/Schemas/' + AGENT);
      const type = await admin('GET', '/ResourceTypes/Agent');
      note(r.status === HttpStatus.NOT_FOUND &&
        type.status === HttpStatus.NOT_FOUND,
        'A2. nor by name', r.status + ' ' + type.status);
      r = await admin('POST', '/Agents', resource());
      const list = await admin('GET', '/Agents');
      note(r.status === HttpStatus.NOT_IMPLEMENTED &&
        list.status === HttpStatus.NOT_IMPLEMENTED && count() === 0,
        'A3. off, /Agents is 501 to an administrator', r.text);
      r = await admin('POST', '/Bulk', { schemas: [BULK], Operations: [
        { method: 'POST', path: '/Agents', bulkId: 'a', data: resource() }]
      });
      note(r.json.Operations[0].status === '501' && count() === 0,
        'A4. and inside a Bulk', r.text);

      config.setOverride('scim.agents', 'true');
      // B. DISCOVERY
      r = await admin('GET', '/ResourceTypes/Agent');
      schemas = await admin('GET', '/Schemas/' + AGENT);
      const ext = await admin('GET', '/Schemas/' + EXT);
      const named = (schemas.json.attributes || []).map(function (one) {
        return one.name;
      }).sort().join(',');
      note(r.status === HttpStatus.OK && r.json.schema === AGENT &&
        r.json.endpoint === '/Agents' &&
        r.json.schemaExtensions[0].schema === EXT &&
        named === 'active,agentUserName,description,displayName,owners' &&
        ext.status === HttpStatus.OK,
      'B1. on, the resource type and its schemas are published',
      r.text + schemas.status + named + ext.status);

      // C. WHO MAY
      const refusedRows = rows(function (row) {
        return row.action === 'agent.administration.refused' &&
          row.errorCode === 'STS-AGENT-0670' && row.protocol === 'SCIM' &&
          row.actor === 'asr-other';
      });
      r = await other('POST', '/Agents', resource());
      note(r.status === HttpStatus.FORBIDDEN && count() === 0 &&
        r.text.indexOf('STS-') < 0,
        'C1. a caller with SCIM access and no role creates nothing',
        r.status + ' ' + r.text);
      note(rows(function (row) {
        return row.action === 'agent.administration.refused' &&
          row.errorCode === 'STS-AGENT-0670' && row.protocol === 'SCIM' &&
          row.actor === 'asr-other';
      }) === refusedRows + 1,
      'C2. and the refusal is one audit row, over SCIM');
      r = await owner('POST', '/Agents', resource());
      note(r.status === HttpStatus.FORBIDDEN && count() === 0,
        'C3. nor does somebody who names themselves its owner', r.text);
      r = await admin('POST', '/Agents', resource({ description: 'Tours',
        [EXT]: { purpose: 'guide', expiresAt: '2099-01-01T00:00:00Z',
          capabilities: ['book'] } }));
      const id = r.json.id;
      const made = register(id) || {};
      note(r.status === HttpStatus.CREATED && r.json.active === false &&
        r.json.agentUserName === id && made.lifecycle === 'pending' &&
        made.owner === dnOf('asr-owner') &&
        made.sponsor === dnOf('asr-sponsor') && made.purpose === 'guide' &&
        made.createdBy === 'asr-admin' && !!made.expiresAt &&
        /\/scim\/v2\/Agents\//.test(r.json.meta.location) &&
        /\/Users\//.test(r.json.owners[0].$ref) &&
        r.json[EXT].lifecycleState === 'pending',
      'C4. an administrator registers one, pending', r.status + r.text +
        JSON.stringify(made));
      note(rows(function (row) {
        return row.action === 'agent.lifecycle' && row.target === id &&
          row.protocol === 'SCIM' && row.actor === 'asr-admin';
      }) === 1, 'C5. with the register\'s own audit row, over SCIM');
      const verbs = [['GET', '/Agents/' + id], ['GET', '/Agents'],
        ['PUT', '/Agents/' + id, resource({ displayName: 'Taken' })],
        ['PATCH', '/Agents/' + id, patch([{ op: 'replace',
          path: 'displayName', value: 'Taken' }])],
        ['DELETE', '/Agents/' + id]];
      const answers = [];
      for (const v of verbs) {
        r = await other(v[0], v[1], v[2]);
        answers.push(r.status);
      }
      note(answers.join() === '403,403,403,403,403' &&
        register(id).displayName === 'Tour guide' &&
        register(id).lifecycle === 'pending',
      'C6. the caller with no role neither reads nor changes it',
      answers.join());
      r = await owner('GET', '/Agents/' + id);
      const ownerList = await owner('GET', '/Agents');
      note(r.status === HttpStatus.OK && r.json.id === id &&
        ownerList.status === HttpStatus.FORBIDDEN,
        'C7. its owner reads it and lists none',
        r.status + ' ' + ownerList.status);
      r = await owner('PATCH', '/Agents/' + id, patch([{ op: 'replace',
        path: 'active', value: true }]));
      note(r.status === HttpStatus.OK && r.json.active === true &&
        register(id).lifecycle === 'active',
      'C8. and activates it', r.status + r.text);

      // THE PDP DECIDES: only the realm's access policy changes here.
      const store = require(ROOT + '/xacml/xacml_store');
      const templates = require(ROOT + '/xacml/xacml_templates');
      const xacmlXml = require(ROOT + '/xacml/xacml_xml');
      const policy = function (answers, options) {
        const built = templates.build('access-control', answers,
          { name: 'access-control' });
        return store.write('access-control',
          xacmlXml.writePolicy(built.policy), options).ok === true;
      };
      const rename = patch([{ op: 'replace', path: 'displayName',
        value: 'Against the policy' }]);
      const policies = [policy({ ownerAgentActions: 'read, suspend' })];
      const narrowed = [(await owner('PATCH', '/Agents/' + id, rename)).status,
        (await owner('GET', '/Agents/' + id)).status,
        (await admin('GET', '/Agents/' + id)).status];
      policies.push(policy({ ownerAgentActions: 'suspend' }));
      narrowed.push((await owner('GET', '/Agents/' + id)).status);
      note(policies.join() === 'true,true' &&
        narrowed.join() === '403,200,200,403' &&
        register(id).displayName === 'Tour guide',
      'C10. what the policy takes from owners an owner cannot do',
      policies.join() + narrowed.join());
      policies.push(policy({}, { enabled: false }));
      const open = [(await admin('GET', '/Agents')).status];
      for (const v of verbs.slice(2)) {
        open.push((await admin(v[0], v[1], v[2])).status);
        open.push((await other(v[0], v[1], v[2])).status);
      }
      open.push((await admin('POST', '/Agents', resource())).status);
      store.remove('access-control');
      config.setOverride('xacml.enforceAccess', 'false');
      open.push((await other('PATCH', '/Agents/' + id, rename)).status);
      config.setOverride('xacml.enforceAccess', 'true');
      note(policies[2] === true && open.every(function (one) {
        return one === 403;
      }) && count() === 1 && register(id).displayName === 'Tour guide' &&
        register(id).lifecycle === 'active' &&
        (await admin('GET', '/Agents/' + id)).status === HttpStatus.OK,
      'C11. with no policy to say Permit nobody is let in', open.join());

      // An agent whose id begins this one's: exact, not a prefix.
      r = await owner('GET', '/Agents/' + id.slice(0, 20));
      note(r.status === HttpStatus.FORBIDDEN,
        'C9. a part of the id is not the agent',
        r.status);

      // D. THE AGENT ITSELF, holding ADMIN_WRITE.
      const client = 'asr-client';
      applications.createApplication({ identifier: client });
      applications.createApplication({ identifier: 'asr-provisioner' });
      agents.act('issueCredential', { id: id, kind: 'oauth-client',
        ref: client }, 'the-admin');
      const wrote = roles.write('ADMIN_WRITE', Object.assign({},
        roles.read('ADMIN_WRITE'),
        { applications: [client, 'asr-provisioner'] }));
      note(wrote.ok, 'D0. precondition: both applications hold ADMIN_WRITE',
        JSON.stringify(wrote));
      const door = new ScimAgents(ScimAgents.defaultDeps(SCIMMY.default ||
        SCIMMY));
      const scim = require(ROOT + '/scim/scim');
      const instance = new scim.Scim(scim.Scim.defaultDeps());
      const actAs = function (auth, body, target) {
        const req = { method: 'PUT', headers: {},
          get: function () {
            return '';
          }, scimAuth: Object.assign({ ok: true }, auth) };
        return ProtectedFields.as(instance.writePrincipal(req), function () {
          try {
            door.ingress({ id: target }, body, { req: req }, {
              base: function () {
                return 'https://h/scim/v2';
              } });
            return '';
          } catch (e) {
            return errorCodes.codeOf(e) || String(e && e.stack);
          }
        });
      };
      const asClient = { principal: client, isClient: true, clientId: client,
        sub: 'urn:sts:client:' + client };
      const plain = Object.assign({}, asClient, { principal:
        'asr-provisioner', clientId: 'asr-provisioner',
      sub: 'urn:sts:client:asr-provisioner' });
      const statuses = ['STS-AGENT-0519', 'STS-AGENT-0875'].map((code) =>
        String(door.actRefusal(code, 'x').status));
      note(statuses.join() === '500,403', 'D0. a register that cannot say ' +
        'who asks is a fault, and a caller who cannot be decided refused',
      statuses.join());
      const body = function (over) {
        const out = Object.assign({ active: true, displayName: 'Tour guide',
          owners: [{ value: idOf('asr-owner') }] }, over || {});
        out.description = 'Tours';
        return out;
      };
      const before = JSON.stringify(register(id));
      note(actAs(asClient, body({ displayName: 'Mine' }), id) ===
        'STS-AGENT-0004', 'D1. an agent\'s client does not change it',
      actAs(asClient, body({ displayName: 'Mine' }), id));
      note(actAs(asClient, body({ owners: [{ value: idOf('asr-other') }] }),
        id) === 'STS-AGENT-0004' &&
        actAs(asClient, body({ [EXT]: { sponsor: idOf('asr-other') } }),
          id) === 'STS-AGENT-0004',
      'D2. nor its own owner or sponsor');
      note(actAs({ principal: 'asr-admin', sub: 'x', clientId: 'y',
        claims: { iss: 'i', sts_agent: 'urn:uuid:' + id } },
      body({ displayName: 'Mine' }), id) === 'STS-AGENT-0004',
      'D3. nor does an administrator\'s token that the agent acts for');
      note(actAs({ principal: client, isClient: true },
        body({ displayName: 'Mine' }), id) === 'STS-AGENT-0004' &&
        actAs({ principal: 'asr-admin', sub: 'x', clientId: client },
          body({ displayName: 'Mine' }), id) === 'STS-AGENT-0004',
      'D6. nor its client by another credential, nor an administrator\'s ' +
        'token issued to it');
      note(JSON.stringify(register(id)) === before, 'D4. nothing changed');
      note(actAs(plain, body({ displayName: 'Provisioned' }), id) === '' &&
        register(id).displayName === 'Provisioned',
      'D5. an ordinary application holding ADMIN_WRITE does',
      register(id).displayName);

      // E. THE LIFECYCLE
      agents.act('restrict', { id: id }, 'the-admin');
      r = await admin('GET', '/Agents/' + id);
      const back = r.json;
      r = await admin('PUT', '/Agents/' + id, back);
      note(back.active === true && r.status === HttpStatus.OK &&
        register(id).lifecycle === 'restricted',
      'E1. writing back what was read does not lift a restriction',
      r.status + r.text);
      agents.act('unrestrict', { id: id }, 'the-admin');
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'replace',
        value: { active: false } }]));
      note(r.status === HttpStatus.OK && r.json.active === false &&
        register(id).lifecycle === 'suspended', 'E2. active false suspends',
      r.status + r.text);
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'replace',
        path: 'displayName', value: 'Renamed' }]));
      note(r.status === HttpStatus.OK &&
        register(id).lifecycle === 'suspended' &&
        register(id).displayName === 'Renamed',
      'E3. a PATCH of the name leaves it suspended', r.status + r.text);
      agents.act('resume', { id: id }, 'the-admin');
      const stale = { id: id };
      const req = { method: 'PATCH', headers: {}, get: function () {
        return '';
      }, scimAuth: Object.assign({ ok: true }, plain) };
      const shape = { base: function () {
        return 'https://h/scim/v2';
      } };
      ProtectedFields.as(instance.writePrincipal(req), function () {
        door.egress(stale, { req: req }, shape);
        agents.act('suspend', { id: id }, 'the-admin');
        door.ingress(stale, body({ displayName: 'Later',
          [EXT]: { sponsor: idOf('asr-sponsor'), purpose: 'guide',
            expiresAt: '2099-01-01T00:00:00Z', capabilities: ['book'] } }),
        { req: req }, shape);
      });
      note(register(id).lifecycle === 'suspended' &&
        register(id).displayName === 'Later',
      'E4. a PATCH read before a suspension does not undo it',
      register(id).lifecycle);
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'replace',
        path: 'active', value: true }]));
      note(r.status === HttpStatus.OK && register(id).lifecycle === 'active',
        'E5. active true resumes it', r.status + r.text);

      // F. A PUT THAT DOES NOT SAY
      r = await admin('PUT', '/Agents/' + id, { schemas: [AGENT],
        active: true, displayName: 'Core only',
        owners: [{ value: idOf('asr-owner') }] });
      const kept = register(id);
      note(r.status === HttpStatus.OK && kept.displayName === 'Core only' &&
        !kept.description && kept.expiresAt && kept.purpose === 'guide' &&
        kept.sponsor === dnOf('asr-sponsor'),
      'F1. a PUT of the core schema keeps the expiry and the sponsor',
      r.status + JSON.stringify(kept));
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'remove',
        path: EXT + ':purpose' }]));
      note(r.status === HttpStatus.OK && !register(id).purpose &&
        !!register(id).expiresAt, 'F2. a PATCH removes one member',
      r.status + r.text);

      // G. AN OWNER IS EXACT
      const wrong = [];
      for (const value of ['asr-other', 'uid=asr-other',
        dnOf('asr-other') + ',dc=more', 'uid=asr-oth' +
          dnOf('asr-other').slice('uid=asr-other'.length),
        '11111111-1111-4111-8111-111111111111']) {
        r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'replace',
          path: 'owners', value: [{ value: value }] }]));
        wrong.push(/must be the id of/.test(r.text) ? r.status : r.text);
      }
      note(wrong.join() === '400,400,400,400,400' &&
        register(id).owner === dnOf('asr-owner'),
      'G1. a name, a part of a DN and an unknown id are no owner',
      wrong.join());
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'add',
        path: 'owners', value: [{ value: idOf('asr-other') }] }]));
      note(r.status === HttpStatus.BAD_REQUEST &&
        register(id).owner === dnOf('asr-owner'),
        'G2. a second owner is refused', r.status + r.text);
      const agentDn = register(id).dn;
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'replace',
        path: 'owners', value: [{ value: agentDn }] }]));
      note(r.status === HttpStatus.FORBIDDEN &&
        register(id).owner === dnOf('asr-owner'),
        'G3. an agent does not own an agent', r.status + r.text);
      r = await admin('PATCH', '/Agents/' + id, patch([{ op: 'replace',
        path: 'owners', value: [{ value: idOf('asr-other') }] }]));
      note(r.status === HttpStatus.OK &&
        register(id).owner === dnOf('asr-other'),
        'G4. another person\'s id is', r.status + r.text);
      r = await owner('GET', '/Agents/' + id);
      note(r.status === HttpStatus.FORBIDDEN,
        'G5. and the former owner no longer reads it',
        r.status);

      // H. BULK AND SEARCH
      r = await other('POST', '/Bulk', { schemas: [BULK], Operations: [
        { method: 'POST', path: '/Agents', bulkId: 'a', data: resource() },
        { method: 'DELETE', path: '/Agents/' + id }] });
      note(r.json.Operations.length === 1 ? false :
        r.json.Operations.every(function (one) {
          // asr-other owns it now, so only the create is refused.
          return one.method === 'POST' ? one.status === '403'
            : one.status === '204';
        }) && register(id).lifecycle === 'terminated',
      'H1. a Bulk asks each operation the same question', r.text);
      r = await admin('GET', '/Agents/' + id);
      const again = await admin('DELETE', '/Agents/' + id);
      note(r.status === HttpStatus.NOT_FOUND &&
        again.status === HttpStatus.NOT_FOUND,
        'H2. a deleted agent is not found', r.status + ' ' + again.status);
      r = await admin('POST', '/Agents', resource({ active: true,
        displayName: 'Second' }));
      const second = r.json.id;
      note(r.status === HttpStatus.CREATED && r.json.active === true &&
        register(second).lifecycle === 'active',
      'H3. active true on a create activates it', r.status + r.text);
      r = await admin('GET', '/Agents?filter=' +
        encodeURIComponent('displayName sw "sec"'));
      const byName = await admin('GET', '/Agents?filter=' +
        encodeURIComponent('agentUserName eq "' + second + '"'));
      const none = await admin('GET', '/Agents?filter=' +
        encodeURIComponent('displayName eq "Later"'));
      note(r.json.totalResults === 1 && r.json.Resources[0].id === second &&
        byName.json.totalResults === 1 && none.json.totalResults === 0,
      'H4. a list is filtered', r.text + byName.text + none.text);
      const search = { schemas: [SEARCH], filter: 'displayName eq "Second"' };
      r = await admin('POST', '/.search', search);
      const theirs = await other('POST', '/.search', search);
      note(r.json.totalResults === 1 && theirs.status === HttpStatus.OK &&
        theirs.json.totalResults === 0,
      'H5. the search across types shows agents to a reader alone',
      r.text + theirs.text);
      agents.act('revoke', { id: second }, 'the-admin');
      r = await admin('PATCH', '/Agents/' + second, patch([
        { op: 'replace', path: 'displayName', value: 'Back' },
        { op: 'replace', path: 'active', value: true }]));
      note(r.status === HttpStatus.BAD_REQUEST &&
        r.json.scimType === 'mutability' &&
        register(second).lifecycle === 'revoked' &&
        register(second).displayName === 'Second',
      'H6. a revoked agent does not become active, and nothing is stored',
      r.status + r.text);

      // Expired by its date alone: the register would still take a name.
      r = await admin('POST', '/Agents', resource({ active: true,
        displayName: 'Third', [EXT]: { expiresAt:
          new Date(Date.now() + 1500).toISOString() } }));
      const third = r.json.id;
      await new Promise(function (done) {
        setTimeout(done, 1700);
      });
      r = await admin('PATCH', '/Agents/' + third, patch([
        { op: 'replace', path: 'displayName', value: 'Back' },
        { op: 'replace', path: 'active', value: true }]));
      note(r.status === HttpStatus.BAD_REQUEST &&
        r.json.scimType === 'mutability' &&
        register(third).displayName === 'Third',
      'H7. nor does one past its expiry, and nothing is stored',
      r.status + r.text);

      // I. THE GOVERNANCE EXTENSION
      const GOV = 'urn:ietf:params:scim:schemas:extension:agent:2.0:' +
        'Governance';
      const set = function (path, value) {
        return patch([{ op: 'replace', path: path, value: value }]);
      };
      const state = function (value, reason) {
        return set(GOV + ':lifecycleState',
          Object.assign({ state: value }, reason ? { reason: reason } : {}));
      };
      const fresh = async function (over) {
        const one = await admin('POST', '/Agents', resource(Object.assign(
          { active: true, displayName: 'Governed' }, over || {})));
        return one.json.id;
      };
      const g = await fresh();
      r = await admin('PATCH', '/Agents/' + g, state('quarantined'));
      schemas = await admin('GET', '/Schemas/' + GOV);
      const plainType = await admin('GET', '/ResourceTypes/Agent');
      const plainRead = await admin('GET', '/Agents/' + g);
      note(r.status === HttpStatus.BAD_REQUEST &&
        register(g).lifecycle === 'active' &&
        schemas.status === HttpStatus.NOT_FOUND &&
        plainType.text.indexOf(GOV) < 0 &&
        plainRead.text.indexOf(GOV) < 0,
      'I1. off, it is not published, read or written', r.status + r.text);

      config.setOverride('scim.agentGovernance', 'true');
      schemas = await admin('GET', '/Schemas/' + GOV);
      r = await admin('GET', '/ResourceTypes/Agent');
      note(schemas.status === HttpStatus.OK && r.text.indexOf(GOV) >= 0,
        'I2. on, it is published', schemas.status + r.text);

      const read = async function (agent) {
        const one = await admin('GET', '/Agents/' + agent);
        const own = (one.json[GOV] || {}).lifecycleState || {};
        return own.state + '/' + (own.reason || '') + '/' + one.json.active;
      };
      const seen = [];
      const walk = [['restrict', 'active/restricted/true'],
        ['suspend', 'suspended//false'],
        ['quarantine', 'quarantined//false'],
        ['expire', 'suspended/expired/false'],
        ['revoke', 'archived/revoked/false'],
        ['terminate', 'archived/terminated/false']];
      const pendingOne = await fresh({ active: false });
      seen.push([await read(pendingOne), 'established//false']);
      seen.push([await read(g), 'active//true']);
      for (const step of walk) {
        agents.act(step[0], { id: g }, 'the-admin');
        seen.push([await read(g), step[1]]);
      }
      note(seen.every(function (one) {
        return one[0] === one[1];
      }), 'I3. each lifecycle is read in the draft\'s words',
      JSON.stringify(seen));

      const w = await fresh({ active: false });
      const acted = [];
      const writes = [[state('active'), 'active'],
        [state('active', 'restricted'), 'restricted'],
        [state('active'), 'restricted'],
        [set('active', false), 'suspended'],
        [set('active', true), 'restricted'],
        [state('suspended', 'Its supplier asked.'), 'suspended'],
        [state('active'), 'restricted'],
        [state('quarantined'), 'quarantined'],
        [state('suspended'), 'suspended'],
        [state('archived', 'terminated'), 'terminated']];
      let supplier = '';
      for (const one of writes) {
        r = await admin('PATCH', '/Agents/' + w, one[0]);
        acted.push([r.status, register(w).lifecycle, one[1]]);
        supplier += register(w).lifecycleChange.reason ===
          'Its supplier asked.' ? '1' : '';
      }
      note(acted.every(function (one) {
        return [HttpStatus.OK, HttpStatus.NO_CONTENT].indexOf(one[0]) >= 0 &&
          one[1] === one[2];
      }) && supplier === '1',
      'I4. each state written is the register\'s act, and a restriction ' +
        'outlives a suspension by state and by active',
      JSON.stringify(acted) + supplier);

      const refusals = [];
      const no = async function (agent, body, kept) {
        const answer = await admin('PATCH', '/Agents/' + agent, body);
        refusals.push([answer.status, answer.json.scimType || '',
          register(agent).lifecycle === kept, answer.text.indexOf('STS-')]);
      };
      await no(w, state('active'), 'terminated');
      const x = await fresh({ active: false });
      await no(x, state('suspended'), 'pending');
      await no(x, state('quarantined'), 'pending');
      await no(x, state('nonsense'), 'pending');
      await no(x, patch([{ op: 'replace', path: 'active', value: true },
        { op: 'replace', path: GOV + ':lifecycleState',
          value: { state: 'archived' } }]), 'pending');
      agents.act('activate', { id: x }, 'the-admin');
      agents.act('quarantine', { id: x }, 'the-admin');
      await no(x, state('active'), 'quarantined');
      await no(x, set('active', true), 'quarantined');
      await no(x, set('displayName', 'Changed'), 'quarantined');
      note(refusals.every(function (one) {
        return one[0] === HttpStatus.BAD_REQUEST && one[2] && one[3] < 0 &&
          /^(invalidValue|mutability)$/.test(one[1]);
      }), 'I5. a state it does not reach is refused, and nothing is stored',
      JSON.stringify(refusals));
      r = await owner('PATCH', '/Agents/' + x, state('suspended'));
      note(r.status === HttpStatus.FORBIDDEN &&
        register(x).lifecycle === 'quarantined',
        'I6. its owner does not release it', r.status + r.text);
      const registered = count();
      r = await admin('POST', '/Agents', resource({ [GOV]:
        { lifecycleState: { state: 'quarantined' } } }));
      note(r.status === HttpStatus.BAD_REQUEST && count() === registered,
        'I7. nor is one created in quarantine', r.status + r.text);

      const v = await fresh();
      r = await admin('PATCH', '/Agents/' + v, patch([
        { op: 'replace', path: GOV + ':autonomyLevel', value: 'supervised' },
        { op: 'replace', path: GOV + ':validTo',
          value: '2098-01-01T00:00:00Z' },
        { op: 'replace', path: GOV + ':validFrom',
          value: '2097-01-01T00:00:00Z' }]));
      const held = register(v);
      const shown = await admin('GET', '/Agents/' + v);
      note(held.autonomyLevel === 'supervised' &&
        /^2098/.test(held.expiresAt) && /^2097/.test(held.validFrom) &&
        held.lifecycle === 'active' && shown.json.active === false &&
        shown.json[GOV].validTo === shown.json[EXT].expiresAt,
      'I8. the level and the window are the register\'s, and before its ' +
        'start the agent is not active', r.status + r.text + shown.text);
      r = await admin('PATCH', '/Agents/' + v,
        set(GOV + ':autonomyLevel', 'reckless'));
      const both = await admin('PATCH', '/Agents/' + v, patch([
        { op: 'replace', path: GOV + ':validTo',
          value: '2098-02-01T00:00:00Z' },
        { op: 'replace', path: EXT + ':expiresAt',
          value: '2098-03-01T00:00:00Z' }]));
      note(r.status === HttpStatus.BAD_REQUEST &&
        both.status === HttpStatus.BAD_REQUEST &&
        register(v).autonomyLevel === 'supervised' &&
        register(v).expiresAt === held.expiresAt,
      'I9. an unknown level, and two ends that differ, are refused',
      r.status + r.text + both.text);
      r = await admin('GET', '/Agents/' + v);
      const same = await admin('PUT', '/Agents/' + v, r.json);
      const whom = r.json[GOV].lifecycleState.transitionedBy;
      const forged = await admin('PATCH', '/Agents/' + v,
        set(GOV + ':lifecycleState.transitionedBy', 'somebody'));
      const now = await admin('GET', '/Agents/' + v);
      note(same.status === HttpStatus.OK && whom === idOf('asr-admin') &&
        !!r.json[GOV].lifecycleState.transitionedAt &&
        now.json[GOV].lifecycleState.transitionedBy === whom,
      'I10. what was read is written back unchanged, and who and when are ' +
        'read only', same.text + forged.status + now.text);

      const quarantined = await admin('GET', '/Agents?filter=' +
        encodeURIComponent(GOV + ':lifecycleState.state eq "quarantined"'));
      const lapsed = await admin('GET', '/Agents?filter=' +
        encodeURIComponent(GOV + ':validTo lt "2098-06-01T00:00:00Z"'));
      note(quarantined.json.totalResults === 1 &&
        quarantined.json.Resources[0].id === x &&
        (lapsed.json.Resources || []).some(function (one) {
          return one.id === v;
        }), 'I11. an access review filters by the state and by the window',
      quarantined.text.slice(0, 400) + lapsed.text.slice(0, 400));
      r = await admin('DELETE', '/Agents/' + v);
      const deleted = await admin('GET', '/Agents/' + v);
      note(r.status === HttpStatus.NO_CONTENT &&
        deleted.status === HttpStatus.NOT_FOUND &&
        await read(w) === 'archived/terminated/false',
      'I12. a deleted agent is not found, one archived is read',
      r.status + ' ' + deleted.status);

      // J. onwardOnly (#3676): read and written, a Security Administrator's.
      const securityGroup = String(config.value('admin.securityGroup'));
      if (!ldap.readGroupEntry(ldap.groupDnFor(securityGroup))) {
        ldap.createGroup(securityGroup, { members: [] });
      }
      ldap.createUser('asr-security', { invent: false });
      ldap.addGroupMember(writeGroup, 'asr-security', { actor: 'test' });
      ldap.addGroupMember(securityGroup, 'asr-security', { actor: 'test' });
      const security = as('asr-security');
      const o = await fresh();
      r = await admin('GET', '/Agents/' + o);
      note(r.status === HttpStatus.OK && r.json[EXT].onwardOnly === false,
        'J1. a new agent is read as not onward only', r.text);
      const given = agents.delegate({ delegator: dnOf('asr-owner'),
        delegate: 'urn:uuid:' + o, sponsor: dnOf('asr-owner'),
        scopes: ['openid'], operations: ['read'],
        audiences: ['https://asr.example'], resources: ['https://asr.example'],
        expiresAt: '2099-01-01T00:00:00Z' },
      { actor: 'the-admin', through: 'management' });
      note(given.ok === true, 'J2. fixture: a person delegates to it directly',
        JSON.stringify(given));
      r = await admin('PATCH', '/Agents/' + o, set(EXT + ':onwardOnly', true));
      note(r.status === HttpStatus.FORBIDDEN &&
        register(o).onwardOnly === false && r.text.indexOf('STS-') < 0,
      'J3. an administrator who is no Security Administrator does not mark it',
      r.status + r.text);
      r = await security('PATCH', '/Agents/' + o,
        set(EXT + ':onwardOnly', true));
      const status = function () {
        const read = require(ROOT + '/common/agent_delegations')
          .read(given.relationship.id);
        return read && read.relationship ? read.relationship.status : '';
      };
      note(r.status === HttpStatus.OK && r.json[EXT].onwardOnly === true &&
        register(o).onwardOnly === true && status() === 'revoked' &&
        rows(function (row) {
          return row.action === 'agent.update' && row.target === o &&
            row.protocol === 'SCIM' && row.detail &&
            row.detail.revoked === 1;
        }) === 1,
      'J4. a Security Administrator marks it, which revokes the direct ' +
        'delegation, over SCIM', r.status + r.text + status());
      r = await admin('GET', '/Agents/' + o);
      const keptPut = await admin('PUT', '/Agents/' + o, Object.assign({},
        r.json, { [EXT]: { sponsor: idOf('asr-sponsor') },
          displayName: 'Kept onward' }));
      note(keptPut.status === HttpStatus.OK &&
        register(o).onwardOnly === true &&
        register(o).displayName === 'Kept onward',
      'J5. a PUT that leaves it out keeps it, and an administrator may ' +
        'change the rest', keptPut.status + keptPut.text);
      r = await security('PATCH', '/Agents/' + o, patch([{ op: 'remove',
        path: EXT + ':onwardOnly' }]));
      note(r.status === HttpStatus.OK && register(o).onwardOnly === false &&
        status() === 'revoked',
      'J6. a PATCH that removes it takes the mark off, and restores nothing',
      r.status + r.text + status());
      const onwardNew = await security('POST', '/Agents', resource({
        [EXT]: { onwardOnly: true } }));
      note(onwardNew.status === HttpStatus.CREATED &&
        register(onwardNew.json.id).onwardOnly === true,
      'J7. a Security Administrator creates one onward only',
      onwardNew.status + onwardNew.text);
      // A Security Administrator who holds nothing else (#3676).
      ldap.createUser('asr-guard', { invent: false });
      ldap.addGroupMember(securityGroup, 'asr-guard', { actor: 'test' });
      const guard = as('asr-guard');
      const g2 = await fresh();
      r = await guard('PATCH', '/Agents/' + g2,
        set(EXT + ':onwardOnly', true));
      const byValue = await guard('PATCH', '/Agents/' + g2, patch([
        { op: 'replace', value: { [EXT]: { onwardOnly: false } } }]));
      note(r.status === HttpStatus.OK && r.json[EXT].onwardOnly === true &&
        byValue.status === HttpStatus.OK &&
        register(g2).onwardOnly === false,
      'J8. a Security Administrator with no other role sets and takes off ' +
        'the mark, by path and by value', r.status + r.text + byValue.text);
      // A Security Administrator holds Admin Read on the roster, so reads.
      const guardRead = await guard('GET', '/Agents/' + g2);
      const renamed = await guard('PATCH', '/Agents/' + g2,
        set('displayName', 'Renamed by guard'));
      const mixed = await guard('PATCH', '/Agents/' + g2, patch([
        { op: 'replace', path: EXT + ':onwardOnly', value: true },
        { op: 'replace', path: 'displayName', value: 'Renamed by guard' }]));
      note(guardRead.status === HttpStatus.OK &&
        renamed.status === HttpStatus.FORBIDDEN &&
        mixed.status === HttpStatus.FORBIDDEN &&
        register(g2).onwardOnly === false &&
        register(g2).displayName === 'Governed',
      'J9. and changes nothing else, alone or beside the mark',
      guardRead.status + ' ' + renamed.status + ' ' +
        mixed.status + mixed.text);
      const putBack = await admin('GET', '/Agents/' + g2);
      const put = await guard('PUT', '/Agents/' + g2, Object.assign({},
        putBack.json, { displayName: 'Put by guard' }));
      note(put.status === HttpStatus.FORBIDDEN &&
        register(g2).displayName === 'Governed',
      'J10. nor by a PUT', put.status + put.text);
    });
    server.close();
    finish();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
    finish();
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'agent-scim-resource-' + process.pid +
    '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|SCIM_|OAUTH2_|LDAP_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
        { LOG_LEVEL: 'fatal', ASR_ROOT: ROOT, ASR_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    report = null;
  }
  if (t.check(!!report, 'the child process reported', 'exit ' +
      result.status + ' ' + String(result.stderr || '').slice(-800))) {
    report.findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'agent_scim_resource',
  describe: 'the SCIM Agent resource (#3028): off by default, the ' +
    'register\'s ' +
    'acts and its authorization, and an agent refused',
  run: run
};
