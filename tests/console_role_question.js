// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: console_role_question.js
//
// ===========================================================================
// WHO HOLDS A CONSOLE ROLE IS ONE QUESTION (#3283).
//
// `roles.holdsConsoleRole()` answers it for a person and for an application,
// in the ambient realm, and every rule for administrators asks it.
//
// A. The question: each way of holding a role, the open console, a realm of
//    its own, what cannot be read, and what it reads for one answer.
// B. Who may be acted for (`common/delegation_policy.ts`): each holder, by
//    each protocol, beside an ordinary person and application, which may. The
//    actor, and an exchange of one's own token, are as they were. An agent
//    with several clients and none named is asked about by each of them.
// C. Kerberos: the ticket of a service's own sign-in stays forwardable where
//    its console role alone protects it, and nothing else does.
// D. A client named on a console role's entry confers nothing: at the roles,
//    at the scopes, and at one request to /admin-api. On another role it does.
// E. What an application that holds the Security Administrator's role
//    authenticates with is a Security Administrator's to change: at
//    /admin-api and at the directory's own door.
// F. Somebody who is only a Security Administrator is an administrator for
//    the second factor, the remembered browser and the arming of a realm.
//
// In a process of its own over the real directory, because it changes the
// roster, settings and the role entries.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'console_role_question',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.CRQ_ROOT;
  const HttpStatus = require(ROOT + '/common/http_status');
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: typeof detail === 'string' ? detail
        : JSON.stringify(detail) || '' });
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const roles = require(ROOT + '/common/roles');
    const permissions = require(ROOT + '/common/role_permissions');
    const applications = require(ROOT + '/common/applications');
    const credentials = require(ROOT + '/common/credentials');
    const realms = require(ROOT + '/common/realms');
    const accounts = require(ROOT + '/common/service_accounts');
    const policy = require(ROOT + '/common/delegation_policy');
    const requirement = require(ROOT + '/common/admin_device_requirement');
    const browserDevices = require(ROOT + '/common/browser_devices');
    const authnPolicy = require(ROOT + '/common/authn_policy');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const kerberos = require(ROOT + '/kerberos/krb5_delegation');
    const oauth2 = require(ROOT + '/oauth-oidc/oauth2');
    const holds = roles.holdsConsoleRole || function () {
      return 'no such question';
    };
    const directory = roles.directoryInstalled();
    const person = function (name) {
      return ldap.createUser(name, { invent: false });
    };
    const client = function (id, fields) {
      return applications.createApplication({ identifier: id,
        protocols: ['oauth2'],
        fields: Object.assign({ oauthClientId: id }, fields || {}) });
    };
    // The role entry with other values, and as it was afterwards.
    const withRole = async function (name, values, body) {
      const held = JSON.parse(JSON.stringify(
        directory.roleEntry ? directory.roleEntry(name).attributes
          : directory.allRoles().filter(function (one) {
            return one.name === name;
          })[0].attributes));
      directory.writeRole(name, Object.assign({}, held, values));
      try {
        return await body(held);
      } finally {
        directory.writeRole(name, held);
      }
    };
    const inProduct = function (body) {
      config.setOverride('global.mode', 'product');
      try {
        return body();
      } finally {
        config.clearOverride('global.mode');
      }
    };
    // Whether crq-front may act for `subject` toward crq-back.
    const decide = function (subject, protocol, actor) {
      return inProduct(function () {
        return policy.decide({ protocol: protocol || 'OAuth 2.0',
          targetKind: protocol === 'WS-Trust' ? 'appliesTo' : 'audience',
          requested: '', actor: actor || 'crq-front', subject: subject,
          source: ['crq-front'], targets: ['crq-back'] });
      });
    };

    client('crq-back');
    client('crq-front', { appAllowedToDelegateTo: ['crq-back'] });
    ['crq-plain', 'crq-machine', 'crq-security', 'crq-byid'].forEach(
      function (id) {
        client(id);
      });
    // An application whose client_id is not its identifier.
    client('crq-two-names', { oauthClientId: 'crq-second-name' });
    client('crq-flagged', { appNotDelegated: 'TRUE' });
    ['crq-ordinary', 'crq-read', 'crq-write', 'crq-only-security',
     'crq-service', 'crq-keeper'].forEach(person);

    // --- A. the question ----------------------------------------------------
    note(holds('user', 'crq-ordinary') === false,
         'A1. the open console, which is everybody\'s, is not holding a role');
    rbac.grant('crq-read', 'read', { via: 'test' });
    rbac.grant('crq-write', 'write', { via: 'test' });
    rbac.grant('crq-only-security', 'security', { via: 'test' });
    rbac.grant('crq-keeper', 'write', { via: 'test' });
    rbac.grant('crq-keeper', 'security', { via: 'test' });
    const service = accounts.set('crq-service', { serviceAccount: true,
      owners: ['crq-ordinary'] });
    ldap.addGroupMember(String(config.value('admin.writeGroup')),
                        'crq-service', { origin: 'test' });
    note(service.ok !== false &&
         accounts.isServiceAccountName('crq-service'),
         'precondition: a service account in the Admin Write group', service);
    const people = ['crq-read', 'crq-write', 'crq-only-security',
                    'crq-service'];
    note(people.every(function (name) {
      return holds('user', name) === true;
    }) && holds('user', 'CRQ-WRITE') === true &&
         holds('user', 'crq-ordinary') === false,
         'A2. a person, a service account too, holds one through a roster ' +
         'group, and an ordinary person does not', people.map(function (n) {
           return holds('user', n);
         }));
    note(holds('user', 'crq-only-security',
               { role: 'SECURITY_ADMIN' }) === true &&
         holds('user', 'crq-write', { role: 'SECURITY_ADMIN' }) === false,
         'A3. asked about one role, it answers about that one');
    const machines = {};
    for (const name of ['ADMIN_READ', 'ADMIN_WRITE', 'SECURITY_ADMIN']) {
      machines[name] = await withRole(name,
        { roleMemberApplication: ['crq-machine'] }, function () {
          return [holds('application', 'crq-machine'),
                  holds('application', 'crq-plain')];
        });
    }
    note(Object.keys(machines).every(function (name) {
      return machines[name].join() === 'true,false';
    }) && holds('application', 'crq-machine') === false,
         'A4. an application holds one by being on any of the three roles\' ' +
         'lists, and one that is on none does not', machines);
    note(holds('application', 'sts-api-client') === true,
         'A5. the seeded management client is on them');

    const trust = realms.create({ id: 'crq-realm', name: 'crq' });
    note(trust.ok, 'precondition: a trust realm', trust.errors);
    if (trust.ok) {
      realms.run(trust.realm, function () {
        person('crq-write');
        note(holds('user', 'crq-write') === false &&
             holds('application', 'sts-api-client') === true,
             'A6. another realm answers from its own groups and roles');
      });
      realms.remove('crq-realm');
    }

    // Each hook that fails, and the answer it leaves.
    const broken = function (hooks, body) {
      roles.setDirectory(Object.assign({}, directory, hooks));
      try {
        return body();
      } finally {
        roles.setDirectory(directory);
      }
    };
    const fails = function () {
      throw new Error('crq: not readable');
    };
    const unreadRoles = { allRoles: fails, roleEntry: fails };
    note(broken(unreadRoles, function () {
      return holds('application', 'crq-plain');
    }) === true && broken({ groupsOfUser: fails }, function () {
      return holds('user', 'crq-ordinary');
    }) === true && broken({ roleEntry: function () {
      return null;
    }, allRoles: function () {
      return [];
    } }, function () {
      return holds('application', 'crq-plain');
    }) === true, 'A7. what cannot be read is a yes, a role entry that is ' +
         'not there too');
    let told = '';
    try {
      broken({ groupsOfUser: fails }, function () {
        return holds('user', 'crq-ordinary', { unread: 'throw' });
      });
    } catch (e) {
      told = e.message;
    }
    note(/crq: not readable/.test(told),
         'A8. and a caller that asks is told that it cannot be', told);
    const reads = { one: 0, all: 0 };
    broken({ roleEntry: function (name) {
      reads.one += 1;
      return directory.roleEntry(name);
    }, allRoles: function () {
      reads.all += 1;
      return directory.allRoles();
    } }, function () {
      return holds('application', 'crq-plain');
    });
    note(reads.one === 3 && reads.all === 0,
         'A9. one answer about an application reads the three entries by ' +
         'name and lists no roles', reads);

    // A fault that lasts, beside reads that succeed, is one line a minute.
    const interval = require(ROOT + '/common/log_interval');
    const due = interval.due;
    const said = [];
    interval.due = function (code) {
      const more = due.call(interval, code);
      said.push(code + (more === null ? ' counted' : ' a line'));
      return more;
    };
    const factsOf = credentials.delegationFactsOf;
    try {
      [1, 2, 3].forEach(function () {
        broken({ groupsOfUser: fails }, function () {
          return holds('user', 'crq-ordinary');
        });
        holds('user', 'crq-ordinary');
        credentials.delegationFactsOf = fails;
        decide('crq-ordinary');
        credentials.delegationFactsOf = factsOf;
        decide('crq-ordinary');
      });
    } finally {
      interval.due = due;
      credentials.delegationFactsOf = factsOf;
    }
    note(said.length >= 6 && said.every(function (one) {
      return one.indexOf('STS-XACML-0361') === 0;
    }) && said.filter(function (one) {
      return / a line$/.test(one);
    }).length <= 1, 'A10. a fault that lasts is not logged for every ' +
         'question, whatever else is read meanwhile', said);

    // --- B. who may be acted for --------------------------------------------
    const protocols = ['OAuth 2.0', 'WS-Trust', 'GNAP', 'Kerberos'];
    note(protocols.every(function (protocol) {
      return decide('crq-ordinary', protocol).allowed &&
             decide('crq-plain', protocol).allowed;
    }) && !policy.subjectProtected('crq-ordinary') &&
         !policy.subjectProtected('crq-plain'),
         'B1. an ordinary person and an ordinary application may be acted ' +
         'for, by each protocol', protocols.map(function (protocol) {
           return decide('crq-plain', protocol).refusal || 'allowed';
         }));
    people.concat(['sts-api-client']).forEach(function (name) {
      const answers = protocols.map(function (protocol) {
        const one = decide(name, protocol);
        return one.allowed ? 'allowed' : one.refusal;
      });
      note(answers.every(function (one) {
        return one === 'subject';
      }) && policy.subjectProtected(name),
           'B2. ' + name + ', who holds a console role, may not, by any',
           answers);
    });
    for (const name of ['ADMIN_READ', 'ADMIN_WRITE', 'SECURITY_ADMIN']) {
      await withRole(name, { roleMemberApplication: ['crq-machine',
        'crq-second-name'] }, function () {
        note(decide('crq-machine').refusal === 'subject' &&
             decide('crq-two-names').refusal === 'subject' &&
             decide('crq-second-name').refusal === 'subject',
             'B3. nor an application on ' + name + ', by its identifier or ' +
             'its client_id', decide('crq-two-names').refusal);
      });
    }
    note(decide('crq-machine').allowed && decide('crq-two-names').allowed,
         'B4. and each may again when it is off the role');
    note(broken(unreadRoles, function () {
      return decide('crq-plain').refusal === 'subject' &&
             policy.subjectProtected('crq-plain');
    }), 'B5. while the roles cannot be read, no application may be acted ' +
        'for');
    const store = credentials.directoryInstalled();
    credentials.setDirectory(Object.assign({}, store,
                                           { readDelegationFacts: fails }));
    const unknown = [policy.subjectProtected('crq-ordinary'),
                     decide('crq-ordinary').allowed];
    credentials.setDirectory(store);
    note(unknown.join() === 'true,false' &&
         !policy.subjectProtected('crq-ordinary'),
         'B6. nor a person whose entry cannot be read, until it can', unknown);
    const own = inProduct(function () {
      return policy.decide({ protocol: 'OAuth 2.0', targetKind: 'audience',
        requested: '', actor: 'sts-api-client', subject: 'sts-api-client',
        source: ['sts-api-client'], targets: [] });
    });
    note(own.allowed, 'B7. an application that holds a role still exchanges ' +
         'its own token', own.refusal);
    await withRole('ADMIN_READ', { roleMemberApplication: ['crq-front'] },
                   function () {
      note(decide('crq-ordinary').allowed && decide('crq-plain').allowed,
           'B8. and still acts for others');
    });

    // An agent, by the clients it has.
    const world = require(ROOT + '/tests/tools/agent_authz_world');
    const registers = world.registers();
    const agents = registers.agents;
    const keeper = world.person(registers, 'crq-agents-owner');
    const twofold = world.agent(registers, keeper, { host: false });
    const asAgent = function (named) {
      const one = inProduct(function () {
        return policy.decide({ protocol: 'OAuth 2.0',
          targetKind: 'audience', requested: '', actor: 'crq-front',
          subject: twofold.urn, subjectClient: named || '',
          source: ['crq-front'], targets: ['crq-back'] });
      });
      return (one.allowed ? 'allowed' : one.refusal) + ' ' +
        policy.subjectProtected(twofold.urn);
    };
    const listed = function (id, body) {
      return withRole('ADMIN_READ', { roleMemberApplication: [id] }, body);
    };
    note(asAgent() === 'allowed false', 'B9. an agent with one client may ' +
         'be acted for', asAgent());
    await listed(twofold.client, function () {
      note(asAgent() === 'subject true',
           'B9. and may not where that client holds a console role',
           asAgent());
    });
    client('crq-agent-second');
    world.must(agents.act('issueCredential', { id: twofold.id,
      kind: 'oauth-client', ref: 'crq-agent-second' }, 'the-admin'),
    'a second client');
    note(asAgent() === 'authority false' &&
         asAgent(twofold.client) === 'allowed false' &&
         asAgent('crq-agent-second') === 'allowed false',
         'B10. with two, and neither a holder, it is nobody known where ' +
         'none is named, and allowed by each that is', asAgent());
    for (const [id, other] of [[twofold.client, 'crq-agent-second'],
                               ['crq-agent-second', twofold.client]]) {
      await listed(id, function () {
        note(asAgent() === 'subject true',
             'B11. with two, one of them a holder and none named, it may ' +
             'not', asAgent());
        note(asAgent(id).indexOf('subject') === 0 &&
             asAgent(other).indexOf('allowed') === 0,
             'B11. and one that is named is the one asked about',
             [asAgent(id), asAgent(other)]);
      });
    }
    // One of the two is stopped. `credential()` is its record in the register.
    const credential = function (ref) {
      return agents.views().filter(function (one) {
        return one.id === twofold.id;
      })[0].credentials.filter(function (one) {
        return one.ref === ref;
      })[0].id;
    };
    const turn = function (what, ref) {
      world.must(agents.act(what, { id: twofold.id,
        credential: credential(ref) }, 'the-admin'), what);
    };
    turn('suspendCredential', 'crq-agent-second');
    note(asAgent('crq-agent-second') === 'authority false',
         'B13. the token names a client that was stopped: its roles are ' +
         'nobody\'s, and not those of the other',
         asAgent('crq-agent-second'));
    await listed(twofold.client, function () {
      note(asAgent('crq-agent-second').indexOf('subject') === 0,
           'B13. and it may not be acted for where the other holds a ' +
           'console role', asAgent('crq-agent-second'));
    });
    await listed('crq-agent-second', function () {
      note(asAgent('crq-agent-second').indexOf('subject') === 0 &&
           asAgent() === 'allowed false',
           'B13. or where the stopped one does; with none named the other ' +
           'is its only one', [asAgent('crq-agent-second'), asAgent()]);
    });
    turn('suspendCredential', twofold.client);
    note(asAgent() === 'authority false',
         'B14. with none left that it may use, it is nobody known',
         asAgent());
    await listed(twofold.client, function () {
      note(asAgent() === 'subject true',
           'B14. and what its clients say holds still', asAgent());
    });
    ['crq-agent-second', twofold.client].forEach(function (ref) {
      turn('activateCredential', ref);
    });
    note(asAgent('crq-agent-second') === 'allowed false',
         'B14. until they are active again', asAgent('crq-agent-second'));
    // The register, and one agent's records in it, that cannot be read.
    const kept = credentials.directoryInstalled();
    const garbled = function (id) {
      const row = kept.readAgentEntry(id);
      const attributes = Object.assign({}, row.attributes);
      Object.keys(attributes).forEach(function (key) {
        if (key.toLowerCase() === 'stsagentcredential') {
          attributes[key] = ['{'];
        }
      });
      return Object.assign({}, row, { attributes: attributes });
    };
    [['the register', { readAgentEntry: fails }],
     ['its index', { agentEntriesBySlot: fails }],
     ['the agent\'s records', { readAgentEntry: garbled }]].forEach(
      function (one) {
        credentials.setDirectory(Object.assign({}, kept, one[1]));
        const answers = [asAgent(), asAgent(twofold.client)];
        credentials.setDirectory(kept);
        note(answers.join() === 'subject true,subject true',
             'B12. while ' + one[0] + ' cannot be read, it may not', answers);
      });
    // It can be read, until whether the client may be used is asked.
    const block = agents.oauthClientBlock;
    agents.oauthClientBlock = function (ref) {
      credentials.setDirectory(Object.assign({}, kept,
                                             { agentEntriesBySlot: fails }));
      try {
        return block(ref);
      } finally {
        credentials.setDirectory(kept);
      }
    };
    const halfway = [asAgent(), asAgent(twofold.client)];
    agents.oauthClientBlock = block;
    note(halfway.join() === 'subject true,subject true',
         'B12. nor while whether a client may be used cannot be', halfway);
    note(asAgent(twofold.client) === 'allowed false' &&
         !policy.subjectProtected('urn:uuid:' + twofold.id.replace(/./g, '0')),
         'B12. and may again when it can; an id that is no agent\'s is ' +
         'nobody', asAgent(twofold.client));

    // --- C. Kerberos --------------------------------------------------------
    const ticket = function (name, signIn) {
      return kerberos.isProtected([name], 'EXAMPLE.COM', signIn);
    };
    note(ticket('sts-api-client') === true &&
         ticket('sts-api-client', true) === false,
         'C1. a service protected by its role alone keeps the forwardable ' +
         'ticket of its own sign-in, and it is not forwarded');
    note(ticket('crq-flagged') && ticket('crq-flagged', true) &&
         ticket('crq-write') && ticket('crq-write', true),
         'C2. an application whose entry says so, and an administrator, ' +
         'get none at their sign-in either');
    note(!ticket('crq-ordinary') && !ticket('crq-ordinary', true) &&
         !ticket('crq-plain'), 'C3. an ordinary person and service do');

    // --- D. a client on the role's entry ------------------------------------
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const base = 'http://127.0.0.1:' + server.address().port;
    const mint = function (who, scope) {
      return realms.run(realms.DEFAULT_REALM, function () {
        return oauth2.accessTokenAsync(base, { audience: base + '/admin-api',
          scope: scope || 'admin:read admin:write',
          client_id: 'sts-api-client', username: who, sub: who });
      });
    };
    const post = function (at, token, body) {
      return new Promise(function (resolve, reject) {
        const text = JSON.stringify(body || {});
        const req = http.request(base + at, { method: 'POST', headers: {
          authorization: 'Bearer ' + token, accept: 'application/json',
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(text) } }, function (res) {
          let raw = '';
          res.on('data', function (d) {
            raw += d;
          });
          res.on('end', function () {
            resolve({ status: res.statusCode, text: raw.slice(0, 300) });
          });
        });
        req.on('error', reject);
        req.end(text);
      });
    };
    const ordinary = { kind: 'user', name: 'crq-ordinary',
                       authenticated: true };
    const scopes = function () {
      return JSON.stringify(permissions.narrowScope(
        'openid admin:read admin:write admin:security', ordinary,
        { clientId: 'sts-api-client', grant: 'authorization_code' }));
    };
    const before = scopes();
    const conferred = {};
    for (const name of ['ADMIN_READ', 'ADMIN_WRITE', 'SECURITY_ADMIN']) {
      conferred[name] = await withRole(name,
        { roleConferredBy: ['sts-api-client'] }, function () {
          return { roles: roles.conferredBy('sts-api-client').map(
            function (row) {
              return row && row.name ? row.name : row;
            }).filter(function (one) {
              return one === name;
            }), same: scopes() === before,
          read: (roles.read(name) || {}).conferredBy };
        });
    }
    note(Object.keys(conferred).every(function (name) {
      const one = conferred[name];
      return one.roles.length === 0 && one.same && one.read.length === 0;
    }), 'D1. a client on a console role\'s entry confers neither the role ' +
        'nor its scope', conferred);
    const wants = await mint('crq-ordinary');
    const refused = await withRole('ADMIN_WRITE',
      { roleConferredBy: ['sts-api-client'] }, function () {
        return post('/admin-api/groups/create', wants, { group: 'crq-made' });
      });
    note(refused.status === HttpStatus.FORBIDDEN &&
         !ldap.readGroupEntry(ldap.groupDnFor('crq-made')),
         'D2. and a request to /admin-api with such a token is refused',
         refused);
    const writer = await mint('crq-write');
    const made = await post('/admin-api/groups/create', writer,
                            { group: 'crq-made' });
    note(made.status === HttpStatus.OK &&
         !!ldap.readGroupEntry(ldap.groupDnFor('crq-made')),
         'D3. where an administrator\'s through the same client is not',
         made);
    const custom = roles.write('crq-role', { conferredBy:
      ['crq-front'], permissions: [] });
    note(custom.ok !== false && roles.conferredBy('crq-front').length === 1,
         'D4. a client on any other role still confers it', custom);

    // --- E. what a holder application authenticates with --------------------
    const change = async function (who, id, scope) {
      const token = await mint(who, scope);
      return post('/admin-api/applications/regenerate-secret', token,
                  { application: id });
    };
    await withRole('SECURITY_ADMIN', { roleMemberApplication:
      ['sts-api-client', 'crq-security'] }, async function () {
      const byWriter = await change('crq-write', 'crq-security');
      const plain = await change('crq-write', 'crq-plain');
      note(byWriter.status === HttpStatus.FORBIDDEN &&
           plain.status === HttpStatus.OK,
           'E1. Admin Write may not make a new secret for an application ' +
           'that holds the role, and may for another', [byWriter, plain]);
      const taken = await post('/admin-api/applications/set', writer,
        { application: 'crq-plain', attribute: 'oauthClientId',
          value: 'crq-security' });
      const gone = await post('/admin-api/applications/forget', writer,
        { application: 'crq-security' });
      note(taken.status === HttpStatus.FORBIDDEN &&
           gone.status === HttpStatus.FORBIDDEN,
           'E1b. nor give another application its name, nor delete it',
           [taken, gone]);
      const keeper = await change('crq-keeper', 'crq-security',
        'admin:read admin:write admin:security');
      note(keeper.status === HttpStatus.OK,
           'E2. a Security Administrator may', keeper);
      const described = await post('/admin-api/applications/set', writer,
        { application: 'crq-security', attribute: 'appDescription',
          value: 'crq' });
      note(described.status !== HttpStatus.FORBIDDEN,
           'E3. what is not a credential stays Admin Write\'s', described);
      const dnOf = function (id) {
        return applications.get(id).dn;
      };
      const door = function (operation, id, extra, as) {
        return inProduct(function () {
          return ldap.performOperation(operation, Object.assign({
            boundDn: ldap.objectFor(as || 'crq-write').entry.dn,
            channel: 'ldaps', dn: dnOf(id) }, extra));
        });
      };
      const secret = { changes: [{ operation: 'replace', modification: {
        type: 'oauthTokenEndpointAuthMethod',
        values: ['client_secret_post'] } }] };
      const held = door('modify', 'crq-security', secret);
      const removed = door('del', 'crq-security', {});
      const named = door('modify', 'crq-plain', { changes: [{
        operation: 'add', modification: { type: 'oauthClientId',
          values: ['crq-security'] } }] });
      const other = door('modify', 'crq-plain', secret);
      const allowed = door('modify', 'crq-security', secret, 'crq-keeper');
      note(held.errorName === 'InsufficientAccessRightsError' &&
           removed.errorName === 'InsufficientAccessRightsError' &&
           named.errorName === 'InsufficientAccessRightsError' &&
           other.ok === true && allowed.ok === true,
           'E4. the directory\'s own door says the same',
           [held, removed, named, other, allowed]);
      const document = { changes: [{ operation: 'replace', modification: {
        type: 'appRegistrationJson', values: ['{"client_name":"crq"}'] } }] };
      const written = ['crq-security', 'crq-plain'].map(function (id) {
        return door('modify', id, document);
      }).concat([door('modify', 'crq-security', document, 'crq-keeper')]);
      note(written[0].errorName === 'InsufficientAccessRightsError' &&
           written[1].ok === true && written[2].ok === true,
           'E4b. of the stored registration too', written);
    });

    // --- F. somebody who is only a Security Administrator -------------------
    const factor = credentials.mfaRequirementFor('crq-only-security');
    const nobody = credentials.mfaRequirementFor('crq-ordinary');
    note(factor.offered && !factor.required && !nobody.offered,
         'F1. they are offered a second factor, and an ordinary person is ' +
         'not', [factor, nobody]);
    authnPolicy.save('default', Object.assign({}, authnPolicy.DEFAULTS, {
      requireSecondFactorForAdministrators: 'always',
      rememberedBrowserSkipsSecondFactor: true }));
    const must = credentials.mfaRequirementFor('crq-only-security');
    note(must.required && must.byAdministrator,
         'F2. where administrators must have one they must set one up', must);
    const skip = function (who) {
      return browserDevices.skipsSecondFactor({ fact: { id: 'crq-none',
        via: 'browser-cookie', browserToken: {}, status: 'active' },
      clientId: 'crq-front', username: who, riskLevel: 'LOW' });
    };
    note(/an administrator is always asked/.test(
      String(skip('crq-only-security').why)) &&
         !/administrator/.test(String(skip('crq-ordinary').why)),
         'F3. a remembered browser does not stand in for it',
         [skip('crq-only-security'), skip('crq-ordinary')]);
    note(broken({ groupsOfUser: fails }, function () {
      return credentials.mfaRequirementFor('crq-ordinary').byAdministrator &&
        /an administrator is always asked/.test(
          String(skip('crq-ordinary').why));
    }), 'F4. while the roster cannot be read, everybody is asked');
    authnPolicy.save('default', Object.assign({}, authnPolicy.DEFAULTS));
    const arms = function (who) {
      const Requirement = requirement.AdminDeviceRequirement;
      return new Requirement(Requirement.defaultDeps()).isAdministrator(who);
    };
    note(arms('crq-only-security') === true && arms('crq-ordinary') === false,
         'F5. their sign-in from a compliant device arms the realm\'s ' +
         'device rule', arms('crq-only-security'));
    note(broken({ groupsOfUser: fails }, function () {
      return arms('crq-only-security');
    }) === false, 'F6. and nobody\'s does while the roster cannot be read');
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', String(e && e.stack));
  }).then(function () {
    require('fs').writeFileSync(process.env.CRQ_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

// The credential attributes the classifier names, held to the directory's
// own list of secrets: a secret of an application that this service presents
// to somebody else, or keeps to read what it is sent, is not one the
// application authenticates with.
function attributes(t) {
  log.debug('Entering attributes().');
  const applications = require('../common/applications');
  const operations = require('../common/security_operations');
  const names = applications.SCHEMA.attributes.map((row) => row.name);
  const others = ['secretDestCredential', 'scimClientPassword',
    'scimClientOAuthClientSecret', 'scimClientTlsPrivateKey',
    'wstrustDecryptionPrivateKey', 'fedClientSecret'];
  const is = operations.isApplicationCredential || (() => false);
  // The names file is the model's; only its list of secrets is read here.
  const listed = /\n  secret: #\[([^\]]*)\]/.exec(fs.readFileSync(path.join(
    ROOT, 'models', 'directory', 'names.tsp'), 'utf8'));
  const secret = (listed ? listed[1] : '').replace(/\/\/.*/g, '')
    .match(/[a-z0-9]+/g) || [];
  const secrets = names.filter((name) =>
    secret.indexOf(name.toLowerCase()) >= 0)
    .filter((name) => others.indexOf(name) < 0);
  t.check(secrets.length >= 6 && secrets.every((name) => is(name)),
    'E5. every secret an application authenticates with is one',
    secrets.filter((name) => !is(name)).join());
  t.check(['oauthClientSecret', 'oauthJwks', 'oauthJwksUri',
    'oauthTokenEndpointAuthMethod', 'oauthTlsClientCertificateThumbprint',
    'krb5ServiceKeys', 'gnapKeyJwk', 'spiffeWorkloadId']
    .every((name) => names.indexOf(name) < 0 || is(name)),
  'E6. and so is each way of naming a key');
  t.check(!is('appName') && !is('oauthRedirectUri') && !is('appOwner'),
    'E7. a name, a redirect URI and an owner are not');
  log.debug('Leaving attributes().');
}

function run(t) {
  log.debug('Entering run().');
  attributes(t);
  const out = path.join(os.tmpdir(), 'console-role-question-' + process.pid +
    '-' + require('crypto').randomBytes(8).toString('hex') + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')();'],
    { env: Object.assign(clean, { LOG_LEVEL: 'fatal', CRQ_ROOT: ROOT,
      CRQ_OUT: out }), encoding: 'utf8', timeout: 300000, cwd: ROOT });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  t.check(Array.isArray(findings), 'the child process reported its findings',
    'exit ' + child.status + ' ' + String(child.stderr || '').slice(-1200));
  (findings || []).forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'console_role_question',
  describe: 'who holds a console role is one question (#3283): who may be ' +
            'acted for, what a client on the role\'s entry confers, the ' +
            'credentials of an application that holds it, and the rules for ' +
            'administrators',
  run: run
};
