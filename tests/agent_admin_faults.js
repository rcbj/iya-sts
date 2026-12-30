// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_admin_faults.js
//
// ===========================================================================
// WHAT AN AGENT'S ADMINISTRATION DOES WHEN A FACT IS MISSING (#3028).
//
// The real registers, directory and doors.
//
// 1. A hold asked about a person the directory cannot name is a refusal.
// 2. A caller the directory cannot name is refused, whatever they change.
// 3. A refusal of the portal's is recorded under a code.
// 4. An agent, and a token an agent acts with, administers nothing: not a
//    delegation, a host, a session, a standing approval, nor evidence, and
//    not a person's own delegations in the portal.
// 5. An LDAP modify changes no agent and no delegation in any mode, unless
//    it is an administrator's, and an attribute added to either model is
//    protected or is named here as one that only describes.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const agents = require('../common/agents');
const adminRbac = require('../admin-ui/admin_rbac');
const config = require('../common/config');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const holds = require('../common/agent_holds');
const hosts = require('../common/agent_hosts');
const HttpStatus = require('../common/http_status');
const ldap = require('../ldap/ldap_server');
const delegationsApi = require('../mgmt-api/agent_delegations_api');
const evidenceApi = require('../mgmt-api/agent_evidence_api');
const hostsApi = require('../mgmt-api/agent_hosts_api');
const sessionsApi = require('../mgmt-api/agent_sessions_api');
const ProtectedFields = require('../common/protected_fields');
const standingApi = require('../mgmt-api/agent_standing_api');
const portalDelegations = require('../portal/portal_agent_delegations');
const portalHosts = require('../portal/portal_agent_hosts');

const log = require('bunyan').createLogger({ name: 'agent_admin_faults',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const FUTURE = '2099-01-01T00:00:00Z';
const TABLES = [delegationsApi, evidenceApi, hostsApi, sessionsApi,
                standingApi];

// The last grant's answer, for the row that says a fixture failed.
let grantRefusal = '';

function personOf(tag) {
  log.debug('Entering personOf(). ' + tag);
  const name = 'aaf-' + tag + '-' + STAMP;
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Aaf', sn: tag, mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  return { name: name, dn: String((made && made.dn) || '') };
}

function agentOf(owner) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'faults ' + STAMP }, ADMIN);
  const id = made.ok ? made.agent.id : '';
  agents.act('activate', { id: id }, ADMIN);
  log.debug('Leaving agentOf().');
  return { id: id, urn: 'urn:uuid:' + id,
           dn: made.ok ? made.agent.dn : '' };
}

function delegationOf(from, agent, sponsor) {
  log.debug('Entering delegationOf().');
  const made = delegations.grant({ delegator: from.dn, delegate: agent.urn,
    sponsor: sponsor.dn, scopes: ['faults.read'],
    heldScopes: ['faults.read'], audiences: ['https://faults.example'],
    expiresAt: FUTURE, operations: ['read'] });
  grantRefusal = JSON.stringify(made);
  log.debug('Leaving delegationOf().');
  return made.ok ? made.relationship.id : '';
}

let hostsMade = 0;

// Every host names an application of its own (#3521); `run()` installs the
// register in which each identifier is one.
function hostOf(owners, operators) {
  log.debug('Entering hostOf().');
  hostsMade += 1;
  const made = hosts.create({ dn: 'uid=the-admin,ou=users,dc=example,dc=com',
    administrator: true }, { displayName: 'faults ' + STAMP, owners: owners,
    operators: operators || [],
    application: 'faults-' + STAMP + '-' + hostsMade });
  log.debug('Leaving hostOf().');
  return made.ok ? made.host.id : '';
}

// `fn` with one of the directory's agent doors answered by `instead`.
async function withDoor(door, instead, fn) {
  log.debug('Entering withDoor(). ' + door);
  const directory = credentials.directoryInstalled();
  const real = directory[door];
  directory[door] = function () {
    return instead.apply(null, [real].concat(Array.from(arguments)));
  };
  try {
    const out = await fn();
    log.debug('Leaving withDoor().');
    return out;
  } finally {
    directory[door] = real;
  }
}

function down() {
  throw new Error('the directory is down');
}

// One management operation as the gate hands it over.
async function call(path, body, caller, claims) {
  log.debug('Entering call(). ' + path);
  const out = { status: 0, body: null };
  const res = {
    locals: { apiCaller: Object.assign({ kind: 'person', realm: 'default',
      scopes: ['admin:write'], roles: ['ADMIN_WRITE'] }, caller),
    apiTokenClaims: Object.assign({ username: caller.name },
      claims || {}) },
    status: function (code) {
      out.status = code;
      return res;
    },
    type: function () {
      return res;
    },
    set: function () {
      return res;
    },
    send: function (text) {
      out.body = JSON.parse(text);
      return res;
    }
  };
  const full = '/admin-api' + path;
  const action = full.split('/').pop();
  let row = null;
  TABLES.forEach(function (table) {
    row = row || table.ROUTES.find(function (one) {
      return one.method === 'POST' && (one.path === full ||
        one.route === full.replace(/[^/]+$/, ':action'));
    });
  });
  await row.handler({ method: 'POST', query: {}, params: { action: action },
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body) }, res, function (e) {
    out.thrown = String((e && e.message) || e);
  });
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving call(). ' + out.status);
  return out;
}

// One portal operation, with the answer and the code it was marked with.
function portal(module, method, path, caller, body) {
  log.debug('Entering portal(). ' + method + ' ' + path);
  const out = { status: 0, body: null, code: '' };
  const say = function (status, said, code) {
    out.status = status;
    out.body = said;
    out.code = code || '';
    return said;
  };
  const op = module.accountOperations({ BASE: '/account-api',
    PORTAL: '/portal', errorCodes: errorCodes,
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    },
    json: function (_res, status, said) {
      return say(status, said);
    },
    refuse: function (_res, status, code, errors) {
      return say(status, { ok: false, errors: errors }, code);
    } }).find(function (one) {
    return one.method === method && one.path === '/account-api' + path;
  });
  const input = { query: {}, body: body || {} };
  op.handler(input, {}, Object.assign({ realm: 'default',
    clientId: 'sts-user-portal', delegated: false }, caller), input);
  log.debug('Leaving portal(). ' + out.status);
  return out;
}

async function people(t) {
  log.debug('Entering people().');
  t.log.info('=== 1, 2. a person the directory cannot name ===');
  const held = personOf('held');
  const owner = personOf('owner');
  const host = hostOf([owner.dn]);
  const placed = await holds.place({ userId: held.dn, hostId: host,
    hosts: [{ id: host }] }, 'the-admin');
  t.check(placed.ok === true, 'fixture: a hold', JSON.stringify(placed));
  const ask = function (user) {
    return holds.check({ agentId: 'urn:uuid:x', userId: user, hostId: host,
      hosts: [{ id: host }] });
  };
  t.check(ask(held.name).ok === false && ask(owner.name).ok === true,
    '1. the person is held under any spelling, and nobody else is');
  const blind = await withDoor('resolveAgentPerson', down, function () {
    return ask(held.name);
  });
  t.check(blind.ok === false, '1. a directory that does not answer is a ' +
    'refusal and not "not held"', JSON.stringify(blind));
  const other = await withDoor('resolveAgentPerson', down, function () {
    return ask(owner.name);
  });
  t.check(other.ok === false && errorCodes.codeOf(other) !== 'STS-AGENT-0224',
    '1. nor does it say they are held', String(errorCodes.codeOf(other)));
  const empty = hostOf([owner.dn]);
  const nobodyHeld = await withDoor('resolveAgentPerson', down, function () {
    return holds.check({ agentId: 'urn:uuid:x', userId: owner.name,
      hostId: empty, hosts: [{ id: empty }] });
  });
  t.equal(errorCodes.codeOf(nobodyHeld), 'STS-AGENT-0522',
    '1. nor on a host where nobody is held');
  const unplaced = await holds.place({ userId: 'nobody-' + STAMP, hostId: empty,
    hosts: [{ id: empty }] }, 'the-admin');
  t.equal(errorCodes.codeOf(unplaced), 'STS-AGENT-0522',
    '1. and no hold is placed on a name nobody has');

  const admin = { name: owner.name };
  const alone = { id: host, owners: [owner.dn] };
  const two = hostOf([owner.dn, held.dn]);
  const seen = await call('/agent-hosts/update',
    Object.assign({}, alone, { id: two }), admin);
  t.check(seen.status !== HttpStatus.OK,
    '2. an administrator does not leave a host to themselves alone',
  JSON.stringify(seen));
  const unseen = await withDoor('resolveAgentPerson',
    function (real, value) {
      if (String(value).indexOf('=') < 0) {
        down();
      }
      return real(value);
    }, function () {
      return call('/agent-hosts/update',
        Object.assign({}, alone, { id: two }), admin);
    });
  t.check(unseen.status >= HttpStatus.BAD_REQUEST &&
    hosts.get(two).host.owners.length === 2,
  '2. nor when the directory cannot say who they are',
  JSON.stringify(unseen));
  const ordinary = await withDoor('resolveAgentPerson',
    function (real, value) {
      if (String(value).indexOf('=') < 0) {
        down();
      }
      return real(value);
    }, function () {
      return call('/agent-hosts/update', { id: two, roles: ['x'] }, admin);
    });
  t.check(ordinary.code === 'STS-AGENT-0519' &&
    hosts.get(two).host.roles.length === 0,
  '2. and then they change nothing else', JSON.stringify(ordinary));
  log.debug('Leaving people().');
}

async function callers(t) {
  log.debug('Entering callers().');
  t.log.info('=== 3, 4. the portal\'s code, and an agent calling ===');
  const owner = personOf('steward');
  const agent = agentOf(owner);
  const host = hostOf([owner.dn]);
  const named = portal(portalHosts, 'POST', '/agent-hosts/host',
    { username: owner.name }, { id: host, displayName: 'renamed' });
  t.check(named.status === HttpStatus.FORBIDDEN &&
    /^STS-AGENT-\d{4}$/.test(named.code),
  '3. renaming a host in the portal is refused under a code',
  JSON.stringify(named));

  const id = delegationOf(owner, agent, owner);
  const acts = [
    ['/agent-delegations/revoke', { id: id }],
    ['/agent-hosts/update', { id: host, roles: ['reader'] }],
    ['/agent-hosts/create', { displayName: 'x', owners: [owner.dn] }],
    ['/agent-sessions/open', { agentId: agent.urn, delegationId: id,
      audience: 'https://faults.example' }],
    ['/agent-standing/revoke', { id: nodeCrypto.randomUUID() }],
    ['/agent-evidence/offer', { agentId: agent.id,
      addresseeDn: owner.dn }]
  ];
  for (const row of acts) {
    const answer = await call(row[0], row[1], { name: owner.name },
      { act: { sub: agent.urn } });
    t.check(answer.status === HttpStatus.FORBIDDEN && !!answer.code &&
      JSON.stringify(answer.body).indexOf('STS-') < 0,
    '4. an agent is refused ' + row[0], JSON.stringify(answer));
  }
  t.equal(delegations.read(id).relationship.status, 'active',
    '4. and the delegation is as it was');
  const mine = portal(portalDelegations, 'GET', '/agent-delegations',
    { username: owner.name });
  t.equal(mine.status, HttpStatus.OK, '4. a person reads their own');
  const theirs = portal(portalDelegations, 'POST',
    '/agent-delegations/delegation', { username: owner.name,
      delegated: true }, { id: id, action: 'revoke' });
  t.check(theirs.status === HttpStatus.FORBIDDEN &&
    delegations.read(id).relationship.status === 'active',
  '4. a delegated token does not change them', JSON.stringify(theirs));
  log.debug('Leaving callers().');
}

function modify(boundDn, dn, type, values) {
  log.debug('Entering modify(). ' + type);
  log.debug('Leaving modify().');
  return ldap.performOperation('modify', { dn: dn, boundDn: boundDn,
    channel: 'ldaps', changes: [{ operation: 'replace',
      modification: { type: type, values: [].concat(values) } }] });
}

// The two an administrator does not write and a Security Administrator does.
async function securityFields(t, mode, agent) {
  log.debug('Entering securityFields(). ' + mode);
  const writer = personOf('writer-' + mode);
  const keeper = personOf('keeper-' + mode);
  const valueOf = function (dn, type) {
    log.debug('Entering valueOf().');
    const held = ldap.entries.get(ldap.normalizeDn(dn));
    log.debug('Leaving valueOf().');
    return String((held && held.attributes[type.toLowerCase()]) || '');
  };
  const add = async function (who, tag) {
    log.debug('Entering add().');
    const dn = 'cn=' + tag + ',ou=agents,' + ldap.baseDn();
    await ldap.performOperation('add', { dn: dn, boundDn: who,
      channel: 'ldaps', attributes: [
        { type: 'objectClass', values: ['stsAgent'] },
        { type: 'cn', values: [tag] },
        { type: 'stsAgentUnassessedRisk', values: ['LOW'] }] });
    log.debug('Leaving add().');
    return ldap.entries.has(ldap.normalizeDn(dn));
  };
  adminRbac.grant(writer.name, 'write', { via: 'test' });
  adminRbac.grant(keeper.name, 'security', { via: 'test' });
  try {
    const plain = await modify(writer.dn, agent.dn, 'description',
                               'written ' + mode);
    t.equal(valueOf(agent.dn, 'description'), 'written ' + mode,
      'fixture: (' + mode + ') Admin Write writes the entry ' +
      JSON.stringify(plain));
    for (const row of [['stsAgentUnassessedRisk', 'HIGH'],
      ['stsAgentApprovalPolicy', 'open'],
      ['stsAgentCompromised', 'TRUE'],
      ['stsAgentAuthorizationTier', '0.9']]) {
      await modify(writer.dn, agent.dn, row[0], row[1]);
      t.equal(valueOf(agent.dn, row[0]), '',
        '6. (' + mode + ') Admin Write does not set ' + row[0]);
      const said = await modify(keeper.dn, agent.dn, row[0], row[1]);
      t.equal(valueOf(agent.dn, row[0]), row[1],
        '6. (' + mode + ') a Security Administrator does ' +
        JSON.stringify(said));
      await modify(writer.dn, agent.dn, row[0], []);
      const optioned = await modify(writer.dn, agent.dn,
                                    row[0] + ';x-other', 'LOW');
      t.check(JSON.stringify(optioned).indexOf(
        'InsufficientAccessRights') >= 0,
      '6. (' + mode + ') nor with an option on its name',
      JSON.stringify(optioned));
      t.equal(valueOf(agent.dn, row[0]), row[1],
        '6. (' + mode + ') and Admin Write does not take it away');
      await modify(keeper.dn, agent.dn, row[0], []);
    }
    t.equal(await add(writer.dn, 'slipped-' + mode), false,
      '6. (' + mode + ') nor adds an entry that has it');
    t.equal(await add(keeper.dn, 'kept-' + mode), true,
      '6. (' + mode + ') where a Security Administrator does');
  } finally {
    adminRbac.revoke(keeper.name, 'security', { via: 'test' });
    adminRbac.revoke(writer.name, 'write', { via: 'test' });
  }
  log.debug('Leaving securityFields().');
}

async function directory(t, mode) {
  log.debug('Entering directory(). ' + mode);
  config.setOverride('global.mode', 'development');
  t.log.info('=== 5. an LDAP modify in ' + mode + ' ===');
  const owner = personOf('ldap-' + mode);
  const thief = personOf('other-' + mode);
  const agent = agentOf(owner);
  const id = delegationOf(owner, agent, owner);
  t.check(!!id, 'fixture: a delegation', grantRefusal);
  const relation = 'cn=' + id + ',ou=delegations,' + ldap.baseDn();
  config.setOverride('global.mode', mode);
  const rows = [
    [agent.dn, 'owner', thief.dn],
    [agent.dn, 'stsAgentSponsor', thief.dn],
    [agent.dn, 'stsAgentOperator', thief.dn],
    [agent.dn, 'stsAgentLifecycle', 'terminated'],
    [agent.dn, 'stsAgentExpiresAt', FUTURE],
    [agent.dn, 'stsAgentCredential', '{}'],
    [agent.dn, 'stsAgentApprovalPolicy', 'open'],
    [agent.dn, 'stsAgentUnassessedRisk', 'LOW'],
    [agent.dn, 'stsAgentCompromised', 'TRUE'],
    [agent.dn, 'stsAgentAuthorizationTier', '0.9'],
    [agent.dn, 'stsAgentDeputy', thief.dn],
    [agent.dn, 'stsAgentValidFrom', FUTURE],
    [agent.dn, 'stsAgentForbiddenOperation', 'read'],
    [agent.dn, 'stsAgentForbiddenResource', 'https://a.example'],
    [agent.dn, 'stsAgentOperationClass', 'read=read'],
    [agent.dn, 'stsAgentReview', '{"everyDays":0}'],
    [agent.dn, 'stsAgentPauseRule', 'suspend:risk'],
    [agent.dn, 'stsAgentPauseCondition', 'never'],
    [agent.dn, 'stsAgentDrill', '{"id":"x"}'],
    [relation, 'stsDelegationOperation', 'faults.write'],
    [relation, 'stsDelegationBackupApproverGroup', thief.dn],
    [relation, 'stsDelegationScope', 'faults.write'],
    [relation, 'stsDelegationStatus', 'suspended'],
    [relation, 'stsDelegationExpiresAt', '2099-06-01T00:00:00Z'],
    [relation, 'stsDelegationDelegator', thief.dn],
    [relation, 'stsDelegationApproval', 'webauthn'],
    [relation, 'stsDelegationDepth', '9']
  ];
  for (const row of rows) {
    const held = ldap.entries.get(ldap.normalizeDn(row[0]));
    t.check(!!held, 'fixture: the entry', row[0]);
    const before = JSON.stringify(held && held.attributes);
    for (const who of ['', thief.dn, owner.dn]) {
      const answer = await modify(who, row[0], row[1], row[2]);
      const now = ldap.entries.get(ldap.normalizeDn(row[0]));
      t.check(JSON.stringify(now && now.attributes) === before,
        '5. (' + mode + ') ' + (who ? 'a person' : 'nobody') +
        ' does not change ' + row[1], JSON.stringify(answer));
    }
  }
  await securityFields(t, mode, agent);
  // The register's own writes still land, by an owner who is no
  // administrator as by one who is.
  const changed = agents.act('update', { id: agent.id, purpose: 'kept ' +
    mode }, { name: owner.name, kind: 'person', steward: true });
  t.check(changed.ok === true && changed.agent.purpose === 'kept ' + mode,
    '5. (' + mode + ') the register still writes for an owner',
  JSON.stringify(changed));
  log.debug('Leaving directory().');
}

// What an agent's entry says that gives nobody anything. An attribute that is
// not here has to be `@protectedField` in its model.
const DESCRIPTIVE = ['stsagentdisplayname', 'stsagentpurpose', 'description',
                     'stsagentcapability'];

function model(t) {
  log.debug('Entering model().');
  t.log.info('=== 5. every attribute of the two models ===');
  ['agent', 'agent_delegation'].forEach(function (name) {
    // The attributes are read from the source, so that one the generator
    // does not carry is not missed.
    const source = fs.readFileSync(path.join(__dirname, '..', 'models',
      'directory', name + '.tsp'), 'utf8');
    const body = source.slice(source.search(/^model /m));
    const named = (body.match(/^ {2}[A-Za-z]\w*\??:/gm) || [])
      .map(function (one) {
        return one.replace(/[\s?:]/g, '').toLowerCase();
      });
    t.check(named.length > 10, 'fixture: ' + name + '\'s attributes',
      String(named.length));
    const held = ProtectedFields.namesOfObject(
      name === 'agent' ? 'agent' : 'agentDelegation');
    named.forEach(function (one) {
      t.check(held.indexOf(one) >= 0 || DESCRIPTIVE.indexOf(one) >= 0,
        '5. ' + one + ' is a protected field, or only describes', name);
    });
  });
  log.debug('Leaving model().');
}

async function run(t) {
  log.debug('Entering run().');
  t.check(typeof adminRbac === 'object', 'fixture: the roster is loaded');
  model(t);
  const register = hosts.deps.applications;
  hosts.deps.applications = hosts.constructor.namesakeApplications;
  try {
    await people(t);
    await callers(t);
    for (const mode of ['development', 'product']) {
      try {
        await directory(t, mode);
      } finally {
        config.clearOverride('global.mode');
      }
    }
  } finally {
    hosts.deps.applications = register;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_admin_faults',
  describe: 'What the administration of agents does when a fact is ' +
    'missing, when an agent calls it, and when the directory is written ' +
    'beneath it (#3028)',
  run: run
};
