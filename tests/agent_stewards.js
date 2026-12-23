// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_stewards.js
//
// ===========================================================================
// WHO MAY CHANGE AN AGENT, AND WHAT A CHANGE STORES (#3028, sections 2 to 5).
//
// The real register, directory, delegations and audit log.
//
// 1. A cascade that cannot read or write the delegations is not a success:
//    the agent is stored ended, the act answers a refusal, the failure is
//    audited, and the same act again finishes it. A resume finishes an
//    unfinished suspension before it makes the agent active.
// 2. Expiring an agent stores its delegations suspended.
// 3. An agent acting for its owner is an agent: every party a token names
//    is asked, not its subject alone.
// 4. A group's member owns what the group owns. An owner or an operator
//    binds only a client whose application they own; nobody binds one of
//    this service's own.
// 5. A sponsor's change is in the history and the audit log with both
//    distinguished names, and so is each credential act.
// 6. Attestation at a use: any digest stored, one must be fresh; none
//    stored, the option decides; a register that cannot be read refuses.
// 7. The option, and the security group, are a Security Administrator's by
//    every way a body names one.
// 8. AN OUTSIDE PLATFORM'S WORKLOAD IS ITS ISSUER AND ITS SUBJECT: one
//    subject under two issuers is two agents, the pair is bound once, both
//    are exact, and an actor another issuer named is asked as the pair.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const audit = require('../common/audit');
const config = require('../common/config');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const ownership = require('../common/ownership');
const administration = require('../common/agent_administration');
const SecurityOperations = require('../common/security_operations');
const { gated } = require('./tools/agent_callers');

const log = require('bunyan').createLogger({ name: 'agent_stewards',
  level: process.env.LOG_LEVEL || 'info' });

const FUTURE = '2099-01-01T00:00:00Z';
const HOUR = 3600 * 1000;
const STAMP = process.pid + 'x' + nodeCrypto.randomBytes(3).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const INCOMPLETE = 'STS-AGENT-0373';
const STALE = 'STS-AGENT-0372';

function personOf(name) {
  log.debug('Entering personOf().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Stew', sn: 'Ard', cn: name,
    mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  return { name: name, dn: made && made.dn ? made.dn : '' };
}

function agentOf(owner, extra) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', Object.assign({ owner: owner,
    sponsor: owner, purpose: 'steward ' + STAMP }, extra || {}), ADMIN);
  const id = made.ok ? made.agent.id : '';
  agents.act('activate', { id: id }, ADMIN);
  log.debug('Leaving agentOf().');
  return { id: id, urn: 'urn:uuid:' + id };
}

function act(action, agent, extra, actor) {
  log.debug('Entering act(). ' + action);
  const out = agents.act(action, Object.assign({ id: agent.id }, extra || {}),
    actor || ADMIN);
  log.debug('Leaving act().');
  return out;
}

function grant(from, to, sponsor) {
  log.debug('Entering grant().');
  const made = delegations.grant({ delegator: from, delegate: to,
    sponsor: sponsor,
    operations: ['read'], scopes: ['steward.read'],
    heldScopes: ['steward.read'], audiences: ['https://steward.example'],
    expiresAt: FUTURE });
  log.debug('Leaving grant().');
  return made.ok ? made.relationship.id : '';
}

function statusOf(id) {
  log.debug('Entering statusOf().');
  log.debug('Leaving statusOf().');
  return delegations.read(id).relationship.status;
}

function lifeOf(agent) {
  log.debug('Entering lifeOf().');
  log.debug('Leaving lifeOf().');
  return agents.list({ agent: agent.id }).agent.lifecycle;
}

function rowsOf(action, target) {
  log.debug('Entering rowsOf(). ' + action);
  const rows = audit.list().filter(function (row) {
    return row && row.action === action && row.target === target;
  });
  log.debug('Leaving rowsOf().');
  return rows;
}

// `fn` with one of the directory's delegation doors throwing.
function broken(door, fn) {
  log.debug('Entering broken(). ' + door);
  const directory = credentials.directoryInstalled();
  const real = directory[door];
  directory[door] = function () {
    throw new Error('the directory is down');
  };
  let out = null;
  try {
    out = fn();
  } finally {
    directory[door] = real;
  }
  log.debug('Leaving broken().');
  return out;
}

function incomplete(t, result, what) {
  log.debug('Entering incomplete().');
  t.check(result.ok === false && errorCodes.codeOf(result) === INCOMPLETE &&
    result.errors.length === 1 && !/STS-/.test(JSON.stringify(result)),
  what, JSON.stringify(result));
  log.debug('Leaving incomplete().');
}

function cascades(t, who) {
  log.debug('Entering cascades().');
  t.log.info('=== 1. a cascade that is not complete ===');
  [['findDelegationEntries', 'read'],
    ['writeDelegationEntry', 'written']].forEach(function (row) {
    const agent = agentOf(who.name);
    const id = grant(who.dn, agent.urn, who.dn);
    t.check(!!id && statusOf(id) === 'active', 'fixture: a live delegation');
    incomplete(t, broken(row[0], function () {
      return act('suspend', agent);
    }), '1. a suspension whose delegations could not be ' + row[1] +
      ' is not a success');
    t.check(lifeOf(agent) === 'suspended' && statusOf(id) === 'active',
      '1. the agent is suspended and the delegation is what it was',
      lifeOf(agent) + ' ' + statusOf(id));
    const failed = rowsOf('agent.delegation.cascaded',
      row[1] === 'read' ? agent.id : id);
    t.check(failed.some(function (one) {
      return one.outcome === 'error' && one.errorCode === INCOMPLETE;
    }), '1. the failure is an audit row with its code',
    JSON.stringify(failed));
    incomplete(t, broken(row[0], function () {
      return act('resume', agent);
    }), '1. the agent is not resumed while that cannot be finished');
    t.check(lifeOf(agent) === 'suspended', '1. and is still suspended');
    const again = act('suspend', agent);
    t.check(again.ok === true && statusOf(id) === 'suspended',
      '1. the same act again finishes it', JSON.stringify(again));
    t.check(act('resume', agent).ok === true && statusOf(id) === 'suspended',
      '1. and resuming the agent resumes no delegation', statusOf(id));
  });
  const skipped = agentOf(who.name);
  const left = grant(who.dn, skipped.urn, who.dn);
  broken('findDelegationEntries', function () {
    return act('suspend', skipped);
  });
  t.check(act('resume', skipped).ok === true &&
    statusOf(left) === 'suspended',
  '1. a resume finishes the suspension before the agent is active',
  statusOf(left));
  const ended = agentOf(who.name);
  const revoked = grant(who.dn, ended.urn, who.dn);
  incomplete(t, broken('findDelegationEntries', function () {
    return act('revoke', ended);
  }), '1. a revocation whose delegations could not be read is not a success');
  t.check(lifeOf(ended) === 'revoked' && act('revoke', ended).ok === true &&
    statusOf(revoked) === 'revoked',
  '1. the agent is revoked, and revoking it again finishes it',
  statusOf(revoked));

  t.log.info('=== 2. expire ===');
  const past = agentOf(who.name);
  const row = grant(who.dn, past.urn, who.dn);
  t.check(act('expire', past).ok === true && statusOf(row) === 'suspended',
    '2. expiring an agent stores its delegations suspended', statusOf(row));
  const audited = rowsOf('agent.delegation.cascaded', row);
  t.check(audited.length === 1 && audited[0].actor === ADMIN.name &&
    audited[0].outcome === 'success',
  '2. with an audit row naming who did it', JSON.stringify(audited));
  log.debug('Leaving cascades().');
}

// An administrator's token with these claims, as the gate verified it.
function callerOf(claims) {
  log.debug('Entering callerOf().');
  log.debug('Leaving callerOf().');
  return administration.fromManagement({}, { locals: {
    apiCaller: gated({ name: claims.username, kind: 'person',
      sub: claims.sub, clientId: claims.client_id,
      scopes: ['admin:write'] }),
    apiTokenClaims: claims } });
}

function parties(t, who) {
  log.debug('Entering parties().');
  t.log.info('=== 3. an agent acting for its owner ===');
  const agent = agentOf(who.name);
  const spiffe = 'spiffe://example.test/steward/' + STAMP;
  const client = 'stew-party-' + STAMP;
  applications.createApplication({ identifier: client });
  act('issueCredential', agent, { kind: 'spiffe', ref: spiffe });
  act('issueCredential', agent, { kind: 'oauth-client', ref: client });
  const dn = agents.list({ agent: agent.id }).agent.dn;
  [agent.urn, dn, spiffe, 'urn:sts:client:' + client].forEach(
    function (sub) {
      const claims = { sub: 'urn:uuid:' + nodeCrypto.randomUUID(),
        username: who.name, client_id: 'some-client',
        act: { sub: 'urn:sts:client:other', act: { sub: sub } } };
      const refused = act('update', agent, { purpose: 'mine now' },
        callerOf(claims));
      t.check(refused.ok === false &&
        errorCodes.codeOf(refused) === 'STS-AGENT-0004',
      '3. ' + sub.split(':')[0] + ' nested in `act` is an agent calling',
      JSON.stringify(refused));
    });
  const person = act('update', agent, { purpose: 'still theirs' },
    callerOf({ sub: 'x', username: who.name, client_id: 'c',
      act: { sub: 'urn:sts:client:other' } }));
  t.check(person.ok === true, '3. an actor that is no agent is not refused',
    JSON.stringify(person));
  log.debug('Leaving parties().');
}

function stewards(t, who) {
  log.debug('Entering stewards().');
  t.log.info('=== 4. owners, operators and what they may bind ===');
  const member = personOf('stew-m-' + STAMP);
  const op = personOf('stew-o-' + STAMP);
  const group = 'stew-g-' + STAMP;
  ldap.createGroup(group, { members: [member.name] });
  const agent = agentOf(group, { sponsor: member.name,
                                 operators: [op.name] });
  t.check(ownership.owns(member.name, 'agent', agent.id) === true &&
    ownership.owns(op.name, 'agent', agent.id) === true &&
    ownership.owns(who.name, 'agent', agent.id) === false &&
    ownership.owns(member.name, 'agent', 'nobody') === false,
  '4. a member of the owning group and an operator hold the agent');
  t.check(ownership.ownsAnything(op.name) === true &&
    ownership.ownsAnything(personOf('stew-n-' + STAMP).name) === false,
  '4. and that alone makes a person an owner of something');
  t.check(ownership.KINDS.indexOf('agent') < 0,
    '4. an agent has no owner-protected mark to set');
  const steward = function (one) {
    return { name: one.name, kind: 'person', steward: true };
  };
  const changed = act('update', agent, { sponsor: who.name },
    steward(member));
  t.check(changed.ok === true, '4. the group\'s member changes the sponsor',
    JSON.stringify(changed));
  const refused = act('update', agent, { sponsor: member.name },
    steward(op));
  t.check(errorCodes.codeOf(refused) === 'STS-AGENT-0064',
    '4. the operator does not', JSON.stringify(refused));
  const mine = 'stew-mine-' + STAMP;
  const other = 'stew-other-' + STAMP;
  applications.createApplication({ identifier: mine });
  const made = applications.addOwner(mine, member.name);
  applications.createApplication({ identifier: other });
  t.check(made.ok === true, 'fixture: an application the member owns',
    JSON.stringify(made));
  const bind = function (ref, kind, actor) {
    return errorCodes.codeOf(act('issueCredential', agent,
      { kind: kind, ref: ref }, actor));
  };
  t.check(bind(other, 'oauth-client', steward(member)) ===
    'STS-AGENT-0370' &&
    bind('spiffe://example.test/s/' + STAMP, 'spiffe', steward(member)) ===
    'STS-AGENT-0370',
  '4. a steward binds neither another\'s client nor a workload');
  const bound = act('issueCredential', agent, { kind: 'oauth-client',
    ref: mine }, steward(member));
  t.check(bound.ok === true, '4. and binds the client of their own ' +
    'application', JSON.stringify(bound));
  const rotated = act('rotateCredential', agent, { ref: other,
    credential: bound.ok ? bound.agent.credentials[0].id : '' },
  steward(member));
  t.check(errorCodes.codeOf(rotated) === 'STS-AGENT-0370',
    '4. nor rotates it to another\'s', JSON.stringify(rotated));
  t.check(bind('sts-api-client', 'oauth-client', ADMIN) ===
    'STS-AGENT-0371' &&
    bind('sts-admin-console', 'oauth-client', ADMIN) === 'STS-AGENT-0371',
  '4. an administrator binds none of this service\'s own applications');
  t.check(agents.act('issueCredential', { id: agent.id,
    kind: 'oauth-client', ref: other }, ADMIN).ok === true,
  '4. and may bind any other');
  log.debug('Leaving stewards().');
}

function history(t, who) {
  log.debug('Entering history().');
  t.log.info('=== 5. history and audit ===');
  const next = personOf('stew-h-' + STAMP);
  const agent = agentOf(who.name);
  act('update', agent, { sponsor: next.name, operators: [next.name],
    purpose: 'other' });
  const stored = JSON.stringify(
    credentials.agentStore('readAgentEntry', [agent.id]) || {});
  t.check(stored.indexOf('reassign-sponsor') >= 0 &&
    stored.indexOf(next.dn) >= 0,
  '5. the sponsor\'s change is in the stored history', stored.slice(0, 600));
  const row = rowsOf('agent.reassign', agent.id)[0] || {};
  const detail = row.detail || {};
  t.check(row.actor === ADMIN.name && String(detail.which) === 'sponsor' &&
    String(detail.previous) === who.dn && String(detail.next) === next.dn,
  '5. and audited with both distinguished names', JSON.stringify(row));
  t.check(rowsOf('agent.operators', agent.id).length === 1 &&
    rowsOf('agent.update', agent.id).length === 1,
  '5. so are the operators and the description');
  const issued = act('issueCredential', agent, { kind: 'spiffe',
    ref: 'spiffe://example.test/h/' + STAMP });
  const credential = issued.agent.credentials[0].id;
  act('suspendCredential', agent, { credential: credential });
  act('activateCredential', agent, { credential: credential });
  act('revokeCredential', agent, { credential: credential });
  const said = rowsOf('agent.credential', agent.id).map(function (one) {
    return one.summary;
  }).sort().join('; ');
  t.equal(said, 'credential active; credential issued; credential ' +
    'revoked; credential suspended', '5. each credential act has a row');
  t.check(rowsOf('agent.lifecycle', agent.id).every(function (one) {
    return one.actor === ADMIN.name;
  }), '5. a lifecycle row names who acted');
  log.debug('Leaving history().');
}

async function attestation(t, who) {
  log.debug('Entering attestation().');
  t.log.info('=== 6. attestation at a use ===');
  const agent = agentOf(who.name);
  const issued = act('issueCredential', agent, { kind: 'spiffe',
    ref: 'spiffe://example.test/a/' + STAMP });
  const credential = issued.agent.credentials[0].id;
  const code = function () {
    return errorCodes.codeOf(agents.issuanceRefusal(agent.urn, null) || {}) ||
      '';
  };
  t.equal(code(), '', '6. with none stored and the option off it is issued');
  try {
    config.setOverride('agents.requireAttestation', true);
    t.equal(code(), STALE, '6. with none stored and the option on it is not');
  } finally {
    config.clearOverride('agents.requireAttestation');
  }
  const soon = new Date(Date.now() + HOUR).toISOString();
  const stored = await act('attestWorkload', agent, {
    credential: credential, attestation: 'a-' + STAMP, expiresAt: soon });
  t.check(stored.ok === true, 'fixture: a digest', JSON.stringify(stored));
  t.equal(code(), '', '6. with a fresh one it is issued');
  const now = Date.now;
  let later = '';
  Date.now = function () {
    return now() + 2 * HOUR;
  };
  try {
    later = code();
  } finally {
    Date.now = now;
  }
  t.equal(later, STALE, '6. past its expiry it is not, the option off');
  act('revokeCredential', agent, { credential: credential });
  t.equal(code(), STALE, '6. nor on a digest of a revoked credential');
  const real = config.value;
  let unread = '';
  const plain = agentOf(who.name);
  config.value = function (key) {
    if (key === 'agents.requireAttestation') {
      throw new Error('unreadable');
    }
    return real.apply(config, arguments);
  };
  try {
    unread = errorCodes.codeOf(agents.issuanceRefusal(plain.urn, null) || {});
  } finally {
    config.value = real;
  }
  t.equal(unread, STALE, '6. an option that cannot be read refuses');
  log.debug('Leaving attestation().');
}

function switches(t) {
  log.debug('Entering switches().');
  t.log.info('=== 7. whose the option is ===');
  const key = 'agents.requireAttestation';
  const group = 'admin.securityGroup';
  const kind = function (path, action, body, overridden) {
    const change = SecurityOperations.classify({ method: 'POST', path: path,
      action: action, body: body }, {
      settingOverridden: function () {
        return overridden === true;
      }
    });
    return change ? change.kind : '';
  };
  const named = function (setting) {
    const field = {};
    field[setting] = 'false';
    return [kind('/admin/config', 'set', { key: setting }),
      kind('/admin/config', 'reset', { key: setting }),
      kind('/admin/config', 'set-many', field),
      kind('/admin/config', 'set-many', { reset: setting }),
      kind('/admin/config', 'reset-all', {}, true),
      kind('/admin/realms', 'set', { id: 'x', key: setting }),
      kind('/admin/realms', 'unset', { id: 'x', key: setting }),
      kind('/admin/realms', 'create', { id: 'x', overrides: field })];
  };
  // `reset-all` names both, and the group is asked first.
  t.equal(named(key).join(' '), 'attestation attestation attestation ' +
    'attestation role attestation attestation attestation',
  '7. every way a body names the option is a security change');
  t.equal(named(group).join(' '), 'role role role role role role role role',
    '7. and every way one names the security group');
  t.equal(kind('/admin/config', 'reset-all', {}, false), '',
    '7. clearing every setting is not, where neither is set');
  t.equal(kind('/admin/realms', 'set', { id: 'x', key: 'mail.transport' }),
    '', '7. nor is another setting of a realm');
  log.debug('Leaving switches().');
}

function pairs(t, who) {
  log.debug('Entering pairs().');
  t.log.info('=== 8. an issuer and a subject ===');
  const a = 'https://a.example/' + STAMP;
  const b = 'https://b.example/' + STAMP;
  const sub = nodeCrypto.randomUUID();
  const one = agentOf(who.name);
  const two = agentOf(who.name);
  const three = agentOf(who.name);
  const bind = function (agent, issuer, subject) {
    return act('issueCredential', agent, { kind: 'workload', issuer: issuer,
      subject: subject });
  };
  const whose = function (issuer, subject) {
    const found = agents.act('resolveCredential', { kind: 'workload',
      issuer: issuer, subject: subject }, ADMIN);
    return found.ok === true ? found.agent.id : errorCodes.codeOf(found);
  };
  const first = bind(one, a, sub);
  t.check(first.ok === true && first.agent.credentials[0].issuer === a &&
    first.agent.credentials[0].subject === sub,
  '8. a pair is recorded as two values', JSON.stringify(first));
  t.equal(whose(b, sub), 'STS-AGENT-0013',
    '8. issuer B\'s subject is not issuer A\'s agent');
  t.check(bind(two, b, sub).ok === true && whose(a, sub) === one.id &&
    whose(b, sub) === two.id,
  '8. the same subject under two issuers is two agents',
  whose(a, sub) + ' ' + whose(b, sub));
  t.equal(errorCodes.codeOf(bind(three, a, sub)), 'STS-AGENT-0010',
    '8. the same pair is bound once');
  t.equal([whose(a, sub.toUpperCase()), whose(a.toUpperCase(), sub),
    whose(a, sub + ' '), whose(a + '/', sub)].join(' '),
  Array(4).fill('STS-AGENT-0013').join(' '),
  '8. a difference in case, a space or a slash is another name');
  t.check(bind(three, a, sub.toUpperCase()).ok === true &&
    whose(a, sub) === one.id,
  '8. and may be another agent\'s');
  t.check(bind(three, 'x', 'y","","z').ok === true &&
    whose('x","","y', 'z') === 'STS-AGENT-0013' &&
    whose('x', 'y","","z') === three.id,
  '8. no text in one part reads as the other');
  const mixed = [{ kind: 'workload', ref: sub },
    { kind: 'workload', issuer: a }, { kind: 'workload', subject: sub },
    { kind: 'workload', issuer: a, subject: 7 },
    { kind: 'workload', issuer: a, subject: sub, ref: 'x' },
    { kind: 'spiffe', issuer: a, ref: 'spiffe://example.test/p/' + STAMP }
  ].map(function (form) {
    return errorCodes.codeOf(act('issueCredential', three, form));
  });
  t.equal(mixed.join(' '), Array(6).fill('STS-AGENT-0009').join(' '),
    '8. a pair with a part missing, and one on another kind, are refused');
  const calls = function (iss, subject) {
    return errorCodes.codeOf(act('update', one, { purpose: 'by ' + STAMP },
      callerOf({ iss: 'https://here.example', sub: 'x',
        username: who.name, client_id: 'c',
        act: { iss: iss, sub: subject } }))) || 'done';
  };
  t.equal([calls(a, sub), calls('https://c.example', sub),
    calls(a, sub.replace(/^./, 'z')), calls('https://here.example', one.urn),
    calls('https://c.example', one.urn)].join(' '),
  'STS-AGENT-0004 done done STS-AGENT-0004 done',
  '8. an actor another issuer named is an agent by the pair, and one this ' +
    'service named by its own id');
  const credential = first.ok ? first.agent.credentials[0].id : '';
  const rotated = act('rotateCredential', one, { credential: credential,
    issuer: b, subject: sub });
  t.equal(errorCodes.codeOf(rotated), 'STS-AGENT-0010',
    '8. a rotation does not take another agent\'s pair');
  t.check(act('rotateCredential', one, { credential: credential, issuer: a,
    subject: 'next-' + sub }).ok === true &&
    whose(a, 'next-' + sub) === one.id &&
    whose(a, sub) === 'STS-AGENT-0013',
  '8. and one to a free pair moves the name');
  log.debug('Leaving pairs().');
}

async function run(t) {
  log.debug('Entering run().');
  const who = personOf('stew-a-' + STAMP);
  t.check(!!who.dn, 'fixture: a person', JSON.stringify(who));
  cascades(t, who);
  parties(t, who);
  stewards(t, who);
  history(t, who);
  pairs(t, who);
  await attestation(t, who);
  switches(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_stewards',
  describe: 'Who may change an agent, what a change stores, and the ' +
    'evidence a use needs (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    require('./tools/delegators_hold_all').during(run))
};
