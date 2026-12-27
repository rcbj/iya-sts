// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approvers.js
//
// ===========================================================================
// WHO APPROVES WHAT AN AGENT ASKS (#3028, section 12), in process.
//
// The real register, directory, account states and mail addresses. Only what
// a delegator holds is answered for it.
//
//   A  the person who made the delegation, by themselves or through a chain
//   B  a group, an application: the sponsor when that is a person
//   C  the backup approver group of the delegation the chain begins with,
//      and never a delegating or a sponsoring one
//   D  nobody, for a chain that cannot be read or has ended
//   E  a disabled or unknown person is not available
//   F  a member without an address, or disabled, is not asked
//   I  a directory that cannot be read is not "nobody" (#3404)
//   G  what a delegation covers: its own lists, or those above it
//   H  the agents of a chain, the one that acts for the person first, for as
//      long as the register has it, and on the session list and its log row
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const AgentApprovers = require('../common/agent_approvers');
const accountState = require('../common/account_state');
const agents = require('../common/agents');
const audit = require('../common/audit');
const sessions = require('../common/agent_sessions');
const { AgentSessionsApi } = require('../mgmt-api/agent_sessions_api');
const applications = require('../common/applications');
const approvals = require('../common/agent_approvals');
const delegations = require('../common/agent_delegations');
const credentials = require('../common/credentials');
const errorCodes = require('../common/error_codes');
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({ name: 'agent_approvers',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = Date.now().toString(36);
const FUTURE = '2099-01-01T00:00:00Z';
const AUDIENCE = 'https://approvers.example';

function person(name, mail) {
  log.debug('Entering person(). ' + name);
  const username = 'apr-' + name + '-' + STAMP;
  ldap.createUser(username, { invent: false, attributes: Object.assign(
    { cn: name, sn: name }, mail ? { mail: username + '@a.example' } : {}) });
  log.debug('Leaving person().');
  return { name: username, dn: ldap.groupsOfUser(username).dn };
}

function agent(t, owner, name) {
  log.debug('Entering agent(). ' + name);
  const made = agents.act('create', { owner: owner, sponsor: owner,
    purpose: name + ' ' + STAMP }, 'the-admin');
  const id = made && made.agent ? made.agent.id : '';
  const on = agents.act('activate', { id: id }, 'the-admin');
  t.check(on && on.ok === true, 'fixture: the agent ' + name,
          JSON.stringify(on));
  log.debug('Leaving agent().');
  return 'urn:uuid:' + id;
}

function delegate(t, from, to, sponsor, more) {
  log.debug('Entering delegate().');
  const made = delegations.grant(Object.assign({ delegator: from,
    delegate: to, sponsor: sponsor, expiresAt: FUTURE, scopes: [],
    heldScopes: [], audiences: [AUDIENCE], approval: 'ciba',
    operations: ['read'] }, more || {}));
  t.check(made && made.ok === true, 'fixture: ' + from + ' to ' + to,
          JSON.stringify(made));
  log.debug('Leaving delegate().');
  return made && made.relationship ? made.relationship.id : '';
}

function same(t, id, who, group, what) {
  log.debug('Entering same().');
  const got = AgentApprovers.of(id);
  t.check(got.person === who && ldap.normalizeDn(got.group || '') ===
    ldap.normalizeDn(group || ''), what, JSON.stringify(got));
  log.debug('Leaving same().');
}

// `chain` is `[first link, second link, upper agent, lower agent]`.
function through(t, chain) {
  log.debug('Entering through().');
  const [first, below, upper, lower] = chain;
  t.equal(AgentApprovers.agents(below).join(), [upper, lower].join(),
    'H. the one that acts for her first, and the gateway last');
  t.equal(AgentApprovers.agents(first).join(), upper, 'H. one link, one agent');
  t.equal(AgentApprovers.agents('no-such').length, 0, 'H. none, none');
  t.equal(AgentApprovers.nameOf(upper), 'Helper ' + STAMP,
    'H. by the name it is registered under');
  t.check(AgentApprovers.nameOf(lower) === '' &&
    AgentApprovers.nameOf('urn:uuid:none') === '', 'H. or by none');
  const opened = sessions.resolve({ agentId: lower, delegationId: below,
                                    audience: AUDIENCE });
  t.check(opened.ok === true, 'fixture: a session', JSON.stringify(opened));
  const said = audit.list().filter(function (row) {
    return row.action === 'agent.session.opened' &&
      row.target === opened.session.id;
  })[0] || { detail: {} };
  t.equal(said.detail.agents, upper + ', ' + lower,
    'H. the log row of the session names both');
  const api = new AgentSessionsApi(AgentSessionsApi.defaultDeps());
  t.equal(api.actingIn(opened.session).agents.join(),
    [upper, lower].join(), 'H. and so does the session itself');
  log.debug('Leaving through().');
}

// What `agent_approvals.ts` asks before it asks anybody.
function covering(t, from, next) {
  log.debug('Entering covering().');
  const covers = approvals.deps.covers;
  const rows = AUDIENCE + '/records';
  const free = delegate(t, from, next(), from);
  t.equal(covers(free, 'anything', 'any thing'), false,
    'G. a delegation that lists neither covers nothing');
  const upper = next();
  const lower = next();
  const listed = delegate(t, from, upper, from, { operations: ['delete'],
    resources: [rows, 'tool-1'], depth: 2, delegates: [lower] });
  [['delete', rows, true], ['delete', rows + '/7', true],
   ['delete', 'tool-1', true], ['read', rows, false],
   ['Delete', rows, false], ['delete', AUDIENCE, false],
   ['delete', rows + '2', false], ['delete', 'tool-1/x', false],
   ['delete', rows + '/../admin', false],
   ['delete', rows + '/%2e%2e/admin', false],
   ['delete', rows + '/..%2fadmin', false],
   ['delete', rows.replace('https://', 'https://x@') + '/7', false]]
    .forEach(function (one) {
      t.equal(covers(listed, one[0], one[1]), one[2],
        'G. ' + one[0] + ' on ' + one[1]);
    });
  const below = delegate(t, upper, lower, from, { parent: listed,
    operations: ['delete'], resources: [] });
  t.check(!covers(below, 'delete', rows) && !covers(below, 'read', rows),
    'G. nor does one below it that lists no resource');
  t.equal(covers('no-such', 'delete', rows), false,
    'G. and one that is not there covers nothing');
  log.debug('Leaving covering().');
}

// Whether `fn` throws while a member of `holder` does.
function throwsWithout(holder, member, fn) {
  log.debug('Entering throwsWithout(). ' + member);
  const real = holder[member];
  let thrown = false;
  holder[member] = function () {
    throw new Error('the directory is down');
  };
  try {
    fn();
  } catch (e) {
    log.debug('Caught in throwsWithout(): ' + e.message);
    thrown = true;
  } finally {
    holder[member] = real;
  }
  log.debug('Leaving throwsWithout(). ' + thrown);
  return thrown;
}

function unread(t, id, groupDn, delegator, agentId) {
  log.debug('Entering unread().');
  const register = new agents.Agents(
    agents.Agents.defaultDeps());
  t.check(throwsWithout(credentials.directoryInstalled(),
    'readDelegationFacts', () => AgentApprovers.of(id)),
  'I. a person who cannot be read is not nobody');
  const who = AgentApprovers.of(id).person;
  for (const [holder, member] of [
    [credentials.directoryInstalled(), 'readDelegationFacts'],
    [credentials, 'accountDisabledState']]) {
    t.check(throwsWithout(holder, member,
      () => AgentApprovers.available(who)),
    'I. whether they can answer is not no: ' + member);
  }
  t.check(throwsWithout(ldap, 'readGroupEntry',
    () => register.groupDn(groupDn)), 'I. nor is a group');
  let granted = null;
  throwsWithout(ldap, 'readGroupEntry', function () {
    granted = delegations.grant({ delegator: delegator, delegate: agentId,
      sponsor: delegator, expiresAt: FUTURE, operations: ['read'],
      approval: 'ciba', audiences: [AUDIENCE],
      backupApproverGroup: groupDn });
  });
  t.equal(errorCodes.codeOf(granted || {}), 'STS-AGENT-0746',
    'I. nor a backup approver group, when a delegation names it');
  t.check(throwsWithout(ldap, 'readGroupEntry',
    () => agents.principal(groupDn)), 'I. nor is whoever has a name');
  t.equal(register.groupDn('apr-none-' + STAMP), '',
    'I. a group that is not there is none');
  log.debug('Leaving unread().');
}

async function cases(t) {
  log.debug('Entering cases().');
  const alice = person('alice', true);
  const bob = person('bob', true);
  const carol = person('carol', true);
  const dave = person('dave', false);
  const group = 'apr-group-' + STAMP;
  ldap.createGroup(group, { members: [bob.name, carol.name, dave.name] });
  const groupDn = 'cn=' + group + ',' + ldap.groupsDn();
  const other = 'apr-other-' + STAMP;
  ldap.createGroup(other, { members: [bob.name] });
  const otherDn = 'cn=' + other + ',' + ldap.groupsDn();
  applications.createApplication({ identifier: 'apr-app-' + STAMP });
  const app = 'cn=apr-app-' + STAMP + ',' +
    ldap.groupsDn().replace(/^ou=[^,]+/i, 'ou=applications');
  // A direction holds one delegation, so each case has agents of its own.
  let made = 0;
  const next = function () {
    log.debug('Entering next().');
    made += 1;
    log.debug('Leaving next().');
    return agent(t, alice.name, 'a' + made);
  };
  covering(t, alice.dn, next);
  unread(t, delegate(t, alice.dn, next(), bob.dn), groupDn, alice.dn,
    next());
  same(t, delegate(t, alice.dn, next(), bob.dn), alice.name, '',
    'A. the person who made it, and not its sponsor');
  const upper = next();
  const lower = next();
  const first = delegate(t, alice.dn, upper, bob.dn, { depth: 2,
    delegates: [lower], backupApproverGroup: groupDn });
  const below = delegate(t, upper, lower, bob.dn, { parent: first });
  same(t, below, alice.name, groupDn,
    'A. below an agent, the person and the group the chain begins with');
  agents.act('update', { id: upper.replace('urn:uuid:', ''),
    displayName: 'Helper ' + STAMP }, 'the-admin');
  through(t, [first, below, upper, lower]);
  const child = delegations.grant({ delegator: upper, delegate: next(),
    sponsor: bob.dn, parent: first, backupApproverGroup: otherDn });
  t.equal(errorCodes.codeOf(child), 'STS-AGENT-0707',
    'C. one that is passed on names no group of its own');
  t.equal(delegations.read(below).relationship.backupApproverGroup, null,
    'C. and stores none');
  const consoles = ['admin.readGroup', 'admin.writeGroup',
                    'admin.securityGroup'].map(function (key) {
    const name = require('../common/config').value(key);
    ldap.createGroup(name, { members: [bob.name] });
    return name;
  });
  t.check(consoles.every((one) => require('../common/agent_governance')
    .groupDnOf(one)), 'fixture: the groups of the console roles are groups');
  [alice.dn, 'apr-none-' + STAMP, app].concat(consoles, consoles.map((one) =>
    'cn=' + one + ',' + ldap.groupsDn())).forEach(function (one) {
    t.equal(errorCodes.codeOf(delegations.grant({ delegator: alice.dn,
      delegate: next(), sponsor: alice.dn, expiresAt: FUTURE,
      backupApproverGroup: one, operations: ['read'] })), 'STS-AGENT-0706',
    'C. ' + one.split(',')[0] + ' is no group');
  });
  same(t, delegate(t, groupDn, next(), alice.dn), alice.name, '',
    'B. a group made it: the sponsor, and the group is not asked');
  same(t, delegate(t, app, next(), alice.dn), alice.name, '',
    'B. an application made it: the sponsor');
  same(t, delegate(t, groupDn, next(), otherDn), '', '',
    'C. a group sponsored by a group, and none named: nobody');
  same(t, delegate(t, app, next(), otherDn, { backupApproverGroup: group }),
    '', groupDn, 'C. and the one that is named, by its name');
  same(t, delegate(t, app, next(), otherDn), '', '',
    'C. an application, and a sponsor that is a group: nobody');
  same(t, delegate(t, app, next(), app), '', '',
    'D. an application and nobody else: nobody');
  same(t, 'no-such-relationship', '', '', 'D. no relationship: nobody');
  const revoked = delegations.revoke(first);
  t.check(revoked && revoked.ok === true, 'fixture: the first is revoked',
          JSON.stringify(revoked));
  same(t, below, '', '', 'D. an ended chain: nobody');
  t.equal(AgentApprovers.agents(below).join(), [upper, lower].join(),
    'H. and once it has ended, whose it was');

  t.equal(AgentApprovers.available(alice.name), true, 'E. she can answer');
  t.equal(AgentApprovers.available('nobody-' + STAMP), false,
    'E. a person who is not there cannot');
  t.equal(AgentApprovers.available(''), false, 'E. nor can no name');
  t.check(AgentApprovers.memberOf(bob.name, groupDn) &&
    !AgentApprovers.memberOf(alice.name, groupDn) &&
    !AgentApprovers.memberOf(bob.name, ''),
  'F. a member is one the directory lists');
  t.equal((await AgentApprovers.members(groupDn)).sort().join(),
    [bob.name, carol.name].sort().join(),
    'F. a member without an address is not asked');
  accountState.setDisabled(carol.name, true, { actor: 'the-admin' });
  t.equal(AgentApprovers.available(carol.name), false,
    'E. a disabled person cannot answer');
  t.equal((await AgentApprovers.members(groupDn)).join(), bob.name,
    'F. nor is one asked');
  t.equal((await AgentApprovers.members('')).length, 0, 'F. no group: none');
  log.debug('Leaving cases().');
}

module.exports = {
  name: 'agent_approvers',
  describe: 'who is asked to approve an agent\'s transaction, from the ' +
            'register and the directory (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    require('./tools/delegators_hold_all').during(cases))
};
