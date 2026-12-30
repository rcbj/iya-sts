// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_host_supervisors.js
//
// ===========================================================================
// AN AGENT HOST NAMES ITS OWN AGENT SUPERVISORS (#3523), over the real
// directory, agent register, hosts, holds, access-control policy, notices and
// portal operations, in a realm of its own. Every assertion is on what this
// test made.
//
// 1. A host's own supervisor sees and acts on the agents of that host, and
//    on no other host's; the realm's supervisor no longer does on an agent
//    whose only host names its own, and still does on the others'.
// 2. An agent on two hosts, one with its own supervisors and one without, is
//    supervised by both.
// 3. A group a host names counts for each of its members, read at every
//    question; somebody taken off a host loses it at their next request.
// 4. Holds: placed and seen at the hosts somebody supervises, and only
//    those.
// 5. Notices go to the hosts' own supervisors, to the realm's where a host
//    names none, and to the administrators where nobody can be told.
// 6. An owner or an operator is not named their own host's supervisor, by
//    themselves or through a group; the user portal changes nobody.
// 7. Two copies of a host changed at once keep both changes, and two
//    changes to the supervisors end the same on both copies.
// 8. Two-person approval holds a change to who supervises a host.
// ===========================================================================

delete process.env.CONFIG_FILE;

const assert = require('assert');
const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const rbac = require('../admin-ui/admin_rbac');
const accountState = require('../common/account_state');
const administration = require('../common/agent_administration');
const agents = require('../common/agents');
const applications = require('../common/applications');
const errorCodes = require('../common/error_codes');
const hosts = require('../common/agent_hosts');
const HttpStatus = require('../common/http_status');
const i18n = require('../common/i18n');
const notices = require('../common/agent_notices');
const portal = require('../portal/portal_agent_supervision');
const realms = require('../common/realms');
const dualControl = require('../admin-core/dual_control');
const hostsApi = require('../mgmt-api/agent_hosts_api');

const log = require('bunyan').createLogger({ name: 'agent_host_supervisors',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const REALM = 'hsup' + STAMP;
const GROUP = 'realm-watch-' + STAMP;
const HOST_GROUP = 'alpha-watch-' + STAMP;
const SETTING = 'roles.agentSupervisorGroup';
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const NOT_ONE = 'STS-AGENT-0886';
const OWN_SUPERVISOR = 'STS-AGENT-0927';

function personOf(name) {
  log.debug('Entering personOf(). ' + name);
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Host', sn: 'Watcher',
    mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  assert.ok(made && made.dn, JSON.stringify(made));
  return made.dn;
}

// One operation as the account API calls it: { status, code, body }.
async function call(operationId, who, input) {
  log.debug('Entering call(). ' + operationId + ' as ' + who);
  const out = { status: 0, code: '', body: null };
  const ctx = { BASE: '/account-api', PORTAL: '/portal',
    translatorFor: function () {
      return i18n.translator(['en']);
    },
    json: function (res, status, body) {
      out.status = status;
      out.body = body;
    },
    refuse: function (res, status, code, errors, extra) {
      out.status = status;
      out.code = code;
      out.body = Object.assign({ ok: false, errors: errors }, extra || {});
    } };
  const row = portal.accountOperations(ctx).find(function (one) {
    return one.operationId === operationId;
  });
  await row.handler({}, {}, { username: who }, input);
  log.debug('Leaving call(). ' + out.status + ' ' + out.code);
  return out;
}

function one(who, agent) {
  log.debug('Entering one().');
  log.debug('Leaving one().');
  return call('getSupervisedAgent', who, { query: { id: agent } });
}

// An act on an agent with the mark of the state it is in now.
function onAgent(who, agent, what) {
  log.debug('Entering onAgent(). ' + what);
  const held = agents.one(agent);
  const change = agents.Agents.changeView(held.lifecycleChange) || {};
  log.debug('Leaving onAgent().');
  return call('superviseAgent', who, { body: { on: 'agent', act: what,
    id: agent, seen: held.lifecycle + '@' + String(change.at || '') } });
}

// The ids a supervisor's list shows of one kind.
async function listed(who, show) {
  log.debug('Entering listed(). ' + show);
  const got = await call('getAgentSupervision', who,
                         { query: { show: show } });
  assert.strictEqual(got.status, HttpStatus.OK, JSON.stringify(got));
  log.debug('Leaving listed().');
  return { ids: got.body.rows.map((row) => row.id), view: got.body };
}

function agentOf(owner) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', { owner: owner, sponsor: owner,
    purpose: 'host supervision ' + STAMP }, ADMIN);
  assert.ok(made.ok, JSON.stringify(made));
  const started = agents.act('activate', { id: made.agent.id }, ADMIN);
  assert.ok(started.ok, JSON.stringify(started));
  log.debug('Leaving agentOf().');
  return made.agent.id;
}

// A host of an application of its own, with the supervisors given.
function hostOf(t, name, owner, supervisors) {
  log.debug('Entering hostOf(). ' + name);
  const client = name + '-' + STAMP;
  const app = applications.createApplication({ identifier: client,
    protocols: ['oauth2'], fields: { oauthClientId: [client] } });
  const host = hosts.create(ADMIN, { displayName: 'Host ' + name,
    owners: [owner], clientId: client, supervisors: supervisors });
  t.check(app.ok && host.ok, 'fixture: the host ' + name,
    JSON.stringify([app, host]).slice(0, 400));
  log.debug('Leaving hostOf().');
  return { client: client, id: host.host.id };
}

// Binds an agent to a host's client, which is what puts it on the host.
function runsAt(agent, host) {
  log.debug('Entering runsAt().');
  const made = agents.act('issueCredential', { id: agent,
    kind: 'oauth-client', ref: host.client }, ADMIN);
  assert.ok(made.ok, JSON.stringify(made));
  log.debug('Leaving runsAt().');
}

function refused(t, answer, what) {
  log.debug('Entering refused().');
  t.check(answer.status >= HttpStatus.BAD_REQUEST &&
    JSON.stringify(answer.body).indexOf('STS-') < 0, what,
  JSON.stringify(answer));
  log.debug('Leaving refused().');
}

async function whoSeesWhat(t, cast) {
  log.debug('Entering whoSeesWhat().');
  t.log.info('=== 1. a host\'s own supervisors, and the realm\'s ===');
  ['onA', 'onB', 'onC', 'onDE', 'nowhere'].forEach(function (name) {
    const done = agents.act('quarantine', { id: cast[name] }, ADMIN);
    assert.ok(done.ok, JSON.stringify(done));
  });
  const ada = await listed('hxada', 'quarantined');
  t.check(ada.ids.indexOf(cast.onA) >= 0 && ada.ids.indexOf(cast.onDE) >= 0 &&
    ada.ids.indexOf(cast.onB) < 0 && ada.ids.indexOf(cast.onC) < 0 &&
    ada.ids.indexOf(cast.nowhere) < 0 && ada.ids.length === 2,
  '1. a host\'s supervisor is shown the agents of that host, and no other',
  JSON.stringify(ada.ids));
  const counted = ada.view.waiting.find((row) => row.show === 'quarantined');
  t.equal(counted.count, 2, '1. and they are counted from its index');
  const rex = await listed('hxrex', 'quarantined');
  t.check(rex.ids.indexOf(cast.onA) < 0 && rex.ids.indexOf(cast.onB) < 0 &&
    [cast.onC, cast.onDE, cast.nowhere].every((id) =>
      rex.ids.indexOf(id) >= 0),
  '1. the realm\'s supervisor is not shown an agent whose only host names ' +
    'its own', JSON.stringify(rex.ids));
  t.equal((await one('hxada', cast.onA)).status, HttpStatus.OK,
    '1. the host\'s supervisor opens its agent');
  const notTheirs = await one('hxada', cast.onB);
  t.check(notTheirs.status >= HttpStatus.BAD_REQUEST &&
    notTheirs.code === NOT_ONE, '1. and not another host\'s',
  JSON.stringify(notTheirs));
  const realmTries = await one('hxrex', cast.onA);
  t.check(realmTries.status >= HttpStatus.BAD_REQUEST &&
    realmTries.code === NOT_ONE,
  '1. nor does the realm\'s supervisor open the first',
  JSON.stringify(realmTries));
  const released = await onAgent('hxada', cast.onA, 'releaseQuarantine');
  t.check(released.status === HttpStatus.OK &&
    agents.one(cast.onA).lifecycle === 'suspended',
  '1. the host\'s supervisor releases its agent', JSON.stringify(released));
  refused(t, await onAgent('hxada', cast.onB, 'releaseQuarantine'),
    '1. and not another host\'s');
  refused(t, await onAgent('hxrex', cast.onA, 'resume'),
    '1. the realm\'s supervisor does not resume it');
  t.equal(agents.one(cast.onA).lifecycle, 'suspended',
    '1. which is still suspended');
  const realmAct = await onAgent('hxrex', cast.onC, 'releaseQuarantine');
  t.check(realmAct.status === HttpStatus.OK,
    '1. the realm\'s supervisor still acts on a host that names nobody',
    JSON.stringify(realmAct));
  const nowhere = await onAgent('hxrex', cast.nowhere, 'releaseQuarantine');
  t.check(nowhere.status === HttpStatus.OK,
    '1. and on an agent on no host', JSON.stringify(nowhere));
  refused(t, await onAgent('hxada', cast.nowhere, 'suspend'),
    '1. which the host\'s supervisor does not');
  const bob = await listed('hxbob', 'quarantined');
  t.check(bob.ids.length === 1 && bob.ids[0] === cast.onB,
    '1. the other host\'s supervisor sees its one agent',
    JSON.stringify(bob.ids));
  log.debug('Leaving whoSeesWhat().');
}

async function twoHosts(t, cast) {
  log.debug('Entering twoHosts().');
  t.log.info('=== 2. an agent on two hosts ===');
  t.check((await one('hxada', cast.onDE)).status === HttpStatus.OK &&
    (await one('hxrex', cast.onDE)).status === HttpStatus.OK,
  '2. both the host\'s and the realm\'s supervisor open it');
  const first = await onAgent('hxada', cast.onDE, 'releaseQuarantine');
  const second = await onAgent('hxrex', cast.onDE, 'resume');
  t.check(first.status === HttpStatus.OK && second.status === HttpStatus.OK &&
    agents.one(cast.onDE).lifecycle === 'active',
  '2. and each acts on it', JSON.stringify([first, second]));
  log.debug('Leaving twoHosts().');
}

async function groupsAndRemoval(t, cast) {
  log.debug('Entering groupsAndRemoval().');
  t.log.info('=== 3. a group, read at every question ===');
  const before = await one('hxgus', cast.onA);
  t.equal(before.code, NOT_ONE,
    '3. somebody not yet in the host\'s group is not its supervisor');
  const joined = ldap.addGroupMember(HOST_GROUP, cast.gus);
  t.check(joined && joined.ok !== false, 'fixture: gus joins the group',
    JSON.stringify(joined));
  t.equal((await one('hxgus', cast.onA)).status, HttpStatus.OK,
    '3. at the next request they are');
  const off = hosts.update(ADMIN, cast.a.id, { supervisors: [cast.ada] });
  t.check(off.ok === true &&
    off.host.supervisors.length === 1, 'fixture: the group is taken off',
  JSON.stringify(off).slice(0, 400));
  t.equal((await one('hxgus', cast.onA)).code, NOT_ONE,
    '3. a supervisor taken off a host loses it at their next request');
  t.equal((await one('hxada', cast.onA)).status, HttpStatus.OK,
    '3. and the one left keeps it');
  log.debug('Leaving groupsAndRemoval().');
}

async function theHolds(t, cast) {
  log.debug('Entering theHolds().');
  t.log.info('=== 4. holds ===');
  const place = function (who, host) {
    return call('superviseAgent', who, { body: { on: 'hold', act: 'place',
      person: 'hxown', host: host, reason: 'checking' } });
  };
  const atA = await place('hxada', cast.a.id);
  t.check(atA.status === HttpStatus.OK,
    '4. a host\'s supervisor places a hold there', JSON.stringify(atA));
  refused(t, await place('hxada', cast.b.id), '4. and not at another host');
  refused(t, await place('hxrex', cast.a.id),
    '4. nor does the realm\'s supervisor place one there');
  const atC = await place('hxrex', cast.c.id);
  t.check(atC.status === HttpStatus.OK,
    '4. the realm\'s does at a host that names nobody', JSON.stringify(atC));
  const hostOfRow = function (row) {
    return row.host;
  };
  const adaHeld = (await listed('hxada', 'held')).view.rows.map(hostOfRow);
  const rexHeld = (await listed('hxrex', 'held')).view.rows.map(hostOfRow);
  t.check(adaHeld.length === 1 && adaHeld[0] === cast.a.id &&
    rexHeld.indexOf(cast.a.id) < 0 && rexHeld.indexOf(cast.c.id) >= 0,
  '4. each is shown the holds of the hosts they supervise',
  JSON.stringify([adaHeld, rexHeld]));
  const lift = (await listed('hxada', 'held')).view.rows[0];
  refused(t, await call('superviseAgent', 'hxrex', { body: { on: 'hold',
    act: 'restore', id: lift.id } }),
  '4. the realm\'s supervisor does not lift it');
  t.equal((await call('superviseAgent', 'hxada', { body: { on: 'hold',
    act: 'restore', id: lift.id } })).status, HttpStatus.OK,
  '4. the host\'s does');
  log.debug('Leaving theHolds().');
}

function told(ref, about) {
  log.debug('Entering told(). ' + ref);
  notices.announce(Object.assign({ person: 'hxown', kind: 'agent-state',
    ref: ref, values: { agent: 'A', state: 'suspended', reason: 'odd',
      actor: 'root' } }, about));
  const out = ['own', 'ada', 'bob', 'gus', 'rex', 'adm'].filter(
    function (name) {
      return notices.list('hx' + name).some(function (row) {
        return row.ref === ref;
      });
    }).join(' ');
  log.debug('Leaving told(). ' + out);
  return out;
}

function theNotices(t, cast) {
  log.debug('Entering theNotices().');
  t.log.info('=== 5. who is told ===');
  const n = 'n-' + STAMP + '-';
  t.equal(told(n + 1, { agent: cast.onA }), 'own ada',
    '5. of an agent on a host that names its own, its supervisors');
  t.equal(told(n + 2, { agent: cast.onDE }), 'own ada rex',
    '5. of one on two hosts, those of each');
  t.equal(told(n + 3, { agent: cast.nowhere }), 'own rex',
    '5. of one on no host, the realm\'s');
  t.equal(told(n + 4, { agent: cast.onC }), 'own rex',
    '5. of one on a host that names nobody, the realm\'s');
  t.equal(told(n + 5, { host: cast.b.id, kind: 'hold-placed',
    values: { user: 'hxown', actor: 'x', host: 'Host b' } }), 'own bob',
  '5. of a hold, the host\'s');
  accountState.setDisabled('hxbob', true);
  t.equal(told(n + 6, { agent: cast.onB }), 'own adm',
    '5. where none of the host\'s can be told, the administrators');
  accountState.setDisabled('hxbob', false);
  log.debug('Leaving theNotices().');
}

async function notTheirOwn(t, cast) {
  log.debug('Entering notTheirOwn().');
  t.log.info('=== 6. nobody supervises their own host ===');
  // An administrator of the realm who owns a host.
  const adminOf = function (name) {
    return administration.describe({ name: name, kind: 'person',
      realm: REALM, standing: ['administrator'] });
  };
  const boss = adminOf('hxown');
  const self = hosts.update(boss, cast.c.id, { supervisors: [cast.own] });
  t.check(self.ok === false &&
    errorCodes.codeOf(self) === OWN_SUPERVISOR &&
    (hosts.supervisorsOf(cast.c.id) || []).length === 0,
  '6. an owner who names themselves is refused, and nothing changes',
  JSON.stringify(self));
  const group = ldap.createGroup('owners-' + STAMP, { members: [cast.own] });
  t.check(group && group.ok !== false, 'fixture: a group the owner is in',
    JSON.stringify(group));
  const groupDn = ldap.groupDnFor('owners-' + STAMP);
  const viaGroup = hosts.update(adminOf('hxown'), cast.c.id,
    { supervisors: [groupDn] });
  t.equal(errorCodes.codeOf(viaGroup), OWN_SUPERVISOR,
    '6. so is one who names a group they are in');
  const self2 = 'self-' + STAMP;
  const app = applications.createApplication({ identifier: self2,
    protocols: ['oauth2'], fields: { oauthClientId: [self2] } });
  const made = hosts.create(adminOf('hxada'), { displayName: 'Self ' + STAMP,
    owners: [cast.ada], clientId: self2, supervisors: [cast.ada] });
  t.check(app.ok && made.ok === false &&
    errorCodes.codeOf(made) === OWN_SUPERVISOR,
  '6. nor does an administrator make a host they own with themselves as ' +
    'its supervisor', JSON.stringify(made));
  const became = hosts.update(adminOf('hxada'), cast.a.id,
    { operators: [cast.ada] });
  t.check(errorCodes.codeOf(became) === OWN_SUPERVISOR &&
    hosts.get(cast.a.id, false).host.operators.length === 0,
  '6. nor does a supervisor make themselves an operator of the host',
  JSON.stringify(became));
  const other = hosts.update(ADMIN, cast.c.id, { supervisors: [cast.bob] });
  t.check(other.ok === true && other.host.supervisors.length === 1,
    '6. an administrator names somebody else', JSON.stringify(other));
  hosts.update(ADMIN, cast.c.id, { supervisors: [] });
  // The user portal does not change them, whatever it is sent.
  const person = administration.fromPortal({ username: 'hxown' });
  const portalTry = administration.decide({ kind: 'agent-host',
    id: cast.c.id, act: 'update', caller: person, attributes:
      ['supervisors'], relations: administration.objectFacts(person,
      'agent-host', cast.c.id).relations });
  t.equal(errorCodes.codeOf(portalTry), 'STS-AGENT-0928',
    '6. an owner does not change them in the portal');
  log.debug('Leaving notTheirOwn().');
}

function atOnce(t, cast) {
  log.debug('Entering atOnce().');
  t.log.info('=== 7. two copies of one host ===');
  const Hosts = hosts.constructor;
  const row = JSON.parse(JSON.stringify(hosts.deps.hosts.get(cast.c.id)));
  const nodeOf = function () {
    const local = new Hosts(Object.assign({}, Hosts.localStores(),
      { applications: hosts.deps.applications }));
    local.deps.hosts.put(row.id, JSON.parse(JSON.stringify(row)));
    return local;
  };
  const here = nodeOf();
  const there = nodeOf();
  const a = here.update(ADMIN, row.id, { supervisors: [cast.ada] });
  const b = there.update(ADMIN, row.id, { operators: [cast.bob] });
  t.check(a.ok && b.ok, 'fixture: each copy is changed', JSON.stringify([a,
    b]).slice(0, 400));
  const merge = Hosts.HOST_ROWS.mergeRow;
  const mine = here.deps.hosts.get(row.id);
  const theirs = there.deps.hosts.get(row.id);
  const both = [merge(mine, theirs), merge(theirs, mine)];
  t.check(both.every((one) => one.supervisors.length === 1 &&
    one.operators.length === 1) &&
    JSON.stringify(both[0]) === JSON.stringify(both[1]),
  '7. a change to the supervisors and one to the operators are both kept',
  JSON.stringify(both));
  const also = there.update(ADMIN, row.id, { supervisors: [cast.bob] });
  const again = there.update(ADMIN, row.id, { supervisors: [cast.gus] });
  t.check(also.ok && again.ok, 'fixture: the other copy changes them twice');
  const later = [merge(here.deps.hosts.get(row.id),
    there.deps.hosts.get(row.id)), merge(there.deps.hosts.get(row.id),
    here.deps.hosts.get(row.id))];
  t.check(JSON.stringify(later[0].supervisors) ===
    JSON.stringify(later[1].supervisors) &&
    JSON.stringify(later[0].supervisors) ===
    JSON.stringify(there.deps.hosts.get(row.id).supervisors),
  '7. two changes to them end the same on both copies: the one written ' +
    'more often', JSON.stringify(later.map((one) => one.supervisors)));
  const old = Object.assign({}, row, { revs: Object.assign({}, row.revs) });
  delete old.supervisors;
  delete old.revs.supervisors;
  t.check(Array.isArray(merge(old, old).supervisors) &&
    merge(old, mine).supervisors.length === 1,
  '7. a copy stored before them names none', JSON.stringify(merge(old, old)));
  log.debug('Leaving atOnce().');
}

function heldForTwo(t, cast) {
  log.debug('Entering heldForTwo().');
  t.log.info('=== 8. two-person approval ===');
  const control = new dualControl.DualControl(
    dualControl.DualControl.defaultDeps());
  control.on = function () {
    return true;
  };
  const held = function (operationId, body) {
    return !!control.heldRowFor({ operationId: operationId, body: body });
  };
  const now = hosts.supervisorsOf(cast.a.id);
  t.check(held('updateAgentHost', { host: cast.a.id,
    supervisors: [cast.bob] }) &&
    held('createAgentHost', { displayName: 'x', owners: ['hxown'],
      supervisors: ['hxada'] }),
  '8. a change to who supervises a host, or a host made with its own, is ' +
    'held');
  t.check(!held('updateAgentHost', { host: cast.a.id, supervisors: now }) &&
    !held('updateAgentHost', { host: cast.a.id, supervisors: ['hxada'] }) &&
    !held('updateAgentHost', { host: cast.a.id, displayName: 'Renamed' }) &&
    !held('createAgentHost', { displayName: 'x', owners: ['hxown'] }),
  '8. the supervisors sent back as they are, by DN or by name, are not, ' +
    'and nor is any other change', JSON.stringify(now));
  const off = new dualControl.DualControl(
    dualControl.DualControl.defaultDeps());
  off.on = function () {
    return false;
  };
  t.check(!off.heldRowFor({ operationId: 'updateAgentHost',
    body: { host: cast.a.id, supervisors: [cast.bob] } }),
  '8. and with it off nothing is');
  log.debug('Leaving heldForTwo().');
}

function theDoor(t, cast) {
  log.debug('Entering theDoor().');
  t.log.info('=== 9. the management API takes names ===');
  const api = new hostsApi.AgentHostsApi(
    hostsApi.AgentHostsApi.defaultDeps());
  const named = api.withPrincipals({ supervisors: ['hxada', HOST_GROUP] });
  t.check(named.ok === true &&
    named.body.supervisors[0].toLowerCase() === cast.ada.toLowerCase() &&
    /^cn=/i.test(named.body.supervisors[1]),
  '9. a username and a group name are the DNs the register stores',
  JSON.stringify(named));
  const nobody = api.withPrincipals({ supervisors: ['nobody-' + STAMP] });
  t.check(nobody.ok === false &&
    errorCodes.codeOf(nobody) === 'STS-AGENT-0313',
  '9. a name that is nobody is refused', JSON.stringify(nobody));
  log.debug('Leaving theDoor().');
}

async function run(t) {
  log.debug('Entering run().');
  const made = realms.create({ id: REALM, domain: REALM + '.example.net',
    name: 'agent host supervisors (#3523)' });
  t.check(made.ok !== false, 'fixture: a realm', JSON.stringify(made));
  await realms.run(REALM, async function () {
    const cast = {};
    ['ada', 'bob', 'gus', 'rex', 'own', 'adm'].forEach(function (name) {
      cast[name] = personOf('hx' + name);
    });
    const realmGroup = ldap.createGroup(GROUP, { members: [cast.rex] });
    const hostGroup = ldap.createGroup(HOST_GROUP, { members: [cast.ada] });
    t.check(realmGroup && realmGroup.ok !== false && hostGroup &&
      hostGroup.ok !== false, 'fixture: the two groups');
    realms.setOverride(REALM, SETTING, GROUP);
    const granted = rbac.grant('hxadm', 'write',
      { via: 'agent_host_supervisors.js', realm: REALM });
    t.check(granted.ok === true, 'fixture: an administrator',
      JSON.stringify(granted));
    // Host a names a person and a group, b a person, c nobody.
    cast.a = hostOf(t, 'a', cast.own,
      [cast.ada, ldap.groupDnFor(HOST_GROUP)]);
    cast.b = hostOf(t, 'b', cast.own, [cast.bob]);
    cast.c = hostOf(t, 'c', cast.own, []);
    // An agent on two hosts: d names a person, e nobody. A client is one
    // agent's, so the agent of a and c cannot be the same one.
    cast.d = hostOf(t, 'd', cast.own, [cast.ada]);
    cast.e = hostOf(t, 'e', cast.own, []);
    t.check(hosts.supervisedBy([cast.ada]).join(' ') ===
      [cast.a.id, cast.d.id].sort().join(' ') &&
      hosts.withOwnSupervisors().length === 3,
    'fixture: the index says who supervises which host');
    cast.onA = agentOf(cast.own);
    runsAt(cast.onA, cast.a);
    cast.onB = agentOf(cast.own);
    runsAt(cast.onB, cast.b);
    cast.onC = agentOf(cast.own);
    runsAt(cast.onC, cast.c);
    cast.onDE = agentOf(cast.own);
    runsAt(cast.onDE, cast.d);
    runsAt(cast.onDE, cast.e);
    cast.nowhere = agentOf(cast.own);
    await whoSeesWhat(t, cast);
    await twoHosts(t, cast);
    theNotices(t, cast);
    await theHolds(t, cast);
    await groupsAndRemoval(t, cast);
    await notTheirOwn(t, cast);
    atOnce(t, cast);
    heldForTwo(t, cast);
    theDoor(t, cast);
  });
  realms.remove(REALM);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_host_supervisors',
  describe: 'an agent host names its own Agent Supervisors, who supervise ' +
    'its agents in place of the realm\'s: in the portal, in the policy, ' +
    'in notices and under two-person approval (#3523)',
  run: run
};
