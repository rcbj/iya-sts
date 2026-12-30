// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hold_operators.js
//
// ===========================================================================
// WHO PLACES AND RESTORES A HOLD (#3028, section 14).
//
// The real agent-hold operations over the real directory, host register,
// hold register, ownership and audit log, in a realm of its own.
//
// 1. An operator and an owner of the host, on owner:write, place and
//    restore. Another host's owner, a person who owns nothing, an
//    owner:read token, and an operator whose place was taken do not. A
//    restore is judged by the hold's stored host, not by the body's.
// 2. An agent does neither: by its own client, or as the actor of a
//    person's token, administrator or not.
// 3. An operator does not restore the hold on themselves, by a username or
//    by a DN. An administrator does.
// 4. The access-control policy's owner rule is what the gate asks: it
//    permits the three actions to them alone, and `ownerAgentHostActions`
//    narrows it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const assert = require('assert');
const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const audit = require('../common/audit');
const errorCodes = require('../common/error_codes');
const holds = require('../common/agent_holds');
const hosts = require('../common/agent_hosts');
const HttpStatus = require('../common/http_status');
const ownership = require('../common/ownership');
const realms = require('../common/realms');
const api = require('../mgmt-api/agent_holds_api');
const adminApi = require('../mgmt-api/admin_api');
const { gated } = require('./tools/agent_callers');

const log = require('bunyan').createLogger({ name: 'agent_hold_operators',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const REALM = 'hop' + STAMP;
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const WRITE = 'STS-AGENT-0071';
const AGENT = 'STS-AGENT-0470';
const OWN = 'STS-AGENT-0471';

function personOf(name) {
  log.debug('Entering personOf(). ' + name);
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Hold', sn: 'Er', mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  assert.ok(made && made.dn, JSON.stringify(made));
  return made.dn;
}

// One operation, as the gate hands it over: the caller it verified, with
// the token's scopes and claims.
async function call(action, body, name, scopes, claims) {
  log.debug('Entering call(). ' + action + ' as ' + name);
  const out = { status: 0, body: null };
  const res = {
    locals: {
      apiCaller: gated({ name: name, kind: 'person', scopes: scopes }),
      apiTokenClaims: Object.assign({ username: name }, claims || {})
    },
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
  const row = api.ROUTES.find(function (one) {
    return one.path === '/admin-api/agent-holds/' + action;
  });
  await row.handler({ method: 'POST', query: {},
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body) }, res, function (e) {
    out.thrown = String((e && e.message) || e);
  });
  out.code = errorCodes.codeOf(res) || '';
  log.debug('Leaving call(). ' + out.status);
  return out;
}

function forbidden(t, answer, code, what) {
  log.debug('Entering forbidden().');
  const row = audit.list().find(function (one) {
    return one.action === 'agent.hold.administration.refused';
  }) || {};
  t.check(answer.status === HttpStatus.FORBIDDEN && answer.code === code &&
    JSON.stringify(answer.body).indexOf('STS-') < 0 &&
    row.errorCode === code, what, JSON.stringify([answer, row]));
  log.debug('Leaving forbidden().');
}

function isHeld(id) {
  log.debug('Entering isHeld().');
  log.debug('Leaving isHeld().');
  return holds.get(id).hold.status === 'held';
}

const OWNS = ['openid', 'owner:read', 'owner:write'];

async function stewards(t, cast) {
  log.debug('Entering stewards().');
  t.log.info('=== 1. the host\'s owners and operators ===');
  const body = { userId: 'hal', hostId: cast.host };
  for (const name of ['opal', 'omar']) {
    const placed = await call('place', body, name, OWNS);
    const id = placed.body.hold && placed.body.hold.id;
    t.check(placed.status === HttpStatus.OK && isHeld(id) &&
      placed.body.hold.actor === name,
    '1. ' + name + ' places a hold', JSON.stringify(placed));
    const back = await call('restore', { holdId: id }, name, OWNS);
    t.check(back.status === HttpStatus.OK && !isHeld(id),
      '1. and restores it', JSON.stringify(back));
  }
  const placed = await call('place', body, 'opal', OWNS);
  const id = placed.body.hold.id;
  for (const row of [['sven', OWNS, 'another host\'s owner'],
    ['nell', OWNS, 'a person who owns nothing'],
    ['opal', ['openid', 'owner:read'], 'an owner:read token']]) {
    forbidden(t, await call('place', body, row[0], row[1]), WRITE,
      '1. ' + row[2] + ' places none');
    forbidden(t, await call('restore', { holdId: id, hostId: cast.other },
      row[0], row[1]), WRITE, '1. nor restores one, whatever host the ' +
      'body names');
  }
  t.check(isHeld(id), '1. and the hold stands');
  hosts.update(ADMIN, cast.host, { operators: [] });
  forbidden(t, await call('restore', { holdId: id }, 'opal', OWNS), WRITE,
    '1. an operator whose place was taken restores nothing');
  hosts.update(ADMIN, cast.host, { operators: [cast.opal] });
  forbidden(t, await call('check', { agentId: 'a', userId: 'hal',
    hostId: cast.host }, 'opal', OWNS), WRITE,
  '1. and the check stays an administrator\'s');
  log.debug('Leaving stewards().');
  return id;
}

async function never(t, cast, id) {
  log.debug('Entering never().');
  t.log.info('=== 2. an agent ===');
  const urn = 'urn:uuid:' + cast.agent;
  for (const scopes of [OWNS, ['admin:read', 'admin:write']]) {
    for (const claims of [{ sub: urn }, { act: { sub: urn } },
      { act: { sub: 'x', act: { sub: urn } } }, { sts_agent: urn }]) {
      forbidden(t, await call('restore', { holdId: id }, 'opal', scopes,
        claims), AGENT, '2. ' + scopes[1] + ' with ' +
        JSON.stringify(claims).replace(cast.agent, '…') + ' is refused');
    }
  }
  t.check(isHeld(id), '2. and the hold stands');

  t.log.info('=== 3. the person held ===');
  for (const name of ['opal', cast.opal]) {
    const placed = await call('place', { userId: name, hostId: cast.host },
      'omar', OWNS);
    const own = placed.body.hold.id;
    forbidden(t, await call('restore', { holdId: own }, 'opal', OWNS), OWN,
      '3. an operator does not restore the hold on themselves');
    t.check(isHeld(own), '3. and it stands');
    const admin = ['admin:read', 'admin:write'];
    forbidden(t, await call('restore', { holdId: own }, 'opal', admin), OWN,
      '3. nor as an administrator');
    const lifted = await call('restore', { holdId: own }, 'nell', admin);
    t.check(lifted.status === HttpStatus.OK && !isHeld(own),
      '3. another administrator does', JSON.stringify(lifted));
  }
  log.debug('Leaving never().');
}

function policy(t, cast) {
  log.debug('Entering policy().');
  t.log.info('=== 4. the access-control policy ===');
  const accessPep = require('../xacml/xacml_access_pep');
  const administration = require('../common/agent_administration');
  const templates = require('../xacml/xacml_templates');
  const allowed = function (answers, name, action, host, roles) {
    const pep = new accessPep.XacmlAccessPep(
      accessPep.XacmlAccessPep.defaultDeps());
    const built = templates.build('access-control', answers,
      { idBase: 'urn:sts:test:access-control' });
    pep.accessPolicy = function () {
      return { policy: built.policy, name: 'test', builtIn: true };
    };
    const asker = new administration.AgentAdministration(Object.assign(
      administration.AgentAdministration.defaultDeps(), {
        check: function (question) {
          return pep.decide(question);
        } }));
    const id = host === undefined ? cast.host : host;
    const caller = asker.describe({ name: name, kind: 'person',
      realm: realms.currentId(),
      standing: administration.AgentAdministration.standingOf(
        roles || ['OWNER_READ', 'OWNER_WRITE'], false) });
    return asker.decide(Object.assign({ kind: 'agent-hold', id: id,
      act: action, caller: caller },
    asker.objectFacts(caller, 'agent-hold', id))) === null;
  };
  ['read', 'place', 'restore'].forEach(function (action) {
    t.check(allowed({}, 'opal', action) && allowed({}, 'omar', action),
      '4. an owner and an operator may ' + action);
    t.check(!allowed({}, 'sven', action) && !allowed({}, 'nell', action) &&
      !allowed({}, 'opal', action, cast.other),
    '4. nobody else, and on no other host');
  });
  t.check(!allowed({}, 'opal', 'check') && !allowed({}, 'opal', 'delete') &&
    !allowed({}, 'opal', 'place', '', ['OWNER_READ']) &&
    !allowed({}, 'opal', 'place', 'no-such-host'),
  '4. nor another act, on a read token, or on no host');
  t.check(!allowed({ ownerAgentHostActions: 'read' }, 'opal', 'place') &&
    allowed({ ownerAgentHostActions: 'read' }, 'opal', 'read') &&
    !allowed({ permitOwnerAdministration: 'no' }, 'opal', 'read'),
  '4. an administrator narrows it, or turns it off');
  t.check(ownership.ownsAnything('opal') === true &&
    ownership.ownsAnything('nell') === false,
  '4. an operator of a host alone is somebody who owns something');
  log.debug('Leaving policy().');
}

// The host the policy is asked about is the host that is changed.
async function confined(t, cast, id) {
  log.debug('Entering confined().');
  t.log.info('=== 5. their own host alone ===');
  const count = function () {
    return holds.list({ hosts: [cast.host, cast.other] }, 0, 100).total;
  };
  const before = count();
  const body = { userId: 'nell', hostId: cast.other, holdId: id };
  forbidden(t, await call('place', body, 'opal', OWNS), WRITE,
    '5. a hold on another host is placed by its own stewards');
  const both = await call('place', Object.assign({}, body,
    { hostId: cast.host }), 'opal', OWNS);
  t.check(both.status === HttpStatus.BAD_REQUEST &&
    both.code === 'STS-AGENT-0744' && both.body.ok === false,
  '5. one that names a hold as well is refused', JSON.stringify(both));
  t.equal(count(), before, '5. and nothing is stored');
  const admin = ['admin:read', 'admin:write'];
  const check = { agentId: 'a', userId: 'nell' };
  const two = await call('check', Object.assign({ hostId: cast.other,
    holdId: id }, check), 'nell', admin);
  t.check(two.status === HttpStatus.BAD_REQUEST &&
    two.code === 'STS-AGENT-0744',
  '5. a check names a host or a hold and not both', JSON.stringify(two));
  const held = await call('check', Object.assign({}, check,
    { userId: 'hal', holdId: id }), 'nell', admin);
  t.check(held.code === 'STS-AGENT-0223' && held.body.ok === false,
    '5. a check of a hold is of the host it is on', JSON.stringify(held));
  const free = await call('check', Object.assign({ holdId: id }, check),
    'nell', admin);
  t.check(free.status === HttpStatus.OK && free.body.holdId === id,
    '5. where nobody else is held', JSON.stringify(free));
  const none = await call('check', Object.assign({ holdId: 'no-such' },
    check), 'nell', admin);
  t.check(none.body.ok === false, '5. an unknown hold is a refusal',
    JSON.stringify(none));
  const gate = new adminApi.AdminApi(adminApi.AdminApi.defaultDeps());
  const asked = function (method, path, given) {
    const got = gate.ownedOperationOf({ method: method,
      path: '/admin-api/agent-holds' + path,
      query: method === 'GET' ? given : {},
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(given) });
    return got && got.id;
  };
  t.equal(asked('POST', '/place', body), cast.other,
    '5. the gate asks about the host a hold is placed at');
  t.equal(asked('POST', '/restore', body), cast.host,
    '5. and about the host of the hold that is restored');
  t.equal(asked('POST', '/restore', { hostId: cast.host }), null,
    '5. a restore that names no hold is about no host');
  t.equal(asked('GET', '', { host: cast.host }), cast.host,
    '5. a list is of the host it names');
  t.equal(asked('GET', '', { host: [cast.host] }), null,
    '5. and of none where that is not one name');
  log.debug('Leaving confined().');
}

async function run(t) {
  log.debug('Entering run().');
  const made = realms.create({ id: REALM, domain: REALM + '.example.net',
    name: 'hold operators (#3028)' });
  t.check(made.ok !== false, 'fixture: a realm', JSON.stringify(made));
  await realms.run(REALM, async function () {
    const cast = {};
    ['hal', 'opal', 'omar', 'sven', 'nell'].forEach(function (name) {
      cast[name] = personOf(name);
    });
    const one = hosts.create(ADMIN, { displayName: 'Gateway',
      owners: [cast.omar], operators: [cast.opal], clientId: 'gw-' + STAMP });
    const two = hosts.create(ADMIN, { displayName: 'Other',
      owners: [cast.sven], application: 'other-' + STAMP });
    const agent = agents.act('create', { owner: 'hal', sponsor: 'hal',
      purpose: 'operators ' + STAMP }, ADMIN);
    t.check(one.ok && two.ok && agent.ok, 'fixture: two hosts and an agent',
      JSON.stringify([one, two, agent]));
    cast.host = one.host.id;
    cast.other = two.host.id;
    cast.agent = agent.agent.id;
    const id = await stewards(t, cast);
    await never(t, cast, id);
    policy(t, cast);
    await confined(t, cast, id);
  });
  realms.remove(REALM);
  log.debug('Leaving run().');
}

// Every host here names the application of its client id (#3521): the
// shared register of hosts reads the one in which each identifier is an
// application whose client id is the same string, until the test ends.
async function hosted(t) {
  log.debug('Entering hosted().');
  const register = hosts.deps.applications;
  hosts.deps.applications = hosts.constructor.namesakeApplications;
  try {
    await run(t);
  } finally {
    hosts.deps.applications = register;
  }
  log.debug('Leaving hosted().');
}

module.exports = {
  name: 'agent_hold_operators',
  describe: 'a hold is placed and restored by an administrator or the ' +
    'host\'s owners and operators, never by an agent, and an operator ' +
    'does not restore their own (#3028)',
  run: hosted
};
