// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_pdp_reach.js
//
// ===========================================================================
// THE AGENT PDP IS ASKED ONLY WHEN THE AGENT'S HOST IS KNOWN (#3028,
// sections 10 and 14).
//
// decideAgent is called on the instance, the same way
// tests/agent_authzen_approval.js calls it. evaluateOne reads the
// body through the attribute catalogue and then scopes the caller to
// an application. A host id on the body is an undeclared catalogue
// property, so that door refuses it before the agent decision. The
// catalogue and the application scope would both be invented here.
// The agent register, the delegation, the session, the risk store,
// the hold and hostForClient are the real ones. decide, agentHold
// and hostForClient are not stubbed.
//
// 1. An agent subject urn:uuid, a live delegation, a live session,
//    and a caller whose client id hostForClient does not bind. The
//    answer is "Name the agent host.": which host the agent runs on is
//    not known, so neither is whether it is held there. The same caller
//    on a host is answered by the PDP.
// 2. One host bound to the caller's client id, and a hold for that
//    user on that host. The answer is the refusal check() already
//    returned for that pair, and it is not a permit. The sentence is
//    read off that refusal, not invented here.
// 3. A host id that sits only on the question is not a host. With
//    that id unregistered, the answer does not name it and is the
//    same answer as 1.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const sessions = require('../common/agent_sessions');
const holds = require('../common/agent_holds');
const hosts = require('../common/agent_hosts');
const facts = require('../risk/agent_facts');
const realms = require('../common/realms');
const authzen = require('../authzen/authzen');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_pdp_reach',
  level: process.env.LOG_LEVEL || 'info'
});

const RESOURCE = 'https://payroll.example/api';
const FUTURE = '2099-01-01T00:00:00Z';
const NAME_HOST = 'Name the agent host.';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function sentence(result) {
  log.debug('Entering sentence().');
  const errors = result && result.errors;
  const text = errors && errors.length ? String(errors[0]) : '';
  log.debug('Leaving sentence().');
  return text;
}

function mentions(result, needle) {
  log.debug('Entering mentions().');
  const text = JSON.stringify(result || null);
  const yes = text.indexOf(needle) >= 0;
  log.debug('Leaving mentions().');
  return yes;
}

function surfaceOf() {
  log.debug('Entering surfaceOf().');
  const surface = new authzen.AuthzenSurface(
    authzen.AuthzenSurface.defaultDeps());
  log.debug('Leaving surfaceOf().');
  return surface;
}

function callerOf(clientId) {
  log.debug('Entering callerOf().');
  const caller = {
    kind: 'application',
    name: clientId || 'az-pep',
    door: 'bearer',
    identifier: '',
    clientId: clientId || '',
    roles: []
  };
  log.debug('Leaving callerOf().');
  return caller;
}

function question(id, hostId) {
  log.debug('Entering question().');
  const subject = { type: 'user', id: id };
  const action = { name: 'read' };
  const resource = { id: RESOURCE };
  const body = {
    subject: subject,
    action: action,
    resource: resource
  };
  if (hostId) {
    subject.properties = { hostId: hostId, host: hostId };
    action.properties = { hostId: hostId };
    resource.properties = { hostId: hostId };
    body.context = { hostId: hostId, host: hostId };
    body.hostId = hostId;
  }
  log.debug('Leaving question().');
  return body;
}

function ask(surface, id, caller, hostId) {
  log.debug('Entering ask().');
  let result = null;
  let failed = '';
  try {
    result = surface.decideAgent(question(id, hostId), caller);
  } catch (e) {
    // decideAgent has to catch a PDP throw. An escaping throw is
    // not an answer, so the check records it and fails.
    log.debug('Caught in ask(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    result = null;
  }
  log.debug('Leaving ask().');
  return { result: result, failed: failed };
}

function user(name) {
  log.debug('Entering user().');
  const attributes = {
    givenName: 'Reach',
    sn: name,
    mail: name + '@example.test',
    cn: name
  };
  const made = ldap.createUser(name, {
    invent: false,
    attributes: attributes
  });
  const who = agents.person(name);
  const dn = who && who.kind === 'person' ? who.dn : '';
  log.debug('Leaving user().');
  return { made: made, dn: dn };
}

function world(stamp) {
  log.debug('Entering world().');
  const ownerName = 'pdp-alice-' + stamp;
  const sponsorName = 'pdp-bob-' + stamp;
  const owner = user(ownerName);
  const sponsor = user(sponsorName);
  const made = agents.act('create', {
    owner: ownerName,
    sponsor: sponsorName,
    purpose: 'reach ' + stamp
  }, 'the-admin');
  const agent = made && made.agent;
  const id = agent && agent.id ? String(agent.id) : '';
  const urn = id ? 'urn:uuid:' + id : '';
  if (id) {
    agents.act('activate', { id: id }, 'the-admin');
  }
  let granted = null;
  let opened = null;
  let recorded = null;
  if (urn && owner.dn && sponsor.dn) {
    granted = delegations.grant({
      delegator: owner.dn,
      delegate: urn,
      sponsor: sponsor.dn,
      scopes: ['read'],
      heldScopes: ['read'],
      audiences: [RESOURCE],
      resources: [RESOURCE],
      operations: ['read'],
      approval: 'none',
      expiresAt: FUTURE
    });
    const relationship = granted && granted.relationship;
    if (relationship && relationship.id) {
      opened = sessions.open({
        agentId: urn,
        delegationId: relationship.id,
        audience: RESOURCE
      });
      recorded = facts.record({
        subject: urn,
        score: 1,
        realm: String(realms.currentId() || '')
      });
    }
  }
  const out = {
    owner: owner,
    sponsor: sponsor,
    made: made,
    urn: urn,
    granted: granted,
    opened: opened,
    recorded: recorded
  };
  log.debug('Leaving world().');
  return out;
}

function prepared(built) {
  log.debug('Entering prepared().');
  const granted = built.granted;
  const relationship = granted && granted.relationship;
  const opened = built.opened;
  const session = opened && opened.session;
  const yes = !!(built.owner && built.owner.dn &&
    built.sponsor && built.sponsor.dn &&
    built.made && built.made.ok === true && built.urn &&
    granted && granted.ok === true && relationship &&
    relationship.id && opened && opened.ok === true &&
    session && session.live === true && session.id &&
    built.recorded && built.recorded.ok === true &&
    built.recorded.level === 'LOW');
  log.debug('Leaving prepared().');
  return yes;
}

function spoken(result) {
  log.debug('Entering spoken().');
  const said = sentence(result);
  const yes = !!(result && said !== NAME_HOST &&
    !mentions(result, NAME_HOST) &&
    (result.decision === 'permit' ||
      (result.decision === 'deny' && said.length > 0)));
  log.debug('Leaving spoken().');
  return yes;
}

function unbound(t, surface, urn, clientId, owner) {
  log.debug('Entering unbound().');
  const caller = callerOf(clientId);
  const got = ask(surface, urn, caller, '');
  t.check(!got.failed && got.result && got.result.decision === 'deny' &&
    sentence(got.result) === NAME_HOST &&
    codeOf(got.result) === 'STS-AGENT-0215' &&
    hosts.hostForClient(clientId) === '',
    '1. a caller on no host is refused for want of one',
    JSON.stringify(got));
  const made = hosts.create({ administrator: true, name: 'hold-admin' },
    { displayName: 'Free host', owners: [owner], clientId: clientId });
  const known = ask(surface, urn, caller, '');
  t.check(made.ok === true && !known.failed && spoken(known.result),
    '1a. on a host with no hold, the same caller is answered by the PDP',
    JSON.stringify(known));
  log.debug('Leaving unbound().');
  return got;
}

function bodyHost(t, surface, urn, hostId, prior) {
  log.debug('Entering bodyHost().');
  const known = hosts.get(hostId);
  const got = ask(surface, urn, callerOf(''), hostId);
  const same = sentence(got.result) === sentence(prior.result) &&
    got.result && prior.result &&
    got.result.decision === prior.result.decision;
  t.check(known && known.ok !== true && !got.failed &&
    sentence(got.result) === NAME_HOST &&
    !mentions(got.result, hostId) && same,
    '3. a host id on the question is not consulted',
    JSON.stringify({ known: known, got: got, prior: prior }));
  log.debug('Leaving bodyHost().');
}

async function placeHold(agentId, userId, hostId) {
  log.debug('Entering placeHold().');
  const listed = hosts.reports();
  const rows = listed && Array.isArray(listed.hosts) ?
    listed.hosts : [];
  const placed = await holds.place({
    userId: userId,
    hostId: hostId,
    hosts: rows
  }, { name: 'hold-admin' });
  // The same arguments the decision passes: the agent, the one host
  // id, and the register's rows. The sentence below is that refusal.
  const direct = holds.check({
    agentId: agentId,
    hostId: hostId,
    hosts: rows
  });
  log.debug('Leaving placeHold().');
  return { rows: rows, placed: placed, direct: direct };
}

async function held(t, surface, urn, userId, clientId, decoy) {
  log.debug('Entering held().');
  const created = hosts.create({
    administrator: true,
    name: 'hold-admin'
  }, {
    displayName: 'Payroll host',
    owners: [userId],
    clientId: clientId
  });
  const host = created && created.host;
  const hostId = host && host.id ? host.id : '';
  const bound = hostId ? hosts.hostForClient(clientId) : '';
  const hold = hostId ? await placeHold(urn, userId, hostId) : null;
  const direct = hold && hold.direct;
  const said = sentence(direct);
  const caller = callerOf(clientId);
  const got = hostId ? ask(surface, urn, caller, decoy) : {
    result: null,
    failed: 'no host'
  };
  t.check(created && created.ok === true && hostId &&
    bound === hostId && hold && hold.placed &&
    hold.placed.ok === true && direct && direct.ok !== true &&
    said && said !== NAME_HOST && !got.failed && got.result &&
    got.result.decision === 'deny' &&
    got.result.decision !== 'permit' &&
    sentence(got.result) === said &&
    codeOf(got.result) === codeOf(direct) &&
    !mentions(got.result, decoy),
    '2. the one bound host is the hold denial, and not a permit',
    JSON.stringify({
      created: created,
      bound: bound,
      hold: hold,
      got: got
    }));
  log.debug('Leaving held().');
}

async function run(t) {
  log.debug('Entering run().');
  const stamp = nodeCrypto.randomBytes(3).toString('hex');
  const built = world(stamp);
  const ok = prepared(built);
  t.check(ok, 'precondition: the agent, the delegation, the session ' +
    'and a low score are stored', JSON.stringify({
    owner: built.owner && built.owner.dn,
    sponsor: built.sponsor && built.sponsor.dn,
    made: built.made,
    granted: built.granted,
    opened: built.opened,
    recorded: built.recorded
  }));
  if (!ok) {
    log.debug('Leaving run().');
    return;
  }
  const surface = surfaceOf();
  const prior = unbound(t, surface, built.urn, 'pdp-free-' + stamp,
    built.owner.dn);
  const decoy = 'body-host-' + stamp;
  bodyHost(t, surface, built.urn, decoy, prior);
  await held(t, surface, built.urn, built.owner.dn,
    'pdp-client-' + stamp, decoy);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_pdp_reach',
  describe: 'AuthZEN refuses an agent whose host is not known, and asks ' +
    'the hold and then the agent PDP when it is (#3028)',
  run: run
};
