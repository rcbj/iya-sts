// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hold_grant.js
//
// ===========================================================================
// THE HOLD CHECK ON ISSUE, REDEEM, AND AUTHZEN (#3028, section 14).
//
// The real modules, not a scan of their source. A call with no agent
// party is not checked, and a missing host does not refuse it. An
// agent party with no host id this process already accepted is the
// missing-host refusal, and nothing is issued. A string the host
// store does not know is that store's refusal, not a host that
// matches itself. A host the store returns, with no hold, leaves the
// pure grant's intersection. The same host after a hold refuses, and
// nothing is issued. A hostId planted on a body is ignored. When the
// host argument is omitted, the client's one bound host is used. An
// agent approval with no server host is not spent. A hold on Alice stops
// what acts for her at that host: an agent of Bob's there, one agent
// between them, and an agent of hers elsewhere are still issued. The person
// is the root of the stored chain, whatever the request says, and a chain
// that cannot be read refuses. An AuthZEN agent
// subject with no host is a denial. An empty intersection stays
// STS-AGENT-0106.
// ===========================================================================

delete process.env.CONFIG_FILE;

const exchange = require('../oauth-oidc/agent_exchange');
const oauth2 = require('../oauth-oidc/oauth2');
const renewal = require('../oauth-oidc/agent_renewal');
const agents = require('../common/agents');
const ldap = require('../ldap/ldap_server');
const workload = require('../oauth-oidc/agent_workload_grant');
const delegations = require('../common/agent_delegations');
const holds = require('../common/agent_holds');
const sessions = require('../common/agent_sessions');
const hosts = require('../common/agent_hosts');
const approvals = require('../common/agent_approvals');
const authzen = require('../authzen/authzen');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_hold_grant',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'uid=hold3028-alice,ou=users,' + BASE;
const SPONSOR = 'uid=hold3028-bob,ou=users,' + BASE;
// Registered by register(): an agent the register does not hold, or that
// is not active, is issued nothing (STS-AGENT-0302).
let AGENT = '';
const CLIENT = 'hold3028-client';
const CLIENT_URN = 'urn:sts:client:' + CLIENT;
const PAY = 'https://payroll.example/api';
const JKT = 'hold3028-holder';
const FUTURE = '2099-01-01T00:00:00Z';
const READ = 'payroll.read';
const LIST = 'payroll.list';
const WRITE = 'payroll.write';
const NAME_HOST = 'Name the agent host.';
const NO_HOST = 'STS-AGENT-0215';
const NO_SUCH = 'No such host.';
const CODE_NO_SUCH = 'STS-AGENT-0248';
const HELD = 'That agent is held on this host.';
const CODE_HELD = 'STS-AGENT-0223';
const CODE_EMPTY = 'STS-AGENT-0106';
const EMPTY = 'The intersection of the request and the ' +
  'relationship is empty.';
const UNKNOWN = 'not-a-real-host';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function sameList(left, right) {
  log.debug('Entering sameList().');
  const a = (left || []).join('\n');
  const b = (right || []).join('\n');
  const same = a === b;
  log.debug('Leaving sameList().');
  return same;
}

function expectHold(t, result, code, sentence, what) {
  log.debug('Entering expectHold().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    result.applies === true && errors && errors.length === 1 &&
    errors[0] === sentence && clean(result) &&
    result.scopes === undefined,
    what, JSON.stringify(result));
  log.debug('Leaving expectHold().');
}

// Redeem returns the hold refusal itself. It has no applies field.
// The grant door is the one that sets applies.
function grantRefusal(t, result, code, sentence, what) {
  log.debug('Entering grantRefusal().');
  t.check(result && result.applies === true && result.refused === true &&
    result.code === code && result.sentence === sentence &&
    result.scopes === undefined && result.audiences === undefined,
    what, JSON.stringify(result));
  log.debug('Leaving grantRefusal().');
}

function admin() {
  log.debug('Entering admin().');
  const caller = {
    dn: 'cn=hold3028-admin,ou=people,' + BASE,
    name: 'hold-admin',
    administrator: true,
    realm: 'example'
  };
  log.debug('Leaving admin().');
  return caller;
}

function relation() {
  log.debug('Entering relation().');
  const body = {
    id: 'rel-hold-3028',
    delegator: PERSON,
    delegate: AGENT,
    scopes: [READ, LIST],
    audiences: [PAY],
    status: 'active',
    expiresAt: FUTURE
  };
  log.debug('Leaving relation().');
  return body;
}

// The stored relationship, once openGrant() has made it.
let STORED = null;

function door(extra) {
  log.debug('Entering door().');
  const body = {
    protocol: 'rfc8693',
    clientId: CLIENT,
    agentId: AGENT,
    subject: PERSON,
    audience: PAY,
    scope: READ + ' ' + 'payroll.pay',
    relationship: STORED || relation()
  };
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    body[key] = add[key];
  });
  log.debug('Leaving door().');
  return body;
}

function grantInput(extra) {
  log.debug('Entering grantInput().');
  const body = {
    kind: 'wag',
    clientId: CLIENT,
    parties: [AGENT, PERSON, CLIENT, CLIENT_URN],
    delegators: [PERSON, CLIENT, CLIENT_URN],
    scope: READ + ' payroll.pay',
    audiences: [PAY],
    holderJkt: JKT
  };
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    body[key] = add[key];
  });
  log.debug('Leaving grantInput().');
  return body;
}

function watch(fn) {
  log.debug('Entering watch().');
  const original = holds.check;
  const seen = [];
  holds.check = function (query) {
    seen.push(query);
    return original.call(holds, query);
  };
  let result;
  try {
    result = fn();
  } catch (e) {
    holds.check = original;
    log.debug('Caught in watch(): ' + ((e && e.message) || e));
    log.debug('Leaving watch().');
    throw e;
  }
  holds.check = original;
  log.debug('Leaving watch().');
  return { result: result, seen: seen };
}

function serverOf() {
  log.debug('Entering serverOf().');
  const server = new oauth2.OAuth2Server(
    oauth2.OAuth2Server.defaultDeps());
  log.debug('Leaving serverOf().');
  return server;
}

function surfaceOf() {
  log.debug('Entering surfaceOf().');
  const surface = new authzen.AuthzenSurface(
    authzen.AuthzenSurface.defaultDeps());
  log.debug('Leaving surfaceOf().');
  return surface;
}

function noAgent(t, server) {
  log.debug('Entering noAgent().');
  const watched = watch(function () {
    const person = exchange.evaluate({
      clientId: CLIENT,
      subject: PERSON
    });
    const username = exchange.evaluate({
      clientId: CLIENT,
      subject: 'hold3028-alice'
    });
    const client = exchange.evaluate({
      clientId: CLIENT,
      subject: CLIENT
    });
    const bare = exchange.evaluate({
      relationship: relation(),
      requestedScope: READ + ' payroll.pay'
    });
    const skipped = server.applyAgentGrant({
      kind: 'wag',
      clientId: CLIENT,
      parties: [CLIENT, CLIENT_URN, 'hold3028-alice'],
      delegators: [PERSON],
      scope: READ,
      audiences: [PAY],
      holderJkt: JKT
    });
    return {
      person: person,
      username: username,
      client: client,
      bare: bare,
      skipped: skipped
    };
  });
  const rows = watched.result;
  t.check(watched.seen.length === 0 &&
    rows.person.ok === true && rows.person.applies === false &&
    rows.username.ok === true && rows.username.applies === false &&
    rows.client.ok === true && rows.client.applies === false &&
    rows.bare.ok === true && rows.bare.applies === true &&
    (rows.bare.scopes || []).join(',') === READ &&
    rows.skipped.applies === false && rows.skipped.refused !== true,
    'no agent party is not checked, and a missing host does not refuse',
    JSON.stringify({ seen: watched.seen.length, rows: rows }));
  log.debug('Leaving noAgent().');
}

function openGrant(t) {
  log.debug('Entering openGrant().');
  const made = delegations.grant({
    delegator: PERSON,
    delegate: AGENT,
    sponsor: SPONSOR,
    scopes: [READ, LIST],
    heldScopes: [READ, LIST],
    audiences: [PAY],
    depth: 1,
    expiresAt: FUTURE
  });
  t.check(made && made.ok === true && made.relationship,
    'the relationship is stored', JSON.stringify(made));
  const hop = delegations.live(PERSON, AGENT);
  const relationship = hop && hop.relationship;
  t.check(hop && hop.ok === true && relationship &&
    relationship.status === 'active',
    'the relationship is live', JSON.stringify(hop));
  STORED = relationship;
  log.debug('Leaving openGrant().');
  return relationship;
}

function pureOf(relationship) {
  log.debug('Entering pureOf().');
  const issued = workload.issue({
    relationship: relationship,
    requestedScope: READ + ' payroll.pay',
    requestedAudience: PAY,
    holderJkt: JKT
  });
  log.debug('Leaving pureOf().');
  return issued;
}

// The real approval, with the hold as what the exchange asks at the spend.
async function approvalOf(t, relationship, hostId) {
  log.debug('Entering approvalOf().');
  const away = hosts.create(admin(), { displayName: 'A third gateway',
    owners: [PERSON], clientId: 'hold3028-third' }).host.id;
  const opened = sessions.open({ agentId: AGENT, audience: PAY,
    delegationId: relationship.id });
  t.check(opened && opened.ok === true, 'the agent has a session',
    JSON.stringify(opened));
  const settle = function (at) {
    return approvals.settle({ agentId: AGENT,
      sessionId: opened.session.id,
      relationshipId: relationship.id, scopes: [READ], audiences: [PAY],
      transaction: { transaction_id: 'hold-3028', actions: ['pay'],
                     identifier: PAY, payee: 'Contractor',
                     amount: '400.00', currency: 'USD' },
      approval: 'ciba', subject: PERSON, risk: 'LOW',
      refusal: function () {
        return renewal.hold(AGENT, relationship.id, at);
      } });
  };
  const asked = await settle(hostId);
  t.equal(codeOf(asked), 'STS-AGENT-0492', 'the agent waits for approval');
  const row = approvals.waitingFor('hold3028-alice')[0];
  const answered = await approvals.answer(row && row.id, 'hold3028-alice',
    true, {});
  t.check(answered && answered.ok === true, 'the person it acts for approves',
    JSON.stringify(answered));
  t.equal(codeOf(await settle(hostId)), CODE_HELD,
    'a held agent spends no approval');
  t.equal(codeOf(await settle('')), NO_HOST,
    'nor does one whose host is not known');
  const spent = await settle(away);
  t.check(spent && spent.ok === true,
    'and the refusals left it unspent: it is good where nobody is held',
    JSON.stringify(spent));
  log.debug('Leaving approvalOf().');
}

function authzenOf(t) {
  log.debug('Entering authzenOf().');
  const surface = surfaceOf();
  const question = {
    subject: { type: 'user', id: AGENT },
    action: { name: 'read' },
    resource: { id: PAY }
  };
  const watched = watch(function () {
    return surface.decideAgent(question);
  });
  const query = watched.seen[0] || {};
  t.check(watched.seen.length === 1 && query.agentId === AGENT &&
    query.hostId === undefined && query.hosts === undefined,
    'an AuthZEN agent is checked with no host',
    JSON.stringify(watched.seen));
  const denied = watched.result;
  const errors = denied && denied.errors;
  t.check(denied && denied.ok === false && denied.decision === 'deny' &&
    denied.decision !== 'permit' && errors && errors.length === 1 &&
    errors[0] === NAME_HOST && codeOf(denied) === NO_HOST &&
    clean(denied),
    'an AuthZEN agent subject with no host is a denial',
    JSON.stringify(denied));
  const quiet = watch(function () {
    const username = surface.decideAgent({
      subject: { type: 'agent', id: 'hold3028-alice' },
      action: { name: 'read' },
      resource: { id: PAY }
    });
    const client = surface.decideAgent({
      subject: { type: 'agent', id: CLIENT },
      action: { name: 'read' },
      resource: { id: PAY }
    });
    const urn = surface.decideAgent({
      subject: { type: 'agent', id: CLIENT_URN },
      action: { name: 'read' },
      resource: { id: PAY }
    });
    return { username: username, client: client, urn: urn };
  });
  t.check(quiet.seen.length === 0 && quiet.result.username === null &&
    quiet.result.client === null && quiet.result.urn === null,
    'a non-agent AuthZEN subject does not call the hold check',
    JSON.stringify(quiet));
  log.debug('Leaving authzenOf().');
}

function another(t, name) {
  log.debug('Entering another().');
  const made = agents.act('create', { owner: 'hold3028-alice',
    sponsor: 'hold3028-alice', purpose: name }, 'the-admin');
  const id = made && made.agent ? made.agent.id : '';
  const on = agents.act('activate', { id: id }, 'the-admin');
  t.check(on && on.ok === true, 'fixture: ' + name, JSON.stringify(on));
  log.debug('Leaving another().');
  return 'cn=' + id + ',ou=agents,' + BASE;
}

function stored(t, delegator, delegate, parent, below) {
  log.debug('Entering stored().');
  const body = { delegator: delegator, delegate: delegate,
    sponsor: SPONSOR, scopes: [READ], heldScopes: [READ],
    audiences: [PAY], expiresAt: FUTURE };
  if (parent) {
    body.parent = parent;
  } else {
    body.depth = below ? 2 : 1;
    body.delegates = below ? [below] : [];
  }
  const made = delegations.grant(body);
  t.check(made && made.ok === true, 'fixture: ' + delegator + ' to ' +
    delegate, JSON.stringify(made));
  log.debug('Leaving stored().');
  return made && made.relationship;
}

function perPerson(t, server, hostId) {
  log.debug('Entering perPerson().');
  const away = hosts.create(admin(), { displayName: 'Another gateway',
    owners: [PERSON], clientId: 'hold3028-away' }).host.id;
  const forBob = stored(t, SPONSOR, AGENT);
  const bob = function (extra) {
    return door(Object.assign({ subject: SPONSOR, relationship: forBob },
      extra || {}));
  };
  const his = exchange.evaluate(bob(), hostId);
  t.check(his && his.ok === true && his.applies === true,
    'Alice held, the same agent at that host is issued for Bob',
    JSON.stringify(his));
  const grant = server.applyAgentGrant(grantInput({
    parties: [AGENT, SPONSOR, CLIENT, CLIENT_URN],
    delegators: [SPONSOR, CLIENT, CLIENT_URN] }), hostId);
  t.check(grant && grant.applies === true && grant.refused === false,
    'and so is an assertion grant', JSON.stringify(grant));
  const claimed = exchange.evaluate(door({ userId: SPONSOR,
    delegator: SPONSOR }), hostId);
  expectHold(t, claimed, CODE_HELD, HELD,
    'a request that says it is for Bob does not lift the hold on Alice');
  const elsewhere = exchange.evaluate(door(), away);
  t.check(elsewhere && elsewhere.ok === true,
    'Alice held at one host, her agent at another is issued',
    JSON.stringify(elsewhere));
  const below = another(t, 'hold3028 an agent below');
  const bobs = another(t, 'hold3028 below for Bob');
  const middle = another(t, 'hold3028 between');
  const leaf = stored(t, middle, below,
    stored(t, PERSON, middle, '', below).id);
  const bobLeaf = stored(t, middle, bobs,
    stored(t, SPONSOR, middle, '', bobs).id);
  t.check(renewal.root(leaf.id) === PERSON &&
    renewal.root(bobLeaf.id) === SPONSOR,
    'the person is the delegator of the chain\'s first link',
    renewal.root(leaf.id) + ' ' + renewal.root(bobLeaf.id));
  t.check(codeOf(renewal.hold(below, leaf.id, hostId)) === CODE_HELD &&
    renewal.hold(bobLeaf.delegate, bobLeaf.id, hostId) === null,
    'an agent of an agent is held for the person above them both');
  const unread = renewal.hold(AGENT, 'no-such-relationship', hostId);
  t.check(codeOf(unread) === 'STS-AGENT-0397' && unread.ok === false &&
    codeOf(renewal.hold(AGENT, '', hostId)) === 'STS-AGENT-0397',
    'a chain whose person cannot be read refuses', JSON.stringify(unread));
  log.debug('Leaving perPerson().');
}

function register(t) {
  log.debug('Entering register().');
  ldap.createUser('hold3028-alice', { invent: false, attributes: {
    cn: 'Agent Owner', sn: 'Owner' } });
  ldap.createUser('hold3028-bob', { invent: false, attributes: {
    cn: 'Agent Sponsor', sn: 'Sponsor' } });
  const made = agents.act('create', { owner: 'hold3028-alice',
    sponsor: 'hold3028-alice', purpose: 'hold3028-alice agent' }, 'the-admin');
  const id = made && made.agent ? made.agent.id : '';
  const on = agents.act('activate', { id: id }, 'the-admin');
  AGENT = 'cn=' + id + ',ou=agents,' + BASE;
  t.check(on && on.ok === true && agents.lifecycleOf(AGENT) === 'active',
    'fixture: the agent is registered and active', JSON.stringify(on));
  log.debug('Leaving register().');
}

async function run(t) {
  log.debug('Entering run().');
  register(t);
  const server = serverOf();
  noAgent(t, server);
  const relationship = openGrant(t);
  const pure = pureOf(relationship);
  t.check(pure && pure.ok === true &&
    (pure.scopes || []).join(',') === READ &&
    (pure.audiences || []).join(',') === PAY,
    'the pure grant is the intersection', JSON.stringify(pure));
  grantRefusal(t, server.applyAgentGrant(grantInput()), NO_HOST,
    NAME_HOST, 'an agent party with no hostId is refused');
  const unknown = watch(function () {
    return {
      grant: server.applyAgentGrant(grantInput(), UNKNOWN),
      door: exchange.evaluate(door(), UNKNOWN)
    };
  });
  t.check(unknown.seen.length === 0,
    'an unknown host id is not offered to the check as itself',
    JSON.stringify(unknown.seen));
  grantRefusal(t, unknown.result.grant, CODE_NO_SUCH, NO_SUCH,
    'a hostId the store does not know is refused');
  expectHold(t, unknown.result.door, CODE_NO_SUCH, NO_SUCH,
    'evaluate refuses a hostId the store does not know');
  grantRefusal(t, server.applyAgentGrant(grantInput({
    scope: WRITE
  })), CODE_EMPTY, EMPTY,
    'an empty intersection stays STS-AGENT-0106');
  const made = hosts.create(admin(), {
    displayName: 'Hold gateway',
    owners: [PERSON],
    clientId: CLIENT
  });
  t.check(made && made.ok === true && made.host && made.host.id,
    'the host is created by the store', JSON.stringify(made));
  const hostId = made && made.host ? made.host.id : '';
  const got = hosts.get(hostId);
  t.check(got && got.ok === true && got.host && got.host.id === hostId,
    'the host is read back from the store', JSON.stringify(got));
  const open = server.applyAgentGrant(grantInput(), hostId);
  t.check(open && open.applies === true && open.refused === false &&
    sameList(open.scopes, pure.scopes) &&
    sameList(open.audiences, pure.audiences),
    'a known host with no hold issues the pure intersection',
    JSON.stringify({ open: open, pure: pure }));
  const passed = exchange.evaluate(door(), hostId);
  t.check(passed && passed.ok === true && passed.applies === true &&
    (passed.scopes || []).join(',') === READ &&
    (passed.audiences || []).join(',') === PAY &&
    passed.errors === undefined,
    'evaluate with that host issues the same intersection',
    JSON.stringify(passed));
  const planted = grantInput({
    hostId: 'evil-body-host',
    host: 'evil-body-host',
    hosts: [{ id: 'evil-body-host' }]
  });
  const ignored = server.applyAgentGrant(planted);
  t.check(ignored && ignored.applies === true &&
    ignored.refused === false &&
    sameList(ignored.scopes, pure.scopes) &&
    sameList(ignored.audiences, pure.audiences) &&
    ignored.code !== CODE_NO_SUCH && ignored.code !== NO_HOST,
    'a hostId on the token body is ignored, and the bound host ' +
      'is used',
    JSON.stringify(ignored));
  const plantedDoor = door({
    hostId: hostId,
    host: hostId,
    hosts: [{ id: hostId }]
  });
  expectHold(t, exchange.evaluate(plantedDoor), NO_HOST, NAME_HOST,
    'a hostId on the exchange body is ignored');
  const placed = holds.place({
    userId: PERSON,
    hostId: hostId,
    hosts: [{ id: hostId }],
    agentId: AGENT
  }, 'hold-admin');
  t.check(placed && placed.ok === true,
    'the hold is stored for the agent', JSON.stringify(placed));
  grantRefusal(t, server.applyAgentGrant(grantInput(), hostId),
    CODE_HELD, HELD, 'a held agent is not issued a grant');
  expectHold(t, exchange.evaluate(door(), hostId), CODE_HELD, HELD,
    'a held agent is not issued an exchange');
  perPerson(t, server, hostId);
  await approvalOf(t, relationship, hostId);
  authzenOf(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_hold_grant',
  describe: 'The restriction hold on an agent grant, an approval and ' +
    'AuthZEN decision (#3028): a missing host refuses, a body host ' +
    'is ignored, the bound host is used, and a non-agent request ' +
    'is unchanged',
  run: run
};
