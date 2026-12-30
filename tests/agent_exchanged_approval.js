// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_exchanged_approval.js
//
// ===========================================================================
// AN APPROVED CALL BEHIND A GATEWAY THAT EXCHANGES THE TOKEN (#3028).
//
// The service reads a token with an audience and scopes of its own, in a
// session that goes on from the agent's, and asks AuthZEN with the
// transaction the token carries. The registers are the real ones.
//
//   1. approved and not spent, no token was exchanged: not found
//   2. spent, it is found by its transaction, in the session it was approved
//      in and in the one that goes on from it
//   3. not with a member changed, in another session, on another delegation,
//      after its lifetime, or when the standing approval it came from was
//      revoked
//   4. only where the realm names the service for the gateway, only for the
//      service the approved resource is at, and only when that service asks
//   5. a resource that is a name is found at the one service whose rules
//      define it, or at the only one there is
//   6. the AuthZEN endpoint answers yes once: not again, not twice in one
//      batch, not without the claim, not when the claim cannot be made, and
//      no search lists it
//   7. an answer that is no uses nothing up: the realm's own policy refused,
//      the batch stopped before it, or the answer could not be recorded
//   8. a gateway that asks by external authorization and the service after it
//      are both answered yes, once each
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const transactions = require('./tools/agent_transaction');

const log = require('bunyan').createLogger({
  name: 'agent_exchanged_approval', level: process.env.LOG_LEVEL || 'info' });

const GATE = 'https://exchanging-gateway.example/';
const BEHIND = 'https://payroll-behind.example/';
const LEDGER = 'https://ledger-behind.example/';
const BILL = BEHIND + 'bill';
const TERMS = Object.freeze({ approval: 'ciba', resources: [BILL],
  audiences: [GATE, BEHIND] });
const SERVICE = Object.freeze({ application: 'payroll-behind',
                                own: ['payroll-behind'] });
const MISSING = 'STS-AGENT-0443';
const CALLER = { kind: 'application', name: 'a-pep', door: 'bearer',
                 identifier: 'a-pep', clientId: 'a-pep',
                 roles: ['AUTHZEN_PEPS'] };

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(!!got && got.permit === !code && got.code === code,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

// An application at an address of its own, naming those behind it.
function at(t, k, name, address, behind, fields) {
  log.debug('Entering at(). ' + name);
  const made = k.applications.createApplication({ identifier: name,
    kind: 'oauth2-client', name: name, protocols: ['oauth2'],
    fields: Object.assign({ oauthClientId: [name], oauthAudience: [address],
      appAllowedToDelegateTo: behind || [] }, fields || {}) });
  t.check(made.ok === true, 'fixture: the application ' + name,
    JSON.stringify(made));
  log.debug('Leaving at().');
  return address;
}

// Adds to, or removes from, what the realm names behind an application.
function behind(k, name, mode, value) {
  log.debug('Entering behind(). ' + mode);
  const set = k.applications.updateApplication(name, {
    attribute: 'appAllowedToDelegateTo', mode: mode, value: value });
  if (!set || set.ok !== true) {
    throw new Error('fixture: behind ' + name + ': ' + JSON.stringify(set));
  }
  log.debug('Leaving behind().');
}

// A transaction that waits, was approved, and is spent, one step at a time.
async function approving(k, w, id, over) {
  log.debug('Entering approving(). ' + id);
  const approvals = require('../common/agent_approvals');
  const asked = Object.assign({ resource: BILL, operation: 'read',
    audiences: [GATE] }, over || {});
  const transaction = transactions.whole(id, asked.operation, asked.resource);
  const settle = function () {
    return approvals.settle({ agentId: w.agent.urn,
      relationshipId: w.relationship, sessionId: w.session,
      scopes: ['openid'], audiences: asked.audiences,
      transaction: transaction, approval: 'ciba', subject: w.owner.dn,
      risk: 'LOW', refusal: function () {
        return null;
      } });
  };
  await settle();
  const row = approvals.waitingFor(w.owner.name)[0];
  const said = await approvals.answer(row && row.id, w.owner.name, true,
                                      { amr: ['pwd'] });
  if (!said || said.ok !== true) {
    throw new Error('fixture: approve ' + id + ': ' + JSON.stringify(said));
  }
  log.debug('Leaving approving().');
  return { transaction: transaction, id: row.id, spend: async function () {
    const spent = await settle();
    if (!spent || spent.ok !== true) {
      throw new Error('fixture: spend ' + id + ': ' + JSON.stringify(spent));
    }
  } };
}

async function spent(k, w, id, over) {
  log.debug('Entering spent(). ' + id);
  const out = await approving(k, w, id, over);
  await out.spend();
  log.debug('Leaving spent().');
  return out;
}

function sessionOf(k, w, from, relationship, audience) {
  log.debug('Entering sessionOf().');
  const made = k.sessions.open({ agentId: w.agent.urn,
    delegationId: relationship || w.relationship, audience: audience || BEHIND,
    from: from });
  if (!made || made.ok !== true) {
    throw new Error('fixture: session: ' + JSON.stringify(made));
  }
  log.debug('Leaving sessionOf().');
  return made.session.id;
}

// What the service says of the token it was shown.
function shown(w, transaction, over) {
  log.debug('Entering shown().');
  log.debug('Leaving shown().');
  return Object.assign({ delegation: w.relationship, session: w.session,
    transaction: transaction, scopes: ['payroll.read'],
    audiences: [BEHIND] }, over || {});
}

async function lookup(t, k) {
  log.debug('Entering lookup().');
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const ask = function (transaction, over) {
    return world.ask(k, w.agent.urn, { resource: BILL,
      asker: SERVICE, named: shown(w, transaction, over) });
  };
  const one = await approving(k, w, 'inv-1');
  says(t, ask(one.transaction), MISSING, '1. approved, and not spent');
  says(t, ask(one.transaction, { session: onward }), MISSING,
    '1. nor in the session that goes on from it');
  await one.spend();
  const yes = ask(one.transaction, { session: onward });
  t.check(yes.permit && yes.facts.approval === 'approved',
    '2. spent: found in the session that goes on from the agent\'s',
    JSON.stringify(yes));
  says(t, ask(one.transaction), '', '2. and in the agent\'s own');
  says(t, ask(transactions.other('inv-1', 'read', BILL),
    { session: onward }), MISSING, '3. a member changed');
  says(t, ask(transactions.whole('inv-9', 'read', BILL),
    { session: onward }), MISSING, '3. another transaction');
  says(t, ask(one.transaction, { session: sessionOf(k, w, '') }), MISSING,
    '3. another session of the same agent and delegation');
  says(t, ask(one.transaction, { session: sessionOf(k, w, onward) }),
    MISSING, '3. a session two steps on');
  const else_ = world.person(k, 'else-' + w.agent.id.slice(0, 6));
  const second = world.grant(k, else_.dn, w.agent.urn, TERMS);
  says(t, ask(one.transaction, { delegation: second.id,
    session: sessionOf(k, w, w.session, second.id) }), MISSING,
  '3. another delegation to the same agent');
  log.debug('Leaving lookup().');
}

async function ended(t, k) {
  log.debug('Entering ended().');
  const approvals = require('../common/agent_approvals');
  const standing = require('../common/agent_standing');
  const store = approvals.deps.store;
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const one = await spent(k, w, 'inv-2');
  const ask = function () {
    return world.ask(k, w.agent.urn, { resource: BILL,
      asker: SERVICE, named: shown(w, one.transaction,
      { session: onward }) });
  };
  const key = store.keys('id:' + one.id)[0];
  const good = store.get(key).goodUntil;
  says(t, ask(), '', '3. fixture: it is good');
  store.change(key, function (copy) {
    copy.goodUntil = Date.now() - 1;
  });
  says(t, ask(), MISSING, '3. after its lifetime');
  // One a standing approval gave: good while that stands or only ran out.
  store.change(key, function (copy) {
    copy.goodUntil = good;
    copy.standingId = 'a-standing-approval';
  });
  const was = standing.get;
  let row = { state: 'active' };
  standing.get = function () {
    return row;
  };
  try {
    says(t, ask(), '', '3. the standing approval is active');
    row = { state: 'ended', reason: 'runs' };
    says(t, ask(), '', '3. it ran out of runs');
    row = { state: 'ended', reason: 'revoked' };
    says(t, ask(), MISSING, '3. it was revoked');
    row = null;
    says(t, ask(), MISSING, '3. it is gone');
  } finally {
    standing.get = was;
  }
  log.debug('Leaving ended().');
}

// Who may be answered yes, and where.
async function carried(t, k) {
  log.debug('Entering carried().');
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const one = await spent(k, w, 'inv-3');
  const ask = function (asker, audiences) {
    return world.ask(k, w.agent.urn, { resource: BILL, asker: asker,
      named: shown(w, one.transaction, { session: onward,
        audiences: audiences || [BEHIND] }) });
  };
  says(t, ask(SERVICE), '', '4. the service the realm names');
  says(t, ask({ application: 'payroll-behind', own: ['a-pep'] }), '',
    '4. an enforcement point the realm lets ask about it');
  says(t, ask({ application: 'gate', own: ['payroll-behind'] }), '',
    '4. the service itself, asking about the gateway\'s application');
  says(t, ask({ application: 'gate', own: ['a-pep'] }), MISSING,
    '4. a question about another application');
  says(t, ask({ application: 'payroll-behind', own: ['gate'] }), MISSING,
    '4. the gateway, asking about the service');
  says(t, ask(null), MISSING, '4. nobody in particular');
  says(t, ask(SERVICE, ['https://nobody.example/']), MISSING,
    '4. an audience nobody registered');
  says(t, ask(SERVICE, [BEHIND, GATE]), MISSING, '4. a token for both');
  behind(k, 'gate', 'add', 'ledger-behind');
  says(t, ask(SERVICE), '', '4. another service is named too');
  says(t, ask({ application: 'ledger-behind', own: ['ledger-behind'] },
    [LEDGER]), MISSING, '4. which the approved resource is not at');
  behind(k, 'gate', 'remove', 'payroll-behind');
  says(t, ask(SERVICE), MISSING, '4. a service the realm does not name');
  behind(k, 'gate', 'remove', 'ledger-behind');
  says(t, ask(SERVICE), MISSING, '4. a gateway with nothing behind it');
  behind(k, 'gate', 'add', 'payroll-behind');
  says(t, ask(SERVICE), '', '4. named again, it is found again');
  log.debug('Leaving carried().');
}

async function names(t, k) {
  log.debug('Entering names().');
  const rules = require('../authzen/ext_authz_rules');
  const defines = function (name, id) {
    const base = 'https://' + name + '.example/';
    return at(t, k, name, base, [], {
      oauthPermissionBaseUri: base + 'perms/',
      oauthPermission: ['mcp.call|Call a tool'],
      appExtAuthzRule: rules.mcpSet('/mcp', id || name).map(function (rule) {
        return rules.valueOf(rule);
      }) });
  };
  const first = defines('names-first');
  const other = defines('names-other');
  const plain = at(t, k, 'names-plain', 'https://names-plain.example/');
  const w = world.ready(k, { approval: 'ciba', operations: ['mcp.call'],
    resources: ['pay'], audiences: [first, other, plain] });
  const onward = sessionOf(k, w, w.session, '', first);
  const one = await spent(k, w, 'inv-3', { operation: 'mcp.call',
    resource: 'pay', audiences: [first] });
  const ask = function (name, audiences) {
    return world.ask(k, w.agent.urn, { operation: 'mcp.call',
      resource: 'pay', asker: { application: name, own: [name] },
      named: shown(w, one.transaction,
        { session: onward, audiences: audiences }) });
  };
  says(t, ask('names-first', [first]), '',
    '5. the service it was approved for');
  says(t, ask('names-first', [first + 'perms/']), '',
    '5. by its other address');
  says(t, ask('names-other', [other]), MISSING,
    '5. a tool of that name elsewhere');
  says(t, ask('names-first', []), MISSING,
    '5. a token for nobody in particular');
  behind(k, 'names-first', 'add', 'names-plain');
  says(t, ask('names-plain', [plain]), '',
    '5. the only service behind the gateway');
  behind(k, 'names-first', 'add', 'names-other');
  says(t, ask('names-other', [other]), '',
    '5. of two, the one whose rules define the tool');
  says(t, ask('names-plain', [plain]), MISSING, '5. and not the one beside it');
  const third = defines('names-third');
  behind(k, 'names-first', 'add', 'names-third');
  says(t, ask('names-other', [other]), MISSING,
    '5. two that define it are neither');
  says(t, ask('names-third', [third]), MISSING, '5. nor the second');
  log.debug('Leaving names().');
}

// The surface with the realm's own policy answering `policy.yes`, and claims
// of its own.
function surfaceOf(claim, over, policy) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: SERVICE.application };
      } }) }, claim ? { claim: claim } : {}, over || {}));
  surface.decideEvaluation = function () {
    const yes = !policy || policy.yes();
    return { outcome: { fault: false, decision: yes, why: '',
      xacmlDecision: yes ? 'Permit' : 'Deny', discharged: [],
      undischargeable: [], obligations: [], obligationProblems: [],
      advice: [] }, faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

// As the service's questions are asked at the endpoints.
function asks(surface, bodies, until) {
  log.debug('Entering asks(). ' + bodies.length);
  log.debug('Leaving asks().');
  return surface.numbered(bodies, CALLER, function () {
    const out = [];
    for (const body of bodies) {
      out.push(surface.evaluateOne(body, CALLER, surface.rows(), 'request-1',
        'the test'));
      if (until && until(out[out.length - 1])) {
        break;
      }
    }
    return out;
  });
}

function bodyFor(w, transaction, session, over) {
  log.debug('Entering bodyFor().');
  log.debug('Leaving bodyFor().');
  return { subject: { type: 'agent', id: w.agent.urn },
    action: { name: 'read' }, resource: { type: 'api', id: BILL },
    context: { sts_agent: shown(w, transaction, Object.assign(
      { session: session }, over || {})) } };
}

async function once(t, k) {
  log.debug('Entering once().');
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const bodyOf = function (transaction, over) {
    return bodyFor(w, transaction, onward, over);
  };
  const approved = { session: w.session, scopes: ['openid'],
                     audiences: [GATE] };
  const one = await spent(k, w, 'inv-4');
  const surface = surfaceOf();
  const ask = async function (surface_, body) {
    return (await asks(surface_, [body]))[0];
  };
  const broken = surfaceOf(function () {
    return Promise.reject(new Error('the claim store is down'));
  });
  const unread = await ask(broken, bodyOf(one.transaction));
  // A search, of the one operation there is.
  const search = require('../authzen/authzen').AuthzenSurface.defaultDeps()
    .search;
  const finds = function (body) {
    const got = surfaceOf(null, { search: Object.assign(Object.create(search),
      { candidates: function () {
        return { values: ['read'], truncated: false };
      } }) }).runSearch('action', { subject: body.subject,
      resource: body.resource, context: body.context }, CALLER,
    { checkScope: false, application: SERVICE.application,
      where: 'the test', id: 's' });
    return got.body ? JSON.stringify(got.body.results) : JSON.stringify(got);
  };
  t.equal(finds(bodyOf(one.transaction, approved)), '[{"name":"read"}]',
    '6. a search lists what the approved token may do');
  t.equal(finds(bodyOf(one.transaction)), '[]',
    '6. and not what an exchanged one is told once');
  t.check(unread.decision === false && unread.undecided === true,
    '6. no claim can be made, and that is no yes', JSON.stringify(unread));
  const direct = surface.evaluateOne(bodyOf(one.transaction), CALLER,
    surface.rows(), 'request-1', 'the test');
  t.check(direct.decision === false, '6. nor is a door that claims nothing',
    JSON.stringify(direct));
  const both = await Promise.all([ask(surface, bodyOf(one.transaction)),
    ask(surface, bodyOf(one.transaction))]);
  t.equal(both.filter(function (got) {
    return got.decision === true;
  }).length, 1, '6. two at once are one yes');
  const again = await ask(surface, bodyOf(one.transaction));
  t.check(again.decision === false && !again.undecided &&
    !(again.context || {}).obligations,
  '6. and later it is a no that nobody can approve',
  JSON.stringify(again));
  const two = await spent(k, w, 'inv-5');
  const body = bodyOf(two.transaction);
  t.equal((await asks(surface, [body, body])).map(function (got) {
    return got.decision;
  }).join(), 'true,false', '6. twice in one batch is one yes');
  // The token that was not exchanged is matched as it was before.
  const three = await spent(k, w, 'inv-6');
  const own = bodyOf(three.transaction, approved);
  t.check((await ask(surface, own)).decision === true &&
    (await ask(surface, own)).decision === true,
  '6. the approved token itself is answered as before');
  log.debug('Leaving once().');
}

// An answer that is no leaves the approval for the one that is yes.
async function unused(t, k) {
  log.debug('Entering unused().');
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const claims = require('../cluster/cluster_claims');
  let made = 0;
  let yes = false;
  const surface = surfaceOf(function (options) {
    made += 1;
    return claims.claim(options);
  }, null, { yes: function () {
    return yes;
  } });
  const one = bodyFor(w, (await spent(k, w, 'inv-7')).transaction, onward);
  const no = (await asks(surface, [one]))[0];
  t.check(no.decision === false && made === 0,
    '7. the realm\'s own policy refused, and nothing was claimed',
    made + ' ' + JSON.stringify(no));
  yes = true;
  t.equal((await asks(surface, [one]))[0].decision, true,
    '7. so the approval is still there when it says yes');
  t.equal((await asks(surface, [one]))[0].decision, false, '7. once');

  // The policy says yes when it is looked at, and no when it decides.
  const two = bodyFor(w, (await spent(k, w, 'inv-8')).transaction, onward);
  let looks = 0;
  const changing = surfaceOf(null, null, { yes: function () {
    looks += 1;
    return looks === 1;
  } });
  t.equal((await asks(changing, [two]))[0].decision, false,
    '7. a policy that changed meanwhile refused');
  t.equal((await asks(surface, [two]))[0].decision, true,
    '7. and the claim was given back');

  // A batch that ends at its first no never reaches the second question.
  const three = bodyFor(w, (await spent(k, w, 'inv-9')).transaction, onward);
  const denied = bodyFor(w, null, onward);
  const got = await asks(surface, [denied, three], function (item) {
    return item.decision === false;
  });
  t.check(got.length === 1 && got[0].decision === false,
    '7. fixture: the batch stopped at its first', JSON.stringify(got));
  t.equal((await asks(surface, [three]))[0].decision, true,
    '7. what it did not reach is not used up');

  // A yes that could not be recorded is not given.
  const four = bodyFor(w, (await spent(k, w, 'inv-10')).transaction, onward);
  const unrecorded = surfaceOf();
  unrecorded.keepAgent = function () {
    return false;
  };
  t.check(!!(await asks(unrecorded, [four]))[0].error,
    '7. an answer that could not be recorded is an error');
  t.equal((await asks(surface, [four]))[0].decision, true,
    '7. and used nothing up');
  log.debug('Leaving unused().');
}

// A gateway that asks by external authorization, and the service after it.
async function twoDoors(t, k) {
  log.debug('Entering twoDoors().');
  const ext = require('../authzen/ext_authz');
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const surface = surfaceOf();
  const door = new ext.ExtAuthz(Object.assign({}, ext.ExtAuthz.defaultDeps(),
    { authzen: function () {
      return surface;
    } }));
  const gateway = function (transaction, over) {
    const body = bodyFor(w, transaction, w.session, over);
    return door.ask('read', 'api', BILL, { subject: body.subject,
      agent: body.context.sts_agent,
      claims: { exp: Math.floor(Date.now() / 1000) + 300 } }, CALLER,
    SERVICE.application, 'request-1', null);
  };
  const asGiven = { scopes: ['openid'], audiences: [GATE] };
  const one = (await spent(k, w, 'inv-11')).transaction;
  t.equal(await gateway(one, asGiven), null, '8. the gateway is answered yes');
  const service = bodyFor(w, one, onward);
  t.equal((await asks(surface, [service]))[0].decision, true,
    '8. and so is the service behind it');
  const twice = await gateway(one, asGiven);
  t.check(!!twice && twice.code === 'STS-AUTHZEN-0196',
    '8. the gateway once', JSON.stringify(twice));
  t.equal((await asks(surface, [service]))[0].decision, false,
    '8. and the service once');
  // One gateway behind another: it reads the exchanged token.
  const two = (await spent(k, w, 'inv-12')).transaction;
  t.equal(await gateway(two, { session: onward }), null,
    '8. a gateway that reads the exchanged token is answered yes');
  t.equal((await asks(surface, [bodyFor(w, two, onward)]))[0].decision, true,
    '8. and leaves the service\'s yes to it');
  t.check(!!(await gateway(two, { session: sessionOf(k, w, w.session) })),
    '8. another token exchanged on the approval is not a second yes there');
  log.debug('Leaving twoDoors().');
}

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  log.debug('Leaving run().');
  return world.inRealm(k, 'aea', async function () {
    at(t, k, 'payroll-behind', BEHIND);
    at(t, k, 'ledger-behind', LEDGER);
    at(t, k, 'gate', GATE, ['payroll-behind']);
    await lookup(t, k);
    await ended(t, k);
    await carried(t, k);
    await names(t, k);
    await once(t, k);
    await unused(t, k);
    await twoDoors(t, k);
  });
}

module.exports = {
  name: 'agent_exchanged_approval',
  describe: 'an approved call behind a gateway that exchanges the token is ' +
            'found by its transaction, for the service the realm names and ' +
            'one yes (#3028)',
  run: run
};
