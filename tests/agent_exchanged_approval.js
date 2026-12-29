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
//   4. a resource that is a name is found at the service it was approved for,
//      whatever that is called, and at no other
//   5. the AuthZEN endpoint answers yes once: not again, not twice in one
//      batch, not without the claim, not when the claim cannot be made, and
//      no search lists it
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const transactions = require('./tools/agent_transaction');

const log = require('bunyan').createLogger({
  name: 'agent_exchanged_approval', level: process.env.LOG_LEVEL || 'info' });

const BEHIND = 'https://payroll-behind.example/';
const TERMS = Object.freeze({ approval: 'ciba',
  audiences: [world.RESOURCE, BEHIND] });
const MISSING = 'STS-AGENT-0443';
const CALLER = { kind: 'application', name: 'a-pep', door: 'bearer',
                 identifier: '', clientId: '', roles: ['AUTHZEN_PEPS'] };

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(!!got && got.permit === !code && got.code === code,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

// A transaction that waits, was approved, and is spent, one step at a time.
async function approving(k, w, id, over) {
  log.debug('Entering approving(). ' + id);
  const approvals = require('../common/agent_approvals');
  const asked = Object.assign({ resource: world.RESOURCE, operation: 'read',
    audiences: [world.RESOURCE] }, over || {});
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

function sessionOf(k, w, from, relationship) {
  log.debug('Entering sessionOf().');
  const made = k.sessions.open({ agentId: w.agent.urn,
    delegationId: relationship || w.relationship, audience: BEHIND,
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
    return world.ask(k, w.agent.urn, { named: shown(w, transaction, over) });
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
  says(t, ask(transactions.other('inv-1', 'read', world.RESOURCE),
    { session: onward }), MISSING, '3. a member changed');
  says(t, ask(transactions.whole('inv-9', 'read', world.RESOURCE),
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
    return world.ask(k, w.agent.urn, { named: shown(w, one.transaction,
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

async function names(t, k) {
  log.debug('Entering names().');
  const rules = require('../authzen/ext_authz_rules');
  const at = function (name) {
    const base = 'https://' + name + '.example/';
    const made = k.applications.createApplication({ identifier: name,
      kind: 'oauth2-client', name: name, protocols: ['oauth2'], fields: {
        oauthClientId: [name], oauthAudience: [base],
        oauthPermissionBaseUri: base + 'perms/',
        oauthPermission: ['mcp.call|Call a tool'],
        appExtAuthzRule: rules.mcpSet('/mcp', name).map(function (rule) {
          return rules.valueOf(rule);
        }) } });
    t.check(made.ok === true, '4. fixture: the service ' + name,
      JSON.stringify(made));
    return base;
  };
  const first = at('names-first');
  const other = at('names-other');
  const w = world.ready(k, { approval: 'ciba', operations: ['mcp.call'],
    resources: ['pay'],
    audiences: TERMS.audiences.concat(first, other) });
  const onward = sessionOf(k, w, w.session);
  const one = await spent(k, w, 'inv-3', { operation: 'mcp.call',
    resource: 'pay', audiences: [first] });
  const ask = function (audiences) {
    return world.ask(k, w.agent.urn, { operation: 'mcp.call',
      resource: 'pay', named: shown(w, one.transaction,
        { session: onward, audiences: audiences }) });
  };
  says(t, ask([first]), '', '4. the service it was approved for');
  says(t, ask([first + 'perms/']), '', '4. by its other address');
  says(t, ask([other]), MISSING, '4. a tool of that name elsewhere');
  says(t, ask([first, other]), MISSING, '4. a token for both');
  says(t, ask([BEHIND]), MISSING, '4. a service nobody registered');
  says(t, ask([]), MISSING, '4. a token for nobody in particular');
  log.debug('Leaving names().');
}

// The surface with the realm's own policy permitting, and claims of its own.
function surfaceOf(claim, over) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: 'app' };
      } }) }, claim ? { claim: claim } : {}, over || {}));
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] },
    faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

async function once(t, k) {
  log.debug('Entering once().');
  const w = world.ready(k, TERMS);
  const onward = sessionOf(k, w, w.session);
  const bodyOf = function (transaction, over) {
    return { subject: { type: 'agent', id: w.agent.urn },
      action: { name: 'read' },
      resource: { type: 'api', id: world.RESOURCE },
      context: { sts_agent: shown(w, transaction, Object.assign(
        { session: onward }, over || {})) } };
  };
  const one = await spent(k, w, 'inv-4');
  const surface = surfaceOf();
  const ask = function (at, body) {
    return at.evaluateInside(body, CALLER, 'request-1', 'the test');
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
    { checkScope: false, application: 'app', where: 'the test', id: 's' });
    return got.body ? JSON.stringify(got.body.results) : JSON.stringify(got);
  };
  t.equal(finds(bodyOf(one.transaction, { session: w.session,
    scopes: ['openid'], audiences: [world.RESOURCE] })),
  '[{"name":"read"}]', '5. a search lists what the approved token may do');
  t.equal(finds(bodyOf(one.transaction)), '[]',
    '5. and not what an exchanged one is told once');
  t.check(unread.decision === false && unread.undecided === true,
    '5. no claim can be made, and that is no yes', JSON.stringify(unread));
  const direct = surface.evaluateOne(bodyOf(one.transaction), CALLER,
    surface.rows(), 'request-1', 'the test');
  t.check(direct.decision === false, '5. nor is a door that claims nothing',
    JSON.stringify(direct));
  const both = await Promise.all([ask(surface, bodyOf(one.transaction)),
    ask(surface, bodyOf(one.transaction))]);
  t.equal(both.filter(function (got) {
    return got.decision === true;
  }).length, 1, '5. two at once are one yes');
  const again = await ask(surface, bodyOf(one.transaction));
  t.check(again.decision === false && !again.undecided &&
    !(again.context || {}).obligations,
  '5. and later it is a no that nobody can approve',
  JSON.stringify(again));
  const two = await spent(k, w, 'inv-5');
  const body = bodyOf(two.transaction);
  const batch = await surface.numbered([body, body], CALLER, function () {
    return [body, body].map(function (item) {
      return surface.evaluateOne(item, CALLER, surface.rows(), 'request-2',
        'the test').decision;
    });
  });
  t.equal(batch.join(), 'true,false', '5. twice in one batch is one yes');
  // The token that was not exchanged is matched as it was before.
  const three = await spent(k, w, 'inv-6');
  const own = bodyOf(three.transaction, { session: w.session,
    scopes: ['openid'], audiences: [world.RESOURCE] });
  t.check((await ask(surface, own)).decision === true &&
    (await ask(surface, own)).decision === true,
  '5. the approved token itself is answered as before');
  log.debug('Leaving once().');
}

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  log.debug('Leaving run().');
  return world.inRealm(k, 'aea', async function () {
    await lookup(t, k);
    await ended(t, k);
    await names(t, k);
    await once(t, k);
  });
}

module.exports = {
  name: 'agent_exchanged_approval',
  describe: 'an approved call behind a gateway that exchanges the token is ' +
            'found by its transaction, for one service and one yes (#3028)',
  run: run
};
