// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_work_subject.js
//
// ===========================================================================
// AN AUTHZEN QUESTION ABOUT AN AGENT'S WORK THAT NAMES SOMEBODY ELSE (#3028).
//
// A gateway in front of an agent is an application, and the token it
// exchanged as the agent's stand-in names the gateway's client as its actor.
// A question about that gateway, or one whose `context.sts_agent` names an
// agent's work, is decided as the agent of the delegation it names; one that
// names none is refused (STS-AGENT-1075). The realm's own policy alone never
// answers it. The registers are the real ones.
//
//   1. the gateway, by each name a PEP may give it (its client_id typed as a
//      client, a service or an application, its `urn:sts:client:` typed as a
//      user, its application's identifier), on the agent's delegation: the
//      agent is decided
//   2. the same names with no delegation named: refused, never "not an agent"
//   3. the delegation withdrawn, or put on hold: refused for every name
//   4. a delegation of an agent the gateway is not in front of: refused
//   5. a person, with `context.sts_agent` naming the delegation: the agent
//      is decided; naming only a transaction or a client: refused
//   6. what stays as it was: a person, an application acting for itself and
//      a client no agent's application names are no agent's question, and a
//      plain id of a person's type is a person's
//   7. at the AuthZEN surface, with the realm's own policy saying yes: the
//      gateway on a withdrawn delegation, or on none, is a no, and an
//      ordinary application is still a yes
//   8. a gateway whose client_id is a uuid, or a urn, and an application
//      named by its `urn:sts:application:`: each is a gateway
//   9. a listing counts while the agent is live: the gateway acting for
//      itself is refused while it is, and is the realm's policy's once the
//      agent's credential is revoked or the agent terminated; naming the
//      delegation is still decided on it
//  10. a subject of type `agent` naming the gateway is 0446, as before; a
//      realm with no agent reads none of this; a register that cannot be
//      read is 0442, undecided
//  11. a batch with the delegation in its defaults, a search and external
//      authorization, each about the gateway: decided on the delegation
//  12. the approval the agent's exchange spent, asked about with the
//      gateway as the subject: yes once, then no
//  13. an agent's own `urn:sts:application:` (its client certificate's SAN
//      URI), under any type, is the agent; a gateway listed by its SPIFFE
//      ID is one under any type
//  14. the token-exchange binding's requesting party (a party tuple): a
//      listed gateway is decided as itself there, and `context.sts_agent`
//      still makes it the agent's; a subject tuple's subject is decided as
//      at any evaluation, so a listed gateway there is refused
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');
const transactions = require('./tools/agent_transaction');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_work_subject', level: process.env.LOG_LEVEL || 'info' });

const UNIDENTIFIED = 'STS-AGENT-1075';
const NOT_AN_AGENT = 'STS-AGENT-0446';
const UNREADABLE = 'STS-AGENT-0442';
const CALLER = { kind: 'application', name: 'a-pep', door: 'bearer',
                 identifier: 'a-pep', clientId: 'a-pep',
                 roles: ['AUTHZEN_PEPS'] };

// A gateway application, named by an identifier other than its client_id,
// that the agent's application names in `oauthDownstreamDelegationActor`.
function gatewayFor(k, w, clientId) {
  log.debug('Entering gatewayFor().');
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const client = clientId || 'work-gw-' + tag;
  const app = 'work-gw-app-' + tag;
  world.must(k.applications.createApplication({ identifier: app,
    kind: 'oauth2-client', name: app, fields: { oauthClientId: [client] } }),
  'the gateway');
  world.must(k.applications.updateApplication(w.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: client,
    actor: 'the-admin' }), 'the agent names the gateway');
  log.debug('Leaving gatewayFor().');
  return { client: client, app: app };
}

// Every name a PEP may give the gateway by.
function namesOf(gw) {
  log.debug('Entering namesOf().');
  log.debug('Leaving namesOf().');
  return [{ type: 'client', id: gw.client },
          { type: 'service', id: gw.client },
          { type: 'user', id: 'urn:sts:client:' + gw.client },
          { type: 'application', id: gw.app }];
}

function asked(k, subject, named) {
  log.debug('Entering asked().');
  log.debug('Leaving asked().');
  return world.ask(k, subject, { named: named || null });
}

function decidedAsAgent(t, got, w, what) {
  log.debug('Entering decidedAsAgent().');
  t.check(!!got && got.permit === true && got.facts.agentId === w.agent.urn,
    what, JSON.stringify(got));
  log.debug('Leaving decidedAsAgent().');
}

function refused(t, got, code, what) {
  log.debug('Entering refused(). ' + code);
  t.check(!!got && got.permit === false &&
    (code === '' ? !!got.code : got.code === code),
  what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving refused().');
}

function gateway(t, k) {
  log.debug('Entering gateway().');
  const w = world.ready(k);
  const gw = gatewayFor(k, w);
  const on = { delegation: w.relationship };
  namesOf(gw).forEach(function (subject) {
    const said = subject.type + ' ' + subject.id;
    decidedAsAgent(t, asked(k, subject, on), w,
      '1. the gateway as ' + said + ', on the delegation: the agent');
    decidedAsAgent(t, asked(k, subject, { session: w.session }), w,
      '1. and on its session');
    refused(t, asked(k, subject), UNIDENTIFIED,
      '2. the gateway as ' + said + ', naming no delegation');
    refused(t, asked(k, subject, { transaction: { transaction_id: 'x' } }),
      UNIDENTIFIED, '2. or only a transaction');
  });
  // 4. Another agent's delegation, which the gateway is not in front of.
  const other = world.ready(k);
  namesOf(gw).forEach(function (subject) {
    refused(t, asked(k, subject, { delegation: other.relationship }),
      UNIDENTIFIED, '4. ' + subject.type + ' on another agent\'s delegation');
  });
  // 3. Put on hold, then withdrawn.
  world.must(k.delegations.suspend(w.relationship), 'suspend');
  namesOf(gw).forEach(function (subject) {
    refused(t, asked(k, subject, on), '',
      '3. ' + subject.type + ' on a delegation put on hold');
  });
  world.must(k.delegations.resume(w.relationship), 'resume');
  // A hold ends the sessions on it, so it goes on in a new one.
  const again = world.session(k, w.agent.urn, w.relationship);
  decidedAsAgent(t, asked(k, namesOf(gw)[0], { session: again }), w,
    '3. fixture: resumed, it is decided again');
  world.must(k.delegations.revoke(w.relationship), 'revoke');
  namesOf(gw).forEach(function (subject) {
    refused(t, asked(k, subject, on), '',
      '3. ' + subject.type + ' on a withdrawn delegation');
  });
  log.debug('Leaving gateway().');
}

function work(t, k) {
  log.debug('Entering work().');
  const w = world.ready(k);
  const person = { type: 'user', id: w.owner.name };
  decidedAsAgent(t, asked(k, person, { delegation: w.relationship }), w,
    '5. a person, with the delegation named: the agent');
  refused(t, asked(k, person, { transaction: { transaction_id: 'x' } }),
    UNIDENTIFIED, '5. naming only a transaction');
  refused(t, asked(k, person, { client: w.agent.client }), UNIDENTIFIED,
    '5. naming only a client');
  world.must(k.delegations.revoke(w.relationship), 'revoke');
  refused(t, asked(k, person, { delegation: w.relationship }), '',
    '5. the delegation withdrawn');
  log.debug('Leaving work().');
}

function unchanged(t, k) {
  log.debug('Entering unchanged().');
  const w = world.ready(k);
  gatewayFor(k, w);
  const plain = 'work-plain-' + nodeCrypto.randomBytes(3).toString('hex');
  world.application(k, plain);
  t.equal(asked(k, { type: 'user', id: w.owner.name }), null,
    '6. a person is no agent\'s question');
  t.equal(asked(k, { type: 'client', id: plain }), null,
    '6. nor is an application acting for itself');
  t.equal(asked(k, { type: 'client', id: 'urn:sts:client:' + plain }), null,
    '6. by its urn either');
  t.equal(asked(k, { type: 'user', id: w.agent.client }), null,
    '6. a plain id of a person\'s type is a person\'s');
  t.equal(asked(k, { type: 'client', id: 'nobody-' + plain }), null,
    '6. nor is a client nobody registered');
  decidedAsAgent(t, asked(k, { type: 'client', id: w.agent.client },
    { delegation: w.relationship }), w,
  '6. the agent\'s own client is decided as the agent, as before');
  log.debug('Leaving unchanged().');
}

function shapes(t, k) {
  log.debug('Entering shapes().');
  const w = world.ready(k);
  const on = { delegation: w.relationship };
  const uuid = gatewayFor(k, w, nodeCrypto.randomUUID());
  const urn = gatewayFor(k, w, 'urn:example:gateway:' +
    nodeCrypto.randomBytes(3).toString('hex'));
  [[{ type: 'client', id: uuid.client }, 'a uuid client_id'],
    [{ type: 'service', id: uuid.client }, 'a uuid client_id, as a service'],
    [{ type: 'client', id: urn.client }, 'a urn client_id'],
    [{ type: 'user', id: 'urn:sts:client:' + urn.client },
      'its urn:sts:client:'],
    [{ type: 'user', id: 'urn:sts:application:' + uuid.app },
      'an application by its urn:sts:application:']]
    .forEach(function (row) {
      decidedAsAgent(t, asked(k, row[0], on), w,
        '8. ' + row[1] + ', on the delegation: the agent');
      refused(t, asked(k, row[0]), UNIDENTIFIED,
        '8. ' + row[1] + ', naming none');
    });
  log.debug('Leaving shapes().');
}

function live(t, k) {
  log.debug('Entering live().');
  const w = world.ready(k);
  const gw = gatewayFor(k, w);
  const self = { type: 'client', id: gw.client };
  const on = { delegation: w.relationship };
  refused(t, asked(k, self), UNIDENTIFIED,
    '9. a listed gateway acting for itself, while its agent is live');
  world.must(k.agents.act('suspend', { id: w.agent.id }, 'the-admin'),
    'suspend the agent');
  refused(t, asked(k, self), UNIDENTIFIED,
    '9. and while its agent, and so its credential, is suspended');
  world.must(k.agents.act('resume', { id: w.agent.id }, 'the-admin'),
    'resume the agent');
  const held = k.agents.one(w.agent.id);
  const bundle = held && k.agents.Agents
    ? k.agents.Agents.bundle(held.records) : null;
  const creds = bundle ? bundle.credentials
    : world.must(k.agents.act('issueCredential', { id: w.agent.id,
      kind: 'certificate', ref: 'certificate-sha256:' + 'ef'.repeat(32) },
    'the-admin'), 'a credential').agent.credentials;
  creds.filter(function (one) {
    return one.kind === 'oauth-client';
  }).forEach(function (one) {
    world.must(k.agents.act('revokeCredential', { id: w.agent.id,
      credential: one.id }, 'the-admin'), 'revoke the credential');
  });
  t.equal(asked(k, self), null,
    '9. the agent\'s credential revoked: the listing left behind is the ' +
    'realm\'s policy\'s');
  t.check(asked(k, self, on) !== null,
    '9. naming the delegation is still the agent\'s question');
  const other = world.ready(k);
  const gone = gatewayFor(k, other);
  world.must(k.agents.act('terminate', { id: other.agent.id }, 'the-admin'),
    'terminate');
  t.equal(asked(k, { type: 'client', id: gone.client }), null,
    '9. the agent terminated: the listing is the realm\'s policy\'s');
  // The agent's credential recorded under its application's identifier,
  // the entry listing another client_id: found as every door finds it.
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const owner = world.person(k, 'work-named-' + tag);
  const named = world.agent(k, owner, { client: false });
  const entry = 'work-entry-' + tag;
  world.must(k.applications.createApplication({ identifier: entry,
    kind: 'oauth2-client', name: entry,
    fields: { oauthClientId: ['work-entry-client-' + tag] } }), 'the entry');
  world.must(k.agents.act('issueCredential', { id: named.id,
    kind: 'oauth-client', ref: entry }, 'the-admin'), 'the credential');
  const relationship = world.grant(k, owner.dn, named.urn);
  const front = 'work-front-' + tag;
  world.application(k, front);
  world.must(k.applications.updateApplication(entry, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: front,
    actor: 'the-admin' }), 'the entry names the gateway');
  refused(t, asked(k, { type: 'client', id: front }), UNIDENTIFIED,
    '9. the credential under the application\'s identifier: the listing ' +
    'counts');
  t.check(asked(k, { type: 'client', id: front },
    { delegation: relationship.id }) !== null,
  '9. and on the delegation it is the agent\'s question');
  log.debug('Leaving live().');
}

function stays(t, k) {
  log.debug('Entering stays().');
  const w = world.ready(k);
  const gw = gatewayFor(k, w);
  const on = { delegation: w.relationship };
  refused(t, asked(k, { type: 'agent', id: gw.client }, on), NOT_AN_AGENT,
    '10. a subject of type agent naming the gateway');
  // A register that cannot say who holds a client, or what it holds.
  const decision = k.decision.AgentDecision;
  const deps = decision.defaultDeps();
  const swapped = function (over) {
    return new decision(Object.assign({}, deps, {
      agents: function () {
        return Object.assign(Object.create(deps.agents()), over);
      } }));
  };
  const down = swapped({ clientStanding: function () {
    throw new Error('the register is down');
  } });
  const garbled = swapped({ lifecycleOf: function () {
    throw new Error('the agent could not be read');
  } });
  [[{ type: 'client', id: gw.client }, 'the gateway'],
    [{ type: 'user', id: 'urn:sts:application:' + gw.app }, 'its app']]
    .forEach(function (row) {
      [[down, 'who holds a client unreadable'],
        [garbled, 'the agent\'s lifecycle unreadable']]
        .forEach(function (broken) {
          refused(t, world.ask(k, row[0], { decision: broken[0],
            named: on }), UNREADABLE, '10. ' + row[1] +
            ' on the delegation, ' + broken[1]);
          refused(t, world.ask(k, row[0], { decision: broken[0] }),
            UNREADABLE, '10. ' + row[1] + ' naming nothing, ' + broken[1]);
        });
    });
  log.debug('Leaving stays().');
}

async function empty(t, k) {
  log.debug('Entering empty().');
  await world.inRealm(k, 'none', function () {
    const plain = 'work-none-' + nodeCrypto.randomBytes(3).toString('hex');
    world.application(k, plain);
    t.equal(asked(k, { type: 'client', id: plain }), null,
      '10. a realm with no agent: an application is no agent\'s question');
    t.equal(asked(k, { type: 'user', id: 'someone' },
      { delegation: 'urn:uuid:' + nodeCrypto.randomUUID() }), null,
    '10. nor is a person naming a delegation');
  });
  log.debug('Leaving empty().');
}

// The surface, with the realm's own policy saying yes to everything.
function surfaceOf(over, application) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: application || 'a-pep' };
      } }) }, over || {}));
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] },
    faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

async function surface(t, k) {
  log.debug('Entering surface().');
  const w = world.ready(k);
  const gw = gatewayFor(k, w);
  const plain = 'work-self-' + nodeCrypto.randomBytes(3).toString('hex');
  world.application(k, plain);
  const it = surfaceOf();
  const ask = async function (subject, named) {
    const body = { subject: subject, action: { name: 'read' },
      resource: { type: 'api', id: world.RESOURCE },
      context: named ? { sts_agent: named } : {} };
    return (await it.numbered([body], CALLER, function () {
      return [it.evaluateOne(body, CALLER, it.rows(), 'request-1',
                             'the test')];
    }))[0];
  };
  const subject = { type: 'client', id: gw.client };
  const on = { delegation: w.relationship };
  t.equal((await ask(subject, on)).decision, true,
    '7. the gateway on a live delegation: yes');
  t.equal((await ask({ type: 'client', id: plain })).decision, true,
    '7. an application acting for itself: yes, as before');
  t.equal((await ask({ type: 'user', id: w.owner.name })).decision, true,
    '7. a person: yes, as before');
  t.equal((await ask(subject)).decision, false,
    '7. the gateway naming no delegation: no');
  world.must(k.delegations.revoke(w.relationship), 'revoke');
  t.equal((await ask(subject, on)).decision, false,
    '7. the gateway on a withdrawn delegation: no');
  log.debug('Leaving surface().');
}

async function doors(t, k) {
  log.debug('Entering doors().');
  const w = world.ready(k);
  const gw = gatewayFor(k, w);
  const it = surfaceOf();
  const subject = { type: 'client', id: gw.client };
  const item = { action: { name: 'read' },
    resource: { type: 'api', id: world.RESOURCE } };
  const batch = async function (defaults, items) {
    const requests = items.map(function (one) {
      return it.constructor.merged(defaults, one);
    });
    return it.numbered(requests, CALLER, function () {
      return requests.map(function (request, i) {
        return it.evaluateOne(request, CALLER, it.rows(), 'request-1#' + i,
                              'the test');
      });
    });
  };
  const on = { context: { sts_agent: { delegation: w.relationship } } };
  const twice = await batch(on, [Object.assign({ subject: subject }, item),
    Object.assign({ subject: { type: 'user', id: w.owner.name } }, item)]);
  t.equal(twice.map(function (one) {
    return one.decision;
  }).join(','), 'true,true',
  '11. a batch, the delegation in its defaults: the gateway and the person');
  const none = await batch({}, [Object.assign({ subject: subject }, item)]);
  t.equal(none[0].decision, false,
    '11. a batch item about the gateway naming no delegation: no');
  const search = require('../authzen/authzen').AuthzenSurface.defaultDeps()
    .search;
  const finds = function (context) {
    const got = surfaceOf({ search: Object.assign(Object.create(search), {
      candidates: function () {
        return { values: ['read'], truncated: false };
      } }) }).runSearch('action', { subject: subject,
      resource: item.resource, context: context }, CALLER,
    { checkScope: false, application: 'a-pep', where: 'the test',
      id: 's' });
    return got.body ? JSON.stringify(got.body.results) : JSON.stringify(got);
  };
  t.check(finds(on.context).indexOf('read') >= 0,
    '11. a search about the gateway on the delegation lists the action',
    finds(on.context));
  t.equal(finds({}), '[]',
    '11. a search about the gateway naming none lists nothing');
  const ext = require('../authzen/ext_authz');
  const door = new ext.ExtAuthz(Object.assign({}, ext.ExtAuthz.defaultDeps(),
    { authzen: function () {
      return it;
    } }));
  const viaExt = function (agent) {
    return door.ask('read', 'api', world.RESOURCE, { subject: subject,
      agent: agent, claims: { exp: Math.floor(Date.now() / 1000) + 300 } },
    CALLER, 'a-pep', 'request-1', null);
  };
  t.equal(await viaExt({ delegation: w.relationship }), null,
    '11. external authorization about the gateway on the delegation: yes');
  t.check((await viaExt(undefined)) !== null,
    '11. and naming none: no');
  world.must(k.delegations.revoke(w.relationship), 'revoke');
  t.check((await viaExt({ delegation: w.relationship })) !== null,
    '11. and on the withdrawn delegation: no');
  t.equal((await batch(on, [Object.assign({ subject: subject }, item)]))[0]
    .decision, false, '11. nor a batch on it');
  log.debug('Leaving doors().');
}

// The service behind the gateway, which the realm lets the gateway's
// tokens go on to, as `agent_approval_carry_over.js` sets it up.
const GATE = 'https://work-gate.example/';
const BEHIND = 'https://work-behind.example/';
const BILL = BEHIND + 'bill';

function applicationAt(t, k, name, address, behind) {
  log.debug('Entering applicationAt(). ' + name);
  const made = k.applications.createApplication({ identifier: name,
    kind: 'oauth2-client', name: name, protocols: ['oauth2'],
    fields: { oauthClientId: [name], oauthAudience: [address],
      appAllowedToDelegateTo: behind || [] } });
  t.check(made.ok === true, 'fixture: the application ' + name,
    JSON.stringify(made));
  log.debug('Leaving applicationAt().');
}

// The approval the agent's exchange spent, for the gateway's audience, and a
// question from the service behind it whose subject is the gateway: yes
// once. (Asked with the approved token's own audience, it is the approved
// token, not a spent one.)
async function spent(t, k) {
  log.debug('Entering spent().');
  const approvals = require('../common/agent_approvals');
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const behind = 'work-behind-' + tag;
  const gate = 'work-gate-' + tag;
  applicationAt(t, k, behind, BEHIND);
  applicationAt(t, k, gate, GATE, [behind]);
  const w = world.ready(k, { approval: 'ciba', resources: [BILL],
    audiences: [GATE, BEHIND, world.RESOURCE] });
  world.must(k.applications.updateApplication(w.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: gate,
    actor: 'the-admin' }), 'the agent names the gateway');
  const id = 'work-spent-' + tag;
  const transaction = transactions.whole(id, 'read', BILL);
  const settle = function () {
    return approvals.settle({ agentId: w.agent.urn,
      relationshipId: w.relationship, sessionId: w.session,
      scopes: ['openid'], audiences: [GATE], transaction: transaction,
      approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
      refusal: function () {
        return null;
      } });
  };
  await settle();
  const row = approvals.waitingFor(w.owner.name).filter(function (one) {
    return one.transactionId === id;
  })[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true,
    { amr: ['pwd'], caller: { sub: w.owner.sub } }), 'approve');
  const used = await settle();
  t.check(!!used && used.ok === true, 'fixture: the exchange spends it',
    JSON.stringify(used));
  const onward = world.must(k.sessions.open({ agentId: w.agent.urn,
    delegationId: w.relationship, audience: BEHIND, from: w.session }),
  'session').session.id;
  const it = surfaceOf({}, behind);
  const caller = Object.assign({}, CALLER, { name: behind,
    identifier: behind, clientId: behind });
  const body = { subject: { type: 'client', id: gate },
    action: { name: 'read' }, resource: { type: 'api', id: BILL },
    context: { sts_agent: { delegation: w.relationship, session: onward,
      transaction: transaction, scopes: ['openid'],
      audiences: [BEHIND] } } };
  const agentDecision = require('../authzen/agent_decision');
  t.equal(agentDecision.names(body.subject, body.context.sts_agent), true,
    '12. the gateway on the transaction is an agent\'s question');
  t.equal(agentDecision.names(body.subject,
    { transaction: transaction }), true,
  '12. and naming only the transaction');
  const ask = async function () {
    return (await it.numbered([body], caller, function () {
      return [it.evaluateOne(body, caller, it.rows(), 'request-1',
                             'the test')];
    }))[0];
  };
  const first = await ask();
  t.check(!!first && first.decision === true,
    '12. the spent approval, the gateway the subject: yes',
    JSON.stringify(first));
  const again = await ask();
  t.check(!!again && again.decision === false,
    '12. once: not yes again', JSON.stringify(again));
  log.debug('Leaving spent().');
}

function forms(t, k) {
  log.debug('Entering forms().');
  const w = world.ready(k);
  const on = { delegation: w.relationship };
  ['user', 'client', 'service'].forEach(function (type) {
    const got = asked(k, { type: type,
      id: 'urn:sts:application:' + w.agent.client });
    t.check(!!got && got.facts.agentId === w.agent.urn,
      '13. the agent\'s own urn:sts:application: as ' + type + ' is the ' +
      'agent', JSON.stringify(got));
  });
  decidedAsAgent(t, asked(k, { type: 'user',
    id: 'urn:sts:application:' + w.agent.client }, on), w,
  '13. and on its delegation it is decided');
  const spiffe = 'spiffe://work.example/gw-' +
    nodeCrypto.randomBytes(3).toString('hex');
  world.must(k.applications.updateApplication(w.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: spiffe,
    actor: 'the-admin' }), 'the agent names the gateway by its SPIFFE ID');
  ['user', 'workload', 'client'].forEach(function (type) {
    decidedAsAgent(t, asked(k, { type: type, id: spiffe }, on), w,
      '13. a gateway by its SPIFFE ID as ' + type + ', on the delegation');
    refused(t, asked(k, { type: type, id: spiffe }), UNIDENTIFIED,
      '13. and naming none, as ' + type);
  });
  log.debug('Leaving forms().');
}

function binding(t, k) {
  log.debug('Entering binding().');
  const w = world.ready(k);
  const gw = gatewayFor(k, w);
  const it = surfaceOf();
  const about = function (named) {
    return { subject: { type: 'client', id: gw.client },
      action: { name: 'read' }, resource: { type: 'api', id: world.RESOURCE },
      agent: named || null };
  };
  const asItself = it.agentGate(about(), CALLER, 'a-pep', 'request-1',
    'the test', false, true);
  t.equal(asItself, null,
    '14. the binding\'s requesting party, a listed gateway, is decided as ' +
    'itself');
  const detail = it.agentGate(about(), CALLER, 'a-pep', 'request-1',
    'the test', false, false);
  t.check(!!detail && !!detail.denied &&
    detail.answer.verdict.code === UNIDENTIFIED,
  '14. a subject-detail tuple whose subject is a listed gateway is refused ' +
    '(' + UNIDENTIFIED + ')', JSON.stringify(detail && detail.answer));
  const elsewhere = it.agentGate(about(), CALLER, 'a-pep', 'request-1',
    'the test', true);
  t.check(!!elsewhere && !!elsewhere.denied,
    '14. fixture: at an evaluation it is refused', JSON.stringify(elsewhere));
  const named = it.agentGate(about({ delegation: w.relationship }), CALLER,
    'a-pep', 'request-1', 'the test', false, true);
  t.check(!!named && named.answer.facts.agentId === w.agent.urn,
    '14. naming the delegation there, it is the agent\'s',
    JSON.stringify(named && named.answer.facts));
  t.equal(k.decision.decide(about(), CALLER, null, true), null,
    '14. the decision told it is the binding: no agent\'s question');
  log.debug('Leaving binding().');
}

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  log.debug('Leaving run().');
  return world.inRealm(k, 'aws', async function () {
    gateway(t, k);
    work(t, k);
    unchanged(t, k);
    await surface(t, k);
    shapes(t, k);
    live(t, k);
    stays(t, k);
    await doors(t, k);
    await spent(t, k);
    forms(t, k);
    binding(t, k);
  }).then(function () {
    return empty(t, k);
  });
}

module.exports = {
  name: 'agent_authzen_work_subject',
  describe: 'an AuthZEN question about an agent\'s work whose subject is a ' +
            'gateway or somebody else is decided on the delegation it names, ' +
            'or refused, and never by the realm\'s own policy alone (#3028)',
  run: run
};
