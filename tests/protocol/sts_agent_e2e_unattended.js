// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_unattended.js
//
// ===========================================================================
// USE CASE 4 OF THE AGENT WHITE PAPER (14.4), END TO END (#3028): an agent
// that runs on a schedule acts for its sponsor with nobody present, over
// every gateway of the run (`agent_e2e_kit.js`).
//
// The paper's five steps, in its order and by its numbers. The agent is the
// subject of every token, and nobody signs in for a run. Then what must not
// happen, each beside the same run allowed: a tool nobody granted, an act
// that needs a person's word, a sponsor who paused the grant, a sponsor who
// left, a run cut off half way, a grant that ran out, and one made again
// without the term.
//
// A gateway that takes a key of its own and not the realm's token never
// learns that nobody is present: what it calls is called for whoever signed
// in to it. That gap is asserted, and the agent's own half still runs.
//
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const e2e = require('./agent_e2e_kit.js');
const kit = require('./agent_job_kit.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_e2e_unattended',
  level: process.env.LOG_LEVEL || 'info' });

const AGENT = 'reconciler';
const TASK = 'Reconcile last night\'s ledger.';
const OPEN_ITEM = 'Invoice 7 has no matching payment.';
const NOBODY = 'No person acts at this step.';
const TERM = 'May run with nobody present';
const BRIEF_MS = 25000;

const WORLD = {
  people: ['alice'],
  agents: [AGENT],
  unattended: [AGENT],
  classes: ['ledger.read=read', 'ledger.post=reversible',
            'close=consequential'],
  services: [{ name: 'ledger', tools: [
    { name: 'ledger-read', description: 'Reads the open items.',
      scope: 'ledger.read', operation: 'ledger.read', collection: 'items' },
    { name: 'ledger-post', description: 'Posts a note.',
      scope: 'ledger.post', operation: 'ledger.post', effect: 'append',
      collection: 'notes' },
    { name: 'ledger-transfer', description: 'Moves money.',
      scope: 'ledger.transfer', operation: 'ledger.transfer', effect: 'append',
      collection: 'transfers' }],
  records: { items: [{ id: 'open-7', text: OPEN_ITEM }], notes: [],
             transfers: [] } }],
  rules: [{ when: TASK, calls: [{ tool: 'ledger-read', arguments: {} }],
            say: 'Last night: {results}' },
  { when: 'Move the money.', calls: [{ tool: 'ledger-transfer',
    arguments: { amount: '100' } }], say: '{results}' }]
};

function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 1500);
}

// A run nobody asked for: the agent has its own credential and nothing else.
function run(s, more) {
  log.debug('Entering run().');
  log.debug('Leaving run().');
  return s.ask(AGENT, Object.assign({ self: true, message: TASK,
    services: ['ledger'] }, more || {}));
}

// Only the agent's half: it asks the realm, and no gateway is in the way.
function alone(s, access) {
  log.debug('Entering alone().');
  log.debug('Leaving alone().');
  return s.at('/agents/' + AGENT + '/call', { self: true, method: 'GET',
    url: s.lab + '/_nothing', access: Object.assign({
      audience: s.own.audience, scope: s.permissions(s.own.audience,
        ['ledger.read'])[0] }, access || {}) });
}

function refusedAlone(s, what, r, error) {
  log.debug('Entering refusedAlone(). ' + what);
  s.check(what, function () {
    assert.strictEqual(r.json.error, error || 'invalid_grant',
                       r.text.slice(0, 500));
    assert.strictEqual(r.json.ok, false, r.text.slice(0, 500));
    assert.strictEqual(r.json.claims, null, r.text.slice(0, 500));
    assert.ok(r.text.indexOf('STS-') < 0, 'a code was sent');
  });
  log.debug('Leaving refusedAlone().');
}

async function registered(s) {
  log.debug('Entering registered().');
  const page = await s.register(AGENT, { purpose: 'Reconciles the ledger ' +
    'every night', owner: 'alice', sponsor: 'alice' });
  await s.step({ number: '0', say: 'An administrator registered the nightly ' +
    'agent, with Alice as the person who answers for it.',
  facts: { agents: [AGENT], outcome: 'done' },
  page: { who: 'admin', text: page, shows: [s.agents[AGENT].client,
    s.agents[AGENT].displayName, s.people.alice.username] },
  token: { none: 'Nothing was issued yet.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.credential', q: s.agents[AGENT].id } });
  log.debug('Leaving registered().');
}

// Step 1. Where the gateway takes the realm's token the agent's delegation is
// the one the gateway's hangs below. Where it does not, the agent has one of
// its own beside what the gateway was given.
async function granted(s) {
  log.debug('Entering granted().');
  const terms = { scopes: ['ledger.read', 'ledger.post'],
    services: ['ledger'], operations: ['ledger.read', 'ledger.post', 'close'],
    days: 1 };
  const grant = await s.grant('alice', AGENT, Object.assign({
    unattended: true }, terms));
  s.own = { id: grant.id, audience: s.audience };
  await s.connect('alice', AGENT);
  if (!s.gateway.can.exchanges) {
    s.own.audience = s.services.ledger.audience;
    s.own.id = await s.people.alice.grant({ agent: s.agents[AGENT].urn,
      scopes: s.permissions(s.own.audience, terms.scopes),
      audiences: [s.own.audience],
      resources: [s.own.audience], operations: terms.operations,
      expiresInDays: 1, unattended: true });
  }
  await s.step({ number: 1, say: 'Alice let the nightly agent work on the ' +
    'ledger for her for one day, with nobody present.',
  facts: { person: 'alice', agents: [AGENT], scopes: terms.scopes,
           delegation: s.own.id, outcome: 'done' },
  page: { who: 'alice', delegation: s.own.id, shows: ['Active', TERM, 'Yes'],
          hides: ['ledger.transfer'] },
  token: { none: 'A grant issues nothing.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'delegation.grant', q: s.own.id,
           contains: ['with nobody present'] } });
  log.debug('Leaving granted().');
  return grant;
}

async function agentsToken(s, claims) {
  log.debug('Entering agentsToken().');
  await s.step({ number: 2, say: 'At night the agent signed in with its own ' +
    'credential. Iya-STS issued a token about the agent, on Alice\'s grant.',
  facts: { subject: AGENT, delegation: s.own.id, outcome: 'done',
           scopes: s.gateway.can.unattended
             ? ['ledger.read', 'ledger.post'] : ['ledger.read'] },
  token: claims, received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.session.opened', session: claims.sessionId,
           agent: AGENT } });
  s.check('it says whom it is for, and no person is in it', function () {
    assert.strictEqual(claims.situation, 'agent-for-sponsor');
    assert.strictEqual(claims.sts_agent, s.agents[AGENT].urn);
    assert.strictEqual(JSON.stringify(claims).indexOf(
      s.people.alice.username), -1, JSON.stringify(claims));
  });
  log.debug('Leaving agentsToken().');
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await registered(s);
  const grant = await granted(s);
  if (await s.can('unattended')) {
    await throughGateway(s, grant);
  } else {
    await s.can('takesToken');
    const got = await alone(s);
    s.check('the agent has its token', function () {
      assert.ok(got.json.claims, got.text.slice(0, 500));
    });
    await agentsToken(s, got.json.claims);
  }
  await withdrawn(s);
  log.debug('Leaving scenario().');
}

async function throughGateway(s, grant) {
  log.debug('Entering throughGateway().');
  const said = await run(s);
  const arrived = await s.ran('ledger-read');
  s.check('the run ended, and nobody was asked', function () {
    assert.strictEqual(said.status, 'done', told(said));
    assert.ok(said.answer.indexOf(OPEN_ITEM) >= 0, told(said));
    assert.ok(arrived, 'the tool never ran: ' + told(said));
  });
  const own = s.tokenFor(said, 'ledger');
  await agentsToken(s, own);
  const decided = Object.assign({ action: 'authzen.decision' },
    s.decided(AGENT, said, arrived));
  const carried = { subject: AGENT, agents: ['gateway'],
    audience: 'ledger', scopes: s.carries(AGENT, 'ledger-read'),
    delegation: grant.onward,
    tool: 'ledger-read', outcome: 'done' };
  await s.step({ number: 3, say: 'The agent called the ledger through the ' +
    'gateway with that token. No person is behind it.',
  facts: { subject: AGENT, tool: 'ledger-read', outcome: 'done' },
  token: { none: 'The token is step 2\'s.' },
  received: { at: 'service:ledger' }, audit: decided });
  await s.step({ number: 4, say: 'The gateway exchanged the token for one ' +
    'for the ledger alone, within Alice\'s grant. The ledger saw the agent, ' +
    'and returned the open items.',
  facts: carried, token: 'received',
  received: { at: 'service:ledger', arguments: {} },
  audit: { action: 'agent.session.opened',
           session: arrived.claims.sessionId } });
  s.check('and nobody else is named in it', function () {
    assert.strictEqual(arrived.claims.username, s.agents[AGENT].urn);
  });
  const model = await s.reached('model');
  await s.can('modelTakesToken');
  await s.step({ number: 5, say: 'The agent asked the model through the AI ' +
    'gateway, which used the organization\'s key.',
  facts: { outcome: 'done' }, page: { none: NOBODY },
  token: { none: 'No token of the realm\'s goes to the provider.' },
  received: { at: 'model', times: model.length },
  audit: { none: 'Iya-STS is not asked about a model.' } });
  s.check('the provider was given its key and nothing else', function () {
    assert.ok(model.length >= 2, 'the model was asked ' + model.length);
    model.forEach(function (row) {
      assert.deepStrictEqual(row.holds, ['the model provider\'s key']);
      assert.strictEqual(row.claims, null);
    });
  });

  const moved = await run(s, { message: 'Move the money.' });
  const tried = (await s.reached('service:ledger')).filter(function (row) {
    return row.tool === 'ledger-transfer';
  })[0];
  s.check('no money moved', function () {
    assert.ok(moved.steps.every(function (one) {
      return one.step !== 'call' || !one.ok;
    }), told(moved));
  });
  await s.step({ number: 'A', say: 'The agent tried to move money, which ' +
    'Alice did not allow.',
  facts: { tool: 'ledger-transfer', outcome: 'refused' },
  token: { none: 'No token for that was issued.' },
  received: { at: 'service:ledger' },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided(AGENT, moved, tried)) });

  await s.fault('service:ledger', 'cut-off');
  const cut = await run(s);
  await s.fault('service:ledger', '');
  s.check('a ledger that cannot ask the realm answers nothing', function () {
    assert.ok(String(cut.answer).indexOf(OPEN_ITEM) < 0, told(cut));
  });

  // Paused in the middle of a run: the agent holds its token already.
  const waits = await run(s, { pauseAfter: 0 });
  s.check('a run waits', function () {
    assert.strictEqual(waits.status, 'waiting', told(waits));
  });
  const page = await s.people.alice.delegation(s.own.id, 'suspend');
  const picture = await s.people.alice.screenshot();
  const stopped = await s.goOn(AGENT, waits);
  s.check('a run that had begun gets nothing more', function () {
    assert.ok(String(stopped.answer).indexOf(OPEN_ITEM) < 0, told(stopped));
  });
  await s.step({ number: 'B', say: 'Alice paused the grant while a run was ' +
    'going on. Its next call was refused, with the token it already had.',
  facts: { person: 'alice', tool: 'ledger-read', outcome: 'refused' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Suspended'] },
  token: { none: 'It asked for no other.' },
  received: { at: 'service:ledger' },
  audit: { action: 'delegation.suspend', q: s.own.id,
           outcome: 'success' } });
  await s.people.alice.delegation(s.own.id, 'resume');
  const again = await run(s);
  s.check('resumed, the next run goes through', function () {
    assert.ok(String(again.answer).indexOf(OPEN_ITEM) >= 0, told(again));
  });
  log.debug('Leaving throughGateway().');
}

// What ends the agent's authority, asked of the realm itself, so that it holds
// whatever gateway is in front.
async function withdrawn(s) {
  log.debug('Entering withdrawn().');
  const alice = s.people.alice;
  const type = 'agent_transaction';
  const close = await alone(s, { details: [{ type: type,
    transaction_id: 'close-' + s.stamp, actions: ['close'],
    identifier: s.own.audience,
    details: { reason: 'The month is over.' } }] });
  refusedAlone(s, 'closing the books waits for a person, with nobody there',
               close, 'authorization_pending');
  const shown = await alice.answer('', 'deny');
  s.check('Alice was asked about that one act, and said no', function () {
    assert.ok(shown.indexOf('close') >= 0, shown);
  });

  // The sponsor leaves. Nobody has to think of the agent.
  const user = await kit.call('GET', s.base + '/admin-api/users?user=' +
    encodeURIComponent(alice.username));
  assert.ok(user.json.ok !== false, user.text.slice(0, 300));
  const admin = s.people.admin;
  const at = '/admin/users?user=' + encodeURIComponent(alice.username);
  await admin.open(at);
  await admin.press('disabling Alice\'s account',
                    { hidden: { action: 'disable' } });
  const left = await alone(s);
  // The agent is stopped with its sponsor, and what it signs in with too.
  refusedAlone(s, 'the run after the sponsor left is refused', left,
               'invalid_client');
  await s.step({ number: 'C', say: 'Alice left, and an administrator ' +
    'disabled her account. The next run got no token.',
  facts: { person: 'alice', outcome: 'refused' },
  page: { who: 'admin', open: at, shows: [alice.username] },
  token: { none: 'None was issued.' },
  received: { none: 'The agent had nothing to call with.' },
  audit: { action: 'delegation.suspend', q: s.own.id,
           outcome: 'success' } });
  await admin.open(at);
  await admin.press('enabling Alice\'s account',
                    { hidden: { action: 'enable' } });
  refusedAlone(s, 'and her coming back does not start it again by itself',
               await alone(s), 'invalid_client');
  // The agent was stopped with her. What follows is about the grant.
  await admin.agent(s.agents[AGENT].id, 'resume',
                    { reason: 'Its sponsor is back' });
  const held = await kit.call('GET', s.base + '/admin-api/agents?agent=' +
    encodeURIComponent(s.agents[AGENT].id));
  await admin.agent(s.agents[AGENT].id, 'activateCredential', {}, {
    credential: held.json.agent.credentials[0].id });
  refusedAlone(s, 'nor does the agent being active again, with the grant ' +
    'still suspended', await alone(s));

  // Revoked, the agent does not go back to a token nothing limits.
  await kit.admin(s.base, '/agent-delegations/revoke', { id: s.own.id });
  const after = await alone(s);
  refusedAlone(s, 'revoked, it is refused, and has no token of its own',
               after);
  const terms = { scopes: s.permissions(s.own.audience, ['ledger.read']),
                  audiences: [s.own.audience],
                  operations: ['ledger.read'], approval: 'none' };
  const plain = await kit.delegate(s.base, alice.dn, s.agents[AGENT].urn,
                                   alice.dn, terms);
  refusedAlone(s, 'nor with a grant that does not say so', await alone(s));
  await kit.admin(s.base, '/agent-delegations/revoke', { id: plain.id });
  const brief = await kit.delegate(s.base, alice.dn, s.agents[AGENT].urn,
    alice.dn, Object.assign({ unattended: true,
      expiresAt: new Date(Date.now() + BRIEF_MS).toISOString() }, terms));
  const early = await alone(s);
  s.check('a new grant that says so lets it run', function () {
    assert.strictEqual((early.json.claims || {}).relationshipId, brief.id,
                       early.text.slice(0, 500));
  });
  await new Promise(function (resolve) {
    setTimeout(resolve, Math.max(0, Date.parse(brief.expiresAt) -
      Date.now()) + 1000);
  });
  refusedAlone(s, 'until it runs out', await alone(s));
  log.debug('Leaving withdrawn().');
}

e2e.play({ name: 'unattended', paper: '14.4',
  title: 'An agent acts for its sponsor with nobody present',
  needs: ['takesToken', 'exchanges', 'asksAuthzen', 'model',
          'modelTakesToken'], world: WORLD, run: scenario });
