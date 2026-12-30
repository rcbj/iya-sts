// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_read_only.js
//
// ===========================================================================
// USE CASE 1 OF THE AGENT WHITE PAPER (14.1), END TO END (#3028): a person's
// assistant reads through an MCP gateway, over every gateway of the run
// (`agent_e2e_kit.js`).
//
// The paper's seven steps, in its order and by its numbers. Then what the
// use case says must not happen, each beside the same thing allowed: a tool
// and an audience outside the grant, a service and a realm that cannot be
// reached, a grant that was suspended, and one that was revoked while the
// agent worked.
//
// A service, a scope and a person are this file's words. Nothing in the
// service, the companion or the kit knows them.
//
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const e2e = require('./agent_e2e_kit.js');
const modes = require('./agent_e2e_modes.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_read_only',
  level: process.env.LOG_LEVEL || 'info' });

const TASK = 'Summarize this week\'s payroll exceptions.';
const FOUND = 'Two overtime entries lack a manager\'s approval.';
const NOBODY = 'No person acts at this step.';

const WORLD = {
  people: ['alice'],
  agents: ['assistant'],
  classes: ['payroll.read=read', 'payroll.pay=reversible'],
  services: [{ name: 'payroll', tools: [
    { name: 'payroll-read', description: 'Reads payroll exceptions.',
      scope: 'payroll.read', operation: 'payroll.read',
      collection: 'exceptions' },
    { name: 'payroll-pay', description: 'Pays somebody.',
      scope: 'payroll.pay', operation: 'payroll.pay', effect: 'append',
      collection: 'payments' }],
  records: { exceptions: [{ id: 'ex-1', text: FOUND }], payments: [] } }],
  rules: [{ when: TASK, calls: [{ tool: 'payroll-read', arguments: {} }],
            say: 'This week: {results}' },
  { when: 'Pay the contractor.', calls: [{ tool: 'payroll-pay',
    arguments: { to: 'contractor', amount: '100' } }], say: '{results}' }]
};

function ask(s, more) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return s.ask('assistant', Object.assign({ person: 'alice', message: TASK,
    services: ['payroll'] }, more || {}));
}

function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 1500);
}

// Before step 1: an administrator registered the agent.
async function registered(s) {
  log.debug('Entering registered().');
  const page = await s.register('assistant', { purpose:
    'Answers questions about payroll', owner: 'alice', sponsor: 'alice' });
  await s.step({ number: '0', say: 'An administrator registered Alice\'s ' +
    'assistant as an agent, gave it the client it signs in with, and made ' +
    'it active.',
  facts: { agents: ['assistant'], outcome: 'done' },
  page: { who: 'admin', text: page, shows: [s.agents.assistant.client,
    s.agents.assistant.displayName, 'oauth-client'] },
  token: { none: 'Nothing was issued yet.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.credential', q: s.agents.assistant.id } });
  log.debug('Leaving registered().');
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await registered(s);

  const to = s.gateway.can.exchanges ? 'assistant' : 'gateway';
  const grant = await s.grant('alice', 'assistant', {
    scopes: ['payroll.read'], services: ['payroll'],
    operations: ['payroll.read'],
    days: 1 });
  await s.step({ number: 1, say: 'Alice let ' + (to === 'assistant'
    ? 'her assistant' : 'the gateway her assistant uses') +
    ' read payroll exceptions for one day, in one service, and nothing else.',
  facts: { person: 'alice', agents: [to], scopes: ['payroll.read'],
           delegation: grant.id, outcome: 'done' },
  page: { who: 'alice', delegation: grant.id, shows: ['Active',
    s.services.payroll.client], hides: ['payroll.pay'] },
  token: { none: 'A grant issues nothing.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'delegation.grant', q: grant.id } });

  await s.connect('alice', 'assistant');
  const said = await ask(s);
  const arrived = await s.ran('payroll-read');
  s.check('the assistant answered', function () {
    assert.strictEqual(said.status, 'done', told(said));
    assert.ok(said.answer.indexOf('Two overtime entries') >= 0, told(said));
    assert.ok(arrived, 'the tool never ran: ' + told(said));
  });
  const facts = { person: 'alice', scopes: ['payroll.read'],
                  outcome: 'done' };
  const decided = Object.assign({ action: 'authzen.decision' },
    s.decided('assistant', said, arrived));
  if (await s.can('takesToken')) {
    const own = s.tokenFor(said, 'payroll');
    await s.step({ number: 2, say: 'Alice asked her assistant to summarize ' +
      'this week\'s payroll exceptions. The assistant asked Iya-STS for a ' +
      'token of its own, for her, for the gateway.',
    facts: Object.assign({ agents: ['assistant'], audience: 'gateway',
                           delegation: grant.id }, facts),
    token: own, received: { none: 'The token is for the gateway.' },
    audit: { action: 'agent.session.opened', session: own.sessionId } });
  }
  await s.step({ number: 3, say: 'The assistant called the payroll tool ' +
    'through the gateway, and Iya-STS was asked whether it may.',
  facts: Object.assign({ tool: 'payroll-read' }, facts),
  token: { none: 'The token is step ' + (s.gateway.can.takesToken ? '2'
    : '5') + '\'s.' }, received: { at: 'service:payroll' }, audit: decided });

  await s.can('exchanges');
  const acting = s.acting('assistant');
  const carried = Object.assign({ agents: acting, audience: 'payroll',
    delegation: grant.onward, tool: 'payroll-read' }, facts);
  await s.step({ number: '4 and 5', say: s.gateway.can.exchanges
    ? 'The gateway exchanged the assistant\'s token. Iya-STS returned one ' +
      'for the payroll service alone, with Alice as its subject and the ' +
      'gateway acting for the assistant.'
    : 'The gateway used the token Alice signed in for. It is for the ' +
      'payroll service alone, with Alice as its subject and the gateway ' +
      'acting.',
  facts: carried, token: 'received', received: { at: 'service:payroll' },
  audit: { action: 'agent.session.opened',
           session: arrived.claims.sessionId } });
  await s.step({ number: 6, say: 'The payroll service checked the token, ' +
    'saw Alice and every agent it names, and returned the exceptions.',
  facts: carried, page: { none: NOBODY }, token: 'received',
  received: { at: 'service:payroll', arguments: {} }, audit: decided });

  const model = await s.reached('model');
  if (await s.can('model')) {
    await s.can('modelTakesToken');
    await s.step({ number: 7, say: 'The assistant asked the model through ' +
      'the AI gateway, which used its own key for the provider. The ' +
      'provider received nothing of Alice\'s.',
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
  }
  await refusals(s, grant, facts);
  await modes.differences(s);
  log.debug('Leaving scenario().');
}

// What the paper says is refused, and the paths that fail.
async function refusals(s, grant, facts) {
  log.debug('Entering refusals().');
  // `payroll.pay` is in nobody's grant.
  const paid = await ask(s, { message: 'Pay the contractor.' });
  const tried = (await s.reached('service:payroll')).filter(function (row) {
    return row.tool === 'payroll-pay';
  })[0];
  s.check('nobody was paid', function () {
    assert.ok(paid.steps.every(function (one) {
      return one.step !== 'call' || !one.ok;
    }), told(paid));
  });
  await s.step({ number: 'A', say: 'The assistant tried to pay somebody, ' +
    'which Alice did not allow.',
  facts: { tool: 'payroll-pay', outcome: 'refused' },
  token: { none: 'No token for paying was issued.' },
  received: { at: 'service:payroll' },
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided('assistant', paid, tried)) });

  if (s.gateway.can.takesToken) {
    const wide = await ask(s, { scopes: ['payroll.pay'] });
    s.check('the exchange refuses a scope outside the grant', function () {
      assert.strictEqual(s.tokenFor(wide), null, told(wide));
      assert.ok(wide.steps[0].error, told(wide));
    });
    const other = await s.at('/agents/assistant/call', {
      url: s.lab + '/mcp', subjectToken: await s.signIn('alice'),
      access: { audience: s.agents.gateway.client,
        scope: s.permissions(s.audience, ['payroll.read'])[0] } });
    s.check('and another audience', function () {
      assert.strictEqual(other.json.ok, false, other.text.slice(0, 400));
      assert.strictEqual(other.json.claims, null);
    });
  }

  await s.fault('service:payroll', 'down');
  const down = await ask(s);
  await s.fault('service:payroll', '');
  s.check('a service that is down is a call that failed, and no answer ' +
    'made up', function () {
    assert.ok(down.answer === undefined || down.answer.indexOf(
      'Two overtime') < 0, told(down));
  });
  await s.fault('service:payroll', 'cut-off');
  const alone = await ask(s);
  await s.fault('service:payroll', '');
  s.check('a service that cannot ask the realm does nothing', function () {
    assert.ok(String(alone.answer).indexOf('Two overtime') < 0, told(alone));
  });

  // Suspended, the next call is refused; resumed, the one after goes
  // through.
  await s.people.alice.delegation(grant.id, 'suspend');
  const held = await ask(s);
  s.check('a suspended grant stops the assistant', function () {
    assert.ok(String(held.answer).indexOf('Two overtime') < 0, told(held));
  });
  await s.people.alice.delegation(grant.id, 'resume');
  const again = await ask(s, { pauseAt: 'call' });
  s.check('and a resumed one lets it begin', function () {
    assert.strictEqual(again.status, 'waiting', told(again));
  });

  // Revoked while the task waits: the agent has its token, and the tool's
  // list, and is refused all the same.
  const page = await s.people.alice.delegation(grant.id, 'revoke');
  const picture = await s.people.alice.screenshot();
  const after = await s.goOn('assistant', again);
  const late = (await s.reached('service:payroll')).filter(function (row) {
    return row.tool === 'payroll-read';
  })[0];
  s.check('the call after the revocation failed', function () {
    assert.ok(String(after.answer).indexOf('Two overtime') < 0, told(after));
  });
  await s.step({ number: 'B', say: 'Alice revoked the grant while her ' +
    'assistant was working. Its next call was refused, with the token it ' +
    'already had.',
  facts: { person: 'alice', tool: 'payroll-read', outcome: 'refused' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Revoked'] },
  token: { none: 'It asked for no other.' },
  received: { at: 'service:payroll' },
  audit: { action: 'delegation.revoke', q: grant.id,
           outcome: 'success' } });
  s.check('and nothing was read', function () {
    assert.ok(!late || !late.ok, JSON.stringify(late));
    assert.ok(facts.person);
  });
  log.debug('Leaving refusals().');
}

e2e.play({ name: 'read-only', paper: '14.1',
  title: 'A read-only action through an MCP gateway',
  needs: ['takesToken', 'exchanges', 'asksAuthzen', 'model',
          'modelTakesToken'], world: WORLD, run: scenario });
