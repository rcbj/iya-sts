// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_recurring.js
//
// ===========================================================================
// USE CASE 11 OF THE AGENT WHITE PAPER (14.11), END TO END (#3028): a person
// approves an activity once and it repeats, over every gateway of the run
// (`agent_e2e_kit.js`).
//
// The paper's four steps, by its numbers. Then what is outside the activity:
// another payee, a larger amount, a run after the last, and one after it was
// revoked. Each waits for the person again, and none is paid.
//
// WHAT IS NOT HERE. The activity ends after a number of days, one at the
// least, so no run is made past its last day: `tests/agent_standing.js` moves
// the clock for that. And the service holds an activity to its end, its count
// and its values; which day of the week a run falls on is the agent's.
//
// The approval is the assistant's, never the gateway's, as in
// `sts_agent_e2e_approval.js` (rcbj, 2026-12-28): each run is a token the
// assistant asks and spends at payroll-as (`agent_e2e_payroll_as.js`), an
// identity assertion with its transaction redeemed there, issued without
// asking Alice while it is inside what she let repeat, and exchanged by the
// gateway.
//
// A gateway that cannot have a call wait has nothing to repeat. The kit proves
// it, as in `sts_agent_e2e_approval.js`.
//
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const e2e = require('./agent_e2e_kit.js');
const kit = require('./agent_job_kit.js');
const payrollAs = require('./agent_e2e_payroll_as.js');
const tutorial = require('./agent_e2e_tutorial_world.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_recurring',
  level: process.env.LOG_LEVEL || 'info' });

const TOOL = 'payroll-pay';
const WEEKLY = { payee: 'contractor', amount: '400.00', currency: 'USD' };
const OTHER = Object.assign({}, WEEKLY, { payee: 'somebody-else' });
const LARGER = Object.assign({}, WEEKLY, { amount: '400.01' });
const SMALLER = Object.assign({}, WEEKLY, { amount: '250.00' });
const NOBODY = 'No person acts at this step.';
const NOTHING = 'Nothing was called yet.';

// What Alice says for each payment, and what the model then calls.
const PAYMENTS = {
  'Pay the contractor for the week.': WEEKLY,
  'Pay somebody else.': OTHER,
  'Pay the contractor a little more.': LARGER,
  'Pay the contractor for half a week.': SMALLER
};

const WORLD = {
  // The gateway exchanges at payroll-as, where a payment is approved.
  exchangesAt: tutorial.SERVER,
  people: ['alice'],
  // One client, as the tutorial's: Alice signs in to the assistant's, and
  // it exchanges her ID Token there. A sign-in client of its own would
  // need a delegation to the gateway nothing here gives it.
  signsInAs: 'assistant',
  agents: ['assistant'],
  classes: ['payroll.read=read', 'payroll.pay=consequential'],
  services: [{ name: 'payroll', tools: [
    // Reading runs alone. With nothing the agent may do alone, it is issued
    // no token until a person approves something.
    { name: 'payroll-read', description: 'Reads payroll exceptions.',
      scope: 'payroll.read', operation: 'payroll.read',
      collection: 'exceptions' },
    { name: 'payroll-pay', description: 'Pays somebody.',
      scope: 'payroll.pay', operation: 'payroll.pay', effect: 'append',
      collection: 'payments' },
    { name: 'payroll-erase', description: 'Erases a payment.',
      scope: 'payroll.erase', operation: 'payroll.erase', effect: 'append',
      collection: 'erased' }],
  records: { exceptions: [], payments: [], erased: [] } }],
  rules: Object.keys(PAYMENTS).map(function (message) {
    return { when: message, calls: [{ tool: TOOL,
      arguments: PAYMENTS[message] }], say: '{results}' };
  })
};

function pay(s, transaction, terms) {
  log.debug('Entering pay(). ' + transaction);
  log.debug('Leaving pay().');
  return s.ask('assistant', { person: 'alice',
    message: Object.keys(PAYMENTS).filter(function (message) {
      return PAYMENTS[message] === terms;
    })[0], services: ['payroll'], version: payrollAs.MCP_LATEST,
    subjectTokenType: payrollAs.ID_TOKEN,
    meta: s.transaction(TOOL, transaction, terms) });
}

// One run that nobody is asked about.
async function runs(s, transaction, terms, what) {
  log.debug('Entering runs(). ' + transaction);
  const said = await pay(s, transaction, terms);
  const ran = await s.ran(TOOL);
  s.check(what, function () {
    assert.strictEqual(said.status, 'done',
                       JSON.stringify(said).slice(0, 1500));
    assert.ok(ran, JSON.stringify(said).slice(0, 1500));
    assert.deepStrictEqual(ran.arguments, terms);
  });
  log.debug('Leaving runs().');
  return { claims: ran.claims, own: s.tokenFor(said, 'payroll') };
}

// One that is outside, which she is asked about and denies.
async function asksAgain(s, transaction, terms, what) {
  log.debug('Entering asksAgain(). ' + transaction);
  const said = await pay(s, transaction, terms);
  s.waits(said, what);
  const shown = await s.denies('alice', 'assistant', said, TOOL,
                               transaction);
  log.debug('Leaving asksAgain().');
  return shown;
}

async function repeating(s) {
  log.debug('Entering repeating().');
  await s.people.alice.open('/portal/agent-approvals');
  const text = await s.people.alice.shows('#standing');
  log.debug('Leaving repeating().');
  return text;
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await s.register('assistant', { purpose: 'Pays what Alice asks it to',
                                  owner: 'alice', sponsor: 'alice' });
  await s.people.alice.enrol();
  const at = await payrollAs.atPayrollAs(s, 'payroll-as: ');
  const grant = await payrollAs.delegates(s, at.own,
    ['payroll.read', 'payroll.pay'], ['payroll.read', 'payroll.pay'],
    undefined, 'payroll-as: ', 30);
  await s.connect('alice', 'assistant');
  if (!await s.can('approves')) {
    log.debug('Leaving scenario(). It cannot wait.');
    return;
  }

  // Until a policy of the realm allows it, an approval is for one time.
  const once = await pay(s, 'week-0', WEEKLY);
  s.waits(once, 'the first payment waits');
  await s.people.alice.open('/portal/agent-approvals');
  const plain = await s.people.alice.shows('.agent-approval');
  s.check('no repeating is offered before the realm allows it', function () {
    assert.ok(plain.indexOf(WEEKLY.payee) >= 0, plain);
    assert.ok(plain.indexOf('Let the agent do this again') < 0, plain);
  });
  await s.denies('alice', 'assistant', once, TOOL, 'week-0');
  await kit.admin(s.base, '/xacml/create-from-template', {
    template: 'agent-approval', name: 'agent-approval', p_personChooses: 'yes',
    p_administratorChooses: 'no', p_maxDays: '90', p_maxRuns: '100' });

  await approvedOnce(s, grant);
  await outside(s, grant);
  log.debug('Leaving scenario().');
}

async function approvedOnce(s, grant) {
  log.debug('Entering approvedOnce().');
  const first = await pay(s, 'week-1', WEEKLY);
  s.waits(first, 'the first of them waits');
  const shown = await s.people.alice.answer('', 'approve',
    { standing: true, days: '28', runs: '4' });
  const picture = await s.people.alice.screenshot();
  await s.step({ number: 1, say: 'Alice approved one activity: pay this ' +
    'contractor up to 400 USD, four times at the most, within 28 days.',
  facts: { person: 'alice', outcome: 'done' },
  page: { who: 'alice', text: shown + ' ' + await repeating(s),
    picture: picture, shows: [s.agents.assistant.displayName,
      WEEKLY.payee, WEEKLY.amount,
      'Let the agent do this again', 'What agents may repeat', '1 / 4'] },
  token: { none: 'No token for a payment was issued.' },
  received: { none: NOTHING },
  audit: { action: 'agent.standing.granted', contains: [
    s.people.alice.username, grant.id] } });
  const done = await s.goOn('assistant', first);
  s.check('the first payment was made', function () {
    assert.strictEqual(done.status, 'done',
                       JSON.stringify(done).slice(0, 1500));
  });

  const ran = await runs(s, 'week-2', WEEKLY,
                         'the next is paid and does not wait');
  // A token for one approved payment carries the approved operation's
  // scope alone: payroll.pay. The assistant's assertion asks for the
  // gateway's permissions with the payroll resource, and of those the
  // redemption keeps none that is another application's
  // (`transactionScopes()`), so payroll.read is not held, and the gateway's
  // exchange keeps only what was held.
  const facts = { person: 'alice', agents: s.acting('assistant'),
    audience: 'payroll', scopes: ['payroll.pay'], tool: TOOL,
    delegation: grant.onward, outcome: 'done' };
  await s.step({ number: 2, say: 'The next week the assistant asked ' +
    'Iya-STS for a token to make the payment again.',
  facts: { person: 'alice', tool: TOOL, outcome: 'done' },
  page: { none: NOBODY }, token: ran.own,
  received: { at: 'service:payroll', arguments: WEEKLY },
  audit: { action: 'agent.session.opened', session: ran.own.sessionId } });
  await s.step({ number: 3, say: 'The payment was inside what Alice had ' +
    'approved, so she was not asked. The gateway exchanged the token it ' +
    'was sent for the payment tool\'s.',
  facts: facts, page: { who: 'alice', open: '/portal/agent-approvals',
                        shows: ['Nothing is waiting.', '2 / 4'] },
  token: 'received', received: { at: 'service:payroll' },
  // The standing approval is the assistant's, on Alice's delegation to it,
  // and the assistant spent this run when its assertion was redeemed. The
  // gateway's exchange spends nothing, so in the agent form, where the
  // token's chain names the gateway first, the row still names the
  // assistant.
  audit: { action: 'agent.approval.spent', agent: 'assistant',
    delegation: grant.id, contains: ['week-2',
      'Run 2 of a standing approval'] } });
  await s.step({ number: 4, say: 'The payment tool was called, with a ' +
    'token for this one run.',
  facts: facts, page: { none: NOBODY }, token: 'received',
  received: { at: 'service:payroll', arguments: WEEKLY },
  // The asker asked about the assistant, in the session of the token it
  // holds: a gateway is an application, with no session of its own. A
  // gateway that asks holds the token it was sent; where the service asks
  // for itself, it holds the token that arrived there (`s.decided()`). A
  // gateway that asks is answered on the assistant's own delegation,
  // Alice's, as `s.decided()` has it; `onward` is that one only in the
  // application form.
  audit: { action: 'authzen.decision', agent: 'assistant',
    session: (s.gateway.can.asksAuthzen ? ran.own : ran.claims).sessionId,
    delegation: s.gateway.can.asksAuthzen ? grant.id : grant.onward } });
  log.debug('Leaving approvedOnce().');
}

async function outside(s, grant) {
  log.debug('Entering outside().');
  const other = await asksAgain(s, 'week-3-other', OTHER,
                                'a different payee waits for Alice');
  await s.step({ number: '4, another payee', say: 'The assistant asked to ' +
    'pay somebody else. That is outside the activity, so Alice was asked, ' +
    'and denied it.',
  facts: { person: 'alice', tool: TOOL, outcome: 'refused' },
  page: { who: 'alice', text: other, shows: [OTHER.payee] },
  token: { none: 'No token for a payment was issued.' },
  received: { at: 'service:payroll' },
  audit: { action: 'agent.approval.denied', outcome: 'refused',
           contains: ['week-3-other'] } });
  await asksAgain(s, 'week-3-more', LARGER, 'a larger amount waits for her');
  await runs(s, 'week-3', SMALLER, 'a smaller one is inside, and is paid');
  await s.stopped(await pay(s, 'week-3', SMALLER), TOOL,
                  'the same run is not paid twice');

  const stopped = await repeating(s);
  s.check('three runs are counted, and nothing outside was', function () {
    assert.ok(stopped.indexOf('3 / 4') >= 0, stopped);
  });
  await s.people.alice.press('revoke', { form: '.agent-standing form',
    button: 'button[data-act="revoke"]' });
  const picture = await s.people.alice.screenshot();
  const page = await s.people.alice.shows();
  const late = await asksAgain(s, 'week-4', WEEKLY,
                               'after she revoked it, the next one waits');
  await s.step({ number: 'A', say: 'Alice revoked the activity. The next ' +
    'payment was not made: she was asked about it again.',
  facts: { person: 'alice', tool: TOOL, outcome: 'refused' },
  page: { who: 'alice', text: page + ' ' + late, picture: picture,
          shows: ['Revoked. The agent asks you again.', WEEKLY.payee] },
  token: { none: 'No token for a payment was issued.' },
  received: { at: 'service:payroll' },
  audit: { action: 'agent.standing.revoked', outcome: 'success',
           contains: [grant.id] } });

  // Two in all: the approved one, and one more.
  const again = await pay(s, 'week-5', WEEKLY);
  s.waits(again, 'fixture: another activity is asked for');
  // In a browser that opens no window, permission to answer is asked for on
  // the page's own address, and the page comes back.
  const alice = s.people.alice;
  const before = alice.presses().length;
  await alice.noWindows(true);
  await alice.answer('', 'approve', { standing: true, days: '1', runs: '2' });
  await alice.noWindows(false);
  const presses = alice.presses().slice(before);
  s.check('with no window to ask in, Alice was told that nothing was sent, ' +
    'and her tick was back on the request she had made it on', function () {
    assert.ok(presses.length > 1, JSON.stringify(presses));
    assert.deepStrictEqual(presses[0].ticked, [], JSON.stringify(presses));
    assert.ok(presses.slice(1).every(function (one) {
      return one.ticked.join() === 'standing' &&
        /choices on this page were put back.*nothing was sent/
          .test(one.said);
    }), JSON.stringify(presses));
  });
  const paid = await s.goOn('assistant', again);
  s.check('fixture: its first run is paid', function () {
    assert.strictEqual(paid.status, 'done',
                       JSON.stringify(paid).slice(0, 1500));
  });
  await runs(s, 'week-6', WEEKLY, 'the last run it has is paid');
  await asksAgain(s, 'week-7', WEEKLY, 'and one after the last waits');
  log.debug('Leaving outside().');
}

e2e.play({ name: 'recurring', paper: '14.11',
  title: 'A recurring activity is approved once',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
