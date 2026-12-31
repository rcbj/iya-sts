// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_e2e_approval.js
//
// ===========================================================================
// USE CASE 2 OF THE AGENT WHITE PAPER (14.2), END TO END (#3028): an action
// that waits for the person's approval, over every gateway of the run
// (`agent_e2e_kit.js`).
//
// The paper's five steps, by its numbers. Then the same action when it is
// denied, changed, repeated, expired, revoked while it waits, and approved
// for a service that is down. None of them pays, and each is beside the one
// that does.
//
// THE APPROVAL IS THE ASSISTANT'S, NEVER THE GATEWAY'S (rcbj, 2026-12-28).
// The gateway asks the realm whether each call may go ahead, and passes on
// its answer that a person has to approve this one. The assistant ASKS AND
// SPENDS AT payroll-as, the tutorial's way (`agent_e2e_payroll_as.js`): it
// asks for an identity assertion that carries the agent_transaction and
// redeems it at the payroll service's Resource Authorization Server, which
// answers authorization_pending until Alice approves, and the token that
// comes back goes through the gateway. The gateway's delegation asks for no
// approval of its own.
//
// ONE CASE HAS THE GATEWAY ASK (`gatewayAsks()`): the lab's gateway with
// `gateway.approvals` set to `gateway` holds the call, names the
// transaction in its own exchange and makes the call once Alice approved.
// Only the lab's gateway can; over another the report names the gap.
//
// Alice approves with a new sign-in, as the realm's sign-in offers it: her
// password and her passkey. Any factor the realm offers would do.
//
// A gateway that cannot have a call wait refuses it. The kit proves that
// nobody is asked there and nothing is paid, and the report names the gap.
//
// A payment is this file's example. Nothing in the service, the companion or
// the kit knows one.
//
// `local: true`. Each gateway's realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const e2e = require('./agent_e2e_kit.js');
const kit = require('./agent_job_kit.js');
const payrollAs = require('./agent_e2e_payroll_as.js');
const tutorial = require('./agent_e2e_tutorial_world.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_e2e_approval',
  level: process.env.LOG_LEVEL || 'info' });

const PAY = 'Pay the correction.';
const MORE = 'Pay a larger correction.';
const CORRECTION = { payee: 'contractor', amount: '1200.00',
                     currency: 'USD' };
const LARGER = Object.assign({}, CORRECTION, { amount: '1300.00' });
const TOOL = 'payroll-pay';
const NOBODY = 'No person acts at this step.';
// The shortest life the setting allows a request.
const SHORTEST_S = 60;
// The youngest sign-in the setting can ask an approval for.
const FRESH_S = 30;

const WORLD = {
  // The gateway exchanges at payroll-as, where the payment is approved.
  exchangesAt: tutorial.SERVER,
  people: ['alice'],
  // One client, as the tutorial's: Alice signs in to the assistant's, and
  // it exchanges her ID Token there. A sign-in client of its own would
  // need a delegation to the gateway nothing here gives it.
  signsInAs: 'assistant',
  agents: ['assistant'],
  classes: ['payroll.read=read', 'payroll.pay=consequential'],
  services: [{ name: 'payroll', tools: [
    { name: 'payroll-read', description: 'Reads payroll exceptions.',
      scope: 'payroll.read', operation: 'payroll.read',
      collection: 'exceptions' },
    { name: 'payroll-pay', description: 'Pays somebody.',
      scope: 'payroll.pay', operation: 'payroll.pay', effect: 'append',
      collection: 'payments' },
    { name: 'payroll-erase', description: 'Erases a payment.',
      scope: 'payroll.erase', operation: 'payroll.erase', effect: 'append',
      collection: 'erased' }],
  records: { exceptions: [], payments: [], erased: [] } },
  // Another application's API, which Alice let the assistant do nothing at.
  { name: 'ledger', tools: [
    { name: 'ledger-read', description: 'Reads the ledger.',
      scope: 'ledger.read', operation: 'ledger.read', collection: 'items' }],
  records: { items: [] } }],
  rules: [{ when: PAY, calls: [{ tool: TOOL,
    arguments: CORRECTION }], say: '{results}' },
  { when: MORE, calls: [{ tool: TOOL, arguments: LARGER }],
    say: '{results}' }]
};

function told(said) {
  log.debug('Entering told().');
  log.debug('Leaving told().');
  return JSON.stringify(said).slice(0, 1500);
}

function pay(s, transaction, message, terms) {
  log.debug('Entering pay(). ' + transaction);
  log.debug('Leaving pay().');
  return s.ask('assistant', { person: 'alice', message: message || PAY,
    services: ['payroll'], version: payrollAs.MCP_LATEST,
    subjectTokenType: payrollAs.ID_TOKEN,
    meta: s.transaction(TOOL, transaction, terms || CORRECTION) });
}

function unpaid(s, said, what) {
  log.debug('Entering unpaid().');
  log.debug('Leaving unpaid().');
  return s.stopped(said, TOOL, what);
}

async function scenario(s) {
  log.debug('Entering scenario().');
  await s.register('assistant', { purpose: 'Answers questions about payroll',
                                  owner: 'alice', sponsor: 'alice' });
  await s.people.alice.enrol();
  // The approval is the assistant's to ask for, at payroll-as, where the
  // token for the payment is issued (rcbj, 2026-12-28). The gateway's
  // delegation asks for none.
  const at = await payrollAs.atPayrollAs(s, 'payroll-as: ');
  const grant = await payrollAs.delegates(s, at.own,
    ['payroll.read', 'payroll.pay'], ['payroll.read', 'payroll.pay'],
    undefined, 'payroll-as: ');
  s.ras = at.ras;
  await s.connect('alice', 'assistant');

  const asked = await pay(s, 'correction-1');
  const own = s.gateway.can.takesToken ? s.tokenFor(asked, 'payroll') : null;
  await s.step({ number: 1, say: 'The assistant asked to pay a correction ' +
    'of 1,200 USD.',
  facts: { person: 'alice', tool: TOOL, outcome: 'refused' },
  page: { none: NOBODY },
  token: own || { none: 'The gateway takes no token of the realm\'s.' },
  received: { at: 'service:payroll' },
  audit: own ? { action: 'agent.session.opened', session: own.sessionId,
                 outcome: 'success' }
    : { none: 'The assistant has no session of its own there.' } });

  if (!await s.can('approves')) {
    const again = await pay(s, 'correction-2');
    const arrived = (await s.reached('service:payroll')).filter(
      function (row) {
        return row.tool === TOOL;
      })[0];
    await s.step({ number: 2, say: 'Iya-STS was asked whether the assistant ' +
      'may pay, and answered no. Nobody was asked, because this gateway ' +
      'cannot have a call wait.',
    facts: { tool: TOOL, outcome: 'refused' },
    token: { none: 'No token for a payment was issued.' },
    received: { at: 'service:payroll' },
    audit: Object.assign({ action: 'authzen.decision' },
      s.decided('assistant', again, arrived)) });
    log.debug('Leaving scenario(). It cannot wait.');
    return;
  }
  await approved(s, grant, asked);
  await notApproved(s, grant);
  log.debug('Leaving scenario().');
}

async function approved(s, grant, asked) {
  log.debug('Entering approved().');
  s.waits(asked, 'the assistant waits');
  const chain = [s.agents.assistant.id];
  await s.step({ number: 2, say: 'The gateway asked Iya-STS whether the ' +
    'assistant may make this payment. The answer was no, unless a person ' +
    'approves it, and the gateway told the assistant so.',
  facts: { tool: TOOL, outcome: 'refused' },
  token: { none: 'No token for a payment was issued.' },
  received: { at: 'service:payroll' },
  audit: Object.assign({ action: 'authzen.decision',
    contains: ['a person can approve it'] },
  s.decided('assistant', asked)) });
  await s.step({ number: '2, the request', say: 'The assistant asked ' +
    'Iya-STS for an identity assertion for this one payment and redeemed ' +
    'it at payroll-as, which put the payment to Alice. The gateway asked ' +
    'nobody.',
  facts: { agents: ['assistant'], outcome: 'done' },
  token: { none: 'No token for a payment was issued.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.approval.requested', contains: chain.concat(
    ['correction-1', CORRECTION.amount]) } });

  // The assistant's own credential, at the place where Alice answers.
  const tried = await s.at('/agents/assistant/call', {
    url: s.base + '/account-api/agent-approvals', method: 'POST',
    body: { action: 'approve', id: 'any' },
    subjectToken: await s.signIn('alice'),
    access: { audience: s.base + '/account-api', scope: 'account:manage' } });
  s.check('the assistant cannot approve it', function () {
    assert.strictEqual(tried.json.ok, false, tried.text.slice(0, 400));
    assert.strictEqual(tried.json.claims, null, tried.text.slice(0, 400));
  });
  const early = await s.goOn('assistant', asked);
  s.waits(early, 'and it still waits');

  const alice = s.people.alice;
  await alice.open('/portal/agent-delegations/delegation?id=' +
    encodeURIComponent(grant.id));
  const terms = await alice.shows('#also-asks');
  s.check('the page of her delegation, which asks for no approval itself, ' +
    'says that a payment still does', function () {
    assert.ok(terms.indexOf('approve each use of: payroll.pay.') >= 0, terms);
  });
  // Her sign-in is older than an approval allows, so she signs in again.
  await kit.admin(s.base, '/config/set', {
    key: 'agents.approvalAuthenticationAgeS', value: String(FRESH_S) });
  await new Promise(function (resolve) {
    setTimeout(resolve, (FRESH_S + 1) * 1000);
  });
  const before = alice.presses().length;
  alice.declineOnce();
  const shown = await alice.answer('', 'approve');
  const presses = alice.presses().length - before;
  await kit.admin(s.base, '/config/set', {
    key: 'agents.approvalAuthenticationAgeS', value: '300' });
  s.check('Alice was told before that a new sign-in is needed, signed in ' +
    'with her passkey in a window of its own, and pressed Approve once',
  function () {
    assert.ok(shown.indexOf('a window opens for a new one after you press ' +
      'Approve') >= 0, shown);
    assert.strictEqual(presses, 1);
    assert.deepStrictEqual(alice.unsent(), []);
  });
  s.check('the first use of the passkey failed, the window said so, and its ' +
    'button worked the second time', function () {
    assert.ok(alice.declined().indexOf('NotAllowedError') >= 0,
      alice.declined());
  });
  await s.step({ number: 3, say: 'Iya-STS showed Alice the payment and her ' +
    'assistant that asks for it. She signed in again, with her passkey, and ' +
    'approved it.',
  facts: { person: 'alice', outcome: 'done' },
  page: { who: 'alice', text: shown, shows: [
    s.agents.assistant.displayName, 'Checked by this service',
    'What the agent says', s.resource(TOOL), CORRECTION.payee,
    CORRECTION.amount, CORRECTION.currency] },
  token: { none: 'No token for a payment was issued.' },
  received: { none: 'Nothing was called yet.' },
  audit: { action: 'agent.approval.approved', contains: chain.concat(
    ['correction-1', s.people.alice.username]) } });

  const done = await s.goOn('assistant', early);
  const ran = await s.ran(TOOL);
  s.check('the payment was made', function () {
    assert.strictEqual(done.status, 'done', told(done));
    assert.ok(ran, told(done));
    const details = [].concat(ran.claims.authorization_details);
    assert.strictEqual(details.length, 1, JSON.stringify(details));
    assert.strictEqual(details[0].transaction_id, 'correction-1');
    assert.strictEqual(details[0].amount, CORRECTION.amount);
  });
  // What each token said, decoded where it was used: the one the assistant
  // redeemed at payroll-as, and the one that reached the service.
  const redeemed = ((done && done.steps) || []).filter(function (one) {
    return one.step === 'redeem';
  }).map(function (one) {
    return String((one.claims || {}).scope || '');
  });
  log.info('the redeemed token\'s scope: ' + JSON.stringify(redeemed) +
           '; at the service: ' + String(((ran || {}).claims || {}).scope));
  // A token for one approved payment carries the approved operation's
  // scope alone: payroll.pay. The assistant's assertion asks for the
  // gateway's permissions with the payroll resource, and of those the
  // redemption keeps none that is another application's
  // (`transactionScopes()`), so payroll.read is not held, and the gateway's
  // exchange keeps only what was held.
  const facts = { person: 'alice', agents: s.acting('assistant'),
    audience: 'payroll', scopes: ['payroll.pay'], tool: TOOL,
    delegation: grant.onward, outcome: 'done' };
  await s.step({ number: 4, say: 'Only then was the assistant issued a ' +
    'token for the payment. The gateway exchanged it for the payment ' +
    'tool\'s token, for this one payment.',
  facts: facts, page: { none: NOBODY }, token: 'received',
  received: { at: 'service:payroll' },
  // The approval is the assistant's, on Alice's delegation to it, and the
  // assistant spent it when its assertion was redeemed. The gateway's
  // exchange spends nothing, so in the agent form, where the token's chain
  // names the gateway first, the row still names the assistant.
  audit: { action: 'agent.approval.spent', agent: 'assistant',
    delegation: grant.id, contains: ['correction-1'] } });
  await s.step({ number: 5, say: 'The gateway called the payment tool, ' +
    'which paid what Alice had approved.',
  facts: facts, page: { none: NOBODY }, token: 'received',
  received: { at: 'service:payroll', arguments: CORRECTION },
  // The gateway asked about the assistant, in the session of the token it
  // was sent: a gateway is an application, with no session of its own.
  audit: Object.assign({ action: 'authzen.decision' },
    s.decided('assistant', done, ran)) });

  const second = await pay(s, 'correction-2');
  s.waits(second, 'a second payment needs a second approval');
  await s.denies('alice', 'assistant', second, TOOL, 'correction-2');
  await s.step({ number: 'A', say: 'The assistant asked to pay again. Alice ' +
    'was asked again, and denied it.',
  facts: { person: 'alice', tool: TOOL, outcome: 'refused' },
  token: { none: 'No token for a payment was issued.' },
  received: { at: 'service:payroll' },
  audit: { action: 'agent.approval.denied', outcome: 'refused',
           contains: ['correction-2'] } });
  log.debug('Leaving approved().');
}

async function notApproved(s, grant) {
  log.debug('Entering notApproved().');
  await unpaid(s, await pay(s, 'correction-1'), 'an approval is spent once');

  const other = await pay(s, 'correction-3');
  s.waits(other, 'fixture: a third one waits');
  await s.people.alice.answer('', 'approve');
  await unpaid(s, await pay(s, 'correction-3', MORE, LARGER),
               'an approval is not good for a larger amount');
  await unpaid(s, await pay(s, 'correction-3', MORE), 'nor is its token, ' +
    'at the tool');
  // Alice withdraws the approval nothing spent, so what waits below is the
  // one that expires. Where it was spent there is nothing to withdraw.
  await withdrawn(s);

  const cut = await pay(s, 'correction-4');
  s.waits(cut, 'fixture: a fourth one waits');
  await s.people.alice.answer('', 'approve');
  await s.fault('service:payroll', 'down');
  const failed = await s.goOn('assistant', cut);
  await s.fault('service:payroll', '');
  await unpaid(s, failed, 'a service that is down is not paid later');
  await leftUnspent(s, 'correction-4');

  await kit.admin(s.base, '/config/set', { key: 'agents.approvalLifetimeS',
                                           value: String(SHORTEST_S) });
  const late = await pay(s, 'correction-5');
  const until = Date.now() + SHORTEST_S * 1000;
  await kit.admin(s.base, '/config/set', { key: 'agents.approvalLifetimeS',
                                           value: '3600' });
  s.waits(late, 'fixture: a fifth one waits');
  await new Promise(function (resolve) {
    setTimeout(resolve, until - Date.now());
  });
  await s.nothingWaits('alice', 'an expired request cannot be answered');
  await unpaid(s, await s.goOn('assistant', late), 'and is not paid');

  await unaddressed(s);
  await gatewayAsks(s);

  const last = await pay(s, 'correction-6');
  s.waits(last, 'fixture: a sixth one waits');
  const page = await s.people.alice.delegation(grant.id, 'revoke');
  const picture = await s.people.alice.screenshot();
  await s.nothingWaits('alice', 'a revoked grant leaves nothing to approve');
  await unpaid(s, await s.goOn('assistant', last), 'and is not paid');
  await s.step({ number: 'B', say: 'Alice took the permission back while a ' +
    'payment waited for her. Nothing was left to approve, and nothing was ' +
    'paid.',
  facts: { person: 'alice', tool: TOOL, outcome: 'refused' },
  page: { who: 'alice', text: page, picture: picture, shows: ['Revoked'] },
  token: { none: 'No token for a payment was issued.' },
  received: { at: 'service:payroll' },
  audit: { action: 'delegation.revoke', q: grant.id, outcome: 'success' } });
  log.debug('Leaving notApproved().');
}

// WHAT A SERVICE THAT IS DOWN LEAVES ON ALICE'S PAGE. The lab's gateway
// spends the approval in its exchange before it calls the service, so
// nothing is left. ContextForge exchanges for the service only once it
// reaches it, so a service that is down leaves the approval approved and
// unspent: an approval nothing spent stays open, which is checked here
// before Alice withdraws it, so that what waits below is only the one that
// expires and the expiry check still proves it leaves her page.
async function leftUnspent(s, transaction) {
  log.debug('Entering leftUnspent(). ' + transaction);
  if (s.gateway.name !== 'contextforge') {
    await s.nothingWaits('alice', 'a spent approval leaves Alice\'s page');
    log.debug('Leaving leftUnspent(). Spent.');
    return;
  }
  await s.people.alice.open('/portal/agent-approvals');
  const page = await s.people.alice.shows();
  s.check('an approval nothing spent stays open, approved', function () {
    const at = page.indexOf('Transaction ' + transaction);
    assert.ok(at >= 0, page.slice(0, 1500));
    assert.ok(page.indexOf('The agent has not used it yet', at) > at,
              page.slice(at, at + 800));
  });
  await withdrawn(s);
  log.debug('Leaving leftUnspent().');
}

// An approval Alice gave and nothing spent, which she withdraws. It is not
// a check: where it was spent, nothing is left.
async function withdrawn(s) {
  log.debug('Entering withdrawn().');
  try {
    await s.people.alice.answer('', 'deny');
  } catch (e) {
    log.debug('Caught in withdrawn(): ' + ((e && e.message) || e));
    // Nothing waited, or was left to withdraw.
  }
  log.debug('Leaving withdrawn().');
}

// THE GATEWAY ASKS (#3028): the lab's gateway with `gateway.approvals` set
// to `gateway` holds the call that needs an approval, names the
// transaction in its own exchange at payroll-as, and makes the call once
// Alice approved. The assistant asks for nothing. The lab is set up again
// after, as it was.
async function gatewayAsks(s) {
  log.debug('Entering gatewayAsks().');
  if (s.gateway.name !== 'lab') {
    s.notCovered('the gateway asks for the approval itself', s.gateway.title +
      ' has no such option: the assistant asks');
    log.debug('Leaving gatewayAsks(). Not here.');
    return;
  }
  const w = s.world;
  const again = async function (changed) {
    log.debug('Entering again().');
    await w.setup(changed);
    const told = await w.at('/film-identity', s.ras.identity);
    assert.strictEqual(told.status, HttpStatus.OK, told.text.slice(0, 200));
    log.debug('Leaving again().');
  };
  await again({ gateway: { approvals: 'gateway' } });
  const before = (await s.reached('service:payroll')).length;
  const held = await pay(s, 'correction-8');
  s.waits(held, 'the gateway holds the payment for Alice');
  const shown = await s.people.alice.answer('', 'approve');
  s.check('Alice is shown the payment the gateway asks about', function () {
    assert.ok(shown.indexOf(CORRECTION.amount) >= 0, shown.slice(0, 600));
  });
  const done = await s.goOn('assistant', held);
  const paid = (await s.reached('service:payroll')).slice(before).filter(
    function (row) {
      return row.tool === TOOL && row.ok;
    });
  s.check('approved, the gateway made the call it held, once, for that ' +
    'payment', function () {
    assert.strictEqual(done.status, 'done', told(done));
    assert.strictEqual(paid.length, 1, JSON.stringify(paid).slice(0, 600));
    // The transaction is the gateway's own, named in its exchange, for
    // what Alice was shown.
    const details = [].concat((paid[0].claims || {}).authorization_details);
    assert.strictEqual(details.length, 1, JSON.stringify(details));
    assert.ok(/^[0-9a-f-]{36}$/.test(String(details[0].transaction_id)),
              JSON.stringify(details));
    assert.strictEqual(details[0].amount, CORRECTION.amount);
    assert.strictEqual(details[0].payee, CORRECTION.payee);
  });
  await again();
  log.debug('Leaving gatewayAsks().');
}

// A token for an approved payment that names no audience, and asks beside
// the payment for another application's permission. Whatever the scope
// names, the token is for the payroll service alone, or it is refused. On
// the way through payroll-as the identity assertion has to name the
// resource it is for, so asking for one that names none is refused there
// (STS-OAUTH-0154, invalid_target); a token issued on the approval at the
// realm itself is refused for being for no one service (STS-AGENT-0985).
async function unaddressed(s) {
  log.debug('Entering unaddressed().');
  const id = 'correction-7';
  const payroll = s.services.payroll.audience;
  const other = s.permissions(s.services.ledger.audience, ['ledger.read'])[0];
  const access = { unaddressed: true,
    scope: other + ' ' + s.permissions(payroll, ['payroll.pay'])[0],
    details: s.transaction(TOOL, id, CORRECTION)[TOOL].authorization_details };
  const subjectToken = await s.signIn('alice');
  const ask = function () {
    log.debug('Entering ask().');
    log.debug('Leaving ask().');
    return s.at('/agents/assistant/call', { url: s.lab + '/_nothing',
      method: 'GET', subjectToken: subjectToken, access: access });
  };
  // Refused at once, or put to Alice and then answered.
  const coded = async function () {
    log.debug('Entering coded().');
    const counts = await Promise.all(['STS-AGENT-0985', 'STS-OAUTH-0154'].map(
      function (code) {
        return kit.coded(s.base, code);
      }));
    log.debug('Leaving coded().');
    return counts[0] + counts[1];
  };
  const before = await coded();
  let got = await ask();
  if (got.json.error === 'authorization_pending') {
    await s.people.alice.answer('', 'approve');
    got = await ask();
  }
  const refused = got.json.ok === false;
  const after = refused ? await coded() : before;
  s.check('the token for the payment is for the payroll service alone',
    function () {
      const claims = got.json.claims || {};
      if (refused) {
        assert.strictEqual(got.json.claims, null, got.text.slice(0, 500));
        assert.ok(after > before, 'no audit row carries STS-AGENT-0985 ' +
                  'or STS-OAUTH-0154: ' + got.text.slice(0, 500));
      } else {
        assert.deepStrictEqual([].concat(claims.aud), [payroll],
                               JSON.stringify(claims));
        assert.ok(String(claims.scope || '').split(' ').every(
          function (one) {
            return one.indexOf(s.services.ledger.audience) !== 0 &&
              one !== 'ledger.read';
          }), JSON.stringify(claims));
      }
      assert.ok(got.text.indexOf('STS-') < 0, 'a code was sent');
    });
  log.debug('Leaving unaddressed().');
}

e2e.play({ name: 'approval', paper: '14.2',
  title: 'A sensitive action waits for the person\'s approval',
  needs: ['takesToken', 'exchanges', 'asksAuthzen'], world: WORLD,
  run: scenario });
