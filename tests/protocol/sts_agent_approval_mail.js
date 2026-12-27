// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_approval_mail.js
//
// ===========================================================================
// WHO IS MAILED THAT AN AGENT'S REQUEST WAITS (#3028, section 12), READ IN
// THE SUITE'S MAIL CATCHER.
//
// Alice's agent asks for one transaction, eight times at the same moment. Her
// delegation names a backup approver group, which Bob and Carl are in and Dan
// is not.
//
// 1. Alice is mailed once, and nobody of the group is.
// 2. When half the request's time has passed without an answer, Bob and Carl
//    are mailed once each. Alice is not mailed again, and Dan never is.
// 3. Every message links to the approvals page and to nothing else. None
//    carries a token, the request's id or its details. The request still
//    waits after all of them (#3322).
// 4. Bob signs in and approves it, and the agent is issued its token.
// 5. Alice is at the ceiling of such messages (`mail.ratePerCategory`). Two
//    more requests are not mailed to her, are recorded once between them, and
//    are on her page all the same, and her open portal is told of each.
//
// It waits half a minute, which is the shortest a request's half can be. It
// skips itself where there is no mail catcher (`MAILPIT_API_URL`): the
// launcher's stack has one. `local: true`: the register is ours. The realm
// is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');
const registry = require('./sts_applications.js');

const { declineToRun } = require('./expectation');
const log = require('bunyan').createLogger({
  name: 'sts_agent_approval_mail', level: process.env.LOG_LEVEL || 'info' });

const MAILPIT = String(process.env.MAILPIT_API_URL || '')
  .replace(/\/+$/, '');
const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agm' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const LIFETIME_S = 60;
const AT_ONCE = 8;
const WITHIN_MS = 30000;
const EVERY_MS = 1000;
const SUBJECT = 'An agent\'s request waits for your approval';
const TRANSACTION = 'wire-' + STAMP;
const PAYEE = 'Acme-' + STAMP;

const job = kit.counter(log);

function pause() {
  log.debug('Entering pause().');
  log.debug('Leaving pause().');
  return new Promise(function (resolve) {
    setTimeout(resolve, EVERY_MS);
  });
}

// Every message to one person that says a request waits, as it was sent.
async function mailed(username) {
  log.debug('Entering mailed(). ' + username);
  const found = await kit.call('GET', MAILPIT + '/api/v1/search?query=' +
    encodeURIComponent('to:' + username + '@suite.example.test'));
  assert.strictEqual(found.status, HttpStatus.OK, found.text.slice(0, 300));
  const out = [];
  for (const one of (found.json.messages || []).filter(function (row) {
    return String(row.Subject).indexOf(SUBJECT) === 0;
  })) {
    const whole = await kit.call('GET', MAILPIT + '/api/v1/message/' +
                                 one.ID);
    assert.strictEqual(whole.status, HttpStatus.OK, whole.text.slice(0, 300));
    out.push([whole.json.Subject, whole.json.Text, whole.json.HTML]
      .map(String).join('\n'));
  }
  log.debug('Leaving mailed(). ' + out.length);
  return out;
}

// Asks until everybody named has a message, or the time is up. `meanwhile`
// is what goes on while it waits.
async function untilMailed(people, withinMs, meanwhile) {
  log.debug('Entering untilMailed(). ' + people.join(' '));
  const until = Date.now() + withinMs;
  let all = [];
  do {
    await meanwhile();
    all = [];
    for (const name of people) {
      all.push(await mailed(name));
    }
    if (all.some((one) => !one.length)) {
      await pause();
    }
  } while (all.some((one) => !one.length) && Date.now() < until);
  log.debug('Leaving untilMailed().');
  return all;
}

function waits(r) {
  log.debug('Entering waits().');
  log.debug('Leaving waits().');
  return r.status === HttpStatus.BAD_REQUEST &&
    r.json.error === 'authorization_pending' && !r.json.access_token;
}

async function waiting(portal, id) {
  log.debug('Entering waiting().');
  const r = await portal.page('/portal/agent-approvals');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving waiting().');
  return r.json.rows.filter(function (row) {
    return row.transactionId === (id || TRANSACTION);
  })[0] || null;
}

// What her portal was told of requests that wait: the newest signal's id.
async function signalled(portal) {
  log.debug('Entering signalled().');
  const r = await portal.api('GET', '/account-api/announcements');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  const one = (r.json.attention || []).filter(function (row) {
    return row.kind === 'agent-approval';
  })[0];
  log.debug('Leaving signalled().');
  return one ? String(one.id) + one.state : '';
}

// Two requests more than Alice may be mailed about.
async function overTheCeiling(alice, name, ask) {
  log.debug('Entering overTheCeiling().');
  await kit.admin(BASE, '/config/set', { key: 'mail.ratePerCategory',
                                         value: '1' });
  const seen = [];
  for (const id of [TRANSACTION + '-b', TRANSACTION + '-c']) {
    const before = await signalled(alice);
    const r = await ask(id);
    const until = Date.now() + WITHIN_MS;
    let told = before;
    while (told === before && Date.now() < until) {
      await pause();
      told = await signalled(alice);
    }
    seen.push({ waits: waits(r), told: told !== before &&
      told.indexOf('waiting') > 0, listed: !!(await waiting(alice, id)) });
  }
  const mine = (rows) => rows.filter((row) => row.target === name &&
    row.errorCode === 'STS-MAIL-0010');
  const audit = await kit.auditRows(BASE, 'per=200&action=mail.refused',
    (rows) => mine(rows).length > 0);
  const rows = mine(audit.rows);
  const held = await mailed(name);
  job.check('5. over the ceiling nothing is mailed, it is recorded once, ' +
    'and both requests are on the page and signalled', function () {
    assert.deepStrictEqual(seen, [1, 2].map(() =>
      ({ waits: true, told: true, listed: true })));
    assert.strictEqual(held.length, 1);
    assert.strictEqual(rows.length, 1, audit.text.slice(0, 600));
  });
  log.debug('Leaving overTheCeiling().');
}

// The people, the group, and the agent whose delegation names it.
async function cast() {
  log.debug('Entering cast().');
  const w = await exchangeKit.world(BASE);
  const group = 'agm-' + STAMP;
  const people = ['bob', 'carl', 'dan'].map((one) =>
    'agm-' + one + '-' + STAMP);
  await kit.admin(BASE, '/groups/create', { group: group });
  for (const name of people) {
    await registry.ensurePerson(BASE, name, w.password);
  }
  for (const name of people.slice(0, 2)) {
    await kit.admin(BASE, '/groups/add-member',
                    { group: group, member: name });
  }
  const agent = await w.agent('mailed', true);
  await kit.delegate(BASE, w.dn, agent.urn, w.dn, { scopes: [w.scope],
    heldScopes: [w.scope], audiences: [w.audience], operations: ['pay'],
    approval: 'ciba', backupApproverGroup: group });
  log.debug('Leaving cast().');
  return { w: w, agent: agent, alice: w.username, bob: people[0],
           carl: people[1], dan: people[2] };
}

function saysNothing(messages, secrets) {
  log.debug('Entering saysNothing(). ' + messages.length);
  messages.forEach(function (text) {
    const links = text.match(/https?:[^\s"'<>)\]]+/gi) || [];
    assert.ok(links.length > 0 && links.every(function (one) {
      return one.replace(/=\r?\n/g, '') === BASE + '/portal/agent-approvals';
    }) && !/action=|<form/i.test(text), 'its links: ' + links.join(' '));
    assert.ok(!/eyJ[A-Za-z0-9_-]{8,}/.test(text), text.slice(0, 1500));
    assert.ok(text.indexOf('STS-') < 0, text.slice(0, 1500));
    secrets.forEach(function (one) {
      assert.ok(text.indexOf(one) < 0, one + ' is in ' + text.slice(0, 1500));
    });
  });
  log.debug('Leaving saysNothing().');
}

async function main() {
  log.debug('Entering main().');
  if (!MAILPIT) {
    declineToRun(log, 'MAILPIT_API_URL is not set, so there is no mail ' +
                 'catcher to read.');
    log.debug('Leaving main(). Skipped.');
    return;
  }
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'approval mail (#3028)',
    overrides: { 'mail.transport': 'smtp',
      'mail.smtpHost': process.env.MAILPIT_SMTP_HOST || 'mailpit',
      'mail.smtpPort': process.env.MAILPIT_SMTP_PORT || '1025',
      'mail.smtpTls': 'starttls', 'mail.smtpAuth': 'none',
      'mail.smtpCaFile': process.env.MAILPIT_CA_FILE ||
        '/run/sts-test/mailpit/server.crt',
      'agents.approvalLifetimeS': String(LIFETIME_S) } });
  const c = await cast();
  const w = c.w;
  const subject = await w.signIn();
  const go = (id) => w.exchange(c.agent.client, subject, {
    authorization_details: JSON.stringify([{ type: 'agent_transaction',
      transaction_id: id || TRANSACTION, actions: ['pay'],
      identifier: w.audience + 'accounts/1', payee: PAYEE,
      amount: '125.00', currency: 'EUR' }]) });
  const asked = await Promise.all(Array.from({ length: AT_ONCE },
    () => go()));
  job.check('1. eight at once wait', function () {
    assert.ok(asked.every(waits), asked.map((r) => r.text).join(' | ')
      .slice(0, 600));
  });
  const alice = await portalSignin.signInToThePortal(BASE, c.alice, null,
    { password: w.password });
  const row = await waiting(alice);
  assert.ok(row, 'the request is not in the portal');
  const hers = (await untilMailed([c.alice], WITHIN_MS, async () => {}))[0];
  const early = [await mailed(c.bob), await mailed(c.carl)];
  const half = Date.parse(row.expiresAt) - LIFETIME_S * 500;
  job.check('1. Alice is mailed once, and the group is not', function () {
    assert.ok(Date.now() < half, 'half the time had passed already');
    assert.deepStrictEqual([hers.length, early[0].length, early[1].length],
                           [1, 0, 0]);
  });
  const polled = [];
  const theirs = await untilMailed([c.bob, c.carl], LIFETIME_S * 1000,
    async function () {
      polled.push(await go());
    });
  const last = [await mailed(c.alice), await mailed(c.bob),
    await mailed(c.carl), await mailed(c.dan)];
  job.check('2. after half its time each of the group is mailed once, and ' +
    'nobody else', function () {
    assert.ok(Date.now() >= half, 'the group was mailed before its turn');
    assert.deepStrictEqual(last.map((one) => one.length), [1, 1, 1, 0]);
  });
  const after = await go();
  job.check('3. a message links to the page, and has no token and no details',
    function () {
      saysNothing(hers.concat(theirs[0], theirs[1]), [TRANSACTION, PAYEE,
        '125.00', w.audience, row.id, encodeURIComponent(row.id), subject]);
    });
  job.check('3. and the request still waits', function () {
    assert.ok(polled.every(waits) && waits(after), after.text.slice(0, 300));
  });
  const bob = await portalSignin.signInToThePortal(BASE, c.bob, null,
    { password: w.password });
  const said = await bob.api('POST', '/account-api/agent-approvals',
                             { action: 'approve', id: row.id });
  const got = await go();
  job.check('4. Bob approves it signed in, and the agent has its token',
    function () {
      assert.strictEqual(said.status, HttpStatus.OK, said.text.slice(0, 300));
      assert.ok(exchangeKit.issued(got), got.text.slice(0, 300));
    });
  await overTheCeiling(alice, c.alice, go);
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
