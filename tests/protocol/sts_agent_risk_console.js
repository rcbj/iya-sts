// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_risk_console.js
//
// ===========================================================================
// DIRECTORY → AGENT RISK, IN A BROWSER (#3028, section 15): an administrator
// and a Security Administrator of one realm, each in Chrome as themselves.
//
// 1. The administrator scores an agent, and the page then shows the level.
// 2. They mark it as compromised, and the list has it.
// 3. They are offered no way to take the mark off, and a form changed to ask
//    for it is refused. The agent is still marked.
// 4. The Security Administrator takes it off, and is not offered to score.
// 5. A person with no console role is shown none of it.
//
// `local: true`: the page is ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_risk_console',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agrc' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const PAGE = '/admin/agent-risk';
const job = kit.counter(log);

async function somebody(tag, role) {
  log.debug('Entering somebody(). ' + tag);
  const username = 'agrc-' + tag + '-' + STAMP;
  const password = 'Agrc-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  if (role) {
    await kit.admin(BASE, '/rbac/grant', { username: username, role: role });
  }
  log.debug('Leaving somebody().');
  return people.person({ base: BASE, username: username, password: password,
                         name: tag });
}

async function risk(id) {
  log.debug('Entering risk().');
  const r = await kit.call('GET', BASE + '/admin-api/agent-risk?agent=' + id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving risk().');
  return r.json.risk;
}

// The acts the page offers.
function offers(who) {
  log.debug('Entering offers().');
  log.debug('Leaving offers().');
  return who.script('return Array.from(document.querySelectorAll(' +
    '"form[action$=\\"/agent-risk\\"] input[name=action]"))' +
    '.map(function (one) { return one.value; }).sort();');
}

async function administrator(who, id) {
  log.debug('Entering administrator().');
  const at = PAGE + '?agent=' + id;
  await who.open(at);
  const first = await offers(who);
  await who.press('scoring the agent', { hidden: { action: 'assess' },
    values: { score: 10, reason: 'seen in a browser' } });
  const word = await who.told();
  await who.open(at);
  const scored = await who.shows();
  const high = await risk(id);
  job.check('1. an administrator scores an agent, and the page shows it',
    function () {
      assert.deepStrictEqual(first, ['assess', 'compromise']);
      assert.ok(/HIGH/.test(scored) && /seen in a browser/.test(scored),
        JSON.stringify(word) + scored.slice(-1200));
      assert.strictEqual(high.level, 'HIGH');
      assert.strictEqual(high.assessments[0].by, who.username);
    });
  await who.press('marking the agent', { hidden: { action: 'compromise' },
    values: { reason: 'marked in a browser' } });
  await who.open(PAGE);
  const listed = await who.shows();
  const marked = await risk(id);
  job.check('2. and marks it as compromised, and the list has it',
    function () {
      assert.strictEqual(marked.compromised, true);
      assert.ok(listed.indexOf(id) >= 0 &&
        /marked in a browser/.test(listed), listed.slice(-1200));
    });
  await who.open(at);
  const then = await offers(who);
  await who.press('a form changed to take the mark off', {
    hidden: { action: 'assess' },
    values: { action: 'clearCompromise', score: 1 } });
  const told = await who.told();
  const still = await risk(id);
  job.check('3. they are offered no way to take it off, and are refused one',
    function () {
      assert.deepStrictEqual(then, ['assess']);
      assert.ok(told.error, 'the page says of it: ' + JSON.stringify(told));
      assert.strictEqual(still.compromised, true);
    });
  log.debug('Leaving administrator().');
}

async function officer(who, id) {
  log.debug('Entering officer().');
  const at = PAGE + '?agent=' + id;
  await who.open(at);
  const offered = await offers(who);
  await who.press('taking the mark off', {
    hidden: { action: 'clearCompromise' }, values: { reason: 'looked at' } });
  const told = await who.told();
  await who.open(at);
  const after = await offers(who);
  const now = await risk(id);
  job.check('4. a Security Administrator takes the mark off, and is not ' +
    'offered to score', function () {
    assert.deepStrictEqual(offered, ['clearCompromise']);
    assert.strictEqual(told.error, '');
    assert.strictEqual(now.compromised, false);
    assert.deepStrictEqual(after, []);
  });
  log.debug('Leaving officer().');
}

async function test() {
  log.debug('Entering test().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent risk console (#3028)',
    overrides: { 'mail.transport': 'off', 'risk.mediumScorePercent': 300,
                 'risk.highScorePercent': 1000 } });
  await kit.claimConsole(BASE);
  const all = [await somebody('writer', 'write'),
               await somebody('officer', 'security'),
               await somebody('nobody', '')];
  const made = await kit.admin(BASE, '/agents/create', {
    owner: all[2].username, sponsor: all[2].username,
    purpose: 'looked at in the console' });
  const id = made.agent.id;
  await kit.admin(BASE, '/agents/activate', { id: id });
  try {
    await administrator(all[0], id);
    await officer(all[1], id);
    let seen = '';
    try {
      await all[2].open(PAGE + '?agent=' + id);
      seen = await all[2].shows('');
    } catch (e) {
      // The console draws no page for them, so opening it does not end.
      log.debug('Caught in test(): ' + ((e && e.message) || e));
      seen = await all[2].script('return document.body.innerText;');
    }
    const forms = await offers(all[2]);
    job.check('5. a person with no console role is shown none of it',
      function () {
        assert.deepStrictEqual(forms, []);
        assert.ok(seen.indexOf('seen in a browser') < 0, seen.slice(0, 300));
      });
  } finally {
    for (const one of all) {
      await one.close();
    }
  }
  assert.ok(job.checks >= 5, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error('Test failed: ' + ((e && e.stack) || e));
  process.exitCode = 1;
});
