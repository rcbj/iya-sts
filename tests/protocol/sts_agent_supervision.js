// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_supervision.js
//
// ===========================================================================
// THE AGENT SUPERVISOR IN THE USER PORTAL (#3271), IN A BROWSER.
//
// A throwaway realm with two supervisors, an agent's owner and an agent on a
// host. Through the portal, as those people:
//
//   1. a group of the usual name shows nobody the page until the realm names
//      it; then its members have it among the tabs of Agents, and the
//      owner does not;
//   2. a supervisor finds the agent by its owner, suspends it with a reason
//      and reviews it; the page says that the owner can resume it;
//   3. a quarantine is not the owner's to lift. Another supervisor sees it
//      waiting, with who did it and why, and lifts it;
//   4. of two supervisors with the page open the second one is told who was
//      first, and changes nothing;
//   5. a hold is placed on a person and lifted;
//   6. neither supervisor has the admin console, and the audit log names
//      each of them;
//   7. once the host names Agent Supervisors of its own (#3523), only they
//      find its agent: the realm's group no longer does.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold.
//
// `local: true`. The runner removes the realm when the job passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_supervision',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const REALM = ('supv' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = root + '/realm/' + REALM;
const PAGE = '/portal/agent-supervision';
const REPORTED = 'Somebody reported a problem.';
const ONE = PAGE + '/agent';
const GROUP = 'agent-supervisors';
const CLIENT = 'supervised-' + STAMP.toLowerCase();
const AUDIENCE = 'https://supervised-' + STAMP.toLowerCase() + '.example.com';
// What a page that did not escape it would draw as an element.
const WHY = 'Odd orders <b class="typed">seen</b>';

let checks = 0;
const failed = [];

function check(what, fn) {
  log.debug('Entering check().');
  checks += 1;
  try {
    fn();
    log.info('  ok ' + what);
  } catch (e) {
    log.error('  NOT ' + what + ': ' + ((e && e.message) || e));
    failed.push(what);
  }
  log.debug('Leaving check().');
}

async function person(name, groups) {
  log.debug('Entering person(). ' + name);
  const username = name + '-' + STAMP.toLowerCase();
  const password = 'Supervised-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  for (const group of groups || []) {
    await kit.admin(BASE, '/groups/add-member', { group: group,
                                                  member: username });
  }
  log.debug('Leaving person().');
  return people.person({ base: BASE, name: name, username: username,
                         password: password });
}

// Whether the tabs of Agents have the page, seen from another one.
async function offered(who) {
  log.debug('Entering offered().');
  await who.open('/portal/agent-notifications');
  const got = await who.script('return !!document.querySelector(' +
    '".agenttabs a[href$=\\"" + arguments[0] + "\\"]");', PAGE);
  log.debug('Leaving offered(). ' + got);
  return got;
}

function rows(who) {
  log.debug('Entering rows().');
  log.debug('Leaving rows().');
  return who.script('return Array.from(document.querySelectorAll(' +
    '"tr.agent-row")).map(function (r) { return r.innerText' +
    '.replace(/\\s+/g, " ").trim(); });');
}

function count(who, css) {
  log.debug('Entering count().');
  log.debug('Leaving count().');
  return who.script('return document.querySelectorAll(arguments[0]).length;',
                    css);
}

async function state(w) {
  log.debug('Entering state().');
  const r = await kit.call('GET', BASE + '/admin-api/agents?agent=' +
                           w.agent.id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving state().');
  return r.json.agent.lifecycle;
}

function see(who, w) {
  log.debug('Entering see().');
  log.debug('Leaving see().');
  return who.open(ONE + '?id=' + w.agent.id);
}

// Presses one of the agent's forms where the page is open.
async function does(who, w, act, values, on) {
  log.debug('Entering does(). ' + act);
  const hidden = on || { on: 'agent', act: act, id: w.agent.id };
  await who.press(act, { form: 'form[data-act="' + act + '"]',
                         hidden: hidden, values: values || {} });
  log.debug('Leaving does().');
  return who.told();
}

// Chooses a reason from the list of one act, as a person does, and says what
// the form would then send.
function chooses(who, act, key) {
  log.debug('Entering chooses(). ' + act);
  log.debug('Leaving chooses().');
  return who.script(`
    const form = document.querySelector('form[data-act="' + arguments[0] +
      '"]');
    const list = form.querySelector('select[data-reason]');
    const field = form.elements.reason;
    const before = [list.value, field.value, field.hidden].join('|');
    list.value = arguments[1];
    list.dispatchEvent(new Event('change', { bubbles: true }));
    return [before, field.value, field.hidden];`, act, key);
}

async function role(w) {
  log.debug('Entering role().');
  const before = await offered(w.sue);
  await kit.admin(BASE, '/config/set', { key: 'roles.agentSupervisorGroup',
                                         value: GROUP });
  const after = await offered(w.sue);
  const owner = await offered(w.own);
  check('1. a group shows nobody the page until the realm names it',
    function () {
      assert.deepStrictEqual([before, after, owner], [false, true, false]);
    });
  log.debug('Leaving role().');
}

async function suspends(w) {
  log.debug('Entering suspends().');
  await w.sue.open(PAGE);
  await w.sue.press('the search', { form: 'form[method="get"][action$="' +
    PAGE + '"]', values: { find: w.own.username } });
  const found = await rows(w.sue);
  await see(w.sue, w);
  const note = await w.sue.shows('#owner-note');
  const said = await does(w.sue, w, 'suspend', { reason: WHY });
  const now = await state(w);
  const page = await w.sue.shows();
  const typed = await count(w.sue, '.typed');
  check('2. the agent is found by its owner, and suspended', function () {
    assert.ok(found.length === 1 && found[0].indexOf('Order clerk') === 0,
              JSON.stringify(found));
    assert.strictEqual(said.error, '');
    assert.strictEqual(now, 'suspended');
  });
  check('2. the page shows who did it and why, as text', function () {
    assert.ok(page.indexOf(WHY) >= 0 && page.indexOf(w.sue.username) >= 0,
              page.slice(0, 600));
    assert.strictEqual(typed, 0);
  });
  check('2. and says that the owner can resume it', function () {
    assert.ok(/owner can resume/.test(note), note);
  });
  const on = await kit.call('POST', BASE + '/admin-api/agents/resume',
                               { id: w.agent.id });
  assert.strictEqual(on.status, HttpStatus.OK, on.text);
  await see(w.sue, w);
  const still = await w.sue.shows('#still-suspended');
  check('2. a resumed agent whose delegation is still suspended is not ' +
    'shown as active alone', function () {
    assert.ok(/still suspended: 1/.test(still), still);
  });
  const reviewed = await does(w.sue, w, 'review', { answer: 'confirm',
    reason: 'In order' });
  const last = (await kit.call('GET', BASE + '/admin-api/agents?agent=' +
    w.agent.id)).json.agent.review.last || {};
  check('2. a review answers for the agent and its delegation', function () {
    assert.strictEqual(reviewed.error, '');
    assert.strictEqual(last.by, w.sue.username);
    assert.strictEqual(last.note, 'In order');
  });
  log.debug('Leaving suspends().');
}

async function quarantines(w) {
  log.debug('Entering quarantines().');
  await see(w.sue, w);
  // The second one has the page open before the first one acts.
  await see(w.sam, w);
  const opened = await chooses(w.sue, 'quarantine', 'other');
  const chosen = await chooses(w.sue, 'quarantine', 'reported');
  const said = await does(w.sue, w, 'quarantine');
  const late = await does(w.sam, w, 'suspend', { reason: 'Too late' });
  const after = await w.sam.shows();
  check('3. the reason is chosen from a list, or typed under Other',
    function () {
      assert.deepStrictEqual(opened, ['||true', '', false]);
      assert.deepStrictEqual(chosen, ['other||false', REPORTED, true]);
    });
  check('4. the second of two is told, and changes nothing', function () {
    assert.strictEqual(said.error, '');
    assert.ok(/Somebody changed this/.test(late.error), JSON.stringify(late));
    assert.ok(after.indexOf(w.sue.username) >= 0 &&
      after.indexOf(REPORTED) >= 0, after.slice(0, 600));
  });
  assert.strictEqual(await state(w), 'quarantined');
  await w.sam.open(PAGE);
  const waits = await rows(w.sam);
  await see(w.sam, w);
  const lifted = await does(w.sam, w, 'releaseQuarantine',
                            { reason: 'Checked' });
  const now = await state(w);
  check('3. what is in quarantine waits first, and another supervisor lifts ' +
    'it', function () {
    assert.ok(waits.length === 1 && waits[0].indexOf(w.sue.username) >= 0 &&
      waits[0].indexOf(REPORTED) >= 0, JSON.stringify(waits));
    assert.strictEqual(lifted.error, '');
    assert.strictEqual(now, 'suspended');
  });
  log.debug('Leaving quarantines().');
}

async function holds(w) {
  log.debug('Entering holds().');
  await kit.admin(BASE, '/agent-holds/place', { userId: w.own.username,
    hostId: w.host.id, reason: 'By the administrator' });
  await w.sue.open(PAGE + '?show=held');
  const waits = await rows(w.sue);
  const said = await w.sue.press('restore', {
    form: 'form[data-act="restore"]', values: { reason: 'Settled' } });
  const problem = (await w.sue.told()).error;
  await w.sue.open(PAGE + '?show=held');
  const left = await rows(w.sue);
  check('5. a hold is lifted from the list', function () {
    assert.ok(waits.length === 1 && waits[0].indexOf(w.own.username) === 0 &&
      waits[0].indexOf('By the administrator') >= 0, JSON.stringify(waits));
    assert.strictEqual(problem, '', String(said).slice(0, 300));
    assert.deepStrictEqual(left, []);
  });
  log.debug('Leaving holds().');
}

// Who finds the agent by its owner on the supervision page.
async function finds(who, w) {
  log.debug('Entering finds().');
  await who.open(PAGE);
  await who.press('the search', { form: 'form[method="get"][action$="' +
    PAGE + '"]', values: { find: w.own.username } });
  const found = await rows(who);
  log.debug('Leaving finds(). ' + found.length);
  return found.length;
}

async function ownSupervisors(w) {
  log.debug('Entering ownSupervisors().');
  const before = [await finds(w.sue, w), await finds(w.sam, w)];
  const set = await kit.call('POST', BASE + '/admin-api/agent-hosts/update',
    { host: w.host.id, supervisors: [w.sam.username] });
  const after = [await finds(w.sue, w), await finds(w.sam, w)];
  check('7. a host that names its own supervisors is theirs alone',
    function () {
      assert.strictEqual(set.status, HttpStatus.OK, set.text.slice(0, 300));
      assert.deepStrictEqual([before, after], [[1, 1], [0, 1]]);
    });
  log.debug('Leaving ownSupervisors().');
}

async function named(w) {
  log.debug('Entering named().');
  const got = await kit.auditRows(BASE, 'action=agent.supervision&per=200',
    function (found) {
      return found.length >= 5;
    });
  const who = new Set(got.rows.map(function (row) {
    return row.actor;
  }));
  check('6. the audit log names each supervisor', function () {
    assert.deepStrictEqual(Array.from(who).sort(),
      [w.sam.username, w.sue.username].sort(), got.text.slice(0, 500));
  });
  const roster = await kit.call('GET', BASE + '/admin-api/rbac');
  check('6. and neither administers the realm', function () {
    assert.strictEqual(roster.status, HttpStatus.OK, roster.text);
    // Who holds a role, and not the people who could be given one.
    // The answer also has the people who could be given a role.
    const held = JSON.stringify([roster.json.grants, roster.json.roles]);
    assert.strictEqual(roster.json.grants.length, roster.json.grantCount);
    assert.ok(roster.json.grants.length > 0 &&
      roster.json.shown === roster.json.matched, held);
    assert.ok(roster.json.grantCount > 0 &&
      held.indexOf(w.sue.username) < 0 &&
      held.indexOf(w.sam.username) < 0, held.slice(0, 900));
  });
  log.debug('Leaving named().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(root, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'Agent supervision',
    overrides: { 'mail.transport': 'off' } });
  const w = {};
  try {
    await kit.claimConsole(BASE);
    await kit.admin(BASE, '/groups/create', { group: GROUP });
    w.sue = await person('sue', [GROUP]);
    w.sam = await person('sam', [GROUP]);
    w.own = await person('own');
    const dn = await kit.personDn(BASE, w.own.username);
    await kit.admin(BASE, '/applications/create', { identifier: AUDIENCE,
      kind: 'oauth2-resource-server', name: 'Orders', protocols: ['oauth2'],
      fields: { oauthAudience: [AUDIENCE] } });
    await kit.admin(BASE, '/applications/create', { identifier: CLIENT,
      kind: 'oauth2-client', name: CLIENT, protocols: ['oauth2'],
      fields: { oauthClientId: [CLIENT],
        oauthClientSecret: 'Supervised-secret-' + STAMP,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthGrantType: ['client_credentials'] } });
    w.agent = await kit.agent(BASE, w.own.username, CLIENT, 'Files orders',
                              'Order clerk');
    w.host = await kit.host(BASE, dn, CLIENT);
    await kit.delegate(BASE, dn, w.agent.urn, dn, { audiences: [AUDIENCE] });
    await role(w);
    await suspends(w);
    await quarantines(w);
    await holds(w);
    await named(w);
    await ownSupervisors(w);
  } finally {
    for (const name of ['sue', 'sam', 'own']) {
      if (w[name]) {
        await w[name].close();
      }
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 10, 'only ' + checks + ' checks ran');
  log.info('sts_agent_supervision: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_agent_supervision failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
