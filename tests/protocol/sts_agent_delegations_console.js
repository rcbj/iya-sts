// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_delegations_console.js
//
// ===========================================================================
// DIRECTORY → AGENT DELEGATIONS (#3028), IN A BROWSER.
//
// Two throwaway realms, each with an administrator of its own, and in the
// first one also a reader. Through the pages, as those people:
//
//   1. the list: the newest of the realm with nobody named, then by agent, by
//      person, by both and by state, and page by page;
//   2. one delegation: the chain above it, what was passed on from it, its
//      limits, its open session and its history;
//   3. suspend, resume and revoke, each with a reason, which is shown as that
//      administrator's words and as text, and is on the audit row;
//   4. the page of the agent leads to its delegations and lists the session
//      that ended;
//   5. a reader sees all of it and is offered no act;
//   6. the other realm's administrator finds none of these delegations.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold,
// so that one run says which.
//
// `local: true`. The runner removes the realms when the job passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({
  name: 'sts_agent_delegations_console',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const base = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const PAGE = '/admin/agent-delegations';
const API = '/admin-api/agent-delegations';
const AUDIENCE = 'https://ledger-' + STAMP.toLowerCase() + '.example.com';
// What a page that did not escape it would draw as an element.
const WHY = 'Asked by <b class="typed">Finance</b> & "Legal"';
const ACTS = 'form[method="post"][action$="' + PAGE + '"]';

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

// A realm, with people of its own and what each may do on its console.
async function realm(tag, roles) {
  log.debug('Entering realm(). ' + tag);
  const id = ('dc' + tag + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
    .slice(0, 30);
  await kit.admin(base, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'Agent delegations ' + tag });
  const at = base + '/realm/' + id;
  const out = { id: id, base: at, people: {} };
  for (const name of Object.keys(roles)) {
    const username = name + '-' + STAMP.toLowerCase();
    const password = 'Deleg-' + kit.stamp() + '-9a!B';
    await registry.ensurePerson(at, username, password);
    out.people[name] = people.person({ base: at, name: name,
      username: username, password: password });
    if (roles[name]) {
      await kit.admin(at, '/rbac/grant', { username: username,
                                           role: roles[name] });
    }
  }
  log.debug('Leaving realm(). ' + id);
  return out;
}

async function agent(at, owner, name) {
  log.debug('Entering agent(). ' + name);
  const made = await kit.admin(at, '/agents/create', { owner: owner,
    sponsor: owner, purpose: 'Reconciles the ledger', displayName: name });
  await kit.admin(at, '/agents/activate', { id: made.agent.id });
  log.debug('Leaving agent().');
  return { id: made.agent.id, urn: 'urn:uuid:' + made.agent.id,
           name: name };
}

async function read(at, id) {
  log.debug('Entering read().');
  const r = await kit.call('GET', at + API + '?relationship=' +
    encodeURIComponent(id));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving read().');
  return r.json;
}

// The delegations a table of the page lists, in its order.
function listed(who, table) {
  log.debug('Entering listed().');
  log.debug('Leaving listed().');
  return who.script('return Array.from(document.querySelectorAll(' +
    'arguments[0] + " tr.agent-delegation")).map(function (row) {' +
    ' return row.dataset.id; });', table || '#delegation-list');
}

function count(who, css) {
  log.debug('Entering count().');
  log.debug('Leaving count().');
  return who.script('return document.querySelectorAll(arguments[0]).length;',
                    css);
}

// The hidden `action` of each act the page offers.
function offered(who) {
  log.debug('Entering offered().');
  log.debug('Leaving offered().');
  return who.script('return Array.from(document.querySelectorAll(' +
    'arguments[0])).map(function (one) { return one.elements.action.value;' +
    ' }).sort();', ACTS);
}

function filter(who, values) {
  log.debug('Entering filter().');
  log.debug('Leaving filter().');
  return who.press('the filter', {
    form: 'form[method="get"][action$="' + PAGE + '"]',
    values: Object.assign({ agent: '', person: '', state: '' }, values) });
}

async function act(who, id, action, reason) {
  log.debug('Entering act(). ' + action);
  await who.open(PAGE + '?relationship=' + encodeURIComponent(id));
  await who.press(action, { form: ACTS, hidden: { action: action, id: id },
                            values: { reason: reason } });
  const problem = (await who.told()).error;
  assert.strictEqual(problem, '', action + ' was refused: ' + problem);
  await who.open(PAGE + '?relationship=' + encodeURIComponent(id));
  log.debug('Leaving act().');
}

async function theList(who, w) {
  log.debug('Entering theList().');
  const same = function (what, got, want) {
    check(what, function () {
      assert.deepStrictEqual(got.slice().sort(), want.slice().sort());
    });
  };
  await who.open(PAGE);
  same('1. with nobody named, the newest delegations of the realm',
       await listed(who), w.all);
  await filter(who, { agent: w.helper.id });
  same('1. by an agent: what it was given', await listed(who), [w.child]);
  await filter(who, { agent: w.clerk.id });
  same('1. by an agent that also passes on: both sides', await listed(who),
       w.all);
  await filter(who, { person: w.bob });
  same('1. by a person, by username', await listed(who), [w.bobs]);
  await filter(who, { agent: w.helper.id, person: w.bob });
  same('1. an agent and a person who share none', await listed(who), []);
  await filter(who, { person: 'nobody-' + STAMP });
  same('1. a person who is not there has none', await listed(who), []);
  await filter(who, { state: 'suspended' });
  same('1. by state', await listed(who), [w.held]);
  await filter(who, { agent: w.clerk.id, state: 'active' });
  same('1. by agent and state', await listed(who), [w.root, w.child, w.bobs]);

  const pages = [];
  for (const page of [1, 2, 9]) {
    await who.open(PAGE + '?agent=' + w.clerk.id + '&per=2&page=' + page);
    pages.push(await listed(who));
  }
  same('1. two pages of two hold each delegation once',
       pages[0].concat(pages[1]), w.all);
  check('1. and a page past the end is the last one', function () {
    assert.strictEqual(pages[0].length, 2);
    assert.deepStrictEqual(pages[2], pages[1]);
  });
  log.debug('Leaving theList().');
}

async function one(who, w) {
  log.debug('Entering one().');
  await who.open(PAGE + '?relationship=' + w.child);
  const above = await listed(who, '#delegation-chain');
  check('2. the chain, from the first delegation to this one', function () {
    assert.deepStrictEqual(above, [w.root, w.child]);
  });
  // Each section is a tab, and pressing it shows that section and no other.
  for (const tab of ['chain', 'limits', 'use', 'history', 'facts']) {
    const open = await who.script('document.querySelector(' +
      '"a[href=\\"#delegation-tab-" + arguments[0] + "\\"]").click();' +
      'return Array.from(document.querySelectorAll(".delegation-tabs ' +
      '.tabpanel")).filter(function (one) { return one.offsetParent; })' +
      '.map(function (one) { return one.id; });', tab);
    check('2. the tab ' + tab + ' shows its section', function () {
      assert.deepStrictEqual(open, ['delegation-tab-' + tab]);
    });
  }
  await who.open(PAGE + '?relationship=' + w.root);
  const onward = await listed(who, '#delegation-onward');
  const limits = await who.shows('#delegation-limits');
  const facts = await who.shows('#delegation-facts');
  const sessions = await who.shows('#delegation-sessions');
  const history = await who.shows('#delegation-history');
  const leads = await count(who, 'a[href*="/admin/agents?agent=' +
    w.clerk.id + '"]');
  check('2. what was passed on from it', function () {
    assert.deepStrictEqual(onward.slice().sort(), [w.child, w.held].sort());
  });
  check('2. its limits, and that nobody is asked', function () {
    assert.ok(limits.indexOf('ledger.read') >= 0 &&
      limits.indexOf(AUDIENCE) >= 0, limits);
    assert.ok(facts.indexOf('Nobody is asked') >= 0 &&
      facts.indexOf(w.clerk.name) >= 0, facts);
  });
  check('2. its open session, its history, and the way to the agent',
    function () {
      assert.ok(sessions.indexOf(w.session) >= 0, sessions);
      assert.ok(history.indexOf('Delegated') >= 0, history);
      assert.ok(leads >= 2, String(leads));
    });
  log.debug('Leaving one().');
}

async function acts(who, w) {
  log.debug('Entering acts().');
  await act(who, w.root, 'suspend', WHY);
  const stored = (await read(w.realm, w.root)).relationship;
  const drawn = await who.shows('#delegation-history q');
  const elements = await count(who, '.typed');
  const now = await offered(who);
  check('3. the suspension is stored, with who and why', function () {
    const last = stored.history[stored.history.length - 1];
    assert.strictEqual(stored.status, 'suspended');
    assert.deepStrictEqual([last.act, last.through, last.reason, last.actor],
      ['suspend', 'management', WHY, who.username]);
  });
  check('3. the reason is drawn as text, as somebody\'s words', function () {
    assert.strictEqual(String(drawn).trim(), WHY);
    assert.strictEqual(elements, 0);
  });
  check('3. a suspended delegation may be resumed or revoked', function () {
    assert.deepStrictEqual(now, ['resume', 'revoke']);
  });
  const saysWhy = function (all, text) {
    return text.indexOf(JSON.stringify(WHY).slice(1, -1)) >= 0;
  };
  const trail = await kit.auditRows(w.realm, 'action=delegation.suspend&q=' +
    encodeURIComponent(w.root), saysWhy);
  check('3. the reason is on the audit row', function () {
    assert.ok(saysWhy(trail.rows, trail.text), trail.text.slice(0, 600));
  });
  for (const wrong of ['x'.repeat(1025), 'one\ntwo', { a: 1 }]) {
    const r = await kit.call('POST', w.realm + API + '/revoke',
      { id: w.root, reason: wrong });
    const after = (await read(w.realm, w.root)).relationship.status;
    check('3. a reason that is not one line of text changes nothing',
      function () {
        assert.strictEqual(r.status, HttpStatus.BAD_REQUEST,
                           r.text.slice(0, 300));
        assert.ok(r.text.indexOf('STS-') < 0, r.text);
        assert.strictEqual(after, 'suspended');
      });
  }
  await act(who, w.root, 'resume', '');
  const resumed = await read(w.realm, w.root);
  check('3. resumed, and a reason is not asked for', function () {
    assert.strictEqual(resumed.state, 'active');
  });
  await act(who, w.root, 'revoke', 'The work is over');
  const over = await offered(who);
  const child = (await read(w.realm, w.child)).relationship;
  const root = await read(w.realm, w.root);
  check('3. a revoke ends it, what was passed on and the session',
    function () {
      const last = child.history[child.history.length - 1];
      assert.strictEqual(root.relationship.status, 'revoked');
      assert.deepStrictEqual([child.status, last.reason],
                             ['revoked', 'The work is over']);
      assert.deepStrictEqual(root.sessions, []);
    });
  check('3. nothing more can be done with it', function () {
    assert.deepStrictEqual(over, []);
  });
  log.debug('Leaving acts().');
}

async function theAgent(who, w) {
  log.debug('Entering theAgent().');
  await who.open('/admin/agents?agent=' + w.clerk.id);
  const sessions = await who.shows('#agent-sessions');
  const to = await who.script('const a = document.querySelector(' +
    '"a[href*=\\"/admin/agent-delegations?agent=\\"]");' +
    ' return a ? a.getAttribute("href") : "";');
  check('4. the page of the agent lists the session that ended',
    function () {
      assert.ok(sessions.indexOf(w.session) >= 0, sessions);
    });
  await who.open(PAGE + '?' + String(to).split('?')[1]);
  const rows = await listed(who);
  check('4. and leads to its delegations', function () {
    assert.deepStrictEqual(rows.slice().sort(), w.all.slice().sort());
  });
  log.debug('Leaving theAgent().');
}

async function theReader(who, w) {
  log.debug('Entering theReader().');
  await who.open(PAGE + '?relationship=' + w.bobs);
  const facts = await who.shows('#delegation-facts');
  const forms = await offered(who);
  check('5. a reader sees an active delegation and is offered no act',
    function () {
      assert.ok(facts.indexOf(w.bobs) >= 0, facts);
      assert.deepStrictEqual(forms, []);
    });
  log.debug('Leaving theReader().');
}

async function theOtherRealm(who, w, own) {
  log.debug('Entering theOtherRealm().');
  await who.open(PAGE);
  const rows = await listed(who);
  check('6. another realm\'s administrator sees that realm\'s', function () {
    assert.deepStrictEqual(rows, [own]);
  });
  await filter(who, { agent: w.clerk.id });
  const found = await listed(who);
  check('6. and finds none of this one\'s by its agent', function () {
    assert.deepStrictEqual(found, []);
  });
  await who.open(PAGE + '?relationship=' + w.bobs);
  const said = await who.shows();
  const facts = await count(who, '#delegation-facts');
  check('6. nor by its id', function () {
    assert.strictEqual(facts, 0, said.slice(0, 400));
  });
  log.debug('Leaving theOtherRealm().');
}

async function main() {
  log.debug('Entering main().');
  const mine = await realm('a', { alice: '', bob: '', admin: 'write',
                                  auditor: 'read' });
  const theirs = await realm('b', { carol: '', admin: 'write' });
  const everybody = Object.values(mine.people)
    .concat(Object.values(theirs.people));
  try {
    const at = mine.base;
    const owner = mine.people.alice.username;
    const alice = await kit.personDn(at, owner);
    const bob = mine.people.bob.username;
    const bobDn = await kit.personDn(at, bob);
    await kit.admin(at, '/applications/create', { identifier: AUDIENCE,
      kind: 'oauth2-resource-server', name: 'Ledger', protocols: ['oauth2'],
      fields: { oauthAudience: [AUDIENCE] } });
    const clerk = await agent(at, owner, 'Ledger clerk');
    const helper = await agent(at, owner, 'Ledger helper');
    const second = await agent(at, owner, 'Second clerk');
    const grant = async function (from, to, sponsor, more) {
      return (await kit.delegate(at, from, to.urn, sponsor, Object.assign({
        audiences: [AUDIENCE], operations: ['ledger.read'] }, more))).id;
    };
    const w = { realm: at, clerk: clerk, helper: helper, bob: bob };
    w.root = await grant(alice, clerk, alice, { depth: 2,
      delegates: [helper.urn, second.urn] });
    w.child = await grant(clerk.urn, helper, alice, { parent: w.root });
    w.held = await grant(clerk.urn, second, alice, { parent: w.root });
    w.bobs = await grant(bobDn, clerk, bobDn);
    w.all = [w.root, w.child, w.held, w.bobs];
    await kit.admin(at, '/agent-delegations/suspend', { id: w.held });
    w.session = (await kit.openSession(at, clerk.urn, w.root, AUDIENCE)).id;
    const carol = theirs.people.carol.username;
    const carolDn = await kit.personDn(theirs.base, carol);
    const other = await agent(theirs.base, carol, 'Another clerk');
    const own = (await kit.delegate(theirs.base, carolDn, other.urn, carolDn,
      { audiences: [], operations: ['ledger.read'] })).id;

    await theList(mine.people.admin, w);
    await one(mine.people.admin, w);
    await acts(mine.people.admin, w);
    await theAgent(mine.people.admin, w);
    await theReader(mine.people.auditor, w);
    await theOtherRealm(theirs.people.admin, w, own);
  } finally {
    for (const who of everybody) {
      await who.close();
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 35, 'only ' + checks + ' checks ran');
  log.info('sts_agent_delegations_console: ' + checks +
    ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_agent_delegations_console failed: ' +
    ((e && e.stack) || e));
  process.exit(1);
});
