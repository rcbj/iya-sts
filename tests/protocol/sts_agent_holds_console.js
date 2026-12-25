// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_holds_console.js
//
// ===========================================================================
// DIRECTORY → AGENT HOLDS (#3028, section 14), IN A BROWSER.
//
// A throwaway realm with two administrators, a reader, two people and an
// agent on a host. Through the pages, as those people:
//
//   1. an incident starts at the agent: its page leads to the holds at its
//      host, where one is placed on a person, with a reason, which is shown
//      as that administrator's words and as text;
//   2. the hold stops the agent for that person and for nobody else;
//   3. the delegation's page leads there too, and names the person;
//   4. the filters, by host, person and state; the person is searched for,
//      there and where a hold is placed, and a search lists or places none;
//   5. a reader sees the hold and is offered no act; an administrator who is
//      held is not offered their own, and another one is;
//   6. a restore, with its reason, lets the agent carry on; and one that is
//      too late is refused, and the page says so.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold,
// so that one run says which.
//
// `local: true`. The runner removes the realm when the job passed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_holds_console',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const REALM = ('hold' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = root + '/realm/' + REALM;
const PAGE = '/admin/agent-holds';
const CLIENT = 'holds-' + STAMP.toLowerCase();
const AUDIENCE = 'https://holds-' + STAMP.toLowerCase() + '.example.com';
const POST = 'form[method="post"][action$="' + PAGE + '"]';
// What a page that did not escape it would draw as an element.
const WHY = 'Odd payments <b class="typed">seen</b> & "reported"';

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

async function person(name, role) {
  log.debug('Entering person(). ' + name);
  const username = name + '-' + STAMP.toLowerCase();
  const password = 'Holds-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  if (role) {
    await kit.admin(BASE, '/rbac/grant', { username: username, role: role });
  }
  log.debug('Leaving person().');
  return people.person({ base: BASE, name: name, username: username,
                         password: password });
}

function count(who, css) {
  log.debug('Entering count().');
  log.debug('Leaving count().');
  return who.script('return document.querySelectorAll(arguments[0]).length;',
                    css);
}

function listed(who) {
  log.debug('Entering listed().');
  log.debug('Leaving listed().');
  return who.script('return Array.from(document.querySelectorAll(' +
    '"tr.agent-hold")).map(function (row) { return row.dataset.id; });');
}

// The address a link of the page has, by the start of it.
function link(who, start) {
  log.debug('Entering link().');
  log.debug('Leaving link().');
  return who.script('const a = document.querySelector("a[href*=\\"" + ' +
    'arguments[0] + "\\"]"); return a ? a.getAttribute("href") : "";',
  start);
}

// Opens a tab of the page.
function tab(who, name) {
  log.debug('Entering tab().');
  log.debug('Leaving tab().');
  return who.script('const a = document.querySelector(' +
    '"a[href=\\"#hold-tab-" + arguments[0] + "\\"]");' +
    ' if (a) { a.click(); } return !!a;', name);
}

function path(href) {
  log.debug('Entering path().');
  log.debug('Leaving path().');
  return PAGE + '?' + (String(href).split('?')[1] || 'agent=none');
}

async function find(who, values) {
  log.debug('Entering find().');
  await who.open(PAGE);
  await who.press('the filter', {
    form: 'form[method="get"][action$="' + PAGE + '"]', values: values });
  log.debug('Leaving find().');
  return listed(who);
}

// Whether the agent may act for a person on the host now.
async function proceeds(w, username) {
  log.debug('Entering proceeds().');
  const r = await kit.call('POST', BASE + '/admin-api/agent-holds/check',
    { agentId: w.agent.urn, userId: username, hostId: w.host.id });
  log.debug('Leaving proceeds(). ' + r.status);
  return r.status === HttpStatus.OK && r.json.ok === true;
}

// Finds a person, or what has this `id`, in a form's own search and takes it.
async function choose(who, form, field, username, id) {
  log.debug('Entering choose(). ' + field);
  const cell = '#fgc-' + field;
  await who.press('the search of ' + field, { form: form,
    values: { ['fgfind.' + field]: username },
    button: cell + ' [name=fgsearch]' });
  const got = await who.script('return Array.from(document' +
    '.querySelectorAll(arguments[0] + " [name=fgadd]")).map(function (b) {' +
    ' return b.value; });', cell);
  // A person is chosen by their entry, and anything else by its id.
  const one = got.find((value) => id ? value === field + '|' + id
    : value.toLowerCase().indexOf('uid=' + username.toLowerCase()) >= 0);
  assert.ok(one, username + ' was not found: ' + got.join(' '));
  await who.press('choosing the ' + field, { form: form, button: cell +
    ' [name=fgadd][value="' + one + '"]' });
  const value = await who.script('return document.getElementById(' +
    'arguments[0]).value;', 'fgv-' + field);
  log.debug('Leaving choose().');
  return value;
}

// The name beside the box of an id, once it is there: it is looked up.
async function named(who, field) {
  log.debug('Entering named(). ' + field);
  let name = '';
  for (let i = 0; i < 40 && !name; i += 1) {
    name = await who.script('const b = document.getElementById(' +
      'arguments[0]); const line = b && b.nextElementSibling;' +
      ' return line ? line.textContent : "";', 'fgv-' + field);
    if (!name) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  log.debug('Leaving named(). ' + name);
  return name;
}

async function place(who, w, on, reason) {
  log.debug('Entering place().');
  await who.open(PAGE + '?agent=' + w.agent.id);
  await tab(who, 'place');
  await who.press('the hold', { form: POST, hidden: { action: 'place' },
    values: { userId: on, reason: reason } });
  const problem = (await who.told()).error;
  assert.strictEqual(problem, '', 'a hold was refused: ' + problem);
  log.debug('Leaving place().');
  return find(who, { person: on });
}

async function incident(w, who) {
  log.debug('Entering incident().');
  await who.open('/admin/agents?agent=' + w.agent.id);
  const href = await link(who, PAGE + '?agent=');
  await who.open(path(href));
  const none = await listed(who);
  const offered = await tab(who, 'place');
  const more = await who.script('return Array.from(document' +
    '.querySelectorAll("#hold-more a")).map(function (a) {' +
    ' return a.getAttribute("href").replace(/^.*\\/admin\\//, ""); });');
  check('1. the page of the agent leads to the holds where it runs',
    function () {
      assert.deepStrictEqual(none, []);
      assert.strictEqual(offered, true);
    });
  check('1. which says what stops more, and leads there', function () {
    assert.deepStrictEqual(more, ['agent-delegations?agent=' + w.agent.id,
      'agents?agent=' + w.agent.id, 'agent-platforms']);
  });
  w.hold = (await place(who, w, w.alice.username, WHY))[0];
  const drawn = await who.shows('tr.agent-hold q');
  const row = await who.shows('tr.agent-hold');
  const elements = await count(who, '.typed');
  const stored = await kit.call('GET', BASE + '/admin-api/agent-holds?' +
    'agent=' + w.agent.id);
  check('1. the hold says who placed it and why, as text', function () {
    assert.strictEqual(String(drawn).trim(), WHY);
    assert.strictEqual(elements, 0);
    assert.ok(row.indexOf(who.username) >= 0 &&
      row.indexOf(w.host.displayName) >= 0, row);
  });
  check('1. and is stored so', function () {
    const event = stored.json.holds[0].events[0];
    assert.deepStrictEqual([event.actor, event.reason, event.action],
                           [who.username, WHY, 'place']);
  });
  const stopped = await proceeds(w, w.alice.username);
  const others = await proceeds(w, w.bob.username);
  check('2. it stops the agent for that person and for no other',
    function () {
      assert.deepStrictEqual([stopped, others], [false, true]);
    });
  log.debug('Leaving incident().');
}

async function delegation(w, who) {
  log.debug('Entering delegation().');
  await who.open('/admin/agent-delegations?relationship=' + w.delegation);
  await who.open(path(await link(who, PAGE + '?delegation=')));
  const rows = await listed(who);
  const named = await who.script('const i = document.getElementById(' +
    '"fgv-userId"); return i ? i.value : "";');
  const more = await link(who, 'agent-delegations?relationship=');
  check('3. the page of the delegation leads there, and names the person',
    function () {
      assert.deepStrictEqual(rows, [w.hold]);
      assert.strictEqual(named.toLowerCase(), w.aliceDn.toLowerCase());
      assert.ok(more.indexOf(w.delegation) >= 0, more);
    });
  log.debug('Leaving delegation().');
}

async function filters(w, who) {
  log.debug('Entering filters().');
  const got = [await find(who, { host: w.host.id }),
    await find(who, { person: w.bob.username }),
    await find(who, { person: w.alice.username, state: 'held' }),
    await find(who, { state: 'cleared' }),
    await find(who, { host: w.other.id })];
  check('4. by host, by person and by state', function () {
    assert.deepStrictEqual(got, [[w.hold], [], [w.hold], [], []]);
  });
  log.debug('Leaving filters().');
}

async function searched(w, who) {
  log.debug('Entering searched().');
  const filter = 'form[method="get"][action$="' + PAGE + '"]';
  await who.open(PAGE + '?agent=' + w.agent.id);
  const chosen = await choose(who, filter, 'person', w.bob.username);
  const kept = await who.script('return document.getElementById(' +
    '"fgv-agent").value;');
  const before = await listed(who);
  await who.press('the filter', { form: filter });
  const after = await listed(who);
  const address = await who.script('return location.search;');
  check('4. a person found for the filter lists nothing until it is applied',
    function () {
      assert.ok(chosen.toLowerCase().indexOf('uid=' +
        w.bob.username.toLowerCase()) >= 0, chosen);
      assert.strictEqual(kept, w.agent.id);
      assert.deepStrictEqual([before, after], [[w.hold], []]);
      assert.ok(address.indexOf('fgfind') < 0, address);
    });
  // By their names: nobody types an id.
  const names = [['agent', 'Payments cl', w.agent.id],
    ['host', w.host.displayName, w.host.id],
    ['delegation', w.alice.username, w.delegation]];
  const by = [];
  const shown = [];
  for (const [field, name, id] of names) {
    await who.open(PAGE);
    by.push(await choose(who, filter, field, name, id));
    const chosen = await named(who, field);
    await who.press('the filter', { form: filter });
    by.push((await listed(who)).join(' '));
    shown.push([chosen, await named(who, field)]);
  }
  await who.open(PAGE + '?agent=nobody-' + STAMP);
  const nobody = await named(who, 'agent');
  check('4. an agent, a host and a delegation are found by name', function () {
    assert.deepStrictEqual(by, [w.agent.id, w.hold, w.host.id, w.hold,
                                w.delegation, w.hold]);
  });
  check('4. the name stands by the id, after Use and on the filtered page',
    function () {
      assert.deepStrictEqual(shown.slice(0, 2), [
        ['Payments clerk', 'Payments clerk'],
        [w.host.displayName, w.host.displayName]]);
      assert.ok(shown[2].every((one) => one.indexOf('Payments clerk') >= 0),
                shown[2].join(' | '));
      assert.strictEqual(nobody, 'Nothing in this realm has this id.');
    });
  await who.open(PAGE + '?agent=' + w.agent.id);
  await tab(who, 'place');
  const post = POST + ':has([name=userId])';
  const on = await choose(who, post, 'userId', w.bob.username);
  const placed = await kit.call('GET', BASE + '/admin-api/agent-holds?' +
    'person=' + encodeURIComponent(w.bob.username));
  await who.press('the hold', { form: post, values: { reason: 'Found' } });
  const problem = (await who.told()).error;
  const rows = await find(who, { person: w.bob.username });
  check('4. a person found for a hold is held when it is placed, not before',
    function () {
      assert.strictEqual(problem, '');
      assert.ok(on.toLowerCase().indexOf('uid=' +
        w.bob.username.toLowerCase()) >= 0, on);
      assert.deepStrictEqual([placed.json.holds.length, rows.length], [0, 1]);
    });
  await who.press('restore', { form: POST,
    hidden: { action: 'restore', holdId: rows[0] },
    values: { reason: 'Only a search' } });
  w.lifted = rows[0];
  log.debug('Leaving searched().');
}

async function roles(w) {
  log.debug('Entering roles().');
  await w.auditor.open(PAGE + '?agent=' + w.agent.id);
  const seen = await listed(w.auditor);
  const forms = await count(w.auditor, POST);
  check('5. a reader sees the hold and is offered no act', function () {
    // The one that searched() placed and lifted is listed too.
    assert.deepStrictEqual(seen.slice().sort(), [w.hold, w.lifted].sort());
    assert.strictEqual(forms, 0);
  });
  const own = (await place(w.admin, w, w.held.username, 'A review'))[0];
  const restore = POST + ' input[name="holdId"][value="' + own + '"]';
  const another = await count(w.admin, restore);
  await w.held.open(PAGE + '?agent=' + w.agent.id);
  const theirs = await count(w.held, restore);
  const alices = await count(w.held, POST + ' input[name="holdId"][value="' +
    w.hold + '"]');
  const refusals = [];
  for (const q of ['agent.hold.administration.refused',
                   'administer-agent on agent-administration']) {
    const r = await kit.call('GET', BASE + '/admin-api/audit?per=500&q=' +
      encodeURIComponent(q));
    refusals.push(r.json.matched);
  }
  check('5. the person held is not offered their own, and others are',
    function () {
      assert.deepStrictEqual([another, theirs, alices], [1, 0, 1]);
    });
  check('5. and asking what may be offered records no refusal', function () {
    assert.deepStrictEqual(refusals, [0, 0]);
  });
  log.debug('Leaving roles().');
}

async function restored(w) {
  log.debug('Entering restored().');
  const form = { form: POST, hidden: { action: 'restore', holdId: w.hold } };
  // Two people have the page open, and the second one is too late.
  await w.held.open(PAGE + '?agent=' + w.agent.id);
  await w.admin.open(PAGE + '?agent=' + w.agent.id);
  await w.admin.press('restore', Object.assign({ values: {
    reason: 'Reviewed with Finance' } }, form));
  const said = await w.admin.told();
  await w.held.press('restore too late', Object.assign({ values: {
    reason: '' } }, form));
  const late = await w.held.told();
  const rows = await find(w.admin, { person: w.alice.username,
                                     state: 'cleared' });
  const row = await w.admin.shows('tr.agent-hold');
  const carries = await proceeds(w, w.alice.username);
  check('6. a restore lets the agent carry on, and keeps both reasons',
    function () {
      assert.strictEqual(said.error, '');
      assert.deepStrictEqual(rows, [w.hold]);
      assert.ok(row.indexOf('Reviewed with Finance') >= 0 &&
        row.indexOf('Odd payments') >= 0, row);
      assert.strictEqual(carries, true);
    });
  check('6. one that is too late is refused, and the page says so',
    function () {
      assert.ok(late.error.indexOf('already lifted') >= 0,
                JSON.stringify(late));
    });
  for (const wrong of ['x'.repeat(1025), 'one\ntwo', { a: 1 }]) {
    const r = await kit.call('POST', BASE + '/admin-api/agent-holds/place',
      { userId: w.alice.username, hostId: w.host.id, reason: wrong });
    const still = await proceeds(w, w.alice.username);
    check('6. a reason that is not one line of text changes nothing',
      function () {
        assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, r.text);
        assert.ok(r.text.indexOf('STS-') < 0, r.text);
        assert.strictEqual(still, true);
      });
  }
  log.debug('Leaving restored().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(root, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'Agent holds',
    overrides: { 'mail.transport': 'off' } });
  const w = {};
  try {
    w.alice = await person('alice');
    w.bob = await person('bob');
    w.admin = await person('admin', 'write');
    w.held = await person('held', 'write');
    w.auditor = await person('auditor', 'read');
    w.aliceDn = await kit.personDn(BASE, w.alice.username);
    await kit.admin(BASE, '/applications/create', { identifier: AUDIENCE,
      kind: 'oauth2-resource-server', name: 'Payments', protocols: ['oauth2'],
      fields: { oauthAudience: [AUDIENCE] } });
    await kit.admin(BASE, '/applications/create', { identifier: CLIENT,
      kind: 'oauth2-client', name: CLIENT, protocols: ['oauth2'],
      fields: { oauthClientId: [CLIENT],
        oauthClientSecret: 'Holds-secret-' + STAMP,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthGrantType: ['client_credentials'] } });
    w.agent = await kit.agent(BASE, w.alice.username, CLIENT,
                              'Reconciles payments', 'Payments clerk');
    w.host = await kit.host(BASE, w.aliceDn, CLIENT);
    w.other = (await kit.admin(BASE, '/agent-hosts/create', {
      displayName: 'another host', owners: [w.aliceDn] })).host;
    w.delegation = (await kit.delegate(BASE, w.aliceDn, w.agent.urn,
      w.aliceDn, { audiences: [AUDIENCE], operations: ['ledger.read'] })).id;
    await incident(w, w.admin);
    await delegation(w, w.admin);
    await filters(w, w.admin);
    await searched(w, w.admin);
    await roles(w);
    await restored(w);
  } finally {
    for (const name of ['admin', 'held', 'auditor']) {
      if (w[name]) {
        await w[name].close();
      }
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 19, 'only ' + checks + ' checks ran');
  log.info('sts_agent_holds_console: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_agent_holds_console failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
