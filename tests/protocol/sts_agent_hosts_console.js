// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_hosts_console.js
//
// ===========================================================================
// DIRECTORY → AGENTS → HOSTS (#3271), IN A BROWSER.
//
// A throwaway realm with an administrator, a reader, a person and an agent
// whose host nobody registered. Through the pages, as those people:
//
//   1. the agent's page says that its host is not registered, and leads to
//      the create page with the client filled in;
//   2. the create page finds the owner by a search that keeps what was
//      typed, and lands on the host it made; the agent's page leads there;
//   3. the list has the search, pages of the size asked for, and whether
//      each host reports;
//   4. the host's page lists the agent and the live session of its client,
//      whose id is no token; ending it leaves the list without it;
//   5. a change of the roles is stored, and a list can be emptied; the last
//      owner cannot be taken off, and the page says so;
//   6. a reader sees the host and is offered no act;
//   7. a delete is held by a box, and lands on the list without the host.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold,
// so that one run says which.
//
// `local: true`. The runner removes the realm when the job passed.
// ===========================================================================

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_hosts_console',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const REALM = ('hosts' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = root + '/realm/' + REALM;
const PAGE = '/admin/agent-hosts';
const NEW = PAGE + '/new';
const CLIENT = 'hosts-' + STAMP.toLowerCase();
const SECRET = 'Hosts-secret-' + STAMP;
const POST = 'form[method="post"][action$="' + PAGE + '"]';
// The button a person presses. The form's first one is hidden, for Enter,
// which searches while the cursor is in a search box.
const PRESS = 'button[type=submit]:not(.default-submit):not([name])';
const PICTURES = process.env.STS_TEST_SCREENSHOT_DIR || '';
// What a page that did not escape it would draw as an element.
const NAME = 'Gateway <b class="typed">one</b>';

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

async function picture(who, name) {
  log.debug('Entering picture(). ' + name);
  if (PICTURES) {
    fs.mkdirSync(PICTURES, { recursive: true });
    fs.writeFileSync(path.join(PICTURES, 'hosts-' + name + '.png'),
                     await who.screenshot());
  }
  log.debug('Leaving picture().');
}

async function person(name, role) {
  log.debug('Entering person(). ' + name);
  const username = name + '-' + STAMP.toLowerCase();
  const password = 'Hosts-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  if (role) {
    await kit.admin(BASE, '/rbac/grant', { username: username, role: role });
  }
  log.debug('Leaving person().');
  return people.person({ base: BASE, name: name, username: username,
                         password: password });
}

// What `GET /admin-api/agent-hosts` answers.
async function read(query) {
  log.debug('Entering read(). ' + query);
  const r = await kit.call('GET', BASE + '/admin-api/agent-hosts' + query);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving read().');
  return r.json;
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
    '"#agent-hosts tbody tr")).map(function (row) {' +
    ' return row.dataset.id || ""; });');
}

// The path and query of the first link to `start`, without the realm.
async function link(who, start) {
  log.debug('Entering link().');
  const to = await who.script('const a = Array.from(document' +
    '.querySelectorAll("a")).filter(function (one) {' +
    ' return one.href.indexOf(this.start) >= 0; }, ' +
    '{ start: arguments[0] })[0]; return a ? a.href : "";', start);
  const at = String(to).indexOf('/admin/');
  log.debug('Leaving link().');
  return at < 0 ? '' : to.slice(at);
}

// Opens a tab of one host's page.
function tab(who, name) {
  log.debug('Entering tab().');
  log.debug('Leaving tab().');
  return who.script('const a = document.querySelector(' +
    '"a[href$=\\"#host-tab-" + arguments[0] + "\\"]");' +
    ' if (a) { a.click(); } return !!a;', name);
}

// Finds a person in a field's own search and takes that one.
async function choose(who, form, field, username) {
  log.debug('Entering choose(). ' + field);
  const cell = '#fgc-' + field;
  const box = 'fgfind.' + field;
  await who.press('the search for the ' + field, { form: form,
    values: { [box]: username }, button: cell + ' [name=fgsearch]' });
  const got = await who.script('return Array.from(document' +
    '.querySelectorAll(arguments[0] + " [name=fgadd]")).map(function (b) {' +
    ' return b.value; });', cell);
  const at = got.findIndex((one) => one.toLowerCase().indexOf(
    'uid=' + username.toLowerCase()) >= 0);
  assert.ok(at >= 0, field + ' was not found: ' + got.join(' '));
  await who.press('choosing the ' + field, { form: form, button: cell +
    ' [name=fgadd][value="' + got[at] + '"]' });
  log.debug('Leaving choose().');
}

async function unregistered(w, who) {
  log.debug('Entering unregistered().');
  await who.open('/admin/agents?agent=' + w.agent.id);
  const page = await who.shows();
  await picture(who, 'agent-unregistered');
  const to = await link(who, NEW + '?');
  await w.auditor.open('/admin/agents?agent=' + w.agent.id);
  const reader = await w.auditor.shows();
  const theirs = await link(w.auditor, NEW);
  check('1. the page of the agent says that its host is not registered, and ' +
        'leads to the create page', function () {
    assert.ok(page.indexOf('No host is registered for the client ' +
      CLIENT) >= 0, page.slice(0, 1500));
    assert.strictEqual(new URL(to, BASE).searchParams.get('client'), CLIENT);
  });
  check('1. a reader is told the same and is not led there', function () {
    assert.ok(reader.indexOf('No host is registered') >= 0);
    assert.strictEqual(theirs, '');
  });
  log.debug('Leaving unregistered().');
  return to;
}

async function create(w, who, to) {
  log.debug('Entering create().');
  const form = 'form:has(#fgc-owners)';
  await who.open(to);
  await picture(who, 'new');
  const filled = await who.script('return Array.from(document' +
    '.querySelectorAll("form [name=clientId], form [name=displayName]"))' +
    '.map(function (one) { return one.value; });');
  await who.script('const e = document.querySelector(' +
    '"form [name=displayName]"); e.value = arguments[0];' +
    ' e.dispatchEvent(new Event("input", { bubbles: true }));', NAME);
  await choose(who, form, 'owners', w.alice.username);
  const kept = await who.script('return document.querySelector(' +
    '"form [name=displayName]").value;');
  await picture(who, 'new-chosen');
  check('2. the client is filled in, and what was typed outlives a search',
    function () {
      assert.ok(filled.indexOf(CLIENT) >= 0, filled.join());
      assert.strictEqual(kept, NAME);
    });
  await who.press('the create', { form: form, button: PRESS });
  const said = await who.told();
  const at = await who.script('return location.pathname + location.search;');
  w.host = new URLSearchParams(String(at).split('?')[1] || '').get('host');
  const shown = await who.shows();
  const typed = await count(who, '.typed');
  await picture(who, 'one');
  check('2. it lands on the host it made, drawn as text', function () {
    assert.strictEqual(said.error, '');
    assert.ok(String(at).indexOf(PAGE + '?') >= 0 && w.host, at);
    assert.ok(shown.indexOf(NAME) >= 0 && shown.indexOf(CLIENT) >= 0, shown);
    assert.strictEqual(typed, 0);
  });
  await who.open('/admin/agents?agent=' + w.agent.id);
  const back = await link(who, PAGE + '?host=' + w.host);
  const none = await link(who, NEW);
  check('2. and the page of the agent leads there', function () {
    assert.ok(back, 'no link to the host');
    assert.strictEqual(none, '');
  });
  log.debug('Leaving create().');
}

async function list(w, who) {
  log.debug('Entering list().');
  const made = [];
  for (const name of ['Paging one', 'Paging two', 'Paging three']) {
    made.push((await kit.admin(BASE, '/agent-hosts/create', {
      displayName: name, owners: [w.aliceDn] })).host.id);
  }
  await who.open(PAGE);
  await picture(who, 'list');
  const all = await listed(who);
  const find = async function (q) {
    log.debug('Entering find(). ' + q);
    await who.press('the search', { form: 'form[method="get"][action$="' +
      PAGE + '"]', values: { q: q } });
    log.debug('Leaving find().');
    return listed(who);
  };
  const byName = await find('pag thr');
  const byClient = await find(CLIENT);
  const byId = await find(made[1]);
  const nobody = await find('nosuchhost');
  await who.open(PAGE + '?q=paging&per=2');
  const first = await listed(who);
  await who.open(PAGE + '?q=paging&per=2&page=2');
  const second = await listed(who);
  check('3. the list has every host', function () {
    assert.deepStrictEqual(all.slice().sort(),
                           made.concat([w.host]).sort());
  });
  check('3. a host is found by the starts of its words, by its client and ' +
        'by its id', function () {
    assert.deepStrictEqual([byName, byClient, byId, nobody],
      [[made[2]], [w.host], [made[1]], ['']]);
  });
  check('3. it is paged', function () {
    assert.deepStrictEqual([first.length, second.length], [2, 1]);
    assert.deepStrictEqual(first.concat(second).sort(), made.slice().sort());
  });
  log.debug('Leaving list().');
}

async function sessions(w, who) {
  log.debug('Entering sessions().');
  const at = PAGE + '?host=' + w.host;
  await who.open(at);
  const before = await count(who, '#host-sessions tbody tr[data-id]');
  const r = await kit.call('POST', BASE + '/oauth2/token',
    new URLSearchParams({ grant_type: 'client_credentials',
      client_id: CLIENT, client_secret: SECRET }).toString(),
    { 'content-type': 'application/x-www-form-urlencoded' });
  await who.until('the session is live', async function () {
    return (await read('?host=' + w.host)).sessions.length === 1;
  }, 20000);
  const held = await read('?host=' + w.host);
  await who.open(PAGE + '?q=' + CLIENT);
  const reports = await who.shows('#agent-hosts tbody tr');
  await who.open(at);
  await tab(who, 'agents');
  const agents = await who.shows('#host-agents');
  await picture(who, 'one-agents');
  await tab(who, 'sessions');
  const ids = await who.script('return Array.from(document' +
    '.querySelectorAll("#host-sessions tbody tr[data-id]")).map(' +
    'function (one) { return one.dataset.id; });');
  await picture(who, 'one-sessions');
  check('4. the host reports, and its page has the agent and the session',
    function () {
      assert.strictEqual(before, 0);
      assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
      assert.ok(reports.indexOf('Yes, a session is live') >= 0, reports);
      assert.ok(agents.indexOf('Exceptions clerk') >= 0, agents);
      assert.deepStrictEqual(ids, [held.sessions[0].id]);
    });
  check('4. the id of a session is no token and is in none', function () {
    assert.ok(/^hs-/.test(ids[0]), ids[0]);
    assert.ok(r.text.indexOf(ids[0]) < 0);
    assert.strictEqual(JSON.stringify(held).indexOf(r.json.access_token), -1);
  });
  await who.press('the end of the session', { form: POST,
    hidden: { action: 'end-session', sessionId: ids[0] } });
  const said = await who.told();
  await who.open(at);
  const after = await count(who, '#host-sessions tbody tr[data-id]');
  const now = await read('?host=' + w.host);
  check('4. ending it leaves no live session, and the count of all',
    function () {
      assert.strictEqual(said.error, '');
      assert.deepStrictEqual([after, now.host.live, now.host.unique],
                             [0, 0, 1]);
    });
  log.debug('Leaving sessions().');
}

async function changes(w, who) {
  log.debug('Entering changes().');
  const at = PAGE + '?host=' + w.host;
  const form = POST + ':has(#host-displayName)';
  await who.open(at);
  await who.press('the change', { form: form, values: {
    displayName: 'Gateway one', roles: ['builds', 'reviews'] } });
  const said = await who.told();
  const changed = (await read('?host=' + w.host)).host;
  await who.open(at);
  await who.press('emptying the roles', { form: form,
                                          values: { roles: [] } });
  const emptied = (await read('?host=' + w.host)).host;
  check('5. a change is stored, and a list can be emptied', function () {
    assert.strictEqual(said.error, '');
    assert.deepStrictEqual([changed.displayName, changed.roles],
                           ['Gateway one', ['builds', 'reviews']]);
    assert.deepStrictEqual([emptied.roles, emptied.clientId, emptied.owners],
                           [[], CLIENT, changed.owners]);
  });
  await who.open(at);
  await tab(who, 'people');
  await choose(who, POST + ':has(#fgc-operators)', 'operators',
               w.alice.username);
  await picture(who, 'one-people');
  await who.press('the people', { form: POST + ':has(#fgc-operators)',
                                 button: PRESS });
  const operators = (await read('?host=' + w.host)).host.operators;
  await who.open(at);
  await tab(who, 'people');
  await who.press('no owner', { form: POST + ':has(#fgc-owners)',
    button: PRESS,
    values: { owners: ['', ''] } });
  const refused = await who.told();
  const kept = (await read('?host=' + w.host)).host.owners;
  check('5. an operator is searched for, and the last owner stays',
    function () {
      assert.strictEqual(operators.length, 1);
      assert.ok(refused.error, JSON.stringify(refused));
      assert.deepStrictEqual(kept, changed.owners);
    });
  log.debug('Leaving changes().');
}

async function reader(w, who) {
  log.debug('Entering reader().');
  await who.open(PAGE);
  const rows = await listed(who);
  const create = await link(who, NEW);
  await who.open(PAGE + '?host=' + w.host);
  const text = await who.shows();
  const forms = await count(who, POST);
  check('6. a reader sees the hosts and is offered no act', function () {
    assert.ok(rows.indexOf(w.host) >= 0, rows.join());
    assert.ok(text.indexOf(CLIENT) >= 0, text);
    assert.deepStrictEqual([create, forms], ['', 0]);
  });
  log.debug('Leaving reader().');
}

async function remove(w, who) {
  log.debug('Entering remove().');
  const form = { form: POST, hidden: { action: 'delete' } };
  await who.open(PAGE + '?host=' + w.host);
  await tab(who, 'delete');
  await picture(who, 'one-delete');
  const ready = await who.script('return document.querySelector(' +
    '"#host-delete-confirm").form.checkValidity();');
  await who.script('document.querySelector("#host-delete-confirm").click();');
  await who.press('the delete', form);
  const said = await who.told();
  const at = await who.script('return location.pathname + location.search;');
  const rows = await listed(who);
  await who.open('/admin/agents?agent=' + w.agent.id);
  const page = await who.shows();
  check('7. a delete is held by a box, and lands on the list without it',
    function () {
      assert.strictEqual(ready, false);
      assert.strictEqual(said.error, '');
      assert.ok(at.indexOf(PAGE) >= 0 && at.indexOf('host=') < 0, at);
      assert.ok(rows.length && rows.indexOf(w.host) < 0, rows.join());
    });
  check('7. and the page of the agent says so again', function () {
    assert.ok(page.indexOf('No host is registered') >= 0);
  });
  log.debug('Leaving remove().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(root, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'Agent hosts',
    overrides: { 'mail.transport': 'off' } });
  const w = {};
  try {
    w.alice = await person('alice');
    w.admin = await person('admin', 'write');
    w.auditor = await person('auditor', 'read');
    w.aliceDn = await kit.personDn(BASE, w.alice.username);
    await kit.admin(BASE, '/applications/create', { identifier: CLIENT,
      kind: 'oauth2-client', name: CLIENT, protocols: ['oauth2'],
      fields: { oauthClientId: [CLIENT], oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthGrantType: ['client_credentials'] } });
    w.agent = await kit.agent(BASE, w.alice.username, CLIENT,
                              'Reads the exceptions', 'Exceptions clerk');
    await create(w, w.admin, await unregistered(w, w.admin));
    await list(w, w.admin);
    await sessions(w, w.admin);
    await changes(w, w.admin);
    await reader(w, w.auditor);
    await remove(w, w.admin);
  } finally {
    for (const name of ['admin', 'auditor']) {
      if (w[name]) {
        await w[name].close();
      }
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 15, 'only ' + checks + ' checks ran');
  log.info('sts_agent_hosts_console: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_agent_hosts_console failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
