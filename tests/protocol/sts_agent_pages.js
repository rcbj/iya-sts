// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_pages.js
//
// ===========================================================================
// THE AGENTS PAGE OF THE CONSOLE AND OF THE PORTAL (#3272, #3256), IN A
// BROWSER: an administrator and a person of one realm, each in Chrome as
// themselves.
//
// 1. The console's page has its seven tabs. An address each of them had as a
//    page opens it, and the menu names Agents and no other of them.
// 2. An agent is registered on a page of its own. Its owner and its sponsor
//    are found by a search, and what was chosen and typed before outlives
//    the next search.
// 3. One agent's page has its six tabs, and a search on one stays there.
// 4. The portal's Agents page opens the first tab. A person with an agent
//    host has the Hosts tab, and one with none has not.
// 5. What was typed on one tab is there after a look at another.
// 6. Neither page scrolls sideways in a narrow window.
// 7. An agent that was activated says which of its credentials was not, and
//    the button there activates it.
//
// STS_TEST_SCREENSHOT_DIR keeps pictures; nothing is asserted about one.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold.
// `local: true`: the pages are ours. The realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const people = require('./agent_e2e_people.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_pages',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agpg' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const AGENTS = '/admin/agents';
const NEW = AGENTS + '/new';
const PORTAL = '/portal/agents';
const DELEGATIONS = '/portal/agent-delegations';
const OTHER = '#agent-other form';
const PICTURES = process.env.STS_TEST_SCREENSHOT_DIR || '';
const TABS = ['agents', 'agent-hosts', 'agent-delegations', 'agent-holds',
  'agent-platforms', 'agent-standing', 'agent-risk', 'agent-accountability'];
const PARTS = ['overview', 'people', 'credentials', 'limits', 'state',
               'record'];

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
    fs.writeFileSync(path.join(PICTURES, 'agents-' + name + '.png'),
                     await who.screenshot());
  }
  log.debug('Leaving picture().');
}

async function somebody(tag, role) {
  log.debug('Entering somebody(). ' + tag);
  const username = 'agpg-' + tag + '-' + STAMP.toLowerCase();
  const password = 'Agpg-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  if (role) {
    await kit.admin(BASE, '/rbac/grant', { username: username, role: role });
  }
  log.debug('Leaving somebody().');
  return people.person({ base: BASE, username: username, password: password,
                         name: tag });
}

// The first bar of the page: each tab's address without the realm, and
// whether it is the open one.
function bar(who) {
  log.debug('Entering bar().');
  log.debug('Leaving bar().');
  return who.script(`
    const nav = document.querySelector('.tabbar, .ptabbar');
    return Array.from(nav ? nav.querySelectorAll('a') : []).map(
      function (a) {
        return { to: new URL(a.href).pathname.replace(/^\\/realm\\/[^/]+/, ''),
                 text: a.innerText.trim(),
                 open: a.hasAttribute('aria-current') };
      });
  `);
}

function wide(who) {
  log.debug('Entering wide().');
  log.debug('Leaving wide().');
  return who.script(`
    const root = document.documentElement;
    return root.scrollWidth <= window.innerWidth + 1 ? []
      : Array.from(document.querySelectorAll('body *')).filter(
        function (e) {
          const r = e.getBoundingClientRect();
          return r.width && r.right > window.innerWidth + 1;
        }).slice(0, 8).map(function (e) {
          return e.tagName + '.' + e.className;
        }).concat([root.scrollWidth + ' in ' + window.innerWidth]);
  `);
}

async function theTabs(who) {
  log.debug('Entering theTabs().');
  for (const tab of TABS) {
    await who.open('/admin/' + tab);
    const drawn = await bar(who);
    const menu = await who.script(`
      const bar = document.querySelector('.tabbar');
      return Array.from(document.querySelectorAll('nav a, nav .here'))
        .filter(function (a) { return !bar || !bar.contains(a); })
        .map(function (a) { return a.getAttribute('href') || ''; })
        .filter(function (to) { return /\\/admin\\/agent/.test(to); })
        .map(function (to) { return to.replace(/^.*\\/admin\\//, ''); });
    `);
    check('1. /admin/' + tab + ' is a tab of the one page', function () {
      assert.deepStrictEqual(drawn.map((one) => one.to),
        TABS.map((one) => '/admin/' + one));
      assert.ok(menu.every((one) => one === 'agents'), menu.join());
    });
    if (tab === 'agents' || tab === 'agent-accountability') {
      await picture(who, tab);
    }
  }
  log.debug('Leaving theTabs().');
}

// Finds an entry in a field's own search and takes the one of that name.
async function find(who, form, field, word) {
  log.debug('Entering find(). ' + field);
  const cell = '#fgc-' + field;
  const fgfind = 'fgfind.' + field;
  await who.press('the search for the ' + field, { form: form,
    values: { [fgfind]: word }, button: cell + ' [name=fgsearch]' });
  const got = await who.script(`
    return Array.from(document.querySelectorAll(arguments[0] +
      ' [name=fgadd]')).map(function (b) { return b.value; });
  `, cell);
  const at = got.findIndex((one) => one.toLowerCase().indexOf(
    'uid=' + word.toLowerCase()) >= 0);
  if (at >= 0) {
    await who.press('choosing the ' + field, { form: form, button: cell +
      ' [name=fgadd][value="' + got[at] + '"]' });
  }
  log.debug('Leaving find(). ' + got.length);
  return got;
}

function values(who, names) {
  log.debug('Entering values().');
  log.debug('Leaving values().');
  return who.script(`
    return arguments[0].map(function (name) {
      const e = document.querySelector('.shell form:not(.realmpick) [name="' +
        name + '"]:not([type=hidden])');
      return e ? e.value : null;
    });
  `, names);
}

async function theRegistration(who, w) {
  log.debug('Entering theRegistration().');
  await who.open(NEW);
  await picture(who, 'new');
  const form = 'form:has(#fgc-owner)';
  await who.script(`
    const e = document.querySelector('form:has(#fgc-owner) [name=purpose]');
    e.value = 'Reads the exceptions';
    e.dispatchEvent(new Event('input', { bubbles: true }));
  `);
  const owners = await find(who, form, 'owner', w.alice.username);
  await find(who, form, 'sponsor', w.bob.username);
  await picture(who, 'new-chosen');
  const held = await values(who, ['owner', 'sponsor', 'purpose']);
  check('2. the search finds the owner and the sponsor, and each choice and ' +
        'what was typed outlive the next search', function () {
    assert.strictEqual(owners.length, 1, owners.join(' '));
    assert.ok(held[0].indexOf('uid=' + w.alice.username + ',') === 0,
              held[0]);
    assert.ok(held[1].indexOf('uid=' + w.bob.username + ',') === 0, held[1]);
    assert.strictEqual(held[2], 'Reads the exceptions');
  });
  await who.press('the registration', { form: form,
    values: { displayName: 'Payroll assistant' } });
  const said = await who.told();
  await who.open(AGENTS + '?q=Payroll');
  w.agent = await who.script('const a = document.querySelector(' +
    '".main a[href*=\\"agent=\\"], main a[href*=\\"agent=\\"], ' +
    'td a[href*=\\"agent=\\"]"); return a ? new URL(a.href)' +
    '.searchParams.get("agent") : "";');
  check('2. the agent is registered, and is in the list', function () {
    assert.strictEqual(said.error, '');
    assert.ok(w.agent, 'no agent in the list');
  });
  log.debug('Leaving theRegistration().');
}

function part(who, name) {
  log.debug('Entering part(). ' + name);
  log.debug('Leaving part().');
  return who.script(`
    document.querySelector('.subbar a[href$="#agent-' + arguments[0] +
      '"]').click();
    return Array.from(document.querySelectorAll('.subpanel')).filter(
      function (one) { return one.offsetParent; }).map(function (one) {
        return one.id; });
  `, name);
}

async function theAgent(who, w) {
  log.debug('Entering theAgent().');
  const at = AGENTS + '?agent=' + w.agent;
  await who.open(at);
  for (const name of PARTS) {
    const open = await part(who, name);
    check('3. the tab ' + name + ' shows its part and no other',
      function () {
        assert.deepStrictEqual(open, ['agent-' + name]);
      });
    await picture(who, 'one-' + name);
  }
  await who.open(at + '#agent-people');
  await find(who, 'form:has(#fgc-operators)', 'operators', w.bob.username);
  const open = await who.script('const e = document.querySelector(' +
    '"#fgc-operators"); return !!e && e.getBoundingClientRect().height > 0;');
  const held = await who.script('return Array.from(document' +
    '.querySelectorAll("#fgc-operators [name=operators]")).map(' +
    'function (e) { return e.value; }).filter(Boolean);');
  await picture(who, 'one-find');
  check('3. a search on a tab stays on it, with what was chosen',
    function () {
      assert.strictEqual(open, true);
      assert.strictEqual(held.length, 1, held.join(' '));
      assert.ok(held[0].indexOf('uid=' + w.bob.username + ',') === 0,
                held[0]);
    });
  log.debug('Leaving theAgent().');
}

async function thePortal(w) {
  log.debug('Entering thePortal().');
  await w.bob.open(PORTAL);
  const none = await bar(w.bob);
  await w.alice.open(PORTAL);
  const one = await bar(w.alice);
  await picture(w.alice, 'portal');
  const menu = await w.alice.script('return Array.from(document' +
    '.querySelectorAll(".side a, .side .here")).map(function (a) {' +
    ' return a.textContent.trim(); }).filter(function (text) {' +
    ' return /agent/i.test(text); });');
  const to = (rows) => rows.map((row) => row.to.replace(/^\/portal\//, ''));
  check('4. Agents opens the first tab, and is one entry of the menu',
    function () {
      assert.deepStrictEqual(one.filter((row) => row.open)
        .map((row) => row.to), ['/portal/agent-approvals']);
      assert.deepStrictEqual(menu, ['Agents']);
    });
  check('4. Hosts is there for the owner of one, and for nobody else',
    function () {
      assert.ok(to(one).indexOf('agent-hosts') > 0, to(one).join());
      assert.ok(to(none).indexOf('agent-hosts') < 0, to(none).join());
      assert.ok(to(none).indexOf('agent-delegations') > 0, to(none).join());
    });
  log.debug('Leaving thePortal().');
}

// Follows a tab, as a person does, and waits for its page.
async function follow(who, address) {
  log.debug('Entering follow(). ' + address);
  await who.script('document.querySelector(".agenttabs a[href$=\\"" + ' +
    'arguments[0] + "\\"]").click();', address);
  await who.until('the tab ' + address + ' is drawn', function () {
    return who.script('const a = document.querySelector(' +
      '".agenttabs a[aria-current]"); return !!a && ' +
      'a.pathname.endsWith(arguments[0]);', address);
  });
  log.debug('Leaving follow().');
}

async function whatWasTyped(w) {
  log.debug('Entering whatWasTyped().');
  const read = function () {
    return w.alice.script('const f = document.querySelector(arguments[0]);' +
      ' return f ? f.elements.agent.value : null;', OTHER);
  };
  await w.alice.open(DELEGATIONS);
  await w.alice.script(`
    const f = document.querySelector(arguments[0]);
    f.elements.agent.value = arguments[1];
    f.elements.agent.dispatchEvent(new Event('input', { bubbles: true }));
  `, OTHER, w.agent || 'an-agent');
  await follow(w.alice, '/portal/agent-hosts');
  await follow(w.alice, DELEGATIONS);
  const kept = await read();
  await picture(w.alice, 'portal-delegations');
  await w.alice.open(DELEGATIONS);
  const anew = await read();
  check('5. what was typed is there after a look at another tab, and not ' +
        'in a page loaded anew', function () {
    assert.strictEqual(kept, w.agent || 'an-agent');
    assert.strictEqual(anew, '');
  });
  log.debug('Leaving whatWasTyped().');
}

async function theWidths(w) {
  log.debug('Entering theWidths().');
  const pages = [[w.admin, AGENTS], [w.admin, NEW],
    [w.admin, AGENTS + '?agent=' + w.agent], [w.alice, DELEGATIONS]];
  for (const [who, at] of pages) {
    await who.size(500, 1300);
    await who.open(at);
    const over = await wide(who);
    check('6. ' + at.split('?')[0] + (at.indexOf('?') > 0 ? ' of one agent'
      : '') + ' fits a narrow window', function () {
      assert.deepStrictEqual(over, []);
    });
    await picture(who, 'narrow-' + pages.findIndex((x) => x[1] === at));
  }
  log.debug('Leaving theWidths().');
}

async function theCredential(who, w) {
  log.debug('Entering theCredential().');
  const notice = '#agent-credentials-waiting';
  const client = 'agpg-client-' + STAMP;
  const at = AGENTS + '?agent=' + w.agent;
  await kit.admin(BASE, '/applications/create', { identifier: client,
    kind: 'oauth2-client', name: client, protocols: ['oauth2'],
    fields: { oauthClientId: [client] } });
  await kit.admin(BASE, '/agents/issueCredential', { id: w.agent,
    kind: 'oauth-client', ref: client });
  await who.open(at);
  const pending = await who.shows(notice);
  await who.press('activate', { hidden: { action: 'activate', id: w.agent } });
  const activated = await who.told();
  await who.open(at);
  const waiting = await who.shows(notice);
  await picture(who, 'credential-waiting');
  await who.press('activateCredential', { form: notice + ' form',
    hidden: { action: 'activateCredential', id: w.agent } });
  const done = await who.told();
  await who.open(at);
  const after = await who.shows(notice);
  const row = (await kit.call('GET', BASE + '/admin-api/agents?agent=' +
    encodeURIComponent(w.agent))).json.agent;
  check('7. a pending agent says nothing of a credential that waits',
    function () {
      assert.strictEqual(pending, '');
    });
  check('7. once it is active, the page names the client that is not',
    function () {
      assert.strictEqual(activated.error, '');
      assert.ok(waiting.indexOf(client) >= 0, waiting);
    });
  check('7. the button in the notice activates it, and the notice is gone',
    function () {
      assert.strictEqual(done.error, '');
      assert.strictEqual(after, '');
      assert.strictEqual(row.lifecycle, 'active');
      assert.deepStrictEqual(row.credentials.map(function (one) {
        return [one.ref, one.status];
      }), [[client, 'active']]);
    });
  log.debug('Leaving theCredential().');
}

async function test() {
  log.debug('Entering test().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent pages (#3272)',
    overrides: { 'mail.transport': 'off' } });
  await kit.claimConsole(BASE);
  const w = { admin: await somebody('admin', 'write'),
              alice: await somebody('alice', ''),
              bob: await somebody('bob', '') };
  await kit.admin(BASE, '/agent-hosts/create', {
    displayName: 'Payroll host', owners: [w.alice.username] });
  try {
    await theTabs(w.admin);
    await theRegistration(w.admin, w);
    await theAgent(w.admin, w);
    await thePortal(w);
    await whatWasTyped(w);
    await theWidths(w);
    await theCredential(w.admin, w);
  } finally {
    await w.admin.close();
    await w.alice.close();
    await w.bob.close();
  }
  assert.deepStrictEqual(failed, [], failed.length + ' check(s) failed');
  assert.ok(checks >= 26, 'only ' + checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error('Test failed: ' + ((e && e.stack) || e));
  process.exitCode = 1;
});
