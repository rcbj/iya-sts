// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_reason_control.js
//
// ===========================================================================
// THE LIST A REASON IS CHOSEN FROM KEEPS TO ITS SECTION (#3322), IN A
// BROWSER: `common/web_reason_field.ts` on the console and the portal.
//
// A list is as wide as its longest reason, which in some languages is wider
// than the table cell it stands in. Read by an administrator and a
// supervisor whose language is English, and by two whose is German, at 1280
// and at 500 pixels:
//
// 1. On each page with the control, the list, its box of Other and the table
//    round them are inside every element they stand in, up to the page, or
//    inside one that scrolls. The page itself does not scroll sideways.
// 2. The list can be used: it is not squeezed to nothing.
// 3. No agent page of the console shows a time as the API writes it.
//
// The tables with a control are those of Holds, Approvals and Hardware
// tokens, and the portal's Supervision, so each has a row that asks: an agent
// held on a host, an act that waits for a second person, a token reported
// lost. Development holds no act for a second person (#3670), so the realm
// is built in development, put in product mode for the act that waits, and
// taken back out by an approval, which a second administrator signed in
// beforehand gives: in product its people would need a second factor, a
// plaintext seed file would be refused, and so on.
//
// STS_TEST_SCREENSHOT_DIR keeps pictures; nothing is asserted about one.
//
// EVERY CHECK RUNS, and the job fails at the end with all that did not hold.
// `local: true`: the pages are ours. The realm is removed when it passed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const people = require('./agent_e2e_people.js');
const consoleSignIn = require('./console_signin.js');
const registry = require('./sts_applications.js');

const log = require('bunyan').createLogger({ name: 'sts_reason_control',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const REALM = ('rsn' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = root + '/realm/' + REALM;
const CLIENT = 'reason-' + STAMP.toLowerCase();
const AUDIENCE = 'https://reason-' + STAMP.toLowerCase() + '.example.com';
const GROUP = 'agent-supervisors';
const APPROVALS = '/admin/approvals';
const SUPERVISION = '/portal/agent-supervision';
const PICTURES = process.env.STS_TEST_SCREENSHOT_DIR || '';
const WIDTHS = [1280, 500];
const LANGUAGES = ['en', 'de'];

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

async function person(tag, language, roles, group) {
  log.debug('Entering person(). ' + tag);
  const username = 'rsn-' + tag + '-' + STAMP.toLowerCase();
  const password = 'Reason-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  await kit.admin(BASE, '/users/set-attribute', { user: username,
    attribute: 'preferredLanguage', value: language });
  for (const role of roles) {
    await kit.admin(BASE, '/rbac/grant', { username: username, role: role });
  }
  if (group) {
    await kit.admin(BASE, '/groups/add-member', { group: group,
                                                  member: username });
  }
  log.debug('Leaving person().');
  return people.person({ base: BASE, name: tag, username: username,
                         password: password });
}

// Every control of the page in turn, its tab opened and its box of Other
// open, and what of it or of its table is outside an element round it.
const MEASURE = `
  const out = [];
  let tables = 0;
  const lists = Array.from(document.querySelectorAll('select[data-reason]'));
  const name = function (e) {
    return e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') +
      (e.className ? '.' + String(e.className).replace(/ /g, '.') : '');
  };
  const show = function (e) {
    for (let up = e; up && !e.offsetParent; up = up.parentElement) {
      const to = up.id && document.querySelector('a[href$="#' + up.id + '"]');
      if (to) { to.click(); }
    }
    for (let up = e; up; up = up.parentElement) {
      if (up.tagName === 'DETAILS') { up.open = true; }
    }
  };
  const inside = function (what) {
    let held = what;
    for (let up = what.parentElement; up && up !== document.body;
         up = up.parentElement) {
      const style = getComputedStyle(up);
      if (style.display === 'inline' || style.display === 'contents') {
        continue;
      }
      const mine = held.getBoundingClientRect();
      const box = up.getBoundingClientRect();
      if (/auto|scroll/.test(style.overflowX)) {
        held = up;
      } else if (mine.right > box.right + 1 || mine.left < box.left - 1) {
        out.push(name(what) + ' is ' + Math.round(mine.right - box.right) +
          'px over ' + name(up));
        return;
      }
    }
  };
  lists.forEach(function (list) {
    show(list);
    if (!list.offsetParent) { out.push(name(list) + ' is not seen'); return; }
    list.value = 'other';
    list.dispatchEvent(new Event('change', { bubbles: true }));
    const box = list.parentElement.querySelector('input[type=text]');
    if (!box || !box.offsetParent) { out.push('no box of Other'); return; }
    const table = list.closest('table');
    tables += table ? 1 : 0;
    [list, box, table].filter(Boolean).forEach(inside);
    [list, box].forEach(function (one) {
      const width = one.getBoundingClientRect().width;
      if (width < 120) { out.push(name(one) + ' is ' + width + 'px wide'); }
    });
  });
  const page = document.documentElement;
  if (page.scrollWidth > window.innerWidth + 1) {
    out.push('the page is ' + page.scrollWidth + ' in ' + window.innerWidth);
  }
  return { out: out, lists: lists.length, tables: tables,
           language: page.lang };
`;

// What the page says in all of its tabs, with a time in it as the API has it.
const RAW = `
  const main = document.querySelector('.main, main') || document.body;
  return (main.textContent.match(
    /.{0,40}\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d.{0,12}/g) || []).slice(0, 5);
`;

async function picture(who, name) {
  log.debug('Entering picture(). ' + name);
  if (PICTURES) {
    fs.mkdirSync(PICTURES, { recursive: true });
    fs.writeFileSync(path.join(PICTURES, 'reason-' + name + '.png'),
                     await who.screenshot());
  }
  log.debug('Leaving picture().');
}

async function measured(who, language, page) {
  log.debug('Entering measured(). ' + page.at);
  for (const width of WIDTHS) {
    await who.size(width, 1200);
    await who.open(page.at);
    const got = await who.script(MEASURE);
    await picture(who, page.name + '-' + language + '-' + width);
    check('1. ' + page.name + ', ' + language + ', ' + width +
          ': the control keeps to its section', function () {
      assert.strictEqual(got.language.split('-')[0], language);
      assert.deepStrictEqual(got.out, []);
      assert.ok(got.lists >= 1, 'there is no control');
      assert.ok(got.tables >= page.tables, got.tables + ' in a table');
    });
  }
  log.debug('Leaving measured().');
}

async function written(who, language, pages) {
  log.debug('Entering written().');
  for (const at of pages) {
    await who.open(at);
    const raw = await who.script(RAW);
    check('3. ' + at.replace(/[?].*/, '') + ', ' + language +
          ': no time as the API writes it', function () {
      assert.deepStrictEqual(raw, []);
    });
  }
  log.debug('Leaving written().');
}

// One token of a vendor's file, its secret in the clear: made in the run.
async function lostToken(username) {
  log.debug('Entering lostToken().');
  const made = await kit.admin(BASE, '/hardware-tokens/import-pskc', {
    pskc: '<?xml version="1.0" encoding="UTF-8"?><KeyContainer Version="1.0" ' +
      'xmlns="urn:ietf:params:xml:ns:keyprov:pskc"><KeyPackage><DeviceInfo>' +
      '<Manufacturer>Run Vendor</Manufacturer><SerialNo>RC' +
      STAMP.toUpperCase() + '</SerialNo></DeviceInfo><Key Id="1" ' +
      'Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:totp">' +
      '<AlgorithmParameters><ResponseFormat Length="6" Encoding="DECIMAL"/>' +
      '</AlgorithmParameters><Data><Secret><PlainValue>' +
      crypto.randomBytes(20).toString('base64') + '</PlainValue></Secret>' +
      '<Time><PlainValue>0</PlainValue></Time><TimeInterval><PlainValue>30' +
      '</PlainValue></TimeInterval></Data></Key>' +
      '</KeyPackage></KeyContainer>' });
  const key = made.imported[0].key;
  // The register has a token once it is somebody's.
  await kit.admin(BASE, '/hardware-tokens/assign-oath', { key: key,
                                                          username: username });
  await kit.admin(BASE, '/hardware-tokens/lost', { key: key });
  log.debug('Leaving lostToken().');
}

function twoPersons(on) {
  log.debug('Entering twoPersons(). ' + on);
  log.debug('Leaving twoPersons().');
  return kit.call('POST', root + '/admin-api/realms/set', { id: REALM,
    key: 'admin.dualControl', value: String(on) });
}

async function world(w) {
  log.debug('Entering world().');
  await kit.claimConsole(BASE);
  await kit.admin(BASE, '/groups/create', { group: GROUP });
  await kit.admin(BASE, '/config/set', { key: 'roles.agentSupervisorGroup',
                                         value: GROUP });
  for (const language of LANGUAGES) {
    w[language] = {
      admin: await person('admin-' + language, language,
                          ['read', 'write', 'security']),
      supervisor: await person('super-' + language, language, [], GROUP) };
  }
  w.owner = await person('owner', 'en', []);
  const dn = await kit.personDn(BASE, w.owner.username);
  await kit.admin(BASE, '/applications/create', { identifier: AUDIENCE,
    kind: 'oauth2-resource-server', name: 'Orders', protocols: ['oauth2'],
    fields: { oauthAudience: [AUDIENCE] } });
  await kit.admin(BASE, '/applications/create', { identifier: CLIENT,
    kind: 'oauth2-client', name: CLIENT, protocols: ['oauth2'],
    fields: { oauthClientId: [CLIENT],
      oauthClientSecret: 'Reason-secret-' + STAMP,
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: ['client_credentials'] } });
  w.agent = await kit.agent(BASE, w.owner.username, CLIENT, 'Files orders',
                            'Order clerk');
  w.host = await kit.host(BASE, dn, CLIENT);
  w.delegation = (await kit.delegate(BASE, dn, w.agent.urn, dn,
                                     { audiences: [AUDIENCE] })).id;
  await kit.admin(BASE, '/agent-holds/place', { userId: w.owner.username,
    hostId: w.host.id, reason: 'It is being investigated.' });
  await lostToken(w.owner.username);
  log.debug('Leaving world().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(root, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'Reasons in tables',
    overrides: { 'mail.transport': 'off' } });
  const w = {};
  let held = false;
  try {
    await world(w);
    // The second administrator, signed in while the realm is in
    // development, approves the way back out of product below.
    const second = await consoleSignIn.signInToTheConsole(BASE,
      'rsn-second-' + STAMP.toLowerCase(), log, { grant: 'write' });
    const on = await twoPersons(true);
    assert.strictEqual(on.status, HttpStatus.OK, on.text.slice(0, 300));
    held = true;
    // Into product mode, which is not held, for the act that waits.
    const mode = function (value) {
      return kit.call('POST', root + '/admin-api/realms/set',
                      { id: REALM, key: 'global.mode', value: value });
    };
    const product = await mode('product');
    assert.strictEqual(product.status, HttpStatus.OK,
                       product.text.slice(0, 300));
    const waits = await kit.call('POST', BASE + '/admin-api/rbac/grant',
      { username: w.owner.username, role: 'write' });
    // The realm is in product mode, so the grant waits (#3670).
    assert.strictEqual(waits.status, HttpStatus.ACCEPTED,
                       waits.text.slice(0, 300));
    // And back out of it, which waits too, approved by the second.
    const back = await mode('development');
    assert.strictEqual(back.status, HttpStatus.ACCEPTED,
                       back.text.slice(0, 300));
    const approved = await second.api('POST',
      BASE + '/admin-api/approvals/approve', { id: back.json.approval.id });
    assert.strictEqual(approved.status, HttpStatus.OK,
                       JSON.stringify(approved.json).slice(0, 300));
    const one = '/admin/agents?agent=' + w.agent.id;
    const relation = '/admin/agent-delegations?relationship=' + w.delegation;
    for (const language of LANGUAGES) {
      const who = w[language];
      for (const page of [
        { name: 'holds', at: '/admin/agent-holds', tables: 1 },
        { name: 'approvals', at: APPROVALS, tables: 1 },
        { name: 'tokens', at: '/admin/hardware-tokens', tables: 1 },
        { name: 'agent', at: one, tables: 0 },
        { name: 'delegation', at: relation, tables: 0 }]) {
        await measured(who.admin, language, page);
      }
      await who.admin.size(1280, 1200);
      await written(who.admin, language, ['agents', 'agent-hosts',
        'agent-delegations', 'agent-holds', 'agent-platforms',
        'agent-standing', 'agent-risk', 'agent-accountability',
        'approvals'].map((name) => '/admin/' + name).concat([one, relation,
        '/admin/agent-hosts?host=' + encodeURIComponent(w.host.id)]));
      await measured(who.supervisor, language, { name: 'supervision',
        at: SUPERVISION, tables: 1 });
    }
  } finally {
    // Off again, which is an act it holds, so that the realm can go.
    if (held) {
      const off = await twoPersons(false);
      if (off.status === HttpStatus.ACCEPTED) {
        await w.en.admin.open(APPROVALS);
        await w.en.admin.press('the approval', {
          form: 'form[method="post"]', hidden: { action: 'approve',
            id: off.json.approval.id } });
        assert.strictEqual((await w.en.admin.told()).error, '');
      }
    }
    for (const who of [w.owner].concat(LANGUAGES.map((one) => w[one])
      .filter(Boolean).flatMap((one) => [one.admin, one.supervisor]))) {
      if (who) {
        await who.close();
      }
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 48, 'only ' + checks + ' checks ran');
  log.info('sts_reason_control: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_reason_control failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
