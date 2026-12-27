// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_sign_in_interrupted.js
//
// ===========================================================================
// AN ACT THAT A SIGN-IN INTERRUPTS, IN A BROWSER (#3028).
//
// A page is open, the session is ended somewhere else, and the person presses
// a button. They sign in again on the page. In a throwaway realm:
//
//   1. the console, on an application with three client certificates, each
//      with its own form to revoke it: the reason chosen is back on its own
//      row, the page says that nothing was sent, and nothing was;
//   2. and where that certificate was revoked meanwhile, the reason is on no
//      other row, and the page says to check;
//   3. the reports application, on a definition: the box ticked is back;
//   4. and is not where the definition was changed meanwhile;
//   5. a save is two requests. Where the second one is interrupted, the page
//      says that the definition was saved and its sharing was not.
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
const reportSignin = require('./report_signin.js');

const log = require('bunyan').createLogger({ name: 'sts_sign_in_interrupted',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = kit.stamp();
const REALM = ('intr' + STAMP).toLowerCase().replace(/[^a-z0-9]/g, '')
  .slice(0, 30);
const BASE = root + '/realm/' + REALM;
const CLIENT = 'interrupted-' + STAMP.toLowerCase();
const REASON = 'keyCompromise';
const RESTORED = 'The choices on this page were put back, and nothing was sent';
const UNSENT = 'nothing was sent. “{act}” still has to be done: check the page';
const UNSHARED = 'The definition was saved, but the groups it is shared with ' +
  'were not changed.';
// Holds a definition's second request back until the job lets it go.
const HOLD = 'const real = window.fetch; window.fetch = function (to, how) {' +
  ' const self = this; const url = String((to && to.url) || to);' +
  ' if (!window.holdShare || !/\\/share$/.test(url)) {' +
  ' return real.call(self, to, how); } window.shareHeld = true;' +
  ' return new Promise(function (go) { const t = setInterval(function () {' +
  ' if (window.shareGo) { clearInterval(t); go(real.call(self, to, how)); }' +
  ' }, 50); }); };';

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

async function person(name, prepare) {
  log.debug('Entering person(). ' + name);
  const username = name + '-' + STAMP.toLowerCase();
  const password = 'Interrupted-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(BASE, username, password);
  await prepare(username);
  log.debug('Leaving person().');
  return people.person({ base: BASE, name: name, username: username,
                         password: password });
}

// Every session of the realm ends, as an administrator elsewhere ends them.
async function endSessions() {
  log.debug('Entering endSessions().');
  await kit.admin(BASE, '/sessions/end-all', {});
  log.debug('Leaving endSessions().');
}

// The message at the head of the page. Not any `.ok` or `.err` of it: the
// console has a line on who is signed in, and a shell that is still being
// drawn holds a note for browsers that cannot draw it.
function note(who) {
  log.debug('Entering note().');
  log.debug('Leaving note().');
  return who.script('const said = function (kind) { return Array.from(' +
    'document.querySelectorAll(".shell .flash ." + kind + ' +
    '", #report .flash ." + kind)).map(function (e) {' +
    ' return e.innerText; }).join(" "); };' +
    ' return { ok: said("ok"), error: said("err") };');
}

// The page after the sign-in, once it says something.
async function comesBack(who, page) {
  log.debug('Entering comesBack().');
  let said = { ok: '', error: '' };
  await who.signsIn(async function () {
    const at = await who.script('return location.pathname;');
    if (at.indexOf(page) < 0 || at.indexOf('/authn/') >= 0) {
      return false;
    }
    said = await note(who);
    return !!(said.ok || said.error);
  });
  log.debug('Leaving comesBack().');
  return said;
}

// --- the console -----------------------------------------------------------

// The rows' forms: the certificate each one names, and the reason chosen.
const ROWS = 'const rows = Array.from(document.forms).filter(function (f) {' +
  ' return f.elements.action && f.elements.action.value ===' +
  ' "revoke-tls-client-certificate"; });';

function reasons(who) {
  log.debug('Entering reasons().');
  log.debug('Leaving reasons().');
  return who.script(ROWS + 'return rows.map(function (f) { return [' +
    'f.elements.serialHex.value, f.elements.reason.value]; });');
}

async function revokes(who, page, meanwhile) {
  log.debug('Entering revokes().');
  await who.open(page);
  await who.until('the certificates are listed', async function () {
    if ((await reasons(who)).length > 1) {
      return true;
    }
    throw new Error('at ' + await who.script(
      'return location.search + location.hash;'));
  });
  const before = await reasons(who);
  const serial = before[1][0];
  assert.notStrictEqual(before[1][1], REASON);
  await endSessions();
  await who.script(ROWS + 'const f = rows[1];' +
    ' f.elements.reason.value = arguments[0];' +
    ' f.querySelector("button[type=submit]").click();', REASON);
  await who.until('the console says that the session has ended', function () {
    return who.script('return !!document.querySelector(' +
      '"[data-reauth=page]");');
  });
  if (meanwhile) {
    await meanwhile(serial);
  }
  await who.script('document.querySelector("[data-reauth=page]").click();');
  const said = await comesBack(who, '/admin/applications');
  log.debug('Leaving revokes().');
  return { before: before, serial: serial, said: said,
           after: await reasons(who) };
}

async function theConsole(w) {
  log.debug('Entering theConsole().');
  const page = '/admin/applications?application=' + CLIENT +
    '#tab-credentials';
  const kept = await revokes(w.admin, page);
  check('1. the console says that nothing was sent', function () {
    assert.ok(kept.said.ok.indexOf(RESTORED) >= 0, JSON.stringify(kept.said));
  });
  check('1. the reason is back on its own row and on no other, and no ' +
    'certificate was revoked', function () {
    assert.strictEqual(kept.before.length, 3);
    assert.deepStrictEqual(kept.after, kept.before.map(function (row, i) {
      return i === 1 ? [row[0], REASON] : row;
    }));
  });
  const gone = await revokes(w.admin, page, function (serial) {
    return kit.admin(BASE, '/applications/revoke-tls-client-certificate',
      { application: CLIENT, serialHex: serial, reason: 'cessationOfOperation' });
  });
  check('2. where that row has gone, the reason is on no other', function () {
    assert.deepStrictEqual(gone.after, gone.before.filter(function (row) {
      return row[0] !== gone.serial;
    }));
    assert.strictEqual(gone.after.length, 2);
  });
  check('2. and the console says to check the page', function () {
    assert.ok(gone.said.error.indexOf(UNSENT.replace('{act}', 'Revoke')) >= 0,
              JSON.stringify(gone.said));
  });
  log.debug('Leaving theConsole().');
}

// --- the reports application -------------------------------------------------

async function reportCall(who, method, at, body) {
  log.debug('Entering reportCall(). ' + method + ' ' + at);
  const session = await reportSignin.signInToReport(BASE, who.username, null,
    { password: who.password });
  const url = BASE + '/report-api' + at;
  let r = null;
  for (let i = 0; i < 2; i += 1) {
    r = await fetch(url, { method: method, headers: {
      'Content-Type': 'application/json', Accept: 'application/json',
      Authorization: 'DPoP ' + session.token,
      DPoP: session.key.proof(method, url, session.token) },
    body: body === undefined ? undefined : JSON.stringify(body) });
    session.key.keepNonce(r);
    if (r.status !== HttpStatus.UNAUTHORIZED) {
      break;
    }
  }
  const text = await r.text();
  assert.strictEqual(r.status, HttpStatus.OK, method + ' ' + at + ': ' +
                     text.slice(0, 400));
  log.debug('Leaving reportCall().');
  return JSON.parse(text);
}

const FORM = 'const f = document.querySelector(' +
  '"form[data-form=definition]");';

async function opened(who, at) {
  log.debug('Entering opened().');
  await who.open(at);
  await who.until('the definition is drawn', function () {
    return who.script(FORM + 'return !!f && !!document.querySelector(' +
      '"[data-group-results] *");');
  });
  log.debug('Leaving opened().');
}

function ticked(who) {
  log.debug('Entering ticked().');
  log.debug('Leaving ticked().');
  return who.script(FORM + 'return !!f && f.elements.notify.checked;');
}

async function saves(who, definition, meanwhile) {
  log.debug('Entering saves().');
  const at = '/report/definitions/' + definition.id;
  await opened(who, at);
  await endSessions();
  if (meanwhile) {
    await meanwhile();
  }
  await who.script(FORM + 'f.elements.notify.click();' +
    'f.querySelector("button[type=submit]").click();');
  const said = await comesBack(who, at);
  const out = { said: said, ticked: await ticked(who),
    stored: (await reportCall(who, 'GET', '/definitions/' + definition.id))
      .definition };
  log.debug('Leaving saves().');
  return out;
}

async function theReports(w) {
  log.debug('Entering theReports().');
  const write = { name: 'People', schedule: '', scheduleEnabled: false,
    notify: false, document: { source: 'users', select: ['username'] } };
  const made = (await reportCall(w.reader, 'POST', '/definitions', write))
    .definition;
  const kept = await saves(w.reader, made);
  check('3. the reports application says that nothing was sent, and the box ' +
    'is ticked again', function () {
    assert.ok(kept.said.ok.indexOf(RESTORED) >= 0, JSON.stringify(kept));
    assert.strictEqual(kept.ticked, true);
    assert.strictEqual(kept.stored.notify, false);
  });
  const moved = await saves(w.reader, made, function () {
    return reportCall(w.reader, 'POST', '/definitions/' + made.id,
                      Object.assign({}, write, { name: 'Everybody' }));
  });
  check('4. where the definition was changed meanwhile the box stays off, ' +
    'and the page says to check', function () {
    assert.ok(moved.said.error.indexOf(UNSENT.replace('{act}', 'Save')) >= 0,
              JSON.stringify(moved));
    assert.strictEqual(moved.ticked, false);
    assert.strictEqual(moved.stored.notify, false);
  });
  await shares(w.reader, made);
  log.debug('Leaving theReports().');
}

async function shares(who, definition) {
  log.debug('Entering shares().');
  const at = '/report/definitions/' + definition.id;
  await who.everyPage(HOLD);
  await opened(who, at);
  // The page holds its permission to write after this one.
  await who.press('a save', { form: 'form[data-form=definition]' });
  await who.until('it is saved', async function () {
    return (await note(who)).ok.indexOf('Saved') >= 0;
  });
  await who.until('the definition is drawn again', function () {
    return who.script(FORM + 'return !!f;');
  });
  await who.script('window.holdShare = true;' + FORM +
    'f.elements.name.value = "Renamed";' +
    'f.querySelector("button[type=submit]").click();');
  await who.until('the definition is saved and its sharing waits',
    function () {
      return who.script('return !!window.shareHeld;');
    });
  await endSessions();
  // The first save's bubble goes, so that what is read next is said after it.
  await who.script('document.querySelectorAll("#report .flash .ok, ' +
    '.shell .flash .ok").forEach(function (e) { e.remove(); });' +
    ' window.shareGo = true;');
  const said = await comesBack(who, at);
  const name = await who.script(FORM +
    'return f ? f.elements.name.value : "";');
  check('5. the page says that the definition was saved and its sharing was ' +
    'not', function () {
    assert.ok(said.error.indexOf(UNSHARED) >= 0, JSON.stringify(said));
    assert.ok(said.error.indexOf('nothing was sent') < 0, said.error);
    assert.strictEqual(name, 'Renamed');
  });
  log.debug('Leaving shares().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(root, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'Interrupted acts',
    overrides: { 'mail.transport': 'off' } });
  const w = {};
  try {
    await kit.claimConsole(BASE);
    w.admin = await person('admin', function (username) {
      return kit.admin(BASE, '/rbac/grant', { username: username,
                                              role: 'write' });
    });
    w.reader = await person('reader', function (username) {
      return kit.admin(BASE, '/groups/add-member', { group: 'report-users',
                                                     member: username });
    });
    await kit.admin(BASE, '/applications/create', { identifier: CLIENT,
      kind: 'oauth2-client', name: CLIENT, protocols: ['oauth2'],
      fields: { oauthClientId: [CLIENT],
        oauthTokenEndpointAuthMethod: 'tls_client_auth',
        oauthGrantType: ['client_credentials'] } });
    for (const label of ['first', 'second', 'third']) {
      await kit.admin(BASE, '/applications/issue-tls-client-certificate',
        { application: CLIENT, password: 'Interrupted-' + kit.stamp(),
          keyAlg: 'ec-p256', label: label });
    }
    await theConsole(w);
    await theReports(w);
  } finally {
    for (const name of ['admin', 'reader']) {
      if (w[name]) {
        await w[name].close();
      }
    }
  }
  assert.deepStrictEqual(failed, [], failed.length + ' of ' + checks +
    ' checks failed');
  assert.ok(checks >= 7, 'only ' + checks + ' checks ran');
  log.info('sts_sign_in_interrupted: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

main().then(function () {
  process.exit(0);
}, function (e) {
  log.error('sts_sign_in_interrupted failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
