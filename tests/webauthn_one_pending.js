// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// ===========================================================================
// tests/webauthn_one_pending.js — ONE WEBAUTHN REQUEST AT A TIME IN THE
// SIGN-IN RUNTIME (#660, rcbj 2026-10-16: "OperationError: A request is already
// pending" on /authn/webauthn, in a loop).
//
// A document holds one WebAuthn request, and an aborted one is pending until
// its promise settles. The username screen's passkey autofill (conditional
// mediation) stayed pending after a password, because the passkey step is
// drawn in place, so every press of the step's button was refused. Against
// `authn/web_authn.ts` with a browser that keeps that rule:
//   1. a page drawn without the autofill aborts it;
//   2. the step's ceremony waits for the aborted autofill to settle, and is
//      not refused;
//   3. where the browser still refuses it just after the abort, it is asked
//      once more, and only once;
//   4. a second press while a ceremony is open starts nothing;
//   5. an autofill the browser refused is not left recorded as in flight;
//   6. a password submitted ends the autofill, and a passkey answered after
//      it is not sent for the sign-in the password has (#3028);
//   7. one already sent when the password goes is refused by the service, and
//      that refusal is not drawn over the password's own next step;
//   8. and with no form submitted, the autofill's passkey is sent and its
//      answer followed, a refusal included;
//   9. the password form pressed again while its first press is on its way,
//      or while the step it led to is not drawn yet, sends nothing;
//  10. and once a refusal is drawn, the form sends again (#3028).
// ===========================================================================
'use strict';
const WebSurface = require('../common/web_surface');
const AuthnSurface = require('../authn/web_authn');
const log = require('bunyan').createLogger({ name: 'webauthn_one_pending',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

function wait(ms) {
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function bytes() {
  return new Uint8Array([1, 2, 3]).buffer;
}

function assertion() {
  return { id: 'cred', rawId: bytes(), type: 'public-key',
    response: { clientDataJSON: bytes(), authenticatorData: bytes(),
                signature: bytes(), userHandle: null } };
}

// A browser's credentials container with one pending request per document.
// An aborted request settles `settleMs` later, and the document is busy for
// `stickyMs` after that.
function fakeCredentials(settleMs, stickyMs) {
  log.debug("Entering fakeCredentials().");
  const c = { pending: false, busyUntil: 0, calls: [], refused: 0,
              answerConditional: null };
  const call = function (kind, ask) {
    c.calls.push({ kind: kind, mediation: ask.mediation || '' });
    if (c.pending || Date.now() < c.busyUntil) {
      c.refused++;
      const e = new Error('A request is already pending.');
      e.name = 'OperationError';
      return Promise.reject(e);
    }
    c.pending = true;
    if (ask.mediation !== 'conditional') {
      return new Promise(function (resolve) {
        setTimeout(function () {
          c.pending = false;
          resolve(assertion());
        }, 5);
      });
    }
    return new Promise(function (resolve, reject) {
      const done = function () {
        c.pending = false;
        c.busyUntil = Date.now() + stickyMs;
      };
      if (c.answerConditional) {
        const answer = c.answerConditional;
        setTimeout(function () {
          done();
          reject(answer);
        }, 1);
        return;
      }
      ask.signal.addEventListener('abort', function () {
        setTimeout(function () {
          done();
          const e = new Error('aborted');
          e.name = 'AbortError';
          reject(e);
        }, settleMs);
      });
    });
  };
  c.get = function (ask) {
    return call('get', ask);
  };
  c.create = function (ask) {
    return call('create', ask);
  };
  log.debug("Leaving fakeCredentials().");
  return c;
}

// The sign-in screen over a browser whose autofill is answered when the test
// says so, the service's answers held the same way: `sent` is every POST and
// `followed` every answer the page went on with.
function signInScreen() {
  log.debug("Entering signInScreen().");
  const held = {};
  const s = surfaceWith({ get: function () {
    return new Promise(function (resolve) {
      held.passkey = resolve;
    });
  } });
  delete s.armPasskey;
  delete s.sendPasskey;
  s.env.location = { pathname: '/authn/login', search: '?authn=a1',
                     href: 'https://sts.example/authn/login?authn=a1' };
  s.followed = [];
  s.next = function (answer) {
    s.followed.push(answer.json.from);
    return Promise.resolve();
  };
  s.ensureIndex = function () {
    return Promise.resolve(true);
  };
  s.operationFor = function () {
    return { path: '/authn-api/pending/{id}/login' };
  };
  s.formFields = function () {
    return { username: 'someone', password: 'something' };
  };
  s.send = function (path) {
    s.sent.push(path);
    if (/\/options$/.test(path)) {
      return Promise.resolve({ status: HttpStatus.OK, json: { ok: true,
        rpId: 'localhost', challenge: 'AQID', options: {} } });
    }
    return new Promise(function (resolve) {
      held[/\/login$/.test(path) ? 'login' : 'sent'] = resolve;
    });
  };
  s.login = function () {
    return s.submit({ getAttribute: function () {
      return null;
    } }, null);
  };
  s.held = held;
  log.debug("Leaving signInScreen().");
  return s;
}

function passkeysSent(s) {
  log.debug("Entering passkeysSent().");
  log.debug("Leaving passkeysSent().");
  return s.sent.filter(function (path) {
    return /\/passkey$/.test(path);
  }).length;
}

const ACCEPTED = { status: HttpStatus.OK, json: { ok: true, from: 'login' } };
const SPENT = { status: HttpStatus.BAD_REQUEST,
                json: { ok: false, from: 'passkey' } };

// The runtime over that browser, with its server calls answered here.
function surfaceWith(credentials) {
  log.debug("Entering surfaceWith().");
  const element = { getAttribute: function () {
    return null;
  } };
  const env = {
    location: { pathname: '/authn/webauthn', search: '?mfa=m1',
                href: 'https://sts.example/authn/webauthn?mfa=m1' },
    document: { documentElement: element, body: element,
                getElementById: function () {
                  return null;
                },
                querySelector: function () {
                  return null;
                } },
    window: { AbortController: AbortController, setTimeout: setTimeout,
              clearTimeout: clearTimeout },
    navigator: { languages: ['en'], credentials: credentials }
  };
  const s = new AuthnSurface(env);
  s.sent = [];
  s.walletFlow = { onPut: function () {
    return undefined;
  } };
  s.idHere = function () {
    return 'm1';
  };
  s.send = function (path, body) {
    s.sent.push(path);
    if (/\/options$/.test(path)) {
      return Promise.resolve({ status: HttpStatus.OK, json: { ok: true, mode:
                             'get',
        rpId: 'localhost', challenge: 'AQID', allow: [], options: {} } });
    }
    return Promise.resolve({ status: HttpStatus.OK, json: { ok: true, body:
                           body } });
  };
  s.next = function () {
    return Promise.resolve();
  };
  s.armPasskey = function () {
    return Promise.resolve({ challenge: 'AQID', rpId: 'localhost',
                             options: {} });
  };
  s.sendPasskey = function () {
    return Promise.resolve();
  };
  log.debug("Leaving surfaceWith().");
  return s;
}

async function run(t) {
  log.debug("Entering run().");
  // The page itself is not drawn here: only what put() runs after it.
  const drawPage = WebSurface.prototype.put;
  WebSurface.prototype.put = function () {
    return undefined;
  };
  try {
    t.log.info('=== 1-2. the step after a password, the autofill pending ===');
    const browser = fakeCredentials(30, 0);
    const s = surfaceWith(browser);
    s.passkey(true);
    await wait(5);
    t.check(browser.pending && s.pendingAutofill,
            '1a. the username screen\'s autofill is pending');
    s.put('', '', { view: {} });
    t.check(!s.pendingAutofill,
            '1b. a page drawn without the autofill aborts it');
    await s.stepPasskey('');
    const step = browser.calls.filter(function (c) {
      return c.mediation === '';
    });
    t.check(browser.refused === 0 && step.length === 1 &&
            s.sent.indexOf('/authn-api/mfa/m1/webauthn') >= 0,
            '2. the step\'s ceremony waited for the abort to settle and ' +
            'was not refused as pending',
            JSON.stringify({ refused: browser.refused, calls: browser.calls,
                             sent: s.sent }));

    t.log.info('=== 3. refused once just after the abort ===');
    const sticky = fakeCredentials(5, 100);
    const s3 = surfaceWith(sticky);
    s3.passkey(true);
    await wait(5);
    await s3.stepPasskey('');
    const answered = s3.sent.indexOf('/authn-api/mfa/m1/webauthn') >= 0;
    t.check(sticky.refused === 1 && answered &&
            sticky.calls.filter(function (c) {
              return c.mediation === '';
            }).length === 2,
            '3. a ceremony refused as pending just after the abort is ' +
            'asked once more',
            JSON.stringify({ refused: sticky.refused, calls: sticky.calls }));

    t.log.info('=== 4. a second press ===');
    const plain = fakeCredentials(5, 0);
    const s4 = surfaceWith(plain);
    await Promise.all([s4.stepPasskey(''), s4.stepPasskey('')]);
    t.check(plain.calls.length === 1 && plain.refused === 0 &&
            s4.sent.filter(function (p) {
              return /\/options$/.test(p);
            }).length === 1,
            '4. a second press while a ceremony is open starts nothing',
            JSON.stringify({ calls: plain.calls, sent: s4.sent }));

    t.log.info('=== 5. a refused autofill ===');
    const refusing = fakeCredentials(5, 0);
    const declined = new Error('not allowed');
    declined.name = 'NotAllowedError';
    refusing.answerConditional = declined;
    const s5 = surfaceWith(refusing);
    await s5.passkey(true);
    t.check(!s5.pendingAutofill && !refusing.pending,
            '5. an autofill the browser refused is not left as in flight');

    t.log.info('=== 6. a passkey answered after the password went ===');
    const s6 = signInScreen();
    const auto6 = s6.passkey(true);
    await wait(5);
    const login6 = s6.login();
    await wait(5);
    s6.held.passkey(assertion());
    s6.held.login(ACCEPTED);
    await Promise.all([Promise.race([auto6, wait(50)]), login6]);
    t.check(passkeysSent(s6) === 0 && s6.followed.join() === 'login',
            '6. a password submitted ends the autofill: its passkey is not ' +
            'sent, and the page follows the password',
            JSON.stringify({ sent: s6.sent, followed: s6.followed }));

    t.log.info('=== 7. a passkey already sent when the password went ===');
    const s7 = signInScreen();
    const auto7 = s7.passkey(true);
    await wait(5);
    s7.held.passkey(assertion());
    await wait(5);
    const login7 = s7.login();
    await wait(5);
    s7.held.login(ACCEPTED);
    await login7;
    s7.held.sent(SPENT);
    await auto7;
    t.check(passkeysSent(s7) === 1 && s7.followed.join() === 'login',
            '7. the refusal of a passkey that came second is not drawn over ' +
            'the password\'s next step',
            JSON.stringify({ sent: s7.sent, followed: s7.followed }));

    t.log.info('=== 8. a passkey alone ===');
    const s8 = signInScreen();
    const auto8 = s8.passkey(true);
    await wait(5);
    s8.held.passkey(assertion());
    await wait(5);
    s8.held.sent(SPENT);
    await auto8;
    t.check(passkeysSent(s8) === 1 && s8.followed.join() === 'passkey' &&
            !s8.pendingAutofill,
            '8. with no form submitted the autofill\'s passkey is sent, and ' +
            'its answer followed',
            JSON.stringify({ sent: s8.sent, followed: s8.followed }));

    t.log.info('=== 9-10. the password form pressed again ===');
    const s9 = signInScreen();
    let drawn = null;
    s9.next = function (answer) {
      s9.followed.push(answer.json.from);
      return new Promise(function (resolve) {
        drawn = resolve;
      });
    };
    const first = s9.login();
    await wait(5);
    await Promise.race([s9.login(), wait(20)]);
    const onItsWay = s9.sent.length;
    s9.held.login(ACCEPTED);
    await wait(5);
    await Promise.race([s9.login(), wait(20)]);
    t.check(onItsWay === 1 && s9.sent.length === 1 && !!drawn,
            '9. pressed again before the next step is drawn, the password ' +
            'form sends nothing', JSON.stringify(s9.sent));
    drawn();
    await first;
    s9.login();
    await wait(5);
    t.check(s9.sent.length === 2,
            '10. once the answer is drawn, the form sends again',
            JSON.stringify(s9.sent));
  } finally {
    WebSurface.prototype.put = drawPage;
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'webauthn_one_pending',
  describe: 'The sign-in runtime holds one WebAuthn request at a time: the ' +
            'autofill aborted when its page goes, the step\'s ceremony ' +
            'after it settles, one retry, one press',
  run: run
};
