// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: multi_account_sessions.js
//
// ===========================================================================
// SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561): THE ACCOUNT SET AND
// WHICH SESSION A REQUEST ACTS AS.
//
// `authn/CLAUDE.md`, *Several signed-in accounts in one browser*, is the
// design; this file is the contract of its first two delivery steps — the
// plan's *Tests* row for this file:
//
//   0. the setting is ON BY DEFAULT since 2026-10-20 (#751); every part
//      that holds the old behaviour sets it off explicitly.
//   1. with `authn.multipleAccounts` OFF, a different person signing in
//      ends the browser's session exactly as before, and nothing of the set
//      exists (no cookie, no row);
//   2. ON, two people in one cookie jar both stay live, and a request that
//      names neither is answered nobody, with `accountChoiceNeeded()`
//      saying `ambiguous`;
//   3. a hint chooses silently, and a hint naming nobody here NEVER falls
//      back to another account;
//   4. the same person signing in again re-authenticates the session the
//      set holds for them, whichever session the cookie names;
//   5. a selection ticket is spent once, only for its own set and path, and
//      is taken off the request;
//   6. the picker: ambiguity routes there, select resumes the flow with a
//      ticket and makes the account the default, a dead account is refused;
//   7. a sign-out, an expiry and the clean-up job move an account to
//      remembered; forget takes only a remembered one;
//   8. the full-set rule: the oldest remembered is dropped, and a set of
//      live accounts refuses (STS-AUTHN-0340);
//   9. a browser holding a session and no set gets one around it (D12);
//  10. the account list and the audit actor name no sid but the session;
//  11. a set that cannot be read acts as nobody and its picker answers 503
//      with Retry-After (rcbj's decision 3) — and section 6 asserts that
//      every selection rotates the set's handle (decision 1).
//  12. the portal's wallet enrolment (2026-10-20, rcbj on 8081): with two
//      accounts live it names its own as `login_hint` and is admitted; with
//      no hint, or one naming nobody here, it is refused (STS-VC-0093).
//  13. a cookie that does not decode (`x=%E0%A4%A`, any name) is skipped:
//      the browser's own cookies are read, the set is not "unreadable"
//      (no 503, no STS-AUTHN-0344) and the picker's act answers rather
//      than throwing (2026-11-14, #444's D12).
//  14. a session ended between its read and the set's stamp is not
//      written back: the stamp never brings a session back (2026-11-14).
//
// WHY IN PROCESS. Which row a session is, what the set holds and whether a
// ticket was spent are facts about the stores; an HTTP caller sees cookies
// that work or do not. The protocols' own paths through this — the OIDC
// authorization endpoint, SAML, the sign-out — are the `local: true` job
// the plan names for later steps.
// ===========================================================================

delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const config = require('../common/config');
const authn = require('../authn/authn');
const AccountSets = require('../authn/account_sets');

// This file's own logger, for the Entering/Leaving lines the code style asks
// for. Its level is LOG_LEVEL, which is also what the harness reads.
const log = require('bunyan').createLogger({ name: 'multi_account_sessions',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

// ---------------------------------------------------------------------------
// A browser: a cookie jar, and the requests and responses it makes. A
// response's Set-Cookie behaves as express's does — `set()` REPLACES every
// Set-Cookie on it, `append()` adds one — because the order the session
// cookie and the set's cookie are written in is part of what is asserted.
// ---------------------------------------------------------------------------
function fakeRes() {
  log.debug("Entering fakeRes().");
  const res = { cookies: [], locals: {}, headersSent: false,
                statusCode: HttpStatus.OK, body: null, where: '' };
  res.set = function (name, value) {
    log.debug("Entering set().");
    log.debug("Leaving set().");
    if (String(name).toLowerCase() === 'set-cookie') {
      res.cookies = [String(value)];
    }
    return res;
  };
  res.append = function (name, value) {
    log.debug("Entering append().");
    log.debug("Leaving append().");
    if (String(name).toLowerCase() === 'set-cookie') {
      res.cookies.push(String(value));
    }
    return res;
  };
  res.status = function (code) {
    log.debug("Entering status().");
    log.debug("Leaving status().");
    res.statusCode = code;
    return res;
  };
  res.type = function () {
    log.debug("Entering type().");
    log.debug("Leaving type().");
    return res;
  };
  res.send = function (body) {
    log.debug("Entering send().");
    log.debug("Leaving send().");
    res.body = body;
    res.headersSent = true;
    return res;
  };
  res.location = function (url) {
    log.debug("Entering location().");
    log.debug("Leaving location().");
    res.where = String(url);
    return res;
  };
  res.get = function (name) {
    log.debug("Entering get().");
    log.debug("Leaving get().");
    return String(name).toLowerCase() === 'location' ? res.where : undefined;
  };
  res.removeHeader = function () {
    log.debug("Entering removeHeader().");
    log.debug("Leaving removeHeader().");
    res.where = '';
  };
  res.redirect = function (code, url) {
    log.debug("Entering redirect().");
    log.debug("Leaving redirect().");
    res.statusCode = code;
    res.where = String(url);
  };
  log.debug("Leaving fakeRes().");
  return res;
}

function browser() {
  log.debug("Entering browser().");
  const jar = {};
  const b = {
    jar: jar,
    // A request from this browser, for `url`, with its own response.
    req: function (url) {
      log.debug("Entering req().");
      const res = fakeRes();
      const header = Object.keys(jar).map(function (k) {
        return k + '=' + jar[k];
      }).join('; ');
      const query = {};
      const at = String(url || '/').indexOf('?');
      if (at >= 0) {
        String(url).slice(at + 1).split('&').forEach(function (part) {
          const i = part.indexOf('=');
          if (i > 0) {
            query[part.slice(0, i)] = decodeURIComponent(part.slice(i + 1));
          }
        });
      }
      const req = { headers: { cookie: header }, query: query,
                    url: String(url || '/'), originalUrl: String(url || '/'),
                    method: 'GET', res: res };
      res.req = req;
      log.debug("Leaving req().");
      return req;
    },
    // What a response told the browser to keep.
    take: function (res) {
      log.debug("Entering take().");
      (res.cookies || []).forEach(function (line) {
        const pair = String(line).split(';')[0];
        const i = pair.indexOf('=');
        if (i <= 0) {
          return;
        }
        const name = pair.slice(0, i).trim();
        const value = pair.slice(i + 1).trim();
        if (!value || /Max-Age=0/i.test(line)) {
          delete jar[name];
        } else {
          jar[name] = value;
        }
      });
      log.debug("Leaving take().");
    }
  };
  log.debug("Leaving browser().");
  return b;
}

// Every session this file made, ended when it is done: the suite runs in
// one process, and a session left expired would be counted by the next
// file's sweep (`scheduler_jobs.js` asserts how many one run ends).
const made = [];

// A sign-in by this browser, as the sign-in screen's acts make one.
function signIn(b, username, extra) {
  log.debug("Entering signIn(). " + username);
  const req = b.req('/authn-api/pending/x/password');
  const detail = Object.assign({ request: req }, extra || {});
  const session = authn.startSession(req.res, username, ['pwd'], '1',
                                     'OAuth 2.0 / OIDC', detail);
  b.take(req.res);
  if (session) {
    made.push(session.id);
  }
  log.debug("Leaving signIn().");
  return { session: session, res: req.res, req: req, detail: detail };
}

async function withSettings(pairs, fn) {
  log.debug("Entering withSettings().");
  const keys = Object.keys(pairs);
  try {
    keys.forEach(function (key) {
      config.setOverride(key, String(pairs[key]));
    });
    log.debug("Leaving withSettings().");
    return await fn();
  } finally {
    keys.forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

// The set a browser's cookie names, read from the store.
function setOf(b) {
  log.debug("Entering setOf().");
  const value = String(b.jar[AccountSets.cookieName()] || '');
  log.debug("Leaving setOf().");
  return value ? AccountSets.byId(value.split('.')[0]) : null;
}

function answerOf(res) {
  log.debug("Entering answerOf().");
  let json = null;
  try {
    json = JSON.parse(String(res.body || 'null'));
  } catch (e) {
    log.debug("Caught in answerOf(): " + ((e && e.message) || e));
    json = null;
  }
  log.debug("Leaving answerOf().");
  return json;
}

function ticketIn(location) {
  log.debug("Entering ticketIn().");
  const m = /[?&]sts_account=([^&]+)/.exec(String(location || ''));
  log.debug("Leaving ticketIn().");
  return m ? decodeURIComponent(m[1]) : '';
}

function partOff(t) {
  log.debug("Entering partOff().");
  t.log.info('=== 1. off: a different person still ends the session ===');
  const b = browser();
  const alice = signIn(b, 'mas-off-alice').session;
  t.check(!!alice, 'alice signed in');
  t.check(!b.jar[AccountSets.cookieName()],
          'no sts_accounts cookie is written with the setting off');
  const bob = signIn(b, 'mas-off-bob').session;
  t.check(!!bob && bob.id !== alice.id, 'bob signed in with a session of ' +
          'his own');
  t.check(!authn.sessions.get(alice.id), 'and alice\'s session was ENDED — ' +
          'today\'s dropSession(\'a new sign-in in the same browser\')');
  t.check(!bob.accountSetId && !b.jar[AccountSets.cookieName()],
          'nothing of an account set exists');
  const req = b.req('/oauth2/authorize');
  authn.hintAccount(req, { loginHint: 'mas-off-alice' });
  t.equal(authn.sessionOf(req) && authn.sessionOf(req).id, bob.id,
          'and a hint changes nothing: the cookie alone decides');
  t.equal(authn.auditActorSessionOf(b.req('/')), bob.id,
          'an audit row names bob\'s stable sid with the setting off');
  const broken = b.req('/');
  broken.headers.cookie = authn.SESSION_COOKIE + '=' + bob.id +
    '.not-the-handle';
  t.equal(authn.auditActorSessionOf(broken), '',
          'a handle that does not verify names no session');
  t.equal(authn.accountChoiceNeeded(req), null,
          'accountChoiceNeeded() is null with the setting off');
  const answered = accountsListAnswer(b);
  t.check(answered.status === HttpStatus.OK && answered.json
    .enabled === false &&
          !('anotherAccount' in answered.json),
          'accountsList() off: enabled false and no anotherAccount',
          answered.text.slice(0, 300));
  log.debug("Leaving partOff().");
}

async function partOn(t) {
  log.debug("Entering partOn().");
  // -------------------------------------------------------------------------
  t.log.info('=== 2. on: two people in one cookie jar both stay live ===');
  const b = browser();
  const alice = signIn(b, 'mas-alice').session;
  t.check(!!b.jar[AccountSets.cookieName()], 'the first sign-in wrote ' +
          'the sts_accounts cookie');
  const firstSet = b.jar[AccountSets.cookieName()];
  const bob = signIn(b, 'mas-bob').session;
  t.check(!!authn.sessions.get(alice.id), 'alice\'s session is still live ' +
          'after bob signed in');
  t.check(!!bob && bob.id !== alice.id, 'bob has a session of his own');
  const set = setOf(b);
  t.check(!!(set && set.sessions[alice.id] && set.sessions[bob.id]),
          'the browser\'s set holds both sessions');
  t.check(b.jar[AccountSets.cookieName()] !== firstSet &&
          b.jar[AccountSets.cookieName()].split('.')[0] ===
            firstSet.split('.')[0],
          'the set\'s handle rotated on the sign-in and its id did not');
  t.check(b.jar[authn.SESSION_COOKIE].split('.')[0] === bob.id,
          'sts_session names the most recent sign-in, the browser\'s default');
  const ambiguous = b.req('/oauth2/authorize');
  t.equal(authn.sessionOf(ambiguous), null, 'a request naming neither is ' +
          'answered NOBODY — not the default cookie\'s session');
  const need = authn.accountChoiceNeeded(ambiguous);
  t.check(!!need && need.reason === 'ambiguous' && need.accounts === 2,
          'and accountChoiceNeeded() says ambiguous, two accounts',
          JSON.stringify(need));

  // -------------------------------------------------------------------------
  t.log.info('=== 3. a hint chooses, and never falls back ===');
  const byName = b.req('/oauth2/authorize');
  authn.hintAccount(byName, { loginHint: 'mas-alice' });
  t.equal((authn.sessionOf(byName) || {}).id, alice.id,
          'login_hint "mas-alice" chooses alice\'s session');
  const bySid = b.req('/oauth2/authorize');
  authn.hintAccount(bySid, { sid: bob.id });
  t.equal((authn.sessionOf(bySid) || {}).id, bob.id,
          'an id_token_hint sid chooses bob\'s session');
  const nobody = b.req('/oauth2/authorize');
  authn.hintAccount(nobody, { loginHint: 'mas-carol' });
  t.equal(authn.sessionOf(nobody), null, 'a hint naming nobody here ' +
          'answers nobody, never another account');
  t.equal((authn.accountChoiceNeeded(nobody) || {}).reason, 'hint-unmatched',
          'and accountChoiceNeeded() says hint-unmatched');

  // -------------------------------------------------------------------------
  t.log.info('=== 4. the same person again re-authenticates their session ===');
  const eventsBefore = (authn.sessions.get(alice.id).events || []).length;
  const again = signIn(b, 'mas-alice').session;
  t.equal(again && again.id, alice.id, 'alice signing in again (the cookie ' +
          'naming bob) re-authenticated alice\'s session, the same sid');
  t.equal((again.events || []).length, eventsBefore + 1,
          'one more authentication event on it');
  t.check(!!authn.sessions.get(bob.id), 'bob\'s session is untouched');
  t.equal(Object.keys(setOf(b).sessions).length, 2,
          'the set still holds two sessions, not three');

  // -------------------------------------------------------------------------
  t.log.info('=== 5. a selection ticket: once, its own set and path ===');
  const ticket = AccountSets.mintTicket(set.id, bob.id, '/oauth2/authorize',
                                        'pending-1');
  const spent = b.req('/oauth2/authorize?client_id=c&sts_account=' + ticket);
  await authn.spendAccountTicket(spent);
  t.check(!/sts_account/.test(spent.url) && !/sts_account/
            .test(spent.originalUrl) && spent.query.sts_account === undefined,
          'the ticket is taken off the request before any route sees it',
          spent.url);
  t.equal(spent.query.client_id, 'c', 'and the rest of the query is kept');
  t.equal((authn.sessionOf(spent) || {}).id, bob.id,
          'the request acts as the session the ticket names');
  const replay = b.req('/oauth2/authorize?sts_account=' + ticket);
  await authn.spendAccountTicket(replay);
  t.equal(authn.sessionOf(replay), null, 'a spent ticket chooses nothing');
  // AT TWO NODES the ticket is another node's as well: this one still holds
  // the row the other has spent, which `held()` puts back.
  const rows = realms.handleFor('authn.accountTickets');
  const held = function (value) {
    log.debug("Entering held().");
    rows.restore(realms.DEFAULT_REALM.id, value,
                 { setId: set.id, sid: bob.id, path: '/oauth2/authorize',
                   pendingId: 'p', username: 'mas-bob',
                   expires: Date.now() + 60000 });
    log.debug("Leaving held().");
  };
  const presented = async function (value) {
    log.debug("Entering presented().");
    const asked = b.req('/oauth2/authorize?sts_account=' + value);
    await authn.spendAccountTicket(asked);
    log.debug("Leaving presented().");
    return asked;
  };
  held(ticket);
  t.equal(authn.sessionOf(await presented(ticket)), null, 'nor at a node ' +
          'that has not heard that it was spent');
  const node = require('./tools/other_node_first').install();
  try {
    held('mas-two');
    const both = [];
    both.push(presented('mas-two'));
    held('mas-two');
    both.push(presented('mas-two'));
    t.equal((await Promise.all(both)).filter(function (one) {
      return (authn.sessionOf(one) || {}).id === bob.id;
    }).length, 1, 'of two nodes given one ticket at once, one resumes the ' +
            'flow');
    node.away(true);
    held('mas-away');
    const unproved = await presented('mas-away');
    t.check(authn.sessionOf(unproved) === null &&
            (authn.accountChoiceNeeded(unproved) || {}).reason ===
              'hint-unmatched',
            'a ticket the store cannot say is unspent chooses nobody, and ' +
            'the flow goes to sign in');
  } finally {
    node.restore();
  }
  const other = browser();
  signIn(other, 'mas-dave');
  const foreign = AccountSets.mintTicket(set.id, bob.id, '/oauth2/authorize',
                                         'pending-2');
  const crossed = other.req('/oauth2/authorize?sts_account=' + foreign);
  await authn.spendAccountTicket(crossed);
  t.check((authn.sessionOf(crossed) || {}).id !== bob.id,
          'a ticket for another browser\'s set never chooses its session');
  const wrongPath = AccountSets.mintTicket(set.id, alice.id, '/saml2/sso',
                                           'pending-3');
  const elsewhere = b.req('/oauth2/authorize?sts_account=' + wrongPath);
  await authn.spendAccountTicket(elsewhere);
  t.equal(authn.sessionOf(elsewhere), null,
          'a ticket minted for another address chooses nothing');
  // A client that keeps only its sign-on cookie (2026-10-22): no set at all,
  // and the very session the ticket names. That is not another account, so
  // the ticket counts; the same cookie with a ticket for ANOTHER session of
  // the set still chooses nobody.
  const ownSid = b.jar[authn.SESSION_COOKIE].split('.')[0];
  const otherSid = ownSid === alice.id ? bob.id : alice.id;
  const sessionOnly = browser();
  sessionOnly.jar[authn.SESSION_COOKIE] = b.jar[authn.SESSION_COOKIE];
  const own = AccountSets.mintTicket(set.id, ownSid, '/oauth2/authorize',
                                     'pending-4');
  const keptOne = sessionOnly.req('/oauth2/authorize?sts_account=' + own);
  await authn.spendAccountTicket(keptOne);
  t.equal((authn.sessionOf(keptOne) || {}).id, ownSid,
          'a browser presenting no set but the ticket\'s own session on its ' +
          'sign-on cookie acts as that session');
  const notOwn = AccountSets.mintTicket(set.id, otherSid, '/oauth2/authorize',
                                        'pending-5');
  const keptOther = sessionOnly.req('/oauth2/authorize?sts_account=' +
                                    notOwn);
  await authn.spendAccountTicket(keptOther);
  t.check((authn.sessionOf(keptOther) || {}).id !== otherSid,
          'and a ticket naming another of the set\'s sessions never chooses ' +
          'it');

  // -------------------------------------------------------------------------
  t.log.info('=== 6. the picker ===');
  const start = b.req('/oauth2/authorize?client_id=c');
  const path = authn.beginAuthentication({
    returnTo: '/oauth2/authorize?client_id=c', details: [],
    protocol: 'OAuth 2.0 / OIDC', application: '', request: start });
  t.check(/^\/authn\/accounts(?:\?app=[^#]*)?[?#]authn=/.test(path), 'an ambiguous request ' +
          'is sent to the account picker', path);
  const id = decodeURIComponent(path.split('authn=')[1]);
  const record = authn.pendingForAccounts(id);
  t.check(!!record && record.accountChoice === true,
          'its pending record waits on an account choice');
  const pick = b.req('/authn-api/pending/' + id + '/accounts');
  const view = authn.accountsView(pick, record);
  const keys = view.accounts.map(function (one) {
    return one.state + ':' + one.username;
  }).sort();
  t.equal(keys.join(','), 'signed-in:mas-alice,signed-in:mas-bob',
          'the picker lists both signed-in accounts');
  t.check(JSON.stringify(view).indexOf(alice.id) < 0 &&
          JSON.stringify(view).indexOf(bob.id) < 0,
          'the view names no sid');
  t.check(view.another && view.another.open === true,
          'Use another account is open');
  const aliceKey = view.accounts.filter(function (one) {
    return one.username === 'mas-alice';
  })[0].key;
  const bobPick = view.accounts.filter(function (one) {
    return one.username === 'mas-bob';
  })[0].key;
  t.check(b.jar[authn.SESSION_COOKIE].split('.')[0] === alice.id,
          'alice is the browser\'s default before the choice (her ' +
          're-authentication made her so)');
  const handleBefore = b.jar[AccountSets.cookieName()];
  const act = b.req('/authn-api/pending/' + id + '/accounts/select');
  authn.accountsAct(act, act.res, record, { action: 'select',
                                            account: bobPick });
  const answer = answerOf(act.res);
  t.check(!!answer && answer.next === 'redirect' &&
          /^\/oauth2\/authorize\?client_id=c&sts_account=/
            .test(answer.location),
          'select answers the flow\'s own address with a ticket on it',
          JSON.stringify(answer));
  b.take(act.res);
  t.check(b.jar[authn.SESSION_COOKIE].split('.')[0] === bob.id,
          'and bob became the browser\'s default (sts_session): a switch');
  // rcbj's decision 1: EVERY selection rotates the set's handle.
  const setLine = act.res.cookies.filter(function (line) {
    return line.indexOf(AccountSets.cookieName() + '=') === 0;
  })[0] || '';
  const sessionAt = act.res.cookies.findIndex(function (line) {
    return line.indexOf(authn.SESSION_COOKIE + '=') === 0;
  });
  const setAt = act.res.cookies.indexOf(setLine);
  t.check(!!setLine && b.jar[AccountSets.cookieName()] !== handleBefore &&
          b.jar[AccountSets.cookieName()].split('.')[0] ===
            handleBefore.split('.')[0] &&
          /; HttpOnly/.test(setLine) && /SameSite=Lax/.test(setLine) &&
          /; Path=\//.test(setLine) && (sessionAt < 0 || sessionAt < setAt),
          'the selection rotated the sts_accounts handle (the same set, a ' +
          'new value, its attributes as at a sign-in, after the session ' +
          'cookie)', JSON.stringify(act.res.cookies));
  const stale = { headers: { cookie: AccountSets.cookieName() + '=' +
                             handleBefore }, query: {}, url: '/' };
  t.equal(AccountSets.setOf({ [AccountSets.cookieName()]: handleBefore }),
          null, 'and the value from before the selection opens nothing');
  t.equal(authn.accountChoiceNeeded(stale), null,
          'a request carrying only the stale value holds no set');
  // A selection that does not switch (bob is already the default) rotates
  // too: it is the choice, not the switch, that changes the handle.
  const pathAgain = authn.beginAuthentication({
    returnTo: '/oauth2/authorize?client_id=c', details: [],
    protocol: 'OAuth 2.0 / OIDC', application: '',
    request: b.req('/oauth2/authorize') });
  const idAgain = decodeURIComponent(pathAgain.split('authn=')[1]);
  const handleMid = b.jar[AccountSets.cookieName()];
  const actAgain = b.req('/authn-api/pending/' + idAgain + '/accounts/select');
  authn.accountsAct(actAgain, actAgain.res,
                    authn.pendingForAccounts(idAgain),
                    { action: 'select', account: bobPick });
  b.take(actAgain.res);
  t.check(b.jar[AccountSets.cookieName()] !== handleMid &&
          b.jar[authn.SESSION_COOKIE].split('.')[0] === bob.id,
          'selecting the account that is already the default rotates the ' +
          'handle as well');
  t.equal(authn.pendingForAccounts(id), null, 'the pending record is spent');
  const resumed = b.req(answer.location);
  await authn.spendAccountTicket(resumed);
  t.equal((authn.sessionOf(resumed) || {}).id, bob.id,
          'the resumed request acts as bob');
  const ambiguousAgain = b.req('/oauth2/authorize');
  t.equal(authn.sessionOf(ambiguousAgain), null,
          'and the next request that names nobody is ambiguous again: the ' +
          'choice was the flow\'s, never the browser\'s');
  // An expired account between the page and the click, and one that was
  // never here.
  const path2 = authn.beginAuthentication({
    returnTo: '/oauth2/authorize?client_id=c', details: [],
    protocol: 'OAuth 2.0 / OIDC', application: '',
    request: b.req('/oauth2/authorize') });
  const id2 = decodeURIComponent(path2.split('authn=')[1]);
  const record2 = authn.pendingForAccounts(id2);
  const bobKey = AccountSets.keyOf({ sub: (bob.user || {}).sub,
                                     username: 'mas-bob' });
  authn.sessions.get(bob.id).expires = Date.now() - 1;
  const dead = b.req('/authn-api/pending/' + id2 + '/accounts/select');
  authn.accountsAct(dead, dead.res, record2, { action: 'select',
                                               account: bobKey });
  const deadAnswer = answerOf(dead.res) || {};
  t.check(deadAnswer.next === 'redirect' &&
          /^\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(String(deadAnswer.location)) &&
          !ticketIn(deadAnswer.location),
          'choosing bob, whose session ran out meanwhile, does not continue ' +
          'as him: it goes to the sign-in, with no ticket',
          JSON.stringify(deadAnswer));
  t.equal(record2.hint, 'mas-bob', 'his name filled in there');
  const bobAfter = authn.sessions.get(bob.id);
  t.check((!bobAfter || !!authn.sessionEnded(bobAfter)) &&
          !!setOf(b).remembered[bobKey] && !setOf(b).sessions[bob.id],
          'and his account is remembered as signed out (the session itself ' +
          'is ended by its own clocks, wherever it is next presented)');
  const path3 = authn.beginAuthentication({
    returnTo: '/oauth2/authorize?client_id=c', details: [],
    protocol: 'OAuth 2.0 / OIDC', application: '',
    request: b.req('/oauth2/authorize') });
  t.check(/^\/authn\/login\?/.test(path3), 'with one live account left, ' +
          'a sign-in that has to happen goes to the screen, not the picker',
          path3);
  const erin = signIn(b, 'mas-erin').session;
  const path4 = authn.beginAuthentication({
    returnTo: '/oauth2/authorize?client_id=c', details: [],
    protocol: 'OAuth 2.0 / OIDC', application: '',
    request: b.req('/oauth2/authorize') });
  const id4 = decodeURIComponent(path4.split('authn=')[1]);
  const record4 = authn.pendingForAccounts(id4);
  const stranger = b.req('/authn-api/pending/' + id4 + '/accounts/select');
  authn.accountsAct(stranger, stranger.res, record4,
                    { action: 'select', account: 'urn:uuid:nobody' });
  t.equal(stranger.res.statusCode, HttpStatus.CONFLICT,
          'choosing an account the browser ' +
          'does not hold is refused (409, STS-AUTHN-0345)');
  t.check(!!authn.pendingForAccounts(id4), 'and the picker can be drawn ' +
          'again');

  // -------------------------------------------------------------------------
  t.log.info('=== 7. remembered: sign-out, expiry, the job, forget ===');
  const erinKey = AccountSets.keyOf({ sub: (erin.user || {}).sub,
                                      username: 'mas-erin' });
  authn.endSessionById(erin.id, 'a test');
  let now = setOf(b);
  t.check(!now.sessions[erin.id] && !!now.remembered[erinKey],
          'erin signed out: she is remembered as signed out',
          JSON.stringify(Object.keys(now.remembered)));
  const only = b.req('/oauth2/authorize');
  t.equal((authn.sessionOf(only) || {}).id, alice.id,
          'with one live account left, a request acts as it: single ' +
          'sign-on');
  const forgetLive = b.req('/authn-api/pending/' + id4 + '/accounts/forget');
  authn.accountsAct(forgetLive, forgetLive.res, record4,
                    { action: 'forget', account: aliceKey });
  t.equal(forgetLive.res.statusCode, HttpStatus.CONFLICT,
          'a signed-in account cannot be ' +
          'forgotten (STS-AUTHN-0347)');
  const forget = b.req('/authn-api/pending/' + id4 + '/accounts/forget');
  authn.accountsAct(forget, forget.res, record4,
                    { action: 'forget', account: erinKey });
  t.equal((answerOf(forget.res) || {}).next, 'stay', 'a remembered account ' +
          'is forgotten');
  now = setOf(b);
  t.check(!now.remembered[erinKey] && !!now.sessions[alice.id],
          'erin is gone from the set and alice\'s session is untouched');
  // An expiry, found by the job.
  const carol = signIn(b, 'mas-carol').session;
  authn.sessions.get(carol.id).expires = Date.now() - 1;
  const swept = authn.sweepAccountSets();
  now = setOf(b);
  t.check(swept.ended >= 1 && !now.sessions[carol.id] &&
          !!now.remembered[AccountSets.keyOf({ sub: (carol.user || {}).sub,
                                               username: 'mas-carol' })],
          'the clean-up job moved carol, whose session expired, to ' +
          'remembered', JSON.stringify(swept));
  // An old remembered account is dropped by the job.
  const old = setOf(b);
  Object.keys(old.remembered).forEach(function (key) {
    old.remembered[key].signedOutAt = Date.now() -
      40 * 24 * 60 * 60 * 1000;
  });
  AccountSets.save(old);
  const aged = authn.sweepAccountSets();
  t.check(aged.expired >= 1 && !Object.keys(setOf(b).remembered).length,
          'a remembered account past authn.rememberedAccountDays is dropped',
          JSON.stringify(aged));

  // -------------------------------------------------------------------------
  t.log.info('=== 8. the full-set rule ===');
  await withSettings({ 'authn.maxBrowserAccounts': 2 }, function () {
    const full = browser();
    const a = signIn(full, 'mas-full-a').session;
    signIn(full, 'mas-full-b');
    const refused = signIn(full, 'mas-full-c');
    t.equal(refused.session, null, 'a third account in a set of two live ' +
            'ones is refused');
    t.equal(refused.detail.refusedWith, 'STS-AUTHN-0340',
            'under STS-AUTHN-0340');
    authn.endSessionById(a.id, 'a test');
    const room = signIn(full, 'mas-full-c').session;
    t.check(!!room, 'with one signed out, the remembered account is ' +
            'dropped to make room');
    const s = setOf(full);
    t.equal(Object.keys(s.sessions).length + Object.keys(s.remembered).length,
            2, 'and the set holds no more than authn.maxBrowserAccounts');
  });

  // -------------------------------------------------------------------------
  t.log.info('=== 10. the account list and the audit actor ===');
  const list = authn.browserAccounts(b.req('/authn-api/accounts'));
  t.check(list.enabled === true && list.accounts.length >= 1,
          'GET /authn-api/accounts lists the browser\'s accounts');
  t.check(JSON.stringify(list).indexOf(alice.id) < 0,
          'and names no sid');
  // THE OPERATION ITSELF (`authn_api.ts`'s `accountsList()`): with the
  // setting on it adds `anotherAccount`, where every public page's Sign in
  // with another account starts — the user portal's advertised address with
  // `?accounts=another`, which the portal's runtime turns into its own
  // authorization request with prompt=login.
  const answered = accountsListAnswer(b);
  t.check(answered.status === HttpStatus.OK && answered.json.ok === true &&
          answered.json.enabled === true &&
          answered.json.anotherAccount ===
            'https://sts.example.test/portal?accounts=another' &&
          answered.text.indexOf(alice.id) < 0,
          'accountsList() answers the list with anotherAccount, the ' +
          'portal\'s address asking for another account, and no sid',
          answered.text.slice(0, 300));
  const audited = b.req('/oauth2/authorize');
  authn.hintAccount(audited, { loginHint: 'mas-alice' });
  t.equal(authn.auditActorSessionOf(audited), alice.id,
          'the audit actor\'s session is the one the request resolved to');
  log.debug("Leaving partOn().");
}

// `GET /authn-api/accounts` as `authn_api.ts` answers it, for this browser:
// the handler driven directly, on a request whose Host is the service's.
function accountsListAnswer(b) {
  log.debug("Entering accountsListAnswer().");
  const AuthnApi = require('../authn/authn_api').AuthnApi;
  const api = new AuthnApi(AuthnApi.defaultDeps());
  const req = b.req('/authn-api/accounts');
  req.protocol = 'https';
  req.headers.host = 'sts.example.test';
  req.get = function (name) {
    log.debug("Entering get().");
    log.debug("Leaving get().");
    return req.headers[String(name).toLowerCase()];
  };
  api.accountsList(req, req.res);
  let json = null;
  try {
    json = JSON.parse(String(req.res.body || ''));
  } catch (e) {
    log.debug("Caught in accountsListAnswer(): " + ((e && e.message) || e));
    // Not JSON: the check reads the text.
    json = {};
  }
  log.debug("Leaving accountsListAnswer().");
  return { status: req.res.statusCode, json: json || {},
           text: String(req.res.body || '') };
}

async function partAdopt(t) {
  log.debug("Entering partAdopt().");
  t.log.info('=== 9. a session from before the setting gets a set (D12) ===');
  const b = browser();
  // OFF EXPLICITLY, since the default is on (#751).
  const alice = await withSettings({ 'authn.multipleAccounts': false },
                                   function () {
    return signIn(b, 'mas-early-alice').session;
  });
  t.check(!b.jar[AccountSets.cookieName()], 'signed in with the setting off');
  await withSettings({ 'authn.multipleAccounts': true }, function () {
    const req = b.req('/oauth2/authorize');
    t.equal((authn.sessionOf(req) || {}).id, alice.id,
            'turned on, the browser is still signed in — nothing ended');
    b.take(req.res);
    const set = setOf(b);
    t.check(!!(set && set.sessions[alice.id]), 'and its session became the ' +
            'first account of a new set, its cookie on that response');
    const bob = signIn(b, 'mas-early-bob').session;
    t.check(!!authn.sessions.get(alice.id) && !!bob,
            'so a second person now adds a session rather than ending hers');
  });
  log.debug("Leaving partAdopt().");
}

// rcbj's decision 3 on #561: A SET THAT COULD NOT BE READ is a 503 with
// Retry-After at the picker, not a sign-in, not a picker drawn from what
// could be read, and not the cookie's account in place of the browser's
// choice.
async function partUnread(t) {
  log.debug("Entering partUnread().");
  t.log.info('=== 11. a set that cannot be read: the picker is 503 ===');
  const errorCodes = require('../common/error_codes');
  const b = browser();
  signIn(b, 'mas-ur-alice');
  const bob = signIn(b, 'mas-ur-bob').session;
  const before = setOf(b);
  const realSetOf = AccountSets.setOf;
  AccountSets.setOf = function () {
    throw new Error('account set store unavailable');
  };
  try {
    const req = b.req('/oauth2/authorize?client_id=c');
    t.equal(authn.sessionOf(req), null, 'a request whose set cannot be ' +
            'read acts as nobody — not the cookie\'s account (bob)');
    t.equal((authn.accountChoiceNeeded(b.req('/oauth2/authorize')) || {})
      .reason, 'unread', 'and accountChoiceNeeded() says the set is unread');
    const path = authn.beginAuthentication({
      returnTo: '/oauth2/authorize?client_id=c', details: [],
      protocol: 'OAuth 2.0 / OIDC', application: '',
      request: b.req('/oauth2/authorize') });
    t.check(/^\/authn\/accounts(?:\?app=[^#]*)?[?#]authn=/.test(path),
            'a sign-in that needs the set goes to the picker, not to the ' +
            'sign-in screen', path);
    const id = decodeURIComponent(path.split('authn=')[1]);
    const view = b.req('/authn-api/pending/' + id + '/accounts');
    const headers = {};
    view.res.set = function (name, value) {
      if (String(name).toLowerCase() === 'set-cookie') {
        view.res.cookies.push(String(value));
      }
      headers[String(name).toLowerCase()] = String(value);
      return view.res;
    };
    t.equal(authn.refuseAccountsUnread(view, view.res), true,
            'the picker refuses to draw');
    const answer = answerOf(view.res) || {};
    t.check(view.res.statusCode === HttpStatus.SERVICE_UNAVAILABLE &&
            headers['retry-after'] === '5' &&
            headers['cache-control'] === 'no-store' &&
            answer.error === 'unavailable' &&
            !/STS-[A-Z]+-\d{4}/.test(String(view.res.body)) &&
            errorCodes.codeOf(view.res) === 'STS-AUTHN-0344',
            'with 503, Retry-After and no-store, the code recorded ' +
            '(STS-AUTHN-0344) and not sent', view.res.statusCode + ' ' +
            JSON.stringify(headers) + ' ' + view.res.body);
    const act = b.req('/authn-api/pending/' + id + '/accounts/select');
    act.res.set = function (name, value) {
      if (String(name).toLowerCase() === 'set-cookie') {
        act.res.cookies.push(String(value));
      }
      return act.res;
    };
    authn.accountsAct(act, act.res, authn.pendingForAccounts(id),
                      { action: 'select', account: 'urn:uuid:anyone' });
    t.equal(act.res.statusCode, HttpStatus.SERVICE_UNAVAILABLE,
            'and so does a choice made at it');
    t.equal(act.res.cookies.length, 0, 'nothing is written: no cookie, ' +
            'no set made around the session cookie');
  } finally {
    AccountSets.setOf = realSetOf;
  }
  const after = setOf(b);
  t.check(!!(after && after.sessions[bob.id]) &&
          after.handleHash === before.handleHash,
          'once it can be read again the set is as it was');
  const ok = b.req('/authn-api/pending/x/accounts');
  t.equal(authn.refuseAccountsUnread(ok, ok.res), false,
          'and the picker draws');
  log.debug("Leaving partUnread().");
}

// ---------------------------------------------------------------------------
// 12. THE PORTAL'S WALLET ENROLMENT NAMES ITS ACCOUNT (2026-10-20). Two
// people signed in in one browser made `/authn/wallet?siop=1&enrol=1`
// refuse for both, because sessionOf() answers nobody for a request that
// names neither; the portal's link now carries `login_hint`.
// ---------------------------------------------------------------------------
async function partEnrolHint(t) {
  log.debug("Entering partEnrolHint().");
  const vcSignin = require('../oid4vc/vc_signin');
  const errorCodes = require('../common/error_codes');
  await withSettings({ 'oid4vp.signIn': true,
                       'oid4vp.signInSelfIssued': true },
               function () {
    const b = browser();
    signIn(b, 'mas-enrol-alice');
    signIn(b, 'mas-enrol-bob');
    const ask = function (url) {
      log.debug("Entering ask().");
      const req = b.req(url);
      vcSignin.startView(req, req.res, { query: req.query, csrf: '' });
      log.debug("Leaving ask().");
      return { status: req.res.statusCode,
               code: errorCodes.codeOf(req.res) || '' };
    };
    const bare = ask('/authn-api/wallet?siop=1&enrol=1');
    t.check(bare.status === HttpStatus.FORBIDDEN && bare.code === 'STS-VC-0093',
            '12a. with two accounts live, an enrolment naming neither is ' +
            'refused, STS-VC-0093', bare.status + ' ' + bare.code);
    const hinted = ask('/authn-api/wallet?siop=1&enrol=1&login_hint=' +
                       'mas-enrol-alice');
    t.check(hinted.status === HttpStatus.OK && hinted.code !== 'STS-VC-0093',
            '12b. naming one of them as login_hint, it is admitted',
            hinted.status + ' ' + hinted.code);
    const stranger = ask('/authn-api/wallet?siop=1&enrol=1&login_hint=' +
                         'mas-enrol-carol');
    t.check(stranger.status === HttpStatus.FORBIDDEN && stranger
      .code === 'STS-VC-0093',
            '12c. a login_hint naming nobody signed in here is refused, ' +
            'never another account in its place',
            stranger.status + ' ' + stranger.code);
  });
  log.debug("Leaving partEnrolHint().");
}

// ---------------------------------------------------------------------------
// 13. A COOKIE THAT DOES NOT DECODE IS SKIPPED (2026-11-14, #444's D12). A
// bad percent escape in ANY cookie made `cookiesOf()` throw `URIError`, so
// the set read as unreadable — the picker 503 and STS-AUTHN-0344 on every
// request — and the picker's act, which reads the cookies outside a try,
// threw. The other cookies are read; the bad one is left out.
// ---------------------------------------------------------------------------
async function partBadCookie(t) {
  log.debug("Entering partBadCookie().");
  t.log.info('=== 13. a cookie that does not decode is skipped ===');
  const errorCodes = require('../common/error_codes');
  const b = browser();
  const alice = signIn(b, 'mas-bc-alice').session;
  const bob = signIn(b, 'mas-bc-bob').session;
  b.jar.x = '%E0%A4%A';
  const plain = b.req('/oauth2/authorize');
  let cookies = null;
  let threw = '';
  try {
    cookies = authn.cookiesOf(plain);
  } catch (e) {
    log.debug("Caught in partBadCookie(): " + ((e && e.message) || e));
    threw = String((e && e.name) || e);
  }
  t.check(!threw && !!cookies && !('x' in cookies) &&
          !!cookies[authn.SESSION_COOKIE] &&
          !!cookies[AccountSets.cookieName()],
          '13a. cookiesOf() skips the cookie that does not decode and ' +
          'reads the others', threw || JSON.stringify(Object.keys(
            cookies || {})));
  const hinted = b.req('/oauth2/authorize');
  authn.hintAccount(hinted, { loginHint: 'mas-bc-alice' });
  t.equal((authn.sessionOf(hinted) || {}).id, alice.id,
          '13b. the set is read: a hint still chooses alice');
  t.check(!hinted.stsAccountSetUnread, '13c. and the set is not marked ' +
          'unreadable');
  const view = b.req('/authn-api/pending/x/accounts');
  t.equal(authn.refuseAccountsUnread(view, view.res), false,
          '13d. the picker draws (no 503, no STS-AUTHN-0344)');
  t.check(errorCodes.codeOf(view.res) !== 'STS-AUTHN-0344',
          '13e. and records no STS-AUTHN-0344',
          String(errorCodes.codeOf(view.res)));
  const start = b.req('/oauth2/authorize?client_id=c');
  const path = authn.beginAuthentication({
    returnTo: '/oauth2/authorize?client_id=c', details: [],
    protocol: 'OAuth 2.0 / OIDC', application: '', request: start });
  const id = decodeURIComponent(String(path).split('authn=')[1] || '');
  const record = authn.pendingForAccounts(id);
  const pick = b.req('/authn-api/pending/' + id + '/accounts');
  const listed = record ? authn.accountsView(pick, record) : null;
  const bobKey = ((listed && listed.accounts) || []).filter(function (one) {
    return one.username === 'mas-bc-bob';
  }).map(function (one) {
    return one.key;
  })[0];
  const act = b.req('/authn-api/pending/' + id + '/accounts/select');
  let actThrew = '';
  try {
    authn.accountsAct(act, act.res, record, { action: 'select',
                                              account: bobKey });
  } catch (e) {
    log.debug("Caught in partBadCookie(): " + ((e && e.message) || e));
    actThrew = String((e && e.name) || e);
  }
  const answer = answerOf(act.res) || {};
  t.check(!actThrew && act.res.statusCode === HttpStatus.OK &&
          answer.next === 'redirect',
          '13f. the picker\'s act answers a select rather than throwing',
          actThrew || (act.res.statusCode + ' ' + JSON.stringify(answer)));
  b.take(act.res);
  t.check(String(b.jar[authn.SESSION_COOKIE] || '').split('.')[0] ===
            bob.id, '13g. and bob became the default');
  // The step cookie's reader, with the same rule: no throw.
  const StepAddress = require('../common/step_address');
  const step = b.req('/authn/totp');
  step.headers.cookie = 'sts_signin_step=%E0%A4%A';
  let stepThrew = '';
  try {
    StepAddress.stepOfCookie(step);
  } catch (e) {
    log.debug("Caught in partBadCookie(): " + ((e && e.message) || e));
    stepThrew = String((e && e.name) || e);
  }
  t.check(!stepThrew, '13h. StepAddress.stepOfCookie() does not throw on ' +
          'a value that does not decode', stepThrew);
  delete b.jar.x;
  log.debug("Leaving partBadCookie().");
}

// ---------------------------------------------------------------------------
// 14. THE STAMP NEVER BRINGS A SESSION BACK (2026-11-14). The set's id is
// stamped on a session it lists; that stamp wrote the HELD object back with
// a plain `set()`, so a session another request (or node) ended between the
// read and the stamp came back. The adoption path (D12, section 9) is the
// one with a write between its read and its stamp — the set's own save —
// and that save is where the session is ended here.
// ---------------------------------------------------------------------------
async function partNoResurrection(t) {
  log.debug("Entering partNoResurrection().");
  t.log.info('=== 14. the account set\'s stamp never brings a session ' +
             'back ===');
  const b = browser();
  const alice = await withSettings({ 'authn.multipleAccounts': false },
                                   function () {
    return signIn(b, 'mas-nr-alice').session;
  });
  t.check(!!alice && !!authn.sessions.get(alice.id),
          '14a. alice signed in with the setting off, so she has no set');
  const realSave = AccountSets.save;
  let ended = false;
  AccountSets.save = function (row) {
    log.debug("Entering save().");
    if (!ended) {
      ended = true;
      // Another request ending her session between the read and the stamp.
      authn.sessions.delete(alice.id);
    }
    log.debug("Leaving save().");
    return realSave.call(AccountSets, row);
  };
  try {
    await withSettings({ 'authn.multipleAccounts': true }, function () {
      const req = b.req('/oauth2/authorize');
      authn.sessionOf(req);
    });
  } finally {
    AccountSets.save = realSave;
  }
  t.check(ended, '14b. the adoption reached the set\'s save');
  t.check(!authn.sessions.get(alice.id),
          '14c. and the session ended meanwhile was NOT written back by the ' +
          'stamp');
  log.debug("Leaving partNoResurrection().");
}

async function run(t) {
  log.debug("Entering run().");
  await realms.run(realms.DEFAULT_REALM, async function () {
    // THE DEFAULT IS ON SINCE 2026-10-20 (rcbj on #751, "default it to
    // on"), in both modes: what the row says and what is read with no
    // override, so every part below that wants it off says so itself.
    const row = config.SETTINGS.filter(function (one) {
      return one.key === 'authn.multipleAccounts';
    })[0];
    t.check(config.value('authn.multipleAccounts') === true &&
            !!row && row.dflt === true &&
            require('../env/defaults.js').authn.multipleAccounts === true,
            'authn.multipleAccounts is on by default (#751)',
            String(config.value('authn.multipleAccounts')));
    // The parts that hold the OLD behaviour set it off explicitly.
    await withSettings({ 'authn.multipleAccounts': false }, function () {
      partOff(t);
    });
    await partAdopt(t);
    await withSettings({ 'authn.multipleAccounts': true }, async function () {
      await partOn(t);
      await partUnread(t);
      await partEnrolHint(t);
      await partBadCookie(t);
    });
    await partNoResurrection(t);
    made.forEach(function (sid) {
      if (authn.sessionById(sid)) {
        authn.endSessionById(sid, 'the end of multi_account_sessions.js');
      }
    });
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'multi_account_sessions',
  describe: 'several signed-in accounts in one browser (#561): the account ' +
            'set, sessionOf() resolution by ticket, hint and the only live ' +
            'session, ambiguity, the picker, remembered accounts, forget, ' +
            'the full-set rule, D12 adoption, and the setting off unchanged',
  run: run
};
