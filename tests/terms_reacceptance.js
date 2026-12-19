// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/terms_reacceptance.js
//
// ===========================================================================
// NEW TERMS AT SIGN-IN (#1395, rcbj's decision of 2026-12-19).
//
// A person whose recorded acceptance names an older terms or privacy-notice
// version than the one required now is asked to accept the new one after
// signing in at the screen, before the session starts. In a CHILD PROCESS
// serving the stack on a loopback port (`post_login.js`'s harness), over
// HTTP as the sign-in surface drives it:
//
//   A. Who is due: off by default; on, only a person whose latest line of a
//      kind names another version — never one with no line, nor one whose
//      requirement is off.
//   B. A password sign-in starts NO session and lands on `/authn/terms`,
//      whose view names the version and its address; another step's act on
//      its id is refused.
//   C. Decline records nothing, starts nothing, and returns to the screen
//      (STS-SREG-0043); the next sign-in asks again.
//   D. Accept records the version shown and starts the held session; the
//      next sign-in is not asked.
//   E. A SIGN-IN RACING A VERSION CHANGE: the version raised while the page
//      is open — Accept writes nothing (STS-SREG-0044), the page is drawn
//      again with the new one, and accepting that records it alone.
//   F. TWO TABS AT ONCE: two sign-ins held for one version, both accepted
//      at the same moment — one line written, and each sign-in goes on.
//   G. Terms and the privacy notice together: both named, both recorded.
//   H. A door that cannot draw the step is NOT refused (STS-SREG-0046); a
//      keyed caller is never asked.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'terms_reacceptance',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child. Stringified, so it may use nothing from this file's
// scope, and — code in a `node -e` child — is exempt from the Entering/Leaving
// rule (root CLAUDE.md, *Code style*).
function childMain() {
  const ROOT = process.env.TRA_ROOT;
  const OUT = process.env.TRA_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const applications = require(ROOT + '/common/applications');
    const credentials = require(ROOT + '/common/credentials');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const audit = require(ROOT + '/common/audit');
    const authn = require(ROOT + '/authn/authn');
    const terms = require(ROOT + '/authn/terms_reacceptance');
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const REDIRECT = 'https://rp.tra.example/cb';
    const PASSWORD = 'correct-horse-battery-staple-tra-7!';
    config.setOverride('oauth2.consentRequired', false);
    applications.createApplication({ identifier: 'tra-public',
      protocols: ['oauth2'],
      fields: { oauthClientId: 'tra-public', oauthClientSecret: '',
                oauthRedirectUri: [REDIRECT],
                oauthTokenEndpointAuthMethod: 'none',
                oauthGrantType: ['authorization_code'] } });
    const people = ['tra-ann', 'tra-bob', 'tra-cat', 'tra-dan', 'tra-eve',
                    'tra-fay', 'tra-gus'];
    people.forEach(function (name) {
      ldap.createUser(name, { invent: false });
      credentials.setPassword(name, PASSWORD);
    });
    // Every one accepted terms v1; gus accepted the privacy notice p1 too,
    // and fay accepted nothing at all.
    people.filter(function (name) {
      return name !== 'tra-fay';
    }).forEach(function (name) {
      ldap.setRegistrationFacts(name, { consent:
        ['20260101000000Z terms v1'].concat(name === 'tra-gus'
          ? ['20260101000000Z privacy p1'] : []) });
    });
    const linesOf = function (name) {
      const entry = ldap.existingUserEntry(name);
      return ((entry && entry.attributes.stsregistrationconsent) || [])
        .map(String);
    };
    const kindLines = function (name, kind) {
      return linesOf(name).filter(function (line) {
        return line.split(' ')[1] === kind;
      });
    };
    const rows = function (action, actor) {
      return audit.list().filter(function (row) {
        return row.action === action && row.actor === actor;
      });
    };
    const codeRecorded = function (code) {
      return audit.list().some(function (row) {
        return row.errorCode === code;
      });
    };
    const browser = function () {
      return { jar: {} };
    };
    const screenFor = async function () {
      const b = browser();
      const verifier = nodeCrypto.randomBytes(32).toString('base64url');
      const start = await authnScreen.call({ port: port, jar: b.jar,
        method: 'GET', path: '/oauth2/authorize?' +
        new URLSearchParams({ client_id: 'tra-public', response_type: 'code',
          redirect_uri: REDIRECT, scope: 'openid', state: 's',
          nonce: 'n-' + nodeCrypto.randomBytes(8).toString('hex'),
          code_challenge: nodeCrypto.createHash('sha256').update(verifier)
            .digest('base64url'),
          code_challenge_method: 'S256' }).toString() });
      const opened = await authnScreen.open({ port: port, jar: b.jar,
        at: String(start.headers.location || '') });
      return { b: b, opened: opened };
    };
    const signIn = async function (name) {
      const s = await screenFor();
      const answer = await authnScreen.submit({ port: port, jar: s.b.jar,
        opened: s.opened, fields: { action: 'login', username: name,
                                    password: PASSWORD } });
      return { b: s.b, answer: answer };
    };
    const openStep = function (b, answer) {
      return authnScreen.openStep({ port: port, jar: b.jar,
                                    at: answer.location });
    };
    const stepAct = function (b, opened, op, body) {
      return authnScreen.stepAct({ port: port, jar: b.jar, opened: opened,
                                   op: op, body: body || {} });
    };
    const startsSession = function (a) {
      return a.next === 'redirect' && !/\/authn\//.test(String(a.location));
    };
    const fakeRes = { set: function () { return fakeRes; },
                      append: function () { return fakeRes; },
                      status: function () { return fakeRes; },
                      cookie: function () { return fakeRes; },
                      req: null };

    // A. Who is due.
    config.setOverride('selfService.termsAcceptanceRequired', true);
    config.setOverride('selfService.termsVersion', 'v2');
    config.setOverride('selfService.termsUrl', 'https://tra.example/terms');
    note(terms.dueFor('tra-ann') === null,
         'A1. off by default: nobody is due anything');
    config.setOverride('selfService.enabled', true);
    config.setOverride('selfService.reacceptance', true);
    const ann = terms.dueFor('tra-ann');
    note(ann && ann.terms && ann.terms.version === 'v2' &&
         ann.terms.url === 'https://tra.example/terms' &&
         ann.privacy === null && terms.dueFor('tra-fay') === null,
         'A2. on: a person who accepted v1 is due v2; one with no ' +
         'recorded acceptance is not asked', JSON.stringify(ann));
    config.setOverride('selfService.termsAcceptanceRequired', false);
    note(terms.dueFor('tra-ann') === null,
         'A3. a version whose requirement is off is not asked');
    config.setOverride('selfService.termsAcceptanceRequired', true);

    // B. Held at the screen.
    let s = await signIn('tra-ann');
    let opened = s.answer.next === 'mfa' ? await openStep(s.b, s.answer) : {};
    const annStarts = rows('session.start', 'tra-ann').length;
    note(s.answer.next === 'mfa' && s.answer.step === 'terms' &&
         /\/authn\/terms\?/.test(String(s.answer.location)) &&
         opened.view && opened.view.terms &&
         opened.view.terms.terms.version === 'v2' &&
         opened.view.terms.terms.url === 'https://tra.example/terms' &&
         opened.view.terms.privacy === null && annStarts === 0,
         'B1. a password sign-in starts no session and lands on the ' +
         'terms step, which names the version and its address',
         JSON.stringify([s.answer.json || s.answer, opened.view]));
    const wrong = await stepAct(s.b, opened, 'roles', { roles: [] });
    note(wrong.next !== 'redirect' && kindLines('tra-ann', 'terms')
           .length === 1,
         'B2. another step\'s act on its id is refused',
         JSON.stringify(wrong.json || wrong));

    // C. Decline.
    const declined = await stepAct(s.b, opened, 'terms', { accept: false });
    note(declined.next === 'refused' &&
         /\/authn\/login\?authn=/.test(String(declined.location ||
           (declined.json && declined.json.location) || '')) &&
         codeRecorded('STS-SREG-0043') &&
         rows('session.start', 'tra-ann').length === annStarts &&
         kindLines('tra-ann', 'terms').join('|') ===
           '20260101000000Z terms v1',
         'C1. Decline records nothing, starts no session and returns to ' +
         'the screen (STS-SREG-0043)', JSON.stringify(declined.json ||
                                                      declined));
    s = await signIn('tra-ann');
    note(s.answer.next === 'mfa' && s.answer.step === 'terms',
         'C2. the next sign-in asks again', JSON.stringify(s.answer.json ||
                                                           s.answer));

    // D. Accept.
    opened = await openStep(s.b, s.answer);
    const accepted = await stepAct(s.b, opened, 'terms', { accept: true });
    const annLines = kindLines('tra-ann', 'terms');
    note(startsSession(accepted) &&
         rows('session.start', 'tra-ann').length === annStarts + 1 &&
         annLines.length === 2 && / terms v2$/.test(annLines[1]) &&
         rows('registration.consent', 'tra-ann').length === 1,
         'D1. Accept records v2 and starts the held session',
         JSON.stringify([accepted.json || accepted, annLines]));
    s = await signIn('tra-ann');
    note(startsSession(s.answer),
         'D2. the next sign-in is not asked', JSON.stringify(s.answer.json ||
                                                              s.answer));

    // E. A sign-in racing a version change.
    s = await signIn('tra-bob');
    opened = await openStep(s.b, s.answer);
    config.setOverride('selfService.termsVersion', 'v3');
    const raced = await stepAct(s.b, opened, 'terms', { accept: true });
    const again = await openStep(s.b, s.answer);
    note(raced.next !== 'redirect' && codeRecorded('STS-SREG-0044') &&
         kindLines('tra-bob', 'terms').length === 1 &&
         again.view && again.view.terms &&
         again.view.terms.terms.version === 'v3',
         'E1. the version raised while the page was open: nothing is ' +
         'written and the page names the new one (STS-SREG-0044)',
         JSON.stringify([raced.json || raced, again.view]));
    const second = await stepAct(s.b, again, 'terms', { accept: true });
    const bobLines = kindLines('tra-bob', 'terms');
    note(startsSession(second) && bobLines.length === 2 &&
         / terms v3$/.test(bobLines[1]),
         'E2. accepting the new one records it alone, and the sign-in ' +
         'goes on', JSON.stringify([second.json || second, bobLines]));

    // F. Two tabs at once.
    const tab1 = await signIn('tra-cat');
    const tab2 = await signIn('tra-cat');
    const page1 = await openStep(tab1.b, tab1.answer);
    const page2 = await openStep(tab2.b, tab2.answer);
    const both = await Promise.all([
      stepAct(tab1.b, page1, 'terms', { accept: true }),
      stepAct(tab2.b, page2, 'terms', { accept: true })]);
    // One tab may find the other's lock held: it keeps its step (409),
    // and answering again finds v3 recorded and writes nothing.
    const retried = await Promise.all(both.map(function (one, at) {
      if (startsSession(one)) {
        return one;
      }
      return stepAct(at === 0 ? tab1.b : tab2.b, at === 0 ? page1 : page2,
                     'terms', { accept: true });
    }));
    const catLines = kindLines('tra-cat', 'terms');
    note(page1.view && page2.view && retried.every(startsSession) &&
         catLines.length === 2 && / terms v3$/.test(catLines[1]),
         'F1. two tabs accepting at once: one line, and both sign-ins go on',
         JSON.stringify([both.map(function (a) {
           return a.json || a;
         }), catLines]));

    // G. Terms and the privacy notice together.
    config.setOverride('selfService.privacyConsentRequired', true);
    config.setOverride('selfService.privacyVersion', 'p2');
    s = await signIn('tra-gus');
    opened = await openStep(s.b, s.answer);
    const gusDone = await stepAct(s.b, opened, 'terms', { accept: true });
    note(opened.view && opened.view.terms &&
         opened.view.terms.terms.version === 'v3' &&
         opened.view.terms.privacy.version === 'p2' &&
         startsSession(gusDone) &&
         / privacy p2$/.test(kindLines('tra-gus', 'privacy').pop() || '') &&
         / terms v3$/.test(kindLines('tra-gus', 'terms').pop() || ''),
         'G1. both named on one page, both recorded',
         JSON.stringify([opened.view, linesOf('tra-gus')]));

    // H. A door that cannot draw the step; a keyed caller.
    const elsewhere = { request: { headers: {} },
                        credential: { kind: 'federation' } };
    const other = authn.startSession(fakeRes, 'tra-dan', ['fed'], '1',
                                     'a test', elsewhere);
    note(!!other && !elsewhere.termsAcceptance &&
         kindLines('tra-dan', 'terms').length === 1,
         'H1. a door that cannot draw the step is not refused, and ' +
         'nothing is recorded (STS-SREG-0046)',
         JSON.stringify(elsewhere.refusedWith || ''));
    const keyed = authn.startSession(fakeRes, 'tra-eve', ['pwd'], '1',
      'a test', { key: 'tra-key-' + Date.now(), credential: {} });
    note(!!keyed, 'H2. a keyed caller is never asked');

    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'sts-tra-' + process.pid + '-' +
                                     Date.now() + '.json');
  const env = Object.assign({}, process.env, { TRA_OUT: out, TRA_ROOT: ROOT,
    STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      cwd: ROOT, env: env, encoding: 'utf8', timeout: 240000,
      maxBuffer: 256 * 1024 * 1024 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // The child died before writing a report; said below with its status.
    findings = null;
  }
  try {
    fs.rmSync(out, { force: true });
  } catch (e) {
    // A temporary file left behind is not a failed assertion.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings),
              'the child process reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'terms_reacceptance',
  describe: 'new terms at sign-in (#1395): who is due, the held session, ' +
            'decline, accept, a version raised while the page is open, two ' +
            'tabs at once, terms and privacy together, and the doors that ' +
            'cannot ask',
  run: run
};
