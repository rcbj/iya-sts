// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_second_factor.js
//
// ===========================================================================
// A SECOND FACTOR FOR ADMINISTRATORS, AS POLICY (#246, 2026-09-26).
//
// rcbj: "I want admin having MFA to be a policy decision that is defined
// under Directory->Policies in the default realm." The authentication
// policy's `requireSecondFactorForAdministrators` — `if-held`, `offer` (the
// default for now) or `always` — for anybody holding a console role. What
// this holds:
//
//   A. THE FIELD: its values and default, the save that refuses `always`
//      with no second-factor mechanism, and the sentence the page draws.
//   B. WHO: `credentials.mfaRequirementFor()` offers a second factor to an
//      administrator and to nobody else, requires it under `always`, and
//      only ever OFFERS it to the default realm's built-in administrator.
//   C. THE OFFER, over HTTP: the sign-in screen draws the set-up step with
//      an Ignore button, and Ignore signs the person in on their password.
//   D. `always`: no Ignore button, and an Ignore posted anyway is refused.
//   E. Somebody who is not an administrator is never offered one.
//   F. AT ELEVATED RISK (#226's console, never locked out): the offer is
//      made, recorded as STS-RISK-0039, and Ignore reaches the console.
//      SOMEBODY WHO IS ONLY A SECURITY ADMINISTRATOR is led to set one up
//      and is signed in once they have (#3283).
//   G. A TRUST REALM (#2236): the administrator is found on the roster of
//      the realm signed in to, not the default realm's.
//
// In a child process, because it loads the whole stack and changes settings
// and policies the rest of the in-process suite must not see.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'admin_second_factor',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.RD_ROOT;
  // An address compared by parsing it (`protocol/url_match.js`),
  // required here: this function runs in a child of its own.
  const urls = require(ROOT + '/tests/protocol/url_match.js');
  const OUT = process.env.RD_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function browser(port, userAgent) {
    const jar = {};
    const go = function (method, urlPath, opts) {
      const o = opts || {};
      return new Promise(function (resolve) {
        const body = o.form ? new URLSearchParams(o.form).toString() : '';
        const headers = Object.assign({ 'user-agent': userAgent },
                                      o.headers || {});
        if (!o.noCookies && Object.keys(jar).length) {
          headers.cookie = Object.keys(jar).map(function (k) {
            return k + '=' + jar[k];
          }).join('; ');
        }
        if (method !== 'GET') {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({ host: '127.0.0.1', port: port,
                                   path: String(urlPath).replace(
                                     /^https?:\/\/[^/]+/, ''),
                                   method: method, headers: headers },
                                 function (res) {
          let text = '';
          (res.headers['set-cookie'] || []).forEach(function (line) {
            const pair = line.split(';')[0];
            const eq = pair.indexOf('=');
            jar[pair.slice(0, eq)] = pair.slice(eq + 1);
          });
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text });
          });
        });
        req.end(body);
      });
    };
    return { go: go, jar: jar };
  }

  const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ' +
    'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const applications = require(ROOT + '/common/applications');
    const config = require(ROOT + '/common/config');
    const audit = require(ROOT + '/common/audit');
    const credentials = require(ROOT + '/common/credentials');
    const authnPolicy = require(ROOT + '/common/authn_policy');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const adminRbac = require(ROOT + '/admin-ui/admin_rbac');
    const riskDatasets = require(ROOT + '/risk/risk_datasets');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    config.setOverride('oauth2.consentRequired', false);
    const SECRET = 'admin-second-factor-secret-0123456789ab';
    const REDIRECT = 'https://rp.admin-mfa.example/cb';
    const CLIENT = 'asf-client';
    applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
                oauthRedirectUri: [REDIRECT],
                oauthGrantType: ['authorization_code'],
                oauthAllowedScope: ['openid'],
                oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
    const policyWith = function (fields) {
      const saved = authnPolicy.save('default',
        Object.assign({}, authnPolicy.DEFAULTS, fields));
      if (!saved.ok) {
        throw new Error('policy not saved: ' + JSON.stringify(saved.errors));
      }
    };
    const auditOf = function (action, actor) {
      return audit.list().filter(function (row) {
        return row.action === action && row.actor === actor;
      });
    };
    const pathOf = function (location) {
      const u = new URL(String(location || ''), 'http://127.0.0.1');
      return u.pathname + u.search;
    };
    // THE SIGN-IN SCREEN AND ITS STEPS ARE A STATIC SURFACE OVER
    // `/authn-api` (#571, #572): `tests/tools/authn_screen.js` drives them as
    // the page does, in this browser's jar.
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    // The password step of a sign-in to `start` (a path answering with a
    // redirect toward the sign-in screen), answered as `username`: a
    // redirect's answer (status 303, `headers.location`), or the step's
    // page it names, opened (`view`).
    const passwordStep = async function (b, start, username) {
      let at = await b.go('GET', start);
      for (let i = 0; i < 4 && at.status >= HttpStatus.MULTIPLE_CHOICES && at
        .status < HttpStatus.BAD_REQUEST &&
           !/\/authn\/login\?/.test(String(at.headers.location || ''));
           i++) {
        at = await b.go('GET', pathOf(at.headers.location));
      }
      return authnScreen.follow({ port: port, jar: b.jar, userAgent: CHROME,
        at: pathOf(at.headers.location),
        fields: { username: username, password: 'anything',
                  action: 'login' } });
    };
    // An act on the set-up step `page` opened (#572).
    const setupAct = function (b, page, op) {
      return authnScreen.stepAct({ port: port, jar: b.jar,
                                   userAgent: CHROME, opened: page, op: op,
                                   body: {} });
    };
    const followTo = async function (b, first, pattern) {
      let at = first;
      for (let i = 0; i < 5 && at.status >= HttpStatus.MULTIPLE_CHOICES && at
        .status < HttpStatus.BAD_REQUEST &&
           !pattern.test(String((at.headers || {}).location || '')); i++) {
        at = await b.go('GET', pathOf(at.headers.location));
      }
      return at;
    };
    const authorizeAt = '/oauth2/authorize?' + new URLSearchParams({
      client_id: CLIENT, response_type: 'code', redirect_uri: REDIRECT,
      scope: 'openid', state: 's', nonce: 'n' }).toString();
    // The set-up step's id where the view offers Ignore (#246), or ''.
    const ignoreOf = function (page) {
      const v = (page && page.view) || {};
      return v.page === 'setup' && v.setup && v.setup.optional
        ? String(page.id || '') : '';
    };

    // --- A. the field -----------------------------------------------------
    const field = authnPolicy.FIELD_BY_KEY.requireSecondFactorForAdministrators;
    note(field && field.values.join(',') === 'if-held,offer,always' &&
         authnPolicy.DEFAULTS.requireSecondFactorForAdministrators === 'offer',
         'A1. the field is if-held, offer or always, and offer by default',
         JSON.stringify(field && field.values));
    const secondOff = {};
    Object.keys(authnPolicy.DEFAULTS).forEach(function (key) {
      if (/SecondFactor$/.test(key) && key.indexOf('require') !== 0) {
        secondOff[key] = false;
      }
    });
    const refused = authnPolicy.validate(Object.assign({},
      authnPolicy.DEFAULTS, secondOff,
      { requireSecondFactorForAdministrators: 'always' }));
    note(refused && (refused.problems || []).some(function (e) {
           return /administrators/.test(e);
         }),
         'A2. always with no second-factor mechanism accepted is refused',
         JSON.stringify(refused && refused.problems));
    note(authnPolicy.describe().some(function (line) {
      return /administrators who hold none are offered one/.test(line);
    }), 'A3. the page says what the default does');

    // --- B. who -------------------------------------------------------------
    ldap.createUser('asf-alice', { invent: false });
    ldap.createUser('asf-bob', { invent: false });
    adminRbac.grant('asf-alice', 'write', { via: 'test', actor: 'test' });
    // The built-in administrator, in the roster as a started service seeds
    // it: this stack binds no listener, so nothing seeded it.
    const builtIn = String(config.value('admin.bootstrapUsername') || '');
    if (builtIn) {
      ldap.createUser(builtIn, { invent: false });
      adminRbac.grant(builtIn, 'write', { via: 'test', actor: 'test' });
    }
    const alice = credentials.mfaRequirementFor('asf-alice');
    const bob = credentials.mfaRequirementFor('asf-bob');
    note(alice.offered && !alice.required && !bob.offered && !bob.required,
         'B1. offer: an administrator is offered a second factor, and ' +
         'somebody holding no console role is not',
         JSON.stringify({ alice: alice, bob: bob }));
    policyWith({ requireSecondFactorForAdministrators: 'always' });
    const aliceAlways = credentials.mfaRequirementFor('asf-alice');
    const builtInAlways = builtIn
      ? credentials.mfaRequirementFor(builtIn) : null;
    note(aliceAlways.required && aliceAlways.byAdministrator &&
         !aliceAlways.offered && builtInAlways &&
         builtInAlways.offered && !builtInAlways.required,
         'B2. always: an administrator must set one up, and the built-in ' +
         'administrator (' + builtIn + ') is only offered one',
         JSON.stringify({ alice: aliceAlways, builtIn: builtInAlways }));
    policyWith({ requireSecondFactorForAdministrators: 'if-held' });
    const aliceIfHeld = credentials.mfaRequirementFor('asf-alice');
    note(!aliceIfHeld.offered && !aliceIfHeld.required,
         'B3. if-held: an administrator is asked as everybody else is',
         JSON.stringify(aliceIfHeld));
    policyWith({});

    // --- C. the offer, over HTTP ------------------------------------------
    const b1 = browser(port, CHROME);
    const offeredPage = await passwordStep(b1, authorizeAt, 'asf-alice');
    const offerId = ignoreOf(offeredPage);
    note(offeredPage.status === HttpStatus.OK && !!offerId &&
         offeredPage.view.setup.state === 'choose' &&
         !offeredPage.view.setup.proved,
         'C1. an administrator with no second factor is shown the set-up ' +
         'step with an Ignore button', offeredPage.status + ' ' +
         String(offeredPage.text).slice(0, 160));
    const ignored = await setupAct(b1, offeredPage, 'skip');
    const landed = await followTo(b1, ignored,
                                  // The whole address: its path ends there.
                                  new RegExp('^' + REDIRECT.replace(
                                    /[.*+?^${}()|[\]\\/]/g, '\\$&') +
                                    '(?:[?#]|$)'));
    note(urls.isAt(String(landed.headers.location || ''), REDIRECT) &&
         /^\?code=/.test(new URL(landed.headers.location).search) &&
         auditOf('authn.mfa.enrolment.offered', 'asf-alice').length &&
         auditOf('authn.mfa.enrolment.declined', 'asf-alice').length,
         'C2. Ignore signs them in on their password, and the offer and ' +
         'the refusal of it are both on the audit log',
         ignored.status + ' ' + String(landed.headers.location || ''));

    // --- D. always ----------------------------------------------------------
    policyWith({ requireSecondFactorForAdministrators: 'always' });
    const b2 = browser(port, CHROME);
    const requiredPage = await passwordStep(b2, authorizeAt, 'asf-alice');
    const requiredId = requiredPage.view &&
      requiredPage.view.page === 'setup' ? String(requiredPage.id) : '';
    const pushed = await setupAct(b2, requiredPage, 'skip');
    note(requiredPage.status === HttpStatus.OK && !!requiredId &&
         !ignoreOf(requiredPage) && pushed.apiStatus === 400 &&
         /cannot be ignored/.test(pushed.errors.join(' ')),
         'D1. always: the set-up step has no Ignore button, and an Ignore ' +
         'posted anyway is refused (STS-AUTHN-0270)',
         requiredPage.status + ' ' + pushed.status);
    // Somebody whose only role is Security Administrator (#3283): the same
    // step, and it takes the enrolment, so nobody is shut out by it.
    ldap.createUser('asf-dora', { invent: false });
    adminRbac.grant('asf-dora', 'security', { via: 'test', actor: 'test' });
    const doraPage = await passwordStep(browser(port, CHROME), authorizeAt,
                                        'asf-dora');
    const doraSetup = (doraPage.view && doraPage.view.setup) || {};
    note(doraPage.status === HttpStatus.OK &&
         doraPage.view && doraPage.view.page === 'setup' &&
         !doraSetup.optional && doraSetup.state === 'choose' &&
         JSON.stringify(doraSetup) === JSON.stringify(
           requiredPage.view.setup),
         'D2. somebody who is only a Security Administrator is led to the ' +
         'same set-up step, with the same mechanisms to choose from',
         JSON.stringify([doraSetup, requiredPage.view.setup]).slice(0, 600));
    policyWith({});

    // --- E. not an administrator -------------------------------------------
    const b3 = browser(port, CHROME);
    const bobAnswer = await passwordStep(b3, authorizeAt, 'asf-bob');
    note(bobAnswer.status >= HttpStatus.MULTIPLE_CHOICES && bobAnswer
      .status < HttpStatus.BAD_REQUEST &&
         !auditOf('authn.mfa.enrolment.offered', 'asf-bob').length,
         'E1. somebody holding no console role signs straight in',
         bobAnswer.status + ' ' + String(bobAnswer.headers.location || ''));

    // --- F. at elevated risk, at the console --------------------------------
    config.setOverride('risk.enforceInDevelopment', true);
    config.setOverride('risk.datasetShrinkLimitPercent', 100);
    const denied = await riskDatasets.importVersion({
      dataset: 'iplist.operator-deny', realm: 'default', format: 'ip-list',
      content: '127.0.0.1\n', version: 'asf-deny-1', source: 'upload' });
    ldap.createUser('asf-carl', { invent: false });
    adminRbac.grant('asf-carl', 'read', { via: 'test', actor: 'test' });
    const b4 = browser(port, CHROME);
    // THE CONSOLE SIGNS IN IN THE BROWSER since the cutover (#446): the
    // shell is drawn, and its sign-in starts at the authorize endpoint as
    // the public client, with PKCE, at the callback the shell registers.
    await b4.go('GET', '/admin');
    const consoleAuthorize = '/oauth2/authorize?' + new URLSearchParams({
      client_id: 'sts-admin-console', response_type: 'code',
      redirect_uri: 'http://127.0.0.1:' + port + '/admin/callback',
      scope: 'openid admin:read admin:write', state: 's',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256' }).toString();
    const riskyPage = await passwordStep(b4, consoleAuthorize, 'asf-carl');
    const riskyId = ignoreOf(riskyPage);
    const atRisk = auditOf('authn.mfa.enrolment.at-risk', 'asf-carl');
    let riskyDone = riskyId ? await setupAct(b4, riskyPage, 'skip')
                            : riskyPage;
    riskyDone = await followTo(b4, riskyDone, /\/admin\/callback\?/);
    note(denied && denied.ok && !!riskyId && atRisk.length === 1 &&
         atRisk[0].errorCode === 'STS-RISK-0039' &&
         /\/admin\/callback\?.*code=/.test(
           String((riskyDone.headers || {}).location || '')),
         'F1. at HIGH the console still offers the second factor, the ' +
         'offer is recorded as made at elevated risk (STS-RISK-0039), and ' +
         'Ignore reaches the console',
         JSON.stringify({ deny: denied && denied.ok, offered: !!riskyId,
           atRisk: atRisk.length,
           at: String((riskyDone.headers || {}).location || '').slice(0, 80),
           page: String(riskyPage.text).slice(0, 120) }));

    // --- G. a trust realm's own roster (#2236) ------------------------------
    // Who is an administrator for the offer is asked of the roster of the
    // realm signed in to. Until #2236 the default realm's was read, so a
    // trust realm's own administrators were never offered one and a person
    // named like a default-realm administrator (asf-alice) was.
    const realms = require(ROOT + '/common/realms');
    const G_RUN = require('crypto').randomBytes(3).toString('hex');
    const trust = realms.create({ id: 'asf' + G_RUN, name: 'asf ' + G_RUN });
    note(trust.ok, 'precondition: a trust realm',
         JSON.stringify(trust.errors || []));
    if (trust.ok) {
      try {
        await realms.run(trust.realm, async function () {
          const RADMIN = 'asf-radmin-' + G_RUN;
          ['asf-alice', RADMIN].forEach(function (name) {
            ldap.createUser(name, { invent: false });
          });
          adminRbac.grant(RADMIN, 'write', { via: 'test', actor: 'test',
                                             realm: trust.realm.id });
          const twin = credentials.mfaRequirementFor('asf-alice');
          const own = credentials.mfaRequirementFor(RADMIN);
          // The realm's first administrator, where one is required (#3283).
          const FIRST = String(config.value('admin.bootstrapUsername') || '');
          ldap.createUser(FIRST, { invent: false });
          adminRbac.grant(FIRST, 'security', { via: 'test', actor: 'test',
                                               realm: trust.realm.id });
          policyWith({ requireSecondFactorForAdministrators: 'always' });
          const first = credentials.mfaRequirementFor(FIRST);
          note(first.required !== first.offered && (first.offered ||
               first.byAdministrator),
               'G2. and its first administrator, as a Security ' +
               'Administrator, is offered one or led to set one up',
               JSON.stringify(first));
          policyWith({});
          note(!twin.offered && !twin.required && own.offered &&
               !own.required,
               'G1. in a trust realm, its own roster member is offered a ' +
               'second factor, and a person named like a default-realm ' +
               'administrator is not',
               JSON.stringify({ twin: twin, own: own }));
        });
      } finally {
        realms.remove(trust.realm.id);
      }
    }

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'admin-second-factor-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', RD_ROOT: ROOT, RD_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'admin_second_factor',
  describe: 'a second factor for administrators as authentication policy ' +
            '(#246): the field and its default, who is offered and who ' +
            'required, the Ignore button over HTTP, always without it, and ' +
            'the offer at elevated risk at the console',
  run: run
};
