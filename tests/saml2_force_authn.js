// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml2_force_authn.js
//
// ===========================================================================
// ONE TRIP TO THE SIGN-IN SCREEN PER SAML 2.0 REQUEST (2026-09-14).
//
// THE LOOP. `/saml2/sso` holds an AuthnRequest while the person is at the
// sign-in screen, and the return address reads the request again from its XML.
// So `ForceAuthn="true"` was as true on the way back as on the way in, the
// fresh session the person had just made changed nothing, and they were sent
// to the screen again — for ever. Cancel looped too, for a different reason:
// the `authn_error` the screen reports was checked AFTER the session, and a
// person who cancels has no session, so they were sent back to the screen
// before the cancellation was read. A RequestedAuthnContext the sign-in could
// not meet had the same shape as ForceAuthn.
//
// An in-process probe drove all three and counted redirects: twelve hops and
// still going, for ForceAuthn and for Cancel. `saml/CLAUDE.md` records the fix;
// this file is its contract, over HTTP, against the whole stack:
//
//   1. ForceAuthn with no session: one trip, a Success Response.
//   2. ForceAuthn with a session: the screen IS shown (the attribute still
//      means something), one trip, Success, and a fresh AuthnInstant.
//   3. ForceAuthn, and the browser comes back WITHOUT authenticating again:
//      AuthnFailed (STS-SAML-0055), not the screen a second time.
//   4. Cancel at the screen with no session: AuthnFailed after one trip.
//   5. A multi-factor RequestedAuthnContext still unmet on the way back:
//      NoAuthnContext (STS-SAML-0056).
//   6. Unchanged: a plain request with a session is single sign-on with no
//      screen, and IsPassive with no session is NoPassive.
//   7. A RequestedAuthnContext of only the EAP phr URI, on a password
//      session: one trip (a key is forced), and NoAuthnContext
//      (STS-SAML-0116) when the person does not earn it. Only the hardware
//      URI also sets phishingClass phrh.
//   8. The same URI beside PasswordProtectedTransport does not force a
//      trip, and the assertion keeps PasswordProtectedTransport.
//   9. IsPassive with a password session and only the phr URI is NoPassive.
//  10. SAML 1.1's non-spec authnContextClassRef does the same one trip and
//      then a page (STS-SAML-0117). Without the parameter the method stays
//      am:password.
//
// WHY A CHILD PROCESS: it serves the whole protocol stack on a loopback port.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'saml2_force_authn',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.FA_ROOT;
  const OUT = process.env.FA_OUT;
  const http = require('http');
  const zlib = require('zlib');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    // One of the classes `saml2_sso.ts` reads as a demand for a second factor
    // (`AC_MFA_DEMANDS`).
    const MFA =
      'urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract';
    const authn = require(ROOT + '/authn/authn');
    // The sign-in screen over `/authn-api` since #571.
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');

    let jar = {};
    function request(method, target, form) {
      const url = new URL(target, base);
      return new Promise(function (resolve) {
        const body = form ? new URLSearchParams(form).toString() : '';
        const headers = { cookie: Object.keys(jar).map(function (k) {
          return k + '=' + jar[k];
        }).join('; ') };
        if (form) {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({ host: '127.0.0.1', port: port,
          path: url.pathname + url.search, method: method, headers: headers },
        function (res) {
          [].concat(res.headers['set-cookie'] || []).forEach(function (line) {
            const pair = String(line).split(';')[0];
            const i = pair.indexOf('=');
            if (i > 0 && pair.slice(i + 1)) {
              jar[pair.slice(0, i)] = pair.slice(i + 1);
            }
          });
          let text = '';
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, location: res.headers.location,
                      text: text });
          });
        });
        req.end(body);
      });
    }

    function authnRequest(opts) {
      const o = opts || {};
      const xml = '<samlp:AuthnRequest ' +
        'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
        'ID="_fa' + Date.now() +
        require('crypto').randomBytes(8).toString('hex') + '" ' +
        'Version="2.0" IssueInstant="' + new Date().toISOString() + '" ' +
        // A stand-in address: the Response is read off the form and never
        // POSTed, so nothing has to answer there (#592 deleted the mock SP).
        'AssertionConsumerServiceURL="https://sp.force-authn.test/acs"' +
        (o.force ? ' ForceAuthn="true"' : '') +
        (o.passive ? ' IsPassive="true"' : '') + '>' +
        '<saml:Issuer>urn:force-authn:sp</saml:Issuer>' +
        (o.context ? '<samlp:RequestedAuthnContext Comparison="exact">' +
          [].concat(o.context).map(function (one) {
            return '<saml:AuthnContextClassRef>' + one +
              '</saml:AuthnContextClassRef>';
          }).join('') +
          '</samlp:RequestedAuthnContext>' : '') +
        '</samlp:AuthnRequest>';
      return '/saml2/sso?SAMLRequest=' + encodeURIComponent(
        zlib.deflateRawSync(Buffer.from(xml)).toString('base64'));
    }

    // What came back: the decoded Response's status codes and AuthnInstant.
    function responseOf(r) {
      const m = /name="SAMLResponse" value="([^"]+)"/.exec(r.text);
      if (!m) {
        return null;
      }
      const xml = Buffer.from(m[1], 'base64').toString('utf8');
      const codes = [];
      const re = /StatusCode Value="([^"]+)"/g;
      let one;
      while ((one = re.exec(xml))) {
        codes.push(one[1].split(':').pop());
      }
      const instant = /AuthnInstant="([^"]+)"/.exec(xml);
      const message = /<samlp:StatusMessage>([^<]*)</.exec(xml);
      const classRef = /AuthnContextClassRef>([^<]*)</.exec(xml);
      const method = /AuthenticationMethod="([^"]+)"/.exec(xml);
      return { codes: codes, authnInstant: instant ? instant[1] : '',
               message: message ? message[1] : '',
               classRef: classRef ? classRef[1] : '',
               method: method ? method[1] : '' };
    }

    // Walks a flow. `atScreen` decides what happens at the sign-in screen:
    // 'login', 'cancel', or 'skip' — go straight to the return address, which
    // is what a browser that never authenticated would present.
    async function drive(start, atScreen, username) {
      let r = await request('GET', start);
      let screens = 0;
      let returnTo = '';
      let record = null;
      for (let hop = 0; hop < 12; hop += 1) {
        // THE SIGN-IN SCREEN IS A STATIC PAGE SINCE #571: its act goes to
        // `/authn-api`, and its answer names where the browser goes next,
        // as the form's 303 did.
        const screenAt = r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && r.location &&
          /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(r.location) ? String(r.location) : '';
        if (screenAt) {
          screens += 1;
          if (atScreen === 'skip') {
            // The return address the sign-in would have sent the browser to,
            // off the pending record — presented without authenticating.
            const authnId = /[?&#]authn=([^&]+)/.exec(screenAt)[1];
            const pending = realms.run(realms.DEFAULT_REALM, function () {
              return authn.pendingFor(decodeURIComponent(authnId));
            });
            if (!record) {
              record = pending;
            }
            returnTo = pending ? pending.returnTo : '';
            r = await request('GET', returnTo);
            atScreen = 'done';
            continue;
          }
          const authnId = /[?&#]authn=([^&]+)/.exec(screenAt)[1];
          const pending = realms.run(realms.DEFAULT_REALM, function () {
            return authn.pendingFor(decodeURIComponent(authnId));
          });
          if (!record) {
            record = pending;
          }
          const answer = await authnScreen.submit({ port: port, jar: jar,
            at: screenAt, fields: { action: atScreen,
                                    username: username || 'fa-alice',
                                    password: 'x' } });
          r = { status: answer.status,
                location: String(answer.headers.location || ''),
                text: answer.text };
          continue;
        }
        if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && r.location) {
          if (/\/saml2\/sso\?rid=/.test(r.location)) {
            returnTo = r.location;
          }
          r = await request('GET', r.location);
          continue;
        }
        break;
      }
      return { final: r, screens: screens, returnTo: returnTo,
               record: record, response: responseOf(r) };
    }
    function lastCode(code) {
      return realms.run(realms.DEFAULT_REALM, function () {
        return audit.list().some(function (event) {
          return event.errorCode === code;
        });
      });
    }

    // 1. ForceAuthn, no session
    jar = {};
    let f = await drive(authnRequest({ force: true }), 'login');
    note(f.screens === 1 && f.response &&
         f.response.codes[0] === 'Success',
         '1. ForceAuthn with no session: ONE trip to the sign-in screen and a ' +
         'Success Response — it looped for ever before',
         JSON.stringify({ screens: f.screens, response: f.response,
                          status: f.final.status }));

    // 6a. a plain request with that session is single sign-on
    let sso = await drive(authnRequest({}), 'login');
    note(sso.screens === 0 && sso.response &&
         sso.response.codes[0] === 'Success',
         '6a. unchanged: a plain request with a session is single sign-on, ' +
         'no screen', JSON.stringify({ screens: sso.screens }));

    // 2. ForceAuthn, with a session
    await new Promise(function (r) { setTimeout(r, 1100); });
    const before = f.response ? f.response.authnInstant : '';
    f = await drive(authnRequest({ force: true }), 'login');
    note(f.screens === 1 && f.response &&
         f.response.codes[0] === 'Success' &&
         f.response.authnInstant > before,
         '2. ForceAuthn WITH a session still shows the screen once, and the ' +
         'Response carries a FRESH AuthnInstant',
         JSON.stringify({ screens: f.screens, before: before,
                          after: f.response && f.response.authnInstant }));

    // 3. ForceAuthn, back without authenticating
    await new Promise(function (r) { setTimeout(r, 1100); });
    f = await drive(authnRequest({ force: true }), 'skip');
    note(f.screens === 1 && f.response &&
         f.response.codes.indexOf('AuthnFailed') >= 0 &&
         lastCode('STS-SAML-0055'),
         '3. ForceAuthn and the browser comes back WITHOUT authenticating ' +
         'again: AuthnFailed (STS-SAML-0055), not the screen a second time',
         JSON.stringify({ screens: f.screens, response: f.response,
                          status: f.final.status }));

    // 4. Cancel with no session
    jar = {};
    f = await drive(authnRequest({}), 'cancel');
    // Reported AS A CANCELLATION (STS-SAML-0009, the screen's own reason in
    // the StatusMessage) — the one-trip rule alone would also answer
    // AuthnFailed, as "came back with no session", which is a different fact.
    note(f.screens === 1 && f.response &&
         f.response.codes.indexOf('AuthnFailed') >= 0 &&
         !/no session/.test(f.response.message) && lastCode('STS-SAML-0009'),
         '4. Cancel at the screen with no session: AuthnFailed after ONE trip, ' +
         'reported as the cancellation it was — it was sent back to the ' +
         'screen before the cancellation was read',
         JSON.stringify({ screens: f.screens, response: f.response,
                          status: f.final.status }));

    // 5. an unmet multi-factor context on the way back
    jar = {};
    await drive(authnRequest({}), 'login', 'fa-bob');
    f = await drive(authnRequest({ context: MFA }), 'skip', 'fa-bob');
    note(f.screens === 1 && f.response &&
         f.response.codes.indexOf('NoAuthnContext') >= 0 &&
         lastCode('STS-SAML-0056'),
         '5. a multi-factor RequestedAuthnContext still unmet on the way back: ' +
         'NoAuthnContext (STS-SAML-0056), not another trip',
         JSON.stringify({ screens: f.screens, response: f.response,
                          status: f.final.status }));

    // 6b. IsPassive with no session
    jar = {};
    f = await drive(authnRequest({ passive: true }), 'login');
    note(f.screens === 0 && f.response &&
         f.response.codes.indexOf('NoPassive') >= 0,
         '6b. unchanged: IsPassive with no session is No passive and no screen',
         JSON.stringify({ screens: f.screens, response: f.response }));

    // 7–10. The EAP class URIs (#736). A password session earns neither.
    const PHR =
      'http://schemas.openid.net/pape/policies/2007/06/phishing-resistant';
    const PHRH =
      'http://schemas.openid.net/acr/2016/07/phishing-resistant-hardware';
    const PPT =
      'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport';
    jar = {};
    await drive(authnRequest({}), 'login', 'fa-erin');
    f = await drive(authnRequest({ context: PHR }), 'skip', 'fa-erin');
    note(f.screens === 1 && f.record && f.record.forceKey === true &&
         f.record.phishingClass === '' && f.response &&
         f.response.codes.indexOf('NoAuthnContext') >= 0 &&
         lastCode('STS-SAML-0116'),
         '7. only the phr URI forces a key and, unmet, is NoAuthnContext ' +
         '(STS-SAML-0116) after one trip',
         JSON.stringify({ screens: f.screens,
           forceKey: f.record && f.record.forceKey,
           phishingClass: f.record && f.record.phishingClass,
           response: f.response }));
    f = await drive(authnRequest({ context: PHRH }), 'skip', 'fa-erin');
    note(f.screens === 1 && f.record && f.record.forceKey === true &&
         f.record.phishingClass === 'phrh' && f.response &&
         f.response.codes.indexOf('NoAuthnContext') >= 0,
         '7b. only the hardware URI also sets phishingClass phrh',
         JSON.stringify({ screens: f.screens,
           phishingClass: f.record && f.record.phishingClass,
           response: f.response }));
    f = await drive(authnRequest({ context: [PPT, PHR] }), 'login',
                    'fa-erin');
    note(f.screens === 0 && f.response &&
         f.response.codes[0] === 'Success' &&
         f.response.classRef === PPT,
         '8. phr beside PasswordProtectedTransport does not force a trip, ' +
         'and the assertion keeps PasswordProtectedTransport',
         JSON.stringify({ screens: f.screens, response: f.response }));
    f = await drive(authnRequest({ context: PHR, passive: true }), 'login',
                    'fa-erin');
    note(f.screens === 0 && f.response &&
         f.response.codes.indexOf('NoPassive') >= 0 &&
         /RequestedAuthnContext/.test(f.response.message),
         '9. IsPassive with a password session and only the phr URI is ' +
         'NoPassive',
         JSON.stringify({ screens: f.screens, response: f.response }));
    function saml11(withClass) {
      return '/saml11/sso?providerId=' + encodeURIComponent('urn:phr:sp') +
        '&shire=' + encodeURIComponent('https://sp.phr.test/acs') +
        '&TARGET=' + encodeURIComponent('https://sp.phr.test/app') +
        (withClass
          ? '&authnContextClassRef=' + encodeURIComponent(PHR) : '');
    }
    f = await drive(saml11(true), 'skip', 'fa-erin');
    note(f.screens === 1 && f.record && f.record.forceKey === true &&
         f.final.status === HttpStatus.FORBIDDEN && lastCode('STS-SAML-0117'),
         '10. SAML 1.1 authnContextClassRef is one trip, then a page ' +
         '(STS-SAML-0117)',
         JSON.stringify({ screens: f.screens, status: f.final.status,
           forceKey: f.record && f.record.forceKey }));
    f = await drive(saml11(false), 'login', 'fa-erin');
    note(f.screens === 0 && f.response &&
         f.response.method ===
           'urn:oasis:names:tc:SAML:1.0:am:password',
         '10b. SAML 1.1 without the parameter keeps am:password',
         JSON.stringify({ screens: f.screens, method: f.response &&
           f.response.method, status: f.final.status }));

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

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'saml2-force-authn-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|SAML|CONFIG_FILE$)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', FA_ROOT: ROOT, FA_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings), 'the child process reported',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-800))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'saml2_force_authn',
  describe: 'a SAML 2.0 request makes one trip to the sign-in screen: ' +
            'ForceAuthn answered from a fresh authentication, AuthnFailed or ' +
            'NoAuthnContext when the trip did not achieve it, and Cancel read ' +
            'before the session',
  run: run
};
