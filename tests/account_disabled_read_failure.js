// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_disabled_read_failure.js
//
// ===========================================================================
// A DIRECTORY THAT CANNOT SAY WHETHER AN ACCOUNT IS DISABLED (#2865).
//
// `credentials.accountDisabled()` caught a throw from the directory's read
// and answered false, so while the read failed every disabled account was
// enabled at every door, and the KDC's own question (`readPerson()`, through
// `krb5_principals.personDisabled()`) did the same. The doors fail closed
// now: a read that throws is answered "disabled" and the door gives its own
// disabled refusal, logged under STS-AUTHN-0642 or STS-KRB-0272.
//
// **THE DIRECTORY'S OWN READS THROW HERE**, not `accountDisabled()`: the
// hooks `ldap/ldap_server.js` installs (`readAccountDisabled`, and the KDC's
// `readPerson`) are wrapped to throw for the people this file names, which is
// what a failing directory looks like to every caller above them.
//
//   A. controls: a person signs in, and the KDC answers them;
//   B. the person is disabled, and then the read of their lock fails;
//   C. every door that can be driven in this process refuses them anyway —
//      the sign-in screen, passwordless before the ceremony,
//      `credentials.verify()` (an LDAP bind, the password grant's check, a
//      UsernameToken, SCIM and SSF Basic, EST), the password grant, a refresh
//      token issued before, `authn.startSession()` with each other door's
//      shape, the issuance gate, the KDC — and the state says `unknown`;
//   D. what must NOT follow from "could not tell": a live session of
//      somebody whose read fails is not honoured, and is not ENDED either; a
//      sign-out still finds and ends it; and a disable while the read fails
//      is attempted rather than answered "already disabled";
//   E. the KDC's catch around its key source, which `krb5_person_keys`
//      never reaches by throwing: a source that throws is "disabled".
//
// In a child process on an ephemeral loopback port, development mode.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
// The child is handed the same module as its first line (`inAChild()`).
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'account_disabled_read_failure',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.ADR_ROOT;
  const urls = require(ROOT + '/tests/protocol/url_match.js');
  const OUT = process.env.ADR_OUT;
  const http = require('http');
  const crypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function browser(port) {
    const jar = {};
    const go = function (method, urlPath, opts) {
      const o = opts || {};
      return new Promise(function (resolve) {
        const body = o.json ? JSON.stringify(o.json)
          : (o.form ? new URLSearchParams(o.form).toString() : '');
        const headers = Object.assign({}, o.headers || {});
        if (!o.noCookies && Object.keys(jar).length) {
          headers.cookie = Object.keys(jar).map(function (k) {
            return k + '=' + jar[k];
          }).join('; ');
        }
        if (method !== 'GET') {
          headers['content-type'] = o.json ? 'application/json'
            : 'application/x-www-form-urlencoded';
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
            let parsed = null;
            try {
              parsed = JSON.parse(text);
            } catch (e) {
              parsed = { parseError: e.message };
            }
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text, json: parsed });
          });
        });
        req.end(body);
      });
    };
    return { go: go, jar: jar };
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    const app = require(ROOT + '/common/app');
    const applications = require(ROOT + '/common/applications');
    const config = require(ROOT + '/common/config');
    const authn = require(ROOT + '/authn/authn');
    const credentials = require(ROOT + '/common/credentials');
    const accountState = require(ROOT + '/common/account_state');
    const gate = require(ROOT + '/common/issuance_gate');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const principals = require(ROOT + '/kerberos/krb5_principals');
    const personKeys = require(ROOT + '/kerberos/krb5_person_keys');
    const kdc = require(ROOT + '/kerberos/krb5_kdc');
    const msgs = require(ROOT + '/kerberos/krb5_messages');
    const kcrypto = require(ROOT + '/kerberos/krb5_crypto');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('webauthn.mfaAllowed', false);

    // THE FAILING DIRECTORY: its two reads of the lock throw for anybody in
    // `failing`, by name or by subject, and answer as before for everybody
    // else.
    const failing = new Set();
    const fails = function (name) {
      return failing.has(String(name == null ? '' : name).trim());
    };
    const hooks = credentials.directoryInstalled();
    const kdcHooks = personKeys.currentDirectory();
    note(hooks && typeof hooks.readAccountDisabled === 'function' &&
         kdcHooks && typeof kdcHooks.readPerson === 'function',
         'precondition: the directory\'s hooks are installed');
    const readAccountDisabled = hooks.readAccountDisabled;
    hooks.readAccountDisabled = function (name) {
      if (fails(name)) {
        throw new Error('the directory could not be read (a test)');
      }
      return readAccountDisabled.apply(this, arguments);
    };
    const readPerson = kdcHooks.readPerson;
    kdcHooks.readPerson = function (name) {
      if (fails(name)) {
        throw new Error('the directory could not be read (a test)');
      }
      return readPerson.apply(this, arguments);
    };

    const SECRET = 'account-read-failure-secret-0123456789ab';
    const REDIRECT = 'https://rp.read-failure.example/cb';
    const CLIENT = 'adr-client';
    const madeClient = applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2', 'oidc', 'saml2'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
                oauthRedirectUri: [REDIRECT],
                oauthGrantType: ['authorization_code', 'refresh_token',
                                 'password'],
                oauthAllowedScope: ['openid'],
                oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
    note(madeClient && madeClient.ok !== false,
         'precondition: the application ' + CLIENT + ' is registered',
         JSON.stringify(madeClient && (madeClient.errors || madeClient.ok)));
    const ALICE = 'adr-alice';
    const BOB = 'adr-bob';
    const CAROL = 'adr-carol';
    const PASSWORD = 'Adr-' + crypto.randomBytes(6).toString('hex') +
                     '-Correct.Horse.Battery.Staple.42';
    [ALICE, BOB, CAROL].forEach(function (name) {
      ldap.createUser(name, { invent: false, attributes: {
        givenName: ['Adr'], sn: [name], mail: [name + '@example.test'] } });
      credentials.setPassword(name, PASSWORD);
    });
    const keyAdded = credentials.addKey(ALICE, {
      credentialId: 'adr-key-' + crypto.randomBytes(6).toString('hex'),
      label: 'adr key', publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'AA',
                                        y: 'AA' },
      signCount: 0 });
    note(keyAdded && keyAdded.ok !== false,
         'precondition: ' + ALICE + ' holds a passkey',
         JSON.stringify(keyAdded));

    const signIn = async function (b, username) {
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier)
        .digest('base64url');
      let r = await b.go('GET', '/oauth2/authorize?' + new URLSearchParams({
        client_id: CLIENT, response_type: 'code', redirect_uri: REDIRECT,
        scope: 'openid', state: 's', code_challenge: challenge,
        code_challenge_method: 'S256',
        nonce: 'n' + crypto.randomBytes(3).toString('hex') }).toString());
      if (r.status === HttpStatus.FOUND &&
          /\/authn\/login/.test(String(r.headers.location || ''))) {
        const sent = await authnScreen.submit({ port: port, jar: b.jar,
          at: String(r.headers.location),
          fields: { action: 'login', username: username,
                    password: PASSWORD } });
        if (sent.next !== 'redirect') {
          return { screen: sent, token: null };
        }
        r = await b.go('GET', String(sent.location || ''));
      }
      const loc = String(r.headers.location || '');
      const code = r.status === HttpStatus.FOUND && urls.isAt(loc, REDIRECT)
        ? new URL(loc).searchParams.get('code') : null;
      if (!code) {
        return { screen: r, token: null };
      }
      const token = await b.go('POST', '/oauth2/token', {
        noCookies: true,
        headers: { authorization: 'Basic ' +
          Buffer.from(CLIENT + ':' + SECRET).toString('base64') },
        form: { grant_type: 'authorization_code', code: code,
                redirect_uri: REDIRECT, scope: 'openid',
                code_verifier: verifier } });
      return { screen: r, token: token };
    };
    const tokenCall = function (form) {
      return browser(port).go('POST', '/oauth2/token', {
        headers: { authorization: 'Basic ' +
          Buffer.from(CLIENT + ':' + SECRET).toString('base64') },
        form: form });
    };
    const askKdc = async function (username) {
      const realm = principals.REALM;
      const reply = await kdc.handleMessage(msgs.encKdcReq({
        msgType: msgs.MSG_TYPE.AS_REQ,
        padata: [],
        reqBody: {
          kdcOptions: [msgs.KDC_OPTION.FORWARDABLE],
          cname: { type: msgs.NAME_TYPE.PRINCIPAL, name: [username] },
          realm: realm,
          sname: { type: msgs.NAME_TYPE.SRV_INST, name: ['krbtgt', realm] },
          till: new Date(Date.now() + 3600000),
          nonce: 424243,
          etypes: [kcrypto.etypeByName('aes256-cts-hmac-sha1-96').id]
        }
      }));
      const identified = msgs.identify(reply);
      if (identified &&
          identified.applicationNumber === msgs.APPLICATION.AS_REP) {
        return { asRep: true };
      }
      const err = msgs.readKrbError(reply);
      return { error: err.errorCode, text: String(err.eText || '') };
    };
    const gateAnswer = function (username) {
      return gate.check({ application: CLIENT,
                          kind: gate.ISSUANCE.SAML_ASSERTION,
                          subject: { kind: 'user', name: username,
                                     authenticated: true },
                          claims: null });
    };
    const startedFor = function (username, shape) {
      const res = { set: function () { return res; },
                    append: function () { return res; },
                    status: function () { return res; },
                    type: function () { return res; },
                    send: function () { return res; },
                    req: null };
      return authn.startSession(res, username, shape.amr, shape.acr,
                                shape.protocol, shape.detail || {});
    };
    const shapes = [
      ['federation', { amr: ['pwd'], acr: '1', protocol: 'Federation',
                       detail: { federation: { id: 'rel-1' } } }],
      ['SPNEGO', { amr: ['krb'], acr: '1', protocol: 'Kerberos v5',
                   detail: { presented: ALICE + '@EXAMPLE.COM' } }],
      ['a TLS client certificate', { amr: ['x509'], acr: '1',
                                     protocol: 'TLS', detail: {} }],
      ['WS-Trust', { amr: ['pwd'], acr: '1', protocol: 'WS-Trust',
                     detail: {} }]
    ];
    const passwordlessAttempt = async function (username) {
      const b = browser(port);
      const start = await b.go('GET', '/oauth2/authorize?' +
        new URLSearchParams({ client_id: CLIENT, response_type: 'code',
                              redirect_uri: REDIRECT, scope: 'openid',
                              state: 's', nonce: 'n1',
                              code_challenge: crypto.createHash('sha256')
                                .update(crypto.randomBytes(32))
                                .digest('base64url'),
                              code_challenge_method: 'S256' }).toString());
      return authnScreen.follow({ port: port, jar: b.jar,
        at: String(start.headers.location || ''),
        fields: { action: 'login', username: username, password: '',
                  webauthn_only: '1' } });
    };
    const subjectOf = function (sid) {
      const row = authn.sessionById(sid);
      return row && row.user ? String(row.user.sub || '') : '';
    };

    // --- A. controls ---------------------------------------------------------
    const alice = browser(port);
    let r = await signIn(alice, ALICE);
    const aliceSid = String(((r.token && r.token.json.id_token) ? JSON.parse(
      Buffer.from(r.token.json.id_token.split('.')[1], 'base64url')
        .toString('utf8')) : {}).sid || '');
    const refreshToken = String((r.token && r.token.json.refresh_token) || '');
    const aliceSub = subjectOf(aliceSid);
    note(r.token && r.token.status === HttpStatus.OK && aliceSid &&
         refreshToken && aliceSub,
         'A1. (a control: ' + ALICE + ' signs in and holds a session and a ' +
         'refresh token)', r.token ? r.token.status + ' ' +
         r.token.text.slice(0, 200) : JSON.stringify(r.screen).slice(0, 300));
    const kdcBefore = await askKdc(ALICE);
    note(kdcBefore.error === 25 || kdcBefore.asRep,
         'A2. (a control: the KDC answers their AS-REQ with ' +
         'KDC_ERR_PREAUTH_REQUIRED (25))', JSON.stringify(kdcBefore));

    // --- B. disabled, then the read fails -----------------------------------
    const acted = accountState.setDisabled(ALICE, true,
      { via: 'api', actor: 'an-operator' });
    note(acted && acted.ok && acted.changed === true,
         'B1. (a control: ' + ALICE + ' is disabled)',
         JSON.stringify(acted).slice(0, 300));
    failing.add(ALICE);
    failing.add(aliceSub);
    // Asked only where offered, so that a build without the states still
    // drives every door below and says which ones open.
    const stateOf = function (name) {
      return typeof accountState.disabledState === 'function'
        ? accountState.disabledState(name) : '(not offered)';
    };
    note(stateOf(ALICE) === 'unknown' &&
         typeof credentials.accountDisabledState === 'function' &&
         credentials.accountDisabledState(ALICE) === 'unknown',
         'B2. with the directory\'s read failing, the state is `unknown`',
         stateOf(ALICE));
    note(credentials.accountDisabled(ALICE) === true &&
         accountState.isDisabled(ALICE) === true &&
         accountState.isDisabled(aliceSub) === true,
         'B3. and "is it disabled" answers YES — by name and by subject');

    // --- C. every door refuses -----------------------------------------------
    r = await signIn(browser(port), ALICE);
    note(!r.token && r.screen.next === 'refused',
         'C1. the SIGN-IN SCREEN refuses their password',
         (r.token ? r.token.status : r.screen.status + ' ' +
          String(r.screen.next)) + ' ' + String(r.screen.text).slice(0, 160));
    const passwordless = await passwordlessAttempt(ALICE);
    note(!(passwordless.view && passwordless.view.page === 'webauthn'),
         'C2. a PASSWORDLESS sign-in is refused before the ceremony',
         passwordless.status + ' ' + String(passwordless.next));
    const verified = credentials.verify(ALICE, PASSWORD,
                                        { via: 'an LDAP simple bind' });
    note(!verified.ok && verified.reason === 'account-disabled',
         'C3. credentials.verify() — an LDAP bind, the password grant, a ' +
         'UsernameToken, SCIM and SSF Basic, EST — refuses them',
         JSON.stringify(verified));
    const grant = await tokenCall({ grant_type: 'password', username: ALICE,
                                    password: PASSWORD });
    note(grant.status === HttpStatus.BAD_REQUEST &&
         grant.json.error === 'invalid_grant',
         'C4. the PASSWORD GRANT is invalid_grant', grant.status + ' ' +
         grant.text.slice(0, 200));
    const refreshed = await tokenCall({ grant_type: 'refresh_token',
                                        refresh_token: refreshToken });
    note(refreshed.status === HttpStatus.BAD_REQUEST &&
         refreshed.json.error === 'invalid_grant',
         'C5. a REFRESH TOKEN issued before is invalid_grant',
         refreshed.status + ' ' + refreshed.text.slice(0, 200));
    const refusedShapes = shapes.filter(function (pair) {
      return startedFor(ALICE, pair[1]) === null;
    }).map(function (pair) { return pair[0]; });
    note(refusedShapes.length === shapes.length,
         'C6. authn.startSession() refuses each other door\'s shape: ' +
         refusedShapes.join(', '), JSON.stringify(refusedShapes));
    const gated = gateAnswer(ALICE);
    note(!gated.allowed,
         'C7. the ISSUANCE GATE (SAML, WS-Federation, WS-Trust, GNAP, the ' +
         'TGS) refuses them', JSON.stringify(gated).slice(0, 300));
    const kdcAfter = await askKdc(ALICE);
    note(kdcAfter.error === 18,
         'C8. the KDC refuses their AS-REQ KDC_ERR_CLIENT_REVOKED (18)',
         JSON.stringify(kdcAfter));
    const kdcOther = await askKdc(CAROL);
    note(kdcOther.error === 25 || kdcOther.asRep,
         'C9. (and the KDC still answers somebody whose read does not fail)',
         JSON.stringify(kdcOther));
    const otherGrant = await tokenCall({ grant_type: 'password',
                                         username: CAROL,
                                         password: PASSWORD });
    note(otherGrant.status === HttpStatus.OK,
         'C10. (and so does the token endpoint)', otherGrant.status);

    // --- D. what "could not tell" must not do --------------------------------
    const bob = browser(port);
    r = await signIn(bob, BOB);
    const bobSid = String(((r.token && r.token.json.id_token) ? JSON.parse(
      Buffer.from(r.token.json.id_token.split('.')[1], 'base64url')
        .toString('utf8')) : {}).sid || '');
    const bobSub = subjectOf(bobSid);
    note(bobSid && bobSub && authn.sessionById(bobSid),
         'D1. (a control: ' + BOB + ' signs in and holds a session)',
         bobSid + ' ' + bobSub);
    // The same authorization request, from the browser holding the session:
    // a code when the session is honoured, the sign-in screen when not.
    const authorizeAgain = function () {
      return bob.go('GET', '/oauth2/authorize?' +
        new URLSearchParams({ client_id: CLIENT, response_type: 'code',
                              redirect_uri: REDIRECT, scope: 'openid',
                              state: 's', nonce: 'n2',
                              code_challenge: crypto.createHash('sha256')
                                .update(crypto.randomBytes(32))
                                .digest('base64url'),
                              code_challenge_method: 'S256' }).toString());
    };
    const honouredBefore = await authorizeAgain();
    note(honouredBefore.status === HttpStatus.FOUND &&
         urls.isAt(String(honouredBefore.headers.location || ''), REDIRECT),
         'D1b. (a control: while the read works, the session is honoured ' +
         'and the browser is handed a code without signing in)',
         honouredBefore.status + ' ' +
         String(honouredBefore.headers.location || '').slice(0, 160));
    failing.add(BOB);
    failing.add(bobSub);
    const again = await authorizeAgain();
    const againAt = String(again.headers.location || '');
    note(again.status === HttpStatus.FOUND && !urls.isAt(againAt, REDIRECT),
         'D2. their live session is NOT honoured while the read fails: the ' +
         'browser is sent to sign in, with no code', again.status + ' ' +
         againAt.slice(0, 160));
    note(!!authn.sessionById(bobSid),
         'D3. and the session is NOT ended: a directory that failed for a ' +
         'moment does not sign everybody out');
    // AND IT IS THE SAME SESSION once the read works again: honoured, with
    // no sign-in. A session ended on "could not tell" sends the browser to
    // sign in here, whatever `sessionById()` answers about the old id.
    failing.delete(BOB);
    failing.delete(bobSub);
    const honouredAfter = await authorizeAgain();
    note(honouredAfter.status === HttpStatus.FOUND &&
         urls.isAt(String(honouredAfter.headers.location || ''), REDIRECT) &&
         !!authn.sessionById(bobSid),
         'D3b. once the directory answers again the session is honoured as ' +
         'before, with no sign-in',
         honouredAfter.status + ' ' +
         String(honouredAfter.headers.location || '').slice(0, 160));
    failing.add(BOB);
    failing.add(bobSub);
    const out = await bob.go('POST', '/logout', {
      json: {}, headers: { accept: 'application/json' } });
    note(out.status === HttpStatus.OK && !authn.sessionById(bobSid),
         'D4. a SIGN-OUT still finds the session and ends it',
         out.status + ' ' + out.text.slice(0, 200));
    failing.add(CAROL);
    const disabledNow = accountState.setDisabled(CAROL, true,
      { via: 'api', actor: 'an-operator' });
    failing.delete(CAROL);
    note(disabledNow && disabledNow.ok && disabledNow.changed === true &&
         stateOf(CAROL) === 'disabled',
         'D5. a DISABLE while the read fails is written, not answered ' +
         '"already disabled"', JSON.stringify(disabledNow).slice(0, 300));

    // --- E. the KDC's own catch -------------------------------------------
    // `krb5_person_keys` answers "disabled" itself when its read throws, so
    // the catch in `krb5_principals.personDisabled()` is reached only by a
    // key source that throws. LAST, because the source installed here is a
    // stub and nothing after it asks the KDC for keys.
    const throwingSource = {
      personKeys: function () {
        return { state: 'unknown' };
      },
      serviceKeys: function () {
        return null;
      },
      personDisabled: function () {
        throw new Error('the key source could not be asked (a test)');
      }
    };
    const answeringSource = Object.assign({}, throwingSource, {
      personDisabled: function () {
        return false;
      } });
    principals.setKeySource(answeringSource);
    note(principals.personDisabled([CAROL]) === false,
         'E1. (a control: a key source that answers "not disabled" is ' +
         'believed)');
    principals.setKeySource(throwingSource);
    note(principals.personDisabled([CAROL]) === true,
         'E2. a key source that THROWS is answered "disabled" ' +
         '(STS-KRB-0272)');
    const kdcThrown = await askKdc(CAROL);
    note(kdcThrown.error === 18,
         'E3. and the KDC refuses the AS-REQ KDC_ERR_CLIENT_REVOKED (18)',
         JSON.stringify(kdcThrown));

    hooks.readAccountDisabled = readAccountDisabled;
    kdcHooks.readPerson = readPerson;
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'account-read-failure-'));
  const out = path.join(dir, 'report.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'http_status')) + ');\n(' +
      childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', ADR_ROOT: ROOT,
                                  ADR_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one, reported below with
    // its exit status and stderr.
    findings = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild(). No findings.");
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
  name: 'account_disabled_read_failure',
  describe: 'A directory that cannot say whether an account is disabled ' +
            '(#2865): every door refuses the person — the sign-in screens, ' +
            'credentials.verify, the password and refresh grants, ' +
            'startSession, the issuance gate, the KDC — while a live ' +
            'session is kept rather than ended, a sign-out still ends it, ' +
            'and a disable is still written',
  run: run
};
