// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/passkey_first_use_product.js
//
// ===========================================================================
// PRODUCT MODE ENROLS NO SECURITY KEY AT THE SIGN-IN SCREEN (2026-09-21).
//
// The passwordless box on `/authn/login` reads no password, and a person who
// held no `primary` key was answered with the ENROL ceremony — "enrol on first
// use". In development that is the point: the first person to claim a name
// gets it, and the screen says so. In product the only other check was that
// the name EXISTS (`knownUser()`), so anybody who knew a username could
// register their own authenticator as that person's primary credential and be
// signed in as them — and keep the key. `common/mode.js`'s
// `enrolsKeysOnFirstUse()` is the switch now; `authn/authn.ts` refuses at the
// sign-in handler, before a ceremony is drawn, and again at the registration.
//
// Asserted, in a CHILD PROCESS serving the stack on a loopback port, with a
// REAL ceremony from a software authenticator (`wsfed_wauth_step_up.js`'s,
// which is `webauthn_session.js`'s):
//   1. DEVELOPMENT, the control: a passwordless sign-in for a keyless person
//      is the enrol ceremony, and a real registration signs them in — so the
//      harness can drive the path the refusals below close;
//   2. PRODUCT: the same sign-in for a person who EXISTS, holds a password
//      and no key is a DECOY ASSERTION ceremony (ASVS 5.0.0 6.3.8,
//      2026-11-30), never the enrolment: one or two credential ids shaped
//      like real ones, the same on every request for the name; no key
//      written, no session; an assertion against it and a declined ceremony
//      are each refused exactly as a holder's are, with STS-AUTHN-0206
//      recorded;
//   3. PRODUCT: a name that does not exist gets the same shape of ceremony
//      and the same answers;
//   4. PRODUCT: a person who HOLDS a passkey still gets the ceremony with
//      their own key, and an assertion of theirs that does not verify — a
//      bad signature, or a credential that is not theirs — and a declined
//      ceremony are each told what the decoy's are;
//   5. PRODUCT: a step minted in development and completed after the switch
//      is refused at the registration too, and the key is not written;
//   6. PRODUCT: the sign-in screen no longer says no password is checked,
//      leads with the passkey that names nobody, and says "No passkey? Sign
//      in with your password." for everybody;
//   7. PRODUCT: a holder who ALSO holds an authenticator app is offered no
//      one-time code on the passwordless step, and their right code posted
//      against it is refused (STS-AUTHN-0638) — a code is never a first
//      factor;
//   8. PRODUCT: a RECOVERY CODE on the passwordless step (rcbj on #2331):
//      the link and its page are the same on every such step, a decoy's
//      included; a person who holds no password signs in on a right code
//      ALONE — `amr ["otp"]`, `acr "1"`, never `pwd` — and the code is
//      spent; a wrong code, a decoy step and a person who holds a password
//      (STS-AUTHN-0639, no code spent) are each refused as a passkey that
//      did not verify is;
//   9. PRODUCT: a REGISTRATION posted against a holder's passwordless step
//      and a decoy's is refused the same way before any verifier runs, and
//      writes no key; a WALLET answering either is refused the same way
//      (STS-AUTHN-0640) with no session; and a recovery code's attempts at
//      a passwordless step are counted under a name of their own, not the
//      person's.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'passkey_first_use_product',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

// Runs in the child. Stringified, so it may use nothing from this file's
// scope, and — code in a `node -e` child — is exempt from the Entering/Leaving
// rule (root CLAUDE.md, *Code style*).
function childMain() {
  const ROOT = process.env.PFU_ROOT;
  const OUT = process.env.PFU_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };

  function browser(port) {
    const jar = {};
    const go = function (method, urlPath, opts) {
      const o = opts || {};
      return new Promise(function (resolve) {
        const body = o.form ? new URLSearchParams(o.form).toString() : '';
        const headers = {};
        if (Object.keys(jar).length) {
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

  // A SOFTWARE AUTHENTICATOR — `wsfed_wauth_step_up.js`'s, for its reason:
  // the server's half of the ceremony is under test, and producing the bytes
  // a real authenticator produces is the honest way to reach it.
  const sha256 = function (buf) {
    return nodeCrypto.createHash('sha256').update(buf).digest();
  };
  const cborBytes = function (buf) {
    const head = buf.length < 24 ? Buffer.from([0x40 + buf.length])
      : Buffer.concat([Buffer.from([0x58]), Buffer.from([buf.length])]);
    return Buffer.concat([head, buf]);
  };
  const cborText = function (text) {
    const body = Buffer.from(text, 'utf8');
    return Buffer.concat([Buffer.from([0x60 + body.length]), body]);
  };
  const cborMapHeader = function (n) {
    return Buffer.from([0xa0 + n]);
  };
  const cborInt = function (n) {
    return Buffer.from([n]);
  };
  const cborNegInt = function (n) {
    return Buffer.from([0x20 + (Math.abs(n) - 1)]);
  };
  const coseKey = function (jwk) {
    return Buffer.concat([
      cborMapHeader(5),
      cborInt(0x01), cborInt(0x02),
      cborInt(0x03), cborNegInt(-7),
      cborNegInt(-1), cborInt(0x01),
      cborNegInt(-2), cborBytes(Buffer.from(jwk.x, 'base64url')),
      cborNegInt(-3), cborBytes(Buffer.from(jwk.y, 'base64url'))
    ]);
  };
  const register = function (rpId, origin, challenge) {
    const pair = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'prime256v1' });
    const jwk = pair.publicKey.export({ format: 'jwk' });
    const credentialId = nodeCrypto.randomBytes(32);
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(credentialId.length, 0);
    const data = Buffer.concat([sha256(Buffer.from(rpId, 'utf8')),
                                Buffer.from([0x45]), Buffer.alloc(4),
                                Buffer.alloc(16), idLen, credentialId,
                                coseKey(jwk)]);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(data.length, 0);
    const attestationObject = Buffer.concat([
      cborMapHeader(3),
      cborText('fmt'), cborText('none'),
      cborText('attStmt'), cborMapHeader(0),
      cborText('authData'),
      Buffer.concat([Buffer.from([0x59]), length, data])
    ]);
    return { id: credentialId.toString('base64url'),
             rawId: credentialId.toString('base64url'),
             type: 'public-key',
             response: {
               attestationObject: attestationObject.toString('base64url'),
               clientDataJSON: Buffer.from(JSON.stringify({
                 type: 'webauthn.create', challenge: challenge,
                 origin: origin, crossOrigin: false }), 'utf8')
                 .toString('base64url') } };
  };
  // The passkey step's ceremony mode, off its page's view (#572), or ''
  // where no step's page was opened.
  const modeOf = function (page) {
    const w = page && page.view && page.view.webauthn;
    return w ? String(w.mode || '') : '';
  };

  (async function () {
    require(ROOT + '/common/protocol_stack');
    // The sign-in screen over `/authn-api` since #571.
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const applications = require(ROOT + '/common/applications');
    const credentials = require(ROOT + '/common/credentials');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const audit = require(ROOT + '/common/audit');
    const totp = require(ROOT + '/common/totp');
    const WebAuthnLogin = require(ROOT + '/authn/web_authn_login');
    const authn = require(ROOT + '/authn/authn');
    const passkeyPolicy = require(ROOT + '/common/passkey_policy');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const ORIGIN = 'http://127.0.0.1:' + port;
    const REDIRECT = 'https://rp.pfu.example/cb';
    const PASSWORD = 'correct-horse-battery-staple-pfu-7!';
    // The one sentence a refused passkey gets at the named passwordless
    // sign-in in product (ASVS 5.0.0 6.3.8).
    const GENERIC = 'That passkey did not sign you in.';
    config.setOverride('oauth2.consentRequired', false);

    // Made in DEVELOPMENT: product mode creates nothing because it was named.
    applications.createApplication({ identifier: 'pfu-public',
      protocols: ['oauth2'],
      fields: { oauthClientId: 'pfu-public', oauthClientSecret: '',
                oauthRedirectUri: [REDIRECT],
                oauthTokenEndpointAuthMethod: 'none',
                oauthGrantType: ['authorization_code'] } });
    ['pfu-dev', 'pfu-victim', 'pfu-holder', 'pfu-late', 'pfu-both'].forEach(
      function (name) {
        ldap.createUser(name, { invent: false });
        credentials.setPassword(name, PASSWORD);
      });
    credentials.addKey('pfu-holder', { credentialId: 'pfu-holder-key',
      publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
      label: 'holder key' });
    // A passkey AND an authenticator app (7).
    credentials.addKey('pfu-both', { credentialId: 'pfu-both-key',
      publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
      label: 'both key' });
    // A PASSKEY AND RECOVERY CODES, AND NO PASSWORD (8), and the holder's
    // own set beside their password.
    ldap.createUser('pfu-pkonly', { invent: false });
    credentials.addKey('pfu-pkonly', { credentialId: 'pfu-pkonly-key',
      publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
      label: 'pkonly key' });
    const pkonlySet = credentials.beginBackupCodes('pfu-pkonly');
    credentials.confirmBackupCodes('pfu-pkonly', pkonlySet.handle);
    const holderSet = credentials.beginBackupCodes('pfu-holder');
    credentials.confirmBackupCodes('pfu-holder', holderSet.handle);
    const codesLeft = function (name) {
      const held = credentials.mechanismsFor(name).backupCodes;
      return held ? Number(held.remaining) : -1;
    };
    const bothSecret = credentials.beginTotpEnrolment('pfu-both',
      { base: 'https://localhost' });
    credentials.confirmTotpEnrolment('pfu-both',
      totp.codeAt(bothSecret.secret, Date.now(), bothSecret));

    const codeCount = function (code) {
      return audit.list().filter(function (row) {
        return row.errorCode === code;
      }).length;
    };
    // The sign-in screen, reached the way a person reaches it, and the
    // passwordless box ticked.
    const passwordless = async function (username) {
      const b = browser(port);
      const verifier = nodeCrypto.randomBytes(32).toString('base64url');
      const start = await b.go('GET', '/oauth2/authorize?' +
        new URLSearchParams({ client_id: 'pfu-public', response_type: 'code',
          redirect_uri: REDIRECT, scope: 'openid', state: 's',
          nonce: 'n-' + nodeCrypto.randomBytes(8).toString('hex'),
          code_challenge: nodeCrypto.createHash('sha256').update(verifier)
            .digest('base64url'),
          code_challenge_method: 'S256' }).toString());
      // A STATIC PAGE SINCE #571: its view, and the act, whose step's page
      // — the ceremony — is opened as the screen's page opens it.
      const opened = await authnScreen.open({ port: port, jar: b.jar,
        at: String(start.headers.location || '') });
      const posted = await authnScreen.follow({ port: port, jar: b.jar,
        opened: opened, fields: { action: 'login', username: username,
                                  password: '', webauthn_only: '1' } });
      return { b: b, screen: opened.shell, view: opened.view || {},
               posted: posted };
    };
    // The passkey step's ceremony over `/authn-api` (#572): armed, made
    // by the test's authenticator, sent; read as the form's answer was —
    // `redirect` as its 303, a refusal at its status with its sentence.
    const finish = async function (b, step) {
      const done = await authnScreen.passkeyStep({ port: port, jar: b.jar,
        opened: step }, function (c) {
        return register(c.rpId, ORIGIN, c.challenge);
      });
      const a = done.answer;
      return { status: a.next === 'redirect' ? HttpStatus.SEE_OTHER : a
        .apiStatus,
               text: (a.errors || []).length ? a.errors.join(' ')
                                             : String(a.text || '') };
    };
    // THE PASSKEY STEP'S CEREMONY ARMED, as the page arms it.
    const arm = async function (step) {
      return authnScreen.stepAct({ port: port, jar: step.b.jar,
        opened: step.posted, op: 'webauthn/options', body: {} });
    };
    // An ASSERTION naming `id`, as an authenticator would send one — over
    // this ceremony's challenge and origin, signed by nothing that holds
    // the key. What a holder's step and a decoy's answer it is the point.
    const assertWith = async function (step, id) {
      const done = await authnScreen.passkeyStep({ port: port,
        jar: step.b.jar, opened: step.posted }, function (c) {
        const data = Buffer.concat([
          sha256(Buffer.from(c.rpId, 'utf8')), Buffer.from([0x05]),
          Buffer.from([0, 0, 0, 7])]);
        return { id: id, rawId: id, type: 'public-key',
                 response: {
                   authenticatorData: data.toString('base64url'),
                   clientDataJSON: Buffer.from(JSON.stringify({
                     type: 'webauthn.get', challenge: c.challenge,
                     origin: ORIGIN, crossOrigin: false }), 'utf8')
                     .toString('base64url'),
                   signature: nodeCrypto.randomBytes(72)
                     .toString('base64url'),
                   userHandle: '' } };
      });
      return done.answer;
    };
    // The browser's answer where no authenticator held any id it was given.
    const declineWith = async function (step) {
      const done = await authnScreen.passkeyStep({ port: port,
        jar: step.b.jar, opened: step.posted }, function () {
        return { error: 'NotAllowedError',
                 message: 'The operation either timed out or was not ' +
                          'allowed.' };
      });
      return done.answer;
    };
    // What the browser is told: the status and the whole body.
    const answerOf = function (a) {
      return { status: a.apiStatus, json: a.json };
    };
    // A decoy's options: one or two ids, each a length a credential manager
    // or a security key produces, nothing excluded.
    const decoyShaped = function (j) {
      return !!j && Array.isArray(j.allow) && j.allow.length >= 1 &&
        j.allow.length <= 2 && j.allow.every(function (id) {
          return [16, 20, 32, 64].indexOf(
            Buffer.from(String(id), 'base64url').length) >= 0;
        }) && Array.isArray(j.exclude) && j.exclude.length === 0;
    };
    // Two armed ceremonies' shape: every member but the challenge and the
    // ids, and the user named only by the name typed.
    const sameShape = function (a, b) {
      const strip = function (j) {
        const out = JSON.parse(JSON.stringify(j || {}));
        delete out.challenge;
        delete out.allow;
        out.user = out.user ? { id: out.user.id,
          shown: out.user.displayName === out.user.name } : null;
        return out;
      };
      return JSON.stringify(strip(a)) === JSON.stringify(strip(b));
    };
    // A passkey step's page as drawn, less what names the person or the
    // ceremony.
    const stepViewOf = function (page) {
      const v = JSON.parse(JSON.stringify((page && page.view) || {}));
      delete v.id;
      delete v.username;
      if (v.webauthn) {
        delete v.webauthn.challenge;
      }
      return v;
    };
    // Every key the person holds (#1135: a key has no role, so this counted
    // `primary` keys only until then).
    const primaryKeys = function (name) {
      return credentials.keysOf(name).length;
    };

    // 1. Development, the control.
    let s = await passwordless('pfu-dev');
    note(s.posted.status === HttpStatus.OK && modeOf(s.posted) === 'create',
         '1a. DEVELOPMENT: a passwordless sign-in for a keyless person is the ' +
         'ENROL ceremony', s.posted.status + ' ' + s.posted.text.slice(0, 160));
    let done = await finish(s.b, s.posted);
    note((done.status === HttpStatus.FOUND || done
      .status === HttpStatus.SEE_OTHER) &&
         primaryKeys('pfu-dev') === 1,
         '1b. and a real registration is accepted and signs them in — the ' +
         'harness reaches the path the refusals below close',
         done.status + ' keys=' + primaryKeys('pfu-dev') + ' ' +
         done.text.slice(0, 200));

    // The step for 5, minted while still in development.
    const late = await passwordless('pfu-late');

    config.setOverride('global.mode', 'product');
    config.setOverride('authn.allowOptionalSecondFactor', 'true');
    config.setOverride('authn.allowOptionalAttestedHardware', 'true');
    try {
      // 2. The attack: a decoy assertion ceremony, never an enrolment.
      const victimSteps = [await passwordless('pfu-victim'),
                           await passwordless('pfu-victim')];
      s = victimSteps[0];
      const victimArmed = await arm(s);
      const victimAgain = await arm(victimSteps[1]);
      note(s.posted.answer && s.posted.answer.next === 'mfa' &&
           modeOf(s.posted) === 'get' && victimArmed.json &&
           victimArmed.json.mode === 'get',
           '2a. PRODUCT: a passwordless sign-in for somebody who exists and ' +
           'holds no key is an ASSERTION ceremony — never the enrolment, ' +
           'which gave the account to whoever asked, nor a refusal saying ' +
           'they hold none', JSON.stringify(s.posted.view || s.posted)
             .slice(0, 300));
      note(decoyShaped(victimArmed.json),
           '2b. its credential ids are one or two, each 16, 20, 32 or 64 ' +
           'bytes, and nothing is excluded',
           JSON.stringify(victimArmed.json).slice(0, 400));
      note(JSON.stringify(victimArmed.json.allow) ===
           JSON.stringify(victimAgain.json.allow),
           '2c. and they are the SAME on a second request for the name, as ' +
           'a holder\'s are', JSON.stringify(victimArmed.json.allow) + ' / ' +
           JSON.stringify(victimAgain.json.allow));
      let before = codeCount('STS-AUTHN-0206');
      const victimAsserted = await assertWith(victimSteps[0],
        victimArmed.json.allow[0]);
      note(victimAsserted.apiStatus === 400 &&
           victimAsserted.next === 'refused' &&
           victimAsserted.errors.join(' ').indexOf(GENERIC) >= 0 &&
           codeCount('STS-AUTHN-0206') > before,
           '2d. an assertion against the decoy is refused in the one ' +
           'sentence, with STS-AUTHN-0206 recorded',
           victimAsserted.apiStatus + ' ' +
           JSON.stringify(victimAsserted.json).slice(0, 300));
      before = codeCount('STS-AUTHN-0206');
      const victimDeclined = await declineWith(victimSteps[1]);
      note(victimDeclined.apiStatus === 400 &&
           codeCount('STS-AUTHN-0206') > before,
           '2e. a declined ceremony at the decoy is refused, with ' +
           'STS-AUTHN-0206 recorded', victimDeclined.apiStatus + ' ' +
           JSON.stringify(victimDeclined.json).slice(0, 300));
      note(primaryKeys('pfu-victim') === 0,
           '2f. and no key is on the victim\'s entry');

      // 3. No enumeration: a name nobody has.
      const nobody = 'pfu-nobody-' + Date.now().toString(36);
      s = await passwordless(nobody);
      const nobodyArmed = await arm(s);
      const nobodyAgain = await arm(await passwordless(nobody));
      note(modeOf(s.posted) === 'get' && decoyShaped(nobodyArmed.json) &&
           sameShape(nobodyArmed.json, victimArmed.json) &&
           JSON.stringify(nobodyArmed.json.allow) ===
             JSON.stringify(nobodyAgain.json.allow) &&
           JSON.stringify(nobodyArmed.json.allow) !==
             JSON.stringify(victimArmed.json.allow),
           '3a. PRODUCT: a name that does not exist gets an assertion of the ' +
           'same shape, with ids of its own, stable',
           JSON.stringify(nobodyArmed.json).slice(0, 300));
      const nobodyAsserted = await assertWith(s, nobodyArmed.json.allow[0]);
      note(JSON.stringify(answerOf(nobodyAsserted)) ===
           JSON.stringify(answerOf(victimAsserted)),
           '3b. and the same answer to an assertion',
           JSON.stringify(answerOf(nobodyAsserted)));

      // 4. A key holder is not refused, and is refused the same way.
      s = await passwordless('pfu-holder');
      const holderArmed = await arm(s);
      note(s.posted.answer && s.posted.answer.next === 'mfa' &&
           modeOf(s.posted) === 'get' &&
           JSON.stringify(holderArmed.json.allow) ===
             JSON.stringify(['pfu-holder-key']) &&
           sameShape(holderArmed.json, victimArmed.json) &&
           JSON.stringify(stepViewOf(s.posted)) ===
             JSON.stringify(stepViewOf(victimSteps[0].posted)),
           '4a. PRODUCT: a person who HOLDS a passkey gets the ceremony with ' +
           'their own key, its options and its page the same shape as a ' +
           'decoy\'s', JSON.stringify(holderArmed.json).slice(0, 300) +
           ' | ' + JSON.stringify(stepViewOf(s.posted)) + ' | ' +
           JSON.stringify(stepViewOf(victimSteps[0].posted)));
      const holderAsserted = await assertWith(s, 'pfu-holder-key');
      note(JSON.stringify(answerOf(holderAsserted)) ===
           JSON.stringify(answerOf(victimAsserted)),
           '4b. and an assertion of theirs that does not verify is answered ' +
           'exactly as the decoy\'s', JSON.stringify(answerOf(holderAsserted)));
      const holderStranger = await assertWith(s, victimArmed.json.allow[0]);
      note(JSON.stringify(answerOf(holderStranger)) ===
           JSON.stringify(answerOf(victimAsserted)),
           '4c. as is one naming a credential that is not theirs',
           JSON.stringify(answerOf(holderStranger)));
      const holderDeclined = await declineWith(s);
      note(JSON.stringify(answerOf(holderDeclined)) ===
           JSON.stringify(answerOf(victimDeclined)),
           '4d. and a declined ceremony as the decoy\'s declined one',
           JSON.stringify(answerOf(holderDeclined)) + ' / ' +
           JSON.stringify(answerOf(victimDeclined)));
      note(primaryKeys('pfu-holder') === 1,
           '4e. and the holder still holds exactly the one key');

      // 7. A code never follows a passkey used alone.
      const both = await passwordless('pfu-both');
      const links = ((both.posted && both.posted.view) || {}).links || {};
      const decoyLinks = ((victimSteps[0].posted &&
                           victimSteps[0].posted.view) || {}).links || {};
      note(modeOf(both.posted) === 'get' && !links.totp &&
           !links.email && !links.webauthn &&
           JSON.stringify(links) === JSON.stringify(decoyLinks),
           '7a. PRODUCT: a holder who also holds an authenticator app is ' +
           'offered no one-time code on the passwordless step, and the ' +
           'links are a decoy step\'s', JSON.stringify(links) + ' / ' +
           JSON.stringify(decoyLinks));
      before = codeCount('STS-AUTHN-0638');
      const coded = await authnScreen.stepAct({ port: port, jar: both.b.jar,
        opened: both.posted, op: 'totp',
        body: { code: totp.codeAt(bothSecret.secret, Date.now(),
                                  bothSecret) } });
      note(coded.next === 'refused' && coded.apiStatus === 400 &&
           codeCount('STS-AUTHN-0638') > before,
           '7b. and their right code posted against it is refused ' +
           '(STS-AUTHN-0638) — it was a sign-in on the code alone',
           coded.apiStatus + ' ' + JSON.stringify(coded.json).slice(0, 300));

      // 8. A recovery code in place of a passkey used alone.
      const recovery = async function (step, code) {
        const page = await authnScreen.openStep({ port: port,
          jar: step.b.jar, at: step.posted.at, page: 'backup-code' });
        const answer = await authnScreen.stepAct({ port: port,
          jar: step.b.jar, opened: step.posted, op: 'backup-code',
          body: { code: code } });
        return { page: page, answer: answer };
      };
      const pageOf = function (opened) {
        const v = JSON.parse(JSON.stringify((opened && opened.view) || {}));
        delete v.id;
        delete v.username;
        return { status: opened && opened.status, view: v };
      };
      const pkStep = await passwordless('pfu-pkonly');
      const pkLinks = ((pkStep.posted && pkStep.posted.view) || {}).links ||
                      {};
      note(pkLinks.backup === true &&
           JSON.stringify(pkLinks) === JSON.stringify(decoyLinks),
           '8a. PRODUCT: the passwordless step offers a recovery code, ' +
           'exactly as a decoy step does', JSON.stringify(pkLinks) + ' / ' +
           JSON.stringify(decoyLinks));
      const decoyStep = await passwordless('pfu-victim');
      before = codeCount('STS-AUTHN-0206');
      const atDecoy = await recovery(decoyStep, pkonlySet.codes[0]);
      const wrong = await recovery(pkStep, 'AAAA-BBBB-CCCC');
      note(JSON.stringify(pageOf(atDecoy.page)) ===
           JSON.stringify(pageOf(wrong.page)),
           '8b. and the recovery-code page is drawn the same for both',
           JSON.stringify(pageOf(atDecoy.page)) + ' / ' +
           JSON.stringify(pageOf(wrong.page)));
      note(JSON.stringify(answerOf(atDecoy.answer)) ===
           JSON.stringify(answerOf(victimAsserted)) &&
           codeCount('STS-AUTHN-0206') > before,
           '8c. a recovery code at a decoy step is refused as a passkey ' +
           'that did not verify, with STS-AUTHN-0206 recorded',
           JSON.stringify(answerOf(atDecoy.answer)));
      note(JSON.stringify(answerOf(wrong.answer)) ===
           JSON.stringify(answerOf(victimAsserted)),
           '8d. a wrong code from a passkey-only person, the same',
           JSON.stringify(answerOf(wrong.answer)));
      const holderLeft = codesLeft('pfu-holder');
      before = codeCount('STS-AUTHN-0639');
      const withPassword = await recovery(await passwordless('pfu-holder'),
                                          holderSet.codes[0]);
      note(JSON.stringify(answerOf(withPassword.answer)) ===
           JSON.stringify(answerOf(victimAsserted)) &&
           codeCount('STS-AUTHN-0639') > before &&
           codesLeft('pfu-holder') === holderLeft &&
           !authn.sessionsOf('pfu-holder').length,
           '8e. a RIGHT code from a person who holds a password is refused ' +
           'the same way (STS-AUTHN-0639), and is not spent',
           JSON.stringify(answerOf(withPassword.answer)) + ' left=' +
           codesLeft('pfu-holder') + '/' + holderLeft);
      // Under `any` the session itself is what is asked about; the
      // product default, `not-weaker`, is #724's hold, asked below.
      passkeyPolicy.save('default', Object.assign({}, passkeyPolicy.DEFAULTS,
        { recoveryAssurance: 'any' }));
      const pkLeft = codesLeft('pfu-pkonly');
      const redeemed = await recovery(await passwordless('pfu-pkonly'),
                                      pkonlySet.codes[1]);
      const pkSessions = authn.sessionsOf('pfu-pkonly');
      const latest = pkSessions.length
        ? pkSessions[pkSessions.length - 1] : {};
      note(redeemed.answer.next === 'redirect' && pkSessions.length === 1 &&
           JSON.stringify(latest.amr) === JSON.stringify(['otp']) &&
           String(latest.acr) === '1' &&
           codesLeft('pfu-pkonly') === pkLeft - 1,
           '8f. a RIGHT code from a person who holds no password signs them ' +
           'in on the code alone — amr ["otp"], acr "1", no pwd and no mfa ' +
           '— and spends it', JSON.stringify(redeemed.answer.json)
             .slice(0, 200) + ' ' + JSON.stringify({ amr: latest.amr,
             acr: latest.acr, n: pkSessions.length,
             left: codesLeft('pfu-pkonly'), was: pkLeft }));
      passkeyPolicy.reset('default');
      const held = await recovery(await passwordless('pfu-pkonly'),
                                  pkonlySet.codes[2]);
      const heldSessions = authn.sessionsOf('pfu-pkonly');
      note(heldSessions.every(function (one) {
        return (one.amr || []).indexOf('pwd') < 0 &&
               String(one.acr) !== 'mfa';
      }) && held.answer.next !== 'refused',
           '8g. under the product default (not-weaker) it is #724\'s ' +
           'recovery hold, and no session claims a password or two factors',
           held.answer.next + ' ' + held.answer.step + ' ' +
           JSON.stringify(heldSessions.map(function (one) {
             return { amr: one.amr, acr: one.acr };
           })));

      // 9. Every other answer a passwordless step could be given.
      const holderCreate = await passwordless('pfu-holder');
      const decoyCreate = await passwordless('pfu-victim');
      const registerWith = async function (step) {
        const done = await authnScreen.passkeyStep({ port: port,
          jar: step.b.jar, opened: step.posted }, function (c) {
          return register(c.rpId, ORIGIN, c.challenge);
        });
        return done.answer;
      };
      before = codeCount('STS-AUTHN-0206');
      const holderRegistered = await registerWith(holderCreate);
      const decoyRegistered = await registerWith(decoyCreate);
      note(JSON.stringify(answerOf(holderRegistered)) ===
           JSON.stringify(answerOf(decoyRegistered)) &&
           JSON.stringify(answerOf(decoyRegistered)) ===
             JSON.stringify(answerOf(victimAsserted)) &&
           primaryKeys('pfu-victim') === 0 &&
           primaryKeys('pfu-holder') === 1,
           '9a. PRODUCT: a registration posted against a holder\'s ' +
           'passwordless step and a decoy\'s is refused the same way, and ' +
           'writes no key', JSON.stringify(answerOf(holderRegistered)) +
           ' / ' + JSON.stringify(answerOf(decoyRegistered)));
      const holderWallet = await passwordless('pfu-holder');
      const decoyWallet = await passwordless('pfu-victim');
      before = codeCount('STS-AUTHN-0640');
      const walletAt = function (step, name) {
        return authn.finishWithWallet({ headers: {} }, {},
          String(step.posted.id), { username: name, subject: '',
                                    amr: ['pop'] });
      };
      const holderWalletAnswer = walletAt(holderWallet, 'pfu-holder');
      const decoyWalletAnswer = walletAt(decoyWallet, 'pfu-victim');
      note(holderWalletAnswer && decoyWalletAnswer &&
           holderWalletAnswer.refused === 'passwordless' &&
           decoyWalletAnswer.refused === 'passwordless' &&
           String(holderWalletAnswer.why) ===
             String(decoyWalletAnswer.why) &&
           String(holderWalletAnswer.why).indexOf(GENERIC) >= 0 &&
           !authn.sessionsOf('pfu-holder').length &&
           !authn.sessionsOf('pfu-victim').length,
           '9b. PRODUCT: a wallet answering a holder\'s passwordless step ' +
           'or a decoy\'s is refused the same way, and nobody is signed in',
           JSON.stringify({ holder: holderWalletAnswer,
                            decoy: decoyWalletAnswer }).slice(0, 400));
      const Authn = authn.Authn;
      note(Authn.recoveryBucketOf({ passwordless: true,
                                    username: 'pfu-holder' }) !==
             'pfu-holder' &&
           Authn.recoveryBucketOf({ passwordless: false,
                                    username: 'pfu-holder' }) ===
             'pfu-holder' &&
           Authn.recoveryBucketOf({ passwordless: true,
                                    username: 'pfu-holder' }) ===
             Authn.recoveryBucketOf({ passwordless: true, decoy: true,
                                      username: 'pfu-holder' }),
           '9c. a recovery code at a passwordless step is counted under a ' +
           'name of its own — the same for a decoy — never the person\'s');

      // 5. A development step completed in product.
      note(modeOf(late.posted) === 'create',
           '5a. (precondition: the step minted in development was an ' +
           'enrolment)', late.posted.text.slice(0, 160));
      done = await finish(late.b, late.posted);
      // In the one sentence since ASVS 5.0.0 6.3.8: a registration at a
      // passwordless step in product is refused before any verifier runs.
      note(!(done.status === HttpStatus.FOUND || done
        .status === HttpStatus.SEE_OTHER) &&
           done.text.indexOf(GENERIC) >= 0 &&
           primaryKeys('pfu-late') === 0,
           '5b. PRODUCT: that step is refused at the REGISTRATION too, in ' +
           'the one sentence, and no key is written', done.status + ' keys=' +
           primaryKeys('pfu-late') + ' ' + done.text.slice(0, 200));

      // 6. The screen says what it checks.
      // The screen's sentences are its page's (#571), chosen from this
      // fact of the view: the checked ones, never "no password is checked"
      // or "a key is enrolled on first use".
      note(s.view.verifiesCredentials === true,
           '6a. PRODUCT: the sign-in screen no longer says no password is ' +
           'checked, or that a key is enrolled on first use',
           JSON.stringify(s.view.verifiesCredentials));
      const t = { html: function (key) { return '[' + key + ']'; },
                  text: function (key) { return key; } };
      const shown = Object.assign({}, s.view, { screen: true,
        passkey: true, usernameless: false, password: true,
        keys: { enabled: true, mfaAllowed: true, primaryAllowed: true },
        demands: {} });
      const drawn = WebAuthnLogin.form(shown, t, {});
      note(drawn.indexOf('id="wa-passkey-go"') >= 0 &&
           drawn.indexOf('id="wa-passkey-go"') <
             drawn.indexOf('id="username"') &&
           drawn.indexOf('[authn.login.noPasskeyUsePassword]') >= 0,
           '6b. and it leads with the passkey that names nobody, and says ' +
           '"No passkey? Sign in with your password." for everybody',
           drawn.slice(0, 900));
    } finally {
      config.clearOverride('global.mode');
      config.clearOverride('authn.allowOptionalSecondFactor');
      config.clearOverride('authn.allowOptionalAttestedHardware');
    }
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
  const out = path.join(os.tmpdir(), 'sts-pfu-' + process.pid + '-' +
                                     Date.now() + '.json');
  const env = Object.assign({}, process.env, { PFU_OUT: out, PFU_ROOT: ROOT,
    STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      cwd: ROOT, env: env, encoding: 'utf8', timeout: 180000,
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
  name: 'passkey_first_use_product',
  describe: 'product mode enrols no security key at the sign-in screen',
  run: run
};
