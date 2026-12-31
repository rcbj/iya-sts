// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/unknown_subject_no_id_token.js
//
// ===========================================================================
// A TOKEN EXCHANGE ABOUT NOBODY THIS SERVICE KNOWS HAS NO ID TOKEN (#3711).
//
// In a CHILD PROCESS (it switches `global.mode`), at a real token endpoint:
//   1. in development a token from elsewhere, whose subject and username are
//      nobody's here, is exchanged: an access token as asked for and no
//      `id_token`, by scope and by `requested_token_type`, the first time it
//      is presented and every time after;
//   2. nor does the refresh token of such an exchange bring one, once somebody
//      of that name has signed in here included;
//   3. nor an exchange of the access token it was answered with;
//   4. a person this service knows still has one, and so has a person of that
//      name once they have signed in;
//   5. product refuses a token it cannot verify.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'unknown_subject_no_id_token',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, so it uses nothing of this file's scope.
function childMain() {
  const ROOT = process.env.USN_ROOT;
  const HttpStatus = require(ROOT + '/common/http_status');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const b64u = function (o) {
    return Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
  };
  const claimsOf = function (jwt) {
    return JSON.parse(Buffer.from(String(jwt || '.e30').split('.')[1],
                                  'base64url').toString('utf8'));
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const server = require('http').createServer(
      require(ROOT + '/common/app'));
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const base = 'http://127.0.0.1:' + server.address().port;
    const T = 'urn:ietf:params:oauth:token-type:';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const SECRET = 'usn-confidential-secret-0123456789abcdef';
    const auth = { client_id: 'usn-client', client_secret: SECRET };
    const post = async function (form) {
      const r = await fetch(base + '/oauth2/token', { method: 'POST',
        body: new URLSearchParams(Object.assign({}, form, auth)) });
      const text = await r.text();
      return { status: r.status, text: text, json: JSON.parse(text) };
    };
    const exchange = function (token, extra) {
      return post(Object.assign({ grant_type: EXCHANGE, subject_token: token,
        subject_token_type: T + 'access_token' }, extra || {}));
    };
    const elsewhere = function (claims) {
      return b64u({ alg: 'none', typ: 'JWT' }) + '.' + b64u(Object.assign({
        iss: 'https://elsewhere.example', scope: 'openid',
        exp: Math.floor(Date.now() / 1000) + 600 }, claims)) + '.';
    };
    const made = require(ROOT + '/common/applications').createApplication({
      identifier: 'usn-client', protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: 'usn-client', oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: ['openid', 'profile'],
        oauthGlobalConsent: ['openid', 'profile'],
        oauthGrantType: ['password', 'refresh_token', EXCHANGE] } });
    note(made && made.ok, 'precondition: the client', JSON.stringify(made));
    require(ROOT + '/ldap/ldap_server').createUser('usn-alice',
                                                   { invent: false });
    const alice = helpers.subjectForName('usn-alice');
    config.setOverride('oauth2.consentRequired', false);

    // With the subject the access token has, where the caller says it.
    const none = function (what, r, sub) {
      const claims = claimsOf(r.json.access_token);
      note(r.status === HttpStatus.OK && (!sub || claims.sub === sub) &&
           /\bopenid\b/.test(claims.scope) && r.json.scope === claims.scope,
           what + ': an access token about them, with its scope',
           r.status + ' ' + r.text.slice(0, 300) + JSON.stringify(claims));
      note(!('id_token' in r.json), what + ': and no ID Token',
           JSON.stringify(r.json.id_token && claimsOf(r.json.id_token)));
    };
    const SUBJECTS = [
      ['a subject', { sub: 'usn-ext-1' }, 'usn-ext-1'],
      ['a subject and a username', { sub: 'usn-ext-2',
        username: 'usn-stranger' }, 'usn-ext-2'],
      ['a username alone', { username: 'usn-visitor' }, 'urn:sts:exchanged'],
      ['no name at all', {}, 'urn:sts:exchanged'],
      ['a subject of the form this realm issues', {
        sub: 'urn:uuid:00000000-0000-4000-8000-000000003711' },
      'urn:uuid:00000000-0000-4000-8000-000000003711']];
    for (const [what, claims, sub] of SUBJECTS) {
      const token = elsewhere(claims);
      none('1. ' + what + ', its own scope', await exchange(token), sub);
      none('1. ' + what + ', openid asked, presented again',
           await exchange(token, { scope: 'openid' }), sub);
      none('1. ' + what + ', an ID Token asked for', await exchange(token, {
        requested_token_type: T + 'id_token' }), sub);
    }
    const stranger = elsewhere(SUBJECTS[1][1]);
    const kept = await exchange(stranger, {
      requested_token_type: T + 'refresh_token' });
    none('2. exchanged for a refresh token', kept, 'usn-ext-2');
    note(!!kept.json.refresh_token, '2. which it is given',
         kept.text.slice(0, 200));
    const renewed = await post({ grant_type: 'refresh_token',
      refresh_token: kept.json.refresh_token });
    none('2. and refreshed', renewed);
    none('3. the access token it was answered with, exchanged',
         await exchange(kept.json.access_token), 'usn-ext-2');
    none('1. and the first token once more', await exchange(stranger),
         'usn-ext-2');

    const signedIn = async function (username) {
      return post({ grant_type: 'password', username: username,
                    password: 'anything', scope: 'openid' });
    };
    const person = await signedIn('usn-stranger');
    const self = helpers.subjectForName('usn-stranger');
    note(self && claimsOf(person.json.id_token).sub === self, '4. somebody ' +
         'of that name who signs in has one', person.text.slice(0, 300));
    const theirs = await exchange(person.json.access_token);
    note(claimsOf(theirs.json.id_token).sub === self, '4. and an exchange ' +
         'of their token another', theirs.text.slice(0, 300));
    none('2. the earlier exchange, refreshed after that', await post({
      grant_type: 'refresh_token',
      refresh_token: renewed.json.refresh_token || kept.json.refresh_token }));
    const known = await exchange((await signedIn('usn-alice')).json
      .access_token, { requested_token_type: T + 'refresh_token' });
    note(claimsOf(known.json.id_token).sub === alice, '4. a person this ' +
         'service knows has one from an exchange', known.text.slice(0, 300));
    const knownAgain = await post({ grant_type: 'refresh_token',
      refresh_token: known.json.refresh_token });
    note(claimsOf(knownAgain.json.id_token).sub === alice, '4. and from its ' +
         'refresh', knownAgain.text.slice(0, 300));

    config.setOverride('global.mode', 'product');
    for (const [what, claims] of SUBJECTS) {
      const r = await exchange(elsewhere(claims));
      note(r.status === HttpStatus.BAD_REQUEST &&
           r.json.error === 'invalid_request' &&
           !r.json.access_token && !r.json.id_token, '5. product refuses a ' +
           'token it cannot verify: ' + what, r.text.slice(0, 200));
    }
  })().catch(function (e) {
    note(false, 'the child ran to its end', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.USN_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'usn-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { USN_ROOT: ROOT, USN_OUT: out,
    LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal', STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], { cwd: ROOT, env: env,
      encoding: 'utf8', timeout: 180000, maxBuffer: 1 << 28 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // It died before it reported; the count below says so.
    findings = [];
  }
  fs.rmSync(dir, { recursive: true, force: true });
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 50, 'every assertion ran', findings.length +
          ' ' + String(result.stderr || '').slice(-1500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unknown_subject_no_id_token',
  describe: 'a token exchange about nobody this service knows is answered ' +
            'with no ID Token, and nor is its refresh (#3711)',
  run: run
};
