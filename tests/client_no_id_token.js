// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/client_no_id_token.js
//
// ===========================================================================
// AN ID TOKEN IS ABOUT A PERSON, SO A CLIENT GETS NONE ABOUT ITSELF (#3705).
//
// OpenID Connect Core section 2: an ID Token says that an End-User
// authenticated. In a CHILD PROCESS (it switches `global.mode`), at a real
// token endpoint, in development and then in product:
//   1. client_credentials with `openid`, alone and beside other scopes: an
//      access token about the client whose scope is the answer's `scope`,
//      `openid` in it, and no `id_token`; UserInfo answers it with `sub`;
//   2. that access token exchanged, with `openid` asked for, with none asked
//      for and with an ID Token asked for by `requested_token_type`: none;
//   3. nor from the refresh token of such an exchange;
//   4. a token about a workload (a SPIFFE ID) exchanged, where development
//      takes one it cannot verify: none;
//   5. the grants with a person still answer one: the password grant and its
//      refresh in development, and an exchange of a person's token in both.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'client_no_id_token',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, so it uses nothing of this file's scope.
function childMain() {
  const ROOT = process.env.CNI_ROOT;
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
  const words = function (scope) {
    return String(scope || '').split(' ').filter(Boolean).sort().join(' ');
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
    const SECRET = 'cni-confidential-secret-0123456789abcdef';
    const auth = { client_id: 'cni-client', client_secret: SECRET };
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
    const made = require(ROOT + '/common/applications').createApplication({
      identifier: 'cni-client', protocols: ['oauth2', 'oidc'],
      fields: { oauthClientId: 'cni-client', oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAllowedScope: ['openid', 'profile', 'email', 'api'],
        oauthGlobalConsent: ['openid', 'profile', 'email', 'api'],
        oauthGrantType: ['password', 'client_credentials', 'refresh_token',
                         EXCHANGE] } });
    note(made && made.ok, 'precondition: the client', JSON.stringify(made));
    require(ROOT + '/ldap/ldap_server').createUser('cni-alice',
                                                   { invent: false });
    const alice = helpers.subjectForName('cni-alice');
    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('oauth2.tokenExchangeRefreshToken', 'requested');

    // An answer about the client: an access token, and no ID Token.
    const none = function (what, r, subject) {
      const claims = claimsOf(r.json.access_token);
      note(r.status === HttpStatus.OK && r.json.access_token &&
           claims.sub === subject, what + ': an access token about it',
           r.status + ' ' + r.text.slice(0, 300));
      note(!('id_token' in r.json), what + ': and no ID Token',
           Object.keys(r.json).join(' ') + ' ' +
           JSON.stringify(r.json.id_token && claimsOf(r.json.id_token)));
      note(words(r.json.scope) === words(claims.scope), what +
           ': its `scope` is the one the access token carries',
           r.json.scope + ' / ' + claims.scope);
    };
    const about = async function (mode) {
      const self = mode === 'product' ? 'urn:sts:client:cni-client'
        : 'cni-client';
      let own = '';
      for (const scope of ['openid', 'openid api',
                           'openid profile email api']) {
        const r = await post({ grant_type: 'client_credentials',
                               scope: scope });
        none(mode + ' 1. client_credentials, ' + scope, r, self);
        note(words(r.json.scope).split(' ').indexOf('openid') >= 0,
             mode + ' 1. ' + scope + ': `openid` is among what was granted',
             r.json.scope);
        note(!r.json.refresh_token, mode + ' 1. ' + scope +
             ': and no refresh token');
        own = own || r.json.access_token;
      }
      const plain = await post({ grant_type: 'client_credentials',
                                 scope: 'api' });
      none(mode + ' 1. client_credentials without openid', plain, self);
      const told = await fetch(base + '/oauth2/userinfo', { headers: {
        authorization: 'Bearer ' + own } });
      const text = await told.text();
      note(told.status === HttpStatus.OK && JSON.parse(text).sub === self &&
           !/preferred_username|email|given_name/.test(text), mode +
           ' 1. UserInfo answers the access token with its subject and ' +
           'no person\'s claims', told.status + ' ' + text.slice(0, 300));
      none(mode + ' 2. exchanged, no scope asked', await exchange(own), self);
      none(mode + ' 2. exchanged, openid asked',
           await exchange(own, { scope: 'openid' }), self);
      none(mode + ' 2. exchanged, an ID Token asked for',
           await exchange(own, { scope: 'openid',
             requested_token_type: T + 'id_token' }), self);
      const kept = await exchange(own, { requested_token_type: T +
        'refresh_token' });
      none(mode + ' 3. exchanged for a refresh token', kept, self);
      note(!!kept.json.refresh_token, mode + ' 3. which it is given',
           kept.text.slice(0, 200));
      none(mode + ' 3. and refreshed', await post({
        grant_type: 'refresh_token',
        refresh_token: kept.json.refresh_token }), self);

      const now = Math.floor(Date.now() / 1000);
      const hers = helpers.signJwt({ iss: base, sub: alice,
        username: 'cni-alice', client_id: 'cni-client', typ: 'Bearer',
        aud: base + '/resource', scope: 'openid', iat: now, nbf: now,
        exp: now + 600, jti: 'cni-' + mode }, {},
      { header: { typ: 'at+jwt' } });
      const r = await exchange(hers);
      note(r.status === HttpStatus.OK &&
           claimsOf(r.json.id_token).sub === alice, mode +
           ' 5. a person\'s token exchanged: an ID Token about them',
           r.status + ' ' + r.text.slice(0, 300));
    };

    await about('development');
    const workload = 'spiffe://cni.example/worker';
    none('development 4. a workload\'s token exchanged', await exchange(
      b64u({ alg: 'none', typ: 'JWT' }) + '.' + b64u({ sub: workload,
        scope: 'openid', client_id: 'cni-client',
        exp: Math.floor(Date.now() / 1000) + 600 }) + '.'), workload);
    const person = await post({ grant_type: 'password',
      username: 'cni-alice', password: 'anything',
      scope: 'openid offline_access' });
    note(claimsOf(person.json.id_token).sub === alice, 'development 5. the ' +
         'password grant: an ID Token about the person',
         person.text.slice(0, 300));
    const again = await post({ grant_type: 'refresh_token',
      refresh_token: person.json.refresh_token });
    note(claimsOf(again.json.id_token).sub === alice, 'development 5. and ' +
         'its refresh: another', again.text.slice(0, 300));
    config.setOverride('global.mode', 'product');
    await about('product');
  })().catch(function (e) {
    note(false, 'the child ran to its end', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.CNI_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cni-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { CNI_ROOT: ROOT, CNI_OUT: out,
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
  t.check(findings.length >= 60, 'every assertion ran', findings.length +
          ' ' + String(result.stderr || '').slice(-1500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'client_no_id_token',
  describe: 'a token about a client and no person comes with no ID Token, ' +
            'whatever scope was asked for (#3705)',
  run: run
};
