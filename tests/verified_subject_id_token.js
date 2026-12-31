// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/verified_subject_id_token.js
//
// ===========================================================================
// A TOKEN EXCHANGE BRINGS AN ID TOKEN ONLY FROM A SUBJECT TOKEN THIS SERVICE
// VERIFIED, WHOEVER THE TOKEN NAMES.
//
// In a CHILD PROCESS (it switches `global.mode`), at a real token endpoint:
//   1. in development a token from elsewhere that names a person of the realm,
//      by subject, by name or both, is exchanged: an access token with the
//      subject the token gave and no `id_token`, by scope and by
//      `requested_token_type`;
//   2. every refresh of that keeps the same subject, and has no ID Token;
//   3. nor has an exchange of the access token or the refresh token it was
//      answered with, or of what those were exchanged for, and each goes on
//      saying `sts_unverified_subject`;
//   4. this realm's own access, ID and refresh token bring one, about the
//      person, and so does a refresh of the result; nothing they are
//      exchanged for says `sts_unverified_subject`;
//   5. product refuses a token it cannot verify, and answers this realm's own
//      the same.
// `tests/token_exchange_assertions.js` holds that a declared issuer's
// assertion brings one.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'verified_subject_id_token',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, so it uses nothing of this file's scope.
function childMain() {
  const ROOT = process.env.VSI_ROOT;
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
    const applications = require(ROOT + '/common/applications');
    const directory = require(ROOT + '/ldap/ldap_server');
    const server = require('http').createServer(
      require(ROOT + '/common/app'));
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const base = 'http://127.0.0.1:' + server.address().port;
    const T = 'urn:ietf:params:oauth:token-type:';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const SECRET = 'vsi-confidential-secret-0123456789abcdef';
    const post = async function (form, client) {
      const r = await fetch(base + '/oauth2/token', { method: 'POST',
        body: new URLSearchParams(Object.assign({}, form, {
          client_id: client || 'vsi-client', client_secret: SECRET })) });
      const text = await r.text();
      return { status: r.status, text: text, json: JSON.parse(text) };
    };
    const exchange = function (token, extra, client) {
      return post(Object.assign({ grant_type: EXCHANGE, subject_token: token,
        subject_token_type: T + 'access_token' }, extra || {}), client);
    };
    const refresh = function (token, client) {
      return post({ grant_type: 'refresh_token', refresh_token: token },
                  client);
    };
    const signIn = function (username, client) {
      return post({ grant_type: 'password', username: username,
                    password: 'anything', scope: 'openid' }, client);
    };
    const elsewhere = function (claims) {
      return b64u({ alg: 'none', typ: 'JWT' }) + '.' + b64u(Object.assign({
        iss: 'https://elsewhere.example', scope: 'openid',
        exp: Math.floor(Date.now() / 1000) + 600 }, claims)) + '.';
    };
    for (const [id, fields] of [['vsi-client', {}],
      ['vsi-pairwise', { oauthSubjectType: 'pairwise' }]]) {
      const made = applications.createApplication({
        identifier: id, protocols: ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: id, oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://' + id + '.example/cb'],
          oauthAllowedScope: ['openid', 'profile'],
          oauthGlobalConsent: ['openid', 'profile'],
          oauthGrantType: ['password', 'refresh_token', EXCHANGE] },
        fields) });
      note(made && made.ok, 'precondition: ' + id, JSON.stringify(made));
    }
    directory.createUser('vsi-alice', { invent: false });
    directory.createUser('vsi-bob', { invent: false });
    const alice = helpers.subjectForName('vsi-alice');
    const bob = helpers.subjectForName('vsi-bob');
    note(/^urn:uuid:/.test(alice) && /^urn:uuid:/.test(bob),
         'precondition: two people', alice + ' ' + bob);
    config.setOverride('oauth2.consentRequired', false);
    const paired = claimsOf((await signIn('vsi-alice', 'vsi-pairwise')).json
      .id_token).sub;
    note(paired && paired !== alice, 'precondition: a subject one client is ' +
         'told', paired);

    // What an access token is for by default; a refresh token does not say.
    const RESOURCE = base + '/resource';
    const none = function (what, r, sub) {
      const claims = claimsOf(r.json.access_token);
      note(r.status === HttpStatus.OK && claims.sub === sub &&
           /\bopenid\b/.test(claims.scope) &&
           claims.sts_unverified_subject === true,
           what + ': an access token with that subject, which says so',
           r.status + ' ' + r.text.slice(0, 300) + JSON.stringify(claims));
      note(!('id_token' in r.json), what + ': and no ID Token',
           JSON.stringify(r.json.id_token && claimsOf(r.json.id_token)));
    };
    const LEGACY = helpers.LEGACY_SUBJECT_PREFIX + 'vsi-alice';
    const SUBJECTS = [
      ['a person\'s subject', { sub: alice }, alice],
      ['their subject and name', { sub: alice, username: 'vsi-alice' }, alice],
      ['their name as the subject', { sub: 'vsi-alice' }, 'vsi-alice'],
      ['their subject in the old form', { sub: LEGACY }, LEGACY],
      ['their name alone', { username: 'vsi-alice' }, 'urn:sts:exchanged'],
      ['their name beside another subject', { sub: 'vsi-ext-1',
        username: 'vsi-alice' }, 'vsi-ext-1'],
      ['one person\'s subject and another\'s name', { sub: bob,
        username: 'vsi-alice' }, bob],
      ['the subject one client is told', { sub: paired }, paired]];
    for (const [what, claims, sub] of SUBJECTS) {
      const token = elsewhere(claims);
      none('1. ' + what + ', its own scope', await exchange(token), sub);
      none('1. ' + what + ', openid asked', await exchange(token, {
        scope: 'openid' }), sub);
      none('1. ' + what + ', an ID Token asked for', await exchange(token, {
        requested_token_type: T + 'id_token' }), sub);
      for (const type of ['id_token', 'jwt']) {
        none('1. ' + what + ', declared ' + type, await exchange(token, {
          subject_token_type: T + type }), sub);
      }
      const kept = await exchange(token, {
        requested_token_type: T + 'refresh_token' });
      none('2. ' + what + ', exchanged for a refresh token', kept, sub);
      const again = await refresh(kept.json.refresh_token);
      none('2. ' + what + ', refreshed', again, sub);
      const third = await refresh(again.json.refresh_token ||
                                  kept.json.refresh_token);
      none('2. ' + what + ', and refreshed again', third, sub);
      const onward = await exchange(kept.json.access_token, {
        requested_token_type: T + 'id_token' });
      none('3. ' + what + ', the access token exchanged', onward, sub);
      none('3. ' + what + ', and the renewed one', await exchange(
        third.json.access_token), sub);
      none('3. ' + what + ', and what that was exchanged for', await exchange(
        onward.json.access_token, {
          requested_token_type: T + 'refresh_token' }), sub);
      const byRefresh = await exchange(kept.json.refresh_token, {
        subject_token_type: T + 'refresh_token', audience: RESOURCE,
        requested_token_type: T + 'refresh_token' });
      none('3. ' + what + ', the refresh token exchanged', byRefresh, sub);
      none('3. ' + what + ', and that refreshed',
           await refresh(byRefresh.json.refresh_token), sub);
    }

    const has = function (what, r, sub) {
      const access = claimsOf(r.json.access_token);
      note(r.status === HttpStatus.OK &&
           claimsOf(r.json.id_token).sub === sub && access.sub === sub &&
           !('sts_unverified_subject' in access), what + ' brings an ID ' +
           'Token about the person', r.status + ' ' + JSON.stringify([
             access, claimsOf(r.json.id_token), r.json.error_description]));
    };
    const own = await signIn('vsi-alice');
    const refreshable = await exchange(own.json.access_token, {
      requested_token_type: T + 'refresh_token' });
    const pairwise = await signIn('vsi-alice', 'vsi-pairwise');
    const verified = async function (n) {
      has(n + 'this realm\'s access token', await exchange(
        own.json.access_token), alice);
      // An ID Token carries no scope, so what it is exchanged for has none,
      // and an ID Token goes with `openid`.
      const byId = await exchange(own.json.id_token, {
        subject_token_type: T + 'id_token' });
      const about = claimsOf(byId.json.access_token);
      note(byId.status === HttpStatus.OK && about.sub === alice &&
           !('sts_unverified_subject' in about), n + 'this realm\'s ID ' +
           'Token brings an access token about the person',
           byId.text.slice(0, 200) + JSON.stringify(about));
      has(n + 'this realm\'s refresh token', await exchange(
        refreshable.json.refresh_token, {
          subject_token_type: T + 'refresh_token',
          audience: RESOURCE }), alice);
      const kept = await exchange(own.json.access_token, {
        requested_token_type: T + 'refresh_token' });
      has(n + 'an exchange for a refresh token', kept, alice);
      has(n + 'the refresh of that', await refresh(kept.json.refresh_token),
          alice);
      const own1 = await exchange(pairwise.json.access_token, {},
                                  'vsi-pairwise');
      note(own1.status === HttpStatus.OK && !!own1.json.id_token &&
           !('sts_unverified_subject' in claimsOf(own1.json.access_token)),
           n + 'and one of a client told a subject of its own brings an ID ' +
           'Token', own1.text.slice(0, 300));
    };
    await verified('4. ');

    config.setOverride('global.mode', 'product');
    for (const [what, claims] of SUBJECTS) {
      const r = await exchange(elsewhere(claims));
      note(r.status === HttpStatus.BAD_REQUEST &&
           r.json.error === 'invalid_request' &&
           !r.json.access_token && !r.json.id_token, '5. product refuses a ' +
           'token it cannot verify: ' + what, r.text.slice(0, 200));
    }
    const made = await exchange(own.json.access_token);
    note(made.status === HttpStatus.OK &&
         claimsOf(made.json.id_token).sub === alice, '5. product: this ' +
         'realm\'s access token brings an ID Token about the person',
         made.text.slice(0, 300));
  })().catch(function (e) {
    note(false, 'the child ran to its end', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.VSI_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vsi-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { VSI_ROOT: ROOT, VSI_OUT: out,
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
  t.check(findings.length >= 220, 'every assertion ran', findings.length +
          ' ' + String(result.stderr || '').slice(-1500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'verified_subject_id_token',
  describe: 'a token exchange brings an ID Token only from a subject token ' +
            'this service verified, and a refresh keeps the subject',
  run: run
};
