// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/introspection_token_kinds.js
// ===========================================================================
// INTROSPECTION ANSWERS ABOUT ACCESS TOKENS AND REFRESH TOKENS (RFC 7662
// section 2).
//
// In a CHILD PROCESS with the whole stack on a loopback port:
//
//   1. the access token and the refresh token of a real sign-in are active,
//      and the ID Token issued with them is not, at `/oauth2/introspect` and
//      by the two readings the remote PEP is answered from;
//   2. RFC 9068's header is what makes an access token one, with or without
//      the `Bearer` claim;
//   3. every other kind of JWT signed with the realm's own key is inactive,
//      whatever members it has, and the answer says nothing else;
//   4. so are those kinds with the claims of an access token in them, at
//      introspection, and a token exchange does not take one for an access
//      token or a refresh token;
//      while an opaque access token, which has no header, is taken for one
//      as the subject and as the actor;
//   5. a software statement cannot be issued with a token's own claims, and
//      still can with the metadata RFC 7591 defines.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'introspection_token_kinds',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.IK_ROOT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function post(port, urlPath, form) {
    const body = new URLSearchParams(form).toString();
    return new Promise(function (resolve) {
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
        method: 'POST', headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'content-length': Buffer.byteLength(body) } }, function (res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch {
            // Not JSON: the check that reads it fails with the text.
            parsed = null;
          }
          resolve({ status: res.statusCode, text: text, json: parsed || {} });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const applications = require(ROOT_DIR + '/common/applications');
    const config = require(ROOT_DIR + '/common/config');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    config.setOverride('oauth2.consentRequired', false);

    const ID = 'ik-rp';
    const CLIENT = { client_id: ID,
                     client_secret: 'ik-secret-0123456789abcdef0123456789' };
    applications.createApplication({ identifier: ID, protocols: ['oauth2'],
      fields: { oauthClientId: ID, oauthClientSecret: CLIENT.client_secret,
                oauthRedirectUri: ['https://rp.ik.example/cb'],
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthGlobalConsent: ['openid', 'offline_access'] } });

    const introspect = async function (token) {
      return (await post(port, '/oauth2/introspect',
                         Object.assign({ token: token }, CLIENT)));
    };
    // The three readings of one token, which are one rule.
    const readings = async function (token) {
      const wire = await introspect(token);
      return { wire: wire.json.active, pep: oauth2.introspectionFor(token)
        .active, how: oauth2.authenticationOf(token).active,
               text: wire.text };
    };
    const all = function (got, wanted) {
      return got.wire === wanted && got.pep === wanted && got.how === wanted;
    };

    // --- 1. what a sign-in is given ----------------------------------------
    const set = (await post(port, '/oauth2/token', Object.assign({
      grant_type: 'password', username: 'ik-alice', password: 'anything',
      scope: 'openid offline_access' }, CLIENT)));
    note(set.json.access_token && set.json.refresh_token && set.json.id_token,
         'precondition: a sign-in is given all three tokens',
         set.text.slice(0, 300));
    let got = await readings(set.json.access_token);
    note(all(got, true), '1a. the access token is active', JSON.stringify(got));
    got = await readings(set.json.refresh_token);
    note(all(got, true), '1b. the refresh token is active',
         JSON.stringify(got));
    got = await readings(set.json.id_token);
    note(all(got, false) && got.text === '{"active":false}',
         '1c. the ID Token is not, and nothing is said about it',
         JSON.stringify(got));

    // --- 2. and 3. by kind ---------------------------------------------------
    const now = Math.floor(Date.now() / 1000);
    const base = { iss: 'http://127.0.0.1:' + port, sub: 'ik-alice',
                   username: 'ik-alice', client_id: ID, aud: ID,
                   scope: 'openid', iat: now, nbf: now, exp: now + 300 };
    let serial = 0;
    const signed = function (claims, typ) {
      serial += 1;
      return helpers.signJwt(Object.assign({}, base,
        { jti: 'ik-' + process.pid + '-' + serial }, claims), {},
        typ ? { header: { typ: typ } } : undefined);
    };
    const accepted = [
      ['the RFC 9068 header', signed({}, 'at+jwt')],
      ['that header and the Bearer claim', signed({ typ: 'Bearer' }, 'at+jwt')]
    ];
    for (const one of accepted) {
      got = await readings(one[1]);
      note(all(got, true), '2. an access token by ' + one[0] + ' is active',
           JSON.stringify(got));
    }
    const refused = [
      ['an ID Token', signed({ nonce: 'n' })],
      ['a key-bound ID Token', signed({ cnf: { jkt: 'x' } }, 'dpop+id_token')],
      ['an identity assertion', signed({}, 'oauth-id-jag+jwt')],
      ['a workload grant', signed({}, 'oauth-wag+jwt')],
      ['a JWT authorization grant', signed({}, 'authorization-grant+jwt')],
      ['a logout token', signed({ sid: 's', events: {
        'http://schemas.openid.net/event/backchannel-logout': {} } },
      'logout+jwt')],
      ['a security event', signed({ events: { 'urn:x': {} } },
                                  'secevent+jwt')],
      ['a signed introspection answer', signed({ token_introspection: {
        active: true } }, 'token-introspection+jwt')],
      ['a request object', signed({}, 'oauth-authz-req+jwt')],
      ['a GNAP access token', signed({ typ: 'GNAP' }, 'gnap-at+jwt')],
      ['a signed UserInfo answer', signed({ typ: 'UserInfo' })],
      ['a refresh token that is not encrypted', signed({ typ: 'Refresh' })],
      ['a JWT of no kind', signed({ sub: undefined })]
    ];
    for (const one of refused) {
      got = await readings(one[1]);
      note(all(got, false) && got.text === '{"active":false}',
           '3. ' + one[0] + ' is inactive', JSON.stringify(got));
    }

    // --- 4. the claims of a token under another header ---------------------
    const exchange = function (token, type) {
      return post(port, '/oauth2/token', Object.assign({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: token,
        subject_token_type: 'urn:ietf:params:oauth:token-type:' + type },
      CLIENT));
    };
    for (const header of ['software-statement+jwt', 'oauth-id-jag+jwt',
      'dpop+id_token', 'JWT']) {
      const bearer = signed({ typ: 'Bearer' }, header);
      got = await readings(bearer);
      note(all(got, false) && got.text === '{"active":false}',
           '4a. a Bearer claim under ' + header + ' is inactive',
           JSON.stringify(got));
      const asAccess = await exchange(bearer, 'access_token');
      note(!asAccess.json.access_token &&
           asAccess.json.error === 'invalid_request',
           '4b. and is no access token to exchange', asAccess.text);
      // A plain header with that claim is a refresh token taken out of its
      // encryption, which nobody but this service can do.
      if (header !== 'JWT') {
        const asRefresh = await exchange(signed({ typ: 'Refresh' }, header),
                                         'refresh_token');
        note(!asRefresh.json.access_token, '4c. a Refresh claim under ' +
             header + ' is no refresh token to exchange', asRefresh.text);
      }
    }
    const control = await exchange(set.json.access_token, 'access_token');
    note(!!control.json.access_token,
         '4d. the access token itself is exchanged', control.text);

    config.setOverride('oauth2.accessTokenFormat', 'opaque');
    const opaque = (await post(port, '/oauth2/token', Object.assign({
      grant_type: 'password', username: 'ik-alice', password: 'anything',
      scope: 'openid' }, CLIENT))).json.access_token;
    const own = (await post(port, '/oauth2/token', Object.assign({
      grant_type: 'client_credentials' }, CLIENT))).json.access_token;
    config.clearOverride('oauth2.accessTokenFormat');
    note(opaque && own && opaque.indexOf('.') < 0 && own.indexOf('.') < 0,
         '4e. precondition: two opaque access tokens', opaque + ' ' + own);
    note((await exchange(opaque, 'access_token')).json.access_token,
         '4f. an opaque access token is exchanged as an access token');
    const acted = await post(port, '/oauth2/token', Object.assign({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: opaque, actor_token: own,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      actor_token_type: 'urn:ietf:params:oauth:token-type:access_token' },
    CLIENT));
    note(acted.json.access_token,
         '4g. and is an access token in the actor\'s place', acted.text);
    note(oauth2.ownTokenKind('A'.repeat(43), { typ: 'Bearer' }) === 'jwt',
         '4h. a handle nobody was given is not one');

    // --- 5. what a software statement may say --------------------------------
    const statements = require(ROOT_DIR + '/oauth-oidc/software_statement');
    const issue = function (metadata) {
      return statements.issue({ base: 'http://127.0.0.1:' + port,
        identifier: ID, metadata: metadata });
    };
    for (const name of ['typ', 'username', 'azp', 'cnf', 'act',
      'sts_agent']) {
      const said = issue({ client_name: 'x', [name]: 'Bearer' });
      note(said.ok === false && new RegExp(name)
        .test(String((said.errors || [])[0])),
           '5a. a statement cannot say ' + name, JSON.stringify(said));
    }
    const plain = issue({ client_name: 'x', scope: 'openid' });
    note(plain.ok === true, '5b. client_name and scope are its to say',
         JSON.stringify(plain).slice(0, 200));
  })().catch(function (e) {
    note(false, 'the child finished', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.IK_OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ik-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  IK_ROOT: ROOT, IK_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'introspection_token_kinds',
  describe: 'introspection answers about access tokens and refresh tokens, ' +
            'and about nothing else this realm signs',
  run: run
};
