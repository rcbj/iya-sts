// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: exchange_errors_wire.js
//
// ===========================================================================
// WHAT THE TOKEN ENDPOINT SAYS ON THE WIRE, BY RFC 6749 SECTION 5.1 AND RFC
// 9068 SECTION 3 (#3682).
//
// The whole stack in a child process, listening on a port of its own.
//
//   A. `Pragma: no-cache` beside `Cache-Control: no-store` on a token
//      response, on a token error, on an introspection answer and on a
//      pushed authorization request's error
//   B. a client_credentials token that asked for nothing is addressed to
//      `urn:sts:client:<client_id>`, an absolute URI, and every reader of
//      that audience here takes it: the client introspects its own token,
//      the client's application answers to it, and an actor_token addressed
//      to it is the client's own; one addressed to another client's is not
//   C. a refused token exchange carries both headers too
//
// The fixtures are this file's: one client and one person, named with a
// stamp.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'exchange_errors_wire',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.EEW_ROOT;
  const OUT = process.env.EEW_OUT;
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function post(port, where, form) {
    return new Promise(function (resolve, reject) {
      const body = new URLSearchParams(form).toString();
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body),
          Accept: 'application/json' } },
      function (res) {
        let text = '';
        res.on('data', function (d) {
          text += d;
        });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch (e) {
            // Not JSON; the finding reports the text.
            json = null;
            text = text + ' (' + ((e && e.message) || e) + ')';
          }
          resolve({ status: res.statusCode, headers: res.headers,
                    text: text, json: json });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const said = function (r) {
    return r.status + ' ' + JSON.stringify({ pragma: r.headers.pragma,
      cache: r.headers['cache-control'] }) + ' ' +
      String(r.text || '').slice(0, 300);
  };
  const both = function (r) {
    return /no-store/.test(String(r.headers['cache-control'] || '')) &&
      r.headers.pragma === 'no-cache';
  };
  const claimsOf = function (token) {
    try {
      return JSON.parse(Buffer.from(String(token || '').split('.')[1] || '',
        'base64url').toString('utf8'));
    } catch (e) {
      return { unread: String((e && e.message) || e) };
    }
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const applications = require(ROOT_DIR + '/common/applications');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const marks = [];
    const mark = errorCodes.mark;
    errorCodes.mark = function (res, code) {
      marks.push(code);
      return mark.apply(this, arguments);
    };
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const stamp = Date.now().toString(36);
    const CLIENT = 'eew-client-' + stamp;
    const OTHER = 'eew-other-' + stamp;
    const PERSON = 'eew-person-' + stamp;
    [CLIENT, OTHER].forEach(function (id) {
      applications.createApplication({ identifier: id,
        protocols: ['oauth2'], fields: { oauthClientId: id,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthGrantType: ['client_credentials',
            'urn:ietf:params:oauth:grant-type:token-exchange'] } });
    });
    ldap.createUser(PERSON, { invent: false });

    // --- A and B. A client's own token.
    const cc = await post(port, '/oauth2/token', {
      grant_type: 'client_credentials', client_id: CLIENT,
      client_secret: 'x' });
    const q = cc.json && cc.json.access_token;
    const qClaims = claimsOf(q);
    note(cc.status === HttpStatus.OK && !!q && both(cc),
      'A1. a token response carries Cache-Control: no-store and Pragma: ' +
      'no-cache', said(cc));
    note(qClaims.aud === 'urn:sts:client:' + CLIENT,
      'B1. a client_credentials token that asked for nothing is addressed ' +
      'to urn:sts:client:<client_id>, an absolute URI',
    JSON.stringify(qClaims.aud));
    const bad = await post(port, '/oauth2/token', {
      grant_type: 'urn:example:no-such-grant', client_id: CLIENT,
      client_secret: 'x' });
    note(bad.status === HttpStatus.BAD_REQUEST && both(bad),
      'A2. so does a token error', said(bad));
    const seen = await post(port, '/oauth2/introspect', { token: String(q),
      client_id: CLIENT, client_secret: 'x' });
    note(seen.status === HttpStatus.OK && both(seen),
      'A3. so does an introspection answer', said(seen));
    note(seen.json && seen.json.active === true,
      'B2. and the client introspecting its own token is told it is active',
      said(seen));
    const par = await post(port, '/oauth2/par', { client_id: CLIENT,
      client_secret: 'x' });
    note(par.status >= HttpStatus.BAD_REQUEST && both(par),
      'A4. so does a pushed authorization request\'s error', said(par));
    note(applications.audienceNamesEntry(applications.get(CLIENT),
      'urn:sts:client:' + CLIENT) === true &&
      applications.audienceNamesEntry(applications.get(OTHER),
        'urn:sts:client:' + CLIENT) === false,
    'B3. the client\'s application answers to that audience, and no other ' +
      'application does', '');
    const s = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
    note(s.actorTokenProblem(qClaims, { client_id: CLIENT }, base) === null,
      'B4. as an actor_token it is the exchanging client\'s own and ' +
      'addressed to it', JSON.stringify(qClaims));
    const elsewhere = s.actorTokenProblem(Object.assign({}, qClaims, {
      aud: 'urn:sts:client:' + OTHER }), { client_id: CLIENT }, base);
    note(!!elsewhere && elsewhere.code === 'STS-OAUTH-0956',
      'B5. one addressed to another client\'s URN is not (STS-OAUTH-0956)',
      JSON.stringify(elsewhere));

    // An exchange with Q as the actor_token is not refused for whose Q is.
    const alice = await oauth2.accessTokenAsync(base, { client_id: CLIENT,
      username: PERSON, scope: 'openid', audience: CLIENT });
    marks.length = 0;
    const exchanged = await post(port, '/oauth2/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      client_id: CLIENT, client_secret: 'x', subject_token: alice,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      actor_token: String(q),
      actor_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      scope: 'openid' });
    note(marks.indexOf('STS-OAUTH-0955') < 0 &&
      marks.indexOf('STS-OAUTH-0956') < 0,
    'B6. a token exchange with that token as the actor_token does not ' +
      'refuse the actor', said(exchanged) + ' ' + marks.join(','));

    // --- C. A refused token exchange.
    marks.length = 0;
    const garbled = await post(port, '/oauth2/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      client_id: CLIENT, client_secret: 'x',
      subject_token: 'not-a-token-' + stamp,
      subject_token_type: 'urn:ietf:params:oauth:token-type:refresh_token',
      requested_token_type: 'urn:ietf:params:oauth:token-type:id-jag',
      audience: 'https://ras-' + stamp + '.example' });
    note(garbled.status >= HttpStatus.BAD_REQUEST && garbled.json &&
      !!garbled.json.error && both(garbled),
    'C1. a refused token exchange carries Cache-Control: no-store and ' +
      'Pragma: no-cache', said(garbled) + ' ' + marks.join(','));
    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'eew-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const fs = require("fs");\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  STS_HTTPS: 'false',
                                  EEW_ROOT: ROOT, EEW_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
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
  name: 'exchange_errors_wire',
  describe: 'token responses carry Pragma: no-cache, a client\'s own ' +
            'client_credentials token is addressed to an absolute URI ' +
            'that its readers take (#3682)',
  run: run
};
