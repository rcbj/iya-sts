// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: refresh_rolled_back_http.js
//
// ===========================================================================
// A REFRESH THAT FAILS WITH A 500 LEAVES THE CLIENT ITS REFRESH TOKEN (ASVS
// 5.0.0 2.3.3, #1590; RFC 9700 section 2.2.2).
//
// `refresh_rotation_policy` holds the register's half. This drives the
// endpoint, in a CHILD PROCESS with the whole stack on a loopback port, with
// a rotating refresh token from a real authorization request. The failure is
// this test's: Express's `send()` throws once, as the token answer is written,
// when the grant has rotated and issued everything it was going to.
//
//   A  the refresh is answered 500, and the retry with the SAME refresh token
//      succeeds and rotates it
//   B  the retry was not a replay: the new refresh token works, so the
//      family was not revoked
//   C  the control: a refresh token used by a refresh that SUCCEEDED is
//      refused when it is presented again
//   D  CONCURRENCY: two refreshes of one token at once, the first failed:
//      at most one is answered with tokens, and never two working refresh
//      tokens. A LIMIT, recorded here: the second may read the first's mark
//      before it is rolled back and be refused as a replay, which revokes
//      the grant. It fails closed, and the client starts over.
// ===========================================================================

const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');

const HttpStatus = require('../common/http_status');
const log = require('bunyan').createLogger({
  name: 'refresh_rolled_back_http', level: process.env.LOG_LEVEL || 'info' });

const ASSERTIONS = 5;
const ID = 'rrb-rp';
const REDIRECT = 'https://rp.rrb.example/cb';

function request(port, jar, method, urlPath, form) {
  log.debug("Entering request(). " + method + ' ' + urlPath);
  const body = form ? new URLSearchParams(form).toString() : '';
  const headers = { cookie: Object.keys(jar).map(function (k) {
    return k + '=' + jar[k];
  }).join('; ') };
  if (method !== 'GET') {
    headers['content-type'] = 'application/x-www-form-urlencoded';
  }
  log.debug("Leaving request().");
  return new Promise(function (resolve, reject) {
    const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
      method: method, headers: headers }, function (res) {
      let text = '';
      (res.headers['set-cookie'] || []).forEach(function (line) {
        const pair = line.split(';')[0];
        jar[pair.slice(0, pair.indexOf('='))] =
          pair.slice(pair.indexOf('=') + 1);
      });
      res.on('data', function (chunk) {
        text += chunk;
      });
      res.on('end', function () {
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in request(): " + ((e && e.message) || e));
        }
        resolve({ status: res.statusCode, text: text, json: json || {},
                  location: String(res.headers.location || '') });
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function sections(check) {
  log.debug("Entering sections().");
  require('../persistence/persistence_minted');
  const app = require('../common/app');
  // Before the stack's routes are used: the answer this test makes fail.
  const send = app.response.send;
  let failing = 0;
  app.response.send = function (body) {
    if (failing && /"access_token"/.test(String(body))) {
      failing -= 1;
      throw new Error('the failure this test makes');
    }
    return send.call(this, body);
  };
  require('../common/protocol_stack');
  const applications = require('../common/applications');
  const config = require('../common/config');
  const screen = require('./tools/authn_screen');
  config.setOverride('oauth2.consentRequired', false);
  const server = http.createServer(app);
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const jar = {};
  applications.createApplication({ identifier: ID, protocols: ['oauth2'],
    fields: { oauthClientId: ID, oauthRedirectUri: [REDIRECT],
              oauthTokenEndpointAuthMethod: 'none',
              oauthGrantType: ['authorization_code', 'refresh_token'],
              oauthGlobalConsent: ['openid', 'offline_access'] } });

  const tokens = async function () {
    const verifier = crypto.randomBytes(32).toString('base64url');
    let answer = await request(port, jar, 'GET', '/oauth2/authorize?' +
      new URLSearchParams({ client_id: ID, response_type: 'code',
        redirect_uri: REDIRECT, scope: 'openid offline_access', state: 's',
        nonce: crypto.randomBytes(8).toString('hex'),
        code_challenge_method: 'S256',
        code_challenge: crypto.createHash('sha256').update(verifier)
          .digest('base64url') }));
    if (/\/authn\/login/.test(answer.location)) {
      const posted = await screen.submit({ port: port, jar: jar,
        at: answer.location, fields: { action: 'login',
          username: 'rrb-alice', password: 'anything' } });
      answer = await request(port, jar, 'GET',
        String(posted.headers.location || '')
          .replace(/^https?:\/\/[^/]+/, ''));
    }
    const code = new URLSearchParams(answer.location.split('?')[1] || '')
      .get('code') || '';
    return (await request(port, {}, 'POST', '/oauth2/token', {
      grant_type: 'authorization_code', client_id: ID, code: code,
      redirect_uri: REDIRECT, code_verifier: verifier })).json;
  };
  const refresh = function (token) {
    return request(port, {}, 'POST', '/oauth2/token', {
      grant_type: 'refresh_token', client_id: ID,
      refresh_token: String(token) });
  };
  const said = function (answer) {
    return answer.status + ' ' + (answer.json.error || '') + ' ' +
      (answer.json.error_description || '');
  };

  const first = (await tokens()).refresh_token;
  failing = 1;
  const failed = await refresh(first);
  const retry = await refresh(first);
  check(!!first && failed.status === HttpStatus.INTERNAL_SERVER_ERROR,
        'A. the refresh is answered 500', said(failed));
  check(retry.status === HttpStatus.OK && retry.json.refresh_token &&
        retry.json.refresh_token !== first, 'A. and the retry with the ' +
        'same refresh token succeeds and rotates it', said(retry));
  const next = await refresh(retry.json.refresh_token);
  check(next.status === HttpStatus.OK, 'B. the new refresh token works',
        said(next));

  const replay = await refresh(retry.json.refresh_token);
  check(replay.status === HttpStatus.BAD_REQUEST &&
        replay.json.error === 'invalid_grant', 'C. a token used by a ' +
        'refresh that succeeded is refused when presented again',
        said(replay));

  const other = (await tokens()).refresh_token;
  failing = 1;
  const both = await Promise.all([refresh(other), refresh(other)]);
  const won = both.filter(function (one) {
    return one.status === HttpStatus.OK;
  });
  const again = await refresh(other);
  check(both[0].status === HttpStatus.INTERNAL_SERVER_ERROR &&
        won.length <= 1 && !(won.length && again.status === HttpStatus.OK),
        'D. of two at once, the first failed, at most one is answered and ' +
        'the token does not buy a second set after it',
        both.map(said).join(' | ') + ' / ' + said(again));
  log.debug("Leaving sections().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    await sections(check);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { REFRESH_ROLLED_BACK_CHILD: '1',
                                          STS_OAUTH2_RFC9700: 'true' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, ASSERTIONS, 'every assertion of the child ran');
  if (!rows.length) {
    t.log.info(String(child.stderr || child.stdout).slice(-2000));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'refresh_rolled_back_http',
  describe: 'a refresh answered 500 over HTTP is rolled back whole, and the ' +
            'client\'s retry with the same refresh token works (#1590)',
  run: run
};

if (process.env.REFRESH_ROLLED_BACK_CHILD === '1') {
  childMain();
}
