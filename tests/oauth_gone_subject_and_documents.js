// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/oauth_gone_subject_and_documents.js
// ===========================================================================
// USERINFO REFUSES A TOKEN WHOSE PERSON WAS DELETED (#2402, 2026-12-01).
//
// UserInfo resolved `nameForSubject(sub) || username`, so a token whose
// subject names nobody now fell back to the username it carried, and a new
// person given that name since was answered with THEIR claims for the old
// token. `/account-api`, `/report-api` and `/admin-api` already asked
// `helpers.subjectIsGone()` first; UserInfo asks it now, under the same
// predicate (`mode.refusesTokenForGoneSubject()`), and answers RFC 6750's
// `invalid_token` with its challenge.
//
// The whole stack in a child process, over HTTP on an ephemeral port:
//
//   1. PRODUCT: a person is deleted and made again under the same name; a
//      token carrying the deleted person's subject (one the delete did not
//      revoke) is refused 401 `invalid_token` with a `WWW-Authenticate`
//      challenge and nothing of the new person; a token minted for the NEW
//      person is answered under the new subject.
//   2. DEVELOPMENT is unchanged: the same sequence answers the old token, as
//      the other three APIs do there.
//   3. THE THREE DOCUMENTS THE METADATA LINKS TO (`/docs`, `/policy`,
//      `/tos`, #2402): development says no credential is verified and the
//      data is test data; product says neither, and keeps the status and the
//      media type.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'oauth_gone_subject_and_documents',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

/**
 * The child process: builds the stack, listens, and asks.
 *
 * @returns {void}
 */
function childMain() {
  const ROOT_DIR = process.env.UGS_ROOT;
  const OUT = process.env.UGS_OUT;
  const http = require('http');
  const fs = require('fs');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    // The client the tokens below are minted for, registered as product
    // mode needs it to be: a token of a client nobody registered is ended
    // there (#3426), whoever its person is.
    const clientMade = require(ROOT_DIR + '/common/applications')
      .createApplication({ identifier: 'ugs-client',
                           protocols: ['oauth2', 'oidc'],
                           fields: { oauthClientId: 'ugs-client' } });
    if (!clientMade || clientMade.ok === false) {
      throw new Error('ugs-client: ' + JSON.stringify(clientMade));
    }

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const userinfo = function (token) {
      return new Promise(function (resolve, reject) {
        const req = http.request({ port: port, host: '127.0.0.1',
          agent: false, method: 'GET', path: '/oauth2/userinfo',
          headers: { authorization: 'Bearer ' + token,
                     accept: 'application/json' } }, function (res) {
          let text = '';
          res.on('data', function (d) {
            text += d;
          });
          res.on('end', function () {
            let json = null;
            try {
              json = JSON.parse(text);
            } catch {
              // Not JSON: the fallback below is what is read.
              json = null;
            }
            resolve({ status: res.statusCode, text: text, json: json,
                      headers: res.headers });
          });
        });
        req.on('error', reject);
        req.end();
      });
    };
    const fetchText = function (p) {
      return new Promise(function (resolve, reject) {
        const req = http.request({ port: port, host: '127.0.0.1',
          agent: false, method: 'GET', path: p }, function (res) {
          let text = '';
          res.on('data', function (d) {
            text += d;
          });
          res.on('end', function () {
            resolve({ status: res.statusCode, text: text,
                      type: String(res.headers['content-type'] || '') });
          });
        });
        req.on('error', reject);
        req.end();
      });
    };
    const mint = function (name) {
      return String(oauth2.accessToken(base, {
        client_id: 'ugs-client', username: name, scope: 'openid profile'
      }) || '');
    };
    const remake = function (name) {
      const subject = String(helpers.subjectForName(name) || '');
      const gone = ldap.deletePerson(subject.replace(/^urn:uuid:/, ''));
      ldap.createUser(name, { invent: false });
      return { before: subject, gone: gone,
               after: String(helpers.subjectForName(name) || '') };
    };

    // THE OLD TOKEN IS ONE THE DELETE DID NOT REVOKE. Deleting a person
    // revokes the tokens this process recorded for them, so a token minted
    // here before the delete is refused as revoked (STS-OAUTH-0174) before
    // the subject is asked about. What reaches the new check is a token the
    // delete could not see — minted on another node, or forgotten by the
    // capped register — so it is minted AFTER the delete, carrying the
    // deleted person's subject and their username.
    const scenario = async function (label, name, mode, refuses) {
      ldap.createUser(name, { invent: false });
      const swap = remake(name);
      note(swap.before && swap.after && swap.before !== swap.after,
           label + ': the person was deleted and made again under the same ' +
           'name, with a new subject', JSON.stringify(swap));
      config.setOverride('global.mode', mode);
      try {
        const oldToken = String(oauth2.accessToken(base, {
          client_id: 'ugs-client', username: name, sub: swap.before,
          scope: 'openid profile' }) || '');
        let r = await userinfo(oldToken);
        if (refuses) {
          note(r.status === HttpStatus.UNAUTHORIZED && r.json &&
               r.json.error === 'invalid_token',
               label + ': THE DELETED PERSON\'S TOKEN IS REFUSED ' +
               'invalid_token', r.status + ' ' + r.text.slice(0, 200));
          note(/no longer exists/.test(String((r.json &&
                 r.json.error_description) || '')),
               label + ': refused because its person is gone, not for any ' +
               'other reason', r.text.slice(0, 200));
          note(/^Bearer error="invalid_token"/.test(
                 String(r.headers['www-authenticate'] || '')),
               label + ': with RFC 6750\'s challenge',
               r.headers['www-authenticate']);
          note(r.text.indexOf(swap.after) < 0 &&
               r.text.indexOf(name) < 0,
               label + ': and nothing of the new person is in the answer',
               r.text.slice(0, 200));
        } else {
          note(r.status === HttpStatus.OK,
               label + ': the deleted person\'s token is still answered ' +
               '(unchanged)', r.status + ' ' + r.text.slice(0, 160));
        }
        r = await userinfo(mint(name));
        note(r.status === HttpStatus.OK && r.json && r.json.sub &&
             r.json.sub !== swap.before,
             label + ': a token for the new person is answered, under the ' +
             'new subject', r.status + ' ' + r.text.slice(0, 160));
      } finally {
        config.clearOverride('global.mode');
      }
    };

    await scenario('product', 'ugs-ada', 'product', true);
    await scenario('development', 'ugs-bea', 'development', false);

    // --- 3. the documents the metadata links to ---------------------------
    const TEST_TEXT = /No credential is ever verified|Test data only/;
    for (const one of ['/docs', '/policy', '/tos']) {
      const dev = await fetchText(one);
      note(dev.status === HttpStatus.OK && /^text\/plain/.test(dev.type) &&
           TEST_TEXT.test(dev.text),
           'development: ' + one + ' keeps its test-double text',
           dev.status + ' ' + dev.text.slice(0, 120));
      config.setOverride('global.mode', 'product');
      let prod;
      try {
        prod = await fetchText(one);
      } finally {
        config.clearOverride('global.mode');
      }
      note(prod.status === HttpStatus.OK && /^text\/plain/.test(prod.type) &&
           !TEST_TEXT.test(prod.text) && /operator/.test(prod.text),
           'PRODUCT: ' + one + ' claims no test-only behaviour, names the ' +
           'operator, and keeps its status and media type',
           prod.status + ' ' + prod.text.slice(0, 160));
    }
    const docs = await (async function () {
      config.setOverride('global.mode', 'product');
      try {
        return await fetchText('/docs');
      } finally {
        config.clearOverride('global.mode');
      }
    })();
    note(docs.text.indexOf(base + '/oauth2/jwks') >= 0 &&
         docs.text.indexOf(base + '/.well-known/oauth-authorization-server')
           >= 0,
         'product: /docs still points at the metadata and the key set',
         docs.text.slice(0, 200));

    fs.writeFileSync(OUT, JSON.stringify(findings));
    server.close();
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the probe ran', (e && e.stack) || e);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

/**
 * Runs the child and reports what it found.
 *
 * @param {object} t - the runner's checker
 * @returns {Promise<void>}
 */
async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ugs-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  UGS_ROOT: ROOT, UGS_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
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
  name: 'oauth_gone_subject_and_documents',
  describe: 'UserInfo refuses a token whose person was deleted, even when ' +
            'a new person holds the username; /docs, /policy and /tos ' +
            'claim no test-only behaviour in product',
  run: run
};
