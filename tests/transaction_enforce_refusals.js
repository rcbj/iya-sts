// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/transaction_enforce_refusals.js
//
// ===========================================================================
// EVERY MARKED OPERATION, CALLED WITHOUT ITS IDENTIFIER UNDER
// `transactions.enforce=on`, IS REFUSED 400 IN A BODY ITS DOCUMENT ADMITS
// (#2491).
//
// `on` is product's default, and development's is `warn` (rcbj,
// 2026-12-08); this file sets `on` in its child, as an operator would, so
// the check holds whichever default a mode has. The registry
// refuses a marked call that carries no Iya-Transaction-ID with 400
// `{ ok: false, errors, error: 'transaction_required' }` before the
// handler runs. An operation that declares a closed model of its own at
// 400 (`deleteUser`'s `UserDeleted`) has no `error` member, so the response
// check used to replace the refusal with a 500 `server_error`. The response
// check now holds a refusal the registry marked to the operation's
// `default` model (`common/response_models.ts`).
//
// In a CHILD PROCESS with the whole stack on an ephemeral port, the child
// started with `STS_TRANSACTIONS_ENFORCE=on`, and the tokens minted as the
// token endpoint mints them (`tests/read_scope_gates.js`'s arrangement).
// For each of the five documents that mark operations — `/admin-api`,
// `/account-api`, `/report-api`, `/authn-api` and `/gnap-api` — every
// operation its index marks is called with a caller the API accepts and no
// identifier:
//
//   1. the answer is 400, JSON, with `error: transaction_required`, and
//      never the response check's 500 (`/gnap-api`: never 500 — its pages
//      refuse a browser with no interaction before the registry is asked);
//   2. no answer was refused by the response check (its failure count is
//      unchanged);
//   3. the index marks as many operations as the model's table does, so an
//      operation cannot drop out of this file unnoticed.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'transaction_enforce_refusals',
  level: process.env.STS_LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

/**
 * The child's program: the stack, the callers, and a bare call to every
 * marked operation. A string run by `node -e`, so it logs nothing of its
 * own.
 */
function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.TER_ROOT;
  const OUT = process.env.TER_OUT;
  const fsChild = require('fs');
  const http = require('http');
  let dpopKit = null;
  const kit = function () {
    dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
      .consoleDpop(ROOT_DIR);
    return dpopKit;
  };
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function call(port, method, urlPath, token, body) {
    return new Promise(function (resolve, reject) {
      const text = body === undefined ? null : JSON.stringify(body);
      const origin = 'http://127.0.0.1:' + port;
      const headers = { accept: 'application/json', origin: origin };
      if (token) {
        Object.assign(headers, kit().headers(method, origin +
          urlPath.split('?')[0], token));
      }
      if (text) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = Buffer.byteLength(text);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
                                 path: urlPath, method: method,
                                 headers: headers }, function (res) {
        let raw = '';
        res.on('data', function (d) { raw += d; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch (e) {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: raw, json: json,
                    type: String(res.headers['content-type'] || '') });
        });
      });
      req.on('error', reject);
      if (text) {
        req.write(text);
      }
      req.end();
    });
  }
  function brief(r) {
    return r ? r.status + ' ' + String(r.text || '').slice(0, 240) : 'none';
  }
  // A path parameter, `{id}` or `:id`, is a value nobody holds: the
  // registry refuses before the operation looks anything up.
  function concrete(p) {
    return String(p).replace(/\{[^}]+\}/g, 'ter-none')
      .replace(/:([A-Za-z0-9_]+)/g, 'ter-none');
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const realms = require(ROOT_DIR + '/common/realms');
    const config = require(ROOT_DIR + '/common/config');
    const rbac = require(ROOT_DIR + '/admin-ui/admin_rbac');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const responseModels = require(ROOT_DIR + '/common/response_models');
    const tables = require(ROOT_DIR + '/common/model_tables');

    const inDefault = function (fn) {
      return realms.run(realms.DEFAULT_REALM, fn);
    };
    const enforce = inDefault(function () {
      return String(config.value('transactions.enforce'));
    });
    note(enforce === 'on', '0. a new install starts at on', enforce);

    const stamp = String(process.pid);
    const ADMIN = 'ter-admin-' + stamp;
    ldap.createUser(ADMIN, { invent: false });
    inDefault(function () {
      rbac.grant(ADMIN, 'read', { via: 'test' });
      rbac.grant(ADMIN, 'write', { via: 'test' });
      rbac.grant(ADMIN, 'security', { via: 'test' });
    });

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const mint = function (client, api, scope) {
      return inDefault(function () {
        return oauth2.accessTokenAsync(base, { jkt: kit().jkt,
          audience: base + api, scope: scope, client_id: client,
          username: ADMIN, sub: ADMIN });
      });
    };
    const adminToken = await mint('sts-admin-console', '/admin-api',
      'openid admin:read admin:write admin:security admin:console');
    const accountToken = await mint('sts-user-portal', '/account-api',
      'openid account:manage');
    const reportToken = await mint('sts-report', '/report-api',
      'openid report:read report:use report:admin');

    const authn = require(ROOT_DIR + '/authn/authn');
    const screen = require(ROOT_DIR + '/tests/tools/authn_screen');
    // A BROWSER ON THE SIGN-IN SCREEN for the cookie surfaces: a pending
    // sign-in opened as its page opens it, so an act carries the arrival
    // cookie, the Origin and the CSRF token, and the registry has a caller.
    const jar = {};
    const at = authn.beginAuthentication({ returnTo: '/ter/after',
      protocol: 'ter-probe', application: '' });
    const opened = await screen.open({ port: port, jar: jar, at: at });
    note(opened.status === HttpStatus.OK && !!opened.csrf,
         '0. a browser opens a pending sign-in', opened.status);
    // An operation's documented example, so a body check that runs before
    // the registry is satisfied (`api_request_names.js` E holds that every
    // operation that can carry one has one fitting its schema).
    const exampleOf = function (doc, method, concretePath) {
      const paths = (doc && doc.paths) || {};
      const key = Object.keys(paths).find(function (one) {
        return concrete(one) === concretePath;
      });
      const op = key && paths[key][method.toLowerCase()];
      const media = op && op.requestBody && op.requestBody.content &&
        op.requestBody.content['application/json'];
      if (!media) {
        return {};
      }
      const schema = media.schema || {};
      if (Array.isArray(schema.examples) && schema.examples.length) {
        return schema.examples[0];
      }
      if (media.example !== undefined) {
        return media.example;
      }
      const named = media.examples && Object.keys(media.examples)[0];
      return named ? media.examples[named].value : {};
    };
    const map = tables.file('transactions.json') || {};
    const APIS = [
      { document: 'management', prefix: '/admin-api', token: adminToken },
      { document: 'account', prefix: '/account-api', token: accountToken },
      { document: 'report', prefix: '/report-api', token: reportToken },
      { document: 'authn', prefix: '/authn-api', token: null },
      { document: 'gnap', prefix: '/gnap-api', token: null }
    ];
    const before = responseModels.failureCount();
    for (const api of APIS) {
      const index = await call(port, 'GET', api.prefix, api.token);
      const rows = ((index.json && index.json.operations) || [])
        .filter(function (op) {
          const kind = op.transaction && op.transaction.type;
          return (kind === 'api' || kind === 'navigation') &&
            String(op.method || '').toUpperCase() !== 'GET';
        });
      const modelled = Object.keys(map[api.document] || {}).length;
      note(index.status === HttpStatus.OK && rows.length === modelled,
           '3. GET ' + api.prefix + ' marks every operation the model ' +
           'marks', index.status + ' ' + rows.length + ' of ' + modelled);
      const doc = await call(port, 'GET', api.prefix + '/openapi.json',
                             api.token);
      const wrong = [];
      const fiveHundreds = [];
      for (const op of rows) {
        const method = String(op.method).toUpperCase();
        const target = concrete(op.path);
        const body = method === 'DELETE' ? undefined :
          exampleOf(doc.json, method, target);
        const r = api.token || api.document !== 'authn'
          ? await call(port, method, target, api.token, body)
          // `transactionId: ''`: the act goes bare, which is the point;
          // the helper otherwise creates one as the page does.
          : await screen.act({ port: port, jar: jar, opened: opened,
              transactionId: '',
              path: String(op.path).replace(/\{[^}]+\}|:[A-Za-z0-9_]+/g,
                                            opened.id),
              body: body || {} })
            .then(function (a) {
              return { status: a.apiStatus, text: a.text, json: a.json,
                       type: String(a.headers['content-type'] || '') };
            });
        if (r.status >= HttpStatus.INTERNAL_SERVER_ERROR) {
          fiveHundreds.push(op.operationId + ' ' + brief(r));
        }
        // `ok: false` where the API's refusals carry it; /report-api's
        // shape is `{ error, error_description }` and has no `ok`.
        if (!(r.status === HttpStatus.BAD_REQUEST && /json/.test(r.type) && r
          .json &&
              r.json.ok !== true &&
              r.json.error === 'transaction_required')) {
          wrong.push(op.operationId + ' ' + brief(r));
        }
      }
      note(!fiveHundreds.length, '1. no marked ' + api.prefix +
           ' operation called without Iya-Transaction-ID answers 500',
           fiveHundreds.join(' | '));
      if (api.document === 'gnap') {
        // GNAP's interaction pages refuse a browser with no interaction of
        // its own before the registry is asked (403, its own shape), and
        // an interaction needs a client's grant request: this file holds
        // them to the never-500 rule above, and `gnap_interact_api.js` to
        // the rest.
        continue;
      }
      note(rows.length > 0 && !wrong.length, '1. every marked ' +
           api.prefix + ' operation called without it is 400 ' +
           'transaction_required, in JSON (' + rows.length + ')',
           wrong.join(' | '));
    }
    note(responseModels.failureCount() === before,
         '2. the response check refused none of those answers',
         before + ' then ' + responseModels.failureCount());

    fsChild.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    fsChild.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ter-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  // STS_TRANSACTIONS_ENFORCE=on: development's default is warn, and this
  // file is about what `on` answers.
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { STS_TRANSACTIONS_ENFORCE: 'on',
                                  LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  TER_ROOT: ROOT, TER_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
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
  name: 'transaction_enforce_refusals',
  describe: 'every marked operation of the five documents, called without ' +
            'Iya-Transaction-ID under the new-install default on, is 400 ' +
            'transaction_required in a body its document admits (#2491)',
  run: run
};
