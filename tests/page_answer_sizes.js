// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/page_answer_sizes.js
//
// ---------------------------------------------------------------------------
// NO ANSWER A BROWSER SURFACE ASKS FOR IS LARGE ON THE WIRE (#3398).
//
// Over HTTP/2, Chrome sometimes never hands a page the end of a body of more
// than about 2 MB, and the page then waits for ever. This service sends every
// such body whole, so what is held here is that no page asks for one: each
// answer is at most BUDGET bytes as it is sent, compressed or not.
//
//   A. THE CONSOLE: the shell's own requests, and every page's operation and
//      composed members, asked as the runtime asks them, in English and in
//      Arabic, whose words are the longest in UTF-8.
//   A2. `GET /admin-api/config` and `/sts-metadata` are whole for an API
//      client, and what the page asks for is the same answer with less in it.
//   A3. THE LANGUAGE CHOOSER's request, `POST /admin-api/console/language`.
//   B. THE PORTAL: `/account-api/me` and every signed-in page's operation.
//   C. A LIST THAT GROWS: seven thousand people are known before anything is
//      measured, so A asks its lists with them, and `/delegation/user`, which
//      answered every one of them, answers a page.
//
// An answer over the budget is made smaller, not excused: the page asks for
// the part it draws (`GET /admin-api/config?rows=index`), pages through it,
// or takes what is public from a file. An answer is compressed only for what
// is in it, never for its size (BREACH; `mgmt-api/admin_api.ts`).
// ---------------------------------------------------------------------------

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'page_answer_sizes',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.PS_ROOT;
  const OUT = process.env.PS_OUT;
  const fs = require('fs');
  const http = require('http');
  // Under the 1.9 MB that always arrived whole, with room for a language.
  const BUDGET = 1500000;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const credentials = require(ROOT_DIR + '/common/credentials');
    const signin = require(ROOT_DIR + '/tests/protocol/portal_signin');
    const WebPages = require(ROOT_DIR + '/admin-ui/web_pages');
    // Only sizes are asked about here: development mode's own switch.
    config.setOverride('adminApi.authRequired', 'false');

    const PERSON = 'ps-person-' + process.pid;
    const PASSWORD = 'Page-Sizes-' + process.pid + '-Passw0rd!';
    const adminApi = require(ROOT_DIR + '/mgmt-api/admin_api');
    const express = require('express');
    const realms = require(ROOT_DIR + '/common/realms');
    const stats = require(ROOT_DIR + '/common/admin_stats');
    ldap.createUser(PERSON, { invent: false });
    credentials.setPassword(PERSON, PASSWORD);

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    // The body's bytes as they are sent: `http`, because fetch() decodes.
    function sent(target, language, plain) {
      return new Promise(function (resolve, reject) {
        http.get({ host: '127.0.0.1', port: port, path: target,
          headers: { accept: 'application/json',
                     'accept-encoding': plain ? 'identity'
                       : 'gzip, deflate, br',
                     'accept-language': language } }, function (res) {
          const parts = [];
          res.on('data', function (d) { parts.push(d); });
          res.on('end', function () {
            const body = Buffer.concat(parts);
            resolve({ status: res.statusCode, bytes: body.length,
                      body: body });
          });
          res.on('error', reject);
        }).on('error', reject);
      });
    }

    // --- C. a register of people, before anything is measured -------------
    const PEOPLE = '/admin-api/console/delegation/user';
    const now = Math.floor(Date.now() / 1000);
    realms.run(realms.get(realms.currentId()), function () {
      for (let i = 0; i < 5000; i++) {
        const name = 'ps-somebody-with-a-longer-name-' + i;
        stats.recordJwt({ jti: 'ps-' + i, sub: name, username: name,
                          iat: now, exp: now + 3600, typ: 'Bearer' },
                        'signed', { kind: 'access_token' });
        if (i < 2000) {
          stats.noteKnownIdentity('ps-known-without-a-token-' + i, 'created');
        }
      }
    });
    const askPeople = async function (query) {
      const r = await sent(PEOPLE + query, 'en', true);
      return { bytes: r.bytes, json: JSON.parse(r.body.toString('utf8')) };
    };
    const every = await askPeople('');
    note(every.bytes > BUDGET && every.json.users.length > 5000,
         'C. precondition: every person known is more than the budget',
         every.bytes + ' bytes, ' + every.json.users.length + ' people');
    const first = await askPeople('?rows=shown');
    const second = await askPeople('?rows=shown&userfrom=20');
    const keysOf = function (answer) {
      return answer.json.users.map(function (one) { return one.key; });
    };
    note(first.bytes < 200000 &&
         JSON.stringify(first.json.users) ===
           JSON.stringify(every.json.users.slice(0, 20)) &&
         JSON.stringify(second.json.users) ===
           JSON.stringify(every.json.users.slice(20, 40)) &&
         first.json.chooser.total === every.json.chooser.total,
         'C. rows=shown answers the people on the pane, whole and in the ' +
         'same order, and the count of all of them',
         first.bytes + ' bytes; ' + keysOf(first).slice(0, 3));
    const found = await askPeople('?rows=shown&userq=longer-name-4999');
    note(keysOf(found).join() === 'ps-somebody-with-a-longer-name-4999',
         'C. and a search answers whom it finds', keysOf(found).join());
    const chosen = await askPeople(
      '?rows=shown&user=ps-somebody-with-a-longer-name-7');
    note(chosen.json.user && !chosen.json.users.length,
         'C. and nobody beside a person who is chosen',
         String(chosen.json.users.length));

    // --- A. the console ---------------------------------------------------
    const targets = ['/admin-api/console?catalogs=files',
                     '/admin-api/console/operations',
                     '/admin-api/openapi.json',
                     '/admin-api/console/openapi.json'];
    const add = function (operation, params) {
      const qs = new URLSearchParams(params || {}).toString();
      const target = operation + (qs ? '?' + qs : '');
      if (targets.indexOf(target) < 0) {
        targets.push(target);
      }
    };
    WebPages.PAGES.forEach(function (page) {
      add(page.operation, WebPages.operationQuery(page.path, {}));
      WebPages.composeRequests(page, {}).forEach(function (one) {
        add(one.operation, one.params);
      });
    });
    const over = [];
    let answered = 0;
    for (const language of ['en', 'ar']) {
      for (const target of targets) {
        const r = await sent(target, language);
        answered += r.status === HttpStatus.OK ? 1 : 0;
        if (r.bytes > BUDGET) {
          over.push(target + ' (' + language + ') ' + r.bytes);
        }
      }
    }
    // A drill-down's operation answers 400 or 404 without its parameter.
    note(targets.length > 100 && answered > targets.length,
         'A. the console\'s requests were answered',
         answered + ' of ' + targets.length * 2);
    note(!over.length, 'A. no answer the console asks for is over ' +
         BUDGET + ' bytes as it is sent', over.join('; '));

    // --- A2. the configuration, as its page asks for it and in full --------
    const read = async function (target) {
      const r = await sent(target, 'en', true);
      return JSON.parse(r.body.toString('utf8'));
    };
    const full = await read('/admin-api/config');
    const index = await read('/admin-api/config?rows=index');
    const asIndex = full.groups.map(function (group) {
      return Object.assign({}, group, {
        settings: group.settings.map(function (one) {
          return { key: one.key, editable: one.editable,
                   overridden: one.overridden };
        }) });
    });
    note(full.groups.every(function (group) {
      return group.settings.every(function (one) {
        return typeof one.description === 'string' && 'value' in one;
      });
    }), 'A2. GET /admin-api/config still describes every setting');
    note(JSON.stringify(index) ===
         JSON.stringify(Object.assign({}, full, { groups: asIndex })),
         'A2. rows=index is the same answer with each setting its key and ' +
         'its two flags');

    const metadata = await read('/admin-api/sts-metadata');
    const shown = await read('/admin-api/sts-metadata?rows=shown');
    note(metadata.endpoints.length === metadata.rows.length &&
         metadata.endpoints.every(function (one, n) {
           return one.path === metadata.rows[n].path;
         }), 'A2. the metadata lists the same paths in endpoints and rows');
    delete metadata.endpoints;
    note(JSON.stringify(Object.keys(shown).sort()) ===
           JSON.stringify(Object.keys(metadata).sort()) &&
         JSON.stringify(shown.rows) === JSON.stringify(metadata.rows),
         'A2. rows=shown is the metadata without endpoints',
         Object.keys(shown).join());

    const Runtime = require(ROOT_DIR + '/admin-ui/web_runtime');
    const saved = Runtime.prototype.documentOf.call({
      declaredQueryOf: function () { return undefined; }
    }, '/admin/sts-metadata', { search: '?format=json' }, 'json');
    note(saved === '/admin-api/sts-metadata',
         'A2. and the file the page offers is the whole answer', saved);

    // --- A3. the language chooser ------------------------------------------
    // The operation writes a signed-in person's own language, so its handler
    // is asked with one, on an app of the test's own.
    const own = express();
    const language = adminApi.ROUTES.filter(function (one) {
      return one.method === 'POST' &&
             one.path === '/admin-api/console/language';
    })[0];
    own.post('/admin-api/console/language', express.text({ type: '*/*' }),
      function (req, res, next) {
        res.locals.apiCaller = { name: PERSON, kind: 'person',
                                 realm: 'default', scopes: [] };
        realms.run(realms.get(realms.currentId()), function () {
          Promise.resolve(language.handler(req, res, next)).catch(next);
        });
      });
    const ownServer = http.createServer(own);
    await new Promise(function (r) { ownServer.listen(0, '127.0.0.1', r); });
    const spoken = await fetch('http://127.0.0.1:' +
      ownServer.address().port +
      '/admin-api/console/language?catalogs=files', { method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ lang: 'ar' }) });
    const answer = await spoken.text();
    ownServer.close();
    note(spoken.status === HttpStatus.OK && JSON.parse(answer).ok === true &&
         Buffer.byteLength(answer) < BUDGET,
         'A3. choosing Arabic answers no more than the budget',
         spoken.status + ' ' + Buffer.byteLength(answer) + ' ' +
         answer.slice(0, 200));

    // --- B. the portal ----------------------------------------------------
    const person = await signin.signInToThePortal(
      'http://127.0.0.1:' + port, PERSON, null, { password: PASSWORD });
    const portal = ['/account-api/me'].concat(
      signin.portalBundle().PAGES.filter(function (page) {
        return (page.access || 'person') === 'person';
      }).map(function (page) { return page.operation; }));
    const large = [];
    const unanswered = [];
    for (const target of portal) {
      // One agent is named. Without the id the operation is incomplete,
      // and a person who is not a supervisor is refused.
      const asked = target === '/account-api/agent-supervision/agent'
        ? target + '?id=none' : target;
      // Decoded, which is what is sent: this API compresses nothing.
      const r = await person.api('GET', asked);
      const bytes = Buffer.byteLength(r.text || '');
      // 403 is an answer too: a page for sponsors, asked by nobody's sponsor.
      if (r.status !== HttpStatus.OK &&
          r.status !== HttpStatus.FORBIDDEN) {
        unanswered.push(asked + ' ' + r.status);
      }
      if (bytes > BUDGET) {
        large.push(target + ' ' + bytes);
      }
    }
    note(portal.length > 20 && !unanswered.length,
         'B. the portal\'s requests were answered', unanswered.join('; '));
    note(!large.length, 'B. no answer the portal asks for is over ' +
         BUDGET + ' bytes', large.join('; '));

    server.close();
    config.clearOverride('adminApi.authRequired');
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child ran to the end', (e && e.stack) || e);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(1);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'pagesizes-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = await new Promise(function (resolve) {
    childProcess.execFile(process.execPath,
      ['-e', 'const HttpStatus = require(' +
        JSON.stringify(require('path').join(__dirname, '..',
          'common', 'http_status')) +
        ');\n(' + childMain.toString() + ')()'], {
        env: Object.assign(clean, { LOG_LEVEL: 'fatal',
                                    STS_LOG_LEVEL: 'fatal',
                                    PS_ROOT: ROOT, PS_OUT: out }),
        encoding: 'utf8', timeout: 240000, cwd: ROOT,
        maxBuffer: 16 * 1024 * 1024
      }, function (err, stdout, stderr) {
        if (err) {
          log.debug("Caught in run(): " + ((err && err.message) || err));
        }
        resolve({ stderr: stderr || '' });
      });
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
    // Already gone, or never written; the check below says which.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  t.check(Array.isArray(findings) && findings.length > 0,
          'the child process wrote its findings',
          (result.stderr || '').slice(-600));
  (findings || []).forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'page answer sizes',
  describe: 'no answer the console or the portal asks for is over 1.5 MB as ' +
            'it is sent (#3398), in English and in Arabic',
  run: run
};
