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
//   A2. `GET /admin-api/config` is whole for an API client, and its index is
//      the same answer with fewer members in a row.
//   B. THE PORTAL: `/account-api/me` and every signed-in page's operation.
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
        answered += r.status === 200 ? 1 : 0;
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
      // Decoded, which is what is sent: this API compresses nothing.
      const r = await person.api('GET', target);
      const bytes = Buffer.byteLength(r.text || '');
      if (r.status !== 200) {
        unanswered.push(target + ' ' + r.status);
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
