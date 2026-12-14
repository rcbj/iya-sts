// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/spa_file_paths.js
// ===========================================================================
// A FILE THAT IS NOT THERE IS A 404, NOT THE SHELL (2026-11-30, ASVS 5.0.0
// 14.2.5). The console, the portal and the reports application answer their
// one document for every path under them, so that a route the browser draws
// loads; a path that names a file (`/portal/x.js`) answered the HTML shell
// too, which is the "different, valid file" a web cache deception attack
// relies on. Asked over HTTP against the whole stack, in a child process as
// `branding_surfaces.js` is:
//
//   1. a route still draws the shell (200, no-store);
//   2. a file-like path the surface does not serve is Express's own 404;
//   3. a real file under the surface (the console's script) still answers;
//   4. `ShellDocument.isFilePath()` says which is which.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'spa_file_paths',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

/**
 * The child process: builds the stack, listens, and asks.
 *
 * @returns {void}
 */
function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.SF_ROOT;
  const OUT = process.env.SF_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function call(port, urlPath) {
    return new Promise(function (resolve, reject) {
      const req = http.request({ host: '127.0.0.1', port: port,
                                 path: urlPath, method: 'GET',
                                 headers: { accept: 'text/html' } },
      function (res) {
        const chunks = [];
        res.on('data', function (d) {
          chunks.push(d);
        });
        res.on('end', function () {
          resolve({ status: res.statusCode, headers: res.headers,
                    text: Buffer.concat(chunks).toString('utf8') });
        });
      });
      req.on('error', reject);
      req.end();
    });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const ShellDocument = require(ROOT_DIR + '/common/shell_document');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;

    // --- 4. the predicate ---------------------------------------------------
    note(ShellDocument.isFilePath('/portal/x.js') &&
         ShellDocument.isFilePath('/admin/a/b.css') &&
         ShellDocument.isFilePath('/report/z.json'),
         '4a. a last segment with an extension is a file path');
    note(!ShellDocument.isFilePath('/portal/devices') &&
         !ShellDocument.isFilePath('/admin') &&
         !ShellDocument.isFilePath('/admin/users/') &&
         !ShellDocument.isFilePath('/portal/a.b/devices'),
         '4b. a route, a bare surface, a trailing slash and a dot in an ' +
         'earlier segment are not');

    const surfaces = [
      { name: 'console', route: '/admin/users', file: '/admin/nope.js' },
      { name: 'portal', route: '/portal/devices', file: '/portal/nope.js' },
      { name: 'reports', route: '/report/definitions',
        file: '/report/nope.css' }
    ];
    for (const s of surfaces) {
      // --- 1. a route draws the shell ---------------------------------------
      let r = await call(port, s.route);
      note(r.status === HttpStatus.OK && /<script/i.test(r.text) &&
           /no-store/.test(String(r.headers['cache-control'] || '')),
           '1. the ' + s.name + ' still draws its shell at ' + s.route,
           r.status + ' ' + r.headers['cache-control']);
      // --- 2. a file it does not serve is a 404 ------------------------------
      r = await call(port, s.file);
      // Express's own 404 is a small HTML page too ("Cannot GET"); the
      // shell is the document that loads the surface's script.
      note(r.status === HttpStatus.NOT_FOUND && !/<script/i.test(r.text),
           '2. ' + s.file + ' is a 404, not the ' + s.name + '\'s shell',
           r.status + ' ' + r.text.slice(0, 120));
      note(/Cannot GET/.test(r.text),
           '2. and the 404 is Express\'s own body', r.text.slice(0, 120));
    }

    // --- 3. a real file under a surface still answers ----------------------
    const js = await call(port, '/admin/console.js');
    note(js.status === HttpStatus.OK && /javascript/.test(
           String(js.headers['content-type'] || '')),
         '3. the console\'s own script still answers',
         js.status + ' ' + js.headers['content-type']);

    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

/**
 * Runs the child and reports its findings.
 *
 * @param {object} t - the runner's assertion helper
 * @returns {Promise<void>} when done
 */
async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'sf-' + process.pid + '-' + Date.now() +
                        '.json');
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
                                  SF_ROOT: ROOT, SF_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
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
  name: 'spa_file_paths',
  describe: 'the console, portal and reports answer a file-like path they ' +
            'do not serve with a 404, never their shell (ASVS 5.0.0 14.2.5)',
  run: run
};
