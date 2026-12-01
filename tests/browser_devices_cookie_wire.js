// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/browser_devices_cookie_wire.js
// ===========================================================================
// A REMEMBERED BROWSER IS RECOGNISED WHERE THE COOKIE WIRE PREFIXES COOKIES
// (#2402, 2026-12-01).
//
// `common/browser_devices.ts` named its cookie `__Host-sts_browser` itself
// over TLS and looked for that exact name. In product `common/cookie_wire.ts`
// renames every inbound `__Host-sts_*` to its inside name before anything
// reads the header, so the reader never found it: every sign-in from a
// remembered browser was a new device, and a copied cookie was never caught.
// The module now writes and reads the inside name and the wire prefixes it.
//
// The whole stack in a child, product mode and `global.https` on, with every
// cookie line put through the wire's own two halves (`wrapLine()` on the way
// out, `unwrapHeader()` on the way in) exactly as the middleware does on a
// TLS socket:
//
//   A. "Remember this browser" sets a cookie the browser receives as
//      `__Host-sts_browser`, and the next request — unwrapped — is
//      RECOGNISED as that device (it was not before #2402).
//   B. the reissue after a sign-in is generation 2; presenting the saved
//      generation 1 again is a COPY: `replayed`, and the device compromised.
//   C. a browser holding a cookie written before #2402 (`__Host-sts_browser`
//      on the wire, the same name) is recognised with nothing migrated.
//   D. an unprefixed `sts_browser` a page planted is not believed in product.
//   E. development over TLS (the wire does not translate): a cookie under the
//      earlier name is still read, the inside name wins over it, and a clear
//      clears both names.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'browser_devices_cookie_wire',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

/**
 * The child process: builds the stack and drives the cookie through the wire.
 *
 * @returns {void}
 */
function childMain() {
  const ROOT_DIR = process.env.BDW_ROOT;
  const OUT = process.env.BDW_OUT;
  const fs = require('fs');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const config = require(ROOT_DIR + '/common/config');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const devices = require(ROOT_DIR + '/common/devices');
    const wire = require(ROOT_DIR + '/common/cookie_wire');
    const bd = require(ROOT_DIR + '/common/browser_devices');
    const UA = 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 ' +
               'Firefox/140.0';

    // A response that keeps its Set-Cookie lines, as express's does.
    const response = function () {
      const lines = [];
      return {
        lines: lines,
        append: function (name, line) {
          lines.push(String(line));
        }
      };
    };
    // What a browser holds after a response: the WIRE form of each line.
    const receive = function (jar, res, wrap) {
      res.lines.forEach(function (line) {
        const sent = wrap ? wire.wrapLine(line) : line;
        const at = sent.indexOf('=');
        const name = sent.slice(0, at);
        const value = sent.slice(at + 1).split(';')[0];
        if (/Max-Age=0(;|$)/.test(sent)) {
          delete jar[name];
        } else {
          jar[name] = value;
        }
      });
      return jar;
    };
    // A request from that browser, as the reader sees it.
    const request = function (jar, unwrap) {
      const header = Object.keys(jar).map(function (k) {
        return k + '=' + jar[k];
      }).join('; ');
      return { headers: { 'user-agent': UA,
        cookie: unwrap ? wire.unwrapHeader(header, false) : header } };
    };

    // The people are made in development: product's attribute policy
    // would refuse an entry with nothing but a name.
    ['bdw-alice', 'bdw-carol', 'bdw-dan'].forEach(function (name) {
      ldap.createUser(name, { invent: false });
    });
    // `global.https` is restart-only, so the child is started with
    // STS_HTTPS=true (below). A copy is a copy at once: no grace for two
    // tabs signing in together.
    note(config.value('global.https') === true,
         'precondition: the main port is TLS (global.https)');
    config.setOverride('devices.browserReissueGraceSeconds', 0);
    config.setOverride('global.mode', 'product');
    try {
      // --- A. remembered, then recognised ---------------------------------
      const jar = {};
      const res1 = response();
      const made = bd.remember(request(jar, true), res1, 'bdw-alice', true);
      receive(jar, res1, true);
      note(made.ok && made.acted === 'remembered',
           'A1. "Remember this browser" registers a device',
           JSON.stringify(made));
      note(Object.keys(jar).join(',') === '__Host-sts_browser' &&
           res1.lines[0].indexOf('sts_browser=') === 0,
           'A2. it is written under the inside name and the browser holds ' +
           '__Host-sts_browser', JSON.stringify(Object.keys(jar)) + ' ' +
           res1.lines[0].slice(0, 20));
      const gen1 = jar['__Host-sts_browser'];
      const seen = bd.recognize(request(jar, true), 'bdw-alice');
      note(seen && seen.device && seen.device.id === made.device &&
           seen.flags && !seen.flags.replayed,
           'A3. THE NEXT REQUEST, UNWRAPPED BY THE WIRE, IS RECOGNISED AS ' +
           'THAT DEVICE', JSON.stringify(seen && seen.flags));

      // --- B. reissued, and a copy caught -------------------------------
      const res2 = response();
      const again = bd.afterSignIn(request(jar, true), res2, {
        username: 'bdw-alice', secondFactor: true,
        recognized: { via: 'browser-cookie', id: seen.device.id,
                      status: seen.device.status, browserToken: seen.flags } });
      receive(jar, res2, true);
      note(again.acted === 'reissued' && jar['__Host-sts_browser'] &&
           jar['__Host-sts_browser'] !== gen1,
           'B1. a sign-in reissues the cookie (generation 2)',
           JSON.stringify(again));
      const copy = { '__Host-sts_browser': gen1 };
      const caught = bd.recognize(request(copy, true), 'bdw-alice');
      note(caught && caught.flags && caught.flags.replayed,
           'B2. THE COPIED GENERATION 1 IS DETECTED AS A REPLAY',
           JSON.stringify(caught && caught.flags));
      note((devices.byId(made.device) || {}).status === 'compromised',
           'B3. and the device is marked compromised',
           (devices.byId(made.device) || {}).status);

      // --- C. a cookie written before #2402 --------------------------------
      const cjar = {};
      const res3 = response();
      const cmade = bd.remember(request(cjar, true), res3, 'bdw-carol', true);
      receive(cjar, res3, true);
      // The earlier code wrote `__Host-sts_browser=...` and the wire left
      // it alone: the browser holds exactly that name, which is what it
      // holds now. Rebuilt by hand, as the earlier writer wrote it.
      const before = { '__Host-sts_browser': cjar['__Host-sts_browser'] };
      const cseen = bd.recognize(request(before, true), 'bdw-carol');
      note(cmade.ok && cseen && cseen.device &&
           cseen.device.id === cmade.device && !cseen.flags.replayed,
           'C1. a browser holding the cookie under its earlier name is ' +
           'recognised in product', JSON.stringify(cseen && cseen.flags));

      // --- D. a planted unprefixed cookie ----------------------------------
      const planted = { 'sts_browser': cjar['__Host-sts_browser'] };
      note(bd.recognize(request(planted, true), 'bdw-carol') === null,
           'D1. an unprefixed sts_browser is dropped by the wire in ' +
           'product and recognises nothing');
    } finally {
      config.clearOverride('global.mode');
    }

    // --- E. development over TLS: no translation -------------------------
    try {
      const djar = {};
      const res4 = response();
      const dmade = bd.remember(request(djar, false), res4, 'bdw-dan', true);
      receive(djar, res4, false);
      note(Object.keys(djar).join(',') === 'sts_browser',
           'E1. development writes the inside name', Object.keys(djar));
      const earlier = { '__Host-sts_browser': djar.sts_browser };
      const dseen = bd.recognize(request(earlier, false), 'bdw-dan');
      note(dmade.ok && dseen && dseen.device &&
           dseen.device.id === dmade.device,
           'E2. A COOKIE UNDER THE EARLIER NAME IS STILL READ where the ' +
           'wire does not translate', JSON.stringify(dseen && dseen.flags));
      const both = { '__Host-sts_browser': 'x'.repeat(40),
                     sts_browser: djar.sts_browser };
      note(bd.presented(request(both, false)) === djar.sts_browser,
           'E3. the inside name wins over the earlier one');
      const res5 = response();
      bd.clear(res5);
      const cleared = receive(Object.assign({}, both), res5, false);
      note(Object.keys(cleared).length === 0,
           'E4. a clear clears both names', JSON.stringify(res5.lines));
    } finally {
      config.clearOverride('devices.browserReissueGraceSeconds');
    }

    fs.writeFileSync(OUT, JSON.stringify(findings));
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
  const out = path.join(os.tmpdir(), 'bdw-' + process.pid + '-' +
                        Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  STS_HTTPS: 'true',
                                  BDW_ROOT: ROOT, BDW_OUT: out }),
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
  name: 'browser_devices_cookie_wire',
  describe: 'a remembered browser is recognised where the cookie wire ' +
            'prefixes cookies, and a copied cookie is caught',
  run: run
};
