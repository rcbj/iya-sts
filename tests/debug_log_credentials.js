// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/debug_log_credentials.js
//
// ===========================================================================
// THE DEBUG CALL LOG WRITES NO CREDENTIAL IN PRODUCT (#2403, ASVS 5.0.0
// 16.2.5).
//
// The call log in `common/app.js` wrote a request's path and query through
// `audit.redactedPath()` / `redactedQuery()`, which replace the sign-in
// capabilities and nothing else, and a response's `Location` whole — so at
// debug level an authorization code, a token or an assertion in a URL was
// written. In a CHILD PROCESS (it lowers the log level and adds a stream),
// the shared app answers a request carrying `code` and `token` in its query
// and a `Referer` holding an `id_token_hint`, with a redirect whose query
// holds a `code` and whose fragment an `access_token`; every record the
// logger writes is captured.
//
//   1. PRODUCT: none of the four values is in any record, and the URLs are
//      still there with `(redacted)` in their place; an ordinary parameter
//      is kept.
//   2. DEVELOPMENT is unchanged: all four values are written.
//   3. The library: `loggedPath()` on a fragment, a mixed-case key, and a
//      capability redacted in both modes.
//   4. EVERY LINE THAT NAMES A REQUEST'S PATH (#3372): a preflight refused
//      for an origin nobody registered, to a pending sign-in, writes no id of
//      it in either mode, however the path is written; and no log line of the
//      service is built from a request's own URL.
// ===========================================================================

const path = require('path');
const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({ name: 'debug_log_credentials',
  level: process.env.LOG_LEVEL || 'info' });

const SECRETS = ['QCODE2403', 'QTOKEN2403', 'HINT2403', 'LCODE2403',
                 'LTOKEN2403'];

function childMain() {
  log.debug("Entering childMain().");
  const ROOT_DIR = process.env.DLC_ROOT;
  const http = require('http');
  (async function () {
    const config = require(ROOT_DIR + '/common/config');
    if (process.env.DLC_MODE === 'product') {
      config.setOverride('global.mode', 'product');
    }
    const helpers = require(ROOT_DIR + '/common/helpers');
    const app = require(ROOT_DIR + '/common/app');
    const audit = require(ROOT_DIR + '/common/audit');
    const records = [];
    helpers.log.addStream({ level: 'debug', type: 'raw',
      stream: { write: function (rec) {
        records.push(JSON.stringify(rec));
      } } });
    helpers.log.level('debug');
    app.get('/dlc-2403', function (req, res) {
      res.redirect('https://rp.example/cb?code=LCODE2403&state=s1' +
                   '#access_token=LTOKEN2403&token_type=Bearer');
    });
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    await new Promise(function (resolve, reject) {
      const req = http.request({ host: '127.0.0.1', port: port, agent: false,
        path: '/dlc-2403?code=QCODE2403&Token=QTOKEN2403&page=7',
        headers: { Referer: 'https://rp.example/x?id_token_hint=HINT2403' } },
      function (res) {
        res.resume();
        res.on('end', resolve);
      });
      req.on('error', reject);
      req.end();
    });
    for (const at of ['/authn-api/pending/CAP3372', '/AUTHN-API/MFA/CAP3372']) {
      await new Promise(function (resolve, reject) {
        const req = http.request({ host: '127.0.0.1', port: port, agent: false,
          method: 'OPTIONS', path: at,
          headers: { Origin: 'https://stranger.example',
                     'Access-Control-Request-Method': 'GET' } },
        function (res) {
          res.resume();
          res.on('end', resolve);
        });
        req.on('error', reject);
        req.end();
      });
    }
    // The finish listener writes the response line after the body is out.
    await new Promise(function (r) {
      setTimeout(r, 200);
    });
    server.close();
    const library = {
      fragment: audit.loggedPath('/cb#id_token=ID2403&x=1'),
      capability: audit.loggedPath('/authn/login?authn=CAP2403'),
      mixed: audit.loggedPath('/r?SAMLResponse=SR2403&RelayState=rs'),
      ykval: audit.loggedPath('/wsapi/2.0/verify?id=1&otp=OTP2403&h=H2403' +
                              '&nonce=n1'),
      grants: audit.loggedPath('/t?pre-authorized_code=P2403&tx_code=X' +
                               '&subject_token=S&device_code=D' +
                               '&code_verifier=V&logout_token=L' +
                               '&actor_token=A'),
      consent: audit.loggedPath('/oauth2/authorize?client_id=c' +
                                '&consent_answer=CA2403')
    };
    require('fs').writeFileSync(process.env.DLC_OUT,
      JSON.stringify({ log: records.join('\n'), library: library }));
    process.exit(0);
  })().catch(function (e) {
    require('fs').writeFileSync(process.env.DLC_OUT,
      JSON.stringify({ error: String(e && e.stack) }));
    process.exit(1);
  });
  log.debug("Leaving childMain(). The child runs.");
}

function inChild(modeName) {
  log.debug("Entering inChild(). " + modeName);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dlc-'));
  const file = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { DLC_CHILD: '1',
    DLC_ROOT: ROOT, DLC_MODE: modeName, DLC_OUT: file });
  delete env.CONFIG_FILE;
  const out = childProcess.spawnSync(process.execPath, [__filename],
    { env: env, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024,
      timeout: 120000 });
  try {
    log.debug("Leaving inChild().");
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    log.debug("Caught in inChild(): " + ((e && e.message) || e));
    log.debug("Leaving inChild(). No answer.");
    return { error: 'the child said: ' + String(out.stderr).slice(-2000) +
                    ' (' + e.message + ')' };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// The log lines of the two directories that carry a request between processes
// and nodes that write a request's own URL and not through `audit.js`'s redaction.
function rawUrlLines() {
  log.debug("Entering rawUrlLines().");
  const found = [];
  ['common', 'cluster'].forEach(function (dir) {
    fs.readdirSync(path.join(ROOT, dir)).filter(function (name) {
      return /\.js$/.test(name);
    }).forEach(function (name) {
      const text = fs.readFileSync(path.join(ROOT, dir, name), 'utf8');
      const calls = text.match(/\blog\.(?:info|warn|error|debug)\([^;]*;/g) ||
        [];
      calls.forEach(function (call) {
        if (/\breq\.(?:originalUrl|url|path)\b/.test(call) &&
            !/\b(?:logged|redacted)Path\(/.test(call)) {
          found.push(dir + '/' + name + ': ' + call.slice(0, 160));
        }
      });
    });
  });
  log.debug("Leaving rawUrlLines(). " + found.length);
  return found;
}

async function run(t) {
  log.debug("Entering run().");
  const raw = rawUrlLines();
  t.equal(raw.join('\n'), '', '4: no log line is built from a request\'s ' +
          'own URL');
  const product = inChild('product');
  t.equal(product.error, undefined, 'the product child ran');
  const plog = String(product.log || '');
  t.equal(/Request: GET \/dlc-2403/.test(plog), true,
          '1: the request line was written at debug');
  SECRETS.forEach(function (one) {
    t.equal(plog.indexOf(one), -1, '1: product writes no ' + one);
  });
  t.equal(/code=\(redacted\)/.test(plog), true,
          '1: the code is replaced, the URL kept');
  t.equal(/https:\/\/rp\.example\/cb\?code=\(redacted\)/.test(plog), true,
          '1: the Location is written with its code replaced');
  t.equal(/access_token=\(redacted\)/.test(plog), true,
          '1: and its fragment\'s token');
  t.equal(/pending\/\(redacted\) from https:\/\/stranger/.test(plog) &&
          plog.indexOf('CAP3372') < 0, true,
          '4: a refused preflight\'s line does not carry the id in its path');
  t.equal(/page=7/.test(plog) && /token_type=Bearer/.test(plog), true,
          '1: an ordinary parameter is kept');
  const lib = product.library || {};
  t.equal(lib.fragment, '/cb#id_token=(redacted)&x=1',
          '3: a fragment\'s id_token is replaced in product');
  t.equal(lib.mixed, '/r?SAMLResponse=(redacted)&RelayState=rs',
          '3: a key is matched without case');
  t.equal(lib.capability, '/authn/login?authn=(redacted)',
          '3: a capability is replaced in product');
  t.equal(lib.ykval, '/wsapi/2.0/verify?id=1&otp=(redacted)&h=(redacted)' +
          '&nonce=n1', '3: YK-VAL\'s otp and h are replaced in product');
  t.equal(lib.grants, '/t?pre-authorized_code=(redacted)&tx_code=(redacted)' +
          '&subject_token=(redacted)&device_code=(redacted)' +
          '&code_verifier=(redacted)&logout_token=(redacted)' +
          '&actor_token=(redacted)',
          '3: the grants\' codes, tokens and verifier are replaced');
  t.equal(lib.consent, '/oauth2/authorize?client_id=c' +
          '&consent_answer=(redacted)',
          '3: the consent screen\'s one-time answer tag is replaced');

  const dev = inChild('development');
  t.equal(dev.error, undefined, 'the development child ran');
  const dlog = String(dev.log || '');
  SECRETS.forEach(function (one) {
    t.equal(dlog.indexOf(one) >= 0, true,
            '2: development still writes ' + one);
  });
  t.equal(dlog.indexOf('CAP3372'), -1,
          '4: nor does any line in development');
  const dlib = dev.library || {};
  t.equal(dlib.fragment, '/cb#id_token=ID2403&x=1',
          '3: development keeps a fragment\'s id_token');
  t.equal(dlib.capability, '/authn/login?authn=(redacted)',
          '3: and still replaces a capability');
  log.debug("Leaving run().");
}

if (process.env.DLC_CHILD === '1') {
  childMain();
}

module.exports = {
  name: 'debug_log_credentials',
  describe: 'the debug call log writes no credential in a URL in product ' +
            '(#2403)',
  run: run
};
