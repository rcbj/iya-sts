// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/spnego_outside_principal.js
// ===========================================================================
// WHO A TRUSTED KERBEROS REALM'S PRINCIPAL IS AT `/authn/spnego`.
//
// `bob@PARTNER.COM` over a cross-realm ticket is not this realm's `bob`. In
// product the door starts a session for nobody but the person whose name is
// that whole principal, and refuses the rest with STS-KRB-0282. In
// development it keeps matching the part before the '@'.
//
// In process, in a child with the whole stack over HTTP: the ticket's
// verification is replaced (`spnego_exchange.negotiate()`), because the
// question is what the door does with a principal that verified. The rest,
// the session included, is the service's own.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'spnego_outside_principal',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

/**
 * The child process: builds the stack, listens, and signs in.
 *
 * @returns {void}
 */
function childMain() {
  const ROOT_DIR = process.env.SOP_ROOT;
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const http = require('http');
  const fs = require('fs');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail) });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const authn = require(ROOT_DIR + '/authn/authn');
    const config = require(ROOT_DIR + '/common/config');
    const exchange = require(ROOT_DIR + '/kerberos/spnego_exchange');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const principals = require(ROOT_DIR + '/kerberos/krb5_principals');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;

    // The person signed in by a ticket for `client`, or '' for none.
    const signIn = async function (client) {
      exchange.negotiate = async function () {
        return { ok: true, code: 'accepted', status: HttpStatus.OK,
                 client: client, ticketFlags: ['pre-authent'],
                 authIndicators: [], checks: [] };
      };
      const r = await new Promise(function (resolve, reject) {
        http.get({ port: port, host: '127.0.0.1', agent: false,
                   path: '/authn/spnego' }, function (res) {
          res.resume();
          res.on('end', function () {
            resolve(res);
          });
        }).on('error', reject);
      });
      const cookies = (r.headers['set-cookie'] || []).map(function (one) {
        return one.split(';')[0];
      }).join('; ');
      const session = authn.sessionOf({ headers: { cookie: cookies },
                                        query: {}, socket: {} }, true);
      return { status: r.statusCode,
               who: session && session.authenticated !== false
                 ? String(session.user.username) : '' };
    };

    const LOCAL = '@' + principals.REALM;
    const OTHER = '@SOP.PARTNER.EXAMPLE';
    ldap.createUser('sop-bob', { invent: false });
    ldap.createUser('sop-ann' + OTHER, { invent: false });
    config.setOverride('global.mode', 'product');
    let r = await signIn('sop-bob' + LOCAL);
    note(r.who === 'sop-bob' && r.status === HttpStatus.OK,
         'product: this realm\'s own principal is ' +
         'signed in as the person', JSON.stringify(r));
    r = await signIn('sop-bob' + OTHER);
    note(!r.who && r.status === HttpStatus.FORBIDDEN, 'product: a trusted realm\'s ' +
         'principal of the same name is refused, and nobody is signed in',
         JSON.stringify(r));
    r = await signIn('sop-ann' + OTHER);
    note(r.who === 'sop-ann' + OTHER, 'product: a person who is called by ' +
         'the whole principal is signed in', JSON.stringify(r));
    config.clearOverride('global.mode');
    r = await signIn('sop-bob' + OTHER);
    note(r.who === 'sop-bob', 'development: the part before the @ is still ' +
         'enough', JSON.stringify(r));
    fs.writeFileSync(process.env.SOP_OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the probe ran', (e && e.stack) || e);
    fs.writeFileSync(process.env.SOP_OUT, JSON.stringify(findings));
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
  const out = path.join(os.tmpdir(), 'sop-' + process.pid + '-' +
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
                                  SOP_ROOT: ROOT, SOP_OUT: out }),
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
  name: 'spnego_outside_principal',
  describe: 'a trusted Kerberos realm\'s bob@PARTNER is not this realm\'s ' +
            'bob at the ticket sign-in, in product',
  run: run
};
