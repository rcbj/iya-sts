// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: conditional_access_doors.js
//
// ===========================================================================
// CONDITIONAL ACCESS AT THE REAL DOORS (#1396).
//
// `conditional_access.js` decides contexts it builds itself. This one drives
// the real handlers over HTTP, so what is decided is the context the
// issuance gate builds from what the service holds (`ca_facts.ts`): the
// address of the request, the person's directory groups, the risk the gate
// assessed. A policy the unit test passes could still never match at a door
// that does not supply its fact, which is what the review found.
//
//   A  the sign-in door (`/oauth2/authorize` then `/authn`): a policy
//      assigned to a directory group refuses a member and not a person
//      outside it — the groups come from the directory, not the request
//   B  FAIL CLOSED: a policy on the country, which a request from a
//      loopback address does not have, refuses (STS-CA-0007) rather than
//      letting the sign-in through
//   C  a policy on the network: the address is the request's, so a policy
//      denying everything outside 127.0.0.0/8 lets a loopback sign-in through
//      and one denying everything inside it refuses
//   D  the token endpoint: a client-credentials grant refused by a policy
//      assigned to the client, and a token cap shortening `expires_in`
//   E  the refusal's code is RECORDED (the audit row) and never SENT
//   F  THE NETWORK IS THE PERSON'S, NOT THE CALLER'S (#1396 re-review):
//      under "deny outside office=10.0.0.0/8", a person who signed in from
//      10.x has the code redeemed and the token refreshed by a relying
//      party calling from elsewhere, and both are issued; a person signing
//      in from outside is refused. The two browsers' addresses stand in
//      for what a trusted proxy would say, by `client_address`'s answer
//      for their User-Agents; the relying party's is its real socket.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'conditional_access_doors',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.CAD_ROOT;
  const urls = require(ROOT + '/tests/protocol/url_match.js');
  const OUT = process.env.CAD_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function browser(port, userAgent) {
    const jar = {};
    const go = function (method, urlPath, opts) {
      const o = opts || {};
      return new Promise(function (resolve) {
        const body = o.form ? new URLSearchParams(o.form).toString() : '';
        const headers = Object.assign({ 'user-agent': userAgent },
                                      o.headers || {});
        if (!o.noCookies && Object.keys(jar).length) {
          headers.cookie = Object.keys(jar).map(function (k) {
            return k + '=' + jar[k];
          }).join('; ');
        }
        if (method !== 'GET') {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({ host: '127.0.0.1', port: port,
                                   path: String(urlPath).replace(
                                     /^https?:\/\/[^/]+/, ''),
                                   method: method, headers: headers },
                                 function (res) {
          let text = '';
          (res.headers['set-cookie'] || []).forEach(function (line) {
            const pair = line.split(';')[0];
            const eq = pair.indexOf('=');
            jar[pair.slice(0, eq)] = pair.slice(eq + 1);
          });
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            let parsed = null;
            try {
              parsed = JSON.parse(text);
            } catch (e) {
              parsed = { parseError: e.message };
            }
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text, json: parsed });
          });
        });
        req.end(body);
      });
    };
    return { go: go, jar: jar };
  }
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    const applications = require(ROOT + '/common/applications');
    const config = require(ROOT + '/common/config');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const ca = require(ROOT + '/conditional-access/ca_service');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;

    config.setOverride('oauth2.consentRequired', false);
    config.setOverride('conditionalAccess.enabled', true);

    const SECRET = 'ca-doors-secret-0123456789abcdef0123';
    const REDIRECT = 'https://rp.ca-doors.example/cb';
    const CLIENT = 'cad-client';
    const MACHINE = 'cad-machine';
    applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
                oauthRedirectUri: [REDIRECT],
                oauthGrantType: ['authorization_code', 'refresh_token'],
                oauthAllowedScope: ['openid', 'offline_access'],
                oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
    applications.createApplication({ identifier: MACHINE,
      protocols: ['oauth2'],
      fields: { oauthClientId: MACHINE, oauthClientSecret: SECRET,
                oauthGrantType: ['client_credentials'],
                oauthAllowedScope: ['read'],
                oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
    const BOB = 'cad-bob';
    const EVE = 'cad-eve';
    ldap.createUser(BOB, { invent: false });
    ldap.createUser(EVE, { invent: false });
    ldap.createGroup('cad-staff');
    ldap.addGroupMember('cad-staff', BOB);
    const UA = 'ca-doors-probe/1.0';

    const seen = [];
    const realAudit = audit.audit;
    audit.audit = function (event) {
      seen.push(event);
      return realAudit.apply(this, arguments);
    };
    const recorded = function (code, subject) {
      return seen.some(function (event) {
        return event && event.errorCode === code &&
          (!subject || event.subject === subject);
      });
    };

    // One sign-in from a fresh browser: authorize, the sign-in screen,
    // then the hops back. Answers whether a code reached the client.
    const signIn = async function (username, agent, scope) {
      const ua = agent || UA;
      const b = browser(port, ua);
      const start = await b.go('GET', '/oauth2/authorize?' +
        new URLSearchParams({ client_id: CLIENT, response_type: 'code',
          redirect_uri: REDIRECT, scope: scope || 'openid', state: 's',
          nonce: 'n-' + Date.now() }).toString());
      const screenAt = String(start.headers.location || '');
      const after = await authnScreen.submit({ port: port, jar: b.jar,
        userAgent: ua, at: screenAt,
        fields: { action: 'login', username: username,
                  password: 'anything' } });
      let finished = after;
      const hops = [after.status + ' ' + String(after.headers &&
                                                after.headers.location || '')];
      for (let i = 0; i < 4 &&
           finished.status >= HttpStatus.MULTIPLE_CHOICES &&
           finished.status < HttpStatus.BAD_REQUEST &&
           !urls.isAt(String(finished.headers.location || ''), REDIRECT);
           i++) {
        finished = await b.go('GET', String(finished.headers.location));
        hops.push(finished.status + ' ' +
                  String(finished.headers.location || ''));
      }
      const back = String((finished.headers &&
                           finished.headers.location) || '');
      return { code: urls.isAt(back, REDIRECT) && /[?&]code=/.test(back),
               location: back,
               body: String(after.text || '') + String(finished.text || ''),
               hops: hops.join(' -> ') };
    };
    const machineToken = function () {
      return browser(port, UA).go('POST', '/oauth2/token', {
        noCookies: true,
        headers: { authorization: 'Basic ' +
          Buffer.from(MACHINE + ':' + SECRET).toString('base64') },
        form: { grant_type: 'client_credentials', scope: 'read' } });
    };
    const policy = function (doc) {
      ca.reset();
      const saved = ca.save(doc, 'cad-admin');
      if (!saved.ok) {
        note(false, 'the policy ' + doc.id + ' saved',
             JSON.stringify(saved.errors));
      }
      return saved;
    };

    // Precondition.
    ca.reset();
    let bob = await signIn(BOB);
    note(bob.code, 'precondition: with no policy bob signs in', bob.hops);

    // A.
    policy({ id: 'staff', name: 'staff',
             assignments: { groups: ['cad-staff'] },
             actions: [{ type: 'deny' }] });
    bob = await signIn(BOB);
    note(!bob.code, 'A1. a policy assigned to a directory group refuses a ' +
         'member at the sign-in door', bob.hops);
    note(recorded('STS-CA-0003', BOB),
         'A2. and the refusal is recorded as conditional access\'s ' +
         '(STS-CA-0003)');
    let eve = await signIn(EVE);
    note(eve.code, 'A3. a person outside the group is not refused',
         eve.hops);

    // B.
    seen.length = 0;
    policy({ id: 'country', name: 'country',
             conditions: [{ type: 'network.country', op: 'in',
                            values: ['ZZ'] }],
             actions: [{ type: 'deny' }] });
    eve = await signIn(EVE);
    note(!eve.code, 'B1. a policy on a fact the door does not hold (the ' +
         'country of a loopback address) refuses rather than lets through',
         eve.hops);
    note(recorded('STS-CA-0007', EVE),
         'B2. as a missing attribute (STS-CA-0007)',
         JSON.stringify(seen.filter(function (event) {
           return event && /^STS-CA-/.test(String(event.errorCode || ''));
         }).map(function (event) {
           return event.errorCode;
         })));

    // C.
    policy({ id: 'outside', name: 'outside',
             conditions: [{ type: 'network.cidr', op: 'in',
                            values: ['loopback=127.0.0.0/8'],
                            negate: true }],
             actions: [{ type: 'deny' }] });
    eve = await signIn(EVE);
    note(eve.code, 'C1. a policy denying everything outside 127.0.0.0/8 ' +
         'lets a sign-in from 127.0.0.1 through: the door supplied the ' +
         'address', eve.hops);
    policy({ id: 'inside', name: 'inside',
             conditions: [{ type: 'network.cidr', op: 'in',
                            values: ['loopback=127.0.0.0/8'] }],
             actions: [{ type: 'deny' }] });
    eve = await signIn(EVE);
    note(!eve.code, 'C2. and one denying everything inside it refuses',
         eve.hops);

    // D.
    ca.reset();
    let token = await machineToken();
    note(token.status === HttpStatus.OK && token.json &&
         token.json.access_token,
         'precondition: with no policy the client is issued a token',
         token.status + ' ' + token.text.slice(0, 200));
    const plainLifetime = token.json && token.json.expires_in;
    policy({ id: 'machine', name: 'machine',
             assignments: { applications: [MACHINE] },
             actions: [{ type: 'deny' }] });
    token = await machineToken();
    note(token.status >= HttpStatus.BAD_REQUEST &&
         !(token.json && token.json.access_token),
         'D1. a policy assigned to the client refuses its grant at the ' +
         'token endpoint', token.status + ' ' + token.text.slice(0, 200));
    note(!/STS-/.test(token.text) && !/STS-/.test(eve.body),
         'E1. no answer at either door carries an error code',
         token.text.slice(0, 200));
    policy({ id: 'short', name: 'short', effect: 'deny',
             assignments: { applications: [MACHINE] },
             actions: [{ type: 'restrict-token', maxLifetimeSeconds: 30 }] });
    token = await machineToken();
    note(token.status === HttpStatus.OK && token.json &&
         token.json.expires_in <= 30 && plainLifetime > 30,
         'D2. a token cap shortens the issued token\'s lifetime',
         plainLifetime + ' -> ' + (token.json && token.json.expires_in));

    // F.
    const OFFICE_UA = 'ca-doors-office/1.0';
    const AWAY_UA = 'ca-doors-away/1.0';
    const RP_UA = 'ca-doors-relying-party/1.0';
    const clientAddress = require(ROOT + '/common/client_address');
    const realAddress = clientAddress.clientAddressOf;
    clientAddress.clientAddressOf = function (req) {
      const agent = String((req && req.headers &&
                            req.headers['user-agent']) || '');
      if (agent === OFFICE_UA) {
        return '10.1.2.3';
      }
      if (agent === AWAY_UA) {
        return '192.0.2.7';
      }
      return realAddress.apply(this, arguments);
    };
    const rpCall = function (form) {
      return browser(port, RP_UA).go('POST', '/oauth2/token', {
        noCookies: true,
        headers: { authorization: 'Basic ' +
          Buffer.from(CLIENT + ':' + SECRET).toString('base64') },
        form: form });
    };
    policy({ id: 'office', name: 'office',
             conditions: [{ type: 'network.cidr', op: 'in',
                            values: ['office=10.0.0.0/8'], negate: true }],
             actions: [{ type: 'deny' }] });
    const office = await signIn(EVE, OFFICE_UA, 'openid offline_access');
    note(office.code, 'F1. a sign-in from the office network is let ' +
         'through', office.hops);
    let redeemed = null;
    if (office.code) {
      redeemed = await rpCall({ grant_type: 'authorization_code',
        code: new URL(office.location).searchParams.get('code'),
        redirect_uri: REDIRECT });
    }
    note(redeemed && redeemed.status === HttpStatus.OK &&
         redeemed.json.access_token,
         'F2. the relying party, calling from outside the office network, ' +
         'redeems the code: the network is the person\'s sign-in, not ' +
         'the caller', redeemed && (redeemed.status + ' ' +
                                    redeemed.text.slice(0, 200)));
    let refreshed = null;
    if (redeemed && redeemed.json && redeemed.json.refresh_token) {
      refreshed = await rpCall({ grant_type: 'refresh_token',
                                 refresh_token: redeemed.json.refresh_token });
    }
    note(refreshed && refreshed.status === HttpStatus.OK &&
         refreshed.json.access_token,
         'F3. and refreshes the token from there too',
         refreshed ? refreshed.status + ' ' + refreshed.text.slice(0, 200) :
           'no refresh token: ' + (redeemed ? redeemed.text.slice(0, 200) :
                                   ''));
    const away = await signIn(EVE, AWAY_UA, 'openid offline_access');
    note(!away.code, 'F4. a sign-in from outside the office network is ' +
         'refused', away.hops);
    clientAddress.clientAddressOf = realAddress;

    ca.reset();
    audit.audit = realAudit;
    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'ca-doors-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(path.join(__dirname, '..', 'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', CAD_ROOT: ROOT, CAD_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one. Reported below with its
    // exit status and stderr, which is where the reason is.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 16, 'every finding of the child was reported',
          String(findings.length));
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'conditional_access_doors',
  describe: 'conditional access decided at the real sign-in and token ' +
            'doors, from the facts the service holds (#1396)',
  run: run
};
