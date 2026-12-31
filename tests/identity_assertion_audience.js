// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_audience.js
//
// ===========================================================================
// AN IDENTITY ASSERTION IS ISSUED ONLY FOR AN AUTHORIZATION SERVER THE REALM
// KNOWS, BETWEEN REALMS AND UNDER ANOTHER HOST NAME TOO.
//
// Over HTTP, in one process with three realms (the default one, A and B),
// each with a person, a client and two named authorization servers: one a
// Resource Authorization Server trusting another realm's issuer, one
// trusting nobody here. A client of each realm lists servers of the others.
//
// 1. From the default realm to A, from A to the default realm and from A
//    to B, an assertion is issued only where the server it names is a
//    Resource Authorization Server trusting the issuing server. A server
//    of another realm of this process is judged by THAT realm's own
//    configuration, never taken for an outside one (STS-AGENT-0907).
//    A realm's pinned issuer is that realm's whatever its path says. At an
//    origin this service is not known by, a path that looks like one of
//    its servers' is an outside server's.
// 2. With the public base pinned, under another Host name, a server of
//    this process is still one, judged by its own configuration.
// 3. The same audience twice is two audience values, and the draft's section
//    4.3.3 makes more than one invalid_request (STS-AGENT-0901, #3682). A
//    variant spelling of a listed value is not that value (STS-AGENT-0908).
// 4. A value that is not one canonical issuer identifier cannot be listed:
//    user information, an upper-case host, an explicit default port, a dot
//    segment, a lone root slash (STS-REG-0384).
// Every other refusal is invalid_target, carries no code to the client and
// records its code.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'identity_assertion_audience',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.IAA_ROOT;
  const OUT = process.env.IAA_OUT;
  const http = require('http');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  let port = 0;
  function send(method, where, form, host) {
    return new Promise(function (resolve, reject) {
      const body = new URLSearchParams(form || {}).toString();
      const headers = { 'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'Content-Length': Buffer.byteLength(body) };
      if (host) {
        headers.Host = host;
      }
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: method, headers: headers },
      function (res) {
        let text = '';
        res.on('data', function (d) {
          text += d;
        });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json || {} });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const claimsOf = function (r) {
    return r.json.access_token ? JSON.parse(Buffer.from(
      r.json.access_token.split('.')[1], 'base64url').toString()) : {};
  };
  const brief = function (r) {
    return r.status + ' ' + r.text.slice(0, 300) + ' ' +
      JSON.stringify(claimsOf(r));
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const audit = require(ROOT_DIR + '/common/audit');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const servers = require(ROOT_DIR + '/oauth-oidc/authorization_servers');
    const chain = require(ROOT_DIR +
      '/tests/protocol/token_exchange_chain_kit.js');

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    port = server.address().port;
    const ORIGIN = 'http://127.0.0.1:' + port;
    const stamp = Date.now().toString(36);
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const TYPE = 'urn:ietf:params:oauth:token-type:';
    const READ = 'iaa.read';

    // The three realms, each with what a sign-in needs.
    // Realm C's issuer is pinned to an identifier that does not carry its
    // realm path, which every server of C then answers to.
    const PIN = ORIGIN + '/iaa-pin-' + stamp;
    const made = ['a', 'b', 'c'].map(function (one) {
      return realms.create({ id: 'iaa-' + one + '-' + stamp,
        name: 'iaa ' + one, description: 'Created by ' +
          'identity_assertion_audience.js',
        overrides: one === 'c' ? { 'oauth2.issuer': PIN } : {} });
    });
    note(made.every(function (one) {
      return one.ok === true;
    }), 'fixture: realms A, B and C', JSON.stringify(made).slice(0, 400));
    const R = { d: realms.DEFAULT_ID, a: made[0].realm.id,
                b: made[1].realm.id, c: made[2].realm.id };
    const prefixOf = function (id) {
      return id === realms.DEFAULT_ID ? '' : '/realm/' + id;
    };
    const world = {};
    for (const key of Object.keys(R)) {
      const id = R[key];
      const person = 'iaa-' + key + '-' + stamp;
      const client = 'iaa-client-' + key + '-' + stamp;
      const setUp = realms.run(id, function () {
        return [ldap.createUser(person, { invent: false, attributes: {
          cn: person, givenName: 'I', sn: 'Audience',
          mail: person + '@example.test' } }),
        applications.createApplication({ identifier: client,
          protocols: ['oauth2', 'oidc'], fields: {
            oauthClientId: [client],
            oauthClientSecret: 'secret-' + client,
            oauthTokenEndpointAuthMethod: 'client_secret_post',
            oauthRedirectUri: ['https://client.example/' + client],
            oauthAllowedScope: [READ],
            oauthGrantType: [EXCHANGE, 'refresh_token',
              'authorization_code', 'password']
          } })];
      });
      note(!!(setUp[0] && setUp[0].dn) && setUp[1].ok === true,
        'fixture: the person and the client of realm ' + key,
        JSON.stringify(setUp).slice(0, 400));
      const document = await send('GET', prefixOf(id) +
        '/.well-known/openid-configuration');
      world[key] = { id: id, person: person, client: client,
        base: ORIGIN + prefixOf(id), issuer: document.json.issuer };
    }
    // Each realm's two named servers: `trusts` trusts the issuer of the
    // realm named by `of`, and `other` trusts somebody else's only.
    const plan = { d: 'a', a: 'd', b: 'a', c: 'c' };
    for (const key of Object.keys(plan)) {
      const at = world[key];
      at.trusts = 'iaa-trusts-' + stamp;
      at.other = 'iaa-other-' + stamp;
      const results = realms.run(at.id, function () {
        return [servers.create({ id: at.trusts, label: at.trusts }),
          servers.create({ id: at.other, label: at.other }),
          servers.setMember(at.trusts, 'resource_authorization',
            { issuers: [{ issuer: world[plan[key]].issuer,
              federation: 'iaa-fed-' + stamp }] }),
          servers.setMember(at.other, 'resource_authorization',
            { issuers: [{ issuer: 'https://idp-' + stamp + '.example.net',
              federation: 'iaa-fed-' + stamp }] })];
      });
      note(results.every(function (one) {
        return one && one.ok !== false;
      }), 'fixture: the two servers of realm ' + key,
      JSON.stringify(results).slice(0, 400));
      at.trustsAs = at.issuer + '/' + at.trusts;
      at.otherAs = at.issuer + '/' + at.other;
    }
    const list = function (key, values) {
      const results = realms.run(world[key].id, function () {
        return values.map(function (one) {
          return applications.updateApplication(world[key].client,
            { mode: 'add', attribute: 'oauthIdentityAssertionAudience',
              value: one, actor: 'iaa' });
        });
      });
      note(results.every(function (one) {
        return one && one.ok !== false;
      }), 'fixture: the client of realm ' + key + ' lists ' +
        values.join(', '), JSON.stringify(results.filter(function (one) {
        return !one || one.ok === false;
      })).slice(0, 400));
    };
    list('d', [world.a.trustsAs, world.a.otherAs, world.d.otherAs]);
    list('a', [world.d.trustsAs, world.d.otherAs, world.b.trustsAs,
      world.b.otherAs]);
    const outside = 'https://as-' + stamp + '.example.org';
    // At an origin this service is not known by, a path that looks like
    // one of its servers' is an outside server's.
    const PARTNER = 'https://partner-' + stamp + '.example';
    const partnerRealm = PARTNER + prefixOf(world.a.id) + '/' + world.a.other;
    const partnerNamed = PARTNER + '/' + world.d.other;
    list('a', [outside, partnerRealm, partnerNamed]);
    list('c', [PIN]);
    // Realm B's pin, set only in step 5 and listed for A from the start.
    const LATER = ORIGIN + '/iaa-later-' + stamp;
    list('a', [LATER]);

    const refreshOf = async function (key) {
      const at = world[key];
      const redirectUri = 'https://client.example/' + at.client;
      const granted = await chain.authorizationCode(at.base,
        { clientId: at.client, redirectUri: redirectUri,
          username: at.person, password: 'x', scope: READ });
      const got = await send('POST', prefixOf(at.id) + '/oauth2/token',
        { grant_type: 'authorization_code', code: granted.code,
          code_verifier: granted.verifier, redirect_uri: redirectUri,
          client_id: at.client, client_secret: 'secret-' + at.client });
      note(!!got.json.refresh_token, 'fixture: a refresh token in realm ' +
        key, brief(got));
      return got.json.refresh_token || '';
    };
    const refresh = { d: await refreshOf('d'), a: await refreshOf('a'),
      c: await refreshOf('c') };
    const elsewhere = 'elsewhere-' + stamp + '.example.com:' + port;
    const ask = function (key, audiences, host) {
      const at = world[key];
      const form = new URLSearchParams({ grant_type: EXCHANGE,
        requested_token_type: TYPE + 'id-jag',
        subject_token: refresh[key],
        subject_token_type: TYPE + 'refresh_token', client_id: at.client,
        client_secret: 'secret-' + at.client });
      [].concat(audiences).forEach(function (one) {
        form.append('audience', one);
      });
      return send('POST', prefixOf(at.id) + '/oauth2/token', form, host);
    };
    // The audit log is per realm: the code is counted in the realm asked.
    const coded = function (code, key) {
      return realms.run(world[key].id, function () {
        return audit.list().filter(function (one) {
          return one.errorCode === code;
        }).length;
      });
    };
    const issued = async function (label, key, audiences, host) {
      const got = await ask(key, audiences, host);
      const one = [].concat(audiences)[0];
      note(got.status === HttpStatus.OK &&
        got.json.issued_token_type === TYPE + 'id-jag' &&
        claimsOf(got).aud === one &&
        claimsOf(got).iss === world[key].issuer, label, brief(got));
    };
    const refused = async function (label, key, audiences, code, host) {
      const before = coded(code, key);
      const got = await ask(key, audiences, host);
      note(got.status === HttpStatus.BAD_REQUEST &&
        got.json.error === 'invalid_target' && !got.json.access_token &&
        got.text.indexOf('STS-') < 0 && coded(code, key) === before + 1,
      label + ' (' + code + ')', brief(got) + ' coded ' +
        (coded(code, key) - before));
    };

    // --- 1. Between realms.
    await issued('1. the default realm is issued one for a server of realm ' +
      'A that trusts it', 'd', world.a.trustsAs);
    await refused('1. but not for a server of realm A that does not', 'd',
      world.a.otherAs, 'STS-AGENT-0907');
    await refused('1. nor for a server of its own that does not', 'd',
      world.d.otherAs, 'STS-AGENT-0907');
    await issued('1. realm A is issued one for a server of the default ' +
      'realm that trusts it', 'a', world.d.trustsAs);
    await refused('1. but not for a server of the default realm that does ' +
      'not', 'a', world.d.otherAs, 'STS-AGENT-0907');
    await issued('1. realm A is issued one for a server of realm B that ' +
      'trusts it', 'a', world.b.trustsAs);
    await refused('1. but not for a server of realm B that does not', 'a',
      world.b.otherAs, 'STS-AGENT-0907');
    await issued('1. and for an outside server it lists', 'a', outside);

    await issued('1. a path like a realm\'s, at an origin this service is ' +
      'not known by, is an outside server\'s', 'a', partnerRealm);
    await issued('1. and so is one like a default-realm server\'s', 'a',
      partnerNamed);
    await issued('1. a realm pinned to an issuer without its realm path is ' +
      'issued one for its own pin, which its server trusts', 'c', PIN);

    // --- 2. With the public base pinned, the Host header changes nothing:
    // a server of this process is still one, judged by its configuration.
    config.setOverride('global.publicBaseUrl', ORIGIN);
    await issued('2. with the public base pinned, under another Host name, ' +
      'a server trusting this realm is issued for', 'a', world.d.trustsAs,
    elsewhere);
    await refused('2. and one that does not trust it is still this ' +
      'service\'s, and refused', 'a', world.d.otherAs, 'STS-AGENT-0907',
    elsewhere);
    config.clearOverride('global.publicBaseUrl');

    // --- 3. One audience, spelled once.
    const twice = await ask('a', [world.d.trustsAs, world.d.trustsAs]);
    note(twice.status === HttpStatus.BAD_REQUEST && twice.json &&
      twice.json.error === 'invalid_request' && !twice.json.access_token,
    '3. the same audience twice is two values, and invalid_request',
    brief(twice));
    const variant = world.d.trustsAs.replace('http://127.0.0.1:',
      'http://127.0.0.1:0');
    await refused('3. a variant spelling of a listed value is not listed',
      'a', variant, 'STS-AGENT-0908');
    await refused('3. nor is that value with a trailing slash', 'a',
      world.d.trustsAs + '/', 'STS-AGENT-0908');
    await refused('3. nor the outside server spelled in capitals', 'a',
      outside.toUpperCase().replace('HTTPS://', 'https://'),
      'STS-AGENT-0908');

    // --- 4. What may be listed.
    const bad = ['https://user:pw@as-' + stamp + '.example.org',
      'https://AS-' + stamp + '.example.org',
      'https://as-' + stamp + '.example.org:443',
      'https://as-' + stamp + '.example.org/a/../b',
      'https://as-' + stamp + '.example.org/'];
    for (const value of bad) {
      const written = realms.run(world.b.id, function () {
        return applications.updateApplication(world.b.client,
          { mode: 'add', attribute: 'oauthIdentityAssertionAudience',
            value: value, actor: 'iaa' });
      });
      note(written && written.ok === false &&
        errorCodes.codeOf(written) === 'STS-REG-0384',
      '4. "' + value + '" cannot be listed', errorCodes.codeOf(written) +
        ' ' + JSON.stringify(written));
    }

    // --- 5. A pin set or cleared after the token endpoint has answered is
    // seen on the next request: the map of pins is kept between requests and
    // rebuilt when a realm's settings move. B's `trusts` server trusts A.
    await refused('5. before realm B is pinned to it, the value is no ' +
      'server of this service\'s', 'a', LATER, 'STS-AGENT-0907');
    const pinned = realms.setOverride(world.b.id, 'oauth2.issuer', LATER);
    note(pinned && pinned.ok !== false, 'fixture: realm B is pinned',
      JSON.stringify(pinned).slice(0, 400));
    await issued('5. once it is, the value is realm B\'s, which trusts A',
      'a', LATER);
    realms.clearOverride(world.b.id, 'oauth2.issuer');
    await refused('5. and once the pin is cleared, it is no server\'s again',
      'a', LATER, 'STS-AGENT-0907');

    ['a', 'b', 'c'].forEach(function (key) {
      if (findings.every(function (one) {
        return one.ok;
      })) {
        realms.remove(world[key].id);
      }
    });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug('Entering run().');
  const out = path.join(os.tmpdir(), 'iaa-' + process.pid + '-' +
    Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal',
        STS_LOG_LEVEL: 'fatal', IAA_ROOT: ROOT, IAA_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 30,
    'the child process reported every finding',
    'exit ' + result.status + ' ' + (findings || []).length + ' ' +
      String(result.stderr || '').slice(-800)) || findings) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'identity_assertion_audience',
  describe: 'Over HTTP, an identity assertion is issued only for an ' +
    'authorization server the realm knows, between realms and under ' +
    'another host name',
  run: run
};
