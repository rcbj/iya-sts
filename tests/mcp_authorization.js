// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mcp_authorization.js
//
// ===========================================================================
// WHAT THE MODEL CONTEXT PROTOCOL'S AUTHORIZATION ASKS OF THIS SERVICE
// (2026-07-28, #3716), beyond what the tests of each RFC already hold. A
// client nobody registered is `tests/client_id_metadata.js`'s section O.
//
//   A. this service's own APIs: a challenge carries `resource_metadata`, the
//      document is at that address and its `resource` is the URL asked for,
//      in the default realm and in another; with the API's application gone,
//      neither is there; no other challenge gains the parameter;
//   B. the table of `own_resource_metadata.ts` and the listener catalogue's
//      expression name the same APIs, and each document is served where its
//      API is;
//   C. a `resource` written another way RFC 3986 calls equal is the
//      registered one, in the token too; a different path is not; one that
//      two applications registered in two spellings names neither; and an
//      application's permissions are at its address when that has no slash
//      at its end, and not at another application's;
//   D. a page on any origin can read the public documents and send a
//      preflight, only where the realm accepts clients that describe
//      themselves.
//
// In a child: it registers applications and removes a seeded one.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'mcp_authorization',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

/**
 * The child process: builds the stack, listens, and asks.
 *
 * @returns {void}
 */
function childMain() {
  const ROOT_DIR = process.env.MCP_ROOT;
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const finish = function () {
    require('fs').writeFileSync(process.env.MCP_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const applications = require(ROOT_DIR + '/common/applications');
    const hosted = require(ROOT_DIR + '/common/hosted_applications');
    const Targets = require(ROOT_DIR + '/common/registered_targets');
    const Own = require(ROOT_DIR + '/oauth-oidc/own_resource_metadata');
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const send = function (method, at, headers, body) {
      return new Promise(function (resolve, reject) {
        const req = http.request({ host: '127.0.0.1', port: port,
          method: method, path: at, agent: false, headers: headers || {} },
          function (res) {
            const chunks = [];
            res.on('data', function (c) { chunks.push(c); });
            res.on('end', function () {
              const text = Buffer.concat(chunks).toString('utf8');
              let json = {};
              try {
                json = JSON.parse(text);
              } catch (e) {
                json = { unparsed: e.message };
              }
              resolve({ status: res.statusCode, headers: res.headers,
                        text: text, json: json });
            });
          });
        req.on('error', reject);
        req.end(body || '');
      });
    };
    const made = realms.create({ id: 'mcp-r', name: 'MCP' });
    note(made && made.ok !== false, '0. a second realm', JSON.stringify(made));

    // --- A. This service's own APIs -----------------------------------------
    const pointer = function (r) {
      return (/resource_metadata="([^"]+)"/.exec(
        String(r.headers['www-authenticate'] || '')) || [])[1] || '';
    };
    for (const realm of ['', '/realm/mcp-r']) {
      for (const row of [['/admin-api', '/admin-api/realms', 'admin:read'],
        ['/account-api', '/account-api/me', 'account:manage'],
        ['/report-api', '/report-api/definitions', 'report:use']]) {
        let r = await send('GET', realm + row[1]);
        const at = pointer(r);
        note(r.status === HttpStatus.UNAUTHORIZED && at ===
             base + '/.well-known/oauth-protected-resource' + realm + row[0],
             'A1. ' + realm + row[1] + ' points at its metadata',
             r.status + ' ' + r.headers['www-authenticate']);
        r = await send('GET', at.replace(base, '') || '/none');
        const issuer = (r.json.authorization_servers || [])[0] || '';
        note(r.status === HttpStatus.OK && r.json.resource ===
             base + realm + row[0] &&
             (r.json.scopes_supported || []).indexOf(row[2]) >= 0 &&
             r.headers['cache-control'] === 'no-store',
             'A2. which describes ' + realm + row[0], r.status + r.text);
        const named = new URL(issuer || base);
        r = await send('GET', '/.well-known/oauth-authorization-server' +
                       named.pathname.replace(/\/$/, ''));
        note(r.status === HttpStatus.OK && r.json.issuer === issuer,
             'A3. and names an authorization server found at its issuer',
             issuer + ' ' + r.status + ' ' + r.json.issuer);
      }
    }
    // One value with several challenges: the pointer goes on each Bearer
    // and DPoP challenge, after its own parameters, and nowhere else.
    const AT = 'https://sts.test/.well-known/oauth-protected-resource/x';
    const P = 'resource_metadata="' + AT + '"';
    const pointed = [
      ['DPoP algs="ES256 PS256", Bearer',
       'DPoP algs="ES256 PS256", ' + P + ', Bearer ' + P],
      ['Bearer error="invalid_token", error_description="a, b", ' +
       'Basic realm="r"',
       'Bearer error="invalid_token", error_description="a, b", ' + P +
       ', Basic realm="r"'],
      ['Basic realm="r", DPoP', 'Basic realm="r", DPoP ' + P],
      ['Bearer ' + P, 'Bearer ' + P],
      ['Bearer', 'Bearer ' + P],
      // The separators as written, a parameter written `name  =v`, and a
      // challenge that carries a token68.
      ['Bearer realm="a",error="b"', 'Bearer realm="a",error="b", ' + P],
      ['Bearer realm="a",  name  =v,Basic x',
       'Bearer realm="a",  name  =v, ' + P + ',Basic x'],
      ['Bearer abc==', 'Bearer abc==']
    ].map(function (row) {
      return [row[0], Own.withPointer(row[0], AT), row[1]];
    });
    note(pointed.every(function (row) { return row[1] === row[2]; }),
         'A0. a value with several challenges is pointed challenge by ' +
         'challenge', JSON.stringify(pointed.filter(function (row) {
           return row[1] !== row[2];
         })));
    let r = await send('GET', '/oauth2/userinfo');
    note(!!r.headers['www-authenticate'] && pointer(r) === '',
         'A4. UserInfo, which takes another resource, has no pointer',
         r.headers['www-authenticate']);
    r = await send('GET', '/.well-known/oauth-protected-resource/access/v1');
    note((r.status === HttpStatus.OK) === (['', 'mtls'].indexOf(String(
      config.value('authzen.callerAuthentication'))) < 0),
         'A5. the AuthZEN API has one only while it takes a token',
         r.status);
    config.setOverride('uma.enabled', 'false');
    r = await send('GET', '/.well-known/oauth-protected-resource/uma');
    note(r.status === HttpStatus.NOT_FOUND,
         'A6. and UMA only while it is on', r.status);
    config.clearOverride('uma.enabled');
    r = await send('GET',
                   '/.well-known/oauth-protected-resource/admin-api/realms');
    note(r.status === HttpStatus.NOT_FOUND && !/STS-/.test(r.text),
         'A7. a path beneath an API is no resource', r.status + r.text);
    // As a restored directory that never held it: no door removes one.
    const ends = applications.absentForReseed('sts-report-api');
    r = await send('GET', '/.well-known/oauth-protected-resource/report-api');
    const refused = await send('GET', '/report-api/definitions');
    note(!applications.get('sts-report-api') &&
         r.status === HttpStatus.NOT_FOUND && pointer(refused) === '',
         'A8. with its application removed, neither is there',
         JSON.stringify(ends) + r.status +
         refused.headers['www-authenticate']);

    // --- B. One list of them ------------------------------------------------
    const PRE = '/.well-known/oauth-protected-resource';
    ['/admin-api', '/account-api', '/report-api', '/access/v1', '/xacml/pep',
     '/uma'].forEach(function (one) {
      note(Own.apiOf(one) === one && Own.apiOf(one + '/x') === one &&
           Own.apiOf(one + 'x') === '' &&
           hosted.classify(PRE + one) === hosted.classify(one) &&
           hosted.classify(PRE + '/realm/a' + one) === hosted.classify(one),
           'B1. ' + one + '\'s document is served where it is',
           hosted.classify(PRE + one) + ' ' + hosted.classify(one));
    });
    note(hosted.classify(PRE) === 'oauth-oidc' &&
         hosted.classify(PRE + '/tools') === 'oauth-oidc',
         'B2. and every other one with the authorization server');

    // --- C. One address, written another way --------------------------------
    const REG = 'https://mcp.tools.example:8443/v1';
    const make = function (id, audience) {
      const got = applications.createApplication({ identifier: id,
        kind: 'oauth2-resource-server',
        fields: { oauthAudience: [].concat(audience) } });
      note(got && got.ok, '0. ' + id + ' is registered', JSON.stringify(got));
    };
    make('mcp-tools', REG);
    make('mcp-root', 'https://root.example/');
    make('mcp-twin-a', 'https://Twin.example/x');
    make('mcp-twin-b', 'https://twin.example:443/x');
    make('mcp-name', 'urn:example:Tools');
    [[REG, REG], ['HTTPS://MCP.Tools.Example:8443/v1', REG],
     ['https://root.example', 'https://root.example/'],
     ['https://ROOT.example:443', 'https://root.example/'],
     ['https://Twin.example/x', 'https://Twin.example/x'],
     ['https://mcp.tools.example:8443/V1', null],
     ['https://mcp.tools.example:8443/v1/', null],
     ['https://mcp.tools.example/v1', null],
     ['https://TWIN.example/x', null], ['urn:example:tools', null],
     ['https://unknown.example/x', null]].forEach(function (row) {
      const is = Targets.canonical(row[0]);
      note(is === (row[1] || row[0]), 'C1. ' + row[0] + ' names ' +
           (row[1] || 'nothing registered'), is);
    });
    const CLIENT = 'mcp-client';
    const SECRET = 'mcp-secret-0123456789abcdef0123456789';
    applications.createApplication({ identifier: CLIENT,
      kind: 'oauth2-client', fields: { oauthClientId: CLIENT,
        oauthClientSecret: SECRET, oauthGrantType: ['client_credentials'],
        oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
    const token = function (resource) {
      return send('POST', '/oauth2/token', {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: 'Basic ' + Buffer.from(CLIENT + ':' + SECRET)
          .toString('base64') }, new URLSearchParams({
        grant_type: 'client_credentials', resource: resource }).toString());
    };
    const audienceOf = function (got) {
      const jwt = String(got.json.access_token || '').split('.');
      return jwt.length === 3 ? JSON.stringify([].concat(JSON.parse(
        Buffer.from(jwt[1], 'base64url').toString('utf8')).aud)) : '';
    };
    r = await token('HTTPS://MCP.TOOLS.example:8443/v1');
    note(audienceOf(r) === JSON.stringify([REG]),
         'C2. the token carries the registered spelling', r.text);
    r = await token('https://mcp.tools.example:8443/v1/');
    const other = audienceOf(r);
    note(other.indexOf(JSON.stringify(REG)) < 0,
         'C3. and another path is not turned into it', r.text);

    // An address with no slash at its end, whose permissions hang off it.
    const owner = function (id, audience, base) {
      const got = applications.createApplication({ identifier: id,
        kind: 'oauth2-resource-server', fields: { oauthAudience: [audience],
          oauthPermissionBaseUri: base, oauthPermission: ['read'] } });
      note(got && got.ok, '0. ' + id + ' is registered', JSON.stringify(got));
    };
    owner('mcp-own', 'https://own.example/mcp', 'https://own.example/mcp');
    make('mcp-split', 'https://split.example/mcp');
    owner('mcp-under', 'https://under.example/', 'https://split.example/mcp');
    const Server = require(ROOT_DIR + '/oauth-oidc/oauth2').OAuth2Server;
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const as = new Server(Server.defaultDeps());
    const planned = function (scope, resource) {
      return as.accessTokenPlan(base, scope, CLIENT, [resource], null, null);
    };
    let plan = planned('https://own.example/mcp/read',
                       'https://own.example/mcp');
    note(!plan.refusal && plan.scope === 'read' &&
         JSON.stringify(plan.audiences) === '["https://own.example/mcp"]',
         'C4. a permission is at the address it is defined on, which has no ' +
         'slash at its end', JSON.stringify(plan));
    plan = planned('https://split.example/mcp/read',
                   'https://split.example/mcp');
    note(errorCodes.codeOf(plan.refusal) === 'STS-OAUTH-0245',
         'C5. and not at that address when another application has it',
         JSON.stringify(plan));

    // --- D. A page on any origin --------------------------------------------
    const PAGE = 'https://any-page.example';
    const acao = async function (method, at) {
      const got = await send(method, at, Object.assign({ origin: PAGE },
        method === 'OPTIONS' ? { 'access-control-request-method': 'POST' }
          : {}));
      note(!got.headers['access-control-allow-credentials'],
           'D0. never with credentials: ' + at);
      return got.headers['access-control-allow-origin'] === PAGE;
    };
    const PUBLIC = ['/.well-known/oauth-authorization-server',
      '/.well-known/openid-configuration', '/oauth2/jwks',
      '/.well-known/oauth-protected-resource/admin-api'];
    const PREFLIGHT = ['/oauth2/token', '/oauth2/par', '/oauth2/revoke',
                       '/oauth2/userinfo'];
    for (const at of PUBLIC) {
      note(!await acao('GET', at), 'D1. off, not readable: ' + at);
    }
    for (const at of PREFLIGHT) {
      note(!await acao('OPTIONS', at), 'D2. off, no preflight: ' + at);
    }
    // On in one realm says nothing about another.
    const inRealm = realms.run(realms.get('mcp-r'), function () {
      return config.setOverride('oauth2.clientIdMetadataDocuments', 'true');
    });
    note(inRealm && inRealm.ok, '0. on in the second realm',
         JSON.stringify(inRealm));
    note(await acao('GET', '/.well-known/oauth-authorization-server' +
                    '/realm/mcp-r') &&
         await acao('GET',
                    '/realm/mcp-r/.well-known/openid-configuration') &&
         await acao('OPTIONS', '/realm/mcp-r/oauth2/token') &&
         !await acao('GET', '/.well-known/oauth-authorization-server') &&
         !await acao('OPTIONS', '/oauth2/token'),
         'D3. on in a realm, both forms of its addresses, and only its');
    config.setOverride('oauth2.clientIdMetadataDocuments', 'true');
    for (const at of PUBLIC) {
      note(await acao('GET', at), 'D4. on, readable: ' + at);
    }
    for (const at of PREFLIGHT) {
      note(await acao('OPTIONS', at), 'D5. on, preflight answered: ' + at);
    }
    note(!await acao('OPTIONS', '/oauth2/authorize') &&
         !await acao('OPTIONS', '/oauth2/introspect') &&
         !await acao('OPTIONS', '/admin-api/realms') &&
         !await acao('GET', '/oauth2/userinfo'),
         'D6. and nothing else is opened');
    server.close();
    finish();
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    finish();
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
      .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')();'], {
      cwd: ROOT, encoding: 'utf8', timeout: 180000,
      maxBuffer: 64 * 1024 * 1024,
      env: Object.assign(clean, { MCP_ROOT: ROOT, MCP_OUT: out,
        LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' }) });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // The child wrote nothing: what it printed is the finding.
    t.check(false, 'the child process reported its findings',
            String(child.stderr || child.stdout || e).slice(-3000));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'mcp-authorization',
  describe: 'Model Context Protocol authorization (2026-07-28): this ' +
            'service\'s own APIs as protected resources, one address in two ' +
            'spellings, and a browser client (#3716)',
  run: run
};
