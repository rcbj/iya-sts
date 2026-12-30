// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: id_token_default_alg.js
//
// ===========================================================================
// THE ID TOKEN'S DEFAULT SIGNING ALGORITHM IS ES384 (#3598, rcbj's decision).
// OpenID Connect Dynamic Client Registration 1.0 section 2 makes RS256 the
// default of `id_token_signed_response_alg`; this service signs ES384
// instead, and `oauth2.idTokenSigningAlg` puts RS256 back. Held in a CHILD
// PROCESS that loads the whole stack and listens on a loopback port
// (`tests/jose_kid.js`'s reason: the stack in `run.js`'s one process changes
// what later files see):
//
//   R. the row: an enum of the asymmetric JWS algorithms, ES384 by default,
//      runtime, refusing HS256 and none at the write;
//   D. a client that registered nothing gets an ES384 ID Token that verifies
//      with the P-384 key `/oauth2/jwks` publishes, from `idToken()` and from
//      the token endpoint; a client that registered RS256 keeps RS256; the
//      setting set back to RS256 restores RS256, and another value is
//      honoured; a realm's own value is its own;
//   L. a realm whose `keys.signingAlgorithms` leaves ES384 out signs RS256,
//      never refusing the ID Token;
//   M. discovery still lists RS256 and ES384, and the JWKS carries the ES384
//      key.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'id_token_default_alg',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.IDD_ROOT;
  const OUT = process.env.IDD_OUT;
  const http = require('http');
  const querystring = require('querystring');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function request(port, method, urlPath, form) {
    return new Promise(function (resolve, reject) {
      const body = form ? querystring.stringify(form) : '';
      const req = http.request({ host: '127.0.0.1', port: port,
        path: urlPath, method: method,
        headers: form ? { 'Content-Type':
                            'application/x-www-form-urlencoded',
                          'Content-Length': Buffer.byteLength(body) }
          : {} }, function (res) {
        let text = '';
        res.on('data', function (c) {
          text += c;
        });
        res.on('error', reject);
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch (e) {
            // No logger in a `node -e` child; the reason travels on the
            // result.
            json = { unreadable: e.message };
          }
          resolve({ status: res.statusCode, json: json, text: text });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  function headerOf(token) {
    return JSON.parse(Buffer.from(String(token).split('.')[0], 'base64url')
                            .toString('utf8'));
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    await require(ROOT + '/common/service_state').start();
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const helpers = require(ROOT + '/common/helpers');
    const stsCrypto = require(ROOT + '/common/crypto');
    const applications = require(ROOT + '/common/applications');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const oauth2 = require(ROOT + '/oauth-oidc/oauth2');

    // ==== R. the row =======================================================
    const row = config.SETTINGS.filter(function (one) {
      return one.key === 'oauth2.idTokenSigningAlg';
    })[0] || {};
    const values = row.enumValues || [];
    note(row.type === 'enum' && row.dflt === 'ES384' &&
         row.runtime === true && !row.perProcess &&
         row.group === 'OAuth 2.0 / OIDC' &&
         row.env === 'STS_OAUTH2_ID_TOKEN_SIGNING_ALG',
         'R1. oauth2.idTokenSigningAlg is an enum, ES384 by default, ' +
         'runtime and per realm, in the OAuth 2.0 / OIDC group',
         JSON.stringify(Object.assign({}, row, { enumValues: undefined,
                                                 description: undefined })));
    note(['RS256', 'ES384', 'PS256', 'ES256'].every(function (alg) {
      return values.indexOf(alg) >= 0;
    }) && values.indexOf('HS256') < 0 && values.indexOf('none') < 0,
         'R2. it offers RS256, ES384 and the other asymmetric algorithms, ' +
         'and neither HS256 nor none', values.join(','));
    note(/RS256/.test(String(row.description)) &&
         /OpenID Connect/.test(String(row.description)),
         'R3. its description names OpenID Connect\'s own default, RS256',
         row.description);
    note(config.checkWrite('oauth2.idTokenSigningAlg', 'HS256') &&
         config.checkWrite('oauth2.idTokenSigningAlg', 'none') &&
         !config.checkWrite('oauth2.idTokenSigningAlg', 'RS256'),
         'R4. a write of HS256 or none is refused, and RS256 accepted',
         JSON.stringify([
           config.checkWrite('oauth2.idTokenSigningAlg', 'HS256'),
           config.checkWrite('oauth2.idTokenSigningAlg', 'RS256')]));
    note(helpers.idTokenDefaultAlg() === 'ES384',
         'R5. helpers.idTokenDefaultAlg() answers ES384 with nothing set',
         helpers.idTokenDefaultAlg());

    // ==== D. the ID Token ==================================================
    const PERSON = 'idd-alice';
    ldap.createUser(PERSON, { invent: false });
    const SECRET = 'idd-secret-0123456789abcdef0123456789';
    const makeClient = function (id, extra) {
      return applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: id,
          oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthAllowedScope: ['openid'],
          oauthGrantType: ['password'],
          oauthRedirectUri: 'https://' + id + '.example/cb' }, extra || {}) });
    };
    makeClient('idd-plain');
    makeClient('idd-rs256', { oauthIdTokenSignedResponseAlg: 'RS256' });
    const base = 'https://sts.test';
    const user = helpers.userFor(PERSON);
    const mint = function (clientId) {
      return oauth2.idToken(base, { client_id: clientId, username: PERSON,
                                    user: user, scope: 'openid' });
    };

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const jwksOf = async function (prefix) {
      const r = await request(port, 'GET', (prefix || '') + '/oauth2/jwks');
      return (r.json && Array.isArray(r.json.keys)) ? r.json.keys : [];
    };
    const verifies = async function (token, prefix) {
      const header = headerOf(token);
      const jwk = (await jwksOf(prefix)).filter(function (k) {
        return k.kid === header.kid;
      })[0];
      if (!jwk) {
        return 'no key ' + header.kid + ' in the JWKS';
      }
      try {
        stsCrypto.verifyJws(String(token),
                            stsCrypto.publicKeyFromJwk(jwk),
                            { algorithms: [header.alg], rfcRsaFloor: true });
        return jwk;
      } catch (e) {
        return 'refused: ' + e.message;
      }
    };

    const plain = await mint('idd-plain');
    const plainKey = await verifies(plain);
    note(headerOf(plain).alg === 'ES384' && plainKey.kty === 'EC' &&
         plainKey.crv === 'P-384',
         'D1. a client that registered no id_token_signed_response_alg ' +
         'gets an ES384 ID Token, verified with the P-384 key in the JWKS',
         JSON.stringify([headerOf(plain), plainKey.kid || plainKey]));
    const rs = await mint('idd-rs256');
    const rsKey = await verifies(rs);
    note(headerOf(rs).alg === 'RS256' && rsKey.kty === 'RSA',
         'D2. a client that registered RS256 keeps RS256, verified with the ' +
         'RSA key', JSON.stringify([headerOf(rs), rsKey.kid || rsKey]));
    note(applications.clientConfigOf('idd-rs256')
           .id_token_signed_response_alg === 'RS256' &&
         !applications.clientConfigOf('idd-plain')
           .id_token_signed_response_alg,
         'D3. the client\'s configuration is unchanged: RS256 where it was ' +
         'set, nothing where it was not');

    const issued = await request(port, 'POST', '/oauth2/token', {
      grant_type: 'password', username: PERSON, password: 'anything',
      scope: 'openid', client_id: 'idd-plain', client_secret: SECRET });
    const fromEndpoint = issued.json && issued.json.id_token;
    const endpointKey = fromEndpoint ? await verifies(fromEndpoint) : null;
    note(issued.status === HttpStatus.OK && fromEndpoint &&
         headerOf(fromEndpoint).alg === 'ES384' &&
         endpointKey && endpointKey.crv === 'P-384',
         'D4. the token endpoint answers the same client an ES384 ID Token',
         issued.status + ' ' + (fromEndpoint
           ? JSON.stringify(headerOf(fromEndpoint)) : issued.text));

    config.setOverride('oauth2.idTokenSigningAlg', 'RS256');
    const back = await mint('idd-plain');
    const backKey = await verifies(back);
    note(helpers.idTokenDefaultAlg() === 'RS256' &&
         headerOf(back).alg === 'RS256' && backKey.kty === 'RSA',
         'D5. with the setting set back to RS256 the same client gets RS256, ' +
         'OpenID Connect\'s own default', JSON.stringify(headerOf(back)));
    config.setOverride('oauth2.idTokenSigningAlg', 'PS256');
    const ps = await mint('idd-plain');
    note(headerOf(ps).alg === 'PS256' && (await verifies(ps)).kty === 'RSA',
         'D6. and another algorithm the setting names is honoured',
         JSON.stringify(headerOf(ps)));
    config.clearOverride('oauth2.idTokenSigningAlg');
    note(headerOf(await mint('idd-plain')).alg === 'ES384',
         'D7. cleared, it is ES384 again');

    const REALM = 'iddrs';
    realms.create({ id: REALM });
    const realmToken = await realms.run(realms.get(REALM), async function () {
      config.setOverride('oauth2.idTokenSigningAlg', 'RS256');
      makeClient('idd-realm');
      return oauth2.idToken(base, { client_id: 'idd-realm',
                                    username: PERSON, user: user,
                                    scope: 'openid' });
    });
    const realmKey = await verifies(realmToken, '/realm/' + REALM);
    note(headerOf(realmToken).alg === 'RS256' && realmKey.kty === 'RSA' &&
         headerOf(await mint('idd-plain')).alg === 'ES384',
         'D8. a realm that sets RS256 signs RS256, verified with its own ' +
         'JWKS, while the default realm stays on ES384',
         JSON.stringify(headerOf(realmToken)));

    // ==== L. a list that leaves ES384 out ==================================
    config.setOverride('keys.signingAlgorithms', 'RS256,ES256');
    let listed = null;
    try {
      listed = await mint('idd-plain');
    } catch (e) {
      listed = 'refused: ' + e.message;
    }
    note(helpers.idTokenDefaultAlg() === 'RS256' && /^eyJ/.test(listed) &&
         headerOf(listed).alg === 'RS256',
         'L1. keys.signingAlgorithms without ES384: the ID Token is signed ' +
         'RS256 rather than refused', String(listed).slice(0, 120));
    config.clearOverride('keys.signingAlgorithms');

    // ==== M. metadata ======================================================
    const disc = await request(port, 'GET',
                               '/.well-known/openid-configuration');
    const supported = (disc.json &&
      disc.json.id_token_signing_alg_values_supported) || [];
    note(supported.indexOf('RS256') >= 0 && supported.indexOf('ES384') >= 0,
         'M1. id_token_signing_alg_values_supported still lists RS256, and ' +
         'ES384', JSON.stringify(supported));
    const es384 = (await jwksOf('')).filter(function (k) {
      return k.kty === 'EC' && k.crv === 'P-384' && k.use !== 'enc';
    });
    note(es384.length >= 1 && es384.every(function (k) {
      return !k.alg || k.alg === 'ES384';
    }) && !es384.some(function (k) {
      return k.d;
    }),
         'M2. the JWKS publishes the ES384 signing key, public half only',
         JSON.stringify(es384.map(function (k) {
           return k.kid + '/' + k.alg;
         })));

    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'idd-' + process.pid + '-' +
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
      JSON.stringify(path.join(ROOT, 'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', IDD_ROOT: ROOT, IDD_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // No report: the child died before writing one; reported below.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'id_token_default_alg',
  describe: 'the ID Token\'s default signing algorithm is ES384 (#3598): ' +
            'oauth2.idTokenSigningAlg, a registered RS256 kept, RS256 put ' +
            'back by the setting, a list without ES384 signing RS256, and ' +
            'discovery and the JWKS',
  run: run
};
