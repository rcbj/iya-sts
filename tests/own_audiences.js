// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/own_audiences.js
// ===========================================================================
// AN ASSERTION ANOTHER PARTY SIGNED IS ACCEPTED ONLY WHEN IT NAMES THIS
// SERVICE (2026-12-29).
//
// Every check that accepts "this service" as an assertion's audience — the
// RFC 7523 and RFC 7522 grants (the RFC 7522 Recipient too), an RFC 8693
// assertion, a client assertion at the token endpoint, PAR, introspection
// and revocation, a JWT-SVID — takes its list from `helpers.ownAudiences()`,
// which keeps an entry only where its origin is this service's own: a pinned
// base always; in development the request's base whatever its host; in
// product, with nothing pinned, a host the service names itself by
// (`tls.hostnames`, `tls.ips`, a pinned base's host) on one of its ports. A
// Host, or a trusted proxy's X-Forwarded-Host, that is not a bare
// host[:port] is refused at those doors (STS-OAUTH-1132).
//
// In a CHILD PROCESS with the whole stack on an ephemeral port, one
// application declared as an RFC 7523 issuer, an RFC 7522 issuer and a
// `private_key_jwt` client:
//
//   A. `ownAudiences()` itself, on requests it is handed;
//   B. PRODUCT, nothing pinned: each grant addressed to another host's token
//      endpoint, sent with that Host, is refused; addressed to an own name
//      (127.0.0.1 from `tls.ips`, localhost from `tls.hostnames`) it is
//      issued a token; a SAML Recipient that is another host's is refused;
//   C. a Host, and a trusted proxy's X-Forwarded-Host, that is not a bare
//      host[:port] is refused invalid_request under STS-OAUTH-1132;
//   D. a pinned global.publicBaseUrl wins whatever the Host;
//   E. a client assertion at the token endpoint, PAR and introspection, and
//      an RFC 8693 JWT assertion, follow the same rule;
//   F. DEVELOPMENT is unchanged: the request's base is its own whatever the
//      host;
//   G. no service file builds an audience list from the base by itself;
//   H. a `tls.hostnames` wildcard covers one label, a trailing dot is no
//      different name, an IPv6 address is compared canonically, a URL with
//      no port is on its scheme's default port, and a pinned base wins
//      whatever the Host carried;
//   I. PAR, revocation, device authorization and backchannel
//      authentication, RFC 7522 client authentication, RFC 8693 at the
//      token endpoint (subject and actor), OAuth 2.1's issuer-only audience,
//      IPv6, and the RFC 7522 Recipient by itself;
//   J. a partner's SAML 2.0 (unsolicited), SAML 1.1 and WS-Federation
//      response at an assertion consumer service, with no fedLocalEntityId,
//      and a signed LogoutRequest's Destination (STS-FED-0276);
//   K. the names WS-Trust answers to as an audience, and L. "this server"
//      in an actor token's audience;
//   M. where the line has them, the agents' doors: a platform's grant, a
//      workload grant's JWT-SVID audiences and a workload actor.
//
// Invented fixtures: the host names other.example, idp.pinned.example,
// iss.pinned.example, partner.example, *.own.example, dot.example and
// oa.example, and the ids prefixed oa- below.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'own_audiences',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.OA_ROOT;
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const OUT = process.env.OA_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const { EventEmitter } = require('events');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function post(port, where, form, headers) {
    return new Promise(function (resolve, reject) {
      const body = new URLSearchParams(form).toString();
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: 'POST',
        headers: Object.assign({
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body) }, headers || {}) },
      function (res) {
        let text = '';
        res.on('data', function (d) { text += d; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const b64u = function (o) {
    return Buffer.from(JSON.stringify(o)).toString('base64url');
  };
  const said = function (r) {
    return r.status + ' ' + String(r.text || '').slice(0, 300);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const audit = require(ROOT_DIR + '/common/audit');
    const stsCrypto = require(ROOT_DIR + '/common/crypto');
    const exchangeAssertions = require(ROOT_DIR +
      '/oauth-oidc/exchange_assertions');
    const signer = require(ROOT_DIR + '/tests/protocol/saml_xmldsig.js');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    // Every code marked on a response, for the doors whose refusal is a
    // page rather than an audit row.
    const marks = [];
    const mark = errorCodes.mark;
    errorCodes.mark = function (res, code) {
      marks.push(code);
      return mark.apply(this, arguments);
    };

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const OWN = '127.0.0.1:' + port;
    const NAMED = 'localhost:' + port;
    const OTHER = 'other.example:' + port;
    const PINNED = 'https://idp.pinned.example';
    const ISSUER_PIN = 'https://iss.pinned.example';
    const stamp = Date.now().toString(36);
    const JWT_ISS = 'urn:test:oa-jwt-' + stamp;
    const SAML_ISS = 'urn:test:oa-saml-' + stamp;
    const CLIENT = 'oa-client-' + stamp;
    const KNOWN = 'oa-known-' + stamp;
    const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    const SAML_BEARER = 'urn:ietf:params:oauth:grant-type:saml2-bearer';
    const CLIENT_ASSERTION =
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    const pair = nodeCrypto.generateKeyPairSync('rsa',
                                                { modulusLength: 3072 });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { kid: 'oa-' + stamp, alg: 'RS256',
                                use: 'sig' });
    const samlCert = stsCrypto.selfSignedRsaCertificate({
      commonName: 'oa saml issuer ' + stamp, bits: 3072 });

    // The bearer grants' application: a public client, as the grants need
    // no client authentication.
    applications.createApplication({ identifier: 'oa-grants-' + stamp,
      protocols: ['oauth2'],
      fields: {
        oauthClientId: 'oa-grants-' + stamp,
        oauthTokenEndpointAuthMethod: 'none',
        oauthGrantType: [JWT_BEARER, SAML_BEARER],
        oauthJwks: JSON.stringify({ keys: [jwk] }),
        oauthAssertionIssuer: JWT_ISS,
        oauthSamlAssertionIssuer: SAML_ISS,
        oauthSamlAssertionSigningCertificate: samlCert.certPem
      } });
    // The client-assertion application: private_key_jwt, the same key.
    applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2'],
      fields: {
        oauthClientId: CLIENT,
        oauthTokenEndpointAuthMethod: 'private_key_jwt',
        oauthGrantType: ['client_credentials'],
        oauthJwks: JSON.stringify({ keys: [jwk] })
      } });
    ldap.createUser(KNOWN, { invent: false });

    const signed = function (claims) {
      const head = b64u({ alg: 'RS256', typ: 'JWT', kid: jwk.kid });
      const body = b64u(claims);
      const sig = nodeCrypto.sign('sha256', Buffer.from(head + '.' + body),
                                  pair.privateKey).toString('base64url');
      return head + '.' + body + '.' + sig;
    };
    const jwtFor = function (aud) {
      const now = Math.floor(Date.now() / 1000);
      return signed({ iss: JWT_ISS, sub: KNOWN, aud: aud, iat: now,
                      exp: now + 120,
                      jti: nodeCrypto.randomBytes(12).toString('hex') });
    };
    const clientAssertionFor = function (aud) {
      const now = Math.floor(Date.now() / 1000);
      return signed({ iss: CLIENT, sub: CLIENT, aud: aud, iat: now,
                      exp: now + 120,
                      jti: nodeCrypto.randomBytes(12).toString('hex') });
    };
    const samlFor = function (aud, recipient) {
      const a = signer.buildAssertion({ issuer: SAML_ISS, subject: KNOWN,
        audience: aud, recipient: recipient || aud });
      return signer.b64u(signer.sign(a, samlCert.privateKeyPem,
                                     samlCert.certPem, {}));
    };
    const tokenAt = function (host) {
      return 'http://' + host + '/oauth2/token';
    };
    const grant = function (type, assertion, headers) {
      return post(port, '/oauth2/token', { grant_type: type,
        assertion: assertion }, headers);
    };
    const coded = function (code) {
      return audit.list().filter(function (event) {
        return event.errorCode === code;
      }).length;
    };
    const issued = function (r) {
      return r.status === HttpStatus.OK && !!(r.json && r.json.access_token);
    };
    // A request as the helper sees one.
    const fakeRequest = function (host, extra) {
      const headers = Object.assign({ host: host }, extra || {});
      const res = new EventEmitter();
      res.statusCode = HttpStatus.OK;
      return { protocol: 'http', headers: headers, res: res,
               socket: { localPort: port, remoteAddress: '127.0.0.1' },
               connection: { remoteAddress: '127.0.0.1' },
               get: function (name) {
                 return headers[String(name).toLowerCase()];
               } };
    };

    // ---- A. the helper itself -----------------------------------------
    const helperThere = typeof helpers.ownAudiences === 'function';
    note(helperThere, 'A0. common/helpers.js offers ownAudiences()',
         typeof helpers.ownAudiences);
    config.setOverride('global.mode', 'product');
    try {
      if (!helperThere) {
        throw new Error('no ownAudiences()');
      }
      const own = helpers.ownAudiences(fakeRequest(OWN),
        [tokenAt(OWN), 'http://' + OWN]);
      note(own.ok && own.audiences.length === 2,
           'A1. PRODUCT: a base on 127.0.0.1 (tls.ips) and the port it ' +
           'arrived on is kept', JSON.stringify(own));
      const named = helpers.ownAudiences(fakeRequest(NAMED),
        [tokenAt(NAMED)]);
      note(named.ok && named.audiences.length === 1,
           'A2. PRODUCT: a base on localhost (tls.hostnames) is kept',
           JSON.stringify(named));
      const other = helpers.ownAudiences(fakeRequest(OTHER),
        [tokenAt(OTHER), 'http://' + OTHER]);
      note(other.ok && other.audiences.length === 0,
           'A3. PRODUCT: a base on a host the service does not name is ' +
           'dropped', JSON.stringify(other));
      const port2 = helpers.ownAudiences(fakeRequest('localhost:1'),
        ['http://localhost:1/oauth2/token']);
      note(port2.ok && port2.audiences.length === 0,
           'A4. PRODUCT: an own name on a port that is not the service\'s ' +
           'is dropped', JSON.stringify(port2));
      const slash = helpers.ownAudiences(fakeRequest(OWN + '/elsewhere'),
        [tokenAt(OWN + '/elsewhere')]);
      note(!slash.ok && slash.errorCode === 'STS-OAUTH-1132',
           'A5. a Host carrying a path is refused STS-OAUTH-1132',
           JSON.stringify(slash));
      const user = helpers.ownAudiences(fakeRequest('x@' + OWN),
        [tokenAt('x@' + OWN)]);
      note(!user.ok && user.errorCode === 'STS-OAUTH-1132',
           'A6. a Host carrying a user part is refused STS-OAUTH-1132',
           JSON.stringify(user));
      config.setOverride('global.trustProxy', true);
      config.setOverride('global.trustedProxies', '127.0.0.1/32');
      try {
        const fwd = helpers.ownAudiences(fakeRequest(OWN,
          { 'x-forwarded-host': OWN + '/x' }), [tokenAt(OWN)]);
        note(!fwd.ok && fwd.errorCode === 'STS-OAUTH-1132',
             'A7. a trusted proxy\'s X-Forwarded-Host carrying a path is ' +
             'refused STS-OAUTH-1132', JSON.stringify(fwd));
        const proto = helpers.ownAudiences(fakeRequest(OWN,
          { 'x-forwarded-proto': 'https://other.example/a#' }),
          [tokenAt(OWN)]);
        note(!proto.ok && proto.errorCode === 'STS-OAUTH-1132',
             'A8. a trusted proxy\'s X-Forwarded-Proto that is not http or ' +
             'https is refused STS-OAUTH-1132', JSON.stringify(proto));
      } finally {
        config.clearOverride('global.trustProxy');
        config.clearOverride('global.trustedProxies');
      }
      config.setOverride('global.publicBaseUrl', PINNED);
      try {
        const pinned = helpers.ownAudiences(fakeRequest(OTHER),
          [PINNED + '/oauth2/token', tokenAt(OTHER)]);
        note(pinned.ok && pinned.audiences.length === 1 &&
             pinned.audiences[0] === PINNED + '/oauth2/token',
             'A9. PRODUCT: a pinned base is kept and the request\'s other ' +
             'host is not', JSON.stringify(pinned));
      } finally {
        config.clearOverride('global.publicBaseUrl');
      }
    } catch (e) {
      note(false, 'A. the helper\'s cases ran', e && e.message);
    } finally {
      config.clearOverride('global.mode');
    }
    config.setOverride('global.mode', 'development');
    try {
      if (!helperThere) {
        throw new Error('no ownAudiences()');
      }
      const dev = helpers.ownAudiences(fakeRequest(OTHER), [tokenAt(OTHER)]);
      note(dev.ok && dev.audiences.length === 1,
           'A10. DEVELOPMENT: the request\'s base is kept whatever its host',
           JSON.stringify(dev));
    } catch (e) {
      note(false, 'A10. the development case ran', e && e.message);
    } finally {
      config.clearOverride('global.mode');
    }

    // ---- B, C, D, E. the doors, in product --------------------------------
    config.setOverride('global.mode', 'product');
    try {
      let r = await grant(JWT_BEARER, jwtFor(tokenAt(OTHER)),
                          { Host: OTHER });
      note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
           'B1. PRODUCT, RFC 7523: an assertion addressed to another host\'s ' +
           'token endpoint, sent with that Host, is refused', said(r));
      r = await grant(JWT_BEARER, jwtFor(tokenAt(OWN)), { Host: OWN });
      note(issued(r), 'B2. PRODUCT, RFC 7523: addressed to 127.0.0.1 ' +
           '(tls.ips) it is issued a token', said(r));
      r = await grant(JWT_BEARER, jwtFor(tokenAt(NAMED)), { Host: NAMED });
      note(issued(r), 'B3. PRODUCT, RFC 7523: addressed to localhost ' +
           '(tls.hostnames) it is issued a token', said(r));
      r = await grant(SAML_BEARER, samlFor(tokenAt(OTHER)), { Host: OTHER });
      note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
           'B4. PRODUCT, RFC 7522: an assertion addressed to another host\'s ' +
           'token endpoint, sent with that Host, is refused', said(r));
      r = await grant(SAML_BEARER, samlFor(tokenAt(OWN)), { Host: OWN });
      note(issued(r), 'B5. PRODUCT, RFC 7522: addressed to an own name it ' +
           'is issued a token', said(r));
      r = await grant(SAML_BEARER, samlFor(tokenAt(OWN), tokenAt(OTHER)),
                      { Host: OWN });
      note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
           'B6. PRODUCT, RFC 7522: a Recipient that is another host\'s token ' +
           'endpoint is refused', said(r));

      const before = coded('STS-OAUTH-1132');
      r = await grant(JWT_BEARER, jwtFor(tokenAt(OWN)),
                      { Host: OWN + '/elsewhere' });
      note(r.status === HttpStatus.BAD_REQUEST && r.json &&
           r.json.error === 'invalid_request',
           'C1. PRODUCT, RFC 7523: a Host carrying a path is refused ' +
           'invalid_request', said(r));
      r = await grant(SAML_BEARER, samlFor(tokenAt(OWN)),
                      { Host: OWN + '/elsewhere' });
      note(r.status === HttpStatus.BAD_REQUEST && r.json &&
           r.json.error === 'invalid_request',
           'C2. PRODUCT, RFC 7522: a Host carrying a path is refused ' +
           'invalid_request', said(r));
      config.setOverride('global.trustProxy', true);
      config.setOverride('global.trustedProxies', '127.0.0.1/32');
      try {
        r = await grant(JWT_BEARER, jwtFor(tokenAt(OWN)),
                        { Host: OWN, 'X-Forwarded-Host': OWN + '/x' });
        note(r.status === HttpStatus.BAD_REQUEST && r.json &&
             r.json.error === 'invalid_request',
             'C3. PRODUCT: a trusted proxy\'s X-Forwarded-Host carrying a ' +
             'path is refused invalid_request', said(r));
      } finally {
        config.clearOverride('global.trustProxy');
        config.clearOverride('global.trustedProxies');
      }
      await new Promise(function (done) { setTimeout(done, 100); });
      const rows = coded('STS-OAUTH-1132') - before;
      note(rows >= 3, 'C4. each of those refusals is on the audit log ' +
           'under STS-OAUTH-1132', rows + ' new row(s)');

      config.setOverride('global.publicBaseUrl', PINNED);
      try {
        r = await grant(JWT_BEARER, jwtFor(PINNED + '/oauth2/token'),
                        { Host: OTHER });
        note(issued(r), 'D1. PRODUCT, pinned: an assertion addressed to ' +
             'the pinned base is issued a token whatever the Host', said(r));
        r = await grant(JWT_BEARER, jwtFor(tokenAt(OTHER)), { Host: OTHER });
        note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
             'D2. PRODUCT, pinned: one addressed to the request\'s other ' +
             'host is refused', said(r));
        r = await grant(JWT_BEARER, jwtFor(tokenAt(OWN)), { Host: OWN });
        note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
             'D3. PRODUCT, pinned: the pin wins over an own name the request ' +
             'arrived under', said(r));
      } finally {
        config.clearOverride('global.publicBaseUrl');
      }

      const credentials = function (aud, host, where) {
        return post(port, where || '/oauth2/token', Object.assign({
          client_id: CLIENT, client_assertion_type: CLIENT_ASSERTION,
          client_assertion: clientAssertionFor(aud) },
          where ? { token: 'oa-nothing-' + stamp,
                    response_type: 'code', redirect_uri:
                      'https://oa.example/cb', scope: 'openid' }
                : { grant_type: 'client_credentials' }), { Host: host });
      };
      r = await credentials(tokenAt(OTHER), OTHER);
      note(r.status === HttpStatus.UNAUTHORIZED ||
           r.status === HttpStatus.BAD_REQUEST,
           'E1. PRODUCT: a client assertion addressed to another host\'s ' +
           'token endpoint, sent with that Host, is refused at the token ' +
           'endpoint', said(r));
      r = await credentials(tokenAt(OWN), OWN);
      note(issued(r), 'E2. PRODUCT: addressed to an own name, the client ' +
           'is authenticated at the token endpoint', said(r));
      r = await credentials(tokenAt(OTHER), OTHER, '/oauth2/introspect');
      note(r.status === HttpStatus.UNAUTHORIZED,
           'E3. PRODUCT: at introspection, a client ' +
           'assertion addressed to another host is refused', said(r));
      r = await credentials(tokenAt(OWN), OWN, '/oauth2/introspect');
      note(r.status === HttpStatus.OK,
           'E4. PRODUCT: at introspection, addressed to ' +
           'an own name, the client is authenticated', said(r));
      r = await credentials(tokenAt(OWN), OWN + '/x', '/oauth2/introspect');
      note(r.status === HttpStatus.BAD_REQUEST && r.json &&
           r.json.error === 'invalid_request',
           'E5. PRODUCT: at introspection, a Host carrying a path is ' +
           'refused invalid_request', said(r));
      // E6 is I1 and I2: PAR, with a client that may use it.
      r = await credentials(tokenAt(OWN), OWN + '/x', '/oauth2/par');
      note(r.status === HttpStatus.BAD_REQUEST && r.json &&
           r.json.error === 'invalid_request',
           'E7. PRODUCT: at PAR, a Host carrying a path is refused ' +
           'invalid_request', said(r));

      const exchange = async function (host, aud) {
        return exchangeAssertions.verify({
          token: jwtFor(aud), type: exchangeAssertions.TYPES.jwt,
          base: 'http://' + host, issuer: 'http://' + host,
          clientId: 'oa-grants-' + stamp, request: fakeRequest(host) });
      };
      let x = await exchange(OTHER, tokenAt(OTHER));
      note(!x.ok, 'E8. PRODUCT, RFC 8693: a JWT assertion addressed to ' +
           'another host\'s token endpoint is refused', JSON.stringify(x));
      x = await exchange(OWN, tokenAt(OWN));
      note(x.ok === true, 'E9. PRODUCT, RFC 8693: addressed to an own ' +
           'name it is accepted', JSON.stringify(x).slice(0, 300));
      x = await exchange(OWN + '/x', tokenAt(OWN));
      note(!x.ok && x.errorCode === 'STS-OAUTH-1132',
           'E10. PRODUCT, RFC 8693: a Host carrying a path is refused ' +
           'STS-OAUTH-1132', JSON.stringify(x));
    } finally {
      config.clearOverride('global.mode');
    }

    // ---- H. the names, the ports and the shapes a host is matched in ------
    // The child is started with `tls.hostnames` holding a wildcard entry and
    // a trailing-dot entry, and `tls.ips` an IPv6 address written long (see
    // run()).
    const kept = function (host, url, extra) {
      const r = helpers.ownAudiences(fakeRequest(host, extra), [url]);
      return r.ok ? (r.audiences.length === 1 ? 'kept' : 'dropped')
        : r.errorCode;
    };
    config.setOverride('global.mode', 'product');
    try {
      if (!helperThere) {
        throw new Error('no ownAudiences()');
      }
      let k = kept('a.own.example:' + port,
                   'http://a.own.example:' + port + '/oauth2/token');
      note(k === 'kept', 'H1. PRODUCT: a host one label in front of a ' +
           'tls.hostnames wildcard entry is kept', k);
      k = [kept('a.b.own.example:' + port,
                'http://a.b.own.example:' + port + '/oauth2/token'),
           kept('own.example:' + port,
                'http://own.example:' + port + '/oauth2/token')].join(' ');
      note(k === 'dropped dropped', 'H2. PRODUCT: two labels in front of ' +
           'the wildcard, or none, is dropped', k);
      k = kept('dot.example:' + port,
               'http://dot.example:' + port + '/oauth2/token');
      note(k === 'kept', 'H3. PRODUCT: a host a trailing-dot tls.hostnames ' +
           'entry names is kept', k);
      k = kept('[::1]:' + port, 'http://[::1]:' + port + '/oauth2/token');
      note(k === 'kept', 'H4. PRODUCT: an IPv6 address tls.ips writes long ' +
           'is compared canonically and kept', k);
      k = kept('[::2]:' + port, 'http://[::2]:' + port + '/oauth2/token');
      note(k === 'dropped', 'H5. PRODUCT: another IPv6 address is dropped',
           k);
      k = kept('localhost', 'http://localhost/oauth2/token');
      note(String(config.value('global.port')) === '80' || k === 'dropped',
           'H6. PRODUCT: an own name with no port (port 80) is dropped where ' +
           'the service does not listen on 80', k + ' global.port=' +
           config.value('global.port'));
      k = kept('localhost.:' + port,
               'http://localhost.:' + port + '/oauth2/token');
      note(k === 'kept', 'H7. PRODUCT: a Host with a trailing dot is read ' +
           'as the name without it, not refused', k);
      config.setOverride('global.publicBaseUrl', PINNED);
      try {
        k = kept(OWN + '/x', PINNED + '/oauth2/token');
        note(k === 'kept', 'H8. PRODUCT, pinned: the pinned base is kept ' +
             'whatever the Host carried, since nothing is built from it', k);
      } finally {
        config.clearOverride('global.publicBaseUrl');
      }
    } catch (e) {
      note(false, 'H. the names\' cases ran', e && e.message);
    } finally {
      config.clearOverride('global.mode');
    }

    // ---- I. the other doors a client assertion or a grant arrives at -----
    const caFor = function (cid, aud) {
      const now = Math.floor(Date.now() / 1000);
      return signed({ iss: cid, sub: cid, aud: aud, iat: now,
                      exp: now + 120,
                      jti: nodeCrypto.randomBytes(12).toString('hex') });
    };
    const as = function (where, cid, aud, host, extra) {
      return post(port, where, Object.assign({ client_id: cid,
        client_assertion_type: CLIENT_ASSERTION,
        client_assertion: caFor(cid, aud) }, extra || {}), { Host: host });
    };
    const PAR_CLIENT = CLIENT + '-par';
    applications.createApplication({ identifier: PAR_CLIENT,
      protocols: ['oauth2'],
      fields: {
        oauthClientId: PAR_CLIENT,
        oauthTokenEndpointAuthMethod: 'private_key_jwt',
        oauthGrantType: ['authorization_code', 'client_credentials',
                         'urn:ietf:params:oauth:grant-type:device_code',
                         'urn:openid:params:grant-type:ciba'],
        oauthRedirectUri: ['https://oa.example/cb'],
        oauthJwks: JSON.stringify({ keys: [jwk] })
      } });
    const SAML_CLIENT = 'oa-saml-client-' + stamp;
    applications.createApplication({ identifier: SAML_CLIENT,
      protocols: ['oauth2'],
      fields: {
        oauthClientId: SAML_CLIENT,
        oauthTokenEndpointAuthMethod: 'saml2_bearer',
        oauthGrantType: ['client_credentials'],
        oauthSamlAssertionSigningCertificate: samlCert.certPem
      } });
    const XCH_CLIENT = 'oa-xch-' + stamp;
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    applications.createApplication({ identifier: XCH_CLIENT,
      protocols: ['oauth2'],
      fields: {
        oauthClientId: XCH_CLIENT,
        oauthTokenEndpointAuthMethod: 'none',
        oauthGrantType: [EXCHANGE],
        oauthJwks: JSON.stringify({ keys: [jwk] }),
        oauthAssertionIssuer: JWT_ISS
      } });
    const parBody = { response_type: 'code',
      redirect_uri: 'https://oa.example/cb', scope: 'openid',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCQaoWWaE3ld4_TIu2MO2IcA',
      code_challenge_method: 'S256', state: 'x' };
    const samlClientFor = function (aud) {
      const a = signer.buildAssertion({ issuer: SAML_CLIENT,
        subject: SAML_CLIENT, audience: aud, recipient: aud });
      return signer.b64u(signer.sign(a, samlCert.privateKeyPem,
                                     samlCert.certPem, {}));
    };
    const exchangeAt = function (aud, host, extra) {
      return post(port, '/oauth2/token', Object.assign({
        grant_type: EXCHANGE, client_id: XCH_CLIENT,
        subject_token: jwtFor(aud),
        subject_token_type: 'urn:ietf:params:oauth:token-type:jwt' },
        extra || {}), { Host: host });
    };
    config.setOverride('global.mode', 'product');
    try {
      let r = await as('/oauth2/par', PAR_CLIENT, tokenAt(OWN), OWN, parBody);
      note(r.status === HttpStatus.CREATED,
           'I1. PRODUCT: at PAR, a client assertion ' +
           'addressed to an own name is accepted (201)', said(r));
      r = await as('/oauth2/par', PAR_CLIENT, tokenAt(OTHER), OTHER, parBody);
      note(r.status === HttpStatus.UNAUTHORIZED,
           'I2. PRODUCT: at PAR, one addressed to ' +
           'another host, sent with that Host, is refused (401)', said(r));
      r = await as('/oauth2/revoke', CLIENT, tokenAt(OWN), OWN,
                   { token: 'oa-x' });
      note(r.status === HttpStatus.OK,
           'I3. PRODUCT: at revocation, addressed to an ' +
           'own name, the client is authenticated', said(r));
      r = await as('/oauth2/revoke', CLIENT, tokenAt(OTHER), OTHER,
                   { token: 'oa-x' });
      note(r.status === HttpStatus.UNAUTHORIZED,
           'I4. PRODUCT: at revocation, addressed to ' +
           'another host, it is refused', said(r));
      config.setOverride('oauth2.deviceAuthorization', true);
      try {
        r = await as('/oauth2/device_authorization', PAR_CLIENT,
                     tokenAt(OWN), OWN, { scope: 'openid' });
        note(r.status !== HttpStatus.UNAUTHORIZED &&
             r.status < HttpStatus.INTERNAL_SERVER_ERROR,
               'I5. PRODUCT: at device ' +
             'authorization, addressed to an own name, the client is ' +
             'authenticated', said(r));
        r = await as('/oauth2/device_authorization', PAR_CLIENT,
                     tokenAt(OTHER), OTHER, { scope: 'openid' });
        note(r.status === HttpStatus.UNAUTHORIZED,
             'I6. PRODUCT: at device authorization, ' +
             'addressed to another host, it is refused', said(r));
      } finally {
        config.clearOverride('oauth2.deviceAuthorization');
      }
      config.setOverride('oauth2.ciba', true);
      try {
        r = await as('/oauth2/bc-authorize', PAR_CLIENT, tokenAt(OWN), OWN,
                     { scope: 'openid', login_hint: KNOWN });
        note(r.status !== HttpStatus.UNAUTHORIZED &&
             r.status < HttpStatus.INTERNAL_SERVER_ERROR, 'I7. PRODUCT: at ' +
             'backchannel authentication, addressed to an own name, the ' +
             'client is authenticated', said(r));
        r = await as('/oauth2/bc-authorize', PAR_CLIENT, tokenAt(OTHER),
                     OTHER, { scope: 'openid', login_hint: KNOWN });
        note(r.status === HttpStatus.UNAUTHORIZED,
             'I8. PRODUCT: at backchannel ' +
             'authentication, addressed to another host, it is refused',
             said(r));
      } finally {
        config.clearOverride('oauth2.ciba');
      }
      const samlClient = function (aud, host) {
        return post(port, '/oauth2/token', { grant_type: 'client_credentials',
          client_id: SAML_CLIENT, client_assertion_type:
            'urn:ietf:params:oauth:client-assertion-type:saml2-bearer',
          client_assertion: samlClientFor(aud) }, { Host: host });
      };
      r = await samlClient(tokenAt(OWN), OWN);
      note(issued(r), 'I9. PRODUCT, RFC 7522 client authentication: ' +
           'addressed to an own name, the client is issued a token', said(r));
      r = await samlClient(tokenAt(OTHER), OTHER);
      note(r.status === HttpStatus.UNAUTHORIZED,
           'I10. PRODUCT, RFC 7522 client ' +
           'authentication: addressed to another host, it is refused',
           said(r));
      r = await exchangeAt(tokenAt(OWN), OWN);
      note(issued(r), 'I11. PRODUCT, RFC 8693 at the token endpoint: a ' +
           'subject assertion addressed to an own name is exchanged',
           said(r));
      r = await exchangeAt(tokenAt(OTHER), OTHER);
      note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
           'I12. PRODUCT, RFC 8693 at the ' +
           'token endpoint: one addressed to another host is refused',
           said(r));
      const strict = config.setOverride('oauth2.oauth21', true);
      try {
        r = await as('/oauth2/token', CLIENT, 'http://' + OWN, OWN,
                     { grant_type: 'client_credentials' });
        note(issued(r), 'I14. PRODUCT, OAuth 2.1: a client assertion ' +
             'naming an own issuer alone is accepted', said(r) + ' ' +
             JSON.stringify(strict));
        r = await as('/oauth2/token', CLIENT, 'http://' + OTHER, OTHER,
                     { grant_type: 'client_credentials' });
        note(r.status === HttpStatus.UNAUTHORIZED,
             'I15. PRODUCT, OAuth 2.1: one naming another ' +
             'host as the issuer alone is refused', said(r));
      } finally {
        config.clearOverride('oauth2.oauth21');
      }
      const v6 = '[::1]:' + port;
      r = await grant(JWT_BEARER, jwtFor('http://' + v6 + '/oauth2/token'),
                      { Host: v6 });
      note(issued(r), 'I16. PRODUCT, IPv6: an assertion addressed to ::1, ' +
           'which tls.ips writes long, is issued a token', said(r));
      r = await grant(JWT_BEARER,
                      jwtFor('http://[::2]:' + port + '/oauth2/token'),
                      { Host: '[::2]:' + port });
      note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
           'I17. PRODUCT, IPv6: one ' +
           'addressed to another address is refused', said(r));
      // The RFC 7522 Recipient by itself: the audience is the pinned issuer,
      // which is this service's whatever the Host, and the Recipient is the
      // other host's token endpoint.
      config.setOverride('oauth2.issuer', ISSUER_PIN);
      try {
        r = await grant(SAML_BEARER, samlFor(ISSUER_PIN, ISSUER_PIN),
                        { Host: OTHER });
        note(issued(r), 'I18. PRODUCT, oauth2.issuer pinned: a SAML ' +
             'assertion naming the issuer as audience and Recipient is ' +
             'issued a token whatever the Host', said(r));
        r = await grant(SAML_BEARER, samlFor(ISSUER_PIN, tokenAt(OTHER)),
                        { Host: OTHER });
        note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
             'I19. PRODUCT, oauth2.issuer ' +
             'pinned: a Recipient that is the other host\'s token endpoint ' +
             'is refused', said(r));
        const actorAt = function (aud) {
          return exchangeAt(ISSUER_PIN, OTHER, { actor_token: jwtFor(aud),
            actor_token_type: 'urn:ietf:params:oauth:token-type:jwt' });
        };
        r = await actorAt(ISSUER_PIN);
        note(issued(r), 'I13. PRODUCT, oauth2.issuer pinned, RFC 8693: an ' +
             'actor assertion addressed to the issuer is accepted', said(r));
        r = await actorAt(tokenAt(OTHER));
        note(!issued(r) && r.status === HttpStatus.BAD_REQUEST,
             'I20. PRODUCT, oauth2.issuer ' +
             'pinned, RFC 8693: an actor assertion addressed to the other ' +
             'host\'s token endpoint is refused', said(r));
      } finally {
        config.clearOverride('oauth2.issuer');
      }
    } finally {
      config.clearOverride('global.mode');
    }

    // ---- J. a partner's response at an assertion consumer service ---------
    const federation = require(ROOT_DIR + '/federation/federation');
    const partnerDer = samlCert.certPem.replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, '');
    const relationship = function (id, protocol, issuer) {
      federation.create({ fedId: id, fedRole: 'service-provider',
                          fedProtocol: protocol });
      const fields = { fedPeer: issuer, fedSsoUrl: issuer + '/sso',
        fedSigningCertificate: partnerDer, fedAllowUnsolicited: 'TRUE',
        fedEnabled: 'TRUE' };
      if (protocol !== 'saml11') {
        fields.fedAllowUnencrypted = 'TRUE';
      }
      return Object.keys(fields).map(function (field) {
        const out = federation.update(id, { field: field,
                                            value: fields[field] });
        return out.ok ? '' : field + ' ' + (out.errors || []).join(' ');
      }).filter(Boolean);
    };
    const F2 = 'oa-fed2-' + stamp;
    const F11 = 'oa-fed11-' + stamp;
    const FWS = 'oa-fedws-' + stamp;
    const ISS_FED = 'https://partner.example/oa-' + stamp;
    const problems = [].concat(relationship(F2, 'saml2', ISS_FED + '-2'),
      relationship(F11, 'saml11', ISS_FED + '-11'),
      relationship(FWS, 'wsfed', ISS_FED + '-ws'));
    note(problems.length === 0, 'J0. the three relationships were made',
         problems.join('; '));
    const acsOf = function (host, id) {
      return 'http://' + host + '/federation/acs/' + id;
    };
    const response = function (version, id, host, subject) {
      const at = acsOf(host, id);
      if (version === '1.1') {
        const built = signer.buildAssertion11({ issuer: ISS_FED + '-11',
          subject: subject, audience: at });
        const sig = signer.sign(built, samlCert.privateKeyPem, '',
                                { at: 'end' });
        return { SAMLResponse: Buffer.from('<samlp:Response xmlns:samlp=' +
          '"urn:oasis:names:tc:SAML:1.0:protocol" ResponseID="_r' +
          nodeCrypto.randomBytes(4).toString('hex') + '" MajorVersion="1" ' +
          'MinorVersion="1" IssueInstant="' + new Date().toISOString() +
          '"><samlp:Status><samlp:StatusCode Value="samlp:Success"/>' +
          '</samlp:Status>' + sig + '</samlp:Response>').toString('base64') };
      }
      const issuer = ISS_FED + (version === 'wsfed' ? '-ws' : '-2');
      const sig = signer.sign(signer.buildAssertion({ issuer: issuer,
        subject: subject, audience: at, recipient: at, authnStatement: true,
        nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'
      }), samlCert.privateKeyPem, '');
      if (version === 'wsfed') {
        return { wa: 'wsignin1.0', wresult: '<trust:' +
          'RequestSecurityTokenResponse xmlns:trust="http://schemas.' +
          'xmlsoap.org/ws/2005/02/trust"><trust:RequestedSecurityToken>' +
          sig + '</trust:RequestedSecurityToken></trust:' +
          'RequestSecurityTokenResponse>' };
      }
      return { SAMLResponse: Buffer.from('<samlp:Response xmlns:samlp="urn:' +
        'oasis:names:tc:SAML:2.0:protocol" ID="_r' +
        nodeCrypto.randomBytes(4).toString('hex') + '" Version="2.0" ' +
        'IssueInstant="' + new Date().toISOString() + '"><samlp:Status>' +
        '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:' +
        'Success"/></samlp:Status>' + sig + '</samlp:Response>')
        .toString('base64') };
    };
    const consumed = async function (version, id, host) {
      const from = marks.length;
      const r = await post(port, '/federation/acs/' + id,
        response(version, id, host, 'oa-' + nodeCrypto.randomBytes(4)
          .toString('hex')), { Host: host });
      return { r: r, own: marks.slice(from).indexOf('STS-FED-0276') >= 0,
               elsewhere: /issued for somebody else/i.test(r.text) };
    };
    config.setOverride('global.mode', 'product');
    try {
      const doors = [['2.0', F2, 'SAML 2.0, unsolicited'],
                     ['1.1', F11, 'SAML 1.1'], ['wsfed', FWS, 'WS-Fed']];
      for (let i = 0; i < doors.length; i++) {
        const door = doors[i];
        let c = await consumed(door[0], door[1], OWN);
        note(!c.own && !c.elsewhere &&
             c.r.status < HttpStatus.INTERNAL_SERVER_ERROR, 'J' + (2 * i + 1) +
             '. PRODUCT, ' + door[2] + ': a response addressed to an own ' +
             'name passes the audience check', said(c.r));
        c = await consumed(door[0], door[1], OTHER);
        note(c.r.status === HttpStatus.UNAUTHORIZED && c.own, 'J' + (2 * i +
             2) + '. PRODUCT, ' +
             door[2] + ': one addressed to another host, sent with that ' +
             'Host, is refused STS-FED-0276', said(c.r) + ' marked=' + c.own);
      }
      // A signed sign-out message's Destination, on the Redirect binding.
      const logoutAt = function (host) {
        const xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:' +
          'SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
          'assertion" ID="_lr' + nodeCrypto.randomBytes(8).toString('hex') +
          '" Version="2.0" IssueInstant="' + new Date().toISOString() +
          '" Destination="http://' + host + '/federation/slo/' + F2 +
          '"><saml:Issuer>' + ISS_FED + '-2</saml:Issuer><saml:NameID ' +
          'Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">' +
          'oa-nobody</saml:NameID></samlp:LogoutRequest>';
        let qs = 'SAMLRequest=' + encodeURIComponent(require('zlib')
          .deflateRawSync(Buffer.from(xml)).toString('base64')) +
          '&SigAlg=' + encodeURIComponent('http://www.w3.org/2001/04/' +
                                          'xmldsig-more#rsa-sha256');
        qs += '&Signature=' + encodeURIComponent(nodeCrypto.sign('sha256',
          Buffer.from(qs), samlCert.privateKeyPem).toString('base64'));
        return new Promise(function (resolve, reject) {
          const req = http.request({ host: '127.0.0.1', port: port,
            path: '/federation/slo/' + F2 + '?' + qs, method: 'GET',
            headers: { Host: host } }, function (res) {
            let text = '';
            res.on('data', function (d) { text += d; });
            res.on('end', function () {
              resolve({ status: res.statusCode, text: text });
            });
          });
          req.on('error', reject);
          req.end();
        });
      };
      let from = marks.length;
      let r = await logoutAt(OWN);
      note(marks.slice(from).indexOf('STS-FED-0276') < 0 &&
           marks.slice(from).indexOf('STS-FED-0118') < 0 &&
             r.status < HttpStatus.INTERNAL_SERVER_ERROR,
           'J7. PRODUCT: a signed LogoutRequest whose Destination is an own ' +
           'name passes the Destination check', said(r) + ' ' +
           marks.slice(from).join(','));
      from = marks.length;
      r = await logoutAt(OTHER);
      note(r.status === HttpStatus.FORBIDDEN &&
           marks.slice(from).indexOf('STS-FED-0276') >= 0,
           'J8. PRODUCT: one whose Destination is another host, sent with ' +
           'that Host, is refused STS-FED-0276', said(r) + ' ' +
           marks.slice(from).join(','));
    } finally {
      config.clearOverride('global.mode');
    }

    // ---- K. the names WS-Trust answers to as an audience -----------------
    // and L. this server, in an actor token's audience. Both are asked of
    // the instance the stack installed.
    const instanceOf = function (moduleExports, Klass, method) {
      let found = null;
      const before = Klass.prototype[method];
      Klass.prototype[method] = function () {
        found = this;
        return '';
      };
      try {
        moduleExports[method]();
      } finally {
        Klass.prototype[method] = before;
      }
      return found;
    };
    config.setOverride('global.mode', 'product');
    config.setOverride('oauth2.issuer', ISSUER_PIN);
    try {
      const wstrust = require(ROOT_DIR + '/ws-trust/wstrust');
      const sts = instanceOf(wstrust, wstrust.WsTrust, 'soapFault');
      const named = function (host) {
        return sts.idpAudiences('http://' + host, fakeRequest(host));
      };
      let k = named(OTHER);
      note(k.indexOf('http://' + OTHER + '/sts') < 0 &&
           k.indexOf(ISSUER_PIN) >= 0, 'K1. PRODUCT, oauth2.issuer pinned: ' +
           'WS-Trust does not answer to another host\'s /sts as an ' +
           'audience', JSON.stringify(k));
      k = named(OWN);
      note(k.indexOf('http://' + OWN + '/sts') >= 0, 'K2. PRODUCT: it ' +
           'answers to its own name\'s /sts', JSON.stringify(k));
      const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
      const server = instanceOf(oauth2, oauth2.OAuth2Server,
                                'asMetadata');
      const actor = function (host) {
        return server.actorTokenProblem({ client_id: CLIENT,
          aud: tokenAt(host) }, { client_id: CLIENT }, 'http://' + host,
          fakeRequest(host));
      };
      let a = actor(OWN);
      note(a === null, 'L1. PRODUCT: an actor token addressed to an own ' +
           'name\'s token endpoint is this server\'s', JSON.stringify(a));
      a = actor(OTHER);
      note(a !== null, 'L2. PRODUCT: one addressed to another host\'s ' +
           'token endpoint is not', JSON.stringify(a));
    } catch (e) {
      note(false, 'K, L. the instances\' cases ran', e && e.stack);
    } finally {
      config.clearOverride('oauth2.issuer');
      config.clearOverride('global.mode');
    }

    // ---- M. the agents' doors, where this line has them -------------------
    if (fs.existsSync(path.join(ROOT_DIR, 'oauth-oidc',
                                'agent_platform_grant.js')) ||
        fs.existsSync(path.join(ROOT_DIR, 'oauth-oidc',
                                'agent_platform_grant.ts'))) {
      const load = function (name) {
        return require(ROOT_DIR + '/oauth-oidc/' + name);
      };
      const Platform = load('agent_platform_grant');
      const Declared = load('agent_assertion');
      const Workload = load('workload_grant_issue');
      const Actor = load('agent_workload_actor');
      const servers = load('authorization_servers');
      const seen = {};
      const saved = { redeem: Platform.redeem, declares: Declared.declares,
        issue: Workload.issue, claimed: Actor.claimed, check: Actor.check,
        issues: servers.issuesIdentityAssertion };
      const stop = { ok: false, code: 'STS-AGENT-0615',
        status: HttpStatus.BAD_REQUEST,
                     error: 'invalid_grant', sentence: 'stopped here' };
      Platform.redeem = async function (input) {
        seen.ownIssuer = input.ownIssuer;
        return stop;
      };
      Declared.declares = function () {
        return true;
      };
      Workload.issue = async function (input) {
        seen.svid = input.svidAudiences;
        return stop;
      };
      servers.issuesIdentityAssertion = function () {
        return true;
      };
      Actor.claimed = function () {
        return 'spiffe://oa.example/w';
      };
      Actor.check = async function (input) {
        seen.actor = input.audiences;
        return { refused: { code: 'STS-AGENT-0374', sentence: 'stopped' },
                 workload: null };
      };
      const others = function (list) {
        return (list || []).filter(function (one) {
          return /other\.example/.test(one);
        });
      };
      config.setOverride('global.mode', 'product');
      try {
        await grant(JWT_BEARER, jwtFor(tokenAt(OTHER)), { Host: OTHER });
        const otherIssuer = seen.ownIssuer;
        await grant(JWT_BEARER, jwtFor(tokenAt(OWN)), { Host: OWN });
        note(otherIssuer === false && seen.ownIssuer === true,
             'M1. PRODUCT: an agent platform\'s grant is told the issuer is ' +
             'this service\'s only under an own name', otherIssuer + ' ' +
             seen.ownIssuer);
        Declared.declares = saved.declares;
        config.setOverride('oauth2.issuer', ISSUER_PIN);
        try {
          await post(port, '/oauth2/token', { grant_type: EXCHANGE,
            client_id: XCH_CLIENT, subject_token: 'oa-opaque',
            subject_token_type: 'urn:ietf:params:oauth:token-type:' +
              'access_token',
            requested_token_type: Workload.TYPE }, { Host: OTHER });
          note(Array.isArray(seen.svid) && others(seen.svid).length === 0 &&
               seen.svid.indexOf(ISSUER_PIN) >= 0, 'M2. PRODUCT: a ' +
               'workload grant\'s JWT-SVID audiences are this service\'s ' +
               'own names only', JSON.stringify(seen.svid));
          servers.issuesIdentityAssertion = saved.issues;
          // The exchanging client is taken for an agent's, which is whose
          // workload an actor token names.
          const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
          const server = instanceOf(oauth2, oauth2.OAuth2Server,
                                    'asMetadata');
          server.exchangeClientAgent = function () {
            return { ok: true, agentId: 'oa-agent-' + stamp };
          };
          let r;
          try {
            r = await exchangeAt(ISSUER_PIN, OTHER, {
              actor_token: jwtFor(ISSUER_PIN),
              actor_token_type: 'urn:ietf:params:oauth:token-type:jwt' });
          } finally {
            delete server.exchangeClientAgent;
          }
          note(Array.isArray(seen.actor) && others(seen.actor).length === 0 &&
               seen.actor.indexOf(ISSUER_PIN) >= 0,
               'M3. PRODUCT: a workload actor\'s audiences are this ' +
               'service\'s own names only', JSON.stringify(seen.actor) + ' ' +
               said(r));
        } finally {
          config.clearOverride('oauth2.issuer');
        }
      } finally {
        config.clearOverride('global.mode');
        Platform.redeem = saved.redeem;
        Declared.declares = saved.declares;
        Workload.issue = saved.issue;
        Actor.claimed = saved.claimed;
        Actor.check = saved.check;
        servers.issuesIdentityAssertion = saved.issues;
      }
    }

    // ---- F. development ---------------------------------------------------
    config.setOverride('global.mode', 'development');
    try {
      let r = await grant(JWT_BEARER, jwtFor(tokenAt(OTHER)),
                          { Host: OTHER });
      note(issued(r), 'F1. DEVELOPMENT, RFC 7523: the request\'s base is ' +
           'its own whatever the host', said(r));
      r = await grant(SAML_BEARER, samlFor(tokenAt(OTHER)), { Host: OTHER });
      note(issued(r), 'F2. DEVELOPMENT, RFC 7522: the same', said(r));
    } finally {
      config.clearOverride('global.mode');
    }

    // ---- N. an answer to an OAuth 2.0, OpenID Connect or OpenID 2.0 -------
    // relationship, at its assertion consumer service. The redirect_uri
    // redeemed and the openid.return_to asked for are built from where the
    // answer arrived, so in product that is one of this service's own names
    // whatever the relationship holds.
    const NO = 'oa-fedoidc-' + stamp;
    const NS = 'oa-fedsteam-' + stamp;
    // A Steam relationship is a consumer provider, off until this is on.
    config.setOverride('federation.consumerProviders', 'true');
    const made = [federation.create({ fedId: NO, fedRole: 'service-provider',
                                      fedProtocol: 'oidc' }),
                  federation.create({ fedId: NS, fedProvider: 'steam' })];
    [[NO, { fedPeer: 'https://op.example/oa-' + stamp,
            fedSsoUrl: 'https://op.example/authorize',
            fedTokenUrl: 'https://op.example/token',
            fedClientId: 'oa-rp', fedLocalEntityId: 'urn:test:oa-rp',
            fedEnabled: 'TRUE' }],
     [NS, { fedSsoUrl: 'https://steam.example/openid/login',
            fedTokenUrl: 'https://steam.example/openid/login',
            fedLocalEntityId: 'urn:test:oa-steam', fedEnabled: 'TRUE' }]]
      .forEach(function (one) {
        Object.keys(one[1]).forEach(function (field) {
          made.push(federation.update(one[0], { field: field,
                                                value: one[1][field] }));
        });
      });
    note(made.every(function (one) {
      return one && one.ok;
    }), 'N0. the OpenID Connect and Steam relationships were made',
    JSON.stringify(made.filter(function (one) {
      return !one || !one.ok;
    })));
    const answered = function (id, host, query) {
      const from = marks.length;
      return new Promise(function (resolve, reject) {
        const req = http.request({ host: '127.0.0.1', port: port,
          path: '/federation/acs/' + id + '?' +
            new URLSearchParams(query).toString(),
          method: 'GET', headers: { Host: host } }, function (res) {
          let text = '';
          res.on('data', function (d) { text += d; });
          res.on('end', function () {
            resolve({ r: { status: res.statusCode, text: text },
                      marked: marks.slice(from) });
          });
        });
        req.on('error', reject);
        req.end();
      });
    };
    const steamAnswer = function (host) {
      return { state: 'oa-state-' + stamp,
        'openid.ns': 'http://specs.openid.net/auth/2.0',
        'openid.mode': 'id_res',
        'openid.op_endpoint': 'https://steam.example/openid/login',
        'openid.claimed_id': 'https://steamcommunity.com/openid/id/' +
          '76561197960435530',
        'openid.identity': 'https://steamcommunity.com/openid/id/' +
          '76561197960435530',
        'openid.return_to': acsOf(host, NS) + '?state=oa-state-' + stamp,
        'openid.response_nonce': new Date().toISOString().slice(0, 19) +
          'Zoa', 'openid.assoc_handle': '1234567890',
        'openid.signed': 'signed,op_endpoint,claimed_id,identity,' +
          'return_to,response_nonce,assoc_handle',
        'openid.sig': 'c2lnbmF0dXJl' };
    };
    config.setOverride('global.mode', 'product');
    try {
      let a = await answered(NS, OWN, steamAnswer(OWN));
      note(a.marked.indexOf('STS-FED-0276') < 0 &&
           a.r.status < HttpStatus.INTERNAL_SERVER_ERROR,
           'N1. PRODUCT, OpenID 2.0 (Steam): an answer at an own name ' +
           'passes the return address check', said(a.r) + ' ' +
           a.marked.join(','));
      a = await answered(NS, OTHER, steamAnswer(OTHER));
      note(a.r.status === HttpStatus.UNAUTHORIZED &&
           a.marked.indexOf('STS-FED-0276') >= 0,
           'N2. PRODUCT, OpenID 2.0 (Steam): one whose openid.return_to is ' +
           'another host, sent with that Host, is refused STS-FED-0276, ' +
           'fedLocalEntityId or not', said(a.r) + ' ' + a.marked.join(','));
      a = await answered(NO, OWN, { code: 'oa-code', state: 'oa-none' });
      note(a.marked.indexOf('STS-FED-0276') < 0 &&
           a.r.status === HttpStatus.UNAUTHORIZED,
           'N3. PRODUCT, OpenID Connect: an answer at an own name passes ' +
           'to the state check', said(a.r) + ' ' + a.marked.join(','));
      a = await answered(NO, OTHER, { code: 'oa-code', state: 'oa-none' });
      note(a.r.status === HttpStatus.UNAUTHORIZED &&
           a.marked.indexOf('STS-FED-0276') >= 0,
           'N4. PRODUCT, OpenID Connect: one sent with another Host is ' +
           'refused STS-FED-0276 before its code is redeemed, ' +
           'fedLocalEntityId or not', said(a.r) + ' ' + a.marked.join(','));
    } finally {
      config.clearOverride('global.mode');
    }
    {
      const a = await answered(NS, OTHER, steamAnswer(OTHER));
      note(a.marked.indexOf('STS-FED-0276') < 0, 'N5. DEVELOPMENT: the ' +
           'same Steam answer at another host is not refused for its name',
           said(a.r) + ' ' + a.marked.join(','));
    }

    // ---- P. a Client Attestation PoP names an own issuer -----------------
    // With no challenge required, the PoP's `aud` is the one thing tying it
    // to this authorization server.
    const clientAuth = require(ROOT_DIR + '/oauth-oidc/client_auth');
    const es = function (header, claims, key) {
      const input = b64u(header) + '.' + b64u(claims);
      return input + '.' + nodeCrypto.sign('sha256', Buffer.from(input),
        { key: key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    };
    const ecPair = function () {
      const p = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      return { key: p.privateKey, jwk: p.publicKey.export({ format: 'jwk' }) };
    };
    const attester = ecPair();
    const wallet = ecPair();
    const WALLET = 'https://wallet.example/oa-' + stamp;
    const attested = function (host, aud) {
      const now = Math.floor(Date.now() / 1000);
      const att = es({ typ: 'oauth-client-attestation+jwt', alg: 'ES256',
                       kid: 'oa-attester' },
                     { iss: 'https://attester.example', sub: WALLET,
                       iat: now, exp: now + 600,
                       cnf: { jwk: wallet.jwk } }, attester.key);
      const pop = es({ typ: 'oauth-client-attestation-pop+jwt',
                       alg: 'ES256' },
                     { aud: aud, iat: now,
                       jti: nodeCrypto.randomBytes(12).toString('hex') },
                     wallet.key);
      const req = fakeRequest(host, { 'oauth-client-attestation': att,
                                      'oauth-client-attestation-pop': pop });
      req.rawHeaders = ['Host', host, 'OAuth-Client-Attestation', att,
                        'OAuth-Client-Attestation-PoP', pop];
      return clientAuth.verify({ method: 'attest_jwt_client_auth',
        clientId: WALLET, issuer: aud, request: req });
    };
    config.setOverride('global.mode', 'product');
    config.setOverride('oauth2.clientAttestationTrustedKeys', JSON.stringify(
      { keys: [Object.assign({ kid: 'oa-attester' }, attester.jwk)] }));
    config.setOverride('oauth2.clientAttestationChallengeRequired', 'false');
    try {
      let v = await attested(OWN, 'http://' + OWN);
      note(v && v.ok, 'P1. PRODUCT, no challenge required: a PoP naming ' +
           'the issuer at an own name authenticates the client',
           JSON.stringify(v));
      v = await attested(OTHER, 'http://' + OTHER);
      note(v && !v.ok, 'P2. PRODUCT, no challenge required: a PoP naming ' +
           'the issuer read off another Host is refused', JSON.stringify(v));
    } finally {
      config.clearOverride('oauth2.clientAttestationChallengeRequired');
      config.clearOverride('oauth2.clientAttestationTrustedKeys');
      config.clearOverride('global.mode');
    }

    // ---- Q. the port a trusted proxy names --------------------------------
    config.setOverride('global.mode', 'product');
    config.setOverride('global.trustProxy', true);
    config.setOverride('global.trustedProxies', '127.0.0.1/32');
    try {
      const via = function (sent, url) {
        const r = helpers.ownAudiences(fakeRequest('x', {
          'x-forwarded-host': sent, 'x-forwarded-proto': 'https' }), [url]);
        return r.ok ? (r.audiences.length === 1 ? 'kept' : 'dropped')
          : r.errorCode;
      };
      let q = via('sts:1234, real', 'https://sts:1234/oauth2/token');
      note(q === 'dropped', 'Q1. PRODUCT, trusted proxy: a port in the ' +
           'first of several X-Forwarded-Host values is no port of this ' +
           'service', q);
      q = via('sts:1234', 'https://sts:1234/oauth2/token');
      note(q === 'kept', 'Q2. PRODUCT, trusted proxy: the port in a single ' +
           'X-Forwarded-Host value is the proxy\'s own', q);
      q = via('a.own.example, lb:8443', 'https://a.own.example/oauth2/token');
      note(q === 'kept', 'Q3. PRODUCT, trusted proxy: a CDN chain whose ' +
           'first value names no port is on the scheme\'s default port', q);
      q = via('a.own.example, lb:8443', 'https://a.own.example:8443/x');
      note(q === 'dropped', 'Q4. PRODUCT, trusted proxy: a later value\'s ' +
           'port is no port of this service either', q);
    } finally {
      config.clearOverride('global.trustProxy');
      config.clearOverride('global.trustedProxies');
      config.clearOverride('global.mode');
    }

    // ---- R. an OpenID Federation registration names an own OP ------------
    {
      const oidfedRegistration = require(ROOT_DIR +
        '/oidfed/oidfed_registration');
      const registrar = instanceOf(oidfedRegistration,
        oidfedRegistration.OidfedRegistration, 'wants');
      config.setOverride('global.mode', 'product');
      try {
        const own = registrar.ownOpId(fakeRequest(OWN));
        const other = registrar.ownOpId(fakeRequest(OTHER));
        note(own.indexOf('http://' + OWN) === 0 && other === '',
             'R1. PRODUCT: the OP a registration proof must name is an own ' +
             'name, and none at another Host', own + ' | ' + other);
      } finally {
        config.clearOverride('global.mode');
      }
      const dev = registrar.ownOpId(fakeRequest(OTHER));
      note(dev.indexOf('http://' + OTHER) === 0, 'R2. DEVELOPMENT: it is ' +
           'the request\'s, whatever the host', dev);
    }

    // ---- G. no door builds its own list -----------------------------------
    // Every service file, read as statements: an audience list, a JWT-SVID's
    // audiences or "this server" built from the request's base, outside
    // ownAudiences().
    const sources = [];
    const walk = function (dir) {
      fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
        const at = path.join(dir, one.name);
        if (one.isDirectory()) {
          if (!/^(node_modules|tests|docs|debugger|rust|sdk|deploy|types|\.|models)/
            .test(one.name)) {
            walk(at);
          }
        } else if (/\.(ts|js)$/.test(one.name) && !/\.d\.ts$/.test(one.name) &&
                   !(/\.js$/.test(one.name) &&
                     fs.existsSync(at.replace(/\.js$/, '.ts')))) {
          sources.push(at);
        }
      });
    };
    walk(ROOT_DIR);
    const built = [];
    sources.forEach(function (file) {
      fs.readFileSync(file, 'utf8').split(';').forEach(function (one) {
        if (/ownAudiences/i.test(one)) {
          return;
        }
        if (/(audiences|svidAudiences)\s*:\s*\[\s*(String\()?\s*base\b/i
          .test(one) ||
            /\bserver\s*=\s*\[[^\]]*\bbase\b[^\]]*\/oauth2\/token/i
              .test(one)) {
          built.push(path.relative(ROOT_DIR, file) + ': ' +
                     one.trim().slice(0, 100));
        }
      });
    });
    note(sources.length > 100 && built.length === 0, 'G1. no audience ' +
         'list in any of the ' + sources.length + ' service files is built ' +
         'from the request\'s base outside ownAudiences()', built.join(' | '));

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'oa-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const fs = require("fs"); const path = require("path");\n(' +
      childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  OA_ROOT: ROOT, OA_OUT: out,
                                  // A wildcard entry, a trailing-dot entry
                                  // and an IPv6 address written long (H).
                                  STS_TLS_HOSTNAMES: 'localhost,sts,' +
                                    '*.own.example,dot.example.',
                                  STS_TLS_IPS: '127.0.0.1,0:0:0:0:0:0:0:1' }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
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
  name: 'own_audiences',
  describe: 'an assertion another party signed is accepted only when its ' +
            'audience is one of this service\'s own names; a Host that is ' +
            'not a bare host[:port] is refused at those doors',
  run: run
};
