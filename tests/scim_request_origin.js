// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/scim_request_origin.js
//
// ---------------------------------------------------------------------------
// WHICH SITE A SCIM REQUEST CAME FROM, where its credential is one a browser
// attaches by itself: the sign-on session's cookie and a TLS client
// certificate. The class is built over stand-in dependencies.
//
//   A. a write from this service's own page, and from a program, is
//      authenticated by either; one from another site is by neither, and is
//      on the audit log under STS-SCIM-0098;
//   B. a read is answered whichever site asked;
//   C. an Authorization header is judged as ever, except that a Basic or a
//      Digest one, which a browser resends by itself, is no credential on
//      another site's write;
//   D. a HOBA key is registered to the signed-in person from this service's
//      page, and from another site is refused (STS-SCIM-0099) in product, as
//      it is on an old sign-in (STS-SCIM-0100).
// ---------------------------------------------------------------------------

const HttpStatus = require('../common/http_status');
const log = require('bunyan').createLogger({ name: 'scim_request_origin',
  level: process.env.LOG_LEVEL || 'info' });
const nodeCrypto = require('crypto');

const HOST = 'sts.sro.test';

module.exports = {
  name: 'scim_request_origin',
  describe: 'a SCIM write is authenticated by a browser session or client ' +
    'certificate only from this service\'s own pages',
  run: async function (t) {
    log.debug("Entering run().");
    require('../common/app');
    const config = require('../common/config');
    const errorCodes = require('../common/error_codes');
    const { ScimAuth } = require('../scim/scim_auth');
    const rows = [];
    const deps = Object.assign({}, ScimAuth.defaultDeps(), {
      audit: { failure: function (code) {
        rows.push(code);
      }, audit: function () { return undefined; } },
      authn: { sessionOf: function (req) {
        return req.signedIn ? { id: 'sro-session', authenticated: true,
          acr: '1', user: { username: 'sro-ann' } } : null;
      } },
      loadTlsClientCertificates: function () {
        return { checkSocket: function () {
          return { ok: true, username: 'sro-ann', sub: 'sro-ann',
                   realm: '' };
        } };
      }
    });
    const auth = new ScimAuth(deps);
    const request = function (method, headers, more) {
      const all = Object.assign({ host: HOST }, headers);
      return Object.assign({ method: method, headers: all, url: '/Users',
        originalUrl: '/scim/v2/Users', protocol: 'https', query: {},
        socket: {}, body: '', get: function (name) {
          return all[String(name).toLowerCase()];
        } }, more || {});
    };
    const OWN = [['its own origin', { origin: 'https://' + HOST }],
      ['no referrer, same origin',
       { origin: 'null', 'sec-fetch-site': 'same-origin' }],
      ['a program', {}]];
    const OTHER = [['another origin', { origin: 'https://other.test' }],
      ['a sibling host', { origin: 'https://app.sro.test',
                           'sec-fetch-site': 'same-site' }],
      ['an opaque origin', { origin: 'null' }],
      ['no Origin, cross-site', { 'sec-fetch-site': 'cross-site' }]];
    const cookie = function (method, headers) {
      return auth.attemptCookie(request(method, headers, { signedIn: true }));
    };
    const stopped = function (method, headers) {
      rows.length = 0;
      auth.attemptClientCertificate(request(method, headers, { socket: {
        authorized: true, getPeerCertificate: function () {
          return { raw: Buffer.from('sro'), subject: { CN: 'sro-ann' } };
        } } }));
      return rows.indexOf('STS-SCIM-0098') >= 0;
    };
    OWN.forEach(function (one) {
      ['POST', 'PUT', 'PATCH', 'DELETE'].forEach(function (method) {
        const got = cookie(method, one[1]);
        t.check(!!got && got.ok === true && got.principal === 'sro-ann',
                'A. ' + method + ' from ' + one[0] + ': the session is ' +
                'the credential', JSON.stringify(got));
      });
      t.check(!stopped('POST', one[1]),
              'A. ... and a client certificate is judged as one');
    });
    OTHER.forEach(function (one) {
      ['POST', 'PUT', 'PATCH', 'DELETE'].forEach(function (method) {
        rows.length = 0;
        t.check(cookie(method, one[1]) === null &&
                rows.join() === 'STS-SCIM-0098',
                'A. ' + method + ' from ' + one[0] + ': the session is not ' +
                'a credential, and it is recorded', rows.join());
      });
      t.check(stopped('POST', one[1]), 'A. ... nor is a client certificate');
      t.check(!!cookie('GET', one[1]) && !stopped('GET', one[1]),
              'B. a GET from ' + one[0] + ' is judged as ever');
    });
    t.check(auth.attemptCookie(request('POST', { authorization: 'Bearer x',
              origin: 'https://other.test' }, { signedIn: true })) === null,
            'C. a request with an Authorization header is not judged on ' +
            'the session');

    ['Basic ' + Buffer.from('sro-ann').toString('base64'),
     'Digest username="sro-ann", userhash=true'].forEach(function (value) {
      const attempt = function (method, headers) {
        rows.length = 0;
        const req = request(method, Object.assign({ authorization: value },
                                                  headers));
        return /^Basic/.test(value) ? auth.attemptBasic(req)
          : auth.attemptDigest(req);
      };
      const scheme = value.split(' ')[0];
      OTHER.forEach(function (one) {
        t.check(attempt('POST', one[1]) === null &&
                rows.join() === 'STS-SCIM-0098',
                'C. ' + scheme + ' from ' + one[0] + ' is no credential');
        t.check(attempt('GET', one[1]) !== null, 'C. ... and reads');
      });
      OWN.forEach(function (one) {
        t.check(attempt('POST', one[1]) !== null,
                'C. ' + scheme + ' from ' + one[0] + ' is judged');
      });
    });

    const pub = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
      .publicKey.export({ type: 'spki', format: 'pem' });
    const register = function (mode, headers) {
      config.setOverride('global.mode', mode);
      try {
        return auth.registerHobaKey(request('POST', headers, {
          signedIn: true, body: 'pub=' + encodeURIComponent(pub) }));
      } finally {
        config.clearOverride('global.mode');
      }
    };
    OTHER.forEach(function (one) {
      const got = register('product', one[1]);
      t.check(got.ok === false && got.status === HttpStatus.FORBIDDEN &&
              errorCodes.codeOf(got) === 'STS-SCIM-0099',
              'D. product: a key registration from ' + one[0] +
              ' is refused', JSON.stringify(got));
      const open = register('development', one[1]);
      t.check(open.ok === false &&
              errorCodes.codeOf(open) === 'STS-SCIM-0068',
              'D. development: ... and names nobody', JSON.stringify(open));
    });
    const own = register('product', OWN[0][1]);
    t.check(errorCodes.codeOf(own) !== 'STS-SCIM-0099' &&
            errorCodes.codeOf(own) !== 'STS-SCIM-0068',
            'D. product: from this service\'s page it is the person\'s',
            JSON.stringify(own));
    // THE AGE OF THE SIGN-IN, for a person who exists.
    const aged = function (minutes) {
      const one = new ScimAuth(Object.assign({}, deps, {
        authn: Object.assign({}, deps.authn, {
          lastAuthenticatedAt: function () {
            return Date.now() / 1000 - minutes * 60;
          } }),
        directory: { existingUserEntry: function () {
          return { dn: 'uid=sro-ann,ou=users', attributes: {} };
        } }
      }));
      // Past the question asked here, there is no directory to write to.
      one.entryForHobaKid = function () {
        return { entry: { dn: 'uid=sro-bob,ou=users' } };
      };
      config.setOverride('global.mode', 'product');
      config.setOverride('account.recentAuthMinutes', 15);
      try {
        return errorCodes.codeOf(one.registerHobaKey(request('POST',
          OWN[0][1], { signedIn: true,
                       body: 'pub=' + encodeURIComponent(pub) })));
      } finally {
        config.clearOverride('account.recentAuthMinutes');
        config.clearOverride('global.mode');
      }
    };
    t.equal(aged(16), 'STS-SCIM-0100',
            'D. product: a sign-in older than the setting is refused');
    t.equal(aged(1), 'STS-SCIM-0071', 'D. ... and a recent one goes on');
    log.debug("Leaving run().");
  }
};
