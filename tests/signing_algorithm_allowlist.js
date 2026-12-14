// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: signing_algorithm_allowlist.js
//
// ===========================================================================
// ONE REALM'S SIGNING ALGORITHMS, NAMED ONE BY ONE (#1348, 2026-11-05).
// `keys.signingAlgorithms` (`common/CLAUDE.md`, the section of that name), held
// in a CHILD PROCESS that loads the whole stack and listens on a loopback port:
//
//   A. the row, its closed set against `stsCrypto.JWS_SIGNING_ALGS`, and the
//      write rule: a list without RS256 is refused and a list with it is not.
//   B. empty changes nothing: the helpers answer their input, and every
//      algorithm stays signable.
//   C. a list naming only RS256: the helpers narrow; an encryption key stays;
//      a signature with another algorithm, HS256 included, is refused
//      STS-KEYS-0166 synchronously and asynchronously; RS256 still signs; an
//      unlisted configured access-token algorithm signs with RS256.
//   D. over HTTP, in a realm with that list beside the default realm: the JWK
//      Set and discovery; what it accepts from clients is unchanged; a
//      registration naming ES256 for its ID Tokens is refused there and
//      accepted in the default realm.
//   E. `keys.jwksCertificateUrl` (#1351): off, `x5c`; on, `x5u` at an address
//      that answers the same chain, and the default realm untouched.
//   F. ES256K in product (#1533, #1577): with no list, product mode neither
//      offers ES256K, publishes its secp256k1 key nor signs with it, through
//      the same helpers the JWK Set and discovery use and over HTTP in a realm
//      in product mode; development is unchanged, and a list naming ES256K
//      admits it in product.
//
// **IN A CHILD** for `tests/jose_kid.js`'s reason: loading the whole protocol
// stack into `run.js`'s one process changes what later files see.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'signing_algorithm_allowlist',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.SAA_ROOT;
  const OUT = process.env.SAA_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function get(port, urlPath) {
    return new Promise(function (resolve, reject) {
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: 'GET' }, function (res) {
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
          resolve({ status: res.statusCode, json: json });
        });
      });
      req.on('error', reject);
      req.end();
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    await require(ROOT + '/common/service_state').start();
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const helpers = require(ROOT + '/common/helpers');
    const stsCrypto = require(ROOT + '/common/crypto');
    const errorCodes = require(ROOT + '/common/error_codes');
    const applications = require(ROOT + '/common/applications');
    const oauth2 = require(ROOT + '/oauth-oidc/oauth2');
    const KEY = 'keys.signingAlgorithms';

    // ==== A. the row and the write rule ===================================
    const row = config.SETTINGS.filter(function (one) {
      return one.key === KEY;
    })[0] || {};
    note(row.type === 'csv' && row.dflt === '' && row.runtime === true &&
         row.group === 'Key material' && !row.perProcess,
         'A1. the setting is a csv, empty by default, runtime, per realm, in ' +
         'the Key material group', JSON.stringify(row));
    note(JSON.stringify((row.csvValues || []).slice().sort()) ===
         JSON.stringify(stsCrypto.JWS_SIGNING_ALGS.slice().sort()),
         'A2. its closed set is every JWS signing algorithm this service ' +
         'speaks', JSON.stringify(row.csvValues));
    const without = config.checkOverride(KEY, 'ES256');
    note(/must include RS256/.test(String(without)),
         'A3. a list without RS256 is refused', String(without));
    note(!config.checkOverride(KEY, 'RS256') &&
         !config.checkOverride(KEY, 'RS256,ES256') &&
         !config.checkOverride(KEY, ''),
         'A4. a list with RS256, and an empty one, are accepted');
    note(/./.test(String(config.checkOverride(KEY, 'RS256,nonsense'))),
         'A5. a name outside the closed set is refused');

    // ==== B. empty changes nothing ========================================
    const keys = [{ kty: 'RSA', use: 'sig', kid: 'r' },
      { kty: 'RSA', use: 'sig', kid: 'p', alg: 'PS256' },
      { kty: 'EC', use: 'sig', kid: 'e', crv: 'P-256', alg: 'ES256' },
      { kty: 'EC', use: 'sig', kid: 'n', crv: 'P-384' },
      { kty: 'EC', use: 'enc', kid: 'ee', crv: 'P-256' },
      { kty: 'RSA', use: 'enc', kid: 're' }];
    const doc = function () {
      return { id_token_signing_alg_values_supported: ['HS256', 'RS256',
        'ES256'],
      userinfo_signing_alg_values_supported: ['RS256', 'ES256', 'none'],
      token_endpoint_auth_signing_alg_values_supported: ['RS256', 'ES256'] };
    };
    note(helpers.signingAlgAllowlist() === null &&
         helpers.withoutUnlistedSigningKeys(keys) === keys &&
         helpers.signingAlgListed('ES256') &&
         JSON.stringify(helpers.withoutUnlistedSigningAlgs(doc())) ===
         JSON.stringify(doc()) &&
         helpers.signableJwsAlgs().indexOf('ES256') >= 0,
         'B1. empty: the helpers answer their input and ES256 stays signable');

    // ==== C. a list naming only RS256 =====================================
    config.setOverride(KEY, 'RS256');
    const kept = helpers.withoutUnlistedSigningKeys(keys).map(function (k) {
      return k.kid;
    });
    note(JSON.stringify(kept) === JSON.stringify(['r', 'ee', 're']),
         'C1. the key filter keeps an RSA key naming no algorithm and the ' +
         'encryption keys, and drops PS256, ES256 and a P-384 key naming none',
         JSON.stringify(kept));
    const narrowed = helpers.withoutUnlistedSigningAlgs(doc());
    note(JSON.stringify(narrowed.id_token_signing_alg_values_supported) ===
         '["RS256"]' &&
         JSON.stringify(narrowed.userinfo_signing_alg_values_supported) ===
         '["RS256","none"]' &&
         narrowed.token_endpoint_auth_signing_alg_values_supported.length === 2,
         'C2. what it signs is narrowed, `none` stays on UserInfo, and what ' +
         'it accepts is untouched', JSON.stringify(narrowed));
    note(JSON.stringify(helpers.signableJwsAlgs()) === '["RS256"]',
         'C3. RS256 alone is signable',
         JSON.stringify(helpers.signableJwsAlgs()));
    const refusedAs = function (alg, secret) {
      try {
        helpers.signJwtAs({ sub: 'saa' }, alg, secret, {});
        return 'signed';
      } catch (e) {
        return errorCodes.of ? errorCodes.of(e) : e.message;
      }
    };
    const es = refusedAs('ES256', null);
    const hs = refusedAs('HS256', 'a-client-secret-long-enough-for-hs256-use');
    note(es !== 'signed' && hs !== 'signed',
         'C4. ES256 and HS256 are refused by signJwtAs()', es + ' / ' + hs);
    let asyncRefusal = '';
    try {
      await helpers.signJwtAsAsync({ sub: 'saa' }, 'ES384', null, {});
      asyncRefusal = 'signed';
    } catch (e) {
      asyncRefusal = e.message;
    }
    note(/keys\.signingAlgorithms/.test(asyncRefusal),
         'C5. and ES384 by signJwtAsAsync(), naming the setting', asyncRefusal);
    note(/^eyJ/.test(String(helpers.signJwtAs({ sub: 'saa' }, 'RS256', null,
                                              {}))),
         'C6. RS256 still signs');
    // A value that reached the store BEFORE the list, because since #1368 a write
    // outside the list is refused (STS-KEYS-0192). It is replaced where it is read.
    const listBefore = config.value(KEY);
    note(/./.test(String(config.checkOverride('oauth2.accessTokenSigningAlg',
                                              'ES256'))),
         'C6a. writing an unlisted access-token algorithm is refused');
    config.clearOverride(KEY);
    config.setOverride('oauth2.accessTokenSigningAlg', 'ES256');
    config.setOverride(KEY, listBefore);
    const tokenAlg = async function () {
      const token = await oauth2.accessTokenAsync('https://sts.test',
        { client_id: 'saa-client', username: 'saa-person', scope: 'openid' });
      return JSON.parse(Buffer.from(String(token).split('.')[0], 'base64url')
        .toString('utf8')).alg;
    };
    const unlistedAlg = await tokenAlg();
    note(unlistedAlg === 'RS256',
         'C7. an unlisted configured access-token algorithm signs with RS256',
         unlistedAlg);
    config.clearOverride(KEY);
    const configuredAlg = await tokenAlg();
    note(configuredAlg === 'ES256',
         'C7a. and with no list that same setting signs with ES256',
         configuredAlg);
    config.clearOverride('oauth2.accessTokenSigningAlg');
    config.setOverride(KEY, 'RS256,ES256');
    note(helpers.signingAlgListed('ES256') &&
         /^eyJ/.test(String(helpers.signJwtAs({ sub: 'saa' }, 'ES256', null,
                                              {}))),
         'C8. a listed second algorithm signs');
    config.clearOverride(KEY);

    // ==== D. over HTTP, beside the default realm ==========================
    const REALM = 'saaonly';
    realms.create({ id: REALM });
    realms.run(realms.get(REALM), function () {
      config.setOverride(KEY, 'RS256');
    });
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const prefix = '/realm/' + REALM;
    const signing = function (list) {
      return (list || []).filter(function (k) {
        return k.use !== 'enc';
      });
    };
    const allJwks = await get(port, '/oauth2/jwks');
    const oneJwks = await get(port, prefix + '/oauth2/jwks');
    note(signing(allJwks.json.keys).some(function (k) {
      return k.kty === 'EC';
    }),
    'D1. the default realm still publishes its EC signing keys',
    allJwks.status);
    note(oneJwks.status === HttpStatus.OK && signing(oneJwks.json.keys)
      .length > 0 &&
         signing(oneJwks.json.keys).every(function (k) {
           return k.kty === 'RSA';
         }),
         'D2. the realm with the list publishes only RSA signing keys',
         JSON.stringify(signing(oneJwks.json.keys).map(function (k) {
           return k.kty + '/' + (k.alg || '');
         })));
    const allDisc = (await get(port,
                               '/.well-known/openid-configuration')).json;
    const oneDisc = (await get(port, prefix +
                               '/.well-known/openid-configuration')).json;
    note(JSON.stringify(oneDisc.id_token_signing_alg_values_supported) ===
         '["RS256"]' &&
         JSON.stringify(oneDisc.userinfo_signing_alg_values_supported) ===
         '["RS256","none"]' &&
         JSON.stringify(oneDisc.introspection_signing_alg_values_supported) ===
         '["RS256"]' &&
         JSON.stringify(oneDisc.authorization_signing_alg_values_supported) ===
         '["RS256"]',
         'D3. its discovery names RS256 alone for what it signs',
         JSON.stringify(oneDisc.id_token_signing_alg_values_supported));
    note(oneDisc.token_endpoint_auth_signing_alg_values_supported
      .indexOf('ES256') >= 0,
    'D4. and still accepts an ES256 client assertion');
    note(allDisc.id_token_signing_alg_values_supported.indexOf('ES256') >= 0,
         'D5. the default realm\'s discovery still names ES256');
    const asked = { id_token_signed_response_alg: 'ES256' };
    const here = applications.clientResponseMetadataProblem(asked);
    const there = realms.run(realms.get(REALM), function () {
      return applications.clientResponseMetadataProblem(asked);
    });
    note(!here && there && there.error === 'invalid_client_metadata',
         'D6. a registration naming ES256 for its ID Tokens is accepted in ' +
         'the default realm and refused in the realm with the list',
         JSON.stringify([here, there]));

    // ==== E. keys.jwksCertificateUrl (#1351) ==============================
    const URL_KEY = 'keys.jwksCertificateUrl';
    const urlRow = config.SETTINGS.filter(function (one) {
      return one.key === URL_KEY;
    })[0] || {};
    note(urlRow.type === 'bool' && urlRow.dflt === false &&
         urlRow.runtime === true && !urlRow.perProcess,
         'E1. the flag is a bool, off by default, runtime, per realm',
         JSON.stringify(urlRow));
    const withChain = function (body) {
      return (body.keys || []).filter(function (k) {
        return Array.isArray(k.x5c) && k.x5c.length > 0;
      });
    };
    // A new realm's RSA key holds its self-signed birth certificate until it
    // is certified, and that is in no register, so certify both realms first:
    // the flag is about a certificate the address can serve.
    const pki = require(ROOT + '/common/pki');
    await pki.ensureScope(REALM);
    const certifiedIn = function (realmId) {
      return !!pki.certificateFor(realmId, 'jose', 'RS256');
    };
    await pki.certifyKeySet(REALM, helpers.stsKeysFor.of(REALM));
    await pki.certifyKeySet('default', helpers.stsKeysFor.of('default'));
    for (let i = 0; i < 80 && !(certifiedIn(REALM) && certifiedIn('default'));
      i++) {
      await new Promise(function (r) {
        setTimeout(r, 100);
      });
    }
    note(certifiedIn(REALM) && certifiedIn('default'),
         'E1a. both realms\' RSA keys are certified, which the rest rests on');
    const before = (await get(port, prefix + '/oauth2/jwks')).json;
    const chains = withChain(before);
    note(chains.length > 0 && chains[0].x5c.length > 1 &&
         !chains.some(function (k) {
           return k.x5u;
         }),
    'E2. off: the keys carry x5c and no x5u', chains.length);
    const beforeSize = JSON.stringify(before).length;
    realms.run(realms.get(REALM), function () {
      config.setOverride(URL_KEY, true);
    });
    const after = (await get(port, prefix + '/oauth2/jwks')).json;
    const named = (after.keys || []).filter(function (k) {
      return k.x5u;
    });
    note(named.length === chains.length && withChain(after).length === 0 &&
         named.every(function (k) {
           return k.x5c === undefined && k.n;
         }),
         'E3. on: every key names its chain by x5u, none carries x5c, and ' +
         'each is still a usable key', named.length + '/' + chains.length);
    const size = JSON.stringify(after).length;
    note(size < beforeSize / 2,
         'E4. and the JWK Set is less than half the size',
         beforeSize + ' -> ' + size);
    const address = new URL(named[0].x5u);
    const chainText = await new Promise(function (resolve, reject) {
      const req = http.request({ host: '127.0.0.1', port: port,
                                 path: address.pathname, method: 'GET' },
      function (res) {
        let text = '';
        res.on('data', function (c) {
          text += c;
        });
        res.on('error', reject);
        res.on('end', function () {
          resolve({ status: res.statusCode, text: text });
        });
      });
      req.on('error', reject);
      req.end();
    });
    const original = chains.filter(function (k) {
      return k.kid === named[0].kid;
    })[0];
    const served = chainText.text.split('-----END CERTIFICATE-----')
      .map(function (part) {
        return part.replace(/-----BEGIN CERTIFICATE-----/g, '')
          .replace(/\s+/g, '');
      }).filter(Boolean);
    note(chainText.status === HttpStatus.OK &&
         JSON.stringify(served) === JSON.stringify(original.x5c),
         'E5. the address answers the same chain the x5c carried',
         chainText.status + ' ' + served.length);
    const unserved = realms.run(realms.get(REALM), function () {
      const certificateHeader =
        require(ROOT + '/common/jose_certificate_header');
      const foreign = { kty: 'RSA', kid: 'x', x5c: [served[0].slice(0, 20)] };
      try {
        return certificateHeader.withCertificateUrls([foreign])[0];
      } catch (e) {
        return { threw: e.message };
      }
    });
    note(Array.isArray(unserved.x5c) && unserved.x5u === undefined,
         'E6. a certificate the address cannot serve is not given a dead link',
         JSON.stringify(unserved).slice(0, 160));
    const defaultKeys = (await get(port, '/oauth2/jwks')).json.keys || [];
    note(defaultKeys.some(function (k) {
      return k.x5c;
    }) && !defaultKeys.some(function (k) {
      return k.x5u;
    }),
    'E7. the default realm is unchanged');

    config.setOverride(URL_KEY, true);
    const defaultNamed = ((await get(port, '/oauth2/jwks')).json.keys || [])
      .filter(function (k) {
        return k.x5u;
      });
    config.clearOverride(URL_KEY);
    note(defaultNamed.length > 0,
         'E8. and the flag works in the default realm too',
         defaultNamed.length);
    const rs256 = realms.run(realms.get(REALM), function () {
      config.setOverride(KEY, 'RS256');
      return JSON.stringify(helpers.withoutUnlistedSigningKeys(named)).length;
    });
    note(rs256 > 0, 'E9. the flag and the allowlist compose', rs256);

    realms.run(realms.get(REALM), function () {
      config.clearOverride(URL_KEY);
      config.clearOverride(KEY);
    });

    // ==== F. ES256K in product, unless listed (#1533, #1577) ==============
    const k1Keys = [{ kty: 'RSA', use: 'sig', kid: 'r' },
      { kty: 'EC', use: 'sig', kid: 'k', crv: 'secp256k1', alg: 'ES256K' },
      { kty: 'EC', use: 'sig', kid: 'kn', crv: 'secp256k1' },
      { kty: 'EC', use: 'sig', kid: 'e', crv: 'P-256', alg: 'ES256' }];
    const k1Doc = function () {
      return { id_token_signing_alg_values_supported: ['RS256', 'ES256',
        'ES256K'],
      token_endpoint_auth_signing_alg_values_supported: ['RS256', 'ES256K'] };
    };
    const asProduct = async function (fn) {
      config.setOverride('global.mode', 'product');
      try {
        return await fn();
      } finally {
        config.clearOverride('global.mode');
      }
    };
    const signsK1 = function () {
      try {
        helpers.signJwtAs({ sub: 'saa' }, 'ES256K', null, {});
        return 'signed';
      } catch (e) {
        return errorCodes.codeOf(e) || e.message;
      }
    };
    note(signsK1() === 'signed' &&
         helpers.signableJwsAlgs().indexOf('ES256K') >= 0 &&
         helpers.withoutUnlistedSigningKeys(k1Keys) === k1Keys &&
         JSON.stringify(helpers.withoutUnlistedSigningAlgs(k1Doc())) ===
         JSON.stringify(k1Doc()),
         'F1. development with no list: ES256K is offered, published and ' +
         'signed with, as before');
    const product = await asProduct(async function () {
      let asyncK1 = '';
      try {
        await helpers.signJwtAsAsync({ sub: 'saa' }, 'ES256K', null, {});
        asyncK1 = 'signed';
      } catch (e) {
        asyncK1 = errorCodes.codeOf(e) || e.message;
      }
      return {
        listed: helpers.signingAlgListed('ES256K'),
        sync: signsK1(),
        async: asyncK1,
        es256: /^eyJ/.test(String(helpers.signJwtAs({ sub: 'saa' }, 'ES256',
                                                   null, {}))),
        signable: helpers.signableJwsAlgs(),
        keys: helpers.withoutUnlistedSigningKeys(k1Keys).map(function (k) {
          return k.kid;
        }),
        doc: helpers.narrowSigningAlgs(k1Doc()),
        usable: helpers.usableSigningAlg('ES256K')
      };
    });
    note(product.listed === false && product.sync === 'STS-KEYS-0166' &&
         product.async === 'STS-KEYS-0166' && product.es256,
         'F2. product with no list refuses an ES256K signature, ' +
         'synchronously and asynchronously, STS-KEYS-0166, and still signs ' +
         'ES256', JSON.stringify([product.sync, product.async]));
    note(product.signable.indexOf('ES256K') < 0 &&
         product.signable.indexOf('ES256') >= 0,
         'F3. ES256K is not a choice a client may register for',
         JSON.stringify(product.signable));
    note(JSON.stringify(product.keys) === '["r","e"]',
         'F4. the JWK Set loses the secp256k1 key, named by alg or by curve',
         JSON.stringify(product.keys));
    note(JSON.stringify(product.doc.id_token_signing_alg_values_supported) ===
         '["RS256","ES256"]' &&
         product.doc.token_endpoint_auth_signing_alg_values_supported
           .indexOf('ES256K') < 0,
         'F5. what it signs and what it accepts both lose ES256K (11.6.1)',
         JSON.stringify(product.doc));
    note(product.usable !== 'ES256K',
         'F6. a setting naming ES256K signs with the default instead',
         product.usable);
    const listedK1 = await asProduct(async function () {
      config.setOverride(KEY, 'RS256,ES256K');
      try {
        return { sync: signsK1(),
                 keys: helpers.withoutUnlistedSigningKeys(k1Keys).length };
      } finally {
        config.clearOverride(KEY);
      }
    });
    note(listedK1.sync === 'signed' && listedK1.keys === 3,
         'F7. product with a list naming ES256K signs with it and publishes ' +
         'its keys', JSON.stringify(listedK1));
    const K1REALM = 'saak1';
    realms.create({ id: K1REALM });
    realms.run(realms.get(K1REALM), function () {
      config.setOverride('global.mode', 'product');
    });
    const k1Prefix = '/realm/' + K1REALM;
    const k1Jwks = await get(port, k1Prefix + '/oauth2/jwks');
    const k1Disc = await get(port, k1Prefix +
                             '/.well-known/openid-configuration');
    const devJwks = await get(port, '/oauth2/jwks');
    const hasK1 = function (body) {
      return ((body && body.keys) || []).some(function (k) {
        return k.use !== 'enc' && (k.alg === 'ES256K' || k.crv === 'secp256k1');
      });
    };
    note(k1Jwks.status === HttpStatus.OK && !hasK1(k1Jwks.json) && hasK1(devJwks
      .json),
         'F8. over HTTP, a realm in product mode publishes no secp256k1 ' +
         'signing key and the default realm still does',
         k1Jwks.status + ' ' + hasK1(k1Jwks.json) + ' ' +
         hasK1(devJwks.json));
    note(k1Disc.status === HttpStatus.OK &&
         ['id_token', 'userinfo', 'introspection', 'authorization']
           .every(function (what) {
             const list = k1Disc.json[what + '_signing_alg_values_supported'];
             return Array.isArray(list) && list.indexOf('ES256K') < 0;
           }),
         'F9. and its discovery names ES256K for nothing it signs',
         k1Disc.status + ' ' + JSON.stringify(
           (k1Disc.json || {}).id_token_signing_alg_values_supported));
    // ==== ES256K ACCEPTED IN PRODUCT ONLY WHERE A LIST NAMES IT (11.6.1) ===
    note(k1Disc.status === HttpStatus.OK &&
         ['dpop', 'token_endpoint_auth', 'request_object']
           .every(function (what) {
             const list = k1Disc.json[what + '_signing_alg_values_supported'];
             return !Array.isArray(list) || list.indexOf('ES256K') < 0;
           }) &&
         Array.isArray(k1Disc.json.dpop_signing_alg_values_supported) &&
         k1Disc.json.dpop_signing_alg_values_supported.indexOf('ES256') >= 0,
         'F10. and names ES256K for nothing it accepts, DPoP among them',
         JSON.stringify((k1Disc.json || {}).dpop_signing_alg_values_supported));
    const policy = stsCrypto.signaturePolicy;
    const accepts = function () {
      const cause = policy.acceptCause('jose', 'ES256K');
      return cause ? cause.code : 'accepted';
    };
    const accepting = await asProduct(async function () {
      const out = { bare: accepts(),
                    es256: policy.acceptCause('jose', 'ES256') === null,
                    cose: (policy.acceptCause('cose', '-47') || {}).code ||
                          'accepted' };
      config.setOverride('keys.acceptedSigningAlgorithms',
                         'RS256,ES256,ES256K');
      out.acceptList = accepts();
      config.clearOverride('keys.acceptedSigningAlgorithms');
      config.setOverride(KEY, 'RS256,ES256K');
      out.signList = accepts();
      config.clearOverride(KEY);
      return out;
    });
    note(accepting.bare === 'STS-KEYS-0179' && accepting.es256 &&
         accepting.cose === 'STS-KEYS-0181',
         'F11. product with no list refuses a JWS or COSE signature in ' +
         'ES256K before any key operation, and still accepts ES256',
         JSON.stringify(accepting));
    note(accepting.acceptList === 'accepted' &&
         accepting.signList === 'accepted' && accepts() === 'accepted',
         'F12. it is accepted where keys.acceptedSigningAlgorithms or ' +
         'keys.signingAlgorithms names it, and in development',
         JSON.stringify(accepting));
    const nodeCrypto = require('crypto');
    const k1 = nodeCrypto.generateKeyPairSync('ec',
                                              { namedCurve: 'secp256k1' });
    const p256 = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'prime256v1' });
    const ECDSA = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
    const octets = Buffer.from('<SignedInfo/>');
    const xmlVerifies = function (pair) {
      const sig = nodeCrypto.sign('sha256', octets,
        { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
      return stsCrypto.verifyXmlSignatureValue(ECDSA, pair.publicKey, octets,
                                               sig);
    };
    const xml = await asProduct(async function () {
      const out = { k1: xmlVerifies(k1), p256: xmlVerifies(p256) };
      config.setOverride('keys.acceptedSigningAlgorithms',
                         'RS256,ES256,ES256K');
      out.listed = xmlVerifies(k1);
      config.clearOverride('keys.acceptedSigningAlgorithms');
      return out;
    });
    note(xml.k1 === false && xml.p256 === true && xml.listed === true &&
         xmlVerifies(k1) === true,
         'F13. an XML signature on secp256k1 verifies in product only ' +
         'where ES256K is listed, P-256 always, and secp256k1 in development',
         JSON.stringify(xml));
    // THE CRYPTO REPORT IS THE DISCOVERY DOCUMENT READ TWICE: in a product
    // realm it lists, for every signing list it shares with RFC 8414 and
    // OpenID Connect Discovery, exactly what discovery publishes. It listed
    // ES256K in the request object and DPoP rows after #1577 took it out of
    // discovery (tests/protocol/admin_api.js, product mode).
    const cryptoMetadata = require(ROOT + '/admin-ui/crypto_metadata');
    const k1As = await get(port, k1Prefix +
                           '/.well-known/oauth-authorization-server');
    const reported = realms.run(realms.get(K1REALM), function () {
      const family = cryptoMetadata.FAMILIES.filter(function (one) {
        return one.name === 'OAuth2 / OIDC';
      })[0];
      const out = {};
      (family ? family.algorithms() : []).forEach(function (one) {
        out[one[0]] = one[1];
      });
      return out;
    });
    const pairs = [
      ['ID Token, when a client registers one', k1Disc.json,
       'id_token_signing_alg_values_supported'],
      ['UserInfo response', k1Disc.json,
       'userinfo_signing_alg_values_supported'],
      ['JWT introspection response (RFC 9701)', k1As.json,
       'introspection_signing_alg_values_supported'],
      ['Request object signature (RFC 9101)', k1As.json,
       'request_object_signing_alg_values_supported'],
      ['DPoP proof', k1As.json, 'dpop_signing_alg_values_supported']];
    // `none` is published where an unsigned answer or object is taken, and
    // is not a signature: compared without it on both sides.
    const signed = function (list) {
      return (list || []).filter(function (alg) {
        return alg !== 'none';
      });
    };
    const drift = pairs.filter(function (one) {
      return JSON.stringify(signed(reported[one[0]])) !==
        JSON.stringify(signed((one[1] || {})[one[2]]));
    }).map(function (one) {
      return one[0] + ': ' + JSON.stringify(reported[one[0]]) + ' vs ' +
        JSON.stringify((one[1] || {})[one[2]]);
    });
    note(k1As.status === HttpStatus.OK && drift.length === 0 &&
         (reported['Request object signature (RFC 9101)'] || [])
           .indexOf('ES256K') < 0,
         'F14. in product the crypto report lists what discovery publishes, ' +
         'ES256K out of the request object and DPoP rows too',
         drift.join('; ') || k1As.status);
    realms.run(realms.get(K1REALM), function () {
      config.clearOverride('global.mode');
    });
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
  const out = path.join(os.tmpdir(), 'saa-' + process.pid + '-' +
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
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', SAA_ROOT: ROOT, SAA_OUT: out }),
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
  name: 'signing_algorithm_allowlist',
  describe: 'keys.signingAlgorithms (#1348): a realm limited to named ' +
            'signing algorithms publishes, advertises and signs only those, ' +
            'accepts what it always did from clients, and empty changes ' +
            'nothing; keys.jwksCertificateUrl (#1351) names a key\'s chain by ' +
            'x5u; product leaves ES256K out unless listed, signing (#1533) ' +
            'and verifying (ASVS 5.0.0 11.6.1)',
  run: run
};
