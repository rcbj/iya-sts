// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pq_signature_surfaces.js
//
// ===========================================================================
// THE POST-QUANTUM SECTION'S SIGNATURE ROWS AGREE WITH THE POLICY (#2755).
//
// `/admin/crypto-metadata`'s *Post-quantum readiness* tab drew a HAND-KEPT
// list of signature surfaces, and it fell behind the code by a release: it
// called access tokens "RS256, always", DPoP, every XML signature, X.509,
// verifiable credentials and WebAuthn classical after #1368's signature
// policy let each of them sign or accept ML-DSA, and counted "six"
// composites when there were seven. Every row is read now
// (`CryptoMetadata.signatureSurfaces()`); this holds each one to what the
// policy and the signers answer on their own, and moves settings to show the
// state FOLLOWS them — a hand-written row passes the first half and fails
// the second.
//
//   A. Every algorithm a row lists as post-quantum is one in the policy,
//      and each row's state is what its own lists make it.
//   B. The rows the policy answers directly: ID Token, UserInfo, JWKS,
//      access tokens, DPoP and WebAuthn, against `describe()`, the token
//      endpoint's own choice and the WebAuthn request.
//   C. The composite count is read, not written.
//   D. The state follows the settings: an ML-DSA access token is in force;
//      `keys.postQuantumSigning` off leaves every JOSE row classical; a
//      classical WebAuthn list is classical; an XML surface signs ML-DSA
//      only under the hybrid-groups model.
//   E. Key establishment's TLS row names the groups `tls.groups` holds.
//
// Settings are CLEARED rather than written back, this suite's rule.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const oauth2 = require('../oauth-oidc/oauth2');
const dpop = require('../oauth-oidc/dpop');
const webauthnPolicy = require('../authn/webauthn_policy');
const cryptoMetadata = require('../admin-ui/crypto_metadata');

const log = require('bunyan').createLogger({
  name: 'pq_signature_surfaces',
  level: process.env.LOG_LEVEL || 'info' });

/**
 * The names the policy marks post-quantum or composite, on any surface,
 * lowercased: each row's spelling, its id and an XML URI's fragment.
 *
 * @returns the set
 */
function pqNames() {
  log.debug("Entering pqNames().");
  const out = new Set();
  const surfaces = stsCrypto.signaturePolicy.describe().surfaces;
  Object.keys(surfaces).forEach(function (surface) {
    surfaces[surface].rows.forEach(function (row) {
      if (row.pqc) {
        out.add(String(row.spelling).toLowerCase());
        out.add(String(row.id).toLowerCase());
        out.add(String(String(row.spelling).split('#')[1] || '')
          .toLowerCase());
      }
    });
  });
  out.delete('');
  log.debug("Leaving pqNames(). " + out.size);
  return out;
}

/**
 * The post-quantum names a surface signs with, or accepts, now.
 *
 * @param surface - a policy surface
 * @param member - `signs` or `accepts`
 * @returns the spellings
 */
function pqWhere(surface, member) {
  log.debug("Entering pqWhere().");
  const out = stsCrypto.signaturePolicy.describe().surfaces[surface].rows
    .filter(function (row) {
      return row.pqc && row[member];
    }).map(function (row) {
      return String(row.spelling);
    });
  log.debug("Leaving pqWhere(). " + out.length);
  return out;
}

/**
 * @param list - a list of names
 * @param allowed - the names to keep
 * @returns `list`'s names that `allowed` holds, in `list`'s order
 */
function within(list, allowed) {
  log.debug("Entering within().");
  log.debug("Leaving within().");
  return list.filter(function (one) {
    return allowed.indexOf(one) >= 0;
  });
}

/**
 * The signature rows, by key; the XML rows by their surface label.
 *
 * @returns key → row
 */
function rowsByKey() {
  log.debug("Entering rowsByKey().");
  const out = {};
  cryptoMetadata.postQuantum().signatures.forEach(function (row) {
    out[row.key === 'xml' ? row.surface : row.key] = row;
  });
  log.debug("Leaving rowsByKey(). " + Object.keys(out).length);
  return out;
}

/**
 * Sets a setting for the length of `fn`, then clears it.
 *
 * @param settings - key → value
 * @param fn - what to run meanwhile
 * @returns what `fn` returned
 */
function withSettings(settings, fn) {
  log.debug("Entering withSettings().");
  Object.keys(settings).forEach(function (key) {
    config.setOverride(key, settings[key]);
  });
  try {
    const out = fn();
    log.debug("Leaving withSettings().");
    return out;
  } finally {
    Object.keys(settings).forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

/**
 * Says what is wrong with one row's state against its own lists, or ''.
 *
 * @param row - a signature row
 * @param pq - `pqNames()`
 * @returns the problem, or ''
 */
function stateProblem(row, pq) {
  log.debug("Entering stateProblem().");
  const notPq = row.postQuantum.filter(function (name) {
    return !pq.has(String(name).toLowerCase());
  });
  if (notPq.length) {
    log.debug("Leaving stateProblem(). Not post-quantum.");
    return row.surface + ' lists ' + notPq.join(', ') +
      ' as post-quantum; the policy does not';
  }
  const inForcePq = row.inForce.some(function (name) {
    return pq.has(String(name).toLowerCase());
  });
  const expected = inForcePq ? 'in-force'
    : row.postQuantum.length ? 'available' : 'classical';
  log.debug("Leaving stateProblem().");
  return row.state === expected ? ''
    : row.surface + ' says ' + row.state + ', its lists make it ' + expected;
}

async function run(t) {
  log.debug("Entering run().");
  const pq = pqNames();

  // A. Every row, against its own lists and the policy's names.
  const rows = cryptoMetadata.postQuantum().signatures;
  const problems = rows.map(function (row) {
    return stateProblem(row, pq);
  }).filter(Boolean);
  t.check(rows.length >= 14 && problems.length === 0,
          'A. every signature row lists only post-quantum names and its ' +
          'state is what they make it', problems.join('; ') || rows.length);
  t.check(rows.every(function (row) {
    return typeof row.how === 'string' && row.how.length > 0 &&
      typeof row.surface === 'string' && row.surface.indexOf('{{') < 0 &&
      Array.isArray(row.settings) && row.settings.length > 0;
  }), 'A. every row has its surface, its prose and the settings that ' +
      'decide it');

  // B. The rows the policy answers directly.
  const by = rowsByKey();
  const joseSigns = pqWhere('jose', 'signs');
  t.equal(JSON.stringify(by.idToken.postQuantum),
          JSON.stringify(within(joseSigns, oauth2.ID_TOKEN_SIGNING_ALGS)),
          'B. ID Token: what the policy signs, within the advertised list');
  t.equal(JSON.stringify(by.userInfo.postQuantum),
          JSON.stringify(within(joseSigns, oauth2.USERINFO_SIGNING_ALGS)),
          'B. UserInfo: the same, within its own list');
  t.equal(JSON.stringify(by.jwks.postQuantum),
          JSON.stringify(stsCrypto.postQuantumSigningOn()
            ? stsCrypto.PQ_JOSE_ALGS : []),
          'B. JWKS: a key for every post-quantum JOSE algorithm while ' +
          'post-quantum signing is on');
  const tokenAlgs = [oauth2.accessTokenAlg(), oauth2.refreshTokenAlg()]
    .filter(function (one, i, all) {
      return all.indexOf(one) === i;
    });
  t.equal(JSON.stringify(by.accessTokens.inForce), JSON.stringify(tokenAlgs),
          'B. access and refresh tokens: in force is what the token ' +
          'endpoint signs with');
  t.equal(JSON.stringify(by.dpop.postQuantum),
          JSON.stringify(within(pqWhere('jose', 'accepts'),
                                dpop.SIGNING_ALGS)),
          'B. DPoP: every post-quantum algorithm the policy accepts');
  t.check(by.dpop.postQuantum.length > 0 && by.dpop.state === 'available',
          'B. DPoP is not "classical" by default: an AKP key binds ' +
          '(RFC 9964)', by.dpop.state);
  t.equal(JSON.stringify(by.webauthn.postQuantum),
          JSON.stringify(webauthnPolicy.algorithmsOffered().map(String)
            .filter(function (name) {
              return webauthnPolicy.PQC_ALGS.indexOf(name) >= 0;
            })),
          'B. WebAuthn: the post-quantum algorithms the request names, in ' +
          'its order');

  // C. The composite count.
  const section = cryptoMetadata.postQuantum();
  const count = Object.keys(stsCrypto.PQ_JOSE_COMPOSITES).length;
  t.check(section.algorithms.composite.length === count &&
          section.algorithms.what.indexOf('The ' + count + ' COMPOSITES') >=
            0 && section.algorithms.what.indexOf('{{') < 0,
          'C. the composite count is read: ' + count,
          section.algorithms.what.slice(0, 260));

  // D. The state follows the settings.
  const mlDsa = withSettings({ 'oauth2.accessTokenSigningAlg': 'ML-DSA-65',
                               'oauth2.refreshTokenSigningAlg':
                                 'access-token' },
                             function () {
                               return rowsByKey().accessTokens;
                             });
  t.check(mlDsa.state === 'in-force' &&
          mlDsa.inForce.indexOf('ML-DSA-65') >= 0,
          'D. an ML-DSA access token is in force', JSON.stringify(mlDsa));
  const off = withSettings({ 'keys.postQuantumSigning': false },
                           function () {
                             return rowsByKey();
                           });
  const stillPq = ['idToken', 'userInfo', 'jwks', 'accessTokens', 'dpop',
                   'credentials', 'mdoc'].filter(function (key) {
    return off[key].state !== 'classical';
  });
  t.check(stillPq.length === 0,
          'D. keys.postQuantumSigning off leaves every JOSE and COSE row ' +
          'classical', stillPq.join(', '));
  const classical = withSettings({ 'webauthn.algorithms': 'ES256,RS256' },
                                 function () {
                                   return rowsByKey().webauthn;
                                 });
  t.check(classical.state === 'classical' &&
          classical.postQuantum.length === 0,
          'D. a classical WebAuthn request is classical',
          JSON.stringify(classical));
  const xmlLabel = 'XML signatures — SAML 2.0';
  const perAlgorithm = withSettings({ 'saml2.signatureAlgorithm':
                                        'ml-dsa-65',
                                      'keys.signerModel': 'per-algorithm' },
                                    function () {
                                      return rowsByKey()[xmlLabel];
                                    });
  const groups = withSettings({ 'saml2.signatureAlgorithm': 'ml-dsa-65',
                                'keys.signerModel': 'hybrid-groups' },
                              function () {
                                return rowsByKey()[xmlLabel];
                              });
  t.check(!!perAlgorithm && !!groups &&
          perAlgorithm.inForce.join() === 'rsa-sha256' &&
          perAlgorithm.state !== 'in-force' &&
          groups.inForce.join() === 'ml-dsa-65' &&
          groups.state === 'in-force',
          'D. an XML surface signs ML-DSA only under the hybrid-groups ' +
          'model, and says so',
          JSON.stringify({ perAlgorithm: perAlgorithm, groups: groups }));

  // E. The TLS row names what `tls.groups` holds.
  const tls = cryptoMetadata.postQuantum().keyEstablishment.surfaces
    .filter(function (row) {
      return /^TLS/.test(row.surface);
    })[0];
  const hybrids = String(config.value('tls.groups') || '').split(/[:/]/)
    .map(function (one) {
      return one.trim();
    }).filter(function (one) {
      return /MLKEM/i.test(one);
    });
  t.check(!!tls && (hybrids.length
    ? tls.state === 'pq' && tls.how.indexOf(hybrids.join(', ')) >= 0
    : tls.state === 'classical'),
          'E. the TLS row names the hybrid groups tls.groups holds',
          tls && tls.how);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'post-quantum signature surfaces',
  describe: 'the crypto report\'s post-quantum signature rows are read from ' +
            'the signature policy and follow the settings (#2755)',
  run: run
};
