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
//   F. A row says what its SIGNER would do, in the states the defaults do
//      not show (#2767): a `keys.signingAlgorithms` list narrows the JWKS; an
//      OpenID4VP request object refused is not in force, and neither is an
//      mdoc the COSE list refuses, or a credential the JOSE list does
//      (#2771); an HTTP message signature follows its own setting, which no
//      JOSE list narrows; an XML surface whose key is not certified reports what signs instead
//      and asks for no certificate; a federation statement is the current
//      key's; an SVID is the SPIFFE Issuing CA's, with its alternative key;
//      and an XML surface's accepted algorithms are available, never in
//      force.
//
// Settings are CLEARED rather than written back, this suite's rule.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const oauth2 = require('../oauth-oidc/oauth2');
const dpop = require('../oauth-oidc/dpop');
const helpers = require('../common/helpers');
const pki = require('../common/pki');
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
 * Sets a setting for the length of `fn`, then clears it. They are set in the
 * order given, because a write rule judges a choice against the lists as they
 * stand; a refused write throws, or the case would assert the default.
 *
 * @param settings - key → value
 * @param fn - what to run meanwhile
 * @returns what `fn` returned
 */
function withSettings(settings, fn) {
  log.debug("Entering withSettings().");
  try {
    Object.keys(settings).forEach(function (key) {
      const set = config.setOverride(key, settings[key]);
      if (set && set.ok === false) {
        throw new Error(key + ' was refused: ' + (set.errors || []).join(' '));
      }
    });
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

/**
 * The rows of a report built over stand-ins for some of its modules.
 *
 * @param over - the dependencies to replace
 * @returns key → row
 */
function rowsOver(over) {
  log.debug("Entering rowsOver().");
  const Report = cryptoMetadata.CryptoMetadata;
  const out = {};
  new Report(Object.assign({}, Report.defaultDeps(), over))
    .signatureSurfaces().forEach(function (row) {
      out[row.key === 'xml' ? row.surface : row.key] = row;
    });
  log.debug("Leaving rowsOver().");
  return out;
}

/**
 * Runs `fn` with the certificate authority answering `held` for every
 * published certificate, counting the XML certificates asked for.
 *
 * @param held - the certificate, or null for none
 * @param fn - what to run meanwhile
 * @returns `{ out, asked }`
 */
function withXmlCertificate(held, fn) {
  log.debug("Entering withXmlCertificate().");
  const published = pki.publishedCertificateFor;
  const certify = pki.certifyXmlComposite;
  let asked = 0;
  pki.publishedCertificateFor = function () {
    log.debug("Entering publishedCertificateFor().");
    log.debug("Leaving publishedCertificateFor().");
    return held;
  };
  pki.certifyXmlComposite = function () {
    log.debug("Entering certifyXmlComposite().");
    asked++;
    log.debug("Leaving certifyXmlComposite().");
    return Promise.resolve({ ok: false, errors: ['not in this test'] });
  };
  try {
    const out = fn();
    log.debug("Leaving withXmlCertificate().");
    return { out: out, asked: asked };
  } finally {
    pki.publishedCertificateFor = published;
    pki.certifyXmlComposite = certify;
  }
}

/**
 * F. What each signer would do, in the states the defaults do not show.
 *
 * @param t - the test
 */
function signersAnswer(t) {
  log.debug("Entering signersAnswer().");
  const policy = stsCrypto.signaturePolicy;
  const row = function (key, settings) {
    log.debug("Entering row(). " + key);
    log.debug("Leaving row().");
    return withSettings(settings, function () {
      return rowsByKey()[key];
    });
  };
  const is = function (what, one, state, inForce) {
    log.debug("Entering is().");
    t.check(!!one && one.state === state &&
            one.inForce.join() === inForce.join(), what, JSON.stringify(one));
    log.debug("Leaving is().");
  };

  // The JWKS.
  is('F. JWKS: a keys.signingAlgorithms list withdraws every post-quantum ' +
     'key it leaves out', row('jwks', { 'keys.signingAlgorithms': 'RS256' }),
     'classical', []);
  is('F. JWKS: and publishes the one it lists',
     row('jwks', { 'keys.signingAlgorithms': 'RS256,ML-DSA-65' }),
     'in-force', ['ML-DSA-65']);

  // OpenID4VP request objects.
  const vp = { 'oid4vp.requestObjectSigningAlgorithm': 'ML-DSA-87',
               'oid4vp.x509SigningAlgorithm': 'ML-DSA-44' };
  const signed = row('otherJws', vp);
  t.check(signed.inForce.indexOf('ML-DSA-87') >= 0 &&
          signed.inForce.indexOf('ML-DSA-44') >= 0,
          'F. an OpenID4VP request object\'s ML-DSA choice is in force',
          JSON.stringify(signed));
  [{ 'oid4vc.walletCompatibility': true },
   { 'keys.signingAlgorithms': 'RS256' },
   { 'keys.postQuantumSigning': false }].forEach(function (refusing) {
    const refused = row('otherJws', Object.assign({}, vp, refusing));
    t.check(refused.state !== 'in-force' &&
            !refused.inForce.some(function (alg) {
              return /^ML-DSA/.test(alg);
            }), 'F. and not while ' + Object.keys(refusing)[0] + ' refuses it',
            JSON.stringify(refused));
  });

  // HTTP message signatures.
  const http = 'oauth2.httpSignatureResponseAlg';
  is('F. HTTP signatures: keys.pqcOnly does not replace the ES256 a ' +
     'response is signed with', row('httpSignatures', { 'keys.pqcOnly': true }),
     'available', ['ES256']);
  is('F. HTTP signatures: no JOSE list replaces an ML-DSA one',
     row('httpSignatures', { [http]: 'ML-DSA-65',
                             'keys.signingAlgorithms': 'RS256' }),
     'in-force', ['ML-DSA-65']);
  is('F. HTTP signatures: post-quantum signing off leaves the response ' +
     'unsigned', row('httpSignatures', { [http]: 'ML-DSA-65',
                                         'keys.postQuantumSigning': false }),
     'classical', []);

  // Credentials and mdocs.
  is('F. credentials: ML-DSA signs where keys.signingAlgorithms lists it',
     row('credentials', { 'oid4vci.credentialSigningAlgorithm': 'ML-DSA-65',
                          'keys.signingAlgorithms': 'RS256,ML-DSA-65' }),
     'in-force', ['ML-DSA-65']);
  is('F. credentials: and nothing does where it does not (#2771)',
     row('credentials', { 'oid4vci.credentialSigningAlgorithm': 'ML-DSA-65',
                          'keys.signingAlgorithms': 'RS256' }),
     'classical', []);
  const mdoc = 'oid4vci.mdocSigningAlgorithm';
  const composite = 'ML-DSA-65-ES384';
  is('F. mdoc: a composite the setting chose is in force with an empty ' +
     'cose.algorithms', row('mdoc', { [mdoc]: composite }), 'in-force',
     [composite]);
  const refusedMdoc = row('mdoc', { [mdoc]: 'ML-DSA-65',
                                    'cose.algorithms': 'ES256' });
  is('F. mdoc: one cose.algorithms refuses is not', refusedMdoc, 'classical',
     []);
  t.check(row('mdoc', {}).postQuantum.indexOf(composite) >= 0,
          'F. mdoc: the composites the setting may choose are available');

  // XML, before and after the key is certified.
  const label = 'XML signatures — SAML 2.0';
  const xml = { 'saml2.xmlComposites': composite,
                'saml2.signatureAlgorithm': composite.toLowerCase() };
  const before = withXmlCertificate(null, function () {
    return row(label, xml);
  });
  t.check(before.out.state === 'available' &&
          before.out.inForce.join() === 'rsa-sha256' &&
          before.out.how.indexOf(composite.toLowerCase()) >= 0 &&
          before.out.how.indexOf('{{') < 0 && before.asked === 0,
          'F. XML: an uncertified composite is not in force, the row says ' +
          'what signs meanwhile, and reading it asks for no certificate',
          JSON.stringify(before));
  const after = withXmlCertificate({ certificatePem: 'AAAA', chainPem: [] },
                                   function () {
                                     return row(label, xml);
                                   });
  t.check(after.out.state === 'in-force' &&
          after.out.inForce.join() === composite.toLowerCase() &&
          after.out.postQuantum.filter(function (name) {
            return name.toLowerCase() === composite.toLowerCase();
          }).length === 1,
          'F. XML: certified, it is in force, and listed once',
          JSON.stringify(after));
  const plain = row(label, {});
  const unlisted = row(label, { 'saml2.signatureAlgorithm':
                                  composite.toLowerCase() });
  t.check(unlisted.how === plain.how && before.out.how !== plain.how &&
          unlisted.inForce.join() === 'rsa-sha256',
          'F. XML: a composite the surface does not list is refused, not ' +
          'waited for', JSON.stringify(unlisted));

  // XML, what is accepted.
  const accepted = policy.describe().surfaces.xml.rows.filter(function (one) {
    return one.pqc === 'pq' && one.accepts;
  }).map(function (one) {
    return String(one.spelling).split('#')[1];
  });
  t.check(accepted.length > 0 && plain.state === 'available' &&
          plain.postQuantum.join() === accepted.join() &&
          plain.inForce.join() === 'rsa-sha256',
          'F. XML: the post-quantum methods a surface accepts are available, ' +
          'and none is in force', JSON.stringify(plain));
  is('F. XML: and an accept list without them is classical',
     row(label, { 'saml.acceptedSignatureAlgorithms': 'RS256' }),
     'classical', ['rsa-sha256']);

  // OpenID Federation and SPIFFE, over stand-ins: a current key, and a
  // hybrid, a post-quantum and no hierarchy.
  const statement = rowsOver({ loadFederationKeys: function () {
    log.debug("Entering loadFederationKeys().");
    log.debug("Leaving loadFederationKeys().");
    return { view: function () {
      log.debug("Entering view().");
      log.debug("Leaving view().");
      return [{ state: 'next', alg: 'ES512' },
              { state: 'current', alg: 'ML-DSA-65' }];
    } };
  } }).otherJws;
  t.check(statement.state === 'in-force' &&
          statement.inForce.indexOf('ML-DSA-65') >= 0 &&
          statement.inForce.indexOf('ES512') < 0,
          'F. a federation statement is signed with the CURRENT key, ' +
          'whatever oidfed.signingAlg says of the next',
          JSON.stringify(statement));
  const svid = function (issuer) {
    log.debug("Entering svid().");
    log.debug("Leaving svid().");
    return rowsOver({ pki: Object.assign({}, pki, {
      describeIssuer: function () {
        log.debug("Entering describeIssuer().");
        log.debug("Leaving describeIssuer().");
        return issuer;
      } }) }).spiffe;
  };
  const hybrid = svid({ keyAlg: 'ec-p256', altKeyAlg: 'ml-dsa-87' });
  t.check(hybrid.state === 'in-force' &&
          hybrid.inForce.slice(0, 2).join() === 'ec-p256,ml-dsa-87',
          'F. SPIFFE: a hybrid Issuing CA signs an SVID with both keys',
          JSON.stringify(hybrid));
  const classical = svid({ keyAlg: 'ec-p384', altKeyAlg: null });
  t.check(classical.state === 'available' &&
          classical.inForce[0] === 'ec-p384' &&
          classical.postQuantum.every(function (id) {
            return !pki.listenerUnreadableKeyAlg(id);
          }), 'F. SPIFFE: a classical one leaves what a hierarchy can be ' +
              'built with available, and no composite',
          JSON.stringify(classical));
  log.debug("Leaving signersAnswer().");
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
            ? stsCrypto.PQ_JOSE_ALGS.filter(helpers.signingAlgListed) : []),
          'B. JWKS: a key for every post-quantum JOSE algorithm the realm ' +
          'lists, while post-quantum signing is on');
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
  // Under the groups model, with no certified XML group key here: what signs
  // is still rsa-sha256, and the row says what it waits for (#2767).
  const groups = withXmlCertificate(null, function () {
    return withSettings({ 'saml2.signatureAlgorithm': 'ml-dsa-65',
                          'keys.signerModel': 'hybrid-groups' },
                        function () {
                          return rowsByKey()[xmlLabel];
                        });
  }).out;
  t.check(!!perAlgorithm && !!groups &&
          perAlgorithm.inForce.join() === 'rsa-sha256' &&
          perAlgorithm.state !== 'in-force' &&
          groups.inForce.join() === 'rsa-sha256' &&
          groups.state === 'available' &&
          groups.how !== perAlgorithm.how &&
          groups.how.indexOf('ml-dsa-65') >= 0,
          'D. an XML surface signs ML-DSA only under the hybrid-groups ' +
          'model and with a certified key, and says which is missing',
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

  // F. The signers' own answers.
  signersAnswer(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'post-quantum signature surfaces',
  describe: 'the crypto report\'s post-quantum signature rows are read from ' +
            'the signature policy and follow the settings (#2755)',
  run: run
};
