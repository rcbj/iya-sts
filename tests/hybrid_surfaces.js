// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: hybrid_surfaces.js
//
// ===========================================================================
// THE HYBRIDS ON EVERY POST-QUANTUM SIGNATURE SURFACE (#2632, #2633, #2634),
// in process.
//
// rcbj chose on 2026-12-11 to carry ML-DSA-87-ES384 and ML-DSA-65-ES384 —
// `algorithm_registry.hybridNames()` — to every place this service signs or
// verifies with a post-quantum algorithm, or to say why a place cannot take
// them. This file is the guard that keeps that true as surfaces are added:
//
//   A. THE REGISTRY'S SURFACES. Each surface on which any post-quantum row
//      has a spelling is SUPPORTED for both hybrids (the row has a spelling
//      there), PENDING (a named ticket brings it; either answer passes, and
//      the ticket's change removes the entry), or EXEMPT with its reason
//      (the row must have NO spelling there — an identifier this service
//      invented would be a signature nothing else can verify).
//   B. THE LISTS. Every list that names the pure ML-DSA sets for a purpose
//      names the hybrids too: the OpenID Federation key, an application's
//      AKP DID key, pinned signers, policy exports, EST's csrattrs, the two
//      setting enums, the passkey picker and the post-quantum passkey set.
//   C. THEY WORK where the lists send them: a Federation Entity Key is made
//      and signs; an AKP DID key naming a hybrid is accepted and one naming
//      another composite is not; a policy-export key is certified under
//      RFC 10073's SPKI; EST offers RFC 10073's OIDs.
//   D. THE NEXT LIST. A service source that spells out ML-DSA-44, -65 and
//      -87 must also name the hybrids (or read `hybridNames()`,
//      `compositeJoseNames()` (#2685) or `provisionalCoseIds()`, or carry
//      RFC 10073's ids), or be in
//      `FILE_EXEMPTIONS` with its reason — so a list written tomorrow cannot
//      quietly leave them out.
//   E. THE OTHER SURFACES, outside the registry: what each is, and the
//      cheap assertion that the exemption still holds.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const registry = require('../common/crypto_impl/algorithm_registry');
const pqcX509 = require('../common/crypto_impl/pqc_x509');
const config = require('../common/config');
const helpers = require('../common/helpers');
const applications = require('../common/applications');
const pki = require('../common/pki');
const pqJose = require('../common/pq_jose');
const passkeyPolicy = require('../common/passkey_policy');
const signerGroups = require('../common/signer_groups');
const policyTransfer = require('../admin-core/policy_transfer');
const estCodec = require('../est/est_codec');

const log = require('bunyan').createLogger({ name: 'hybrid_surfaces',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// A. Each registry surface a post-quantum row reaches, for the hybrids.
// `supported`: the row must have a spelling there. `pending`: a ticket
// brings it, and either answer passes until that ticket removes the entry.
// `exempt`: the row must have NO spelling there, for the reason given.
const SURFACE_RULES = {
  jose: { supported: 'JWS, DPoP, JWKS (draft-ietf-jose-pq-composite-sigs)' },
  cose: { supported: 'verification, passkeys (#2630), the vc+cose ' +
                     'COSE_Sign1 (#2635) and a status-list CWT (#2686)' },
  x509: { supported: 'RFC 10073' },
  httpsig: { supported: 'RFC 9421 message signatures' },
  cms: { supported: 'RFC 10082 (#2636): PKINIT and passkey evidence' },
  xml: { supported: 'XML Signature on WS-Trust, SAML 2.0, SAML 1.1 and ' +
                    'WS-Federation under PROVISIONAL identifiers (#2696, ' +
                    'rcbj 2026-12-12), off by default and enabled per ' +
                    'surface' },
  di: { exempt: 'the W3C quantum-resistant cryptosuites define no hybrid ' +
                'suite' },
  tls: { exempt: 'draft-ietf-tls-composite-mldsa is a -00 working-group ' +
                 'draft and node\'s OpenSSL has no composite signature ' +
                 'algorithm' },
  dkim: { exempt: 'DKIM has no post-quantum algorithm at all' }
};

// D. Sources that spell out the three ML-DSA sets and rightly do not name
// the hybrids, each with its reason.
const FILE_EXEMPTIONS = {
  'common/signer_groups.js': 'a signer group pairs a classical key with a ' +
    'pure ML-DSA partner in one hybrid certificate; a composite is already ' +
    'a hybrid and is not a member kind (rcbj, 2026-12-11)',
  'common/pq_native.js': 'the ML-DSA primitive over node\'s OpenSSL; the ' +
    'composites are built on it in pq_jose.js',
  'common/crypto_impl/xmldsig.js': 'the engine holds the standard ' +
    'identifiers; the composites\' provisional ones (#2696) are registered ' +
    'into it by common/crypto.js from the registry\'s PROVISIONAL_XML'
};

// The directories whose sources are this service's own code.
const SKIP_DIRS = ['node_modules', 'tests', 'docs', 'rust', 'companion', 'sdk',
                   'debugger/embedded', '.git', 'postgres', 'mariadb',
                   'deploy', 'models', 'types', 'xacml-pep', 'openbao',
                   'icap-clamav', 'node-ldapjs', 'apidocs', 'coverage'];

// Every .js and .ts file of the service, relative to the root. Browser
// bundles (`web_*.ts`) and declarations are left out: they hold no list a
// signer reads. So is a `.js` beside a `.ts` of the same name: in the tests
// image that is the compiled copy, and the source is the one that counts.
function serviceSources() {
  log.debug("Entering serviceSources().");
  const out = [];
  const walk = function (dir) {
    log.debug("Entering walk(). " + dir);
    fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })
      .forEach(function (entry) {
        const rel = dir ? dir + '/' + entry.name : entry.name;
        if (entry.isDirectory()) {
          if (SKIP_DIRS.indexOf(rel) < 0 && entry.name[0] !== '.') {
            walk(rel);
          }
          return;
        }
        const compiled = /\.js$/.test(entry.name) &&
          fs.existsSync(path.join(ROOT, dir,
                                  entry.name.replace(/\.js$/, '.ts')));
        if (/\.(js|ts)$/.test(entry.name) && !/\.d\.ts$/.test(entry.name) &&
            !/^web_.*\.ts$/.test(entry.name) && !compiled) {
          out.push(rel);
        }
      });
    log.debug("Leaving walk().");
  };
  walk('');
  log.debug("Leaving serviceSources(). " + out.length);
  return out;
}

// The values of a setting's enum or csv picker.
function choicesOf(key) {
  log.debug("Entering choicesOf(). " + key);
  const row = config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0] || {};
  log.debug("Leaving choicesOf().");
  return (row.enumValues || row.csvValues || []).slice(0);
}

function hasAll(list, names) {
  log.debug("Entering hasAll().");
  const ok = names.every(function (name) {
    return list.indexOf(name) >= 0;
  });
  log.debug("Leaving hasAll(). " + ok);
  return ok;
}

async function run(t) {
  log.debug("Entering run().");
  // THE TWO HYBRIDS EVERY SURFACE CARRIES, and only they. #2686 gave
  // ML-DSA-65-ES256, ML-DSA-44-ES256 and ML-DSA-44-Ed25519 COSE identifiers
  // and nothing else, so they are not iterated here: A2 would ask each for
  // a `cms` spelling. RFC 10082's Table 1 does list every RFC 10073
  // composite for CMS, but which of them this service's CMS carries is
  // #2636's choice (the two hybrids and the RFC's own example,
  // ML-DSA-65-ES256), and widening CMS, PKINIT, EST or an HSM is outside a
  // COSE ticket. `hybridNames()` is an explicit list since #2686 for that
  // reason; the COSE surfaces read `provisionalCoseIds()`, and
  // `cose_hybrid_signing.js` and `webauthn_composite.js` hold all five.
  const HYBRIDS = registry.hybridNames();
  t.check(HYBRIDS.join(',') === 'ML-DSA-87-ES384,ML-DSA-65-ES384',
    'A0. the registry names the two hybrids, strongest first',
    JSON.stringify(HYBRIDS));
  t.check(Object.keys(registry.provisionalCoseIds().ids).length === 5 &&
          HYBRIDS.every(function (name) {
            return registry.provisionalCoseIds().ids[name] !== undefined;
          }),
    'A0b. the COSE surfaces take five composites, the two hybrids among ' +
    'them, without widening hybridNames()');

  // =========================================================================
  t.log.info('=== A. the registry\'s surfaces ===');
  // =========================================================================
  const pqSurfaces = registry.SURFACES.filter(function (surface) {
    return registry.ROWS.some(function (row) {
      return row.pqc && row[surface] !== null && row[surface] !== undefined;
    });
  });
  t.check(pqSurfaces.every(function (surface) {
    return !!SURFACE_RULES[surface];
  }), 'A1. every surface a post-quantum row reaches has a rule here',
    JSON.stringify(pqSurfaces.filter(function (surface) {
      return !SURFACE_RULES[surface];
    })));
  Object.keys(SURFACE_RULES).forEach(function (surface) {
    const rule = SURFACE_RULES[surface];
    HYBRIDS.forEach(function (name) {
      const value = registry.byId(name)[surface];
      const has = value !== null && value !== undefined;
      if (rule.supported) {
        t.check(has, 'A2. ' + name + ' on ' + surface + ': supported (' +
                rule.supported + ')', String(value));
      } else if (rule.exempt) {
        t.check(!has, 'A3. ' + name + ' on ' + surface + ': exempt — ' +
                rule.exempt, String(value));
      } else {
        t.log.info('  · ' + name + ' on ' + surface + ': pending ' +
                   rule.pending + (has ? ' (already present)' : ''));
      }
    });
  });

  // =========================================================================
  t.log.info('=== B. the lists ===');
  // =========================================================================
  const lists = {
    'helpers.FEDERATION_KEY_ALGS': helpers.FEDERATION_KEY_ALGS,
    'applications.DID_AKP_ALGS': applications.DID_AKP_ALGS,
    'pki.PINNED_PQ_SLOTS': pki.PINNED_PQ_SLOTS,
    'policy_transfer.ALGORITHMS': Object.keys(policyTransfer.ALGORITHMS),
    'pki.PQ_JOSE_IN_X509': Object.keys(pki.PQ_JOSE_IN_X509),
    'passkey_policy.POST_QUANTUM_ALGORITHMS':
      passkeyPolicy.POST_QUANTUM_ALGORITHMS.slice(0),
    'oidfed.signingAlg': choicesOf('oidfed.signingAlg'),
    'pki.policyExportAlgorithm': choicesOf('pki.policyExportAlgorithm'),
    'webauthn.algorithms': choicesOf('webauthn.algorithms'),
    'keys.signingAlgorithms': choicesOf('keys.signingAlgorithms')
  };
  Object.keys(lists).forEach(function (label) {
    t.check(hasAll(lists[label], HYBRIDS) &&
            hasAll(lists[label], ['ML-DSA-65']),
      'B1. ' + label + ' names both hybrids beside ML-DSA',
      JSON.stringify(lists[label]));
  });
  const estOids = estCodec.SIGNATURE_ALGORITHMS.map(function (one) {
    return one.oid;
  });
  HYBRIDS.forEach(function (name) {
    const oid = String(registry.byId(name).oid);
    t.check(estOids.indexOf(oid) >= 0 &&
            pqcX509.alg(String(registry.byId(name).x509)).oid === oid,
      'B2. EST\'s csrattrs offers ' + name + ' at RFC 10073\'s OID ' + oid +
      ', the OID the X.509 verifier knows it by', JSON.stringify(estOids));
  });

  // =========================================================================
  t.log.info('=== C. they work where the lists send them ===');
  // =========================================================================
  const message = Buffer.from('hybrid surfaces #2634', 'utf8');
  for (const name of HYBRIDS) {
    const made = await helpers.makeFederationKey(name);
    const pub = Buffer.from(String(made.publicJwk.pub), 'base64url');
    t.check(made.publicJwk.kty === 'AKP' && made.publicJwk.alg === name &&
            typeof made.publicJwk.kid === 'string' &&
            pqJose.verify(name, pub, message,
                          pqJose.sign(name, made.privateKey, message)),
      'C1. a ' + name + ' Federation Entity Key is made as an AKP JWK and ' +
      'signs', JSON.stringify(made.publicJwk.kid));
    const tampered = Buffer.from(pqJose.sign(name, made.privateKey, message));
    tampered[tampered.length - 5] ^= 0x01;
    t.check(!pqJose.verify(name, pub, message, tampered),
      'C2. its signature with the ECDSA half changed is refused');
    const didOk = applications.didValueProblem('didPublicKeyJwk',
      JSON.stringify({ kty: 'AKP', alg: name, pub: made.publicJwk.pub }));
    t.check(didOk === '', 'C3. an AKP DID key naming ' + name + ' is ' +
            'accepted', didOk);
    const key = await policyTransfer.PolicyTransfer.makeKey(name);
    const spki = pqcX509.decodeSpki(Buffer.from(String(key.publicKeyPem)
      .replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64'));
    t.check(spki && spki.alg === String(registry.byId(name).x509) &&
            key.keyAlg === String(registry.byId(name).x509) &&
            pqJose.verify(name, Buffer.from(spki.pub), message,
                          pqJose.sign(name, key.privateKey, message)),
      'C4. a ' + name + ' policy-export key is written as RFC 10073\'s ' +
      'SPKI and signs', JSON.stringify(spki && spki.alg));
  }
  // Every JOSE composite is an AKP DID key since #2685
  // (tests/jose_pq_surfaces.js); a composite JOSE has no name for is not.
  const otherComposite = applications.didValueProblem('didPublicKeyJwk',
    JSON.stringify({ kty: 'AKP', alg: 'ML-DSA-44-RSA2048-PSS-SHA256',
                     pub: 'AAAA' }));
  t.check(otherComposite !== '', 'C5. an AKP DID key naming a composite ' +
          'JOSE has no name for is refused', otherComposite);

  // =========================================================================
  t.log.info('=== D. the next list ===');
  // =========================================================================
  const quoted = /['"]ML-DSA-(44|65|87)['"]/g;
  const missing = [];
  const listing = [];
  serviceSources().forEach(function (rel) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    const sets = {};
    let m;
    quoted.lastIndex = 0;
    while ((m = quoted.exec(text)) !== null) {
      sets[m[1]] = true;
    }
    if (!(sets['44'] && sets['65'] && sets['87'])) {
      return;
    }
    listing.push(rel);
    const names = HYBRIDS.every(function (name) {
      return text.indexOf(name) >= 0;
    }) || text.indexOf('hybridNames(') >= 0 ||
      text.indexOf('compositeJoseNames(') >= 0 ||
      text.indexOf('provisionalCoseIds(') >= 0 ||
      HYBRIDS.every(function (name) {
        return text.indexOf(String(registry.byId(name).x509)) >= 0;
      });
    if (!names && !FILE_EXEMPTIONS[rel]) {
      missing.push(rel);
    }
  });
  t.check(listing.length > 5 && missing.length === 0,
    'D1. every source that spells out the three ML-DSA sets names the ' +
    'hybrids too, or is exempt with its reason (' + listing.length +
    ' sources)', 'missing: ' + JSON.stringify(missing));
  t.check(Object.keys(FILE_EXEMPTIONS).every(function (rel) {
    return listing.indexOf(rel) >= 0;
  }), 'D2. every file exemption still names the three ML-DSA sets, so no ' +
    'exemption outlives its reason');

  // =========================================================================
  t.log.info('=== E. the other surfaces ===');
  // =========================================================================
  t.check(signerGroups.PAIRS.every(function (pair) {
    return HYBRIDS.indexOf(pair.slot) < 0 &&
           (!pair.pq || HYBRIDS.indexOf(pair.pq.alg) < 0);
  }), 'E1. signer groups stay classical-plus-ML-DSA pairs: exempt by ' +
    'rcbj\'s decision of 2026-12-11');
  [['SSH certificates',
    'the SSH drafts define ML-DSA with Ed25519 only, not P-384'],
   ['OpenPGP', 'draft-ietf-openpgp-pqc defines ML-DSA with Ed25519 and ' +
    'Ed448, which common/crypto_impl/openpgp_pqc.js carries']]
    .forEach(function (one) {
    t.log.info('  · exempt: ' + one[0] + ' — ' + one[1]);
  });
  // mdoc WAS EXEMPT until #2687 (rcbj, 2026-12-12): its MSO and DeviceAuth
  // take every hybrid now, and tests/vc_mdoc_pq.js signs and verifies each.
  t.check(HYBRIDS.every(function (name) {
    return registry.coseIds('cose.mdoc')
      .indexOf(registry.byId(name).cose) >= 0;
  }), 'E2. an mdoc\'s COSE list names the hybrids (#2687; no longer ' +
    'exempt)');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'hybrid_surfaces',
  describe: 'The hybrids ML-DSA-87-ES384 and ML-DSA-65-ES384 on every ' +
            'post-quantum signature surface, or exempt with a reason ' +
            '(#2632–#2634): the registry\'s surfaces, every list that ' +
            'names ML-DSA, and the next one written',
  run: run
};
