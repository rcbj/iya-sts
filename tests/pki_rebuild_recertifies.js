// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_rebuild_recertifies.js
//
// ===========================================================================
// A BRANCH REBUILT UNDER A REALM'S SIGNING KEYS LEAVES THEM PUBLISHING
// CERTIFICATES FROM THE NEW BRANCH, NOT THE ONE IT REPLACED (2026-09-15, #46).
//
// `tests/protocol/sts_pki_distribution_points.js` found it over HTTP: a realm
// created and then rebuilt with `POST /admin-api/pki/build` published its
// signing keys' certificates from the SUPERSEDED Issuing CAs, with the old
// Intermediate in their chain, so `intermediate.crl` was named by the
// certificates of two authorities. Two holes made it and this file holds each
// shut:
//
//   A. **THE BUILD ACTION DID NOT RE-MINT.** `pki_admin.ts`'s `build` — the
//      action `/admin-api/pki/build` reaches — rebuilt the branch and left the
//      row's recorded certificates where they were, which `build-scope` and a
//      Root replacement never did. It was hidden by WHEN a runtime realm's
//      keys were made (after the rebuild, until `app.js` began making them
//      before the handler), so the assertion here certifies the keys FIRST,
//      which is the order the service now runs in every time.
//   B. **A CERTIFICATION IN FLIGHT ACROSS THE REBUILD.** The realm watcher
//      certifies a new realm's keys in the same moment the rebuild runs, and
//      a certificate signed by the old authority and recorded after the new
//      one was stored would never be re-minted by A. `certify()` now signs it
//      again from the authority the row holds when it records it. Driven
//      deterministically: the encoder is wrapped so that the authority is
//      replaced between the signature and the record.
//   C. **A SLOT ANOTHER PROCESS CERTIFIED FROM THE OLD BRANCH (2026-09-24).**
//      A rebuild's re-mint (A) re-issues what ITS process's copy recorded,
//      and a slot another worker certified from the first branch reaches the
//      row through the cluster's merge, still signed by an Issuing CA the row
//      no longer holds. `pki_merge.js` reports it and `keystore.js` hands it
//      to `recertifyOrphanedSlots()`; driven here by rebuilding WITHOUT the
//      re-mint, which leaves exactly that row. The certificate must come back
//      over the same key, the same kid and the same key usage.
//
//   D. **AN `x5u` NAMING A DISPLACED CERTIFICATE STILL ANSWERS (#318).** A
//      slot certified again over the same key — twice in a row, then across
//      a re-issued JOSE Issuing CA, the testidp case — keeps publishing the
//      first certificate's chain, the one it was ISSUED with, at the address
//      tokens signed under it name; until it expires, and only for the
//      newest `pki_merge.PUBLISHED_PER_SLOT` of a slot. A cluster merge keeps
//      the copy that still carries the certificate.
//   E. **THE BUILD ACTION WITH NO KEY NAMED READS THE SETTING AS STARTUP
//      DOES (2026-11-12).** It sent `pki.keyAlgorithm` as though the form had
//      named it, so a composite setting — which no branch may hold, every
//      one being on a TLS listener's chain — was refused as STS-PKI-0274
//      where the startup build and a repair fall back to a classical key
//      (STS-PKI-0275). Now the unnamed build falls back, and a composite the
//      form DOES name is still refused, with nothing stored.
//
// Mutation-checked by hand on the day: removing the re-mint in A, and the
// signing-again branch in B, each turns its section red.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const pki = require('../common/pki');
const keystore = require('../common/keystore');
const helpers = require('../common/helpers');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');
const x509 = require('../common/crypto_impl/x509');
const pkiAdmin = require('../admin-ui/pki_admin');
const config = require('../common/config');
const pkiMerge = require('../common/pki_merge');
const certificateHeader = require('../common/jose_certificate_header');

const log = require('bunyan').createLogger({ name: 'pki_rebuild_recertifies',
  level: process.env.LOG_LEVEL || 'info' });

const REALM_BUILD = 'rebuild-remint-' + nodeCrypto.randomBytes(3)
  .toString('hex');
const REALM_FLIGHT = 'rebuild-flight-' + nodeCrypto.randomBytes(3)
  .toString('hex');
const REALM_ORPHAN = 'rebuild-orphan-' + nodeCrypto.randomBytes(3)
  .toString('hex');
const REALM_X5U = 'rebuild-x5u-' + nodeCrypto.randomBytes(3)
  .toString('hex');
const REALM_SETTING = 'rebuild-setting-' + nodeCrypto.randomBytes(3)
  .toString('hex');

function issuedBy(certificatePem, caPem) {
  log.debug("Entering issuedBy().");
  const leaf = new nodeCrypto.X509Certificate(certificatePem);
  const ca = new nodeCrypto.X509Certificate(caPem);
  log.debug("Leaving issuedBy().");
  return leaf.issuer === ca.subject && leaf.verify(ca.publicKey);
}

// Every recorded certificate of one use case whose chain does not start with
// the Issuing CA the row holds now, as the certificate MAP KEY. A current
// key and its next generation are two keys (`xml:RS256` and
// `xml:RS256@<kid>`), and collapsing them to the slot would re-mint only
// one (#1392).
function staleSlots(realmId, useCaseId) {
  log.debug("Entering staleSlots().");
  const row = keystore.pkiFor(realmId);
  const now = row.issuing[useCaseId].certificatePem;
  const certs = (row && row.certs) || {};
  const prefix = useCaseId + ':';
  log.debug("Leaving staleSlots().");
  return Object.keys(certs).filter(function (key) {
    if (key.indexOf(prefix) !== 0) {
      return false;
    }
    const one = certs[key];
    return (one.chainPem || [])[0] !== now ||
           !issuedBy(one.certificatePem, now);
  }).sort();
}

async function sectionBuildAction(t) {
  log.debug("Entering sectionBuildAction().");
  t.log.info('=== A. the build action re-mints what the old branch had ' +
             'certified for the realm\'s own keys ===');
  const realm = realms.get(REALM_BUILD);
  const built = await pki.ensureScope(REALM_BUILD);
  t.check(built.ok, 'the realm has a branch', JSON.stringify(built.errors));
  const keys = helpers.stsKeysFor.of(REALM_BUILD);
  t.equal(keys.realm, REALM_BUILD, 'the key set is this realm\'s own');
  const first = await pki.certifyKeySet(REALM_BUILD, keys);
  t.check(first.ok && first.certified > 0,
          'its keys are certified from the branch BEFORE the rebuild — the ' +
          'order a runtime realm now runs in',
          JSON.stringify(first.failed || []));
  const oldIntermediate = keystore.pkiFor(REALM_BUILD).intermediate
    .certificatePem;

  const answer = await realms.run(realm, function () {
    return pkiAdmin.pkiAction({ action: 'build',
                                organisation: 'Rebuild Remint',
                                country: 'US' });
  });
  t.check(answer.ok, 'the build action answers ok',
          (answer.errors || []).join(' '));
  const row = keystore.pkiFor(REALM_BUILD);
  t.check(row.intermediate.certificatePem !== oldIntermediate,
          'and it really replaced the Intermediate');
  const stale = staleSlots(REALM_BUILD, 'jose')
    .concat(staleSlots(REALM_BUILD, 'xml'));
  t.equal(stale.join(', '), '',
          'NO JOSE OR XML CERTIFICATE THE REALM RECORDS IS STILL FROM THE ' +
          'SUPERSEDED ISSUING CAs — each was re-minted from the new one');
  t.check(issuedBy(keys.certPem, row.issuing.jose.certificatePem),
          'the certificate the key set PUBLISHES is issued by the new JOSE ' +
          'Issuing CA', new nodeCrypto.X509Certificate(keys.certPem).issuer);
  t.equal(keys.certChainPem[1], row.intermediate.certificatePem,
          'and the chain it publishes under it names the NEW Intermediate, ' +
          'so the old one\'s revocation address is named by nothing it sends');
  t.check(/re-minted/.test(String(answer.why || '')),
          'the answer says certificates were re-minted', answer.why);
  log.debug("Leaving sectionBuildAction().");
}

async function sectionInFlight(t) {
  log.debug("Entering sectionInFlight().");
  t.log.info('=== B. a certificate signed by an authority replaced while it ' +
             'was being signed is signed again ===');
  const built = await pki.ensureScope(REALM_FLIGHT);
  t.check(built.ok, 'the realm has a branch', JSON.stringify(built.errors));
  const pair = nodeCrypto.generateKeyPairSync('ec',
                                              { namedCurve: 'prime256v1' });
  const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
  const original = x509.issueCertificate;
  let replacements = 0;
  let replaceEvery = false;
  let busy = false;
  x509.issueCertificate = async function (opts) {
    const out = await original.apply(this, arguments);
    const leaf = opts && opts.profile === 'digital-signature';
    if (leaf && !busy && (replaceEvery || replacements === 0)) {
      busy = true;
      try {
        // THE REPLACEMENT LANDS BETWEEN THE SIGNATURE AND THE RECORD, which
        // is the window a rebuild racing the realm watcher hits.
        const again = await pki.reissueUseCase(REALM_FLIGHT, 'jose');
        replacements += again.ok ? 1 : 0;
      } finally {
        busy = false;
      }
    }
    return out;
  };
  let once;
  let joseAfterOnce = '';
  let publishedAfterOnce = null;
  let always;
  try {
    once = await pki.certify(REALM_FLIGHT, 'jose', {
      slot: 'inflight-probe', alg: 'ES256', label: 'in-flight probe',
      commonName: 'in-flight probe', publicKeyPem: publicKeyPem });
    // Read NOW: the second probe below replaces the authority again.
    joseAfterOnce = keystore.pkiFor(REALM_FLIGHT).issuing.jose.certificatePem;
    publishedAfterOnce = pki.certificateFor(REALM_FLIGHT, 'jose',
                                            'inflight-probe');
    replaceEvery = true;
    always = await pki.certify(REALM_FLIGHT, 'jose', {
      slot: 'moving-probe', alg: 'ES256', label: 'moving probe',
      commonName: 'moving probe', publicKeyPem: publicKeyPem });
  } finally {
    x509.issueCertificate = original;
  }
  t.check(once.ok, 'the certification answers ok',
          (once.errors || []).join(' '));
  t.check(replacements >= 1, 'the JOSE Issuing CA really was replaced ' +
          'during the signature', String(replacements));
  t.equal((once.record.chainPem || [])[0], joseAfterOnce,
          'THE RECORDED CERTIFICATE NAMES THE AUTHORITY THE ROW HOLDS NOW, ' +
          'not the one it was first signed by');
  t.check(issuedBy(once.record.certificatePem, joseAfterOnce),
          'and is really signed by it');
  t.check(!!publishedAfterOnce &&
          publishedAfterOnce.certificatePem === once.record.certificatePem,
          'and that is the certificate the slot publishes');
  t.check(!always.ok &&
          errorCodes.codeOf(always) === 'STS-PKI-0186',
          'an authority replaced on EVERY signature is a bounded refusal ' +
          'with its own code rather than a loop',
          errorCodes.codeOf(always) + ' ' + (always.errors || []).join(' '));
  t.check(!pki.certificateFor(REALM_FLIGHT, 'jose', 'moving-probe'),
          'and nothing was recorded for that slot');
  log.debug("Leaving sectionInFlight().");
}

async function sectionOrphaned(t) {
  log.debug("Entering sectionOrphaned().");
  t.log.info('=== C. a slot left under a replaced Issuing CA is certified ' +
             'again from the live one ===');
  const built = await pki.ensureScope(REALM_ORPHAN);
  t.check(built.ok, 'the realm has a branch', JSON.stringify(built.errors));
  await helpers.ensureNextGenerations(REALM_ORPHAN);
  const keys = helpers.stsKeysFor.of(REALM_ORPHAN);
  const first = await pki.certifyKeySet(REALM_ORPHAN, keys);
  t.check(first.ok, 'its keys are certified from the first branch',
          JSON.stringify(first.failed || []));
  const before = pki.certificateFor(REALM_ORPHAN, 'xml', 'RS256');
  const nextXml = helpers.standbyOf(keys, 'xml:RS256').filter(function (one) {
    return one.role === 'next';
  })[0];
  // THE BRANCH ONLY — no re-mint — which is the row a merge leaves when the
  // slot was certified by a process whose copy the rebuild never saw.
  const rebuilt = await pki.buildChain(REALM_ORPHAN,
                                       { organisation: 'Rebuild Orphan' });
  t.check(rebuilt.ok, 'the branch is rebuilt',
          (rebuilt.errors || []).join(' '));
  const stale = staleSlots(REALM_ORPHAN, 'xml');
  t.check(stale.indexOf('xml:RS256') >= 0 && stale.length >= 2,
          'the XML slot and its next generation are left under the Issuing ' +
          'CA the rebuild replaced', stale.join(', '));
  const again = await pki.recertifyOrphanedSlots(REALM_ORPHAN, stale);
  t.check(again.ok && again.recertified === stale.length,
          'recertifyOrphanedSlots() re-mints every stale XML certificate',
          JSON.stringify(again));
  t.equal(staleSlots(REALM_ORPHAN, 'xml').join(', '), '',
          'THE XML SLOT IS NOW SIGNED BY THE LIVE XML ISSUING CA');
  const after = pki.certificateFor(REALM_ORPHAN, 'xml', 'RS256');
  t.equal(after.subjectKeyFingerprint, before.subjectKeyFingerprint,
          'over the same key');
  t.equal(after.kid, before.kid, 'with the same kid');
  const usages = await pki.keyUsageOf({ pem: after.certificatePem });
  t.check((usages || []).indexOf('keyEncipherment') >= 0,
          'and the same key usage — keyEncipherment kept, because this key ' +
          'also decrypts', JSON.stringify(usages));
  const published = pki.publishedCertificateFor(REALM_ORPHAN, 'xml', 'RS256',
                                                after.kid);
  t.check(!!published &&
          published.certificatePem === after.certificatePem &&
          issuedBy(published.certificatePem,
                   keystore.pkiFor(REALM_ORPHAN).issuing.xml.certificatePem),
          'and it is the certificate the XML key publishes — what the SAML ' +
          'metadata carries');
  const liveXml = keystore.pkiFor(REALM_ORPHAN).issuing.xml.certificatePem;
  const nextCert = nextXml && pki.certificateFor(REALM_ORPHAN, 'xml', 'RS256',
                                                 nextXml.kid);
  t.check(!!nextCert && issuedBy(nextCert.certificatePem, liveXml),
          'the next generation\'s certificate is issued by the live XML CA');
  const quiet = await pki.recertifyOrphanedSlots(REALM_ORPHAN, stale);
  t.equal(quiet.recertified, 0,
          'a slot already signed by the live CA is left alone — a second ' +
          'report of the same merge issues nothing');
  log.debug("Leaving sectionOrphaned().");
}

async function sectionDisplacedX5u(t) {
  log.debug("Entering sectionDisplacedX5u().");
  t.log.info('=== D. an x5u naming a certificate displaced over the same ' +
             'key still answers until it expires (#318) ===');
  const built = await pki.ensureScope(REALM_X5U);
  t.check(built.ok, 'the realm has a branch', JSON.stringify(built.errors));
  const pair = nodeCrypto.generateKeyPairSync('ec',
                                              { namedCurve: 'prime256v1' });
  const spec = { slot: 'x5u-probe', alg: 'ES256', label: 'x5u probe',
                 commonName: 'x5u probe',
                 publicKeyPem: pair.publicKey.export({ type: 'spki',
                                                       format: 'pem' }) };
  const chainOf = function (record) {
    log.debug("Entering chainOf().");
    log.debug("Leaving chainOf().");
    return certificateHeader.chainPemFor(REALM_X5U, record.thumbprint);
  };
  const first = await pki.certify(REALM_X5U, 'jose', spec);
  const second = await pki.certify(REALM_X5U, 'jose', spec);
  t.check(first.ok && second.ok &&
          first.record.thumbprint !== second.record.thumbprint,
          'the slot is certified twice over ONE key, two certificates',
          (first.errors || []).concat(second.errors || []).join(' '));
  const firstChain = chainOf(first.record) || '';
  t.check(firstChain.indexOf(first.record.certificatePem.trim()) === 0,
          'THE FIRST CERTIFICATE\'S x5u STILL ANSWERS, leaf first, after the ' +
          'slot moved on — it answered 404 (STS-PKI-0162) before #318');
  t.check(!!chainOf(second.record), 'and the current one answers too');

  const oldIssuing = first.record.chainPem[0];
  const reissued = await pki.reissueUseCase(REALM_X5U, 'jose');
  const third = await pki.certify(REALM_X5U, 'jose', spec);
  t.check(reissued.ok && third.ok && third.record.chainPem[0] !== oldIssuing,
          'the JOSE Issuing CA is re-issued and the slot certified from it',
          (third.errors || []).join(' '));
  const afterReissue = chainOf(first.record) || '';
  t.check(afterReissue.indexOf(first.record.certificatePem.trim()) === 0 &&
          afterReissue.indexOf(oldIssuing.trim()) > 0 &&
          afterReissue.indexOf(third.record.chainPem[0].trim()) < 0,
          'ACROSS A RE-ISSUED ISSUING CA — the testidp case — it is served ' +
          'with the chain it was ISSUED with, never re-rooted onto the new one');

  const register = keystore.pkiFor(REALM_X5U).issuedKeyPairs || [];
  const kept = register.filter(function (one) {
    return one.thumbprint === first.record.thumbprint;
  })[0];
  t.check(!!kept && kept.subjectKind === 'displaced' &&
          pkiMerge.normalSerial(kept.serialHex) ===
            pkiMerge.normalSerial(first.record.serialHex),
          'it is the issued register\'s displaced record that serves it, ' +
          'the one OCSP already answers from');

  // A merge with a copy that lost the PEMs keeps the one that has them.
  const bare = Object.assign({}, kept);
  delete bare.certificatePem;
  delete bare.chainPem;
  delete bare.thumbprint;
  const merged = pkiMerge.merge({}, { issuedKeyPairs: [kept] },
                                { issuedKeyPairs: [bare] }).row;
  t.check(merged.issuedKeyPairs.length === 1 &&
          merged.issuedKeyPairs[0].certificatePem === kept.certificatePem,
          'a cluster merge keeps the copy that still carries the certificate');

  // EXPIRY: the record's notAfter in the past, and the address is gone.
  const realNotAfter = kept.notAfter;
  kept.notAfter = new Date(Date.now() - 1000).toISOString();
  try {
    t.check(chainOf(first.record) === null,
            'AFTER ITS notAfter the displaced certificate answers 404 again');
  } finally {
    kept.notAfter = realNotAfter;
  }
  t.check(!!chainOf(first.record), 'and before it, it answers');

  // THE BOUND: certified PUBLISHED_PER_SLOT more times, the oldest is no
  // longer published, and its serial is still in the register.
  for (let i = 0; i < pkiMerge.PUBLISHED_PER_SLOT; i++) {
    await pki.certify(REALM_X5U, 'jose', spec);
  }
  const later = keystore.pkiFor(REALM_X5U).issuedKeyPairs || [];
  const published = later.filter(function (one) {
    return one.identifier === 'jose:x5u-probe' && !!one.certificatePem;
  });
  t.equal(published.length, pkiMerge.PUBLISHED_PER_SLOT,
          'a slot keeps PEMs for its newest ' + pkiMerge.PUBLISHED_PER_SLOT +
          ' displaced certificates and no more');
  t.check(chainOf(first.record) === null &&
          later.some(function (one) {
            return pkiMerge.normalSerial(one.serialHex) ===
              pkiMerge.normalSerial(first.record.serialHex);
          }),
          'the oldest is no longer published, and its serial is still ' +
          'recorded for OCSP');
  log.debug("Leaving sectionDisplacedX5u().");
}

async function sectionBuildReadsTheSetting(t) {
  log.debug("Entering sectionBuildReadsTheSetting().");
  t.log.info('=== E. the build action naming no key takes the setting\'s ' +
             'classical fallback, as the startup build does ===');
  const realm = realms.get(REALM_SETTING);
  const composite = 'mldsa65-ecdsa-p256-sha512';
  const set = config.setOverride('pki.keyAlgorithm', composite);
  try {
    t.check(set && set.ok !== false, 'pki.keyAlgorithm is a composite for ' +
            'this section', JSON.stringify(set));
    const intermediateOf = function () {
      return ((keystore.pkiFor(REALM_SETTING) || {}).intermediate || {})
        .certificatePem || '';
    };
    const before = intermediateOf();
    const named = await realms.run(realm, function () {
      return pkiAdmin.pkiAction({ action: 'build', keyAlg: composite,
                                  organisation: 'Rebuild Setting' });
    });
    t.equal(errorCodes.codeOf(named), 'STS-PKI-0274',
            'a composite the form NAMES is still refused as STS-PKI-0274',
            JSON.stringify(named && named.errors));
    t.check(intermediateOf() === before,
            'and nothing was stored for it');
    const unnamed = await realms.run(realm, function () {
      return pkiAdmin.pkiAction({ action: 'build',
                                  organisation: 'Rebuild Setting' });
    });
    t.check(unnamed && unnamed.ok, 'the build action naming no key is not ' +
            'refused for the composite setting',
            JSON.stringify(unnamed && unnamed.errors) + ' ' +
            errorCodes.codeOf(unnamed));
    const row = keystore.pkiFor(REALM_SETTING) || {};
    t.check(!!row.keyAlg && !pki.listenerUnreadableKeyAlg(row.keyAlg),
            'and the branch it built has a key OpenSSL reads', row.keyAlg);
  } finally {
    config.clearOverride('pki.keyAlgorithm');
  }
  log.debug("Leaving sectionBuildReadsTheSetting().");
}

async function run(t) {
  log.debug("Entering run().");
  const hadRoot = !!keystore.pkiFor(pki.SERVICE_SCOPE);
  [REALM_BUILD, REALM_FLIGHT, REALM_ORPHAN, REALM_X5U,
   REALM_SETTING].forEach(function (id) {
    if (!realms.get(id)) {
      realms.create({ id: id, name: id });
    }
  });
  try {
    await sectionBuildAction(t);
    await sectionInFlight(t);
    await sectionOrphaned(t);
    await sectionDisplacedX5u(t);
    await sectionBuildReadsTheSetting(t);
  } finally {
    // Whatever this file made, it removes: `run.js` runs every file in one
    // process, and a Root left behind is the Root `tests/pki.js` meets.
    [REALM_BUILD, REALM_FLIGHT, REALM_ORPHAN, REALM_X5U,
   REALM_SETTING].forEach(function (id) {
      keystore.attachPki(id, null);
      if (realms.get(id)) {
        realms.remove(id);
      }
    });
    if (!hadRoot && keystore.pkiFor(pki.SERVICE_SCOPE)) {
      keystore.attachPki(pki.SERVICE_SCOPE, null);
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pki_rebuild_recertifies',
  describe: 'A realm branch rebuilt with the build action re-mints its ' +
            'signing keys\' certificates from the new authorities, and a ' +
            'certificate whose Issuing CA was replaced while it was being ' +
            'signed is signed again — or refused, bounded, with ' +
            'STS-PKI-0186 — and a displaced JOSE certificate\'s x5u still ' +
            'answers until it expires (#318); the build action naming no ' +
            'key takes pki.keyAlgorithm\'s classical fallback.',
  run: run
};
