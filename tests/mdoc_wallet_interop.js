// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/mdoc_wallet_interop.js — THE PROTOCOL SUITE'S mdoc WALLET AGAINST
// THE ISSUER AND THE VERIFIER, IN PROCESS (#2716).
//
// `tests/protocol/mdoc_wallet_kit.js` is the holder `sts_oid4vp_mdoc_pq.js`
// drives a post-quantum mdoc through OpenID4VCI and OpenID4VP with. That
// job runs only against a stack, and only in CI; this file holds the kit
// to the two ends it talks to without one, so a wrong byte in its CBOR,
// its session transcript, its DER reading or its signatures fails here,
// on any machine that runs `./docker-npm-test.sh`, rather than as a
// refused presentation in a protocol run. What it holds, for ES256,
// ML-DSA-65 and ML-DSA-87-ES384:
//
//   A. the kit's proof of possession — a compact JWS with the device key's
//      JWK in it — verifies with `common/crypto.js`'s JWS verifier;
//   B. an mdoc the issuer signs for the kit's device key reads back through
//      the kit: the MSO signature checked by the kit (noble through
//      `pqc.js`, or node for ES256) under the leaf of its x5chain, the leaf
//      checked under the ML-DSA-87 IACA the kit's DER reader finds, the
//      digests, the CBOR re-encoding byte for byte;
//   C. the kit's DeviceResponse over its own session transcript is accepted
//      by `oid4vc/vc_mdoc.ts`; and labelled with another algorithm than the
//      key's, refused.
//
// The kit is the independent half: nothing in it requires the service. This
// file is where the two meet.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
const helpers = require('../common/helpers');
const stsCrypto = require('../common/crypto');
const authority = require('../oid4vc/mdoc_authority');
const issue = require('../oid4vc/vc_mdoc_issue');
const vcMdoc = require('../oid4vc/vc_mdoc');
const W = require('./protocol/mdoc_wallet_kit');

const log = require('bunyan').createLogger({ name: 'mdoc_wallet_interop',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.test';
const CLIENT = 'redirect_uri:' + ISSUER + '/oid4vp/response';
const NONCE = 'nonce-2716';
const RESPONSE = ISSUER + '/oid4vp/response';
const NAMES = ['ES256', 'ML-DSA-65', 'ML-DSA-87-ES384'];
const TOUCHED = ['global.publicBaseUrl', 'keys.postQuantumSigning'];

function set(key, value) {
  log.debug("Entering set(). " + key);
  const done = config.setOverride(key, value);
  if (!done.ok) {
    log.debug("Leaving set(). Refused.");
    throw new Error('setting ' + key + ' was refused: ' +
                    done.errors.join('; '));
  }
  log.debug("Leaving set().");
}

function failedDetail(verified) {
  log.debug("Entering failedDetail().");
  const text = ((verified && verified.checks) || []).filter(function (c) {
    return !c.ok;
  }).map(function (c) {
    return c.name + ': ' + c.detail;
  }).join(' | ');
  log.debug("Leaving failedDetail().");
  return text;
}

// The mdoc signed in `name` for the kit's `key`.
async function issueFor(name, key) {
  log.debug("Entering issueFor(). " + name);
  const pair = name === 'ES256'
    ? await authority.ensure(helpers.stsKeysFor(), ISSUER)
    : await authority.ensure(helpers.stsKeysFor(), ISSUER, name);
  const now = Date.now();
  const from = now - 60000;
  const until = now + 30 * 86400000;
  const built = await issue.issue({
    holderJwk: key.jwk,
    elements: issue.elementsOf({ given_name: 'Erika',
                                 family_name: 'Mustermann' }, from, until),
    doctype: String(config.value('oid4vci.mdocDoctype')),
    namespace: String(config.value('oid4vci.mdocNamespace')),
    validFromMs: from, validUntilMs: until, signedMs: from,
    dsKey: pair.dsKey, dsDer: pair.dsDer, dsAlg: pair.alg,
    coseAlg: W.COSE_ALG[name], status: null
  });
  log.debug("Leaving issueFor().");
  return { pair: pair, credential: built.credential };
}

// B's checks, by the kit alone.
function kitReads(name, key, made) {
  log.debug("Entering kitReads(). " + name);
  const read = W.readMdoc(made.credential);
  const signed = W.sigStructure(read.protectedBytes, read.payload);
  const leaf = W.certificate(read.x5chain[0]);
  const iacaDer = W.pemCertificates(authority.currentPems())
    .find(function (der) {
      return W.certificate(der).subject.equals(leaf.issuer);
    });
  let msoOk = false;
  let chainOk = false;
  if (name === 'ES256') {
    const x = new nodeCrypto.X509Certificate(read.x5chain[0]);
    msoOk = nodeCrypto.verify('sha256', signed, { key: x.publicKey,
      dsaEncoding: 'ieee-p1363' }, Buffer.from(read.signature));
    chainOk = !!iacaDer && leaf.keyOid === W.OID.ecPublicKey &&
      x.verify(new nodeCrypto.X509Certificate(iacaDer).publicKey);
  } else {
    const iaca = iacaDer ? W.certificate(iacaDer) : null;
    msoOk = W.verifyPq(name, leaf.key, signed, read.signature);
    chainOk = !!iaca && leaf.keyOid === W.OID[name] &&
      iaca.keyOid === W.OID['ML-DSA-87'] &&
      W.verifyPq('ML-DSA-87', iaca.key, leaf.tbs, leaf.signature) &&
      W.verifyPq('ML-DSA-87', iaca.key, iaca.tbs, iaca.signature);
  }
  const device = read.mso.get('deviceKeyInfo').get('deviceKey');
  const deviceOk = name === 'ES256'
    ? device.get(1) === 2 &&
      Buffer.from(device.get(-2)).toString('base64url') === key.jwk.x
    : device.get(1) === 7 && device.get(3) === W.COSE_ALG[name] &&
      Buffer.from(device.get(-1)).equals(key.pub);
  const raw = Buffer.from(made.credential, 'base64url');
  log.debug("Leaving kitReads().");
  return { alg: read.alg, msoOk: msoOk, chainOk: chainOk,
           deviceOk: deviceOk, digests: W.digestsMatch(read),
           roundTrip: W.encode(W.decode(raw)).equals(raw) };
}

function context() {
  log.debug("Entering context().");
  log.debug("Leaving context().");
  return { clientId: CLIENT, nonce: NONCE, responseUri: RESPONSE,
           jwkThumbprint: null,
           doctype: String(config.value('oid4vci.mdocDoctype')),
           namespace: String(config.value('oid4vci.mdocNamespace')),
           elements: ['given_name', 'family_name'],
           anchorsPem: authority.currentPems() };
}

async function body(t) {
  log.debug("Entering body().");
  set('global.publicBaseUrl', ISSUER);
  set('keys.postQuantumSigning', true);
  const ns = String(config.value('oid4vci.mdocNamespace'));
  const wanted = [[ns, 'given_name'], [ns, 'family_name']];
  for (const name of NAMES) {
    t.log.info('=== ' + name + ' ===');
    const key = W.deviceKey(name);
    const proof = W.jws(key, { typ: 'openid4vci-proof+jwt', jwk: key.jwk },
                        { aud: ISSUER, nonce: NONCE,
                          iat: Math.floor(Date.now() / 1000) });
    let proofProblem = '';
    try {
      await stsCrypto.verifyCompactJwsAsync(proof, key.jwk,
        { algorithms: stsCrypto.JWS_ASYMMETRIC_ALGS });
    } catch (e) {
      log.debug("Caught in body(): " + ((e && e.message) || e));
      proofProblem = (e && e.message) || String(e);
    }
    t.check(!proofProblem, 'A ' + name + '. the kit\'s proof of possession ' +
            'verifies with the service\'s JWS verifier', proofProblem);
    const made = await issueFor(name, key);
    const read = kitReads(name, key, made);
    t.check(read.alg === W.COSE_ALG[name] && read.msoOk && read.chainOk &&
            read.deviceOk && read.digests.ok && read.roundTrip,
            'B ' + name + '. the kit reads the issued mdoc: its MSO ' +
            'signature, its chain, its device key, its digests, its CBOR',
            JSON.stringify(read));
    const transcript = W.sessionTranscript(CLIENT, NONCE, null, RESPONSE);
    const verified = await vcMdoc.verify(
      W.deviceResponse(made.credential, key, transcript, wanted), context());
    t.check(verified.ok && verified.holderJwk,
            'C1 ' + name + '. the kit\'s DeviceResponse is accepted by the ' +
            'Verifier', failedDetail(verified));
    const other = name === 'ES256' ? W.COSE_ALG['ML-DSA-65'] : -7;
    const mislabelled = await vcMdoc.verify(
      W.deviceResponse(made.credential, key, transcript, wanted,
                       { coseAlg: other }), context());
    t.check(!mislabelled.ok, 'C2 ' + name + '. and labelled ' + other +
            ', refused', failedDetail(mislabelled));
  }
  log.debug("Leaving body().");
}

async function run(t) {
  log.debug("Entering run().");
  try {
    await body(t);
  } finally {
    TOUCHED.forEach(function (key) {
      config.clearOverride(key);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'mdoc_wallet_interop',
  describe: 'the protocol suite\'s mdoc wallet kit (#2716) against the ' +
            'issuer and the Verifier in process: its proof of possession, ' +
            'its reading of an issued mdoc in ES256, ML-DSA-65 and ' +
            'ML-DSA-87-ES384, and its DeviceResponse accepted',
  run: run
};
