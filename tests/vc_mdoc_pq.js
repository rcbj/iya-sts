// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/vc_mdoc_pq.js — AN mdoc SIGNED AND VERIFIED WITH ML-DSA AND THE FIVE
// COSE COMPOSITES (#2687, phase 4 of #2683).
//
// rcbj's decisions (2026-12-12): "accept on, offer off". The verifier
// accepts ML-DSA-44/65/87 (RFC 9964, COSE -48 to -50) and the five composites
// of draft-ietf-jose-pq-composite-sigs-07 (provisional COSE -54 to -58) on
// issuerAuth and DeviceAuth while keys.postQuantumSigning is on and
// oid4vc.walletCompatibility is off. The issuer signs ML-DSA-87 unless
// oid4vci.mdocSigningAlgorithm names another (#3753). ES256 stays
// selectable.
//
// EVERY SIGNATURE IS CHECKED, OR MADE, BY AN INDEPENDENT IMPLEMENTATION:
// noble's ML-DSA, and for a composite `webauthn_attestation_kit.js`'s
// signer and verifier (noble's ML-DSA plus node's ECDSA or Ed25519), written
// from the draft. The document signer's key is read out of its certificate
// with pkijs, not with this service's decoder. The CBOR is the codec's:
// what is held here is the signature, not the encoding.
//
// What it holds:
//
//   A. the configuration's COSE list: ML-DSA-87, then -7 and -9, by
//      default; another post-quantum identifier first where the setting
//      names one, and not while keys.postQuantumSigning is off or the
//      wallet compatibility mode is on;
//   B. per algorithm: a document signer of that key under the ML-DSA-87
//      IACA; an MSO whose signature verifies independently; a device key of
//      that algorithm in the MSO as an AKP COSE_Key; a presentation whose
//      DeviceAuth the wallet signed independently, accepted by the verifier
//      against the IACA;
//   C. the refusals: the wallet compatibility mode (STS-VC-0152, and the
//      verifier refusing), keys.postQuantumSigning off (STS-VC-0195, and the
//      verifier refusing), a device key signing in another algorithm than
//      it names;
//   D. the mdoc status list signed in the MSO's algorithm, its signature
//      verified independently and its chain to the post-quantum IACA, and
//      an algorithm nothing is signed in refused (STS-VC-0196);
//   E. the classical default unchanged: ES256 refuses nothing, and the IACA
//      bundle carries both IACAs once both exist, the P-256 one first.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const pkijs = require('pkijs');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');
const config = require('../common/config');
const helpers = require('../common/helpers');
const registry = require('../common/crypto_impl/algorithm_registry');
const authority = require('../oid4vc/mdoc_authority');
const issue = require('../oid4vc/vc_mdoc_issue');
const vcMdoc = require('../oid4vc/vc_mdoc');
const vcStatus = require('../oid4vc/vc_status');
const vcConfigs = require('../oid4vc/vc_configs');
const codec = require('../oid4vc/vc_status_codec');
const kit = require('./webauthn_attestation_kit');

const log = require('bunyan').createLogger({ name: 'vc_mdoc_pq',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.test';
const CLIENT = ISSUER + '/oid4vp';
const NONCE = 'nonce-2687';
const RESPONSE = ISSUER + '/oid4vp/response';
const CONFIG_ID = 'IdentityCredentialMdoc';
const TOUCHED = ['global.publicBaseUrl', 'oid4vci.mdocSigningAlgorithm',
                 'keys.postQuantumSigning', 'oid4vc.walletCompatibility'];
const ML = { 'ML-DSA-44': nobleDsa.ml_dsa44, 'ML-DSA-65': nobleDsa.ml_dsa65,
             'ML-DSA-87': nobleDsa.ml_dsa87 };
const PQ = issue.postQuantumAlgs();
const NAMES = Object.keys(PQ);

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

function clear() {
  log.debug("Entering clear().");
  TOUCHED.forEach(function (key) {
    config.clearOverride(key);
  });
  log.debug("Leaving clear().");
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

function failedCheck(verified, name) {
  log.debug("Entering failedCheck(). " + name);
  const out = ((verified && verified.checks) || []).some(function (c) {
    return c.name === name && !c.ok;
  });
  log.debug("Leaving failedCheck(). " + out);
  return out;
}

// RFC 9052 section 4.4: the Sig_structure of a COSE_Sign1.
function sigStructure(protectedBytes, payload) {
  log.debug("Entering sigStructure().");
  log.debug("Leaving sigStructure().");
  return codec.cborEncode(['Signature1', protectedBytes, Buffer.alloc(0),
                           payload]);
}

// A certificate's key, read with pkijs: its algorithm OID and the bytes of
// its subjectPublicKey (RFC 9881 for ML-DSA, RFC 10073 for a composite).
function certificateKey(der) {
  log.debug("Entering certificateKey().");
  const cert = pkijs.Certificate.fromBER(new Uint8Array(der));
  const spki = cert.subjectPublicKeyInfo;
  const out = { oid: spki.algorithm.algorithmId,
                pub: Buffer.from(spki.subjectPublicKey.valueBlock.valueHexView),
                issuer: cert.issuer.typesAndValues.map(function (one) {
                  return String(one.value.valueBlock.value);
                }).join(',') };
  log.debug("Leaving certificateKey().");
  return out;
}

// The independent check of a signature in `name` over `data`.
function independentVerify(name, pub, data, signature) {
  log.debug("Entering independentVerify(). " + name);
  let ok = false;
  try {
    ok = ML[name]
      ? ML[name].verify(new Uint8Array(pub), new Uint8Array(data),
                        new Uint8Array(signature))
      : kit.compositeVerify(name, Buffer.from(pub), Buffer.from(data),
                            Buffer.from(signature));
  } catch (e) {
    log.debug("Caught in independentVerify(): " + ((e && e.message) || e));
    ok = false;
  }
  log.debug("Leaving independentVerify(). " + ok);
  return !!ok;
}

// A wallet's device key in `name`, made independently, with its signer.
function walletKey(name) {
  log.debug("Entering walletKey(). " + name);
  let pub;
  let sign;
  if (ML[name]) {
    const pair = ML[name].keygen(nodeCrypto.randomBytes(32));
    pub = Buffer.from(pair.publicKey);
    sign = function (data) {
      return Buffer.from(ML[name].sign(pair.secretKey, new Uint8Array(data)));
    };
  } else {
    const pair = kit.compositeKeyPair(name);
    pub = pair.pub;
    sign = function (data) {
      return kit.compositeSign(name, pair, data);
    };
  }
  log.debug("Leaving walletKey().");
  return { jwk: { kty: 'AKP', alg: name, pub: pub.toString('base64url') },
           sign: sign };
}

// A DeviceResponse for `credential`, its DeviceAuth signed by `wallet`
// under COSE `coseAlg`.
function present(credential, wallet, coseAlg, ctx) {
  log.debug("Entering present().");
  const issuerSigned = codec.cborDecode(Buffer.from(credential,
                                                     'base64url'));
  const deviceNames = new codec.Tagged(24, codec.cborEncode(new Map()));
  const transcript = vcMdoc.sessionTranscript(ctx.clientId, ctx.nonce,
    null, ctx.responseUri);
  const authentication = codec.cborEncode(new codec.Tagged(24,
    codec.cborEncode(['DeviceAuthentication', transcript, ctx.doctype,
                      deviceNames])));
  const protectedBytes = codec.cborEncode(new Map([[1, coseAlg]]));
  const signature = wallet.sign(sigStructure(protectedBytes,
                                             authentication));
  const document = new Map([
    ['docType', ctx.doctype],
    ['issuerSigned', issuerSigned],
    ['deviceSigned', new Map([
      ['nameSpaces', deviceNames],
      ['deviceAuth', new Map([['deviceSignature',
        [protectedBytes, new Map(), null, signature]]])]])]
  ]);
  const out = codec.cborEncode(new Map([['version', '1.0'],
    ['documents', [document]], ['status', 0]])).toString('base64url');
  log.debug("Leaving present().");
  return out;
}

// One mdoc signed in `name`, bound to `wallet`.
async function issueIn(name, wallet) {
  log.debug("Entering issueIn(). " + name);
  const pair = await authority.ensure(helpers.stsKeysFor(), ISSUER, name);
  const now = Date.now();
  const from = now - 60000;
  const until = now + 30 * 86400000;
  const built = await issue.issue({
    holderJwk: wallet.jwk,
    elements: issue.elementsOf({ given_name: 'Erika' }, from, until),
    doctype: String(config.value('oid4vci.mdocDoctype')),
    namespace: String(config.value('oid4vci.mdocNamespace')),
    validFromMs: from, validUntilMs: until, signedMs: from,
    dsKey: pair.dsKey, dsDer: pair.dsDer, dsAlg: pair.alg,
    coseAlg: PQ[name], status: null
  });
  log.debug("Leaving issueIn().");
  return { pair: pair, built: built };
}

function contextFor(anchorsPem) {
  log.debug("Entering contextFor().");
  log.debug("Leaving contextFor().");
  return { clientId: CLIENT, nonce: NONCE, responseUri: RESPONSE,
           jwkThumbprint: null,
           doctype: String(config.value('oid4vci.mdocDoctype')),
           namespace: String(config.value('oid4vci.mdocNamespace')),
           elements: ['issuing_authority'], anchorsPem: anchorsPem };
}

async function codeOfList(alg) {
  log.debug("Entering codeOfList(). " + alg);
  try {
    await vcStatus.tslMdocCwt({ headers: {}, query: { alg: alg } });
  } catch (e) {
    log.debug("Caught in codeOfList(): " + ((e && e.message) || e));
    log.debug("Leaving codeOfList(). Refused.");
    return String(e.code || require('../common/error_codes').codeOf(e) ||
                  '') + (e.notServed ? ' notServed' : '');
  }
  log.debug("Leaving codeOfList(). Served.");
  return 'served';
}

async function body(t) {
  log.debug("Entering body().");
  set('global.publicBaseUrl', ISSUER);
  set('keys.postQuantumSigning', true);

  // =========================================================================
  t.log.info('=== A. the configuration\'s COSE list ===');
  // =========================================================================
  t.check(NAMES.length === 8 &&
          NAMES.every(function (name) {
            return registry.coseIds('cose.mdoc').indexOf(PQ[name]) >= 0;
          }) &&
          Object.keys(registry.provisionalCoseIds().ids).every(
            function (name) {
              return PQ[name] !== undefined;
            }),
          'A1. the mdoc list names ML-DSA-44/65/87 and all five composites',
          JSON.stringify(PQ));
  t.equal(vcConfigs.vciSigningAlgsFor(CONFIG_ID).join(','),
          String(PQ['ML-DSA-87']) + ',-7,-9',
          'A2. by default the configuration offers ML-DSA-87, then -7 and -9');
  set('oid4vci.mdocSigningAlgorithm', 'ML-DSA-65-ES256');
  t.equal(vcConfigs.vciSigningAlgsFor(CONFIG_ID).join(','),
          String(PQ['ML-DSA-65-ES256']) + ',-7,-9',
          'A3. a chosen composite is offered first, -7 and -9 after it');
  set('keys.postQuantumSigning', false);
  const offOffer = vcConfigs.vciSigningAlgsFor(CONFIG_ID).join(',');
  set('keys.postQuantumSigning', true);
  set('oid4vc.walletCompatibility', true);
  const compatOffer = vcConfigs.vciSigningAlgsFor(CONFIG_ID).join(',');
  config.clearOverride('oid4vc.walletCompatibility');
  t.check(offOffer === '-7,-9' && compatOffer === '-7,-9',
          'A4. and not offered while keys.postQuantumSigning is off or the ' +
          'wallet compatibility mode is on', offOffer + ' / ' + compatOffer);
  config.clearOverride('oid4vci.mdocSigningAlgorithm');

  // =========================================================================
  t.log.info('=== D0. a list in an algorithm nothing is signed in ===');
  // =========================================================================
  const bogus = await codeOfList('RS256');
  t.equal(bogus, 'STS-VC-0196 notServed',
          'D0a. the mdoc status list in RS256 is refused, STS-VC-0196');
  if (!authority.holds(helpers.stsKeysFor(), 'ML-DSA-44')) {
    t.equal(await codeOfList('ML-DSA-44'), 'STS-VC-0196 notServed',
            'D0b. and in ML-DSA-44 before any signer is held or chosen: ' +
            'a request mints nothing');
  }

  // =========================================================================
  t.log.info('=== B. each algorithm, issued and presented ===');
  // =========================================================================
  let pqIacaPem = '';
  const made = {};
  for (const name of NAMES) {
    const wallet = walletKey(name);
    const one = await issueIn(name, wallet);
    made[name] = { one: one, wallet: wallet };
    const row = registry.byId(name);
    const leaf = certificateKey(one.pair.dsDer);
    pqIacaPem = one.pair.iacaPem;
    t.check(one.pair.alg === name && leaf.oid === row.oid &&
            leaf.issuer.indexOf('ML-DSA-87') >= 0,
            'B1 ' + name + '. its document signer\'s certificate holds a ' +
            name + ' key, issued by the ML-DSA-87 IACA',
            leaf.oid + ' / ' + leaf.issuer);
    const issuerSigned = codec.cborDecode(Buffer.from(one.built.credential,
                                                       'base64url'));
    const auth = issuerSigned.get('issuerAuth');
    const header = codec.cborDecode(auth[0]);
    t.check(header.get(1) === PQ[name] &&
            independentVerify(name, leaf.pub, sigStructure(auth[0], auth[2]),
                              auth[3]),
            'B2 ' + name + '. the MSO is signed with COSE ' + PQ[name] +
            ' and verifies independently');
    const mso = codec.cborDecode(codec.cborDecode(auth[2]).value);
    const deviceKey = mso.get('deviceKeyInfo').get('deviceKey');
    t.check(deviceKey.get(1) === 7 && deviceKey.get(3) === PQ[name] &&
            Buffer.from(deviceKey.get(-1)).toString('base64url') ===
              wallet.jwk.pub &&
            Array.from(deviceKey.keys()).join(',') === '1,3,-1' &&
            one.built.deviceKeyJwk.alg === name,
            'B3 ' + name + '. the device key is an AKP COSE_Key of the ' +
            'wallet\'s ' + name + ' key');
    const ctx = contextFor(one.pair.iacaPem);
    const verified = await vcMdoc.verify(
      present(one.built.credential, wallet, PQ[name], ctx), ctx);
    t.check(verified.ok && verified.holderJwk &&
            verified.holderJwk.pub === wallet.jwk.pub,
            'B4 ' + name + '. a DeviceAuth the wallet signed in ' + name +
            ' is accepted against the IACA', failedDetail(verified));
  }

  // =========================================================================
  t.log.info('=== C. the refusals ===');
  // =========================================================================
  const sample = 'ML-DSA-87-ES384';
  const held = made[sample];
  const ctx = contextFor(held.one.pair.iacaPem);
  const presentation = present(held.one.built.credential, held.wallet,
                               PQ[sample], ctx);
  set('oid4vc.walletCompatibility', true);
  const compatRefusal = issue.signingRefusal(PQ[sample]);
  const compatVerified = await vcMdoc.verify(presentation, ctx);
  config.clearOverride('oid4vc.walletCompatibility');
  t.check(compatRefusal && compatRefusal.code === 'STS-VC-0152' &&
          failedCheck(compatVerified, 'Issuer signature'),
          'C1. wallet compatibility mode: the issuer refuses STS-VC-0152 ' +
          'and the verifier refuses the MSO',
          (compatRefusal && compatRefusal.code) + ' ' +
          failedDetail(compatVerified));
  set('keys.postQuantumSigning', false);
  const offRefusal = issue.signingRefusal(PQ['ML-DSA-65']);
  const offVerified = await vcMdoc.verify(presentation, ctx);
  let offIssue = '';
  try {
    await issueIn('ML-DSA-65', walletKey('ML-DSA-65'));
  } catch (e) {
    log.debug("Caught in body(): " + ((e && e.message) || e));
    offIssue = String(e.code || '');
  }
  set('keys.postQuantumSigning', true);
  t.check(offRefusal && offRefusal.code === 'STS-VC-0195' &&
          offRefusal.credentialRequestDenied === true &&
          failedCheck(offVerified, 'Issuer signature') &&
          offIssue === 'STS-VC-0195',
          'C2. keys.postQuantumSigning off: the issuer refuses STS-VC-0195, ' +
          'an issue in ML-DSA-65 is refused before anything is signed, and ' +
          'the verifier refuses the MSO',
          [offRefusal && offRefusal.code, offIssue,
           failedDetail(offVerified)].join(' '));
  // A wallet whose ML-DSA-44 key signs a DeviceAuth labelled ML-DSA-65.
  const small = made['ML-DSA-44'];
  const smallCtx = contextFor(small.one.pair.iacaPem);
  const mislabelled = await vcMdoc.verify(present(small.one.built.credential,
    small.wallet, PQ['ML-DSA-65'], smallCtx), smallCtx);
  t.check(failedCheck(mislabelled, 'Device signature') &&
          /ML-DSA-44 key/.test(failedDetail(mislabelled)),
          'C3. a device key signing in another algorithm than it names is ' +
          'refused', failedDetail(mislabelled));

  // =========================================================================
  t.log.info('=== D. the status list in the MSO\'s algorithm ===');
  // =========================================================================
  for (const name of ['ML-DSA-65', 'ML-DSA-44-Ed25519']) {
    const cwt = await vcStatus.tslMdocCwt({ headers: {},
                                            query: { alg: name } });
    const parts = codec.cborDecode(cwt);
    const body2 = parts instanceof codec.Tagged ? parts.value : parts;
    const header = codec.cborDecode(body2[0]);
    const chain = body2[1].get(33) || header.get(33);
    const leaf = certificateKey(Array.isArray(chain) ? chain[0] : chain);
    const claims = codec.cborDecode(body2[2]);
    let chained = '';
    try {
      await vcMdoc.statusListKey(cwt, pqIacaPem);
    } catch (e) {
      log.debug("Caught in body(): " + ((e && e.message) || e));
      chained = (e && e.message) || String(e);
    }
    t.check(header.get(1) === PQ[name] &&
            independentVerify(name, leaf.pub,
                              sigStructure(body2[0], body2[2]), body2[3]) &&
            String(claims.get(2)) ===
              vcStatus.tslMdocUri(ISSUER, name) && !chained,
            'D1 ' + name + '. the mdoc status list is signed in ' + name +
            ', verifies independently, names its own URI and chains to the ' +
            'post-quantum IACA', chained);
  }
  t.check(/\?alg=ML-DSA-65$/.test(vcStatus.tslMdocUri(ISSUER, 'ML-DSA-65')) &&
          !/\?/.test(vcStatus.tslMdocUri(ISSUER, 'ES256')),
          'D2. a post-quantum MSO names ?alg=, an ES256 one the list it ' +
          'always named');

  // =========================================================================
  t.log.info('=== E. the classical default ===');
  // =========================================================================
  t.check(issue.signingRefusal(-7) === null &&
          issue.signingRefusal(-9) === null,
          'E1. ES256 and ESP256 are never refused here');
  const classical = await authority.ensure(helpers.stsKeysFor(), ISSUER);
  const bundle = authority.currentPems();
  t.check(classical.alg === 'ES256' &&
          bundle.indexOf(classical.iacaPem.trim()) === 0 &&
          bundle.indexOf(pqIacaPem.trim()) > 0 &&
          authority.currentPem() === classical.iacaPem,
          'E2. the P-256 pair is untouched, currentPem() is still its IACA, ' +
          'and currentPems() carries both, the P-256 one first');
  log.debug("Leaving body().");
}

async function run(t) {
  log.debug("Entering run().");
  try {
    await body(t);
  } finally {
    clear();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'vc_mdoc_pq',
  describe: 'an mso_mdoc signed and verified with ML-DSA and the five COSE ' +
            'composites (#2687): the offer, each algorithm issued and ' +
            'presented with independent signatures, the refusals, the ' +
            'status list in the MSO\'s algorithm, and the classical default',
  run: run
};
