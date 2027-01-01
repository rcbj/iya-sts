// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/vc_signed_whole.js
//
// ===========================================================================
// A CREDENTIAL'S SIGNATURE COVERS WHAT THE CREDENTIAL SAYS, AND CHECKING ONE
// HAS A LIMIT (2026-12-22).
//
//   A  ecdsa-sd-2023: text that looks like a blank node's label is signed as
//      it is, so a holder who changes it is found out; and text that looks
//      like a skolem identifier can be signed at all
//   B  bbs-2023, the same
//   C  a label map that does not name a blank node is refused
//   D  a member that refers to nothing is refused by every suite, at signing
//      and at verification, and its neighbours still sign
//   E  a realm's Data Integrity algorithms are asked for ecdsa-sd-2023
//   F  a document with too many values, too deep, too long or with too many
//      proofs is refused quickly; one with a photograph in it is not
//   G  a BBS proof about more messages than are ever issued is refused before
//      it is computed, by the W3C reader and the pre-1.1 one
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'vc_signed_whole',
  level: process.env.LOG_LEVEL || 'info' });

const errorCodes = require('../common/error_codes');
const stsCrypto = require('../common/crypto');
const bounds = require('../common/crypto_impl/properties');
const di = require('../oid4vc/vc_data_integrity');
const sd = require('../oid4vc/vc_ecdsa_sd');
const bbs = require('../oid4vc/vc_bbs');
const jsonld = require('../oid4vc/vc_jsonld');

const KNOWS = 'https://e.example/knows';
const QUICK_MS = 500;
const VERIFY = { expectedPurpose: 'assertionMethod', expectedChallenge: null,
                 expectedDomain: null, createdRequired: false,
                 allowedCryptosuites: di.ALL_CRYPTOSUITES };

function credential(subject, contexts) {
  log.debug("Entering credential().");
  log.debug("Leaving credential().");
  return { '@context': ['https://www.w3.org/ns/credentials/v2',
                        'https://www.w3.org/ns/credentials/examples/v2']
             .concat(contexts || []),
           id: 'urn:uuid:' + nodeCrypto.randomUUID(),
           type: ['VerifiableCredential'], issuer: 'did:example:issuer',
           credentialSubject: Object.assign({ id: 'did:example:subject' },
                                            subject) };
}

function signer() {
  log.debug("Entering signer().");
  const made = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publicJwk = made.publicKey.export({ format: 'jwk' });
  const did = di.didKeyOf(publicJwk);
  log.debug("Leaving signer().");
  return function (document, suite, pointers) {
    return di.signDocument(document, { cryptosuite: suite,
      publicJwk: publicJwk, privateKey: made.privateKey,
      verificationMethod: did + '#' + did.slice('did:key:'.length),
      proofPurpose: 'assertionMethod', mandatoryPointers: pointers });
  };
}

async function outcome(promise) {
  log.debug("Entering outcome().");
  const from = Date.now();
  try {
    const value = await promise();
    log.debug("Leaving outcome().");
    return { value: value, error: '', code: '', ms: Date.now() - from };
  } catch (e) {
    log.debug("Caught in outcome(): " + ((e && e.message) || e));
    log.debug("Leaving outcome(). It threw.");
    return { value: null, error: String((e && e.message) || e),
             code: errorCodes.codeOf(e) || '', ms: Date.now() - from };
  }
}

const TEXTS = [['code _:alpha', 'code _:beta'], ['_:c14n0', '_:c14n1'],
               ['says "_:a" \\ _:b', 'says "_:a" \\ _:c'],
               ['x <urn:bnid:a> y', 'x <urn:bnid:b> y'], ['plain', 'other']];

async function sectionsAB(t, sign) {
  log.debug("Entering sectionsAB().");
  const pair = await stsCrypto.bbs.generateKeyPair();
  for (const [text, other] of TEXTS) {
    // A blank node in the document too, so that labels ARE replaced.
    const document = credential({ name: text, [KNOWS]: { name: 'K' } });
    for (const pointers of [['/issuer'], ['/credentialSubject/name']]) {
      const how = JSON.stringify(text) + ', ' +
        (pointers[0] === '/issuer' ? 'disclosed' : 'mandatory');
      const based = await sign(document, 'ecdsa-sd-2023', pointers);
      const shown = await sd.deriveProof(based, ['/credentialSubject/name']);
      t.check((await di.verifyAllProofs(shown, VERIFY)).ok,
              'A. ecdsa-sd-2023 verifies ' + how);
      shown.credentialSubject.name = other;
      t.check(!(await di.verifyAllProofs(shown, VERIFY)).ok,
              'A. and not once the holder changed it: ' + how);
      const signed = await bbs.createBaseProof(document, {
        secretKey: pair.secretKey, publicKey: pair.publicKey,
        verificationMethod: 'did:example:issuer#bbs',
        mandatoryPointers: pointers });
      const reveal = await bbs.deriveProof(signed,
                                           ['/credentialSubject/name'], {});
      t.check((await bbs.verifyDerivedProof(reveal, pair.publicKey)).ok,
              'B. bbs-2023 verifies ' + how);
      reveal.credentialSubject.name = other;
      t.check(!(await bbs.verifyDerivedProof(reveal, pair.publicKey)).ok,
              'B. and not once the holder changed it: ' + how);
    }
  }
  log.debug("Leaving sectionsAB().");
}

async function sectionC(t) {
  log.debug("Entering sectionC().");
  const line = ['_:b0 <https://e.example/p> "text" .\n'];
  const got = await outcome(async function () {
    return new sd.VcEcdsaSd(sd.VcEcdsaSd.defaultDeps())
      .relabelBlankNodes(line, new Map());
  });
  t.check(/label map/.test(got.error),
          'C. a blank node the label map does not name is refused',
          JSON.stringify(got));
  log.debug("Leaving sectionC().");
}

async function sectionD(t, sign) {
  log.debug("Entering sectionD().");
  const vocab = { knows: { '@id': KNOWS, '@type': '@vocab' }, gone: null };
  const suites = ['ecdsa-rdfc-2019', 'ecdsa-sd-2023'];
  for (const suite of suites) {
    for (const value of ['@nobody', 'gone', ['https://e.example/a', 'gone']]) {
      const got = await outcome(function () {
        return sign(credential({ name: 'n', knows: value }, vocab), suite,
                    ['/issuer']);
      });
      t.check(got.code === 'STS-VC-0205' && got.error.indexOf(KNOWS) >= 0,
              'D. ' + suite + ' does not sign ' + JSON.stringify(value) +
              ' away', JSON.stringify(got));
    }
    const fine = await outcome(function () {
      return sign(credential({ name: null, knows: 'https://e.example/a' },
                             vocab), suite, ['/issuer']);
    });
    t.check(!fine.error, 'D. ' + suite + ' signs one that names something',
            fine.error);
  }
  const signed = await sign(credential({ name: 'n' }, vocab),
                            'ecdsa-rdfc-2019');
  t.check((await di.verifyAllProofs(signed, VERIFY)).ok,
          'D. a signed credential verifies');
  signed.credentialSubject.knows = 'gone';
  t.check(!(await di.verifyAllProofs(signed, VERIFY)).ok,
          'D. and not with a member added that the signature would not cover');
  log.debug("Leaving sectionD().");
}

async function sectionE(t, sign) {
  log.debug("Entering sectionE().");
  const based = await sign(credential({ name: 'n' }), 'ecdsa-sd-2023',
                           ['/issuer']);
  const shown = await sd.deriveProof(based, ['/credentialSubject/name']);
  const policy = stsCrypto.signaturePolicy;
  const real = { signCause: policy.signCause, acceptCause: policy.acceptCause };
  const asked = [];
  // The policy's own answers are `tests/signature_policy*.js`'s; what is asked
  // here is that this suite asks at all, for the right thing.
  const refuse = function (kind, suite) {
    log.debug("Entering refuse().");
    asked.push(kind + ' ' + suite);
    log.debug("Leaving refuse().");
    return { code: 'STS-CRYPTO-0001', message: 'not here' };
  };
  try {
    policy.signCause = refuse;
    policy.acceptCause = refuse;
    const made = await outcome(function () {
      return sign(credential({ name: 'n' }), 'ecdsa-sd-2023', ['/issuer']);
    });
    t.check(made.error === 'not here', 'E. nothing is signed that the realm ' +
            'does not sign', JSON.stringify(made));
    const read = await di.verifyAllProofs(shown, VERIFY);
    t.check(!read.ok, 'E. nor accepted that it does not accept');
    t.check(asked.length === 2 && asked.every(function (one) {
      return one === 'di ecdsa-sd-2023';
    }), 'E. asked once each, by name', JSON.stringify(asked));
  } finally {
    policy.signCause = real.signCause;
    policy.acceptCause = real.acceptCause;
  }
  t.check((await di.verifyAllProofs(shown, VERIFY)).ok,
          'E. and it is accepted again where it is allowed');
  log.debug("Leaving sectionE().");
}

async function sectionF(t, sign) {
  log.debug("Entering sectionF().");
  const many = [];
  for (let i = 0; i < 100000; i++) {
    many.push({ '@id': 'https://e.example/' + i });
  }
  let deep = { [KNOWS]: 'x' };
  for (let i = 0; i < 5000; i++) {
    deep = { [KNOWS]: deep };
  }
  const terms = {};
  for (let i = 0; i < 20000; i++) {
    terms['t' + i] = 'https://e.example/t';
  }
  const large = [
    ['many values', credential({ [KNOWS]: many })],
    ['deep', credential({ [KNOWS]: deep })],
    ['many terms', credential({ name: 'n' }, terms)],
    ['long text',
     credential({ name: 'x'.repeat(bounds.JSONLD_MAX_CHARACTERS) })]];
  for (const [what, document] of large) {
    const got = await outcome(function () {
      return jsonld.canonize(document);
    });
    t.check(got.code === 'STS-VC-0204' && got.ms < QUICK_MS,
            'F. ' + what + ': refused, and quickly', JSON.stringify(got));
  }
  const signed = await sign(credential({ name: 'n' }), 'ecdsa-rdfc-2019');
  const proofs = [];
  for (let i = 0; i < 5000; i++) {
    proofs.push(signed.proof);
  }
  const crowd = await outcome(function () {
    return di.verifyAllProofs(Object.assign({}, signed, { proof: proofs }),
                              VERIFY);
  });
  t.check(crowd.value && !crowd.value.ok && crowd.value.reason &&
          crowd.ms < QUICK_MS, 'F. five thousand proofs on one document are ' +
          'not all verified', JSON.stringify([crowd.error, crowd.ms]));
  const photograph = 'data:image/png;base64,' + 'A'.repeat(400 * 1024);
  const fine = await outcome(function () {
    return sign(credential({ image: photograph }), 'ecdsa-rdfc-2019');
  });
  t.check(!fine.error, 'F. a credential with a photograph signs', fine.error);
  log.debug("Leaving sectionF().");
}

async function sectionG(t) {
  log.debug("Entering sectionG().");
  const pair = await stsCrypto.bbs.generateKeyPair();
  const signed = await bbs.createBaseProof(credential({ name: 'n' }), {
    secretKey: pair.secretKey, publicKey: pair.publicKey,
    verificationMethod: 'did:example:issuer#bbs',
    mandatoryPointers: ['/issuer'] });
  const reveal = await bbs.deriveProof(signed, ['/credentialSubject/name'],
                                       {});
  const codec = require('../oid4vc/vc_status_codec');
  const raw = Buffer.from(reveal.proof.proofValue.slice(1), 'base64url');
  const parts = codec.cborDecode(raw.subarray(3));
  const padded = Buffer.concat([parts[0],
    Buffer.alloc(bounds.BBS_PROOF_MESSAGE_BYTES * 20000, 1)]);
  parts[0] = padded;
  const long = JSON.parse(JSON.stringify(reveal));
  long.proof.proofValue = 'u' + Buffer.concat([raw.subarray(0, 3),
    codec.cborEncode(parts)]).toString('base64url');
  const got = await outcome(function () {
    return bbs.verifyDerivedProof(long, pair.publicKey);
  });
  t.check(got.value && !got.value.ok && /at most/.test(got.value.detail) &&
          got.ms < QUICK_MS, 'G. a W3C proof about twenty thousand messages ' +
          'is refused at once', JSON.stringify(got));
  const legacy = await outcome(function () {
    return stsCrypto.bbs.legacyVerifyDerived(pair.publicKey,
      new Uint8Array(padded), new Uint8Array(0), new Uint8Array(0),
      ['a'], [0]);
  });
  t.check(legacy.value === false && legacy.ms < QUICK_MS,
          'G. and so is a pre-1.1 one', JSON.stringify(legacy));
  const over = [];
  for (let i = 0; i <= bounds.BBS_MAX_MESSAGES; i++) {
    over.push(new Uint8Array(1));
  }
  const issued = await outcome(function () {
    return stsCrypto.bbs.sign({ secretKey: pair.secretKey,
      publicKey: pair.publicKey, header: new Uint8Array(0), messages: over });
  });
  t.check(/at most/.test(issued.error),
          'G. and nothing is signed that could not be presented',
          JSON.stringify(issued));
  log.debug("Leaving sectionG().");
}

async function run(t) {
  log.debug("Entering run().");
  // bbs-2023 is signed only where the list names it (#3753). Name every
  // suite this file signs, including that one.
  const config = require('../common/config');
  const named = di.ALL_CRYPTOSUITES.concat(['bbs-2023']).join(',');
  config.setOverride('vc.cryptosuites', named);
  config.setOverride('vc.acceptedCryptosuites', named);
  const sign = signer();
  await sectionsAB(t, sign);
  await sectionC(t);
  await sectionD(t, sign);
  await sectionE(t, sign);
  await sectionF(t, sign);
  await sectionG(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'vc_signed_whole',
  describe: 'a selective-disclosure signature covers the text it is about, ' +
            'and what a document or a proof may cost is bounded',
  run: run
};
