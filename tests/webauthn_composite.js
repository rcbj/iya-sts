// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: webauthn_composite.js
//
// ===========================================================================
// HYBRID (COMPOSITE) POST-QUANTUM PASSKEYS (#2630, #2686), in process.
//
// ML-DSA-87-ES384 and ML-DSA-65-ES384, as w3c/webauthn#2521 discusses them
// for `pubKeyCredParams`, and since #2686 ML-DSA-65-ES256, ML-DSA-44-ES256
// and ML-DSA-44-Ed25519, under draft-ietf-jose-pq-composite-sigs-07's
// PROVISIONAL COSE identifiers. Every credential is made at run time by
// `tests/webauthn_attestation_kit.js`, whose composite authenticator is
// written from the draft with noble's ML-DSA and node's ECDSA. The service
// verifies with `pq_jose.js` over node's OpenSSL, so a pass is two readings
// of one document agreeing.
//
//   A. THE IDENTIFIERS ARE WRITTEN ONCE: the registry's provisional table
//      names both and the draft revision; the verifier's COSE table, the
//      `webauthn.algorithms` picker and its notes read them from there; the
//      default requests neither.
//   B. EACH COMPOSITE REGISTERS (self attestation, so the statement is
//      checked under the composite key too) and ASSERTS; the stored JWK is
//      AKP and carries the NAME; the key and signature have the draft's
//      layout (the ML-DSA key then the classical key: a 97- or 65-byte
//      point, or 32 Ed25519 bytes; the ML-DSA signature then a DER
//      Ecdsa-Sig-Value or 64 Ed25519 bytes); a signature with either half
//      changed, or with another composite's label, is refused.
//   C. NOT OFFERED, NOT REGISTERED: a composite credential where the offer
//      named none is refused (section 7.1, STS-AUTHN-0228).
//   D. THE REQUEST: unticked by default; ticked, offered in the order given;
//      post-quantum to `isPostQuantum()`, `webauthn.pqcOnly` and the
//      post-quantum lane, and kept out of the classical lane; where a list
//      names no post-quantum algorithm, the fallback is the ML-DSA three
//      and never a composite.
//   E. RENUMBERING: a stored key is mapped to its identifier through the
//      registry at verification, so changing the provisional number leaves
//      an enrolled passkey signing in.
//   F. A COMPOSITE ATTESTATION CERTIFICATE (#2686): a packed statement
//      signed by a composite key an X.509 certificate holds (RFC 10073's
//      SubjectPublicKeyInfo, issued here under an ML-DSA-87 root) verifies,
//      at the COSE door and through a whole registration; the certificate's
//      key, read as RFC 10073's PKI id, was compared with the COSE name and
//      never verified before; the key is read as no other composite.
//   G. THE ATTESTATION RULE: a composite statement is `composite-ml-dsa`
//      to `attestationAlgorithms`, as a composite certificate is.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
const webauthn = require('../authn/webauthn');
const policy = require('../authn/webauthn_policy');
const passkeyPolicy = require('../common/passkey_policy');
const attestation = require('../authn/webauthn_attestation');
const registry = require('../common/crypto_impl/algorithm_registry');
const kit = require('./webauthn_attestation_kit');

const log = require('bunyan').createLogger({ name: 'webauthn_composite',
  level: process.env.LOG_LEVEL || 'info' });

// Every composite with a COSE identifier, from the registry (#2686).
const COMPOSITES = Object.keys(registry.provisionalCoseIds().ids);
const TOUCHED = ['webauthn.algorithms', 'webauthn.pqcOnly',
                 'webauthn.pqcAlongsideClassical',
                 'webauthn.attestationPolicy',
                 'webauthn.attestationTrustAnchors'];

function set(key, value) {
  log.debug("Entering set(). " + key);
  const done = config.setOverride(key, value);
  if (!done.ok) {
    log.debug("Leaving set(). Threw.");
    throw new Error('setting ' + key + ' was refused: ' +
                    done.errors.join('; '));
  }
  log.debug("Leaving set().");
}

function clear() {
  log.debug("Entering clear().");
  TOUCHED.forEach(function (k) {
    config.clearOverride(k);
  });
  log.debug("Leaving clear().");
}

// The setting's row, for its picker's values and notes.
function row(key) {
  log.debug("Entering row(). " + key);
  const out = config.SETTINGS.filter(function (r) {
    return r.key === key;
  })[0];
  log.debug("Leaving row().");
  return out;
}

// An assertion over fresh authenticator data, signed by `sign`.
function assertWith(jwk, sign) {
  log.debug("Entering assertWith().");
  const authData = Buffer.concat([
    nodeCrypto.createHash('sha256').update('localhost').digest(),
    Buffer.from([0x05]), Buffer.from([0, 0, 0, 1])]);
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.get', challenge: 'abc',
    origin: 'https://localhost:8081' }));
  const signed = Buffer.concat([authData,
    nodeCrypto.createHash('sha256').update(clientDataJSON).digest()]);
  const signature = sign(signed);
  const verdict = webauthn.verifyAssertion({
    authenticatorData: authData.toString('base64url'),
    clientDataJSON: clientDataJSON.toString('base64url'),
    signature: signature.toString('base64url'), publicKeyJwk: jwk,
    expectedChallenge: 'abc', expectedOrigin: 'https://localhost:8081',
    expectedRpId: 'localhost', previousSignCount: 0 });
  log.debug("Leaving assertWith(). " + verdict.ok);
  return { verdict: verdict, signature: signature, signed: signed };
}

// The length of a DER SEQUENCE at the start of `buf`, header included, or
// -1 where it is not one.
function derSequenceLength(buf) {
  log.debug("Entering derSequenceLength().");
  if (buf.length < 2 || buf[0] !== 0x30) {
    log.debug("Leaving derSequenceLength(). Not a SEQUENCE.");
    return -1;
  }
  let out;
  if (buf[1] < 0x80) {
    out = 2 + buf[1];
  } else if (buf[1] === 0x81) {
    out = 3 + buf[2];
  } else {
    out = -1;
  }
  log.debug("Leaving derSequenceLength(). " + out);
  return out;
}

// F. A packed attestation whose certificate holds a composite key: a chain
// made here, an ML-DSA-87 root (this service's own encoder, as
// `passkey_attestation_algorithm.js` makes its ML-DSA chain) over a leaf
// whose SubjectPublicKeyInfo is RFC 10073's for the composite, its key the
// independent authenticator's; the statement signed by that authenticator.
async function compositeAttestation(t, made) {
  log.debug("Entering compositeAttestation(). " + Object.keys(made).length);
  t.log.info('=== F. a composite attestation certificate ===');
  const stsCrypto = require('../common/crypto');
  const asn1js = require('asn1js');
  const x509 = require('../common/crypto_impl/x509');
  const pqx = require('../common/crypto_impl/pqc_x509');
  const ids = registry.provisionalCoseIds().ids;
  const rootPair = await pqx.generateKeyPair('ML-DSA-87');
  const rootPriv = pqx.privatePem('ML-DSA-87', rootPair.priv);
  const now = Date.now();
  const root = await x509.issueCertificate({
    subject: [{ name: 'CN', value: 'Synthetic Composite Attestation Root' }],
    subjectPublicKey: pqx.publicPem('ML-DSA-87', rootPair.pub),
    issuerPrivateKey: rootPriv, signatureAlg: 'ml-dsa-87',
    notBefore: new Date(now - 3600000).toISOString(),
    notAfter: new Date(now + 86400000).toISOString(),
    extensions: {
      basicConstraints: { present: true, critical: true, ca: true },
      keyUsage: { present: true, critical: true,
                  usages: ['keyCertSign', 'cRLSign'] },
      subjectKeyIdentifier: { present: true } } });
  set('webauthn.attestationPolicy', 'verify-if-present');
  set('webauthn.attestationTrustAnchors', root.pem);
  try {
    for (const name of COMPOSITES) {
      const ctx = await kit.ceremony({ alg: -7 });
      const authenticator = kit.compositeKeyPair(name);
      const pkiId = registry.byId(name).x509;
      const aaguidDer = Buffer.from(new asn1js.OctetString({
        valueHex: new Uint8Array(ctx.aaguid).buffer }).toBER(false));
      const leaf = await x509.issueCertificate({
        subject: [{ name: 'C', value: 'US' },
                  { name: 'O', value: 'Synthetic Composite Vendor' },
                  { name: 'OU', value: 'Authenticator Attestation' },
                  { name: 'CN', value: 'Synthetic ' + name }],
        subjectPublicKey: pqx.publicPem(pkiId, authenticator.pub),
        signatureAlg: 'ml-dsa-87',
        issuer: { certificatePem: root.pem, privateKeyPem: rootPriv,
                  keyAlg: 'ml-dsa-87' },
        notBefore: new Date(now - 3600000).toISOString(),
        notAfter: new Date(now + 86400000).toISOString(),
        extensions: {
          basicConstraints: { present: true, critical: true, ca: false },
          keyUsage: { present: true, critical: true,
                      usages: ['digitalSignature'] },
          subjectKeyIdentifier: { present: true },
          authorityKeyIdentifier: { present: true },
          custom: [{ oid: '1.3.6.1.4.1.45724.1.1.4', critical: false,
                     value: aaguidDer.toString('base64') }] } });
      const leafDer = Buffer.from(leaf.der);
      const signed = Buffer.concat([ctx.authData, ctx.clientDataHash]);
      const sig = kit.compositeSign(name, authenticator, signed);
      const key = stsCrypto.publicKeyFromSpki(
        stsCrypto.certificateSpkiDer(leaf.pem));
      const changed = Buffer.from(sig);
      changed[10] ^= 1;
      t.check(key.kind === 'pq' &&
              stsCrypto.verifyCoseSignature(ids[name], key, signed, sig) &&
              !stsCrypto.verifyCoseSignature(ids[name], key, signed, changed),
        'F1. ' + name + ': a signature verifies at the COSE door under the ' +
        'composite key a certificate holds, and a changed one does not',
        key.pqAlgorithm);
      t.check(COMPOSITES.filter(function (n) {
        return n !== name;
      }).every(function (other) {
        return !stsCrypto.verifyCoseSignature(ids[other], key, signed, sig);
      }), 'F2. ' + name + ': the certificate\'s key is read as no other ' +
          'composite');
      const verdict = webauthn.verifyRegistration(ctx.input({
        fmt: 'packed', attStmt: { alg: ids[name], sig: sig,
                                  x5c: [leafDer] } }));
      const assessed = verdict.ok ? await attestation.assess(verdict) : null;
      t.check(verdict.ok && !!assessed && assessed.ok,
        'F3. ' + name + ': a whole packed registration under the composite ' +
        'attestation certificate verifies',
        JSON.stringify({ failed: verdict.failed,
                         assessed: assessed && assessed.failed }));
    }
  } finally {
    config.clearOverride('webauthn.attestationTrustAnchors');
    config.clearOverride('webauthn.attestationPolicy');
  }
  log.debug("Leaving compositeAttestation().");
}

// G. `composite-ml-dsa` allows a composite statement (#2686).
function attestationRule(t) {
  log.debug("Entering attestationRule().");
  t.log.info('=== G. the attestation rule ===');
  const facts = function (statement) {
    log.debug("Entering attestationRule() facts().");
    log.debug("Leaving attestationRule() facts().");
    return { verified: true, trusted: true, statements: [statement],
             certificates: [{ algorithm: 'ML-DSA-87', family: 'ML-DSA',
                              postQuantum: true }] };
  };
  const allowed = ['composite-ml-dsa', 'ml-dsa-87'];
  t.check(COMPOSITES.every(function (name) {
    return passkeyPolicy.PasskeyPolicy.attestationAlgorithmAllowed(
      facts(name), allowed);
  }) && !passkeyPolicy.PasskeyPolicy.attestationAlgorithmAllowed(
    facts('ES256'), allowed),
  'G1. a composite statement is composite-ml-dsa to attestationAlgorithms, ' +
  'and a classical one is not');
  log.debug("Leaving attestationRule().");
}

async function run(t) {
  log.debug("Entering run().");
  clear();
  const provisional = registry.provisionalCoseIds();

  // =========================================================================
  t.log.info('=== A. the identifiers are written once ===');
  // =========================================================================
  t.check(provisional.revision === 'draft-ietf-jose-pq-composite-sigs-07' &&
          JSON.stringify(provisional.ids) === JSON.stringify({
            'ML-DSA-87-ES384': -57, 'ML-DSA-65-ES384': -56,
            'ML-DSA-65-ES256': -55, 'ML-DSA-44-ES256': -54,
            'ML-DSA-44-Ed25519': -58 }),
    'A1. the registry names the five -07 composites at the draft\'s ' +
    'requested identifiers, strongest first, and the revision they come ' +
    'from', JSON.stringify(provisional));
  t.check(['ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448'].every(function (name) {
    return registry.byId(name).cose === null &&
           Object.keys(webauthn.COSE_ALGS).every(function (id) {
             return webauthn.COSE_ALGS[id] !== name;
           });
  }), 'A1b. the two -03 composites, ML-DSA-65-Ed25519 and ML-DSA-87-Ed448, ' +
      'stay JOSE only: no COSE identifier is invented for them');
  COMPOSITES.forEach(function (name) {
    const id = provisional.ids[name];
    const cose = registry.coseTable()[String(id)] || {};
    t.check(webauthn.COSE_ALGS[String(id)] === name &&
            policy.ALG_IDS[name] === id &&
            registry.bySpelling('cose', id).jose === name &&
            cose.provisional === provisional.revision &&
            cose.family === 'pq' && cose.kty === 'AKP',
      'A2. ' + name + ': the verifier, the offer and the row agree on ' + id +
      ', marked provisional', JSON.stringify(cose));
  });
  const algorithms = row('webauthn.algorithms');
  t.check(COMPOSITES.every(function (name) {
    const note = String(algorithms.csvValueNotes[name] || '');
    return algorithms.csvValues.indexOf(name) >= 0 &&
           note.indexOf('COSE ' + provisional.ids[name] + ' ') === 0 &&
           note.indexOf(provisional.revision) > 0;
  }), 'A3. the console\'s algorithm picker offers all five, each note ' +
      'naming the registry\'s identifier and revision');
  t.check(COMPOSITES.every(function (name) {
    return String(algorithms.dflt).split(',').indexOf(name) < 0;
  }), 'A4. the default requests none of them', algorithms.dflt);
  t.check(COMPOSITES.every(function (name) {
    return algorithms.selectAll.aloneWhileOn['webauthn.pqcOnly']
      .indexOf(name) >= 0;
  }), 'A5. Select all under webauthn.pqcOnly ticks the composites with ' +
      'ML-DSA');

  // =========================================================================
  t.log.info('=== B. each composite registers and asserts ===');
  // =========================================================================
  set('webauthn.attestationPolicy', 'verify-if-present');
  const made = {};
  for (const name of COMPOSITES) {
    const alg = provisional.ids[name];
    const c = await kit.ceremony({ alg: alg });
    made[name] = c;
    const input = c.input(kit.packedSelf(c));
    input.expectedAlgorithms = [alg];
    const verdict = webauthn.verifyRegistration(input);
    const assessed = verdict.ok ? await attestation.assess(verdict) : null;
    const jwk = verdict.publicKeyJwk || {};
    t.check(verdict.ok && assessed && assessed.ok,
      'B1. ' + name + ': a self-attested registration verifies, its ' +
      'statement checked under the composite key',
      JSON.stringify({ failed: verdict.failed,
                       assessed: assessed && assessed.failed }));
    const layout = c.credential.composite;
    const pub = Buffer.from(String(jwk.pub || ''), 'base64url');
    const ed = /Ed25519$/.test(name);
    t.check(jwk.kty === 'AKP' && jwk.alg === name &&
            pub.length === layout.mlPub + layout.pointBytes &&
            (ed || pub[layout.mlPub] === 0x04),
      'B2. ' + name + ': the stored JWK is AKP, names the algorithm, and ' +
      'its pub is the ML-DSA key then the classical key (an uncompressed ' +
      'point, or 32 Ed25519 bytes)',
      JSON.stringify({ kty: jwk.kty, alg: jwk.alg, bytes: pub.length }));
    const good = assertWith(jwk, c.credential.sign);
    const ecdsa = good.signature.subarray(layout.mlSig);
    t.check(good.verdict.ok &&
            (ed ? ecdsa.length === 64
                : derSequenceLength(ecdsa) === ecdsa.length),
      'B3. ' + name + ': an assertion verifies, its signature the ML-DSA ' +
      'signature then one DER Ecdsa-Sig-Value (64 Ed25519 bytes for an ' +
      'Ed25519 half)',
      JSON.stringify({ failed: good.verdict.failed,
                       ecdsaBytes: ecdsa.length }));
    const mlFlipped = assertWith(jwk, function (data) {
      const sig = Buffer.from(c.credential.sign(data));
      sig[10] ^= 1;
      return sig;
    });
    const ecFlipped = assertWith(jwk, function (data) {
      const sig = Buffer.from(c.credential.sign(data));
      sig[sig.length - 3] ^= 1;
      return sig;
    });
    t.check(!mlFlipped.verdict.ok && !ecFlipped.verdict.ok,
      'B4. ' + name + ': a changed ML-DSA half is refused, and so is a ' +
      'changed classical half — both must verify');
  }
  // The label is the domain separator: one composite's signature is not the
  // other's, even over the same key material.
  const other = made['ML-DSA-65-ES384'].credential;
  const crossJwk = { kty: 'AKP', alg: 'ML-DSA-87-ES384',
                     pub: other.pair.pub.toString('base64url') };
  t.check(!assertWith(crossJwk, other.sign).verdict.ok,
    'B5. an ML-DSA-65-ES384 signature presented as ML-DSA-87-ES384 is ' +
    'refused');

  // =========================================================================
  t.log.info('=== C. not offered, not registered ===');
  // =========================================================================
  {
    const c = made['ML-DSA-87-ES384'];
    const input = c.input(kit.packedSelf(c));
    input.expectedAlgorithms = [-50, -7];
    const verdict = webauthn.verifyRegistration(input);
    t.check(!verdict.ok &&
            policy.failureCodeFor(verdict) === 'STS-AUTHN-0228',
      'C1. a composite credential where the offer named none is refused ' +
      '(STS-AUTHN-0228)', JSON.stringify(verdict.failed));
    const c44 = made['ML-DSA-44-Ed25519'];
    const input44 = c44.input(kit.packedSelf(c44));
    input44.expectedAlgorithms = [provisional.ids['ML-DSA-87-ES384']];
    const verdict44 = webauthn.verifyRegistration(input44);
    t.check(!verdict44.ok &&
            policy.failureCodeFor(verdict44) === 'STS-AUTHN-0228',
      'C2. an ML-DSA-44-Ed25519 credential where the offer named only ' +
      'another composite is refused (STS-AUTHN-0228)',
      JSON.stringify(verdict44.failed));
  }

  // =========================================================================
  t.log.info('=== D. the request ===');
  // =========================================================================
  t.check(COMPOSITES.every(function (name) {
    return policy.algorithmsOffered().indexOf(name) < 0;
  }), 'D1. by default neither is requested',
    policy.algorithmsOffered().join(','));
  set('webauthn.algorithms', 'ML-DSA-87-ES384,ML-DSA-65-ES384,ML-DSA-87,' +
      'ES384,ES256');
  const ticked = policy.algorithmsOffered();
  const ids = policy.creationOptions('localhost').algorithms;
  t.check(ticked.join(',') ===
          'ML-DSA-87-ES384,ML-DSA-65-ES384,ML-DSA-87,ES384,ES256' &&
          JSON.stringify(ids.slice(0, 2)) ===
          JSON.stringify([provisional.ids['ML-DSA-87-ES384'],
                          provisional.ids['ML-DSA-65-ES384']]),
    'D2. ticked, both are requested first, in the order given, under the ' +
    'registry\'s identifiers', JSON.stringify({ ticked: ticked, ids: ids }));
  t.check(COMPOSITES.every(function (name) {
    return passkeyPolicy.PasskeyPolicy.isPostQuantum(name);
  }) && passkeyPolicy.POST_QUANTUM_DEFAULT_ALGORITHMS.every(function (n) {
    return COMPOSITES.indexOf(n) < 0;
  }), 'D3. a composite is post-quantum, and is no default of one');
  set('webauthn.pqcOnly', true);
  t.check(policy.algorithmsOffered().join(',') ===
          'ML-DSA-87-ES384,ML-DSA-65-ES384,ML-DSA-87',
    'D4. webauthn.pqcOnly keeps the composites with ML-DSA',
    policy.algorithmsOffered().join(','));
  set('webauthn.algorithms', 'ES384,ES256');
  t.check(policy.algorithmsOffered().join(',') ===
          'ML-DSA-87,ML-DSA-65,ML-DSA-44',
    'D5. where the list names no post-quantum algorithm, pqcOnly requests ' +
    'the ML-DSA three and never a composite',
    policy.algorithmsOffered().join(','));
  config.clearOverride('webauthn.pqcOnly');
  set('webauthn.algorithms', 'ML-DSA-87-ES384,ML-DSA-87,ES384,ES256');
  set('webauthn.pqcAlongsideClassical', true);
  const primary = policy.algorithmsOffered('primary');
  const pqc = policy.algorithmsOffered('pqc');
  t.check(primary.indexOf('ML-DSA-87-ES384') < 0 &&
          pqc.join(',') === 'ML-DSA-87-ES384,ML-DSA-87',
    'D6. with both lanes, the classical lane leaves the composite out and ' +
    'the post-quantum lane requests it',
    JSON.stringify({ primary: primary, pqc: pqc }));
  config.clearOverride('webauthn.pqcAlongsideClassical');
  config.clearOverride('webauthn.algorithms');

  // =========================================================================
  t.log.info('=== E. renumbering ===');
  // =========================================================================
  // What `coseAlgOfJwk()` answers for a stored key is the registry's
  // identifier for the name on the JWK: no number is stored, so changing
  // PROVISIONAL_COSE moves every enrolled key with it.
  t.check(COMPOSITES.every(function (name) {
    return webauthn.coseAlgOfJwk({ kty: 'AKP', alg: name, pub: 'AA' }) ===
           provisional.ids[name];
  }), 'E1. a stored composite key is mapped to its identifier by name, at ' +
      'verification');

  await compositeAttestation(t, made);
  attestationRule(t);

  clear();
  log.debug("Leaving run().");
}

module.exports = {
  name: 'webauthn_composite',
  describe: 'Hybrid post-quantum passkeys (#2630, #2686): the five ' +
            'composites of draft-ietf-jose-pq-composite-sigs-07 under its ' +
            'provisional COSE identifiers, made by a software authenticator ' +
            'written from the draft and verified by the service; the ' +
            'picker, the default, the lanes and pqcOnly; a composite ' +
            'attestation certificate',
  run: run
};
