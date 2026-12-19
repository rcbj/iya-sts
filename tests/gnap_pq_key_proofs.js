// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_pq_key_proofs.js
//
// ===========================================================================
// A GNAP KEY PROOF BY A POST-QUANTUM KEY (#2709), in process.
//
// A client key presented as an AKP JWK (RFC 9964) was turned into a node
// KeyObject, which node cannot make for a composite (STS-GNAP-0014) and
// which the HTTP message signature check does not take for ML-DSA
// (STS-KEYS-0131). `gnap/gnap_keys.ts` now keeps the AKP JWK itself as the
// key, after `crypto.js`'s `akpPublicKeyProblem()`, and every door verifies
// with it:
//
//   1. every post-quantum JOSE algorithm (ML-DSA-44/65/87, both SLH-DSAs, the
//      seven composites) proves a grant request by `httpsig`, `jwsd` and
//      `jws`, each through `GnapProof.verifyRequest()`;
//   1d. each of them as a `cert` key: a certificate holding the key, read
//      into its AKP JWK by `describe()`; a cert whose key is not the
//      proof's, an ML-KEM certificate (STS-GNAP-0015), and the switch off;
//   2. an ML-DSA-65 key proved by `mtls`: the certificate carrying it is
//      accepted, and another ML-DSA-65 certificate is STS-GNAP-0278;
//   3. the refusals: a `pub` of the wrong length and an AKP key under a
//      classical alg at describe(), a proof by another key of the same
//      algorithm, a proof naming another algorithm than the key's, and with
//      keys.postQuantumSigning off, the policy's own codes (STS-KEYS-0176 for
//      httpsig, STS-KEYS-0157 for jwsd and jws).
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const stsCrypto = require('../common/crypto');
const pqJose = require('../common/pq_jose');
const keys = require('../gnap/gnap_keys');
const algorithmRegistry = require('../common/crypto_impl/algorithm_registry');
const gnapProof = require('../gnap/gnap_proof');
const asn1js = require('asn1js');
const pkijs = require('pkijs');

pkijs.setEngine('gnap-pq-key-proofs', new pkijs.CryptoEngine({
  name: 'gnap-pq-key-proofs', crypto: crypto.webcrypto }));

const log = require('bunyan').createLogger({ name: 'gnap_pq_key_proofs',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = 'https://as.test';
const PATH = '/gnap/tx';
const TARGET = BASE + PATH;

const PQ_ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
  'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384',
  'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519',
  'ML-DSA-87-Ed448'];

// A GnapProof on the real modules, with this test's base URL and, for the
// mutual TLS cases, a stand-in for the TLS socket's peer certificate.
function proofInstance(peerDer) {
  log.debug("Entering proofInstance().");
  const deps = Object.assign(gnapProof.GnapProof.defaultDeps(), {
    baseUrlOf: function () {
      return BASE;
    }
  });
  if (peerDer) {
    deps.mtls = {
      peerCertificate: function () {
        return { raw: peerDer };
      },
      peerVerified: function () {
        return { verified: true };
      }
    };
  }
  log.debug("Leaving proofInstance().");
  return new gnapProof.GnapProof(deps);
}

function codeOf(result) {
  log.debug("Entering codeOf().");
  log.debug("Leaving codeOf().");
  return errorCodes.codeOf(result) || result.errorCode;
}

function b64u(value) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(value).toString('base64url');
}

// A post-quantum key pair and its public AKP JWK.
function pqKey(alg) {
  log.debug("Entering pqKey().");
  const made = pqJose.generate(alg);
  const jwk = { kty: 'AKP', alg: alg, kid: 'k-' + alg,
                pub: made.pub.toString('base64url') };
  log.debug("Leaving pqKey().");
  return { alg: alg, jwk: jwk, priv: made.priv };
}

// The grant request a client sends, naming `key` with `method`.
// What the request names the key by: its `jwk`, or the `cert` it was given
// as (section 7.1).
function presented(key) {
  log.debug("Entering presented().");
  log.debug("Leaving presented().");
  return key.cert ? { cert: key.cert } : { jwk: key.jwk };
}

function grantBody(key, method) {
  log.debug("Entering grantBody().");
  log.debug("Leaving grantBody().");
  return JSON.stringify({
    access_token: { access: ['photos'] },
    client: { key: Object.assign({ proof: method }, presented(key)) }
  });
}

// One request proved by `method` with `signer`'s private key, for the key
// `key` names. `alg` is the algorithm the proof says it is in.
function provedRequest(method, key, signer, alg) {
  log.debug("Entering provedRequest().");
  const body = grantBody(key, method);
  const now = Math.floor(Date.now() / 1000);
  const headers = { host: 'as.test' };
  let raw = Buffer.from(body, 'utf8');
  if (method === 'httpsig') {
    headers['content-type'] = 'application/json';
    headers['content-digest'] = stsCrypto.contentDigest(body, 'sha-256');
    const message = { method: 'POST', targetUri: TARGET, headers: headers };
    const signed = stsCrypto.signHttpMessage(message, {
      label: 'sig1',
      components: ['@method', '@target-uri', 'content-digest'],
      params: { created: now, keyid: key.jwk.kid, tag: 'gnap',
                nonce: crypto.randomBytes(12).toString('base64url') },
      key: { kty: 'AKP', alg: alg, pub: signer.jwk.pub,
             priv: signer.priv.toString('base64url') },
      algorithm: alg
    });
    if (!signed.ok) {
      throw new Error('httpsig signing failed: ' + signed.why);
    }
    const appended = stsCrypto.appendHttpSignature(message, signed).message;
    Object.assign(headers, appended.headers);
  } else {
    const header = { typ: method === 'jws' ? 'gnap-binding-jws'
                                           : 'gnap-binding-jwsd',
                     alg: alg, kid: key.jwk.kid, htm: 'POST', uri: TARGET,
                     created: now };
    const protectedB64 = b64u(JSON.stringify(header));
    const payload = method === 'jws'
      ? b64u(body)
      : b64u(crypto.createHash('sha256').update(raw).digest());
    const input = protectedB64 + '.' + payload;
    const sig = b64u(stsCrypto.jwsSignatureOver(alg, signer.priv,
                                                Buffer.from(input, 'ascii')));
    if (method === 'jws') {
      headers['content-type'] = 'application/jose';
      raw = Buffer.from(input + '.' + sig, 'ascii');
    } else {
      headers['content-type'] = 'application/json';
      headers['detached-jws'] = protectedB64 + '..' + sig;
    }
  }
  log.debug("Leaving provedRequest().");
  return { method: 'POST', url: PATH, headers: headers, rawBody: raw };
}

// Describe the key, read the request, verify it: the code, or 'ok'.
function outcome(instance, req, key, method) {
  log.debug("Entering outcome().");
  const descriptor = keys.describe(Object.assign({ proof: method },
                                                presented(key)));
  if (!descriptor.ok) {
    log.debug("Leaving outcome(). describe() refused.");
    return codeOf(descriptor);
  }
  const body = instance.readBody(req);
  if (!body.ok) {
    log.debug("Leaving outcome(). readBody() refused.");
    return codeOf(body);
  }
  const out = instance.verifyRequest(req, body, descriptor,
                                     { mtlsTrust: 'pki' });
  log.debug("Leaving outcome().");
  return out.ok ? 'ok' : codeOf(out) + ' ' + String(out.why).slice(0, 160);
}

// An ArrayBuffer of exactly a Buffer's bytes, for asn1js.
function asView(buf) {
  log.debug("Entering asView().");
  const b = Buffer.from(buf);
  log.debug("Leaving asView().");
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
}

// A PEM certificate whose subject key is the SubjectPublicKeyInfo `spkiDer`,
// signed by a throwaway ECDSA P-256 issuer: the subject key need not sign
// anything for the certificate to carry it, and a post-quantum signature on
// the certificate is no part of what describe() reads.
async function certificateOver(spkiDer, cn) {
  log.debug("Entering certificateOver(). " + cn);
  const issuer = await crypto.webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({
    valueHex: asView(Buffer.concat([Buffer.from([1]),
                                    crypto.randomBytes(8)])) });
  const name = function (value) {
    return new pkijs.RelativeDistinguishedNames({ typesAndValues: [
      new pkijs.AttributeTypeAndValue({ type: '2.5.4.3',
        value: new asn1js.Utf8String({ value: value }) })] });
  };
  cert.subject = name(cn);
  cert.issuer = name('gnap-pq-test-issuer');
  cert.notBefore.value = new Date(Date.now() - 3600000);
  cert.notAfter.value = new Date(Date.now() + 86400000);
  cert.subjectPublicKeyInfo = new pkijs.PublicKeyInfo({
    schema: asn1js.fromBER(asView(spkiDer)).result });
  await cert.sign(issuer.privateKey, 'SHA-256');
  const der = Buffer.from(cert.toSchema(true).toBER(false));
  log.debug("Leaving certificateOver().");
  return '-----BEGIN CERTIFICATE-----\n' + der.toString('base64') +
    '\n-----END CERTIFICATE-----\n';
}

// The SubjectPublicKeyInfo DER of a post-quantum key under an algorithm's
// X.509 name (the `pqc_x509.js` id).
function spkiOf(x509Name, pub) {
  log.debug("Entering spkiOf(). " + x509Name);
  const pem = String(stsCrypto.pqcX509PublicPem(x509Name, pub));
  log.debug("Leaving spkiOf().");
  return Buffer.from(pem.replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, ''), 'base64');
}

// A post-quantum key given as a certificate holding it.
async function pqCertKey(alg) {
  log.debug("Entering pqCertKey(). " + alg);
  const key = pqKey(alg);
  key.cert = await certificateOver(spkiOf(
    String(algorithmRegistry.spelling(alg, 'x509')), Buffer.from(key.jwk.pub,
                                                     'base64url')),
    'gnap-pq-' + alg);
  log.debug("Leaving pqCertKey().");
  return key;
}

// The public AKP JWK of an ML-DSA-65 certificate's key: the last 1952
// octets of its SubjectPublicKeyInfo (FIPS 204's public key size).
function certificateKey(cert) {
  log.debug("Entering certificateKey().");
  const der = stsCrypto.certificateSpkiDer(cert.certPem);
  const pub = Buffer.from(der).subarray(der.length - 1952);
  log.debug("Leaving certificateKey().");
  return { kty: 'AKP', alg: 'ML-DSA-65', kid: 'mtls-key',
           pub: pub.toString('base64url') };
}

async function run(t) {
  log.debug("Entering run().");
  config.setOverride('keys.postQuantumSigning', true);
  try {
    await body(t);
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
  log.debug("Leaving run().");
}

async function body(t) {
  log.debug("Entering body().");
  const instance = proofInstance(null);

  t.log.info('=== 1. every post-quantum algorithm, three methods ===');
  const failed = [];
  PQ_ALGS.forEach(function (alg) {
    const key = pqKey(alg);
    ['httpsig', 'jwsd', 'jws'].forEach(function (method) {
      const got = outcome(instance, provedRequest(method, key, key, alg), key,
                          method);
      if (got !== 'ok') {
        failed.push(alg + '/' + method + ': ' + got);
      }
    });
  });
  t.check(failed.length === 0,
          '1a. each of the ' + PQ_ALGS.length + ' post-quantum algorithms ' +
          'proves a grant request by httpsig, jwsd and jws',
          JSON.stringify(failed));
  const described = keys.describe({ proof: 'httpsig',
                                    jwk: pqKey('ML-DSA-44-ES256').jwk });
  t.check(described.ok && described.publicKey.kty === 'AKP' &&
          described.publicKey.priv === undefined &&
          described.thumbprint ===
            stsCrypto.jwkThumbprint(described.jwk) &&
          described.identity === 'jkt:' + described.thumbprint,
          '1b. a composite key is described by its AKP JWK and its RFC 7638 ' +
          'thumbprint', JSON.stringify(described.ok ? described.identity
                                                    : codeOf(described)));

  t.log.info('=== 1d. every post-quantum algorithm as a cert key ===');
  const certFailed = [];
  for (const alg of PQ_ALGS) {
    const key = await pqCertKey(alg);
    const asCert = keys.describe({ proof: 'httpsig', cert: key.cert });
    if (!asCert.ok || asCert.format !== 'cert' || asCert.alg !== alg ||
        asCert.publicKey.pub !== key.jwk.pub) {
      certFailed.push(alg + '/describe: ' + JSON.stringify(
        asCert.ok ? [asCert.format, asCert.alg] : codeOf(asCert)));
      continue;
    }
    ['httpsig', 'jwsd', 'jws'].forEach(function (method) {
      const got = outcome(instance, provedRequest(method, key, key, alg), key,
                          method);
      if (got !== 'ok') {
        certFailed.push(alg + '/' + method + ': ' + got);
      }
    });
  }
  t.check(certFailed.length === 0,
          '1d. each of the ' + PQ_ALGS.length + ' post-quantum algorithms, ' +
          'given as a cert key, is read into its AKP JWK and proves a ' +
          'request by httpsig, jwsd and jws', JSON.stringify(certFailed));
  const certKey = await pqCertKey('ML-DSA-65');
  const notItsKey = pqKey('ML-DSA-65');
  const wrongCert = ['httpsig', 'jwsd', 'jws'].map(function (method) {
    return outcome(instance, provedRequest(method, certKey, notItsKey,
                                           'ML-DSA-65'), certKey, method);
  });
  t.check(/^STS-(KEYS|GNAP)-\d{4} /.test(wrongCert[0]) &&
          /^STS-GNAP-0270/.test(wrongCert[1]) &&
          /^STS-GNAP-0270/.test(wrongCert[2]),
          '1e. a proof by a key the cert does not hold is refused, by any ' +
          'method', JSON.stringify(wrongCert));
  const kemCert = await certificateOver(spkiOf('ML-KEM-768',
    crypto.randomBytes(1184)), 'gnap-pq-ml-kem');
  const kem = keys.describe({ proof: 'httpsig', cert: kemCert });
  t.check(!kem.ok && codeOf(kem) === 'STS-GNAP-0015',
          '1f. a certificate holding an ML-KEM key, which no JWS algorithm ' +
          'names, is STS-GNAP-0015', JSON.stringify(codeOf(kem)));
  const certSignedOn = ['httpsig', 'jwsd', 'jws'].map(function (method) {
    return { method: method,
             req: provedRequest(method, certKey, certKey, 'ML-DSA-65') };
  });
  config.setOverride('keys.postQuantumSigning', false);
  let certOff;
  try {
    certOff = certSignedOn.map(function (one) {
      return outcome(instance, one.req, certKey, one.method);
    });
  } finally {
    config.setOverride('keys.postQuantumSigning', true);
  }
  t.check(/^STS-KEYS-0176/.test(certOff[0]) &&
          /^STS-KEYS-0157/.test(certOff[1]) &&
          /^STS-KEYS-0157/.test(certOff[2]),
          '1g. with keys.postQuantumSigning off a cert key\'s post-quantum ' +
          'proof is refused by the policy\'s own code',
          JSON.stringify(certOff));

  t.log.info('=== 2. mutual TLS with an ML-DSA-65 certificate ===');
  const cert = stsCrypto.selfSignedMlDsaCertificate({
    algorithm: 'ml-dsa-65', commonName: 'gnap-pq-client' });
  const other = stsCrypto.selfSignedMlDsaCertificate({
    algorithm: 'ml-dsa-65', commonName: 'gnap-pq-other' });
  const mtlsKey = { jwk: certificateKey(cert) };
  const plain = { method: 'POST', url: PATH,
                  headers: { 'content-type': 'application/json' },
                  rawBody: Buffer.from(grantBody(mtlsKey, 'mtls')) };
  const matched = outcome(proofInstance(Buffer.from(cert.certB64, 'base64')),
                          plain, mtlsKey, 'mtls');
  const mismatched = outcome(
    proofInstance(Buffer.from(other.certB64, 'base64')), plain, mtlsKey,
    'mtls');
  t.check(matched === 'ok' && /^STS-GNAP-0278/.test(mismatched),
          '2a. an ML-DSA-65 JWK is proved by the certificate carrying its ' +
          'key, and refused STS-GNAP-0278 by another',
          JSON.stringify([matched, mismatched]));

  t.log.info('=== 3. the refusals ===');
  const good = pqKey('ML-DSA-65');
  const shortPub = { jwk: Object.assign({}, good.jwk,
    { pub: good.jwk.pub.slice(0, 100) }) };
  const classicalAlg = { jwk: Object.assign({}, good.jwk, { alg: 'ES256' }) };
  t.check(codeOf(keys.describe({ proof: 'httpsig', jwk: shortPub.jwk })) ===
            'STS-GNAP-0014' &&
          codeOf(keys.describe({ proof: 'httpsig',
                                 jwk: classicalAlg.jwk })) ===
            'STS-GNAP-0013',
          '3a. an AKP key whose pub is the wrong length is STS-GNAP-0014, ' +
          'and one under a classical alg STS-GNAP-0013');
  const impostor = pqKey('ML-DSA-65');
  const forged = ['httpsig', 'jwsd', 'jws'].map(function (method) {
    return outcome(instance, provedRequest(method, good, impostor,
                                           'ML-DSA-65'), good, method);
  });
  t.check(/^STS-(KEYS|GNAP)-\d{4} /.test(forged[0]) &&
          /^STS-GNAP-0270/.test(forged[1]) &&
          /^STS-GNAP-0270/.test(forged[2]),
          '3b. a proof signed by another ML-DSA-65 key does not verify, by ' +
          'any method', JSON.stringify(forged));
  const ml44 = pqKey('ML-DSA-44');
  const otherAlg = ['httpsig', 'jwsd', 'jws'].map(function (method) {
    return outcome(instance, provedRequest(method, good, ml44, 'ML-DSA-44'),
                   good, method);
  });
  t.check(otherAlg.every(function (got) {
    return got !== 'ok';
  }) && /^STS-GNAP-0264/.test(otherAlg[1]) &&
          /^STS-GNAP-0264/.test(otherAlg[2]),
          '3c. a proof in another algorithm than the key\'s is refused, and ' +
          'by jwsd and jws as STS-GNAP-0264', JSON.stringify(otherAlg));
  // Signed while the setting is on (this service will not SIGN with a
  // post-quantum algorithm while it is off), verified once it is off.
  const signedOn = ['httpsig', 'jwsd', 'jws'].map(function (method) {
    return { method: method,
             req: provedRequest(method, good, good, 'ML-DSA-65') };
  });
  config.setOverride('keys.postQuantumSigning', false);
  let off;
  try {
    off = signedOn.map(function (one) {
      return outcome(instance, one.req, good, one.method);
    });
  } finally {
    config.setOverride('keys.postQuantumSigning', true);
  }
  t.check(/^STS-KEYS-0176/.test(off[0]) && /^STS-KEYS-0157/.test(off[1]) &&
          /^STS-KEYS-0157/.test(off[2]),
          '3d. with keys.postQuantumSigning off a post-quantum proof is ' +
          'refused by the policy\'s own code', JSON.stringify(off));
  log.debug("Leaving body().");
}

module.exports = {
  name: 'gnap_pq_key_proofs',
  describe: 'GNAP key proofs by post-quantum AKP keys (#2709): every ' +
            'algorithm by httpsig, jwsd and jws, ML-DSA over mutual TLS, ' +
            'and the refusals',
  run: run
};
