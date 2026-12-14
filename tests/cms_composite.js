// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cms_composite.js
//
// ===========================================================================
// COMPOSITE ML-DSA IN CMS (RFC 10082, #2636), in process.
//
// RFC 10082 puts RFC 10073's composite signatures in a CMS SignedData. The
// service signs and verifies them in ONE place, `common/crypto.js`'s
// `cmsCompositeSignedData()` and `cmsCompositeVerify()`, over `pq_jose.js`
// (node's OpenSSL). This file signs and verifies them INDEPENDENTLY: noble's
// ML-DSA and node's ECDSA, with M' and the SignedData written here from the
// two RFCs, so a pass is two readings of the documents agreeing. The keys
// and certificates are RFC 10073 Appendix E's, and the one SignedData RFC
// 10082 Appendix B prints is verified as it is printed
// (`tests/fixtures/rfc10082/vectors.json`, copied from the two RFCs).
//
//   A. THE REGISTRY: the `cms` rows are RFC 10082 section 2's OIDs, each
//      with Table 1's digest (SHA-512), the X.509 id and Label
//      `pqc_x509.js` has, and the JOSE name `pq_jose.js` signs under.
//   B. THE RFC's OWN EXAMPLE (Appendix B, id-MLDSA65-ECDSA-P256-SHA512):
//      verified by the independent verifier and by the service with RFC
//      10073's certificate; with a byte of either half changed, refused.
//   C. BOTH WAYS, FOR ML-DSA-87-ES384 AND ML-DSA-65-ES384: what the service
//      signs has section 3's shape (digestAlgorithms and digestAlgorithm
//      SHA-512 with no parameters, the signatureAlgorithm with none, the
//      content-type, message-digest and CMSAlgorithmProtection attributes)
//      and verifies independently; what the independent signer makes the
//      service verifies, with and without signed attributes.
//   D. WHAT IS REFUSED: either half changed; the other composite's Label;
//      the other composite's OID, and ML-DSA-87's; a digestAlgorithm other
//      than SHA-512 (`digest`), or with parameters; a signatureAlgorithm
//      with parameters; a CMSAlgorithmProtection naming another digest; a
//      wrong message-digest or content-type; an ECDSA half as r || s, which
//      `pq_jose.js` reads for JOSE and CMS never had; and everything while
//      `keys.postQuantumSigning` is off (`disabled`, and the signer throws).
//   E. PKINIT: `pkinitSignedData()` with a composite KDC key and
//      `pkinitVerifySignedData()` of a composite AuthPack; without signed
//      attributes PKINIT refuses what RFC 10082 alone allows. The KDC's
//      own composite reply over a real AS exchange is `kerberos_pkinit.js`.
//   F. PASSKEY EVIDENCE: a timestamp authority whose certificate holds a
//      composite key (issued by a classical CA built here with pkijs) is
//      accepted; with a half changed, under another anchor, or with the
//      switch off, refused.
//   G. CONCURRENCY: the signer and verifier hold no state, so interleaved
//      calls for both composites from many tasks each verify under their
//      own key and no other.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const asn1js = require('asn1js');
const pkijs = require('pkijs');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');
const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const registry = require('../common/crypto_impl/algorithm_registry');
const pqcX509 = require('../common/crypto_impl/pqc_x509');
const pqJose = require('../common/pq_jose');

const log = require('bunyan').createLogger({ name: 'cms_composite',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const VECTORS = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures',
  'rfc10082', 'vectors.json'), 'utf8'));

const OID = {
  signedData: '1.2.840.113549.1.7.2',
  data: '1.2.840.113549.1.7.1',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  algorithmProtection: '1.2.840.113549.1.9.52',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  authData: '1.3.6.1.5.2.3.1',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  mlDsa87: '2.16.840.1.101.3.4.3.19'
};

// RFC 10073 section 7 and Table 1 of RFC 10082, written out here rather
// than read from the service: the OID, the Label, the ML-DSA parameter set
// and sizes, the ECDSA half's hash and curve, and Appendix E's test case.
const ALGS = {
  'ML-DSA-87-ES384': { oid: '1.3.6.1.5.5.7.6.49', pki:
    'mldsa87-ecdsa-p384-sha512', label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
    ml: nobleDsa.ml_dsa87, mlPub: 2592, mlSig: 4627, hash: 'sha384',
    tc: 'id-MLDSA87-ECDSA-P384-SHA512' },
  'ML-DSA-65-ES384': { oid: '1.3.6.1.5.5.7.6.46', pki:
    'mldsa65-ecdsa-p384-sha512', label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
    ml: nobleDsa.ml_dsa65, mlPub: 1952, mlSig: 3309, hash: 'sha384',
    tc: 'id-MLDSA65-ECDSA-P384-SHA512' },
  'ML-DSA-65-ES256': { oid: '1.3.6.1.5.5.7.6.45', pki:
    'mldsa65-ecdsa-p256-sha512', label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512',
    ml: nobleDsa.ml_dsa65, mlPub: 1952, mlSig: 3309, hash: 'sha256',
    tc: 'id-MLDSA65-ECDSA-P256-SHA512' }
};
const SCOPE = ['ML-DSA-87-ES384', 'ML-DSA-65-ES384'];

const webcrypto = nodeCrypto.webcrypto;
pkijs.setEngine('cms-composite', new pkijs.CryptoEngine({
  name: 'cms-composite', crypto: webcrypto }));

// ----- DER, written here ----------------------------------------------------
// A HOT PATH: derLength(), tlv(), oid(), setOf(), algId(), attribute(),
// asView(), kids(), raw(), oidOf() and mPrime() run hundreds of times for
// every SignedData written or read here, so they carry no Entering/Leaving
// pair, which would drown the log.

function derLength(n) {
  if (n < 0x80) {
    return Buffer.from([n]);
  }
  const bytes = [];
  let rest = n;
  while (rest > 0) {
    bytes.unshift(rest & 0xff);
    rest = Math.floor(rest / 256);
  }
  return Buffer.from([0x80 | bytes.length].concat(bytes));
}

function tlv(tag, parts) {
  const body = Buffer.concat([].concat(parts).map(function (one) {
    return Buffer.from(one);
  }));
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function oid(dotted) {
  const arcs = dotted.split('.').map(Number);
  const out = [];
  const arc = function (value) {
    const septets = [value & 0x7f];
    let rest = Math.floor(value / 128);
    while (rest > 0) {
      septets.unshift((rest & 0x7f) | 0x80);
      rest = Math.floor(rest / 128);
    }
    out.push.apply(out, septets);
  };
  arc(arcs[0] * 40 + arcs[1]);
  arcs.slice(2).forEach(arc);
  return tlv(0x06, Buffer.from(out));
}

function setOf(items) {
  return tlv(0x31, items.map(function (one) {
    return Buffer.from(one);
  }).sort(Buffer.compare));
}

function algId(dotted, withNull) {
  return tlv(0x30, withNull ? [oid(dotted), Buffer.from([0x05, 0x00])]
                            : [oid(dotted)]);
}

function attribute(type, value) {
  return tlv(0x30, [oid(type), setOf([value])]);
}

function asView(buf) {
  const b = Buffer.from(buf);
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
}

function kids(node) {
  return node && node.valueBlock && Array.isArray(node.valueBlock.value)
    ? node.valueBlock.value : [];
}

function raw(node) {
  return Buffer.from(node.valueBeforeDecodeView);
}

function oidOf(node) {
  return String(node.valueBlock.toString());
}

// A certificate's issuer and serialNumber, as their DER.
function issuerAndSerial(certDer) {
  log.debug("Entering issuerAndSerial().");
  const tbs = kids(kids(asn1js.fromBER(asView(certDer)).result)[0]);
  const i = tbs[0].idBlock.tagClass === 3 ? 1 : 0;
  log.debug("Leaving issuerAndSerial().");
  return tlv(0x30, [raw(tbs[i + 2]), raw(tbs[i])]);
}

// ----- the composite, written here from RFC 10073 ---------------------------

function mPrime(label, data) {
  return Buffer.concat([Buffer.from('CompositeAlgorithmSignatures2025',
                                    'ascii'),
                        Buffer.from(label, 'ascii'), Buffer.from([0x00]),
                        nodeCrypto.createHash('sha512').update(data)
                          .digest()]);
}

// An Appendix E key: the ML-DSA seed and the ECPrivateKey, its public key
// and certificate.
function rfcKey(name) {
  log.debug("Entering rfcKey(). " + name);
  const alg = ALGS[name];
  const vector = VECTORS.certificates[alg.tc];
  const out = { alg: alg, name: name,
                pub: Buffer.from(vector.pk, 'base64'),
                certDer: Buffer.from(vector.x5c, 'base64') };
  if (vector.sk) {
    const sk = Buffer.from(vector.sk, 'base64');
    out.ml = alg.ml.keygen(new Uint8Array(sk.subarray(0, 32)));
    out.ec = nodeCrypto.createPrivateKey({ key: sk.subarray(32),
                                           format: 'der', type: 'sec1' });
    out.pkcs8Pem = '-----BEGIN PRIVATE KEY-----\n' + vector.sk_pkcs8 +
                   '\n-----END PRIVATE KEY-----\n';
  }
  log.debug("Leaving rfcKey().");
  return out;
}

function independentSign(key, data, o) {
  log.debug("Entering independentSign(). " + key.name);
  const opts = o || {};
  const label = opts.label || key.alg.label;
  const message = mPrime(label, data);
  const mlSig = Buffer.from(key.alg.ml.sign(key.ml.secretKey, message,
                                            Buffer.from(label, 'ascii')));
  const ecSig = nodeCrypto.sign(key.alg.hash, message, { key: key.ec,
    dsaEncoding: opts.p1363 ? 'ieee-p1363' : 'der' });
  log.debug("Leaving independentSign().");
  return Buffer.concat([mlSig, ecSig]);
}

function independentVerify(name, pub, data, signature) {
  log.debug("Entering independentVerify(). " + name);
  const alg = ALGS[name];
  const message = mPrime(alg.label, data);
  const mlOk = alg.ml.verify(new Uint8Array(pub.subarray(0, alg.mlPub)),
    message, new Uint8Array(signature.subarray(0, alg.mlSig)),
    Buffer.from(alg.label, 'ascii'));
  const point = pub.subarray(alg.mlPub);
  const half = (point.length - 1) / 2;
  let ecOk = false;
  try {
    const ecKey = nodeCrypto.createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: alg.hash === 'sha384' ? 'P-384' : 'P-256',
      x: point.subarray(1, 1 + half).toString('base64url'),
      y: point.subarray(1 + half).toString('base64url') } });
    ecOk = point[0] === 0x04 && nodeCrypto.verify(alg.hash, message,
      { key: ecKey, dsaEncoding: 'der' }, signature.subarray(alg.mlSig));
  } catch (e) {
    log.debug("Caught in independentVerify(): " + ((e && e.message) || e));
    ecOk = false;
  }
  log.debug("Leaving independentVerify(). " + mlOk + "/" + ecOk);
  return !!mlOk && ecOk;
}

// A SignedData written here. `o` chooses what is written:
//   contentType, content, attrs (false: none), digest (the SignerInfo's
//   digest name), digestParams, sigOid, sigParams, protection (false: none,
//   or `{ digest, sigOid }`), contentTypeAttr, messageDigest (bytes), and
//   sign(bytes) the signer.
function independentSignedData(key, o) {
  log.debug("Entering independentSignedData(). " + key.name);
  const contentType = o.contentType || OID.data;
  const content = Buffer.from(o.content || 'RFC 10082 test content');
  const digest = o.digest || 'sha512';
  const digestAlg = algId(OID[digest], !!o.digestParams);
  const sigOid = o.sigOid || key.alg.oid;
  let signedAttrs = null;
  let signedBytes = content;
  if (o.attrs !== false) {
    const attrs = [
      attribute(OID.contentType, oid(o.contentTypeAttr || contentType)),
      attribute(OID.messageDigest, tlv(0x04, o.messageDigest ||
        nodeCrypto.createHash(digest).update(content).digest()))
    ];
    if (o.protection !== false) {
      const p = o.protection || {};
      attrs.push(attribute(OID.algorithmProtection, tlv(0x30, [
        algId(OID[p.digest || digest], false),
        tlv(0xa1, [oid(p.sigOid || sigOid)])])));
    }
    signedAttrs = setOf(attrs);
    signedBytes = signedAttrs;
  }
  const signature = (o.sign || function (bytes) {
    return independentSign(key, bytes);
  })(signedBytes);
  const signerInfo = tlv(0x30, [
    tlv(0x02, Buffer.from([1])),
    issuerAndSerial(key.certDer),
    digestAlg
  ].concat(signedAttrs ? [Buffer.concat([Buffer.from([0xa0]),
                                         signedAttrs.subarray(1)])] : [])
   .concat([algId(sigOid, !!o.sigParams), tlv(0x04, signature)]));
  const out = tlv(0x30, [oid(OID.signedData), tlv(0xa0, [tlv(0x30, [
    tlv(0x02, Buffer.from([contentType === OID.data ? 1 : 3])),
    setOf([digestAlg]),
    tlv(0x30, [oid(contentType), tlv(0xa0, [tlv(0x04, content)])]),
    tlv(0xa0, [key.certDer].concat(o.extraCerts || [])),
    setOf([signerInfo])])])]);
  log.debug("Leaving independentSignedData().");
  return out;
}

// What a SignedData says, read here: the SET of digests, the one
// SignerInfo's fields, its signed attributes by type, and the bytes signed.
function readHere(der) {
  log.debug("Entering readHere().");
  const info = asn1js.fromBER(asView(der)).result;
  const sd = kids(kids(kids(info)[1])[0]);
  const si = kids(kids(sd[sd.length - 1])[0]);
  const attrs = {};
  kids(si[3]).forEach(function (a) {
    attrs[oidOf(kids(a)[0])] = kids(kids(a)[1]);
  });
  const signedBytes = raw(si[3]);
  signedBytes[0] = 0x31;
  const out = {
    digestSet: kids(sd[1]).map(function (one) {
      return { oid: oidOf(kids(one)[0]), params: kids(one).length > 1 };
    }),
    eContent: Buffer.from(kids(kids(kids(sd[2])[1])[0])[0] ?
      kids(kids(sd[2])[1])[0].valueBlock.valueHexView : []),
    digest: { oid: oidOf(kids(si[2])[0]), params: kids(si[2]).length > 1 },
    sig: { oid: oidOf(kids(si[4])[0]), params: kids(si[4]).length > 1 },
    attrs: attrs,
    signedBytes: signedBytes,
    signature: Buffer.from(si[5].valueBlock.valueHexView)
  };
  if (!out.eContent.length) {
    out.eContent = Buffer.from(kids(kids(sd[2])[1])[0].valueBlock
      .valueHexView);
  }
  log.debug("Leaving readHere().");
  return out;
}

function verifyHere(der, certDer, o) {
  log.debug("Entering verifyHere().");
  const read = stsCrypto.pkinitReadSignedData(der);
  const out = stsCrypto.cmsCompositeVerify(read, read.signerInfos[0],
                                           certDer, o || {});
  log.debug("Leaving verifyHere(). " + out.ok);
  return out;
}

function flip(der, signatureOffset) {
  log.debug("Entering flip().");
  // The signature OCTET STRING is the SignerInfo's last field and so the
  // last bytes of the ContentInfo: an offset from its start, from the end.
  const read = readHere(der);
  const at = der.length - read.signature.length + signatureOffset;
  const out = Buffer.from(der);
  out[at] ^= 0x01;
  log.debug("Leaving flip().");
  return out;
}

function set(key, value) {
  log.debug("Entering set(). " + key);
  const done = config.setOverride(key, value);
  if (done && done.ok === false) {
    log.debug("Leaving set(). Refused.");
    throw new Error('setting ' + key + ' was refused: ' +
                    (done.errors || []).join('; '));
  }
  log.debug("Leaving set().");
}

// ----- A. the registry ------------------------------------------------------

function theRegistry(t) {
  log.debug("Entering theRegistry().");
  t.log.info('=== A. the registry ===');
  const view = registry.cmsSignatures();
  Object.keys(ALGS).forEach(function (name) {
    const alg = ALGS[name];
    const row = view[alg.oid];
    const x = pqcX509.COMPOSITE_ALGS[alg.pki];
    t.check(!!row && row.key === 'composite' && row.digest === 'sha512' &&
            row.alg === name && row.pki === alg.pki &&
            row.label === x.name && x.oid === alg.oid &&
            x.label === alg.label &&
            pqJose.COMPOSITES[name].label === alg.label,
            'A1. ' + name + ': RFC 10082 section 2\'s OID ' + alg.oid +
            ', Table 1\'s SHA-512, and the Label pqc_x509 and pq_jose sign ' +
            'under', JSON.stringify(row));
    t.check(registry.bySpelling('cms', alg.oid).id === name &&
            stsCrypto.cmsCompositeForKeyAlg(alg.pki).oid === alg.oid,
            'A2. ' + name + ' is one row on every surface, found by its key ' +
            'id');
  });
  t.check(Object.keys(stsCrypto.CMS_COMPOSITE_SIGNATURES).length === 3 &&
          stsCrypto.cmsCompositeSignature(OID.mlDsa87) === null,
          'A3. exactly three composites sign CMS, and pure ML-DSA is not one');
  const kdc = config.SETTINGS.filter(function (r) {
    return r.key === 'krb5.pkinitKdcKeyAlgorithm';
  })[0];
  const pki = require('../common/pki');
  t.check(SCOPE.every(function (name) {
    return kdc.enumValues.indexOf(ALGS[name].pki) >= 0 &&
           pki.KDC_KEY_ALGS.indexOf(ALGS[name].pki) >= 0;
  }) && kdc.dflt === 'ec-p384' &&
          kdc.enumValues.indexOf(ALGS['ML-DSA-65-ES256'].pki) < 0,
          'A4. a KDC key may be either hybrid, the default stays ec-p384');
  log.debug("Leaving theRegistry().");
}

// ----- B. the RFC's own example ---------------------------------------------

function theExample(t) {
  log.debug("Entering theExample().");
  t.log.info('=== B. RFC 10082 Appendix B ===');
  const der = Buffer.from(VECTORS.example, 'base64');
  const key = rfcKey('ML-DSA-65-ES256');
  const here = readHere(der);
  t.check(here.sig.oid === ALGS['ML-DSA-65-ES256'].oid && !here.sig.params &&
          here.digest.oid === OID.sha512 && !here.digest.params &&
          here.digestSet.length === 1 && here.digestSet[0].oid === OID.sha512,
          'B1. the example is id-MLDSA65-ECDSA-P256-SHA512 over SHA-512, ' +
          'parameters absent');
  t.check(independentVerify('ML-DSA-65-ES256', key.pub, here.signedBytes,
                            here.signature),
          'B2. the independent verifier verifies the example with RFC ' +
          '10073\'s key');
  const verified = verifyHere(der, key.certDer);
  t.check(verified.ok && verified.digest === 'sha512',
          'B3. the service verifies the example with RFC 10073\'s ' +
          'certificate', JSON.stringify(verified));
  const pkinit = stsCrypto.pkinitVerifySignedData(
    stsCrypto.pkinitReadSignedData(der), key.certDer);
  t.check(pkinit.ok, 'B4. and so does PKINIT\'s verifier, which requires ' +
          'the signed attributes the example has', JSON.stringify(pkinit));
  const mlBad = verifyHere(flip(der, 100), key.certDer);
  const ecBad = verifyHere(flip(der, here.signature.length - 3), key.certDer);
  t.check(!mlBad.ok && mlBad.reason === 'signature' && !ecBad.ok &&
          ecBad.reason === 'signature',
          'B5. a byte of either half changed is refused',
          JSON.stringify([mlBad, ecBad]));
  log.debug("Leaving theExample().");
}

// ----- C. both ways ---------------------------------------------------------

function bothWays(t) {
  log.debug("Entering bothWays().");
  t.log.info('=== C. both ways ===');
  SCOPE.forEach(function (name) {
    const key = rfcKey(name);
    t.check(Buffer.from(key.ml.publicKey).equals(
              key.pub.subarray(0, key.alg.mlPub)),
            'C0. ' + name + ': the fixture\'s seed makes its public key');
    const content = Buffer.from('signed by the service as ' + name);
    const der = stsCrypto.cmsCompositeSignedData({
      contentType: OID.data, content: content, signerCertDer: key.certDer,
      chainDers: [], privateKey: key.pkcs8Pem, keyAlg: key.alg.pki });
    const here = readHere(der);
    const protection = here.attrs[OID.algorithmProtection];
    const pKids = protection ? kids(protection[0]) : [];
    t.check(here.digestSet.length === 1 &&
            here.digestSet[0].oid === OID.sha512 &&
            !here.digestSet[0].params && here.digest.oid === OID.sha512 &&
            !here.digest.params && here.sig.oid === key.alg.oid &&
            !here.sig.params,
            'C1. ' + name + ': digestAlgorithms and digestAlgorithm are ' +
            'SHA-512 and the signatureAlgorithm its OID, no parameters ' +
            '(RFC 10082 sections 2, 3.2 and 3.4)', JSON.stringify(here.sig));
    t.check(oidOf(here.attrs[OID.contentType][0]) === OID.data &&
            Buffer.from(here.attrs[OID.messageDigest][0].valueBlock
              .valueHexView).equals(nodeCrypto.createHash('sha512')
              .update(content).digest()) &&
            pKids.length === 2 && oidOf(kids(pKids[0])[0]) === OID.sha512 &&
            pKids[1].idBlock.tagClass === 3 &&
            pKids[1].idBlock.tagNumber === 1 &&
            oidOf(kids(pKids[1])[0]) === key.alg.oid,
            'C2. ' + name + ': content-type, a SHA-512 message-digest and ' +
            'a CMSAlgorithmProtection naming both algorithms (section 3.3, ' +
            'section 5)');
    t.check(independentVerify(name, key.pub, here.signedBytes,
                              here.signature),
            'C3. ' + name + ': what the service signs verifies ' +
            'independently over the 0x31 signed attributes');
    t.check(verifyHere(der, key.certDer).ok,
            'C4. ' + name + ': and the service verifies its own');
    const mine = independentSignedData(key, { content: 'made here' });
    const verified = verifyHere(mine, key.certDer);
    t.check(verified.ok && verified.digest === 'sha512',
            'C5. ' + name + ': what the independent signer makes the ' +
            'service verifies', JSON.stringify(verified));
    const bare = independentSignedData(key, { content: 'no attributes',
                                              attrs: false });
    t.check(verifyHere(bare, key.certDer).ok,
            'C6. ' + name + ': without signed attributes, the signature ' +
            'over the eContent verifies (section 3.3)');
  });
  log.debug("Leaving bothWays().");
}

// ----- D. what is refused ---------------------------------------------------

function refusals(t) {
  log.debug("Entering refusals().");
  t.log.info('=== D. what is refused ===');
  SCOPE.forEach(function (name) {
    const key = rfcKey(name);
    const other = rfcKey(name === 'ML-DSA-87-ES384' ? 'ML-DSA-65-ES384'
                                                    : 'ML-DSA-87-ES384');
    const good = independentSignedData(key, {});
    const sigLength = readHere(good).signature.length;
    const cases = [
      ['the ML-DSA half changed', flip(good, 50), 'signature'],
      ['the ECDSA half changed', flip(good, sigLength - 4), 'signature'],
      ['signed under the other composite\'s Label',
       independentSignedData(key, { sign: function (bytes) {
         return independentSign(key, bytes, { label: other.alg.label });
       } }), 'signature'],
      ['named as the other composite',
       independentSignedData(key, { sigOid: other.alg.oid }), 'signature'],
      ['a SHA-384 digestAlgorithm and message-digest',
       independentSignedData(key, { digest: 'sha384' }), 'digest'],
      ['a SHA-512 digestAlgorithm with NULL parameters',
       independentSignedData(key, { digestParams: true }), 'digest'],
      ['a signatureAlgorithm with NULL parameters',
       independentSignedData(key, { sigParams: true }), 'signature'],
      ['a CMSAlgorithmProtection naming SHA-384',
       independentSignedData(key, { protection: { digest: 'sha384' } }),
       'signature'],
      ['a CMSAlgorithmProtection naming the other composite',
       independentSignedData(key, { protection: { sigOid: other.alg.oid } }),
       'signature'],
      ['a message-digest of other bytes',
       independentSignedData(key, { messageDigest: Buffer.alloc(64, 7) }),
       'signature'],
      ['a content-type attribute naming other content',
       independentSignedData(key, { contentTypeAttr: OID.authData }),
       'signature'],
      ['the ECDSA half as r || s',
       independentSignedData(key, { sign: function (bytes) {
         return independentSign(key, bytes, { p1363: true });
       } }), 'signature']
    ];
    cases.forEach(function (c, i) {
      const verdict = verifyHere(c[1], key.certDer);
      t.check(!verdict.ok && verdict.reason === c[2],
              'D' + (i + 1) + '. ' + name + ': ' + c[0] + ' is refused (' +
              c[2] + ')', JSON.stringify(verdict));
    });
    const asPure = stsCrypto.pkinitVerifySignedData(
      stsCrypto.pkinitReadSignedData(independentSignedData(key,
        { sigOid: OID.mlDsa87, protection: false })), key.certDer);
    t.check(!asPure.ok, 'D13. ' + name + ': named as pure ML-DSA-87, PKINIT ' +
            'refuses it', JSON.stringify(asPure));
    const otherCert = verifyHere(good, other.certDer);
    t.check(!otherCert.ok && otherCert.reason === 'signature',
            'D14. ' + name + ': under the other composite\'s certificate, ' +
            'refused', JSON.stringify(otherCert));
  });
  // THE SWITCH, BOTH WAYS.
  const key = rfcKey('ML-DSA-87-ES384');
  const good = independentSignedData(key, {});
  set('keys.postQuantumSigning', false);
  let threw = null;
  let off = null;
  try {
    off = verifyHere(good, key.certDer);
    try {
      stsCrypto.cmsCompositeSignedData({ contentType: OID.data,
        content: Buffer.from('x'), signerCertDer: key.certDer,
        chainDers: [], privateKey: key.pkcs8Pem, keyAlg: key.alg.pki });
    } catch (e) {
      log.debug("Caught in refusals(): " + ((e && e.message) || e));
      threw = (e && e.message) || String(e);
    }
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
  t.check(off && !off.ok && off.reason === 'disabled' &&
          /keys\.postQuantumSigning/.test(off.why),
          'D15. with keys.postQuantumSigning off, a composite is not ' +
          'accepted (disabled)', JSON.stringify(off));
  t.check(!!threw && /keys\.postQuantumSigning/.test(threw),
          'D16. and none is made', String(threw));
  t.check(verifyHere(good, key.certDer).ok,
          'D17. switched on again, the same SignedData verifies');
  log.debug("Leaving refusals().");
}

// ----- E. PKINIT ------------------------------------------------------------

function pkinit(t) {
  log.debug("Entering pkinit().");
  t.log.info('=== E. PKINIT ===');
  SCOPE.forEach(function (name) {
    const key = rfcKey(name);
    const kdcReply = stsCrypto.pkinitSignedData({
      contentType: stsCrypto.PKINIT_OID.kemKeyData,
      content: Buffer.from('kem-content'), signerCertDer: key.certDer,
      chainDers: [], privateKey: key.pkcs8Pem, keyAlg: key.alg.pki });
    const here = readHere(kdcReply);
    const read = stsCrypto.pkinitReadSignedData(kdcReply);
    const verified = stsCrypto.pkinitVerifySignedData(read, key.certDer);
    t.check(here.sig.oid === key.alg.oid && verified.ok &&
            verified.digest === 'sha512' &&
            read.eContentType === stsCrypto.PKINIT_OID.kemKeyData &&
            independentVerify(name, key.pub, here.signedBytes,
                              here.signature),
            'E1. ' + name + ': a KDC reply signed by pkinitSignedData() ' +
            'verifies independently and in PKINIT',
            JSON.stringify(verified));
    const authPack = independentSignedData(key, {
      contentType: OID.authData, content: Buffer.from('an AuthPack') });
    const client = stsCrypto.pkinitVerifySignedData(
      stsCrypto.pkinitReadSignedData(authPack), key.certDer);
    t.check(client.ok, 'E2. ' + name + ': an AuthPack the independent ' +
            'signer made verifies in PKINIT', JSON.stringify(client));
    const bare = independentSignedData(key, { contentType: OID.authData,
      content: Buffer.from('an AuthPack'), attrs: false });
    const noAttrs = stsCrypto.pkinitVerifySignedData(
      stsCrypto.pkinitReadSignedData(bare), key.certDer);
    t.check(!noAttrs.ok && noAttrs.reason === 'signature',
            'E3. ' + name + ': PKINIT refuses one without signed ' +
            'attributes (RFC 4556 section 3.2.1)', JSON.stringify(noAttrs));
    const sha384 = stsCrypto.pkinitVerifySignedData(
      stsCrypto.pkinitReadSignedData(independentSignedData(key, {
        contentType: OID.authData, digest: 'sha384' })), key.certDer);
    t.check(!sha384.ok && sha384.reason === 'digest',
            'E4. ' + name + ': SHA-384 is PKINIT\'s `digest` refusal ' +
            '(KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED)',
            JSON.stringify(sha384));
  });
  set('keys.postQuantumSigning', false);
  let off = null;
  try {
    const key = rfcKey('ML-DSA-65-ES384');
    off = stsCrypto.pkinitVerifySignedData(stsCrypto.pkinitReadSignedData(
      independentSignedData(key, { contentType: OID.authData })),
      key.certDer);
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
  t.check(off && !off.ok && off.reason === 'disabled',
          'E5. with the switch off PKINIT answers `disabled`, which the ' +
          'KDC records as STS-KRB-0271', JSON.stringify(off));
  log.debug("Leaving pkinit().");
}

// ----- F. passkey evidence --------------------------------------------------

// A certificate signed by `issuer` (a pkijs certificate and its CryptoKey),
// or self-signed when there is none.
async function certificate(o) {
  log.debug("Entering certificate(). " + o.cn);
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ value: o.serial });
  const name = function (cn) {
    return new pkijs.RelativeDistinguishedNames({ typesAndValues: [
      new pkijs.AttributeTypeAndValue({ type: '2.5.4.3',
        value: new asn1js.Utf8String({ value: cn }) })] });
  };
  cert.subject = name(o.cn);
  cert.issuer = o.issuer ? o.issuer.cert.subject : name(o.cn);
  cert.notBefore.value = new Date(Date.now() - 3600000);
  cert.notAfter.value = new Date(Date.now() + 2 * 86400000);
  if (o.spkiDer) {
    cert.subjectPublicKeyInfo = new pkijs.PublicKeyInfo({
      schema: asn1js.fromBER(asView(o.spkiDer)).result });
  } else {
    await cert.subjectPublicKeyInfo.importKey(o.publicKey);
  }
  const keyUsage = new asn1js.BitString({ unusedBits: o.ca ? 1 : 7,
    valueHex: asView(Buffer.from([o.ca ? 0x06 : 0x80])) });
  cert.extensions = [
    new pkijs.Extension({ extnID: '2.5.29.19', critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: !!o.ca }).toSchema()
        .toBER(false) }),
    new pkijs.Extension({ extnID: '2.5.29.15', critical: true,
      extnValue: keyUsage.toBER(false) })
  ];
  if (!o.ca) {
    cert.extensions.push(new pkijs.Extension({ extnID: '2.5.29.37',
      critical: true, extnValue: new pkijs.ExtKeyUsage({
        keyPurposes: ['1.3.6.1.5.5.7.3.8'] }).toSchema().toBER(false) }));
  }
  await cert.sign(o.issuer ? o.issuer.key : o.privateKey, 'SHA-384');
  log.debug("Leaving certificate().");
  return cert;
}

async function classicalCa(cn, serial) {
  log.debug("Entering classicalCa(). " + cn);
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDSA',
    namedCurve: 'P-384' }, true, ['sign', 'verify']);
  const cert = await certificate({ cn: cn, serial: serial, ca: true,
    publicKey: pair.publicKey, privateKey: pair.privateKey });
  log.debug("Leaving classicalCa().");
  return { cert: cert, key: pair.privateKey,
           pem: '-----BEGIN CERTIFICATE-----\n' +
             Buffer.from(cert.toSchema().toBER(false)).toString('base64') +
             '\n-----END CERTIFICATE-----\n' };
}

async function passkeyEvidence(t) {
  log.debug("Entering passkeyEvidence().");
  t.log.info('=== F. passkey evidence ===');
  const Evidence = require('../common/passkey_evidence').PasskeyEvidence;
  const ca = await classicalCa('IYA Synthetic Composite TSA CA', 1);
  const stranger = await classicalCa('IYA Synthetic Stranger CA', 2);
  const key = rfcKey('ML-DSA-87-ES384');
  const spkiDer = tlv(0x30, [algId(key.alg.oid, false),
    tlv(0x03, Buffer.concat([Buffer.from([0x00]), key.pub]))]);
  const leaf = await certificate({ cn: 'IYA Synthetic Composite TSA',
    serial: 3, issuer: ca, spkiDer: spkiDer });
  const tsaKey = Object.assign({}, key, {
    certDer: Buffer.from(leaf.toSchema().toBER(false)) });
  // A signer certificate nobody anchors: the same composite key, issued by
  // the stranger. A token naming it as signer and carrying the genuine
  // leaf AFTER it must not pass the chain on the genuine one (F6).
  const forged = await certificate({ cn: 'IYA Synthetic Composite TSA',
    serial: 4, issuer: stranger, spkiDer: spkiDer });
  const forgedKey = Object.assign({}, key, {
    certDer: Buffer.from(forged.toSchema().toBER(false)) });
  let serial = 10;
  let tamper = false;
  let smuggle = false;
  const tsaFetch = async function (_url, options) {
    log.debug("Entering tsaFetch().");
    const request = new pkijs.TimeStampReq({ schema:
      asn1js.fromBER(asView(Buffer.from(options.body))).result });
    serial += 1;
    const tst = Buffer.from(new pkijs.TSTInfo({ version: 1,
      policy: '1.2.3.4.1', messageImprint: request.messageImprint,
      serialNumber: new asn1js.Integer({ value: serial }),
      genTime: new Date() }).toSchema().toBER(false));
    let token = smuggle
      ? independentSignedData(forgedKey, { contentType: OID.tstInfo,
          content: tst, extraCerts: [tsaKey.certDer] })
      : independentSignedData(tsaKey, { contentType: OID.tstInfo,
                                        content: tst });
    if (tamper) {
      token = flip(token, 40);
    }
    const body = tlv(0x30, [tlv(0x30, [tlv(0x02, Buffer.from([0]))]), token]);
    log.debug("Leaving tsaFetch().");
    return { ok: true, status: HttpStatus.OK,
             arrayBuffer: async function () {
               return asView(body);
             } };
  };
  const anchors = 'webauthn.attestationEvidenceTsaTrustAnchors';
  set('webauthn.attestationEvidenceTsaUrl', 'https://tsa.example.test/');
  set(anchors, ca.pem);
  const evidence = new Evidence(tsaFetch);
  const attempt = async function () {
    log.debug("Entering attempt().");
    try {
      const made = await evidence.create(Buffer.from('a verified ' +
                                                     'attestation'));
      log.debug("Leaving attempt(). Made.");
      return { ok: true, record: made };
    } catch (e) {
      log.debug("Caught in attempt(): " + ((e && e.message) || e));
      log.debug("Leaving attempt(). Refused.");
      return { ok: false, why: (e && e.message) || String(e) };
    }
  };
  try {
    const good = await attempt();
    t.check(good.ok && good.record.timestamps.length === 1,
            'F1. a composite TSA under a classical CA anchors an RFC 4998 ' +
            'evidence record', JSON.stringify(good.ok ? 'ok' : good));
    if (good.ok) {
      const renewed = await evidence.renew(good.record,
                                           good.record.renewAfter);
      t.check(renewed.timestamps.length === 2,
              'F2. and renews it with a second composite token');
    }
    tamper = true;
    const tampered = await attempt();
    tamper = false;
    t.check(!tampered.ok && /did not verify/.test(tampered.why),
            'F3. a token with a byte of its signature changed is refused',
            JSON.stringify(tampered));
    set(anchors, stranger.pem);
    const otherAnchor = await attempt();
    set(anchors, ca.pem);
    t.check(!otherAnchor.ok && /chain/.test(otherAnchor.why),
            'F4. under another anchor, the chain refuses it',
            JSON.stringify(otherAnchor));
    smuggle = true;
    const smuggled = await attempt();
    smuggle = false;
    t.check(!smuggled.ok && /chain/.test(smuggled.why),
            'F6. a token signed under a certificate nobody anchors, '  +
            'carrying an anchored certificate after it, is refused: the ' +
            'chain checked is the signer\'s, not the last one carried',
            JSON.stringify(smuggled));
    set('keys.postQuantumSigning', false);
    const off = await attempt();
    config.clearOverride('keys.postQuantumSigning');
    t.check(!off.ok && /keys\.postQuantumSigning/.test(off.why),
            'F5. with keys.postQuantumSigning off, refused',
            JSON.stringify(off));
  } finally {
    config.clearOverride('keys.postQuantumSigning');
    config.clearOverride('webauthn.attestationEvidenceTsaUrl');
    config.clearOverride(anchors);
  }
  log.debug("Leaving passkeyEvidence().");
}

// ----- G. concurrency -------------------------------------------------------

async function concurrency(t) {
  log.debug("Entering concurrency().");
  t.log.info('=== G. concurrency ===');
  const keys = SCOPE.map(rfcKey);
  const tasks = [];
  for (let i = 0; i < 16; i++) {
    tasks.push((async function (n) {
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
      const key = keys[n % 2];
      const der = stsCrypto.cmsCompositeSignedData({ contentType: OID.data,
        content: Buffer.from('task ' + n), signerCertDer: key.certDer,
        chainDers: [], privateKey: key.pkcs8Pem, keyAlg: key.alg.pki });
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
      const here = readHere(der);
      return { own: verifyHere(der, key.certDer).ok,
               other: verifyHere(der, keys[(n + 1) % 2].certDer).ok,
               content: here.eContent.toString() === 'task ' + n,
               independent: independentVerify(key.name, key.pub,
                                              here.signedBytes,
                                              here.signature) };
    })(i));
  }
  const results = await Promise.all(tasks);
  t.check(results.every(function (r) {
    return r.own && !r.other && r.content && r.independent;
  }), 'G1. sixteen interleaved signings of both composites each verify ' +
      'under their own key and content, independently too, and under ' +
      'no other', JSON.stringify(results.filter(function (r) {
    return !(r.own && !r.other && r.content && r.independent);
  })));
  log.debug("Leaving concurrency().");
}

async function run(t) {
  log.debug("Entering run().");
  theRegistry(t);
  theExample(t);
  bothWays(t);
  refusals(t);
  pkinit(t);
  await passkeyEvidence(t);
  await concurrency(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'cms_composite',
  describe: 'Composite ML-DSA in CMS (RFC 10082, #2636): ML-DSA-87-ES384 ' +
            'and ML-DSA-65-ES384 signed and verified both ways against an ' +
            'independent signer written from the RFCs, RFC 10082\'s own ' +
            'example verified, every refusal, PKINIT and passkey evidence',
  run: run
};
