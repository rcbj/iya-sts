// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: mdoc_wallet_kit.js
//
// ===========================================================================
// AN ISO/IEC 18013-5 mdoc HOLDER FOR THE PROTOCOL JOBS, WITH POST-QUANTUM
// DEVICE KEYS (#2716) — A HELPER, NOT A JOB.
//
// The suite had no wallet that could hold an mdoc and sign its DeviceAuth
// with anything but ES256: `sts_oid4vp_conformance.js`'s wallet is the
// OpenID Foundation suite's own, and `vci_wallet.js` is the debugger's
// browser module, WebCrypto and P-256 only. #2687 lets the issuer sign the
// Mobile Security Object with ML-DSA-44/65/87 (RFC 9964, COSE -48 to -50)
// and the five composites of draft-ietf-jose-pq-composite-sigs-07
// (provisional COSE -54 to -58), and the Verifier accept them on issuerAuth
// and DeviceAuth; nothing drove that over the wire until this kit.
//
// WHAT IT HOLDS, ONCE:
//
//   * CBOR (RFC 8949), encoder and decoder, written here: definite lengths,
//     the major types an mdoc uses, tags kept as `Tagged`, a byte string
//     always a Buffer and a map always a Map, so a value read and written
//     back keeps the bytes the issuer's digests and signature cover (an
//     IssuerSignedItemBytes and a COSE protected header are byte strings,
//     carried, never re-encoded);
//   * DER, enough of X.509 (RFC 5280) to read a certificate's TBS, its
//     signature algorithm and value, its issuer and subject as bytes, and its
//     key's algorithm and bits — the chain check of a post-quantum document
//     signer, whose key node's X509Certificate cannot read (a composite);
//   * device keys in ES256 (node's crypto), ML-DSA and the composites
//     (`pqc.js`: @noble/post-quantum 0.4.1 and @noble/curves, written from
//     FIPS 204 and the draft), each with its JWK for a proof of possession
//     and its COSE identifier for a DeviceAuth;
//   * the OpenID4VP 1.0 Appendix B.2.6.1 SessionTranscript, the
//     DeviceAuthentication structure of ISO/IEC 18013-5 section 9.1.3, and
//     the DeviceResponse a wallet posts.
//
// THE WALLET IS INDEPENDENT: nothing here requires the service's code. A
// wallet that shared the service's CBOR codec or its COSE signer would
// agree with it where both are wrong (`sts_oid4vp_wallet.js` argues the
// same). The COSE identifiers and OIDs below are the specifications', typed
// here, and the job compares the first against what the issuer publishes.
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const nodeCrypto = require("crypto");
const pqc = require("./pqc.js");

const log = require("bunyan").createLogger({ name: "mdoc_wallet_kit",
  level: process.env.LOG_LEVEL || "info" });

// COSE algorithm identifiers: RFC 9053 (ES256), RFC 9964 (ML-DSA), and the
// PROVISIONAL composite values draft-ietf-jose-pq-composite-sigs-07 section
// 5.2 asks IANA for. A provisional value may move when IANA assigns; the job
// checks each against the issuer's metadata so a move fails as that.
const COSE_ALG = {
  "ES256": -7,
  "ML-DSA-44": -48,
  "ML-DSA-65": -49,
  "ML-DSA-87": -50,
  "ML-DSA-44-ES256": -54,
  "ML-DSA-65-ES256": -55,
  "ML-DSA-65-ES384": -56,
  "ML-DSA-87-ES384": -57,
  "ML-DSA-44-Ed25519": -58
};

// Certificate key and signature OIDs: RFC 9881 for ML-DSA, the LAMPS
// composite draft (draft-ietf-lamps-pq-composite-sigs) for the composites,
// RFC 5480 / RFC 5758 for P-256 and ECDSA with SHA-256.
const OID = {
  "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
  "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
  "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
  "ML-DSA-44-ES256": "1.3.6.1.5.5.7.6.40",
  "ML-DSA-65-ES256": "1.3.6.1.5.5.7.6.45",
  "ML-DSA-65-ES384": "1.3.6.1.5.5.7.6.46",
  "ML-DSA-87-ES384": "1.3.6.1.5.5.7.6.49",
  "ML-DSA-44-Ed25519": "1.3.6.1.5.5.7.6.39",
  ecPublicKey: "1.2.840.10045.2.1",
  ecdsaWithSha256: "1.2.840.10045.4.3.2"
};

// ISO/IEC 18013-5's tag for embedded CBOR (RFC 8949 section 3.4.5.1).
const TAG_ENCODED_CBOR = 24;

// ---------------------------------------------------------------- CBOR
// A tagged item (RFC 8949 section 3.4). Built once per tag in every item
// encoded or decoded: no Entering/Leaving pair, which would drown the log.
class Tagged {
  constructor(tag, value) {
    this.tag = tag;
    this.value = value;
  }
}

function head(major, n) {
  // A hot path inside encode(), called once per item: no Entering/Leaving
  // pair, which would drown the log on every credential.
  if (n < 24) {
    return Buffer.from([(major << 5) | n]);
  }
  if (n < 0x100) {
    return Buffer.from([(major << 5) | 24, n]);
  }
  if (n < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  if (n < 0x100000000) {
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = (major << 5) | 27;
  b.writeBigUInt64BE(BigInt(n), 1);
  return b;
}

// RFC 8949 encoding, preferred serialisation of lengths. Recursive and on
// the same hot path as head(): no Entering/Leaving pair.
function encode(value) {
  if (value === null) {
    return Buffer.from([0xf6]);
  }
  if (value === undefined) {
    return Buffer.from([0xf7]);
  }
  if (value === true) {
    return Buffer.from([0xf5]);
  }
  if (value === false) {
    return Buffer.from([0xf4]);
  }
  if (value instanceof Tagged) {
    return Buffer.concat([head(6, value.tag), encode(value.value)]);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return Buffer.concat([head(2, value.length), Buffer.from(value)]);
  }
  if (typeof value === "string") {
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (typeof value === "number") {
    if (Number.isInteger(value)) {
      return value >= 0 ? head(0, value) : head(1, -1 - value);
    }
    const b = Buffer.alloc(9);
    b[0] = 0xfb;
    b.writeDoubleBE(value, 1);
    return b;
  }
  if (Array.isArray(value)) {
    return Buffer.concat([head(4, value.length)].concat(value.map(encode)));
  }
  if (value instanceof Map) {
    const parts = [head(5, value.size)];
    value.forEach(function (v, k) {
      parts.push(encode(k), encode(v));
    });
    return Buffer.concat(parts);
  }
  if (typeof value === "object") {
    return encode(new Map(Object.entries(value)));
  }
  throw new Error("CBOR: cannot encode a " + typeof value);
}

// One item at `at`: answers `{ value, end }`. Definite lengths only, which
// is what ISO/IEC 18013-5 section 8.1 requires of an mdoc. Recursive: no
// Entering/Leaving pair, as above.
function decodeAt(buf, at) {
  const first = buf[at];
  if (first === undefined) {
    throw new Error("CBOR: truncated at " + at);
  }
  const major = first >> 5;
  const info = first & 0x1f;
  let pos = at + 1;
  let n;
  if (info < 24) {
    n = info;
  } else if (info === 24) {
    n = buf[pos];
    pos += 1;
  } else if (info === 25) {
    n = buf.readUInt16BE(pos);
    pos += 2;
  } else if (info === 26) {
    n = buf.readUInt32BE(pos);
    pos += 4;
  } else if (info === 27) {
    n = Number(buf.readBigUInt64BE(pos));
    pos += 8;
  } else {
    throw new Error("CBOR: indefinite or reserved length at " + at);
  }
  if (major === 0) {
    return { value: n, end: pos };
  }
  if (major === 1) {
    return { value: -1 - n, end: pos };
  }
  if (major === 2) {
    return { value: Buffer.from(buf.subarray(pos, pos + n)), end: pos + n };
  }
  if (major === 3) {
    return { value: buf.subarray(pos, pos + n).toString("utf8"),
             end: pos + n };
  }
  if (major === 4) {
    const out = [];
    for (let i = 0; i < n; i += 1) {
      const one = decodeAt(buf, pos);
      out.push(one.value);
      pos = one.end;
    }
    return { value: out, end: pos };
  }
  if (major === 5) {
    const out = new Map();
    for (let i = 0; i < n; i += 1) {
      const k = decodeAt(buf, pos);
      const v = decodeAt(buf, k.end);
      out.set(k.value, v.value);
      pos = v.end;
    }
    return { value: out, end: pos };
  }
  if (major === 6) {
    const inner = decodeAt(buf, pos);
    return { value: new Tagged(n, inner.value), end: inner.end };
  }
  // Major 7: the simple values and floats.
  if (info === 20) {
    return { value: false, end: pos };
  }
  if (info === 21) {
    return { value: true, end: pos };
  }
  if (info === 22) {
    return { value: null, end: pos };
  }
  if (info === 23) {
    return { value: undefined, end: pos };
  }
  if (info === 25) {
    // A half-precision float, read by hand (node has no reader for one).
    const h = buf.readUInt16BE(at + 1);
    const exp = (h >> 10) & 0x1f;
    const mant = h & 0x3ff;
    const sign = h & 0x8000 ? -1 : 1;
    const v = exp === 0 ? mant * Math.pow(2, -24)
      : exp === 31 ? (mant ? NaN : Infinity)
        : (mant + 1024) * Math.pow(2, exp - 25);
    return { value: sign * v, end: pos };
  }
  if (info === 26) {
    return { value: buf.readFloatBE(at + 1), end: pos };
  }
  if (info === 27) {
    return { value: buf.readDoubleBE(at + 1), end: pos };
  }
  throw new Error("CBOR: simple value " + info + " at " + at);
}

function decode(bytes) {
  log.debug("Entering decode().");
  const buf = Buffer.from(bytes);
  const one = decodeAt(buf, 0);
  if (one.end !== buf.length) {
    log.debug("Leaving decode(). Trailing bytes.");
    throw new Error("CBOR: " + (buf.length - one.end) + " trailing bytes");
  }
  log.debug("Leaving decode().");
  return one.value;
}

// ----------------------------------------------------------------- DER
function tlv(buf, at) {
  log.debug("Entering tlv().");
  const tag = buf[at];
  let len = buf[at + 1];
  let hdr = 2;
  if (len & 0x80) {
    const count = len & 0x7f;
    len = 0;
    for (let i = 0; i < count; i += 1) {
      len = len * 256 + buf[at + 2 + i];
    }
    hdr = 2 + count;
  }
  log.debug("Leaving tlv().");
  return { tag: tag, start: at, body: at + hdr, end: at + hdr + len };
}

// The children of a constructed value.
function children(buf, node) {
  log.debug("Entering children().");
  const out = [];
  let at = node.body;
  while (at < node.end) {
    const one = tlv(buf, at);
    out.push(one);
    at = one.end;
  }
  log.debug("Leaving children(). " + out.length);
  return out;
}

function oidText(bytes) {
  log.debug("Entering oidText().");
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let n = 0;
  for (let i = 1; i < bytes.length; i += 1) {
    n = n * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      parts.push(n);
      n = 0;
    }
  }
  log.debug("Leaving oidText().");
  return parts.join(".");
}

// The algorithm OID of an AlgorithmIdentifier node.
function algorithmOf(buf, node) {
  log.debug("Entering algorithmOf().");
  const oid = children(buf, node)[0];
  log.debug("Leaving algorithmOf().");
  return oidText(buf.subarray(oid.body, oid.end));
}

// A BIT STRING's bits, the unused-bits octet (always 0 here) dropped.
function bitsOf(buf, node) {
  log.debug("Entering bitsOf().");
  log.debug("Leaving bitsOf().");
  return Buffer.from(buf.subarray(node.body + 1, node.end));
}

/**
 * Reads an X.509 certificate (RFC 5280 section 4.1) far enough to check
 * its signature by hand.
 *
 * @param der - the certificate
 * @returns `{ tbs, signatureOid, signature, issuer, subject, keyOid, key }`,
 *   `tbs`, `issuer` and `subject` the DER of each, `key` the
 *   subjectPublicKey's bits
 */
function certificate(der) {
  log.debug("Entering certificate().");
  const buf = Buffer.from(der);
  const top = children(buf, tlv(buf, 0));
  const tbs = top[0];
  const fields = children(buf, tbs);
  // [0] version is optional (EXPLICIT, tag 0xa0).
  const at = fields[0].tag === 0xa0 ? 1 : 0;
  const issuer = fields[at + 2];
  const subject = fields[at + 4];
  const spki = children(buf, fields[at + 5]);
  const out = {
    tbs: Buffer.from(buf.subarray(tbs.start, tbs.end)),
    signatureOid: algorithmOf(buf, top[1]),
    signature: bitsOf(buf, top[2]),
    issuer: Buffer.from(buf.subarray(issuer.start, issuer.end)),
    subject: Buffer.from(buf.subarray(subject.start, subject.end)),
    keyOid: algorithmOf(buf, spki[0]),
    key: bitsOf(buf, spki[1])
  };
  log.debug("Leaving certificate(). " + out.keyOid);
  return out;
}

/**
 * Splits a PEM bundle into its certificates' DER.
 *
 * @param text - one or more PEM CERTIFICATE blocks
 * @returns the DER of each, in order
 */
function pemCertificates(text) {
  log.debug("Entering pemCertificates().");
  const out = [];
  const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  let m = re.exec(String(text || ""));
  while (m) {
    out.push(Buffer.from(m[1].replace(/\s+/g, ""), "base64"));
    m = re.exec(String(text || ""));
  }
  log.debug("Leaving pemCertificates(). " + out.length);
  return out;
}

// -------------------------------------------------------------- KEYS
/**
 * A device key the wallet holds, in `name` (ES256, ML-DSA-44/65/87 or one of
 * the composites), made here.
 *
 * @param name - the JOSE name, which is also the mdoc setting's value
 * @returns `{ name, coseAlg, jwk, sign(data) }`; `jwk` is the public key a
 *   proof of possession carries (EC for ES256, AKP otherwise, RFC 9964
 *   section 3.1)
 */
function deviceKey(name) {
  log.debug("Entering deviceKey(). " + name);
  if (COSE_ALG[name] === undefined) {
    log.debug("Leaving deviceKey(). Unknown.");
    throw new Error("no device key in " + name);
  }
  if (name === "ES256") {
    const pair = nodeCrypto.generateKeyPairSync("ec",
                                                { namedCurve: "P-256" });
    const full = pair.publicKey.export({ format: "jwk" });
    log.debug("Leaving deviceKey(). EC.");
    return { name: name, coseAlg: COSE_ALG[name],
             jwk: { kty: "EC", crv: "P-256", x: full.x, y: full.y },
             sign: function signEs256(data) {
               log.debug("Entering signEs256().");
               const sig = nodeCrypto.sign("sha256", Buffer.from(data),
                 { key: pair.privateKey, dsaEncoding: "ieee-p1363" });
               log.debug("Leaving signEs256().");
               return sig;
             } };
  }
  const pair = pqc.generateAkpKeyPair(name);
  log.debug("Leaving deviceKey(). AKP.");
  return { name: name, coseAlg: COSE_ALG[name],
           jwk: { kty: "AKP", alg: name,
                  pub: Buffer.from(pair.pub).toString("base64url") },
           pub: Buffer.from(pair.pub),
           sign: function signPq(data) {
             log.debug("Entering signPq(). " + name);
             const sig = Buffer.from(pqc.signWithPriv(name,
                                                      Buffer.from(data),
                                                      pair.priv));
             log.debug("Leaving signPq().");
             return sig;
           } };
}

/**
 * Checks a signature in a post-quantum `name` by the kit's own
 * implementation: noble's ML-DSA, or the composite of noble's ML-DSA and
 * @noble/curves.
 *
 * @param name - ML-DSA-44/65/87 or a composite
 * @param pub - the raw public key (a composite's ML-DSA key || its
 *   traditional key)
 * @param data - the signed bytes
 * @param signature - the signature
 * @returns whether it verifies
 */
function verifyPq(name, pub, data, signature) {
  log.debug("Entering verifyPq(). " + name);
  let ok = false;
  try {
    ok = !!pqc.verifyWithPub(name, new Uint8Array(signature),
                             new Uint8Array(data), new Uint8Array(pub));
  } catch (e) {
    log.debug("Caught in verifyPq(): " + ((e && e.message) || e));
    // A malformed key or signature is a signature that does not verify.
    ok = false;
  }
  log.debug("Leaving verifyPq(). " + ok);
  return ok;
}

/**
 * Signs a compact JWS (RFC 7515) with a device key — the proof of
 * possession of OpenID4VCI Appendix F.1.
 *
 * @param key - a `deviceKey()`
 * @param header - the protected header (`alg` is set from the key)
 * @param claims - the payload
 * @returns the compact serialisation
 */
function jws(key, header, claims) {
  log.debug("Entering jws(). " + key.name);
  const input = Buffer.from(JSON.stringify(Object.assign({}, header,
    { alg: key.name }))).toString("base64url") + "." +
    Buffer.from(JSON.stringify(claims)).toString("base64url");
  const out = input + "." + key.sign(Buffer.from(input, "ascii"))
    .toString("base64url");
  log.debug("Leaving jws().");
  return out;
}

// --------------------------------------------------------------- COSE
/**
 * RFC 9052 section 4.4: the Sig_structure of a COSE_Sign1, no external
 * AAD.
 *
 * @param protectedBytes - the protected header, as the byte string it is
 * @param payload - the payload bytes
 * @returns the bytes signed
 */
function sigStructure(protectedBytes, payload) {
  log.debug("Entering sigStructure().");
  log.debug("Leaving sigStructure().");
  return encode(["Signature1", Buffer.from(protectedBytes), Buffer.alloc(0),
                 Buffer.from(payload)]);
}

/**
 * Reads an issued mdoc — the base64url IssuerSigned OpenID4VCI's
 * `mso_mdoc` credential is (section A.2.4) — into its parts.
 *
 * @param credential - the credential
 * @returns `{ issuerSigned, protectedBytes, alg, x5chain, payload,
 *   signature, mso }`; `x5chain` the DER of each certificate, leaf first
 */
function readMdoc(credential) {
  log.debug("Entering readMdoc().");
  const issuerSigned = decode(Buffer.from(String(credential), "base64url"));
  let auth = issuerSigned.get("issuerAuth");
  if (auth instanceof Tagged) {
    auth = auth.value;
  }
  const protectedBytes = auth[0];
  const header = protectedBytes.length ? decode(protectedBytes) : new Map();
  const chain = auth[1].get(33) || header.get(33);
  const mso = decode(decode(auth[2]).value);
  log.debug("Leaving readMdoc().");
  return { issuerSigned: issuerSigned, protectedBytes: protectedBytes,
           alg: header.get(1),
           x5chain: Array.isArray(chain) ? chain : (chain ? [chain] : []),
           payload: auth[2], signature: auth[3], mso: mso };
}

/**
 * Checks each IssuerSignedItem the credential carries against the MSO's
 * valueDigests (ISO/IEC 18013-5 section 9.1.2.5): SHA-256 of the
 * IssuerSignedItemBytes, the tagged byte string as issued.
 *
 * @param read - a `readMdoc()`
 * @returns `{ ok, checked, problems }`
 */
function digestsMatch(read) {
  log.debug("Entering digestsMatch().");
  const digests = read.mso.get("valueDigests");
  const problems = [];
  let checked = 0;
  read.issuerSigned.get("nameSpaces").forEach(function (items, ns) {
    items.forEach(function (itemBytes) {
      const item = decode(itemBytes.value);
      const want = digests.get(ns) &&
                   digests.get(ns).get(item.get("digestID"));
      const got = nodeCrypto.createHash("sha256").update(encode(itemBytes))
        .digest();
      checked += 1;
      if (!want || !Buffer.from(want).equals(got)) {
        problems.push(ns + "/" + item.get("elementIdentifier"));
      }
    });
  });
  log.debug("Leaving digestsMatch(). " + checked + " " + problems.length);
  return { ok: checked > 0 && problems.length === 0 &&
             read.mso.get("digestAlgorithm") === "SHA-256",
           checked: checked, problems: problems };
}

/**
 * OpenID4VP 1.0 Appendix B.2.6.1: the SessionTranscript of a response by
 * `direct_post` (`thumbprint` null) or `direct_post.jwt`.
 *
 * @param clientId - the request's client_id, prefix and all
 * @param nonce - its nonce
 * @param thumbprint - the RFC 7638 thumbprint bytes of the encryption key,
 *   or null
 * @param responseUri - its response_uri
 * @returns the SessionTranscript
 */
function sessionTranscript(clientId, nonce, thumbprint, responseUri) {
  log.debug("Entering sessionTranscript().");
  const info = encode([String(clientId), String(nonce),
                       thumbprint ? Buffer.from(thumbprint) : null,
                       String(responseUri)]);
  log.debug("Leaving sessionTranscript().");
  return [null, null, ["OpenID4VPHandover",
    nodeCrypto.createHash("sha256").update(info).digest()]];
}

/**
 * A DeviceResponse (ISO/IEC 18013-5 section 8.3.2.1.2.2) presenting
 * `credential`, disclosing only `wanted` elements of its namespaces, with a
 * DeviceAuth signed by `key` over the request's session transcript.
 *
 * @param credential - the issued IssuerSigned, base64url
 * @param key - a `deviceKey()`
 * @param transcript - `sessionTranscript()`'s
 * @param wanted - `[namespace, element]` pairs the request asked for
 * @param opts - `coseAlg`, a label other than the key's (a refusal test)
 * @returns the DeviceResponse, base64url
 */
function deviceResponse(credential, key, transcript, wanted, opts) {
  log.debug("Entering deviceResponse(). " + key.name);
  const o = opts || {};
  const read = readMdoc(credential);
  const docType = String(read.mso.get("docType"));
  const nameSpaces = new Map();
  read.issuerSigned.get("nameSpaces").forEach(function (items, ns) {
    const kept = items.filter(function (itemBytes) {
      const id = decode(itemBytes.value).get("elementIdentifier");
      return wanted.some(function (pair) {
        return pair[0] === ns && pair[1] === id;
      });
    });
    if (kept.length) {
      nameSpaces.set(ns, kept);
    }
  });
  const issuerSigned = new Map([["nameSpaces", nameSpaces],
    ["issuerAuth", read.issuerSigned.get("issuerAuth")]]);
  const deviceNames = new Tagged(TAG_ENCODED_CBOR, encode(new Map()));
  const authentication = encode(new Tagged(TAG_ENCODED_CBOR,
    encode(["DeviceAuthentication", transcript, docType, deviceNames])));
  const protectedBytes = encode(new Map([[1, o.coseAlg !== undefined
    ? o.coseAlg : key.coseAlg]]));
  const signature = key.sign(sigStructure(protectedBytes, authentication));
  const document = new Map([
    ["docType", docType],
    ["issuerSigned", issuerSigned],
    ["deviceSigned", new Map([
      ["nameSpaces", deviceNames],
      ["deviceAuth", new Map([["deviceSignature",
        [protectedBytes, new Map(), null, signature]]])]])]]);
  const out = encode(new Map([["version", "1.0"], ["documents", [document]],
                              ["status", 0]])).toString("base64url");
  log.debug("Leaving deviceResponse().");
  return out;
}

module.exports = {
  COSE_ALG: COSE_ALG, OID: OID, Tagged: Tagged, encode: encode,
  decode: decode, certificate: certificate,
  pemCertificates: pemCertificates, deviceKey: deviceKey,
  verifyPq: verifyPq, jws: jws, sigStructure: sigStructure,
  readMdoc: readMdoc, digestsMatch: digestsMatch,
  sessionTranscript: sessionTranscript, deviceResponse: deviceResponse
};
