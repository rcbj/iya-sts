// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: pqc.js
//
// ---------------------------------------------------------------------------
// POST-QUANTUM CRYPTOGRAPHY — the algorithms, and WHICH STANDARD EACH ONE IS.
//
// This module exists for a reason that is not "the panes needed somewhere to
// put the ML-DSA call". Post-quantum cryptography is, right now, a mixture of
// three quite different things:
//
//   * published standards a client can be held to     (FIPS 203/204/205,
//     RFC 9964, RFC 8554, RFC 8391)
//   * Internet-Drafts that are stable enough to build against but WILL still
//     change their algorithm names, their key encodings, or their KDF
//     (draft-ietf-jose-pqc-kem, draft-ietf-cose-falcon, the two composite
//     drafts, draft-connolly-cfrg-xwing-kem)
//   * algorithms that have been SELECTED but have no specification anybody can
//     implement yet (HQC — see THE ONE THING THIS MODULE DELIBERATELY OMITS,
//     below)
//
// A debugger that presents all three as if they were the same kind of fact is
// worse than useless, because the whole point of the tool is to tell somebody
// what the wire is supposed to look like. So EVERY algorithm here carries a
// `spec` pointing into the SPECS table, every SPECS entry carries a `status`
// of 'rfc' or 'draft', and every draft entry carries the `note` that the UI is
// required to render beside it. `specNote()` is the one function that produces
// that sentence, so a pane cannot forget to say it and two panes cannot
// disagree about what it says.
//
// THE ONE THING THIS MODULE DELIBERATELY OMITS IS HQC. NIST selected it in
// March 2025 as the backup KEM, and that is the entire extent of what exists:
// there is no published FIPS, no draft FIPS, no IETF draft binding it to JOSE
// or COSE, and no implementation in this dependency tree or any vetted JS
// one. Implementing it from the round-4 submission would mean inventing the
// encoding and the algorithm identifier, which is precisely the thing a
// debugger must never do — a made-up wire format that looks authoritative is a
// worse outcome than an absent pane. When the draft FIPS lands, HQC belongs
// here, and `MISSING` below records why it is not here yet so the next reader
// does not have to re-derive it.
//
// THIS SERVICE'S OWN COPY SINCE #363 (2026-09-30), AND THE PRIMITIVES ARE
// NODE'S OPENSSL. Until then this file was a byte-identical copy of the
// parent project's browser module, built on @noble/post-quantum 0.4.1 (the
// last CommonJS release, which that project's browserify bundle needed).
// rcbj's decision on #363 made it this repository's own — it no longer
// follows the parent — and moved ML-DSA, SLH-DSA and ML-KEM onto
// `common/pq_native.js`, which is OpenSSL 3.5 in the same shape. Two things
// the JavaScript library had are not offered by node's API and are refused
// rather than approximated: the pre-hash variants (HashML-DSA,
// HashSLH-DSA), and encapsulation with given randomness (X-Wing's `eseed`,
// which only reproduced test vectors). X-Wing is still implemented here from
// the draft's pseudocode and checked from the decapsulating side against
// draft-irtf-cfrg-concrete-hybrid-kems' MLKEM768-X25519 vectors, which are
// X-Wing's construction (tests/jwe_pq_kem.js, see X-WING below); its X25519
// and SHA3-256 are node's OpenSSL since 2026-11-30.
//
// EVERY OPERATION ON A SECRET IS NODE'S OPENSSL SINCE 2026-11-30 (ASVS
// 5.0.0 11.2.4): the composite signatures' ECDSA and EdDSA halves (key
// generation, the public key, the signature), the composite KEMs' ECDH and
// X25519/X448 halves (both sides), X-Wing's SHAKE256 expansion, and ML-DSA
// and ML-KEM, which take the seed. The one exception is `pq_native.js`'s
// `expandSecretKey()`, which the composite KEMs' key generation calls to
// keep their stored layout; no service path generates a composite KEM key.
//
// AND SO IS EVERY OPERATION ON A PUBLIC VALUE SINCE #3042 (2026-12-19, ASVS
// 5.0.0 11.2.1). Verifying a composite's classical half (`tradVerify()`)
// and the composite pre-hash of the message (`COMPOSITE_ALGS[...].ph`,
// SHA-256, SHA-512 and SHAKE256 at 64 bytes) were @noble/curves and
// @noble/hashes until then; they are node's OpenSSL now, and the composite
// signature path requires no @noble module at all. The bytes are the same:
// a pre-hash is a hash, and a verification answers what it answered for
// every signature a conforming signer writes. The one place the answer can
// differ is an EdDSA signature or key that is NOT canonical: @noble/curves
// 1.4.0 verified EdDSA under ZIP-215 by default, which accepts a
// non-canonical point encoding, and OpenSSL verifies RFC 8032's rule, which
// refuses it. No RFC 8032 signer writes one. tests/composite_openssl_paths.js
// holds the two readings against each other on fresh keys, both ways.
//
// NO DOM. Bytes in, bytes out, so the in-process tests drive it in node with
// no browser — tests/jwe_pq_kem.js, tests/secret_ops_openssl.js,
// tests/acvp_pqc.js, tests/composite_ecdsa_der.js and
// tests/composite_legacy_keys.js, among others (tests/pqc_engines.js, which
// this line used to name, no longer exists) — the same rule
// pk_encryption.js and jws.js follow.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
// ML-DSA, SLH-DSA and ML-KEM on node's OpenSSL, in @noble/post-quantum
// 0.4.1's shape, which is why these three names did not change (#363).
var mldsa = require("../pq_native");
var slh = mldsa;
var mlkem = mldsa;
var bytes = require("./crypto_bytes");
// X-Wing's X25519 and SHA3-256 run on node's OpenSSL (ASVS 5.0.0 11.2.4,
// 2026-11-30): the scalar multiplication in C rather than JavaScript BigInt.
// A crypto engine under common/crypto_impl may require node's crypto.
var nodeCrypto = require("crypto");

// A node consumer (the tests load this module directly) may have no
// CONFIG_FILE, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "pqc",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch {
      // No logger yet: this is its level. No CONFIG_FILE is info.
      return "info";
    }
  })()
});

var EMPTY_CTX = new Uint8Array(0);

var asBytes = bytes.asBytes;
var concatBytes = bytes.concatBytes;
var strBytes = bytes.strBytes;
var bytesToB64u = bytes.bytesToB64u;
var b64uToBytes = bytes.b64uToBytes;

// ===========================================================================
// THE STANDARDS TABLE
// ===========================================================================
// `status` is the only field the UI branches on: 'rfc' means a published,
// citable document whose bytes will not move under a caller, and 'draft' means
// an Internet-Draft that can and does change between revisions. The `note` on
// a draft is the sentence rendered beside every algorithm that cites it — it
// names the revision, because "implements the draft" without a revision number
// is the claim that ages worst.
var SPECS = {
  'FIPS.203': {
    title: 'FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism',
    status: 'rfc',
    ref: 'https://doi.org/10.6028/NIST.FIPS.203'
  },
  'FIPS.204': {
    title: 'FIPS 204 — Module-Lattice-Based Digital Signature Standard',
    status: 'rfc',
    ref: 'https://doi.org/10.6028/NIST.FIPS.204'
  },
  'FIPS.205': {
    title: 'FIPS 205 — Stateless Hash-Based Digital Signature Standard',
    status: 'rfc',
    ref: 'https://doi.org/10.6028/NIST.FIPS.205'
  },
  'RFC.9964': {
    title: 'RFC 9964 — ML-DSA for JOSE and COSE',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc9964.html'
  },
  'RFC.8554': {
    title: 'RFC 8554 — Leighton-Micali Hash-Based Signatures',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc8554.html'
  },
  'RFC.8391': {
    title: 'RFC 8391 — XMSS: eXtended Merkle Signature Scheme',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc8391.html'
  },
  'RFC.9881': {
    title: 'RFC 9881 — Algorithm Identifiers for ML-DSA in X.509',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc9881.html'
  },
  'RFC.9909': {
    title: 'RFC 9909 — Algorithm Identifiers for SLH-DSA in X.509',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc9909.html'
  },
  'RFC.9935': {
    title: 'RFC 9935 — Algorithm Identifiers for ML-KEM in X.509',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc9935.html'
  },
  'SP.800-208': {
    title: 'NIST SP 800-208 — Recommendation for Stateful Hash-Based ' +
           'Signature Schemes',
    status: 'rfc',
    ref: 'https://doi.org/10.6028/NIST.SP.800-208'
  },
  // ---- drafts ----
  'I-D.cose-sphincs-plus': {
    title: 'draft-ietf-cose-sphincs-plus-10 — SLH-DSA for JOSE and COSE',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/',
    note: 'DRAFT STANDARD — draft-ietf-cose-sphincs-plus-10, submitted to ' +
          'the IESG. The algorithm names are stable but not yet an RFC, and ' +
          'only the two NIST category 1 "small" parameter sets are ' +
          'registered for JOSE, one per hash family.'
  },
  'I-D.cose-falcon': {
    title: 'draft-ietf-cose-falcon-04 — FN-DSA for JOSE and COSE',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-ietf-cose-falcon/',
    note: 'DRAFT STANDARD — draft-ietf-cose-falcon-04, and the underlying ' +
          'FIPS 206 is itself still in development. Both the algorithm ' +
          'identifiers and the final FN-DSA parameters may change; what is ' +
          'implemented here is Falcon as submitted to the NIST process.'
  },
  // -07 since #2545 (2026-12-08): five algorithms, ECDSA halves in RFC
  // 10073's encodings. The two -07 dropped cite the entry below.
  'I-D.jose-pq-composite-sigs': {
    title: 'draft-ietf-jose-pq-composite-sigs-07 — PQ/T Hybrid Composite ' +
           'Signatures for JOSE and COSE',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/',
    note: 'DRAFT STANDARD — draft-ietf-jose-pq-composite-sigs-07. The ' +
          'combiner and the domain-separation labels are taken verbatim ' +
          'from that revision, and an ECDSA half is encoded as RFC 10073 ' +
          'encodes it; a key made under -03 still signs and verifies in ' +
          '-03\'s raw form. The JOSE algorithm names have no IANA ' +
          'assignment yet.'
  },
  'I-D.jose-pq-composite-sigs-03': {
    title: 'draft-ietf-jose-pq-composite-sigs-03 — PQ/T Hybrid Composite ' +
           'Signatures for JOSE and COSE',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/' +
         'draft-ietf-jose-pq-composite-sigs-03/',
    note: 'DRAFT STANDARD — draft-ietf-jose-pq-composite-sigs-03, which ' +
          'defined this algorithm; revision -07 dropped it. It is kept, ' +
          'with -03\'s combiner and label, for the realms and clients that ' +
          'use it.'
  },
  'I-D.jose-pqc-kem': {
    title: 'draft-ietf-jose-pqc-kem-06 — Post-Quantum Key Encapsulation ' +
           'Mechanisms for JOSE and COSE',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/',
    note: 'DRAFT STANDARD — draft-ietf-jose-pqc-kem-06. The COSE algorithm ' +
          'codepoints are still TBD, and the KMAC256 key-derivation inputs ' +
          'are specified by reference to RFC 9053 rather than written out, ' +
          'so a future revision may change the bytes on the wire.'
  },
  'I-D.lamps-composite-kem': {
    title: 'draft-ietf-lamps-pq-composite-kem-08 — Composite ML-KEM for use ' +
           'in X.509 Public Key Infrastructure and CMS',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/',
    note: 'DRAFT STANDARD — draft-ietf-lamps-pq-composite-kem-08. The ' +
          'combiner and the per-algorithm labels are taken verbatim from ' +
          'that revision. The OIDs it lists are PROTOTYPING OIDs in an ' +
          'Entrust arc and the draft says they will be replaced by IANA, ' +
          'so do not burn them into anything.'
  },
  'I-D.xwing': {
    title: 'draft-connolly-cfrg-xwing-kem — X-Wing: general-purpose hybrid ' +
           'post-quantum KEM',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/',
    note: 'DRAFT STANDARD — draft-connolly-cfrg-xwing-kem (CFRG). The ' +
          'combiner is frozen and has test vectors, but the document is not ' +
          'yet an RFC.'
  },
  // RFC 10073 since #2545 (2026-12-08); it was draft-ietf-lamps-pq-
  // composite-sigs-19 until then, and the RFC changed nothing technical: the
  // Prefix, M', the eighteen OIDs, Labels and pre-hashes are -19's.
  'RFC.10073': {
    title: 'RFC 10073 — Composite ML-DSA for use in X.509 Public Key ' +
           'Infrastructure',
    status: 'rfc',
    ref: 'https://www.rfc-editor.org/rfc/rfc10073.html'
  },
  'X.509-2019': {
    title: 'ITU-T X.509 (2019) clause 9.8 — alternative public key and ' +
           'signature extensions',
    status: 'draft',
    ref: 'https://www.itu.int/rec/T-REC-X.509',
    note: 'PUBLISHED BY ITU-T, NOT BY THE IETF, and that is the caveat ' +
          'rather than a draft number: the three extensions (2.5.29.72, ' +
          '.73, .74) are in the 2019 edition of X.509, but the IETF profile ' +
          'that would say how a PKIX validator treats them — ' +
          'draft-truskovsky-lamps-pq-hybrid-x509 — expired without ' +
          'progressing. Implementations agree on the encoding and differ on ' +
          'what a failed alternative signature means.'
  },
  'I-D.cfrg-hybrid-kems': {
    title: 'draft-irtf-cfrg-hybrid-kems — Hybrid PQ/T Key Encapsulation ' +
           'Mechanisms',
    status: 'draft',
    ref: 'https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/',
    note: 'DRAFT STANDARD — draft-irtf-cfrg-hybrid-kems (CFRG). These are ' +
          'the generic QSF constructions, not the LAMPS composite KEM ' +
          'encodings used in X.509; the two are different byte layouts for ' +
          'the same idea.'
  }
};

// What is NOT here, and why. Rendered by the pages so that an absent algorithm
// reads as a decision rather than an oversight — and so that nobody adds one
// by writing the wire format themselves.
var MISSING = [
  {
    name: 'FN-DSA (Falcon)',
    reason: 'NIST selected it and draft-ietf-cose-falcon-04 registers ' +
            'FN-DSA-512 and FN-DSA-1024 for JOSE, so unlike HQC there IS a ' +
            'specification to implement. What is missing is an ' +
            'implementation: the post-quantum primitives here are node\'s ' +
            'OpenSSL 3.5, which does not implement FN-DSA, and FIPS 206 is ' +
            'still unpublished. It belongs here when OpenSSL carries it.'
  },
  {
    name: 'HQC',
    reason: 'Selected by NIST in March 2025 as the backup KEM, but there is ' +
            'no draft FIPS, no IETF draft binding it to JOSE or COSE, and ' +
            'no vetted JavaScript implementation. Implementing it now would ' +
            'mean inventing an encoding and an algorithm identifier.'
  }
];

function spec(id) {
  log.debug("Entering spec(). id=" + id);
  var found = SPECS[id];
  if (!found) {
    log.debug("Leaving spec(). Unknown.");
    throw new Error('Unknown specification id: ' + id);
  }
  log.debug("Leaving spec().");
  return found;
}

// The one place a "this is a draft" sentence is produced. Returns '' for a
// published standard, so a caller can concatenate it unconditionally.
function specNote(id) {
  log.debug("Entering specNote(). id=" + id);
  var found = SPECS[id];
  if (!found || found.status !== 'draft') {
    log.debug("Leaving specNote(). Not a draft.");
    return '';
  }
  log.debug("Leaving specNote().");
  return found.note;
}

function isDraft(id) {
  log.debug("Entering isDraft(). id=" + id);
  var found = SPECS[id];
  log.debug("Leaving isDraft().");
  return !!found && found.status === 'draft';
}

// ===========================================================================
// AKP — the JWK key type every post-quantum algorithm here shares (RFC 9964)
// ===========================================================================
// RFC 9964 section 3 defines "AKP" (Algorithm Key Pair) with exactly two key
// parameters, `pub` and `priv`, both base64url, and makes `alg` REQUIRED —
// because unlike an EC key, an AKP key's parameters are opaque octets that
// carry nothing to identify the algorithm from. That is why this function
// takes the algorithm name and refuses to build a key without one.
//
// THIS REPLACED A WRONG EXPORT. Both post-quantum panes used to write
// `{ kty: 'AKP', x: ..., d: ... }`, borrowing OKP's parameter names, which
// predates RFC 9964 and no conforming implementation reads. `x`/`d` are gone
// rather than kept as an alias: the whole value of the pane is that what it
// hands you is what the standard says.
//
// AND `priv` IS THE SEED, NOT THE EXPANDED KEY. RFC 9964 section 3.2 requires
// that for ML-DSA the `priv` parameter be the 32-byte seed. The expanded
// secret key (2560/4032/4896 bytes) is what the signing primitive wants, so
// callers re-derive it with keygen(seed) — see `akpImportSigning()`. Writing
// the expanded key into `priv` produces a JWK that this page could read back
// and nothing else could.
function akpPublicJwk(algName, pub, extra) {
  log.debug("Entering akpPublicJwk(). alg=" + algName);
  if (!algName) {
    log.debug("Leaving akpPublicJwk(). No alg.");
    throw new Error('An AKP JWK requires "alg" (RFC 9964 section 3).');
  }
  var jwk = { kty: 'AKP', alg: algName, pub: bytesToB64u(asBytes(pub)) };
  var keys = Object.keys(extra || {});
  for (var i = 0; i < keys.length; i++) {
    jwk[keys[i]] = extra[keys[i]];
  }
  log.debug("Leaving akpPublicJwk().");
  return jwk;
}

function akpPrivateJwk(algName, pub, priv, extra) {
  log.debug("Entering akpPrivateJwk(). alg=" + algName);
  var jwk = akpPublicJwk(algName, pub, extra);
  jwk.priv = bytesToB64u(asBytes(priv));
  log.debug("Leaving akpPrivateJwk().");
  return jwk;
}

// Reads an AKP JWK back into bytes, refusing the shapes that would otherwise
// fail much later with an unhelpful length error from the primitive.
function akpImport(jwk) {
  log.debug("Entering akpImport().");
  if (!jwk || jwk.kty !== 'AKP') {
    log.debug("Leaving akpImport(). Not AKP.");
    throw new Error('Not an AKP JWK: kty is ' +
                    (jwk && jwk.kty ? jwk.kty : '(absent)') + '.');
  }
  if (!jwk.alg) {
    log.debug("Leaving akpImport(). No alg.");
    throw new Error('An AKP JWK MUST carry "alg" (RFC 9964 section 3).');
  }
  if (!jwk.pub) {
    log.debug("Leaving akpImport(). No pub.");
    throw new Error('An AKP JWK MUST carry "pub".');
  }
  var out = { alg: jwk.alg, pub: b64uToBytes(jwk.pub), priv: null };
  if (jwk.priv) {
    out.priv = b64uToBytes(jwk.priv);
  }
  // The mistake this catches is the one the old export made: an ML-DSA JWK
  // whose private half is the expanded key rather than the seed. It is
  // detectable purely from the length, and saying so here is far kinder than
  // letting keygen() reject a 2560-byte "seed".
  //
  // THE FAMILY IS READ FROM THE REGISTRY AND NOT FROM THE NAME, and that is
  // not fastidiousness — the first version of this check tested
  // /^ML-DSA-/ against `alg`, which also matches every COMPOSITE algorithm
  // ("ML-DSA-44-Ed25519" and friends), whose `priv` is legitimately a seed
  // PLUS a traditional key and therefore never 32 bytes. It rejected six
  // valid key types.
  var known = SIGNATURE_ALGS[jwk.alg];
  if (out.priv && known && known.family === 'ML-DSA' &&
      out.priv.length !== 32) {
    log.debug("Leaving akpImport(). Expanded ML-DSA private key.");
    throw new Error('RFC 9964 section 3.2 requires the ML-DSA "priv" ' +
        'parameter to be the 32-byte seed; this one is ' + out.priv.length +
        ' bytes, which is the expanded private key. Re-export the key.');
  }
  log.debug("Leaving akpImport().");
  return out;
}

// ===========================================================================
// SIGNATURES
// ===========================================================================
// Every entry exposes the same four things — keygen/sign/verify/lengths — so
// the panes, jws.js and the tests all drive one shape. `jose` is the JOSE
// "alg" name where one is registered and null where the algorithm has a
// primitive but no envelope binding (the ten SLH-DSA parameter sets JOSE does
// not register are the whole of that case).
//
// `seeded` says whether keygen accepts a 32-byte seed, which is what makes an
// RFC 9964 `priv` round-trip possible. ML-DSA and the composites are seeded;
// SLH-DSA and Falcon are not, so their AKP `priv` is the raw secret key —
// which is what draft-ietf-cose-sphincs-plus and draft-ietf-cose-falcon
// each specify for their own algorithms.

// ---------------------------------------------------------------------------
// THE SIZE TABLES, AND WHY THEY ARE WRITTEN OUT HERE
// ---------------------------------------------------------------------------
// @noble/post-quantum 0.4.1 exposes almost no metadata — no `lengths` on any
// algorithm — so the sizes the composite constructions need in order to SPLIT
// a concatenated key or signature have to come from somewhere. They come from
// the standards, transcribed, because that is what the composite drafts
// themselves do: "since the key or signature sizes are fixed as defined in
// [FIPS.204], it is unambiguous to encode or decode a composite key".
//
// A transcription is exactly the kind of thing that is wrong silently — a
// mistyped digit gives a splitter that works between two copies of this code
// and interoperates with nothing. No test checks this table on its own any
// more (tests/pqc_engines.js, which did, no longer exists): a wrong size
// shows as a composite key or signature that does not split in the tests
// that drive this file's composites with keys and signatures OpenSSL made
// (tests/secret_ops_openssl.js, whose ciphertexts and signatures
// @noble/post-quantum and @noble/curves check independently).
var ML_DSA_SIZES = {
  'ML-DSA-44': { publicKey: 1312, secretKey: 2560, signature: 2420, seed: 32 },
  'ML-DSA-65': { publicKey: 1952, secretKey: 4032, signature: 3309, seed: 32 },
  'ML-DSA-87': { publicKey: 2592, secretKey: 4896, signature: 4627, seed: 32 }
};

var ML_KEM_SIZES = {
  'ML-KEM-512': { publicKey: 800, secretKey: 1632, cipherText: 768,
                  sharedSecret: 32 },
  'ML-KEM-768': { publicKey: 1184, secretKey: 2400, cipherText: 1088,
                  sharedSecret: 32 },
  'ML-KEM-1024': { publicKey: 1568, secretKey: 3168, cipherText: 1568,
                   sharedSecret: 32 }
};

// FIPS 205 Table 2. The SHA2 and SHAKE families of one parameter set have
// identical sizes — the hash function changes, the geometry does not.
var SLH_DSA_SIZES = {
  '128s': { publicKey: 32, secretKey: 64, signature: 7856 },
  '128f': { publicKey: 32, secretKey: 64, signature: 17088 },
  '192s': { publicKey: 48, secretKey: 96, signature: 16224 },
  '192f': { publicKey: 48, secretKey: 96, signature: 35664 },
  '256s': { publicKey: 64, secretKey: 128, signature: 29792 },
  '256f': { publicKey: 64, secretKey: 128, signature: 49856 }
};

function slhSizesFor(name) {
  log.debug("Entering slhSizesFor(). name=" + name);
  var suffix = name.slice(name.lastIndexOf('-') + 1);
  var found = SLH_DSA_SIZES[suffix];
  if (!found) {
    log.debug("Leaving slhSizesFor(). Unknown.");
    throw new Error('No FIPS 205 size row for ' + name + '.');
  }
  log.debug("Leaving slhSizesFor().");
  return found;
}

// An ML-DSA or ML-KEM entry's `lengths`: `secretKey` is what its
// keygen() answers since 2026-11-30, the seed (`pq_native.js` says why),
// and the FIPS expanded size, which sign() and decapsulate() also take, is
// `expandedSecretKey`. The size tables keep the FIPS sizes: the composite
// KEMs' stored layout holds the expanded key.
function seedLengths(sizes, seed) {
  log.debug("Entering seedLengths().");
  var out = Object.assign({}, sizes, {
    secretKey: seed || sizes.seed,
    expandedSecretKey: sizes.secretKey
  });
  log.debug("Leaving seedLengths().");
  return out;
}

function mldsaEntry(name, prim) {
  return {
    name: name,
    family: 'ML-DSA',
    jose: name,
    spec: 'FIPS.204',
    joseSpec: 'RFC.9964',
    seeded: true,
    prim: prim,
    keygen: function (seed) {
      log.debug("Entering ML-DSA keygen().");
      var kp = seed ? prim.keygen(asBytes(seed)) : prim.keygen();
      log.debug("Leaving ML-DSA keygen().");
      return { publicKey: kp.publicKey, secretKey: kp.secretKey,
               seed: seed ? asBytes(seed) : null };
    },
    // THE ARGUMENT ORDER HERE IS THE LIBRARY'S, AND IT IS THE REVERSE OF THE
    // ONE THIS MODULE PRESENTS. @noble/post-quantum 0.4.1 takes
    // (key, message) and this registry exposes (message, key), matching the
    // order every other signer in this project uses and the order the
    // library itself moved to in 0.5.0. Normalising here is the whole reason
    // the panes and jws.js do not care which version is installed.
    sign: function (msg, sk, opts) {
      log.debug("Entering ML-DSA sign().");
      var o = opts || {};
      var signer = o.prehash ? prim.prehash(o.prehash) : prim;
      var sig = signer.sign(asBytes(sk), asBytes(msg),
                            o.context ? asBytes(o.context) : EMPTY_CTX);
      log.debug("Leaving ML-DSA sign().");
      return sig;
    },
    verify: function (sig, msg, pk, opts) {
      log.debug("Entering ML-DSA verify().");
      var o = opts || {};
      var signer = o.prehash ? prim.prehash(o.prehash) : prim;
      var ok = signer.verify(asBytes(pk), asBytes(msg), asBytes(sig),
                             o.context ? asBytes(o.context) : EMPTY_CTX);
      log.debug("Leaving ML-DSA verify().");
      return ok;
    },
    lengths: seedLengths(ML_DSA_SIZES[name])
  };
}

function slhEntry(name, prim, joseName) {
  return {
    name: name,
    family: 'SLH-DSA',
    jose: joseName || null,
    spec: 'FIPS.205',
    joseSpec: joseName ? 'I-D.cose-sphincs-plus' : null,
    seeded: false,
    prim: prim,
    keygen: function () {
      log.debug("Entering SLH-DSA keygen().");
      var kp = prim.keygen();
      log.debug("Leaving SLH-DSA keygen().");
      return { publicKey: kp.publicKey, secretKey: kp.secretKey, seed: null };
    },
    // Same reversal as ML-DSA above, for the same reason.
    sign: function (msg, sk, opts) {
      log.debug("Entering SLH-DSA sign().");
      var o = opts || {};
      var signer = o.prehash ? prim.prehash(o.prehash) : prim;
      var sig = signer.sign(asBytes(sk), asBytes(msg),
                            o.context ? asBytes(o.context) : EMPTY_CTX);
      log.debug("Leaving SLH-DSA sign().");
      return sig;
    },
    // THE SAME TWO ON LIBUV'S THREAD POOL (#1464). An `s` parameter set takes
    // seconds, and `await` on the synchronous pair yields nothing: the thread
    // stops, and a transaction it has open keeps its locks the whole time.
    keygenAsync: function () {
      log.debug("Entering SLH-DSA keygenAsync().");
      log.debug("Leaving SLH-DSA keygenAsync().");
      return prim.keygenAsync().then(function (kp) {
        return { publicKey: kp.publicKey, secretKey: kp.secretKey,
                 seed: null };
      });
    },
    signAsync: function (msg, sk, opts) {
      log.debug("Entering SLH-DSA signAsync().");
      var o = opts || {};
      log.debug("Leaving SLH-DSA signAsync().");
      return prim.signAsync(asBytes(sk), asBytes(msg),
                            o.context ? asBytes(o.context) : EMPTY_CTX);
    },
    verify: function (sig, msg, pk, opts) {
      log.debug("Entering SLH-DSA verify().");
      var o = opts || {};
      var signer = o.prehash ? prim.prehash(o.prehash) : prim;
      var ok = signer.verify(asBytes(pk), asBytes(msg), asBytes(sig),
                             o.context ? asBytes(o.context) : EMPTY_CTX);
      log.debug("Leaving SLH-DSA verify().");
      return ok;
    },
    lengths: slhSizesFor(name)
  };
}

// ---------------------------------------------------------------------------
// COMPOSITE ML-DSA  (draft-ietf-jose-pq-composite-sigs-07, and -03)
// ---------------------------------------------------------------------------
// The construction, from section 4.2 of that draft, is:
//
//     M'      = Prefix || Label || 0x00 || PH(M)
//     mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx = Label)
//     tradSig  = Trad.Sign(tradSK, M')
//     signature = mldsaSig || tradSig
//
// Three details in there are easy to get wrong and each is worth naming:
//
//  1. THE LABEL IS USED TWICE. It goes into M' as domain separation AND is
//     passed down as the ML-DSA `ctx`. That is deliberate in the draft — the
//     second use binds the component signature to the composite algorithm, so
//     a component signature lifted out of a composite cannot be replayed as a
//     standalone ML-DSA signature.
//  2. THE 0x00 IS A LENGTH, NOT A TERMINATOR. The draft's combiner allows an
//     application context; JOSE requires it to be empty, and the byte encodes
//     that emptiness as a length of zero. It is not a C string ending.
//  3. THE PRE-HASH IS NOT HashML-DSA. Pre-hashing happens at the COMPOSITE
//     level, and the underlying component is therefore PURE ML-DSA. Signing
//     the composite with `prehash` would be a different algorithm.
//
// THE AMBIGUITY -03 HAD IS SETTLED, THE OTHER WAY (#2545, 2026-12-08).
// -03 said the ECDSA component uses "the raw fixed-length encodings already
// defined for ECDSA in JOSE", which this file read as `x || y` for the
// public key, the bare scalar for the private key and r || s for the
// signature, one byte per key away from the LAMPS sibling. -07 adopts the
// LAMPS document's encodings (RFC 10073): `0x04 || x || y`, an ECPrivateKey
// with its NamedCurve and no publicKey, and a DER Ecdsa-Sig-Value. A key
// made here since #2545 is a -07 key and signs -07; a key made before
// (recognised by its bare scalar) goes on signing -03, so a JWKS already
// published does not change its signature form under a relying party; and
// verification takes either form of either value. `pq_jose.js` makes the
// same choice the same way, independently.
var COMPOSITE_PREFIX = strBytes('CompositeAlgorithmSignatures2025');

// The composite pre-hashes, on node's OpenSSL since #3042 (@noble/hashes
// until then). SHAKE256 at 64 bytes is the XOF with `outputLength`, which
// OpenSSL 3 offers as an EVP_MD. Each answers a Uint8Array, the shape
// compositeMessage() joins, and names its algorithm literally so the
// inventory (crypto_inventory.js) reads it off the call.
function sha256(msg) {
  log.debug("Entering sha256().");
  var out = nodeCrypto.createHash('sha256')
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving sha256().");
  return new Uint8Array(out);
}

function sha512(msg) {
  log.debug("Entering sha512().");
  var out = nodeCrypto.createHash('sha512')
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving sha512().");
  return new Uint8Array(out);
}

// SHAKE256, which the inventory's algorithm catalog does not spell;
// named here and allowed by tests/crypto_algorithm_inventory.js, as
// X-Wing's XWING_XOF is.
var COMPOSITE_XOF = 'shake256';

function shake256_64(msg) {
  log.debug("Entering shake256_64().");
  var out = nodeCrypto.createHash(COMPOSITE_XOF, { outputLength: 64 })
    .update(Buffer.from(asBytes(msg))).digest();
  log.debug("Leaving shake256_64().");
  return new Uint8Array(out);
}

// The traditional halves, each described by what the composite needs of it:
// the fixed byte lengths (so a concatenated key or signature can be split
// again) and how to sign M'.
//
// Everything here is what OpenSSL makes, derives, signs and verifies with
// (see SECRETS ON OPENSSL, below): `node` is its curve name, `jwkCrv` the
// JWK `crv` a key is imported under, `nodeHash` the ECDSA digest and
// `pkcs8` the RFC 8410 prefix of an EdDSA private key. `n` is the order
// of an ECDSA curve's group (SEC 2 section 2.4.2 and 2.5.1), the one
// constant tradSign() needs to write the low s; it was @noble/curves'
// `CURVE.n` until #3042, and tests/composite_openssl_paths.js holds the
// two equal.
var TRAD = {
  // `pubLen`, `privLen` and `sigLen` are -03's raw lengths (x || y, the
  // scalar, r || s); `oid` is the NamedCurve a -07 ECPrivateKey carries.
  'ES256': {
    kind: 'ec',
    node: 'prime256v1', jwkCrv: 'P-256', nodeHash: 'sha256',
    oid: Buffer.from('06082a8648ce3d030107', 'hex'),
    n: BigInt('0xffffffff00000000ffffffffffffffff' +
              'bce6faada7179e84f3b9cac2fc632551'),
    pubLen: 64, privLen: 32, sigLen: 64
  },
  'ES384': {
    kind: 'ec',
    node: 'secp384r1', jwkCrv: 'P-384', nodeHash: 'sha384',
    oid: Buffer.from('06052b81040022', 'hex'),
    n: BigInt('0xffffffffffffffffffffffffffffffff' +
              'ffffffffffffffffc7634d81f4372ddf' +
              '581a0db248b0a77aecec196accc52973'),
    pubLen: 96, privLen: 48, sigLen: 96
  },
  'Ed25519': {
    kind: 'eddsa', node: 'ed25519', jwkCrv: 'Ed25519',
    pkcs8: Buffer.from('302e020100300506032b657004220420', 'hex'),
    pubLen: 32, privLen: 32, sigLen: 64
  },
  'Ed448': {
    kind: 'eddsa', node: 'ed448', jwkCrv: 'Ed448',
    pkcs8: Buffer.from('3047020100300506032b6571043b0439', 'hex'),
    pubLen: 57, privLen: 57, sigLen: 114
  }
};

// ---------------------------------------------------------------------------
// SECRETS ON OPENSSL (ASVS 5.0.0 11.2.4, 2026-11-30). A classical half's
// private key is generated, turned into its public key, signed with and
// agreed with by node's OpenSSL, whose scalar arithmetic is constant time;
// @noble/curves did all four in JavaScript BigInts. The stored forms are
// the bytes they were — an EC scalar of the curve's length, an EdDSA seed,
// an X25519/X448 scalar — so a key made before still works.
// ---------------------------------------------------------------------------

// A raw EC private scalar as a KeyObject. OpenSSL derives the public point
// (`ECDH.setPrivateKey()`, refused when the scalar is not in [1, n-1]) and
// the JWK carries both, which is how node imports a bare scalar.
function ecPrivateKeyObject(nodeCurve, jwkCrv, scalar) {
  log.debug("Entering ecPrivateKeyObject(). " + nodeCurve);
  var d = Buffer.from(asBytes(scalar));
  var ecdh = nodeCrypto.createECDH(nodeCurve);
  ecdh.setPrivateKey(d);
  var point = ecdh.getPublicKey(null, 'uncompressed');
  var half = (point.length - 1) / 2;
  var key = nodeCrypto.createPrivateKey({ format: 'jwk', key: {
    kty: 'EC', crv: jwkCrv, d: d.toString('base64url'),
    x: point.subarray(1, 1 + half).toString('base64url'),
    y: point.subarray(1 + half).toString('base64url') } });
  log.debug("Leaving ecPrivateKeyObject().");
  return key;
}

// A fresh EC private scalar, made by OpenSSL so it is a valid one, at the
// curve's fixed length (node's JWK `d` is padded to it).
function ecFreshScalar(nodeCurve) {
  log.debug("Entering ecFreshScalar(). " + nodeCurve);
  var d = nodeCrypto.generateKeyPairSync('ec', { namedCurve: nodeCurve })
    .privateKey.export({ format: 'jwk' }).d;
  log.debug("Leaving ecFreshScalar().");
  return new Uint8Array(Buffer.from(d, 'base64url'));
}

// The uncompressed public point (0x04 || x || y) of an EC scalar.
function ecPublicPoint(nodeCurve, scalar) {
  log.debug("Entering ecPublicPoint(). " + nodeCurve);
  var ecdh = nodeCrypto.createECDH(nodeCurve);
  ecdh.setPrivateKey(Buffer.from(asBytes(scalar)));
  var point = ecdh.getPublicKey(null, 'uncompressed');
  log.debug("Leaving ecPublicPoint().");
  return new Uint8Array(point);
}

// An EdDSA or X25519/X448 private key from its raw bytes (RFC 8410 PKCS#8).
function rawPrivateKeyObject(prefix, raw) {
  log.debug("Entering rawPrivateKeyObject().");
  var key = nodeCrypto.createPrivateKey({
    key: Buffer.concat([prefix, Buffer.from(asBytes(raw))]),
    format: 'der', type: 'pkcs8' });
  log.debug("Leaving rawPrivateKeyObject().");
  return key;
}

// The raw public key of an EdDSA or X25519/X448 private key: the last
// `len` octets of its SubjectPublicKeyInfo.
function rawPublicOf(privateKey, len) {
  log.debug("Entering rawPublicOf().");
  var der = nodeCrypto.createPublicKey(privateKey)
    .export({ type: 'spki', format: 'der' });
  log.debug("Leaving rawPublicOf().");
  return new Uint8Array(der.subarray(der.length - len));
}

// A short-form DER element: every structure below is under 128 bytes.
function shortDer(tag, contents) {
  log.debug("Entering shortDer().");
  var body = Buffer.from(asBytes(contents));
  if (body.length > 127) {
    log.debug("Leaving shortDer(). Too long.");
    throw new Error('pqc: a ' + body.length + '-byte DER element needs ' +
                    'the long length form, which this builder does not ' +
                    'write.');
  }
  log.debug("Leaving shortDer().");
  return Buffer.concat([Buffer.from([tag, body.length]), body]);
}

// -07's ECDSA private key: ECPrivateKey { 1, scalar, [0] NamedCurve } with
// no publicKey (RFC 10073 section 5.1, which -07 adopts).
function ecPrivateKeyDer(t, scalar) {
  log.debug("Entering ecPrivateKeyDer().");
  var out = shortDer(0x30, Buffer.concat([
    shortDer(0x02, Buffer.from([0x01])),
    shortDer(0x04, Buffer.from(asBytes(scalar))),
    shortDer(0xa0, t.oid)
  ]));
  log.debug("Leaving ecPrivateKeyDer().");
  return new Uint8Array(out);
}

// The scalar of a traditional ECDSA private key in either form: -03's bare
// scalar (`privLen` bytes) or -07's ECPrivateKey, whose curve, when it names
// one, must be the algorithm's. Padded to the field for a producer that
// dropped a leading zero.
function ecScalarOf(t, priv) {
  log.debug("Entering ecScalarOf().");
  var b = Buffer.from(asBytes(priv));
  if (b.length === t.privLen) {
    log.debug("Leaving ecScalarOf(). -03 scalar.");
    return b;
  }
  if (b.length < 7 || b[0] !== 0x30 || b[1] !== b.length - 2 ||
      b[2] !== 0x02 || b[3] !== 0x01 || b[4] !== 0x01 || b[5] !== 0x04 ||
      b[6] > t.privLen || 7 + b[6] > b.length) {
    log.debug("Leaving ecScalarOf(). Not an ECPrivateKey.");
    throw new Error('The ECDSA half of this composite private key is ' +
                    'neither a ' + t.privLen + '-byte scalar nor an ' +
                    'ECPrivateKey.');
  }
  var rest = b.subarray(7 + b[6]);
  if (rest.length > 0 && rest[0] === 0xa0 &&
      !rest.subarray(2, 2 + rest[1]).equals(t.oid)) {
    log.debug("Leaving ecScalarOf(). Wrong curve.");
    throw new Error('The ECDSA half of this composite private key names a ' +
                    'curve that is not ' + t.jwkCrv + '.');
  }
  var scalar = b.subarray(7, 7 + b[6]);
  log.debug("Leaving ecScalarOf(). -07 ECPrivateKey.");
  return scalar.length === t.privLen ? scalar
    : Buffer.concat([Buffer.alloc(t.privLen - scalar.length), scalar]);
}

// r || s as a minimal DER Ecdsa-Sig-Value: each INTEGER without leading
// zeros, with one 0x00 where the high bit is set. Under 128 bytes for
// P-256 and P-384, so short-form.
function rsToDer(rs) {
  log.debug("Entering rsToDer().");
  var half = rs.length / 2;
  function int(v) {
    log.debug("Entering int().");
    var i = 0;
    while (i < v.length - 1 && v[i] === 0) {
      i++;
    }
    var body = v.subarray(i);
    if (body[0] & 0x80) {
      body = Buffer.concat([Buffer.from([0x00]), body]);
    }
    log.debug("Leaving int().");
    return shortDer(0x02, body);
  }
  var out = shortDer(0x30, Buffer.concat([int(rs.subarray(0, half)),
                                          int(rs.subarray(half))]));
  log.debug("Leaving rsToDer().");
  return out;
}

function tradPrivateKeyObject(t, priv) {
  log.debug("Entering tradPrivateKeyObject().");
  if (t.kind === 'ec') {
    log.debug("Leaving tradPrivateKeyObject(). EC.");
    return ecPrivateKeyObject(t.node, t.jwkCrv, ecScalarOf(t, priv));
  }
  log.debug("Leaving tradPrivateKeyObject(). EdDSA.");
  return rawPrivateKeyObject(t.pkcs8, priv);
}

// A fresh traditional private key in the composite's stored form.
function tradFreshPrivate(t) {
  log.debug("Entering tradFreshPrivate().");
  if (t.kind === 'ec') {
    // -07's form since #2545.
    log.debug("Leaving tradFreshPrivate(). EC.");
    return ecPrivateKeyDer(t, ecFreshScalar(t.node));
  }
  log.debug("Leaving tradFreshPrivate(). EdDSA.");
  return new Uint8Array(bytes.randomBytes(t.privLen));
}

function tradPublicKey(t, priv) {
  log.debug("Entering tradPublicKey().");
  if (t.kind === 'ec') {
    // 0x04 || x || y for a -07 key; a -03 key (the bare scalar) carries
    // x || y — see the note above.
    var uncompressed = ecPublicPoint(t.node, ecScalarOf(t, priv));
    log.debug("Leaving tradPublicKey(). EC.");
    return asBytes(priv).length === t.privLen ? uncompressed.slice(1)
      : uncompressed;
  }
  log.debug("Leaving tradPublicKey(). EdDSA.");
  return rawPublicOf(tradPrivateKeyObject(t, priv), t.pubLen);
}

// ECDSA as r || s at the curve's length (what noble's toCompactRawBytes()
// wrote), with s brought into the lower half (`t.n`). Nothing here REQUIRES it:
// @noble/curves 1.4.0 set `lowS: false` for P-256 and P-384, so its signer
// wrote either half, and `tradVerify()` below (OpenSSL since #3042) accepts
// either. It is kept because a low s is the one form of a signature (no second,
// malleated encoding of the same one) and a strict verifier elsewhere may ask
// for it. The arithmetic is on the signature, which is public. An ECDSA half is
// no longer reproducible: noble signed with RFC 6979's deterministic k, OpenSSL
// draws k at random, so the same key and message sign to different bytes (each
// verifies). EdDSA is deterministic, so its bytes are the ones noble wrote. A
// -07 key's signature is the same low-s (r, s), written as DER (#2545).
function tradSign(t, priv, mPrime) {
  log.debug("Entering tradSign().");
  var key = tradPrivateKeyObject(t, priv);
  if (t.kind === 'ec') {
    var sig = Buffer.from(nodeCrypto.sign(t.nodeHash,
        Buffer.from(asBytes(mPrime)), { key: key,
                                        dsaEncoding: 'ieee-p1363' }));
    var half = sig.length / 2;
    var n = t.n;
    var sv = BigInt('0x' + sig.subarray(half).toString('hex'));
    if (sv > n >> BigInt(1)) {
      var low = (n - sv).toString(16);
      Buffer.from(low.padStart(half * 2, '0'), 'hex').copy(sig, half);
    }
    log.debug("Leaving tradSign(). EC.");
    return new Uint8Array(asBytes(priv).length === t.privLen ? sig
      : rsToDer(sig));
  }
  log.debug("Leaving tradSign(). EdDSA.");
  return new Uint8Array(nodeCrypto.sign(null, Buffer.from(asBytes(mPrime)),
                                        key));
}

// A classical half's public key as a KeyObject, from the bytes the
// composite carries: an EC point (0x04 || x || y, already checked to be
// that shape) or an EdDSA public key. OpenSSL refuses a point not on the
// curve, which the caller reads as a signature that does not verify.
function tradPublicKeyObject(t, pubBytes) {
  log.debug("Entering tradPublicKeyObject().");
  var b = Buffer.from(asBytes(pubBytes));
  var jwk;
  if (t.kind === 'ec') {
    var half = (b.length - 1) / 2;
    jwk = { kty: 'EC', crv: t.jwkCrv,
            x: b.subarray(1, 1 + half).toString('base64url'),
            y: b.subarray(1 + half).toString('base64url') };
  } else {
    jwk = { kty: 'OKP', crv: t.jwkCrv, x: b.toString('base64url') };
  }
  var key = nodeCrypto.createPublicKey({ format: 'jwk', key: jwk });
  log.debug("Leaving tradPublicKeyObject().");
  return key;
}

// Whether a DER Ecdsa-Sig-Value is MINIMAL: SEQUENCE { INTEGER r,
// INTEGER s }, short-form lengths (every P-256 and P-384 value is under
// 128 bytes), each INTEGER non-negative and without a redundant leading
// zero, and nothing after. It is what re-encoding the parsed value and
// comparing bytes checked while @noble/curves read it (#3042), so no
// second encoding of one signature is accepted. OpenSSL makes the same
// check, and this one does not rest on that.
function ecdsaDerIsMinimal(sig) {
  log.debug("Entering ecdsaDerIsMinimal().");
  var b = asBytes(sig);
  function integerEnd(at) {
    log.debug("Entering integerEnd().");
    if (at + 2 > b.length || b[at] !== 0x02 || b[at + 1] === 0 ||
        b[at + 1] > 0x7f || at + 2 + b[at + 1] > b.length) {
      log.debug("Leaving integerEnd(). Not an INTEGER.");
      return -1;
    }
    var first = b[at + 2];
    if ((first & 0x80) !== 0 || (first === 0x00 && b[at + 1] > 1 &&
        (b[at + 3] & 0x80) === 0)) {
      log.debug("Leaving integerEnd(). Not minimal.");
      return -1;
    }
    log.debug("Leaving integerEnd().");
    return at + 2 + b[at + 1];
  }
  if (b.length < 8 || b[0] !== 0x30 || b[1] > 0x7f ||
      b[1] !== b.length - 2) {
    log.debug("Leaving ecdsaDerIsMinimal(). Not a SEQUENCE.");
    return false;
  }
  var afterR = integerEnd(2);
  var afterS = afterR < 0 ? -1 : integerEnd(afterR);
  log.debug("Leaving ecdsaDerIsMinimal().");
  return afterS === b.length;
}

// The classical half, verified by node's OpenSSL since #3042 (ASVS 5.0.0
// 11.2.1); @noble/curves 1.4.0 verified it until then. Every input is
// public. Neither ECDSA nor EdDSA asks for a low s or refuses a high one
// here, as before: noble's P-256 and P-384 set `lowS: false`.
function tradVerify(t, pub, mPrime, sig) {
  log.debug("Entering tradVerify().");
  var ok = false;
  var key;
  var sigBytes = Buffer.from(asBytes(sig));
  var msg = Buffer.from(asBytes(mPrime));
  if (t.kind === 'ec') {
    // Either form of point: -03's x || y gets its 0x04 back, -07's has it.
    var pubBytes = asBytes(pub);
    var point;
    if (pubBytes.length === t.pubLen) {
      point = concatBytes(new Uint8Array([0x04]), pubBytes);
    } else if (pubBytes.length === t.pubLen + 1 && pubBytes[0] === 0x04) {
      point = pubBytes;
    } else {
      log.debug("Leaving tradVerify(). Not a point.");
      return false;
    }
    try {
      key = tradPublicKeyObject(t, point);
    } catch (e) {
      log.debug("Caught in tradVerify(): " + ((e && e.message) || e));
      log.debug("Leaving tradVerify(). Not a point on " + t.jwkCrv + ".");
      return false;
    }
    // Either form of signature: a MINIMAL DER Ecdsa-Sig-Value, then, for a
    // value exactly `sigLen` long, r || s. A DER value can be `sigLen` long
    // too, so both are tried; each checks the same kind of (r, s) against
    // the same key. An r or s out of [1, n-1] is a signature that does not
    // verify (OpenSSL answers false where noble's fromCompact() threw).
    try {
      if (ecdsaDerIsMinimal(sigBytes)) {
        ok = nodeCrypto.verify(t.nodeHash, msg,
                               { key: key, dsaEncoding: 'der' }, sigBytes);
      }
    } catch (e) {
      log.debug("Caught in tradVerify(): " + ((e && e.message) || e));
      ok = false;
    }
    if (!ok && sigBytes.length === t.sigLen) {
      try {
        ok = nodeCrypto.verify(t.nodeHash, msg,
            { key: key, dsaEncoding: 'ieee-p1363' }, sigBytes);
      } catch (e) {
        log.debug("Caught in tradVerify(): " + ((e && e.message) || e));
        ok = false;
      }
    }
    log.debug("Leaving tradVerify(). EC.");
    return ok === true;
  }
  try {
    key = tradPublicKeyObject(t, pub);
    ok = nodeCrypto.verify(null, msg, key, sigBytes);
  } catch (e) {
    // A public key OpenSSL will not decode is a signature that does not
    // verify, as it was when noble threw on the point.
    log.debug("Caught in tradVerify(): " + ((e && e.message) || e));
    ok = false;
  }
  log.debug("Leaving tradVerify(). EdDSA.");
  return ok === true;
}

// Table 2 (pre-hash) and Table 4 (label) of the draft, joined. The label is
// ASCII and is hashed nowhere — it goes into M' as bytes and into ML-DSA as
// the context, both verbatim. `draft` is the revision that defines each:
// ML-DSA-65-ES384 arrived with -07, and -07 dropped ML-DSA-65-Ed25519 and
// ML-DSA-87-Ed448, which stay as -03 defined them (#2545).
var COMPOSITE_ALGS = {
  'ML-DSA-44-ES256': {
    mldsa: 'ML-DSA-44', trad: 'ES256', ph: sha256,
    label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256', draft: '07'
  },
  'ML-DSA-65-ES256': {
    mldsa: 'ML-DSA-65', trad: 'ES256', ph: sha512,
    label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512', draft: '07'
  },
  'ML-DSA-65-ES384': {
    mldsa: 'ML-DSA-65', trad: 'ES384', ph: sha512,
    label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512', draft: '07'
  },
  'ML-DSA-87-ES384': {
    mldsa: 'ML-DSA-87', trad: 'ES384', ph: sha512,
    label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512', draft: '07'
  },
  'ML-DSA-44-Ed25519': {
    mldsa: 'ML-DSA-44', trad: 'Ed25519', ph: sha512,
    label: 'COMPSIG-MLDSA44-Ed25519-SHA512', draft: '07'
  },
  'ML-DSA-65-Ed25519': {
    mldsa: 'ML-DSA-65', trad: 'Ed25519', ph: sha512,
    label: 'COMPSIG-MLDSA65-Ed25519-SHA512', draft: '03'
  },
  'ML-DSA-87-Ed448': {
    mldsa: 'ML-DSA-87', trad: 'Ed448', ph: shake256_64,
    label: 'COMPSIG-MLDSA87-Ed448-SHAKE256', draft: '03'
  }
};

// Whether a composite's traditional public key and signature have a
// length one of the two revisions allows. EdDSA is exact in both; ECDSA's
// public key is x || y (-03) or one byte more (-07), and its signature
// r || s (-03) or DER, at most `sigLen + 8` (two INTEGERs of the field with
// a sign byte each, and three headers).
function tradLengthsOk(t, pubLen, sigLen) {
  log.debug("Entering tradLengthsOk().");
  var ok = t.kind === 'ec'
    ? (pubLen === t.pubLen || pubLen === t.pubLen + 1) &&
      sigLen >= 8 && sigLen <= t.sigLen + 8
    : pubLen === t.pubLen && sigLen === t.sigLen;
  log.debug("Leaving tradLengthsOk(). " + ok);
  return ok;
}

function compositeMessage(cfg, msg) {
  log.debug("Entering compositeMessage().");
  var out = concatBytes(COMPOSITE_PREFIX, strBytes(cfg.label),
                        new Uint8Array([0x00]), asBytes(cfg.ph(asBytes(msg))));
  log.debug("Leaving compositeMessage().");
  return out;
}

function compositeEntry(name, cfg) {
  var mlPrim = ML_PRIMS[cfg.mldsa];
  var mlSizes = ML_DSA_SIZES[cfg.mldsa];
  var t = TRAD[cfg.trad];
  return {
    name: name,
    family: 'Composite ML-DSA',
    jose: name,
    spec: cfg.draft === '03' ? 'I-D.jose-pq-composite-sigs-03'
      : 'I-D.jose-pq-composite-sigs',
    joseSpec: cfg.draft === '03' ? 'I-D.jose-pq-composite-sigs-03'
      : 'I-D.jose-pq-composite-sigs',
    seeded: true,
    composite: cfg,
    // The composite public key is mldsaPK || tradPK and the private key is
    // the 32-byte ML-DSA SEED || tradSK. The seed rather than the expanded
    // key is what makes the composite private key small, and the draft
    // requires it: "the ML-DSA private key MUST be a 32-bytes seed".
    keygen: function () {
      log.debug("Entering composite keygen().");
      var seed = bytes.randomBytes(32);
      var mlKp = mlPrim.keygen(seed);
      var tradPriv = tradFreshPrivate(t);
      var tradPub = tradPublicKey(t, tradPriv);
      log.debug("Leaving composite keygen().");
      return {
        publicKey: concatBytes(mlKp.publicKey, tradPub),
        secretKey: concatBytes(seed, tradPriv),
        seed: seed
      };
    },
    sign: function (msg, sk) {
      log.debug("Entering composite sign().");
      var skBytes = asBytes(sk);
      // An ECDSA half is -03's scalar or -07's longer ECPrivateKey, which
      // `ecScalarOf()` reads or refuses; an EdDSA half is exact.
      if (t.kind === 'ec' ? skBytes.length < 32 + t.privLen
        : skBytes.length !== 32 + t.privLen) {
        log.debug("Leaving composite sign(). Bad key length.");
        throw new Error('A ' + name + ' private key is a 32-byte ML-DSA ' +
            'seed followed by the ' + cfg.trad + ' key (' + t.privLen +
            ' bytes' + (t.kind === 'ec' ? ', or an ECPrivateKey' : '') +
            '); this one is ' + skBytes.length + ' bytes in total.');
      }
      var seed = skBytes.slice(0, 32);
      var tradPriv = skBytes.slice(32);
      var mPrime = compositeMessage(cfg, msg);
      // OpenSSL signs from the seed itself; no expanded key is made.
      var mlSig = mlPrim.sign(seed, mPrime, strBytes(cfg.label));
      var tSig = tradSign(t, tradPriv, mPrime);
      log.debug("Leaving composite sign().");
      return concatBytes(mlSig, tSig);
    },
    verify: function (sig, msg, pk) {
      log.debug("Entering composite verify().");
      var sigBytes = asBytes(sig);
      var pkBytes = asBytes(pk);
      var mlSigLen = mlSizes.signature;
      var mlPubLen = mlSizes.publicKey;
      if (!tradLengthsOk(t, pkBytes.length - mlPubLen,
                         sigBytes.length - mlSigLen)) {
        log.debug("Leaving composite verify(). Bad length.");
        return false;
      }
      var mPrime = compositeMessage(cfg, msg);
      // BOTH halves must verify. Returning on the first failure would be
      // correct but would also make the two components' failures
      // indistinguishable in the log, which is the one thing somebody
      // debugging a composite signature actually wants to know.
      var mlOk = mlPrim.verify(pkBytes.slice(0, mlPubLen), mPrime,
                               sigBytes.slice(0, mlSigLen),
                               strBytes(cfg.label));
      var tOk = tradVerify(t, pkBytes.slice(mlPubLen),
                           mPrime, sigBytes.slice(mlSigLen));
      log.debug("Leaving composite verify(). ml=" + mlOk + " trad=" + tOk);
      return mlOk && tOk;
    },
    // Which half failed. The panes call this after a failed verify so the
    // status line can say "the ML-DSA half verified and the ECDSA half did
    // not", which is the difference between a stripped signature and a
    // corrupt one.
    components: function (sig, msg, pk) {
      log.debug("Entering composite components().");
      var sigBytes = asBytes(sig);
      var pkBytes = asBytes(pk);
      var mlSigLen = mlSizes.signature;
      var mlPubLen = mlSizes.publicKey;
      var out = { mldsa: false, trad: false, wellFormed: false };
      if (!tradLengthsOk(t, pkBytes.length - mlPubLen,
                         sigBytes.length - mlSigLen)) {
        log.debug("Leaving composite components(). Malformed.");
        return out;
      }
      out.wellFormed = true;
      var mPrime = compositeMessage(cfg, msg);
      try {
        out.mldsa = mlPrim.verify(pkBytes.slice(0, mlPubLen), mPrime,
                                  sigBytes.slice(0, mlSigLen),
                                  strBytes(cfg.label));
      } catch (e) {
        log.debug("Caught in composite components(): " +
                  ((e && e.message) || e));
        // A malformed component is a failed component, not an exception the
        // caller has to handle: the whole point of this function is to say
        // which half is bad.
        out.mldsa = false;
      }
      try {
        out.trad = tradVerify(t, pkBytes.slice(mlPubLen), mPrime,
                              sigBytes.slice(mlSigLen));
      } catch (e) {
        log.debug("Caught in composite components(): " +
                  ((e && e.message) || e));
        // Same reasoning as the ML-DSA half above.
        out.trad = false;
      }
      log.debug("Leaving composite components().");
      return out;
    },
    // The sizes of a key made today (-07). An ECDSA composite's signature
    // varies with its DER encoding, so `signature` is its LONGEST, which
    // is what a size budget asks for.
    lengths: {
      publicKey: mlSizes.publicKey + t.pubLen + (t.kind === 'ec' ? 1 : 0),
      secretKey: 32 + (t.kind === 'ec'
        ? ecPrivateKeyDer(t, new Uint8Array(t.privLen)).length : t.privLen),
      signature: mlSizes.signature + t.sigLen + (t.kind === 'ec' ? 8 : 0),
      seed: 32
    }
  };
}

var ML_PRIMS = {
  'ML-DSA-44': mldsa.ml_dsa44,
  'ML-DSA-65': mldsa.ml_dsa65,
  'ML-DSA-87': mldsa.ml_dsa87
};

// ---------------------------------------------------------------------------
// The registry the panes, jws.js and the tests all read.
// ---------------------------------------------------------------------------
var SIGNATURE_ALGS = {};

(function buildSignatureAlgs() {
  SIGNATURE_ALGS['ML-DSA-44'] = mldsaEntry('ML-DSA-44', mldsa.ml_dsa44);
  SIGNATURE_ALGS['ML-DSA-65'] = mldsaEntry('ML-DSA-65', mldsa.ml_dsa65);
  SIGNATURE_ALGS['ML-DSA-87'] = mldsaEntry('ML-DSA-87', mldsa.ml_dsa87);

  // Only two SLH-DSA parameter sets carry a JOSE name. The other ten are
  // real FIPS 205 algorithms with no envelope binding, and they are in the
  // registry with `jose: null` so the raw pane can offer all twelve while
  // the JWS pane offers exactly the two the draft registers.
  var slhSets = [
    ['SLH-DSA-SHA2-128s', slh.slh_dsa_sha2_128s, 'SLH-DSA-SHA2-128s'],
    ['SLH-DSA-SHA2-128f', slh.slh_dsa_sha2_128f, null],
    ['SLH-DSA-SHA2-192s', slh.slh_dsa_sha2_192s, null],
    ['SLH-DSA-SHA2-192f', slh.slh_dsa_sha2_192f, null],
    ['SLH-DSA-SHA2-256s', slh.slh_dsa_sha2_256s, null],
    ['SLH-DSA-SHA2-256f', slh.slh_dsa_sha2_256f, null],
    ['SLH-DSA-SHAKE-128s', slh.slh_dsa_shake_128s, 'SLH-DSA-SHAKE-128s'],
    ['SLH-DSA-SHAKE-128f', slh.slh_dsa_shake_128f, null],
    ['SLH-DSA-SHAKE-192s', slh.slh_dsa_shake_192s, null],
    ['SLH-DSA-SHAKE-192f', slh.slh_dsa_shake_192f, null],
    ['SLH-DSA-SHAKE-256s', slh.slh_dsa_shake_256s, null],
    ['SLH-DSA-SHAKE-256f', slh.slh_dsa_shake_256f, null]
  ];
  for (var i = 0; i < slhSets.length; i++) {
    SIGNATURE_ALGS[slhSets[i][0]] =
      slhEntry(slhSets[i][0], slhSets[i][1], slhSets[i][2]);
  }

  var compNames = Object.keys(COMPOSITE_ALGS);
  for (var j = 0; j < compNames.length; j++) {
    SIGNATURE_ALGS[compNames[j]] =
      compositeEntry(compNames[j], COMPOSITE_ALGS[compNames[j]]);
  }
})();

function signatureAlg(name) {
  log.debug("Entering signatureAlg(). name=" + name);
  var found = SIGNATURE_ALGS[name];
  if (!found) {
    log.debug("Leaving signatureAlg(). Unknown.");
    throw new Error('Unknown post-quantum signature algorithm: ' + name);
  }
  log.debug("Leaving signatureAlg().");
  return found;
}

// The JOSE-registered subset, in the order the dropdowns show them.
function joseSignatureAlgs() {
  log.debug("Entering joseSignatureAlgs().");
  var names = Object.keys(SIGNATURE_ALGS);
  var out = [];
  for (var i = 0; i < names.length; i++) {
    if (SIGNATURE_ALGS[names[i]].jose) {
      out.push(names[i]);
    }
  }
  log.debug("Leaving joseSignatureAlgs().");
  return out;
}


// ===========================================================================
// KEY ENCAPSULATION
// ===========================================================================
// Three kinds live here and the difference between them is the whole reason
// the registry carries a `spec`:
//
//   * ML-KEM itself — FIPS 203, a published standard.
//   * X-Wing — draft-connolly-cfrg-xwing-kem, a CFRG draft. tests/jwe_pq_kem.js
//     (xwingEngineVectors()) checks this implementation against
//     draft-irtf-cfrg-concrete-hybrid-kems' MLKEM768-X25519 vectors, which
//     are X-Wing's construction (see X-WING below). A hybrid whose combiner
//     is frozen.
//   * Composite ML-KEM — draft-ietf-lamps-pq-composite-kem-08, which defines
//     concrete pairings with a concrete combiner and a per-algorithm label.
//
// WHAT IS NOT HERE, AND WHY, because it is the case that looks most like an
// oversight: the "QSF" presets that ship in @noble/post-quantum
// (`QSF_ml_kem768_p256` and friends) are NOT used, even though they are
// exactly the pairing somebody would reach for. draft-irtf-cfrg-hybrid-kems
// defines the QSF *frameworks* but its "Hybrid KEM Labels" registry is
// explicitly created EMPTY — there is not one registered concrete
// instantiation in it — so the label those presets hash
// (`QSF-KEM(ML-KEM-768,P-256)-XOF(SHAKE256)-KDF(SHA3-256)`) is the library's
// own invention rather than anybody's wire format. Two implementations
// following that draft would not interoperate, because the draft does not yet
// say what to put in the hash. The ML-KEM + P-256 pairing IS available here —
// under Composite ML-KEM, where a draft does name the label.
//
// THERE IS NO ML-KEM BINDING FOR JWE, AND THAT IS A FACT ABOUT THE DRAFTS
// RATHER THAN A GAP HERE. draft-ietf-jose-pqc-kem-06 is named for the JOSE
// working group and its running header reads "PQ KEM for COSE": every binding
// section in it (§6 "Post-Quantum KEM in COSE", §7 "COSE Ciphersuite
// Registration", §8 "Use of AKP Key Type for PQC KEM Keys in COSE", and the
// whole of its IANA section) registers COSE codepoints, and the words "JOSE"
// appear in it three times — twice in its own filename and once in a citation
// of RFC 9964's title. Its KDF section reads "The key derivation for COSE is
// performed using KMAC". So there is currently no specified `alg` value, no
// specified header parameter and no specified KDF context for ML-KEM in a
// JWE, and this module deliberately does not invent one. jose_jwe.js says so
// on the page instead.

// Every operation here is node's OpenSSL since 2026-11-30 (SECRETS ON
// OPENSSL, above); the bytes on the wire and at rest are the ones
// @noble/curves produced.
var mlkemCurves = {
  'P-256': { node: 'prime256v1', kind: 'ec', ssLen: 32 },
  'P-384': { node: 'secp384r1', kind: 'ec', ssLen: 48 },
  'P-521': { node: 'secp521r1', kind: 'ec', ssLen: 66 },
  'X25519': { node: 'x25519', kind: 'montgomery', ssLen: 32,
              pkcs8: Buffer.from('302e020100300506032b656e04220420', 'hex'),
              spki: Buffer.from('302a300506032b656e032100', 'hex') },
  'X448': { node: 'x448', kind: 'montgomery', ssLen: 56,
            pkcs8: Buffer.from('3046020100300506032b656f043a0438', 'hex'),
            spki: Buffer.from('3042300506032b656f033900', 'hex') }
};

// The Montgomery-curve shared secret, RFC 7748, of a private key and a raw
// public key. OpenSSL refuses an all-zero output (a small-order point), as
// noble's getSharedSecret() threw on one.
function montgomeryShared(c, privateKey, publicRaw) {
  log.debug("Entering montgomeryShared(). " + c.node);
  var raw = Buffer.from(asBytes(publicRaw));
  if (raw.length !== c.ssLen) {
    log.debug("Leaving montgomeryShared(). Bad length.");
    throw new Error('A ' + c.node + ' public key is ' + c.ssLen +
                    ' bytes; this one is ' + raw.length + '.');
  }
  var publicKey = nodeCrypto.createPublicKey({
    key: Buffer.concat([c.spki, raw]), format: 'der', type: 'spki' });
  var out = nodeCrypto.diffieHellman({ privateKey: privateKey,
                                       publicKey: publicKey });
  log.debug("Leaving montgomeryShared().");
  return new Uint8Array(out);
}

// The x-coordinate of the EC shared point (SEC 1's Z), from OpenSSL's ECDH,
// which answers it at the field's length — what noble's point, with its
// format prefix taken off, gave.
function ecShared(c, scalar, publicPoint) {
  log.debug("Entering ecShared(). " + c.node);
  var ecdh = nodeCrypto.createECDH(c.node);
  ecdh.setPrivateKey(Buffer.from(asBytes(scalar)));
  var out = ecdh.computeSecret(Buffer.from(asBytes(publicPoint)));
  log.debug("Leaving ecShared().");
  return new Uint8Array(out);
}

// The traditional half, promoted from a key agreement into a KEM exactly as
// section 3.2 of the composite draft does it: the sender makes an ephemeral
// key pair, the ciphertext IS the ephemeral public key, and the shared secret
// is the raw Diffie-Hellman output. Note this is the SIMPLIFIED DHKEM the
// draft specifies — RFC 9180's real DHKEM runs the result through
// ExtractAndExpand, and this one does not, because the composite combiner
// does the hashing.
function tradKemEncap(c, recipientPub) {
  log.debug("Entering tradKemEncap().");
  var out;
  if (c.kind === 'ec') {
    // The DH output for these curves is the x-coordinate alone, which is
    // what SEC 1 and SP 800-56A call Z; the ciphertext is the ephemeral
    // public point, uncompressed.
    var ecdh = nodeCrypto.createECDH(c.node);
    ecdh.generateKeys();
    out = {
      sharedSecret: new Uint8Array(ecdh.computeSecret(
        Buffer.from(asBytes(recipientPub)))),
      cipherText: new Uint8Array(ecdh.getPublicKey(null, 'uncompressed'))
    };
    log.debug("Leaving tradKemEncap(). EC.");
    return out;
  }
  var eph = nodeCrypto.generateKeyPairSync(c.node).privateKey;
  out = {
    sharedSecret: montgomeryShared(c, eph, recipientPub),
    cipherText: rawPublicOf(eph, c.ssLen)
  };
  log.debug("Leaving tradKemEncap(). Montgomery.");
  return out;
}

function tradKemDecap(c, cipherText, recipientPriv) {
  log.debug("Entering tradKemDecap().");
  var shared;
  if (c.kind === 'ec') {
    shared = ecShared(c, recipientPriv, cipherText);
    log.debug("Leaving tradKemDecap(). EC.");
    return shared;
  }
  shared = montgomeryShared(c, rawPrivateKeyObject(c.pkcs8, recipientPriv),
                            cipherText);
  log.debug("Leaving tradKemDecap(). Montgomery.");
  return shared;
}

// The recipient's traditional public key from its private key, which the
// combiner needs on both sides.
function tradKemPublic(c, priv) {
  log.debug("Entering tradKemPublic().");
  if (c.kind === 'ec') {
    log.debug("Leaving tradKemPublic(). EC.");
    return ecPublicPoint(c.node, priv);
  }
  log.debug("Leaving tradKemPublic(). Montgomery.");
  return rawPublicOf(rawPrivateKeyObject(c.pkcs8, priv), c.ssLen);
}

// Section 4.4: ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label).
// The label is what stops two different composite algorithms deriving the same
// secret from the same inputs, which is why it is per-algorithm and not a
// constant. Its input holds both shared secrets, so it is OpenSSL's SHA3-256
// since 2026-11-30 (ASVS 5.0.0 11.2.4), as X-Wing's combiner is.
function kemCombiner(mlkemSS, tradSS, tradCT, tradPK, label) {
  log.debug("Entering kemCombiner().");
  var out = nodeCrypto.createHash('sha3-256')
    .update(concatBytes(asBytes(mlkemSS), asBytes(tradSS), asBytes(tradCT),
                        asBytes(tradPK), strBytes(label)))
    .digest();
  log.debug("Leaving kemCombiner().");
  return new Uint8Array(out);
}

// The concrete algorithms of section 7. Every one of these carries the LABEL
// the draft assigns it; nothing here is named by this project.
var COMPOSITE_KEMS = {
  'MLKEM768-ECDH-P256': {
    mlkem: mlkem.ml_kem768, mlkemName: 'ML-KEM-768', curve: 'P-256',
    label: 'QSF-MLKEM768-P256-SHA3256',
    oid: '2.16.840.1.114027.80.5.2.66'
  },
  'MLKEM768-ECDH-P384': {
    mlkem: mlkem.ml_kem768, mlkemName: 'ML-KEM-768', curve: 'P-384',
    label: 'QSF-MLKEM768-P384-SHA3256',
    oid: '2.16.840.1.114027.80.5.2.67'
  },
  'MLKEM768-X25519': {
    mlkem: mlkem.ml_kem768, mlkemName: 'ML-KEM-768', curve: 'X25519',
    // Six bytes, 5c 2e 2f 2f 5e 5c. The draft gives the hex because the
    // string is almost impossible to read: backslash, dot, slash, slash,
    // caret, backslash. It is X-Wing's label, deliberately — this composite
    // algorithm and X-Wing derive their shared secret identically.
    label: '\\.//^\\',
    oid: '2.16.840.1.114027.80.5.2.65'
  },
  'MLKEM1024-ECDH-P384': {
    mlkem: mlkem.ml_kem1024, mlkemName: 'ML-KEM-1024', curve: 'P-384',
    label: 'QSF-MLKEM1024-P384-SHA3256',
    oid: '2.16.840.1.114027.80.5.2.69'
  },
  'MLKEM1024-ECDH-P521': {
    mlkem: mlkem.ml_kem1024, mlkemName: 'ML-KEM-1024', curve: 'P-521',
    label: 'QSF-MLKEM1024-P521-SHA3256',
    oid: '2.16.840.1.114027.80.5.2.72'
  },
  'MLKEM1024-X448': {
    mlkem: mlkem.ml_kem1024, mlkemName: 'ML-KEM-1024', curve: 'X448',
    label: 'QSF-MLKEM1024-X448-SHA3256',
    oid: '2.16.840.1.114027.80.5.2.71'
  }
};

function compositeKemEntry(name, cfg) {
  var c = mlkemCurves[cfg.curve];
  var mlSizes = ML_KEM_SIZES[cfg.mlkemName];
  var tradPubLen = c.kind === 'ec'
    ? 1 + 2 * (cfg.curve === 'P-256' ? 32 : cfg.curve === 'P-384' ? 48 : 66)
    : c.ssLen;
  var tradPrivLen = c.ssLen;
  return {
    name: name,
    family: 'Composite ML-KEM',
    spec: 'I-D.lamps-composite-kem',
    hybrid: true,
    label: cfg.label,
    oid: cfg.oid,
    keygen: function () {
      log.debug("Entering composite KEM keygen().");
      var mlKp = cfg.mlkem.keygen();
      var tradPriv = c.kind === 'ec'
        ? ecFreshScalar(c.node)
        : new Uint8Array(bytes.randomBytes(c.ssLen));
      var tradPub = tradKemPublic(c, tradPriv);
      // This layout holds the EXPANDED ML-KEM key, which OpenSSL cannot
      // export; `expandSecretKey()` is @noble/post-quantum's and is the one
      // secret computation in this file that is not OpenSSL's. No service
      // path generates a composite KEM key (the header says so), and
      // decapsulation hands OpenSSL the stored key as it is.
      log.debug("Leaving composite KEM keygen().");
      return {
        publicKey: concatBytes(mlKp.publicKey, tradPub),
        secretKey: concatBytes(cfg.mlkem.expandSecretKey(mlKp.seed),
                               tradPriv)
      };
    },
    encapsulate: function (pk) {
      log.debug("Entering composite KEM encapsulate().");
      var pkBytes = asBytes(pk);
      var mlPubLen = mlSizes.publicKey;
      if (pkBytes.length !== mlPubLen + tradPubLen) {
        log.debug("Leaving composite KEM encapsulate(). Bad key length.");
        throw new Error('A ' + name + ' public key is ' +
            (mlPubLen + tradPubLen) + ' bytes; this one is ' +
            pkBytes.length + '.');
      }
      var mlPub = pkBytes.slice(0, mlPubLen);
      var tradPub = pkBytes.slice(mlPubLen);
      var mlEnc = cfg.mlkem.encapsulate(mlPub);
      var tradEnc = tradKemEncap(c, tradPub);
      log.debug("Leaving composite KEM encapsulate().");
      return {
        cipherText: concatBytes(mlEnc.cipherText, tradEnc.cipherText),
        sharedSecret: kemCombiner(mlEnc.sharedSecret, tradEnc.sharedSecret,
                                  tradEnc.cipherText, tradPub, cfg.label)
      };
    },
    decapsulate: function (ct, sk) {
      log.debug("Entering composite KEM decapsulate().");
      var ctBytes = asBytes(ct);
      var skBytes = asBytes(sk);
      var mlCtLen = mlSizes.cipherText;
      var mlSkLen = mlSizes.secretKey;
      if (ctBytes.length !== mlCtLen + tradPubLen) {
        log.debug("Leaving composite KEM decapsulate(). Bad ciphertext.");
        throw new Error('A ' + name + ' ciphertext is ' +
            (mlCtLen + tradPubLen) + ' bytes; this one is ' +
            ctBytes.length + '.');
      }
      if (skBytes.length !== mlSkLen + tradPrivLen) {
        log.debug("Leaving composite KEM decapsulate(). Bad key length.");
        throw new Error('A ' + name + ' private key is ' +
            (mlSkLen + tradPrivLen) + ' bytes; this one is ' +
            skBytes.length + '.');
      }
      var mlSs = cfg.mlkem.decapsulate(ctBytes.slice(0, mlCtLen),
                                       skBytes.slice(0, mlSkLen));
      var tradCt = ctBytes.slice(mlCtLen);
      var tradPriv = skBytes.slice(mlSkLen);
      var tradSs = tradKemDecap(c, tradCt, tradPriv);
      // The combiner needs the RECIPIENT's traditional public key, which the
      // decapsulator holds only as a private key — so it is re-derived here.
      // Getting this wrong is the classic composite-KEM bug: the two sides
      // hash different `tradPK` and the secrets silently disagree.
      var tradPub = tradKemPublic(c, tradPriv);
      log.debug("Leaving composite KEM decapsulate().");
      return kemCombiner(mlSs, tradSs, tradCt, tradPub, cfg.label);
    },
    lengths: {
      publicKey: mlSizes.publicKey + tradPubLen,
      secretKey: mlSizes.secretKey + tradPrivLen,
      cipherText: mlSizes.cipherText + tradPubLen,
      sharedSecret: 32
    }
  };
}

// ---------------------------------------------------------------------------
// X-WING  (draft-connolly-cfrg-xwing-kem)
// ---------------------------------------------------------------------------
// Implemented here from the draft's own pseudocode rather than taken from a
// library preset, because the library that ships one is ESM-only and this
// build cannot load it (see the module header). That would normally be a
// reason for caution — a hand-rolled KEM is exactly the thing to distrust —
// except that this one is checked against published vectors:
// tests/jwe_pq_kem.js's xwingEngineVectors() reads
// draft-irtf-cfrg-concrete-hybrid-kems' MLKEM768-X25519 vectors
// (tests/vectors/hpke/concrete-hybrid-kems.json, `mlkem768_x25519`), which
// use X-Wing's construction (the same SHAKE256 expansion, ct_M || ct_X,
// pk_M || pk_X, combiner and label), and holds every one of them: the
// public key from the vector's seed, and the shared secret from
// decapsulating the vector's ciphertext with that seed, then a round trip
// through an encapsulation of our own. The vector's CIPHERTEXT is not
// reproduced: ML-KEM on node's OpenSSL takes no encapsulation randomness,
// so the vector's `eseed` cannot be replayed (encapsulate() below refuses
// a given one). tests/secret_ops_openssl.js also holds the public key and the
// decapsulation to the draft's construction written in @noble. A vector
// match is a stronger statement about correctness than "it came from a
// package", and it is the reason this is acceptable where inventing HQC
// would not be: the answer is written down.
//
// The construction, from sections 5 and 6 of the draft:
//
//   expandDecapsulationKey(sk):
//     expanded = SHAKE256(sk, 96)
//     (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])
//     sk_X = expanded[64:96];  pk_X = X25519(sk_X, base)
//
//   Combiner(ss_M, ss_X, ct_X, pk_X) =
//     SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
//
// TWO DETAILS ARE EASY TO GET WRONG AND BOTH ARE INVISIBLE TO A ROUND TRIP.
// The expansion is SHAKE**256**, not SHAKE128 — an early reading of this got
// that backwards and produced a perfectly self-consistent KEM that agreed
// with nothing. And the label is SIX BYTES of almost pure punctuation,
// 5c 2e 2f 2f 5e 5c, which is `\.//^\` — in a JavaScript string literal each
// backslash has to be doubled, and getting that wrong silently shortens the
// label rather than failing.
//
// The 32-byte secret key IS the seed: X-Wing expands it on every use rather
// than storing the component keys, which is what makes its private key so
// much smaller than the composite KEMs' below.
//
// THE X25519 HALF AND THE COMBINER ARE NODE'S OPENSSL SINCE 2026-11-30
// (ASVS 5.0.0 11.2.4: a constant-time implementation where one exists).
// They were @noble/curves' `x25519` and @noble/hashes' `sha3_256`, which
// compute in JavaScript BigInts whose time is not guaranteed constant. The
// private scalar is still exactly the bytes the draft derives — the last 32
// of SHAKE256(seed, 96), or 32 random bytes for an ephemeral key — wrapped
// as an RFC 8410 PKCS#8 key; OpenSSL clamps it as RFC 7748 does, so the
// public keys and shared secrets are the same bytes noble produced and the
// draft's vectors still hold. OpenSSL refuses an all-zero X25519 output (a
// small-order point), which noble also threw on. The SHAKE256 expansion of
// the seed is node's too, and the ML-KEM half is handed its 64-octet seed
// (d || z) rather than an expanded key noble made, since the same day.
var X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420',
                                      'hex');
var X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function x25519PrivateKey(sk) {
  log.debug("Entering x25519PrivateKey().");
  var raw = Buffer.from(asBytes(sk));
  if (raw.length !== 32) {
    log.debug("Leaving x25519PrivateKey(). Bad length.");
    throw new Error('An X25519 private key is 32 bytes; this one is ' +
                    raw.length + '.');
  }
  var key = nodeCrypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw]),
    format: 'der', type: 'pkcs8' });
  log.debug("Leaving x25519PrivateKey().");
  return key;
}

function x25519PublicOf(sk) {
  log.debug("Entering x25519PublicOf().");
  var der = nodeCrypto.createPublicKey(x25519PrivateKey(sk))
    .export({ type: 'spki', format: 'der' });
  log.debug("Leaving x25519PublicOf().");
  return new Uint8Array(der.subarray(der.length - 32));
}

function x25519Shared(sk, pk) {
  log.debug("Entering x25519Shared().");
  var raw = Buffer.from(asBytes(pk));
  if (raw.length !== 32) {
    log.debug("Leaving x25519Shared(). Bad length.");
    throw new Error('An X25519 public key is 32 bytes; this one is ' +
                    raw.length + '.');
  }
  var publicKey = nodeCrypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der', type: 'spki' });
  var out = nodeCrypto.diffieHellman({ privateKey: x25519PrivateKey(sk),
                                       publicKey: publicKey });
  log.debug("Leaving x25519Shared().");
  return new Uint8Array(out);
}

var XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
const CryptoImplProperties = require("./properties");
var XWING_CT_ML = CryptoImplProperties.XWING_CT_ML;
// The draft's expansion of the seed, SHAKE256 (FIPS 202), on OpenSSL. A
// name rather than a literal, which `tests/crypto_algorithm_inventory.js`
// lists among its dynamic digest names: the catalogue it reads names the
// SHAKE-based signature sets, not SHAKE256 alone.
var XWING_XOF = 'shake256';

function xwingExpand(seed) {
  log.debug("Entering xwingExpand().");
  var seedBytes = asBytes(seed);
  if (seedBytes.length !== 32) {
    log.debug("Leaving xwingExpand(). Bad seed length.");
    throw new Error('An X-Wing private key is the 32-byte seed; this one is ' +
                    seedBytes.length + ' bytes.');
  }
  var expanded = new Uint8Array(nodeCrypto.createHash(XWING_XOF,
      { outputLength: 96 }).update(Buffer.from(seedBytes)).digest());
  // ML-KEM's KeyGen_internal takes d || z, which is exactly the first 64
  // bytes; OpenSSL takes that seed for the public key and for
  // decapsulation alike.
  var skM = expanded.slice(0, 64);
  var skX = expanded.slice(64, 96);
  log.debug("Leaving xwingExpand().");
  return { skM: skM, pkM: mlkem.ml_kem768.publicFromSeed(skM),
           skX: skX, pkX: x25519PublicOf(skX) };
}

function xwingCombiner(ssM, ssX, ctX, pkX) {
  log.debug("Entering xwingCombiner().");
  var out = nodeCrypto.createHash('sha3-256')
    .update(concatBytes(asBytes(ssM), asBytes(ssX), asBytes(ctX),
                        asBytes(pkX), XWING_LABEL))
    .digest();
  log.debug("Leaving xwingCombiner().");
  return new Uint8Array(out);
}

var xwing = {
  name: 'X-Wing', family: 'X-Wing', spec: 'I-D.xwing', hybrid: true,
  seeded: true,
  keygen: function (seed) {
    log.debug("Entering X-Wing keygen().");
    var sk = seed ? asBytes(seed) : bytes.randomBytes(32);
    var parts = xwingExpand(sk);
    log.debug("Leaving X-Wing keygen().");
    return { secretKey: sk, publicKey: concatBytes(parts.pkM, parts.pkX) };
  },
  // The draft's EncapsulateDerand takes a 64-byte `eseed`, which exists only
  // to reproduce the test vectors. ML-KEM on node's OpenSSL cannot take the
  // ML-KEM half of it (#363), so a given `eseed` is refused rather than
  // half-honoured; the vectors are checked by decapsulation instead.
  encapsulate: function (pk, eseed) {
    log.debug("Entering X-Wing encapsulate().");
    if (eseed != null) {
      log.debug("Leaving X-Wing encapsulate(). Derandomized.");
      throw new Error('X-Wing encapsulation with a given eseed is not ' +
                      'available: node\'s ML-KEM takes no randomness.');
    }
    var pkBytes = asBytes(pk);
    var mlPubLen = ML_KEM_SIZES['ML-KEM-768'].publicKey;
    if (pkBytes.length !== mlPubLen + 32) {
      log.debug("Leaving X-Wing encapsulate(). Bad key length.");
      throw new Error('An X-Wing public key is ' + (mlPubLen + 32) +
                      ' bytes; this one is ' + pkBytes.length + '.');
    }
    var pkM = pkBytes.slice(0, mlPubLen);
    var pkX = pkBytes.slice(mlPubLen);
    var ekX = bytes.randomBytes(32);
    var ctX = x25519PublicOf(ekX);
    var ssX = x25519Shared(ekX, pkX);
    var enc = mlkem.ml_kem768.encapsulate(pkM);
    log.debug("Leaving X-Wing encapsulate().");
    return {
      cipherText: concatBytes(asBytes(enc.cipherText), ctX),
      sharedSecret: xwingCombiner(enc.sharedSecret, ssX, ctX, pkX)
    };
  },
  decapsulate: function (ct, sk) {
    log.debug("Entering X-Wing decapsulate().");
    var ctBytes = asBytes(ct);
    if (ctBytes.length !== XWING_CT_ML + 32) {
      log.debug("Leaving X-Wing decapsulate(). Bad ciphertext length.");
      throw new Error('An X-Wing ciphertext is ' + (XWING_CT_ML + 32) +
                      ' bytes; this one is ' + ctBytes.length + '.');
    }
    var parts = xwingExpand(sk);
    var ctM = ctBytes.slice(0, XWING_CT_ML);
    var ctX = ctBytes.slice(XWING_CT_ML);
    var ssM = asBytes(mlkem.ml_kem768.decapsulate(ctM, parts.skM));
    var ssX = x25519Shared(parts.skX, ctX);
    log.debug("Leaving X-Wing decapsulate().");
    return xwingCombiner(ssM, ssX, ctX, parts.pkX);
  },
  lengths: { seed: 32, secretKey: 32,
             publicKey: ML_KEM_SIZES['ML-KEM-768'].publicKey + 32,
             cipherText: XWING_CT_ML + 32, sharedSecret: 32 }
};

var KEM_ALGS = {};

(function buildKems() {
  KEM_ALGS['ML-KEM-512'] = {
    name: 'ML-KEM-512', family: 'ML-KEM', spec: 'FIPS.203', hybrid: false,
    keygen: function () { return mlkem.ml_kem512.keygen(); },
    encapsulate: function (pk) { return mlkem.ml_kem512.encapsulate(asBytes(pk)); },
    decapsulate: function (ct, sk) {
      return mlkem.ml_kem512.decapsulate(asBytes(ct), asBytes(sk));
    },
    lengths: seedLengths(ML_KEM_SIZES['ML-KEM-512'], 64)
  };
  KEM_ALGS['ML-KEM-768'] = {
    name: 'ML-KEM-768', family: 'ML-KEM', spec: 'FIPS.203', hybrid: false,
    keygen: function () { return mlkem.ml_kem768.keygen(); },
    encapsulate: function (pk) { return mlkem.ml_kem768.encapsulate(asBytes(pk)); },
    decapsulate: function (ct, sk) {
      return mlkem.ml_kem768.decapsulate(asBytes(ct), asBytes(sk));
    },
    lengths: seedLengths(ML_KEM_SIZES['ML-KEM-768'], 64)
  };
  KEM_ALGS['ML-KEM-1024'] = {
    name: 'ML-KEM-1024', family: 'ML-KEM', spec: 'FIPS.203', hybrid: false,
    keygen: function () { return mlkem.ml_kem1024.keygen(); },
    encapsulate: function (pk) { return mlkem.ml_kem1024.encapsulate(asBytes(pk)); },
    decapsulate: function (ct, sk) {
      return mlkem.ml_kem1024.decapsulate(asBytes(ct), asBytes(sk));
    },
    lengths: seedLengths(ML_KEM_SIZES['ML-KEM-1024'], 64)
  };

  KEM_ALGS['X-Wing'] = xwing;

  var compNames = Object.keys(COMPOSITE_KEMS);
  for (var i = 0; i < compNames.length; i++) {
    KEM_ALGS[compNames[i]] =
      compositeKemEntry(compNames[i], COMPOSITE_KEMS[compNames[i]]);
  }
})();

function kemAlg(name) {
  log.debug("Entering kemAlg(). name=" + name);
  var found = KEM_ALGS[name];
  if (!found) {
    log.debug("Leaving kemAlg(). Unknown.");
    throw new Error('Unknown post-quantum KEM: ' + name);
  }
  log.debug("Leaving kemAlg().");
  return found;
}



// ---------------------------------------------------------------------------
// PRE-HASH (HashML-DSA, FIPS 204 §5.4 — and HashSLH-DSA, FIPS 205 §10.2.2)
// ---------------------------------------------------------------------------
// The pre-hash variants sign H(M) rather than M, and FIPS 204 §5.4 puts the
// hash function's DER-encoded OID into the formatted message M' so that two
// different pre-hashes can never produce the same signed bytes.
//
// THE LIBRARY OWNS THOSE OIDs, which is worth saying because an earlier draft
// of this module encoded them by hand. @noble/post-quantum 0.4.1 carries its
// own table keyed by hash name — with the OIDs from NIST's algorithm
// registry, and with SHAKE-128 at a 256-bit output and SHAKE-256 at 512-bit,
// which are the lengths FIPS 204 §5.4 requires and NOT the libraries'
// defaults. So this table maps the names this page shows onto the names that
// library uses, and encodes nothing itself. The mapping is the only thing
// that can be wrong here, and it is wrong loudly: an unknown name throws.
var PREHASHES = {
  'SHA-256': 'SHA2-256',
  'SHA-384': 'SHA2-384',
  'SHA-512': 'SHA2-512',
  'SHA3-256': 'SHA3-256',
  'SHA3-512': 'SHA3-512',
  'SHAKE128': 'SHAKE-128',
  'SHAKE256': 'SHAKE-256'
};

function prehashNames() {
  log.debug("Entering prehashNames().");
  log.debug("Leaving prehashNames().");
  return Object.keys(PREHASHES);
}

// Returns the library's own name for the hash, which is what the signer
// wants. It is deliberately not a hash FUNCTION: on this version the caller
// never hashes anything itself, because doing so would lose the OID.
function prehash(name) {
  log.debug("Entering prehash(). name=" + name);
  var found = PREHASHES[name];
  if (!found) {
    log.debug("Leaving prehash(). Unknown.");
    throw new Error('Unknown pre-hash algorithm: ' + name + '. Known: ' +
                    Object.keys(PREHASHES).join(', ') + '.');
  }
  log.debug("Leaving prehash().");
  return found;
}

// ---------------------------------------------------------------------------
// SIGNING FROM AN AKP `priv`, WHICH IS NOT ALWAYS THE SIGNING KEY
// ---------------------------------------------------------------------------
// These two functions exist so that every caller — the panes, jws.js, the
// tests — can hold ONE private-key representation: exactly the bytes that go
// into an AKP JWK's `priv` parameter. That is not the same thing as the bytes
// the signing primitive wants, and the difference is per family:
//
//   ML-DSA     `priv` is the 32-byte SEED (RFC 9964 §3.2 makes that a MUST),
//              and OpenSSL signs from the seed itself (`pq_native.js`); no
//              expanded key is made (ASVS 5.0.0 11.2.4, 2026-11-30).
//   Composite  `priv` is seed || tradSK, and the composite signer already
//              splits it — the same reasoning, one level up.
//   SLH-DSA    `priv` IS the private key; FIPS 205 has no separate seed to
//              carry, so there is nothing to re-derive.
//   FN-DSA     the same.
//
// Getting this wrong is silent in one direction and loud in the other: an
// expanded ML-DSA key written into `priv` produces a JWK that this page can
// read back and no conforming implementation can, which is precisely the bug
// the old `x`/`d` export had.
function signWithPriv(algName, msg, priv, opts) {
  log.debug("Entering signWithPriv(). alg=" + algName);
  var entry = signatureAlg(algName);
  var privBytes = asBytes(priv);
  if (entry.family === 'ML-DSA') {
    if (privBytes.length !== 32) {
      log.debug("Leaving signWithPriv(). Bad seed length.");
      throw new Error('An ML-DSA "priv" is the 32-byte seed (RFC 9964 ' +
          'section 3.2); this one is ' + privBytes.length + ' bytes.');
    }
    var sig = entry.sign(msg, privBytes, opts);
    log.debug("Leaving signWithPriv(). ML-DSA.");
    return sig;
  }
  log.debug("Leaving signWithPriv().");
  return entry.sign(msg, privBytes, opts);
}

// The public half needs no such treatment — `pub` is the public key for every
// family here — but this wrapper keeps the two calls symmetrical at the call
// sites, which is worth more than the one line it saves.
function verifyWithPub(algName, sig, msg, pub, opts) {
  log.debug("Entering verifyWithPub(). alg=" + algName);
  var ok = signatureAlg(algName).verify(sig, msg, asBytes(pub), opts);
  log.debug("Leaving verifyWithPub().");
  return ok;
}

// Generate a key pair in the AKP representation: `pub` is the public key and
// `priv` is whatever that algorithm's AKP `priv` parameter holds.
function generateAkpKeyPair(algName) {
  log.debug("Entering generateAkpKeyPair(). alg=" + algName);
  var entry = signatureAlg(algName);
  var kp;
  if (entry.family === 'ML-DSA') {
    var seed = bytes.randomBytes(32);
    kp = entry.prim.keygen(seed);
    log.debug("Leaving generateAkpKeyPair(). ML-DSA.");
    return { pub: kp.publicKey, priv: seed };
  }
  kp = entry.keygen();
  log.debug("Leaving generateAkpKeyPair().");
  return { pub: kp.publicKey, priv: kp.secretKey };
}

module.exports = {
  SPECS: SPECS,
  MISSING: MISSING,
  spec: spec,
  specNote: specNote,
  isDraft: isDraft,
  akpPublicJwk: akpPublicJwk,
  akpPrivateJwk: akpPrivateJwk,
  akpImport: akpImport,
  SIGNATURE_ALGS: SIGNATURE_ALGS,
  signatureAlg: signatureAlg,
  signWithPriv: signWithPriv,
  verifyWithPub: verifyWithPub,
  generateAkpKeyPair: generateAkpKeyPair,
  PREHASHES: PREHASHES,
  prehashNames: prehashNames,
  prehash: prehash,
  joseSignatureAlgs: joseSignatureAlgs,
  COMPOSITE_ALGS: COMPOSITE_ALGS,
  KEM_ALGS: KEM_ALGS,
  kemAlg: kemAlg,
  COMPOSITE_KEMS: COMPOSITE_KEMS,
  kemCombiner: kemCombiner,
  compositeMessage: compositeMessage,
  COMPOSITE_PREFIX: COMPOSITE_PREFIX,
  TRAD: TRAD
};
