// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.js
//
// The fixed numeric bounds of common/crypto_impl/. One leaf
// class, static fields, requiring nothing, so a require of it
// moves no route and closes no cycle. It has no function, so
// it has no Entering/Leaving pair: one would be a debug line
// nothing calls.
//
// A field is a number the source used to spell at the use. It
// is not a setting (those stay rows of common/config.js) and
// not an error code (those stay common/error_codes.js).
// 0, 1, -1 and a numeric radix stay at the use. The module that
// published a name keeps publishing it, assigned from here.
//

class CryptoImplProperties {
  // common/crypto_impl/jose_jwe.js
  static ECDH_CURVE_BITS = 256;
  // common/crypto_impl/jose_jwe.js
  static PBKDF2_EXPORT_ITERATIONS = 600000;
  // common/crypto_impl/jsonld_bounds.js
  static JSONLD_MAX_VALUES = 4096;
  // common/crypto_impl/jsonld_bounds.js
  static JSONLD_MAX_DEPTH = 64;
  // common/crypto_impl/jsonld_bounds.js
  static JSONLD_MAX_CHARACTERS = 1024 * 1024;
  // oid4vc/vc_bbs.ts and oid4vc/vc_verifier.ts, through bbs2023.js: a BBS
  // proof's bytes before its hidden messages, those of each one, and the
  // messages one proof may be about.
  static BBS_PROOF_FIXED_BYTES = 272;
  // common/crypto_impl/bbs2023.js
  static BBS_PROOF_MESSAGE_BYTES = 32;
  // common/crypto_impl/bbs2023.js
  static BBS_MAX_MESSAGES = 256;
  // common/crypto_impl/openpgp_engine.js
  static MIN_RSA_BITS = 3072;
  // common/crypto_impl/openpgp_pqc.js
  static FLAG_SIGN = 0x02;
  // common/crypto_impl/openpgp_pqc.js
  static FLAG_ENCRYPT_COMMS = 0x04;
  // common/crypto_impl/openpgp_pqc.js
  static FLAG_ENCRYPT_STORAGE = 0x08;
  // common/crypto_impl/pkcs11.js
  static SIGN_ROOM = 16384;
  // common/crypto_impl/pkcs11.js
  static REINIT_SLOTS = 32;
  // common/crypto_impl/pkcs11.js
  static REINIT_SLOT_INTS = 4;
  // common/crypto_impl/pkcs11.js
  static REINIT_LOCK_WAIT_MS = 30000;
  // common/crypto_impl/pkcs11.js
  static REINIT_LOCK_WAIT_SYNC_MS = 2000;
  // common/crypto_impl/pkcs11.js: below REINIT_LOCK_WAIT_MS, so that the
  // thread waiting for quiet is not taken to be gone.
  static REINIT_QUIET_WAIT_MS = 15000;
  // common/crypto_impl/pqc.js
  static XWING_CT_ML = 1088;
}
module.exports = CryptoImplProperties;
