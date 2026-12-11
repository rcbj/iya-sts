// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos_rfc_vectors.js
//
// ===========================================================================
// THE KERBEROS AES COMPOSITION AGAINST THE RFCs' PUBLISHED ANSWERS (#2617,
// ASVS 5.0.0 11.2.1).
//
// `kerberos/krb5_crypto.js` runs AES, HMAC and PBKDF2 on Web Crypto, which is
// OpenSSL in node. What it builds on top, as MIT krb5 does over its own AES,
// is RFC 3962's CBC ciphertext stealing, RFC 3961's n-fold
// (`kerberos/krb5_primitives.js`) and RFC 3962's string-to-key. A
// composition can be wrong while every primitive under it is right, and a
// Kerberos implementation tested only against its own KDC is wrong in a way
// that agrees with itself, so the claims are the RFCs' own vectors:
//
//   A. n-fold, RFC 3961 Appendix A.1: every published fold, at 56, 64, 168,
//      192 and 256 bits, of inputs shorter than, equal to and longer than the
//      output.
//   B. CBC ciphertext stealing, RFC 3962 Appendix B: the key "chicken
//      teriyaki", a zero IV, and the six published plaintext lengths (17, 31,
//      32, 47, 48 and 64 octets). Each encrypts to the published ciphertext,
//      keeps its length, and decrypts back — decryption is a code path of its
//      own, recovering the block the wire truncated.
//   C. string-to-key, RFC 3962 Appendix B: all seven published cases, for
//      aes128-cts-hmac-sha1-96 (17) and aes256-cts-hmac-sha1-96 (18), the
//      non-BMP pass phrase (U+1D11E) included.
//
// Nothing here changes Kerberos behaviour; it holds what is there.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'kerberos_rfc_vectors',
  level: process.env.LOG_LEVEL || 'info' });

// hexOf() is a hot path: every vector; no Entering/Leaving pair.
function hexOf(bytes) {
  return Buffer.from(bytes).toString('hex');
}

// ascii() is a hot path: every vector; no Entering/Leaving pair.
function ascii(text) {
  return new Uint8Array(Buffer.from(text, 'latin1'));
}

// The four-octet s2kparams an iteration count is carried in (RFC 3962
// section 4).
function iterationParams(n) {
  log.debug('Entering iterationParams().');
  log.debug('Leaving iterationParams().');
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255,
                         (n >>> 8) & 255, n & 255]);
}

// ---------------------------------------------------------------------------
// A. n-fold, RFC 3961 Appendix A.1.
// ---------------------------------------------------------------------------
const NFOLD = [
  ['012345', 64, 'be072631276b1955'],
  ['password', 56, '78a07b6caf85fa'],
  ['Rough Consensus, and Running Code', 64, 'bb6ed30870b7f0e0'],
  ['password', 168, '59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e'],
  ['MASSACHVSETTS INSTITVTE OF TECHNOLOGY', 192,
   'db3b0d8f0b061e603282b308a50841229ad798fab9540c1b'],
  ['Q', 168, '518a54a215a8452a518a54a215a8452a518a54a215'],
  ['ba', 168, 'fb25d531ae8974499f52fd92ea9857c4ba24cf297e'],
  ['kerberos', 64, '6b65726265726f73'],
  ['kerberos', 128, '6b65726265726f737b9b5b2b93132b93'],
  ['kerberos', 168, '8372c236344e5f1550cd0747e15d62ca7a5a3bcea4'],
  ['kerberos', 256,
   '6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4']
];

function nfoldVectors(t, prim) {
  log.debug('Entering nfoldVectors().');
  const failures = NFOLD.filter(function (row) {
    return hexOf(prim.nfold(ascii(row[0]), row[1])) !== row[2];
  }).map(function (row) {
    return row[1] + '-fold("' + row[0] + '")';
  });
  t.check(failures.length === 0, 'A. n-fold reproduces RFC 3961 Appendix ' +
          'A.1 (' + NFOLD.length + ' vectors)', failures.join(', '));
  log.debug('Leaving nfoldVectors().');
}

// ---------------------------------------------------------------------------
// B. CBC ciphertext stealing, RFC 3962 Appendix B. The 17-octet case is one
// block and an octet (the second block first, then one octet of the first);
// the 32-octet case is an exact multiple of the block size, which still
// swaps.
// ---------------------------------------------------------------------------
const CTS_INPUT = 'I would like the General Gau\'s Chicken, please, and ' +
  'wonton soup.';
const CTS = [
  [17, 'c6353568f2bf8cb4d8a580362da7ff7f97'],
  [31, 'fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5'],
  [32, '39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584'],
  [47, '97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e' +
       '39312523a78662d5be7fcbcc98ebf5'],
  [48, '97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd8' +
       '39312523a78662d5be7fcbcc98ebf5a8'],
  [64, '97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a8' +
       '4807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8']
];

async function ctsVectors(t, kcrypto) {
  log.debug('Entering ctsVectors().');
  const key = ascii('chicken teriyaki');
  const iv = new Uint8Array(16);
  const input = ascii(CTS_INPUT);
  const encrypted = [];
  const decrypted = [];
  for (const row of CTS) {
    const plain = input.slice(0, row[0]);
    const ct = await kcrypto.ctsEncrypt(key, iv, plain);
    if (hexOf(ct) !== row[1] || ct.length !== row[0]) {
      encrypted.push(row[0] + ' octets: ' + hexOf(ct));
    }
    const back = await kcrypto.ctsDecrypt(key, iv,
                                          Buffer.from(row[1], 'hex'));
    if (hexOf(back) !== hexOf(plain)) {
      decrypted.push(row[0] + ' octets');
    }
  }
  t.check(encrypted.length === 0, 'B1. CTS encryption reproduces RFC 3962 ' +
          'Appendix B (' + CTS.length + ' lengths, the length kept)',
  encrypted.join('; '));
  t.check(decrypted.length === 0, 'B2. CTS decryption of each published ' +
          'ciphertext recovers the plaintext', decrypted.join('; '));
  log.debug('Leaving ctsVectors().');
}

// ---------------------------------------------------------------------------
// C. string-to-key, RFC 3962 Appendix B.
// ---------------------------------------------------------------------------
const S2K = [
  { iter: 1, pass: 'password', salt: 'ATHENA.MIT.EDUraeburn',
    k128: '42263c6e89f4fc28b8df68ee09799f15',
    k256: 'fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161'
  },
  { iter: 2, pass: 'password', salt: 'ATHENA.MIT.EDUraeburn',
    k128: 'c651bf29e2300ac27fa469d693bdda13',
    k256: 'a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff'
  },
  { iter: 1200, pass: 'password', salt: 'ATHENA.MIT.EDUraeburn',
    k128: '4c01cd46d632d01e6dbe230a01ed642a',
    k256: '55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a'
  },
  // A salt that is not text.
  { iter: 5, pass: 'password', saltHex: '1234567878563412',
    k128: 'e9b23d52273747dd5c35cb55be619d8e',
    k256: '97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31'
  },
  // A pass phrase of exactly HMAC-SHA1's block size, then one octet over.
  { iter: 1200, pass: 'X'.repeat(64), salt: 'pass phrase equals block size',
    k128: '59d1bb789a828b1aa54ef9c2883f69ed',
    k256: '89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34'
  },
  { iter: 1200, pass: 'X'.repeat(65), salt: 'pass phrase exceeds block size',
    k128: 'cb8005dc5f90179a7f02104c0018751d',
    k256: 'd78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b'
  },
  // One code point outside the BMP (the g-clef), four UTF-8 octets.
  { iter: 50, pass: '\u{1D11E}', salt: 'EXAMPLE.COMpianist',
    k128: 'f149c1f2e154a73452d43e7fe62a56e5',
    k256: '4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e'
  }
];

async function stringToKeyVectors(t, kcrypto) {
  log.debug('Entering stringToKeyVectors().');
  const aes128 = kcrypto.etypeById(17);
  const aes256 = kcrypto.etypeById(18);
  const failures = [];
  for (const c of S2K) {
    const salt = c.saltHex ? new Uint8Array(Buffer.from(c.saltHex, 'hex'))
      : ascii(c.salt);
    const label = 'iter ' + c.iter + ' salt ' + (c.saltHex || c.salt);
    const k128 = await aes128.stringToKey(c.pass, salt,
                                          iterationParams(c.iter));
    const k256 = await aes256.stringToKey(c.pass, salt,
                                          iterationParams(c.iter));
    if (hexOf(k128) !== c.k128) {
      failures.push('17, ' + label);
    }
    if (hexOf(k256) !== c.k256) {
      failures.push('18, ' + label);
    }
  }
  t.check(failures.length === 0, 'C. string-to-key for enctypes 17 and 18 ' +
          'reproduces RFC 3962 Appendix B (' + S2K.length + ' cases each)',
  failures.join('; '));
  log.debug('Leaving stringToKeyVectors().');
}

module.exports = {
  name: 'kerberos_rfc_vectors',
  describe: 'Kerberos CTS, n-fold and string-to-key against RFC 3961 and ' +
            'RFC 3962\'s published vectors (#2617)',
  run: async function run(t) {
    log.debug('Entering run().');
    const prim = require('../kerberos/krb5_primitives.js');
    const kcrypto = require('../kerberos/krb5_crypto.js');
    nfoldVectors(t, prim);
    await ctsVectors(t, kcrypto);
    await stringToKeyVectors(t, kcrypto);
    log.debug('Leaving run().');
  }
};
