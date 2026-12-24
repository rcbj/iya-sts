#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: vc-api-vectors.js
//
// The VC API's derived keys (#444): `helpers.vcApiCompositeKeyFor()` makes
// each of its post-quantum keys from the realm's P-384 one, so a node of
// either implementation must make the same key from the same input. The
// P-384 key is made here on every run and is no realm's. With them the
// names of the issuers, in the order an answer lists them.

const nodeCrypto = require('crypto');
const path = require('path');

/**
 * Builds the vectors.
 *
 * @param {string} root - the service's directory
 * @returns {object} `{ issuers, keys: [{ alg, info, base, pub, priv }] }`
 */
function build(root) {
  const crypto = require(path.join(root, 'common', 'crypto.js'));
  const registry = require(path.join(root, 'common', 'crypto_impl',
                                     'algorithm_registry.js'));
  const issuers = Object.keys(
    require(path.join(root, 'oid4vc', 'vc_api')).ISSUERS);
  const algs = registry.compositeJoseNames()
    .concat(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
  const keys = algs.map(function (alg) {
    const base = nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'secp384r1' }).privateKey.export({ format: 'jwk' });
    const info = 'iya-sts vc-api composite key v1 ' + alg;
    const material = crypto.hkdf('sha384', Buffer.from(base.d, 'base64url'),
                                 Buffer.alloc(0), info, 96);
    const pair = crypto.generatePqJoseKeyFromSeed(alg, material);
    return { alg: alg, info: info, base: base,
             pub: Buffer.from(pair.pub).toString('base64url'),
             priv: Buffer.from(pair.priv).toString('base64url') };
  });
  return { issuers: issuers, keys: keys };
}

module.exports = { build: build };
