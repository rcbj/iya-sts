// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: certificate-details-vectors.js
//
// ---------------------------------------------------------------------------
// WHAT `common/certificate_details.ts` AND `common/pqc_support.ts` SAY OF A
// CERTIFICATE (#444). `crypto-vectors.js` writes what this builds to
// `certificate-details-node.json`, and
// `rust/crates/sts-pki/tests/details_vectors.rs` holds Rust's to it: every
// certificate of `x509-node.json` described whole, the path each builds
// through all the others, and its post-quantum key.
//
// Half of the certificates are named as anchors, so that both kinds of a
// path's end are asked about. The time is the clock's: the chain check reads
// it by a door this file cannot replace, so it is recorded beside the
// answers.
// ---------------------------------------------------------------------------

const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'certificate-details-vectors',
  level: process.env.STS_LOG_LEVEL || 'info' });

/**
 * Builds the vector set.
 *
 * @param {string} ROOT - the repository root
 * @param {Array<{name: string, pem: string}>} certificates - what is asked
 *   about, each also a candidate for every path
 * @returns {Promise<object>} the time, the anchors and one row for each
 */
async function build(ROOT, certificates) {
  log.debug("Entering build(). " + certificates.length);
  const details = require(path.join(ROOT, 'common/certificate_details'));
  const pqc = require(path.join(ROOT, 'common/pqc_support'));
  // The source rows also name the certificates that were refused, which have
  // no PEM to describe.
  certificates = certificates.filter(function (one) { return !!one.pem; });
  const pems = certificates.map(function (one) { return one.pem; });
  const anchors = {};
  pems.forEach(function (pem, i) {
    if (i % 2 === 0) {
      anchors[details.fingerprintOf(pem)] = 'anchor ' + i;
    }
  });
  const now = Date.now();
  const rows = [];
  for (const one of certificates) {
    const row = { name: one.name, pem: one.pem,
                  pqc: pqc.ofCertificate(one.pem) };
    try {
      row.details = await details.detailsFor(one.pem, pems,
                                             { anchors: anchors });
    } catch (e) {
      log.debug("Caught in build(): " + ((e && e.message) || e));
      row.refused = true;
    }
    rows.push(row);
  }
  log.debug("Leaving build().");
  return { now: now, anchors: anchors, rows: rows };
}

module.exports = { build: build };
