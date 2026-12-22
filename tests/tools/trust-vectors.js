// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: trust-vectors.js
//
// ---------------------------------------------------------------------------
// WHICH CERTIFICATES ARE TRUSTED, FOR WHAT (#444, phase 4, the `trust`
// slice): what `common/certificate_trust.ts`, `common/truststores.ts`,
// `common/signer_truststore.ts`, `common/revocation_status.js` and the two
// chain verifiers of `common/pki.js` answer, for the Rust crate `sts-trust`.
// Called by `tests/tools/crypto-vectors.js`'s `trust-node.json` row; the
// work is done in `trust-vectors-child.js`, in a process of its own because
// it changes settings, installs directories and builds a hierarchy, and none
// of that may reach another builder.
//
// THE FILE IS A SCRIPT: `steps`, in order, each with the settings it ran
// under, the moment, what was asked, every document fetched while it ran,
// and Node's answer. State carries from one step to the next (truststores,
// caches), so the Rust half (`rust/crates/sts-trust/tests/trust_vectors.rs`)
// replays them in order and must make the same fetches, no more and no
// fewer. Certificates are named in `certs` and referred to by name.
//
// There is no Rust half for Node to read: nothing here signs or writes a
// document. What this set holds is answers.
// ---------------------------------------------------------------------------

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

/**
 * Runs the child and reads its answer.
 *
 * @param {string} ROOT - the compiled tree
 * @returns {any} trust-node.json
 */
function build(ROOT) {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-vectors-'));
  try {
    const answer = path.join(scratch, 'answer.json');
    childProcess.execFileSync(process.execPath,
      [path.join(__dirname, 'trust-vectors-child.js'), ROOT, answer, scratch],
      { env: Object.assign({}, process.env, {
        // The shipped defaults, and no stack's own layer: what the Rust half
        // starts from.
        CONFIG_FILE: path.join(ROOT, 'env', 'defaults.js'),
        STS_SECURITY_FILE_ROOTS: os.tmpdir(), STS_LOG_LEVEL: 'fatal',
        LOG_LEVEL: 'fatal', STS_KEYS_SOURCE: 'generated' }),
        stdio: ['ignore', 'ignore', 'inherit'] });
    return JSON.parse(fs.readFileSync(answer, 'utf8'));
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}

module.exports = { build: build };
