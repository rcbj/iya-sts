#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-policy-sentences.js
//
// ---------------------------------------------------------------------------
// THE SENTENCES A POLICY'S `describe()` MAKES, FOR `sts-policy` (#444).
//
// Each kind on Directory > Policies answers what a profile means in templates
// of its own (`SENTENCES`, #543), and `server_prose.ts` translates a view by
// EXACT match: so the Rust kinds fill the same templates, exported here into
// `rust/crates/sts-policy/src/generated/policy_sentences.json`, with what
// `admin_views.ts`'s `policiesView()` says beside them: `VIEW_PROSE`, the
// mechanisms' and the syntaxes' explanations, and the attributes the person
// editor offers a profile in a realm with no custom attribute.
//
// It loads the whole stack, so it runs where TypeScript is compiled: the
// tests image.
//
//   node tests/tools/export-policy-sentences.js           write the file
//   node tests/tools/export-policy-sentences.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-policy-sentences',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-policy', 'src',
                       'generated', 'policy_sentences.json');

/**
 * The text the file should hold.
 *
 * @returns {string} the text
 */
function rendered() {
  log.debug("Entering rendered().");
  require(path.join(ROOT, 'common', 'protocol_stack'));
  const kinds = require(path.join(ROOT, 'admin-core', 'policy_kinds'));
  const authn = require(path.join(ROOT, 'common', 'authn_policy'));
  const attributes = require(path.join(ROOT, 'common', 'attribute_policy'));
  const what = function (one) {
    return { id: one.id, what: one.what };
  };
  const sentences = {};
  kinds.list().forEach(function (kind) {
    if (!kind.module.SENTENCES) {
      throw new Error('the policy kind ' + kind.id + ' has no SENTENCES');
    }
    sentences[kind.id] = kind.module.SENTENCES;
  });
  const out = {
    sentences: sentences, view: kinds.VIEW_PROSE,
    nistWarning: authn.NIST_EMAIL_WARNING,
    mechanisms: authn.MECHANISMS.map(what),
    syntaxes: attributes.SYNTAXES.map(what),
    offered: attributes.AttributePolicy.defaultDeps().offered()
  };
  const text = JSON.stringify(out, null, 1) + '\n';
  log.debug("Leaving rendered().");
  return text;
}

if (require.main === module) {
  const text = rendered();
  if (process.argv.indexOf('--check') >= 0) {
    const current = fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '';
    if (current !== text) {
      console.error('stale: ' + path.relative(ROOT, FILE) +
                    ' — run node tests/tools/export-policy-sentences.js');
      process.exit(1);
    }
    console.log('the policy sentences are current');
    process.exit(0);
  }
  const out = process.argv[2] || FILE;
  fs.writeFileSync(out, text);
  console.log('wrote ' + out);
  process.exit(0);
}

module.exports = { rendered: rendered };
