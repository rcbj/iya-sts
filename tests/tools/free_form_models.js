// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: free_form_models.js
//
// ---------------------------------------------------------------------------
// THE FREE-FORM RESPONSE MODELS, HELD (#2669, from #1367's question 5).
//
// A `x-free-form` model is the one place the response validator
// (`common/response_models.ts`) accepts any JSON, and each one is argued by
// its reason. Until #2669 `tests/openapi_response_models.js` printed the
// reasons and failed on none, so the list grew from 55 to 57 with no
// deliberate step. Now the distinct reasons are held in
// `tests/free_form_models.json`, and the test fails when the reasons the
// documents carry are not exactly that list, in either direction.
//
// **Adding a free-form model is a one-line diff to that file, argued in its
// pull request**; closing one (#2671) is a line removed. The file is never
// edited by hand: `node tests/tools/free_form_models.js --write` rebuilds it
// from `models/api/*.tsp`, the source of every published API document
// (`models/CLAUDE.md`), and `--check` says what differs. Both run on a
// checkout, with no image build, because they read the TypeSpec as text.
//
// What is held is the REASON, not the site: a reason already argued may be
// reused at another site (a JWK Set in a second answer) without a new
// argument, and a new site with a NEW reason is the change this catches.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'free_form_models',
  level: process.env.LOG_LEVEL || 'info'
});

const ROOT = path.resolve(__dirname, '..', '..');
const SOURCES = path.join(ROOT, 'models', 'api');
const HELD = path.join(ROOT, 'tests', 'free_form_models.json');

// A reason as the TypeSpec writes it: `x-free-form`:"..." inside an @js(...)
// value, a TypeSpec string whose escapes are JSON's plus `\$`.
const REASON = /`x-free-form`\s*:\s*"((?:[^"\\]|\\.)*)"/g;

/**
 * The distinct free-form reasons `models/api/*.tsp` state.
 *
 * @returns the reasons, sorted
 */
function fromSources() {
  log.debug("Entering fromSources().");
  const reasons = new Set();
  fs.readdirSync(SOURCES).filter(function (f) {
    return /\.tsp$/.test(f);
  }).sort().forEach(function (f) {
    const text = fs.readFileSync(path.join(SOURCES, f), 'utf8');
    let m;
    REASON.lastIndex = 0;
    while ((m = REASON.exec(text)) !== null) {
      reasons.add(JSON.parse('"' + m[1].replace(/\\\$/g, '$') + '"'));
    }
  });
  log.debug("Leaving fromSources().");
  return Array.from(reasons).sort();
}

/**
 * The held list, as `tests/free_form_models.json` records it.
 *
 * @returns the reasons, sorted
 */
function held() {
  log.debug("Entering held().");
  const file = JSON.parse(fs.readFileSync(HELD, 'utf8'));
  log.debug("Leaving held().");
  return file.reasons.slice().sort();
}

/**
 * What differs between the reasons found and the held list.
 *
 * @param found - the reasons a walk or the sources found
 * @param list - the held reasons
 * @returns `{ added, removed }`: found and not held, held and not found
 */
function compare(found, list) {
  log.debug("Entering compare().");
  const a = new Set(found);
  const b = new Set(list);
  const added = Array.from(a).filter(function (r) {
    return !b.has(r);
  }).sort();
  const removed = Array.from(b).filter(function (r) {
    return !a.has(r);
  }).sort();
  log.debug("Leaving compare().");
  return { added: added, removed: removed };
}

/**
 * One sentence naming what differs, for a test's failure or the CLI.
 *
 * @param diff - what `compare()` answered
 * @returns the sentence, or '' when nothing differs
 */
function describe(diff) {
  log.debug("Entering describe().");
  if (diff.added.length === 0 && diff.removed.length === 0) {
    log.debug("Leaving describe(). Nothing differs.");
    return '';
  }
  const lines = [];
  diff.added.forEach(function (r) {
    lines.push('  + ' + r);
  });
  diff.removed.forEach(function (r) {
    lines.push('  - ' + r);
  });
  log.debug("Leaving describe().");
  return 'the free-form response models are not the held list ' +
    '(tests/free_form_models.json); a new one is argued in its pull ' +
    'request and the list rebuilt with `node ' +
    'tests/tools/free_form_models.js --write`:\n' + lines.join('\n');
}

/**
 * Rebuilds `tests/free_form_models.json` from the sources.
 *
 * @returns the reasons written
 */
function write() {
  log.debug("Entering write().");
  const reasons = fromSources();
  const file = {
    about: 'The distinct x-free-form reasons of the published API ' +
      'documents (#2669). Rebuilt by `node tests/tools/' +
      'free_form_models.js --write`, never by hand; ' +
      'tests/openapi_response_models.js fails when the documents differ.',
    count: reasons.length,
    reasons: reasons
  };
  fs.writeFileSync(HELD, JSON.stringify(file, null, 2) + '\n');
  log.debug("Leaving write().");
  return reasons;
}

if (require.main === module) {
  if (process.argv[2] === '--write') {
    process.stdout.write('wrote ' + write().length + ' reasons to ' +
                         path.relative(ROOT, HELD) + '\n');
  } else if (process.argv[2] === '--check') {
    const sentence = describe(compare(fromSources(), held()));
    process.stdout.write((sentence || 'the held list is the sources\'') +
                         '\n');
    process.exitCode = sentence ? 1 : 0;
  } else {
    process.stderr.write('usage: node tests/tools/free_form_models.js ' +
                         '--write | --check\n');
    process.exitCode = 2;
  }
}

module.exports = {
  fromSources: fromSources,
  held: held,
  compare: compare,
  describe: describe,
  write: write
};
