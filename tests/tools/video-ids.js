#!/usr/bin/env node
// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: video-ids.js
//
// ---------------------------------------------------------------------------
// WRITE docs/_data/videos.yml FROM THE UPLOADER'S MANIFEST (rcbj,
// 2026-12-21: the documentation's videos are on YouTube, @iyasec).
//
//   node tests/tools/video-ids.js <videos-manifest.json> [<videos.yml>]
//
// The uploader that puts each video on the channel keeps a manifest, a JSON
// object keyed by each file's SHA-256, whose values are
// `{ "id", "file", "title" }`. The site reads the YouTube ids from
// docs/_data/videos.yml (`_includes/video.html`, and tests/docs_videos.js
// for the ids the pages' links write inline), so when more uploads have
// finished, updating the data file is this one command and a commit; a
// page link whose inline id then disagrees is named by that test. The uploads arrive over days (a quota of a few a day), and
// a video with no id yet is drawn from its MP4 as before.
//
// WHAT IT KEEPS AND WHAT IT REFUSES:
//
//   * The data file's header — every line up to and including the line
//     `# --- generated below by tests/tools/video-ids.js ---` — is kept as
//     it is; everything below that line is replaced. A data file without
//     the line is refused, so a hand-written comment is never lost.
//   * One entry per file name, sorted, each with its `id` and `title`.
//   * An id that is not eleven characters of YouTube's alphabet, or a file
//     name that is not a plain `name.mp4`, is REFUSED and nothing is
//     written: both go into an address and an attribute on every page.
//   * Two manifest rows naming one file (a video uploaded twice) are
//     refused too: which of the two is the published one is a person's
//     decision.
//
// The manifest is only read. The title is written as a JSON string, which
// is a valid YAML double-quoted scalar.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'video-ids',
  level: process.env.LOG_LEVEL || 'info' });

const MARKER = '# --- generated below by tests/tools/video-ids.js ---';
const ID_PATTERN = /^[A-Za-z0-9_-]{11}$/;
const FILE_PATTERN = /^[a-z0-9][a-z0-9-]*\.mp4$/;
const DEFAULT_OUT = path.join(__dirname, '..', '..', 'docs', '_data',
                              'videos.yml');

/**
 * The manifest's rows as `{ file, id, title }`, sorted by file, or a
 * thrown Error naming the first row that cannot be published.
 * @param {any} manifest
 * @returns {{ file: string, id: string, title: string }[]}
 */
function entries(manifest) {
  log.debug("Entering entries().");
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    log.debug("Leaving entries().");
    throw new Error('the manifest is not a JSON object');
  }
  /** @type {Record<string, { file: string, id: string, title: string }>} */
  const byFile = {};
  // A loop rather than forEach, so each refusal leaves entries() itself.
  for (const sha of Object.keys(manifest)) {
    const row = manifest[sha] || {};
    const file = path.basename(String(row.file || ''));
    const id = String(row.id || '');
    const title = String(row.title || '');
    if (!FILE_PATTERN.test(file)) {
      log.debug("Leaving entries().");
      throw new Error('row ' + sha + ': not a plain .mp4 name: ' +
                      JSON.stringify(row.file));
    }
    if (!ID_PATTERN.test(id)) {
      log.debug("Leaving entries().");
      throw new Error('row ' + sha + ' (' + file + '): not a YouTube id: ' +
                      JSON.stringify(row.id));
    }
    if (byFile[file] && byFile[file].id !== id) {
      log.debug("Leaving entries().");
      throw new Error(file + ' has two ids, ' + byFile[file].id + ' and ' +
                      id + ': keep one in the manifest');
    }
    byFile[file] = { file: file, id: id, title: title };
  }
  const rows = Object.keys(byFile).sort().map(function (file) {
    return byFile[file];
  });
  log.debug("Leaving entries().");
  return rows;
}

/**
 * The data file's text: its kept header, then one entry per row.
 * @param {string} existing
 * @param {{ file: string, id: string, title: string }[]} rows
 * @returns {string}
 */
function render(existing, rows) {
  log.debug("Entering render().");
  const lines = existing.split('\n');
  const at = lines.indexOf(MARKER);
  if (at < 0) {
    log.debug("Leaving render().");
    throw new Error('the data file has no line ' + JSON.stringify(MARKER) +
                    ', so its header cannot be kept');
  }
  const out = lines.slice(0, at + 1);
  rows.forEach(function (row) {
    out.push(row.file + ':');
    out.push('  id: ' + JSON.stringify(row.id));
    out.push('  title: ' + JSON.stringify(row.title));
  });
  log.debug("Leaving render().");
  return out.join('\n') + '\n';
}

function main() {
  log.debug("Entering main().");
  const manifestPath = process.argv[2];
  const outPath = process.argv[3] || DEFAULT_OUT;
  if (!manifestPath) {
    process.stderr.write('usage: video-ids.js <videos-manifest.json> ' +
                         '[<videos.yml>]\n');
    log.debug("Leaving main().");
    return 2;
  }
  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const rows = entries(manifest);
    const text = render(fs.readFileSync(outPath, 'utf8'), rows);
    fs.writeFileSync(outPath, text);
    process.stdout.write(outPath + ': ' + rows.length + ' video id' +
                         (rows.length === 1 ? '' : 's') + '\n');
  } catch (e) {
    log.debug("Caught in main(): " + ((e && e.message) || e));
    // The reason is the whole output: nothing was written.
    process.stderr.write('video-ids.js: ' + ((e && e.message) || e) + '\n');
    log.debug("Leaving main().");
    return 1;
  }
  log.debug("Leaving main().");
  return 0;
}

module.exports = { entries: entries, render: render, MARKER: MARKER,
                   ID_PATTERN: ID_PATTERN };

if (require.main === module) {
  process.exitCode = main();
}
