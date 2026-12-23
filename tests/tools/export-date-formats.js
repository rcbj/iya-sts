#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: export-date-formats.js
//
// ---------------------------------------------------------------------------
// HOW EACH LOCALE WRITES AN INSTANT AND A LIST, FOR `sts-http` (#444).
//
// `web_messages.ts`'s `date()` is `Intl.DateTimeFormat` with a medium date and
// a long time in UTC, and `mail.ts`'s `listOf()` is `Intl.ListFormat`. Both
// answers are CLDR's data and a pattern, so the Rust service carries the
// patterns of the languages this service has catalogs for, in every region,
// rather than a second copy of ICU. A locale that writes them as its language
// does is not in the table: the reader falls back to the language.
//
//   node tests/tools/export-date-formats.js           write the file
//   node tests/tools/export-date-formats.js --check   exit 1 when stale
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'export-date-formats',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..', '..');
const FILE = path.join(ROOT, 'rust', 'crates', 'sts-http', 'src',
                       'generated', 'date_formats.json');
const CATALOGS = path.join(ROOT, 'common', 'locales', 'catalogs.json');
const OPTIONS = { dateStyle: 'medium', timeStyle: 'long', timeZone: 'UTC' };

/**
 * A part as `format()` writes it: with a plain space where ICU has a narrow
 * one, which `formatToParts()` leaves as it is.
 *
 * @param {string} text the part
 * @returns {string} the text
 */
function plain(text) {
  log.debug("Entering plain().");
  log.debug("Leaving plain().");
  return text.replace(/\u202f/g, ' ');
}

/**
 * One locale's pattern: literals as they are, and each field named, a number
 * with the digits it is padded to.
 *
 * @param {string} tag the locale
 * @returns {object} `{ parts, months, periods, digits, list }`
 */
function formatOf(tag) {
  log.debug("Entering formatOf(). " + tag);
  const format = new Intl.DateTimeFormat(tag, OPTIONS);
  const digits = Array.from(new Intl.NumberFormat(tag,
    { useGrouping: false }).format(1234567890));
  const zero = digits[9];
  const system = [zero].concat(digits.slice(0, 9)).join('');
  // 3 April 2006, 01:02:03 UTC: no two fields are alike, and every one that
  // is padded shows it.
  const at = Date.UTC(2006, 3, 3, 1, 2, 3);
  const months = [];
  for (let month = 0; month < 12; month++) {
    const said = format.formatToParts(Date.UTC(2006, month, 15));
    months.push(said.find(function (part) {
      return part.type === 'month';
    }).value);
  }
  const period = function (hour) {
    const said = format.formatToParts(Date.UTC(2006, 3, 3, hour))
      .find(function (part) {
        return part.type === 'dayPeriod';
      });
    return said ? plain(said.value) : '';
  };
  const periods = [];
  for (let hour = 0; hour < 24; hour++) {
    periods.push(period(hour));
  }
  const parts = format.formatToParts(at).map(function (part) {
    const number = ['day', 'year', 'hour', 'minute', 'second']
      .indexOf(part.type) >= 0;
    return number ? [part.type, Array.from(part.value).length]
      : (part.type === 'month' || part.type === 'dayPeriod' ? [part.type, 0]
        : ['literal', plain(part.value)]);
  });
  const list = new Intl.ListFormat(tag,
    { style: 'long', type: 'conjunction' });
  const joint = function (count, index) {
    const names = ['\u0001', '\u0002', '\u0003', '\u0004'].slice(0, count);
    const said = list.format(names);
    return said.slice(said.indexOf(names[index]) + 1,
                      said.indexOf(names[index + 1]));
  };
  const out = {
    parts: parts, months: months,
    periods: periods.some(Boolean) ? periods : [],
    twelve: format.resolvedOptions().hourCycle === 'h12',
    digits: system === '0123456789' ? '' : system,
    list: [joint(2, 0), joint(4, 0), joint(4, 1), joint(4, 2)]
  };
  log.debug("Leaving formatOf().");
  return out;
}

/**
 * The text the file should hold.
 *
 * @returns {string} the text
 */
function rendered() {
  log.debug("Entering rendered().");
  const languages = JSON.parse(fs.readFileSync(CATALOGS, 'utf8')).catalogs
    .map(function (row) {
      return row.tag;
    });
  const out = {};
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');
  const regions = ['001', '150', '419'];
  letters.forEach(function (a) {
    letters.forEach(function (b) {
      regions.push(a + b);
    });
  });
  languages.forEach(function (language) {
    const own = JSON.stringify(formatOf(language));
    out[language] = JSON.parse(own);
    if (/-[A-Z]{2}$/.test(language)) {
      return;
    }
    regions.forEach(function (region) {
      const tag = language + '-' + region;
      if (Intl.DateTimeFormat.supportedLocalesOf(tag)[0] !== tag) {
        return;
      }
      const one = formatOf(tag);
      if (JSON.stringify(one) !== own) {
        out[tag] = one;
      }
    });
  });
  const rows = Object.keys(out).map(function (tag) {
    return JSON.stringify(tag) + ':' + JSON.stringify(out[tag]);
  });
  const text = '{"icu":' + JSON.stringify(process.versions.icu) +
    ',"formats":{\n' + rows.join(',\n') + '\n}}\n';
  log.debug("Leaving rendered(). " + Object.keys(out).length + " locales.");
  return text;
}

/**
 * Writes the file, or checks it.
 *
 * @returns {number} the exit code
 */
function main() {
  log.debug("Entering main().");
  const text = rendered();
  if (process.argv.includes('--check')) {
    const held = fs.existsSync(FILE) ? fs.readFileSync(FILE, 'utf8') : '';
    if (held !== text) {
      log.error(path.relative(ROOT, FILE) + ' is stale. Run: node ' +
                'tests/tools/export-date-formats.js');
      log.debug("Leaving main(). Stale.");
      return 1;
    }
    log.debug("Leaving main(). Current.");
    return 0;
  }
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, text);
  log.info('wrote ' + path.relative(ROOT, FILE) + ', ' + text.length +
           ' bytes.');
  log.debug("Leaving main().");
  return 0;
}

process.exitCode = main();
