// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/scim_filter_groups.js
//
// ---------------------------------------------------------------------------
// A SCIM FILTER ANSWERS WHAT IT SAYS, HOWEVER IT IS GROUPED (2026-12-22).
//
// scimmy reads `A and B and (C or D)`, `not (A or B)` and a group inside a
// group wrongly; `scim/scim_filter.ts` writes such a filter without its
// groups before scimmy sees it. Held here to an evaluation of the same
// condition written independently, over every combination of its members:
// the cases by name, and then RANDOM filters from a fixed seed. Then what is
// refused, and the doors: a query, a SearchRequest, a PATCH path and a
// BulkRequest waiting for itself are in tests/scim_filter_backtracking.js.
// ---------------------------------------------------------------------------

const SCIMMY = require('scimmy').default || require('scimmy');
const ScimFilter = require('../scim/scim_filter');
const ScimProperties = require('../scim/properties');

const log = require('bunyan').createLogger({ name: 'scim_filter_groups',
  level: process.env.LOG_LEVEL || 'info' });

const NAMES = ['a', 'b', 'c', 'd'];

// Every combination of four members, and of the two mail rows' members.
function resources() {
  log.debug("Entering resources().");
  const out = [];
  for (let bits = 0; bits < 256; bits++) {
    const on = function (n) {
      return (bits >> n) & 1 ? 'x1' : 'x0';
    };
    out.push({ a: on(0), b: on(1), c: on(2), d: on(3),
               m: [{ t: on(4), v: on(5) }, { t: on(6), v: on(7) }] });
  }
  log.debug("Leaving resources().");
  return out;
}

// The conditions as trees, their texts and their meaning.
function textOf(node) {
  log.debug("Entering textOf().");
  let out = '';
  if (node.leaf) {
    out = node.leaf + ' eq "x1"';
  } else if (node.not) {
    out = 'not (' + textOf(node.not) + ')';
  } else if (node.rows) {
    out = 'm[' + textOf(node.rows) + ']';
  } else {
    out = node.of.map(function (one) {
      return one.of ? '(' + textOf(one) + ')' : textOf(one);
    }).join(' ' + node.op + ' ');
  }
  log.debug("Leaving textOf().");
  return out;
}

function holds(node, one) {
  log.debug("Entering holds().");
  let out = false;
  if (node.leaf) {
    out = one[node.leaf] === 'x1';
  } else if (node.not) {
    out = !holds(node.not, one);
  } else if (node.rows) {
    out = one.m.some(function (row) {
      return holds(node.rows, row);
    });
  } else {
    out = node.of[node.op === 'and' ? 'every' : 'some'](function (part) {
      return holds(part, one);
    });
  }
  log.debug("Leaving holds().");
  return out;
}

function matched(text, all) {
  log.debug("Entering matched().");
  const read = ScimFilter.forScimmy(text);
  if (read.problem) {
    log.debug("Leaving matched(). Refused.");
    return 'refused: ' + read.problem;
  }
  try {
    const found = new SCIMMY.Types.Filter(read.text).match(all);
    log.debug("Leaving matched().");
    return found.map(function (one) {
      return all.indexOf(one);
    }).join(',');
  } catch (e) {
    log.debug("Caught in matched(): " + ((e && e.message) || e));
    log.debug("Leaving matched(). Threw.");
    return 'threw: ' + e.message + ' for ' + read.text;
  }
}

function run(t) {
  log.debug("Entering run().");
  const all = resources();
  const L = function (name) {
    return { leaf: name };
  };
  const and = function (...of) {
    return { op: 'and', of: of };
  };
  const or = function (...of) {
    return { op: 'or', of: of };
  };
  const [a, b, c, d] = NAMES.map(L);
  let refused = 0;
  const agree = function (node) {
    log.debug("Entering agree().");
    const want = all.filter(function (one) {
      return holds(node, one);
    }).map(function (one) {
      return all.indexOf(one);
    }).join(',');
    const got = matched(textOf(node), all);
    log.debug("Leaving agree().");
    if (/^refused: two value filters on "m"/.test(got)) {
      refused++;
      return '';
    }
    return got === want ? '' : textOf(node) + '\n  got ' + got.slice(0, 200) +
                               '\n  want ' + want.slice(0, 200);
  };
  [and(a, b, or(c, d)), { not: or(a, b) }, { not: and(a, b) },
   { not: { not: or(a, b) } }, and(a, or(b, and(c, d))),
   and(or(a, b), or(c, d), or(a, d)),
   and(a, { rows: or(L('t'), L('v')) }, b),
   and(a, b, { rows: and(L('t'), or(L('v'), { not: L('t') })) })
  ].forEach(function (node, i) {
    const wrong = agree(node);
    t.check(!wrong, 'A' + (i + 1) + '. ' + textOf(node), wrong);
  });

  t.equal(refused, 0, 'A9. and none of those was refused');

  // A fixed seed, so that a failure is the same one the next time.
  let seed = 20261222;
  const random = function (n) {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return Math.floor(seed / 65536) % n;
  };
  const make = function (depth, names, inRow) {
    log.debug("Entering make().");
    const kind = depth ? random(inRow ? 4 : 5) : 0;
    let out = null;
    if (kind === 0) {
      out = L(names[random(names.length)]);
    } else if (kind === 4) {
      out = { rows: make(depth - 1, ['t', 'v'], true) };
    } else if (kind === 3) {
      out = { not: make(depth - 1, inRow ? names : NAMES, true) };
    } else {
      out = { op: kind === 1 ? 'and' : 'or', of: [] };
      for (let i = 0; i < 2 + random(2); i++) {
        out.of.push(make(depth - 1, names, inRow));
      }
    }
    log.debug("Leaving make().");
    return out;
  };
  const wrong = [];
  let grouped = 0;
  for (let i = 0; i < 1500; i++) {
    const node = make(3, NAMES, false);
    if (/[(]/.test(textOf(node))) {
      grouped++;
    }
    const why = agree(node);
    if (why) {
      wrong.push(why);
    }
  }
  t.check(!wrong.length && grouped > 500 && refused < 400,
          'B1. 1500 random filters, ' + grouped + ' of them grouped, each ' +
          'answer what they say, or (' + refused + ') are refused for ' +
          'asking one attribute twice',
          wrong.length + ' wrong\n' + wrong.slice(0, 3).join('\n'));

  // What has no group is handed on as it came, and a string is not read.
  ['a eq "x1" and b eq "x1" or c pr', 'a eq "(b or c) and [d"',
   'a eq "say \\"(\\" now"', 'm[t eq "x1" and v eq "x1"]', 'a  EQ  "x1"'
  ].forEach(function (text, i) {
    t.equal(ScimFilter.forScimmy(text).text, text,
            'C' + (i + 1) + '. handed on untouched: ' + text);
  });
  t.equal(ScimFilter.forScimmy('(a eq "or (x) and" or b eq "\\")") and c pr')
    .text, 'a eq "or (x) and" and c pr or b eq "\\")" and c pr',
          'C6. a string holding a word or a parenthesis is copied whole');

  const wide = new Array(10).fill('').map(function (_one, i) {
    return '(a eq "' + i + '" or b eq "' + i + '")';
  }).join(' and ');
  const deep = '('.repeat(ScimProperties.SCIM_FILTER_DEPTH_MAX + 2) +
    'a pr' + ')'.repeat(ScimProperties.SCIM_FILTER_DEPTH_MAX + 2);
  [[wide, /more than 512 conditions/], [deep, /nested more than/],
   ['(a pr', /never closed/], ['a pr)', /no "\("/], ['(a eq "x)', /string/],
   ['() and a pr', /missing/], ['not (m[t pr])', /"not" stands before/],
   ['not m[t pr]', /"not" stands before/],
   ['m[t pr] and M[v pr]', /two value filters on "m"/]].forEach(function (row, i) {
    const read = ScimFilter.forScimmy(String(row[0]));
    t.check(/** @type {RegExp} */ (row[1]).test(read.problem) && !read.text,
            'D' + (i + 1) + '. refused: ' + String(row[0]).slice(0, 40),
            JSON.stringify(read));
  });
  log.debug("Leaving run().");
}

module.exports = { run: run };
