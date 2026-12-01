// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/biscuit_datalog_gen.js
//
// ---------------------------------------------------------------------------
// RANDOM BISCUIT DATALOG, FOR THE DIFFERENTIAL TESTS (#2413).
//
// A seeded generator of programs both engines — this service's native one
// and the reference implementation — must agree on: an authority block of
// facts, rules and checks, an attenuation block of checks, an authorizer
// with facts, checks and allow/deny policies, and the queries the model is
// read back with. Terms are drawn from small pools so rules join, checks
// both pass and fail, and expressions meet every operator family the
// service's own Datalog and a resource server's attenuation use: integer
// arithmetic, comparisons, strict and heterogeneous
// equality, strings' prefix/suffix/contains/matches/length, sets, dates,
// lazy booleans, closures over sets and arrays, `check all` and
// `reject if`. Reproducible from its seed, so a disagreement names the
// seed that makes it again.
//
// NO VALUE HERE CAN OVERFLOW, ON PURPOSE. Which combination of facts a
// `check if` meets first is each engine's own order, and a check stops at
// the first that passes — so when another combination would overflow,
// whether the run ends in an Execution error depends on that order, in the
// reference implementation too (it answers differently for the same
// Datalog in two tokens). Overflow is held deterministically elsewhere: the
// official sample test027 and tests/biscuit_native_datalog.js section D.
//
// In `tools/` because `run.js` would otherwise run it as a test.
// ---------------------------------------------------------------------------

const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'biscuit_datalog_gen',
  level: process.env.STS_LOG_LEVEL || 'info' });

/**
 * A seeded generator.
 *
 * @param seed - an integer
 * @returns { program(), int(n) }
 */
function generator(seed) {
  log.debug("Entering generator().");
  let state = (seed >>> 0) || 1;
  // A hot path: next(), int(), pick(), intTerm(), constTerm(), intExpr(),
  // strExpr() and anyExpr() run hundreds of times for every program, so
  // they carry no Entering/Leaving pair, which would drown the log.
  // program() does.
  function next() {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    return state;
  }
  function int(n) {
    return next() % n;
  }
  function pick(list) {
    return list[int(list.length)];
  }
  const STRINGS = ['"a"', '"ab"', '"b"', '"abc"', '"read"', '"write"',
                   '"x:y"', '""'];
  const DATES = ['2020-01-01T00:00:00Z', '2030-06-15T12:00:00Z',
                 '2025-12-31T23:59:59Z'];
  function intTerm() {
    return pick(['0', '1', '2', '3', '5', '-1', '7']);
  }
  function constTerm() {
    switch (int(4)) {
    case 0:
      return intTerm();
    case 1:
      return pick(STRINGS);
    case 2:
      return pick(DATES);
    default:
      return pick(['true', 'false']);
    }
  }
  // An expression over the integer $a and the string $s, both bound.
  function intExpr() {
    const lhs = pick(['$a', '$a + 1', '$a * 2', '$a - 3', '$a / 2',
                      '$a & 3', '$a | 1', '$a ^ 2']);
    const op = pick(['<', '<=', '>', '>=', '==', '!=', '===', '!==']);
    return lhs + ' ' + op + ' ' + intTerm();
  }
  function strExpr() {
    return pick([
      '$s.starts_with(' + pick(STRINGS) + ')',
      '$s.ends_with(' + pick(STRINGS) + ')',
      '$s.contains(' + pick(STRINGS) + ')',
      '$s.length() ' + pick(['<', '>', '==']) + ' ' + int(4),
      '$s.matches("' + pick(['^a', 'b$', 'a.c', '[ab]+', 'x|y', 'a{2}',
                             '^$']) + '")',
      '{"a", "b", "read"}.contains($s)',
      '$s == ' + pick(STRINGS),
      '$s + "z" == "az"'
    ]);
  }
  function anyExpr() {
    switch (int(6)) {
    case 0:
      return intExpr();
    case 1:
      return strExpr();
    case 2:
      return '(' + intExpr() + ') && (' + strExpr() + ')';
    case 3:
      return '(' + intExpr() + ') || !(' + strExpr() + ')';
    case 4:
      return '{1, 2, 3}.' + pick(['any', 'all']) + '($p -> $p ' +
             pick(['<', '>', '==']) + ' $a)';
    default:
      return '[1, 2, 3].contains($a)';
    }
  }
  function program() {
    log.debug("Entering program().");
    const lines = [];
    const nfacts = 1 + int(6);
    for (let i = 0; i < nfacts; i++) {
      lines.push('num(' + intTerm() + ');');
      lines.push('str(' + pick(STRINGS) + ');');
      lines.push('pair(' + intTerm() + ', ' + pick(STRINGS) + ');');
      if (int(3) === 0) {
        lines.push('when(' + pick(DATES) + ');');
      }
      if (int(4) === 0) {
        lines.push('any(' + constTerm() + ');');
      }
    }
    if (int(2)) {
      lines.push('derived($a, $s) <- num($a), str($s), ' + anyExpr() + ';');
    }
    if (int(2)) {
      lines.push('big($a) <- pair($a, $s), ' + intExpr() + ';');
    }
    const authority = lines.slice();
    if (int(2)) {
      authority.push('check if num($a), str($s), ' + anyExpr() + ';');
    }
    if (int(3) === 0) {
      authority.push('check all num($a), ' + intExpr() + ';');
    }
    const block = [];
    if (int(2)) {
      block.push(pick(['check', 'reject']) + ' if pair($a, $s), ' +
                 anyExpr() + ';');
    }
    if (int(3) === 0) {
      block.push('check if time($t), $t < ' + pick(DATES) + ';');
    }
    if (int(3) === 0) {
      block.push('local(1); check if local($x), num($a), $x == $a;');
    }
    const authorizer = ['time(' + pick(DATES) + ');',
                        'operation(' + pick(STRINGS) + ');'];
    if (int(2)) {
      authorizer.push('check if operation($s), ' + strExpr() + ';');
    }
    if (int(3) === 0) {
      authorizer.push('deny if big($a), $a > 3;');
    }
    authorizer.push(pick(['allow if true;', 'allow if derived($a, $s);',
                          'allow if num($a), ' + intExpr() + ';']));
    const queries = ['data($a) <- num($a)', 'data($a, $s) <- pair($a, $s)',
                     'data($a, $s) <- derived($a, $s)',
                     'data($d) <- when($d)', 'data($x) <- local($x)'];
    log.debug("Leaving program().");
    return {
      authority: authority.join('\n'),
      block: block.join('\n'),
      authorizer: authorizer.join('\n'),
      queries: queries
    };
  }
  log.debug("Leaving generator().");
  return { program: program, int: int };
}

module.exports = { generator: generator };
