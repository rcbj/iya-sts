// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/pattern_time.js
//
// ---------------------------------------------------------------------------
// `common/pattern_safety.js`: a match against a regular expression somebody
// wrote runs for a bounded time, in a policy, a federation relationship and
// an access type's schema.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'pattern_time',
  level: process.env.LOG_LEVEL || 'info' });
const PatternSafety = require('../common/pattern_safety');

// A MATCH IS STOPPED, whatever its pattern looks like.
async function checkTime(t) {
  log.debug("Entering checkTime().");
  const a = 'a'.repeat(1024);
  const turn = function () {
    return new Promise(setImmediate);
  };
  const slowOnes = [['a*aa*aa*aa*b', a], ['.*a.*a.*a.*a.*b', a],
   ['\\w+_\\w+_\\w+_\\w+!', 'a_'.repeat(512)], ['a?'.repeat(30) + 'b', a],
   ['a{0,16}'.repeat(12) + 'b', a],
   ['[\u03b1-\u03c9]*'.repeat(4) + 'b', '\u03b1'.repeat(1024)],
   ['[^x]*[^y]*[^z]*!', a], ['(a|b|ab)'.repeat(40) + 'c', 'ab'.repeat(40)]];
  for (const one of slowOnes) {
    for (const source of ['^(?:' + one[0] + ')$', one[0]]) {
      await turn();
      const started = Date.now();
      const got = PatternSafety.matches(new RegExp(source, 'u'), one[1]);
      const took = Date.now() - started;
      t.check(got !== true && took < 2000, '"' + source.slice(0, 40) +
              '" is answered or stopped soon', got + ' in ' + took + ' ms');
    }
  }
  await turn();
  t.equal(PatternSafety.matches(/^(?:a*aa*aa*aa*b)$/, 'a'.repeat(4096)), null,
          'a stopped match is neither answer');
  [[/^(?:\s*(.+)\s*)$/, '  x  ', true], [/^(?:[a-z]+)$/i, 'ABC', true],
   [/^(?:a|b)$/, 'c', false], [/b+/, 'abbb', true],
   [/^(?:.*x.*y.*z)$/, 'x'.repeat(300) + 'yz', true],
   [/^(?:.*x.*y.*z)$/, 'x'.repeat(300) + 'y', false]].forEach(function (one) {
    t.equal(PatternSafety.matches(one[0], one[1]), one[2],
            '' + one[0] + ' answers as the engine does');
  });
  await turn();
  const counted = Date.now();
  t.check(PatternSafety.matches(/[a-z]{5000}1/, 'a'.repeat(90000)) === null &&
          Date.now() - counted < 2000,
          'a counted repetition is work too, and is stopped',
          (Date.now() - counted) + ' ms');
  const deep = '('.repeat(3000) + 'a' + ')'.repeat(3000);
  t.equal(PatternSafety.matches(new RegExp(deep), 'a'), true,
          'a pattern nested three thousand deep is estimated');
  // A pattern's own length is work too.
  const long = new RegExp('^(?:a*' + ('(?=' + 'a'.repeat(1000) + ')')
    .repeat(100) + 'x)$');
  await turn();
  const longAt = Date.now();
  t.check(PatternSafety.matches(long, 'a'.repeat(4096)) !== true &&
          Date.now() - longAt < 2000, 'a very long pattern is timed',
          (Date.now() - longAt) + ' ms');
  // Many values in one decision share a bound, and the next has its own.
  await turn();
  const many = Date.now();
  const answers = [];
  for (let n = 0; n < 50; n += 1) {
    answers.push(PatternSafety.matches(/^(?:[a-z]*[a-z]*[a-z]*1)$/,
                                       'a'.repeat(600)));
  }
  t.check(answers.every(function (one) {
    return one !== true;
  }) && answers[49] === null && Date.now() - many < 3000,
          'fifty slow matches of one turn are stopped together',
          (Date.now() - many) + ' ms');
  t.equal(PatternSafety.matches(/^[a-z]+$/, 'abc'), true,
          '... an ordinary one is still answered');
  await turn();
  t.equal(PatternSafety.matches(/^(?:.*x.*y.*z)$/, 'x'.repeat(300) + 'yz'),
          true, '... and so is a timed one of the next turn');
  await turn();
  // A repetition that can only stop at one character is no choice, and one
  // that merely looks so still is.
  t.equal(PatternSafety.estimate('^[^,]*,[^,]*,[^,]*,[^,]*,').power, 1,
          'a repetition up to a character it leaves out adds no choice');
  ['^[^,]*,?[^,]*,?[^,]*,?[^,]*x', '^[^a]*,[^a]*,[^a]*,[^a]*x',
   '^[^\\p{L},]*,[^\\p{L},]*,[^\\p{L},]*,x'].forEach(function (source) {
    t.check(PatternSafety.estimate(source).power >= 3,
            '... and "' + source + '" is still counted');
  });
  // A long list of ordinary values is answered, whatever its pattern's worst.
  for (const source of ['uid=[^,]+,ou=[^,]+,dc=[^,]+,dc=[^,]+',
                        '\\s*(.+)\\s*', 'cn=.*admin.*,ou=.*']) {
    const ordinary = new RegExp('^(?:' + source + ')$');
    let wrong = 0;
    for (let n = 0; n < 5000; n += 1) {
      const value = 'uid=person' + n + ',ou=people,dc=example,dc=com';
      wrong += PatternSafety.matches(ordinary, value) ===
        ordinary.test(value) ? 0 : 1;
    }
    t.equal(wrong, 0, 'five thousand values against "' + source + '"');
    await turn();
  }
  // Many quick matches of a long pattern share the bound too.
  const lookaheads = new RegExp('^(?:.*' + '(?=[^,]*,)'.repeat(90) + 'x)$');
  const lookAt = Date.now();
  for (let n = 0; n < 20000; n += 1) {
    PatternSafety.matches(lookaheads, 'a'.repeat(90) + ',' + n);
  }
  t.check(Date.now() - lookAt < 3000,
          'quick matches of a long pattern are bounded together',
          (Date.now() - lookAt) + ' ms');
  await turn();
  // Ajv, as an access type's and an agent's schemas are compiled.
  const Ajv = require('ajv/dist/2020');
  const stopped = [];
  const ajv = new Ajv({ strict: false, code: { regExp:
    PatternSafety.ajvRegExp(function (source) {
      stopped.push(source);
    }) } });
  const slow = PatternSafety.refusing(
    ajv.compile({ type: 'string', pattern: 'a*aa*aa*aa*b' }));
  const not = PatternSafety.refusing(
    ajv.compile({ not: { pattern: 'a*aa*aa*aa*b' } }));
  const quick = ajv.compile({ type: 'object', properties: {
    x: { type: 'string', pattern: '^[a-z]+$' },
    y: { type: 'string', pattern: '^[0-9]+$' } } });
  t.check(slow(a) === false && stopped.length === 1,
          'a schema\'s pattern that is stopped refuses the value');
  t.check(slow.errors.length === 1 && not(a) === false &&
          not('aaab') === false &&
          not('c') === true && not.errors === null,
          '... under `not` as well');
  t.check(quick({ x: 'ab', y: '12' }) && !quick({ x: 'ab', y: 'cd' }) &&
          !quick({ x: '12', y: '12' }),
          '... and each other pattern of a schema is its own');
  const lines = [];
  const once = PatternSafety.onceEach(function (line) {
    lines.push(line);
  });
  once('a*b');
  once('a*b');
  once('b*c');
  t.equal(lines.length, 2, 'a stopped pattern is logged once');
  // The callers.
  const functions = require('../xacml/xacml_functions');
  const model = require('../xacml/xacml_model');
  const match = functions.lookup('urn:oasis:names:tc:xacml:1.0:function:' +
                                 'string-regexp-match');
  let status = '';
  try {
    match.apply(['a*aa*aa*aa*b', 'a'.repeat(4096)]);
  } catch (e) {
    log.debug("Caught in checkTime(): " + ((e && e.message) || e));
    status = e && e.xacmlStatus;
  }
  t.equal(status, model.STATUS.PROCESSING_ERROR,
          'a policy\'s match that is stopped is Indeterminate');
  await turn();
  t.check(match.apply(['\\s*(.+)\\s*', ' x ']).values[0] === true,
          '... and an ordinary one is evaluated');
  const federation = require('../federation/federation');
  t.check(federation.subjectPatternMatches('.*.*.*.*.*x', a) === false &&
          federation.subjectPatternMatches('uid=[^,]+,.*', 'uid=a,b') === true,
          'a federation relationship\'s subject pattern likewise');
  log.debug("Leaving checkTime().");
}

module.exports = {
  name: 'pattern_time',
  describe: 'a match against a regular expression somebody wrote runs for a ' +
    'bounded time',
  run: async function (t) {
    log.debug("Entering run().");
    await checkTime(t);
    log.debug("Leaving run().");
  }
};
