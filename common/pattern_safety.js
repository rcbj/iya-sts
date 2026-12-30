// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pattern_safety.js
//
// ---------------------------------------------------------------------------
// A REGULAR EXPRESSION SOMEBODY ELSE WROTE, BOUNDED (#2220, ASVS 5.0.0
// 1.3.12).
//
// JavaScript's engine backtracks, so there are two bounds. ONE IS ON HOW LONG
// A MATCH RUNS (`matches()`, 2026-12-29): the most work the pattern could do
// on a value of that length is estimated, and where it is more than
// `WORK_MAX` steps the match runs under `node:vm`'s timeout, which stops the
// engine while it backtracks. That costs about a millisecond a call, so it
// is not asked of the ordinary pattern. THE OTHER IS ON WHAT MAY BE WRITTEN
// (`problem()`), and refuses the shapes that are never worth running: at most
// a caller's number of characters, no backreference, and no quantifier on a
// group that itself contains one or is an alternation — `(a+)+`, `(a|aa)*`,
// the shapes that make a backtracking engine take exponential time. A caller
// also cuts the value tested off at a length of its own (`INPUT_MAX` is the
// usual one).
//
// **WRITTEN ONCE, FOR FEDERATION** (`fedSubjectPattern`, #2220 moved it
// here). Its callers now: federation's subject pattern, XACML's six
// `*-regexp-match` functions (a policy's pattern, at the save and at the
// evaluation), SPIFFE's http_challenge DNS patterns and sigstore identities
// (at the setting's write), and an RFC 9396 access type's JSON Schema
// `pattern`s (at the definition's write). Each keeps its own anchoring and
// its own dialect; this file reads the SOURCE TEXT only.
//
// **IT ERRS TOWARDS REFUSING**: `([a-z]+)?` is refused too, and `[a-z]+`
// does the same job without the group. Adjacent quantified dots (`.*.*`,
// `.*.*.*x`, `(.*).*`) are refused: nothing but grouping between them is
// the polynomial shape. A quantified dot bounded by a literal stays —
// `.*a.*`, `J.* K.* Hibbert` (OASIS XACML IIC057), and
// `^https://[^/]+\.example\.com/.*$`. Every caller also caps the value it
// matches. **No shape is added to that list for being slow**: ordinary
// patterns (`\s*(.+)\s*`) have the shape of slow ones, and a stored policy
// must go on being evaluated. The time bound is the answer to those.
//
// JAVASCRIPT RATHER THAN TYPESCRIPT, deliberately: `common/config.js` checks
// a setting's patterns with it, and `config.js` is loaded on the host by
// tools that run no compiler (`env/generate_defaults.js`, `error_codes.js
// --docs`), where a `.ts` does not resolve.
//
// A static utility class (rcbj's rule on #50): no dependencies but node's own
// `vm`, no state but a bounded cache of estimates and the time spent in this
// turn, and no Entering/Leaving pair in any function — `nestedQuantifier()`
// runs at every XACML regexp-match evaluation, and a pair per call would
// drown the log. That is the hot-path exception the code style allows, stated
// here as it requires.
// ---------------------------------------------------------------------------

const vm = require('vm');

// The most steps a match may be estimated to take before it is timed: usually
// well under a millisecond of the engine's work, and some fifty for the worst
// pattern of a thousand characters.
const WORK_MAX = 1000000;
// Up to this many, times the pattern's length, it is not counted towards
// TURN_MS either: what one step costs grows with the pattern.
const WORK_FREE = 100000;
// How long a timed match may run, and all counted ones together in one turn of
// the event loop: a decision and a validation are each made in one, and may
// match as many values as a caller sent. Only the matching counts, so a long
// list of ordinary values is not stopped; what setting the timer costs, about
// a fifth of a millisecond a match, has a bound of its own. Requests whose
// promises settle in one drain of the queue share a turn.
const MATCH_MS = 250;
const TURN_MS = 1000;
const TURN_WALL_MS = 5000;
// A pattern longer than this is always timed: its own length is work, which
// the estimate leaves out.
const UNTIMED_PATTERN_MAX = 1024;
// What `ajvRegExp()` throws and `refusing()` catches.
const STOPPED = 'the match took too long and was stopped';
// The characters `estimate()` reads as the end of a negated class.
const UNTIL = ',;:/=@#&<>%!~ ';
// Estimates kept, and the longest pattern one is kept for.
const ESTIMATES = 1000;
const ESTIMATE_PATTERN_MAX = 2048;

// pattern source -> its estimate. Bounded at the insert, oldest out first.
const estimates = new Map();

// The one context timed matches run in, made at the first of them. What it
// runs is `measured()` below: the timer stops that as well.
let timed = null;

// This turn's matching time and the time it took with its timers, both
// forgotten when the turn ends.
const turn = { spent: 0, wall: 0, open: false };

// The match a timed run makes, and what it took.
const job = { expression: null, text: '', took: 0 };

function measured() {
  const started = performance.now();
  const answer = job.expression.test(job.text);
  job.took = performance.now() - started;
  return answer;
}

/**
 * The checks a regular expression an administrator, a policy author or a
 * caller wrote is held to before this service compiles it.
 *
 * A static utility class; it holds no state and takes no dependencies.
 */
class PatternSafety {
  /**
   * The longest pattern accepted when a caller names no length of its own.
   */
  static get PATTERN_MAX() {
    return 256;
  }

  /**
   * The longest value a caller matches when it names no length of its own.
   */
  static get INPUT_MAX() {
    return 1024;
  }

  /**
   * Says whether a group that holds a quantifier or an alternation (at any
   * depth) is itself followed by a quantifier.
   *
   * A scan rather than a regex over the pattern, because the groups nest and
   * a regex cannot count them. Escapes and character classes are stepped
   * over: `[+]` is a plus sign, not a quantifier.
   *
   * @param {unknown} text - the pattern's source text
   * @returns true for the exponential shape
   */
  static nestedQuantifier(text) {
    const pattern = String(text == null ? '' : text);
    /** @type {{ risky: boolean }[]} */
    const stack = [];
    let i = 0;
    let found = false;
    const quantifierAt = function (at, withOptional) {
      const c = pattern.charAt(at);
      return c === '+' || c === '*' || c === '{' ||
        (withOptional && c === '?');
    };
    while (i < pattern.length && !found) {
      const c = pattern.charAt(i);
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '[') {
        let j = i + 1;
        while (j < pattern.length && pattern.charAt(j) !== ']') {
          j += pattern.charAt(j) === '\\' ? 2 : 1;
        }
        i = j + 1;
        if (quantifierAt(i, false) && stack.length) {
          stack[stack.length - 1].risky = true;
        }
        continue;
      }
      if (c === '(') {
        stack.push({ risky: false });
        i += 1;
        continue;
      }
      if (c === ')') {
        const group = stack.pop() || { risky: false };
        i += 1;
        const quantified = quantifierAt(i, true);
        if (group.risky && quantified) {
          found = true;
        }
        if (stack.length && (group.risky || quantifierAt(i, false))) {
          stack[stack.length - 1].risky = true;
        }
        continue;
      }
      if (stack.length && (c === '|' || quantifierAt(i, false) ||
                           (c === '?' && i > 0 &&
                            pattern.charAt(i - 1) !== '('))) {
        stack[stack.length - 1].risky = true;
      }
      i += 1;
    }
    return found;
  }

  /**
   * Says whether two quantified dots sit with nothing but grouping between
   * them. `.*.*` and `(.*).*` are that shape; `.*a.*` and `J.* K.* Hibbert`
   * are not, because a literal separates each pair. A dot inside a class
   * or an escaped dot is not a quantified dot.
   *
   * @param {unknown} text - the pattern's source text
   * @returns true for the polynomial shape
   */
  static adjacentQuantifiedDots(text) {
    const pattern = String(text == null ? '' : text);
    let i = 0;
    let previousEnd = -1;
    let found = false;
    const groupingOnly = function (gap) {
      let at = 0;
      while (at < gap.length) {
        if (gap.substr(at, 3) === '(?:') {
          at += 3;
          continue;
        }
        const ch = gap.charAt(at);
        if (ch === '(' || ch === ')' || ch === '|' || ch === '^' ||
            ch === '$') {
          at += 1;
          continue;
        }
        return false;
      }
      return true;
    };
    while (i < pattern.length && !found) {
      const c = pattern.charAt(i);
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '[') {
        let j = i + 1;
        if (pattern.charAt(j) === '^') {
          j += 1;
        }
        if (pattern.charAt(j) === ']') {
          j += 1;
        }
        while (j < pattern.length && pattern.charAt(j) !== ']') {
          j += pattern.charAt(j) === '\\' ? 2 : 1;
        }
        i = j + 1;
        continue;
      }
      const next = pattern.charAt(i + 1);
      if (c === '.' &&
          (next === '*' || next === '+' || next === '?' || next === '{')) {
        let end = i + 2;
        if (next === '{') {
          const close = pattern.indexOf('}', i + 1);
          end = close < 0 ? pattern.length : close + 1;
        }
        if (pattern.charAt(end) === '?') {
          end += 1;
        }
        if (previousEnd >= 0 &&
            groupingOnly(pattern.slice(previousEnd, i))) {
          found = true;
        }
        previousEnd = end;
        i = end;
        continue;
      }
      i += 1;
    }
    return found;
  }

  /**
   * Says why a pattern may not be compiled here: too long, a backreference,
   * a quantified group that is itself quantified or an alternation, or
   * quantified dots with nothing but grouping between them.
   * Whether it COMPILES is the caller's question, since each caller has a
   * dialect (an anchoring, XML Schema's `\i`, JSON Schema's `u` flag).
   *
   * @param {unknown} text - the pattern
   * @param {number} [maxLength] - the longest pattern accepted;
   *   `PATTERN_MAX` when omitted
   * @returns the problem as a sentence, or '' when it is usable or empty
   */
  static problem(text, maxLength) {
    const pattern = String(text == null ? '' : text);
    const max = typeof maxLength === 'number' && maxLength > 0
      ? maxLength : PatternSafety.PATTERN_MAX;
    if (!pattern) {
      return '';
    }
    if (pattern.length > max) {
      return 'it is ' + pattern.length + ' characters long, and at most ' +
             max + ' are accepted';
    }
    if (/\\[1-9]|\\k</.test(pattern)) {
      return 'it uses a backreference, which a pattern here may not';
    }
    if (PatternSafety.nestedQuantifier(pattern)) {
      return 'it applies a quantifier to a group that is itself quantified ' +
             'or an alternation, the shape that makes a match take ' +
             'exponential time; write the repetition once';
    }
    if (PatternSafety.adjacentQuantifiedDots(pattern)) {
      return 'it repeats a quantified dot with nothing but grouping ' +
             'between the dots, which takes polynomial time; keep each ' +
             'quantified dot bounded by a literal';
    }
    return '';
  }

  /**
   * Estimates the choices a backtracking match of a pattern has, as `fixed`
   * times the value's length to the power `power`; `power` is Infinity where
   * a repeated group itself has choices.
   *
   * @param {string} source - a compiled expression's source
   * @returns {{fixed: number, power: number}} the estimate
   */
  static estimate(source) {
    const known = estimates.get(source);
    if (known) {
      return known;
    }
    // One frame per open group: what its earlier branches add up to, this
    // branch's product, and the last atom, which a quantifier may repeat.
    // Its own stack, since a pattern may nest deeper than the engine's.
    // `steps` is what a counted repetition adds to each try, `x{5000}`.
    const one = { fixed: 1, power: 0, steps: 0, linear: false };
    const times = function (a, b) {
      return { fixed: a.fixed * b.fixed, power: a.power + b.power,
               steps: a.steps + b.steps, linear: a.linear || b.linear };
    };
    const plus = function (a, b) {
      return { fixed: a.fixed + b.fixed, power: Math.max(a.power, b.power),
               steps: a.steps + b.steps, linear: a.linear || b.linear };
    };
    // The class just read, where it is one a repetition can run through only
    // up to a character it leaves out: `[^,]*,` has one length that matches,
    // so it adds a walk over the value and no choice to what follows. Only an
    // unescaped class and a plain character are read this way.
    let negated = '';
    const endsAt = function (at) {
      return negated && UNTIL.indexOf(source[at]) >= 0 &&
        negated.indexOf(source[at]) > 0 &&
        '*+?{'.indexOf(source[at + 1] || 'x') < 0;
    };
    const stack = [];
    let frame = { sum: null, product: one, atom: one };
    const flush = function () {
      frame.product = times(frame.product, frame.atom);
      frame.atom = one;
    };
    let topBranch = false;
    let i = 0;
    while (i < source.length) {
      const c = source[i];
      const braces = c === '{'
        ? /^\{(\d+)(,(\d*))?\}/.exec(source.slice(i, i + 40)) : null;
      const quantifier = c === '*' || c === '+' || c === '?' || !!braces;
      if (!quantifier) {
        negated = '';
      }
      if (c === '\\') {
        flush();
        i += 2;
      } else if (c === '[') {
        flush();
        const from = i;
        i++;
        while (i < source.length && source[i] !== ']') {
          i += source[i] === '\\' ? 2 : 1;
        }
        i++;
        const text = source.slice(from, i);
        negated = text[1] === '^' && text.indexOf('\\') < 0 ? text : '';
      } else if (c === '(') {
        flush();
        stack.push(frame);
        frame = { sum: null, product: one, atom: one };
        const opening = /^\((\?(:|=|!|<=|<!|<[^>]*>))?/
          .exec(source.slice(i, i + 80));
        i += opening ? opening[0].length : 1;
      } else if (c === ')' && stack.length) {
        flush();
        const inner = frame.sum ? plus(frame.sum, frame.product)
                                : frame.product;
        frame = stack.pop();
        frame.atom = inner;
        i++;
      } else if (c === '|') {
        flush();
        frame.sum = frame.sum ? plus(frame.sum, frame.product)
                              : frame.product;
        frame.product = one;
        topBranch = topBranch || !stack.length;
        i++;
      } else if (quantifier) {
        const least = braces ? Number(braces[1]) : (c === '+' ? 1 : 0);
        const most = braces
          ? (braces[2] === undefined ? least
            : (braces[3] ? Number(braces[3]) : Infinity))
          : (c === '?' ? 1 : Infinity);
        const inner = frame.atom;
        const steps = inner.steps * Math.max(1, least) +
          (least > 1 ? least : 0);
        i += braces ? braces[0].length : 1;
        // Lazy: the same choices in another order.
        if (source[i] === '?') {
          i++;
        }
        if (most > 1 && (inner.fixed > 1 || inner.power > 0 ||
                         inner.linear)) {
          frame.atom = { fixed: 1, power: Infinity, steps: steps,
                         linear: true };
        } else if (most === Infinity && endsAt(i)) {
          frame.atom = { fixed: 1, power: 0, steps: steps, linear: true };
        } else if (most === Infinity) {
          frame.atom = { fixed: 1, power: 1, steps: steps, linear: false };
        } else {
          frame.atom = { fixed: inner.fixed + most - least,
                         power: inner.power, steps: steps,
                         linear: inner.linear };
        }
        negated = '';
      } else {
        flush();
        i++;
      }
    }
    flush();
    const whole = frame.sum ? plus(frame.sum, frame.product) : frame.product;
    // A pattern not held to the start is tried at every one.
    const out = { fixed: whole.fixed * (1 + whole.steps),
                  power: whole.power + (whole.linear ? 1 : 0) +
                    (source[0] === '^' && !topBranch ? 0 : 1) };
    if (source.length <= ESTIMATE_PATTERN_MAX) {
      if (estimates.size >= ESTIMATES) {
        estimates.delete(estimates.keys().next().value);
      }
      estimates.set(source, out);
    }
    return out;
  }

  /**
   * Matches a value against an expression somebody else wrote, for at most
   * MATCH_MS, and TURN_MS for every such match of one turn. The expression
   * keeps the caller's anchoring and flags, and has no `g` or `y`.
   *
   * @param {RegExp} expression - the compiled expression
   * @param {string} value - the value
   * @returns {boolean|null} whether it matches, or null when the match was
   *   stopped, which no caller may read as either answer
   */
  static matches(expression, value) {
    const text = String(value);
    const work = PatternSafety.estimate(expression.source);
    const steps = expression.source.length <= UNTIMED_PATTERN_MAX
      ? work.fixed * Math.pow(text.length + 1, work.power) : Infinity;
    if (steps * expression.source.length <= WORK_FREE) {
      return expression.test(text);
    }
    if (turn.spent >= TURN_MS || turn.wall >= TURN_WALL_MS) {
      return null;
    }
    if (!turn.open) {
      turn.open = true;
      process.nextTick(function () {
        turn.open = false;
        turn.spent = 0;
        turn.wall = 0;
      });
    }
    const started = performance.now();
    job.expression = expression;
    job.text = text;
    job.took = 0;
    // An Infinity times nothing (NaN) is not `<=`, so it is timed.
    const untimed = steps <= WORK_MAX;
    let done = false;
    try {
      let answer;
      if (untimed) {
        answer = measured();
      } else {
        if (!timed) {
          timed = { context: vm.createContext({ measured: measured }),
                    script: new vm.Script('measured()') };
        }
        answer = timed.script.runInContext(timed.context, { timeout:
          Math.ceil(Math.min(MATCH_MS, TURN_MS - turn.spent)) });
      }
      done = true;
      return answer;
    } catch (e) {
      if (e && e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {
        return null;
      }
      throw e;
    } finally {
      const wall = performance.now() - started;
      turn.wall += wall;
      turn.spent += done ? job.took : wall;
      job.expression = null;
      job.text = '';
    }
  }

  /**
   * Makes Ajv's `code.regExp`, so a schema's `pattern` is matched by
   * `matches()`. A stopped match throws: under `not` a schema would take "does
   * not match" for conforming. `refusing()` makes that a refusal.
   *
   * @param {(source: string) => void} stopped - told of a stopped match
   * @returns {any} the factory Ajv takes
   */
  static ajvRegExp(stopped) {
    const make = function (pattern, flags) {
      const expression = new RegExp(pattern, flags);
      return {
        test: function (value) {
          const answer = PatternSafety.matches(expression, value);
          if (answer === null) {
            stopped(expression.source);
            throw new Error(STOPPED);
          }
          return answer;
        },
        // Ajv keeps one of each pattern under this.
        toString: function () {
          return expression.toString();
        }
      };
    };
    // Read only when Ajv writes a validator out as source, which none is.
    make.code = 'new RegExp';
    return make;
  }

  /**
   * Wraps a validator Ajv compiled with `ajvRegExp()`, so a value whose match
   * was stopped does not conform.
   *
   * @param {any} validate - the compiled validator
   * @returns {any} a function of the same shape, with its `errors`
   */
  static refusing(validate) {
    const out = function (value) {
      try {
        const conforms = validate(value);
        out.errors = validate.errors;
        return conforms;
      } catch (e) {
        if (!e || e.message !== STOPPED) {
          throw e;
        }
        out.errors = [{ instancePath: '', keyword: 'pattern', params: {},
                        message: STOPPED }];
        return false;
      }
    };
    /** @type {any} */
    out.errors = null;
    return out;
  }

  /**
   * Makes the line a stopped match logs, at most once for each pattern.
   *
   * @param {(line: string) => void} write - writes the line
   * @returns {(source: string) => void} told of each stopped match
   */
  static onceEach(write) {
    const said = new Set();
    return function (source) {
      const key = String(source).slice(0, 200);
      if (said.has(key) || said.size >= ESTIMATES) {
        return;
      }
      said.add(key);
      write('matching the regular expression "' + key.slice(0, 80) + '" was ' +
            'stopped, which is never taken as a match: it ran for ' +
            MATCH_MS + ' ms, or others in the same decision had used the ' +
            'time they share. Write the slow one so its repetitions cannot ' +
            'take the same characters.');
    };
  }
}

module.exports = PatternSafety;
