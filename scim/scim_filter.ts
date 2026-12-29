// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: scim_filter.ts
//
// ---------------------------------------------------------------------------
// A SCIM FILTER scimmy WOULD ANSWER WRONGLY, WRITTEN SO THAT IT DOES NOT
// (2026-12-22).
//
// scimmy 1.3.5 reads a filter of plain conditions joined by `and` and `or`
// correctly, and gets three uses of parentheses wrong:
//
//   * `A and B and (C or D)` is read as `(A or B) and (C or D)`, so it
//     returns resources that fail A;
//   * `not (A or B)` is read as `not A or not B`, and `not (A and B)` as
//     `not A and not B`: De Morgan's laws with the operator left alone;
//   * a group inside a group is a syntax error;
//   * and a value filter with an `or` in it (`emails[A or B]`) is made a
//     group of its own, so beside two other conditions it is the first case.
//
// A client that acts on the answer acts on the wrong people. The library is
// not ours to change, so what reaches it is: a filter with a group is parsed
// here by RFC 7644 section 3.4.2.2's grammar and written out again as the
// same condition with no group in it — `A and B and C or A and B and D`. A
// value filter's inside (`emails[...]`) is treated the same way. A filter
// with neither is handed on untouched, byte for byte.
//
// Writing a filter out can multiply it, so the result is bounded
// (SCIM_FILTER_TERMS_MAX), and what cannot be written out is REFUSED rather
// than answered approximately: `not` before a value filter, which scimmy has
// no form for, and two value filters on one attribute that must both hold,
// which it asks of the SAME value (`emails[A] and emails[B]` is a person
// with an address A and an address B, and not one address that is both).
//
// A leaf: it requires the logger and its own properties, so its place in the
// require order does not matter.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import ScimProperties = require('./properties');

const { log } = helpers;

// One condition as it was written, and whether `not` stands before it.
interface Condition { text: string; negated: boolean }
// Alternatives, each a list of conditions that must all hold.
type Alternatives = Condition[][];

/**
 * Rewrites a SCIM filter with grouped conditions as one without, for
 * scimmy's parser. Static: it holds nothing.
 */
class ScimFilter {
  // The filter being read, and where in it.
  private at = 0;

  private constructor(private readonly text: string,
                      private readonly depth: number) {
    log.debug("Entering ScimFilter.constructor().");
    log.debug("Leaving ScimFilter.constructor().");
  }

  /**
   * Writes a filter so that scimmy evaluates what it says.
   *
   * @param text - the filter as the client sent it
   * @returns `text` to give scimmy, or `problem` when the filter is refused
   */
  static forScimmy(text: string): { text: string; problem: string } {
    log.debug("Entering ScimFilter.forScimmy().");
    if (!ScimFilter.grouped(text)) {
      log.debug("Leaving ScimFilter.forScimmy(). No group.");
      return { text: text, problem: '' };
    }
    try {
      const out = ScimFilter.write(ScimFilter.read(text, 0));
      log.debug("Leaving ScimFilter.forScimmy(). Rewritten.");
      return { text: out, problem: '' };
    } catch (e) {
      log.debug("Caught in ScimFilter.forScimmy(): " +
                ((e && e.message) || e));
      log.debug("Leaving ScimFilter.forScimmy(). Refused.");
      return { text: '', problem: String((e && e.message) || e) };
    }
  }

  /**
   * Does a text group conditions with parentheses, or put `not` before a
   * value filter, outside its quoted strings?
   *
   * @param text - the filter or the PATCH path
   * @returns whether it does
   */
  static parenthesised(text: string): boolean {
    log.debug("Entering ScimFilter.parenthesised().");
    const bare = ScimFilter.bare(text);
    log.debug("Leaving ScimFilter.parenthesised().");
    return /[()]/.test(bare) || /\bnot\s+[^\s[]+\[/i.test(bare);
  }

  // Is there anything for this class to do: the above, an `or` inside a
  // value filter, or more than one value filter?
  private static grouped(text: string): boolean {
    log.debug("Entering ScimFilter.grouped().");
    log.debug("Leaving ScimFilter.grouped().");
    return ScimFilter.parenthesised(text) ||
           /\[[^\]]*\sor\s|\[.*\[/is.test(ScimFilter.bare(text));
  }

  // The text with every quoted string emptied.
  private static bare(text: string): string {
    log.debug("Entering ScimFilter.bare().");
    log.debug("Leaving ScimFilter.bare().");
    return text.replace(/"(?:[^"\\]|\\[^])*"/g, '""');
  }

  private static read(text: string, depth: number): Alternatives {
    log.debug("Entering ScimFilter.read().");
    // Every group costs two characters of a bounded text; this bounds the
    // recursion as well.
    if (depth > ScimProperties.SCIM_FILTER_DEPTH_MAX) {
      log.debug("Leaving ScimFilter.read(). Too deep.");
      // error-code: none — turned into STS-SCIM-0094 by the caller
      throw new Error('its groups are nested more than ' +
                      ScimProperties.SCIM_FILTER_DEPTH_MAX + ' deep');
    }
    const reader = new ScimFilter(text, depth);
    const out = reader.any();
    reader.space();
    if (reader.at < text.length) {
      log.debug("Leaving ScimFilter.read(). Something left.");
      // error-code: none — turned into STS-SCIM-0094 by the caller
      throw new Error('there is a ")" with no "(" in it');
    }
    log.debug("Leaving ScimFilter.read().");
    return out;
  }

  private static write(alternatives: Alternatives): string {
    log.debug("Entering ScimFilter.write().");
    log.debug("Leaving ScimFilter.write().");
    return alternatives.map(function (all) {
      const asked = new Set<string>();
      all.forEach(function (one) {
        const bracket = ScimFilter.bare(one.text).indexOf('[');
        const name = one.text.slice(0, bracket).trim().toLowerCase();
        if (bracket >= 0 && asked.has(name)) {
          // error-code: none — turned into STS-SCIM-0094 by the caller
          throw new Error('two value filters on "' + name + '" must both ' +
                          'hold, which this service cannot evaluate');
        }
        if (bracket >= 0) {
          asked.add(name);
        }
      });
      return all.map(function (one) {
        return (one.negated ? 'not ' : '') + one.text;
      }).join(' and ');
    }).join(' or ');
  }

  private space(): void {
    log.debug("Entering ScimFilter.space().");
    while (/\s/.test(this.text.charAt(this.at))) {
      this.at++;
    }
    log.debug("Leaving ScimFilter.space().");
  }

  // Takes a keyword when it stands here as a word of its own.
  private word(name: string): boolean {
    log.debug("Entering ScimFilter.word().");
    this.space();
    const end = this.at + name.length;
    const found = this.text.slice(this.at, end).toLowerCase() === name &&
                  /^[\s(]?$/.test(this.text.charAt(end));
    if (found) {
      this.at = end;
    }
    log.debug("Leaving ScimFilter.word(). " + found);
    return found;
  }

  // Counted as they are made, so that a filter that multiplies is stopped
  // before it has.
  private counted(alternatives: Alternatives): Alternatives {
    log.debug("Entering ScimFilter.counted().");
    const terms = alternatives.reduce(function (sum, all) {
      return sum + all.length;
    }, 0);
    if (terms > ScimProperties.SCIM_FILTER_TERMS_MAX) {
      log.debug("Leaving ScimFilter.counted(). Too many.");
      // error-code: none — turned into STS-SCIM-0094 by the caller
      throw new Error('written without its groups it has more than ' +
                      ScimProperties.SCIM_FILTER_TERMS_MAX + ' conditions');
    }
    log.debug("Leaving ScimFilter.counted().");
    return alternatives;
  }

  // Every pairing of an alternative of one with an alternative of the other,
  // each condition and each alternative once.
  private both(left: Alternatives, right: Alternatives): Alternatives {
    log.debug("Entering ScimFilter.both().");
    const out: Alternatives = [];
    const made = new Set<string>();
    for (const one of left) {
      for (const other of right) {
        const all = one.concat(other.filter(function (added) {
          return !one.some(function (held) {
            return held.text === added.text && held.negated === added.negated;
          });
        }));
        const key = JSON.stringify(all);
        if (!made.has(key)) {
          made.add(key);
          out.push(all);
          this.counted(out);
        }
      }
    }
    log.debug("Leaving ScimFilter.both().");
    return out;
  }

  private any(): Alternatives {
    log.debug("Entering ScimFilter.any().");
    let out = this.all();
    while (this.word('or')) {
      out = this.counted(out.concat(this.all()));
    }
    log.debug("Leaving ScimFilter.any().");
    return out;
  }

  private all(): Alternatives {
    log.debug("Entering ScimFilter.all().");
    let out = this.one();
    while (this.word('and')) {
      out = this.both(out, this.one());
    }
    log.debug("Leaving ScimFilter.all().");
    return out;
  }

  private one(): Alternatives {
    log.debug("Entering ScimFilter.one().");
    const negated = this.word('not');
    this.space();
    if (this.text.charAt(this.at) === '(') {
      const start = this.at + 1;
      this.at = this.closing('(', ')');
      const inner = ScimFilter.read(this.text.slice(start, this.at - 1),
                                    this.depth + 1);
      log.debug("Leaving ScimFilter.one(). A group.");
      return negated ? this.negate(inner) : this.counted(inner);
    }
    const condition = this.condition();
    log.debug("Leaving ScimFilter.one(). A condition.");
    return negated ? this.negate(condition) : condition;
  }

  // not (X or Y) is not X and not Y; not (A and B) is not A or not B.
  private negate(alternatives: Alternatives): Alternatives {
    log.debug("Entering ScimFilter.negate().");
    let out: Alternatives = [[]];
    for (const all of alternatives) {
      out = this.both(out, all.map(function (one) {
        if (ScimFilter.bare(one.text).indexOf('[') >= 0) {
          // error-code: none — turned into STS-SCIM-0094 by the caller
          throw new Error('"not" stands before a value filter ([...]), ' +
                          'which this service cannot evaluate');
        }
        return [{ text: one.text, negated: !one.negated }];
      }));
    }
    log.debug("Leaving ScimFilter.negate().");
    return out;
  }

  // The place just past the bracket closing the one standing here, strings
  // stepped over.
  private closing(open: string, close: string): number {
    log.debug("Entering ScimFilter.closing().");
    let level = 0;
    for (let i = this.at; i < this.text.length; i++) {
      const c = this.text.charAt(i);
      if (c === '"') {
        i = this.string(i) - 1;
      } else if (c === open) {
        level++;
      } else if (c === close && --level === 0) {
        log.debug("Leaving ScimFilter.closing().");
        return i + 1;
      }
    }
    log.debug("Leaving ScimFilter.closing(). Never.");
    // error-code: none — turned into STS-SCIM-0094 by the caller
    throw new Error('a "' + open + '" in it is never closed');
  }

  private string(start: number): number {
    log.debug("Entering ScimFilter.string().");
    for (let i = start + 1; i < this.text.length; i++) {
      const c = this.text.charAt(i);
      if (c === '\\') {
        i++;
      } else if (c === '"') {
        log.debug("Leaving ScimFilter.string().");
        return i + 1;
      }
    }
    log.debug("Leaving ScimFilter.string(). Never.");
    // error-code: none — turned into STS-SCIM-0094 by the caller
    throw new Error('a string in it is never closed');
  }

  // One condition: `path op value`, `path pr` or `path[...]`, up to the next
  // `and` or `or` standing as a word outside its strings and brackets. The
  // inside of a value filter is written out on its own, and each of its
  // alternatives makes one of the condition's.
  private condition(): Alternatives {
    log.debug("Entering ScimFilter.condition().");
    this.space();
    let made = [''];
    while (this.at < this.text.length) {
      const c = this.text.charAt(this.at);
      const last = made[0].slice(-1);
      if (c === '(' || c === ')') {
        break;
      }
      if (/\s/.test(c)) {
        const from = this.at;
        const ends = this.word('and') || this.word('or');
        this.at = from;
        if (ends) {
          break;
        }
        this.at++;
        if (last !== ' ') {
          made = made.map(function (one) {
            return one + ' ';
          });
        }
        continue;
      }
      let end = this.at + 1;
      let pieces = [c];
      if (c === '"') {
        end = this.string(this.at);
        pieces = [this.text.slice(this.at, end)];
      } else if (c === '[') {
        end = this.closing('[', ']');
        pieces = ScimFilter.read(this.text.slice(this.at + 1, end - 1),
                                 this.depth + 1).map(function (all) {
          return '[' + ScimFilter.write([all]) + ']';
        });
      }
      const before = made;
      made = [];
      for (const one of before) {
        for (const piece of pieces) {
          made.push(one + piece);
        }
      }
      this.counted(made.map(function (one) {
        return [{ text: one, negated: false }];
      }));
      this.at = end;
    }
    if (!made[0].trim()) {
      log.debug("Leaving ScimFilter.condition(). Empty.");
      // error-code: none — turned into STS-SCIM-0094 by the caller
      throw new Error('a condition is missing in it');
    }
    log.debug("Leaving ScimFilter.condition().");
    return made.map(function (one) {
      return [{ text: one.trim(), negated: false }];
    });
  }
}

export = ScimFilter;
