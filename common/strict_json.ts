// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: strict_json.ts
//
// ---------------------------------------------------------------------------
// JSON IN WHICH NO OBJECT NAMES A MEMBER TWICE (#3513).
//
// `JSON.parse()` keeps the last of two members with one name and another
// reader keeps the first, so a document two parties decide by has to be
// refused where it has them. The nesting is bounded by the same reading.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');

type Json = any;

const { log } = helpers;

/** Reads a JSON document strictly. */
class StrictJson {
  /**
   * The value of a document, or undefined where it is not JSON, names a
   * member twice in one object, or nests deeper than allowed.
   *
   * @param text - the document
   * @param depth - the most objects and arrays inside each other
   * @returns the value, or undefined
   */
  static parse(text: string, depth: number): Json {
    log.debug("Entering StrictJson.parse().");
    let out: Json;
    try {
      out = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in StrictJson.parse(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving StrictJson.parse(). Not JSON.");
      return undefined;
    }
    // The text is JSON, so a string followed by a colon is a member name.
    const token = /"(?:[^"\\]|\\.)*"(\s*:)?|[{}[\]]/g;
    const open: Array<Set<string> | null> = [];
    let good = true;
    for (let hit = token.exec(text); hit && good; hit = token.exec(text)) {
      const first = hit[0][0];
      if (first === '{' || first === '[') {
        open.push(first === '{' ? new Set() : null);
        good = open.length <= depth;
      } else if (first !== '"') {
        open.pop();
      } else if (hit[1]) {
        const names = open[open.length - 1] as Set<string>;
        const name = JSON.parse(hit[0].slice(0, -hit[1].length));
        good = !names.has(name);
        names.add(name);
      }
    }
    log.debug("Leaving StrictJson.parse(). " + good);
    return good ? out : undefined;
  }
}

export = StrictJson;
