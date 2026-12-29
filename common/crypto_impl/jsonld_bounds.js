// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: jsonld_bounds.js
'use strict';
//
// ---------------------------------------------------------------------------
// WHAT A JSON-LD DOCUMENT MAY COST, AND WHAT IT MAY NOT LOSE (2026-12-22).
//
// `jsonld` runs on the thread that serves every other request, and some of
// its steps grow with the square of the document: an array of node references
// is compared pair by pair, every term of a context is copied for each
// scoped one. The body parser takes 5 MB, and a presentation is canonicalized
// BEFORE its signature is known to be good, so a stranger chose how long this
// process answered nobody. `problemWith()` is asked first and counts what the
// cost follows — the values in the document, their depth, and its text —
// with a walk that stops at the bound, so refusing a large one is cheap.
//
// The size of the text alone is the wrong measure: a credential carrying a
// photograph is large and costs nothing to canonicalize.
//
// `droppedReference()` is the other half. A `@vocab` value that expands to no
// identifier (a keyword-like string, a term the context sets to null) becomes
// a reference to nothing, and the conversion to RDF leaves it out. The
// signature then says nothing about a member the reader still sees. Safe mode
// refuses the neighbours of that case and not this one, so it is refused
// here, on the expanded form, at signing and at verification alike.
//
// A LIBRARY, required by `door_keys.js`, `bbs2023.js` and `crypto.js`. It has
// no logger, as `properties.js` has none: both functions are a walk over every
// value of a document, the hot path the code style excepts from the
// Entering/Leaving pair, and their callers log the answer.
// ---------------------------------------------------------------------------

const CryptoImplProperties = require('./properties');

/**
 * Says why a document is too large to process, or nothing.
 *
 * @param {any} document - the JSON-LD document, as parsed
 * @returns {string} the reason, for a person to read; empty when it may be
 *   processed
 */
function problemWith(document) {
  let values = 0;
  let characters = 0;
  // A stack of its own, because the depth is one of the things asked.
  /** @type {any[]} */
  const waiting = [[document, 1]];
  while (waiting.length) {
    const [value, depth] = waiting.pop();
    values += 1;
    if (values > CryptoImplProperties.JSONLD_MAX_VALUES) {
      return 'the JSON-LD document holds more than ' +
        CryptoImplProperties.JSONLD_MAX_VALUES + ' values.';
    }
    if (depth > CryptoImplProperties.JSONLD_MAX_DEPTH) {
      return 'the JSON-LD document is nested more than ' +
        CryptoImplProperties.JSONLD_MAX_DEPTH + ' deep.';
    }
    if (typeof value === 'string') {
      characters += value.length;
    } else if (Array.isArray(value)) {
      // Counted before they are queued, or one array fills the stack.
      if (value.length > CryptoImplProperties.JSONLD_MAX_VALUES) {
        return 'the JSON-LD document holds more than ' +
          CryptoImplProperties.JSONLD_MAX_VALUES + ' values.';
      }
      for (const one of value) {
        waiting.push([one, depth + 1]);
      }
    } else if (value && typeof value === 'object') {
      const names = Object.keys(value);
      if (names.length > CryptoImplProperties.JSONLD_MAX_VALUES) {
        return 'the JSON-LD document holds more than ' +
          CryptoImplProperties.JSONLD_MAX_VALUES + ' values.';
      }
      for (const name of names) {
        characters += name.length;
        waiting.push([value[name], depth + 1]);
      }
    }
    if (characters > CryptoImplProperties.JSONLD_MAX_CHARACTERS) {
      return 'the JSON-LD document holds more than ' +
        CryptoImplProperties.JSONLD_MAX_CHARACTERS + ' characters of text.';
    }
  }
  return '';
}

/**
 * Says which member of an expanded document refers to nothing, and so would
 * be left out of what is signed.
 *
 * @param {any} expanded - the document as `jsonld.expand()` answers it
 * @returns {string} the member's IRI, `(top level)`, or empty when nothing is
 *   lost
 */
function droppedReference(expanded) {
  /** @type {any[]} */
  const waiting = [[expanded, '(top level)']];
  while (waiting.length) {
    const [value, member] = waiting.pop();
    if (Array.isArray(value)) {
      for (const one of value) {
        waiting.push([one, member]);
      }
    } else if (value && typeof value === 'object' &&
               !Object.prototype.hasOwnProperty.call(value, '@value')) {
      // An `@value` object is a literal, whatever a JSON literal holds.
      if (value['@id'] === null || value['@id'] === '') {
        return member;
      }
      for (const name of Object.keys(value)) {
        waiting.push([value[name], name]);
      }
    }
  }
  return '';
}

module.exports = {
  problemWith,
  droppedReference
};
