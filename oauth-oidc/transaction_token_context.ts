// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: transaction_token_context.ts
//
// ---------------------------------------------------------------------------
// WHAT A CALLER ADDS TO A TRANSACTION TOKEN (#3028, section 22):
// `request_details` and `request_context`, each a JSON object
// (draft-ietf-oauth-transaction-tokens-11 section 11.1).
//
// Both are the caller's word. They are carried under a member that says so
// (`requested`), so nothing in them can stand where a fact of this service's
// stands.
//
// A TRANSACTION TOKEN IS READ BY EVERY SERVICE IT PASSES, so no credential
// may be in one (section 13.4). An object that names one, or holds a value
// shaped like one or equal to one this request presented, is refused and not
// trimmed: the caller made a mistake it has to hear about.
//
// A LIBRARY: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import properties = require('./properties');

type Json = any;

const { log } = helpers;

// A member whose name says it holds a credential.
const NAMED = new RegExp('token|secret|passw|credential|assertion|cookie|' +
  '^authorization$|bearer|api[-_]?key|private[-_]?key', 'i');

// A compact JWS or JWE: its first segment is a JSON object's start. And a
// value sent as an HTTP credential is.
const SHAPED = [/eyJ[A-Za-z0-9_-]+\./, /\b(bearer|dpop|basic)\s+\S/i,
                /-----BEGIN [A-Z ]*PRIVATE KEY-----/];

/** What the reader is given to compare a value with. */
interface Known {
  /** Every credential this request presented. */
  presented: string[];
  /** Whether a value is a handle this realm issued. */
  issued(value: string): boolean;
}

/**
 * Reads what a caller asks to have carried in a Transaction Token.
 */
class TransactionTokenContext {
  /**
   * Reads one parameter.
   *
   * @param name - the parameter, for the sentence
   * @param text - its value, or '' when it was not sent
   * @param known - the credentials to look for
   * @returns `{ value }`, null when nothing was sent, or `{ error }`
   */
  static read(name: string, text: string, known: Known):
      { value: Json, error: string } {
    log.debug("Entering TransactionTokenContext.read(). " + name);
    const out = { value: null as Json, error: '' };
    if (text === '') {
      log.debug("Leaving TransactionTokenContext.read(). Not sent.");
      return out;
    }
    let value: Json = null;
    try {
      value = JSON.parse(text);
    } catch (e) {
      // Not the parser's message: it quotes the text.
      log.debug("Caught in TransactionTokenContext.read(): " +
        (e as Error).name);
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      out.error = name + ' must be a JSON object.';
    } else if (Buffer.byteLength(JSON.stringify(value)) >
               properties.TXN_CONTEXT_BYTES) {
      out.error = name + ' is longer than ' + properties.TXN_CONTEXT_BYTES +
        ' bytes.';
    } else {
      out.error = TransactionTokenContext.walk(name, value, known, 1);
    }
    out.value = out.error ? null : value;
    log.debug("Leaving TransactionTokenContext.read(). " + !out.error);
    return out;
  }

  // Why a value may not be carried, or ''. The sentence names the member and
  // never repeats the value.
  private static walk(path: string, value: Json, known: Known,
      depth: number): string {
    log.debug("Entering TransactionTokenContext.walk().");
    let error = '';
    if (typeof value === 'string') {
      error = TransactionTokenContext.isCredential(value, known)
        ? path + ' holds a credential. A Transaction Token carries none.'
        : '';
    } else if (value && typeof value === 'object') {
      const names = Object.keys(value);
      if (depth > properties.TXN_CONTEXT_DEPTH) {
        error = path + ' is nested too deep.';
      }
      for (let i = 0; i < names.length && !error; i += 1) {
        const name = names[i];
        if (TransactionTokenContext.isCredential(name, known)) {
          error = path + ' names a member after a credential.';
        } else if (!Array.isArray(value) && NAMED.test(name)) {
          error = path + '.' + name.slice(0, 64) + ' is named as a ' +
            'credential. A Transaction Token carries none.';
        } else {
          error = TransactionTokenContext.walk(
            path + '.' + name.slice(0, 64), value[name], known, depth + 1);
        }
      }
    }
    log.debug("Leaving TransactionTokenContext.walk(). " + !error);
    return error;
  }

  // Whether a text is, or carries, a credential.
  private static isCredential(text: string, known: Known): boolean {
    log.debug("Entering TransactionTokenContext.isCredential().");
    const yes = SHAPED.some(function (one) {
      return one.test(text);
    }) || known.presented.some(function (one) {
      return one !== '' && text.indexOf(one) >= 0;
    }) || known.issued(text.trim());
    log.debug("Leaving TransactionTokenContext.isCredential(). " + yes);
    return yes;
  }
}

export = TransactionTokenContext;
