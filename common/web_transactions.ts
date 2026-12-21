// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_transactions.ts
//
// ---------------------------------------------------------------------------
// WHAT A SURFACE DOES WITH ONE TRANSACTION IDENTIFIER (#2447).
//
// The portal, the admin console, the reports application, the sign-in
// surface, the sign-out page and the GNAP interaction pages each decide
// when to ask for an identifier. This module only shapes the answers a
// runtime has to hand back when the protected call did not come back as
// a response the page can read:
//
//   * `replay` is a response the page's `json()` can read again, after
//     the real body was already consumed;
//   * `lost` is always HTTP 503. The status view is never handed back as
//     the operation's body. The sentence says whether the identifier is
//     still pending, completed, failed or unknown.
//
// A `web_` MODULE: it requires only `http_status` (a leaf) and logs
// nothing. It runs in a browser; a test drives it with plain objects.
// ---------------------------------------------------------------------------

import HttpStatus = require('./http_status');

type Json = any;

/**
 * The shapes a protected call hands back.
 */
class WebTransactions {
  /**
   * Whether this error class is settled: asking again with the same
   * identifier will not succeed.
   *
   * @param error - the answer's `error`
   * @returns whether it is settled
   */
  static settled(error: string): boolean {
    return error === 'transaction_replay' ||
      error === 'transaction_expired' ||
      error === 'transaction_revoked' ||
      error === 'transaction_context' ||
      error === 'transaction_type';
  }

  /**
   * A response whose body can be read again.
   *
   * @param status - the HTTP status
   * @param json - the body already read
   * @param headers - the original headers, or null
   * @returns a response-shaped object
   */
  static replay(status: number, json: Json, headers: Json): Json {
    return {
      status: status,
      headers: {
        get: function (name: string): string {
          if (headers && typeof headers.get === 'function') {
            return String(headers.get(name) || '');
          }
          return '';
        }
      },
      json: function (): Promise<Json> {
        return Promise.resolve(json);
      }
    };
  }

  /**
   * The word a lost answer uses for one status view.
   *
   * @param view - the status answer, or null
   * @returns pending, completed, failed or unknown
   */
  static wordOf(view: Json): string {
    if (!view || view.ok !== true) {
      return 'unknown';
    }
    const outcome = view.outcome ? String(view.outcome) : '';
    const redemption = view.redemption ? String(view.redemption) : '';
    if (outcome === 'COMPLETED') {
      return 'completed';
    }
    if (outcome === 'FAILED') {
      return 'failed';
    }
    if (outcome === 'UNKNOWN') {
      return 'unknown';
    }
    if (outcome === 'PENDING' || redemption === 'ISSUED' ||
        redemption === 'REDEEMED') {
      return 'pending';
    }
    return 'unknown';
  }

  /**
   * The answer when the protected call never came back. Always 503, and
   * never the status view itself.
   *
   * @param view - the status answer, or null when that ask failed too
   * @returns a response-shaped object
   */
  static lost(view: Json): Json {
    const word = WebTransactions.wordOf(view);
    return WebTransactions.replay(HttpStatus.SERVICE_UNAVAILABLE, {
      ok: false,
      error: 'transaction_outcome',
      outcome: word,
      errors: ['The answer was lost. The transaction is ' + word + '.']
    }, null);
  }
}

export = WebTransactions;
