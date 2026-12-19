// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: signing_failure.ts
//
// ===========================================================================
// A SIGNATURE THAT COULD NOT BE MADE IS A DOCUMENT THAT IS NOT SENT (#1865,
// 2026-12-19).
//
// Until #1865 seven XML signers in this directory caught a signing failure,
// logged it, and sent the document UNSIGNED: the SAML 2.0 and SAML 1.1
// assertions, both profiles' <samlp:Response>, the LogoutRequest, the
// LogoutResponse, and the realm's one metadata document. None checked the
// mode, so product did it too — the one road to an unsigned document that the
// mode checks on `saml2.signResponse` and `saml11.signResponse` never saw. The
// reason the comments gave was that "an unsigned response that a relying
// party rejects is a diagnosable failure"; it assumed the relying party
// checks, and the profiles require the signature exactly because one may not
// (`saml/CLAUDE.md`, *A SIGNATURE THAT FAILED IS NOT A SIGNATURE SWITCHED
// OFF*).
//
// So every one of those signers now THROWS what this module makes, in every
// mode, and the door the request came through decides what the peer is told:
// an error page, a Responder status with nothing in it, a SOAP fault, a 500.
// The error carries the code its signer always logged; `refuse()` writes the
// `log.error` line and the `protocol.failure` audit row at the place the
// failure is detected, so a caller that only catches and answers records
// nothing twice and a caller that does not catch at all still leaves the row.
//
// A LIBRARY (rule 3): no route, no state, and it requires only the logger,
// the error-code table and the audit log, none of which requires anything in
// `saml/`, so it cannot close a cycle.
// ===========================================================================

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');

const { log } = helpers;

// What `refuse()` is told about the document beside the failure.
interface Refusal {
  // `SAML 2.0`, `SAML 1.1`: the protocol column of the audit row.
  protocol: string;
  // Who the document was for, where the signer knows: a service provider's
  // entityID, a relying party, an audience.
  target?: string;
}

/**
 * The error a signer in `saml/` throws when a signature it is required to
 * make cannot be made (#1865). It names the error code the failure was
 * recorded under and what was not sent.
 */
class SigningFailure extends Error {
  // The code the failure was logged and audited under: STS-SAML-0013, 0014,
  // 0023, 0024 or 0033.
  readonly errorCode: string;
  // What was not sent, in English: "SAML 2.0 Response", "SAML 1.1 assertion".
  readonly what: string;
  // Marks the object for `of()`, which also accepts one made by another copy
  // of this module (a test's fresh require, a worker's).
  readonly samlSigningFailure: boolean;

  constructor(errorCode: string, what: string, message: string) {
    super(what + ' could not be signed: ' + message);
    log.debug("Entering SigningFailure.constructor().");
    this.name = 'SigningFailure';
    this.errorCode = errorCode;
    this.what = what;
    this.samlSigningFailure = true;
    log.debug("Leaving SigningFailure.constructor().");
  }

  /**
   * Records a signature that could not be made — the `log.error` line under
   * its code and a `protocol.failure` audit row — and answers the error the
   * signer throws. Nothing is sent: the caller throws what this returns.
   *
   * @param code - the error code the signer has always recorded this under
   * @param what - what was not sent, in English
   * @param cause - what the signer threw
   * @param refusal - the protocol and, where known, who it was for
   * @returns the error to throw
   */
  static refuse(code: string, what: string, cause: any,
                refusal: Refusal): SigningFailure {
    log.debug("Entering SigningFailure.refuse(). " + code);
    const message = String((cause && cause.message) || cause || 'unknown');
    // error-code: none — the code is the caller's, passed in and tagged here
    log.error(errorCodes.tag(code) + what + ' could not be signed and was ' +
              'NOT sent: ' + message);
    audit.failure(code, {
      // error-code: none — failure() puts the caller's code on the row
      outcome: 'error',
      protocol: refusal.protocol,
      channel: 'http',
      target: String(refusal.target || ''),
      summary: 'The ' + what + (refusal.target ? ' for "' + refusal.target +
                                                 '"' : '') +
               ' could not be signed, so it was not sent.'
    });
    log.debug("Leaving SigningFailure.refuse().");
    return new SigningFailure(code, what, message);
  }

  /**
   * The signing failure an error is, or null for any other error — which a
   * caller rethrows untouched.
   *
   * @param e - what was caught
   * @returns the failure, or null
   */
  static of(e: any): SigningFailure | null {
    log.debug("Entering SigningFailure.of().");
    const is = !!(e && e.samlSigningFailure === true &&
                  typeof e.errorCode === 'string');
    log.debug("Leaving SigningFailure.of(). " + is);
    return is ? e as SigningFailure : null;
  }

  /**
   * Wraps a route handler so that a signing failure it throws, or rejects
   * with, is answered by `answer` instead of reaching the express guard as a
   * plain 500. Any other error goes on exactly as before, and a handler that
   * answers synchronously still does: nothing is deferred.
   *
   * @param handler - the route handler
   * @param answer - what the door answers a signing failure with
   * @returns the wrapped handler
   */
  static guard(handler: (req: any, res: any) => any,
               answer: (req: any, res: any, failure: SigningFailure) => any):
      (req: any, res: any) => any {
    log.debug("Entering SigningFailure.guard().");
    const answered = function (req: any, res: any, e: any): any {
      log.debug("Entering SigningFailure.guard.answered().");
      const failure = SigningFailure.of(e);
      if (!failure) {
        log.debug("Leaving SigningFailure.guard.answered(). Not ours.");
        throw e;
      }
      if (res.headersSent) {
        // Nothing left to say to the peer: the failure is already in the log
        // and the audit log, written where it was detected.
        log.debug("Leaving SigningFailure.guard.answered(). Already sent.");
        return undefined;
      }
      errorCodes.mark(res, failure.errorCode);
      log.debug("Leaving SigningFailure.guard.answered(). " +
                failure.errorCode);
      return answer(req, res, failure);
    };
    log.debug("Leaving SigningFailure.guard().");
    return function (req: any, res: any): any {
      let out: any;
      try {
        out = handler(req, res);
      } catch (e) {
        log.debug("Caught in SigningFailure.guard(): " +
                  ((e && e.message) || e));
        return answered(req, res, e);
      }
      if (out && typeof out.then === 'function') {
        return out.then(undefined, function (e: any): any {
          log.debug("Caught in SigningFailure.guard(): " +
                    ((e && e.message) || e));
          return answered(req, res, e);
        });
      }
      return out;
    };
  }
}

export = SigningFailure;
