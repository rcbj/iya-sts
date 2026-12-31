// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: approving_acts.ts
//
// ===========================================================================
// THE ACTS THAT SAY YES IN SOMEBODY'S NAME.
//
// Approving a sign-in or a device, letting somebody in, consenting, naming a
// delegate, deciding a second administrator's request: what each leaves
// behind is authority that outlives the request, and nothing in it says whose
// token gave it. So a token whose issuer did not verify its subject
// (`sts_unverified_subject`) gives none of them, in every mode. What else
// such a token reaches is the realm's (`TokenStanding.unverifiedRefused()`).
//
// ONE TABLE, asked by the two APIs that carry these operations out,
// `/account-api` (`run()`) and `/admin-api` (its POST wrapper), once the body
// is known to be well formed and before anything acts. A refusal, a removal
// or a revocation is no approval and is not here: a "no" gives nobody
// anything. AN OPERATION THAT APPROVES OWES A ROW. The browser's own approval
// screens stand on a session, and no session starts on such a token.
//
// A leaf: it requires the logger and nothing of the APIs that ask it.
// ===========================================================================

import helpers = require('./helpers');

const { log } = helpers;

/** Says whether one body of an operation approves. */
type Judge = (body: any) => boolean;

// Whether a body's member is one of these words.
const oneOf = function (member: string, words: string[]): Judge {
  return function (body: any): boolean {
    log.debug("Entering ApprovingActs.oneOf().");
    log.debug("Leaving ApprovingActs.oneOf().");
    return words.indexOf(String((body || {})[member] || '')) >= 0;
  };
};

// Whether a body's member is none of these words: what says no.
const noneOf = function (member: string, words: string[]): Judge {
  const judge = oneOf(member, words);
  return function (body: any): boolean {
    log.debug("Entering ApprovingActs.noneOf().");
    log.debug("Leaving ApprovingActs.noneOf().");
    return !judge(body);
  };
};

const always: Judge = function (): boolean {
  log.debug("Entering ApprovingActs.always().");
  log.debug("Leaving ApprovingActs.always().");
  return true;
};

// What lets an agent act again or go on: a review confirms the agent, or one
// of its delegations. Stopping one is no approval.
const supervises: Judge = function (body: any): boolean {
  log.debug("Entering ApprovingActs.supervises().");
  const b = body || {};
  const act = String(b.act || '');
  const out = ['resume', 'releaseQuarantine', 'restore'].indexOf(act) >= 0 ||
    (act === 'review' && (b.answer === 'confirm' ||
      [].concat(b.delegations || []).some(function (one: any): boolean {
        return /^confirm:/.test(String(one));
      })));
  log.debug("Leaving ApprovingActs.supervises(). " + out);
  return out;
};

/** The approving operations of each API, by operationId. */
const ACTS: Record<'account' | 'admin', Record<string, Judge>> = {
  account: {
    // CIBA and a waiting GNAP grant, the device grant.
    answerSignInRequest: oneOf('action', ['approve', 'gnap-approve']),
    answerDeviceRequest: oneOf('action', ['approve']),
    // UMA: letting somebody in, by hand, by answer or by policy.
    actShared: oneOf('action', ['share', 'approve', 'alfa']),
    decideAccessRequest: oneOf('action', ['approve']),
    setDelegate: noneOf('action', ['clear']),
    // "That sign-in was me."
    answerSignIn: noneOf('action', ['deny']),
    // A pre-authorized code is a grant the wallet redeems.
    createCredentialOffer: always,
    postSelfServiceMarketingAccept: always,
    // An agent's work, its delegations and who answers for it.
    answerAgentApproval: oneOf('action', ['approve']),
    answerAgentSponsorship: oneOf('action', ['accept']),
    grantOwnAgentDelegation: always,
    actOnOwnAgentDelegation: oneOf('action', ['resume']),
    signAgentAccountabilityRecord: always,
    superviseAgent: supervises
  },
  admin: {
    approveHeldAct: always,
    answerUserCibaRequest: oneOf('approve', ['true']),
    approveUmaRequest: always,
    approveAuthzenAccessRequest: always,
    postRegistrationApprove: always,
    grantGlobalConsent: always
  }
};

/**
 * Which operations approve something in the caller's name.
 */
class ApprovingActs {
  /**
   * Whether an operation, with this body, approves something.
   *
   * @param api - `account` or `admin`
   * @param operationId - the operation
   * @param body - its body, already checked
   * @returns true where it does
   */
  static approves(api: 'account' | 'admin', operationId: string,
                  body: any): boolean {
    log.debug("Entering ApprovingActs.approves(). " + operationId);
    const table = ACTS[api];
    const judge = Object.prototype.hasOwnProperty.call(table, operationId)
      ? table[operationId] : null;
    const out = !!judge && judge(body);
    log.debug("Leaving ApprovingActs.approves(). " + out);
    return out;
  }

  /**
   * The operations with a row, for the test that holds each to a real one.
   *
   * @param api - `account` or `admin`
   * @returns their operationIds
   */
  static operations(api: 'account' | 'admin'): string[] {
    log.debug("Entering ApprovingActs.operations().");
    log.debug("Leaving ApprovingActs.operations().");
    return Object.keys(ACTS[api]);
  }
}

export = ApprovingActs;
