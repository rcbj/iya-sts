// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: polled_request.ts
//
// ===========================================================================
// TWO COPIES OF A REQUEST ONE PERSON ANSWERS WHILE A CLIENT POLLS FOR IT
// (#1590): the `mergeRow` of `ciba.ts`'s requests and
// `device_authorization.ts`'s device codes.
//
// A poll writes when it happened, and the row it writes is the whole request.
// The stores declared no merge, so a poll at one node that had read the
// request still waiting was written over the answer the person had just given
// at another: the approval or the denial was answered 200 and then gone, and
// the request was waiting again. On two nodes over PostgreSQL, one client
// polling without pause, 20 of 20 denials and 6 of 20 approvals were lost.
//
// THE RULE: a request only moves forward, so the copy further along is the
// answer, and a poll moves nothing but its own two clocks. Of two answers, a
// denial stands over an approval; an approval over an expiry, since only a
// request still in time can be approved; and a request already spent over
// either. `mergeOnApply` (`common/realms.js`) holds for the same reason.
//
// A LEAF: it requires the logger and nothing else.
// ===========================================================================

import helpers = require('../common/helpers');

type Json = any;

const ORDER = ['pending', 'expired', 'approved', 'denied', 'failed',
               'redeemed'];

/**
 * The merge of two copies of a polled request: a CIBA request, or a device
 * authorization.
 */
class PolledRequest {
  // Below zero when `a` is the copy to keep. Only copies in one state are
  // compared by time: the first answer is the one that was given.
  private static order(a: Json, b: Json): number {
    const { log } = helpers;
    log.debug("Entering PolledRequest.order().");
    const ended = function (row: Json): number {
      return Number(row.finishedAt || row.redeemedAt) || 0;
    };
    const x = JSON.stringify(a);
    const y = JSON.stringify(b);
    log.debug("Leaving PolledRequest.order().");
    return ORDER.indexOf(b.state) - ORDER.indexOf(a.state) ||
      ended(a) - ended(b) || (x < y ? -1 : x > y ? 1 : 0);
  }

  /**
   * Merges two copies of one request. Pure, and the same from either side.
   *
   * @param mine - this process's copy
   * @param theirs - the stored, or the arriving, copy
   * @returns the copy further along, with the later poll and the longer
   *   interval of the two
   */
  static merge(mine: Json, theirs: Json): Json {
    const { log } = helpers;
    log.debug("Entering PolledRequest.merge().");
    // A device code's `u|` row is a bare pointer, and both copies name the
    // same request.
    if (!mine || !theirs || typeof mine !== 'object' ||
        typeof theirs !== 'object') {
      log.debug("Leaving PolledRequest.merge(). Not two requests.");
      return mine || theirs;
    }
    const kept = PolledRequest.order(mine, theirs) <= 0 ? mine : theirs;
    const merged = Object.assign({}, kept, {
      interval: Math.max(Number(mine.interval) || 0,
                         Number(theirs.interval) || 0),
      lastPolledAt: Math.max(Number(mine.lastPolledAt) || 0,
                             Number(theirs.lastPolledAt) || 0)
    });
    // Dropped once its notification is queued (#614), and not put back by a
    // copy from before that.
    if (mine.authReqId === undefined || theirs.authReqId === undefined) {
      delete merged.authReqId;
    }
    log.debug("Leaving PolledRequest.merge(). " + merged.state);
    return merged;
  }
}

export = PolledRequest;
