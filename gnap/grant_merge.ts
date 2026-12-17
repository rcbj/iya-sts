// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: grant_merge.ts
//
// ===========================================================================
// TWO COPIES OF ONE GNAP GRANT, ONE AT EACH OF TWO NODES (#1590): the
// `mergeRow` of `gnap_store.ts`'s grants.
//
// A grant is one row that everybody writes whole: the client at every
// continuation, the resource owner who decides, and whoever revokes it. The
// store declared no merge, so a continuation at one node was saved over a
// revocation at another, and the grant went on.
//
// THE RULE:
//   * AN ENDED GRANT STAYS ENDED, whatever the other copy says. Of two ends,
//     a revocation stands over any other reason, and then the earlier one.
//   * Of two live copies the one changed more often is kept (`rev`, raised by
//     every save but a plain continuation's or a rotation's).
//   * THE RESOURCE OWNER'S DECISION, and what was decided on, come from the
//     copy decided last (`decisionSeq`, raised where a decision is made and
//     where the client's own change asks for a new one), however often the
//     other was changed: the person has been told it was taken, and cannot
//     answer twice. A decision and such a change made at once: the decision
//     stands, for what it was given for, and the client asks again.
//   * The continuation token is kept apart from that, by its own count
//     (`continuationSeq`): a poll replaces it and changes nothing else.
//   * The tokens issued are those of both copies, so that ending the grant
//     revokes every one.
//
// A LEAF: it requires the logger and this directory's bounds.
// ===========================================================================

import helpers = require('../common/helpers');
// How many history entries a grant keeps.
const GRANT_HISTORY = 40;

type Json = any;

const FINALIZED = 'finalized';

// What a decision settles, and what it was made on.
const DECIDED = ['decision', 'decisionSeq', 'state', 'request', 'approval',
                 'ro', 'subjectAuthorizedBy', 'interaction', 'ownerApproval',
                 'lastDenial', 'expiresAt', 'requirement', 'narrowed'];

/**
 * The merge of two copies of a GNAP grant.
 */
class GrantMerge {
  /**
   * Whether a grant has ended. `finalization` as well as the state, because
   * a handler holding the object across an await may have set the state
   * since.
   * Hot path, once per row written and applied: no Entering/Leaving pair.
   *
   * @param grant - the grant
   * @returns true once it is finalized, for whatever reason
   */
  static ended(grant: Json): boolean {
    return !!grant && (grant.state === FINALIZED || !!grant.finalization);
  }

  // A refusal before an approval before none.
  // Hot path, with order(): no Entering/Leaving pair.
  private static decided(grant: Json): number {
    return !grant.decision ? 2 : (grant.decision.approved ? 1 : 0);
  }

  // Below zero when `a` is the copy to keep.
  private static order(a: Json, b: Json): number {
    const { log } = helpers;
    log.debug("Entering GrantMerge.order().");
    const ends = function (grant: Json): number[] {
      const how = grant.finalization || {};
      return !GrantMerge.ended(grant) ? [2, 0]
        : [how.reason === 'revoked' ? 0 : 1, Number(how.at) || 0];
    };
    const one = ends(a);
    const two = ends(b);
    const x = JSON.stringify(a);
    const y = JSON.stringify(b);
    log.debug("Leaving GrantMerge.order().");
    return one[0] - two[0] || one[1] - two[1] ||
      (Number(b.rev) || 0) - (Number(a.rev) || 0) ||
      GrantMerge.decided(a) - GrantMerge.decided(b) ||
      (Number(b.updatedAt) || 0) - (Number(a.updatedAt) || 0) ||
      (x < y ? -1 : x > y ? 1 : 0);
  }

  /**
   * Merges two copies of one grant. Pure, and the same from either side.
   *
   * @param mine - this process's copy
   * @param theirs - the stored, or the arriving, copy
   * @returns the merged grant
   */
  static merge(mine: Json, theirs: Json): Json {
    const { log } = helpers;
    log.debug("Entering GrantMerge.merge().");
    if (!mine || !theirs || typeof mine !== 'object' ||
        typeof theirs !== 'object') {
      log.debug("Leaving GrantMerge.merge(). Not two grants.");
      return mine || theirs;
    }
    const mineKept = GrantMerge.order(mine, theirs) <= 0;
    const kept = mineKept ? mine : theirs;
    const other = mineKept ? theirs : mine;
    const highest = function (name: string): number {
      return Math.max(Number(mine[name]) || 0, Number(theirs[name]) || 0);
    };
    const merged = Object.assign({}, kept, {
      rev: highest('rev'),
      updatedAt: highest('updatedAt'),
      polls: highest('polls'),
      continuationSeq: highest('continuationSeq'),
      tokens: Array.from(new Set((kept.tokens || [])
        .concat(other.tokens || [])))
    });
    if ((Number(other.continuationSeq) || 0) >
        (Number(kept.continuationSeq) || 0)) {
      merged.continuationHash = other.continuationHash;
      merged.continueNotBefore = other.continueNotBefore;
    }
    const later = (Number(other.decisionSeq) || 0) -
      (Number(kept.decisionSeq) || 0) ||
      GrantMerge.decided(kept) - GrantMerge.decided(other);
    if (later > 0 && !GrantMerge.ended(merged)) {
      DECIDED.forEach(function (name) {
        if (name in other) {
          merged[name] = other[name];
        } else {
          delete merged[name];
        }
      });
    }
    if (GrantMerge.ended(merged)) {
      merged.state = FINALIZED;
      merged.continuationHash = null;
    }
    const known = new Set((kept.history || []).map(function (one: Json) {
      return JSON.stringify(one);
    }));
    merged.history = (kept.history || []).concat((other.history || [])
      .filter(function (one: Json) {
        return !known.has(JSON.stringify(one));
      })).sort(function (a: Json, b: Json) {
      return (Number(a.at) || 0) - (Number(b.at) || 0);
    }).slice(-GRANT_HISTORY);
    log.debug("Leaving GrantMerge.merge(). " + merged.state);
    return merged;
  }
}

export = GrantMerge;
