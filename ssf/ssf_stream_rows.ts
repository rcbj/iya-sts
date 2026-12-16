// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// ===========================================================================
// TWO COPIES OF ONE SHARED SIGNALS STREAM'S RECORD (#1590).
//
// The record holds two kinds of thing. Its CONFIGURATION — status, delivery,
// event types, subjects — is what a receiver or an operator asked for. Its
// BOOKKEEPING — counts, the log, how its pushes are faring — is written by
// every event and every poll, on whichever node they land. The row is written
// whole, so a push recorded on a node that had not yet heard of a pause wrote
// the stream back as enabled.
//
// `merge()` is the store's `mergeRow`: the configuration is taken whole from
// the copy with the later `rev`, which every change of it raises, and the
// bookkeeping is merged member by member. Pure, and it converges: either
// order gives one answer, and merging the answer with either copy gives it
// again. A count is the greater of the two, so what two nodes counted at
// once can be short by the lesser: a number on a console page.
//
// A LEAF: it requires `common/helpers` for the log and nothing else.
// ===========================================================================

import helpers = require('../common/helpers');

type Row = Record<string, any>;

// The greater of the two copies' values: a time of the last something.
const LATEST = ['lastActivityAt', 'lastVerificationAt',
                'lastTransmitterVerificationAt'];
// Counts, by name.
const TALLIES = ['counters', 'eventCounts'];
// How pushes are faring: one state, moved by `healthAtMs`.
const HEALTH = ['failingSinceMs', 'deadSinceMs', 'nextProbeAtMs',
                'deadReason', 'healthAtMs'];
// What the last push said, moved by `lastPushAt`.
const LAST_PUSH = ['lastPushAt', 'lastPushError'];

/** The merge of two copies of a stream's record. */
class SsfStreamRows {
  // One text per value, whatever order its members were set in, so that a
  // tie is settled alike from either side.
  private static text(value: any): string {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.text().");
    log.debug("Leaving SsfStreamRows.text().");
    return JSON.stringify(value, function (_key, one) {
      return one && typeof one === 'object' && !Array.isArray(one)
        ? Object.fromEntries(Object.entries(one).sort(function (a, b) {
          return a[0] < b[0] ? -1 : 1;
        })) : one;
    }) || '';
  }

  // Whether `a` is the copy to take the named members from.
  private static first(a: Row, b: Row, by: string, names: string[]): boolean {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.first(). " + by);
    const x = a[by] || 0;
    const y = b[by] || 0;
    if (x !== y) {
      log.debug("Leaving SsfStreamRows.first().");
      return !y || (!!x && x > y);
    }
    const only = function (row: Row): string {
      return SsfStreamRows.text(names.map(function (name) {
        return row[name];
      }));
    };
    log.debug("Leaving SsfStreamRows.first(). Level.");
    return only(a) >= only(b);
  }

  private static tally(a: Row, b: Row): Row {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.tally().");
    const out: Row = {};
    Object.keys(a || {}).concat(Object.keys(b || {})).sort()
      .forEach(function (name) {
        out[name] = Math.max(Number((a || {})[name]) || 0,
                             Number((b || {})[name]) || 0);
      });
    log.debug("Leaving SsfStreamRows.tally().");
    return out;
  }

  // Every line of either copy once, oldest first, as many as the longer held.
  private static lines(a: Row[], b: Row[]): Row[] {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.lines().");
    const seen = new Map<string, Row>();
    (a || []).concat(b || []).forEach(function (one) {
      seen.set(String(one.at) + '\u0000' + SsfStreamRows.text(one), one);
    });
    const keep = Math.max((a || []).length, (b || []).length);
    const out = Array.from(seen.keys()).sort().slice(-keep || seen.size)
      .map(function (key) {
        return seen.get(key) as Row;
      });
    log.debug("Leaving SsfStreamRows.lines(). " + out.length);
    return out;
  }

  /**
   * Merges two copies of one stream's record.
   *
   * @param mine - this process's copy
   * @param theirs - the stored copy
   * @returns a new record
   */
  static merge(mine: Row, theirs: Row): Row {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.merge().");
    const apart = LATEST.concat(TALLIES, HEALTH, LAST_PUSH, ['log']);
    const asked = Object.keys(mine).concat(Object.keys(theirs)).sort()
      .filter(function (name, at, all) {
        return apart.indexOf(name) < 0 && all.indexOf(name) === at;
      });
    const take = function (out: Row, from: Row, names: string[]): void {
      names.forEach(function (name) {
        if (from[name] !== undefined) {
          out[name] = from[name];
        }
      });
    };
    const out: Row = {};
    take(out, this.first(mine, theirs, 'rev', asked) ? mine : theirs, asked);
    take(out, this.first(mine, theirs, 'healthAtMs', HEALTH) ? mine : theirs,
         HEALTH);
    take(out, this.first(mine, theirs, 'lastPushAt', LAST_PUSH)
      ? mine : theirs, LAST_PUSH);
    LATEST.forEach(function (name) {
      if (mine[name] !== undefined || theirs[name] !== undefined) {
        out[name] = Math.max(Number(mine[name]) || 0,
                             Number(theirs[name]) || 0);
      }
    });
    TALLIES.forEach(function (name) {
      out[name] = SsfStreamRows.tally(mine[name], theirs[name]);
    });
    out.log = this.lines(mine.log, theirs.log);
    log.debug("Leaving SsfStreamRows.merge().");
    return out;
  }
}

export = SsfStreamRows;
