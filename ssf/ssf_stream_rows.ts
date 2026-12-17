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
// `merge()` is the store's `mergeRow`. Every change of the configuration
// MARKS what it changed (`mark()`): the status, the delivery, the event
// types, the format, the description, and each subject by itself. Each is
// taken from the copy with the later mark, so a pause at one node and a new
// event type or subject at another both stand: a change is answered 200, and
// one counter for the whole configuration dropped the other node's. A mark
// is the time, or one more than the mark it replaces where that is later, so
// a change made knowing of another is always the later, whatever the clocks
// say. Two changes of the SAME thing at once end as the later of the two.
//
// The bookkeeping is merged member by member. A count is the greater of the
// two, so what two nodes counted at once can be short by the lesser: a
// number on a console page.
//
// Pure, and it converges: either order gives one answer, and merging the
// answer with either copy gives it again.
//
// A LEAF: it requires `common/helpers` for the log and `properties.ts`.
// ===========================================================================

import helpers = require('../common/helpers');
import SsfProperties = require('./properties');

type Row = Record<string, any>;

// The greater of the two copies' values: a time of the last something.
const LATEST = ['lastActivityAt', 'lastVerificationAt',
                'lastTransmitterVerificationAt'];
// What is marked, and the members each mark speaks for.
const MARKED: Record<string, string[]> = {
  status: ['status', 'statusReason', 'pausedForHealth'],
  delivery: ['delivery'],
  events: ['events_requested', 'events_supported', 'events_delivered'],
  format: ['format'],
  description: ['description']
};
const SUBJECTS = ['subjects', 'removedSubjects'];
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
  private static first(a: Row, b: Row, x: any, y: any,
                       names: string[]): boolean {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.first().");
    if ((x || 0) !== (y || 0)) {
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

  // A record's marks. `at` is the `updatedAt` they were made with. Where the
  // record has another, a build that knows of no marks changed it since, and
  // does not say what: its whole configuration counts as changed then. So
  // does that of a record written before there were marks; but one never
  // changed since it was made gives way to any that was: this service's own
  // streams are made afresh by each process that starts, under one id.
  private static marksOf(row: Row): Row {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.marksOf().");
    const marks = row.marks || { at: row.createdAt };
    const since = row.updatedAt === marks.at ? 0
      : Date.parse(row.updatedAt) || 0;
    const out: Row = { at: row.updatedAt };
    Object.keys(MARKED).forEach(function (name) {
      out[name] = Math.max(Number(marks[name]) || 0, since);
    });
    log.debug("Leaving SsfStreamRows.marksOf().");
    return out;
  }

  // A subject's mark, or the time it was named where a build that knows of
  // no marks did that.
  private static subjectMark(one: Row): number {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.subjectMark().");
    log.debug("Leaving SsfStreamRows.subjectMark().");
    return Math.max(Number(one.mark) || 0, Date.parse(one.updatedAt) || 0);
  }

  // The removals still worth keeping: one older than any copy that could
  // still name the subject is dropped. Read off the record and not a clock,
  // so that either node drops the same ones. And no more than a fixed number,
  // the latest: a receiver may ask to remove subjects it never named.
  private static recent(row: Row, removed: Row): Row {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.recent().");
    const since = Math.max(Date.parse(row.updatedAt) || 0,
      (Number(row.lastActivityAt) || 0) * 1000) -
      SsfProperties.REMOVED_SUBJECT_KEEP_MS;
    const out: Row = {};
    Object.keys(removed || {}).filter(function (key) {
      return removed[key] > since;
    }).sort(function (x, y) {
      return removed[y] - removed[x] || (x < y ? -1 : 1);
    }).slice(0, SsfProperties.REMOVED_SUBJECTS_KEPT).forEach(function (key) {
      out[key] = removed[key];
    });
    log.debug("Leaving SsfStreamRows.recent().");
    return out;
  }

  /**
   * Marks a change of a stream's configuration, made or about to be made in
   * this turn.
   *
   * @param record - the stream's record, edited in place
   * @param names - what is changed, of `MARKED`'s names
   * @param now - the time, in milliseconds
   */
  static mark(record: Row, names: string[], now: number): void {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.mark(). " + names.join(' '));
    const marks = this.marksOf(record);
    record.updatedAt = new Date(now).toISOString();
    marks.at = record.updatedAt;
    names.forEach(function (name) {
      if (!MARKED[name]) {
        throw new Error('"' + name + '" is not a part of a stream that is ' +
                        'marked.');
      }
      marks[name] = Math.max((Number(marks[name]) || 0) + 1, now);
    });
    record.marks = marks;
    log.debug("Leaving SsfStreamRows.mark().");
  }

  /**
   * Marks a change of one subject: added, named again, or removed.
   *
   * @param record - the stream's record, edited in place
   * @param key - the subject's key
   * @param entry - its entry, or null when it is removed
   * @param now - the time, in milliseconds
   */
  static markSubject(record: Row, key: string, entry: Row | null,
                     now: number): void {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.markSubject().");
    const removed = Object.assign({}, record.removedSubjects);
    const held = record.subjects.filter(function (one: Row) {
      return one.key === key;
    })[0];
    const mark = Math.max((Number(removed[key]) || 0) + 1,
                          held ? this.subjectMark(held) + 1 : 0, now);
    this.mark(record, [], now);
    delete removed[key];
    if (entry) {
      entry.mark = mark;
    } else {
      removed[key] = mark;
    }
    record.removedSubjects = this.recent(record, removed);
    log.debug("Leaving SsfStreamRows.markSubject().");
  }

  // Every subject of either copy that was not removed since, in the order
  // they were named.
  private static subjects(out: Row, a: Row, b: Row): void {
    const { log } = helpers;
    log.debug("Entering SsfStreamRows.subjects().");
    const self = this;
    const removed: Row = {};
    const named = new Map<string, Row>();
    [a, b].forEach(function (row) {
      Object.keys(row.removedSubjects || {}).forEach(function (key) {
        removed[key] = Math.max(removed[key] || 0, row.removedSubjects[key]);
      });
      (row.subjects || []).forEach(function (one: Row) {
        const held = named.get(one.key);
        if (!held || self.first(one, held, self.subjectMark(one),
                                self.subjectMark(held), Object.keys(one)
                                  .concat(Object.keys(held)).sort())) {
          named.set(one.key, one);
        }
      });
    });
    const order = function (one: Row): string {
      return String(one.addedAt) + '\u0000' + one.key;
    };
    out.subjects = Array.from(named.values()).filter(function (one) {
      return self.subjectMark(one) > (removed[one.key] || 0);
    }).sort(function (x, y) {
      return order(x) < order(y) ? -1 : 1;
    });
    Object.keys(removed).forEach(function (key) {
      if (out.subjects.some(function (one: Row) {
        return one.key === key;
      })) {
        delete removed[key];
      }
    });
    const keep = self.recent(out, removed);
    if (Object.keys(keep).length) {
      out.removedSubjects = keep;
    }
    log.debug("Leaving SsfStreamRows.subjects().");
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
    const self = this;
    const parts = Object.keys(MARKED);
    const apart = LATEST.concat(TALLIES, HEALTH, LAST_PUSH, SUBJECTS,
                                ['log', 'marks', 'updatedAt'],
                                ...parts.map(function (name) {
                                  return MARKED[name];
                                }));
    // What no change touches: who made it, for whom, under which issuer.
    const made = Object.keys(mine).concat(Object.keys(theirs)).sort()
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
    take(out, this.first(mine, theirs, 0, 0, made) ? mine : theirs, made);
    const x = this.marksOf(mine);
    const y = this.marksOf(theirs);
    out.marks = {};
    parts.forEach(function (name) {
      take(out, self.first(mine, theirs, x[name], y[name], MARKED[name])
        ? mine : theirs, MARKED[name]);
      out.marks[name] = Math.max(Number(x[name]) || 0, Number(y[name]) || 0);
    });
    out.updatedAt = String(mine.updatedAt) > String(theirs.updatedAt)
      ? mine.updatedAt : theirs.updatedAt;
    out.marks.at = out.updatedAt;
    take(out, this.first(mine, theirs, mine.healthAtMs, theirs.healthAtMs,
                         HEALTH) ? mine : theirs, HEALTH);
    take(out, this.first(mine, theirs, mine.lastPushAt, theirs.lastPushAt,
                         LAST_PUSH) ? mine : theirs, LAST_PUSH);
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
    this.subjects(out, mine, theirs);
    log.debug("Leaving SsfStreamRows.merge().");
    return out;
  }
}

export = SsfStreamRows;
