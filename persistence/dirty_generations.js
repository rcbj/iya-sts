// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dirty_generations.js
//
// ---------------------------------------------------------------------------
// WHICH WRITE GENERATIONS CHANGED WHICH DIRECTORY ENTRY, UNTIL THEY COMMIT
// (#3327).
//
// When the store refuses a change of an entry another process deleted, the
// requests that made it are found by the generations noted here at its key.
// `persistence.js` notes one per write and forgets them when a flush commits.
//
// **WHILE THE STORE IS DOWN NOTHING COMMITS, SO THE NOTES HAVE A LIMIT.** Past
// it a write is no longer noted at its key: its generation joins one range of
// writes whose key is not known. A change that is refused later counts that
// whole range as its own, so every request that wrote in it is told to send
// its change again. Some of them were stored; none that was not is answered
// as done.
//
// It requires bunyan only and registers nothing.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'dirty_generations',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info' });

/** The generations of the writes that have not committed, by entry. */
class DirtyGenerations {
  /**
   * Creates an empty set of notes.
   *
   * @param {number} limit - how many generations are noted at a key
   */
  constructor(limit) {
    this.limit = limit;
    /** @type {Map<string, number[]>} */
    this.at = new Map();
    this.count = 0;
    /** @type {{ from: number, to: number } | null} */
    this.unplaced = null;
  }

  /**
   * Notes one write.
   *
   * @param {string} key - the entry's key, '' for a write that named none
   * @param {number} gen - its generation, never lower than the last one's
   * @returns {boolean} false when it is the first one past the limit
   */
  note(key, gen) {
    log.debug("Entering DirtyGenerations.note().");
    if (this.count >= this.limit) {
      const first = !this.unplaced;
      this.unplaced = { from: this.unplaced ? this.unplaced.from : gen,
                        to: gen };
      log.debug("Leaving DirtyGenerations.note(). Past the limit.");
      return !first;
    }
    const gens = this.at.get(key);
    if (gens) {
      gens.push(gen);
    } else {
      this.at.set(key, [gen]);
    }
    this.count += 1;
    log.debug("Leaving DirtyGenerations.note().");
    return true;
  }

  /**
   * The writes that may have changed an entry.
   *
   * @param {string} key - the entry's key
   * @param {number} [through] - the last generation asked about; omitted
   *   means every one
   * @returns {{ from: number, to: number }[]} ranges of generations
   */
  rangesAt(key, through) {
    log.debug("Entering DirtyGenerations.rangesAt().");
    const last = through === undefined ? Infinity : through;
    // A write that named no entry may have changed this one as well.
    const out = (this.at.get('') || []).concat(this.at.get(key) || [])
      .filter(function (gen) {
        return gen <= last;
      }).map(function (gen) {
        return { from: gen, to: gen };
      });
    if (this.unplaced && this.unplaced.from <= last) {
      out.push({ from: this.unplaced.from,
                 to: Math.min(this.unplaced.to, last) });
    }
    log.debug("Leaving DirtyGenerations.rangesAt(). " + out.length);
    return out;
  }

  /**
   * Forgets what a flush has committed.
   *
   * @param {number} through - the last generation it covered
   */
  committed(through) {
    log.debug("Entering DirtyGenerations.committed().");
    let count = 0;
    this.at.forEach((gens, key) => {
      const left = gens.filter(function (gen) {
        return gen > through;
      });
      count += left.length;
      if (left.length) {
        this.at.set(key, left);
      } else {
        this.at.delete(key);
      }
    });
    this.count = count;
    if (this.unplaced) {
      this.unplaced = this.unplaced.to <= through ? null
        : { from: Math.max(this.unplaced.from, through + 1),
            to: this.unplaced.to };
    }
    log.debug("Leaving DirtyGenerations.committed(). " + count + " left.");
  }

  /**
   * Adds a range to a bounded list of them. A list that is full joins its two
   * oldest into one that covers both, so none is dropped.
   *
   * @param {{ from: number, to: number, at: number,
   *   what?: string }[]} list - oldest first
   * @param {{ from: number, to: number, at: number,
   *   what?: string }} one - the newest
   * @param {number} limit - how many the list holds
   */
  static addRange(list, one, limit) {
    log.debug("Entering DirtyGenerations.addRange().");
    list.push(one);
    while (list.length > limit && list.length > 1) {
      const oldest = /** @type {any} */ (list.shift());
      list[0] = Object.assign({}, list[0], {
        from: Math.min(oldest.from, list[0].from),
        to: Math.max(oldest.to, list[0].to) });
    }
    log.debug("Leaving DirtyGenerations.addRange().");
  }
}

module.exports = DirtyGenerations;
