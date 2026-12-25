// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_store.ts
//
// ---------------------------------------------------------------------------
// WHERE THE AGENT REGISTERS KEEP THEIR ROWS (#3028).
//
// Agent hosts, their sessions, restriction holds and workload-evidence
// links were each a Map in one process. Another request worker or
// another cluster node never saw a row, and a restart lost it. This is
// the one shape they share, and `common/CLAUDE.md` (*agent_store.ts*)
// says how to move another register onto it.
//
// `shared()` is `realms.map()` with the options those rows need. The
// ambient realm chooses the partition. The rows are held whole in every
// process, so a `lookup()` is a Map read and not a query; they are
// sealed and written behind the request, and the cluster's barriers
// answer a write only after its commit and serve a later request only
// after applying it. A realm's removal purges them.
//
// `local()` is the same interface over a Map, for a test. Production
// code never builds one: a register that is given no store uses the
// shared one, so a forgotten argument cannot make a private copy.
//
// FOUR RULES A ROW FOLLOWS.
//   1. It is never edited in place. An edit nobody `set()` is not
//      journalled, so no other process hears of it. `change()` copies
//      the row, edits the copy and sets it.
//   2. Two processes may write one key. `mergeRow` says what the two
//      become. It is pure, gives the same row from either side, and
//      gives it again when merged with either side again.
//   3. A lookup on a request goes through `indexBy`, never `all()`. A full
//      store that makes room files its rows by the hour (`hourOf()`) and
//      drops at most `BATCH` of the oldest (`oldest()`); the job walks.
//   4. Requests that have nothing to do with each other write no row in
//      common. A write on a row another open request wrote waits for it,
//      and two that wait for each other cost one a 503. Something that
//      happened is a row of its own (`agent_correlation.ts`); a count on a
//      row many requests use is a `touch()`.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import realms = require('./realms');
import CommonProperties = require('./properties');
import writeScope = require('../persistence/write_scope');

/** What the three registers' rows are: JSON, and nothing else. */
type Row = object;

interface StoreOptions<T extends Row> {
  /** The handle the rows are stored under. */
  persist: string;
  /** The index keys one row is filed under. */
  indexBy?(row: T, key: string): string[];
  /** What two processes' copies of one row become. */
  mergeRow?(mine: T, theirs: T): T;
  /** A deleted key is never written again. Random keys only. */
  tombstone?: boolean;
  /** When the row is dead, in epoch milliseconds. */
  expiresAt?(row: T, key: string): number | null;
}

interface Rows<T extends Row> {
  readonly size: number;
  get(key: string): T | undefined;
  set(key: string, row: T): unknown;
  delete(key: string): boolean;
  values(): Iterable<T>;
  lookup(indexKey: string): string[];
  lookupCount(indexKey: string): number;
  lookupFirst(indexKey: string, limit: number): string[];
}

const HOUR_MS = 60 * 60 * 1000;

/**
 * The rows of one agent register, per trust realm (#3028).
 */
class AgentStore<T extends Row> {
  /** The most rows a full store drops at one write. */
  static readonly BATCH = CommonProperties.AGENT_STORE_BATCH;

  /**
   * Wraps one set of rows. Use `shared()` or `local()`.
   *
   * @param rows - answers the ambient realm's rows
   * @param handle - the handle they are stored under, or '' for a test's
   */
  private constructor(private readonly rows: () => Rows<T>,
                      private readonly handle: string) {
    helpers.log.debug("Entering AgentStore.constructor().");
    helpers.log.debug("Leaving AgentStore.constructor().");
  }

  /**
   * The rows every process shares. Called once per handle, when the
   * register's module loads.
   *
   * @param options - the handle, the index, the merge and the expiry
   * @returns the store
   */
  static shared<R extends Row>(options: StoreOptions<R>): AgentStore<R> {
    helpers.log.debug("Entering AgentStore.shared().");
    const map = realms.map(Object.assign({ mergeOnApply: true },
      options)) as unknown as Rows<R>;
    helpers.log.debug("Leaving AgentStore.shared().");
    return new AgentStore<R>(function (): Rows<R> {
      return map;
    }, options.persist);
  }

  /**
   * Rows of this object alone, for a test. Two registers given the
   * same one see the same rows, as two processes do.
   *
   * @param options - the shared store's options; the handle is unused
   * @param realm - names the partition; omitted is the ambient realm
   * @returns the store
   */
  static local<R extends Row>(options: StoreOptions<R>,
      realm?: () => string): AgentStore<R> {
    helpers.log.debug("Entering AgentStore.local().");
    const parts = new Map<string, Rows<R>>();
    const current = realm || function (): string {
      return String(realms.currentId());
    };
    helpers.log.debug("Leaving AgentStore.local().");
    return new AgentStore<R>(function (): Rows<R> {
      const id = current();
      let part = parts.get(id);
      if (!part) {
        part = AgentStore.partition(options);
        parts.set(id, part);
      }
      return part;
    }, '');
  }

  /**
   * One realm's rows of a local store, indexed.
   *
   * @param options - the store's options
   * @returns the rows
   */
  private static partition<R extends Row>(options: StoreOptions<R>):
      Rows<R> {
    helpers.log.debug("Entering AgentStore.partition().");
    const held = new Map<string, R>();
    const index = new Map<string, Set<string>>();
    // Hot path in a test that fills a store: no Entering/Leaving pairs.
    const file = function (key: string, row: R, add: boolean): void {
      (options.indexBy ? options.indexBy(row, key) : [])
        .forEach(function (one) {
          const keys = index.get(one) || new Set<string>();
          index.set(one, keys);
          if (add) {
            keys.add(key);
          } else {
            keys.delete(key);
          }
        });
    };
    const drop = function (key: string): boolean {
      const old = held.get(key);
      if (old) {
        file(key, old, false);
      }
      return held.delete(key);
    };
    helpers.log.debug("Leaving AgentStore.partition().");
    return {
      get size(): number {
        return held.size;
      },
      get: function (key: string): R | undefined {
        return held.get(key);
      },
      set: function (key: string, row: R): void {
        const old = held.get(key);
        if (old) {
          file(key, old, false);
        }
        held.set(key, row);
        file(key, row, true);
      },
      delete: drop,
      values: function (): Iterable<R> {
        return held.values();
      },
      lookup: function (indexKey: string): string[] {
        return Array.from(index.get(indexKey) || []);
      },
      lookupCount: function (indexKey: string): number {
        return (index.get(indexKey) || new Set()).size;
      },
      lookupFirst: function (indexKey: string, limit: number): string[] {
        const out: string[] = [];
        for (const key of index.get(indexKey) || []) {
          if (out.length >= limit) {
            break;
          }
          out.push(key);
        }
        return out;
      }
    };
  }

  // The methods below run on every agent token, some of them several
  // times: no Entering/Leaving pair, which would drown the log.

  /**
   * One row, as stored. The caller reads it and never edits it.
   *
   * @param key - the row's key
   * @returns the row, or null
   */
  get(key: string): T | null {
    return this.rows().get(key) || null;
  }

  /**
   * Writes one row.
   *
   * @param key - the row's key
   * @param row - the whole row, which the store now owns
   */
  put(key: string, row: T): void {
    this.rows().set(key, row);
  }

  /**
   * Copies a row, edits the copy and writes it.
   *
   * @param key - the row's key
   * @param edit - changes the copy
   * @returns the row written, or null when there is none
   */
  change(key: string, edit: (row: T) => void): T | null {
    const held = this.get(key);
    if (!held) {
      return null;
    }
    const copy = JSON.parse(JSON.stringify(held)) as T;
    edit(copy);
    this.put(key, copy);
    return copy;
  }

  /**
   * `change()` for what a request only counts or notes on a row that others
   * use at the same time. It is no part of the request's unit of work, so no
   * request waits for another over it, and it stands if the request is
   * rolled back. Over a row an open request has written it is a `change()`.
   *
   * @param key - the row's key
   * @param edit - changes the copy
   * @returns the row written, or null when there is none
   */
  touch(key: string, edit: (row: T) => void): T | null {
    let out: T | null = null;
    const write = (): void => {
      out = this.change(key, edit);
    };
    if (this.handle) {
      writeScope.touch('m', [this.handle, String(realms.currentId()), key]
        .join('\0'), write);
    } else {
      write();
    }
    return out;
  }

  /**
   * Removes one row.
   *
   * @param key - the row's key
   */
  remove(key: string): void {
    this.rows().delete(key);
  }

  /**
   * The keys filed under one index key, oldest filing first.
   *
   * @param indexKey - a key `indexBy` answers
   * @returns the row keys
   */
  keys(indexKey: string): string[] {
    return this.rows().lookup(indexKey);
  }

  /**
   * How many rows are filed under one index key. None is copied.
   *
   * @param indexKey - a key `indexBy` answers
   * @returns the count
   */
  count(indexKey: string): number {
    return this.rows().lookupCount(indexKey);
  }

  /**
   * The first keys filed under one index key.
   *
   * @param indexKey - a key `indexBy` answers
   * @param limit - the most to answer
   * @returns the row keys
   */
  first(indexKey: string, limit: number): string[] {
    return this.rows().lookupFirst(indexKey, limit);
  }

  /**
   * The index key of the hour an instant is in, for `indexBy`.
   *
   * @param at - epoch milliseconds
   * @returns the key
   */
  static hourOf(at: number): string {
    return 'hour:' + Math.floor(at / HOUR_MS);
  }

  /**
   * The keys of the oldest rows, for a store that files each under
   * `hourOf()`. It reads one count an hour and the rows it answers, so a
   * full store costs a write no more than a small one does.
   *
   * @param from - no row is older than this
   * @param to - nor newer than this
   * @param limit - the most to answer
   * @returns the row keys, an older hour's before a newer one's
   */
  oldest(from: number, to: number, limit: number): string[] {
    const out: string[] = [];
    for (let at = from; at < to + HOUR_MS && out.length < limit;
      at += HOUR_MS) {
      out.push(...this.first(AgentStore.hourOf(at), limit - out.length));
    }
    return out;
  }

  /**
   * How many rows a store that is full drops at once: a tenth of what it
   * may hold, and never more than `BATCH`.
   *
   * @param cap - the most it holds
   * @returns the number
   */
  static batchOf(cap: number): number {
    return Math.min(AgentStore.BATCH, Math.max(1, Math.ceil(cap / 10)));
  }

  /**
   * How many rows the ambient realm holds.
   *
   * @returns the count
   */
  size(): number {
    return this.rows().size;
  }

  /**
   * Every row of the ambient realm, for a console list or the scheduler's
   * clean-up. Never on a token request.
   *
   * @returns the rows, as stored
   */
  all(): T[] {
    return Array.from(this.rows().values());
  }

  /**
   * The later of two values that each carry a write count, for a
   * `mergeRow`. A tie is settled by the text, so both processes
   * choose the same one.
   *
   * @param mine - this process's value and its count
   * @param theirs - the other's
   * @returns one of the two
   */
  static later<V>(mine: { rev: number, value: V },
      theirs: { rev: number, value: V }): { rev: number, value: V } {
    if (mine.rev !== theirs.rev) {
      return mine.rev > theirs.rev ? mine : theirs;
    }
    return JSON.stringify(mine.value) >= JSON.stringify(theirs.value)
      ? mine : theirs;
  }

  /**
   * Two lists as one, without repeats, in one order whichever side
   * asks.
   *
   * @param mine - this process's list
   * @param theirs - the other's
   * @returns the union
   */
  static union(mine: string[], theirs: string[]): string[] {
    const first = JSON.stringify(mine) >= JSON.stringify(theirs);
    const a = first ? mine : theirs;
    const b = first ? theirs : mine;
    // The longer list first when it holds the shorter, so the order a
    // row was built in survives a merge with its own earlier copy.
    const whole = a.length >= b.length ? a.concat(b) : b.concat(a);
    return Array.from(new Set(whole));
  }
}

export = AgentStore;
