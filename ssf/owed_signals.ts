// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: owed_signals.ts
//
// ===========================================================================
// WHAT IS STILL OWED TO A SIGNAL THIS SERVICE RECEIVED (#62, #373): the
// reactions the `signal-response` policy could not be asked about, or could
// not decide on, when the event arrived.
//
// Two receivers take Security Event Tokens in: this service's own surfaces
// (`ssf_receivers.ts`) and a federation relationship's (`ssf_transmitters.ts`).
// Each accepts an event it verified, by push or by poll, and a transmitter
// that was told so does not send it again. So an event nobody decided on is
// kept HERE, in the unit that accepts it, and is asked about again by the
// scheduler job `ssf.owed-signals` until it has been answered. Refusing it
// instead would leave it to the transmitter to send it again, which RFC 8935
// does not oblige one to do; that is done only where it cannot be kept
// (`keep()` answering false).
//
// ---------------------------------------------------------------------------
// THE RULES.
//
// * **ONE ROW PER EVENT TOKEN AND RECEIVER**, `<receiver>|<jti>`, holding its
//   claims and, per event type, the reactions still undecided. What was
//   decided on arrival was taken then and is not on it. The token is not kept.
// * **ONE CALLER ANSWERS A RECEIVER'S ROWS AT A TIME**, of every node: a
//   cluster claim, given back when it is done.
// * **IN THE ORDER THEY HAPPENED, FOR ONE SUBJECT.** An account-enabled must
//   not be answered before the account-disabled it lifts. A row that stays
//   owed therefore holds back every later one about the same subject, and an
//   event that arrives while one about its subject waits joins the queue
//   (`waitingFor()`). Subjects do not hold each other back.
//
//   Arrival alone does not say it (#3263): a transmitter that pushes two at
//   once, or sends one again that failed, delivers them in any order, to any
//   worker of any node. So the events are asked first (`inOrder()`): when
//   each happened, if EVERY waiting one about the subject says so; else when
//   each token was issued (`iat`, which RFC 8417 requires). All or none,
//   because pairs compared by different rules can go round in a circle. Then
//   the time of arrival, and within a millisecond the count of the worker
//   that kept them, which orders that worker's own and nobody else's. Two
//   of one second and one millisecond at two workers have no order anybody
//   knows; every process takes them the same way round.
// * **EACH REACTION ONCE**: a second claim, per event and reaction, taken
//   before the act and kept. The lock alone is not enough, because the next
//   holder may not have applied the last one's deletes yet. A reaction whose
//   act then fails is not tried again: trying twice could take it twice.
//   `giveBack()` is for one that found it could not begin.
// * **WHAT BEGAN AFTER THE EVENT IS NOT ITS TO END.** Each receiver narrows a
//   late reaction to what was there when the event was received (`at`).
//
// A LIBRARY (rule 3): it registers no route, and requires neither receiver.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import clusterClaims = require('../cluster/cluster_claims');

type Json = any;

const ANSWERING = 'ssf.owed-answering';
const REACTION = 'ssf.owed-reaction';

// The most received signals one receiver of a realm keeps waiting to be
// decided on; one more is not accepted.
const LIMITS = { most: 10000 };
// How long one caller may be answering before another may, how long a
// reaction taken is remembered (the longest a cluster claim lives), and the
// oldest event answered: no longer than it is remembered.
const HANDLING_MS = 120 * 1000;
const KEEP_MS = 30 * 24 * 3600 * 1000;
const MAX_AGE_S = 29 * 24 * 3600;

// Per realm, and rare: a row is here only while nobody could decide on it.
const owed = realms.map({ persist: 'ssf.owedSignals' });

// Why each `<realm>|<receiver>` last still owed something, so that a run
// every minute says it once and not every minute. This process's own.
const said = new Map<string, string>();

interface OwedSignalsDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  clusterClaims: typeof clusterClaims;
  now: () => number;
  // Brings this process up to what the others have written.
  catchUp: () => Promise<unknown>;
  // Writes what this process has minted, answering `error` when it could not.
  flush: () => Promise<Json>;
}

/**
 * The received signals whose reactions could not be decided yet, and the one
 * way they are answered later.
 */
class OwedSignals {
  // This register's name on the rows it keeps, and how many it has kept: a
  // count is compared only with counts of the same name.
  private readonly keeper = helpers.randomId(8);
  private kept = 0;

  /**
   * Builds the register over its dependencies.
   *
   * @param deps - the logger, the error codes, the claims, a clock and the
   * change log's catch-up
   */
  constructor(private readonly deps: OwedSignalsDeps) {
    deps.log.debug("Entering OwedSignals.constructor().");
    deps.log.debug("Leaving OwedSignals.constructor().");
  }

  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): OwedSignalsDeps {
    helpers.log.debug("Entering OwedSignals.defaultDeps().");
    helpers.log.debug("Leaving OwedSignals.defaultDeps().");
    return { log: helpers.log, errorCodes: errorCodes,
      clusterClaims: clusterClaims,
      now: function (): number {
        return Date.now();
      },
      catchUp: function (): Promise<unknown> {
        return require('../persistence/persistence').syncNow();
      },
      flush: function (): Promise<Json> {
        return require('../persistence/persistence').flushMinted();
      } };
  }

  /**
   * Keeps an event until it can be decided on.
   *
   * @param row - `receiver`, `jti`, `claims`, `about` (what the event is
   * about, for the order), `pending` (event type URI → the reactions still
   * undecided, or null for every one), `blocked` (the types whose block was
   * made on arrival) and `why`
   * @returns false when as many wait as may, and it was not kept
   */
  keep(row: Json): boolean {
    const { log, errorCodes, now } = this.deps;
    log.debug("Entering OwedSignals.keep(). " + row.receiver);
    const key = row.receiver + '|' + row.jti;
    if (!owed.has(key) && this.full(row.receiver)) {
      log.error(errorCodes.tag('STS-SSF-0174') + 'ssf: ' +
                LIMITS.most + ' signals received by ' +
                row.receiver + ' are waiting to be decided on, which is as ' +
                'many as are kept; ' + row.jti + ' was not accepted.');
      log.debug("Leaving OwedSignals.keep(). Full.");
      return false;
    }
    owed.set(key, { receiver: String(row.receiver), jti: String(row.jti),
      at: now(), by: this.keeper, seq: ++this.kept,
      claims: row.claims, about: row.about || [],
      pending: row.pending, blocked: row.blocked || [],
      why: String(row.why || '') });
    log.debug("Leaving OwedSignals.keep().");
    return true;
  }

  /**
   * Waits until what is kept is in the store, for a caller about to tell a
   * transmitter that an event is accepted. Throws when it could not be
   * written.
   */
  async writtenDown(): Promise<void> {
    const { log, flush } = this.deps;
    log.debug("Entering OwedSignals.writtenDown().");
    const answer = await flush();
    if (answer && answer.error) {
      log.debug("Leaving OwedSignals.writtenDown(). Not written.");
      throw new Error(String(answer.error));
    }
    log.debug("Leaving OwedSignals.writtenDown().");
  }

  /**
   * Says whether as many events wait for a receiver as are kept.
   *
   * @param receiver - the receiver
   * @returns true when one more would not be kept
   */
  full(receiver: string): boolean {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.full(). " + receiver);
    const most = LIMITS.most;
    // Counted only where it could be so.
    const yes = owed.size >= most && this.rowsOf(receiver).length >= most;
    log.debug("Leaving OwedSignals.full(). " + yes);
    return yes;
  }

  /**
   * Says whether an event is waiting to be decided on.
   *
   * @param receiver - who received it
   * @param jti - the event token's id
   * @returns true while it waits
   */
  has(receiver: string, jti: string): boolean {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.has(). " + receiver);
    log.debug("Leaving OwedSignals.has().");
    return owed.has(receiver + '|' + jti);
  }

  /**
   * Says whether an event about the same subject is waiting, so that a later
   * one has to wait behind it.
   *
   * @param receiver - who received it
   * @param about - what the later event is about
   * @returns true when one waits
   */
  waitingFor(receiver: string, about: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.waitingFor(). " + receiver);
    const found = this.rowsOf(receiver).some(function (row: Json): boolean {
      return row.about.some(function (one: string): boolean {
        return about.indexOf(one) >= 0;
      });
    });
    log.debug("Leaving OwedSignals.waitingFor(). " + found);
    return found;
  }

  /**
   * The receivers something is waiting for in the ambient realm.
   *
   * @returns their names
   */
  receivers(): string[] {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.receivers().");
    const out: string[] = [];
    owed.forEach(function (row: Json): void {
      if (out.indexOf(row.receiver) < 0) {
        out.push(row.receiver);
      }
    });
    log.debug("Leaving OwedSignals.receivers(). " + out.length);
    return out;
  }

  /**
   * Forgets what waits for one receiver: everything, when it is gone, or one
   * event that was not accepted after all.
   *
   * @param receiver - the receiver
   * @param jti - the one event token's id, or absent for every one
   * @returns how many rows went
   */
  forget(receiver: string, jti?: string): number {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.forget(). " + receiver);
    const rows = this.rowsOf(receiver).filter(function (row: Json): boolean {
      return jti === undefined || row.jti === jti;
    });
    rows.forEach(function (row: Json): void {
      owed.delete(row.receiver + '|' + row.jti);
    });
    log.debug("Leaving OwedSignals.forget(). " + rows.length);
    return rows.length;
  }

  // One receiver's rows, in the order they arrived.
  private rowsOf(receiver: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.rowsOf(). " + receiver);
    const rows: Json[] = [];
    owed.forEach(function (row: Json): void {
      if (row.receiver === receiver) {
        rows.push(row);
      }
    });
    rows.sort(OwedSignals.byArrival);
    log.debug("Leaving OwedSignals.rowsOf(). " + rows.length);
    return rows;
  }

  // Which of two arrived first; the same answer in every process. A hot path
  // (a comparison of a sort): no debug pair.
  private static byArrival(a: Json, b: Json): number {
    const byText = function (x: string, y: string): number {
      return x < y ? -1 : x > y ? 1 : 0;
    };
    return a.at - b.at || byText(a.by || '', b.by || '') ||
      (a.seq || 0) - (b.seq || 0) || byText(a.jti, b.jti);
  }

  // When a row's token was issued, in seconds, or 0 where it does not say. A
  // hot path (every row of a run): no debug pair.
  private static issuedAt(row: Json): number {
    const iat = Number(row.claims && row.claims.iat);
    return Number.isFinite(iat) && iat > 0 ? iat : 0;
  }

  // When a row's event happened, in seconds, as its token says: its events'
  // `event_timestamp` where they agree, else the token's `toe` (RFC 8417
  // section 2.2). 0 where it does not say, and where it says a second after
  // the token's own issue, which cannot be: a clock or a unit is wrong. A hot
  // path (every row of a run): no debug pair.
  private static happenedAt(row: Json): number {
    const events = (row.claims && row.claims.events) || {};
    const stated = Object.keys(events).map(function (uri: string): number {
      return Number(events[uri] && events[uri].event_timestamp);
    });
    const agreed = stated.length > 0 && stated.every(function (one): boolean {
      return one > 0 && one === stated[0];
    });
    const at = agreed ? stated[0] : Number(row.claims && row.claims.toe);
    return at > 0 && Math.floor(at) <= OwedSignals.issuedAt(row) ? at : 0;
  }

  // One receiver's rows, given as they arrived, in the order to answer them:
  // those about one subject among themselves (IN THE ORDER THEY HAPPENED, at
  // the top), in the places they hold, so that no subject waits for another.
  private inOrder(rows: Json[]): Json[] {
    const { log } = this.deps;
    log.debug("Entering OwedSignals.inOrder().");
    // Rows that share a subject, directly or through a third, are one group.
    const parent = rows.map(function (_row: Json, i: number): number {
      return i;
    });
    const rootOf = function (i: number): number {
      let at = i;
      while (parent[at] !== at) {
        parent[at] = parent[parent[at]];
        at = parent[at];
      }
      return at;
    };
    const firstAbout = new Map<string, number>();
    rows.forEach(function (row: Json, i: number): void {
      row.about.forEach(function (one: string): void {
        const first = firstAbout.get(one);
        if (first === undefined) {
          firstAbout.set(one, i);
        } else {
          parent[rootOf(i)] = rootOf(first);
        }
      });
    });
    const groups = new Map<number, number[]>();
    rows.forEach(function (_row: Json, i: number): void {
      const root = rootOf(i);
      const group = groups.get(root);
      if (group) {
        group.push(i);
      } else {
        groups.set(root, [i]);
      }
    });
    const out = rows.slice();
    groups.forEach(function (places: number[]): void {
      if (places.length < 2) {
        return;
      }
      const timed = places.map(function (i: number): Json {
        return { row: rows[i], happened: OwedSignals.happenedAt(rows[i]),
                 issued: OwedSignals.issuedAt(rows[i]) };
      });
      const allSay = function (what: string): boolean {
        return timed.every(function (one: Json): boolean {
          return one[what] > 0;
        });
      };
      const happened = allSay('happened');
      const issued = allSay('issued');
      timed.sort(function (a: Json, b: Json): number {
        return (happened ? a.happened - b.happened : 0) ||
          (issued ? a.issued - b.issued : 0) ||
          OwedSignals.byArrival(a.row, b.row);
      });
      places.forEach(function (place: number, i: number): void {
        out[place] = timed[i].row;
      });
    });
    log.debug("Leaving OwedSignals.inOrder(). " + groups.size);
    return out;
  }

  /**
   * Sets out to take one reaction to an event that waited: true for one
   * caller of every node.
   *
   * @param row - the row
   * @param uri - the event type
   * @param reaction - the reaction
   * @returns a promise of `{ mine }`, with `handle` when it is this caller's
   * and `why` when the claims could not be asked
   */
  async claim(row: Json, uri: string, reaction: string): Promise<Json> {
    const { log, clusterClaims } = this.deps;
    log.debug("Entering OwedSignals.claim(). " + reaction);
    const got: Json = await clusterClaims.claim({ scope: REACTION,
      value: [row.receiver, row.jti, uri, reaction].join('|'),
      ttlMs: KEEP_MS });
    log.debug("Leaving OwedSignals.claim(). " + got.ok);
    return got.ok ? { mine: true, handle: got.handle }
      : { mine: false, why: got.reason === 'used' ? '' :
          'the claim store could not be asked (' +
          (got.why || 'no reason given') + ')' };
  }

  /**
   * Gives a claimed reaction back, because nothing of it was done.
   *
   * @param claimed - what `claim()` answered
   * @returns a promise of nothing
   */
  async giveBack(claimed: Json): Promise<void> {
    const { log, clusterClaims } = this.deps;
    log.debug("Entering OwedSignals.giveBack().");
    await clusterClaims.release(claimed.handle);
    log.debug("Leaving OwedSignals.giveBack().");
  }

  /**
   * Answers what waits for one receiver in the ambient realm, in order.
   *
   * @param receiver - the receiver
   * @param act - decides on one row and takes what is permitted; answers
   * `{ pending, why }`, `pending` what is still undecided, null for nothing.
   * Its second argument is the run's own map, for what the policy said to a
   * question another row asks as well
   * @returns a promise of `{ answered, owed }`
   */
  async answer(receiver: string,
               act: (row: Json, asked: Map<string, Json>) => Promise<Json>):
    Promise<Json> {
    const { log, clusterClaims, now } = this.deps;
    log.debug("Entering OwedSignals.answer(). " + receiver);
    const out = { answered: 0, owed: this.rowsOf(receiver).length };
    if (!out.owed) {
      log.debug("Leaving OwedSignals.answer(). Nothing waits.");
      return out;
    }
    const lock: Json = await clusterClaims.claim({ scope: ANSWERING,
      value: receiver, ttlMs: HANDLING_MS });
    if (!lock.ok) {
      if (lock.reason !== 'used') {
        this.stillOwed(receiver, out.owed, 'the claim store could not be ' +
                       'asked (' + (lock.why || 'no reason given') + ')');
      }
      log.debug("Leaving OwedSignals.answer(). Not ours now.");
      return out;
    }
    let why = '';
    try {
      const until = now() + HANDLING_MS / 2;
      await this.deps.catchUp();
      const rows = this.inOrder(this.rowsOf(receiver));
      out.owed = rows.length;
      const behind: string[] = [];
      const asked = new Map<string, Json>();
      for (const row of rows) {
        // Thousands may wait, and a row need not wait for anything itself.
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
        // The lock runs out, so what is left goes to the next run.
        if (now() > until) {
          break;
        }
        const held = row.about.some(function (one: string): boolean {
          return behind.indexOf(one) >= 0;
        });
        const left = held ? row : await this.answerOne(row, function (one) {
          return act(one, asked);
        });
        if (left) {
          behind.push(...row.about);
          why = why || left.why;
        } else {
          out.owed--;
          out.answered++;
        }
      }
    } finally {
      await clusterClaims.release(lock.handle);
    }
    if (out.owed) {
      this.stillOwed(receiver, out.owed, why || 'the run ended first');
    } else {
      said.delete(realms.currentId() + '|' + receiver);
    }
    log.debug("Leaving OwedSignals.answer(). " + JSON.stringify(out));
    return out;
  }

  // One row: null when it is done with, else what it is now.
  private async answerOne(row: Json, act: (row: Json) => Promise<Json>):
    Promise<Json> {
    const { log, errorCodes, now } = this.deps;
    log.debug("Entering OwedSignals.answerOne(). " + row.jti);
    const key = row.receiver + '|' + row.jti;
    if (now() - row.at > MAX_AGE_S * 1000) {
      // Past this the claims that keep a reaction to once are gone.
      log.error(errorCodes.tag('STS-SSF-0175') + 'ssf: ' + row.jti +
                ' from ' + row.receiver + ' waited ' +
                MAX_AGE_S + ' seconds to be ' +
                'decided on and is given up: ' + row.why);
      owed.delete(key);
      log.debug("Leaving OwedSignals.answerOne(). Given up.");
      return null;
    }
    let left: Json = null;
    try {
      left = await act(row);
    } catch (e) {
      log.debug("Caught in OwedSignals.answerOne(): " +
                ((e && e.message) || e));
      left = { pending: row.pending, why: String((e && e.message) || e) };
    }
    if (!left.pending) {
      owed.delete(key);
      log.debug("Leaving OwedSignals.answerOne(). Answered.");
      return null;
    }
    const now_ = Object.assign({}, row, { pending: left.pending,
                                          why: String(left.why || '') });
    if (JSON.stringify(now_) !== JSON.stringify(row)) {
      owed.set(key, now_);
    }
    log.debug("Leaving OwedSignals.answerOne(). Still owed.");
    return now_;
  }

  private stillOwed(receiver: string, count: number, why: string): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering OwedSignals.stillOwed().");
    const key = realms.currentId() + '|' + receiver;
    if (said.get(key) === why) {
      log.debug("Leaving OwedSignals.stillOwed(). Said before.");
      return;
    }
    said.set(key, why);
    log.warn(errorCodes.tag('STS-SSF-0173') + 'ssf: ' + count + ' signal(s) ' +
             'received by ' + receiver + ' are still to be decided on: ' +
             why + '.');
    log.debug("Leaving OwedSignals.stillOwed().");
  }
}

const slot = new InstanceSlot<OwedSignals>(
  'ssf/owed_signals',
  () => new OwedSignals(OwedSignals.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The received signals whose reactions could not be decided yet. A library;
 * the functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  OwedSignals: OwedSignals,
  LIMITS: LIMITS,
  installInstance: (instance: OwedSignals): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  keep: slot.forward('keep'),
  writtenDown: slot.forward('writtenDown'),
  full: slot.forward('full'),
  has: slot.forward('has'),
  waitingFor: slot.forward('waitingFor'),
  receivers: slot.forward('receivers'),
  forget: slot.forward('forget'),
  claim: slot.forward('claim'),
  giveBack: slot.forward('giveBack'),
  answer: slot.forward('answer')
};
