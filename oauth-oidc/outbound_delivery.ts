// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: outbound_delivery.ts
//
// ===========================================================================
// ONE DURABLE, COORDINATED OUTBOUND DELIVERY QUEUE, FOR EVERY KIND OF THING
// THIS SERVICE POSTS TO A RELYING PARTY'S REGISTERED ADDRESS (#151,
// 2026-09-26).
//
// Three things are sent server to server to an address a client registered:
// a Back-Channel Logout Token (`backchannel_logout.ts`, #36), a CIBA ping or
// push (`ciba.ts`, #131), and an OpenID Provider Command Token
// (`provider_commands.ts`, #151). The first was built durable and
// coordinated; the second was a thinner copy of the same idea without the
// fence, the merge, retention, a summary line, an audit row or a retry by
// hand; the third would have been a third copy. rcbj's answer on #151 was
// ONE library, and this is it — the machinery `backchannel_logout.ts`
// argued in its header, lifted out without changing a rule:
//
// **1. A DELIVERY IS A ROW, AND THE ROW IS THE RETRY.** Each kind declares
// its own per-realm store (`realms.map`, persisted, TOMBSTONED, merged by
// `mergeRow` below) at its own declaration — the store rule is the realm
// rule, and this file declares none — and hands it in. State, attempt
// count, when it is next due and whatever the kind needs to resend are on
// the row, so a restarted process or another node picks it up.
//
// **2. EXACTLY ONE PROCESS SENDS EACH ATTEMPT: A CLAIM WITH A LEASE, AND THE
// CLAIM'S TIME IS THE FENCE.** `cluster_claims.claim()` on (delivery,
// generation, attempt number); the winner writes the attempt in flight,
// sends, and records the outcome only while its fence still stands. A row's
// copies are ordered by (generation, attempt, fence, final over pending,
// last update) — `compareRows()` — so a process that paused past its lease
// loses to the one that took over.
//
// **3. IT GOES OUT THROUGH THE OUTBOUND POLICY.** `federation_http`'s
// `deliverForm()` / `deliverJson()` — the kill switch, https with the
// certificate verified, no redirect, a private address dialled and pinned
// when security.outboundAllowedHosts admits it, a literal public IP and a
// cloud metadata address refused, the cap.
//
// **4. ONLY WHAT IS WORTH REPEATING IS RETRIED**: a timeout, a connection
// failure, 5xx, 408, 429 — with a doubling backoff, a retry of this
// process's own at the due time, and the kind's sweep job as the net. A final
// failure is a DEAD LETTER with its code, sent again only when an operator
// asks (`retry()`), which starts a new GENERATION. A row pending past the
// retention is dead-lettered, so nothing is pending for ever.
//
// **5. LOGGING IS A SUMMARY**: the kind writes one audit row when a delivery
// finishes (`onFinish`). A dead letter or a deferred delivery is one warning
// per kind per realm per summary interval. A count with neither is info at
// this call and debug while the sweep is a scheduler job.
//
// **6. WHAT WAS SENT LEAVES THE ROW ONCE IT LANDS (#614).** Until a delivery
// is `sent`, its `token` and `body` are on the row because a retry has to
// send the SAME bytes — the same signed Logout Token or Command Token, the
// same CIBA push with its tokens in it. Once it is `sent` nothing sends them
// again (an operator's retry is of a dead letter only), so `finish()` puts
// their digests (`tokenDigest`, `bodyDigest`, `crypto.credentialDigest()`)
// in their place and the row keeps its jti, its status and its history. A
// DEAD LETTER keeps both, because an operator's retry resends it. Until #614
// every landed row kept a whole token — a CIBA push's whole token response
// — for the kind's retention.
//
// WHAT A KIND SUPPLIES (`DeliveryKind`): its store, its claim scope, the
// address attribute the outbound policy reads, whether the body is a form or
// JSON, its settings' keys, its error codes, `prepare()` (the body, signing
// a token if it must), optionally `judge()` (a success that is not simply
// 2xx — a Provider Command's answer is read), `onFinish()`, `onRetry()`,
// and its sweep job.
//
// It is a LIBRARY (rule 3): it registers no route, and each kind registers
// its own sweep job through `scheduleSweep()`.
// ===========================================================================

import os = require('os');
import helpers = require('../common/helpers');
// `credentialDigest()` for what a landed delivery keeps of what it sent
// (#614). A leaf library.
import stsCrypto = require('../common/crypto');
// This thread's identity (#364): a request worker is a thread of this
// process, so the pid alone no longer tells two of them apart.
import WorkerChannel = require('../common/worker_channel');
import HttpStatus = require('../common/http_status');
import writeScope = require('../persistence/write_scope');

type Json = any;

// The states a delivery passes through.
/**
 * The states a delivery passes through: `pending`, `sent` and `dead`.
 */
const STATES = ['pending', 'sent', 'dead'];

// This process's name on a row it is sending, for the console.
/**
 * This process's name, written on a row it is sending.
 */
const HOLDER = os.hostname() + ':' + WorkerChannel.processTag();

// The configuration keys a kind's numbers are read from.
interface DeliverySettings {
  attempts: string;
  timeoutMs: string;
  backoffMs: string;
  leaseMs?: string;
  retentionS: string;
  maxRows: string;
  concurrency: string;
  summaryS: string;
}

// A kind's error codes, by what happened.
interface DeliveryCodes {
  outboundOff: string;
  url: string;
  internal: string;
  unresolved: string;
  redirect: string;
  build: string;
  timeout: string;
  network: string;
  status400: string;
  status: string;
  deferred: string;
  stale: string;
  summary: string;
  sweepFailed: string;
  retry: string;
  // A sweep this process could not catch up for (`beforeAttempts`).
  behind?: string;
}

// What `prepare()` answers: the body (a form or a JSON value), any headers,
// and fields to write back on the row (a signed token, say) before sending.
interface Prepared {
  body: Json;
  headers?: Record<string, string>;
  patch?: Json;
}

// What `judge()` answers about a result: success or not, the code and a
// sentence, whether a failure is worth another attempt, and fields to write.
interface Judgement {
  ok: boolean;
  code?: string;
  why?: string;
  retry?: boolean;
  patch?: Json;
}

interface DeliveryKind {
  // For log lines: "back-channel logout", "CIBA notification", ...
  label: string;
  // The per-realm store the kind declared.
  store: Json;
  attemptScope: string;
  attribute: string;
  body: 'form' | 'json';
  keepBody?: boolean;
  settings: DeliverySettings;
  codes: DeliveryCodes;
  // Where dead letters are listed, for the summary line.
  deadLetterHint: string;
  prepare(row: Json): Promise<Prepared>;
  // HOW IT IS SENT, when it is not an HTTP POST to a registered address
  // through the outbound policy (#98): the inter-cell kind sends over the
  // mutual-TLS channel between cells, which is not a public address and must
  // not be held to the internal-address refusal. Answers what
  // `federation_http` would — `{ ok, status, kind, why }`.
  send?(row: Json, prepared: Prepared,
        options: { timeoutMs: number }): Promise<Json>;
  judge?(result: Json, row: Json): Judgement | null;
  // THE WAIT BEFORE A RETRY, when the kind's is not the plain doubling of
  // `backoffMs`: the outbound SCIM client's is jittered, capped and honours a
  // Retry-After (#552). `n` is the attempt that failed; `row` carries the
  // judgement's patch.
  backoff?(n: number, row: Json): number;
  // A PENDING ROW THE SWEEP MUST NOT ATTEMPT YET although it is due: a time
  // after `at` holds it. The outbound SCIM client holds a paused client's
  // rows (#552). An operator's retry is not held.
  holdUntil?(row: Json, at: number): number;
  // A LANE a row is attempted in, with its own limit inside the kind's
  // concurrency (#553): the outbound SCIM client's per-client budget in a
  // service deployed as cells, `scimClient.concurrency` split across the
  // cells pushing to that client. null, or no hook, is no lane.
  laneOf?(row: Json): { key: string; limit: number } | null;
  // BEFORE A SWEEP ATTEMPTS THE ROWS IT FOUND DUE in a realm, awaited: the
  // outbound SCIM client's read barrier (run #500), because its rows carry
  // no data and the send reads the entry a row was queued for, which must
  // have arrived in this process first. A failure here never stops the
  // sweep; `false` says this process could not catch up.
  beforeAttempts?(realmId: string, due: number):
    Promise<boolean | void> | boolean | void;
  // A ROW NOT ATTEMPTED WHILE THIS PROCESS IS BEHIND (#1906): asked of a due
  // row after `beforeAttempts` answered false. True leaves it for the next
  // sweep, so a barrier that keeps failing does not send it again and again.
  awaitsBarrier?(row: Json): boolean;
  // WHAT AN ATTEMPT WRITES ON THE ROW AS IT STARTS (#1906). `seen` is the row
  // as it stood BEFORE `beforeAttempts` ran, so everything on it can be read
  // in this process by now; null where that is not known. The outbound SCIM
  // client records the changes the send covers.
  onAttempt?(row: Json, seen: Json | null): Json;
  // A LANDED ROW THE SWEEP FOUND, that may still owe a delivery (#1906): the
  // row queued again, or null. The outbound SCIM client's rows are updated
  // by one node while another sends them, and the merge is where the two
  // meet, after the sender's `onFinish` has run.
  renew?(row: Json): Json | null;
  onFinish?(row: Json, state: string, code: string, why: string): void;
  // Before an operator's retry: a refusal, or fields to refresh.
  onRetry?(row: Json): { problem?: string; patch?: Json };
  viewExtra?(row: Json): Json;
  searchText?(row: Json): string;
  sweepJob: { id: string; title: string; describe: string; owner: string;
              everySetting: string };
  // Extra per-realm work the kind's sweep does (CIBA's request expiry).
  onSweepRealm?(realmId: string): Promise<Json> | Json;
}

interface DeliveryDeps {
  log: typeof helpers.log;
  config: Json;
  realms: Json;
  errorCodes: Json;
  fedHttp: Json;
  claims: Json;
  now: () => number;
  later: (fn: () => void, ms: number) => void;
  // Resolves once this process's writes so far have committed, where another
  // node could be asked about them (cluster/cluster_barrier.js).
  beforeSend?: () => Promise<Json>;
}

interface ListOptions {
  state?: string;
  since?: number;
  q?: string;
  where?: (row: Json) => boolean;
}

// ---------------------------------------------------------------------------
// WHICH OF TWO COPIES OF A ROW IS NEWER — the stores' `mergeRow`, and the
// comparison every write here makes. A total order, so the merge is pure and
// converges; ties keep the STORED copy.
// ---------------------------------------------------------------------------
function rankOf(row: Json): number[] {
  helpers.log.debug("Entering rankOf().");
  const r = row || {};
  const at = Math.max(Number(r.attempts) || 0, Number(r.inFlight) || 0);
  helpers.log.debug("Leaving rankOf().");
  return [Number(r.generation) || 0, at, Number(r.fenceAt) || 0,
          r.state === 'pending' ? 0 : 1, Number(r.updatedAt) || 0];
}

/**
 * Orders two copies of a delivery row by generation, attempt, fence, final over
 * pending, and last update: a total order, so the merge converges.
 *
 * @param a - one copy
 * @param b - the other copy
 * @returns -1, 0 or 1
 */
function compareRows(a: Json, b: Json): number {
  helpers.log.debug("Entering compareRows().");
  const x = rankOf(a);
  const y = rankOf(b);
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) {
      helpers.log.debug("Leaving compareRows().");
      return x[i] < y[i] ? -1 : 1;
    }
  }
  helpers.log.debug("Leaving compareRows(). Equal.");
  return 0;
}

// For a kind's store declaration: `realms.map({ ..., mergeRow })`.
/**
 * Merges two copies of a row by keeping the newer, for a kind's store
 * declaration; a tie keeps the stored copy.
 *
 * @param mine - the stored copy
 * @param theirs - the incoming copy
 * @returns the copy that stands
 */
function mergeRow(mine: Json, theirs: Json): Json {
  helpers.log.debug("Entering mergeRow().");
  helpers.log.debug("Leaving mergeRow().");
  return compareRows(mine, theirs) > 0 ? mine : theirs;
}

// The fields every delivery row carries, fresh.
/**
 * Returns the generic fields every new delivery row carries, pending and due at
 * the given time.
 *
 * @param at - the time, in milliseconds
 * @returns the fields
 */
function freshFields(at: number): Json {
  helpers.log.debug("Entering freshFields().");
  helpers.log.debug("Leaving freshFields().");
  return { state: 'pending', generation: 1, attempts: 0, inFlight: 0,
           fenceAt: 0, holder: '', status: 0, errorCode: '', why: '',
           queuedAt: at, nextAttemptAt: at, lastAttemptAt: 0, finishedAt: 0,
           updatedAt: at };
}

/**
 * One durable, coordinated queue of deliveries to relying parties' registered
 * addresses (#151), used by Back-Channel Logout, CIBA and OpenID Provider
 * Commands, each as a kind.
 *
 * A delivery is a row; exactly one process sends each attempt, under a claim
 * whose time is the fence; it goes out through the outbound policy; only what
 * is worth repeating is retried, and a final failure is a dead letter until an
 * operator retries it.
 */
class OutboundDelivery {
  /**
   * The states a delivery passes through.
   */
  static readonly STATES = STATES;
  // Per realm, what this process did since its last summary line.
  private readonly tallies = new Map<string, Json>();
  private readonly lastSummaryAt = new Map<string, number>();
  // When a sweep that could not catch up was last logged, and since then the
  // sweeps and the rows left waiting (#1906).
  private behindLoggedAt = 0;
  private behindSweeps = 0;
  private behindRows = 0;
  // Attempts in flight in this process for this kind.
  private inFlightHere = 0;
  // Attempts in flight in this process per lane (`laneOf`).
  private readonly laneInFlight = new Map<string, number>();

  /**
   * Builds a queue for one kind of delivery.
   *
   * @param kind - the kind: its label, per-realm store, claim scope, body
   *   format, settings, error codes, sweep job and hooks
   * @param deps - the logger, settings, realms, error codes, cluster claims,
   *   outbound HTTP, clock and other modules the queue uses
   */
  constructor(private readonly kind: DeliveryKind,
              private readonly deps: DeliveryDeps) {
    deps.log.debug("Entering OutboundDelivery.constructor(). " + kind.label);
    deps.log.debug("Leaving OutboundDelivery.constructor().");
  }

  // The real modules, less the kind's own.
  // Rule 2 of cluster/cluster_barrier.js for a message: resolves once this
  // process's writes so far have committed (at once outside active-active).
  // The barrier is required LAZILY, as the rest of the store is from here.
  /**
   * Resolves once this process's writes so far have committed, before a message
   * is sent (at once outside active-active).
   *
   * @returns a promise that settles when they have
   */
  static commitBeforeSending(): Promise<Json> {
    helpers.log.debug("Entering OutboundDelivery.commitBeforeSending().");
    helpers.log.debug("Leaving OutboundDelivery.commitBeforeSending().");
    return require('../cluster/cluster_barrier').commitBeforeSending();
  }

  /**
   * Returns the real modules, less the kind's own.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): DeliveryDeps {
    helpers.log.debug("Entering OutboundDelivery.defaultDeps().");
    helpers.log.debug("Leaving OutboundDelivery.defaultDeps().");
    return {
      log: helpers.log,
      config: require('../common/config'),
      realms: require('../common/realms'),
      errorCodes: require('../common/error_codes'),
      fedHttp: require('../federation/federation_http'),
      claims: require('../cluster/cluster_claims'),
      beforeSend: OutboundDelivery.commitBeforeSending,
      now: function (): number {
        return Date.now();
      },
      later: OutboundDelivery.later
    };
  }

  // A retry of this process's own at a row's due time: a delay inside one
  // operation, which root CLAUDE.md's scheduler rule leaves where it is.
  // ASKED AGAIN IN #2220 (the ASVS 5.0.0 L3 dependency review), and it stays
  // a timer: it is armed by the attempt that failed, for that one row, and
  // fires once. The kind's sweep is ALREADY a scheduler job and is the net
  // for a process that stops before its timer fires; moving the retry onto
  // the scheduler would only make it land up to a sweep interval late. It is
  // recorded as a retry delay in tests/no_periodic_timers.js.
  /**
   * Schedules this process's own retry of a row at its due time.
   *
   * @param fn - what to run
   * @param ms - the delay, in milliseconds
   */
  static later(fn: () => void, ms: number): void {
    helpers.log.debug("Entering OutboundDelivery.later().");
    const timer = setTimeout(fn, Math.max(0, ms));
    // Never the reason a process that is shutting down stays up.
    if (timer && typeof timer.unref === 'function') {
      timer.unref();
    }
    helpers.log.debug("Leaving OutboundDelivery.later().");
  }

  private setting(key: string): number {
    const { log, config } = this.deps;
    log.debug("Entering OutboundDelivery.setting(). " + key);
    log.debug("Leaving OutboundDelivery.setting().");
    return Number(config.value(key));
  }

  // How long an attempt's claim lasts: the setting where the kind has one,
  // and never less than one request's timeout and a second.
  /**
   * Returns how long an attempt's claim lasts: the kind's setting, never less
   * than one request's timeout and a second.
   *
   * @returns the lease, in milliseconds
   */
  leaseMs(): number {
    const { log } = this.deps;
    log.debug("Entering OutboundDelivery.leaseMs().");
    const timeout = this.setting(this.kind.settings.timeoutMs);
    const lease = Math.max(this.kind.settings.leaseMs
      ? this.setting(this.kind.settings.leaseMs) : 2 * timeout,
      timeout + 1000);
    log.debug("Leaving OutboundDelivery.leaseMs(). " + lease);
    return lease;
  }

  // A row as the store holds it NOW, in its own realm.
  /**
   * Returns a row as the store holds it now, in its own realm.
   *
   * @param realmId - the realm
   * @param id - the delivery id
   * @returns the row, or null
   */
  liveRow(realmId: string, id: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering OutboundDelivery.liveRow().");
    const held = this.kind.store.realmMap(realmId).get(id);
    log.debug("Leaving OutboundDelivery.liveRow(). " +
              (held ? 'held' : 'gone'));
    return held ? Object.assign({}, held) : null;
  }

  // WRITE A ROW, unless the store holds a newer copy; answers the copy that
  // stands.
  /**
   * Writes a row unless the store holds a newer copy.
   *
   * @param row - the row
   * @returns the copy that stands
   */
  writeRow(row: Json): Json {
    const { log, now } = this.deps;
    log.debug("Entering OutboundDelivery.writeRow(). " + row.id + " " +
              row.state);
    const store = this.kind.store.realmMap(row.realm);
    const held = store.get(row.id);
    row.updatedAt = Math.max(now(), (held && Number(held.updatedAt) + 1) || 0);
    if (held && compareRows(row, held) < 0) {
      log.debug("Leaving OutboundDelivery.writeRow(). A newer copy stands.");
      return Object.assign({}, held);
    }
    store.set(row.id, Object.assign({}, row));
    log.debug("Leaving OutboundDelivery.writeRow().");
    return row;
  }

  // A NEW DELIVERY: the kind's fields over the generic ones, pending and due
  // now, written in the ambient realm. An id already in the store is LEFT
  // ALONE and answered as it stands (`existing: true`).
  /**
   * Queues a new delivery in the ambient realm, pending and due now; an id
   * already in the store is left alone and answered with `existing: true`.
   *
   * @param fields - the kind's fields, including the id
   * @returns the outcome, with the row
   */
  queue(fields: Json): Json {
    const { log, realms, now } = this.deps;
    log.debug("Entering OutboundDelivery.queue(). " + this.kind.label);
    const realmId = String(fields.realm || realms.currentId());
    const held = fields.id ? this.liveRow(realmId, String(fields.id)) : null;
    if (held) {
      log.debug("Leaving OutboundDelivery.queue(). Already queued.");
      return { row: held, existing: true };
    }
    const row = Object.assign(freshFields(now()), fields, {
      id: String(fields.id || helpers.randomId(16)), realm: realmId });
    const written = this.writeRow(row);
    log.debug("Leaving OutboundDelivery.queue().");
    return { row: written, existing: false };
  }

  private tally(realmId: string, what: string, code?: string): void {
    const { log } = this.deps;
    log.debug("Entering OutboundDelivery.tally(). " + what);
    let t = this.tallies.get(realmId);
    if (!t) {
      t = { sent: 0, retried: 0, takenOver: 0, deferred: 0, dead: 0,
            byCode: {} };
      this.tallies.set(realmId, t);
    }
    t[what] = (t[what] || 0) + 1;
    if (code) {
      t.byCode[code] = (t.byCode[code] || 0) + 1;
    }
    log.debug("Leaving OutboundDelivery.tally().");
  }

  // Header point 6 (#614): a landed row's token and body become their
  // digests. Replaced rather than mutated, so a caller still holding the
  // body object it sent keeps it.
  private static forgetSent(row: Json): void {
    helpers.log.debug("Entering OutboundDelivery.forgetSent().");
    if (row.token !== undefined && row.token !== null) {
      row.tokenDigest = stsCrypto.credentialDigest(String(row.token));
      delete row.token;
    }
    if (row.body !== undefined && row.body !== null) {
      row.bodyDigest = stsCrypto.credentialDigest(
        typeof row.body === 'string' ? row.body : JSON.stringify(row.body));
      delete row.body;
    }
    helpers.log.debug("Leaving OutboundDelivery.forgetSent().");
  }

  // A delivery reaches its final state: the row changes and the kind's
  // `onFinish` writes its one audit row. Answers the row as written.
  /**
   * Moves a delivery to its final state and lets the kind write its audit row.
   *
   * @param row - the row
   * @param state - `sent` or `dead`
   * @param code - the error code, for a dead letter
   * @param why - the reason, for a dead letter
   * @returns the row as written
   */
  finish(row: Json, state: string, code: string, why: string): Json {
    const { log, now } = this.deps;
    log.debug("Entering OutboundDelivery.finish(). " + row.id + " -> " +
              state);
    row.state = state;
    row.errorCode = code || '';
    row.why = why || '';
    row.finishedAt = now();
    row.inFlight = 0;
    row.nextAttemptAt = 0;
    if (state === 'sent') {
      OutboundDelivery.forgetSent(row);
    }
    const written = this.writeRow(row);
    if (written.state !== state || written.updatedAt !== row.updatedAt) {
      log.debug("Leaving OutboundDelivery.finish(). A newer copy stood; " +
                "its writer reports it.");
      return written;
    }
    this.tally(row.realm, state === 'sent' ? 'sent' : 'dead', code);
    if (this.kind.onFinish) {
      try {
        this.kind.onFinish(written, state, code, why);
      } catch (e) {
        log.debug("Caught in OutboundDelivery.finish(): " +
                  ((e && e.message) || e));
      }
    }
    log.debug("Leaving OutboundDelivery.finish().");
    return written;
  }

  // How a failed attempt is coded, and whether it is worth another.
  /**
   * Classifies a failed attempt: its error code, and whether it is worth
   * another (a timeout, a connection failure, 5xx, 408 or 429).
   *
   * @param result - the outbound HTTP result
   * @returns `{ code, retry }`
   */
  classify(result: Json): Json {
    const { log } = this.deps;
    const c = this.kind.codes;
    log.debug("Entering OutboundDelivery.classify(). kind=" + result.kind);
    const status = Number(result.status) || 0;
    const table = {
      'outbound-off': [c.outboundOff, false],
      'url': [c.url, false],
      'attribute': [c.url, false],
      'ca-file': [c.url, false],
      'internal': [c.internal, false],
      // A literal public IP and a cloud metadata address are the same
      // kind of refusal as an internal address: nothing to retry.
      'public-ip': [c.internal, false],
      'metadata': [c.internal, false],
      'unresolved': [c.unresolved, false],
      'redirect': [c.redirect, false],
      'build': [c.build, false],
      'timeout': [c.timeout, true],
      'network': [c.network, true]
    };
    let answer = null;
    if (result.kind === 'status') {
      answer = status === HttpStatus.BAD_REQUEST
        ? { code: c.status400, retry: false }
        : { code: c.status,
            retry: status >= HttpStatus.INTERNAL_SERVER_ERROR ||
              status === HttpStatus.REQUEST_TIMEOUT ||
                status === HttpStatus.TOO_MANY_REQUESTS };
    } else {
      const row = table[result.kind] || [c.network, true];
      answer = { code: row[0], retry: row[1] };
    }
    log.debug("Leaving OutboundDelivery.classify(). " + answer.code +
              ", retry=" + answer.retry);
    return answer;
  }

  private scheduleRetry(realmId: string, id: string, atMs: number): void {
    const { log, realms, now, later } = this.deps;
    const self = this;
    log.debug("Entering OutboundDelivery.scheduleRetry(). " + id);
    const realm = realms.get(realmId);
    later(function () {
      realms.run(realm, function () {
        return self.attempt(realmId, id).then(function (result) {
          // A TIMER CAN FIRE A MOMENT BEFORE THE ROW IS DUE: setTimeout runs
          // on node's monotonic clock and `now()` is the wall clock, which
          // may read a millisecond short of `nextAttemptAt`. `attempt()` then
          // answers `not-due` and does nothing — and until this re-armed the
          // timer, the retry waited for the kind's sweep job instead, up to
          // its interval later (an OpenID Provider Commands retry seen to
          // land half a minute late). Armed again for the row's due time, at
          // least a millisecond on, so it never spins.
          if (result !== 'not-due') {
            return;
          }
          const row = self.liveRow(realmId, id);
          if (row && row.state === 'pending') {
            log.debug("OutboundDelivery.scheduleRetry(): " + id + " fired " +
                      "before it was due; armed again.");
            self.scheduleRetry(realmId, id,
                               Math.max(Number(row.nextAttemptAt),
                                        now() + 1));
          }
        }).catch(function (e) {
          log.debug("Caught in OutboundDelivery.scheduleRetry(): " +
                    ((e && e.message) || e));
        });
      });
    }, atMs - now());
    log.debug("Leaving OutboundDelivery.scheduleRetry().");
  }

  // -------------------------------------------------------------------------
  // ONE ATTEMPT of one delivery, claimed. Resolves `sent`, `retry`, `dead`,
  // or why nothing was done (`not-due`, `claimed-elsewhere`, `deferred`,
  // `gone`). Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Makes one claimed attempt of one delivery. Never rejects.
   *
   * @param realmId - the realm
   * @param id - the delivery id
   * @param seen - the row as it stood before the kind's `beforeAttempts` ran,
   *   where it ran and caught up
   * @returns a promise of `sent`, `retry` or `dead`, or why nothing was done:
   *   `not-due`, `claimed-elsewhere`, `deferred` or `gone`
   */
  async attempt(realmId: string, id: string,
                seen?: Json | null): Promise<string> {
    const { log, claims, fedHttp, now, errorCodes } = this.deps;
    const kind = this.kind;
    log.debug("Entering OutboundDelivery.attempt(). " + id);
    const before = this.liveRow(realmId, id);
    if (!before || before.state !== 'pending') {
      log.debug("Leaving OutboundDelivery.attempt(). Not pending.");
      return 'gone';
    }
    if (Number(before.nextAttemptAt) > now()) {
      log.debug("Leaving OutboundDelivery.attempt(). Not due.");
      return 'not-due';
    }
    const n = Number(before.inFlight) || (Number(before.attempts) + 1);
    const lease = this.leaseMs();
    const answer: Json = await claims.claim({
      scope: kind.attemptScope,
      value: id + ':' + before.generation + ':' + n,
      ttlMs: lease,
      realm: realmId
    });
    if (!answer.ok) {
      if (answer.reason === 'store') {
        this.tally(realmId, 'deferred', kind.codes.deferred);
      }
      log.debug("Leaving OutboundDelivery.attempt(). Not claimed (" +
                answer.reason + ").");
      return answer.reason === 'store' ? 'deferred' : 'claimed-elsewhere';
    }
    // Re-read under the claim.
    let row = this.liveRow(realmId, id);
    if (!row || row.state !== 'pending' ||
        row.generation !== before.generation) {
      log.debug("Leaving OutboundDelivery.attempt(). It changed under the " +
                "claim.");
      return 'gone';
    }
    if (Number(row.inFlight) === n && Number(row.fenceAt) > 0) {
      // A lapsed lease: the claim just won proves the earlier one expired.
      this.tally(realmId, 'takenOver');
      log.debug("OutboundDelivery.attempt(): taking over attempt " + n +
                " of " + id + " from " + (row.holder || 'an unnamed holder') +
                ".");
    }
    const startedAt = now();
    const claimedFence = Number(answer.claimedAt) || startedAt;
    row.inFlight = n;
    row.fenceAt = claimedFence;
    row.holder = HOLDER;
    row.lastAttemptAt = startedAt;
    row.nextAttemptAt = startedAt + lease;
    if (kind.onAttempt) {
      Object.assign(row, kind.onAttempt(row, seen || null));
    }
    row = this.writeRow(row);
    if (row.fenceAt !== claimedFence || row.inFlight !== n) {
      log.debug("Leaving OutboundDelivery.attempt(). Fenced out before " +
                "sending.");
      return 'claimed-elsewhere';
    }
    const fence = row.fenceAt;
    let prepared: Prepared;
    try {
      prepared = await kind.prepare(row);
      if (prepared && prepared.patch) {
        row = this.writeRow(Object.assign(row, prepared.patch));
      }
    } catch (e) {
      log.debug("Caught in OutboundDelivery.attempt(): " +
                ((e && e.message) || e));
      const current = this.liveRow(realmId, id) || row;
      if (current.fenceAt === fence) {
        current.attempts = n;
        this.finish(current, 'dead',
                    errorCodes.codeOf(e) || kind.codes.build,
                    String((e && e.message) || e));
      }
      log.debug("Leaving OutboundDelivery.attempt(). Not prepared.");
      return 'dead';
    }
    // WHAT THE MESSAGE NAMES MUST BE WHERE THE ANSWER MAY LAND. A Command
    // Token's callback_token, a CIBA notification's request, a Logout
    // Token's session were written a moment ago in this process; the
    // recipient may answer through the balancer to the other node, so the
    // write is committed first (rule 2 of cluster/cluster_barrier.js).
    // Every owner (back-channel logout, CIBA, provider commands) builds
    // its own deps, so an absent beforeSend is the barrier, not nothing.
    await (this.deps.beforeSend || OutboundDelivery.commitBeforeSending)();
    const record = { id: row.clientId };
    record[kind.attribute] = row.uri;
    // An address a client's own metadata document named (#3516) is held to be
    // a public one now, at the connection, whatever it was when it was read.
    const options = { timeoutMs: this.setting(kind.settings.timeoutMs),
                      keepBody: !!kind.keepBody,
                      publicOnly: require('../common/applications')
                        .dialsPublicOnly(row.clientId) };
    let result: Json = null;
    try {
      result = kind.send
        ? await kind.send(row, prepared, options)
        : kind.body === 'json'
          ? await fedHttp.deliverJson(record, kind.attribute, prepared.body,
                                      prepared.headers || {}, options)
          : await fedHttp.deliverForm(record, kind.attribute, prepared.body,
                                      options);
    } catch (e) {
      log.debug("Caught in OutboundDelivery.attempt(): " +
                ((e && e.message) || e));
      result = { ok: false, kind: 'build', status: 0,
                 why: String((e && e.message) || e) };
    }
    // The outcome, written only while this process still holds the attempt.
    const current = this.liveRow(realmId, id);
    if (!current || current.fenceAt !== fence ||
        current.generation !== row.generation) {
      log.debug("Leaving OutboundDelivery.attempt(). Fenced out after " +
                "sending; the process that took over records it.");
      return 'claimed-elsewhere';
    }
    current.attempts = n;
    current.inFlight = 0;
    current.status = Number(result.status) || 0;
    let judged: Json = kind.judge ? kind.judge(result, current) : null;
    if (!judged) {
      judged = result.ok ? { ok: true } :
        Object.assign({ why: String(result.why || 'it failed') },
                      this.classify(result));
    }
    if (judged.patch) {
      Object.assign(current, judged.patch);
    }
    if (judged.ok) {
      this.finish(current, 'sent', '', '');
      log.debug("Leaving OutboundDelivery.attempt(). Sent.");
      return 'sent';
    }
    const attempts = Math.max(1, this.setting(kind.settings.attempts));
    const why = String(judged.why || result.why || 'it failed');
    if (!judged.retry || n >= attempts) {
      this.finish(current, 'dead', judged.code || kind.codes.status,
                  why + (n > 1 ? ' (after ' + n + ' attempts)' : ''));
      log.debug("Leaving OutboundDelivery.attempt(). Dead.");
      return 'dead';
    }
    const backoff = kind.backoff
      ? Math.max(0, Number(kind.backoff(n, current)) || 0)
      : Math.max(0, this.setting(kind.settings.backoffMs)) *
        Math.pow(2, n - 1);
    current.errorCode = judged.code || '';
    current.why = why + ' (attempt ' + n + '; trying again)';
    current.nextAttemptAt = now() + backoff;
    const written = this.writeRow(current);
    this.tally(realmId, 'retried');
    this.scheduleRetry(realmId, id, written.nextAttemptAt);
    log.debug("Leaving OutboundDelivery.attempt(). Retry in " + backoff +
              "ms.");
    return 'retry';
  }

  // Attempt every given row still pending, now. Settles when each has been
  // attempted once; never rejects.
  /**
   * Attempts every given row still pending, now. Never rejects.
   *
   * @param rows - the rows
   * @returns a promise that settles when each has been attempted once
   */
  dispatch(rows: Json[] | null | undefined): Promise<void> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering OutboundDelivery.dispatch().");
    const pending = (rows || []).filter(function (row) {
      return row && row.state === 'pending';
    });
    if (!pending.length) {
      log.debug("Leaving OutboundDelivery.dispatch(). Nothing to send.");
      return Promise.resolve();
    }
    const realmId = realms.currentId();
    // AFTER THE OPERATION THAT QUEUED THEM COMMITS (ASVS 5.0.0 2.3.3,
    // #1590 P6), as `Mail.dispatch()` waits: a back-channel Logout Token, a
    // CIBA notification or a provider command queued by an operation that
    // is rolled back goes with its row, and an attempt already under way
    // would have sent it and written the row back on top of the rollback.
    // With no unit (the sweep, a retry timer, a test) it starts at once.
    // The promise of an operation rolled back never settles; nothing in
    // the service waits on it.
    if (writeScope.current() || writeScope.rolledBack()) {
      log.debug("Leaving OutboundDelivery.dispatch(). " + pending.length +
                " to send after the commit.");
      return new Promise(function (resolve) {
        writeScope.afterCommit(function () {
          resolve(self.dispatch(pending));
        });
      });
    }
    log.debug("Leaving OutboundDelivery.dispatch(). " + pending.length +
              " to send.");
    const start = function (seen: Json[] | null): Promise<void> {
      log.debug("Entering start().");
      log.debug("Leaving start().");
      return Promise.all(pending.map(function (row, i) {
        if (!seen && self.waits(row)) {
          return 'behind';
        }
        return self.attempt(row.realm || realmId, row.id, seen && seen[i])
          .catch(function (e) {
            log.debug("Caught in OutboundDelivery.dispatch(): " +
                      ((e && e.message) || e));
            return 'error';
          });
      })).then(function () {
        return undefined;
      });
    };
    if (!this.kind.beforeAttempts) {
      return start(null);
    }
    const seen = pending.map(function (row) {
      return Object.assign({}, row);
    });
    return this.caughtUp(realmId, pending.length).then(function (ready) {
      return start(ready ? seen : null);
    });
  }

  // Whether a row is left for a later sweep while this process is behind.
  // Hot path (every due row of such a sweep): no Entering/Leaving pair.
  private waits(row: Json | null): boolean {
    return !!(row && this.kind.awaitsBarrier && this.kind.awaitsBarrier(row));
  }

  // ONE LINE FOR SWEEPS THAT COULD NOT CATCH UP, at most one per summary
  // interval, with how many there were and how many rows they left (#1906).
  private noteBehind(): void {
    const { log, errorCodes, now } = this.deps;
    log.debug("Entering OutboundDelivery.noteBehind().");
    this.behindSweeps += 1;
    const every = Math.max(1, this.setting(this.kind.settings.summaryS)) *
      1000;
    if (this.behindLoggedAt && now() - this.behindLoggedAt < every) {
      log.debug("Leaving OutboundDelivery.noteBehind(). Logged already.");
      return;
    }
    // error-code: none — the kind's own code, tagged here.
    log.warn(errorCodes.tag(this.kind.codes.behind || '') + this.kind.label +
             ': this process could not catch up with the store before ' +
             this.behindSweeps + ' sweep(s) since this was last logged, so ' +
             this.behindRows + ' due deliveries holding another process\'s ' +
             'change were left for a later sweep (one is counted at each).');
    this.behindLoggedAt = now();
    this.behindSweeps = 0;
    this.behindRows = 0;
    log.debug("Leaving OutboundDelivery.noteBehind().");
  }

  // The kind's `beforeAttempts`, awaited: true once this process has caught
  // up, or the kind asks for nothing. Never rejects.
  private async caughtUp(realmId: string, due: number): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering OutboundDelivery.caughtUp(). " + realmId);
    let ready = true;
    if (due && this.kind.beforeAttempts) {
      try {
        ready = (await this.kind.beforeAttempts(realmId, due)) !== false;
      } catch (e) {
        log.debug("Caught in OutboundDelivery.caughtUp(): " +
                  ((e && e.message) || e));
        ready = false;
      }
    }
    log.debug("Leaving OutboundDelivery.caughtUp(). " + ready);
    return ready;
  }

  // -------------------------------------------------------------------------
  // AN OPERATOR'S RETRY OF A DEAD LETTER: a new generation and a fresh
  // attempt budget, after the kind's `onRetry` has refreshed what it must
  // (the client's current address, above all) or refused. `{ ok, message,
  // row }`, a refusal carrying the kind's retry code. `reset` names the
  // kind's fields cleared for the new generation (a signed token).
  // -------------------------------------------------------------------------
  /**
   * Queues a dead letter again, for an operator: a new generation and a fresh
   * attempt budget, after the kind's `onRetry` has refreshed what it must or
   * refused.
   *
   * @param id - the delivery id
   * @param actor - who retried it
   * @param noun - what the kind calls a delivery, for messages
   * @param reset - the kind's fields cleared for the new generation
   * @returns `{ ok, message, row }`, or a refusal carrying the kind's retry
   *   code
   */
  retry(id: string, actor: string, noun: string, reset?: Json): Json {
    const { log, realms, errorCodes, now } = this.deps;
    log.debug("Entering OutboundDelivery.retry(). " + id);
    const code = this.kind.codes.retry;
    const row = this.liveRow(realms.currentId(), String(id || ''));
    if (!row) {
      log.debug("Leaving OutboundDelivery.retry(). Unknown.");
      return errorCodes.mark({ ok: false, message: 'There is no ' + noun +
        ' delivery "' + String(id || '') + '" in this realm; it may have ' +
        'been removed by retention.' }, code);
    }
    if (row.state !== 'dead') {
      log.debug("Leaving OutboundDelivery.retry(). Not dead.");
      return errorCodes.mark({ ok: false, message: 'The delivery to ' +
        row.clientId + ' is ' + row.state + ', not a dead letter; only a ' +
        'dead letter is retried by hand.' }, code);
    }
    const refreshed = this.kind.onRetry ? this.kind.onRetry(row) || {} : {};
    if (refreshed.problem) {
      log.debug("Leaving OutboundDelivery.retry(). Refused by the kind.");
      return errorCodes.mark({ ok: false, message: refreshed.problem }, code);
    }
    const fresh = Object.assign(row, refreshed.patch || {}, reset || {}, {
      state: 'pending', generation: row.generation + 1, attempts: 0,
      inFlight: 0, fenceAt: 0, holder: '', status: 0, errorCode: '',
      why: 'retried by ' + (actor || 'an administrator'),
      nextAttemptAt: now(), finishedAt: 0
    });
    const written = this.writeRow(fresh);
    this.dispatch([written]);
    log.debug("Leaving OutboundDelivery.retry(). Generation " +
              written.generation + ".");
    return { ok: true, row: written };
  }

  // -------------------------------------------------------------------------
  // THE SWEEP: every realm, the rows that are due, bounded by the kind's
  // concurrency in this process; retention; the kind's own per-realm work;
  // the summary. A dead letter or a deferred delivery is a warning. A count
  // with neither is debug while this sweep is a scheduler job. Resolves the
  // totals; never rejects.
  // -------------------------------------------------------------------------
  /**
   * Sweeps every realm: attempts due rows within the kind's concurrency,
   * applies retention and runs the kind's per-realm work. A dead letter or
   * a deferred delivery is a warning; a count with neither is debug while
   * this sweep is a scheduler job. Never rejects.
   *
   * @returns a promise of the totals
   */
  sweep(): Promise<Json> {
    const { log, realms, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering OutboundDelivery.sweep(). " + this.kind.label);
    const total: Json = { attempted: 0, removed: 0, dead: 0 };
    let chain: Promise<unknown> = Promise.resolve();
    realms.list().forEach(function (realm) {
      chain = chain.then(function () {
        return realms.run(realm, function () {
          return self.sweepRealm(realm.id).then(function (one: Json) {
            Object.keys(one).forEach(function (k) {
              total[k] = (Number(total[k]) || 0) + (Number(one[k]) || 0);
            });
          });
        });
      }).catch(function (e) {
        log.debug("Caught in OutboundDelivery.sweep(): " +
                  ((e && e.message) || e));
        // error-code: none — the kind's own sweep code, tagged here.
        log.error(errorCodes.tag(self.kind.codes.sweepFailed) +
                  self.kind.label + ': the delivery sweep failed in the "' +
                  realm.id + '" realm: ' + ((e && e.message) || e));
      });
    });
    log.debug("Leaving OutboundDelivery.sweep().");
    return chain.then(function () {
      if (total.behind && self.kind.codes.behind) {
        self.noteBehind();
      }
      return total;
    });
  }

  private async sweepRealm(realmId: string): Promise<Json> {
    const { log, now } = this.deps;
    const self = this;
    const kind = this.kind;
    log.debug("Entering OutboundDelivery.sweepRealm(). " + realmId);
    const at = now();
    const keepMs = Math.max(1, this.setting(kind.settings.retentionS)) * 1000;
    const cap = Math.max(1, this.setting(kind.settings.maxRows));
    const store = kind.store.realmMap(realmId);
    const due: string[] = [];
    const laneOfId = new Map<string, { key: string; limit: number }>();
    const landed: Json[] = [];
    const finished: Json[] = [];
    const stale: Json[] = [];
    // The due rows as this scan read them, before `beforeAttempts` (#1906).
    const seen = new Map<string, Json>();
    let dead = 0;
    // Hot path (every pending row of a sweep): no Entering/Leaving pair,
    // which would drown the log.
    const consider = function (row: Json, id: string): void {
      if (at - Number(row.queuedAt) > keepMs) {
        stale.push(Object.assign({}, row));
      } else if (!(Number(row.nextAttemptAt) > at) &&
                 !(kind.holdUntil && kind.holdUntil(row, at) > at)) {
        due.push(id);
        if (kind.onAttempt) {
          seen.set(id, Object.assign({}, row));
        }
        const lane = kind.laneOf ? kind.laneOf(row) : null;
        if (lane) {
          laneOfId.set(id, lane);
        }
      }
    };
    store.forEach(function (row: Json, id: string) {
      if (!row) {
        return;
      }
      if (row.state === 'pending') {
        consider(row, id);
        return;
      }
      landed.push(row);
    });
    // A LANDED ROW THAT STILL OWES A CHANGE IS QUEUED AGAIN (#1906), before
    // retention could remove it.
    landed.forEach(function (row) {
      const again = kind.renew && row.state === 'sent'
        ? kind.renew(row) : null;
      if (again && again.state === 'pending') {
        // Its time is read after `at`, so it is due now whatever it says.
        consider(Object.assign({}, again, { nextAttemptAt: at }), again.id);
        return;
      }
      finished.push(row);
    });
    stale.forEach(function (row) {
      self.finish(row, 'dead', kind.codes.stale,
                  'still unsent ' + Math.round(keepMs / 1000) + ' seconds ' +
                  'after it was queued (' + kind.settings.retentionS + ')');
      dead++;
    });
    let removed = 0;
    finished.sort(function (a, b) {
      return Number(a.queuedAt) - Number(b.queuedAt);
    });
    const over = Math.max(0, store.size - cap);
    finished.forEach(function (row, i) {
      if (at - Number(row.queuedAt) > keepMs || i < over) {
        store.delete(row.id);
        removed++;
      }
    });
    const ready = await this.caughtUp(realmId, due.length);
    let waiting = 0;
    if (!ready && kind.awaitsBarrier) {
      const going = due.filter(function (id) {
        return !self.waits(store.get(id));
      });
      waiting = due.length - going.length;
      due.splice(0, due.length, ...going);
      this.behindRows += waiting;
    }
    const limit = Math.max(1, this.setting(kind.settings.concurrency));
    let attempted = 0;
    // The next due row whose lane has room; a row whose lane is full waits
    // for the next sweep.
    const take = function (): string | undefined {
      log.debug("Entering take().");
      for (let i = 0; i < due.length; i++) {
        const lane = laneOfId.get(due[i]);
        if (!lane || (self.laneInFlight.get(lane.key) || 0) < lane.limit) {
          log.debug("Leaving take().");
          return due.splice(i, 1)[0];
        }
      }
      log.debug("Leaving take(). Every lane is full.");
      return undefined;
    };
    const next = function (): Promise<void> {
      log.debug("Entering next().");
      const id = self.inFlightHere >= limit ? undefined : take();
      if (id === undefined) {
        log.debug("Leaving next(). Nothing more this sweep.");
        return Promise.resolve();
      }
      const lane = laneOfId.get(id);
      self.inFlightHere++;
      if (lane) {
        self.laneInFlight.set(lane.key,
                              (self.laneInFlight.get(lane.key) || 0) + 1);
      }
      attempted++;
      log.debug("Leaving next().");
      return self.attempt(realmId, id, ready ? seen.get(id) : null)
        .catch(function (e) {
          log.debug("Caught in next(): " + ((e && e.message) || e));
          return 'error';
        }).then(function () {
          self.inFlightHere--;
          if (lane) {
            self.laneInFlight.set(lane.key,
                                  (self.laneInFlight.get(lane.key) || 1) - 1);
          }
          return next();
        });
    };
    const lanes = [];
    for (let i = 0; i < limit; i++) {
      lanes.push(next());
    }
    await Promise.all(lanes);
    let extra: Json = {};
    if (kind.onSweepRealm) {
      extra = (await kind.onSweepRealm(realmId)) || {};
    }
    this.summarise(realmId);
    log.debug("Leaving OutboundDelivery.sweepRealm(). " + attempted +
              " attempted, " + removed + " removed.");
    return Object.assign({ attempted: attempted, removed: removed,
                           dead: dead, behind: ready ? 0 : 1 }, extra);
  }

  // A dead letter or a deferred delivery is a warning. A count with neither
  // is info here and debug while the sweep is a scheduler job. At most one
  // line per realm per summary interval, and only when something happened.
  /**
   * A dead letter or a deferred delivery is a warning. A count with neither
   * is info here and debug while the sweep is a scheduler job. At most one
   * line per realm per interval, when something happened.
   *
   * @param realmId - the realm
   * @param force - true to write it regardless of the interval
   * @returns the line, or ''
   */
  summarise(realmId: string, force?: boolean): string {
    const { log, errorCodes, now } = this.deps;
    log.debug("Entering OutboundDelivery.summarise(). " + realmId);
    const t = this.tallies.get(realmId);
    const at = now();
    const every = Math.max(1, this.setting(this.kind.settings.summaryS)) *
      1000;
    if (!t || (!force &&
               at - (this.lastSummaryAt.get(realmId) || 0) < every)) {
      log.debug("Leaving OutboundDelivery.summarise(). Not due.");
      return '';
    }
    this.tallies.delete(realmId);
    this.lastSummaryAt.set(realmId, at);
    const codes = Object.keys(t.byCode).sort().map(function (code) {
      return code + ' ' + t.byCode[code];
    }).join(', ');
    const line = this.kind.label + ' in the "' + realmId + '" realm since ' +
      'the last summary: ' + t.sent + ' sent, ' + t.retried + ' retried, ' +
      t.takenOver + ' taken over from a lapsed lease, ' + t.deferred +
      ' deferred (claim store unavailable), ' + t.dead + ' dead-lettered' +
      (codes ? ' (' + codes + ')' : '') + '.';
    if (t.dead || t.deferred) {
      log.warn(errorCodes.tag(this.kind.codes.summary) + line + ' ' +
               this.kind.deadLetterHint);
    } else {
      log.info(line);
    }
    log.debug("Leaving OutboundDelivery.summarise().");
    return line;
  }

  // The kind's sweep, as a CLUSTER scheduler job (#49): once, on the leader.
  /**
   * Registers the kind's sweep as a cluster scheduler job.
   */
  scheduleSweep(): void {
    const { log } = this.deps;
    const self = this;
    const job = this.kind.sweepJob;
    log.debug("Entering OutboundDelivery.scheduleSweep(). " + job.id);
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(job.id)) {
      log.debug("Leaving OutboundDelivery.scheduleSweep(). Registered.");
      return;
    }
    scheduler.register({
      id: job.id, title: job.title, describe: job.describe, owner: job.owner,
      everySetting: job.everySetting, everySettingUnit: 's',
      run: function (): Promise<Json> {
        return self.sweep();
      }
    });
    log.debug("Leaving OutboundDelivery.scheduleSweep(). On the scheduler.");
  }

  // A row as a caller sees it: the generic fields, and what the kind adds.
  // Never a token or a body, unless the kind puts it there.
  /**
   * Returns a row as a caller sees it: the generic fields and what the kind
   * adds, never a token or a body unless the kind puts it there.
   *
   * @param row - the row
   * @returns the view
   */
  view(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering OutboundDelivery.view().");
    const iso = function (ms: unknown): string {
      log.debug("Entering iso().");
      log.debug("Leaving iso().");
      return Number(ms) ? new Date(Number(ms)).toISOString() : '';
    };
    const out = {
      id: row.id, realm: row.realm, clientId: row.clientId, uri: row.uri,
      state: row.state, generation: row.generation, attempts: row.attempts,
      inFlight: !!row.inFlight, holder: row.holder || '',
      status: row.status, errorCode: row.errorCode, why: row.why,
      queuedAt: iso(row.queuedAt), nextAttemptAt: iso(row.nextAttemptAt),
      lastAttemptAt: iso(row.lastAttemptAt), finishedAt: iso(row.finishedAt)
    };
    log.debug("Leaving OutboundDelivery.view().");
    return Object.assign(out, this.kind.viewExtra ?
                               this.kind.viewExtra(row) : {});
  }

  // The rows of the ambient realm, newest first, as stored (the caller
  // views them). `state`, `since`, `q` (a substring of the kind's search
  // text) and `where` narrow.
  /**
   * Lists the ambient realm's rows, newest first, as stored.
   *
   * @param options - `state`, `since`, `q` and `where`
   * @returns the rows
   */
  rows(options?: ListOptions): Json[] {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering OutboundDelivery.rows().");
    const o = options || {};
    const since = Number(o.since) || 0;
    const q = String(o.q || '').toLowerCase();
    const out: Json[] = [];
    this.kind.store.realmMap(realms.currentId()).forEach(function (row: Json) {
      if (!row || (o.state && row.state !== o.state) ||
          (since && Number(row.queuedAt) < since) ||
          (o.where && !o.where(row))) {
        return;
      }
      if (q) {
        const text = [row.clientId, row.uri, row.errorCode, row.id,
          self.kind.searchText ? self.kind.searchText(row) : '']
          .join(' ').toLowerCase();
        if (text.indexOf(q) < 0) {
          return;
        }
      }
      out.push(row);
    });
    out.sort(function (a, b) {
      return (Number(b.queuedAt) - Number(a.queuedAt)) ||
             String(a.id).localeCompare(String(b.id));
    });
    log.debug("Leaving OutboundDelivery.rows(). " + out.length + " row(s).");
    return out;
  }

  // How many rows are in each state, in the ambient realm.
  /**
   * Counts the ambient realm's rows by state.
   *
   * @returns the counts
   */
  counts(): Json {
    const { log, realms } = this.deps;
    log.debug("Entering OutboundDelivery.counts().");
    const out = { pending: 0, sent: 0, dead: 0 };
    this.kind.store.realmMap(realms.currentId()).forEach(function (row: Json) {
      if (row && out[row.state] !== undefined) {
        out[row.state]++;
      }
    });
    log.debug("Leaving OutboundDelivery.counts().");
    return out;
  }
}

// ---------------------------------------------------------------------------
// EVERY KIND, FOR `/admin/deliveries` AND `GET /admin-api/deliveries`: each
// kind's counts and rows, newest first, and a retry of a dead letter by kind.
// The modules are reached lazily — each requires this file — and a kind whose
// module is not loaded is left out.
// ---------------------------------------------------------------------------
const KINDS = [
  { id: 'backchannel-logout', title: 'Back-Channel Logout Tokens',
    module: './backchannel_logout', page: '/admin/logout',
    rows: function (m: Json, o: Json): Json[] {
      return m.list(o);
    },
    counts: function (m: Json): Json {
      return m.counts();
    },
    retry: function (m: Json, id: string, actor: string): Json {
      return m.retry(id, actor);
    } },
  { id: 'ciba', title: 'CIBA pings and pushes', module: './ciba',
    page: '/admin/deliveries',
    rows: function (m: Json, o: Json): Json[] {
      return m.deliveryRows(o);
    },
    counts: function (m: Json): Json {
      return m.deliveryCounts();
    },
    retry: function (m: Json, id: string, actor: string): Json {
      return m.retryDelivery(id, actor);
    } },
  // #98: what one cell must tell another and may not lose — a revocation
  // pushed from a person's home, a changed projection. Its rows name a
  // cell, never an address.
  { id: 'cell-ops', title: 'Inter-cell deliveries',
    module: '../common/cell_deliveries', page: '/admin/cells',
    rows: function (m: Json, o: Json): Json[] {
      return m.rows(o);
    },
    counts: function (m: Json): Json {
      return m.counts();
    },
    retry: function (m: Json, id: string, actor: string): Json {
      return m.retry(id, actor);
    } },
  { id: 'provider-commands', title: 'OpenID Provider Commands',
    module: './provider_commands', page: '/admin/commands',
    rows: function (m: Json, o: Json): Json[] {
      return m.deliveryRows(o);
    },
    counts: function (m: Json): Json {
      return m.deliveryCounts();
    },
    retry: function (m: Json, id: string, actor: string): Json {
      return m.retryDelivery(id, actor);
    } }
];

/**
 * Reports every kind's counts and rows, newest first, for `/admin/deliveries`
 * and `GET /admin-api/deliveries` — every row, or the first `limit`.
 *
 * @param options - `kind`, `state`, `q` and `limit`
 * @returns `{ kinds, states }`
 */
function kindReport(options?: Json): Json {
  helpers.log.debug("Entering kindReport().");
  const o = options || {};
  // WHOLE unless a caller asks for a `limit` (#313's sweep): every kind was
  // cut at 200 rows, silently, so a delivery past the cut could not be
  // reached. `GET /admin-api/deliveries` pages each kind instead.
  const limit = Number(o.limit) > 0 ? Number(o.limit) : undefined;
  const out = KINDS.filter(function (k) {
    return !o.kind || k.id === String(o.kind);
  }).map(function (k) {
    const m = require(k.module);
    return { id: k.id, title: k.title, page: k.page, counts: k.counts(m),
             rows: k.rows(m, { state: o.state || undefined,
                               q: o.q || undefined }).slice(0, limit) };
  });
  helpers.log.debug("Leaving kindReport(). " + out.length + " kind(s).");
  return { kinds: out, states: STATES.slice(0) };
}

/**
 * Retries a dead letter of the named kind.
 *
 * @param kind - the kind's id
 * @param id - the delivery id
 * @param actor - who retried it
 * @returns the kind's retry result, or a refusal naming the kinds
 */
function kindRetry(kind: string, id: string, actor: string): Json {
  helpers.log.debug("Entering kindRetry(). " + kind);
  const found = KINDS.filter(function (k) {
    return k.id === String(kind || '');
  })[0];
  if (!found) {
    helpers.log.debug("Leaving kindRetry(). Unknown kind.");
    return require('../common/error_codes').mark({ ok: false,
      errors: ['Unknown kind "' + String(kind || '') + '". The ' +
               KINDS.length + ' are: ' + KINDS.slice(0, -1).map(function (k) {
                 return k.id;
               }).join(', ') + ' and ' + KINDS[KINDS.length - 1].id + '.'] },
      'STS-OAUTH-0774');
  }
  const result = found.retry(require(found.module), String(id || ''),
                             String(actor || ''));
  if (!result.ok && !result.errors) {
    result.errors = [String(result.message || 'refused')];
  }
  helpers.log.debug("Leaving kindRetry(). " + result.ok);
  return result;
}

/**
 * One durable, coordinated outbound delivery queue for every kind of thing this
 * service posts to a relying party's registered address.
 *
 * @namespace
 */
export = {
  OutboundDelivery: OutboundDelivery,
  STATES: STATES,
  HOLDER: HOLDER,
  compareRows: compareRows,
  mergeRow: mergeRow,
  freshFields: freshFields,
  /**
   * The ids of the delivery kinds.
   */
  KINDS: KINDS.map(function (k) {
    return k.id;
  }),
  kindReport: kindReport,
  kindRetry: kindRetry
};
