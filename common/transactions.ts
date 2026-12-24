// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: transactions.ts
//
// ---------------------------------------------------------------------------
// THE TRANSACTION REGISTRY (#2447).
//
// A transaction identifier is redeemed exactly once for the installation.
// ISSUED becomes REDEEMED in one conditional UPDATE on the writer (or one
// synchronous compare-and-set in this process's map, when there is no
// database). The outcome — PENDING, then COMPLETED, FAILED or UNKNOWN — is
// a separate column. A consumed identifier never returns to ISSUED, including
// when the handler throws, the process dies, or the HTTP response is lost.
// This is not idempotency: a second redeem is a refusal, not a stored
// response played again.
//
// GET, HEAD and OPTIONS never redeem. There is no development-mode bypass
// and no `mode.js` predicate. A request worker that cannot see
// `redeemTransaction` on the store fails closed and does not touch the map:
// the map is this process's, and a worker must not accept an identifier the
// front process could accept as well.
//
// The HTTP doors are `/account-api`, `/admin-api`, `/report-api`,
// `/authn-api` and `/gnap-api`. Since #2491 each document marks its
// sensitive operations as well as its two probes — what changes a
// credential, a person, a role, a key, a setting or a grant, and every
// sign-in, sign-out and consent answer — with `@transactionProtection` in
// `models/api/*.tsp`. The row stores the operation id and not which
// document it belongs to, so each document's operation ids are its own.
// How hard a realm enforces is `transactions.enforce` (`enforce()`).
//
// EVERY IDENTIFIER IS BOUND TO THE SIGN-ON SESSION that received it.
// For a bearer API create stores the session `sessionIdOfJti` reads off
// the token's `jti`, and writes nothing when that lookup is empty; redeem
// requires the presenting token's `jti` to resolve to the same session,
// so a later token of that session matches. A cookie surface — the
// sign-in API, the sign-out, GNAP's interaction pages — passes the
// cookie's session id itself as `sid` (#2491). The access token and the
// cookie are not columns.
//
// EVERY IDENTIFIER REDEEMS ONE OPERATION. Create stores the operation it
// was asked for. Redeem matches that operation. A different operation is
// refused and leaves the identifier issued, so the operation it was
// created for can still redeem it, once, on that same session.
//
// TWO WORDS THE DESIGN USED AND THIS FILE DOES NOT. Audit outcomes are
// `success`, `refused` and `error` (`common/audit.js`); a row recorded as
// `failure` would be rewritten, so a failed settle is `error`. Refusals are
// English sentences on `errors`, the way the rest of `/account-api` refuses,
// with `error` naming the machine-readable class. Catalog keys would have
// to be translated in every locale for a sentence the portal helper does not
// read — it branches on `error`.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');

import InstanceSlot = require('./instance_slot');
import HttpStatus = require('./http_status');

type Json = any;

import CommonProperties = require('./properties');
const ID_BYTES = CommonProperties.ID_BYTES;
const REDEMPTION_BYTES = CommonProperties.REDEMPTION_BYTES;
const ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const REDRAWS = CommonProperties.REDRAWS;
const CONCURRENT_MS = CommonProperties.CONCURRENT_MS;
const EXPIRE_MS = CommonProperties.EXPIRE_MS;
const PURGE_BODY_MS = CommonProperties.PURGE_BODY_MS;
const PURGE_TOMBSTONE_MS = CommonProperties.PURGE_TOMBSTONE_MS;
const RETIRE_PENDING_MS = CommonProperties.RETIRE_PENDING_MS;
const UNAVAILABLE_WINDOW_MS = CommonProperties.UNAVAILABLE_WINDOW_MS;

// The MariaDB widths. A value wider than its column is refused at create
// rather than clipped, so two different subjects cannot become one stored
// value. The driver clips as well, which is a backstop, not the check.
const LIMITS: Record<string, number> = {
  type: 16,
  realm: 64,
  client_id: 128,
  subject: 256,
  session_id: 128,
  operation: 256,
  resource: 256,
  origin: 255
};

interface MemRow {
  idHash: string;
  statusHash: string;
  type: string;
  realm: string;
  clientId: string;
  subject: string;
  sessionId: string;
  operation: string;
  resource: string;
  redemption: string;
  outcome: string;
  redemptionId: string;
  createdAt: number;
  expiresAt: number;
  redeemedAt: number;
  finishedAt: number;
  revokedAt: number;
  tombstonedAt: number;
  origin: string;
  dbNow: number;
}

/**
 * The installation-wide transaction registry.
 *
 * The composition root builds one instance. The facades forward to it.
 */
class Transactions {
  private readonly rows = new Map<string, MemRow>();
  private readonly byStatus = new Map<string, string>();
  // The map's live candidates per realm (#2482): every ISSUED row is added
  // at insert, and `liveMemory()` drops a row the first time it finds it no
  // longer live. Only this process's thread touches it.
  private readonly liveByRealm = new Map<string, Set<string>>();
  private mapCache: Json | null = null;
  private unavailableSince = 0;
  private unavailableQuiet = 0;
  private unavailableTimer: NodeJS.Timeout | null = null;

  /**
   * @param deps - log, stores, and the clients a test can replace
   */
  constructor(private readonly deps: Json) {
    deps.log.debug("Entering Transactions.constructor().");
    deps.log.debug("Leaving Transactions.constructor().");
  }

  /**
   * The dependencies a process uses. Each store is required on the call
   * that needs it, so loading this module does not open a cycle.
   *
   * @returns the dependency bag
   */
  static defaultDeps(): Json {
    const log = bunyan.createLogger({ name: 'sts-transactions' });
    log.debug("Entering Transactions.defaultDeps().");
    log.debug("Leaving Transactions.defaultDeps().");
    return {
      log: log,
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      config: function (): Json {
        return require('./config');
      },
      audit: function (): Json {
        return require('./audit');
      },
      errorCodes: function (): Json {
        return require('./error_codes');
      },
      websecurity: function (): Json {
        return require('./websecurity');
      },
      crypto: function (): Json {
        return require('./crypto');
      },
      realms: function (): Json {
        return require('./realms');
      },
      stats: function (): Json {
        return require('./admin_stats');
      },
      persistence: function (): Json {
        return require('../persistence/persistence');
      },
      workerInThread: function (): boolean {
        return !!require('./worker_channel').inWorkerThread();
      }
    };
  }

  /**
   * Registers the three cluster sweeps. They no-op off a memory store: the
   * map dies with the process, and a read still treats an expired row as
   * expired whenever the sweep last ran.
   *
   * @returns true when at least one job was registered
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering Transactions.registerJobs().");
    const scheduler = this.deps.scheduler();
    if (!scheduler || typeof scheduler.register !== 'function') {
      log.debug("Leaving Transactions.registerJobs(). No scheduler.");
      return false;
    }
    const self = this;
    const specs = [
      { id: 'transactions.expire', title: 'Expire transactions',
        describe: 'Marks issued transaction identifiers whose lifetime ' +
          'has passed as expired, on the one registry the installation ' +
          'shares.',
        every: EXPIRE_MS,
        run: function (): Promise<Json> {
          return self.expireNow().then(function (count) {
            return { expired: count };
          });
        } },
      { id: 'transactions.purge-body', title: 'Purge transaction bodies',
        describe: 'Replaces terminal transaction rows past their body ' +
          'retention with a hash tombstone. A pending redemption is ' +
          'never selected.',
        every: PURGE_BODY_MS,
        run: function (): Promise<Json> {
          return self.purgeBodiesNow().then(function (count) {
            return { tombstoned: count };
          });
        } },
      { id: 'transactions.purge-tombstone',
        title: 'Purge transaction tombstones',
        describe: 'Deletes transaction tombstones past their retention, ' +
          'and the oldest beyond transactions.maxTombstones, so the ' +
          'registry never refuses a new identifier for want of room. A ' +
          'live identifier is never deleted.',
        every: PURGE_TOMBSTONE_MS,
        run: function (): Promise<Json> {
          return self.purgeTombstonesNow().then(function (count) {
            return { removed: count };
          });
        } },
      // #2482: a redemption whose response never settled — the process
      // died, or the settle could not be written — leaves PENDING for
      // UNKNOWN once it is older than transactions.pendingRetireS, so the
      // status handle stops saying "pending" for ever and the row stops
      // counting against its realm's live cap. The redemption stays
      // REDEEMED: nothing here can make an identifier usable again.
      { id: 'transactions.retire-pending',
        title: 'Retire abandoned transaction redemptions',
        describe: 'Records the outcome of a redeemed transaction as ' +
          'unknown once it has been pending longer than ' +
          'transactions.pendingRetireS, because its response never ' +
          'settled. The identifier stays used.',
        every: RETIRE_PENDING_MS,
        run: function (): Promise<Json> {
          return self.retirePending(
            self.intSetting('transactions.pendingRetireS', 900))
            .then(function (count) {
              return { retired: count };
            });
        } }
    ];
    let registered = false;
    specs.forEach(function (spec) {
      if (scheduler.job(spec.id)) {
        return;
      }
      scheduler.register({
        id: spec.id,
        title: spec.title,
        describe: spec.describe,
        owner: 'common/transactions.ts',
        everyMs: function (): number {
          return spec.every;
        },
        // IN MEMORY TOO: the maps are this one process's, and with the
        // jobs off nothing ever left them, so they grew by a row for every
        // identifier a client asked for.
        off: function (): string {
          return self.driver() ? self.databaseOff() : '';
        },
        run: spec.run
      });
      registered = true;
    });
    log.debug("Leaving Transactions.registerJobs().");
    return registered;
  }

  /**
   * Clears the in-process map and the unavailable-log window. A database
   * is left as it is: a test that opened one truncates the table itself.
   */
  resetForTests(): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.resetForTests().");
    this.rows.clear();
    this.byStatus.clear();
    this.liveByRealm.clear();
    this.mapCache = null;
    this.unavailableSince = 0;
    this.unavailableQuiet = 0;
    if (this.unavailableTimer) {
      clearTimeout(this.unavailableTimer);
      this.unavailableTimer = null;
    }
    log.debug("Leaving Transactions.resetForTests().");
  }

  /**
   * The declaration for one operation of one API document, or null when
   * the operation is not protected.
   *
   * @param document - `account`, `management`, `report`, `console`,
   *   `authn` or `gnap`
   * @param operationId - the operation
   * @returns the declaration, or null
   */
  declaration(document: string, operationId: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering Transactions.declaration(). " + operationId);
    const doc = this.map()[String(document || '')] || {};
    const row = doc[String(operationId || '')];
    if (!row || row.exception === true) {
      log.debug("Leaving Transactions.declaration(). None.");
      return null;
    }
    log.debug("Leaving Transactions.declaration().");
    return row;
  }

  /**
   * Issues one identifier. The raw values are returned once and stored
   * only as hashes.
   *
   * @param input - the document, the caller, the body and the request
   * @returns the created row, or a refusal
   */
  async create(input: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Transactions.create().");
    const caller = input && input.caller;
    if (!caller) {
      log.debug("Leaving Transactions.create(). No caller.");
      return this.refusal(HttpStatus.UNAUTHORIZED, 'STS-TXN-0022',
                          'transaction_unauthenticated',
        'Sign in is required.');
    }
    if (!caller.sub) {
      log.debug("Leaving Transactions.create(). No subject.");
      return this.refusal(HttpStatus.FORBIDDEN, 'STS-TXN-0004',
                          'transaction_forbidden',
        'That operation cannot be started.');
    }
    const operationId = String((input.body && input.body.operation) || '');
    const decl = this.declaration(input.document, operationId);
    const asked = String((input.body && input.body.type) || '');
    if (!decl || (asked !== 'api' && asked !== 'navigation') ||
        String(decl.type || '') !== asked) {
      log.debug("Leaving Transactions.create(). Not a protected operation.");
      return this.refusal(HttpStatus.FORBIDDEN, 'STS-TXN-0004',
                          'transaction_forbidden',
        'That operation cannot be started.');
    }
    const need = Array.isArray(input.requiredScopes)
      ? input.requiredScopes.map(String) : [];
    const have = Array.isArray(caller.scopes) ? caller.scopes.map(String)
                                               : [];
    if (need.length && need.some(function (scope: string): boolean {
      return have.indexOf(scope) < 0;
    })) {
      log.debug("Leaving Transactions.create(). Scope.");
      return this.refusal(HttpStatus.FORBIDDEN, 'STS-TXN-0004',
                          'insufficient_scope',
        'The token does not allow that operation.', {
          wwwAuthenticate: 'DPoP error="insufficient_scope", scope="' +
            need.join(' ') + '"'
        });
    }
    const wide = this.tooWide(caller, operationId,
                              input.body && input.body.resource);
    if (wide) {
      log.debug("Leaving Transactions.create(). Too wide.");
      return this.refusal(HttpStatus.FORBIDDEN, 'STS-TXN-0004',
                          'transaction_forbidden',
        'That operation cannot be started.');
    }
    const binds = this.bindList(decl);
    // The sign-on session of the token that receives the identifier. A
    // declaration cannot leave this unbound: an empty lookup writes nothing.
    const sessionId = this.sessionOf(caller);
    if (!sessionId) {
      log.debug("Leaving Transactions.create(). No session.");
      return this.refusal(HttpStatus.FORBIDDEN, 'STS-TXN-0004',
                          'transaction_forbidden',
        'That operation cannot be started.');
    }
    const rate = await this.chargeCreate(input.req, caller);
    if (!rate.ok) {
      log.debug("Leaving Transactions.create(). Rate.");
      return this.refusal(HttpStatus.TOO_MANY_REQUESTS, 'STS-TXN-0005',
                          'transaction_rate',
        'Too many transactions were created. Try again later.', {
          retryAfterS: rate.retryAfterS || 1
        });
    }
    // THE LIVE CAP IS A REALM'S (#2482). It counts this realm's rows that
    // are still ISSUED inside their lifetime or REDEEMED and still PENDING,
    // and stops counting at the cap, so a create costs at most the cap's
    // worth of one realm's index entries and nothing of the settled
    // history, the tombstones or another realm. Until #2482 it was one
    // count of every row of every realm, settled rows included, so one busy
    // realm or one day's traffic refused every create everywhere.
    //
    // Count, then insert, is not one statement: two creates racing at the
    // edge can both pass, so a realm may hold the cap plus the creates in
    // flight at that instant. That is a capacity bound, not a security
    // property — the per-subject budget above is the abuse bound, and the
    // redeem is the single-use guarantee — so a lock here would buy
    // nothing but contention.
    const realmOfRow = String(caller.realm || this.deps.realms().currentId() ||
                              '');
    const cap = this.intSetting('transactions.maxLive', 100000);
    let live = 0;
    try {
      live = await this.liveCount(realmOfRow, cap);
    } catch (err) {
      log.debug("Caught in Transactions.create(): " +
                ((err && err.message) || err));
      this.noteUnavailable(err);
      log.debug("Leaving Transactions.create(). Registry down.");
      return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0001',
                          'transaction_unavailable',
        'The transaction registry could not be reached.');
    }
    if (live >= cap) {
      log.debug("Leaving Transactions.create(). Live cap.");
      return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0002',
                          'transaction_unavailable',
        'The transaction registry is full for this realm. Try again later.',
        { retryAfterS: 60 });
    }
    const ttlS = this.ttlSeconds(input.body && input.body.ttlSeconds);
    const resource = binds.resource
      ? String((input.body && input.body.resource) || '') : '';
    const bound = {
      type: asked,
      realm: realmOfRow,
      clientId: String(caller.clientId || ''),
      subject: String(caller.sub || ''),
      sessionId: sessionId,
      // The one operation this identifier may redeem. A later call names
      // its own operation, and a different one does not match.
      operation: this.operationHere(operationId, realmOfRow),
      resource: resource
    };
    for (let attempt = 0; attempt < REDRAWS; attempt++) {
      const transactionId = this.draw(ID_BYTES);
      const statusHandle = this.draw(ID_BYTES);
      const idHash = this.hash(transactionId);
      const statusHash = this.hash(statusHandle);
      let inserted = false;
      try {
        inserted = await this.insertRow(idHash, statusHash, bound, ttlS);
      } catch (err) {
        log.debug("Caught in Transactions.create(): " +
                  ((err && err.message) || err));
        this.noteUnavailable(err);
        log.debug("Leaving Transactions.create(). Insert failed.");
        return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0001',
                            'transaction_unavailable',
          'The transaction registry could not be reached.');
      }
      if (!inserted) {
        continue;
      }
      const row = await this.readId(idHash);
      const expiresAt = row && row.expiresAt
        ? row.expiresAt : Date.now() + ttlS * 1000;
      this.audit({
        action: 'transaction.created', outcome: 'success', channel: 'http',
        target: idHash, actor: bound.subject,
        detail: this.detail(bound, '')
      });
      log.debug("Leaving Transactions.create().");
      return {
        ok: true,
        body: {
          ok: true,
          transactionId: transactionId,
          statusHandle: statusHandle,
          type: asked,
          operation: operationId,
          expiresAt: new Date(expiresAt).toISOString()
        }
      };
    }
    log.debug("Leaving Transactions.create(). Conflicts.");
    return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0006',
                        'transaction_unavailable',
      'A transaction identifier could not be stored.');
  }

  /**
   * The state of one identifier, looked up by the status secret. A handle
   * that is not this caller's is the same answer as one that was never
   * issued.
   *
   * @param input - the caller and the handle
   * @returns the view, or a refusal
   */
  async statusOf(input: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Transactions.statusOf().");
    const caller = input && input.caller;
    if (!caller) {
      log.debug("Leaving Transactions.statusOf(). No caller.");
      return this.refusal(HttpStatus.UNAUTHORIZED, 'STS-TXN-0022',
                          'transaction_unauthenticated',
        'Sign in is required.');
    }
    const handle = String((input.body && input.body.statusHandle) || '');
    if (!ID_PATTERN.test(handle)) {
      log.debug("Leaving Transactions.statusOf(). Malformed.");
      return this.unknownStatus();
    }
    let row: MemRow | null = null;
    try {
      row = await this.readStatus(this.hash(handle));
    } catch (err) {
      log.debug("Caught in Transactions.statusOf(): " +
                ((err && err.message) || err));
      this.noteUnavailable(err);
      log.debug("Leaving Transactions.statusOf(). Registry down.");
      return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                          'transaction_unavailable',
        'The transaction registry could not be reached. Try again.');
    }
    if (!this.owned(row, caller)) {
      log.debug("Leaving Transactions.statusOf(). Unknown.");
      return this.unknownStatus();
    }
    log.debug("Leaving Transactions.statusOf(). " + row.redemption + " " +
              (row.redemptionId ? 'with a redemption id' : 'unredeemed'));
    return { ok: true, body: this.viewOf(row) };
  }

  /**
   * Revokes one ISSUED identifier for the bound caller. A handle that is
   * not theirs is the unknown answer. Theirs, already redeemed, is the
   * replay answer. Neither one un-consumes a redemption.
   *
   * @param input - the caller and the handle
   * @returns the acknowledgement, or a refusal
   */
  async revoke(input: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Transactions.revoke().");
    const caller = input && input.caller;
    if (!caller) {
      log.debug("Leaving Transactions.revoke(). No caller.");
      return this.refusal(HttpStatus.UNAUTHORIZED, 'STS-TXN-0022',
                          'transaction_unauthenticated',
        'Sign in is required.');
    }
    const handle = String((input.body && input.body.statusHandle) || '');
    if (!ID_PATTERN.test(handle)) {
      log.debug("Leaving Transactions.revoke(). Malformed.");
      return this.unknownRevoke();
    }
    const statusHash = this.hash(handle);
    const realm = String(caller.realm || '');
    const clientId = String(caller.clientId || '');
    const subject = String(caller.sub || '');
    let affected = 0;
    try {
      // The driver's statement compares the subject and not the session,
      // which never changes on a row, so a cookie caller is asked first.
      if (caller.sid && !this.owned(await this.readStatus(statusHash),
                                    caller)) {
        log.debug("Leaving Transactions.revoke(). Another session's.");
        return this.unknownRevoke();
      }
      affected = await this.revokeRow(statusHash, realm, clientId, subject);
    } catch (err) {
      log.debug("Caught in Transactions.revoke(): " +
                ((err && err.message) || err));
      this.noteUnavailable(err);
      log.debug("Leaving Transactions.revoke(). Registry down.");
      return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                          'transaction_unavailable',
        'The transaction registry could not be reached. Try again.');
    }
    if (affected > 0) {
      const row = await this.readStatus(statusHash);
      this.audit({
        action: 'transaction.revoked', outcome: 'success', channel: 'http',
        target: row ? row.idHash : statusHash, actor: subject,
        detail: row ? this.detail(row, '') : { realm: realm }
      });
      log.debug("Leaving Transactions.revoke().");
      return { ok: true, body: { ok: true } };
    }
    let row: MemRow | null = null;
    try {
      row = await this.readStatus(statusHash);
    } catch (err) {
      log.debug("Caught in Transactions.revoke(): " +
                ((err && err.message) || err));
      this.noteUnavailable(err);
      log.debug("Leaving Transactions.revoke(). Registry down.");
      return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                          'transaction_unavailable',
        'The transaction registry could not be reached. Try again.');
    }
    if (!this.owned(row, caller)) {
      log.debug("Leaving Transactions.revoke(). Unknown.");
      return this.unknownRevoke();
    }
    log.debug("Leaving Transactions.revoke(). " + row.redemption);
    return this.revokeRefusal(row);
  }

  /**
   * Redeems a protected operation, or refuses it. True means the handler
   * may run; the finish listener settles the outcome. False means this
   * method already sent the refusal.
   *
   * @param input - the request, the response, the operation and the refuse
   *   function of the API that called
   * @returns whether the handler may run
   */
  async enforce(input: Json): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering Transactions.enforce().");
    const decl = this.declaration(input.document, input.operationId);
    if (!decl) {
      log.debug("Leaving Transactions.enforce(). Not protected.");
      return true;
    }
    const method = String(input.method || '').toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      this.sendRefusal(input, HttpStatus.METHOD_NOT_ALLOWED, 'STS-TXN-0015',
                       'transaction_method',
        'This method cannot redeem a transaction.');
      log.debug("Leaving Transactions.enforce(). Safe method.");
      return false;
    }
    // HOW HARD THIS REALM ENFORCES (#2491, `transactions.enforce`). `on`,
    // the default in product, refuses a marked operation sent without an
    // identifier. `warn`, development's default and what a store upgraded
    // from 1.1.x keeps (upgrade-1.1.0.sql), runs it and records
    // `transaction.missing`, so a script written before 1.2.0 marked the
    // operation keeps working while its owner finds it in the audit log;
    // an identifier that IS sent is redeemed and refused exactly as under
    // `on`. `off` consults nothing.
    const header = this.headerOf(input.req);
    const mode = this.enforcement();
    if (mode === 'off') {
      log.debug("Leaving Transactions.enforce(). Off in this realm.");
      return true;
    }
    if (header === '' && mode === 'warn') {
      const who = input.caller || {};
      this.audit({
        action: 'transaction.missing', outcome: 'success', channel: 'http',
        target: String(input.operationId || ''),
        actor: String(who.sub || ''), errorCode: 'STS-TXN-0027',
        detail: { operation: String(input.operationId || ''),
                  document: String(input.document || ''),
                  enforce: mode }
      });
      log.debug("Leaving Transactions.enforce(). Missing, warned.");
      return true;
    }
    const caller = input.caller;
    if (!caller || !caller.sub) {
      this.sendRefusal(input, HttpStatus.UNAUTHORIZED, 'STS-TXN-0022',
        'transaction_unauthenticated', 'Sign in is required.');
      log.debug("Leaving Transactions.enforce(). No caller.");
      return false;
    }
    if (header === '') {
      this.sendRefusal(input, HttpStatus.BAD_REQUEST, 'STS-TXN-0007',
                       'transaction_required',
        'This operation needs a transaction identifier.');
      log.debug("Leaving Transactions.enforce(). Missing.");
      return false;
    }
    if (!ID_PATTERN.test(header)) {
      this.sendRefusal(input, HttpStatus.BAD_REQUEST, 'STS-TXN-0023',
                       'transaction_malformed',
        'The transaction identifier is not valid.');
      log.debug("Leaving Transactions.enforce(). Malformed.");
      return false;
    }
    if (this.failClosed()) {
      this.noteUnavailable(new Error('no registry on this worker'));
      this.sendRefusal(input, HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                       'transaction_unavailable',
        'The transaction registry could not be reached. Try the same ' +
        'identifier again.');
      log.debug("Leaving Transactions.enforce(). Fail closed.");
      return false;
    }
    const expected = this.expectedOf(decl, caller, input);
    const idHash = this.hash(header);
    const redemptionId = this.draw(REDEMPTION_BYTES);
    const arm = this.armFinish(input.res, idHash, redemptionId);
    let redeemed = false;
    try {
      redeemed = await this.redeemRow(idHash, expected, redemptionId);
    } catch (err) {
      log.debug("Caught in Transactions.enforce(): " +
                ((err && err.message) || err));
      arm.won = false;
      this.noteUnavailable(err);
      this.audit({
        action: 'transaction.unavailable', outcome: 'refused',
        channel: 'http', target: idHash, actor: expected.subject,
        errorCode: 'STS-TXN-0014', detail: this.detail(expected, '')
      });
      this.sendRefusal(input, HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                       'transaction_unavailable',
        'The transaction registry could not be reached. Try the same ' +
        'identifier again.');
      log.debug("Leaving Transactions.enforce(). Unavailable.");
      return false;
    }
    if (!redeemed) {
      arm.won = false;
      await this.classify(input, idHash, expected);
      log.debug("Leaving Transactions.enforce(). Not redeemed.");
      return false;
    }
    arm.won = true;
    if (input.res && typeof input.res.set === 'function') {
      input.res.set('Iya-Redemption-ID', redemptionId);
    }
    this.audit({
      action: 'transaction.redeemed', outcome: 'success', channel: 'http',
      target: idHash, actor: expected.subject,
      detail: this.detail(expected, redemptionId)
    });
    log.debug("Leaving Transactions.enforce().");
    return true;
  }

  /**
   * Moves ISSUED rows whose lifetime has passed to EXPIRED.
   *
   * @returns how many rows this sweep moved
   */
  async expireNow(): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.expireNow().");
    const driver = this.driver();
    try {
      const count = driver ? Number(await driver.expireTransactions()) || 0
                           : this.expireMemory();
      if (count > 0) {
        this.audit({
          action: 'transaction.expired', outcome: 'success',
          channel: 'internal', target: 'sts_transactions',
          detail: { count: count }
        });
      }
      log.debug("Leaving Transactions.expireNow(). " + count);
      return count;
    } catch (err) {
      log.debug("Caught in Transactions.expireNow(): " +
                ((err && err.message) || err));
      this.jobFailed(err);
      log.debug("Leaving Transactions.expireNow(). Failed.");
      throw err;
    }
  }

  /**
   * Replaces terminal rows past the body retention with a tombstone.
   *
   * @returns how many rows this sweep tombstoned
   */
  async purgeBodiesNow(): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.purgeBodiesNow().");
    const retention = this.intSetting('transactions.bodyRetentionS', 86400) *
                      1000;
    const driver = this.driver();
    try {
      const count = driver
        ? Number(await driver.purgeTransactionBodies(retention)) || 0
        : this.purgeBodiesMemory(retention);
      log.debug("Leaving Transactions.purgeBodiesNow(). " + count);
      return count;
    } catch (err) {
      log.debug("Caught in Transactions.purgeBodiesNow(): " +
                ((err && err.message) || err));
      this.jobFailed(err);
      log.debug("Leaving Transactions.purgeBodiesNow(). Failed.");
      throw err;
    }
  }

  /**
   * Deletes tombstones past their retention.
   *
   * @returns how many rows this sweep deleted
   */
  async purgeTombstonesNow(): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.purgeTombstonesNow().");
    const retention = this.intSetting(
      'transactions.tombstoneRetentionS', 31622400) * 1000;
    const keep = this.intSetting('transactions.maxTombstones', 5000000);
    const driver = this.driver();
    try {
      // Past the retention first, then the oldest beyond the cap (#2482).
      // The cap used to refuse every create once it was reached; keeping
      // the newest `keep` instead costs only the replay CLASS of a very old
      // identifier, which a presentation then hears as unknown — refused
      // either way.
      let count = 0;
      if (driver) {
        count = Number(await driver.purgeTransactionTombstones(retention)) ||
                0;
        count += Number(await driver.trimTransactionTombstones(keep)) || 0;
      } else {
        count = this.purgeTombstonesMemory(retention) +
                this.trimTombstonesMemory(keep);
      }
      log.debug("Leaving Transactions.purgeTombstonesNow(). " + count);
      return count;
    } catch (err) {
      log.debug("Caught in Transactions.purgeTombstonesNow(): " +
                ((err && err.message) || err));
      this.jobFailed(err);
      log.debug("Leaving Transactions.purgeTombstonesNow(). Failed.");
      throw err;
    }
  }

  /**
   * Moves REDEEMED rows still PENDING, older than `olderThanSeconds`, to
   * UNKNOWN. The `transactions.retire-pending` job calls it (#2482). The
   * redemption stays REDEEMED.
   *
   * @param olderThanSeconds - how old a pending row must be, 120 to 86400
   * @returns how many rows moved
   */
  async retirePending(olderThanSeconds: number): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.retirePending().");
    let seconds = Math.floor(Number(olderThanSeconds) || 0);
    if (seconds < 120) {
      seconds = 120;
    }
    if (seconds > 86400) {
      seconds = 86400;
    }
    const driver = this.driver();
    try {
      const count = driver
        ? Number(await driver.retirePendingTransactions(seconds * 1000)) || 0
        : this.retireMemory(seconds * 1000);
      if (count > 0) {
        // A row the job retires is one whose response never settled, so
        // this is a fact an operator wants, not a heartbeat: nothing is
        // recorded for a run that moved nothing.
        this.audit({
          action: 'transaction.retired', outcome: 'success',
          channel: 'internal', target: 'sts_transactions',
          detail: { count: count, olderThanSeconds: seconds }
        });
      }
      log.debug("Leaving Transactions.retirePending(). " + count);
      return count;
    } catch (err) {
      // The driver already tagged STS-TXN-0025. The rows stay PENDING.
      log.debug("Caught in Transactions.retirePending(): " +
                ((err && err.message) || err));
      log.debug("Leaving Transactions.retirePending(). Failed.");
      throw err;
    }
  }

  /**
   * Why a database sweep stays off, or '' when the writer has the table.
   *
   * @returns the reason, or ''
   */
  private databaseOff(): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.databaseOff().");
    const driver = this.driver();
    log.debug("Leaving Transactions.databaseOff().");
    return driver && typeof driver.expireTransactions === 'function'
      ? '' : 'the transaction registry is not in a database here';
  }

  /**
   * The open driver when it can redeem, or null. A null on the front
   * process means the in-process map. A null in a worker fails closed.
   *
   * @returns the driver, or null
   */
  private driver(): Json | null {
    const { log } = this.deps;
    log.debug("Entering Transactions.driver().");
    let store: Json = null;
    try {
      const persistence = this.deps.persistence();
      store = persistence && persistence.clusterStore
        ? persistence.clusterStore() : null;
    } catch (err) {
      // A store that cannot be asked is no store. The caller fails closed
      // or uses the map, which is decided by where this process runs.
      log.debug("Caught in Transactions.driver(): " +
                ((err && err.message) || err));
      store = null;
    }
    if (!store || typeof store.redeemTransaction !== 'function') {
      log.debug("Leaving Transactions.driver(). None.");
      return null;
    }
    log.debug("Leaving Transactions.driver().");
    return store;
  }

  /**
   * Whether this process must refuse rather than touch the map.
   *
   * @returns true in a worker with no redeem method
   */
  private failClosed(): boolean {
    const { log } = this.deps;
    log.debug("Entering Transactions.failClosed().");
    const closed = !!this.deps.workerInThread() && !this.driver();
    log.debug("Leaving Transactions.failClosed().");
    return closed;
  }

  /**
   * The declaration map, read once. A missing file protects nothing.
   *
   * @returns the map
   */
  private map(): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.map().");
    if (this.mapCache) {
      log.debug("Leaving Transactions.map(). Cached.");
      return this.mapCache;
    }
    try {
      const loaded = require('./model_tables').file('transactions.json');
      this.mapCache = loaded && typeof loaded === 'object' ? loaded : {};
    } catch (err) {
      // Startup refuses a built tree that lists this file and lacks it.
      // A test that has not generated it yet protects nothing, which is
      // the same as decorating no operation.
      log.debug("Caught in Transactions.map(): " +
                ((err && err.message) || err));
      this.mapCache = {};
    }
    log.debug("Leaving Transactions.map().");
    return this.mapCache;
  }

  /**
   * Which binding columns a declaration names.
   *
   * @param decl - the declaration
   * @returns the flags
   */
  private bindList(decl: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.bindList().");
    const list = Array.isArray(decl && decl.bind) ? decl.bind.map(String)
                                                   : [];
    log.debug("Leaving Transactions.bindList().");
    return {
      session: list.indexOf('session') >= 0,
      resource: list.indexOf('resource') >= 0
    };
  }

  /**
   * The sign-on session of the access token's `jti`, or ''.
   *
   * Access tokens do not carry `sid`. The lookup is the one the account
   * gate already uses.
   *
   * @param caller - the authenticated caller
   * @returns the session id, or ''
   */
  private sessionOf(caller: Json): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.sessionOf().");
    // A COOKIE SURFACE NAMES ITS SESSION ITSELF (#2491). The sign-in API,
    // the sign-out and GNAP's interaction pages present no access token;
    // their door reads the sign-on session the browser's cookie holds,
    // after the CSRF binding proved the page is this service's, and passes
    // its id as `sid`. A bearer API never sets it, so a token caller is
    // still bound only through its `jti`.
    if (caller && caller.sid) {
      log.debug("Leaving Transactions.sessionOf(). The cookie's session.");
      return String(caller.sid);
    }
    // IN THE REALM THAT ISSUED THE TOKEN, not the one the request is in.
    // The token register is per realm, and a service administrator signed
    // in through the default realm administers a trust realm with a token
    // the default realm issued: asked in the trust realm, the lookup found
    // nothing and every marked console write there was refused
    // STS-TXN-0004. The management API's gate asks the same register the
    // same way (`AdminApi.endedSessionOf()`), and the caller's `realm` is
    // the token's realm wherever it is set.
    const jti = caller && caller.jti;
    const tokenRealm = String((caller && caller.realm) || '');
    let sid = '';
    try {
      const stats = this.deps.stats();
      const realms = this.deps.realms();
      const issuer = tokenRealm && typeof realms.get === 'function' &&
        typeof realms.run === 'function' ? realms.get(tokenRealm) : null;
      sid = String((issuer
        ? realms.run(issuer, function (): string {
          return stats.sessionIdOfJti(jti);
        })
        : stats.sessionIdOfJti(jti)) || '');
    } catch (err) {
      // An empty lookup refuses a session-bound create. It does not invent
      // a session.
      log.debug("Caught in Transactions.sessionOf(): " +
                ((err && err.message) || err));
      sid = '';
    }
    // A PROGRAM'S TOKEN IS ITS OWN BINDING (#2761). A client-credentials
    // token, an application's or a service account's, has no sign-on
    // session, so until #2761 its create was refused and, with
    // `transactions.enforce` on (product's default), a script could call no
    // marked operation at all. Only a caller the door marks `program` gets
    // this, and only when no session was found: the identifier is then
    // redeemable by that one access token, which is narrower than the
    // session a person's identifier is bound to. A person's token with no
    // session is still refused. The prefix keeps it from ever equalling a
    // session id.
    if (!sid && caller && caller.program === true && jti) {
      const bound = 'token:' + String(jti);
      if (bound.length <= LIMITS.session_id) {
        log.debug("Leaving Transactions.sessionOf(). The program's token.");
        return bound;
      }
    }
    log.debug("Leaving Transactions.sessionOf().");
    return sid;
  }

  /**
   * A binding field that does not fit its column, or ''.
   *
   * @param caller - the caller
   * @param operationId - the operation
   * @param resource - the resource, if the client sent one
   * @returns the field, or ''
   */
  private tooWide(caller: Json, operationId: string,
                  resource: unknown): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.tooWide().");
    const fields: Record<string, string> = {
      realm: String(caller.realm || ''),
      client_id: String(caller.clientId || ''),
      subject: String(caller.sub || ''),
      operation: String(operationId || ''),
      resource: String(resource || '')
    };
    const names = Object.keys(fields);
    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      if (fields[name].length > LIMITS[name]) {
        log.debug("Leaving Transactions.tooWide(). " + name);
        return name;
      }
    }
    log.debug("Leaving Transactions.tooWide().");
    return '';
  }

  /**
   * The lifetime, clamped to the settings. The client does not send an
   * absolute expiry.
   *
   * @param asked - `ttlSeconds`, if the client sent one
   * @returns seconds
   */
  private ttlSeconds(asked: unknown): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.ttlSeconds().");
    const floor = 60;
    const maxTtl = this.intSetting('transactions.maxTtlS', 3600);
    const dflt = this.intSetting('transactions.defaultTtlS', 600);
    let ttl = asked === undefined || asked === null ? dflt : Number(asked);
    if (!Number.isFinite(ttl)) {
      ttl = dflt;
    }
    ttl = Math.floor(ttl);
    if (ttl < floor) {
      ttl = floor;
    }
    if (ttl > maxTtl) {
      ttl = maxTtl;
    }
    log.debug("Leaving Transactions.ttlSeconds().");
    return ttl;
  }

  /**
   * An integer setting. Zero is a value, so a missing setting is the only
   * thing that falls back.
   *
   * @param key - the setting
   * @param fallback - used when the setting is not a finite number
   * @returns the number
   */
  /**
   * This realm's `transactions.enforce`: on, warn or off. Anything else,
   * or a setting that cannot be read, is `on`: a protected operation is
   * never opened by a value nobody chose.
   *
   * @returns on, warn or off
   */
  enforcement(): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.enforcement().");
    let value = 'on';
    try {
      value = String(this.deps.config().value('transactions.enforce'));
    } catch (err) {
      log.debug("Caught in Transactions.enforcement(): " +
                ((err && err.message) || err));
      value = 'on';
    }
    if (value !== 'warn' && value !== 'off') {
      value = 'on';
    }
    log.debug("Leaving Transactions.enforcement(). " + value);
    return value;
  }

  private intSetting(key: string, fallback: number): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.intSetting(). " + key);
    let n = NaN;
    try {
      n = Number(this.deps.config().value(key));
    } catch (err) {
      log.debug("Caught in Transactions.intSetting(): " +
                ((err && err.message) || err));
      n = NaN;
    }
    log.debug("Leaving Transactions.intSetting().");
    return Number.isFinite(n) ? n : fallback;
  }

  /**
   * Counts one create against the transaction-create budget.
   *
   * @param req - the request
   * @param caller - the caller
   * @returns the budget's answer
   */
  private chargeCreate(req: Json, caller: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Transactions.chargeCreate().");
    const most = this.intSetting('transactions.createsPerSubject', 60);
    const windowS = this.intSetting('transactions.createWindowS', 60);
    // A cookie caller is counted by its session, not its subject (#2491):
    // every browser not signed in yet shares the arrival subject, and one
    // budget for all of them would let one page spend every other's.
    const who = caller.sid ? 'sid:' + String(caller.sid)
                           : String(caller.sub || '');
    const subject = String(caller.realm || '') + '|' + who;
    log.debug("Leaving Transactions.chargeCreate().");
    return this.deps.websecurity().subjectActShared(
      'transaction-create', req, subject, most, windowS, 'STS-TXN-0005');
  }

  /**
   * How many of one realm's rows are live, counted no further than `cap`
   * (#2482): ISSUED and not expired, or REDEEMED and still PENDING.
   *
   * @param realm - the realm the new row would be written in
   * @param cap - the most worth counting
   * @returns the count, at most `cap` from the store's side
   */
  private async liveCount(realm: string, cap: number): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.liveCount().");
    const driver = this.driver();
    if (driver) {
      const n = Number(await driver.countLiveTransactions(realm, cap)) || 0;
      log.debug("Leaving Transactions.liveCount().");
      return n;
    }
    if (this.failClosed()) {
      log.debug("Leaving Transactions.liveCount(). Fail closed.");
      throw new Error('no registry on this worker');
    }
    log.debug("Leaving Transactions.liveCount(). Memory.");
    return this.liveMemory(realm, cap);
  }

  /**
   * The map's live count for one realm. It walks that realm's set of live
   * candidates only — a row joins it when it is issued and leaves it the
   * first time it is seen settled, revoked, expired or purged — so the cost
   * is the realm's live rows, as the store's index range is, and never the
   * settled history. Synchronous: one thread, no await between the walk
   * and the answer.
   *
   * @param realm - the realm
   * @param cap - the most worth counting
   * @returns the count
   */
  private liveMemory(realm: string, cap: number): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.liveMemory().");
    const ids = this.liveByRealm.get(realm);
    if (!ids) {
      log.debug("Leaving Transactions.liveMemory(). None.");
      return 0;
    }
    const now = Date.now();
    let live = 0;
    const self = this;
    ids.forEach(function (idHash) {
      const row = self.rows.get(idHash);
      const still = !!row && row.realm === realm &&
        ((row.redemption === 'ISSUED' && row.expiresAt > now) ||
         (row.redemption === 'REDEEMED' && row.outcome === 'PENDING'));
      if (!still) {
        ids.delete(idHash);
        return;
      }
      if (live < cap) {
        live++;
      }
    });
    if (ids.size === 0) {
      this.liveByRealm.delete(realm);
    }
    log.debug("Leaving Transactions.liveMemory().");
    return live;
  }

  /**
   * Inserts one ISSUED row. False means the hash collided.
   *
   * @param idHash - the identifier's hash
   * @param statusHash - the status secret's hash
   * @param bound - the binding
   * @param ttlS - the lifetime, in seconds
   * @returns whether a row was inserted
   */
  private async insertRow(idHash: string, statusHash: string, bound: Json,
                          ttlS: number): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering Transactions.insertRow().");
    const driver = this.driver();
    if (driver) {
      const answer = await driver.insertTransaction({
        idHash: idHash, statusHash: statusHash, type: bound.type,
        realm: bound.realm, clientId: bound.clientId, subject: bound.subject,
        sessionId: bound.sessionId, operation: bound.operation,
        resource: bound.resource, ttlMs: ttlS * 1000, origin: ''
      });
      log.debug("Leaving Transactions.insertRow().");
      return !!(answer && answer.inserted);
    }
    if (this.failClosed()) {
      log.debug("Leaving Transactions.insertRow(). Fail closed.");
      throw new Error('no registry on this worker');
    }
    // No await between the collision check and the set. This function is
    // synchronous from here to the return, so two callers on one thread
    // cannot both pass the check. A second process has no map.
    if (this.rows.has(idHash) || this.byStatus.has(statusHash)) {
      log.debug("Leaving Transactions.insertRow(). Collision.");
      return false;
    }
    const now = Date.now();
    const row: MemRow = {
      idHash: idHash, statusHash: statusHash, type: bound.type,
      realm: bound.realm, clientId: bound.clientId, subject: bound.subject,
      sessionId: bound.sessionId, operation: bound.operation,
      resource: bound.resource, redemption: 'ISSUED', outcome: '',
      redemptionId: '', createdAt: now, expiresAt: now + ttlS * 1000,
      redeemedAt: 0, finishedAt: 0, revokedAt: 0, tombstonedAt: 0,
      origin: '', dbNow: now
    };
    this.rows.set(idHash, row);
    this.byStatus.set(statusHash, idHash);
    let ids = this.liveByRealm.get(row.realm);
    if (!ids) {
      ids = new Set<string>();
      this.liveByRealm.set(row.realm, ids);
    }
    ids.add(idHash);
    log.debug("Leaving Transactions.insertRow().");
    return true;
  }

  /**
   * The winning update. False means zero rows changed.
   *
   * @param idHash - the identifier's hash
   * @param expected - the binding this call presents
   * @param redemptionId - the redemption id of this attempt
   * @returns whether this call won
   */
  private async redeemRow(idHash: string, expected: Json,
                          redemptionId: string): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering Transactions.redeemRow().");
    const driver = this.driver();
    if (driver) {
      const answer = await driver.redeemTransaction({
        idHash: idHash, type: expected.type, realm: expected.realm,
        clientId: expected.clientId, subject: expected.subject,
        sessionId: expected.sessionId, operation: expected.operation,
        resource: expected.resource, redemptionId: redemptionId
      });
      log.debug("Leaving Transactions.redeemRow().");
      return !!(answer && answer.redeemed);
    }
    log.debug("Leaving Transactions.redeemRow(). Memory.");
    return this.redeemMemory(idHash, expected, redemptionId);
  }

  /**
   * The map's compare-and-set. Synchronous on purpose: an await here would
   * let a second call on this thread observe the row still ISSUED.
   *
   * @param idHash - the identifier's hash
   * @param expected - the binding
   * @param redemptionId - this attempt's redemption id
   * @returns whether this call won
   */
  private redeemMemory(idHash: string, expected: Json,
                       redemptionId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Transactions.redeemMemory().");
    const row = this.rows.get(idHash);
    const now = Date.now();
    if (!row || row.redemption !== 'ISSUED' || row.expiresAt <= now ||
        !this.sameBinding(row, expected)) {
      log.debug("Leaving Transactions.redeemMemory(). No.");
      return false;
    }
    row.redemption = 'REDEEMED';
    row.outcome = 'PENDING';
    row.redemptionId = redemptionId;
    row.redeemedAt = now;
    row.dbNow = now;
    log.debug("Leaving Transactions.redeemMemory().");
    return true;
  }

  /**
   * @param row - a stored row
   * @param expected - the binding this call presents
   * @returns whether every bound column matches
   */
  private sameBinding(row: Json, expected: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering Transactions.sameBinding().");
    const same = row.type === expected.type &&
      row.realm === expected.realm &&
      row.clientId === expected.clientId &&
      row.subject === expected.subject &&
      row.sessionId === expected.sessionId &&
      row.operation === expected.operation &&
      row.resource === expected.resource;
    log.debug("Leaving Transactions.sameBinding().");
    return same;
  }

  /**
   * Says why a redeem matched nothing, and sends that refusal.
   *
   * @param input - the enforce arguments
   * @param idHash - the identifier's hash
   * @param expected - the binding this call presented
   */
  private async classify(input: Json, idHash: string,
                         expected: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering Transactions.classify().");
    let row: MemRow | null = null;
    try {
      row = await this.readId(idHash);
    } catch (err) {
      log.debug("Caught in Transactions.classify(): " +
                ((err && err.message) || err));
      this.noteUnavailable(err);
      this.sendRefusal(input, HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                       'transaction_unavailable',
        'The transaction registry could not be reached. Try the same ' +
        'identifier again.');
      log.debug("Leaving Transactions.classify(). Unavailable.");
      return;
    }
    if (!row) {
      // Its own action (#2482): `transaction.unavailable` means the
      // registry could not be asked, and an outage alarm on it must not
      // fire for every mistyped, guessed or long-purged identifier.
      this.auditRefusal('transaction.unknown', 'STS-TXN-0008', idHash,
                        expected, {});
      this.sendRefusal(input, HttpStatus.BAD_REQUEST, 'STS-TXN-0008',
                       'transaction_unknown',
        'No such transaction.');
      log.debug("Leaving Transactions.classify(). Unknown.");
      return;
    }
    // A body purge clears type and the binding and leaves a tombstone.
    // That row is still a replay: the identifier was used. Saying it is
    // the wrong kind would invite another use of the same identifier.
    if (row.redemption === 'TOMBSTONE') {
      this.auditRefusal('transaction.replay', 'STS-TXN-0010', idHash,
                        expected, { concurrent: false });
      this.sendRefusal(input, HttpStatus.CONFLICT, 'STS-TXN-0010',
                       'transaction_replay',
        'This transaction was already used. It cannot be used again.');
      log.debug("Leaving Transactions.classify(). Tombstone.");
      return;
    }
    if (row.type !== expected.type) {
      this.auditRefusal('transaction.context', 'STS-TXN-0013', idHash,
                        expected, { field: 'type' });
      this.sendRefusal(input, HttpStatus.FORBIDDEN, 'STS-TXN-0013',
                       'transaction_type',
        'This transaction is the wrong kind.');
      log.debug("Leaving Transactions.classify(). Type.");
      return;
    }
    const field = this.mismatch(row, expected);
    if (field) {
      this.auditRefusal('transaction.context', 'STS-TXN-0012', idHash,
                        expected, { field: field });
      this.sendRefusal(input, HttpStatus.FORBIDDEN, 'STS-TXN-0012',
                       'transaction_context',
        'This transaction is for a different operation.');
      log.debug("Leaving Transactions.classify(). " + field);
      return;
    }
    if (row.redemption === 'REVOKED') {
      this.auditRefusal('transaction.context', 'STS-TXN-0011', idHash,
                        expected, {});
      this.sendRefusal(input, HttpStatus.BAD_REQUEST, 'STS-TXN-0011',
                       'transaction_revoked',
        'This transaction was revoked.');
      log.debug("Leaving Transactions.classify(). Revoked.");
      return;
    }
    const now = row.dbNow || Date.now();
    if (row.redemption === 'EXPIRED' ||
        (row.redemption === 'ISSUED' && row.expiresAt <= now)) {
      this.auditRefusal('transaction.context', 'STS-TXN-0009', idHash,
                        expected, {});
      this.sendRefusal(input, HttpStatus.BAD_REQUEST, 'STS-TXN-0009',
                       'transaction_expired',
        'This transaction has expired.');
      log.debug("Leaving Transactions.classify(). Expired.");
      return;
    }
    if (row.redemption === 'REDEEMED' || row.redemption === 'TOMBSTONE') {
      const concurrent = row.redeemedAt > 0 &&
        Math.abs(now - row.redeemedAt) <= CONCURRENT_MS;
      this.auditRefusal('transaction.replay', 'STS-TXN-0010', idHash,
                        expected, { concurrent: concurrent });
      this.sendRefusal(input, HttpStatus.CONFLICT, 'STS-TXN-0010',
                       'transaction_replay',
        'This transaction was already used. It cannot be used again.');
      log.debug("Leaving Transactions.classify(). Replay.");
      return;
    }
    this.noteUnavailable(new Error('issued row did not redeem'));
    this.auditRefusal('transaction.unavailable', 'STS-TXN-0014', idHash,
                      expected, {});
    this.sendRefusal(input, HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                     'transaction_unavailable',
      'The transaction registry could not be reached. Try the same ' +
      'identifier again.');
    log.debug("Leaving Transactions.classify(). Still issued.");
  }

  /**
   * The first binding column that differs, or ''.
   *
   * @param row - the stored row
   * @param expected - the binding this call presented
   * @returns the field name, or ''
   */
  private mismatch(row: Json, expected: Json): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.mismatch().");
    const pairs = [
      ['realm', 'realm'], ['client', 'clientId'], ['subject', 'subject'],
      ['session', 'sessionId'], ['operation', 'operation'],
      ['resource', 'resource']
    ];
    for (let i = 0; i < pairs.length; i++) {
      const label = pairs[i][0];
      const key = pairs[i][1];
      if (String(row[key] || '') !== String(expected[key] || '')) {
        log.debug("Leaving Transactions.mismatch(). " + label);
        return label;
      }
    }
    log.debug("Leaving Transactions.mismatch().");
    return '';
  }

  /**
   * The binding a redeem must match. The session is the sign-on session of
   * the token's `jti`, on every redeem. The operation is the operation
   * this call is, on every redeem. Resource is empty unless the
   * declaration binds it.
   *
   * @param decl - the declaration
   * @param caller - the caller
   * @param input - the enforce arguments
   * @returns the binding
   */
  private expectedOf(decl: Json, caller: Json, input: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.expectedOf().");
    const binds = this.bindList(decl);
    let resource = '';
    if (binds.resource) {
      const params = (input.req && input.req.params) || {};
      resource = String(params[String(decl.resourceFrom || '')] || '');
    }
    log.debug("Leaving Transactions.expectedOf().");
    return {
      type: String(decl.type || ''),
      realm: String(caller.realm || this.deps.realms().currentId() || ''),
      clientId: String(caller.clientId || ''),
      subject: String(caller.sub || ''),
      sessionId: this.sessionOf(caller),
      operation: this.operationHere(String(input.operationId || ''),
        String(caller.realm || this.deps.realms().currentId() || '')),
      resource: resource
    };
  }

  /**
   * An operation as a row holds it: with the realm it ACTS in after an `@`,
   * where that is not the realm that issued the caller's token. A service
   * administrator's one token acts in every realm, so the token's realm alone
   * let an identifier made for one realm's operation redeem the same
   * operation in another. An operation id carries no `@` of its own.
   *
   * @param operationId - the operation
   * @param tokenRealm - the realm the row is counted under
   * @returns the operation, qualified where it has to be
   */
  private operationHere(operationId: string, tokenRealm: string): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.operationHere().");
    const acting = String(this.deps.realms().currentId() || '');
    log.debug("Leaving Transactions.operationHere().");
    return !acting || acting === tokenRealm ? operationId
                                            : operationId + '@' + acting;
  }

  /**
   * The presented identifier, or '' when the header is absent.
   *
   * @param req - the request
   * @returns the header value
   */
  private headerOf(req: Json): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.headerOf().");
    let value = '';
    if (req && typeof req.get === 'function') {
      value = String(req.get('Iya-Transaction-ID') || '');
    } else if (req && req.headers) {
      value = String(req.headers['iya-transaction-id'] || '');
    }
    log.debug("Leaving Transactions.headerOf().");
    return value.trim();
  }

  /**
   * Arms the listeners that settle the outcome: COMPLETED or FAILED when
   * the response finishes, UNKNOWN when its connection closes first
   * (#2482). `won` stays false until the redeem update matches, so a
   * refusal does not settle.
   *
   * A CLOSE WITHOUT A FINISH is a client that went away, a proxy that cut
   * the connection, or a socket error. The handler may still be running and
   * may still change something, so neither COMPLETED nor FAILED is true:
   * the row is settled UNKNOWN, which is what the status handle then says,
   * rather than left PENDING forever. Until #2482 only `finish` was
   * listened to, and every such row stayed PENDING, counted as live and
   * never purged. Node emits `close` after `finish` as well, so the one
   * `settled` flag makes the first listener the only one; the store's
   * PENDING-only update is the guard across processes.
   *
   * @param res - the response
   * @param idHash - the identifier's hash
   * @param redemptionId - this attempt's redemption id
   * @returns the flag the redeem sets
   */
  private armFinish(res: Json, idHash: string,
                    redemptionId: string): { won: boolean } {
    const { log } = this.deps;
    log.debug("Entering Transactions.armFinish().");
    const flag = { won: false };
    if (!res || typeof res.once !== 'function') {
      log.debug("Leaving Transactions.armFinish(). No response.");
      return flag;
    }
    const self = this;
    const realms = this.deps.realms();
    const realm = realms.current();
    let settled = false;
    const settleAs = function (outcome: string): void {
      if (!flag.won || settled) {
        return;
      }
      settled = true;
      self.settle(idHash, redemptionId, outcome, res).catch(function (err) {
        // The response has already left. The row stays PENDING when the
        // update throws, which is what STS-TXN-0018 records inside settle,
        // and the retire job moves it to UNKNOWN later.
        log.debug("Caught in Transactions.armFinish(): " +
                  ((err && err.message) || err));
      });
    };
    res.once('finish', realms.bind(realm, function () {
      const code = Number(res.statusCode) || 0;
      settleAs(code >= 200 && code < 300 ? 'COMPLETED' : 'FAILED');
    }));
    res.once('close', realms.bind(realm, function () {
      if (res.writableFinished === true) {
        // `finish` has run (or is about to on this tick) and settles.
        return;
      }
      settleAs('UNKNOWN');
    }));
    log.debug("Leaving Transactions.armFinish().");
    return flag;
  }

  /**
   * PENDING to a terminal outcome, only for the redemption that won.
   *
   * @param idHash - the identifier's hash
   * @param redemptionId - the winning redemption id
   * @param outcome - COMPLETED, FAILED or UNKNOWN
   * @param res - the response, for a code the handler marked
   */
  private async settle(idHash: string, redemptionId: string, outcome: string,
                       res: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering Transactions.settle(). " + outcome);
    let affected = 0;
    try {
      affected = await this.settleRow(idHash, redemptionId, outcome);
    } catch (err) {
      log.debug("Caught in Transactions.settle(): " +
                ((err && err.message) || err));
      this.settleFailed(idHash, redemptionId, outcome, err);
      log.debug("Leaving Transactions.settle(). Failed.");
      return;
    }
    if (affected > 0 && outcome === 'UNKNOWN') {
      this.audit({
        action: 'transaction.retired', outcome: 'error', channel: 'http',
        target: idHash, errorCode: 'STS-TXN-0026',
        detail: { outcome: outcome, redemptionId: redemptionId,
                  reason: 'connection closed before the response finished' }
      });
      log.debug("Leaving Transactions.settle(). Unknown.");
      return;
    }
    if (affected > 0) {
      // A FAILED SETTLE IS NOT A SECOND FAILURE (rcbj, 2026-12-08: an error
      // is not counted twice). The operation that failed has recorded its
      // own row under its own code; this row records only what became of
      // the identifier. So it carries no `errorCode` — the operation's code
      // goes in `detail.operationErrorCode`, where a reader of this row
      // still finds why — and its outcome follows the operation's answer:
      // `refused` for a 4xx, which is this service saying no, and `error`
      // only for a 5xx, which is this service failing (`common/audit.js`).
      // Until then every refused act with an identifier was a second row
      // under the act's code and a second `error`.
      const failed = outcome !== 'COMPLETED';
      const status = Number(res && res.statusCode) || 0;
      const marked = failed ? this.markedCode(res) : '';
      const detail: Json = { outcome: outcome, redemptionId: redemptionId };
      if (failed) {
        detail.status = status;
        if (marked) {
          detail.operationErrorCode = marked;
        }
      }
      this.audit({
        action: failed ? 'transaction.failed' : 'transaction.completed',
        outcome: !failed ? 'success' :
          (status >= HttpStatus.BAD_REQUEST &&
           status < HttpStatus.INTERNAL_SERVER_ERROR ? 'refused' : 'error'),
        channel: 'http', target: idHash,
        // error-code: none — the operation's own row carries its code
        errorCode: '',
        detail: detail
      });
      log.debug("Leaving Transactions.settle().");
      return;
    }
    const row = await this.readId(idHash);
    if (row && row.redemptionId === redemptionId && row.outcome &&
        row.outcome !== 'PENDING') {
      log.debug("Leaving Transactions.settle(). Already terminal.");
      return;
    }
    this.settleFailed(idHash, redemptionId, outcome,
                      new Error('the outcome row was still pending'));
    log.debug("Leaving Transactions.settle(). Still pending.");
  }

  /**
   * Records that the outcome update did not land. The row stays PENDING.
   *
   * @param idHash - the identifier's hash
   * @param redemptionId - the redemption id
   * @param outcome - the outcome that was not written
   * @param err - why
   */
  private settleFailed(idHash: string, redemptionId: string, outcome: string,
                       err: Json): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.settleFailed().");
    log.error(this.deps.errorCodes().tag('STS-TXN-0018') +
              'the transaction outcome could not be written (' + outcome +
              '): ' + ((err && err.message) || err));
    this.audit({
      action: 'transaction.failed', outcome: 'error', channel: 'http',
      target: idHash, errorCode: 'STS-TXN-0018',
      detail: { outcome: outcome, redemptionId: redemptionId }
    });
    log.debug("Leaving Transactions.settleFailed().");
  }

  /**
   * @param idHash - the identifier's hash
   * @param redemptionId - the redemption id
   * @param outcome - the terminal outcome
   * @returns how many rows changed
   */
  private async settleRow(idHash: string, redemptionId: string,
                          outcome: string): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.settleRow().");
    const driver = this.driver();
    if (driver) {
      const n = Number(await driver.settleTransaction(
        idHash, redemptionId, outcome)) || 0;
      log.debug("Leaving Transactions.settleRow().");
      return n;
    }
    const row = this.rows.get(idHash);
    if (!row || row.redemption !== 'REDEEMED' || row.outcome !== 'PENDING' ||
        row.redemptionId !== redemptionId) {
      log.debug("Leaving Transactions.settleRow(). None.");
      return 0;
    }
    row.outcome = outcome;
    row.finishedAt = Date.now();
    log.debug("Leaving Transactions.settleRow().");
    return 1;
  }

  /**
   * @param statusHash - the status secret's hash
   * @param realm - the caller's realm
   * @param clientId - the caller's client
   * @param subject - the caller's subject
   * @returns how many rows changed
   */
  private async revokeRow(statusHash: string, realm: string, clientId: string,
                          subject: string): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering Transactions.revokeRow().");
    const driver = this.driver();
    if (driver) {
      const n = Number(await driver.revokeTransaction(
        statusHash, realm, clientId, subject)) || 0;
      log.debug("Leaving Transactions.revokeRow().");
      return n;
    }
    const idHash = this.byStatus.get(statusHash) || '';
    const row = idHash ? this.rows.get(idHash) : undefined;
    if (!row || row.redemption !== 'ISSUED' || row.realm !== realm ||
        row.clientId !== clientId || row.subject !== subject) {
      log.debug("Leaving Transactions.revokeRow(). None.");
      return 0;
    }
    row.redemption = 'REVOKED';
    row.revokedAt = Date.now();
    log.debug("Leaving Transactions.revokeRow().");
    return 1;
  }

  /**
   * @param idHash - the identifier's hash
   * @returns the row, or null
   */
  private async readId(idHash: string): Promise<MemRow | null> {
    const { log } = this.deps;
    log.debug("Entering Transactions.readId().");
    const driver = this.driver();
    if (driver) {
      const row = await driver.readByIdHash(idHash);
      log.debug("Leaving Transactions.readId().");
      return row || null;
    }
    const row = this.rows.get(idHash) || null;
    if (row) {
      row.dbNow = Date.now();
    }
    log.debug("Leaving Transactions.readId().");
    return row;
  }

  /**
   * @param statusHash - the status secret's hash
   * @returns the row, or null
   */
  private async readStatus(statusHash: string): Promise<MemRow | null> {
    const { log } = this.deps;
    log.debug("Entering Transactions.readStatus().");
    const driver = this.driver();
    if (driver) {
      const row = await driver.readByStatusHash(statusHash);
      log.debug("Leaving Transactions.readStatus().");
      return row || null;
    }
    const idHash = this.byStatus.get(statusHash) || '';
    log.debug("Leaving Transactions.readStatus().");
    return idHash ? this.readId(idHash) : null;
  }

  /**
   * Whether the row is this caller's and still names them. A tombstone has
   * cleared the subject, so it is not theirs.
   *
   * @param row - the row, or null
   * @param caller - the caller
   * @returns true when status may describe it
   */
  private owned(row: MemRow | null, caller: Json): row is MemRow {
    const { log } = this.deps;
    log.debug("Entering Transactions.owned().");
    const yes = !!row && row.redemption !== 'TOMBSTONE' &&
      row.realm === String(caller.realm || '') &&
      row.clientId === String(caller.clientId || '') &&
      row.subject === String(caller.sub || '') && row.subject !== '' &&
      // A COOKIE CALLER IS ITS SESSION. Before sign-in every browser has the
      // one arrival subject, so the subject alone is nobody in particular.
      // A token caller is not held to it: its next token may be another
      // session's and its identifier is still its own.
      (!caller.sid || row.sessionId === String(caller.sid));
    log.debug("Leaving Transactions.owned().");
    return yes;
  }

  /**
   * The status view. The handle is not echoed. Empty times are null.
   *
   * @param row - the owned row
   * @returns the body
   */
  private viewOf(row: MemRow): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.viewOf().");
    log.debug("Leaving Transactions.viewOf().");
    return {
      ok: true,
      redemption: row.redemption,
      outcome: row.outcome ? row.outcome : null,
      type: row.type,
      operation: String(row.operation || '').split('@')[0],
      expiresAt: new Date(row.expiresAt).toISOString(),
      redeemedAt: row.redeemedAt ? new Date(row.redeemedAt).toISOString()
                                 : null,
      finishedAt: row.finishedAt ? new Date(row.finishedAt).toISOString()
                                 : null,
      redemptionId: row.redemptionId ? row.redemptionId : null
    };
  }

  /**
   * @returns the status refusal that does not say why
   */
  private unknownStatus(): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.unknownStatus().");
    log.debug("Leaving Transactions.unknownStatus().");
    return this.refusal(HttpStatus.NOT_FOUND, 'STS-TXN-0017',
                        'transaction_unknown',
      'No such transaction.');
  }

  /**
   * @returns the revoke refusal that does not say why
   */
  private unknownRevoke(): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.unknownRevoke().");
    log.debug("Leaving Transactions.unknownRevoke().");
    return this.refusal(HttpStatus.NOT_FOUND, 'STS-TXN-0016',
                        'transaction_unknown',
      'No such transaction.');
  }

  /**
   * The revoke answer for a row the caller does own, which was not ISSUED.
   *
   * @param row - the owned row
   * @returns the refusal
   */
  private revokeRefusal(row: MemRow): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.revokeRefusal().");
    if (row.redemption === 'REDEEMED') {
      this.audit({
        action: 'transaction.replay', outcome: 'refused', channel: 'http',
        target: row.idHash, actor: row.subject, errorCode: 'STS-TXN-0016',
        detail: this.detail(row, row.redemptionId)
      });
      log.debug("Leaving Transactions.revokeRefusal(). Redeemed.");
      return this.refusal(HttpStatus.CONFLICT, 'STS-TXN-0016',
                          'transaction_replay',
        'This transaction was already used. It cannot be used again.');
    }
    if (row.redemption === 'EXPIRED') {
      log.debug("Leaving Transactions.revokeRefusal(). Expired.");
      return this.refusal(HttpStatus.BAD_REQUEST, 'STS-TXN-0016',
                          'transaction_expired',
        'This transaction has expired.');
    }
    if (row.redemption === 'REVOKED') {
      log.debug("Leaving Transactions.revokeRefusal(). Revoked.");
      return this.refusal(HttpStatus.BAD_REQUEST, 'STS-TXN-0016',
                          'transaction_revoked',
        'This transaction was revoked.');
    }
    log.debug("Leaving Transactions.revokeRefusal(). Unavailable.");
    return this.refusal(HttpStatus.SERVICE_UNAVAILABLE, 'STS-TXN-0014',
                        'transaction_unavailable',
      'The transaction registry could not be reached. Try again.');
  }

  /**
   * @param bytes - how many random bytes
   * @returns base64url, no padding
   */
  private draw(bytes: number): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.draw().");
    const buf = this.deps.crypto().randomBytes(bytes);
    log.debug("Leaving Transactions.draw().");
    return Buffer.isBuffer(buf) ? buf.toString('base64url')
                                : Buffer.from(buf).toString('base64url');
  }

  /**
   * The unkeyed SHA-256 of a secret, base64url, no padding.
   *
   * @param secret - the identifier or the status handle
   * @returns the hash
   */
  private hash(secret: string): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.hash().");
    const digest = this.deps.crypto().sha256Base64Url(String(secret));
    log.debug("Leaving Transactions.hash().");
    return digest;
  }

  /**
   * @param status - the HTTP status
   * @param code - the error code
   * @param error - the machine-readable class
   * @param sentence - the English sentence
   * @param extra - a challenge or a retry
   * @returns the refusal
   */
  private refusal(status: number, code: string, error: string,
                  sentence: string, extra?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.refusal(). " + code);
    log.debug("Leaving Transactions.refusal().");
    return {
      ok: false, status: status, code: code, error: error,
      errors: [sentence],
      wwwAuthenticate: extra && extra.wwwAuthenticate,
      retryAfterS: extra && extra.retryAfterS
    };
  }

  /**
   * Sends a refusal through the API's own refuse, which marks the code.
   *
   * @param input - the enforce arguments
   * @param status - the HTTP status
   * @param code - the error code
   * @param error - the machine-readable class
   * @param sentence - the English sentence
   */
  private sendRefusal(input: Json, status: number, code: string,
                      error: string, sentence: string): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.sendRefusal(). " + code);
    const res = input.res;
    // THE REFUSAL IS THE REGISTRY'S, NOT THE OPERATION'S (#2491): the
    // response check holds it to the operation's `default` refusal model
    // rather than to whatever the operation declares at this status.
    // Per response, so nothing is shared between requests.
    if (res && res.locals && typeof res.locals === 'object') {
      res.locals.transactionRefusal = true;
    }
    if (typeof input.refuse === 'function') {
      // error-code: none — the code is the registry's, passed in as code
      input.refuse(res, status, code, [sentence], { error: error });
      log.debug("Leaving Transactions.sendRefusal().");
      return;
    }
    this.deps.errorCodes().mark(res, code);
    if (res && typeof res.status === 'function') {
      res.status(status).json({ ok: false, error: error, errors: [sentence] });
    }
    log.debug("Leaving Transactions.sendRefusal().");
  }

  /**
   * @param event - the audit row, without a raw identifier
   */
  private audit(event: Json): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.audit(). " + event.action);
    try {
      this.deps.audit().record(event);
    } catch (err) {
      // The registry's answer stands. A log that could not be written is
      // said here and does not turn a redeem into a second failure.
      log.debug("Caught in Transactions.audit(): " +
                ((err && err.message) || err));
      log.error(this.deps.errorCodes().tag('STS-TXN-0019') +
                'a transaction audit row could not be recorded: ' +
                ((err && err.message) || err));
    }
    log.debug("Leaving Transactions.audit().");
  }

  /**
   * @param action - the audit action
   * @param code - the error code
   * @param idHash - the identifier's hash
   * @param expected - the binding
   * @param more - extra detail
   */
  private auditRefusal(action: string, code: string, idHash: string,
                       expected: Json, more: Json): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.auditRefusal(). " + action);
    const detail = this.detail(expected, '');
    Object.keys(more || {}).forEach(function (key) {
      detail[key] = more[key];
    });
    // error-code: none — errorCode is the argument, a literal at each call
    this.audit({
      action: action, outcome: 'refused', channel: 'http', target: idHash,
      actor: expected.subject, errorCode: code, detail: detail
    });
    log.debug("Leaving Transactions.auditRefusal().");
  }

  /**
   * Detail that names the hash's binding and never the secret.
   *
   * @param bound - the binding
   * @param redemptionId - the redemption id, or ''
   * @returns the detail
   */
  private detail(bound: Json, redemptionId: string): Json {
    const { log } = this.deps;
    log.debug("Entering Transactions.detail().");
    const detail: Json = {
      type: bound.type || '',
      realm: bound.realm || '',
      clientId: bound.clientId || '',
      operation: bound.operation || ''
    };
    if (redemptionId) {
      detail.redemptionId = redemptionId;
    }
    if (bound.outcome) {
      detail.outcome = bound.outcome;
    }
    log.debug("Leaving Transactions.detail().");
    return detail;
  }

  /**
   * The code a handler marked on the response, if any.
   *
   * @param res - the response
   * @returns the code, or ''
   */
  private markedCode(res: Json): string {
    const { log } = this.deps;
    log.debug("Entering Transactions.markedCode().");
    let code = '';
    try {
      code = String(this.deps.errorCodes().codeOf(res) || '');
    } catch (err) {
      log.debug("Caught in Transactions.markedCode(): " +
                ((err && err.message) || err));
      code = '';
    }
    log.debug("Leaving Transactions.markedCode().");
    return code;
  }

  /**
   * The first registry failure in a minute is logged and audited. The rest
   * of that minute are counted and flushed once. Every caller still refuses.
   *
   * @param err - why the registry could not be asked
   */
  private noteUnavailable(err: Json): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.noteUnavailable().");
    const now = Date.now();
    const why = (err && err.message) || String(err);
    if (!this.unavailableSince ||
        now - this.unavailableSince >= UNAVAILABLE_WINDOW_MS) {
      this.unavailableSince = now;
      log.error(this.deps.errorCodes().tag('STS-TXN-0014') +
                'the transaction registry could not be asked: ' + why +
                '. Further refusals in the next minute are counted.');
      this.audit({
        action: 'transaction.unavailable', outcome: 'refused',
        channel: 'http', target: 'sts_transactions',
        errorCode: 'STS-TXN-0014', detail: { count: 1 }
      });
      if (!this.unavailableTimer) {
        const self = this;
        this.unavailableTimer = setTimeout(function () {
          self.flushUnavailable();
        }, UNAVAILABLE_WINDOW_MS);
        if (this.unavailableTimer.unref) {
          this.unavailableTimer.unref();
        }
      }
    } else {
      this.unavailableQuiet++;
    }
    log.debug("Leaving Transactions.noteUnavailable().");
  }

  /**
   * Reports the counted registry failures of the last minute.
   */
  private flushUnavailable(): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.flushUnavailable().");
    this.unavailableTimer = null;
    const quiet = this.unavailableQuiet;
    this.unavailableQuiet = 0;
    this.unavailableSince = 0;
    if (quiet > 0) {
      log.error(this.deps.errorCodes().tag('STS-TXN-0014') +
                'the transaction registry could not be asked: ' + quiet +
                ' more refusal(s) in the last minute.');
      this.audit({
        action: 'transaction.unavailable', outcome: 'refused',
        channel: 'http', target: 'sts_transactions',
        errorCode: 'STS-TXN-0014', detail: { count: quiet }
      });
    }
    log.debug("Leaving Transactions.flushUnavailable().");
  }

  /**
   * A sweep that threw. The next run tries again.
   *
   * @param err - why
   */
  private jobFailed(err: Json): void {
    const { log } = this.deps;
    log.debug("Entering Transactions.jobFailed().");
    log.error(this.deps.errorCodes().tag('STS-TXN-0019') +
              'a transaction sweep failed: ' +
              ((err && err.message) || err));
    log.debug("Leaving Transactions.jobFailed().");
  }

  /**
   * @returns how many memory rows moved to EXPIRED
   */
  private expireMemory(): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.expireMemory().");
    const now = Date.now();
    let count = 0;
    this.rows.forEach(function (row) {
      if (row.redemption === 'ISSUED' && row.expiresAt <= now) {
        row.redemption = 'EXPIRED';
        count++;
      }
    });
    log.debug("Leaving Transactions.expireMemory().");
    return count;
  }

  /**
   * @param retentionMs - how long a terminal body is kept
   * @returns how many memory rows became tombstones
   */
  private purgeBodiesMemory(retentionMs: number): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.purgeBodiesMemory().");
    const cutoff = Date.now() - retentionMs;
    let count = 0;
    const self = this;
    this.rows.forEach(function (row) {
      const terminal = (row.redemption === 'EXPIRED' &&
                        row.expiresAt > 0 && row.expiresAt <= cutoff) ||
        (row.redemption === 'REVOKED' &&
         row.revokedAt > 0 && row.revokedAt <= cutoff) ||
        (row.redemption === 'REDEEMED' &&
         (row.outcome === 'COMPLETED' || row.outcome === 'FAILED' ||
          row.outcome === 'UNKNOWN') &&
         row.finishedAt > 0 && row.finishedAt <= cutoff);
      if (!terminal) {
        return;
      }
      self.byStatus.delete(row.statusHash);
      row.statusHash = 'tombstone:' + row.idHash;
      row.redemption = 'TOMBSTONE';
      row.tombstonedAt = Date.now();
      row.type = '';
      row.realm = '';
      row.clientId = '';
      row.subject = '';
      row.sessionId = '';
      row.operation = '';
      row.resource = '';
      row.outcome = '';
      row.redemptionId = '';
      row.origin = '';
      self.byStatus.set(row.statusHash, row.idHash);
      count++;
    });
    log.debug("Leaving Transactions.purgeBodiesMemory().");
    return count;
  }

  /**
   * @param retentionMs - how long a tombstone is kept
   * @returns how many memory rows were deleted
   */
  private purgeTombstonesMemory(retentionMs: number): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.purgeTombstonesMemory().");
    const cutoff = Date.now() - retentionMs;
    const gone: string[] = [];
    this.rows.forEach(function (row, idHash) {
      if (row.redemption === 'TOMBSTONE' && row.tombstonedAt > 0 &&
          row.tombstonedAt <= cutoff) {
        gone.push(idHash);
      }
    });
    const self = this;
    gone.forEach(function (idHash) {
      const row = self.rows.get(idHash);
      if (row) {
        self.byStatus.delete(row.statusHash);
      }
      self.rows.delete(idHash);
    });
    log.debug("Leaving Transactions.purgeTombstonesMemory().");
    return gone.length;
  }

  /**
   * Deletes the map's oldest tombstones beyond `keep`.
   *
   * @param keep - how many tombstones to keep
   * @returns how many memory rows were deleted
   */
  private trimTombstonesMemory(keep: number): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.trimTombstonesMemory().");
    const stones: MemRow[] = [];
    this.rows.forEach(function (row) {
      if (row.redemption === 'TOMBSTONE') {
        stones.push(row);
      }
    });
    const most = Math.max(1, Math.floor(Number(keep) || 0));
    if (stones.length <= most) {
      log.debug("Leaving Transactions.trimTombstonesMemory(). None.");
      return 0;
    }
    stones.sort(function (a, b) {
      return b.tombstonedAt - a.tombstonedAt;
    });
    const self = this;
    const gone = stones.slice(most);
    gone.forEach(function (row) {
      self.byStatus.delete(row.statusHash);
      self.rows.delete(row.idHash);
    });
    log.debug("Leaving Transactions.trimTombstonesMemory().");
    return gone.length;
  }

  /**
   * @param olderThanMs - how old a pending redemption must be
   * @returns how many memory rows became UNKNOWN
   */
  private retireMemory(olderThanMs: number): number {
    const { log } = this.deps;
    log.debug("Entering Transactions.retireMemory().");
    const cutoff = Date.now() - olderThanMs;
    let count = 0;
    this.rows.forEach(function (row) {
      if (row.redemption === 'REDEEMED' && row.outcome === 'PENDING' &&
          row.redeemedAt > 0 && row.redeemedAt <= cutoff) {
        row.outcome = 'UNKNOWN';
        row.finishedAt = Date.now();
        count++;
      }
    });
    log.debug("Leaving Transactions.retireMemory().");
    return count;
  }
}

const slot = new InstanceSlot<Transactions>(
  'common/transactions',
  function (): Transactions {
    return new Transactions(Transactions.defaultDeps());
  },
  function (instance: Transactions): void {
    instance.registerJobs();
  },
  bunyan.createLogger({ name: 'sts-transactions' }));

slot.buildNowUnlessDeferred();

/**
 * The transaction registry (#2447).
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  Transactions: Transactions,
  /**
   * Installs the instance the composition root built.
   *
   * @param instance - the instance
   */
  installInstance: function (instance: Transactions): void {
    slot.install(instance);
  },
  /**
   * Says where the instance came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: function (): string {
    return slot.origin();
  },
  registerJobs: slot.forward('registerJobs'),
  resetForTests: slot.forward('resetForTests'),
  declaration: slot.forward('declaration'),
  create: slot.forward('create'),
  statusOf: slot.forward('statusOf'),
  revoke: slot.forward('revoke'),
  enforce: slot.forward('enforce'),
  expireNow: slot.forward('expireNow'),
  purgeBodiesNow: slot.forward('purgeBodiesNow'),
  purgeTombstonesNow: slot.forward('purgeTombstonesNow'),
  retirePending: slot.forward('retirePending')
};
