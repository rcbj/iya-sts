// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: session_window.ts
//
// The sign-on sessions one process holds when authn.sessionWindow is on
// (#350). `auto` is the same window once minted persistence is enabled, the
// process is one cell, and the minted key is a digest; otherwise the realm
// Map stays the whole store. Eviction forgets a memory copy only after its
// upsert has committed, and it does not end the session. A miss reads the
// sealed row by its keyed digest. This is not the authn.sessions partition
// and not a directory window.

import bunyan = require('bunyan');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import keystore = require('../common/keystore');
import cells = require('../common/cells');
import minted = require('../persistence/persistence_minted');
import BoundedLru = require('../common/bounded_lru');
import cacheRegistry = require('../common/cache_registry');
import SyncQuery = require('../common/sync_query');
import sessionQueries = require('../persistence/session_queries');

const log = bunyan.createLogger({ name: 'sts-session-window' });

const HANDLE = 'authn.sessions';
const NAME_LABEL = 'minted-key';
const TOMBSTONE = '$tombstone$1';
import AuthnProperties = require('./properties');
const NEGATIVE_CAP = AuthnProperties.NEGATIVE_CAP;
const NEGATIVE_MS = AuthnProperties.NEGATIVE_MS;
const PAGE = AuthnProperties.PAGE;
// How long a realm's count may answer an admission that is far from the cap
// (#754), and how far "far" is: the larger of these two.
const COUNT_FRESH_MS = AuthnProperties.COUNT_FRESH_MS;
const COUNT_MARGIN_MIN = AuthnProperties.COUNT_MARGIN_MIN;
const COUNT_MARGIN_SHARE = AuthnProperties.COUNT_MARGIN_SHARE;

const NOT_ENABLED = 'authn.sessionWindow cannot be on: minted persistence ' +
  'is not enabled.';
const SEVERAL_CELLS = 'authn.sessionWindow cannot be on: this process is ' +
  'one of several cells.';
const NOT_A_DIGEST = 'authn.sessionWindow cannot be on: the minted key is ' +
  'not a digest.';
// A store whose driver says it lends the bridge no connection (#677:
// MariaDB, whose driver has no `bridgeConnection()`, the bridge's thread
// speaking `pg` alone). A miss could not be read back, so the window is off
// and sessions are held whole; `auto` says so once (STS-AUTHN-0339), `on`
// refuses to start where the refusal is asked after the store is open.
const NO_BRIDGE = 'authn.sessionWindow cannot be on: the store offers the ' +
  'session bridge no connection (MariaDB has none), so a session the ' +
  'window does not hold could not be read back.';

interface RecentCount {
  n: number;
  at: number;
  admitted: number;
}

interface Slot {
  session: any;
  dirty: boolean;
  pendingTouch: boolean;
  writtenAt: number;
}

type SessionRead =
  { ok: true; session: any; error?: undefined; absent?: undefined;
    unopened?: undefined } |
  { ok: false; absent: true; error?: undefined; session?: undefined;
    unopened?: undefined } |
  { ok: false; error: true; absent?: undefined; session?: undefined;
    unopened?: true };

type Membership = 'present' | 'absent' | 'error';

type ApplyDecision = 'remove' | 'restore' | 'keep' | 'admit' | 'skip';

interface TouchFlusher {
  (realmId: string, sid: string, session: any): void;
}

interface QueryFn {
  (name: string, args: unknown[]): unknown;
}

let autoWarned = false;

/**
 * The bounded window over sealed sign-on sessions.
 */
class SessionWindow {
  private readonly lru: BoundedLru<string, Slot>;
  private readonly negative = new Map<string, number>();
  private readonly byDigest = new Map<string, string>();
  private readonly digestBySid = new Map<string, string>();
  private readonly recentCounts = new Map<string, RecentCount>();
  private cooldownUntil = 0;
  private queryFn: QueryFn | null = null;
  private connectionOf: (() => any) | null = null;
  private asyncQueryOf: ((name: string, args: unknown[]) =>
    Promise<unknown>) | null = null;
  private bridge: SyncQuery | null = null;
  private touchFlusher: TouchFlusher | null = null;

  /**
   * Builds the window and registers it. It asks the store nothing until a
   * miss, and nothing at all while the setting is off.
   */
  // The keys touched while each `warmAsync()` was reading.
  private warming = new Set<Set<string>>();

  constructor() {
    log.debug("Entering SessionWindow.constructor().");
    const self = this;
    this.lru = new BoundedLru<string, Slot>({
      name: 'authn.session-window',
      title: 'Sign-on session window',
      description: 'The sign-on sessions one process holds when ' +
        'authn.sessionWindow is on (#350). A miss is read from the ' +
        'sealed row. Eviction forgets the memory copy after the upsert ' +
        'has committed and does not end the session.',
      owner: 'authn/session_window.ts',
      scope: 'process',
      settings: ['authn.sessionWindow', 'authn.sessionCacheEntries'],
      registry: cacheRegistry,
      maxEntries: function () {
        return self.cacheBound();
      },
      rowOf: function (key: string) {
        const cut = key.indexOf('\n');
        return { realm: key.slice(0, cut), key: key.slice(cut + 1) };
      },
      onEvict: function (key: string, value: unknown) {
        self.onEvict(key, value as Slot);
      }
    });
    log.debug("Leaving SessionWindow.constructor().");
  }

  // Hot path: every membership test. No Entering/Leaving pair.
  /**
   * Whether the window replaces the full map. `on` and `auto` both require
   * minted persistence, one cell, and a digest key. `digestHeld` is the
   * same fact as `keyColumnOf` returning a digest; that function logs, so
   * this probe does not call it. A null digest is not `enabled()` false.
   *
   * @returns true only when the window may replace the full map
   */
  active(): boolean {
    const setting = String(config.processValue('authn.sessionWindow'));
    if (setting !== 'on' && setting !== 'auto') {
      return false;
    }
    if (!minted.enabled()) {
      return false;
    }
    if (cells.isMulti()) {
      return false;
    }
    if (!this.queryFn && minted.lendsNoBridge()) {
      return false;
    }
    return this.digestHeld();
  }

  /**
   * Refuses to start when `on` lacks minted persistence, a single cell, or
   * a digest key. `auto` in that state is logged once and does not throw.
   */
  assertConfigured(): void {
    log.debug("Entering SessionWindow.assertConfigured().");
    const setting = String(config.processValue('authn.sessionWindow'));
    if (setting !== 'on' && setting !== 'auto') {
      log.debug("Leaving SessionWindow.assertConfigured().");
      return;
    }
    const why = this.refusal();
    if (!why) {
      log.debug("Leaving SessionWindow.assertConfigured().");
      return;
    }
    if (setting === 'auto') {
      if (!autoWarned) {
        autoWarned = true;
        log.error(errorCodes.tag('STS-AUTHN-0339') + why);
      }
      log.debug("Leaving SessionWindow.assertConfigured(). Logged.");
      return;
    }
    log.error(errorCodes.tag('STS-AUTHN-0339') + why);
    log.debug("Leaving SessionWindow.assertConfigured().");
    throw new Error(errorCodes.tag('STS-AUTHN-0339') + why);
  }

  /**
   * Keeps the function that can hand the bridge a connection. It does not
   * start a thread: a miss does, and only while the window is on.
   *
   * @param fn - returns the driver's bridge connection, or null
   */
  offerConnection(fn: (() => any) | null): void {
    log.debug("Entering SessionWindow.offerConnection().");
    this.connectionOf = typeof fn === 'function' ? fn : null;
    log.debug("Leaving SessionWindow.offerConnection().");
  }

  /**
   * Keeps the driver's asynchronous form of the index's questions, which
   * runs on its read pool (2026-10-21). `askAsync()` uses it.
   *
   * @param fn - answers a named query with a promise, or null
   */
  offerAsyncQuery(fn: ((name: string, args: unknown[]) =>
                      Promise<unknown>) | null): void {
    log.debug("Entering SessionWindow.offerAsyncQuery().");
    this.asyncQueryOf = typeof fn === 'function' ? fn : null;
    log.debug("Leaving SessionWindow.offerAsyncQuery().");
  }

  // ONE OF THE INDEX'S QUESTIONS, FOR A CALLER THAT CAN WAIT (2026-10-21):
  // on the driver's read pool, so the event loop runs while the store
  // answers — `/admin/users` counted every live session by opening every
  // sealed body, synchronously, on the worker that serves sign-ins. A test's
  // answer wins, as it does for the synchronous door; with neither, the
  // synchronous door answers.
  /**
   * Asks the session index one of `session_queries.js`'s questions
   * asynchronously.
   *
   * @param name - the query's name
   * @param args - its arguments
   * @returns a promise of the answer, null where it could not be asked
   */
  async askAsync(name: string, args: unknown[]): Promise<unknown> {
    log.debug("Entering SessionWindow.askAsync(). " + name);
    if (this.queryFn || !this.asyncQueryOf) {
      const answer = this.indexAnswer(name, args);
      log.debug("Leaving SessionWindow.askAsync(). Synchronously.");
      return answer;
    }
    try {
      const answer = await this.asyncQueryOf(name, args);
      log.debug("Leaving SessionWindow.askAsync().");
      return answer;
    } catch (e) {
      log.debug("Caught in SessionWindow.askAsync(): " +
                ((e && (e as Error).message) || e));
      this.noteReadFailure(e);
      log.debug("Leaving SessionWindow.askAsync(). Failed.");
      return null;
    }
  }

  /**
   * Installs the answer a test gives instead of the bridge.
   *
   * @param fn - answers a named query, or null to clear it
   */
  setQuery(fn: QueryFn | null): void {
    log.debug("Entering SessionWindow.setQuery().");
    this.queryFn = typeof fn === 'function' ? fn : null;
    log.debug("Leaving SessionWindow.setQuery().");
  }

  /**
   * Installs the write a coalesced touch flushes through. Cleared nowhere:
   * authn registers it once, when the session map exists.
   *
   * @param fn - `sessions.set` inside the session's realm
   */
  setTouchFlusher(fn: TouchFlusher | null): void {
    log.debug("Entering SessionWindow.setTouchFlusher().");
    this.touchFlusher = typeof fn === 'function' ? fn : null;
    log.debug("Leaving SessionWindow.setTouchFlusher().");
  }

  /**
   * Drops what a test planted. The touch flusher and the offered connection
   * stay: both are installed once for the process.
   */
  resetForTests(): void {
    log.debug("Entering SessionWindow.resetForTests().");
    autoWarned = false;
    this.cooldownUntil = 0;
    this.negative.clear();
    this.byDigest.clear();
    this.digestBySid.clear();
    this.recentCounts.clear();
    this.lru.clear();
    this.queryFn = null;
    const bridge = this.bridge;
    this.bridge = null;
    if (bridge) {
      Promise.resolve(bridge.stop()).catch(function (e) {
        log.debug("Caught in SessionWindow.resetForTests(): " +
                  ((e && e.message) || e));
      });
    }
    log.debug("Leaving SessionWindow.resetForTests().");
  }

  // Hot path: every cookie and every cap check. No Entering/Leaving pair.
  /**
   * The session, its absence, or a read that failed. A failure is not
   * absence.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns `{ ok, session }`, `{ absent: true }`, or `{ error: true }`
   */
  get(realmId: string, sid: string): SessionRead {
    const realm = String(realmId || '');
    const id = String(sid || '');
    const key = this.cacheKey(realm, id);
    const hit = this.lru.get(key);
    if (hit && hit.session) {
      return { ok: true, session: hit.session };
    }
    if (this.freshNegative(key)) {
      return { ok: false, absent: true };
    }
    const mapped = this.mapRead(realm, id);
    if (mapped.present && mapped.value != null) {
      this.admit(realm, id, mapped.value, true);
      return { ok: true, session: mapped.value };
    }
    if (Date.now() < this.cooldownUntil) {
      log.debug('session window: a miss is not retried yet.');
      return { ok: false, error: true };
    }
    const digest = this.digestOf(realm, id);
    if (!digest) {
      this.failRead('the minted key is not a digest');
      return { ok: false, error: true };
    }
    return this.opened(realm, id, digest);
  }

  // -------------------------------------------------------------------------
  // A SESSION A REQUEST IS ABOUT TO READ, ADMITTED FIRST AND OFF THE EVENT
  // LOOP (2026-10-21, #820). A refresh of an online token reads its sign-on
  // session, and a miss was a synchronous read of the store that held the
  // worker. This asks the same question asynchronously and admits the
  // answer — unless the session was touched while the question was out (a
  // change applied, a local write, a commit: `noteTouched()`), or is held,
  // pending or known by then, when the answer may be the older one and the
  // synchronous read asks again. A failure or an absence admits nothing and
  // remembers nothing: only `get()` decides those.
  // -------------------------------------------------------------------------
  /**
   * The digest the index files a session id under, or null where no digest
   * key is held (#820: a console search by session id).
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns the digest, or null
   */
  digestFor(realmId: string, sid: string): string | null {
    log.debug("Entering SessionWindow.digestFor().");
    log.debug("Leaving SessionWindow.digestFor().");
    return this.digestOf(String(realmId || ''), String(sid || ''));
  }

  /**
   * Reads and opens one session by its digest, asynchronously, without
   * admitting it (#820): a page of the console's live sessions, which must
   * not push the sessions people are using out of the cache.
   *
   * @param realmId - the realm
   * @param digest - the index's key
   * @returns a promise of the session, null where it is gone or could not
   *   be read, undefined where its body would not open
   */
  async openAsync(realmId: string, digest: string): Promise<any> {
    log.debug("Entering SessionWindow.openAsync().");
    const row = await this.askAsync('session.read',
                                    [String(realmId || ''),
                                     String(digest || '')]);
    log.debug("Leaving SessionWindow.openAsync().");
    return this.sessionFrom(row);
  }

  /**
   * Admits a session asynchronously ahead of a `get()`.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns a promise of whether it was admitted
   */
  async warmAsync(realmId: string, sid: string): Promise<boolean> {
    log.debug("Entering SessionWindow.warmAsync().");
    const realm = String(realmId || '');
    const id = String(sid || '');
    const key = this.cacheKey(realm, id);
    if (!id || !this.active() || this.lru.peek(key) ||
        this.freshNegative(key) || this.mapRead(realm, id).present ||
        this.journalledSafe(realm, id) || Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.warmAsync(). Nothing to do.");
      return false;
    }
    const digest = this.digestOf(realm, id);
    if (!digest) {
      log.debug("Leaving SessionWindow.warmAsync(). No digest.");
      return false;
    }
    const touched = new Set<string>();
    this.warming.add(touched);
    let row: any = null;
    try {
      row = await this.askAsync('session.read', [realm, digest]);
    } finally {
      this.warming.delete(touched);
    }
    if (touched.has(key) || this.lru.peek(key) ||
        this.journalledSafe(realm, id)) {
      log.debug("Leaving SessionWindow.warmAsync(). Touched meanwhile.");
      return false;
    }
    const session = this.sessionFrom(row);
    if (!session || String(session.id || '') !== id) {
      log.debug("Leaving SessionWindow.warmAsync(). Not admitted.");
      return false;
    }
    this.admit(realm, id, session, false);
    log.debug("Leaving SessionWindow.warmAsync(). Admitted.");
    return true;
  }

  // -------------------------------------------------------------------------
  // A SESSION READ FOR A JOB THAT CAN WAIT, AND ADMITTED NOWHERE (#780,
  // reopened 2026-11-13). The account-set expiry asked `get()` of every
  // session every browser's set lists, and each miss was a synchronous read
  // of the store on the request worker that runs the job. This is `get()`'s
  // answer — the session, its absence, or a read that FAILED, which is not
  // absence — with the miss read on the driver's read pool, and the answer
  // NOT admitted: a sweep over every set must not push the sessions people
  // are using out of the cache (`openAsync()`'s rule). What memory holds is
  // answered from memory without touching its recency. A session changed
  // here while the read was out answers from memory where memory has it,
  // and otherwise as a failed read: the older answer may be wrong, and a
  // failed read decides nothing. With no asynchronous door (a test's
  // answer, a store with no read pool) it is `get()`, as before.
  // -------------------------------------------------------------------------
  /**
   * Reads a session as `get()` does, the miss off the event loop and the
   * answer not admitted (#780).
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns a promise of `{ ok, session }`, `{ absent: true }`, or
   *   `{ error: true }`
   */
  async readAsync(realmId: string, sid: string): Promise<SessionRead> {
    log.debug("Entering SessionWindow.readAsync().");
    const realm = String(realmId || '');
    const id = String(sid || '');
    const key = this.cacheKey(realm, id);
    const held = this.lru.peek(key);
    if (held && held.session) {
      log.debug("Leaving SessionWindow.readAsync(). Held.");
      return { ok: true, session: held.session };
    }
    if (this.freshNegative(key)) {
      log.debug("Leaving SessionWindow.readAsync(). Known absent.");
      return { ok: false, absent: true };
    }
    const mapped = this.mapRead(realm, id);
    if (mapped.present && mapped.value != null) {
      log.debug("Leaving SessionWindow.readAsync(). Mapped.");
      return { ok: true, session: mapped.value };
    }
    if (this.queryFn || !this.asyncQueryOf ||
        this.journalledSafe(realm, id)) {
      log.debug("Leaving SessionWindow.readAsync(). Synchronously.");
      return this.get(realm, id);
    }
    if (Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.readAsync(). Cooling.");
      return { ok: false, error: true };
    }
    const digest = this.digestOf(realm, id);
    if (!digest) {
      log.debug("Leaving SessionWindow.readAsync(). No digest.");
      return { ok: false, error: true };
    }
    const touched = new Set<string>();
    this.warming.add(touched);
    let row: any = null;
    try {
      row = await this.asyncQueryOf('session.read', [realm, digest]);
    } catch (e) {
      log.debug("Caught in SessionWindow.readAsync(): " +
                ((e && (e as Error).message) || e));
      this.noteReadFailure(e);
      log.debug("Leaving SessionWindow.readAsync(). Unread.");
      return { ok: false, error: true };
    } finally {
      this.warming.delete(touched);
    }
    if (touched.has(key) || this.lru.peek(key) ||
        this.journalledSafe(realm, id)) {
      const now = this.lru.peek(key);
      log.debug("Leaving SessionWindow.readAsync(). Touched meanwhile.");
      return now && now.session ? { ok: true, session: now.session }
                                : { ok: false, error: true };
    }
    const session = this.sessionFrom(row);
    if (session === null) {
      log.debug("Leaving SessionWindow.readAsync(). Absent.");
      return { ok: false, absent: true };
    }
    if (!session) {
      this.failRead('the sealed session would not open');
      log.debug("Leaving SessionWindow.readAsync(). Unopened.");
      return { ok: false, error: true };
    }
    log.debug("Leaving SessionWindow.readAsync().");
    return { ok: true, session: session };
  }

  // Every warm-up in flight hears of a key changed here. Hot path (every
  // apply, local write and commit): no Entering/Leaving pair.
  private noteTouched(key: string): void {
    this.warming.forEach(function (touched) {
      touched.add(key);
    });
  }

  // Hot path: the cap's membership test. No Entering/Leaving pair. It does
  // not admit: a flood of unknown ids must not fill the live cache.
  /**
   * Whether the id is a live session. A read that failed is `'error'`, not
   * absence.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns `'present'`, `'absent'`, or `'error'`
   */
  has(realmId: string, sid: string): Membership {
    const realm = String(realmId || '');
    const id = String(sid || '');
    const key = this.cacheKey(realm, id);
    if (this.lru.has(key)) {
      return 'present';
    }
    const mapped = this.mapRead(realm, id);
    if (mapped.present && mapped.value != null) {
      return 'present';
    }
    if (this.freshNegative(key)) {
      return 'absent';
    }
    // Fail closed before any bridge call. A held or negatively cached id
    // has already answered above. The sweep does not come through here.
    if (Date.now() < this.cooldownUntil) {
      log.debug('session window: a membership read is not retried yet.');
      return 'error';
    }
    const digest = this.digestOf(realm, id);
    if (!digest) {
      this.failRead('the minted key is not a digest');
      return 'error';
    }
    const exists = this.indexAnswer('session.exists', [realm, digest]);
    if (exists === null) {
      return 'error';
    }
    if ((exists as { hit?: boolean }).hit) {
      return 'present';
    }
    let row: any = null;
    try {
      row = this.readBody(realm, digest);
    } catch (e) {
      this.noteReadFailure(e);
      return 'error';
    }
    if (row == null || row.body === TOMBSTONE) {
      this.rememberAbsent(realm, id);
      return 'absent';
    }
    return 'present';
  }

  // Hot path: every sessions.set while the window is on. No
  // Entering/Leaving pair. A throw here must not fail the write.
  /**
   * Pins the row a local write just journalled, or drops it when that write
   * removed the body. It does not call `remove`: the facade already
   * journalled a delete.
   *
   * @param realmId - the realm
   * @param sid - the session id
   */
  noteLocal(realmId: string, sid: string): void {
    if (!this.active()) {
      return;
    }
    try {
      const realm = String(realmId || '');
      const id = String(sid || '');
      const key = this.cacheKey(realm, id);
      this.noteTouched(key);
      const mapped = this.mapRead(realm, id);
      if (!mapped.present || mapped.value == null) {
        this.lru.delete(key);
        this.forgetDigest(realm, id);
        this.rememberAbsent(realm, id);
        return;
      }
      const session = mapped.value;
      this.negative.delete(key);
      this.rememberDigest(realm, id, session);
      const writtenAt = Number(session.lastSeenAt) || Date.now();
      const existing = this.lru.peek(key);
      if (existing && this.lru.isPinned(key)) {
        existing.session = session;
        existing.dirty = true;
        existing.pendingTouch = false;
        existing.writtenAt = writtenAt;
        return;
      }
      if (!this.lru.isPinned(key)) {
        this.lru.pin(key);
      }
      this.lru.set(key, {
        session: session,
        dirty: true,
        pendingTouch: false,
        writtenAt: writtenAt
      });
    } catch (e) {
      log.debug("Caught in SessionWindow.noteLocal(): " +
                ((e && (e as Error).message) || e));
    }
  }

  /**
   * The session this process holds for an id, in the window or the map, and
   * never a read of the store: what a write is about to replace (#1590).
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns `partial` true while the window is on, and the session held
   */
  beside(realmId: string, sid: string): { partial: boolean; present: boolean;
                                          value: any } {
    log.debug("Entering SessionWindow.beside().");
    if (!this.active()) {
      log.debug("Leaving SessionWindow.beside(). The map is the store.");
      return { partial: false, present: false, value: null };
    }
    const slot = this.lru.peek(this.cacheKey(String(realmId || ''),
                                             String(sid || '')));
    log.debug("Leaving SessionWindow.beside().");
    return { partial: true, present: !!(slot && slot.session),
             value: slot ? slot.session : null };
  }

  /**
   * Forgets what is held of a session whose write was undone, so the next
   * read asks the store. It is not an absence (#1590).
   *
   * @param realmId - the realm
   * @param sid - the session id
   */
  forget(realmId: string, sid: string): void {
    log.debug("Entering SessionWindow.forget().");
    const key = this.cacheKey(String(realmId || ''), String(sid || ''));
    this.noteTouched(key);
    this.lru.delete(key);
    this.negative.delete(key);
    this.forgetDigest(String(realmId || ''), String(sid || ''));
    log.debug("Leaving SessionWindow.forget().");
  }

  // The text a later undo reads, for a session that came from the store.
  // Hot path: every miss. No Entering/Leaving pair.
  private noteClean(session: any): void {
    const store = realms.handleFor(HANDLE);
    if (store && typeof store.noteClean === 'function') {
      store.noteClean(session);
    }
  }

  /**
   * Releases the pin on each upsert that committed and is not journalled
   * again. A coalesced touch is written first and stays pinned.
   *
   * @param upserts - the rows the flush wrote
   */
  onCommitted(upserts: any[]): void {
    log.debug("Entering SessionWindow.onCommitted().");
    try {
      (upserts || []).forEach((row) => {
        this.committedOne(row);
      });
    } catch (e) {
      log.debug("Caught in SessionWindow.onCommitted(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving SessionWindow.onCommitted().");
  }

  /**
   * What a replicated row may do to this process's window. A tombstone
   * outranks a pin. A key in neither cache is not admitted.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @param value - the opened body, or null
   * @param remove - true when the row is a tombstone
   * @returns `'remove'`, `'restore'`, `'keep'`, `'admit'`, or `'skip'`
   */
  considerApply(realmId: string, sid: string, value: any,
                remove: boolean): ApplyDecision {
    log.debug("Entering SessionWindow.considerApply().");
    const realm = String(realmId || '');
    const id = String(sid || '');
    const key = this.cacheKey(realm, id);
    this.noteTouched(key);
    if (remove || value == null) {
      this.lru.delete(key);
      this.forgetDigest(realm, id);
      this.rememberAbsent(realm, id);
      log.debug("Leaving SessionWindow.considerApply(). Removed.");
      return 'remove';
    }
    const slot = this.lru.peek(key);
    if ((slot && slot.dirty) || this.journalledSafe(realm, id)) {
      // KEPT, AND THE OTHER NODE'S ROW MERGED INTO IT (2026-11-14,
      // `sts_siop_did_web` in the cluster mode). This process's copy has a
      // write not yet committed, so it is not replaced — but it was not
      // touched either, and that lost a write another node had committed:
      // an arrival session node A upgraded to a sign-in stayed the arrival
      // here, the account selection ticket A handed out named a session
      // node B read as not live (STS-AUTHN-0346), and the browser was sent
      // to sign in again. The same row reached here a second time, as the
      // flush's merged answer (`settleDecided()`), and was dropped again,
      // because that runs before `onCommitted()` unpins the slot — so the
      // stale copy outlived the commit. The store's own `mergeRow()` is
      // what the two copies become when this process's write lands; it is
      // applied to the held object in place now, so the next read here
      // answers what the flush will write.
      this.mergeIntoHeld(realm, id, slot, value);
      log.debug("Leaving SessionWindow.considerApply(). Kept, merged.");
      return 'keep';
    }
    const inMap = this.mapRead(realm, id).present;
    // A HELD COPY WITH NO WRITE PENDING IS MERGED TOO, NEVER REPLACED (run
    // #325, `cells`, `sts_jar_admin_client`). Another process's row is READ
    // when its change-log page is prepared and APPLIED later, serially, and
    // a page of a bulk load is slow to apply. A sign-in this process
    // committed in between left its slot clean, so the row read before it —
    // the arrival — was admitted over it, and the very next request here
    // found the session not live (STS-AUTHN-0346) and sent the person to
    // sign in again. `mergeRow()` (`authn.ts`'s `mergeSessionRows()`) is
    // what the store holds after every write: the copy further along, the
    // latest clocks, the unions. Merging the arriving row into the held copy
    // is therefore never behind either of them, and a real change still
    // lands — a later sign-in or rotation outranks, and an end or sign-out
    // is a tombstone, taken above.
    // Only a slot's copy: a map read may be a copy, and a merge into a copy
    // would drop the arriving row's real changes with nothing kept.
    if (slot && slot.session && typeof slot.session === 'object' &&
        value && typeof value === 'object' && this.storeMerges()) {
      this.negative.delete(key);
      this.mergeIntoHeld(realm, id, slot, value);
      log.debug("Leaving SessionWindow.considerApply(). Held, merged.");
      return 'keep';
    }
    if (slot || inMap || this.freshNegative(key)) {
      this.negative.delete(key);
      this.admit(realm, id, value, false);
      const decision: ApplyDecision = inMap ? 'restore' : 'admit';
      log.debug("Leaving SessionWindow.considerApply(). " + decision);
      return decision;
    }
    log.debug("Leaving SessionWindow.considerApply(). Skipped.");
    return 'skip';
  }

  /**
   * Merges another process's committed row into the copy this process holds
   * with a write of its own still to commit, IN PLACE, through the store's
   * `mergeRow()` (`authn.ts`'s `mergeSessionRows()`): what the flush of
   * that write will store. In place because a request may hold the object,
   * and the map and the slot share it. Without a merge function, or when it
   * throws, the held copy is left as it was — the behaviour before.
   *
   * @param realm - the realm
   * @param id - the session id
   * @param slot - the window's slot, or undefined
   * @param value - the other process's opened row
   */
  // Hot path: asked for every replicated session row. No Entering/Leaving
  // pair, which would drown the log.
  // Whether the sessions store merges two copies of a row (`mergeRow`).
  private storeMerges(): boolean {
    try {
      const store = realms.handleFor(HANDLE);
      return !!(store && typeof store.mergeRow === 'function');
    } catch (e) {
      log.debug("Caught in SessionWindow.storeMerges(): " +
                ((e && (e as Error).message) || e));
      return false;
    }
  }

  private mergeIntoHeld(realm: string, id: string, slot: Slot | undefined,
                        value: any): void {
    log.debug("Entering SessionWindow.mergeIntoHeld().");
    try {
      const store = realms.handleFor(HANDLE);
      const merge = store && typeof store.mergeRow === 'function'
        ? store.mergeRow : null;
      const mapped = this.mapRead(realm, id);
      const held = [slot && slot.session,
                    mapped.present ? mapped.value : null]
        .filter(function (one, i, all) {
          return !!one && typeof one === 'object' && all.indexOf(one) === i;
        });
      if (!merge || !held.length || !value || typeof value !== 'object') {
        log.debug("Leaving SessionWindow.mergeIntoHeld(). Nothing to merge.");
        return;
      }
      held.forEach(function (mine: any) {
        const merged = merge(mine, value);
        if (!merged || typeof merged !== 'object' || merged === mine) {
          return;
        }
        Object.keys(mine).forEach(function (field) {
          if (!Object.prototype.hasOwnProperty.call(merged, field)) {
            delete mine[field];
          }
        });
        Object.assign(mine, merged);
        this.noteClean(mine);
      });
    } catch (e) {
      log.debug("Caught in SessionWindow.mergeIntoHeld(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving SessionWindow.mergeIntoHeld().");
  }

  // Hot path: a lastSeenAt touch. No Entering/Leaving pair.
  /**
   * Keeps a touch that is already dirty and less than a second newer than
   * the journalled copy. False means the caller must `sessions.set`.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @param session - the row, already stamped
   * @returns true when the write was held
   */
  holdTouch(realmId: string, sid: string, session: any): boolean {
    if (!session) {
      return false;
    }
    const key = this.cacheKey(String(realmId || ''), String(sid || ''));
    const slot = this.lru.peek(key);
    if (!slot || !slot.dirty) {
      return false;
    }
    const seen = Number(session.lastSeenAt) || 0;
    const written = Number(slot.writtenAt) || 0;
    if (seen - written >= 1000) {
      return false;
    }
    slot.session = session;
    slot.pendingTouch = true;
    if (!this.lru.isPinned(key)) {
      this.lru.pin(key);
    }
    return true;
  }

  /**
   * How many index rows this realm has, or null when the index could not
   * be read.
   *
   * @param realmId - the realm
   * @returns the count, or null
   */
  count(realmId: string): number | null {
    log.debug("Entering SessionWindow.count().");
    if (Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.count(). Cooling.");
      return null;
    }
    const answer = this.indexAnswer('session.count', [String(realmId)]);
    if (answer === null) {
      log.debug("Leaving SessionWindow.count(). Unread.");
      return null;
    }
    const n = Number((answer as { n?: unknown }).n);
    log.debug("Leaving SessionWindow.count().");
    return Number.isFinite(n) ? n : 0;
  }

  /**
   * The realm's count as an admission against `cap` needs it (#754): exact
   * near the cap, and far from it the store's count at most COUNT_FRESH_MS
   * old plus what this process admitted since. `session.count` is a scan of
   * the realm's index rows, so asking it on every sign-in made a sign-in
   * cost O(sessions) — 0.6 ms at 4,500 sessions, about 130 ms at a million.
   *
   * What a cached answer can miss is what OTHER processes admitted within
   * the window, and it is used only while the count plus this process's
   * admissions is more than a margin (the larger of COUNT_MARGIN_MIN and
   * COUNT_MARGIN_SHARE of the cap) below it; within the margin every
   * admission asks again, as it always did. A session ended since is not
   * subtracted, so the cached answer only ever overstates. The overshoot
   * this allows is the other processes' admissions in one window past the
   * margin — the cap was never locked (`makeRoomForSession()`).
   *
   * @param realmId - the realm
   * @param cap - authn.maxSessions, at least 1
   * @returns the count to compare with the cap, or null when unread
   */
  countForAdmission(realmId: string, cap: number): number | null {
    log.debug("Entering SessionWindow.countForAdmission().");
    const realm = String(realmId || '');
    const now = Date.now();
    const margin = Math.max(COUNT_MARGIN_MIN,
                            Math.ceil(cap * COUNT_MARGIN_SHARE));
    const recent = this.recentCounts.get(realm);
    if (recent && now - recent.at < COUNT_FRESH_MS &&
        recent.n + recent.admitted + margin < cap) {
      log.debug("Leaving SessionWindow.countForAdmission(). Recent.");
      return recent.n + recent.admitted;
    }
    const n = this.count(realm);
    if (n === null) {
      log.debug("Leaving SessionWindow.countForAdmission(). Unread.");
      return null;
    }
    this.recentCounts.set(realm, { n: n, at: now, admitted: 0 });
    log.debug("Leaving SessionWindow.countForAdmission(). Asked.");
    return n;
  }

  /**
   * One session admitted in this realm, for `countForAdmission()`.
   *
   * @param realmId - the realm
   */
  noteAdmitted(realmId: string): void {
    log.debug("Entering SessionWindow.noteAdmitted().");
    const recent = this.recentCounts.get(String(realmId || ''));
    if (recent) {
      recent.admitted += 1;
    }
    log.debug("Leaving SessionWindow.noteAdmitted().");
  }

  /**
   * Chosen rows of one subject, oldest first, or null when unread.
   *
   * @param realmId - the realm
   * @param subjectKey - the subject digest
   * @returns the rows, or null
   */
  oldest(realmId: string, subjectKey: string): any[] | null {
    log.debug("Entering SessionWindow.oldest().");
    if (Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.oldest(). Cooling.");
      return null;
    }
    const answer = this.indexAnswer('session.oldest',
      [String(realmId), String(subjectKey)]);
    if (answer === null) {
      log.debug("Leaving SessionWindow.oldest(). Unread.");
      return null;
    }
    log.debug("Leaving SessionWindow.oldest().");
    return Array.isArray(answer) ? answer : [];
  }

  /**
   * Digests from one named index query, or null when unread. A request
   * query fails closed while the miss cooldown is in the future and does
   * not call the bridge. `session.expired` is the sweep: it still asks on
   * its own interval.
   *
   * @param name - the query (`session.children` and the same shape)
   * @param args - that query's arguments
   * @returns the digests, or null
   */
  indexKeys(name: string, args: unknown[]): string[] | null {
    log.debug("Entering SessionWindow.indexKeys().");
    if (name !== 'session.expired' && Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.indexKeys(). Cooling.");
      return null;
    }
    const answer = this.asKeys(this.indexAnswer(String(name),
      Array.isArray(args) ? args : []));
    log.debug("Leaving SessionWindow.indexKeys().");
    return answer;
  }

  /**
   * `indexKeys()` asked off the event loop (#2614), for a job.
   *
   * @param name - the query (`session.surface` and the same shape)
   * @param args - that query's arguments
   * @returns a promise of the digests, or null when unread
   */
  async indexKeysAsync(name: string, args: unknown[]):
      Promise<string[] | null> {
    log.debug("Entering SessionWindow.indexKeysAsync(). " + name);
    if (Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.indexKeysAsync(). Cooling.");
      return null;
    }
    const answer = this.asKeys(await this.askAsync(String(name),
      Array.isArray(args) ? args : []));
    log.debug("Leaving SessionWindow.indexKeysAsync().");
    return answer;
  }

  /**
   * Every session digest in the realm, in pages, or null when unread.
   *
   * @param realmId - the realm
   * @returns the digests, or null
   */
  keysOf(realmId: string): string[] | null {
    log.debug("Entering SessionWindow.keysOf().");
    if (Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.keysOf(). Cooling.");
      return null;
    }
    const out: string[] = [];
    let after = '';
    for (;;) {
      const page = this.asKeys(this.indexAnswer('session.page',
        [String(realmId), after, PAGE]));
      if (page === null) {
        log.debug("Leaving SessionWindow.keysOf(). Unread.");
        return null;
      }
      page.forEach(function (key) {
        out.push(key);
      });
      if (page.length < PAGE) {
        break;
      }
      const next = page[page.length - 1];
      if (!next || next === after) {
        break;
      }
      after = next;
    }
    log.debug("Leaving SessionWindow.keysOf().");
    return out;
  }

  /**
   * The chosen sessions of the subjects holding more than `per` of them in
   * this sweep's subject-key band — every row of at most `maxSubjects`
   * such subjects, in one question (`session.overCapRows`, #876).
   *
   * @param realmId - the realm
   * @param per - the per-subject cap
   * @param maxSubjects - the most subjects answered
   * @returns the groups, or null when the index could not be read
   */
  overCapBySubject(realmId: string, per: number, maxSubjects: number):
      Array<{ subjectKey: string; rows: any[] }> | null {
    log.debug("Entering SessionWindow.overCapBySubject().");
    const sweepS = Number(config.value('authn.sessionSweepS'));
    const band = sessionQueries.subjectCapBand(Date.now(), sweepS);
    const page = this.indexAnswer('session.overCapRows',
      [String(realmId), band.lo, band.hi, Math.floor(per),
       Math.floor(maxSubjects)]);
    if (page === null) {
      log.debug("Leaving SessionWindow.overCapBySubject(). Unread.");
      return null;
    }
    const groups = new Map<string, any[]>();
    (Array.isArray(page) ? page : []).forEach(function (row) {
      const sk = String(row.subjectKey || '');
      let list = groups.get(sk);
      if (!list) {
        list = [];
        groups.set(sk, list);
      }
      list.push(row);
    });
    const out: Array<{ subjectKey: string; rows: any[] }> = [];
    groups.forEach(function (rows, subjectKey) {
      out.push({ subjectKey: subjectKey, rows: rows });
    });
    log.debug("Leaving SessionWindow.overCapBySubject(). " + out.length);
    return out;
  }

  /**
   * The keyed digest a session id is filed under, or null.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns the digest, or null
   */
  sessionDigest(realmId: string, sid: string): string | null {
    log.debug("Entering SessionWindow.sessionDigest().");
    const out = this.digestOf(String(realmId || ''), String(sid || ''));
    log.debug("Leaving SessionWindow.sessionDigest().");
    return out;
  }

  /**
   * The session filed under a digest. An absent row is not cached: the
   * digest does not name an id to remember.
   *
   * @param realmId - the realm
   * @param digest - the keyed digest
   * @returns the same shape as `get`
   */
  loadByDigest(realmId: string, digest: string): SessionRead {
    log.debug("Entering SessionWindow.loadByDigest().");
    const realm = String(realmId || '');
    const dig = String(digest || '');
    const known = this.byDigest.get(realm + '\n' + dig);
    if (known) {
      const found = this.get(realm, known);
      log.debug("Leaving SessionWindow.loadByDigest().");
      return found;
    }
    if (Date.now() < this.cooldownUntil) {
      log.debug('session window: a digest read is not retried yet.');
      log.debug("Leaving SessionWindow.loadByDigest(). Cooling.");
      return { ok: false, error: true };
    }
    let row: any = null;
    try {
      row = this.readBody(realm, dig);
    } catch (e) {
      this.noteReadFailure(e);
      log.debug("Leaving SessionWindow.loadByDigest(). Unread.");
      return { ok: false, error: true };
    }
    const opened = this.sessionFrom(row);
    if (opened === null) {
      log.debug("Leaving SessionWindow.loadByDigest(). Absent.");
      return { ok: false, absent: true };
    }
    if (!opened || !opened.id) {
      this.failRead('the sealed session would not open');
      log.debug("Leaving SessionWindow.loadByDigest(). Unopened.");
      return { ok: false, error: true };
    }
    const sid = String(opened.id);
    if (this.endedHere(realm, sid)) {
      log.debug("Leaving SessionWindow.loadByDigest(). Ended here.");
      return { ok: false, absent: true };
    }
    this.admit(realm, sid, opened, false);
    this.byDigest.set(realm + '\n' + dig, sid);
    this.digestBySid.set(this.cacheKey(realm, sid), dig);
    log.debug("Leaving SessionWindow.loadByDigest().");
    return { ok: true, session: opened };
  }

  /**
   * The session filed under a digest, read off the event loop (#2614) and
   * admitted nowhere: a job asks it of every session of a surface to find
   * the few it is about, and warms those (`warmAsync()`).
   *
   * @param realmId - the realm
   * @param digest - the keyed digest
   * @returns a promise of the same shape as `get`, with `unopened` for a row
   *   that was read and will not open
   */
  async readByDigestAsync(realmId: string, digest: string):
      Promise<SessionRead> {
    log.debug("Entering SessionWindow.readByDigestAsync().");
    const realm = String(realmId || '');
    const dig = String(digest || '');
    const known = this.byDigest.get(realm + '\n' + dig);
    if (known) {
      const found = await this.readAsync(realm, known);
      log.debug("Leaving SessionWindow.readByDigestAsync(). Known.");
      return found;
    }
    if (this.queryFn || !this.asyncQueryOf) {
      log.debug("Leaving SessionWindow.readByDigestAsync(). Synchronously.");
      return this.loadByDigest(realm, dig);
    }
    if (Date.now() < this.cooldownUntil) {
      log.debug("Leaving SessionWindow.readByDigestAsync(). Cooling.");
      return { ok: false, error: true };
    }
    let row: any = null;
    try {
      row = await this.asyncQueryOf('session.read', [realm, dig]);
    } catch (e) {
      log.debug("Caught in SessionWindow.readByDigestAsync(): " +
                ((e && (e as Error).message) || e));
      this.noteReadFailure(e);
      log.debug("Leaving SessionWindow.readByDigestAsync(). Unread.");
      return { ok: false, error: true };
    }
    const session = this.sessionFrom(row);
    if (session === null) {
      log.debug("Leaving SessionWindow.readByDigestAsync(). Absent.");
      return { ok: false, absent: true };
    }
    if (!session || !session.id) {
      this.failRead('the sealed session would not open');
      log.debug("Leaving SessionWindow.readByDigestAsync(). Unopened.");
      return { ok: false, error: true, unopened: true };
    }
    log.debug("Leaving SessionWindow.readByDigestAsync().");
    return { ok: true, session: session };
  }

  /**
   * What a test asserts about one slot.
   *
   * @param realmId - the realm
   * @param sid - the session id
   * @returns cached, pinned, dirty, and a fresh negative
   */
  slotState(realmId: string, sid: string): { cached: boolean;
      pinned: boolean; dirty: boolean; negative: boolean } {
    log.debug("Entering SessionWindow.slotState().");
    const key = this.cacheKey(String(realmId || ''), String(sid || ''));
    const slot = this.lru.peek(key);
    const out = {
      cached: !!slot,
      pinned: this.lru.isPinned(key),
      dirty: !!(slot && slot.dirty),
      negative: this.freshNegative(key)
    };
    log.debug("Leaving SessionWindow.slotState().");
    return out;
  }

  // Hot path: active() on every request while the setting is on.
  // No Entering/Leaving pair. keyColumnOf logs, so this probes the digest
  // directly and does not call it.
  private digestHeld(): boolean {
    if (!keystore.sealed() || typeof keystore.keyedDigest !== 'function') {
      return false;
    }
    const realmId = realms.currentId() || 'default';
    const digest = keystore.keyedDigest(NAME_LABEL,
      HANDLE + '\n' + realmId + '\nprobe-sid');
    return !!digest && digest !== 'probe-sid';
  }

  private refusal(): string {
    log.debug("Entering SessionWindow.refusal().");
    if (!minted.enabled()) {
      log.debug("Leaving SessionWindow.refusal().");
      return NOT_ENABLED;
    }
    if (cells.isMulti()) {
      log.debug("Leaving SessionWindow.refusal().");
      return SEVERAL_CELLS;
    }
    if (!this.queryFn && minted.lendsNoBridge()) {
      log.debug("Leaving SessionWindow.refusal().");
      return NO_BRIDGE;
    }
    const realmId = realms.currentId() || 'default';
    const column = minted.keyColumnOf(HANDLE, realmId, 'probe-sid');
    if (!column || column === 'probe-sid') {
      log.debug("Leaving SessionWindow.refusal().");
      return NOT_A_DIGEST;
    }
    log.debug("Leaving SessionWindow.refusal().");
    return '';
  }

  // Hot path: the bound is asked on every insert. No Entering/Leaving pair.
  private cacheBound(): number {
    return Number(config.processValue('authn.sessionCacheEntries'));
  }

  // Hot path. 0 is legal: the process does not wait and does not cool
  // the next miss down. No Entering/Leaving pair.
  private readTimeout(): number {
    const n = Number(config.processValue('authn.sessionReadTimeoutMs'));
    if (!isFinite(n) || n < 0) {
      return 2000;
    }
    return Math.floor(n);
  }

  // Hot path. No Entering/Leaving pair.
  private cacheKey(realmId: string, sid: string): string {
    return realmId + '\n' + sid;
  }

  // Hot path. No Entering/Leaving pair.
  private splitKey(key: string): { realm: string; sid: string } | null {
    const cut = String(key).indexOf('\n');
    if (cut < 0) {
      return null;
    }
    return { realm: key.slice(0, cut), sid: key.slice(cut + 1) };
  }

  // Hot path. No Entering/Leaving pair.
  private mapRead(realmId: string, sid: string): { present: boolean;
      value: any } {
    try {
      const store = realms.handleFor(HANDLE);
      if (!store || typeof store.read !== 'function') {
        return { present: false, value: null };
      }
      const row = store.read(realmId, sid);
      if (!row || !row.present || row.value == null) {
        return { present: false, value: null };
      }
      return { present: true, value: row.value };
    } catch (e) {
      log.debug("Caught in SessionWindow.mapRead(): " +
                ((e && (e as Error).message) || e));
      return { present: false, value: null };
    }
  }

  // Hot path. No Entering/Leaving pair.
  private freshNegative(key: string): boolean {
    const until = this.negative.get(key);
    if (until === undefined) {
      return false;
    }
    if (until <= Date.now()) {
      this.negative.delete(key);
      return false;
    }
    return true;
  }

  // Hot path. A live session is a different map, so this cannot evict one.
  // No Entering/Leaving pair.
  private rememberAbsent(realmId: string, sid: string): void {
    const key = this.cacheKey(realmId, sid);
    if (this.negative.size >= NEGATIVE_CAP && !this.negative.has(key)) {
      const oldest = this.negative.keys().next().value;
      if (oldest !== undefined) {
        this.negative.delete(oldest);
      }
    }
    this.negative.set(key, Date.now() + NEGATIVE_MS);
  }

  // Hot path. No Entering/Leaving pair. The raw id is not a digest.
  private digestOf(realmId: string, sid: string): string | null {
    if (!sid) {
      return null;
    }
    if (!keystore.sealed() || typeof keystore.keyedDigest !== 'function') {
      return null;
    }
    const digest = keystore.keyedDigest(NAME_LABEL,
      HANDLE + '\n' + realmId + '\n' + sid);
    if (!digest || digest === sid) {
      return null;
    }
    return String(digest);
  }

  // Hot path. No Entering/Leaving pair.
  private rememberDigest(realmId: string, sid: string, session: any): void {
    const digest = this.digestOf(realmId, sid);
    if (!digest) {
      return;
    }
    this.byDigest.set(realmId + '\n' + digest, sid);
    this.digestBySid.set(this.cacheKey(realmId, sid), digest);
    if (session && session.id && String(session.id) !== sid) {
      this.digestBySid.set(this.cacheKey(realmId, String(session.id)),
                           digest);
    }
  }

  // Hot path. No Entering/Leaving pair.
  private forgetDigest(realmId: string, sid: string): void {
    const key = this.cacheKey(realmId, sid);
    const digest = this.digestBySid.get(key);
    this.digestBySid.delete(key);
    if (digest) {
      this.byDigest.delete(realmId + '\n' + digest);
    }
  }

  // Hot path. Pin before set, and only when the row is unwritten: a pin
  // counted twice would outlive the commit. No Entering/Leaving pair.
  private admit(realmId: string, sid: string, session: any,
                fromMap: boolean): void {
    const key = this.cacheKey(realmId, sid);
    const existing = this.lru.peek(key);
    const journalled = this.journalledSafe(realmId, sid);
    let slot: Slot;
    if (existing && (existing.dirty || journalled)) {
      slot = existing;
      if (fromMap) {
        slot.session = session;
      }
    } else if (existing) {
      slot = existing;
      slot.session = session;
      slot.dirty = false;
      slot.pendingTouch = false;
      slot.writtenAt = Number(session && session.lastSeenAt) || 0;
    } else {
      slot = {
        session: session,
        dirty: journalled,
        pendingTouch: false,
        writtenAt: Number(session && session.lastSeenAt) || 0
      };
    }
    if ((journalled || (existing && existing.dirty)) &&
        !this.lru.isPinned(key)) {
      this.lru.pin(key);
    }
    this.negative.delete(key);
    this.rememberDigest(realmId, sid, slot.session);
    if (!fromMap) {
      this.noteClean(session);
    }
    this.lru.set(key, slot);
  }

  // Hot path: every eviction and every apply. No Entering/Leaving pair.
  // A throw from the journal is "still journalled": removing would write a
  // tombstone for a row this process still means to keep.
  private journalledSafe(realmId: string, sid: string): boolean {
    try {
      return !!minted.journalled(HANDLE, realmId, sid);
    } catch (e) {
      log.debug("Caught in SessionWindow.journalledSafe(): " +
                ((e && (e as Error).message) || e));
      return true;
    }
  }

  // Whether this process ended the session. Its row is in the store until
  // the operation that ended it commits, so a list of sessions read in the
  // same operation finds it, and admitted then it would be served here from
  // memory after everybody else had let it go. Hot path: no
  // Entering/Leaving pair.
  private endedHere(realmId: string, sid: string): boolean {
    try {
      return !!minted.endedHere(HANDLE, realmId, sid);
    } catch (e) {
      log.debug("Caught in SessionWindow.endedHere(): " +
                ((e && (e as Error).message) || e));
      return false;
    }
  }

  // Hot path: one call per committed upsert. No Entering/Leaving pair.
  private committedOne(row: any): void {
    if (!row || row.handle !== HANDLE) {
      return;
    }
    const sid = String(row.journalKey);
    const realmId = String(row.realm);
    const key = this.cacheKey(realmId, sid);
    this.noteTouched(key);
    const slot = this.lru.peek(key);
    if (!slot) {
      return;
    }
    if (this.journalledSafe(realmId, sid)) {
      return;
    }
    if (slot.pendingTouch) {
      slot.pendingTouch = false;
      if (!this.touchFlusher) {
        slot.pendingTouch = true;
        return;
      }
      try {
        this.touchFlusher(realmId, sid, slot.session);
      } catch (e) {
        log.debug("Caught in SessionWindow.committedOne(): " +
                  ((e && (e as Error).message) || e));
        slot.pendingTouch = true;
      }
      return;
    }
    slot.dirty = false;
    if (this.lru.isPinned(key)) {
      this.lru.unpin(key);
    }
  }

  // Hot path: the bound's eviction. No Entering/Leaving pair. remove() is
  // safe only once the upsert has committed and the key is not journalled;
  // earlier, the flush would seal a tombstone.
  private onEvict(key: string, slot: Slot): void {
    const parts = this.splitKey(key);
    if (!parts) {
      return;
    }
    const realmId = parts.realm;
    const sid = parts.sid;
    if (this.journalledSafe(realmId, sid) ||
        (slot && (slot.dirty || slot.pendingTouch))) {
      this.putBack(key, slot, realmId, sid);
      return;
    }
    try {
      const store = realms.handleFor(HANDLE);
      if (store && typeof store.remove === 'function') {
        store.remove(realmId, sid);
      }
      this.forgetDigest(realmId, sid);
    } catch (e) {
      log.debug("Caught in SessionWindow.onEvict(): " +
                ((e && (e as Error).message) || e));
      this.putBack(key, slot, realmId, sid);
    }
  }

  // Hot path. No Entering/Leaving pair.
  private putBack(key: string, slot: Slot, realmId: string,
                  sid: string): void {
    if (slot && slot.pendingTouch && this.touchFlusher) {
      slot.pendingTouch = false;
      try {
        this.touchFlusher(realmId, sid, slot.session);
        return;
      } catch (e) {
        log.debug("Caught in SessionWindow.putBack(): " +
                  ((e && (e as Error).message) || e));
        slot.pendingTouch = true;
      }
    }
    if (!this.lru.isPinned(key)) {
      this.lru.pin(key);
    }
    this.lru.set(key, slot);
  }

  // Hot path: every miss. No Entering/Leaving pair.
  private opened(realm: string, id: string, digest: string): SessionRead {
    let row: any = null;
    try {
      row = this.readBody(realm, digest);
    } catch (e) {
      this.noteReadFailure(e);
      return { ok: false, error: true };
    }
    const session = this.sessionFrom(row);
    if (session === null) {
      this.rememberAbsent(realm, id);
      return { ok: false, absent: true };
    }
    if (!session) {
      this.failRead('the sealed session would not open');
      return { ok: false, error: true };
    }
    const heldId = String(session.id || id);
    if (this.endedHere(realm, heldId)) {
      this.rememberAbsent(realm, id);
      return { ok: false, absent: true };
    }
    this.admit(realm, heldId, session, false);
    return { ok: true, session: session };
  }

  // Hot path: every miss. No Entering/Leaving pair. null is absence.
  // undefined is a body that would not open: not absence, and not a
  // negative entry.
  private sessionFrom(row: any): any {
    if (row == null || row.body === TOMBSTONE) {
      return null;
    }
    if (row.session && typeof row.session === 'object') {
      return row.session;
    }
    if (row.body == null) {
      return null;
    }
    let text: any = null;
    try {
      text = keystore.open(row.body, 'minted-rows');
    } catch (e) {
      log.debug("Caught in SessionWindow.sessionFrom(): " +
                ((e && (e as Error).message) || e));
      return undefined;
    }
    if (text == null) {
      return undefined;
    }
    try {
      const parsed = JSON.parse(String(text));
      if (!parsed || typeof parsed !== 'object') {
        return undefined;
      }
      return parsed;
    } catch (e) {
      log.debug("Caught in SessionWindow.sessionFrom(): " +
                ((e && (e as Error).message) || e));
      return undefined;
    }
  }

  // Hot path. No Entering/Leaving pair. A missing bridge is a read failure
  // and does not arm the cooldown: there is nothing to cool down from.
  private readBody(realm: string, digest: string): unknown {
    if (this.queryFn) {
      return this.queryFn('session.read', [realm, digest]);
    }
    this.ensureBridge();
    if (!this.bridge) {
      const err: any = new Error('no session bridge');
      err.noBridge = true;
      throw err;
    }
    return this.bridge.query('session.read', [realm, digest]);
  }

  // Hot path: a failed miss. No Entering/Leaving pair.
  private noteReadFailure(e: any): void {
    const why = (e && e.message) || e;
    if (!(e && e.noBridge)) {
      this.cooldownUntil = Date.now() + this.readTimeout();
    }
    this.failRead(String(why));
  }

  // Hot path: a failed read. No Entering/Leaving pair. The code is logged
  // and is not returned to a client.
  private failRead(why: string): void {
    log.error(errorCodes.tag('STS-AUTHN-0338') +
      'authn: a session could not be read: ' + why);
  }

  // Hot path: has() and every index walk. No Entering/Leaving pair. A
  // driver or timeout failure arms the same cooldown as a body read. A
  // missing bridge does not: there is nothing to cool down from. The
  // sweep does not consult the timestamp, so it still asks on its interval.
  private indexAnswer(name: string, args: unknown[]): unknown {
    try {
      if (this.queryFn) {
        return this.queryFn(name, args);
      }
      this.ensureBridge();
      if (!this.bridge) {
        this.failRead('no session bridge');
        return null;
      }
      return this.bridge.query(name, args);
    } catch (e) {
      log.debug("Caught in SessionWindow.indexAnswer(): " +
                ((e && (e as Error).message) || e));
      this.noteReadFailure(e);
      return null;
    }
  }

  // Hot path: every index page. No Entering/Leaving pair.
  private asKeys(answer: unknown): string[] | null {
    if (answer === null || answer === undefined) {
      return null;
    }
    return Array.isArray(answer) ? answer.map(function (key) {
      return String(key);
    }) : [];
  }

  // Hot path. No Entering/Leaving pair. The thread starts on the first miss.
  private ensureBridge(): void {
    if (this.bridge || this.queryFn || !this.connectionOf) {
      return;
    }
    let connection: any = null;
    try {
      connection = this.connectionOf();
    } catch (e) {
      log.debug("Caught in SessionWindow.ensureBridge(): " +
                ((e && (e as Error).message) || e));
      return;
    }
    if (!connection) {
      return;
    }
    const self = this;
    this.bridge = new SyncQuery({
      connection: connection,
      // A rotated database password (#2412), at the thread's next start.
      connectionOf: function () {
        return self.connectionOf ? self.connectionOf() : null;
      },
      timeoutMs: function () {
        return self.readTimeout();
      },
      queries: '../persistence/session_queries.js',
      timeoutCode: 'STS-AUTHN-0338',
      refusedCode: 'STS-AUTHN-0338',
      threadErrorCode: 'STS-AUTHN-0338'
    });
  }
}

const sessionWindow = new SessionWindow();
export = sessionWindow;
