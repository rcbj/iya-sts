// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_signals.ts
//
// ---------------------------------------------------------------------------
// AGENT SIGNALS (#3028, section 16).
//
// A caller asks `emit` for one event. Nothing here emits on its own,
// and nothing here is a route. The eight types are the ones the
// section names. Any other word is refused. `runtime-compromise`
// answers `suspendAgent: true` so the caller can suspend the agent.
// This module does not suspend it.
//
// THE INBOX IS PER REALM AND HOLDS 128 EVENTS. An event is handed
// once `transmit` has given it to the sender. A further event is
// accepted, never refused for the cap: the oldest handed event is
// dropped to make room. When every event is still unhanded, the
// oldest of those is discarded instead, and that subject is blocked.
// A discarded event must not leave the next token use or the next
// authorization usable. `blocked` stays until `clear`. Handed events
// are not a block. Dropping one does not unblock a subject, and it
// does not block one.
//
// `transmit` CALLS THE SENDER THIS INSTANCE WAS BUILT WITH. It loads
// no other module. A sender that throws leaves that event unhanded,
// so a later `transmit` can try it again, and does not block the
// subject. A missing sender refuses and drops nothing.
//
// A PERMIT IS RETURNED ONLY WHILE IT IS YOUNG ENOUGH. `permit` is
// given the time the caller cached it and the time now. Older than
// `maxPermitAgeMs` is not returned. A blocked subject is not returned
// either. A missing time is a refusal, not "fresh". The bound is the
// one this instance was built with. Omitted, it is 0: a permit
// cached at any earlier instant is not returned.
//
// The block map keeps 128 subjects per realm. Past that the realm
// stays blocked, because forgetting a discarded subject would make
// the next use allowed. `clear` removes one subject. It does not
// open a realm that overflowed.
//
// A library. It registers no route. Another instance is
// `new agentSignals.constructor(options)`. A `store` object is how a
// second instance sees the same inbox and the same blocks. The
// sender is not stored there. Codes STS-AGENT-0230 through 0244 are
// marked and not registered in the table yet.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('../common/error_codes');

const log = bunyan.createLogger({
  name: 'sts-agent-signals',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

type Json = any;

interface SignalEvent {
  id: number;
  type: string;
  subject: string;
  realm: string;
  handed: boolean;
}

type Sender = (event: Json) => void;

const UNKNOWN_TYPE = 'That event type is not one this emitter sends.';
const NO_SUBJECT = 'Name the subject.';
const NO_REALM = 'Name the realm.';
const NO_SENDER = 'Name the sender.';
const SEND_FAILED = 'The sender did not take the event. It stays ' +
  'unhanded.';
const NO_STORE = 'The event could not be stored. Nothing already ' +
  'stored was dropped.';
const NO_TIME = 'Name when the permit was cached and what time it ' +
  'is now.';
const TOKEN_BLOCKED = 'The next token use is refused until the ' +
  'block is cleared.';
const AUTHZ_BLOCKED = 'The next authorization is refused until the ' +
  'block is cleared.';

/**
 * Events an agent transition asks to send, the inbox they wait in,
 * and the block a discarded one leaves behind.
 *
 * The instance issues nothing. A shared store object is how a second
 * instance sees the same inbox and the same blocks.
 */
class AgentSignals {
  /** Events kept per realm, handed and unhanded together. */
  static readonly INBOX_CAP = 128;
  /** Blocked subjects kept per realm before the realm stays closed. */
  static readonly BLOCK_CAP = 128;
  /** A permit cached any earlier is not returned, unless built with a bound. */
  static readonly DEFAULT_MAX_PERMIT_AGE_MS = 0;
  /** The only event types `emit` accepts. */
  static readonly TYPES = [
    'delegation-created',
    'delegation-suspended',
    'delegation-revoked',
    'credential-issued',
    'credential-rotated',
    'hold-placed',
    'hold-restored',
    'runtime-compromise'
  ];

  private log: Json;
  private sender: Sender | null;
  private maxPermitAgeMs: number;
  private store: Json;

  /**
   * Builds an inbox. `sender` is what `transmit` calls. `maxPermitAgeMs`
   * defaults to 0. `store` is the object events and blocks are written
   * on; omitted, the instance keeps its own.
   *
   * @param options - `sender`, `maxPermitAgeMs`, `store`, and a logger
   */
  constructor(options?: Json) {
    log.debug("Entering AgentSignals.constructor().");
    const given = options || {};
    this.log = given.log || log;
    if (typeof given.sender === 'function') {
      this.sender = given.sender;
    } else {
      this.sender = null;
    }
    const asked = given.maxPermitAgeMs;
    if (typeof asked === 'number' && Number.isFinite(asked) &&
        asked >= 0) {
      this.maxPermitAgeMs = asked;
    } else {
      this.maxPermitAgeMs = AgentSignals.DEFAULT_MAX_PERMIT_AGE_MS;
    }
    this.store = this.prepare(given.store);
    log.debug("Leaving AgentSignals.constructor().");
  }

  /**
   * Queues one event. The cap accepts it. An unknown type, a missing
   * subject, or a realm that is not a string is refused, and nothing
   * is queued.
   *
   * @param body - `type`, `subject`, `realm`
   * @returns `{ ok: true, id, type, subject, realm, suspendAgent }`,
   *   or a refusal
   */
  emit(body: Json): Json {
    this.log.debug("Entering AgentSignals.emit().");
    const subject = this.text(body && body.subject);
    if (!subject) {
      const refused = this.refuse('STS-AGENT-0231', NO_SUBJECT);
      this.log.debug("Leaving AgentSignals.emit().");
      return refused;
    }
    const realm = this.realmText(body && body.realm);
    if (realm === null) {
      const refused = this.refuse('STS-AGENT-0232', NO_REALM);
      this.log.debug("Leaving AgentSignals.emit().");
      return refused;
    }
    const type = this.text(body && body.type);
    if (!this.known(type)) {
      const refused = this.refuse('STS-AGENT-0230', UNKNOWN_TYPE);
      this.log.debug("Leaving AgentSignals.emit().");
      return refused;
    }
    let event: SignalEvent | null = null;
    try {
      const list = this.inbox(realm, true);
      event = {
        id: this.nextId(),
        type: type,
        subject: subject,
        realm: realm,
        handed: false
      };
      list.push(event);
      const problem = this.fit(list);
      if (problem) {
        this.log.debug("Leaving AgentSignals.emit().");
        return problem;
      }
    } catch (e: any) {
      this.log.debug("Caught in AgentSignals.emit(): " +
        ((e && e.message) || e));
      this.dropEvent(realm, event);
      const refused = this.refuse('STS-AGENT-0235', NO_STORE);
      this.log.debug("Leaving AgentSignals.emit().");
      return refused;
    }
    require('../common/agent_correlation').signalled(body);
    const out = {
      ok: true,
      id: event.id,
      type: type,
      subject: subject,
      realm: realm,
      suspendAgent: type === 'runtime-compromise'
    };
    this.log.debug("Leaving AgentSignals.emit().");
    return out;
  }

  /**
   * Hands every unhanded event to the sender, oldest first, one realm
   * at a time. A sender that throws stops there. That event stays
   * unhanded. Nothing in this method loads another module.
   *
   * @returns `{ ok: true }`, or a refusal
   */
  transmit(): Json {
    this.log.debug("Entering AgentSignals.transmit().");
    if (typeof this.sender !== 'function') {
      const refused = this.refuse('STS-AGENT-0233', NO_SENDER);
      this.log.debug("Leaving AgentSignals.transmit().");
      return refused;
    }
    const sender = this.sender;
    const names = this.realmNames();
    for (let r = 0; r < names.length; r++) {
      const list = this.inbox(names[r], false);
      for (let i = 0; i < list.length; i++) {
        const event = list[i];
        if (event.handed) {
          continue;
        }
        const copy = this.copy(event);
        try {
          sender(copy);
        } catch (e: any) {
          this.log.debug("Caught in AgentSignals.transmit(): " +
            ((e && e.message) || e));
          const refused = this.refuse('STS-AGENT-0234', SEND_FAILED);
          this.log.debug("Leaving AgentSignals.transmit().");
          return refused;
        }
        event.handed = true;
      }
    }
    this.log.debug("Leaving AgentSignals.transmit().");
    return { ok: true };
  }

  /**
   * Whether the subject is blocked in the realm. A missing subject is
   * not blocked. A realm that overflowed its block cap is blocked for
   * every subject.
   *
   * @param subject - whose block
   * @param realm - which realm's copy
   * @returns true when the next use must be refused
   */
  blocked(subject: string, realm: string): boolean {
    this.log.debug("Entering AgentSignals.blocked().");
    const name = this.text(subject);
    if (!name) {
      this.log.debug("Leaving AgentSignals.blocked().");
      return false;
    }
    const realmName = this.realmText(realm);
    if (realmName === null) {
      this.log.debug("Leaving AgentSignals.blocked().");
      return false;
    }
    let marked = false;
    try {
      if (this.closed(realmName)) {
        marked = true;
      } else {
        const bucket = this.blockBucket(realmName, false);
        marked = !!bucket && bucket[name] === true;
      }
    } catch (e: any) {
      this.log.debug("Caught in AgentSignals.blocked(): " +
        ((e && e.message) || e));
      marked = true;
    }
    this.log.debug("Leaving AgentSignals.blocked().");
    return marked;
  }

  /**
   * Clears one subject's block. A realm that overflowed its block cap
   * stays closed. A missing subject or a realm that is not a string
   * clears nothing.
   *
   * @param subject - whose block
   * @param realm - which realm's copy
   * @returns `{ ok: true }`, or a refusal
   */
  clear(subject: string, realm: string): Json {
    this.log.debug("Entering AgentSignals.clear().");
    const name = this.text(subject);
    if (!name) {
      const refused = this.refuse('STS-AGENT-0231', NO_SUBJECT);
      this.log.debug("Leaving AgentSignals.clear().");
      return refused;
    }
    const realmName = this.realmText(realm);
    if (realmName === null) {
      const refused = this.refuse('STS-AGENT-0232', NO_REALM);
      this.log.debug("Leaving AgentSignals.clear().");
      return refused;
    }
    try {
      const bucket = this.blockBucket(realmName, false);
      if (bucket) {
        delete bucket[name];
      }
    } catch (e: any) {
      this.log.debug("Caught in AgentSignals.clear(): " +
        ((e && e.message) || e));
      const refused = this.refuse('STS-AGENT-0235', NO_STORE);
      this.log.debug("Leaving AgentSignals.clear().");
      return refused;
    }
    this.log.debug("Leaving AgentSignals.clear().");
    return { ok: true };
  }

  /**
   * The cached permit, or null when it is older than the bound or the
   * subject is blocked. A missing subject, realm, or time is a
   * refusal. `now` is the caller's instant, not read off the clock.
   *
   * @param subject - whose permit
   * @param realm - which realm's copy
   * @param cachedAt - when the permit was cached
   * @param now - the instant it is being reused
   * @returns the permit, null, or a refusal
   */
  permit(subject: string, realm: string, cachedAt: number,
      now: number): Json {
    this.log.debug("Entering AgentSignals.permit().");
    const name = this.text(subject);
    if (!name) {
      const refused = this.refuse('STS-AGENT-0236', NO_SUBJECT);
      this.log.debug("Leaving AgentSignals.permit().");
      return refused;
    }
    const realmName = this.realmText(realm);
    if (realmName === null) {
      const refused = this.refuse('STS-AGENT-0237', NO_REALM);
      this.log.debug("Leaving AgentSignals.permit().");
      return refused;
    }
    const cached = typeof cachedAt === 'number' &&
      Number.isFinite(cachedAt);
    const instant = typeof now === 'number' && Number.isFinite(now);
    if (!cached || !instant) {
      const refused = this.refuse('STS-AGENT-0238', NO_TIME);
      this.log.debug("Leaving AgentSignals.permit().");
      return refused;
    }
    if (this.blocked(name, realmName)) {
      this.log.debug("Leaving AgentSignals.permit().");
      return null;
    }
    const age = now - cachedAt;
    if (age < 0 || age > this.maxPermitAgeMs) {
      this.log.debug("Leaving AgentSignals.permit().");
      return null;
    }
    const out = {
      decision: 'Permit',
      subject: name,
      realm: realmName,
      cachedAt: cachedAt
    };
    this.log.debug("Leaving AgentSignals.permit().");
    return out;
  }

  /**
   * The next token use. Refused while the subject is blocked, and
   * refused when the subject or the realm is missing.
   *
   * @param subject - who would use the token
   * @param realm - which realm's copy
   * @returns `{ ok: true }`, or a refusal
   */
  tokenUse(subject: string, realm: string): Json {
    this.log.debug("Entering AgentSignals.tokenUse().");
    const name = this.text(subject);
    if (!name) {
      const refused = this.refuse('STS-AGENT-0239', NO_SUBJECT);
      this.log.debug("Leaving AgentSignals.tokenUse().");
      return refused;
    }
    const realmName = this.realmText(realm);
    if (realmName === null) {
      const refused = this.refuse('STS-AGENT-0240', NO_REALM);
      this.log.debug("Leaving AgentSignals.tokenUse().");
      return refused;
    }
    if (this.blocked(name, realmName)) {
      const refused = this.refuse('STS-AGENT-0241', TOKEN_BLOCKED);
      this.log.debug("Leaving AgentSignals.tokenUse().");
      return refused;
    }
    this.log.debug("Leaving AgentSignals.tokenUse().");
    return { ok: true };
  }

  /**
   * The next authorization. Refused while the subject is blocked, and
   * refused when the subject or the realm is missing.
   *
   * @param subject - who would be authorized
   * @param realm - which realm's copy
   * @returns `{ ok: true }`, or a refusal
   */
  authorize(subject: string, realm: string): Json {
    this.log.debug("Entering AgentSignals.authorize().");
    const name = this.text(subject);
    if (!name) {
      const refused = this.refuse('STS-AGENT-0242', NO_SUBJECT);
      this.log.debug("Leaving AgentSignals.authorize().");
      return refused;
    }
    const realmName = this.realmText(realm);
    if (realmName === null) {
      const refused = this.refuse('STS-AGENT-0243', NO_REALM);
      this.log.debug("Leaving AgentSignals.authorize().");
      return refused;
    }
    if (this.blocked(name, realmName)) {
      const refused = this.refuse('STS-AGENT-0244', AUTHZ_BLOCKED);
      this.log.debug("Leaving AgentSignals.authorize().");
      return refused;
    }
    this.log.debug("Leaving AgentSignals.authorize().");
    return { ok: true };
  }

  /**
   * A refusal. The code is marked on the result and written to the
   * log. It is never put in the result's JSON.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Json {
    this.log.debug("Entering AgentSignals.refuse().");
    const out = { ok: false, errors: [sentence] };
    errorCodes.mark(out, code);
    const line = errorCodes.tag(code) + 'agent signals: ' + sentence;
    if (code === 'STS-AGENT-0234' ||
        code === 'STS-AGENT-0235') {
      this.log.error(line);
    } else {
      this.log.warn(line);
    }
    this.log.debug("Leaving AgentSignals.refuse().");
    return out;
  }

  /**
   * The store the caller handed in, or a fresh one, with the fields
   * this module writes. An existing inbox and its blocks are kept.
   *
   * @param given - the caller's store, or missing
   * @returns the store object
   */
  private prepare(given: Json): Json {
    this.log.debug("Entering AgentSignals.prepare().");
    let held: Json = {};
    if (given && typeof given === 'object' && !Array.isArray(given)) {
      held = given;
    }
    if (typeof held.nextId !== 'number' || !Number.isFinite(held.nextId)) {
      held.nextId = 0;
    }
    if (!held.inboxes || typeof held.inboxes !== 'object' ||
        Array.isArray(held.inboxes)) {
      held.inboxes = Object.create(null);
    }
    if (!held.blocks || typeof held.blocks !== 'object' ||
        Array.isArray(held.blocks)) {
      held.blocks = Object.create(null);
    }
    if (!held.closed || typeof held.closed !== 'object' ||
        Array.isArray(held.closed)) {
      held.closed = Object.create(null);
    }
    this.log.debug("Leaving AgentSignals.prepare().");
    return held;
  }

  /**
   * A trimmed string, or `''` when the value is not one.
   *
   * @param value - the candidate
   * @returns the trimmed text, or `''`
   */
  private text(value: unknown): string {
    this.log.debug("Entering AgentSignals.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    this.log.debug("Leaving AgentSignals.text().");
    return out;
  }

  /**
   * A realm string, trimmed. `''` is the default realm. Anything that
   * is not a string is missing, and is null rather than the default.
   *
   * @param value - the candidate
   * @returns the trimmed realm, or null
   */
  private realmText(value: unknown): string | null {
    this.log.debug("Entering AgentSignals.realmText().");
    let out: string | null = null;
    if (typeof value === 'string') {
      out = value.trim();
    }
    this.log.debug("Leaving AgentSignals.realmText().");
    return out;
  }

  /**
   * Whether the type is one of the eight.
   *
   * @param type - the trimmed word
   * @returns true when `emit` may queue it
   */
  private known(type: string): boolean {
    this.log.debug("Entering AgentSignals.known().");
    let found = false;
    for (let i = 0; i < AgentSignals.TYPES.length; i++) {
      if (AgentSignals.TYPES[i] === type) {
        found = true;
      }
    }
    this.log.debug("Leaving AgentSignals.known().");
    return found;
  }

  /**
   * The next id on this store. It only moves forward.
   *
   * @returns the id just assigned
   */
  private nextId(): number {
    this.log.debug("Entering AgentSignals.nextId().");
    const current = this.store.nextId;
    const base = (typeof current === 'number' &&
      Number.isFinite(current)) ? Math.floor(current) : 0;
    const next = base + 1;
    this.store.nextId = next;
    this.log.debug("Leaving AgentSignals.nextId().");
    return next;
  }

  /**
   * The inbox map, created when the store does not have one.
   *
   * @returns the map
   */
  private inboxes(): Json {
    this.log.debug("Entering AgentSignals.inboxes().");
    if (!this.store.inboxes || typeof this.store.inboxes !== 'object' ||
        Array.isArray(this.store.inboxes)) {
      this.store.inboxes = Object.create(null);
    }
    this.log.debug("Leaving AgentSignals.inboxes().");
    return this.store.inboxes;
  }

  /**
   * The event list for one realm. Created only when `create` is set,
   * so a read does not invent an empty inbox.
   *
   * @param realm - the realm
   * @param create - whether to add the list
   * @returns the list, or a fresh empty array when none is stored
   */
  private inbox(realm: string, create: boolean): SignalEvent[] {
    this.log.debug("Entering AgentSignals.inbox().");
    const inboxes = this.inboxes();
    let found = inboxes[realm];
    if (!Array.isArray(found)) {
      if (!create) {
        this.log.debug("Leaving AgentSignals.inbox(). None.");
        return [];
      }
      found = [];
      inboxes[realm] = found;
    }
    this.log.debug("Leaving AgentSignals.inbox().");
    return found;
  }

  /**
   * The realm names that have an inbox, in insertion order.
   *
   * @returns the names
   */
  private realmNames(): string[] {
    this.log.debug("Entering AgentSignals.realmNames().");
    const names = Object.keys(this.inboxes());
    this.log.debug("Leaving AgentSignals.realmNames().");
    return names;
  }

  /**
   * Brings the list back to the cap. Handed events go first. An
   * unhanded event is discarded only when no handed one is left, and
   * only after its subject is blocked. When the block cannot be
   * stored, the event just pushed is removed and the refusal is
   * returned. Nothing already stored is dropped in that case.
   *
   * @param list - the realm's inbox, with the new event at the end
   * @returns a refusal, or null when the event was kept
   */
  private fit(list: SignalEvent[]): Json | null {
    this.log.debug("Entering AgentSignals.fit().");
    while (list.length > AgentSignals.INBOX_CAP) {
      const at = this.oldestHanded(list);
      if (at >= 0) {
        list.splice(at, 1);
      } else {
        const oldest = list[0];
        const marked = this.markBlocked(oldest.subject, oldest.realm);
        if (!marked) {
          list.pop();
          const refused = this.refuse('STS-AGENT-0235', NO_STORE);
          this.log.debug("Leaving AgentSignals.fit().");
          return refused;
        }
        list.shift();
      }
    }
    this.log.debug("Leaving AgentSignals.fit().");
    return null;
  }

  /**
   * The index of the handed event with the smallest id, or -1.
   *
   * @param list - the realm's inbox
   * @returns the index, or -1
   */
  private oldestHanded(list: SignalEvent[]): number {
    this.log.debug("Entering AgentSignals.oldestHanded().");
    let found = -1;
    let best = 0;
    for (let i = 0; i < list.length; i++) {
      const event = list[i];
      if (!event.handed) {
        continue;
      }
      if (found < 0 || event.id < best) {
        found = i;
        best = event.id;
      }
    }
    this.log.debug("Leaving AgentSignals.oldestHanded().");
    return found;
  }

  /**
   * Records a block for a discarded event. Past the cap, the realm
   * is closed instead of forgetting an older block. A write that
   * throws does not block, and the caller must not discard.
   *
   * @param subject - who was discarded
   * @param realm - which realm
   * @returns false when the block could not be stored
   */
  private markBlocked(subject: string, realm: string): boolean {
    this.log.debug("Entering AgentSignals.markBlocked().");
    let marked = false;
    try {
      if (this.closed(realm)) {
        marked = true;
      } else {
        const bucket = this.blockBucket(realm, true);
        if (bucket[subject] === true) {
          marked = true;
        } else {
          const names = Object.keys(bucket);
          if (names.length >= AgentSignals.BLOCK_CAP) {
            this.closedMap()[realm] = true;
            marked = true;
          } else {
            bucket[subject] = true;
            marked = true;
          }
        }
      }
    } catch (e: any) {
      this.log.debug("Caught in AgentSignals.markBlocked(): " +
        ((e && e.message) || e));
      marked = false;
    }
    this.log.debug("Leaving AgentSignals.markBlocked().");
    return marked;
  }

  /**
   * The block map, created when the store does not have one.
   *
   * @returns the map
   */
  private blocks(): Json {
    this.log.debug("Entering AgentSignals.blocks().");
    if (!this.store.blocks || typeof this.store.blocks !== 'object' ||
        Array.isArray(this.store.blocks)) {
      this.store.blocks = Object.create(null);
    }
    this.log.debug("Leaving AgentSignals.blocks().");
    return this.store.blocks;
  }

  /**
   * One realm's blocks. Created only when `create` is set.
   *
   * @param realm - the realm
   * @param create - whether to add the bucket
   * @returns the bucket, or null when none is stored
   */
  private blockBucket(realm: string, create: boolean): Json | null {
    this.log.debug("Entering AgentSignals.blockBucket().");
    const blocks = this.blocks();
    let found = blocks[realm];
    if (!found || typeof found !== 'object' || Array.isArray(found)) {
      if (!create) {
        this.log.debug("Leaving AgentSignals.blockBucket(). None.");
        return null;
      }
      found = Object.create(null);
      blocks[realm] = found;
    }
    this.log.debug("Leaving AgentSignals.blockBucket().");
    return found;
  }

  /**
   * The closed-realm map, created when the store does not have one.
   *
   * @returns the map
   */
  private closedMap(): Json {
    this.log.debug("Entering AgentSignals.closedMap().");
    if (!this.store.closed || typeof this.store.closed !== 'object' ||
        Array.isArray(this.store.closed)) {
      this.store.closed = Object.create(null);
    }
    this.log.debug("Leaving AgentSignals.closedMap().");
    return this.store.closed;
  }

  /**
   * Whether the realm overflowed its block cap.
   *
   * @param realm - the realm
   * @returns true when every subject in it is blocked
   */
  private closed(realm: string): boolean {
    this.log.debug("Entering AgentSignals.closed().");
    const map = this.closedMap();
    const isClosed = map[realm] === true;
    this.log.debug("Leaving AgentSignals.closed().");
    return isClosed;
  }

  /**
   * Removes an event that could not be kept, when it is still in the
   * inbox. A second failure is logged and left. The caller refuses.
   *
   * @param realm - the realm, when it was known
   * @param event - the event, or null when it was never built
   */
  private dropEvent(realm: string | null, event: SignalEvent | null): void {
    this.log.debug("Entering AgentSignals.dropEvent().");
    if (!event || realm === null) {
      this.log.debug("Leaving AgentSignals.dropEvent().");
      return;
    }
    try {
      const list = this.inbox(realm, false);
      const at = list.indexOf(event);
      if (at >= 0) {
        list.splice(at, 1);
      }
    } catch (e: any) {
      this.log.debug("Caught in AgentSignals.dropEvent(): " +
        ((e && e.message) || e));
    }
    this.log.debug("Leaving AgentSignals.dropEvent().");
  }

  /**
   * A plain copy for the sender. The sender cannot change the inbox
   * by writing on what it was given.
   *
   * @param event - the stored event
   * @returns the copy
   */
  private copy(event: SignalEvent): Json {
    this.log.debug("Entering AgentSignals.copy().");
    const out = {
      id: event.id,
      type: event.type,
      subject: event.subject,
      realm: event.realm
    };
    this.log.debug("Leaving AgentSignals.copy().");
    return out;
  }
}

const agentSignals = new AgentSignals();
export = agentSignals;
