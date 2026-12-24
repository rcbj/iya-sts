// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_correlation.ts
//
// ---------------------------------------------------------------------------
// ONE CORRELATION ID (#3028, sections 8 and 11).
//
// THE ID IS THE EXECUTION SESSION'S. `agent_sessions.ts` records the
// person, the agent, the sponsor and the chain when a session opens, and
// every door that then acts in it appends what it did: a token issued, an
// approval spent, the risk level read, the workload host that asked, and
// the session's end. `GET /admin-api/agent-sessions?session=` answers it.
//
// It is not the audit log, which it neither reads nor writes: the log's
// rows carry the same id in `detail.sessionId`. It does not decide, it
// does not issue a token, and it registers no route.
//
// ONE ID LEADS TO THE WHOLE RUN. An agent that hands its token to another
// opens a session of that one's, so a run through a gateway is several
// sessions. `follow()` writes each into the other, `from` and `onward`, and
// `trail()` walks them, so any one of the ids answers for all of them. A
// link is written only for a token this realm issued, by the exchange that
// read it.
//
// A SIGNAL about an agent, a delegation or a person's hold on a host is
// written into every session it is about that has not ended.
//
// THE ROWS ARE EVERY PROCESS'S (`agent_store.ts`), AND EVERY EVENT IS A ROW
// OF ITS OWN, under a random key. A session's facts are one more row, under
// its id. The events were a list on that row until many exchanges at once
// for one agent each wrote it two or three times: a write on a row another
// open request wrote waits for that request, two of them waited for each
// other, and one was answered 503. No request writes an event another one
// writes, so none waits. The event is still in the token's own unit of
// work: a token that was issued has its row, and one that was rolled back
// has none. A session keeps the newest `EVENT_CAP`.
//
// A credential confers no authority. `authority`, `token` and any
// other field this store does not name are dropped, not stored, so a
// caller cannot smuggle a secret past redaction by inventing a key.
// The acknowledgement names the id and nothing else.
//
// Redaction removes opaque tokens and access_token query values, not
// only JWTs. It runs on a copy at record time, so the store never
// holds the secret and never keeps the caller's object. Retrieve
// returns another copy. A name, a short word, a uuid, a urn:uuid
// value and the correlation id itself stay. The id is not a secret.
// The value of `access_token=` is removed even when it is short. The
// parameter name stays, so an auditor can see that it was there.
//
// An event's `ref` is an identifier (a `jti`, an approval's id), and is
// kept as it is unless it is a JWT.
//
// A realm holds `CAP` rows. When full it loses the sessions something was
// recorded under longest ago, a tenth of its rows at once. The scheduled
// sweep deletes a session's rows `RETAIN_MS` after its last event.
// Re-recording an id replaces its facts and keeps its events. A fact the
// replacement omits is gone, so a secret cannot linger in a field the
// caller no longer sends.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import AgentStore = require('./agent_store');
import stsCrypto = require('./crypto');

const log = helpers.log;

/** How many rows a realm keeps. */
const DEFAULT_CAP = 100000;

/** How many events one session keeps, the newest. */
const EVENT_CAP = 1000;

/** How many of the oldest rows a full realm looks at to make room. */
const LOOKED_AT = 300;

/** And at how many sessions, each of which may have `EVENT_CAP` events. */
const IDS_AT = 100;

/**
 * After this long an event's request has ended. A younger one may still be
 * rolled back with its request, so it does not stand for another's.
 */
const SETTLED_MS = 10 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;

/** A session's longest life, and the time an ended one is kept. */
const RETAIN_MS = 120 * DAY_MS;

/** What an event may be. */
const EVENT_KINDS = ['issuance', 'approval', 'risk', 'signal', 'workload',
  'from', 'onward', 'end'];

/** The kinds that lead to another session, which a full row keeps. */
const LINKS = ['from', 'onward'];

/** How many sessions one trail answers. */
const TRAIL_CAP = 50;

/** How many sessions one signal is written into, the newest. */
const SIGNAL_CAP = 1000;

const NAME_THE_CORRELATION = 'Name the correlation.';

/**
 * Facts an auditor can ask for. Anything else on the input is not a
 * fact: it is dropped so it cannot bypass redaction.
 */
const FACT_KEYS = [
  'person',
  'agent',
  'workload',
  'sponsor',
  'chain',
  'policyRevision',
  'approval',
  'issuances',
  'toolCall',
  'signals'
];

/**
 * Twenty characters is the floor. Below it a word is a name or a
 * short label, including a dotted hostname of nineteen characters.
 */
const MIN_TOKEN = 20;

/**
 * Three non-empty base64url segments. The whole word must also clear
 * `MIN_TOKEN`, which is what leaves `payroll.example.com` alone.
 */
const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/**
 * Unreserved characters, plus `+` and `/`. The hyphen is included so
 * `inbound-human-token-value` is one token.
 */
const OPAQUE = /^[A-Za-z0-9._~+/-]+$/;

const UUID = new RegExp('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-' +
  '[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$');

interface CorrelationEvent {
  at: number;
  kind: string;
  ref: string;
}

/** An id's facts, or one event under it. `at` is when it was recorded. */
interface CorrelationRow {
  id: string;
  at: number;
  facts?: Record<string, unknown>;
  event?: { kind: string, ref: string };
}

interface CorrelationDeps {
  store: AgentStore<CorrelationRow>;
  now(): number;
  max: number;
  // The ids of the sessions of an agent or a delegation that have not ended.
  openSessions(id: string): string[];
  // A person as the directory names them, or ''.
  person(name: string): string;
}

/** A signal, as `ssf/agent_signals` is asked to send it. */
interface Signalled {
  type?: unknown;
  subject?: unknown;
  // The agent, where `subject` is a delegation or an approval.
  agent?: unknown;
  // The session that ended. It has its own `end`, and no other is told.
  session?: unknown;
  // For a hold: its id and its host. The subject is then the person.
  holdId?: unknown;
  hostId?: unknown;
}

/**
 * What makes two events one. A signal may be sent twice about the same
 * thing, and each is an event.
 *
 * @param one - the event
 * @returns the key
 */
function keyOf(one: CorrelationEvent): string {
  log.debug("Entering keyOf().");
  log.debug("Leaving keyOf().");
  return one.kind + '\n' + one.ref +
    (one.kind === 'signal' ? '\n' + one.at : '');
}

/**
 * The newest `EVENT_CAP` of some events, one of each `keyOf()`. A link
 * outlives an older event of any other kind.
 *
 * @param events - in any order
 * @returns the events, oldest first
 */
function newest(events: CorrelationEvent[]): CorrelationEvent[] {
  log.debug("Entering newest().");
  const seen = new Map<string, CorrelationEvent>();
  events.forEach(function (one): void {
    const key = keyOf(one);
    const held = seen.get(key);
    // The first sighting is when it happened.
    if (!held || one.at < held.at) {
      seen.set(key, one);
    }
  });
  const sorted = Array.from(seen.values()).sort(function (a, b): number {
    const left = a.kind + a.ref;
    const right = b.kind + b.ref;
    return a.at - b.at || (left < right ? -1 : left > right ? 1 : 0);
  });
  const links = sorted.filter(function (one): boolean {
    return LINKS.indexOf(one.kind) >= 0;
  }).slice(-TRAIL_CAP);
  const others = sorted.filter(function (one): boolean {
    return LINKS.indexOf(one.kind) < 0;
  }).slice(links.length - EVENT_CAP);
  const out = sorted.filter(function (one): boolean {
    return links.indexOf(one) >= 0 || others.indexOf(one) >= 0;
  });
  log.debug("Leaving newest().");
  return out;
}

const CORRELATION_ROWS = {
  persist: 'agents.correlation',
  indexBy: function (row: CorrelationRow): string[] {
    // No Entering/Leaving pair: it is asked at every write and apply.
    const event = row.event;
    const out = [AgentStore.hourOf(row.at)].concat(event
      ? ['of:' + row.id, eventKey(row.id, event)] : []);
    // What a signal about a host looks for.
    if (event && event.kind === 'workload') {
      out.push('host:' + event.ref.toLowerCase());
    } else if (event && event.kind === 'end') {
      out.push('ended:' + row.id);
    }
    return out;
  },
  // An event is written once. Of two sets of facts the later wins.
  mergeRow: function (mine: CorrelationRow, theirs: CorrelationRow):
      CorrelationRow {
    log.debug("Entering mergeCorrelation().");
    log.debug("Leaving mergeCorrelation().");
    return AgentStore.later({ rev: mine.at, value: mine },
                            { rev: theirs.at, value: theirs }).value;
  },
  // `RETAIN_MS` is longer than a session can live and be kept for.
  expiresAt: function (row: CorrelationRow): number {
    return row.at + RETAIN_MS;
  }
};

/**
 * The index key of one event, whoever recorded it.
 *
 * @param id - the correlation id
 * @param event - what happened
 * @returns the key
 */
function eventKey(id: string, event: { kind: string, ref: string }): string {
  // No Entering/Leaving pair: `indexBy` asks it.
  return 'event:' + [id, event.kind, event.ref].join('\n');
}

const sharedRows = AgentStore.shared<CorrelationRow>(CORRELATION_ROWS);

interface Ack {
  ok: true;
  id: string;
}

interface Refused {
  ok: false;
  errors: string[];
}

interface Retrieved {
  ok: true;
  id: string;
  record: Record<string, unknown>;
  events: { at: string, kind: string, ref: string }[];
}

/**
 * What happened under one correlation id (#3028).
 *
 * Every instance reads the rows all processes share, unless a test gives
 * it a store of its own.
 */
class AgentCorrelation {
  /** How many rows a realm keeps. */
  static readonly CAP = DEFAULT_CAP;

  /** How many events one session keeps. */
  static readonly EVENT_CAP = EVENT_CAP;

  /** How long a session's rows outlive its last event. */
  static readonly RETAIN_MS = RETAIN_MS;

  /** How many sessions one trail answers. */
  static readonly TRAIL_CAP = TRAIL_CAP;

  /** The store's options, for a test that merges two rows. */
  static readonly CORRELATION_ROWS = CORRELATION_ROWS;

  private readonly deps: CorrelationDeps;

  /**
   * @param deps - replaces the store, the clock or the cap
   */
  constructor(deps?: Partial<CorrelationDeps>) {
    log.debug("Entering AgentCorrelation.constructor().");
    this.deps = Object.assign({
      store: sharedRows,
      now: function (): number {
        return Date.now();
      },
      max: DEFAULT_CAP,
      openSessions: function (id: string): string[] {
        return require('./agent_sessions').openIds(id);
      },
      person: function (name: string): string {
        const found = require('./agents').person(name);
        return found && found.kind === 'person' ? String(found.dn || '') : '';
      }
    }, deps || {});
    log.debug("Leaving AgentCorrelation.constructor().");
  }

  /**
   * Rows no other instance sees, for a test.
   *
   * @returns the store
   */
  static localStore(): AgentStore<CorrelationRow> {
    log.debug("Entering AgentCorrelation.localStore().");
    log.debug("Leaving AgentCorrelation.localStore().");
    return AgentStore.local<CorrelationRow>(CORRELATION_ROWS);
  }

  /**
   * The refusal every missing, blank or unstorable id gets. One
   * sentence. The code is marked on the object and is not a field a
   * client can enumerate.
   *
   * @returns `{ ok: false, errors }`
   */
  private refusal(): Refused {
    log.debug("Entering AgentCorrelation.refusal().");
    const out: Refused = {
      ok: false,
      errors: [NAME_THE_CORRELATION]
    };
    errorCodes.mark(out, 'STS-AGENT-0301');
    log.debug("Leaving AgentCorrelation.refusal().");
    return out;
  }

  /**
   * A trimmed string, or empty when the value is not a string.
   *
   * @param value - the caller's id
   * @returns the trimmed text, or ''
   */
  private trimmed(value: unknown): string {
    log.debug("Entering AgentCorrelation.trimmed().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentCorrelation.trimmed().");
    return out;
  }

  /**
   * The correlation id on a record input, trimmed. An input that is
   * not a plain object has none.
   *
   * @param input - the caller's argument
   * @returns the id, or ''
   */
  private idOf(input: unknown): string {
    log.debug("Entering AgentCorrelation.idOf().");
    let raw: unknown = '';
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      raw = (input as Record<string, unknown>).correlationId;
    }
    const id = this.trimmed(raw);
    log.debug("Leaving AgentCorrelation.idOf().");
    return id;
  }

  /**
   * Whether this word is a credential that must not be stored.
   *
   * A uuid and a urn:uuid value name a row. The correlation id is
   * the handle the auditor asked with. None of those is a credential.
   * A JWT-shaped word and any other long opaque word are.
   *
   * @param word - one whitespace-delimited word
   * @param id - the correlation id, which is not redacted
   * @returns true when the word is replaced
   */
  private opaqueWord(word: string, id: string): boolean {
    log.debug("Entering AgentCorrelation.opaqueWord().");
    let hide = false;
    if (word.length >= MIN_TOKEN && word !== id &&
        word.indexOf('urn:uuid:') !== 0 &&
        UUID.test(word) === false &&
        (JWT.test(word) || OPAQUE.test(word))) {
      hide = true;
    }
    log.debug("Leaving AgentCorrelation.opaqueWord().");
    return hide;
  }

  /**
   * One string with credentials removed.
   *
   * `access_token=` is replaced through the next `&` or the end of
   * the string, even when the value is shorter than an opaque word.
   * The key stays. The match is case-sensitive. Each remaining
   * whitespace-delimited word is then judged on its own, which is
   * what redacts a bearer token inside a sentence and leaves the
   * rest of the sentence.
   *
   * @param text - the caller's string
   * @param id - the correlation id
   * @returns the redacted text
   */
  private redactString(text: string, id: string): string {
    log.debug("Entering AgentCorrelation.redactString().");
    const hidden = text.replace(/access_token=[^&]*/g,
      'access_token=[redacted]');
    const parts = hidden.split(/(\s+)/);
    const out: string[] = [];
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (this.opaqueWord(part, id)) {
        out.push('[redacted]');
      } else {
        out.push(part);
      }
    }
    const joined = out.join('');
    log.debug("Leaving AgentCorrelation.redactString().");
    return joined;
  }

  /**
   * A plain object, not an array and not a boxed exotic value.
   * `Object.create(null)` is plain. A `Date` is not.
   *
   * @param value - the candidate
   * @returns true when its fields can be copied
   */
  private plainObject(value: unknown): boolean {
    log.debug("Entering AgentCorrelation.plainObject().");
    let yes = false;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const proto = Object.getPrototypeOf(value);
      yes = proto === Object.prototype || proto === null;
    }
    log.debug("Leaving AgentCorrelation.plainObject().");
    return yes;
  }

  /**
   * A copy of a list. The caller has already recorded `value` in
   * `seen`.
   *
   * @param value - the caller's array
   * @param id - the correlation id
   * @param seen - objects already being copied
   * @returns the copy
   */
  private copyList(value: unknown[], id: string,
      seen: WeakSet<object>): unknown[] {
    log.debug("Entering AgentCorrelation.copyList().");
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i += 1) {
      out.push(this.copyValue(value[i], id, seen));
    }
    log.debug("Leaving AgentCorrelation.copyList().");
    return out;
  }

  /**
   * A copy of a plain object's own fields. `__proto__` is skipped:
   * assigning it would change the copy's prototype rather than record
   * a fact.
   *
   * @param value - the caller's object
   * @param id - the correlation id
   * @param seen - objects already being copied
   * @returns the copy
   */
  private copyFields(value: Record<string, unknown>, id: string,
      seen: WeakSet<object>): Record<string, unknown> {
    log.debug("Entering AgentCorrelation.copyFields().");
    const out: Record<string, unknown> =
      Object.create(null) as Record<string, unknown>;
    const keys = Object.keys(value);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (key !== '__proto__') {
        out[key] = this.copyValue(value[key], id, seen);
      }
    }
    log.debug("Leaving AgentCorrelation.copyFields().");
    return out;
  }

  /**
   * A copy of one value, with every string redacted. A cycle is null
   * rather than a copy that never finishes. The caller's object is
   * not returned.
   *
   * @param value - the caller's value
   * @param id - the correlation id
   * @param seen - objects already being copied
   * @returns the copy
   */
  private copyValue(value: unknown, id: string,
      seen: WeakSet<object>): unknown {
    log.debug("Entering AgentCorrelation.copyValue().");
    let out: unknown = null;
    if (typeof value === 'string') {
      out = this.redactString(value, id);
    } else if (value === null || typeof value === 'boolean') {
      out = value;
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      out = value;
    } else if (Array.isArray(value)) {
      if (seen.has(value)) {
        out = null;
      } else {
        seen.add(value);
        out = this.copyList(value, id, seen);
      }
    } else if (this.plainObject(value)) {
      const obj = value as Record<string, unknown>;
      if (seen.has(obj)) {
        out = null;
      } else {
        seen.add(obj);
        out = this.copyFields(obj, id, seen);
      }
    }
    log.debug("Leaving AgentCorrelation.copyValue().");
    return out;
  }

  /**
   * The known facts, copied and redacted. A key the caller did not
   * send is absent. This is a replacement set, not a merge.
   *
   * @param input - the caller's object, already known to be one
   * @param id - the correlation id
   * @returns the facts to store
   */
  private factsOf(input: unknown, id: string): Record<string, unknown> {
    log.debug("Entering AgentCorrelation.factsOf().");
    const out: Record<string, unknown> =
      Object.create(null) as Record<string, unknown>;
    const body = input as Record<string, unknown>;
    for (let i = 0; i < FACT_KEYS.length; i += 1) {
      const key = FACT_KEYS[i];
      if (Object.prototype.hasOwnProperty.call(body, key) &&
          body[key] !== undefined) {
        const seen = new WeakSet<object>();
        out[key] = this.copyValue(body[key], id, seen);
      }
    }
    log.debug("Leaving AgentCorrelation.factsOf().");
    return out;
  }

  /**
   * Makes room for one more row. A full realm loses a batch of its rows at
   * once: whole sessions, the ones something was last recorded under longest
   * ago. It looks among the oldest rows and never at all of them. Where those
   * are of sessions still in use, the old events go and the sessions stay.
   */
  private makeRoom(): void {
    log.debug("Entering AgentCorrelation.makeRoom().");
    const { store, max, now } = this.deps;
    if (store.size() >= max) {
      const least = max - AgentStore.batchOf(max);
      const keys = store.oldest(now() - RETAIN_MS - DAY_MS, now(),
        LOOKED_AT);
      const last = new Map<string, number>();
      keys.forEach((key) => {
        const id = (store.get(key) as CorrelationRow).id;
        if (!last.has(id) && last.size < IDS_AT) {
          last.set(id, this.lastAt(id));
        }
      });
      const seen = keys.length
        ? (store.get(keys[keys.length - 1]) as CorrelationRow).at : 0;
      const quietest = Array.from(last.keys()).sort(function (a, b): number {
        return Number(last.get(a)) - Number(last.get(b));
      });
      const dropAll = (ids: string[]): void => ids.forEach((id) => {
        if (store.size() > least) {
          this.drop(id);
        }
      });
      // A session that nothing newer than these rows was recorded under.
      dropAll(quietest.filter(function (id): boolean {
        return Number(last.get(id)) <= seen;
      }));
      keys.forEach(function (key): void {
        const row = store.get(key);
        if (row && row.event && store.size() > least) {
          store.remove(key);
        }
      });
      dropAll(quietest);
    }
    log.debug("Leaving AgentCorrelation.makeRoom().");
  }

  /**
   * When something was last recorded under one id. It has at most
   * `EVENT_CAP` events.
   *
   * @param id - the correlation id
   * @returns the instant
   */
  private lastAt(id: string): number {
    log.debug("Entering AgentCorrelation.lastAt().");
    const { store } = this.deps;
    const at = [id].concat(store.keys('of:' + id)).reduce(
      function (most, key): number {
        return Math.max(most, (store.get(key) || { at: 0 }).at);
      }, 0);
    log.debug("Leaving AgentCorrelation.lastAt().");
    return at;
  }

  /**
   * When something was last recorded under each id.
   *
   * @returns the instants by id
   */
  private lastOf(): Map<string, number> {
    log.debug("Entering AgentCorrelation.lastOf().");
    const last = new Map<string, number>();
    this.deps.store.all().forEach(function (row): void {
      last.set(row.id, Math.max(row.at, last.get(row.id) || 0));
    });
    log.debug("Leaving AgentCorrelation.lastOf().");
    return last;
  }

  /**
   * Deletes an id's facts and every event under it.
   *
   * @param id - the correlation id
   */
  private drop(id: string): void {
    log.debug("Entering AgentCorrelation.drop().");
    const { store } = this.deps;
    store.keys('of:' + id).forEach(function (key): void {
      store.remove(key);
    });
    store.remove(id);
    log.debug("Leaving AgentCorrelation.drop().");
  }

  /**
   * The events under an id, one of each kind and ref, oldest first.
   *
   * @param id - the correlation id
   * @returns the events
   */
  private eventsOf(id: string): CorrelationEvent[] {
    log.debug("Entering AgentCorrelation.eventsOf().");
    const { store } = this.deps;
    const found: CorrelationEvent[] = [];
    store.keys('of:' + id).forEach(function (key): void {
      const row = store.get(key);
      if (row && row.event) {
        found.push({ at: row.at, kind: row.event.kind, ref: row.event.ref });
      }
    });
    log.debug("Leaving AgentCorrelation.eventsOf(). " + found.length);
    return newest(found);
  }

  /**
   * Stores the facts of `id`. Its events are rows of their own.
   *
   * @param id - the correlation id
   * @param facts - the redacted copy
   */
  private keep(id: string, facts: Record<string, unknown>): void {
    log.debug("Entering AgentCorrelation.keep().");
    const { store } = this.deps;
    if (!store.get(id)) {
      this.makeRoom();
    }
    store.put(id, { id: id, at: this.deps.now(), facts: facts });
    log.debug("Leaving AgentCorrelation.keep().");
  }

  /**
   * Adds one event under an id, as a row no other request writes. One of
   * the same kind and ref is answered once, however often it is recorded.
   * It never throws: what it records has already happened.
   *
   * @param id - the correlation id
   * @param kind - one of the kinds this store keeps
   * @param ref - what it was: a `jti`, an approval's id, a level
   * @returns whether it is stored
   */
  append(id: unknown, kind: string, ref: unknown): boolean {
    log.debug("Entering AgentCorrelation.append(). " + kind);
    const { store } = this.deps;
    let stored = false;
    try {
      const key = this.trimmed(id);
      const text = this.trimmed(ref).slice(0, 256);
      if (key && text && EVENT_KINDS.indexOf(kind) >= 0) {
        const at = this.deps.now();
        const event = { kind: kind,
                        ref: JWT.test(text) && text.length >= 64
                          ? '[redacted]' : text };
        // The first of them is the oldest: one row is read, however often
        // the event was recorded before it settled.
        const known = kind !== 'signal' &&
          store.first(eventKey(key, event), 1).some(
            function (one): boolean {
              const row = store.get(one);
              return !!row && row.at + SETTLED_MS <= at;
            });
        if (!known) {
          this.makeRoom();
          store.put(String(stsCrypto.randomUuid()),
                    { id: key, at: at, event: event });
          this.trim(key);
        }
        stored = true;
      }
    } catch (e) {
      log.debug("Caught in AgentCorrelation.append(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentCorrelation.append(). " + stored);
    return stored;
  }

  /**
   * Links the session of a token to the one a token exchanged from it
   * runs in. It never throws.
   *
   * @param from - the presented token's session
   * @param onward - the issued token's session
   */
  follow(from: unknown, onward: unknown): void {
    log.debug("Entering AgentCorrelation.follow().");
    const first = this.trimmed(from);
    const next = this.trimmed(onward);
    if (first && next && first !== next) {
      this.append(first, 'onward', next);
      this.append(next, 'from', first);
    }
    log.debug("Leaving AgentCorrelation.follow().");
  }

  /**
   * The sessions a signal is about, which have not ended.
   *
   * @param event - the signal
   * @returns their ids
   */
  private about(event: Signalled): string[] {
    log.debug("Entering AgentCorrelation.about().");
    const { store, person } = this.deps;
    const host = this.trimmed(event.hostId).toLowerCase();
    const subject = this.trimmed(event.subject);
    if (!host) {
      const agent = this.trimmed(event.agent) || subject;
      const open = agent && !this.trimmed(event.session)
        ? this.deps.openSessions(agent) : [];
      log.debug("Leaving AgentCorrelation.about(). " + open.length);
      return open;
    }
    const named = new Map<string, string>();
    const nameOf = function (name: string): string {
      log.debug("Entering nameOf().");
      if (!named.has(name)) {
        named.set(name, (person(name) || name).toLowerCase()
          .replace(/\s*,\s*/g, ','));
      }
      log.debug("Leaving nameOf().");
      return named.get(name) as string;
    };
    const whom = nameOf(subject);
    const going = new Set<string>();
    store.keys('host:' + host).forEach(function (key): void {
      const row = store.get(key);
      if (row && !store.keys('ended:' + row.id).length) {
        going.add(row.id);
      }
    });
    const out = Array.from(going).filter(function (id): boolean {
      const row = store.get(id);
      return !!row && nameOf(String((row.facts || {}).person || '')) === whom;
    });
    log.debug("Leaving AgentCorrelation.about(). At a host: " + out.length);
    return out;
  }

  /**
   * Writes a signal into the sessions it is about. It never throws: the
   * act it tells of is stored.
   *
   * @param event - the signal
   */
  signalled(event: Signalled): void {
    log.debug("Entering AgentCorrelation.signalled().");
    try {
      const ref = [this.trimmed(event.type),
        this.trimmed(event.holdId) || this.trimmed(event.subject)].join(' ');
      this.about(event).slice(-SIGNAL_CAP).forEach((id): void => {
        this.append(id, 'signal', ref);
      });
    } catch (e) {
      log.debug("Caught in AgentCorrelation.signalled(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentCorrelation.signalled().");
  }

  /**
   * Every session of the run one session belongs to, the first one first:
   * back to where the run began, then each session opened from it.
   *
   * @param id - any session of the run
   * @returns the rows, at most `TRAIL_CAP`; none when the id is unknown
   */
  trail(id: unknown): Retrieved[] {
    log.debug("Entering AgentCorrelation.trail().");
    const held = new Map<string, Retrieved>();
    const linked = function (row: Retrieved, kind: string): string[] {
      log.debug("Entering linked(). " + kind);
      log.debug("Leaving linked().");
      return row.events.filter(function (one): boolean {
        return one.kind === kind;
      }).map(function (one): string {
        return one.ref;
      });
    };
    const walk = (ids: string[], kind: string): Retrieved[] => {
      log.debug("Entering walk(). " + kind);
      const seen = new Set<string>();
      const out: Retrieved[] = [];
      const queue = ids.slice();
      while (queue.length && out.length < TRAIL_CAP) {
        const next = queue.shift() as string;
        const row = seen.has(next) ? null
          : held.get(next) || this.retrieve(next);
        seen.add(next);
        if (row && row.ok === true) {
          held.set(next, row);
          out.push(row);
          queue.push(...linked(row, kind));
        }
      }
      log.debug("Leaving walk(). " + out.length);
      return out;
    };
    const back = walk([this.trimmed(id)], 'from');
    const known = new Set(back.map(function (one): string {
      return one.id;
    }));
    const first = back.filter(function (one): boolean {
      return !linked(one, 'from').some(function (ref): boolean {
        return known.has(ref);
      });
    });
    const out = walk((first.length ? first : back).map(
      function (one): string {
        return one.id;
      }), 'onward');
    log.debug("Leaving AgentCorrelation.trail(). " + out.length);
    return out;
  }

  /**
   * Deletes a session's oldest events past `EVENT_CAP`, and a link last.
   *
   * @param id - the correlation id
   */
  private trim(id: string): void {
    log.debug("Entering AgentCorrelation.trim().");
    const { store } = this.deps;
    const over = store.count('of:' + id) - EVENT_CAP;
    if (over > 0) {
      // So many of the oldest that, with the newest links among them kept,
      // enough are left to go. No more of the session is read.
      const oldest = store.first('of:' + id, over + TRAIL_CAP);
      const links = new Set(oldest.filter(function (key): boolean {
        const row = store.get(key);
        return !!row && !!row.event && LINKS.indexOf(row.event.kind) >= 0;
      }).slice(-TRAIL_CAP));
      oldest.filter(function (key): boolean {
        return !links.has(key);
      }).slice(0, over).forEach(function (key): void {
        store.remove(key);
      });
    }
    log.debug("Leaving AgentCorrelation.trim().");
  }

  /**
   * Deletes what is past its retention, for the scheduler.
   *
   * @returns how many ids were deleted
   */
  sweep(): { removed: number } {
    log.debug("Entering AgentCorrelation.sweep().");
    const before = this.deps.now() - RETAIN_MS;
    let removed = 0;
    this.lastOf().forEach((at, id) => {
      if (at <= before) {
        this.drop(id);
        removed += 1;
      }
    });
    log.debug("Leaving AgentCorrelation.sweep(). " + removed);
    return { removed: removed };
  }

  /**
   * A copied record, or an empty one when the copy is not an object.
   * Retrieve never hands back the stored object.
   *
   * @param value - the copy
   * @returns the record
   */
  private asRecord(value: unknown): Record<string, unknown> {
    log.debug("Entering AgentCorrelation.asRecord().");
    let out: Record<string, unknown> =
      Object.create(null) as Record<string, unknown>;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out = value as Record<string, unknown>;
    }
    log.debug("Leaving AgentCorrelation.asRecord().");
    return out;
  }

  /**
   * Stores the caller's facts under one correlation id.
   *
   * The answer is the id. It does not echo a token, a scope or an
   * authority flag. A missing or blank id is refused, and so is an
   * id that could not be stored.
   *
   * @param input - `correlationId` and any known facts
   * @returns `{ ok: true, id }`, or a refusal
   */
  record(input: unknown): Ack | Refused {
    log.debug("Entering AgentCorrelation.record().");
    try {
      const id = this.idOf(input);
      if (!id) {
        const refused = this.refusal();
        log.debug("Leaving AgentCorrelation.record().");
        return refused;
      }
      const facts = this.factsOf(input, id);
      this.keep(id, facts);
      const ack: Ack = { ok: true, id: id };
      log.debug("Leaving AgentCorrelation.record().");
      return ack;
    } catch (e) {
      // A value that cannot be copied is not stored. The caller gets
      // the same refusal as a missing id. The error is logged so the
      // failure is not discarded.
      log.debug("Caught in AgentCorrelation.record(): " +
        ((e && e.message) || e));
      const refused = this.refusal();
      log.debug("Leaving AgentCorrelation.record().");
      return refused;
    }
  }

  /**
   * The redacted facts stored for `id`, as a new copy.
   *
   * The id is returned as stored, odd characters included. A missing,
   * blank or unknown id is the same refusal as record.
   *
   * @param id - the correlation id
   * @returns `{ ok: true, id, record }`, or a refusal
   */
  retrieve(id: unknown): Retrieved | Refused {
    log.debug("Entering AgentCorrelation.retrieve().");
    try {
      const key = this.trimmed(id);
      const stored = key ? this.deps.store.get(key) : null;
      const events = key ? this.eventsOf(key) : [];
      if (!stored && !events.length) {
        const refused = this.refusal();
        log.debug("Leaving AgentCorrelation.retrieve().");
        return refused;
      }
      const seen = new WeakSet<object>();
      const copied = this.copyValue(stored ? stored.facts : {}, key, seen);
      const record = this.asRecord(copied);
      const out: Retrieved = { ok: true, id: key, record: record,
        events: events.map(function (one) {
          return { at: new Date(one.at).toISOString(), kind: one.kind,
                   ref: one.ref };
        }) };
      log.debug("Leaving AgentCorrelation.retrieve().");
      return out;
    } catch (e) {
      // A copy that fails is not answered as an empty record. The
      // caller gets the same refusal, and the error is logged.
      log.debug("Caught in AgentCorrelation.retrieve(): " +
        ((e && e.message) || e));
      const refused = this.refusal();
      log.debug("Leaving AgentCorrelation.retrieve().");
      return refused;
    }
  }
}

const agentCorrelation = new AgentCorrelation();

export = agentCorrelation;
