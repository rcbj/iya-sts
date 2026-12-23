// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_correlation.ts
//
// ---------------------------------------------------------------------------
// ONE CORRELATION ID (#3028, section 11).
//
// The store is not the audit log. It does not read the audit log and
// it does not write one. A row is the facts a caller handed in under
// one id, so an auditor can ask for the person, the agent, the
// workload, the sponsor, the chain, the policy revision, the
// approval, the issuances, the tool call and the signals. It does not
// decide, it does not issue a token, and it registers no route.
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
// The cap drops the oldest. The singleton keeps one thousand distinct
// ids. The constructor argument `max` is the retention cap for a
// second instance (a test passes a small one). Re-recording an id
// replaces that row and does not evict a different id. A fact the
// replacement omits is gone, so a secret cannot linger in a field the
// caller no longer sends. A second instance does not see the first
// instance's rows.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('./error_codes');

const log = bunyan.createLogger({
  name: 'sts-agent-correlation',
  level: process.env.LOG_LEVEL || 'info'
});

/** Rows kept when the caller does not pass a retention cap. */
const DEFAULT_CAP = 1000;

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
}

/**
 * Caller-supplied facts under one correlation id (#3028).
 *
 * The instance this module exports is the one a caller uses. A second
 * instance has a store of its own. Nothing here reads the audit log,
 * and a credential confers no authority.
 */
class AgentCorrelation {
  /** How many distinct ids this instance keeps. The retention cap. */
  private readonly max: number;

  /** Insertion order is age. The first key is the oldest. */
  private readonly rows: Map<string, Record<string, unknown>>;

  /**
   * Builds a store. `max` is the retention cap: how many distinct
   * correlation ids this instance keeps. Omitted, or not a positive
   * integer, the cap is one thousand. A test passes a small cap so
   * it can show that the oldest id is the one that goes.
   *
   * @param max - the retention cap
   */
  constructor(max?: number) {
    log.debug("Entering AgentCorrelation.constructor().");
    let cap = DEFAULT_CAP;
    if (typeof max === 'number' &&
        Number.isInteger(max) && max >= 1) {
      cap = max;
    }
    this.max = cap;
    this.rows = new Map();
    log.debug("Leaving AgentCorrelation.constructor().");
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
   * Drops the oldest id. The cap is counted in distinct ids, and the
   * oldest is the one inserted first.
   */
  private dropOldest(): void {
    log.debug("Entering AgentCorrelation.dropOldest().");
    const oldest = this.rows.keys().next();
    if (!oldest.done) {
      this.rows.delete(oldest.value);
    }
    log.debug("Leaving AgentCorrelation.dropOldest().");
  }

  /**
   * Stores a replacement for `id`. An id that is already here is
   * updated in place, so it does not become the youngest and it does
   * not push a different id out. A new id past the cap drops the
   * oldest first.
   *
   * @param id - the correlation id
   * @param facts - the redacted copy
   */
  private keep(id: string, facts: Record<string, unknown>): void {
    log.debug("Entering AgentCorrelation.keep().");
    if (this.rows.has(id)) {
      this.rows.set(id, facts);
    } else {
      if (this.rows.size >= this.max) {
        this.dropOldest();
      }
      this.rows.set(id, facts);
    }
    log.debug("Leaving AgentCorrelation.keep().");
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
      const stored = key ? this.rows.get(key) : undefined;
      if (!key || !stored) {
        const refused = this.refusal();
        log.debug("Leaving AgentCorrelation.retrieve().");
        return refused;
      }
      const seen = new WeakSet<object>();
      const copied = this.copyValue(stored, key, seen);
      const record = this.asRecord(copied);
      const out: Retrieved = { ok: true, id: key, record: record };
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
