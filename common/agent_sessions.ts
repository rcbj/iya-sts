// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_sessions.ts
//
// ---------------------------------------------------------------------------
// AGENT EXECUTION SESSIONS (#3028, section 8).
//
// A delegation says what an agent may do. An execution session is one
// time that agent is doing it. Terminating the session does not end
// the delegation, and it does not end another session that names the
// same delegation. This module stores that record. It does not issue a
// token, and it does not ask the delegation register whether the id is
// live: the caller passes `delegationId` and the id is what is stored.
// A missing live delegation is that other check. It is not raised here.
//
// THE STORE IS THE INSTANCE, AND EACH REALM HAS ITS OWN ROWS. `byRealm`
// is the field. A bucket is created on the first successful open in
// that realm and nowhere else, so a list or a refusal does not grow
// the map. An empty realm id is its own bucket. It is not rewritten to
// `default`, because that would let two realms share a session. A
// second instance does not see the first's sessions, and nothing at
// module scope is a map.
//
// THE RECORD IS THIS PROCESS'S. It is not a directory entry and it is
// not written through the persistence store by this slice, so a request
// worker does not see another process's sessions.
//
// THE LIVE CAP IS 10000 ROWS IN THAT REALM'S `rows`, LIVE AND ENDED
// TOGETHER. An ended row stays readable, and it does not block a new
// session: when `rows` is full, opening another deletes the oldest
// ended row. When every row is still live, the oldest live row is
// marked ended and only then removed, and that record is kept on
// `expired`. `expired` holds 1000 rows; the oldest is dropped. A full
// store never refuses the next open. Ending every live session leaves
// room for another. Another realm's rows do not count toward this cap.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');

const NAME_AGENT = 'Name the agent.';

const NAME_DELEGATION = 'Name the delegation.';

const NAME_AUDIENCE = 'Name the audience.';

const NAME_SESSION = 'Name the session.';

const NO_SESSION = 'No such session.';

const NOT_LIVE = 'That session is not live.';

interface SessionLog {
  debug(message: string): void;
  warn(message: string): void;
}

interface SessionCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface SessionDeps {
  log: SessionLog;
  errorCodes: SessionCodes;
  realmId(): string;
}

interface SessionRow {
  id: string;
  agentId: string;
  delegationId: string;
  audience: string;
  live: boolean;
}

interface Hold {
  rows: Map<string, SessionRow>;
  expired: SessionRow[];
  expiredById: Map<string, SessionRow>;
}

interface OpenBody {
  agentId?: unknown;
  delegationId?: unknown;
  audience?: unknown;
}

interface SessionOk {
  ok: true;
  session: SessionRow;
}

interface ListOk {
  ok: true;
  sessions: SessionRow[];
}

interface Refused {
  ok: false;
  errors: string[];
}

/**
 * The execution sessions of one process (#3028).
 *
 * Each realm's rows are a field of this instance. Opening a session
 * does not issue a token and does not read the delegation register.
 */
class AgentSessions {
  /** How many rows one realm's `rows` holds, live and ended together. */
  static readonly LIVE_CAP = 10000;

  /** How many forcibly ended live rows one realm's `expired` keeps. */
  static readonly EXPIRED_CAP = 1000;

  private readonly byRealm = new Map<string, Hold>();

  private readonly deps: SessionDeps;

  /**
   * Builds a store. Each instance has its own rows.
   *
   * @param deps - the logger, the error-code table and the realm id;
   *   omitted uses this module's own
   */
  constructor(deps?: SessionDeps) {
    const resolved = deps || AgentSessions.defaultDeps();
    this.deps = resolved;
    resolved.log.debug("Entering AgentSessions.constructor().");
    resolved.log.debug("Leaving AgentSessions.constructor().");
  }

  /**
   * The logger, the error-code table and the ambient realm.
   *
   * The realm module is required when a session is touched, not while
   * this module is loading: the singleton is built at load, and a
   * require of realms from here at load would run that module before
   * this one had finished.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): SessionDeps {
    helpers.log.debug("Entering AgentSessions.defaultDeps().");
    helpers.log.debug("Leaving AgentSessions.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      realmId: function (): string {
        helpers.log.debug("Entering AgentSessions.realmId().");
        const realms = require('./realms');
        const id = String(realms.currentId());
        helpers.log.debug("Leaving AgentSessions.realmId().");
        return id;
      }
    };
  }

  /**
   * The ambient realm's id, including an empty one. An empty id is not
   * replaced with `default`.
   *
   * @returns the realm id
   */
  private realmKey(): string {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.realmKey().");
    const id = String(this.deps.realmId());
    log.debug("Leaving AgentSessions.realmKey().");
    return id;
  }

  /**
   * The realm's bucket, or null when this realm has never opened a
   * session. A miss does not create one.
   *
   * @returns the bucket, or null
   */
  private held(): Hold | null {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.held().");
    const hold = this.byRealm.get(this.realmKey()) || null;
    log.debug("Leaving AgentSessions.held().");
    return hold;
  }

  /**
   * The realm's bucket, creating it on the first successful open.
   *
   * @returns the bucket
   */
  private ensure(): Hold {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.ensure().");
    const key = this.realmKey();
    let hold = this.byRealm.get(key);
    if (!hold) {
      hold = {
        rows: new Map<string, SessionRow>(),
        expired: [],
        expiredById: new Map<string, SessionRow>()
      };
      this.byRealm.set(key, hold);
    }
    log.debug("Leaving AgentSessions.ensure().");
    return hold;
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentSessions.text().");
    return out;
  }

  /**
   * A refusal. The code is marked on the result and is not a field a
   * client can read back by enumerating it.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refused {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentSessions.refuse(). " + code);
    const out: Refused = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'agent sessions: ' + sentence);
    log.debug("Leaving AgentSessions.refuse().");
    return out;
  }

  /**
   * A copy, so a caller cannot end a session by writing the object
   * this store returned.
   *
   * @param row - the stored row
   * @returns the same fields
   */
  private copy(row: SessionRow): SessionRow {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.copy().");
    const out = {
      id: row.id,
      agentId: row.agentId,
      delegationId: row.delegationId,
      audience: row.audience,
      live: row.live
    };
    log.debug("Leaving AgentSessions.copy().");
    return out;
  }

  /**
   * The id of the oldest row whose liveness is `wantLive`, or empty.
   * Map order is insertion order, which is age.
   *
   * @param hold - the realm's bucket
   * @param wantLive - true for the oldest live row
   * @returns the id, or ''
   */
  private oldest(hold: Hold, wantLive: boolean): string {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.oldest().");
    let found = '';
    for (const row of hold.rows.values()) {
      if (row.live === wantLive) {
        found = row.id;
        break;
      }
    }
    log.debug("Leaving AgentSessions.oldest().");
    return found;
  }

  /**
   * Keeps a live row that had to be ended to free a slot. The list
   * drops its oldest row past the cap.
   *
   * @param hold - the realm's bucket
   * @param row - the row, already marked ended
   */
  private retainExpired(hold: Hold, row: SessionRow): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.retainExpired().");
    hold.expired.push(row);
    hold.expiredById.set(row.id, row);
    while (hold.expired.length > AgentSessions.EXPIRED_CAP) {
      const dropped = hold.expired.shift();
      if (dropped) {
        hold.expiredById.delete(dropped.id);
      }
    }
    log.debug("Leaving AgentSessions.retainExpired().");
  }

  /**
   * Frees one slot when this realm's `rows` is at the live cap.
   *
   * An ended row is deleted. It is not kept on `expired`: that list is
   * only for a row that was still live. When none are ended, the
   * oldest live row is marked ended and only then removed.
   *
   * @param hold - the realm's bucket
   */
  private makeRoom(hold: Hold): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.makeRoom().");
    if (hold.rows.size < AgentSessions.LIVE_CAP) {
      log.debug("Leaving AgentSessions.makeRoom(). Below the cap.");
      return;
    }
    const ended = this.oldest(hold, false);
    if (ended) {
      hold.rows.delete(ended);
      log.debug("Leaving AgentSessions.makeRoom(). Evicted ended.");
      return;
    }
    const live = this.oldest(hold, true);
    if (!live) {
      log.debug("Leaving AgentSessions.makeRoom(). Empty.");
      return;
    }
    const row = hold.rows.get(live);
    if (!row) {
      log.debug("Leaving AgentSessions.makeRoom(). Missing.");
      return;
    }
    row.live = false;
    hold.rows.delete(live);
    this.retainExpired(hold, row);
    log.debug("Leaving AgentSessions.makeRoom(). Retained.");
  }

  /**
   * The row for an id, in this realm's `rows` or on its expired list.
   *
   * @param hold - the realm's bucket, or null when it has none
   * @param id - the session id
   * @returns the row, or null
   */
  private find(hold: Hold | null, id: string): SessionRow | null {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.find().");
    let row: SessionRow | null = null;
    if (hold) {
      row = hold.rows.get(id) || hold.expiredById.get(id) || null;
    }
    log.debug("Leaving AgentSessions.find().");
    return row;
  }

  /**
   * Opens one live session in the ambient realm. A missing agent,
   * delegation or audience stores nothing and creates no bucket.
   *
   * @param input - `agentId`, `delegationId` and `audience`
   * @returns the session, or a refusal
   */
  open(input: unknown): SessionOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.open().");
    let body: OpenBody = {};
    if (input && typeof input === 'object') {
      body = input as OpenBody;
    }
    const agentId = this.text(body.agentId);
    if (!agentId) {
      const refused = this.refuse('STS-AGENT-0090', NAME_AGENT);
      log.debug("Leaving AgentSessions.open(). No agent.");
      return refused;
    }
    const delegationId = this.text(body.delegationId);
    if (!delegationId) {
      const refused = this.refuse('STS-AGENT-0090', NAME_DELEGATION);
      log.debug("Leaving AgentSessions.open(). No delegation.");
      return refused;
    }
    const audience = this.text(body.audience);
    if (!audience) {
      const refused = this.refuse('STS-AGENT-0090', NAME_AUDIENCE);
      log.debug("Leaving AgentSessions.open(). No audience.");
      return refused;
    }
    const hold = this.ensure();
    this.makeRoom(hold);
    const row: SessionRow = {
      id: String(stsCrypto.randomUuid()),
      agentId: agentId,
      delegationId: delegationId,
      audience: audience,
      live: true
    };
    hold.rows.set(row.id, row);
    const out = { ok: true as const, session: this.copy(row) };
    log.debug("Leaving AgentSessions.open().");
    return out;
  }

  /**
   * Ends that session and no other, in the ambient realm only. An
   * ended session stays in `rows` until a later open needs the slot.
   * A session another realm holds is not this one.
   *
   * @param id - the session id
   * @returns the ended session, or a refusal
   */
  terminate(id: unknown): SessionOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.terminate().");
    const key = this.text(id);
    if (!key) {
      const refused = this.refuse('STS-AGENT-0090', NAME_SESSION);
      log.debug("Leaving AgentSessions.terminate(). No id.");
      return refused;
    }
    const hold = this.held();
    const row = this.find(hold, key);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0091', NO_SESSION);
      log.debug("Leaving AgentSessions.terminate(). Missing.");
      return refused;
    }
    if (!row.live) {
      const refused = this.refuse('STS-AGENT-0092', NOT_LIVE);
      log.debug("Leaving AgentSessions.terminate(). Not live.");
      return refused;
    }
    row.live = false;
    const out = { ok: true as const, session: this.copy(row) };
    log.debug("Leaving AgentSessions.terminate().");
    return out;
  }

  /**
   * Every retained session in the ambient realm, oldest first. Ended
   * rows are included. A row dropped from `expired` is not. Another
   * realm's sessions are not.
   *
   * @returns `{ ok: true, sessions }`
   */
  list(): ListOk {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.list().");
    const sessions: SessionRow[] = [];
    const hold = this.held();
    if (hold) {
      const self = this;
      hold.expired.forEach(function (row: SessionRow): void {
        sessions.push(self.copy(row));
      });
      hold.rows.forEach(function (row: SessionRow): void {
        sessions.push(self.copy(row));
      });
    }
    const out = { ok: true as const, sessions: sessions };
    log.debug("Leaving AgentSessions.list(). " + sessions.length);
    return out;
  }

  /**
   * One retained session in the ambient realm. An unknown id, including
   * one that belongs to another realm, is a refusal, not a live row.
   *
   * @param id - the session id
   * @returns the session, or a refusal
   */
  get(id: unknown): SessionOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.get().");
    const key = this.text(id);
    if (!key) {
      const refused = this.refuse('STS-AGENT-0090', NAME_SESSION);
      log.debug("Leaving AgentSessions.get(). No id.");
      return refused;
    }
    const row = this.find(this.held(), key);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0091', NO_SESSION);
      log.debug("Leaving AgentSessions.get(). Missing.");
      return refused;
    }
    const out = { ok: true as const, session: this.copy(row) };
    log.debug("Leaving AgentSessions.get().");
    return out;
  }
}

const agentSessions = new AgentSessions(AgentSessions.defaultDeps());

export = agentSessions;
