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
// time that agent is doing it, at one audience. Ending the session does
// not end the delegation, and it does not end another session that names
// the same delegation.
//
// A SESSION NEEDS A LIVE DELEGATION THAT NAMES ITS AGENT, and an agent
// that is active or restricted. `open()` reads both, and the audience has
// to be one the delegation names.
//
// THE READ IS THE CHECK. Every answer about a session is worked out when
// it is asked: the row is not ended, its time has not passed, its
// delegation is live and has not been suspended since the session opened,
// and its agent may still be issued to. So a revoked delegation or a
// suspended agent ends its sessions in every process at the next read,
// with nothing to call and nothing to miss. A delegation or an agent that
// is resumed brings no session back: `mark` is the last suspension of each
// link of the chain when the session opened, and a different one now means
// the chain was suspended in between.
//
// WHAT IS SEEN DEAD IS WRITTEN AS ENDED, when the reason is certain. A
// delegation that cannot be found is not certain: another node's session
// can arrive here before its delegation does. That answer is "not live",
// and the row is left alone.
//
// THE ROWS ARE EVERY PROCESS'S (`agent_store.ts`). An ended row is kept
// for `RETAIN_MS` and never counts as live. A delegation holds
// `LIVE_CAP` live sessions, and one more ends that delegation's oldest: a
// realm-wide cap would let one agent end another's.
//
// `resolve()` IS THE ONE WAY A TOKEN GETS ITS SESSION, in RFC 8693, GNAP
// and WS-Trust alike: the session the request names, else the one its
// subject token was first used in, else the newest live one, else a new
// one. Requests answered at the same moment by several processes, when the
// agent has none, may each open one. Each is a session like any other.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import AgentStore = require('./agent_store');
import writeScope = require('../persistence/write_scope');
import RevokingWrites = require('./revoking_writes');

const NAME_AGENT = 'Name the agent.';

const NAME_DELEGATION = 'Name the delegation.';

const NAME_AUDIENCE = 'Name the audience.';

const NAME_SESSION = 'Name the session.';

const NO_SESSION = 'No such session.';

const NOT_LIVE = 'That session is not live.';

const NO_DELEGATION = 'A session needs a live delegation.';

const OTHER_AGENT = 'That delegation does not name that agent.';

const OTHER_AUDIENCE = 'That delegation does not name that audience.';

const AGENT_STOPPED = 'That agent is not active.';

const OTHER_SESSION = 'That session is not for this agent, delegation ' +
  'and audience.';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DAY_MS = 24 * 60 * 60 * 1000;

/** How long an ended session is kept. */
const RETAIN_MS = 30 * DAY_MS;

/** The longest a session lasts, whatever its delegation says. */
const LIFETIME_MS = 90 * DAY_MS;

/** The most links of a chain that are read. The register's own bound. */
const CHAIN_MAX = 64;

/** Lifecycles that end a session for good. A pending agent has none. */
const STOPPED = ['suspended', 'quarantined', 'expired', 'revoked',
  'terminated'];

type Json = any;

interface SessionLog {
  debug(message: string): void;
  warn(message: string): void;
}

interface SessionCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

/** One session as stored. `endedAt` is 0 while nobody has ended it. */
interface SessionRow {
  id: string;
  agentId: string;
  delegationId: string;
  audience: string;
  openedAt: number;
  expiresAt: number;
  mark: string;
  // Whether it was opened with nobody present. A session of that kind is
  // never joined by a request with somebody there, nor the other way round.
  unattended?: boolean;
  // The session of the token this one began with, another agent's, or ''.
  from?: string;
  // The workload credential the agent presented in this session, verified,
  // and the instant it runs out.
  workload?: string;
  workloadUntil?: number;
  endedAt: number;
  endReason: string;
}

/** One session as answered. The instants are ISO 8601, or empty. */
interface SessionView {
  id: string;
  agentId: string;
  delegationId: string;
  audience: string;
  live: boolean;
  openedAt: string;
  expiresAt: string;
  endedAt: string;
  endReason: string;
  from: string;
  workload: string;
  workloadExpiresAt: string;
}

/** A workload credential an agent presented, as a door verified it. */
interface Workload {
  spiffeId: string;
  expiresAt: number;
}

interface SessionDeps {
  log: SessionLog;
  errorCodes: SessionCodes;
  store: AgentStore<SessionRow>;
  now(): number;
  delegations(): Json;
  agents(): Json;
  correlation(): Json;
  audit(): Json;
  signals(): Json;
}

interface OpenBody {
  agentId?: unknown;
  delegationId?: unknown;
  audience?: unknown;
  unattended?: unknown;
  from?: unknown;
}

interface SessionOk {
  ok: true;
  session: SessionView;
}

interface ListOk {
  ok: true;
  sessions: SessionView[];
}

interface ForAgentOk {
  ok: true;
  authority: false;
  sessions: SessionView[];
}

interface Refused {
  ok: false;
  errors: string[];
}

/** Why a session is not live, and whether that can be written down. */
interface Dead {
  reason: string;
  certain: boolean;
}

/** What is known of a delegation's chain now. */
interface Chain {
  known: boolean;
  dead: string;
  mark: string;
  ids: string[];
  root: string;
}

const SESSION_ROWS = {
  persist: 'agents.sessions',
  // The key is a random UUID, so a deleted row is never written again.
  tombstone: true,
  indexBy: function (row: SessionRow): string[] {
    const keys = ['agent:' + row.agentId];
    if (row.endedAt) {
      keys.push('ended', AgentStore.hourOf(row.endedAt));
    } else {
      keys.push('open:' + row.delegationId,
        'open:' + row.agentId + '\n' + row.delegationId + '\n' +
        row.audience);
    }
    return keys;
  },
  // Ending is one way. Two endings become the earlier one. Of two workloads
  // presented, the one that lasts longer stays, whichever ending does.
  mergeRow: function (mine: SessionRow, theirs: SessionRow): SessionRow {
    helpers.log.debug("Entering mergeSession().");
    const mineFirst = mine.endedAt !== theirs.endedAt
      ? (!theirs.endedAt || (!!mine.endedAt && mine.endedAt < theirs.endedAt))
      : mine.endReason >= theirs.endReason;
    const kept = mineFirst ? mine : theirs;
    const other = mineFirst ? theirs : mine;
    const out = (other.workloadUntil || 0) > (kept.workloadUntil || 0)
      ? Object.assign({}, kept, { workload: other.workload,
                                  workloadUntil: other.workloadUntil })
      : kept;
    helpers.log.debug("Leaving mergeSession().");
    return out;
  },
  expiresAt: function (row: SessionRow): number {
    return (row.endedAt || row.expiresAt) + RETAIN_MS;
  }
};

const sharedSessions = AgentStore.shared<SessionRow>(SESSION_ROWS);

/**
 * The execution sessions of a realm's agents (#3028).
 *
 * Every instance reads the rows all processes share, unless a test
 * gives it a store of its own.
 */
class AgentSessions {
  /** How many live sessions one delegation has at a time. */
  static readonly LIVE_CAP = 100;

  /** How many ended sessions a realm keeps, inside `RETAIN_MS`. */
  static readonly ENDED_CAP = 10000;

  /** How long an ended session is kept. */
  static readonly RETAIN_MS = RETAIN_MS;

  /** The longest a session lasts. */
  static readonly LIFETIME_MS = LIFETIME_MS;

  /** The store's options, for a test that merges two rows. */
  static readonly SESSION_ROWS = SESSION_ROWS;

  private readonly deps: SessionDeps;

  /**
   * @param deps - replaces any of this module's own: the logger, the
   *   error codes, the store, the clock and the two registers
   */
  constructor(deps?: Partial<SessionDeps>) {
    this.deps = Object.assign(AgentSessions.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentSessions.constructor().");
    this.deps.log.debug("Leaving AgentSessions.constructor().");
  }

  /**
   * The shared rows, the clock and the two registers a session rests on.
   *
   * The registers are required when a session is touched: each of them
   * reaches this module, and a require at load would close that cycle.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): SessionDeps {
    helpers.log.debug("Entering AgentSessions.defaultDeps().");
    helpers.log.debug("Leaving AgentSessions.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      store: sharedSessions,
      now: function (): number {
        return Date.now();
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      agents: function (): Json {
        return require('./agents');
      },
      correlation: function (): Json {
        return require('./agent_correlation');
      },
      audit: function (): Json {
        return require('./audit');
      },
      signals: function (): Json {
        return require('../ssf/agent_signals');
      }
    };
  }

  /**
   * Sessions no other instance sees, for a test.
   *
   * @returns the store
   */
  static localStore(): AgentStore<SessionRow> {
    helpers.log.debug("Entering AgentSessions.localStore().");
    helpers.log.debug("Leaving AgentSessions.localStore().");
    return AgentStore.local<SessionRow>(SESSION_ROWS);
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
   * Whether the immediate parent RDN is exactly `ou=agents`.
   *
   * `ou=applications`, `ou=agentsmith` and a later `ou=agents` are
   * not that RDN. The directory is not asked.
   *
   * @param text - a stored or asked id
   * @returns true when the second RDN is `ou=agents`
   */
  private underAgents(text: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.underAgents().");
    let yes = false;
    if (text.indexOf('=') >= 0 && text.indexOf(',') >= 0) {
      const parts = text.split(',');
      if (parts.length >= 2) {
        const rdn = parts[1].trim().toLowerCase();
        const eq = rdn.indexOf('=');
        const key = eq < 0 ? '' : (rdn.slice(0, eq).trim() + '=' +
          rdn.slice(eq + 1).trim());
        yes = key === 'ou=agents';
      }
    }
    log.debug("Leaving AgentSessions.underAgents(). " + yes);
    return yes;
  }

  /**
   * The cn of a distinguished name, lower-cased, or empty.
   *
   * @param text - a distinguished name
   * @returns the cn, or ''
   */
  private agentCn(text: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.agentCn().");
    const match = /^cn=([^,]+)/i.exec(text);
    let cn = '';
    if (match) {
      cn = match[1].trim().toLowerCase();
    }
    log.debug("Leaving AgentSessions.agentCn().");
    return cn;
  }

  /**
   * The index key. A urn, a DN under `ou=agents` and the bare uuid
   * of that cn are one agent, which is the match a session opened
   * with the id already has. One leading `agent:` on that cn is the
   * same match. An empty id has no key.
   *
   * @param value - a stored or asked id
   * @returns the key, or ''
   */
  private agentKey(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.agentKey().");
    const text = this.text(value);
    let key = '';
    if (text) {
      const lower = text.toLowerCase();
      if (lower.indexOf('urn:uuid:') === 0) {
        key = lower.slice('urn:uuid:'.length).trim();
      } else if (this.underAgents(text)) {
        key = this.agentCn(text);
        if (!key) {
          key = lower;
        }
      } else {
        key = lower;
      }
      if (key.indexOf('agent:') === 0) {
        key = key.slice('agent:'.length);
      }
    }
    log.debug("Leaving AgentSessions.agentKey().");
    return key;
  }

  /**
   * Whether this text is an agent the index will look up.
   *
   * A client id, a bare username and `urn:sts:client:` are not. An
   * application is not. A bare uuid is the id a session stores, and
   * it is not resolved to `ou=agents`.
   *
   * @param value - the asked id
   * @returns true when `forAgent` may read the index
   */
  private agentQuery(value: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.agentQuery().");
    const text = this.text(value);
    let yes = false;
    if (text) {
      const lower = text.toLowerCase();
      const clientUrn = lower.indexOf('urn:sts:client:') === 0;
      if (!clientUrn && lower.indexOf('urn:uuid:') === 0) {
        yes = lower.slice('urn:uuid:'.length).trim() !== '';
      } else if (!clientUrn && this.underAgents(text)) {
        yes = true;
      } else if (!clientUrn && UUID.test(text)) {
        yes = true;
      }
    }
    log.debug("Leaving AgentSessions.agentQuery(). " + yes);
    return yes;
  }

  /**
   * What the delegation register says of one delegation now.
   *
   * `mark` is the instant of the last suspension of each link, from the
   * delegation to the root of its chain. `known` is false when a link
   * cannot be found, which is no reason to end a session for good.
   *
   * @param delegationId - the delegation
   * @returns the chain
   */
  private chainOf(delegationId: string): Chain {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.chainOf().");
    const delegations = this.deps.delegations();
    const marks: string[] = [];
    const ids: string[] = [];
    let root = '';
    let known = true;
    let dead = '';
    let id = delegationId;
    for (let hops = 0; id && known; hops += 1) {
      const held = hops < CHAIN_MAX ? delegations.read(id) : null;
      const row = held && held.ok === true ? held.relationship : null;
      known = !!row;
      if (row) {
        const suspended = (row.history || []).filter(function (one: Json) {
          return one.act === 'suspend';
        }).pop();
        marks.push(suspended ? String(suspended.at) : '');
        ids.push(id);
        root = String(row.delegator);
        if (!dead && row.status !== 'active') {
          dead = 'delegation-' + row.status;
        } else if (!dead &&
            Date.parse(row.expiresAt) <= this.deps.now()) {
          dead = 'delegation-expired';
        }
      }
      id = row && row.parent ? String(row.parent) : '';
    }
    log.debug("Leaving AgentSessions.chainOf(). " + (dead || known));
    return { known: known, dead: dead, mark: marks.join(' '), ids: ids,
             root: root };
  }

  /**
   * Why a stored session is not live now, or null when it is.
   *
   * @param row - a row nobody has ended
   * @returns the reason, or null
   */
  private deadNow(row: SessionRow): Dead | null {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.deadNow().");
    let out: Dead | null = null;
    if (!(row.expiresAt > this.deps.now())) {
      out = { reason: 'expired', certain: true };
    }
    try {
      const chain = out ? null : this.chainOf(row.delegationId);
      if (chain && chain.dead) {
        out = { reason: chain.dead, certain: true };
      } else if (chain && !chain.known) {
        out = { reason: 'delegation-unknown', certain: false };
      } else if (chain && chain.mark !== row.mark) {
        out = { reason: 'delegation-suspended', certain: true };
      }
      if (!out) {
        const held = this.deps.delegations().liveById(row.delegationId);
        const agents = this.deps.agents();
        const urn = 'urn:uuid:' + row.agentId;
        const lifecycle = String(agents.lifecycleOf(urn));
        if (STOPPED.indexOf(lifecycle) >= 0) {
          out = { reason: 'agent-' + lifecycle, certain: true };
        } else if (!held || held.ok !== true) {
          out = { reason: 'delegation-not-live', certain: false };
        } else if (agents.issuanceRefusal(urn, held.relationship)) {
          out = { reason: 'agent-not-active', certain: false };
        }
      }
    } catch (e) {
      // A register that cannot be read answers nothing about this
      // session, and a session nothing vouches for is not live.
      log.debug("Caught in AgentSessions.deadNow(): " +
        ((e && (e as Error).message) || e));
      out = { reason: 'unreadable', certain: false };
    }
    log.debug("Leaving AgentSessions.deadNow(). " +
      (out ? out.reason : 'Live.'));
    return out;
  }

  /**
   * One audit row for a session nobody asked an API about: one an issuance
   * opened, or one that died with what it rested on.
   *
   * @param action - the audit action
   * @param row - the session
   * @param summary - what happened
   */
  private audited(action: string, row: SessionRow, summary: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.audited(). " + action);
    try {
      this.deps.audit().audit({
        action: action, actor: 'urn:uuid:' + row.agentId, outcome: 'success',
        protocol: 'Agents', channel: 'internal', target: row.id,
        summary: summary,
        detail: { sessionId: row.id, agentId: row.agentId,
                  delegationId: row.delegationId, audience: row.audience,
                  agents: require('./agent_approvers')
                    .agents(row.delegationId).join(', ') }
      });
    } catch (e) {
      // The session is already stored. Losing the row changes nothing.
      log.debug("Caught in AgentSessions.audited(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentSessions.audited().");
  }

  /**
   * Records who and what a new session is, under its own id.
   *
   * @param row - the session
   * @param chain - its delegation's chain
   */
  private correlate(row: SessionRow, chain: Chain): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.correlate().");
    try {
      const urn = 'urn:uuid:' + row.agentId;
      const agent = this.deps.agents().list({ agent: row.agentId }).agent;
      this.deps.correlation().record({
        correlationId: row.id,
        agent: urn,
        person: chain.root,
        sponsor: String((agent && agent.sponsor) || ''),
        chain: chain.ids
      });
    } catch (e) {
      log.debug("Caught in AgentSessions.correlate(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentSessions.correlate().");
  }

  /**
   * Writes a session's ending. The row stays, for `RETAIN_MS`.
   *
   * @param id - the session id
   * @param reason - why it ended
   * @returns the row as it now is
   */
  private end(id: string, reason: string): SessionRow {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.end(). " + reason);
    const at = this.deps.now();
    let first = false;
    const row = store.change(id, function (one: SessionRow): void {
      first = !one.endedAt;
      one.endedAt = one.endedAt || at;
      one.endReason = one.endReason || reason;
    }) as SessionRow;
    this.deps.correlation().append(id, 'end', row.endReason);
    require('./agent_metrics').record('sessionsEnded', row.agentId, id);
    if (reason !== 'terminated') {
      this.audited('agent.session.terminated', row,
        'An execution session ended: ' + reason + '.');
    }
    if (first) {
      this.deps.signals().emit({ type: 'session-ended', subject: row.agentId,
        session: row.id });
    }
    RevokingWrites.note('an agent session ended');
    log.debug("Leaving AgentSessions.end().");
    return row;
  }

  /**
   * One stored row as it is answered: live only if everything it rests
   * on still is. A certain death is written down on the way.
   *
   * @param row - the stored row
   * @returns the session
   */
  private view(row: SessionRow): SessionView {
    const { log } = this.deps;
    log.debug("Entering AgentSessions.view().");
    const dead = row.endedAt ? null : this.deadNow(row);
    const now = dead && dead.certain ? this.end(row.id, dead.reason) : row;
    const iso = function (at: number): string {
      return at ? new Date(at).toISOString() : '';
    };
    const out: SessionView = {
      id: now.id,
      agentId: now.agentId,
      delegationId: now.delegationId,
      audience: now.audience,
      live: !now.endedAt && !dead,
      openedAt: iso(now.openedAt),
      expiresAt: iso(now.expiresAt),
      endedAt: iso(now.endedAt),
      endReason: now.endReason || (dead ? dead.reason : ''),
      from: now.from || '',
      workload: now.workload || '',
      workloadExpiresAt: iso(now.workloadUntil || 0)
    };
    log.debug("Leaving AgentSessions.view(). " + out.live);
    return out;
  }

  /**
   * The rows of some keys, oldest first. Filing order differs between
   * processes, so the order is the rows' own.
   *
   * @param keys - session ids
   * @returns the rows
   */
  private ordered(keys: string[]): SessionRow[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.ordered().");
    const rows: SessionRow[] = [];
    keys.forEach(function (key: string): void {
      const row = store.get(key);
      if (row) {
        rows.push(row);
      }
    });
    rows.sort(function (a: SessionRow, b: SessionRow): number {
      return a.openedAt - b.openedAt || (a.id < b.id ? -1 : 1);
    });
    log.debug("Leaving AgentSessions.ordered(). " + rows.length);
    return rows;
  }

  /**
   * Makes room in a realm that holds too many ended sessions: a batch of
   * the oldest goes. It runs at every opening and ending, so it reads a
   * count and never the ended ones. What is past its retention is the
   * job's (`sweep()`).
   *
   * @returns how many were deleted
   */
  private prune(): number {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.prune().");
    const now = this.deps.now();
    const drop = store.count('ended') > AgentSessions.ENDED_CAP
      ? store.oldest(now - RETAIN_MS - DAY_MS, now,
        AgentStore.batchOf(AgentSessions.ENDED_CAP)) : [];
    drop.forEach(function (key: string): void {
      store.remove(key);
    });
    log.debug("Leaving AgentSessions.prune(). " + drop.length);
    return drop.length;
  }

  /**
   * The housekeeping of one realm, for the scheduler: writes down every
   * session that has died unread, and deletes what is past its
   * retention. No answer depends on it.
   *
   * @returns how many were ended and how many deleted
   */
  sweep(): { ended: number, removed: number } {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.sweep().");
    const self = this;
    let ended = 0;
    store.all().forEach(function (row: SessionRow): void {
      if (!row.endedAt && self.view(row).endedAt) {
        ended += 1;
      }
    });
    const before = this.deps.now() - RETAIN_MS;
    const old = store.keys('ended').filter(function (key: string): boolean {
      return (store.get(key) as SessionRow).endedAt <= before;
    });
    old.forEach(function (key: string): void {
      store.remove(key);
    });
    const out = { ended: ended, removed: old.length + this.prune() };
    log.debug("Leaving AgentSessions.sweep().");
    return out;
  }

  /**
   * Opens one session in the ambient realm.
   *
   * @param input - `agentId`, `delegationId`, `audience`, and for an
   *   issuance `unattended` and `from`
   * @returns the session, or a refusal
   */
  open(input: unknown): SessionOk | Refused {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.open().");
    const body: OpenBody = input && typeof input === 'object' ?
      input as OpenBody : {};
    const agentId = this.agentKey(body.agentId);
    const delegationId = this.text(body.delegationId);
    const audience = this.text(body.audience);
    const missing = !agentId ? NAME_AGENT : !delegationId ? NAME_DELEGATION :
      !audience ? NAME_AUDIENCE : '';
    if (missing) {
      const refused = this.refuse('STS-AGENT-0090', missing);
      log.debug("Leaving AgentSessions.open(). Not named.");
      return refused;
    }
    const held = this.deps.delegations().liveById(delegationId);
    const relationship = held && held.ok === true ? held.relationship : null;
    if (!relationship) {
      const refused = this.refuse('STS-AGENT-0390', NO_DELEGATION);
      log.debug("Leaving AgentSessions.open(). No live delegation.");
      return refused;
    }
    if (this.agentKey(relationship.delegate) !== agentId) {
      const refused = this.refuse('STS-AGENT-0391', OTHER_AGENT);
      log.debug("Leaving AgentSessions.open(). Another agent's.");
      return refused;
    }
    if ((relationship.audiences || []).indexOf(audience) < 0) {
      const refused = this.refuse('STS-AGENT-0392', OTHER_AUDIENCE);
      log.debug("Leaving AgentSessions.open(). Another audience.");
      return refused;
    }
    if (this.deps.agents().issuanceRefusal('urn:uuid:' + agentId,
        relationship)) {
      const refused = this.refuse('STS-AGENT-0393', AGENT_STOPPED);
      log.debug("Leaving AgentSessions.open(). The agent is not active.");
      return refused;
    }
    this.prune();
    const live = this.ordered(store.keys('open:' + delegationId));
    for (let i = 0; i <= live.length - AgentSessions.LIVE_CAP; i += 1) {
      this.end(live[i].id, 'replaced');
    }
    const at = this.deps.now();
    const chain = this.chainOf(delegationId);
    const last = live.length ? live[live.length - 1].openedAt : 0;
    const row: SessionRow = {
      id: String(stsCrypto.randomUuid()),
      agentId: agentId,
      delegationId: delegationId,
      audience: audience,
      // Later than every open one, so "the newest" is never a tie.
      openedAt: Math.max(at, last + 1),
      expiresAt: Math.min(Date.parse(relationship.expiresAt),
        at + LIFETIME_MS),
      mark: chain.mark,
      unattended: body.unattended === true,
      from: this.text(body.from),
      endedAt: 0,
      endReason: ''
    };
    store.put(row.id, row);
    require('./agent_metrics').record('sessionsStarted', agentId);
    require('../risk/agent_events').opened(agentId, row.id);
    this.correlate(row, chain);
    const out = { ok: true as const, session: this.view(row) };
    log.debug("Leaving AgentSessions.open().");
    return out;
  }

  /**
   * Ends that session and no other, in the ambient realm only.
   *
   * @param id - the session id
   * @param reason - `terminated`, which its caller audits, or `risk`
   * @returns the ended session, or a refusal
   */
  terminate(id: unknown, reason: 'terminated' | 'risk' = 'terminated'):
      SessionOk | Refused {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.terminate().");
    const held = this.get(id);
    if (held.ok !== true) {
      log.debug("Leaving AgentSessions.terminate(). None.");
      return held;
    }
    const row = store.get(held.session.id) as SessionRow;
    if (row.endedAt) {
      const refused = this.refuse('STS-AGENT-0092', NOT_LIVE);
      log.debug("Leaving AgentSessions.terminate(). Not live.");
      return refused;
    }
    const out = {
      ok: true as const,
      session: this.view(this.end(row.id, reason))
    };
    this.prune();
    log.debug("Leaving AgentSessions.terminate().");
    return out;
  }

  /**
   * Every session the ambient realm holds, oldest first, ended ones
   * included until their retention passes.
   *
   * @returns `{ ok: true, sessions }`
   */
  list(): ListOk {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.list().");
    const self = this;
    const keys = store.all().map(function (row: SessionRow): string {
      return row.id;
    });
    const sessions = this.ordered(keys).map(
      function (row: SessionRow): SessionView {
        return self.view(row);
      });
    log.debug("Leaving AgentSessions.list(). " + sessions.length);
    return { ok: true, sessions: sessions };
  }

  /**
   * One session of the ambient realm. An unknown id, including one that
   * belongs to another realm, is a refusal.
   *
   * @param id - the session id
   * @returns the session, or a refusal
   */
  get(id: unknown): SessionOk | Refused {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.get().");
    const key = this.text(id);
    if (!key) {
      const refused = this.refuse('STS-AGENT-0090', NAME_SESSION);
      log.debug("Leaving AgentSessions.get(). No id.");
      return refused;
    }
    const row = store.get(key);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0091', NO_SESSION);
      log.debug("Leaving AgentSessions.get(). Missing.");
      return refused;
    }
    const out = { ok: true as const, session: this.view(row) };
    log.debug("Leaving AgentSessions.get().");
    return out;
  }

  /**
   * A session as it is stored, for the policy (`agent_question.ts`): it says
   * what happened to it and not whether it is live.
   *
   * @param id - the session id
   * @param rows - its delegation's chain, the leaf first
   * @returns whose it is, when it expires, and `open`, `ended`, or
   *   `suspended` where its delegation was suspended since; or null
   */
  stored(id: string, rows: Json[]): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.stored().");
    const row = store.get(this.text(id));
    const mark = row ? rows.map(function (one): string {
      const suspended = (one.history || []).filter((act: Json) =>
        act.act === 'suspend').pop();
      return suspended ? String(suspended.at) : '';
    }).join(' ') : '';
    const out = row ? { agent: 'agent:' + row.agentId,
      delegationId: row.delegationId, audience: row.audience,
      expiresAt: new Date(row.expiresAt).toISOString(),
      unattended: row.unattended === true,
      state: row.endedAt ? 'ended'
        : (row.mark === mark ? 'open' : 'suspended') } : null;
    log.debug("Leaving AgentSessions.stored(). " + (out && out.state));
    return out;
  }

  /**
   * Records the workload credential an agent presented in a session. The one
   * that lasts longer stays, so an older request that ends later changes
   * nothing.
   *
   * @param id - the agent's own session
   * @param shown - the credential, as the door verified it
   */
  private presented(id: string, shown: Workload): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.presented().");
    store.change(id, function (row: SessionRow): void {
      if (shown.expiresAt > (row.workloadUntil || 0)) {
        row.workload = shown.spiffeId;
        row.workloadUntil = shown.expiresAt;
      }
    });
    log.debug("Leaving AgentSessions.presented().");
  }

  /**
   * Whether a session went on from another agent's.
   *
   * @param id - the session
   * @returns true when it did
   */
  wentOn(id: unknown): boolean {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.wentOn().");
    const row = store.get(this.text(id));
    log.debug("Leaving AgentSessions.wentOn().");
    return !!row && !!row.from;
  }

  /**
   * The workload credential of a run: what was presented in the session the
   * work began with, which is this one or the first of those its tokens came
   * from. A gateway's own is not the agent's, so nothing on the way counts.
   * An unreadable store throws, and its caller refuses.
   *
   * @param id - the session asked about
   * @returns whose it is and which, or null where none was presented, it ran
   *   out, or that session is over
   */
  evidence(id: unknown): { agentId: string, spiffeId: string } | null {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.evidence().");
    let row = store.get(this.text(id));
    for (let hops = 0; row && row.from && hops < CHAIN_MAX; hops += 1) {
      row = store.get(row.from);
    }
    const now = this.deps.now();
    const stands = !!row && !row.from && !row.endedAt && !!row.workload &&
      row.expiresAt > now && (row.workloadUntil || 0) > now;
    log.debug("Leaving AgentSessions.evidence(). " + stands);
    return stands ? { agentId: 'urn:uuid:' + (row as SessionRow).agentId,
      spiffeId: String((row as SessionRow).workload) } : null;
  }

  /**
   * This agent's sessions, oldest first, ended ones included.
   *
   * Not a refusal when the text is not an agent: a client id, a bare
   * username and `urn:sts:client:` are not looked up, and an
   * application is not an agent. `authority` is false: this grants
   * nothing.
   *
   * @param agentId - the agent, as a urn, a DN under `ou=agents`, or
   *   the bare uuid
   * @returns `{ ok: true, authority: false, sessions }`
   */
  forAgent(agentId: unknown): ForAgentOk {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.forAgent().");
    const self = this;
    const keys = this.agentQuery(agentId) ?
      store.keys('agent:' + this.agentKey(agentId)) : [];
    const sessions = this.ordered(keys).map(
      function (row: SessionRow): SessionView {
        return self.view(row);
      });
    log.debug("Leaving AgentSessions.forAgent(). " + sessions.length);
    return { ok: true, authority: false, sessions: sessions };
  }

  /**
   * This agent's newest sessions, for an administrator's page.
   *
   * @param agentId - the agent, in any of its spellings
   * @param limit - the most to answer
   * @returns the sessions, newest first, ended ones included
   */
  recentOf(agentId: unknown, limit: number): SessionView[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.recentOf().");
    const rows = this.agentQuery(agentId) ? this.ordered(
      store.keys('agent:' + this.agentKey(agentId))) : [];
    log.debug("Leaving AgentSessions.recentOf(). " + rows.length);
    return rows.reverse().slice(0, limit).map((row) => this.view(row));
  }

  /**
   * The sessions of one delegation that have not ended, for an
   * administrator's page. There are at most `LIVE_CAP`.
   *
   * @param delegationId - the delegation
   * @returns the sessions, newest first
   */
  openOn(delegationId: unknown): SessionView[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.openOn().");
    const rows = this.ordered(store.keys('open:' + this.text(delegationId)));
    log.debug("Leaving AgentSessions.openOn(). " + rows.length);
    return rows.reverse().map((row) => this.view(row));
  }

  /**
   * The newest live session of one delegation. Ended ones are not read.
   *
   * @param agentId - the agent, in any of its spellings
   * @param delegationId - the delegation
   * @returns the session's id, or '' when it has none
   */
  newestOf(agentId: unknown, delegationId: string): string {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.newestOf().");
    const agent = this.agentQuery(agentId) ? this.agentKey(agentId) : '';
    const rows = agent ? this.ordered(store.keys('open:' + delegationId))
      : [];
    let id = '';
    for (let i = rows.length - 1; i >= 0 && !id; i -= 1) {
      if (rows[i].agentId === agent && this.view(rows[i]).live) {
        id = rows[i].id;
      }
    }
    log.debug("Leaving AgentSessions.newestOf(). " + !!id);
    return id;
  }

  /**
   * The sessions of an agent, or on a delegation, that nobody has ended.
   *
   * @param id - the agent's or the delegation's id
   * @returns the session ids, oldest first
   */
  openIds(id: unknown): string[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.openIds().");
    const key = this.agentKey(id);
    const out = this.ordered(key ? Array.from(new Set(
      store.keys('open:' + key).concat(store.keys('agent:' + key)))) : [])
      .filter(function (row: SessionRow): boolean {
        return !row.endedAt;
      }).map(function (row: SessionRow): string {
        return row.id;
      });
    log.debug("Leaving AgentSessions.openIds(). " + out.length);
    return out;
  }

  /**
   * Whether a request that named no session could have had either of two:
   * both live, and alike in everything `resolve()` chooses by.
   *
   * @param one - a session's id
   * @param other - another's
   * @returns true when it could
   */
  alike(one: string, other: string): boolean {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.alike().");
    const by = (id: string): string => {
      const row = store.get(id);
      return row && this.view(row).live ? JSON.stringify([row.agentId,
        row.delegationId, row.audience, row.unattended === true,
        row.from || '', row.workload || '']) : '';
    };
    const first = by(one);
    log.debug("Leaving AgentSessions.alike(). " + !!first);
    return !!first && first === by(other);
  }

  /**
   * The session an issuance runs in. OAuth token exchange, GNAP and
   * WS-Trust all ask here, so one request gets one answer from each.
   *
   * A session the request names, or the one its subject token was first
   * used in, has to be live and has to be this agent's, on this
   * delegation, at this audience. It is not replaced by another: an
   * ended session ends what was started in it.
   *
   * @param input - `agentId`, `delegationId`, `audience`, `unattended`,
   *   whether nobody is present, `from`, the session of another agent's
   *   token it was asked with, `workload`, the credential the agent presented
   *   beside it, the optional `named` and `prior` session ids, and `awaited`,
   *   the session a person was asked in about this same transaction, taken
   *   before the newest where it is one this request could have had
   * @returns the session, or a refusal
   */
  resolve(input: Json): SessionOk | Refused {
    const { log, store } = this.deps;
    log.debug("Entering AgentSessions.resolve().");
    const body = input || {};
    const agentId = this.agentKey(body.agentId);
    const delegationId = this.text(body.delegationId);
    const audience = this.text(body.audience);
    const id = this.text(body.named) || this.text(body.prior);
    const unattended = body.unattended === true;
    const from = this.text(body.from);
    const joined = (session: SessionView): SessionOk => {
      if (body.workload) {
        this.presented(session.id, body.workload);
      }
      return { ok: true, session: session };
    };
    if (id) {
      const held = this.get(id);
      let out = held;
      if (held.ok === true) {
        const one = held.session;
        if (one.agentId !== agentId || one.delegationId !== delegationId ||
            one.audience !== audience ||
            // A token presented again stays in the session it was issued in.
            (!!this.text(body.named) && unattended !==
             !!(store.get(one.id) as SessionRow).unattended) ||
            // Nor may a run name one that went on from another's.
            (!this.text(body.prior) && one.from !== from)) {
          out = this.refuse('STS-AGENT-0394', OTHER_SESSION);
        } else if (!one.live) {
          out = this.refuse('STS-AGENT-0092', NOT_LIVE);
        } else {
          out = joined(one);
        }
      }
      log.debug("Leaving AgentSessions.resolve(). Named: " + out.ok);
      return out;
    }
    const rows = this.ordered(store.keys('open:' + agentId + '\n' +
      delegationId + '\n' + audience)).filter((row) =>
      (row.unattended === true) === unattended &&
      (row.from || '') === from &&
      // A request that shows no credential does not get what another showed,
      // and one that does lends nothing to a run that had none.
      (row.workload || '') === (body.workload
        ? body.workload.spiffeId : ''));
    // Two processes asked at once open two: what a person was asked in one
    // of them is not answered in the other.
    const awaited = this.text(body.awaited);
    rows.sort(function (a: SessionRow, b: SessionRow): number {
      return Number(a.id === awaited) - Number(b.id === awaited);
    });
    for (let i = rows.length - 1; i >= 0; i -= 1) {
      const one = this.view(rows[i]);
      if (one.live) {
        log.debug("Leaving AgentSessions.resolve(). An open one.");
        return joined(one);
      }
    }
    // The next request takes this session before this one has ended, so it is
    // no part of this one's unit of work: rolled back with it, the session
    // the other's token names would be gone. One with no token in it gives
    // nobody anything.
    const opened = writeScope.independent(() => this.open({
      agentId: agentId, delegationId: delegationId, audience: audience,
      unattended: unattended, from: from })) as SessionOk | Refused;
    if (opened.ok === true) {
      this.audited('agent.session.opened',
        store.get(opened.session.id) as SessionRow,
        'An issuance opened an execution session.');
      joined(opened.session);
    }
    log.debug("Leaving AgentSessions.resolve(). Opened: " + opened.ok);
    return opened;
  }
}

const agentSessions = new AgentSessions();

export = agentSessions;
