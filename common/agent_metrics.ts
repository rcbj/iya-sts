// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_metrics.ts
//
// ---------------------------------------------------------------------------
// WHAT THE AGENTS OF A REALM HAVE DONE, COUNTED (#3028, Agent-host metrics).
//
// These are `common/admin_stats.js`'s counters and nothing else: its
// `snapshot()` answers them, so `/admin/metrics` and `/admin-api/metrics`
// show one set of figures. They are kept as its others are, each process
// adding to a row of its own and every reader adding the rows up. A count
// decides nothing, grants nothing and issues nothing, and counting never
// throws into the act that is counted.
//
// UNIQUE AND PRESENT ARE TWO FIGURES. An agent is unique once, when this
// service first sees it, and its entry then says it was counted
// (`stsAgentCounted`), so no second set of ids is kept. The count outlives
// the entry. Present is how many agents the directory holds that are not
// ended, read off the directory's own index.
//
// ONLY AN AGENT IS COUNTED. Every act names its agent, and a name the
// register does not hold (a client id, a person, another workload) counts
// nothing.
//
// A HOST SESSION HAS ITS OWN FIGURES, for what was done in it. Which
// session that is comes from the request, never from anything it says:
// the token endpoint, GNAP and WS-Trust put it there once the host's
// client has authenticated (`agent_host_sessions.ts`), and at
// `/admin-api` it is the session the caller's token was issued in. An act
// in a request that is still opening its session waits for it (`later()`).
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import realms = require('./realms');
import replication = require('../persistence/persistence_replication');
import AgentStore = require('./agent_store');
import HttpStatus = require('./http_status');

type Json = any;

/** What is counted, for the realm and for each host session. */
const COUNTERS = ['registered', 'destroyed', 'sessionsStarted',
  'sessionsEnded', 'delegationsRecorded', 'delegationsRevoked',
  'tokensIssued', 'tokensRefused', 'authenticated',
  'authenticationsRefused', 'permits', 'denies', 'approvalsRequested',
  'approvalsSpent', 'riskDecisions'];

/** The acts by which an agent has interacted with this service. */
const MEETS = ['registered', 'sessionsStarted', 'delegationsRecorded',
  'tokensIssued', 'authenticated'];

const COUNTS = 'admin_stats.agentCounts';

const SESSIONS = 'admin_stats.agentHostCounts';

/** Host sessions one process keeps its own figures of, newest kept. */
const SESSION_CAP = 5000;

/** Agent ids remembered for one open session; past it, new ones only. */
const SEEN_CAP = 5000;

/** Agent ids remembered for a realm's open sessions together. */
const SEEN_REALM_CAP = 100000;

/** What the key of a host's own row begins with. No session id does. */
const HOST = 'host ';

/** Long enough for every process to have applied the entry's change. */
const CLAIM_MS = 60 * 60 * 1000;

type Counts = Record<string, number>;

interface SeenRow {
  session: string;
  agent: string;
  /** Whether it was registered in that session. */
  made: boolean;
}

interface CountMap {
  get(key: string): Counts | undefined;
  set(key: string, row: Counts): unknown;
  delete(key: string): boolean;
  keys(): IterableIterator<string>;
  readonly size: number;
}

interface MetricsDeps {
  log: typeof helpers.log;
  counts: Counts;
  sessions: CountMap;
  seen: AgentStore<SeenRow>;
  /** The other processes' rows under one handle and key. */
  remote(handle: string, key: string): Counts[];
  request(): Json;
  agents(): Json;
  hosts(): Json;
  claims(): Json;
  realm(): string;
}

function zeros(): Counts {
  helpers.log.debug("Entering zeros().");
  const out: Counts = { unique: 0, peak: 0 };
  COUNTERS.forEach(function (name) {
    out[name] = 0;
  });
  helpers.log.debug("Leaving zeros().");
  return out;
}

const INDEPENDENT = 'a count is of what was done, whatever became of the ' +
  'request';

const sharedCounts = realms.obj(zeros, {
  persist: 'admin_stats.agentCounts', merge: 'own',
  independent: INDEPENDENT }) as unknown as Counts;

const sharedSessions = realms.map({
  persist: 'admin_stats.agentHostCounts', merge: 'own',
  independent: INDEPENDENT }) as unknown as CountMap;

const SEEN_ROWS = {
  persist: 'admin_stats.agentHostAgents',
  indexBy: function (row: SeenRow): string[] {
    return ['session:' + row.session].concat(
      row.made ? ['made:' + row.agent] : []);
  },
  // Registered in it wins, from either side.
  mergeRow: function (mine: SeenRow, theirs: SeenRow): SeenRow {
    helpers.log.debug("Entering mergeSeen().");
    helpers.log.debug("Leaving mergeSeen().");
    return mine.made ? mine : theirs;
  }
};

const sharedSeen = AgentStore.shared<SeenRow>(SEEN_ROWS);

/**
 * The agent statistics of a trust realm (#3028).
 */
class AgentMetrics {
  static readonly COUNTERS = COUNTERS;

  static readonly SESSION_CAP = SESSION_CAP;

  static readonly SEEN_CAP = SEEN_CAP;

  /** The marker store's options, for a test that builds a local one. */
  static readonly SEEN_ROWS = SEEN_ROWS;

  private readonly deps: MetricsDeps;

  /** By realm, the rows the last sweep found nothing for. */
  private readonly orphans = new Map<string, Set<string>>();

  /**
   * @param deps - any of the dependencies; an omitted one is this
   *   module's own
   */
  constructor(deps?: Partial<MetricsDeps>) {
    this.deps = Object.assign(AgentMetrics.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentMetrics.constructor().");
    this.deps.log.debug("Leaving AgentMetrics.constructor().");
  }

  /**
   * The dependencies built from this module's own requires.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): MetricsDeps {
    helpers.log.debug("Entering AgentMetrics.defaultDeps().");
    helpers.log.debug("Leaving AgentMetrics.defaultDeps().");
    return {
      log: helpers.log,
      counts: sharedCounts,
      sessions: sharedSessions,
      seen: sharedSeen,
      remote: function (handle: string, key: string): Counts[] {
        return replication.remoteRows(handle, undefined, key)
          .filter(function (row: Json): boolean {
            return !!row && typeof row === 'object';
          });
      },
      request: function (): Json {
        return require('./jose_certificate_header').currentRequest();
      },
      agents: function (): Json {
        return require('./agents');
      },
      hosts: function (): Json {
        return require('./agent_hosts');
      },
      claims: function (): Json {
        return require('../cluster/cluster_claims');
      },
      realm: function (): string {
        return String(realms.currentId());
      }
    };
  }

  /**
   * Runs one piece of counting. What it counts has been done, so nothing
   * it throws may reach the caller.
   *
   * @param what - the caller's name, for the log
   * @param act - the counting
   */
  private safely(what: string, act: () => void): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.safely(). " + what);
    try {
      act();
    } catch (e) {
      log.debug("Caught in AgentMetrics." + what + "(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentMetrics.safely().");
  }

  /**
   * Adds one to a figure of the realm. A row an earlier build wrote may
   * not have the figure.
   *
   * @param field - the figure
   */
  private add(field: string): void {
    const { log, counts } = this.deps;
    log.debug("Entering AgentMetrics.add(). " + field);
    counts[field] = (Number(counts[field]) || 0) + 1;
    log.debug("Leaving AgentMetrics.add().");
  }

  /**
   * Adds to one of a host session's own figures.
   *
   * @param session - the session
   * @param field - the figure
   * @param by - how much
   */
  private bump(session: string, field: string, by: number): void {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentMetrics.bump(). " + field);
    const held = sessions.get(session);
    if (!held && sessions.size >= SESSION_CAP) {
      // The oldest session. What a host has dropped is not one (`dropped()`).
      for (const key of sessions.keys()) {
        if (key.indexOf(HOST) !== 0) {
          sessions.delete(key);
          break;
        }
      }
    }
    // A new object: an edit in place is never written down.
    const next = Object.assign({}, held || {});
    next[field] = field === 'peak' ? Math.max(next[field] || 0, by)
      : (next[field] || 0) + by;
    sessions.set(session, next);
    log.debug("Leaving AgentMetrics.bump().");
  }

  /**
   * One host session's figures, over every process.
   *
   * @param session - the session
   * @returns the figures
   */
  private summed(session: string): Counts {
    const { log, sessions, remote } = this.deps;
    log.debug("Entering AgentMetrics.summed().");
    const out = AgentMetrics.total([sessions.get(session) || {}]
      .concat(remote(SESSIONS, session)));
    log.debug("Leaving AgentMetrics.summed().");
    return out;
  }

  /**
   * Several processes' rows as one: sums, and the highest peak.
   *
   * @param rows - one row a process
   * @returns the figures
   */
  static total(rows: Counts[]): Counts {
    helpers.log.debug("Entering AgentMetrics.total().");
    const out = zeros();
    rows.forEach(function (row) {
      Object.keys(row).forEach(function (name) {
        const n = Number(row[name]) || 0;
        out[name] = name === 'peak' ? Math.max(out.peak, n)
          : (out[name] || 0) + n;
      });
    });
    helpers.log.debug("Leaving AgentMetrics.total().");
    return out;
  }

  /**
   * The host session a request runs in, or ''.
   *
   * @param req - the request
   * @returns the session's id
   */
  private sessionOf(req: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.sessionOf().");
    if (!req) {
      log.debug("Leaving AgentMetrics.sessionOf(). No request.");
      return '';
    }
    if (typeof req.stsAgentHostSession === 'string') {
      log.debug("Leaving AgentMetrics.sessionOf(). Known.");
      return req.stsAgentHostSession;
    }
    // The management API: what its gate verified, of this realm's token.
    const locals = (req.res && req.res.locals) || {};
    const claims = locals.apiTokenClaims;
    if (!claims || !locals.apiCaller) {
      log.debug("Leaving AgentMetrics.sessionOf(). None.");
      return '';
    }
    req.stsAgentHostSession = locals.apiCaller.realm === this.deps.realm()
      ? this.deps.hosts().sessionFor(claims.client_id, claims.jti) : '';
    log.debug("Leaving AgentMetrics.sessionOf(). The token's.");
    return req.stsAgentHostSession;
  }

  /**
   * Counts something in the request's host session, now or once the
   * request has opened it.
   *
   * @param act - given the session's id; not called when there is none
   */
  private inSession(act: (session: string) => void): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.inSession().");
    const req = this.deps.request();
    if (req && Array.isArray(req.stsAgentHostWaiting)) {
      req.stsAgentHostWaiting.push(act);
      log.debug("Leaving AgentMetrics.inSession(). Waiting.");
      return;
    }
    const session = this.sessionOf(req);
    if (session) {
      act(session);
    }
    log.debug("Leaving AgentMetrics.inSession(). " + !!session);
  }

  /**
   * A request whose host's client has authenticated and which may yet
   * open a session: what it does is held for that session.
   *
   * @param req - the request
   */
  later(req: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.later().");
    if (req && typeof req.stsAgentHostSession !== 'string') {
      req.stsAgentHostWaiting = req.stsAgentHostWaiting || [];
    }
    log.debug("Leaving AgentMetrics.later().");
  }

  /**
   * The session a request turned out to run in, or '' for none. What
   * waited is counted there, or in the realm alone.
   *
   * @param req - the request, or null for the ambient one
   * @param session - the session's id, or ''
   */
  settle(req: Json, session: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.settle().");
    const asked = req || this.deps.request();
    if (asked) {
      const waiting: Array<(session: string) => void> =
        asked.stsAgentHostWaiting || [];
      asked.stsAgentHostWaiting = null;
      asked.stsAgentHostSession = session;
      if (session) {
        waiting.forEach((act) => {
          this.safely('settle', function (): void {
            act(session);
          });
        });
      }
    }
    log.debug("Leaving AgentMetrics.settle().");
  }

  /**
   * Notes an agent this session dealt with, once.
   *
   * @param session - the session
   * @param agent - the agent's id
   * @param made - whether it was registered now
   */
  private noteSeen(session: string, agent: string, made: boolean): void {
    const { log, seen } = this.deps;
    log.debug("Entering AgentMetrics.noteSeen().");
    const key = session + ' ' + agent;
    if (!seen.get(key)) {
      if (seen.count('session:' + session) < SEEN_CAP &&
          seen.size() < SEEN_REALM_CAP) {
        seen.put(key, { session: session, agent: agent, made: made });
      } else if (made) {
        // An id assigned now has not been met before, so it needs no row.
        this.bump(session, 'unique', 1);
      }
    }
    log.debug("Leaving AgentMetrics.noteSeen().");
  }

  /**
   * Counts an entry this service did not write, one an LDAP client added,
   * at the first act that meets it. Two processes may meet it at once, so
   * one claim decides which of them counts.
   *
   * @param id - the agent's id
   */
  private firstMet(id: string): void {
    const { log, counts } = this.deps;
    log.debug("Entering AgentMetrics.firstMet(). " + id);
    this.once('admin_stats.agent-met', id, () => {
      this.add('registered');
      this.add('unique');
      counts.peak = Math.max(counts.peak, this.present());
      this.deps.agents().markCounted(id);
    });
    log.debug("Leaving AgentMetrics.firstMet().");
  }

  /**
   * Counts an entry this service did not write, which it now has.
   *
   * @param id - the agent's id
   */
  met(id: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.met().");
    this.safely('met', () => {
      this.firstMet(id);
    });
    log.debug("Leaving AgentMetrics.met().");
  }

  /**
   * Runs something in one process of the cluster.
   *
   * @param scope - what is claimed
   * @param id - what happened, or to which agent
   * @param act - the counting
   */
  private once(scope: string, id: string, act: () => void): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.once(). " + scope);
    this.deps.claims().claim({ scope: scope, value: id, ttlMs: CLAIM_MS })
      .then((answer: Json) => {
        // A store that cannot be asked loses no count.
        if (answer.ok || answer.reason !== 'used') {
          this.safely('once', act);
        }
      }).catch(function (e: Error) {
        log.debug("Caught in AgentMetrics.once(): " +
          ((e && e.message) || e));
      });
    log.debug("Leaving AgentMetrics.once().");
  }

  /**
   * How many agents the realm holds that are not ended.
   *
   * @returns the count
   */
  private present(): number {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.present().");
    const n = Number(this.deps.agents().presentCount()) || 0;
    log.debug("Leaving AgentMetrics.present(). " + n);
    return n;
  }

  /**
   * Counts one act by or about an agent.
   *
   * @param counter - one of `COUNTERS`
   * @param agent - the agent, as an id, a `urn:uuid:` or a distinguished
   *   name; or a list of the act's parties. A name that is no agent's
   *   counts nothing
   * @param once - the id of the thing that happened, for an act two
   *   processes may both do to it, such as ending it
   */
  record(counter: string, agent: unknown, once?: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.record(). " + counter);
    this.safely('record', () => {
      if (COUNTERS.indexOf(counter) < 0) {
        return;
      }
      const names: unknown[] = Array.isArray(agent) ? agent : [agent];
      const found = names.map((name) => {
        return this.deps.agents().counted(name);
      }).filter(Boolean);
      if (!found.length) {
        return;
      }
      const first = (where: string, act: () => void): void => {
        if (once) {
          this.once('admin_stats.agent-' + where, counter + ' ' + once, act);
        } else {
          act();
        }
      };
      first('act', () => {
        this.add(counter);
      });
      const meets = MEETS.indexOf(counter) >= 0;
      found.forEach((one: Json) => {
        if (meets && !one.counted) {
          this.firstMet(one.id);
        }
      });
      this.inSession((session) => {
        first('act-in-session', () => {
          this.bump(session, counter, 1);
        });
        if (meets) {
          found.forEach((one: Json) => {
            this.noteSeen(session, one.id, false);
          });
        }
      });
    });
    log.debug("Leaving AgentMetrics.record().");
  }

  /**
   * Counts an agent this service has just registered. Its id was assigned
   * now, so it is a new one.
   *
   * @param id - the agent's id
   */
  registered(id: string): void {
    const { log, counts } = this.deps;
    log.debug("Entering AgentMetrics.registered(). " + id);
    this.safely('registered', () => {
      this.add('registered');
      this.add('unique');
      this.inSession((session) => {
        this.bump(session, 'registered', 1);
        this.noteSeen(session, id, true);
        const own = this.summed(session);
        this.bump(session, 'peak', own.registered - (own.gone || 0));
      });
      counts.peak = Math.max(counts.peak, this.present());
    });
    log.debug("Leaving AgentMetrics.registered().");
  }

  /**
   * Counts an agent that has left the live set.
   *
   * @param id - the agent's id
   * @param destroyed - whether this is the first time it was revoked or
   *   terminated, rather than expired
   * @param left - whether it was present until now
   */
  gone(id: string, destroyed: boolean, left: boolean): void {
    const { log, seen } = this.deps;
    log.debug("Entering AgentMetrics.gone(). " + id);
    this.safely('gone', () => {
      if (left) {
        // The session that registered it, whichever one ends it.
        seen.keys('made:' + id).forEach((key) => {
          const row = seen.get(key);
          if (row) {
            this.bump(row.session, 'gone', 1);
          }
        });
      }
      if (destroyed) {
        // Taken now: the request is another by the time a claim answers.
        const req = this.deps.request();
        const session = this.sessionOf(req);
        this.once('admin_stats.agent-destroyed', id, () => {
          this.add('destroyed');
          if (session) {
            this.bump(session, 'destroyed', 1);
          }
        });
      }
    });
    log.debug("Leaving AgentMetrics.gone().");
  }

  /**
   * Which agent a token request is for, as the endpoint learns it.
   *
   * @param asked - `clientId`, the client it names, or `agentId`, an agent
   *   that is a party to it
   */
  asked(asked: { clientId?: string, agentId?: string }): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.asked().");
    this.safely('asked', () => {
      const req = this.deps.request();
      if (!req) {
        return;
      }
      const held = req.stsAgentAsked || { holder: '', agent: '' };
      if (asked.clientId) {
        held.holder = this.deps.agents().holderOfClient(asked.clientId);
      }
      if (asked.agentId) {
        held.agent = asked.agentId;
      }
      req.stsAgentAsked = held;
    });
    log.debug("Leaving AgentMetrics.asked().");
  }

  /**
   * Counts a token request once it has been answered: whether an agent's
   * own client authenticated, and whether an agent was issued a token.
   *
   * @param req - the request
   * @param status - the status it was answered with
   */
  tokenAnswered(req: Json, status: number): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.tokenAnswered(). " + status);
    this.safely('tokenAnswered', () => {
      const holder = (req && req.stsAgentAsked &&
        req.stsAgentAsked.holder) || '';
      if (holder && status === HttpStatus.UNAUTHORIZED) {
        this.record('authenticationsRefused', holder);
      } else if (status < HttpStatus.INTERNAL_SERVER_ERROR &&
                 status !== HttpStatus.UNAUTHORIZED) {
        // A fault or an unreadable register is neither an answer about the
        // agent nor a refusal of it.
        this.answered(status === HttpStatus.OK,
                      !!(req && req.stsClientAuthenticated));
      }
      if (req && Array.isArray(req.stsAgentHostWaiting)) {
        this.settle(req, '');
      }
    });
    log.debug("Leaving AgentMetrics.tokenAnswered().");
  }

  /**
   * Counts what the request's agent was answered: a token, or a refusal.
   *
   * @param issued - whether a token was issued
   * @param authenticated - whether the agent's own client proved itself on
   *   this request
   */
  answered(issued: boolean, authenticated: boolean): void {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.answered(). " + issued);
    this.safely('answered', () => {
      const req = this.deps.request();
      const asked = (req && req.stsAgentAsked) || { holder: '', agent: '' };
      if (asked.holder && authenticated) {
        this.record('authenticated', asked.holder);
      }
      if (asked.agent || asked.holder) {
        this.record(issued ? 'tokensIssued' : 'tokensRefused',
                    asked.agent || asked.holder);
      }
    });
    log.debug("Leaving AgentMetrics.answered().");
  }

  /**
   * How many session rows of a host were dropped, so its count of
   * sessions does not fall when they are.
   *
   * @param host - the host
   * @param by - how many now; omitted reads
   * @returns how many so far
   */
  dropped(host: string, by?: number): number {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.dropped().");
    if (by) {
      this.bump(HOST + host, 'dropped', by);
    }
    const out = this.summed(HOST + host).dropped || 0;
    log.debug("Leaving AgentMetrics.dropped(). " + out);
    return out;
  }

  /**
   * Removes this process's rows about hosts that are gone and sessions no
   * host keeps. Each process holds rows of its own, so each runs this. A row
   * goes at the second run that finds nothing for it: a session another
   * process opened may not have been heard of at the first.
   *
   * @returns how many rows were removed
   */
  sweep(): number {
    const { log, sessions, realm } = this.deps;
    log.debug("Entering AgentMetrics.sweep().");
    const hosts = this.deps.hosts();
    const before = this.orphans.get(realm()) || new Set<string>();
    const found = new Set<string>();
    let removed = 0;
    Array.from(sessions.keys()).forEach(function (key) {
      const held = key.indexOf(HOST) === 0
        ? hosts.get(key.slice(HOST.length)).ok === true
        : hosts.holdsSession(key);
      if (held) {
        return;
      }
      if (before.has(key)) {
        sessions.delete(key);
        removed += 1;
      } else {
        found.add(key);
      }
    });
    this.orphans.set(realm(), found);
    log.debug("Leaving AgentMetrics.sweep(). " + removed);
    return removed;
  }

  /**
   * Removes this process's figure of a host that is being deleted.
   *
   * @param host - the host
   */
  forgetHost(host: string): void {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentMetrics.forgetHost().");
    sessions.delete(HOST + host);
    log.debug("Leaving AgentMetrics.forgetHost().");
  }

  /**
   * How many different agents one session has dealt with.
   *
   * @param session - the session
   * @returns the count, of the ids still remembered one by one
   */
  seenIn(session: string): number {
    const { log, seen } = this.deps;
    log.debug("Entering AgentMetrics.seenIn().");
    const n = seen.count('session:' + session);
    log.debug("Leaving AgentMetrics.seenIn(). " + n);
    return n;
  }

  /**
   * Forgets one session's agent ids, once its count has been kept.
   *
   * @param session - the session
   */
  forget(session: string): void {
    const { log, seen } = this.deps;
    log.debug("Entering AgentMetrics.forget().");
    seen.keys('session:' + session).forEach(function (key) {
      seen.remove(key);
    });
    log.debug("Leaving AgentMetrics.forget().");
  }

  /**
   * The figures as the metrics page and its API show them.
   *
   * @param row - the summed row
   * @param unique - the unique count
   * @returns each figure by name
   */
  private figures(row: Counts, unique: number): Counts {
    const { log } = this.deps;
    log.debug("Entering AgentMetrics.figures().");
    const out: Counts = { unique: unique, peakPresent: row.peak };
    COUNTERS.forEach(function (name) {
      out[name] = row[name] || 0;
    });
    log.debug("Leaving AgentMetrics.figures().");
    return out;
  }

  /**
   * The realm's figures and its newest host sessions', for
   * `admin_stats.snapshot()`.
   *
   * @returns the answer's `agents` member
   */
  report(): Json {
    const { log, counts, remote } = this.deps;
    log.debug("Entering AgentMetrics.report().");
    const row = AgentMetrics.total([counts].concat(remote(COUNTS, '')));
    const present = this.present();
    const listed = this.deps.hosts().sessionList();
    const out = Object.assign(this.figures(row, row.unique), {
      present: present,
      peakPresent: Math.max(row.peak, present),
      hostSessions: {
        live: listed.live,
        held: listed.held,
        rows: listed.rows.map((one: Json) => {
          const own = this.summed(one.id);
          // As the realm's: each process knew only the agents it had heard
          // of when it kept the highest.
          own.peak = Math.max(own.peak, own.registered - (own.gone || 0));
          return Object.assign({}, one.shown, this.figures(own,
            Math.max(one.seen, this.seenIn(one.id)) + own.unique));
        })
      }
    });
    log.debug("Leaving AgentMetrics.report().");
    return out;
  }
}

const agentMetrics = new AgentMetrics();

export = agentMetrics;
