// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_holds.ts
//
// ---------------------------------------------------------------------------
// RESTRICTION HOLDS (#3028, section 14).
//
// A hold stops every agent acting for one user on one agent host. It
// is not the per-agent lifecycle `restricted`. Nothing else is held:
// another user, or another host, is outside it.
//
// THE HOST IS AN AGENT-HOST ID. `hosts` is a list of `{ id }` the
// caller passes from the server's host register. The id is matched
// without case, and the hold stores the list's spelling. Free text,
// a missing id, a missing list, and an id that is not in the list are
// refusals. None of those is treated as "no hold, so pass".
//
// THE ACTOR IS THE AUTHENTICATED CALLER. `place` and `restore` take
// that caller as their own argument. A name on the body, including
// `actor`, is not recorded.
//
// RESTORE READS THE ROW. A status on the body does not. A hold that is
// already cleared is refused, and nobody is told anything: a restore is one
// act with one notice, and two administrators who restore at once are one
// restore and one refusal. What decides between them is a claim every
// process shares. Place may hold it again afterwards; that is a new place.
//
// STANDING APPROVALS ARE NOT THIS MODULE'S TO KEEP OR TO DROP. A hold stops
// them being used and changes none of them. What a hold answers under
// `standingApprovalIds` is read from their own register when it is asked,
// never from a caller, and is null when that register cannot be read.
//
// A CHANGE HAS THE REASON ITS CALLER GAVE, where they gave one. It is kept on
// the event beside the actor and is that person's text, not this service's.
//
// `check` is what token exchange, redeem, and continuous evaluation
// call. A held agent is refused. An unknown hold id is a refusal,
// not a pass. A caller's `at` is not read: a past instant does not
// open a held agent.
//
// EVERY PROCESS SEES THE SAME HOLDS. The rows are one `AgentStore`
// (`common/agent_store.ts`), in the ambient realm, kept across a
// restart. A user has ONE row per host, under a key made from the two,
// so two nodes placing the same hold write the same row, and a check
// that names the user reads one key. A check that names no user is held
// by any hold on the host: it did not say it was not that person's agent.
//
// A HOLD COVERS EVERY AGENT OF THAT PERSON ON THAT HOST (rcbj, 2026-12-21).
// It takes no list of agents.
//
// A RESTORE CLEARS THE PLACES IT SAW. Each place adds a random mark to
// the row, and a restore lifts the marks on it. The row is held while
// one mark is not lifted. So a restore on one node cannot lift a hold
// that another node was placing at the same time.
//
// USERS ARE COMPARED BY WHO THEY ARE. A username and the DN of the same
// person are one user, so a hold is not avoided by another spelling. A
// name the directory does not know is compared as text, without case.
//
// A FULL REALM NEVER LIFTS A HOLD. At the cap the oldest cleared rows
// make room. When every row is held the place is refused and says so,
// because the other answer is to release somebody's agents silently.
//
// A CHANGE EMITS A SIGNAL, `hold-placed` or `hold-restored`, through
// `ssf/agent_signals`. A place on a person already held is recorded on the
// hold and tells nobody anything. A throw from `emit` is logged and the act
// still succeeds: the stored hold is what refuses the agent.
//
// THE PERSON AND EVERY ADMINISTRATOR ARE TOLD. After the row is stored,
// `deps.notify` hands the change to `agent_notices.ts`, which keeps a
// notice and mails each of them. A failure there is recorded under its
// code and does not undo the hold.
//
// A library. It registers no route. The codes are marked on the refusal
// and are not sent.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import stsCrypto = require('./crypto');
import AgentStore = require('./agent_store');
import agentSignals = require('../ssf/agent_signals');
import agentNotices = require('./agent_notices');
import clusterClaims = require('../cluster/cluster_claims');

const log = bunyan.createLogger({
  name: 'sts-agent-holds',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

const UNRESOLVED = 'Who that is could not be established.';

const NAME_HOST = 'Name the agent host.';

const NAME_HOSTS = 'Name the agent hosts.';

const NOT_HOST = 'That host is not an agent host.';

const NAME_TEXT = 'A hold names an agent-host id, not free text.';

const NAME_CALLER = 'Name the caller.';

const NAME_USER = 'Name the user.';

const NAME_AGENT = 'Name the agent.';

const NAME_HOLD = 'Name the hold.';

const NO_HOLD = 'No such hold.';

const HELD = 'That agent is held on this host.';

const FULL = 'This realm has no room for another hold. Lift one ' +
  'first.';

const NOT_HELD = 'That hold is already lifted.';

const AGAIN = 'The hold was placed again or lifted while this was ' +
  'asked. Read it again.';

const UNCONFIRMED = 'The lifting could not be confirmed, so the hold ' +
  'stays.';

interface HoldLog {
  debug(message: string): void;
  warn(message: string): void;
}

interface HoldCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface HoldSignalBody {
  type: string;
  // The person the hold covers.
  subject: string;
  holdId: string;
  hostId: string;
  realm: string;
  [member: string]: unknown;
}

interface HoldSignal {
  emit(body: HoldSignalBody): unknown;
}

interface HoldClaim {
  ok: boolean;
  reason?: string;
  handle?: unknown;
}

interface HoldClaims {
  claim(opts: { scope: string; value: string; ttlMs: number;
    realm: string }): Promise<HoldClaim>;
  release(handle: unknown): Promise<boolean>;
}

interface HoldDeps {
  log: HoldLog;
  errorCodes: HoldCodes;
  realms: {
    currentId(): string;
  };
  now(): number;
  id(): string;
  signals: HoldSignal;
  claims: HoldClaims;
  notify(notice: HoldNotice): void;
  /** The ids of a person's standing approvals on a host. */
  standing(userId: string, hostId: string): string[];
  /**
   * Who a user id is, by what a rename does not change: a person's subject,
   * and the DN of anything else. '' when nobody is known.
   */
  person(userId: string): string;
  /** The DN of who `person()` answered, or '' when they are gone. */
  dnOf(person: string): string;
  holds: AgentStore<HoldRow>;
}

interface HoldEvent {
  action: 'place' | 'restore';
  actor: string;
  at: number;
  status: 'held' | 'cleared';
  /** Why, in the actor's words. Absent on an event from before it was kept. */
  reason?: string;
}

interface HoldRow {
  id: string;
  realm: string;
  /** Who it is, as `HoldDeps.person()` said. */
  person: string;
  hostId: string;
  hostKey: string;
  /** Places not lifted. The row is held while there is one. */
  places: string[];
  /** Places a restore lifted, the newest last. */
  lifted: string[];
  events: HoldEvent[];
}

interface HoldView {
  id: string;
  realm: string;
  userId: string;
  hostId: string;
  status: 'held' | 'cleared';
  actor: string;
  /** Read from their register. Null when it cannot be read. */
  standingApprovalIds: string[] | null;
  events: HoldEvent[];
}

interface HoldNotice {
  kind: 'hold-placed' | 'hold-restored';
  hold: HoldView;
  actor: string;
}

interface Refusal {
  ok: false;
  errors: string[];
}

interface PlaceOk {
  ok: true;
  hold: HoldView;
}

interface CheckOk {
  ok: true;
  held: false;
  status: 'cleared' | 'none';
  holdId: string | null;
  at: number;
}

interface GetOk {
  ok: true;
  hold: HoldView;
}

interface HostName {
  kind: 'name';
}

interface HostList {
  kind: 'list';
}

interface HostText {
  kind: 'text';
}

interface HostMiss {
  kind: 'miss';
}

interface HostHit {
  kind: 'id';
  id: string;
  key: string;
}

type HostRead = HostName | HostList | HostText | HostMiss | HostHit;

interface PlaceReady {
  ok: true;
  userId: string;
  hostId: string;
  hostKey: string;
  actor: string;
  reason: string;
}

/** Events kept on one hold. Older ones are dropped. */
const EVENT_CAP = 100;

/** Lifted marks kept on one hold, for a node still holding them. */
const LIFTED_CAP = 100;

/**
 * What two processes' copies of one hold become. A mark either side
 * lifted is lifted; every other mark stands. The events are both sides'.
 *
 * @param mine - this process's copy
 * @param theirs - the other's
 * @returns the hold
 */
function mergeHold(mine: HoldRow, theirs: HoldRow): HoldRow {
  log.debug("Entering mergeHold().");
  const lifted = AgentStore.union(mine.lifted, theirs.lifted);
  const seen = new Map<string, HoldEvent>();
  mine.events.concat(theirs.events).forEach(function (event) {
    seen.set(JSON.stringify(event), event);
  });
  const events = Array.from(seen.keys()).sort(function (a, b) {
    const one = seen.get(a) as HoldEvent;
    const two = seen.get(b) as HoldEvent;
    return one.at - two.at || (a < b ? -1 : 1);
  }).map(function (key) {
    return seen.get(key) as HoldEvent;
  });
  const out = Object.assign({}, mine, {
    places: AgentStore.union(mine.places, theirs.places)
      .filter(function (mark) {
        return lifted.indexOf(mark) < 0;
      }),
    lifted: lifted.slice(-2 * LIFTED_CAP),
    events: events.slice(-EVENT_CAP)
  });
  log.debug("Leaving mergeHold().");
  return out;
}

const HOLD_ROWS = {
  persist: 'agents.holds',
  indexBy: function (row: HoldRow): string[] {
    return ['host:' + row.hostKey,
      'user:' + row.person.toLowerCase(),
      row.places.length ? 'held:' + row.hostKey : 'cleared',
      row.places.length ? 'held' : 'released'];
  },
  mergeRow: mergeHold
};

const sharedHolds = AgentStore.shared<HoldRow>(HOLD_ROWS);

/**
 * Restriction holds for one user on one agent host (#3028).
 *
 * Every instance reads the rows all processes share, unless a test
 * gives it a store of its own. A successful place or restore
 * emits a signal and tells the person and the realm's administrators.
 * The actor they are told of is the caller. A failure to tell them does
 * not undo the hold. The doors write the audit rows of the act.
 */
class AgentHolds {
  /** Holds in one realm, held and cleared. */
  static readonly HOLD_CAP = 10000;

  static readonly EVENT_CAP = EVENT_CAP;

  /** Places not lifted on one hold. One more adds nothing. */
  static readonly PLACE_CAP = 100;

  /** Holds one list answers. */
  static readonly LIST_CAP = 200;

  /** The store's options, for a test that builds a local one. */
  static readonly HOLD_ROWS = HOLD_ROWS;

  /** A stored string longer than this is not a name. */
  static readonly TEXT_CAP = 1024;

  static readonly CODE_HOST = 'STS-AGENT-0215';

  static readonly CODE_HOSTS = 'STS-AGENT-0216';

  static readonly CODE_NOT_HOST = 'STS-AGENT-0217';

  static readonly CODE_TEXT = 'STS-AGENT-0224';

  static readonly CODE_CALLER = 'STS-AGENT-0218';

  static readonly CODE_USER = 'STS-AGENT-0219';

  static readonly CODE_AGENT = 'STS-AGENT-0220';

  static readonly CODE_HOLD = 'STS-AGENT-0221';

  static readonly CODE_NO_HOLD = 'STS-AGENT-0222';

  static readonly CODE_HELD = 'STS-AGENT-0223';

  static readonly CODE_FULL = 'STS-AGENT-0311';

  static readonly CODE_CLEARED = 'STS-AGENT-0466';

  static readonly CODE_AGAIN = 'STS-AGENT-0467';

  static readonly CODE_UNCONFIRMED = 'STS-AGENT-0468';

  static readonly CODE_STANDING = 'STS-AGENT-0469';

  static readonly CODE_UNRESOLVED = 'STS-AGENT-0522';

  static readonly CLAIM_SCOPE = 'agent-hold-restore';

  static readonly PLACE_SCOPE = 'agent-hold-place';

  /** Longer than a place takes to reach the other nodes. */
  static readonly PLACE_CLAIM_MS = 60 * 1000;

  /** Longer than two restores of one hold can overlap. */
  static readonly CLAIM_MS = 10 * 60 * 1000;

  private readonly deps: HoldDeps;

  /**
   * Builds a register over the shared rows, or over the store given.
   *
   * @param deps - the logger, the clock, the realm and the id source;
   *   omitted uses this module's own
   */
  constructor(deps?: Partial<HoldDeps>) {
    const resolved = AgentHolds.resolveDeps(deps);
    this.deps = resolved;
    resolved.log.debug("Entering AgentHolds.constructor().");
    resolved.log.debug("Leaving AgentHolds.constructor().");
  }

  /**
   * Tells the person and the administrators, naming the person and the
   * host as people know them.
   *
   * @param notice - the hold, the kind, and the caller who acted
   */
  private static defaultNotify(notice: HoldNotice): void {
    log.debug("Entering AgentHolds.defaultNotify().");
    const hold = notice.hold;
    const got = require('./agent_hosts').get(hold.hostId);
    agentNotices.announce({
      person: hold.userId,
      kind: notice.kind,
      ref: hold.id,
      // The host's own Agent Supervisors, or the realm's (#3523).
      host: hold.hostId,
      values: {
        user: agentNotices.usernameOf(hold.userId),
        actor: notice.actor,
        host: String((got && got.ok === true && got.host.displayName) ||
          hold.hostId)
      }
    });
    log.debug("Leaving AgentHolds.defaultNotify().");
  }

  /**
   * The ids of a person's standing approvals on a host, from their
   * register.
   *
   * @param userId - the person
   * @param hostId - the host
   * @returns the ids
   */
  private static standingIds(userId: string, hostId: string): string[] {
    log.debug("Entering AgentHolds.standingIds().");
    const rows = require('./agent_standing').forPersonOnHost(userId, hostId);
    if (!Array.isArray(rows)) {
      throw new Error('the standing approvals did not answer a list');
    }
    log.debug("Leaving AgentHolds.standingIds(). " + rows.length);
    return rows.map(function (one: string | { id: string }): string {
      return typeof one === 'string' ? one : String(one.id);
    });
  }

  /**
   * The logger, the clock, the realm, a random id, the emitter, the
   * claims, the standing approvals and the notify hook.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): HoldDeps {
    log.debug("Entering AgentHolds.defaultDeps().");
    const deps: HoldDeps = {
      log: log,
      errorCodes: errorCodes,
      realms: realms,
      now: function () {
        return Date.now();
      },
      id: function () {
        return stsCrypto.randomUuid();
      },
      signals: agentSignals,
      claims: clusterClaims as unknown as HoldClaims,
      notify: AgentHolds.defaultNotify,
      standing: AgentHolds.standingIds,
      person: AgentHolds.personKey,
      dnOf: AgentHolds.dnNow,
      holds: sharedHolds
    };
    log.debug("Leaving AgentHolds.defaultDeps().");
    return deps;
  }

  /**
   * Who a user id names in this realm's directory: the subject of a person,
   * by username, DN or subject, or the DN of the group or application a
   * delegation begins with. A hold is on the person, so it stays on them
   * when they are renamed, and is not on whoever has their name next.
   * '' when it names nobody, or the directory cannot be read, and then
   * nobody can say whether they are held.
   *
   * @param userId - the user, as a caller spelled it
   * @returns the subject or the DN, or ''
   */
  private static personKey(userId: string): string {
    log.debug("Entering AgentHolds.personKey().");
    let key = '';
    try {
      const found = require('./agents').principal(userId);
      key = found && found.kind !== 'agent'
        ? String(found.subject || found.dn || '') : '';
    } catch (e) {
      log.debug("Caught in AgentHolds.personKey(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHolds.personKey().");
    return key;
  }

  /**
   * The DN that who a hold is on has now.
   *
   * @param person - as `personKey()` answered it
   * @returns the DN, or '' where nobody is there or it cannot be read
   */
  private static dnNow(person: string): string {
    log.debug("Entering AgentHolds.dnNow().");
    let dn = '';
    try {
      dn = String(require('./agents').principal(person).dn || '');
    } catch (e) {
      // It is shown by what it is filed under.
      log.debug("Caught in AgentHolds.dnNow(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHolds.dnNow().");
    return dn;
  }

  /**
   * Rows no other instance sees, for a test.
   *
   * @param realm - names the partition; omitted is the ambient realm
   * @returns the store
   */
  static localStore(realm?: () => string): AgentStore<HoldRow> {
    log.debug("Entering AgentHolds.localStore().");
    log.debug("Leaving AgentHolds.localStore().");
    return AgentStore.local<HoldRow>(HOLD_ROWS, realm);
  }

  /**
   * Fills any dependency the caller did not pass.
   *
   * @param deps - a partial set, or omitted
   * @returns a complete set
   */
  private static resolveDeps(deps?: Partial<HoldDeps>): HoldDeps {
    log.debug("Entering AgentHolds.resolveDeps().");
    const out: HoldDeps = Object.assign(AgentHolds.defaultDeps(),
      deps || {});
    log.debug("Leaving AgentHolds.resolveDeps().");
    return out;
  }

  /**
   * Holds every agent acting for the user on the host. The actor is
   * the caller argument. Of several nodes that place it at once, one
   * tells people.
   *
   * @param body - the user, the host id, and the server's host list
   * @param caller - the authenticated administrator or operator
   * @returns the hold, or one sentence
   */
  async place(body: unknown, caller: unknown):
      Promise<PlaceOk | Refusal> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.place().");
    const ready = this.readPlace(body, caller);
    if (ready.ok === false) {
      logger.debug("Leaving AgentHolds.place().");
      return ready;
    }
    const realm = this.realmNow();
    const person = this.deps.person(ready.userId);
    if (!person) {
      logger.debug("Leaving AgentHolds.place(). Nobody by that name.");
      return this.refuse(AgentHolds.CODE_UNRESOLVED, UNRESOLVED);
    }
    const id = this.idOf(person, ready.hostKey);
    const { holds } = this.deps;
    if (!holds.get(id)) {
      if (!this.makeRoom()) {
        const refusal = this.refuse(AgentHolds.CODE_FULL, FULL);
        logger.debug("Leaving AgentHolds.place(). Full.");
        return refusal;
      }
      holds.put(id, {
        id: id,
        realm: realm,
        person: person,
        hostId: ready.hostId,
        hostKey: ready.hostKey,
        places: [],
        lifted: [],
        events: []
      });
    }
    const self = this;
    let already = false;
    let lifted = '';
    const row = holds.change(id, function (copy) {
      already = copy.places.length > 0;
      lifted = copy.lifted.slice().sort().join(' ');
      copy.hostId = ready.hostId;
      if (copy.places.length < AgentHolds.PLACE_CAP) {
        copy.places.push(self.deps.id());
      }
      self.touch(copy, 'place', ready.actor, ready.reason);
    }) as HoldRow;
    const out: PlaceOk = { ok: true, hold: this.copy(row) };
    // The row is stored. A signal or a hook that throws is not a
    // failed place, and the actor is the caller, not the body.
    if (!already && await this.firstToTell(id, lifted)) {
      this.announce('hold-placed', out.hold, ready.actor);
    }
    logger.debug("Leaving AgentHolds.place().");
    return out;
  }

  /**
   * Clears a hold after review. The status read is the row's, not the
   * body's, and a hold already cleared is a refusal. Two restores at
   * once, here or on two nodes, are one restore.
   *
   * @param body - the hold id and the server's host list
   * @param caller - the authenticated administrator or operator
   * @returns the hold, or one sentence
   */
  async restore(body: unknown, caller: unknown):
      Promise<PlaceOk | Refusal> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.restore().");
    const record = this.recordOf(body);
    const holdId = record ? this.text(record.holdId) : '';
    if (!holdId) {
      const refusal = this.refuse(AgentHolds.CODE_HOLD, NAME_HOLD);
      logger.debug("Leaving AgentHolds.restore(). No id.");
      return refusal;
    }
    const listed = this.listProblem(record ? record.hosts : undefined);
    if (listed) {
      logger.debug("Leaving AgentHolds.restore(). No list.");
      return listed;
    }
    const row = this.deps.holds.get(holdId);
    if (!row) {
      const refusal = this.refuse(AgentHolds.CODE_NO_HOLD, NO_HOLD);
      logger.debug("Leaving AgentHolds.restore(). Unknown.");
      return refusal;
    }
    const host = this.hostOf(row.hostId, record ? record.hosts :
      undefined);
    if (host.kind !== 'id') {
      const refusal = this.hostRefusal(host);
      logger.debug("Leaving AgentHolds.restore(). Host.");
      return refusal || this.refuse(AgentHolds.CODE_NOT_HOST, NOT_HOST);
    }
    const actor = this.actorOf(caller);
    if (!actor) {
      const refusal = this.refuse(AgentHolds.CODE_CALLER, NAME_CALLER);
      logger.debug("Leaving AgentHolds.restore(). No caller.");
      return refusal;
    }
    if (!row.places.length) {
      logger.debug("Leaving AgentHolds.restore(). Cleared already.");
      return this.refuse(AgentHolds.CODE_CLEARED, NOT_HELD);
    }
    const seen = row.places.slice().sort().join(' ');
    const claimed = await this.claimRestore(holdId, seen);
    if (!claimed || claimed.ok !== true) {
      logger.debug("Leaving AgentHolds.restore(). Not claimed.");
      return claimed && claimed.reason === 'used'
        ? this.refuse(AgentHolds.CODE_AGAIN, AGAIN)
        : this.refuse(AgentHolds.CODE_UNCONFIRMED, UNCONFIRMED);
    }
    // The row as it is after the wait. One that was placed again is a
    // hold this caller has not reviewed.
    const now = this.deps.holds.get(holdId);
    if (!now || now.places.slice().sort().join(' ') !== seen) {
      logger.debug("Leaving AgentHolds.restore(). Changed.");
      return this.refuse(AgentHolds.CODE_AGAIN, AGAIN);
    }
    const self = this;
    let written: HoldRow | null = null;
    try {
      written = this.deps.holds.change(holdId, function (copy) {
        copy.lifted = copy.lifted.concat(copy.places).slice(-LIFTED_CAP);
        copy.places = [];
        self.touch(copy, 'restore', actor,
          self.text(record && record.reason));
      }) as HoldRow;
    } catch (e) {
      logger.debug("Caught in AgentHolds.restore(): " +
        ((e && (e as Error).message) || e));
    }
    if (!written) {
      // Nothing was restored, so the claim is given back: the next request
      // may try at once.
      await this.deps.claims.release(claimed.handle);
      logger.debug("Leaving AgentHolds.restore(). Not written.");
      return this.refuse(AgentHolds.CODE_UNCONFIRMED, UNCONFIRMED);
    }
    const out: PlaceOk = { ok: true, hold: this.copy(written) };
    // The status read was the row's. A signal or a hook that throws does
    // not undo the restore.
    this.announce('hold-restored', out.hold, actor);
    logger.debug("Leaving AgentHolds.restore().");
    return out;
  }

  /**
   * Takes the restore of the places this caller saw, once for the whole
   * cluster.
   *
   * @param holdId - the hold
   * @param places - the marks on it, in one order
   * @returns the claim, or null when nobody could be asked
   */
  private async claimRestore(holdId: string, places: string):
      Promise<HoldClaim | null> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.claimRestore().");
    let claimed: HoldClaim | null = null;
    try {
      claimed = await this.deps.claims.claim({
        scope: AgentHolds.CLAIM_SCOPE,
        value: holdId + ' ' + places,
        ttlMs: AgentHolds.CLAIM_MS,
        realm: this.realmNow()
      });
    } catch (e) {
      // Nobody can say whether another node restored it. It stays held.
      logger.debug("Caught in AgentHolds.claimRestore(): " +
        ((e && (e as Error).message) || e));
    }
    logger.debug("Leaving AgentHolds.claimRestore(). " +
      !!(claimed && claimed.ok));
    return claimed;
  }

  /**
   * Whether this place is the one that tells people. Two nodes that hold
   * the same person at once each store a mark, and one of them tells.
   * Where nobody can say, this one does: told twice is better than not.
   *
   * @param holdId - the hold
   * @param lifted - the marks lifted before it, which the last restore set
   * @returns whether to tell
   */
  private async firstToTell(holdId: string, lifted: string):
      Promise<boolean> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.firstToTell().");
    let yes = true;
    try {
      const claimed = await this.deps.claims.claim({
        scope: AgentHolds.PLACE_SCOPE,
        value: holdId + ' ' + lifted,
        ttlMs: AgentHolds.PLACE_CLAIM_MS,
        realm: this.realmNow()
      });
      yes = claimed.ok === true || claimed.reason !== 'used';
    } catch (e) {
      logger.debug("Caught in AgentHolds.firstToTell(): " +
        ((e && (e as Error).message) || e));
    }
    logger.debug("Leaving AgentHolds.firstToTell(). " + yes);
    return yes;
  }

  /**
   * Whether this agent may proceed on this host. A missing host, a
   * host that is not in `hosts`, a held agent, and an unknown hold id
   * are refusals. A cleared hold is not a hold.
   *
   * @param query - `agentId`, `hostId`, `hosts`, and `at`
   * @returns not held, or one sentence
   */
  check(query: unknown): CheckOk | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.check().");
    const record = this.recordOf(query);
    const host = this.hostOf(record ? record.hostId : undefined,
      record ? record.hosts : undefined);
    if (host.kind !== 'id') {
      const refusal = this.hostRefusal(host);
      logger.debug("Leaving AgentHolds.check(). Host.");
      return refusal || this.refuse(AgentHolds.CODE_HOST, NAME_HOST);
    }
    const agentId = record ? this.text(record.agentId) : '';
    if (!agentId) {
      const refusal = this.refuse(AgentHolds.CODE_AGENT, NAME_AGENT);
      logger.debug("Leaving AgentHolds.check(). No agent.");
      return refusal;
    }
    const userId = record ? this.text(record.userId) : '';
    const holdId = record ? this.text(record.holdId) : '';
    let named: HoldRow | null = null;
    if (holdId) {
      named = this.deps.holds.get(holdId);
      if (!named) {
        const refusal = this.refuse(AgentHolds.CODE_NO_HOLD, NO_HOLD);
        logger.debug("Leaving AgentHolds.check(). Unknown hold.");
        return refusal;
      }
    }
    const person = userId ? this.deps.person(userId) : '';
    if (userId && !person) {
      logger.debug("Leaving AgentHolds.check(). Nobody by that name.");
      return this.refuse(AgentHolds.CODE_UNRESOLVED, UNRESOLVED);
    }
    if (this.covered(host.key, person)) {
      const refusal = this.refuse(AgentHolds.CODE_HELD, HELD);
      logger.debug("Leaving AgentHolds.check(). Held.");
      return refusal;
    }
    let status: 'cleared' | 'none' = 'none';
    let answered: string | null = null;
    if (named && named.hostKey === host.key) {
      answered = named.id;
      if (!named.places.length) {
        status = 'cleared';
      }
    }
    const out: CheckOk = {
      ok: true,
      held: false,
      status: status,
      holdId: answered,
      at: this.deps.now()
    };
    logger.debug("Leaving AgentHolds.check().");
    return out;
  }

  /**
   * One hold in this realm.
   * An unknown id is a refusal, not an empty hold.
   *
   * @param id - the hold id
   * @returns the hold, or one sentence
   */
  get(id: unknown): GetOk | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.get().");
    const holdId = this.text(id);
    if (!holdId) {
      const refusal = this.refuse(AgentHolds.CODE_HOLD, NAME_HOLD);
      logger.debug("Leaving AgentHolds.get(). No id.");
      return refusal;
    }
    const row = this.deps.holds.get(holdId);
    if (!row) {
      const refusal = this.refuse(AgentHolds.CODE_NO_HOLD, NO_HOLD);
      logger.debug("Leaving AgentHolds.get(). Unknown.");
      return refusal;
    }
    const out: GetOk = { ok: true, hold: this.copy(row) };
    logger.debug("Leaving AgentHolds.get().");
    return out;
  }

  /**
   * A page of the realm's holds, held ones first and of each the one filed
   * last first. Only the rows of the page are read.
   *
   * @param asked - `hosts`, the ids of the hosts, or null for every host's;
   *   `userId`, one person as `check()` takes them, or ''; `state`, held,
   *   cleared or ''; and `exceptHosts`, the hosts whose holds are left out
   *   (#3523: those whose own Agent Supervisors are somebody else), each read
   *   off the hosts' index
   * @param offset - the first row; one past the end answers the last page
   * @param limit - the most rows
   * @returns the holds and how many match
   */
  list(asked: { hosts: string[] | null, userId: string, state: string,
      exceptHosts?: string[] },
      offset = 0, limit: number = AgentHolds.LIST_CAP):
      { ok: true, holds: HoldView[], total: number } {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.list().");
    const named = this.text(asked.userId);
    // One nobody knows matches nothing, never everything.
    const user = named &&
      (this.deps.person(named) || named).toLowerCase();
    const held = new Set(holds.keys('held'));
    let keys = user ? holds.keys('user:' + user) :
      holds.keys('released').concat(Array.from(held));
    if (asked.hosts) {
      const at = new Set(([] as string[]).concat(...asked.hosts.map(
        (one) => holds.keys('host:' + this.text(one).toLowerCase()))));
      keys = user ? keys.filter((key) => at.has(key)) : Array.from(at);
    }
    if (asked.exceptHosts && asked.exceptHosts.length) {
      const out = new Set(([] as string[]).concat(...asked.exceptHosts.map(
        (one) => holds.keys('host:' + this.text(one).toLowerCase()))));
      keys = keys.filter((key) => !out.has(key));
    }
    const down = keys.slice().reverse();
    const match = (asked.state === 'cleared' ? [] :
      down.filter((key) => held.has(key))).concat(asked.state === 'held' ?
      [] : down.filter((key) => !held.has(key)));
    const total = !asked.state || asked.state === 'held' ||
      asked.state === 'cleared' ? match.length : 0;
    const from = offset < total ? offset :
      Math.max(0, Math.ceil(total / limit) - 1) * limit;
    const shown: HoldView[] = [];
    match.slice(from, total ? from + limit : from).forEach((key) => {
      const row = holds.get(key);
      if (row) {
        shown.push(this.copy(row));
      }
    });
    logger.debug("Leaving AgentHolds.list(). " + shown.length);
    return { ok: true, holds: shown, total: total };
  }

  /**
   * Whether a hold is in force at this host, for anybody. The host
   * register asks it before a host is deleted or moved. It reads one
   * index.
   *
   * @param hostId - the host
   * @returns true while one person at least is held there
   */
  inForceAt(hostId: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.inForceAt().");
    const yes = this.covered(this.text(hostId).toLowerCase(), '');
    logger.debug("Leaving AgentHolds.inForceAt(). " + yes);
    return yes;
  }

  /**
   * Drops a deleted host's cleared holds. Its id is never used again, so
   * they hold nobody and would only take up room. A hold in force stays: a
   * host is not deleted while one is (`agent_hosts.ts`), so one here was
   * placed while the delete was under way, on this node or another, and
   * the agents issued on the host stay stopped by it until it is lifted.
   *
   * @param hostId - the host an administrator deleted
   * @returns how many holds in force it kept
   */
  forgetHost(hostId: string): number {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.forgetHost().");
    let kept = 0;
    holds.keys('host:' + this.text(hostId).toLowerCase())
      .forEach(function (id) {
        const row = holds.get(id);
        if (row && row.places.length) {
          kept += 1;
        } else {
          holds.remove(id);
        }
      });
    logger.debug("Leaving AgentHolds.forgetHost(). " + kept);
    return kept;
  }

  /**
   * Tells the emitter and the notify hook. The hold is already
   * stored. The subject is the user the hold covers. The actor is
   * the caller argument. Neither throw fails the act.
   *
   * @param kind - hold-placed or hold-restored
   * @param hold - the stored hold
   * @param actor - the authenticated caller
   */
  private announce(kind: 'hold-placed' | 'hold-restored',
      hold: HoldView, actor: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.announce().");
    try {
      this.deps.signals.emit({
        type: kind,
        subject: hold.userId,
        holdId: hold.id,
        hostId: hold.hostId,
        realm: hold.realm
      });
    } catch (e) {
      // The hold is already stored. A transmitter that throws is
      // recorded and does not fail place or restore.
      logger.debug("Caught in AgentHolds.announce(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      this.deps.notify({ kind: kind, hold: hold, actor: actor });
    } catch (e) {
      // Telling people is not the act, and the hold stays. `announce()`
      // of the notices records what it could not do and does not throw,
      // so this is the hook itself.
      logger.warn(this.deps.errorCodes.tag('STS-AGENT-0462') +
        'agent holds: nobody was told of ' + kind + ': ' +
        ((e && (e as Error).message) || e));
    }
    logger.debug("Leaving AgentHolds.announce().");
  }

  /**
   * A refusal. The code is marked on the result and is not one of
   * its enumerable fields.
   *
   * @param code - the operator's code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refusal {
    const { log: logger, errorCodes: codes } = this.deps;
    logger.debug("Entering AgentHolds.refuse().");
    const out: Refusal = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    logger.warn(codes.tag(code) + 'agent holds: ' + sentence);
    logger.debug("Leaving AgentHolds.refuse().");
    return out;
  }

  /**
   * The place, or the first thing wrong with it. The actor is not
   * read off the body.
   *
   * @param body - the place body
   * @param caller - the authenticated caller
   * @returns the fields, or a refusal
   */
  private readPlace(body: unknown, caller: unknown): PlaceReady | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.readPlace().");
    const record = this.recordOf(body);
    const host = this.hostOf(record ? record.hostId : undefined,
      record ? record.hosts : undefined);
    if (host.kind !== 'id') {
      const refusal = this.hostRefusal(host);
      logger.debug("Leaving AgentHolds.readPlace(). Host.");
      return refusal || this.refuse(AgentHolds.CODE_HOST, NAME_HOST);
    }
    const userId = record ? this.text(record.userId) : '';
    if (!userId) {
      const refusal = this.refuse(AgentHolds.CODE_USER, NAME_USER);
      logger.debug("Leaving AgentHolds.readPlace(). No user.");
      return refusal;
    }
    const actor = this.actorOf(caller);
    if (!actor) {
      const refusal = this.refuse(AgentHolds.CODE_CALLER, NAME_CALLER);
      logger.debug("Leaving AgentHolds.readPlace(). No caller.");
      return refusal;
    }
    const ready: PlaceReady = {
      ok: true,
      userId: userId,
      hostId: host.id,
      hostKey: host.key,
      actor: actor,
      reason: this.text(record && record.reason)
    };
    logger.debug("Leaving AgentHolds.readPlace().");
    return ready;
  }

  /**
   * The host the list actually names, or why it cannot be used.
   * A missing list is not "no restriction".
   *
   * @param hostId - the id the caller claims
   * @param hosts - `{ id }` objects from the server
   * @returns the list's id, or a kind of refusal
   */
  private hostOf(hostId: unknown, hosts: unknown): HostRead {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.hostOf().");
    let read: HostRead = { kind: 'name' };
    if (typeof hostId !== 'string') {
      if (hostId !== undefined && hostId !== null) {
        read = { kind: 'text' };
      }
    } else {
      const raw = hostId.trim();
      if (!raw || raw.length > AgentHolds.TEXT_CAP) {
        read = raw ? { kind: 'text' } : { kind: 'name' };
      } else if (!Array.isArray(hosts)) {
        read = { kind: 'list' };
      } else {
        read = this.matchHost(raw, hosts);
      }
    }
    logger.debug("Leaving AgentHolds.hostOf().");
    return read;
  }

  /**
   * The first `{ id }` whose id matches without case. A list that
   * has no host object is free text. A list of objects that does
   * not contain the id is not that host.
   *
   * @param raw - the trimmed host id
   * @param hosts - the caller's list
   * @returns the hit, free text, or a miss
   */
  private matchHost(raw: string, hosts: unknown[]): HostRead {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.matchHost().");
    const key = raw.toLowerCase();
    let sawObject = false;
    let found = '';
    for (let i = 0; i < hosts.length; i += 1) {
      const entry = hosts[i];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        continue;
      }
      sawObject = true;
      const id = this.text((entry as Record<string, unknown>).id);
      if (id && id.toLowerCase() === key) {
        found = id;
        break;
      }
    }
    let read: HostRead = { kind: 'miss' };
    if (found) {
      read = { kind: 'id', id: found, key: found.toLowerCase() };
    } else if (!sawObject && hosts.length > 0) {
      read = { kind: 'text' };
    }
    logger.debug("Leaving AgentHolds.matchHost().");
    return read;
  }

  /**
   * The refusal for a host that is not an id in the list. A hit has
   * no refusal.
   *
   * @param read - what `hostOf` decided
   * @returns the refusal, or null when the host is usable
   */
  private hostRefusal(read: HostRead): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.hostRefusal().");
    let out: Refusal | null = null;
    if (read.kind === 'name') {
      out = this.refuse(AgentHolds.CODE_HOST, NAME_HOST);
    } else if (read.kind === 'list') {
      out = this.refuse(AgentHolds.CODE_HOSTS, NAME_HOSTS);
    } else if (read.kind === 'text') {
      out = this.refuse(AgentHolds.CODE_TEXT, NAME_TEXT);
    } else if (read.kind === 'miss') {
      out = this.refuse(AgentHolds.CODE_NOT_HOST, NOT_HOST);
    }
    logger.debug("Leaving AgentHolds.hostRefusal().");
    return out;
  }

  /**
   * Whether `hosts` is a list this module can match against. A
   * missing list and a list of free text are refusals. An empty
   * list is still a list: the id match then fails closed.
   *
   * @param hosts - the caller's host list
   * @returns a refusal, or null when the list is usable
   */
  private listProblem(hosts: unknown): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.listProblem().");
    let out: Refusal | null = null;
    if (!Array.isArray(hosts)) {
      out = this.refuse(AgentHolds.CODE_HOSTS, NAME_HOSTS);
    } else if (hosts.length > 0 && !this.hasHostObject(hosts)) {
      out = this.refuse(AgentHolds.CODE_TEXT, NAME_TEXT);
    }
    logger.debug("Leaving AgentHolds.listProblem().");
    return out;
  }

  /**
   * Whether the list contains at least one `{ id }` object. Strings
   * in the list are free text and do not count.
   *
   * @param hosts - a list
   * @returns true when one entry is a host object
   */
  private hasHostObject(hosts: unknown[]): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.hasHostObject().");
    let saw = false;
    for (let i = 0; i < hosts.length; i += 1) {
      const entry = hosts[i];
      if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
        saw = true;
        break;
      }
    }
    logger.debug("Leaving AgentHolds.hasHostObject().");
    return saw;
  }

  /**
   * The authenticated caller's name. A string is that name. An
   * object uses `name`, then `sub`. The body is not consulted.
   *
   * @param caller - the argument beside the body
   * @returns the actor, or ''
   */
  private actorOf(caller: unknown): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.actorOf().");
    let actor = '';
    if (typeof caller === 'string') {
      actor = this.text(caller);
    } else if (caller && typeof caller === 'object' &&
        !Array.isArray(caller)) {
      const record = caller as Record<string, unknown>;
      actor = this.text(record.name);
      if (!actor) {
        actor = this.text(record.sub);
      }
    }
    logger.debug("Leaving AgentHolds.actorOf().");
    return actor;
  }

  /**
   * A trimmed string, or '' when the value is not one, or is longer
   * than the text cap.
   *
   * @param value - the candidate
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.text().");
    let out = '';
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (trimmed.length > 0 && trimmed.length <= AgentHolds.TEXT_CAP) {
        out = trimmed;
      }
    }
    logger.debug("Leaving AgentHolds.text().");
    return out;
  }

  /**
   * The argument, when it is a plain object.
   *
   * @param value - the caller's argument
   * @returns the record, or null
   */
  private recordOf(value: unknown): Record<string, unknown> | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.recordOf().");
    let out: Record<string, unknown> | null = null;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out = value as Record<string, unknown>;
    }
    logger.debug("Leaving AgentHolds.recordOf().");
    return out;
  }

  /**
   * The ambient realm. A body cannot name a different one.
   *
   * @returns the realm id, or ''
   */
  private realmNow(): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.realmNow().");
    const id = this.deps.realms.currentId();
    let out = '';
    if (typeof id === 'string') {
      out = id;
    } else if (id !== undefined && id !== null) {
      out = String(id);
    }
    logger.debug("Leaving AgentHolds.realmNow().");
    return out;
  }

  /**
   * The one id a user's hold on a host has. The digest keeps the name
   * out of it.
   *
   * @param person - who, as `HoldDeps.person()` answered it
   * @param hostKey - the host id, lower case
   * @returns the id
   */
  private idOf(person: string, hostKey: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.idOf().");
    const out = stsCrypto.digest('sha256',
      JSON.stringify([person.toLowerCase().replace(/\s*,\s*/g, ','),
        hostKey]), 'base64url');
    logger.debug("Leaving AgentHolds.idOf().");
    return String(out);
  }

  /**
   * Whether this user is held on this host. With no user named, any hold on
   * the host answers yes.
   *
   * @param hostKey - the host id, lower case
   * @param person - who, or '' when the check did not name one
   * @returns true when held
   */
  private covered(hostKey: string, person: string): boolean {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.covered().");
    let yes = false;
    if (person) {
      const row = holds.get(this.idOf(person, hostKey));
      yes = !!row && row.places.length > 0;
    } else {
      yes = holds.count('held:' + hostKey) > 0;
    }
    logger.debug("Leaving AgentHolds.covered(). " + yes);
    return yes;
  }

  /**
   * The standing approvals under a hold, or null when their register cannot
   * be read. A hold is answered either way.
   *
   * @param row - the hold
   * @returns the ids, or null
   */
  private approvalsUnder(row: HoldRow): string[] | null {
    const { log: logger, errorCodes: codes } = this.deps;
    logger.debug("Entering AgentHolds.approvalsUnder().");
    let ids: string[] | null = null;
    try {
      ids = this.deps.standing(row.person, row.hostId);
    } catch (e) {
      logger.warn(codes.tag(AgentHolds.CODE_STANDING) + 'agent holds: the ' +
        'standing approvals under a hold could not be read: ' +
        ((e && (e as Error).message) || e));
    }
    logger.debug("Leaving AgentHolds.approvalsUnder().");
    return ids;
  }

  /**
   * Room for one more hold. At the cap the hold cleared longest ago is
   * dropped. A hold still in place is never dropped.
   *
   * @returns false when every hold is in place
   */
  private makeRoom(): boolean {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.makeRoom().");
    let room = holds.size() < AgentHolds.HOLD_CAP;
    if (!room) {
      const cleared = holds.keys('cleared');
      if (cleared.length) {
        holds.remove(cleared[0]);
        room = true;
      }
    }
    logger.debug("Leaving AgentHolds.makeRoom(). " + room);
    return room;
  }

  /**
   * Records who acted and the status after the change. The actor is
   * the one just resolved, never a field of the body.
   *
   * @param row - the hold
   * @param action - place or restore
   * @param actor - the authenticated caller
   */
  private touch(row: HoldRow, action: 'place' | 'restore',
      actor: string, reason: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.touch().");
    // In the order of their names: `mergeHold()` tells two copies of one
    // event by its JSON.
    row.events.push({
      action: action,
      actor: actor,
      at: this.deps.now(),
      reason: reason,
      status: row.places.length ? 'held' : 'cleared'
    });
    while (row.events.length > AgentHolds.EVENT_CAP) {
      row.events.shift();
    }
    logger.debug("Leaving AgentHolds.touch().");
  }

  /**
   * A copy, with the standing approvals under the hold. Mutating it does
   * not change the row.
   *
   * @param row - the stored row
   * @returns the same fields
   */
  private copy(row: HoldRow): HoldView {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.copy().");
    const events: HoldEvent[] = [];
    for (let i = 0; i < row.events.length; i += 1) {
      const event = row.events[i];
      events.push({
        action: event.action,
        actor: event.actor,
        at: event.at,
        status: event.status,
        reason: event.reason || ''
      });
    }
    const last = events[events.length - 1];
    const out: HoldView = {
      id: row.id,
      realm: row.realm,
      userId: this.deps.dnOf(row.person) || row.person,
      hostId: row.hostId,
      status: row.places.length ? 'held' : 'cleared',
      actor: last ? last.actor : '',
      standingApprovalIds: this.approvalsUnder(row),
      events: events
    };
    logger.debug("Leaving AgentHolds.copy().");
    return out;
  }

}

const agentHolds = new AgentHolds();

export = agentHolds;
