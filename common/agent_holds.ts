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
// RESTORE READS THE ROW. A status on the body does not. A cleared
// hold stays cleared. Place may hold it again afterwards; that is a
// new place, not a restore.
//
// STANDING-APPROVAL IDS LIVE ON THE HOLD. Place unions ids it is
// given and never drops one already stored. Restore returns that
// same list. Neither call is a delete.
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
// that names the user reads one key. A check that names no user asks
// the index: the holds on the host that cover every agent, and the ones
// that list this agent. Neither walks the holds.
//
// A RESTORE CLEARS THE PLACES IT SAW. Each place adds a random mark to
// the row, and a restore lifts the marks on it. The row is held while
// one mark is not lifted. So a restore on one node cannot lift a hold
// that another node was placing at the same time.
//
// USERS AND AGENTS ARE COMPARED BY WHO THEY ARE. A username and the
// DN of the same person are one user, and an agent's URN and its DN are
// one agent, so a hold is not avoided by another spelling. A name the
// directory does not know is compared as text, without case.
//
// A FULL REALM NEVER LIFTS A HOLD. At the cap the oldest cleared rows
// make room. When every row is held the place is refused and says so,
// because the other answer is to release somebody's agents silently.
//
// PLACE AND RESTORE EMIT A SIGNAL. The types are `hold-placed` and
// `hold-restored`. The emitter is a dependency. The production
// instance uses the `agent_signals` module singleton, so a discarded
// hold shares that inbox's block map with token use. The singleton
// is constructed with no sender: `emit` queues, and this module does
// not call `transmit` or require `ssf.ts`. A store built with no
// signals argument still gets a private emitter whose sender does
// nothing, so a missing transmitter cannot throw into the act. A
// throw from `emit` is logged and the act still succeeds.
//
// NOTIFY THE USER AND ONE ADMINISTRATOR. After the row is stored,
// `deps.notify` mails the affected user and one realm administrator
// through `Mail.send`. Each recipient is a directory username: the
// uid of a distinguished name, or a plain username. An address on
// the body is not read, and a raw address is not mailed. A
// distinguished name with no uid is skipped, and the reason is
// logged. The actor is the caller argument. A mail failure is logged
// and does not undo the hold. It does not throw.
//
// A library. It registers no route. Standing approvals are kept.
// The codes are marked on the refusal and are not sent.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import nodeCrypto = require('crypto');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import stsCrypto = require('./crypto');
import AgentStore = require('./agent_store');
import agentSignals = require('../ssf/agent_signals');

const log = bunyan.createLogger({
  name: 'sts-agent-holds',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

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

const FULL = 'This realm has no room for another hold. Restore one ' +
  'first.';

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
  subject: string;
  realm: string;
}

interface HoldSignal {
  emit(body: HoldSignalBody): unknown;
}

interface HoldMailRequest {
  username: string;
  template: string;
  values?: { [key: string]: string };
  via?: string;
  actor?: string;
}

interface HoldMail {
  send(req: HoldMailRequest): { ok?: boolean };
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
  mail: HoldMail;
  administrators(): string[];
  notify(notice: HoldNotice): void;
  /** Who a user id is, spelled one way. '' when nobody is known. */
  person(userId: string): string;
  holds: AgentStore<HoldRow>;
}

interface HoldEvent {
  action: 'place' | 'restore';
  actor: string;
  at: number;
  status: 'held' | 'cleared';
}

interface HoldRow {
  id: string;
  realm: string;
  userId: string;
  hostId: string;
  hostKey: string;
  /** Places not lifted. The row is held while there is one. */
  places: string[];
  /** Places a restore lifted, the newest last. */
  lifted: string[];
  agentIds: string[];
  /** `agentIds`, spelled one way. What the index files. */
  agentKeys: string[];
  allAgents: boolean;
  standingApprovalIds: string[];
  events: HoldEvent[];
}

interface HoldView {
  id: string;
  realm: string;
  userId: string;
  hostId: string;
  status: 'held' | 'cleared';
  actor: string;
  agentIds: string[];
  standingApprovalIds: string[];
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
  standingApprovalIds: string[];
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
  agentIds: unknown;
  oneAgent: string;
  approvals: unknown;
  namedAgents: boolean;
}

/** Events kept on one hold. Older ones are dropped. */
const EVENT_CAP = 100;

/** Lifted marks kept on one hold, for a node still holding them. */
const LIFTED_CAP = 100;

/**
 * What two processes' copies of one hold become. A mark either side
 * lifted is lifted; every other mark stands. The agents, the approvals
 * and the events are both sides'.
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
    agentIds: AgentStore.union(mine.agentIds, theirs.agentIds),
    agentKeys: AgentStore.union(mine.agentKeys, theirs.agentKeys),
    allAgents: mine.allAgents || theirs.allAgents,
    standingApprovalIds: AgentStore.union(mine.standingApprovalIds,
      theirs.standingApprovalIds),
    events: events.slice(-EVENT_CAP)
  });
  log.debug("Leaving mergeHold().");
  return out;
}

const HOLD_ROWS = {
  persist: 'agents.holds',
  indexBy: function (row: HoldRow): string[] {
    if (!row.places.length) {
      return ['cleared', 'host:' + row.hostKey];
    }
    return ['host:' + row.hostKey].concat(row.allAgents
      ? ['every:' + row.hostKey]
      : row.agentKeys.map(function (key) {
        return 'agent:' + row.hostKey + ' ' + key;
      }));
  },
  mergeRow: mergeHold
};

const sharedHolds = AgentStore.shared<HoldRow>(HOLD_ROWS);

/**
 * Restriction holds for one user on one agent host (#3028).
 *
 * Every instance reads the rows all processes share, unless a test
 * gives it a store of its own. A successful place or restore
 * emits a signal and mails the affected user and one administrator.
 * The actor on that message is the caller. A mail failure does not
 * undo the hold, and this module writes no audit row of its own.
 */
class AgentHolds {
  /** Holds in one realm, held and cleared. */
  static readonly HOLD_CAP = 10000;

  /** Standing-approval ids on one hold. Further ids are not added. */
  static readonly APPROVAL_CAP = 1000;

  /** Agents one hold lists. A longer list holds every agent instead. */
  static readonly AGENT_CAP = 1000;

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

  /** The notice. Not `administrator-alert`. */
  static readonly HOLD_PLACED = 'agent-hold-placed';

  static readonly HOLD_RESTORED = 'agent-hold-restored';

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
   * Logs the notice, then mails the user and one administrator. The
   * hold is already stored. A logger problem and a mail problem are
   * recorded and are not a throw.
   *
   * @param notice - the hold, the kind, and the caller who acted
   * @param logger - where a skipped recipient is recorded
   * @param mailer - `Mail.send`, by directory username
   * @param administrators - the realm's Admin Write usernames
   */
  private static defaultNotify(notice: HoldNotice, logger: HoldLog,
      mailer: HoldMail, administrators: () => string[]): void {
    log.debug("Entering AgentHolds.defaultNotify().");
    try {
      const hold = notice && notice.hold;
      const user = hold && typeof hold.userId === 'string' ?
        hold.userId : '';
      const actor = notice && typeof notice.actor === 'string' ?
        notice.actor : '';
      const kind = notice && typeof notice.kind === 'string' ?
        notice.kind : '';
      log.info('Notifying the user ' + user +
        ' and an administrator of ' + kind + ' by ' + actor + '.');
    } catch (e) {
      // The hold is already stored. A logger problem must not skip
      // the notice, and must not become a failed place or restore.
      log.debug("Caught in AgentHolds.defaultNotify(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      AgentHolds.mailHold(notice, logger, mailer, administrators);
    } catch (e) {
      // The hold is already stored. mailHold records a send that
      // throws. A throw past that still must not undo the act.
      log.debug("Caught in AgentHolds.defaultNotify(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHolds.defaultNotify().");
  }

  /**
   * The uid on a distinguished name, or a plain directory username.
   * An address is not a username `Mail.send` may take, and a
   * distinguished name with no uid is not mailed.
   *
   * @param userId - the hold's user, or one roster entry
   * @param logger - where the skip is recorded, without the address
   * @returns the username, or ''
   */
  private static directoryUsername(userId: string,
      logger: HoldLog): string {
    logger.debug("Entering AgentHolds.directoryUsername().");
    const raw = typeof userId === 'string' ? userId.trim() : '';
    if (!raw) {
      logger.debug("Leaving AgentHolds.directoryUsername(). " +
        "Not a directory username.");
      return '';
    }
    if (raw.indexOf('=') >= 0) {
      const matched = /^uid=([^,]+)/i.exec(raw);
      const uid = matched && matched[1] ? matched[1] : '';
      let out = '';
      if (uid && uid.indexOf('@') < 0 && !/\s/.test(uid)) {
        out = uid;
      }
      logger.debug("Leaving AgentHolds.directoryUsername(). " +
        (out ? 'Resolved.' : 'No uid on the distinguished name.'));
      return out;
    }
    if (raw.indexOf('@') >= 0 || /\s/.test(raw)) {
      logger.debug("Leaving AgentHolds.directoryUsername(). " +
        "Not a directory username.");
      return '';
    }
    logger.debug("Leaving AgentHolds.directoryUsername(). Plain.");
    return raw;
  }

  /**
   * The first roster entry that is a directory username. Later
   * entries are not mailed. An address on the roster is skipped.
   *
   * @param administrators - the realm's Admin Write usernames
   * @param logger - where a skip is recorded
   * @returns one username, or ''
   */
  private static oneAdministrator(administrators: () => string[],
      logger: HoldLog): string {
    logger.debug("Entering AgentHolds.oneAdministrator().");
    const roster = administrators() || [];
    let out = '';
    for (let i = 0; i < roster.length; i += 1) {
      const name = AgentHolds.directoryUsername(
        String(roster[i] || ''), logger);
      if (name) {
        out = name;
        break;
      }
    }
    logger.debug("Leaving AgentHolds.oneAdministrator(). " +
      (out ? 'One.' : 'None.'));
    return out;
  }

  /**
   * Mails the affected user, when that id is a directory username,
   * and one administrator. The actor is the caller on the notice.
   * The body is not read. A failure is logged per recipient and is
   * not a throw, so the hold stays.
   *
   * @param notice - the hold, the kind, and the caller who acted
   * @param logger - where a skip or a refusal is recorded
   * @param mailer - `Mail.send`, by directory username
   * @param administrators - the realm's Admin Write usernames
   */
  private static mailHold(notice: HoldNotice, logger: HoldLog,
      mailer: HoldMail, administrators: () => string[]): void {
    logger.debug("Entering AgentHolds.mailHold().");
    const hold = notice && notice.hold;
    const userId = hold && typeof hold.userId === 'string' ?
      hold.userId : '';
    const actor = notice && typeof notice.actor === 'string' ?
      notice.actor : '';
    const host = hold && typeof hold.hostId === 'string' ?
      hold.hostId : '';
    const restored = notice && notice.kind === 'hold-restored';
    const template = restored ? AgentHolds.HOLD_RESTORED :
      AgentHolds.HOLD_PLACED;
    const userName = AgentHolds.directoryUsername(userId, logger);
    let admin = '';
    try {
      admin = AgentHolds.oneAdministrator(administrators, logger);
    } catch (e) {
      // The roster is a dependency. A throw there skips the
      // administrator and still tries the user.
      logger.debug("Caught in AgentHolds.mailHold(): " +
        ((e && (e as Error).message) || e));
      admin = '';
    }
    const names: string[] = [];
    if (userName) {
      names.push(userName);
    } else {
      logger.debug("AgentHolds.mailHold(): the user was skipped. " +
        "No directory username.");
    }
    if (admin && names.indexOf(admin) < 0) {
      names.push(admin);
    }
    const values: { [key: string]: string } = {
      user: userName || 'the user',
      actor: actor,
      host: host
    };
    for (let i = 0; i < names.length; i += 1) {
      const username = names[i];
      try {
        const sent = mailer.send({
          username: username,
          template: template,
          values: values,
          via: 'a restriction hold',
          actor: actor
        });
        if (!sent || sent.ok !== true) {
          logger.debug("AgentHolds.mailHold(): the notice did " +
            "not queue.");
        }
      } catch (e) {
        // One recipient's failure must not skip the other, and
        // must not undo the hold.
        logger.debug("Caught in AgentHolds.mailHold(): " +
          ((e && (e as Error).message) || e));
      }
    }
    logger.debug("Leaving AgentHolds.mailHold().");
  }

  /**
   * The real mail channel. Loaded here so a test that replaces
   * `mail` does not construct it, and so loading this file does not
   * pull the channel in.
   *
   * @param req - a directory username and the notice
   * @returns what `Mail.send` answered
   */
  private static sendHold(req: HoldMailRequest): { ok?: boolean } {
    log.debug("Entering AgentHolds.sendHold().");
    const channel = require('./mail');
    const sent = channel.send(req);
    log.debug("Leaving AgentHolds.sendHold().");
    return sent;
  }

  /**
   * Usernames on the realm's Admin Write roster. One notice uses the
   * first that resolves. A roster problem is an empty list.
   *
   * @returns the present usernames, or []
   */
  private static realmAdministrators(): string[] {
    log.debug("Entering AgentHolds.realmAdministrators().");
    let names: string[] = [];
    try {
      const rbac = require('../admin-ui/admin_rbac');
      const roster = rbac.rosterFor('write');
      const members = (roster && roster.members) || [];
      names = members.filter(function (member: {
        present?: boolean;
        username?: string;
      }): boolean {
        return !!(member && member.present && member.username);
      }).map(function (member: { username?: string }): string {
        return String(member.username);
      });
    } catch (e) {
      // No directory, or the roster could not be read. The user
      // can still be told. The hold is already stored.
      log.debug("Caught in AgentHolds.realmAdministrators(): " +
        ((e && (e as Error).message) || e));
      names = [];
    }
    log.debug("Leaving AgentHolds.realmAdministrators().");
    return names;
  }

  /**
   * An emitter whose sender does nothing. `emit` queues. A missing
   * transmitter must not throw into place or restore.
   *
   * @returns the emitter
   */
  private static defaultSignals(): HoldSignal {
    log.debug("Entering AgentHolds.defaultSignals().");
    const ctor = agentSignals.constructor as new (options?: {
      sender?: () => void;
      log?: HoldLog;
    }) => HoldSignal;
    const emitter = new ctor({
      log: log,
      sender: function (): void {
        // No transmitter is wired to a hold. Doing nothing here keeps
        // a missing transmitter from throwing into place or restore.
      }
    });
    log.debug("Leaving AgentHolds.defaultSignals().");
    return emitter;
  }

  /**
   * The logger, the clock, the realm, a random id, the emitter and
   * the notify hook.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): HoldDeps {
    log.debug("Entering AgentHolds.defaultDeps().");
    const mailer: HoldMail = { send: AgentHolds.sendHold };
    const administrators = AgentHolds.realmAdministrators;
    const deps: HoldDeps = {
      log: log,
      errorCodes: errorCodes,
      realms: realms,
      now: function () {
        return Date.now();
      },
      id: function () {
        return nodeCrypto.randomUUID();
      },
      signals: AgentHolds.defaultSignals(),
      mail: mailer,
      administrators: administrators,
      notify: function (notice: HoldNotice): void {
        AgentHolds.defaultNotify(notice, log, mailer,
          administrators);
      },
      person: AgentHolds.personDn,
      holds: sharedHolds
    };
    log.debug("Leaving AgentHolds.defaultDeps().");
    return deps;
  }

  /**
   * The person a user id names in this realm's directory: a username,
   * a DN or a subject. '' when it names nobody, or the directory cannot
   * be read.
   *
   * @param userId - the user, as a caller spelled it
   * @returns the person's DN, or ''
   */
  private static personDn(userId: string): string {
    log.debug("Entering AgentHolds.personDn().");
    let dn = '';
    try {
      const found = require('./agents').person(userId);
      dn = found && found.kind === 'person' ? String(found.dn || '') : '';
    } catch (e) {
      // The id is then compared as text, which still matches the same
      // spelling, so a hold is not lost to a directory failure.
      log.debug("Caught in AgentHolds.personDn(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHolds.personDn().");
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
    const base = AgentHolds.defaultDeps();
    const given = deps || {};
    const logger = given.log || base.log;
    const mailer = given.mail || base.mail;
    const administrators = given.administrators ||
      base.administrators;
    const out: HoldDeps = {
      log: logger,
      errorCodes: given.errorCodes || base.errorCodes,
      realms: given.realms || base.realms,
      now: given.now || base.now,
      id: given.id || base.id,
      signals: given.signals || base.signals,
      mail: mailer,
      administrators: administrators,
      person: given.person || base.person,
      holds: given.holds || base.holds,
      notify: given.notify || function (notice: HoldNotice): void {
        AgentHolds.defaultNotify(notice, logger, mailer,
          administrators);
      }
    };
    log.debug("Leaving AgentHolds.resolveDeps().");
    return out;
  }

  /**
   * Holds every agent acting for the user on the host. The actor is
   * the caller argument. Standing-approval ids already on the hold
   * stay there.
   *
   * @param body - the user, the host id, and the server's host list
   * @param caller - the authenticated administrator or operator
   * @returns the hold, or one sentence
   */
  place(body: unknown, caller: unknown): PlaceOk | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.place().");
    const ready = this.readPlace(body, caller);
    if (ready.ok === false) {
      logger.debug("Leaving AgentHolds.place().");
      return ready;
    }
    const realm = this.realmNow();
    const id = this.idOf(ready.userId, ready.hostKey);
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
        userId: ready.userId,
        hostId: ready.hostId,
        hostKey: ready.hostKey,
        places: [],
        lifted: [],
        agentIds: [],
        agentKeys: [],
        allAgents: !ready.namedAgents,
        standingApprovalIds: [],
        events: []
      });
    }
    const self = this;
    const row = holds.change(id, function (copy) {
      copy.hostId = ready.hostId;
      if (copy.places.length < AgentHolds.PLACE_CAP) {
        copy.places.push(self.deps.id());
      }
      // A later place that names no agent must not narrow a hold that
      // already covers every agent, and must not widen one that listed
      // agents. Omitting the ids leaves that choice as it was stored.
      if (!copy.allAgents && ready.namedAgents) {
        self.nameAgents(copy, ready);
      }
      self.unionIds(copy.standingApprovalIds, ready.approvals,
        AgentHolds.APPROVAL_CAP);
      self.touch(copy, 'place', ready.actor);
    }) as HoldRow;
    const out: PlaceOk = { ok: true, hold: this.copy(row) };
    // The row is stored. A signal or a hook that throws is not a
    // failed place, and the actor is the caller, not the body.
    this.announce('hold-placed', out.hold, ready.actor);
    logger.debug("Leaving AgentHolds.place().");
    return out;
  }

  /**
   * Clears a hold after review. The status read is the row's, not the
   * body's. A cleared hold stays cleared. Standing-approval ids are
   * returned as stored.
   *
   * @param body - the hold id and the server's host list
   * @param caller - the authenticated administrator or operator
   * @returns the hold, or one sentence
   */
  restore(body: unknown, caller: unknown): PlaceOk | Refusal {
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
    const self = this;
    const written = this.deps.holds.change(holdId, function (copy) {
      copy.lifted = copy.lifted.concat(copy.places).slice(-LIFTED_CAP);
      copy.places = [];
      self.touch(copy, 'restore', actor);
    }) as HoldRow;
    const out: PlaceOk = { ok: true, hold: this.copy(written) };
    // The status read was the row's. Approvals are not deleted, and
    // a signal or a hook that throws does not undo the restore.
    this.announce('hold-restored', out.hold, actor);
    logger.debug("Leaving AgentHolds.restore().");
    return out;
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
    if (this.covered(host.key, agentId, userId)) {
      const refusal = this.refuse(AgentHolds.CODE_HELD, HELD);
      logger.debug("Leaving AgentHolds.check(). Held.");
      return refusal;
    }
    let status: 'cleared' | 'none' = 'none';
    let ids: string[] = [];
    let answered: string | null = null;
    if (named && named.hostKey === host.key) {
      answered = named.id;
      if (!named.places.length) {
        status = 'cleared';
        ids = this.copyIds(named.standingApprovalIds);
      }
    }
    const out: CheckOk = {
      ok: true,
      held: false,
      status: status,
      holdId: answered,
      standingApprovalIds: ids,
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
   * The realm's holds, held ones first, for an administrator. The most
   * one call answers is `LIST_CAP`, and `total` says how many there are.
   *
   * @param hostId - one host's holds, or '' for every host's
   * @returns the holds and the count
   */
  list(hostId: string): { ok: true, holds: HoldView[], total: number } {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.list().");
    const key = this.text(hostId).toLowerCase();
    const rows = key ? holds.keys('host:' + key).map(function (id) {
      return holds.get(id) as HoldRow;
    }) : holds.all();
    const ordered = rows.filter(function (row) {
      return row.places.length > 0;
    }).concat(rows.filter(function (row) {
      return !row.places.length;
    }));
    const self = this;
    const shown = ordered.slice(0, AgentHolds.LIST_CAP)
      .map(function (row) {
        return self.copy(row);
      });
    logger.debug("Leaving AgentHolds.list(). " + shown.length);
    return { ok: true, holds: shown, total: rows.length };
  }

  /**
   * Drops a deleted host's holds. Its id is never used again, so they
   * hold nobody and would only take up room.
   *
   * @param hostId - the host an administrator deleted
   */
  forgetHost(hostId: string): void {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.forgetHost().");
    holds.keys('host:' + this.text(hostId).toLowerCase())
      .forEach(function (id) {
        holds.remove(id);
      });
    logger.debug("Leaving AgentHolds.forgetHost().");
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
      // Notification is not the act. A hook that throws is recorded
      // and does not undo the hold. The default hook does not throw.
      // A mail failure is logged inside it and the hold stays.
      logger.debug("Caught in AgentHolds.announce(): " +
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
    const namedAgents = this.namedAgents(record);
    const ready: PlaceReady = {
      ok: true,
      userId: userId,
      hostId: host.id,
      hostKey: host.key,
      actor: actor,
      agentIds: record ? record.agentIds : undefined,
      oneAgent: record ? this.text(record.agentId) : '',
      approvals: record ? record.standingApprovalIds : undefined,
      namedAgents: namedAgents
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
   * True when the body named at least one agent id. An empty list
   * did not: that hold covers every agent for the user.
   *
   * @param record - the place body, or null
   * @returns true when an agent id was named
   */
  private namedAgents(record: Record<string, unknown> | null): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.namedAgents().");
    let named = false;
    if (record && this.text(record.agentId)) {
      named = true;
    }
    const list = record ? record.agentIds : undefined;
    if (!named && Array.isArray(list)) {
      for (let i = 0; i < list.length; i += 1) {
        if (this.text(list[i])) {
          named = true;
          break;
        }
      }
    }
    logger.debug("Leaving AgentHolds.namedAgents().");
    return named;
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
   * The user, spelled one way: the person's DN, or the text itself
   * when the directory knows nobody by it.
   *
   * @param userId - the user, as a caller spelled it
   * @returns the key
   */
  private userKey(userId: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.userKey().");
    const out = (this.deps.person(userId) || userId).toLowerCase()
      .replace(/\s*,\s*/g, ',');
    logger.debug("Leaving AgentHolds.userKey().");
    return out;
  }

  /**
   * The agent, spelled one way: its register id, whether the caller
   * sent the id, its URN or its DN.
   *
   * @param agentId - the agent, as a caller spelled it
   * @returns the key
   */
  private agentKey(agentId: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.agentKey().");
    const lower = agentId.toLowerCase();
    const found = /^urn:uuid:(.+)$/.exec(lower) ||
      /^cn=([^,]+),\s*ou=agents,/.exec(lower);
    logger.debug("Leaving AgentHolds.agentKey().");
    return found ? found[1].trim() : lower;
  }

  /**
   * The one id a user's hold on a host has. The digest keeps the name
   * out of it.
   *
   * @param userId - the user
   * @param hostKey - the host id, lower case
   * @returns the id
   */
  private idOf(userId: string, hostKey: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.idOf().");
    const out = stsCrypto.digest('sha256',
      JSON.stringify([this.userKey(userId), hostKey]), 'base64url');
    logger.debug("Leaving AgentHolds.idOf().");
    return String(out);
  }

  /**
   * Adds the agents a place names. A list longer than the cap holds
   * every agent of the user: an agent left off the list would not be
   * held, and nothing would say so.
   *
   * @param row - the copy being written
   * @param ready - the place
   */
  private nameAgents(row: HoldRow, ready: PlaceReady): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.nameAgents().");
    const given = Array.isArray(ready.agentIds) ? ready.agentIds : [];
    this.unionIds(row.agentIds, given.concat([ready.oneAgent]),
      AgentHolds.AGENT_CAP + 1);
    if (row.agentIds.length > AgentHolds.AGENT_CAP) {
      row.agentIds = [];
      row.allAgents = true;
    }
    const self = this;
    row.agentKeys = row.agentIds.map(function (id) {
      return self.agentKey(id);
    });
    logger.debug("Leaving AgentHolds.nameAgents().");
  }

  /**
   * Adds ids that are not already stored. Nothing already stored is
   * removed, including when `incoming` is empty or shorter.
   *
   * @param existing - the row's list, mutated in place
   * @param incoming - the caller's ids, or not a list
   * @param cap - how many ids the list may hold
   */
  private unionIds(existing: string[], incoming: unknown,
      cap: number): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.unionIds().");
    if (Array.isArray(incoming)) {
      const seen: Record<string, boolean> = {};
      for (let i = 0; i < existing.length; i += 1) {
        seen[existing[i]] = true;
      }
      for (let j = 0; j < incoming.length; j += 1) {
        if (existing.length >= cap) {
          break;
        }
        const id = this.text(incoming[j]);
        if (id && !seen[id]) {
          seen[id] = true;
          existing.push(id);
        }
      }
    }
    logger.debug("Leaving AgentHolds.unionIds().");
  }

  /**
   * Whether a hold stops this agent on this host. With the user named,
   * that user's hold covers every agent of theirs and nobody else's
   * does. With no user named, a hold that covers every agent, or lists
   * this one, stops it, whoever the user is.
   *
   * @param hostKey - the host id, lower case
   * @param agentId - the agent being checked
   * @param userId - the user, or '' when the check did not name one
   * @returns true when the agent is held
   */
  private covered(hostKey: string, agentId: string,
      userId: string): boolean {
    const { log: logger, holds } = this.deps;
    logger.debug("Entering AgentHolds.covered().");
    let yes = false;
    if (userId) {
      const row = holds.get(this.idOf(userId, hostKey));
      yes = !!row && row.places.length > 0;
    } else {
      yes = holds.keys('every:' + hostKey).length > 0 ||
        holds.keys('agent:' + hostKey + ' ' +
          this.agentKey(agentId)).length > 0;
    }
    logger.debug("Leaving AgentHolds.covered(). " + yes);
    return yes;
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
      actor: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.touch().");
    row.events.push({
      action: action,
      actor: actor,
      at: this.deps.now(),
      status: row.places.length ? 'held' : 'cleared'
    });
    while (row.events.length > AgentHolds.EVENT_CAP) {
      row.events.shift();
    }
    logger.debug("Leaving AgentHolds.touch().");
  }

  /**
   * A copy. Mutating it does not change the row, and does not delete
   * standing-approval ids.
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
        status: event.status
      });
    }
    const last = events[events.length - 1];
    const out: HoldView = {
      id: row.id,
      realm: row.realm,
      userId: row.userId,
      hostId: row.hostId,
      status: row.places.length ? 'held' : 'cleared',
      actor: last ? last.actor : '',
      agentIds: this.copyIds(row.agentIds),
      standingApprovalIds: this.copyIds(row.standingApprovalIds),
      events: events
    };
    logger.debug("Leaving AgentHolds.copy().");
    return out;
  }

  /**
   * A copy of a list of ids.
   *
   * @param ids - the stored ids
   * @returns the same ids, in the same order
   */
  private copyIds(ids: string[]): string[] {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentHolds.copyIds().");
    const out: string[] = [];
    for (let i = 0; i < ids.length; i += 1) {
      out.push(ids[i]);
    }
    logger.debug("Leaving AgentHolds.copyIds().");
    return out;
  }
}

// Shares the agent_signals inbox. defaultSignals() stays the emitter
// for a store that was not given one. No sender is added here, and
// transmit is not called.
const agentHolds = new AgentHolds({
  signals: agentSignals
});

export = agentHolds;
