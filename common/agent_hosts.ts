// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts.ts
//
// ---------------------------------------------------------------------------
// AGENT HOSTS (#3028, section 17).
//
// A host is the runtime or gateway authenticated for a session. It is
// an object with owners, the same shape of ownership as a role or an
// application: a person, or a group a person is in. Creating it and
// deleting it are an administrator's acts. An owner, including a
// person who owns it through a group, configures it and may change
// its owners, its operators and its other roles. An operator may
// change configuration and may not change the owners, the operators
// or the roles. A body whose owners are only the caller is refused, so
// an update cannot collapse the list onto the caller. The last owner
// cannot be removed. This module does not decide a security-
// administrator policy, and it registers no route. The portal and
// the metrics page are a later wiring.
//
// A SESSION IS NOT A STRING. It opens when the host's own client has
// authenticated, and `agent_host_sessions.ts` is what says it has: it
// builds the evidence openSession reads. authenticated must be the
// boolean true, and a session id is read from that object only then.
// A string on its own opens nothing, and a session id sitting on the
// object while authenticated is not true is refused and not counted.
// Authenticating the host registers no agent and issues no token.
//
// WHETHER A SESSION IS LIVE IS WORKED OUT WHEN IT IS READ (`isLive()`).
// One that rests on a refresh token ends with it: at its expiry, or when
// it is revoked. Any other ends when every token issued in it has been
// revoked, or a day after its last use. The retention job writes such an
// ending down, and no answer waits for the job.
//
// EVERY PROCESS SEES THE SAME HOSTS. The hosts and their sessions are
// two `AgentStore`s (`common/agent_store.ts`): one row a host, one row
// a session, in the ambient realm, kept across a restart. A session is
// a row of its own because two nodes open them at once, and because an
// open must not rewrite the host an owner is changing. The realm is
// never the caller's to name.
//
// A HOST NAMES ONE APPLICATION, ALWAYS (#3521, rcbj 2026-12-28). Every
// protocol this service speaks has the same application object, and each
// protocol has its own identifier for it; a host maps to the application,
// never to one protocol's identifier. The application is required at a
// create and at every update, and has to be in the realm's register. A body
// may still name a `clientId` instead: it is resolved to the one application
// that registers it, and refused when none or two do. A host stored before
// this, with a client id and no application, keeps working through that
// client id, and its next update names its application (the client id's, if
// one registers it). A gateway is an application and needs no host.
//
// THE APPLICATION IS AN INDEX. hostForClient returns the host id only when
// exactly one host names an application that registers that client id (a
// host stored before applications, by its client id, counts too). None, or
// two, is ''. An empty client id is ''. The lookup reads the application
// register's index and the hosts' own; it does not walk the hosts and does
// not open a session.
//
// AN AGENT NAMES ITS HOSTS (#3695), AND THAT IS THE SECOND PATH. The model
// is Agent -> Agent Host -> Application, and the application is set ON THE
// HOST: an agent that names a host and has no OAuth client of its own acts
// through the host's application (`agents.ts`, `inheritedOf()`), which is
// how it is found from that application's client ids
// (`applicationHostsOf()`, then the agents filed under `host:<id>`). An agent
// that needs an application of its own (several agents on one host with
// different delegated permissions, each its own application object) keeps
// an OAuth client of its own, of any application in the realm, and is still
// on the hosts it names: `hostsOfClient()` adds the hosts the agent whose
// own client it is names, read off the agents' index, so its host is found
// although no host names its application. A host still names ONE
// application, its own; an agent's own application is the agent's, and no
// host's claim is taken for it.
//
// A CREDENTIAL'S NAME IS NOT ONLY A CLIENT ID (#3586, rcbj 2026-12-29: "an
// application object must be registered in the directory and it has a unique
// identifier"). A GNAP client is an application with an identifier and a
// GNAP instance identifier (`gnapInstanceId`) and need register no OAuth
// client id, and an agent's credential names it by its identifier. So
// `hostsOfClient()` finds the applications a name calls by either index of
// the register: the client ids (`everyForClientId()`), and the identifiers
// and instance identifiers (`everyForName()`). A name two applications
// answer to is the shared client id's case: both hosts, a hold at either
// counts, and `hostForClient()` is ''. Resolving a host's `clientId` to its
// application (`mapping()`) still asks the client ids alone.
//
// COUNTERS ARE THE SESSION ROWS. live is the sessions still open.
// unique is every session id this host has counted, including one
// whose session has ended and one whose row has been dropped.
// A repeat of an id does not increase
// unique. A second id increases live. Ending a session decreases
// live and leaves unique. A client id is not a session and is not
// counted. At 1000 live sessions a new open is refused; ending one
// frees the slot, and so does a session opened more than a day ago: the
// oldest such one is ended, so a gateway that never says a session is
// over does not close its own host. Ended ids stay until a host holds
// 5000, and then the oldest ended row is dropped. A live row
// is not dropped to make room. A realm holds at most 1000 hosts, and an
// administrator deletes one to make room.
//
// ONE HOST AN APPLICATION. An application two hosts name would be neither's,
// and every agent on both would stop, so the second one is refused when it is
// named, on whichever node: `createClaimed()` and `updateClaimed()`, which
// the doors call, take the application with a cluster claim before the host
// is written. A host stored by a client id of the application counts as
// naming it. The claim outlasts the time every process needs to have the row,
// whose index refuses from then on, and it is given back when the host lets
// go of the client or is deleted.
//
// AN OPERATOR RUNS A HOST AND DOES NOT CHANGE WHAT IT MAY DO: its owners,
// its operators and its roles are its owners' and an administrator's.
//
// A HOST MAY NAME ITS OWN AGENT SUPERVISORS (#3523, rcbj 2026-12-28):
// people, groups or both, stored as DNs like the owners. Where it names some
// they supervise the agents on it IN PLACE OF the realm's
// (`roles.agentSupervisorGroup`); a host that names none keeps the realm's.
// Who that makes a supervisor of what is `agent_supervisors.ts`'s; this
// register keeps the list, merges it by its own write count like every other
// field, and files the host under each name (`supervisor:<key>`) and under
// `supervised`, so that the hosts somebody supervises, and the hosts that
// name anybody, are read off the index and never by a walk. Somebody who
// owns or operates a host is not made its supervisor by the same change: the
// register tells the policy so (`supervises-own-host`), and the policy
// refuses it.
//
// A HOST MAY CLASS OPERATIONS OF ITS OWN (#3584, rcbj 2026-12-29), in the
// shape of the realm's `agents.operationClasses` and checked as it is
// (`AgentOperations.take()`): `operation=class`, at most 64. Its entry for an
// operation replaces the realm's for that operation, for the agents on it;
// one it does not name keeps the realm's, and none at all is the realm's.
// What a chain then needs is `AgentOperations.forChain()`'s, the strictest
// of its hosts. A host's classes can make an operation laxer than the
// realm's, so writing them is a Security Administrator's act
// (`setOperationClasses`), as the realm's setting is, besides the update;
// they merge by their own write count like every other field, and
// two-person approval holds a change to them.
// ---------------------------------------------------------------------------

import stsCrypto = require('./crypto');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import agentParty = require('./agent_party');
import AgentStore = require('./agent_store');
import writeScope = require('../persistence/write_scope');

type Json = any;

const NAME_HOST = 'Name the host.';

const NAME_SESSION = 'Name the session.';

const NAME_OWNER = 'Name an owner.';

const NAME_OWNER_DN = 'Name an owner by distinguished name.';

const NAME_OPERATOR_DN = 'Name an operator by distinguished name.';

const NAME_SUPERVISOR_DN = 'Name a supervisor by distinguished name.';

const NAME_SOMEBODY = 'Name owners and operators that are in the directory.';

const NAME_ROLES = 'Name the roles as a list.';

const NAME_SPIFFE = 'Name the SPIFFE IDs as a list.';

const NAME_CLIENT = 'Name the client id.';

const NO_HOST = 'No such host.';

const NO_SESSION = 'No such session.';

const NOT_LIVE = 'That session is not live.';


const NAME_APPLICATION = 'Name the application the host runs, by its ' +
  'identifier.';
const NO_APPLICATION = 'No application in this realm has that identifier.';
const CLIENT_NOT_APPLICATION = 'That client id is not one of the ' +
  'application\'s.';
const CLIENT_NO_APPLICATION = 'Name the application: no application, or ' +
  'more than one, registers that client id.';
const APPLICATION_TAKEN = 'Another agent host already has that application.';

const HELD_DELETE = 'A restriction hold is in force at this host. Lift it ' +
  'before the host is deleted.';

const HELD_MOVE = 'A restriction hold is in force at this host. Lift it ' +
  'before the host names another application or client.';

const NOT_KEPT = 'Where the agents of this host ran could not be recorded, ' +
  'so the host was not changed. Try again.';
const HEIRS_UNREAD = 'Whether the agents that act as this host\'s ' +
  'application may be given another could not be read, so the host was ' +
  'not changed. Try again.';
const CLIENT_UNSURE = 'Whether another agent host has that client could ' +
  'not be checked.';

const NOT_AUTH = 'Authenticate the host before opening a session.';

const BODY_SESSION = 'A session id from the body is refused when the ' +
  'host is not authenticated.';

const STRING_ALONE = 'A session is not opened from a string.';

const CLIENT_ID = 'A client id is not a session.';

const LIST_CAP = 64;

const LIVE_CAP = 1000;

const UNIQUE_CAP = 5000;

const HOST_CAP = 1000;

/** Session rows a realm keeps, ended ones going first. */
const REALM_CAP = 20000;

/** Tokens one session row remembers, so a caller's session is found. */
const TOKEN_CAP = 20;

/** Sessions the metrics show, newest first. */
const SHOWN_CAP = 200;

/** Unused for this long, a session with no refresh token has ended. */
const STALE_MS = 24 * 60 * 60 * 1000;

/** The claim a host takes its client id with. */
const CLIENT_SCOPE = 'agent-host-client';

/** Long enough for every process to have applied the host's row. */
const CLIENT_CLAIM_MS = 60 * 60 * 1000;

/** How often, and how far apart, a claim that is taken is asked for again. */
const CLIENT_RETRIES = 5;

const CLIENT_RETRY_MS = 100;

/** How long after its end a session's agent ids are counted for good. */
const SETTLED_MS = 60 * 60 * 1000;

const HOSTS_FULL = 'This realm already has ' + HOST_CAP +
  ' agent hosts.';

const TOO_MANY_OWNERS = 'Name at most ' + LIST_CAP + ' owners.';

const TOO_MANY_OPERATORS = 'Name at most ' + LIST_CAP + ' operators.';

const TOO_MANY_SUPERVISORS = 'Name at most ' + LIST_CAP + ' supervisors.';

const TOO_MANY_ROLES = 'Name at most ' + LIST_CAP + ' roles.';

const TOO_MANY_SPIFFE = 'Name at most ' + LIST_CAP + ' SPIFFE IDs.';

const NAME_CLASSES = 'Name the operation classes as a list of ' +
  'operation=class, each class read, reversible or consequential, at most ' +
  LIST_CAP + '.';

/** The act that writes a host's own operation classes (#3584). */
const SET_CLASSES = 'setOperationClasses';

const LIVE_FULL = 'This host already has ' + LIVE_CAP +
  ' live sessions.';

const DN_MAX = 512;

const TEXT_MAX = 256;

interface HostLog {
  debug(message: string): void;
  warn(message: string): void;
}

interface HostCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface HostDeps {
  log: HostLog;
  errorCodes: HostCodes;
  /** The ambient realm, which the caller cannot name. */
  realm(): string;
  /**
   * When that realm was defined, which tells it from an earlier one of the
   * same id; 0 for the default realm.
   */
  realmSince(): number;
  now(): number;
  hosts: AgentStore<HostRow>;
  sessions: AgentStore<SessionRow>;
  /** Whom an owner or an operator names. */
  party: Pick<typeof agentParty, 'bind' | 'now' | 'keys' | 'isSomebody'>;
  /** Whether a token this service issued has been revoked. */
  revoked(jti: string): boolean;
  /** The statistics, which keep what a dropped row counted. */
  metrics(): any;
  /** The cluster's one-time claims. */
  claims(): any;
  /** The realm's application register (`applications.js`). */
  applications(): HostApplications;
  /**
   * The agent holding an OAuth client (#3589): its id, '' for none, null
   * when it cannot be said.
   */
  clientAgent(name: string): string | null;
  /**
   * The hosts named by the agents whose OWN OAuth client this is (#3695),
   * by id; none where it cannot be said (`agents.ts`, `ownClientHosts()`).
   */
  agentHostsOfClient(clientId: string): string[];
  /**
   * Whether this caller may point the host at this application while
   * agents inherit the host's (#3695): the refusal, or null
   * (`agents.ts`, `inheritanceRefusal()`). Throws where it cannot be said.
   */
  inheritanceRefusal(hostId: string, application: string,
    caller: unknown): Json | null;
  /**
   * The host was re-pointed: the agents inheriting it hold the new clients,
   * and what those were issued as ordinary clients is revoked
   * (`agents.ts`, `inheritedMoved()`).
   */
  inheritedMoved(hostId: string, before: string[], after: string[]): boolean;
  /**
   * Whether a restriction hold is in force at this host, for anybody
   * (`agent_holds.ts`). A register that cannot say is a yes.
   */
  heldAt(hostId: string): boolean;
  /** Where each client id was (`agent_bound_hosts.ts`). */
  bound(): { keepClientHosts(clientId: string, hostIds: string[]): void };
}

/** What the register asks the application register. */
interface HostApplications {
  /** The application with this registry identifier, or null. */
  get(identifier: string): { identifier: string, fields?: any } | null;
  /** Every application that registers this OAuth client id. */
  everyForClientId(clientId: string): Array<{ identifier: string }>;
  /**
   * Every application whose identifier is this name, or that lists it as a
   * GNAP instance identifier (#3586). A register without it is asked for
   * client ids alone.
   */
  everyForName?(name: string): Array<{ identifier: string }>;
}

interface Caller {
  name: string;
  standing: string[];
  kind: string;
  dn: string;
  keys: string[];
  [fact: string]: unknown;
}

/** What `cluster_claims.ts` releases a claim by. None of it is a secret. */
interface ClaimHandle {
  scope: string;
  realm: string;
  key: string;
  reservation: string;
}

interface HostRow {
  id: string;
  displayName: string;
  owners: string[];
  operators: string[];
  roles: string[];
  /**
   * Its own Agent Supervisors (#3523), as owners are stored. Absent on a
   * host stored before them, which names none.
   */
  supervisors?: string[];
  /**
   * Its own operation classes (#3584), `operation=class`. Absent on a host
   * stored before them, which inherits the realm's.
   */
  operationClasses?: string[];
  /**
   * WHO THE CLASSES WERE SET FOR (#3589): `name agent` of each client name
   * of the host's application and the agent holding it, when a Security
   * Administrator last set the classes or where the host points. Only these
   * agents' credentials take the host's classes as their layer; any other
   * credential on the host, a name added to the application later or a
   * client bound to another agent since, takes them only where they ask for
   * more (`AgentOperations.forChain()`'s `adding`).
   */
  classesReach?: string[];
  /**
   * The application's registry identifier (#3521). '' only on a host stored
   * before it, which is found by its client id.
   */
  application?: string;
  clientId: string;
  spiffeIds: string[];
  realm: string;
  /** How many times each field was written, which is what merges. */
  revs: Record<string, number>;
  /** The claim the application was taken with, to give it back by. */
  clientClaim?: ClaimHandle | null;
}

interface SessionRow {
  host: string;
  id: string;
  live: boolean;
  opened: number;
  rev: number;
  /** When it ended, or 0; and when it was last used. */
  ended?: number;
  used?: number;
  /** The grant that opened it, and the client. Neither is a secret. */
  grant?: string;
  client?: string;
  how?: string;
  /** The refresh token it rests on, by jti, and when that expires. */
  refresh?: string;
  until?: number;
  /** When that refresh token was issued. */
  leased?: number;
  /** The tokens issued in it, `<13 digits of time>:<jti>`, newest first. */
  tokens?: string[];
  /** Agents seen in it, once they are no longer kept one by one. */
  seen?: number;
}

/** What a grant that opened or continued a session brought to it. */
interface SessionUse {
  used: number;
  refresh?: string;
  until?: number;
  token?: string;
}

interface HostView {
  id: string;
  displayName: string;
  owners: string[];
  operators: string[];
  roles: string[];
  supervisors: string[];
  operationClasses: string[];
  application: string;
  clientId: string;
  spiffeIds: string[];
  realm: string;
  live: number;
  unique: number;
}

interface HostReport {
  id: string;
  displayName: string;
  live: number;
  unique: number;
  ended: number;
  oldestEnded: string;
  application: string;
  clientId: string;
  realm: string;
}

interface Refused {
  ok: false;
  errors: string[];
}

interface HostOk {
  ok: true;
  host: HostView;
}

interface DeleteOk {
  ok: true;
  id: string;
}

interface OpenOk {
  ok: true;
  /** Null where the caller did not ask: counting reads every session. */
  host: HostView | null;
  session: { id: string; live: true };
}

interface EndOk {
  ok: true;
  host: HostView;
  session: { id: string; live: false };
}

interface ReportOk {
  ok: true;
  host: HostReport;
}

/** A live session as the console lists it. */
interface LiveSession {
  id: string;
  how: string;
  openedAt: string;
  usedAt: string;
}

interface SessionReportOk {
  ok: true;
  id: string;
  counted: boolean;
  live: boolean;
}

interface ListOk {
  ok: true;
  values: string[];
}

interface ListNo {
  ok: false;
  result: Refused;
}

/**
 * The fields an update changes, each merged by its own write count, except
 * those of `CLASSES_UNIT`.
 */
const FIELDS = ['displayName', 'owners', 'operators', 'roles',
  'spiffeIds', 'clientId', 'application', 'supervisors', 'operationClasses',
  'classesReach'];

/**
 * WHAT A HOST'S CLASSES ARE AND WHOM THEY REACH, MERGED AS ONE (#3589): the
 * classes reach the agents of the application and client id they were set
 * for, so a copy's classes taken with another copy's application would
 * carry them to agents nobody approved them for. The four are written with
 * one write count, and two copies' are merged whole, from one copy.
 */
const CLASSES_UNIT = ['application', 'clientId', 'operationClasses',
  'classesReach'];

/** The fields merged each by its own write count. */
const APART = FIELDS.filter((name) => CLASSES_UNIT.indexOf(name) < 0);

/** What a field a host stored before it was added holds. */
const ABSENT: Record<string, unknown> = { application: '', supervisors: [],
                                          operationClasses: [],
                                          classesReach: [] };

/**
 * What a host's claim is filed under: its application, or the client id of a
 * host stored before applications.
 *
 * @param row - the host
 * @returns the key, or ''
 */
function claimKeyOf(row: HostRow): string {
  // On the path of every merge: no Entering/Leaving pair, which would drown
  // the log.
  return row.application ? 'app:' + row.application
    : (row.clientId ? 'client:' + row.clientId : '');
}

/**
 * What two processes' copies of one host become: field by field, the
 * one written more often. An owner list is never empty, so no merge
 * leaves a host with no owner.
 *
 * @param mine - this process's copy
 * @param theirs - the other's
 * @returns the host
 */
function mergeHost(mine: HostRow, theirs: HostRow): HostRow {
  helpers.log.debug("Entering mergeHost().");
  const out = Object.assign({}, mine, { revs: {} }) as HostRow;
  const target = out as unknown as Record<string, unknown>;
  const valueOf = function (row: HostRow, name: string): unknown {
    const held = (row as unknown as Record<string, unknown>)[name];
    return held === undefined || held === null
      ? (ABSENT[name] === undefined ? '' : ABSENT[name]) : held;
  };
  APART.forEach(function (name) {
    // A host stored before #3521 has no `application` and no count of it,
    // one stored before #3523 no `supervisors`, and one stored before #3584
    // no `operationClasses`.
    const one = AgentStore.later(
      { rev: mine.revs[name] || 0, value: valueOf(mine, name) },
      { rev: theirs.revs[name] || 0, value: valueOf(theirs, name) });
    target[name] = one.value;
    out.revs[name] = one.rev;
  });
  // The unit, whole, from the copy that wrote it more often (#3589). A copy
  // stored before #3589 counted each of its fields apart: the most of them
  // is its count.
  const unitOf = function (row: HostRow): { rev: number, value: unknown[] } {
    return { rev: Math.max(...CLASSES_UNIT.map((name) =>
      row.revs[name] || 0)), value: CLASSES_UNIT.map((name) =>
      valueOf(row, name)) };
  };
  const ours = unitOf(mine);
  const other = unitOf(theirs);
  const unit = AgentStore.later(ours, other);
  CLASSES_UNIT.forEach(function (name, i) {
    target[name] = unit.value[i];
    out.revs[name] = unit.rev;
  });
  // Two copies that each wrote the unit as often, differently, were written
  // at once on two nodes, and one of the two writes is dropped whole: that
  // is recorded, so a Security Administrator can look at the host again.
  if (ours.rev === other.rev &&
      JSON.stringify(ours.value) !== JSON.stringify(other.value)) {
    recordDropped(String(mine.id || theirs.id || ''),
      unit === ours ? other.value : ours.value, unit.value);
  }
  // The claim goes with the application, or the client id, it took. Where
  // both have that one, the one that wrote it more often, and one order at a
  // tie.
  const key = claimKeyOf(out);
  const counted = function (one: HostRow): number {
    return (one.revs.application || 0) + (one.revs.clientId || 0);
  };
  const holders = [mine, theirs].filter(function (one) {
    return !!key && claimKeyOf(one) === key && !!one.clientClaim;
  }).sort(function (a, b) {
    return counted(b) - counted(a) ||
      ((a.clientClaim as ClaimHandle).reservation <
       (b.clientClaim as ClaimHandle).reservation ? 1 : -1);
  });
  out.clientClaim = holders.length ? holders[0].clientClaim : null;
  helpers.log.debug("Leaving mergeHost().");
  return out;
}

/**
 * The audit row of a merge that dropped one node's write of a host's
 * classes, application, client id and reach (#3589). No log line: the row
 * is the record. A row that cannot be written does not stop the merge.
 *
 * @param id - the host
 * @param dropped - the unit not kept
 * @param kept - the unit kept
 */
function recordDropped(id: string, dropped: unknown[], kept: unknown[]):
    void {
  helpers.log.debug("Entering recordDropped().");
  const named = function (unit: unknown[]): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    CLASSES_UNIT.forEach(function (name, i) {
      out[name] = unit[i];
    });
    return out;
  };
  try {
    // A change of the host, by the cluster: the vocabulary's own action,
    // told apart by its actor and by what it dropped.
    require('./audit').audit({ action: 'agent.host.updated',
      category: 'admin', actor: 'cluster', outcome: 'success',
      target: id, summary: 'Two nodes changed an agent host\'s operation ' +
        'classes, application or client id at once; one change was kept ' +
        'whole and the other dropped.',
      detail: { kept: named(kept), dropped: named(dropped) } });
  } catch (e) {
    // The merge is the store's: losing the row does not undo it.
    helpers.log.debug("Caught in recordDropped(): " +
      ((e && (e as Error).message) || e));
  }
  helpers.log.debug("Leaving recordDropped().");
}

/**
 * An owner's or an operator's DN as the index files it.
 *
 * @param dn - the distinguished name
 * @returns the key
 */
function stewardKey(dn: string): string {
  // On the path of every index read: no Entering/Leaving pair, which would
  // drown the log.
  return String(dn).trim().toLowerCase().replace(/\s*,\s*/g, ',');
}

/** The index key every host is filed under. */
const EVERY = 'every';

/** As much of a word as the index files. */
const WORD_MAX = 24;

/** A word of a name. Han is written without spaces: each sign is one. */
const WORDS = /\p{sc=Han}|(?:(?!\p{sc=Han})[\p{L}\p{M}\p{N}])+/gu;

/**
 * The words of a name or of a search, as the index files them.
 *
 * @param text - the text
 * @returns the words
 */
function wordsOf(text: string): string[] {
  // On the path of every index read: no Entering/Leaving pair, which would
  // drown the log.
  return (text.normalize('NFKC').toLowerCase().match(WORDS) || [])
    .map((one) => Array.from(one).slice(0, WORD_MAX).join(''));
}

/**
 * The index keys a host is searched by: every beginning of every word of
 * its name and of its client id.
 *
 * @param row - the host
 * @returns the keys
 */
function searchKeys(row: HostRow): string[] {
  // On the path of every index read: no Entering/Leaving pair, which would
  // drown the log.
  const out = new Set<string>();
  wordsOf(row.displayName + ' ' + row.clientId + ' ' +
          (row.application || '')).forEach(function (word) {
    let start = '';
    for (const sign of word) {
      start += sign;
      out.add('word:' + start);
    }
  });
  return Array.from(out);
}

const HOST_ROWS = {
  persist: 'agents.hosts',
  // The id is random and never reused, so a deleted host stays deleted
  // when another node was changing it.
  tombstone: true,
  indexBy: function (row: HostRow): string[] {
    return [EVERY].concat(searchKeys(row),
      row.clientId ? ['client:' + row.clientId] : [],
      row.application ? ['app:' + row.application] : [])
      .concat(row.owners.concat(row.operators).map(function (dn) {
        return 'steward:' + (agentParty.AgentParty.keyOf(dn) ||
          stewardKey(dn));
      }))
      // Its own Agent Supervisors (#3523): who supervises which hosts, and
      // which hosts name anybody, each a key of the index.
      .concat((row.supervisors || []).length ? ['supervised'] : [])
      .concat((row.supervisors || []).map(function (dn) {
        return 'supervisor:' + (agentParty.AgentParty.keyOf(dn) ||
          stewardKey(dn));
      }));
  },
  mergeRow: mergeHost
};

/**
 * What two processes' copies of one session become. The state is the
 * later write's; at a tie, the one that ended it. What a use adds is
 * merged on its own, so a session used here while it is ended there is
 * ended, and one used on two nodes keeps both uses.
 *
 * @param mine - this process's copy
 * @param theirs - the other's
 * @returns the session
 */
function mergeSession(mine: SessionRow, theirs: SessionRow): SessionRow {
  helpers.log.debug("Entering mergeSession().");
  let out = mine;
  if (mine.rev !== theirs.rev) {
    out = mine.rev > theirs.rev ? mine : theirs;
  } else if (mine.live !== theirs.live) {
    out = mine.live ? theirs : mine;
  } else if (mine.opened !== theirs.opened) {
    out = mine.opened > theirs.opened ? mine : theirs;
  } else {
    out = (mine.ended || 0) >= (theirs.ended || 0) ? mine : theirs;
  }
  // The refresh token brought last, since each replaces the one before it.
  const lease = AgentStore.later(
    { rev: mine.leased || 0, value: [mine.refresh || '', mine.until || 0] },
    { rev: theirs.leased || 0,
      value: [theirs.refresh || '', theirs.until || 0] });
  // Written just after the row is made, and never changed: one side may
  // not have them yet.
  const told = function (one?: string, other?: string): string {
    return [one || '', other || ''].sort()[1];
  };
  const merged = Object.assign({}, out, {
    grant: told(mine.grant, theirs.grant),
    client: told(mine.client, theirs.client),
    how: told(mine.how, theirs.how),
    used: Math.max(mine.used || 0, theirs.used || 0),
    leased: lease.rev,
    refresh: String(lease.value[0]),
    until: Number(lease.value[1]),
    tokens: newestTokens((mine.tokens || []).concat(theirs.tokens || [])),
    seen: Math.max(mine.seen || 0, theirs.seen || 0)
  });
  helpers.log.debug("Leaving mergeSession().");
  return merged;
}

/**
 * The newest of a session's tokens, in one order whoever asks.
 *
 * @param tokens - the entries, in any order and repeated
 * @returns at most `TOKEN_CAP`
 */
function newestTokens(tokens: string[]): string[] {
  helpers.log.debug("Entering newestTokens().");
  const out = Array.from(new Set(tokens)).sort().reverse()
    .slice(0, TOKEN_CAP);
  helpers.log.debug("Leaving newestTokens().");
  return out;
}

const SESSION_ROWS = {
  persist: 'agents.hostSessions',
  indexBy: function (row: SessionRow): string[] {
    return [(row.live ? 'live:' : 'ended:') + row.host, 'id:' + row.id]
      .concat(row.grant ? ['grant:' + row.grant] : [])
      .concat((row.tokens || []).map(function (one) {
        return 'token:' + one.slice(one.indexOf(':') + 1);
      }));
  },
  mergeRow: mergeSession
};

const sharedHosts = AgentStore.shared<HostRow>(HOST_ROWS);

const sharedSessions = AgentStore.shared<SessionRow>(SESSION_ROWS);

/**
 * The agent hosts of a trust realm (#3028).
 *
 * Every instance reads the rows all processes share, unless a test
 * gives it stores of its own. A session id is counted on the
 * host it was opened against and on no other.
 */
class AgentHosts {
  /** Live sessions kept on one host. Ending one frees a slot. */
  static readonly LIVE_CAP = LIVE_CAP;

  /** Session ids remembered on one host, live and ended together. */
  static readonly UNIQUE_CAP = UNIQUE_CAP;

  /** Owners, operators, roles or SPIFFE IDs on one host. */
  static readonly LIST_CAP = LIST_CAP;

  /** Hosts in one realm. An administrator deletes one to make room. */
  static readonly HOST_CAP = HOST_CAP;

  /** The two stores' options, for a test that builds local ones. */
  static readonly HOST_ROWS = HOST_ROWS;

  static readonly SESSION_ROWS = SESSION_ROWS;

  private readonly deps: HostDeps;

  /**
   * Builds a register over the shared rows, or over the stores given.
   *
   * @param deps - any of the dependencies; an omitted one is this
   *   module's own
   */
  constructor(deps?: Partial<HostDeps>) {
    const resolved = Object.assign(AgentHosts.defaultDeps(), deps || {});
    this.deps = resolved;
    resolved.log.debug("Entering AgentHosts.constructor().");
    resolved.log.debug("Leaving AgentHosts.constructor().");
  }

  /**
   * The logger, the codes, the ambient realm and the shared rows.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): HostDeps {
    helpers.log.debug("Entering AgentHosts.defaultDeps().");
    helpers.log.debug("Leaving AgentHosts.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      realm: function (): string {
        return String(realms.currentId());
      },
      realmSince: function (): number {
        return Number((realms.current() || {}).createdAt) || 0;
      },
      now: function (): number {
        return Date.now();
      },
      hosts: sharedHosts,
      sessions: sharedSessions,
      party: agentParty,
      revoked: function (jti: string): boolean {
        return !!require('./admin_stats').isRevoked(jti);
      },
      metrics: function (): any {
        return require('./agent_metrics');
      },
      claims: function (): any {
        return require('../cluster/cluster_claims');
      },
      applications: function (): HostApplications {
        return require('./applications');
      },
      clientAgent: function (name: string): string | null {
        try {
          const got = require('./agents').agentForOauthClient(name);
          return got && got.ok === true ? String(got.agentId || '') : null;
        } catch (e) {
          // Not known is nobody's: the host's classes then only add.
          helpers.log.debug("Caught in AgentHosts.clientAgent(): " +
            ((e && (e as Error).message) || e));
          return null;
        }
      },
      agentHostsOfClient: function (clientId: string): string[] {
        try {
          return require('./agents').ownClientHosts(clientId);
        } catch (e) {
          // The door that asks which agent the client is refuses on the
          // same register; here it is only no host named.
          helpers.log.debug("Caught in AgentHosts.agentHostsOfClient(): " +
            ((e && (e as Error).message) || e));
          return [];
        }
      },
      inheritanceRefusal: function (hostId: string, application: string,
          caller: unknown): Json | null {
        return require('./agents').inheritanceRefusal(hostId, application,
          caller);
      },
      inheritedMoved: function (hostId: string, before: string[],
          after: string[]): boolean {
        return require('./agents').inheritedMoved(hostId, before, after);
      },
      heldAt: function (hostId: string): boolean {
        return require('./agent_holds').inForceAt(hostId);
      },
      bound: function () {
        return require('./agent_bound_hosts');
      }
    };
  }

  /**
   * One deps set whose rows are its own, for a test.
   *
   * @returns stores no other instance sees
   */
  static localStores(): Pick<HostDeps, 'hosts' | 'sessions' | 'party' |
      'applications' | 'clientAgent' | 'agentHostsOfClient' |
      'inheritanceRefusal' | 'inheritedMoved'> {
    helpers.log.debug("Entering AgentHosts.localStores().");
    helpers.log.debug("Leaving AgentHosts.localStores().");
    return {
      hosts: AgentStore.local<HostRow>(HOST_ROWS),
      sessions: AgentStore.local<SessionRow>(SESSION_ROWS),
      applications: AgentHosts.namesakeApplications,
      party: agentParty.AgentParty.asWritten(),
      clientAgent: function (): string {
        return '';
      },
      agentHostsOfClient: function (): string[] {
        return [];
      },
      inheritanceRefusal: function (): null {
        return null;
      },
      inheritedMoved: function (): boolean {
        return true;
      }
    };
  }

  /**
   * An application register for a test, in which every identifier is an
   * application and each client id is registered by the application of the
   * same name, and by no other: the ordinary case, where an application's
   * identifier is its client id.
   *
   * @returns the register
   */
  static namesakeApplications(): HostApplications {
    helpers.log.debug("Entering AgentHosts.namesakeApplications().");
    const one = function (name: string): { identifier: string,
        fields: any } | null {
      const id = String(name || '').trim();
      return id ? { identifier: id, fields: { oauthClientId: [id] } } : null;
    };
    helpers.log.debug("Leaving AgentHosts.namesakeApplications().");
    return {
      get: one,
      everyForClientId: function (clientId: string) {
        const found = one(clientId);
        return found ? [found] : [];
      },
      everyForName: function (name: string) {
        const found = one(name);
        return found ? [found] : [];
      }
    };
  }

  /**
   * The key of one session's row.
   *
   * @param hostId - the host
   * @param sessionId - the session
   * @returns the key
   */
  private sessionKey(hostId: string, sessionId: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.sessionKey().");
    log.debug("Leaving AgentHosts.sessionKey().");
    return hostId + ' ' + sessionId;
  }

  /**
   * Whether a session is still live: it was not ended, and what it rests
   * on still stands.
   *
   * @param row - the session as stored
   * @returns whether it is
   */
  isLive(row: SessionRow): boolean {
    const { log, now, revoked } = this.deps;
    log.debug("Entering AgentHosts.isLive().");
    const tokens = (row.tokens || []).map(function (one) {
      return one.slice(one.indexOf(':') + 1);
    });
    let live = row.live;
    if (live && row.refresh) {
      live = (!row.until || now() < row.until) && !revoked(row.refresh);
    } else if (live) {
      live = now() - Math.max(row.used || 0, row.opened) < STALE_MS &&
        !(tokens.length && tokens.every(revoked));
    }
    log.debug("Leaving AgentHosts.isLive(). " + live);
    return live;
  }

  /**
   * How many of a host's sessions are live, and how many have ended.
   *
   * @param hostId - the host
   * @returns the two counts, and the oldest ended id
   */
  private countsOf(hostId: string):
      { live: number, ended: number, oldest: string } {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.countsOf().");
    const ended = sessions.keys('ended:' + hostId);
    const first = ended.length ? sessions.get(ended[0]) : null;
    const open = sessions.keys('live:' + hostId);
    const live = open.filter((key) => {
      const row = sessions.get(key);
      return !!row && this.isLive(row);
    }).length;
    const out = {
      live: live,
      ended: ended.length + open.length - live +
        this.deps.metrics().dropped(hostId),
      oldest: first ? first.id : ''
    };
    log.debug("Leaving AgentHosts.countsOf().");
    return out;
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentHosts.text().");
    return out;
  }

  /**
   * A plain object, or null. An array is not a record.
   *
   * @param value - the caller's value
   * @returns the object, or null
   */
  private objectOf(value: unknown): Record<string, unknown> | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.objectOf().");
    let out: Record<string, unknown> | null = null;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out = value as Record<string, unknown>;
    }
    log.debug("Leaving AgentHosts.objectOf().");
    return out;
  }

  /**
   * Whether the object has that own property.
   *
   * @param body - the record
   * @param key - the property
   * @returns whether the caller sent it
   */
  private has(body: Record<string, unknown>, key: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.has().");
    const yes = Object.prototype.hasOwnProperty.call(body, key);
    log.debug("Leaving AgentHosts.has(). " + yes);
    return yes;
  }

  /**
   * The directory's comparison of a distinguished name: case and the
   * spaces around a comma do not matter.
   *
   * @param value - the distinguished name
   * @returns the key
   */
  private dnKey(value: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.dnKey().");
    const out = value.trim().toLowerCase().replace(/\s*,\s*/g, ',');
    log.debug("Leaving AgentHosts.dnKey().");
    return out;
  }

  /**
   * Whether the text is a distinguished name rather than a username.
   *
   * @param value - the trimmed text
   * @returns whether it carries an attribute
   */
  private isDn(value: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.isDn().");
    const yes = value.indexOf('=') > 0;
    log.debug("Leaving AgentHosts.isDn(). " + yes);
    return yes;
  }

  /**
   * Who asks, as the access-control policy is asked about them. A door
   * passes the caller it built. Anything else is a caller inside this
   * service: a distinguished name, or `{ dn, name, groups, administrator }`,
   * an administrator only when the object says so.
   *
   * @param input - the caller
   * @returns the caller
   */
  private callerOf(input: unknown): Caller {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.callerOf().");
    const row: Json = this.objectOf(input) || { name: input };
    if (Array.isArray(row.standing)) {
      log.debug("Leaving AgentHosts.callerOf(). A door's.");
      return row;
    }
    const dn = this.text(row.dn) ||
      (this.isDn(this.text(row.name)) ? this.text(row.name) : '');
    const { describe } = require('./agent_administration');
    const caller: Caller = describe({ name: dn || this.text(row.name),
      kind: 'person', sub: this.text(row.sub),
      // This service's own act, in the realm it runs in.
      realm: require('./realms').currentId(),
      standing: [row.administrator === true ? 'administrator' :
        'person'] });
    if (caller.kind === 'nobody' && dn) {
      caller.kind = 'person';
      caller.dn = dn;
      caller.keys = [dn].concat(Array.isArray(row.groups) ? row.groups : [])
        .map((one: string): string => this.dnKey(String(one)));
    }
    log.debug("Leaving AgentHosts.callerOf().");
    return caller;
  }

  /**
   * Asks the access-control policy whether this caller may do this to this
   * host.
   *
   * @param caller - who asks
   * @param id - the host, or empty when it is being created
   * @param act - the act
   * @param more - the fields a change writes, and the owners it leaves
   * @returns the refusal, or null
   */
  private barred(caller: Caller, id: string, act: string,
      more: Json = {}): Refused | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.barred(). " + act);
    const administration = require('./agent_administration');
    const refused = administration.decide(Object.assign({
      kind: 'agent-host', id: id, act: act, caller: caller,
      relations: this.barredRelations(caller, id) }, more));
    log.debug("Leaving AgentHosts.barred(). " + !!refused);
    return refused;
  }

  // What the caller is to a host now: its owner, its operator, or neither.
  private barredRelations(caller: Caller, id: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.barredRelations().");
    const row = id ? this.stewards(id) : null;
    const out: string[] = row ? require('./agent_administration')
      .relations(caller, { owner: row.owner, operator: row.operator }) : [];
    log.debug("Leaving AgentHosts.barredRelations(). " + out.length);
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
    log.debug("Entering AgentHosts.refuse(). " + code);
    const out: Refused = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'agent hosts: ' + sentence);
    log.debug("Leaving AgentHosts.refuse().");
    return out;
  }

  // Where the parties a row names are now, and what a row stores of a list
  // of them (`agent_party.ts`).
  private placesOf(stored: string[]): string[] {
    const { log, party } = this.deps;
    log.debug("Entering AgentHosts.placesOf().");
    log.debug("Leaving AgentHosts.placesOf().");
    return stored.map((one) => party.now(one));
  }

  // Refuses a list that brings a name nobody has. One the row holds already
  // may be sent back.
  private nobodyIn(dns: string[], held: string[]):
      Refused | null {
    const { log, party } = this.deps;
    log.debug("Entering AgentHosts.nobodyIn().");
    const had = held.concat(this.placesOf(held)).map((one) =>
      this.dnKey(one));
    const missing = dns.some((one) => had.indexOf(this.dnKey(one)) < 0 &&
      !party.isSomebody(one));
    log.debug("Leaving AgentHosts.nobodyIn(). " + missing);
    return missing ? this.refuse('STS-AGENT-0872', NAME_SOMEBODY) : null;
  }

  private boundOf(dns: string[]): string[] {
    const { log, party } = this.deps;
    log.debug("Entering AgentHosts.boundOf().");
    log.debug("Leaving AgentHosts.boundOf().");
    return dns.map((one) => party.bind(one));
  }

  /**
   * Whether a change leaves the caller supervising a host they own or
   * operate (#3523): the supervisors it leaves name them, or a group they
   * are in, while they are among the owners and the operators it leaves or
   * are one now. A fact for the policy, which refuses it; it decides
   * nothing here.
   *
   * @param caller - who asks
   * @param supervisors - the supervisors the change leaves
   * @param stewards - the owners and the operators it leaves
   * @param relations - what the caller is to the host now
   * @returns the state word, or none
   */
  private selfSupervision(caller: Caller, supervisors: string[],
      stewards: string[], relations: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.selfSupervision().");
    const keys = caller.keys || [];
    // A list is what a change brings, DNs, beside what the row stores,
    // references: only a reference is looked up where it is now. `now()`
    // of a bare DN is a reference to nobody, which names no caller.
    const names = (dns: string[]): boolean => dns.map((one) =>
      agentParty.AgentParty.parse(one) ? this.deps.party.now(one) : one)
      .some((dn) => keys.indexOf(this.dnKey(dn)) >= 0);
    const yes = names(supervisors) && (names(stewards) ||
      relations.indexOf('owner') >= 0 || relations.indexOf('operator') >= 0);
    log.debug("Leaving AgentHosts.selfSupervision(). " + yes);
    return yes ? ['supervises-own-host'] : [];
  }

  /**
   * The host a caller is allowed to see, with its counters. The
   * session ids are not in it.
   *
   * @param row - the stored host
   * @param counted - false to leave the counters 0
   * @returns a copy
   */
  private view(row: HostRow, counted: boolean = true): HostView {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.view().");
    const counts = counted ? this.countsOf(row.id) : { live: 0, ended: 0 };
    const out = {
      id: row.id,
      displayName: row.displayName,
      owners: this.placesOf(row.owners),
      operators: this.placesOf(row.operators),
      roles: row.roles.slice(),
      supervisors: this.placesOf(row.supervisors || []),
      operationClasses: (row.operationClasses || []).slice(),
      application: row.application || '',
      clientId: row.clientId,
      spiffeIds: row.spiffeIds.slice(),
      realm: row.realm,
      live: counts.live,
      unique: counts.live + counts.ended
    };
    log.debug("Leaving AgentHosts.view().");
    return out;
  }

  /**
   * The counters a later metrics page would read off this host.
   *
   * @param row - the stored host
   * @returns the report
   */
  private reportOf(row: HostRow): HostReport {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reportOf().");
    const counts = this.countsOf(row.id);
    const out = {
      id: row.id,
      displayName: row.displayName,
      live: counts.live,
      unique: counts.live + counts.ended,
      ended: counts.ended,
      oldestEnded: counts.oldest,
      application: row.application || '',
      clientId: row.clientId,
      realm: row.realm
    };
    log.debug("Leaving AgentHosts.reportOf().");
    return out;
  }

  /**
   * Distinguished names for an owners or operators list. A string is
   * one name. Blanks are dropped. Duplicates are one.
   *
   * @param value - the body's list
   * @param kind - which list, so the sentence names it
   * @returns the names, or a refusal
   */
  private parseDnList(value: unknown,
      kind: 'owner' | 'operator' | 'supervisor'): ListOk | ListNo {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.parseDnList().");
    const dnSentence = ({ owner: NAME_OWNER_DN, operator: NAME_OPERATOR_DN,
      supervisor: NAME_SUPERVISOR_DN })[kind];
    const missing = kind === 'owner' ? NAME_OWNER : dnSentence;
    const tooMany = ({ owner: TOO_MANY_OWNERS,
      operator: TOO_MANY_OPERATORS, supervisor: TOO_MANY_SUPERVISORS })[kind];
    let raw: unknown[] = [];
    if (typeof value === 'string') {
      raw = [value];
    } else if (Array.isArray(value)) {
      raw = value;
    } else {
      const refused = this.refuse('STS-AGENT-0249', missing);
      log.debug("Leaving AgentHosts.parseDnList(). Not a list.");
      return { ok: false, result: refused };
    }
    const values: string[] = [];
    const seen: string[] = [];
    for (let i = 0; i < raw.length; i += 1) {
      const item = raw[i];
      if (typeof item !== 'string') {
        const refused = this.refuse('STS-AGENT-0249', dnSentence);
        log.debug("Leaving AgentHosts.parseDnList(). Not a name.");
        return { ok: false, result: refused };
      }
      const trimmed = item.trim();
      if (!trimmed) {
        continue;
      }
      if (!this.isDn(trimmed) || trimmed.length > DN_MAX) {
        const refused = this.refuse('STS-AGENT-0249', dnSentence);
        log.debug("Leaving AgentHosts.parseDnList(). Not a DN.");
        return { ok: false, result: refused };
      }
      const key = this.dnKey(trimmed);
      if (seen.indexOf(key) < 0) {
        seen.push(key);
        values.push(trimmed);
      }
    }
    if (values.length > LIST_CAP) {
      const refused = this.refuse('STS-AGENT-0249', tooMany);
      log.debug("Leaving AgentHosts.parseDnList(). Too many.");
      return { ok: false, result: refused };
    }
    log.debug("Leaving AgentHosts.parseDnList(). " + values.length);
    return { ok: true, values: values };
  }

  /**
   * A host's own operation classes (#3584), checked as the realm's setting
   * is: `operation=class`, each class `read`, `reversible` or
   * `consequential`, at most 64 and each at most 1024 characters. A string
   * is one entry; an empty list is none, which inherits the realm's.
   *
   * @param value - the body's member
   * @returns the entries, or a refusal
   */
  private parseClasses(value: unknown): ListOk | ListNo {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.parseClasses().");
    const taken = require('./agent_operations').take(
      typeof value === 'string' ? [value] : value, true);
    if (!taken) {
      const refused = this.refuse('STS-AGENT-1010', NAME_CLASSES);
      log.debug("Leaving AgentHosts.parseClasses(). Refused.");
      return { ok: false, result: refused };
    }
    log.debug("Leaving AgentHosts.parseClasses(). " + taken.length);
    return { ok: true, values: taken };
  }

  /**
   * A list of short strings. Blanks are dropped. Duplicates are one.
   *
   * @param value - the body's list
   * @param missing - the sentence when it is not a list
   * @param tooMany - the sentence when it is past the cap
   * @returns the strings, or a refusal
   */
  private parseTextList(value: unknown, missing: string,
      tooMany: string): ListOk | ListNo {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.parseTextList().");
    if (!Array.isArray(value)) {
      const refused = this.refuse('STS-AGENT-0245', missing);
      log.debug("Leaving AgentHosts.parseTextList(). Not a list.");
      return { ok: false, result: refused };
    }
    const values: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const item = value[i];
      if (typeof item !== 'string') {
        const refused = this.refuse('STS-AGENT-0245', missing);
        log.debug("Leaving AgentHosts.parseTextList(). Not text.");
        return { ok: false, result: refused };
      }
      const trimmed = item.trim();
      if (!trimmed) {
        continue;
      }
      if (trimmed.length > TEXT_MAX) {
        const refused = this.refuse('STS-AGENT-0245', missing);
        log.debug("Leaving AgentHosts.parseTextList(). Too long.");
        return { ok: false, result: refused };
      }
      if (values.indexOf(trimmed) < 0) {
        values.push(trimmed);
      }
    }
    if (values.length > LIST_CAP) {
      const refused = this.refuse('STS-AGENT-0245', tooMany);
      log.debug("Leaving AgentHosts.parseTextList(). Too many.");
      return { ok: false, result: refused };
    }
    log.debug("Leaving AgentHosts.parseTextList(). " + values.length);
    return { ok: true, values: values };
  }

  /**
   * Ends the live session opened longest ago, when that was more than
   * a day ago, so a full host is not full forever.
   *
   * @param row - the host
   * @returns whether a slot was freed
   */
  private endStale(row: HostRow): boolean {
    const { log, sessions, now } = this.deps;
    log.debug("Entering AgentHosts.endStale().");
    let oldest: SessionRow | null = null;
    sessions.keys('live:' + row.id).forEach(function (key) {
      const one = sessions.get(key);
      if (one && (!oldest || one.opened < oldest.opened)) {
        oldest = one;
      }
    });
    const found = oldest as SessionRow | null;
    if (!found || found.opened > now() - STALE_MS) {
      log.debug("Leaving AgentHosts.endStale(). None.");
      return false;
    }
    this.markSession(row.id, found.id, false);
    log.debug("Leaving AgentHosts.endStale(). Ended one.");
    return true;
  }

  /**
   * Writes one session as live or ended.
   *
   * @param hostId - the host
   * @param sessionId - the session
   * @param live - whether it is open
   */
  private markSession(hostId: string, sessionId: string,
      live: boolean): void {
    const { log, sessions, now } = this.deps;
    log.debug("Entering AgentHosts.markSession().");
    const key = this.sessionKey(hostId, sessionId);
    const held = sessions.get(key);
    sessions.put(key, Object.assign({}, held || {}, {
      host: hostId,
      id: sessionId,
      live: live,
      opened: live || !held ? now() : held.opened,
      ended: live ? 0 : now(),
      rev: (held ? held.rev : 0) + 1
    }));
    log.debug("Leaving AgentHosts.markSession().");
  }

  /**
   * Drops ended rows, oldest first, and keeps how many there were.
   *
   * @param hostId - the host
   * @param keys - the rows' keys
   */
  private drop(hostId: string, keys: string[]): void {
    const { log, sessions, metrics } = this.deps;
    log.debug("Entering AgentHosts.drop(). " + keys.length);
    keys.forEach(function (key) {
      const row = sessions.get(key);
      sessions.remove(key);
      if (row) {
        metrics().forget(row.id);
      }
    });
    if (keys.length && this.deps.hosts.get(hostId)) {
      metrics().dropped(hostId, keys.length);
    }
    log.debug("Leaving AgentHosts.drop().");
  }

  /**
   * Counts a session id on this host. A repeat that is still live
   * changes nothing. A repeat that has ended becomes live again and
   * does not increase unique. A new id increases both, after the
   * live cap and after dropping the oldest ended id past the unique
   * cap.
   *
   * @param row - the host
   * @param sessionId - the server's session id
   * @param quiet - whether to leave the host out of the answer
   * @returns the open result, or a refusal
   */
  private admit(row: HostRow, sessionId: string, quiet: boolean):
      OpenOk | Refused {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.admit().");
    const held = sessions.get(this.sessionKey(row.id, sessionId));
    if (!held || !held.live) {
      if (sessions.count('live:' + row.id) >= LIVE_CAP &&
          !this.endStale(row)) {
        const refused = this.refuse('STS-AGENT-0259', LIVE_FULL);
        log.debug("Leaving AgentHosts.admit(). Live cap.");
        return refused;
      }
      this.markSession(row.id, sessionId, true);
      const over = sessions.count('live:' + row.id) +
        sessions.count('ended:' + row.id) - UNIQUE_CAP;
      this.drop(row.id, sessions.first('ended:' + row.id, over));
    }
    if (quiet) {
      log.debug("Leaving AgentHosts.admit(). Quiet.");
      return { ok: true, host: null, session: { id: sessionId, live: true } };
    }
    const opened: OpenOk = {
      ok: true,
      host: this.view(row),
      session: { id: sessionId, live: true }
    };
    log.debug("Leaving AgentHosts.admit().");
    return opened;
  }

  /**
   * Creates a host. The id is chosen here. The body does not choose
   * it, and a session id on the body does not open a session. The
   * realm is the ambient one, not the caller's and not the body's.
   *
   * @param callerIn - the server's subject
   * @param bodyIn - displayName, owners, and the optional
   *   configuration
   * @returns the host, or a refusal
   */
  create(callerIn: unknown, bodyIn: unknown): HostOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.create().");
    const caller = this.callerOf(callerIn);
    const refused = this.barred(caller, '', 'create');
    if (refused) {
      log.debug("Leaving AgentHosts.create(). Not an administrator.");
      return refused;
    }
    const body = this.objectOf(bodyIn);
    if (!body) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.create(). No body.");
      return refused;
    }
    const displayName = this.text(body.displayName);
    if (!displayName || displayName.length > TEXT_MAX) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.create(). No name.");
      return refused;
    }
    if (!this.has(body, 'owners')) {
      const refused = this.refuse('STS-AGENT-0249', NAME_OWNER);
      log.debug("Leaving AgentHosts.create(). No owner field.");
      return refused;
    }
    const owners = this.parseDnList(body.owners, 'owner');
    if (owners.ok === false) {
      log.debug("Leaving AgentHosts.create(). Owners refused.");
      return owners.result;
    }
    if (!owners.values.length) {
      const refused = this.refuse('STS-AGENT-0249', NAME_OWNER);
      log.debug("Leaving AgentHosts.create(). No owner.");
      return refused;
    }
    let operators: string[] = [];
    if (this.has(body, 'operators')) {
      const parsed = this.parseDnList(body.operators, 'operator');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.create(). Operators refused.");
        return parsed.result;
      }
      operators = parsed.values;
    }
    let supervisors: string[] = [];
    if (this.has(body, 'supervisors')) {
      const parsed = this.parseDnList(body.supervisors, 'supervisor');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.create(). Supervisors refused.");
        return parsed.result;
      }
      supervisors = parsed.values;
    }
    const nobody = this.nobodyIn(owners.values.concat(operators,
      supervisors), []);
    if (nobody) {
      log.debug("Leaving AgentHosts.create(). Nobody by that name.");
      return nobody;
    }
    const own = this.selfSupervision(caller, supervisors,
      owners.values.concat(operators), []);
    const ownRefused = own.length ? this.barred(caller, '', 'create',
      { attributes: ['supervisors'], state: own }) : null;
    if (ownRefused) {
      log.debug("Leaving AgentHosts.create(). Their own supervisor.");
      return ownRefused;
    }
    let operationClasses: string[] = [];
    if (this.has(body, 'operationClasses')) {
      const parsed = this.parseClasses(body.operationClasses);
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.create(). Classes refused.");
        return parsed.result;
      }
      operationClasses = parsed.values;
    }
    // Classes of its own can relax the realm's: a Security Administrator's.
    const classesRefused = operationClasses.length
      ? this.barred(caller, '', SET_CLASSES) : null;
    if (classesRefused) {
      log.debug("Leaving AgentHosts.create(). Not the classes.");
      return classesRefused;
    }
    let roles: string[] = [];
    if (this.has(body, 'roles')) {
      const parsed = this.parseTextList(body.roles, NAME_ROLES,
        TOO_MANY_ROLES);
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.create(). Roles refused.");
        return parsed.result;
      }
      roles = parsed.values;
    }
    let spiffeIds: string[] = [];
    if (this.has(body, 'spiffeIds')) {
      const parsed = this.parseTextList(body.spiffeIds, NAME_SPIFFE,
        TOO_MANY_SPIFFE);
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.create(). SPIFFE refused.");
        return parsed.result;
      }
      spiffeIds = parsed.values;
    }
    const mapped = this.mapping(body, null);
    if (mapped.ok === false) {
      log.debug("Leaving AgentHosts.create(). No application.");
      return mapped;
    }
    if (this.applicationTaken(mapped.application, '')) {
      const refused = this.refuse('STS-AGENT-0926', APPLICATION_TAKEN);
      log.debug("Leaving AgentHosts.create(). The application is taken.");
      return refused;
    }
    const clientId = mapped.clientId;
    if (this.deps.hosts.size() >= HOST_CAP) {
      const refused = this.refuse('STS-AGENT-0310', HOSTS_FULL);
      log.debug("Leaving AgentHosts.create(). Full.");
      return refused;
    }
    const revs: Record<string, number> = {};
    FIELDS.forEach(function (name) {
      revs[name] = 1;
    });
    const row: HostRow = {
      id: stsCrypto.randomUuid(),
      displayName: displayName,
      owners: this.boundOf(owners.values),
      operators: this.boundOf(operators),
      roles: roles,
      supervisors: this.boundOf(supervisors),
      operationClasses: operationClasses,
      classesReach: this.reachOf(mapped.application, clientId,
        operationClasses),
      application: mapped.application,
      clientId: clientId,
      spiffeIds: spiffeIds,
      realm: this.deps.realm(),
      revs: revs
    };
    this.deps.hosts.put(row.id, row);
    const out = { ok: true as const, host: this.view(row) };
    log.debug("Leaving AgentHosts.create().");
    return out;
  }

  /**
   * Deletes a host. An owner cannot. The record, including its
   * counters, goes with it. Ending a session does not.
   *
   * @param callerIn - the server's subject
   * @param idIn - the host id
   * @returns the id, or a refusal
   */
  delete(callerIn: unknown, idIn: unknown): DeleteOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.delete().");
    const id = this.text(idIn);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.delete(). No id.");
      return refused;
    }
    const caller = this.callerOf(callerIn);
    const refused = this.barred(caller, id, 'delete');
    if (refused) {
      log.debug("Leaving AgentHosts.delete(). Not an administrator.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.delete(). Missing.");
      return refused;
    }
    // A HELD HOST STAYS (#3028). Its id is what every hold at it names, and
    // what a token issued on an agent there, or below one, is stopped by.
    if (this.held(id)) {
      const refused = this.refuse('STS-AGENT-0988', HELD_DELETE);
      log.debug("Leaving AgentHosts.delete(). Held.");
      return refused;
    }
    const { hosts, sessions } = this.deps;
    hosts.remove(id);
    // The realm's figures stay. A session another node opens now is a row
    // of no host, which `sweep()` removes and nothing shows.
    this.drop(id, sessions.keys('live:' + id)
      .concat(sessions.keys('ended:' + id)));
    this.deps.metrics().forgetHost(id);
    log.debug("Leaving AgentHosts.delete().");
    return { ok: true, id: id };
  }

  // Whether a hold is in force at the host. One that cannot be read is, so
  // nothing is taken out of a hold because its register did not answer.
  private held(id: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.held().");
    let yes = true;
    try {
      yes = this.deps.heldAt(id) !== false;
    } catch (e) {
      log.debug("Caught in AgentHosts.held(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHosts.held(). " + yes);
    return yes;
  }

  // Keeps this host as one its application's names were on: its client
  // ids, and its identifier and GNAP instance identifiers (#3586). False
  // when that could not be read or written.
  private keptClients(row: HostRow): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.keptClients().");
    let ok = false;
    try {
      const found = row.application
        ? this.deps.applications().get(row.application) : null;
      const clients = [row.clientId || '', row.application || '']
        .concat(AgentHosts.namesIn(found));
      const bound = this.deps.bound();
      clients.filter((one, i, all) => !!one && all.indexOf(one) === i)
        .forEach((one) => {
          bound.keepClientHosts(one, [row.id]);
        });
      ok = true;
    } catch (e) {
      log.debug("Caught in AgentHosts.keptClients(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHosts.keptClients(). " + ok);
    return ok;
  }

  /**
   * Whether this register holds a session, on whichever host.
   *
   * @param sessionId - the session's id
   * @returns true while its row is kept
   */
  holdsSession(sessionId: string): boolean {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.holdsSession().");
    log.debug("Leaving AgentHosts.holdsSession().");
    return sessions.keys('id:' + sessionId).length > 0;
  }

  /**
   * Takes an application for one host, runs the write that names it, and
   * keeps the claim only if the host now holds it. Two nodes naming one
   * application at the same moment are told apart here: the row of one has
   * not reached the other yet, and the claim has.
   *
   * @param application - the application to take, or '' when the write
   *   takes none
   * @param self - the host being changed, or '' for a new one
   * @param write - the write, which runs in one turn
   * @returns the write's answer, or a refusal
   */
  private async withClaim(application: string, self: string,
      write: () => HostOk | Refused): Promise<HostOk | Refused> {
    const { log, hosts, claims, realmSince } = this.deps;
    log.debug("Entering AgentHosts.withClaim().");
    if (!application) {
      const plain = write();
      log.debug("Leaving AgentHosts.withClaim(). Nothing to take.");
      return plain;
    }
    if (this.applicationTaken(application, self)) {
      log.debug("Leaving AgentHosts.withClaim(). Held.");
      return this.refuse('STS-AGENT-0926', APPLICATION_TAKEN);
    }
    const store = claims();
    // THE REALM'S OWN INSTANT IS PART OF WHAT IS CLAIMED. A claim is filed
    // under the realm's id and outlives the realm, so one made again under
    // that id would be refused a client no host of it has. Every node holds
    // the same `createdAt` (`persistence.js`, `realmInstance()`).
    const value = JSON.stringify(['app:' + application, realmSince()]);
    const ask = function (): Promise<any> {
      return store.claim({ scope: CLIENT_SCOPE, value: value,
                           ttlMs: CLIENT_CLAIM_MS });
    };
    let claimed = await ask();
    // A host that has just let go of the client gives its claim back once
    // its write has committed, which may be a moment after it was answered.
    for (let i = 0; i < CLIENT_RETRIES && claimed.reason === 'used' &&
         !hosts.keys('app:' + application).length; i += 1) {
      await new Promise(function (resolve) {
        setTimeout(resolve, CLIENT_RETRY_MS);
      });
      claimed = await ask();
    }
    if (claimed.ok !== true) {
      log.debug("Leaving AgentHosts.withClaim(). Not claimed.");
      return claimed.reason === 'used'
        ? this.refuse('STS-AGENT-0926', APPLICATION_TAKEN)
        : this.refuse('STS-AGENT-0584', CLIENT_UNSURE);
    }
    writeScope.compensate(function () {
      return store.release(claimed.handle);
    });
    // The write asks the index again: the claim was waited for.
    const answer = write();
    const written = answer.ok === true ? hosts.change(answer.host.id,
      function (copy) {
        copy.clientClaim = claimed.handle;
      }) : null;
    if (!written) {
      await store.release(claimed.handle);
    }
    log.debug("Leaving AgentHosts.withClaim(). " + answer.ok);
    return answer;
  }

  /**
   * The application a write would leave a host naming, or '' where the
   * write is refused, which is the write's to say.
   *
   * @param body - the request's body
   * @param row - the host it changes, or null for a new one
   * @returns the application's identifier, or ''
   */
  private applicationIn(body: unknown, row: HostRow | null): string {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.applicationIn().");
    const record = this.objectOf(body);
    const mapped = record ? this.mapping(record, row) : null;
    log.debug("Leaving AgentHosts.applicationIn().");
    return mapped && mapped.ok === true ? mapped.application : '';
  }

  /**
   * The application a write names, and the client id it leaves: from
   * `application`, from `clientId` (the one application that registers it),
   * or what the host already names. A host stored before #3521 is given its
   * client id's. Whatever is left, an application in this realm's register
   * is required.
   *
   * @param body - the request's body
   * @param row - the host it changes, or null for a new one
   * @returns the two, or a refusal
   */
  private mapping(body: Record<string, any>, row: HostRow | null):
      { ok: true, application: string, clientId: string } | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.mapping().");
    let named: string | null = null;
    if (this.has(body, 'application')) {
      if (typeof body.application !== 'string' ||
          body.application.trim().length > TEXT_MAX) {
        const refused = this.refuse('STS-AGENT-0922', NAME_APPLICATION);
        log.debug("Leaving AgentHosts.mapping(). Bad application.");
        return refused;
      }
      // An empty field names nothing: what else is named, or the host's own,
      // decides, and with nothing at all it is refused below.
      named = body.application.trim() || null;
    }
    let client: string | null = null;
    if (this.has(body, 'clientId')) {
      if (typeof body.clientId !== 'string' ||
          body.clientId.trim().length > TEXT_MAX) {
        const refused = this.refuse('STS-AGENT-0245', NAME_CLIENT);
        log.debug("Leaving AgentHosts.mapping(). Bad client id.");
        return refused;
      }
      client = body.clientId.trim();
    }
    const register = this.deps.applications();
    let application = '';
    if (named !== null) {
      const found = register.get(named);
      if (!found) {
        const refused = this.refuse('STS-AGENT-0923', NO_APPLICATION);
        log.debug("Leaving AgentHosts.mapping(). No such application.");
        return refused;
      }
      application = String(found.identifier);
    }
    const before = row ? row.application || '' : '';
    let clientId = client !== null ? client : (row ? row.clientId : '');
    if (client) {
      const owners = this.ownersOf(client);
      if (application && owners.indexOf(application) < 0) {
        const refused = this.refuse('STS-AGENT-0924',
          CLIENT_NOT_APPLICATION);
        log.debug("Leaving AgentHosts.mapping(). Another's client.");
        return refused;
      }
      if (!application) {
        if (owners.length !== 1) {
          const refused = this.refuse('STS-AGENT-0925',
            CLIENT_NO_APPLICATION);
          log.debug("Leaving AgentHosts.mapping(). No one application.");
          return refused;
        }
        application = owners[0];
      }
    }
    if (!application) {
      application = before;
    }
    if (!application && clientId) {
      // Stored before #3521: its client id's application, if only one has
      // it.
      const owners = this.ownersOf(clientId);
      application = owners.length === 1 ? owners[0] : '';
    }
    if (!application) {
      const refused = this.refuse('STS-AGENT-0922', NAME_APPLICATION);
      log.debug("Leaving AgentHosts.mapping(). None.");
      return refused;
    }
    if (client === null && clientId && application !== before &&
        this.ownersOf(clientId).indexOf(application) < 0) {
      // The client id was the application's the host no longer names.
      clientId = '';
    }
    log.debug("Leaving AgentHosts.mapping().");
    return { ok: true, application: application, clientId: clientId };
  }

  /**
   * The OAuth client ids a host's agents use: those its application
   * registers, and the client id of a host stored before #3521.
   *
   * @param host - the host, as a view or a row
   * @returns the client ids, without repeats
   */
  clientIdsOf(host: { application?: string, clientId?: string }): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.clientIdsOf().");
    const out: string[] = [];
    const found = host && host.application
      ? this.deps.applications().get(String(host.application)) : null;
    [].concat(found && found.fields ? found.fields.oauthClientId || [] : [])
      .map(String).concat(host && !host.application && host.clientId
        ? [String(host.clientId)] : [])
      .forEach(function (one: string) {
        if (one && out.indexOf(one) < 0) {
          out.push(one);
        }
      });
    log.debug("Leaving AgentHosts.clientIdsOf(). " + out.length);
    return out;
  }

  /**
   * Every name a host's agents' credentials may call its application by
   * (#3586): the client ids of `clientIdsOf()`, then the application's
   * identifier and its GNAP instance identifiers.
   *
   * @param host - the host, as a view or a row
   * @returns the names, without repeats
   */
  namesOf(host: { application?: string, clientId?: string }): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.namesOf().");
    const out = this.clientIdsOf(host);
    const found = host && host.application
      ? this.deps.applications().get(String(host.application)) : null;
    AgentHosts.namesIn(found).forEach(function (one: string) {
      if (one && out.indexOf(one) < 0) {
        out.push(one);
      }
    });
    log.debug("Leaving AgentHosts.namesOf(). " + out.length);
    return out;
  }

  /**
   * Every name a credential may call an application by (#3586): its OAuth
   * client ids, its identifier and its GNAP instance identifiers.
   *
   * @param found - the application, or null
   * @returns the names, client ids first, possibly with repeats
   */
  static namesIn(found: { identifier?: string, fields?: any } | null):
      string[] {
    helpers.log.debug("Entering AgentHosts.namesIn().");
    const fields = (found && found.fields) || {};
    const listed = function (value: unknown): string[] {
      return [].concat(value === undefined || value === null ? []
        : value as any).map(String);
    };
    const out = listed(fields.oauthClientId)
      .concat(found && found.identifier ? [String(found.identifier)] : [],
        listed(fields.gnapInstanceId))
      .filter((one) => !!one);
    helpers.log.debug("Leaving AgentHosts.namesIn(). " + out.length);
    return out;
  }

  /**
   * The identifiers of the applications that register a client id.
   *
   * @param clientId - the client id
   * @returns the identifiers, without repeats
   */
  private ownersOf(clientId: string): string[] {
    // On the path of every token an agent asks for: no Entering/Leaving
    // pair, which would drown the log.
    const out: string[] = [];
    if (!clientId) {
      return out;
    }
    for (const one of this.deps.applications().everyForClientId(clientId) ||
         []) {
      const id = String((one && one.identifier) || '');
      if (id && out.indexOf(id) < 0) {
        out.push(id);
      }
    }
    return out;
  }

  /**
   * The identifiers of the applications a credential's name calls (#3586):
   * those registering it as a client id, then those whose identifier or
   * GNAP instance identifier it is. Both off the register's indexes.
   *
   * @param name - the name
   * @returns the identifiers, without repeats
   */
  private applicationsNamed(name: string): string[] {
    // On the path of every token an agent asks for: no Entering/Leaving
    // pair, which would drown the log.
    const out = this.ownersOf(name);
    const register = this.deps.applications();
    if (!name || typeof register.everyForName !== 'function') {
      return out;
    }
    for (const one of register.everyForName(name) || []) {
      const id = String((one && one.identifier) || '');
      if (id && out.indexOf(id) < 0) {
        out.push(id);
      }
    }
    return out;
  }

  /**
   * Whether a host other than `self` names this application, or was stored
   * before #3521 under one of its client ids.
   *
   * @param application - the application's identifier
   * @param self - the host being changed, or ''
   * @returns true when another has it
   */
  private applicationTaken(application: string, self: string): boolean {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.applicationTaken().");
    const others = function (ids: string[]): string[] {
      return ids.filter(function (one) {
        return one !== self;
      });
    };
    if (others(hosts.keys('app:' + application)).length) {
      log.debug("Leaving AgentHosts.applicationTaken(). Named.");
      return true;
    }
    const found = this.deps.applications().get(application);
    const ids = found && found.fields
      ? [].concat(found.fields.oauthClientId || []).map(String) : [];
    const stored = ids.some((clientId) => {
      return others(hosts.keys('client:' + clientId)).some(function (one) {
        const row = hosts.get(one);
        return !!row && !row.application && row.clientId === clientId;
      });
    });
    log.debug("Leaving AgentHosts.applicationTaken(). " + stored);
    return stored;
  }

  /**
   * Gives back the claim of a client a host no longer has, once the host's
   * own write has committed. **Not waited for**: that write commits when the
   * request is over, so a request that waited would never end.
   *
   * @param handle - the claim, or nothing
   */
  private letGo(handle?: ClaimHandle | null): void {
    const { log, claims } = this.deps;
    log.debug("Entering AgentHosts.letGo().");
    if (handle) {
      writeScope.afterCommit(function () {
        return claims().releaseAtCommit([handle]);
      });
    }
    log.debug("Leaving AgentHosts.letGo(). " + !!handle);
  }

  /**
   * `create()` for a door: the client id is one host's in the whole
   * cluster.
   *
   * @param callerIn - the server's subject
   * @param bodyIn - as `create()` takes it
   * @returns a promise of the host, or of a refusal
   */
  async createClaimed(callerIn: unknown, bodyIn: unknown):
      Promise<HostOk | Refused> {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.createClaimed().");
    const out = await this.withClaim(this.applicationIn(bodyIn, null), '',
      () => {
        return this.create(callerIn, bodyIn);
      });
    log.debug("Leaving AgentHosts.createClaimed(). " + out.ok);
    return out;
  }

  /**
   * `update()` for a door that may name a client.
   *
   * @param callerIn - the server's subject
   * @param idIn - the host id
   * @param bodyIn - as `update()` takes it
   * @returns a promise of the host, or of a refusal
   */
  async updateClaimed(callerIn: unknown, idIn: unknown, bodyIn: unknown):
      Promise<HostOk | Refused> {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.updateClaimed().");
    const id = this.text(idIn);
    const held = hosts.get(id);
    const named = held ? this.applicationIn(bodyIn, held) : '';
    let before: HostRow | null = null;
    const out = await this.withClaim(
      held && named !== (held.application || '') ? named : '', id, () => {
        before = hosts.get(id);
        return this.update(callerIn, idIn, bodyIn);
      });
    const old = before as HostRow | null;
    if (out.ok === true && old && claimKeyOf(old) !==
        claimKeyOf(out.host as unknown as HostRow)) {
      this.letGo(old.clientClaim);
    }
    log.debug("Leaving AgentHosts.updateClaimed(). " + out.ok);
    return out;
  }

  /**
   * `delete()` for a door: the client id may be another host's at once.
   *
   * @param callerIn - the server's subject
   * @param idIn - the host id
   * @returns a promise of the id, or of a refusal
   */
  async deleteClaimed(callerIn: unknown, idIn: unknown):
      Promise<DeleteOk | Refused> {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.deleteClaimed().");
    const held = hosts.get(this.text(idIn));
    const out = this.delete(callerIn, idIn);
    if (out.ok === true && held) {
      this.letGo(held.clientClaim);
    }
    log.debug("Leaving AgentHosts.deleteClaimed(). " + out.ok);
    return out;
  }

  /**
   * One host. An unknown id is a refusal, not a live record.
   *
   * @param idIn - the host id
   * @param counted - false on a request, which leaves `live` and `unique` 0:
   *   counting them reads every session of the host
   * @returns the host, or a refusal
   */
  get(idIn: unknown, counted: boolean = true): HostOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.get().");
    const id = this.text(idIn);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.get(). No id.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.get(). Missing.");
      return refused;
    }
    const out = { ok: true as const, host: this.view(row, counted) };
    log.debug("Leaving AgentHosts.get().");
    return out;
  }

  /**
   * A host's ownership, for `common/ownership.ts`: its owners and its
   * operators, who hold and restore the agents on it.
   *
   * @param id - the host's id
   * @returns `{ id, owners }`, or null when there is no such host
   */
  ownership(id: string): { id: string, owners: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.ownership().");
    const row = this.deps.hosts.get(String(id || '').trim().toLowerCase());
    log.debug("Leaving AgentHosts.ownership(). " + !!row);
    return row ? { id: row.id,
      owners: this.placesOf(row.owners.concat(row.operators)) }
      : null;
  }

  /**
   * Who a host names, each on its own, for the access-control policy.
   *
   * @param id - the host's id
   * @returns the owners and the operators, or null for no such host
   */
  stewards(id: string): { id: string, owner: string[],
      operator: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.stewards().");
    const row = this.deps.hosts.get(String(id || '').trim().toLowerCase());
    log.debug("Leaving AgentHosts.stewards(). " + !!row);
    return row ? { id: row.id, owner: this.placesOf(row.owners),
      operator: this.placesOf(row.operators) } : null;
  }

  /**
   * Whether any of these distinguished names owns or operates a host, from
   * the index.
   *
   * @param dns - a person's distinguished name and their groups'
   * @returns whether one does
   */
  ownsAny(dns: string[]): boolean {
    const { log, hosts, party } = this.deps;
    log.debug("Entering AgentHosts.ownsAny().");
    const yes = dns.some(function (dn) {
      return party.keys(stewardKey(dn)).some((key) =>
        hosts.count('steward:' + key) > 0);
    });
    log.debug("Leaving AgentHosts.ownsAny(). " + yes);
    return yes;
  }

  /**
   * The hosts that any of these distinguished names owns or operates, from
   * the index, by name: a page is the same in every process.
   *
   * @param dns - a person's distinguished name and their groups'
   * @returns the hosts
   */
  stewardedBy(dns: string[]): HostView[] {
    const { log, hosts, party } = this.deps;
    log.debug("Entering AgentHosts.stewardedBy().");
    const ids = new Set<string>();
    dns.forEach(function (dn) {
      party.keys(stewardKey(dn)).forEach((key) =>
        hosts.keys('steward:' + key).forEach((id) => ids.add(id)));
    });
    const out: HostView[] = [];
    ids.forEach((id) => {
      const row = hosts.get(id);
      if (row) {
        out.push(this.view(row));
      }
    });
    out.sort(function (a, b) {
      return a.displayName.localeCompare(b.displayName, 'en',
        { numeric: true }) ||
        (a.id < b.id ? -1 : 1);
    });
    log.debug("Leaving AgentHosts.stewardedBy(). " + out.length);
    return out;
  }

  /**
   * A host's own Agent Supervisors (#3523), as DNs now.
   *
   * @param id - the host's id
   * @returns the DNs, [] for a host that names none, and null for no such
   *   host
   */
  supervisorsOf(id: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.supervisorsOf().");
    const row = this.deps.hosts.get(String(id || '').trim().toLowerCase());
    const out = row ? this.placesOf(row.supervisors || []) : null;
    log.debug("Leaving AgentHosts.supervisorsOf(). " + (out && out.length));
    return out;
  }

  /**
   * The hosts an application is bound to that name rules of their own for
   * its agents: Agent Supervisors of their own (#3523), or operation
   * classes of their own (#3584), whose reach is the application's names
   * (#3589). A change of the
   * names the application answers to moves agents onto or off such a host,
   * so it is a Security Administrator's act (#3586). By the index: the hosts
   * that name the application, and those stored before #3521 under one of
   * its client ids. A store that cannot be read throws, and the caller
   * counts it as bound.
   *
   * @param identifier - the application's identifier
   * @param clientIds - its OAuth client ids
   * @returns the hosts' ids
   */
  ownRuleHostsOf(identifier: string, clientIds: string[]): string[] {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.ownRuleHostsOf().");
    const out: string[] = [];
    const add = function (id: string): void {
      const row = hosts.get(id);
      if (row && ((row.supervisors || []).length ||
          (row.operationClasses || []).length) && out.indexOf(id) < 0) {
        out.push(id);
      }
    };
    const application = this.text(identifier);
    if (application) {
      hosts.keys('app:' + application).forEach(add);
    }
    (clientIds || []).forEach((clientId) => {
      const key = this.text(clientId);
      if (key) {
        hosts.keys('client:' + key).forEach(function (id) {
          const row = hosts.get(id);
          if (row && !row.application && row.clientId === key) {
            add(id);
          }
        });
      }
    });
    log.debug("Leaving AgentHosts.ownRuleHostsOf(). " + out.length);
    return out.sort();
  }

  /**
   * A host's own operation classes (#3584), as stored.
   *
   * @param id - the host's id
   * @returns `operation=class` entries, [] for a host that names none, and
   *   null for no such host
   */
  operationClassesOf(id: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.operationClassesOf().");
    const row = this.deps.hosts.get(String(id || '').trim().toLowerCase());
    const out = row ? (row.operationClasses || []).slice() : null;
    log.debug("Leaving AgentHosts.operationClassesOf(). " +
      (out && out.length));
    return out;
  }

  /**
   * The application and client id a host is mapped to (#3589), for what a
   * held re-pointing was approved on; null for no such host.
   *
   * @param id - the host
   * @returns `[application, clientId]`, or null
   */
  mappingOf(id: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.mappingOf().");
    const row = this.deps.hosts.get(String(id || '').trim().toLowerCase());
    const out = row ? [row.application || '', row.clientId || ''] : null;
    log.debug("Leaving AgentHosts.mappingOf(). " + !!out);
    return out;
  }

  /**
   * WHETHER AN UPDATE RE-POINTS A HOST WITH CLASSES (#3589): it names
   * another application or client id for a host that has operation classes
   * of its own, or will have them after it. A host's classes reach the
   * agents whose credentials are its application's, so pointing it at
   * another application carries its classes to other agents: the same act
   * as setting them (`setOperationClasses`), and held as that is. An
   * update that would be refused for its application re-points nothing.
   *
   * @param idIn - the host
   * @param bodyIn - the update
   * @returns whether it does
   */
  repoints(idIn: unknown, bodyIn: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.repoints().");
    const row = this.deps.hosts.get(String(idIn || '').trim()
      .toLowerCase());
    const body = this.objectOf(bodyIn);
    if (!row || !body) {
      log.debug("Leaving AgentHosts.repoints(). No host.");
      return false;
    }
    const out = this.repointed(body, row, this.classesAfter(body, row));
    log.debug("Leaving AgentHosts.repoints(). " + out);
    return out;
  }

  // The classes a host has after an update: the body's where they parse.
  private classesAfter(body: Record<string, any>, row: HostRow): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.classesAfter().");
    let after = row.operationClasses || [];
    if (this.has(body, 'operationClasses')) {
      const parsed = this.parseClasses(body.operationClasses);
      after = parsed.ok === false ? after : parsed.values;
    }
    log.debug("Leaving AgentHosts.classesAfter(). " + after.length);
    return after;
  }

  // Whether this body maps a host with these classes elsewhere.
  private repointed(body: Record<string, any>, row: HostRow,
      after: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.repointed().");
    if (!(row.operationClasses || []).length && !after.length) {
      log.debug("Leaving AgentHosts.repointed(). No classes.");
      return false;
    }
    if (!this.has(body, 'application') && !this.has(body, 'clientId')) {
      log.debug("Leaving AgentHosts.repointed(). Not named.");
      return false;
    }
    const mapped = this.mapping(body, row);
    const out = mapped.ok !== false &&
      (mapped.application !== (row.application || '') ||
       mapped.clientId !== (row.clientId || ''));
    log.debug("Leaving AgentHosts.repointed(). " + out);
    return out;
  }

  /**
   * WHOM A HOST'S CLASSES ARE SET FOR (#3589): `name agent` of each client
   * name of the application and of the client id, and the agent that holds
   * it now, sorted. A name nobody holds, or whose holder cannot be read, is
   * left out: an agent bound to it later takes the classes only where they
   * ask for more. No classes reach nobody. The cost is the application's
   * names, each one index lookup. A GNAP instance identifier is not one of
   * them (#3586): an agent's credential names a GNAP client by its
   * application's identifier, which is, and `issueCredential` refuses an
   * instance identifier, so no agent could hold one.
   *
   * @param application - the host's application
   * @param clientId - the host's client id
   * @param classes - the host's classes
   * @returns the pairs
   */
  private reachOf(application: string, clientId: string,
      classes: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reachOf().");
    if (!classes.length) {
      log.debug("Leaving AgentHosts.reachOf(). No classes.");
      return [];
    }
    const found = application ? this.deps.applications().get(application)
      : null;
    const given = found && found.fields ? found.fields.oauthClientId : [];
    const names = [application, clientId].concat(Array.isArray(given) ?
      given : [given]).map((one) => String(one || '').trim())
      .filter((one, i, all) => !!one && all.indexOf(one) === i);
    const out: string[] = [];
    names.forEach((name) => {
      const agent = this.deps.clientAgent(name);
      if (agent) {
        out.push(AgentHosts.reachKey(name, agent));
      }
    });
    out.sort();
    log.debug("Leaving AgentHosts.reachOf(). " + out.length);
    return out;
  }

  // One pair of `classesReach`: the name and the agent, by its bare id.
  private static reachKey(name: string, agent: string): string {
    // On the path of every question about a host with classes: no
    // Entering/Leaving pair, which would drown the log.
    return String(name).trim().toLowerCase() + ' ' + String(agent).trim()
      .toLowerCase().replace(/^urn:uuid:/, '').replace(/^agent:/, '');
  }

  /**
   * Whether a host's classes were set for this agent's client (#3589): the
   * host names no classes, or the pair is in its `classesReach`. A host
   * that is not there reaches nobody.
   *
   * @param id - the host
   * @param name - the client id of the credential
   * @param agent - the agent, by its id or urn
   * @returns whether they are its layer
   */
  reaches(id: string, name: string, agent: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reaches().");
    const row = this.deps.hosts.get(String(id || '').trim().toLowerCase());
    const out = !!row && (!(row.operationClasses || []).length ||
      (row.classesReach || []).indexOf(AgentHosts.reachKey(name, agent)) >=
        0);
    log.debug("Leaving AgentHosts.reaches(). " + out);
    return out;
  }

  /**
   * Whether an update takes the host's classes to agents other than those
   * they were set for (#3589), for two-person approval: the classes are
   * sent, or the host re-pointed, and whom they reach would change.
   *
   * @param idIn - the host
   * @param bodyIn - the update
   * @returns whether it does
   */
  reachChanges(idIn: unknown, bodyIn: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reachChanges().");
    const row = this.deps.hosts.get(String(idIn || '').trim()
      .toLowerCase());
    const body = this.objectOf(bodyIn);
    if (!row || !body) {
      log.debug("Leaving AgentHosts.reachChanges(). No host.");
      return false;
    }
    if (!this.has(body, 'operationClasses') &&
        !this.repointed(body, row, this.classesAfter(body, row))) {
      log.debug("Leaving AgentHosts.reachChanges(). Not written.");
      return false;
    }
    const reach = this.reachAfter(idIn, bodyIn) || [];
    const out = reach.length > 0 &&
      JSON.stringify(reach) !== JSON.stringify(row.classesReach || []);
    log.debug("Leaving AgentHosts.reachChanges(). " + out);
    return out;
  }

  /**
   * WHOM A HOST'S CLASSES WOULD REACH AFTER AN UPDATE (#3589): the pairs
   * `reachOf()` takes for the application, client id and classes the host
   * has once the body is applied. Two-person approval rests on it, so an
   * agent bound to a client of the host after a request was held makes the
   * approval stale, and the approver is shown it. An update that would be
   * refused for its application reaches nobody.
   *
   * @param idIn - the host
   * @param bodyIn - the update
   * @returns the pairs, or null for no such host
   */
  reachAfter(idIn: unknown, bodyIn: unknown): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reachAfter().");
    const row = this.deps.hosts.get(String(idIn || '').trim()
      .toLowerCase());
    const body = this.objectOf(bodyIn) || {};
    if (!row) {
      log.debug("Leaving AgentHosts.reachAfter(). No host.");
      return null;
    }
    const mapped = this.mapping(body, row);
    const out = mapped.ok === false ? [] : this.reachOf(mapped.application,
      mapped.clientId, this.classesAfter(body, row));
    log.debug("Leaving AgentHosts.reachAfter(). " + out.length);
    return out;
  }

  /**
   * The ids of the hosts that name any of these DNs among their own Agent
   * Supervisors (#3523), from the index, in one order in every process.
   *
   * @param dns - a person's distinguished name and their groups'
   * @returns the ids
   */
  supervisedBy(dns: string[]): string[] {
    const { log, hosts, party } = this.deps;
    log.debug("Entering AgentHosts.supervisedBy().");
    const ids = new Set<string>();
    dns.forEach(function (dn) {
      party.keys(stewardKey(dn)).forEach((key) =>
        hosts.keys('supervisor:' + key).forEach((id) => ids.add(id)));
    });
    const out = Array.from(ids).sort();
    log.debug("Leaving AgentHosts.supervisedBy(). " + out.length);
    return out;
  }

  /**
   * The ids of the hosts that name Agent Supervisors of their own (#3523),
   * from the index.
   *
   * @returns the ids
   */
  withOwnSupervisors(): string[] {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.withOwnSupervisors().");
    const out = hosts.keys('supervised').slice().sort();
    log.debug("Leaving AgentHosts.withOwnSupervisors(). " + out.length);
    return out;
  }

  /**
   * Every host bound to a credential's name: every host that names an
   * application registering it as an OAuth client id, or whose identifier
   * or GNAP instance identifier it is (#3586), and one stored before #3521
   * under it; and every host named by an agent whose OWN client it is,
   * where no host's application answers to it (#3695). There is one,
   * unless two processes each made one at the same moment, two
   * applications answer to the name, or the agent names several.
   * `hostForClient()` says '' for those, as it does for none, and a hold at
   * either still counts. THIS IS THE ONE LOOKUP FROM A CREDENTIAL TO ITS
   * HOSTS: a hold, a host's supervisors, the hosts an issuance records and
   * a host-scoped rule all ask it.
   *
   * THE SECOND PATH (#3695). An agent may name its hosts. One that has an
   * application of its own, a client id no host's application registers,
   * is on the hosts it names, and its client finds them here, so everything
   * a host decides about the agents on it (its supervisors, its operation
   * classes, its holds, its sessions) reaches that agent too. An agent with
   * no client of its own is found the other way round, by its host's
   * application (`agents.ts`, `inheritedOf()`), and adds nothing here.
   *
   * @param clientId - the name: a client id, an application's identifier
   *   or a GNAP instance identifier
   * @returns the ids, read off the indexes
   */
  hostsOfClient(clientId: unknown): string[] {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.hostsOfClient().");
    const key = this.text(clientId);
    const out = this.applicationHostsOf(key);
    // Only for a client no host's application registers: a host's own
    // client stays on that host, whatever an agent holding it names.
    if (key && !out.length) {
      this.deps.agentHostsOfClient(key).forEach(function (id: string) {
        if (id && out.indexOf(id) < 0 && hosts.get(id)) {
          out.push(id);
        }
      });
    }
    log.debug("Leaving AgentHosts.hostsOfClient(). " + out.length);
    return out;
  }

  /**
   * The hosts whose application answers to a name (a client id it
   * registers, its identifier or a GNAP instance identifier, #3586), and
   * one stored before #3521 under it: the application register's indexes
   * alone, never an agent's own client. Which agents a host's application stands in for is asked
   * of this (`agents.ts`, `inheritorsOf()`), so an agent's own client is
   * never taken for its host's.
   *
   * @param clientId - the client's id
   * @returns the ids, read off the indexes
   */
  applicationHostsOf(clientId: unknown): string[] {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.applicationHostsOf().");
    const key = this.text(clientId);
    const out: string[] = [];
    const add = function (id: string): void {
      if (out.indexOf(id) < 0) {
        out.push(id);
      }
    };
    if (key) {
      this.applicationsNamed(key).forEach(function (application) {
        hosts.keys('app:' + application).forEach(add);
      });
      hosts.keys('client:' + key).forEach(function (id) {
        const row = hosts.get(id);
        if (row && !row.application && row.clientId === key) {
          add(id);
        }
      });
    }
    log.debug("Leaving AgentHosts.applicationHostsOf(). " + out.length);
    return out;
  }

  /**
   * The one host this name is on (`hostsOfClient()`): the one whose
   * application answers to it, as an OAuth client id it registers, its
   * identifier or a GNAP instance identifier (#3586), or the one named by
   * the agent whose own client it is (#3695).
   *
   * The indexes answer: the application register's, the hosts' and the
   * agents' (`host:<id>` and the client's slot). It is not a walk of the
   * hosts. Zero hosts, or two, is ''. An empty client id is ''. This grants
   * nothing and opens no session. A client id is not an agent id.
   *
   * @param clientId - the client the server already authenticated
   * @returns that host's id, or ''
   */
  hostForClient(clientId: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.hostForClient().");
    const hits = this.hostsOfClient(clientId);
    const found = hits.length === 1 ? hits[0] : '';
    log.debug("Leaving AgentHosts.hostForClient().");
    return found;
  }

  /**
   * Changes configuration. An operator may change neither owners,
   * operators nor roles. Owners that are only the caller are refused. A list
   * that would leave nobody is refused, and the stored owners stay.
   * Counters on the body are ignored.
   *
   * @param callerIn - the server's subject
   * @param idIn - the host id
   * @param bodyIn - the fields to change
   * @returns the host, or a refusal
   */
  update(callerIn: unknown, idIn: unknown, bodyIn: unknown):
      HostOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.update().");
    const id = this.text(idIn);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.update(). No id.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.update(). Missing.");
      return refused;
    }
    const body = this.objectOf(bodyIn);
    if (!body) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.update(). No body.");
      return refused;
    }
    const caller = this.callerOf(callerIn);
    const refused = this.barred(caller, id, 'update', {
      attributes: FIELDS.filter((name) => this.has(body, name)) });
    if (refused) {
      log.debug("Leaving AgentHosts.update(). Not permitted.");
      return refused;
    }
    let owners = row.owners;
    if (this.has(body, 'owners')) {
      const parsed = this.parseDnList(body.owners, 'owner');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Owners refused.");
        return parsed.result;
      }
      const left = this.barred(caller, id, 'update', {
        aspect: 'set-owners', ownersAfter: parsed.values });
      if (left) {
        log.debug("Leaving AgentHosts.update(). The owners it leaves.");
        return left;
      }
      owners = parsed.values;
    }
    let operators = row.operators;
    if (this.has(body, 'operators')) {
      const parsed = this.parseDnList(body.operators, 'operator');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Operators refused.");
        return parsed.result;
      }
      operators = parsed.values;
    }
    let supervisors = row.supervisors || [];
    if (this.has(body, 'supervisors')) {
      const parsed = this.parseDnList(body.supervisors, 'supervisor');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Supervisors refused.");
        return parsed.result;
      }
      supervisors = parsed.values;
    }
    const nobody = this.nobodyIn(owners.concat(operators, supervisors),
      row.owners.concat(row.operators, row.supervisors || []));
    if (nobody) {
      log.debug("Leaving AgentHosts.update(). Nobody by that name.");
      return nobody;
    }
    // Who supervises what they own is asked whenever a change writes one of
    // the three lists: an owner added to a host they supervise is the same.
    const own = ['supervisors', 'owners', 'operators'].some((name) =>
      this.has(body, name)) ? this.selfSupervision(caller, supervisors,
        owners.concat(operators), this.barredRelations(caller, id)) : [];
    const ownRefused = own.length ? this.barred(caller, id, 'update',
      { attributes: ['supervisors'], state: own }) : null;
    if (ownRefused) {
      log.debug("Leaving AgentHosts.update(). Their own supervisor.");
      return ownRefused;
    }
    let operationClasses = row.operationClasses || [];
    if (this.has(body, 'operationClasses')) {
      const parsed = this.parseClasses(body.operationClasses);
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Classes refused.");
        return parsed.result;
      }
      // Only a change is the Security Administrator's: the console's form
      // sends them back as they are.
      const operations = require('./agent_operations');
      const changed = JSON.stringify(operations.keyOf(parsed.values)) !==
        JSON.stringify(operations.keyOf(operationClasses));
      const classesRefused = changed ? this.barred(caller, id, SET_CLASSES)
        : null;
      if (classesRefused) {
        log.debug("Leaving AgentHosts.update(). Not the classes.");
        return classesRefused;
      }
      operationClasses = parsed.values;
    }
    let roles = row.roles;
    if (this.has(body, 'roles')) {
      const parsed = this.parseTextList(body.roles, NAME_ROLES,
        TOO_MANY_ROLES);
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Roles refused.");
        return parsed.result;
      }
      roles = parsed.values;
    }
    let spiffeIds = row.spiffeIds;
    if (this.has(body, 'spiffeIds')) {
      const parsed = this.parseTextList(body.spiffeIds, NAME_SPIFFE,
        TOO_MANY_SPIFFE);
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). SPIFFE refused.");
        return parsed.result;
      }
      spiffeIds = parsed.values;
    }
    let displayName = row.displayName;
    if (this.has(body, 'displayName')) {
      const name = this.text(body.displayName);
      if (!name || name.length > TEXT_MAX) {
        const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
        log.debug("Leaving AgentHosts.update(). No name.");
        return refused;
      }
      displayName = name;
    }
    // Every update names the application, or leaves the one the host has:
    // a host stored before #3521 is given its client id's.
    const mapped = this.mapping(body, row);
    if (mapped.ok === false) {
      log.debug("Leaving AgentHosts.update(). No application.");
      return mapped;
    }
    // Pointing a host with classes at another application or client id is
    // setting its classes for other agents (#3589).
    const repointing = this.repointed(body, row, operationClasses)
      ? this.barred(caller, id, SET_CLASSES) : null;
    if (repointing) {
      log.debug("Leaving AgentHosts.update(). Not to re-point.");
      return repointing;
    }
    // Who the classes are for is taken again only where the classes are
    // sent or the host is re-pointed, and a change of it is the same act
    // (#3589): sending the classes again as they are is how a Security
    // Administrator takes in an agent bound since.
    let classesReach = row.classesReach || [];
    if (this.has(body, 'operationClasses') ||
        this.repointed(body, row, operationClasses)) {
      const reach = this.reachOf(mapped.application, mapped.clientId,
        operationClasses);
      const reached = JSON.stringify(reach) !== JSON.stringify(classesReach)
        && reach.length > 0 ? this.barred(caller, id, SET_CLASSES) : null;
      if (reached) {
        log.debug("Leaving AgentHosts.update(). Not whom they reach.");
        return reached;
      }
      classesReach = reach;
    }
    // A HELD HOST KEEPS ITS APPLICATION AND CLIENT (#3028): they are how
    // an agent is found at it, so moving them would take the agent out of
    // the hold.
    // A host stored before #3521 that is given its client id's application
    // has not moved.
    const moved = (!!row.application &&
      mapped.application !== row.application) ||
      mapped.clientId !== (row.clientId || '');
    if (moved && this.held(id)) {
      const refused = this.refuse('STS-AGENT-0989', HELD_MOVE);
      log.debug("Leaving AgentHosts.update(). Held.");
      return refused;
    }
    // WHERE ITS CLIENTS WERE IS KEPT FIRST (#3028): a hold placed here later
    // still stops what they were issued here.
    if (moved && !this.keptClients(row)) {
      const refused = this.refuse('STS-AGENT-1006', NOT_KEPT);
      log.debug("Leaving AgentHosts.update(). Not kept.");
      return refused;
    }
    if (mapped.application !== (row.application || '') &&
        this.applicationTaken(mapped.application, id)) {
      const refused = this.refuse('STS-AGENT-0926', APPLICATION_TAKEN);
      log.debug("Leaving AgentHosts.update(). The application is taken.");
      return refused;
    }
    // AN AGENT THAT NAMES THIS HOST AND HAS NO CLIENT OF ITS OWN ACTS AS
    // THE HOST'S APPLICATION (#3695), so pointing the host elsewhere binds
    // the new one to each of them: it is asked as that binding is, and a
    // host's owner may not widen an agent by moving its host. A register
    // that cannot say refuses.
    let inherited: Json | null = null;
    if (moved) {
      try {
        inherited = this.deps.inheritanceRefusal(id,
          mapped.application || mapped.clientId, caller);
      } catch (e) {
        log.debug("Caught in AgentHosts.update(): " +
          ((e && (e as Error).message) || e));
        inherited = this.refuse('STS-AGENT-1062', HEIRS_UNREAD);
      }
    }
    if (inherited) {
      log.debug("Leaving AgentHosts.update(). Not for its agents.");
      return inherited;
    }
    const next: Record<string, unknown> = {
      displayName: displayName,
      owners: this.boundOf(owners),
      operators: this.boundOf(operators),
      roles: roles,
      spiffeIds: spiffeIds,
      clientId: mapped.clientId,
      application: mapped.application,
      supervisors: this.boundOf(supervisors),
      operationClasses: operationClasses,
      classesReach: classesReach
    };
    // Only a field that changed counts as written, so a rename here and
    // an owner removed on another node are both kept.
    const written = this.deps.hosts.change(id, function (copy) {
      const target = copy as unknown as Record<string, unknown>;
      const claimedAs = claimKeyOf(copy);
      const unitRev = Math.max(...CLASSES_UNIT.map((name) =>
        copy.revs[name] || 0));
      let unitWritten = false;
      FIELDS.forEach(function (name) {
        const was = target[name] === undefined
          ? (ABSENT[name] === undefined ? '' : ABSENT[name]) : target[name];
        if (JSON.stringify(was) !== JSON.stringify(next[name])) {
          target[name] = next[name];
          copy.revs[name] = (copy.revs[name] || 0) + 1;
          unitWritten = unitWritten || CLASSES_UNIT.indexOf(name) >= 0;
        }
      });
      // The unit is written once, whichever of it changed (#3589).
      if (unitWritten) {
        CLASSES_UNIT.forEach(function (name) {
          copy.revs[name] = unitRev + 1;
        });
      }
      // The claim was of what the host no longer names.
      if (claimKeyOf(copy) !== claimedAs) {
        copy.clientClaim = null;
      }
    });
    if (moved && written) {
      this.deps.inheritedMoved(id, this.clientIdsOf(row),
        this.clientIdsOf(written));
    }
    const out = { ok: true as const, host: this.view(written || row) };
    log.debug("Leaving AgentHosts.update().");
    return out;
  }

  /**
   * Opens one session on a host the server has authenticated.
   *
   * A string is not evidence. The session id is read only when
   * authenticated is true. Otherwise a session id on the body is
   * refused and not counted. A client id is not a session.
   *
   * @param hostId - the host id
   * @param body - the server's evidence
   * @returns the session, or a refusal
   */
  openSession(hostId: unknown, body?: unknown): OpenOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.openSession().");
    // A missing second argument is the same as a string: the only
    // value the caller passed is not evidence. undefined is that
    // missing argument, whether or not it was written out.
    const alone = typeof body === 'string' ||
      (typeof hostId === 'string' && body === undefined);
    if (alone) {
      const refused = this.refuse('STS-AGENT-0257', STRING_ALONE);
      log.debug("Leaving AgentHosts.openSession(). String.");
      return refused;
    }
    const id = this.text(hostId);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.openSession(). No host.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.openSession(). Missing.");
      return refused;
    }
    const record = this.objectOf(body);
    if (!record) {
      const refused = this.refuse('STS-AGENT-0255', NOT_AUTH);
      log.debug("Leaving AgentHosts.openSession(). No evidence.");
      return refused;
    }
    const authenticated = record.authenticated === true;
    if (!authenticated) {
      if (this.has(record, 'sessionId')) {
        const refused = this.refuse('STS-AGENT-0256', BODY_SESSION);
        log.debug("Leaving AgentHosts.openSession(). Body session.");
        return refused;
      }
      const refused = this.refuse('STS-AGENT-0255', NOT_AUTH);
      log.debug("Leaving AgentHosts.openSession(). Not authenticated.");
      return refused;
    }
    const sessionId = this.text(record.sessionId);
    const client = this.text(record.clientId);
    if (!sessionId || sessionId.length > TEXT_MAX) {
      if (client) {
        const refused = this.refuse('STS-AGENT-0258', CLIENT_ID);
        log.debug("Leaving AgentHosts.openSession(). Client id.");
        return refused;
      }
      const refused = this.refuse('STS-AGENT-0245', NAME_SESSION);
      log.debug("Leaving AgentHosts.openSession(). No session.");
      return refused;
    }
    if ((client && client === sessionId) ||
        (row.clientId && row.clientId === sessionId)) {
      const refused = this.refuse('STS-AGENT-0258', CLIENT_ID);
      log.debug("Leaving AgentHosts.openSession(). Client id.");
      return refused;
    }
    const opened = this.admit(row, sessionId, record.quiet === true);
    log.debug("Leaving AgentHosts.openSession().");
    return opened;
  }

  /**
   * Ends one session. Live decreases by one. Unique does not. An
   * ended id stays in the unique set.
   *
   * @param hostId - the host id
   * @param sessionId - the session id
   * @returns the ended session, or a refusal
   */
  endSession(hostId: unknown, sessionId: unknown): EndOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.endSession().");
    const id = this.text(hostId);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.endSession(). No host.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.endSession(). Missing host.");
      return refused;
    }
    const key = this.text(sessionId);
    if (!key) {
      const refused = this.refuse('STS-AGENT-0245', NAME_SESSION);
      log.debug("Leaving AgentHosts.endSession(). No session.");
      return refused;
    }
    const held = this.deps.sessions.get(this.sessionKey(id, key));
    if (!held || !this.isLive(held)) {
      const sentence = held ? NOT_LIVE : NO_SESSION;
      const refused = this.refuse('STS-AGENT-0248', sentence);
      log.debug("Leaving AgentHosts.endSession(). Not live.");
      return refused;
    }
    this.markSession(id, key, false);
    const out: EndOk = {
      ok: true,
      host: this.view(row),
      session: { id: key, live: false }
    };
    log.debug("Leaving AgentHosts.endSession().");
    return out;
  }

  /**
   * One session of a host as stored, or null.
   *
   * @param hostId - the host
   * @param sessionId - the session
   * @returns the row
   */
  sessionRow(hostId: string, sessionId: string): SessionRow | null {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.sessionRow().");
    log.debug("Leaving AgentHosts.sessionRow().");
    return sessions.get(this.sessionKey(hostId, sessionId));
  }

  /**
   * The live session a client's grant is in, or ''.
   *
   * @param clientId - the client, which this service has verified
   * @param grantId - the grant: its refresh family, or the jti of a token
   *   issued in it
   * @returns the session's id
   */
  sessionFor(clientId: unknown, grantId: unknown): string {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.sessionFor().");
    const host = this.hostForClient(clientId);
    const grant = this.text(grantId);
    const found = !host || !grant ? []
      : sessions.keys('grant:' + grant).concat(sessions.keys('token:' + grant))
        .map(function (key) {
          return sessions.get(key);
        }).filter((row) => {
          return !!row && row.host === host && this.isLive(row);
        });
    log.debug("Leaving AgentHosts.sessionFor(). " + found.length);
    return found.length ? (found[0] as SessionRow).id : '';
  }

  /**
   * The session of a host that a grant opened, live or not.
   *
   * @param hostId - the host
   * @param grant - the grant
   * @returns the row, or null
   */
  sessionOfGrant(hostId: string, grant: string): SessionRow | null {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.sessionOfGrant().");
    const found = sessions.keys('grant:' + grant).map(function (key) {
      return sessions.get(key);
    }).filter(function (row) {
      return !!row && row.host === hostId;
    });
    log.debug("Leaving AgentHosts.sessionOfGrant(). " + found.length);
    return found[0] || null;
  }

  /**
   * The live session of a host that was used last, or null. The index
   * files a session anew at each write, so the last one filed is asked
   * first, and at most `TOKEN_CAP` of them.
   *
   * @param hostId - the host
   * @returns the row
   */
  latestSession(hostId: string): SessionRow | null {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.latestSession().");
    const keys = sessions.keys('live:' + hostId).slice(-TOKEN_CAP).reverse();
    let found: SessionRow | null = null;
    for (let i = 0; i < keys.length && !found; i += 1) {
      const row = sessions.get(keys[i]);
      found = row && this.isLive(row) ? row : null;
    }
    log.debug("Leaving AgentHosts.latestSession(). " + !!found);
    return found;
  }

  /**
   * Makes room for one more session: at the cap, the one used longest ago
   * is ended. A host whose client has authenticated is not turned away for
   * a statistic.
   *
   * @param hostId - the host
   */
  makeRoom(hostId: string): void {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.makeRoom().");
    sessions.first('live:' + hostId,
      sessions.count('live:' + hostId) - LIVE_CAP + 1)
      .forEach((key) => {
        const row = sessions.get(key);
        if (row) {
          this.markSession(hostId, row.id, false);
        }
      });
    log.debug("Leaving AgentHosts.makeRoom().");
  }

  /**
   * Writes a use of a session on its row. It does not count as a change
   * of its state, so it never undoes an ending made elsewhere.
   *
   * @param hostId - the host
   * @param sessionId - the session
   * @param use - when, and the tokens it was used to issue
   * @param opened - `grant`, `client` and `how`, when it was opened now
   */
  noteUse(hostId: string, sessionId: string, use: SessionUse,
      opened?: { grant: string, client: string, how: string }): void {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.noteUse().");
    sessions.change(this.sessionKey(hostId, sessionId), function (row) {
      row.used = Math.max(row.used || 0, use.used);
      if (use.refresh) {
        row.refresh = use.refresh;
        row.until = use.until || 0;
        row.leased = use.used;
      }
      if (use.token) {
        row.tokens = newestTokens([String(use.used).padStart(13, '0') + ':' +
          use.token].concat(row.tokens || []));
      }
      Object.assign(row, opened || {});
    });
    log.debug("Leaving AgentHosts.noteUse().");
  }

  /**
   * The realm's sessions as the metrics list them, newest first. A row
   * whose host is gone is not one.
   *
   * @returns how many are live, how many are held, and the newest
   */
  sessionList(): { live: number, held: number, rows: any[] } {
    const { log, hosts, sessions } = this.deps;
    log.debug("Entering AgentHosts.sessionList().");
    const iso = function (at?: number): string {
      return at ? new Date(at).toISOString() : '';
    };
    let live = 0;
    const kept = sessions.all().filter(function (row) {
      return !!hosts.get(row.host);
    }).map((row) => {
      const open = this.isLive(row);
      live += open ? 1 : 0;
      return { row: row, live: open };
    }).sort(function (a, b) {
      return b.row.opened - a.row.opened || (a.row.id < b.row.id ? 1 : -1);
    });
    const rows = kept.slice(0, SHOWN_CAP).map(function (one) {
      const row = one.row;
      return { id: row.id, seen: row.seen || 0, shown: {
        id: row.id,
        host: row.host,
        hostName: (hosts.get(row.host) as HostRow).displayName,
        how: row.how || '',
        live: one.live,
        openedAt: iso(row.opened),
        usedAt: iso(row.used || row.opened),
        // One that ended with its token is written down by the next sweep.
        endedAt: one.live ? '' : iso(row.ended)
      } };
    });
    log.debug("Leaving AgentHosts.sessionList(). " + kept.length);
    return { live: live, held: kept.length, rows: rows };
  }

  /**
   * Writes down the sessions that have ended by themselves, removes the
   * rows of hosts that are gone and the oldest ended rows past the realm's
   * cap, and keeps the count of a session's agents in place of their ids
   * an hour after it ended.
   *
   * @returns how many were ended and how many removed
   */
  sweep(): { ended: number, removed: number } {
    const { log, hosts, sessions, metrics, now } = this.deps;
    log.debug("Entering AgentHosts.sweep().");
    const out = { ended: 0, removed: 0 };
    const over: SessionRow[] = [];
    sessions.all().forEach((row) => {
      const key = this.sessionKey(row.host, row.id);
      if (!hosts.get(row.host)) {
        sessions.remove(key);
        metrics().forget(row.id);
        out.removed += 1;
      } else if (row.live) {
        if (!this.isLive(row)) {
          this.markSession(row.host, row.id, false);
          out.ended += 1;
        }
      } else {
        over.push(row);
        // Every process has by now sent the ids it met.
        const seen = now() - (row.ended || 0) > SETTLED_MS
          ? metrics().seenIn(row.id) : 0;
        if (seen) {
          sessions.change(key, function (copy) {
            copy.seen = Math.max(copy.seen || 0, seen);
          });
          metrics().forget(row.id);
        }
      }
    });
    over.sort(function (a, b) {
      return (a.ended || 0) - (b.ended || 0);
    }).slice(0, Math.max(0, sessions.size() - REALM_CAP)).forEach((row) => {
      this.drop(row.host, [this.sessionKey(row.host, row.id)]);
      out.removed += 1;
    });
    log.debug("Leaving AgentHosts.sweep(). " + out.ended);
    return out;
  }

  /**
   * The counters on one host.
   *
   * @param hostId - the host id
   * @returns the report, or a refusal
   */
  report(hostId: unknown): ReportOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.report().");
    const id = this.text(hostId);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.report(). No id.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.report(). Missing.");
      return refused;
    }
    const out = { ok: true as const, host: this.reportOf(row) };
    log.debug("Leaving AgentHosts.report().");
    return out;
  }

  /**
   * Whether one session id is in the unique set, and whether it is
   * live. An unknown id is a refusal, not a live session.
   *
   * @param hostId - the host id
   * @param sessionId - the session id
   * @returns the session's counters, or a refusal
   */
  reportSession(hostId: unknown, sessionId: unknown):
      SessionReportOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reportSession().");
    const id = this.text(hostId);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.reportSession(). No host.");
      return refused;
    }
    const row = this.deps.hosts.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.reportSession(). Missing host.");
      return refused;
    }
    const key = this.text(sessionId);
    if (!key) {
      const refused = this.refuse('STS-AGENT-0245', NAME_SESSION);
      log.debug("Leaving AgentHosts.reportSession(). No session.");
      return refused;
    }
    const held = this.deps.sessions.get(this.sessionKey(id, key));
    if (!held) {
      const refused = this.refuse('STS-AGENT-0248', NO_SESSION);
      log.debug("Leaving AgentHosts.reportSession(). Unknown.");
      return refused;
    }
    const out = {
      ok: true as const,
      id: key,
      counted: true,
      live: this.isLive(held)
    };
    log.debug("Leaving AgentHosts.reportSession().");
    return out;
  }

  /**
   * The hosts a search finds, from the index alone: no host is read. Each
   * word of it is the start of a word of a host's name or of its client id;
   * a whole host id is that host. In the order of the ids, so a page stays
   * where it was when a host is changed.
   *
   * @param asked - the search; empty is every host
   * @returns the ids
   */
  find(asked: unknown): string[] {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.find().");
    const text = this.text(asked);
    let out: string[] = [];
    if (!text) {
      out = hosts.keys(EVERY);
    } else if (hosts.get(text)) {
      out = [text];
    } else {
      const keys = Array.from(new Set(wordsOf(text).map((one) =>
        'word:' + one))).sort((a, b) => hosts.count(a) - hosts.count(b));
      out = keys.length ? hosts.keys(keys[0]) : [];
      keys.slice(1).forEach(function (key) {
        const others = out.length ? new Set(hosts.keys(key)) : new Set();
        out = out.filter((id) => others.has(id));
      });
    }
    log.debug("Leaving AgentHosts.find(). " + out.length);
    return out.sort();
  }

  /**
   * The counters of some hosts. One that is gone is left out.
   *
   * @param ids - the hosts, a page of `find()`
   * @returns the reports
   */
  reports(ids: string[]): HostReport[] {
    const { log, hosts } = this.deps;
    log.debug("Entering AgentHosts.reports().");
    const out: HostReport[] = [];
    ids.forEach((id) => {
      const row = hosts.get(id);
      if (row) {
        out.push(this.reportOf(row));
      }
    });
    log.debug("Leaving AgentHosts.reports(). " + out.length);
    return out;
  }

  /**
   * One host's live sessions, newest first. A session's id opens nothing:
   * it is what `endSession()` takes. No token, grant or refresh token is in
   * the answer.
   *
   * @param hostId - the host
   * @returns the sessions
   */
  liveSessions(hostId: string): LiveSession[] {
    const { log, sessions } = this.deps;
    log.debug("Entering AgentHosts.liveSessions().");
    const iso = (at: number): string => new Date(at).toISOString();
    const out = (sessions.keys('live:' + hostId).map((key) =>
      sessions.get(key)) as SessionRow[])
      .filter((row) => !!row && this.isLive(row))
      .sort((a, b) => b.opened - a.opened || (a.id < b.id ? 1 : -1))
      .map((row) => ({ id: row.id, how: row.how || '',
        openedAt: iso(row.opened), usedAt: iso(row.used || row.opened) }));
    log.debug("Leaving AgentHosts.liveSessions(). " + out.length);
    return out;
  }
}

const agentHosts = new AgentHosts(AgentHosts.defaultDeps());

export = agentHosts;
