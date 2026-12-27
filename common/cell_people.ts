// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_people.ts
//
// ---------------------------------------------------------------------------
// WHETHER A PERSON STANDS, ASKED OF THE CELL THEY ARE HOMED IN (#3259).
//
// An agent, its delegations and its hosts are in every cell. The people they
// name are in one. The checks of `common/agents.ts` and its neighbours read
// a person from the directory here, so an owner homed in another cell read
// as nobody. This module puts one question to that person's home, and the
// directory (`ldap/ldap_server.js`) reads the answer where its own entry
// would have been. No check knows the difference.
//
// THE QUESTION is `person-standing`: people by name and by UUID, all those
// of one request who are homed in one cell. A page of many agents asks once.
// THE ANSWER for each is who they are, whether the account is enabled, and
// the groups that count here: those that hold a role, that a setting grants
// through, and that own or operate an agent or a host. No attribute, no
// credential, and no other group.
//
// HOME DECIDES, by the transfer policy (`cell_transfer.ts`, purpose
// `agent-standing`), for each person. What it withholds is refused here, and
// the rule is in the log of both cells.
//
// AN ANSWER LASTS ONE REQUEST. It is in the request's own context and in no
// cache and no store, so somebody disabled or put out of a group at home is
// so here at the next check.
//
// NO ANSWER IS NOT AN ANSWER. A home that cannot be reached, a routing index
// that cannot be read and a home that withholds each make the read THROW, as
// a directory that cannot be read does, and what is refused after that is
// answered 503 (`guard()`). Only an index with no such person, or their home
// itself, says that there is nobody. What only stops an agent reads none of
// them, and goes on working.
//
// WHO ASKS. The directory reads are synchronous, so the question is put
// before them, by `prepare()`: it reads the registers for whom a request is
// about, and asks for those who are not here. `middleware()` opens the
// context and prepares what a protocol request names; the management and the
// account API prepare the caller once they are verified, and the agent the
// request is on. A name found only while an operation runs is asked for, and
// the operation run again, where it answered a read or refused: neither has
// written anything.
//
// Outside such a request (a scheduler job, LDAP) and in a service of one
// cell nothing here is asked and nothing changes.
//
// A LIBRARY with no route. `common/protocol_stack.ts` has it register its
// operation (`install()`): the directory requires it, before the channel.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import asyncHooks = require('async_hooks');
import cells = require('./cells');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import HttpStatus = require('./http_status');
import CommonProperties = require('./properties');

const log = bunyan.createLogger({ name: 'sts-cell-people' });

type Json = any;

// The inter-cell operation, and what the transfer policy is told it is for.
const STANDING_OP = 'person-standing';
const PURPOSE = 'agent-standing';

const UNASKED = 'STS-CELL-0219';
const WITHHELD = 'STS-CELL-0220';

const SENTENCE = 'Somebody this request depends on is homed in another ' +
  'cell of this service, which did not say whether they can act. Try again ' +
  'later.';

// What a request of an agent's names its people by.
const PARTY_FIELDS = ['owner', 'owners', 'sponsor', 'deputy', 'operator',
  'operators', 'userId', 'user', 'person', 'subject', 'delegator',
  'delegate', 'approver', 'username'];

// The members of a request that carry a token or an assertion.
const TOKEN_FIELDS = ['subject_token', 'actor_token', 'assertion',
  'client_assertion', 'token', 'access_token', 'refresh_token'];

// The two whose operations are guarded where they run.
const API = /^\/(admin-api|account-api)(\/|$)/;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A person as another cell asks for them. */
interface Asked {
  kind: 'name' | 'uuid';
  value: string;
}

/** What home says of one person. */
interface Standing {
  dn: string;
  name: string;
  uuids: string[];
  enabled: boolean;
  groups: string[];
}

/** What is known of one person: an entry, nobody, or why nobody can say. */
type Known = { entry: Json } | { code: string };

/** One person a read did not find, and the realm it looked in. */
interface Missed extends Asked {
  realm: string;
}

/** What one request has asked. */
interface Context {
  known: Map<string, Known>;
  missed: Map<string, Missed>;
  // The code of an answer that was needed and not had, or ''.
  unanswered: string;
  // Above 0 while a read that is not had is only not shown.
  quiet: number;
  // Whether the operation has asked another cell to act: it is not run again.
  acted?: boolean;
}

/** Whom a request is about. */
interface About {
  // Persons: a DN, a reference, a subject or a name.
  people?: unknown[];
  // Agents, as a URN or an id; `whole` reads who answers for them as well.
  agents?: unknown[];
  whole?: boolean;
  relationships?: unknown[];
  hosts?: unknown[];
  // The names of an OAuth client.
  clients?: unknown[];
  // What a token says, verified or not.
  claims?: Json[];
}

interface CellPeopleDeps {
  isMulti(): boolean;
  here(): string;
  currentRealm(): string;
  inRealm<T>(realmId: string, fn: () => T): T;
  homesOf(realmId: string, asked: Asked[]): Promise<string[]>;
  call(cellId: string, op: string, body: Json): Promise<Json>;
  release(realmId: string, asking: string, subject: string):
    { allowed: boolean, why: string };
  // The entry this cell holds, and never one another cell answered for.
  resident(asked: Asked): Json | null;
  groupsOf(name: string): { dn: string, cn: string }[];
  counts(group: { dn: string, cn: string }): boolean;
  agents(): Json;
  delegations(): Json;
  hosts(): Json;
}

/** A person whose home did not say. */
class PersonUnanswered extends Error {
  /**
   * @param code - why
   */
  constructor(readonly code: string) {
    super(errorCodes.tag(code) + SENTENCE);
  }
}

/**
 * Asks a person's home cell whether they stand, once for each request.
 */
class CellPeople {
  private readonly als = new asyncHooks.AsyncLocalStorage<Context | null>();

  /**
   * @param deps - the cells, the channel, the directory and the registers
   */
  constructor(private readonly deps: CellPeopleDeps) {
    log.debug("Entering CellPeople.constructor().");
    log.debug("Leaving CellPeople.constructor().");
  }

  /**
   * The real ones, each required when it is first asked.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): CellPeopleDeps {
    log.debug("Entering CellPeople.defaultDeps().");
    log.debug("Leaving CellPeople.defaultDeps().");
    return {
      isMulti: () => cells.isMulti(),
      here: () => cells.id(),
      currentRealm: () => String(realms.currentId() || ''),
      inRealm: (realmId, fn) => realms.run(realms.get(realmId), fn),
      homesOf: (realmId, asked) =>
        require('./cell_routing').homesOf(realmId, asked),
      call: (cellId, op, body) =>
        require('./cell_channel').call(cellId, op, body),
      release: (realmId, asking, subject) =>
        require('./cell_transfer').releaseDecision({ realm: realmId,
          homeCell: cells.id(), servingCell: asking, purpose: PURPOSE,
          subject: subject }),
      resident: CellPeople.residentOf,
      groupsOf: (name) =>
        require('../ldap/ldap_server').groupsOfUser(name).groups,
      counts: CellPeople.groupCounts,
      agents: (): Json => require('./agents'),
      delegations: (): Json => require('./agent_delegations'),
      hosts: (): Json => require('./agent_hosts')
    };
  }

  /**
   * Registers the operation other cells ask.
   */
  install(): void {
    log.debug("Entering CellPeople.install().");
    const self = this;
    // Somebody disabled at home a moment ago was written by another
    // process. Without that read, nobody can be said to stand, and the
    // asking cell is answered 503 (STS-CELL-0229).
    require('./cell_channel').registerOp(STANDING_OP,
      async function (body: Json, ctx: Json) {
        return self.answer(body, String((ctx && ctx.peer) || ''));
      }, { reads: true });
    log.debug("Leaving CellPeople.install().");
  }

  // -------------------------------------------------------------------------
  // AT HOME.
  // -------------------------------------------------------------------------

  // A person of this cell's own, or null. A projection is somebody else's.
  private static residentOf(asked: Asked): Json | null {
    log.debug("Entering CellPeople.residentOf(). " + asked.kind);
    const ldap = require('../ldap/ldap_server');
    const found = asked.kind === 'uuid' ? ldap.entryByUuid(asked.value)
      : ldap.existingUserEntry(asked.value);
    const own = !!found && ldap.isPersonEntry(found) &&
      String(found.origin || '').indexOf('projection') !== 0;
    log.debug("Leaving CellPeople.residentOf(). " + own);
    return own ? found : null;
  }

  // Whether membership of a group is anything to the checks of an agent.
  private static groupCounts(group: { dn: string, cn: string }): boolean {
    log.debug("Entering CellPeople.groupCounts().");
    const names = [group.dn, group.cn].map((one) =>
      String(one || '').toLowerCase());
    const config = require('./config');
    const yes = require('./ownership').GRANTING_GROUP_SETTINGS.some(
      (key: string) => names.indexOf(String(config.value(key) || '').trim()
        .toLowerCase()) >= 0) ||
      require('./roles').all().some((role: Json) => (role.groups || [])
        .some((one: unknown) =>
          names.indexOf(String(one).toLowerCase()) >= 0)) ||
      require('./agents').ownsAny([group.dn]) ||
      require('./agent_hosts').ownsAny([group.dn]);
    log.debug("Leaving CellPeople.groupCounts(). " + yes);
    return yes;
  }

  /**
   * Answers another cell's `person-standing`, for people homed here.
   *
   * @param body - `{ realm, people }`, each `{ kind, value }`
   * @param peer - the asking cell
   * @returns `{ people }`, in the order asked: each a `Standing`, `null` for
   *   nobody, or `{ withheld }` with the rule
   * @throws an Error for an unknown realm and a question that is not one
   */
  answer(body: Json, peer: string): Json {
    log.debug("Entering CellPeople.answer(). from " + peer);
    const asked: Json[] = body && Array.isArray(body.people)
      ? body.people : [];
    if (!asked.length || asked.length > CommonProperties.CELL_PEOPLE_BATCH ||
        asked.some((one) => !one || typeof one.value !== 'string' ||
          (one.kind !== 'name' && one.kind !== 'uuid'))) {
      log.debug("Leaving CellPeople.answer(). Not a question.");
      throw new Error('not a list of people');
    }
    const realmId = String(body.realm || '');
    if (!realms.get(realmId)) {
      log.debug("Leaving CellPeople.answer(). No realm.");
      throw new Error('no such realm');
    }
    const rules = new Set<string>();
    const out = this.deps.inRealm(realmId, () =>
      asked.map((one) => this.standingOf(realmId, one, peer, rules)));
    rules.forEach(function (why) {
      log.info(errorCodes.tag('STS-CELL-0221') + 'cells: whether people ' +
               'homed here stand was NOT released to cell "' + peer + '": ' +
               why);
    });
    log.debug("Leaving CellPeople.answer(). " + out.length);
    return { people: out };
  }

  private standingOf(realmId: string, asked: Asked, peer: string,
      rules: Set<string>): Json {
    log.debug("Entering CellPeople.standingOf().");
    const entry = this.deps.resident(asked);
    const values = (name: string): string[] =>
      [].concat((entry && entry.attributes[name]) || []).map(String);
    const uuids = values('entryuuid').concat(values('stsentryuuidalias'))
      .map((one) => one.toLowerCase());
    // Decided before it is said that there is nobody, too.
    const decision = this.deps.release(realmId, peer,
      uuids[0] ? 'urn:uuid:' + uuids[0] : '');
    if (!decision || decision.allowed !== true) {
      const why = String((decision && decision.why) ||
        'the release policy refused');
      rules.add(why);
      log.debug("Leaving CellPeople.standingOf(). Withheld.");
      return { withheld: why };
    }
    if (!entry) {
      log.debug("Leaving CellPeople.standingOf(). Nobody.");
      return null;
    }
    // Who came by a certificate is named by the RDN alone.
    const name = values('uid')[0] || String(entry.dn).split(/(?<!\\)[,+]/)[0]
      .replace(/^[^=]*=/, '').replace(/\\(.)/g, '$1');
    const out: Standing = { dn: String(entry.dn), name: name, uuids: uuids,
      enabled: !values('pwdaccountlockedtime')[0],
      groups: this.deps.groupsOf(String(entry.dn)).filter((one) =>
        this.deps.counts(one)).map((one) => String(one.dn)) };
    log.debug("Leaving CellPeople.standingOf(). " + out.enabled);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE ASKING CELL: WHAT THE DIRECTORY READS.
  // -------------------------------------------------------------------------

  private keyOf(realm: string, kind: string, value: string): string {
    // On the path of every directory miss: no Entering/Leaving pair, which
    // would drown the log.
    return realm + '\n' + kind + '\n' + value.trim().toLowerCase();
  }

  /**
   * What home says of somebody the directory here does not hold.
   *
   * @param kind - `name` or `uuid`
   * @param value - which
   * @returns the entry; null for nobody; undefined where nobody asked, which
   *   leaves the directory's own answer
   * @throws PersonUnanswered where home did not say
   */
  read(kind: 'name' | 'uuid', value: string): Json | null | undefined {
    // Hot path, as `keyOf()`.
    const context = this.als.getStore();
    if (!context) {
      return undefined;
    }
    const realm = this.deps.currentRealm();
    const key = this.keyOf(realm, kind, value);
    const known = context.known.get(key);
    if (!known) {
      if (context.missed.size < CommonProperties.CELL_PEOPLE_MAX) {
        context.missed.set(key, { realm: realm, kind: kind,
                                  value: value.trim().toLowerCase() });
      } else if (!context.quiet && !context.missed.has(key)) {
        // More than one question holds: whoever is not asked about is not
        // nobody. A later round asks for them, where there is one.
        context.unanswered = UNASKED;
        throw new PersonUnanswered(UNASKED);
      }
      return undefined;
    }
    if ('entry' in known) {
      return known.entry;
    }
    if (context.quiet) {
      return null;
    }
    context.unanswered = known.code;
    throw new PersonUnanswered(known.code);
  }

  /**
   * Runs a read to which somebody whose home did not say is nobody: it shows
   * whom a record names, and decides nothing.
   *
   * @param fn - the read; synchronous
   * @returns what it returns
   */
  quietly<T>(fn: () => T): T {
    // Hot path, as `keyOf()`.
    const context = this.als.getStore();
    if (!context) {
      return fn();
    }
    context.quiet++;
    try {
      return fn();
    } finally {
      context.quiet--;
    }
  }

  /**
   * Runs a function that is asked who is held HERE.
   *
   * @param fn - the function
   * @returns what it returns
   */
  without<T>(fn: () => T): T {
    log.debug("Entering CellPeople.without().");
    log.debug("Leaving CellPeople.without().");
    return this.als.getStore() ? this.als.run(null, fn) : fn();
  }

  /**
   * Why an answer this request needed was not had.
   *
   * @returns the code, or '' where every one was
   */
  unanswered(): string {
    log.debug("Entering CellPeople.unanswered().");
    const context = this.als.getStore();
    log.debug("Leaving CellPeople.unanswered().");
    return context ? context.unanswered : '';
  }

  /**
   * Why nobody can say whether some people stand.
   *
   * @param people - who, as `About.people`
   * @returns the code of the first that is not known, or ''
   */
  unknown(people: string[]): string {
    log.debug("Entering CellPeople.unknown().");
    let out = '';
    people.forEach((one) => {
      try {
        this.deps.agents().person(one);
      } catch (e) {
        log.debug("Caught in CellPeople.unknown(): " +
                  ((e && (e as Error).message) || e));
        out = out || (e instanceof PersonUnanswered ? e.code : '');
      }
    });
    log.debug("Leaving CellPeople.unknown(). " + out);
    return out;
  }

  /**
   * Says that this request has asked another cell to act, so that `guard()`
   * does not run its operation again.
   */
  acted(): void {
    log.debug("Entering CellPeople.acted().");
    const context = this.als.getStore();
    if (context) {
      context.acted = true;
    }
    log.debug("Leaving CellPeople.acted().");
  }

  /**
   * Whether this request may be told of somebody by their home.
   *
   * @returns true inside a request's context
   */
  asking(): boolean {
    // Hot path, as `keyOf()`.
    return !!this.als.getStore();
  }

  // -------------------------------------------------------------------------
  // THE QUESTION.
  // -------------------------------------------------------------------------

  // An answer as the directory's entry of that person.
  private static entryOf(said: Standing, home: string): Json {
    log.debug("Entering CellPeople.entryOf().");
    const attributes: Record<string, readonly string[]> = {
      objectclass: ['top', 'person', 'organizationalPerson',
                    'inetOrgPerson'],
      entryuuid: said.uuids.slice(0, 1),
      stsentryuuidalias: said.uuids.slice(1),
      memberof: said.groups.map(String)
    };
    if (said.name) {
      attributes.uid = [said.name];
    }
    if (said.enabled !== true) {
      // The draft's "locked for good". By its stored name, and a write: this
      // builds an entry (`tests/model_entry_reads.js`, its exceptions).
      attributes.pwdaccountlockedtime = ['000001010000Z'];
    }
    Object.keys(attributes).forEach((name) =>
      Object.freeze(attributes[name]));
    log.debug("Leaving CellPeople.entryOf().");
    // Frozen: an answer is read, and never written.
    return Object.freeze({ dn: String(said.dn),
      attributes: Object.freeze(attributes), origin: 'projection:' + home });
  }

  // Files one answer under what was asked and every other name of theirs.
  private learn(context: Context, missed: Missed, said: Json,
      home: string): void {
    log.debug("Entering CellPeople.learn().");
    const self = this;
    const file = function (kind: string, value: string, what: Known): void {
      context.known.set(self.keyOf(missed.realm, kind, value), what);
    };
    if (said === null) {
      file(missed.kind, missed.value, { entry: null });
    } else if (!said || said.withheld || typeof said.dn !== 'string' ||
               !Array.isArray(said.uuids) || !Array.isArray(said.groups)) {
      file(missed.kind, missed.value,
           { code: said && said.withheld ? WITHHELD : UNASKED });
    } else {
      const what = { entry: CellPeople.entryOf(said, home) };
      file(missed.kind, missed.value, what);
      said.uuids.forEach((one: unknown) => file('uuid', String(one), what));
      if (said.name) {
        file('name', String(said.name), what);
      }
    }
    log.debug("Leaving CellPeople.learn().");
  }

  private async askHome(context: Context, home: string,
      some: Missed[]): Promise<void> {
    log.debug("Entering CellPeople.askHome(). " + home + " " + some.length);
    let people: Json[] = [];
    let why = '';
    try {
      const got = await this.deps.call(home, STANDING_OP, {
        realm: some[0].realm,
        people: some.map((one) => ({ kind: one.kind, value: one.value })) });
      people = got && Array.isArray(got.people) ? got.people : [];
      why = people.length === some.length ? ''
        : 'its answer is not one to the question';
    } catch (e) {
      log.debug("Caught in CellPeople.askHome(): " +
                ((e && (e as Error).message) || e));
      why = String((e && (e as Error).message) || e);
    }
    if (why) {
      log.warn(errorCodes.tag(UNASKED) + 'cells: cell "' + home + '" did ' +
               'not say whether ' + some.length + ' of its people stand (' +
               why + '); what depends on one of them is refused.');
      people = [];
    }
    const rules = new Set<string>(people.map((one) =>
      String((one && one.withheld) || '')).filter(Boolean));
    rules.forEach(function (rule) {
      log.warn(errorCodes.tag(WITHHELD) + 'cells: cell "' + home + '" may ' +
               'not say whether its people stand; what depends on one of ' +
               'them is refused: ' + rule);
    });
    some.forEach((one, i) => this.learn(context, one,
      why ? undefined : people[i], home));
    log.debug("Leaving CellPeople.askHome().");
  }

  // Asks for everybody a read missed. It never rejects.
  private async ask(context: Context): Promise<void> {
    log.debug("Entering CellPeople.ask(). " + context.missed.size);
    const all = [...context.missed.values()];
    context.missed.clear();
    const byRealm = new Map<string, Missed[]>();
    all.forEach((one) => byRealm.set(one.realm,
      (byRealm.get(one.realm) || []).concat(one)));
    for (const [realm, some] of byRealm) {
      let homes: string[] | null = null;
      try {
        homes = await this.deps.homesOf(realm, some);
      } catch (e) {
        log.warn(errorCodes.tag(UNASKED) + 'cells: where ' + some.length +
                 ' of the people a request names are homed could not be ' +
                 'read (' + ((e && (e as Error).message) || e) + '); what ' +
                 'depends on one of them is refused.');
      }
      const byHome = new Map<string, Missed[]>();
      some.forEach((one, i) => {
        const home = homes ? homes[i] : undefined;
        if (home === undefined) {
          this.learn(context, one, undefined, '');
        } else if (!home || home === this.deps.here()) {
          this.learn(context, one, null, home);
        } else {
          byHome.set(home, (byHome.get(home) || []).concat(one));
        }
      });
      const calls: Promise<void>[] = [];
      byHome.forEach((group, home) => {
        const size = CommonProperties.CELL_PEOPLE_BATCH;
        for (let at = 0; at < group.length; at += size) {
          calls.push(this.askHome(context, home, group.slice(at,
                                                             at + size)));
        }
      });
      await Promise.all(calls);
    }
    log.debug("Leaving CellPeople.ask().");
  }

  // -------------------------------------------------------------------------
  // WHOM A REQUEST IS ABOUT.
  // -------------------------------------------------------------------------

  private static words(value: unknown): string[] {
    log.debug("Entering CellPeople.words().");
    log.debug("Leaving CellPeople.words().");
    return [].concat((value || []) as never).filter((one) =>
      typeof one === 'string' && !!one).map(String);
  }

  private static idOf(value: string): string {
    log.debug("Entering CellPeople.idOf().");
    const id = value.trim().toLowerCase().replace(/^urn:uuid:/, '');
    log.debug("Leaving CellPeople.idOf().");
    return UUID.test(id) ? id : '';
  }

  // Reads everybody a request is about, so that who is not here is missed.
  private readAll(about: About): void {
    log.debug("Entering CellPeople.readAll().");
    const agents = this.deps.agents();
    const delegations = this.deps.delegations();
    const words = CellPeople.words;
    const people = new Set<string>(words(about.people));
    const ids = new Set<string>(words(about.agents).map(CellPeople.idOf)
      .filter(Boolean));
    const links = new Set<string>(words(about.relationships));
    const clients = new Set<string>(words(about.clients));
    (about.claims || []).forEach(function (claims) {
      const said = claims || {};
      words(said.relationshipId).forEach((one) => links.add(one));
      words(said.client_id).concat(words(said.azp))
        .forEach((one) => clients.add(one));
      let act = said;
      for (let i = 0; act && typeof act === 'object' &&
           i < CommonProperties.CELL_PEOPLE_DEPTH; i++) {
        words(act.sts_agent).concat(words(act.sub)).map(CellPeople.idOf)
          .filter(Boolean).forEach((one) => ids.add(one));
        act = act.act;
      }
    });
    // A token says which delegation it is on.
    const named = !about.whole && links.size > 0;
    clients.forEach(function (name) {
      const found = agents.agentForOauthClient(name);
      if (found && found.agentId) {
        ids.add(CellPeople.idOf(String(found.agentId)));
      }
    });
    const chain = function (id: string): void {
      const got = delegations.chainOf(id);
      ((got && got.rows) || []).forEach(function (row: Json) {
        words(row.delegator).concat(words(row.sponsor))
          .forEach((one) => people.add(one));
        if (about.whole) {
          words(row.delegate).forEach((one) => people.add(one));
        }
      });
    };
    ids.forEach(function (id) {
      const held = agents.one(id);
      if (!held) {
        return;
      }
      words(held.sponsor).forEach((one) => people.add(one));
      if (about.whole) {
        words(held.owner).concat(words(held.operators),
          words(held.governance && held.governance.deputy))
          .forEach((one) => people.add(one));
      }
      const above = named ? null
        : delegations.delegatorsOf('urn:uuid:' + id);
      ((above && above.relationships) || []).filter((row: Json) =>
        row.status === 'active' || about.whole)
        .slice(0, CommonProperties.CELL_PEOPLE_BATCH)
        .forEach((row: Json) => links.add(String(row.id)));
    });
    links.forEach(chain);
    words(about.hosts).forEach((id) => {
      const held = this.deps.hosts().stewards(id);
      words(held && held.owner).concat(words(held && held.operator))
        .forEach((one) => people.add(one));
    });
    people.forEach(function (one) {
      const found = agents.person(one);
      if (found && found.kind === 'person') {
        // Their account and their groups are read by name.
        agents.person(String(found.username || ''));
      }
    });
    log.debug("Leaving CellPeople.readAll(). " + people.size);
  }

  /**
   * Asks for everybody a request is about who is homed in another cell, in
   * the ambient realm. Afterwards the directory answers for them until the
   * request ends. It never rejects: who could not be asked for makes the
   * read of them throw.
   *
   * @param about - whom the request is about
   * @returns a promise that settles when they were asked for
   */
  async prepare(about: About): Promise<void> {
    log.debug("Entering CellPeople.prepare().");
    const context = this.als.getStore();
    if (!context || !this.deps.isMulti()) {
      log.debug("Leaving CellPeople.prepare(). Nothing to ask.");
      return;
    }
    // Whom an earlier read missed is not what is asked about here.
    context.missed.clear();
    for (let i = 0; i < CommonProperties.CELL_PEOPLE_ROUNDS; i++) {
      try {
        this.quietly(() => this.readAll(about));
      } catch (e) {
        // The check that reads the same register refuses for it.
        log.debug("Caught in CellPeople.prepare(): " +
                  ((e && (e as Error).message) || e));
      }
      if (!context.missed.size) {
        break;
      }
      await this.ask(context);
    }
    log.debug("Leaving CellPeople.prepare().");
  }

  /**
   * Whom a request of the management or the account API is about: the people
   * its body names, and the agents, delegations and hosts its members are
   * ids of.
   *
   * @param input - the body or the query
   * @returns what `prepare()` takes
   */
  static aboutOf(input: Json): About {
    log.debug("Entering CellPeople.aboutOf().");
    const people: string[] = [];
    const ids: string[] = [];
    const walk = function (value: Json, name: string, depth: number): void {
      if (typeof value === 'string') {
        if (people.length + ids.length >= CommonProperties.CELL_PEOPLE_MAX ||
            value.length > CommonProperties.CELL_PEOPLE_NAME) {
          return;
        }
        if (PARTY_FIELDS.indexOf(name) >= 0) {
          people.push(value);
        }
        ids.push(value);
      } else if (value && typeof value === 'object' &&
                 depth < CommonProperties.CELL_PEOPLE_DEPTH) {
        // SCIM says whom in a `value`, under the attribute or beside a path.
        const own = typeof value.path === 'string'
          ? value.path.split(/[.:[]/).pop() || '' : name;
        Object.keys(value).forEach((key) => walk(value[key],
          Array.isArray(value) ? name : (key === 'value' ? own : key),
          depth + 1));
      }
    };
    walk(input, '', 0);
    const uuids = ids.filter((one) => !!CellPeople.idOf(one));
    log.debug("Leaving CellPeople.aboutOf(). " + people.length);
    return { people: people, whole: true, agents: uuids,
             relationships: uuids.map(CellPeople.idOf),
             hosts: uuids.map(CellPeople.idOf) };
  }

  /**
   * Runs one operation of an API whose caller is verified: asks for whom its
   * input names, then runs it, as `guard()` does.
   *
   * @param req - the request
   * @param res - the response
   * @param input - the body or the query, parsed
   * @param fn - runs the operation
   * @returns what the operation returns
   */
  about(req: Json, res: Json, input: Json, fn: () => unknown): unknown {
    log.debug("Entering CellPeople.about().");
    if (!this.asking()) {
      log.debug("Leaving CellPeople.about(). No question.");
      return fn();
    }
    log.debug("Leaving CellPeople.about().");
    return this.prepare(CellPeople.aboutOf(input)).then(() =>
      this.guard(req, res, fn, true));
  }

  /**
   * Runs a read again until it misses nobody who was not asked for.
   *
   * @param fn - the read; it changes nothing, and is synchronous
   * @returns a promise of what it returns
   */
  async again<T>(fn: () => T): Promise<T> {
    log.debug("Entering CellPeople.again().");
    const context = this.als.getStore();
    if (context) {
      context.missed.clear();
    }
    let out = fn();
    for (let i = 0; context && context.missed.size &&
         i < CommonProperties.CELL_PEOPLE_ROUNDS; i++) {
      await this.ask(context);
      out = fn();
    }
    log.debug("Leaving CellPeople.again().");
    return out;
  }

  /**
   * Runs an operation in a request's context. Where it answers a read, or
   * refuses, and somebody was missed whom nobody had asked for, they are
   * asked for and it runs again. A refusal after an answer that was not had
   * says 503.
   *
   * @param req - the request
   * @param res - the response
   * @param next - runs the operation, which answers through `res.send()`
   * @param again - whether it may run again: what it does before it refuses
   *   can be done twice
   * @returns what the operation returns
   */
  guard(req: Json, res: Json, next: () => unknown, again: boolean): unknown {
    log.debug("Entering CellPeople.guard().");
    const context = this.als.getStore();
    if (!context) {
      log.debug("Leaving CellPeople.guard(). No question.");
      return next();
    }
    const self = this;
    let rounds = again ? CommonProperties.CELL_PEOPLE_ROUNDS : 0;
    const reads = req.method === 'GET';
    const before = context.unanswered;
    const attempt = function (): unknown {
      const send = res.send;
      context.missed.clear();
      res.send = function (body: Json) {
        // Express's `send(object)` calls `json()`, which comes round again.
        if (body !== null && typeof body === 'object' &&
            !Buffer.isBuffer(body)) {
          return send.call(this, body);
        }
        res.send = send;
        const status = res.statusCode;
        const refused = status >= HttpStatus.BAD_REQUEST;
        if (rounds > 0 && !context.acted && context.missed.size &&
            (reads || refused)) {
          rounds--;
          self.ask(context).then(function () {
            res.status(HttpStatus.OK);
            errorCodes.clear(res);
            // What it could not say then, it reads again.
            context.unanswered = before;
            return attempt();
          }).catch(function (e) {
            log.debug("Caught in CellPeople.guard(): " +
                      ((e && e.message) || e));
            if (!res.headersSent) {
              // error-code: none — the operation's own answer, which it
              // marked, where it could not be run again.
              res.status(status);
              send.call(res, body);
            }
          });
          return res;
        }
        if (again && !context.acted && context.missed.size && refused) {
          // Missed in the last round too, and never asked about.
          context.unanswered = context.unanswered || UNASKED;
        }
        if (context.unanswered && (refused || CellPeople.saysNo(body))) {
          // error-code: none — `context.unanswered`, which it marks
          return self.refuse(req, res, send, context.unanswered, body);
        }
        return send.call(this, body);
      };
      return next();
    };
    log.debug("Leaving CellPeople.guard().");
    return attempt();
  }

  // An introspection answer that a token is no good, and a decision that
  // says no: neither says that somebody could not be asked.
  private static saysNo(body: Json): boolean {
    // On every answer: no Entering/Leaving pair, which would drown the log.
    return typeof body === 'string' &&
      /^\{\s*"(active|decision)"\s*:\s*false\s*[,}]/.test(body);
  }

  // The refusal as unavailable. One in a protocol's XML is left as it is.
  private refuse(req: Json, res: Json, send: Json, code: string,
      body: Json): unknown {
    log.debug("Entering CellPeople.refuse(). " + code);
    // The path can carry a credential. `loggedPath` is what a log line may
    // say of a request's own URL (#2403).
    log.warn(errorCodes.tag(code) + 'cells: ' + req.method + ' ' +
             require('./audit').loggedPath(String(req.path || '')) +
             ' is refused as unavailable: the home cell of a person it ' +
             'depends on did not say whether they stand.');
    errorCodes.mark(res, code);
    const type = typeof res.get === 'function' ? res.get('Content-Type') : '';
    if (!/json/i.test(String(type || 'json'))) {
      log.debug("Leaving CellPeople.refuse(). As it was.");
      return send.call(res, body);
    }
    const path = String(req.baseUrl || '') + String(req.path || '');
    const said = API.test(path) ? { ok: false, errors: [SENTENCE] }
      : (/^\/scim(\/|$)/.test(path)
        ? { schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
            status: String(HttpStatus.SERVICE_UNAVAILABLE), detail: SENTENCE }
        : { error: 'temporarily_unavailable',
            error_description: SENTENCE });
    res.status(HttpStatus.SERVICE_UNAVAILABLE).set('Cache-Control',
                                                   'no-store')
      .type(/^application\/scim/.test(String(type)) ? String(type)
        : 'application/json');
    log.debug("Leaving CellPeople.refuse().");
    return send.call(res, JSON.stringify(said));
  }

  // What a token or an assertion says, as anybody can read it. It only
  // chooses whom to ask about; the door verifies it.
  static claimsOf(token: unknown): Json | null {
    log.debug("Entering CellPeople.claimsOf().");
    const parts = typeof token === 'string' ? token.split('.') : [];
    let out: Json = null;
    if (parts.length === 3) {
      try {
        const said = JSON.parse(Buffer.from(parts[1], 'base64url')
          .toString('utf8'));
        out = said && typeof said === 'object' ? said : null;
      } catch (e) {
        log.debug("Caught in CellPeople.claimsOf(): " +
                  ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving CellPeople.claimsOf(). " + !!out);
    return out;
  }

  // What an encrypted refresh token of this realm's says: the realm's key is
  // in every cell.
  private static refreshed(token: unknown): Json | null {
    log.debug("Entering CellPeople.refreshed().");
    const crypto = require('../oauth-oidc/refresh_token_crypto');
    let out: Json = null;
    try {
      out = typeof token === 'string' && token.split('.').length === 5 &&
        crypto.isEncrypted(token)
        ? CellPeople.claimsOf(crypto.open(token)) : null;
    } catch (e) {
      log.debug("Caught in CellPeople.refreshed(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving CellPeople.refreshed(). " + !!out);
    return out;
  }

  // Whom a protocol request is about: its client, and what its tokens name.
  private static presented(req: Json): About {
    log.debug("Entering CellPeople.presented().");
    let body: Json = {};
    try {
      body = req.method === 'POST'
        ? require('./helpers').parseBody(req) || {} : {};
    } catch (e) {
      log.debug("Caught in CellPeople.presented(): " +
                ((e && (e as Error).message) || e));
    }
    const header = String((req.headers || {}).authorization || '');
    const [scheme, value] = header.split(/\s+/);
    const clients: unknown[] = [body.client_id,
                                (req.query || {}).client_id];
    if (/^basic$/i.test(scheme) && value) {
      const pair = Buffer.from(value, 'base64').toString('utf8');
      try {
        clients.push(decodeURIComponent(pair.split(':')[0]));
      } catch (e) {
        log.debug("Caught in CellPeople.presented(): " +
                  ((e && (e as Error).message) || e));
        clients.push(pair.split(':')[0]);
      }
    }
    const assertion = CellPeople.claimsOf(body.client_assertion);
    if (assertion) {
      clients.push(assertion.sub);
    }
    const claims = TOKEN_FIELDS.map((name) =>
      CellPeople.claimsOf(body[name])).concat(
      CellPeople.claimsOf(value)).filter(Boolean);
    if (/^gnap$/i.test(scheme) && value) {
      // A GNAP token may be a handle, whose record says what a token would.
      claims.push(require('../gnap/gnap_store').tokenByValue(value) || {});
    }
    claims.push(CellPeople.refreshed(body.refresh_token) || {});
    log.debug("Leaving CellPeople.presented(). " + claims.length);
    return { clients: clients.filter((one) => typeof one === 'string'),
             claims: claims };
  }

  /**
   * Opens a request's context, and asks for the people behind the agent a
   * protocol request is from.
   *
   * @returns the middleware; it passes everything on in a service of one
   *   cell
   */
  middleware(): (req: Json, res: Json, next: (e?: unknown) => void) => void {
    log.debug("Entering CellPeople.middleware().");
    const self = this;
    log.debug("Leaving CellPeople.middleware().");
    return function cellPeople(req, res, next) {
      // Hot path, as `keyOf()`.
      if (!self.deps.isMulti()) {
        next();
        return;
      }
      const path = String(req.path || '');
      const api = API.test(path);
      self.run(function () {
        const about = CellPeople.presented(req);
        const named = !!((about.clients || []).length ||
          (about.claims || []).length);
        if (!named || !self.anyAgent()) {
          return api ? next() : self.guard(req, res, next, false);
        }
        return self.prepare(about).then(function () {
          // The two APIs guard the operation itself, which can run again.
          return api ? next() : self.guard(req, res, next, false);
        }).catch(next);
      });
    };
  }

  // Whether this realm has an agent. A register that cannot say has one.
  private anyAgent(): boolean {
    log.debug("Entering CellPeople.anyAgent().");
    let yes = true;
    try {
      yes = this.deps.agents().anyAgent();
    } catch (e) {
      log.debug("Caught in CellPeople.anyAgent(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving CellPeople.anyAgent(). " + yes);
    return yes;
  }

  /**
   * Runs a function in a context of its own.
   *
   * @param fn - the function
   * @returns what it returns
   */
  run<T>(fn: () => T): T {
    log.debug("Entering CellPeople.run().");
    log.debug("Leaving CellPeople.run().");
    return this.als.run({ known: new Map(), missed: new Map(),
                          unanswered: '', quiet: 0 }, fn);
  }
}

const people = new CellPeople(CellPeople.defaultDeps());

/**
 * Whether a person stands, asked of the cell they are homed in (#3259).
 *
 * @namespace
 */
export = Object.assign(people, {
  CellPeople: CellPeople,
  PersonUnanswered: PersonUnanswered,
  aboutOf: CellPeople.aboutOf,
  claimsOf: CellPeople.claimsOf,
  STANDING_OP: STANDING_OP,
  SENTENCE: SENTENCE
});
