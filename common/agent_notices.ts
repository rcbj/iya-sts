// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_notices.ts
//
// ---------------------------------------------------------------------------
// WHAT A PERSON IS TOLD ABOUT THEIR AGENTS (#3028, section 14).
//
// `record({ person, kind, ref })` keeps one notice for one person of the
// ambient realm, who reads it on `/portal/agent-notifications`.
// `announce()` keeps the same notice for the person and for every
// administrator of the realm, and mails each of them.
//
// NEITHER THROWS, AND NEITHER IS THE ACT. A notice is about something that
// has already happened, so a store or a mail channel that fails is recorded
// under an error code and the act stands.
//
// A NOTICE HOLDS NO SENTENCE. It holds a `kind` of `KINDS`, what it is about
// (`ref`) and the few names that kind's sentence needs, and the portal writes
// it in the reader's language. A new kind is a row in `KINDS`, its message in
// the `portalAgents` catalogs and, when it is mailed, a mail template.
//
// WHO IT IS FOR is read from the directory, and the row is filed under their
// subject, which a rename does not change. A person who is deleted takes their
// notices with them (`forgetPerson()`, which the directory's one person
// delete calls), so somebody made again under the name does not read them.
//
// BOUNDED: a person keeps the newest `PERSON_CAP`, a realm `REALM_CAP`, and
// none is kept past `RETAIN_MS`. The write makes room; the hourly sweep
// (`agent_retention.ts`) only tidies.
//
// A library. It registers no route.
// ---------------------------------------------------------------------------

import stsCrypto = require('./crypto');
import helpers = require('./helpers');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import AgentStore = require('./agent_store');

type Json = any;

const DAY_MS = 24 * 60 * 60 * 1000;

/** How long a notice is kept. */
const RETAIN_MS = 90 * DAY_MS;

/** The longest value a notice stores. */
const TEXT_CAP = 1024;

const NO_PERSON = 'A notice is for a person in this directory.';

const NO_KIND = 'That is not a kind of notice.';

const NOT_STORED = 'The notice could not be stored.';

interface Kind {
  /** Its sentence, in the `portalAgents` catalogs. */
  message: string;
  /** The names that sentence and that message need. */
  values: string[];
  /** The mail `announce()` sends. */
  template: string;
  /** Whether the Agent Supervisors are told in the administrators' place. */
  supervised?: boolean;
}

const KINDS: { [kind: string]: Kind } = {
  'hold-placed': { message: 'portalAgents.notices.holdPlaced',
    values: ['user', 'actor', 'host'], template: 'agent-hold-placed',
    supervised: true },
  'hold-restored': { message: 'portalAgents.notices.holdRestored',
    values: ['user', 'actor', 'host'], template: 'agent-hold-restored',
    supervised: true },
  // Section 23: what became of an agent, and who is to do something.
  'agent-state': { message: 'portalAgents.notices.agentState',
    values: ['agent', 'state', 'reason'], template: 'agent-state',
    supervised: true },
  'sponsor-asked': { message: 'portalAgents.notices.sponsorAsked',
    values: ['agent'], template: 'agent-sponsor-asked' },
  'sponsor-missing': { message: 'portalAgents.notices.sponsorMissing',
    values: ['agent'], template: 'agent-sponsor-missing' },
  'review-due': { message: 'portalAgents.notices.reviewDue',
    values: ['agent', 'due'], template: 'agent-review-due',
    supervised: true }
};

interface NoticeRow {
  id: string;
  person: string;
  kind: string;
  ref: string;
  values: { [name: string]: string };
  at: number;
}

interface NoticeInput {
  /** A username, a DN or a subject of the ambient realm. */
  person: string;
  kind: string;
  /** What it is about: a hold's id, an approval's id. */
  ref: string;
  /** The names the kind's sentence needs. */
  values?: { [name: string]: string };
}

/** A notice for several people, or for the administrators alone. */
interface AnnounceInput extends Omit<NoticeInput, 'person'> {
  person?: string;
  /** Instead of `person`; [] is the administrators alone. */
  people?: string[];
  /** Whether the administrators are left out. */
  only?: boolean;
  /**
   * What it is about, for whom the Agent Supervisors are (#3523): the
   * agent, whose hosts' own supervisors are told, or the realm's where one
   * names none; or the host, likewise. Neither is the realm's.
   */
  agent?: string;
  host?: string;
}

interface NoticeOk {
  ok: true;
  id: string;
}

interface Refusal {
  ok: false;
  errors: string[];
}

interface NoticeDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  now(): number;
  store: AgentStore<NoticeRow>;
  /** Who a name is in the ambient realm: their subject, or ''. */
  person(name: string): string;
  /** The username on their entry, or '' for nobody. */
  username(name: string): string;
  /** The usernames of the ambient realm's administrators. */
  administrators(): string[];
  /**
   * The enabled Agent Supervisors of an agent or a host, or of the ambient
   * realm where neither is named (#3523).
   */
  supervisors(limit: number, where: { agent?: string, host?: string }):
    { names: string[], more: boolean };
  mail(): Json;
  audit(): Json;
}

const NOTICE_ROWS = {
  persist: 'agents.notices',
  // The key is random, so a deleted row is never written again.
  tombstone: true,
  indexBy: function (row: NoticeRow): string[] {
    return ['person:' + row.person, AgentStore.hourOf(row.at)];
  },
  // A notice is written once and never changed.
  mergeRow: function (mine: NoticeRow, _theirs: NoticeRow): NoticeRow {
    return mine;
  },
  expiresAt: function (row: NoticeRow): number {
    return row.at + RETAIN_MS;
  }
};

const sharedNotices = AgentStore.shared<NoticeRow>(NOTICE_ROWS);

/**
 * What people are told about their agents (#3028).
 */
class AgentNotices {
  /** Notices one person keeps, the newest. */
  static readonly PERSON_CAP = 200;

  /** Notices one realm keeps. */
  static readonly REALM_CAP = 50000;

  /** Administrators one act tells. */
  static readonly ADMINISTRATOR_CAP = 100;

  static readonly RETAIN_MS = RETAIN_MS;

  static readonly KINDS = KINDS;

  /** The store's options, for a test. */
  static readonly NOTICE_ROWS = NOTICE_ROWS;

  private readonly deps: NoticeDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<NoticeDeps>) {
    this.deps = Object.assign(AgentNotices.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentNotices.constructor().");
    this.deps.log.debug("Leaving AgentNotices.constructor().");
  }

  /**
   * The shared rows, the directory, the roster and the mail channel. Each
   * module is required when it is asked, because the directory reaches
   * this one.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): NoticeDeps {
    helpers.log.debug("Entering AgentNotices.defaultDeps().");
    helpers.log.debug("Leaving AgentNotices.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      now: function (): number {
        return Date.now();
      },
      store: sharedNotices,
      person: function (name: string): string {
        const found = require('./agents').person(name);
        return found && found.kind === 'person'
          ? String(found.subject || found.dn || '') : '';
      },
      username: function (name: string): string {
        return String(require('./agents').person(name).username || '');
      },
      administrators: function (): string[] {
        const roster = require('../admin-ui/admin_rbac')
          // The roster of THIS realm: without one it answers the default's.
          .rosterFor('write', realms.currentId());
        return ((roster && roster.members) || []).filter(function (m: Json) {
          return m && m.present && m.username;
        }).map(function (m: Json) {
          return String(m.username);
        });
      },
      supervisors: function (limit: number,
          where: { agent?: string, host?: string }) {
        return require('./agent_supervisors').listFor(where || {}, limit);
      },
      mail: function (): Json {
        return require('./mail');
      },
      audit: function (): Json {
        return require('./audit');
      }
    };
  }

  /**
   * Rows no other instance sees, for a test.
   *
   * @returns the store
   */
  static localStore(): AgentStore<NoticeRow> {
    helpers.log.debug("Entering AgentNotices.localStore().");
    helpers.log.debug("Leaving AgentNotices.localStore().");
    return AgentStore.local<NoticeRow>(NOTICE_ROWS);
  }

  /**
   * A DN as notices are filed under it.
   *
   * @param dn - the DN
   * @returns the key
   */
  private static keyOf(dn: string): string {
    helpers.log.debug("Entering AgentNotices.keyOf().");
    helpers.log.debug("Leaving AgentNotices.keyOf().");
    return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',').trim();
  }

  /**
   * The username of a person named by a username or by a DN, for a message
   * and for the mail channel, which takes no DN.
   *
   * @param name - a username or a DN
   * @returns the username
   */
  usernameOf(name: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentNotices.usernameOf().");
    const text = String(name || '');
    const username = text ? this.deps.username(text) : '';
    log.debug("Leaving AgentNotices.usernameOf().");
    return username || text;
  }

  private refuse(code: string, sentence: string, why?: string): Refusal {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentNotices.refuse(). " + code);
    const out: Refusal = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'agent notices: ' + sentence +
      (why ? ' ' + why : ''));
    log.debug("Leaving AgentNotices.refuse().");
    return out;
  }

  /**
   * Keeps one notice for one person of the ambient realm. It does not
   * throw: a caller has already done what the notice is about.
   *
   * @param input - the person, a kind of `KINDS`, and what it is about
   * @returns the notice's id, or a coded refusal
   */
  record(input: NoticeInput): NoticeOk | Refusal {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentNotices.record().");
    const given = input || ({} as NoticeInput);
    const kind = Object.prototype.hasOwnProperty.call(KINDS,
      String(given.kind)) ? KINDS[given.kind] : null;
    if (!kind) {
      log.debug("Leaving AgentNotices.record(). No kind.");
      return this.refuse('STS-AGENT-0461', NO_KIND);
    }
    try {
      const name = String(given.person || '').trim();
      const person = name ? AgentNotices.keyOf(this.deps.person(name)) : '';
      if (!person) {
        log.debug("Leaving AgentNotices.record(). Nobody.");
        return this.refuse('STS-AGENT-0460', NO_PERSON);
      }
      const values: { [name: string]: string } = {};
      kind.values.forEach(function (one) {
        values[one] = String((given.values || {})[one] || '')
          .slice(0, TEXT_CAP);
      });
      const at = now();
      this.makeRoom(person);
      const id = stsCrypto.randomUuid();
      store.put(id, { id: id, person: person, kind: given.kind,
        ref: String(given.ref || '').slice(0, TEXT_CAP), values: values,
        at: at });
      log.debug("Leaving AgentNotices.record().");
      return { ok: true, id: id };
    } catch (e) {
      log.debug("Caught in AgentNotices.record(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentNotices.record(). Not stored.");
      return this.refuse('STS-AGENT-0462', NOT_STORED,
        String((e && (e as Error).message) || e));
    }
  }

  /**
   * Room for one more notice: the person's oldest go at their cap, and the
   * realm's oldest at the realm's.
   *
   * @param person - the person's key
   */
  private makeRoom(person: string): void {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentNotices.makeRoom().");
    this.newestFirst(person).slice(AgentNotices.PERSON_CAP - 1)
      .forEach(function (row) {
        store.remove(row.id);
      });
    if (store.size() >= AgentNotices.REALM_CAP) {
      store.oldest(now() - RETAIN_MS - DAY_MS, now(),
        AgentStore.batchOf(AgentNotices.REALM_CAP)).forEach(function (key) {
        store.remove(key);
      });
    }
    log.debug("Leaving AgentNotices.makeRoom().");
  }

  private newestFirst(person: string): NoticeRow[] {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentNotices.newestFirst().");
    const oldest = now() - RETAIN_MS;
    const rows = store.keys('person:' + person).map(function (id) {
      return store.get(id);
    }).filter(function (row): row is NoticeRow {
      return !!row && row.at > oldest;
    }).sort(function (a, b) {
      return b.at - a.at || (a.id < b.id ? -1 : 1);
    });
    log.debug("Leaving AgentNotices.newestFirst(). " + rows.length);
    return rows;
  }

  /**
   * One person's notices, the newest first. At most `PERSON_CAP`.
   *
   * @param person - a username, a DN or a subject of the ambient realm
   * @returns copies of the notices; none for a name that is nobody's
   */
  list(person: string): NoticeRow[] {
    const { log } = this.deps;
    log.debug("Entering AgentNotices.list().");
    const name = String(person || '').trim();
    const key = name ? AgentNotices.keyOf(this.deps.person(name)) : '';
    const out = (key ? this.newestFirst(key) : []).map(function (row) {
      return Object.assign({}, row, { values: Object.assign({},
        row.values) });
    });
    log.debug("Leaving AgentNotices.list(). " + out.length);
    return out;
  }

  /**
   * Tells the person, or each of `people`, and every Agent Supervisor or
   * administrator (`audience()`) of the ambient realm: a notice each, and a
   * message each. Somebody who is two of them is told once.
   * It does not throw. What failed is audited once, under the first code.
   *
   * @param input - the notice, whose `values.actor` is who acted
   * @returns who a notice was stored for, and who a message was queued for
   */
  announce(input: AnnounceInput): { told: number, mailed: number,
                                  failed: string[] } {
    const { log } = this.deps;
    log.debug("Entering AgentNotices.announce().");
    const self = this;
    const failed: string[] = [];
    const out = { told: 0, mailed: 0, failed: failed };
    const names = this.audience(input.people ||
      [String(input.person || '')], input.only === true, failed,
      !!(KINDS[String(input.kind)] || { supervised: false }).supervised,
      { agent: input.agent, host: input.host });
    names.forEach(function (name) {
      const kept = self.record(Object.assign({}, input, { person: name }));
      if (kept.ok) {
        out.told += 1;
        require('./attention').ask([name], input.kind === 'sponsor-asked'
          ? 'agent-sponsorship' : 'agent-notice');
      } else {
        failed.push(String(self.deps.errorCodes.codeOf(kept)));
      }
      if (self.mailed(name, input)) {
        out.mailed += 1;
      } else {
        failed.push('STS-AGENT-0463');
      }
    });
    if (failed.length) {
      this.recordFailure(input, out.told, out.mailed, names.length, failed);
    }
    log.debug("Leaving AgentNotices.announce(). " + out.told + " told, " +
      out.mailed + " mailed.");
    return out;
  }

  /**
   * The people, and the Agent Supervisors or the administrators, each once.
   * The supervisors are those of the agent's hosts, or of the host, each
   * host's own where it names any and the realm's where it names none
   * (#3523). The administrators are told what a supervisor is told where
   * nobody supervises it, and where that cannot be read (#3271); so the last
   * one who leaves is missed by nobody.
   *
   * @param people - whom the act is about
   * @param only - whether the administrators are left out
   * @param failed - where a roster that names nobody is recorded
   * @param supervised - whether supervisors are told of such a notice
   * @param where - the agent or the host it is about
   * @returns the names
   */
  private audience(people: string[], only: boolean, failed: string[],
      supervised: boolean, where: { agent?: string, host?: string }):
      string[] {
    const { log } = this.deps;
    log.debug("Entering AgentNotices.audience().");
    const self = this;
    const dnOf = function (name: string): string {
      log.debug("Entering dnOf().");
      let dn = '';
      try {
        dn = AgentNotices.keyOf(self.deps.person(name));
      } catch (e) {
        // `record()` asks again and records the failure under its code.
        log.debug("Caught in dnOf(): " +
          ((e && (e as Error).message) || e));
      }
      log.debug("Leaving dnOf().");
      return dn;
    };
    const first = people.filter(function (one, i) {
      const dn = dnOf(one);
      return !dn || people.slice(0, i).every((had) => dnOf(had) !== dn);
    });
    if (only) {
      log.debug("Leaving AgentNotices.audience(). Nobody else.");
      return first;
    }
    let roster: string[] = [];
    let more = false;
    try {
      const found = supervised
        ? this.deps.supervisors(AgentNotices.ADMINISTRATOR_CAP, where)
        : null;
      roster = found ? found.names : [];
      more = !!found && found.more;
    } catch (e) {
      log.debug("Caught in AgentNotices.audience(): " +
        ((e && (e as Error).message) || e));
      failed.push('STS-AGENT-0881');
    }
    try {
      roster = roster.length ? roster : this.deps.administrators();
    } catch (e) {
      log.debug("Caught in AgentNotices.audience(): " +
        ((e && (e as Error).message) || e));
    }
    if (!roster.length) {
      failed.push('STS-AGENT-0464');
    }
    const own = first.map(dnOf).filter(Boolean);
    const rest = Array.from(new Set(roster)).filter(function (name) {
      return own.indexOf(dnOf(name)) < 0;
    });
    if (more || rest.length > AgentNotices.ADMINISTRATOR_CAP) {
      failed.push('STS-AGENT-0465');
    }
    log.debug("Leaving AgentNotices.audience(). " + rest.length);
    return first.concat(rest.slice(0, AgentNotices.ADMINISTRATOR_CAP));
  }

  /**
   * Queues the kind's message for one person. The channel takes a username
   * and reads the address from the directory.
   *
   * @param name - a username or a DN
   * @param input - the notice
   * @returns whether the message was queued
   */
  private mailed(name: string, input: AnnounceInput): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentNotices.mailed().");
    const kind = Object.prototype.hasOwnProperty.call(KINDS,
      String(input.kind)) ? KINDS[input.kind] : null;
    let queued = false;
    try {
      const username = this.usernameOf(name);
      const sent = kind && username ? this.deps.mail().send({
        username: username, template: kind.template,
        values: Object.assign({}, input.values), via: 'an agent notice',
        links: input.kind === 'sponsor-asked'
          ? { link: '/portal/agent-sponsorships' } : {},
        actor: String((input.values || {}).actor || '')
      }) : null;
      queued = !!sent && sent.ok === true;
    } catch (e) {
      // The next person is still told, and `announce()` audits this one.
      log.debug("Caught in AgentNotices.mailed(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentNotices.mailed(). " + queued);
    return queued;
  }

  /**
   * One audit row for an act somebody was not told about.
   *
   * @param input - the notice
   * @param told - how many notices were stored
   * @param mailed - how many messages were queued
   * @param wanted - how many people were to be told
   * @param failed - the codes, one per failure
   */
  private recordFailure(input: AnnounceInput, told: number, mailed: number,
      wanted: number, failed: string[]): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentNotices.recordFailure().");
    const summary = 'Of ' + wanted + ' people to be told of ' +
      String(input.kind) + ', ' + told + ' were given a notice and ' +
      mailed + ' were mailed.';
    const kinds = Array.from(new Set(failed));
    log.warn(codes.tag(kinds[0]) + 'agent notices: ' + summary);
    try {
      this.deps.audit().audit({
        action: 'agent.notice.failed',
        actor: String((input.values || {}).actor || ''),
        errorCode: kinds[0],
        // error-code: none — the first failure's own code, the line above
        outcome: 'error',
        target: String(input.ref || ''),
        summary: summary,
        detail: { kind: String(input.kind), codes: kinds.join(' '),
                  wanted: wanted, told: told, mailed: mailed }
      });
    } catch (e) {
      // The log line above carries the code.
      log.debug("Caught in AgentNotices.recordFailure(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentNotices.recordFailure().");
  }

  /**
   * Forgets a deleted person's notices.
   *
   * @param dn - the entry that is gone
   * @returns how many were removed
   */
  forgetPerson(dn: string): number {
    const { log, store } = this.deps;
    log.debug("Entering AgentNotices.forgetPerson().");
    const ids = store.keys('person:' + AgentNotices.keyOf(dn));
    ids.forEach(function (id) {
      store.remove(id);
    });
    log.debug("Leaving AgentNotices.forgetPerson(). " + ids.length);
    return ids.length;
  }

  /**
   * Removes the ambient realm's notices past their retention.
   *
   * @returns how many were removed
   */
  sweep(): number {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentNotices.sweep().");
    const oldest = now() - RETAIN_MS;
    const dead = store.all().filter(function (row) {
      return row.at <= oldest;
    });
    dead.forEach(function (row) {
      store.remove(row.id);
    });
    log.debug("Leaving AgentNotices.sweep(). " + dead.length);
    return dead.length;
  }
}

const agentNotices = new AgentNotices();

export = agentNotices;
