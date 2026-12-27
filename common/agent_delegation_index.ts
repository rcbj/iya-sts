// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegation_index.ts
//
// ---------------------------------------------------------------------------
// WHO A DELEGATION RELATIONSHIP NAMES, AND FINDING IT BY THAT (#3028).
//
// Two things with one definition each. `party()` reads a name as a person, a
// group, an application or an agent, and gives the identity two spellings of
// one party share. The index files a relationship under its delegator, its
// delegate, its sponsor, its parent and its ordered pair by those identities.
//
// THE INDEX BELONGS TO WHAT HOLDS THE ROWS, never to what reads them.
// `common/agent_delegations.ts` kept one of its own, built once: a grant
// another process or another realm wrote was not in it, so it was not found,
// and a revoke did not reach a child granted elsewhere. The directory's is
// kept by `ldap/ldap_server.js`, one per realm, from every write it sees,
// a replicated one included.
//
// It holds keys, not rows: the holder reads the row again for each key, so
// a stale key costs a lookup and never answers with an old status.
//
// `page()` IS THE CONSOLE'S LIST. Beside a key it keeps the status, the
// expiry and when the row was made, so that a filter reads only the rows of
// the page it answers. One party's rows are looked through up to `PARTY_MAX`,
// and with no party named the list is the `RECENT_MAX` newest, which are kept
// in order as rows are filed. Neither goes through the register.
//
// A LEAF: it requires only the logger, so the directory can require it.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'sts-delegation-index',
  level: (process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL ||
    'info') as bunyan.LogLevel
});

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const URN_PREFIX = 'urn:uuid:';
const STORED = /^entryuuid=(?!0{8}-)[0-9a-f-]{36}(?=\+)/;

const KINDS: Record<string, string> = {
  'ou=users': 'person',
  'ou=groups': 'group',
  'ou=applications': 'application',
  'ou=agents': 'agent'
};

const BY = ['delegator', 'delegate', 'sponsor', 'parent', 'pair',
            'unattended'] as const;

type By = typeof BY[number];

interface Party {
  kind: string;
  text: string;
  identity: string;
}

interface Named {
  delegator?: unknown;
  delegate?: unknown;
  sponsor?: unknown;
  parent?: unknown;
  unattended?: unknown;
  status?: unknown;
  expiresAt?: unknown;
  /** When the row was made. Any text that sorts by time. */
  created?: unknown;
}

type Filed = Record<By, string>;

/** What a row is filtered and put in order by. */
interface Kept {
  status: string;
  expiresAt: string;
  /** When it was made, then its key, so that no two are equal. */
  order: string;
}

/** Which rows a page is of. Each is '' where it is not asked. */
interface Asked {
  /** The identity of a party on any side. */
  party: string;
  /** Another one, which the same row also names. */
  other: string;
  parent: string;
  /** `active`, `suspended`, `expired` or `revoked`, as it is now. */
  state: string;
  /** Several identities, one of which the row names on any side. */
  among?: string[];
}

/** One page of keys, newest first. */
interface Page {
  keys: string[];
  total: number;
  /** Whether older rows were left out of `total`. */
  more: boolean;
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const SIDES: By[] = ['delegator', 'delegate', 'sponsor'];

/**
 * Relationship keys by the parties and the parent they name (#3028).
 */
class AgentDelegationIndex {
  /**
   * What a relationship is found by.
   */
  static readonly BY = BY;

  /**
   * The most rows of one side of one party that a page looks through.
   */
  static readonly PARTY_MAX = 10000;

  /**
   * How many of the newest rows are kept in order.
   */
  static readonly RECENT_MAX = 200;

  private readonly filed = new Map<string, Filed>();
  private readonly kept = new Map<string, Kept>();
  // The newest keys, newest first, and the order of the newest row that is
  // not among them: an older one is never put back in its place.
  private readonly recent: string[] = [];
  private floor = '';
  private readonly lists: Record<By, Map<string, Set<string>>> = {
    delegator: new Map(),
    delegate: new Map(),
    sponsor: new Map(),
    parent: new Map(),
    pair: new Map(),
    unattended: new Map()
  };

  /**
   * Splits a DN on unescaped commas.
   *
   * @param dn - the distinguished name
   * @returns the RDNs, untrimmed
   */
  static rdns(dn: string): string[] {
    log.debug("Entering AgentDelegationIndex.rdns().");
    const parts: string[] = [];
    let cur = '';
    for (let i = 0; i < dn.length; i++) {
      const ch = dn.charAt(i);
      if (ch === '\\' && i + 1 < dn.length) {
        cur += ch + dn.charAt(i + 1);
        i += 1;
      } else if (ch === ',') {
        parts.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    parts.push(cur);
    log.debug("Leaving AgentDelegationIndex.rdns().");
    return parts;
  }

  /**
   * The type=value form of one RDN, lower case, or ''.
   *
   * @param rdn - one RDN
   * @returns the normalised RDN
   */
  static rdnKey(rdn: string): string {
    log.debug("Entering AgentDelegationIndex.rdnKey().");
    const eq = rdn.indexOf('=');
    if (eq < 0) {
      log.debug("Leaving AgentDelegationIndex.rdnKey(). None.");
      return '';
    }
    const type = rdn.slice(0, eq).trim().toLowerCase();
    const value = rdn.slice(eq + 1).trim().toLowerCase();
    log.debug("Leaving AgentDelegationIndex.rdnKey().");
    return type + '=' + value;
  }

  /**
   * A delegator or a delegate. Null when the text is a client id, a DN
   * under any other OU, or not a name at all. The second RDN decides:
   * ou=users, ou=groups, ou=applications, or exactly ou=agents. A DN
   * whose second RDN is ou=users is a person even when a later RDN is
   * ou=agents.
   *
   * @param value - the caller's text
   * @returns the party, or null
   */
  static party(value: unknown): Party | null {
    log.debug("Entering AgentDelegationIndex.party().");
    if (typeof value !== 'string') {
      log.debug("Leaving AgentDelegationIndex.party(). Not text.");
      return null;
    }
    const text = value.trim();
    if (!text) {
      log.debug("Leaving AgentDelegationIndex.party(). Empty.");
      return null;
    }
    const lower = text.toLowerCase();
    if (lower.indexOf(URN_PREFIX) === 0) {
      const id = lower.slice(URN_PREFIX.length);
      if (!UUID.test(id)) {
        log.debug("Leaving AgentDelegationIndex.party(). Bad urn.");
        return null;
      }
      log.debug("Leaving AgentDelegationIndex.party(). Urn.");
      return { kind: 'agent', text: URN_PREFIX + id,
               identity: 'agent:' + id };
    }
    if (text.indexOf('=') < 0 || text.indexOf(',') < 0) {
      log.debug("Leaving AgentDelegationIndex.party(). Not a DN.");
      return null;
    }
    const parts = AgentDelegationIndex.rdns(text);
    if (parts.length < 2) {
      log.debug("Leaving AgentDelegationIndex.party(). Short.");
      return null;
    }
    const kind = KINDS[AgentDelegationIndex.rdnKey(parts[1])];
    if (!kind) {
      log.debug("Leaving AgentDelegationIndex.party(). Other OU.");
      return null;
    }
    const keys = parts.map(function (part: string): string {
      return AgentDelegationIndex.rdnKey(part);
    });
    // A stored reference is the entry it names (`agent_party.ts`), and the
    // name beside it only where it names none.
    const stored = STORED.exec(keys[0]);
    let identity = kind + ':' + (stored ? stored[0] : keys.join(','));
    if (kind === 'agent') {
      const cn = keys[0].slice(keys[0].indexOf('=') + 1);
      if (UUID.test(cn)) {
        identity = 'agent:' + cn;
      }
    }
    log.debug("Leaving AgentDelegationIndex.party(). " + kind);
    return { kind: kind, text: text, identity: identity };
  }

  /**
   * The directional key. The reverse pair is a different key.
   *
   * @param from - the delegator
   * @param to - the delegate
   * @returns the key
   */
  static pairKey(from: Party, to: Party): string {
    log.debug("Entering AgentDelegationIndex.pairKey().");
    log.debug("Leaving AgentDelegationIndex.pairKey().");
    return from.identity + '\n' + to.identity;
  }

  /**
   * What one relationship is filed under. A side that names no party is
   * '' and is not filed.
   *
   * @param row - the relationship's names
   * @returns the key of each kind
   */
  static keysOf(row: Named): Filed {
    log.debug("Entering AgentDelegationIndex.keysOf().");
    const from = AgentDelegationIndex.party(row.delegator);
    const to = AgentDelegationIndex.party(row.delegate);
    const sponsor = AgentDelegationIndex.party(row.sponsor);
    log.debug("Leaving AgentDelegationIndex.keysOf().");
    return {
      delegator: from ? from.identity : '',
      delegate: to ? to.identity : '',
      sponsor: sponsor ? sponsor.identity : '',
      parent: String(row.parent || ''),
      pair: from && to ? AgentDelegationIndex.pairKey(from, to) : '',
      // The agent, for a row its sponsor made that says something of running
      // with nobody present, whatever it says. One that another agent passed
      // on is not here, or an agent could end the tokens of another.
      unattended: row.unattended && !row.parent && to ? to.identity : ''
    };
  }

  /**
   * Files a relationship, or files it again after a write. A key that did
   * not change keeps its place, so a status change does not reorder what a
   * reader sees.
   *
   * @param key - the holder's key of the row
   * @param row - the relationship's names
   */
  put(key: string, row: Named): void {
    log.debug("Entering AgentDelegationIndex.put().");
    const now = AgentDelegationIndex.keysOf(row);
    const was = this.filed.get(key);
    const self = this;
    BY.forEach(function (by) {
      if (was && was[by] === now[by]) {
        return;
      }
      if (was) {
        self.take(by, was[by], key);
      }
      if (now[by]) {
        const list = self.lists[by].get(now[by]) || new Set<string>();
        list.add(key);
        self.lists[by].set(now[by], list);
      }
    });
    this.filed.set(key, now);
    const held = this.kept.get(key);
    const order = held ? held.order : String(row.created || '') + '\n' + key;
    this.kept.set(key, { status: String(row.status || ''),
      expiresAt: String(row.expiresAt || ''), order: order });
    if (!held) {
      this.newest(key, order);
    }
    log.debug("Leaving AgentDelegationIndex.put().");
  }

  // Puts a new key in its place among the newest, or leaves it out.
  private newest(key: string, order: string): void {
    log.debug("Entering AgentDelegationIndex.newest().");
    if (order > this.floor) {
      let low = 0;
      let high = this.recent.length;
      while (low < high) {
        const mid = (low + high) >> 1;
        if (this.orderOf(this.recent[mid]) > order) {
          low = mid + 1;
        } else {
          high = mid;
        }
      }
      this.recent.splice(low, 0, key);
      if (this.recent.length > AgentDelegationIndex.RECENT_MAX) {
        this.floor = this.orderOf(this.recent.pop() as string);
      }
    }
    log.debug("Leaving AgentDelegationIndex.newest().");
  }

  // No Entering/Leaving pair: a sort asks it for every comparison.
  private orderOf(key: string): string {
    const held = this.kept.get(key);
    return held ? held.order : '';
  }

  // One key off one list, and the list with it when that was the last.
  private take(by: By, value: string, key: string): void {
    log.debug("Entering AgentDelegationIndex.take().");
    const list = this.lists[by].get(value);
    if (list) {
      list.delete(key);
      if (list.size === 0) {
        this.lists[by].delete(value);
      }
    }
    log.debug("Leaving AgentDelegationIndex.take().");
  }

  /**
   * Forgets a relationship that is no longer held.
   *
   * @param key - the holder's key of the row
   */
  drop(key: string): void {
    log.debug("Entering AgentDelegationIndex.drop().");
    const was = this.filed.get(key);
    if (was) {
      const self = this;
      BY.forEach(function (by) {
        self.take(by, was[by], key);
      });
      this.filed.delete(key);
      this.kept.delete(key);
      const at = this.recent.indexOf(key);
      if (at >= 0) {
        this.recent.splice(at, 1);
      }
    }
    log.debug("Leaving AgentDelegationIndex.drop().");
  }

  /**
   * The keys filed under one value.
   *
   * @param by - `delegator`, `delegate`, `sponsor`, `parent`, `pair`
   *   or `unattended`
   * @param value - a party identity, a parent id or a `pairKey()`
   * @returns the keys, in the order they were filed
   */
  find(by: string, value: string): string[] {
    log.debug("Entering AgentDelegationIndex.find(). " + by);
    const lists = this.lists[by as By];
    const list = lists ? lists.get(value) : null;
    log.debug("Leaving AgentDelegationIndex.find().");
    return list ? Array.from(list) : [];
  }

  /**
   * What a relationship is now: `expired` for one whose time is over and
   * that nobody revoked, and otherwise its status.
   *
   * @param row - its status and its expiry
   * @param now - epoch milliseconds
   * @returns the state
   */
  static stateOf(row: { status: string, expiresAt: string },
                 now: number): string {
    // No Entering/Leaving pair: a page asks it of every row it filters.
    const over = row.status !== 'revoked' && ISO.test(row.expiresAt) &&
      Date.parse(row.expiresAt) <= now;
    return over ? 'expired' : row.status;
  }

  // The newest `PARTY_MAX` keys that name a party on any side, and whether
  // there were more.
  private naming(party: string): { keys: string[], more: boolean } {
    log.debug("Entering AgentDelegationIndex.naming().");
    const keys = new Set<string>();
    let more = false;
    SIDES.forEach((by) => {
      const list = this.lists[by].get(party) || new Set<string>();
      let skip = list.size - AgentDelegationIndex.PARTY_MAX;
      more = more || skip > 0;
      list.forEach(function (key) {
        skip -= 1;
        if (skip < 0) {
          keys.add(key);
        }
      });
    });
    log.debug("Leaving AgentDelegationIndex.naming(). " + keys.size);
    return { keys: Array.from(keys), more: more };
  }

  // How many keys name a party, one on two sides counted twice.
  private countOf(party: string): number {
    log.debug("Entering AgentDelegationIndex.countOf().");
    let count = 0;
    SIDES.forEach((by) => {
      count += (this.lists[by].get(party) || new Set()).size;
    });
    log.debug("Leaving AgentDelegationIndex.countOf(). " + count);
    return count;
  }

  /**
   * One page of the relationships that name a party or a parent, or of the
   * newest ones where neither is asked, newest first.
   *
   * @param asked - which relationships
   * @param offset - how many to leave out first
   * @param limit - the most keys to answer
   * @param now - epoch milliseconds
   * @returns the keys, and how many there are in all
   */
  page(asked: Asked, offset: number, limit: number, now: number): Page {
    log.debug("Entering AgentDelegationIndex.page().");
    let from = { keys: this.recent.slice(), more: this.floor !== '' };
    let also = '';
    if (asked.party) {
      const swap = !!asked.other &&
        this.countOf(asked.other) < this.countOf(asked.party);
      from = this.naming(swap ? asked.other : asked.party);
      also = swap ? asked.party : asked.other;
    } else if (asked.parent) {
      from = { keys: this.find('parent', asked.parent), more: false };
    } else if (asked.among) {
      const each = asked.among.map((one) => this.naming(one));
      from = { keys: Array.from(new Set(each.flatMap((one) => one.keys))),
               more: each.some((one) => one.more) };
    }
    const among = asked.among ? new Set(asked.among) : null;
    const match = from.keys.filter((key) => {
      const row = this.kept.get(key) as Kept;
      const names = this.filed.get(key) as Filed;
      return (!asked.parent || names.parent === asked.parent) &&
        (!also || SIDES.some((by) => names[by] === also)) &&
        (!among || SIDES.some((by) => among.has(names[by]))) &&
        (!asked.state ||
          AgentDelegationIndex.stateOf(row, now) === asked.state);
    }).sort((a, b) => (this.orderOf(a) > this.orderOf(b) ? -1 : 1));
    const start = offset < match.length ? offset
      : Math.max(0, Math.ceil(match.length / limit) - 1) * limit;
    log.debug("Leaving AgentDelegationIndex.page(). " + match.length);
    return { keys: match.slice(start, start + limit), total: match.length,
             more: from.more };
  }
}

export = AgentDelegationIndex;
