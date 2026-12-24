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
}

type Filed = Record<By, string>;

/**
 * Relationship keys by the parties and the parent they name (#3028).
 */
class AgentDelegationIndex {
  /**
   * What a relationship is found by.
   */
  static readonly BY = BY;

  private readonly filed = new Map<string, Filed>();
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
    let identity = kind + ':' + keys.join(',');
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
    log.debug("Leaving AgentDelegationIndex.put().");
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
}

export = AgentDelegationIndex;
