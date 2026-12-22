// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegations.ts
//
// ---------------------------------------------------------------------------
// DELEGATION RELATIONSHIPS (#3028, sections 6 and 7).
//
// A relationship is a constraint between a delegator and a delegate. It is
// not a grant of authority: every success here carries authority false, and
// nothing in this module issues a token. OAuth, GNAP and WS-Trust project
// the row later, through live() and intersect().
//
// THE HOP IS ONE DIRECTION. directHop and live match delegator then
// delegate only. The reverse pair is a different relationship, and it is
// not implied by the forward row. Matching either order made a recorded
// hop look like authority in both directions.
//
// A CHILD CANNOT WIDEN what the parent allows: scope, audience, resource,
// operation, approval, time, or the downstream list. Depth includes this
// hop. A non-agent root that omits depth is one hop. A child's depth is at
// most the parent's remaining hops. An agent with no parent is refused:
// an agent does not grant as if it were unconstrained. A delegate the
// parent did not name is refused. Naming an agent who is already on the
// chain is a cycle and is refused. A person repeating is not that cycle.
//
// STATUS IS STORED ON THE ROW. Revoking a parent writes revoked on that
// row and on every descendant. Suspending does not. Resuming an agent id
// is not a relationship id, so it changes nothing: there is no method that
// reads an agent's lifecycle and rewrites these rows. Inferring liveness
// from the agent made a resume revive a suspended delegation.
//
// EXPIRY IS REQUIRED. A missing or unreadable expiresAt is refused. An
// instant that is already past, and a revoked row, are refused at use.
// The clock is Date.now() inside this module.
//
// INTERSECT RETURNS THE OVERLAP ONLY. An empty overlap is a refusal. It
// is not the caller's requested set. payroll.pay against a payroll.read
// relationship is empty. At write, a scope the delegator does not hold is
// refused; the caller passes that set as heldScopes, and it is not stored.
// At use, intersect runs again, so a scope dropped from heldScopes after
// the write is an empty overlap.
//
// THE STORE is the constructor argument { list, write, read, delete }.
// A caller-supplied store is never replaced, and it is not capped. With
// no store, a call uses the directory hooks over ou=delegations when
// they are installed, and otherwise a Map capped at 10000. Only an
// expired or revoked row of that Map is evicted, oldest first, and a
// new live row is never refused merely because dead rows filled the
// cap. A directory row is not evicted. Revoke replaces the entry. The
// indexes live on the instance. Nothing here is a module-global
// array. The delegate index maps an identity to the ids of rows whose
// delegate is that party, in store order, then newly written ids.
// delegatorsOf reads it. The delegator index is that map for the
// delegator, and delegatesOf reads it. A delegator that is not a
// party is not filed. The sponsor index uses the same party identity,
// and sponsoredBy reads it. A row with no sponsor party is not filed.
// A client id is not a party. The lists are not filtered, and none of
// them is authority.
//
// Parties are syntactic. A person, a group, an application, an agent
// urn:uuid, or a DN whose immediate parent RDN is exactly ou=agents.
// ou=agentsmith and ou=secret-agents are not agents. A client id is not
// looked up. The directory store calls the delegation hooks. It does
// not resolve a party through the directory.
//
// STS-AGENT-0072 through STS-AGENT-0081 are the relationship refusals.
// STS-AGENT-0071 is the presented-token scope refusal and is not used
// here.
// ---------------------------------------------------------------------------

import nodeCrypto = require('crypto');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import DomainMap = require('./domain_map');
import InstanceSlot = require('./instance_slot');
import ModelTables = require('./model_tables');

type Json = any;

const MISSING_CODE = 'STS-AGENT-0081';
const DIRECTION_CODE = 'STS-AGENT-0072';
const WIDEN_CODE = 'STS-AGENT-0073';
const DEPTH_CODE = 'STS-AGENT-0074';
const CYCLE_CODE = 'STS-AGENT-0075';
const NAMED_CODE = 'STS-AGENT-0076';
const EXPIRED_CODE = 'STS-AGENT-0077';
const NO_EXPIRY_CODE = 'STS-AGENT-0078';
const HELD_CODE = 'STS-AGENT-0079';
const EMPTY_CODE = 'STS-AGENT-0080';

const NAME = 'Name the delegator, the delegate, and the sponsor.';
const PARTY = 'That party is not a person, a group, an application, ' +
  'or an agent.';
const SPONSOR = 'The sponsor is not a person, a group, or an application.';
const DIRECTION = 'There is no delegation in that direction.';
const ALREADY = 'There is already a delegation in that direction.';
const NOT_LIVE = 'That delegation is not live.';
const WIDEN = 'A child delegation cannot widen a scope, an audience, ' +
  'a resource, an operation, an approval, a time, or the downstream list.';
const REJECTED = 'That constraint was rejected.';
const DEPTH = 'That delegation is deeper than the parent allows.';
const CYCLE = 'That delegation would repeat an agent already on the chain.';
const NAMED = 'That delegate is not one the parent delegation names.';
const EXPIRED = 'That delegation is expired or revoked.';
const NO_EXPIRY = 'A delegation must say when it expires.';
const HELD = 'That scope is not one the delegator holds.';
const EMPTY = 'Those scopes, audiences, resources, and operations do ' +
  'not overlap the delegation.';

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const URN_PREFIX = 'urn:uuid:';

const KINDS: Record<string, string> = {
  'ou=users': 'person',
  'ou=groups': 'group',
  'ou=applications': 'application',
  'ou=agents': 'agent'
};

const RANKS: Record<string, number> = {
  none: 0,
  ciba: 1,
  webauthn: 2
};

const DIMS = ['scopes', 'audiences', 'resources', 'operations'];

interface Log {
  debug(message: string): void;
  warn(message: string): void;
}

interface Party {
  kind: string;
  text: string;
  identity: string;
}

interface History {
  at: string;
  act: string;
  from: string;
  to: string;
}

interface Row {
  id: string;
  dn: string;
  delegator: string;
  delegate: string;
  sponsor: string;
  scopes: string[];
  audiences: string[];
  resources: string[];
  operations: string[];
  depth: number;
  expiresAt: string;
  status: string;
  history: History[];
  parent: string;
  delegates: string[];
  approval: string;
  notBefore: string;
  seq: number;
}

interface Store {
  list(): Row[];
  write(row: Row): void;
  read(id: string): Row | null;
  delete(id: string): void;
  size?(): number;
}

interface Deps {
  log: Log;
  errorCodes: {
    mark(target: object, code: string): object;
    tag(code: string): string;
  };
  store: Store | null;
}

/**
 * The bounded Map used when the caller does not pass a store.
 *
 * Rows are cloned on the way in and out, so a caller cannot change a
 * stored expiry without write(). The cap is applied by AgentDelegations,
 * not here: this object never refuses a write.
 */
class MemoryStore {
  private readonly rows = new Map<string, Row>();

  /**
   * @param log - the instance logger
   */
  constructor(private readonly log: Log) {
    log.debug("Entering MemoryStore.constructor().");
    log.debug("Leaving MemoryStore.constructor().");
  }

  /**
   * @returns a clone of every stored row
   */
  list(): Row[] {
    this.log.debug("Entering MemoryStore.list().");
    const out: Row[] = [];
    this.rows.forEach(function (row: Row): void {
      out.push(JSON.parse(JSON.stringify(row)));
    });
    this.log.debug("Leaving MemoryStore.list().");
    return out;
  }

  /**
   * @param row - the row to store
   */
  write(row: Row): void {
    this.log.debug("Entering MemoryStore.write().");
    this.rows.set(row.id, JSON.parse(JSON.stringify(row)));
    this.log.debug("Leaving MemoryStore.write().");
  }

  /**
   * @param id - the relationship id
   * @returns a clone, or null
   */
  read(id: string): Row | null {
    this.log.debug("Entering MemoryStore.read().");
    const row = this.rows.get(id);
    if (!row) {
      this.log.debug("Leaving MemoryStore.read(). Missing.");
      return null;
    }
    const copy = JSON.parse(JSON.stringify(row));
    this.log.debug("Leaving MemoryStore.read().");
    return copy;
  }

  /**
   * @param id - the relationship id
   */
  delete(id: string): void {
    this.log.debug("Entering MemoryStore.delete().");
    this.rows.delete(id);
    this.log.debug("Leaving MemoryStore.delete().");
  }

  /**
   * @returns how many rows are stored
   */
  size(): number {
    this.log.debug("Entering MemoryStore.size().");
    const count = this.rows.size;
    this.log.debug("Leaving MemoryStore.size().");
    return count;
  }
}

/**
 * One relationship per directory entry under ou=delegations.
 *
 * The hooks are the directory's. A process with none of them keeps
 * the Map. Rows are read through the domain concept, so this file
 * does not read an attribute by its LDAP name. seq is not stored:
 * the Map is the only store that evicts, and a directory row is not
 * a candidate. A failed write throws, so a full directory is not
 * reported as stored.
 */
class DirectoryStore {
  private static cached: DirectoryStore | null = null;

  /**
   * @param log - the instance logger
   * @param credentials - the module that holds the directory hooks
   */
  constructor(private readonly log: Log,
      private readonly credentials: {
        delegationStore(operation: string, args: Json[]): Json;
      }) {
    log.debug("Entering DirectoryStore.constructor().");
    log.debug("Leaving DirectoryStore.constructor().");
  }

  /**
   * The directory store when the four hooks are installed, or null.
   * One instance is reused. The hooks read the realm that is current
   * when they are called, so the instance does not cache entries.
   *
   * @param log - the instance logger
   * @returns the store, or null
   */
  static open(log: Log): DirectoryStore | null {
    log.debug("Entering DirectoryStore.open().");
    let credentials: Json = null;
    let ready = false;
    try {
      credentials = require('./credentials');
      const installed = credentials && credentials.directoryInstalled ?
        credentials.directoryInstalled() : null;
      ready = !!installed &&
        typeof installed.listDelegationEntries === 'function' &&
        typeof installed.readDelegationEntry === 'function' &&
        typeof installed.writeDelegationEntry === 'function' &&
        typeof installed.deleteDelegationEntry === 'function';
    } catch (e) {
      // No directory module: the caller keeps the Map.
      const err = e as { message?: string };
      log.debug("Caught in DirectoryStore.open(): " +
        ((err && err.message) || e));
      log.debug("Leaving DirectoryStore.open(). No module.");
      return null;
    }
    if (!ready) {
      DirectoryStore.cached = null;
      log.debug("Leaving DirectoryStore.open(). No hooks.");
      return null;
    }
    if (!DirectoryStore.cached) {
      DirectoryStore.cached = new DirectoryStore(log, credentials);
    }
    log.debug("Leaving DirectoryStore.open().");
    return DirectoryStore.cached;
  }

  /**
   * The status history. A value that is not that JSON list is empty.
   * One bad item is dropped. The entry stays.
   *
   * @param raw - the stored JSON, or empty
   * @returns the history
   */
  static historyOf(raw: unknown): History[] {
    helpers.log.debug("Entering DirectoryStore.historyOf().");
    let parsed: unknown = raw;
    if (typeof raw === 'string') {
      if (!raw) {
        helpers.log.debug("Leaving DirectoryStore.historyOf(). Empty.");
        return [];
      }
      try {
        parsed = JSON.parse(raw);
      } catch (e) {
        // Shown as empty, above: the relationship is still the row.
        const err = e as { message?: string };
        helpers.log.debug("Caught in DirectoryStore.historyOf(): " +
          ((err && err.message) || e));
        helpers.log.debug("Leaving DirectoryStore.historyOf(). Not JSON.");
        return [];
      }
    }
    if (!Array.isArray(parsed)) {
      helpers.log.debug("Leaving DirectoryStore.historyOf(). Not a list.");
      return [];
    }
    const out: History[] = [];
    parsed.forEach(function (item: unknown): void {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        return;
      }
      const row = item as Record<string, unknown>;
      out.push({
        at: String(row.at || ''),
        act: String(row.act || ''),
        from: String(row.from || ''),
        to: String(row.to || '')
      });
    });
    helpers.log.debug("Leaving DirectoryStore.historyOf().");
    return out;
  }

  /**
   * @param value - a concept list, or nothing
   * @returns the strings
   */
  static texts(value: unknown): string[] {
    helpers.log.debug("Entering DirectoryStore.texts().");
    const out = Array.isArray(value) ? value.map(String) : [];
    helpers.log.debug("Leaving DirectoryStore.texts().");
    return out;
  }

  /**
   * One directory row as the concept. An entry with no id is skipped.
   * seq is not an attribute.
   *
   * @param entry - `{ dn, attributes }` from the directory, or null
   * @returns the row, or null
   */
  static rowFrom(entry: { dn?: string,
      attributes?: Record<string, unknown> } | null): Row | null {
    helpers.log.debug("Entering DirectoryStore.rowFrom().");
    const attributes = (entry && entry.attributes) || {};
    const concept = DomainMap.fromEntry('AgentDelegation', attributes,
      { derived: { realm: '' } });
    if (!concept.identifier) {
      helpers.log.debug("Leaving DirectoryStore.rowFrom(). No id.");
      return null;
    }
    const depth = typeof concept.depth === 'number' ? concept.depth : 0;
    const row: Row = {
      id: String(concept.identifier),
      dn: String((entry && entry.dn) || ''),
      delegator: String(concept.delegator || ''),
      delegate: String(concept.delegate || ''),
      sponsor: String(concept.sponsor || ''),
      scopes: DirectoryStore.texts(concept.scopes),
      audiences: DirectoryStore.texts(concept.audiences),
      resources: DirectoryStore.texts(concept.resources),
      operations: DirectoryStore.texts(concept.operations),
      depth: depth,
      expiresAt: String(concept.expiresAt || ''),
      status: String(concept.status || ''),
      history: DirectoryStore.historyOf(concept.history),
      parent: String(concept.parent || ''),
      delegates: DirectoryStore.texts(concept.delegates),
      approval: String(concept.approval || ''),
      notBefore: String(concept.notBefore || ''),
      seq: 0
    };
    helpers.log.debug("Leaving DirectoryStore.rowFrom().");
    return row;
  }

  /**
   * The attributes a write replaces the entry with. An empty list or
   * an empty optional text is omitted, which is how a cleared field
   * leaves the entry. The history is one JSON value.
   *
   * @param row - the relationship as this module holds it
   * @returns the attributes
   */
  static attributesOf(row: Row): Record<string, string[]> {
    helpers.log.debug("Entering DirectoryStore.attributesOf().");
    const attributes: Record<string, string[]> = {
      objectClass: ['top', 'stsDelegation'],
      cn: [row.id],
      stsDelegationDelegator: [row.delegator],
      stsDelegationDelegate: [row.delegate],
      stsDelegationSponsor: [row.sponsor],
      stsDelegationDepth: [String(row.depth)],
      stsDelegationExpiresAt: [row.expiresAt],
      stsDelegationStatus: [row.status],
      stsDelegationHistory: [JSON.stringify(row.history || [])],
      stsDelegationApproval: [row.approval]
    };
    if (row.scopes.length > 0) {
      attributes.stsDelegationScope = row.scopes.slice();
    }
    if (row.audiences.length > 0) {
      attributes.stsDelegationAudience = row.audiences.slice();
    }
    if (row.resources.length > 0) {
      attributes.stsDelegationResource = row.resources.slice();
    }
    if (row.operations.length > 0) {
      attributes.stsDelegationOperation = row.operations.slice();
    }
    if (row.parent) {
      attributes.stsDelegationParent = [row.parent];
    }
    if (row.delegates.length > 0) {
      attributes.stsDelegationDownstream = row.delegates.slice();
    }
    if (row.notBefore) {
      attributes.stsDelegationNotBefore = [row.notBefore];
    }
    helpers.log.debug("Leaving DirectoryStore.attributesOf().");
    return attributes;
  }

  /**
   * @returns a clone of every stored row
   */
  list(): Row[] {
    this.log.debug("Entering DirectoryStore.list().");
    const entries = this.credentials.delegationStore(
      'listDelegationEntries', []) || [];
    const out: Row[] = [];
    const rows = Array.isArray(entries) ? entries : [];
    for (let i = 0; i < rows.length; i++) {
      const row = DirectoryStore.rowFrom(rows[i]);
      if (row) {
        out.push(JSON.parse(JSON.stringify(row)));
      }
    }
    this.log.debug("Leaving DirectoryStore.list().");
    return out;
  }

  /**
   * Replaces the entry. A directory that refuses the write throws, so
   * the caller does not report the row as stored. The row's dn becomes
   * the distinguished name the directory kept.
   *
   * @param row - the row to store
   */
  write(row: Row): void {
    this.log.debug("Entering DirectoryStore.write().");
    const ok = this.credentials.delegationStore('writeDelegationEntry',
      [row.id, DirectoryStore.attributesOf(row)]);
    if (ok !== true) {
      this.log.debug("Leaving DirectoryStore.write(). Not stored.");
      throw new Error('The delegation was not stored.');
    }
    const stored = this.credentials.delegationStore(
      'readDelegationEntry', [row.id]);
    if (stored && stored.dn) {
      row.dn = String(stored.dn);
    }
    this.log.debug("Leaving DirectoryStore.write().");
  }

  /**
   * @param id - the relationship id
   * @returns a clone, or null
   */
  read(id: string): Row | null {
    this.log.debug("Entering DirectoryStore.read().");
    const entry = this.credentials.delegationStore('readDelegationEntry',
      [id]);
    const row = DirectoryStore.rowFrom(entry);
    if (!row || row.id !== id) {
      this.log.debug("Leaving DirectoryStore.read(). Missing.");
      return null;
    }
    const copy = JSON.parse(JSON.stringify(row));
    this.log.debug("Leaving DirectoryStore.read().");
    return copy;
  }

  /**
   * @param id - the relationship id
   */
  delete(id: string): void {
    this.log.debug("Entering DirectoryStore.delete().");
    this.credentials.delegationStore('deleteDelegationEntry', [id]);
    this.log.debug("Leaving DirectoryStore.delete().");
  }
}

/**
 * Delegation relationships for one process (#3028).
 */
class AgentDelegations {
  /**
   * How many rows the internal Map may hold before dead rows are evicted.
   * common/properties.ts is not edited by this change, so the cap lives
   * here. A caller-supplied store is not capped.
   */
  static readonly CAP = 10000;

  /**
   * History entries kept on one row. Older entries drop off the front.
   */
  static readonly HISTORY_MAX = 16;

  private readonly deps: Deps;
  private readonly explicit: boolean;
  private memory: MemoryStore | null = null;
  private backing: 'memory' | 'directory' | 'explicit' = 'memory';
  private readonly pairs = new Map<string, string>();
  private readonly children = new Map<string, Set<string>>();
  /**
   * Delegate identity to relationship ids. Store order, then ids
   * written after the index was built. It grants nothing.
   */
  private readonly byDelegate = new Map<string, string[]>();
  /**
   * Delegator identity to relationship ids, the same order. A
   * delegator that is not a party is not filed. It grants nothing.
   */
  private readonly byDelegator = new Map<string, string[]>();
  /**
   * Sponsor identity to relationship ids, the same order. The key is
   * the party identity, which is what a sponsor comparison uses. A
   * row with no sponsor party is not filed. It grants nothing.
   */
  private readonly bySponsor = new Map<string, string[]>();
  private indexed = false;
  private seq = 0;

  /**
   * @param given - a store, `{ log, errorCodes, store }`, or the
   *   logger and the error codes, no store. Omitted, a call uses
   *   the directory hooks when they exist, and the capped Map
   *   otherwise.
   */
  constructor(given?: Deps | Store |
      { log: Log, errorCodes: Deps['errorCodes'] } | null) {
    helpers.log.debug("Entering AgentDelegations.constructor().");
    const base = AgentDelegations.defaultDeps();
    if (!given) {
      this.deps = {
        log: base.log,
        errorCodes: base.errorCodes,
        store: null
      };
      this.explicit = false;
    } else if (AgentDelegations.isStore(given)) {
      this.deps = {
        log: base.log,
        errorCodes: base.errorCodes,
        store: given
      };
      this.explicit = true;
      this.backing = 'explicit';
    } else {
      const form = given as Partial<Deps>;
      const log = form.log || base.log;
      const store = form.store || null;
      this.deps = {
        log: log,
        errorCodes: form.errorCodes || base.errorCodes,
        store: store
      };
      this.explicit = !!store;
      if (store) {
        this.backing = 'explicit';
      }
    }
    helpers.log.debug("Leaving AgentDelegations.constructor().");
  }

  /**
   * Dependencies for the instance the slot builds. No store: a call
   * uses the directory hooks when they exist, and the capped Map
   * otherwise. Credentials are required only on that call.
   *
   * @returns the logger and the error codes
   */
  static defaultDeps(): { log: Log, errorCodes: Deps['errorCodes'] } {
    helpers.log.debug("Entering AgentDelegations.defaultDeps().");
    const deps = { log: helpers.log, errorCodes: errorCodes };
    helpers.log.debug("Leaving AgentDelegations.defaultDeps().");
    return deps;
  }

  /**
   * A store is the four functions and not a deps object. A deps object
   * carries log, so it is not treated as the store it contains.
   *
   * @param value - the constructor argument
   * @returns whether it is a store
   */
  static isStore(value: unknown): value is Store {
    helpers.log.debug("Entering AgentDelegations.isStore().");
    if (!value || typeof value !== 'object') {
      helpers.log.debug("Leaving AgentDelegations.isStore(). No.");
      return false;
    }
    const candidate = value as Record<string, unknown>;
    if (typeof candidate.log === 'function') {
      helpers.log.debug("Leaving AgentDelegations.isStore(). Deps.");
      return false;
    }
    const yes = typeof candidate.list === 'function' &&
      typeof candidate.write === 'function' &&
      typeof candidate.read === 'function' &&
      typeof candidate.delete === 'function';
    helpers.log.debug("Leaving AgentDelegations.isStore(). " + yes);
    return yes;
  }

  /**
   * The store this call writes. A caller-supplied store is never
   * replaced. Otherwise the directory hooks win when they are
   * installed, and the capped Map is what a test with no directory
   * keeps. Switching store clears the index, which was built from
   * the previous one.
   *
   * @returns the store
   */
  private activeStore(): Store {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.activeStore().");
    if (this.explicit && this.deps.store) {
      log.debug("Leaving AgentDelegations.activeStore(). Caller.");
      return this.deps.store;
    }
    const directory = DirectoryStore.open(log);
    if (directory) {
      if (this.backing !== 'directory') {
        this.backing = 'directory';
        this.indexed = false;
      }
      log.debug("Leaving AgentDelegations.activeStore(). Directory.");
      return directory;
    }
    if (this.backing === 'directory') {
      this.indexed = false;
    }
    this.backing = 'memory';
    if (!this.memory) {
      this.memory = new MemoryStore(log);
    }
    log.debug("Leaving AgentDelegations.activeStore(). Map.");
    return this.memory;
  }

  /**
   * Splits a DN on unescaped commas.
   *
   * @param dn - the distinguished name
   * @returns the RDNs, untrimmed
   */
  static rdns(dn: string): string[] {
    helpers.log.debug("Entering AgentDelegations.rdns().");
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
    helpers.log.debug("Leaving AgentDelegations.rdns().");
    return parts;
  }

  /**
   * The type=value form of one RDN, lower case, or ''.
   *
   * @param rdn - one RDN
   * @returns the normalised RDN
   */
  static rdnKey(rdn: string): string {
    helpers.log.debug("Entering AgentDelegations.rdnKey().");
    const eq = rdn.indexOf('=');
    if (eq < 0) {
      helpers.log.debug("Leaving AgentDelegations.rdnKey(). None.");
      return '';
    }
    const type = rdn.slice(0, eq).trim().toLowerCase();
    const value = rdn.slice(eq + 1).trim().toLowerCase();
    const key = type + '=' + value;
    helpers.log.debug("Leaving AgentDelegations.rdnKey().");
    return key;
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
    helpers.log.debug("Entering AgentDelegations.party().");
    if (typeof value !== 'string') {
      helpers.log.debug("Leaving AgentDelegations.party(). Not text.");
      return null;
    }
    const text = value.trim();
    if (!text) {
      helpers.log.debug("Leaving AgentDelegations.party(). Empty.");
      return null;
    }
    const lower = text.toLowerCase();
    if (lower.indexOf(URN_PREFIX) === 0) {
      const id = lower.slice(URN_PREFIX.length);
      if (!UUID.test(id)) {
        helpers.log.debug("Leaving AgentDelegations.party(). Bad urn.");
        return null;
      }
      const party = {
        kind: 'agent',
        text: URN_PREFIX + id,
        identity: 'agent:' + id
      };
      helpers.log.debug("Leaving AgentDelegations.party(). Urn.");
      return party;
    }
    if (text.indexOf('=') < 0 || text.indexOf(',') < 0) {
      helpers.log.debug("Leaving AgentDelegations.party(). Not a DN.");
      return null;
    }
    const parts = AgentDelegations.rdns(text);
    if (parts.length < 2) {
      helpers.log.debug("Leaving AgentDelegations.party(). Short.");
      return null;
    }
    const second = AgentDelegations.rdnKey(parts[1]);
    const kind = KINDS[second];
    if (!kind) {
      helpers.log.debug("Leaving AgentDelegations.party(). Other OU.");
      return null;
    }
    const normalized = parts.map(function (part: string): string {
      return AgentDelegations.rdnKey(part);
    }).join(',');
    let identity = kind + ':' + normalized;
    if (kind === 'agent') {
      const first = AgentDelegations.rdnKey(parts[0]);
      const eq = first.indexOf('=');
      const cn = eq < 0 ? '' : first.slice(eq + 1);
      if (UUID.test(cn)) {
        identity = 'agent:' + cn.toLowerCase();
      }
    }
    const party = { kind: kind, text: text, identity: identity };
    helpers.log.debug("Leaving AgentDelegations.party(). " + kind);
    return party;
  }

  /**
   * The directional key. The reverse pair is a different key.
   *
   * @param from - the delegator
   * @param to - the delegate
   * @returns the key
   */
  static pairKey(from: Party, to: Party): string {
    helpers.log.debug("Entering AgentDelegations.pairKey().");
    const key = from.identity + '\n' + to.identity;
    helpers.log.debug("Leaving AgentDelegations.pairKey().");
    return key;
  }

  /**
   * Whether an ISO instant is at or before now. Anything else is not
   * past: the caller decides whether a missing instant is a refusal.
   *
   * @param instant - the stored text
   * @param now - milliseconds
   * @returns true when the instant has passed
   */
  static past(instant: string, now: number): boolean {
    helpers.log.debug("Entering AgentDelegations.past().");
    if (!ISO.test(instant || '')) {
      helpers.log.debug("Leaving AgentDelegations.past(). No.");
      return false;
    }
    const at = Date.parse(instant);
    const yes = Number.isFinite(at) && at <= now;
    helpers.log.debug("Leaving AgentDelegations.past(). " + yes);
    return yes;
  }

  /**
   * A list of non-empty strings, in order, without duplicates. Anything
   * else is rejected.
   *
   * @param value - the caller's field
   * @returns the list, or a failure
   */
  static strings(value: unknown): Json {
    helpers.log.debug("Entering AgentDelegations.strings().");
    if (!Array.isArray(value)) {
      helpers.log.debug("Leaving AgentDelegations.strings(). Not a list.");
      return { ok: false };
    }
    const out: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      if (typeof item !== 'string' || item.trim() === '' ||
          item !== item.trim()) {
        helpers.log.debug("Leaving AgentDelegations.strings(). Item.");
        return { ok: false };
      }
      if (out.indexOf(item) < 0) {
        out.push(item);
      }
    }
    helpers.log.debug("Leaving AgentDelegations.strings().");
    return { ok: true, value: out };
  }

  /**
   * Whether every child string is in the parent list. Exact match.
   * payroll.read does not imply payroll.pay.
   *
   * @param child - the narrower list
   * @param parent - the list it must fit in
   * @returns true when child is a subset
   */
  static subset(child: string[], parent: string[]): boolean {
    helpers.log.debug("Entering AgentDelegations.subset().");
    for (let i = 0; i < child.length; i++) {
      if (parent.indexOf(child[i]) < 0) {
        helpers.log.debug("Leaving AgentDelegations.subset(). No.");
        return false;
      }
    }
    helpers.log.debug("Leaving AgentDelegations.subset().");
    return true;
  }

  /**
   * The overlap, in the order of the allowed list. Null when the
   * request is not a list of strings. Items only in the request are
   * dropped.
   *
   * @param allowed - the relationship's list
   * @param requested - the caller's list
   * @returns the overlap, or null
   */
  static overlap(allowed: string[], requested: unknown): string[] | null {
    helpers.log.debug("Entering AgentDelegations.overlap().");
    if (!Array.isArray(requested)) {
      helpers.log.debug("Leaving AgentDelegations.overlap(). Shape.");
      return null;
    }
    const want = new Set<string>();
    for (let i = 0; i < requested.length; i++) {
      if (typeof requested[i] !== 'string') {
        helpers.log.debug("Leaving AgentDelegations.overlap(). Item.");
        return null;
      }
      want.add(requested[i]);
    }
    const out: string[] = [];
    const have = Array.isArray(allowed) ? allowed : [];
    for (let j = 0; j < have.length; j++) {
      if (want.has(have[j])) {
        out.push(have[j]);
      }
    }
    helpers.log.debug("Leaving AgentDelegations.overlap().");
    return out;
  }

  /**
   * A refusal. The code is marked and not enumerable, so it is not in
   * the JSON a caller stringifies.
   *
   * @param code - STS-AGENT-0072 through 0081
   * @param sentence - the stable sentence
   * @returns `{ ok: false, errors }`
   */
  refuse(code: string, sentence: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDelegations.refuse().");
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'delegations: ' + sentence);
    log.debug("Leaving AgentDelegations.refuse().");
    return out;
  }

  /**
   * @param id - the relationship id
   * @returns the stored row, or null when the store misses or throws
   */
  private readRow(id: string): Row | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.readRow().");
    try {
      const row = this.activeStore().read(id);
      log.debug("Leaving AgentDelegations.readRow().");
      return row || null;
    } catch (e) {
      const err = e as { message?: string };
      log.debug("Caught in AgentDelegations.readRow(): " +
        ((err && err.message) || e));
      log.debug("Leaving AgentDelegations.readRow(). Threw.");
      return null;
    }
  }

  /**
   * @returns every row, or an empty list when the store throws
   */
  private readAll(): Row[] {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.readAll().");
    try {
      const rows = this.activeStore().list();
      if (!Array.isArray(rows)) {
        log.debug("Leaving AgentDelegations.readAll(). Not a list.");
        return [];
      }
      log.debug("Leaving AgentDelegations.readAll().");
      return rows;
    } catch (e) {
      const err = e as { message?: string };
      log.debug("Caught in AgentDelegations.readAll(): " +
        ((err && err.message) || e));
      log.debug("Leaving AgentDelegations.readAll(). Threw.");
      return [];
    }
  }

  /**
   * @param row - the row to store
   */
  private writeRow(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.writeRow().");
    try {
      this.activeStore();
      let oldDelegator = '';
      let oldDelegate = '';
      let oldSponsor = '';
      let had = false;
      if (this.indexed && row && row.id) {
        const prior = this.readRow(row.id);
        if (prior) {
          oldDelegator = String(prior.delegator || '');
          oldDelegate = String(prior.delegate || '');
          oldSponsor = String(prior.sponsor || '');
          had = true;
        }
      }
      this.activeStore().write(row);
      if (had && this.indexed) {
        const stored = this.readRow(row.id) || row;
        this.moveSides(row.id, oldDelegator, oldDelegate, oldSponsor,
          stored);
      }
      log.debug("Leaving AgentDelegations.writeRow().");
    } catch (e) {
      const err = e as { message?: string };
      log.debug("Caught in AgentDelegations.writeRow(): " +
        ((err && err.message) || e));
      log.debug("Leaving AgentDelegations.writeRow(). Threw.");
      throw e;
    }
  }

  /**
   * @param id - the relationship id
   */
  private removeRow(id: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.removeRow().");
    try {
      this.activeStore().delete(id);
      log.debug("Leaving AgentDelegations.removeRow().");
    } catch (e) {
      const err = e as { message?: string };
      log.debug("Caught in AgentDelegations.removeRow(): " +
        ((err && err.message) || e));
      log.debug("Leaving AgentDelegations.removeRow(). Threw.");
      throw e;
    }
  }

  /**
   * How many rows the store holds. The internal Map answers in constant
   * time; a caller-supplied store is counted from list().
   *
   * @returns the count
   */
  private count(): number {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.count().");
    const store = this.activeStore();
    if (typeof store.size === 'function') {
      const count = store.size();
      log.debug("Leaving AgentDelegations.count().");
      return count;
    }
    const count = this.readAll().length;
    log.debug("Leaving AgentDelegations.count().");
    return count;
  }

  /**
   * Builds the pair, parent, delegate, delegator, and sponsor indexes
   * from the store, once. Later writes update them. A hop does not
   * list the store.
   */
  private ensure(): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.ensure().");
    this.activeStore();
    if (this.indexed) {
      log.debug("Leaving AgentDelegations.ensure(). Warm.");
      return;
    }
    this.pairs.clear();
    this.children.clear();
    this.byDelegate.clear();
    this.byDelegator.clear();
    this.bySponsor.clear();
    const rows = this.readAll();
    for (let i = 0; i < rows.length; i++) {
      this.remember(rows[i]);
      this.link(rows[i]);
      this.indexDelegate(rows[i]);
      this.indexDelegator(rows[i]);
      this.indexSponsor(rows[i]);
    }
    this.indexed = true;
    log.debug("Leaving AgentDelegations.ensure().");
  }

  /**
   * @param row - the stored row
   * @returns the directional key, or null when a party does not parse
   */
  private keyOf(row: Row): string | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.keyOf().");
    const from = AgentDelegations.party(row && row.delegator);
    const to = AgentDelegations.party(row && row.delegate);
    if (!from || !to) {
      log.debug("Leaving AgentDelegations.keyOf(). None.");
      return null;
    }
    const key = AgentDelegations.pairKey(from, to);
    log.debug("Leaving AgentDelegations.keyOf().");
    return key;
  }

  /**
   * @param row - the row to index
   */
  private remember(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.remember().");
    const key = this.keyOf(row);
    if (key) {
      this.pairs.set(key, row.id);
    }
    log.debug("Leaving AgentDelegations.remember().");
  }

  /**
   * @param row - the row to drop from the pair index
   */
  private forget(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.forget().");
    const key = this.keyOf(row);
    if (key && this.pairs.get(key) === row.id) {
      this.pairs.delete(key);
    }
    log.debug("Leaving AgentDelegations.forget().");
  }

  /**
   * Records the row under its delegate's identity. A party that does
   * not parse is not indexed. The same id is not recorded twice, and
   * a new id is appended so the first stays first.
   *
   * @param row - the stored row
   */
  private indexDelegate(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.indexDelegate().");
    const to = AgentDelegations.party(row && row.delegate);
    if (!to || !row.id) {
      log.debug("Leaving AgentDelegations.indexDelegate(). None.");
      return;
    }
    let ids = this.byDelegate.get(to.identity);
    if (!ids) {
      ids = [];
      this.byDelegate.set(to.identity, ids);
    }
    if (ids.indexOf(row.id) < 0) {
      ids.push(row.id);
    }
    log.debug("Leaving AgentDelegations.indexDelegate().");
  }

  /**
   * Drops the row's id from the delegate index. A missing id is left
   * alone. The remaining ids keep their order.
   *
   * @param row - the row being removed
   */
  private dropDelegate(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.dropDelegate().");
    const to = AgentDelegations.party(row && row.delegate);
    if (!to) {
      log.debug("Leaving AgentDelegations.dropDelegate(). None.");
      return;
    }
    const ids = this.byDelegate.get(to.identity);
    if (!ids) {
      log.debug("Leaving AgentDelegations.dropDelegate(). Missing.");
      return;
    }
    const at = ids.indexOf(row.id);
    if (at >= 0) {
      ids.splice(at, 1);
    }
    if (ids.length === 0) {
      this.byDelegate.delete(to.identity);
    }
    log.debug("Leaving AgentDelegations.dropDelegate().");
  }

  /**
   * Records the row under its delegator's identity. A party that does
   * not parse is not indexed. The same id is not recorded twice, and
   * a new id is appended so the first stays first.
   *
   * @param row - the stored row
   */
  private indexDelegator(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.indexDelegator().");
    const from = AgentDelegations.party(row && row.delegator);
    if (!from || !row.id) {
      log.debug("Leaving AgentDelegations.indexDelegator(). None.");
      return;
    }
    let ids = this.byDelegator.get(from.identity);
    if (!ids) {
      ids = [];
      this.byDelegator.set(from.identity, ids);
    }
    if (ids.indexOf(row.id) < 0) {
      ids.push(row.id);
    }
    log.debug("Leaving AgentDelegations.indexDelegator().");
  }

  /**
   * Drops the row's id from the delegator index. A missing id is left
   * alone. The remaining ids keep their order.
   *
   * @param row - the row being removed, or the previous delegator
   */
  private dropDelegator(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.dropDelegator().");
    const from = AgentDelegations.party(row && row.delegator);
    if (!from) {
      log.debug("Leaving AgentDelegations.dropDelegator(). None.");
      return;
    }
    const ids = this.byDelegator.get(from.identity);
    if (!ids) {
      log.debug("Leaving AgentDelegations.dropDelegator(). Missing.");
      return;
    }
    const at = ids.indexOf(row.id);
    if (at >= 0) {
      ids.splice(at, 1);
    }
    if (ids.length === 0) {
      this.byDelegator.delete(from.identity);
    }
    log.debug("Leaving AgentDelegations.dropDelegator().");
  }

  /**
   * Records the row under its sponsor's identity. A row with no
   * sponsor party is not filed. The same id is not recorded twice,
   * and a new id is appended so the first stays first.
   *
   * @param row - the stored row
   */
  private indexSponsor(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.indexSponsor().");
    const sponsor = AgentDelegations.party(row && row.sponsor);
    if (!sponsor || !row.id) {
      log.debug("Leaving AgentDelegations.indexSponsor(). None.");
      return;
    }
    let ids = this.bySponsor.get(sponsor.identity);
    if (!ids) {
      ids = [];
      this.bySponsor.set(sponsor.identity, ids);
    }
    if (ids.indexOf(row.id) < 0) {
      ids.push(row.id);
    }
    log.debug("Leaving AgentDelegations.indexSponsor().");
  }

  /**
   * Drops the row's id from the sponsor index. A missing id is left
   * alone. The remaining ids keep their order.
   *
   * @param row - the row being removed, or the previous sponsor
   */
  private dropSponsor(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.dropSponsor().");
    const sponsor = AgentDelegations.party(row && row.sponsor);
    if (!sponsor) {
      log.debug("Leaving AgentDelegations.dropSponsor(). None.");
      return;
    }
    const ids = this.bySponsor.get(sponsor.identity);
    if (!ids) {
      log.debug("Leaving AgentDelegations.dropSponsor(). Missing.");
      return;
    }
    const at = ids.indexOf(row.id);
    if (at >= 0) {
      ids.splice(at, 1);
    }
    if (ids.length === 0) {
      this.bySponsor.delete(sponsor.identity);
    }
    log.debug("Leaving AgentDelegations.dropSponsor().");
  }

  /**
   * Moves one row when a write changes a party. The same identity is
   * left where it is: dropping and filing again would put a status
   * change last, and delegatorsOf keeps store order. A side that is
   * no longer a party is only dropped.
   *
   * @param id - the relationship id
   * @param oldDelegator - the delegator before the write
   * @param oldDelegate - the delegate before the write
   * @param oldSponsor - the sponsor before the write
   * @param next - the row after the write
   */
  private moveSides(id: string, oldDelegator: string, oldDelegate: string,
      oldSponsor: string, next: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.moveSides().");
    const beforeFrom = AgentDelegations.party(oldDelegator);
    const afterFrom = AgentDelegations.party(next && next.delegator);
    const fromWas = beforeFrom ? beforeFrom.identity : '';
    const fromNow = afterFrom ? afterFrom.identity : '';
    if (fromWas !== fromNow) {
      this.dropDelegator({ id: id, delegator: oldDelegator } as Row);
      this.indexDelegator(next);
    }
    const beforeTo = AgentDelegations.party(oldDelegate);
    const afterTo = AgentDelegations.party(next && next.delegate);
    const toWas = beforeTo ? beforeTo.identity : '';
    const toNow = afterTo ? afterTo.identity : '';
    if (toWas !== toNow) {
      this.dropDelegate({ id: id, delegate: oldDelegate } as Row);
      this.indexDelegate(next);
    }
    const beforeSponsor = AgentDelegations.party(oldSponsor);
    const afterSponsor = AgentDelegations.party(next && next.sponsor);
    const sponsorWas = beforeSponsor ? beforeSponsor.identity : '';
    const sponsorNow = afterSponsor ? afterSponsor.identity : '';
    if (sponsorWas !== sponsorNow) {
      this.dropSponsor({ id: id, sponsor: oldSponsor } as Row);
      this.indexSponsor(next);
    }
    log.debug("Leaving AgentDelegations.moveSides().");
  }

  /**
   * @param row - the child row
   */
  private link(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.link().");
    if (!row.parent) {
      log.debug("Leaving AgentDelegations.link(). Root.");
      return;
    }
    let kids = this.children.get(row.parent);
    if (!kids) {
      kids = new Set<string>();
      this.children.set(row.parent, kids);
    }
    kids.add(row.id);
    log.debug("Leaving AgentDelegations.link().");
  }

  /**
   * @param row - the child row
   */
  private unlink(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.unlink().");
    if (!row.parent) {
      log.debug("Leaving AgentDelegations.unlink(). Root.");
      return;
    }
    const kids = this.children.get(row.parent);
    if (!kids) {
      log.debug("Leaving AgentDelegations.unlink(). None.");
      return;
    }
    kids.delete(row.id);
    if (kids.size === 0) {
      this.children.delete(row.parent);
    }
    log.debug("Leaving AgentDelegations.unlink().");
  }

  /**
   * The public row. seq is internal. heldScopes was never stored.
   *
   * @param row - the stored row
   * @returns the relationship
   */
  private view(row: Row): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.view().");
    const history: History[] = [];
    const stored = Array.isArray(row.history) ? row.history : [];
    for (let i = 0; i < stored.length; i++) {
      const item = stored[i];
      history.push({
        at: item.at,
        act: item.act,
        from: item.from,
        to: item.to
      });
    }
    const out = {
      id: row.id,
      dn: row.dn,
      delegator: row.delegator,
      delegate: row.delegate,
      sponsor: row.sponsor,
      scopes: (row.scopes || []).slice(),
      audiences: (row.audiences || []).slice(),
      resources: (row.resources || []).slice(),
      operations: (row.operations || []).slice(),
      depth: row.depth,
      expiresAt: row.expiresAt,
      status: row.status,
      history: history,
      parent: row.parent || null,
      delegates: (row.delegates || []).slice(),
      approval: row.approval,
      notBefore: row.notBefore || null
    };
    log.debug("Leaving AgentDelegations.view().");
    return out;
  }

  /**
   * @param row - the row being changed
   * @param act - grant, suspend, resume, or revoke
   * @param from - the previous status
   * @param to - the next status
   */
  private pushHistory(row: Row, act: string, from: string,
      to: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.pushHistory().");
    if (!Array.isArray(row.history)) {
      row.history = [];
    }
    row.history.push({
      at: new Date().toISOString(),
      act: act,
      from: from,
      to: to
    });
    while (row.history.length > AgentDelegations.HISTORY_MAX) {
      row.history.shift();
    }
    log.debug("Leaving AgentDelegations.pushHistory().");
  }

  /**
   * A deep copy, so a status change does not alter the object the
   * store already handed out until write() replaces it.
   *
   * @param row - the stored row
   * @returns the copy
   */
  private clone(row: Row): Row {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.clone().");
    const copy = this.view(row);
    const next: Row = {
      id: row.id,
      dn: row.dn,
      delegator: row.delegator,
      delegate: row.delegate,
      sponsor: row.sponsor,
      scopes: copy.scopes,
      audiences: copy.audiences,
      resources: copy.resources,
      operations: copy.operations,
      depth: row.depth,
      expiresAt: row.expiresAt,
      status: row.status,
      history: copy.history,
      parent: row.parent || '',
      delegates: copy.delegates,
      approval: row.approval,
      notBefore: row.notBefore || '',
      seq: row.seq
    };
    log.debug("Leaving AgentDelegations.clone().");
    return next;
  }

  /**
   * An active or suspended row that has not expired holds its ordered
   * pair. Revoked and expired rows do not.
   *
   * @param row - the stored row
   * @returns whether a second grant of the pair is refused
   */
  private occupies(row: Row): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.occupies().");
    if (!row || row.status === 'revoked') {
      log.debug("Leaving AgentDelegations.occupies(). No.");
      return false;
    }
    if (AgentDelegations.past(row.expiresAt, Date.now())) {
      log.debug("Leaving AgentDelegations.occupies(). Expired.");
      return false;
    }
    const yes = row.status === 'active' || row.status === 'suspended';
    log.debug("Leaving AgentDelegations.occupies(). " + yes);
    return yes;
  }

  /**
   * Expired or revoked, and the oldest by seq. A live or suspended
   * unexpired row is not a candidate.
   *
   * @returns the victim, or null when every row is still live
   */
  private oldestDead(): Row | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.oldestDead().");
    const rows = this.readAll();
    let best: Row | null = null;
    const now = Date.now();
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      const dead = row.status === 'revoked' ||
        AgentDelegations.past(row.expiresAt, now);
      if (!dead) {
        continue;
      }
      if (!best || row.seq < best.seq) {
        best = row;
      }
    }
    log.debug("Leaving AgentDelegations.oldestDead().");
    return best;
  }

  /**
   * Makes one slot for a new id when the internal Map is at the cap.
   * Dead rows go oldest first. A live row is not evicted, and when no
   * dead row remains the new row is still written.
   *
   * @param id - the id about to be inserted
   */
  private makeRoom(id: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.makeRoom().");
    const store = this.activeStore();
    if (!(store instanceof MemoryStore)) {
      log.debug("Leaving AgentDelegations.makeRoom(). Not the map.");
      return;
    }
    if (this.readRow(id)) {
      log.debug("Leaving AgentDelegations.makeRoom(). Update.");
      return;
    }
    const seen = new Set<string>();
    while (this.count() >= AgentDelegations.CAP) {
      const victim = this.oldestDead();
      if (!victim || seen.has(victim.id)) {
        break;
      }
      seen.add(victim.id);
      this.ensure();
      this.forget(victim);
      this.dropDelegate(victim);
      this.dropDelegator(victim);
      this.dropSponsor(victim);
      this.unlink(victim);
      this.removeRow(victim.id);
    }
    log.debug("Leaving AgentDelegations.makeRoom().");
  }

  /**
   * The delegator, the delegate, and the sponsor.
   *
   * @param form - the grant body
   * @returns the three parties, or a refusal
   */
  private partiesOf(form: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.partiesOf().");
    const delegatorText = form.delegator;
    const delegateText = form.delegate;
    const sponsorText = form.sponsor;
    if (typeof delegatorText !== 'string' || delegatorText.trim() === '' ||
        typeof delegateText !== 'string' || delegateText.trim() === '' ||
        typeof sponsorText !== 'string' || sponsorText.trim() === '') {
      const refused = this.refuse(MISSING_CODE, NAME);
      log.debug("Leaving AgentDelegations.partiesOf(). Missing.");
      return refused;
    }
    const delegator = AgentDelegations.party(delegatorText);
    const delegate = AgentDelegations.party(delegateText);
    if (!delegator || !delegate) {
      const refused = this.refuse(MISSING_CODE, PARTY);
      log.debug("Leaving AgentDelegations.partiesOf(). Party.");
      return refused;
    }
    const sponsor = AgentDelegations.party(sponsorText);
    if (!sponsor || sponsor.kind === 'agent') {
      const refused = this.refuse(MISSING_CODE, SPONSOR);
      log.debug("Leaving AgentDelegations.partiesOf(). Sponsor.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.partiesOf().");
    return {
      ok: true,
      delegator: delegator,
      delegate: delegate,
      sponsor: sponsor
    };
  }

  /**
   * The grant's expiresAt. A child may omit it and copy the parent
   * later. A root may not. Garbage is a missing expiry. A past instant
   * is expired.
   *
   * @param form - the grant body
   * @param hasParent - whether a parent id was named
   * @returns the instant, '' when the parent will supply it, or a refusal
   */
  private expiryOf(form: Json, hasParent: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.expiryOf().");
    const value = form.expiresAt;
    if (value === undefined || value === null || value === '') {
      if (!hasParent) {
        const refused = this.refuse(NO_EXPIRY_CODE, NO_EXPIRY);
        log.debug("Leaving AgentDelegations.expiryOf(). Missing.");
        return refused;
      }
      log.debug("Leaving AgentDelegations.expiryOf(). Later.");
      return { ok: true, value: '' };
    }
    if (typeof value !== 'string' || !ISO.test(value) ||
        !Number.isFinite(Date.parse(value))) {
      const refused = this.refuse(NO_EXPIRY_CODE, NO_EXPIRY);
      log.debug("Leaving AgentDelegations.expiryOf(). Unreadable.");
      return refused;
    }
    if (AgentDelegations.past(value, Date.now())) {
      const refused = this.refuse(EXPIRED_CODE, EXPIRED);
      log.debug("Leaving AgentDelegations.expiryOf(). Past.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.expiryOf().");
    return { ok: true, value: value };
  }

  /**
   * The parent row, already live, whose delegate is this delegator.
   * No parent id and a non-agent delegator is a root. An agent with
   * no parent is refused.
   *
   * @param parentId - the body's parent, or ''
   * @param delegator - the child delegator
   * @returns the parent, or null for a root, or a refusal
   */
  private parentOf(parentId: string, delegator: Party): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.parentOf().");
    if (!parentId) {
      if (delegator.kind === 'agent') {
        const refused = this.refuse(DIRECTION_CODE, DIRECTION);
        log.debug("Leaving AgentDelegations.parentOf(). No parent.");
        return refused;
      }
      log.debug("Leaving AgentDelegations.parentOf(). Root.");
      return { ok: true, parent: null };
    }
    const row = this.readRow(parentId);
    if (!row) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.parentOf(). Missing.");
      return refused;
    }
    if (row.status === 'revoked' ||
        AgentDelegations.past(row.expiresAt, Date.now())) {
      const refused = this.refuse(EXPIRED_CODE, EXPIRED);
      log.debug("Leaving AgentDelegations.parentOf(). Dead.");
      return refused;
    }
    if (row.status !== 'active' || this.waiting(row)) {
      const refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
      log.debug("Leaving AgentDelegations.parentOf(). Not live.");
      return refused;
    }
    const chain = this.chainLive(row);
    if (chain) {
      log.debug("Leaving AgentDelegations.parentOf(). Chain.");
      return chain;
    }
    const prior = AgentDelegations.party(row.delegate);
    if (!prior || prior.identity !== delegator.identity) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.parentOf(). Not the delegate.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.parentOf().");
    return { ok: true, parent: row };
  }

  /**
   * Whether notBefore is still in the future. A garbage bound is not
   * live: fail closed.
   *
   * @param row - the stored row
   * @returns true when the row cannot be used yet
   */
  private waiting(row: Row): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.waiting().");
    if (!row.notBefore) {
      log.debug("Leaving AgentDelegations.waiting(). No.");
      return false;
    }
    if (!ISO.test(row.notBefore) ||
        !Number.isFinite(Date.parse(row.notBefore))) {
      log.debug("Leaving AgentDelegations.waiting(). Unreadable.");
      return true;
    }
    const yes = Date.parse(row.notBefore) > Date.now();
    log.debug("Leaving AgentDelegations.waiting(). " + yes);
    return yes;
  }

  /**
   * Ancestors only. The row itself was already checked. A suspended
   * ancestor is not live and is not rewritten. A revoked or expired
   * ancestor refuses the hop. A parent pointer that loops is a cycle.
   *
   * @param row - the row whose parents are walked
   * @returns a refusal, or null when every ancestor is live
   */
  private chainLive(row: Row): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.chainLive().");
    const seen = new Set<string>();
    let id = row.parent || '';
    while (id) {
      if (seen.has(id)) {
        const refused = this.refuse(CYCLE_CODE, CYCLE);
        log.debug("Leaving AgentDelegations.chainLive(). Loop.");
        return refused;
      }
      seen.add(id);
      const ancestor = this.readRow(id);
      if (!ancestor) {
        const refused = this.refuse(DIRECTION_CODE, DIRECTION);
        log.debug("Leaving AgentDelegations.chainLive(). Missing.");
        return refused;
      }
      if (ancestor.status === 'revoked' ||
          AgentDelegations.past(ancestor.expiresAt, Date.now())) {
        const refused = this.refuse(EXPIRED_CODE, EXPIRED);
        log.debug("Leaving AgentDelegations.chainLive(). Dead.");
        return refused;
      }
      if (ancestor.status !== 'active' || this.waiting(ancestor)) {
        const refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
        log.debug("Leaving AgentDelegations.chainLive(). Not live.");
        return refused;
      }
      id = ancestor.parent || '';
    }
    log.debug("Leaving AgentDelegations.chainLive().");
    return null;
  }

  /**
   * Whether the delegate is one of the parent's downstream names.
   * urn:uuid and cn=<uuid>,ou=agents are the same agent.
   *
   * @param list - the parent's downstream list
   * @param delegate - the child's delegate
   * @returns true when the parent named that delegate
   */
  private named(list: string[], delegate: Party): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.named().");
    const have = Array.isArray(list) ? list : [];
    for (let i = 0; i < have.length; i++) {
      const party = AgentDelegations.party(have[i]);
      if (party && party.identity === delegate.identity) {
        log.debug("Leaving AgentDelegations.named(). Yes.");
        return true;
      }
    }
    log.debug("Leaving AgentDelegations.named(). No.");
    return false;
  }

  /**
   * Whether every child downstream name is in the parent list, compared
   * as parties rather than as raw strings.
   *
   * @param child - the child's downstream list
   * @param parent - the parent's downstream list
   * @returns true when child is a subset
   */
  private subsetParties(child: string[], parent: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.subsetParties().");
    for (let i = 0; i < child.length; i++) {
      const party = AgentDelegations.party(child[i]);
      if (!party || !this.named(parent, party)) {
        log.debug("Leaving AgentDelegations.subsetParties(). No.");
        return false;
      }
    }
    log.debug("Leaving AgentDelegations.subsetParties().");
    return true;
  }

  /**
   * One allow-list. Omitted on a child copies the parent. Omitted on a
   * root allows nothing. A provided list that is not a subset widens.
   *
   * @param form - the grant body
   * @param key - scopes, audiences, resources, operations, or delegates
   * @param allowed - the parent list, or null on a root
   * @param asParties - compare delegates by identity
   * @returns the list to store, or a refusal
   */
  private takeList(form: Json, key: string, allowed: string[] | null,
      asParties: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.takeList(). " + key);
    const present = Object.prototype.hasOwnProperty.call(form, key) &&
      form[key] !== undefined && form[key] !== null;
    let value: string[];
    if (!present) {
      value = allowed ? allowed.slice() : [];
    } else {
      const read = AgentDelegations.strings(form[key]);
      if (read.ok !== true) {
        const refused = this.refuse(WIDEN_CODE, REJECTED);
        log.debug("Leaving AgentDelegations.takeList(). Shape.");
        return refused;
      }
      value = read.value;
      if (asParties) {
        for (let i = 0; i < value.length; i++) {
          if (!AgentDelegations.party(value[i])) {
            const refused = this.refuse(WIDEN_CODE, REJECTED);
            log.debug("Leaving AgentDelegations.takeList(). Party.");
            return refused;
          }
        }
      }
      if (allowed && asParties && !this.subsetParties(value, allowed)) {
        const refused = this.refuse(WIDEN_CODE, WIDEN);
        log.debug("Leaving AgentDelegations.takeList(). Wider names.");
        return refused;
      }
      if (allowed && !asParties &&
          !AgentDelegations.subset(value, allowed)) {
        const refused = this.refuse(WIDEN_CODE, WIDEN);
        log.debug("Leaving AgentDelegations.takeList(). Wider.");
        return refused;
      }
    }
    log.debug("Leaving AgentDelegations.takeList().");
    return { ok: true, value: value };
  }

  /**
   * Whether the new delegate's agent is already on the chain, including
   * the new delegator. A delegate who is not an agent cannot close an
   * agent cycle.
   *
   * @param parent - the parent row, or null
   * @param delegator - the new delegator
   * @param delegate - the new delegate
   * @returns true when the grant would repeat an agent
   */
  private repeats(parent: Row | null, delegator: Party,
      delegate: Party): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.repeats().");
    if (delegate.kind !== 'agent') {
      log.debug("Leaving AgentDelegations.repeats(). Not an agent.");
      return false;
    }
    const seen = new Set<string>();
    if (delegator.kind === 'agent') {
      seen.add(delegator.identity);
    }
    const guard = new Set<string>();
    let id = parent ? parent.id : '';
    while (id) {
      if (guard.has(id)) {
        log.debug("Leaving AgentDelegations.repeats(). Loop.");
        return true;
      }
      guard.add(id);
      const row = this.readRow(id);
      if (!row) {
        break;
      }
      const from = AgentDelegations.party(row.delegator);
      const to = AgentDelegations.party(row.delegate);
      if (from && from.kind === 'agent') {
        seen.add(from.identity);
      }
      if (to && to.kind === 'agent') {
        seen.add(to.identity);
      }
      id = row.parent || '';
    }
    const yes = seen.has(delegate.identity);
    log.debug("Leaving AgentDelegations.repeats(). " + yes);
    return yes;
  }

  /**
   * Depth, the named delegate, the cycle, and the attenuated lists.
   * Depth is checked before the downstream name, and the name before
   * the cycle, and the cycle before a widen.
   *
   * @param form - the grant body
   * @param parent - the parent row, or null
   * @param delegator - the new delegator
   * @param delegate - the new delegate
   * @param expiry - the body's instant, or '' to copy the parent
   * @returns the constraints to store, or a refusal
   */
  private limitsOf(form: Json, parent: Row | null, delegator: Party,
      delegate: Party, expiry: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.limitsOf().");
    const depth = this.depthOf(form, parent);
    if (depth.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Depth.");
      return depth;
    }
    if (parent && !this.named(parent.delegates, delegate)) {
      const refused = this.refuse(NAMED_CODE, NAMED);
      log.debug("Leaving AgentDelegations.limitsOf(). Not named.");
      return refused;
    }
    if (this.repeats(parent, delegator, delegate)) {
      const refused = this.refuse(CYCLE_CODE, CYCLE);
      log.debug("Leaving AgentDelegations.limitsOf(). Cycle.");
      return refused;
    }
    const scopes = this.takeList(form, 'scopes',
      parent ? parent.scopes : null, false);
    if (scopes.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Scopes.");
      return scopes;
    }
    const audiences = this.takeList(form, 'audiences',
      parent ? parent.audiences : null, false);
    if (audiences.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Audiences.");
      return audiences;
    }
    const resources = this.takeList(form, 'resources',
      parent ? parent.resources : null, false);
    if (resources.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Resources.");
      return resources;
    }
    const operations = this.takeList(form, 'operations',
      parent ? parent.operations : null, false);
    if (operations.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Operations.");
      return operations;
    }
    const downstream = this.takeList(form, 'delegates',
      parent ? parent.delegates : null, true);
    if (downstream.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Downstream.");
      return downstream;
    }
    const approval = this.approvalOf(form, parent);
    if (approval.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Approval.");
      return approval;
    }
    const time = this.timeOf(form, parent, expiry);
    if (time.ok !== true) {
      log.debug("Leaving AgentDelegations.limitsOf(). Time.");
      return time;
    }
    log.debug("Leaving AgentDelegations.limitsOf().");
    return {
      ok: true,
      depth: depth.value,
      scopes: scopes.value,
      audiences: audiences.value,
      resources: resources.value,
      operations: operations.value,
      delegates: downstream.value,
      approval: approval.value,
      expiresAt: time.expiresAt,
      notBefore: time.notBefore
    };
  }

  /**
   * Depth includes this hop. Omitted on a non-agent root is 1. Omitted
   * on a child is 1 when the parent has a hop left. A child cannot
   * take more than the parent has remaining.
   *
   * @param form - the grant body
   * @param parent - the parent row, or null
   * @returns the depth, or a refusal
   */
  private depthOf(form: Json, parent: Row | null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.depthOf().");
    const raw = form.depth;
    const omitted = raw === undefined || raw === null || raw === '';
    if (omitted) {
      if (parent && parent.depth - 1 < 1) {
        const refused = this.refuse(DEPTH_CODE, DEPTH);
        log.debug("Leaving AgentDelegations.depthOf(). No room.");
        return refused;
      }
      log.debug("Leaving AgentDelegations.depthOf(). Default.");
      return { ok: true, value: 1 };
    }
    if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 1) {
      const refused = this.refuse(WIDEN_CODE, REJECTED);
      log.debug("Leaving AgentDelegations.depthOf(). Shape.");
      return refused;
    }
    if (parent && raw > parent.depth - 1) {
      const refused = this.refuse(DEPTH_CODE, DEPTH);
      log.debug("Leaving AgentDelegations.depthOf(). Deeper.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.depthOf().");
    return { ok: true, value: raw };
  }

  /**
   * Approval ranks none, then ciba, then webauthn. A child may be
   * stronger. A child may not be weaker. An unknown word is rejected.
   *
   * @param form - the grant body
   * @param parent - the parent row, or null
   * @returns the approval, or a refusal
   */
  private approvalOf(form: Json, parent: Row | null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.approvalOf().");
    const present = Object.prototype.hasOwnProperty.call(form, 'approval') &&
      form.approval !== undefined && form.approval !== null &&
      form.approval !== '';
    if (!present) {
      const value = parent ? parent.approval : 'none';
      log.debug("Leaving AgentDelegations.approvalOf(). Copied.");
      return { ok: true, value: value };
    }
    if (typeof form.approval !== 'string' ||
        RANKS[form.approval] === undefined) {
      const refused = this.refuse(WIDEN_CODE, REJECTED);
      log.debug("Leaving AgentDelegations.approvalOf(). Unknown.");
      return refused;
    }
    if (parent && RANKS[form.approval] < RANKS[parent.approval]) {
      const refused = this.refuse(WIDEN_CODE, WIDEN);
      log.debug("Leaving AgentDelegations.approvalOf(). Weaker.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.approvalOf().");
    return { ok: true, value: form.approval };
  }

  /**
   * Copies an omitted bound from the parent, then refuses a later
   * expiry or an earlier notBefore. A notBefore after the expiry is
   * rejected.
   *
   * @param form - the grant body
   * @param parent - the parent row, or null
   * @param expiry - the body's instant, or '' to copy
   * @returns the two instants, or a refusal
   */
  private timeOf(form: Json, parent: Row | null, expiry: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.timeOf().");
    let expiresAt = expiry;
    if (!expiresAt && parent) {
      expiresAt = parent.expiresAt;
    }
    if (!expiresAt || !ISO.test(expiresAt)) {
      const refused = this.refuse(NO_EXPIRY_CODE, NO_EXPIRY);
      log.debug("Leaving AgentDelegations.timeOf(). No expiry.");
      return refused;
    }
    if (AgentDelegations.past(expiresAt, Date.now())) {
      const refused = this.refuse(EXPIRED_CODE, EXPIRED);
      log.debug("Leaving AgentDelegations.timeOf(). Past.");
      return refused;
    }
    if (parent && Date.parse(expiresAt) > Date.parse(parent.expiresAt)) {
      const refused = this.refuse(WIDEN_CODE, WIDEN);
      log.debug("Leaving AgentDelegations.timeOf(). Later.");
      return refused;
    }
    let notBefore = '';
    const present = Object.prototype.hasOwnProperty.call(form,
      'notBefore') && form.notBefore !== undefined &&
      form.notBefore !== null && form.notBefore !== '';
    if (!present) {
      notBefore = parent && parent.notBefore ? parent.notBefore : '';
    } else if (typeof form.notBefore !== 'string' ||
        !ISO.test(form.notBefore) ||
        !Number.isFinite(Date.parse(form.notBefore))) {
      const refused = this.refuse(WIDEN_CODE, REJECTED);
      log.debug("Leaving AgentDelegations.timeOf(). Bad notBefore.");
      return refused;
    } else {
      notBefore = form.notBefore;
    }
    if (parent && parent.notBefore && notBefore &&
        Date.parse(notBefore) < Date.parse(parent.notBefore)) {
      const refused = this.refuse(WIDEN_CODE, WIDEN);
      log.debug("Leaving AgentDelegations.timeOf(). Earlier.");
      return refused;
    }
    if (notBefore && Date.parse(notBefore) > Date.parse(expiresAt)) {
      const refused = this.refuse(WIDEN_CODE, REJECTED);
      log.debug("Leaving AgentDelegations.timeOf(). Inverted.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.timeOf().");
    return { ok: true, expiresAt: expiresAt, notBefore: notBefore };
  }

  /**
   * heldScopes from the body. Absent means the delegator holds nothing.
   * It is not stored on the row.
   *
   * @param form - the grant body
   * @returns the list, or a refusal when the shape is wrong
   */
  private heldOf(form: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.heldOf().");
    if (!Object.prototype.hasOwnProperty.call(form, 'heldScopes') ||
        form.heldScopes === undefined || form.heldScopes === null) {
      log.debug("Leaving AgentDelegations.heldOf(). None.");
      return { ok: true, value: [] as string[] };
    }
    const read = AgentDelegations.strings(form.heldScopes);
    if (read.ok !== true) {
      const refused = this.refuse(WIDEN_CODE, REJECTED);
      log.debug("Leaving AgentDelegations.heldOf(). Shape.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.heldOf().");
    return { ok: true, value: read.value };
  }

  /**
   * @param scopes - the scopes about to be stored
   * @param held - the scopes the delegator holds
   * @returns true when a stored scope is not held
   */
  private missingScope(scopes: string[], held: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.missingScope().");
    for (let i = 0; i < scopes.length; i++) {
      if (held.indexOf(scopes[i]) < 0) {
        log.debug("Leaving AgentDelegations.missingScope(). Yes.");
        return true;
      }
    }
    log.debug("Leaving AgentDelegations.missingScope(). No.");
    return false;
  }

  /**
   * Frees the ordered pair when the previous row is dead. A live or
   * suspended row refuses the second grant.
   *
   * @param from - the delegator
   * @param to - the delegate
   * @returns a refusal, or null when the pair is free
   */
  private takePair(from: Party, to: Party): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.takePair().");
    this.ensure();
    const key = AgentDelegations.pairKey(from, to);
    const id = this.pairs.get(key);
    if (!id) {
      log.debug("Leaving AgentDelegations.takePair(). Free.");
      return null;
    }
    const row = this.readRow(id);
    if (!row) {
      this.pairs.delete(key);
      log.debug("Leaving AgentDelegations.takePair(). Stale.");
      return null;
    }
    if (this.occupies(row)) {
      const refused = this.refuse(DIRECTION_CODE, ALREADY);
      log.debug("Leaving AgentDelegations.takePair(). Held.");
      return refused;
    }
    this.forget(row);
    this.dropDelegate(row);
    this.dropDelegator(row);
    this.dropSponsor(row);
    this.unlink(row);
    this.removeRow(row.id);
    log.debug("Leaving AgentDelegations.takePair(). Replaced.");
    return null;
  }

  /**
   * Writes one active row. The chain confers no authority.
   *
   * @param who - the three parties
   * @param shaped - the constraints
   * @param parent - the parent row, or null
   * @returns the success
   */
  private save(who: Json, shaped: Json, parent: Row | null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.save().");
    this.seq += 1;
    const id = nodeCrypto.randomUUID();
    const row: Row = {
      id: id,
      dn: 'cn=' + id + ',ou=delegations',
      delegator: who.delegator.text,
      delegate: who.delegate.text,
      sponsor: who.sponsor.text,
      scopes: shaped.scopes,
      audiences: shaped.audiences,
      resources: shaped.resources,
      operations: shaped.operations,
      depth: shaped.depth,
      expiresAt: shaped.expiresAt,
      status: 'active',
      history: [],
      parent: parent ? parent.id : '',
      delegates: shaped.delegates,
      approval: shaped.approval,
      notBefore: shaped.notBefore || '',
      seq: this.seq
    };
    this.pushHistory(row, 'grant', '', 'active');
    this.makeRoom(id);
    this.writeRow(row);
    this.remember(row);
    this.indexDelegate(row);
    this.indexDelegator(row);
    this.indexSponsor(row);
    this.link(row);
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(row)
    };
    log.debug("Leaving AgentDelegations.save().");
    return out;
  }

  /**
   * Records one relationship. The body carries delegator, delegate,
   * sponsor, expiresAt, and heldScopes. Lists, depth, approval,
   * notBefore, parent, and delegates are optional.
   *
   * @param body - the grant
   * @returns the relationship, or a refusal
   */
  grant(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.grant().");
    const form = body && typeof body === 'object' ? body : {};
    const who = this.partiesOf(form);
    if (who.ok !== true) {
      log.debug("Leaving AgentDelegations.grant(). Parties.");
      return who;
    }
    const parentId = typeof form.parent === 'string' ?
      form.parent.trim() : '';
    const expiry = this.expiryOf(form, parentId !== '');
    if (expiry.ok !== true) {
      log.debug("Leaving AgentDelegations.grant(). Expiry.");
      return expiry;
    }
    if (who.delegator.kind === 'agent' &&
        who.delegator.identity === who.delegate.identity) {
      const refused = this.refuse(CYCLE_CODE, CYCLE);
      log.debug("Leaving AgentDelegations.grant(). A loop of one.");
      return refused;
    }
    const loaded = this.parentOf(parentId, who.delegator);
    if (loaded.ok !== true) {
      log.debug("Leaving AgentDelegations.grant(). Parent.");
      return loaded;
    }
    const shaped = this.limitsOf(form, loaded.parent, who.delegator,
      who.delegate, expiry.value);
    if (shaped.ok !== true) {
      log.debug("Leaving AgentDelegations.grant(). Limits.");
      return shaped;
    }
    const held = this.heldOf(form);
    if (held.ok !== true) {
      log.debug("Leaving AgentDelegations.grant(). Held shape.");
      return held;
    }
    if (this.missingScope(shaped.scopes, held.value)) {
      const refused = this.refuse(HELD_CODE, HELD);
      log.debug("Leaving AgentDelegations.grant(). A scope.");
      return refused;
    }
    const taken = this.takePair(who.delegator, who.delegate);
    if (taken) {
      log.debug("Leaving AgentDelegations.grant(). The pair.");
      return taken;
    }
    const saved = this.save(who, shaped, loaded.parent);
    log.debug("Leaving AgentDelegations.grant().");
    return saved;
  }

  /**
   * The row in this order only, including one that is not live. The
   * reverse is not a relationship.
   *
   * @param delegator - the delegator
   * @param delegate - the delegate
   * @returns the relationship, or a refusal
   */
  directHop(delegator: string, delegate: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.directHop().");
    const from = AgentDelegations.party(delegator);
    const to = AgentDelegations.party(delegate);
    if (!from || !to) {
      const refused = this.refuse(MISSING_CODE, PARTY);
      log.debug("Leaving AgentDelegations.directHop(). Party.");
      return refused;
    }
    this.ensure();
    const id = this.pairs.get(AgentDelegations.pairKey(from, to));
    if (!id) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.directHop(). None.");
      return refused;
    }
    const row = this.readRow(id);
    if (!row) {
      this.pairs.delete(AgentDelegations.pairKey(from, to));
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.directHop(). Stale.");
      return refused;
    }
    const storedFrom = AgentDelegations.party(row.delegator);
    const storedTo = AgentDelegations.party(row.delegate);
    if (!storedFrom || !storedTo ||
        storedFrom.identity !== from.identity ||
        storedTo.identity !== to.identity) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.directHop(). Swapped.");
      return refused;
    }
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(row)
    };
    log.debug("Leaving AgentDelegations.directHop().");
    return out;
  }

  /**
   * The live hop in this order. Expired and revoked are refused.
   * Suspended is not live. A suspended ancestor blocks the hop and
   * does not change the child's stored status.
   *
   * @param delegator - the delegator
   * @param delegate - the delegate
   * @returns the relationship, or a refusal
   */
  live(delegator: string, delegate: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.live().");
    const hop = this.directHop(delegator, delegate);
    if (hop.ok !== true) {
      log.debug("Leaving AgentDelegations.live(). No hop.");
      return hop;
    }
    const row = this.readRow(hop.relationship.id);
    if (!row) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.live(). Missing.");
      return refused;
    }
    if (row.status === 'revoked' ||
        AgentDelegations.past(row.expiresAt, Date.now())) {
      const refused = this.refuse(EXPIRED_CODE, EXPIRED);
      log.debug("Leaving AgentDelegations.live(). Dead.");
      return refused;
    }
    if (row.status !== 'active' || this.waiting(row)) {
      const refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
      log.debug("Leaving AgentDelegations.live(). Not live.");
      return refused;
    }
    const chain = this.chainLive(row);
    if (chain) {
      log.debug("Leaving AgentDelegations.live(). Chain.");
      return chain;
    }
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(row)
    };
    log.debug("Leaving AgentDelegations.live().");
    return out;
  }

  /**
   * The overlap of the relationship and the request. A dimension that
   * was not asked for is not returned. When none of the four is asked
   * for, the overlap is empty. heldScopes, when present, filters scopes
   * again. Expiry is not consulted: use() does that.
   *
   * @param relationship - a relationship, or a success that carries one
   * @param requested - scopes, audiences, resources, operations, heldScopes
   * @returns the overlap, or a refusal
   */
  intersect(relationship: Json, requested: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.intersect().");
    const rel = relationship && relationship.delegator ?
      relationship : (relationship && relationship.relationship);
    const req = requested && typeof requested === 'object' ? requested : {};
    if (!rel) {
      const refused = this.refuse(EMPTY_CODE, EMPTY);
      log.debug("Leaving AgentDelegations.intersect(). No row.");
      return refused;
    }
    const asked: string[] = [];
    for (let i = 0; i < DIMS.length; i++) {
      if (Object.prototype.hasOwnProperty.call(req, DIMS[i])) {
        asked.push(DIMS[i]);
      }
    }
    if (asked.length === 0) {
      const refused = this.refuse(EMPTY_CODE, EMPTY);
      log.debug("Leaving AgentDelegations.intersect(). Nothing asked.");
      return refused;
    }
    const out: Json = { ok: true, authority: false };
    for (let j = 0; j < asked.length; j++) {
      const key = asked[j];
      const hit = AgentDelegations.overlap(rel[key], req[key]);
      if (!hit || hit.length === 0) {
        const refused = this.refuse(EMPTY_CODE, EMPTY);
        log.debug("Leaving AgentDelegations.intersect(). Empty.");
        return refused;
      }
      out[key] = hit;
    }
    if (Object.prototype.hasOwnProperty.call(req, 'heldScopes')) {
      const held = AgentDelegations.overlap(out.scopes || [],
        req.heldScopes);
      if (!out.scopes || !held || held.length === 0) {
        const refused = this.refuse(EMPTY_CODE, EMPTY);
        log.debug("Leaving AgentDelegations.intersect(). Held.");
        return refused;
      }
      out.scopes = held;
    }
    log.debug("Leaving AgentDelegations.intersect().");
    return out;
  }

  /**
   * live(), then intersect() again. A scope removed from heldScopes
   * after the write is refused here and is not written back.
   *
   * @param delegator - the delegator
   * @param delegate - the delegate
   * @param requested - what this use asks for, and heldScopes
   * @returns the overlap, or a refusal
   */
  use(delegator: string, delegate: string, requested: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.use().");
    const hop = this.live(delegator, delegate);
    if (hop.ok !== true) {
      log.debug("Leaving AgentDelegations.use(). Not live.");
      return hop;
    }
    const hit = this.intersect(hop.relationship, requested || {});
    if (hit.ok !== true) {
      log.debug("Leaving AgentDelegations.use(). Empty.");
      return hit;
    }
    const out: Json = {
      ok: true,
      authority: false,
      relationship: hop.relationship
    };
    for (let i = 0; i < DIMS.length; i++) {
      if (hit[DIMS[i]]) {
        out[DIMS[i]] = hit[DIMS[i]];
      }
    }
    log.debug("Leaving AgentDelegations.use().");
    return out;
  }

  /**
   * Stores suspended on this row only. Descendants keep their status.
   * They stop being live because the parent is not.
   *
   * @param id - the relationship id
   * @returns the relationship, or a refusal
   */
  suspend(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.suspend().");
    const row = this.readRow(String(id || ''));
    if (!row) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.suspend(). Missing.");
      return refused;
    }
    if (row.status === 'revoked' ||
        AgentDelegations.past(row.expiresAt, Date.now())) {
      const refused = this.refuse(EXPIRED_CODE, EXPIRED);
      log.debug("Leaving AgentDelegations.suspend(). Dead.");
      return refused;
    }
    if (row.status === 'suspended') {
      const same = {
        ok: true,
        authority: false,
        relationship: this.view(row)
      };
      log.debug("Leaving AgentDelegations.suspend(). Already.");
      return same;
    }
    if (row.status !== 'active') {
      const refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
      log.debug("Leaving AgentDelegations.suspend(). Other.");
      return refused;
    }
    const next = this.clone(row);
    this.pushHistory(next, 'suspend', row.status, 'suspended');
    next.status = 'suspended';
    this.writeRow(next);
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(next)
    };
    log.debug("Leaving AgentDelegations.suspend().");
    return out;
  }

  /**
   * Stores active on a suspended relationship. A revoked or expired
   * row stays as it is. An agent id is not a relationship id: this
   * does not look for rows that name that agent.
   *
   * @param id - the relationship id
   * @returns the relationship, or a refusal
   */
  resume(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.resume().");
    const row = this.readRow(String(id || ''));
    if (!row) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.resume(). Missing.");
      return refused;
    }
    if (row.status === 'revoked' ||
        AgentDelegations.past(row.expiresAt, Date.now())) {
      const refused = this.refuse(EXPIRED_CODE, EXPIRED);
      log.debug("Leaving AgentDelegations.resume(). Dead.");
      return refused;
    }
    if (row.status === 'active') {
      const same = {
        ok: true,
        authority: false,
        relationship: this.view(row)
      };
      log.debug("Leaving AgentDelegations.resume(). Already.");
      return same;
    }
    if (row.status !== 'suspended') {
      const refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
      log.debug("Leaving AgentDelegations.resume(). Other.");
      return refused;
    }
    const next = this.clone(row);
    this.pushHistory(next, 'resume', row.status, 'active');
    next.status = 'active';
    this.writeRow(next);
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(next)
    };
    log.debug("Leaving AgentDelegations.resume().");
    return out;
  }

  /**
   * The id and every descendant, by the parent index. Each is stored
   * revoked. Status is not inferred later.
   *
   * @param id - the relationship id
   * @returns the ids, in walk order
   */
  private descendants(id: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.descendants().");
    this.ensure();
    const out: string[] = [];
    const stack: string[] = [id];
    const seen = new Set<string>();
    while (stack.length > 0) {
      const cur = stack.pop() as string;
      if (seen.has(cur)) {
        continue;
      }
      seen.add(cur);
      out.push(cur);
      const kids = this.children.get(cur);
      if (kids) {
        kids.forEach(function (kid: string): void {
          stack.push(kid);
        });
      }
    }
    log.debug("Leaving AgentDelegations.descendants().");
    return out;
  }

  /**
   * Stores revoked on this row and on every child. A missing id is
   * refused. Calling it again leaves the rows revoked.
   *
   * @param id - the relationship id
   * @returns the parent relationship, or a refusal
   */
  revoke(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.revoke().");
    const root = this.readRow(String(id || ''));
    if (!root) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.revoke(). Missing.");
      return refused;
    }
    const ids = this.descendants(root.id);
    let current: Row = root;
    for (let i = 0; i < ids.length; i++) {
      const row = this.readRow(ids[i]);
      if (!row) {
        continue;
      }
      if (row.status === 'revoked') {
        if (row.id === root.id) {
          current = row;
        }
        continue;
      }
      const next = this.clone(row);
      this.pushHistory(next, 'revoke', row.status, 'revoked');
      next.status = 'revoked';
      this.writeRow(next);
      if (next.id === root.id) {
        current = next;
      }
    }
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(current)
    };
    log.debug("Leaving AgentDelegations.revoke().");
    return out;
  }

  /**
   * One relationship by id, whatever its status. The store is read
   * again; a previous answer is not reused.
   *
   * @param id - the relationship id
   * @returns the relationship, or a refusal
   */
  read(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.read().");
    const row = this.readRow(String(id || ''));
    if (!row) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.read(). Missing.");
      return refused;
    }
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(row)
    };
    log.debug("Leaving AgentDelegations.read().");
    return out;
  }

  /**
   * Every row whose delegate is this party, in index order.
   *
   * Not a refusal when the text is not a party: a client id, a bare
   * username, and `urn:sts:client:` are not agents. Revoked, expired,
   * and client delegators stay in the list. The caller decides what
   * is live. `authority` is false. This method grants nothing.
   *
   * @param delegate - the delegate, as a urn or a DN
   * @returns `{ ok: true, authority: false, relationships }`
   */
  delegatorsOf(delegate: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.delegatorsOf().");
    this.ensure();
    const party = AgentDelegations.party(delegate);
    const relationships: Json[] = [];
    if (party) {
      const ids = this.byDelegate.get(party.identity) || [];
      for (let i = 0; i < ids.length; i++) {
        const row = this.readRow(ids[i]);
        if (!row) {
          continue;
        }
        const stored = AgentDelegations.party(row.delegate);
        if (!stored || stored.identity !== party.identity) {
          continue;
        }
        relationships.push(this.view(row));
      }
    }
    const out = {
      ok: true,
      authority: false,
      relationships: relationships
    };
    log.debug("Leaving AgentDelegations.delegatorsOf().");
    return out;
  }

  /**
   * Every row whose delegator is this party, in index order.
   *
   * Not a refusal when the text is not a party: a client id, a bare
   * username, and `urn:sts:client:` are not agents. Revoked, expired,
   * and client delegates stay in the list. The caller decides what
   * is live. `authority` is false. This method grants nothing.
   *
   * @param delegator - the delegator, as a urn or a DN
   * @returns `{ ok: true, authority: false, relationships }`
   */
  delegatesOf(delegator: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.delegatesOf().");
    this.ensure();
    const party = AgentDelegations.party(delegator);
    const relationships: Json[] = [];
    if (party) {
      const ids = this.byDelegator.get(party.identity) || [];
      for (let i = 0; i < ids.length; i++) {
        const row = this.readRow(ids[i]);
        if (!row) {
          continue;
        }
        const stored = AgentDelegations.party(row.delegator);
        if (!stored || stored.identity !== party.identity) {
          continue;
        }
        relationships.push(this.view(row));
      }
    }
    const out = {
      ok: true,
      authority: false,
      relationships: relationships
    };
    log.debug("Leaving AgentDelegations.delegatesOf().");
    return out;
  }

  /**
   * Every row whose sponsor is this principal, in index order.
   *
   * Not a refusal when the text is not a party. A row with no sponsor
   * is not here. Revoked and expired rows stay in the list. The
   * caller decides what is live. `authority` is false. This method
   * grants nothing.
   *
   * @param sponsor - the sponsor, as a distinguished name
   * @returns `{ ok: true, authority: false, relationships }`
   */
  sponsoredBy(sponsor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.sponsoredBy().");
    this.ensure();
    const party = AgentDelegations.party(sponsor);
    const relationships: Json[] = [];
    if (party) {
      const ids = this.bySponsor.get(party.identity) || [];
      for (let i = 0; i < ids.length; i++) {
        const row = this.readRow(ids[i]);
        if (!row) {
          continue;
        }
        const stored = AgentDelegations.party(row.sponsor);
        if (!stored || stored.identity !== party.identity) {
          continue;
        }
        relationships.push(this.view(row));
      }
    }
    const out = {
      ok: true,
      authority: false,
      relationships: relationships
    };
    log.debug("Leaving AgentDelegations.sponsoredBy().");
    return out;
  }

  /**
   * Every relationship the store holds.
   *
   * @returns the relationships
   */
  list(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.list().");
    const rows = this.readAll();
    const relationships: Json[] = [];
    for (let i = 0; i < rows.length; i++) {
      if (rows[i] && rows[i].id) {
        relationships.push(this.view(rows[i]));
      }
    }
    const out = {
      ok: true,
      authority: false,
      relationships: relationships
    };
    log.debug("Leaving AgentDelegations.list().");
    return out;
  }

  /**
   * The object classes and attributes of a delegation entry. The
   * directory reading page reads this table.
   */
  // The table is written in models/directory/agent_delegation.tsp.
  static readonly SCHEMA = ModelTables.schema('agentDelegation');
}

const slot = new InstanceSlot<AgentDelegations>(
  'common/agent_delegations',
  () => new AgentDelegations(AgentDelegations.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Delegation relationships (#3028). No route is registered.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  AgentDelegations: AgentDelegations,
  /**
   * Installs the instance the facades forward to.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: AgentDelegations): void =>
    slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default`, or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  grant: slot.forward('grant'),
  directHop: slot.forward('directHop'),
  live: slot.forward('live'),
  intersect: slot.forward('intersect'),
  use: slot.forward('use'),
  suspend: slot.forward('suspend'),
  resume: slot.forward('resume'),
  revoke: slot.forward('revoke'),
  read: slot.forward('read'),
  list: slot.forward('list'),
  delegatorsOf: slot.forward('delegatorsOf'),
  delegatesOf: slot.forward('delegatesOf'),
  sponsoredBy: slot.forward('sponsoredBy'),
  SCHEMA: AgentDelegations.SCHEMA
};
