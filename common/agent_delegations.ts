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
// relationship is empty.
//
// WHAT THE DELEGATOR HOLDS IS READ FROM THIS SERVICE'S RECORDS, at the
// write and again at every use (`common/delegator_authority.ts`). A person
// or an application is asked; an agent holds what was delegated to it, so
// its answer is the root delegator's, less what each hop above left out.
// live() and liveById() answer a relationship narrowed to that, and refuse
// one that has scopes, audiences or resources and holds none of them. The
// stored row keeps what was granted: giving the role back gives it back.
// `heldScopes` in a grant's body may only take away from that answer. It is
// not stored.
//
// THE LIMITS ARE CHECKED AGAIN AT USE, against each parent as it is stored
// now. A row that reached the directory another way than grant() is held to
// the same rules. A chain is at most DEPTH_MAX hops.
//
// THE STORE is the constructor argument { list, write, read, delete }, and
// optionally find. A caller-supplied store is never replaced, and it is not
// capped. With no store, a call uses the directory hooks over
// ou=delegations when they are installed, and otherwise a Map per realm
// capped at 10000. Only an expired or revoked row of that Map is evicted,
// oldest first, and a new live row is never refused merely because dead
// rows filled the cap. A directory row is not evicted; `ldap.maxEntries`
// bounds the directory. Revoke replaces the entry.
//
// THIS MODULE KEEPS NO INDEX. The store answers find(), because only the
// store sees every write: several processes and every realm write rows, and
// an index kept here missed all but this process's own. A store with no
// find() is listed and filtered. A store that cannot be read is a refusal,
// never an empty register.
//
// TWO PROCESSES MAY GRANT ONE ORDERED PAIR AT ONCE, and both rows are then
// stored. Every process picks the same one, the lowest id among those that
// are active or suspended, and the other is not live. Revoking either
// revokes both, so the second does not take the first one's place. A
// revoke that races a suspend or a resume wins
// (`persistence/directory_merge.js`).
//
// delegatorsOf, delegatesOf and sponsoredBy are not filtered by status, and
// none of them is authority.
//
// Parties are syntactic. A person, a group, an application, an agent
// urn:uuid, or a DN whose immediate parent RDN is exactly ou=agents.
// ou=agentsmith and ou=secret-agents are not agents. A client id is not
// looked up. The directory store calls the delegation hooks. It does
// not resolve a party through the directory.
//
// WHAT FOLLOWS A CHANGE IS DONE HERE, for every row the change touched:
// one audit row, one signal, and on a revoke the end of each session opened
// on that row. Every door and every cascade writes through grant(),
// suspend(), resume() and revoke(), so a door that did this for itself did
// it for the row it was handed and not for the children a revoke ended.
// A row's history says who changed it and by which door.
//
// STS-AGENT-0072 through STS-AGENT-0081 are the relationship refusals, with
// STS-AGENT-0330 and STS-AGENT-0331.
// STS-AGENT-0071 is the presented-token scope refusal and is not used
// here.
// ---------------------------------------------------------------------------

import nodeCrypto = require('crypto');
import helpers = require('./helpers');
import realms = require('./realms');
import AgentDelegationIndex = require('./agent_delegation_index');
import RevokingWrites = require('./revoking_writes');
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
const UNREADABLE_CODE = 'STS-AGENT-0330';
const STANDING_CODE = 'STS-AGENT-0331';
const TARGET_CODE = 'STS-AGENT-0416';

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
const TARGET = 'That audience or resource is not one the delegator may use.';
const EMPTY = 'Those scopes, audiences, resources, and operations do ' +
  'not overlap the delegation.';
const UNREADABLE = 'The delegations could not be read.';
const STANDING = 'The delegator is not an enabled entry of this realm.';

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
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
  actor: string;
  through: string;
}

// Who changed a relationship, and by which door: `portal`, `management` or
// `lifecycle`. The doors say it; it is never a field of a request's body.
interface By {
  actor?: string;
  through?: string;
}

// The status changes this module makes, and what follows each. A resume
// has no signal type of its own.
const FOLLOWS: Record<string, { action: string, signal: string }> = {
  grant: { action: 'delegation.grant', signal: 'delegation-created' },
  suspend: { action: 'delegation.suspend', signal: 'delegation-suspended' },
  resume: { action: 'delegation.resume', signal: '' },
  revoke: { action: 'delegation.revoke', signal: 'delegation-revoked' }
};

const DOORS: Record<string, string> = {
  portal: 'User portal',
  management: 'Management API',
  lifecycle: 'Directory'
};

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
  // The rows filed under one value, as `AgentDelegationIndex.find()` takes
  // it. Left out, the store is listed and filtered.
  find?(by: string, value: string): Row[];
}

interface Lists {
  scopes: string[];
  operations: string[];
  audiences: string[];
  resources: string[];
}

interface Authority {
  holding(party: Party, scopes: string[], operations: string[],
    targets?: { audiences: string[]; resources: string[] }):
    Lists & { stands: boolean };
}

// What hears of a change, each required when it is first told.
interface Listeners {
  audit(event: Json): void;
  signal(event: Json): void;
  sessionsOf(agent: string): Json[];
  endSession(id: string): void;
}

interface Deps {
  log: Log;
  errorCodes: {
    mark(target: object, code: string): object;
    tag(code: string): string;
  };
  store: Store | null;
  authority: Authority;
  listeners: Listeners;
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
  private readonly index = new AgentDelegationIndex();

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
    this.index.put(row.id, row);
    this.log.debug("Leaving MemoryStore.write().");
  }

  /**
   * @param by - what to find by
   * @param value - the value filed under
   * @returns a clone of each row
   */
  find(by: string, value: string): Row[] {
    this.log.debug("Entering MemoryStore.find().");
    const out: Row[] = [];
    this.index.find(by, value).forEach((id) => {
      const row = this.read(id);
      if (row) {
        out.push(row);
      }
    });
    this.log.debug("Leaving MemoryStore.find().");
    return out;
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
    this.index.drop(id);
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
   * The directory store when the five hooks are installed, or null.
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
        typeof installed.findDelegationEntries === 'function' &&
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
        to: String(row.to || ''),
        actor: String(row.actor || ''),
        through: String(row.through || '')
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
    const out = this.rowsFrom(this.credentials.delegationStore(
      'listDelegationEntries', []));
    this.log.debug("Leaving DirectoryStore.list().");
    return out;
  }

  /**
   * The rows the directory filed under one value, in the current realm.
   *
   * @param by - what to find by
   * @param value - the value filed under
   * @returns a clone of each row
   */
  find(by: string, value: string): Row[] {
    this.log.debug("Entering DirectoryStore.find().");
    const out = this.rowsFrom(this.credentials.delegationStore(
      'findDelegationEntries', [by, value]));
    this.log.debug("Leaving DirectoryStore.find().");
    return out;
  }

  private rowsFrom(entries: Json): Row[] {
    this.log.debug("Entering DirectoryStore.rowsFrom().");
    const out: Row[] = [];
    const rows = Array.isArray(entries) ? entries : [];
    for (let i = 0; i < rows.length; i++) {
      const row = DirectoryStore.rowFrom(rows[i]);
      if (row) {
        out.push(JSON.parse(JSON.stringify(row)));
      }
    }
    this.log.debug("Leaving DirectoryStore.rowsFrom().");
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

  /**
   * The most hops one chain may have, and so the most rows a use reads.
   * `common/agents.ts` issues nothing on a longer one.
   */
  static readonly DEPTH_MAX = 64;

  private readonly deps: Deps;
  private readonly explicit: boolean;
  // For a process with no directory, which no running service is.
  private readonly memory = realms.keyed(
    () => new MemoryStore(this.deps.log));
  private seq = 0;

  /**
   * @param given - a store, `{ log, errorCodes, store }`, or the
   *   logger and the error codes, no store. Omitted, a call uses
   *   the directory hooks when they exist, and the capped Map
   *   otherwise.
   */
  constructor(given?: Deps | Store |
      Partial<Deps> | null) {
    helpers.log.debug("Entering AgentDelegations.constructor().");
    const base = AgentDelegations.defaultDeps();
    if (!given) {
      this.deps = {
        log: base.log,
        errorCodes: base.errorCodes,
        store: null,
        authority: base.authority,
        listeners: base.listeners
      };
      this.explicit = false;
    } else if (AgentDelegations.isStore(given)) {
      this.deps = {
        log: base.log,
        errorCodes: base.errorCodes,
        store: given,
        authority: base.authority,
        listeners: base.listeners
      };
      this.explicit = true;
    } else {
      const form = given as Partial<Deps>;
      const log = form.log || base.log;
      const store = form.store || null;
      this.deps = {
        log: log,
        errorCodes: form.errorCodes || base.errorCodes,
        store: store,
        authority: form.authority || base.authority,
        listeners: form.listeners || base.listeners
      };
      this.explicit = !!store;
    }
    helpers.log.debug("Leaving AgentDelegations.constructor().");
  }

  /**
   * Dependencies for the instance the slot builds. No store: a call
   * uses the directory hooks when they exist, and the capped Map
   * otherwise. Credentials are required only on that call.
   *
   * @returns the logger, the error codes, what reads a delegator's
   *   authority and what hears of a change, each required when first asked
   */
  static defaultDeps(): Deps {
    helpers.log.debug("Entering AgentDelegations.defaultDeps().");
    const authority: Authority = {
      holding: (party, scopes, operations, targets) =>
        require('./delegator_authority').holding(party, scopes, operations,
          targets)
    };
    const listeners: Listeners = {
      audit: (event) => {
        require('./audit').audit(event);
      },
      signal: (event) => {
        require('../ssf/agent_signals').emit(event);
      },
      sessionsOf: (agent) =>
        (require('./agent_sessions').forAgent(agent) || {}).sessions || [],
      endSession: (id) => {
        require('./agent_sessions').terminate(id);
      }
    };
    const deps = { log: helpers.log, errorCodes: errorCodes, store: null,
                   authority: authority, listeners: listeners };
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
   * keeps.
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
      log.debug("Leaving AgentDelegations.activeStore(). Directory.");
      return directory;
    }
    log.debug("Leaving AgentDelegations.activeStore(). Map.");
    return this.memory();
  }

  /**
   * A delegator or a delegate, as `AgentDelegationIndex.party()` reads it.
   *
   * @param value - the caller's text
   * @returns the party, or null
   */
  static party(value: unknown): Party | null {
    helpers.log.debug("Entering AgentDelegations.party().");
    helpers.log.debug("Leaving AgentDelegations.party().");
    return AgentDelegationIndex.party(value);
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
   * The rows filed under one value, whatever their status. A store that
   * cannot be read throws: an empty answer would read as "no delegation"
   * to a revoke, which would then revoke nothing.
   *
   * @param by - `delegator`, `delegate`, `sponsor`, `parent` or `pair`
   * @param value - what they are filed under
   * @returns the rows
   */
  private lookup(by: string, value: string): Row[] {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.lookup(). " + by);
    const store = this.activeStore();
    const rows = store.find ? store.find(by, value) :
      store.list().filter(function (row) {
        const keys: Record<string, string> =
          AgentDelegationIndex.keysOf(row || {});
        return keys[by] === value;
      });
    log.debug("Leaving AgentDelegations.lookup(). " + rows.length);
    return rows;
  }

  /**
   * The register could not be read.
   *
   * @param where - the method, for the log
   * @param e - what was thrown
   * @returns the refusal
   */
  private unreadable(where: string, e: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.unreadable().");
    log.debug("Caught in AgentDelegations." + where + "(): " +
      ((e && (e as Error).message) || e));
    log.debug("Leaving AgentDelegations.unreadable().");
    return this.refuse(UNREADABLE_CODE, UNREADABLE);
  }

  /**
   * @param row - the row to store
   */
  private writeRow(row: Row): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.writeRow().");
    this.activeStore().write(row);
    log.debug("Leaving AgentDelegations.writeRow().");
  }

  /**
   * @param id - the relationship id
   */
  private removeRow(id: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.removeRow().");
    this.activeStore().delete(id);
    log.debug("Leaving AgentDelegations.removeRow().");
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
        to: item.to,
        actor: item.actor || '',
        through: item.through || ''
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
   * @param by - who changed it, and by which door
   */
  private pushHistory(row: Row, act: string, from: string,
      to: string, by?: By): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.pushHistory().");
    if (!Array.isArray(row.history)) {
      row.history = [];
    }
    row.history.push({
      at: new Date().toISOString(),
      act: act,
      from: from,
      to: to,
      actor: String((by && by.actor) || ''),
      through: String((by && by.through) || '')
    });
    while (row.history.length > AgentDelegations.HISTORY_MAX) {
      row.history.shift();
    }
    log.debug("Leaving AgentDelegations.pushHistory().");
  }

  /**
   * What follows a stored change: the audit row, the signal and, on a
   * revoke, the end of every live session opened on this row.
   *
   * THE CHANGE IS ALREADY STORED, so a throw here undoes nothing. Each is
   * told on its own, so one that throws does not silence the others.
   *
   * @param act - grant, suspend, resume or revoke
   * @param row - the row as stored
   * @param by - who changed it, and by which door
   * @param root - the row the act named, when this one was ended with it
   */
  private follow(act: string, row: Row, by?: By, root?: string): void {
    const { log, listeners } = this.deps;
    log.debug("Entering AgentDelegations.follow(). " + act);
    const told = FOLLOWS[act];
    const last = row.history[row.history.length - 1];
    const tell = function (what: string, fn: () => void): void {
      try {
        fn();
      } catch (e) {
        log.warn('a delegation\'s ' + act + ' was stored, and its ' + what +
          ' failed: ' + ((e && (e as Error).message) || e));
      }
    };
    tell('audit row', function (): void {
      // An audit row keeps twelve members, in this order (`common/audit.js`),
      // so an empty one is left out, `target` says the id and the summary
      // the new status, and what identifies the change comes first.
      const all: Json = {
        delegator: row.delegator, delegate: row.delegate,
        sponsor: row.sponsor, from: last ? last.from : '',
        endedWith: root && root !== row.id ? root : '',
        parent: row.parent,
        limits: 'depth ' + row.depth + ', approval ' + row.approval +
          (row.notBefore ? ', from ' + row.notBefore : '') +
          ', until ' + row.expiresAt,
        scopes: row.scopes, audiences: row.audiences,
        resources: row.resources, operations: row.operations,
        delegates: row.delegates
      };
      const detail: Json = {};
      Object.keys(all).forEach(function (key: string): void {
        if (all[key] && all[key].length !== 0) {
          detail[key] = all[key];
        }
      });
      listeners.audit({
        action: told.action,
        actor: String((by && by.actor) || ''),
        outcome: 'success',
        protocol: DOORS[String((by && by.through) || '')] || 'Directory',
        channel: by && by.through && by.through !== 'lifecycle' ?
          'https' : 'internal',
        target: row.id,
        summary: row.delegator + ' to ' + row.delegate + ': ' + row.status,
        detail: detail
      });
    });
    if (told.signal) {
      tell('signal', function (): void {
        listeners.signal({ type: told.signal, subject: row.id,
          realm: String(realms.currentId() || '') });
      });
    }
    if (act === 'revoke') {
      tell('sessions', function (): void {
        listeners.sessionsOf(row.delegate).forEach(function (one): void {
          if (one && one.live === true && one.delegationId === row.id) {
            listeners.endSession(String(one.id));
          }
        });
      });
    }
    log.debug("Leaving AgentDelegations.follow().");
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
   * @param store - the Map
   * @returns the victim, or null when every row is still live
   */
  private oldestDead(store: MemoryStore): Row | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.oldestDead().");
    const rows = store.list();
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
    while (store.size() >= AgentDelegations.CAP) {
      const victim = this.oldestDead(store);
      if (!victim || seen.has(victim.id)) {
        break;
      }
      seen.add(victim.id);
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
    const lived = this.effective(row);
    if (lived.ok !== true) {
      log.debug("Leaving AgentDelegations.parentOf(). Not live.");
      return lived;
    }
    const prior = AgentDelegations.party(row.delegate);
    if (!prior || prior.identity !== delegator.identity) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.parentOf(). Not the delegate.");
      return refused;
    }
    log.debug("Leaving AgentDelegations.parentOf().");
    return { ok: true, parent: row, held: lived };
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
   * Why a row on its own cannot be used now, or null. The stored row is
   * read here, so a missing or unreadable expiry refuses it as well.
   *
   * @param row - the row, or an ancestor of it
   * @returns a refusal, or null
   */
  private standing(row: Row): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.standing().");
    let refused: Json | null = null;
    if (row.status === 'revoked' ||
        AgentDelegations.past(row.expiresAt, Date.now())) {
      refused = this.refuse(EXPIRED_CODE, EXPIRED);
    } else if (!ISO.test(row.expiresAt || '') ||
        !Number.isFinite(Date.parse(row.expiresAt))) {
      refused = this.refuse(NO_EXPIRY_CODE, NO_EXPIRY);
    } else if (row.status !== 'active' || this.waiting(row) ||
        !this.holdsPair(row)) {
      refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
    }
    log.debug("Leaving AgentDelegations.standing(). " + !refused);
    return refused;
  }

  /**
   * The one row of an ordered pair every process agrees on: the lowest id
   * of those that are active or suspended, and otherwise the lowest id.
   *
   * @param rows - the rows of one pair
   * @returns the row, or null when there is none
   */
  private holderOf(rows: Row[]): Row | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.holderOf().");
    const live = rows.filter((row) => this.occupies(row));
    const from = live.length ? live : rows;
    let best: Row | null = null;
    from.forEach(function (row) {
      if (!best || row.id < best.id) {
        best = row;
      }
    });
    log.debug("Leaving AgentDelegations.holderOf().");
    return best;
  }

  /**
   * @param row - a row that is active
   * @returns whether it is the row its pair is decided by
   */
  private holdsPair(row: Row): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.holdsPair().");
    const pair = AgentDelegationIndex.keysOf(row).pair;
    const holder = pair ? this.holderOf(this.lookup('pair', pair)) : null;
    log.debug("Leaving AgentDelegations.holdsPair().");
    return !!holder && holder.id === row.id;
  }

  /**
   * Whether a stored child is still inside its parent: the rules
   * limitsOf() applies to a grant, asked of two stored rows.
   *
   * @param child - the child row
   * @param parent - the parent row
   * @returns a refusal, or null
   */
  private outside(child: Row, parent: Row): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.outside().");
    const from = AgentDelegations.party(child.delegator);
    const to = AgentDelegations.party(child.delegate);
    const above = AgentDelegations.party(parent.delegate);
    let refused: Json | null = null;
    if (!from || !to || !above || above.identity !== from.identity) {
      refused = this.refuse(DIRECTION_CODE, DIRECTION);
    } else if (child.depth < 1 || child.depth > parent.depth - 1) {
      refused = this.refuse(DEPTH_CODE, DEPTH);
    } else if (!this.named(parent.delegates, to)) {
      refused = this.refuse(NAMED_CODE, NAMED);
    } else if (!AgentDelegations.subset(child.scopes, parent.scopes) ||
        !AgentDelegations.subset(child.audiences, parent.audiences) ||
        !AgentDelegations.subset(child.resources, parent.resources) ||
        !AgentDelegations.subset(child.operations, parent.operations) ||
        !this.subsetParties(child.delegates, parent.delegates) ||
        !(RANKS[child.approval] >= RANKS[parent.approval]) ||
        Date.parse(child.expiresAt) > Date.parse(parent.expiresAt) ||
        (parent.notBefore && !(Date.parse(child.notBefore) >=
          Date.parse(parent.notBefore)))) {
      refused = this.refuse(WIDEN_CODE, WIDEN);
    }
    log.debug("Leaving AgentDelegations.outside(). " + !!refused);
    return refused;
  }

  /**
   * What this row passes on now, or why it passes on nothing.
   *
   * The row and every ancestor are read and must be live, each inside its
   * parent, with no agent twice. The root's delegator is then asked what it
   * holds, and every other delegator that is not an agent must still stand.
   * A chain reads one row a hop and lists nothing.
   *
   * @param row - the stored row
   * @returns what is left of the four lists, or a refusal
   */
  private effective(row: Row): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.effective().");
    const agents = new Set<string>();
    let current: Row = row;
    let hops = 1;
    let refused = this.standing(row);
    const last = AgentDelegations.party(row.delegate);
    if (last && last.kind === 'agent') {
      agents.add(last.identity);
    }
    let from: Party | null = null;
    while (!refused) {
      from = AgentDelegations.party(current.delegator);
      if (from && from.kind === 'agent') {
        if (agents.has(from.identity)) {
          refused = this.refuse(CYCLE_CODE, CYCLE);
          break;
        }
        agents.add(from.identity);
      }
      if (!current.parent) {
        break;
      }
      hops += 1;
      const parent = this.readRow(current.parent);
      if (hops > AgentDelegations.DEPTH_MAX) {
        refused = this.refuse(DEPTH_CODE, DEPTH);
      } else if (!parent) {
        refused = this.refuse(DIRECTION_CODE, DIRECTION);
      } else {
        refused = this.standing(parent) || this.outside(current, parent) ||
          this.stood(from);
        current = parent;
      }
    }
    if (!refused && (!from || from.kind === 'agent')) {
      // An agent has no authority of its own to start a chain with.
      refused = this.refuse(DIRECTION_CODE, DIRECTION);
    }
    if (refused) {
      log.debug("Leaving AgentDelegations.effective(). Refused.");
      return refused;
    }
    const out = this.holding(from as Party, row);
    log.debug("Leaving AgentDelegations.effective(). " + out.ok);
    return out;
  }

  /**
   * Whether a delegator in the middle of a chain still stands. An agent is
   * its register's business, which every issuance asks.
   *
   * @param party - the delegator
   * @returns a refusal, or null
   */
  private stood(party: Party | null): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.stood().");
    let refused: Json | null = null;
    if (party && party.kind !== 'agent' &&
        this.deps.authority.holding(party, [], []).stands !== true) {
      refused = this.refuse(STANDING_CODE, STANDING);
    }
    log.debug("Leaving AgentDelegations.stood(). " + !refused);
    return refused;
  }

  /**
   * What a delegator that is not an agent holds of these. Scopes, audiences
   * or resources that were named, and of which none is held, are a refusal:
   * an empty list says nothing was limited, not that nothing is left.
   *
   * @param party - the delegator
   * @param lists - the scopes, operations, audiences and resources
   * @returns what is held of each, or a refusal
   */
  private holding(party: Party, lists: Lists): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.holding().");
    const { scopes, operations } = lists;
    const audiences = lists.audiences || [];
    const resources = lists.resources || [];
    const held = this.deps.authority.holding(party, scopes, operations,
      { audiences: audiences, resources: resources });
    let out: Json;
    if (!held || held.stands !== true) {
      out = this.refuse(STANDING_CODE, STANDING);
    } else {
      const mine = AgentDelegations.overlap(scopes, held.scopes) || [];
      const reached = AgentDelegations.overlap(audiences,
        held.audiences) || [];
      const used = AgentDelegations.overlap(resources,
        held.resources) || [];
      if (scopes.length > 0 && mine.length === 0) {
        out = this.refuse(HELD_CODE, HELD);
      } else if ((audiences.length > 0 && reached.length === 0) ||
          (resources.length > 0 && used.length === 0)) {
        out = this.refuse(TARGET_CODE, TARGET);
      } else {
        out = { ok: true, scopes: mine,
          operations: AgentDelegations.overlap(operations,
            held.operations) || [],
          audiences: reached, resources: used };
      }
    }
    log.debug("Leaving AgentDelegations.holding(). " + out.ok);
    return out;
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
    if (raw > AgentDelegations.DEPTH_MAX ||
        (parent && raw > parent.depth - 1)) {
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
   * What the delegator may pass on of these, at a grant: this service's
   * answer, and `heldScopes` in the body may only take away from it.
   *
   * @param form - the grant body
   * @param delegator - the delegator
   * @param loaded - parentOf()'s answer: what an agent was given
   * @param shaped - the four lists about to be stored
   * @returns a refusal, or null when all of them are held
   */
  private notHeld(form: Json, delegator: Party, loaded: Json,
      shaped: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.notHeld().");
    let named: string[] | null = null;
    if (form.heldScopes !== undefined && form.heldScopes !== null) {
      const read = AgentDelegations.strings(form.heldScopes);
      if (read.ok !== true) {
        log.debug("Leaving AgentDelegations.notHeld(). Shape.");
        return this.refuse(WIDEN_CODE, REJECTED);
      }
      named = read.value;
    }
    // Under a parent the chain answers, and a delegator that is not an
    // agent must itself still stand.
    const held = loaded.parent ? (this.stood(delegator) || loaded.held) :
      this.holding(delegator, shaped);
    if (held.ok !== true) {
      log.debug("Leaving AgentDelegations.notHeld(). Nothing.");
      return held;
    }
    if (!AgentDelegations.subset(shaped.scopes, held.scopes) ||
        !AgentDelegations.subset(shaped.operations, held.operations) ||
        (named && !AgentDelegations.subset(shaped.scopes, named))) {
      log.debug("Leaving AgentDelegations.notHeld(). One is not.");
      return this.refuse(HELD_CODE, HELD);
    }
    if (!AgentDelegations.subset(shaped.audiences, held.audiences) ||
        !AgentDelegations.subset(shaped.resources, held.resources)) {
      log.debug("Leaving AgentDelegations.notHeld(). A target.");
      return this.refuse(TARGET_CODE, TARGET);
    }
    log.debug("Leaving AgentDelegations.notHeld().");
    return null;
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
    const rows = this.lookup('pair', AgentDelegationIndex.pairKey(from, to));
    if (rows.some((row) => this.occupies(row))) {
      const refused = this.refuse(DIRECTION_CODE, ALREADY);
      log.debug("Leaving AgentDelegations.takePair(). Held.");
      return refused;
    }
    rows.forEach((row) => this.removeRow(row.id));
    log.debug("Leaving AgentDelegations.takePair(). Replaced.");
    return null;
  }

  /**
   * Writes one active row. The chain confers no authority.
   *
   * @param who - the three parties
   * @param shaped - the constraints
   * @param parent - the parent row, or null
   * @param by - who granted it, and by which door
   * @returns the success
   */
  private save(who: Json, shaped: Json, parent: Row | null,
      by?: By): Json {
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
    this.pushHistory(row, 'grant', '', 'active', by);
    this.makeRoom(id);
    this.writeRow(row);
    this.follow('grant', row, by);
    this.counted('delegationsRecorded', row);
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
   * sponsor and expiresAt. Lists, depth, approval, notBefore, parent,
   * delegates and heldScopes are optional.
   *
   * @param body - the grant
   * @param by - who grants it, and by which door
   * @returns the relationship, or a refusal
   */
  grant(body: Json, by?: By): Json {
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
    let loaded: Json = null;
    let shaped: Json = null;
    let taken: Json | null = null;
    try {
      loaded = this.parentOf(parentId, who.delegator);
      if (loaded.ok !== true) {
        log.debug("Leaving AgentDelegations.grant(). Parent.");
        return loaded;
      }
      shaped = this.limitsOf(form, loaded.parent, who.delegator,
        who.delegate, expiry.value);
      if (shaped.ok !== true) {
        log.debug("Leaving AgentDelegations.grant(). Limits.");
        return shaped;
      }
      const missing = this.notHeld(form, who.delegator, loaded, shaped);
      if (missing) {
        log.debug("Leaving AgentDelegations.grant(). Not held.");
        return missing;
      }
      taken = this.takePair(who.delegator, who.delegate);
    } catch (e) {
      // Without the register there is no telling whether this pair, or
      // its parent, may be granted. Nothing has been stored.
      const refused = this.unreadable('grant', e);
      log.debug("Leaving AgentDelegations.grant(). Unreadable.");
      return refused;
    }
    if (taken) {
      log.debug("Leaving AgentDelegations.grant(). The pair.");
      return taken;
    }
    const saved = this.save(who, shaped, loaded.parent, by);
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
    let row: Row | null = null;
    try {
      row = this.holderOf(this.lookup('pair',
        AgentDelegationIndex.pairKey(from, to)));
    } catch (e) {
      const refused = this.unreadable('directHop', e);
      log.debug("Leaving AgentDelegations.directHop(). Unreadable.");
      return refused;
    }
    if (!row) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.directHop(). None.");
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
   * The live hop in this order, narrowed to what the delegator holds now.
   * Expired and revoked are refused. Suspended is not live. A suspended
   * ancestor blocks the hop and does not change the child's stored status.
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
    const out = this.liveById(hop.relationship.id);
    log.debug("Leaving AgentDelegations.live().");
    return out;
  }

  /**
   * live(), for a caller that already knows which relationship it means.
   * read() answers what is stored; this answers what may be used.
   *
   * @param id - the relationship id
   * @returns the relationship narrowed to what is held, or a refusal
   */
  liveById(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.liveById().");
    let out: Json;
    try {
      const row = this.readRow(String(id || ''));
      const held = row ? this.effective(row) :
        this.refuse(DIRECTION_CODE, DIRECTION);
      out = held;
      if (row && held.ok === true) {
        const relationship = this.view(row);
        relationship.scopes = held.scopes;
        relationship.operations = held.operations;
        relationship.audiences = held.audiences;
        relationship.resources = held.resources;
        out = { ok: true, authority: false, relationship: relationship };
      }
    } catch (e) {
      out = this.unreadable('liveById', e);
    }
    log.debug("Leaving AgentDelegations.liveById(). " + out.ok);
    return out;
  }

  /**
   * The overlap of the relationship and the request. A dimension that
   * was not asked for is not returned. When none of the four is asked
   * for, the overlap is empty. heldScopes, when present, only takes scopes
   * away. Neither expiry nor what the delegator holds is consulted: live()
   * answered both in the relationship it returned.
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
   * live(), then intersect(). A scope the delegator lost after the write
   * is not in the overlap, and the stored row is not changed.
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
   * Which door made the suspension a row is under.
   *
   * @param row - a stored row, or the relationship a read answered
   * @returns `portal`, `management`, `lifecycle`, or '' when the row is
   *   not suspended or does not say
   */
  suspendedThrough(row: { status: string, history?: History[] }): string {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.suspendedThrough().");
    const history = (row && row.history) || [];
    const last = history[history.length - 1];
    const door = row && row.status === 'suspended' && last &&
      last.act === 'suspend' ? String(last.through || '') : '';
    log.debug("Leaving AgentDelegations.suspendedThrough(). " + door);
    return door;
  }

  /**
   * Stores suspended on this row only. Descendants keep their status.
   * They stop being live because the parent is not.
   *
   * @param id - the relationship id
   * @param by - who changes it, and by which door
   * @returns the relationship, or a refusal
   */
  suspend(id: string, by?: By): Json {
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
    // An administrator who suspends what the person had suspended takes it
    // over: the portal resumes only a suspension the portal made.
    const takesOver = !!by && by.through === 'management' &&
      this.suspendedThrough(row) !== 'management';
    if (row.status === 'suspended' && !takesOver) {
      const same = {
        ok: true,
        authority: false,
        relationship: this.view(row)
      };
      log.debug("Leaving AgentDelegations.suspend(). Already.");
      return same;
    }
    if (row.status !== 'active' && row.status !== 'suspended') {
      const refused = this.refuse(DIRECTION_CODE, NOT_LIVE);
      log.debug("Leaving AgentDelegations.suspend(). Other.");
      return refused;
    }
    const next = this.clone(row);
    this.pushHistory(next, 'suspend', row.status, 'suspended', by);
    next.status = 'suspended';
    this.writeRow(next);
    RevokingWrites.note('a delegation suspended');
    this.follow('suspend', next, by);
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
   * @param by - who changes it, and by which door
   * @returns the relationship, or a refusal
   */
  resume(id: string, by?: By): Json {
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
    this.pushHistory(next, 'resume', row.status, 'active', by);
    next.status = 'active';
    this.writeRow(next);
    this.follow('resume', next, by);
    const out = {
      ok: true,
      authority: false,
      relationship: this.view(next)
    };
    log.debug("Leaving AgentDelegations.resume().");
    return out;
  }

  /**
   * What a revoke of this row ends: the row, every descendant, and any
   * second row two processes stored for one of their ordered pairs.
   *
   * @param root - the row being revoked
   * @returns the rows, the root first
   */
  private endedWith(root: Row): Row[] {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.endedWith().");
    const out: Row[] = [];
    const seen = new Set<string>();
    const stack: Row[] = [root];
    while (stack.length > 0) {
      const row = stack.pop() as Row;
      if (seen.has(row.id)) {
        continue;
      }
      seen.add(row.id);
      out.push(row);
      const pair = AgentDelegationIndex.keysOf(row).pair;
      this.lookup('parent', row.id)
        .concat(pair ? this.lookup('pair', pair) : [])
        .forEach(function (other) {
          stack.push(other);
        });
    }
    log.debug("Leaving AgentDelegations.endedWith(). " + out.length);
    return out;
  }

  /**
   * Tells the statistics of a relationship made or ended (#3028).
   *
   * @param counter - which count
   * @param row - the relationship
   * @param once - its id, where two processes may both have ended it
   */
  private counted(counter: string, row: Row, once?: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.counted(). " + counter);
    require('./agent_metrics').record(counter,
      [row.delegator, row.delegate], once);
    log.debug("Leaving AgentDelegations.counted().");
  }

  /**
   * Stores revoked on this row and on every descendant. A missing id is
   * refused, and a register that cannot be read throws before anything is
   * stored. Calling it again leaves the rows revoked.
   *
   * @param id - the relationship id
   * @param by - who changes it, and by which door
   * @returns the parent relationship, or a refusal
   */
  revoke(id: string, by?: By): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.revoke().");
    const root = this.readRow(String(id || ''));
    if (!root) {
      const refused = this.refuse(DIRECTION_CODE, DIRECTION);
      log.debug("Leaving AgentDelegations.revoke(). Missing.");
      return refused;
    }
    let current: Row = root;
    try {
      // The root first: once it is stored revoked no descendant is live,
      // whatever happens to the rest of this walk.
      this.endedWith(root).forEach((row) => {
        if (row.status === 'revoked') {
          return;
        }
        const next = this.clone(row);
        this.pushHistory(next, 'revoke', row.status, 'revoked', by);
        next.status = 'revoked';
        this.writeRow(next);
        this.follow('revoke', next, by, root.id);
        this.counted('delegationsRevoked', next, next.id);
        if (next.id === root.id) {
          current = next;
        }
      });
    } finally {
      // Whatever this ended, a token request elsewhere waits for it.
      RevokingWrites.note('a delegation revoked');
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
   * The rows granted under this one, whatever their status: what its
   * delegate passed on. One hop; the caller asks again for the next.
   *
   * @param id - the relationship id
   * @returns the relationships, or a refusal when the register cannot be
   *   read
   */
  childrenOf(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.childrenOf().");
    let out: Json;
    try {
      out = { ok: true, authority: false,
              relationships: this.lookup('parent', String(id || ''))
                .map((row) => this.view(row)) };
    } catch (e) {
      out = this.unreadable('childrenOf', e);
    }
    log.debug("Leaving AgentDelegations.childrenOf().");
    return out;
  }

  /**
   * Every row naming this party on one side.
   *
   * @param by - `delegator`, `delegate` or `sponsor`
   * @param name - the party, as a urn or a DN
   * @returns the relationships, or a refusal when the register cannot be
   *   read
   */
  private sideOf(by: string, name: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegations.sideOf(). " + by);
    const party = AgentDelegations.party(name);
    let out: Json;
    try {
      const rows = party ? this.lookup(by, party.identity) : [];
      out = { ok: true, authority: false,
              relationships: rows.map((row) => this.view(row)) };
    } catch (e) {
      out = this.unreadable('sideOf', e);
    }
    log.debug("Leaving AgentDelegations.sideOf().");
    return out;
  }

  /**
   * Every row whose delegate is this party, in the order they were filed.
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
    const out = this.sideOf('delegate', delegate);
    log.debug("Leaving AgentDelegations.delegatorsOf().");
    return out;
  }

  /**
   * Every row whose delegator is this party, in the order they were filed.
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
    const out = this.sideOf('delegator', delegator);
    log.debug("Leaving AgentDelegations.delegatesOf().");
    return out;
  }

  /**
   * Every row whose sponsor is this principal, in the order they were filed.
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
    const out = this.sideOf('sponsor', sponsor);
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
    let rows: Row[] = [];
    try {
      rows = this.activeStore().list();
    } catch (e) {
      const refused = this.unreadable('list', e);
      log.debug("Leaving AgentDelegations.list(). Unreadable.");
      return refused;
    }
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
  liveById: slot.forward('liveById'),
  intersect: slot.forward('intersect'),
  use: slot.forward('use'),
  suspend: slot.forward('suspend'),
  resume: slot.forward('resume'),
  revoke: slot.forward('revoke'),
  read: slot.forward('read'),
  list: slot.forward('list'),
  suspendedThrough: slot.forward('suspendedThrough'),
  childrenOf: slot.forward('childrenOf'),
  delegatorsOf: slot.forward('delegatorsOf'),
  delegatesOf: slot.forward('delegatesOf'),
  sponsoredBy: slot.forward('sponsoredBy'),
  SCHEMA: AgentDelegations.SCHEMA
};
