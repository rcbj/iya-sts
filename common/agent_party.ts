// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_party.ts
//
// ---------------------------------------------------------------------------
// WHOM A REFERENCE OF AN AGENT'S NAMES (#3028): its owner, operators, deputy
// and sponsor, a delegation's delegator, sponsor and backup approver group, a
// platform registration's sponsor, an agent host's owners and operators.
//
// A DN is a place. Whoever has it next is somebody else, and one who is
// renamed is the same. So what is STORED is the entry and not the place: its
// `entryUUID` beside the name it had,
//
//   entryUUID=<uuid>+uid=alice,ou=users,dc=example,dc=com
//
// which is a DN still. What a register READS is the DN that entry has now
// (`now()`), so nothing above it changed. Where the entry is gone it reads
// the stored value, which says who it was and names nobody, now or later.
//
// NOTHING FOLLOWS A RENAME OR A DELETE, and so nothing has to: not at the
// door that made it, not in the process, not for the size of what somebody
// owns, and not in the instant between the two writes. Each index files the
// UUID (`keyOf()`), and a question by DN is asked as the UUID of who has the
// DN now (`keys()`).
//
// A name that nobody has is refused by the doors (`isSomebody()`): an agent
// is given its owner after their entry is there. One that reaches the store
// all the same is stored with no entry's UUID: somebody made there later is
// not who was meant.
//
// SOMEBODY HOMED IN ANOTHER CELL is read from their home (`cell_people.ts`).
// Where nobody asked, or home did not say, a reference reads as it is
// stored, and a write keeps it as it is.
//
// An agent is left as it is written. Its name is its own UUID.
//
// The directory binds and reads its three registers at its own boundary
// (`ldap/ldap_server.js`), and `agent_hosts.ts` its rows. A LEAF but for the
// directory, which it asks through `common/credentials.ts`, and
// `cell_people.ts`.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import cellPeople = require('./cell_people');

type Json = any;

/** An entry: where it is, and its `entryUUID`, any alias after it. */
interface Place {
  dn: string;
  uuids: string[];
}

interface PartyDeps {
  log: typeof helpers.log;
  /** The entry at a DN, null for none, undefined for no directory. */
  at(dn: string): Place | null | undefined;
  /** The entry that has a UUID, in the same way. */
  of(uuid: string): Place | null | undefined;
}

const REF = new RegExp('^entryUUID=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-' +
  '[0-9a-f]{4}-[0-9a-f]{12})\\+(.+)$', 'i');
const NOBODY = '00000000-0000-0000-0000-000000000000';
const AGENTS = /^[^,]*,\s*ou\s*=\s*agents\s*(,|$)/i;

/**
 * References to an entry, kept as the entry and read as where it is.
 */
class AgentParty {
  private readonly deps: PartyDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<PartyDeps>) {
    this.deps = Object.assign(AgentParty.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentParty.constructor().");
    this.deps.log.debug("Leaving AgentParty.constructor().");
  }

  /**
   * The directory, through the store the agent register reads it by.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): PartyDeps {
    helpers.log.debug("Entering AgentParty.defaultDeps().");
    const ask = function (method: string, value: string): Json {
      const got = require('./credentials').agentStore(method, [value]);
      // `false` is no directory at all.
      return got === false ? undefined : got;
    };
    helpers.log.debug("Leaving AgentParty.defaultDeps().");
    return { log: helpers.log,
      at: (dn) => ask('agentPartyAt', dn),
      of: (uuid) => ask('agentPartyOf', uuid) };
  }

  /**
   * One that leaves every name as it is written, for a register whose rows
   * name nobody a directory has.
   *
   * @returns the instance
   */
  static asWritten(): AgentParty {
    helpers.log.debug("Entering AgentParty.asWritten().");
    helpers.log.debug("Leaving AgentParty.asWritten().");
    return new AgentParty({ at: () => undefined, of: () => undefined });
  }

  /**
   * The two halves of a stored reference.
   *
   * @param value - what is stored
   * @returns the UUID and the DN it was written with, or null for a value
   *   that is no reference
   */
  static parse(value: unknown): { uuid: string, dn: string } | null {
    // On the path of every index read: no Entering/Leaving pair, which would
    // drown the log.
    const found = REF.exec(String(value == null ? '' : value).trim());
    return found ? { uuid: found[1].toLowerCase(), dn: found[2] } : null;
  }

  /**
   * A reference to one entry.
   *
   * @param dn - the DN it has, or had
   * @param uuid - its `entryUUID`; '' for nobody's
   * @returns the reference
   */
  static refOf(dn: string, uuid: string): string {
    helpers.log.debug("Entering AgentParty.refOf().");
    helpers.log.debug("Leaving AgentParty.refOf().");
    return 'entryUUID=' + (String(uuid || '').toLowerCase() || NOBODY) + '+' +
      String(dn).trim();
  }

  /**
   * What an index files a stored reference under.
   *
   * @param value - what is stored
   * @returns the key, or '' for a value that is no reference
   */
  static keyOf(value: unknown): string {
    // Hot path, as `parse()`.
    const found = AgentParty.parse(value);
    // Two names that nobody had are not one party.
    return !found ? '' : 'entryuuid=' + found.uuid +
      (found.uuid === NOBODY ? '+' + found.dn.toLowerCase()
        .replace(/\s*,\s*/g, ',') : '');
  }

  /**
   * Whether a stored value is a reference to an entry somebody had.
   *
   * @param value - what `bind()` answered
   * @returns false for a name, and for a reference that names nobody
   */
  isEntry(value: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentParty.isEntry().");
    const found = AgentParty.parse(value);
    log.debug("Leaving AgentParty.isEntry().");
    return !!found && found.uuid !== NOBODY;
  }

  // Whether a value is a DN of something that can be renamed.
  private static movable(value: string): boolean {
    // Hot path, as `parse()`.
    return value.indexOf('=') > 0 && value.indexOf(',') > 0 &&
      !AGENTS.test(value);
  }

  /**
   * What to store for a name.
   *
   * @param value - a DN, or a reference, which is left as it is
   * @param bound - what the row was read with (`read()`), so that a name read
   *   before a rename is stored as who it was
   * @returns the reference
   */
  bind(value: string, bound?: Record<string, string>): string {
    const { log } = this.deps;
    log.debug("Entering AgentParty.bind().");
    const text = String(value == null ? '' : value).trim();
    const kept = bound && Object.prototype.hasOwnProperty.call(bound,
      text.toLowerCase()) ? bound[text.toLowerCase()] : '';
    if (kept || AgentParty.parse(text) || !AgentParty.movable(text)) {
      log.debug("Leaving AgentParty.bind(). As it is.");
      return kept || value;
    }
    const place = this.deps.at(text);
    log.debug("Leaving AgentParty.bind(). " + !!place);
    return place === undefined ? value
      : AgentParty.refOf(place ? place.dn : text,
        place ? String(place.uuids[0] || '') : '');
  }

  /**
   * The DN a stored reference is at now.
   *
   * @param value - what is stored
   * @returns the DN, or a reference that names nobody
   */
  now(value: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentParty.now().");
    const found = AgentParty.parse(value);
    let out = value;
    if (found && found.uuid !== NOBODY) {
      const uuid = found.uuid;
      const dn = found.dn;
      // Where it was, first: that is one read, and almost always right. One
      // whose home did not say is shown as they are stored.
      const place = cellPeople.quietly(() => {
        const there = this.deps.at(dn);
        return there && there.uuids.indexOf(uuid) >= 0 ? there
          : this.deps.of(uuid);
      });
      out = place ? place.dn : value;
    } else if (!found && AgentParty.movable(String(value || '')) &&
               this.deps.at(value) !== undefined) {
      // Written round the directory: nobody can say who was meant.
      out = AgentParty.refOf(value, '');
    }
    log.debug("Leaving AgentParty.now().");
    return out;
  }

  /**
   * Whether a name is somebody's now. The doors ask it of a name a write
   * brings, and refuse one that is nobody's: it would be stored as nobody's
   * for good, and somebody homed in another cell, or whose entry is not
   * written yet, was meant. It throws where the directory cannot be read.
   *
   * @param value - a DN, or a reference
   * @returns false for a DN nobody has and an entry that is not there
   */
  isSomebody(value: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentParty.isSomebody().");
    const text = String(value == null ? '' : value).trim();
    const found = AgentParty.parse(text);
    let place: Place | null | undefined;
    if (found) {
      place = this.deps.of(found.uuid);
    } else if (AgentParty.movable(text)) {
      place = this.deps.at(text);
    }
    log.debug("Leaving AgentParty.isSomebody().");
    return place !== null;
  }

  /**
   * What to ask an index for.
   *
   * @param value - a DN in any spelling, or a reference
   * @returns the keys, none for a DN nobody has; and the value itself where
   *   it is not something that can be renamed
   */
  keys(value: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentParty.keys().");
    const own = AgentParty.keyOf(value);
    let out = [own || value];
    if (!own && AgentParty.movable(String(value || ''))) {
      const place = this.deps.at(value);
      out = place === undefined ? [value]
        : (place ? place.uuids : []).map((uuid) => 'entryuuid=' + uuid);
    }
    log.debug("Leaving AgentParty.keys(). " + out.length);
    return out;
  }
}

const shared = new AgentParty();

/**
 * Whom a reference of an agent's names (#3028).
 *
 * @namespace
 */
export = Object.assign(shared, { AgentParty: AgentParty });
