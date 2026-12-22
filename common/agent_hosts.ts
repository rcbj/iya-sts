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
// change configuration and may not change the owners or the
// operators. A body whose owners are only the caller is refused, so
// an update cannot collapse the list onto the caller. The last owner
// cannot be removed. This module does not decide a security-
// administrator policy, and it registers no route. The portal and
// the metrics page are a later wiring.
//
// A SESSION IS NOT A STRING. openSession reads an evidence object the
// server built after a mechanism this service already accepted,
// including the device authorization grant. authenticated must be
// the boolean true. A session id is read from that object only then.
// A string on its own opens nothing, and a session id sitting on the
// object while authenticated is not true is refused and not counted.
// Authenticating the host registers no agent and issues no token.
//
// THE CLIENT ID IS AN INDEX. hostForClient returns the host id only
// when exactly one host stores that exact client id. None, or two,
// is ''. An empty client id is ''. create, update and delete keep
// the index. The lookup does not walk the hosts, does not open a
// session and does not resolve the client id under ou=agents.
//
// COUNTERS LIVE ON THE HOST RECORD. live is the sessions still open.
// unique is every session id this host has counted, including one
// whose session has ended. A repeat of an id does not increase
// unique. A second id increases live. Ending a session decreases
// live and leaves unique. A client id is not a session and is not
// counted. At 1000 live sessions a new open is refused; ending one
// frees the slot, and an open after the ended ids have left the live
// set succeeds. Ended ids stay in the unique set until that set
// exceeds 5000, and then the oldest ended id is dropped. A live id
// is not dropped to make room. Nothing at module scope is a map.
// STS-AGENT-0245 through STS-AGENT-0259 are marked here and are not
// in the error-code table yet.
// ---------------------------------------------------------------------------

import nodeCrypto = require('crypto');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');

const NAME_HOST = 'Name the host.';

const NAME_SESSION = 'Name the session.';

const NAME_OWNER = 'Name an owner.';

const NAME_OWNER_DN = 'Name an owner by distinguished name.';

const NAME_OPERATOR_DN = 'Name an operator by distinguished name.';

const NAME_ROLES = 'Name the roles as a list.';

const NAME_SPIFFE = 'Name the SPIFFE IDs as a list.';

const NAME_CLIENT = 'Name the client id.';

const ADMIN_CREATE = 'Only an administrator can create a host.';

const ADMIN_DELETE = 'Only an administrator can delete a host.';

const NO_HOST = 'No such host.';

const NO_SESSION = 'No such session.';

const NOT_LIVE = 'That session is not live.';

const OP_OWNERS = 'An operator cannot change the owners.';

const OP_OPERATORS = 'An operator cannot change the operators.';

const ONLY_CALLER = 'The owners cannot be only the caller.';

const LAST_OWNER = 'The last owner cannot be removed.';

const NO_CONFIGURE = 'You cannot configure this host.';

const NOT_AUTH = 'Authenticate the host before opening a session.';

const BODY_SESSION = 'A session id from the body is refused when the ' +
  'host is not authenticated.';

const STRING_ALONE = 'A session is not opened from a string.';

const CLIENT_ID = 'A client id is not a session.';

const LIST_CAP = 64;

const LIVE_CAP = 1000;

const UNIQUE_CAP = 5000;

const TOO_MANY_OWNERS = 'Name at most ' + LIST_CAP + ' owners.';

const TOO_MANY_OPERATORS = 'Name at most ' + LIST_CAP + ' operators.';

const TOO_MANY_ROLES = 'Name at most ' + LIST_CAP + ' roles.';

const TOO_MANY_SPIFFE = 'Name at most ' + LIST_CAP + ' SPIFFE IDs.';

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
}

interface Caller {
  dn: string;
  name: string;
  sub: string;
  administrator: boolean;
  groups: string[];
  realm: string;
}

interface HostRow {
  id: string;
  displayName: string;
  owners: string[];
  operators: string[];
  roles: string[];
  clientId: string;
  spiffeIds: string[];
  realm: string;
  liveIds: string[];
  endedIds: string[];
  uniqueIds: string[];
}

interface HostView {
  id: string;
  displayName: string;
  owners: string[];
  operators: string[];
  roles: string[];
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
  host: HostView;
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

interface ReportsOk {
  ok: true;
  hosts: HostReport[];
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

interface Role {
  admin: boolean;
  owner: boolean;
  operator: boolean;
}

/**
 * The agent hosts of one process (#3028).
 *
 * Each instance has its own records. A session id is counted on the
 * host it was opened against and on no other.
 */
class AgentHosts {
  /** Live sessions kept on one host. Ending one frees a slot. */
  static readonly LIVE_CAP = LIVE_CAP;

  /** Session ids remembered on one host, live and ended together. */
  static readonly UNIQUE_CAP = UNIQUE_CAP;

  /** Owners, operators, roles or SPIFFE IDs on one host. */
  static readonly LIST_CAP = LIST_CAP;

  private readonly rows = new Map<string, HostRow>();

  /** Client id to the host ids that store it. Not a walk. */
  private readonly byClient = new Map<string, string[]>();

  private readonly deps: HostDeps;

  /**
   * Builds a store. Each instance has its own hosts.
   *
   * @param deps - the logger and the error-code table; omitted uses
   *   this module's own
   */
  constructor(deps?: HostDeps) {
    const resolved = deps || AgentHosts.defaultDeps();
    this.deps = resolved;
    resolved.log.debug("Entering AgentHosts.constructor().");
    resolved.log.debug("Leaving AgentHosts.constructor().");
  }

  /**
   * The logger and the error-code table this module was written with.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): HostDeps {
    helpers.log.debug("Entering AgentHosts.defaultDeps().");
    helpers.log.debug("Leaving AgentHosts.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes
    };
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
   * Adds a distinguished name to a key list once.
   *
   * @param keys - the keys already collected
   * @param value - a candidate name
   */
  private pushDn(keys: string[], value: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.pushDn().");
    if (this.isDn(value)) {
      const key = this.dnKey(value);
      if (keys.indexOf(key) < 0) {
        keys.push(key);
      }
    }
    log.debug("Leaving AgentHosts.pushDn().");
  }

  /**
   * The caller's own distinguished names: dn, name and sub, when
   * each is a distinguished name. A group is not the caller. A
   * username is not a distinguished name.
   *
   * @param caller - the server's subject
   * @returns the keys
   */
  private selfKeys(caller: Caller): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.selfKeys().");
    const keys: string[] = [];
    this.pushDn(keys, caller.dn);
    this.pushDn(keys, caller.name);
    this.pushDn(keys, caller.sub);
    log.debug("Leaving AgentHosts.selfKeys().");
    return keys;
  }

  /**
   * Who the caller is as an owner: their own distinguished names and
   * every group the server says they are in.
   *
   * @param caller - the server's subject
   * @returns the keys
   */
  private identityKeys(caller: Caller): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.identityKeys().");
    const keys = this.selfKeys(caller);
    const groups = caller.groups;
    const capped = groups.length > LIST_CAP ? LIST_CAP : groups.length;
    for (let i = 0; i < capped; i += 1) {
      this.pushDn(keys, groups[i]);
    }
    log.debug("Leaving AgentHosts.identityKeys().");
    return keys;
  }

  /**
   * The subject a later route would pass. A string is a person, and
   * is an administrator only when the object says so. The body is
   * not read here.
   *
   * @param input - the server's subject
   * @returns the caller
   */
  private callerOf(input: unknown): Caller {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.callerOf().");
    const caller: Caller = {
      dn: '',
      name: '',
      sub: '',
      administrator: false,
      groups: [],
      realm: ''
    };
    if (typeof input === 'string') {
      const raw = input.trim();
      if (this.isDn(raw)) {
        caller.dn = raw;
      } else {
        caller.name = raw.slice(0, TEXT_MAX);
      }
      log.debug("Leaving AgentHosts.callerOf(). A string.");
      return caller;
    }
    const row = this.objectOf(input);
    if (!row) {
      log.debug("Leaving AgentHosts.callerOf(). Nobody.");
      return caller;
    }
    caller.dn = this.text(row.dn).slice(0, DN_MAX);
    caller.name = this.text(row.name).slice(0, TEXT_MAX);
    caller.sub = this.text(row.sub).slice(0, TEXT_MAX);
    caller.realm = this.text(row.realm).slice(0, TEXT_MAX);
    caller.administrator = row.administrator === true;
    if (Array.isArray(row.groups)) {
      const found: string[] = [];
      const cap = row.groups.length > LIST_CAP ? LIST_CAP
        : row.groups.length;
      for (let i = 0; i < cap; i += 1) {
        const one = row.groups[i];
        if (typeof one === 'string' && this.isDn(one.trim())) {
          found.push(one.trim().slice(0, DN_MAX));
        }
      }
      caller.groups = found;
    }
    log.debug("Leaving AgentHosts.callerOf().");
    return caller;
  }

  /**
   * Whether the caller is named by that list, directly or through a
   * group.
   *
   * @param caller - the server's subject
   * @param values - the distinguished names on the host
   * @returns whether any key matches
   */
  private listed(caller: Caller, values: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.listed().");
    const keys = this.identityKeys(caller);
    let yes = false;
    for (let i = 0; i < values.length && !yes; i += 1) {
      if (keys.indexOf(this.dnKey(values[i])) >= 0) {
        yes = true;
      }
    }
    log.debug("Leaving AgentHosts.listed(). " + yes);
    return yes;
  }

  /**
   * Whether every distinguished name in the list is the caller, and
   * the list is not empty. A group the caller is in does not count.
   *
   * @param values - the proposed owners
   * @param caller - the server's subject
   * @returns whether the list is only the caller
   */
  private onlyCaller(values: string[], caller: Caller): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.onlyCaller().");
    const self = this.selfKeys(caller);
    let only = self.length > 0 && values.length > 0;
    for (let i = 0; i < values.length && only; i += 1) {
      if (self.indexOf(this.dnKey(values[i])) < 0) {
        only = false;
      }
    }
    log.debug("Leaving AgentHosts.onlyCaller(). " + only);
    return only;
  }

  /**
   * What the caller may do to this host. The administrator flag is
   * the object's boolean, not a name.
   *
   * @param caller - the server's subject
   * @param row - the host
   * @returns the three facts
   */
  private roleOf(caller: Caller, row: HostRow): Role {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.roleOf().");
    const role = {
      admin: caller.administrator === true,
      owner: this.listed(caller, row.owners),
      operator: this.listed(caller, row.operators)
    };
    log.debug("Leaving AgentHosts.roleOf().");
    return role;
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

  /**
   * The host a caller is allowed to see. The session lists stay on
   * the record. The counters are the lengths of those lists.
   *
   * @param row - the stored host
   * @returns a copy
   */
  private view(row: HostRow): HostView {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.view().");
    const out = {
      id: row.id,
      displayName: row.displayName,
      owners: row.owners.slice(),
      operators: row.operators.slice(),
      roles: row.roles.slice(),
      clientId: row.clientId,
      spiffeIds: row.spiffeIds.slice(),
      realm: row.realm,
      live: row.liveIds.length,
      unique: row.uniqueIds.length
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
    const oldest = row.endedIds.length ? row.endedIds[0] : '';
    const out = {
      id: row.id,
      displayName: row.displayName,
      live: row.liveIds.length,
      unique: row.uniqueIds.length,
      ended: row.endedIds.length,
      oldestEnded: oldest,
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
  private parseDnList(value: unknown, kind: 'owner' | 'operator'):
      ListOk | ListNo {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.parseDnList().");
    const dnSentence = kind === 'owner' ? NAME_OWNER_DN
      : NAME_OPERATOR_DN;
    const missing = kind === 'owner' ? NAME_OWNER : NAME_OPERATOR_DN;
    const tooMany = kind === 'owner' ? TOO_MANY_OWNERS
      : TOO_MANY_OPERATORS;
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
   * Drops the oldest ended session id from the unique set. A live id
   * is not in the ended list, so it is not dropped.
   *
   * @param row - the host
   * @returns whether an ended id was dropped
   */
  private dropOldestEnded(row: HostRow): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.dropOldestEnded().");
    const oldest = row.endedIds.shift();
    if (!oldest) {
      log.debug("Leaving AgentHosts.dropOldestEnded(). None.");
      return false;
    }
    const at = row.uniqueIds.indexOf(oldest);
    if (at >= 0) {
      row.uniqueIds.splice(at, 1);
    }
    log.debug("Leaving AgentHosts.dropOldestEnded(). Dropped.");
    return true;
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
   * @returns the open result, or a refusal
   */
  private admit(row: HostRow, sessionId: string): OpenOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.admit().");
    const liveAt = row.liveIds.indexOf(sessionId);
    if (liveAt >= 0) {
      const again: OpenOk = {
        ok: true,
        host: this.view(row),
        session: { id: sessionId, live: true }
      };
      log.debug("Leaving AgentHosts.admit(). Repeat.");
      return again;
    }
    if (row.liveIds.length >= LIVE_CAP) {
      const refused = this.refuse('STS-AGENT-0259', LIVE_FULL);
      log.debug("Leaving AgentHosts.admit(). Live cap.");
      return refused;
    }
    const known = row.uniqueIds.indexOf(sessionId) >= 0;
    if (!known) {
      row.uniqueIds.push(sessionId);
      while (row.uniqueIds.length > UNIQUE_CAP) {
        if (!this.dropOldestEnded(row)) {
          break;
        }
      }
    } else {
      const endedAt = row.endedIds.indexOf(sessionId);
      if (endedAt >= 0) {
        row.endedIds.splice(endedAt, 1);
      }
    }
    row.liveIds.push(sessionId);
    const opened: OpenOk = {
      ok: true,
      host: this.view(row),
      session: { id: sessionId, live: true }
    };
    log.debug("Leaving AgentHosts.admit(). Opened.");
    return opened;
  }

  /**
   * Creates a host. The id is chosen here. The body does not choose
   * it, and a session id on the body does not open a session. The
   * realm is the caller's, not the body's.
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
    if (caller.administrator !== true) {
      const refused = this.refuse('STS-AGENT-0246', ADMIN_CREATE);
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
    let clientId = '';
    if (this.has(body, 'clientId')) {
      if (typeof body.clientId !== 'string') {
        const refused = this.refuse('STS-AGENT-0245', NAME_CLIENT);
        log.debug("Leaving AgentHosts.create(). Bad client id.");
        return refused;
      }
      clientId = body.clientId.trim();
      if (clientId.length > TEXT_MAX) {
        const refused = this.refuse('STS-AGENT-0245', NAME_CLIENT);
        log.debug("Leaving AgentHosts.create(). Long client id.");
        return refused;
      }
    }
    const row: HostRow = {
      id: nodeCrypto.randomUUID(),
      displayName: displayName,
      owners: owners.values,
      operators: operators,
      roles: roles,
      clientId: clientId,
      spiffeIds: spiffeIds,
      realm: caller.realm,
      liveIds: [],
      endedIds: [],
      uniqueIds: []
    };
    this.rows.set(row.id, row);
    this.rememberClient(row.clientId, row.id);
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
    if (caller.administrator !== true) {
      const refused = this.refuse('STS-AGENT-0247', ADMIN_DELETE);
      log.debug("Leaving AgentHosts.delete(). Not an administrator.");
      return refused;
    }
    const row = this.rows.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.delete(). Missing.");
      return refused;
    }
    this.forgetClient(row.clientId, id);
    this.rows.delete(id);
    log.debug("Leaving AgentHosts.delete().");
    return { ok: true, id: id };
  }

  /**
   * One host. An unknown id is a refusal, not a live record.
   *
   * @param idIn - the host id
   * @returns the host, or a refusal
   */
  get(idIn: unknown): HostOk | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.get().");
    const id = this.text(idIn);
    if (!id) {
      const refused = this.refuse('STS-AGENT-0245', NAME_HOST);
      log.debug("Leaving AgentHosts.get(). No id.");
      return refused;
    }
    const row = this.rows.get(id);
    if (!row) {
      const refused = this.refuse('STS-AGENT-0248', NO_HOST);
      log.debug("Leaving AgentHosts.get(). Missing.");
      return refused;
    }
    const out = { ok: true as const, host: this.view(row) };
    log.debug("Leaving AgentHosts.get().");
    return out;
  }

  /**
   * The one host an administrator bound to this client id.
   *
   * The index answers. It is not a walk of the hosts. Zero hosts,
   * or two with that exact client id, is ''. An empty client id is
   * ''. This grants nothing and opens no session. A client id is
   * not an agent id and is not resolved under ou=agents.
   *
   * @param clientId - the client the server already authenticated
   * @returns that host's id, or ''
   */
  hostForClient(clientId: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.hostForClient().");
    const key = this.text(clientId);
    let found = '';
    if (key) {
      const hits = this.byClient.get(key);
      if (hits && hits.length === 1) {
        const row = this.rows.get(hits[0]);
        if (row && row.clientId === key) {
          found = row.id;
        }
      }
    }
    log.debug("Leaving AgentHosts.hostForClient().");
    return found;
  }

  /**
   * Records one host under its client id. An empty client id is
   * not a key. The same host is not recorded twice.
   *
   * @param clientId - the stored client id, already trimmed
   * @param hostId - the host
   */
  private rememberClient(clientId: string, hostId: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.rememberClient().");
    if (clientId) {
      let ids = this.byClient.get(clientId);
      if (!ids) {
        ids = [];
        this.byClient.set(clientId, ids);
      }
      if (ids.indexOf(hostId) < 0) {
        ids.push(hostId);
      }
    }
    log.debug("Leaving AgentHosts.rememberClient().");
  }

  /**
   * Drops one host from its client id. The key goes when no host
   * remains. An empty client id is not a key.
   *
   * @param clientId - the client id the host stored
   * @param hostId - the host
   */
  private forgetClient(clientId: string, hostId: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.forgetClient().");
    if (clientId) {
      const ids = this.byClient.get(clientId);
      if (ids) {
        const at = ids.indexOf(hostId);
        if (at >= 0) {
          ids.splice(at, 1);
        }
        if (!ids.length) {
          this.byClient.delete(clientId);
        }
      }
    }
    log.debug("Leaving AgentHosts.forgetClient().");
  }

  /**
   * Changes configuration. An operator may change neither owners nor
   * operators. Owners that are only the caller are refused. A list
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
    const row = this.rows.get(id);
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
    const role = this.roleOf(caller, row);
    if (!role.owner && !role.operator && !role.admin) {
      const refused = this.refuse('STS-AGENT-0254', NO_CONFIGURE);
      log.debug("Leaving AgentHosts.update(). Cannot configure.");
      return refused;
    }
    const touchesOwners = this.has(body, 'owners');
    const touchesOperators = this.has(body, 'operators');
    if (touchesOwners && !role.owner && !role.admin) {
      const refused = this.refuse('STS-AGENT-0250', OP_OWNERS);
      log.debug("Leaving AgentHosts.update(). Operator owners.");
      return refused;
    }
    if (touchesOperators && !role.owner && !role.admin) {
      const refused = this.refuse('STS-AGENT-0251', OP_OPERATORS);
      log.debug("Leaving AgentHosts.update(). Operator operators.");
      return refused;
    }
    let owners = row.owners;
    if (touchesOwners) {
      if (typeof body.owners === 'string' &&
          this.onlyCaller([body.owners], caller)) {
        const refused = this.refuse('STS-AGENT-0252', ONLY_CALLER);
        log.debug("Leaving AgentHosts.update(). Only the caller.");
        return refused;
      }
      const parsed = this.parseDnList(body.owners, 'owner');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Owners refused.");
        return parsed.result;
      }
      if (this.onlyCaller(parsed.values, caller)) {
        const refused = this.refuse('STS-AGENT-0252', ONLY_CALLER);
        log.debug("Leaving AgentHosts.update(). Only the caller.");
        return refused;
      }
      if (!parsed.values.length) {
        const refused = this.refuse('STS-AGENT-0253', LAST_OWNER);
        log.debug("Leaving AgentHosts.update(). Last owner.");
        return refused;
      }
      owners = parsed.values;
    }
    let operators = row.operators;
    if (touchesOperators) {
      const parsed = this.parseDnList(body.operators, 'operator');
      if (parsed.ok === false) {
        log.debug("Leaving AgentHosts.update(). Operators refused.");
        return parsed.result;
      }
      operators = parsed.values;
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
    let clientId = row.clientId;
    if (this.has(body, 'clientId')) {
      if (typeof body.clientId !== 'string') {
        const refused = this.refuse('STS-AGENT-0245', NAME_CLIENT);
        log.debug("Leaving AgentHosts.update(). Bad client id.");
        return refused;
      }
      const next = body.clientId.trim();
      if (next.length > TEXT_MAX) {
        const refused = this.refuse('STS-AGENT-0245', NAME_CLIENT);
        log.debug("Leaving AgentHosts.update(). Long client id.");
        return refused;
      }
      clientId = next;
    }
    const previousClient = row.clientId;
    row.displayName = displayName;
    row.owners = owners;
    row.operators = operators;
    row.roles = roles;
    row.spiffeIds = spiffeIds;
    row.clientId = clientId;
    if (previousClient !== clientId) {
      this.forgetClient(previousClient, row.id);
      this.rememberClient(clientId, row.id);
    }
    const out = { ok: true as const, host: this.view(row) };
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
    const row = this.rows.get(id);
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
    const opened = this.admit(row, sessionId);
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
    const row = this.rows.get(id);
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
    const at = row.liveIds.indexOf(key);
    if (at < 0) {
      const known = row.uniqueIds.indexOf(key) >= 0;
      const sentence = known ? NOT_LIVE : NO_SESSION;
      const refused = this.refuse('STS-AGENT-0248', sentence);
      log.debug("Leaving AgentHosts.endSession(). Not live.");
      return refused;
    }
    row.liveIds.splice(at, 1);
    row.endedIds.push(key);
    const out: EndOk = {
      ok: true,
      host: this.view(row),
      session: { id: key, live: false }
    };
    log.debug("Leaving AgentHosts.endSession().");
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
    const row = this.rows.get(id);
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
    const row = this.rows.get(id);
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
    const counted = row.uniqueIds.indexOf(key) >= 0;
    if (!counted) {
      const refused = this.refuse('STS-AGENT-0248', NO_SESSION);
      log.debug("Leaving AgentHosts.reportSession(). Unknown.");
      return refused;
    }
    const live = row.liveIds.indexOf(key) >= 0;
    const out = {
      ok: true as const,
      id: key,
      counted: counted,
      live: live
    };
    log.debug("Leaving AgentHosts.reportSession().");
    return out;
  }

  /**
   * Every host's counters, oldest host first. A deleted host is not
   * here. The list is a copy.
   *
   * @returns `{ ok: true, hosts }`
   */
  reports(): ReportsOk {
    const { log } = this.deps;
    log.debug("Entering AgentHosts.reports().");
    const hosts: HostReport[] = [];
    const self = this;
    this.rows.forEach(function (row: HostRow): void {
      hosts.push(self.reportOf(row));
    });
    const out = { ok: true as const, hosts: hosts };
    log.debug("Leaving AgentHosts.reports(). " + hosts.length);
    return out;
  }
}

const agentHosts = new AgentHosts(AgentHosts.defaultDeps());

export = agentHosts;
