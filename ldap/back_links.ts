// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: back_links.ts
//
// ---------------------------------------------------------------------------
// A MEMBER'S STORED BACK-LINKS: `memberOf` AND `stsMemberOfRole` (#1622,
// rcbj 2026-11-10; built 2026-12-18).
//
// A group lists its members (`member`, `uniqueMember`, `memberUid`) and a
// role names its holders (`roleMemberUser`, `roleMemberGroup`,
// `roleMemberApplication`). Until #1622 nothing kept the other end: the
// reverse of a group was an index rebuilt in memory (`byMember`), the
// reverse of a role a walk of `ou=roles`, and `memberOf` on an entry was
// whatever a client had written there — a CLAIM, which `groupsOfUser()`
// honoured and `/admin/groups` reported when the group did not list the
// entry back. This module keeps both ends in step, as Active Directory's
// `memberOf` back-link and OpenLDAP's `memberof` overlay do:
//
//   * `memberOf` on an entry holds the DN of every group that lists it,
//     directly (no nesting is expanded; nothing here walks a group tree).
//   * `stsMemberOfRole` on an entry holds the DN of every role entry under
//     `ou=roles` that names it: a person by `roleMemberUser`, an application
//     by `roleMemberApplication`, a group by `roleMemberGroup`. Direct only:
//     a person holding a role THROUGH a group carries the link on the group.
//
// **BOTH ARE THE DIRECTORY'S, NEVER A CLIENT'S.** An LDAP add or modify that
// names either is refused in every mode (`ALWAYS_PROTECTED_OPERATIONAL`,
// STS-LDAP-0076), and `putEntry()` carries an overwritten entry's links
// whatever the caller handed it (`place()`), the arrangement `entryUUID`
// already has. The group or the role is the one source; the link is kept.
//
// **WHERE IT IS KEPT: THE THREE NOTES EVERY MEMBERSHIP WRITE ALREADY PASSES.**
// `putEntry()` (the console, `/admin-api`, SCIM, roles.js, the seed), the
// LDAP add, modify, delete and modifyDN handlers and the typed deletes all
// call `noteMembershipChange()` or `noteRoleChange()` with the attributes
// before and after, and `ldap_server.js` calls `groupWritten()` and
// `roleWritten()` beside them. Each edits the member entries in place and
// names each one to `touchDirectory()`, IN THE SAME SYNCHRONOUS TURN as the
// write that caused it — so the edits are in the request's unit of work
// (`persistence/CLAUDE.md`, *One business operation is one unit of work*)
// and a rollback takes them back with the membership.
//
// **THE CHANGE-LOG APPLIER NEVER CALLS IT.** A row another process wrote is
// applied by `touchDirectory()` alone, and the process that changed the
// membership also wrote the links, in the same flush. Two nodes changing one
// entry's links at once are merged by value (`memberof` and
// `stsmemberofrole` are in `persistence/directory_merge.js`'s `MULTI`), so
// an add on each side keeps both. What a race can still leave — a link to a
// group another node deleted while this one added the member — is what
// `repair()` takes out, on the scheduler (`ldap.back-link-repair`).
//
// **A PROJECTION IS NEVER WRITTEN** (origin `projection:<home>`,
// `common/cell_sessions.ts`): its `memberOf` is the groups its HOME cell
// says, and a write to it would be sent home.
//
// **THE UPGRADE (`repair()` with `upgrade`)**: until #1622 an entry's own
// `memberOf` naming a group that did not list it back GRANTED that group
// (`groupsOfUser()`'s `viaMemberOf`, `admin_rbac.ts`), and any client that
// could write its own entry could write it. rcbj's decision (2026-12-19):
// a client never writes its own `memberOf`, and membership is written only by
// a session holding admin:write / ADMIN_WRITE. So the first repair in a
// realm whose base entry does not carry `stsBackLinkVersion` DROPS every
// value no group's member list backs — it never makes one a membership —
// and records each as an audit row (`directory.memberof-dropped`: the
// entry, the group DN), so an administrator can add back a membership that
// was real. Then it derives every link, as every repair after it does.
//
// A LIBRARY: no route, no store of its own. Everything it touches is the
// directory's and arrives through the constructor (#50). It reads and writes
// attributes BY THEIR STORED NAMES (`memberof`, `stsmemberofrole`, a
// group's `cn`, a role's `rolemember*`), as the store does: it runs on the
// write path, on the entries `putEntry()` is about to store, before any
// concept could be built — `tests/model_entry_reads.js` names it.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'sts-ldap-back-links',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

/**
 * A stored directory entry: its DN, its lower-cased attributes, and the door
 * that wrote it.
 */
interface Stored {
  dn: string;
  attributes: Record<string, string[]>;
  origin?: string;
}

/**
 * The group index `groupIndexNow()` answers: each member's key to the keys
 * of the groups listing it, and each group's key to its DN and `cn`.
 */
interface GroupIndex {
  byMember: Map<string, Map<string, unknown>>;
  byDn: Map<string, { dn: string; cn: string }>;
}

/**
 * What the directory hands this module; every member is a function of
 * `ldap/ldap_server.js`.
 */
interface BackLinkDeps {
  getEntry(dn: string): Stored | null;
  normalizeDn(dn: string): string;
  touch(dn: string): void;
  memberKeysOf(attributes: Record<string, string[]>): string[];
  isGroup(stored: Stored): boolean;
  isPerson(stored: Stored): boolean;
  nameKeysOf(stored: Stored): string[];
  applicationIdOf(stored: Stored): string;
  groupIndex(): GroupIndex;
  groupIndexCurrent(): boolean;
  roleEntries(): Stored[];
  rolesVersion(): number;
  realmId(): string;
  locateName(name: string): Stored | null;
  applicationEntry(identifier: string): Stored | null;
  holdersOf(attribute: string, fn: (stored: Stored) => void): void;
  baseEntry(): Stored | null;
  recordDropped(entryDn: string, groupDn: string): void;
  errorTag(code: string): string;
}

/**
 * What one repair did in one realm.
 */
interface RepairReport {
  realm: string;
  dropped: number;
  entriesChanged: number;
  upgraded: boolean;
  version: string;
}

// The attributes, as the directory stores them (lower-cased).
const GROUP_LINK = 'memberof';
const ROLE_LINK = 'stsmemberofrole';
// On the realm's base entry: the back-link scheme this realm's directory has
// been brought to. Absent is before #1622, when `memberOf` was a claim.
const VERSION_ATTRIBUTE = 'stsbacklinkversion';
const VERSION = '1';

/**
 * Keeps every member's `memberOf` and `stsMemberOfRole` in step with the
 * groups and roles that name it.
 */
class BackLinks {
  static readonly GROUP_LINK = GROUP_LINK;

  static readonly ROLE_LINK = ROLE_LINK;

  static readonly VERSION_ATTRIBUTE = VERSION_ATTRIBUTE;

  static readonly VERSION = VERSION;

  // The three attributes no client writes and `putEntry()` carries.
  static readonly MAINTAINED = [GROUP_LINK, ROLE_LINK, VERSION_ATTRIBUTE];

  private readonly deps: BackLinkDeps;

  // The roles naming each name, per realm, kept on `ou=roles`' clock: what
  // `place()` reads for a CREATE, so a person made after a role was granted
  // to their name carries the link without a walk of the roles per add.
  private readonly roleNames = new Map<string,
    { version: number; byName: Map<string, string[]> }>();

  constructor(deps: BackLinkDeps) {
    this.deps = deps;
  }

  /**
   * Sets an entry's links as `putEntry()` is about to store it: an
   * overwritten entry keeps its own (whatever the caller handed in), and a
   * new one starts with the roles that already name it and the groups the
   * current index says list it.
   *
   * @param stored - the entry being written, its attributes lower-cased
   * @param previous - the entry it replaces, or null for a create
   * @param ready - false while the directory is still loading (the seed),
   *   when nothing may be derived yet
   */
  place(stored: Stored, previous: Stored | null, ready: boolean): void {
    log.debug("Entering BackLinks.place(). " + stored.dn);
    const self = this;
    if (previous) {
      BackLinks.MAINTAINED.forEach(function (name) {
        const kept = previous.attributes[name] || [];
        if (kept.length) {
          stored.attributes[name] = kept.slice(0);
        } else {
          delete stored.attributes[name];
        }
      });
      log.debug("Leaving BackLinks.place(). Carried.");
      return;
    }
    // A CREATE. What an internal caller handed in is kept (a test, or a door
    // writing an entry it read elsewhere); every client door refuses the
    // attributes before it gets here. The derived values are added to it.
    if (!ready || String(stored.origin || '').indexOf('projection') === 0) {
      log.debug("Leaving BackLinks.place(). Not derived.");
      return;
    }
    const roles = self.rolesNaming(stored);
    if (roles.length) {
      stored.attributes[ROLE_LINK] = BackLinks.union(
        stored.attributes[ROLE_LINK] || [], roles, self.deps.normalizeDn);
    }
    // Since #1612 a group may not list what is not there, so a new entry is
    // in no group — unless an older store left a dangling member at this DN.
    // Asked only of an index that is current: a rebuild on every create
    // would make an add a function of the directory's size again.
    if (self.deps.groupIndexCurrent()) {
      const index = self.deps.groupIndex();
      const listed = index.byMember.get(self.deps.normalizeDn(stored.dn));
      if (listed && listed.size) {
        const groups: string[] = [];
        listed.forEach(function (_via, groupKey) {
          const group = index.byDn.get(groupKey);
          if (group) {
            groups.push(group.dn);
          }
        });
        stored.attributes[GROUP_LINK] = BackLinks.union(
          stored.attributes[GROUP_LINK] || [], groups, self.deps.normalizeDn);
      }
    }
    log.debug("Leaving BackLinks.place(). Derived for a create.");
  }

  /**
   * Follows a group's write onto its members: each member it no longer
   * lists loses the group from `memberOf`, each new one gains it, and on a
   * rename each one's value moves to the new DN.
   *
   * @param oldDn - the group's DN before the write
   * @param newDn - its DN after (the same unless renamed)
   * @param before - its attributes before (empty for a create)
   * @param after - its attributes after (empty for a delete, or when the
   *   entry is no longer a group)
   * @returns how many member entries were changed
   */
  groupWritten(oldDn: string, newDn: string,
               before: Record<string, string[]> | null,
               after: Record<string, string[]> | null): number {
    log.debug("Entering BackLinks.groupWritten(). " + newDn);
    const self = this;
    const norm = self.deps.normalizeDn;
    const oldKey = norm(oldDn);
    const newKey = norm(newDn);
    const renamed = oldKey !== newKey;
    const was = new Set(BackLinks.has(before)
      ? self.deps.memberKeysOf(before) : []);
    const now = new Set(BackLinks.has(after)
      ? self.deps.memberKeysOf(after) : []);
    let changed = 0;
    was.forEach(function (key) {
      if (key === oldKey || key === newKey || (now.has(key) && !renamed)) {
        return;
      }
      if (self.edit(key, GROUP_LINK, [oldKey],
                    now.has(key) ? [newDn] : [])) {
        changed++;
      }
    });
    now.forEach(function (key) {
      if (key === newKey || was.has(key)) {
        return;
      }
      if (self.edit(key, GROUP_LINK, renamed ? [oldKey] : [], [newDn])) {
        changed++;
      }
    });
    // A GROUP IS A ROLE'S MEMBER BY ITS `cn` (`roleMemberGroup`), so a group
    // made, renamed or given another `cn` has its own role links worked out
    // again, and a deleted one has none to keep.
    const cnBefore = BackLinks.first(before, 'cn').toLowerCase();
    const cnAfter = BackLinks.first(after, 'cn').toLowerCase();
    if (BackLinks.has(after) && (renamed || cnBefore !== cnAfter)) {
      const stored = self.deps.getEntry(newDn);
      if (stored && self.setLinks(stored, ROLE_LINK,
                                  self.rolesNaming(stored))) {
        changed++;
      }
    }
    log.debug("Leaving BackLinks.groupWritten(). " + changed + " entry/" +
              "entries changed.");
    return changed;
  }

  /**
   * Follows a role's write onto its holders' `stsMemberOfRole`, as
   * `groupWritten()` does for a group.
   *
   * @param oldDn - the role entry's DN before the write
   * @param newDn - its DN after
   * @param before - its attributes before (empty for a create)
   * @param after - its attributes after (empty for a delete)
   * @returns how many holder entries were changed
   */
  roleWritten(oldDn: string, newDn: string,
              before: Record<string, string[]> | null,
              after: Record<string, string[]> | null): number {
    log.debug("Entering BackLinks.roleWritten(). " + newDn);
    const self = this;
    const norm = self.deps.normalizeDn;
    const oldKey = norm(oldDn);
    const renamed = oldKey !== norm(newDn);
    const was = BackLinks.has(before) ? self.holdersOf(before)
                                      : new Map<string, string>();
    const now = BackLinks.has(after) ? self.holdersOf(after)
                                     : new Map<string, string>();
    let changed = 0;
    was.forEach(function (_dn, key) {
      if (now.has(key) && !renamed) {
        return;
      }
      if (self.edit(key, ROLE_LINK, [oldKey], now.has(key) ? [newDn] : [])) {
        changed++;
      }
    });
    now.forEach(function (_dn, key) {
      if (was.has(key)) {
        return;
      }
      if (self.edit(key, ROLE_LINK, renamed ? [oldKey] : [], [newDn])) {
        changed++;
      }
    });
    log.debug("Leaving BackLinks.roleWritten(). " + changed + " entry/" +
              "entries changed.");
    return changed;
  }

  /**
   * Works one entry's links out afresh and writes them if they differ: what
   * a rename of the entry itself, or a change of the names it answers to,
   * asks.
   *
   * @param dn - the entry's DN
   * @returns true when something was written
   */
  refresh(dn: string): boolean {
    log.debug("Entering BackLinks.refresh(). " + dn);
    const stored = this.deps.getEntry(dn);
    if (!stored || BackLinks.projected(stored)) {
      log.debug("Leaving BackLinks.refresh(). Nothing to refresh.");
      return false;
    }
    const groups = this.groupsListing(stored);
    const roles = this.rolesNaming(stored);
    const a = this.setLinks(stored, GROUP_LINK, groups);
    const b = this.setLinks(stored, ROLE_LINK, roles);
    log.debug("Leaving BackLinks.refresh(). " + (a || b));
    return a || b;
  }

  /**
   * Brings every link in the ambient realm into line with its groups and
   * roles. On the upgrade (the first repair of a realm, see the header),
   * every `memberOf` value the group named does not back is dropped and
   * recorded, one audit row per value.
   *
   * @param options - `upgrade`: true, false, or `'auto'` (the default:
   *   upgrade while the realm's base entry does not carry the version)
   * @returns what was done
   */
  repair(options?: { upgrade?: boolean | 'auto' }): RepairReport {
    log.debug("Entering BackLinks.repair().");
    const self = this;
    const norm = self.deps.normalizeDn;
    const base = self.deps.baseEntry();
    const version = BackLinks.first(base && base.attributes,
                                    VERSION_ATTRIBUTE);
    const asked = options && options.upgrade !== undefined
      ? options.upgrade : 'auto';
    const upgrade = asked === 'auto' ? version !== VERSION : !!asked;
    const report: RepairReport = {
      realm: self.deps.realmId(), dropped: 0, entriesChanged: 0,
      upgraded: false, version: version
    };

    // 1. EVERY ENTRY A GROUP OR A ROLE NAMES, and what it should carry.
    const index = self.deps.groupIndex();
    const wantedGroups = new Map<string, string[]>();
    index.byMember.forEach(function (groups, memberKey) {
      const dns: string[] = [];
      groups.forEach(function (_via, groupKey) {
        const group = index.byDn.get(groupKey);
        if (group && groupKey !== memberKey) {
          dns.push(group.dn);
        }
      });
      wantedGroups.set(memberKey, dns);
    });
    const wantedRoles = new Map<string, string[]>();
    self.deps.roleEntries().forEach(function (role) {
      self.holdersOf(role.attributes).forEach(function (_dn, key) {
        const list = wantedRoles.get(key) || [];
        list.push(role.dn);
        wantedRoles.set(key, list);
      });
    });

    // 2. THE UPGRADE: every memberOf value no group backs, noted before it
    // goes. Until #1622 such a value was a claim an entry could write for
    // itself, and rcbj's decision (2026-12-19) is that it is never believed:
    // it is dropped, not made a membership, and each one is recorded so an
    // administrator can add a membership that was real.
    const dropped: Array<{ entry: string; group: string }> = [];
    if (upgrade) {
      self.deps.holdersOf(GROUP_LINK, function (stored) {
        if (BackLinks.projected(stored)) {
          return;
        }
        const backed = new Set<string>();
        (wantedGroups.get(norm(stored.dn)) || []).forEach(function (dn) {
          backed.add(norm(dn));
        });
        (stored.attributes[GROUP_LINK] || []).forEach(function (value) {
          if (!backed.has(norm(String(value)))) {
            dropped.push({ entry: stored.dn, group: String(value) });
          }
        });
      });
    }

    // 3. EACH OF THOSE ENTRIES set to exactly that.
    const seen = new Set<string>();
    const settle = function (key: string): void {
      if (seen.has(key)) {
        return;
      }
      seen.add(key);
      const stored = self.deps.getEntry(key);
      if (!stored || BackLinks.projected(stored)) {
        return;
      }
      const a = self.setLinks(stored, GROUP_LINK,
                              wantedGroups.get(key) || []);
      const b = self.setLinks(stored, ROLE_LINK, wantedRoles.get(key) || []);
      if (a || b) {
        report.entriesChanged++;
      }
    };
    wantedGroups.forEach(function (_dns, key) {
      settle(key);
    });
    wantedRoles.forEach(function (_dns, key) {
      settle(key);
    });
    // 4. AND EVERY ENTRY STILL CARRYING A LINK NOTHING NAMES: a group or a
    // role deleted on another node while this one wrote the link, an older
    // store, a restore.
    [GROUP_LINK, ROLE_LINK].forEach(function (attribute) {
      const holders: string[] = [];
      self.deps.holdersOf(attribute, function (stored) {
        holders.push(norm(stored.dn));
      });
      holders.forEach(settle);
    });

    // 5. WHAT THE UPGRADE DROPPED, one audit row per value, once the values
    // are gone — so a row never names a value that is still there.
    dropped.forEach(function (one) {
      self.deps.recordDropped(one.entry, one.group);
    });
    report.dropped = dropped.length;
    if (dropped.length) {
      log.warn(self.deps.errorTag('STS-LDAP-0307') + 'ldap: the memberOf ' +
               'upgrade dropped ' + dropped.length + ' value(s) in the "' +
               report.realm + '" realm that no group\'s member list backed; ' +
               'each is an audit row (directory.memberof-dropped) naming ' +
               'the entry and the group.');
    }

    // 6. THE REALM IS AT THIS VERSION.
    if (upgrade && version !== VERSION && base) {
      base.attributes[VERSION_ATTRIBUTE] = [VERSION];
      self.deps.touch(base.dn);
      report.upgraded = true;
      report.version = VERSION;
    }
    log.info('ldap: back-links repaired in the "' + report.realm + '" ' +
             'realm: ' + report.dropped + ' unbacked memberOf value(s) ' +
             'dropped, ' + report.entriesChanged + ' entry/entries ' +
             'changed' + (report.upgraded ? ', the realm brought to ' +
             'version ' + VERSION : '') + '.');
    log.debug("Leaving BackLinks.repair().");
    return report;
  }

  /**
   * The DNs of the role entries that name an entry: a person by one of its
   * names in `roleMemberUser`, an application by its identifier in
   * `roleMemberApplication`, a group by its `cn` in `roleMemberGroup`.
   *
   * @param stored - the entry
   * @returns the role DNs, in the order `ou=roles` lists them
   */
  rolesNaming(stored: Stored): string[] {
    log.debug("Entering BackLinks.rolesNaming().");
    const byName = this.roleIndex();
    const keys: string[] = [];
    if (this.deps.isPerson(stored)) {
      this.deps.nameKeysOf(stored).forEach(function (name) {
        keys.push('u:' + name);
      });
    }
    const application = this.deps.applicationIdOf(stored);
    if (application) {
      keys.push('a:' + application.toLowerCase());
    }
    if (this.deps.isGroup(stored)) {
      (stored.attributes.cn || []).forEach(function (cn) {
        keys.push('g:' + String(cn).trim().toLowerCase());
      });
    }
    const out: string[] = [];
    const norm = this.deps.normalizeDn;
    keys.forEach(function (key) {
      (byName.get(key) || []).forEach(function (dn) {
        if (!out.some(function (one) {
          return norm(one) === norm(dn);
        })) {
          out.push(dn);
        }
      });
    });
    log.debug("Leaving BackLinks.rolesNaming(). " + out.length + ".");
    return out;
  }

  // The entries a role's attributes name, by normalised DN: the users the
  // directory locates, the applications it holds, and every group whose `cn`
  // is named.
  private holdersOf(attributes: Record<string, string[]>):
      Map<string, string> {
    log.debug("Entering BackLinks.holdersOf().");
    const self = this;
    const norm = self.deps.normalizeDn;
    const out = new Map<string, string>();
    BackLinks.values(attributes, 'rolememberuser').forEach(function (name) {
      const stored = self.deps.locateName(name);
      if (stored && !BackLinks.projected(stored)) {
        out.set(norm(stored.dn), stored.dn);
      }
    });
    BackLinks.values(attributes, 'rolememberapplication')
      .forEach(function (identifier) {
        const stored = self.deps.applicationEntry(identifier);
        if (stored) {
          out.set(norm(stored.dn), stored.dn);
        }
      });
    const groups = new Set(BackLinks.values(attributes, 'rolemembergroup')
      .map(function (cn) {
        return cn.toLowerCase();
      }));
    if (groups.size) {
      self.deps.groupIndex().byDn.forEach(function (group, key) {
        if (groups.has(String(group.cn || '').trim().toLowerCase())) {
          out.set(key, group.dn);
        }
      });
    }
    log.debug("Leaving BackLinks.holdersOf(). " + out.size + ".");
    return out;
  }

  // The groups listing an entry, from the current index.
  private groupsListing(stored: Stored): string[] {
    log.debug("Entering BackLinks.groupsListing().");
    const key = this.deps.normalizeDn(stored.dn);
    const index = this.deps.groupIndex();
    const out: string[] = [];
    (index.byMember.get(key) || new Map()).forEach(function (_via,
                                                             groupKey) {
      const group = index.byDn.get(groupKey);
      if (group && groupKey !== key) {
        out.push(group.dn);
      }
    });
    log.debug("Leaving BackLinks.groupsListing(). " + out.length + ".");
    return out;
  }

  // The role-name index of the ambient realm, rebuilt when `ou=roles` moved.
  // Keys are `u:<name>`, `a:<identifier>` and `g:<cn>`, lower-cased.
  private roleIndex(): Map<string, string[]> {
    log.debug("Entering BackLinks.roleIndex().");
    const realm = this.deps.realmId();
    const version = this.deps.rolesVersion();
    const held = this.roleNames.get(realm);
    if (held && held.version === version) {
      log.debug("Leaving BackLinks.roleIndex(). Kept.");
      return held.byName;
    }
    const byName = new Map<string, string[]>();
    const add = function (key: string, dn: string): void {
      const list = byName.get(key) || [];
      list.push(dn);
      byName.set(key, list);
    };
    this.deps.roleEntries().forEach(function (role) {
      BackLinks.values(role.attributes, 'rolememberuser')
        .forEach(function (name) {
          add('u:' + name.toLowerCase(), role.dn);
        });
      BackLinks.values(role.attributes, 'rolememberapplication')
        .forEach(function (identifier) {
          add('a:' + identifier.toLowerCase(), role.dn);
        });
      BackLinks.values(role.attributes, 'rolemembergroup')
        .forEach(function (cn) {
          add('g:' + cn.toLowerCase(), role.dn);
        });
    });
    this.roleNames.set(realm, { version: version, byName: byName });
    log.debug("Leaving BackLinks.roleIndex(). Rebuilt, " + byName.size +
              " name(s).");
    return byName;
  }

  // One entry's link attribute, minus the values whose key is in `remove`,
  // plus the DNs in `add` it does not hold. Written in place and named to
  // `touchDirectory()` only when it changed. The member is looked up by key,
  // so a member that is not stored here (a dangling value of an older store,
  // another cell's person) is skipped.
  private edit(key: string, attribute: string, remove: string[],
               add: string[]): boolean {
    log.debug("Entering BackLinks.edit(). " + key + " " + attribute);
    const stored = this.deps.getEntry(key);
    if (!stored || BackLinks.projected(stored)) {
      log.debug("Leaving BackLinks.edit(). Not held here.");
      return false;
    }
    const norm = this.deps.normalizeDn;
    const gone = new Set(remove);
    const have = stored.attributes[attribute] || [];
    const kept = have.filter(function (value) {
      return !gone.has(norm(String(value)));
    });
    const next = BackLinks.union(kept, add, norm);
    const changed = BackLinks.write(stored, attribute, have, next);
    if (changed) {
      this.deps.touch(stored.dn);
    }
    log.debug("Leaving BackLinks.edit(). " + changed);
    return changed;
  }

  // One entry's link attribute set to exactly `wanted`, the values it
  // already holds kept in their order and spelling.
  private setLinks(stored: Stored, attribute: string,
                   wanted: string[]): boolean {
    log.debug("Entering BackLinks.setLinks(). " + stored.dn);
    const norm = this.deps.normalizeDn;
    const want = new Set(wanted.map(function (dn) {
      return norm(dn);
    }));
    const have = stored.attributes[attribute] || [];
    const kept: string[] = [];
    const keptKeys = new Set<string>();
    have.forEach(function (value) {
      const key = norm(String(value));
      if (want.has(key) && !keptKeys.has(key)) {
        keptKeys.add(key);
        kept.push(String(value));
      }
    });
    const next = BackLinks.union(kept, wanted, norm);
    const changed = BackLinks.write(stored, attribute, have, next);
    if (changed) {
      this.deps.touch(stored.dn);
    }
    log.debug("Leaving BackLinks.setLinks(). " + changed);
    return changed;
  }

  // Writes `next` over `have` when they differ; an empty list removes the
  // attribute. Hot path (once per member of a membership write): no
  // Entering/Leaving pair, which would be two debug lines per member.
  private static write(stored: Stored, attribute: string, have: string[],
                       next: string[]): boolean {
    if (have.length === next.length && have.every(function (value, i) {
      return value === next[i];
    })) {
      return false;
    }
    if (next.length) {
      stored.attributes[attribute] = next;
    } else {
      delete stored.attributes[attribute];
    }
    return true;
  }

  // `list` with each DN of `add` it does not already hold appended. Hot path,
  // as `write()`.
  private static union(list: string[], add: string[],
                       norm: (dn: string) => string): string[] {
    const out = list.slice(0);
    const keys = new Set(out.map(function (value) {
      return norm(String(value));
    }));
    add.forEach(function (dn) {
      const key = norm(String(dn));
      if (!keys.has(key)) {
        keys.add(key);
        out.push(String(dn));
      }
    });
    return out;
  }

  // Whether an attribute map holds anything. Hot path, as `write()`.
  private static has(attributes: Record<string, string[]> | null): boolean {
    return !!attributes && Object.keys(attributes).length > 0;
  }

  // The first value of a lower-cased attribute, trimmed, or ''. Hot path, as
  // `write()`.
  private static first(attributes: Record<string, string[]> | null,
                       name: string): string {
    return String(((attributes && attributes[name]) || [])[0] || '').trim();
  }

  // An attribute's values, trimmed, the empty ones gone. Hot path, as
  // `write()`.
  private static values(attributes: Record<string, string[]> | null,
                        name: string): string[] {
    return ((attributes && attributes[name]) || []).map(function (value) {
      return String(value).trim();
    }).filter(Boolean);
  }

  // Whether an entry is another cell's projection, which is never written
  // here. Hot path, as `write()`.
  private static projected(stored: Stored): boolean {
    return String(stored.origin || '').indexOf('projection') === 0;
  }
}

export = BackLinks;
