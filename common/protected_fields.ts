// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: protected_fields.ts
//
// ---------------------------------------------------------------------------
// THE PROTECTED DIRECTORY FIELDS (#2971, rcbj 2026-12-19).
//
// rcbj, on #1622: "Group membership information held in the group and user
// objects should be protected fields that only properly authenticated
// sessions with the admin:write (scope) / ADMIN_WRITE role should be able to
// update". And: "establish (and document) fields for each directory object
// type that are protected and require admin access to update."
//
// **THE LIST IS THE MODEL'S.** An attribute is protected when its property in
// `models/directory/*.tsp` carries `@protectedField`; the image build writes
// `models/generated/directory.protected.json`, and this module reads it. A
// door never names an attribute itself.
//
// **AN UPDATE, NOT A CREATE.** A change to a protected field of an entry that
// already exists needs a principal holding ADMIN_WRITE in the realm (or a
// token carrying `admin:write` whose subject holds it). Creating an entry with
// its required fields stays under the door's own create rule, and so does
// deleting one.
//
// **IN EVERY MODE, development included** — the one exception to "does not
// authorize LDAP writes in development" (the root CLAUDE.md's row).
//
// **TWO HALVES.**
//
//   * A DOOR says who is writing: `ProtectedFields.as(principal, fn)` runs the
//     door's work with a principal whose `holdsAdminWrite()` is asked AT THE
//     WRITE, not when the request arrived — a role revoked while a request
//     waits is revoked for its write (`tests/protected_fields.js`).
//   * THE DIRECTORY asks, where an existing entry is replaced or one of its
//     attributes written (`refusal()`): which protected fields does this write
//     change, and does the principal hold ADMIN_WRITE now. A write with no
//     principal is the service's own (a seed, a job, a federated sign-in's
//     provisioning, a consequence of a delete) and is not asked.
//
// **THE SERVICE'S OWN WRITES ARE NOT ASKED, BY DECISION** (rcbj, 2026-12-19,
// on #2978): federated sign-in provisioning, registration's default groups,
// seeds and scheduler jobs write with no principal, because the rule governs
// a caller's update and these are not one.
//
// **ONE NARROWER GRANT**: a door may state `mayChange(dn, fields)` beside
// `holdsAdminWrite()`. Only `/admin-api` does, for a Security
// Administrator's `admin:security` token and who holds SECURITY_ADMIN
// alone: the role entry's members and the roster's Security Administrator
// group's (rcbj, 2026-12-19).
//
// **A CONSEQUENCE IS THE DIRECTORY'S OWN WRITE.** Deleting a person takes
// their DN out of every group, and renaming one follows it there; the delete
// or rename was the door's act, and what follows from it is run through
// `asDirectory()`, which clears the principal.
//
// A LEAF apart from the model reader: it requires nothing of this service
// that registers a route or fills a slot.
// ---------------------------------------------------------------------------

import asyncHooks = require('async_hooks');
import bunyan = require('bunyan');
import errorCodes = require('./error_codes');
import ModelTables = require('./model_tables');

const log = bunyan.createLogger({
  name: 'sts-protected-fields',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

/** What a store is about to write, as `agent_limits.ts` is asked it. */
interface LimitAsked {
  write: 'setting' | 'policy' | 'reset' | 'realm' | 'entry';
  settings?: string[];
  role?: { name: string, after: any };
  group?: { dn: string, members: string[] };
}

/** Who is writing, as a door states it. */
interface WritePrincipal {
  /** The door: `ldap`, `scim`, `admin-api`, `account-api`. */
  door: string;
  /** Who, as the door names them, for the refusal and the log. */
  who: string;
  /** Whether they hold ADMIN_WRITE in the realm NOW. */
  holdsAdminWrite: () => boolean;
  /**
   * A narrower grant a door may state beside ADMIN_WRITE: whether this
   * principal may make this one change without it. Asked only when
   * `holdsAdminWrite()` answers false, and AT THE WRITE like it. The one
   * door that states one is the management API, for a Security
   * Administrator's change to SECURITY_ADMIN's own members (rcbj,
   * 2026-12-19).
   */
  mayChange?: (dn: string, fields: string[]) => boolean;
  /**
   * Whether this principal is refused a write of one application entry, and
   * why (`agent_stewards.ts`'s `applicationGuard()`, #3028). Asked at the
   * write, by whichever act makes it.
   */
  applicationRefusal?: (dn: string, act: 'create' | 'update' | 'delete',
    clients: string[]) => { ok: false, errors: string[] } | null;
  /**
   * Whether this principal is refused a write of what limits agents, and
   * why (`agent_limits.ts`'s `guard()`, #3028). Asked by each store.
   */
  limits?: (asked: LimitAsked) => { ok: false, errors: string[] } | null;
  /**
   * The first refusal the directory made for this principal, so a door
   * whose action folded it into its own answer can still say what it was.
   * `answer` is a refusal with its own code and sentence.
   */
  refused?: { fields: string[]; sentence: string; dn: string;
    answer?: { ok: false, errors: string[] } };
}

/** One object's protected fields, as the model states them. */
interface ProtectedObject {
  container: string;
  fields: { name: string; why: string }[];
}

// THE PRINCIPAL OF THE WRITE IN PROGRESS, carried across every await of the
// door's work. `null` inside `asDirectory()`: the directory's own write.
const current = new asyncHooks.AsyncLocalStorage<WritePrincipal | null>();

// THE FIELDS A DOOR'S OWN CODE FILLS IN, for the write in progress: a value
// the service derived where the entry held none (SCIM's `cn` from the names,
// `AttributePolicy.deriveCommonName()`). Giving an empty field its first value
// is not changing it, and nobody asked for it; a field that held a value is
// asked as ever.
const filled = new asyncHooks.AsyncLocalStorage<string[]>();

// The fields nobody changes or removes a value of, whatever they hold, and
// only the register's own act adds one to (#3267): the versions of an agent's
// schemas. Lower-cased.
const APPEND_ONLY: ReadonlyArray<string> = Object.freeze(
  ['stsagentrequestschema', 'stsagentresponseschema']);

// Whether the register is adding a value to one of them now.
const appends = new asyncHooks.AsyncLocalStorage<boolean>();

// An entry directly under `ou=groups`.
const GROUP_CONTAINER = /^(?:\\.|[^,\\])*,\s*ou\s*=\s*groups\s*,/i;

/**
 * The protected fields, and the question each write door asks.
 */
class ProtectedFields {
  // The generated table, read once.
  private static table: Record<string, ProtectedObject> | null = null;

  /**
   * Every object's protected fields, as the model states them.
   *
   * @returns by object id
   */
  static objects(): Record<string, ProtectedObject> {
    log.debug("Entering ProtectedFields.objects().");
    if (!ProtectedFields.table) {
      ProtectedFields.table = ModelTables.file('directory.protected.json');
    }
    log.debug("Leaving ProtectedFields.objects().");
    return ProtectedFields.table || {};
  }

  /**
   * The protected attribute names of the objects filed under a DN's
   * container, lower-cased. People and service accounts share `ou=users`,
   * and an entry under `ou=users` takes the person's list.
   *
   * @param dn - the entry's DN
   * @returns the names, empty when its container's objects mark none
   */
  static namesFor(dn: string): string[] {
    log.debug("Entering ProtectedFields.namesFor().");
    // The parent's first RDN: the text after the first comma no backslash
    // escapes (RFC 4514 section 2.4), so a name holding `\,` is not cut.
    const text = String(dn || '');
    let cut = -1;
    for (let i = 0; i < text.length; i += 1) {
      if (text[i] === '\\') {
        i += 1;
      } else if (text[i] === ',') {
        cut = i;
        break;
      }
    }
    const rest = cut < 0 ? '' : text.slice(cut + 1);
    const parent = (rest.split(',')[0] || '').replace(/\s+/g, '')
      .toLowerCase();
    const objects = ProtectedFields.objects();
    const names: string[] = [];
    Object.keys(objects).forEach(function (id) {
      const object = objects[id];
      const container = String(object.container || '').toLowerCase();
      // The operational object has no container: its fields are on
      // every entry.
      if (container !== '' && container !== parent) {
        return;
      }
      object.fields.forEach(function (field) {
        const lower = field.name.toLowerCase();
        if (names.indexOf(lower) < 0) {
          names.push(lower);
        }
      });
    });
    log.debug("Leaving ProtectedFields.namesFor(). " + names.length);
    return names;
  }

  /**
   * One object's protected attribute names, lower-cased.
   *
   * @param id - the object id, such as `person`
   * @returns the names, empty for an object that marks none
   */
  static namesOfObject(id: string): string[] {
    log.debug("Entering ProtectedFields.namesOfObject(). " + id);
    const object = ProtectedFields.objects()[id];
    const names = object ? object.fields.map(function (field) {
      return field.name.toLowerCase();
    }) : [];
    log.debug("Leaving ProtectedFields.namesOfObject(). " + names.length);
    return names;
  }

  /**
   * Whether one attribute of an entry is protected.
   *
   * @param dn - the entry's DN
   * @param name - the attribute, in any case
   * @returns true when it is
   */
  static isProtected(dn: string, name: string): boolean {
    log.debug("Entering ProtectedFields.isProtected().");
    const answer = ProtectedFields.namesFor(dn)
      .indexOf(String(name || '').toLowerCase()) >= 0;
    log.debug("Leaving ProtectedFields.isProtected(). " + answer);
    return answer;
  }

  // A value as compared: a DN's spaces after its commas and case do not
  // make it another value, and nor does the case of a name.
  private static comparable(value: unknown): string {
    return String(value == null ? '' : value).trim()
      .replace(/\s*,\s*/g, ',').toLowerCase();
  }

  // One attribute's values from an attribute map, whatever case its key is.
  private static valuesIn(attributes: Record<string, unknown> | null,
                          lower: string): string[] {
    const out: string[] = [];
    Object.keys(attributes || {}).forEach(function (key) {
      if (key.toLowerCase() !== lower) {
        return;
      }
      const held = (attributes as Record<string, unknown>)[key];
      (Array.isArray(held) ? held : [held]).forEach(function (one) {
        if (one !== undefined && one !== null && String(one) !== '') {
          out.push(ProtectedFields.comparable(one));
        }
      });
    });
    return out;
  }

  /**
   * The protected fields one write changes: each whose SET of values
   * differs between before and after. Writing back the values an attribute
   * already holds, in another order or case, changes nothing.
   *
   * @param dn - the entry's DN
   * @param before - its attributes before the write
   * @param after - its attributes after it
   * @returns the attribute names, lower-cased
   */
  static changed(dn: string, before: Record<string, unknown> | null,
                 after: Record<string, unknown> | null): string[] {
    log.debug("Entering ProtectedFields.changed().");
    const out = ProtectedFields.namesFor(dn).filter(function (lower) {
      const was = ProtectedFields.valuesIn(before, lower);
      const now = ProtectedFields.valuesIn(after, lower);
      return was.length !== now.length ||
        was.some(function (one) {
          return now.indexOf(one) < 0;
        }) ||
        now.some(function (one) {
          return was.indexOf(one) < 0;
        });
    });
    log.debug("Leaving ProtectedFields.changed(). " + out.join(','));
    return out;
  }

  /**
   * Runs a write in which the door's own code filled the named fields where
   * the entry held none (see `filled`).
   *
   * @param names - the fields the door filled
   * @param fn - the write
   * @returns what the write returns
   */
  static filling<T>(names: string[], fn: () => T): T {
    log.debug("Entering ProtectedFields.filling(). " + names.join(','));
    log.debug("Leaving ProtectedFields.filling().");
    return filled.run(names.map(function (one) {
      return String(one).toLowerCase();
    }), fn);
  }

  /**
   * Which of the attributes a write names nobody may write.
   *
   * @param types - the attribute types, any case, with or without options
   * @returns those that are, lower-cased
   */
  static appendOnlyIn(types: string[]): string[] {
    log.debug("Entering ProtectedFields.appendOnlyIn().");
    const out = (types || []).map(function (type) {
      return String(type || '').split(';')[0].trim().toLowerCase();
    }).filter(function (type) {
      return APPEND_ONLY.indexOf(type) >= 0;
    });
    log.debug("Leaving ProtectedFields.appendOnlyIn(). " + out.length);
    return out;
  }

  /**
   * Runs the register's own act that adds a value to a field no door writes.
   *
   * @param fn - the write
   * @returns what the write returns
   */
  static appending<T>(fn: () => T): T {
    log.debug("Entering ProtectedFields.appending().");
    log.debug("Leaving ProtectedFields.appending().");
    return appends.run(true, fn);
  }

  // The append-only fields a write changes in a way nobody may. Values are
  // compared as they are: another case is another schema.
  private static appendOnlyChanged(before: Record<string, unknown>,
      after: Record<string, unknown> | null): string[] {
    log.debug("Entering ProtectedFields.appendOnlyChanged().");
    const raw = function (attributes: Record<string, unknown> | null,
                          lower: string): string[] {
      const key = Object.keys(attributes || {}).filter(function (one) {
        return one.toLowerCase() === lower;
      })[0];
      const held = key ? (attributes as Record<string, unknown>)[key] : [];
      return (Array.isArray(held) ? held : [held]).map(String);
    };
    const out = APPEND_ONLY.filter(function (lower) {
      const was = raw(before, lower);
      const now = raw(after, lower);
      return was.some(function (one) {
        return now.indexOf(one) < 0;
      }) || (now.length !== was.length && appends.getStore() !== true);
    });
    log.debug("Leaving ProtectedFields.appendOnlyChanged(). " + out.length);
    return out;
  }

  /**
   * Runs a door's work with the principal it states.
   *
   * @param principal - who is writing
   * @param fn - the work
   * @returns what the work returns
   */
  static as<T>(principal: WritePrincipal, fn: () => T): T {
    log.debug("Entering ProtectedFields.as(). " + principal.door);
    log.debug("Leaving ProtectedFields.as().");
    return current.run(principal, fn);
  }

  /**
   * Runs the directory's own consequence of a door's act (a delete taking a
   * DN out of its groups, a rename following it there) with no principal.
   *
   * @param fn - the work
   * @returns what the work returns
   */
  static asDirectory<T>(fn: () => T): T {
    log.debug("Entering ProtectedFields.asDirectory().");
    log.debug("Leaving ProtectedFields.asDirectory().");
    return current.run(null, fn);
  }

  /**
   * The principal of the write in progress, or null for the service's own.
   *
   * @returns the principal
   */
  static principal(): WritePrincipal | null {
    log.debug("Entering ProtectedFields.principal().");
    const held = current.getStore() || null;
    log.debug("Leaving ProtectedFields.principal().");
    return held;
  }

  /**
   * Whether a principal holds ADMIN_WRITE now. A check that throws holds
   * nobody: this is a refusal, and it does not open because a roster could
   * not be read.
   *
   * @param principal - who is writing
   * @returns true when they hold it
   */
  static holds(principal: WritePrincipal): boolean {
    log.debug("Entering ProtectedFields.holds().");
    let answer = false;
    try {
      answer = principal.holdsAdminWrite() === true;
    } catch (e) {
      log.debug("Caught in ProtectedFields.holds(): " +
                ((e && e.message) || e));
      answer = false;
    }
    log.debug("Leaving ProtectedFields.holds(). " + answer);
    return answer;
  }

  /**
   * The sentence a refusal says, the same at every door.
   *
   * @param who - the principal's name
   * @param dn - the entry
   * @param fields - the protected fields the write would change
   * @returns the sentence
   */
  static sentence(who: string, dn: string, fields: string[]): string {
    log.debug("Entering ProtectedFields.sentence().");
    log.debug("Leaving ProtectedFields.sentence().");
    return (who ? '"' + who + '"' : 'This caller') + ' may not change ' +
      fields.join(', ') + ' on ' + dn + ': ' +
      (fields.length > 1 ? 'they are protected fields' :
                           'it is a protected field') +
      ', which only a principal holding ADMIN_WRITE in this realm (or a ' +
      'token carrying admin:write) may update. Creating an entry is not ' +
      'this rule.';
  }

  /**
   * Whether a principal's narrower grant (`mayChange`) covers one change.
   * A grant that throws covers nothing.
   *
   * @param principal - the principal
   * @param dn - the entry's DN
   * @param fields - the protected fields the write changes, lower-cased
   * @returns true when the door's grant covers exactly this change
   */
  static mayChange(principal: WritePrincipal, dn: string,
                   fields: string[]): boolean {
    log.debug("Entering ProtectedFields.mayChange().");
    let answer = false;
    if (typeof principal.mayChange === 'function') {
      try {
        answer = principal.mayChange(String(dn), fields.slice(0)) === true;
      } catch (e) {
        log.debug("Caught in ProtectedFields.mayChange(): " +
                  ((e && e.message) || e));
        answer = false;
      }
    }
    log.debug("Leaving ProtectedFields.mayChange(). " + answer);
    return answer;
  }

  /**
   * A store's question before it writes a setting, a policy, a role or the
   * members of a group: whether the principal in progress is refused it. A
   * write with no principal is the service's own.
   *
   * @param asked - what is written
   * @returns the refusal with its code, or null
   */
  static limitRefusal(asked: LimitAsked):
      { ok: false, errors: string[] } | null {
    log.debug("Entering ProtectedFields.limitRefusal(). " + asked.write);
    const principal = ProtectedFields.principal();
    const refused = principal && principal.limits
      ? principal.limits(asked) : null;
    if (refused && principal) {
      principal.refused = principal.refused || { fields: [],
        dn: asked.group ? asked.group.dn : '',
        sentence: refused.errors.join(' '), answer: refused };
    }
    log.debug("Leaving ProtectedFields.limitRefusal(). " + !!refused);
    return refused;
  }

  /**
   * The directory's question where it writes or deletes an application's
   * entry: whether the principal in progress is refused this one. A write
   * with no principal is the service's own.
   *
   * @param dn - the entry
   * @param act - what is done to it
   * @param clients - the client ids it has, and those it would have
   * @returns the refusal, or null
   */
  static applicationRefusal(dn: string, act: 'create' | 'update' | 'delete',
                            clients: string[]):
      { ok: false, errors: string[] } | null {
    log.debug("Entering ProtectedFields.applicationRefusal(). " + act);
    const principal = ProtectedFields.principal();
    const refused = principal && principal.applicationRefusal
      ? principal.applicationRefusal(String(dn), act, clients) : null;
    if (refused && principal) {
      principal.refused = principal.refused || { fields: [], dn: String(dn),
        sentence: refused.errors.join(' '), answer: refused };
      log.info('protected-fields: refusing ' + principal.door + ' ' +
               (principal.who || '(nobody)') + ' to ' + act + ' ' + dn + '.');
    }
    log.debug("Leaving ProtectedFields.applicationRefusal(). " + !!refused);
    return refused;
  }

  /**
   * The directory's question at a write that replaces an existing entry or
   * writes one of its attributes: the protected fields it changes, when the
   * principal in progress does not hold ADMIN_WRITE. Null when it may.
   *
   * @param dn - the entry's DN
   * @param before - its attributes before the write; null for a create
   * @param after - its attributes after it
   * @returns `{ who, door, fields, sentence }`, or null
   */
  static refusal(dn: string, before: Record<string, unknown> | null,
                 after: Record<string, unknown> | null): {
      who: string; door: string; fields: string[]; sentence: string;
    } | null {
    log.debug("Entering ProtectedFields.refusal().");
    const principal = ProtectedFields.principal();
    // Before anything else, and for the service's own writes too.
    const kept = before ? ProtectedFields.appendOnlyChanged(before, after)
      : [];
    if (kept.length) {
      log.warn(errorCodes.tag('STS-AGENT-0858') + 'protected-fields: ' +
               'refusing a change to ' + kept.join(', ') + ' on ' + dn + '.');
      log.debug("Leaving ProtectedFields.refusal(). Append-only.");
      return { who: principal ? principal.who : '',
               door: principal ? principal.door : 'the service',
               fields: kept, sentence: 'Nobody changes or removes ' +
                 kept.join(', ') + '. Register a new version instead.' };
    }
    if (!principal || !before) {
      log.debug("Leaving ProtectedFields.refusal(). The service's own, or " +
                "a create.");
      return null;
    }
    const derived = filled.getStore() || [];
    const fields = ProtectedFields.changed(dn, before, after)
      .filter(function (name) {
        return derived.indexOf(name) < 0 ||
          ProtectedFields.valuesIn(before, name).length > 0;
      });
    // A GROUP GIVES RIGHTS THROUGH WHO IS IN IT (#3028).
    const limited = fields.length && GROUP_CONTAINER.test(String(dn))
      ? ProtectedFields.limitRefusal({ write: 'entry', group: {
        dn: String(dn), members: ProtectedFields.valuesIn(after, 'member') } })
      : null;
    if (limited) {
      log.debug("Leaving ProtectedFields.refusal(). It limits agents.");
      return { who: principal.who, door: principal.door, fields: fields,
               sentence: limited.errors.join(' ') };
    }
    if (!fields.length || ProtectedFields.holds(principal) ||
        ProtectedFields.mayChange(principal, dn, fields)) {
      log.debug("Leaving ProtectedFields.refusal(). Allowed.");
      return null;
    }
    if (!principal.refused) {
      principal.refused = { fields: fields, dn: String(dn),
        sentence: ProtectedFields.sentence(principal.who, dn, fields) };
    }
    log.info('protected-fields: refusing ' + principal.door + ' ' +
             (principal.who || '(nobody)') + ' a change to ' +
             fields.join(', ') + ' on ' + dn + '.');
    log.debug("Leaving ProtectedFields.refusal(). Refused.");
    return { who: principal.who, door: principal.door, fields: fields,
             sentence: ProtectedFields.sentence(principal.who, dn, fields) };
  }
}

export = ProtectedFields;
