// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_operations.ts
//
// ---------------------------------------------------------------------------
// WHAT AN AGENT MAY NEVER DO, AND WHAT IT MAY DO ALONE (#3028, section 23).
//
// Two lists, as they are written down. Neither is a decision:
//
//   * THE NEVER LIST: operations and resources. The realm has one
//     (`agents.neverOperations`, `agents.neverResources`) and so may each
//     agent. The boundary policy (`xacml/agent_boundary.ts`) refuses what is
//     on the realm's or on any agent's of the chain.
//   * THE CLASSES: `operation=class`, the class one of `read`, `reversible`
//     and `consequential`. The realm's say what an operation is
//     (`agents.operationClasses`); an agent's and a delegation's are asked as
//     well, so they can only be stricter. An operation the realm gives no
//     class is `unclassified`. The agent authorization policy
//     (`xacml/agent_class_rule.ts`) says which classes run alone.
//
// AN AGENT HOST MAY CLASS OPERATIONS OF ITS OWN, OVER THE REALM'S (#3584,
// rcbj 2026-12-29). Its entry for an operation REPLACES the realm's entry
// for that operation, for the agents on it, and an operation it does not
// name keeps the realm's class. That is a LAYER: the realm's table with the
// host's entries in place of the realm's for the operations it names. In a
// chain the operation is looked up in the layer of every agent's every host,
// and in the realm's own table for an agent on no host, and THE STRICTEST
// DECIDES: every class any layer gives counts, and an operation one layer
// names and another does not is `unclassified` there, so a host lower in a
// chain never relaxes what one above it said. `forChain()` is the ONE
// resolver of those layers; every reader of the classes asks it, with the
// hosts of the chain it is about (`agent_question.ts`'s `classesFor()`, or
// `gather()`'s facts), and a reader with no chain asks it with none, which
// is the realm's layer. `tests/agent_host_classes.js` holds that no other
// module reads `agents.operationClasses`.
//
// WHAT CANNOT BE READ THROWS, and the caller refuses. A list that was written
// and is not understood is never an empty one: both lists take something
// away, so an empty one would give.
//
// AN OPERATION IS COMPARED WITHOUT ITS CASE, in both lists. `Delete` that
// was not found as `delete` would be an operation nobody forbade.
//
// A LIBRARY. It registers no route and keeps nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');

type Json = any;

/** One class somebody gave one operation. */
interface OperationClass {
  // `realm`, or the agent or the delegation that says it.
  from: string;
  operation: string;
  of: string;
}

/** The classes one agent host stores, by its id (#3584). */
interface HostClasses {
  id: string;
  // `operation=class`, as stored; absent or empty inherits the realm's.
  classes: unknown;
}

/** What is forbidden, as written. */
interface Forbidden {
  operations: string[];
  resources: string[];
}

const CLASSES = Object.freeze(['read', 'reversible', 'consequential']);

/** What an operation is that the realm gives no class. */
const UNCLASSIFIED = 'unclassified';

const REALM = 'realm';

/** What a host's own class is said to be from: `host:<id>` (#3584). */
const HOST_PREFIX = 'host:';

/** A host whose stored classes cannot be read (#3584). */
const HOST_UNREADABLE_CODE = 'STS-AGENT-1011';

const MOST = 64;
const LONGEST = 1024;

const CONTROL = /[\u0000-\u001F\u007F]/;

/**
 * The never list and the classes, read and checked.
 */
class AgentOperations {
  static readonly CLASSES = CLASSES;
  static readonly UNCLASSIFIED = UNCLASSIFIED;
  static readonly REALM = REALM;
  static readonly HOST_PREFIX = HOST_PREFIX;
  static readonly HOST_UNREADABLE_CODE = HOST_UNREADABLE_CODE;

  /**
   * Whether a class is of a LAYER, the realm's or a host's, rather than an
   * agent's or a delegation's, which only add to it.
   *
   * @param from - whose class it is
   * @returns whether it is
   */
  static isBase(from: string): boolean {
    // Asked of every class of every question: no Entering/Leaving pair,
    // which would drown the log.
    return from === REALM || String(from || '').indexOf(HOST_PREFIX) === 0;
  }

  /**
   * One stored list as classes.
   *
   * @param from - whose list it is
   * @param list - `operation=class` entries
   * @returns the classes
   * @throws when an entry is not one
   */
  static classesOf(from: string, list: unknown): OperationClass[] {
    helpers.log.debug("Entering AgentOperations.classesOf().");
    const out = AgentOperations.texts(list).map(function (entry) {
      const cut = entry.lastIndexOf('=');
      const operation = entry.slice(0, Math.max(cut, 0)).trim();
      const of = entry.slice(cut + 1).trim().toLowerCase();
      if (!operation || CLASSES.indexOf(of) < 0) {
        throw new Error('"' + entry.slice(0, 80) + '" is not an operation, ' +
          '= and one of ' + CLASSES.join(', '));
      }
      return { from: from, operation: operation, of: of };
    });
    helpers.log.debug("Leaving AgentOperations.classesOf(). " + out.length);
    return out;
  }

  /**
   * A stored never list.
   *
   * @param operations - the operations
   * @param resources - the resources
   * @returns the list
   * @throws when an entry is not text
   */
  static forbiddenOf(operations: unknown, resources: unknown): Forbidden {
    helpers.log.debug("Entering AgentOperations.forbiddenOf().");
    const out = { operations: AgentOperations.texts(operations),
                  resources: AgentOperations.texts(resources) };
    helpers.log.debug("Leaving AgentOperations.forbiddenOf().");
    return out;
  }

  // The entries of one list. Nothing stored is none; anything that is not a
  // list of clean text is not a list.
  private static texts(list: unknown): string[] {
    helpers.log.debug("Entering AgentOperations.texts().");
    if (list !== undefined && list !== null && !Array.isArray(list)) {
      throw new Error('a list of operations or resources is not a list');
    }
    const out = ((list || []) as unknown[]).map(function (one) {
      const text = typeof one === 'string' ? one.trim() : '';
      if (!text || CONTROL.test(text)) {
        throw new Error('a list of operations or resources has an entry ' +
                        'that is not text');
      }
      return text;
    });
    helpers.log.debug("Leaving AgentOperations.texts(). " + out.length);
    return out;
  }

  /**
   * What the ambient realm says.
   *
   * @returns its never list and its classes
   * @throws when a setting cannot be read
   */
  static ofRealm(): { forbidden: Forbidden, classes: OperationClass[] } {
    helpers.log.debug("Entering AgentOperations.ofRealm().");
    const config = require('./config');
    const read = function (key: string): string[] {
      const value = config.value(key);
      if (!Array.isArray(value)) {
        throw new Error('the setting ' + key + ' could not be read');
      }
      return value;
    };
    const out = {
      forbidden: AgentOperations.forbiddenOf(read('agents.neverOperations'),
                                             read('agents.neverResources')),
      // The realm's layer: the resolver asked about no chain.
      classes: AgentOperations.forChain([])
    };
    helpers.log.debug("Leaving AgentOperations.ofRealm().");
    return out;
  }

  /**
   * The realm's own table, as the setting stores it.
   *
   * @returns its classes
   * @throws when the setting cannot be read
   */
  private static realmTable(): OperationClass[] {
    helpers.log.debug("Entering AgentOperations.realmTable().");
    const value = require('./config').value('agents.operationClasses');
    if (!Array.isArray(value)) {
      throw new Error('the setting agents.operationClasses could not be ' +
                      'read');
    }
    const out = AgentOperations.classesOf(REALM, value);
    helpers.log.debug("Leaving AgentOperations.realmTable(). " + out.length);
    return out;
  }

  /**
   * ONE HOST'S LAYER (#3584): the realm's table, with the host's entry in
   * place of the realm's for each operation the host names.
   *
   * @param realm - the realm's table
   * @param host - the host's stored classes
   * @returns the layer
   * @throws, marked STS-AGENT-1011, when the host's classes are not ones
   */
  private static layerOf(realm: OperationClass[],
      host: HostClasses): OperationClass[] {
    helpers.log.debug("Entering AgentOperations.layerOf().");
    let own: OperationClass[];
    try {
      own = AgentOperations.classesOf(HOST_PREFIX + String(host.id),
                                      host.classes);
    } catch (e) {
      helpers.log.debug("Caught in AgentOperations.layerOf(): " +
        ((e && (e as Error).message) || e));
      const problem = new Error('the operation classes of the agent host ' +
        String(host.id).slice(0, 80) + ' could not be read');
      errorCodes.mark(problem, HOST_UNREADABLE_CODE);
      helpers.log.debug("Leaving AgentOperations.layerOf(). Unread.");
      throw problem;
    }
    const named = new Set(own.map((one) => one.operation.toLowerCase()));
    const out = realm.filter((one) =>
      !named.has(one.operation.toLowerCase())).concat(own);
    helpers.log.debug("Leaving AgentOperations.layerOf(). " + out.length);
    return out;
  }

  /**
   * THE ONE RESOLVER OF THE CLASSES OF A CHAIN (#3584): every class the
   * layer of each agent of the chain gives, the strictest deciding. An agent
   * on hosts is looked up on each of them; one on none, in the realm's own
   * table. Where the layers differ about whether an operation has a class at
   * all, it is `unclassified` too. No chain at all is the realm's layer.
   *
   * The cost is one layer for each host, each host once, so it is bounded
   * by the hosts of the chain, which the delegation depth bounds; nothing is
   * read here but the realm's setting.
   *
   * @param places - for each agent of the chain, its hosts' stored classes;
   *   an empty list is an agent on no host
   * A HOST THAT ONLY ADDS (#3589). A host's classes reach only the agents
   * holding an ACTIVE credential on it: those are its places. Any other
   * host the question knows of, the one a door names and those of a
   * credential that is revoked or suspended, is in `adding`: its own
   * entries are put beside the layers, never in place of one, so it can
   * make an operation need more and never less. An operation it names that
   * some layer does not is `unclassified` there too.
   *
   * @param realm - the realm's table, where the caller has read it
   * @param adding - the hosts whose own entries only add
   * @returns the classes, each from `realm` or `host:<id>`
   * @throws when the realm's setting or a host's classes cannot be read
   */
  static forChain(places: HostClasses[][], realm?: OperationClass[],
      adding?: HostClasses[]): OperationClass[] {
    helpers.log.debug("Entering AgentOperations.forChain(). " +
      places.length);
    const table = realm || AgentOperations.realmTable();
    const layered = AgentOperations.layered(places, table);
    const extra = (adding || []).filter((host) => !!String(host.id || ''));
    if (!extra.length) {
      helpers.log.debug("Leaving AgentOperations.forChain(). " +
        layered.length);
      return layered;
    }
    const out = layered.slice();
    const known = new Set(out.filter((one) => AgentOperations.isBase(
      one.from)).map((one) => one.operation.toLowerCase()));
    const done = new Set<string>();
    extra.forEach(function (host) {
      const key = String(host.id).toLowerCase();
      if (done.has(key)) {
        return;
      }
      done.add(key);
      const own = AgentOperations.layerOf(table, host).filter((one) =>
        one.from === HOST_PREFIX + String(host.id));
      own.forEach(function (one) {
        out.push(one);
        if (!known.has(one.operation.toLowerCase())) {
          // No layer classes it: it stays unclassified beside this.
          known.add(one.operation.toLowerCase());
          out.push({ from: REALM, operation: one.operation,
                     of: UNCLASSIFIED });
        }
      });
    });
    helpers.log.debug("Leaving AgentOperations.forChain(). " + out.length);
    return out;
  }

  // The layers of the places, unioned: `forChain()` without its adding
  // hosts.
  private static layered(places: HostClasses[][],
      table: OperationClass[]): OperationClass[] {
    helpers.log.debug("Entering AgentOperations.layered(). " +
      places.length);
    const layers: OperationClass[][] = [];
    const seen = new Set<string>();
    let bare = places.length === 0;
    places.forEach(function (place) {
      if (!place.length) {
        bare = true;
      }
      place.forEach(function (host) {
        const key = String(host.id || '').toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          layers.push(AgentOperations.layerOf(table, host));
        }
      });
    });
    if (bare) {
      layers.unshift(table);
    }
    if (layers.length === 1) {
      helpers.log.debug("Leaving AgentOperations.layered(). One layer.");
      return layers[0];
    }
    const out: OperationClass[] = [];
    const spelt = new Map<string, string>();
    layers.forEach(function (layer) {
      layer.forEach(function (one) {
        const key = one.operation.toLowerCase();
        if (!spelt.has(key)) {
          spelt.set(key, one.operation);
        }
        out.push(one);
      });
    });
    // An operation one layer classes and another does not is unclassified
    // in the other, and that counts too.
    spelt.forEach(function (operation, key) {
      if (layers.some((layer) => !layer.some((one) =>
        one.operation.toLowerCase() === key))) {
        out.push({ from: REALM, operation: operation, of: UNCLASSIFIED });
      }
    });
    helpers.log.debug("Leaving AgentOperations.layered(). " + out.length);
    return out;
  }

  /**
   * The classes of one operation: every one somebody gave it, and
   * `unclassified` where the realm gave none.
   *
   * @param classes - every class of the request
   * @param operation - the operation
   * @returns the words, never empty
   */
  static wordsFor(classes: OperationClass[], operation: string): string[] {
    helpers.log.debug("Entering AgentOperations.wordsFor().");
    const key = operation.trim().toLowerCase();
    const mine = classes.filter(function (one) {
      return one.operation.toLowerCase() === key;
    });
    const out = mine.map(function (one) {
      return one.of;
    });
    // No layer gave it one: neither the realm nor a host of the chain.
    if (!mine.some((one) => AgentOperations.isBase(one.from))) {
      out.push(UNCLASSIFIED);
    }
    helpers.log.debug("Leaving AgentOperations.wordsFor(). " + out.join());
    return out.filter((one, i) => out.indexOf(one) === i);
  }

  /**
   * The operation a scope names, judged by that operation's class wherever
   * a scope is issued to an agent (#3028): the name of the permission an
   * application maps it to (by its whole identifier, or by its bare name
   * under an audience's permission base), or the scope itself where the
   * delegation lists it as an operation or the realm gave it a class.
   * Where the classes cannot be read, every scope names one, so it is
   * decided rather than issued.
   *
   * THE CLASSES ARE THE CHAIN'S (#3584): `classes` is what `forChain()`
   * gave for the chain the token is for, so an operation a host of it
   * classes is one there; null is classes that could not be read. Left out,
   * it is the realm's layer, for a caller that has no chain.
   *
   * @param scope - one scope
   * @param opts - the delegation's `operations`, the token's `audiences`,
   *   and the chain's `classes`
   * @returns the operation, or '' for a scope that names none
   */
  static scopeOperation(scope: string, opts: { operations?: unknown,
      audiences?: string[], classes?: OperationClass[] | null }): string {
    helpers.log.debug("Entering AgentOperations.scopeOperation().");
    const wanted = String(scope || '').trim();
    let classified: string[];
    try {
      if (opts.classes === null) {
        throw new Error('the classes of the chain could not be read');
      }
      classified = (opts.classes || AgentOperations.forChain([]))
        .filter((one) => AgentOperations.isBase(one.from))
        .map(function (one) {
          return one.operation.toLowerCase();
        });
    } catch (e) {
      helpers.log.debug("Caught in AgentOperations.scopeOperation(): " +
        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving AgentOperations.scopeOperation(). Unread.");
      return wanted;
    }
    const applications = require('./applications');
    const found = [wanted].concat((opts.audiences || []).map(function (one) {
      const app = applications.forAudience(one);
      const base = app ? applications.permissionBaseOf(
        (app.fields || {}).oauthPermissionBaseUri) : '';
      return base ? base + wanted : '';
    }).filter(Boolean)).map(function (one) {
      return applications.forPermission(one);
    }).filter(Boolean)[0];
    const listed = (Array.isArray(opts.operations) ? opts.operations : [])
      .map(function (one: unknown) {
        return String(one).trim().toLowerCase();
      });
    const key = wanted.toLowerCase();
    const out = found ? String(found.name)
      : (listed.indexOf(key) >= 0 || classified.indexOf(key) >= 0 ? wanted
        : '');
    helpers.log.debug("Leaving AgentOperations.scopeOperation(). " + out);
    return out;
  }

  /**
   * The identifiers of the application permissions a scope or an operation
   * is: the value itself where an application declares it, and the value
   * under the permission base of each application one of the addresses is
   * at (`applicationAt()`). An identifier names ONE API's permission, so a
   * never list entry written as one bars that permission however it is
   * asked for, and not another API's of the same name (rcbj, 2026-12-29).
   *
   * A register that cannot be read throws, and the caller refuses.
   *
   * @param value - one scope, or one operation
   * @param addresses - where it is asked for
   * @param apps - the application each address is at, kept for one ask so
   *   an address is resolved once however many values are asked about it
   * @returns the identifiers, each once; none for a value that names none
   */
  static permissionIdsAt(value: string, addresses: string[],
      apps: Map<string, Json | null> = new Map()): string[] {
    helpers.log.debug("Entering AgentOperations.permissionIdsAt().");
    const wanted = String(value || '').trim();
    const applications = require('./applications');
    const out: string[] = [];
    const take = function (id: string): void {
      // Exactly first; then with the host folded (`addressKey()`).
      const found = id ? (applications.forPermission(id) ||
        applications.forPermissionKey(id)) : null;
      const named = found ? String(found.id || id) : '';
      if (named && out.indexOf(named) < 0) {
        out.push(named);
      }
    };
    if (wanted) {
      take(wanted);
      addresses.forEach(function (address: string) {
        let app = apps.get(address);
        if (app === undefined) {
          app = AgentOperations.applicationAt(address);
          apps.set(address, app);
        }
        const base = app ? applications.permissionBaseOf(
          (app.fields || {}).oauthPermissionBaseUri) : '';
        take(base ? base + wanted : '');
      });
    }
    helpers.log.debug("Leaving AgentOperations.permissionIdsAt(). " +
                      out.length);
    return out;
  }

  /**
   * The application an address is at: the one whose `oauthAudience` or
   * permission base it is, or, for a resource beneath an API
   * (`https://api.example/records/42`), the one at the longest prefix of
   * its path that is either, the bare origin (`https://api.example`, no `/`)
   * last; at each prefix exactly, then with its host folded, before the
   * next shorter one. The address is read as `plainAddress()` writes it,
   * and each prefix is tried with and without a trailing `/`.
   *
   * An audience is matched EXACTLY, as `forAudience()` matches it everywhere
   * else, so each prefix is tried under the origin as the address wrote it
   * (its host in its own case) as well as under the URL parser's (the host
   * in lower case): `https://Upper.example/api/r` is beneath an API
   * registered as `https://Upper.example/api`, and beneath one registered as
   * `https://upper.example/api` too. Each prefix is four lookups by key, so
   * the cost is bounded by the number of its path segments.
   *
   * @param address - an audience, a resource or a location
   * @returns the application's view, or null
   */
  static applicationAt(address: string): Json | null {
    helpers.log.debug("Entering AgentOperations.applicationAt().");
    const applications = require('./applications');
    const raw = String(address || '').trim();
    const plain = AgentOperations.plainAddress(raw);
    // The prefixes, longest first, each one a group: the address as given,
    // then for each shorter path its spellings under the origin as written
    // and the parser's, with and without a trailing `/`.
    const groups: string[][] = [[raw]];
    if (plain) {
      const url = new URL(plain);
      const origins = [AgentOperations.writtenOrigin(raw), url.origin]
        .filter((one, i, all) => !!one && all.indexOf(one) === i);
      const segments = url.pathname.split('/').filter(Boolean);
      for (let n = segments.length; n >= 0; n--) {
        const path = n ? '/' + segments.slice(0, n).join('/') : '';
        const group: string[] = [];
        origins.forEach(function (origin) {
          group.push(origin + path, origin + path + '/');
        });
        groups.push(group);
      }
    }
    // At EACH prefix, exactly first (the written case before the parser's),
    // and then with the host folded (`applications.addressKey()`: its case,
    // its default port and a trailing dot), before a shorter prefix is
    // tried: the API nearest the address wins, and at one prefix the API
    // registered as written wins over one only a folded key names.
    const seen = new Set<string>();
    let out: Json | null = null;
    for (const group of groups) {
      const fresh = group.filter((one) => !!one && !seen.has(one));
      fresh.forEach((one) => seen.add(one));
      for (const one of fresh) {
        out = applications.forAudience(one) ||
          applications.forPermissionBase(one) || null;
        if (out) {
          break;
        }
      }
      for (const one of out ? [] : fresh) {
        out = applications.forAudienceKey(one) ||
          applications.forPermissionBaseKey(one) || null;
        if (out) {
          break;
        }
      }
      if (out) {
        break;
      }
    }
    helpers.log.debug("Leaving AgentOperations.applicationAt(). " + !!out);
    return out;
  }

  /**
   * The origin of an address as it was written: its scheme and authority
   * without user information, in the case the address gave them, where a
   * URL parser writes the host in lower case. An audience and a permission
   * identifier are matched exactly, so an API registered with a host in
   * capitals is found first under this one. '' for what is not an address,
   * and for one whose written origin is not the parser's but for case.
   *
   * @param value - the value
   * @returns the origin, or ''
   */
  static writtenOrigin(value: string): string {
    helpers.log.debug("Entering AgentOperations.writtenOrigin().");
    const text = String(value || '').trim();
    const found = text.match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i);
    const written = found ? found[0].replace(/\/\/[^/@]*@/, '//') : '';
    // Only where it is the parser's origin but for case. A parser reads a
    // `\` as a `/`, so `https://y.example\@x.example/z` is y.example to it,
    // while the text read as user information and a host names x.example.
    // Whatever else differs (a default port, a trailing dot) is found by the
    // folded lookups instead.
    const plain = written ? AgentOperations.plainAddress(text) : '';
    const out = plain &&
      new URL(plain).origin === written.toLowerCase() ? written : '';
    helpers.log.debug("Leaving AgentOperations.writtenOrigin().");
    return out;
  }

  /**
   * `plainAddress()` with the origin as it was written (`writtenOrigin()`):
   * `https://Upper.example/perms/shred?v=1` is
   * `https://Upper.example/perms/shred`. '' for what is not an address.
   *
   * @param value - the value
   * @returns the address, or ''
   */
  static writtenAddress(value: string): string {
    helpers.log.debug("Entering AgentOperations.writtenAddress().");
    const plain = AgentOperations.plainAddress(value);
    const origin = AgentOperations.writtenOrigin(value);
    const out = plain && origin ?
      origin + plain.slice(new URL(plain).origin.length) : plain;
    helpers.log.debug("Leaving AgentOperations.writtenAddress().");
    return out;
  }

  /**
   * An address without its fragment, query and user information, and with
   * each run of `/` in its path made one, as a URL parser writes it; '' for
   * what is not an address. An escaped `/` (`%2F`) is not a separator and
   * stays as it is.
   *
   * @param value - the value
   * @returns the address, or ''
   */
  static plainAddress(value: string): string {
    helpers.log.debug("Entering AgentOperations.plainAddress().");
    let out = '';
    const text = String(value || '').trim();
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
      try {
        const url = new URL(text);
        url.hash = '';
        url.search = '';
        url.username = '';
        url.password = '';
        url.pathname = url.pathname.replace(/\/{2,}/g, '/');
        out = url.href;
      } catch (e) {
        // Not an address after all: it is compared as it was written.
        helpers.log.debug("Caught in AgentOperations.plainAddress(): " +
          ((e && (e as Error).message) || e));
      }
    }
    helpers.log.debug("Leaving AgentOperations.plainAddress().");
    return out;
  }

  /**
   * A value in every spelling it is compared in: without its case, and for
   * an address as a URL parser writes it, with the escapes of ordinary
   * characters read. `https://a.example:443/%61` is `https://a.example/a`.
   *
   * @param value - an operation, or a resource
   * @returns the spellings, each once
   */
  static spellings(value: string): string[] {
    // Once for each value of a question, so it has no Entering/Leaving pair.
    const out = [value.trim().toLowerCase()];
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value.trim())) {
      try {
        const href = new URL(value.trim()).href.replace(/%([0-9a-f]{2})/gi,
          function (whole: string, hex: string): string {
            const one = String.fromCharCode(parseInt(hex, 16));
            return /[a-z0-9._~-]/i.test(one) ? one : whole;
          });
        out.push(href.toLowerCase(), href.toLowerCase().replace(/\/$/, ''));
      } catch (e) {
        // Not an address after all: it is compared as it was written.
        helpers.log.debug("Caught in AgentOperations.spellings(): " +
          ((e && (e as Error).message) || e));
      }
    }
    return out.filter((one, i) => !!one && out.indexOf(one) === i);
  }

  /**
   * Stored classes in one form, for a comparison (#3584): each entry as
   * `take()` stores it, its operation without its case, each once, in one
   * order. What is not a list of classes is null.
   *
   * @param list - `operation=class` entries
   * @returns the form, or null
   */
  static keyOf(list: unknown): string[] | null {
    helpers.log.debug("Entering AgentOperations.keyOf().");
    const taken = AgentOperations.take(list, true);
    const out = taken ? Array.from(new Set(taken.map(function (one) {
      const cut = one.lastIndexOf('=');
      return one.slice(0, cut).toLowerCase() + '=' + one.slice(cut + 1);
    }))).sort() : null;
    helpers.log.debug("Leaving AgentOperations.keyOf(). " + !!out);
    return out;
  }

  /**
   * A list a caller sends, to be stored.
   *
   * @param value - the body's member
   * @param classes - whether its entries are `operation=class`
   * @returns the entries, each once, or null when it is refused
   */
  static take(value: unknown, classes: boolean = false): string[] | null {
    helpers.log.debug("Entering AgentOperations.take().");
    let out: string[] | null = null;
    try {
      const list = AgentOperations.texts(value).filter((one, i, all) =>
        all.indexOf(one) === i);
      if (classes) {
        out = AgentOperations.classesOf('', list).map((one) =>
          one.operation + '=' + one.of);
      } else {
        out = list;
      }
      if (out.length > MOST || out.some((one) => one.length > LONGEST)) {
        out = null;
      }
    } catch (e) {
      helpers.log.debug("Caught in AgentOperations.take(): " +
        ((e && (e as Error).message) || e));
      out = null;
    }
    helpers.log.debug("Leaving AgentOperations.take(). " + !!out);
    return out;
  }
}

/**
 * The never list and the classes of operations (#3028).
 *
 * @namespace
 */
export = AgentOperations;
