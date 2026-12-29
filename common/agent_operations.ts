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

/** One class somebody gave one operation. */
interface OperationClass {
  // `realm`, or the agent or the delegation that says it.
  from: string;
  operation: string;
  of: string;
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
      classes: AgentOperations.classesOf(REALM,
                                         read('agents.operationClasses'))
    };
    helpers.log.debug("Leaving AgentOperations.ofRealm().");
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
    if (!mine.some((one) => one.from === REALM)) {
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
   * Where the realm's classes cannot be read, every scope names one, so it
   * is decided rather than issued.
   *
   * @param scope - one scope
   * @param opts - the delegation's `operations`, and the token's `audiences`
   * @returns the operation, or '' for a scope that names none
   */
  static scopeOperation(scope: string, opts: { operations?: unknown,
      audiences?: string[] }): string {
    helpers.log.debug("Entering AgentOperations.scopeOperation().");
    const wanted = String(scope || '').trim();
    let classified: string[];
    try {
      classified = AgentOperations.ofRealm().classes.map(function (one) {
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
