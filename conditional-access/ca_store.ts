// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_store.ts
//
// ---------------------------------------------------------------------------
// WHAT CONDITIONAL ACCESS REMEMBERS, PER REALM (#1396).
//
// Four stores, each `realms.map({ persist })` at load, which is the
// declaration `tests/realm_isolation.js` requires of per-realm state. A
// `new Map()` here would be one map for every realm. The compiled XACML
// is not stored: it is rebuilt from the document on read, so a save is
// in force on the next decision without a restart and without a timer.
//
// A get returns a clone. A caller that mutates what it was given does
// not mutate the row. Keys are policy ids and lowercased subject names.
// Nothing here is a token or a password.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import realms = require('../common/realms');
import ConditionalAccessProperties = require('./properties');

const log = helpers.log;

// Policies, by id. The document an administrator saved.
const policies = realms.map({ persist: 'conditionalAccess.policies' });

// One array under `events`, capped at the insert.
const history = realms.map({ persist: 'conditionalAccess.history' });

// Lowercased subject to `{ types, at }`. The CAEP and RISC types seen
// for that person since the cap last dropped one.
const signals = realms.map({ persist: 'conditionalAccess.signals' });

// Lowercased subject to the restrictions the last enforcing allow
// stored: token lifetime, scopes, session age.
const restrictions = realms.map({ persist: 'conditionalAccess.restrictions' });

const HISTORY_KEY = 'events';

type Json = any;

/**
 * The four per-realm stores. Static: the maps are the module's, and the
 * realm is ambient, the way every other `realms.map` is read.
 */
class CaStore {
  /**
   * A clone, so a caller cannot write the row through the object it
   * was given.
   *
   * @param value - the row
   * @returns the clone, or null when there is nothing to clone
   */
  static clone(value: Json): Json {
    log.debug('Entering CaStore.clone().');
    if (value === undefined || value === null) {
      log.debug('Leaving CaStore.clone(). Empty.');
      return null;
    }
    log.debug('Leaving CaStore.clone().');
    return JSON.parse(JSON.stringify(value));
  }

  /**
   * Every policy document in the ambient realm, cloned.
   *
   * @returns the documents, in store order
   */
  static policies(): Json[] {
    log.debug('Entering CaStore.policies().');
    const out: Json[] = [];
    try {
      policies.forEach(function (value: Json) {
        const copy = CaStore.clone(value);
        if (copy) {
          out.push(copy);
        }
      });
    } catch (e) {
      // A store that cannot be read is not an empty policy set: an
      // empty set would permit. The caller treats a throw as a defect.
      log.debug('Caught in CaStore.policies(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaStore.policies(). Unreadable.');
      throw e;
    }
    log.debug('Leaving CaStore.policies(). ' + out.length);
    return out;
  }

  /**
   * One document, cloned.
   *
   * @param id - the policy id
   * @returns the document, or null
   */
  static policy(id: string): Json {
    log.debug('Entering CaStore.policy().');
    const row = policies.get(id);
    log.debug('Leaving CaStore.policy().');
    return CaStore.clone(row);
  }

  /**
   * Replaces the document stored under its id.
   *
   * @param doc - the normalized document
   */
  static save(doc: Json): void {
    log.debug('Entering CaStore.save().');
    policies.set(doc.id, CaStore.clone(doc));
    log.debug('Leaving CaStore.save().');
  }

  /**
   * Removes one document.
   *
   * @param id - the policy id
   * @returns whether a row was there
   */
  static remove(id: string): boolean {
    log.debug('Entering CaStore.remove().');
    const gone = policies.delete(id);
    log.debug('Leaving CaStore.remove(). ' + gone);
    return !!gone;
  }

  /**
   * Drops every document in the ambient realm.
   */
  static clearPolicies(): void {
    log.debug('Entering CaStore.clearPolicies().');
    policies.clear();
    log.debug('Leaving CaStore.clearPolicies().');
  }

  /**
   * Appends one decision row and drops the oldest past the cap.
   *
   * The cap is applied here, at the insert. Nothing sweeps the list.
   *
   * @param row - the decision, already free of secrets and of codes
   */
  static remember(row: Json): void {
    log.debug('Entering CaStore.remember().');
    const list = CaStore.history(ConditionalAccessProperties.HISTORY_CAP);
    list.reverse();
    list.push(CaStore.clone(row));
    while (list.length > ConditionalAccessProperties.HISTORY_CAP) {
      list.shift();
    }
    history.set(HISTORY_KEY, list);
    log.debug('Leaving CaStore.remember(). ' + list.length);
  }

  /**
   * The newest decision rows, cloned. Newest first.
   *
   * @param limit - how many to return
   * @returns the rows
   */
  static history(limit: number): Json[] {
    log.debug('Entering CaStore.history().');
    const stored = history.get(HISTORY_KEY);
    const list = Array.isArray(stored) ? stored.slice() : [];
    const cap = limit > 0 ? limit : list.length;
    const newest = list.slice().reverse().slice(0, cap);
    log.debug('Leaving CaStore.history(). ' + newest.length);
    return newest.map(function (one) {
      return CaStore.clone(one);
    });
  }

  /**
   * The signal types remembered for a subject.
   *
   * @param subject - the person's name
   * @returns `{ types, at }`, an empty list when nothing is stored, or
   *   null when the store cannot be read
   */
  static signals(subject: string): Json {
    log.debug('Entering CaStore.signals().');
    const key = String(subject || '').trim().toLowerCase();
    if (!key) {
      log.debug('Leaving CaStore.signals(). No subject.');
      return { types: [], at: 0 };
    }
    try {
      const row = signals.get(key);
      if (!row) {
        log.debug('Leaving CaStore.signals(). None stored.');
        return { types: [], at: 0 };
      }
      log.debug('Leaving CaStore.signals().');
      return CaStore.clone(row);
    } catch (e) {
      // Null, not an empty list. An empty list is "no signal", and a
      // deny-on-this-signal would miss. The caller fail-closes.
      log.debug('Caught in CaStore.signals(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaStore.signals(). Unreadable.');
      return null;
    }
  }

  /**
   * Merges one signal type for a subject, capped at the insert.
   *
   * @param subject - the person's name
   * @param type - the CAEP or RISC type, already a short name
   */
  static noteSignal(subject: string, type: string): void {
    log.debug('Entering CaStore.noteSignal().');
    const key = String(subject || '').trim().toLowerCase();
    const name = String(type || '').trim();
    if (!key || !name) {
      log.debug('Leaving CaStore.noteSignal(). Nothing to store.');
      return;
    }
    const current = CaStore.signals(key) || { types: [], at: 0 };
    const types = Array.isArray(current.types) ? current.types.slice() : [];
    if (types.indexOf(name) < 0) {
      types.push(name);
    }
    while (types.length > ConditionalAccessProperties.SIGNAL_CAP) {
      types.shift();
    }
    signals.set(key, { types: types, at: Date.now() });
    log.debug('Leaving CaStore.noteSignal(). ' + types.length);
  }

  /**
   * The restrictions stored for a subject, cloned.
   *
   * @param subject - the person's name
   * @returns the row, or null when none is stored
   */
  static restrictions(subject: string): Json {
    log.debug('Entering CaStore.restrictions().');
    const key = String(subject || '').trim().toLowerCase();
    if (!key) {
      log.debug('Leaving CaStore.restrictions(). No subject.');
      return null;
    }
    log.debug('Leaving CaStore.restrictions().');
    return CaStore.clone(restrictions.get(key));
  }

  /**
   * Replaces the restrictions for a subject. A null row deletes them,
   * which is how an enforcing allow with no cap clears the previous one.
   *
   * @param subject - the person's name
   * @param row - the new restrictions, or null
   */
  static setRestrictions(subject: string, row: Json): void {
    log.debug('Entering CaStore.setRestrictions().');
    const key = String(subject || '').trim().toLowerCase();
    if (!key) {
      log.debug('Leaving CaStore.setRestrictions(). No subject.');
      return;
    }
    if (!row) {
      restrictions.delete(key);
      log.debug('Leaving CaStore.setRestrictions(). Cleared.');
      return;
    }
    restrictions.set(key, CaStore.clone(row));
    log.debug('Leaving CaStore.setRestrictions().');
  }

  /**
   * Drops every row of the four stores in the ambient realm. The tests
   * call it between cases. It is not a management operation.
   */
  static reset(): void {
    log.debug('Entering CaStore.reset().');
    policies.clear();
    history.clear();
    signals.clear();
    restrictions.clear();
    log.debug('Leaving CaStore.reset().');
  }
}

export = CaStore;
