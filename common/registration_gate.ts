// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_gate.ts
//
// ===========================================================================
// WHETHER A REGISTRATION STATUS BLOCKS AUTHENTICATION (#1395).
//
// Pending is not disabled. pwdAccountLockedTime stays the only thing
// accountDisabled() and isDisabled() report. The doors that decide ask
// blocks() beside that test and keep their own public sentence.
//
// THE DIRECTORY IS TAKEN FROM require.cache, the way account_state.ts finds
// logout. This file does not require ldap/ldap_server.js. That module
// registers its routes when it is required, and a miss here is not a block:
// no request is served before the directory is loaded, and an in-process
// test with no directory has no registrant. locateEntry resolves a
// urn:uuid: subject, a DN and a username. The status is the first value of
// stsregistrationstatus, the lower-case name the directory stores.
// ===========================================================================

import helpers = require('./helpers');
import RegistrationPolicy = require('./registration_policy');

const { log } = helpers;

/**
 * Reads stsRegistrationStatus and answers whether authentication is blocked.
 *
 * A static utility. It holds no directory of its own.
 */
class RegistrationGate {
  /**
   * The directory module this process has already loaded, or null.
   *
   * @returns the ldap_server exports, or null
   */
  static directory(): any {
    log.debug('Entering RegistrationGate.directory().');
    let id = '';
    try {
      id = require.resolve('../ldap/ldap_server');
    } catch (e) {
      log.debug('Caught in RegistrationGate.directory(): ' +
        ((e && e.message) || e));
      log.debug('Leaving RegistrationGate.directory(). Unresolvable.');
      return null;
    }
    const cached = require.cache[id];
    log.debug('Leaving RegistrationGate.directory(). ' +
      (cached ? 'Loaded.' : 'Not loaded.'));
    return cached && cached.exports ? cached.exports : null;
  }

  /**
   * Whether this person's registration status blocks authentication.
   *
   * The string is the one the door's disability check already passes. No
   * entry, and no value, are not blocked.
   *
   * @param who - a username, a DN, or a urn:uuid: subject
   * @returns true when the status blocks
   */
  static blocks(who: string): boolean {
    log.debug('Entering RegistrationGate.blocks().');
    const key = String(who == null ? '' : who).trim();
    if (!key) {
      log.debug('Leaving RegistrationGate.blocks(). No name.');
      return false;
    }
    const directory = RegistrationGate.directory();
    if (!directory || typeof directory.locateEntry !== 'function') {
      log.debug('Leaving RegistrationGate.blocks(). No directory.');
      return false;
    }
    let located: any = null;
    try {
      located = directory.locateEntry(key);
    } catch (e) {
      // A thrown lookup is the same answer as no entry. The disability
      // door still runs, and this question must not become the crash.
      log.debug('Caught in RegistrationGate.blocks(): ' +
        ((e && e.message) || e));
      log.debug('Leaving RegistrationGate.blocks(). Lookup failed.');
      return false;
    }
    // locateEntry answers { dn, stored }. A stub that returns the entry
    // itself still has attributes on that object.
    const stored = located && located.attributes ? located
      : (located ? located.stored : null);
    const attributes = stored && stored.attributes;
    const values = attributes && attributes.stsregistrationstatus;
    const value = values && values.length ? String(values[0]) : undefined;
    const blocked = RegistrationPolicy.statusBlocks(value);
    log.debug('Leaving RegistrationGate.blocks(). ' + blocked);
    return blocked;
  }
}

export = RegistrationGate;
