// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: caller_identity.ts
//
// ---------------------------------------------------------------------------
// WHO A MANAGEMENT API CALLER IS IN THE REALM A REQUEST IS ABOUT (#539).
//
// **A CALLER IS A PERSON IN A REALM**, the one that issued their token.
// Whatever needs the caller as a person asks here, and gets one of three
// answers:
//
//   nameHere()     the caller as a person of the ambient realm, or '' for
//                  nobody: what a role, a group, an ownership, a
//                  registration or an entry is looked up under;
//   principal()    who a policy is asked about: nameHere(), and
//                  otherwise the caller's own subject (`urn:uuid:` and the
//                  UUID of their entry). A realm's policy may name it;
//   inOwnRealm()   runs something in the caller's own realm, for what is
//                  about their own entry.
//
// EVERY GATE SAYS WHICH REALM VERIFIED ITS CALLER. One that carries none is
// nobody here. No caller at all, which is development's open API, is nobody
// too.
//
// `tests/admin_other_realm.js` holds the behaviour, and its guard holds that
// the management API resolves a caller's name nowhere else.
//
// A STATIC UTILITY CLASS (`common/html.ts`'s arrangement). It is a leaf over
// `realms`, `helpers`, `log_interval` and the error codes, so it can join no
// cycle.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import logInterval = require('./log_interval');

const { log } = helpers;

/** A caller, as a gate left it: `res.locals.apiCaller`, or `ctx.admin`. */
interface GateCaller {
  kind?: string;
  name?: string;
  username?: string;
  sub?: string;
  realm?: string;
}

/**
 * Who a management API caller is in the ambient realm.
 *
 * A static utility class; it holds no state.
 */
export = class CallerIdentity {
  /**
   * Whether the caller is of the ambient realm.
   *
   * @param caller - the caller the gate verified, or null for nobody
   * @returns true when their name is a name of this realm
   */
  static isHere(caller: GateCaller | null | undefined): boolean {
    log.debug("Entering CallerIdentity.isHere().");
    const realm = String((caller && caller.realm) || '');
    const here = !!realm && realm === realms.currentId();
    log.debug("Leaving CallerIdentity.isHere(). " + here);
    return here;
  }

  // The caller's bare name, for an audit row or a sentence and nothing else.
  private static bareName(caller: GateCaller | null | undefined): string {
    log.debug("Entering CallerIdentity.bareName().");
    log.debug("Leaving CallerIdentity.bareName().");
    return String((caller && (caller.name || caller.username)) || '');
  }

  /**
   * The caller as a person of the ambient realm, or nobody.
   *
   * @param caller - the caller the gate verified, or null
   * @returns their name in this realm, or '' when they are not of it
   */
  static nameHere(caller: GateCaller | null | undefined): string {
    log.debug("Entering CallerIdentity.nameHere().");
    const out = CallerIdentity.isHere(caller)
      ? CallerIdentity.bareName(caller) : '';
    log.debug("Leaving CallerIdentity.nameHere(). " + (out || '(nobody)'));
    return out;
  }

  /**
   * Who a policy of the ambient realm is asked about.
   *
   * @param caller - the caller the gate verified, or null
   * @returns their name in this realm; else their own `urn:uuid:` subject,
   *   or '' for a caller who is no person or has none
   */
  static principal(caller: GateCaller | null | undefined): string {
    log.debug("Entering CallerIdentity.principal().");
    if (!caller || CallerIdentity.isHere(caller)) {
      log.debug("Leaving CallerIdentity.principal(). Of this realm.");
      return CallerIdentity.bareName(caller);
    }
    if (caller.kind === 'application') {
      log.debug("Leaving CallerIdentity.principal(). Not a person.");
      return '';
    }
    let sub = String(caller.sub || '');
    if (!/^urn:uuid:/i.test(sub) && caller.realm) {
      sub = String(CallerIdentity.inOwnRealm(caller, function () {
        return helpers.subjectForName(CallerIdentity.bareName(caller));
      }) || '');
    }
    log.debug("Leaving CallerIdentity.principal(). Of another realm.");
    return /^urn:uuid:/i.test(sub) ? sub : '';
  }

  /**
   * The caller as a page or a sentence names them, never a key to look
   * anybody up by.
   *
   * @param caller - the caller the gate verified, or null
   * @returns their name, with their realm where it is not this one
   */
  static label(caller: GateCaller | null | undefined): string {
    log.debug("Entering CallerIdentity.label().");
    const name = CallerIdentity.bareName(caller);
    log.debug("Leaving CallerIdentity.label().");
    return !name || !caller.realm || CallerIdentity.isHere(caller) ? name
      : name + ' (realm ' + String(caller.realm) + ')';
  }

  /**
   * Runs a function in the caller's own realm.
   *
   * @param caller - the caller the gate verified, or null: the ambient realm
   * @param fn - what to run
   * @returns what the function answers
   */
  static inOwnRealm(caller: GateCaller | null | undefined,
                    fn: () => any): any {
    log.debug("Entering CallerIdentity.inOwnRealm().");
    if (!caller || CallerIdentity.isHere(caller)) {
      log.debug("Leaving CallerIdentity.inOwnRealm(). The ambient realm.");
      return fn();
    }
    // `realms.get('')` is the default realm, which a caller with none is not
    // of.
    const own = caller.realm ? realms.get(String(caller.realm)) : null;
    if (!own) {
      // Deleted while the request ran, or a caller that carries no realm.
      const why = 'The realm of the caller\'s token is not known.';
      // Once a minute: one deleted realm is met by every request of its
      // administrators until their tokens end.
      const more = logInterval.due('STS-CORE-0195');
      if (more !== null) {
        log.error(errorCodes.tag('STS-CORE-0195') + 'caller_identity: ' +
                  why + more);
      }
      log.debug("Leaving CallerIdentity.inOwnRealm(). Gone.");
      throw errorCodes.mark(new Error(why), 'STS-CORE-0195');
    }
    log.debug("Leaving CallerIdentity.inOwnRealm(). Another realm.");
    return realms.run(own, fn);
  }
};
