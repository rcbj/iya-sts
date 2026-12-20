// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: security_roster.ts
//
// ---------------------------------------------------------------------------
// THE LAST SECURITY ADMINISTRATOR OF A REALM IS NEVER REMOVED (rcbj,
// 2026-12-19, #3072), AT EVERY DOOR.
//
// A Security Administrator may remove another; nobody may remove the last
// one, because nobody else could grant the role again (Admin Write cannot,
// #645). The directory asks it where the realm's Security Administrator
// group is written — `putEntry()`, the LDAP modify and the deletes —
// through `ldap_server.js`'s `securityRosterRefusal()`, which compares the
// present people the group names before and after the write. That answers
// one process: the check and the write share one synchronous turn.
//
// **ACROSS NODES IT IS NOT ENOUGH**: two removals of the last two, each at
// its own node, would each pass against a copy the other's write had not
// reached. So a write that would take a present person off the roster and
// leave somebody is refused by the directory UNLESS it runs inside a claim
// of the roster's state — the realm and the sorted DNs of its present people
// before the write — taken in `cluster/cluster_claims.js` (one atomic insert
// on a database store, this process's memory otherwise). Of two removals
// from one state exactly one holds the claim.
//
// **ONE PATTERN FOR EVERY DOOR**, `writeWithClaim()`: the door makes its
// write; the directory refuses it with `reason: 'security-roster-claim'`
// and the state's key, having written nothing; the door claims the key and
// makes the same write again inside `withClaim()`, and the directory lets
// exactly that state through. A door that cannot wait (the LDAP modify's
// handler) does the same by hand. A claim lives ten seconds, the change log's
// window many times over; a write refused after it was claimed gives the
// claim back. Its one false refusal is a second removal from the SAME state
// inside those ten seconds (a person removed, granted again and removed),
// which a retry a few seconds later makes.
//
// A LEAF: it requires `cluster/cluster_claims.js` lazily, inside `claim()`,
// so requiring it closes no cycle and moves no route.
// ---------------------------------------------------------------------------

import asyncHooks = require('async_hooks');
import bunyan = require('bunyan');

const log = bunyan.createLogger({
  name: 'sts-security-roster',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

// The claim's scope, and how long it lives.
const SCOPE = 'admin.security-revoke';
const CLAIM_TTL_MS = 10 * 1000;

// The state keys the write in progress holds a claim on.
const held = new asyncHooks.AsyncLocalStorage<string[]>();

/** What a directory write answers; only the members this module reads. */
interface WriteAnswer {
  ok?: boolean;
  reason?: string;
  claimKey?: string;
  [member: string]: any;
}

/**
 * The claim on a Security Administrator roster's state, and the one way
 * every door makes a write that needs it.
 */
class SecurityRoster {
  static readonly SCOPE = SCOPE;
  static readonly CLAIM_TTL_MS = CLAIM_TTL_MS;

  /**
   * The key of one roster state.
   *
   * @param realmId - the realm
   * @param holders - the present people's DNs, lower-cased
   * @returns the key
   */
  static stateKey(realmId: string, holders: string[]): string {
    log.debug("Entering SecurityRoster.stateKey().");
    log.debug("Leaving SecurityRoster.stateKey().");
    return String(realmId || '') + '\n' + holders.slice(0).sort().join('\n');
  }

  /**
   * Whether the write in progress holds a claim on a state.
   *
   * @param key - the state's key
   * @returns true when it does
   */
  static isClaimed(key: string): boolean {
    log.debug("Entering SecurityRoster.isClaimed().");
    const keys = held.getStore() || [];
    log.debug("Leaving SecurityRoster.isClaimed().");
    return keys.indexOf(key) >= 0;
  }

  /**
   * Runs a write inside a claim the caller holds.
   *
   * @param key - the state's key
   * @param fn - the write
   * @returns what the write returns
   */
  static withClaim<T>(key: string, fn: () => T): T {
    log.debug("Entering SecurityRoster.withClaim().");
    const keys = (held.getStore() || []).concat([key]);
    log.debug("Leaving SecurityRoster.withClaim().");
    return held.run(keys, fn);
  }

  /**
   * Claims a roster state across the cluster.
   *
   * @param key - the state's key
   * @returns a promise of `{ ok, handle }` or `{ ok: false, reason }`
   */
  static claim(key: string): Promise<any> {
    log.debug("Entering SecurityRoster.claim().");
    const claims = require('../cluster/cluster_claims');
    const realmId = key.split('\n')[0];
    const asked: any = { scope: SCOPE, value: key, ttlMs: CLAIM_TTL_MS };
    if (realmId) {
      asked.realm = realmId;
    }
    log.debug("Leaving SecurityRoster.claim().");
    return claims.claim(asked);
  }

  /**
   * Gives a claim back. Never rejects.
   *
   * @param handle - what `claim()` answered
   */
  static release(handle: any): void {
    log.debug("Entering SecurityRoster.release().");
    if (handle) {
      require('../cluster/cluster_claims').release(handle);
    }
    log.debug("Leaving SecurityRoster.release().");
  }

  /**
   * The sentence of a claim that could not be had.
   *
   * @param reason - the claim's reason, `used` or `store`
   * @returns the sentence
   */
  static claimSentence(reason: string): string {
    log.debug("Entering SecurityRoster.claimSentence().");
    log.debug("Leaving SecurityRoster.claimSentence().");
    return reason === 'used'
      ? 'Another removal of a Security Administrator in this realm was ' +
        'made from the same roster a moment ago. Try again in a few ' +
        'seconds; ' +
        'the last one is never removed.'
      : 'The removal of a Security Administrator could not be made ' +
        'safely: the store that keeps two removals apart could not be ' +
        'asked. Nothing was changed.';
  }

  /**
   * Makes a synchronous write that may change a Security Administrator
   * roster: once, and when the directory asks for the roster's claim, again
   * inside it. A write the directory refuses for any other reason is
   * answered as it was.
   *
   * @param write - the write; it may be made twice, so it must be the same
   *   write each time and change nothing when it is refused
   * @param refusal - builds the answer for a claim that could not be had,
   *   from its sentence and its reason
   * @returns a promise of the write's answer
   */
  static writeWithClaim(write: () => WriteAnswer,
                        refusal: (sentence: string,
                                  reason: string) => WriteAnswer):
      Promise<WriteAnswer> {
    log.debug("Entering SecurityRoster.writeWithClaim().");
    const first = write();
    if (!first || first.ok !== false ||
        first.reason !== 'security-roster-claim' || !first.claimKey) {
      log.debug("Leaving SecurityRoster.writeWithClaim(). No claim needed.");
      return Promise.resolve(first);
    }
    const key = String(first.claimKey);
    log.debug("Leaving SecurityRoster.writeWithClaim(). Claiming.");
    return SecurityRoster.claim(key).then(function (claimed: any) {
      if (!claimed || !claimed.ok) {
        const reason = (claimed && claimed.reason) || 'store';
        log.info('security-roster: a removal was refused the roster\'s ' +
                 'claim (' + reason + ').');
        return refusal(SecurityRoster.claimSentence(reason), reason);
      }
      const again = SecurityRoster.withClaim(key, write);
      if (!again || again.ok === false) {
        SecurityRoster.release(claimed.handle);
      }
      // The roster changed between the two writes: another removal's, so
      // this one is refused as the claim's loser is.
      if (again && again.ok === false &&
          again.reason === 'security-roster-claim') {
        return refusal(SecurityRoster.claimSentence('used'), 'used');
      }
      return again;
    });
  }
}

export = SecurityRoster;
