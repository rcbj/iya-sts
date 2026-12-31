// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: token_standing.ts
//
// ===========================================================================
// WHAT AN ACCESS TOKEN OF THIS SERVICE STANDS ON, READ IN ITS OWN REALM.
//
// A verified signature says who issued a token and nothing about now. What
// it stands on now is five facts: the token, whether its client's tokens
// ended (#3426), the account it was issued to, that account's registration
// status and the sign-on session it was issued on. Every one is kept PER
// REALM, so each has an answer only in the realm that issued the token,
// whichever realm the request is about.
//
// So a door that takes a token of a realm other than the request's asks
// here, naming the issuing realm, and never asks the stores itself. The
// doors: `/admin-api`'s gate and `/report-api`'s. The person's roles are the
// sixth fact and are `role_permissions.ts`'s, which takes the realm too.
//
// A TOKEN DIES WITH THE SIGN-ON SESSION IT WAS ISSUED ON (#446). No token
// carries a session identifier (`admin_stats.js`, `signJwt()`'s third
// argument): the token register was told which session an issuance ran on and
// is asked by `jti`, and `authn/` is asked whether that session is live,
// through `oauth2.sessionIsLive()`. TWO THINGS ARE DELIBERATELY NOT REFUSED.
// A token issued on NO session (`client_credentials`, the API explorer's) has
// nothing to end. And a token the register no longer holds (it is capped, and
// drops the oldest) answers no session and is honoured until it expires:
// refusing what it forgot would turn a cache's eviction into a sign-out.
//
// WHAT CANNOT BE READ IS NOT ASSUMED: the door refuses. `unreadable` is the
// token register's own answer, or a realm that is gone. A session that
// cannot be read reads as ended, and whether a token is revoked is asked of
// keys every process holds, which no read can fail.
// The account's and the registration's own readers answer "blocked" for that
// already (`account_state.ts`, `registration_gate.ts`).
//
// AND A TOKEN ABOUT SOMEBODY ITS ISSUER DID NOT VERIFY. That is a fact about
// the token and not about now, so it is a question of its own:
// `unverifiedRefused()`. Where either realm is in product mode, the one that
// issued the token or the one the request is about, a door that acts for the
// person a token names refuses one that says `sts_unverified_subject`.
// Development lets it in, and it still approves nothing there
// (`approving_acts.ts`).
//
// A static utility. The modules it asks are reached at the moment of use:
// `oauth2` and the directory register routes and slots when they load.
// ===========================================================================

import helpers = require('./helpers');
import realms = require('./realms');
import RegistrationGate = require('./registration_gate');

const { log } = helpers;

/** Why a token is refused; '' when it stands. */
type StandingReason =
  '' | 'revoked' | 'disabled' | 'registration' | 'session' | 'unreadable';

/**
 * Judges a verified access token in the realm that issued it.
 */
class TokenStanding {
  /**
   * Says why a verified token no longer stands, or '' when it does.
   *
   * @param claims - the token's verified claims
   * @param issuingRealm - the id of the realm that issued the token
   * @returns the reason, or ''
   */
  static refusal(claims: any, issuingRealm: string): StandingReason {
    log.debug("Entering TokenStanding.refusal().");
    const realm = realms.get(issuingRealm);
    if (!realm) {
      log.debug("Leaving TokenStanding.refusal(). No such realm.");
      return 'unreadable';
    }
    let reason: StandingReason = 'unreadable';
    try {
      reason = realms.run(realm, function (): StandingReason {
        return TokenStanding.here(claims || {});
      });
    } catch (e) {
      log.debug("Caught in TokenStanding.refusal(): " +
                ((e && e.message) || e));
      reason = 'unreadable';
    }
    log.debug("Leaving TokenStanding.refusal(). " + (reason || 'It stands.'));
    return reason;
  }

  /**
   * Whether a token says that its issuer did not verify its subject.
   *
   * @param claims - the token's verified claims
   * @returns true where it says so
   */
  static unverified(claims: any): boolean {
    log.debug("Entering TokenStanding.unverified().");
    const said = (claims || {}).sts_unverified_subject;
    log.debug("Leaving TokenStanding.unverified().");
    return said !== undefined && said !== null && said !== false;
  }

  /**
   * Whether a door that acts for the person a token names refuses it, because
   * its issuer did not verify that person.
   *
   * @param claims - the token's verified claims
   * @param issuingRealm - the id of the realm that issued the token
   * @param askedRealm - the id of the realm the request is about, where that
   *   is not the ambient one
   * @returns true where it is refused
   */
  static unverifiedRefused(claims: any, issuingRealm: string,
                           askedRealm?: string): boolean {
    log.debug("Entering TokenStanding.unverifiedRefused().");
    if (!TokenStanding.unverified(claims)) {
      log.debug("Leaving TokenStanding.unverifiedRefused(). Verified.");
      return false;
    }
    const refused = [String(issuingRealm),
      String(askedRealm || realms.currentId())].some(function (id): boolean {
      const realm = realms.get(id);
      return !realm || realms.run(realm, function (): boolean {
        return require('./mode').refusesUnverifiedSubjects();
      });
    });
    log.debug("Leaving TokenStanding.unverifiedRefused(). " + refused);
    return refused;
  }

  // The five questions, in the ambient realm. A store that cannot answer
  // throws, and `refusal()` answers for it.
  private static here(claims: any): StandingReason {
    log.debug("Entering TokenStanding.here().");
    const stats = require('./admin_stats');
    const jti = String(claims.jti || '');
    if (jti && stats.isRevoked(jti)) {
      log.debug("Leaving TokenStanding.here(). Revoked.");
      return 'revoked';
    }
    // A token whose CLIENT'S tokens ended (#3426): its registration was
    // withdrawn or its entry deleted after the token's grant, or in product
    // it is not registered now. The question every resource server asks
    // through `dpop.ts`'s slot, asked here for the doors that verify a
    // token themselves; in the issuing realm, whose record of ends it
    // reads. To the caller it is a revoked one.
    if (require('../oauth-oidc/dpop').endedTokenCode(claims)) {
      log.debug("Leaving TokenStanding.here(). Its client's tokens ended.");
      return 'revoked';
    }
    const accountState = require('./account_state');
    // `sub` first: it cannot be reassigned and a username can (ASVS 5.0.0
    // 10.3.3). A client's token names the client there, and no person.
    const sub = String(claims.sub || '');
    const person = sub && sub !== String(claims.client_id || '')
      ? sub : '';
    const name = person
      ? String(helpers.nameForSubject(person) || claims.username || '') : '';
    if ((person && accountState.isDisabled(person)) ||
        (name && name !== person && accountState.isDisabled(name))) {
      log.debug("Leaving TokenStanding.here(). Disabled.");
      return 'disabled';
    }
    if (person && RegistrationGate.blocks(person)) {
      log.debug("Leaving TokenStanding.here(). Its registration blocks.");
      return 'registration';
    }
    // A token of no session (a client's, the API explorer's) has none to
    // end. A register that cannot be read is not one that says so.
    const sid = jti ? String(stats.sessionIdOfJtiOrThrow(jti) || '') : '';
    if (sid && !require('../oauth-oidc/oauth2').sessionIsLive(sid)) {
      log.debug("Leaving TokenStanding.here(). Its session has ended.");
      return 'session';
    }
    log.debug("Leaving TokenStanding.here(). It stands.");
    return '';
  }
}

export = TokenStanding;
