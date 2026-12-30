// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: token_origins.ts
//
// ---------------------------------------------------------------------------
// WHICH CLIENTS A TOKEN ENDS WITH (#3426), and the instant each is judged by.
//
// A token of this realm ends when its own client's tokens end: the client's
// registration withdrawn or its entry deleted (`applications.tokensEnded()`).
// rcbj's decision of 2026-12-28: what client B was issued FROM client A's
// token ends with A as well. An RFC 8693 exchange of A's token, a Native SSO
// exchange of A's ID Token, an UMA claim token or a GNAP subject assertion
// naming A, a GNAP token derived from A's (RFC 9767), an identity assertion
// issued from a token that descends from A: each is issued from A's word,
// and A's end takes that word back.
//
// So each such client is recorded on what is issued, beside the instant A's
// token is judged by, as `sts_origin_clients`: `[{ client_id, at }]`, `at`
// in milliseconds. On an access token, an ID Token and an identity
// assertion it is a claim; on a refresh token it is inside the JWE; on a
// GNAP grant and an UMA PCT it is a field of the stored row. It is carried
// unchanged through every refresh and into every further issuance, so a
// chain A to B to C ends at A.
//
// AT EACH USE it costs one keyed read per client (`ended()`), and nothing
// walks B's tokens. The list is capped (`ORIGIN_CLIENTS_MAX`): an issuance
// that would pass the cap is refused (STS-OAUTH-1063) rather than drop a
// client it descends from, because a dropped client is one whose end would
// no longer reach it. A client listed twice keeps its EARLIER instant, the
// one an end catches.
//
// THE SAME RULES AS A TOKEN'S OWN CLIENT: the same margin, and a token
// issued from A's token after A registered again is the new registration's,
// while one from before stays ended whatever A does next. An instant read
// off `iat` is the millisecond the token register recorded, or the FIRST
// millisecond of its second where it holds none, so a token signed in the
// second A registered again is counted as the old registration's. Only a
// token this realm verified is read for it: a list read off a token nobody
// verified would let a caller choose what its token ends with.
//
// WHO CAN READ THE LIST (rcbj, 2026-12-28): on an access token, an ID Token or
// an identity assertion it is a plain claim by default, which the resource
// server or relying party holding the token can read. With
// `oauth2.sealOriginClients` on it is `sts_oc` instead: the list as a compact
// JWE under the realm's refresh-token encryption keys
// (`refresh_token_crypto.ts`'s `sealValue()`), which only this service opens.
// So it is, whatever the setting says, on an identity assertion for a server
// outside the realm where an application asks for it (#3587,
// `oauthSealOriginClients`; `identity_assertion_issue.ts`'s `seals()`).
// EITHER FORM IS READ WHATEVER THE SETTING SAYS, so turning it on or off
// strands nothing already issued; a `sts_oc` that will not open — another
// realm's keys, keys rotated past their grace, or altered bytes — FAILS
// CLOSED: the token is read as ended (`ended()`), and nothing is issued from
// it (`from()`). The refresh token's JWE and a stored row hold the plain list
// whatever the setting says: neither is ever handed to anybody.
//
// Nearly a leaf: it requires `helpers`, `config` and the properties class,
// and `refresh_token_crypto` only where a list is sealed or opened, so the
// families that issue from another client's token (UMA, GNAP) can ask it
// without requiring `oauth2.ts`, and nothing it requires requires it. The
// token register and the applications module are passed in.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import OauthOidcProperties = require('./properties');

type Json = any;

// The content type a sealed list carries, so that `openValue()` opens no
// refresh token as one, and a sealed list never as a refresh token.
const SEALED_CTY = 'sts-origin-clients+json';

// What a sealed list opened to, per claims object: a door asks for the list
// more than once for one token, and each ask would otherwise decrypt again.
// Weak, so it holds nothing past the request whose claims they are.
const OPENED = new WeakMap<object, Json>();

class TokenOrigins {
  // The two names of the list: sealed, and plain.
  static readonly NAMES: string[] = ['sts_oc', 'sts_origin_clients'];

  /**
   * The clients a token of ours was issued to: `client_id`, which every
   * access and refresh token carries; for an ID Token (`kind` 'id_token'),
   * its `azp`, else every `aud`.
   *
   * @param claims - the token's verified claims
   * @param kind - 'id_token' for an ID Token
   * @returns the client ids
   */
  static clientsOf(claims: Json, kind?: string): string[] {
    helpers.log.debug("Entering TokenOrigins.clientsOf().");
    const c = claims || {};
    const own = String(c.client_id || '');
    if (own || kind !== 'id_token') {
      helpers.log.debug("Leaving TokenOrigins.clientsOf(). client_id.");
      return own ? [own] : [];
    }
    if (c.azp) {
      helpers.log.debug("Leaving TokenOrigins.clientsOf(). azp.");
      return [String(c.azp)];
    }
    const out = [].concat(c.aud === undefined || c.aud === null ? []
                                                                 : c.aud)
      .map(String).filter(Boolean);
    helpers.log.debug("Leaving TokenOrigins.clientsOf(). " + out.length +
                      " aud.");
    return out;
  }

  /**
   * The instant a token is judged by against its client's end, in ms:
   * `origin_at`, `grant_at`, else the last millisecond of its `iat` second.
   *
   * @param claims - the token's claims
   * @returns the instant, or 0
   */
  static instantOf(claims: Json): number {
    helpers.log.debug("Entering TokenOrigins.instantOf().");
    const c = claims || {};
    const iat = Number(c.iat) > 0 ? Number(c.iat) * 1000 + 999 : 0;
    helpers.log.debug("Leaving TokenOrigins.instantOf().");
    return Number(c.origin_at) || Number(c.grant_at) || iat;
  }

  /**
   * For an instant read off `iat`, the millisecond the token register
   * recorded it at: undefined where the instant is already one.
   *
   * @param claims - the token's claims
   * @param stats - the token register
   * @returns the reader, or undefined
   */
  static preciseOf(claims: Json, stats: Json): (() => number) | undefined {
    helpers.log.debug("Entering TokenOrigins.preciseOf().");
    const c = claims || {};
    if (Number(c.origin_at) || Number(c.grant_at)) {
      helpers.log.debug("Leaving TokenOrigins.preciseOf(). Precise.");
      return undefined;
    }
    helpers.log.debug("Leaving TokenOrigins.preciseOf(). From iat.");
    return function (): number {
      const held = c.jti && stats ? stats.tokenRecordOf(String(c.jti))
                                  : null;
      return Number(held && held.issuedAt) || 0;
    };
  }

  // WHERE THE LIST IS WRITTEN, and in which form. A token this realm SIGNS
  // (an access token, an ID Token, an identity assertion) is given it by
  // `stamp()`, and every reader asks `of()`; a refresh token's JWE and a
  // stored row (a GNAP grant, an UMA PCT) hold the plain list, written by
  // `plain()`. So the form a signed token carries it in is decided in these
  // three methods and nowhere else, and a change of that form changes no
  // family that issues or checks it.

  /**
   * Puts the list on the payload of a token this realm signs; nothing
   * when it is empty.
   *
   * @param payload - the claims about to be signed
   * @param origins - `[{ client_id, at }]`
   * @param sealed - true to seal it whatever the setting says (#3587)
   */
  static stamp(payload: Json, origins: Json, sealed?: boolean): void {
    helpers.log.debug("Entering TokenOrigins.stamp().");
    const list = TokenOrigins.plain(origins);
    // The one writer of either form: whatever was there before is not
    // what this token descends from.
    if (payload) {
      delete payload.sts_oc;
      delete payload.sts_origin_clients;
    }
    if (payload && list) {
      if (sealed === true ||
          config.value('oauth2.sealOriginClients') === true) {
        // Thrown on, as a refresh token that cannot be sealed is: a list
        // that cannot be sealed is not sent in the clear instead.
        payload.sts_oc = require('./refresh_token_crypto')
          .sealValue(JSON.stringify(list), SEALED_CTY);
      } else {
        payload.sts_origin_clients = list;
      }
    }
    helpers.log.debug("Leaving TokenOrigins.stamp().");
  }

  /**
   * After a token's lower claim layers are merged under its protocol
   * claims: the list is what `stamp()` put on the protocol layer, and
   * nothing a configured claim set, a resource server or an assertion
   * carried under either of its names. A merge keeps a lower layer's
   * member the protocol layer does not have, and `read()` prefers
   * `sts_oc`, so a copied `sts_oc` beside a stamped plain list would
   * otherwise replace it.
   *
   * @param merged - the merged claims; changed in place
   * @param stamped - the protocol layer `stamp()` wrote on
   */
  static keepStamped(merged: Json, stamped: Json): void {
    helpers.log.debug("Entering TokenOrigins.keepStamped().");
    if (merged && typeof merged === 'object') {
      TokenOrigins.NAMES.forEach(function (name: string): void {
        if (stamped && stamped[name] !== undefined) {
          merged[name] = stamped[name];
        } else {
          delete merged[name];
        }
      });
    }
    helpers.log.debug("Leaving TokenOrigins.keepStamped().");
  }

  /**
   * Takes both forms of the list off claims that are not this service's
   * own: an assertion's, a configured set's.
   *
   * @param claims - the claims; changed in place
   * @returns the same object
   */
  static strip(claims: Json): Json {
    helpers.log.debug("Entering TokenOrigins.strip().");
    if (claims && typeof claims === 'object') {
      TokenOrigins.NAMES.forEach(function (name: string): void {
        delete claims[name];
      });
    }
    helpers.log.debug("Leaving TokenOrigins.strip().");
    return claims;
  }

  /**
   * What a token's claims (or a row) say it descends from, and whether a
   * sealed list did not open, which is read as ended. A token that
   * carries BOTH forms is read as ended too: `stamp()` writes one, so the
   * other came from somewhere else.
   *
   * @param claims - the verified claims, or a row
   * @returns `{ origins: [{ client_id, at }], unreadable }`
   */
  static read(claims: Json): Json {
    helpers.log.debug("Entering TokenOrigins.read().");
    const c = claims && typeof claims === 'object' ? claims : {};
    if (c.sts_oc !== undefined && c.sts_origin_clients !== undefined) {
      helpers.log.debug("Leaving TokenOrigins.read(). Both forms.");
      return { origins: [], unreadable: true };
    }
    // Any `sts_oc` at all, an empty or a null one included, is a sealed
    // list, and one that does not open is read as ended.
    if (c.sts_oc !== undefined) {
      if (OPENED.has(c)) {
        helpers.log.debug("Leaving TokenOrigins.read(). Opened before.");
        return OPENED.get(c);
      }
      const answer = TokenOrigins.opened(c.sts_oc);
      OPENED.set(c, answer);
      helpers.log.debug("Leaving TokenOrigins.read(). Sealed.");
      return answer;
    }
    helpers.log.debug("Leaving TokenOrigins.read().");
    return TokenOrigins.listed(c.sts_origin_clients);
  }

  // A sealed list, opened: `{ origins, unreadable }`.
  private static opened(sealed: Json): Json {
    helpers.log.debug("Entering TokenOrigins.opened().");
    let held: Json;
    try {
      held = JSON.parse(require('./refresh_token_crypto')
        .openValue(String(sealed), SEALED_CTY));
    } catch (e) {
      // Fails closed: a token whose list cannot be read could descend from
      // anything, so it is read as ended.
      helpers.log.debug("Caught in TokenOrigins.opened(): " +
                        ((e && e.message) || e));
      helpers.log.debug("Leaving TokenOrigins.opened(). Unreadable.");
      return { origins: [], unreadable: true };
    }
    if (!Array.isArray(held)) {
      helpers.log.debug("Leaving TokenOrigins.opened(). Not a list.");
      return { origins: [], unreadable: true };
    }
    helpers.log.debug("Leaving TokenOrigins.opened().");
    return TokenOrigins.listed(held);
  }

  // A plain list, its entries checked: `{ origins, unreadable: false }`.
  private static listed(held: Json): Json {
    helpers.log.debug("Entering TokenOrigins.listed().");
    if (!Array.isArray(held)) {
      helpers.log.debug("Leaving TokenOrigins.listed(). None.");
      return { origins: [], unreadable: false };
    }
    const out = held.filter(function (one: Json): boolean {
      return !!one && typeof one.client_id === 'string' && !!one.client_id;
    }).map(function (one: Json): Json {
      return { client_id: String(one.client_id),
               at: Number(one.at) > 0 ? Number(one.at) : 0 };
    });
    helpers.log.debug("Leaving TokenOrigins.listed(). " + out.length);
    return { origins: out, unreadable: false };
  }

  /**
   * The list as a refresh token's JWE or a stored row holds it: a copy,
   * or undefined when it is empty.
   *
   * @param origins - `[{ client_id, at }]`
   * @returns the copy, or undefined
   */
  static plain(origins: Json): Json[] | undefined {
    helpers.log.debug("Entering TokenOrigins.plain().");
    const list = TokenOrigins.of({ sts_origin_clients: origins });
    helpers.log.debug("Leaving TokenOrigins.plain(). " + list.length);
    return list.length ? list : undefined;
  }

  /**
   * The other clients a token descends from, as it carries them: the
   * one reader, for a signed token's claims, a refresh token's and a row.
   *
   * @param claims - the verified claims, or a row with the same member
   * @returns `[{ client_id, at }]`
   */
  static of(claims: Json): Json[] {
    helpers.log.debug("Entering TokenOrigins.of().");
    const out = TokenOrigins.read(claims).origins;
    helpers.log.debug("Leaving TokenOrigins.of(). " + out.length);
    return out;
  }

  /**
   * Whether a token carries a sealed list that does not open.
   *
   * @param claims - the verified claims
   * @returns true when it does
   */
  static unreadable(claims: Json): boolean {
    helpers.log.debug("Entering TokenOrigins.unreadable().");
    const bad = TokenOrigins.read(claims).unreadable === true;
    helpers.log.debug("Leaving TokenOrigins.unreadable(). " + bad);
    return bad;
  }

  /**
   * What a token issued from these sources descends from. A source is
   * `{ claims, kind }`, a verified token of this realm (its own clients at
   * its instant, and every client it descends from), or `{ origins }`, a
   * list already made.
   *
   * @param sources - the sources; a null entry is skipped
   * @param stats - the token register
   * @returns `[{ client_id, at }]`, or null past `ORIGIN_CLIENTS_MAX` or
   *   when a source's sealed list does not open
   */
  static from(sources: Json[], stats: Json): Json[] | null {
    helpers.log.debug("Entering TokenOrigins.from().");
    const earliest = new Map<string, number>();
    // A source whose sealed list does not open (`read()`): nothing is
    // issued from it, as nothing is from one past the cap.
    let unreadable = false;
    const note = function (clientId: string, at: number): void {
      helpers.log.debug("Entering note().");
      const before = earliest.get(clientId);
      if (before === undefined || at < before) {
        earliest.set(clientId, at);
      }
      helpers.log.debug("Leaving note().");
    };
    (sources || []).forEach(function (source: Json): void {
      if (source && Array.isArray(source.origins)) {
        TokenOrigins.of({ sts_origin_clients: source.origins })
          .forEach(function (one: Json): void {
            note(one.client_id, one.at);
          });
        return;
      }
      const c = (source && source.claims) || null;
      if (!c) {
        return;
      }
      const read = TokenOrigins.read(c);
      if (read.unreadable) {
        unreadable = true;
        return;
      }
      read.origins.forEach(function (one: Json): void {
        note(one.client_id, one.at);
      });
      const precise = TokenOrigins.preciseOf(c, stats);
      const at = precise
        ? (Number(precise()) || (Number(c.iat) > 0 ? Number(c.iat) * 1000
                                                  : 0))
        : TokenOrigins.instantOf(c);
      TokenOrigins.clientsOf(c, source.kind).forEach(function (
          clientId: string): void {
        note(clientId, at);
      });
    });
    if (unreadable) {
      helpers.log.debug("Leaving TokenOrigins.from(). A sealed list did " +
                        "not open.");
      return null;
    }
    if (earliest.size > OauthOidcProperties.ORIGIN_CLIENTS_MAX) {
      helpers.log.debug("Leaving TokenOrigins.from(). Over the cap.");
      return null;
    }
    const out: Json[] = [];
    earliest.forEach(function (at: number, clientId: string): void {
      out.push({ client_id: clientId, at: at });
    });
    helpers.log.debug("Leaving TokenOrigins.from(). " + out.length);
    return out;
  }

  /**
   * Whether a client a token (or a stored row) descends from has had its
   * tokens end since: one keyed read per client.
   *
   * @param claims - the claims, or a row with `sts_origin_clients`
   * @param applications - `common/applications`
   * @returns true when one has
   */
  static ended(claims: Json, applications: Json): boolean {
    helpers.log.debug("Entering TokenOrigins.ended().");
    const read = TokenOrigins.read(claims);
    const ended = read.unreadable || read.origins.some(function (
        origin: Json): boolean {
      return applications.tokensEnded(origin.client_id, origin.at);
    });
    helpers.log.debug("Leaving TokenOrigins.ended(). " + ended);
    return ended;
  }
}

export = TokenOrigins;
