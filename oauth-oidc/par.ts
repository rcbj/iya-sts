// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: par.ts
//
// ===========================================================================
// RFC 9126 — OAUTH 2.0 PUSHED AUTHORIZATION REQUESTS (2026-09-13).
//
// A client sends the parameters of an authorization request to this server
// DIRECTLY, over the back channel and authenticated as it would be at the token
// endpoint, and gets back a reference to send the browser with instead:
//
//   POST /oauth2/par                  client auth + the authorization request
//   201 { "request_uri": "urn:ietf:params:oauth:request_uri:<ref>",
//         "expires_in": 60 }
//   GET  /oauth2/authorize?client_id=app1&request_uri=urn:ietf:...
//
// So the parameters never cross the browser — they cannot be read or changed
// there — and the authorization server has seen and authenticated the client
// before a person is ever involved.
//
// **THIS FILE IS THE STORE AND THE REFERENCE, AND DECIDES NOTHING ELSE.** The
// endpoint is `oauth2.ts`'s, because what a refusal looks like is protocol
// knowledge and a response object (3f's split); the validation of the pushed
// request IS the authorization endpoint's own, run over the pushed parameters
// by that module rather than written a second time; and reading a `request`
// object is `request_object.ts`'s `verifyObject()`. What is here:
//
//   * `push()` — a request_uri with 256 bits from a CSPRNG in it (section 2.2,
//     and RFC 9101 section 10.2(d) by way of section 7.1), BOUND TO THE CLIENT
//     THAT PUSHED IT and to the authorization server it was pushed at;
//   * `resolve()` — what `request_object.ts` calls for a request_uri in the
//     `urn:ietf:params:oauth:request_uri:` namespace. THAT MODULE NEVER FETCHES
//     ONE: a pushed request_uri is a key into this store and nothing else;
//   * `spend()` — what `issueAuthorizationResponse()` calls when an
//     authorization response goes out on one;
//   * the listing and the delete the monitoring page and `/admin-api` draw.
//
// ---------------------------------------------------------------------------
// FOUR DECISIONS WERE ASKED OF RCBJ, AND EACH TOOK THE RECOMMENDED ANSWER
// (the fourth with a change of shape — a section of an OAuth monitoring page):
//
//   1. THE CLIENT AUTHENTICATES AT /oauth2/par EXACTLY AS AT THE TOKEN
//      ENDPOINT — section 2's own words — which in this service means RFC 9700
//      mode, OAuth 2.1 mode and product mode refuse, and development observes.
//      What the observation found is recorded on the pushed request
//      (`clientAuthenticated`), and section 2.4's relaxation counts ONLY a
//      verified credential, in every mode: section 7.2's "MUST only accept new
//      redirect URIs ... from authenticated clients" is not a mode's to waive.
//   2. A REQUEST_URI IS SPENT WHEN AN AUTHORIZATION RESPONSE IS ISSUED ON IT,
//      not when it is first read. The authorization endpoint reads one browser
//      flow's request_uri at least twice — before the sign-in screen and on
//      the way back from it, and again after consent — which is section 4's
//      "MAY allow for duplicate requests due to a user reloading"; the value is
//      one-time in the sense section 7.3 is about, because nothing is ISSUED
//      twice on it. A spent one is kept until it would have expired, so a
//      replay is told "already used" rather than "unknown".
//   3. COUNTED ON AN OAUTH 2.0 MONITORING PAGE, `/admin/oauth2/monitor`, with
//      this as its first section — see `oauth2_monitor.ts`.
//   4. TESTS IN PROCESS (`tests/par.js`) and an owned over-HTTP job for the
//      page and the API.
//
// ---------------------------------------------------------------------------
// WHAT A PUSHED REQUEST CARRIES, AND WHAT IT DOES NOT.
//
// The PARAMETERS the endpoint validated, exactly as the authorization endpoint
// will read them — never a client credential (`client_secret`,
// `client_assertion`), which `oauth2.ts` strips before anything is kept, and
// never `request` or `request_uri` (section 2.1 refuses the second, and a
// pushed request object is verified at push time and kept as the parameters
// it VERIFIED to, with the algorithm beside it). Beside them, the facts the
// authorization endpoint needs and cannot recompute because they belong to the
// back-channel request: whether the client authenticated and by which method,
// the DPoP key a proof at the push bound the code to (RFC 9449 section 10.1),
// and whether section 2.4 was what let its redirect_uri through.
//
// **PER TRUST REALM AND PERSISTED WITH WHAT IS MINTED** — `realms.map()` with a
// `persist:` name, `authzCodes`' arrangement exactly: a push answered by one
// process and a browser arriving at another is the ordinary case in dispatch
// mode, and the store is shared the way every store is (root `CLAUDE.md`).
//
// **KEYED BY THE DIGEST OF THE WHOLE REQUEST_URI, NEVER BY THE REQUEST_URI
// (#614).** A request_uri is a bearer reference for its lifetime: whoever
// holds it, with the client_id, starts that client's sign-in. Every use of
// the store is a lookup by the value a request PRESENTS, so the store holds
// `crypto.credentialDigest(request_uri)` and the record does not repeat the
// URI. The digest is the HANDLE the monitoring page and `/admin-api` list a
// request by and withdraw it by (`delete-pushed-request`'s
// `request_uri_digest`), shown shortened as `cache_registry.digestKey()`
// shows a key — `sha256:` and twelve hex characters, the same twelve
// `/admin/caches` would show for the URI. A row of the old shape is simply
// not found and goes at its own `expiresAt`.
//
// **A FULL STORE REFUSES; IT NEVER FORGETS A LIVE ONE** — the used-assertion
// history's rule, for its reason turned round: a request_uri forgotten while
// somebody signs in is a sign-in that fails for nothing they did.
//
// **A LIBRARY (rule 3).** It registers no route, and requires `common/`
// modules and `oauth2_monitor.ts`, none of which requires it back. It is
// required LAZILY by `request_object.ts` and plainly by `oauth2.ts`.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape. `PushedRequests` takes the logger, `config`, `error_codes` and the
// OAuth monitor through its constructor. The STORE stays a module-level
// `realms.map()`, declared at load as before, so it is per realm and
// persisted exactly as it was. The module still exports
// `REQUEST_URI_PREFIX` and its nine functions, the functions as FACADES over
// the instance the composition root builds and installs (R2); a process
// without the root builds a default one at load.
// ---------------------------------------------------------------------------

import stsCrypto = require('../common/crypto');
// WHICH CELL MINTED AN ARTIFACT (#98 D10): a keyed tag appended to what
// this module mints and read where it is presented. A leaf library.
import cellLocator = require('../common/cell_locator');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import remoteIntents = require('../persistence/remote_intents');
import monitor = require('./oauth2_monitor');
// FAPI 2.0's request_uri lifetime (#140). A leaf.
import fapi = require('./fapi');

// A JSON-shaped value: a stored record, an entry, a listing.
type Json = any;

interface PushedRequestsDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  monitor: typeof monitor;
  // `applications.tokensEnded()` (#3426), required when first asked: a
  // request pushed before its client's tokens ended is not resolved.
  tokensEnded(clientId: string, instantMs: number): boolean;
}

// Section 2.2: "The authorization server MAY construct the request_uri value
// using the form urn:ietf:params:oauth:request_uri:<reference-value>".
const REQUEST_URI_PREFIX = 'urn:ietf:params:oauth:request_uri:';

// 32 bytes, base64url: 256 bits of reference, which is what makes guessing one
// (section 7.1) a question about the CSPRNG rather than about a rate limit.
import OauthOidcProperties = require('./properties');
// The kind of remote act a hand-over to another cell is (#1590 Q5).
const PAR_HANDOVER_INTENT = 'cells.par-handover';
const REFERENCE_BYTES = OauthOidcProperties.REFERENCE_BYTES;

// The authorization server a request was pushed at when a caller names none.
const DEFAULT_AUTHORIZATION_SERVER = 'default';

// credentialDigest(request_uri) -> the pushed request (#614). See the header
// for the shape.
// `expiresAt` (#333): the record's own expiry — see common/realms.js.
const pushedRequests = realms.map({ persist: 'oauth2.pushedRequests',
                                    retain: 'age',
                                    expiresAt: realms.expiryField('expiresAt',
                                                                  1) });

/**
 * The store of RFC 9126 pushed authorization requests and the request_uri each
 * is answered with; the endpoint and the validation are `oauth2.ts`'s.
 */
class PushedRequests {
  /**
   * The URN namespace every request_uri issued here is in (section 2.2).
   */
  static readonly REQUEST_URI_PREFIX = REQUEST_URI_PREFIX;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, settings, error codes and monitor this class
   *   reads
   */
  constructor(private readonly deps: PushedRequestsDeps) {
    deps.log.debug("Entering PushedRequests.constructor().");
    deps.log.debug("Leaving PushedRequests.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): PushedRequestsDeps {
    helpers.log.debug("Entering PushedRequests.defaultDeps().");
    helpers.log.debug("Leaving PushedRequests.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      monitor: monitor,
      tokensEnded: function (clientId: string, instantMs: number): boolean {
        return require('../common/applications').tokensEnded(clientId,
                                                             instantMs);
      }
    };
  }

  private refusal(errorCode: string, error: string,
                  description: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PushedRequests.refusal(). " + errorCode);
    log.debug("Leaving PushedRequests.refusal().");
    return errorCodes.mark({ ok: false, error: error,
                             description: description }, errorCode);
  }

  // The lifetime, bounded by the row's own range (5..600) — read directly,
  // not `|| 60`, for the code-style rule about a legal value the fallback
  // would hide.
  /**
   * Returns how long a pushed request lives, in seconds (5 to 600).
   *
   * @returns the lifetime
   */
  lifetimeS(): number {
    const { log, config } = this.deps;
    log.debug("Entering PushedRequests.lifetimeS().");
    const raw = Number(config.value('oauth2.parRequestUriLifetimeS'));
    // Under FAPI 2.0, under six hundred seconds (section 5.3.2.2 item 12).
    const seconds = fapi.requestUriLifetimeS(isFinite(raw) ?
      Math.min(600, Math.max(5, Math.floor(raw))) : 60);
    log.debug("Leaving PushedRequests.lifetimeS(). " + seconds + "s.");
    return seconds;
  }

  private capacity(): number {
    const { log, config } = this.deps;
    log.debug("Entering PushedRequests.capacity().");
    const raw = Number(config.value('oauth2.parMaxRequests'));
    log.debug("Leaving PushedRequests.capacity().");
    return isFinite(raw) && raw >= 1 ? Math.floor(raw) : 10000;
  }

  // Whether a value is a request_uri in the namespace this file issues from.
  // Case-sensitive in the reference and not in the URN's own letters, which
  // RFC 8141 section 3.1 makes case-insensitive in the NID.
  /**
   * Tells whether a value is a request_uri in the namespace this module issues
   * from.
   *
   * @param value - a request_uri
   * @returns true when it is in the namespace
   */
  isPushedRequestUri(value: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering PushedRequests.isPushedRequestUri().");
    const text = String(value === undefined || value === null ? '' : value);
    log.debug("Leaving PushedRequests.isPushedRequestUri().");
    return text.slice(0, REQUEST_URI_PREFIX.length).toLowerCase() ===
           REQUEST_URI_PREFIX && text.length > REQUEST_URI_PREFIX.length;
  }

  // The digest a request_uri is held under (#614): of the WHOLE value, the
  // namespace included, as it is presented.
  /**
   * Returns the key a request_uri is held under, and the handle a page or
   * the API names it by.
   *
   * @param requestUri - the whole request_uri
   * @returns its digest, 43 characters of base64url
   */
  static keyOf(requestUri: unknown): string {
    helpers.log.debug("Entering PushedRequests.keyOf().");
    helpers.log.debug("Leaving PushedRequests.keyOf().");
    return stsCrypto.credentialDigest(String(requestUri === undefined ||
      requestUri === null ? '' : requestUri));
  }

  // The handle as a page shows it, `cache_registry.digestKey()`'s shape: the
  // first twelve hex characters of the same SHA-256.
  /**
   * Shortens a request's handle for a page, as `digestKey()` shows a key.
   *
   * @param key - the handle
   * @returns `sha256:` and twelve hex characters
   */
  static shownHandle(key: string): string {
    helpers.log.debug("Entering PushedRequests.shownHandle().");
    helpers.log.debug("Leaving PushedRequests.shownHandle().");
    return 'sha256:' + Buffer.from(String(key || ''), 'base64url')
      .toString('hex').slice(0, 12) + '…';
  }

  // Whether a value is the shape of a handle, for the delete action's
  // check: 43 characters of base64url.
  /**
   * Tells whether a value has the shape of a request's handle.
   *
   * @param value - the value
   * @returns true when it is 43 characters of base64url
   */
  static isHandle(value: unknown): boolean {
    helpers.log.debug("Entering PushedRequests.isHandle().");
    helpers.log.debug("Leaving PushedRequests.isHandle().");
    return /^[A-Za-z0-9_-]{43}$/.test(String(value === undefined ||
      value === null ? '' : value));
  }

  // The one place a stored record becomes something a page or an API shows:
  // every fact, and the parameters, and never anything else — and never the
  // request_uri, which the store does not hold (#614): its handle instead.
  private describe(key: string, record: Json, now?: number): Json {
    const { log } = this.deps;
    log.debug("Entering PushedRequests.describe().");
    const at = typeof now === 'number' ? now : Date.now();
    const state = record.spentAt ? 'spent'
      : (record.expiresAt <= at ? 'expired' : 'live');
    log.debug("Leaving PushedRequests.describe(). " + state);
    return {
      request_uri_digest: key,
      request_uri_shown: PushedRequests.shownHandle(key),
      client_id: record.clientId,
      authorization_server: record.authorizationServer,
      state: state,
      created_at: new Date(record.createdAt).toISOString(),
      expires_at: new Date(record.expiresAt).toISOString(),
      expires_in: Math.max(0, Math.ceil((record.expiresAt - at) / 1000)),
      spent_at: record.spentAt ? new Date(record.spentAt).toISOString() :
        null,
      reads: record.reads || 0,
      client_authenticated: !!record.clientAuthenticated,
      authentication_method: record.method || '',
      source: record.source,
      request_object_alg: record.alg || '',
      request_object_encrypted: record.encrypted || '',
      dpop_jkt: record.dpopJkt || '',
      attested_jkt: record.attestedJkt || '',
      redirect_uri: String((record.params || {}).redirect_uri || ''),
      redirect_uri_unregistered: !!record.redirectRelaxed,
      response_type: String((record.params || {}).response_type || ''),
      scope: String((record.params || {}).scope || ''),
      parameters: Object.assign({}, record.params || {})
    };
  }

  // Drop every record past its expiry. A spent one is simply gone; one that
  // expired UNSPENT is counted, because a request_uri a client pushed and
  // never used is the thing somebody debugging a client wants to see.
  /**
   * Drops every record past its expiry, counting those that expired unspent.
   *
   * @param now - the time to compare with, in milliseconds
   * @returns how many records were dropped
   */
  sweep(now?: number): number {
    const { log, monitor } = this.deps;
    log.debug("Entering PushedRequests.sweep().");
    const at = typeof now === 'number' ? now : Date.now();
    const gone: Json[] = [];
    pushedRequests.forEach(function (record, key) {
      if (!record || record.expiresAt <= at) {
        gone.push({ key: key, record: record });
      }
    });
    gone.forEach(function (one) {
      pushedRequests.delete(one.key);
      if (one.record && !one.record.spentAt) {
        monitor.record(one.record.clientId, 'par.expired');
      }
    });
    log.debug("Leaving PushedRequests.sweep(). " + gone.length + " swept.");
    return gone.length;
  }

  // -------------------------------------------------------------------------
  // push(entry) — keep a validated pushed request, and answer its
  // request_uri.
  //
  //   entry.clientId             the client it is BOUND to (section 2.2)
  //   entry.authorizationServer  the authorization server it was pushed at
  //   entry.params               the authorization request, validated
  //   entry.clientAuthenticated  whether a credential VERIFIED at the push
  //   entry.method               which authentication method did
  //   entry.source               'form' or 'request' (section 3)
  //   entry.alg, entry.encrypted the request object's, where source is
  //                              'request'
  //   entry.dpopJkt              a DPoP proof's key at the push, or ''
  //   entry.attestedJkt          the attested client instance key at the
  //                              push (#229, draft-ietf-oauth-attestation-
  //                              based-client-auth section 10.4), or ''
  //   entry.redirectRelaxed      whether section 2.4 let the redirect_uri in
  //
  // Answers `{ ok, requestUri, expiresIn }` or a refusal. It is the
  // endpoint's job to have validated everything first; this checks only what
  // it owns.
  // -------------------------------------------------------------------------
  /**
   * Keeps a validated pushed request, bound to the client that pushed it and
   * the authorization server it was pushed at, and mints its request_uri.
   *
   * The caller has validated the request; this checks only what it owns.
   *
   * @param entry - `clientId`, `authorizationServer`, `params`,
   *   `clientAuthenticated`, `method`, `source`, `alg`, `encrypted`, `dpopJkt`,
   *   `attestedJkt` and `redirectRelaxed`
   * @returns `{ ok, requestUri, expiresIn }`, or a refusal
   */
  push(entry: Json): Json {
    const { log, errorCodes, monitor } = this.deps;
    log.debug("Entering PushedRequests.push().");
    const options = entry || {};
    const clientId = String(options.clientId || '');
    if (!clientId) {
      // Unreachable from the endpoint, which refuses a push with no
      // client_id (section 2.1) long before this — and a reference bound to
      // nobody is not one this file can make.
      log.debug("Leaving PushedRequests.push(). No client to bind it to.");
      return this.refusal('STS-OAUTH-0405', 'invalid_request',
        'a pushed authorization request is bound to the client that pushed ' +
        'it (RFC 9126 section 2.2), and this one names no client.');
    }
    const now = Date.now();
    if (pushedRequests.size >= this.capacity()) {
      this.sweep(now);
    }
    if (pushedRequests.size >= this.capacity()) {
      log.warn(errorCodes.tag('STS-OAUTH-0408') + 'par: this realm holds ' +
               pushedRequests.size + ' live pushed authorization requests ' +
               '(oauth2.parMaxRequests), and the push from "' + clientId +
               '" was refused rather than forgetting one.');
      log.debug("Leaving PushedRequests.push(). The store is full.");
      return this.refusal('STS-OAUTH-0408', 'temporarily_unavailable',
        'this authorization server is holding as many pushed authorization ' +
        'requests as it is configured to (oauth2.parMaxRequests), all of ' +
        'them still live. Retry shortly; a live request_uri is never ' +
        'forgotten to make room.');
    }
    const seconds = this.lifetimeS();
    // The reference is stamped with the minting cell (#98 D10): the
    // browser that carries it may reach another cell, whose edge relays the
    // authorization request here.
    const requestUri = REQUEST_URI_PREFIX + cellLocator.stamp(
      stsCrypto.randomBytes(REFERENCE_BYTES).toString('base64url'));
    const params = Object.assign({}, options.params || {});
    delete params.request;
    delete params.request_uri;
    pushedRequests.set(PushedRequests.keyOf(requestUri), {
      clientId: clientId,
      authorizationServer: String(options.authorizationServer ||
                                  DEFAULT_AUTHORIZATION_SERVER),
      params: params,
      createdAt: now,
      expiresAt: now + seconds * 1000,
      spentAt: 0,
      reads: 0,
      clientAuthenticated: !!options.clientAuthenticated,
      method: String(options.method || ''),
      source: options.source === 'request' ? 'request' : 'form',
      alg: String(options.alg || ''),
      encrypted: String(options.encrypted || ''),
      dpopJkt: String(options.dpopJkt || ''),
      attestedJkt: String(options.attestedJkt || ''),
      redirectRelaxed: !!options.redirectRelaxed
    });
    monitor.record(clientId, 'par.pushed');
    if (options.source === 'request') {
      monitor.record(clientId, 'par.request_object');
    }
    if (options.dpopJkt) {
      monitor.record(clientId, 'par.dpop_bound');
    }
    if (options.redirectRelaxed) {
      monitor.record(clientId, 'par.redirect_relaxed');
    }
    log.info('par: client "' + clientId + '" pushed an authorization ' +
             'request (' + options.source + ', ' +
             (options.clientAuthenticated
               ? 'authenticated by ' + options.method :
               'not authenticated') +
             '), valid ' + seconds + 's.');
    log.debug("Leaving PushedRequests.push().");
    return { ok: true, requestUri: requestUri, expiresIn: seconds };
  }

  // -------------------------------------------------------------------------
  // resolve(requestUri, clientId, opts) — what `request_object.ts` calls for
  // a request_uri in this namespace at the authorization endpoint.
  //
  //   opts.authorizationServer  the authorization server the request selected
  //   opts.req                  the request, for its `__asProfile` if the
  //                             caller had no name for it
  //
  // Answers `{ ok: true, params, alg, encrypted, pushed }` or a refusal whose
  // error is `invalid_request_uri` (RFC 9101 section 7, which section 4 of
  // RFC 9126 builds on). Every refusal here is answered by `oauth2.ts` as a
  // 400 ON THIS SERVER, never redirected: the redirect_uri is inside the
  // request this could not find.
  //
  // Counts one read. It does NOT spend — see decision 2 in the header.
  // -------------------------------------------------------------------------
  /**
   * Returns the pushed request a request_uri names, for the authorization
   * endpoint. It counts a read and does not spend the request_uri.
   *
   * @param requestUri - the request_uri presented
   * @param clientId - the client_id of the authorization request
   * @param opts - `authorizationServer` the request selected, and `req`
   * @returns `{ ok: true, params, alg, encrypted, pushed }`, or a refusal whose
   *   error is `invalid_request_uri`
   */
  resolve(requestUri: unknown, clientId: unknown, opts?: Json): Json {
    const { log, monitor } = this.deps;
    const self = this;
    log.debug("Entering PushedRequests.resolve().");
    const options = opts || {};
    const uri = String(requestUri || '');
    const client = String(clientId || '');
    const server = String(options.authorizationServer ||
                          (options.req && options.req.__asProfile) ||
                          DEFAULT_AUTHORIZATION_SERVER);
    const refused = function (code, description) {
      log.debug("Entering refused().");
      monitor.record(client, 'par.resolve_refused',
                     { error: 'invalid_request_uri' });
      log.info('par: the request_uri from "' + (client || '(no client_id)') +
               '" was refused: ' + description);
      log.debug("Leaving refused().");
      return self.refusal(code, 'invalid_request_uri', description);
    };
    if (!this.isPushedRequestUri(uri)) {
      log.debug("Leaving PushedRequests.resolve(). Not in this namespace.");
      return refused('STS-OAUTH-0410', 'the request_uri "' + uri + '" is ' +
        'not one this authorization server issues: a pushed request_uri ' +
        'begins "' + REQUEST_URI_PREFIX + '" (RFC 9126 section 2.2).');
    }
    const now = Date.now();
    // Hashed as it is presented (#614).
    const key = PushedRequests.keyOf(uri);
    const record = pushedRequests.get(key);
    if (!record) {
      log.debug("Leaving PushedRequests.resolve(). Unknown.");
      return refused('STS-OAUTH-0410', 'the request_uri is not one this ' +
        'authorization server issued, or it expired and was swept. A ' +
        'request_uri is valid for oauth2.parRequestUriLifetimeS seconds ' +
        'from the push (RFC 9126 section 2.2); push the request again.');
    }
    if (record.expiresAt <= now) {
      log.debug("Leaving PushedRequests.resolve(). Expired.");
      return refused('STS-OAUTH-0411', 'the request_uri expired ' +
        new Date(record.expiresAt).toISOString() + ' — "an expired ' +
        'request_uri MUST be rejected as invalid" (RFC 9126 section 4). ' +
        'Push the request again.');
    }
    if (String(record.clientId) !== client) {
      // Before "spent", so a client that is not the owner learns nothing
      // about the state of somebody else's reference.
      log.debug("Leaving PushedRequests.resolve(). Another client's.");
      return refused('STS-OAUTH-0413', 'the request_uri was pushed by a ' +
        'different client than client_id "' + client + '" — a request_uri ' +
        'is bound to the client that pushed it (RFC 9126 section 2.2).');
    }
    if (String(record.authorizationServer) !== server) {
      log.debug("Leaving PushedRequests.resolve(). Another authorization " +
                "server's.");
      return refused('STS-OAUTH-0414', 'the request_uri was pushed at the "' +
        record.authorizationServer + '" authorization server and is being ' +
        'used at "' + server + '". A credential does not cross between the ' +
        'authorization servers this process serves.');
    }
    if (this.deps.tokensEnded(client, Number(record.createdAt) || 0)) {
      log.debug("Leaving PushedRequests.resolve(). Its client's tokens " +
                "ended.");
      return refused('STS-OAUTH-1060', 'the request_uri was pushed before ' +
        'the registration of its client was withdrawn or its entry ' +
        'deleted, and that ended it. Push the request again.');
    }
    if (record.spentAt) {
      log.debug("Leaving PushedRequests.resolve(). Already spent.");
      return refused('STS-OAUTH-0412', 'the request_uri was already used: ' +
        'an authorization response was issued on it at ' +
        new Date(record.spentAt).toISOString() + '. A client "MUST only ' +
        'use a request_uri value once" (RFC 9126 section 4); push the ' +
        'request again.');
    }
    record.reads = (record.reads || 0) + 1;
    pushedRequests.set(key, record);
    monitor.record(client, 'par.resolved');
    log.debug("Leaving PushedRequests.resolve(). Read " + record.reads +
              " time(s).");
    return {
      ok: true,
      params: Object.assign({}, record.params),
      alg: record.alg || '',
      encrypted: record.encrypted || '',
      pushed: {
        requestUri: uri,
        clientAuthenticated: !!record.clientAuthenticated,
        method: record.method || '',
        source: record.source,
        dpopJkt: record.dpopJkt || '',
        attestedJkt: record.attestedJkt || '',
        redirectUriAuthenticated: !!record.redirectRelaxed,
        expiresAt: record.expiresAt
      }
    };
  }

  // -------------------------------------------------------------------------
  // spend(requestUri) — an authorization response was issued on it. Answers
  // whether anything was spent. Kept until its expiry, marked, so a replay is
  // refused as USED rather than as unknown.
  // -------------------------------------------------------------------------
  /**
   * Marks a request_uri spent when an authorization response is issued on it,
   * so a replay is refused as used.
   *
   * @param requestUri - the request_uri
   * @returns true when something was spent
   */
  spend(requestUri: unknown): boolean {
    const { log, monitor } = this.deps;
    log.debug("Entering PushedRequests.spend().");
    const key = PushedRequests.keyOf(requestUri || '');
    const record = pushedRequests.get(key);
    if (!record || record.spentAt) {
      log.debug("Leaving PushedRequests.spend(). Nothing to spend.");
      return false;
    }
    record.spentAt = Date.now();
    pushedRequests.set(key, record);
    monitor.record(record.clientId, 'par.spent');
    log.debug("Leaving PushedRequests.spend().");
    return true;
  }

  // -------------------------------------------------------------------------
  // THE LISTING, for the monitoring page and `/admin-api`, newest first and
  // paginated. `opts.state` narrows to 'live', 'spent' or 'all' (the default,
  // which is every record not yet swept); `opts.clientId` to one client.
  // -------------------------------------------------------------------------
  /**
   * Lists the pushed requests, newest first and paginated.
   *
   * @param opts - `state` (`live`, `spent` or `all`), `clientId`, `offset` and
   *   `limit`
   * @returns `{ total, offset, limit, capacity, lifetime_s, items }`
   */
  list(opts?: Json): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PushedRequests.list().");
    const options = opts || {};
    const now = Date.now();
    this.sweep(now);
    const wanted = ['live', 'spent'].indexOf(options.state) >= 0 ?
                   options.state : 'all';
    const client = options.clientId ? String(options.clientId) : '';
    const rows: Json[] = [];
    pushedRequests.forEach(function (record, key) {
      const shown = self.describe(String(key), record, now);
      if (wanted !== 'all' && shown.state !== wanted) {
        return;
      }
      if (client && shown.client_id !== client) {
        return;
      }
      rows.push(shown);
    });
    rows.sort(function (a, b) {
      return a.created_at < b.created_at ? 1 :
             (a.created_at > b.created_at ? -1 : 0);
    });
    const offset = Math.max(0, Math.floor(Number(options.offset) || 0));
    const limitRaw = Math.floor(Number(options.limit));
    const limit = isFinite(limitRaw) && limitRaw > 0 ?
      Math.min(limitRaw, 500) : 50;
    log.debug("Leaving PushedRequests.list(). " + rows.length + " row(s).");
    return {
      total: rows.length,
      offset: offset,
      limit: limit,
      capacity: this.capacity(),
      lifetime_s: this.lifetimeS(),
      items: rows.slice(offset, offset + limit)
    };
  }

  // BY THE HANDLE (#614): what the monitoring page and the API list, and
  // the only name for a request this service still has.
  /**
   * Describes one pushed request.
   *
   * @param handle - the request's handle, the digest of its request_uri
   * @returns its description, or null
   */
  get(handle: unknown): Json | null {
    const { log } = this.deps;
    log.debug("Entering PushedRequests.get().");
    const key = String(handle || '');
    const record = pushedRequests.get(key);
    log.debug("Leaving PushedRequests.get(). " +
              (record ? 'Found.' : 'Not found.'));
    return record ? this.describe(key, record) : null;
  }

  // An administrator withdrew a request_uri, by its handle (#614). Answers
  // whether there was one.
  /**
   * Withdraws a pushed request, for an administrator.
   *
   * @param handle - the request's handle, the digest of its request_uri
   * @returns true when there was one
   */
  remove(handle: unknown): boolean {
    const { log, monitor } = this.deps;
    log.debug("Entering PushedRequests.remove().");
    const key = String(handle || '');
    const record = pushedRequests.get(key);
    if (!record) {
      log.debug("Leaving PushedRequests.remove(). Nothing to remove.");
      return false;
    }
    pushedRequests.delete(key);
    monitor.record(record.clientId, 'par.deleted');
    log.debug("Leaving PushedRequests.remove().");
    return true;
  }
}

// ---------------------------------------------------------------------------
// A PUSHED REQUEST HANDED TO ANOTHER CELL (#98 D9). A flow that restarts at
// its person's home cell starts from the authorization request, and one that
// names a request_uri names a record THIS cell holds — so the record is sent
// home first, under the same key (the reference's digest, #614 — the
// reference itself is not sent), and the browser pinned there finds it.
// The reference keeps this cell's tag, which is harmless: a pinned browser's
// affinity wins over an artifact's tag on a browser route
// (`common/cell_placement.ts`), and the record is only ever read by the cell
// the browser is pinned to.
//
// STATIC, because the store is this module's, not an instance's, and the
// operation is registered once at load (`common/cell_channel.ts` keeps a map;
// registering binds and dials nothing).
// ---------------------------------------------------------------------------
/**
 * Pushed requests handed between the cells of a service deployed as cells.
 */
class PushedRequestHandover {
  /**
   * Sends a pushed request this cell holds to another cell.
   *
   * BETWEEN TWO UNITS (#1590; rcbj, 2026-12-17, Q5: "Undo the write in
   * another cell"). The receiving cell keeps what it is sent whatever
   * happens here, so the hand-over is a remote act
   * (`persistence/remote_intents.js`, kind `PAR_HANDOVER_INTENT`): the
   * request's unit is committed before the call, and a hand-over that is
   * not finished — the call's answer lost, or its settle not committed —
   * has the copy DELETED at the receiving cell (`drop-pushed-request`),
   * which is safe to ask twice. A finished one removes its intent row in
   * the settle's own commit, BEFORE this resolves and the browser is sent,
   * so a process that stops after that leaves nothing to undo.
   *
   * @param realmId - the realm
   * @param requestUri - the reference
   * @param cellId - the receiving cell
   * @returns a promise of true when it was sent, false when not held here
   * @throws (rejects) when it was not handed over
   */
  static async handOver(realmId: string, requestUri: string,
                        cellId: string): Promise<boolean> {
    helpers.log.debug("Entering PushedRequestHandover.handOver().");
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    let record = null;
    const key = PushedRequests.keyOf(requestUri);
    realms.run(realm, function () {
      record = pushedRequests.get(key);
    });
    if (!record) {
      helpers.log.debug("Leaving PushedRequestHandover.handOver(). None.");
      return false;
    }
    const channel = require('../common/cell_channel');
    const done = await remoteIntents.perform({
      kind: PAR_HANDOVER_INTENT, target: cellId + ':' + key,
      data: { cell: cellId, key: key },
      call: async function () {
        await channel.call(cellId, 'adopt-pushed-request',
                           { realm: realmId, key: key, record: record });
        return { outcome: 'done' };
      },
      settle: function (answer: any) {
        // Nothing here records it: the browser is sent there next.
        return answer;
      }
    });
    if (!done.ok || !done.value || done.value.outcome !== 'done') {
      helpers.log.debug("Leaving PushedRequestHandover.handOver(). Not " +
                        "handed over.");
      throw new Error(String((done.value && done.value.why) || done.why ||
                             'it was not handed over'));
    }
    helpers.log.debug("Leaving PushedRequestHandover.handOver().");
    return true;
  }

  /**
   * The undoing of a hand-over that was not finished
   * (`PAR_HANDOVER_INTENT`): the copy deleted at the receiving cell.
   *
   * WHAT A ROW LEFT MEANS (#2919's review). The settle's commit removes the
   * row before `handOver()` resolves, so a row is left only when the
   * hand-over failed — and the caller was told: `authn.ts` logs
   * STS-CELL-0041 and still sends the browser home, without the request.
   * The copy is normally deleted before that, by this same function run at
   * once inside `perform()`. Only when the receiving cell cannot be asked
   * then does the job delete it later, possibly while that flow is under
   * way; the flow then ends as 0041 said it would, with the request_uri
   * unknown (or, already spent, still refused). Deleting it is the chosen
   * answer: the request was not handed over, and the home cell must not
   * keep a copy this cell disowned.
   *
   * @param row - the intent: `data.cell`, `data.key`
   * @returns `{ done }` or `{ retry }`
   */
  static async recoverHandOver(row: any): Promise<any> {
    helpers.log.debug("Entering PushedRequestHandover.recoverHandOver().");
    const cellId = String((row.data && row.data.cell) || '');
    try {
      await require('../common/cell_channel').call(cellId,
        'drop-pushed-request', { realm: realms.currentId(),
                                 key: String((row.data && row.data.key) ||
                                             '') });
    } catch (e) {
      helpers.log.debug("Caught in PushedRequestHandover.recoverHandOver()" +
                        ": " + ((e && e.message) || e));
      helpers.log.debug("Leaving PushedRequestHandover.recoverHandOver(). " +
                        "Again later.");
      return { retry: 'cell "' + cellId + '" could not be asked to delete ' +
               'it: ' + ((e && e.message) || e) };
    }
    helpers.log.debug("Leaving PushedRequestHandover.recoverHandOver().");
    return { done: 'deleted at cell "' + cellId + '"' };
  }

  /**
   * Takes a pushed request another cell handed over.
   *
   * @param body - `{ realm, key, record }`, the key the reference's digest
   * @returns `{ adopted: true }`
   * @throws an Error for a malformed hand-over or an unknown realm
   */
  static adopt(body: any): { adopted: boolean } {
    helpers.log.debug("Entering PushedRequestHandover.adopt().");
    const key = String((body && body.key) || '');
    if (!PushedRequests.isHandle(key) || !body.record ||
        typeof body.record !== 'object') {
      helpers.log.debug("Leaving PushedRequestHandover.adopt(). Malformed.");
      throw new Error('not a pushed authorization request');
    }
    const realm = realms.get(String(body.realm || '')) ||
      (String(body.realm || '') ? null : realms.get(realms.DEFAULT_ID));
    if (!realm) {
      helpers.log.debug("Leaving PushedRequestHandover.adopt(). No realm.");
      throw new Error('no such realm');
    }
    realms.run(realm, function () {
      pushedRequests.set(key, body.record);
    });
    helpers.log.info('par: a pushed authorization request was handed over ' +
                     'from another cell, for a flow restarting here.');
    helpers.log.debug("Leaving PushedRequestHandover.adopt().");
    return { adopted: true };
  }

  /**
   * `drop-pushed-request`: deletes a pushed request another cell handed
   * over and did not finish handing over (#1590 Q5). Deleting one that is
   * not here is not an error, so the caller may ask again.
   *
   * @param body - `{ realm, key }`, the key the reference's digest
   * @returns `{ dropped }`
   * @throws an Error for a malformed request or an unknown realm
   */
  static drop(body: any): { dropped: boolean } {
    helpers.log.debug("Entering PushedRequestHandover.drop().");
    const key = String((body && body.key) || '');
    const realm = realms.get(String((body && body.realm) || '')) ||
      (String((body && body.realm) || '') ? null
        : realms.get(realms.DEFAULT_ID));
    if (!PushedRequests.isHandle(key) || !realm) {
      helpers.log.debug("Leaving PushedRequestHandover.drop(). Malformed.");
      throw new Error('not a pushed authorization request in a realm here');
    }
    let dropped = false;
    realms.run(realm, function () {
      dropped = pushedRequests.delete(key);
    });
    if (dropped) {
      helpers.log.warn(errorCodes.tag('STS-CELL-0218') + 'par: a pushed ' +
                       'authorization request another cell handed over ' +
                       'was deleted here: the flow that sent it did not ' +
                       'restart here.');
    }
    helpers.log.debug("Leaving PushedRequestHandover.drop().");
    return { dropped: dropped };
  }
}

require('../common/cell_channel').registerOp('adopt-pushed-request',
  function (body: any) {
    return PushedRequestHandover.adopt(body);
  });
require('../common/cell_channel').registerOp('drop-pushed-request',
  function (body: any) {
    return PushedRequestHandover.drop(body);
  }, { reads: true });

// The hand-over as a remote act (#1590 Q5): see handOver(). It holds no
// secret: the record goes in the call, and the row keeps only where it went
// and the reference's digest.
remoteIntents.define(PAR_HANDOVER_INTENT, {
  title: 'A pushed authorization request handed to another cell',
  recover: function (row: any) {
    return PushedRequestHandover.recoverHandOver(row);
  }
});

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<PushedRequests>(
  'oauth-oidc/par',
  () => new PushedRequests(PushedRequests.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * RFC 9126 pushed authorization requests: the store and the request_uri.
 *
 * The composition root builds the instance; each function here forwards to it.
 *
 * @namespace
 */
export = {
  PushedRequests: PushedRequests,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: PushedRequests): void => slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  REQUEST_URI_PREFIX: PushedRequests.REQUEST_URI_PREFIX,
  keyOf: PushedRequests.keyOf,
  shownHandle: PushedRequests.shownHandle,
  isHandle: PushedRequests.isHandle,
  // Handed between cells (#98 D9).
  handOver: PushedRequestHandover.handOver,
  PushedRequestHandover: PushedRequestHandover,
  PAR_HANDOVER_INTENT: PAR_HANDOVER_INTENT,
  isPushedRequestUri: slot.forward('isPushedRequestUri'),
  lifetimeS: slot.forward('lifetimeS'),
  push: slot.forward('push'),
  resolve: slot.forward('resolve'),
  spend: slot.forward('spend'),
  sweep: slot.forward('sweep'),
  list: slot.forward('list'),
  get: slot.forward('get'),
  remove: slot.forward('remove')
};
