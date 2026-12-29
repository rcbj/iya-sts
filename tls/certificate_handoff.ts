// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: certificate_handoff.ts
//
// ===========================================================================
// A CERTIFICATE SIGN-IN ON A LISTENER OF ITS OWN, BOUND TO THE SIGN-IN THAT
// SENT THE PERSON THERE (#2012, rcbj 2026-11-23: an option, OFF BY DEFAULT).
//
// **WHY.** The sign-in screen offers the certificate ON ITS OWN CONNECTION
// (#1051), so the listener the screen is on has to ask every connection for
// one — and a browser with a smart card in the reader then prompts for it,
// and for its PIN, whoever came to type a password. FIPS 201-3's PKI-AUTH is
// client-authenticated TLS (RFC 8446 sections 4.3.2 and 4.4.3); it only needs
// the TLS ask on the ONE request that carries the certificate. So, with
// `certSignIn.handoff` on:
//
//   1. the screen's view carries `certificate.handoff`, a link to
//      `/authn/certificate/continue?h=<id>` — on the listener the
//      `certificate-sign-in` hosted application is mapped to
//      (`listeners.applications`), a custom listener whose `clientAuth` asks
//      for a certificate. The id names a HANDOFF in this file's store: the
//      pending sign-in it is for and the browser's sign-on session
//      (`sts_session`), live for `HANDOFF_S`;
//   2. on that listener the browser and the operating system's smart-card
//      stack choose the certificate and ask for the PIN, and the card signs
//      the handshake. `continue()` holds the certificate to exactly what the
//      screen's own door holds it to (`tls_server.screenCertificateHolder()`:
//      revocation, the identity gate, every certificate sign-in profile, the
//      card-authentication refusal) in the pending sign-in's realm, writes the
//      answer on the handoff, and sends the browser back to the screen;
//   3. the screen's view offers "Continue as <name> with your certificate"
//      from that answer, and the act (`authn.ts`'s `certificateSignIn()`)
//      completes the pending sign-in as it would have for the certificate on
//      its connection — the policy, the risk, a second factor.
//
// **THE BINDING, BOTH LEGS.** The certificate is bound to the transaction
// that started the handoff, not merely to the link: `continue()` refuses a
// request whose `sts_session` is not the browser's that the view was drawn
// for (STS-TLS-0075), so a link sent to somebody else cannot attach THEIR
// certificate to the sender's sign-in, and the act takes the answer only
// from a handoff bound to the acting browser's session and its own pending
// sign-in, once. The cookie must therefore reach the certificate listener:
// mapped with `session: true` (`common/hosted_applications.js`), the
// application falls under `listener_map.js`'s cookie rule (D3) — one host
// name, or every host under `authn.cookieDomain` — and a mapping that breaks
// it is refused when written.
//
// **WHAT IT IS NOT.** It is not a second door: the certificate's questions are
// the screen's, asked by the same function, and the sign-in is the screen's
// act. Off, the link is not drawn and `continue()` answers 400
// (STS-TLS-0074) for every id.
//
// **A DIRECT NAME BESIDE A CDN (#1342).** When the certificate listener's
// host is not the sign-in host, the screen posts a proof to that host and
// the browser returns to the pinned public issuer with `certcont` and `h`
// in the fragment. The session cookie stays host-only: nothing here sets
// `authn.cookieDomain`. A direct-name session (`certxfer`) is adopted by a
// new handle on the public host; the arrival row is not signed in.
//
// **A TRANSFER IS ITS ARRIVAL BROWSER'S (#2478).** The navigation token is
// minted only for a browser holding a session on the public name and
// carries a keyed digest of that session; the `certxfer` row keeps it as
// `arrival`, and holder and accept refuse any other browser, and a row
// with none, with 403 `STS-TLS-0098` before claiming anything. Without it a
// transfer minted on one person's certificate and sent to another signed
// the second in as the first: a login CSRF.
//
// A ROUTE MODULE (#50's R1): requiring it registers nothing; the composition
// root calls `registerRoutes()`. `authn/authn.ts` and `tls/tls_server.js` are
// reached at the request.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import Sentence = require('../common/sentence');
import HttpStatus = require('../common/http_status');

type Json = any;

/** Where the certificate listener answers. */
const CONTINUE_PATH = '/authn/certificate/continue';

/** The screen it goes back to. */
const LOGIN_PATH = '/authn/login';

/** How long a handoff is live, seconds: a PIN prompt and a card. */
import TlsProperties = require('./properties');
const HANDOFF_S = TlsProperties.HANDOFF_S;

// 43, or 55 once a cell stamp is appended (#1342). Lookup strips nothing.
const HANDOFF_ID = /^[A-Za-z0-9_-]{43}(?:[A-Za-z0-9_-]{12})?$/;

/** How long a cross-host continuation or a navigation token is live. */
const CONTINUATION_S = TlsProperties.CONTINUATION_S;

// The key `digestOf()` falls back to where the keystore holds no digest
// key. Made at first use, never written down: a restart forgets every
// token it made, which is all a sixty-second token needs.
let handoffProcessKey: Buffer | null = null;

// THE HANDOFFS. Per realm at the declaration (`tests/realm_isolation.js`),
// kept in the store as a pending sign-in is, so the listener and the screen
// may be answered by different processes or nodes; each row expires with
// its handoff. id -> { pendingId, sid, expires, state, result }.
const handoffs = realms.map({ persist: 'tls.certificateHandoffs',
                              retain: 'age',
                              expiresAt: realms.expiryField('expires', 1) });

interface CertificateHandoffDeps {
  log: typeof helpers.log;
  helpers: typeof helpers;
  config: typeof config;
  realms: typeof realms;
  errorCodes: typeof errorCodes;
  stsCrypto: typeof stsCrypto;
  store: Json;
  now: () => number;
  // Reached at the request (header).
  loadAuthn: () => Json;
  loadTlsServer: () => Json;
  loadIdentityAssurance: () => Json;
}

/**
 * The certificate sign-in handoff to a listener that asks for a certificate
 * (#2012).
 */
class CertificateHandoff {
  static readonly CONTINUE_PATH = CONTINUE_PATH;

  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: CertificateHandoffDeps) {
    deps.log.debug("Entering CertificateHandoff.constructor().");
    deps.log.debug("Leaving CertificateHandoff.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): CertificateHandoffDeps {
    helpers.log.debug("Entering CertificateHandoff.defaultDeps().");
    helpers.log.debug("Leaving CertificateHandoff.defaultDeps().");
    return {
      log: helpers.log, helpers: helpers, config: config, realms: realms,
      errorCodes: errorCodes, stsCrypto: stsCrypto, store: handoffs,
      now: Date.now,
      loadAuthn: function (): Json {
        return require('../authn/authn');
      },
      loadTlsServer: function (): Json {
        return require('./tls_server');
      },
      loadIdentityAssurance: function (): Json {
        return require('../common/identity_assurance');
      }
    };
  }

  /**
   * Whether the handoff is offered in the ambient realm.
   *
   * @returns true where `certSignIn.handoff` is on
   */
  enabled(): boolean {
    const { log, config: settings } = this.deps;
    log.debug("Entering CertificateHandoff.enabled().");
    let on = false;
    try {
      on = settings.value('certSignIn.handoff') === true;
    } catch (e) {
      log.debug("Caught in CertificateHandoff.enabled(): " +
                ((e && e.message) || e));
      on = false;
    }
    log.debug("Leaving CertificateHandoff.enabled(). " + on);
    return on;
  }

  /**
   * The sign-on session id behind a request's cookie, or ''.
   *
   * @param req - the request
   * @returns the id
   */
  private sessionIdOf(req: Json): string {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.sessionIdOf().");
    let sid = '';
    try {
      const authn = this.deps.loadAuthn();
      const found = authn.cookieSession(req, authn.SESSION_COOKIE);
      sid = String((found && found.id) || '');
    } catch (e) {
      log.debug("Caught in CertificateHandoff.sessionIdOf(): " +
                ((e && e.message) || e));
      sid = '';
    }
    log.debug("Leaving CertificateHandoff.sessionIdOf(). " +
              (sid ? 'A session.' : 'None.'));
    return sid;
  }

  /**
   * A handoff that is still live, or null.
   *
   * @param id - the handoff's id
   * @returns the row, or null
   */
  private live(id: string): Json {
    const { log, store } = this.deps;
    log.debug("Entering CertificateHandoff.live().");
    const row = HANDOFF_ID.test(String(id || '')) ? store.get(String(id))
                                                    : null;
    const ok = !!row && Number(row.expires) > this.deps.now();
    log.debug("Leaving CertificateHandoff.live(). " + ok);
    return ok ? row : null;
  }

  /**
   * The link the screen draws for a pending sign-in, reusing the handoff the
   * record already names while it is live and bound to this browser; null
   * where the handoff is off or the browser holds no session to bind to.
   *
   * @param req - the view's request
   * @param pendingId - the pending sign-in's id
   * @param already - the handoff id the record names, if any
   * @returns `{ id, href }`, or null
   */
  offer(req: Json, pendingId: string, already: string): Json {
    const { log, helpers: h, store, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.offer().");
    if (!this.enabled()) {
      log.debug("Leaving CertificateHandoff.offer(). Off.");
      return null;
    }
    const sid = this.sessionIdOf(req);
    if (!sid) {
      log.debug("Leaving CertificateHandoff.offer(). No session.");
      return null;
    }
    const door = this.crossHostDoor(req);
    // A cross-host proof cannot be shown twice: only its hash is stored.
    // A fresh row is minted each time the screen asks.
    let id = door.cross ? '' : String(already || '');
    const held = this.live(id);
    let proof = '';
    if (!held || held.sid !== sid || held.pendingId !== String(pendingId) ||
        held.state !== 'issued' || door.cross) {
      id = c.randomToken(256);
      if (door.cross) {
        id = this.stampId(id);
        proof = c.randomToken(256);
      }
      const row: Json = { pendingId: String(pendingId), sid: sid,
                          expires: this.deps.now() + HANDOFF_S * 1000,
                          state: 'issued', result: null };
      if (door.cross) {
        row.crossHost = true;
        row.kind = 'certcont';
        row.proofHash = this.hashOf(proof);
      }
      store.set(id, row);
    }
    const href = door.cross
      ? door.base + this.deps.realms.currentPrefix() + CONTINUE_PATH +
        '?h=' + encodeURIComponent(id)
      : h.urlOf(req, CONTINUE_PATH) + '?h=' + encodeURIComponent(id);
    log.debug("Leaving CertificateHandoff.offer(). " +
              (door.cross ? 'Cross-host ' : '') + id.slice(0, 8) + '.');
    const out: Json = { id: id, href: href };
    if (door.cross) {
      out.handoffAction = href;
      out.proof = proof;
    }
    return out;
  }

  /**
   * What the certificate listener found, for the pending sign-in and the
   * browser asking: the holder in `screenCertificateHolder()`'s shape, its
   * `recordVerification()` rebuilt, or the refusal; null where the handoff
   * named is not this browser's, not this sign-in's, or not yet presented.
   * `consume` marks it used, so an answer completes one sign-in.
   *
   * @param req - the screen's request
   * @param pendingId - the pending sign-in's id
   * @param id - the handoff id the record names
   * @param consume - true at the act
   * @returns the holder or the refusal, or null
   */
  resultFor(req: Json, pendingId: string, id: string, consume: boolean): Json {
    const { log, store } = this.deps;
    log.debug("Entering CertificateHandoff.resultFor().");
    const row = this.live(id);
    if (!row || row.state !== 'presented' || !row.result ||
        row.pendingId !== String(pendingId) ||
        row.sid !== this.sessionIdOf(req)) {
      log.debug("Leaving CertificateHandoff.resultFor(). None here.");
      return null;
    }
    if (consume) {
      store.set(String(id), Object.assign({}, row, { state: 'used' }));
    }
    const kept = row.result;
    if (!kept.ok) {
      log.debug("Leaving CertificateHandoff.resultFor(). A refusal.");
      return { ok: false, code: String(kept.code || 'STS-AUTHN-0463'),
               why: CertificateHandoff.revived(kept.whyMessage,
                                               String(kept.why || '')) ||
                    String(kept.why || '') };
    }
    const self = this;
    log.debug("Leaving CertificateHandoff.resultFor(). " + kept.username);
    return {
      ok: true, handedOff: true,
      username: String(kept.username), credentialId: String(kept.credentialId),
      serial: String(kept.serial || ''),
      amr: Array.isArray(kept.amr) ? kept.amr.map(String) : ['swk'],
      // A smart card or not (#2031), as the listener's door found it.
      smartCard: kept.smartCard === true,
      pivCard: kept.pivCard === true,
      cardAuth: kept.cardAuth === true,
      revocationSaid: String(kept.revocationSaid || ''),
      recordVerification: function recordVerification(): void {
        self.deps.log.debug('Entering recordVerification(). (handoff)');
        const facts = Object.assign({}, kept.facts || {});
        if (row.crossHost) {
          facts.crossHost = true;
        }
        self.deps.loadIdentityAssurance().recordAutomatic(
          String(kept.username), 'certificate', facts);
        self.deps.log.info('tls: ' + String(kept.username) + ' continued ' +
          'at the sign-in screen with a client certificate presented on ' +
          'the certificate sign-in listener. The chain verified and ' +
          String(kept.revocationSaid || ''));
        self.deps.log.debug('Leaving recordVerification(). (handoff)');
      }
    };
  }

  /**
   * A sentence the handoff row kept as its message, said again from its key
   * (`oid4vc/vc_signin.ts`'s `revived()` rule: a key this build's English
   * catalog lacks says the English kept); null for none.
   *
   * @param message - `{ key, params }`, or null
   * @param english - the English kept beside it
   * @returns the sentence, or null
   */
  static revived(message: Json, english?: string): Sentence | null {
    helpers.log.debug("Entering CertificateHandoff.revived().");
    if (!message || typeof message !== 'object' ||
        typeof message.key !== 'string' ||
        message.key.indexOf('refusals.') !== 0) {
      helpers.log.debug("Leaving CertificateHandoff.revived(). None.");
      return null;
    }
    const params: Record<string, string | number | Sentence> = {};
    const given = message.params && typeof message.params === 'object'
      ? message.params : {};
    Object.keys(given).forEach(function (name: string) {
      const value = given[name];
      params[name] = value && typeof value === 'object'
        ? (CertificateHandoff.revived(value) || '')
        : (typeof value === 'number' ? value : String(value));
    });
    helpers.log.debug("Leaving CertificateHandoff.revived().");
    return Sentence.say(message.key, params, english);
  }

  /**
   * Sends a refusal of the listener's own: English, plain text, never
   * cached, with no referrer — the handoff id is in the address.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param why - the sentence
   */
  // error-code: none — the helper's definition; each caller marks its code
  private refuse(res: Json, status: number, why: string): void {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.refuse(). " + status);
    res.status(status).type('text/plain').set({
      'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'
    }).send(why + '\n');
    log.debug("Leaving CertificateHandoff.refuse().");
  }

  /**
   * SHA-256 of a secret, hex, for a row that must not keep the secret.
   *
   * @param text - the secret
   * @returns the digest
   */
  private hashOf(text: string): string {
    const { log, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.hashOf().");
    log.debug("Leaving CertificateHandoff.hashOf().");
    return c.digest('sha256', String(text || ''), 'hex');
  }

  /**
   * Appends the cell stamp. Single-cell mode leaves the id at 43 characters.
   *
   * @param id - a freshly minted id
   * @returns the id placement can read from the query
   */
  private stampId(id: string): string {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.stampId().");
    let stamped = id;
    try {
      stamped = require('../common/cell_locator').stamp(id);
    } catch (e) {
      // No locator is single-cell: the id is already what placement reads.
      log.debug("Caught in CertificateHandoff.stampId(): " +
                ((e && e.message) || e));
      stamped = id;
    }
    log.debug("Leaving CertificateHandoff.stampId().");
    return stamped;
  }

  /**
   * The host a URL names, or ''.
   *
   * @param text - a URL
   * @returns the host
   */
  private hostOf(text: string): string {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.hostOf().");
    try {
      const host = new URL(String(text || '')).hostname.toLowerCase();
      log.debug("Leaving CertificateHandoff.hostOf().");
      return host;
    } catch (e) {
      log.debug("Caught in CertificateHandoff.hostOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving CertificateHandoff.hostOf(). Not a URL.");
      return '';
    }
  }

  /**
   * Where a certificate is asked, when that host is not the sign-in host.
   * The mutual-TLS base wins; a certificate-sign-in listener on another
   * host is the door when the base is empty. Same host is today's cookie
   * handoff (#1342). The cookie Domain is not widened either way.
   *
   * @param req - the screen's request
   * @returns `{ cross, base }`
   */
  private crossHostDoor(req: Json): Json {
    const { log, helpers: h, config: settings } = this.deps;
    log.debug("Entering CertificateHandoff.crossHostDoor().");
    const signIn = this.hostOf(h.urlOf(req, LOGIN_PATH));
    const direct = String(settings.value('global.mtlsBaseUrl') || '')
      .trim().replace(/\/+$/, '');
    const directHost = this.hostOf(direct);
    if (direct && directHost && directHost !== signIn) {
      log.debug("Leaving CertificateHandoff.crossHostDoor(). The base.");
      return { cross: true, base: direct };
    }
    let listener = '';
    try {
      listener = String(require('../common/listener_map')
        .advertisedBase('certificate-sign-in') || '')
        .trim().replace(/\/+$/, '');
    } catch (e) {
      log.debug("Caught in CertificateHandoff.crossHostDoor(): " +
                ((e && e.message) || e));
      listener = '';
    }
    const listenerHost = this.hostOf(listener);
    if (listener && listenerHost && listenerHost !== signIn) {
      log.debug("Leaving CertificateHandoff.crossHostDoor(). A listener.");
      return { cross: true, base: listener };
    }
    log.debug("Leaving CertificateHandoff.crossHostDoor(). Same host.");
    return { cross: false, base: '' };
  }

  /**
   * Whether the peer is a CDN edge. An edge's certificate is not a viewer's.
   *
   * @param req - the request
   * @returns true when it is
   */
  private fromEdge(req: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.fromEdge().");
    let edge = false;
    try {
      edge = !!require('../common/client_address').peerInEdgeProxies(req);
    } catch (e) {
      log.debug("Caught in CertificateHandoff.fromEdge(): " +
                ((e && e.message) || e));
      edge = false;
    }
    log.debug("Leaving CertificateHandoff.fromEdge(). " + edge);
    return edge;
  }

  /**
   * Claims an issued row before any await (#1342). Returns the claim id, or
   * '' when the row is no longer issued. The write is synchronous.
   *
   * @param id - the handoff id
   * @param row - the row just read
   * @returns the claim id, or ''
   */
  private claimIssued(id: string, row: Json): string {
    const { log, store, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.claimIssued().");
    if (!row || row.state !== 'issued') {
      log.debug("Leaving CertificateHandoff.claimIssued(). Not issued.");
      return '';
    }
    const claimId = c.randomToken(256);
    store.set(id, Object.assign({}, row, { state: 'claiming',
                                           claimId: claimId }));
    log.debug("Leaving CertificateHandoff.claimIssued(). " +
              id.slice(0, 8) + '.');
    return claimId;
  }

  /**
   * Whether the row is still this claim's, read again after an await.
   *
   * @param id - the handoff id
   * @param claimId - the claim this turn took
   * @returns the row, or null
   */
  private stillClaimed(id: string, claimId: string): Json {
    const { log, store } = this.deps;
    log.debug("Entering CertificateHandoff.stillClaimed().");
    const row = store.get(id);
    const ok = !!row && row.claimId === claimId && row.state === 'claiming';
    log.debug("Leaving CertificateHandoff.stillClaimed(). " + ok);
    return ok ? row : null;
  }

  /**
   * `GET /authn/certificate/continue?h=<id>` (header, step 2).
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise that settles once answered
   */
  async continueHandoff(req: Json, res: Json): Promise<void> {
    const { log, errorCodes: codes, store, helpers: h } = this.deps;
    log.debug("Entering CertificateHandoff.continueHandoff().");
    const id = String((req.query && req.query.h) || '');
    const row = this.enabled() ? this.live(id) : null;
    if (!row || row.state !== 'issued') {
      log.info(codes.tag('STS-TLS-0074') + 'certificate_handoff: no live ' +
               'certificate sign-in handoff was named' +
               (this.enabled() ? '' : ' (certSignIn.handoff is off)') + '.');
      codes.mark(res, 'STS-TLS-0074');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in link has expired or ' +
        'was already used. Go back to the sign-in screen and choose the ' +
        'certificate again.');
      log.debug("Leaving CertificateHandoff.continueHandoff(). No handoff.");
      return;
    }
    if (row.crossHost) {
      await this.continueCrossHost(req, res, id, row);
      log.debug("Leaving CertificateHandoff.continueHandoff(). Cross-host.");
      return;
    }
    if (row.sid !== this.sessionIdOf(req)) {
      log.info(codes.tag('STS-TLS-0075') + 'certificate_handoff: a handoff ' +
               'arrived without the sign-on session of the browser that ' +
               'started it.');
      codes.mark(res, 'STS-TLS-0075');
      this.refuse(res, HttpStatus.FORBIDDEN,
                  'This certificate sign-in was started in ' +
        'another browser, or this browser\'s sign-in cookie does not reach ' +
        'this address. Start again from the sign-in screen in this browser.');
      log.debug("Leaving CertificateHandoff.continueHandoff(). Another " +
                "browser.");
      return;
    }
    let holder: Json = null;
    try {
      holder = await this.deps.loadTlsServer().screenCertificateHolder(req);
    } catch (e) {
      log.debug("Caught in CertificateHandoff.continueHandoff(): " +
                ((e && e.message) || e));
      holder = null;
    }
    const result = holder && holder.ok
      ? { ok: true, username: String(holder.username),
          credentialId: String(holder.credentialId || ''),
          serial: String(holder.serial || ''),
          amr: Array.isArray(holder.amr) ? holder.amr.map(String) : ['swk'],
          smartCard: holder.smartCard === true,
          pivCard: holder.pivCard === true,
          cardAuth: holder.cardAuth === true,
          revocationSaid: String(holder.revocationSaid || ''),
          facts: holder.verificationFacts || {} }
      : { ok: false,
          code: String((holder && holder.code) || 'STS-AUTHN-0463'),
          why: String((holder && holder.why) ||
                      'No verified client certificate arrived.'),
          // The refusal's catalog message beside its English (#2006), so
          // the screen draws it in the page's language when the act says it.
          whyMessage: holder ? Sentence.stored(holder.why) : null };
    store.set(id, Object.assign({}, row, { state: 'presented',
                                           result: result }));
    const back = h.urlOf(req, LOGIN_PATH) + '?authn=' +
      encodeURIComponent(String(row.pendingId));
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    log.debug("Leaving CertificateHandoff.continueHandoff(). " +
              (result.ok ? 'Presented.' : 'Refused.'));
    res.redirect(HttpStatus.SEE_OTHER, back);
  }

  /**
   * The cross-host continue (#1342). The proof is checked before the claim,
   * so a wrong proof does not burn the row. A GET is refused the same way
   * and writes nothing: the cookie is not the binding on this door.
   *
   * @param req - the request
   * @param res - the response
   * @param id - the stamped handoff id
   * @param row - the live row
   */
  private async continueCrossHost(req: Json, res: Json, id: string,
                                  row: Json): Promise<void> {
    const { log, errorCodes: codes, store, helpers: h,
            stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.continueCrossHost(). " +
              id.slice(0, 8) + '.');
    if (this.fromEdge(req)) {
      codes.mark(res, 'STS-TLS-0094');
      this.refuse(res, HttpStatus.FORBIDDEN,
                  'A certificate is not accepted from this ' +
                            'address.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). An edge.");
      return;
    }
    if (String(req.method || '').toUpperCase() !== 'POST') {
      codes.mark(res, 'STS-TLS-0093');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in needs the proof from ' +
                            'the sign-in screen.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). Not a POST.");
      return;
    }
    // THE BODY ARRIVES AS TEXT (common/app.js parses raw and text only), so
    // it is decoded here, a form or JSON alike. `req.body.proof` was always
    // empty on a running service, and every right proof was refused; the
    // in-process test handed an object and could not see it.
    const proof = String(this.deps.helpers.parseBody(req).proof || '');
    const matches = !!row.proofHash && c.constantTimeEquals(
      this.hashOf(proof), String(row.proofHash));
    if (!matches) {
      codes.mark(res, 'STS-TLS-0093');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in needs the proof from ' +
                            'the sign-in screen.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). No proof.");
      return;
    }
    const claimId = this.claimIssued(id, row);
    if (!claimId) {
      codes.mark(res, 'STS-TLS-0074');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in link has expired or ' +
        'was already used. Go back to the sign-in screen and choose the ' +
        'certificate again.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). Claimed.");
      return;
    }
    try {
      await require('../cluster/cluster_barrier').commitBeforeSending();
    } catch (e) {
      // A require that failed is not a lost claim the caller can see: the
      // row is put back to issued, or a second continue would find it
      // claiming and refuse a proof that was right.
      log.debug("Caught in CertificateHandoff.continueCrossHost(): " +
                ((e && e.message) || e));
      const held = this.stillClaimed(id, claimId);
      if (held) {
        store.set(id, Object.assign({}, held, { state: 'issued',
                                                 claimId: '' }));
      }
      codes.mark(res, 'STS-TLS-0074');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in could not be ' +
                            'completed. Go back to the sign-in screen.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). " +
                "No barrier.");
      return;
    }
    if (!this.stillClaimed(id, claimId)) {
      codes.mark(res, 'STS-TLS-0074');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in link has expired or ' +
                            'was already used.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). Lost.");
      return;
    }
    let holder: Json = null;
    try {
      holder = await this.deps.loadTlsServer().screenCertificateHolder(req);
    } catch (e) {
      log.debug("Caught in CertificateHandoff.continueCrossHost(): " +
                ((e && e.message) || e));
      holder = null;
    }
    const claimed = this.stillClaimed(id, claimId);
    if (!claimed) {
      codes.mark(res, 'STS-TLS-0074');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in link has expired or ' +
                            'was already used.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). Lost.");
      return;
    }
    if (!holder || !holder.ok) {
      store.set(id, Object.assign({}, claimed, {
        state: 'issued', claimId: '',
        lastRefusal: holder ? String(holder.why || '') : ''
      }));
      codes.mark(res, (holder && holder.code) || 'STS-AUTHN-0463');
      this.refuse(res, HttpStatus.BAD_REQUEST, String((holder && holder.why) ||
        'No verified client certificate arrived.'));
      log.debug("Leaving CertificateHandoff.continueCrossHost(). Refused.");
      return;
    }
    const continuation = c.randomToken(256);
    const result = { ok: true, username: String(holder.username),
      credentialId: String(holder.credentialId || ''),
      serial: String(holder.serial || ''),
      amr: Array.isArray(holder.amr) ? holder.amr.map(String) : ['swk'],
      smartCard: holder.smartCard === true,
      pivCard: holder.pivCard === true,
      cardAuth: holder.cardAuth === true,
      revocationSaid: String(holder.revocationSaid || ''),
      facts: holder.verificationFacts || {} };
    const again = this.stillClaimed(id, claimId);
    if (!again) {
      codes.mark(res, 'STS-TLS-0074');
      this.refuse(res, HttpStatus.BAD_REQUEST,
                  'This certificate sign-in link has expired or ' +
                            'was already used.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). Lost.");
      return;
    }
    const hides = require('../common/mode').hidesStepIds() === true;
    const fragment = 'certcont=' + encodeURIComponent(continuation) +
      '&h=' + encodeURIComponent(id) +
      (hides ? '&authn=' + encodeURIComponent(String(row.pendingId)) : '');
    const path = hides ? LOGIN_PATH
      : LOGIN_PATH + '?authn=' + encodeURIComponent(String(row.pendingId));
    const loc = h.pinnedPublicUrl(path, fragment);
    if (!loc) {
      // The proof was right and the certificate verified, and the public
      // issuer is not pinned. Put the row back to issued so a later
      // continue can try again. The continuation secret is not stored:
      // it was never sent.
      store.set(id, Object.assign({}, again, {
        state: 'issued', claimId: '', result: null
      }));
      codes.mark(res, 'STS-TLS-0091');
      this.refuse(res, HttpStatus.INTERNAL_SERVER_ERROR,
                  'This name has no pinned public issuer.');
      log.debug("Leaving CertificateHandoff.continueCrossHost(). No pin.");
      return;
    }
    store.set(id, Object.assign({}, again, {
      state: 'presented', result: result,
      continuationHash: this.hashOf(continuation),
      continuationExpires: this.deps.now() + CONTINUATION_S * 1000
    }));
    res.set({ 'Cache-Control': 'no-store',
              'Referrer-Policy': 'no-referrer' });
    log.debug("Leaving CertificateHandoff.continueCrossHost(). Presented.");
    res.redirect(HttpStatus.SEE_OTHER, loc);
  }

  /**
   * Mints the Flow B continuation after a session started on the direct
   * name (#1342). The secret is returned once; the row keeps its hash.
   *
   * @param sid - the direct-name session id
   * @param username - the holder
   * @param arrival - the keyed digest of the arrival session the navigation
   *   token was minted for (#2478); without one nothing is minted
   * @returns `{ id, continuation }`, or null when it cannot be minted
   */
  beginDirectTransfer(sid: string, username: string, arrival: string): Json {
    const { log, store, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.beginDirectTransfer().");
    if (!sid || !username || !arrival) {
      log.debug("Leaving CertificateHandoff.beginDirectTransfer(). None.");
      return null;
    }
    const id = this.stampId(c.randomToken(256));
    const continuation = c.randomToken(256);
    const now = this.deps.now();
    store.set(id, {
      pendingId: '', sid: String(sid), username: String(username),
      expires: now + CONTINUATION_S * 1000, state: 'issued', result: null,
      crossHost: true, kind: 'certxfer', arrival: String(arrival),
      continuationHash: this.hashOf(continuation),
      continuationExpires: now + CONTINUATION_S * 1000
    });
    log.debug("Leaving CertificateHandoff.beginDirectTransfer(). " +
              id.slice(0, 8) + '.');
    return { id: id, continuation: continuation };
  }

  /**
   * A keyed digest for the handoff's own tokens: the keystore's digest key
   * where one is held, otherwise a key this process holds.
   *
   * **WITHOUT A KEY-ENCRYPTION KEY THE KEYSTORE MAKES NO DIGEST**
   * (`keystore.keyedDigest()` answers null), and that is a development-mode
   * service with no request workers: the pool is what generates the
   * per-run KEK (`request_pool.js`). Until this fallback such a service
   * minted no navigation token and bound no transfer, so the direct name's
   * sign-in was never offered and develop run 48362528549's
   * sts_mtls_direct_name E3 read `'undefined' == 'string'` in every mode
   * but cluster. The fallback is sound exactly where it is used: with no
   * pool there is one process, which both mints and checks every token.
   * Several processes have a KEK (the pool's, or the operator's), so they
   * never reach it. `authn.ts`'s decoy passkeys use the same arrangement.
   *
   * @param label - what the digest is for, so no two uses collide
   * @param text - the value digested
   * @returns the digest, base64url
   */
  private digestOf(label: string, text: string): string {
    const { log, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.digestOf().");
    const keyed = String(require('../common/keystore')
      .keyedDigest(label, text) || '');
    if (keyed) {
      log.debug("Leaving CertificateHandoff.digestOf(). The digest key.");
      return keyed;
    }
    if (!handoffProcessKey) {
      handoffProcessKey = c.randomBytes(32);
    }
    log.debug("Leaving CertificateHandoff.digestOf(). The process's key.");
    return String(c.hmac('sha256', handoffProcessKey,
                         String(label) + '\n' + String(text), 'base64url'));
  }

  /**
   * The keyed digest that names an arrival session on a navigation token and
   * a transfer row (#2478), or '' without a session or a key. Keyed rather
   * than a bare hash, so the token — readable by whoever holds it — says
   * nothing about the session id, and under its own label so it cannot be
   * confused with any other digest the key makes.
   *
   * @param sid - the arrival session's id
   * @returns the digest, or ''
   */
  private arrivalDigest(sid: string): string {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.arrivalDigest().");
    if (!sid) {
      log.debug("Leaving CertificateHandoff.arrivalDigest(). No session.");
      return '';
    }
    let digest = '';
    try {
      digest = this.digestOf('mtls-arrival', String(sid));
    } catch (e) {
      log.debug("Caught in CertificateHandoff.arrivalDigest(): " +
                ((e && e.message) || e));
      digest = '';
    }
    log.debug("Leaving CertificateHandoff.arrivalDigest(). " +
              (digest ? 'Made.' : 'No key.'));
    return digest;
  }

  /**
   * Whether a transfer row was minted for the browser asking (#2478): the
   * arrival digest it keeps is this request's session's. A row with none is
   * refused, never treated as unbound-and-therefore-anyone's.
   *
   * @param req - the request on the public name
   * @param row - the transfer row
   * @returns true when this browser is the one the transfer was made for
   */
  private arrivalOk(req: Json, row: Json): boolean {
    const { log, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.arrivalOk().");
    const kept = String((row && row.arrival) || '');
    const mine = this.arrivalDigest(this.sessionIdOf(req));
    const ok = !!kept && !!mine && c.constantTimeEquals(mine, kept);
    log.debug("Leaving CertificateHandoff.arrivalOk(). " + ok);
    return ok;
  }

  /**
   * Whether `Origin` is the pinned public origin. Empty pin fails closed.
   *
   * @param req - the request
   * @returns true when it matches
   */
  private originOk(req: Json): boolean {
    const { log, helpers: h, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.originOk().");
    const pinned = h.pinnedPublicUrl('/');
    let origin = '';
    try {
      origin = pinned ? new URL(pinned).origin : '';
    } catch (e) {
      log.debug("Caught in CertificateHandoff.originOk(): " +
                ((e && e.message) || e));
      origin = '';
    }
    const given = String((req.headers && req.headers.origin) || '');
    const ok = !!origin && c.constantTimeEquals(given, origin);
    log.debug("Leaving CertificateHandoff.originOk(). " + ok);
    return ok;
  }

  /**
   * Whether `X-CSRF-Token` is the arrival session's.
   *
   * @param req - the request
   * @returns true when it matches
   */
  private csrfOk(req: Json): boolean {
    const { log, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.csrfOk().");
    let expected = '';
    try {
      expected = String(this.deps.loadAuthn().sessionCsrf(req) || '');
    } catch (e) {
      log.debug("Caught in CertificateHandoff.csrfOk(): " +
                ((e && e.message) || e));
      expected = '';
    }
    const given = String((req.headers && req.headers['x-csrf-token']) || '');
    const ok = !!expected && c.constantTimeEquals(given, expected);
    log.debug("Leaving CertificateHandoff.csrfOk(). " + ok);
    return ok;
  }

  /**
   * `POST /authn/certificate/holder`. Returns the holder's name and writes
   * nothing (#1342).
   *
   * @param req - the request
   * @param res - the response
   */
  holderName(req: Json, res: Json): void {
    const { log, errorCodes: codes, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.holderName().");
    res.set({ 'Cache-Control': 'no-store',
              'Referrer-Policy': 'no-referrer' });
    if (!this.originOk(req)) {
      codes.mark(res, 'STS-TLS-0097');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.holderName(). Origin.");
      return;
    }
    if (!this.csrfOk(req)) {
      codes.mark(res, 'STS-TLS-0097');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.holderName(). CSRF.");
      return;
    }
    const id = String((req.query && req.query.h) || '');
    const row = this.live(id);
    const continuation = String(this.deps.helpers.parseBody(req).continuation || '');
    const fresh = !!row && row.state !== 'used' &&
      Number(row.continuationExpires) > this.deps.now() &&
      !!row.continuationHash &&
      c.constantTimeEquals(this.hashOf(continuation),
                           String(row.continuationHash));
    if (!fresh) {
      codes.mark(res, 'STS-TLS-0095');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.holderName(). None.");
      return;
    }
    // A transfer names its holder only to the browser it was made for
    // (#2478): "Continue as <name>" drawn in another browser is the bait of
    // the login CSRF the accept refuses.
    if (row.kind === 'certxfer' && !this.arrivalOk(req, row)) {
      log.info(codes.tag('STS-TLS-0098') + 'certificate_handoff: the ' +
               'holder of a direct-name transfer was asked by a browser ' +
               'it was not made for.');
      codes.mark(res, 'STS-TLS-0098');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.holderName(). Another browser.");
      return;
    }
    res.status(HttpStatus.OK).type('application/json')
       .send(JSON.stringify({ name: String(row.username ||
         (row.result && row.result.username) || '') }));
    log.debug("Leaving CertificateHandoff.holderName().");
  }

  /**
   * `POST /authn/certificate/accept` (#1342). Flow A consumes through
   * `resultFor`. Flow B replaces the arrival cookie with a new handle for
   * the direct-name session and does not call `startSession()` on the
   * arrival row.
   *
   * @param req - the request
   * @param res - the response
   */
  async accept(req: Json, res: Json): Promise<void> {
    const { log, errorCodes: codes, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.accept().");
    res.set({ 'Cache-Control': 'no-store',
              'Referrer-Policy': 'no-referrer' });
    if (!this.originOk(req)) {
      codes.mark(res, 'STS-TLS-0097');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.accept(). Origin.");
      return;
    }
    if (!this.csrfOk(req)) {
      codes.mark(res, 'STS-TLS-0097');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.accept(). CSRF.");
      return;
    }
    const id = String((req.query && req.query.h) || '');
    const row = this.live(id);
    const continuation = String(this.deps.helpers.parseBody(req).continuation || '');
    const matches = !!row && !!row.continuationHash &&
      Number(row.continuationExpires) > this.deps.now() &&
      c.constantTimeEquals(this.hashOf(continuation),
                           String(row.continuationHash));
    if (!row || !matches) {
      codes.mark(res, 'STS-TLS-0095');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.accept(). No continuation.");
      return;
    }
    if (row.kind === 'certxfer') {
      await this.acceptTransfer(req, res, id, row);
      log.debug("Leaving CertificateHandoff.accept(). Transfer.");
      return;
    }
    const preview = this.resultFor(req, String(row.pendingId), id, false);
    if (!preview || !preview.ok) {
      codes.mark(res, 'STS-TLS-0074');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.accept(). Not this browser.");
      return;
    }
    // The sign-in answers once it has taken over, sometimes after this
    // await settles (`completeCertificateHandoff()`'s header), so
    // `headersSent` alone is not the question: a 400 here is for a
    // sign-in that never took the answer, or one that threw.
    let answering = false;
    try {
      answering = await this.deps.loadAuthn().completeCertificateHandoff(
        req, res, String(row.pendingId)) === true;
    } catch (e) {
      log.debug("Caught in CertificateHandoff.accept(): " +
                ((e && e.message) || e));
      answering = false;
    }
    if (!answering && !res.headersSent) {
      codes.mark(res, 'STS-TLS-0074');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.accept(). No answer.");
      return;
    }
    log.debug("Leaving CertificateHandoff.accept().");
  }

  /**
   * Flow B's accept. Refuses when the direct-name session is the arrival
   * session. The claim becomes `used` only after the new handle is minted.
   *
   * @param req - the request
   * @param res - the response
   * @param id - the continuation's id
   * @param row - the live row
   */
  private async acceptTransfer(req: Json, res: Json, id: string,
                               row: Json): Promise<void> {
    const { log, errorCodes: codes, store } = this.deps;
    log.debug("Entering CertificateHandoff.acceptTransfer().");
    if (row.sid === this.sessionIdOf(req)) {
      codes.mark(res, 'STS-TLS-0074');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.acceptTransfer(). Arrival row.");
      return;
    }
    // THE LOGIN CSRF (#2478). The continuation and `h` are bearer secrets
    // in a URL fragment, and the CSRF token and Origin checks above prove
    // only that the click came from this service's own page — any
    // browser's. Without this a person handed somebody else's link and
    // pressing "Continue" was signed in as that somebody. Checked before
    // the claim, so a stranger's attempt does not burn the transfer its
    // own browser is still about to accept.
    if (!this.arrivalOk(req, row)) {
      log.info(codes.tag('STS-TLS-0098') + 'certificate_handoff: a ' +
               'direct-name transfer was accepted by a browser it was not ' +
               'made for, or was minted for none.');
      codes.mark(res, 'STS-TLS-0098');
      res.status(HttpStatus.FORBIDDEN).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.acceptTransfer(). Another " +
                "browser.");
      return;
    }
    const claimId = this.claimIssued(id, row);
    if (!claimId) {
      codes.mark(res, 'STS-TLS-0074');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.acceptTransfer(). Claimed.");
      return;
    }
    try {
      await require('../cluster/cluster_barrier').commitBeforeSending();
    } catch (e) {
      // Same release as continueCrossHost: a failed require must not leave
      // the continuation claiming.
      log.debug("Caught in CertificateHandoff.acceptTransfer(): " +
                ((e && e.message) || e));
      const held = this.stillClaimed(id, claimId);
      if (held) {
        store.set(id, Object.assign({}, held, { state: 'issued',
                                                 claimId: '' }));
      }
      codes.mark(res, 'STS-TLS-0074');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.acceptTransfer(). No barrier.");
      return;
    }
    if (!this.stillClaimed(id, claimId)) {
      codes.mark(res, 'STS-TLS-0074');
      res.status(HttpStatus.BAD_REQUEST).type('application/json')
         .send(JSON.stringify({ ok: false }));
      log.debug("Leaving CertificateHandoff.acceptTransfer(). Lost.");
      return;
    }
    let adopted = false;
    try {
      const cells = require('../common/cells');
      const placement = require('../common/cell_placement');
      placement.setAffinityOnAnswer(req, res, this.deps.realms.currentId(),
                                    cells.id());
      adopted = this.deps.loadAuthn().adoptDirectNameSession(
        req, res, String(row.sid)) === true;
    } catch (e) {
      log.debug("Caught in CertificateHandoff.acceptTransfer(): " +
                ((e && e.message) || e));
      adopted = false;
    }
    const again = this.stillClaimed(id, claimId);
    if (adopted && again) {
      store.set(id, Object.assign({}, again, { state: 'used' }));
      res.status(HttpStatus.OK).type('application/json')
         .send(JSON.stringify({ ok: true }));
      log.debug("Leaving CertificateHandoff.acceptTransfer(). Adopted.");
      return;
    }
    if (again) {
      store.set(id, Object.assign({}, again, { state: 'issued',
                                               claimId: '' }));
    }
    codes.mark(res, 'STS-TLS-0074');
    res.status(HttpStatus.BAD_REQUEST).type('application/json')
       .send(JSON.stringify({ ok: false }));
    log.debug("Leaving CertificateHandoff.acceptTransfer(). Not adopted.");
  }

  /**
   * An HMAC navigation token (#1342). Expiry, realm, 256 random bits and
   * (#2478) the keyed digest of the arrival session it was minted for. No
   * username, cell stamp or return URL. Empty without a key-encryption key
   * or without an arrival session: a token nothing binds would mint a
   * transfer any browser could accept.
   *
   * @param arrivalSid - the session id of the browser on the public name
   * @returns the token, or ''
   */
  issueNavigationToken(arrivalSid: string): string {
    const { log, helpers: h, stsCrypto: c, realms: realm } = this.deps;
    log.debug("Entering CertificateHandoff.issueNavigationToken().");
    const arrival = this.arrivalDigest(String(arrivalSid || ''));
    if (!arrival) {
      log.debug("Leaving CertificateHandoff.issueNavigationToken(). No " +
                "arrival session to bind.");
      return '';
    }
    const body = h.b64u(Buffer.from(JSON.stringify({
      exp: Math.floor(this.deps.now() / 1000) + CONTINUATION_S,
      realm: String(realm.currentId()),
      n: c.randomToken(256),
      a: arrival
    })));
    let mac = '';
    try {
      mac = this.digestOf('mtls-navigation', body);
    } catch (e) {
      log.debug("Caught in CertificateHandoff.issueNavigationToken(): " +
                ((e && e.message) || e));
      mac = '';
    }
    if (!mac) {
      log.debug("Leaving CertificateHandoff.issueNavigationToken(). No key.");
      return '';
    }
    log.debug("Leaving CertificateHandoff.issueNavigationToken().");
    return body + '.' + mac;
  }

  /**
   * Verifies a navigation token. Writes nothing.
   *
   * @param token - the token
   * @returns true when it is current for this realm
   */
  navigationLive(token: string): boolean {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.navigationLive().");
    const live = !!this.navigationClaims(token);
    log.debug("Leaving CertificateHandoff.navigationLive(). " + live);
    return live;
  }

  /**
   * The arrival digest a live navigation token carries (#2478), or '' for a
   * token that is not live or carries none. Writes nothing.
   *
   * @param token - the token
   * @returns the digest, or ''
   */
  navigationArrival(token: string): string {
    const { log } = this.deps;
    log.debug("Entering CertificateHandoff.navigationArrival().");
    const claims = this.navigationClaims(token);
    const arrival = claims && typeof claims.a === 'string' ? claims.a : '';
    log.debug("Leaving CertificateHandoff.navigationArrival(). " +
              (arrival ? 'Bound.' : 'None.'));
    return arrival;
  }

  /**
   * A navigation token's claims when its mac verifies and it is current for
   * this realm, else null. Writes nothing.
   *
   * @param token - the token
   * @returns the claims, or null
   */
  private navigationClaims(token: string): Json {
    const { log, helpers: h, stsCrypto: c, realms: realm } = this.deps;
    log.debug("Entering CertificateHandoff.navigationClaims().");
    const text = String(token || '');
    const dot = text.lastIndexOf('.');
    if (dot < 1) {
      log.debug("Leaving CertificateHandoff.navigationClaims(). No mac.");
      return null;
    }
    const body = text.slice(0, dot);
    const mac = text.slice(dot + 1);
    let expect = '';
    try {
      expect = this.digestOf('mtls-navigation', body);
    } catch (e) {
      log.debug("Caught in CertificateHandoff.navigationClaims(): " +
                ((e && e.message) || e));
      expect = '';
    }
    if (!expect || !c.constantTimeEquals(mac, expect)) {
      log.debug("Leaving CertificateHandoff.navigationClaims(). Bad mac.");
      return null;
    }
    let parsed: Json = null;
    try {
      parsed = JSON.parse(Buffer.from(h.b64uDecode(body)).toString('utf8'));
    } catch (e) {
      log.debug("Caught in CertificateHandoff.navigationClaims(): " +
                ((e && e.message) || e));
      parsed = null;
    }
    const live = !!parsed &&
      String(parsed.realm) === String(realm.currentId()) &&
      Number(parsed.exp) >= Math.floor(this.deps.now() / 1000);
    log.debug("Leaving CertificateHandoff.navigationClaims(). " + live);
    return live ? parsed : null;
  }

  /**
   * Claims a navigation token on this cell, only when no row exists yet.
   * A cell that is about to relay does not call this.
   *
   * @param token - the token
   * @returns the claim id, or '' when it was not claimed here
   */
  claimNavigation(token: string): string {
    const { log, store, stsCrypto: c } = this.deps;
    log.debug("Entering CertificateHandoff.claimNavigation().");
    if (!this.navigationLive(token)) {
      log.debug("Leaving CertificateHandoff.claimNavigation(). Dead.");
      return '';
    }
    const key = this.hashOf(token);
    if (store.get(key)) {
      log.debug("Leaving CertificateHandoff.claimNavigation(). Held.");
      return '';
    }
    const claimId = c.randomToken(256);
    store.set(key, { kind: 'navigation', state: 'claiming',
                     claimId: claimId,
                     expires: this.deps.now() + CONTINUATION_S * 1000 });
    log.debug("Leaving CertificateHandoff.claimNavigation(). Claimed.");
    return claimId;
  }

  /**
   * Marks a navigation claim used, only while this claim id still holds it.
   *
   * @param token - the token
   * @param claimId - the id `claimNavigation()` returned
   * @returns true when this call marked it used
   */
  completeNavigation(token: string, claimId: string): boolean {
    const { log, store } = this.deps;
    log.debug("Entering CertificateHandoff.completeNavigation().");
    const key = this.hashOf(token);
    const row = store.get(key);
    if (!row || row.state !== 'claiming' ||
        String(row.claimId) !== String(claimId)) {
      log.debug("Leaving CertificateHandoff.completeNavigation(). Lost.");
      return false;
    }
    store.set(key, Object.assign({}, row, { state: 'used' }));
    log.debug("Leaving CertificateHandoff.completeNavigation(). Used.");
    return true;
  }

  /**
   * Drops a navigation claim that started no session, so the same token can
   * be presented again while it is still live.
   *
   * @param token - the token
   * @param claimId - the id `claimNavigation()` returned
   */
  releaseNavigation(token: string, claimId: string): void {
    const { log, store } = this.deps;
    log.debug("Entering CertificateHandoff.releaseNavigation().");
    const key = this.hashOf(token);
    const row = store.get(key);
    if (row && row.state === 'claiming' &&
        String(row.claimId) === String(claimId) && store.delete) {
      store.delete(key);
    }
    log.debug("Leaving CertificateHandoff.releaseNavigation().");
  }

  /**
   * Registers the handoff routes. Called by `common/protocol_stack.ts`;
   * requiring this module registers nothing.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertificateHandoff.registerRoutes().");
    const failed = function (res: Json, e: Json): void {
      log.debug("Entering failed().");
      log.debug("Caught in certificate handoff: " +
                ((e && e.message) || e));
      errorCodes.mark(res, 'STS-TLS-0074');
      if (!res.headersSent) {
        self.refuse(res, 400, 'This certificate sign-in could not be ' +
                              'completed. Go back to the sign-in screen.');
      }
      log.debug("Leaving failed().");
    };
    app.get(CONTINUE_PATH, function (req: Json, res: Json) {
      return self.continueHandoff(req, res).catch(function (e: Json) {
        failed(res, e);
      });
    });
    app.post(CONTINUE_PATH, function (req: Json, res: Json) {
      return self.continueHandoff(req, res).catch(function (e: Json) {
        failed(res, e);
      });
    });
    app.post('/authn/certificate/accept', function (req: Json, res: Json) {
      return self.accept(req, res).catch(function (e: Json) {
        failed(res, e);
      });
    });
    app.post('/authn/certificate/holder', function (req: Json, res: Json) {
      self.holderName(req, res);
    });
    log.debug("Leaving CertificateHandoff.registerRoutes().");
  }
}

const slot = new InstanceSlot<CertificateHandoff>(
  'tls/certificate_handoff',
  () => new CertificateHandoff(CertificateHandoff.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The certificate sign-in handoff (#2012).
 * @namespace
 */
export = {
  CertificateHandoff: CertificateHandoff,
  CONTINUE_PATH: CONTINUE_PATH,
  installInstance: (instance: CertificateHandoff): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  registerRoutes: slot.forward('registerRoutes'),
  enabled: slot.forward('enabled'),
  offer: slot.forward('offer'),
  resultFor: slot.forward('resultFor'),
  beginDirectTransfer: slot.forward('beginDirectTransfer'),
  issueNavigationToken: slot.forward('issueNavigationToken'),
  navigationLive: slot.forward('navigationLive'),
  navigationArrival: slot.forward('navigationArrival'),
  claimNavigation: slot.forward('claimNavigation'),
  completeNavigation: slot.forward('completeNavigation'),
  releaseNavigation: slot.forward('releaseNavigation')
};
