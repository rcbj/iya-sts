// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: webauthn_ceremonies.ts
//
// ---------------------------------------------------------------------------
// WHAT A WEBAUTHN CEREMONY RECORDS, FOR THE MOVE TO POST-QUANTUM KEYS (#943,
// 2026-10-23).
//
// Until #943 a ceremony left a `session.start` row naming the algorithm a
// passkey signed with, an enrolment row naming the new key's, and a refusal
// row with an error code. None said what the CEREMONY offered, which client
// ran it, how the authenticator was reached, or why a browser gave up — and
// those are what somebody moving a realm to ML-DSA passkeys has to read: is
// ML-DSA offered first, does this browser make one when asked, did the
// person cancel or did the platform say NotSupportedError. So every
// registration and assertion at the doors that run one — the sign-in
// screen's passkey step, the usernameless sign-in, `/portal/keys`, a device
// link and an activation link (`credentials.confirmKeyEnrolment()`) and,
// since #945, an administrator's enrolment on a person's behalf
// (`credentials.confirmAdminKeyEnrolment()`) — writes ONE audit
// row, `webauthn.ceremony`, successful or not, and a person who holds an
// ML-DSA passkey signing in with a classical one where post-quantum was not
// required writes a row of its own, `webauthn.algorithm-mismatch`.
//
// ---------------------------------------------------------------------------
// THE ROW, AND IT IS THE SHAPE A REPORT READS (`/report`'s passkey ceremony
// source, #1107). `action` `webauthn.ceremony`, category `authentication`,
// `actor` the person where known ('' before a usernameless handle names
// anybody), `outcome` `success` or `refused`, `errorCode` the code the door
// refused with, and `detail` — at most twelve fields, `audit.js`'s cap:
//
//   ceremony       `registration` or `assertion`
//   door           `sign-in-step`, `usernameless`, `portal`, `activation`
//                  or `upgrade` (#939: a classical passkey's proof of
//                  possession and the ML-DSA registration that follows it),
//                  `admin-enrolment` (#945: an administrator's ceremony
//                  on the person's behalf; `actor` is still the person,
//                  and `admin.passkey.enrolled` names the administrator),
//                  or `device-link` (#1108: `/portal/devices` proving a
//                  platform credential again to link it to a device)
//   role           the USE of an assertion: `primary` (in place of a
//                  password) or `mfa` (after one); '' for a registration
//                  and where no step applied. Until #1135 it was the
//                  key's enrolled role, recorded on registrations too; a
//                  key has none now, so a registration row written since
//                  carries '' and an older one keeps what it had
//   lane           `primary` or `pqc` (#643): the user handle the key is
//                  made under, never its algorithm. The primary lane was
//                  `classical` until #2444, so a row written before then
//                  says `classical`, and the `passkeyCeremonies` report
//                  source reads it as `primary`; a door's `classical` is
//                  recorded as `primary` here
//   application    (#1108) the application the ceremony was for — the
//                  pending sign-in's client or relying party — or '' where
//                  none is in play (`/portal/keys`, a device link, an
//                  administrator's enrolment)
//   durationMs     (#1108) milliseconds from the options being issued to the
//                  response being received, measured HERE from the pending
//                  ceremony's own issue instant and never from anything the
//                  browser says; absent where the door holds no instant (a
//                  refusal before any options were issued). It includes the
//                  person's own time at the prompt — what it compares is
//                  ML-DSA-87 against ML-DSA-44 against ES256 over many rows,
//                  not one ceremony's cost
//   offered        the algorithms offered, IN ORDER, comma-separated: a
//                  registration's pubKeyCredParams as the verifier enforced
//                  them (`webauthn_policy.algorithmIds()` of the lane, the
//                  list `expectedAlgorithms` was checked against); for an
//                  assertion, which has no such list, the algorithms of the
//                  person's keys the ceremony could name, in key order;
//                  then, where a client rule named the client (#1112),
//                  `|` and what it did: `configured: <rule>` or `learned:
//                  <client>` where ML-DSA was left out of the offer, or
//                  `not applied (<why>): ...` where it was not
//   algorithm      the algorithm used (the new key's, or the asserting
//                  key's), '' where none was reached
//   client         the browser and the operating system, FAMILY AND MAJOR
//                  VERSION ONLY (`Chrome 141 on macOS 15`), read from the
//                  User-Agent and NEVER more — no build, no device model, no
//                  client hints; the header itself is not kept
//   clientError    the DOMException NAME the page's script reported for a
//                  ceremony the browser did not complete (`NotAllowedError`
//                  — declined, timed out or no credential, which WebAuthn
//                  deliberately does not tell apart — `NotSupportedError`,
//                  `InvalidStateError`, `SecurityError`, `AbortError`, ...),
//                  one of `CLIENT_ERRORS` or `other`; NEVER its message,
//                  which is free text a page could fill with anything
//   capabilities   the true members of a fixed allowlist of client
//                  capabilities, where getClientCapabilities() is available
//   authenticator  (#1108, FOLDED) `<attachment>|<transports>|<attestation>`:
//                  the attachment (`platform`, `cross-platform` or ''), the
//                  transports the browser reported (`internal,hybrid`), and
//                  for a registration that recorded one what its attestation
//                  was signed with (#941) — the statement's algorithm, then
//                  the chain leaf to anchor, and `(PQ)` where every one is
//                  post-quantum, led by `enterprise not listed, asked
//                  direct; ` where `webauthn.attestation` is `enterprise`
//                  and the RP ID is not on its list (#1114). '' where all
//                  three are empty.
//                  `WebauthnCeremonies.unfold()` reads it back.
//
// HOW THE ROW CAME TO TWELVE (#1108). Until #1108 the row had thirteen
// fields — `capabilities` had been added beside `attestation` — so
// `audit.js` kept twelve and dropped `attestation` under `(more)`. Two more
// had to fit. Nothing is lost in the fold: `attachment`, `transports` and
// `attestation` are three facts about the authenticator, none of which can
// contain a `|` (the transports and attachment are allow-listed, the
// attestation is algorithm names), so they ride in one field and come back
// out of it exactly; and `postQuantum` was a function of `algorithm`
// (`passkey_policy.isPostQuantum()`), so it is no longer stored and a reader
// derives it — `unfold()` does, and so does the report source. A row
// written before #1108 still has the old fields, and `unfold()` reads both
// shapes. #1114 had met the same cap and moved `capabilities` onto
// `client` after a `|`; the two were reconciled into this one shape —
// `client` is the plain client again — and `unfold()` also reads a row
// written that way, splitting the capabilities back off `client`.
//
// `webauthn.algorithm-mismatch`: `actor` the person, `detail` { used — the
// classical algorithm that signed, held — the person's post-quantum
// algorithms, door, client }.
//
// ---------------------------------------------------------------------------
// NO LOG LINE PER CEREMONY, AND NONE PER FAILURE (rcbj's standing rule: log
// state changes and periodic summaries, never a line per failed attempt).
// These rows are written with `summarised: true`, so a refused one writes no
// service log line of its own: the HTTP call row of the same request
// already writes the one line its error code earns, and a second here would
// be a second line per attempt. The summary is the realm-wide passkey page,
// which counts these rows; the rows are the inspectable store.
//
// HOW THE CLIENT'S ERROR ARRIVES: through the ceremony's own endpoint. The
// sign-in surface's script (`authn/web_authn.ts`) and the portal's
// (`portal/web_portal_webauthn.ts`) post an allowlisted error name and the
// available client capabilities as the credential when the browser rejects
// the ceremony, to
// the same `/authn-api/...` or `/account-api/...` operation a credential
// goes to — CSRF-bound, behind the step or the person's token, and limited
// as those are — so no endpoint was added: a second, unauthenticated report
// door would be one more thing to rate-limit and one anybody could fill. The
// fallback UI reports the same way, leaving its pending step available.
//
// ---------------------------------------------------------------------------
// THIS IS RULE 3: A LIBRARY. It registers no route. It requires
// `common/helpers`, `common/audit` (a leaf), `common/passkey_policy` (a
// leaf, for `isPostQuantum()`), `./webauthn` (the verifier, for its COSE
// names) and `bowser` (MIT, which `risk/risk_engine.ts`
// reads the same header with) — never `common/credentials`, which requires
// THIS module: the caller hands over the keys' algorithms.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import audit = require('../common/audit');
import passkeyPolicy = require('../common/passkey_policy');
// #1112: the learned client rules, counted where this row is written.
import passkeyClients = require('../common/passkey_clients');
import bowser = require('bowser');
// The COSE names of the algorithms, from the verifier: a leaf over npm
// modules and `common/crypto`.
import webauthn = require('./webauthn');

const { log } = helpers;

type Json = any;

/**
 * The DOMException names a WebAuthn ceremony's rejection may carry (WebAuthn
 * Level 3 sections 5.1.3 and 5.1.4, and WebIDL's), and `TypeError` for an
 * options object the browser would not take. Any other value is `other`.
 */
const CLIENT_ERRORS: ReadonlyArray<string> = Object.freeze([
  'NotAllowedError', 'NotSupportedError', 'InvalidStateError',
  'SecurityError', 'AbortError', 'ConstraintError', 'UnknownError',
  'TimeoutError', 'OperationError', 'EncodingError', 'NotReadableError',
  'DataError', 'TypeError']);

/**
 * The doors a ceremony row may name.
 */
const DOORS: ReadonlyArray<string> = Object.freeze([
  'sign-in-step', 'usernameless', 'portal', 'activation',
  'upgrade',
  // An administrator's enrolment on a person's behalf, in the
  // administrator's browser (#945, `credentials.confirmAdminKeyEnrolment()`).
  'admin-enrolment',
  // A device link on `/portal/devices` (#1108,
  // `device_enrolment.finishLink()`): an assertion by a platform credential.
  'device-link']);

/**
 * The longest duration a row records, in milliseconds: a day. A pending
 * ceremony lives minutes; anything longer is a clock that moved, and is
 * left out rather than recorded as a measurement.
 */
import AuthnProperties = require('./properties');
const MAX_DURATION_MS = AuthnProperties.MAX_DURATION_MS;

interface CeremonyEvent {
  ceremony: 'registration' | 'assertion';
  door: string;
  username?: string;
  // The use an assertion answered (`primary` | `mfa`), '' otherwise.
  role?: string;
  lane?: string;
  outcome: 'success' | 'refused';
  errorCode?: string;
  offered?: Array<string | number>;
  algorithm?: string;
  // The credential as the page posted it: its transports, attachment and
  // `error` are read, nothing else.
  posted?: Json;
  // The new key's attestation record (#941), for a registration.
  attestation?: Json;
  // What a client rule did to the offer (#1112), or ''.
  narrowed?: string;
  // (#1108) The application the ceremony was for, and the instant (ms) the
  // pending ceremony's options were issued, from which `durationMs` is
  // measured.
  application?: string;
  issuedAt?: number;
  req?: Json;
}

interface WebauthnCeremoniesDeps {
  log: typeof helpers.log;
  audit: typeof audit;
}

/**
 * Writes the audit rows a WebAuthn ceremony leaves (#943): one per
 * registration or assertion, and one per algorithm mismatch.
 */
class WebauthnCeremonies {
  /**
   * The DOMException names a ceremony row may carry.
   */
  static readonly CLIENT_ERRORS = CLIENT_ERRORS;

  /**
   * The doors a ceremony row may name.
   */
  static readonly DOORS = DOORS;

  /**
   * Builds the recorder over the dependencies given.
   *
   * @param deps - the logger and the audit log
   */
  constructor(private readonly deps: WebauthnCeremoniesDeps) {
    deps.log.debug("Entering WebauthnCeremonies.constructor().");
    deps.log.debug("Leaving WebauthnCeremonies.constructor().");
  }

  /**
   * Returns the dependencies built from the real modules, as the composition
   * root passes them.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): WebauthnCeremoniesDeps {
    helpers.log.debug("Entering WebauthnCeremonies.defaultDeps().");
    helpers.log.debug("Leaving WebauthnCeremonies.defaultDeps().");
    return { log: helpers.log, audit: audit };
  }

  // -------------------------------------------------------------------------
  // THE CLIENT, FROM THE USER-AGENT AND NOTHING ELSE. Family and major
  // version of the browser and of the operating system — what tells "this
  // browser does not make ML-DSA passkeys yet" from "this one does" — and
  // nothing finer: a full User-Agent is close to an identifier, and a row a
  // person's every ceremony writes must not carry one. bowser throws on an
  // empty string, which a request with no header is, so that is answered
  // without it, as `risk_engine.ts`'s `deviceOf()` does.
  // -------------------------------------------------------------------------
  /**
   * Names the browser and operating system of a User-Agent, by family and
   * major version only: `Chrome 141 on macOS 15`.
   *
   * @param userAgent - the User-Agent header
   * @returns the name, or '' with no header
   */
  static clientOf(userAgent: unknown): string {
    log.debug("Entering WebauthnCeremonies.clientOf().");
    const ua = String(userAgent || '').slice(0, 512);
    if (!ua) {
      log.debug("Leaving WebauthnCeremonies.clientOf(). No User-Agent.");
      return '';
    }
    let parsed: Json = {};
    try {
      parsed = bowser.parse(ua) || {};
    } catch (e) {
      log.debug("Caught in WebauthnCeremonies.clientOf(): " +
                ((e && e.message) || e));
      // A header bowser cannot read names no client.
      parsed = {};
    }
    const major = function (version: unknown): string {
      log.debug("Entering clientOf() major().");
      const m = /^(\d{1,4})/.exec(String(version || ''));
      log.debug("Leaving clientOf() major().");
      return m ? ' ' + m[1] : '';
    };
    const word = function (name: unknown): string {
      log.debug("Entering clientOf() word().");
      log.debug("Leaving clientOf() word().");
      return String(name || '').replace(/[^A-Za-z0-9 .-]/g, '').slice(0, 32);
    };
    const b = parsed.browser || {};
    const o = parsed.os || {};
    const browser = b.name ? word(b.name) + major(b.version) : 'a browser';
    const os = o.name ? word(o.name) + major(o.version) : 'another system';
    log.debug("Leaving WebauthnCeremonies.clientOf().");
    return browser + ' on ' + os;
  }

  /**
   * The DOMException name a page reported, if it is one a WebAuthn
   * ceremony's rejection can carry; `other` for any other value, '' for
   * none. The message beside it is never read.
   *
   * @param raw - what the page posted as `error`
   * @returns the name, `other` or ''
   */
  static clientErrorName(raw: unknown): string {
    log.debug("Entering WebauthnCeremonies.clientErrorName().");
    if (raw === undefined || raw === null || raw === '') {
      log.debug("Leaving WebauthnCeremonies.clientErrorName(). None.");
      return '';
    }
    const name = String(raw);
    const out = CLIENT_ERRORS.indexOf(name) >= 0 ? name : 'other';
    log.debug("Leaving WebauthnCeremonies.clientErrorName(). " + out);
    return out;
  }

  // The algorithms offered, as names, in order and each once: a COSE id is
  // named by `webauthn.js`'s table, a name is kept if it looks like one.
  private static namesOf(list: unknown): string[] {
    log.debug("Entering WebauthnCeremonies.namesOf().");
    const cose: Json = (webauthn as Json).COSE_ALGS || {};
    const out: string[] = [];
    (Array.isArray(list) ? list : []).slice(0, 32).forEach(
      function (one: Json): void {
        const name = typeof one === 'number'
          ? String(cose[String(one)] || 'COSE ' + one)
          : String(one || '');
        if (/^[A-Za-z0-9 _.-]{1,40}$/.test(name) && out.indexOf(name) < 0) {
          out.push(name);
        }
      });
    log.debug("Leaving WebauthnCeremonies.namesOf(). " + out.length);
    return out;
  }

  /**
   * The milliseconds from `issuedAt` to now (#1108), or undefined where the
   * door held no instant or the clock disagrees with it.
   *
   * @param issuedAt - when the pending ceremony's options were issued, ms
   * @param now - the instant the response was received, ms
   * @returns the duration, or undefined
   */
  static durationOf(issuedAt: unknown, now: number): number | undefined {
    log.debug("Entering WebauthnCeremonies.durationOf().");
    const at = Number(issuedAt);
    if (!issuedAt || !Number.isFinite(at)) {
      log.debug("Leaving WebauthnCeremonies.durationOf(). No instant.");
      return undefined;
    }
    const ms = Math.round(now - at);
    if (ms < 0 || ms > MAX_DURATION_MS) {
      log.debug("Leaving WebauthnCeremonies.durationOf(). Out of range.");
      return undefined;
    }
    log.debug("Leaving WebauthnCeremonies.durationOf(). " + ms);
    return ms;
  }

  /**
   * Reads a `webauthn.ceremony` row's detail back into its facts (#1108):
   * the folded `authenticator` field split into `attachment`, `transports`
   * and `attestation`, `postQuantum` derived from `algorithm`, and the
   * client apart from its capabilities. A row written before #1108, which
   * carried those as fields of their own, and one written with #1114's
   * capabilities on `client` after a `|`, read the same way.
   *
   * @param detail - the row's `detail`
   * @returns `{ attachment, transports, attestation, postQuantum, client,
   *   capabilities }`
   */
  static unfold(detail: Json): { attachment: string; transports: string;
                                 attestation: string; postQuantum: boolean;
                                 client: string; capabilities: string } {
    log.debug("Entering WebauthnCeremonies.unfold().");
    const d = detail && typeof detail === 'object' ? detail : {};
    const parts = typeof d.authenticator === 'string'
      ? d.authenticator.split('|') : null;
    const out = parts
      ? { attachment: String(parts[0] || ''),
          transports: String(parts[1] || ''),
          // Whatever follows the second bar is the attestation, whole.
          attestation: parts.slice(2).join('|') }
      : { attachment: String(d.attachment || ''),
          transports: String(d.transports || ''),
          attestation: String(d.attestation || '') };
    // From the algorithm, for either shape: an older row's own
    // `postQuantum` was computed the same way when it was written.
    const postQuantum = passkeyPolicy.isPostQuantum(String(d.algorithm || ''));
    // The client, and #1114's capabilities after a `|` on it where the row
    // has no `capabilities` of its own (`clientOf()` never yields a `|`).
    const said = String(d.client || '');
    const cut = said.indexOf('|');
    const client = cut >= 0 ? said.slice(0, cut) : said;
    const capabilities = d.capabilities !== undefined
      ? String(d.capabilities || '') : (cut >= 0 ? said.slice(cut + 1) : '');
    log.debug("Leaving WebauthnCeremonies.unfold().");
    return Object.assign(out, { postQuantum: postQuantum, client: client,
                                capabilities: capabilities });
  }

  // The authenticator's three facts in one field (#1108; see the header).
  private static foldAuthenticator(attachment: string, transports: string,
                                   attestation: string): string {
    log.debug("Entering WebauthnCeremonies.foldAuthenticator().");
    const clean = function (text: string): string {
      return String(text || '').replace(/\|/g, '/');
    };
    const out = attachment || transports || attestation
      ? clean(attachment) + '|' + clean(transports) + '|' +
        String(attestation || '')
      : '';
    log.debug("Leaving WebauthnCeremonies.foldAuthenticator().");
    return out;
  }

  // What a registration's attestation was signed with (#941), in a line.
  private static attestationText(rec: Json): string {
    log.debug("Entering WebauthnCeremonies.attestationText().");
    // THE DOWNGRADE (#1114), whatever the statement was signed with.
    const lead = rec && rec.enterpriseDowngraded === true
      ? 'enterprise not listed, asked direct' : '';
    const a = rec && rec.algorithms;
    if (!a) {
      log.debug("Leaving WebauthnCeremonies.attestationText(). None.");
      return lead;
    }
    const chain = (Array.isArray(a.certificates) ? a.certificates : [])
      .map(function (one: Json): string {
        return String((one && one.algorithm) || '');
      }).concat(a.anchor ? [String(a.anchor.algorithm || '')] : [])
      .filter(Boolean);
    const text = [String(a.statement || '')].concat(
      chain.length ? [chain.join(' > ')] : []).filter(Boolean).join('; ');
    log.debug("Leaving WebauthnCeremonies.attestationText().");
    return [lead, text ? text + (a.postQuantum === true ? ' (PQ)' : '')
                       : ''].filter(Boolean).join('; ');
  }

  /**
   * Records one WebAuthn ceremony (#943): a registration or an assertion,
   * successful or not. Never throws: a row that cannot be written leaves
   * the ceremony as it was.
   *
   * @param event - what the door knows; see the header for the fields
   * @returns the row written, or null
   */
  record(event: CeremonyEvent): Json {
    const { log, audit } = this.deps;
    log.debug("Entering WebauthnCeremonies.record().");
    try {
      const e = event || ({} as CeremonyEvent);
      const posted = e.posted && typeof e.posted === 'object' ? e.posted : {};
      const response = posted.response && typeof posted.response === 'object'
        ? posted.response : {};
      const transports = (Array.isArray(response.transports)
        ? response.transports
        : (Array.isArray(posted.transports) ? posted.transports : []))
        .map(String).filter(function (t: string): boolean {
          return /^[a-z-]{1,20}$/.test(t);
        }).slice(0, 8);
      const attachment = ['platform', 'cross-platform'].indexOf(
        String(posted.authenticatorAttachment || '')) >= 0
        ? String(posted.authenticatorAttachment) : '';
      const req = e.req || audit.currentRequest() || null;
      const userAgent = req && req.headers ? req.headers['user-agent'] : '';
      const algorithm = String(e.algorithm || '').slice(0, 40);
      const ceremony = e.ceremony === 'registration' ? 'registration'
                                                     : 'assertion';
      const door = DOORS.indexOf(String(e.door)) >= 0 ? String(e.door)
                                                      : 'sign-in-step';
      const clientError = WebauthnCeremonies.clientErrorName(posted.error);
      const capabilityNames = ['conditionalCreate', 'conditionalGet',
        'hybridTransport', 'userVerifyingPlatformAuthenticator',
        'relatedOrigin', 'signalAllAcceptedCredentials',
        'signalCurrentUserDetails', 'signalUnknownCredential'];
      const capabilities = capabilityNames.filter(function (name: string) {
        return posted.capabilities &&
          posted.capabilities[name] === true;
      }).join(',');
      const refused = e.outcome !== 'success';
      const durationMs = WebauthnCeremonies.durationOf(e.issuedAt,
                                                       Date.now());
      const row = audit.audit({
        action: 'webauthn.ceremony', category: 'authentication',
        outcome: refused ? 'refused' : 'success',
        errorCode: refused ? String(e.errorCode || '') : '',
        // The HTTP call row of this request writes the one log line its
        // code earns; this row writes none (see the header).
        summarised: true,
        actor: String(e.username || ''), channel: 'http',
        protocol: 'WebAuthn',
        summary: 'a WebAuthn ' + ceremony + ' at the ' + door + ' door ' +
                 (refused ? 'did not complete' + (clientError
                   ? ' (the browser reported ' + clientError + ')' : '')
                          : 'completed') +
                 (algorithm ? ' with ' + algorithm : ''),
        detail: {
          // TWELVE, IN THIS ORDER (#1108): the header lists them, and
          // `audit.js` keeps the first twelve keys of a detail.
          ceremony: ceremony, door: door, role: String(e.role || ''),
          // THE LANE BY ITS CURRENT NAME (#2444), whatever spelling a door
          // or a step carried over an upgrade handed in. Required when a
          // row is written, never at load: `webauthn_policy` reaches
          // `passkey_policy`, which this module requires, and a load-time
          // require back is the cycle `passkey_clients.ts` avoids the same
          // way.
          lane: require('./webauthn_policy').laneOf(e.lane),
          application: String(e.application || '').slice(0, 120),
          durationMs: durationMs,
          offered: WebauthnCeremonies.namesOf(e.offered).join(',') +
            (e.narrowed ? '|' + String(e.narrowed).slice(0, 120) : ''),
          algorithm: algorithm,
          client: WebauthnCeremonies.clientOf(userAgent),
          clientError: clientError,
          capabilities: capabilities,
          authenticator: WebauthnCeremonies.foldAuthenticator(attachment,
            transports.join(','), ceremony === 'registration'
              ? WebauthnCeremonies.attestationText(e.attestation) : '')
        }
      });
      passkeyClients.observe({ ceremony: ceremony,
        outcome: refused ? 'refused' : 'success', clientError: clientError,
        offered: WebauthnCeremonies.namesOf(e.offered),
        client: WebauthnCeremonies.clientOf(userAgent),
        username: String(e.username || '') });
      log.debug("Leaving WebauthnCeremonies.record(). " + ceremony + ' ' +
                (refused ? 'refused' : 'completed'));
      return row;
    } catch (err) {
      // A ceremony row is evidence, not the ceremony: one that could not be
      // written must not turn a sign-in into an error page.
      log.debug("Caught in WebauthnCeremonies.record(): " +
                ((err && err.message) || err));
      log.debug("Leaving WebauthnCeremonies.record(). Not recorded.");
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // THE ALGORITHM MISMATCH (#943): a person who holds a post-quantum passkey
  // signed in with a classical one, where the passkey policy did not
  // require post-quantum — the case a migration most needs to see, because
  // it is invisible otherwise: the sign-in worked. Where post-quantum IS
  // required the classical key is refused instead (#718, STS-AUTHN-0356),
  // which has its own row, so the caller asks this only after that check.
  // A row of its own, not a field, so it can be counted without reading
  // every ceremony; no error code, as nothing failed.
  // -------------------------------------------------------------------------
  /**
   * Records a sign-in by a classical passkey from a person who holds a
   * post-quantum one (#943), where post-quantum was not required.
   *
   * @param input - `{ username, used, held, required, door, req }`: the
   *   algorithm that signed, the person's keys' algorithms, and whether the
   *   passkey policy required post-quantum at sign-in
   * @returns the row written, or null where there is no mismatch
   */
  algorithmMismatch(input: { username: string; used: string;
                             held: string[]; required?: boolean;
                             door?: string; req?: Json }): Json {
    const { log, audit } = this.deps;
    log.debug("Entering WebauthnCeremonies.algorithmMismatch().");
    try {
      const given = input || ({} as Json);
      const used = String(given.used || '');
      const pq = (Array.isArray(given.held) ? given.held : [])
        .map(String).filter(function (name: string): boolean {
          return passkeyPolicy.isPostQuantum(name);
        }).filter(function (name: string, at: number, all: string[]) {
          return all.indexOf(name) === at;
        });
      if (!used || passkeyPolicy.isPostQuantum(used) || !pq.length ||
          given.required === true) {
        log.debug("Leaving WebauthnCeremonies.algorithmMismatch(). None.");
        return null;
      }
      const req = given.req || audit.currentRequest() || null;
      const row = audit.audit({
        action: 'webauthn.algorithm-mismatch', category: 'authentication',
        outcome: 'success', actor: String(given.username || ''),
        channel: 'http', protocol: 'WebAuthn',
        summary: String(given.username || '') + ' holds a post-quantum ' +
                 'passkey (' + pq.join(', ') + ') and signed in with a ' +
                 'classical one (' + used + ')',
        detail: { used: used, held: pq.join(','),
                  door: String(given.door || ''),
                  client: WebauthnCeremonies.clientOf(
                    req && req.headers ? req.headers['user-agent'] : '') }
      });
      log.debug("Leaving WebauthnCeremonies.algorithmMismatch(). Recorded.");
      return row;
    } catch (err) {
      // As record(): evidence, never the sign-in.
      log.debug("Caught in WebauthnCeremonies.algorithmMismatch(): " +
                ((err && err.message) || err));
      log.debug("Leaving WebauthnCeremonies.algorithmMismatch(). Not " +
                "recorded.");
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // A ROW A LATER REGISTRATION MAY HAVE REPLACED ON ITS AUTHENTICATOR
  // (#1101): `credentials.ts` marks it, and this is the audit row, since
  // that module may not reach the audit log itself.
  // -------------------------------------------------------------------------
  /**
   * Records that a passkey row may have been replaced on its authenticator
   * by a later registration under the same user handle and AAGUID (#1101).
   *
   * @param input - `{ username, credentialId, by, aaguid }`
   * @returns the row written, or null
   */
  possiblyReplaced(input: { username: string; credentialId: string;
                            by: string; aaguid: string }): Json {
    const { log, audit } = this.deps;
    log.debug("Entering WebauthnCeremonies.possiblyReplaced().");
    try {
      const given = input || ({} as Json);
      const row = audit.audit({
        action: 'webauthn.key.possibly-replaced', category: 'authentication',
        outcome: 'success', actor: String(given.username || ''),
        target: String(given.username || ''),
        channel: 'http', protocol: 'WebAuthn',
        summary: 'a passkey of ' + String(given.username || '') + ' may ' +
                 'have been replaced on its authenticator by one registered ' +
                 'later under the same user handle',
        detail: { credentialId: String(given.credentialId || ''),
                  by: String(given.by || ''),
                  aaguid: String(given.aaguid || '') }
      });
      log.debug("Leaving WebauthnCeremonies.possiblyReplaced(). Recorded.");
      return row;
    } catch (err) {
      // As record(): evidence, never the registration.
      log.debug("Caught in WebauthnCeremonies.possiblyReplaced(): " +
                ((err && err.message) || err));
      log.debug("Leaving WebauthnCeremonies.possiblyReplaced(). Not " +
                "recorded.");
      return null;
    }
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2), with facades for
// the callers and the tests — `webauthn_attestation.ts`'s arrangement.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<WebauthnCeremonies>(
  'authn/webauthn_ceremonies',
  () => new WebauthnCeremonies(WebauthnCeremonies.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The audit rows a WebAuthn ceremony leaves (#943).
 * @namespace
 */
export = {
  WebauthnCeremonies: WebauthnCeremonies,
  installInstance: (instance: WebauthnCeremonies): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  record: slot.forward('record'),
  algorithmMismatch: slot.forward('algorithmMismatch'),
  possiblyReplaced: slot.forward('possiblyReplaced'),
  clientOf: WebauthnCeremonies.clientOf,
  unfold: WebauthnCeremonies.unfold,
  durationOf: WebauthnCeremonies.durationOf,
  clientErrorName: WebauthnCeremonies.clientErrorName,
  CLIENT_ERRORS: CLIENT_ERRORS,
  DOORS: DOORS,
  MAX_DURATION_MS: MAX_DURATION_MS
};
