// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: websecurity.ts
//
// ---------------------------------------------------------------------------
// THE TWO CONTROLS EVERY BROWSER-FACING FORM IN THIS SERVICE NEEDS, AND HAD
// NEITHER OF (2026-09-06).
//
// This service grew a console, a sign-in screen, a consent screen and now a
// User Portal, and every state-changing control on all four was a plain form
// POST with nothing but `SameSite=Lax` between it and a cross-site request.
// That is a MITIGATION and not a defence — it is a browser default that a
// browser may not apply, it does nothing about a same-site subdomain, and it is
// exactly the kind of thing that is true until the day somebody deploys behind
// a shared origin.
//
// ---------------------------------------------------------------------------
// 1. CSRF — OWASP A01/A08.
//
// A per-session token, in a hidden field, checked on every POST that changes
// something. **THE TOKEN IS DERIVED FROM THE SESSION AND NOT STORED BESIDE
// IT**: HMAC-SHA256 over the session id under a key every process shares where
// a store can share one (per process otherwise — see THE CSRF KEY below), so
// there is no second map to keep in step with the session store, nothing to
// sweep when a session ends, and a token cannot outlive the session it belongs
// to. That is the "signed double submit" pattern and it is what lets this be
// one function rather than a store.
//
// **THE COMPARISON IS CONSTANT-TIME**, through `crypto.js`'s
// `constantTimeEquals()` — the same one every other secret comparison here
// uses. A byte-by-byte early return on a CSRF token is a timing oracle, and it
// is the kind that gets written by accident because `===` is right for
// everything else on the page.
//
// **A REQUEST WITH NO SESSION IS NOT REFUSED FOR CSRF**, and that is deliberate
// rather than a hole: there is nothing to forge on behalf of an anonymous
// caller, and refusing would break the sign-in POST itself — which is the one
// form that CANNOT carry a session token, because the session is what it is
// about to create. Login is protected by being unauthenticated: an attacker who
// can make somebody's browser POST a login they already know the credentials
// for has achieved nothing.
//
// ---------------------------------------------------------------------------
// 2. RATE LIMITING — OWASP A04/A07.
//
// Nothing throttled the sign-in screen, and after this change nothing would
// have throttled an activation URL either — which is a 32-byte token that
// completes an account setup, so it is brute-forceable at network speed in
// exactly the way a password is.
//
// **TWO BUCKETS, AND BOTH ARE NEEDED.** By IDENTITY, so one account cannot be
// ground down from many addresses; by ADDRESS, so one address cannot grind down
// many accounts. Either alone is the half an attacker does not use.
//
// **IT IS A FIXED WINDOW AND NOT A TOKEN BUCKET**, which is the cruder choice
// and the right one here: what it has to stop is thousands of guesses a second,
// the exact refill semantics do not matter for that, and a window somebody can
// read off the page ("5 in 60 seconds") is one an operator can reason about.
//
// **A REFUSAL IS AUDITED**, because a lockout nobody can see is a support call
// with no evidence in it.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`, `crypto`,
// `helpers`, `realms`, the error-code table, `client_address` and three
// `cluster/` libraries, none of which requires it back.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `WebSecurity` takes its logger, `config`, `crypto`, the error-code
// table, the cluster's shared secrets and counters and `client_address`
// through its constructor. The rate-limit store stays a module-scope
// `realms.sharedMap()` declared exactly as before, and both
// `capabilities.provide()` calls still run at require time, in their old places
// relative to the store. The module still exports every name it did —
// `CSRF_FIELD`, `tokenFor`, `field`, `checkCsrf`, the three synchronous and
// four shared limiter functions, `sharesLimits`, `addressOf`, `report` and
// `reset` — for the unconverted modules that require it (`common/app.js` among
// them). Since #50's R2 the composition root builds the instance
// (`WebSecurity.defaultDeps()`) and installs it; the module's old export names
// are FACADES that forward to it, for the JavaScript callers, and a process
// without the root builds a default when this module finishes loading.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
// A rate limit's refusal as a catalog sentence (#2006), so the page that
// draws it does so in its own language.
import Sentence = require('./sentence');
import config = require('./config');
import mode = require('./mode');
import stsCrypto = require('./crypto');
// PER PROCESS AND NOT PER REALM — see the store below. Required only for
// `sharedMap()`, and it is a LEAF that registers no route, so this cannot
// move a route or join a cycle.
import realms = require('./realms');
// The registry of failure codes, a LEAF. A refusal answered here carries its
// code NON-ENUMERABLY, so a caller that renders it can mark its response with
// `errorCodes.codeOf(result)` and nothing about the object serialises
// differently.
import errorCodes = require('./error_codes');

// ---------------------------------------------------------------------------
// THE CSRF KEY, FROM `cluster/cluster_secrets.ts` SINCE 2026-09-14 (#46).
//
// It was `randomBytes(32)` here, per process and regenerated on every start,
// with the argument that a CSRF token means nothing past its session and a
// session did not survive a restart. Both halves moved: product mode on
// postgres persists sessions, and several containers serve one session. A form
// drawn by one node and posted to another carried a token the second could not
// verify, and without sticky sessions that is most of every console's forms —
// `STS-HTTP-0016` on (N-1)/N of them, never converging, because neither key was
// wrong. So the key is the cluster's: generated once, sealed in the store, and
// read by every process before it serves. Where nothing can share it, it is per
// process exactly as before — that module says which. READ PER TOKEN rather
// than captured here, because the shared value arrives after this file loads.
// ---------------------------------------------------------------------------
import clusterSecrets = require('../cluster/cluster_secrets');
// The table active-active mode is held to, a LEAF. The CSRF key here, the ACME
// nonce key in acme/acme_jws.ts and the SSF receiver secret in
// ssf/ssf_receivers.ts were moved onto the cluster's shared secrets together,
// and this is where the capability for all three is declared.
import capabilities = require('../cluster/cluster_capabilities');
capabilities.provide('secrets.protocol-keys');
// ONE BUDGET FOR EVERY NODE (2026-09-14, #46 section 2): the windows the
// limiter counts in when a store is shared. A LIBRARY that requires
// `persistence.js` lazily, so this closes no cycle. See `attemptShared()`.
import clusterCounters = require('../cluster/cluster_counters');
// Who a request came from. A LEAF. See `addressOf()`.
import clientAddress = require('./client_address');
import InstanceSlot = require('./instance_slot');
/**
 * The name of the hidden form field that carries the CSRF token.
 */
const CSRF_FIELD = 'csrf_token';

// The growing wait on a password door (#1448): doubling from a quarter of a
// second to four, and forgotten after a quarter of an hour's quiet.
import CommonProperties = require('./properties');
const FAILURE_DELAY_BASE_MS = CommonProperties.FAILURE_DELAY_BASE_MS;
const FAILURE_DELAY_CAP_MS = CommonProperties.FAILURE_DELAY_CAP_MS;
const FAILURE_QUIET_MS = CommonProperties.FAILURE_QUIET_MS;
// A door with no request behind it counts by identity alone: a Kerberos
// datagram's address can be forged, and a shared bucket would refuse everybody.
const NO_ADDRESS = { headers: {}, socket: {} };
const IDENTITY_ONLY = { address: Number.MAX_SAFE_INTEGER };

// What a `WebSecurity` needs from the rest of the service, each named for the
// module that supplies it today.
interface WebSecurityDeps {
  mode: { verifiesCredentials(): boolean };
  log: {
    debug(message: string): void;
    warn(message: string): void;
  };
  config: { value(key: string): any };
  crypto: { constantTimeEquals(a: string, b: string): boolean };
  errorCodes: typeof errorCodes;
  clusterSecrets: { get(name: string): Buffer;
                   keys?: (name: string) => Buffer[] };
  clusterCounters: typeof clusterCounters;
  clientAddress: { clientAddressOf(req: any): string };
  // The rate-limit buckets, the module-scope store below.
  buckets: BucketStore;
}

// The parts of `realms.sharedMap()`'s Map-like store this class uses.
interface BucketStore {
  readonly size: number;
  get(key: string): Bucket | undefined;
  has(key: string): boolean;
  set(key: string, value: Bucket): unknown;
  delete(key: string): boolean;
  clear(): void;
  keys(): IterableIterator<string>;
}

// One bucket's row: how many attempts, and when its window ends.
interface Bucket {
  count: number;
  until: number;
}

// A refusal as the limiter decides it, before it becomes an answer.
interface Refusal {
  kind: string;
  limit: number;
  retryAfterS: number;
}

// One bucket a call counts in or reads.
interface BucketCheck {
  kind: string;
  key: string;
  limit: number;
  on: boolean;
}

// A caller's ceiling: a bare number for both buckets, or each named. The
// object form may also name its own window and the code and sentence its
// identity bucket refuses with (#2167, `subjectActShared()`), and say that
// no address bucket is counted at all (`identityOnly`, ASVS 5.0.0 2.4.2's
// follow-up: a signed-in subject's buckets are never refused by address,
// so counting one was a store round trip that could decide nothing).
type NamedLimit = number | {
  identity?: number;
  address?: number;
  identityOnly?: boolean;
  windowS?: number;
  code?: string;
  sentence?: string;
} | null;

// The answer every limiter function gives. `ok: false` carries the refusal.
interface LimitAnswer {
  ok: boolean;
  kind?: string;
  limit?: number;
  retryAfterS?: number;
  shared?: boolean;
  detail?: string;
  // The refusal's sentence (#2006), for a page that draws it in its own
  // language; `detail` is its English.
  said?: Sentence;
}

// ---------------------------------------------------------------------------
// THE RATE LIMITER.
//
// PER PROCESS and not per realm, deliberately (and per CLUSTER where a store is
// shared — see `attemptShared()`): an attacker choosing which realm to guess in
// must not get a fresh allowance for each, and the buckets are keyed by a
// string the caller composes — which is where the realm goes if a caller wants
// it counted separately.
// ---------------------------------------------------------------------------
// -------------------------------------------------------------------------
// PERSISTED, AND SHARED RATHER THAN PER REALM (2026-09-06).
// `realms.sharedMap()` is a plain Map that reports its writes so product mode
// can write them down; `scope: 'shared'` is what says the store deliberately
// has no realm in it, which is the discriminator `tests/realm_isolation.js`
// checks against.
// -------------------------------------------------------------------------
// **AND PERSISTED FOR THE SAME REASON IT IS PER PROCESS**: an attacker who
// could empty the buckets by making the service restart would have a fresh
// allowance whenever they wanted one, which is the opposite of what the
// limiter is for.
const buckets = realms.sharedMap({ persist: 'security.rateLimitBuckets',
                                   retain: 'age',
                                   // #1590 P2: an attempt is counted
                                   // whether or not it then succeeds.
                                   independent: 'an attempt counts ' +
                                     'against its window when it is made',
                                   scope: 'shared',
                                   // #333: the window's `until`, ms.
                                   expiresAt: realms.expiryField('until',
                                                                 1) });
const MAX_BUCKETS = CommonProperties.MAX_BUCKETS;

// The scope the shared windows are counted under — see the block above
// `WebSecurity.bucketChecks()`.
const SHARED_SCOPE = 'security.rate-limit';
// `attemptAndShare()`'s counts in flight, by bucket, and how many it
// skipped for want of room: this process's, bounded at the insert by
// SHARED_COUNTS_IN_FLIGHT (#2935).
const sharedInFlight: Map<string, { owed: boolean }> = new Map();
const SHARED_COUNTS_IN_FLIGHT = CommonProperties.SHARED_COUNTS_IN_FLIGHT;
let sharedCountsSkipped = 0;

/**
 * The two controls every browser-facing form needs: a CSRF token derived
 * from the session, and a fixed-window rate limiter keyed by identity and by
 * address.
 *
 * A library with no routes. Where the persistence store is shared the
 * limiter's `*Shared` methods count in one window for every node.
 */
class WebSecurity {
  /** The name of the hidden CSRF form field. */
  static readonly CSRF_FIELD = CSRF_FIELD;
  /** The most rate-limit buckets held before the oldest are dropped. */
  static readonly MAX_BUCKETS = MAX_BUCKETS;
  /** The scope the shared rate-limit windows are counted under. */
  static readonly SHARED_SCOPE = SHARED_SCOPE;

  /**
   * Builds the controls over the given dependencies.
   *
   * @param deps - the logger, config, crypto, error codes, the cluster's
   *   secrets and counters, the client address reader and the bucket store
   */
  constructor(private readonly deps: WebSecurityDeps) {
    deps.log.debug("Entering WebSecurity.constructor().");
    deps.log.debug("Leaving WebSecurity.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the load-time default instance is built from.
   *
   * @returns the modules and the module-scope bucket store
   */
  static defaultDeps(): WebSecurityDeps {
    helpers.log.debug("Entering WebSecurity.defaultDeps().");
    helpers.log.debug("Leaving WebSecurity.defaultDeps().");
    return {
      mode: mode,
      log: helpers.log,
      config: config,
      crypto: stsCrypto,
      errorCodes: errorCodes,
      clusterSecrets: clusterSecrets,
      clusterCounters: clusterCounters,
      clientAddress: clientAddress,
      buckets: buckets
    };
  }

  // The token for a session. A pure function of the id, so it is the same on
  // every page of one session and needs no storage.
  /**
   * Derives the CSRF token for a session: HMAC-SHA256 of the session id under
   * the cluster's shared CSRF key.
   *
   * @param sessionId - the session id
   * @returns the base64url token, or an empty string when there is no session
   */
  tokenFor(sessionId: unknown): string {
    const { log, clusterSecrets } = this.deps;
    log.debug("Entering WebSecurity.tokenFor().");
    const id = String(sessionId || '');
    if (!id) {
      log.debug("Leaving WebSecurity.tokenFor().");
      return '';
    }
    log.debug("Leaving WebSecurity.tokenFor().");
    return stsCrypto.hmac('sha256', clusterSecrets.get('csrf'), id,
                          'base64url');
  }

  // The hidden input a form carries. Returns '' when there is no session, so a
  // form on an unauthenticated page renders unchanged.
  /**
   * Returns the hidden input a form carries for a session's CSRF token.
   *
   * @param sessionId - the session id
   * @returns the HTML input, or an empty string when there is no session
   */
  field(sessionId: unknown): string {
    const { log } = this.deps;
    log.debug("Entering WebSecurity.field().");
    const token = this.tokenFor(sessionId);
    if (!token) {
      log.debug("Leaving WebSecurity.field().");
      return '';
    }
    log.debug("Leaving WebSecurity.field().");
    return '<input type="hidden" name="' + CSRF_FIELD + '" value="' + token +
           '">';
  }

  // Does this POST carry the right token for this session?
  //
  // `ok: true` with `reason: 'no-session'` for a request with no session — see
  // the header for why that is not a hole.
  /**
   * Checks that a POST carries the right CSRF token for its session,
   * compared in constant time.
   *
   * A request with no session passes with `reason: 'no-session'`. A refusal
   * (`missing` or `mismatch`) carries its error code.
   * @param sessionId - the session id
   * @param body - the parsed form body
   * @returns `{ ok, reason, detail? }`
   */
  checkCsrf(sessionId: unknown,
            body?: any): { ok: boolean; reason: string; detail?: string } {
    const { log, errorCodes, crypto } = this.deps;
    log.debug("Entering WebSecurity.checkCsrf().");
    const id = String(sessionId || '');
    if (!id) {
      log.debug("Leaving WebSecurity.checkCsrf().");
      return { ok: true, reason: 'no-session' };
    }
    const presented = String((body || {})[CSRF_FIELD] || '');
    if (!presented) {
      log.debug("Leaving WebSecurity.checkCsrf().");
      return errorCodes.mark({ ok: false, reason: 'missing',
               detail: 'this form carried no ' + CSRF_FIELD + '. Every ' +
                       'state-changing form in this service does; a ' +
                       'request without one did not come from a page this ' +
                       'service drew.' },
                             'STS-HTTP-0015');
    }
    // UNDER ANY KEY A VERIFIER ACCEPTS (#2220): the current CSRF key, a
    // published next one, and the previous one while its overlap lasts, so
    // a form drawn before a rotation still posts after it.
    const { clusterSecrets } = this.deps;
    const candidates = typeof clusterSecrets.keys === 'function'
      ? clusterSecrets.keys('csrf') : [clusterSecrets.get('csrf')];
    const same = candidates.some(function (key) {
      return crypto.constantTimeEquals(presented,
        String(stsCrypto.hmac('sha256', key, id, 'base64url')));
    });
    log.debug("Leaving WebSecurity.checkCsrf().");
    return same
      ? { ok: true, reason: 'verified' }
      : errorCodes.mark({ ok: false, reason: 'mismatch',
          detail: 'the ' + CSRF_FIELD + ' presented is not this session\'s. ' +
                  'It belongs to a different session, or to one that has ' +
                  'ended.' },
                        'STS-HTTP-0016');
  }

  // The window a call counts in: the caller's own where its limit names one
  // (#2167), `security.rateLimitWindowS` otherwise.
  private windowMs(limit?: NamedLimit): number {
    const { log, config } = this.deps;
    log.debug("Entering WebSecurity.windowMs().");
    const own = (limit && typeof limit === 'object')
      ? Math.floor(Number(limit.windowS) || 0) : 0;
    log.debug("Leaving WebSecurity.windowMs().");
    return own > 0 ? own * 1000
      : Math.max(1, Number(config.value('security.rateLimitWindowS') || 60)) *
        1000;
  }

  // The code and the catalog sentence a refusal by `kind` goes out with:
  // the identity bucket's may be the caller's own (#2167); otherwise the
  // two the limiter always used.
  private refusalTerms(limit: NamedLimit | undefined, kind: string,
                       failed: boolean): { code: string; key: string } {
    const { log } = this.deps;
    log.debug("Entering WebSecurity.refusalTerms().");
    const own = (limit && typeof limit === 'object' && kind === 'identity')
      ? limit : null;
    const code = (own && own.code) ||
      (kind === 'address' ? 'STS-HTTP-0018' : 'STS-HTTP-0017');
    const key = (own && own.sentence) || (failed
      ? 'refusals.authn.tooManyFailedAttempts'
      : 'refusals.authn.tooManyAttempts');
    log.debug("Leaving WebSecurity.refusalTerms().");
    return { code: code, key: key };
  }

  private limitFor(kind: string): number {
    const { log, config } = this.deps;
    log.debug("Entering WebSecurity.limitFor().");
    const key = kind === 'address' ? 'security.rateLimitPerAddress'
                                   : 'security.rateLimitPerIdentity';
    log.debug("Leaving WebSecurity.limitFor().");
    return Math.max(1, Number(config.value(key) || 5));
  }

  // The address a request came from, honouring the proxy setting this service
  // already has — a limiter that counted every request from one load balancer
  // as one address would lock out the world on the first attacker.
  //
  // **`common/client_address.js`'S ANSWER SINCE 2026-09-14 (#46).** The rule
  // that was here — the left-most `X-Forwarded-For` entry whenever
  // `global.trustProxy` was on, the socket otherwise — let a caller that
  // reached a node directly choose a fresh address per guess, and answered
  // `unknown` for every caller in a request worker, whose socket has no peer
  // address. That file argues the boundary; with `global.trustedProxies` empty
  // it is the old rule exactly, outside a request worker.
  /**
   * Returns the address a request came from, as client_address.js decides it
   * under the trusted-proxy settings.
   *
   * @param req - the express request
   * @returns the client address
   */
  addressOf(req: any): string {
    const { log, clientAddress } = this.deps;
    log.debug("Entering WebSecurity.addressOf().");
    const address = clientAddress.clientAddressOf(req);
    log.debug("Leaving WebSecurity.addressOf().");
    return address;
  }

  private prune(_now: number): void {
    const { log, buckets } = this.deps;
    log.debug("Entering WebSecurity.prune().");
    if (buckets.size < MAX_BUCKETS) {
      log.debug("Leaving WebSecurity.prune().");
      return;
    }
    // A limiter that grew without bound would be a denial of service of its
    // own. WHICH ONES GO (#1590): the finished first, then those that counted
    // least, then those ending soonest. It was the oldest, and the table is
    // one replicated map, so a spray of fresh names at any node evicted the
    // bucket of the one name being guessed at every node; a sprayed name
    // counts one, and the name under attack counts many, so it stays.
    const cutoff = Math.floor(MAX_BUCKETS / 4);
    const now = Date.now();
    const rows: Array<{ key: string; count: number; until: number }> = [];
    for (const key of buckets.keys()) {
      const row = buckets.get(key);
      rows.push({ key: key, count: row ? Number(row.count) || 0 : 0,
                  until: row ? Number(row.until) || 0 : 0 });
    }
    rows.sort(function (a, b) {
      const aDone = a.until <= now ? 0 : 1;
      const bDone = b.until <= now ? 0 : 1;
      return aDone - bDone || a.count - b.count || a.until - b.until ||
        (a.key < b.key ? -1 : (a.key > b.key ? 1 : 0));
    });
    let dropped = 0;
    rows.forEach(function (row): void {
      if (dropped < cutoff || row.until <= now) {
        buckets.delete(row.key);
        dropped += 1;
      }
    });
    log.warn('websecurity: the rate-limit table reached ' + MAX_BUCKETS +
             ' entries and ' + dropped + ' (the finished, then the least ' +
             'counted) were dropped. That is ' +
             'a cap on memory rather than a decision about any one caller.');
    log.debug("Leaving WebSecurity.prune().");
  }

  // Count one attempt. Answers whether it is allowed, and says which bucket
  // refused so the message can be honest without naming the other one.
  //
  // -------------------------------------------------------------------------
  // `limit` IS AN OPTIONAL FOURTH ARGUMENT, AND IT EXISTS BECAUSE ONE NUMBER
  // CANNOT SERVE TWO RHYTHMS (2026-09-06).
  //
  // The two settings this reads are FIVE and TWENTY, and they are right for
  // what they were written for: a SIGN-IN, where five attempts a minute is
  // generous and a sixth is somebody guessing. **A machine-to-machine door is
  // the opposite shape** — `POST /xacml/pip` is called once per access
  // decision by a remote enforcement point, so a busy one makes several a
  // second and every one of them is legitimate.
  //
  // A door like that had two options before this argument existed: share the
  // sign-in numbers and be switched off for its only caller, or not be limited
  // at all. **The first is worse than the second**, because the caller
  // degrades silently — the PEP falls back to deciding on what the request
  // asserts and reports nothing wrong.
  //
  // So a caller may name its own ceiling, and the WINDOW stays shared: an
  // operator who widens `security.rateLimitWindowS` widens every bucket at
  // once, which is what that setting is for. **The default is unchanged** —
  // omit the argument and this behaves exactly as it did, which is what every
  // existing caller does.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // AND `limit` MAY NAME THE TWO BUCKETS SEPARATELY (2026-09-12).
  //
  // One number for both was right for `POST /xacml/pip`, whose caller is one
  // machine at one address. It was wrong for the portal's signing-key door,
  // which passed five: the IDENTITY bucket was the point (five key generations
  // a minute for one person), and the ADDRESS bucket then meant five for
  // everybody behind one NAT or proxy — an office sharing an allowance a
  // single person could spend. So `{ identity: n, address: m }` is accepted
  // beside a bare number, a member left out falls back to the shared setting
  // for that bucket, and a bare number means exactly what it always did.
  // -------------------------------------------------------------------------
  private namedLimit(limit: NamedLimit | undefined, kind: string): number {
    const { log } = this.deps;
    log.debug("Entering WebSecurity.namedLimit().");
    const raw = (limit && typeof limit === 'object') ? limit[kind] : limit;
    log.debug("Leaving WebSecurity.namedLimit().");
    return Number(raw) > 0 ? Math.floor(Number(raw)) : 0;
  }

  // -------------------------------------------------------------------------
  // A WAIT THAT GROWS WITH FAILURES (#1448, ASVS 5.0.0 6.3.1), NOT A LOCKOUT.
  //
  // It runs beside the fixed window: that one bounds a minute, and this one
  // goes on slowing a guesser across a quiet-free hour. It never disables the
  // account, because a hard lock is the denial of service 6.1.1 asks a
  // deployment to prevent: an attacker can only make the owner wait a few
  // seconds. It is one wait inside one request, not periodic work.
  // -------------------------------------------------------------------------
  private failureKey(identity: unknown): string {
    return 'sign-in|failures|' + String(identity || '').toLowerCase();
  }

  /**
   * How long the next password attempt for an identity waits.
   *
   * @param identity - the identity attempted
   * @returns milliseconds, 0 while nothing has failed recently
   */
  failureDelayMs(identity: unknown): number {
    const { log, buckets } = this.deps;
    log.debug("Entering WebSecurity.failureDelayMs().");
    const row = buckets.get(this.failureKey(identity));
    log.debug("Leaving WebSecurity.failureDelayMs().");
    if (!row || row.until <= Date.now() || row.count < 1) {
      return 0;
    }
    return WebSecurity.delayFor(row.count);
  }

  /**
   * The wait after a number of recent failures.
   *
   * @param count - the failures
   * @returns milliseconds
   */
  static delayFor(count: number): number {
    // A HOT PATH (every password attempt): no Entering/Leaving pair.
    return count < 1 ? 0 : Math.min(FAILURE_DELAY_CAP_MS,
      FAILURE_DELAY_BASE_MS * Math.pow(2, count - 1));
  }

  // THE FAILURES EVERY NODE COUNTED (#1590). This process's bucket is a
  // replicated row written read-add-write, so two nodes, or two workers,
  // refused at once both wrote the same count, and a later write could
  // carry an older one: the wait grew about once per round of concurrent
  // guesses. Where the windows are shared (postgres) each failure is also
  // one atomic increment there, and the wait is the longer of the two.
  // The shared window is a fixed quarter of an hour from the first failure
  // rather than one that every failure extends, so the bucket, which is,
  // keeps slowing a guesser that never pauses on this node.
  // Null when the shared store could not be asked (#1590 review): the wait
  // is then the cap, never this node's count alone.
  private sharedFailures(identity: unknown, count: boolean)
    : Promise<number | null> {
    const { log, clusterCounters } = this.deps;
    log.debug("Entering WebSecurity.sharedFailures().");
    if (!clusterCounters.sharesWindows()) {
      log.debug("Leaving WebSecurity.sharedFailures(). Not shared.");
      return Promise.resolve(0);
    }
    const args = { scope: SHARED_SCOPE, key: this.failureKey(identity),
                   realm: '', windowMs: FAILURE_QUIET_MS };
    const asked: Promise<any> = count ? clusterCounters.countInWindow(args)
      : clusterCounters.peekWindow(args);
    log.debug("Leaving WebSecurity.sharedFailures().");
    return asked.then(function (answer: any): number | null {
      if (!answer || !answer.ok) {
        // STS-CLUSTER-0023 is logged by the counters themselves.
        return null;
      }
      return answer.remainingMs > 0 ? Number(answer.count) || 0 : 0;
    });
  }

  /**
   * Waits out an identity's delay, where passwords are actually checked.
   *
   * @param identity - the identity attempted
   * @returns a promise settled when the attempt may go on
   */
  async waitAfterFailures(identity: unknown): Promise<void> {
    const { log, mode, errorCodes } = this.deps;
    log.debug("Entering WebSecurity.waitAfterFailures().");
    let wait = 0;
    if (mode.verifiesCredentials()) {
      const shared = await this.sharedFailures(identity, false);
      if (shared === null) {
        // FAIL CLOSED (#1590): a count every node keeps that cannot be
        // read is not this node's alone, so the attempt waits the longest
        // wait. It slows a sign-in while the store is out, and locks
        // nobody out.
        log.warn(errorCodes.tag('STS-HTTP-0038') + 'websecurity: the ' +
                 'shared count of refused passwords could not be read; ' +
                 'this attempt waits the longest wait, ' +
                 FAILURE_DELAY_CAP_MS + ' ms.');
        wait = FAILURE_DELAY_CAP_MS;
      } else {
        wait = Math.max(this.failureDelayMs(identity),
                        WebSecurity.delayFor(shared));
      }
    }
    if (wait > 0) {
      await new Promise(function (resolve) {
        setTimeout(resolve, wait);
      });
    }
    log.debug("Leaving WebSecurity.waitAfterFailures().");
  }

  // -------------------------------------------------------------------------
  // THE DOORS THAT TAKE A PASSWORD FROM A PROGRAM (#1448, ASVS 5.0.0 6.3.1):
  // WS-Trust, SCIM and SSF Basic, and Kerberos pre-authentication. Only a
  // FAILURE counts, so a correct credential is never what spends the budget.
  // A door with no request in hand (WS-Trust's parser, the KDC) takes the
  // address from the ambient source; with none, the identity alone is counted.
  //
  // ONE BUDGET ACROSS THE CLUSTER, FROM A SYNCHRONOUS DOOR (#1482, ASVS 5.0.0
  // 6.3.1). These doors cannot await a store, so a failure is written through
  // to the shared window and a refusal from it goes into this process's bucket
  // for the rest of the window. Each other node learns it from its own next
  // failure, so across N nodes the limit can be passed by at most N - 1.
  // -------------------------------------------------------------------------
  /**
   * Says whether a program's door is refusing this identity for now.
   *
   * @param what - the door
   * @param req - the request, or null where there is no address to read
   * @param identity - the identity attempted
   * @returns the refusal, or null
   */
  doorBlocked(what: string, req: any, identity: unknown): LimitAnswer | null {
    const { log, mode } = this.deps;
    log.debug("Entering WebSecurity.doorBlocked().");
    const from = mode.verifiesCredentials() ? this.doorRequest(req) : null;
    log.debug("Leaving WebSecurity.doorBlocked().");
    return mode.verifiesCredentials()
      ? this.blocked(what, from || NO_ADDRESS, identity,
                     from ? undefined : IDENTITY_ONLY)
      : null;
  }

  // The request a door is limited by: its own, the ambient one, or a request
  // shaped from the ambient address (the KDC's socket). Null where there is
  // none of them.
  private doorRequest(req: any): any {
    const { log } = this.deps;
    log.debug("Entering WebSecurity.doorRequest().");
    if (req) {
      log.debug("Leaving WebSecurity.doorRequest(). Its own.");
      return req;
    }
    // Lazily: the audit log's own limits stand on this module.
    const audit = require('./audit');
    const ambient = audit.currentRequest();
    if (ambient) {
      log.debug("Leaving WebSecurity.doorRequest(). The ambient request.");
      return ambient;
    }
    const address = String(audit.currentAddress() || '');
    log.debug("Leaving WebSecurity.doorRequest(). " +
              (address ? 'The ambient address.' : 'None.'));
    return address
      ? { headers: {}, socket: { remoteAddress: address } } : null;
  }

  // Writes a door's failure through to the shared window (see above).
  private shareDoorFailure(what: string, from: any, identity: unknown): void {
    const { log, buckets } = this.deps;
    const self = this;
    log.debug("Entering WebSecurity.shareDoorFailure().");
    if (!this.sharesLimits()) {
      log.debug("Leaving WebSecurity.shareDoorFailure(). Nothing shared.");
      return;
    }
    const limit = from ? undefined : IDENTITY_ONLY;
    this.failedShared(what, from || NO_ADDRESS, identity,
                      limit).then(function (refused: LimitAnswer | null) {
      if (refused && refused.kind && refused.limit) {
        buckets.set(what + (refused.kind === 'address'
          ? '|ip|' + self.addressOf(from || NO_ADDRESS)
          : '|id|' + String(identity || '').toLowerCase()),
        { count: refused.limit,
          until: Date.now() + (refused.retryAfterS || 1) * 1000 });
      }
    }, function (e: any) {
      log.debug("Caught in WebSecurity.shareDoorFailure(): " +
                ((e && e.message) || e));
      // This process's own count, above, still stands.
    });
    log.debug("Leaving WebSecurity.shareDoorFailure().");
  }

  /**
   * Counts a refused credential at a program's door.
   *
   * @param what - the door
   * @param req - the request, or null
   * @param identity - the identity attempted
   * @returns nothing
   */
  doorFailed(what: string, req: any, identity: unknown): void {
    const { log, mode } = this.deps;
    log.debug("Entering WebSecurity.doorFailed().");
    if (mode.verifiesCredentials()) {
      const from = this.doorRequest(req);
      this.attempt(what, from || NO_ADDRESS, identity,
                   from ? undefined : IDENTITY_ONLY);
      this.shareDoorFailure(what, from, identity);
    }
    log.debug("Leaving WebSecurity.doorFailed().");
  }

  /**
   * Forgets an identity's failures at a program's door, on a success.
   *
   * @param what - the door
   * @param req - the request, or null
   * @param identity - the identity that succeeded
   * @returns nothing
   */
  doorSucceeded(what: string, req: any, identity: unknown): void {
    const { log, mode } = this.deps;
    log.debug("Entering WebSecurity.doorSucceeded().");
    if (mode.verifiesCredentials()) {
      const from = this.doorRequest(req);
      this.succeeded(what, from || NO_ADDRESS, identity, { keepAddress: true });
      if (this.sharesLimits()) {
        this.succeededShared(what, from || NO_ADDRESS, identity,
                             { keepAddress: true }).catch(function (e: any) {
          log.debug("Caught in WebSecurity.doorSucceeded(): " +
                    ((e && e.message) || e));
          // The window ends on its own; a success is never refused for this.
        });
      }
    }
    log.debug("Leaving WebSecurity.doorSucceeded().");
  }

  /**
   * Records a refused password for an identity.
   *
   * @param identity - the identity attempted
   * @returns nothing
   */
  noteFailure(identity: unknown): Promise<void> {
    const { log, buckets } = this.deps;
    log.debug("Entering WebSecurity.noteFailure().");
    const key = this.failureKey(identity);
    const now = Date.now();
    const row = buckets.get(key);
    const count = row && row.until > now ? row.count + 1 : 1;
    buckets.set(key, { count: count, until: now + FAILURE_QUIET_MS });
    log.debug("Leaving WebSecurity.noteFailure().");
    // Counted in the shared window too (#1590); awaited by the sign-in, so
    // the next attempt anywhere reads it.
    return this.sharedFailures(identity, true).then(function (): void {
      return undefined;
    });
  }

  /**
   * Forgets an identity's failures, on a successful sign-in.
   *
   * @param identity - the identity that signed in
   * @returns nothing
   */
  forgetFailures(identity: unknown): Promise<void> {
    const { log, buckets, clusterCounters } = this.deps;
    log.debug("Entering WebSecurity.forgetFailures().");
    buckets.delete(this.failureKey(identity));
    if (!clusterCounters.sharesWindows()) {
      log.debug("Leaving WebSecurity.forgetFailures().");
      return Promise.resolve();
    }
    log.debug("Leaving WebSecurity.forgetFailures(). And the shared one.");
    return clusterCounters.clearWindow({ scope: SHARED_SCOPE,
      key: this.failureKey(identity), realm: '' })
      .then(function (): void {
        // A window that could not be cleared ends on its own; a success is
        // never refused for it (STS-CLUSTER-0023 is logged).
        return undefined;
      });
  }

  /**
   * Counts one attempt in this process's buckets and says whether it is
   * allowed.
   *
   * Two buckets are counted, by identity (when one is given) and by address,
   * in a fixed window of `security.rateLimitWindowS`. A refusal is logged and
   * names the bucket that refused.
   * @param what - the door being limited, part of each bucket's key
   * @param req - the express request, for the address
   * @param identity - optional; the identity attempted
   * @param limit - optional; a ceiling for both buckets, or
   *   `{ identity, address }`, overriding the settings
   * @returns `{ ok: true }`, or `{ ok: false, kind, limit, retryAfterS,
   *   detail }`
   */
  attempt(what: string, req: any, identity?: unknown,
          limit?: NamedLimit): LimitAnswer {
    const { log, buckets, errorCodes } = this.deps;
    log.debug('Entering WebSecurity.attempt(). what=' + what);
    const now = Date.now();
    const span = this.windowMs(limit);
    const checks: BucketCheck[] = [
      { kind: 'identity',
        key: what + '|id|' + String(identity || '').toLowerCase(),
        limit: this.namedLimit(limit, 'identity') || this.limitFor('identity'),
        on: !!identity },
      { kind: 'address', key: what + '|ip|' + this.addressOf(req),
        limit: this.namedLimit(limit, 'address') || this.limitFor('address'),
        on: !WebSecurity.identityOnly(limit) }
    ];
    this.prune(now);
    let refusal: Refusal | null = null;
    checks.forEach(function (check) {
      if (!check.on) {
        return;
      }
      const row = buckets.get(check.key);
      if (!row || row.until <= now) {
        buckets.set(check.key, { count: 1, until: now + span });
        return;
      }
      row.count += 1;
      // SET AGAIN, NOT ONLY EDITED IN PLACE (2026-09-14). `buckets` journals a
      // `set()` and a `delete()`, and an increment made on the row alone was
      // never written down — so in the request-worker pool only a bucket's
      // FIRST failure reached the other workers, each kept its own count, and
      // a caller spreading its guesses across three workers was never refused.
      // `sts_est_enrollment` met it in `dispatch` mode: three wrong passwords
      // in a row, 401, 401, 401 where the third must be 429. Written down, the
      // read barrier makes the next request see the count. Two concurrent
      // attempts can still both read the older count, so the limit is a limit
      // to within the concurrency of one caller, not an exact one.
      buckets.set(check.key, row);
      if (row.count > check.limit && !refusal) {
        refusal = { kind: check.kind, limit: check.limit,
                    retryAfterS: Math.ceil((row.until - now) / 1000) };
      }
    });
    if (refusal) {
      const found: Refusal = refusal;
      const terms = this.refusalTerms(limit, found.kind, false);
      const code = terms.code;
      log.warn(errorCodes.tag(code) + 'websecurity: too many "' + what + '" ' +
          'attempts (' +
               found.kind + ' bucket, limit ' + found.limit + ' per ' +
               Math.round(span / 1000) + 's). Refusing for another ' +
               found.retryAfterS + 's.');
      log.debug('Leaving WebSecurity.attempt(). Refused.');
      return errorCodes.mark({ ok: false, kind: found.kind,
               limit: found.limit,
               retryAfterS: found.retryAfterS,
               // error-code: none — the code is `refusalTerms()`'s, above.
               ...this.said(Sentence.say(terms.key,
                 { seconds: found.retryAfterS })) },
                             code);
    }
    log.debug('Leaving WebSecurity.attempt(). Allowed.');
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // blocked() — IS THIS CALLER OVER A LIMIT RIGHT NOW, WITHOUT COUNTING
  // ANYTHING (2026-09-12).
  //
  // `attempt()` counts and answers in one call, which is right for a sign-in
  // screen: every POST is somebody trying a password. It is wrong for a door
  // whose SUCCESSES are many and legitimate — an LDAP connection pool binds on
  // every connection it opens, fifty at once from one address, and counting
  // those would lock an application out of its own directory for being busy.
  //
  // So that door asks `blocked()` first, which reads the buckets and changes
  // nothing, counts only a FAILURE with `attempt()`, and clears on success
  // with `succeeded()`. The refusal a blocked caller gets is decided before
  // its password is looked at, so a right guess during a lockout is refused
  // exactly like a wrong one and teaches the guesser nothing. Same buckets,
  // same window, same limits and the same `limit` argument as `attempt()` —
  // one limiter with a read beside its write, not a second limiter.
  // -------------------------------------------------------------------------
  /**
   * Says whether a caller is at a limit right now, without counting anything.
   *
   * For a door whose successes are many: it asks this first, counts only a
   * failure with attempt(), and clears on success with succeeded().
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity attempted
   * @param limit - optional; the ceiling, as for attempt()
   * @returns the refusal, or null when not blocked
   */
  blocked(what: string, req: any, identity?: unknown,
          limit?: NamedLimit): LimitAnswer | null {
    const { log, buckets, errorCodes } = this.deps;
    log.debug('Entering WebSecurity.blocked(). what=' + what);
    const now = Date.now();
    const checks: BucketCheck[] = [
      { kind: 'identity',
        key: what + '|id|' + String(identity || '').toLowerCase(),
        limit: this.namedLimit(limit, 'identity') || this.limitFor('identity'),
        on: !!identity },
      { kind: 'address', key: what + '|ip|' + this.addressOf(req),
        limit: this.namedLimit(limit, 'address') || this.limitFor('address'),
        on: true }
    ];
    let refusal: Refusal | null = null;
    checks.forEach(function (check) {
      if (!check.on || refusal) {
        return;
      }
      const row = buckets.get(check.key);
      // AT the limit is blocked, where `attempt()` refuses only PAST it: that
      // call counts the attempt it is deciding about, and this one does not —
      // so `limit` failures have been spent and the next try is the one over.
      if (row && row.until > now && row.count >= check.limit) {
        refusal = { kind: check.kind, limit: check.limit,
                    retryAfterS: Math.ceil((row.until - now) / 1000) };
      }
    });
    if (!refusal) {
      log.debug('Leaving WebSecurity.blocked(). Not blocked.');
      return null;
    }
    const found: Refusal = refusal;
    const terms = this.refusalTerms(limit, found.kind, true);
    log.debug('Leaving WebSecurity.blocked(). Blocked by the ' + found.kind +
              ' bucket.');
    // error-code: none — the code is `refusalTerms()`'s.
    return errorCodes.mark({ ok: false, kind: found.kind, limit: found.limit,
             retryAfterS: found.retryAfterS,
             ...this.said(Sentence.say(terms.key,
               { seconds: found.retryAfterS })) }, terms.code);
  }

  // Forget the counters for one identity — what a SUCCESSFUL sign-in does, so
  // that somebody who mistyped a password four times is not still near the
  // limit once they get it right.
  //
  // `options.keepAddress` LEAVES THE ADDRESS BUCKET ALONE (2026-09-12), and a
  // door whose successes are cheap to come by needs it. On an LDAP bind,
  // anybody holding ONE working password could otherwise clear their
  // address's failure count between guesses at every other DN by binding as
  // themselves once — the address limit would never be reached by the one
  // caller it exists for.
  /**
   * Forgets the counters for one identity and, unless `keepAddress` is set,
   * for the request's address, after a successful attempt.
   *
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity that succeeded
   * @param options - optional; `keepAddress` leaves the address bucket alone
   */
  succeeded(what: string, req: any, identity?: unknown,
            options?: { keepAddress?: boolean } | null): void {
    const { log, buckets } = this.deps;
    log.debug("Entering WebSecurity.succeeded().");
    // ONLY A BUCKET THAT EXISTS IS DELETED (2026-10-22, #820): a delete is
    // journalled whether or not anything was there, so every successful
    // client authentication on a refresh wrote a row, which every process
    // then applied, for a bucket that almost never exists. A bucket another
    // process wrote that has not reached this one yet is not cleared here;
    // that errs strict, and the next success after it arrives clears it.
    const clear = function (key: string): void {
      if (buckets.has(key)) {
        buckets.delete(key);
      }
    };
    if (identity) {
      clear(what + '|id|' + String(identity).toLowerCase());
    }
    if (!(options && options.keepAddress)) {
      clear(what + '|ip|' + this.addressOf(req));
    }
    log.debug("Leaving WebSecurity.succeeded().");
  }

  // -------------------------------------------------------------------------
  // ONE BUDGET FOR EVERY NODE: `attemptShared()`, `blockedShared()` AND
  // `succeededShared()` (2026-09-14, #46 section 2).
  //
  // The three functions above are right for one process and wrong for several,
  // in two ways that multiply. Each node refused only on ITS OWN count, so a
  // guesser spreading attempts over N nodes had N budgets; and the buckets are
  // a replicated Map whose rows are whole values, so two nodes counting one
  // bucket at once each read 3 and each wrote 4 — last writer wins on a counter
  // — and even the counts that did replicate were short. `sts_est_enrollment`
  // had already met the one-container half of it (see the comment in
  // `attempt()`), and the fix there, writing the row down on every count, made
  // the count visible and left it racy.
  //
  // So when the store is shared these count in `cluster/cluster_counters.js`'s
  // windows: one conditional upsert per bucket, under the row lock, returning
  // the count THIS attempt made. The decision is taken on that number, which is
  // the same number whichever node asked, and a burst of concurrent guesses
  // across nodes is refused at exactly the limit — every one of them landed in
  // the one row.
  //
  // **SAME BUCKETS, SAME WINDOW, SAME LIMITS, SAME REFUSALS**, and the same
  // codes (`STS-HTTP-0017` / `-0018`): the key is the string the synchronous
  // functions use, digested, and the realm is '' for the reason the header of
  // this section gives. A caller changes one name and an `await`.
  //
  // **WITH NO SHARED STORE THEY ARE THE SYNCHRONOUS FUNCTIONS**, resolved —
  // memory and ldif stores, development mode, `npm test` — so nothing that does
  // not share a store changes by a byte.
  //
  // **A STORE THAT CANNOT BE ASKED FALLS BACK TO THIS PROCESS'S BUCKETS**,
  // logged `STS-CLUSTER-0023`, and that is a deliberate difference from a
  // claim, which refuses. A claim that cannot be proven spent must not be
  // accepted, because the harm is a credential used twice. A limiter that
  // cannot reach the shared count still has a count — its own, which is what
  // every node had before this — and refusing every sign-in for as long as the
  // database is unreachable would turn a database blip into a sign-in outage
  // nobody caused. For that window the budget is per node again, and the log
  // says so.
  //
  // **`blockedShared()` + a counted failure was still not atomic**, exactly as
  // `blocked()` + `attempt()` is not on one node: concurrent attempts all read
  // the count before any failure is added — measured with forty concurrent
  // wrong client secrets against a limit of 5 on two nodes: 19 to 34 answered
  // `invalid_client`. **SINCE 2026-09-14 THE ANSWER IS DECIDED ON THE ATOMIC
  // COUNT** — `failedShared()` and `succeededShared({ unlessBlocked })` below —
  // and the check before verification stays as the cheap refusal it was.
  //
  // **WHY NOT COUNT BEFORE CHECKING — THE RESERVATION `attemptShared()` IS —
  // AT THESE DOORS.** Counting every attempt at admission bounds guesses
  // exactly, and it also counts every SUCCESS that is still in flight: a
  // confidential client making six concurrent token requests from one host
  // (the secret bucket is client and address), or an LDAP connection pool
  // binding fifty connections as one DN, would be refused for being busy —
  // the reason `blocked()` exists at all. So these doors verify first and
  // decide the ANSWER after, atomically:
  //
  //   * a failure increments; an increment that took the bucket PAST the limit
  //     is answered with the lockout, not with "wrong" — so at most `limit`
  //     failures per window are ever answered as failures, across every node
  //     and every concurrent request;
  //   * a success is answered only while the bucket is under the limit (a
  //     read, so concurrent successes cost nothing); at the limit it gets the
  //     same lockout, so a right guess racing a burst that spent the budget
  //     teaches nothing. What is left is the right guess that lands before the
  //     burst's failures have counted — the race a lockout decided before
  //     verification had too, bounded by the same `limit`.
  //
  // A door whose successes are rare and sequential (a sign-in screen, a
  // one-time code) keeps `attemptShared()`, which is the stricter property.
  // -------------------------------------------------------------------------
  private bucketChecks(what: string, req: any, identity: unknown,
                       limit: NamedLimit | undefined): BucketCheck[] {
    const { log } = this.deps;
    log.debug("Entering WebSecurity.bucketChecks().");
    log.debug("Leaving WebSecurity.bucketChecks().");
    return [
      { kind: 'identity',
        key: what + '|id|' + String(identity || '').toLowerCase(),
        limit: this.namedLimit(limit, 'identity') || this.limitFor('identity'),
        on: !!identity },
      { kind: 'address', key: what + '|ip|' + this.addressOf(req),
        limit: this.namedLimit(limit, 'address') || this.limitFor('address'),
        on: !WebSecurity.identityOnly(limit) }
    ].filter(function (check) {
      return check.on;
    });
  }

  // Whether a limit asks for no address bucket at all (`identityOnly`).
  // A HOT PATH, asked on every rate-limited request: no Entering/Leaving
  // pair, which would drown the log for a read of the caller's own object.
  private static identityOnly(limit: NamedLimit | undefined): boolean {
    return !!(limit && typeof limit === 'object' && limit.identityOnly);
  }

  // `detailLead` is `failed` for the failed-attempts bucket and anything
  // else for the attempts one: a choice of catalog sentence (#2006).
  private sharedRefusal(refusal: Refusal, detailLead: string,
                        limit?: NamedLimit): LimitAnswer {
    const { log, errorCodes } = this.deps;
    log.debug("Entering WebSecurity.sharedRefusal().");
    const terms = this.refusalTerms(limit, refusal.kind,
                                    detailLead === 'failed');
    log.debug("Leaving WebSecurity.sharedRefusal().");
    // error-code: none — the code is `refusalTerms()`'s.
    return errorCodes.mark({ ok: false, kind: refusal.kind,
             limit: refusal.limit, retryAfterS: refusal.retryAfterS,
             shared: true,
             ...this.said(Sentence.say(terms.key,
               { seconds: refusal.retryAfterS })) }, terms.code);
  }

  // A REFUSAL'S `detail` IS ITS ENGLISH, as it always was (#2006): every
  // door that rate-limits — the token endpoint, LDAP, the portal — hands it
  // to an answer of its own, some to a protocol's error text, so it stays a
  // string, and the sentence the sign-in screen draws in the page's language
  // rides beside it as `said` (the issuance gate's `asText()`, the same
  // rule).
  /**
   * A refusal's `detail` and `said` members.
   *
   * @param sentence - the refusal's sentence
   * @returns `{ detail, said }`
   */
  private said(sentence: Sentence): { detail: string; said: Sentence } {
    const { log } = this.deps;
    log.debug('Entering WebSecurity.said().');
    log.debug('Leaving WebSecurity.said().');
    return { detail: String(sentence), said: sentence };
  }

  private secondsLeft(remainingMs: unknown): number {
    const { log } = this.deps;
    log.debug("Entering WebSecurity.secondsLeft().");
    log.debug("Leaving WebSecurity.secondsLeft().");
    return Math.max(1, Math.ceil((Number(remainingMs) || 0) / 1000));
  }

  /**
   * `attempt()`, answered now, and the same attempt counted in the window
   * every node shares (#2935, rcbj 2026-12-18), for a door that cannot
   * wait: `presentedAccessToken()` is synchronous and has some eighty
   * callers. The answer is this process's bucket, as before. The shared
   * count runs beside it, and when it comes back past the limit it RAISES
   * this process's bucket to the cluster's count, until the later of the
   * two windows' ends, so the next attempt here is refused.
   *
   * **THE BOUND, PER PROCESS AND NOT PER NODE**: each request worker has
   * its own gap until the replicated bucket reaches it, so K is the number
   * of processes. Against a guesser one attempt at a time it is about the
   * limit N plus K. Against a burst it is N plus K times min(N, the
   * attempts each process answers before its first count past the limit
   * comes back): a burst sent to every process at once can still get K
   * times N, which is where it was before. Exactness would need an await
   * at every call site.
   *
   * **WHAT IT ASKS OF THE STORE IS BOUNDED**, because the shared count goes
   * through the few connections every other cluster-wide limit uses, and an
   * unauthenticated flood of cheap attempts must not starve them:
   *
   *   * an attempt this process already refuses is not counted there (the
   *     bucket is past the limit, raised or not);
   *   * at most ONE count per bucket is in flight; the attempts made
   *     meanwhile are counted here, and at most one further count is sent
   *     for all of them when it returns under the limit (so a burst is
   *     under-counted there, never over-counted);
   *   * at most `SHARED_COUNTS_IN_FLIGHT` buckets are in flight at once;
   *     past it an attempt is counted here only.
   *
   * With no shared store it is `attempt()`; a store that cannot be asked
   * leaves the local count, logged `STS-CLUSTER-0023` as `attemptShared()`
   * logs it.
   *
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity attempted
   * @param limit - optional; the ceiling, as for attempt()
   * @returns the answer, as attempt() gives it
   */
  attemptAndShare(what: string, req: any, identity?: unknown,
                  limit?: NamedLimit): LimitAnswer {
    const { log, clusterCounters } = this.deps;
    log.debug('Entering WebSecurity.attemptAndShare(). what=' + what);
    const answer = this.attempt(what, req, identity, limit);
    if (!clusterCounters.sharesWindows()) {
      log.debug('Leaving WebSecurity.attemptAndShare(). No shared store.');
      return answer;
    }
    if (answer && answer.ok === false) {
      log.debug('Leaving WebSecurity.attemptAndShare(). Refused here; not ' +
                'counted in the store.');
      return answer;
    }
    const span = this.windowMs(limit);
    this.bucketChecks(what, req, identity, limit).forEach((check) => {
      this.shareCount(what, check, span);
    });
    log.debug('Leaving WebSecurity.attemptAndShare(). Counted here.');
    return answer;
  }

  /**
   * One bucket's shared count for `attemptAndShare()`: sent when none is in
   * flight for it and there is room, otherwise noted as owed.
   *
   * @param what - the door, for the log
   * @param check - the bucket
   * @param span - the window, in ms
   */
  private shareCount(what: string, check: BucketCheck, span: number): void {
    const { log, clusterCounters, errorCodes, buckets } = this.deps;
    log.debug('Entering WebSecurity.shareCount().');
    const held = sharedInFlight.get(check.key);
    if (held) {
      held.owed = true;
      log.debug('Leaving WebSecurity.shareCount(). One in flight.');
      return;
    }
    if (sharedInFlight.size >= SHARED_COUNTS_IN_FLIGHT) {
      sharedCountsSkipped += 1;
      log.debug('Leaving WebSecurity.shareCount(). Too many in flight.');
      return;
    }
    const slot = { owed: false };
    sharedInFlight.set(check.key, slot);
    clusterCounters.countInWindow({ scope: SHARED_SCOPE, key: check.key,
                                    realm: '', windowMs: span })
      .then((counted: any) => {
        sharedInFlight.delete(check.key);
        if (!counted || !counted.ok) {
          log.warn(errorCodes.tag('STS-CLUSTER-0023') + 'websecurity: the ' +
                   '"' + what + '" attempt could not be counted in the ' +
                   'shared store; it is counted in this process\'s ' +
                   'buckets, so for now the budget is per node.');
          return;
        }
        if (Number(counted.count) > check.limit) {
          // RAISED, NEVER LOWERED, AND NEVER SHORTENED: a local count or
          // window already larger stays.
          const now = Date.now();
          const row = buckets.get(check.key);
          const live = !!row && row.until > now;
          const count = live ? Number(row.count) || 0 : 0;
          const until = now + Math.max(1000, Number(counted.remainingMs) || 0);
          if (Number(counted.count) > count) {
            buckets.set(check.key, {
              count: Number(counted.count),
              until: live ? Math.max(row.until, until) : until });
          }
          return;
        }
        if (slot.owed) {
          this.shareCount(what, check, span);
        }
      }, (e: any) => {
        sharedInFlight.delete(check.key);
        log.warn(errorCodes.tag('STS-CLUSTER-0023') + 'websecurity: the "' +
                 what + '" attempt could not be counted in the shared ' +
                 'store (' + ((e && e.message) || e) + '); the budget is ' +
                 'per node for now.');
      });
    log.debug('Leaving WebSecurity.shareCount(). Sent.');
  }

  /**
   * FOR TESTS: how many shared counts `attemptAndShare()` has in flight,
   * and how many it skipped for want of room (#2935).
   *
   * @returns `{ inFlight, skipped }`
   */
  sharedCountsHeld(): { inFlight: number; skipped: number } {
    const { log } = this.deps;
    log.debug('Entering WebSecurity.sharedCountsHeld().');
    log.debug('Leaving WebSecurity.sharedCountsHeld().');
    return { inFlight: sharedInFlight.size, skipped: sharedCountsSkipped };
  }

  /**
   * Counts one attempt in the window every node shares, as attempt() does in
   * one process.
   *
   * With no shared store it is attempt(), resolved. A store that cannot be
   * asked falls back to this process's buckets, logged STS-CLUSTER-0023.
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity attempted
   * @param limit - optional; the ceiling, as for attempt()
   * @returns a promise of the answer, as attempt() gives it
   */
  attemptShared(what: string, req: any, identity?: unknown,
                limit?: NamedLimit): Promise<LimitAnswer> {
    const { log, clusterCounters, errorCodes } = this.deps;
    const self = this;
    log.debug('Entering WebSecurity.attemptShared(). what=' + what);
    if (!clusterCounters.sharesWindows()) {
      log.debug('Leaving WebSecurity.attemptShared(). No shared store: ' +
                'attempt().');
      return Promise.resolve(this.attempt(what, req, identity, limit));
    }
    const checks = this.bucketChecks(what, req, identity, limit);
    const span = this.windowMs(limit);
    log.debug('Leaving WebSecurity.attemptShared(). Counting in the store.');
    return Promise.all(checks.map(function (check) {
      return clusterCounters.countInWindow({ scope: SHARED_SCOPE,
                                             key: check.key, realm: '',
                                             windowMs: span });
    })).then(function (answers: any[]) {
      if (answers.some(function (answer) { return !answer.ok; })) {
        log.warn(errorCodes.tag('STS-CLUSTER-0023') + 'websecurity: the "' +
                 what + '" attempt could not be counted in the shared ' +
                 'store; it is counted in this process\'s buckets, so for ' +
                 'now the budget is per node.');
        return self.attempt(what, req, identity, limit);
      }
      let refusal: Refusal | null = null;
      checks.forEach(function (check, i) {
        if (!refusal && answers[i].count > check.limit) {
          refusal = { kind: check.kind, limit: check.limit,
                      retryAfterS: self.secondsLeft(answers[i].remainingMs) };
        }
      });
      if (!refusal) {
        return { ok: true, shared: true };
      }
      const found: Refusal = refusal;
      log.warn(errorCodes.tag(self.refusalTerms(limit, found.kind,
                                                false).code) +
               'websecurity: too many "' + what + '" attempts across the ' +
               'cluster (' + found.kind + ' bucket, limit ' + found.limit +
               ' per ' + Math.round(span / 1000) + 's). Refusing for ' +
               'another ' + found.retryAfterS + 's.');
      return self.sharedRefusal(found, 'any', limit);
    });
  }

  /**
   * Says whether a caller is at a limit in the shared window, counting
   * nothing, as blocked() does in one process.
   *
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity attempted
   * @param limit - optional; the ceiling, as for attempt()
   * @returns a promise of the refusal, or of null when not blocked
   */
  blockedShared(what: string, req: any, identity?: unknown,
                limit?: NamedLimit): Promise<LimitAnswer | null> {
    const { log } = this.deps;
    log.debug('Entering WebSecurity.blockedShared(). what=' + what);
    log.debug('Leaving WebSecurity.blockedShared().');
    return this.peekShared(what, req, identity, limit).then(
      function (peeked) {
        return peeked.answer;
      });
  }

  // `blockedShared()`'s read, with the counts it read: `counts` maps each
  // bucket key to its failures, or is null where the shared store was not
  // read (no shared store, or it could not be reached).
  private peekShared(what: string, req: any, identity?: unknown,
                     limit?: NamedLimit):
      Promise<{ answer: LimitAnswer | null;
                counts: Map<string, number> | null }> {
    const { log, clusterCounters, errorCodes } = this.deps;
    const self = this;
    log.debug('Entering WebSecurity.peekShared(). what=' + what);
    if (!clusterCounters.sharesWindows()) {
      log.debug('Leaving WebSecurity.peekShared(). No shared store: ' +
                'blocked().');
      return Promise.resolve({ answer: this.blocked(what, req, identity,
                                                    limit),
                               counts: null });
    }
    const checks = this.bucketChecks(what, req, identity, limit);
    log.debug('Leaving WebSecurity.peekShared(). Reading the store.');
    return Promise.all(checks.map(function (check) {
      return clusterCounters.peekWindow({ scope: SHARED_SCOPE, key: check.key,
                                          realm: '' });
    })).then(function (answers: any[]) {
      if (answers.some(function (answer) { return !answer.ok; })) {
        log.warn(errorCodes.tag('STS-CLUSTER-0023') + 'websecurity: the "' +
                 what + '" buckets could not be read from the shared store; ' +
                 'this process\'s own buckets decide, so for now the budget ' +
                 'is per node.');
        return { answer: self.blocked(what, req, identity, limit),
                 counts: null };
      }
      let refusal: Refusal | null = null;
      const counts = new Map<string, number>();
      // AT the limit, for `blocked()`'s reason: this counts nothing.
      checks.forEach(function (check, i) {
        counts.set(check.key, Number(answers[i].count) || 0);
        if (!refusal && answers[i].count >= check.limit) {
          refusal = { kind: check.kind, limit: check.limit,
                      retryAfterS: self.secondsLeft(answers[i].remainingMs) };
        }
      });
      return { answer: refusal
        ? self.sharedRefusal(refusal, 'failed', limit) : null,
               counts: counts };
    });
  }

  // -------------------------------------------------------------------------
  // failedShared() — COUNT A FAILURE AND SAY WHETHER IT IS STILL ANSWERABLE AS
  // ONE (2026-09-14). Resolves to null while the increment this failure made
  // is within the limit, and to the lockout refusal once it is past it. The
  // count is `attemptShared()`'s — the one atomic increment — so the decision
  // is the same whichever node, however many at once. See the block above.
  // -------------------------------------------------------------------------
  /**
   * Counts a failure in the shared window and says whether it may still be
   * answered as a failure.
   *
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity attempted
   * @param limit - optional; the ceiling, as for attempt()
   * @returns a promise of null within the limit, or of the lockout refusal
   *   once the count is past it
   */
  failedShared(what: string, req: any, identity?: unknown,
               limit?: NamedLimit): Promise<LimitAnswer | null> {
    const { log } = this.deps;
    log.debug('Entering WebSecurity.failedShared(). what=' + what);
    log.debug('Leaving WebSecurity.failedShared().');
    return this.attemptShared(what, req, identity,
                              limit).then(function (counted) {
      return counted && counted.ok === false ? counted : null;
    });
  }

  // -------------------------------------------------------------------------
  // A SIGNED-IN SUBJECT'S OWN BUDGET (#2167, ASVS 5.0.0 2.4.2).
  //
  // The doors above limit GUESSES: a person not yet signed in, an identity
  // somebody is trying. Once a token has proved who is calling, the only
  // bound on what it does was the per-address ceiling
  // (`common/request_budget.ts`, 6000 a minute in product) — which one
  // person behind their own address, or a script holding their token, could
  // spend entirely on writes to their account or on report runs. So the
  // account API's writes and the report API's expensive acts each count in
  // a bucket of their own keyed by the TOKEN'S SUBJECT, never by address: a
  // household or an office behind one NAT shares nothing, and a token moved
  // to another address brings its count with it.
  //
  // It is `attemptShared()` with the identity bucket named and the address
  // bucket out of reach (`IDENTITY_ONLY`'s rule), in a window of the
  // caller's own setting rather than `security.rateLimitWindowS`, and
  // refused with the caller's own code and sentence: an operator searching
  // for a person locked out of a sign-in must not find somebody who merely
  // saved their profile three hundred times. Every act COUNTS, success or
  // not, because what is bounded is work done, not guesses. Across N nodes
  // with no shared store each node counts its own, so the budget can be
  // passed by N - 1 times over; with one it is the cluster's.
  //
  // AND A BURST BOUND BESIDE IT (ASVS 5.0.0 2.4.2, "realistic human
  // timing"). A budget counted in one fixed window of minutes can be spent
  // in one burst — three hundred writes in the window's first two seconds —
  // and nothing above bounds that. So a caller may name a SECOND, short
  // window (`burst`: a few acts in a few seconds), counted the same way in a
  // bucket of its own (`<what>-burst`); an act is refused when EITHER count
  // is past its ceiling. Two fixed windows rather than a token bucket,
  // deliberately: the shared store's one primitive is an atomic count in a
  // fixed window (`clusterCounters.countInWindow()`), constant cost and
  // shared across processes, where a refill would be a read-modify-write of
  // a stored level that every node races on. The price is the fixed
  // window's edge — at most twice the burst ceiling across one boundary —
  // which is still a bound measured in seconds rather than in minutes. The
  // burst is asked only while the window budget is on (0 there turns the
  // whole budget off, as it always did), and it refuses with the same code
  // and sentence: what was exceeded is the same budget, read closer. Both
  // buckets count every act, as the window always has — a REFUSED act too,
  // so a client that keeps retrying through a burst refusal spends its long
  // budget as well. That is intended: what is bounded is attempted work.
  //
  // Two details from the review (ASVS 2.4.2's follow-up). The burst window
  // is CAPPED at the long one: a "burst" longer than its window would make
  // the long window the shorter bound, and a setting is no place to have to
  // know that. And no address bucket is counted (`identityOnly`): both
  // were set out of reach, so counting them was a store round trip each that
  // could never refuse anything.
  // -------------------------------------------------------------------------
  /**
   * Counts one act of a signed-in subject in its own bucket.
   *
   * @param what - the bucket's name, part of its key
   * @param req - the express request
   * @param subject - who the token names (realm and `sub`), the key
   * @param perWindow - the most acts per window; 0 or less counts nothing
   * @param windowS - the window, in seconds
   * @param code - the error code a refusal carries
   * @param burst - optional; `{ most, windowS }`, the most acts in a short
   *   window beside the long one (ASVS 5.0.0 2.4.2); a `most` of 0 or less
   *   asks none, and a `windowS` longer than `windowS` is capped at it
   * @returns a promise of `{ ok: true }`, or of the refusal with
   *   `retryAfterS`, `detail` and `said`
   */
  subjectActShared(what: string, req: any, subject: string,
                   perWindow: number, windowS: number,
                   code: string,
                   burst?: { most: number; windowS: number } | null):
      Promise<LimitAnswer> {
    const { log } = this.deps;
    log.debug('Entering WebSecurity.subjectActShared(). what=' + what);
    const most = Math.floor(Number(perWindow) || 0);
    if (!subject || most <= 0) {
      log.debug('Leaving WebSecurity.subjectActShared(). Not limited.');
      return Promise.resolve({ ok: true });
    }
    const counted = this.attemptShared(what, req, subject,
      this.subjectLimit(most, windowS, code));
    const quickMost = burst ? Math.floor(Number(burst.most) || 0) : 0;
    if (!burst || quickMost <= 0) {
      log.debug('Leaving WebSecurity.subjectActShared(). Counting.');
      return counted;
    }
    const longS = WebSecurity.windowSeconds(windowS);
    const quickS = Math.min(WebSecurity.windowSeconds(burst.windowS), longS);
    const quick = this.attemptShared(what + '-burst', req, subject,
      this.subjectLimit(quickMost, quickS, code));
    log.debug('Leaving WebSecurity.subjectActShared(). Counting, with a ' +
              'burst bound of ' + quickMost + '.');
    return Promise.all([counted, quick]).then(function (answers) {
      const refused = answers.filter(function (answer) {
        return answer && answer.ok === false;
      });
      if (refused.length === 0) {
        return { ok: true };
      }
      // The later of two refusals: a person refused by both is not told to
      // come back when only the shorter window has passed.
      return refused.reduce(function (a, b) {
        return (Number(b.retryAfterS) || 0) > (Number(a.retryAfterS) || 0)
          ? b : a;
      });
    });
  }

  // The named limit a subject's bucket is counted under: the identity
  // bucket at `most`, no address bucket counted at all (`identityOnly`;
  // `address` stays out of reach as well, for a reader of the limit), and
  // the caller's window, code and sentence.
  private subjectLimit(most: number, windowS: unknown,
                       code: string): NamedLimit {
    const { log } = this.deps;
    log.debug('Entering WebSecurity.subjectLimit().');
    log.debug('Leaving WebSecurity.subjectLimit().');
    return {
      identity: most,
      address: Number.MAX_SAFE_INTEGER,
      identityOnly: true,
      windowS: WebSecurity.windowSeconds(windowS),
      code: code,
      sentence: 'refusals.limits.tooManyActs'
    };
  }

  // A window setting as whole seconds, at least one. Pure arithmetic on a
  // number the caller holds, asked twice per counted act: no
  // Entering/Leaving pair, a hot path whose lines would drown the log.
  private static windowSeconds(windowS: unknown): number {
    return Math.max(1, Math.floor(Number(windowS) || 0));
  }

  // Whether the shared functions above count in a store every process shares
  // — for a caller that must stay synchronous where nothing is shared (the
  // LDAP bind, whose operation is run synchronously by its in-process
  // callers).
  /**
   * Says whether the shared methods count in a store every process shares.
   *
   * @returns true when the windows are shared
   */
  sharesLimits(): boolean {
    const { log, clusterCounters } = this.deps;
    log.debug("Entering WebSecurity.sharesLimits().");
    log.debug("Leaving WebSecurity.sharesLimits().");
    return clusterCounters.sharesWindows();
  }

  // Resolves when the store has forgotten the buckets (or could not be asked,
  // which is logged). This process's own buckets are cleared first and always,
  // so a count made while the store was unreachable is forgotten too.
  //
  // `options.unlessBlocked` (2026-09-14): a verified credential is answered
  // only while the bucket is under the limit — see the block above
  // `failedShared()`. Resolves to the lockout refusal, clearing nothing, when
  // it is at the limit; null otherwise.
  /**
   * Forgets the counters after a success, in this process and in the shared
   * store.
   *
   * With `unlessBlocked` a success is answered only while the bucket is under
   * the limit: at the limit it resolves to the lockout refusal and clears
   * nothing.
   * @param what - the door being limited
   * @param req - the express request, for the address
   * @param identity - optional; the identity that succeeded
   * @param options - optional `keepAddress`, `unlessBlocked` and `limit`
   * @returns a promise of the refusal when locked out, otherwise of null or
   *   nothing
   */
  succeededShared(what: string, req: any, identity?: unknown,
                  options?: { keepAddress?: boolean; unlessBlocked?: boolean;
                              limit?: NamedLimit;
                              counted?: Map<string, number> | null } | null):
      Promise<LimitAnswer | null | void> {
    const { log, clusterCounters } = this.deps;
    const self = this;
    log.debug("Entering WebSecurity.succeededShared().");
    if (options && options.unlessBlocked) {
      log.debug("Leaving WebSecurity.succeededShared(). Asking first.");
      return this.peekShared(what, req, identity,
                             options.limit).then(function (peeked) {
        if (peeked.answer) {
          return peeked.answer;
        }
        return self.succeededShared(what, req, identity,
                                    { keepAddress: !!options.keepAddress,
                                      counted: peeked.counts })
          .then(function () {
            return null;
          });
      });
    }
    this.succeeded(what, req, identity, options);
    if (!clusterCounters.sharesWindows()) {
      log.debug("Leaving WebSecurity.succeededShared(). No shared store.");
      return Promise.resolve();
    }
    const keys: string[] = [];
    if (identity) {
      keys.push(what + '|id|' + String(identity).toLowerCase());
    }
    if (!(options && options.keepAddress)) {
      keys.push(what + '|ip|' + this.addressOf(req));
    }
    // A BUCKET JUST READ EMPTY IS NOT CLEARED (2026-10-21, #820): clearing a
    // window with no failures in it changes nothing and cost a round trip to
    // the store per bucket on every client authentication — two per token
    // request. One that was not read, or read with failures, is cleared as
    // before; a failure counted since the read is left counted, which is the
    // same answer a success that arrived a moment earlier would have given.
    const counted = options && options.counted;
    const clearing = counted ? keys.filter(function (key) {
      return !counted.has(key) || (counted.get(key) || 0) > 0;
    }) : keys;
    log.debug("Leaving WebSecurity.succeededShared(). Clearing " +
              clearing.length + " window(s).");
    return Promise.all(clearing.map(function (key) {
      return clusterCounters.clearWindow({ scope: SHARED_SCOPE, key: key,
                                           realm: '' });
    })).then(function () {
      return undefined;
    });
  }

  // For the console and the tests.
  /**
   * Describes the CSRF control and the limiter's settings and state, for the
   * console and the tests.
   *
   * @returns `{ csrf, rateLimit }`
   */
  report(): Record<string, any> {
    const { log, buckets, clusterCounters } = this.deps;
    log.debug("Entering WebSecurity.report().");
    log.debug("Leaving WebSecurity.report().");
    return {
      csrf: { field: CSRF_FIELD,
              how: 'HMAC-SHA256 of the session id under a per-process key, ' +
                   'compared in constant time. Derived rather than stored, ' +
                   'so a token cannot outlive its session and there is no ' +
                   'second map to sweep.' },
      rateLimit: {
        windowS: Math.round(this.windowMs() / 1000),
        perIdentity: this.limitFor('identity'),
        perAddress: this.limitFor('address'),
        bucketsHeld: buckets.size,
        cap: MAX_BUCKETS,
        // Whether the count is the cluster's (`sts_cluster_windows`) rather
        // than `bucketsHeld` above, which is then only what a fallback counted
        // here.
        sharedAcrossNodes: clusterCounters.sharesWindows()
      }
    };
  }

  // Tests only — see the same note on keystore.reset().
  /**
   * Empties this process's rate-limit buckets. For the tests only.
   */
  reset(): void {
    const { log, buckets } = this.deps;
    log.debug("Entering WebSecurity.reset().");
    buckets.clear();
    sharedInFlight.clear();
    log.debug("Leaving WebSecurity.reset().");
  }
}

// DECLARED AT REQUIRE TIME, for `cluster/cluster.js`'s reason. The shared
// functions above are the fix; every door that counts — the sign-in screen,
// the password grant, the second-factor steps, the portal's links and forms,
// client secrets, the enrollment throttles, GNAP's user code, the PIP and the
// LDAP bind — calls them.
capabilities.provide('security.rate-limits');

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<WebSecurity>(
  'common/websecurity',
  () => new WebSecurity(WebSecurity.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * CSRF tokens and rate limiting for every browser-facing form and every door
 * that takes a guessable secret.
 *
 * The functions forward to the WebSecurity instance the composition root
 * installs.
 * @namespace
 */
export = {
  WebSecurity: WebSecurity,
  /** Installs the instance the composition root built. */
  installInstance: (instance: WebSecurity): void => slot.install(instance),
  /** Says where the installed instance came from. */
  instanceOrigin: (): string => slot.origin(),
  CSRF_FIELD: WebSecurity.CSRF_FIELD,
  tokenFor: slot.forward('tokenFor'),
  field: slot.forward('field'),
  checkCsrf: slot.forward('checkCsrf'),
  attempt: slot.forward('attempt'),
  failureDelayMs: slot.forward('failureDelayMs'),
  waitAfterFailures: slot.forward('waitAfterFailures'),
  noteFailure: slot.forward('noteFailure'),
  doorBlocked: slot.forward('doorBlocked'),
  doorFailed: slot.forward('doorFailed'),
  doorSucceeded: slot.forward('doorSucceeded'),
  forgetFailures: slot.forward('forgetFailures'),
  blocked: slot.forward('blocked'),
  succeeded: slot.forward('succeeded'),
  attemptShared: slot.forward('attemptShared'),
  attemptAndShare: slot.forward('attemptAndShare'),
  sharedCountsHeld: slot.forward('sharedCountsHeld'),
  blockedShared: slot.forward('blockedShared'),
  succeededShared: slot.forward('succeededShared'),
  failedShared: slot.forward('failedShared'),
  subjectActShared: slot.forward('subjectActShared'),
  sharesLimits: slot.forward('sharesLimits'),
  addressOf: slot.forward('addressOf'),
  report: slot.forward('report'),
  reset: slot.forward('reset')
};
