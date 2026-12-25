// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: signing_rotation.ts
//
// ===========================================================================
// SIGNING KEY ROTATION, ON THE SCHEDULER (2026-09-22, #42 P3; #48's emergency
// form in P4).
//
// The key GENERATIONS are `common/helpers.js`'s (KEY GENERATIONS): a unit —
// (realm, use case, algorithm) — has a CURRENT key, a NEXT one published
// before it signs anything, and RETIRED ones verifying through their grace.
// This module decides WHEN a unit moves on, and does nothing to a key itself:
// every change goes through `helpers.ensureNextGenerations()`,
// `rotateKeySet()` and `retireExpiredGenerations()`, so there is still
// one place keys are made and one door (`keystore.proposeKeySet()`) by which
// a realm's set changes while in use. A rotation is ONE generation (#2781):
// every step of it is made on one copy of the set and offered once.
//
// THREE JOBS, ALL PER REALM, ALL CLUSTER JOBS (run once, on the leader):
//
//   `signing.rotate`   every hour. A unit with no next key is given one; a
//                      unit whose next key has been PUBLISHED FOR A WHOLE
//                      INTERVAL is promoted. So a key's working life is one
//                      interval and the key after it was in every published
//                      document for the whole of that — which is the overlap
//                      a relying party that refreshes its JWKS, or its SAML
//                      metadata, less often than daily depends on. Hourly
//                      because the decision is per unit and cheap, and a
//                      schedule at the interval itself would make the first
//                      rotation of a fresh install land at an arbitrary slot
//                      boundary rather than one interval after its keys were
//                      published.
//   `signing.retire`   every hour. Drops each retired key past its grace and
//                      supersedes its certificate on its Issuing CA's CRL.
//   `signing.rotate-now`  manual only, in EVERY mode: the rotation an
//                      administrator asks for (`/admin/keys`,
//                      `POST /admin-api/keys/rotate`).
//
// **THE SCHEDULE IS OFF IN DEVELOPMENT MODE** (`mode.rotatesSigningKeys()`):
// its keys are made anew at every start. `signing.rotate-now` is not, because
// a rotation by hand is how a person exercises one there.
//
// **A REVOKED LIVE SIGNING CERTIFICATE QUEUES `signing.rotate-now` (#1392).**
// Revoking the certificate of a unit's CURRENT key is an ordinary promotion:
// the published next key signs at once, the revoked certificate stays
// published until the tokens it signed have expired, and a new next key is
// minted. The retirement is recorded as `revoked`. Sessions are not ended,
// and the administrator's CRL reason is left as they set it. Revoking the
// NEXT certificate replaces that next key — it has signed nothing, so it
// leaves publication at once — and the current signer does not change. A
// pinned certificate is not rotated. The next key of every unit a set holds
// is minted when the set is made, in every mode (`helpers.js`); the hourly
// schedule stays off in development.
//
// THE GRACE is `signing.retiredKeyGraceDays` or the longest lifetime of
// anything the key could have signed, whichever is longer — the tokens and
// assertions of every family, and for the VERIFIABLE CREDENTIAL signer (D3)
// every credential lifetime as well, so a credential issued the minute before
// a rotation still verifies until it expires. That signer rotates on
// `signing.credentialRotationIntervalDays` when it is a unit of its own
// (`oid4vci.credentialSigningAlgorithm` naming an algorithm tokens are not
// signed with) and on the token interval when it shares one — the shorter of
// the two is kept, never the longer, and the grace is what protects the
// credentials.
//
// AFTER EACH ROTATION a Shared Signals event of this service's own vocabulary
// is transmitted (D4, `ssf.signingKeyRotated()`), and one audit row is
// written per act.
//
// A LIBRARY THAT REGISTERS JOBS AND NO ROUTE, built by
// `common/protocol_stack.ts` after `ssf/ssf` (23b-ii). Its console controls
// are `/admin/keys`'s and its API is `/admin-api/keys/rotate`, both of which
// queue a run of `signing.rotate-now` rather than rotating in the request.
// ===========================================================================

import helpers = require('./helpers');
import config = require('./config');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');
import HttpStatus = require('./http_status');

type Json = any;

/**
 * The hourly scheduled rotation job's id.
 */
const ROTATE_JOB = 'signing.rotate';
/**
 * The id of the manual rotation job the console and the API queue.
 */
const ROTATE_NOW_JOB = 'signing.rotate-now';
/**
 * The hourly job's id that drops retired keys past their grace.
 */
const RETIRE_JOB = 'signing.retire';
// THE THREE JOBS ABOVE NEVER RUN AT ONCE IN ONE REALM (#1392). Each
// replaces the realm's key generation, and a cluster job's body runs on a
// request worker of the leading node: a revocation's rotate-now and the
// hourly rotate, in two workers, would each write generation N+1 of the
// set. The scheduler's per-realm hold (#1757) is shared by the group, so
// one waits for the other on this node and on every other.
const SIGNING_KEYS_GROUP = 'signing-keys.realm';
const SECRET_EXPIRY_JOB = 'oauth2.client-secret-expiry';
import CommonProperties = require('./properties');
const CHECK_EVERY_MS = CommonProperties.CHECK_EVERY_MS;
const DAY_MS = 86400000;
const HOUR_MS = 3600000;
// The clock skew every verifier here allows, added to the grace so that a
// token minted in the last second of a key's life still verifies at its `exp`
// on a clock running slightly behind.
const SKEW_MS = CommonProperties.SKEW_MS;

// Every lifetime a signed thing can have, and the unit of the setting.
const TOKEN_LIFETIMES: [string, number][] = [
  ['oauth2.accessTokenTtlS', 1000], ['oauth2.idTokenTtlS', 1000],
  ['oauth2.refreshTokenTtlS', 1000], ['gnap.accessTokenLifetimeS', 1000],
  ['saml2.assertionLifetimeMin', 60000], ['saml11.assertionLifetimeMin', 60000],
  ['wsfed.assertionLifetimeMin', 60000], ['wstrust.maxTokenLifetimeMin', 60000],
  ['oauth2.softwareStatementLifetimeS', 1000]
];
const CREDENTIAL_LIFETIMES: [string, number][] = [
  ['oid4vci.credentialLifetimeS', 1000],
  ['oid4vci.domainLinkageLifetimeS', 1000],
  ['oid4vci.statusListLifetimeS', 1000]
];

interface SigningRotationDeps {
  log: typeof helpers.log;
  helpers: typeof helpers;
  config: typeof config;
  realms: typeof realms;
  errorCodes: typeof errorCodes;
  // Lazily, each: the scheduler requires `helpers`, the mode module is a
  // leaf, and the audit log, the PKI and Shared Signals load later than this
  // module is built only in a test.
  scheduler: () => Json;
  mode: () => Json;
  audit: () => Json;
  pki: () => Json;
  revocation: () => Json;
  ssf: () => Json;
  applications: () => Json;
  authn: () => Json;
  // The signing-key history (#42's follow-up). Lazy like the rest, and
  // OBSERVED rather than told: it derives its rows from the key set, so
  // every path that changes a key is covered by a call at the end of it.
  history: () => Json;
  // The issued-token register (`admin_stats.js`): a revoked signer's
  // withdrawal finds the tokens it signed there, and their sessions
  // (#1392, rcbj's D4). Lazy, as the rest.
  tokens: () => Json;
  // The job that ends what could not be read (`authorization_revocation.ts`).
  leftovers: () => Json;
  now: () => number;
}

/**
 * Decides when a realm's signing-key units move on, and runs the rotation
 * and retirement jobs on the scheduler.
 *
 * It changes no key itself: every change goes through `helpers`' generation
 * functions. The schedule is off in development mode; a rotation asked for
 * by hand runs in every mode.
 */
class SigningRotation {
  // The pinned keys warned about today (#263), `scope|kid` to the day number,
  // so the hourly `signing.retire` says it once a day. As many entries as
  // there are pinned keys near their end.
  private readonly pinWarned = new Map<string, number>();
  /**
   * The module's `ROTATE_JOB`.
   */
  static readonly ROTATE_JOB = ROTATE_JOB;
  /**
   * The module's `ROTATE_NOW_JOB`.
   */
  static readonly ROTATE_NOW_JOB = ROTATE_NOW_JOB;
  /**
   * The module's `RETIRE_JOB`.
   */
  static readonly RETIRE_JOB = RETIRE_JOB;

  /**
   * Builds the instance over its dependencies.
   *
   * @param deps - the modules it uses, most of them reached lazily, and a clock
   */
  constructor(private readonly deps: SigningRotationDeps) {
    deps.log.debug("Entering SigningRotation.constructor().");
    deps.log.debug("Leaving SigningRotation.constructor().");
  }

  /**
   * Returns the dependencies the composition root builds the instance with.
   *
   * @returns the real modules and `Date.now`
   */
  static defaultDeps(): SigningRotationDeps {
    helpers.log.debug("Entering SigningRotation.defaultDeps().");
    helpers.log.debug("Leaving SigningRotation.defaultDeps().");
    return {
      log: helpers.log,
      helpers: helpers,
      config: config,
      realms: realms,
      errorCodes: errorCodes,
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      mode: function (): Json {
        return require('./mode');
      },
      audit: function (): Json {
        return require('./audit');
      },
      pki: function (): Json {
        return require('./pki');
      },
      revocation: function (): Json {
        return require('./pki_revocation');
      },
      ssf: function (): Json {
        return require('../ssf/ssf');
      },
      applications: function (): Json {
        return require('./applications');
      },
      authn: function (): Json {
        return require('../authn/authn');
      },
      history: function (): Json {
        return require('./signing_history');
      },
      leftovers: function (): Json {
        return require('../oauth-oidc/authorization_revocation');
      },
      tokens: function (): Json {
        return require('./admin_stats');
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  // The longest of a list of lifetime settings, in milliseconds.
  private longest(rows: [string, number][]): number {
    const { log, config, applications } = this.deps;
    log.debug("Entering SigningRotation.longest().");
    let most = 0;
    rows.forEach(function (row: [string, number]): void {
      let v = 0;
      try {
        // The largest a client's own entry sets it to, where the setting is
        // per-application — a key signs every client's tokens.
        v = Number(applications().largestSetting(row[0], config)) * row[1];
      } catch (e) {
        // A setting this build does not have is no lifetime at all.
        log.debug("Caught in SigningRotation.longest(): " +
                  ((e && e.message) || e));
        v = 0;
      }
      if (v > most) {
        most = v;
      }
    });
    log.debug("Leaving SigningRotation.longest(). " + most + "ms.");
    return most;
  }

  // The unit an algorithm signs with in this realm, or ''.
  /**
   * Returns the signing unit a JWS algorithm signs with in this realm; any RSA
   * algorithm signs with `jose:RS256`.
   *
   * @param alg - a JWS algorithm
   * @param keys - optional key set; the ambient realm's by default
   * @returns the unit, or '' when none signs it
   */
  unitForAlg(alg: string, keys?: Json): string {
    const { log, helpers } = this.deps;
    log.debug("Entering SigningRotation.unitForAlg(). " + alg);
    if (/^(RS|PS)\d+$/.test(alg)) {
      log.debug("Leaving SigningRotation.unitForAlg(). RSA.");
      return 'jose:RS256';
    }
    const set = keys || helpers.stsKeysFor();
    const units = helpers.signingUnitsOf(set);
    const byAlg = units.filter(function (u: Json): boolean {
      return u.kind === 'pq' && u.alg === alg;
    })[0];
    if (byAlg) {
      log.debug("Leaving SigningRotation.unitForAlg(). " + byAlg.unit);
      return byAlg.unit;
    }
    let kid = '';
    try {
      kid = String((helpers.signingKeyFor(alg) || {}).kid || '');
    } catch (e) {
      log.debug("Caught in SigningRotation.unitForAlg(): " +
                ((e && e.message) || e));
      kid = '';
    }
    // A PINNED key (#263) is no unit of the set; the unit is its slot's.
    if (kid.indexOf('sts-pinned-') === 0) {
      log.debug("Leaving SigningRotation.unitForAlg(). A pinned key.");
      return 'jose:' + helpers.joseSlotForAlg(alg);
    }
    const byKid = units.filter(function (u: Json): boolean {
      return !!kid && u.kid === kid;
    })[0];
    log.debug("Leaving SigningRotation.unitForAlg(). " +
              (byKid ? byKid.unit : 'none'));
    return byKid ? byKid.unit : '';
  }

  // The unit `oid4vci.credentialSigningAlgorithm` signs with, or ''.
  /**
   * Returns the unit `oid4vci.credentialSigningAlgorithm` signs with.
   *
   * @param keys - optional key set; the ambient realm's by default
   * @returns the unit, or ''
   */
  credentialUnit(keys?: Json): string {
    const { log, config } = this.deps;
    log.debug("Entering SigningRotation.credentialUnit().");
    const unit = this.unitForAlg(String(config.value(
      'oid4vci.credentialSigningAlgorithm') || 'RS256'), keys);
    log.debug("Leaving SigningRotation.credentialUnit(). " + unit);
    return unit;
  }

  // Does a TOKEN setting sign with this unit? The RSA unit always does (every
  // token family's default); another does when one of the service-wide
  // algorithm settings names it. A client's own registered algorithm is not
  // asked — a token signed that way on a unit rotating on the credential
  // interval still verifies through the same grace.
  private sharedWithTokens(unit: string, keys?: Json): boolean {
    const { log, config } = this.deps;
    log.debug("Entering SigningRotation.sharedWithTokens(). " + unit);
    if (unit === 'jose:RS256') {
      log.debug("Leaving SigningRotation.sharedWithTokens(). The RSA signer.");
      return true;
    }
    const self = this;
    const shared = ['oauth2.signedMetadataAlgorithm', 'ssf.signingAlgorithm',
                    'wstrust.jwtAlgorithm'].some(function (key: string) {
      return self.unitForAlg(String(config.value(key) || 'RS256'), keys) ===
             unit;
    });
    log.debug("Leaving SigningRotation.sharedWithTokens(). " + shared);
    return shared;
  }

  // How long a unit's key works before its next one is promoted.
  /**
   * Returns how long a unit's key works before its next key is promoted.
   *
   * A credential-only signer uses `signing.credentialRotationIntervalDays`; a
   * unit tokens also sign with keeps the shorter of the two intervals.
   * @param unit - the signing unit
   * @param keys - optional key set
   * @returns the interval in milliseconds (0 means off)
   */
  intervalMs(unit: string, keys?: Json): number {
    const { log, config } = this.deps;
    log.debug("Entering SigningRotation.intervalMs(). " + unit);
    const tokens = Number(config.value('signing.rotationIntervalDays')) *
                   DAY_MS;
    // The BBS key signs ldp_vc credentials and nothing else (#49 P5): the
    // credential interval, never shared with a token signer. So does the
    // CREDENTIALS signer group's every unit (#68), which signs credentials,
    // status lists and nothing a token uses — that is what a group is.
    if (unit === 'bbs:BBS' || this.isCredentialGroupUnit(unit)) {
      const bbsEvery = Number(config.value(
        'signing.credentialRotationIntervalDays')) * DAY_MS;
      log.debug("Leaving SigningRotation.intervalMs(). " + bbsEvery +
                "ms (the BBS credential signer).");
      return bbsEvery;
    }
    if (unit !== this.credentialUnit(keys)) {
      log.debug("Leaving SigningRotation.intervalMs(). " + tokens + "ms.");
      return tokens;
    }
    const credentials = Number(config.value(
      'signing.credentialRotationIntervalDays')) * DAY_MS;
    // A unit tokens also sign with keeps the TOKEN interval — the shorter,
    // never the longer (0 meaning off, in either).
    const answer = this.sharedWithTokens(unit, keys)
      ? (tokens > 0 && credentials > 0 ? Math.min(tokens, credentials)
                                       : tokens)
      : credentials;
    log.debug("Leaving SigningRotation.intervalMs(). " + answer +
              "ms (the credential signer).");
    return answer;
  }

  // Is this one of the credentials signer group's units (#68)? `jose:` then
  // the group's slot prefix — `common/signer_groups.js` names the group.
  private isCredentialGroupUnit(unit: string): boolean {
    const { log } = this.deps;
    log.debug("Entering SigningRotation.isCredentialGroupUnit(). " + unit);
    log.debug("Leaving SigningRotation.isCredentialGroupUnit().");
    return String(unit || '').indexOf('jose:credentials/') === 0;
  }

  // How long a key goes on verifying after it is retired.
  /**
   * Returns how long a retired key goes on verifying: the setting, or the
   * longest lifetime of anything it could have signed (credentials included for
   * a credential signer) plus clock skew, whichever is longer.
   *
   * @param unit - the signing unit
   * @param keys - optional key set
   * @returns the grace in milliseconds
   */
  graceMs(unit: string, keys?: Json): number {
    const { log, config } = this.deps;
    log.debug("Entering SigningRotation.graceMs(). " + unit);
    const setting = Number(config.value('signing.retiredKeyGraceDays')) *
                    DAY_MS;
    let derived = this.longest(TOKEN_LIFETIMES);
    if (unit === this.credentialUnit(keys) || unit === 'bbs:BBS' ||
        this.isCredentialGroupUnit(unit)) {
      // Plus an hour: an issued credential's `exp` is rounded UP to the hour
      // (`oid4vc/vc_issuer.ts` unlinkableTimes(), #187), so it may outlive
      // its lifetime by as much.
      derived = Math.max(derived, this.longest(CREDENTIAL_LIFETIMES) +
                                  3600000);
    }
    const answer = Math.max(setting, derived + SKEW_MS);
    log.debug("Leaving SigningRotation.graceMs(). " + answer + "ms.");
    return answer;
  }

  // How long a retired refresh-token key set goes on OPENING tokens (D7): the
  // longest refresh token any client is issued, or the setting if longer.
  //
  // AND THE LONGEST GNAP ACCESS TOKEN (#2212). The set's secret is also what
  // GNAP's macaroon root keys and its `dir` jwt-encrypted key are derived
  // from (`gnap/gnap_tokens.ts`, `realmDerivedAll()`), and those verify
  // under a retired set until it is dropped. So the set is kept until the
  // last GNAP token minted under it has expired too — a client's own
  // `gnapAccessTokenLifetimeS` included, through `longest()` — which no
  // grant lifetime can extend, since a token is cut short at its grant.
  /**
   * Returns how long a retired refresh-token key set goes on opening tokens:
   * the longest refresh-token or GNAP access-token lifetime plus skew, or the
   * setting if longer.
   *
   * @returns the grace in milliseconds
   */
  refreshGraceMs(): number {
    const { log, config } = this.deps;
    log.debug("Entering SigningRotation.refreshGraceMs().");
    const setting = Number(config.value('signing.retiredKeyGraceDays')) *
                    DAY_MS;
    const answer = Math.max(setting,
      this.longest([['oauth2.refreshTokenTtlS', 1000],
                    ['gnap.accessTokenLifetimeS', 1000]]) + SKEW_MS);
    log.debug("Leaving SigningRotation.refreshGraceMs(). " + answer + "ms.");
    return answer;
  }

  // THE HARD LIMIT ON A REVOKED SIGNER'S GRACE (#1392, rcbj's D4). A key
  // whose certificate an administrator revoked for any reason but
  // keyCompromise verifies on, so the tokens of active sessions keep
  // working and are replaced as they are refreshed or signed in again; but
  // never for longer than this, whatever its unit's normal grace. When it
  // passes the key is withdrawn and the sessions still holding its tokens
  // are ended (`retireDue()`, `withdrawSigner()`).
  /**
   * Returns the longest a revoked signing key goes on verifying:
   * `signing.revokedKeyGraceLimitHours`.
   *
   * @returns the limit in milliseconds
   */
  revokedGraceLimitMs(): number {
    const { log, config } = this.deps;
    log.debug("Entering SigningRotation.revokedGraceLimitMs().");
    const hours = Number(config.value('signing.revokedKeyGraceLimitHours'));
    const answer = Math.max(0, Number.isFinite(hours) ? hours : 0) *
                   HOUR_MS;
    log.debug("Leaving SigningRotation.revokedGraceLimitMs(). " + answer +
              "ms.");
    return answer;
  }

  // A unit whose keys sign verifiable credentials and no token: out of the
  // revoked signer's withdrawal (rcbj's D4 leaves credentials alone for
  // now), so a credential it signed verifies through the unit's whole
  // grace.
  signsCredentials(unit: string, keys?: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering SigningRotation.signsCredentials(). " + unit);
    // A unit tokens also sign with is a TOKEN signer here: the key is
    // withdrawn, and a credential it signed stops verifying with it.
    const answer = unit === 'bbs:BBS' || this.isCredentialGroupUnit(unit) ||
                   (unit === this.credentialUnit(keys) &&
                    !this.sharedWithTokens(unit, keys));
    log.debug("Leaving SigningRotation.signsCredentials(). " + answer);
    return answer;
  }

  // Is the refresh-token key set due? Once it has been in use for a whole
  // token interval: from its last rotation, or — never rotated — from when
  // this realm's first next key was published, which is when rotation began.
  private refreshDue(keys: Json, now: number): boolean {
    const { log, helpers, config } = this.deps;
    log.debug("Entering SigningRotation.refreshDue().");
    const every = Number(config.value('signing.rotationIntervalDays')) *
                  DAY_MS;
    const g = keys.generations || {};
    let since = Number((g.rotated || {})['refresh:enc']) || 0;
    if (!since) {
      since = helpers.standbyOf(keys).reduce(function (min: number,
                                                       one: Json): number {
        const at = Number(one.createdAt) || 0;
        return at && (!min || at < min) ? at : min;
      }, 0);
    }
    const due = every > 0 && since > 0 && now - since >= every;
    log.debug("Leaving SigningRotation.refreshDue(). " + due);
    return due;
  }

  // Why rotation is off for a realm right now, or ''.
  /**
   * Says why scheduled rotation is off for the ambient realm.
   *
   * @returns the reason, or '' when rotation is on
   */
  offReason(): string {
    const { log, config, mode } = this.deps;
    log.debug("Entering SigningRotation.offReason().");
    if (!mode().rotatesSigningKeys()) {
      log.debug("Leaving SigningRotation.offReason(). Development.");
      return 'development mode, whose keys are made anew at every start';
    }
    if (!(Number(config.value('signing.rotationIntervalDays')) > 0)) {
      log.debug("Leaving SigningRotation.offReason(). Interval 0.");
      return 'signing.rotationIntervalDays is 0';
    }
    log.debug("Leaving SigningRotation.offReason(). On.");
    return '';
  }

  // ---------------------------------------------------------------------------
  // THE SCHEDULED ROTATION of one realm: a next key for every unit lacking
  // one, and every unit whose next key has been published for a whole
  // interval promoted. Resolves `{ minted, rotated, generation }`.
  // ---------------------------------------------------------------------------
  // THE HISTORY (#42's follow-up, 2026-09-22). Every path that changes a key
  // ends here, and what is written is DERIVED from the key set rather than
  // from the act — see `common/signing_history.ts`'s header for why, and why
  // a caller that forgot would lose only the promptness of the record.
  //
  // It never throws and its answer is not read: a rotation that has already
  // happened must not be reported as failed because a record of it could not
  // be written, and the module logs STS-KEYS-0067 where it could not.
  // ---------------------------------------------------------------------------
  private noteHistory(realmId: string, reason: string): void {
    const { log, history } = this.deps;
    log.debug("Entering SigningRotation.noteHistory(). realm=" + realmId);
    try {
      history().observe(realmId, { reason: reason });
    } catch (e) {
      // No history module in this process, or a store that refused: the keys
      // are what they are either way.
      log.debug("Caught in SigningRotation.noteHistory(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving SigningRotation.noteHistory().");
  }

  // ---------------------------------------------------------------------------
  /**
   * Runs the scheduled rotation of one realm: a next key for every unit
   * lacking one, and every unit whose next key has been published for a whole
   * interval promoted. A pinned unit is not promoted, and a generated next
   * key it was minted with is dropped: the pin is the signer.
   *
   * @param realmId - the realm id
   * @param ctx - optional scheduler context: `nowMs`, `stillOwner`, `trigger`
   * @returns a promise of `{ minted, rotated, generation }`, with `abandoned`
   *   when the node stopped owning the job midway
   */
  async rotateDue(realmId: string, ctx?: Json): Promise<Json> {
    const { log, helpers } = this.deps;
    log.debug("Entering SigningRotation.rotateDue(). realm=" + realmId);
    // A REALM THAT HAS NOT MADE ITS KEYS YET HAS NOTHING TO ROTATE, and
    // `.of()` would make them here, on the thread (`keySetIfMade()`).
    const keys = helpers.keySetIfMade(realmId);
    if (!keys) {
      log.debug("Leaving SigningRotation.rotateDue(). No key set yet.");
      return { minted: [], rotated: [], generation: null };
    }
    const now = ctx && ctx.nowMs ? ctx.nowMs() : this.deps.now();
    const lacking: string[] = [];
    const due: string[] = [];
    const self = this;
    // A UNIT AN OPERATOR PINNED (#263) is exempt while the pin signs or is
    // about to. Its generated next key is dropped rather than promoted:
    // the pin is the signer, and a promotion would announce a rotation of
    // a key the realm is not signing with (#1392).
    const pinned = this.pinnedUnits(String(keys.realm || realmId));
    const pinnedNext: string[] = [];
    helpers.signingUnitsOf(keys).forEach(function (u: Json): void {
      if (pinned.indexOf(u.unit) >= 0) {
        const hasNext = helpers.standbyOf(keys, u.unit)
          .some(function (one: Json): boolean {
            return one.role === 'next';
          });
        if (hasNext) {
          pinnedNext.push(String(u.unit));
        }
        return;
      }
      const next = helpers.standbyOf(keys, u.unit)
        .filter(function (one: Json): boolean {
          return one.role === 'next';
        })[0];
      const every = self.intervalMs(u.unit, keys);
      if (!next) {
        lacking.push(u.unit);
      } else if (every > 0 && now - Number(next.createdAt) >= every) {
        due.push(u.unit);
      }
    });
    if (pinnedNext.length) {
      // Behind any mint already in flight. A next key written after this
      // list was read is still removed (#1392).
      await helpers.dropNextGenerations(realmId, { units: pinnedNext });
    }
    // A next key whose certificate was revoked, and whose replacement never
    // ran, is replaced here and not promoted in this run: the fresh key has
    // not been published for an interval (#1392).
    const published = helpers.signingUnitsOf(keys)
      .map(function (u: Json): string {
        return String(u.unit);
      }).filter(function (unit: string): boolean {
        return pinned.indexOf(unit) < 0 && lacking.indexOf(unit) < 0;
      });
    const revokedNext = this.revokedNextUnits(realmId, keys, published);
    if (revokedNext.length) {
      await this.replaceRevokedNext(realmId, {
        units: revokedNext, reason: 'next certificate revoked',
        trigger: (ctx && ctx.trigger) || 'schedule' });
      for (let i = due.length - 1; i >= 0; i--) {
        if (revokedNext.indexOf(due[i]) >= 0) {
          due.splice(i, 1);
        }
      }
    }
    let minted: Json = { minted: [] };
    if (lacking.length) {
      minted = await helpers.ensureNextGenerations(realmId,
                                                   { units: lacking });
    }
    if (ctx && ctx.stillOwner && !ctx.stillOwner()) {
      log.debug("Leaving SigningRotation.rotateDue(). No longer the owner.");
      return { minted: minted.minted, rotated: [], abandoned: true };
    }
    if (this.refreshDue(helpers.stsKeysFor.of(realmId), now)) {
      due.push('refresh:enc');
    }
    if (!due.length) {
      // The next keys minted above are new generations even though nothing
      // rotated, so they are recorded here rather than only at a promotion.
      this.noteHistory(realmId, 'a next key minted');
      log.debug("Leaving SigningRotation.rotateDue(). Nothing due.");
      return { minted: minted.minted, rotated: [],
               generation: minted.generation };
    }
    const done = await this.rotate(realmId, { units: due,
      reason: 'scheduled', trigger: (ctx && ctx.trigger) || 'schedule' });
    log.debug("Leaving SigningRotation.rotateDue().");
    return { minted: minted.minted, rotated: done.rotated,
             generation: done.generation };
  }

  // ---------------------------------------------------------------------------
  // ROTATE NOW — the named units (or every unit), each by its OWN grace, then
  // the audit row and the Shared Signals event. What P4's controls queue.
  // ---------------------------------------------------------------------------
  /**
   * Rotates the named units (or every unit and the refresh-token keys) now,
   * each retired key keeping its own grace, then writes the audit row and sends
   * the Shared Signals event.
   *
   * Every step — the refresh-token keys, each grace group's promotions, a
   * revoked next key's replacement — is made on one copy of the set and
   * offered once (#2781), so a refusal leaves the set as it was.
   *
   * An emergency rotation drops the retired keys at once, revokes the units'
   * certificates for keyCompromise and ends every session in the realm; the
   * revocations and the ended sessions stand when the key set is refused.
   * @param realmId - the realm id
   * @param options - optional `{ units, emergency, reason, retireReason,
   *   trigger, requestedBy }`
   * @returns a promise of `{ rotated, generation, revoked, sessionsEnded }`
   */
  async rotate(realmId: string, options?: Json): Promise<Json> {
    const { log, helpers, audit, errorCodes } = this.deps;
    const o = options || {};
    log.debug("Entering SigningRotation.rotate(). realm=" + realmId);
    // The id the mint queue and the cache use, as the promotion does.
    const keys = helpers.stsKeysFor.of(helpers.realmKeyId(realmId));
    const wanted = helpers.signingUnitsOf(keys).filter(function (u: Json) {
      return !o.units || !o.units.length || o.units.indexOf(u.unit) >= 0 ||
             o.units.indexOf(u.useCase) >= 0;
    });
    // AN EMERGENCY (#48): every key of every unit named is presumed
    // compromised. Its certificates are revoked FIRST, as keyCompromise —
    // a certificate already revoked keeps its first reason, and the
    // promotion's own certification would otherwise supersede them — then
    // the units rotate with no grace, and every session of the realm ends.
    // THE KEYS THIS ROTATION MOVES ON FROM, read when it is asked (#2781):
    // the caller's (`rotateForRevokedKey()` names one), or every wanted
    // unit's current key and the refresh-token set in use. Two rotations
    // asked of the same keys at once — a manual run beside the scheduled
    // one, or two nodes — move each key once: the one that is second finds
    // them moved and rotates nothing it has not already seen move.
    const fromKids: Json = Object.assign({}, o.fromKids || {});
    if (!o.fromKids) {
      wanted.forEach(function (u: Json): void {
        fromKids[u.unit] = u.kid;
      });
    }
    const withRefresh = !o.units || !o.units.length ||
      o.units.indexOf('refresh:enc') >= 0 || o.units.indexOf('refresh') >= 0;
    const refreshFrom = withRefresh
      ? String(helpers.refreshTokenKeysFor(keys).secretKid || '') : '';
    let compromised: Json[] = [];
    let replaceNext: string[] = [];
    if (o.emergency) {
      // BEFORE the keys go. An emergency drops a unit's retired keys and its
      // `next` outright (#48), so a history written only afterwards would
      // have no row for them at all — the one window `observe()`'s
      // derive-from-the-set rule cannot close by itself.
      this.noteHistory(realmId, 'an emergency rotation');
      compromised = this.revokeCompromised(realmId, keys, wanted);
    } else {
      // A NEXT KEY WHOSE CERTIFICATE IS REVOKED IS NEVER PROMOTED (#1392).
      // It is dropped, and a fresh key is promoted in its place, IN THE SAME
      // GENERATION (#2781): the unit asked to rotate still moves off its
      // current key, and a refusal leaves the revoked next key where it was
      // for the next run to replace. Named BY KID, so a second rotation
      // that saw the same ones replaces nothing the first has already
      // replaced.
      const revokedNext = this.revokedNextUnits(realmId, keys,
        wanted.map(function (u: Json): string {
          return String(u.unit);
        }));
      revokedNext.forEach(function (unit: string): void {
        helpers.standbyOf(keys, unit).forEach(function (one: Json): void {
          if (one.role === 'next') {
            replaceNext.push(String(one.kid));
          }
        });
      });
    }
    // One promotion per distinct grace, so each unit keeps its own; almost
    // always one group, two when the credential signer is a unit of its own.
    const byGrace: Json = {};
    const self = this;
    // A REVOKED SIGNER'S GRACE IS CAPPED (#1392, rcbj's D4): 0 for
    // keyCompromise, the hard limit otherwise. `graceCapMs` is only ever
    // set by `rotateForRevokedKey()`.
    const cap = typeof o.graceCapMs === 'number' && o.graceCapMs >= 0
      ? o.graceCapMs : -1;
    wanted.forEach(function (u: Json): void {
      const normal = o.emergency ? 0 : self.graceMs(u.unit, keys);
      const g = String(cap >= 0 ? Math.min(normal, cap) : normal);
      (byGrace[g] = byGrace[g] || []).push(u.unit);
    });
    const groups = Object.keys(byGrace).map(function (g: string): Json {
      return { units: byGrace[g], graceMs: Number(g),
               retireReason: o.emergency ? ''
                 : String(o.retireReason || '') };
    });
    // ONE GENERATION (#2781). The refresh-token keys (D7), when named — or
    // with every unit — and every grace group's promotions are made on one
    // copy of the set and offered ONCE (`helpers.rotateKeySet()`), so a
    // refusal at any step leaves the realm with the set it had, on this
    // node and every other. It is still not a unit of work (#1590 P7, the
    // review of #2766): nothing a unit could put back is written, and
    // nothing needs to be — a refused rotation wrote nothing.
    let done: Json = null;
    let failure: Json = null;
    try {
      // The new refresh-token set's RSA and EC pairs are made in node's
      // thread pool (#704), not on the loop of the process running the job.
      const madeKeys = withRefresh
        ? await helpers.makeRefreshTokenEncryptionKeysAsync(realmId) : null;
      done = await helpers.rotateKeySet(realmId, {
        refresh: withRefresh
          ? { graceMs: o.emergency ? 0 : this.refreshGraceMs(),
              madeKeys: madeKeys } : null,
        refreshFrom: refreshFrom, groups: groups,
        emergency: !!o.emergency, fromKids: fromKids,
        replaceNext: replaceNext });
    } catch (e) {
      log.debug("Caught in SigningRotation.rotate(): " +
                ((e && e.message) || e));
      failure = e;
    }
    // AN EMERGENCY'S REVOCATIONS AND ENDED SESSIONS STAND WHATEVER HAPPENS TO
    // THE KEY SET (#2781): the keys are presumed compromised, so every
    // session made with them ends even when the set could not be replaced.
    let signedOut: Json[] = [];
    if (o.emergency) {
      signedOut = this.endSessions(realmId, String(o.requestedBy || ''));
    }
    if (failure || !done || !done.ok) {
      const why = failure ? String((failure && failure.message) || failure)
        : String((done && done.why) || 'refused');
      log.error(errorCodes.tag('STS-KEYS-0063') + 'signing rotation: the "' +
                realmId + '" realm\'s keys could not be rotated: ' + why +
                '. Its key set is the one it had.');
      if (o.emergency) {
        audit().record({
          action: 'keys.rotate.emergency', protocol: 'Keys',
          channel: 'scheduler', outcome: 'failure', realm: realmId,
          errorCode: 'STS-KEYS-0063',
          summary: 'The emergency rotation of the "' + realmId + '" ' +
                   'realm\'s keys was refused; ' + compromised.length +
                   ' certificate(s) stay revoked for keyCompromise and ' +
                   signedOut.length + ' session(s) were ended',
          detail: { why: why, trigger: String(o.trigger || ''),
                    compromised: compromised,
                    sessionsEnded: signedOut.length }
        });
      }
      log.debug("Leaving SigningRotation.rotate(). Refused.");
      throw errorCodes.mark(new Error('the rotation was refused: ' + why),
                            'STS-KEYS-0063');
    }
    let rotated: Json[] = [];
    // Only what this run installed: a set another process offered first
    // may already have rotated them (#1392's review).
    if (done.refresh && !done.refresh.skipped) {
      rotated.push({ unit: 'refresh:enc', from: done.refresh.from,
                     to: done.refresh.to });
    }
    rotated = rotated.concat(done.rotated || []);
    const generation = done.generation;
    if (done.replaced && done.replaced.length) {
      this.recordNextReplaced(realmId, done.replaced, generation, o);
    }
    audit().record({
      action: o.emergency ? 'keys.rotate.emergency' : 'keys.rotate',
      protocol: 'Keys', channel: 'scheduler',
      outcome: 'success', realm: realmId,
      summary: rotated.length + ' signing key(s) of the "' + realmId +
               '" realm rotated (' + String(o.reason || 'scheduled') + ')' +
               (o.emergency ? '; ' + compromised.length + ' certificate(s) ' +
                'revoked for keyCompromise and ' + signedOut.length +
                ' session(s) ended' : ''),
      detail: { rotated: rotated, trigger: String(o.trigger || ''),
                generation: generation,
                compromised: compromised, sessionsEnded: signedOut.length }
    });
    // The refresh-token keys are this service's alone and published nowhere,
    // so a receiver is told only of the signing keys it can fetch.
    this.announce(realmId, rotated.filter(function (r: Json): boolean {
      return r.unit !== 'refresh:enc';
    }), String(o.reason || 'scheduled'));
    log.info('signing rotation: the "' + realmId + '" realm rotated ' +
             rotated.map(function (r: Json): string {
               return r.unit + ' ' + r.from + ' -> ' + r.to;
             }).join(', ') + ' (generation ' + generation + ').');
    this.noteHistory(realmId, o.emergency ? 'an emergency rotation'
      : 'a rotation (' + String(o.reason || 'scheduled') + ')');
    log.debug("Leaving SigningRotation.rotate(). " + rotated.length + ".");
    return { rotated: rotated, generation: generation,
             revoked: compromised.length, sessionsEnded: signedOut.length };
  }

  // The record of a revoked next key replaced inside a rotation (#2781):
  // the row `replaceRevokedNext()` writes when it replaces one alone.
  private recordNextReplaced(realmId: string, replaced: Json[],
                             generation: number, o: Json): void {
    const { log, audit } = this.deps;
    log.debug("Entering SigningRotation.recordNextReplaced().");
    audit().record({
      action: 'keys.next-replaced',
      protocol: 'Keys', channel: 'scheduler',
      outcome: 'success', realm: realmId,
      summary: replaced.length + ' next signing key(s) of the "' + realmId +
               '" realm replaced after their certificate was revoked ' +
               '(next certificate revoked), in the rotation that promoted ' +
               'their replacements',
      detail: { replaced: replaced, minted: [],
                trigger: String(o.trigger || ''), generation: generation }
    });
    log.debug("Leaving SigningRotation.recordNextReplaced().");
  }

  // Revoke, for keyCompromise, the certificate of every key of every unit
  // named — current, next and retired. Answers what was revoked.
  private revokeCompromised(realmId: string, keys: Json,
                            wanted: Json[]): Json[] {
    const { log, helpers, pki, revocation } = this.deps;
    log.debug("Entering SigningRotation.revokeCompromised().");
    const scope = String(keys.realm || realmId);
    const out: Json[] = [];
    wanted.forEach(function (u: Json): void {
      const kids = [u.kid].concat(helpers.standbyOf(keys, u.unit)
        .map(function (one: Json): string {
          return one.kid;
        }));
      kids.forEach(function (kid: string): void {
        let held: Json = null;
        try {
          held = pki().certificateFor(scope, u.useCase, u.slot, kid);
        } catch (e) {
          log.debug("Caught in a callback in " +
                    "SigningRotation.revokeCompromised(): " +
                    ((e && e.message) || e));
          held = null;
        }
        if (!held || !held.serialHex) {
          return;
        }
        try {
          const done = revocation().revoke(scope, u.useCase, {
            serialHex: held.serialHex, reason: 'keyCompromise',
            subject: held.subject || '',
            // Never certified again in the moment before it is dropped.
            rotatesKid: kid,
            note: 'an emergency rotation of ' + u.unit + ' (key ' + kid + ')'
          });
          if (done && done.ok && done.already) {
            revocation().markRotation(scope, u.useCase, held.serialHex, kid);
          }
          if (done && done.ok) {
            out.push({ unit: u.unit, kid: kid, serialHex: held.serialHex,
                       already: !!done.already });
          }
        } catch (e) {
          // The key is dropped whatever happens here; the audit row says how
          // many certificates were revoked, so a shortfall is visible.
          log.debug("Caught in a callback in " +
                    "SigningRotation.revokeCompromised(): " +
                    ((e && e.message) || e));
        }
      });
    });
    log.debug("Leaving SigningRotation.revokeCompromised(). " + out.length +
              ".");
    return out;
  }

  // Every session of the realm ended (a CAEP session-revoked each, through
  // authn), and a RISC sessions-revoked for every account that had one — the
  // two SSF notices D4 reserves for an emergency.
  // `requestedBy` names the administrator who asked for the rotation, if
  // one did: CAEP's `initiating_entity` is then `admin`, and `system`
  // otherwise — a maintenance act nobody in particular initiated (#242).
  private endSessions(realmId: string, requestedBy?: string): Json[] {
    const { log, authn } = this.deps;
    log.debug("Entering SigningRotation.endSessions().");
    let ended: Json[] = [];
    try {
      ended = authn().endEverySessionIn(realmId, 'an emergency key rotation',
                                        requestedBy ? 'admin' : 'system');
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0064') + 'signing rotation: the ' +
                'sessions of the "' + realmId + '" realm could not be ended ' +
                'after an emergency rotation: ' + ((e && e.message) || e));
      ended = [];
    }
    const accounts: string[] = [];
    ended.forEach(function (one: Json): void {
      if (one.username && accounts.indexOf(one.username) < 0) {
        accounts.push(one.username);
      }
    });
    this.tellRisc(realmId, accounts);
    log.debug("Leaving SigningRotation.endSessions(). " + ended.length +
              " session(s), " + accounts.length + " account(s).");
    return ended;
  }

  // A KEY REVOKED FOR keyCompromise, WITHDRAWN NOW (#1392, rcbj's D4). Its
  // grace is already 0 (`retiredUntil` now), so nothing here verifies it
  // and no document publishes it; the retirement drops the key itself and
  // supersedes nothing it has not already revoked. Then the tokens it
  // signed, their sessions and the Shared Signals (`withdrawSigner()`).
  private async withdrawCompromised(realmId: string, unit: string,
                                    kid: string, ctx?: Json): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SigningRotation.withdrawCompromised(). " + kid);
    const withdrawn = this.withdrawSigner(realmId, unit, kid, {
      compromised: true, requestedBy: (ctx && ctx.requestedBy) || '' });
    try {
      await this.retireDue(realmId);
    } catch (e) {
      // The key verifies nothing already (its grace is over); the hourly
      // `signing.retire` drops it.
      log.error(errorCodes.tag('STS-KEYS-0300') + 'signing rotation: the ' +
                '"' + realmId + '" realm\'s ' + unit + ' key ' + kid +
                ', revoked for keyCompromise, verifies nothing, and could ' +
                'not be dropped yet: ' + ((e && e.message) || e) + '. The ' +
                'next signing.retire run drops it.');
    }
    log.debug("Leaving SigningRotation.withdrawCompromised().");
    return withdrawn;
  }

  // ---------------------------------------------------------------------------
  // A REVOKED SIGNER'S TOKENS AND SESSIONS (#1392, rcbj's D4). Called when
  // a key whose certificate an administrator revoked stops verifying: at
  // once for keyCompromise, and from `retireDue()` when the grace limit
  // passes for any other reason.
  //
  //   * every token it signed that the register still holds is revoked,
  //     through the ONE revocation set introspection, UserInfo and every
  //     resource server here read, so each fails closed whatever else;
  //   * every live session such a token was issued under is ended through
  //     `authn`'s ordinary door (`endSessionById()`): an audit row, a CAEP
  //     session-revoked and its relying parties' back-channel Logout
  //     Tokens each, exactly as a sign-out (logout/CLAUDE.md, the one model
  //     of a live session);
  //   * for keyCompromise, a RISC sessions-revoked for every account that
  //     had one, at once, as an emergency rotation sends.
  //
  // The tokens are found by the key id the register records on each
  // (`admin_stats.recordsSignedBy()`): no token is kept, only its record.
  // A failure is recorded (STS-KEYS-0299) and undoes nothing: the key is
  // already withdrawn and its certificate stays revoked. The register and
  // the sessions are store-backed, so every node sees what was ended. Where
  // the register could not all be read, or holds more than is read at once,
  // what could be is ended now and the job of
  // `oauth-oidc/authorization_revocation.ts` ends the rest a page at a time
  // (`withdrawSignerRest()`).
  // ---------------------------------------------------------------------------
  /**
   * Revokes the tokens a withdrawn signing key signed and ends the sessions
   * they were issued under; for keyCompromise also tells RISC.
   *
   * @param realmId - the realm id
   * @param unit - the key's signing unit
   * @param kid - the key's id
   * @param options - `{ compromised, requestedBy }`
   * @returns `{ tokensRevoked, sessionsEnded, accounts, failed }`, with
   *   `unread` where not every token could be read
   */
  withdrawSigner(realmId: string, unit: string, kid: string,
                 options?: Json): Json {
    const { log, realms } = this.deps;
    const o = options || {};
    log.debug("Entering SigningRotation.withdrawSigner(). " + kid);
    const self = this;
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    const via = o.compromised
      ? 'its signing key was revoked for keyCompromise'
      : 'its signing key\'s grace after revocation ended';
    const out: Json = { tokensRevoked: 0, sessionsEnded: 0, accounts: [],
                        failed: 0 };
    const problems: string[] = [];
    realms.run(realm, function (): void {
      log.debug("Entering a callback in SigningRotation.withdrawSigner().");
      const register = self.deps.tokens();
      let records: Json[] = [];
      try {
        records = register.recordsSignedBy(kid);
      } catch (e) {
        log.debug("Caught in SigningRotation.withdrawSigner(): " +
                  ((e && e.message) || e));
        out.unread = !!(e && e.unread);
        records = (e && e.records) || [];
        problems.push('not every token it signed could be read' +
                      (out.unread ? ', and the rest are tried again: '
                        : ': ') + ((e && e.message) || e));
      }
      try {
        out.tokensRevoked = register.revokeSignedBy(kid, 'signing-key',
          { initiatingEntity: o.requestedBy ? 'admin' : 'policy' });
      } catch (e) {
        log.debug("Caught in SigningRotation.withdrawSigner(): " +
                  ((e && e.message) || e));
        out.tokensRevoked = Number(e && e.revoked) || 0;
        out.unread = out.unread || !!(e && e.unread);
        if (!e || e.unread !== true) {
          problems.push('its tokens could not be revoked: ' +
                        ((e && e.message) || e));
        }
      }
      self.endSessionsOf(records, via, !!o.requestedBy, out, problems);
      // After the sessions: the job of another node may do the rest at once,
      // and what is ended here is reported here.
      if (out.unread) {
        self.deps.leftovers().revocationLeft({
          change: 'signing-key-withdrawn', target: kid,
          actor: String(o.requestedBy || ''), why: via,
          units: [{ carried: {}, signer: { unit: unit, kid: kid,
            compromised: !!o.compromised,
            requestedBy: String(o.requestedBy || '') } }] });
      }
      log.debug("Leaving a callback in SigningRotation.withdrawSigner().");
    });
    if (o.compromised) {
      this.tellRisc(realmId, out.accounts);
    }
    this.sayNotAllEnded(realmId, unit, kid, problems);
    log.info('signing rotation: the "' + realmId + '" realm\'s ' + unit +
             ' key ' + kid + ' is withdrawn (' +
             (o.compromised ? 'keyCompromise' : 'grace limit') + '): ' +
             out.tokensRevoked + ' token(s) revoked, ' + out.sessionsEnded +
             ' session(s) ended.');
    log.debug("Leaving SigningRotation.withdrawSigner().");
    return out;
  }

  /**
   * The rest of `withdrawSigner()`, for the job: a page of the key's tokens at
   * a time, their sessions ended with them, for about as many rows as `walk`
   * says.
   *
   * @param realmId - the realm id
   * @param unit - the key's signing unit
   * @param kid - the key's id
   * @param options - `{ compromised, requestedBy }`
   * @param walk - `{ from, rows }`: where to begin, and after about how many
   *   rows to stop
   * @returns a promise of `revoked`, `rows`, and `next`, where the following
   *   call begins, or null; it rejects where not every token could be read,
   *   with `revoked` and `rows`
   */
  async withdrawSignerRest(realmId: string, unit: string, kid: string,
                           options: Json, walk: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering SigningRotation.withdrawSignerRest(). " + kid);
    const self = this;
    const o = options || {};
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    const via = o.compromised
      ? 'its signing key was revoked for keyCompromise'
      : 'its signing key\'s grace after revocation ended';
    const out: Json = { sessionsEnded: 0, accounts: [], failed: 0 };
    const problems: string[] = [];
    let done: Json = null;
    let failure: any = null;
    try {
      done = await realms.run(realm, function (): Promise<Json> {
        return self.deps.tokens().revokeSignedByAsync(kid, 'signing-key',
          { initiatingEntity: o.requestedBy ? 'admin' : 'policy' }, walk,
          function (records: Json[]): void {
            self.endSessionsOf(records, via, !!o.requestedBy, out, problems);
          });
      });
    } catch (e: any) {
      log.debug("Caught in SigningRotation.withdrawSignerRest(): " +
                ((e && e.message) || e));
      failure = e || new Error('it failed');
    }
    // What was ended is told, whatever was not.
    if (o.compromised) {
      this.tellRisc(realmId, out.accounts);
    }
    this.sayNotAllEnded(realmId, unit, kid, problems);
    if (failure) {
      log.debug("Leaving SigningRotation.withdrawSignerRest(). Not all read.");
      throw failure;
    }
    log.debug("Leaving SigningRotation.withdrawSignerRest(). " +
              done.revoked);
    return done;
  }

  // Ends the live sessions some of a withdrawn key's tokens were issued
  // under, each once, in the ambient realm; counted in `out`, and what failed
  // in `problems`. A session already ended by an earlier page is none.
  private endSessionsOf(records: Json[], via: string, asked: boolean,
                        out: Json, problems: string[]): void {
    const { log } = this.deps;
    log.debug("Entering SigningRotation.endSessionsOf().");
    const sessionIds = new Set<string>();
    records.forEach(function (record: Json): void {
      if (record && record.sessionId) {
        sessionIds.add(String(record.sessionId));
      }
    });
    const authn = this.deps.authn();
    sessionIds.forEach(function (sid: string): void {
      try {
        const session = authn.sessionById(sid);
        if (!session) {
          return;
        }
        const ended = authn.endSessionById(sid, 'a session whose tokens ' +
          via, asked ? 'admin' : 'policy');
        if (ended) {
          out.sessionsEnded++;
          const name = session.chosen !== false &&
                       session.authenticated !== false
            ? String((session.user && session.user.username) || '') : '';
          if (name && out.accounts.indexOf(name) < 0) {
            out.accounts.push(name);
          }
        }
      } catch (e) {
        out.failed++;
        problems.push('session ' + sid + ' could not be ended: ' +
                      ((e && e.message) || e));
      }
    });
    log.debug("Leaving SigningRotation.endSessionsOf().");
  }

  // What a withdrawal could not end: one line and one audit row.
  private sayNotAllEnded(realmId: string, unit: string, kid: string,
                         problems: string[]): void {
    const { log, errorCodes, audit } = this.deps;
    log.debug("Entering SigningRotation.sayNotAllEnded(). " +
              problems.length);
    if (problems.length) {
      log.error(errorCodes.tag('STS-KEYS-0299') + 'signing rotation: the "' +
                realmId + '" realm\'s ' + unit + ' key ' + kid + ' is ' +
                'withdrawn, and ' + problems.join('; ') + '.');
      try {
        audit().failure('STS-KEYS-0299', {
          action: 'service.failure', protocol: 'Keys', channel: 'scheduler',
          realm: realmId,
          outcome: 'error',
          summary: 'A withdrawn signing key\'s tokens or sessions could ' +
                   'not all be ended',
          detail: { unit: unit, kid: kid, problems: problems } });
      } catch (e) {
        // The log line above says it; an audit that cannot be written
        // changes nothing about the withdrawal.
        log.debug("Caught in SigningRotation.sayNotAllEnded(): " +
                  ((e && e.message) || e));
      }
    }
    log.debug("Leaving SigningRotation.sayNotAllEnded().");
  }

  // A RISC sessions-revoked for each account named, in the realm, at once.
  // A process with no Shared Signals ends the sessions anyway.
  private tellRisc(realmId: string, accounts: string[]): void {
    const { log, ssf, realms } = this.deps;
    log.debug("Entering SigningRotation.tellRisc(). " + accounts.length);
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    accounts.forEach(function (username: string): void {
      try {
        Promise.resolve(realms.run(realm, function (): Json {
          return ssf().riscAction('emit', { type: 'sessions-revoked',
                                            account_id: username },
                                  { raised: true });
        })).catch(function (e: Json): void {
          log.debug("Caught in a callback in SigningRotation.tellRisc(): " +
                    ((e && e.message) || e));
        });
      } catch (e) {
        // No Shared Signals in this process: the sessions are ended anyway.
        log.debug("Caught in a callback in SigningRotation.tellRisc(): " +
                  ((e && e.message) || e));
      }
    });
    log.debug("Leaving SigningRotation.tellRisc().");
  }

  // The signing slot whose certificate carries this serial (#1392). Pins are
  // answered first and are never rotated from here. A BBS key has no
  // certificate. `keySetIfMade` so a realm with no set is not given one.
  /**
   * Finds the signing slot whose certificate has this serial.
   *
   * A pin is answered first. A realm with no key set answers null, and this
   * does not make one.
   * @param realmId - the realm
   * @param serialHex - the serial, in any spelling
   * @param mustRead - throw where a certificate cannot be read, instead of
   *   taking it for no match
   * @returns `{ role, unit, useCase, slot, kid }`, or null. `role` is
   *   `pinned`, `current`, `next` or `retired`
   */
  signingSlotForSerial(realmId: string, serialHex: string,
                       mustRead?: boolean): Json | null {
    const { log, helpers, pki, revocation } = this.deps;
    log.debug("Entering SigningRotation.signingSlotForSerial().");
    const scope = String(realmId || '');
    if (scope.charAt(0) === '*') {
      log.debug("Leaving SigningRotation.signingSlotForSerial(). " +
                "Not a realm.");
      return null;
    }
    const wanted = revocation().normalSerial(serialHex);
    let pins: Json[] = [];
    try {
      pins = pki().pinnedSignersFor(scope) || [];
    } catch (e) {
      // A scope with no pin store is not a signer. The revocation stands.
      log.debug("Caught in SigningRotation.signingSlotForSerial(): " +
                ((e && e.message) || e));
      if (mustRead) {
        throw e;
      }
      pins = [];
    }
    const pinned = pins.filter(function (one: Json): boolean {
      return revocation().normalSerial(one.serialHex) === wanted &&
             (one.role === 'active' || one.role === 'pending');
    })[0];
    if (pinned) {
      log.debug("Leaving SigningRotation.signingSlotForSerial(). Pinned.");
      return { role: 'pinned', unit: pinned.unit, useCase: pinned.useCase,
               slot: pinned.slot, kid: pinned.kid };
    }
    const keys = helpers.keySetIfMade(scope);
    if (!keys) {
      log.debug("Leaving SigningRotation.signingSlotForSerial(). " +
                "No key set.");
      return null;
    }
    const match = function (useCase: string, slotName: string, kid: string,
                            role: string, unit: string): Json | null {
      let held: Json = null;
      try {
        held = pki().certificateFor(scope, useCase, slotName, kid);
      } catch (e) {
        // One slot that will not read is skipped. The others are still
        // compared, so a later unit can still match.
        log.debug("Caught in a callback in " +
                  "SigningRotation.signingSlotForSerial(): " +
                  ((e && e.message) || e));
        if (mustRead) {
          throw e;
        }
        held = null;
      }
      if (!held || revocation().normalSerial(held.serialHex) !== wanted) {
        return null;
      }
      return { role: role, unit: unit, useCase: useCase, slot: slotName,
               kid: kid };
    };
    const units = helpers.signingUnitsOf(keys).filter(function (u: Json) {
      return u.kind !== 'bbs';
    });
    for (let i = 0; i < units.length; i++) {
      const u = units[i];
      const current = match(u.useCase, u.slot, u.kid, 'current', u.unit);
      if (current) {
        log.debug("Leaving SigningRotation.signingSlotForSerial(). Current.");
        return current;
      }
    }
    const standby = helpers.standbyOf(keys);
    for (let j = 0; j < standby.length; j++) {
      const one = standby[j];
      if (one.role !== 'next' && one.role !== 'retired') {
        continue;
      }
      if (!one.useCase || !one.slot || !one.kid) {
        continue;
      }
      const found = match(one.useCase, one.slot, one.kid, one.role, one.unit);
      if (found) {
        log.debug("Leaving SigningRotation.signingSlotForSerial(). " +
                  one.role + ".");
        return found;
      }
    }
    log.debug("Leaving SigningRotation.signingSlotForSerial(). None.");
    return null;
  }

  // Replace a revoked `next` key (#1392). It has signed nothing, so it
  // leaves publication at once. The current signer is not announced and
  // no session ends: the signer did not change.
  /**
   * Replaces the named units' next keys after their certificates were
   * revoked. The current key is left as it is.
   *
   * @param realmId - the realm id
   * @param options - `{ units, reason, trigger }`
   * @returns `{ rotated, replaced, minted, generation, revoked,
   *   sessionsEnded }`
   */
  async replaceRevokedNext(realmId: string, options?: Json): Promise<Json> {
    const { log, helpers, audit, errorCodes } = this.deps;
    const o = options || {};
    log.debug("Entering SigningRotation.replaceRevokedNext(). realm=" +
              realmId);
    const done = await helpers.replaceNextGenerations(realmId, {
      units: o.units, onlyKids: o.onlyKids });
    if (!done.ok) {
      log.error(errorCodes.tag('STS-KEYS-0063') + 'signing rotation: the "' +
                realmId + '" realm\'s next key could not be replaced: ' +
                done.why);
      log.debug("Leaving SigningRotation.replaceRevokedNext(). Refused.");
      throw errorCodes.mark(new Error('the rotation was refused: ' +
                                      done.why), 'STS-KEYS-0063');
    }
    const replaced = done.replaced || [];
    audit().record({
      action: 'keys.next-replaced',
      protocol: 'Keys', channel: 'scheduler',
      outcome: 'success', realm: realmId,
      summary: replaced.length + ' next signing key(s) of the "' + realmId +
               '" realm replaced after their certificate was revoked (' +
               String(o.reason || 'revoked') + ')',
      detail: { replaced: replaced, minted: done.minted || [],
                trigger: String(o.trigger || ''),
                generation: done.generation }
    });
    this.noteHistory(realmId, 'a next key replaced after revocation');
    log.info('signing rotation: the "' + realmId + '" realm replaced the ' +
             'next key of ' + replaced.map(function (r: Json): string {
               return r.unit;
             }).join(', ') + ' (generation ' + done.generation + ').');
    log.debug("Leaving SigningRotation.replaceRevokedNext().");
    return { rotated: [], replaced: replaced, minted: done.minted || [],
             generation: done.generation || 0, revoked: 0, sessionsEnded: 0 };
  }

  // THE UNITS WHOSE PUBLISHED NEXT KEY HAS A REVOKED CERTIFICATE (#1392).
  // Promoting one of those would make a revoked certificate the signer. It
  // happens when the next certificate is revoked while a rotation for the
  // current one is still queued, and when the replacement of a revoked next
  // key could not be queued and the hourly rotation reaches the unit. Asked
  // of the Issuing CA's own list, which is where the revoke wrote it.
  /**
   * Lists the units, among those given, whose next key's certificate is on
   * its Issuing CA's revocation list.
   *
   * @param realmId - the realm id
   * @param keys - the realm's key set
   * @param units - the unit names to look at
   * @returns the unit names whose next certificate is revoked
   */
  revokedNextUnits(realmId: string, keys: Json, units: string[]): string[] {
    const { log, helpers, pki, revocation } = this.deps;
    log.debug("Entering SigningRotation.revokedNextUnits().");
    const scope = String((keys && keys.realm) || realmId || '');
    const out: string[] = [];
    helpers.signingUnitsOf(keys).forEach(function (u: Json): void {
      if (units.indexOf(u.unit) < 0 || u.kind === 'bbs') {
        return;
      }
      const next = helpers.standbyOf(keys, u.unit)
        .filter(function (one: Json): boolean {
          return one.role === 'next' &&
                 (u.kind !== 'group' || one.slot === u.slot);
        })[0];
      if (!next || !next.kid) {
        return;
      }
      let revoked: Json = null;
      try {
        const held = pki().certificateFor(scope, u.useCase, u.slot,
                                          next.kid);
        revoked = held && held.serialHex
          ? revocation().isRevoked(scope, u.useCase, held.serialHex)
          : null;
      } catch (e) {
        // A certificate that will not read is not known to be revoked. The
        // unit is promoted as before.
        log.debug("Caught in a callback in " +
                  "SigningRotation.revokedNextUnits(): " +
                  ((e && e.message) || e));
        revoked = null;
      }
      if (revoked) {
        out.push(String(u.unit));
      }
    });
    log.debug("Leaving SigningRotation.revokedNextUnits(). " + out.length +
              ".");
    return out;
  }

  // THE KEY A QUEUED REVOCATION NAMED, AS IT STANDS WHEN THE RUN STARTS
  // (#1392). The run was queued for a role, and the role can change before
  // the leader reaches it: another revocation's rotation, or the hourly one,
  // can promote that next key or retire that current one. So the run acts on
  // the key: current is rotated, next is replaced, and anything else has
  // already left the signing slot and is left alone.
  /**
   * Rotates or replaces the key a revocation queued a run for, by what that
   * key is now.
   *
   * @param realmId - the realm id
   * @param params - the run's params: `units` (one), `kid`, `reason`,
   *   `retireReason`
   * @param ctx - the scheduler context: `requestedBy`, `trigger`
   * @returns what `rotate()` or `replaceRevokedNext()` answers, or
   *   `{ rotated: [], replaced: [], skipped }` when the key has gone
   */
  async rotateForRevokedKey(realmId: string, params: Json,
                            ctx?: Json): Promise<Json> {
    const { log, helpers, errorCodes } = this.deps;
    log.debug("Entering SigningRotation.rotateForRevokedKey(). realm=" +
              realmId);
    const p = params || {};
    const c = ctx || {};
    const unit = String((Array.isArray(p.units) && p.units[0]) || '');
    const kid = String(p.kid || '');
    const keys = helpers.keySetIfMade(realmId);
    let role = '';
    if (keys && unit && kid) {
      helpers.signingUnitsOf(keys).forEach(function (u: Json): void {
        if (u.unit === unit && u.kid === kid) {
          role = 'current';
        }
      });
      if (!role) {
        helpers.standbyOf(keys, unit).forEach(function (one: Json): void {
          if (one.kid === kid && !role) {
            role = String(one.role || '');
          }
        });
      }
    }
    if (role === 'next') {
      log.debug("Leaving SigningRotation.rotateForRevokedKey(). Next.");
      return this.replaceRevokedNext(realmId, {
        units: [unit], onlyKids: [kid], reason: p.reason || 'revoked',
        requestedBy: c.requestedBy || '', trigger: c.trigger });
    }
    // WHAT THE REVOCATION'S REASON DECIDES (#1392, rcbj's D4). Every reason
    // stops the key signing at once. keyCompromise withdraws it at once —
    // gone from the JWKS and the metadata, its tokens revoked and the
    // sessions holding them ended, Shared Signals sent; any other reason
    // lets it verify on, for at most `signing.revokedKeyGraceLimitHours`.
    // A unit that signs verifiable credentials is left as it was.
    const compromised = String(p.crlReason || '') === 'keyCompromise';
    const credentials = keys ? this.signsCredentials(unit, keys) : false;
    // ONE COMPROMISE, ONE ROTATION, ON EVERY NODE (rcbj's decision on
    // #2750). The claim is the key itself: the promotion is asked FROM this
    // kid (`fromKids`) and a revoked next key is replaced BY kid
    // (`onlyKids`), and each is a generation agreed with the store
    // (`proposeKeySet()`, or the front process). Two runs for the same
    // revoke — two nodes, or a queued run and a repeat — both offer the
    // next generation; one is taken, and the other, built again on the
    // winner's set, finds the key no longer current and its revoked next
    // already gone, so it rotates and replaces nothing. One new current
    // key and one new next key. The scheduler's per-realm hold
    // (`exclusiveGroup`) keeps two signing runs from overlapping at all;
    // the kid is what holds when they do not overlap but repeat.
    //
    // A CLEAN next key is promoted. One whose certificate is on its CA's
    // list — revoked for keyCompromise or anything else — is not clean:
    // `rotate()` replaces it first and promotes the fresh key, so both old
    // keys are off the signer and out of every published set when this
    // returns, and both stay on the CRL.
    if (role === 'current') {
      const rotated = await this.rotate(realmId, {
        units: [unit], reason: String(p.reason || 'revoked'),
        fromKids: { [unit]: kid },
        retireReason: compromised && !credentials ? 'compromised'
          : String(p.retireReason || 'revoked'),
        graceCapMs: credentials ? undefined
          : (compromised ? 0 : this.revokedGraceLimitMs()),
        requestedBy: c.requestedBy || '', trigger: c.trigger });
      if (compromised && !credentials) {
        rotated.withdrawn = await this.withdrawCompromised(realmId, unit, kid,
                                                           c);
      }
      log.debug("Leaving SigningRotation.rotateForRevokedKey(). Current.");
      return rotated;
    }
    // A RETIRED KEY REVOKED FOR keyCompromise: still verifying through its
    // grace, which ends now.
    if (role === 'retired' && compromised && !credentials) {
      const ended = await helpers.endRetiredGrace(realmId, kid,
                                                  'compromised');
      if (!ended.ok) {
        log.error(errorCodes.tag('STS-KEYS-0300') + 'signing rotation: the ' +
                  '"' + realmId + '" realm\'s retired ' + unit + ' key ' +
                  kid + ', revoked for keyCompromise, could not be ' +
                  'withdrawn: ' + (ended.why || 'refused') + '. Its ' +
                  'certificate stays revoked.');
      }
      const withdrawn = await this.withdrawCompromised(realmId, unit, kid, c);
      log.debug("Leaving SigningRotation.rotateForRevokedKey(). Retired.");
      return { rotated: [], replaced: [], generation: ended.generation || 0,
               revoked: 0, sessionsEnded: withdrawn.sessionsEnded,
               withdrawn: withdrawn };
    }
    log.info('signing rotation: the "' + realmId + '" realm\'s ' + unit +
             ' key ' + kid + ', whose certificate was revoked, is no longer ' +
             'current or next (' + (role || 'gone') + '), so nothing was ' +
             'rotated for it.');
    log.debug("Leaving SigningRotation.rotateForRevokedKey(). " +
              (role || 'gone') + ".");
    return { rotated: [], replaced: [], generation: 0, revoked: 0,
             sessionsEnded: 0, skipped: role || 'gone' };
  }

  // ---------------------------------------------------------------------------
  // WHAT THE CONSOLE AND THE API ASK FOR (#48): a run of `signing.rotate-now`
  // queued, never a rotation in the request — so it runs once, on the
  // scheduler's leader, wherever it was asked. `units` empty means every unit
  // and the refresh-token keys. An emergency needs `confirm` to be the word
  // `compromised`, because it signs everybody out and cannot be undone.
  // ---------------------------------------------------------------------------
  // The refusal of an emergency rotation that does not carry its
  // confirmation, or null: asked by its own page and by Run now (#3174).
  private unconfirmed(o: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering SigningRotation.unconfirmed().");
    const lacks = !!o.emergency && String(o.confirm || '') !== 'compromised';
    log.debug("Leaving SigningRotation.unconfirmed(). " + lacks);
    return lacks ? { errorCode: 'STS-KEYS-0066',
      why: 'An emergency rotation revokes the keys\' certificates ' +
           'for keyCompromise and signs everybody in the realm out; ' +
           'confirm it by sending confirm: "compromised".' } : null;
  }

  /**
   * The names a rotation may give: every signing unit of the realm, and the
   * refresh-token keys.
   *
   * @param realmId - the realm
   * @returns the names
   */
  unitNames(realmId: string): string[] {
    const { log, helpers } = this.deps;
    log.debug("Entering SigningRotation.unitNames().");
    const keys = helpers.stsKeysFor.of(realmId);
    log.debug("Leaving SigningRotation.unitNames().");
    return helpers.signingUnitsOf(keys).map(function (u: Json) {
      return u.unit;
    }).concat(['refresh:enc']);
  }

  /**
   * Queues a run of `signing.rotate-now` for the console or the API; nothing
   * rotates in the request.
   *
   * An emergency must carry `confirm: 'compromised'`.
   * @param realmId - the realm id
   * @param options - `{ units, emergency, confirm, reason, revokedRole,
   *   retireReason, kid, crlReason, requestedBy, via, channel }`; no units
   *   means every
   *   unit. `revokedRole: 'next'` replaces that next key. `revokedRole:
   *   'current'` is an ordinary rotation with `retireReason`. With `kid` the
   *   run acts on what that key is when it starts (`rotateForRevokedKey()`).
   * @returns `{ ok: true, runId, alreadyQueued, emergency, units }`, or
   *   `{ ok: false, errorCode, status, why }` for an unknown unit, an
   *   unconfirmed emergency or a scheduler refusal
   */
  requestRotation(realmId: string, options?: Json): Json {
    const { log, scheduler } = this.deps;
    const o = options || {};
    log.debug("Entering SigningRotation.requestRotation(). realm=" + realmId);
    const units = (Array.isArray(o.units) ? o.units
      : (o.units ? [o.units] : [])).map(String).filter(Boolean);
    const known = this.unitNames(realmId);
    const unknown = units.filter(function (u: string): boolean {
      return known.indexOf(u) < 0;
    });
    if (unknown.length) {
      log.debug("Leaving SigningRotation.requestRotation(). Unknown unit.");
      return { ok: false, errorCode: 'STS-KEYS-0065', status:
        HttpStatus.BAD_REQUEST,
               why: 'Unknown signing unit(s): ' + unknown.join(', ') +
                    '. The units of this realm are ' + known.join(', ') +
                    '.' };
    }
    const lacking = this.unconfirmed(o);
    if (lacking) {
      log.debug("Leaving SigningRotation.requestRotation(). Unconfirmed.");
      return { ok: false, errorCode: lacking.errorCode, status:
        HttpStatus.BAD_REQUEST, why: lacking.why };
    }
    const answer = scheduler().requestRun(ROTATE_NOW_JOB, {
      realm: realmId,
      params: { units: units, emergency: !!o.emergency,
                reason: o.reason ? String(o.reason) : '',
                revokedRole: o.revokedRole ? String(o.revokedRole) : '',
                retireReason: o.retireReason ? String(o.retireReason) : '',
                kid: o.kid ? String(o.kid) : '',
                // The CRL reason the certificate was revoked with (#1392,
                // rcbj's D4): keyCompromise withdraws the key at once.
                crlReason: o.crlReason ? String(o.crlReason) : '' },
      requestedBy: String(o.requestedBy || ''), via: String(o.via || ''),
      channel: String(o.channel || 'console') });
    log.debug("Leaving SigningRotation.requestRotation(). " +
              (answer.ok ? answer.runId : answer.why));
    return answer.ok
      ? { ok: true, runId: answer.runId, alreadyQueued: !!answer.alreadyQueued,
          emergency: !!o.emergency, units: units }
      : { ok: false, errorCode: answer.errorCode, status: answer.status ||
        HttpStatus.BAD_REQUEST,
          why: answer.why };
  }

  // THE ROTATION STATE of a realm, for `/admin/keys` and `GET /admin-api/keys`:
  // every unit with its current, next and retired kids, when it last rotated,
  // its interval and grace, and whether the schedule is on.
  /**
   * Builds the rotation state of a realm for `/admin/keys` and
   * `GET /admin-api/keys`.
   *
   * @param realmId - the realm id
   * @returns `{ scheduled, offReason, units, refresh }`: each unit's current,
   *   next and retired kids, last rotation, interval and grace
   */
  rotationView(realmId: string): Json {
    const { log, helpers } = this.deps;
    log.debug("Entering SigningRotation.rotationView(). realm=" + realmId);
    const keys = helpers.stsKeysFor.of(realmId);
    const self = this;
    const iso = function (ms: Json): string | null {
      return Number(ms) > 0 ? new Date(Number(ms)).toISOString() : null;
    };
    const rotated = (keys.generations && keys.generations.rotated) || {};
    const units = helpers.signingUnitsOf(keys).map(function (u: Json) {
      const standby = helpers.standbyOf(keys, u.unit);
      const next = standby.filter(function (one: Json): boolean {
        return one.role === 'next';
      })[0];
      return {
        unit: u.unit, current: u.kid,
        next: next ? { kid: next.kid, since: iso(next.createdAt) } : null,
        retired: standby.filter(function (one: Json): boolean {
          return one.role === 'retired';
        }).map(function (one: Json): Json {
          return { kid: one.kid, retiredAt: iso(one.retiredAt),
                   verifiesUntil: iso(one.retiredUntil) };
        }),
        lastRotated: iso(rotated[u.unit]),
        intervalDays: self.intervalMs(u.unit, keys) / DAY_MS,
        graceDays: Math.round(self.graceMs(u.unit, keys) / DAY_MS * 100) / 100,
        credentialSigner: u.unit === self.credentialUnit(keys)
      };
    });
    const out = {
      scheduled: this.offReason() === '',
      offReason: this.offReason(),
      units: units,
      refresh: { lastRotated: iso(rotated['refresh:enc']),
                 retired: helpers.retiredRefreshTokenKeysFor(keys).length,
                 graceDays: Math.round(this.refreshGraceMs() / DAY_MS * 100) /
                            100 }
    };
    log.debug("Leaving SigningRotation.rotationView(). " + units.length +
              " unit(s).");
    return out;
  }

  // The Shared Signals event (D4). Never lets a failure reach the rotation,
  // which has already happened.
  private announce(realmId: string, rotated: Json[], reason: string): void {
    const { log, ssf, realms } = this.deps;
    log.debug("Entering SigningRotation.announce().");
    if (!rotated.length) {
      log.debug("Leaving SigningRotation.announce(). Nothing rotated.");
      return;
    }
    try {
      const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
      Promise.resolve(realms.run(realm, function (): Json {
        return ssf().signingKeyRotated({ realm: realmId, rotated: rotated,
                                         reason: reason });
      })).catch(function (e: Json): void {
        log.debug("Caught in a callback in SigningRotation.announce(): " +
                  ((e && e.message) || e));
      });
    } catch (e) {
      // No Shared Signals in this process: the rotation stands, and the
      // audit row is its record.
      log.debug("Caught in SigningRotation.announce(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving SigningRotation.announce().");
  }

  // ---------------------------------------------------------------------------
  // RETIRE — every retired key past its grace dropped, and its certificate
  // superseded on its Issuing CA's list: the key it vouched for signs and
  // verifies nothing here any more.
  // ---------------------------------------------------------------------------
  /**
   * Drops every retired key past its grace and supersedes its certificate on
   * its Issuing CA's list; also drops unpinned keys past their grace and warns
   * about pinned certificates near their end.
   *
   * @param realmId - the realm id
   * @param ctx - optional scheduler context carrying `nowMs`
   * @returns a promise of `{ dropped, superseded, generation, pinnedDropped,
   *   pinnedWarned }`
   */
  async retireDue(realmId: string, ctx?: Json): Promise<Json> {
    const { log, helpers, pki, revocation, audit } = this.deps;
    log.debug("Entering SigningRotation.retireDue(). realm=" + realmId);
    const now = ctx && ctx.nowMs ? ctx.nowMs() : this.deps.now();
    // Nothing is retired from a key set that does not exist yet
    // (`keySetIfMade()`, and `rotateDue()` above).
    const keys = helpers.keySetIfMade(realmId);
    if (!keys) {
      log.debug("Leaving SigningRotation.retireDue(). No key set yet.");
      return { dropped: [], superseded: 0, generation: null,
               pinnedDropped: 0, pinnedWarned: 0 };
    }
    const scope = String(keys.realm || realmId);
    // Agreed before it is used (#1392's review): only what was taken is
    // in `dropped`, so no certificate is superseded over a key still held.
    const done = await helpers.retireExpiredGenerations(realmId, now);
    let superseded = 0;
    (done.dropped || []).forEach(function (one: Json): void {
      let held: Json = null;
      try {
        held = pki().certificateFor(scope, one.useCase, one.slot, one.kid);
      } catch (e) {
        log.debug("Caught in a callback in SigningRotation.retireDue(): " +
                  ((e && e.message) || e));
        held = null;
      }
      if (!held || !held.serialHex) {
        return;
      }
      try {
        const out = revocation().revoke(scope, one.useCase, {
          serialHex: held.serialHex, reason: 'superseded',
          subject: held.subject || '',
          note: 'the retired ' + one.unit + ' key ' + one.kid + ' passed ' +
                'its grace and was dropped'
        });
        if (out && out.ok) {
          superseded++;
        }
      } catch (e) {
        // The key is gone either way; a certificate left off the list is
        // what `pki.js`'s supersede() also tolerates.
        log.debug("Caught in a callback in SigningRotation.retireDue(): " +
                  ((e && e.message) || e));
      }
    });
    if ((done.dropped || []).length) {
      audit().record({
        action: 'keys.retire', protocol: 'Keys', channel: 'scheduler',
        outcome: 'success', realm: realmId,
        summary: done.dropped.length + ' retired signing key(s) of the "' +
                 realmId + '" realm dropped after their grace',
        detail: { dropped: done.dropped, superseded: superseded }
      });
    }
    if ((done.dropped || []).length) {
      this.noteHistory(realmId, 'dropped past its grace');
    }
    // A REVOKED SIGNER PAST ITS GRACE LIMIT (#1392, rcbj's D4): it no
    // longer verifies (`standbyLive()` said so at the read from the moment
    // the limit passed), and now that it is dropped, the sessions still
    // holding tokens it signed are ended and those tokens revoked. A key
    // withdrawn for keyCompromise was ended at the revocation; asked again
    // here, without a second RISC notice, in case that was cut short.
    let withdrawn = 0;
    const self = this;
    (done.dropped || []).forEach(function (one: Json): void {
      const why = String(one.reason || '');
      if ((why !== 'revoked' && why !== 'compromised') ||
          self.signsCredentials(String(one.unit || ''), keys)) {
        return;
      }
      const w = self.withdrawSigner(realmId, String(one.unit || ''),
                                    String(one.kid || ''),
                                    { compromised: false });
      withdrawn += w.sessionsEnded;
    });
    const pins = this.retirePinned(realmId, scope, now);
    log.debug("Leaving SigningRotation.retireDue(). " +
              (done.dropped || []).length + " dropped.");
    return { dropped: (done.dropped || []).length, superseded: superseded,
             generation: done.generation, pinnedDropped: pins.dropped,
             pinnedWarned: pins.warned, sessionsEnded: withdrawn };
  }

  // ---------------------------------------------------------------------------
  // PINNED SIGNING KEYS (2026-09-27, #263). An operator's key pinned into a
  // `jose` or `xml` slot signs for the realm where `pki.pinnedSigners` is on;
  // the record and every check on it are `pki.js`'s (`pinSigner()`). What is
  // here is what a rotation has: the grace an unpinned key verifies through
  // (`graceMs()` of its unit, as a retired generated key), the audit row, the
  // `signing-key-rotated` event, and — in `signing.retire` — the drop of an
  // unpinned key past its grace and the warning as a pinned certificate
  // nears its end. A pinned key is NEVER rotated: its lifecycle is the
  // operator's.
  // ---------------------------------------------------------------------------
  private pinnedUnits(scope: string): string[] {
    const { log, pki } = this.deps;
    log.debug("Entering SigningRotation.pinnedUnits().");
    let out: string[] = [];
    try {
      if (pki().pinnedSignersOn(scope)) {
        out = pki().pinnedSignersFor(scope)
          .filter(function (one: Json): boolean {
            return one.role !== 'retired';
          }).map(function (one: Json): string {
            return one.unit;
          });
      }
    } catch (e) {
      // No certificate authority here: nothing is pinned.
      log.debug("Caught in SigningRotation.pinnedUnits(): " +
                ((e && e.message) || e));
      out = [];
    }
    log.debug("Leaving SigningRotation.pinnedUnits(). " + out.length + ".");
    return out;
  }

  // The kid a unit signs with now: its active pin, or the generated key.
  private signerKidOf(scope: string, unit: string): string {
    const { log, helpers, pki } = this.deps;
    log.debug("Entering SigningRotation.signerKidOf(). " + unit);
    const pinned = pki().pinnedSignersFor(scope)
      .filter(function (one: Json): boolean {
        return one.unit === unit && one.role === 'active';
      })[0];
    if (pinned && pki().pinnedSignersOn(scope)) {
      log.debug("Leaving SigningRotation.signerKidOf(). Pinned.");
      return pinned.kid;
    }
    const generated = helpers.signingUnitsOf(helpers.stsKeysFor.of(scope))
      .filter(function (u: Json): boolean {
        return u.unit === unit;
      })[0];
    log.debug("Leaving SigningRotation.signerKidOf().");
    return generated ? String(generated.kid) : '';
  }

  // PIN — `/admin/pki`'s and `POST /admin-api/pki/pin-key`'s act. With the
  // realm's setting off this is `pki.pinKeyPair()` as it always was; on,
  // a pin into a signer slot is announced as a rotation `requested`.
  /**
   * Pins an operator's key pair into a slot through `pki.pinKeyPair()`; where
   * the realm's pinned signers are on and the slot signs, the pin is audited
   * and announced as a requested rotation.
   *
   * @param scopeId - the realm id ('' for the ambient realm)
   * @param useCaseId - the certificate use case (`jose`, `xml`, ...)
   * @param slot - the slot within it
   * @param material - the key pair and certificate to pin
   * @param requestedBy - optional username for the audit row
   * @returns a promise of `pki.pinKeyPair()`'s answer
   */
  async pinSigningKey(scopeId: string, useCaseId: string, slot: string,
                      material: Json, requestedBy?: string): Promise<Json> {
    const { log, pki, audit, realms } = this.deps;
    log.debug("Entering SigningRotation.pinSigningKey(). " + useCaseId + ':' +
              slot);
    const unit = String(useCaseId) + ':' + String(slot);
    const scope = String(scopeId || '') ||
                  String((realms.current() || {}).id || '');
    let from = '';
    let graceMs = 0;
    const signer = pki().PINNED_SIGNER_USE_CASES.indexOf(useCaseId) >= 0 &&
                   pki().pinnedSignersOn(scope);
    if (signer) {
      from = this.signerKidOf(scope, unit);
      graceMs = this.graceMs(unit);
    }
    const done = await pki().pinKeyPair(scope, useCaseId, slot, material,
                                        { graceMs: graceMs });
    if (!done.ok || !done.signer || done.unchanged) {
      log.debug("Leaving SigningRotation.pinSigningKey(). " +
                (done.ok ? 'Nothing to announce.' : 'Refused.'));
      return done;
    }
    audit().record({
      action: 'keys.pin', protocol: 'Keys', channel: 'admin',
      outcome: 'success', realm: scope, username: requestedBy || '',
      summary: 'A key pair was pinned as the "' + scope + '" realm\'s ' +
               unit + ' signing key (' + done.signer.kid + '), signing from ' +
               done.signer.activatesAt,
      detail: { unit: unit, kid: done.signer.kid, from: from,
                replaced: done.signer.replaced,
                activatesAt: done.signer.activatesAt }
    });
    // ANNOUNCED AT THE PIN, which is when the key is PUBLISHED — ahead of
    // its use by `pki.pinnedSignerLeadMinutes`, #42's order for a next key.
    this.announce(scope, [{ unit: unit, from: from, to: done.signer.kid }],
                  'requested');
    log.debug("Leaving SigningRotation.pinSigningKey(). Pinned.");
    return done;
  }

  // UNPIN — the generated key signs again (it was published all along), and
  // the pinned key verifies through its unit's grace.
  /**
   * Unpins a slot's key: the generated key signs again and the pinned one
   * verifies through its unit's grace; audited and announced when it signed.
   *
   * @param scopeId - the realm id ('' for the ambient realm)
   * @param useCaseId - the certificate use case
   * @param slot - the slot within it
   * @param requestedBy - optional username for the audit row
   * @returns `pki.unpinKeyPair()`'s answer
   */
  unpinSigningKey(scopeId: string, useCaseId: string, slot: string,
                  requestedBy?: string): Json {
    const { log, pki, audit, realms } = this.deps;
    log.debug("Entering SigningRotation.unpinSigningKey(). " + useCaseId +
              ':' + slot);
    const unit = String(useCaseId) + ':' + String(slot);
    const scope = String(scopeId || '') ||
                  String((realms.current() || {}).id || '');
    const done = pki().unpinKeyPair(scope, useCaseId, slot,
                                    { graceMs: this.graceMs(unit) });
    if (!done.ok || !(done.unpinned || []).length) {
      log.debug("Leaving SigningRotation.unpinSigningKey(). " +
                (done.ok ? 'An old-style pin.' : 'Refused.'));
      return done;
    }
    audit().record({
      action: 'keys.unpin', protocol: 'Keys', channel: 'admin',
      outcome: 'success', realm: scope, username: requestedBy || '',
      summary: 'The pinned ' + unit + ' signing key of the "' + scope +
               '" realm (' + done.unpinned.join(', ') + ') was unpinned',
      detail: { unit: unit, unpinned: done.unpinned, signed: done.signed }
    });
    if (done.signed && pki().pinnedSignersOn(scope)) {
      this.announce(scope, [{ unit: unit, from: done.unpinned[0],
                              to: this.signerKidOf(scope, unit) }],
                    'requested');
    }
    log.debug("Leaving SigningRotation.unpinSigningKey(). Unpinned.");
    return done;
  }

  // In `signing.retire`: drop each unpinned key past its grace (superseding
  // the certificate this service issued it, as for a generated key), and
  // warn — once a day per key — about a pinned certificate near or past its
  // notAfter (STS-PKI-0212, STS-PKI-0213).
  private retirePinned(realmId: string, scope: string, now: number): Json {
    const { log, pki, revocation, audit, config, realms, errorCodes } =
      this.deps;
    log.debug("Entering SigningRotation.retirePinned().");
    let dropped: Json[] = [];
    let warned = 0;
    try {
      dropped = pki().dropRetiredPinnedSigners(scope, now);
    } catch (e) {
      log.debug("Caught in SigningRotation.retirePinned(): " +
                ((e && e.message) || e));
      dropped = [];
    }
    dropped.filter(function (one: Json): boolean {
      return !one.operatorCertificate && !!one.serialHex;
    }).forEach(function (one: Json): void {
      try {
        revocation().revoke(scope, one.useCase, {
          serialHex: one.serialHex, reason: 'superseded',
          subject: one.subject || '',
          note: 'the unpinned ' + one.useCase + ':' + one.slot + ' key ' +
                one.kid + ' passed its grace and was dropped'
        });
      } catch (e) {
        log.debug("Caught in a callback in SigningRotation.retirePinned(): " +
                  ((e && e.message) || e));
      }
    });
    if (dropped.length) {
      audit().record({
        action: 'keys.retire', protocol: 'Keys', channel: 'scheduler',
        outcome: 'success', realm: realmId,
        summary: dropped.length + ' unpinned signing key(s) of the "' +
                 realmId + '" realm dropped after their grace',
        detail: { pinnedDropped: dropped }
      });
    }
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    const days = Number(realms.run(realm, function (): Json {
      return config.value('pki.pinnedSignerExpiryWarningDays');
    }));
    const today = Math.floor(now / DAY_MS);
    const self = this;
    let views: Json[] = [];
    try {
      views = pki().pinnedSignersFor(scope, now);
    } catch (e) {
      log.debug("Caught in SigningRotation.retirePinned(): " +
                ((e && e.message) || e));
      views = [];
    }
    views.filter(function (one: Json): boolean {
      return one.role !== 'retired' && one.daysLeft < days;
    }).forEach(function (one: Json): void {
      const said = scope + '|' + one.kid;
      if (self.pinWarned.get(said) === today) {
        return;
      }
      self.pinWarned.set(said, today);
      warned++;
      if (one.expired) {
        log.error(errorCodes.tag('STS-PKI-0213') + 'signing rotation: the ' +
                  'certificate of the pinned ' + one.unit + ' signing key ' +
                  one.kid + ' of the "' + scope + '" realm EXPIRED at ' +
                  one.notAfter + ', and the key still signs. Relying ' +
                  'parties that check it refuse what it signs. Its ' +
                  'lifecycle is yours: pin a renewed key, or unpin it on ' +
                  '/admin/pki.');
      } else {
        log.warn(errorCodes.tag('STS-PKI-0212') + 'signing rotation: the ' +
                 'certificate of the pinned ' + one.unit + ' signing key ' +
                 one.kid + ' of the "' + scope + '" realm expires at ' +
                 one.notAfter + ' (' + one.daysLeft + ' day(s)). It is ' +
                 'never rotated: pin a renewed key before then, or unpin ' +
                 'it on /admin/pki.');
      }
    });
    log.debug("Leaving SigningRotation.retirePinned(). " + dropped.length +
              " dropped, " + warned + " warned.");
    return { dropped: dropped.length, warned: warned };
  }

  // The two jobs, registered once per process.
  /**
   * Registers `signing.rotate`, `signing.rotate-now`, `signing.retire` and the
   * client-secret expiry job with the scheduler, once per process.
   *
   * @returns true when registered, false when they already were
   */
  registerJobs(): boolean {
    const { log, scheduler } = this.deps;
    log.debug("Entering SigningRotation.registerJobs().");
    const s = scheduler();
    if (s.job(ROTATE_JOB)) {
      log.debug("Leaving SigningRotation.registerJobs(). Already there.");
      return false;
    }
    const self = this;
    s.register({
      id: ROTATE_JOB,
      title: 'Signing key rotation',
      describe: 'Gives every signing unit of the realm a next key, published ' +
                'before it signs anything, and promotes each next key once ' +
                'it has been published for a whole interval ' +
                '(signing.rotationIntervalDays); the key it replaces goes on ' +
                'verifying through its grace.',
      owner: 'common/signing_rotation.ts',
      kind: 'cluster', scope: 'realm', exclusiveGroup: SIGNING_KEYS_GROUP,
      everyMs: function (): number {
        return CHECK_EVERY_MS;
      },
      off: function (): string {
        return self.offReason();
      },
      manual: true,
      run: function (ctx: Json): Promise<Json> {
        return self.rotateDue(ctx.realm, ctx);
      }
    });
    // ROTATE NOW — what `/admin/keys` and `POST /admin-api/keys/rotate`
    // queue (#48). A job of its own rather than a manual run of the one
    // above, because that one is OFF in development mode and this must not
    // be: a rotation by hand is how a development service is made to show
    // one. Manual only; `params` names the units (none meaning every one,
    // the refresh-token keys included).
    s.register({
      id: ROTATE_NOW_JOB,
      title: 'Signing key rotation, by hand',
      describe: 'Rotates the named signing units of the realm — or every ' +
                'one — now: each next key becomes current and the key it ' +
                'replaces is retired, verifying through its grace.',
      owner: 'common/signing_rotation.ts',
      kind: 'cluster', scope: 'realm', exclusiveGroup: SIGNING_KEYS_GROUP,
      manualOnly: true, manual: true,
      // `kid`, `revokedRole`, `retireReason`, `crlReason` and `reason` are
      // `requestRotation()`'s, for a certificate revoked on /admin/pki.
      runParams: ['units', 'emergency', 'confirm'],
      unconfirmed: function (params: Json): Json | null {
        return self.unconfirmed(params);
      },
      run: function (ctx: Json): Promise<Json> {
        const p = ctx.params || {};
        const units = Array.isArray(p.units) && p.units.length ? p.units
          : null;
        // A revocation names its key: the run acts on what that key is
        // when it starts, not on the role it had when it was queued.
        if (p.kid && !p.emergency) {
          return self.rotateForRevokedKey(ctx.realm, p, ctx);
        }
        // A revoked NEXT certificate is replaced, not promoted: promoting
        // would install the key whose certificate was just revoked (#1392).
        // An emergency still wins when both are set.
        if (p.revokedRole === 'next' && !p.emergency) {
          return self.replaceRevokedNext(ctx.realm, {
            units: units, reason: p.reason || 'revoked',
            requestedBy: ctx.requestedBy || '', trigger: ctx.trigger });
        }
        const reason = p.reason ? String(p.reason)
          : (p.emergency ? 'emergency' : 'requested');
        const retireReason = p.retireReason ? String(p.retireReason)
          : (String(p.reason || '') === 'revoked' ? 'revoked' : '');
        return self.rotate(ctx.realm, {
          units: units,
          emergency: !!p.emergency,
          reason: reason,
          retireReason: retireReason,
          requestedBy: ctx.requestedBy || '',
          trigger: ctx.trigger });
      }
    });
    s.register({
      id: RETIRE_JOB,
      title: 'Retired signing key clean-up',
      describe: 'Drops every retired signing key whose grace has passed and ' +
                'supersedes its certificate on its Issuing CA\'s list.',
      owner: 'common/signing_rotation.ts',
      kind: 'cluster', scope: 'realm', exclusiveGroup: SIGNING_KEYS_GROUP,
      everyMs: function (): number {
        return CHECK_EVERY_MS;
      },
      // Retirement follows whatever rotated, so it runs wherever rotation
      // could have — including a development-mode rotation made by hand.
      manual: true,
      run: function (ctx: Json): Json {
        return self.retireDue(ctx.realm, ctx);
      }
    });
    // CLIENT SECRETS (#49 P5, rcbj's answer; per secret since 2026-10-01):
    // the daily warning of secrets expiring within
    // oauth2.clientSecretExpiryWarningDays and of applications whose every
    // secret has expired, and the removal of expired secrets an application
    // holds an unexpired one beside. The act is
    // `applications.sweepClientSecrets()`'s; this is when.
    s.register({
      id: SECRET_EXPIRY_JOB,
      title: 'Client secret expiry',
      describe: 'Checks every client secret of every application: an ' +
                'audit row for an application holding one that expires ' +
                'within oauth2.clientSecretExpiryWarningDays, and for one ' +
                'whose every secret has expired; and removes the expired ' +
                'secrets an application holds an unexpired one beside — ' +
                'never its last, which stays and is refused in product. ' +
                'First it rotates the secret of every application listed ' +
                'in oauth2.clientSecretAutoRotate that expires within ' +
                'oauth2.clientSecretAutoRotateDays.',
      owner: 'common/signing_rotation.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return DAY_MS;
      },
      manual: true,
      // In slices (#704): `sweepClientSecretsInSlices()` unseals a few
      // applications' secrets a turn, not the realm's every one at once.
      run: function (ctx: Json): Promise<Json> {
        return self.deps.applications().sweepClientSecretsInSlices(
          ctx.nowMs()).then(function (done: Json): Json {
          return { expiring: done.expiring.length,
                   expired: done.expired.length,
                   cleared: done.cleared.length,
                   rotated: (done.rotated || []).length,
                   rotationFailed: (done.rotationFailed || []).length };
        });
      }
    });
    log.debug("Leaving SigningRotation.registerJobs().");
    return true;
  }
}

const slot = new InstanceSlot<SigningRotation>(
  'common/signing_rotation',
  () => new SigningRotation(SigningRotation.defaultDeps()),
  function (instance: SigningRotation): void {
    instance.registerJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Signing-key rotation on the scheduler (#42), and its emergency form (#48).
 *
 * A library that registers jobs and no route. The method names below forward
 * to the instance the composition root installs.
 * @namespace
 */
export = {
  SigningRotation: SigningRotation,
  /**
   * Installs the instance the composition root built.
   */
  installInstance: (instance: SigningRotation): void => slot.install(instance),
  /**
   * Names where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  ROTATE_JOB: ROTATE_JOB,
  ROTATE_NOW_JOB: ROTATE_NOW_JOB,
  RETIRE_JOB: RETIRE_JOB,
  rotate: slot.forward('rotate'),
  rotateDue: slot.forward('rotateDue'),
  retireDue: slot.forward('retireDue'),
  intervalMs: slot.forward('intervalMs'),
  graceMs: slot.forward('graceMs'),
  credentialUnit: slot.forward('credentialUnit'),
  unitForAlg: slot.forward('unitForAlg'),
  offReason: slot.forward('offReason'),
  refreshGraceMs: slot.forward('refreshGraceMs'),
  requestRotation: slot.forward('requestRotation'),
  unitNames: slot.forward('unitNames'),
  signingSlotForSerial: slot.forward('signingSlotForSerial'),
  replaceRevokedNext: slot.forward('replaceRevokedNext'),
  rotationView: slot.forward('rotationView'),
  pinSigningKey: slot.forward('pinSigningKey'),
  unpinSigningKey: slot.forward('unpinSigningKey'),
  withdrawSigner: slot.forward('withdrawSigner'),
  withdrawSignerRest: slot.forward('withdrawSignerRest')
};
