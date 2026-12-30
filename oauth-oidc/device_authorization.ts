// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: device_authorization.ts
//
// ===========================================================================
// RFC 8628, THE OAUTH 2.0 DEVICE AUTHORIZATION GRANT (#150, 2026-09-26).
//
// Built inside #150 by rcbj's answer, because OpenID Connect Key Binding
// section 3 binds the device flow's tokens through `c_s256` over the device
// code. A device with no browser (a television, a CLI) asks
// `/oauth2/device_authorization` for a DEVICE CODE and a short USER CODE;
// the person opens `/portal/device` on another device, signs in there, types
// the user code and approves or denies; the device polls the token endpoint
// with the `urn:ietf:params:oauth:grant-type:device_code` grant until it has
// tokens (section 3.4/3.5).
//
// OFF BY DEFAULT (`oauth2.deviceAuthorization`, per realm), for CIBA's
// reason and one of its own: a new way in is something a realm turns on, and
// RFC 8628 section 5.4 describes the phishing a device flow invites — a
// person typing somebody else's user code approves THAT device. The approval
// page names the client and the scopes and requires a click; it never
// approves on the code alone.
//
// THE STORE is `oauth2.deviceCodes`, per realm and persisted: the device
// polls whichever node the balancer picks. `d|<digest of the device_code>`
// holds the record and `u|<digest of the user_code>` the index a person's
// typing is looked up by. BOTH ARE DIGESTS (#614,
// `crypto.credentialDigest()`), computed as a code is minted or presented,
// and the record repeats neither code — it carries the two digests, which
// are what its own keys are made of. The device code is a bearer value for
// its lifetime and nothing here needs it back. The user code is the weaker
// case and is hashed anyway: at about 34.6 bits its SHA-256 is invertible
// offline by trying every code, so the digest keeps it out of a heap
// snapshot or a replicated row as text but is NOT a secret against anybody
// willing to enumerate — what bounds that attack is the code's short
// lifetime and the signed-in click the approval page demands, as before.
// Section 6.1: the user code is eight characters from twenty consonants
// (BCDFGHJKLMNPQRSTVWXZ, about 34.6 bits), shown `XXXX-XXXX` and compared
// with case and hyphens ignored; it lives `oauth2.deviceCodeLifetimeS`, and
// guessing is bounded by that and by the sign-in the page demands. The
// device code is 256 bits. A redemption is claimed once for the cluster,
// and so is the person's answer (#2845).
// The `oauth2.device-code-sweep` job removes what expired or finished.
// ===========================================================================

import stsCrypto = require('../common/crypto');
// WHICH CELL MINTED AN ARTIFACT (#98 D10): a keyed tag appended to what
// this module mints and read where it is presented. A leaf library.
import cellLocator = require('../common/cell_locator');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import loopSlices = require('../common/loop_slices');
import clusterClaims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');
import errorCodes = require('../common/error_codes');

type Json = any;

/**
 * The device code grant type the token endpoint accepts.
 */
const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
/**
 * The scheduler job id that expires and drops device codes.
 */
const SWEEP_JOB = 'oauth2.device-code-sweep';
const REDEEM_SCOPE = 'oauth.device';
// THE PERSON'S ANSWER IS SPENT ONCE ACROSS THE CLUSTER (#2845): a claim in
// this scope, on the device code's digest, before the answer is recorded.
const ANSWER_SCOPE = 'oauth.device-answer';
import OauthOidcProperties = require('./properties');
import PolledRequest = require('./polled_request');
const RETENTION_MS = OauthOidcProperties.RETENTION_MS;
const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

// `expiresAt` (#333): the sweep's rule for a FINISHED `d|` row — kept
// RETENTION_MS past its end, so a late poll hears `expired_token` rather than
// nothing. A PENDING one has none (the sweep marks it expired first), and a
// `u|` row is a bare pointer with none: both fall to `retain: 'age'`.
const codes = realms.map({
  persist: 'oauth2.deviceCodes',
  retain: 'age',
  // An answer is not undone by a poll at another node (polled_request.ts).
  mergeRow: PolledRequest.merge,
  mergeOnApply: true,
  // An answer, a poll and a redemption edit the held row (#1590).
  editedInPlace: true,
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (row: Json): number | null {
    if (!row || typeof row !== 'object' || row.state === 'pending') {
      return null;
    }
    const ended = Number(row.finishedAt || row.redeemedAt || row.expiresAt);
    return ended > 0 ? ended + RETENTION_MS : null;
  }
});

interface DeviceDeps {
  log: typeof helpers.log;
  config: typeof config;
  claims: typeof clusterClaims;
  scheduler: () => Json;
  now: () => number;
}

/**
 * RFC 8628, the OAuth 2.0 Device Authorization Grant (#150): device codes, user
 * codes, the person's answer on `/portal/device`, and the polling.
 */
class DeviceAuthorization {
  /**
   * The device code grant type the token endpoint accepts.
   */
  static readonly GRANT_TYPE = GRANT_TYPE;
  /**
   * The scheduler job id that expires and drops device codes.
   */
  static readonly SWEEP_JOB = SWEEP_JOB;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, settings, cluster claims, scheduler and clock
   */
  constructor(private readonly deps: DeviceDeps) {
    deps.log.debug("Entering DeviceAuthorization.constructor().");
    deps.log.debug("Leaving DeviceAuthorization.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): DeviceDeps {
    helpers.log.debug("Entering DeviceAuthorization.defaultDeps().");
    helpers.log.debug("Leaving DeviceAuthorization.defaultDeps().");
    return {
      log: helpers.log, config: config, claims: clusterClaims,
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  /**
   * Tells whether the device flow is on in the realm
   * (`oauth2.deviceAuthorization`, off by default).
   *
   * @returns true when it is on
   */
  enabled(): boolean {
    this.deps.log.debug("Entering DeviceAuthorization.enabled().");
    this.deps.log.debug("Leaving DeviceAuthorization.enabled().");
    return !!this.deps.config.value('oauth2.deviceAuthorization');
  }

  // `abcd-efgh`, `ABCDEFGH` and ` abcdefgh ` are one code (section 6.1).
  /**
   * Normalises a typed user code: case, spaces and hyphens ignored (section
   * 6.1).
   *
   * @param userCode - the code as typed
   * @returns the normalised code
   */
  static normalize(userCode: Json): string {
    helpers.log.debug("Entering DeviceAuthorization.normalize().");
    helpers.log.debug("Leaving DeviceAuthorization.normalize().");
    return String(userCode || '').toUpperCase().replace(/[^A-Z]/g, '');
  }

  private newUserCode(): string {
    this.deps.log.debug("Entering DeviceAuthorization.newUserCode().");
    let out = '';
    for (let i = 0; i < 8; i++) {
      out += USER_CODE_ALPHABET.charAt(
        stsCrypto.randomInt(0, USER_CODE_ALPHABET.length));
    }
    this.deps.log.debug("Leaving DeviceAuthorization.newUserCode().");
    return out;
  }

  // The digest a code is held under (#614). The user code is normalised
  // first by the caller, so `abcd-efgh` and `ABCDEFGH` hash alike.
  private static keyOf(code: Json): string {
    helpers.log.debug("Entering DeviceAuthorization.keyOf().");
    helpers.log.debug("Leaving DeviceAuthorization.keyOf().");
    return stsCrypto.credentialDigest(String(code || ''));
  }

  private save(record: Json): void {
    this.deps.log.debug("Entering DeviceAuthorization.save().");
    codes.set('d|' + record.deviceKey, record);
    this.deps.log.debug("Leaving DeviceAuthorization.save().");
  }

  // Section 3.1/3.2: a new device authorization for `clientId`.
  /**
   * Creates a device authorization for a client: a 256-bit device code and an
   * eight-character user code (sections 3.1 and 3.2).
   *
   * @param clientId - the client asking
   * @param clientName - its name, shown on the approval page
   * @param scope - the scope requested
   * @param dpopJkt - the DPoP key thumbprint the request was bound to, or ''
   * @param resources - the authorized RFC 8707 resource indicators
   * @returns the new record, with `deviceCode` and `userCode` beside it for
   *   the response — the stored record holds only their digests (#614)
   */
  create(clientId: string, clientName: string, scope: string,
         dpopJkt: string, resources?: string[]): Json {
    const { log, config, now } = this.deps;
    log.debug("Entering DeviceAuthorization.create(). " + clientId);
    let userCode = this.newUserCode();
    for (let i = 0;
         i < 5 && codes.get('u|' + DeviceAuthorization.keyOf(userCode));
         i++) {
      userCode = this.newUserCode();
    }
    const lifetime = Number(config.value('oauth2.deviceCodeLifetimeS'));
    // Stamped with the minting cell (#98 D10): a device polls the cell
    // nearest IT, which relays to this one.
    const deviceCode = cellLocator.stamp(stsCrypto.randomBytes(32)
                                           .toString('base64url'));
    const record = {
      deviceKey: DeviceAuthorization.keyOf(deviceCode),
      userCodeKey: DeviceAuthorization.keyOf(userCode), clientId: clientId,
      clientName: clientName || clientId, scope: scope,
      resources: resources && resources.length ? resources.slice(0)
                                              : undefined,
      dpopJkt: dpopJkt || '', state: 'pending', createdAt: now(),
      expiresAt: now() + lifetime * 1000,
      interval: Number(config.value('oauth2.deviceCodeIntervalS')),
      lastPolledAt: 0, username: '', approval: null
    };
    this.save(record);
    codes.set('u|' + record.userCodeKey, record.deviceKey);
    log.debug("Leaving DeviceAuthorization.create().");
    return Object.assign({}, record, { deviceCode: deviceCode,
                                       userCode: userCode });
  }

  // The pending request a person's typed user code names, or null.
  /**
   * Finds the pending request a typed user code names.
   *
   * @param typed - the user code as typed
   * @returns the pending record, with the normalised `userCode` the person
   *   typed beside it for the page (the store holds only its digest), or
   *   null
   */
  byUserCode(typed: Json): Json {
    const { log, now } = this.deps;
    log.debug("Entering DeviceAuthorization.byUserCode().");
    // Normalised, THEN hashed (#614): section 6.1's leniency is applied to
    // what was typed, and the digest of the canonical form is the key.
    const userCode = DeviceAuthorization.normalize(typed);
    const deviceKey = codes.get('u|' + DeviceAuthorization.keyOf(userCode));
    const record = deviceKey ? codes.get('d|' + deviceKey) : null;
    const live = record && record.state === 'pending' &&
                 record.expiresAt > now() ? record : null;
    log.debug("Leaving DeviceAuthorization.byUserCode(). " +
              (live ? 'Found.' : 'None.'));
    return live ? Object.assign({}, live, { userCode: userCode }) : null;
  }

  // The person's answer on /portal/device, with what their session proved.
  /**
   * Records a person's approval or denial on `/portal/device`.
   *
   * @param typed - the user code as typed
   * @param username - the person answering
   * @param approve - true to approve, false to deny
   * @param approval - what the person's session proved
   * @returns a promise of `{ ok: true, record }`, or `{ ok: false, why }`
   *   (`answered` when the request was answered already, at any node)
   */
  async answer(typed: Json, username: string, approve: boolean,
               approval: Json): Promise<Json> {
    const { log, now, claims } = this.deps;
    log.debug("Entering DeviceAuthorization.answer().");
    const found = this.byUserCode(typed);
    if (!found) {
      log.debug("Leaving DeviceAuthorization.answer(). None.");
      return { ok: false, why: 'no pending sign-in has that code; it may ' +
               'have expired — start again on the device' };
    }
    // An agent's own client (#3028): a person's approval is no delegation.
    // Saying no stays possible.
    const undelegated = approve ? require('./agent_renewal').personRefusal(
      String(found.clientId || ''), String(username || '')) : null;
    if (undelegated) {
      log.debug("Leaving DeviceAuthorization.answer(). No delegation.");
      return { ok: false, errorCode: undelegated.code,
               why: undelegated.sentence };
    }
    // ONE ANSWER PER DEVICE CODE, ACROSS THE CLUSTER (#2845): two answers
    // given at two nodes inside the replication window each found the code
    // pending and each was told it had worked. So the answer is claimed
    // first, for the code's own lifetime; the second is refused as already
    // answered, and a claim store that cannot be asked refuses.
    const claimed: Json = await claims.claim({
      scope: ANSWER_SCOPE, value: found.deviceKey,
      ttlMs: Math.max(0, found.expiresAt - now()) + RETENTION_MS });
    if (!claimed.ok) {
      const used = claimed.reason === 'used';
      if (used) {
        log.warn(errorCodes.tag('STS-OAUTH-1032') + 'device authorization: ' +
                 'an answer for "' + found.clientId + '" was refused: the ' +
                 'code was already answered, at this node or another.');
      } else {
        log.error(errorCodes.tag('STS-OAUTH-1033') + 'device ' +
                  'authorization: whether a code for "' + found.clientId +
                  '" was already answered could not be asked of the claim ' +
                  'store (' + (claimed.why || 'no reason given') + '). ' +
                  'Refused.');
      }
      log.debug("Leaving DeviceAuthorization.answer(). Claimed elsewhere: " +
                claimed.reason);
      return { ok: false, answered: used,
               errorCode: used ? 'STS-OAUTH-1032' : 'STS-OAUTH-1033',
               why: used ? 'that sign-in has already been answered'
                         : 'the answer could not be recorded; try again' };
    }
    // An answer that is rolled back can be given again (#1590).
    writeScope.compensate(function () {
      return claims.release(claimed.handle);
    });
    // The stored record, not the copy carrying the typed code: what is
    // saved back must hold only the digests (#614). Read after the wait.
    const record = codes.get('d|' + found.deviceKey);
    if (!record || record.state !== 'pending' || record.expiresAt <= now()) {
      log.debug("Leaving DeviceAuthorization.answer(). Not pending now.");
      return { ok: false, answered: !!record && record.state !== 'pending' &&
                                    record.state !== 'expired',
               why: 'no pending sign-in has that code; it may have expired ' +
                    '— start again on the device' };
    }
    record.state = approve ? 'approved' : 'denied';
    record.username = String(username);
    // Who that is, whatever they are called when the device collects.
    record.sub = helpers.subjectForName(String(username));
    record.approval = approve ? approval : null;
    record.finishedAt = now();
    this.save(record);
    codes.delete('u|' + record.userCodeKey);
    log.debug("Leaving DeviceAuthorization.answer(). " + record.state);
    return { ok: true, record: record };
  }

  // Section 3.5: what a poll finds — pending, slow_down, approved, denied,
  // expired, redeemed or unknown — with the interval enforced.
  /**
   * Tells a polling device the state of its request, with the interval enforced
   * (section 3.5).
   *
   * @param deviceCode - the device code
   * @param clientId - the client polling
   * @returns the state (`pending`, `slow_down`, `approved`, `denied`,
   *   `expired`, `redeemed` or `unknown`) and the record
   */
  poll(deviceCode: Json, clientId: Json): Json {
    const { log, now } = this.deps;
    log.debug("Entering DeviceAuthorization.poll().");
    // Hashed as it is presented (#614).
    const record = codes.get('d|' + DeviceAuthorization.keyOf(deviceCode));
    if (!record || record.clientId !== String(clientId || '')) {
      log.debug("Leaving DeviceAuthorization.poll(). Unknown.");
      return { state: 'unknown', record: null };
    }
    if (record.state === 'pending' && record.expiresAt <= now()) {
      record.state = 'expired';
      record.finishedAt = now();
      this.save(record);
    }
    if (record.state !== 'pending') {
      log.debug("Leaving DeviceAuthorization.poll(). " + record.state);
      return { state: record.state, record: record };
    }
    const tooSoon = record.lastPolledAt &&
      now() - Number(record.lastPolledAt) < Number(record.interval) * 1000;
    if (tooSoon) {
      // Section 3.5: "the interval MUST be increased by 5 seconds for this
      // and all subsequent requests".
      record.interval = Number(record.interval) + 5;
    }
    record.lastPolledAt = now();
    this.save(record);
    log.debug("Leaving DeviceAuthorization.poll(). " +
              (tooSoon ? 'slow_down' : 'pending'));
    return { state: tooSoon ? 'slow_down' : 'pending', record: record };
  }

  // One token response per approval, cluster-wide.
  /**
   * Claims an approved request's one token response, cluster-wide, and marks it
   * redeemed.
   *
   * @param record - the approved record
   * @returns a promise of true when this caller won the claim
   */
  async redeem(record: Json): Promise<boolean> {
    const { log, claims, now } = this.deps;
    log.debug("Entering DeviceAuthorization.redeem().");
    const claimed: Json = await claims.claim({
      // The digest: the claim hashes again on its own, and the record no
      // longer holds the code (#614).
      scope: REDEEM_SCOPE, value: record.deviceKey,
      ttlMs: Math.max(0, record.expiresAt - now()) + RETENTION_MS });
    if (!claimed.ok) {
      log.debug("Leaving DeviceAuthorization.redeem(). " + claimed.reason);
      return false;
    }
    // A redemption that is rolled back can be made again (#1590).
    writeScope.compensate(function () {
      return claims.release(claimed.handle);
    });
    record.state = 'redeemed';
    record.redeemedAt = now();
    this.save(record);
    log.debug("Leaving DeviceAuthorization.redeem().");
    return true;
  }

  // The scheduler job (#49): expire what nobody answered and drop what
  // finished an hour ago.
  /**
   * Expires what nobody answered and drops what finished an hour ago. The
   * scheduler job's body.
   *
   * In slices, a turn of the event loop between them (#704,
   * `common/loop_slices.js`); the deletes follow the walk, as before.
   *
   * @returns a promise of `{ summary }` for the scheduler
   */
  async sweep(): Promise<Json> {
    const { log, now } = this.deps;
    log.debug("Entering DeviceAuthorization.sweep().");
    const gone: string[] = [];
    let expired = 0;
    const self = this;
    await loopSlices.walkInSlices(codes.realmMap(),
      function (row: Json, key: string): void {
        if (key.indexOf('d|') !== 0 || !row) {
          return;
        }
        if (row.state === 'pending' && row.expiresAt <= now()) {
          row.state = 'expired';
          row.finishedAt = now();
          self.save(row);
          gone.push('u|' + row.userCodeKey);
          expired++;
        } else if (row.state !== 'pending' &&
                   Number(row.finishedAt || row.redeemedAt ||
                          row.expiresAt) < now() - RETENTION_MS) {
          gone.push(key);
          gone.push('u|' + row.userCodeKey);
        }
      });
    gone.forEach(function (key: string): void {
      codes.delete(key);
    });
    log.debug("Leaving DeviceAuthorization.sweep().");
    return { summary: expired + ' device code(s) expired, ' + gone.length +
             ' row(s) removed' };
  }

  /**
   * Registers the sweep job on the scheduler, once.
   */
  scheduleJobs(): void {
    const { log, scheduler } = this.deps;
    const self = this;
    log.debug("Entering DeviceAuthorization.scheduleJobs().");
    const s = scheduler();
    if (s.job(SWEEP_JOB)) {
      log.debug("Leaving DeviceAuthorization.scheduleJobs(). Registered.");
      return;
    }
    s.register({
      id: SWEEP_JOB,
      title: 'Device authorization: expired codes',
      describe: 'Expires RFC 8628 device codes nobody approved in time, and ' +
                'removes those that finished more than an hour ago (#150).',
      owner: 'oauth-oidc/device_authorization.ts',
      kind: 'cluster', scope: 'realm', everyMs: function (): number {
        return 300000;
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.sweep();
      }
    });
    log.debug("Leaving DeviceAuthorization.scheduleJobs(). Registered now.");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<DeviceAuthorization>(
  'oauth-oidc/device_authorization',
  () => new DeviceAuthorization(DeviceAuthorization.defaultDeps()),
  function (instance: DeviceAuthorization): void {
    instance.scheduleJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * RFC 8628, the OAuth 2.0 Device Authorization Grant.
 *
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  DeviceAuthorization: DeviceAuthorization,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: DeviceAuthorization): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  GRANT_TYPE: GRANT_TYPE,
  SWEEP_JOB: SWEEP_JOB,
  normalize: DeviceAuthorization.normalize,
  enabled: slot.forward('enabled'),
  create: slot.forward('create'),
  byUserCode: slot.forward('byUserCode'),
  answer: slot.forward('answer'),
  poll: slot.forward('poll'),
  redeem: slot.forward('redeem'),
  sweep: slot.forward('sweep')
};
