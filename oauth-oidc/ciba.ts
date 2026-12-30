// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ciba.ts
//
// ===========================================================================
// OPENID CONNECT CLIENT-INITIATED BACKCHANNEL AUTHENTICATION (CIBA) CORE 1.0
// (#131, 2026-09-23) — THE REQUESTS, THEIR APPROVAL AND THE NOTIFICATIONS.
//
// A client that cannot put a browser in front of the person — a call centre,
// a point of sale — asks this service to authenticate them ELSEWHERE. The
// request names the person by a hint; the person approves it on a device of
// their own; and the client collects tokens by polling, is pinged to collect
// them, or has them pushed. `oauth-oidc/oauth2.ts` owns the two doors — the
// Backchannel Authentication Endpoint (`POST /oauth2/bc-authorize`, section
// 7) and the `urn:openid:params:grant-type:ciba` grant (section 10) — because
// client authentication and token issuance live there; this file owns what
// they share.
//
// rcbj's answers (#131):
//
//   * **THE AUTHENTICATION DEVICE IS THE PORTAL** (section 8): a "Sign-in
//     requests" page (`portal/portal_ciba.ts`) lists the requests waiting
//     for the signed-in person — the client, the scopes, the
//     `binding_message` — with Approve and Deny. Nothing leaves the service
//     to reach the person; a push to a registered device waits for #164.
//   * **ALL THREE DELIVERY MODES** (section 10): poll, ping and push. A ping
//     or a push is a DELIVERY — a persisted row sent once for the cluster
//     under a claimed lease, retried by the `oauth2.ciba-sweep` scheduler job
//     and dead-lettered, back-channel logout's arrangement — through
//     `federation_http.deliverJson()`, so the outbound policy applies to the
//     client's registered notification endpoint as to every address this
//     service sends something to.
//   * **THE APPROVAL IS AS STRONG AS `acr_values` ASKS** (RFC 9470's levels,
//     `step_up.ts`): a live sign-on session is enough unless the request
//     demands more, and then the person signs in again with what it asks
//     before the Approve button takes.
//   * **DEVELOPMENT RELAXES NOTHING**: an unknown hint is `unknown_user_id`
//     and a hint token is verified in both modes. Tests approve through the
//     portal, or through `/admin-api`'s test control, which product closes.
//
// **THE REQUEST IS A ROW** in `oauth2.cibaRequests`, per realm, persisted and
// shared where this service persists what it mints, keyed by its
// `auth_req_id` — 256 random bits, so the id is also the only credential the
// token request needs beside the client's. KEYED BY ITS DIGEST, never by the
// id (#614, `crypto.credentialDigest()`): a poll hashes the `auth_req_id` it
// presents. The row's `key` is that digest, and it is the HANDLE the portal,
// the console and a delivery row name the request by. The id itself stays
// on the row (`authReqId`) only in ping and push mode, and only until the
// notification that has to carry it is queued (sections 10.2 and 10.3, and
// the push ID Token's `urn:openid:params:jwt:claim:auth_req_id`); a poll
// client's row never holds it. `client_notification_token` stays whole: it
// is sent back to the client as a Bearer token. Its states: `pending` →
// `approved` or `denied` → `redeemed`, and `expired` once `expiresAt` passes.
// Redemption is a cluster claim (`oauth.ciba`), so one approval is one token
// response however many nodes are polled; and the person's answer is one too
// (`oauth.ciba-answer`, #2845), so two answers at two nodes are not both
// accepted.
//
// **ABUSE** (sections 12 and 14): a person has at most
// `oauth2.cibaMaxPendingPerPerson` requests waiting, the rest refused
// `access_denied`, so a client cannot fill somebody's page; the page shows
// the client and the binding message so the person can tell whose request it
// is; and only the hinted person sees or answers it.
//
// A LIBRARY (rule 3): it registers no route. It reaches `oauth2.ts` LAZILY,
// once, to mint a push's tokens at the moment of approval.
// ===========================================================================

// WHICH CELL MINTED AN ARTIFACT (#98 D10): a keyed tag appended to what
// this module mints and read where it is presented. A leaf library.
import cellLocator = require('../common/cell_locator');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import clusterClaims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');
import fedHttp = require('../federation/federation_http');
import credentials = require('../common/credentials');
import stsCrypto = require('../common/crypto');
import applications = require('../common/applications');
import outbound = require('./outbound_delivery');
import PolledRequest = require('./polled_request');

type Json = any;

// The two stores. PER TRUST REALM, persisted where minted rows are.
// `expiresAt` (#333): the sweep's rule for a FINISHED request — kept
// RETENTION_MS past its end so a late poll is answered. A PENDING one has
// none: the sweep has to expire it first, which in push mode sends the
// client its `expired_token`, and a row a restart skipped would never be.
const requests = realms.map({
  persist: 'oauth2.cibaRequests',
  retain: 'age',
  // An answer is not undone by a poll at another node (polled_request.ts).
  mergeRow: PolledRequest.merge,
  mergeOnApply: true,
  // An answer, a poll and a redemption edit the held record (#1590).
  editedInPlace: true,
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (record: Json): number | null {
    const ended = Number(record && (record.finishedAt || record.redeemedAt ||
                                     record.expiresAt));
    return record && record.state !== 'pending' && ended > 0
      ? ended + RETENTION_MS : null;
  }
});
// A notification is a row of `outbound_delivery.ts`'s shared queue (#151):
// tombstoned and merged by rank, as every kind's store is.
const deliveries = realms.map({ persist: 'oauth2.cibaDeliveries',
                                tombstone: true,
                                mergeRow: outbound.mergeRow });

/**
 * The CIBA grant type the token endpoint accepts (section 10).
 */
const GRANT_TYPE = 'urn:openid:params:grant-type:ciba';
/**
 * The three token delivery modes: poll, ping and push.
 */
const MODES = Object.freeze(['poll', 'ping', 'push']);
const SWEEP_JOB = 'oauth2.ciba-sweep';
const ATTEMPT_SCOPE = 'oauth.ciba-notify';
const REDEEM_SCOPE = 'oauth.ciba';
// THE PERSON'S ANSWER IS SPENT ONCE ACROSS THE CLUSTER (#2845): a claim in
// this scope, on the request's key, before the answer is recorded.
const ANSWER_SCOPE = 'oauth.ciba-answer';
const ADDRESS_ATTRIBUTE = 'oauthBackchannelClientNotificationEndpoint';
// How long a finished request or delivery is kept, for the console and for
// a late poll to be told what happened rather than "unknown".
import OauthOidcProperties = require('./properties');
const RETENTION_MS = OauthOidcProperties.RETENTION_MS;

interface CibaDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  claims: typeof clusterClaims;
  fedHttp: typeof fedHttp;
  credentials: typeof credentials;
  stsCrypto: typeof stsCrypto;
  now: () => number;
  // A timer for the queue's own retries (`outbound_delivery.ts`).
  later?: (fn: () => void, ms: number) => void;
}

/**
 * OpenID Connect CIBA Core 1.0 (#131): the backchannel authentication requests,
 * the person's approval on the portal, and the ping and push notifications. The
 * two endpoints are `oauth2.ts`'s.
 */
class Ciba {
  /**
   * The CIBA grant type the token endpoint accepts (section 10).
   */
  static readonly GRANT_TYPE = GRANT_TYPE;
  /**
   * The three token delivery modes: poll, ping and push.
   */
  static readonly MODES = MODES;
  // PING AND PUSH ARE A KIND OF THE SHARED OUTBOUND QUEUE (#151): the fence,
  // the merge, retention, the summary line, the audit row and the retry by
  // hand CIBA's own copy of the pattern did not have.
  private readonly outbox: InstanceType<typeof outbound.OutboundDelivery>;

  /**
   * Builds the module from its dependencies, with its notifications as a kind
   * of the shared outbound queue.
   *
   * @param deps - the logger, settings, realms, error codes, audit log, cluster
   *   claims, outbound HTTP, credentials, crypto module, clock and an optional
   *   retry timer
   */
  constructor(private readonly deps: CibaDeps) {
    deps.log.debug("Entering Ciba.constructor().");
    const self = this;
    this.outbox = new outbound.OutboundDelivery({
      label: 'CIBA notification',
      store: deliveries,
      attemptScope: ATTEMPT_SCOPE,
      attribute: ADDRESS_ATTRIBUTE,
      body: 'json',
      settings: {
        attempts: 'oauth2.cibaNotifyAttempts',
        timeoutMs: 'oauth2.cibaNotifyTimeoutMs',
        backoffMs: 'oauth2.cibaNotifyBackoffMs',
        retentionS: 'oauth2.cibaNotifyRetentionS',
        maxRows: 'oauth2.cibaNotifyMaxRows',
        concurrency: 'oauth2.cibaNotifyConcurrency',
        summaryS: 'oauth2.cibaNotifySummaryS'
      },
      codes: {
        outboundOff: 'STS-OAUTH-0708', url: 'STS-OAUTH-0709',
        internal: 'STS-OAUTH-0710', unresolved: 'STS-OAUTH-0711',
        redirect: 'STS-OAUTH-0712', build: 'STS-OAUTH-0713',
        timeout: 'STS-OAUTH-0714', network: 'STS-OAUTH-0715',
        status400: 'STS-OAUTH-0716', status: 'STS-OAUTH-0636',
        deferred: 'STS-OAUTH-0717', stale: 'STS-OAUTH-0718',
        summary: 'STS-OAUTH-0719', sweepFailed: 'STS-OAUTH-0752',
        retry: 'STS-OAUTH-0753'
      },
      deadLetterHint: 'Dead letters are listed on /admin/deliveries and ' +
        'retried from there.',
      prepare: function (row: Json): Promise<Json> {
        return Promise.resolve({ body: row.body,
          headers: { Authorization: 'Bearer ' + row.token } });
      },
      onFinish: function (row: Json, state: string, code: string,
                          why: string): void {
        self.audited(row, state, code, why);
      },
      onRetry: function (row: Json): Json {
        const now = applications.cibaOf(row.clientId);
        if (!now.endpoint) {
          return { problem: row.clientId + ' has no ' +
            'backchannel_client_notification_endpoint now, so a retry ' +
            'would fail the same way.' };
        }
        return { patch: { uri: now.endpoint } };
      },
      viewExtra: function (row: Json): Json {
        return { authReqId: row.authReqId, mode: row.mode,
                 username: row.username || '' };
      },
      searchText: function (row: Json): string {
        return String(row.authReqId || '') + ' ' + String(row.mode || '');
      },
      sweepJob: {
        id: SWEEP_JOB,
        title: 'CIBA sweep',
        describe: 'Attempts every CIBA ping and push that is due, ' +
                  'dead-letters one still pending past ' +
                  'oauth2.cibaNotifyRetentionS, expires backchannel ' +
                  'authentication requests nobody answered in time, and ' +
                  'drops what finished more than an hour ago.',
        owner: 'oauth-oidc/ciba.ts',
        everySetting: 'oauth2.cibaSweepS'
      },
      onSweepRealm: function (): Json {
        return self.sweepRequests();
      }
    }, {
      log: deps.log, config: deps.config, realms: deps.realms,
      errorCodes: deps.errorCodes, fedHttp: deps.fedHttp,
      claims: deps.claims, now: deps.now,
      later: deps.later || outbound.OutboundDelivery.later
    });
    deps.log.debug("Leaving Ciba.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): CibaDeps {
    helpers.log.debug("Entering Ciba.defaultDeps().");
    helpers.log.debug("Leaving Ciba.defaultDeps().");
    return { log: helpers.log, config: config, realms: realms,
             errorCodes: errorCodes, audit: audit, claims: clusterClaims,
             fedHttp: fedHttp, credentials: credentials,
             stsCrypto: stsCrypto, now: Date.now };
  }

  /**
   * Tells whether CIBA is on (`oauth2.ciba`).
   *
   * @returns true when it is on
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Ciba.enabled().");
    log.debug("Leaving Ciba.enabled().");
    return config.value('oauth2.ciba') === true;
  }

  private setting(key: string): number {
    const { log, config } = this.deps;
    log.debug("Entering Ciba.setting(). " + key);
    log.debug("Leaving Ciba.setting().");
    return Number(config.value(key));
  }

  // -------------------------------------------------------------------------
  // THE PERSON'S USER CODE (section 7.1's `user_code`): a secret they set on
  // /portal/ciba, hashed like a password, which a request from a client that
  // registered `backchannel_user_code_parameter` must carry. 4 to 64
  // characters; '' clears it.
  // -------------------------------------------------------------------------
  /**
   * Sets or clears a person's CIBA user code (section 7.1), stored hashed.
   *
   * @param username - the person
   * @param code - 4 to 64 characters, or '' to clear it
   * @returns `{ ok: true, set }`, or `{ ok: false, error }`
   */
  setUserCode(username: unknown, code: unknown): Json {
    const { log, credentials, stsCrypto } = this.deps;
    log.debug("Entering Ciba.setUserCode().");
    const text = String(code || '');
    if (text && (text.length < 4 || text.length > 64)) {
      log.debug("Leaving Ciba.setUserCode(). Wrong length.");
      return { ok: false, error: 'a user code is 4 to 64 characters.' };
    }
    const name = String(username || '');
    const had = !!credentials.readCibaUserCode(name);
    const written = credentials.writeCibaUserCode(name,
      text ? stsCrypto.hashSecret(text) : '');
    // CAEP `credential-change` (#237): the user code is a secret the person
    // chose and a client must present — a `pin` in CAEP 1.0 section 3.3.1's
    // words. This is the only writer (an LDAP write of it is refused), so
    // it is sent here: create, update, or delete when cleared. Clearing a
    // code nobody held changes nothing and sends nothing.
    const change = text ? (had ? 'update' : 'create') : (had ? 'delete' : '');
    if (written && change) {
      try {
        require('../ssf/account_signals').credentialChanged({
          username: name, credentialType: 'pin', changeType: change,
          initiatingEntity: 'user', friendlyName: 'CIBA user code',
          via: 'portal',
          reasonAdmin: name + ' ' + (change === 'create' ? 'set'
            : change === 'update' ? 'changed' : 'cleared') + ' their CIBA ' +
            'user code.',
          reasonUser: 'Your CIBA user code was ' + (change === 'create'
            ? 'set.' : change === 'update' ? 'changed.' : 'cleared.') });
      } catch (e) {
        log.debug("Caught in Ciba.setUserCode(): " + ((e && e.message) || e));
        // No Shared Signals facade in this process; the code is written.
      }
    }
    log.debug("Leaving Ciba.setUserCode(). " + written);
    return written ? { ok: true, set: !!text } :
      { ok: false, error: 'the directory did not store it.' };
  }

  /**
   * Tells whether a person has set a user code.
   *
   * @param username - the person
   * @returns true when one is set
   */
  hasUserCode(username: unknown): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering Ciba.hasUserCode().");
    log.debug("Leaving Ciba.hasUserCode().");
    return !!credentials.readCibaUserCode(String(username || ''));
  }

  /**
   * Checks a presented user code against the person's hash.
   *
   * @param username - the person
   * @param code - the presented user code
   * @returns true when it matches
   */
  userCodeMatches(username: unknown, code: unknown): boolean {
    const { log, credentials, stsCrypto } = this.deps;
    log.debug("Entering Ciba.userCodeMatches().");
    const stored = credentials.readCibaUserCode(String(username || ''));
    let ok = false;
    try {
      ok = !!stored && !!code && stsCrypto.verifySecret(String(code), stored);
    } catch (e) {
      log.debug("Caught in Ciba.userCodeMatches(): " +
                ((e && e.message) || e));
      ok = false;
    }
    log.debug("Leaving Ciba.userCodeMatches(). " + ok);
    return ok;
  }

  // -------------------------------------------------------------------------
  // THE REQUESTS
  // -------------------------------------------------------------------------

  // The digest a request is held under (#614).
  /**
   * Returns the key a request is held under: the digest of its
   * `auth_req_id`.
   *
   * @param id - the `auth_req_id`
   * @returns the key
   */
  static keyOf(id: unknown): string {
    helpers.log.debug("Entering Ciba.keyOf().");
    helpers.log.debug("Leaving Ciba.keyOf().");
    return stsCrypto.credentialDigest(String(id || ''));
  }

  // BY THE `auth_req_id`, OR BY THE ROW'S HANDLE (its `key`, #614). The
  // handle is what the portal and the console name a request by, and every
  // caller of this checks that the request is waiting for the person asking
  // — so a handle answers nothing a person could not answer anyway. The
  // CLIENT's door, `poll()`, takes the `auth_req_id` and nothing else: a
  // digest is never a credential there.
  /**
   * Returns one request by its `auth_req_id` or by its handle.
   *
   * @param id - the `auth_req_id`, or the row's `key`
   * @returns the request row, or null
   */
  get(id: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Ciba.get().");
    const found = requests.get(Ciba.keyOf(id)) ||
                  requests.get(String(id || '')) || null;
    log.debug("Leaving Ciba.get(). " + !!found);
    return found;
  }

  /**
   * Writes a request row back to the realm's store.
   *
   * @param record - the request row
   * @returns the row
   */
  save(record: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Ciba.save(). " + record.state);
    requests.set(String(record.key), record);
    log.debug("Leaving Ciba.save().");
    return record;
  }

  // Every request in the realm that is still waiting for `username`,
  // oldest first; an expired one is marked so on the way past.
  /**
   * Lists every request still waiting for a person, oldest first; an expired
   * one is marked so on the way past.
   *
   * @param username - the hinted person
   * @returns the pending request rows
   */
  pendingFor(username: unknown): Json[] {
    const { log, now } = this.deps;
    log.debug("Entering Ciba.pendingFor(). user=" + username);
    const who = String(username || '').toLowerCase();
    const sub = helpers.subjectForName(who);
    const out: Json[] = [];
    const self = this;
    requests.forEach(function (record: Json) {
      if (record.state === 'pending' && record.expiresAt <= now()) {
        self.expire(record);
        return;
      }
      // One an agent waits for is answered as the approval it is.
      if (record.state === 'pending' && !record.agentApproval &&
          Ciba.isFor(record, who, sub)) {
        out.push(record);
      }
    });
    out.sort(function (a, b) {
      return a.createdAt - b.createdAt;
    });
    log.debug("Leaving Ciba.pendingFor(). " + out.length + ".");
    return out;
  }

  // THE ACKNOWLEDGEMENT'S ROW (section 7.3). `spec` carries what the
  // endpoint checked; the id, the expiry and the interval are made here.
  // Returns { ok, record } or { ok: false, error, code, description }.
  /**
   * Creates the request row an acknowledgement answers (section 7.3), with its
   * id, expiry and interval, within the person's pending limit.
   *
   * @param spec - what the endpoint checked of the request
   * @returns `{ ok: true, record }` — the record a copy carrying the new
   *   `auth_req_id` as `id`, for the acknowledgement; the stored row holds
   *   its digest (#614) — or `{ ok: false, error, code, description }`
   */
  create(spec: Json): Json {
    const { log, now } = this.deps;
    log.debug("Entering Ciba.create(). client=" + spec.clientId);
    // An agent's own client (#3028): the person is not asked to approve
    // what only their delegation could give it.
    const undelegated = require('./agent_renewal').personRefusal(
      String(spec.clientId || ''), String(spec.username || ''));
    if (undelegated) {
      log.debug("Leaving Ciba.create(). No delegation to the agent.");
      return { ok: false, error: 'access_denied', code: undelegated.code,
               description: undelegated.sentence };
    }
    // Approvals have a limit of their own, and are on a page of their own.
    const approval = spec.agentApproval || null;
    const waiting = approval ? 0 : this.pendingFor(spec.username).length;
    if (waiting >= this.setting('oauth2.cibaMaxPendingPerPerson')) {
      log.debug("Leaving Ciba.create(). Too many waiting.");
      return { ok: false, error: 'access_denied', code: 'STS-OAUTH-0635',
               description: 'this person already has ' + waiting +
                 ' sign-in requests waiting, the most ' +
                 'oauth2.cibaMaxPendingPerPerson allows; ask again once ' +
                 'they have answered or those have expired.' };
    }
    const maxExpiry = this.setting('oauth2.cibaMaxExpiryS');
    const asked = Number(spec.requestedExpiry);
    const usual = asked > 0 ? Math.min(Math.floor(asked), maxExpiry) :
      Math.min(this.setting('oauth2.cibaDefaultExpiryS'), maxExpiry);
    // It waits as long as the approval does, and no longer than asked for.
    const expiresIn = approval && approval.waitsMs
      ? Math.max(1, Math.min(asked > 0 ? Math.floor(asked) : Infinity,
                             Math.floor(approval.waitsMs / 1000))) : usual;
    // Stamped with the minting cell (#98 D10): the client polls the cell
    // nearest it, which relays here.
    const id = cellLocator.stamp(stsCrypto.randomBytes(32)
                                   .toString('base64url'));
    const mode = String(spec.mode);
    const record: Json = {
      key: Ciba.keyOf(id),
      // Only where a notification will have to carry it (#614); dropped
      // once that notification is queued.
      ...(mode === 'poll' ? {} : { authReqId: id }),
      state: 'pending',
      clientId: String(spec.clientId),
      clientName: String(spec.clientName || spec.clientId),
      username: String(spec.username),
      // Who that is, whatever they are called when they answer.
      sub: helpers.subjectForName(String(spec.username)),
      scope: String(spec.scope || 'openid'),
      acrValues: (spec.acrValues || []).slice(0),
      bindingMessage: String(spec.bindingMessage || ''),
      // FAPI-CIBA section 5.3 (#142): what the client said about the
      // consumption device, shown to the person beside the binding message.
      requestContext: spec.requestContext && typeof spec.requestContext ===
                      'object' ? spec.requestContext : null,
      // Grant Management (#142): what the grant will be when this request's
      // tokens are claimed — `grant_management.ts`'s plan, or null.
      grantManagement: spec.grantManagement || null,
      mode: mode,
      notificationToken: String(spec.notificationToken || ''),
      notificationEndpoint: String(spec.notificationEndpoint || ''),
      base: String(spec.base || ''),
      createdAt: now(),
      expiresAt: now() + expiresIn * 1000,
      interval: this.setting('oauth2.cibaIntervalS'),
      lastPolledAt: 0,
      approval: null,
      // What an agent asks a person to approve (#3322): the request, the
      // delegation and the session. The approval's own row holds the answer.
      ...(approval ? { agentApproval: approval.ask } : {})
    };
    if (approval && !approval.waitsMs) {
      // A standing approval covers it, or it was approved before.
      record.state = 'approved';
      record.finishedAt = now();
      record.approval = Ciba.answeredElsewhere(now());
    }
    this.save(record);
    if (approval) {
      log.debug("Leaving Ciba.create(). For an approval.");
      return { ok: true, record: Object.assign({}, record, { id: id }),
               stored: record, expiresIn: expiresIn };
    }
    // The person is told where they are (#3322): in the portal they have
    // open, and by mail in a realm that asks for it. Neither throws, and the
    // request waits either way.
    if (!config.value('oauth2.cibaMailPerson')) {
      require('../common/attention').ask([record.username],
                                         'sign-in-request');
    } else {
      require('../common/mail_uses').accessRequested(record.username, {
        client: record.clientName, rights: record.bindingMessage ||
          record.scope,
        expiresMinutes: Math.max(1, Math.floor(expiresIn / 60)),
        dedupKey: 'ciba:' + record.key });
    }
    log.info('ciba: "' + record.clientId + '" asked to authenticate ' +
             record.username + ' (' + record.mode + ', expires in ' +
             expiresIn + ' s).');
    log.debug("Leaving Ciba.create().");
    return { ok: true, record: Object.assign({}, record, { id: id }),
             expiresIn: expiresIn };
  }

  // What a request answered as an agent's approval carries in place of the
  // approving session: that session may be another approver's.
  private static answeredElsewhere(at: number): Json {
    helpers.log.debug("Entering Ciba.answeredElsewhere().");
    helpers.log.debug("Leaving Ciba.answeredElsewhere().");
    return { acr: '', amr: [], authTime: Math.floor(at / 1000),
             sessionId: '' };
  }

  /**
   * Tells the client that waits for an agent's approval that a person
   * answered it. The approval's own claim allowed one answer, so this is
   * called once. Never rejects.
   *
   * @param key - the request's key
   * @param approve - whether it was approved
   * @returns a promise that settles when the notification is queued
   */
  async approvalAnswered(key: string, approve: boolean): Promise<void> {
    const { log, now } = this.deps;
    log.debug("Entering Ciba.approvalAnswered(). " + approve);
    try {
      const record = requests.get(key);
      if (record && record.agentApproval && record.state === 'pending') {
        record.state = approve ? 'approved' : 'denied';
        record.finishedAt = now();
        record.approval = approve ? Ciba.answeredElsewhere(now()) : null;
        this.save(record);
        await this.notifyAnswered(record);
      }
    } catch (e) {
      log.debug("Caught in Ciba.approvalAnswered(): " +
                ((e && (e as Error).message) || e));
      // The answer stands, and the client can still poll or ask again.
    }
    log.debug("Leaving Ciba.approvalAnswered().");
  }

  private expire(record: Json): void {
    const { log } = this.deps;
    log.debug("Entering Ciba.expire().");
    record.state = 'expired';
    record.finishedAt = this.deps.now();
    this.save(record);
    if (record.mode === 'push') {
      this.queue(record, { auth_req_id: record.authReqId,
        error: 'expired_token',
        error_description: 'The person did not answer in time.' });
    } else if (record.mode === 'ping' && record.agentApproval) {
      // An agent that waits for an approval is told that nobody gave one.
      this.queue(record, { auth_req_id: record.authReqId });
    }
    this.forgetId(record);
    log.debug("Leaving Ciba.expire().");
  }

  // The `auth_req_id` leaves the row once nothing will send it again (#614):
  // the notification that carries it is queued, and the delivery row holds
  // it in its body until it is sent.
  private forgetId(record: Json): void {
    const { log } = this.deps;
    log.debug("Entering Ciba.forgetId().");
    if (record.authReqId !== undefined) {
      delete record.authReqId;
      this.save(record);
    }
    log.debug("Leaving Ciba.forgetId().");
  }

  // -------------------------------------------------------------------------
  // THE PERSON'S ANSWER (section 8). `facts` is what the approving session
  // proved: { acr, amr, authTime, sessionId }. Returns { ok, record } or {
  // ok: false, why }. Only the hinted person may answer; only a pending
  // request. `sessionId` is the sign-on session the approval was made on
  // (#239): the tokens are issued ON it, so its end revokes their refresh
  // token as it does every other grant's. Empty for the management API's
  // test control, which approves with no browser.
  // -------------------------------------------------------------------------
  /**
   * Records the person's approval or denial of a pending request (section 8).
   * Only the hinted person may answer.
   *
   * @param id - the `auth_req_id`
   * @param username - the person answering
   * @param approve - true to approve, false to deny
   * @param facts - what the approving session proved: `acr`, `amr`, `authTime`
   *   and `sessionId`
   * @returns a promise of `{ ok: true, record }`, or `{ ok: false, why }`
   *   (`answered` when the request was answered already, at any node)
   */
  async answer(id: unknown, username: unknown, approve: boolean,
               facts?: Json): Promise<Json> {
    const { log, now, claims, errorCodes } = this.deps;
    log.debug("Entering Ciba.answer(). approve=" + approve);
    const found = this.answerable(id, username);
    if (!found.ok) {
      log.debug("Leaving Ciba.answer(). Not answerable.");
      return found;
    }
    // ONE ANSWER PER REQUEST, ACROSS THE CLUSTER (#2845). The state is on a
    // replicated row, so two answers given at two nodes inside the
    // replication window each found it pending and each was told it had
    // worked: a denial answered as accepted after an approval, whose
    // tokens the client may already hold. So the answer is claimed first,
    // for the request's own lifetime, and the second is refused as already
    // answered; a claim store that cannot be asked refuses (fail closed).
    const claimed: Json = await claims.claim({
      scope: ANSWER_SCOPE, value: found.record.key,
      ttlMs: Math.max(0, found.record.expiresAt - now()) + RETENTION_MS });
    if (!claimed.ok) {
      const used = claimed.reason === 'used';
      if (used) {
        log.warn(errorCodes.tag('STS-OAUTH-1032') + 'ciba: an answer to a ' +
                 'request from "' + found.record.clientId + '" was refused: ' +
                 'it was already answered, at this node or another.');
      } else {
        log.error(errorCodes.tag('STS-OAUTH-1033') + 'ciba: whether a ' +
                  'request from "' + found.record.clientId + '" was already ' +
                  'answered could not be asked of the claim store (' +
                  (claimed.why || 'no reason given') + '). Refused.');
      }
      log.debug("Leaving Ciba.answer(). Claimed elsewhere: " +
                claimed.reason);
      return { ok: false, answered: used,
               errorCode: used ? 'STS-OAUTH-1032' : 'STS-OAUTH-1033',
               why: used ? 'this request has already been answered.'
                         : 'the answer could not be recorded; try again.' };
    }
    // An answer that is rolled back can be given again (#1590).
    writeScope.compensate(function () {
      return claims.release(claimed.handle);
    });
    // Read again after the wait: what this process holds is what is saved.
    const again = this.answerable(id, username);
    if (!again.ok) {
      log.debug("Leaving Ciba.answer(). Not answerable after the claim.");
      return again;
    }
    const record = again.record;
    record.state = approve ? 'approved' : 'denied';
    record.finishedAt = now();
    record.approval = approve ? {
      acr: String((facts && facts.acr) || ''),
      amr: (facts && facts.amr) || [],
      authTime: Number(facts && facts.authTime) || Math.floor(now() / 1000),
      sessionId: String((facts && facts.sessionId) || '')
    } : null;
    this.save(record);
    this.deps.audit.record({
      category: 'authentication', action: approve ? 'ciba.approved' :
                                                    'ciba.denied',
      actor: record.username, target: record.clientId,
      outcome: approve ? 'success' : 'refused',
      summary: record.username + (approve ? ' approved' : ' denied') +
               ' a backchannel sign-in request from "' + record.clientId +
               '"',
      detail: { mode: record.mode, scope: record.scope,
                bindingMessage: record.bindingMessage }
    });
    log.debug("Leaving Ciba.answer(). " + record.state);
    return { ok: true, record: record };
  }

  // Whether a request is one person's: by the subject it was made for, and by
  // the name where it was made with none.
  private static isFor(record: Json, name: string, sub: string): boolean {
    helpers.log.debug("Entering Ciba.isFor().");
    const mine = record.sub ? record.sub === sub
      : String(record.username || '').toLowerCase() === name;
    helpers.log.debug("Leaving Ciba.isFor(). " + mine);
    return mine;
  }

  // Whether a person may answer a request now: theirs, and pending. An
  // expired one is marked so on the way.
  private answerable(id: unknown, username: unknown): Json {
    const { log, now } = this.deps;
    log.debug("Entering Ciba.answerable().");
    const record = this.get(id);
    if (!record || record.agentApproval ||
        !Ciba.isFor(record, String(username || '').toLowerCase(),
                    helpers.subjectForName(String(username || '')))) {
      log.debug("Leaving Ciba.answerable(). Not theirs.");
      return { ok: false, why: 'no such sign-in request is waiting for you.' };
    }
    if (record.state === 'pending' && record.expiresAt <= now()) {
      this.expire(record);
    }
    if (record.state !== 'pending') {
      log.debug("Leaving Ciba.answerable(). Not pending.");
      return { ok: false, answered: record.state !== 'expired',
               why: 'this request has already been ' +
               (record.state === 'expired' ? 'left to expire' :
                'answered') + '.' };
    }
    log.debug("Leaving Ciba.answerable().");
    return { ok: true, record: record };
  }

  // THE ANSWER, AND WHAT IT SENDS (sections 10.2 and 10.3): a ping client
  // is told to come for its tokens (or its refusal); a push client is sent
  // its tokens — minted here, at the approval, through `oauth2.ts`, reached
  // lazily because that module requires this one — or the error. A push
  // whose tokens cannot be minted (the issuance policy refused, the person
  // gone) is sent `transaction_failed`. The portal and the management API's
  // test control both answer through this.
  /**
   * Records the answer and sends what it calls for: a ping, or a push carrying
   * tokens minted now (or `transaction_failed` when they cannot be).
   *
   * @param id - the `auth_req_id`
   * @param username - the person answering
   * @param approve - true to approve, false to deny
   * @param facts - what the approving session proved
   * @returns a promise of `answer()`'s result
   */
  async answerAndNotify(id: unknown, username: unknown, approve: boolean,
                        facts?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Ciba.answerAndNotify(). approve=" + approve);
    const answered = await this.answer(id, username, approve, facts);
    if (answered.ok) {
      await this.notifyAnswered(answered.record);
    }
    log.debug("Leaving Ciba.answerAndNotify(). " + answered.ok);
    return answered;
  }

  // What an answered request sends, by its mode. Never rejects.
  /**
   * Queues the notification an answered request's mode calls for. Never
   * rejects.
   *
   * @param record - the answered request
   * @returns a promise that settles when it is queued
   */
  async notifyAnswered(record: Json): Promise<void> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Ciba.notifyAnswered(). " + record.mode);
    const approve = record.state === 'approved';
    if (record.mode === 'ping') {
      this.queue(record, { auth_req_id: record.authReqId });
    } else if (record.mode === 'push' && !approve) {
      this.queue(record, { auth_req_id: record.authReqId,
        error: 'access_denied',
        error_description: 'The person denied the request.' });
    } else if (record.mode === 'push') {
      let tokens: Json = null;
      try {
        tokens = await require('./oauth2').cibaPushTokens(record);
      } catch (e) {
        log.warn(errorCodes.tag('STS-OAUTH-0661') + 'ciba: the tokens for ' +
                 'an approved push to "' + record.clientId + '" could not ' +
                 'be minted: ' + ((e && e.message) || e));
        tokens = null;
      }
      record.state = tokens ? 'redeemed' : 'failed';
      record.redeemedAt = this.deps.now();
      this.save(record);
      this.queue(record, tokens
        ? Object.assign({ auth_req_id: record.authReqId }, tokens)
        : { auth_req_id: record.authReqId, error: 'transaction_failed',
            error_description: 'The tokens could not be issued.' });
    }
    this.forgetId(record);
    log.debug("Leaving Ciba.notifyAnswered(). " + record.state);
  }

  // What a poll finds (section 10.1 / 11): the state, with the interval
  // enforced. Returns { state, record } where state is `pending`,
  // `slow_down`, `approved`, `denied`, `expired`, `redeemed` or `unknown`.
  /**
   * Tells a polling client the state of its request, with the interval enforced
   * (sections 10.1 and 11).
   *
   * @param id - the `auth_req_id`
   * @param clientId - the client polling
   * @returns `{ state, record }`, where state is `pending`, `slow_down`,
   *   `approved`, `denied`, `expired`, `redeemed` or `unknown`
   */
  poll(id: unknown, clientId: unknown): Json {
    const { log, now } = this.deps;
    log.debug("Entering Ciba.poll().");
    // The client's door: the `auth_req_id`, hashed as it is presented, and
    // never a handle (#614).
    const record = requests.get(Ciba.keyOf(id)) || null;
    if (!record || record.clientId !== String(clientId || '')) {
      log.debug("Leaving Ciba.poll(). Unknown.");
      return { state: 'unknown', record: null };
    }
    if (record.state === 'pending' && record.expiresAt <= now()) {
      this.expire(record);
    }
    if (record.state === 'pending' && record.agentApproval) {
      // The approval's own row is what decides, wherever it was answered.
      const answer = require('../common/agent_approvals').answerOf({
        relationshipId: record.agentApproval.relationshipId,
        transactionId: record.agentApproval.transaction.transaction_id });
      if (answer) {
        record.state = answer;
        record.finishedAt = now();
        record.approval = answer === 'approved'
          ? Ciba.answeredElsewhere(now()) : null;
        this.save(record);
      }
    }
    if (record.state !== 'pending') {
      log.debug("Leaving Ciba.poll(). " + record.state);
      return { state: record.state, record: record };
    }
    const since = now() - Number(record.lastPolledAt || 0);
    const tooSoon = record.lastPolledAt &&
      since < Number(record.interval) * 1000;
    if (tooSoon) {
      // Section 11: slow_down, and the interval grows by five seconds for
      // every request after it (RFC 8628 section 3.5's rule).
      record.interval = Number(record.interval) + 5;
    }
    record.lastPolledAt = now();
    this.save(record);
    log.debug("Leaving Ciba.poll(). " + (tooSoon ? 'slow_down' : 'pending'));
    return { state: tooSoon ? 'slow_down' : 'pending', record: record };
  }

  // One token response per approval, cluster-wide.
  /**
   * Claims an approved request's one token response, cluster-wide, and marks it
   * redeemed.
   *
   * @param record - the approved request
   * @returns a promise of true when this caller won the claim
   */
  async redeem(record: Json): Promise<boolean> {
    const { log, claims } = this.deps;
    log.debug("Entering Ciba.redeem().");
    const claimed: Json = await claims.claim({
      scope: REDEEM_SCOPE, value: record.key,
      ttlMs: Math.max(0, record.expiresAt - this.deps.now()) + RETENTION_MS });
    if (!claimed.ok) {
      log.debug("Leaving Ciba.redeem(). " + claimed.reason);
      return false;
    }
    // A redemption that is rolled back can be made again (#1590).
    writeScope.compensate(function () {
      return claims.release(claimed.handle);
    });
    record.state = 'redeemed';
    record.redeemedAt = this.deps.now();
    this.save(record);
    log.debug("Leaving Ciba.redeem().");
    return true;
  }

  // -------------------------------------------------------------------------
  // PING AND PUSH (sections 10.2 and 10.3): a delivery per notification on
  // the shared queue, attempted at once and by the sweep until it lands or
  // is a dead letter.
  // -------------------------------------------------------------------------
  /**
   * Queues a ping or push notification on the shared outbound queue and
   * attempts it at once.
   *
   * @param record - the request it is about
   * @param body - the notification body
   * @returns the delivery row's view
   */
  queue(record: Json, body: Json): Json {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Ciba.queue(). " + record.mode);
    // `authReqId` on a delivery row is the request's KEY, its digest (#614):
    // the console, the audit row and `deliveryViews()` name the request by
    // it, and the id itself is in the body only until it is sent.
    const queued = this.outbox.queue({
      authReqId: record.key, clientId: record.clientId, mode: record.mode,
      uri: record.notificationEndpoint, token: record.notificationToken,
      username: record.username || '', body: body
    });
    this.outbox.dispatch([queued.row]).catch(function (e) {
      log.debug("Caught in Ciba.queue(): " + ((e && e.message) || e));
    });
    log.debug("Leaving Ciba.queue(). " + queued.row.id);
    return self.outbox.view(queued.row);
  }

  // One audit row when a notification finishes, summarised.
  private audited(row: Json, state: string, code: string, why: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering Ciba.audited(). " + state);
    audit.audit({
      action: 'oauth2.ciba.notify',
      outcome: state === 'sent' ? 'success' : 'error',
      errorCode: state === 'sent' ? '' : code,
      summarised: true,
      actor: row.username || '',
      protocol: 'OAuth 2.0 / OIDC',
      channel: 'internal',
      target: row.clientId,
      summary: state === 'sent'
        ? 'the CIBA ' + row.mode + ' for request ' + row.authReqId +
          ' was accepted by ' + row.clientId + ' (HTTP ' + row.status + ')'
        : 'the CIBA ' + row.mode + ' for request ' + row.authReqId +
          ' was not delivered to ' + row.clientId + ' and is a dead ' +
          'letter: ' + why,
      detail: { delivery: row.id, authReqId: row.authReqId, uri: row.uri,
                attempts: String(row.attempts), state: state }
    });
    log.debug("Leaving Ciba.audited().");
  }

  // One attempt of one notification, through the shared queue.
  /**
   * Makes one attempt of one notification, through the shared queue.
   *
   * @param id - the delivery id
   * @returns a promise of the attempt's outcome
   */
  attempt(id: string): Promise<string> {
    const { log, realms } = this.deps;
    log.debug("Entering Ciba.attempt(). " + id);
    log.debug("Leaving Ciba.attempt().");
    return this.outbox.attempt(realms.currentId(), id);
  }

  // An operator's retry of a dead notification (a new generation).
  /**
   * Queues a dead notification again, for an operator, as a new generation.
   *
   * @param id - the delivery id
   * @param actor - who retried it
   * @returns `{ ok: true, row, message }`, or the queue's refusal
   */
  retryDelivery(id: string, actor?: string): Json {
    const { log } = this.deps;
    log.debug("Entering Ciba.retryDelivery(). " + id);
    const done = this.outbox.retry(id, actor || '', 'CIBA notification');
    log.debug("Leaving Ciba.retryDelivery(). " + done.ok);
    return done.ok ? { ok: true, row: this.outbox.view(done.row),
                       message: 'The notification to ' + done.row.clientId +
                         ' was queued again; it is sent after this answer.' }
                   : done;
  }

  // THE SWEEP (the `oauth2.ciba-sweep` job, #49): the shared queue's sweep
  // — due notifications attempted, stale ones dead-lettered, finished ones
  // past retention dropped — and, per realm, `sweepRequests()`.
  /**
   * Runs the `oauth2.ciba-sweep` job: attempts due notifications, dead-letters
   * stale ones, drops finished ones past retention, and expires and drops
   * requests.
   *
   * @returns a promise of the sweep's summary
   */
  sweep(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Ciba.sweep().");
    log.debug("Leaving Ciba.sweep().");
    return this.outbox.sweep();
  }

  // The requests half of a realm's sweep: waiting requests past their
  // expiry expired, and what finished longer ago than an hour dropped.
  private sweepRequests(): Json {
    const { log, now } = this.deps;
    const self = this;
    log.debug("Entering Ciba.sweepRequests().");
    const counts = { expired: 0, dropped: 0 };
    const cut = now() - RETENTION_MS;
    const old: string[] = [];
    requests.forEach(function (record: Json, key: string) {
      if (record.state === 'pending' && record.expiresAt <= now()) {
        self.expire(record);
        counts.expired++;
      } else if (record.state !== 'pending' &&
                 Number(record.finishedAt || record.redeemedAt ||
                        record.expiresAt) < cut) {
        old.push(key);
      }
    });
    old.forEach(function (key) {
      requests.delete(key);
      counts.dropped++;
    });
    log.debug("Leaving Ciba.sweepRequests(). " + JSON.stringify(counts));
    return counts;
  }

  /**
   * Registers the sweep job on the scheduler.
   */
  scheduleSweep(): void {
    const { log } = this.deps;
    log.debug("Entering Ciba.scheduleSweep().");
    this.outbox.scheduleSweep();
    log.debug("Leaving Ciba.scheduleSweep().");
  }

  // The deliveries, for the console and the tests: never the token or the
  // body.
  /**
   * Lists the notification deliveries, never with the token or the body.
   *
   * @param authReqId - only this request's deliveries: its `auth_req_id`
   *   or its handle
   * @returns the delivery views
   */
  deliveryViews(authReqId?: unknown): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Ciba.deliveryViews().");
    const rows = this.outbox.rows({
      where: authReqId === undefined ? undefined : function (row: Json) {
        return row.authReqId === Ciba.keyOf(authReqId) ||
               row.authReqId === String(authReqId);
      }
    }).map(function (row: Json) {
      return self.outbox.view(row);
    });
    log.debug("Leaving Ciba.deliveryViews(). " + rows.length + ".");
    return rows;
  }

  // The shared queue's list and counts, for `/admin/deliveries` (#151).
  /**
   * Lists the shared queue's CIBA rows, for `/admin/deliveries`.
   *
   * @param options - the queue's list options
   * @returns the delivery views
   */
  deliveryRows(options?: Json): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Ciba.deliveryRows().");
    log.debug("Leaving Ciba.deliveryRows().");
    return this.outbox.rows(options).map(function (row: Json) {
      return self.outbox.view(row);
    });
  }

  /**
   * Counts the shared queue's CIBA rows by state.
   *
   * @returns the counts
   */
  deliveryCounts(): Json {
    const { log } = this.deps;
    log.debug("Entering Ciba.deliveryCounts().");
    log.debug("Leaving Ciba.deliveryCounts().");
    return this.outbox.counts();
  }

  // A request as a page or the API shows it: never the notification token.
  /**
   * Shows a request as a page or the API does, without the notification token.
   *
   * @param record - the request row
   * @returns the view
   */
  static view(record: Json): Json {
    helpers.log.debug("Entering Ciba.view().");
    helpers.log.debug("Leaving Ciba.view().");
    // `id` is the handle, the row's key (#614): what the console answers
    // the request by, and never the `auth_req_id`.
    return { id: record.key, state: record.state, clientId: record.clientId,
             clientName: record.clientName, username: record.username,
             scope: record.scope, acrValues: record.acrValues,
             bindingMessage: record.bindingMessage, mode: record.mode,
             createdAt: record.createdAt, expiresAt: record.expiresAt };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). The wire step
// registers the sweep's scheduler job (#49).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Ciba>(
  'oauth-oidc/ciba',
  () => new Ciba(Ciba.defaultDeps()),
  function (instance: Ciba): void {
    instance.scheduleSweep();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * OpenID Connect Client-Initiated Backchannel Authentication (CIBA): the
 * requests, their approval and the notifications.
 *
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  Ciba: Ciba,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: Ciba): void => slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  GRANT_TYPE: GRANT_TYPE,
  MODES: MODES,
  view: Ciba.view,
  enabled: slot.forward('enabled'),
  setUserCode: slot.forward('setUserCode'),
  hasUserCode: slot.forward('hasUserCode'),
  userCodeMatches: slot.forward('userCodeMatches'),
  get: slot.forward('get'),
  pendingFor: slot.forward('pendingFor'),
  create: slot.forward('create'),
  answer: slot.forward('answer'),
  answerAndNotify: slot.forward('answerAndNotify'),
  notifyAnswered: slot.forward('notifyAnswered'),
  approvalAnswered: slot.forward('approvalAnswered'),
  poll: slot.forward('poll'),
  redeem: slot.forward('redeem'),
  queue: slot.forward('queue'),
  attempt: slot.forward('attempt'),
  sweep: slot.forward('sweep'),
  deliveryViews: slot.forward('deliveryViews'),
  deliveryRows: slot.forward('deliveryRows'),
  deliveryCounts: slot.forward('deliveryCounts'),
  retryDelivery: slot.forward('retryDelivery')
};
