// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_transmitters.ts
//
// ===========================================================================
// A FEDERATION PARTNER'S SHARED SIGNALS (#373, #374, 2026-10-01) — Shared
// Signals Framework 1.0 with this realm as the RECEIVER.
//
// #153 built this as a register of its own (`ssf.foreignTransmitters`) that
// had to name a federation relationship to map subjects. rcbj's call on #373:
// a foreign transmitter is a federation partner in spirit — a party that asks
// this service for nothing and makes statements about people who sign in
// through it — so it is CONFIGURED ON THE RELATIONSHIP (`fedSignals*`,
// `federation/federation.js`) and this module keeps only what is MINTED: the
// discovered configuration, the stream at the partner, the push secret's
// digest, verification, the inbox and the account locks. #374 added the
// partner that signs nobody in — an MDM, an EDR, an HR feed — as a sixth
// relationship protocol, `ssf`.
//
// **1. ONLY A RELATIONSHIP AN ADMINISTRATOR CONFIGURED.** The issuer is
// `fedSignalsIssuer`, else `fedPeer`; its `/.well-known/ssf-configuration`
// (SSF 1.0 section 7; the path inserted before the issuer's own, as RFC 8414
// does) must name it, and every address dialled afterwards comes from that
// document, through `federation_http.fetchPublished()` — in product a
// private address dialled and pinned when
// security.outboundAllowedHosts admits it, a literal public IP or cloud
// metadata address refused, no redirect, a cap. That
// is the fifteenth row of root CLAUDE.md's "Dial a URL" index. Nothing is
// received unless the relationship is enabled AND its signals are.
//
// **2. A STREAM AT THE PARTNER, AND BOTH DELIVERIES.** This realm creates,
// reads, updates, replaces and deletes its stream at the configuration
// endpoint (section 8.1.1), reads and sets its status, adds and removes
// subjects and asks for verification, with an access token from client
// credentials (falling back to the sign-in relationship's own client; asked
// for again once when the partner answers 401) or a bearer the administrator
// pasted, both sealed on the entry. POLL (RFC 8936) is the `ssf.foreign-poll`
// cluster job, per realm, acknowledging what it received on the next request;
// PUSH (RFC 8935) is `POST /federation/signals/{id}`, authenticated by the
// authorization header this realm gave the partner when it created (or
// last replaced) the stream (kept only as its digest, compared in constant
// time).
//
// **3. NOTHING ACTS ON A SET UNLESS IT VERIFIED** (#117's rule): the
// signature against the keys at the configuration document's `jwks_uri` (the
// algorithms named, never taken from the token), `typ` secevent+jwt, `iss`
// the partner's SSF issuer, `aud` the stream's, a `jti` never seen before. In
// product an unverified SET is refused (`mode.refusesUnverifiedSignals()`);
// in development it is recorded and acted on in no way. What a verified one
// leads to is the `signal-response` policy's decision, asked with the surface
// `federation:<id>` and the relationship KIND:
//
//   * a SIGN-IN partner (#373): end the sessions IT started for the person
//     (the one a complex subject's session names, else every one), as its
//     own sign-out does (#167); block its sign-ins of the person on
//     account-disabled (`federation/federation_blocks.ts`) and lift that on
//     account-enabled. A local sign-in and other partners are untouched.
//   * a SIGNALS-ONLY partner (#374): recorded, and nothing more, by default;
//     a global sign-out and an account lock exist for a policy to permit.
//   * either: a device's compliance (`device-compliance-change`) is set.
//
// Development only RECORDS what it would do unless
// `ssf.actOnSignalsInDevelopment` is on (`mode.observesSignalsOnly()`) — the
// device's compliance included.
//
// **4. A FOREIGN SUBJECT IS A LOCAL PERSON THROUGH THE RELATIONSHIP.** A
// sign-in partner's `iss_sub` subject (its issuer being fedPeer or the SSF
// issuer) is the ONE person whose `federationLink` holds
// `<id> <fedPeer> <sub>` — the identifier that partner signs them in with,
// which for SAML is the persistent NameID. A signals-only partner's links are
// written by an administrator: `<id> <iss> <sub>` for an iss_sub subject,
// `<id> opaque <id>` for an opaque one. An `email` subject matches only where
// `fedSignalEmailMatch` is on. Anything else — no link, two people — is
// recorded and acts on nobody.
//
// A LIBRARY with one route of its own (the push endpoint); its acts are the
// relationship's (`admin-core/admin_actions.ts`'s federationAction) and its
// report is Monitoring → Shared Signals from partners
// (`ssf_transmitters_admin.ts`).
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import mode = require('../common/mode');
import stsCrypto = require('../common/crypto');
import fedBlocks = require('../federation/federation_blocks');
// The shapes of what this realm sends to and receives from a partner
// (#1579): a leaf.
import SsfModel = require('./ssf_model');
import ssfEvents = require('./ssf_events');
import HttpStatus = require('../common/http_status');
import writeScope = require('../persistence/write_scope');
import clusterClaims = require('../cluster/cluster_claims');
import remoteIntents = require('../persistence/remote_intents');
import owedSignals = require('./owed_signals');

type Json = any;
type Req = import('express').Request;
type Res = import('express').Response;

/**
 * The scheduler job that polls every relationship with a poll stream,
 * `ssf.foreign-poll`.
 */
const AGENT_COMPROMISED = ssfEvents.AGENT_RUNTIME_COMPROMISED;
const POLL_JOB = 'ssf.foreign-poll';
const PUSH = 'urn:ietf:rfc:8935';
const POLL = 'urn:ietf:rfc:8936';
const SET_TYPES = ['secevent+jwt', 'application/secevent+jwt'];
const CAEP_PREFIX = 'https://schemas.openid.net/secevent/caep/event-type/';
const RISC_PREFIX = 'https://schemas.openid.net/secevent/risc/event-type/';
const SSF_PREFIX = 'https://schemas.openid.net/secevent/ssf/event-type/';
// The push route's prefix: `federation.js`'s PATHS.signals, spelled here so
// this module needs the register only lazily.
const PUSH_PATH = '/federation/signals';

/**
 * The acts on a relationship's signals, as `federationAction()` names them.
 */
const ACTIONS = ['signals-discover', 'signals-create-stream',
  'signals-read-stream', 'signals-update-stream', 'signals-replace-stream',
  'signals-delete-stream', 'signals-read-status', 'signals-set-status',
  'signals-add-subject', 'signals-remove-subject', 'signals-verify',
  'signals-poll-now', 'signals-unblock'];

// Per realm and persisted, keyed by the relationship: the stream's state; what
// arrived (which is also the jti history); and which account lock a
// signals-only partner's event put on whom. The relationship's own
// CONFIGURATION is on its entry, never copied here.
//
// A STREAM'S STATE IS MERGED FIELD BY FIELD (#1590). It was written whole,
// from a stream act that had awaited the partner and from every push and
// poll, so a node that had not yet heard of a rotated push secret, or of a
// deleted stream, wrote its older copy back and the later flush stood: the
// old secret was accepted again. Now `save()` applies only the fields its
// caller changed since it read the state (`stateOf()` keeps what it read),
// onto the row as held NOW, each with a stamp (`at`), and the counts as the
// increments they are; two nodes' copies are merged by the newer stamp per
// field and the larger count (`mergeStreams()`). A forgotten relationship
// leaves a marker, not a delete, so a late write merges into it; the poll
// job purges markers a day old.
const streams = realms.map({
  persist: 'ssf.relationshipStreams',
  mergeRow: function (mine: Json, theirs: Json): Json {
    return SsfTransmitters.mergeStreams(mine, theirs);
  },
  mergeOnApply: true
});

// What `stateOf()` read, per copy it handed out: each field's JSON, so
// `save()` writes only what the caller changed. Held beside the copy, not
// on it, so it is never stored.
const READ = new WeakMap<object, Json>();

// The members `save()` and the merge treat as bookkeeping, not fields.
const BOOKKEEPING = ['at', 'counts', 'countsByEpoch', 'updatedAt'];
const inbox = realms.map({ persist: 'ssf.relationshipInbox' });
const locks = realms.map({ persist: 'ssf.relationshipLocks' });

// ---------------------------------------------------------------------------
// THE STREAM AT THE PARTNER IS CHANGED BETWEEN TWO UNITS (#1590; rcbj,
// 2026-12-16). No rollback here takes back a stream made, replaced, paused or
// deleted there, so each of those acts commits an intent first, is sent with
// no unit open, and is settled in a unit of its own
// (`persistence/remote_intents.js`). A result that could not be recorded is
// put right by `recoverStream()`, at once or by the
// `persistence.remote-compensate` job: a stream made is deleted, a change is
// put back to what this realm still holds, and a deletion, which nothing can
// put back, is finished. The three share a LANE, so one relationship's
// stream is changed by one act at a time, across nodes.
//
// Adding or removing a SUBJECT and asking for a VERIFICATION are sent with no
// unit open and no intent: this realm records neither, so there is nothing
// the two sides could disagree about, and each may be asked for again. A POLL
// is the same, round by round: what a round received is committed before the
// next one acknowledges it, so no event is acknowledged and then lost.
// ---------------------------------------------------------------------------
const STREAM_LANE = 'ssf.stream';
const CREATE_INTENT = 'ssf.create-stream';
const CHANGE_INTENT = 'ssf.change-stream';
const DELETE_INTENT = 'ssf.delete-stream';
// The acts sent with no unit open and nothing to undo.
const PLAIN_WRITES = ['add-subject', 'remove-subject', 'verify'];

// Access tokens, per process and short-lived: `<realm>|<id>|<client>` →
// { token, until }. A process that has none asks again; nothing is lost.
const tokens = new Map<string, Json>();

// ---------------------------------------------------------------------------
// ONE POLL OF A STREAM AT A TIME (GitHub Actions run #493, 2026-11-18).
//
// Two pollers reach a relationship's stream: the `ssf.foreign-poll` job, every
// `ssf.foreignPollS`, and an administrator's `signals-poll-now`. Nothing kept
// them apart, so a job run that fell inside a poll-now overlapped it at the
// partner. The conformance suite's CAEP interoperability module (release
// v5.3.1, poll delivery) answers the acknowledgement of its verification
// event by generating the profile's events, a second's wait inside that very
// request; a second poll arriving in that second left the module holding
// six SETs it never handed anybody — reproduced against the suite's own
// image with a second poller 30, 300 and 900 ms behind the first, and at 0
// and 5 ms the module died of a NullPointerException. Run #493's
// `rx-caep-poll` stopped exactly there: one SET (the verification) arrived,
// the session-revoked never did, and the module timed out WAITING.
//
// RFC 8936 does not forbid a receiver two polls of one stream, but nothing
// is gained by them and a partner may well keep one conversation per stream
// (acknowledgements ride on the NEXT request). So a poll waits for the one
// before it:
//
//   * IN THIS PROCESS, strictly: `polling` chains the polls of one
//     `<realm>|<relationship>`, so the second starts when the first ends.
//   * ACROSS PROCESSES (a request worker's poll-now beside the job on
//     another), as far as the shared store carries it: a poll marks the
//     stream row `pollingBy` (this isolate's `POLLER`) until `pollingUntil`,
//     and clears it when it ends. The job SKIPS a stream another process is
//     polling — its next run polls it — and a poll-now WAITS for that mark
//     to clear or expire. The mark is bounded by what one poll may take, so
//     a process that died mid-poll holds nobody up for longer than that.
// ---------------------------------------------------------------------------
const polling = new Map<string, Promise<void>>();
const POLLER = stsCrypto.randomBytes(8).toString('hex');
// How often a poll-now looks again at another process's mark.
import SsfProperties = require('./properties');
const POLL_MARK_RECHECK_MS = SsfProperties.POLL_MARK_RECHECK_MS;

// The claims one SET takes (`receive()`): while it is acted on, and after.
const SET_HANDLING = 'ssf.partner-set-handling';
const SET_DONE = 'ssf.partner-set-done';
// A relationship's name among the receivers of `owed_signals.ts`.
const FEDERATION = 'federation:';
// What a row says of an event nobody could decide on yet.
const NOT_YET = 'not decided yet';

interface TransmittersDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  mode: typeof mode;
  blocks: typeof fedBlocks;
  clusterClaims: typeof clusterClaims;
  now: () => number;
  // Lazily, each: the outbound door, the key cache, the federation register,
  // the links, the policy, the sign-out, the sessions, the account lock, the
  // device register, this service's own streams and the applications.
  fedHttp: () => Json;
  jwks: () => Json;
  federation: () => Json;
  links: () => Json;
  signalPep: () => Json;
  logout: () => Json;
  authn: () => Json;
  accountState: () => Json;
  devices: () => Json;
  agents: () => Json;
  agentFacts: () => Json;
  ownStreams: () => Json;
  applications: () => Json;
}

/**
 * This realm as the receiver of its federation partners' Shared Signals:
 * discovery, the stream at the partner, poll and push delivery,
 * verification, and what a verified SET leads to.
 *
 * Configuration is the relationship's (`fedSignals*`); this keeps what is
 * minted. A SET is acted on only when it verified, and then only as the
 * `signal-response` policy permits.
 */
class SsfTransmitters {
  /**
   * The poll job's id; the module's `POLL_JOB`.
   */
  static readonly POLL_JOB = POLL_JOB;
  /**
   * The acts `act()` takes.
   */
  static readonly ACTIONS = ACTIONS;
  /**
   * Where a partner pushes, the relationship's id after it.
   */
  static readonly PUSH_PATH = PUSH_PATH;

  /**
   * Builds the receiver from its dependencies.
   *
   * @param deps - the modules it reads, from `SsfTransmitters.defaultDeps()`
   * or the composition root
   */
  constructor(private readonly deps: TransmittersDeps) {
    deps.log.debug("Entering SsfTransmitters.constructor().");
    deps.log.debug("Leaving SsfTransmitters.constructor().");
  }

  /**
   * Returns the real modules the receiver depends on, as the composition root
   * passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): TransmittersDeps {
    helpers.log.debug("Entering SsfTransmitters.defaultDeps().");
    helpers.log.debug("Leaving SsfTransmitters.defaultDeps().");
    return {
      log: helpers.log, config: config, realms: realms,
      errorCodes: errorCodes, audit: audit, mode: mode, blocks: fedBlocks,
      clusterClaims: clusterClaims,
      now: function (): number {
        return Date.now();
      },
      fedHttp: function (): Json {
        return require('../federation/federation_http');
      },
      jwks: function (): Json {
        return require('../oauth-oidc/client_jwks');
      },
      federation: function (): Json {
        return require('../federation/federation');
      },
      links: function (): Json {
        return require('../federation/federation_links');
      },
      signalPep: function (): Json {
        return require('../xacml/xacml_signal_pep');
      },
      logout: function (): Json {
        const found = require.cache[require.resolve('../logout/logout')];
        return found ? found.exports : null;
      },
      authn: function (): Json {
        return require('../authn/authn');
      },
      accountState: function (): Json {
        return require('../common/account_state');
      },
      agents: function (): Json {
        return require('../common/agents');
      },
      agentFacts: function (): Json {
        return require('../risk/agent_facts');
      },
      devices: function (): Json {
        return require('../common/devices');
      },
      ownStreams: function (): Json {
        return require('./ssf_streams');
      },
      applications: function (): Json {
        return require('../common/applications');
      }
    };
  }

  private setting(key: string): number {
    const { log, config } = this.deps;
    log.debug("Entering SsfTransmitters.setting(). " + key);
    log.debug("Leaving SsfTransmitters.setting().");
    return Number(config.value(key));
  }

  /**
   * Returns the SHA-256 digest of a text, base64url, as a push authorization
   * header is kept.
   *
   * @param text - the text
   * @returns the digest
   */
  static digest(text: string): string {
    helpers.log.debug("Entering SsfTransmitters.digest().");
    helpers.log.debug("Leaving SsfTransmitters.digest().");
    // The one credential digest (#614); the same SHA-256 it always was.
    return stsCrypto.credentialDigest(String(text));
  }

  // SSF 1.0 section 7: the configuration document's address for an issuer —
  // `/.well-known/ssf-configuration` inserted before the issuer's path.
  /**
   * Returns an issuer's SSF configuration address (SSF 1.0 section 7):
   * `/.well-known/ssf-configuration` inserted before the issuer's path.
   *
   * @param issuer - the issuer
   * @returns the URL
   * @throws when the issuer is not a URL
   */
  static discoveryUrlFor(issuer: string): string {
    helpers.log.debug("Entering SsfTransmitters.discoveryUrlFor().");
    const u = new URL(String(issuer));
    const path = u.pathname.replace(/\/+$/, '');
    helpers.log.debug("Leaving SsfTransmitters.discoveryUrlFor().");
    return u.origin + '/.well-known/ssf-configuration' +
      (path && path !== '/' ? path : '');
  }

  // -------------------------------------------------------------------------
  // THE MINTED STATE, keyed by the relationship.
  // -------------------------------------------------------------------------
  /**
   * Returns a copy of a relationship's stream state in the ambient realm. A
   * forgotten relationship's marker reads as itself (`deleted`, `state`
   * `forgotten`), so a save from it changes only what its caller changed.
   *
   * @param fedId - the relationship
   * @returns the state, or a fresh one when there is none
   */
  stateOf(fedId: string): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.stateOf().");
    const held = streams.get(String(fedId || ''));
    log.debug("Leaving SsfTransmitters.stateOf(). " + !!held);
    if (!held) {
      return this.freshState(fedId);
    }
    // A DEEP copy: the caller's edits never reach the held row except
    // through `save()`, and what it read is kept to tell its edits apart.
    const copy: Json = JSON.parse(JSON.stringify(held));
    delete copy.at;
    delete copy.countsByEpoch;
    const read: Json = {};
    Object.keys(copy).forEach(function (key: string): void {
      read[key] = JSON.stringify(copy[key]);
    });
    READ.set(copy, read);
    return copy;
  }

  private freshState(fedId: string): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.freshState().");
    log.debug("Leaving SsfTransmitters.freshState().");
    return { fedId: String(fedId), config: null, streamId: '', stream: null,
             streamAud: [], pollEndpoint: '', pushSecretDigest: '',
             delivery: '', verifyState: '', verifiedAt: 0, state: 'new',
             streamStatus: '',
             lastPollAt: 0, lastPollResult: '', lastError: '',
             counts: { received: 0, verified: 0, refused: 0, acted: 0 },
             createdAt: this.deps.now() };
  }

  // THE ONE WRITER OF A STREAM'S STATE (#1590; `tests/ssf_stream_state.js`
  // holds that no other line writes the store). What the caller changed
  // since `stateOf()` is applied to the row as held now, every field of
  // the save under ONE stamp, later than any the row holds; a count by
  // what it added, under the row's epoch. A state `stateOf()` did not hand
  // out (a first write, a marker) is written whole.
  //
  // A STALE SAVE WRITES NOTHING: one whose caller read the state before
  // the relationship was forgotten (or made again since) carries another
  // epoch than the row, and neither its fields nor its counts are the
  // row's now — a poll in flight across `forget()`, or a stream created at
  // the partner meanwhile. It answers false, and the caller says so.
  private save(state: Json): boolean {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.save(). " + state.fedId);
    const id = String(state.fedId);
    const held = streams.get(id);
    const read = READ.get(state) || null;
    const epochOf = function (text: unknown): string {
      if (text === undefined) {
        return '';
      }
      const value = JSON.parse(String(text));
      return value ? String(value) : '';
    };
    if (held && read && epochOf(read.epoch) !== String(held.epoch || '')) {
      log.debug("Leaving SsfTransmitters.save(). Stale: read before the " +
                "relationship was forgotten.");
      return false;
    }
    const next: Json = held ? JSON.parse(JSON.stringify(held)) : {};
    const at: Json = Object.assign({}, (held && held.at) || {});
    let stamp = now();
    Object.keys(at).forEach(function (key: string): void {
      stamp = Math.max(stamp, (Number(at[key]) || 0) + 1);
    });
    const keys = Object.keys(state).concat(read ? Object.keys(read) : [])
      .filter(function (key: string, i: number, all: string[]): boolean {
        return all.indexOf(key) === i && BOOKKEEPING.indexOf(key) < 0;
      });
    keys.forEach(function (key: string): void {
      const value = JSON.stringify(state[key]);
      if (read && held && read[key] === value) {
        return;
      }
      if (state[key] === undefined) {
        delete next[key];
      } else {
        next[key] = JSON.parse(value);
      }
      at[key] = stamp;
    });
    // THE COUNTS, of the epoch the row has after this save only: what this
    // caller added to what it read, onto what the row holds. A new epoch
    // begins them again, and nothing of an older one is kept.
    const epoch = String(next.epoch || '');
    const sameEpoch = !!held && epoch === String(held.epoch || '');
    const readCounts: Json = read && sameEpoch
      ? JSON.parse(read.counts || '{}') || {} : {};
    const counts: Json = Object.assign({}, (sameEpoch && read &&
                                            held.counts) || {});
    Object.keys(state.counts || {}).forEach(function (key: string): void {
      const added = (Number(state.counts[key]) || 0) -
                    (Number(readCounts[key]) || 0);
      counts[key] = (Number(counts[key]) || 0) + added;
    });
    delete next.countsByEpoch;
    next.counts = counts;
    next.fedId = id;
    next.at = at;
    next.updatedAt = stamp;
    streams.set(id, next);
    // What the caller holds now reads as written, for a second save.
    const again: Json = {};
    Object.keys(next).forEach(function (key: string): void {
      if (key !== 'at' && key !== 'countsByEpoch') {
        again[key] = JSON.stringify(next[key]);
      }
    });
    Object.keys(state).forEach(function (key: string): void {
      if (BOOKKEEPING.indexOf(key) >= 0) {
        return;
      }
      if (next[key] === undefined) {
        delete state[key];
      } else {
        state[key] = JSON.parse(JSON.stringify(next[key]));
      }
    });
    state.counts = JSON.parse(JSON.stringify(counts));
    READ.set(state, again);
    log.debug("Leaving SsfTransmitters.save().");
    return true;
  }

  /**
   * Merges two nodes' copies of one stream's state (#1590), the same from
   * either side and from any grouping of three or more (associative): each
   * field from the copy that stamped it later (`at`, a removed field's
   * stamp included, so a removal is a value like any other), a tie by the
   * field's text; each epoch's counts the larger of each, and the counts of
   * the epoch that stands as `counts`.
   *
   * @param mine - this process's copy
   * @param theirs - the other copy
   * @returns the state that stands
   */
  static mergeStreams(mine: Json, theirs: Json): Json {
    // A HOT PATH (every flush of a stream's state): no Entering/Leaving pair.
    if (!mine || !theirs || typeof mine !== 'object' ||
        typeof theirs !== 'object') {
      return mine || theirs;
    }
    const mineAt: Json = mine.at || {};
    const theirAt: Json = theirs.at || {};
    const out: Json = {};
    const at: Json = {};
    const keys = Object.keys(mine).concat(Object.keys(theirs),
                                          Object.keys(mineAt),
                                          Object.keys(theirAt))
      .filter(function (key: string, i: number, all: string[]): boolean {
        return all.indexOf(key) === i && BOOKKEEPING.indexOf(key) < 0;
      });
    keys.forEach(function (key: string): void {
      const a = Number(mineAt[key]) || 0;
      const b = Number(theirAt[key]) || 0;
      // An absent field's text is '', below any value's.
      const left = key in mine ? String(JSON.stringify(mine[key])) : '';
      const right = key in theirs ? String(JSON.stringify(theirs[key])) : '';
      const pick = a !== b ? (a > b ? mine : theirs)
        : (left >= right ? mine : theirs);
      if (key in pick && pick[key] !== undefined) {
        out[key] = pick[key];
      }
      if (a || b) {
        at[key] = Math.max(a, b);
      }
    });
    // THE COUNTS of the epoch that stands, each the larger; a copy of
    // another epoch adds none. An epoch is written once, by the forget or
    // the discovery that begins it, so which one stands is the same in any
    // grouping, and an older one's counts are never kept.
    const standing = String(out.epoch || '');
    const counts: Json = {};
    [mine, theirs].forEach(function (row: Json): void {
      const c = row.counts;
      if (String(row.epoch || '') !== standing || !c ||
          typeof c !== 'object') {
        return;
      }
      Object.keys(c).forEach(function (key: string): void {
        counts[key] = Math.max(Number(counts[key]) || 0, Number(c[key]) || 0);
      });
    });
    const sorted: Json = {};
    Object.keys(counts).sort().forEach(function (key: string): void {
      sorted[key] = counts[key];
    });
    delete out.countsByEpoch;
    out.counts = sorted;
    out.at = at;
    out.updatedAt = Math.max(Number(mine.updatedAt) || 0,
                             Number(theirs.updatedAt) || 0);
    return SsfTransmitters.sameRow(out, mine) ? mine
      : SsfTransmitters.sameRow(out, theirs) ? theirs : out;
  }

  /**
   * Whether two rows hold the same members, whatever their order.
   *
   * @param a - one row
   * @param b - the other
   * @returns true when equal
   */
  static sameRow(a: Json, b: Json): boolean {
    // A HOT PATH (every merge): no Entering/Leaving pair.
    const text = function (v: unknown): string {
      return JSON.stringify(v, function (_k: string, x: unknown) {
        if (x && typeof x === 'object' && !Array.isArray(x)) {
          const sorted: Json = {};
          Object.keys(x as Json).sort().forEach(function (k: string): void {
            sorted[k] = (x as Json)[k];
          });
          return sorted;
        }
        return x;
      });
    };
    return text(a) === text(b);
  }

  // A fresh state that, saved, writes EVERY field the row holds: the
  // fresh ones, and every other one removed. It read nothing, so `save()`
  // stamps all of it (#1590).
  private clearedState(fedId: string): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.clearedState(). " + fedId);
    const cleared = this.freshState(fedId);
    const held = streams.get(String(fedId)) || {};
    Object.keys(held).forEach(function (key: string): void {
      if (!(key in cleared) && BOOKKEEPING.indexOf(key) < 0) {
        cleared[key] = undefined;
      }
    });
    log.debug("Leaving SsfTransmitters.clearedState().");
    return cleared;
  }

  // A FORGOTTEN RELATIONSHIP LEAVES A MARKER (#1590): its stream cleared,
  // its counts begun again under a new `epoch`, every field stamped now, so
  // a node's late write merges into it and loses, and a save read before
  // it writes nothing (`save()`). Discovery makes the relationship anew
  // (`discover()`); the poll job purges a marker a day later
  // (`purgeMarkers()`).
  private markForgotten(fedId: string): void {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.markForgotten(). " + fedId);
    const marker = this.clearedState(fedId);
    marker.state = 'forgotten';
    marker.deleted = true;
    marker.deletedAt = now();
    marker.epoch = stsCrypto.randomBytes(8).toString('base64url');
    this.save(marker);
    log.debug("Leaving SsfTransmitters.markForgotten().");
  }

  /**
   * The stored row of one stream's state, as it is held: for a test of the
   * merge (`tests/ssf_stream_state.js`). Never written through.
   *
   * @param fedId - the relationship
   * @returns the row, or null
   */
  storedRowForTests(fedId: string): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.storedRowForTests().");
    log.debug("Leaving SsfTransmitters.storedRowForTests().");
    return streams.get(String(fedId)) || null;
  }

  /**
   * Deletes the ambient realm's stream markers older than a day: by then
   * every node has written whatever it was going to.
   *
   * @returns how many were deleted
   */
  purgeMarkers(): number {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.purgeMarkers().");
    const before = now() - SsfProperties.STREAM_MARKER_KEEP_MS;
    const old: string[] = [];
    streams.forEach(function (row: Json, key: string): void {
      if (row && row.deleted && Number(row.deletedAt) < before) {
        old.push(key);
      }
    });
    old.forEach(function (key: string): void {
      streams.delete(key);
    });
    log.debug("Leaving SsfTransmitters.purgeMarkers(). " + old.length);
    return old.length;
  }

  private tokenKey(record: Json): string {
    const { realms } = this.deps;
    this.deps.log.debug("Entering SsfTransmitters.tokenKey().");
    const c = this.deps.federation().signalsCredentialOf(record);
    this.deps.log.debug("Leaving SsfTransmitters.tokenKey().");
    return realms.currentId() + '|' + record.fedId + '|' +
      String(c.tokenEndpoint || '') + '|' + String(c.clientId || '');
  }

  // HELD TO THE MODEL (#1579). What this realm SENDS a partner — a stream
  // request, a status, a subject, a verification, a poll — is the shape
  // `models/ssf/ssf.tsp` gives it, and what the partner SENDS — its
  // configuration, a stream configuration, a poll's answer, a SET's claims —
  // is held to the same documents, OPEN, since a partner may extend them.
  // Either way a problem is recorded under STS-SSF-0162 and nothing is
  // changed or refused here: the receiver's own checks decide what it
  // accepts. Returns the document.
  private heldTo(id: string, value: Json, options: Json,
                 direction: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.heldTo(). " + id);
    const problems = SsfModel.undeclared(id, value, options);
    if (problems.length > 0) {
      log.warn(errorCodes.tag('STS-SSF-0162') + 'the ' + id + ' ' +
               direction + ' is not the shape models/ssf/ssf.tsp gives it: ' +
               problems.join('; ') + '.');
    }
    log.debug("Leaving SsfTransmitters.heldTo().");
    return value;
  }

  // One outbound request to an endpoint the partner's document named, JSON
  // both ways. `{ ok, status, json, why }`; never rejects.
  private async call(record: Json, method: string, url: string,
                     body?: Json, withToken?: boolean): Promise<Json> {
    const { log, fedHttp } = this.deps;
    log.debug("Entering SsfTransmitters.call(). " + method + " " + url);
    if (!url) {
      log.debug("Leaving SsfTransmitters.call(). No endpoint.");
      return { ok: false, status: 0, json: null, kind: 'url',
               why: 'the partner\'s configuration names no such endpoint' };
    }
    const headers: Json = {};
    if (withToken !== false) {
      const token = await this.accessToken(record);
      if (!token.ok) {
        log.debug("Leaving SsfTransmitters.call(). No token.");
        return { ok: false, status: 0, json: null, kind: 'build',
                 why: token.why };
      }
      headers.Authorization = 'Bearer ' + token.token;
    }
    const timeoutMs = this.setting('ssf.foreignTimeoutMs');
    const send = function (): Promise<Json> {
      log.debug("Entering send().");
      log.debug("Leaving send().");
      return fedHttp().fetchPublished(url, {
        method: method, headers: headers, accept: 'application/json',
        body: body === undefined ? undefined : JSON.stringify(body),
        contentType: 'application/json', timeoutMs: timeoutMs });
    };
    let answer: Json = await send();
    // A TOKEN THE PARTNER NO LONGER KNOWS (#932). The cached access token
    // is dropped and ONE fresh one asked for: a transmitter that restarted,
    // rotated its token store or revoked the token early answers 401
    // (RFC 6750 section 3.1, invalid_token) to a token whose expires_in has
    // not run out here. A pasted bearer is the administrator's to replace,
    // so it is not asked again.
    if (Number(answer.status) === HttpStatus.UNAUTHORIZED &&
               withToken !== false &&
        this.deps.federation().signalsCredentialOf(record).method !==
          'bearer') {
      tokens.delete(this.tokenKey(record));
      const fresh = await this.accessToken(record);
      if (fresh.ok) {
        log.debug("SsfTransmitters.call(): refused 401; asking again with " +
                  "a fresh token.");
        headers.Authorization = 'Bearer ' + fresh.token;
        answer = await send();
      }
    }
    let json: Json = null;
    try {
      json = answer.body && answer.body.length
        ? JSON.parse(answer.body.toString('utf8')) : null;
    } catch (e) {
      log.debug("Caught in SsfTransmitters.call(): " +
                ((e && e.message) || e));
      json = null;
    }
    log.debug("Leaving SsfTransmitters.call(). " + answer.status);
    return { ok: !!answer.ok, status: Number(answer.status) || 0, json: json,
             kind: String(answer.kind || ''),
             why: answer.ok ? '' : String(answer.why || 'it answered ' +
               answer.status) + (json && (json.description || json.error)
               ? ' (' + String(json.description || json.error_description ||
                               json.error).slice(0, 200) + ')' : '') };
  }

  // The access token this realm presents to the partner: a pasted bearer, or
  // client credentials at the token endpoint the relationship names.
  private async accessToken(record: Json): Promise<Json> {
    const { log, fedHttp, now } = this.deps;
    log.debug("Entering SsfTransmitters.accessToken(). " + record.fedId);
    const credential = this.deps.federation().signalsCredentialOf(record);
    if (credential.method === 'bearer') {
      log.debug("Leaving SsfTransmitters.accessToken(). Pasted.");
      return { ok: true, token: credential.bearer };
    }
    if (!credential.tokenEndpoint || !credential.clientId) {
      log.debug("Leaving SsfTransmitters.accessToken(). Not configured.");
      return { ok: false, why: 'the relationship names no bearer token and ' +
                               'no token endpoint and client for its signals' };
    }
    const key = this.tokenKey(record);
    const held = tokens.get(key);
    if (held && held.until > now()) {
      log.debug("Leaving SsfTransmitters.accessToken(). Cached.");
      return { ok: true, token: held.token };
    }
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: String(credential.clientId),
      client_secret: String(credential.clientSecret || ''),
      scope: String(credential.scope)
    }).toString();
    const answer: Json = await fedHttp().fetchPublished(
      String(credential.tokenEndpoint), {
        method: 'POST', accept: 'application/json', body: form,
        contentType: 'application/x-www-form-urlencoded',
        exchange: 'an access token asked for (RFC 6749 section 4.4)',
        timeoutMs: this.setting('ssf.foreignTimeoutMs') });
    let json: Json = null;
    try {
      json = JSON.parse(answer.body.toString('utf8'));
    } catch (e) {
      log.debug("Caught in SsfTransmitters.accessToken(): " +
                ((e && e.message) || e));
      json = null;
    }
    if (!answer.ok || !json || !json.access_token) {
      log.debug("Leaving SsfTransmitters.accessToken(). Refused.");
      return { ok: false, why: 'the token endpoint gave no access token: ' +
        (json && json.error ? json.error : String(answer.why ||
                                                  answer.status)) };
    }
    tokens.set(key, { token: String(json.access_token),
                      until: now() + Math.max(10,
                        Number(json.expires_in) || 60) * 1000 - 5000 });
    log.debug("Leaving SsfTransmitters.accessToken(). Issued.");
    return { ok: true, token: String(json.access_token) };
  }

  private audited(action: string, ctx: Json, record: Json,
                  what: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering SsfTransmitters.audited(). " + action);
    const state = this.stateOf(record.fedId);
    audit.audit({ action: action, actor: (ctx && ctx.actor) || '',
      protocol: 'Shared Signals', channel: (ctx && ctx.via) || 'http',
      target: record.fedId,
      summary: 'the Shared Signals of the federation relationship ' +
               record.fedId + ': ' + what,
      detail: { relationship: record.fedId,
                issuer: this.deps.federation().signalsIssuerOf(record),
                streamId: state.streamId || '' } });
    log.debug("Leaving SsfTransmitters.audited().");
  }

  private refusal(code: string, message: string): Json {
    this.deps.log.debug("Entering SsfTransmitters.refusal(). " + code);
    this.deps.log.debug("Leaving SsfTransmitters.refusal().");
    return this.deps.errorCodes.mark({ ok: false, errors: [message] }, code);
  }

  // -------------------------------------------------------------------------
  // DISCOVERY: the partner's configuration and keys, from its SSF issuer.
  // -------------------------------------------------------------------------
  /**
   * Fetches the partner's SSF configuration (which must name its issuer) and
   * its keys, and keeps them. Audited.
   *
   * @param record - the relationship
   * @param ctx - `via` and `actor`
   * @returns a promise of `{ ok, signals }` or `{ ok: false, errors }`
   */
  async discover(record: Json, ctx: Json): Promise<Json> {
    const { log, fedHttp } = this.deps;
    log.debug("Entering SsfTransmitters.discover(). " + record.fedId);
    const issuer = this.deps.federation().signalsIssuerOf(record);
    let discovery = '';
    try {
      discovery = SsfTransmitters.discoveryUrlFor(issuer);
    } catch (e) {
      log.debug("Caught in SsfTransmitters.discover(): " +
                ((e && e.message) || e));
      log.debug("Leaving SsfTransmitters.discover(). The issuer.");
      return this.refusal('STS-SSF-0114', 'The SSF issuer "' + issuer +
        '" (fedSignalsIssuer, else fedPeer) is not a URL.');
    }
    const fetched: Json = await fedHttp().fetchPublished(discovery, {
      accept: 'application/json',
      timeoutMs: this.setting('ssf.foreignTimeoutMs') });
    let doc: Json = null;
    try {
      doc = fetched.ok ? JSON.parse(fetched.body.toString('utf8')) : null;
    } catch (e) {
      log.debug("Caught in SsfTransmitters.discover(): " +
                ((e && e.message) || e));
      doc = null;
    }
    let state = this.stateOf(record.fedId);
    if (!doc) {
      state.lastError = 'discovery: ' + String(fetched.why || fetched.status);
      this.save(state);
      log.debug("Leaving SsfTransmitters.discover(). Unreadable.");
      return this.refusal('STS-SSF-0114', 'The configuration document at ' +
        discovery + ' could not be read: ' + String(fetched.why ||
                                                    fetched.status) + '.');
    }
    this.heldTo('transmitter-metadata', doc, { open: true }, 'received');
    if (doc.issuer !== issuer || !doc.jwks_uri ||
        !doc.configuration_endpoint) {
      state.lastError = 'discovery: not the issuer\'s document';
      this.save(state);
      log.debug("Leaving SsfTransmitters.discover(). Not the issuer's.");
      return this.refusal('STS-SSF-0114', 'The configuration document must ' +
        'name the issuer ' + issuer + ' (it names ' + String(doc.issuer) +
        ') and a jwks_uri and configuration_endpoint (SSF 1.0 section 7.1).');
    }
    // DISCOVERY FETCHES THE KEYS AFRESH (#932): it is the act an
    // administrator takes when the partner changed, and a key set cached
    // from before would keep a new key unknown for
    // `oauth2.clientJwksRefetchS` — every SET signed with it unverified
    // until then.
    const keyCache: Json = this.deps.jwks();
    if (typeof keyCache.forget === 'function') {
      keyCache.forget(String(doc.jwks_uri));
    }
    const keys: Json = await keyCache.ensure(String(doc.jwks_uri), '');
    if (!keys.ok) {
      state.lastError = 'discovery: the jwks_uri: ' + keys.why;
      this.save(state);
      log.debug("Leaving SsfTransmitters.discover(). Keys.");
      return this.refusal('STS-SSF-0114', 'The partner\'s jwks_uri could ' +
        'not be read: ' + keys.why + '.');
    }
    state.config = {
      issuer: doc.issuer, jwks_uri: doc.jwks_uri,
      configuration_endpoint: doc.configuration_endpoint,
      status_endpoint: doc.status_endpoint || '',
      add_subject_endpoint: doc.add_subject_endpoint || '',
      remove_subject_endpoint: doc.remove_subject_endpoint || '',
      verification_endpoint: doc.verification_endpoint || '',
      delivery_methods_supported: Array.isArray(
        doc.delivery_methods_supported) ? doc.delivery_methods_supported : []
    };
    state.discoveryUrl = discovery;
    state.discoveredAt = this.deps.now();
    if (state.state === 'new' || state.deleted) {
      state.state = 'discovered';
    }
    if (state.deleted) {
      // A FORGOTTEN RELATIONSHIP MADE AGAIN (#1590): its stream state
      // begins anew. A node that had not heard of the forget may have
      // merged a stream, a delivery or a push secret into the marker under
      // a later stamp, so EVERY field is written fresh in this one save,
      // under a stamp later than any the row holds, and a new epoch: the
      // new relationship inherits nothing.
      //
      // BUT ONLY OVER THE MARKER THAT WAS READ (#2890): `anew` read
      // nothing, so `save()` writes it whole and cannot tell it is stale.
      // A relationship deleted again while the keys were fetched has a
      // marker of another epoch now, and writing over it would leave a
      // deleted relationship holding a configuration that the next one
      // under this fedId inherits.
      const held: Json = streams.get(String(record.fedId)) || {};
      if (String(held.epoch || '') !== String(state.epoch || '')) {
        log.debug("Leaving SsfTransmitters.discover(). Forgotten again " +
                  "meanwhile.");
        return this.refusal('STS-SSF-0113', 'The relationship ' +
          record.fedId + ' was removed while its configuration was being ' +
          'discovered, so nothing was kept here. Discover it again.');
      }
      const anew = this.clearedState(record.fedId);
      const found = state;
      ['config', 'discoveryUrl', 'discoveredAt', 'state']
        .forEach(function (key: string): void {
          anew[key] = found[key];
        });
      anew.epoch = stsCrypto.randomBytes(8).toString('base64url');
      state = anew;
    }
    state.lastError = '';
    if (!this.save(state)) {
      // FORGOTTEN WHILE THE KEYS WERE FETCHED (#2890): the state was read
      // before a `forget()` at this node, so `save()` kept the marker and
      // wrote nothing. Answering ok, and auditing a discovery, would say a
      // configuration is held that is not; the stream acts refuse the
      // same case the same way. Discovering again makes the relationship
      // anew from the marker.
      log.debug("Leaving SsfTransmitters.discover(). Forgotten meanwhile.");
      return this.refusal('STS-SSF-0113', 'The relationship ' +
        record.fedId + ' was removed while its configuration was being ' +
        'discovered, so nothing was kept here. Discover it again.');
    }
    this.audited('ssf.signals.discover', ctx, record, 'discovered from ' +
                 discovery);
    log.debug("Leaving SsfTransmitters.discover().");
    return { ok: true, signals: this.view(record),
             message: 'Discovered ' + record.fedId + '\'s Shared Signals ' +
                      'configuration at ' + discovery + '.' };
  }

  // The configuration, discovered again when the issuer it was discovered
  // for is not the one the relationship names now.
  private async configured(record: Json, ctx: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.configured().");
    const state = this.stateOf(record.fedId);
    const issuer = this.deps.federation().signalsIssuerOf(record);
    if (state.config && state.config.issuer === issuer) {
      log.debug("Leaving SsfTransmitters.configured(). Held.");
      return { ok: true, state: state };
    }
    const found = await this.discover(record, ctx);
    log.debug("Leaving SsfTransmitters.configured(). " + found.ok);
    return found.ok ? { ok: true, state: this.stateOf(record.fedId) }
                    : found;
  }

  // -------------------------------------------------------------------------
  // THE STREAM AT THE PARTNER (section 8.1.1).
  // -------------------------------------------------------------------------
  /**
   * Creates this realm's stream at the partner (SSF 1.0 section 8.1.1): a
   * poll stream, or a push stream to `/federation/signals/{id}` with an
   * authorization header only this realm and the partner know. Audited.
   *
   * @param record - the relationship
   * @param ctx - `via`, `actor` and `base`
   * @returns a promise of the outcome
   */
  async createStream(record: Json, ctx: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.createStream(). " + record.fedId);
    const ready = this.deps.federation().signalsReadinessOf(record);
    if (!ready.ready) {
      log.debug("Leaving SsfTransmitters.createStream(). Not configured.");
      return this.refusal('STS-SSF-0113', 'The relationship ' +
        record.fedId + ' cannot reach the partner\'s stream yet: ' +
        ready.missing.join(', ') + ' still to set.');
    }
    const found = await this.configured(record, ctx);
    if (!found.ok) {
      log.debug("Leaving SsfTransmitters.createStream(). Discovery.");
      return found;
    }
    const state = found.state;
    if (state.streamId) {
      log.debug("Leaving SsfTransmitters.createStream(). Has one.");
      return this.refusal('STS-SSF-0113', 'The relationship ' +
        record.fedId + ' already has stream ' + state.streamId + '.');
    }
    const delivery = String(record.fedSignalsDelivery || 'poll') === 'push'
      ? 'push' : 'poll';
    if ((state.config.delivery_methods_supported || [])
          .indexOf(delivery === 'push' ? PUSH : POLL) < 0) {
      log.debug("Leaving SsfTransmitters.createStream(). Unsupported.");
      return this.refusal('STS-SSF-0113', 'The partner does not offer ' +
        delivery + ' delivery (fedSignalsDelivery).');
    }
    const supplied = this.receiverSupplied(record, delivery, ctx);
    if (!supplied.ok) {
      log.debug("Leaving SsfTransmitters.createStream(). No base.");
      return supplied;
    }
    const endpoint = String(state.config.configuration_endpoint);
    const made = await this.changeStream(record, {
      kind: CREATE_INTENT, data: { endpoint: endpoint },
      call: async (id: string) => {
        if (this.stateOf(record.fedId).streamId) {
          return { ok: false, status: 0, kind: 'build', json: null,
                   why: 'the relationship already has a stream' };
        }
        // THE REFERENCE a stream is found again by, when the partner's
        // answer never arrived: free text, which section 8.1.1 gives the
        // receiver for itself.
        supplied.asked.description += ' (' + id + ')';
        const answer = await this.call(record, 'POST', endpoint,
          this.heldTo('stream-configuration', supplied.asked,
                      { partial: true, supplier: 'receiver' }, 'sent'));
        if (answer.ok && !(answer.json && answer.json.stream_id)) {
          answer.ok = false;
          answer.why = answer.why || 'it answered no stream_id';
        }
        return Object.assign(answer, { data: { streamId:
          String((answer.json && answer.json.stream_id) || '') } });
      },
      settle: (now: Json, answer: Json) => {
        if (!answer.ok) {
          now.lastError = 'create stream: ' + answer.why;
          return;
        }
        now.delivery = delivery;
        this.adoptStream(now, answer.json);
        if (supplied.secret) {
          now.pushSecretDigest = SsfTransmitters.digest('Bearer ' +
                                                        supplied.secret);
        }
        now.state = 'streaming';
        now.lastError = '';
      }
    });
    if (!made.ok) {
      log.debug("Leaving SsfTransmitters.createStream(). Refused.");
      return made.refused || this.refusal('STS-SSF-0115', 'The partner did ' +
        'not create the stream: ' + made.answer.why + '.');
    }
    const held = this.stateOf(record.fedId);
    this.audited('ssf.signals.stream', ctx, record, 'stream ' +
                 held.streamId + ' created (' + delivery + ')');
    log.debug("Leaving SsfTransmitters.createStream().");
    return { ok: true, signals: this.view(record),
             message: 'Stream ' + held.streamId + ' created at ' +
                      held.config.issuer + '.' };
  }

  // One change to the stream at the partner, between two units (above).
  // `call(id)` answers `call()`'s answer, with `data` for what undoes it;
  // `settle(state, answer)` changes the state this saves. `{ ok, answer }`,
  // or `{ ok: false, refused }` when nothing was sent or the result could
  // not be recorded.
  private async changeStream(record: Json, act: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.changeStream(). " + act.kind);
    let answer: Json = null;
    let ref = '';
    let done: Json;
    // THE EPOCH THE ACT BEGAN IN (the merge of #2879): the settle reads the
    // state afresh, so `save()`'s stale-read check cannot see a forget made
    // while the partner answered. A new epoch is one.
    const began = String(this.stateOf(record.fedId).epoch || '');
    try {
      done = await remoteIntents.perform({
        kind: act.kind, target: String(record.fedId), data: act.data,
        secret: act.secret,
        call: async (id: string) => {
          ref = id;
          answer = await act.call(id);
          return { outcome: answer.ok ? 'done'
                     : remoteIntents.outcomeOf(answer),
                   why: answer.why, data: answer.data };
        },
        settle: (outcome: Json) => {
          const now = this.stateOf(record.fedId);
          if (String(now.epoch || '') !== began || now.deleted) {
            throw Object.assign(new Error('the relationship ' +
              record.fedId + ' was removed while the partner answered'),
            { errorCode: 'STS-SSF-0113', forgotten: true });
          }
          act.settle(now, answer || { ok: false, why: outcome.why });
          if (outcome.outcome === 'done') {
            // WHAT RECOVERY ASKS FIRST: this change is recorded.
            now.lastChange = ref;
          }
          if (!this.save(now)) {
            // THE RELATIONSHIP WAS FORGOTTEN while the partner acted
            // (#1590): its marker is not written over.
            throw Object.assign(new Error('the relationship ' +
              record.fedId + ' was removed while the partner answered'),
            { errorCode: 'STS-SSF-0113', forgotten: true });
          }
        }
      });
    } catch (e) {
      log.debug("Caught in SsfTransmitters.changeStream(): " +
                ((e && e.message) || e));
      if (e && e.forgotten) {
        // FORGOTTEN WHILE THE PARTNER ANSWERED: the forget took the
        // relationship's credential, so the intent cannot ask the partner
        // to undo it and gives it up on the audit log (STS-STORE-0213) for
        // a person, which is what this answer says.
        log.debug("Leaving SsfTransmitters.changeStream(). Forgotten.");
        return { ok: false, refused: this.refusal('STS-SSF-0113',
          'The relationship ' + record.fedId + ' was removed while the ' +
          'partner answered, so nothing was kept here. What the partner ' +
          'made could not be undone without the relationship\'s ' +
          'credential: remove it at the partner (the audit log names it).') };
      }
      log.debug("Leaving SsfTransmitters.changeStream(). Not recorded.");
      return { ok: false, refused: this.refusal(
        String((e && e.errorCode) || 'STS-SSF-0167'),
        'The change to the stream could not be recorded here, and is undone ' +
        'at the partner: ' + ((e && e.message) || e)) };
    }
    if (!done.ok || !answer) {
      log.debug("Leaving SsfTransmitters.changeStream(). Not made.");
      return { ok: false, refused: this.refusal('STS-SSF-0167',
        'Another change to this relationship\'s stream at the partner is ' +
        'being made or undone' + (done.ok || done.busy ? ''
          : ', or could not be ruled out (' + done.why + ')') +
        '. Try again shortly.') };
    }
    log.debug("Leaving SsfTransmitters.changeStream(). " + answer.ok);
    return { ok: !!answer.ok, answer: answer };
  }

  // The state a deleted stream leaves.
  private clearStream(state: Json): void {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.clearStream().");
    state.streamId = '';
    state.stream = null;
    state.streamAud = [];
    state.pollEndpoint = '';
    state.pushSecretDigest = '';
    state.delivery = '';
    state.streamStatus = '';
    state.state = 'discovered';
    log.debug("Leaving SsfTransmitters.clearStream().");
  }

  /**
   * Puts right a change to a stream at the partner that was never recorded
   * here (#1590): `persistence/remote_intents.js` calls it, at once or from
   * its job, with no unit open.
   *
   * @param row - the intent: `kind`, `target` (the relationship) and `data`
   * @param secret - a replaced push stream's new authorization value
   * @returns a promise of `{ done }`, `{ retry }` or `{ abandon }`
   */
  async recoverStream(row: Json, secret: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.recoverStream(). " + row.kind);
    const data = row.data || {};
    const record = this.deps.federation().get(row.target);
    const state = this.stateOf(row.target);
    if (state.lastChange === row.id) {
      log.debug("Leaving SsfTransmitters.recoverStream(). It stands.");
      return { done: 'it is recorded here' };
    }
    if (!record || !state.config) {
      log.debug("Leaving SsfTransmitters.recoverStream(). Nothing to ask.");
      return { abandon: 'the relationship or its configuration is gone, ' +
                        'and with it the credential to ask the partner with' };
    }
    const out = row.kind === CREATE_INTENT
      ? await this.undoCreate(record, row.id, data,
                              String(state.streamId || ''))
      : state.streamId !== data.streamId
        ? { done: 'stream ' + data.streamId + ' is no longer held here' }
        : row.kind === DELETE_INTENT
          ? await this.finishDelete(record, state)
          : await this.undoChange(record, state, data, secret);
    log.debug("Leaving SsfTransmitters.recoverStream().");
    return out;
  }

  // A stream made and never recorded: deleted, found by its reference when
  // the partner's answer never arrived (section 8.1.1.2, a read with no
  // stream_id lists the receiver's streams).
  // Never the stream this realm holds: a later change replaces `lastChange`,
  // so a creation that was recorded is known by its stream then.
  private async undoCreate(record: Json, ref: string, data: Json,
                           held: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.undoCreate().");
    let ids = data.streamId ? [String(data.streamId)] : [];
    if (held && ids[0] === held) {
      log.debug("Leaving SsfTransmitters.undoCreate(). It is in use.");
      return { done: 'stream ' + held + ' is in use here' };
    }
    if (!ids.length) {
      const listed = await this.call(record, 'GET', data.endpoint);
      if (!listed.ok) {
        log.debug("Leaving SsfTransmitters.undoCreate(). Not listed.");
        return { retry: 'whether the partner made a stream could not be ' +
                        'read: ' + listed.why };
      }
      ids = [].concat(listed.json || []).filter(function (one: Json) {
        return one && one.stream_id && String(one.description || '')
          .indexOf('(' + ref + ')') >= 0;
      }).map(function (one: Json) {
        return String(one.stream_id);
      }).filter(function (id: string) {
        return id !== held;
      });
    }
    for (const id of ids) {
      const url = new URL(data.endpoint);
      url.searchParams.set('stream_id', id);
      const gone = await this.call(record, 'DELETE', url.toString());
      if (!gone.ok && gone.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving SsfTransmitters.undoCreate(). Not deleted.");
        return { retry: 'stream ' + id + ', which nothing here uses, could ' +
                        'not be deleted: ' + gone.why };
      }
    }
    log.debug("Leaving SsfTransmitters.undoCreate(). " + ids.length);
    return { done: ids.length ? 'stream ' + ids.join(', ') +
      ' was deleted at the partner' : 'the partner made no stream' };
  }

  // A deletion whose result was never recorded: asked again, and recorded.
  private async finishDelete(record: Json, state: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.finishDelete().");
    const id = state.streamId;
    const gone = await this.call(record, 'DELETE', this.streamUrl(state));
    if (!gone.ok && gone.status !== HttpStatus.NOT_FOUND) {
      log.debug("Leaving SsfTransmitters.finishDelete(). Not deleted.");
      return { retry: 'stream ' + id + ' could not be deleted: ' + gone.why };
    }
    const now = this.stateOf(record.fedId);
    this.clearStream(now);
    this.save(now);
    log.debug("Leaving SsfTransmitters.finishDelete().");
    return { done: 'stream ' + id + ' is deleted at the partner and here' };
  }

  // A change whose result was never recorded: the partner's side is put back
  // to what this realm still holds. A replaced push stream takes the
  // replacement's authorization value, which is the one value both sides can
  // be made to agree on: this realm keeps only the digest of the one before.
  private async undoChange(record: Json, state: Json, data: Json,
                           secret: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.undoChange(). " + data.act);
    const held = state.stream || {};
    let answer: Json;
    if (data.act === 'set-status') {
      if (!state.streamStatus) {
        // Never read here, so there is nothing to put back: what it is now
        // is recorded.
        const url = new URL(state.config.status_endpoint);
        url.searchParams.set('stream_id', state.streamId);
        answer = await this.call(record, 'GET', url.toString());
      } else {
        answer = await this.call(record, 'POST', state.config.status_endpoint,
          { stream_id: state.streamId, status: state.streamStatus,
            reason: 'a change that was not recorded is undone' });
      }
    } else {
      const asked: Json = Object.assign({ stream_id: state.streamId },
                                        data.asked || {});
      delete asked.events_requested;
      if (held.events_requested) {
        asked.events_requested = held.events_requested;
      }
      if (secret && asked.delivery) {
        asked.delivery = Object.assign({}, asked.delivery,
          { authorization_header: 'Bearer ' + secret });
      }
      answer = data.act === 'replace-stream' || held.events_requested
        ? await this.call(record,
            data.act === 'replace-stream' ? 'PUT' : 'PATCH',
            state.config.configuration_endpoint, asked)
        : await this.call(record, 'GET', this.streamUrl(state));
    }
    if (!answer.ok) {
      log.debug("Leaving SsfTransmitters.undoChange(). Refused.");
      return { retry: data.act + ' of stream ' + state.streamId +
                      ' could not be undone: ' + answer.why };
    }
    const now = this.stateOf(record.fedId);
    if (data.act === 'set-status') {
      now.streamStatus = String((answer.json && answer.json.status) ||
                                now.streamStatus);
    } else {
      if (answer.json) {
        this.adoptStream(now, answer.json);
      }
      if (secret) {
        now.pushSecretDigest = SsfTransmitters.digest('Bearer ' + secret);
      }
    }
    this.save(now);
    log.debug("Leaving SsfTransmitters.undoChange().");
    return { done: data.act + ' of stream ' + state.streamId +
                   ' was undone at the partner' };
  }

  // EVERY RECEIVER-SUPPLIED PROPERTY (SSF 1.0 section 8.1.1): `delivery`,
  // `events_requested` and `description` — what a creation sends, and what
  // a replacement must send in full (section 8.1.1.4). A push delivery gets
  // a NEW authorization header each time, which only this realm and the
  // partner know: `secret` is it, kept by the caller as its digest once the
  // partner accepted it.
  private receiverSupplied(record: Json, delivery: string,
                           ctx: Json): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.receiverSupplied(). " + delivery);
    const asked: Json = { delivery: { method: delivery === 'push' ? PUSH
                                                                   : POLL },
                          description: 'iya-sts federation relationship ' +
                                       record.fedId };
    let secret = '';
    if (delivery === 'push') {
      if (!ctx || !ctx.base) {
        log.debug("Leaving SsfTransmitters.receiverSupplied(). No base.");
        return this.refusal('STS-SSF-0113', 'A push stream needs this ' +
          'realm\'s address, which comes from the request.');
      }
      secret = stsCrypto.randomBytes(32).toString('base64url');
      asked.delivery.endpoint_url = String(ctx.base) + PUSH_PATH + '/' +
                                    encodeURIComponent(record.fedId);
      asked.delivery.authorization_header = 'Bearer ' + secret;
    }
    const events = [].concat(record.fedSignalsEvents || []).map(String);
    if (events.length) {
      asked.events_requested = events;
    }
    log.debug("Leaving SsfTransmitters.receiverSupplied().");
    return { ok: true, asked: asked, secret: secret };
  }

  private adoptStream(state: Json, stream: Json): void {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.adoptStream().");
    this.heldTo('stream-configuration', stream, { open: true }, 'received');
    state.streamId = String(stream.stream_id || state.streamId);
    state.stream = { stream_id: stream.stream_id, aud: stream.aud,
      events_supported: stream.events_supported,
      events_requested: stream.events_requested,
      events_delivered: stream.events_delivered,
      delivery: { method: stream.delivery && stream.delivery.method,
                  endpoint_url: stream.delivery &&
                                stream.delivery.endpoint_url } };
    state.streamAud = Array.isArray(stream.aud) ? stream.aud.map(String)
      : (stream.aud ? [String(stream.aud)] : []);
    if (state.delivery === 'poll' && stream.delivery &&
        stream.delivery.endpoint_url) {
      state.pollEndpoint = String(stream.delivery.endpoint_url);
    }
    log.debug("Leaving SsfTransmitters.adoptStream().");
  }

  private streamUrl(state: Json): string {
    this.deps.log.debug("Entering SsfTransmitters.streamUrl().");
    const u = new URL(state.config.configuration_endpoint);
    u.searchParams.set('stream_id', state.streamId);
    this.deps.log.debug("Leaving SsfTransmitters.streamUrl().");
    return u.toString();
  }

  /**
   * Performs an act on the stream at the partner: `read-stream`,
   * `update-stream` (to the relationship's `fedSignalsEvents`),
   * `replace-stream` (every receiver-supplied property, a push stream's
   * header new), `delete-stream`, `read-status`, `set-status`,
   * `add-subject`, `remove-subject` or `verify`.
   *
   * @param record - the relationship
   * @param action - the act, without its `signals-` prefix
   * @param body - its fields
   * @param ctx - `via` and `actor`
   * @returns a promise of the outcome
   */
  async streamAct(record: Json, action: string, body: Json,
                  ctx: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.streamAct(). " + action);
    const state = this.stateOf(record.fedId);
    if (!state.streamId || !state.config) {
      log.debug("Leaving SsfTransmitters.streamAct(). No stream.");
      return this.refusal('STS-SSF-0113', 'The relationship ' +
        record.fedId + ' has no stream yet.');
    }
    const b = body || {};
    let answer: Json = null;
    let what = '';
    // Whether the act's own unit has recorded its result already.
    let settled = false;
    const change = async (kind: string, data: Json, secret: string,
                          send: () => Promise<Json>,
                          apply: (now: Json, got: Json) => void):
        Promise<Json> => {
      log.debug("Entering change().");
      const done = await this.changeStream(record, {
        kind: kind, secret: secret,
        data: Object.assign({ act: action, streamId: state.streamId }, data),
        call: send,
        settle: (now: Json, got: Json) => {
          apply(now, got);
          now.lastError = got.ok ? '' : action + ': ' + got.why;
        } });
      settled = true;
      log.debug("Leaving change().");
      return done;
    };
    let changed: Json = null;
    switch (action) {
      case 'read-stream':
        answer = await this.call(record, 'GET', this.streamUrl(state));
        if (answer.ok && answer.json) {
          this.adoptStream(state, answer.json);
        }
        what = 'stream read';
        break;
      case 'update-stream': {
        const events = [].concat(record.fedSignalsEvents || []).map(String);
        changed = await change(CHANGE_INTENT, {}, '', () => {
          return this.call(record, 'PATCH',
            state.config.configuration_endpoint,
            this.heldTo('stream-configuration',
              { stream_id: state.streamId, events_requested: events },
              { partial: true, supplier: 'receiver' }, 'sent'));
        }, (now, got) => {
          if (got.ok && got.json) {
            this.adoptStream(now, got.json);
          }
        });
        what = 'events_requested set to fedSignalsEvents';
        break;
      }
      case 'replace-stream': {
        // SSF 1.0 section 8.1.1.4: a PUT of the stream_id and EVERY
        // receiver-supplied property, the delivery as the stream already has
        // it. A push stream's header is new, and the digest held changes only
        // once the partner has accepted it — a refused replacement leaves the
        // stream pushing with the header it had.
        const delivery = state.delivery === 'push' ? 'push' : 'poll';
        const supplied = this.receiverSupplied(record, delivery, ctx);
        if (!supplied.ok) {
          log.debug("Leaving SsfTransmitters.streamAct(). No base.");
          return supplied;
        }
        // What the intent keeps of it: never the header, which is sealed
        // beside it.
        const kept = Object.assign({}, supplied.asked, { delivery:
          Object.assign({}, supplied.asked.delivery) });
        delete kept.delivery.authorization_header;
        changed = await change(CHANGE_INTENT, { asked: kept },
                               supplied.secret, () => {
          return this.call(record, 'PUT',
            state.config.configuration_endpoint,
            this.heldTo('stream-configuration',
              Object.assign({ stream_id: state.streamId }, supplied.asked),
              { partial: true, supplier: 'receiver' }, 'sent'));
        }, (now, got) => {
          if (got.ok && got.json) {
            this.adoptStream(now, got.json);
          }
          if (got.ok && supplied.secret) {
            now.pushSecretDigest = SsfTransmitters.digest('Bearer ' +
                                                          supplied.secret);
          }
        });
        what = 'stream replaced (' + delivery + ', events_requested ' +
               'fedSignalsEvents)';
        break;
      }
      case 'read-status': {
        // SSF 1.0 section 8.1.2.1.
        let statusUrl = '';
        if (state.config.status_endpoint) {
          const u = new URL(state.config.status_endpoint);
          u.searchParams.set('stream_id', state.streamId);
          statusUrl = u.toString();
        }
        answer = await this.call(record, 'GET', statusUrl);
        if (answer.ok && answer.json && answer.json.status) {
          state.streamStatus = String(answer.json.status);
        }
        what = 'status read';
        break;
      }
      case 'delete-stream':
        changed = await change(DELETE_INTENT, {}, '', async () => {
          const got = await this.call(record, 'DELETE',
                                      this.streamUrl(state));
          if (got.status === HttpStatus.NOT_FOUND) {
            got.ok = true;
          }
          return got;
        }, (now, got) => {
          if (!now.streamId) {
            // Recovery finished it, after an answer that never came.
            got.ok = true;
          } else if (got.ok) {
            this.clearStream(now);
          }
        });
        if (changed.answer) {
          changed.ok = changed.answer.ok;
        }
        what = 'stream deleted';
        break;
      case 'set-status': {
        const status = String(b.status || '');
        // SSF 1.0 section 8.1.2's three, the model's list (#1579).
        const statuses = SsfModel.list('stream-statuses');
        if (statuses.indexOf(status) < 0) {
          log.debug("Leaving SsfTransmitters.streamAct(). Status.");
          return this.refusal('STS-SSF-0113', 'status must be ' +
            statuses.slice(0, -1).join(', ') + ' or ' +
            statuses[statuses.length - 1] + '.');
        }
        changed = await change(CHANGE_INTENT, {}, '', () => {
          return this.call(record, 'POST', state.config.status_endpoint,
            this.heldTo('stream-status', { stream_id: state.streamId,
              status: status,
              reason: String(b.reason || 'set by an administrator') }, {},
              'sent'));
        }, (now, got) => {
          if (got.ok) {
            now.streamStatus = String((got.json && got.json.status) ||
                                      status);
          }
        });
        what = 'status set to ' + status;
        break;
      }
      case 'add-subject':
      case 'remove-subject': {
        let subject: Json = b.subject;
        if (typeof subject === 'string') {
          try {
            subject = JSON.parse(subject);
          } catch (e) {
            log.debug("Caught in SsfTransmitters.streamAct(): " +
                      ((e && e.message) || e));
            subject = null;
          }
        }
        if (!subject || typeof subject !== 'object' || !subject.format) {
          log.debug("Leaving SsfTransmitters.streamAct(). Subject.");
          return this.refusal('STS-SSF-0113', 'subject must be an SSF ' +
                                              'subject identifier with a ' +
                                              'format.');
        }
        answer = await writeScope.outside('ssf.' + action, () => {
          return this.call(record, 'POST', action === 'add-subject'
            ? state.config.add_subject_endpoint
            : state.config.remove_subject_endpoint,
            this.heldTo('subject-request',
              Object.assign({ stream_id: state.streamId, subject: subject },
                action === 'add-subject' ? { verified: true } : {}),
              {}, 'sent'));
        });
        what = (action === 'add-subject' ? 'subject added'
                                         : 'subject removed');
        break;
      }
      case 'verify':
        state.verifyState = stsCrypto.randomBytes(16).toString('base64url');
        // SAVED BEFORE IT IS ASKED FOR: the event may arrive, at another
        // process, before the partner has answered this request.
        this.save(state);
        answer = await writeScope.outside('ssf.verify', () => {
          return this.call(record, 'POST',
            state.config.verification_endpoint,
            this.heldTo('verification-request',
              { stream_id: state.streamId, state: state.verifyState }, {},
              'sent'));
        });
        what = 'verification asked';
        break;
    }
    if (changed && changed.refused) {
      log.debug("Leaving SsfTransmitters.streamAct(). Not changed.");
      return changed.refused;
    }
    answer = changed ? changed.answer : answer;
    if (!answer) {
      log.debug("Leaving SsfTransmitters.streamAct(). Unknown.");
      return this.refusal('STS-SSF-0113', 'Unknown stream act.');
    }
    if (!settled) {
      // Read again where a request went out with no unit open: what else
      // changed meanwhile (an event received, a verification) is kept.
      const now = PLAIN_WRITES.indexOf(action) >= 0
        ? this.stateOf(record.fedId) : state;
      now.lastError = answer.ok ? '' : action + ': ' + answer.why;
      if (!this.save(now)) {
        // Forgotten while the partner answered (#1590): nothing is kept.
        log.debug("Leaving SsfTransmitters.streamAct(). Forgotten.");
        return this.refusal('STS-SSF-0113', 'The relationship ' +
          record.fedId + ' was removed while the partner answered ' +
          action + ', so nothing was kept.');
      }
    }
    if (!answer.ok) {
      log.debug("Leaving SsfTransmitters.streamAct(). Refused.");
      return this.refusal('STS-SSF-0115', 'The partner refused ' + action +
                                          ': ' + answer.why + '.');
    }
    this.audited('ssf.signals.' + action, ctx, record, what);
    log.debug("Leaving SsfTransmitters.streamAct().");
    return { ok: true, signals: this.view(record),
             answer: answer.json || null,
             message: record.fedId + '\'s Shared Signals: ' + what + '.' };
  }

  // -------------------------------------------------------------------------
  // WHETHER A RELATIONSHIP RECEIVES AT ALL: enabled, and its signals on.
  // -------------------------------------------------------------------------
  private receives(record: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.receives().");
    const federation = this.deps.federation();
    log.debug("Leaving SsfTransmitters.receives().");
    return !!record && federation.isEnabled(record) &&
           federation.signalsEnabled(record);
  }

  // -------------------------------------------------------------------------
  // POLL (RFC 8936): ask, act, acknowledge on the next request.
  // -------------------------------------------------------------------------
  /**
   * Polls a partner (RFC 8936) for up to `ssf.foreignPollMaxRounds` rounds,
   * receiving each SET and acknowledging it on the next request — once the
   * poll of the same stream before it has ended (ONE POLL OF A STREAM AT A
   * TIME, above).
   *
   * @param record - the relationship
   * @returns a promise of `{ received, acted, refused, rounds, why }`
   */
  async pollOnce(record: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering SsfTransmitters.pollOnce(). " + record.fedId);
    const key = realms.currentId() + '|' + record.fedId;
    const before = polling.get(key) || Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>(function (resolve) {
      release = resolve;
    });
    const tail = before.then(function () {
      return mine;
    });
    polling.set(key, tail);
    try {
      await before;
      await this.otherPollerDone(record.fedId);
      const out = await this.pollAlone(record);
      log.debug("Leaving SsfTransmitters.pollOnce(). " + out.received);
      return out;
    } catch (e) {
      // The caller's to report (pollAll() logs STS-SSF-0116, an act answers
      // its own error); the next poll of this stream is let go below.
      log.debug("Caught in SsfTransmitters.pollOnce(): " +
                ((e && e.message) || e));
      log.debug("Leaving SsfTransmitters.pollOnce(). Failed.");
      throw e;
    } finally {
      release();
      if (polling.get(key) === tail) {
        polling.delete(key);
      }
    }
  }

  // Whether ANOTHER process is polling this stream now: its mark on the
  // shared row, not yet cleared or expired.
  private otherPoller(state: Json): boolean {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.otherPoller().");
    const other = !!state.pollingBy && state.pollingBy !== POLLER &&
                  Number(state.pollingUntil) > now();
    log.debug("Leaving SsfTransmitters.otherPoller(). " + other);
    return other;
  }

  // Waits — within one poll, never past the other process's own bound — for
  // another process's poll of this stream to end.
  private async otherPollerDone(fedId: string): Promise<void> {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.otherPollerDone(). " + fedId);
    const first = this.stateOf(fedId);
    if (!this.otherPoller(first)) {
      log.debug("Leaving SsfTransmitters.otherPollerDone(). Nobody.");
      return;
    }
    const until = Number(first.pollingUntil);
    while (now() < until && this.otherPoller(this.stateOf(fedId))) {
      await new Promise<void>(function (resolve) {
        setTimeout(resolve, POLL_MARK_RECHECK_MS);
      });
    }
    log.debug("Leaving SsfTransmitters.otherPollerDone(). Waited.");
  }

  // How long one poll may take, which bounds its mark: every round's
  // request, each perhaps after a token request and a 401's second try.
  private pollBoundMs(): number {
    this.deps.log.debug("Entering SsfTransmitters.pollBoundMs().");
    const rounds = Math.max(1, this.setting('ssf.foreignPollMaxRounds')) + 1;
    this.deps.log.debug("Leaving SsfTransmitters.pollBoundMs().");
    return rounds * 3 * Math.max(1, this.setting('ssf.foreignTimeoutMs'));
  }

  // The poll itself, with no other poll of this stream running.
  private async pollAlone(record: Json): Promise<Json> {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.pollAlone(). " + record.fedId);
    const out = { received: 0, acted: 0, refused: 0, rounds: 0, why: '' };
    const state = this.stateOf(record.fedId);
    if (!state.pollEndpoint || state.delivery !== 'poll') {
      log.debug("Leaving SsfTransmitters.pollAlone(). No poll stream.");
      out.why = 'no poll stream';
      return out;
    }
    if (!this.receives(record)) {
      log.debug("Leaving SsfTransmitters.pollAlone(). Not receiving.");
      out.why = 'the relationship, or its signals, are turned off';
      return out;
    }
    // THE MARK another process reads (ONE POLL OF A STREAM AT A TIME).
    const marked = this.stateOf(record.fedId);
    marked.pollingBy = POLLER;
    marked.pollingUntil = now() + this.pollBoundMs();
    this.save(marked);
    try {
      let ack: string[] = [];
      let setErrs: Json = {};
      const rounds = Math.max(1, this.setting('ssf.foreignPollMaxRounds'));
      for (let i = 0; i < rounds + 1; i++) {
        const last = i === rounds;
        // `stream_id` too: RFC 8936 has no such member because a poll URL is
        // per stream, but a transmitter publishing ONE poll URL for every
        // stream (this service's own does) needs it, and one that does not
        // ignores a member it does not know.
        const asked: Json = { returnImmediately: true, stream_id:
          state.streamId,
          maxEvents: last ? 0 : this.setting('ssf.foreignPollMaxEvents') };
        if (ack.length) {
          asked.ack = ack;
        }
        if (Object.keys(setErrs).length) {
          asked.setErrs = setErrs;
        }
        // Between units: what the round before received is committed before
        // this one acknowledges it.
        const answer = await writeScope.outside('ssf.poll', () => {
          return this.call(record, 'POST', state.pollEndpoint,
                           this.heldTo('poll-request', asked, {}, 'sent'));
        });
        out.rounds++;
        if (!answer.ok || !answer.json) {
          out.why = answer.why;
          break;
        }
        this.heldTo('poll-response', answer.json, { open: true }, 'received');
        ack = [];
        setErrs = {};
        const sets = answer.json.sets || {};
        for (const jti of Object.keys(sets)) {
          const result = await this.receive(record, String(sets[jti]), 'poll');
          out.received++;
          if (result.ok) {
            ack.push(jti);
            out.acted += result.acted || 0;
          } else if (result.retry) {
            // Neither acknowledged nor refused, so the partner keeps it and
            // the next poll collects it again.
            out.refused++;
          } else {
            out.refused++;
            setErrs[jti] = { err: result.err, description: result.description };
          }
        }
        if (!answer.json.moreAvailable && !ack.length &&
            !Object.keys(setErrs).length) {
          break;
        }
        if (last) {
          break;
        }
      }
    } finally {
      const current = this.stateOf(record.fedId);
      current.lastPollAt = now();
      current.lastPollResult = out.why ? 'failed: ' + out.why
        : out.received + ' received, ' + out.refused + ' refused';
      if (current.pollingBy === POLLER) {
        current.pollingBy = '';
        current.pollingUntil = 0;
      }
      this.save(current);
    }
    log.debug("Leaving SsfTransmitters.pollAlone(). " + out.received);
    return out;
  }

  // The scheduler job: every realm, every receiving relationship streaming
  // by poll.
  /**
   * Polls every receiving relationship with a poll stream in every realm; the
   * scheduler job's body.
   *
   * @returns a promise of the totals
   */
  async pollAll(): Promise<Json> {
    const { log, realms, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering SsfTransmitters.pollAll().");
    const total = { relationships: 0, received: 0, refused: 0,
                    markersPurged: 0 };
    for (const realm of realms.list()) {
      await realms.run(realm, async function () {
        total.markersPurged += self.purgeMarkers();
        const due: Json[] = [];
        streams.forEach(function (row: Json) {
          if (row && row.delivery === 'poll' && row.state === 'streaming' &&
              row.pollEndpoint) {
            due.push(row);
          }
        });
        for (const row of due) {
          const record = self.deps.federation().get(row.fedId);
          if (!self.receives(record)) {
            continue;
          }
          // Another process is polling it now (ONE POLL OF A STREAM AT A
          // TIME): this run leaves it, and the next one polls it.
          if (self.otherPoller(self.stateOf(row.fedId))) {
            log.debug("SsfTransmitters.pollAll(): " + row.fedId + " is " +
                      "being polled by another process; skipped.");
            continue;
          }
          try {
            const one = await self.pollOnce(record);
            total.relationships++;
            total.received += one.received;
            total.refused += one.refused;
          } catch (e) {
            log.error(errorCodes.tag('STS-SSF-0116') + 'ssf: polling the ' +
                      'partner of the federation relationship ' + row.fedId +
                      ' failed: ' + ((e && e.message) || e));
          }
        }
      });
    }
    log.debug("Leaving SsfTransmitters.pollAll(). " +
              JSON.stringify(total));
    return total;
  }

  /**
   * Registers the `ssf.foreign-poll` scheduler job, once.
   */
  scheduleJobs(): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering SsfTransmitters.scheduleJobs().");
    const scheduler = require('../cluster/scheduler');
    if (!scheduler.job(POLL_JOB)) {
      scheduler.register({
        id: POLL_JOB,
        title: 'Federation partners\' Shared Signals poll',
        describe: 'Polls every federation relationship whose partner\'s ' +
                  'Shared Signals stream is a poll stream (RFC 8936): the ' +
                  'Security Event Tokens it holds are verified, acted on ' +
                  'and acknowledged. It first deletes the stream markers ' +
                  'of relationships forgotten a day ago.',
        owner: 'ssf/ssf_transmitters.ts',
        everySetting: 'ssf.foreignPollS', everySettingUnit: 's',
        run: function (): Promise<Json> {
          return self.pollAll();
        }
      });
    }
    log.debug("Leaving SsfTransmitters.scheduleJobs().");
  }

  // -------------------------------------------------------------------------
  // PUSH (RFC 8935): the authorization header this realm gave, then a SET.
  // -------------------------------------------------------------------------
  /**
   * Answers `POST /federation/signals/:id` (RFC 8935): checks the
   * relationship receives, then the authorization header this realm gave the
   * partner, then receives the SET, answering 202 or an RFC 8935 error.
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise of the answer sent
   */
  async pushRoute(req: Req, res: Res): Promise<unknown> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.pushRoute().");
    const id = String((req.params as Json).id || '');
    const record = this.deps.federation().get(id);
    const state = this.stateOf(id);
    const refuse = function (status: number, code: string, err: string,
                             description: string): unknown {
      log.debug("Entering refuse(). " + code);
      errorCodes.mark(res, code);
      log.debug("Leaving refuse().");
      return res.status(status).json({ err: err, description: description });
    };
    if (!record || !this.receives(record) || state.delivery !== 'push' ||
        !state.pushSecretDigest) {
      log.debug("Leaving SsfTransmitters.pushRoute(). Unknown.");
      return refuse(404, 'STS-SSF-0117', 'invalid_request',
                    'No push stream is registered here.');
    }
    const given = SsfTransmitters.digest(String(req.headers.authorization ||
                                                ''));
    // A length difference answers false in constantTimeEquals(), as the
    // check that stood here did.
    if (!stsCrypto.constantTimeEquals(given,
                                      String(state.pushSecretDigest))) {
      log.debug("Leaving SsfTransmitters.pushRoute(). Authorization.");
      return refuse(401, 'STS-SSF-0117', 'authentication_failed',
                    'The Authorization header is not this stream\'s.');
    }
    // The body as `ssf_receivers.ts` reads one: bytes, text, or `{token}`.
    const raw: Json = (req as Json).body;
    const token = (Buffer.isBuffer(raw) ? raw.toString('utf8')
      : (typeof raw === 'string' ? raw
        : String((raw && raw.token) || ''))).trim();
    const result = await this.receive(record, token, 'push');
    if (!result.ok && result.retry) {
      log.debug("Leaving SsfTransmitters.pushRoute(). To be sent again.");
      res.setHeader('Retry-After', String(Math.ceil(
        SsfProperties.PARTNER_SET_HANDLING_MS / 1000)));
      return refuse(HttpStatus.SERVICE_UNAVAILABLE, result.code, result.err,
                    result.description);
    }
    if (!result.ok) {
      log.debug("Leaving SsfTransmitters.pushRoute(). " + result.err);
      return refuse(400, result.code || 'STS-SSF-0118', result.err,
                    result.description);
    }
    log.debug("Leaving SsfTransmitters.pushRoute(). 202.");
    res.status(HttpStatus.ACCEPTED).end();
    return undefined;
  }

  /**
   * Registers the push endpoint, `POST /federation/signals/:id`.
   *
   * @param app - the express app
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering SsfTransmitters.registerRoutes().");
    app.post(PUSH_PATH + '/:id', function (req: Req, res: Res) {
      return self.pushRoute(req, res).catch(function (e) {
        log.debug("Caught in the push route: " + ((e && e.message) || e));
        self.deps.errorCodes.mark(res, 'STS-SSF-0118');
        return res.status(HttpStatus.INTERNAL_SERVER_ERROR).json({ err:
          'invalid_request',
                                      description: 'It could not be read.' });
      });
    });
    log.debug("Leaving SsfTransmitters.registerRoutes().");
  }

  // -------------------------------------------------------------------------
  // ONE SET: verified, then acted on, then recorded. `{ ok, acted } |
  // { ok: false, err, description, code }` — RFC 8935 / 8936 error codes.
  //
  // **A `jti` COUNTS AS SEEN ONLY ONCE A SET THAT VERIFIED WAS ACTED ON.** It
  // was looked up in the inbox before anything was checked, and the inbox
  // keeps refused SETs too, so a forged SET naming a `jti` made the partner's
  // own SET a duplicate: acknowledged and never acted on. The lookup was
  // also apart from the act, with the signature between them, so two copies
  // arriving together were both acted on.
  //
  // **AND THE INBOX IS NOT WHAT REMEMBERS IT.** It is a page's list, capped at
  // `ssf.foreignInboxMax` with the oldest dropped, so an old SET could be
  // sent again once enough others had arrived — an account-disabled after
  // the account-enabled that lifted it. Two cluster claims remember instead:
  // `SET_HANDLING` while one copy is acted on, short, so a process that goes
  // away in the middle leaves the partner's next attempt to act; and
  // `SET_DONE` afterwards, for as long as a claim lives. A SET whose `iat` is
  // older than that is recorded and not acted on, which is what keeps the
  // memory's end from being a second way in.
  // -------------------------------------------------------------------------
  /**
   * Takes one SET from a partner: verifies it (signature, `typ`, `iss`,
   * `aud`, a fresh `jti`), acts on a verified one as policy permits, and
   * records it. Product mode refuses an unverified SET.
   *
   * @param record - the relationship
   * @param token - the SET, as a compact JWS
   * @param via - `poll` or `push`
   * @returns a promise of `{ ok, acted }` or `{ ok: false, err, description,
   * code }`, with `retry` when the partner should send the SET again
   */
  async receive(record: Json, token: string, via: string): Promise<Json> {
    const { log, mode, now } = this.deps;
    log.debug("Entering SsfTransmitters.receive(). " + record.fedId + " " +
              via);
    const state = this.stateOf(record.fedId);
    const parts = String(token || '').split('.');
    let header: Json = null;
    let claims: Json = null;
    try {
      header = JSON.parse(Buffer.from(parts[0] || '', 'base64url')
        .toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1] || '', 'base64url')
        .toString('utf8'));
    } catch (e) {
      log.debug("Caught in SsfTransmitters.receive(): " +
                ((e && e.message) || e));
      header = null;
    }
    if (parts.length !== 3 || !header || !claims) {
      log.debug("Leaving SsfTransmitters.receive(). Malformed.");
      return this.refused(record, null, 'invalid_request',
        'This is not a Security Event Token.', 'STS-SSF-0118', via);
    }
    this.heldTo('set-claims', claims, { open: true }, 'received');
    const issuer = (state.config && state.config.issuer) || '';
    let problem = '';
    let err = 'invalid_request';
    let code = 'STS-SSF-0118';
    if (SET_TYPES.indexOf(String(header.typ || '').toLowerCase()) < 0) {
      problem = 'typ is not secevent+jwt';
    } else if (!issuer || claims.iss !== issuer) {
      problem = 'iss is ' + String(claims.iss) + ', not the partner\'s SSF ' +
                'issuer ' + (issuer || '(not discovered)');
      err = 'invalid_issuer';
      code = 'STS-SSF-0119';
    } else if (!this.audienceMatches(state, claims.aud)) {
      problem = 'aud does not name this stream\'s audience';
      err = 'invalid_audience';
      code = 'STS-SSF-0120';
    } else if (!claims.jti || !claims.events ||
               typeof claims.events !== 'object') {
      problem = 'a SET needs a jti and events';
    } else if (!Number.isFinite(claims.iat) || claims.iat * 1000 > now() +
               SsfProperties.PARTNER_SET_MAX_AHEAD_S * 1000) {
      // REQUIRED by RFC 8417 section 2.2, and what says how old a SET is.
      problem = 'a SET needs an iat, and one that is not in the future';
    }
    if (problem) {
      log.debug("Leaving SsfTransmitters.receive(). " + problem);
      return this.refused(record, claims, err, problem, code, via);
    }
    const verified = await this.verifies(state, token, header);
    if (!verified.ok && mode.refusesUnverifiedSignals()) {
      log.debug("Leaving SsfTransmitters.receive(). Unverified.");
      return this.refused(record, claims, 'invalid_key', 'The signature ' +
        'does not verify against the partner\'s keys: ' + verified.why,
        'STS-SSF-0121', via);
    }
    const claimed = verified.ok ? await this.takeSet(record, claims)
                                : { state: 'unverified' };
    if (claimed.state === 'duplicate') {
      // A SET acted on before: acknowledged, never acted on twice.
      log.debug("Leaving SsfTransmitters.receive(). A duplicate.");
      return { ok: true, acted: 0, duplicate: true };
    }
    if (claimed.state === 'busy' || claimed.state === 'unknown') {
      log.debug("Leaving SsfTransmitters.receive(). " + claimed.state);
      return { ok: false, retry: true, err: 'invalid_request',
        code: 'STS-SSF-0170', description: claimed.state === 'busy'
          ? 'This Security Event Token is being handled. Send it again ' +
            'shortly.'
          : 'Whether this Security Event Token was handled before could not ' +
            'be confirmed. Send it again shortly.' };
    }
    try {
      if (claimed.state === 'mine') {
        // What another process keeps waiting about this subject is known
        // here before this one is acted on.
        await require('../persistence/persistence').syncNow();
      }
      const result = await this.actOnSet(record, claims, verified, via,
                                         claimed.state === 'stale');
      if (result.owed) {
        // WHAT IS OWED IS WRITTEN DOWN BEFORE THE SET COUNTS AS SEEN, for
        // the partner forgets it once it is accepted.
        const kept = result.kept && await this.writtenDown();
        if (!kept) {
          // Not seen, then: the partner's next copy is looked at whole.
          inbox.delete(record.fedId + '|' + String(claims.jti));
          owedSignals.forget(FEDERATION + record.fedId, String(claims.jti));
          log.debug("Leaving SsfTransmitters.receive(). Not kept.");
          return { ok: false, retry: true, err: 'invalid_request',
            code: result.kept ? 'STS-SSF-0173' : 'STS-SSF-0174',
            description: 'This Security Event Token cannot be decided on ' +
              'now. Send it again shortly.' };
        }
      }
      if (claimed.state === 'mine') {
        await this.setDone(record, claims);
      }
      if (result.behind) {
        // It joined others about the same subject, which may be decidable
        // by now.
        await this.answerOwed(record.fedId);
      }
      log.debug("Leaving SsfTransmitters.receive(). Handled.");
      return result;
    } finally {
      // Given back last, so a second copy finds the SET done or not begun.
      if (claimed.handling) {
        await this.deps.clusterClaims.release(claimed.handling);
      }
    }
  }

  // Whether a verified SET is this caller's to act on: `mine`, `duplicate`
  // (acted on before), `stale` (too old for the memory of the ones acted
  // on), `busy` (another copy is being acted on) or `unknown` (the claim
  // store could not be asked). A caller told `mine` gives `handling` back.
  private async takeSet(record: Json, claims: Json): Promise<Json> {
    const { log, now, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.takeSet().");
    const value = record.fedId + '|' + String(claims.jti);
    const unknown = function (why: unknown): Json {
      log.debug("Entering unknown().");
      log.error(errorCodes.tag('STS-SSF-0170') + 'ssf: the claim store ' +
                'could not be asked whether a SET from ' + record.fedId +
                ' was already acted on (' + (why || 'no reason given') +
                '); it is not acted on, and the partner is asked to send it ' +
                'again.');
      log.debug("Leaving unknown().");
      return { state: 'unknown' };
    };
    if (claims.iat * 1000 < now() -
        SsfProperties.PARTNER_SET_MAX_AGE_S * 1000) {
      log.debug("Leaving SsfTransmitters.takeSet(). Too old.");
      return { state: 'stale' };
    }
    const handling = await this.deps.clusterClaims.claim({
      scope: SET_HANDLING, value: value,
      ttlMs: SsfProperties.PARTNER_SET_HANDLING_MS });
    if (!handling.ok) {
      log.debug("Leaving SsfTransmitters.takeSet(). Not taken: " +
                handling.reason);
      return handling.reason === 'used' ? { state: 'busy' }
                                        : unknown(handling.why);
    }
    let done = false;
    try {
      done = await this.deps.clusterClaims.isClaimed({ scope: SET_DONE,
                                                       value: value });
    } catch (e) {
      log.debug("Caught in SsfTransmitters.takeSet(): " +
                ((e && e.message) || e));
      await this.deps.clusterClaims.release(handling.handle);
      log.debug("Leaving SsfTransmitters.takeSet(). Store unavailable.");
      return unknown((e && e.message) || e);
    }
    const row = inbox.get(value);
    if (done || (row && row.verified)) {
      // The row alone: acted on before these claims existed, or the claim
      // could not be written after the act.
      await this.deps.clusterClaims.release(handling.handle);
      log.debug("Leaving SsfTransmitters.takeSet(). Done before.");
      return { state: 'duplicate' };
    }
    log.debug("Leaving SsfTransmitters.takeSet(). Taken.");
    return { state: 'mine', handling: handling.handle };
  }

  // Remembers a SET that was acted on, for as long as a claim lives.
  private async setDone(record: Json, claims: Json): Promise<void> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.setDone().");
    const kept = await this.deps.clusterClaims.claim({ scope: SET_DONE,
      value: record.fedId + '|' + String(claims.jti),
      ttlMs: SsfProperties.PARTNER_SET_KEEP_MS });
    if (!kept.ok && kept.reason !== 'used') {
      log.error(errorCodes.tag('STS-SSF-0170') + 'ssf: a SET from ' +
                record.fedId + ' was acted on and the claim store could not ' +
                'remember it (' + (kept.why || 'no reason given') + '); a ' +
                'copy is recognised while its row is in the inbox.');
    }
    log.debug("Leaving SsfTransmitters.setDone().");
  }

  // Commits what is written so far: false when it could not be.
  private async writtenDown(): Promise<boolean> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.writtenDown().");
    try {
      await writeScope.outside('ssf.owed-signals', async function () {
        log.debug("SsfTransmitters.writtenDown(): what is owed is kept.");
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-SSF-0173') + 'ssf: a signal nobody ' +
                'could decide on could not be written down, and is not ' +
                'accepted: ' + ((e && e.message) || e));
      log.debug("Leaving SsfTransmitters.writtenDown(). Not written.");
      return false;
    }
    log.debug("Leaving SsfTransmitters.writtenDown().");
    return true;
  }

  // What an event is about, for the order events are answered in: the person
  // here, or the subject as the partner wrote it.
  private aboutOf(uri: string, mapped: Json, subject: Json): string {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.aboutOf().");
    log.debug("Leaving SsfTransmitters.aboutOf().");
    if (!/\/device-compliance-change$/.test(uri) && mapped.username) {
      return 'user:' + String(mapped.username).toLowerCase();
    }
    return 'subject:' + JSON.stringify((subject && subject.device) ||
                                       subject);
  }

  /**
   * Decides again on the signals one relationship's partner sent that nobody
   * could decide on, in the ambient realm: in the order they happened for one
   * subject, each reaction once, and only on what was there when the event
   * was received.
   *
   * @param fedId - the relationship
   * @returns a promise of `{ answered, owed }`
   */
  answerOwed(fedId: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.answerOwed(). " + fedId);
    log.debug("Leaving SsfTransmitters.answerOwed().");
    return owedSignals.answer(FEDERATION + fedId, async (row: Json,
                                                         asked: Json) => {
      const record = this.deps.federation().get(fedId);
      if (!record) {
        return { pending: null };
      }
      if (!this.receives(record)) {
        return { pending: row.pending, why: 'the relationship, or its ' +
                                            'signals, are turned off' };
      }
      const subject = row.claims.sub_id || null;
      const mapped = this.personFor(record, subject);
      const late: Json = { row: row, pending: {}, why: '', asked: asked };
      const done: Json[] = [];
      for (const uri of Object.keys(row.pending)) {
        done.push(...await this.actOn(record, uri,
          row.claims.events[uri] || {}, mapped, subject, row.jti, late));
      }
      const left = Object.keys(late.pending).length > 0;
      const key = fedId + '|' + row.jti;
      const held = inbox.get(key);
      if (held && (done.length || !left)) {
        inbox.set(key, Object.assign({}, held, { reactions:
          (held.reactions || []).filter(function (r: Json): boolean {
            return left || r.why !== NOT_YET;
          }).concat(done) }));
      }
      const acted = done.filter(function (r: Json): boolean {
        return !!r.done;
      }).length;
      if (acted) {
        const current = this.stateOf(fedId);
        current.counts = current.counts || {};
        current.counts.acted = (current.counts.acted || 0) + acted;
        this.save(current);
      }
      return { pending: left ? late.pending : null, why: late.why };
    });
  }

  // Acts on one SET that passed `receive()`'s checks, where it verified and
  // is not `stale`, and records it.
  private async actOnSet(record: Json, claims: Json, verified: Json,
                         via: string, stale: boolean): Promise<Json> {
    const { log, now, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.actOnSet().");
    const events = Object.keys(claims.events);
    const subject = claims.sub_id || null;
    const mapped = verified.ok ? this.personFor(record, subject)
                               : { username: '', why: 'unverified' };
    const reactions: Json[] = [];
    let acted = 0;
    const owing: Json = { row: null, pending: {}, why: '', blocked: [] };
    const about = events.map((uri) => {
      return this.aboutOf(uri, mapped, subject);
    });
    // One about the same subject waits, so this one waits behind it.
    const behind = verified.ok && !stale &&
      owedSignals.waitingFor(FEDERATION + record.fedId, about);
    if (stale) {
      log.warn(errorCodes.tag('STS-SSF-0171') + 'ssf: a SET from ' +
               record.fedId + ' was issued more than ' +
               SsfProperties.PARTNER_SET_MAX_AGE_S + ' seconds ago; it is ' +
               'recorded and not acted on.');
    }
    if (verified.ok && !stale) {
      for (const uri of events) {
        if (behind && uri.indexOf(SSF_PREFIX) !== 0) {
          owing.pending[uri] = null;
          owing.why = 'an earlier signal about the same subject is waiting';
          reactions.push({ event: uri.replace(/^.*\//, ''), reaction: '',
                           done: false, why: NOT_YET });
          continue;
        }
        const done = await this.actOn(record, uri, claims.events[uri] || {},
                                      mapped, subject, String(claims.jti),
                                      owing);
        done.forEach(function (one: Json) {
          reactions.push(one);
          if (one.done) {
            acted++;
          }
        });
      }
    }
    this.record(record, {
      jti: String(claims.jti), via: via, receivedAt: now(),
      verified: !!verified.ok, refusal: '', why: verified.ok
        ? (stale ? 'too old to act on' : '')
        : 'unverified: ' + verified.why,
      events: events, subject: subject, person: mapped.username || '',
      mapping: mapped.why || '', reactions: reactions,
      iat: Number(claims.iat) || 0 });
    const current = this.stateOf(record.fedId);
    current.counts = current.counts || {};
    current.counts.received = (current.counts.received || 0) + 1;
    current.counts.verified = (current.counts.verified || 0) +
      (verified.ok ? 1 : 0);
    current.counts.acted = (current.counts.acted || 0) + acted;
    this.save(current);
    const owed = Object.keys(owing.pending).length > 0;
    const kept = owed && owedSignals.keep({
      receiver: FEDERATION + record.fedId, jti: String(claims.jti),
      claims: claims, about: about, pending: owing.pending,
      blocked: owing.blocked, why: owing.why });
    log.debug("Leaving SsfTransmitters.actOnSet(). " + acted + " acted.");
    return owed ? { ok: true, acted: acted, owed: true, kept: kept,
                    behind: behind } : { ok: true, acted: acted };
  }

  private audienceMatches(state: Json, aud: Json): boolean {
    this.deps.log.debug("Entering SsfTransmitters.audienceMatches().");
    const given = Array.isArray(aud) ? aud.map(String)
                                     : (aud ? [String(aud)] : []);
    const want = state.streamAud || [];
    this.deps.log.debug("Leaving SsfTransmitters.audienceMatches().");
    return want.length > 0 && given.some(function (one: string) {
      return want.indexOf(one) >= 0;
    });
  }

  // The signature, against the partner's keys: the kid named, else each;
  // the algorithms this service verifies, never taken from the token.
  private async verifies(state: Json, token: string,
                         header: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.verifies().");
    // WHICH KEYS COUNT (#2149): the `ssf-set` use case's list. By default the
    // keys at the jwks_uri the partner's configuration names, as before; a
    // key set bound to this relationship adds its keys, and a list without
    // `registered-keys` leaves the discovered jwks_uri out.
    const sources: Json = require('../common/truststores')
      .keySources('ssf-set', { kind: 'federation', id: state.fedId });
    const discovered = !!(state.config && state.config.jwks_uri);
    if ((!sources.registered || !discovered) && !sources.sets.length) {
      log.debug("Leaving SsfTransmitters.verifies(). No keys known.");
      return { ok: false, why: sources.registered ?
        'the partner\'s configuration was never discovered' :
        'no key set bound to this partner is named by the ssf-set use case' };
    }
    const keys: Json[] = [];
    const fetchKeys = async (uri: string): Promise<void> => {
      log.debug("Entering fetchKeys().");
      const got: Json = await this.deps.jwks().ensure(uri, header.kid || '');
      (got && got.jwks && Array.isArray(got.jwks.keys) ? got.jwks.keys : [])
        .forEach(function (k: Json) {
          keys.push(k);
        });
      log.debug("Leaving fetchKeys().");
    };
    if (sources.registered && discovered) {
      await fetchKeys(String(state.config.jwks_uri));
    }
    for (const set of sources.sets) {
      if (set.uri) {
        await fetchKeys(String(set.uri));
      } else {
        (set.keys || []).forEach(function (k: Json) {
          keys.push(k);
        });
      }
    }
    const candidates = keys.filter(function (k: Json) {
      return !header.kid || k.kid === header.kid;
    }).filter(function (k: Json) {
      // A transmitter's key that carries an x5c is held to it (#1360).
      return require('../common/certificate_trust').bareKey(k).ok;
    });
    let why = candidates.length ? '' : 'no key ' + (header.kid ? 'with kid ' +
      header.kid + ' ' : '') + 'at the partner\'s jwks_uri';
    for (const jwk of candidates) {
      try {
        stsCrypto.verifyCompactJws(token, jwk,
          { algorithms: stsCrypto.JWS_ASYMMETRIC_ALGS });
        log.debug("Leaving SsfTransmitters.verifies(). Verified.");
        return { ok: true, why: '' };
      } catch (e) {
        log.debug("Caught in SsfTransmitters.verifies(): " +
                  ((e && e.message) || e));
        why = String((e && e.message) || e);
      }
    }
    log.debug("Leaving SsfTransmitters.verifies(). Not verified.");
    return { ok: false, why: why };
  }

  private refused(record: Json, claims: Json, err: string,
                  description: string, code: string, via: string): Json {
    const { log, now } = this.deps;
    log.debug("Entering SsfTransmitters.refused(). " + code);
    if (claims && claims.jti) {
      this.record(record, { jti: String(claims.jti), via: via,
        receivedAt: now(), verified: false, refusal: err,
        why: description, events: Object.keys(claims.events || {}),
        subject: claims.sub_id || null, person: '', mapping: '',
        reactions: [], iat: Number(claims.iat) || 0 });
    }
    const current = this.stateOf(record.fedId);
    current.counts = current.counts || {};
    current.counts.refused = (current.counts.refused || 0) + 1;
    this.save(current);
    log.debug("Leaving SsfTransmitters.refused().");
    return { ok: false, err: err, description: description, code: code };
  }

  // What arrived, capped per realm: the oldest goes first.
  private record(record: Json, row: Json): void {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.record().");
    const cap = Math.max(10, this.setting('ssf.foreignInboxMax'));
    // A SET that did not verify has a row of its own: it names whatever `jti`
    // its sender wrote, and must not stand in for the partner's.
    const key = record.fedId + (row.verified ? '|' : '|unverified|') +
      row.jti;
    if (inbox.size >= cap) {
      const oldest = inbox.keys().next().value;
      if (oldest !== undefined) {
        inbox.delete(oldest);
      }
    }
    inbox.set(key, Object.assign({ relationship: record.fedId }, row));
    log.debug("Leaving SsfTransmitters.record().");
  }

  // -------------------------------------------------------------------------
  // THE PERSON A FOREIGN SUBJECT NAMES (header point 4), or why nobody.
  // -------------------------------------------------------------------------
  /**
   * Finds the one local person a partner's subject names through the
   * relationship: an `iss_sub` (or, from a signals-only partner, an `opaque`)
   * subject by its link, an `email` only where the relationship allows it.
   *
   * @param record - the relationship
   * @param subject - the SET's subject
   * @returns `{ username, ... }`, with `why` when it names nobody
   */
  personFor(record: Json, subject: Json): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.personFor().");
    let s = subject;
    if (s && s.format === 'complex') {
      s = s.user || null;
    }
    if (!s || !s.format) {
      log.debug("Leaving SsfTransmitters.personFor(). No subject.");
      return { username: '', why: 'the SET names no user subject' };
    }
    const federation = this.deps.federation();
    const links = this.deps.links();
    const signalsOnly = !federation.signsIn(record);
    let found: Json[] = [];
    if (s.format === 'iss_sub') {
      const iss = String(s.iss || '');
      if (signalsOnly) {
        // A link an administrator wrote names the iss itself (#374).
        found = federation.peopleLinkedBy(links.linkValue(record.fedId, iss,
          String(s.sub || '')));
      } else {
        // A sign-in partner's people are linked under its fedPeer — the
        // identifier it signs them in with — whichever of its two names
        // the subject carries.
        const peer = String(record.fedPeer || '');
        if (iss !== peer && iss !== federation.signalsIssuerOf(record)) {
          log.debug("Leaving SsfTransmitters.personFor(). Another issuer.");
          return { username: '', why: 'the subject\'s iss ' + iss +
                   ' is neither the partner (' + peer + ') nor its SSF ' +
                   'issuer' };
        }
        found = federation.peopleLinkedBy(links.linkValue(record.fedId, peer,
          String(s.sub || '')));
      }
    } else if (s.format === 'opaque' && signalsOnly) {
      found = federation.peopleLinkedBy(links.linkValue(record.fedId,
        links.OPAQUE, String(s.id || '')));
    } else if (s.format === 'email') {
      if (!federation.boolOf(record.fedSignalEmailMatch, false)) {
        log.debug("Leaving SsfTransmitters.personFor(). No email match.");
        return { username: '', why: 'the relationship does not allow a ' +
                                    'match by mail (fedSignalEmailMatch)' };
      }
      found = federation.peopleByMail(String(s.email || ''));
    } else {
      log.debug("Leaving SsfTransmitters.personFor(). Format.");
      return { username: '', why: 'a ' + s.format + ' subject names nobody ' +
                                  'here' };
    }
    if (found.length !== 1) {
      log.debug("Leaving SsfTransmitters.personFor(). " + found.length);
      return { username: '', why: found.length ? 'the subject names ' +
        found.length + ' people, which is none of them' :
        'nobody here is linked to the subject' };
    }
    log.debug("Leaving SsfTransmitters.personFor(). Found.");
    return { username: String(found[0].username), why: '' };
  }

  // A CAEP session-revoked's session, where a complex subject names one: the
  // OpenID Connect `sid` (or SAML session index) the partner gave it.
  private sessionIdOf(subject: Json): string {
    this.deps.log.debug("Entering SsfTransmitters.sessionIdOf().");
    const session = subject && subject.format === 'complex'
      ? subject.session : null;
    this.deps.log.debug("Leaving SsfTransmitters.sessionIdOf().");
    return session ? String(session.id || session.sub || '') : '';
  }

  // -------------------------------------------------------------------------
  // ONE EVENT, ACTED ON AS THE POLICY SAYS (header point 3).
  //
  // What could not be decided, or not be done for something that could not
  // be read, is put in `owing.pending` under the event's URI. `owing.row` is
  // the row being answered where the event has waited (`owed_signals.ts`):
  // only the reactions it still owes are looked at then, each is claimed
  // before it is taken, and it reaches what was there when it arrived.
  // -------------------------------------------------------------------------
  private async actOn(record: Json, uri: string, body: Json, mapped: Json,
                      subject: Json, jti: string,
                      owing: Json): Promise<Json[]> {
    const { log, mode } = this.deps;
    log.debug("Entering SsfTransmitters.actOn(). " + uri);
    const family = uri.indexOf(CAEP_PREFIX) === 0 ? 'caep'
      : uri.indexOf(RISC_PREFIX) === 0 ? 'risc'
      : uri.indexOf(SSF_PREFIX) === 0 ? 'ssf' : '';
    const short = uri.replace(/^.*\//, '');
    const out: Json[] = [];
    if (uri === AGENT_COMPROMISED) {
      log.debug("Leaving SsfTransmitters.actOn(). An agent.");
      return this.agentCompromised(record, uri, subject, owing);
    }
    const row = owing.row;
    if (family === 'ssf') {
      const state = this.stateOf(record.fedId);
      if (short === 'verification' && body.state &&
          body.state === state.verifyState) {
        state.verifiedAt = this.deps.now();
        state.verifyState = '';
        this.save(state);
        out.push({ event: short, reaction: 'verified', done: false });
      } else if (short === 'verification' && !body.state) {
        // A TRANSMITTER-INITIATED VERIFICATION (SSF 1.0 section 8.1.4,
        // #932): it carries no state, answers no request of this realm's,
        // and proves only that the stream delivers. Acknowledged, recorded,
        // and the stream's last verification left as it was.
        out.push({ event: short, reaction: '', done: false,
                   why: 'transmitter-initiated: no state to match' });
      } else if (short === 'stream-updated') {
        // SECTION 8.1.5 (#932): the partner says its stream's status
        // changed. What is held is what it says, as a read of the status
        // would answer.
        if (body.status) {
          state.streamStatus = String(body.status);
          this.save(state);
        }
        out.push({ event: short, reaction: 'status-recorded', done: false,
                   status: String(body.status || '') });
      }
      log.debug("Leaving SsfTransmitters.actOn(). SSF.");
      return out;
    }
    if (!family) {
      log.debug("Leaving SsfTransmitters.actOn(). Not CAEP or RISC.");
      return [{ event: short, reaction: '', done: false,
                why: 'not a CAEP or RISC event' }];
    }
    // A session-revoked IS A REVOCATION WHOEVER INITIATED IT (#932). Until
    // then one with `initiating_entity` `policy` was dropped as "an expiry
    // at the partner", because this service's own transmitter sends
    // `policy` for a lifetime that ran out. CAEP 1.0 section 2 makes
    // `policy` "a policy evaluation", which is a device found
    // non-compliant as often as a lifetime: the event still says the
    // session "has been revoked" (section 3.1), and the reactions are the
    // signal-response policy's to decide, as for every other entity.
    const federation = this.deps.federation();
    const pep = this.deps.signalPep();
    const RESPONSE = pep.RESPONSE || {};
    const question = uri + '|' + String(body.current_level || '');
    const decided: Json = (row && owing.asked.get(question)) || pep.decide({
      event: short, family: family, surface: 'federation:' + record.fedId,
      level: String(body.current_level || ''),
      kind: federation.signsIn(record) ? 'sign-in' : 'signals-only' },
    !!row);
    if (row) {
      owing.asked.set(question, decided);
    }
    const wanted: string[] | null = row ? row.pending[uri] : null;
    const isWanted = function (one: string): boolean {
      log.debug("Entering isWanted().");
      log.debug("Leaving isWanted().");
      return !wanted || wanted.indexOf(one) >= 0;
    };
    const permitted: string[] = (decided.reactions || []).filter(isWanted);
    const undecided: string[] = (decided.undecided || []).filter(isWanted);
    const owe = function (reactions: string[], why: string): void {
      log.debug("Entering owe().");
      owing.pending[uri] = (owing.pending[uri] || []).concat(reactions);
      owing.why = owing.why || why;
      if (!row && !out.some(function (one: Json): boolean {
        return one.why === NOT_YET;
      })) {
        out.push({ event: short, reaction: '', done: false, why: NOT_YET });
      }
      log.debug("Leaving owe().");
    };
    const observe = mode.observesSignalsOnly();
    // A DEVICE'S COMPLIANCE (#164, #374) names a device, not a person, so it
    // is decided before the person is needed — and through the policy and
    // the observe gate like every other reaction.
    if (family === 'caep' && short === 'device-compliance-change') {
      if (undecided.indexOf(RESPONSE.SET_DEVICE_COMPLIANCE) >= 0) {
        owe([RESPONSE.SET_DEVICE_COMPLIANCE], decided.why);
        log.debug("Leaving SsfTransmitters.actOn(). Device: undecided.");
        return out;
      }
      if (permitted.indexOf(RESPONSE.SET_DEVICE_COMPLIANCE) < 0) {
        log.debug("Leaving SsfTransmitters.actOn(). Device: not permitted.");
        return [{ event: short, reaction: '', done: false,
                  why: 'the signal-response policy permits no reaction' }];
      }
      if (observe) {
        log.debug("Leaving SsfTransmitters.actOn(). Device: observed.");
        return [{ event: short, reaction: RESPONSE.SET_DEVICE_COMPLIANCE,
                  observed: true, done: false }];
      }
      const claimed = await this.claimLate(row, uri,
        RESPONSE.SET_DEVICE_COMPLIANCE);
      if (!claimed.mine) {
        if (claimed.why) {
          owe([RESPONSE.SET_DEVICE_COMPLIANCE], claimed.why);
        }
        log.debug("Leaving SsfTransmitters.actOn(). Device: not claimed.");
        return out;
      }
      log.debug("Leaving SsfTransmitters.actOn(). A device.");
      return [this.deviceCompliance(record, body, subject)];
    }
    // AN AI AGENT'S LEVEL OF RISK (#3028) is no person's either.
    if (family === 'caep' && short === 'risk-level-change' && subject &&
        subject.format === 'complex' && subject.agent) {
      log.debug("Leaving SsfTransmitters.actOn(). An agent's risk.");
      return this.agentRisk(record, uri, subject, body, owing);
    }
    if (!mapped.username) {
      log.debug("Leaving SsfTransmitters.actOn(). Nobody.");
      return [{ event: short, reaction: '', done: false,
                why: mapped.why || 'the subject names nobody here' }];
    }
    const PERSON = [RESPONSE.REVOKE_GRANTS, RESPONSE.END_PARTNER_SESSIONS,
      RESPONSE.BLOCK_RELATIONSHIP, RESPONSE.UNBLOCK_RELATIONSHIP,
      RESPONSE.END_PERSON_SESSIONS, RESPONSE.DISABLE_ACCOUNT,
      RESPONSE.ENABLE_ACCOUNT];
    // THE SESSIONS THIS RELATIONSHIP STARTED THAT A session-revoked NAMES
    // (#432), worked out BEFORE any reaction runs: ending the partner's
    // sessions is another reaction, and what was issued on them is still
    // recorded against their ids after they are gone.
    // Null from partnerSessionIds is an unread index, and only on a
    // session-revoked event. The same null when this is not that event
    // means "do not narrow", which revokes every grant. The flag keeps
    // those two apart: an unread walk must not revoke nothing, and must
    // not revoke everything.
    const sessionRevoked = family === 'caep' && short === 'session-revoked';
    const before: number | undefined = row ? row.at : undefined;
    const partnerSessions = sessionRevoked
      ? this.partnerSessionIds(record, mapped.username,
                               this.sessionIdOf(subject), before) : null;
    const sessionsUnread = sessionRevoked && partnerSessions == null;
    for (const reaction of permitted) {
      if (PERSON.indexOf(reaction) < 0) {
        continue;
      }
      // THE OPERATOR'S SWITCH (#432): `ssf.signalsRevokeGrants` off records
      // the reaction as skipped, whatever the policy permitted — in
      // development too, so a run that would have revoked says it would not.
      if (reaction === RESPONSE.REVOKE_GRANTS &&
          this.deps.config.value('ssf.signalsRevokeGrants') === false) {
        out.push({ event: short, reaction: reaction, done: false,
                   skipped: 'ssf.signalsRevokeGrants is off' });
        continue;
      }
      if (observe) {
        out.push({ event: short, reaction: reaction, observed: true,
                   done: false });
        continue;
      }
      if (row && this.needsSessions(RESPONSE, reaction, sessionRevoked) &&
          (sessionsUnread ||
           this.deps.authn().sessionsForRelationship(record.fedId) == null)) {
        owe([reaction], 'the sessions could not be read');
        continue;
      }
      const claimed = await this.claimLate(row, uri, reaction);
      if (!claimed.mine) {
        if (claimed.why) {
          owe([reaction], claimed.why);
        }
        continue;
      }
      const done = await this.react(record, reaction, short, mapped.username,
                                    RESPONSE, { jti: jti,
                                      sid: this.sessionIdOf(subject),
                                      partnerSessions: partnerSessions,
                                      sessionsUnread: sessionsUnread,
                                      before: before,
                                      blocked: !!row &&
                                        row.blocked.indexOf(uri) >= 0 });
      if (done.unread) {
        // Nothing of it, or not all of it, could be done without knowing
        // what they hold. What was done is not undone by doing it again.
        delete done.unread;
        if (claimed.handle) {
          await owedSignals.giveBack(claimed);
        }
        owe([reaction], done.why);
        if (row) {
          continue;
        }
        if (reaction === RESPONSE.BLOCK_RELATIONSHIP) {
          owing.blocked.push(uri);
        }
        log.warn(this.deps.errorCodes.tag('STS-SSF-0173') + 'ssf: ' +
                 reaction + ' to a ' + short + ' from the partner of ' +
                 record.fedId + ' is still owed: ' + done.why + '.');
      }
      out.push(done);
    }
    const owedHere = undecided.filter(function (one: string): boolean {
      return PERSON.indexOf(one) >= 0;
    });
    if (owedHere.length) {
      owe(owedHere, decided.why);
    }
    if (wanted) {
      // The type conditional access reads was recorded on arrival. One that
      // only waited its turn has not been looked at yet.
      log.debug("Leaving SsfTransmitters.actOn(). Answered late.");
      return out;
    }
    if (!out.length && !owing.pending[uri]) {
      out.push({ event: short, reaction: '', done: false,
                 why: 'the signal-response policy permits no reaction' });
    }
    // THE SIGNAL TYPE CONDITIONAL ACCESS READS (#1396). Recorded for the
    // person this event mapped, and only then: the empty-username return
    // above never reaches here. A throw must not fail the delivery.
    try {
      require('../conditional-access/ca_service').noteSignal(
        mapped.username, short);
    } catch (e) {
      log.debug("Caught in SsfTransmitters.actOn(): " +
                ((e && e.message) || e));
      log.error(require('../common/error_codes').tag('STS-CA-0002') +
        'ssf: the conditional-access signal for ' + mapped.username +
        ' was not recorded: ' + ((e && e.message) || e));
    }
    log.debug("Leaving SsfTransmitters.actOn(). " + out.length);
    return out;
  }

  // WHAT A PARTNER SAYS OF AN AI AGENT OF THIS REALM (#3028). The caller has
  // verified the SET and that this relationship is one whose signals are
  // taken; what follows is the signal-response policy's, and a development
  // realm only observes it, as with every other reaction. One that could not
  // be decided, or not be done for something that could not be read, stays
  // owed (`actOn()`).
  private async aboutAgent(record: Json, uri: string, subject: Json,
    owing: Json, said: { event: string;
    family: string; level: string; reaction: string; code: string;
    act(id: string, from: string): Json }): Promise<Json[]> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfTransmitters.aboutAgent(). " + said.event);
    const federation = this.deps.federation();
    const event = said.event;
    const reaction = said.reaction;
    const from = 'federation:' + record.fedId;
    const row = owing.row;
    const owe = function (why: string): Json[] {
      log.debug("Entering owe().");
      owing.pending[uri] = [reaction];
      owing.why = owing.why || why;
      log.debug("Leaving owe().");
      return row ? [] : [{ event: event, reaction: '', done: false,
                           why: NOT_YET }];
    };
    const question = uri + '|' + said.level;
    const decided: Json = (row && owing.asked.get(question)) ||
      this.deps.signalPep().decide({ event: event,
        family: said.family, surface: from, level: said.level,
        kind: federation.signsIn(record) ? 'sign-in' : 'signals-only' },
      !!row);
    if (row) {
      owing.asked.set(question, decided);
    }
    if ((decided.undecided || []).indexOf(reaction) >= 0) {
      log.debug("Leaving SsfTransmitters.aboutAgent(). Undecided.");
      return owe(decided.why);
    }
    if ((decided.reactions || []).indexOf(reaction) < 0) {
      log.debug("Leaving SsfTransmitters.aboutAgent(). Not permitted.");
      return [{ event: event, reaction: '', done: false,
                why: 'the signal-response policy permits no reaction' }];
    }
    if (this.deps.mode.observesSignalsOnly()) {
      log.debug("Leaving SsfTransmitters.aboutAgent(). Observed.");
      return [{ event: event, reaction: reaction, observed: true,
                done: false }];
    }
    const claimed = await this.claimLate(row, uri, reaction);
    if (!claimed.mine) {
      log.debug("Leaving SsfTransmitters.aboutAgent(). Not claimed.");
      return claimed.why ? owe(claimed.why) : [];
    }
    let result: Json;
    let unread = false;
    try {
      result = said.act(SsfTransmitters.agentNamed(subject), from);
    } catch (e) {
      log.debug("Caught in SsfTransmitters.aboutAgent(): " +
                ((e && e.message) || e));
      result = { ok: false, errors: [String((e && e.message) || e)] };
      unread = true;
    }
    if (!result || result.ok !== true) {
      const why = ((result && result.errors) || []).join(' ');
      if (!row || !unread) {
        log.warn(errorCodes.tag(said.code) + 'ssf: ' + from + ' sent ' +
                 event + ' about an agent and it was not acted on: ' + why);
      }
      if (unread) {
        // Doing it again undoes nothing of what was done.
        if (claimed.handle) {
          await owedSignals.giveBack(claimed);
        }
        log.debug("Leaving SsfTransmitters.aboutAgent(). Owed.");
        return owe(why);
      }
      log.debug("Leaving SsfTransmitters.aboutAgent(). Not done.");
      return [{ event: event, reaction: reaction, done: false, why: why }];
    }
    log.debug("Leaving SsfTransmitters.aboutAgent(). " + result.done);
    return [Object.assign({ event: event, reaction: reaction,
                            done: result.done === true },
      result.done === true ? {} : { why: result.why })];
  }

  // The URN a subject names an AI agent by, or ''.
  private static agentNamed(subject: Json): string {
    helpers.log.debug("Entering SsfTransmitters.agentNamed().");
    const named = subject && subject.format === 'complex' ? subject.agent
                                                          : subject;
    helpers.log.debug("Leaving SsfTransmitters.agentNamed().");
    return named && named.format === 'uri' ? String(named.uri || '') : '';
  }

  // Its runtime is compromised: this service's own event type.
  private async agentCompromised(record: Json, uri: string, subject: Json,
                                 owing: Json): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.agentCompromised().");
    const out = await this.aboutAgent(record, uri, subject, owing, {
      event: AGENT_COMPROMISED.slice(ssfEvents.STS_PREFIX.length),
      family: 'sts', level: '', code: 'STS-AGENT-0564',
      reaction: this.deps.signalPep().RESPONSE.SUSPEND_AGENT,
      act: (id, from) => {
        const result = this.deps.agents().compromised(id, { actor: from });
        return Object.assign({}, result, { done: result.suspended,
          why: 'the agent was stopped already' });
      } });
    log.debug("Leaving SsfTransmitters.agentCompromised(). " + out.length);
    return out;
  }

  // Its level of risk changed there: CAEP risk-level-change.
  private async agentRisk(record: Json, uri: string, subject: Json,
                          body: Json, owing: Json): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.agentRisk().");
    const level = String(body.current_level || '');
    const out = await this.aboutAgent(record, uri, subject, owing, {
      event: 'risk-level-change', family: 'caep', level: level,
      code: 'STS-AGENT-0534',
      reaction: this.deps.signalPep().RESPONSE.SCORE_AGENT,
      act: (id, from) => {
        const held = this.deps.agents().one(id.replace(/^urn:uuid:/i, ''));
        const result = !held ? { ok: false, errors: ['No such agent.'] }
          : this.deps.agentFacts().reported({ subject: held.identifier,
            level: level, source: from,
            reason: String(body.risk_reason || '') });
        return Object.assign({}, result, { done: result.changed,
          why: 'it does not raise what this partner said before' });
      } });
    log.debug("Leaving SsfTransmitters.agentRisk(). " + out.length);
    return out;
  }

  // The ids of the sessions this relationship started for the person — the
  // one `sid` names where the event gave one — live or not yet swept (#432).
  // `before` leaves out what began since.
  private partnerSessionIds(record: Json, username: string, sid: string,
                            before?: number): string[] | null {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.partnerSessionIds(). " +
              record.fedId);
    const out: string[] = [];
    if (!username) {
      log.debug("Leaving SsfTransmitters.partnerSessionIds(). Nobody.");
      return out;
    }
    const wanted = String(username).toLowerCase();
    let authn: Json = null;
    try {
      authn = this.deps.authn();
    } catch (e) {
      log.debug("Caught in SsfTransmitters.partnerSessionIds(): " +
                ((e && e.message) || e));
      authn = null;
    }
    if (authn) {
      // The column narrows by relationship. The username and the partner
      // sid are still compared on the sealed body, live or not yet swept.
      // Null is unread. [] is a relationship that started no session.
      // A missing authn module above stays [], which is not this case.
      const held = authn.sessionsForRelationship(record.fedId);
      if (held == null) {
        log.debug("Leaving SsfTransmitters.partnerSessionIds(). Unread.");
        return null;
      }
      held.forEach(
        (session: Json): void => {
          const held = session && session.fedPartnerSession;
          if (!held || held.relationship !== record.fedId) {
            return;
          }
          if (String((session.user && session.user.username) || '')
                .toLowerCase() !== wanted) {
            return;
          }
          if (sid && String(held.sid || held.sessionIndex || '') !== sid) {
            return;
          }
          if (this.beganSince(session, before)) {
            return;
          }
          out.push(String(session.id));
        });
    }
    log.debug("Leaving SsfTransmitters.partnerSessionIds(). " + out.length);
    return out;
  }

  // THE SESSIONS THIS RELATIONSHIP STARTED FOR THE PERSON — the one `sid`
  // names where the event gave one — ended through the one model, as the
  // partner's own sign-out ends them (#167).
  private endPartnerSessions(record: Json, username: string, sid: string,
                             by: string, before?: number): number | null {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.endPartnerSessions(). " +
              record.fedId);
    const authn = this.deps.authn();
    const logout = this.deps.logout();
    const wanted = String(username).toLowerCase();
    const matching: Json[] = [];
    // Same column, then the sealed body: lowercased username, and sid or
    // sessionIndex. An ended row is not ended again. Null is unread:
    // ending nobody and reporting 0 would say the walk finished.
    const held = authn.sessionsForRelationship(record.fedId);
    if (held == null) {
      log.debug("Leaving SsfTransmitters.endPartnerSessions(). Unread.");
      return null;
    }
    held.forEach(
      (session: Json): void => {
        const held = session && session.fedPartnerSession;
        if (!held || held.relationship !== record.fedId) {
          return;
        }
        if (String((session.user && session.user.username) || '')
              .toLowerCase() !== wanted) {
          return;
        }
        if (authn.sessionEnded(session)) {
          return;
        }
        if (sid && String(held.sid || held.sessionIndex || '') !== sid) {
          return;
        }
        if (this.beganSince(session, before)) {
          return;
        }
        matching.push(session);
      });
    let ended = 0;
    matching.forEach(function (session: Json): void {
      if (logout) {
        const result = logout.endPartnerSession(session, {
          by: by, channel: 'internal',
          // The signal-response policy decided it (#242).
          initiatingEntity: 'policy' });
        ended += ((result && result.terminated) || []).length ? 1 : 0;
      }
    });
    log.debug("Leaving SsfTransmitters.endPartnerSessions(). " + ended);
    return ended;
  }

  // ---------------------------------------------------------------------------
  // signal-revoke-grants (#432, rcbj's decision 1): the person's GNAP grants
  // and OAuth grants, tokens and codes, through `logout.revokeGrantsOf()` —
  // a selective sign-out of exactly those families, so it is the same act
  // `/admin/logout` performs with them ticked (its audit row, CAEP, the
  // grant observer #239). A `session-revoked` narrows it to what was issued
  // on the sessions this relationship started (`partnerSessions`), and one
  // that names none of them revokes nothing. Realm-confined: the ambient
  // realm is the relationship's, and every register read is per realm.
  // `policy` is CAEP's initiating entity, as for every reaction here (#242).
  // ---------------------------------------------------------------------------
  private revokeGrants(record: Json, username: string, event: string,
                       by: string, actor: string,
                       partnerSessions: string[] | null,
                       sessionsUnread?: boolean, before?: number): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.revokeGrants(). " + event);
    const logout = this.deps.logout();
    if (!logout || typeof logout.revokeGrantsOf !== 'function') {
      log.debug("Leaving SsfTransmitters.revokeGrants(). No sign-out here.");
      return { event: event, reaction: 'signal-revoke-grants', done: false,
               why: 'no sign-out module is loaded in this process' };
    }
    // Unread is not the empty list below, and not a missing list. The
    // empty list revokes nothing. A missing list revokes every grant.
    if (sessionsUnread) {
      log.debug("Leaving SsfTransmitters.revokeGrants(). Unread.");
      return { event: event, reaction: 'signal-revoke-grants', done: false,
               unread: true, why: 'the sessions could not be read' };
    }
    if (partnerSessions && !partnerSessions.length) {
      log.debug("Leaving SsfTransmitters.revokeGrants(). No session named.");
      return { event: event, reaction: 'signal-revoke-grants', done: false,
               why: 'the event names no session this relationship started' };
    }
    const result: Json = logout.revokeGrantsOf(username, {
      actor: actor, channel: 'internal', by: by, initiatingEntity: 'policy',
      before: before, sessionIds: partnerSessions || undefined });
    const ended = ((result && result.terminated) || []);
    const count = function (family: string): number {
      return ended.filter(function (one: Json): boolean {
        return one && one.family === family;
      }).length;
    };
    log.debug("Leaving SsfTransmitters.revokeGrants(). " + ended.length);
    return { event: event, reaction: 'signal-revoke-grants', done: true,
             revoked: ended.length, gnapGrants: count('gnap'),
             oauthGrants: count('oauth-grant'), tokens: count('token'),
             codes: count('code') };
  }

  // WHAT A PARTNER'S IDENTITY ASSERTIONS BOUGHT (#3513). A token issued for
  // an ID-JAG rests on no session of this service's, so ending the ones the
  // relationship started leaves it. It rests on that partner's word about
  // the person, which is what the event takes back. The assertion names no
  // session of the partner's either, so an event about one ends them all.
  private revokeAsserted(record: Json, username: string, event: string,
                         by: string, before?: number): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.revokeAsserted().");
    const stats = require('../common/admin_stats');
    let count = 0;
    let unread = false;
    try {
      count = stats.revokeHeldBy(username, ['access_token', 'refresh_token'],
        'federation:' + record.fedId, { by: by }, function (row: Json) {
          return !!row.assertedBy &&
            row.assertedBy.relationship === record.fedId &&
            (before === undefined || (Number(row.issuedAt) || 0) < before);
        });
    } catch (e) {
      log.debug("Caught in SsfTransmitters.revokeAsserted(): " +
                ((e && e.message) || e));
      count = Number(e && e.revoked) || 0;
      unread = true;
    }
    log.debug("Leaving SsfTransmitters.revokeAsserted(). " + count);
    return { count: count, unread: unread };
  }

  // Whether a session began at `before` or later.
  private beganSince(session: Json, before?: number): boolean {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.beganSince().");
    const since = before !== undefined &&
                  (Number(session.startedAt) || 0) >= before;
    log.debug("Leaving SsfTransmitters.beganSince(). " + since);
    return since;
  }

  // A reaction's outcome with what `revokeAsserted()` did. It was done where
  // either part was, and is still owed where either could not be read.
  private static withAsserted(done: Json, asserted: Json): Json {
    helpers.log.debug("Entering SsfTransmitters.withAsserted().");
    const out = Object.assign({}, done);
    if (asserted.count) {
      out.asserted = asserted.count;
      out.done = true;
    }
    if (asserted.unread) {
      out.unread = true;
      out.why = out.why || 'the tokens could not be read';
    }
    helpers.log.debug("Leaving SsfTransmitters.withAsserted().");
    return out;
  }

  // Whether a reaction is made of the sessions the relationship started.
  private needsSessions(RESPONSE: Json, reaction: string,
                        sessionRevoked: boolean): boolean {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.needsSessions().");
    log.debug("Leaving SsfTransmitters.needsSessions().");
    return reaction === RESPONSE.END_PARTNER_SESSIONS ||
           reaction === RESPONSE.BLOCK_RELATIONSHIP ||
           (reaction === RESPONSE.REVOKE_GRANTS && sessionRevoked);
  }

  // Sets out to take a reaction: the arrival's own, or one that waited,
  // which is claimed.
  private async claimLate(row: Json, uri: string,
                          reaction: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.claimLate(). " + reaction);
    const claimed = row ? await owedSignals.claim(row, uri, reaction)
                        : { mine: true };
    log.debug("Leaving SsfTransmitters.claimLate(). " + claimed.mine);
    return claimed;
  }

  private async react(record: Json, reaction: string, event: string,
                      username: string, RESPONSE: Json,
                      ctx: Json): Promise<Json> {
    const { log, errorCodes, blocks } = this.deps;
    log.debug("Entering SsfTransmitters.react(). " + reaction);
    const by = 'a ' + event + ' Security Event Token from the partner of ' +
               'the federation relationship ' + record.fedId;
    const actor = 'federation:' + record.fedId;
    try {
      if (reaction === RESPONSE.REVOKE_GRANTS) {
        const done = this.revokeGrants(record, username, event, by, actor,
                                       ctx.partnerSessions,
                                       !!ctx.sessionsUnread, ctx.before);
        const asserted = this.revokeAsserted(record, username, event, by,
                                             ctx.before);
        log.debug("Leaving SsfTransmitters.react(). Grants.");
        return SsfTransmitters.withAsserted(done, asserted);
      }
      if (reaction === RESPONSE.END_PARTNER_SESSIONS) {
        const ended = this.endPartnerSessions(record, username, ctx.sid, by,
                                              ctx.before);
        if (ended == null) {
          log.debug("Leaving SsfTransmitters.react(). Partner sessions " +
                    "unread.");
          return { event: event, reaction: reaction, done: false,
                   unread: true, why: 'the sessions could not be read' };
        }
        const asserted = this.revokeAsserted(record, username, event, by,
                                             ctx.before);
        log.debug("Leaving SsfTransmitters.react(). Partner sessions.");
        return SsfTransmitters.withAsserted({ event: event,
          reaction: reaction, done: true, ended: ended }, asserted);
      }
      if (reaction === RESPONSE.BLOCK_RELATIONSHIP) {
        // One that was made when the event arrived may have been lifted by an
        // administrator since. Only its sessions were left to end.
        const fresh = !ctx.blocked && blocks.block(record.fedId, username,
          { event: event, jti: ctx.jti, by: by });
        // The partner stopped vouching for them, so what it vouched for
        // ends too (#373).
        const ended = this.endPartnerSessions(record, username, '', by,
                                              ctx.before);
        // The block stands. An unread walk is not "0 sessions ended".
        const unread = ended == null;
        const summary = unread
          ? username + '\'s sign-ins through ' + record.fedId +
            ' are blocked by ' + by +
            '; the sessions it started could not be read'
          : username + '\'s sign-ins through ' + record.fedId +
            ' are blocked by ' + by + '; ' + ended +
            ' session(s) it started were ended';
        this.deps.audit.audit({ action: 'federation.signal-block',
          actor: actor, protocol: 'Shared Signals', channel: 'internal',
          target: username, summary: summary,
          detail: { relationship: record.fedId, username: username,
                    event: event, ended: unread ? '' : String(ended) } });
        const asserted = this.revokeAsserted(record, username, event, by,
                                             ctx.before);
        log.debug("Leaving SsfTransmitters.react(). Blocked.");
        return SsfTransmitters.withAsserted(Object.assign({ event: event,
          reaction: reaction, done: true, ended: unread ? 0 : ended,
          why: unread ? 'the sessions could not be read'
            : (fresh ? '' : 'already blocked') },
        unread ? { unread: true } : {}), asserted);
      }
      if (reaction === RESPONSE.UNBLOCK_RELATIONSHIP) {
        const lifted = blocks.unblock(record.fedId, username);
        if (lifted) {
          this.deps.audit.audit({ action: 'federation.signal-unblock',
            actor: actor, protocol: 'Shared Signals', channel: 'internal',
            target: username, summary: username + '\'s sign-ins through ' +
              record.fedId + ' are no longer blocked (' + by + ')',
            detail: { relationship: record.fedId, username: username,
                      event: event } });
        }
        log.debug("Leaving SsfTransmitters.react(). Unblocked.");
        return { event: event, reaction: reaction, done: lifted,
                 why: lifted ? '' : 'this relationship had not blocked them' };
      }
      if (reaction === RESPONSE.END_PERSON_SESSIONS) {
        const logout = this.deps.logout();
        const held: string[] = logout && ctx.before !== undefined
          ? logout.heldIds(username, ctx.before) : [];
        // An empty selection is a global sign-out, so nothing held then is
        // nothing to end.
        const ended = logout && (ctx.before === undefined || held.length)
          ? logout.terminate(username, held, {
          actor: actor, channel: 'internal', by: by,
          // The signal-response policy decided it (#242).
          initiatingEntity: 'policy' }) : null;
        log.debug("Leaving SsfTransmitters.react(). Ended.");
        return { event: event, reaction: reaction, done: true,
                 ended: ((ended && ended.terminated) || []).length };
      }
      if (reaction === RESPONSE.DISABLE_ACCOUNT) {
        const state = this.deps.accountState();
        // Asked as a state (#2865): "could not tell" is not "already
        // disabled", and the disable is attempted.
        const already = typeof state.disabledState === 'function'
          ? state.disabledState(username) === 'disabled'
          : state.isDisabled(username);
        if (already) {
          log.debug("Leaving SsfTransmitters.react(). Already disabled.");
          return { event: event, reaction: reaction, done: false,
                   why: 'already disabled' };
        }
        const act: Json = state.setDisabled(username, true, {
          actor: actor, door: actor, by: by, reason: by });
        if (act && act.ok) {
          locks.set(String(username), { relationship: record.fedId,
                                        at: this.deps.now() });
        }
        log.debug("Leaving SsfTransmitters.react(). Disabled.");
        return { event: event, reaction: reaction, done: !!(act && act.ok),
                 why: act && !act.ok ? String(act.message || '') : '' };
      }
      if (reaction === RESPONSE.ENABLE_ACCOUNT) {
        const lock = locks.get(String(username));
        if (!lock || lock.relationship !== record.fedId) {
          log.debug("Leaving SsfTransmitters.react(). Not its lock.");
          return { event: event, reaction: reaction, done: false,
                   why: 'the account was not disabled by this relationship' };
        }
        const act: Json = this.deps.accountState().setDisabled(username,
          false, { actor: actor, door: actor, by: by, reason: by });
        if (act && act.ok) {
          locks.delete(String(username));
        }
        log.debug("Leaving SsfTransmitters.react(). Enabled.");
        return { event: event, reaction: reaction, done: !!(act && act.ok) };
      }
    } catch (e) {
      log.warn(errorCodes.tag('STS-SSF-0122') + 'ssf: acting on a ' + event +
               ' from the partner of ' + record.fedId + ' failed: ' +
               ((e && e.message) || e));
    }
    log.debug("Leaving SsfTransmitters.react(). Nothing.");
    return { event: event, reaction: reaction, done: false,
             why: 'it could not be done' };
  }

  // CAEP device-compliance-change (#164's register): the device the
  // subject names, by its id or its key thumbprint, marked as the partner
  // says. Only where the register offers `setCompliance()`.
  private deviceCompliance(record: Json, body: Json, subject: Json): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.deviceCompliance().");
    let devices: Json = null;
    try {
      devices = this.deps.devices();
    } catch (e) {
      log.debug("Caught in SsfTransmitters.deviceCompliance(): " +
                ((e && e.message) || e));
      devices = null;
    }
    if (!devices || typeof devices.setCompliance !== 'function') {
      log.debug("Leaving SsfTransmitters.deviceCompliance(). No register.");
      return { event: 'device-compliance-change', reaction: '', done: false,
               why: 'no device compliance register here' };
    }
    const d = subject && subject.format === 'complex' ? subject.device
                                                      : subject;
    const id = d && d.format === 'iss_sub' ? String(d.sub || '') : '';
    let device: Json = id && typeof devices.byId === 'function'
      ? devices.byId(id) : null;
    if (!device && d && d.jkt && typeof devices.byKeyThumbprint ===
                                 'function') {
      device = devices.byKeyThumbprint(String(d.jkt));
    }
    if (!device) {
      log.debug("Leaving SsfTransmitters.deviceCompliance(). No device.");
      return { event: 'device-compliance-change', reaction: '', done: false,
               why: 'no device here is the subject' };
    }
    const status = String(body.current_status || '');
    devices.setCompliance(device.id || id, status, 'caep',
                          'federation:' + record.fedId,
                          String(body.reason_admin || body.reason || ''));
    log.debug("Leaving SsfTransmitters.deviceCompliance(). Set.");
    return { event: 'device-compliance-change',
             reaction: this.deps.signalPep().RESPONSE.SET_DEVICE_COMPLIANCE,
             done: true };
  }

  // -------------------------------------------------------------------------
  // A RELATIONSHIP DELETED: its stream at the partner first, best effort,
  // then everything minted for it here.
  // -------------------------------------------------------------------------
  /**
   * Forgets a relationship's signals: deletes its stream at the partner
   * (best effort), and drops its state, its arrivals, its blocks and its
   * account-lock records. The accounts it disabled stay disabled.
   *
   * @param record - the relationship, while it still exists
   * @param ctx - `via` and `actor`
   * @returns a promise of what was dropped
   */
  async forget(record: Json, ctx: Json): Promise<Json> {
    const { log, blocks } = this.deps;
    log.debug("Entering SsfTransmitters.forget(). " + record.fedId);
    const state = this.stateOf(record.fedId);
    let streamDeleted = false;
    if (state.streamId && state.config) {
      try {
        const done = await this.streamAct(record, 'delete-stream', {}, ctx);
        streamDeleted = !!done.ok;
      } catch (e) {
        log.debug("Caught in SsfTransmitters.forget(): " +
                  ((e && e.message) || e));
        streamDeleted = false;
      }
    }
    this.markForgotten(record.fedId);
    // The credential goes with the relationship, so nothing more can be
    // asked of the partner about it.
    remoteIntents.forget(STREAM_LANE, String(record.fedId));
    const arrivals: string[] = [];
    inbox.forEach(function (row: Json, key: string): void {
      if (row && row.relationship === record.fedId) {
        arrivals.push(key);
      }
    });
    arrivals.forEach(function (key: string): void {
      inbox.delete(key);
    });
    const lockKeys: string[] = [];
    locks.forEach(function (row: Json, key: string): void {
      if (row && row.relationship === record.fedId) {
        lockKeys.push(key);
      }
    });
    lockKeys.forEach(function (key: string): void {
      locks.delete(key);
    });
    owedSignals.forget(FEDERATION + record.fedId);
    const lifted = blocks.clearRelationship(record.fedId);
    tokens.delete(this.tokenKey(record));
    log.debug("Leaving SsfTransmitters.forget().");
    return { streamDeleted: streamDeleted, arrivals: arrivals.length,
             blocks: lifted, locks: lockKeys.length };
  }

  // -------------------------------------------------------------------------
  // THE RELATIONSHIP'S ACTS (rule 7): `admin-core/admin_actions.ts`'s
  // federationAction() hands every `signals-*` action here.
  // -------------------------------------------------------------------------
  /**
   * Performs one of a relationship's Shared Signals acts: `signals-discover`,
   * `-create-stream`, `-read-stream`, `-update-stream`, `-replace-stream`,
   * `-delete-stream`, `-read-status`, `-set-status`, `-add-subject`,
   * `-remove-subject`, `-verify`, `-poll-now` or `-unblock` (with `user`).
   *
   * @param body - `action`, `id` (the relationship) and the act's fields
   * @param ctx - `via`, `actor` and `base`
   * @returns a promise of the outcome
   */
  async act(body: Json, ctx: Json): Promise<Json> {
    const { log, blocks } = this.deps;
    log.debug("Entering SsfTransmitters.act().");
    const b = body || {};
    const action = String(b.action || '');
    if (ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving SsfTransmitters.act(). Unknown.");
      return this.refusal('STS-SSF-0113', 'Unknown action "' + action +
        '". The ' + ACTIONS.length + ' are: ' + ACTIONS.join(', ') + '.');
    }
    const id = String(b.id || b.relationship || '').trim();
    const federation = this.deps.federation();
    const record = federation.get(id);
    if (!record || record.fedRole !== 'service-provider') {
      log.debug("Leaving SsfTransmitters.act(). No such relationship.");
      return this.refusal('STS-SSF-0113', 'There is no service-provider-' +
        'side federation relationship "' + id + '" in this realm.');
    }
    if (action === 'signals-unblock') {
      const who = String(b.user || b.username || '').trim();
      const lifted = who ? blocks.unblock(record.fedId, who) : false;
      if (!lifted) {
        log.debug("Leaving SsfTransmitters.act(). Nothing to unblock.");
        return this.refusal('STS-SSF-0132', (who ? who : 'Nobody') +
          ' is not blocked through ' + record.fedId + '.');
      }
      this.audited('ssf.signals.unblock', ctx, record, who + '\'s sign-ins ' +
                   'through it unblocked by an administrator');
      log.debug("Leaving SsfTransmitters.act(). Unblocked.");
      return { ok: true, signals: this.view(record),
               message: who + ' may sign in through ' + record.fedId +
                        ' again.' };
    }
    if (!federation.signalsEnabled(record)) {
      log.debug("Leaving SsfTransmitters.act(). Signals off.");
      return this.refusal('STS-SSF-0132', 'The relationship ' + id +
        '\'s Shared Signals are off: turn fedSignalsEnabled on first.');
    }
    let result: Json;
    try {
      result = await this.acted(action, b, record, ctx);
    } catch (e) {
      log.debug("Caught in SsfTransmitters.act(): " + ((e && e.message) || e));
      if (!e || !e.unitRefused) {
        throw e;
      }
      // What was written could not be committed before the partner was
      // asked, so it was not: the barrier answers the request 503.
      result = this.refusal(String(e.code), String(e.message));
    }
    log.debug("Leaving SsfTransmitters.act(). " + action + " " + result.ok);
    return result;
  }

  // The act itself, once `act()` has found the relationship.
  private async acted(action: string, b: Json, record: Json,
                      ctx: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.acted(). " + action);
    let result: Json;
    switch (action) {
      case 'signals-discover':
        result = await this.discover(record, ctx);
        break;
      case 'signals-create-stream':
        result = await this.createStream(record, ctx);
        break;
      case 'signals-poll-now': {
        const polled = await this.pollOnce(record);
        result = polled.why && !polled.received
          ? this.refusal('STS-SSF-0116', 'The poll failed: ' + polled.why + '.')
          : { ok: true, polled: polled, signals: this.view(record),
              message: 'Polled ' + record.fedId + ': ' + polled.received +
                ' received, ' + polled.refused + ' refused, ' + polled.acted +
                ' reaction(s).' };
        break;
      }
      default:
        result = await this.streamAct(record,
          action.replace(/^signals-/, ''), b, ctx);
        break;
    }
    log.debug("Leaving SsfTransmitters.acted(). " + result.ok);
    return result;
  }

  // -------------------------------------------------------------------------
  // WHAT A CALLER SEES: never a secret or a token.
  // -------------------------------------------------------------------------
  /**
   * Returns a relationship's Shared Signals as a caller sees them: the
   * configuration it reads, the stream's state, and never a secret.
   *
   * @param record - the relationship
   * @returns the view
   */
  view(record: Json): Json {
    const { log, blocks } = this.deps;
    log.debug("Entering SsfTransmitters.view().");
    const federation = this.deps.federation();
    const state = this.stateOf(record.fedId);
    const iso = function (ms: unknown): string {
      log.debug("Entering iso().");
      log.debug("Leaving iso().");
      return Number(ms) ? new Date(Number(ms)).toISOString() : '';
    };
    const c = federation.signalsCredentialOf(record);
    const readiness = federation.signalsReadinessOf(record);
    log.debug("Leaving SsfTransmitters.view().");
    return {
      relationship: record.fedId, name: record.fedName || record.fedId,
      kind: federation.signsIn(record) ? 'sign-in' : 'signals-only',
      enabled: federation.isEnabled(record),
      signalsEnabled: federation.signalsEnabled(record),
      receiving: this.receives(record),
      issuer: federation.signalsIssuerOf(record),
      delivery: String(record.fedSignalsDelivery || 'poll'),
      eventsRequested: [].concat(record.fedSignalsEvents || []),
      credential: { method: c.method, tokenEndpoint: c.tokenEndpoint || '',
                    clientId: c.clientId || '', scope: c.scope || '',
                    secretHeld: !!(c.clientSecret || c.bearer) },
      ready: readiness.ready, missing: readiness.missing,
      config: state.config, discoveryUrl: state.discoveryUrl || '',
      discoveredAt: iso(state.discoveredAt),
      streamId: state.streamId, stream: state.stream,
      streamDelivery: state.delivery || '',
      streamAud: state.streamAud || [], pollEndpoint: state.pollEndpoint,
      pushEndpoint: PUSH_PATH + '/' + encodeURIComponent(record.fedId),
      pushEndpointSet: !!state.pushSecretDigest,
      state: state.deleted ? 'new' : state.state,
      streamStatus: state.streamStatus || '',
      verifiedAt: iso(state.verifiedAt), lastPollAt: iso(state.lastPollAt),
      lastPollResult: state.lastPollResult || '',
      lastError: state.lastError || '', counts: state.counts || {},
      blocks: blocks.list(record.fedId)
    };
  }

  /**
   * Returns what arrived from one relationship, or from all, newest first.
   *
   * @param fedId - the relationship, or empty for all
   * @param limit - the most rows (default 200)
   * @returns the rows, `receivedAt` as an ISO time
   */
  arrivals(fedId?: string, limit?: number): Json[] {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.arrivals().");
    const received: Json[] = [];
    inbox.forEach(function (row: Json) {
      if (row && (!fedId || row.relationship === fedId)) {
        received.push(Object.assign({}, row, {
          receivedAt: new Date(Number(row.receivedAt)).toISOString() }));
      }
    });
    received.sort(function (a, b) {
      return String(b.receivedAt).localeCompare(String(a.receivedAt));
    });
    log.debug("Leaving SsfTransmitters.arrivals(). " + received.length);
    return received.slice(0, Number(limit) || 200);
  }

  /**
   * Builds the monitoring report: every relationship whose signals are on (or
   * that holds a stream), what arrived newest first, the blocks and account
   * locks partners put on people here, and whether this realm only observes.
   *
   * @param options - `relationship`, which narrows what arrived, and `limit`
   * (default 200)
   * @returns `{ relationships, received, blocks, locks, observeOnly }`
   */
  report(options?: Json): Json {
    const { log, blocks } = this.deps;
    const self = this;
    log.debug("Entering SsfTransmitters.report().");
    const o = options || {};
    const federation = this.deps.federation();
    const list: Json[] = [];
    (federation.inRole('service-provider') || []).forEach(
      function (record: Json): void {
        const held = streams.get(record.fedId);
        if (federation.signalsEnabled(record) || (held && !held.deleted)) {
          list.push(self.view(record));
        }
      });
    const held: Json[] = [];
    locks.forEach(function (row: Json, username: string) {
      held.push({ username: username, relationship: row.relationship,
                  at: new Date(Number(row.at)).toISOString() });
    });
    log.debug("Leaving SsfTransmitters.report().");
    return { relationships: list,
             received: this.arrivals(o.relationship, o.limit),
             blocks: blocks.list(), locks: held,
             observeOnly: this.deps.mode.observesSignalsOnly() };
  }

  // -------------------------------------------------------------------------
  // THE OTHER DIRECTION (#373): what this service SENDS the partner of an
  // identity-provider-side relationship, read off this service's own
  // transmitter — the streams its application owns. Read-only; the streams
  // stay the application's.
  // -------------------------------------------------------------------------
  /**
   * Returns the streams on this service's own transmitter that an
   * identity-provider-side relationship's application owns, with what each
   * delivered and its dead letters.
   *
   * @param record - the relationship
   * @returns `{ application, streams }`
   */
  outboundFor(record: Json): Json {
    const { log } = this.deps;
    log.debug("Entering SsfTransmitters.outboundFor().");
    const application = String((record && record.fedApplication) || '')
      .trim();
    if (!application) {
      log.debug("Leaving SsfTransmitters.outboundFor(). No application.");
      return { application: '', streams: [] };
    }
    let own: Json = null;
    let applications: Json = null;
    try {
      own = this.deps.ownStreams();
      applications = this.deps.applications();
    } catch (e) {
      log.debug("Caught in SsfTransmitters.outboundFor(): " +
                ((e && e.message) || e));
      log.debug("Leaving SsfTransmitters.outboundFor(). No transmitter.");
      return { application: application, streams: [] };
    }
    const iso = function (s: unknown): string {
      log.debug("Entering iso().");
      log.debug("Leaving iso().");
      return Number(s) ? new Date(Number(s) * 1000).toISOString() : '';
    };
    const rows = (own.listStreams() || []).filter(function (one: Json) {
      if (own.isInternal(one)) {
        return false;
      }
      const owner = applications.ssfAllowedEventsFor(one.createdBy);
      return !!owner && owner.identifier === application;
    }).map(function (one: Json): Json {
      const letters = own.deadLettersOf(one) || [];
      return { streamId: one.stream_id,
               delivery: own.deliveryName(one.delivery &&
                                          one.delivery.method),
               status: one.status || 'enabled',
               eventsDelivered: one.events_delivered || [],
               createdBy: one.createdBy || '',
               lastActivityAt: iso(one.lastActivityAt),
               dead: !!own.isDead(one),
               deadLetters: letters.length };
    });
    log.debug("Leaving SsfTransmitters.outboundFor(). " + rows.length);
    return { application: application, streams: rows };
  }
}

const slot = new InstanceSlot<SsfTransmitters>(
  'ssf/ssf_transmitters',
  () => new SsfTransmitters(SsfTransmitters.defaultDeps()),
  function (instance: SsfTransmitters): void {
    instance.scheduleJobs();
  },
  helpers.log);

// WHAT RECOVERS A CHANGE AT A PARTNER NOBODY RECORDED (#1590), through the
// slot so it is whichever instance this process runs. The secret is a
// replaced push stream's authorization value, sealed as a partner's token is.
[[CREATE_INTENT, 'A Shared Signals stream created at a federation partner'],
 [CHANGE_INTENT, 'A Shared Signals stream changed at a federation partner'],
 [DELETE_INTENT, 'A Shared Signals stream deleted at a federation partner']]
  .forEach(function (row) {
    remoteIntents.define(row[0], {
      lane: STREAM_LANE, title: row[1],
      recover: slot.forward('recoverStream'),
      seal: function (text: string): Json {
        return require('../federation/federation').sealPartnerToken(text);
      },
      open: function (text: string): string {
        return require('../federation/federation').openPartnerToken(text);
      }
    });
  });

slot.buildNowUnlessDeferred();

/**
 * This realm as the receiver of its federation partners' Shared Signals.
 *
 * Exports the `SsfTransmitters` class, `POLL_JOB`, `ACTIONS`, and facades
 * that forward to the installed instance.
 *
 * @namespace
 */
export = {
  SsfTransmitters: SsfTransmitters,
  /**
   * Installs the instance the facades forward to.
   */
  installInstance: (instance: SsfTransmitters): void => slot.install(instance),
  /**
   * Says where the current instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  POLL_JOB: POLL_JOB,
  ACTIONS: ACTIONS,
  PUSH_PATH: PUSH_PATH,
  discoveryUrlFor: SsfTransmitters.discoveryUrlFor,
  stateOf: slot.forward('stateOf'),
  discover: slot.forward('discover'),
  createStream: slot.forward('createStream'),
  streamAct: slot.forward('streamAct'),
  recoverStream: slot.forward('recoverStream'),
  pollOnce: slot.forward('pollOnce'),
  pollAll: slot.forward('pollAll'),
  receive: slot.forward('receive'),
  answerOwed: slot.forward('answerOwed'),
  personFor: slot.forward('personFor'),
  forget: slot.forward('forget'),
  act: slot.forward('act'),
  view: slot.forward('view'),
  arrivals: slot.forward('arrivals'),
  report: slot.forward('report'),
  outboundFor: slot.forward('outboundFor'),
  registerRoutes: slot.forward('registerRoutes')
};
