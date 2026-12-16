// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `SsfStreams` takes the logger, `randomId()`, `iso()`, `config`, the
// error-code registry, `realms`, `ssf_subjects.js`, `ssf_events.js` and two
// LOADERS — for `applications.js` and `persistence.js`, which the functions
// below require lazily and still do — through its constructor. The stores stay
// module-level declarations (a store becomes per realm where it is DECLARED),
// and the module still exports its old names as FACADES forwarding to the
// instance the composition root builds (#50, R2), for the unconverted modules
// that require it. A process that loads this module without the root builds a
// default instance when the module loads.
// ---------------------------------------------------------------------------

//
// File: ssf_streams.ts
//
// ---------------------------------------------------------------------------
// THE STREAMS, THEIR SUBJECTS AND THEIR EVENT QUEUES.
//
// A STREAM is the whole of the relationship between a transmitter and a
// receiver: who the events are about, which types are delivered, and by which
// of the two delivery methods. Everything the Shared Signals Framework's
// management API does is a read or a write of one of these records, so this is
// where they live and it is the only place they live.
//
// ---------------------------------------------------------------------------
// IT IS PER REALM, AND THAT IS A DECISION RATHER THAN A CONVENTION.
//
// `realms.map()` rather than `new Map()`, for the reason `common/CLAUDE.md`
// gives and for one specific to this family: a stream carries an `iss`, and
// the issuer of a realm is that realm's own. A process-wide stream store would
// let a receiver create a stream in the default realm and read it back at
// `/realm/acme/ssf/stream` with a different issuer on it, which is not a
// tidiness problem — it is one receiver reading another tenant's delivery
// endpoint and authorization header.
//
// **AND THE SAME GOES FOR THE QUEUES.** They were on the stream record and so
// partitioned by construction; since 2026-09-13 they are stores of their own
// (`queued`, and `deadLetters` since 2026-09-14), each a `realms.map()` beside
// the streams, so they are partitioned the same way. That is the shape
// `common/CLAUDE.md` warns about getting half right: the two halves of one
// claim set held in two places and only one of them per realm.
//
// ---------------------------------------------------------------------------
// WHAT THIS SERVICE KEEPS AND WHAT IT DOES NOT.
//
// Every store here is declared with `persist`, so `persistence/CLAUDE.md`'s
// minted-state rule decides what is kept: in development they are in memory
// and die with the process — the signing key is regenerated on every start
// there, so a queue of SETs restored from disk would be a queue of tokens
// nothing can verify, and a receiver that reconnects after a restart creates
// its stream again, which it has to be able to do anyway. In product mode on
// postgres they are written down and shared with every process (2026-09-06),
// beside keys that are kept too.
//
// ---------------------------------------------------------------------------
// EVERY LIMIT HERE IS A SETTING AND EVERY ONE OF THEM IS A REACHABLE
// NEGATIVE.
//
// A mock's job is to let a client's error paths run. `ssf.maxStreams`,
// `ssf.maxSubjectsPerStream` and `ssf.maxQueuedEvents` each produce a specific
// refusal a receiver would otherwise never see, and each says which setting it
// was — because "409" with no explanation is the least useful thing a mock can
// answer.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3). It registers no route. It requires `helpers.js`,
// `config.js`, the error-code registry, `realms.js`, `ssf_subjects.js` and
// `ssf_events.js` (and `applications.js` and `persistence.js` lazily), none of
// which requires it, so it cannot join a cycle.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import writeScope = require('../persistence/write_scope');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import subjects = require('./ssf_subjects');
import events = require('./ssf_events');
import SsfModel = require('./ssf_model');
import SsfStreamRows = require('./ssf_stream_rows');

// stream_id -> stream record, one partition per trust realm.
//
// `editedInPlace` (#1590): a change edits the record held and sets it again,
// so without it a rolled-back pause or PATCH stayed in force although its
// answer said it had failed. `mergeRow`: two nodes write one row, and a push
// recorded on one must not undo a pause made on the other
// (`ssf_stream_rows.ts`). `mergeOnApply`: nor may the other's older row,
// arriving here before the pause is saved, replace it in memory and be saved
// in its place. `tombstone`: nor bring back a stream deleted there
// — except this service's own receivers, which are made again under the id
// they had (`ssf_receivers.ts`'s `internalStreamId()`).
const STREAMS = 'ssf_streams.streams';
const OWN_STREAM = 'ssf-internal-';
const streams = realms.map({
  persist: 'ssf_streams.streams',
  editedInPlace: true,
  tombstone: function (key: unknown): boolean {
    return String(key).indexOf(OWN_STREAM) !== 0;
  },
  mergeRow: function (mine: any, theirs: any): any {
    return SsfStreamRows.merge(mine, theirs);
  },
  mergeOnApply: true
});

// ---------------------------------------------------------------------------
// THE QUEUE IS A STORE OF ITS OWN, ONE ROW PER SET, AND NOT AN ARRAY ON THE
// RECORD (2026-09-13).
//
// It was `record.queue`, and two things were wrong with that in a service
// whose request workers share what they mint through the store.
//
//   * **NOTHING WROTE IT DOWN.** `realms.map()` journals a `set()` and a
//     `delete()`; `enqueue()` pushed onto an array already in the map and
//     `poll()` filtered it, and neither called either. So a SET queued by the
//     worker that handled `/admin-api/risc/emit` existed in that worker's
//     memory alone, and an acknowledgement taken by another worker removed it
//     from that other worker's copy alone. Measured in `dispatch` mode on
//     2026-09-13: `sts_ssf_allowed_events` polled a control stream straight
//     after an emission and got `[]`, and `sts_gnap_signals` acknowledged a
//     SET and was handed it again (RFC 8936 section 2.4). Six parallel polls
//     against the kept stack after one acknowledgement answered 0, 0, 1, 1,
//     1, 1 — two workers had the ack and four had the SET.
//   * **A `touch()` ON THE RECORD WOULD NOT HAVE BEEN ENOUGH**, and that is
//     why this is a second store rather than the one-line fix `caep.ts` got.
//     A record is whole-valued: the later write wins. A SET is queued by a
//     transmission that is often NOT inside the request that caused it — a
//     GNAP revocation answers and then signs — so the worker queueing it may
//     not yet have applied an acknowledgement another worker committed a
//     moment earlier, and a whole-record write from it would PUT THE
//     ACKNOWLEDGED SET BACK. The reverse race loses a SET outright. Both are
//     a security event delivered twice or never, which is the one thing this
//     family exists not to do.
//
// So each SET is a row keyed by its stream and its jti: queueing one is a new
// key nobody else writes, acknowledging one is a DELETE of that key, and the
// two cannot overwrite each other in any order. What stays on the record —
// counters, the log, `eventCounts` — is still whole-valued and a concurrent
// write can lose an increment or a line; that is a number on a console page,
// and `touch()` below at least makes it reach the store at all.
// ---------------------------------------------------------------------------
//
// **ON DEMAND, FILED BY STREAM (2026-10-21, #820, rcbj's decision).** Every
// row of this store was applied in every process — and internal delivery
// queues, delivers and deletes a row per SET per stream: about 15,000 rows a
// minute on 8081 under a password load, each read, opened and applied by
// all nine processes, which is what made eight workers cost twice four. A
// process now holds what it queued or read, and a stream's queue is read
// through the store's index (`queuedOn()`); a row lives at most
// QUEUED_KEEP_MS, so one nobody ever collects is swept.
import SsfProperties = require('./properties');
const QUEUED_KEEP_MS = SsfProperties.QUEUED_KEEP_MS;
// How long a stream's record waits to be written after the first of a burst
// of events (`touchSoon()`), and the writes due, per realm and stream.
const STREAM_TOUCH_MS = SsfProperties.STREAM_TOUCH_MS;

// The lines of a stream's log that say what became of a push (`note()`).
const PUSH_LINES = ['push', 'held', 'failing', 'dead'];
const touchesDue = new Map<string, any>();
const queued = realms.map({
  persist: 'ssf_streams.queued',
  onDemand: { maxEntries: 20000 },
  indexBy: function (entry) {
    return entry && entry.stream_id ? [String(entry.stream_id)] : [];
  },
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (entry) {
    const at = Date.parse(String((entry && entry.queuedAt) || ''));
    return isFinite(at) ? at + QUEUED_KEEP_MS : null;
  }
});

// ---------------------------------------------------------------------------
// THE DEAD-LETTER QUEUE (2026-09-14): SETs this transmitter could not deliver,
// kept for inspection and then deleted.
//
// A push that failed used to stay on the live queue "until somebody asks for it
// again", and nothing ever did. The live queue is scanned and sorted on every
// event a stream is sent, so a receiver that refused everything made every
// later event slower for as long as the process lived — on a dispatch run
// forty streams each held 189 refused SETs and every one was re-scanned for
// every default-realm event.
//
// **A STORE OF ITS OWN, ONE ROW PER SET, FOR `queued`'s REASON**: moving a SET
// here is a delete of one key there and a set of one key here, so it cannot
// race an acknowledgement or a queueing in another process. Keyed exactly like
// `queued` — `<stream_id> <jti>` — so one stream's letters are a prefix scan.
//
// What goes in: a push that failed after `ssf.pushRetries`, a push that could
// not wait for a slot (`ssf.pushBacklog`), everything waiting when a stream is
// declared dead, and every SET sent to a dead stream — the last UNSIGNED, since
// signing a document nothing will receive is the cost this exists to stop; a
// probe signs it if it is ever pushed. Each carries the reason, the code and
// the receiver's status. What comes out: `ssf.deadLetterRetentionS` after it
// went in, the oldest past `ssf.deadLetterMaxPerStream`, a probe that
// delivered it, and everything when its stream is deleted.
// ---------------------------------------------------------------------------
// `expiresAt` (#333): the sweep keeps a dead letter
// `ssf.deadLetterRetentionS` (3600 when not a positive number) past
// `deadAtMs`.
const deadLetters = realms.map({
  persist: 'ssf_streams.deadLetters',
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (letter: any): number | null {
    const at = Number(letter && letter.deadAtMs);
    const keepS = Number(config.value('ssf.deadLetterRetentionS'));
    const keep = Number.isFinite(keepS) && keepS > 0 ? keepS : 3600;
    return at > 0 ? at + keep * 1000 : null;
  }
});

// The two delivery method URNs of SSF 1.0 section 7.1.1. They are the RFC
// numbers as URNs rather than names, which catches everybody once: a stream
// asking for "push" is asking for nothing this specification defines.
/**
 * The push delivery method of SSF 1.0 section 7.1.1, `urn:ietf:rfc:8935`.
 */
const DELIVERY_PUSH = 'urn:ietf:rfc:8935';
/**
 * The poll delivery method of SSF 1.0 section 7.1.1, `urn:ietf:rfc:8936`.
 */
const DELIVERY_POLL = 'urn:ietf:rfc:8936';

/**
 * The two delivery methods, each with its URN, a name and a description —
 * the model's rows (`models/ssf/ssf.tsp`, #1579).
 */
const DELIVERY_METHODS = SsfModel.deliveries().map(function (row: any) {
  return { method: row.method, name: row.name, what: row.what };
});

// Whether an event about this subject belongs on this stream. `defaultSubjects`
// is what decides it when the list is empty; see the header above.
// ---------------------------------------------------------------------------
// SUBJECT SCOPES (2026-09-12): a narrowing a PROTOCOL family puts on the
// streams its own applications own.
//
// GNAP's web applications are receivers whose streams carry events only about
// people who approved a grant to that application (gnap/gnap_signals.ts). That
// is a fact about GNAP's grants, which this module must not know, so it is a
// registered function consulted HERE — the one function CAEP, RISC and a
// by-hand emission all ask — rather than a filter at each of those call sites,
// which is the third place a new call site would forget.
//
// A scope answers `true`, `false` or `undefined` ("not my stream"). Only a
// `false` narrows: a scope can take events AWAY from a stream it owns and can
// never add one to a stream whose subject list did not cover it. Keyed by
// family so a module loaded twice (a test, a worker) replaces its own entry.
// ---------------------------------------------------------------------------
const subjectScopes = {};

// THE ORDER A SET WAS QUEUED IN, carried on the row. The rows of one realm are
// one Map, and a Map's insertion order is the order THIS process happened to
// learn of each row — which for a row another worker wrote is the order the
// change log was applied in, not the order the events happened. So the order
// is a member: the time it was queued, with a per-process counter to split a
// millisecond, and the jti as the last word between two processes that queued
// in the same one. RFC 8936 promises no order; a receiver reading a stream of
// account events would still rather have them in the order they happened.
let queueSequence = 0;

// ---------------------------------------------------------------------------
// DEAD LETTERS. See the header on `deadLetters` above.
// ---------------------------------------------------------------------------

// How many dead letters THIS PROCESS believes each stream holds, per realm, so
// the per-stream cap is not a scan of every letter on every letter. It is an
// estimate — a letter another process wrote reaches the store through
// `restore` and not through here — and `sweepDeadLetters()` rebuilds it from a
// scan each sweep, which is when the cap is enforced exactly.
const deadCounts = realms.keyed(function () { return new Map(); });

// Described to `/admin/caches` (#74, rule 3ap): a row per stream. A hit is a
// dead letter added to a stream whose count was already held.
const deadCountsCount = cacheRegistry.register({
  name: 'ssf.dead-letter-counts',
  title: 'Shared Signals dead-letter counts',
  description: 'An estimate of each stream\'s dead letters, kept so a new ' +
    'one can be checked against the per-stream cap without counting the ' +
    'queue. Letters another process wrote are not in it until the next ' +
    'sweep.',
  owner: 'ssf/ssf_streams.ts',
  scope: 'realm',
  settings: ['ssf.deadLetterMaxPerStream'],
  maxEntries: function (): number | null {
    return Number(config.value('ssf.maxStreams')) || null;
  },
  bound: 'Structural: one count per stream, and a realm holds at most ' +
    'ssf.maxStreams streams.',
  lifetime: function (): string {
    return 'No expiry: recounted at each dead-letter sweep, one entry per ' +
      'stream.';
  },
  entries: function (): unknown[] {
    const out: unknown[] = [];
    deadCounts.existing().forEach(function (counts: Map<string, number>,
                                            id: string): void {
      counts.forEach(function (n: number, stream: string): void {
        out.push({ realm: id, key: 'stream ' + stream + ': ' + n,
                   validUntil: null, basis: 'until the next sweep' });
      });
    });
    return out;
  }
});

// ---------------------------------------------------------------------------
// WHAT WAS DEAD-LETTERED SINCE THE LAST SWEEP, per process and per realm —
// what the sweep's ONE summary line reports. The user-visible rule is that an
// undeliverable SET is never logged on its own: a receiver that refuses
// everything would otherwise put a line per event in the log, which is what
// buried everything else on the run this was built for (30,698 lines in one
// second).
// ---------------------------------------------------------------------------
const tally = realms.keyed(function () {
  return { letters: 0, byStream: new Map(), byCode: new Map(), trimmed: 0 };
});

// A stream's `delivery` member, as the wire form carries it.
interface StreamDelivery {
  method: string;
  endpoint_url?: string;
  authorization_header?: string;
}

// `common/applications.js`, as far as this module reads it.
interface ApplicationsReader {
  ssfAllowedEventsFor(name: string): { identifier: string;
                                       values: string[];
                                       receiverIds?: string[];
                                       names?: string[] } | null;
  ssfSettingFor?(name: string, key: string): { value: unknown;
                                               source: string;
                                               application: string };
  clientConfigOf?(clientId: string): { subject_type?: string };
}

// `oauth-oidc/pairwise_subjects.ts`, as far as this module reads it: the
// forward mapping of a person's public `sub` to what one client is told, and
// the reverse of an ephemeral one.
interface PairwiseReader {
  subjectFor(clientId: string, localSub: string): string;
  localFor(sub: string): string;
}

// `ssf/risc.ts`, as far as this module reads it: the account an `email`,
// `phone_number`, `account` or `opaque` subject names.
interface RiscReader {
  accountIdOf(subject: unknown): string;
}

// WHO A PERSON-OWNED STREAM BELONGS TO (#336, 2026-09-28), recorded at
// creation from the authenticated context and never from the body.
interface OwnerPerson {
  // The `sub` the owner's token carried: public, pairwise or ephemeral.
  sub: string;
  // The client the token was issued to; '' for a Basic owner.
  client: string;
  // The person's username, where the directory could say.
  username: string;
}

// `persistence/persistence.js`, as far as this module reads it.
interface PersistenceReader {
  clusterStore(): unknown;
}

interface SsfStreamsDeps {
  log: typeof helpers.log;
  randomId: typeof helpers.randomId;
  iso: typeof helpers.iso;
  config: typeof config;
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  subjects: typeof subjects;
  events: typeof events;
  loadApplications: () => ApplicationsReader;
  loadPersistence: () => PersistenceReader;
  // Who a person's subject names, and a person's subject: `helpers.js`'s
  // two directory lookups, which answer '' with no directory.
  nameForSubject: (sub: string) => string;
  subjectForName: (name: string) => string;
  // Lazy, like `loadApplications`: neither module is needed until a
  // person-owned stream is asked about a subject.
  loadPairwise: () => PairwiseReader;
  loadRisc: () => RiscReader;
}

/**
 * The Shared Signals streams of each trust realm: their configuration, owners,
 * subjects, event queues and dead letters.
 *
 * Stores are per realm and replicated; a record edited in place is written back
 * through `touch()`.
 */
class SsfStreams {
  /**
   * Builds the stream store from its dependencies.
   *
   * @param deps - the modules and loaders it reads, from
   * `SsfStreams.defaultDeps()` or the composition root
   */
  constructor(private readonly deps: SsfStreamsDeps) {
    deps.log.debug("Entering SsfStreams.constructor().");
    deps.log.debug("Leaving SsfStreams.constructor().");
  }

  // ---------------------------------------------------------------------------
  // ONE SETTING AS IT APPLIES TO ONE STREAM'S OWNER (2026-10-01). The owning
  // application may override some caep.*, risc.* and ssf.* settings for its
  // own streams (`common/applications.js`, the per-receiver Shared Signals
  // rows, read by `ssfSettingFor()`). `owner` is a principal or a stream
  // record; this service's own two streams, and a stream nobody owns, take
  // the setting. A process with no registry takes the setting too.
  // ---------------------------------------------------------------------------
  /**
   * Returns a setting's value for a stream's owner: the owning application's
   * override where it carries one, else the setting.
   *
   * @param owner - a principal, or a stream record
   * @param key - the setting
   * @returns `{ value, source, application }`
   */
  ownerSetting(owner?, key?) {
    const { log, config, loadApplications } = this.deps;
    log.debug("Entering SsfStreams.ownerSetting(). " + key);
    const plain = { value: config.value(key), source: 'setting',
                    application: '' };
    const record = owner && typeof owner === 'object' ? owner : null;
    const principal = record ? record.createdBy : owner;
    const name = String(principal || '');
    if ((record && this.isInternal(record)) || !name ||
        name === '(unauthenticated)') {
      log.debug("Leaving SsfStreams.ownerSetting(). No owner to ask.");
      return plain;
    }
    let applications;
    try {
      applications = loadApplications();
    } catch (e) {
      log.debug("Caught in SsfStreams.ownerSetting(): " +
                ((e && e.message) || e));
      log.debug("Leaving SsfStreams.ownerSetting(). No registry.");
      // No registry in this process: the setting decides.
      return plain;
    }
    if (!applications || typeof applications.ssfSettingFor !== 'function') {
      log.debug("Leaving SsfStreams.ownerSetting(). No per-owner reader.");
      return plain;
    }
    const answer = applications.ssfSettingFor(name, key);
    log.debug("Leaving SsfStreams.ownerSetting(). " + answer.source);
    return answer;
  }

  private limit(key?, fallback?, owner?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.limit(). " + key);
    const value = Number(this.ownerSetting(owner, key).value);
    const out = (Number.isFinite(value) && value > 0) ? value : fallback;
    log.debug("Leaving SsfStreams.limit(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // CREATE.
  //
  // `asked` is the Stream Configuration the receiver posted. What comes back is
  // `{ ok, stream, errors }` — the record as this service will keep it, with
  // every member the transmitter owns filled in by this service and never by
  // the caller:
  //
  //   * `stream_id` is minted here. A receiver that could choose one could
  //     overwrite somebody else's stream.
  //   * `iss` is this realm's issuer. A stream whose issuer the receiver chose
  //     would produce SETs claiming to come from wherever it said.
  //   * `events_delivered` is the INTERSECTION of what the receiver requested
  //     and what this transmitter supports, which is the specification's own
  //     arrangement and the member most often confused with `events_requested`:
  //     one is the ask and the other is the answer, and a receiver that reads
  //     the first back as the second believes it will get event types nothing
  //     will send.
  // ---------------------------------------------------------------------------
  /**
   * Creates a stream from a receiver's Stream Configuration.
   *
   * This service fills every transmitter-owned member: it mints `stream_id`,
   * sets `iss`, assigns `aud` from the receiver's associated identifiers, and
   * agrees `events_delivered` as the intersection of what was requested, what
   * is supported and what the owner's entry allows.
   *
   * @param asked - the Stream Configuration the receiver posted
   * @param context - `principal` (the authenticated receiver, recorded as the
   * owner), `issuer`, `pepMember` (a cluster member's registered name, from
   * `X-Iya-Pep-Name` and never the body), and, for this service's own
   * receivers, `internalSurface`, `streamId` and `audience`
   * @returns `{ ok, stream, errors }`
   */
  createStream(asked?, context?) {
    const { log, events, iso, randomId, subjects } = this.deps;
    log.debug("Entering SsfStreams.createStream().");
    const body = (asked && typeof asked === 'object') ? asked : {};
    const ctx = context || {};
    const errors = [];
    const store = streams;

    // PER RECEIVER (#144, 2026-09-22). It counted every stream in the realm,
    // so one receiver could use up every other receiver's allowance. This
    // service's own two streams are not counted against anybody.
    const internal = !!ctx.internalSurface;
    if (!internal) {
      const max = this.limit('ssf.maxStreams', 25, ctx.principal);
      const held = this.streamsOwnedBy(ctx.principal).length;
      if (held >= max) {
        errors.push('This receiver already holds ' + held + ' stream(s) ' +
            'and ssf.maxStreams, the limit per receiver, is ' + max +
            '. Delete one, or raise the setting on /admin/ssf.');
        log.debug("Leaving SsfStreams.createStream(). At the stream limit.");
        return { ok: false, stream: null, errors: errors, limit: true };
      }
    }

    const delivery = this.normaliseDelivery(body.delivery, errors);
    const audience = this.assignAudience(body, ctx, errors);
    const requested = this.normaliseEventList(body.events_requested);
    const supported = events.supportedEventUris();
    const offered = requested.length
      ? requested.filter((uri) => {
          return supported.indexOf(uri) >= 0;
        })
      : supported.slice();
    // The OWNER'S ENTRY narrows it further (see allowedEventsFor()). Nothing is
    // noted on the stream here because the stream does not exist yet; the note
    // is written once it does, below.
    const delivered = this.narrowByApplication(null, offered, ctx &&
                                               ctx.principal);

    requested.forEach((uri) => {
      if (supported.indexOf(uri) < 0) {
        // NOT an error. SSF 1.0 section 7.1.1 says the transmitter answers with
        // what it WILL deliver, so an unsupported request is answered by its
        // absence from events_delivered rather than by a refusal — and a
        // receiver that compares the two lists finds out exactly this.
        log.debug('createStream(): "' + uri + '" was requested and is not ' +
                  'supported, so it is absent from events_delivered.');
      }
    });

    const format = String(body.format || '');
    if (format && subjects.PERSON_FORMATS.indexOf(format) < 0) {
      errors.push('"format" is "' + format + '", which is not a Subject ' +
          'Identifier format a person can be named in: ' +
          subjects.PERSON_FORMATS.join(', ') + '. It is the format this ' +
          'transmitter will name a DEFAULT subject in.');
    }

    const interval = Number(body.min_verification_interval);
    const configured = this.limit('ssf.minVerificationInterval', 60,
                                  internal ? null : ctx.principal);
    if (Number.isFinite(interval) && interval > 0 && interval < configured) {
      errors.push('"min_verification_interval" is ' + interval + ' seconds ' +
          'and this transmitter will not go below ' + configured +
          ' (ssf.minVerificationInterval). The member is the TRANSMITTER\'s ' +
          'statement rather than the receiver\'s request, which is why a ' +
          'smaller value is refused instead of being accepted and ignored.');
    }

    if (errors.length) {
      log.debug("Leaving SsfStreams.createStream(). " + errors.length +
                ' problem(s).');
      return { ok: false, stream: null, errors: errors };
    }

    const now = iso();
    const record = {
      // THE ID IS THE CALLER'S ONLY WHEN THE CALLER IS THIS SERVICE, AND IT
      // RIDES ON `ctx` RATHER THAN ON `body` FOR ONE REASON (2026-09-12):
      // `body` is the REQUEST BODY at ssf.ts's POST /ssf/stream, so a
      // `stream_id` read from there would let a receiver name its own stream —
      // and therefore name somebody else's, which is a stream takeover with a
      // string as the only input. `contextOf()` builds its object from the
      // request's identity and never from what was sent, so nothing a client
      // writes can reach this.
      //
      // What supplies it is `ssf_receivers.ts`, which DERIVES the id for its
      // two internal streams so that every process of this service arrives at
      // the same one. See that file for why a random id was the wrong shape
      // there.
      stream_id: ctx && ctx.streamId
        ? String(ctx.streamId)
        : 'ssf-' + randomId(12),
      iss: String(ctx.issuer || ''),
      aud: audience,
      delivery: delivery,
      events_supported: supported.slice(),
      events_requested: requested.slice(),
      events_delivered: delivered,
      format: format,
      min_verification_interval: configured,
      description: String(body.description || ''),
      status: String(this.ownerSetting(internal ? null : ctx.principal,
                                       'ssf.streamStatusOnCreate').value ||
                     'enabled'),
      statusReason: 'created',
      createdAt: now,
      updatedAt: now,
      createdBy: String(ctx.principal || '(unauthenticated)'),
      // A PERSON WHO CREATED A STREAM WITH THEIR OWN CREDENTIAL (#336,
      // 2026-09-28): who they are, so the stream is about them alone. From
      // the context, never the body; absent for a client, a GNAP
      // application, this service's own receivers and an unauthenticated
      // caller.
      ownerPerson: internal ? undefined : this.ownerPersonOf(ctx),
      // THIS SERVICE'S OWN RECEIVER, marked AT CREATION from the context and
      // never from the body (#144). Ownership is decided by this and not by
      // `createdBy`: in development any Basic username authenticates, so a
      // caller could present itself as whatever string the internal streams
      // were created under. A marked stream is owned by no remote receiver.
      internalSurface: internal ? String(ctx.internalSurface) : undefined,
      // A CLUSTER MEMBER'S STREAM (#1760 phase 3). From the context, which
      // read X-Iya-Pep-Name, and never from the body: the members share
      // one client, so a body field would let one of them tag the stream
      // it creates as another's. This service's own streams are not
      // members. Bookkeeping, like `subjects`: the wire form omits it.
      pepMember: !internal && ctx.pepMember
        ? String(ctx.pepMember) : undefined,
      // SSF 1.0 section 8.1.1's "eligible Receiver activity", in epoch
      // seconds: set here, on every management call naming the stream and on
      // every poll. What the inactivity timeout counts from.
      lastActivityAt: Math.floor(Date.now() / 1000),
      subjects: [],
      // NO `queue` MEMBER: the SETs waiting on this stream are rows in `queued`
      // above, read through queueOf(). See the header on that store.
      log: [],
      counters: { queued: 0, delivered: 0, failed: 0, acknowledged: 0,
        pollCalls: 0, pushCalls: 0, receiverErrors: 0 },
      // HOW MANY OF EACH TYPE THIS STREAM HAS BEEN SAID TO, uri -> count.
      //
      // The counters above are about the PIPE — how many went on the queue, how
      // many were delivered, how many the receiver refused — and none of them
      // can answer "how many session-revoked has this receiver been sent",
      // which is the question /admin/caep-sessions' per-application section
      // exists to answer. It cannot be derived either: the CAEP register counts
      // per SESSION and keeps only the last twenty-five events per row, so
      // summing its rings would be right until a busy session and wrong
      // afterwards.
      //
      // It never forgets and it is not a ring, for the same reason `counts` on
      // a register row is not: "how many have there been" and "which were the
      // last few" are two questions, and one store answering both gets the
      // first one wrong. It dies with the stream, which is the correct lifetime
      // — a receiver that deletes its stream and agrees another has started
      // again.
      eventCounts: {},
      lastPushError: '',
      lastPushAt: '',
      lastVerificationAt: 0
    };
    store.set(record.stream_id, record);
    if (offered.length !== delivered.length) {
      this.note(record, 'withheld', (offered.length - delivered.length) +
           ' event ' + 'type(s) this transmitter supports are not delivered, ' +
           'because ssfAllowedEvents on the owning application does not ' +
           'allow them: ' + offered.filter((uri) => {
             return delivered.indexOf(uri) < 0;
           }).join(', '));
    }
    this.note(record, 'created', 'The stream was created with ' +
         record.events_delivered.length + ' event type(s) and ' +
         this.deliveryName(record.delivery.method) + ' delivery.');
    log.debug("Leaving SsfStreams.createStream(). " + record.stream_id);
    return { ok: true, stream: record, errors: [] };
  }

  // ---------------------------------------------------------------------------
  // WHAT THE APPLICATION THAT OWNS A STREAM MAY BE SENT (2026-09-12).
  //
  // `ssfAllowedEvents` on an application entry is the one place in the registry
  // that LIMITS Shared Signals: a stream owned by that application carries only
  // the event types it names. Everything else on an entry is a declaration —
  // this is enforcement, asked for by name, and it is the reason the registry's
  // "declaring grants nothing" sentence now has an exception for this family.
  //
  // **ABSENT MEANS UNRESTRICTED.** An entry with no values, a principal no
  // entry answers to, and a stream nobody authenticated for all behave exactly
  // as every stream did before the attribute existed. What is restricted is
  // only what an operator wrote down.
  //
  // **SSF'S OWN TWO EVENTS ARE ALWAYS ALLOWED.** Verification and
  // stream-updated are about the PIPE; a receiver refused its verification
  // event could not find out that its stream works, which is the one question
  // those events answer.
  //
  // **IT IS ASKED TWICE AND BOTH ARE NEEDED.** At agreement, so
  // `events_delivered` tells the receiver the truth; and at DELIVERY
  // (`deliversEvent()`), because an operator tightening the entry after a
  // stream was agreed must stop what that stream receives from then on — a
  // limit that only applied to streams created afterwards would be one a
  // receiver escapes by creating its stream first.
  //
  // The owner is the stream's `createdBy`: the identifier the receiver
  // AUTHENTICATED as, found as an application identifier or among an entry's
  // `ssfReceiverId` values. `applications.js` is required lazily — it is a
  // library, and this file is loaded from places that never touch the registry.
  // ---------------------------------------------------------------------------
  // THE OWNER'S `ssfAllowedEvents`, read off the raw entry (2026-09-14). This
  // asked `applications.get()` and then `applications.list()` — a whole view of
  // every application in the realm, sealed keys opened — for every event on
  // every stream, which is what made a 2,412-session sweep block the process
  // for 58 seconds. `applications.ssfAllowedEventsFor()` does the same two
  // matches over the cached registry listing.
  private applicationFor(principal?) {
    const { log, loadApplications } = this.deps;
    log.debug("Entering SsfStreams.applicationFor().");
    const name = String(principal || '');
    if (!name || name === '(unauthenticated)') {
      log.debug("Leaving SsfStreams.applicationFor().");
      return null;
    }
    let applications;
    try {
      applications = loadApplications();
    } catch (e) {
      log.debug("Caught in SsfStreams.applicationFor(): " + ((e && e.message) ||
          e));
      log.debug("Leaving SsfStreams.applicationFor().");
      // No registry in this process: nothing is restricted.
      return null;
    }
    log.debug("Leaving SsfStreams.applicationFor().");
    return applications.ssfAllowedEventsFor(name);
  }

  /**
   * Returns the event types a stream owner's application entry allows
   * (`ssfAllowedEvents`), always including SSF's own two and this service's
   * own.
   *
   * @param principal - the owner's authenticated identifier
   * @returns `{ application, values, allowed }`, or null when nothing is
   * restricted
   */
  allowedEventsFor(principal?) {
    const { log, events } = this.deps;
    log.debug("Entering SsfStreams.allowedEventsFor().");
    const entry = this.applicationFor(principal);
    const values = entry ? entry.values : [];
    if (!values.length) {
      log.debug("Leaving SsfStreams.allowedEventsFor().");
      return null;
    }
    const allowed = {};
    // SSF's own two, and this service's own events that name NOBODY
    // (#42, D4): they are about the transmitter rather than anybody an entry
    // could be limiting a stream about. An event of this service's own that
    // names a subject — `pep-policies-changed` (#2028), about the
    // application itself — is the entry's to allow like a CAEP or RISC
    // type, by its URI: the catalogue row's `subject` decides, so no type is
    // named here.
    (events.SSF_EVENTS as any[]).concat((events.STS_EVENTS as any[])
      .filter((row: any) => {
        return row.subject === 'none';
      }))
      .forEach((row: any) => {
        allowed[row.uri] = true;
      });
    values.forEach((value) => {
      const word = String(value).trim();
      const lower = word.toLowerCase();
      if (lower === 'caep') {
        events.CAEP_EVENT_URIS.forEach((uri) => { allowed[uri] = true; });
      } else if (lower === 'risc') {
        events.RISC_EVENT_URIS.forEach((uri) => { allowed[uri] = true; });
      } else if (events.EVENT_BY_URI[word]) {
        allowed[word] = true;
      }
    });
    log.debug("Leaving SsfStreams.allowedEventsFor().");
    return { application: entry.identifier, values: values.slice(),
             allowed: allowed };
  }

  private permits(restriction?, uri?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.permits().");
    log.debug("Leaving SsfStreams.permits().");
    return !restriction || !!restriction.allowed[String(uri)];
  }

  // The event types this stream would actually be sent right now: what was
  // agreed, less anything its owner's entry has since stopped allowing.
  /**
   * Returns the event types a stream would be sent right now: what was agreed,
   * less what its owner's entry has since stopped allowing.
   *
   * @param record - the stream
   * @returns the URIs
   */
  effectiveDelivered(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.effectiveDelivered().");
    const restriction = this.allowedEventsFor(record.createdBy);
    log.debug("Leaving SsfStreams.effectiveDelivered().");
    return record.events_delivered.filter((uri) => {
      return this.permits(restriction, uri);
    });
  }

  // THE APPLICATION A STREAM'S OWNER IS (#2028): the identifier of the
  // entry its `createdBy` names, by identifier or `ssfReceiverId` — the
  // lookup `ssfAllowedEvents` is read through — or '' for a stream no
  // application owns.
  /**
   * Returns the identifier of the application entry that owns a stream.
   *
   * @param record - the stream
   * @returns the application's identifier, or '' for none
   */
  ownerApplication(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.ownerApplication().");
    const entry = record ? this.applicationFor(record.createdBy) : null;
    log.debug("Leaving SsfStreams.ownerApplication().");
    return entry ? String(entry.identifier || '') : '';
  }

  // THE question every delivery path asks. A stream takes an event when it
  // agreed to and its owner is still allowed it.
  /**
   * Says whether a stream takes an event type: it agreed to it and its owner is
   * still allowed it.
   *
   * @param record - the stream
   * @param uri - the event type URI
   * @returns true when it does
   */
  deliversEvent(record?, uri?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.deliversEvent().");
    log.debug("Leaving SsfStreams.deliversEvent().");
    return record.events_delivered.indexOf(String(uri)) >= 0 &&
           this.permits(this.allowedEventsFor(record.createdBy), uri);
  }

  // Narrow an agreed list by the owner's entry, noting what was withheld.
  private narrowByApplication(record?, delivered?, principal?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.narrowByApplication().");
    const restriction = this.allowedEventsFor(principal);
    if (!restriction) {
      log.debug("Leaving SsfStreams.narrowByApplication().");
      return delivered;
    }
    const withheld = delivered.filter((uri) => {
      return !this.permits(restriction, uri);
    });
    if (withheld.length) {
      log.info('ssf: ' + withheld.length + ' event type(s) were withheld ' +
                                           'from a stream for "' +
               restriction.application + '", whose entry allows only ' +
               restriction.values.join(', ') + ' (ssfAllowedEvents): ' +
                                           withheld.join(', '));
      if (record) {
        this.note(record, 'withheld', withheld.length + ' requested event ' +
             'type(s) are not allowed by ssfAllowedEvents on ' +
             '"' + restriction.application + '" and are ' +
                 'not delivered: ' +
             withheld.join(', '));
      }
    }
    log.debug("Leaving SsfStreams.narrowByApplication().");
    return delivered.filter((uri) => {
      return this.permits(restriction, uri);
    });
  }

  /**
   * Returns a delivery method's name for display.
   *
   * @param method - the method URN
   * @returns the name, or the URN when it is not one this service knows
   */
  deliveryName(method?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.deliveryName().");
    const row = DELIVERY_METHODS.filter((one) => {
      return one.method === method;
    })[0];
    log.debug("Leaving SsfStreams.deliveryName().");
    return row ? row.name : String(method || '(none)');
  }

  // ---------------------------------------------------------------------------
  // The `delivery` member, which is the one part of a Stream Configuration a
  // receiver genuinely owns and the one with a security consequence: its
  // `endpoint_url` is a URL THIS SERVICE WILL DIAL. `ssf_http.ts` argues that
  // at length; what happens HERE is the shape check.
  // ---------------------------------------------------------------------------
  private normaliseDelivery(asked?, errors?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.normaliseDelivery().");
    const offered = this.offeredDeliveryMethods();
    const body = (asked && typeof asked === 'object' && !Array.isArray(asked))
      ? asked : {};
    const method = String(body.method || '');
    if (!method) {
      // SSF 1.0 makes `delivery` optional on a create and says the transmitter
      // picks. Poll is the safe default and the honest one: it dials nothing.
      const fallback = offered.indexOf(DELIVERY_POLL) >= 0
        ? DELIVERY_POLL : offered[0];
      log.debug("Leaving SsfStreams.normaliseDelivery(). Defaulted to " +
                fallback + '.');
      return { method: fallback, endpoint_url: '', authorization_header: '' };
    }
    if (offered.indexOf(method) < 0) {
      errors.push('"delivery.method" is "' + method + '". This transmitter ' +
          'offers ' + offered.join(' and ') + ' (ssf.deliveryMethods). Note ' +
          'the values are the RFC numbers as URNs — "push" and "poll" are ' +
          'not method identifiers, which catches everybody once.');
      log.debug("Leaving SsfStreams.normaliseDelivery(). Unoffered method.");
      return { method: method, endpoint_url: '', authorization_header: '' };
    }
    if (method === DELIVERY_POLL) {
      if (body.endpoint_url) {
        // RFC 8936's poll endpoint is the TRANSMITTER's, published in the
        // stream configuration by the transmitter. A receiver sending one is
        // describing an endpoint of its own that nothing will ever call, which
        // is worth saying rather than ignoring.
        errors.push('"delivery.endpoint_url" was sent with a POLL method. ' +
            'On poll delivery the endpoint is the TRANSMITTER\'s and this ' +
            'service publishes it in the stream configuration it hands back ' +
            '— a receiver-supplied one would be a URL nothing calls.');
      }
      log.debug("Leaving SsfStreams.normaliseDelivery(). Poll.");
      return { method: DELIVERY_POLL, endpoint_url: '',
        authorization_header: '' };
    }
    const url = String(body.endpoint_url || '');
    if (!url) {
      errors.push('"delivery.endpoint_url" is required for push delivery — ' +
          'it is where this transmitter POSTs each SET.');
    }
    log.debug("Leaving SsfStreams.normaliseDelivery(). Push.");
    return { method: DELIVERY_PUSH, endpoint_url: url,
      authorization_header: String(body.authorization_header || '') };
  }

  // Which delivery methods this deployment offers. A list, so that a client's
  // "you do not do push" path is reachable by configuration rather than by a
  // second service.
  /**
   * Returns the delivery methods this deployment offers (`ssf.deliveryMethods`,
   * which accepts `push`, `poll` or the URNs).
   *
   * @returns the method URNs
   */
  offeredDeliveryMethods() {
    const { log, config } = this.deps;
    log.debug("Entering SsfStreams.offeredDeliveryMethods().");
    const asked = config.value('ssf.deliveryMethods');
    const list = Array.isArray(asked) ? asked : String(asked || '').split(',');
    const chosen = [];
    list.map((one) => {
      return String(one).trim();
    }).filter(Boolean).forEach((name) => {
      const urn = name === 'push' ? DELIVERY_PUSH
        : name === 'poll' ? DELIVERY_POLL : name;
      const known = DELIVERY_METHODS.some((row) => {
        return row.method === urn;
      });
      if (!known) {
        log.warn('ssf.deliveryMethods names "' + name + '", which is not a ' +
                 'delivery method SSF defines. It is ignored.');
        return;
      }
      if (chosen.indexOf(urn) < 0) {
        chosen.push(urn);
      }
    });
    const out = chosen.length ? chosen : [DELIVERY_PUSH, DELIVERY_POLL];
    log.debug("Leaving SsfStreams.offeredDeliveryMethods(). " + out.length +
              '.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE `aud` OF EVERY SET ON THIS STREAM, AND IT IS THE TRANSMITTER'S
  // (#144, 2026-09-22).
  //
  // SSF 1.0 section 8.1.1 lists `aud` as TRANSMITTER-SUPPLIED — "this property
  // cannot be updated" — and section 8 says the transmitter's authorization
  // "MUST associate a Receiver with one or more stream IDs and aud values".
  // Until this date the RECEIVER chose it: it was required on a create, taken
  // as sent, and replaceable by a PATCH, so a receiver could have its events
  // addressed to any name at all, including another receiver's.
  //
  // **WHAT A RECEIVER IS ASSOCIATED WITH** is the identifier it authenticated
  // as, and — where that identifier is a registered application's, found the
  // way `ssfAllowedEvents` finds it — the application's identifier and every
  // `ssfReceiverId` on its entry. That set is this service's side of the
  // association, and it is what an operator widens by adding an
  // `ssfReceiverId` (a web and a mobile client of one application are
  // section 4.1.8's own example of a legitimate array).
  //
  //   * A create that sends no `aud` gets the authenticated identifier.
  //   * A create that sends one — a string or an array — gets it only if
  //     every value is in that set, and is refused naming the set otherwise.
  //     Sending it is not part of the specification's create request; it is
  //     accepted so that a receiver with several associated names can choose
  //     which, and never so it can choose one it is not.
  //   * An update may carry `aud` only if it equals what the stream already
  //     has (section 8.1.1.3: a Transmitter-Supplied property "MUST match the
  //     expected value") — see transmitterSuppliedMismatch().
  //
  // THIS SERVICE'S OWN TWO RECEIVERS pass their audience on the CONTEXT
  // (`ctx.audience`), which only in-process code can build.
  // ---------------------------------------------------------------------------
  /**
   * Returns the audiences a receiver is associated with: the identifier it
   * authenticated as and, for a registered application, its identifier and
   * every `ssfReceiverId` on its entry.
   *
   * @param principal - the receiver's authenticated identifier
   * @returns the audiences; empty for an unauthenticated caller
   */
  audiencesFor(principal?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.audiencesFor().");
    const name = String(principal || '');
    if (!name || name === '(unauthenticated)') {
      log.debug("Leaving SsfStreams.audiencesFor(). Nobody.");
      return [];
    }
    const out = [name];
    const entry = this.applicationFor(name);
    if (entry) {
      [entry.identifier].concat(entry.receiverIds || []).forEach((one) => {
        const value = String(one || '');
        if (value && out.indexOf(value) < 0) {
          out.push(value);
        }
      });
    }
    log.debug("Leaving SsfStreams.audiencesFor(). " + out.length + '.');
    return out;
  }

  private assignAudience(body?, context?, errors?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.assignAudience().");
    const ctx = context || {};
    if (ctx.audience) {
      log.debug("Leaving SsfStreams.assignAudience(). From the context.");
      return ctx.audience;
    }
    const allowed = this.audiencesFor(ctx.principal);
    if (!allowed.length) {
      errors.push('This stream has no authenticated receiver to address its ' +
          'events to. "aud" is Transmitter-Supplied (SSF 1.0 section 8.1.1): ' +
          'it is the identifier the receiver authenticated as.');
      log.debug("Leaving SsfStreams.assignAudience(). Nobody.");
      return '';
    }
    const has = !!body && Object.prototype.hasOwnProperty.call(body, 'aud');
    if (!has || body.aud === null || body.aud === '') {
      log.debug("Leaving SsfStreams.assignAudience(). The receiver's own.");
      return allowed[0];
    }
    const asked = Array.isArray(body.aud) ? body.aud.map(String)
      : (typeof body.aud === 'string' ? [body.aud] : null);
    if (!asked || !asked.length) {
      errors.push('"aud" is a string or a non-empty array of strings.');
      log.debug("Leaving SsfStreams.assignAudience(). Malformed.");
      return '';
    }
    const foreign = asked.filter((one) => {
      return allowed.indexOf(one) < 0;
    });
    if (foreign.length) {
      errors.push('"aud" names ' + foreign.map((one) => {
        return JSON.stringify(one);
      }).join(', ') + ', which this receiver is not associated with. ' +
          '"aud" is Transmitter-Supplied (SSF 1.0 section 8.1.1): it is ' +
          'the identifier the receiver authenticated as (' +
          JSON.stringify(allowed[0]) + ')' + (allowed.length > 1
            ? ' or one of the others its application is registered under (' +
              allowed.slice(1).map((one) => {
                return JSON.stringify(one);
              }).join(', ') + ')'
            : '') + '. Leave it out to be given the first; an operator ' +
          'associates another name by adding an ssfReceiverId to the ' +
          'application.');
      log.debug("Leaving SsfStreams.assignAudience(). Not associated.");
      return '';
    }
    log.debug("Leaving SsfStreams.assignAudience(). " + asked.length +
              ' value(s) the receiver chose among its own.');
    return Array.isArray(body.aud) ? asked : asked[0];
  }

  // SSF 1.0 sections 8.1.1.3 and 8.1.1.4: "Transmitter-Supplied properties
  // besides the stream_id MAY be present, but they MUST match the expected
  // value". Answers the sentence naming the first that does not, or ''.
  private transmitterSuppliedMismatch(record?, body?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.transmitterSuppliedMismatch().");
    const same = (a, b) => {
      log.debug("Entering same().");
      const norm = (v) => {
        log.debug("Entering norm().");
        log.debug("Leaving norm().");
        return JSON.stringify(Array.isArray(v) ? v.slice().map(String).sort()
                                               : v);
      };
      log.debug("Leaving same().");
      return norm(a) === norm(b);
    };
    const expected = this.streamConfiguration(record, {});
    // THE MODEL SAYS WHICH (#1579): every Transmitter-Supplied member of
    // a stream configuration but `stream_id`, which is how an update names
    // the stream, in the model's order.
    const members = SsfModel.supplied('transmitter').filter((name) => {
      return name !== 'stream_id';
    });
    for (let i = 0; i < members.length; i++) {
      const name = members[i];
      if (!Object.prototype.hasOwnProperty.call(body, name)) {
        continue;
      }
      if (!same(body[name], (expected as any)[name])) {
        log.debug("Leaving SsfStreams.transmitterSuppliedMismatch(). " + name);
        return '"' + name + '" is Transmitter-Supplied and does not match ' +
            'this stream\'s value, ' + JSON.stringify((expected as any)[name]) +
            '. SSF 1.0 section 8.1.1.3 lets an update carry it only ' +
            'unchanged; leave it out to leave it alone.';
      }
    }
    log.debug("Leaving SsfStreams.transmitterSuppliedMismatch(). None.");
    return '';
  }

  private normaliseEventList(asked?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.normaliseEventList().");
    const list = Array.isArray(asked) ? asked : [];
    const out = list.map((one) => {
      return String(one);
    }).filter(Boolean);
    log.debug("Leaving SsfStreams.normaliseEventList(). " + out.length + '.');
    return out;
  }

  /**
   * Returns a stream of the ambient realm by id.
   *
   * @param id - the `stream_id`
   * @returns the record, or null
   */
  getStream(id?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.getStream(). " + id);
    const record = streams.get(String(id || '')) || null;
    log.debug("Leaving SsfStreams.getStream(). " + (record ? 'found' :
                                                    'not found'));
    return record;
  }

  /**
   * Lists every stream of the ambient realm, oldest first.
   *
   * @returns the records
   */
  listStreams() {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.listStreams().");
    const out = [];
    streams.forEach((record) => {
      out.push(record);
    });
    out.sort((a, b) => {
      return String(a.createdAt).localeCompare(String(b.createdAt));
    });
    log.debug("Leaving SsfStreams.listStreams(). " + out.length + '.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // WHOSE STREAM IS IT (#144, 2026-09-22).
  //
  // SSF 1.0 section 8: the transmitter's authorization "MUST associate a
  // Receiver with one or more stream IDs ... such that only authorized
  // Receivers are able to access or modify the details of the associated
  // Event Streams"; section 8.1.1.2: a read with no stream_id returns "the
  // stream configurations available to this Receiver". Until this date every
  // management call looked a stream up by id alone and a list returned every
  // stream in the realm — `authorization_header` included — so any caller
  // holding the read scope could read this service's own receiver tokens
  // and any holding the write scope could point another receiver's stream
  // at itself. The scopes are `ssf.read` and `ssf.manage` since #334.
  //
  // **THE OWNER IS THE IDENTIFIER THE CREATOR AUTHENTICATED AS** — a client's
  // client_id, a person's `sub`, a GNAP client instance, a Basic username —
  // recorded as `createdBy`, and the one thing a remote caller can own. A
  // stream this service seeded for itself (`internalSurface`) is owned by NO
  // remote caller whatever `createdBy` says, and is managed only on /admin
  // and through /admin-api. A stream that is not the caller's answers exactly
  // as a stream that does not exist (404): the specification's own wording is
  // "no Event Stream with the given stream_id FOR THIS EVENT RECEIVER", and a
  // different answer would let a caller learn which ids exist.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a stream is one this service seeded for its own console or
   * portal, which no remote caller owns.
   *
   * @param record - the stream
   * @returns true when it is
   */
  isInternal(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.isInternal().");
    log.debug("Leaving SsfStreams.isInternal().");
    return !!(record && record.internalSurface);
  }

  /**
   * Says whether a stream is owned by a remote caller: it is not internal and
   * its `createdBy` is the caller's authenticated identifier.
   *
   * @param record - the stream
   * @param principal - the caller's authenticated identifier
   * @returns true when the caller owns it
   */
  ownedBy(record?, principal?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.ownedBy().");
    const name = String(principal || '');
    const owned = !!record && !!name && name !== '(unauthenticated)' &&
                  !this.isInternal(record) &&
                  String(record.createdBy || '') === name;
    log.debug("Leaving SsfStreams.ownedBy(). " + owned);
    return owned;
  }

  // The stream `id`, if it is `principal`'s; otherwise null, exactly as for a
  // stream that does not exist.
  /**
   * Returns a stream if it is the caller's, and null otherwise, exactly as for
   * a stream that does not exist.
   *
   * @param id - the `stream_id`
   * @param principal - the caller's authenticated identifier
   * @returns the record, or null
   */
  streamOwnedBy(id?, principal?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.streamOwnedBy(). " + id);
    const record = this.getStream(id);
    const out = this.ownedBy(record, principal) ? record : null;
    log.debug("Leaving SsfStreams.streamOwnedBy(). " +
              (out ? 'theirs' : 'not theirs, or none'));
    return out;
  }

  /**
   * Lists the streams a caller owns.
   *
   * @param principal - the caller's authenticated identifier
   * @returns the records
   */
  streamsOwnedBy(principal?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.streamsOwnedBy().");
    const out = this.listStreams().filter((record) => {
      return this.ownedBy(record, principal);
    });
    log.debug("Leaving SsfStreams.streamsOwnedBy(). " + out.length + '.');
    return out;
  }

  // Eligible receiver activity (SSF 1.0 section 8.1.1): restarts the
  // inactivity timeout. Written through `touch()` so every process sees it.
  /**
   * Records eligible receiver activity, which restarts the stream's inactivity
   * timeout.
   *
   * @param record - the stream
   */
  noteActivity(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.noteActivity().");
    if (!record) {
      log.debug("Leaving SsfStreams.noteActivity(). No record.");
      return;
    }
    record.lastActivityAt = Math.floor(Date.now() / 1000);
    this.touchAside(record);
    log.debug("Leaving SsfStreams.noteActivity().");
  }

  // The inactivity timeout this transmitter publishes, in seconds; 0 is none.
  /**
   * Returns the inactivity timeout this transmitter publishes
   * (`ssf.inactivityTimeoutS`), for one stream when it is named: its owning
   * application may override the setting.
   *
   * @param record - the stream, when there is one
   * @returns the timeout, in seconds; 0 for none
   */
  inactivityTimeout(record?) {
    const { log, config } = this.deps;
    log.debug("Entering SsfStreams.inactivityTimeout().");
    const owned = this.ownerSetting(record || null, 'ssf.inactivityTimeoutS');
    let value = Number(owned.value);
    // A PERSON'S BROWSER STREAM (#1094): with no timeout from its owning
    // application or the realm, a poll stream a person owns takes
    // `ssf.personStreamInactivityTimeoutS`. A browser receiver polls, so a
    // stream with a tab open is never idle; one whose tab was closed for
    // good is. A push stream is left out for the global setting's reason.
    if (!(value > 0) && owned.source !== 'application' &&
        this.isPersonPollStream(record)) {
      value = Number(config.value('ssf.personStreamInactivityTimeoutS'));
    }
    log.debug("Leaving SsfStreams.inactivityTimeout().");
    return Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
  }

  // What an idle stream becomes (#1094): `ssf.inactivityAction` (or its
  // owning application's), except where the timeout itself is the person
  // stream default above, which brings its own action.
  /**
   * Returns what a stream idle past its timeout becomes: `pause`, `disable`
   * or `delete`.
   *
   * @param record - the stream
   * @returns the action
   */
  inactivityAction(record?) {
    const { log, config } = this.deps;
    log.debug("Entering SsfStreams.inactivityAction().");
    const owned = this.ownerSetting(record || null, 'ssf.inactivityAction');
    const timeout = this.ownerSetting(record || null,
                                      'ssf.inactivityTimeoutS');
    const personDefault = !(Number(timeout.value) > 0) &&
      timeout.source !== 'application' && owned.source !== 'application' &&
      this.isPersonPollStream(record);
    const out = String((personDefault
      ? config.value('ssf.personStreamInactivityAction') : owned.value) ||
      'pause');
    log.debug("Leaving SsfStreams.inactivityAction(). " + out);
    return out;
  }

  // A stream a PERSON owns and collects by poll (#1094): what a browser
  // receiver such as rcbj/oidc-caep-client makes with the person's own token.
  /**
   * Says whether a stream is owned by a person and delivered by poll.
   *
   * @param record - the stream
   * @returns true for a person's poll stream
   */
  isPersonPollStream(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.isPersonPollStream().");
    const out = !!record && !this.isInternal(record) &&
      (record.delivery || {}).method === DELIVERY_POLL &&
      !!this.ownerPersonOfRecord(record);
    log.debug("Leaving SsfStreams.isPersonPollStream(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // A RECORD EDITED IN PLACE, REPORTED TO THE JOURNAL — `caep.ts`'s `touch()`,
  // for the same reason: every function below edits a record already in the
  // map, and `realms.map()` journals only a `set()`. Without it a stream's
  // status, subjects, agreement and counters reached the store as they were
  // CREATED and no other process ever saw a PATCH, a pause or a subject added.
  //
  // It re-sets the record only while it is still the one held. A record another
  // process's write has since REPLACED is a copy the store has let go of, and
  // writing it back would undo that write — so a caller that waited on
  // something asynchronous asks `liveRecord()` first and edits what that
  // answers.
  // ---------------------------------------------------------------------------
  /**
   * Writes a record edited in place back to the store so every process sees the
   * change, but only while it is still the record held.
   *
   * @param record - the stream
   * @returns true when it was written; false for a record another write has
   * replaced
   */
  touch(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.touch().");
    if (!record || !record.stream_id) {
      log.debug("Leaving SsfStreams.touch(). No record.");
      return false;
    }
    if (streams.get(record.stream_id) !== record) {
      log.debug("Leaving SsfStreams.touch(). Not the record held for " +
                record.stream_id + '.');
      return false;
    }
    // A RECORD WRITTEN BY AN EARLIER BUILD carries the queue as a member. It is
    // not migrated: nothing ever journalled a change to it, so what a stored
    // one holds is whatever happened to be waiting when the record was first
    // written — usually nothing — and adopting it could deliver a SET that was
    // acknowledged long ago. It is dropped the first time the record is
    // written.
    if (Object.prototype.hasOwnProperty.call(record, 'queue')) {
      delete record.queue;
    }
    streams.set(record.stream_id, record);
    log.debug("Leaving SsfStreams.touch(). " + record.stream_id);
    return true;
  }

  // ---------------------------------------------------------------------------
  // THE STREAM'S BOOKKEEPING IS NO OPERATION'S (#1590 P1, full run
  // 48882837985). A count of events queued or delivered, a line saying one
  // was queued, the time of the last activity: every operation that emits
  // an event writes its stream's record for them, and so does every poll
  // that delivers one. Inside the units that made them, an operation that
  // queued two events around an await, with the internal receiver's poll
  // between them (POST /ssf/poll from 127.0.0.1), each wrote on top of the
  // other, and the poll — begun last — was answered 503 (STS-STORE-0195),
  // 150 times a run. Written as writer 0 they are counted whatever becomes
  // of the operation, as the call log is. The event itself (the queue's
  // row) and a change to the stream (its status, subjects, configuration)
  // stay the operation's.
  //
  // NOT WRITTEN AT ALL WHILE AN OPEN OPERATION HAS WRITTEN THE RECORD: apart,
  // it would carry that operation's pause to the store and keep it through a
  // rollback, and inside the caller's unit it would make a sign-in wait for
  // an operator's change. The record was edited in place, so the operation's
  // own write carries the count; rolled back, the count goes with it.
  // ---------------------------------------------------------------------------
  /**
   * `touch()`, outside the caller's unit of work: for the stream's counts,
   * activity, queued-lines and what became of a push.
   *
   * @param record - the stream
   * @returns what `touch()` returns
   */
  touchAside(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.touchAside().");
    const self = this;
    if (record && writeScope.writtenByOpen('m', [STREAMS,
        this.deps.realms.currentId(), record.stream_id].join('\u0000'))) {
      log.debug("Leaving SsfStreams.touchAside(). An operation holds it.");
      return streams.get(record.stream_id) === record;
    }
    const out = writeScope.independent(function () {
      return self.touch(record);
    });
    log.debug("Leaving SsfStreams.touchAside().");
    return out;
  }

  /**
   * Marks a change of a stream's configuration, which is what decides
   * between two nodes' copies (`ssf_stream_rows.ts`). A change that is not
   * marked can be undone by another node's push.
   *
   * @param record - the stream
   * @param names - what changed: `status`, `delivery`, `events`, `format`,
   * `description`
   */
  revised(record, names) {
    const { log, iso } = this.deps;
    log.debug("Entering SsfStreams.revised().");
    SsfStreamRows.mark(record, names, Date.now());
    record.updatedAt = iso();
    log.debug("Leaving SsfStreams.revised().");
  }

  // The same, of one subject: `entry` is null where it is removed.
  private revisedSubject(record, key, entry) {
    const { log, iso } = this.deps;
    log.debug("Entering SsfStreams.revisedSubject().");
    SsfStreamRows.markSubject(record, key, entry, Date.now());
    record.updatedAt = iso();
    log.debug("Leaving SsfStreams.revisedSubject().");
  }

  // ---------------------------------------------------------------------------
  // THE RECORD WRITTEN ONCE FOR A BURST OF EVENTS (2026-10-21, #820). Every
  // SET queued rewrote its stream's record — a counter, a total per type, a
  // log line — and the record is replicated to every process: about 5,000
  // writes a minute on 8081 under a password load. Where the queue is on
  // demand those per-event writes are DEBOUNCED: the record held for the
  // stream is written once, STREAM_TOUCH_MS after the first of them. A
  // debounce inside one operation, not periodic work (root CLAUDE.md). What
  // a concurrent write loses is a number on a console page, as `touch()`'s
  // callers already accept; `touch()` writes only the record held, so a
  // newer one from another process is never overwritten by an older copy.
  // ---------------------------------------------------------------------------
  /**
   * Writes a stream's record soon, once for a burst of events, where the queue
   * is on demand; at once otherwise.
   *
   * @param record - the stream
   */
  touchSoon(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.touchSoon().");
    if (!record || !record.stream_id || !queued.onDemandLive()) {
      log.debug("Leaving SsfStreams.touchSoon(). At once.");
      this.touchAside(record);
      return;
    }
    const id = String(record.stream_id);
    const realm = this.deps.realms.current();
    const key = String(realm && realm.id) + '|' + id;
    if (touchesDue.has(key)) {
      log.debug("Leaving SsfStreams.touchSoon(). Already due.");
      return;
    }
    const self = this;
    const timer = setTimeout(function () {
      touchesDue.delete(key);
      self.deps.realms.run(realm, function () {
        const held = streams.get(id);
        if (held) {
          self.touchAside(held);
        }
      });
    }, STREAM_TOUCH_MS);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    touchesDue.set(key, timer);
    log.debug("Leaving SsfStreams.touchSoon(). Due in " + STREAM_TOUCH_MS +
              " ms.");
  }

  // The record held NOW for the stream `record` was read as, or `record` itself
  // when the stream has gone. What a caller that crossed an `await` edits: see
  // touch() above.
  /**
   * Returns the record held now for a stream, for a caller that crossed an
   * `await` since it read one.
   *
   * @param record - the stream as it was read
   * @returns the held record, or `record` itself when the stream has gone
   */
  liveRecord(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.liveRecord().");
    if (!record || !record.stream_id) {
      log.debug("Leaving SsfStreams.liveRecord(). No record.");
      return record;
    }
    const held = streams.get(record.stream_id);
    log.debug("Leaving SsfStreams.liveRecord(). " +
              (held ? (held === record ? 'unchanged' : 'replaced') : 'gone'));
    return held || record;
  }

  /**
   * Deletes a stream with its queued SETs and its dead letters.
   *
   * @param id - the `stream_id`
   * @returns true when a stream was deleted
   */
  removeStream(id?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.removeStream(). " + id);
    const key = String(id || '');
    // ITS SETS GO WITH IT, as rows. They were members of the record and died
    // with it; as rows of their own they would otherwise outlive it in every
    // process, counted by nothing and polled by nobody.
    this.clearQueueFor(key);
    // And its dead letters: evidence about a stream that no longer exists.
    this.clearDeadLettersFor(key);
    const gone = streams.delete(key);
    log.debug("Leaving SsfStreams.removeStream(). " + gone);
    return gone;
  }

  // ---------------------------------------------------------------------------
  // UPDATE, in the two shapes SSF 1.0 section 7.1.1 gives it.
  //
  //   'replace'  (PUT)   every member the receiver may set is taken from the
  //                      body, and one it omits goes back to its default.
  //   'merge'    (PATCH) only the members present are changed.
  //
  // The distinction is the one every REST API has and the one every REST API
  // gets wrong in the same direction: a PUT that behaved like a PATCH would let
  // a receiver believe it had cleared `events_requested` when it had not, and
  // the symptom is event types still arriving after they were "removed".
  // ---------------------------------------------------------------------------
  /**
   * Updates a stream's configuration: `replace` (PUT) takes every
   * receiver-settable member from the body and resets the omitted ones; `merge`
   * (PATCH) changes only the members present.
   *
   * A transmitter-supplied member may be sent only with the value it already
   * has.
   *
   * @param id - the `stream_id`
   * @param asked - the Stream Configuration sent
   * @param mode - `replace` or `merge`
   * @param _context - the caller's context, as `createStream()` takes it
   * @returns `{ ok, stream, errors }`
   */
  updateStream(id?, asked?, mode?, _context?) {
    const { log, events, subjects } = this.deps;
    log.debug("Entering SsfStreams.updateStream(). " + id + ' ' + mode);
    const record = this.getStream(id);
    if (!record) {
      log.debug("Leaving SsfStreams.updateStream(). No such stream.");
      return { ok: false, stream: null,
        errors: ['No stream with stream_id "' + String(id) + '".'] };
    }
    const body = (asked && typeof asked === 'object') ? asked : {};
    const replace = mode === 'replace';
    const errors = [];
    const has = (name) => {
      log.debug("Entering has().");
      log.debug("Leaving has().");
      return Object.prototype.hasOwnProperty.call(body, name);
    };
    // CHECKED BEFORE ANYTHING IS CHANGED: a refused update changes nothing.
    const mismatch = this.transmitterSuppliedMismatch(record, body);
    if (mismatch) {
      log.debug("Leaving SsfStreams.updateStream(). A Transmitter-Supplied " +
                'member does not match.');
      return { ok: false, stream: null, errors: [mismatch] };
    }
    // THE RECEIVER-SUPPLIED MEMBERS ARE DELIVERY, EVENTS_REQUESTED AND
    // DESCRIPTION (section 8.1.1), plus this service's own `format`. A PUT that
    // omits one asks for it to be deleted (section 8.1.1.4); `aud` is not
    // among them and neither form changes it.
    //
    // Validated into locals first and written only when everything passed, so
    // a PATCH refused for one member leaves the stream as it was.
    const next: any = {};
    if (replace || has('delivery')) {
      next.delivery = this.normaliseDelivery(body.delivery, errors);
    }
    if (replace || has('events_requested')) {
      const requested = this.normaliseEventList(body.events_requested);
      const supported = events.supportedEventUris();
      next.events_requested = requested;
      next.events_supported = supported.slice();
      next.events_delivered = this.narrowByApplication(null,
          requested.length
        ? requested.filter((uri) => {
            return supported.indexOf(uri) >= 0;
          })
        : supported.slice(), record.createdBy);
    }
    if (replace || has('format')) {
      const format = String(body.format || '');
      if (format && subjects.PERSON_FORMATS.indexOf(format) < 0) {
        errors.push('"format" is "' + format + '", which is not a Subject ' +
            'Identifier format a person can be named in: ' +
            subjects.PERSON_FORMATS.join(', ') + '.');
      } else {
        next.format = format;
      }
    }
    if (replace || has('description')) {
      next.description = String(body.description || '');
    }

    if (errors.length) {
      log.debug("Leaving SsfStreams.updateStream(). " + errors.length +
                ' problem(s).');
      return { ok: false, stream: null, errors: errors };
    }
    Object.keys(next).forEach((name) => {
      record[name] = next[name];
    });
    this.revised(record, ['delivery', 'format', 'description']
      .filter(function (name) {
        return next[name] !== undefined;
      }).concat(next.events_requested ? ['events'] : []));
    this.note(record, 'updated', (replace ? 'Replaced' : 'Merged') +
         ' — now delivering ' + record.events_delivered.length +
         ' event type(s) over ' + this.deliveryName(record.delivery.method) +
             '.');
    this.touch(record);
    log.debug("Leaving SsfStreams.updateStream(). Updated.");
    return { ok: true, stream: record, errors: [] };
  }

  // ---------------------------------------------------------------------------
  // STATUS.
  //
  // Three values, and the middle one is the one worth knowing about: a PAUSED
  // stream keeps QUEUEING and delivers nothing, so the events that happened
  // while it was paused are still there when it is enabled again. A DISABLED
  // one drops them. SSF 1.0 section 7.1.2 says exactly that, and it is the
  // difference between "I was not listening" and "it did not happen" — which is
  // the whole reason a Shared Signals receiver has a pause at all.
  // ---------------------------------------------------------------------------
  /**
   * Sets a stream's status: `enabled`, `paused` (it keeps queueing and delivers
   * nothing) or `disabled` (it drops what is queued).
   *
   * @param id - the `stream_id`
   * @param status - the new status
   * @param reason - why, for the stream's log and the stream-updated event
   * @returns `{ ok, stream, errors }`
   */
  setStatus(id?, status?, reason?) {
    const { log, events } = this.deps;
    log.debug("Entering SsfStreams.setStatus(). " + id + ' -> ' + status);
    const record = this.getStream(id);
    if (!record) {
      log.debug("Leaving SsfStreams.setStatus(). No such stream.");
      return { ok: false, stream: null,
        errors: ['No stream with stream_id "' + String(id) + '".'] };
    }
    if (events.STATUSES.indexOf(status) < 0) {
      log.debug("Leaving SsfStreams.setStatus(). Unknown status.");
      return { ok: false, stream: null,
        errors: ['"' + String(status) + '" is not a stream status. SSF 1.0 ' +
          'section 7.1.2 defines ' + events.STATUSES.join(', ') + '.'] };
    }
    const before = record.status;
    record.status = status;
    record.statusReason = String(reason || '');
    this.revised(record, ['status']);
    const waiting = this.queueOf(record).filter((one) => {
      return !this.isStreamUpdated(one);
    }).length;
    if (status === 'disabled' && waiting) {
      // Deliberate, and the sentence above is why. A disabled stream is not a
      // paused one: what was waiting is dropped, and the count is reported so
      // that a reader can see it happen rather than discovering later that the
      // queue is empty.
      //
      // **EXCEPT THE STREAM-UPDATED EVENT THAT ANNOUNCES IT** (#144). SSF 1.0
      // section 8.1.5 says it MUST be sent "before stopping the stream", and
      // on a POLL stream "sent" is "queued for the receiver to collect" — so
      // dropping it with everything else would announce the change to nobody.
      // poll() hands a stopped stream its stream-updated events and nothing
      // else.
      this.note(record, 'status', 'Disabled — ' + waiting +
           ' queued event(s) were DROPPED. A paused stream would have kept ' +
           'them; that is the whole difference between the two.');
      this.clearQueueFor(record.stream_id, true);
    } else {
      this.note(record, 'status', before + ' -> ' + status +
           (reason ? ' (' + reason + ')' : ''));
    }
    this.touch(record);
    log.debug("Leaving SsfStreams.setStatus(). " + before + ' -> ' + status);
    return { ok: true, stream: record, errors: [] };
  }

  // ---------------------------------------------------------------------------
  // SUBJECTS.
  //
  // A stream's subject list is who it is about. `ssf.defaultSubjects` decides
  // what an empty list MEANS, and the two answers are opposites:
  //
  //   ALL    an EMPTY list is about everybody. Naming a subject NARROWS the
  //          stream to the named subjects (`streamCoversSubject()`), and
  //          removing the last one widens it back to everybody.
  //   NONE   the stream is about nobody until somebody is added.
  //
  // It said until 2026-09-28 that with ALL the list "narrows nothing", which
  // `streamCoversSubject()` never did: a receiver that believed it kept its
  // list empty and was sent every event in the realm.
  //
  // This service publishes the value in its metadata (`default_subjects`),
  // because a receiver that guesses wrong either gets every event in the estate
  // or gets none, and both look like a broken transmitter.
  // ---------------------------------------------------------------------------
  /**
   * Adds a subject to a stream, after validating it.
   *
   * @param id - the `stream_id`
   * @param subject - the subject
   * @param verified - the Add Subject request's `verified` (true unless
   * false)
   * @param options - `criticalMembers`, the transmitter's
   * `critical_subject_members`
   * @returns `{ ok, errors, added, subject }`; `added` is false when it was
   * already there
   */
  addSubject(id?, subject?, verified?, options?) {
    const { log, iso, subjects } = this.deps;
    log.debug("Entering SsfStreams.addSubject(). " + id);
    const record = this.getStream(id);
    if (!record) {
      log.debug("Leaving SsfStreams.addSubject(). No such stream.");
      return { ok: false, errors: ['No stream with stream_id "' +
        String(id) + '".'] };
    }
    const verdict = subjects.validateSubjectId(subject, {
      path: 'subject',
      criticalMembers: (options || {}).criticalMembers || []
    });
    if (!verdict.ok) {
      log.debug("Leaving SsfStreams.addSubject(). Invalid subject.");
      return { ok: false, errors: verdict.errors };
    }
    const max = this.limit('ssf.maxSubjectsPerStream', 100, record);
    const key = subjects.subjectKey(subject);
    const existing = record.subjects.filter((one) => {
      return one.key === key;
    })[0];
    if (existing) {
      existing.verified = verified !== false;
      this.revisedSubject(record, key, existing);
      existing.updatedAt = iso();
      this.touch(record);
      log.debug("Leaving SsfStreams.addSubject(). Already present.");
      return { ok: true, errors: [], added: false, subject: existing };
    }
    if (record.subjects.length >= max) {
      log.debug("Leaving SsfStreams.addSubject(). At the subject limit.");
      return { ok: false, errors: ['This stream already names ' +
        record.subjects.length + ' subject(s) and ssf.maxSubjectsPerStream ' +
        'is ' + max + '.'] };
    }
    const entry = {
      key: key,
      subject: subject,
      // RFC-wise this is the `verified` member of the Add Subject request: the
      // receiver saying it has already checked that the subject is one it cares
      // about. This service records it and refuses nothing on it, which is the
      // posture the rest of the service takes — see ssf/CLAUDE.md.
      verified: verified !== false,
      addedAt: iso(),
      updatedAt: iso()
    };
    this.revisedSubject(record, key, entry);
    record.subjects.push(entry);
    this.note(record, 'subject', 'Added ' + subjects.describeSubject(subject) +
         (entry.verified ? '' : ' (unverified)'));
    this.touch(record);
    log.debug("Leaving SsfStreams.addSubject(). Added.");
    return { ok: true, errors: [], added: true, subject: entry };
  }

  /**
   * Removes a subject from a stream.
   *
   * @param id - the `stream_id`
   * @param subject - the subject
   * @returns `{ ok, errors, removed }`
   */
  removeSubject(id?, subject?) {
    const { log, subjects } = this.deps;
    log.debug("Entering SsfStreams.removeSubject(). " + id);
    const record = this.getStream(id);
    if (!record) {
      log.debug("Leaving SsfStreams.removeSubject(). No such stream.");
      return { ok: false, errors: ['No stream with stream_id "' +
        String(id) + '".'] };
    }
    const verdict = subjects.validateSubjectId(subject, { path: 'subject' });
    if (!verdict.ok) {
      log.debug("Leaving SsfStreams.removeSubject(). Invalid subject.");
      return { ok: false, errors: verdict.errors };
    }
    const key = subjects.subjectKey(subject);
    const before = record.subjects.length;
    this.revisedSubject(record, key, null);
    record.subjects = record.subjects.filter((one) => {
      return one.key !== key;
    });
    const removed = before !== record.subjects.length;
    this.note(record, 'subject', (removed ? 'Removed ' : 'Asked to remove ') +
         subjects.describeSubject(subject) +
         (removed ? '' : ', which was not on this stream. SSF 1.0 says a ' +
          'remove is idempotent, so this is a 204 rather than a 404.'));
    this.touch(record);
    log.debug("Leaving SsfStreams.removeSubject(). " + removed);
    return { ok: true, errors: [], removed: removed };
  }

  // ---------------------------------------------------------------------------
  // A PERSON'S STREAM IS ABOUT THAT PERSON (#336, 2026-09-28).
  //
  // A stream is owned by whoever created it, and a person can: with an access
  // token their client obtained for them by the authorization code grant
  // (the principal is their `sub`), or with their own name and password over
  // Basic. Until this date such a stream was treated like a relying party's:
  // under `default_subjects: ALL`, with no subject named, it was sent every
  // event about everybody in the realm — every sign-in, credential change and
  // risk change of every other person — to anybody whose client may hold
  // `ssf.read` (or `ssf.manage`, which includes read).
  // SSF 1.0 section 10.1 requires access controls so that "only
  // authorized parties can access the shared signals", and a person is an
  // authorized party for their own signals and nobody else's.
  //
  // So a person-owned stream covers a subject only when the subject names the
  // owner, whatever the subject list and `default_subjects` say, and Add
  // Subject refuses to name anybody else (`ssf.ts`, STS-SSF-0131). It is the
  // same shape as GNAP's scope — it can take events away and never add one —
  // but built in rather than registered, because it is about who OWNS the
  // stream, which is this module's own fact. `ssf.personStreamsSelfOnly`
  // (on) turns it off.
  //
  // WHO THE OWNER IS, and why it is recorded rather than re-derived:
  //
  //   OAuth   the token's `sub`. A public client's is the person's own
  //           `urn:uuid:` subject; a pairwise client's is a per-sector hash
  //           that cannot be reversed, so it is matched FORWARDS — the event's
  //           public subject mapped through that client — and an ephemeral
  //           client's is mapped back through `localFor()` at creation, while
  //           the mapping still exists.
  //   Basic   the username, when the directory holds that person. In
  //           development any name authenticates over Basic; a name that is
  //           nobody in the directory is not a person and keeps the old
  //           behaviour, which is what every receiver under test relies on.
  //
  // A stream created before this change carries no `ownerPerson`. One whose
  // `createdBy` is a person's `urn:uuid:` subject is recognised as theirs
  // anyway, so an existing stream is narrowed without being recreated; a
  // pairwise or Basic owner from before is not, and says so nowhere, which is
  // why the console shows the owner.
  // ---------------------------------------------------------------------------
  private ownerPersonOf(ctx?): OwnerPerson | undefined {
    const { log, nameForSubject, subjectForName, loadPairwise } = this.deps;
    log.debug("Entering SsfStreams.ownerPersonOf().");
    const owner = (ctx && ctx.owner) || {};
    if (owner.kind === 'basic') {
      const name = String(owner.name || '');
      if (!name || !subjectForName(name)) {
        log.debug("Leaving SsfStreams.ownerPersonOf(). A Basic name that is " +
                  "nobody in the directory.");
        return undefined;
      }
      log.debug("Leaving SsfStreams.ownerPersonOf(). A Basic person.");
      return { sub: subjectForName(name), client: '', username: name };
    }
    if (owner.kind !== 'person' || !owner.sub) {
      log.debug("Leaving SsfStreams.ownerPersonOf(). Not a person.");
      return undefined;
    }
    const sub = String(owner.sub);
    let username = nameForSubject(sub);
    if (!username) {
      // An ephemeral `sub` names its person only while its mapping lives.
      try {
        const local = loadPairwise().localFor(sub);
        username = local ? nameForSubject(local) : '';
      } catch (e) {
        log.debug("Caught in SsfStreams.ownerPersonOf(): " +
                  ((e && e.message) || e));
        // No pairwise module here: a pairwise owner is matched forwards.
        username = '';
      }
    }
    log.debug("Leaving SsfStreams.ownerPersonOf(). " + (username || sub));
    return { sub: sub, client: String(owner.client || ''),
             username: username || '' };
  }

  // The owner a record carries, or the one a pre-2026-09-28 record's
  // `createdBy` names, or null for a stream no person owns.
  private ownerPersonOfRecord(record?): OwnerPerson | null {
    const { log, nameForSubject } = this.deps;
    log.debug("Entering SsfStreams.ownerPersonOfRecord().");
    if (!record || record.internalSurface) {
      log.debug("Leaving SsfStreams.ownerPersonOfRecord(). None.");
      return null;
    }
    if (record.ownerPerson && record.ownerPerson.sub) {
      log.debug("Leaving SsfStreams.ownerPersonOfRecord(). Recorded.");
      return record.ownerPerson;
    }
    const by = String(record.createdBy || '');
    const username = /^urn:uuid:/i.test(by) ? nameForSubject(by) : '';
    log.debug("Leaving SsfStreams.ownerPersonOfRecord(). " +
              (username ? 'From createdBy.' : 'None.'));
    return username ? { sub: by, client: '', username: username } : null;
  }

  // Whether an `iss_sub` value names the owner: their own `sub`, their
  // person's public subject, or — for a pairwise client — the public subject
  // that client is told as their `sub`.
  private subNamesOwner(owner: OwnerPerson, sub: string): boolean {
    const { log, nameForSubject, loadPairwise, loadApplications } = this.deps;
    log.debug("Entering SsfStreams.subNamesOwner().");
    if (!sub) {
      log.debug("Leaving SsfStreams.subNamesOwner(). No sub.");
      return false;
    }
    if (sub === owner.sub) {
      log.debug("Leaving SsfStreams.subNamesOwner(). Their own sub.");
      return true;
    }
    if (owner.username && nameForSubject(sub) === owner.username) {
      log.debug("Leaving SsfStreams.subNamesOwner(). Their person.");
      return true;
    }
    if (!owner.client) {
      log.debug("Leaving SsfStreams.subNamesOwner(). No client to map by.");
      return false;
    }
    try {
      const reader = loadApplications();
      const cfg = typeof reader.clientConfigOf === 'function'
        ? reader.clientConfigOf(owner.client) : {};
      // Only a PAIRWISE mapping is asked: it is a pure function of the
      // sector and the subject, where an ephemeral one would MINT a mapping
      // for every event it was asked about.
      if (!cfg || cfg.subject_type !== 'pairwise') {
        log.debug("Leaving SsfStreams.subNamesOwner(). Not pairwise.");
        return false;
      }
      const told = loadPairwise().subjectFor(owner.client, sub);
      log.debug("Leaving SsfStreams.subNamesOwner(). Pairwise: " +
                (told === owner.sub));
      return told === owner.sub;
    } catch (e) {
      log.debug("Caught in SsfStreams.subNamesOwner(): " +
                ((e && e.message) || e));
      // A pairwise client with no sector names nobody by this route.
      log.debug("Leaving SsfStreams.subNamesOwner(). The mapping threw.");
      return false;
    }
  }

  /**
   * Says whether a subject names the person who owns a stream: undefined for a
   * stream no person owns (or with `ssf.personStreamsSelfOnly` off), otherwise
   * true or false. An `iss_sub` is matched through the owner's `sub`; an
   * `email`, `phone_number`, `account` or `opaque` one through the account RISC
   * knows it as; `aliases` when any alias does; a complex subject by its
   * `user` member, and one with no `user` names nobody.
   *
   * @param record - the stream
   * @param subject - the subject
   * @returns true, false, or undefined when the stream is no person's
   */
  ownerPersonCovers(record?, subject?): boolean | undefined {
    const { log, config, loadRisc } = this.deps;
    log.debug("Entering SsfStreams.ownerPersonCovers().");
    if (config.value('ssf.personStreamsSelfOnly') === false) {
      log.debug("Leaving SsfStreams.ownerPersonCovers(). Off.");
      return undefined;
    }
    const owner = this.ownerPersonOfRecord(record);
    if (!owner) {
      log.debug("Leaving SsfStreams.ownerPersonCovers(). No person's.");
      return undefined;
    }
    const one = subject && subject.format === 'complex'
      ? subject.user : subject;
    if (!one || typeof one !== 'object') {
      log.debug("Leaving SsfStreams.ownerPersonCovers(). Names no user.");
      return false;
    }
    if (one.format === 'aliases') {
      const any = (Array.isArray(one.identifiers) ? one.identifiers : [])
        .some((alias) => {
          return this.ownerPersonCovers(record, alias) === true;
        });
      log.debug("Leaving SsfStreams.ownerPersonCovers(). Aliases: " + any);
      return any;
    }
    if (one.format === 'iss_sub') {
      const named = this.subNamesOwner(owner, String(one.sub || ''));
      log.debug("Leaving SsfStreams.ownerPersonCovers(). iss_sub: " + named);
      return named;
    }
    if (!owner.username) {
      log.debug("Leaving SsfStreams.ownerPersonCovers(). An owner known " +
                "only by a pairwise sub is named only by iss_sub.");
      return false;
    }
    let account = '';
    try {
      account = loadRisc().accountIdOf(one);
    } catch (e) {
      log.debug("Caught in SsfStreams.ownerPersonCovers(): " +
                ((e && e.message) || e));
      // No RISC register here: nothing but an iss_sub can name the owner.
      account = '';
    }
    log.debug("Leaving SsfStreams.ownerPersonCovers(). By account: " +
              (account === owner.username));
    return account === owner.username;
  }

  /**
   * Registers, or with no function removes, a protocol family's narrowing of
   * the subjects its own applications' streams may carry. A scope can only take
   * events away.
   *
   * @param family - the family's name
   * @param fn - `(record, subject)` answering true, false, or undefined for
   * a stream that is not the family's
   */
  setSubjectScope(family?, fn?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.setSubjectScope().");
    if (typeof fn !== 'function') {
      delete subjectScopes[String(family)];
      log.debug("Leaving SsfStreams.setSubjectScope().");
      return;
    }
    subjectScopes[String(family)] = fn;
    log.debug("Leaving SsfStreams.setSubjectScope().");
  }

  private scopeRefuses(record?, subject?) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfStreams.scopeRefuses().");
    log.debug("Leaving SsfStreams.scopeRefuses().");
    return Object.keys(subjectScopes).some((family) => {
      let answer;
      try {
        answer = subjectScopes[family](record, subject);
      } catch (e) {
        // A scope that throws narrows nothing: delivery is not allowed to fail
        // on another family's bookkeeping. Logged, because it is a defect
        // there.
        log.warn(errorCodes.tag('STS-SSF-0076') + 'ssf: the ' + family +
                 ' subject scope threw and was ignored: ' + e.message);
        return false;
      }
      return answer === false;
    });
  }

  // SSF 1.0 section 8.1.3.1 for two complex subjects: every member both
  // define is identical, and at least one is defined by both
  // (streamCoversSubject() argues the second condition).
  /**
   * Says whether two complex subjects match (SSF 1.0 section 8.1.3.1): every
   * member both define is identical, and at least one is defined by both.
   *
   * @param added - the subject on the stream
   * @param sent - the event's subject
   * @returns true when they match
   */
  complexSubjectsMatch(added?, sent?) {
    const { log, subjects } = this.deps;
    log.debug("Entering SsfStreams.complexSubjectsMatch().");
    if (!subjects.isComplex(added) || !subjects.isComplex(sent)) {
      log.debug("Leaving SsfStreams.complexSubjectsMatch(). Not both " +
                "complex.");
      return false;
    }
    const shared = subjects.complexMembers(added).filter((name) => {
      return sent[name] !== undefined && sent[name] !== null;
    });
    const match = shared.length > 0 && shared.every((name) => {
      return subjects.subjectKey(added[name]) ===
             subjects.subjectKey(sent[name]);
    });
    log.debug("Leaving SsfStreams.complexSubjectsMatch(). " + match);
    return match;
  }

  // ---------------------------------------------------------------------------
  // AN EVENT ABOUT THE STREAM'S OWN APPLICATION GOES TO IT, WHATEVER ITS
  // SUBJECT LIST SAYS (#2234, 2026-11-25).
  //
  // A receiver that adds the people signed in to it (what the client
  // libraries do since #2234, so they are right against `default_subjects:
  // NONE` too) narrowed its stream to them, and stopped hearing #2028's
  // `pep-policies-changed` — whose subject is the APPLICATION — and every
  // other event about itself: its own credential changes, its own tokens'
  // claims. An event that tells an application about itself widens nothing
  // and leaks nobody, so it is covered as an event with no subject is,
  // ahead of the list and `ssf.defaultSubjects`. The libraries also Add
  // Subject `{ "format": "opaque", "id": <the application> }`; that names no
  // person, so `application_sessions.ts` has no opinion and it is accepted,
  // and with it on the list the rule below changes nothing.
  //
  // It is the OWNER's application only: the stream's `createdBy` and the
  // names its registry entry answers to (`ssfAllowedEventsFor()`'s cached
  // answer). The subject must name no person — a complex subject's
  // `application` member with no `user`, or a bare `opaque` naming it — so a
  // person's session on the application is still judged by the person's
  // rules. Never for this service's own receivers or a person's stream.
  // ---------------------------------------------------------------------------
  private namesOwnApplication(record?, subject?): boolean {
    const { log, subjects } = this.deps;
    log.debug("Entering SsfStreams.namesOwnApplication().");
    if (!record || record.internalSurface || !record.createdBy ||
        this.ownerPersonOfRecord(record) || !subject ||
        typeof subject !== 'object') {
      log.debug("Leaving SsfStreams.namesOwnApplication(). Not asked.");
      return false;
    }
    let id = '';
    if (subjects.isComplex(subject)) {
      id = subject.user ? '' : subjects.applicationIdOf(subject);
    } else if (subject.format === 'opaque') {
      id = String(subject.id || '');
    }
    if (!id) {
      log.debug("Leaving SsfStreams.namesOwnApplication(). No application.");
      return false;
    }
    const by = String(record.createdBy);
    if (id === by) {
      log.debug("Leaving SsfStreams.namesOwnApplication(). The owner.");
      return true;
    }
    let owner = null;
    try {
      owner = this.applicationFor(by);
    } catch (e) {
      log.debug("Caught in SsfStreams.namesOwnApplication(): " +
                ((e && e.message) || e));
      // An unreadable registry: only the owner's own name counts.
      owner = null;
    }
    const names = owner
      ? [String(owner.identifier || '')].concat(owner.names || []) : [];
    const own = names.indexOf(id) >= 0;
    log.debug("Leaving SsfStreams.namesOwnApplication(). " + own);
    return own;
  }

  /**
   * Says whether an event about a subject belongs on a stream: always for an
   * event with no subject; otherwise not when a subject scope refuses it, and
   * then by `ssf.defaultSubjects` for an empty list, or by the list, where a
   * complex subject is covered by a stream naming any one of its members.
   *
   * @param record - the stream
   * @param subject - the event's subject
   * @returns true when the stream takes it
   */
  streamCoversSubject(record?, subject?) {
    const { log, config, subjects } = this.deps;
    log.debug("Entering SsfStreams.streamCoversSubject().");
    if (!subject) {
      // An event with no subject — the two SSF events — is about the STREAM and
      // goes to it whatever its subject list says.
      log.debug("Leaving SsfStreams.streamCoversSubject(). No subject; " +
          "always.");
      return true;
    }
    if (this.ownerPersonCovers(record, subject) === false) {
      log.debug("Leaving SsfStreams.streamCoversSubject(). A person's " +
                "stream, and the subject is somebody else.");
      return false;
    }
    if (this.scopeRefuses(record, subject)) {
      log.debug("Leaving SsfStreams.streamCoversSubject(). A family's " +
                "subject scope refuses it.");
      return false;
    }
    if (this.namesOwnApplication(record, subject)) {
      log.debug("Leaving SsfStreams.streamCoversSubject(). About the " +
                "stream's own application; the list narrows nothing here.");
      return true;
    }
    if (record.subjects.length) {
      const key = subjects.subjectKey(subject);
      const covered = record.subjects.some((one) => {
        return one.key === key;
      });
      if (covered) {
        log.debug("Leaving SsfStreams.streamCoversSubject(). Named exactly.");
        return true;
      }
      // -------------------------------------------------------------------
      // A COMPLEX SUBJECT IS COVERED BY A STREAM THAT NAMES ANY ONE OF ITS
      // MEMBERS, AND WITHOUT THIS RULE CAEP WOULD DELIVER NOTHING.
      //
      // A receiver adds the PERSON to a stream — that is the subject it has,
      // and the only one it can name in advance. A CAEP event about that
      // person names a SESSION of theirs, which SSF 1.0 section 3.3 expresses
      // as a complex subject whose `user` member is exactly the identifier the
      // receiver added. Those two are different `subjectKey()`s, so an
      // exact-match test refuses every session event to the receiver that
      // asked for the person — silently, because a transmitter's refusal to
      // send is not a message anybody receives.
      //
      // It is deliberately ONE LEVEL and not recursive: each member of a
      // complex subject is a SIMPLE identifier (SSF 1.0 section 3.3), so
      // there is nothing below it to walk. Every member counts, the
      // additional names section 3.3 allows included.
      // -------------------------------------------------------------------
      if (subjects.isComplex(subject)) {
        const members = subjects.complexMembers(subject).filter((name) => {
          return subject[name] && typeof subject[name] === 'object';
        });
        const viaMember = members.some((name) => {
          const memberKey = subjects.subjectKey(subject[name]);
          return record.subjects.some((one) => {
            return one.key === memberKey;
          });
        });
        // -----------------------------------------------------------------
        // AND A COMPLEX SUBJECT A RECEIVER ADDED IS MATCHED BY SSF 1.0
        // SECTION 8.1.3.1 (#164 phase 4, 2026-09-26). "For Complex
        // Subjects, two subjects match if, for all fields in the Complex
        // Subject (i.e. user, group, device, etc.), at least one of the
        // following statements is true: Subject 1's field is not defined;
        // Subject 2's field is not defined; Subject 1's field is identical
        // to Subject 2's field." So a receiver that added `{ device }` is
        // sent every event whose subject names that device — its compliance,
        // risk and credential changes, and the session events of sessions it
        // authenticated — and one that added `{ user, device }` is sent an
        // event naming only the user (the section's second example).
        //
        // **ONE MEMBER IN COMMON IS REQUIRED AS WELL**, which the letter of
        // the rule does not say: read literally, `{ tenant: A }` "matches"
        // `{ user: X }` because neither defines the other's field, and a
        // receiver that added one device would be sent every session event
        // of every person in the realm. Every example the section gives
        // shares a member, and a subscription to a subject that delivers
        // events about nobody in it is not one.
        // -----------------------------------------------------------------
        const bySection = !viaMember && record.subjects.some((one) => {
          return this.complexSubjectsMatch(one.subject, subject);
        });
        log.debug("Leaving SsfStreams.streamCoversSubject(). By member: " +
                  viaMember + ", by section 8.1.3.1: " + bySection);
        return viaMember || bySection;
      }
      log.debug("Leaving SsfStreams.streamCoversSubject(). false");
      return false;
    }
    const all = String(config.value('ssf.defaultSubjects') || 'ALL')
      .toUpperCase() === 'ALL';
    log.debug("Leaving SsfStreams.streamCoversSubject(). Empty list; " + all);
    return all;
  }

  // ---------------------------------------------------------------------------
  // THE QUEUE.
  //
  // Every SET goes on the stream's queue whatever the delivery method is, and
  // push takes it off again straight away. That is one path rather than two,
  // and it is what makes a stream that FAILS to push recoverable: the event is
  // still there, `counters.failed` says what happened, and the console can show
  // it. A push implementation that signed and posted in one breath would lose
  // the event on the first refused connection with nothing to show for it.
  //
  // **THE QUEUE IS ROWS IN `queued`, ONE PER SET** — see the header on that
  // store for why it stopped being an array on the record. Everything here that
  // changes what is waiting does it with a `set()` of one SET's key or a
  // `delete()` of one, and never by writing the queue back whole.
  // ---------------------------------------------------------------------------

  // The row a SET is kept under. The stream comes first so that a receiver
  // acknowledging a jti can only ever remove a SET from ITS OWN stream: a jti
  // is random and unique, but a key that did not say whose it was would make
  // that a property of the generator rather than of this store.
  private queueKey(streamId?, jti?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.queueKey().");
    log.debug("Leaving SsfStreams.queueKey().");
    return String(streamId) + ' ' + String(jti);
  }

  private queueOrder() {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.queueOrder().");
    queueSequence = (queueSequence + 1) % 1000;
    log.debug("Leaving SsfStreams.queueOrder().");
    return Date.now() * 1000 + queueSequence;
  }

  // What is waiting on a stream, oldest first. A SCAN of the realm's rows
  // rather than an index, because an index would be a second copy of this store
  // that a row applied from another process has to remember to update — and the
  // scan is bounded: `ssf.maxStreams` streams of `ssf.maxQueuedEvents` each.
  /**
   * Returns what is waiting on a stream, oldest first.
   *
   * @param record - the stream
   * @returns the queued entries
   */
  queueOf(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.queueOf().");
    if (!record || !record.stream_id) {
      log.debug("Leaving SsfStreams.queueOf(). No record.");
      return [];
    }
    const out = this.queuedOn(record.stream_id).map(function (pair) {
      return pair.entry;
    });
    out.sort((a, b) => {
      const left = Number(a.order) || 0;
      const right = Number(b.order) || 0;
      if (left !== right) {
        return left - right;
      }
      return String(a.jti).localeCompare(String(b.jti));
    });
    log.debug("Leaving SsfStreams.queueOf(). " + out.length + ' waiting on ' +
              record.stream_id + '.');
    return out;
  }

  // One SET off a stream's queue — acknowledged, refused, or pushed. Answers
  // whether it was there, which is what `counters.acknowledged` counts. The
  // delete is journalled whether or not this process held the row, for
  // `realms.map()`'s reason: a row this process never learnt of may still be in
  // the store, and an acknowledgement that only removed the rows it could see
  // would leave that one to be delivered again.
  /**
   * Removes one SET from a stream's queue.
   *
   * @param record - the stream
   * @param jti - the SET's `jti`
   * @returns true when it was there
   */
  dequeue(record?, jti?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.dequeue(). " + (record && record.stream_id));
    if (!record || !record.stream_id) {
      log.debug("Leaving SsfStreams.dequeue(). No record.");
      return false;
    }
    const gone = queued.delete(this.queueKey(record.stream_id, jti));
    log.debug("Leaving SsfStreams.dequeue(). " + gone);
    return gone;
  }

  // Everything waiting on a stream, dropped: a disable, and a removal. Returns
  // how many went.
  // Whether a queued SET is SSF's stream-updated event — the one a stopped
  // stream still carries. See setStatus() and poll().
  /**
   * Says whether a queued SET is SSF's stream-updated event, the one a stopped
   * stream still carries.
   *
   * @param entry - the queued entry
   * @returns true when it is
   */
  isStreamUpdated(entry?) {
    const { log, events } = this.deps;
    log.debug("Entering SsfStreams.isStreamUpdated().");
    const types = Object.keys(((entry || {}).claims || {}).events || {});
    log.debug("Leaving SsfStreams.isStreamUpdated().");
    return types.indexOf(events.SSF_PREFIX + 'stream-updated') >= 0;
  }

  // Every SET queued on a stream, with its key: through the store's index
  // where the queue is on demand (#820), a walk of what is held otherwise.
  private queuedOn(streamId?): Array<{ key: string; entry: any }> {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.queuedOn(). " + streamId);
    const prefix = this.queueKey(streamId, '');
    const out: Array<{ key: string; entry: any }> = [];
    if (queued.onDemandLive()) {
      queued.lookup(String(streamId)).forEach(function (key) {
        const entry = queued.get(key);
        if (entry && String(key).indexOf(prefix) === 0) {
          out.push({ key: String(key), entry: entry });
        }
      });
    } else {
      queued.forEach(function (entry, key) {
        if (entry && String(key).indexOf(prefix) === 0) {
          out.push({ key: String(key), entry: entry });
        }
      });
    }
    log.debug("Leaving SsfStreams.queuedOn(). " + out.length);
    return out;
  }

  // `keepStreamUpdated`: leave the stream-updated SETs, for a disable.
  private clearQueueFor(streamId?, keepStreamUpdated?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.clearQueueFor(). " + streamId);
    const keys = [];
    this.queuedOn(streamId).forEach((pair) => {
      if (!(keepStreamUpdated && this.isStreamUpdated(pair.entry))) {
        keys.push(pair.key);
      }
    });
    keys.forEach((key) => {
      queued.delete(key);
    });
    log.debug("Leaving SsfStreams.clearQueueFor(). " + keys.length +
              ' dropped.');
    return keys.length;
  }

  /**
   * Queues a SET on a stream, dropping the oldest when the queue is at
   * `ssf.maxQueuedEvents`.
   *
   * @param record - the stream
   * @param entry - the queued entry: `jti`, `token`, `claims` and when it was
   * queued
   * @returns `{ ok, reason }`; a disabled stream refuses it
   */
  enqueue(record?, entry?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.enqueue(). " + record.stream_id);
    if (record.status === 'disabled') {
      log.debug("Leaving SsfStreams.enqueue(). The stream is disabled.");
      return { ok: false, reason: 'the stream is disabled' };
    }
    const max = this.limit('ssf.maxQueuedEvents', 200, record);
    // ON DEMAND (#820) THE CAP IS KEPT WHERE THE QUEUE IS READ, `poll()`:
    // asking the store for the whole queue at every emit would be a read per
    // signal on the request that caused it. Held whole, here as it was.
    const waiting = queued.onDemandLive() ? [] : this.queueOf(record);
    let over = waiting.length - max + 1;
    while (over > 0 && waiting.length) {
      // The OLDEST goes, not the newest. A receiver that has stopped reading is
      // most likely to want what has happened LATELY, and a queue that refused
      // new events would make a transmitter stop recording because a receiver
      // stopped listening.
      const dropped = waiting.shift();
      this.dequeue(record, dropped.jti);
      this.note(record, 'queue', 'The queue was full (ssf.maxQueuedEvents=' +
           max + '), so the oldest event (' + dropped.jti + ') was dropped.');
      over -= 1;
    }
    entry.stream_id = record.stream_id;
    if (!entry.order) {
      entry.order = this.queueOrder();
    }
    queued.set(this.queueKey(record.stream_id, entry.jti), entry);
    record.counters.queued += 1;
    this.touchSoon(record);
    log.debug("Leaving SsfStreams.enqueue(). " + (waiting.length + 1) +
              ' waiting.');
    return { ok: true, reason: '' };
  }

  /**
   * Returns a stream's dead letters.
   *
   * @param record - the stream
   * @returns the letters
   */
  deadLettersOf(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.deadLettersOf().");
    if (!record || !record.stream_id) {
      log.debug("Leaving SsfStreams.deadLettersOf(). No record.");
      return [];
    }
    const prefix = this.queueKey(record.stream_id, '');
    const out = [];
    deadLetters.forEach((letter, key) => {
      if (String(key).indexOf(prefix) === 0 && letter) {
        out.push(letter);
      }
    });
    out.sort((a, b) => {
      const left = Number(a.deadAtMs) || 0;
      const right = Number(b.deadAtMs) || 0;
      if (left !== right) {
        return left - right;
      }
      return String(a.jti).localeCompare(String(b.jti));
    });
    log.debug("Leaving SsfStreams.deadLettersOf(). " + out.length + ' on ' +
              record.stream_id + '.');
    return out;
  }

  // EVERY DEAD LETTER IN THE AMBIENT REALM, in no particular order — what
  // Monitoring → Shared Signals → Dead letters counts (2026-09-14). One scan of
  // the realm's own partition: another realm's letters are not filtered out
  // here, they are in a different Map. The caller sorts and aggregates; this
  // hands back the rows exactly as they are held, token included, so a caller
  // drawing them must drop it (`ssf_dead_letter_report.ts` does).
  /**
   * Returns every dead letter in the ambient realm, token included, each with
   * its `stream_id`; a caller that draws them must drop the token.
   *
   * @returns the letters, in no particular order
   */
  allDeadLetters() {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.allDeadLetters().");
    const out = [];
    deadLetters.forEach((letter, key) => {
      if (letter) {
        out.push(Object.assign({ stream_id: String(key).split(' ')[0] },
                               letter));
      }
    });
    log.debug("Leaving SsfStreams.allDeadLetters(). " + out.length + '.');
    return out;
  }

  // Delete the oldest of one stream's letters until it holds `max`. Answers how
  // many went.
  private trimDeadLetters(streamId?, max?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.trimDeadLetters(). " + streamId);
    const letters = this.deadLettersOf({ stream_id: streamId });
    let dropped = 0;
    while (letters.length > max) {
      const oldest = letters.shift();
      deadLetters.delete(this.queueKey(streamId, oldest.jti));
      dropped += 1;
    }
    deadCounts().set(streamId, letters.length);
    log.debug("Leaving SsfStreams.trimDeadLetters(). " + dropped + ' dropped.');
    return dropped;
  }

  /**
   * Moves a SET that could not be delivered to the stream's dead-letter queue,
   * keeping it within `ssf.deadLetterMaxPerStream`.
   *
   * @param record - the stream
   * @param entry - the queued entry
   * @param why - the failure: `why`, `errorCode` and `status`
   * @returns true when it was added
   */
  addDeadLetter(record?, entry?, why?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.addDeadLetter(). " + (record &&
        record.stream_id));
    if (!record || !record.stream_id || !entry || !entry.jti) {
      log.debug("Leaving SsfStreams.addDeadLetter(). Nothing to add.");
      return false;
    }
    const reason = why || {};
    const now = Date.now();
    const letter = {
      stream_id: record.stream_id,
      jti: entry.jti,
      token: entry.token || '',
      claims: entry.claims || null,
      queuedAt: entry.queuedAt || '',
      deadAt: new Date(now).toISOString(),
      deadAtMs: now,
      reason: String(reason.why || ''),
      errorCode: String(reason.errorCode || ''),
      status: Number(reason.status) || 0,
      signed: !!entry.token
    };
    deadLetters.set(this.queueKey(record.stream_id, entry.jti), letter);
    record.counters.deadLettered = (record.counters.deadLettered || 0) + 1;
    const counts = deadCounts();
    if (counts.has(record.stream_id)) {
      deadCountsCount.hit();
    } else {
      deadCountsCount.miss();
    }
    const held = (counts.get(record.stream_id) || 0) + 1;
    counts.set(record.stream_id, held);
    const max = this.limit('ssf.deadLetterMaxPerStream', 1000, record);
    const seen = tally();
    if (held > max) {
      seen.trimmed += this.trimDeadLetters(record.stream_id, max);
    }
    seen.letters += 1;
    seen.byStream.set(record.stream_id,
                      (seen.byStream.get(record.stream_id) || 0) + 1);
    if (letter.errorCode) {
      seen.byCode.set(letter.errorCode,
                      (seen.byCode.get(letter.errorCode) || 0) + 1);
    }
    // THE RECORD IS NOT WRITTEN HERE. `counters.deadLettered` rides along with
    // the stream's next write; writing the whole record — its log included —
    // for every letter to a dead stream would be the per-event write load dead
    // streams exist to remove. The letter itself is written above.
    log.debug("Leaving SsfStreams.addDeadLetter(). " + held + ' held.');
    return true;
  }

  // Everything waiting on a stream, moved to its dead-letter queue — what a
  // stream being declared dead does. Answers how many moved.
  private moveQueueToDeadLetters(record?, why?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.moveQueueToDeadLetters(). " +
              record.stream_id);
    const waiting = this.queueOf(record);
    waiting.forEach((entry) => {
      this.addDeadLetter(record, entry, why);
      this.dequeue(record, entry.jti);
    });
    log.debug("Leaving SsfStreams.moveQueueToDeadLetters(). " + waiting.length +
              '.');
    return waiting.length;
  }

  /**
   * Removes one dead letter from a stream.
   *
   * @param record - the stream
   * @param jti - the SET's `jti`
   * @returns true when it was there
   */
  removeDeadLetter(record?, jti?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.removeDeadLetter().");
    const gone = deadLetters.delete(this.queueKey(record.stream_id, jti));
    if (gone) {
      const counts = deadCounts();
      counts.set(record.stream_id,
                 Math.max(0, (counts.get(record.stream_id) || 1) - 1));
    }
    log.debug("Leaving SsfStreams.removeDeadLetter(). " + gone);
    return gone;
  }

  /**
   * Drops every dead letter of a stream.
   *
   * @param streamId - the `stream_id`
   * @returns the number dropped
   */
  clearDeadLettersFor(streamId?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.clearDeadLettersFor(). " + streamId);
    const prefix = this.queueKey(streamId, '');
    const keys = [];
    deadLetters.forEach((letter, key) => {
      if (String(key).indexOf(prefix) === 0) {
        keys.push(key);
      }
    });
    keys.forEach((key) => {
      deadLetters.delete(key);
    });
    deadCounts().delete(String(streamId));
    log.debug("Leaving SsfStreams.clearDeadLettersFor(). " + keys.length +
              ' dropped.');
    return keys.length;
  }

  // ---------------------------------------------------------------------------
  // ONE SWEEP OF THE AMBIENT REALM'S DEAD LETTERS: delete what is older than
  // `ssf.deadLetterRetentionS` or belongs to no stream, enforce the per-stream
  // cap exactly, rebuild the counts, and hand back — and reset — what was
  // dead-lettered since the last sweep, for the caller's one summary line.
  // ---------------------------------------------------------------------------
  /**
   * Sweeps the ambient realm's dead letters: deletes those older than
   * `ssf.deadLetterRetentionS` or belonging to no stream, enforces the
   * per-stream cap, rebuilds the counts, and hands back and resets what was
   * dead-lettered since the last sweep.
   *
   * @param nowMs - the current time, for tests
   * @returns the sweep's summary: held, letters, expired, orphaned, trimmed
   * and the counts by error code
   */
  sweepDeadLetters(nowMs?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.sweepDeadLetters().");
    const now = Number(nowMs) || Date.now();
    const keepMs = this.limit('ssf.deadLetterRetentionS', 3600) * 1000;
    const expired = [];
    const orphaned = [];
    const perStream = new Map();
    deadLetters.forEach((letter, key) => {
      const streamId = String(key).split(' ')[0];
      if (!letter || !streams.has(streamId)) {
        orphaned.push(key);
        return;
      }
      if ((Number(letter.deadAtMs) || 0) + keepMs <= now) {
        expired.push(key);
        return;
      }
      perStream.set(streamId, (perStream.get(streamId) || 0) + 1);
    });
    expired.concat(orphaned).forEach((key) => {
      deadLetters.delete(key);
    });
    const seen = tally();
    const counts = deadCounts();
    counts.clear();
    perStream.forEach((held, streamId) => {
      // Each stream's own cap: its owner may override the setting.
      const max = this.limit('ssf.deadLetterMaxPerStream', 1000,
                             streams.get(streamId) || null);
      if (held > max) {
        seen.trimmed += this.trimDeadLetters(streamId, max);
      } else {
        counts.set(streamId, held);
      }
    });
    const out = { expired: expired.length, orphaned: orphaned.length,
      held: Array.from(counts.values()).reduce(function (n: number,
                                                         one: number) {
        return n + one;
      }, 0),
      letters: seen.letters, trimmed: seen.trimmed,
      byStream: Array.from(seen.byStream.entries()),
      byCode: Array.from(seen.byCode.entries()) };
    seen.letters = 0;
    seen.trimmed = 0;
    seen.byStream.clear();
    seen.byCode.clear();
    log.debug("Leaving SsfStreams.sweepDeadLetters(). " + out.expired +
              ' expired, ' + out.letters + ' new.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // DEAD STREAMS (2026-09-14).
  //
  // A push stream whose pushes have ALL failed for `ssf.deadStreamTimeoutS` is
  // dead. The state is four members on the record, so it replicates with it:
  //
  //   failingSinceMs   the first failure after the last success; 0 while pushes
  //                    are succeeding
  //   deadSinceMs      when it was declared dead; 0 while it is alive
  //   nextProbeAtMs    when a sweep may next push one dead letter as a probe
  //   deadReason       the failure that pushed it over, for the page
  //
  // It is NOT an SSF status. `enabled`, `paused` and `disabled` are the
  // receiver's and the operator's words with meanings SSF 1.0 section 7.1.2
  // defines, and a transmitter that rewrote one because a receiver was down
  // would tell the receiver it had been paused by somebody. A dead stream is
  // still `enabled`; it is this transmitter that has stopped dialling it.
  // ---------------------------------------------------------------------------
  /**
   * Returns how long a push stream's pushes may all fail before it is declared
   * dead (`ssf.deadStreamTimeoutS`).
   *
   * @returns the timeout, in milliseconds; 0 for never
   */
  deadTimeoutMs() {
    const { log, config } = this.deps;
    log.debug("Entering SsfStreams.deadTimeoutMs().");
    const raw = Number(config.value('ssf.deadStreamTimeoutS'));
    log.debug("Leaving SsfStreams.deadTimeoutMs().");
    return Number.isFinite(raw) && raw > 0 ? raw * 1000 : 0;
  }

  /**
   * Says whether a stream has been declared dead.
   *
   * @param record - the stream
   * @returns true when it is dead
   */
  isDead(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.isDead().");
    log.debug("Leaving SsfStreams.isDead().");
    return !!(record && Number(record.deadSinceMs) > 0);
  }

  // A push failed. Answers `{ declaredDead, moved }`: whether this failure is
  // the one that declared the stream dead, and how many waiting SETs that moved
  // to the dead-letter queue.
  /**
   * Records a failed push, declaring the stream dead (and moving its queue to
   * the dead letters) when nothing has been delivered for the timeout.
   *
   * @param record - the stream
   * @param why - the failure
   * @param nowMs - the current time, for tests
   * @returns `{ declaredDead, moved }`
   */
  notePushFailure(record?, why?, nowMs?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.notePushFailure(). " + record.stream_id);
    const now = Number(nowMs) || Date.now();
    const timeout = this.deadTimeoutMs();
    if (!(Number(record.failingSinceMs) > 0)) {
      record.failingSinceMs = now;
      record.healthAtMs = now;
      // ONE LINE ON THE STREAM'S OWN LOG PER RUN OF FAILURES, not per failure:
      // the failures themselves are the dead letters, each with its reason.
      this.note(record, 'failing', 'Pushes are failing: ' +
           String((why && why.why) || '?') + ' Undeliverable SETs go to the ' +
           'dead-letter queue' + (timeout ?
                                  ', and if nothing is delivered for ' +
           Math.round(timeout / 1000) + 's the stream is declared dead.' :
               '.'));
    }
    if (this.isDead(record) || !timeout ||
        now - record.failingSinceMs < timeout) {
      this.touchAside(record);
      log.debug("Leaving SsfStreams.notePushFailure(). Not declared dead.");
      return { declaredDead: false, moved: 0 };
    }
    record.deadSinceMs = now;
    record.healthAtMs = now;
    record.nextProbeAtMs = now + timeout;
    record.deadReason = String((why && why.why) || '');
    const moved = this.moveQueueToDeadLetters(record, {
      why: 'the stream was declared dead: ' + record.deadReason,
      errorCode: 'STS-SSF-0093' });
    this.note(record, 'dead', 'Declared DEAD after ' +
         Math.round(timeout / 1000) + 's of failed pushes ' +
         '(ssf.deadStreamTimeoutS). Nothing more is pushed to it; ' + moved +
         ' waiting SET(s) and every later one go to its ' +
         'dead-letter queue, and one is pushed as a probe every ' +
         Math.round(timeout / 1000) + 's. Last failure: ' + record.deadReason);
    log.debug("Leaving SsfStreams.notePushFailure(). Declared dead; " + moved +
              ' moved.');
    return { declaredDead: true, moved: moved };
  }

  // A push succeeded. Answers whether that revived a dead stream.
  /**
   * Records a successful push, which ends a run of failures and revives a dead
   * stream.
   *
   * @param record - the stream
   * @returns true when it revived a dead stream
   */
  notePushSuccess(record?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.notePushSuccess(). " + record.stream_id);
    const wasDead = this.isDead(record);
    const wasFailing = Number(record.failingSinceMs) > 0;
    record.failingSinceMs = 0;
    if (wasDead || wasFailing) {
      record.healthAtMs = Date.now();
    }
    if (!wasDead) {
      if (wasFailing) {
        this.touchAside(record);
      }
      log.debug("Leaving SsfStreams.notePushSuccess(). It was alive.");
      return false;
    }
    record.deadSinceMs = 0;
    record.nextProbeAtMs = 0;
    record.deadReason = '';
    this.note(record, 'revived', 'A push was delivered, so the stream is ' +
         'alive again and is pushed to as before. Its dead-letter queue is ' +
         'kept for inspection until ssf.deadLetterRetentionS passes.');
    log.debug("Leaving SsfStreams.notePushSuccess(). Revived.");
    return true;
  }

  // An operator reviving a stream by hand. It is alive at once; one more
  // failure before a success does not declare it dead again until the timeout
  // has run out afresh.
  /**
   * Revives a dead stream by hand; it is pushed to again at once.
   *
   * @param record - the stream
   * @param reason - why, for the stream's log
   * @returns true when it was dead
   */
  revive(record?, reason?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.revive(). " + record.stream_id);
    if (!this.isDead(record)) {
      log.debug("Leaving SsfStreams.revive(). It is not dead.");
      return false;
    }
    record.deadSinceMs = 0;
    record.nextProbeAtMs = 0;
    record.deadReason = '';
    record.failingSinceMs = 0;
    record.healthAtMs = Date.now();
    this.note(record, 'revived', 'Revived by hand' +
         (reason ? ' (' + reason + ')' : '') + '. It is pushed to as before.');
    log.debug("Leaving SsfStreams.revive().");
    return true;
  }

  // A sweep found no dead letter to probe with. HALF-OPEN: the stream is tried
  // again with its next SET, and failingSinceMs is set so that one failure
  // declares it dead again at once rather than after a fresh timeout.
  /**
   * Puts a dead stream with nothing to probe with into half-open: the next SET
   * is pushed, and one failure declares it dead again at once.
   *
   * @param record - the stream
   * @param nowMs - the current time, for tests
   */
  halfOpen(record?, nowMs?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.halfOpen(). " + record.stream_id);
    const now = Number(nowMs) || Date.now();
    record.deadSinceMs = 0;
    record.nextProbeAtMs = 0;
    record.failingSinceMs = now - this.deadTimeoutMs();
    record.healthAtMs = now;
    this.note(record, 'half-open', 'Its dead letters have all expired, so ' +
         'there is nothing to probe with: the next SET will be pushed, and a ' +
         'failure declares the stream dead again at once.');
    log.debug("Leaving SsfStreams.halfOpen().");
  }

  // ONE MORE OF A TYPE HAS BEEN SAID TO THIS STREAM.
  //
  // Called from `transmit()` beside `caep.noteTransmitted()`, and at the same
  // moment for the same reason that function gives: the count is of what this
  // transmitter SAID, so it moves when the SET exists and goes on the queue,
  // before anybody knows whether it will be delivered. A queued event on a poll
  // stream has been said, and counting at delivery would make a poll stream
  // look like a transmitter that never says anything.
  //
  // It counts EVERY type rather than only CAEP's eight — the record belongs to
  // this module and SSF's own two travel on the same streams — and the CAEP
  // report picks out the ones it is about.
  /**
   * Counts one more SET of a type said to a stream, when it is queued.
   *
   * @param record - the stream
   * @param uri - the event type URI
   */
  countEvent(record?, uri?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.countEvent(). " + uri);
    if (!record || !uri) {
      log.debug("Leaving SsfStreams.countEvent(). Nothing to count.");
      return;
    }
    if (!record.eventCounts) {
      record.eventCounts = {};
    }
    record.eventCounts[uri] = (record.eventCounts[uri] || 0) + 1;
    this.touchSoon(record);
    log.debug("Leaving SsfStreams.countEvent(). " + record.eventCounts[uri] +
        ' of that ' + 'type.');
  }

  // Whether this store is shared by processes that do not see each other's
  // writes at once: a claim store exists (postgres). LAZY, because this file is
  // a library several tests load alone.
  private sharesAcrossNodes() {
    const { log, loadPersistence } = this.deps;
    log.debug("Entering SsfStreams.sharesAcrossNodes().");
    let shared = false;
    try {
      shared = !!loadPersistence().clusterStore();
    } catch (e) {
      log.debug("Caught in SsfStreams.sharesAcrossNodes(): " + ((e &&
          e.message) || e));
      shared = false;
    }
    log.debug("Leaving SsfStreams.sharesAcrossNodes(). " + shared);
    return shared;
  }

  // RFC 8936's poll. `ack` names what the receiver has now stored, so those
  // come off the queue; `setErrs` names what it REFUSED, and those come off too
  // — a receiver that cannot process an event will not process it next time
  // either, and a transmitter that kept redelivering would poll-loop forever.
  // The error is recorded on the stream so the refusal is visible to a person.
  /**
   * Answers an RFC 8936 poll: removes what the receiver acknowledged (`ack`) or
   * refused (`setErrs`, recorded on the stream's log), and returns what is
   * waiting.
   *
   * @param record - the stream
   * @param request - the poll request: `ack`, `setErrs` and `maxEvents`
   * @returns `{ sets, moreAvailable, status }`
   */
  poll(record?, request?) {
    const { log, iso } = this.deps;
    log.debug("Entering SsfStreams.poll(). " + record.stream_id);
    const asked = (request && typeof request === 'object') ? request : {};
    record.counters.pollCalls += 1;
    const acks = Array.isArray(asked.ack) ? asked.ack.map(String) : [];
    const errs = (asked.setErrs && typeof asked.setErrs === 'object')
      ? asked.setErrs : {};
    acks.forEach((jti) => {
      if (this.dequeue(record, jti)) {
        record.counters.acknowledged += 1;
      }
    });
    Object.keys(errs).forEach((jti) => {
      const problem = errs[jti] || {};
      this.dequeue(record, jti);
      record.counters.receiverErrors += 1;
      this.note(record, 'error', 'The receiver REFUSED ' + jti + ': ' +
           String(problem.err || '(no err)') + ' — ' +
           String(problem.description || '(no description)') + '. It is off ' +
           'the queue: a receiver that could not process an event will not ' +
           'process it next time either, and redelivering would poll-loop.');
    });
    // Written once, below, and only when this poll changed something (#820).

    // A PAUSED OR DISABLED STREAM TRANSMITS NOTHING (SSF 1.0 section
    // 8.1.2.1) — except the stream-updated event that told the receiver so,
    // which section 8.1.5 requires to be sent BEFORE the stream stops and
    // which, on a poll stream, is only ever sent by being collected here.
    const stopped = record.status !== 'enabled';
    const cap = this.limit('ssf.pollMaxEvents', 20, record);
    const wanted = Number(asked.maxEvents);
    const take = (Number.isFinite(wanted) && wanted >= 0)
      ? Math.min(wanted, cap) : cap;
    const sets = {};
    const all = this.queueOf(record);
    // THE CAP, ON DEMAND (#820): see enqueue(). The oldest go.
    let changed = acks.length > 0 || Object.keys(errs).length > 0;
    if (queued.onDemandLive()) {
      const max = this.limit('ssf.maxQueuedEvents', 200, record);
      while (all.length > max) {
        const dropped = all.shift();
        this.dequeue(record, dropped.jti);
        this.note(record, 'queue', 'The queue was full (ssf.maxQueuedEvents=' +
             max + '), so the oldest event (' + dropped.jti + ') was ' +
             'dropped.');
        changed = true;
      }
    }
    const waiting = all.filter((one) => {
      return !stopped || this.isStreamUpdated(one);
    });
    const shared = this.sharesAcrossNodes();
    waiting.slice(0, take).forEach((one) => {
      sets[one.jti] = one.token;
      // THE FIRST DELIVERY IS WRITTEN AND A REDELIVERY IS NOT. `deliveredAt` is
      // when the receiver was first handed it, and the row is re-set only then:
      // a write of a SET's row is the one thing that could put back a SET
      // another worker has just deleted on an acknowledgement, so a poll that
      // hands out what it already handed out changes nothing and writes
      // nothing.
      //
      // **AND ON A STORE SHARED BY SEVERAL NODES IT IS NOT WRITTEN AT ALL
      // (2026-09-14, #46).** "Just deleted" is a replication interval between
      // two workers and a CONCURRENT acknowledgement between two nodes: a poll
      // on B handing out a SET for the first time while the receiver's ack of
      // it commits on A writes the row back after the delete, and the SET is
      // queued again for ever — until it is acknowledged a second time. So
      // there the mark stays in this process's memory: `deliveredAt` is what
      // this node saw, and `counters.delivered` may count one SET once per node
      // that first handed it out, which is a number on a page. What is never
      // done is resurrect an acknowledged SET.
      //
      // **NOR, ON DEMAND, ON ONE NODE (2026-10-21, #820)**: a write per SET
      // replicated to every process to record a time on a console page.
      if (!one.counted) {
        one.counted = true;
        one.deliveredAt = iso();
        record.counters.delivered += 1;
        changed = true;
        if (!shared && !queued.onDemandLive()) {
          queued.set(this.queueKey(record.stream_id, one.jti), one);
        }
      }
    });
    const more = waiting.length > take;
    // A POLL THAT CHANGED NOTHING WRITES NOTHING (#820): the record is
    // replicated to every process, and an internal receiver polls often.
    if (changed) {
      this.touchAside(record);
    }
    log.debug("Leaving SsfStreams.poll(). " + Object.keys(sets).length +
              ' set(s), more=' + more);
    return { sets: sets, moreAvailable: more, status: record.status };
  }

  // One line on a stream's own log, which is what the console draws. Capped for
  // the reason the queue is: a stream nobody deletes would otherwise grow
  // without bound in a process that never restarts.
  /**
   * Adds a line to a stream's own log, capped at `ssf.maxStreamLogEntries`.
   *
   * @param record - the stream
   * @param kind - the kind of line
   * @param text - the line
   */
  note(record?, kind?, text?) {
    const { log, iso } = this.deps;
    log.debug("Entering SsfStreams.note(). " + kind);
    record.log.push({ at: iso(), kind: kind, text: String(text) });
    const max = this.limit('ssf.maxStreamLogEntries', 200);
    if (record.log.length > max) {
      record.log.splice(0, record.log.length - max);
    }
    // A line per SET queued is a burst (#820): written with the burst. What
    // became of a push is a fact about the receiver, so it is no operation's
    // (`touchAside()`): an operator's emit pushes inside its unit, and two at
    // once to one stream each wrote this row again after the push, so one
    // was answered 503 for an event that had been delivered (#1590).
    if (kind === 'queued') {
      this.touchSoon(record);
    } else if (PUSH_LINES.indexOf(kind) >= 0) {
      this.touchAside(record);
    } else {
      this.touch(record);
    }
    log.debug("Leaving SsfStreams.note().");
  }

  // The wire form of a stream configuration — what a receiver gets back from
  // the management API. It is NOT the record: `subjects`, the queue, the log,
  // the counters and `pepMember` are this service's own bookkeeping and no
  // member of SSF 1.0's Stream Configuration, so sending them would be
  // inventing members a receiver might come to depend on.
  /**
   * Returns a stream's wire form, as the management API answers it, without
   * this service's own bookkeeping.
   *
   * @param record - the stream
   * @param options - `includeSecrets`, to include the delivery's
   * `authorization_header` (only for the receiver that set it)
   * @returns the Stream Configuration
   */
  streamConfiguration(record?, options?) {
    const { log } = this.deps;
    log.debug("Entering SsfStreams.streamConfiguration(). " + record.stream_id);
    const settings = options || {};
    const delivery: StreamDelivery = { method: record.delivery.method };
    if (record.delivery.method === DELIVERY_PUSH) {
      delivery.endpoint_url = record.delivery.endpoint_url;
      if (record.delivery.authorization_header && settings.includeSecrets) {
        // ONLY back to the receiver that set it, and never on a console page or
        // in the management API's listing: it is a credential belonging to
        // somebody else's endpoint. `includeSecrets` is set by exactly one
        // caller for that reason.
        delivery.authorization_header = record.delivery.authorization_header;
      }
    } else if (settings.pollEndpoint) {
      // RFC 8936's poll endpoint is PER STREAM, and this transmitter serves
      // every stream at one path, so the URL it hands the receiver names the
      // stream in its query (#187). It was the bare path, which the OpenID
      // conformance suite's poll modules then POSTed to exactly as given —
      // and were refused for not saying which stream, by an error message
      // claiming this member said so.
      delivery.endpoint_url = settings.pollEndpoint +
        (settings.pollEndpoint.indexOf('?') >= 0 ? '&' : '?') +
        'stream_id=' + encodeURIComponent(record.stream_id);
    } else {
      delivery.endpoint_url = '';
    }
    const out: Record<string, any> = {
      stream_id: record.stream_id,
      iss: record.iss,
      aud: record.aud,
      events_supported: record.events_supported,
      events_requested: record.events_requested,
      // What this stream would be sent NOW: an owner's ssfAllowedEvents
      // tightened after agreement narrows it here too, so a receiver reading
      // its own configuration is told what delivery will actually do.
      events_delivered: this.effectiveDelivered(record),
      delivery: delivery,
      min_verification_interval: record.min_verification_interval,
      format: record.format,
      description: record.description
    };
    // SSF 1.0 section 8.1.1, Transmitter-Supplied and OPTIONAL: published
    // while there is one to publish. Never on this service's own receivers,
    // which are never timed out.
    const timeout = this.inactivityTimeout(record);
    if (timeout && !this.isInternal(record)) {
      out.inactivity_timeout = timeout;
    }
    log.debug("Leaving SsfStreams.streamConfiguration().");
    return out;
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before.
  /**
   * Returns the real modules and loaders the store depends on, as the
   * composition root passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): SsfStreamsDeps {
    helpers.log.debug("Entering SsfStreams.defaultDeps().");
    helpers.log.debug("Leaving SsfStreams.defaultDeps().");
    return {
      log: helpers.log,
      randomId: helpers.randomId,
      iso: helpers.iso,
      config: config,
      errorCodes: errorCodes,
      realms: realms,
      subjects: subjects,
      events: events,
      loadApplications: function (): ApplicationsReader {
        return require('../common/applications');
      },
      loadPersistence: function (): PersistenceReader {
        return require('../persistence/persistence');
      },
      nameForSubject: helpers.nameForSubject,
      subjectForName: helpers.subjectForName,
      loadPairwise: function (): PairwiseReader {
        return require('../oauth-oidc/pairwise_subjects');
      },
      loadRisc: function (): RiscReader {
        return require('./risc');
      }
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<SsfStreams>(
  'ssf/ssf_streams',
  () => new SsfStreams(SsfStreams.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The Shared Signals streams, their subjects, queues and dead letters.
 *
 * Exports the `SsfStreams` class, the delivery method constants, and facades
 * that forward to the installed instance.
 *
 * @namespace
 */
export = {
  SsfStreams: SsfStreams,
  /**
   * Installs the instance the facades forward to.
   */
  installInstance: (instance: SsfStreams): void => slot.install(instance),
  /**
   * Says where the current instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  setSubjectScope: slot.forward('setSubjectScope'),
  DELIVERY_PUSH: DELIVERY_PUSH,
  DELIVERY_POLL: DELIVERY_POLL,
  DELIVERY_METHODS: DELIVERY_METHODS,
  offeredDeliveryMethods: slot.forward('offeredDeliveryMethods'),
  deliveryName: slot.forward('deliveryName'),
  createStream: slot.forward('createStream'),
  getStream: slot.forward('getStream'),
  listStreams: slot.forward('listStreams'),
  updateStream: slot.forward('updateStream'),
  removeStream: slot.forward('removeStream'),
  setStatus: slot.forward('setStatus'),
  addSubject: slot.forward('addSubject'),
  removeSubject: slot.forward('removeSubject'),
  streamCoversSubject: slot.forward('streamCoversSubject'),
  ownerPersonCovers: slot.forward('ownerPersonCovers'),
  complexSubjectsMatch: slot.forward('complexSubjectsMatch'),
  audiencesFor: slot.forward('audiencesFor'),
  isInternal: slot.forward('isInternal'),
  ownedBy: slot.forward('ownedBy'),
  streamOwnedBy: slot.forward('streamOwnedBy'),
  streamsOwnedBy: slot.forward('streamsOwnedBy'),
  noteActivity: slot.forward('noteActivity'),
  inactivityTimeout: slot.forward('inactivityTimeout'),
  inactivityAction: slot.forward('inactivityAction'),
  isPersonPollStream: slot.forward('isPersonPollStream'),
  ownerSetting: slot.forward('ownerSetting'),
  isStreamUpdated: slot.forward('isStreamUpdated'),
  allowedEventsFor: slot.forward('allowedEventsFor'),
  deliversEvent: slot.forward('deliversEvent'),
  ownerApplication: slot.forward('ownerApplication'),
  effectiveDelivered: slot.forward('effectiveDelivered'),
  enqueue: slot.forward('enqueue'),
  queueOf: slot.forward('queueOf'),
  dequeue: slot.forward('dequeue'),
  deadLettersOf: slot.forward('deadLettersOf'),
  allDeadLetters: slot.forward('allDeadLetters'),
  deadTimeoutMs: slot.forward('deadTimeoutMs'),
  addDeadLetter: slot.forward('addDeadLetter'),
  removeDeadLetter: slot.forward('removeDeadLetter'),
  clearDeadLettersFor: slot.forward('clearDeadLettersFor'),
  sweepDeadLetters: slot.forward('sweepDeadLetters'),
  isDead: slot.forward('isDead'),
  notePushFailure: slot.forward('notePushFailure'),
  notePushSuccess: slot.forward('notePushSuccess'),
  revive: slot.forward('revive'),
  halfOpen: slot.forward('halfOpen'),
  touch: slot.forward('touch'),
  touchAside: slot.forward('touchAside'),
  revised: slot.forward('revised'),
  liveRecord: slot.forward('liveRecord'),
  countEvent: slot.forward('countEvent'),
  poll: slot.forward('poll'),
  note: slot.forward('note'),
  streamConfiguration: slot.forward('streamConfiguration')
};
