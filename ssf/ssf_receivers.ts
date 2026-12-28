// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `SsfReceivers` takes node's `crypto`, the logger, `randomId()`,
// `iso()`, `common/crypto.js`, `cluster/cluster_secrets.ts`, `config`, `mode`,
// `realms`, `audit`, `ssf_subjects.js`, `ssf_events.js`, `ssf_streams.ts`,
// `ssf_http.ts` and the error-code registry through its constructor. The inbox
// store and the SURFACES table stay module-level declarations (a store becomes
// per realm where it is DECLARED), and the module still exports its old names
// as FACADES forwarding to the instance the composition root builds (#50, R2),
// for `admin-ui/admin.ts`, `portal/portal.ts` and `ssf/ssf.ts`, which require
// it by those names. A process that loads this module without the root builds
// a default instance when the module loads.
// ---------------------------------------------------------------------------

//
// File: ssf_receivers.ts
//
// ===========================================================================
// THIS SERVICE'S OWN SURFACES, AS SHARED SIGNALS RECEIVERS (2026-09-10; the
// reports application the third since #1042).
//
// The admin console, the user portal and the reports application are
// **registered receivers** of this
// service's own transmitter: each has a stream of its own, seeded per trust
// realm, asking for every CAEP and every RISC event type; each hosts a receive
// endpoint that a Security Event Token is POSTed to; and each draws what has
// arrived on a page of its own — `/admin/signals` and `/portal/signals`.
//
// **THIS IS THE SECOND TIME A SURFACE OF THIS SERVICE BECAME A CLIENT OF A
// PROTOCOL THIS SERVICE SPEAKS, AND THE ARGUMENT IS THE FIRST ONE'S.**
// `common/oidc_rp.ts` made both of them OpenID Connect relying parties on
// 2026-09-06, and its complaint was that this service's own two applications
// were the only applications in the process that did not use the protocol this
// service exists to demonstrate — a real relying party has no access to the
// provider's session store and these two read it. The same sentence is true a
// second time: a page drawing a security event by reaching into `caep.ts`'s
// register is not a receiver, it is this service reading its own notes. A
// receiver is something a stream was agreed with, that gets a signed document
// it has to verify, addressed to an audience it has to recognise.
//
// ---------------------------------------------------------------------------
// DELIVERY IS RFC 8936 POLL, OVER THE LOOPBACK INTERFACE, SINCE #771
// (2026-10-20) — AND IN-PROCESS DELIVERY WAS WRITTEN FIRST AND TAKEN OUT.
//
// Handing the SET to the inbox by function call would have skipped the
// request, the authorization header and the signature — which is to say it
// would have skipped everything a receiver does, leaving only the part that
// looks run. That is `oidc_rp.js`'s own argument about redeeming an
// authorization code in process, made again rather than cited, because this is
// a different protocol and the skipped steps are different steps.
//
// **IT WAS RFC 8935 PUSH UNTIL #771**: the stream's `delivery.endpoint_url`
// was this service's own receive path and `ssf_http.ts` POSTed every SET to
// it, one request each. Every password write sends CAEP credential-change to
// both surfaces, so under a load of twenty writes a second that was forty
// loopback requests a second through the front process, each answered on the
// one request worker the batch lane is confined to — which then missed the
// read barrier often enough to be the sign-in's five-second p95 on 8081.
// rcbj's decision on #771: keep them genuine receivers and change the
// delivery method, so each surface COLLECTS from this service's own
// `/ssf/poll` — `ssf.pollMaxEvents` SETs to a request — with the credential
// below, from the `ssf.internal-poll` scheduler job, every
// `ssf.internalPollMs`. Every SET is still verified, and its `typ`, issuer
// and audience checked, by the code a push went through (`take()`), and
// acknowledged (or refused, in `setErrs`) on the next request.
//
// **WHAT IT COSTS IS LATENCY**: a SET waits on its stream for up to one poll
// interval before a surface sees it, so a signal that ends a console or a
// portal session ends it up to `ssf.internalPollMs` later than a push did.
// The receive endpoints stay, and answer a push only for a stream an operator
// has set back to push.
//
// `ssf_http.ts`'s `pollOwn()` dials this process's own loopback origin and
// nothing else, with `pushSet()`'s pin. **IT IS NOT A PUSH, SO
// `ssf.pushDelivery` DOES NOT GOVERN IT**: that setting stops this service
// POSTing an event to an address a receiver chose, and here the receiver is
// this service and the address is its own.
//
// ---------------------------------------------------------------------------
// THE STREAMS ARE IN EVERY REALM, AND FOR A REASON OF THEIR OWN.
//
// This section once argued that the streams were in every realm while the
// console's CLIENT entry was in the default realm only. That disagreement is
// gone: `applications.js` seeds `sts-admin-console` in every realm since
// 2026-09-11 (its row says why), and a realm has administrators of its own
// since 2026-09-14 (#32, `admin-ui/admin_scope.ts`). The streams' reason never
// depended on either. Events happen in the realm they happen in, streams are
// per realm (`ssf_streams.ts` argues why at length), and the console draws ONE
// REALM AT A TIME — so a console with no stream in `acme` would show an empty
// page in `acme` while `acme`'s sessions were being revoked.
//
// The rule underneath it: **a client entry is about signing somebody IN and a
// stream is about what HAPPENED**, and those two questions are answered
// separately even where, as now, the answers agree.
//
// ---------------------------------------------------------------------------
// THE INBOX IS A MAP KEYED BY `jti` AND NOT AN ARRAY, WHICH IS THE ONE PLACE
// THIS FILE DIFFERS FROM `ssf_streams.ts`'s `received` LIST ON PURPOSE.
//
// That list is `realms.arr({ merge: 'own' })` — each process keeps its own and
// they are never merged — and for the debugger's receiver that is right, since
// it is one list somebody watches on one page. These two are read by the ADMIN
// CONSOLE and the USER PORTAL, which under `workers.requestCount` are answered
// by whichever worker the pool chose while the pushes fan across all of them.
// An array merged `own` would show a reader whatever fraction of their signals
// happened to land on the worker drawing the page; an array merged `replace`
// would lose an append whenever two workers received at once.
//
// One row per SET, keyed `<surface>|<jti>`, written once — and once more by
// the one job that answers a signal nobody could decide on (`answerOwed()`) —
// is neither: the change log carries each row to every process and there is no
// concurrent write to a row to lose. `persistence/CLAUDE.md`'s coordination is
// doing the work, which is the rule that file states — a store is shared by
// coordination, and anything that is not a row in a store is not.
//
// ---------------------------------------------------------------------------
// IT IS A LIBRARY (rule 3). It registers no route: the two receive endpoints
// and the two pages are registered by the two SURFACES, because a receiver
// hosts its own endpoint and a page belongs to the application it is a page
// of. It requires `helpers`, `config`, `realms`, `audit`, `mode`,
// `common/crypto.js`, `cluster/cluster_secrets.ts`, the error-code registry,
// `ssf_subjects`, `ssf_events`, `ssf_streams` and `ssf_http` — every one of
// them a library that registers nothing and none of which requires this file —
// so it can be required from `admin-ui/admin.ts` (18) and `portal/portal.ts`
// (just after `authn`, 8) without moving a route or closing a cycle, which is
// the test rule 3e sets.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
// For `deriveSharedCredential()` — see `receiverToken()` — and, since #453,
// the constant-time compare in `sameSecret()`. A LIBRARY
// (rule 3): it registers no route, so requiring it here moves nothing and it
// cannot join a cycle.
import stsCrypto = require('../common/crypto');
// The secrets every node shares (2026-09-14, #46). A LIBRARY; see
// internalSecret().
import clusterSecrets = require('../cluster/cluster_secrets');
import config = require('../common/config');
// For `inventsClaimValues()` in `namesPerson()`. A leaf requiring only config.
import mode = require('../common/mode');
import realms = require('../common/realms');
import audit = require('../common/audit');
import subjects = require('./ssf_subjects');
import events = require('./ssf_events');
import streams = require('./ssf_streams');
import transport = require('./ssf_http');
// What nobody could decide on yet. A LIBRARY over the claims and the realms.
import owedSignals = require('./owed_signals');
import writeScope = require('../persistence/write_scope');
// The error-code registry, a LEAF. accept() is handed the request and not the
// response — the surfaces send their own — so a refusal is marked on
// `req.res`, the response express attaches to every request, which is the
// object the call-log funnel reads the code from. It is never serialised.
import errorCodes = require('../common/error_codes');
// A session as the model says it means (#1579).
import DomainClasses = require('../common/domain_classes');
import HttpStatus = require('../common/http_status');
import perfHooks = require('perf_hooks');
import loopSlices = require('../common/loop_slices');

// ---------------------------------------------------------------------------
// THE SURFACES. This table is the whole register — there is no second list
// of them anywhere — and each row says what the surface IS rather than what it
// draws, because the drawing belongs to the surface.
//
// `sees` is the one member with a security consequence and it is the reason
// these are two rows rather than one with a loop over it:
//
//   * `all`  — every signal delivered in the realm being read. The console.
//   * `own`  — only the signals whose SUBJECT is the signed-in person. The
//              portal, where OWASP A01 is the rule the whole directory is
//              written under: no route there takes an identity from the
//              request, and a page that showed one person another person's
//              account lockout would be the same failure by a different door.
// ---------------------------------------------------------------------------
/**
 * This service's own two Shared Signals receivers, the admin console and the
 * user portal: each row's id, label, audience, receive and inbox paths, and
 * `sees` (`all` for the console, `own` for the portal).
 */
const SURFACES = [
  { id: 'admin-console',
    label: 'Admin console',
    // The seeded client entry's identifier, and the stream's `aud`. It is a
    // name this service really knows the surface by rather than one invented
    // here: the audience of a stream is the identity of its receiver
    // (`ssf_streams.ts`, assignAudience()), and this is the surface's.
    audience: 'sts-admin-console',
    // Its relying-party sessions' `rpSurface` (`common/oidc_rp.ts`): what a
    // received signal may end (#62, `actOn()`).
    rpSurface: 'admin',
    receivePath: '/admin/signals/receive',
    inboxPath: '/admin/signals',
    sees: 'all',
    what: 'This service\'s own administration console, at /admin. It takes ' +
          'every CAEP and RISC event delivered in the realm being read.' },
  { id: 'user-portal',
    label: 'User portal',
    audience: 'sts-user-portal',
    rpSurface: 'portal',
    receivePath: '/portal/signals/receive',
    inboxPath: '/portal/signals',
    sees: 'own',
    what: 'This service\'s own user portal, at /portal. It takes every CAEP ' +
          'and RISC event in the realm, and each person is shown only the ' +
          'ones whose subject is them.' },
  // THE REPORTS APPLICATION (#1042, rcbj: "I want /report to be a third
  // receiver"). A static application like the other two since #956, signing
  // in as `sts-report`, so its stream's audience is that client. It `sees`
  // `own`, the portal's fail-closed rule: a report USER is shown only the
  // signals about themselves, and the report API widens it to the whole
  // realm for a report ADMINISTRATOR (`report/report_api.ts`), as the
  // console sees every signal for an administrator.
  { id: 'report',
    label: 'Reports',
    audience: 'sts-report',
    rpSurface: 'report',
    receivePath: '/report/signals/receive',
    // NO PAGE SINCE #1090 (rcbj: the tab served no purpose): what arrived
    // is answered by the API alone, so that is where the sentences send a
    // reader.
    inboxPath: '/report-api/signals',
    sees: 'own',
    what: 'This service\'s own reports application, at /report. It takes ' +
          'every CAEP and RISC event in the realm; a report administrator ' +
          'is shown all of them and anybody else only the ones about them.' }
];

const SURFACE_BY_ID = {};
SURFACES.forEach(function (one) {
  SURFACE_BY_ID[one.id] = one;
});

// ---------------------------------------------------------------------------
// THE INBOXES. `<surface id>|<jti>` -> entry, one partition per trust realm.
// See the header for why it is a map rather than a list.
//
// **AN ENTRY KEEPS THE SET'S DIGEST, ITS HEADER AND ITS CLAIMS — NEVER THE
// SET (#614).** It kept the whole signed token, 1–4 kB per row and up to
// `ssf.maxReceivedEvents` rows per surface per realm, replicated into every
// process, and the only reader was a `withToken` option nobody passed. What
// a page draws is the header and the claims, read when the SET arrived and
// kept, and the verdict on its signature, decided then; the token itself is
// named by `tokenDigest`, which is enough to match a row against the SET a
// transmitter logged. A row from before #614 still carries `token` until the
// inbox cap pushes it out; nothing reads it.
// ---------------------------------------------------------------------------
//
// **ON DEMAND, FILED BY SURFACE (2026-10-21, #820, rcbj's decision).** Every
// SET an internal receiver took was a row applied in every process — about
// 14,000 a minute on 8081 under a password load — and the cap deleted one
// for each. A process now holds what it recorded or read; a surface's rows
// are read through the index (`keysFor()`), trimmed to the cap every
// INBOX_TRIM_EVERY records rather than at each, and gone after
// INBOX_KEEP_MS whatever the cap.
import SsfProperties = require('./properties');
const INBOX_KEEP_MS = SsfProperties.INBOX_KEEP_MS;
const INBOX_TRIM_EVERY = SsfProperties.INBOX_TRIM_EVERY;
const inbox = realms.map({
  persist: 'ssf_receivers.inbox',
  onDemand: { maxEntries: 20000 },
  indexBy: function (entry) {
    return entry && entry.surface ? [String(entry.surface)] : [];
  },
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (entry) {
    const at = Date.parse(String((entry && entry.at) || ''));
    return isFinite(at) ? at + INBOX_KEEP_MS : null;
  }
});
// ---------------------------------------------------------------------------
// THE ANNOUNCEMENTS EACH SURFACE TOOK IN (#1086), for its open tabs to
// collect. An announcement arrives as an ordinary SET in the inbox above;
// this is the short list a tab reads every `ssf.announcementPollMs`, so that
// a poll from every open tab never reads a surface's whole inbox. Keyed
// `<surface>|<jti>`, written once, PERSISTED so that the worker a tab's poll
// lands on holds what the leader's internal poll took in, and so rare (an
// administrator's act) that replicating it costs nothing. A row past
// `ssf.announcementKeepS` is never answered (`announcementsFor()`) and is
// deleted by the read that finds it — the read-side expiry check, not a
// sweep, so no timer is owed.
// ---------------------------------------------------------------------------
const announcements = realms.map({ persist: 'ssf_receivers.announcements' });

// What a row says of an event nobody could decide on yet.
const NOT_YET = 'not decided yet';
// The one reaction a surface is asked about under the built-in policy.
const SURFACE_REACTION = 'signal-end-sessions';

// Records since this process last trimmed each realm's surface (#820).
const recordedSinceTrim = new Map<string, number>();

// The internal poll's last failure per `<realm>|<surface>`, so that a poll
// failing every second is logged when it starts failing and when it stops,
// and not between (#771). This process's own; never persisted.
const pollOutcomes = new Map<string, string>();
// The same for an event taken and not acted on (STS-SSF-0111): what stopped
// the last one, and when. Every event's own row and audit row say it failed.
const actFailures = new Map<string, { why: string; at: number }>();

// ---------------------------------------------------------------------------
// WHERE ONE RUN OF THE INTERNAL POLL SPENT ITS THREAD (#2614, second part,
// 2026-12-19). Over thirteen cluster runs the block report (STS-STORE-0192)
// named this job's body in 215 of 222 blocks of a request worker's loop:
// runs in flight for 50–520 s, each ten-second window blocked ~10 s. Which
// step was the cost — the walk that finds what is waiting, or a SET taken
// (read and verified, acted on, recorded, audited) — was not in any log.
// So each run adds up what its steps took, and a run whose steps took
// POLL_REPORT_MS or more says so at info, with the step that cost most and
// the longest single SET. What it awaited of others (the loopback poll, the
// change-log catch-up, the commit before an acknowledgement) is counted
// apart as waiting. Figures, never a SET or who it named; each run's own.
//
// It was the acting: twenty SETs a request, taken in ONE turn, each asking
// the token register five questions synchronously. SETs are taken a turn
// apart now and `actOn()` reads asynchronously and gives the loop back
// while it works, so these are times ELAPSED; what a turn held is the block
// report's to say.
// ---------------------------------------------------------------------------
interface PollFigures {
  started: number;
  scanMs: number;
  surfaces: number;
  waitingMax: number;
  requests: number;
  waitMs: number;
  sets: number;
  takeMs: number;
  verifyMs: number;
  actMs: number;
  recordMs: number;
  auditMs: number;
  longestSetMs: number;
  longestSetWhere: string;
}
const POLL_REPORT_MS = SsfProperties.POLL_REPORT_MS;
// The last finished run's, for `lastPollFigures()` (a test reads it).
let lastFigures: PollFigures | null = null;

// ---------------------------------------------------------------------------
// THE BEARER TOKEN ON A SEEDED STREAM, AND WHY IT IS DERIVED RATHER THAN
// RANDOM (2026-09-11).
//
// It used to be `randomId(32)`, and that was correct in the only arrangement
// this service had when it was written: one process, which both transmits and
// receives, so the token minted at startup is the token checked on arrival.
//
// **A DISPATCHED SERVICE IS SEVERAL PROCESSES AND `seedStreams()` RUNS IN EVERY
// ONE OF THEM.** The front process and each request worker load the whole
// protocol stack, so each seeded its own pair of streams with its own random
// token — and these streams are minted state, which development mode does not
// persist and therefore does not coordinate, so nothing reconciled them. The
// transmitter ran in whichever process the event happened in and the loopback
// push landed on whichever worker the front process routed it to, so the two
// almost never matched: **every push this service made to itself was refused
// with "the wrong authorization header"**, retried, and refused again.
//
// It cost nothing visible and a great deal of everything else. Measured on
// 2026-09-11 during the SCIM bulk load: 132,546 refused pushes in half an hour
// across eight realms, on a service whose own inbox pages were simply empty —
// no assertion anywhere fails when a receiver hears nothing, because "nothing
// happened" and "everything was refused" look identical from a page.
//
// So the token is DERIVED: one secret per run, in the environment so that a
// forked worker inherits it, and an HMAC over the realm and the surface so that
// every process arrives at the same answer without being told, and so that the
// console's token is still not the portal's. `crypto.js` carries the
// derivation, because that is where this service does cryptography.
//
// **THE SECRET WAS PER RUN AND NEVER WRITTEN DOWN**, which kept the sentence
// above `randomId(32)` true: a credential this service mints for itself that
// nothing but this service's own transmitter has ever been given. The second
// half still holds; the first changed with #46, below — on a store several
// nodes share, the secret is kept there, sealed, so every node agrees on it.
// ---------------------------------------------------------------------------

// A received entry, a status and a drawn row are open records: members are
// added to each after it is built, as the JavaScript did.
interface Loose {
  [member: string]: any;
}

interface SsfReceiversDeps {
  // The job that revokes what could not be read, found at the moment of use.
  leftovers: () => { revocationLeft(notice: any): void };
  log: typeof helpers.log;
  randomId: typeof helpers.randomId;
  iso: typeof helpers.iso;
  stsCrypto: typeof stsCrypto;
  clusterSecrets: typeof clusterSecrets;
  config: typeof config;
  mode: typeof mode;
  realms: typeof realms;
  audit: typeof audit;
  subjects: typeof subjects;
  events: typeof events;
  streams: typeof streams;
  transport: typeof transport;
  errorCodes: typeof errorCodes;
}

/**
 * The admin console and the user portal as registered receivers of this
 * service's own transmitter: a seeded stream each per trust realm, a receive
 * endpoint's checks, and the inbox each page draws.
 */
class SsfReceivers {
  /**
   * Builds the receivers from their dependencies.
   *
   * @param deps - the modules they read, from `SsfReceivers.defaultDeps()` or
   * the composition root
   */
  constructor(private readonly deps: SsfReceiversDeps) {
    deps.log.debug("Entering SsfReceivers.constructor().");
    deps.log.debug("Leaving SsfReceivers.constructor().");
  }

  /**
   * Returns the `SURFACES` row for an id.
   *
   * @param id - `admin-console` or `user-portal`
   * @returns the row, or null
   */
  surfaceOf(id?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.surfaceOf(). " + id);
    const row = SURFACE_BY_ID[String(id || '')] || null;
    log.debug("Leaving SsfReceivers.surfaceOf(). " + (row ? row.label :
                                                      '(none)'));
    return row;
  }

  /**
   * Says whether the internal receivers are on: `ssf.enabled` and
   * `ssf.internalReceivers` both.
   *
   * @returns true when they are on
   */
  enabled() {
    const { log, config } = this.deps;
    log.debug("Entering SsfReceivers.enabled().");
    const on = !!config.value('ssf.enabled') &&
               !!config.value('ssf.internalReceivers');
    log.debug("Leaving SsfReceivers.enabled(). " + on);
    return on;
  }

  private inboxLimit() {
    const { log, config } = this.deps;
    log.debug("Entering SsfReceivers.inboxLimit().");
    const value = Number(config.value('ssf.maxReceivedEvents'));
    const out = (Number.isFinite(value) && value > 0) ? value : 200;
    log.debug("Leaving SsfReceivers.inboxLimit(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE STREAM FOR ONE SURFACE IN THE REALM THAT IS AMBIENT.
  //
  // Found by walking this realm's streams rather than by holding an id, and
  // that is the same rule `oidc_rp.js` reads its client entry under: there are
  // four doors onto a stream — the management API, `/admin/ssf`,
  // `/admin-api/ssf` and the seeding below — and a remembered id would be the
  // copy that is wrong exactly when somebody has just deleted one.
  // ---------------------------------------------------------------------------
  // THE DERIVED ID FIRST, THE MARKER SECOND, AND THE ORDER IS THE POINT
  // (2026-09-12). `internalSurface` is set on the record after `createStream()`
  // returns and is not an SSF member, so it is the half of this lookup that can
  // go missing across a persisted round-trip — and a lookup that missed would
  // seed again, which with a derived id means OVERWRITING the stream that is
  // already there. That would quietly undo a pause, and "an existing stream is
  // left exactly as it is" is this function's whole job. The id is computed
  // from the realm and the surface, so it cannot be lost.
  /**
   * Finds a surface's stream in the ambient realm, by its derived id first and
   * its `internalSurface` marker second.
   *
   * @param surfaceId - the surface's id
   * @returns the stream record, or null
   */
  streamFor(surfaceId?) {
    const { log, streams } = this.deps;
    log.debug("Entering SsfReceivers.streamFor(). " + surfaceId);
    const id = String(surfaceId || '');
    const surface = SURFACES.filter((one) => { return one.id === id; })[0];
    const all = streams.listStreams();
    const byId = surface
      ? all.filter((record) => {
          return record.stream_id === this.internalStreamId(surface);
        })[0]
      : null;
    const found = byId || all.filter((record) => {
      return record.internalSurface === id;
    })[0] || null;
    log.debug("Leaving SsfReceivers.streamFor(). " + (found ? found.stream_id :
                                                      '(none)'));
    return found;
  }

  // Where the push is sent: this process's own address, the ambient realm's
  // prefix, and the surface's receive path. The realm prefix is what keeps a
  // realm's signals inside it — a push to the unprefixed path would be received
  // in the DEFAULT realm's inbox and read there by somebody who was never shown
  // that realm.
  /**
   * Returns where a surface's pushes are sent: this process's own origin, the
   * ambient realm's prefix and the surface's receive path.
   *
   * @param surface - the `SURFACES` row
   * @returns the URL
   */
  endpointFor(surface?) {
    const { log, realms, transport } = this.deps;
    log.debug("Entering SsfReceivers.endpointFor(). " + surface.id);
    const out = transport.loopbackOrigin() + realms.currentPrefix() +
                surface.receivePath;
    log.debug("Leaving SsfReceivers.endpointFor(). " + out);
    return out;
  }

  // **THE CLUSTER'S SINCE 2026-09-14 (#46).** Per run, a push from another
  // container's transmitter to this node's receiver carried a token derived
  // from a secret this node did not hold. `cluster/cluster_secrets.ts` owns it
  // now and keeps the environment channel described above: the front process
  // puts the shared value in `SECRET_VAR` before it forks.
  private internalSecret() {
    const { log, clusterSecrets } = this.deps;
    log.debug("Entering SsfReceivers.internalSecret().");
    const held = clusterSecrets.text('ssf-receiver');
    log.debug("Leaving SsfReceivers.internalSecret().");
    return held;
  }

  private receiverToken(surface?, secret?) {
    const { log, realms, stsCrypto } = this.deps;
    log.debug("Entering SsfReceivers.receiverToken().");
    log.debug("Leaving SsfReceivers.receiverToken().");
    return 'Bearer ' + stsCrypto.deriveSharedCredential(
      secret || this.internalSecret(), 'ssf-internal-receiver',
      realms.currentId(), surface.id);
  }

  // Every token a poll may present (#2220): one under each value of the
  // secret a verifier accepts, the current one first.
  private receiverTokens(surface?) {
    const { log, clusterSecrets } = this.deps;
    log.debug("Entering SsfReceivers.receiverTokens().");
    const secrets = typeof clusterSecrets.texts === 'function'
      ? clusterSecrets.texts('ssf-receiver') : [this.internalSecret()];
    log.debug("Leaving SsfReceivers.receiverTokens().");
    return secrets.map((secret) => this.receiverToken(surface, secret));
  }

  // ---------------------------------------------------------------------------
  // THE STREAM'S ID, DERIVED — AND THE SECOND HALF OF THE FIX THE TOKEN GOT ON
  // 2026-09-11 (2026-09-12).
  //
  // That day made the TOKEN the same in every process, because each process
  // seeded its own and every loopback push was refused. What it left alone was
  // the stream's IDENTITY: `createStream()` minted `'ssf-' + randomId(12)`, so
  // each process still created a stream OF ITS OWN. In development mode that is
  // invisible — minted state is per process and nothing reconciles it — but
  // with a persisted, coordinated store the duplicates are shared and they
  // SURVIVE, so they accumulate: the front process and each request worker seed
  // a pair per start, and every start adds more.
  //
  // **AND EVERY EVENT IS PUSHED TO ALL OF THEM.** `emitProtocolEvent()` fans
  // out to every stream that asks for the type, so the cost of one session
  // event grows with how many times this service has ever started. Measured on
  // a four-hour test stack: FOURTEEN streams in the default realm where two are
  // intended — seven pairs, at seven timestamps — and a bulk load logging `went
  // to 12 of 12 stream(s)` for 16,421 events, which is close to two hundred
  // thousand loopback pushes. The front process pinned at a full core and the
  // worker sockets answered EAGAIN 19,737 times.
  //
  // So the id is derived, and the two rules it has to satisfy are different
  // from the token's:
  //
  //   * **IT MUST NOT USE `internalSecret()`.** That secret was per RUN when
  //     this was written, and still is on a store that cannot share (#46 keeps
  //     it in a store that can) — it is generated at startup and put in the
  //     environment so a forked worker inherits it — which is exactly right for
  //     a credential and exactly wrong here: an id derived from it agrees
  //     across the processes of ONE run and changes on the next start, which is
  //     the accumulation this exists to stop, moved one level along.
  //   * **IT IS NOT A SECRET AND MUST NOT LOOK LIKE ONE.** A stream id is
  //     published on /admin/ssf and in every stream configuration. So it is the
  //     realm and the surface, written out, rather than a hash of them: a
  //     reader who sees `ssf-internal-default-admin-console` knows what it is,
  //     and a hash would only have hidden which of fourteen streams was which.
  //
  // Both components are already constrained to the charset: a realm id is
  // `common/realms.js`'s `/^[a-z0-9][a-z0-9-]{0,30}$/` and the two surface ids
  // are written out in SURFACES above.
  // ---------------------------------------------------------------------------
  private internalStreamId(surface?) {
    const { log, realms } = this.deps;
    log.debug("Entering SsfReceivers.internalStreamId().");
    log.debug("Leaving SsfReceivers.internalStreamId().");
    return 'ssf-internal-' + realms.currentId() + '-' + surface.id;
  }

  // ---------------------------------------------------------------------------
  // SEED THE TWO STREAMS INTO THE REALM THAT IS AMBIENT.
  //
  // Called once for the default realm and again from `realms.onCreate()` for
  // every realm made afterwards — the arrangement `applications.js`'s internal
  // client entries have, and for its reason.
  //
  // **AN EXISTING STREAM IS LEFT EXACTLY AS IT IS**, which is `seedInternal`'s
  // rule word for word: somebody who paused one of these, or narrowed the event
  // types on it, or deleted it, meant it. Deleting one takes that surface's
  // signals away until a restart, and the inbox page says so rather than
  // silently seeding another.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // THE ONES THAT ACCUMULATED BEFORE THE ID WAS DERIVED (2026-09-12).
  //
  // The fix above stops new duplicates: the id is the same in every process,
  // and `createStream()` writes with `store.set(stream_id, …)`, so a second
  // seeder overwrites rather than adds. It does nothing about the ones already
  // in a persisted store, and those are the expensive ones — a test stack four
  // hours old held fourteen where two belong, and every event was pushed to all
  // of them.
  //
  // **IT IDENTIFIES THEM BY WHERE THEY DELIVER, NOT BY THE MARKER.**
  // `streamFor()` reads `internalSurface`, which is set on the record AFTER
  // `createStream()` returns and is not an SSF member — and a marker is exactly
  // what may not have survived the round-trip that produced the duplicates in
  // the first place. The delivery endpoint is a core member of every stream
  // configuration, it is this realm's own loopback receive path, and it is
  // therefore the thing that cannot have been lost.
  //
  // **IT REFUSES TO TOUCH ANYTHING WITH THE DERIVED ID**, which is what keeps
  // this from eating the stream it is about to seed — and it says out loud what
  // it removed, because a stream disappearing is otherwise indistinguishable
  // from a receiver that was never registered.
  //
  // It runs in every process, which is harmless: deleting an id twice is a
  // no-op, and the alternative is a sweep that only happens in whichever
  // process somebody decided was special.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // AND ANOTHER REALM'S RECEIVER STREAM, WHICH IS A DIFFERENT DEFECT WITH THE
  // SAME COST (2026-09-14).
  //
  // `realms.js`'s `partitionId()` sent a replicated row for a realm this
  // process had not heard of yet into the DEFAULT partition, and a stream row
  // is minted milliseconds after the realm it belongs to. A dispatch run's
  // default realm held forty such streams — `ssf-internal-<other
  // realm>-admin-console` and its portal twin, one pair per realm a job created
  // — so every default-realm event was pushed forty-two times, and the forty
  // pushed into another realm's receiver were refused and queued for ever. The
  // partition is fixed; this removes what a store already holds.
  //
  // **BY ID, NOT BY ENDPOINT.** The endpoint names the other realm's prefix, so
  // it differs from this realm's by design, and the loopback origin may differ
  // between starts. A stream id beginning `ssf-internal-` is only ever set by
  // `seedStreams()` — `createStream()` takes it from the context and never from
  // a request body — so an id of that shape for this surface that is not this
  // realm's own is a leaked copy and nothing else.
  // ---------------------------------------------------------------------------
  private isOtherRealmsReceiver(record?, surface?, keep?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.isOtherRealmsReceiver().");
    const id = String((record && record.stream_id) || '');
    const out = id !== keep && id.indexOf('ssf-internal-') === 0 &&
                id.length > ('ssf-internal--' + surface.id).length &&
                id.slice(-(surface.id.length + 1)) === '-' + surface.id;
    log.debug("Leaving SsfReceivers.isOtherRealmsReceiver(). " + out);
    return out;
  }

  private sweepDuplicates(surface?) {
    const { log, audit, realms, streams } = this.deps;
    log.debug("Entering SsfReceivers.sweepDuplicates(). " + surface.id);
    const keep = this.internalStreamId(surface);
    const endpoint = this.endpointFor(surface);
    const stale = streams.listStreams().filter((record) => {
      return record.stream_id !== keep &&
             ((record.delivery &&
               record.delivery.method === streams.DELIVERY_PUSH &&
               String(record.delivery.endpoint_url || '') === endpoint) ||
              this.isOtherRealmsReceiver(record, surface, keep));
    });
    stale.forEach((record) => {
      streams.removeStream(record.stream_id);
      log.warn('ssf: removed ' + record.stream_id + ' (created ' +
               record.createdAt + ') from the "' + realms.currentId() +
               '" realm: it is a copy of this service\'s own ' + surface.label +
               ' receiver that does not belong here — a duplicate seeded ' +
               'before the stream id was derived, or another realm\'s ' +
               'receiver a replicated row put in this realm before it knew ' +
               'that realm. Every event was pushed to every copy. The ' +
               'surviving stream is ' +
               keep + '.');
    });
    if (stale.length) {
      audit.audit({ action: 'ssf.stream.swept', category: 'signals',
        protocol: 'SSF', channel: 'internal', outcome: 'success',
        target: surface.id,
        summary: 'Removed ' + stale.length + ' duplicate ' + surface.label +
          ' receiver stream(s) in the "' + realms.currentId() + '" realm',
        detail: { kept: keep,
                  removed:
                    stale.map((one) => { return one.stream_id; }) } });
    }
    log.debug("Leaving SsfReceivers.sweepDuplicates(). " + stale.length +
              ' removed.');
    return stale.length;
  }

  /**
   * Registers the two surfaces as receivers in the ambient realm, creating a
   * push stream for each that has none, asking for every CAEP, RISC and SSF
   * event type. An existing stream is left as it is.
   *
   * @returns the number of streams created; 0 when the receivers are off
   */
  seedStreams() {
    const { log, audit, config, events, realms, streams } = this.deps;
    log.debug("Entering SsfReceivers.seedStreams(). realm=" +
              realms.currentId());
    if (!this.enabled()) {
      log.info('ssf: the admin console, the user portal and the reports ' +
               'application were NOT registered as receivers in the "' +
               realms.currentId() +
                   '" realm; ' +
               (config.value('ssf.enabled') ? 'ssf.internalReceivers'
                                            : 'ssf.enabled') + ' is off.');
      log.debug("Leaving SsfReceivers.seedStreams(). Off.");
      return 0;
    }
    // WHAT THEY ASK FOR. Every CAEP type and every RISC type, which is what
    // this feature is for — and SSF's own two beside them, which is not scope
    // that crept in. `verification` is the ONLY end-to-end test a stream has: a
    // 200 from the management API says the configuration was accepted and says
    // nothing whatever about whether an event can reach the receiver, so a
    // receiver that could not be verified could not be shown to work at all.
    // `stream-updated` is the other, and its absence is the one a reader cannot
    // notice: a stream quietly paused at the transmitter looks exactly like a
    // service where nothing has happened lately.
    //
    // It is the REQUEST and not the answer. `createStream()` intersects it with
    // what this transmitter supports, so `caep.enabled` off means a stream that
    // asks for CAEP and is delivered none of it — which is the specification's
    // own arrangement and is visible on both `/admin/ssf` and the inbox page.
    // AND THIS SERVICE'S OWN `announcement` (#1086): the administrator's
    // broadcast to the people using these three applications rides the
    // stream that already reaches each of them, rather than a fourth.
    const wanted = events.SSF_EVENTS.map((row) => {
      return row.uri;
    }).concat(events.CAEP_EVENT_URIS).concat(events.RISC_EVENT_URIS)
      .concat([events.ANNOUNCEMENT]);

    let made = 0;
    SURFACES.forEach((surface) => {
      // Before anything is looked for: a store carried over from before the
      // id was derived may hold several of these. See sweepDuplicates().
      this.sweepDuplicates(surface);
      const existing = this.streamFor(surface.id);
      if (existing) {
        this.moveToPoll(surface, existing);
        this.askForAnnouncements(surface, existing);
        log.debug('seedStreams(): ' + surface.id + ' already has a stream in ' +
                  'this realm and it was left alone.');
        return;
      }
      const created = streams.createStream({
        // What waits for a person is the portal's to say (#3322).
        events_requested: wanted.concat(surface.id === 'user-portal'
          ? [events.ATTENTION] : []),
        description: surface.label + ' (this service\'s own ' +
                     surface.inboxPath + ')',
        // POLL SINCE #771 — see the header. RFC 8936 has no member a
        // receiver sets here: the poll endpoint is the transmitter's, and the
        // credential is the one `receiverToken()` derives, which the surface
        // PRESENTS at `/ssf/poll` where a push used to carry it to the
        // surface. Derived rather than random since 2026-09-11, so that the
        // several processes of a dispatched service agree on it without
        // anybody telling them.
        delivery: {
          method: streams.DELIVERY_POLL
        }
      }, { issuer: this.issuerForSeeding(), principal: 'internal',
           // ON THE CONTEXT AND NOT IN THE BODY ABOVE — see createStream(). The
           // body is what a remote receiver sends at POST /ssf/stream, so an id
           // read from there would let one name another's stream. The same
           // goes for the other two (#144): `aud` is Transmitter-Supplied and
           // a remote receiver is given the identifier it authenticated as,
           // and `internalSurface` is what makes this stream nobody's to
           // manage over /ssf/stream — `createdBy` alone would not, since a
           // Basic caller in development can call itself "internal".
           streamId: this.internalStreamId(surface),
           audience: surface.audience,
           internalSurface: surface.id });
      if (!created.ok) {
        audit.failure('STS-SSF-0072', {
          action: 'service.failure', protocol: 'SSF', channel: 'internal',
          target: surface.id, outcome: 'error',
          summary: 'The ' + surface.label + ' could not be registered as a ' +
            'Shared Signals receiver in the "' + realms.currentId() + '" realm',
          detail: { why: created.errors.join(' ') } });
        log.warn('ssf: the ' + surface.label + ' was not registered as a ' +
                 'receiver in the "' + realms.currentId() + '" realm: ' +
                 created.errors.join(' ') + ' Nothing else is affected; that ' +
                 'surface answers exactly as it did, with an empty ' +
                 surface.inboxPath + '.');
        return;
      }
      // `internalSurface` is NOT AN SSF MEMBER: `streamConfiguration()` sends a
      // receiver the members SSF 1.0 defines and no others, so it is invisible
      // on the wire. It is set by `createStream()` from the context (#144) —
      // before then it was set here, after the stream already existed, and a
      // stream that exists unmarked for one line is one a remote caller could
      // have been matched against.
      streams.note(created.stream, 'created',
        'This is one of this service\'s own two receivers. It was seeded at ' +
        'startup and is an ORDINARY stream: pause it, narrow it or delete it ' +
        'and it stays that way until a restart.');
      made++;
    });
    log.debug("Leaving SsfReceivers.seedStreams(). " + made + ' created.');
    return made;
  }

  // ---------------------------------------------------------------------------
  // A STREAM SEEDED AS PUSH BEFORE #771, MOVED TO POLL.
  //
  // "An existing stream is left exactly as it is" is about what somebody
  // MEANT — a pause, narrowed event types — and a store from before #771
  // holds these two as push streams to this service's own receive path
  // because that is how they were seeded, not because anybody chose it. So
  // that one member moves, once, and nothing else: the status, the event
  // types, the queue and the counters stay, and what was queued is collected
  // by the first poll. A push stream delivering anywhere ELSE was set so by
  // an operator, and is left alone.
  // ---------------------------------------------------------------------------
  private moveToPoll(surface?, record?) {
    const { log, audit, realms, streams } = this.deps;
    log.debug("Entering SsfReceivers.moveToPoll(). " + surface.id);
    const delivery = record.delivery || {};
    if (delivery.method !== streams.DELIVERY_PUSH ||
        String(delivery.endpoint_url || '') !== this.endpointFor(surface)) {
      log.debug("Leaving SsfReceivers.moveToPoll(). Not a seeded push " +
                "stream.");
      return false;
    }
    record.delivery = { method: streams.DELIVERY_POLL };
    streams.revised(record, ['delivery']);
    // A PAUSE FOR HEALTH WAS ABOUT PUSHES, and a poll stream is never pushed
    // to (#771's follow-up): on 8081 the console's stream had been paused
    // over 404s from a receive path #446 removed, with 356,000 SETs queued,
    // and a paused stream hands a poller nothing but its stream-updated
    // events. So its dead-stream state is cleared as the move is made, and a
    // pause the HEALTH CHECK made is lifted; a pause an operator made stays.
    if (record.pausedForHealth || streams.isDead(record)) {
      const forHealth = !!record.pausedForHealth;
      record.deadSinceMs = 0;
      record.nextProbeAtMs = 0;
      record.deadReason = '';
      record.failingSinceMs = 0;
      record.healthAtMs = Date.now();
      record.pausedForHealth = false;
      if (forHealth && record.status === 'paused') {
        record.status = 'enabled';
        record.statusReason = 'enabled when it moved to poll delivery: its ' +
          'pause was for pushes that were failing';
        streams.revised(record, ['status']);
      }
    }
    streams.note(record, 'delivery', 'Moved from RFC 8935 push to RFC 8936 ' +
      'poll (#771): this service\'s own ' + surface.label + ' now collects ' +
      'its events from /ssf/poll, many to a request, rather than being ' +
      'POSTed each one.');
    audit.audit({ action: 'ssf.stream.delivery', category: 'signals',
      protocol: 'SSF', channel: 'internal', outcome: 'success',
      target: record.stream_id,
      summary: 'The ' + surface.label + '\'s receiver stream in the "' +
        realms.currentId() + '" realm moved from push to poll delivery' });
    log.debug("Leaving SsfReceivers.moveToPoll(). Moved.");
    return true;
  }

  // ---------------------------------------------------------------------------
  // A STREAM SEEDED BEFORE #1086, ASKED FOR ANNOUNCEMENTS.
  //
  // `moveToPoll()`'s reasoning, for one more member: a stream seeded before
  // the `announcement` type existed asks for every CAEP and RISC type because
  // that is how it was seeded, not because anybody narrowed it, so the type
  // is added to what it requests and is delivered, once, and nothing else
  // moves. A stream an operator disabled is left alone; a pause holds the
  // announcement like any other SET.
  //
  // **SEEDING ALONE DID NOT DO IT ON A PERSISTED STORE (#1091).** Seeding
  // runs as the module loads, in every process, before the store's copy of
  // the streams is read, so the stored record — without the type — arrived
  // afterwards and was the one kept; on 8081 every broadcast then answered
  // "does not take the announcement event". `moveToPoll()` met the same
  // trap, which is why `pollAll()` makes that move again. So this is asked
  // there too, on the leader with the store open, and by the sender itself
  // just before it selects (`ssf.broadcastAnnouncement()`). The requested
  // and the delivered lists are each checked: one could hold the type and
  // the other not.
  // ---------------------------------------------------------------------------
  /**
   * Makes a surface's stream ask for, and be agreed, this service's
   * announcement event, unless an operator disabled it.
   *
   * @param surface - the `SURFACES` row
   * @param record - the surface's stream
   * @param kind - another event type of this service's own to ask for instead
   * @returns true when the record was changed
   */
  askForAnnouncements(surface?, record?, kind?) {
    const { log, events, streams } = this.deps;
    log.debug("Entering SsfReceivers.askForAnnouncements(). " + surface.id);
    const uri = kind || events.ANNOUNCEMENT;
    const requested = Array.isArray(record.events_requested)
      ? record.events_requested : [];
    const delivered = Array.isArray(record.events_delivered)
      ? record.events_delivered : [];
    if (record.status === 'disabled' || (requested.indexOf(uri) >= 0 &&
                                         delivered.indexOf(uri) >= 0)) {
      log.debug("Leaving SsfReceivers.askForAnnouncements(). Nothing to do.");
      return false;
    }
    if (requested.indexOf(uri) < 0) {
      record.events_requested = requested.concat([uri]);
    }
    if (delivered.indexOf(uri) < 0) {
      record.events_delivered = delivered.concat([uri]);
    }
    streams.revised(record, ['events']);
    streams.note(record, 'events', kind
      ? 'Now asks for this service\'s own ' + kind + ' event.'
      : 'Now asks for this service\'s own ' +
      'announcement event (#1086), so that an administrator\'s broadcast ' +
      'reaches the ' + surface.label + '.');
    log.debug("Leaving SsfReceivers.askForAnnouncements(). Added.");
    return true;
  }

  // The issuer a seeded stream carries. There is no request to read a Host
  // header from at startup, which is the same wall `applications.js`'s
  // `internalBaseUrl()` and `helpers.js` meet. It is a starting value and not a
  // fact: a deployment behind a proxy that pins `ssf.issuer` or
  // `global.publicBaseUrl` gets that instead, here as everywhere else.
  //
  // **IT WAS `baseUrlOf(null) + realms.currentPrefix()` UNTIL 2026-09-12, AND
  // BOTH HALVES WERE WRONG.** `baseUrlOf()` already carries the prefix, so a
  // seeded stream in `acme` named `…/realm/acme/realm/acme`; and with no
  // request it answers `http://localhost:<port>` even on an HTTPS listener. It
  // is now the function `ssf.ts`'s `issuerFor(null)` is, so the two cannot
  // disagree — which they did about the prefix, too, because a configured
  // `ssf.issuer` was used verbatim here and in every realm. Both call
  // `transport.transmitterIssuer()`.
  private issuerForSeeding() {
    const { log, transport } = this.deps;
    log.debug("Entering SsfReceivers.issuerForSeeding().");
    const out = transport.transmitterIssuer(null);
    log.debug("Leaving SsfReceivers.issuerForSeeding(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // TAKING DELIVERY. The whole of what a receive endpoint does, so that the two
  // surfaces' routes are three lines each and cannot come to disagree about
  // what a receiver checks.
  //
  // It returns `{ status, body, entry }` and sends nothing: the surfaces answer
  // with their own `res`, because a refusal drawn by the console and one drawn
  // by the portal are still that application's to send.
  //
  // **THE SHAPE OF A REFUSAL IS RFC 8935 SECTION 2.4's**, `{ err, description
  // }` with a 400 — the same document `/ssf/receive` answered with until #593
  // deleted it, and the one this service's own transmitter reads back in
  // `pushSet()`. A receiver of
  // ours that invented a different error shape would be a receiver this
  // service's transmitter could not report properly on.
  // ---------------------------------------------------------------------------
  /**
   * Takes delivery of a pushed SET at a surface's receive endpoint: checks the
   * stream's authorization header, then records the SET in the inbox and checks
   * that it reads as a SET, its `typ`, issuer and audience, and its signature
   * (required in product mode or with `ssf.receiveRequireSignature`). Only a
   * SET that passed every check is acted on, and only as policy allows.
   *
   * It sends nothing. A refusal carries RFC 8935 section 2.4's `{ err,
   * description }`, with 400 for a bad SET.
   *
   * @param surfaceId - the surface's id
   * @param req - the incoming request
   * @returns a promise of `{ status, body, entry }`: 202 with the entry on
   * success
   */
  async accept(surfaceId?, req?): Promise<Loose> {
    const { log, audit, config, errorCodes, realms,
      transport } = this.deps;
    log.debug("Entering SsfReceivers.accept(). " + surfaceId);
    const surface = this.surfaceOf(surfaceId);
    if (!surface) {
      // Only this file's own two routes call this, so a bad id is a programming
      // error rather than a caller's — reported rather than thrown, because the
      // route it came from is answering an HTTP request.
      log.error(errorCodes.tag('STS-SSF-0064') +
                'ssf: accept() was called for "' + String(surfaceId) + '", ' +
                'which is not one of this service\'s receivers.');
      log.debug("Leaving SsfReceivers.accept(). No such surface.");
      errorCodes.mark(req && req.res, 'STS-SSF-0064');
      log.debug("Leaving SsfReceivers.accept().");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, entry: null,
        body: { err: 'invalid_request',
          description: 'There is no internal receiver called "' +
                       String(surfaceId) + '".' } };
    }
    if (!this.enabled()) {
      log.debug("Leaving SsfReceivers.accept(). Off.");
      errorCodes.mark(req && req.res, 'STS-SSF-0065');
      log.debug("Leaving SsfReceivers.accept().");
      return { status: HttpStatus.NOT_IMPLEMENTED, entry: null,
        body: { err: 'invalid_request',
          description: 'This service is not running its own receivers (' +
            (config.value('ssf.enabled') ? 'ssf.internalReceivers'
                                         : 'ssf.enabled') + '). The ' +
            surface.label +
                ' has no stream and this endpoint accepts nothing.' }
      };
    }
    const record = this.streamFor(surface.id);
    if (!record) {
      log.debug("Leaving SsfReceivers.accept(). No stream.");
      errorCodes.mark(req && req.res, 'STS-SSF-0066');
      log.debug("Leaving SsfReceivers.accept().");
      return { status: HttpStatus.NOT_FOUND, entry: null,
        body: { err: 'invalid_request',
          description: 'The ' + surface.label + ' has no stream in the "' +
            realms.currentId() + '" realm, so nothing is agreed to be ' +
            'delivered here. It is seeded at startup and is an ordinary ' +
            'stream — if it was deleted, it stays deleted until a restart.' } };
    }
    // A POLL STREAM IS NOT PUSHED TO (#771): nothing is agreed to arrive here,
    // and the stream carries no authorization_header for a push to present.
    if ((record.delivery || {}).method !== this.deps.streams.DELIVERY_PUSH) {
      log.debug("Leaving SsfReceivers.accept(). A poll stream.");
      errorCodes.mark(req && req.res, 'STS-SSF-0146');
      return { status: HttpStatus.BAD_REQUEST, entry: null,
        body: { err: 'invalid_request',
          description: 'The ' + surface.label + '\'s stream in the "' +
            realms.currentId() + '" realm is delivered by RFC 8936 poll: ' +
            'this receiver collects its events from /ssf/poll, and nothing ' +
            'is agreed to be pushed here.' } };
    }
    // -------------------------------------------------------------------------
    // THE CREDENTIAL. The stream's own `delivery.authorization_header`,
    // compared in constant time.
    //
    // **THIS IS THE CHECK THAT LETS THE CONSOLE'S ENDPOINT SIT OUTSIDE THE
    // CONSOLE'S GATE.** A push carries no console session by construction — it
    // is a server-to-server POST and must not present a browser's credentials —
    // so the gate could only ever refuse it. What arrives instead is the bearer
    // token this service minted for this stream, and which nothing but this
    // service's own transmitter has ever been given.
    //
    // `constantTimeEquals` compares at the longer length and folds the
    // length in afterwards, so a mismatch does not skip the compare.
    // -------------------------------------------------------------------------
    const presented = String((req.headers || {}).authorization || '');
    const expected = String((record.delivery || {}).authorization_header || '');
    if (!expected || !this.sameSecret(presented, expected)) {
      log.warn('ssf: a push at ' + surface.receivePath + ' in the "' +
               realms.currentId() + '" realm presented ' +
               (presented ? 'the wrong authorization header'
                          : 'no authorization header') + ' and was refused.');
      audit.audit({ action: 'ssf.event.receive', category: 'signals',
        protocol: 'SSF', channel: 'http', outcome: 'failure',
        errorCode: 'STS-SSF-0067',
        target: record.stream_id,
        summary: 'A push at the ' + surface.label + '\'s receive endpoint ' +
                 'was refused: the authorization header did not match the ' +
                     'stream',
        detail: { surface: surface.id, presented: presented ? 'yes' : 'no' } });
      log.debug("Leaving SsfReceivers.accept(). Refused on the credential.");
      errorCodes.mark(req.res, 'STS-SSF-0067');
      log.debug("Leaving SsfReceivers.accept().");
      return { status: HttpStatus.UNAUTHORIZED, entry: null,
        body: { err: 'access_denied',
          // WHICH OF THE TWO IT WAS, and it is deliberately said out loud.
          // "No header" and "the wrong header" send somebody to two different
          // places — one is a transmitter that was never told, the other is a
          // stream that has been recreated since — and a mock that answered
          // both with one sentence would send half its readers the wrong way.
          // It is not an oracle worth protecting: the value is a 32-character
          // random identifier minted per start, and a caller already knows
          // whether it sent one.
          description: presented
            ? 'This receiver checks the authorization_header on its own ' +
              'stream, and the one this request carried is not it. That ' +
              'value is minted per stream and per start, so a transmitter ' +
              'holding one from before a restart — or from a stream that ' +
              'has since been recreated — presents exactly this.'
            : 'This receiver checks the authorization_header on its own ' +
              'stream and this request carried none. It is minted per ' +
              'stream and per start, and only this service\'s own ' +
              'transmitter is ever given it.' } };
    }

    const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8')
      : (typeof req.body === 'string' ? req.body
        : String((req.body && req.body.token) || ''));
    const token = raw.trim();
    if (!token) {
      log.debug("Leaving SsfReceivers.accept(). Empty body.");
      errorCodes.mark(req.res, 'STS-SSF-0068');
      log.debug("Leaving SsfReceivers.accept().");
      return { status: HttpStatus.BAD_REQUEST, entry: null,
        body: { err: 'invalid_request',
          description: 'The body is empty. RFC 8935 section 2.1 puts the ' +
            'Security Event Token in the body as application/secevent+jwt, ' +
            'with no form encoding and no JSON wrapper around it.' } };
    }
    const contentType = String((req.headers || {})['content-type'] || '')
      .split(';')[0].trim().toLowerCase();
    log.debug("Leaving SsfReceivers.accept(). Taken.");
    return this.take(surface, record, token, {
      res: req.res, contentType: contentType, via: 'push',
      // RECORDED AND NOT REFUSED, which was `/ssf/receive`'s decision (#593
      // deleted it) and is made here on its own terms: a transmitter that
      // sends a SET as `application/jwt` is very slightly wrong, the event
      // did arrive, and a receiver that refused it would be testing the
      // transmitter's pedantry. What it must not do is go unsaid, so it is a
      // column on the page.
      correctMediaType: contentType === transport.SET_MEDIA_TYPE });
  }

  // ---------------------------------------------------------------------------
  // WHAT A RECEIVER DOES WITH A SET, HOWEVER IT ARRIVED (#771). A push reaches
  // it from `accept()` once the stream's credential matched; a poll from
  // `acceptPolled()`, the credential having been this receiver's to present.
  // Everything from here is the same code for both, which is what keeps the
  // two delivery methods from coming to disagree about what is checked.
  // ---------------------------------------------------------------------------
  //
  // ONE TURN PER STEP, NOT ONE FOR THE WHOLE (#2614): acting on it awaits.
  // The SET is verified and its own claims decide everything that follows, so
  // nothing that changes meanwhile changes what it is; `actOn()` says what
  // may change about whom it names. A SET left queued (`leaveQueued`) rejects
  // before a row is written, so it is not in the inbox until it is taken.
  private async take(surface?, record?, token?, how?): Promise<Loose> {
    const { log, audit, errorCodes, events, iso, randomId } = this.deps;
    log.debug("Entering SsfReceivers.take(). " + surface.id);
    const res = how.res;
    const contentType = how.contentType;
    // The internal poll's figures (#2614), for a SET it collected.
    const figures: PollFigures | null = how.figures || null;
    let stepFrom = perfHooks.performance.now();
    // Hot path: four calls per SET a poll takes. No Entering/Leaving pair,
    // which would put eight debug lines on every SET for a clock read.
    const step = function (): number {
      const now = perfHooks.performance.now();
      const spent = now - stepFrom;
      stepFrom = now;
      return spent;
    };
    const read = events.readSet(token);
    const verdict = events.verifySet(token, read.header);
    if (figures) {
      figures.verifyMs += step();
    }
    const claims = read.claims || {};
    const entry: Loose = {
      surface: surface.id,
      jti: String(claims.jti || ('no-jti-' + randomId(8))),
      at: iso(),
      // Its digest and never the SET (#614): see `inbox`.
      tokenDigest: stsCrypto.credentialDigest(token),
      contentType: contentType,
      correctMediaType: !!how.correctMediaType,
      // `push` or `poll` (#771): how this SET reached the receiver.
      via: how.via,
      header: read.header,
      claims: read.claims,
      problem: read.problem,
      verified: verdict.verified,
      verificationNote: verdict.note,
      summary: read.claims ? events.describeSet(read.claims) : null,
      stream: record.stream_id
    };
    // -------------------------------------------------------------------------
    // THE AUDIENCE CHECK, AND IT WAS THE ONE THING THIS RECEIVER DID THAT
    // THE DEBUGGER'S RECEIVER AT /ssf/receive (deleted by #593) DID NOT.
    //
    // `ssf_streams.ts`'s header says why `aud` is required and never defaulted:
    // a receiver checks for ITSELF in it, and an audience this transmitter
    // invented would be one the receiver never learns it has to check. A
    // receiver that then did not check would make the whole argument decorative
    // — so this one checks, and answers `invalid_audience`, which is the
    // refusal `pushSet()` reports separately from a network failure precisely
    // because it is the most interesting thing a receiver ever says.
    //
    // It is recorded EITHER WAY. The entry is kept with `audienceOk` false, so
    // the page can show a SET that arrived addressed to somebody else rather
    // than the page showing nothing and the stream's log carrying the only
    // trace.
    // -------------------------------------------------------------------------
    entry.audienceOk =
        this.audienceNames(claims.aud).indexOf(surface.audience) >= 0;
    // -------------------------------------------------------------------------
    // AND THE TWO CHECKS SSF 1.0 ITSELF REQUIRES OF A RECEIVER (#144).
    //
    //   * Section 4.1.6: "Receivers MUST validate that [iss] matches the iss
    //     in the Stream Configuration data". A SET claiming another issuer is
    //     not about this stream whatever key signed it.
    //   * Section 4.1.1: SSF events "MUST use explicit typing" — `typ`
    //     `secevent+jwt` (RFC 8417 section 2.3; the `application/` prefix is
    //     the same media type, RFC 7515 section 4.1.9). A JWT without it is
    //     exactly the confusion the rule exists to prevent.
    //
    // Recorded either way, like the audience, and refused.
    // -------------------------------------------------------------------------
    entry.issuerOk = !read.problem && String(claims.iss || '') ===
                     String(record.iss || '');
    entry.typOk = !read.problem && SsfReceivers.isSetTyp(read.header);
    // WHAT THE SURFACE DOES WITH IT (#62), decided before the row is written
    // so the row says it.
    if (figures) {
      step();
    }
    const acted = await this.actOn(surface, entry,
                                   how.leaveQueued === true);
    entry.reactions = acted.reactions;
    const kept = !acted.pending || owedSignals.keep({ receiver: surface.id,
      jti: entry.jti, claims: claims, pending: acted.pending,
      why: acted.why });
    if (figures) {
      figures.actMs += step();
    }
    this.record_(surface.id, entry);
    this.keepAnnouncement(surface, entry);
    this.keepAttention(surface, entry);
    if (figures) {
      figures.recordMs += step();
    }
    audit.audit({ action: 'ssf.event.receive', category: 'signals',
      protocol: 'SSF', channel: how.via === 'poll' ? 'poll' : 'http',
      outcome: (read.problem || !entry.audienceOk || !entry.issuerOk ||
                !entry.typOk) ? 'failure' : 'success',
      errorCode: read.problem ? 'STS-SSF-0069'
        : (!entry.typOk ? 'STS-SSF-0104'
          : (!entry.issuerOk ? 'STS-SSF-0105'
            : (entry.audienceOk ? '' : 'STS-SSF-0070'))),
      target: entry.jti,
      summary: 'A Security Event Token was delivered to the ' + surface.label +
               (entry.verified ? ' and verified' : ''),
      detail: { surface: surface.id, stream: record.stream_id,
        types: Object.keys(claims.events || {}),
        audienceOk: entry.audienceOk, contentType: contentType,
        via: how.via } });
    if (figures) {
      figures.auditMs += step();
    }

    if (read.problem) {
      log.debug("Leaving SsfReceivers.take(). Malformed.");
      errorCodes.mark(res, 'STS-SSF-0069');
      log.debug("Leaving SsfReceivers.take().");
      return { status: HttpStatus.BAD_REQUEST, entry: entry,
        body: { err: 'invalid_request',
          description: read.problem +
            ' It has been recorded anyway and is on ' + surface.inboxPath +
            ', because what arrived is the question ' +
            'being asked.' } };
    }
    if (!entry.typOk) {
      log.debug("Leaving SsfReceivers.take(). Not explicitly typed.");
      errorCodes.mark(res, 'STS-SSF-0104');
      return { status: HttpStatus.BAD_REQUEST, entry: entry,
        body: { err: 'invalid_request',
          description: 'This Security Event Token\'s header has typ ' +
            JSON.stringify((read.header || {}).typ || null) + '. SSF 1.0 ' +
            'section 4.1.1 requires "secevent+jwt". It has been recorded ' +
            'and is on ' + surface.inboxPath + '.' } };
    }
    if (!entry.issuerOk) {
      log.debug("Leaving SsfReceivers.take(). Wrong issuer.");
      errorCodes.mark(res, 'STS-SSF-0105');
      return { status: HttpStatus.BAD_REQUEST, entry: entry,
        body: { err: 'invalid_issuer',
          description: 'This Security Event Token\'s iss is ' +
            JSON.stringify(claims.iss || null) + ' and the stream it arrived ' +
            'on is ' + JSON.stringify(record.iss) + '. SSF 1.0 section 4.1.6 ' +
            'requires them to be the same. It has been recorded and is on ' +
            surface.inboxPath + '.' } };
    }
    if (!entry.audienceOk) {
      log.warn('ssf: the ' + surface.label + ' was delivered ' + entry.jti +
               ' addressed to ' + JSON.stringify(claims.aud) + ', and it ' +
               'answers to "' + surface.audience + '". It is recorded and ' +
               'refused.');
      log.debug("Leaving SsfReceivers.take(). Wrong audience.");
      errorCodes.mark(res, 'STS-SSF-0070');
      log.debug("Leaving SsfReceivers.take().");
      return { status: HttpStatus.BAD_REQUEST, entry: entry,
        body: { err: 'invalid_audience',
          description: 'This receiver is "' + surface.audience + '" and that ' +
            'name is not in the `aud` of this Security Event Token. It has ' +
            'been recorded and is on ' + surface.inboxPath + '.' } };
    }
    // Refused in product mode whatever the setting says (#117).
    if (!entry.verified && this.deps.mode.refusesUnverifiedSignals()) {
      log.debug("Leaving SsfReceivers.take(). Signature required.");
      errorCodes.mark(res, 'STS-SSF-0071');
      log.debug("Leaving SsfReceivers.take().");
      return { status: HttpStatus.BAD_REQUEST, entry: entry,
        body: { err: 'invalid_key', description: entry.verificationNote } };
    }
    if (!kept) {
      log.debug("Leaving SsfReceivers.take(). Not kept.");
      errorCodes.mark(res, 'STS-SSF-0174');
      if (res) {
        res.setHeader('Retry-After', String(Math.ceil(
          SsfProperties.OWED_SIGNALS_EVERY_MS / 1000)));
      }
      return { status: HttpStatus.SERVICE_UNAVAILABLE, entry: entry,
        retry: true, body: { err: 'invalid_request',
          description: 'This Security Event Token cannot be decided on ' +
            'now. Send it again shortly.' } };
    }
    // 202 with an EMPTY body, which is what RFC 8935 section 2.3 says. A
    // document here would be something a transmitter could come to depend on
    // that no receiver has to send.
    log.debug("Leaving SsfReceivers.take(). Accepted.");
    return { status: HttpStatus.ACCEPTED, entry: entry, body: null,
             owed: !!acted.pending };
  }

  // ---------------------------------------------------------------------------
  // POLL DELIVERY, THE RECEIVER'S HALF (#771). See the header.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a poll at `/ssf/poll` for one of this service's own receiver
   * streams presented that receiver's credential, compared in constant time.
   * `/ssf/poll` asks it instead of its ordinary gate for an internal stream,
   * which no remote caller owns.
   *
   * @param record - the internal stream named by the poll
   * @param presented - the request's `Authorization` header
   * @returns true when it is the surface's own credential
   */
  authorizesPoll(record?, presented?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.authorizesPoll().");
    const surface = this.surfaceOf(record && record.internalSurface);
    const ok = !!surface && this.enabled() &&
               this.receiverTokens(surface).some((token) =>
                 this.sameSecret(String(presented || ''), token));
    log.debug("Leaving SsfReceivers.authorizesPoll(). " + ok);
    return ok;
  }

  /**
   * Takes one SET a surface collected by poll (RFC 8936) from its stream in
   * the ambient realm, through the same checks and the same inbox a push
   * goes through (`take()`).
   *
   * @param surfaceId - the surface's id
   * @param token - the SET, as the poll answer carried it
   * @param how - the poll's own: `figures`, and `leaveQueued` to be told,
   *   by a rejection with `unread`, that what the SET ends could not all be
   *   read, where it is otherwise recorded as failed
   * @returns a promise of `{ status, body, entry }`: 202 with the entry when
   * it passed every check, else 400 with RFC 8935 section 2.4's
   * `{ err, description }`
   */
  async acceptPolled(surfaceId?, token?, how?: Loose): Promise<Loose> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.acceptPolled(). " + surfaceId);
    const surface = this.surfaceOf(surfaceId);
    const record = surface && this.enabled() ? this.streamFor(surface.id)
                                             : null;
    const text = String(token || '').trim();
    if (!record || (record.delivery || {}).method !==
                     this.deps.streams.DELIVERY_POLL || !text) {
      log.debug("Leaving SsfReceivers.acceptPolled(). Nothing to take.");
      // error-code: none — the poll loop's own; it goes back in setErrs
      return { status: HttpStatus.BAD_REQUEST, entry: null,
        body: { err: 'invalid_request',
          description: !text ? 'The poll answer carried an empty SET.'
            : 'This receiver has no poll stream in this realm.' } };
    }
    log.debug("Leaving SsfReceivers.acceptPolled().");
    return this.take(surface, record, text, { res: null,
      // RFC 8936 section 2.2 carries each SET as a JSON string in an
      // application/json answer, so there is no per-SET media type to be
      // wrong about.
      contentType: 'application/json', via: 'poll', correctMediaType: true,
      figures: (how && how.figures) || null,
      leaveQueued: !!(how && how.leaveQueued) });
  }

  // ONE SURFACE'S STREAM IN THE AMBIENT REALM, DRAINED: ask, take each SET,
  // and acknowledge (or refuse, in `setErrs`) on the next request, until the
  // transmitter has nothing more and nothing is left to acknowledge — the
  // shape of `ssf_transmitters.ts`'s `pollOnce()`. Bounded by what was
  // waiting when it began, so a stream filling as fast as it is drained is
  // left for the next run rather than holding this one.
  //
  // THE SETS OF ONE ANSWER ARE TAKEN ONE AFTER ANOTHER, IN ITS ORDER, A TURN
  // OF THE EVENT LOOP APART (#2614): the next is not begun until the one
  // before it has acted, so an enable never overtakes the disable before it.
  //
  // **NOTHING IS ACKNOWLEDGED UNTIL WHAT IT ENDED IS WRITTEN DOWN.** An
  // acknowledgement deletes the SET, and a node that died between that and
  // the commit of the revocations lost both. A SET acted on twice ends
  // nothing the second time, so one collected again is safe.
  //
  // **WHAT COULD NOT BE READ STOPS THE STREAM HERE** (`takeOne()`): the SETs
  // before it are acknowledged, it and those after stay queued in order, and
  // the next run begins with it. So does a run the scheduler says is no
  // longer this process's.
  private async pollSurface(surface: Loose, record: Loose, waiting: number,
                            figures: PollFigures,
                            stillOwner: () => boolean): Promise<Loose> {
    const { log, config, realms, transport } = this.deps;
    log.debug("Entering SsfReceivers.pollSurface(). " + surface.id);
    const out: Loose = { requests: 0, received: 0, acknowledged: 0,
                         refused: 0, why: '' };
    const url = transport.loopbackOrigin() + realms.currentPrefix() +
                '/ssf/poll';
    const batch = Math.max(1, Number(config.value('ssf.pollMaxEvents')) || 1);
    const rounds = Math.ceil(Math.max(1, Number(waiting) || 0) / batch) + 1;
    let ack: string[] = [];
    let setErrs: Loose = {};
    let stop = false;
    for (let i = 0; i <= rounds; i++) {
      const last = stop || i === rounds;
      const asked: Loose = { returnImmediately: true,
        stream_id: record.stream_id, maxEvents: last ? 0 : batch };
      if (ack.length) {
        asked.ack = ack;
      }
      if (Object.keys(setErrs).length) {
        asked.setErrs = setErrs;
      }
      const askedAt = perfHooks.performance.now();
      const answer = await transport.pollOwn(url, asked,
        this.receiverToken(surface), batch);
      figures.requests++;
      figures.waitMs += perfHooks.performance.now() - askedAt;
      out.requests++;
      if (!answer.ok) {
        out.why = answer.why;
        out.errorCode = answer.errorCode;
        break;
      }
      out.acknowledged += ack.length;
      ack = [];
      setErrs = {};
      if (last) {
        break;
      }
      const sets = (answer.json && answer.json.sets) || {};
      const jtis = Object.keys(sets);
      if (jtis.length) {
        const caughtFrom = perfHooks.performance.now();
        await this.catchUpBeforeTaking();
        figures.waitMs += perfHooks.performance.now() - caughtFrom;
      }
      let owed = false;
      for (const jti of jtis) {
        await loopSlices.nextTurn();
        if (!stillOwner()) {
          out.lost = true;
          stop = true;
          break;
        }
        const taken = await this.takeOne(surface, jti, sets[jti], figures);
        if (taken.left) {
          out.why = taken.left;
          out.errorCode = 'STS-SSF-0177';
          stop = true;
          break;
        }
        out.received++;
        if (taken.status === HttpStatus.ACCEPTED) {
          ack.push(jti);
          owed = owed || !!taken.owed;
        } else if (taken.retry) {
          // Neither acknowledged nor refused, so it is collected again.
          out.refused++;
        } else {
          out.refused++;
          setErrs[jti] = { err: String((taken.body || {}).err ||
                                       'invalid_request'),
                           description: String((taken.body || {})
                             .description || '') };
        }
      }
      if (ack.length || Object.keys(setErrs).length) {
        const committedFrom = perfHooks.performance.now();
        // WHAT IS OWED IS WRITTEN DOWN BEFORE IT IS ACKNOWLEDGED, as what was
        // ended is: the transmitter forgets an event once it is.
        const unwritten = owed ? await this.writeOwed() : '';
        const refused = unwritten || await this.commitBeforeAcknowledging();
        figures.waitMs += perfHooks.performance.now() - committedFrom;
        if (refused) {
          out.why = refused;
          out.errorCode = unwritten ? 'STS-SSF-0173' : 'STS-SSF-0177';
          break;
        }
      } else if (stop || !answer.json.moreAvailable) {
        break;
      }
    }
    log.debug("Leaving SsfReceivers.pollSurface(). " +
              JSON.stringify(out));
    return out;
  }

  // One SET of a poll's answer: what `acceptPolled()` said of it, or
  // `{ left }`, the reason it stays queued: what it ends could not all be
  // read. FOR AS LONG AS THAT LASTS (#2614): it may be a revocation, and
  // while the store cannot be read nothing behind it could be acted on.
  private async takeOne(surface: Loose, jti: string, token: string,
                        figures: PollFigures): Promise<Loose> {
    const { log, realms } = this.deps;
    log.debug("Entering SsfReceivers.takeOne(). " + jti);
    const from = perfHooks.performance.now();
    let taken: Loose = {};
    try {
      taken = await this.acceptPolled(surface.id, token,
                                      { figures: figures,
                                        leaveQueued: true });
    } catch (e) {
      if (!(e && e.unread)) {
        log.debug("Leaving SsfReceivers.takeOne(). Thrown.");
        throw e;
      }
      log.debug("Caught in SsfReceivers.takeOne(): " + e.message);
      taken = { left: String(e.message) };
    }
    const spent = perfHooks.performance.now() - from;
    figures.sets++;
    figures.takeMs += spent;
    if (spent > figures.longestSetMs) {
      figures.longestSetMs = spent;
      figures.longestSetWhere = surface.id + ' in realm ' +
        realms.currentId();
    }
    log.debug("Leaving SsfReceivers.takeOne().");
    return taken;
  }

  // Writes down what an event is still owed (`owed_signals.ts`). Answers ''
  // or why it could not.
  private async writeOwed(): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.writeOwed().");
    let why = '';
    try {
      await writeScope.outside('ssf.owed-signals', async function () {
        log.debug("SsfReceivers.writeOwed(): what is owed is kept.");
      });
    } catch (e) {
      log.debug("Caught in SsfReceivers.writeOwed(): " +
                ((e && e.message) || e));
      why = 'what it owes could not be written down (' +
        ((e && e.message) || e) + ')';
    }
    log.debug("Leaving SsfReceivers.writeOwed(). " + why);
    return why;
  }

  // Waits until everything this process wrote is in a database, as a
  // response does (`cluster/cluster_barrier.js`); any other store has no
  // commit to wait for. Answers '' or why not.
  private async commitBeforeAcknowledging(): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.commitBeforeAcknowledging().");
    let why = '';
    try {
      // Required here, at the job, as catchUpBeforeTaking() does.
      const store = require('../persistence/persistence');
      if (store.answersAfterCommit()) {
        const failed = (await store.commitThrough(store.writeGeneration()))
          .filter(function (one: Loose): boolean {
            return !!(one && one.error);
          })[0];
        why = failed ? 'what its events ended could not be written down: ' +
          failed.error : '';
      }
    } catch (e) {
      log.debug("Caught in SsfReceivers.commitBeforeAcknowledging(): " +
                ((e && e.message) || e));
      why = 'what its events ended could not be written down: ' +
        ((e && e.message) || e);
    }
    log.debug("Leaving SsfReceivers.commitBeforeAcknowledging(). " + why);
    return why;
  }

  // THE REGISTER IS BROUGHT UP TO WHAT THE TRANSMITTER WROTE BEFORE A SET IS
  // ACTED ON (run 45236493306). `actOn()` leaves a RISC SET alone when the
  // account's row names its `txn` among `ownActs` — a person's own
  // keyCompromise report on the portal — and the transmitter writes that row
  // BEFORE it queues the SET. But this job runs on whichever request worker
  // the scheduler picked, and the SET it collected over the loopback was
  // queued by another; the row reaches this process through the change log a
  // moment later. In the mariadb mode (three workers) the poll got there
  // first, the portal acted on the person's own report, and the token they
  // had just made it with was revoked (`sts_portal_signing_key`, STS-ACCOUNT-
  // 0007). The SET answered was committed, and so was the row written before
  // it, so one pull of the change log here is enough. A store that does not
  // coordinate answers at once; a pull that fails is logged and the SETs are
  // taken anyway, which errs towards acting, as `ssf/CLAUDE.md` says.
  private async catchUpBeforeTaking(): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.catchUpBeforeTaking().");
    try {
      // Required here, at the job: the store is a cache hit by then, and
      // this library requires nothing of the persistence layer at load.
      await require('../persistence/persistence').syncNow();
    } catch (e) {
      log.debug("Caught in SsfReceivers.catchUpBeforeTaking(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving SsfReceivers.catchUpBeforeTaking().");
  }

  /**
   * The `ssf.internal-poll` job's body (#771): in every realm, each surface
   * whose stream is a poll stream with something waiting collects it from
   * this service's own `/ssf/poll`. A failure is logged once per change of
   * outcome, and what was not collected stays queued for the next run.
   *
   * @param ctx - the scheduler's run context; no SET is taken once its
   *   `stillOwner()` answers false
   * @returns a promise of the totals
   */
  async pollAll(ctx?: Loose): Promise<Loose> {
    const { log, errorCodes, realms, streams } = this.deps;
    log.debug("Entering SsfReceivers.pollAll().");
    const total: Loose = { streams: 0, requests: 0, received: 0,
                           acknowledged: 0, refused: 0, failed: 0 };
    if (!this.enabled()) {
      log.debug("Leaving SsfReceivers.pollAll(). Off.");
      return total;
    }
    const figures: PollFigures = {
      started: perfHooks.performance.now(), scanMs: 0, surfaces: 0,
      waitingMax: 0, requests: 0, waitMs: 0, sets: 0, takeMs: 0,
      verifyMs: 0, actMs: 0, recordMs: 0, auditMs: 0, longestSetMs: 0,
      longestSetWhere: '' };
    // A RUN PAST ITS TIME LIMIT, OR WHOSE NODE LOST THE CLAIM, STOPS TAKING
    // SETS (#2614): another node's run begins then, and two would act on the
    // same ones — harmlessly, since each act is made once whoever makes it,
    // but to no use.
    const stillOwner = function (): boolean {
      // Hot path (once a SET): no Entering/Leaving pair.
      return !ctx || typeof ctx.stillOwner !== 'function' ||
        !!ctx.stillOwner();
    };
    for (const realm of realms.list()) {
      await realms.run(realm, async () => {
        for (const surface of SURFACES) {
          if (!stillOwner()) {
            break;
          }
          const scanFrom = perfHooks.performance.now();
          figures.surfaces++;
          let record = this.streamFor(surface.id);
          // MOVED HERE AS WELL AS AT SEEDING (#771's follow-up). On 8081 the
          // two streams were still push after the build that seeds them as
          // poll: seeding runs as the module loads, in every process, and a
          // store's push record that arrived after it — or a process holding
          // the old copy writing it back — left it push. This job runs with
          // the store open, on the leader, every ssf.internalPollMs, so a
          // stream it finds still pushed to this service's own receive path
          // is moved here; the next run polls it.
          if (record && (record.delivery || {}).method ===
                        streams.DELIVERY_PUSH && this.moveToPoll(surface,
                                                                 record)) {
            record = this.streamFor(surface.id);
          }
          if (!record || (record.delivery || {}).method !==
                         streams.DELIVERY_POLL) {
            figures.scanMs += perfHooks.performance.now() - scanFrom;
            continue;
          }
          // AND THE ANNOUNCEMENT EVENT, for the same reason (#1091): a
          // stream the store carried over from before #1086 is made to ask
          // for it here, with the store open.
          this.askForAnnouncements(surface, record);
          // What THIS process sees waiting. A SET its replica has not yet
          // applied is collected by the next run; an empty stream is not
          // dialled at all, which is what keeps a realm nobody uses free.
          const waiting = streams.queueOf(record).length;
          figures.scanMs += perfHooks.performance.now() - scanFrom;
          figures.waitingMax = Math.max(figures.waitingMax, waiting);
          if (!waiting) {
            continue;
          }
          total.streams++;
          // Nothing more is collected than can be kept: what is not stays
          // queued at the transmitter.
          const one = owedSignals.full(surface.id)
            ? { requests: 0, received: 0, acknowledged: 0, refused: 0,
                why: 'as many signals as are kept are waiting to be decided ' +
                     'on', errorCode: 'STS-SSF-0174' }
            : await this.pollSurface(surface, record, waiting, figures,
                                     stillOwner);
          total.requests += one.requests;
          total.received += one.received;
          total.acknowledged += one.acknowledged;
          total.refused += one.refused;
          const key = realms.currentId() + '|' + surface.id;
          const was = pollOutcomes.get(key) || '';
          if (one.why) {
            total.failed++;
            // ONE OUTAGE IS ONE LINE: which event it stopped at, and the
            // store's words, change while it lasts.
            const outcome = one.errorCode === 'STS-SSF-0177'
              ? one.errorCode : one.why;
            if (was !== outcome) {
              log.error(errorCodes.tag(one.errorCode === 'STS-SSF-0177'
                ? 'STS-SSF-0177' : 'STS-SSF-0144') + 'ssf: the ' +
                        surface.label + ' could not collect its events in ' +
                        'the "' + realms.currentId() + '" realm: ' + one.why +
                        (one.errorCode ? ' (' + one.errorCode + ')' : '') +
                        '. They stay queued on ' + record.stream_id +
                        ' and the next run tries again; this is logged ' +
                        'again only when the outcome changes.');
            }
            pollOutcomes.set(key, outcome);
          } else if (was && !one.lost) {
            log.info('ssf: the ' + surface.label + ' is collecting its ' +
                     'events in the "' + realms.currentId() + '" realm ' +
                     'again.');
            pollOutcomes.delete(key);
          }
        }
      });
    }
    lastFigures = figures;
    this.reportPollFigures(figures);
    log.debug("Leaving SsfReceivers.pollAll(). " + JSON.stringify(total));
    return total;
  }

  /**
   * The figures of this thread's last finished run of the internal poll
   * (#2614), or null before one has run.
   *
   * @returns a copy of the figures
   */
  lastPollFigures(): PollFigures | null {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.lastPollFigures().");
    log.debug("Leaving SsfReceivers.lastPollFigures().");
    return lastFigures ? Object.assign({}, lastFigures) : null;
  }

  /**
   * Says, at info, where one run of the internal poll spent its time, when
   * its own steps took `POLL_REPORT_MS` or more (#2614).
   *
   * @param figures - the run's figures
   * @returns the line logged, or '' when the run was below the bound
   */
  reportPollFigures(figures: PollFigures): string {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.reportPollFigures().");
    const spent = figures.scanMs + figures.takeMs;
    if (spent < POLL_REPORT_MS) {
      log.debug("Leaving SsfReceivers.reportPollFigures(). Below the bound.");
      return '';
    }
    const ms = function ms(n: number): string {
      log.debug("Entering ms().");
      log.debug("Leaving ms().");
      return Math.round(n) + ' ms';
    };
    const other = figures.takeMs - figures.verifyMs - figures.actMs -
      figures.recordMs - figures.auditMs;
    const line = 'ssf: a run of the internal poll spent ' + ms(spent) +
      ' on its own steps in ' +
      ms(perfHooks.performance.now() - figures.started) + ': finding what ' +
      'was waiting on ' + figures.surfaces + ' stream(s) ' +
      ms(figures.scanMs) + ' (the most waiting on one, ' +
      figures.waitingMax + '); taking ' + figures.sets + ' SET(s) ' +
      ms(figures.takeMs) + ' — reading and verifying ' +
      ms(figures.verifyMs) + ', acting on them ' + ms(figures.actMs) +
      ', recording them ' + ms(figures.recordMs) + ', auditing ' +
      ms(figures.auditMs) + ', the rest ' + ms(Math.max(0, other)) +
      (figures.sets ? '; the longest SET ' + ms(figures.longestSetMs) +
        ' (' + figures.longestSetWhere + ')' : '') +
      '. It waited ' + ms(figures.waitMs) + ' on ' + figures.requests +
      ' poll request(s), change-log catch-ups and commits. Times elapsed: ' +
      'the event loop is given back within them (#2614).';
    log.info(line);
    log.debug("Leaving SsfReceivers.reportPollFigures().");
    return line;
  }

  // ---------------------------------------------------------------------------
  // ACTING ON A RECEIVED SIGNAL (#62, 2026-09-22; rcbj: "surfaces act on
  // signals"). Until then both surfaces only recorded what arrived — which
  // issue #117 noted was the one thing keeping an unverified SET harmless.
  //
  // **NOTHING ACTS ON A SET UNLESS IT VERIFIED**, #117's rule, and it is
  // here rather than in the policy so that no policy can relax it: whatever
  // `ssf.receiveRequireSignature` says about ACCEPTING one, an unverified
  // SET — or one that failed any check above — is recorded and acted on in
  // no way. `verified` is a signature against this service's own signing
  // key, which is what a push from its own transmitter carries.
  //
  // **WHAT IT MAY DO IS POLICY**: `xacml/xacml_signal_pep.ts` asks the
  // `signal-response` policy once per event type in the SET, and a Permit of
  // `signal-end-sessions` ends THIS SURFACE'S OWN relying-party sessions for
  // the person the event names — never the provider's, which are the
  // transmitter's to end, and which it usually already has.
  //
  // **WHO IT IS ABOUT IS `isAbout()`**, the portal's fail-closed match: an
  // identifier that does not resolve to the person holding a session ends
  // nothing. Development observes (`mode.observesSignalsOnly()`).
  //
  // **WHAT IT COULD NOT DECIDE IS KEPT** (`owed_signals.ts`) and asked again
  // by `answerOwed()`, which hands the reactions it was given and claimed
  // back in as `given`, event type URI → reactions.
  //
  // Answers what was done, per event type, for the row, and what is still
  // undecided.
  //
  // **IT AWAITS, SO WHAT IT IS ABOUT MAY CHANGE WHILE IT WORKS (#2614).**
  // Each session and token is put to the tests below in the same turn that
  // ends it, against what this process knows then:
  //
  //   * one issued or begun after this started may or may not be seen, as
  //     before: a later second than the event's is kept, and one of the same
  //     second issued after the act is issued after it. One issued BEFORE it
  //     is held here or in the store by the time it is asked;
  //   * an account enabled again meanwhile is enabled when its token's turn
  //     comes (`enabledAgain()`), and keeps it;
  //   * two runs at once, or a run repeated after a node died, revoke and end
  //     the same things, and each is ended once.
  //
  // **WHAT COULD NOT BE READ WAS NOT "NONE".** Everything that was read is
  // ended, the sessions whatever became of the tokens and the reverse, and
  // then, where the caller can take the event again, this rejects with
  // `unread`. A row that will never open is not a reason to wait: the event
  // is recorded as failed, having ended the rest.
  // ---------------------------------------------------------------------------
  private async actOn(surface: Loose, entry: Loose, leaveQueued: boolean,
                      given?: Loose): Promise<Loose> {
    const { log, mode, realms, audit } = this.deps;
    log.debug("Entering SsfReceivers.actOn(). " + surface.id);
    if (entry.problem || !entry.typOk || !entry.issuerOk ||
        !entry.audienceOk || !entry.verified) {
      log.debug("Leaving SsfReceivers.actOn(). " + (entry.verified
        ? 'It failed a check.' : 'Unverified: nothing acts on it.'));
      return { reactions: [], pending: null, why: '' };
    }
    if (!given && owedSignals.has(surface.id, entry.jti)) {
      log.debug("Leaving SsfReceivers.actOn(). It waits already.");
      return { reactions: [{ event: '', reaction: '', skipped: NOT_YET }],
               pending: null, why: '' };
    }
    const payloads = (entry.claims && entry.claims.events) || {};
    const observe = mode.observesSignalsOnly();
    const out: Loose[] = [];
    const pending: Loose = {};
    let why = '';
    const self = this;
    let unread = '';
    for (const uri of Object.keys(payloads)) {
      if (given && !given[uri]) {
        continue;
      }
      const { family, short } = self.eventOf(uri);
      const body = payloads[uri] || {};
      const decided: Loose = given ? { reactions: given[uri],
                                       undecided: [] }
        : self.decideOn(surface, family, short, body, false);
      // WHAT THE EVENT IS ABOUT DECIDES WHICH OF THE SURFACE'S SESSIONS IT
      // CAN END (2026-09-23). The policy says which event types are acted on;
      // two of the defaults need narrowing by what the event itself says,
      // and ending on the person alone got both wrong:
      //
      // * a `session-revoked` names the SIGN-ON session that ended. Only the
      //   surface's sessions DERIVED from it are that session ending — a
      //   person's other sign-ins are not — and one whose initiating entity
      //   is `policy` is an EXPIRY, which a renewable relying-party session
      //   is designed to outlive (`authn.ts`, "A PARENT THAT RAN OUT IS NOT
      //   A PARENT THAT SIGNED OUT"), or since #242 a policy's decision (risk
      //   scoring), whose end the sign-out cascade in `dropSession()` has
      //   already carried to every derived session. That cascade ends what a
      //   real sign-out ends.
      // * a `credential-change` the PERSON made (`initiating_entity: user`)
      //   is them changing their own credential — on the portal, usually —
      //   and signing them out of the page they did it on is the opposite of
      //   what OWASP ASVS 3.3 asks (keep the session that made the change).
      //   An administrator's or a policy's change still ends them.
      // * a `credential-change` whose `change_type` is `create` ADDED a
      //   credential — a person created with a password, a passkey enrolled,
      //   an app password or a client secret made — and took nothing away,
      //   so no session rests on a credential that stopped being one. Ending
      //   on it was what run #4 of 2026-10-27 measured once #1042 gave the
      //   reaction teeth: a suite job creates a person with a password and
      //   signs them in within the same second, the signal is delivered a
      //   moment later, and "the same second is ended" (below) ended the
      //   sign-in the credential was made FOR. An `update`, a `revoke` and a
      //   `delete` still end them — those are a credential replaced or
      //   taken away.
      const initiator = String(body.initiating_entity || '');
      const changeType = String(body.change_type || '');
      const subjectSession = ((entry.claims && entry.claims.sub_id) || {})
        .session;
      const revokedSession = family === 'caep' &&
        short === 'session-revoked' && subjectSession &&
        typeof subjectSession.id === 'string' ? subjectSession.id : '';
      // A SESSION THAT BEGAN AFTER THE EVENT IS NOT ABOUT IT (2026-09-24).
      // Delivery is asynchronous — across nodes, by a push another node
      // makes — so an administrator's password change could arrive after
      // the person had already signed in again with the NEW password, and
      // end that session too (`sts_portal_directory_attributes`, cluster).
      // What is compared is the session's `authTime` — the `auth_time` of
      // the ID Token it was made from, whole seconds like `event_timestamp`
      // — so only a person who AUTHENTICATED in a later second is kept; the
      // same second is ended, which is the side to err on. No timestamp on
      // either side, no narrowing.
      //
      // **AN EVENT WITH NO `event_timestamp` IS BOUNDED BY ITS SET
      // (2026-11-10).** RISC gives that member to one event type of
      // fourteen (`risc.ts`'s `commonClaims()`), and `caep` /
      // `risc.omitEventTimestamp` drop it from the rest, so
      // `account-credential-change-required` — an activation link, a reset
      // link, a password reset — arrived with none and narrowed nothing:
      // every token the person held when the poll collected it was revoked,
      // including one issued on a sign-in made AFTER the act
      // (`sts_portal_directory_attributes`, product single-node: the portal
      // signed in again 300 ms after the activation link, the poll delivered
      // the SET 250 ms later, and every /account-api call after it was
      // STS-ACCOUNT-0007). The SET's own time of event (`toe`, RFC 8417
      // section 2.2) is the next-best statement of when it happened, and
      // its `iat` the last: a SET is built after its act, so a session or
      // token begun in a later second than the SET was issued began after
      // the act too. Whole seconds, the same side to err on.
      const claimedAt = function claimedAt(value: unknown): number {
        log.debug("Entering claimedAt().");
        const n = Number(value);
        log.debug("Leaving claimedAt().");
        return Number.isFinite(n) && n > 0 ? n : 0;
      };
      const eventAt = claimedAt(body.event_timestamp) ||
        claimedAt(entry.claims && entry.claims.toe) ||
        claimedAt(entry.claims && entry.claims.iat);
      const beganAfterEvent = function (session: Loose): boolean {
        const authenticatedAt = Number(session &&
          DomainClasses.Session.fromRecord(session).authTime);
        return eventAt > 0 && authenticatedAt > 0 &&
          Math.floor(authenticatedAt) > Math.floor(eventAt);
      };
      // A RISC `account-disabled` ABOUT AN ACCOUNT THAT IS ENABLED NOW
      // (2026-10-27): the disable ended what it had to end when it
      // happened (`account_state.ts`), and an enable superseded it before
      // this event was acted on. Acting on it then signs out a person who
      // was let back in — `sts_second_factor_doors` disables, enables and
      // signs the person in to the portal within the same second, which
      // "the same second is ended" cannot tell from a sign-in made before
      // the disable. Asked per token or session of this service's own
      // account state, about the one account that holds it (#3215); where
      // nothing can be asked, the event acts.
      const aboutDisabled = family === 'risc' && short === 'account-disabled';
      const enabledAgain = function (username: string): boolean {
        return aboutDisabled && self.isEnabledNow(username);
      };
      // A RISC EVENT REPORTING THE ACCOUNT HOLDER'S OWN ACT (2026-11-03): the
      // `credential-change` rule above, for the profile that cannot say who
      // acted. A person who revokes their own key pair or TLS client
      // certificate for `keyCompromise` on the portal sends CAEP's revoke
      // (`user`, skipped) AND RISC's `credential-compromise`, which carries no
      // `initiating_entity`; acting on it revoked the token the person had
      // just made the report with. This service's own transmitter notes the
      // act's `txn` on the account's RISC row (`risc.ts`'s `noteOwnAct()`),
      // and only a SET this register says so of is left alone — a detector's
      // compromise, an administrator's, or one the row cannot speak for still
      // acts.
      const ownRiscAct = function ownRiscAct(): boolean {
        log.debug("Entering ownRiscAct().");
        if (family !== 'risc') {
          log.debug("Leaving ownRiscAct(). Not RISC.");
          return false;
        }
        let own = false;
        try {
          own = !!require('./risc').ownAct(
            entry.claims && entry.claims.sub_id,
            entry.claims && entry.claims.txn);
        } catch (e) {
          log.debug("Caught in ownRiscAct(): " + ((e && e.message) || e));
          // No RISC register here: nothing says it was the person's.
          own = false;
        }
        log.debug("Leaving ownRiscAct(). " + own);
        return own;
      };
      let skip = '';
      if (family === 'caep' && short === 'session-revoked' &&
          initiator === 'policy') {
        skip = 'an expiry, which a renewable session outlives';
      } else if (family === 'caep' && short === 'credential-change' &&
                 initiator === 'user') {
        skip = 'the person\'s own change';
      } else if (family === 'caep' && short === 'credential-change' &&
                 changeType === 'create') {
        skip = 'a credential added, which takes nothing away';
      } else if (ownRiscAct()) {
        skip = 'the person\'s own report';
      }
      // An event about a stream names nobody, so nothing can be owed to it.
      if (!skip && family !== 'ssf' && decided.undecided.length) {
        pending[uri] = decided.undecided;
        why = why || decided.why;
        out.push({ event: short, reaction: '', skipped: NOT_YET });
      }
      for (const reaction of (decided.reactions || []) as string[]) {
        if (skip) {
          out.push({ event: short, reaction: reaction, skipped: skip });
          continue;
        }
        if (observe) {
          out.push({ event: short, reaction: reaction, observed: true });
          continue;
        }
        const via = 'the ' + surface.label + ' receiving ' + short + ' (' +
          entry.jti + ')';
        // `policy` (#242): the signal-response rule decided it.
        const sessions = await this.settledAct(function () {
          return require('../authn/authn').endRelyingPartySessions(
            surface.rpSurface, realms.currentId(),
            // The person as the portal composes one (`personOf()`): three
            // names and no more.
            function (user: Loose, session?: Loose): boolean {
              if (revokedSession) {
                // Only what the ended sign-on session was the parent of.
                return !!session &&
                  String(session.derivedFrom || '') === revokedSession;
              }
              if (beganAfterEvent(session) ||
                  enabledAgain(String(user.username || ''))) {
                return false;
              }
              return self.isAbout(entry, { username: user.username,
                                           sub: user.sub || '',
                                           mail: user.email || '' });
            }, via, 'policy');
        });
        // WHAT A STATIC SURFACE HOLDS (#1042). The console (#446), the
        // portal (#568) and the reports application (#956) make no
        // relying-party session: each holds a DPoP-bound token its own
        // client was issued, so the call above ends nothing for them and
        // every reaction recorded "ended 0". Revoking those tokens is the
        // same act — the next call to /admin-api, /account-api or
        // /report-api is refused, and the surface signs in again —
        // narrowed the same two ways.
        const tokens = await this.settledAct(function () {
          return self.revokeSurfaceTokens(surface, entry, revokedSession,
                                          eventAt, via, aboutDisabled,
                                          leaveQueued);
        });
        const failures = [sessions.error, tokens.error].filter(Boolean);
        if (!failures.length) {
          out.push({ event: short, reaction: reaction, ended: sessions.count,
                     revoked: tokens.count });
          this.sayActedOn(surface);
          continue;
        }
        const failed = failures.map(function (e: Loose): string {
          return String((e && e.message) || e);
        }).join('; ');
        if (leaveQueued && failures.some(function (e: Loose): boolean {
          return !!e.unread && !e.unopened;
        })) {
          unread = unread || short + ' (' + entry.jti + '): ' + failed;
          continue;
        }
        this.sayNotActedOn(surface, short + ' (' + entry.jti + ')', failed,
                           failures.every(function (e: Loose): boolean {
                             return !!e.unopened;
                           }));
        out.push({ event: short, reaction: reaction, failed: true,
                   ended: sessions.count, revoked: tokens.count });
      }
    }
    if (unread) {
      log.debug("Leaving SsfReceivers.actOn(). Left queued.");
      throw Object.assign(new Error('what an event ends could not all be ' +
                                    'read: ' + unread), { unread: true });
    }
    const ended = out.reduce(function (n: number, r: Loose): number {
      return n + (Number(r.ended) || 0);
    }, 0);
    const revokedTokens = out.reduce(function (n: number, r: Loose): number {
      return n + (Number(r.revoked) || 0);
    }, 0);
    if (out.some(function (r: Loose): boolean {
      return r.skipped !== NOT_YET;
    })) {
      audit.audit({ action: 'ssf.event.act', category: 'signals',
        protocol: 'SSF', channel: 'internal', target: entry.jti,
        errorCode: out.some(function (r: Loose): boolean {
          return !!r.failed;
        }) ? 'STS-SSF-0111' : undefined,
        summary: 'The ' + surface.label + ' ' + (observe
          ? 'would have ended its own sessions and revoked its own ' +
            'tokens for the person named (development observes)'
          : 'ended ' + ended + ' of its own session(s) and revoked ' +
            revokedTokens + ' of its own token(s) for the person named'),
        detail: { surface: surface.id, reactions: out } });
    }
    log.debug("Leaving SsfReceivers.actOn(). " + out.length +
              " reaction(s), " + ended + " ended, " + revokedTokens +
              " token(s) revoked.");
    return { reactions: out,
             pending: Object.keys(pending).length ? pending : null,
             why: why };
  }

  // An event a surface took and could not act on, in the log once per change
  // of what stopped it: how many rows will not open is not such a change.
  private sayNotActedOn(surface: Loose, event: string, failed: string,
                        unopened: boolean): void {
    const { log, realms, errorCodes } = this.deps;
    log.debug("Entering SsfReceivers.sayNotActedOn(). " + surface.id);
    const key = realms.currentId() + '|' + surface.id;
    const why = unopened ? 'rows that will not open' : failed;
    const was = actFailures.get(key);
    actFailures.set(key, { why: why, at: Date.now() });
    if (!was || was.why !== why) {
      log.error(errorCodes.tag('STS-SSF-0111') + 'ssf: the ' +
                surface.label + ' could not act on ' + event + ' in the "' +
                realms.currentId() + '" realm, and the event is not taken ' +
                'again: ' + failed + '. Each such event is recorded as ' +
                'failed; this is logged again only when the outcome ' +
                'changes.');
    }
    log.debug("Leaving SsfReceivers.sayNotActedOn().");
  }

  // The other half: said once no event has failed for a while.
  private sayActedOn(surface: Loose): void {
    const { log, realms } = this.deps;
    log.debug("Entering SsfReceivers.sayActedOn(). " + surface.id);
    const key = realms.currentId() + '|' + surface.id;
    const was = actFailures.get(key);
    if (was && Date.now() - was.at >= SsfProperties.ACT_FAILURE_QUIET_MS) {
      actFailures.delete(key);
      log.info('ssf: the ' + surface.label + ' is acting on its events in ' +
               'the "' + realms.currentId() + '" realm again.');
    }
    log.debug("Leaving SsfReceivers.sayActedOn().");
  }

  // What the policy permits for one event at one surface. A process that
  // cannot ask it at all has decided nothing.
  private decideOn(surface: Loose, family: string, event: string,
                   body: Loose, quiet: boolean): Loose {
    const { log, errorCodes } = this.deps;
    log.debug("Entering SsfReceivers.decideOn(). " + event);
    try {
      const decided = require('../xacml/xacml_signal_pep').decide({
        event: event, family: family, surface: surface.id,
        level: String(body.current_level || '') }, quiet);
      log.debug("Leaving SsfReceivers.decideOn().");
      return decided;
    } catch (e) {
      const why = 'the policy could not be asked: ' + ((e && e.message) || e);
      log.warn(errorCodes.tag('STS-SSF-0110') + 'ssf: no reaction to a ' +
               event + ' received by the ' + surface.id + ' could be ' +
               'decided: ' + why + '.');
      log.debug("Leaving SsfReceivers.decideOn(). It could not be asked.");
      return { reactions: [], why: why, undecided: [SURFACE_REACTION] };
    }
  }

  // An event type URI as its family and its short name.
  private eventOf(uri: string): Loose {
    const { log, events } = this.deps;
    log.debug("Entering SsfReceivers.eventOf(). " + uri);
    const found = [['caep', events.CAEP_PREFIX], ['risc', events.RISC_PREFIX],
                   ['ssf', events.SSF_PREFIX]].filter(function (one) {
      return uri.indexOf(one[1]) === 0;
    })[0];
    log.debug("Leaving SsfReceivers.eventOf().");
    return found ? { family: found[0], short: uri.slice(found[1].length) }
                 : { family: '', short: uri };
  }

  /**
   * Decides again on the signals one surface received in the ambient realm
   * that nobody could decide on, and takes what is permitted, each reaction
   * once. What began after the event is left alone, as on arrival.
   *
   * @param surfaceId - the surface's id
   * @returns a promise of `{ answered, owed }`
   */
  answerOwed(surfaceId: string): Promise<Loose> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.answerOwed(). " + surfaceId);
    const surface = this.surfaceOf(surfaceId);
    log.debug("Leaving SsfReceivers.answerOwed().");
    return owedSignals.answer(surfaceId, async (row: Loose,
                                                asked: Map<string, Loose>) => {
      if (!surface) {
        return { pending: null };
      }
      const given: Loose = {};
      const pending: Loose = {};
      const claims: Loose[] = [];
      let why = '';
      for (const uri of Object.keys(row.pending)) {
        const wanted: string[] = row.pending[uri];
        const event = this.eventOf(uri);
        const body = row.claims.events[uri] || {};
        const question = uri + '|' + String(body.current_level || '');
        const decided = asked.get(question) ||
          this.decideOn(surface, event.family, event.short, body, true);
        asked.set(question, decided);
        const still = wanted.filter(function (one) {
          return decided.undecided.indexOf(one) >= 0;
        });
        why = why || (still.length ? decided.why : '');
        given[uri] = [];
        for (const reaction of wanted) {
          if (decided.reactions.indexOf(reaction) < 0) {
            continue;
          }
          const claimed = await owedSignals.claim(row, uri, reaction);
          if (claimed.mine) {
            claims.push(claimed);
            given[uri].push(reaction);
          } else if (claimed.why) {
            still.push(reaction);
            why = why || claimed.why;
          }
        }
        if (still.length) {
          pending[uri] = still;
        }
      }
      let acted: Loose = { reactions: [] };
      const begun: string[] = [];
      try {
        acted = await this.actOn(surface, { jti: row.jti, claims: row.claims,
          verified: true, typOk: true, issuerOk: true, audienceOk: true },
        true, given);
      } catch (e) {
        if (!(e && e.unread)) {
          log.debug("Leaving SsfReceivers.answerOwed(). Thrown.");
          throw e;
        }
        // WHAT IT ENDS COULD NOT ALL BE READ (#2614), so it stays owed and
        // its claims are given back: what was ended is not undone by ending
        // it again. A claim the store would not take back is remembered on
        // the row, or the next run would find it used and drop the reaction.
        log.debug("Caught in SsfReceivers.answerOwed(): " + e.message);
        why = why || String(e.message);
        for (const claimed of claims) {
          if (!(await owedSignals.giveBack(claimed))) {
            begun.push(claimed.key);
          }
        }
        Object.keys(given).forEach(function (uri: string): void {
          if (given[uri].length) {
            pending[uri] = (pending[uri] || []).concat(given[uri]);
          }
        });
      }
      const left = Object.keys(pending).length > 0;
      // The page's row says what came of it, while it is still kept.
      const key = surface.id + '|' + row.jti;
      const held = inbox.get(key);
      if (held && (acted.reactions.length || !left)) {
        inbox.set(key, Object.assign({}, held, { reactions:
          (held.reactions || []).filter(function (r: Loose): boolean {
            return left || r.skipped !== NOT_YET;
          }).concat(acted.reactions) }));
      }
      return { pending: left ? pending : null, why: why, begun: begun };
    });
  }

  // One half of an act: how many it ended, and what stopped it. A half that
  // failed part of the way says how many it had ended (`ended`, `revoked`).
  private async settledAct(act: () => any): Promise<Loose> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.settledAct().");
    let out: Loose = { count: 0, error: null };
    try {
      out.count = Number(await act()) || 0;
    } catch (e) {
      log.debug("Caught in SsfReceivers.settledAct(): " +
                ((e && e.message) || e));
      out = { count: Number(e && (e.ended || e.revoked)) || 0,
              error: e || new Error('it failed') };
    }
    log.debug("Leaving SsfReceivers.settledAct(). " + out.count + ".");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE SURFACE'S OWN TOKENS FOR THE PERSON A SET NAMES (#1042).
  //
  // Found through the token register's index and never by a walk — the
  // username (`u:`) and the subject (`s:`) the SET's identifiers spell, and
  // for an address the people the directory's mail index names — because
  // every password write sends a signal to every surface (#767 measured what
  // a walk per signal cost). Every candidate is then held to four tests:
  //
  //   * issued to THIS surface's client (`audience`), and no other;
  //   * about the person: `isAbout()` on the token's own username and
  //     subject, so a token is revoked only where the SET would have been
  //     shown to its holder — the fail-closed rule, for a write this time;
  //   * a `session-revoked` naming a session reaches only the tokens issued
  //     on that session, as it reached only the sessions derived from it;
  //   * a token issued AT OR AFTER the event is left alone. The event time
  //     is epoch seconds; the token register keeps milliseconds, so compare
  //     those instants directly rather than discarding the sub-second part.
  //
  // Revoked through `admin_stats.revoke()`, the one revocation set, with the
  // initiating entity `policy` — the signal-response policy decided it.
  //
  // THE FIRST TEST IS THE STORE'S TO MAKE (#2614): a person's console tokens
  // are read, not every token they hold, which for a heavy user of the API
  // is thousands. And a named session is asked for by itself (`sid:`), which
  // every token issued on it is filed under.
  // ---------------------------------------------------------------------------
  private async revokeSurfaceTokens(surface: Loose, entry: Loose,
                              revokedSession: string, eventAt: number,
                              via: string, aboutDisabled: boolean,
                              leaveQueued: boolean = false):
    Promise<number> {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.revokeSurfaceTokens(). " + surface.id);
    const clientId = String((surface && surface.audience) || '');
    if (!clientId) {
      log.debug("Leaving SsfReceivers.revokeSurfaceTokens(). No client.");
      return 0;
    }
    const claims = (entry && entry.claims) || {};
    const signal = { client: clientId, session: revokedSession,
      eventAt: eventAt, aboutDisabled: aboutDisabled,
      claims: { sub_id: claims.sub_id, events: claims.events } };
    const picked = this.surfaceTokens(signal);
    let revoked = 0;
    let unread = picked.unread;
    try {
      revoked = picked.keys.length
        ? await require('../common/admin_stats').revokeUnderAsync(
          picked.keys, 'c:' + clientId, picked.test, via,
          { initiatingEntity: 'policy' }) : 0;
    } catch (e) {
      log.debug("Caught in SsfReceivers.revokeSurfaceTokens(): " +
                ((e && e.message) || e));
      if (!e || e.unread !== true) {
        throw e;
      }
      revoked = Number(e.revoked) || 0;
      unread = unread || e;
    }
    if (unread) {
      // An event that can be taken again is: it says itself what it ends.
      // A row that will not open is no reason to keep it.
      const unopened = Number(unread.unopened) || 0;
      if (leaveQueued && !unopened) {
        log.debug("Leaving SsfReceivers.revokeSurfaceTokens(). Unread.");
        throw Object.assign(new Error(String(unread.message || unread)),
                            { revoked: revoked, unread: true });
      }
      // The job asks the same of what is left.
      this.deps.leftovers().revocationLeft({ change: 'signal-received',
        target: String(entry.jti || ''), why: via,
        units: [{ carried: {}, entity: 'policy', signal: signal }] });
      if (unopened) {
        log.debug("Leaving SsfReceivers.revokeSurfaceTokens(). Unopened.");
        throw Object.assign(new Error(unread.message + ' (the ' +
          'oauth2.authorization-revocation job tries those again)'),
                            { revoked: revoked, unread: true,
                              unopened: unopened });
      }
    }
    log.debug("Leaving SsfReceivers.revokeSurfaceTokens(). " + revoked +
              " revoked.");
    return revoked;
  }

  /**
   * Which tokens `revokeSurfaceTokens()` revokes, from what the SET said and
   * nothing else, so that the job which tries again asks the same.
   *
   * @param signal - `client`, `session`, `eventAt`, `aboutDisabled` and the
   *   SET's `claims`
   * @returns `keys`, where the register files them; `test`, of one record;
   *   and `unread`, why not every key could be found, or null
   */
  surfaceTokens(signal: Loose): Loose {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.surfaceTokens().");
    const self = this;
    const entry = { claims: signal.claims };
    const named = this.tokenKeysNamed(entry);
    const test = function (record: Loose): boolean {
      // A hot path (once per token read): no Entering/Leaving pair.
      if (String(record.client_id || '') !== signal.client) {
        return false;
      }
      if (signal.session &&
          String(record.sessionId || '') !== signal.session) {
        return false;
      }
      const issuedMs = Number(record.issuedAt) || 0;
      // A token issued at the event's instant already belongs to the sign-in
      // that observed that event. `eventAt` is epoch seconds and `issuedAt`
      // is milliseconds, both with sub-second precision when available.
      if (signal.eventAt > 0 && issuedMs > 0 &&
          issuedMs >= signal.eventAt * 1000) {
        return false;
      }
      const username = String(record.username || '');
      if (signal.aboutDisabled && self.isEnabledNow(username)) {
        return false;
      }
      return self.isAbout(entry, { username: username,
        sub: String(record.sub || ''),
        mail: named.mailOf[username.toLowerCase()] || '' });
    };
    log.debug("Leaving SsfReceivers.surfaceTokens().");
    // A named session's tokens are asked for by themselves (#2614).
    const keys = signal.session && named.keys.length
      ? ['sid:' + signal.session] : named.keys;
    return { keys: keys, test: test, unread: named.unread };
  }

  // Whether the account an `account-disabled` names is enabled by now. Where
  // nothing can be asked, it is not, and the event acts.
  private isEnabledNow(username: string): boolean {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.isEnabledNow().");
    let out = false;
    try {
      out = !!username && require('../common/account_state')
        .disabledState(username) === 'enabled';
    } catch (e) {
      log.debug("Caught in SsfReceivers.isEnabledNow(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving SsfReceivers.isEnabledNow(). " + out);
    return out;
  }

  // The token register's index keys for the identifiers a SET carries — its
  // subject in every shape `matchesSubject()` reads, and an identifier
  // change's new value — and, for an address, the address of each person
  // the directory's mail index names, so `isAbout()` can match it. Nothing
  // here decides who the SET is about; `isAbout()` does, per token.
  private tokenKeysNamed(entry: Loose): Loose {
    const { log, mode, subjects } = this.deps;
    log.debug("Entering SsfReceivers.tokenKeysNamed().");
    const claims = (entry && entry.claims) || {};
    const values: string[] = [];
    const collect = (subject: Loose, depth: number): void => {
      if (!subject || typeof subject !== 'object' || Array.isArray(subject) ||
          depth > 2) {
        return;
      }
      if (subjects.isComplex(subject)) {
        // A session is nobody's name (#2614): three questions per event
        // about a random identifier.
        subjects.complexMembers(subject).filter((name: string) => {
          return name !== 'session';
        }).forEach((name: string) => {
          collect(subject[name], depth + 1);
        });
        return;
      }
      const format = String(subject.format || subject.subject_type || '');
      switch (format) {
        case 'aliases':
          (Array.isArray(subject.identifiers) ? subject.identifiers : [])
            .forEach((one: Loose) => {
              collect(one, depth + 1);
            });
          break;
        case 'iss_sub':
          values.push(String(subject.sub || ''));
          break;
        case 'opaque':
          values.push(String(subject.id || ''));
          break;
        case 'email':
          values.push(String(subject.email || ''));
          break;
        case 'account':
          values.push(String(subject.uri || '').replace(/^acct:/i, ''));
          break;
        case 'uri':
          values.push(String(subject.uri || '').split('/users/')[1] || '');
          break;
        case 'did':
          values.push(String(subject.url || '').split(':').pop() || '');
          break;
      }
    };
    collect(claims.sub_id, 0);
    const payloads = claims.events || {};
    Object.keys(payloads).forEach((uri: string) => {
      const moved = (payloads[uri] || {})['new-value'];
      if (typeof moved === 'string') {
        values.push(moved);
      }
    });
    const keys: string[] = [];
    const mailOf: Record<string, string> = {};
    let unread: Loose = null;
    const add = (key: string): void => {
      if (key && keys.indexOf(key) < 0) {
        keys.push(key);
      }
    };
    values.map((one) => {
      return one.trim();
    }).filter(Boolean).forEach((value: string) => {
      add('s:' + value);
      add('u:' + value);
      add('u:' + value.toLowerCase());
      if (value.indexOf('@') < 0) {
        return;
      }
      // AN ADDRESS NAMES A PERSON ONLY THROUGH THE DIRECTORY: its mail index
      // (one indexed question), found in the require cache because the
      // directory is a JavaScript route module this library may not
      // require (rule 1). The address this service INVENTS for somebody
      // with none (`realms.inventedMailOf()`) is its local part, where
      // addresses are invented — `namesPerson()`'s rule.
      const ldap = this.loadedDirectory();
      if (ldap && typeof ldap.peopleByMail === 'function') {
        try {
          (ldap.peopleByMail(value) || []).forEach((hit: Loose) => {
            const name = String((hit && hit.username) || '');
            if (name) {
              add('u:' + name);
              mailOf[name.toLowerCase()] = value;
            }
          });
        } catch (e) {
          log.debug("Caught in SsfReceivers.tokenKeysNamed(): " +
                    ((e && e.message) || e));
          unread = e || new Error('the directory did not answer');
        }
      }
      // Only the address invented for the name before the '@': another
      // domain's address is somebody else's (#3215).
      const local = value.slice(0, value.lastIndexOf('@'));
      if (mode.inventsClaimValues() && local.indexOf('@') < 0 &&
          this.deps.realms.inventedMailOf(local).toLowerCase() ===
            value.toLowerCase()) {
        add('u:' + local);
      }
    });
    log.debug("Leaving SsfReceivers.tokenKeysNamed(). " + keys.length +
              " key(s).");
    return { keys: keys, mailOf: mailOf, unread: unread };
  }

  // The directory module where this process has loaded it, or null; never a
  // require (the account_signals.ts arrangement).
  private loadedDirectory(): Loose {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.loadedDirectory().");
    let found: Loose = null;
    try {
      const cached = require.cache[require.resolve('../ldap/ldap_server')];
      found = cached ? cached.exports : null;
    } catch (e) {
      log.debug("Caught in SsfReceivers.loadedDirectory(): " +
                ((e && e.message) || e));
      found = null;
    }
    log.debug("Leaving SsfReceivers.loadedDirectory(). " + !!found);
    return found;
  }

  // Whether a JOSE header carries SSF's explicit type (section 4.1.1), with
  // or without the `application/` prefix RFC 7515 section 4.1.9 lets a
  // producer drop. It was shared with `/ssf/receive` until #593 deleted it.
  /**
   * Says whether a JOSE header carries SSF's explicit type, `secevent+jwt`,
   * with or without the `application/` prefix.
   *
   * @param header - the JOSE header
   * @returns true when it does
   */
  static isSetTyp(header?: any): boolean {
    helpers.log.debug("Entering SsfReceivers.isSetTyp().");
    const typ = String((header || {}).typ || '').toLowerCase();
    helpers.log.debug("Leaving SsfReceivers.isSetTyp().");
    return typ === 'secevent+jwt' || typ === 'application/secevent+jwt';
  }

  // `aud` is a string or an array of them — RFC 8417 leaves it as JWT's own
  // member — so both shapes are read rather than one being assumed.
  /**
   * Reads an `aud` claim, a string or an array of them, as a list.
   *
   * @param value - the claim
   * @returns the audiences
   */
  audienceNames(value?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.audienceNames().");
    const out = Array.isArray(value) ? value.map(String)
      : (value ? [String(value)] : []);
    log.debug("Leaving SsfReceivers.audienceNames(). " + out.length + '.');
    return out;
  }

  private sameSecret(presented?, expected?) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering SsfReceivers.sameSecret().");
    // String() here, not inside constantTimeEquals(), which reads a missing
    // value as '' where this always read it as 'undefined'. A length
    // difference answers false there, as the check that stood here did.
    const same = stsCrypto.constantTimeEquals(String(presented),
                                              String(expected));
    log.debug("Leaving SsfReceivers.sameSecret(). " + same);
    return same;
  }

  // The underscore is because `record` is the name this file uses for a stream
  // record everywhere else, and two meanings for one word in one file is how a
  // reader loses an hour.
  private record_(surfaceId?, entry?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.record_(). " + surfaceId);
    inbox.set(surfaceId + '|' + entry.jti, entry);
    // ON DEMAND (#820) the cap is applied every INBOX_TRIM_EVERY records: the
    // whole of a surface's inbox is a read of the store, and a delete per SET
    // is a row in every process. Between trims it may hold that many more.
    if (inbox.onDemandLive()) {
      const trimKey = String(this.deps.realms.currentId()) + '|' + surfaceId;
      const tally = (recordedSinceTrim.get(trimKey) || 0) + 1;
      if (tally < INBOX_TRIM_EVERY) {
        recordedSinceTrim.set(trimKey, tally);
        log.debug("Leaving SsfReceivers.record_(). Not trimmed yet.");
        return entry;
      }
      recordedSinceTrim.set(trimKey, 0);
    }
    // THE CAP, applied per surface and by age. `inbox` holds both surfaces'
    // rows, so the oldest row overall is not necessarily this surface's — a
    // portal nobody has opened must not lose its signals because the console is
    // busy.
    const mine = this.keysFor(surfaceId);
    const max = this.inboxLimit();
    if (mine.length > max) {
      mine.slice(0, mine.length - max).forEach((key) => {
        inbox.delete(key);
      });
    }
    log.debug("Leaving SsfReceivers.record_(). " + Math.min(mine.length, max) +
              ' held.');
    return entry;
  }

  // This surface's keys, oldest first. The sort is on `at` and falls back to
  // the key, because two SETs recorded in the same millisecond are otherwise in
  // whatever order the map hands them over — which is insertion order here and
  // is not insertion order after a restore from the store.
  private keysFor(surfaceId?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.keysFor(). " + surfaceId);
    const prefix = surfaceId + '|';
    const rows = [];
    // Through the index where the inbox is on demand (#820).
    if (inbox.onDemandLive()) {
      inbox.lookup(String(surfaceId)).forEach((key) => {
        const entry = inbox.get(key);
        if (entry && String(key).indexOf(prefix) === 0) {
          rows.push({ key: key, at: String(entry.at || '') });
        }
      });
    } else {
      inbox.forEach((entry, key) => {
        if (String(key).indexOf(prefix) === 0) {
          rows.push({ key: key, at: String((entry || {}).at || '') });
        }
      });
    }
    rows.sort((a, b) => {
      if (a.at === b.at) {
        return a.key < b.key ? -1 : (a.key > b.key ? 1 : 0);
      }
      return a.at < b.at ? -1 : 1;
    });
    const out = rows.map((one) => { return one.key; });
    log.debug("Leaving SsfReceivers.keysFor(). " + out.length + '.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // WHAT ONE SURFACE HAS RECEIVED, NEWEST FIRST.
  //
  // `options.person` narrows it to the signals about one person and is what the
  // portal passes. See `isAbout()` for what that means and for the one rule
  // that decides every doubtful case.
  // ---------------------------------------------------------------------------
  /**
   * Lists what a surface has received in the ambient realm, newest first.
   *
   * @param surfaceId - the surface's id
   * @param options - `person`, which narrows the list to the signals
   * `isAbout()` finds are about that person
   * @returns the inbox entries
   */
  listFor(surfaceId?, options?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.listFor(). " + surfaceId);
    const asked = options || {};
    const person = asked.person || null;
    const out = this.keysFor(surfaceId).map((key) => {
      return inbox.get(key);
    }).filter((entry) => {
      if (!entry) {
        return false;
      }
      if (!person) {
        return true;
      }
      return this.isAbout(entry, person);
    }).reverse();
    log.debug("Leaving SsfReceivers.listFor(). " + out.length + '.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // AN ANNOUNCEMENT TAKEN IN (#1086), kept for the surface's open tabs.
  //
  // Only one that passed every check `accept()` makes AND verified — #117's
  // rule for acting on a SET, read for showing one: a banner in front of
  // everybody signed in is the most visible thing a SET can cause here, so
  // an unverified one is recorded in the inbox and shown to nobody. And only
  // where the SET names this surface among the ones it is for.
  // ---------------------------------------------------------------------------
  private keepAnnouncement(surface?, entry?) {
    const { log, events, realms } = this.deps;
    log.debug("Entering SsfReceivers.keepAnnouncement(). " + surface.id);
    const payloads = (entry && entry.claims && entry.claims.events) || {};
    const body = payloads[events.ANNOUNCEMENT];
    if (!body) {
      log.debug("Leaving SsfReceivers.keepAnnouncement(). Not one.");
      return false;
    }
    if (entry.problem || !entry.typOk || !entry.issuerOk ||
        !entry.audienceOk || !entry.verified) {
      log.debug("Leaving SsfReceivers.keepAnnouncement(). It failed a " +
                "check, so nobody is shown it.");
      return false;
    }
    const surfaces = Array.isArray(body.surfaces) ? body.surfaces.map(String)
                                                  : [];
    if (surfaces.indexOf(surface.id) < 0) {
      log.debug("Leaving SsfReceivers.keepAnnouncement(). Not for this " +
                "surface.");
      return false;
    }
    const atMs = Date.parse(String(entry.at || '')) || Date.now();
    announcements.set(surface.id + '|' + entry.jti, {
      surface: surface.id, jti: String(entry.jti), atMs: atMs,
      realm: realms.currentId(), message: String(body.message || '')
    });
    log.debug("Leaving SsfReceivers.keepAnnouncement(). Kept.");
    return true;
  }

  // SOMETHING WAITS FOR ONE PERSON (#3322), by the same rule: checked,
  // verified and the portal's. `common/attention.ts` keeps it.
  private keepAttention(surface?, entry?) {
    const { log, events } = this.deps;
    log.debug("Entering SsfReceivers.keepAttention(). " + surface.id);
    const claims = (entry && entry.claims) || {};
    const body = (claims.events || {})[events.ATTENTION];
    if (!body || surface.id !== 'user-portal' || entry.problem ||
        !entry.typOk || !entry.issuerOk || !entry.audienceOk ||
        !entry.verified) {
      log.debug("Leaving SsfReceivers.keepAttention(). Not kept.");
      return false;
    }
    const kept = require('../common/attention').keep({
      id: String(entry.jti || ''),
      sub: String((claims.sub_id && claims.sub_id.sub) || ''),
      kind: String(body.kind || ''), state: String(body.state || '') });
    log.debug("Leaving SsfReceivers.keepAttention(). " + kept);
    return kept;
  }

  // WHAT A TAB COLLECTS (#1086): the announcements this surface took in after
  // `sinceMs` and within `ssf.announcementKeepS`, oldest first, with this
  // process's clock as `now` and how often to ask again. A FIRST ask (no
  // `since`) answers no announcement and only `now`, and the tab sends THAT
  // `now` on every later ask — a fixed point, never the latest answer's, so
  // a row a lagging replica had not applied when one ask was answered is
  // still found by the next. The tab skips the ids it has already shown.
  // So a tab shows what arrived after it signed in, and never compares
  // against its own clock.
  /**
   * Returns the announcements a surface took in after a moment, for its open
   * tabs.
   *
   * @param surfaceId - the surface's id
   * @param sinceMs - the `now` the tab's first ask was answered with; 0 for
   *   that first ask
   * @returns `{ now, everyMs, announcements }`, each `{ id, at, message }`
   */
  announcementsFor(surfaceId?, sinceMs?) {
    const { log, config } = this.deps;
    log.debug("Entering SsfReceivers.announcementsFor(). " + surfaceId);
    const now = Date.now();
    const keepMs = Number(config.value('ssf.announcementKeepS')) * 1000;
    const since = Number(sinceMs) || 0;
    const found: Loose[] = [];
    const stale: string[] = [];
    announcements.forEach((row, key) => {
      if (!row || now - Number(row.atMs) > keepMs) {
        stale.push(key);
        return;
      }
      if (since > 0 && row.surface === String(surfaceId || '') &&
          Number(row.atMs) > since) {
        found.push(row);
      }
    });
    stale.forEach((key) => {
      announcements.delete(key);
    });
    found.sort((a, b) => {
      return Number(a.atMs) - Number(b.atMs);
    });
    const out = {
      now: now,
      everyMs: Number(config.value('ssf.announcementPollMs')),
      announcements: found.map((row) => {
        return { id: row.jti, at: new Date(Number(row.atMs)).toISOString(),
                 message: row.message };
      })
    };
    log.debug("Leaving SsfReceivers.announcementsFor(). " + found.length +
              ' new.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // IS THIS EVENT ABOUT THIS PERSON?
  //
  // **THE RULE THAT DECIDES EVERY DOUBTFUL CASE: WHEN IN DOUBT, NO.** Showing
  // one person another person's account lockout is a disclosure; failing to
  // show somebody one of their own is an incomplete page. Those are not the
  // same size of mistake, so an identifier this function cannot resolve to a
  // name — a phone number, an opaque id this service did not compose — is not a
  // match.
  //
  // It reads the subject in the shapes THIS SERVICE COMPOSES, which is what
  // `caep.ts`'s `subjectFor()` and `risc.ts`'s `subjectFor()` produce:
  //
  //   * CAEP sends SSF's COMPLEX subject, whose `user` member names the person
  //     and whose `session` member names the session. The person is in the
  //     member, so this walks into it — one level, because SSF section 4
  //     forbids a complex subject inside a complex subject.
  //   * RISC sends a plain identifier in whichever format `risc.subjectFormat`
  //     names, and its two IDENTIFIER events ignore that setting and use the
  //     person's email — the OLD one, since that is the whole content of the
  //     event. So `new-value` in the payload is read as well, or somebody's own
  //     address change would be the one event they could not see.
  //
  // **AND IT READS `subject_type` AS WELL AS `format`.**
  // `risc.googleSubjectType` renames that member on every RISC subject this
  // service sends, deliberately, because RISC section 3.1 says a relying party
  // needs code for both spellings. A matcher that read only `format` would hide
  // every RISC signal from every person the moment that setting went on —
  // silently, which is exactly the failure the setting exists to let somebody
  // find.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a received SET is about a person, reading the subject in the
   * shapes this service composes and an identifier change's new value.
   *
   * When in doubt the answer is no.
   *
   * @param entry - the inbox entry
   * @param person - the signed-in person
   * @returns true when it is about them
   */
  isAbout(entry?, person?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.isAbout().");
    const claims = (entry && entry.claims) || {};
    const subject = claims.sub_id;
    if (subject && this.matchesSubject(subject, person)) {
      log.debug("Leaving SsfReceivers.isAbout(). The subject names them.");
      return true;
    }
    // The new value of an identifier that changed. The subject carries the OLD
    // address by specification, so without this the one person who must see an
    // `identifier-changed` — the person whose address it was — stops seeing it
    // the moment it takes effect.
    const payloads = claims.events || {};
    const named = Object.keys(payloads).some((uri) => {
      const body = payloads[uri] || {};
      const moved = body['new-value'];
      return typeof moved === 'string' && this.namesPerson(moved, person);
    });
    log.debug("Leaving SsfReceivers.isAbout(). " + named);
    return named;
  }

  private matchesSubject(subject?, person?) {
    const { log, subjects } = this.deps;
    log.debug("Entering SsfReceivers.matchesSubject().");
    if (!subject || typeof subject !== 'object' || Array.isArray(subject)) {
      log.debug("Leaving SsfReceivers.matchesSubject(). Not a subject.");
      return false;
    }
    // `format` or RISC section 3.1's `subject_type` — see the header.
    const format = String(subject.format || subject.subject_type || '');
    if (subjects.isComplex(subject)) {
      // A COMPLEX SUBJECT (SSF 1.0 section 3.3). One level only.
      const hit = subjects.complexMembers(subject).some((name) => {
        const member = subject[name];
        return member && typeof member === 'object' &&
               this.matchesSubject(member, person);
      });
      log.debug("Leaving SsfReceivers.matchesSubject(). Complex: " + hit);
      return hit;
    }
    if (format === 'aliases') {
      const list = Array.isArray(subject.identifiers) ? subject.identifiers :
          [];
      const hit = list.some((one) => {
        return this.matchesSubject(one, person);
      });
      log.debug("Leaving SsfReceivers.matchesSubject(). Aliases: " + hit);
      return hit;
    }
    if (format === 'iss_sub') {
      const hit = this.namesPerson(subject.sub, person);
      log.debug("Leaving SsfReceivers.matchesSubject(). iss_sub: " + hit);
      return hit;
    }
    if (format === 'opaque') {
      const hit = this.namesPerson(subject.id, person);
      log.debug("Leaving SsfReceivers.matchesSubject(). opaque: " + hit);
      return hit;
    }
    if (format === 'email') {
      const hit = this.namesPerson(subject.email, person);
      log.debug("Leaving SsfReceivers.matchesSubject(). email: " + hit);
      return hit;
    }
    if (format === 'account') {
      const hit = this.namesPerson(String(subject.uri || '')
        .replace(/^acct:/i, ''), person);
      log.debug("Leaving SsfReceivers.matchesSubject(). account: " + hit);
      return hit;
    }
    if (format === 'uri') {
      // `subjectForUser()` composes `<issuer>/users/<name>`. The tail is
      // compared rather than the whole string, because the issuer a seeded
      // stream carries is computed at startup and a deployment behind a proxy
      // legitimately has a different one on the event.
      const tail = String(subject.uri || '').split('/users/')[1] || '';
      const hit = tail ? this.namesPerson(tail, person) : false;
      log.debug("Leaving SsfReceivers.matchesSubject(). uri: " + hit);
      return hit;
    }
    if (format === 'did') {
      const tail = String(subject.url || '').split(':').pop() || '';
      const hit = tail ? this.namesPerson(tail, person) : false;
      log.debug("Leaving SsfReceivers.matchesSubject(). did: " + hit);
      return hit;
    }
    // `phone_number`, and anything a future RFC adds. The `person` this is
    // handed carries no phone number (see namesPerson()), so an event carrying
    // one is about somebody this function cannot name — and the rule in the
    // header says what to do about that.
    log.debug("Leaving SsfReceivers.matchesSubject(). " + format + ': not ' +
              'resolvable to a person here.');
    return false;
  }

  // Whether one identifier VALUE is this person's. `person` is
  // `{ username, sub, mail }` — the portal's session and the entry behind it.
  private namesPerson(value?, person?) {
    const { log, mode } = this.deps;
    log.debug("Entering SsfReceivers.namesPerson().");
    const text = String(value || '').trim().toLowerCase();
    if (!text) {
      log.debug("Leaving SsfReceivers.namesPerson(). Empty.");
      return false;
    }
    const who = person || {};
    const names = [who.username, who.sub, who.mail].map((one) => {
      return String(one || '').trim().toLowerCase();
    }).filter(Boolean);
    if (names.indexOf(text) >= 0) {
      log.debug("Leaving SsfReceivers.namesPerson(). An exact name.");
      return true;
    }
    // The address this service INVENTS for somebody whose entry carries none —
    // `<name>@<the realm's domain>`, from `realms.inventedMailOf()`, which
    // `subjectForUser()` and `risc.ts`'s `defaultEmailFor()` both call. It is a fact about those two functions rather than
    // about the person, which is why it is matched here and not added to the
    // list above as though it were an identifier they hold.
    //
    // **ONLY WHERE THOSE FUNCTIONS INVENT ONE (2026-09-12).** In product mode
    // they do not, so such an address on an event did not come from
    // this service — and matching it to a person who never held it would be the
    // disclosure this function's header says to fail closed on.
    if (!mode.inventsClaimValues()) {
      log.debug("Leaving SsfReceivers.namesPerson(). No exact name, and " +
                "nothing is invented " +
                'in product mode.');
      return false;
    }
    const invented = names.map((one) => {
      return this.deps.realms.inventedMailOf(one);
    });
    const hit = invented.indexOf(text) >= 0;
    log.debug("Leaving SsfReceivers.namesPerson(). Invented address: " + hit);
    return hit;
  }

  // ---------------------------------------------------------------------------
  // WHAT THE INBOX PAGE NEEDS TO SAY BEFORE IT SHOWS A SINGLE ROW.
  //
  // An empty inbox has FIVE causes and only one of them is "nothing has
  // happened". This is what tells them apart, and it is the reason both pages
  // draw a status block above the table rather than an empty table with a
  // hopeful heading. `ssf/CLAUDE.md` says the same thing about `caep`'s "no
  // stream takes it" line: "nothing arrived" is the commonest report about any
  // Shared Signals deployment and it is almost never what it looks like.
  // ---------------------------------------------------------------------------
  /**
   * Describes a surface's receiver in the ambient realm, so a page can say why
   * its inbox is empty before it shows a row: the surface, its stream, and the
   * settings that decide whether anything can arrive.
   *
   * @param surfaceId - the surface's id
   * @returns the status, or null for an unknown surface
   */
  status(surfaceId?) {
    const { log, config, events, realms, streams, transport } = this.deps;
    log.debug("Entering SsfReceivers.status(). " + surfaceId);
    const surface = this.surfaceOf(surfaceId);
    if (!surface) {
      log.debug("Leaving SsfReceivers.status(). No such surface.");
      return null;
    }
    const record = this.streamFor(surface.id);
    const out = {
      id: surface.id,
      label: surface.label,
      audience: surface.audience,
      receivePath: surface.receivePath,
      inboxPath: surface.inboxPath,
      sees: surface.sees,
      realm: realms.currentId(),
      enabled: this.enabled(),
      ssfEnabled: !!config.value('ssf.enabled'),
      internalReceivers: !!config.value('ssf.internalReceivers'),
      pushDelivery: !!config.value('ssf.pushDelivery'),
      caepEnabled: !!config.value('caep.enabled'),
      riscEnabled: !!config.value('risc.enabled'),
      held: this.keysFor(surface.id).length,
      max: this.inboxLimit(),
      stream: null,
      why: []
    };
    if (record) {
      out.stream = {
        stream_id: record.stream_id,
        iss: record.iss,
        aud: record.aud,
        status: record.status,
        statusReason: record.statusReason,
        // `push` or `poll` (#771), and where: for poll, the endpoint this
        // surface collects from, which is the transmitter's.
        delivery: (record.delivery || {}).method === streams.DELIVERY_POLL
          ? 'poll' : 'push',
        endpoint_url: (record.delivery || {}).method === streams.DELIVERY_POLL
          ? transport.loopbackOrigin() + realms.currentPrefix() +
            '/ssf/poll?stream_id=' + encodeURIComponent(record.stream_id)
          : (record.delivery || {}).endpoint_url || '',
        pollEveryMs: Number(config.value('ssf.internalPollMs')) || 0,
        delivers: record.events_delivered.length,
        requested: record.events_requested.length,
        caepDelivered: record.events_delivered.filter((uri) => {
          return events.CAEP_EVENT_URIS.indexOf(uri) >= 0;
        }).length,
        riscDelivered: record.events_delivered.filter((uri) => {
          return events.RISC_EVENT_URIS.indexOf(uri) >= 0;
        }).length,
        queued: streams.queueOf(record).length,
        counters: Object.assign({}, record.counters),
        lastPushAt: record.lastPushAt,
        lastPushError: record.lastPushError
      };
    }
    // EVERY REASON NOTHING WOULD ARRIVE, IN THE ORDER A READER SHOULD CHECK
    // THEM — the ones that stop everything first, the ones that narrow it
    // after.
    if (!out.ssfEnabled) {
      out.why.push('ssf.enabled is off, so this service is not a Shared ' +
        'Signals transmitter at all and nothing is built, queued or sent.');
    } else if (!out.internalReceivers) {
      out.why.push('ssf.internalReceivers is off, so this service does not ' +
        'register its own surfaces as receivers. Everything else about ' +
        'Shared Signals is unaffected.');
    } else if (!record) {
      out.why.push('There is no stream for the ' + surface.label + ' in the "' +
        out.realm + '" realm. It is seeded at startup and is an ordinary ' +
        'stream, so if it was deleted at /admin/ssf or through /admin-api it ' +
        'stays deleted until a restart.');
    } else {
      const polled = out.stream.delivery === 'poll';
      if (polled && !out.stream.pollEveryMs) {
        out.why.push('ssf.internalPollMs is 0, so the ssf.internal-poll ' +
          'job is off and this surface collects nothing from its poll ' +
          'stream. Events are still built and QUEUED on it (' +
          out.stream.queued + ' waiting) and are visible at /admin/ssf.');
      }
      if (!polled && !out.pushDelivery) {
        out.why.push('ssf.pushDelivery is off, so this service makes no ' +
          'outbound request — including the one to itself. Events are still ' +
          'built and QUEUED on the stream (' + out.stream.queued +
          ' waiting) ' +
          'and are visible at /admin/ssf; nothing reaches this page.');
      }
      if (record.status !== 'enabled') {
        out.why.push('The stream is ' + record.status + ' (' +
          record.statusReason + '). A PAUSED stream keeps queueing and a ' +
          'DISABLED one drops what arrives, which is the difference between ' +
          '"I was not listening" and "it did not happen".');
      }
      if (!out.caepEnabled) {
        out.why.push('caep.enabled is off, so no CAEP event type is ' +
          'supported and none is delivered on this stream however it was ' +
          'requested.');
      }
      if (!out.riscEnabled) {
        out.why.push('risc.enabled is off, so no RISC event type is ' +
          'supported and none is delivered on this stream.');
      }
      if (record.counters.failed) {
        out.why.push(record.counters.failed + ' push(es) to this receiver ' +
          'have failed and nothing here retries. The last said: ' +
          (record.lastPushError || '(no reason recorded)'));
      }
    }
    log.debug("Leaving SsfReceivers.status(). " + out.why.length +
              ' thing(s) to say.');
    return out;
  }

  // One entry as the pages and `/admin-api` draw it — the SET opened out, and
  // named by its digest. There was a `withToken` option that added the token
  // itself; nobody passed it, and since #614 the inbox does not hold the
  // token to add, so the digest is what every caller gets.
  /**
   * Opens one inbox entry out as the pages and `/admin-api` draw it, naming
   * the SET by its digest (`tokenDigest`).
   *
   * @param entry - the inbox entry
   * @returns the described entry
   */
  describeEntry(entry?): Loose {
    const { log, events, subjects } = this.deps;
    log.debug("Entering SsfReceivers.describeEntry().");
    const claims = entry.claims || {};
    const uris = Object.keys(claims.events || {});
    const row = uris.length ? events.EVENT_BY_URI[uris[0]] : null;
    const out: Loose = {
      jti: entry.jti,
      at: entry.at,
      tokenDigest: String(entry.tokenDigest || ''),
      surface: entry.surface,
      stream: entry.stream,
      name: row ? row.name : (uris[0] || '(no event)'),
      types: uris,
      vocabulary: this.vocabularyOf(uris[0] || ''),
      issuer: String(claims.iss || ''),
      audience: this.audienceNames(claims.aud).join(', '),
      audienceOk: entry.audienceOk !== false,
      subject: claims.sub_id ? subjects.describeSubject(claims.sub_id) : '',
      payload: uris.length ? (claims.events[uris[0]] || {}) : {},
      verified: !!entry.verified,
      verificationNote: entry.verificationNote,
      // What the surface did with it (#62, `actOn()`).
      reactions: Array.isArray(entry.reactions) ? entry.reactions : [],
      contentType: entry.contentType,
      correctMediaType: !!entry.correctMediaType,
      problem: entry.problem || ''
    };
    log.debug("Leaving SsfReceivers.describeEntry(). " + out.name);
    return out;
  }

  // Which of the three vocabularies a type belongs to, read off the prefixes
  // `ssf_events.js` owns rather than by matching names — a fourth vocabulary
  // would then be one row there and nothing here.
  private vocabularyOf(uri?) {
    const { log, events } = this.deps;
    log.debug("Entering SsfReceivers.vocabularyOf().");
    const text = String(uri || '');
    let out = 'other';
    if (text.indexOf(events.CAEP_PREFIX) === 0) {
      out = 'CAEP';
    } else if (text.indexOf(events.RISC_PREFIX) === 0) {
      out = 'RISC';
    } else if (text.indexOf(events.SSF_PREFIX) === 0) {
      out = 'SSF';
    }
    log.debug("Leaving SsfReceivers.vocabularyOf(). " + out);
    return out;
  }

  // Everything one surface has, as one document: both doors answer with it, so
  // `/admin/signals?format=json` and GET /admin-api/signals cannot disagree.
  /**
   * Returns everything a surface has as one document, `{ status, received }`,
   * which both the page's JSON form and `GET /admin-api/signals` answer with.
   *
   * @param surfaceId - the surface's id
   * @param options - `person`, as `listFor()` takes it
   * @returns the view
   */
  view(surfaceId?, options?) {
    const { log } = this.deps;
    log.debug("Entering SsfReceivers.view(). " + surfaceId);
    const asked = options || {};
    const rows = this.listFor(surfaceId, { person: asked.person || null });
    const out = {
      status: this.status(surfaceId),
      received: rows.map((entry) => {
        return this.describeEntry(entry);
      })
    };
    log.debug("Leaving SsfReceivers.view(). " + out.received.length +
              ' row(s).');
    return out;
  }

  // Drop one surface's inbox in this realm. It is the only write the pages
  // have, and it is deliberately not a delete of the STREAM: clearing what a
  // receiver has been shown and tearing down the agreement to send it more are
  // two different acts, and the second one is `/admin/ssf`'s.
  /**
   * Drops a surface's inbox in the ambient realm; the stream is untouched.
   *
   * @param surfaceId - the surface's id
   * @returns the number of entries dropped
   */
  clearFor(surfaceId?) {
    const { log, realms } = this.deps;
    log.debug("Entering SsfReceivers.clearFor(). " + surfaceId);
    const keys = this.keysFor(surfaceId);
    keys.forEach((key) => {
      inbox.delete(key);
    });
    log.info('ssf: the ' + (this.surfaceOf(surfaceId) || {}).label + '\'s ' +
             'inbox in the "' + realms.currentId() + '" realm was cleared; ' +
             keys.length + ' event(s) dropped. The stream is untouched and ' +
             'goes on delivering.');
    log.debug("Leaving SsfReceivers.clearFor(). " + keys.length + ' dropped.');
    return keys.length;
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before.
  /**
   * Returns the real modules the receivers depend on, as the composition root
   * passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): SsfReceiversDeps {
    helpers.log.debug("Entering SsfReceivers.defaultDeps().");
    helpers.log.debug("Leaving SsfReceivers.defaultDeps().");
    return {
      leftovers: function leftovers(): any {
        helpers.log.debug("Entering leftovers().");
        helpers.log.debug("Leaving leftovers().");
        return require('../oauth-oidc/authorization_revocation');
      },
      log: helpers.log,
      randomId: helpers.randomId,
      iso: helpers.iso,
      stsCrypto: stsCrypto,
      clusterSecrets: clusterSecrets,
      config: config,
      mode: mode,
      realms: realms,
      audit: audit,
      subjects: subjects,
      events: events,
      streams: streams,
      transport: transport,
      errorCodes: errorCodes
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
const slot = new InstanceSlot<SsfReceivers>(
  'ssf/ssf_receivers',
  () => new SsfReceivers(SsfReceivers.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * This service's own admin console and user portal as Shared Signals receivers.
 *
 * Exports the `SsfReceivers` class, the surface table and ids, and facades that
 * forward to the installed instance.
 *
 * @namespace
 */
export = {
  SsfReceivers: SsfReceivers,
  /**
   * Installs the instance the facades forward to.
   */
  installInstance: (instance: SsfReceivers): void => slot.install(instance),
  /**
   * Says where the current instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  SURFACES: SURFACES,
  /**
   * The admin console's surface id.
   */
  ADMIN: 'admin-console',
  /**
   * The user portal's surface id.
   */
  PORTAL: 'user-portal',
  /**
   * The reports application's surface id (#1042).
   */
  REPORT: 'report',
  surfaceOf: slot.forward('surfaceOf'),
  enabled: slot.forward('enabled'),
  seedStreams: slot.forward('seedStreams'),
  streamFor: slot.forward('streamFor'),
  endpointFor: slot.forward('endpointFor'),
  accept: slot.forward('accept'),
  acceptPolled: slot.forward('acceptPolled'),
  authorizesPoll: slot.forward('authorizesPoll'),
  pollAll: slot.forward('pollAll'),
  answerOwed: slot.forward('answerOwed'),
  lastPollFigures: slot.forward('lastPollFigures'),
  reportPollFigures: slot.forward('reportPollFigures'),
  listFor: slot.forward('listFor'),
  announcementsFor: slot.forward('announcementsFor'),
  askForAnnouncements: slot.forward('askForAnnouncements'),
  isAbout: slot.forward('isAbout'),
  surfaceTokens: slot.forward('surfaceTokens'),
  isSetTyp: SsfReceivers.isSetTyp,
  audienceNames: slot.forward('audienceNames'),
  status: slot.forward('status'),
  describeEntry: slot.forward('describeEntry'),
  view: slot.forward('view'),
  clearFor: slot.forward('clearFor')
};
